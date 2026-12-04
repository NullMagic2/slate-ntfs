//! Module: slate_ntfs_tools::recovery_io::models::log_analysis
//! Purpose: Parse NTFS $LogFile history, schedule transactions, and map dirty clusters.
//! Created: 2026-10-02
//! Architecture: Submodules log, transactions, and dirty analyze LFS records in
//!     bounded scratch storage before replay planning.

use super::*;

pub(crate) mod log {
    use super::storage::{decode_words, mapped_scratch_file, push_words, RecordStore, WordArray, WORD_BYTES};
    use super::CoreIo;
    use ntfs_rs::bytes::{u16_at, u32_at, u64_at};
    use ntfs_rs::logfile::{lsn_stream_offset, LfsRecord, NtfsCheckpoint, RecordPage, RestartPage, RestartTable};
    use ntfs_rs::{Error, Result};
    use std::collections::BTreeSet;
    use std::fs::File;
    use std::io::Write;

    use super::{BITMAP_BITS_PER_BYTE, RESTART_COPY_COUNT};
    use ntfs_rs::filename_metadata::CODE_UNIT_BYTES;
    use ntfs_rs::logfile::{lfs_layout as lfs, log_operation as operation, log_page_layout as page_layout};
    const OPEN_REFERENCE_OFFSET: usize = 0;
    const OPEN_KIND_OFFSET: usize = WORD_BYTES;
    const OPEN_INDEX_BYTES_OFFSET: usize = OPEN_KIND_OFFSET + std::mem::size_of::<u32>();
    pub(crate) const OPEN_ENTRY_VERSION_LEGACY: u32 = 0;
    pub(crate) const OPEN_ENTRY_VERSION_CURRENT: u32 = 1;
    pub(crate) const OPEN_ENTRY_LEGACY_BYTES: usize = 44;
    const OPEN_ENTRY_CURRENT_BYTES: usize = 40;
    const OPEN_ENTRY_ALLOCATED_OFFSET: usize = 0;
    const OPEN_CURRENT_INDEX_OFFSET: usize = 4;
    const OPEN_CURRENT_KIND_OFFSET: usize = 8;
    const OPEN_CURRENT_REFERENCE_OFFSET: usize = 16;
    const OPEN_LEGACY_REFERENCE_OFFSET: usize = 8;
    const OPEN_LEGACY_KIND_OFFSET: usize = 28;
    const OPEN_LEGACY_INDEX_OFFSET: usize = 40;
    use ntfs_rs::mft::ATTRIBUTE_TYPE_ALIGNMENT;
    const ATTRIBUTE_NAME_LENGTH_OFFSET: usize = std::mem::size_of::<u16>();
    const ATTRIBUTE_NAME_HEADER_BYTES: usize = 2 * std::mem::size_of::<u16>();
    const ATTRIBUTE_NAME_TRAILER_BYTES: usize = CODE_UNIT_BYTES;
    const ATTRIBUTE_NAME_FIXED_BYTES: usize = ATTRIBUTE_NAME_HEADER_BYTES + ATTRIBUTE_NAME_TRAILER_BYTES;
    pub(super) const TRANSACTION_ACTIVE: u8 = 1;
    pub(super) const TRANSACTION_PREPARED: u8 = 2;
    pub(super) const TRANSACTION_COMMITTED: u8 = 3;
    pub(super) const TRANSACTION_ENTRY_BYTES: usize = 40;
    const SEED_STATE_OFFSET: usize = std::mem::size_of::<u32>();
    const SEED_FIRST_OFFSET: usize = WORD_BYTES;
    const SEED_PREVIOUS_OFFSET: usize = SEED_FIRST_OFFSET + WORD_BYTES;
    const SEED_UNDO_OFFSET: usize = SEED_PREVIOUS_OFFSET + WORD_BYTES;
    const DIRTY_ENTRY_TARGET_OFFSET: usize = 4;
    const DIRTY_ENTRY_BYTES_OFFSET: usize = 8;
    const DIRTY_ENTRY_COUNT_OFFSET: usize = 12;
    const DIRTY_ENTRY_LEGACY_VCN_OFFSET: usize = 20;
    const DIRTY_ENTRY_CURRENT_VCN_OFFSET: usize = 16;
    const DIRTY_ENTRY_LCN_OFFSET: usize = 2 * WORD_BYTES;
    const SEED_ROW_WORDS: usize = 4;
    const DIRTY_HEADER_WORDS: usize = 4;
    const PAGE_ROW_WORDS: usize = 5;
    const PAGE_ROW_BYTES: usize = PAGE_ROW_WORDS * WORD_BYTES;
    const PAGE_PRESENT_BIT: u64 = 1;
    const PAGE_ENDS_BIT: u64 = 2;
    const PAGE_COUNT_SHIFT: u32 = 16;
    const PAGE_POSITION_SHIFT: u32 = 32;
    const FIRST_GROUP_POSITION: u16 = 1;
    const MAX_HISTORY_GENERATION_DISTANCE: u64 = 1;
    const RESTART_PAGE_SIZES: [usize; 8] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

    #[derive(Clone, Debug)]
    pub struct OpenAttribute {
        pub reference: u64,
        pub kind: u32,
        pub index_bytes: u32,
        pub name: Vec<u8>,
    }
    const OPEN_ATTRIBUTE_HEADER_BYTES: usize = OPEN_INDEX_BYTES_OFFSET + std::mem::size_of::<u32>();

    impl OpenAttribute {
        pub fn encode(&self) -> Vec<u8> {
            let mut bytes = Vec::with_capacity(OPEN_ATTRIBUTE_HEADER_BYTES + self.name.len());
            bytes.extend_from_slice(&self.reference.to_le_bytes());
            bytes.extend_from_slice(&self.kind.to_le_bytes());
            bytes.extend_from_slice(&self.index_bytes.to_le_bytes());
            bytes.extend_from_slice(&self.name);
            bytes
        }
        pub fn decode(bytes: &[u8]) -> Result<Self> {
            if bytes.len() < OPEN_ATTRIBUTE_HEADER_BYTES || bytes.len() % CODE_UNIT_BYTES != 0 {
                return Err(Error::InvalidLog);
            }
            Ok(Self {
                reference: u64_at(bytes, OPEN_REFERENCE_OFFSET)?,
                kind: u32_at(bytes, OPEN_KIND_OFFSET)?,
                index_bytes: u32_at(bytes, OPEN_INDEX_BYTES_OFFSET)?,
                name: bytes[OPEN_ATTRIBUTE_HEADER_BYTES..].to_vec(),
            })
        }
    }
    const OPEN_ATTRIBUTE_SLOTS: u64 = u16::MAX as u64 + 1;

    pub struct OpenAttributeStore {
        /// One word per attribute ID: the biased index of its value row.
        slots: WordArray<1>,
        values: RecordStore,
    }

    impl OpenAttributeStore {
        pub fn new() -> Result<Self> {
            Ok(Self {
                slots: WordArray::with_slots(OPEN_ATTRIBUTE_SLOTS).io()?,
                values: RecordStore::new().io()?,
            })
        }

        pub fn get(&self, id: u16) -> Result<Option<OpenAttribute>> {
            let Some(index) = self.slots.get_biased(u64::from(id), 0).io()? else {
                return Ok(None);
            };
            OpenAttribute::decode(&self.values.get(index).io()?).map(Some)
        }

        pub fn insert(&mut self, id: u16, value: OpenAttribute) -> Result<()> {
            let number = self.values.len();
            self.values.push(&value.encode()).io()?;
            self.slots.set_biased(u64::from(id), 0, Some(number)).io()
        }

        pub fn copy(&self) -> Result<Self> {
            let mut copy = Self::new()?;
            for id in 0..=u16::MAX {
                if let Some(value) = self.get(id)? {
                    copy.insert(id, value)?;
                }
            }
            Ok(copy)
        }
    }

    #[derive(Clone, Debug)]
    pub struct TransactionSeed {
        pub state: u8,
        pub first: u64,
        pub previous: u64,
        pub undo: u64,
    }
    pub struct TransactionSeedStore {
        rows: RecordStore,
    }
    impl TransactionSeedStore {
        pub fn new() -> Result<Self> {
            Ok(Self { rows: RecordStore::new().io()? })
        }
        pub fn insert(&mut self, id: u32, seed: TransactionSeed) -> Result<()> {
            let words = [u64::from(id) | (u64::from(seed.state) << u32::BITS), seed.first, seed.previous, seed.undo];
            self.rows.push(words.map(u64::to_le_bytes).as_flattened()).io()
        }
        fn get(&self, number: usize) -> Result<(u32, TransactionSeed)> {
            let row = self.rows.get(number).io()?;
            if row.len() != SEED_ROW_WORDS * WORD_BYTES {
                return Err(Error::InvalidLog);
            }
            let [meta, first, previous, undo] = decode_words(&row).ok_or(Error::InvalidLog)?;
            let state = (meta >> u32::BITS) as u8;
            if (meta >> (u32::BITS + u8::BITS)) != 0 || !matches!(state, TRANSACTION_ACTIVE..=TRANSACTION_COMMITTED) {
                return Err(Error::InvalidLog);
            }
            Ok((meta as u32, TransactionSeed { state, first, previous, undo }))
        }
        pub fn for_each(&self, mut visitor: impl FnMut(u32, TransactionSeed) -> Result<()>) -> Result<()> {
            let mut keys = super::checker::consistency::DiskInventory::new();
            for number in 0..self.rows.len() {
                let (id, _) = self.get(number)?;
                keys.push([u64::from(id), number as u64, 0, 0]).io()?;
            }
            let mut keys = keys.finish().io()?;
            let mut pending = None;
            while let Some([id, number, _, _]) = super::checker::consistency::inventory_next(&mut keys).io()? {
                if let Some((prior, index)) = pending {
                    if prior != id {
                        let (id, seed) = self.get(index)?;
                        visitor(id, seed)?;
                    }
                }
                pending = Some((id, number as usize));
            }
            if let Some((_, index)) = pending {
                let (id, seed) = self.get(index)?;
                visitor(id, seed)?;
            }
            Ok(())
        }
    }
    #[derive(Clone, Debug)]
    pub struct DirtyPage {
        pub target: u16,
        pub vcn: u64,
        pub oldest: u64,
        pub bytes: u32,
        pub lcns: Vec<u64>,
    }
    impl DirtyPage {
        pub fn encode(&self) -> Vec<u8> {
            let mut row = Vec::with_capacity((DIRTY_HEADER_WORDS + self.lcns.len()) * WORD_BYTES);
            let meta = u64::from(self.target) | (u64::from(self.bytes) << u32::BITS);
            push_words(&mut row, &[meta, self.vcn, self.oldest, self.lcns.len() as u64]);
            push_words(&mut row, &self.lcns);
            row
        }
        pub fn decode(row: &[u8]) -> Result<Self> {
            let [meta, vcn, oldest, count] = decode_words(row).ok_or(Error::InvalidLog)?;
            let header = DIRTY_HEADER_WORDS * WORD_BYTES;
            let expected = header
                .checked_add((count as usize).checked_mul(WORD_BYTES).ok_or(Error::Overflow)?)
                .ok_or(Error::Overflow)?;
            if row.len() != expected || ((meta >> u16::BITS) & u64::from(u16::MAX)) != 0 {
                return Err(Error::InvalidLog);
            }
            let lcns = row[header..].chunks_exact(WORD_BYTES).map(|b| decode_words::<1>(b).unwrap()[0]).collect();
            Ok(Self { target: meta as u16, bytes: (meta >> u32::BITS) as u32, vcn, oldest, lcns })
        }
    }
    pub struct History {
        pub records: RecordStore,
        pub restart: RestartPage,
        pub template: Vec<u8>,
        pub opens: OpenAttributeStore,
        pub transactions: TransactionSeedStore,
        pub dirty: RecordStore,
        pub tail_pages: usize,
        pub checkpoint_lsn: u64,
        pub occupied_pages: PageBits,
        pub discarded_pages: PageBits,
        pub end_page: u64,
    }
    fn page_slots(log_bytes: usize, page_bytes: usize) -> Result<usize> {
        if page_bytes == 0 || log_bytes % page_bytes != 0 || log_bytes == 0 {
            return Err(Error::InvalidLog);
        }
        Ok(log_bytes / page_bytes)
    }
    fn page_slot(at: u64, page_bytes: u64, slots: u64) -> Result<u64> {
        if at % page_bytes != 0 || at / page_bytes >= slots {
            return Err(Error::InvalidLog);
        }
        Ok(at / page_bytes)
    }
    pub struct PageBits {
        _backing: File,
        bits: memmap2::MmapMut,
        page_bytes: u64,
        slots: u64,
    }
    impl PageBits {
        pub fn new(log_bytes: usize, page_bytes: usize) -> Result<Self> {
            let slots = page_slots(log_bytes, page_bytes)?;
            let bytes = slots.div_ceil(BITMAP_BITS_PER_BYTE as usize) as u64;
            let (backing, bits) = mapped_scratch_file(bytes).io()?;
            Ok(Self { _backing: backing, bits, page_bytes: page_bytes as u64, slots: slots as u64 })
        }
        fn bit(&self, at: u64) -> Result<(usize, u8)> {
            let slot = page_slot(at, self.page_bytes, self.slots)?;
            Ok(((slot / BITMAP_BITS_PER_BYTE) as usize, 1 << (slot % BITMAP_BITS_PER_BYTE)))
        }
        pub fn contains(&self, at: u64) -> Result<bool> {
            let (byte, mask) = self.bit(at)?;
            Ok(self.bits[byte] & mask != 0)
        }
        pub fn insert(&mut self, at: u64) -> Result<bool> {
            let (byte, mask) = self.bit(at)?;
            let fresh = self.bits[byte] & mask == 0;
            self.bits[byte] |= mask;
            Ok(fresh)
        }
        pub fn positions(&self) -> impl Iterator<Item = u64> + '_ {
            (0..self.slots)
                .filter(|&slot| {
                    self.bits[(slot / BITMAP_BITS_PER_BYTE) as usize] & (1 << (slot % BITMAP_BITS_PER_BYTE)) != 0
                })
                .map(|slot| slot * self.page_bytes)
        }
    }
    #[derive(Clone)]
    struct Page {
        storage_at: usize,
        last: u64,
        end: u64,
        next: usize,
        count: u16,
        position: u16,
        ends: bool,
    }
    struct PageIndex {
        _backing: File,
        rows: memmap2::MmapMut,
        page_bytes: u64,
        slots: u64,
        count: usize,
    }
    impl PageIndex {
        fn new(log_bytes: usize, page_bytes: usize) -> Result<Self> {
            let slots = page_slots(log_bytes, page_bytes)?;
            let bytes = slots.checked_mul(PAGE_ROW_BYTES).ok_or(Error::Overflow)? as u64;
            let (backing, rows) = mapped_scratch_file(bytes).io()?;
            Ok(Self { _backing: backing, rows, page_bytes: page_bytes as u64, slots: slots as u64, count: 0 })
        }
        fn position(&self, at: u64) -> Result<usize> {
            let slot = page_slot(at, self.page_bytes, self.slots)?;
            usize::try_from(slot * PAGE_ROW_BYTES as u64).map_err(|_| Error::Overflow)
        }
        fn get(&self, at: u64) -> Result<Option<Page>> {
            let pos = self.position(at)?;
            let [meta, storage_at, last, end, next] =
                decode_words(&self.rows[pos..pos + PAGE_ROW_BYTES]).ok_or(Error::InvalidLog)?;
            if meta == 0 {
                return Ok(None);
            }
            if meta & PAGE_PRESENT_BIT == 0 || (meta & !(PAGE_PRESENT_BIT | PAGE_ENDS_BIT)) & u64::from(u16::MAX) != 0 {
                return Err(Error::InvalidLog);
            }
            Ok(Some(Page {
                storage_at: storage_at as usize,
                last,
                end,
                next: next as usize,
                count: (meta >> PAGE_COUNT_SHIFT) as u16,
                position: (meta >> PAGE_POSITION_SHIFT) as u16,
                ends: meta & PAGE_ENDS_BIT != 0,
            }))
        }
        fn insert(&mut self, at: u64, page: Page) -> Result<()> {
            let pos = self.position(at)?;
            let row = &mut self.rows[pos..pos + PAGE_ROW_BYTES];
            if decode_words::<1>(row).unwrap()[0] == 0 {
                self.count += 1;
            }
            let meta = PAGE_PRESENT_BIT
                | if page.ends { PAGE_ENDS_BIT } else { 0 }
                | (u64::from(page.count) << PAGE_COUNT_SHIFT)
                | (u64::from(page.position) << PAGE_POSITION_SHIFT);
            let words = [meta, page.storage_at as u64, page.last, page.end, page.next as u64];
            row.copy_from_slice(words.map(u64::to_le_bytes).as_flattened());
            Ok(())
        }
        fn len(&self) -> usize {
            self.count
        }
    }
    struct Reader<'a> {
        restart: RestartPage,
        pages: PageIndex,
        first: u64,
        log: &'a [u8],
    }
    struct PageSpan {
        first: u64,
        count: u64,
        page_bytes: u64,
        log_first: u64,
        log_end: u64,
    }
    impl PageSpan {
        fn positions(&self) -> impl Iterator<Item = u64> + '_ {
            (0..self.count).map(|number| {
                let at = self.first + number * self.page_bytes;
                if at < self.log_end {
                    at
                } else {
                    self.log_first + at - self.log_end
                }
            })
        }
        fn contains(&self, at: u64) -> bool {
            if at < self.log_first || at >= self.log_end || at % self.page_bytes != 0 {
                return false;
            }
            let distance =
                if at >= self.first { at - self.first } else { self.log_end - self.first + at - self.log_first };
            distance / self.page_bytes < self.count
        }
    }
    impl Reader<'_> {
        fn bytes(&self, page: &Page) -> &[u8] {
            let at = page.storage_at;
            &self.log[at..at + self.restart.log_page_bytes as usize]
        }
        fn offset(&self, lsn: u64) -> Result<u64> {
            let at = lsn_stream_offset(lsn, self.restart.sequence_bits, self.restart.log_bytes)?;
            if at < self.first
                || at % u64::from(self.restart.log_page_bytes) < u64::from(self.restart.record_data_offset)
            {
                return Err(Error::InvalidLog);
            }
            Ok(at)
        }
        fn next_page(&self, at: u64) -> u64 {
            let next = at + u64::from(self.restart.log_page_bytes);
            if next == self.restart.log_bytes {
                self.first
            } else {
                next
            }
        }
        fn group(&self, at: u64) -> Result<()> {
            let p = self.pages.get(at)?.ok_or(Error::InvalidLog)?;
            let size = u64::from(self.restart.log_page_bytes);
            if usize::from(p.count) > self.pages.len() {
                return Err(Error::InvalidLog);
            }
            let mut first = at;
            for _ in FIRST_GROUP_POSITION..p.position {
                first = if first == self.first { self.restart.log_bytes - size } else { first - size };
            }
            let mut cursor = first;
            let mut last = 0;
            for position in FIRST_GROUP_POSITION..=p.count {
                let page = self.pages.get(cursor)?.ok_or(Error::InvalidLog)?;
                if page.count != p.count || page.position != position || (page.ends && page.last < last) {
                    return Err(Error::InvalidLog);
                }
                last = last.max(page.last);
                cursor = self.next_page(cursor);
            }
            Ok(())
        }
        fn record(&self, lsn: u64) -> Result<(memmap2::Mmap, u64, PageSpan)> {
            let size = u64::from(self.restart.log_page_bytes);
            let offset = self.offset(lsn)?;
            let mut at = offset / size * size;
            let mut cursor = (offset % size) as usize;
            let first = self.pages.get(at)?.ok_or(Error::InvalidLog)?;
            let first_bytes = self.bytes(&first);
            let total = LfsRecord::peek_total_bytes(first_bytes.get(cursor..).ok_or(Error::InvalidLog)?)?;
            if total as u64 > self.restart.log_bytes - self.first {
                return Err(Error::InvalidLog);
            }
            let spanning = total > first_bytes.len() - cursor;
            let mut spool = super::checker::consistency::scratch_file().io()?;
            let mut written = 0_usize;
            let mut count = 0;
            let first_page = at;
            let active_pages = (self.restart.log_bytes - self.first) / size;
            loop {
                count += 1;
                if count > active_pages {
                    return Err(Error::InvalidLog);
                }
                self.group(at)?;
                let page = self.pages.get(at)?.ok_or(Error::InvalidLog)?;
                if page.ends && page.last < lsn {
                    return Err(Error::InvalidLog);
                }
                let bytes = self.bytes(&page);
                let take = (total - written).min(bytes.len() - cursor);
                spool.write_all(&bytes[cursor..cursor + take]).io()?;
                written += take;
                cursor += take;
                if written == total {
                    cursor = (cursor + lfs::ALIGNMENT - 1) & !(lfs::ALIGNMENT - 1);
                    if !page.ends || page.end < lsn || cursor > page.next {
                        return Err(Error::InvalidLog);
                    }
                    break;
                }
                at = self.next_page(at);
                cursor = usize::from(self.restart.record_data_offset);
            }
            let raw = unsafe { memmap2::MmapOptions::new().len(total).map(&spool).io()? };
            let record = LfsRecord::parse(&raw)?;
            let client = self.restart.client.ok_or(Error::InvalidLog)?;
            if record.this_lsn != lsn
                || record.multi_page != spanning
                || record.client_index != client.index
                || record.client_sequence != client.sequence
            {
                return Err(Error::InvalidLog);
            }
            let page = self.pages.get(at)?.ok_or(Error::InvalidLog)?;
            let bits = u64::BITS - self.restart.sequence_bits;
            // Windows starts a record wherever its header fits, including exactly
            // at next_record_offset when that record spans into the next page;
            // the page's last LSN then covers it. Our writer instead moves such
            // records to a fresh page, which next_record_offset alone describes.
            let here = at + cursor as u64;
            // A record that ran past the end of the file ends in the first
            // pages, in the next generation: so does the position after it.
            let here_generation = (lsn >> bits) + u64::from(here <= offset);
            let here_lsn = (here_generation << bits) | (here / lfs::LSN_OFFSET_UNIT_BYTES);
            let fits = self.bytes(&page).len() - cursor >= lfs::HEADER_BYTES;
            let next_offset = if fits && (cursor < page.next || here_lsn <= page.last) {
                here
            } else {
                self.next_page(at) + u64::from(self.restart.record_data_offset)
            };
            let generation = (lsn >> bits) + u64::from(next_offset <= offset);
            if generation >= 1_u64 << self.restart.sequence_bits {
                return Err(Error::Overflow);
            }
            Ok((
                raw,
                (generation << bits) | (next_offset / lfs::LSN_OFFSET_UNIT_BYTES),
                PageSpan {
                    first: first_page,
                    count,
                    page_bytes: size,
                    log_first: self.first,
                    log_end: self.restart.log_bytes,
                },
            ))
        }
    }
    fn parse_page(
        raw: &mut [u8],
        storage_at: usize,
        restart: RestartPage,
        sector: u16,
        tail: bool,
    ) -> Result<(u64, Page)> {
        let p = RecordPage::parse(raw, sector, restart.record_data_offset)?;
        let target =
            if restart.major_version == page_layout::VERSION_LEGACY { p.last_lsn } else { u64::from(p.file_offset) };
        let mut last = p.last_lsn;
        if tail && restart.major_version == page_layout::VERSION_LEGACY {
            last = p.last_end_lsn;
        }
        let result = (
            target,
            Page {
                last,
                end: p.last_end_lsn,
                next: p.next_record_offset(),
                count: p.page_count,
                position: p.page_position,
                ends: p.ends_record,
                storage_at,
            },
        );
        Ok(result)
    }

    pub fn open_entry(bytes: &[u8], version: u32) -> Result<OpenAttribute> {
        let (kind, reference, index_bytes) = match (version, bytes.len()) {
            (OPEN_ENTRY_VERSION_CURRENT, OPEN_ENTRY_CURRENT_BYTES) => (
                u32_at(bytes, OPEN_CURRENT_KIND_OFFSET)?,
                u64_at(bytes, OPEN_CURRENT_REFERENCE_OFFSET)?,
                u32_at(bytes, OPEN_CURRENT_INDEX_OFFSET)?,
            ),
            (OPEN_ENTRY_VERSION_LEGACY, OPEN_ENTRY_LEGACY_BYTES) => (
                u32_at(bytes, OPEN_LEGACY_KIND_OFFSET)?,
                u64_at(bytes, OPEN_LEGACY_REFERENCE_OFFSET)?,
                u32_at(bytes, OPEN_LEGACY_INDEX_OFFSET)?,
            ),
            _ => return Err(Error::Unsupported),
        };
        if u32_at(bytes, OPEN_ENTRY_ALLOCATED_OFFSET)? != u32::MAX
            || kind < ATTRIBUTE_TYPE_ALIGNMENT
            || kind % ATTRIBUTE_TYPE_ALIGNMENT != 0
            || ntfs_rs::mft::reference_sequence(reference) == 0
        {
            return Err(Error::InvalidLog);
        }
        Ok(OpenAttribute { reference, kind, index_bytes, name: Vec::new() })
    }

    pub fn discover(log: &mut [u8], sector: u16) -> Result<History> {
        // Recover the geometry from a valid secondary copy if the primary header
        // itself was torn. A candidate must reside at its declared system-page size.
        let system = match RestartPage::peek_system_page_bytes(log) {
            Ok(n) => n as usize,
            Err(_) => {
                let mut found = None;
                for size in RESTART_PAGE_SIZES {
                    let Some(bytes) = log.get(size..size * RESTART_COPY_COUNT as usize) else {
                        continue;
                    };
                    if let Ok(r) = RestartPage::parse(&mut bytes.to_vec(), sector) {
                        if r.system_page_bytes as usize == size {
                            if found.replace(size).is_some() {
                                return Err(Error::InvalidLog);
                            }
                        }
                    }
                }
                found.ok_or(Error::InvalidLog)?
            }
        };
        if log.len() < system * RESTART_COPY_COUNT as usize {
            return Err(Error::InvalidLog);
        }
        let a = RestartPage::parse(&mut log[..system].to_vec(), sector);
        let b = RestartPage::parse(&mut log[system..system * RESTART_COPY_COUNT as usize].to_vec(), sector);
        let (restart, template) = match (a, b) {
            (Ok(a), Ok(b)) => {
                if (
                    a.system_page_bytes,
                    a.log_page_bytes,
                    a.major_version,
                    a.minor_version,
                    a.sequence_bits,
                    a.log_bytes,
                ) != (
                    b.system_page_bytes,
                    b.log_page_bytes,
                    b.major_version,
                    b.minor_version,
                    b.sequence_bits,
                    b.log_bytes,
                ) {
                    return Err(Error::InvalidLog);
                }
                if a.current_lsn == b.current_lsn && !a.same_checkpoint(b) {
                    return Err(Error::InvalidLog);
                }
                // A flag-only transition cannot make the surviving dirty copy clean.
                if a.current_lsn > b.current_lsn
                    || (a.current_lsn == b.current_lsn && (!a.clean_shutdown || b.clean_shutdown))
                {
                    (a, log[..system].to_vec())
                } else {
                    (b, log[system..system * RESTART_COPY_COUNT as usize].to_vec())
                }
            }
            (Ok(a), Err(_)) => (a, log[..system].to_vec()),
            (Err(_), Ok(b)) => (b, log[system..system * RESTART_COPY_COUNT as usize].to_vec()),
            _ => return Err(Error::InvalidLog),
        };
        if !matches!(
            (restart.major_version, restart.minor_version),
            (page_layout::VERSION_LEGACY, page_layout::MINOR_LEGACY)
                | (page_layout::VERSION_CURRENT, page_layout::MINOR_CURRENT)
        ) || restart.chkdsk_marker
            || restart.log_bytes != log.len() as u64
        {
            return Err(Error::Unsupported);
        }
        let size = restart.log_page_bytes as usize;
        let first = (if restart.major_version == page_layout::VERSION_LEGACY {
            page_layout::LEGACY_FIRST_RECORD_PAGE
        } else {
            page_layout::CURRENT_FIRST_RECORD_PAGE
        }) * size;
        if system != size || first >= log.len() {
            return Err(Error::Unsupported);
        }
        let client = restart.client.ok_or(Error::InvalidLog)?;
        if client.oldest_lsn == lfs::NO_LSN
            || client.oldest_lsn > client.restart_lsn
            || client.restart_lsn > restart.current_lsn
        {
            return Err(Error::InvalidLog);
        }
        let bits = u64::BITS - restart.sequence_bits;
        let oldest_generation = client.oldest_lsn >> bits;
        let current_generation = restart.current_lsn >> bits;
        if current_generation.saturating_sub(oldest_generation) > MAX_HISTORY_GENERATION_DISTANCE {
            return Err(Error::InvalidLog);
        }
        let mut pages = PageIndex::new(log.len(), size)?;
        for at in (first..log.len()).step_by(size) {
            if let Ok((_, page)) = parse_page(&mut log[at..at + size], at, restart, sector, false) {
                pages.insert(at as u64, page)?;
            }
        }
        let mut tail_pages = 0;
        for at in (system * RESTART_COPY_COUNT as usize..first).step_by(size) {
            let Ok((target, page)) = parse_page(&mut log[at..at + size], at, restart, sector, true) else {
                continue;
            };
            if page.last.max(page.end) < client.oldest_lsn {
                continue;
            }
            if target < first as u64 || target % size as u64 != 0 || target + size as u64 > log.len() as u64 {
                return Err(Error::InvalidLog);
            }
            let replace = match pages.get(target)? {
                None => true,
                Some(old) => {
                    let rank = (page.last, page.end, page.next);
                    let old_rank = (old.last, old.end, old.next);
                    if rank == old_rank {
                        // USA sequence arrays may differ; compare actual record bytes.
                        let begin = usize::from(restart.record_data_offset);
                        let end = if page.ends { page.next } else { size };
                        if log[page.storage_at + begin..page.storage_at + end]
                            != log[old.storage_at + begin..old.storage_at + end]
                        {
                            return Err(Error::InvalidLog);
                        }
                    }
                    rank > old_rank
                }
            };
            if replace {
                pages.insert(target, page)?;
                tail_pages += 1;
            }
        }
        let reader = Reader { restart, pages, first: first as u64, log };
        let (cp_raw, _, _) = reader.record(client.restart_lsn)?;
        let cp_record = LfsRecord::parse(&cp_raw)?;
        if cp_record.record_type != lfs::CHECKPOINT_RECORD {
            return Err(Error::InvalidLog);
        }
        let cp = NtfsCheckpoint::parse(cp_record.payload())?;
        let mut opens = OpenAttributeStore::new()?;
        let mut transactions = TransactionSeedStore::new()?;
        let mut dirty = RecordStore::new().io()?;
        let mut occupied_pages = PageBits::new(log.len(), size)?;
        let mut named_slots = BTreeSet::new();
        for (lsn, length, code) in [
            (cp.open_attributes_lsn, cp.open_attributes_bytes, operation::OPEN_ATTRIBUTE_TABLE_DUMP),
            (cp.attribute_names_lsn, cp.attribute_names_bytes, operation::ATTRIBUTE_NAMES_DUMP),
            (cp.dirty_pages_lsn, cp.dirty_pages_bytes, operation::DIRTY_PAGE_TABLE_DUMP),
            (cp.transactions_lsn, cp.transactions_bytes, operation::TRANSACTION_TABLE_DUMP),
        ] {
            if lsn == lfs::NO_LSN {
                continue;
            }
            if lsn > client.restart_lsn || lsn < client.oldest_lsn {
                return Err(Error::InvalidLog);
            }
            let (raw, _, pages) = reader.record(lsn)?;
            for at in pages.positions() {
                occupied_pages.insert(at)?;
            }
            let op = LfsRecord::parse(&raw)?.ntfs_operation()?;
            if op.redo_code != code || op.redo.len() != length as usize {
                return Err(Error::InvalidLog);
            }
            if code == operation::ATTRIBUTE_NAMES_DUMP {
                let mut at = 0;
                while at < op.redo.len() {
                    let id = u16_at(op.redo, at)?;
                    let n = usize::from(u16_at(op.redo, at + ATTRIBUTE_NAME_LENGTH_OFFSET)?);
                    if id == 0 && n == 0 {
                        if op.redo[at..].iter().any(|&b| b != 0) {
                            return Err(Error::InvalidLog);
                        }
                        break;
                    }
                    if n % CODE_UNIT_BYTES != 0
                        || at + ATTRIBUTE_NAME_FIXED_BYTES + n > op.redo.len()
                        || op.redo[at + ATTRIBUTE_NAME_HEADER_BYTES + n..at + ATTRIBUTE_NAME_FIXED_BYTES + n]
                            != [0; ATTRIBUTE_NAME_TRAILER_BYTES]
                        || !named_slots.insert(id)
                    {
                        return Err(Error::InvalidLog);
                    }
                    let mut target = opens.get(id)?.ok_or(Error::InvalidLog)?;
                    if !target.name.is_empty() {
                        return Err(Error::InvalidLog);
                    }
                    target.name =
                        op.redo[at + ATTRIBUTE_NAME_HEADER_BYTES..at + ATTRIBUTE_NAME_HEADER_BYTES + n].to_vec();
                    opens.insert(id, target)?;
                    at += ATTRIBUTE_NAME_FIXED_BYTES + n;
                }
            } else {
                RestartTable::parse(op.redo)?.visit_slots(|id, entry| {
                    match code {
                        operation::OPEN_ATTRIBUTE_TABLE_DUMP => {
                            opens.insert(
                                u16::try_from(id).map_err(|_| Error::Overflow)?,
                                open_entry(entry, cp.major_version)?,
                            )?;
                        }
                        operation::TRANSACTION_TABLE_DUMP => {
                            if entry.len() != TRANSACTION_ENTRY_BYTES
                                || !matches!(entry[SEED_STATE_OFFSET], TRANSACTION_ACTIVE..=TRANSACTION_COMMITTED)
                            {
                                return Err(Error::InvalidLog);
                            }
                            let seed = TransactionSeed {
                                state: entry[SEED_STATE_OFFSET],
                                first: u64_at(entry, SEED_FIRST_OFFSET)?,
                                previous: u64_at(entry, SEED_PREVIOUS_OFFSET)?,
                                undo: u64_at(entry, SEED_UNDO_OFFSET)?,
                            };
                            if seed.first > seed.previous
                                || seed.previous > client.restart_lsn
                                || seed.undo > seed.previous
                            {
                                return Err(Error::InvalidLog);
                            }
                            transactions.insert(id, seed)?;
                        }
                        operation::DIRTY_PAGE_TABLE_DUMP => {
                            let n = u32_at(entry, DIRTY_ENTRY_COUNT_OFFSET)? as usize;
                            let off = if cp.major_version == OPEN_ENTRY_VERSION_LEGACY {
                                DIRTY_ENTRY_LEGACY_VCN_OFFSET
                            } else {
                                DIRTY_ENTRY_CURRENT_VCN_OFFSET
                            };
                            if n == 0 || off + DIRTY_ENTRY_LCN_OFFSET + n * WORD_BYTES > entry.len() {
                                return Err(Error::InvalidLog);
                            }
                            let target = u16::try_from(u32_at(entry, DIRTY_ENTRY_TARGET_OFFSET)?)
                                .map_err(|_| Error::InvalidLog)?;
                            let page = DirtyPage {
                                target,
                                bytes: u32_at(entry, DIRTY_ENTRY_BYTES_OFFSET)?,
                                vcn: u64_at(entry, off)?,
                                oldest: u64_at(entry, off + WORD_BYTES)?,
                                lcns: (0..n)
                                    .map(|i| u64_at(entry, off + DIRTY_ENTRY_LCN_OFFSET + i * WORD_BYTES))
                                    .collect::<Result<Vec<_>>>()?,
                            };
                            if opens.get(target)?.is_none()
                                || page.oldest < client.oldest_lsn
                                || page.oldest > client.restart_lsn
                                || page.bytes == 0
                            {
                                return Err(Error::InvalidLog);
                            }
                            dirty.push(&page.encode()).io()?;
                        }
                        _ => return Err(Error::InvalidLog),
                    }
                    Ok(())
                })?;
            }
        }
        let mut records = RecordStore::new().io()?;
        let mut lsn = client.oldest_lsn;
        let mut last = 0;
        let mut saw_restart = false;
        let mut end_page = 0;
        let mut history_bytes = 0usize;
        loop {
            if last != 0 && lsn <= last {
                return Err(Error::InvalidLog);
            }
            let result = reader.record(lsn);
            let (raw, next, pages) = match result {
                Ok(r) => r,
                Err(e) => {
                    if last < restart.current_lsn {
                        return Err(e);
                    }
                    break;
                }
            };
            let r = LfsRecord::parse(&raw)?;
            if r.this_lsn <= last
                || (r.this_lsn >> bits).saturating_sub(oldest_generation) > MAX_HISTORY_GENERATION_DISTANCE
            {
                return Err(Error::InvalidLog);
            }
            // Unpublished checkpoint is not adopted as a new authoritative restart.
            if lsn > restart.current_lsn && r.record_type == lfs::CHECKPOINT_RECORD {
                break;
            }
            for at in pages.positions() {
                occupied_pages.insert(at)?;
            }
            end_page = if next & ((1_u64 << (u64::BITS - restart.sequence_bits)) - 1)
                == (reader.first + u64::from(restart.record_data_offset)) / lfs::LSN_OFFSET_UNIT_BYTES
            {
                restart.log_bytes - size as u64
            } else {
                let next_at = reader.offset(next)?;
                if next_at % size as u64 == u64::from(restart.record_data_offset) {
                    next_at / size as u64 * size as u64 - size as u64
                } else {
                    next_at / size as u64 * size as u64
                }
            };
            history_bytes = history_bytes.checked_add(raw.len()).ok_or(Error::Overflow)?;
            if history_bytes > log.len() - first {
                return Err(Error::InvalidLog);
            }
            last = lsn;
            saw_restart |= lsn == client.restart_lsn;
            records.push(&raw).io()?;
            lsn = next;
        }
        if last < restart.current_lsn || !saw_restart {
            return Err(Error::InvalidLog);
        }
        // A hole before a newer valid page is not an end-of-log proof. Only the
        // immediately following independent, unpublished empty checkpoint can be
        // ignored. Never discard an unseen durable commit after a damaged page.
        let mut discarded_pages = PageBits::new(log.len(), size)?;
        for slot in 0..reader.pages.slots {
            let at = slot * size as u64;
            let Some(p) = reader.pages.get(at)? else {
                continue;
            };
            if p.end.max(p.last) <= last || occupied_pages.contains(at)? {
                continue;
            }
            let pending = reader.record(lsn).ok().and_then(|(raw, _, pages)| {
                let r = LfsRecord::parse(&raw).ok()?;
                if r.record_type != lfs::CHECKPOINT_RECORD
                    || r.transaction_id != lfs::NO_TRANSACTION_ID
                    || r.previous_lsn != lfs::NO_LSN
                    || r.undo_next_lsn != lfs::NO_LSN
                    || !pages.contains(at)
                {
                    return None;
                }
                let c = NtfsCheckpoint::parse(r.payload()).ok()?;
                if c.open_attributes_lsn != lfs::NO_LSN
                    || c.attribute_names_lsn != lfs::NO_LSN
                    || c.dirty_pages_lsn != lfs::NO_LSN
                    || c.transactions_lsn != lfs::NO_LSN
                {
                    return None;
                }
                Some(())
            });
            if pending.is_none() {
                // Writes after the published head may be an incomplete, reordered
                // loser tail. No target may depend on an unflushed log record.
                // Permit only update/open records here: a commit, compensation,
                // checkpoint or unknown operation beyond a hole is still fatal.
                if p.last <= restart.current_lsn {
                    return Err(Error::InvalidLog);
                }
                if p.count > FIRST_GROUP_POSITION {
                    let first = reader.offset(p.last)? / size as u64 * size as u64;
                    if let Some(head) = reader.pages.get(first)?.filter(|head| head.last == p.last) {
                        let raw = &reader.bytes(&head)[usize::from(restart.record_data_offset)..];
                        let total = LfsRecord::peek_total_bytes(raw)?;
                        // Even if a transfer is incomplete, its surviving first
                        // sector identifies a full-image update, never a commit.
                        if total <= size - usize::from(restart.record_data_offset)
                            || u64_at(raw, lfs::THIS_LSN_OFFSET)? != p.last
                            || u32_at(raw, lfs::TYPE_OFFSET)? != lfs::UPDATE_RECORD
                            || u16_at(raw, lfs::FLAGS_OFFSET)? & lfs::MULTI_PAGE == 0
                            || u16_at(raw, lfs::CLIENT_SEQUENCE_OFFSET)? != client.sequence
                            || u16_at(raw, lfs::CLIENT_INDEX_OFFSET)? != client.index
                            || !matches!(
                                u16_at(raw, lfs::HEADER_BYTES + operation::REDO_CODE_OFFSET)?,
                                operation::INITIALIZE_FILE_RECORD | operation::UPDATE_NONRESIDENT_VALUE
                            )
                            || u16_at(raw, lfs::HEADER_BYTES + operation::UNDO_CODE_OFFSET)? == operation::COMPENSATION
                        {
                            return Err(Error::InvalidLog);
                        }
                    } else if p.position == FIRST_GROUP_POSITION {
                        return Err(Error::InvalidLog);
                    }
                    discarded_pages.insert(at)?;
                    continue;
                }
                let mut cursor = usize::from(restart.record_data_offset);
                while cursor < p.next {
                    let r = LfsRecord::parse(&reader.bytes(&p)[cursor..])?;
                    let op = r.ntfs_operation()?;
                    if r.this_lsn <= restart.current_lsn
                        || r.record_type != lfs::UPDATE_RECORD
                        || r.client_index != client.index
                        || r.client_sequence != client.sequence
                        || !(super::transactions::metadata(op.redo_code)
                            || matches!(
                                op.redo_code,
                                operation::OPEN_NONRESIDENT_ATTRIBUTE | operation::DELETE_DIRTY_CLUSTERS
                            ))
                        || op.undo_code == operation::COMPENSATION
                    {
                        return Err(Error::InvalidLog);
                    }
                    cursor += (r.raw().len() + lfs::ALIGNMENT - 1) & !(lfs::ALIGNMENT - 1);
                }
                discarded_pages.insert(at)?;
            }
        }
        let mut restart = restart;
        restart.current_lsn = last;
        Ok(History {
            records,
            restart,
            template,
            opens,
            transactions,
            dirty,
            tail_pages,
            checkpoint_lsn: client.restart_lsn,
            occupied_pages,
            discarded_pages,
            end_page,
        })
    }
}

pub(crate) mod transactions {
    use super::CoreIo;

    use super::checker::consistency::{inventory_find, inventory_write, scratch_file};
    use super::log::TransactionSeedStore;
    use super::storage::{decode_words, RecordStore, WordArray, WORD_BYTES};
    use ntfs_rs::logfile::LfsRecord;
    use ntfs_rs::{Error, Result};
    use std::io::{Seek, SeekFrom};

    use super::log::{TRANSACTION_ACTIVE, TRANSACTION_COMMITTED, TRANSACTION_ENTRY_BYTES, TRANSACTION_PREPARED};
    use ntfs_rs::logfile::{lfs_layout as lfs, log_operation as operation};
    const OWNER_EPOCH_WORD: usize = 1;
    const RECORD_INDEX_WORD: usize = 1;
    const ACTIVE_LIVE_WORD: usize = 0;
    const ACTIVE_SEEDED_WORD: usize = 1;
    const UNDO_HEAP_WORDS: usize = 2;
    const TX_ROW_WORDS: usize = 4;
    const TX_ROW_BYTES: usize = TX_ROW_WORDS * WORD_BYTES;
    const TRANSACTION_TABLE_HEADER_BYTES: u32 = 24;
    const TRANSACTION_SLOT_WORDS: usize = 2;

    // Transaction IDs are native restart-table slot numbers. Sparse direct slots
    // retain only biased epoch numbers, with zero representing absence.
    struct ActiveIds(WordArray<TRANSACTION_SLOT_WORDS>);
    impl ActiveIds {
        fn new() -> Result<Self> {
            Ok(Self(WordArray::new().io()?))
        }
        fn live(&self, id: u32) -> Result<Option<usize>> {
            self.0.get_biased(u64::from(id), ACTIVE_LIVE_WORD).io()
        }
        fn seeded(&self, id: u32) -> Result<Option<usize>> {
            self.0.get_biased(u64::from(id), ACTIVE_SEEDED_WORD).io()
        }
        fn set_live(&self, id: u32, epoch: Option<usize>) -> Result<()> {
            self.0.set_biased(u64::from(id), ACTIVE_LIVE_WORD, epoch).io()
        }
        fn set_seeded(&self, id: u32, epoch: usize) -> Result<()> {
            self.0.set_biased(u64::from(id), ACTIVE_SEEDED_WORD, Some(epoch)).io()
        }
    }

    // Max-heap of unfinished undo-chain heads. A heap level holds only two
    // fixed-width words, even when many transactions are simultaneously active.
    struct UndoHeap {
        rows: WordArray<UNDO_HEAP_WORDS>,
        len: u64,
    }
    impl UndoHeap {
        fn new() -> Result<Self> {
            Ok(Self { rows: WordArray::new().io()?, len: 0 })
        }
        fn get(&self, index: u64) -> Result<(u64, u64)> {
            if index >= self.len {
                return Err(Error::InvalidLog);
            }
            let [lsn, epoch] = self.rows.read(index).io()?;
            Ok((lsn, epoch))
        }
        fn set(&self, index: u64, entry: (u64, u64)) -> Result<()> {
            self.rows.write(index, [entry.0, entry.1]).io()
        }
        fn push(&mut self, entry: (u64, usize)) -> Result<()> {
            let entry = (entry.0, entry.1 as u64);
            let mut child = self.len;
            self.len += 1;
            while child > 0 {
                let parent = (child - 1) / 2;
                let value = self.get(parent)?;
                if value >= entry {
                    break;
                }
                self.set(child, value)?;
                child = parent;
            }
            self.set(child, entry)
        }
        fn pop(&mut self) -> Result<Option<(u64, usize)>> {
            if self.len == 0 {
                return Ok(None);
            }
            let top = self.get(0)?;
            let tail = self.get(self.len - 1)?;
            self.len -= 1;
            if self.len > 0 {
                let mut parent = 0;
                while parent < self.len / 2 {
                    let left = parent * 2 + 1;
                    let right = left + 1;
                    let child = if right < self.len && self.get(right)? > self.get(left)? { right } else { left };
                    let value = self.get(child)?;
                    if value <= tail {
                        break;
                    }
                    self.set(parent, value)?;
                    parent = child;
                }
                self.set(parent, tail)?;
            }
            Ok(Some((top.0, top.1 as usize)))
        }
    }

    #[derive(Clone, Debug)]
    struct Tx {
        first: u64,
        previous: u64,
        undo: u64,
        state: u8,
        closed: bool,
    }
    impl Tx {
        // Prepared NTFS log transactions retain redo during recovery. Only an
        // active transaction contributes an undo chain.
        fn retains_redo(&self) -> bool {
            matches!(self.state, TRANSACTION_PREPARED | TRANSACTION_COMMITTED)
        }

        fn encode(&self) -> [u8; TX_ROW_BYTES] {
            let meta = u64::from(self.state) | (u64::from(self.closed) << u8::BITS);
            let words = [self.first, self.previous, self.undo, meta];
            let mut row = [0; TX_ROW_BYTES];
            row.copy_from_slice(words.map(u64::to_le_bytes).as_flattened());
            row
        }
        fn decode(row: &[u8]) -> Result<Self> {
            if row.len() != TX_ROW_BYTES {
                return Err(Error::InvalidLog);
            }
            let [first, previous, undo, meta] = decode_words(row).ok_or(Error::InvalidLog)?;
            let closed_bits = meta >> u8::BITS;
            if closed_bits > 1 {
                return Err(Error::InvalidLog);
            }
            Ok(Self { first, previous, undo, state: meta as u8, closed: closed_bits != 0 })
        }
    }
    pub struct Schedule {
        pub redo: RecordStore,
        pub undo: RecordStore,
        pub epochs: usize,
        pub compensated: usize,
        pub committed: RecordStore,
    }
    pub fn metadata(code: u16) -> bool {
        matches!(code, operation::INITIALIZE_FILE_RECORD..=operation::UPDATE_MAPPING_PAIRS | operation::SET_NEW_ATTRIBUTE_SIZES..=operation::CLEAR_BITMAP_BITS | operation::UPDATE_RECORD_DATA_ROOT..=operation::ZERO_FILE_RECORD_TAIL)
    }

    pub fn analyze(raw: &RecordStore, checkpoint: u64, seeds: &TransactionSeedStore) -> Result<Schedule> {
        let mut index = scratch_file().io()?;
        let mut last_index_lsn = 0;
        for i in 0..raw.len() {
            let bytes = raw.view(i).io()?;
            let r = LfsRecord::parse(&bytes)?;
            if r.this_lsn <= last_index_lsn {
                return Err(Error::InvalidLog);
            }
            last_index_lsn = r.this_lsn;
            inventory_write(&mut index, [r.this_lsn, i as u64, 0, 0]).io()?;
        }
        let active = ActiveIds::new()?;
        let mut txs = RecordStore::new().io()?;
        seeds.for_each(|id, s| {
            if inventory_find(&mut index, s.first).io()?.is_none() {
                let epoch = txs.len();
                active.set_live(id, Some(epoch))?;
                active.set_seeded(id, epoch)?;
                txs.push(
                    &Tx { first: s.first, previous: s.previous, undo: s.undo, state: s.state, closed: false }.encode(),
                )
                .io()?;
            }
            Ok(())
        })?;
        let mut owner = scratch_file().io()?;
        let mut redo = RecordStore::new().io()?;
        let mut finished = std::collections::BTreeSet::new();
        let mut compensated = 0;
        let mut prior = 0;
        for i in 0..raw.len() {
            let bytes = raw.view(i).io()?;
            let r = LfsRecord::parse(&bytes)?;
            if r.this_lsn <= prior {
                return Err(Error::InvalidLog);
            }
            prior = r.this_lsn;
            if r.record_type == lfs::CHECKPOINT_RECORD {
                continue;
            }
            let op = r.ntfs_operation()?;
            if matches!(op.redo_code, operation::OPEN_ATTRIBUTE_TABLE_DUMP..=operation::TRANSACTION_TABLE_DUMP)
                && r.transaction_id == lfs::NO_TRANSACTION_ID
            {
                continue;
            }
            if r.transaction_id < TRANSACTION_TABLE_HEADER_BYTES
                || (r.transaction_id - TRANSACTION_TABLE_HEADER_BYTES) % TRANSACTION_ENTRY_BYTES as u32 != 0
            {
                return Err(Error::InvalidLog);
            }
            if let Some(epoch) = active.seeded(r.transaction_id)?.filter(|_| r.this_lsn <= checkpoint) {
                if r.this_lsn < Tx::decode(&txs.get(epoch).io()?)?.first {
                    return Err(Error::InvalidLog);
                }
                owner.seek(SeekFrom::End(0)).io()?;
                inventory_write(&mut owner, [r.this_lsn, epoch as u64, 0, 0]).io()?;
                if metadata(op.redo_code) {
                    redo.push(&(i as u64).to_le_bytes()).io()?;
                }
                continue;
            }
            // A transaction that finished before the checkpoint is absent from
            // its transaction table, and its earlier records precede the log
            // window. Its changes are committed intent: redo them where pages
            // are still dirty, never undo. A fresh transaction reusing the slot
            // starts with no previous LSN and is analysed normally.
            if r.previous_lsn == lfs::NO_LSN {
                finished.remove(&r.transaction_id);
            } else if r.this_lsn < checkpoint
                && active.live(r.transaction_id)?.is_none()
                && (finished.contains(&r.transaction_id) || inventory_find(&mut index, r.previous_lsn).io()?.is_none())
            {
                finished.insert(r.transaction_id);
                if metadata(op.redo_code) {
                    redo.push(&(i as u64).to_le_bytes()).io()?;
                }
                continue;
            }
            // Windows reuses a transaction slot only after its transaction
            // completed, so a new chain (no previous LSN) in a live slot ends
            // the previous occupant as committed; it is never undone.
            if r.previous_lsn == lfs::NO_LSN {
                if let Some(old) = active.live(r.transaction_id)? {
                    let mut done = Tx::decode(&txs.get(old).io()?)?;
                    done.state = TRANSACTION_COMMITTED;
                    done.closed = true;
                    txs.replace(old, &done.encode()).io()?;
                    active.set_live(r.transaction_id, None)?;
                }
            }
            let epoch = match active.live(r.transaction_id)? {
                Some(epoch) => epoch,
                None => {
                    if r.previous_lsn != lfs::NO_LSN {
                        return Err(Error::InvalidLog);
                    }
                    let epoch = txs.len();
                    active.set_live(r.transaction_id, Some(epoch))?;
                    txs.push(
                        &Tx {
                            first: r.this_lsn,
                            previous: lfs::NO_LSN,
                            undo: lfs::NO_LSN,
                            state: TRANSACTION_ACTIVE,
                            closed: false,
                        }
                        .encode(),
                    )
                    .io()?;
                    epoch
                }
            };
            let mut tx = Tx::decode(&txs.get(epoch).io()?)?;
            if r.previous_lsn != tx.previous
                || tx.closed
                || (tx.state == TRANSACTION_COMMITTED
                    && !matches!(op.redo_code, operation::FORGET_TRANSACTION | operation::DELETE_DIRTY_CLUSTERS))
            {
                return Err(Error::InvalidLog);
            }
            if op.undo_code != operation::COMPENSATION
                && !matches!(
                    op.redo_code,
                    operation::COMPENSATION | operation::END_TOP_LEVEL_ACTION | operation::FORGET_TRANSACTION
                )
                && r.undo_next_lsn != tx.undo
            {
                return Err(Error::InvalidLog);
            }
            if r.undo_next_lsn != lfs::NO_LSN
                && (r.undo_next_lsn >= r.this_lsn
                    || r.undo_next_lsn < tx.first
                    || inventory_find(&mut owner, r.undo_next_lsn).io()?.map(|row| row[OWNER_EPOCH_WORD])
                        != Some(epoch as u64))
            {
                return Err(Error::InvalidLog);
            }
            owner.seek(SeekFrom::End(0)).io()?;
            inventory_write(&mut owner, [r.this_lsn, epoch as u64, 0, 0]).io()?;
            tx.previous = r.this_lsn;
            if op.undo_code == operation::COMPENSATION
                || op.redo_code == operation::COMPENSATION
                || op.redo_code == operation::END_TOP_LEVEL_ACTION
            {
                tx.undo = r.undo_next_lsn;
                compensated += 1;
            } else {
                tx.undo = r.this_lsn;
            }
            match op.redo_code {
                operation::PREPARE_TRANSACTION => {
                    if tx.state != TRANSACTION_ACTIVE {
                        return Err(Error::InvalidLog);
                    }
                    tx.state = TRANSACTION_PREPARED;
                }
                operation::COMMIT_TRANSACTION => tx.state = TRANSACTION_COMMITTED,
                operation::FORGET_TRANSACTION => {
                    if !tx.retains_redo() && r.undo_next_lsn != lfs::NO_LSN {
                        return Err(Error::InvalidLog);
                    }
                    tx.closed = true;
                    active.set_live(r.transaction_id, None)?;
                }
                operation::NOOP
                | operation::COMPENSATION
                | operation::DELETE_DIRTY_CLUSTERS
                | operation::HOT_FIX
                | operation::END_TOP_LEVEL_ACTION
                | operation::OPEN_NONRESIDENT_ATTRIBUTE..=operation::TRANSACTION_TABLE_DUMP => {}
                code if metadata(code) => redo.push(&(i as u64).to_le_bytes()).io()?,
                _ => return Err(Error::Unsupported),
            }
            txs.replace(epoch, &tx.encode()).io()?;
        }
        let mut heap = UndoHeap::new()?;
        for epoch in 0..txs.len() {
            let tx = Tx::decode(&txs.get(epoch).io()?)?;
            if tx.state == TRANSACTION_ACTIVE && !tx.closed && tx.undo != lfs::NO_LSN {
                heap.push((tx.undo, epoch))?;
            }
        }
        let mut undo = RecordStore::new().io()?;
        while let Some((lsn, epoch)) = heap.pop()? {
            // Each epoch contributes one chain. Every next LSN is strictly lower,
            // so a chain cannot cycle; the owner lookup rejects cross-epoch joins.
            if inventory_find(&mut owner, lsn).io()?.map(|row| row[OWNER_EPOCH_WORD]) != Some(epoch as u64) {
                return Err(Error::InvalidLog);
            }
            let i = (inventory_find(&mut index, lsn).io()?.ok_or(Error::InvalidLog)?[RECORD_INDEX_WORD]) as usize;
            let bytes = raw.view(i).io()?;
            let r = LfsRecord::parse(&bytes)?;
            let op = r.ntfs_operation()?;
            if metadata(op.undo_code) {
                undo.push(&(i as u64).to_le_bytes()).io()?;
            }
            let next = r.undo_next_lsn;
            if next != lfs::NO_LSN {
                if next >= lsn {
                    return Err(Error::InvalidLog);
                }
                heap.push((next, epoch))?;
            }
        }
        let mut committed = RecordStore::new().io()?;
        for i in 0..raw.len() {
            let bytes = raw.view(i).io()?;
            let record = LfsRecord::parse(&bytes)?;
            let winner = match inventory_find(&mut owner, record.this_lsn).io()? {
                Some(row) => Tx::decode(&txs.get(row[OWNER_EPOCH_WORD] as usize).io()?)?.retains_redo(),
                None => record.this_lsn < checkpoint,
            };
            committed.push(&[u8::from(winner)]).io()?;
        }
        Ok(Schedule { redo, undo, epochs: txs.len(), compensated, committed })
    }
}

pub(crate) mod dirty {
    use super::log::{DirtyPage, History, OpenAttribute};
    use super::storage::{DiskHashTable, RecordStore, WORD_BYTES};
    use super::transactions;
    use super::CoreIo;
    use ntfs_rs::bytes::u64_at;
    use ntfs_rs::logfile::{LfsRecord, NtfsLogOperation};
    use ntfs_rs::{Error, Result};
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;

    use ntfs_rs::logfile::{lfs_layout as lfs, log_operation as operation};
    const KEY_KIND_OFFSET: usize = WORD_BYTES;
    const KEY_VCN_OFFSET: usize = KEY_KIND_OFFSET + std::mem::size_of::<u32>();
    const KEY_NAME_LENGTH_OFFSET: usize = KEY_VCN_OFFSET + WORD_BYTES;
    const DIRTY_KEY_HEADER_BYTES: usize = KEY_NAME_LENGTH_OFFSET + std::mem::size_of::<u32>();
    const DIRTY_HASH_WORD: usize = 0;
    const DIRTY_KEY_WORD: usize = 1;
    const DIRTY_LCN_WORD: usize = 2;
    const DIRTY_OLDEST_WORD: usize = 3;
    const DIRTY_OCCUPIED_WORD: usize = 4;
    const DIRTY_EMPTY: u64 = 0;
    const CLUSTER_RANGE_START_OFFSET: usize = 0;
    const DIRTY_OCCUPIED: u64 = 1;
    const DIRTY_DISCARDED_LCN: u64 = 0;
    use operation::CLUSTER_RANGE_BYTES;
    const DIRTY_SLOT_WORDS: usize = 5;

    #[derive(Clone, Copy)]
    struct Cell {
        lcn: u64,
        oldest: u64,
    }

    // Private exact-key table. Each collision checks the full stored key. Growth
    // copies fixed-width slots on disk, not an inventory of keys through RAM.
    pub struct DirtyMappings {
        table: DiskHashTable<DIRTY_SLOT_WORDS>,
        keys: RecordStore,
        hasher: RandomState,
    }

    fn key(open: &OpenAttribute, vcn: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(DIRTY_KEY_HEADER_BYTES + open.name.len());
        out.extend_from_slice(&open.reference.to_le_bytes());
        out.extend_from_slice(&open.kind.to_le_bytes());
        out.extend_from_slice(&vcn.to_le_bytes());
        out.extend_from_slice(&(open.name.len() as u32).to_le_bytes());
        out.extend_from_slice(&open.name);
        out
    }
    impl DirtyMappings {
        fn new() -> Result<Self> {
            Ok(Self {
                table: DiskHashTable::new().io()?,
                keys: RecordStore::new().io()?,
                hasher: RandomState::new(),
            })
        }
        fn locate(&self, bytes: &[u8]) -> Result<(u64, Option<(u64, Cell)>)> {
            let hashed = self.hasher.hash_one(bytes);
            let (at, found) = self
                .table
                .probe(
                    hashed,
                    |row| row[DIRTY_OCCUPIED_WORD] == DIRTY_EMPTY,
                    |row| Ok(row[DIRTY_HASH_WORD] == hashed && self.keys.get(row[DIRTY_KEY_WORD] as usize)? == bytes),
                )
                .io()?;
            Ok((at, found.map(|row| (row[DIRTY_KEY_WORD], Cell { lcn: row[DIRTY_LCN_WORD], oldest: row[DIRTY_OLDEST_WORD] }))))
        }
        fn put(&mut self, bytes: &[u8], cell: Cell) -> Result<Option<Cell>> {
            let (mut position, mut found) = self.locate(bytes)?;
            if found.is_none()
                && self
                    .table
                    .maybe_grow(|row| row[DIRTY_OCCUPIED_WORD] == DIRTY_EMPTY, |row| row[DIRTY_HASH_WORD])
                    .io()?
            {
                (position, found) = self.locate(bytes)?;
            }
            let key_index = if let Some((existing, _)) = found {
                existing
            } else {
                let index = self.keys.len() as u64;
                self.keys.push(bytes).io()?;
                self.table.record_insert();
                index
            };
            self.table
                .write_slot(position, [self.hasher.hash_one(bytes), key_index, cell.lcn, cell.oldest, DIRTY_OCCUPIED])
                .io()?;
            Ok(found.map(|(_, old)| old))
        }
        fn get(&self, bytes: &[u8]) -> Result<Option<Cell>> {
            Ok(self.locate(bytes)?.1.map(|(_, cell)| cell))
        }

        pub fn analyze(
            h: &History,
            bound: &RecordStore,
            boot: ntfs_rs::boot::BootSector,
            schedule: &transactions::Schedule,
        ) -> Result<Self> {
            let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
            let mut undo_targets = Self::new()?;
            for step in 0..schedule.undo.len() {
                let i = schedule.undo.index(step).io()?;
                let raw = h.records.view(i).io()?;
                let record = LfsRecord::parse(&raw)?;
                let op = record.ntfs_operation()?;
                let open = OpenAttribute::decode(&bound.get(i).io()?)?;
                for (c, bytes) in op.lcns.chunks_exact(WORD_BYTES).enumerate() {
                    let vcn = op.target_vcn.checked_add(c as u64).ok_or(Error::Overflow)?;
                    undo_targets.put(&key(&open, vcn), Cell { lcn: u64_at(bytes, 0)?, oldest: record.this_lsn })?;
                }
            }
            let mut result = Self::new()?;
            for number in 0..h.dirty.len() {
                let d = DirtyPage::decode(&h.dirty.get(number).io()?)?;
                let open = h.opens.get(d.target)?.ok_or(Error::InvalidLog)?;
                if d.bytes == 0 || d.lcns.is_empty() {
                    return Err(Error::InvalidLog);
                }
                for (i, &lcn) in d.lcns.iter().enumerate() {
                    if lcn >= clusters {
                        return Err(Error::InvalidLog);
                    }
                    let k = key(&open, d.vcn.checked_add(i as u64).ok_or(Error::Overflow)?);
                    if let Some(old) = result.put(&k, Cell { lcn, oldest: d.oldest })? {
                        if old.lcn != lcn || old.oldest != d.oldest {
                            return Err(Error::InvalidLog);
                        }
                    }
                }
            }
            for i in 0..h.records.len() {
                let raw = h.records.view(i).io()?;
                let r = LfsRecord::parse(&raw)?;
                if r.record_type == lfs::CHECKPOINT_RECORD || r.this_lsn <= h.checkpoint_lsn {
                    continue;
                }
                let op = r.ntfs_operation()?;
                match op.redo_code {
                    operation::DELETE_DIRTY_CLUSTERS => {
                        if op.redo.is_empty() || op.redo.len() % CLUSTER_RANGE_BYTES != 0 {
                            return Err(Error::InvalidLog);
                        }
                        for range in op.redo.chunks_exact(CLUSTER_RANGE_BYTES) {
                            let start = u64_at(range, CLUSTER_RANGE_START_OFFSET)?;
                            let count = u64_at(range, WORD_BYTES)?;
                            let end = start.checked_add(count).ok_or(Error::Overflow)?;
                            if count == 0 || end > clusters {
                                return Err(Error::InvalidLog);
                            }
                            if schedule.committed.get(i).io()? != [super::ENCODED_BOOL_TRUE] {
                                continue;
                            }
                            for position in 0..result.table.capacity() {
                                let mut row = result.table.read_slot(position).io()?;
                                if row[DIRTY_OCCUPIED_WORD] != DIRTY_EMPTY
                                    && row[DIRTY_LCN_WORD] >= start
                                    && row[DIRTY_LCN_WORD] < end
                                {
                                    let key = result.keys.get(row[DIRTY_KEY_WORD] as usize).io()?;
                                    if undo_targets.get(&key)?.is_some_and(|cell| cell.oldest < r.this_lsn) {
                                        return Err(Error::Unsupported);
                                    }
                                    row[DIRTY_LCN_WORD] = DIRTY_DISCARDED_LCN;
                                    result.table.write_slot(position, row).io()?;
                                }
                            }
                        }
                    }
                    operation::HOT_FIX => {
                        if op.lcns.len() != WORD_BYTES {
                            return Err(Error::InvalidLog);
                        }
                        let lcn = u64_at(op.lcns, 0)?;
                        if lcn == 0 || lcn >= clusters {
                            return Err(Error::InvalidLog);
                        }
                        let bytes = bound.get(i).io()?;
                        let open = OpenAttribute::decode(&bytes)?;
                        let k = key(&open, op.target_vcn);
                        if let Some(mut cell) = result.get(&k)? {
                            if cell.lcn != DIRTY_DISCARDED_LCN {
                                cell.lcn = lcn;
                                result.put(&k, cell)?;
                            }
                        }
                    }
                    code if transactions::metadata(code) => {
                        let bytes = bound.get(i).io()?;
                        let open = OpenAttribute::decode(&bytes)?;
                        if schedule.committed.get(i).io()? == [super::ENCODED_BOOL_TRUE] {
                            if let Some(change) = super::lifetimes::Transition::from_operation(&open, op, boot)? {
                                result.retire(&change, &mut undo_targets, r.this_lsn)?;
                            }
                        }
                        for (c, raw) in op.lcns.chunks_exact(WORD_BYTES).enumerate() {
                            let lcn = u64_at(raw, 0)?;
                            if lcn == 0 || lcn >= clusters {
                                return Err(Error::InvalidLog);
                            }
                            let k = key(&open, op.target_vcn.checked_add(c as u64).ok_or(Error::Overflow)?);
                            let mut cell = result.get(&k)?.unwrap_or(Cell { lcn, oldest: r.this_lsn });
                            // Operations for one stream cluster must agree on its physical owner.
                            // Only proven lifetime changes, HotFix or deallocation may clear it;
                            // ordinary metadata cannot hide a corrupt logged LCN by remapping it.
                            if cell.lcn != DIRTY_DISCARDED_LCN && cell.lcn != lcn {
                                return Err(Error::InvalidLog);
                            }
                            if cell.lcn == DIRTY_DISCARDED_LCN {
                                cell.oldest = r.this_lsn;
                            }
                            cell.lcn = lcn;
                            result.put(&k, cell)?;
                        }
                    }
                    _ => {}
                }
            }
            Ok(result)
        }

        // A committed removal ends the old mapping lifetime. An active undo
        // chain still needing it makes retirement unsupported, never guessed.
        fn retire(&mut self, change: &super::lifetimes::Transition, undo: &Self, lsn: u64) -> Result<()> {
            for position in 0..self.table.capacity() {
                let mut row = self.table.read_slot(position).io()?;
                if row[DIRTY_OCCUPIED_WORD] == DIRTY_EMPTY || row[DIRTY_LCN_WORD] == DIRTY_DISCARDED_LCN {
                    continue;
                }
                let key = self.keys.get(row[DIRTY_KEY_WORD] as usize).io()?;
                if change.retires(
                    u64_at(&key, 0)?,
                    ntfs_rs::bytes::u32_at(&key, KEY_KIND_OFFSET)?,
                    &key[DIRTY_KEY_HEADER_BYTES..],
                    u64_at(&key, KEY_VCN_OFFSET)?,
                    row[DIRTY_LCN_WORD],
                )? {
                    if undo.get(&key)?.is_some_and(|cell| cell.oldest < lsn) {
                        return Err(Error::Unsupported);
                    }
                    row[DIRTY_LCN_WORD] = DIRTY_DISCARDED_LCN;
                    self.table.write_slot(position, row).io()?;
                }
            }
            Ok(())
        }

        /// Zero marks a discarded or already-clean cluster. Keep the operation's
        /// logical offsets intact; callers may only mutate retained clusters.
        pub fn redo_lcns(&mut self, open: &OpenAttribute, op: NtfsLogOperation<'_>, lsn: u64) -> Result<Vec<u8>> {
            let mut out = Vec::with_capacity(op.lcns.len());
            for i in 0..op.lcns.len() / WORD_BYTES {
                let k = key(open, op.target_vcn.checked_add(i as u64).ok_or(Error::Overflow)?);
                let lcn = self.get(&k)?.filter(|c| lsn >= c.oldest).map_or(DIRTY_DISCARDED_LCN, |c| c.lcn);
                out.extend_from_slice(&lcn.to_le_bytes());
            }
            Ok(out)
        }
    }
    #[cfg(test)]
    mod lifetime_tests {
        include!("../tests/recovery/dirty_lifetimes.rs");
    }
}
