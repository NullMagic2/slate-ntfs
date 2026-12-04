//! Module: slate_ntfs_tools::recovery_io::models::replay
//! Purpose: Build verified redo and undo patches from scheduled $LogFile operations.
//! Created: 2026-10-02
//! Architecture: TargetTable indexes physical pages on disk while metadata and raw
//!     replay planners validate page LSNs and preimages before emitting patches.

use super::log::{self, History, OpenAttribute};
use super::storage::{decode_words, push_words, DiskHashTable, RecordStore, WordArray, WORD_BYTES};
use super::transactions;
use super::CoreIo;
use super::{checker, reject, Patch, ReplayPlan};
use crate::recovery_io::overwrite_spans;
use ntfs_rs::bytes::{u16_at, u32_at, u64_at};
use ntfs_rs::logfile::*;
use ntfs_rs::mft::system_record;
use ntfs_rs::mft::{Attribute, MftRecord};
use ntfs_rs::volume::{ReadAt, Volume};
use ntfs_rs::write_plan::{plan_nonresident_overwrite, plan_nonresident_recovery, WriteSpan};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Seek, SeekFrom};

use super::{BITMAP_BITS_PER_BYTE, FIXUP_WORD_BYTES, NTFS_SECTOR_BYTES};
use ntfs_rs::logfile::{lfs_layout as lfs, log_operation as operation, log_page_layout as page_layout};
use ntfs_rs::mft::{record_layout, ATTR_ATTRIBUTE_LIST, ATTR_BITMAP, ATTR_DATA, ATTR_INDEX_ALLOCATION};
const NO_MIRROR_OFFSET: u64 = u64::MAX;
use ntfs_rs::filename_metadata::CODE_UNIT_BYTES;
const EMPTY_HISTORY_RECORDS: usize = 1;
// Reserve the original conservative operation-header/alignment workspace;
// this capacity policy is independent of the enclosing record-page header.
const OPERATION_BUFFER_OVERHEAD_BYTES: usize = 64;
const MAX_REPLAY_TARGET_BYTES: usize = 64 * 1024;
const MAX_INDEX_BLOCK_BYTES: usize = 64 * 1024;
const TARGET_HASH_MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;
const TARGET_HASH_ROTATION: u32 = 23;
const TARGET_PHYSICAL_WORD: usize = 0;
const TARGET_SIZE_WORD: usize = 1;
const TARGET_INDEX_WORD: usize = 2;
const TARGET_ABSENT: u64 = 0;
const TARGET_INDEX_BIAS: u64 = 1;
const TARGET_HEADER_WORDS: usize = 7;
const TARGET_HEADER_BYTES: usize = TARGET_HEADER_WORDS * WORD_BYTES;
const TARGET_KIND_MFT: u64 = 0;
const TARGET_KIND_INDEX: u64 = 1;
const TARGET_KIND_RAW: u64 = 2;
const TARGET_CHANGED_BIT: u64 = 1 << 8;
const TARGET_UNDO_BIT: u64 = 1 << 9;
const SPAN_WORDS: usize = 3;
const SPAN_BYTES: usize = SPAN_WORDS * WORD_BYTES;
const BITMAP_RANGE_FIRST_OFFSET: usize = 0;
const BITMAP_RANGE_COUNT_OFFSET: usize = std::mem::size_of::<u32>();
const BITMAP_RANGE_BYTES: usize = 2 * std::mem::size_of::<u32>();
const PAGE_LSN_OFFSET: usize = record_layout::LSN_OFFSET;
const PAGE_LSN_END: usize = PAGE_LSN_OFFSET + WORD_BYTES;
const INDEX_VCN_OFFSET: usize = 16;
const INDEX_HEADER_OFFSET: usize = 24;
const INDEX_USED_BYTES_OFFSET: usize = INDEX_HEADER_OFFSET + std::mem::size_of::<u32>();
const INDEX_MIN_INITIALIZATION_BYTES: usize = 40;
const MFT_SCAN_WINDOW_BYTES: u64 = 16 * 1024 * 1024;
const PROTECTED_LOG_RANGE: u64 = 1;
const PROTECTED_MFT_RANGE: u64 = 2;
const DISCARDED_PAGE_BYTE: u8 = 0xff;
const TARGET_SLOT_WORDS: usize = 3;

#[derive(Clone, Copy, PartialEq)]
enum ReplayTargetKind {
    Mft,
    Index,
    Raw,
}

// The same serialized word has two meanings. Keep that distinction in the
// type so bitmap evidence can never be compared with a structured page LSN.
#[derive(Clone, Copy)]
enum ReplayState {
    Mft { lsn: u64 },
    Index { lsn: u64 },
    Raw { verified_sectors: u64 },
}

impl ReplayState {
    fn from_word(kind: ReplayTargetKind, word: u64) -> Self {
        match kind {
            ReplayTargetKind::Mft => Self::Mft { lsn: word },
            ReplayTargetKind::Index => Self::Index { lsn: word },
            ReplayTargetKind::Raw => Self::Raw { verified_sectors: word },
        }
    }

    fn kind(self) -> ReplayTargetKind {
        match self {
            Self::Mft { .. } => ReplayTargetKind::Mft,
            Self::Index { .. } => ReplayTargetKind::Index,
            Self::Raw { .. } => ReplayTargetKind::Raw,
        }
    }

    fn word(self) -> u64 {
        match self {
            Self::Mft { lsn } | Self::Index { lsn } => lsn,
            Self::Raw { verified_sectors } => verified_sectors,
        }
    }

    fn page_lsn(self) -> Option<u64> {
        match self {
            Self::Mft { lsn } | Self::Index { lsn } => Some(lsn),
            Self::Raw { .. } => None,
        }
    }

    fn sector_verified(self, sector: usize) -> bool {
        match self {
            Self::Raw { verified_sectors } => {
                sector < u64::BITS as usize && verified_sectors & (1_u64 << sector) != 0
            }
            Self::Mft { .. } | Self::Index { .. } => false,
        }
    }

    fn verify_sector(&mut self, sector: usize) {
        if let Self::Raw { verified_sectors } = self {
            if sector < u64::BITS as usize {
                *verified_sectors |= 1_u64 << sector;
            }
        }
    }
}

struct ReplayTarget {
    spans: Vec<WriteSpan>,
    mirror: Option<(u64, usize)>,
    before: usize,
    bytes: usize,
    state: ReplayState,
    changed: bool,
    undo: bool,
}
// Exact physical-and-length keys live in a private open-addressed scratch
// index. Descriptors (including variable-length spans) are stored in RecordStore;
// edited bytes and preimages remain in the separate target image store.
struct TargetTable {
    table: DiskHashTable<TARGET_SLOT_WORDS>,
    rows: RecordStore,
    /// Extension records this history initializes, by physical offset:
    /// the image of the last such record in the redo schedule.
    later_extensions: std::collections::BTreeMap<u64, Vec<u8>>,
    /// File records this history rewrites whole, by physical offset: the
    /// undo image of the first such rewrite, the record as the history
    /// found it. It stands in for a home copy that a cut write tore.
    earlier_records: std::collections::BTreeMap<u64, Vec<u8>>,
}
struct Previous(WordArray<1>);
impl Previous {
    fn new() -> io::Result<Self> {
        Ok(Self(WordArray::new()?))
    }
    fn get(&self, id: u32) -> io::Result<u64> {
        Ok(self.0.read(u64::from(id))?[0])
    }
    fn set(&self, id: u32, lsn: u64) -> io::Result<()> {
        self.0.write(u64::from(id), [lsn])
    }
}
impl TargetTable {
    fn new() -> io::Result<Self> {
        Ok(Self {
            table: DiskHashTable::new()?,
            rows: RecordStore::new()?,
            later_extensions: std::collections::BTreeMap::new(),
            earlier_records: std::collections::BTreeMap::new(),
        })
    }
    fn hash(key: (u64, usize)) -> u64 {
        key.0.wrapping_mul(TARGET_HASH_MULTIPLIER) ^ (key.1 as u64).rotate_left(TARGET_HASH_ROTATION)
    }
    fn is_empty(row: &[u64; TARGET_SLOT_WORDS]) -> bool {
        row[TARGET_INDEX_WORD] == TARGET_ABSENT
    }
    fn find(&self, key: (u64, usize)) -> io::Result<(u64, Option<usize>)> {
        let (at, found) = self.table.probe(Self::hash(key), Self::is_empty, |row| {
            Ok(row[TARGET_PHYSICAL_WORD] == key.0 && row[TARGET_SIZE_WORD] == key.1 as u64)
        })?;
        Ok((at, found.map(|row| (row[TARGET_INDEX_WORD] - TARGET_INDEX_BIAS) as usize)))
    }
    fn encode(target: &ReplayTarget) -> io::Result<Vec<u8>> {
        let size = target
            .spans
            .len()
            .checked_mul(SPAN_BYTES)
            .and_then(|n| n.checked_add(TARGET_HEADER_BYTES))
            .ok_or_else(|| reject("target descriptor overflow"))?;
        let mut row = Vec::with_capacity(size);
        let flags = match target.state.kind() {
            ReplayTargetKind::Mft => TARGET_KIND_MFT,
            ReplayTargetKind::Index => TARGET_KIND_INDEX,
            ReplayTargetKind::Raw => TARGET_KIND_RAW,
        } | if target.changed { TARGET_CHANGED_BIT } else { 0 }
            | if target.undo { TARGET_UNDO_BIT } else { 0 };
        push_words(
            &mut row,
            &[
                target.mirror.map_or(NO_MIRROR_OFFSET, |m| m.0),
                target.mirror.map_or(0, |m| m.1 as u64),
                target.before as u64,
                target.bytes as u64,
                target.state.word(),
                target.spans.len() as u64,
                flags,
            ],
        );
        for span in &target.spans {
            push_words(&mut row, &[span.physical_offset, span.source_offset, span.length]);
        }
        Ok(row)
    }
    fn decode(row: &[u8]) -> io::Result<ReplayTarget> {
        let [mirror_at, mirror_idx, before, bytes, state_word, count_word, flags] =
            decode_words::<TARGET_HEADER_WORDS>(row).ok_or_else(|| reject("invalid target descriptor"))?;
        let count = count_word as usize;
        let expected = count
            .checked_mul(SPAN_BYTES)
            .and_then(|n| n.checked_add(TARGET_HEADER_BYTES))
            .ok_or_else(|| reject("target descriptor overflow"))?;
        if row.len() != expected || (flags & !(u64::from(u8::MAX) | TARGET_CHANGED_BIT | TARGET_UNDO_BIT)) != 0 {
            return Err(reject("target descriptor size mismatch"));
        }
        let kind = match flags & u64::from(u8::MAX) {
            TARGET_KIND_MFT => ReplayTargetKind::Mft,
            TARGET_KIND_INDEX => ReplayTargetKind::Index,
            TARGET_KIND_RAW => ReplayTargetKind::Raw,
            _ => return Err(reject("invalid target kind")),
        };
        let mirror = (mirror_at != NO_MIRROR_OFFSET).then_some((mirror_at, mirror_idx as usize));
        let spans = row[TARGET_HEADER_BYTES..]
            .chunks_exact(SPAN_BYTES)
            .map(|raw| {
                let [physical_offset, source_offset, length] = decode_words::<SPAN_WORDS>(raw).unwrap();
                WriteSpan { physical_offset, source_offset, length }
            })
            .collect();
        Ok(ReplayTarget {
            spans,
            mirror,
            before: before as usize,
            bytes: bytes as usize,
            state: ReplayState::from_word(kind, state_word),
            changed: flags & TARGET_CHANGED_BIT != 0,
            undo: flags & TARGET_UNDO_BIT != 0,
        })
    }
    fn get(&self, key: (u64, usize)) -> io::Result<Option<ReplayTarget>> {
        self.find(key)?.1.map(|number| Self::decode(&self.rows.get(number)?)).transpose()
    }
    fn insert(&mut self, key: (u64, usize), target: ReplayTarget) -> io::Result<()> {
        if self.find(key)?.1.is_some() {
            return Err(reject("duplicate target descriptor"));
        }
        self.table.maybe_grow(Self::is_empty, |row| {
            Self::hash((row[TARGET_PHYSICAL_WORD], row[TARGET_SIZE_WORD] as usize))
        })?;
        let (at, _) = self.find(key)?;
        let number = self.rows.len();
        self.rows.push(&Self::encode(&target)?)?;
        self.table.write_slot(
            at,
            [
                key.0,
                key.1 as u64,
                (number as u64).checked_add(TARGET_INDEX_BIAS).ok_or_else(|| reject("target row overflow"))?,
            ],
        )?;
        self.table.record_insert();
        Ok(())
    }
    fn replace(&self, key: (u64, usize), target: &ReplayTarget) -> io::Result<()> {
        let number = self.find(key)?.1.ok_or_else(|| reject("missing target descriptor"))?;
        self.rows.replace(number, &Self::encode(target)?)
    }
    fn ordered_keys(&self) -> io::Result<File> {
        let mut inventory = checker::consistency::DiskInventory::new();
        for at in 0..self.table.capacity() {
            let row = self.table.read_slot(at)?;
            if !Self::is_empty(&row) {
                inventory.push([row[TARGET_PHYSICAL_WORD], row[TARGET_SIZE_WORD], 0, 0])?;
            }
        }
        inventory.finish()
    }
}
fn named<'a>(record: &MftRecord<'a>, kind: u32, name: &[u8]) -> io::Result<Attribute<'a>> {
    let mut found = None;
    for a in record.attributes() {
        let a = a?;
        if a.kind == kind && a.name_utf16le()? == name {
            if found.replace(a).is_some() {
                return Err(reject("ambiguous recovery stream"));
            }
        }
    }
    found.ok_or_else(|| reject("recovery stream not present"))
}
fn op_raw(target: &mut [u8], op: NtfsLogOperation<'_>, undo: bool, origin: usize) -> io::Result<()> {
    let code = if undo { op.undo_code } else { op.redo_code };
    let data = if undo { op.undo } else { op.redo };
    if code == operation::UPDATE_NONRESIDENT_VALUE {
        if op.attribute_offset != 0 {
            return Err(reject("nonresident value offset layout"));
        }
        let at = origin + usize::from(op.record_offset);
        let end = at.checked_add(data.len()).ok_or_else(|| reject("raw patch overflow"))?;
        target.get_mut(at..end).ok_or_else(|| reject("raw patch bounds"))?.copy_from_slice(data);
    } else if matches!(code, operation::SET_BITMAP_BITS | operation::CLEAR_BITMAP_BITS) {
        if data.len() != BITMAP_RANGE_BYTES || op.record_offset != 0 || op.attribute_offset != 0 {
            return Err(reject("bitmap operation layout"));
        }
        let first = origin * BITMAP_BITS_PER_BYTE as usize + u32_at(data, BITMAP_RANGE_FIRST_OFFSET)? as usize;
        let count = u32_at(data, BITMAP_RANGE_COUNT_OFFSET)? as usize;
        let end = first.checked_add(count).ok_or_else(|| reject("bitmap range overflow"))?;
        if count == 0 || end > target.len() * BITMAP_BITS_PER_BYTE as usize {
            return Err(reject("bitmap range bounds"));
        }
        for bit in first..end {
            if code == operation::SET_BITMAP_BITS {
                target[bit / BITMAP_BITS_PER_BYTE as usize] |= 1 << (bit % BITMAP_BITS_PER_BYTE as usize);
            } else {
                target[bit / BITMAP_BITS_PER_BYTE as usize] &= !(1 << (bit % BITMAP_BITS_PER_BYTE as usize));
            }
        }
    } else if code != operation::NOOP {
        return Err(reject("unsupported raw metadata action"));
    }
    Ok(())
}
fn execute(
    target: &mut ReplayTarget,
    store: &RecordStore,
    op: NtfsLogOperation<'_>,
    undo: bool,
    lsn: u64,
) -> io::Result<()> {
    if !undo && target.state.page_lsn().is_some_and(|page_lsn| page_lsn >= lsn) {
        return Ok(());
    }
    let mut bytes = store.get(target.bytes)?;
    if target.state.kind() == ReplayTargetKind::Raw {
        op_raw(&mut bytes, op, undo, 0)?;
    } else {
        let mut scratch = vec![0; bytes.len()];
        crate::metadata_replay::apply(
            &mut bytes,
            &mut scratch,
            op,
            undo,
            target.state.kind() == ReplayTargetKind::Index,
        )?;
        bytes[PAGE_LSN_OFFSET..PAGE_LSN_END].copy_from_slice(&lsn.to_le_bytes());
        target.state = ReplayState::from_word(target.state.kind(), lsn);
    }
    store.replace(target.bytes, &bytes)?;
    target.changed = true;
    target.undo |= undo;
    Ok(())
}
fn log_patch<R: ReadAt>(
    volume: &mut Volume<R>,
    data: Attribute<'_>,
    boot: ntfs_rs::boot::BootSector,
    offset: u64,
    mut after: Vec<u8>,
) -> io::Result<Vec<Patch>> {
    let spans = overwrite_spans(data, boot, offset, after.len() as u64)?;
    let mut before = vec![0; after.len()];
    volume.read_attribute(data, offset, &mut before)?;
    if after.starts_with(b"RCRD") {
        // A reused log page must not reuse its old sector token: otherwise a
        // mixture of old and new sectors could pass the update-sequence check.
        let old_usa = u16_at(&before, record_layout::USA_OFFSET)? as usize;
        let previous_token = before
            .get(old_usa..old_usa.saturating_add(FIXUP_WORD_BYTES))
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        RecordPage::parse(&mut after, NTFS_SECTOR_BYTES as u16, page_layout::RECORD_DATA_OFFSET as u16)?;
        let usa = u16_at(&after, record_layout::USA_OFFSET)? as usize;
        after[usa..usa + FIXUP_WORD_BYTES].copy_from_slice(&previous_token.to_le_bytes());
        ntfs_rs::mft::protect_fixups(&mut after)?;
    }
    let count = spans.len();
    Ok(spans
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            let start = s.source_offset as usize;
            let end = (s.source_offset + s.length) as usize;
            Patch {
                physical: s.physical_offset,
                before: before[start..end].to_vec(),
                after: after[start..end].to_vec(),
                undo: false,
                continuation: i + 1 != count,
            }
        })
        .collect())
}
/// Bind each record before resolving disk targets so every recovery path
/// uses the same stream identity at the record's position in history.
fn bind_history(h: &History) -> io::Result<(RecordStore, Previous)> {
    let mut opens = h.opens.copy()?;
    let mut bound = RecordStore::new()?;
    let previous = Previous::new()?;
    h.transactions.for_each(|id, t| previous.set(id, t.previous).io())?;
    for i in 0..h.records.len() {
        let raw = h.records.view(i)?;
        let r = LfsRecord::parse(&raw)?;
        if r.record_type == lfs::CHECKPOINT_RECORD {
            bound.push(&[])?;
            continue;
        }
        let op = r.ntfs_operation()?;
        previous.set(r.transaction_id, r.this_lsn)?;
        let mut binding = None;
        if op.redo_code == operation::OPEN_NONRESIDENT_ATTRIBUTE {
            let mut entry = log::open_entry(
                op.redo,
                if op.redo.len() == log::OPEN_ENTRY_LEGACY_BYTES {
                    log::OPEN_ENTRY_VERSION_LEGACY
                } else {
                    log::OPEN_ENTRY_VERSION_CURRENT
                },
            )?;
            if !op.undo.is_empty() {
                if op.undo.len() % CODE_UNIT_BYTES != 0 {
                    return Err(reject("odd attribute name"));
                }
                entry.name = op.undo.to_vec();
                while entry.name.ends_with(&[0; CODE_UNIT_BYTES]) {
                    entry.name.truncate(entry.name.len() - CODE_UNIT_BYTES);
                }
            }
            opens.insert(op.target_attribute, entry)?;
        } else if transactions::metadata(op.redo_code)
            || transactions::metadata(op.undo_code)
            || op.redo_code == operation::HOT_FIX
        {
            binding =
                Some(opens.get(op.target_attribute)?.ok_or_else(|| reject("unresolved open attribute"))?.encode());
        }
        bound.push(binding.as_deref().unwrap_or(&[]))?;
    }
    Ok((bound, previous))
}

pub(crate) fn plan<R: ReadAt, D: ReadAt>(
    mut volume: Volume<R>,
    mut disk: D,
    h: &History,
) -> io::Result<ReplayPlan> {
    let boot = volume.boot;
    if h.restart.log_page_bytes != page_layout::PUBLICATION_PAGE_BYTES as u32
        || h.restart.record_data_offset != page_layout::RECORD_DATA_OFFSET as u16
    {
        return Err(reject("recovery publication currently requires 4K log pages with 64-byte headers"));
    }
    let schedule = transactions::analyze(&h.records, h.checkpoint_lsn, &h.transactions)?;
    let mut zero = vec![0; boot.record_bytes as usize];
    volume.read_mft_zero(&mut zero)?;
    MftRecord::parse(&mut zero, boot.bytes_per_sector)?;
    let mft = MftRecord::from_decoded(&zero)?;
    named(&mft, ATTR_DATA, &[])?;
    let mut lr = vec![0; boot.record_bytes as usize];
    let mapped = checker::consistency::mft_image(&mut volume)?;
    let mapped = MftRecord::from_decoded(&mapped)?;
    volume.read_mft_record(&mapped, system_record::LOG, &mut lr)?;
    let log_record = MftRecord::parse(&mut lr, boot.bytes_per_sector)?;
    let log_data = named(&log_record, ATTR_DATA, &[])?;
    let (bound, previous) = bind_history(h)?;
    let mut targets = TargetTable::new()?;
    let mut target_images = RecordStore::new()?;
    let mut dirty = super::dirty::DirtyMappings::analyze(h, &bound, boot, &schedule)
        .map_err(crate::recovery_io::stage("analyzing stream mapping lifetimes"))?;
    // One journal write can log a base record before the new extension
    // record its attribute list names, and an update located through
    // that extension in between. Remember the extension records this
    // history initializes, so such an update can still be located. Every
    // location found this way is checked against the logged clusters.
    for step in 0..schedule.redo.len() {
        let i = schedule.redo.index(step)?;
        let raw = h.records.view(i)?;
        let op = LfsRecord::parse(&raw)?.ntfs_operation()?;
        if op.redo_code != operation::INITIALIZE_FILE_RECORD
            || op.record_offset != 0
            || op.redo.len() > boot.record_bytes as usize
        {
            continue;
        }
        let open = OpenAttribute::decode(&bound.get(i)?)?;
        if ntfs_rs::mft::reference_number(open.reference) != system_record::MFT
            || open.kind != ATTR_DATA
            || !open.name.is_empty()
        {
            continue;
        }
        let Some(lcn) = op.lcns.chunks_exact(WORD_BYTES).next().map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        else {
            continue;
        };
        let at = lcn
            .checked_mul(u64::from(boot.cluster_bytes))
            .and_then(|at| at.checked_add(u64::from(op.cluster_offset) * NTFS_SECTOR_BYTES as u64))
            .ok_or_else(|| reject("record offset overflow"))?;
        if op.undo_code == operation::INITIALIZE_FILE_RECORD
            && op.undo.len() == boot.record_bytes as usize
            && MftRecord::from_decoded(op.undo).is_ok()
        {
            targets.earlier_records.entry(at).or_insert_with(|| op.undo.to_vec());
        }
        let mut image = vec![0; boot.record_bytes as usize];
        image[..op.redo.len()].copy_from_slice(op.redo);
        let extension = MftRecord::from_decoded(&image).is_ok_and(|record| {
            record.base_file_reference().is_ok_and(|base| base != 0)
                && record.flags().is_ok_and(|flags| flags & record_layout::IN_USE != 0)
        });
        if lcn != 0 && extension {
            let physical = lcn
                .checked_mul(u64::from(boot.cluster_bytes))
                .and_then(|at| at.checked_add(u64::from(op.cluster_offset) * NTFS_SECTOR_BYTES as u64))
                .ok_or_else(|| reject("extension record offset overflow"))?;
            targets.later_extensions.insert(physical, image);
        }
    }
    let mut evidence = RawEvidence { history: h, bindings: &bound, dirty: &mut dirty };
    for step in 0..schedule.redo.len() {
        let i = schedule.redo.index(step)?;
        let raw = h.records.view(i)?;
        let record = LfsRecord::parse(&raw)?;
        let mut op = record.ntfs_operation()?;
        let open = OpenAttribute::decode(&bound.get(i)?)?;
        let lcns = evidence.dirty.redo_lcns(&open, op, record.this_lsn)?;
        if !lcns.is_empty() && lcns.chunks_exact(WORD_BYTES).all(|c| c == [0; WORD_BYTES]) {
            continue;
        }
        op.lcns = &lcns;
        resolve_apply(
            &mut volume,
            &mut disk,
            boot,
            &zero,
            &mut targets,
            &mut target_images,
            &open,
            op,
            false,
            record.this_lsn,
            Some(&mut evidence),
        )
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "redo LSN {:#x}, operation {}: {error} (record {}, attribute {:#x}, offsets {}:{})",
                    record.this_lsn,
                    op.redo_code,
                    ntfs_rs::mft::reference_number(open.reference),
                    open.kind,
                    op.record_offset,
                    op.attribute_offset,
                ),
            )
        })?;
    }
    let mut preparation = super::PatchSet::new()?;
    // Remove only the proven uncommitted suffix before filling its gap with
    // compensation/checkpoint records. Each invalidation is independently
    // restartable; a surviving commit beyond the gap was refused at discovery.
    for at in h.discarded_pages.positions() {
        preparation.extend(log_patch(
            &mut volume,
            log_data,
            boot,
            at,
            vec![DISCARDED_PAGE_BYTE; page_layout::PUBLICATION_PAGE_BYTES],
        )?)?;
    }
    let mut publication = super::PatchSet::new()?;
    let restart = h.restart;
    let mut last_page = h.end_page;
    let mut generation = restart.current_lsn >> (u64::BITS - restart.sequence_bits);
    let start_page = lsn_stream_offset(restart.current_lsn, restart.sequence_bits, restart.log_bytes)?
        / page_layout::PUBLICATION_PAGE_BYTES as u64
        * page_layout::PUBLICATION_PAGE_BYTES as u64;
    generation += u64::from(last_page < start_page);
    let mut reserved = log::PageBits::new(restart.log_bytes as usize, page_layout::PUBLICATION_PAGE_BYTES)?;
    let client = restart.client.ok_or_else(|| reject("missing log client"))?;
    let mut reserve = || -> io::Result<(u64, u64)> {
        last_page += page_layout::PUBLICATION_PAGE_BYTES as u64;
        if last_page == restart.log_bytes {
            last_page = if restart.major_version == page_layout::VERSION_LEGACY {
                page_layout::LEGACY_FIRST_RECORD_PAGE as u64 * page_layout::PUBLICATION_PAGE_BYTES as u64
            } else {
                page_layout::CURRENT_FIRST_RECORD_PAGE as u64 * page_layout::PUBLICATION_PAGE_BYTES as u64
            };
            generation += 1;
        }
        if h.occupied_pages.contains(last_page)? || !reserved.insert(last_page)? {
            return Err(reject("insufficient free log pages for rollback/checkpoint"));
        }
        if generation >= (1_u64 << restart.sequence_bits) {
            return Err(reject("log sequence generation exhausted"));
        }
        Ok((
            last_page,
            (generation << (u64::BITS - restart.sequence_bits))
                | ((last_page + page_layout::RECORD_DATA_OFFSET as u64) / lfs::LSN_OFFSET_UNIT_BYTES),
        ))
    };
    for step in 0..schedule.undo.len() {
        let i = schedule.undo.index(step)?;
        let raw = h.records.view(i)?;
        let r = LfsRecord::parse(&raw)?;
        let op = r.ntfs_operation()?;
        let open = OpenAttribute::decode(&bound.get(i)?)?;
        let (offset, lsn) = reserve()?;
        let lcns: Vec<_> =
            op.lcns.chunks_exact(WORD_BYTES).map(|b| u64::from_le_bytes(b.try_into().unwrap())).collect();
        let mut payload = vec![0; OPERATION_BUFFER_OVERHEAD_BYTES + op.lcns.len() + op.redo.len() + op.undo.len()];
        let n = encode_ntfs_operation(
            &NtfsOperationInput {
                redo_code: op.undo_code,
                undo_code: operation::COMPENSATION,
                target_attribute: op.target_attribute,
                target_vcn: op.target_vcn,
                lcns: &lcns,
                redo: op.undo,
                undo: op.redo,
            },
            &mut payload,
        )?;
        payload[operation::RECORD_OFFSET_OFFSET..operation::OFFSETS_END].copy_from_slice(
            &[op.record_offset.to_le_bytes(), op.attribute_offset.to_le_bytes(), op.cluster_offset.to_le_bytes()]
                .concat(),
        );
        let mut raw = vec![0; lfs::HEADER_BYTES + n];
        let nraw = encode_lfs_record(
            &LfsRecordInput {
                this_lsn: lsn,
                previous_lsn: previous.get(r.transaction_id)?,
                undo_next_lsn: r.undo_next_lsn,
                client_sequence: client.sequence,
                client_index: client.index,
                record_type: lfs::UPDATE_RECORD,
                transaction_id: r.transaction_id,
                flags: if lfs::HEADER_BYTES + n > page_layout::FRAGMENT_BYTES { lfs::MULTI_PAGE } else { 0 }
                    | if op.redo.is_empty() { lfs::NO_UNDO } else { 0 },
                payload: &payload[..n],
            },
            &mut raw,
        )?;
        for fragment in 0..nraw.div_ceil(page_layout::FRAGMENT_BYTES) {
            let at = if fragment == 0 { offset } else { reserve()?.0 };
            let mut page = vec![0; page_layout::PUBLICATION_PAGE_BYTES];
            encode_record_fragment(&mut page, at as u32, &raw[..nraw], fragment)?;
            preparation.extend(log_patch(&mut volume, log_data, boot, at, page)?)?;
        }
        previous.set(r.transaction_id, lsn)?;
        resolve_apply(
            &mut volume,
            &mut disk,
            boot,
            &zero,
            &mut targets,
            &mut target_images,
            &open,
            op,
            true,
            lsn,
            None,
        )?;
    }
    // Compensation pages are individually flushed before any target update.
    // Discovery follows durable appends, so rollback remains recoverable even
    // if restart publication lags. A final empty checkpoint completes replay.
    let (offset, checkpoint_lsn) = reserve()?;
    let mut cp = [0; page_layout::CHECKPOINT_PAYLOAD_BYTES];
    cp[..std::mem::size_of::<u32>()].copy_from_slice(&page_layout::CHECKPOINT_VERSION.to_le_bytes());
    cp[page_layout::CHECKPOINT_LSN_OFFSET..page_layout::CHECKPOINT_LSN_OFFSET + WORD_BYTES]
        .copy_from_slice(&checkpoint_lsn.to_le_bytes());
    let mut raw = [0; lfs::HEADER_BYTES + page_layout::CHECKPOINT_PAYLOAD_BYTES];
    encode_lfs_record(
        &LfsRecordInput {
            this_lsn: checkpoint_lsn,
            previous_lsn: lfs::NO_LSN,
            undo_next_lsn: lfs::NO_LSN,
            client_sequence: client.sequence,
            client_index: client.index,
            record_type: lfs::CHECKPOINT_RECORD,
            transaction_id: lfs::NO_TRANSACTION_ID,
            flags: lfs::NO_FLAGS,
            payload: &cp,
        },
        &mut raw,
    )?;
    let mut page = vec![0; page_layout::PUBLICATION_PAGE_BYTES];
    encode_single_record_page(
        &mut page,
        NTFS_SECTOR_BYTES as u16,
        page_layout::RECORD_DATA_OFFSET as u16,
        offset as u32,
        &raw,
    )?;
    publication.extend(log_patch(&mut volume, log_data, boot, offset, page)?)?;
    let mut template = h.template.clone();
    advance_restart_checkpoint(&mut template, NTFS_SECTOR_BYTES as u16, checkpoint_lsn)?;
    for at in [page_layout::PUBLICATION_PAGE_BYTES as u64, 0] {
        publication.extend(log_patch(&mut volume, log_data, boot, at, template.clone())?)?;
    }
    // Check the entire write set against log storage and mirror/boot regions.
    let mut log_write_order = checker::consistency::DiskInventory::new();
    for (set_id, set) in [&preparation, &publication].into_iter().enumerate() {
        for number in 0..set.len() {
            log_write_order.push([set.get(number)?.physical, set_id as u64, number as u64, 0])?;
        }
    }
    let mut log_write_order = log_write_order.finish()?;
    let mut previous_write: Option<(u64, Vec<u8>)> = None;
    while let Some([physical, set_id, number, _]) = checker::consistency::inventory_next(&mut log_write_order)? {
        let set = if set_id == 0 { &preparation } else { &publication };
        let mut patch = set.get(number as usize)?;
        if let Some((old_physical, old_after)) = &previous_write {
            if *old_physical == physical {
                patch.before = old_after.clone();
                set.replace(number as usize, &patch)?;
            }
        }
        previous_write = Some((physical, patch.after));
    }
    let mut protected = checker::consistency::DiskInventory::new();
    let mut inventory_error = None;
    let mapped = plan_nonresident_overwrite(log_data, boot, 0, log_data.data_size()?, |s| {
        let result = s
            .physical_offset
            .checked_add(s.length)
            .ok_or_else(|| reject("log extent overflow"))
            .and_then(|end| protected.push([s.physical_offset, end, PROTECTED_LOG_RANGE, 0]));
        if let Err(error) = result {
            inventory_error = Some(error);
            return Err(ntfs_rs::Error::Io);
        }
        Ok(())
    });
    if let Some(error) = inventory_error {
        return Err(error);
    }
    mapped?;
    let mirror = boot.mft_mirror_lcn * u64::from(boot.cluster_bytes);
    let mirror_len = u64::from(boot.cluster_bytes).max(u64::from(boot.record_bytes) * system_record::MIRRORED);
    // Check raw writes against the final $MFT mapping, including extents
    // added by replayed MFT growth and those held in extension records.
    let final_zero = targets
        .get((boot.mft_byte_offset()?, boot.record_bytes as usize))?
        .map(|t| target_images.get(t.bytes))
        .transpose()?
        .unwrap_or_else(|| zero.clone());
    let final_mft = MftRecord::from_decoded(&final_zero)?;
    mft_extents_into(&mut protected, &mut volume, &mut disk, boot, &final_mft, &targets, &target_images)?;
    mft_extents_into(&mut protected, &mut volume, &mut disk, boot, &mft, &targets, &target_images)?;
    let mut protected = io::BufReader::new(protected.finish()?);
    let mut next_protected = checker::consistency::inventory_next(&mut protected)?;
    let mut log_end = 0_u64;
    let mut mft_end = 0_u64;
    let mut keys = targets.ordered_keys()?;
    let mut ranges = checker::consistency::DiskInventory::new();
    while let Some([physical, size, _, _]) = checker::consistency::inventory_next(&mut keys)? {
        let t = targets.get((physical, size as usize))?.ok_or_else(|| reject("missing target in index"))?;
        for span in &t.spans {
            ranges.push([
                span.physical_offset,
                span.length,
                u64::from(t.state.kind() == ReplayTargetKind::Raw),
                0,
            ])?;
        }
    }
    let mut ranges = io::BufReader::new(ranges.finish()?);
    let mut end = 0;
    while let Some([at, size, raw, _]) = checker::consistency::inventory_next(&mut ranges)? {
        let target_end = at.checked_add(size).ok_or_else(|| reject("target range overflow"))?;
        while next_protected.is_some_and(|row| row[TARGET_PHYSICAL_WORD] < target_end) {
            let [_, stop, kind, _] = next_protected.take().unwrap();
            if kind == PROTECTED_LOG_RANGE {
                log_end = log_end.max(stop);
            } else if kind == PROTECTED_MFT_RANGE {
                mft_end = mft_end.max(stop);
            } else {
                return Err(reject("invalid protected range kind"));
            }
            next_protected = checker::consistency::inventory_next(&mut protected)?;
        }
        if at < end
            || at < u64::from(boot.cluster_bytes)
            || (at < mirror + mirror_len && target_end > mirror)
            || log_end > at
        {
            return Err(reject("metadata write-set overlap"));
        }
        end = target_end;
        if raw != 0 && mft_end > at {
            return Err(reject("raw stream aliases MFT"));
        }
    }
    let mut patches = super::PatchSet::new()?;
    keys.seek(SeekFrom::Start(0))?;
    while let Some([physical, size, _, _]) = checker::consistency::inventory_next(&mut keys)? {
        let t = targets.get((physical, size as usize))?.ok_or_else(|| reject("missing target in index"))?;
        if !t.changed {
            continue;
        }
        let before = target_images.get(t.before)?;
        let mut bytes = target_images.get(t.bytes)?;
        if t.state.kind() != ReplayTargetKind::Raw {
            ntfs_rs::mft::protect_fixups(&mut bytes)?;
        }
        let span_count = t.spans.len();
        for (i, s) in t.spans.iter().enumerate() {
            let at = s.source_offset as usize;
            let end = at + s.length as usize;
            patches.push(Patch {
                physical: s.physical_offset,
                before: before[at..end].to_vec(),
                after: bytes[at..end].to_vec(),
                undo: t.undo,
                continuation: i + 1 != span_count || t.mirror.is_some(),
            })?;
        }
        if let Some((physical, mirror_index)) = t.mirror {
            patches.push(Patch {
                physical,
                before: target_images.get(mirror_index)?,
                after: bytes,
                undo: t.undo,
                continuation: false,
            })?;
        }
    }
    if schedule.redo.is_empty() && schedule.undo.is_empty() && h.records.len() == EMPTY_HISTORY_RECORDS {
        preparation.clear()?;
        publication.clear()?;
        // An empty checkpoint can survive in only one restart copy.
        // Converge the pair before treating replay as complete, without
        // advancing the checkpoint again on every retry.
        for at in [page_layout::PUBLICATION_PAGE_BYTES as u64, 0] {
            for patch in log_patch(&mut volume, log_data, boot, at, h.template.clone())? {
                if patch.before != patch.after {
                    publication.push(patch)?;
                }
            }
        }
    }
    Ok(ReplayPlan {
        preparation,
        patches,
        publication,
        tail_pages: h.tail_pages,
        transaction_instances: schedule.epochs,
        compensation_records: schedule.compensated,
    })
}

// Resolve at execution time, including during rollback: earlier actions can
// create/remove attributes or change their mapping. Never retain borrowed
// attributes across a mutation of their owning MFT record.
fn resolve_apply<R: ReadAt, D: ReadAt>(
    volume: &mut Volume<R>,
    disk: &mut D,
    boot: ntfs_rs::boot::BootSector,
    zero: &[u8],
    targets: &mut TargetTable,
    target_images: &mut RecordStore,
    open: &OpenAttribute,
    op: NtfsLogOperation<'_>,
    undo: bool,
    lsn: u64,
    evidence: Option<&mut RawEvidence<'_>>,
) -> io::Result<()> {
    // A Noop action (such as the undo of a fresh index-block initialization)
    // changes nothing; its target may no longer even be mapped.
    if (if undo { op.undo_code } else { op.redo_code }) == operation::NOOP {
        return Ok(());
    }
    let current_zero = targets
        .get((boot.mft_byte_offset()?, boot.record_bytes as usize))?
        .map(|t| target_images.get(t.bytes))
        .transpose()?
        .unwrap_or_else(|| zero.to_vec());
    let mft = MftRecord::from_decoded(&current_zero)?;
    let owner = ntfs_rs::mft::reference_number(open.reference);
    let mut raw = vec![0; boot.record_bytes as usize];
    // Locate the owner through the current $MFT mapping, including $DATA
    // extents held in $MFT extension records and extents added by earlier
    // redo of MFT growth in this history.
    let owner_spans = mft_record_spans(volume, disk, boot, &mft, targets, target_images, owner)?;
    let cached = match owner_spans.first() {
        Some(s) => targets.get((s.physical_offset, boot.record_bytes as usize))?,
        None => None,
    };
    if let Some(cached) = cached {
        raw.copy_from_slice(&target_images.get(cached.bytes)?);
    } else if owner == system_record::MFT {
        // read_mft_zero chose a whole copy: the primary, or $MFTMirr's
        // when an interrupted write tore the primary.
        raw.copy_from_slice(zero);
    } else {
        for s in &owner_spans {
            disk.read_exact_at(
                s.physical_offset,
                &mut raw[s.source_offset as usize..(s.source_offset + s.length) as usize],
            )?;
        }
        if let Err(error) = MftRecord::parse(&mut raw, boot.bytes_per_sector) {
            // A cut write tore the home copy; the journal holds the
            // record as this history found it.
            let earlier = owner_spans.first().and_then(|s| targets.earlier_records.get(&s.physical_offset));
            raw.copy_from_slice(earlier.ok_or(error)?);
        }
    }
    let file = MftRecord::from_decoded(&raw)?;
    if u64::from(file.sequence_number()?) != u64::from(ntfs_rs::mft::reference_sequence(open.reference)) {
        return Err(reject("stale stream reference"));
    }
    let kind = if owner == system_record::MFT && open.kind == ATTR_DATA {
        ReplayTargetKind::Mft
    } else if open.kind == ATTR_INDEX_ALLOCATION {
        ReplayTargetKind::Index
    } else {
        ReplayTargetKind::Raw
    };
    let within = u64::from(op.cluster_offset) * NTFS_SECTOR_BYTES as u64;
    let logical = op
        .target_vcn
        .checked_mul(u64::from(boot.cluster_bytes))
        .and_then(|n| n.checked_add(within))
        .ok_or_else(|| reject("target overflow"))?;
    if kind == ReplayTargetKind::Raw {
        return apply_raw(volume, disk, boot, &mft, &file, targets, target_images, open, op, undo, lsn, evidence);
    }
    let size = match kind {
        ReplayTargetKind::Mft => {
            if logical % u64::from(boot.record_bytes) != 0 {
                return Err(reject("unaligned MFT target"));
            }
            boot.record_bytes as usize
        }
        ReplayTargetKind::Index => {
            let n = open.index_bytes as usize;
            if !(NTFS_SECTOR_BYTES..=MAX_INDEX_BLOCK_BYTES).contains(&n) || !n.is_power_of_two() {
                return Err(reject("index geometry"));
            }
            n
        }
        ReplayTargetKind::Raw => {
            if matches!(op.redo_code, operation::SET_BITMAP_BITS | operation::CLEAR_BITMAP_BITS)
                && !(open.kind == ATTR_BITMAP || (owner == system_record::BITMAP && open.kind == ATTR_DATA))
            {
                return Err(reject("bit operation on non-bitmap stream"));
            }
            let stream = named(&file, open.kind, &open.name)?;
            (u64::from(boot.cluster_bytes) - within.min(u64::from(boot.cluster_bytes)))
                .min(stream.initialized_size()?.saturating_sub(logical)) as usize
        }
    };
    if size == 0 || size > MAX_REPLAY_TARGET_BYTES {
        return Err(reject("target size limit"));
    }
    let cluster = u64::from(boot.cluster_bytes);
    let mut op = op;
    let mut displacement = 0;
    if kind == ReplayTargetKind::Index {
        // An index operation may address a later INDX block in the logged
        // transfer. Entry offsets are relative to that block. A byte
        // update also carries the position of its payload within the block.
        let address = logical.checked_add(u64::from(op.record_offset)).ok_or_else(|| reject("index offset overflow"))?;
        let local = address % size as u64;
        let action = if undo { op.undo_code } else { op.redo_code };
        if local != 0 && action != operation::UPDATE_NONRESIDENT_VALUE {
            return Err(reject("unaligned index block"));
        }
        displacement = (address - local).checked_sub(logical).ok_or_else(|| reject("index starts before transfer"))?;
        op.record_offset = local as u16;
    }
    let first = (within + displacement) / cluster;
    let after = (within + displacement + size as u64).div_ceil(cluster);
    let clusters = (op.lcns.len() / WORD_BYTES) as u64;
    if within >= cluster || clusters < after || (kind != ReplayTargetKind::Index && clusters != after) {
        return Err(reject("logged LCN coverage mismatch"));
    }
    let selected = &op.lcns[first as usize * WORD_BYTES..after as usize * WORD_BYTES];
    if !undo && selected.chunks_exact(WORD_BYTES).all(|lcn| lcn == [0; WORD_BYTES]) {
        return Ok(());
    }
    let logical = logical + displacement;
    let spans = stream_spans(volume, disk, boot, &mft, &file, open, logical, size as u64, targets, target_images)?;
    for c in 0..clusters {
        let logged = u64_at(op.lcns, c as usize * WORD_BYTES)?;
        let mapped = if (first..after).contains(&c) {
            let byte = (c * cluster).saturating_sub(within + displacement);
            let span = spans
                .iter()
                .find(|s| byte >= s.source_offset && byte < s.source_offset + s.length)
                .ok_or_else(|| reject("incomplete metadata transfer"))?;
            (span.physical_offset + byte - span.source_offset) / cluster
        } else {
            // Neighbouring clusters may already be clean or discarded.
            // Verify every surviving mapping without publishing their bytes.
            if !undo && logged == 0 {
                continue;
            }
            let at = op.target_vcn.checked_add(c).and_then(|vcn| vcn.checked_mul(cluster))
                .ok_or_else(|| reject("logged cluster offset overflow"))?;
            let neighbour = stream_spans(volume, disk, boot, &mft, &file, open, at, 1, targets, target_images)?;
            neighbour.first().ok_or_else(|| reject("missing logged cluster"))?.physical_offset / cluster
        };
        if logged != mapped {
            return Err(reject("logged LCN disagrees with stream mapping"));
        }
    }
    let physical = spans.first().ok_or_else(|| reject("missing physical target"))?.physical_offset;
    let key = (physical, size);
    if targets.get(key)?.is_none() {
        let mut before = vec![0; size];
        for s in &spans {
            disk.read_exact_at(
                s.physical_offset,
                &mut before[s.source_offset as usize..(s.source_offset + s.length) as usize],
            )?;
        }
        let mut bytes = before.clone();
        let mut lsn = if kind == ReplayTargetKind::Raw { lfs::NO_LSN } else { u64_at(&bytes, PAGE_LSN_OFFSET)? };
        let action = if undo { op.undo_code } else { op.redo_code };
        let payload = if undo { op.undo } else { op.redo };
        if kind == ReplayTargetKind::Mft {
            if MftRecord::parse(&mut bytes, boot.bytes_per_sector).is_err() {
                if let Some(mirrored) = mirrored_record(disk, boot, owner, logical, size)? {
                    // Replay brings the mirror's older or equal image
                    // forward, as it would the torn primary's.
                    lsn = u64_at(&mirrored, PAGE_LSN_OFFSET)?;
                    bytes = mirrored;
                } else {
                    if action != operation::INITIALIZE_FILE_RECORD
                        || op.record_offset != 0
                        || payload.len() < record_layout::HEADER_BYTES
                    {
                        return Err(reject("invalid MFT preimage without complete initialization"));
                    }
                    bytes.fill(0);
                    lsn = lfs::NO_LSN;
                }
            }
        } else if kind == ReplayTargetKind::Index {
            let unit =
                if open.index_bytes >= boot.cluster_bytes { boot.cluster_bytes } else { NTFS_SECTOR_BYTES as u32 };
            let expected_vcn = logical / u64::from(unit);
            if ntfs_rs::index::IndexBlock::parse(&mut bytes, NTFS_SECTOR_BYTES as u16, expected_vcn).is_err() {
                if action != operation::UPDATE_NONRESIDENT_VALUE
                    || op.record_offset != 0
                    || op.attribute_offset != 0
                    || payload.len() < INDEX_MIN_INITIALIZATION_BYTES
                    || payload.get(..record_layout::SIGNATURE_BYTES) != Some(b"INDX")
                    || u64_at(payload, INDEX_VCN_OFFSET)? != expected_vcn
                    || INDEX_HEADER_OFFSET + u32_at(payload, INDEX_USED_BYTES_OFFSET)? as usize > payload.len()
                {
                    return Err(reject("invalid index preimage without complete initialization"));
                }
                bytes.fill(0);
                lsn = lfs::NO_LSN;
            }
        }
        let mirror = if kind == ReplayTargetKind::Mft
            && logical < u64::from(boot.cluster_bytes).max(system_record::MIRRORED * u64::from(boot.record_bytes))
        {
            let at = boot.mft_mirror_lcn * u64::from(boot.cluster_bytes) + logical;
            let mut mirror_before = vec![0; size];
            disk.read_exact_at(at, &mut mirror_before)?;
            let differs = mirror_before != before;
            let index = target_images.len();
            target_images.push(&mirror_before)?;
            Some((at, index, differs))
        } else {
            None
        };
        let before_index = target_images.len();
        target_images.push(&before)?;
        let bytes_index = target_images.len();
        target_images.push(&bytes)?;
        targets.insert(
            key,
            ReplayTarget {
                spans: spans.clone(),
                mirror: mirror.as_ref().map(|(at, index, _)| (*at, *index)),
                before: before_index,
                bytes: bytes_index,
                state: ReplayState::from_word(kind, lsn),
                changed: mirror.is_some_and(|(_, _, differs)| differs),
                undo: false,
            },
        )?;
    } else {
        let old = targets.get(key)?.ok_or_else(|| reject("missing target descriptor"))?;
        if old.state.kind() != kind || old.spans != spans {
            return Err(reject("metadata target alias"));
        }
    }
    let mut target = targets.get(key)?.ok_or_else(|| reject("missing target descriptor"))?;
    execute(&mut target, target_images, op, undo, lsn)?;
    targets.replace(key, &target)?;
    Ok(())
}

// The final bitmap byte can mix addressable clusters and padding. A raw
// sector image may include the padding but cannot allocate or free it.
fn check_bitmap_padding(first_byte: u64, units: u64, before: &[u8], after: &[u8]) -> io::Result<()> {
    let tail = units / BITMAP_BITS_PER_BYTE;
    let skip = tail.saturating_sub(first_byte).min(after.len() as u64) as usize;
    for (index, (&old, &new)) in before.iter().zip(after).enumerate().skip(skip) {
        let byte = first_byte + index as u64;
        let valid = if byte == tail { units % BITMAP_BITS_PER_BYTE } else { 0 };
        if (old ^ new) & (u8::MAX << valid) != 0 {
            return Err(reject("volume bitmap update changes padding outside addressable clusters"));
        }
    }
    Ok(())
}

// Raw bitmap sectors have no page LSN. During checkpoint writeback a newer
// committed sector may reach disk before restart publication. Accept it only
// when its complete bytes and identity match a later validated log image.
struct RawEvidence<'a> {
    history: &'a History,
    bindings: &'a RecordStore,
    dirty: &'a mut super::dirty::DirtyMappings,
}

impl RawEvidence<'_> {
    fn later_bitmap_image(
        &mut self,
        open: &OpenAttribute,
        op: NtfsLogOperation<'_>,
        lsn: u64,
        physical: u64,
        cluster: usize,
        current: &[u8],
    ) -> io::Result<bool> {
        if current.len() != NTFS_SECTOR_BYTES || op.redo.len() != NTFS_SECTOR_BYTES || op.lcns.len() != WORD_BYTES {
            return Ok(false);
        }
        for index in 0..self.history.records.len() {
            let raw = self.history.records.view(index)?;
            let record = LfsRecord::parse(&raw)?;
            if record.record_type != lfs::UPDATE_RECORD || record.this_lsn <= lsn {
                continue;
            }
            let candidate = record.ntfs_operation()?;
            if candidate.redo_code != operation::UPDATE_NONRESIDENT_VALUE
                || candidate.redo != current
                || candidate.target_vcn != op.target_vcn
                || candidate.cluster_offset != op.cluster_offset
                || candidate.record_offset != op.record_offset
                || candidate.attribute_offset != op.attribute_offset
                || candidate.lcns.len() != WORD_BYTES
            {
                continue;
            }
            let binding = self.bindings.get(index)?;
            if binding.is_empty() {
                continue;
            }
            let owner = OpenAttribute::decode(&binding)?;
            if owner.reference != open.reference || owner.kind != open.kind || owner.name != open.name {
                continue;
            }
            // Dirty-cluster invalidations and HotFix mappings remain binding;
            // a matching payload from a reused or redirected LCN is no proof.
            let lcns = self.dirty.redo_lcns(&owner, candidate, record.this_lsn)?;
            if u64_at(&lcns, 0)? == physical / cluster as u64 {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// Raw metadata has no page LSN. Cache by physical cluster, so transfers with
// different lengths/offsets still share the same bytes and repeat in log order.
fn apply_raw<R: ReadAt, D: ReadAt>(
    volume: &mut Volume<R>,
    disk: &mut D,
    boot: ntfs_rs::boot::BootSector,
    mft: &MftRecord<'_>,
    file: &MftRecord<'_>,
    targets: &mut TargetTable,
    target_images: &mut RecordStore,
    open: &OpenAttribute,
    op: NtfsLogOperation<'_>,
    undo: bool,
    lsn: u64,
    mut evidence: Option<&mut RawEvidence<'_>>,
) -> io::Result<()> {
    let cluster = boot.cluster_bytes as usize;
    let count = op.lcns.len() / WORD_BYTES;
    let length = count.checked_mul(cluster).ok_or_else(|| reject("raw transfer overflow"))?;
    if count == 0 {
        return Err(reject("empty raw transfer"));
    }
    let offset = op.target_vcn.checked_mul(cluster as u64).ok_or_else(|| reject("raw VCN overflow"))?;
    let origin = usize::from(op.cluster_offset) * NTFS_SECTOR_BYTES;
    if origin >= length {
        return Err(reject("raw cluster offset bounds"));
    }
    let code = if undo { op.undo_code } else { op.redo_code };
    let data = if undo { op.undo } else { op.redo };
    let owner = ntfs_rs::mft::reference_number(open.reference);
    if matches!(code, operation::SET_BITMAP_BITS | operation::CLEAR_BITMAP_BITS) {
        if !(open.kind == ATTR_BITMAP || (owner == system_record::BITMAP && open.kind == ATTR_DATA)) {
            return Err(reject("bit operation on non-bitmap stream"));
        }
        if op.undo_code != operation::COMPENSATION
            && (!matches!(
                (op.redo_code, op.undo_code),
                (operation::SET_BITMAP_BITS, operation::CLEAR_BITMAP_BITS)
                    | (operation::CLEAR_BITMAP_BITS, operation::SET_BITMAP_BITS)
            ) || op.redo != op.undo)
        {
            return Err(reject("bitmap inverse does not match"));
        }
        // The volume never grows, so cluster bits stay within it. Windows sets
        // MFT and index bits before the logged operation that extends their
        // allocation, so those bits may exceed the pre-replay size; they are
        // bounded by the logged transfer, which the patch bounds also enforce.
        let units = if owner == system_record::BITMAP && open.kind == ATTR_DATA {
            boot.total_sectors / u64::from(boot.sectors_per_cluster)
        } else {
            (offset + length as u64)
                .checked_mul(BITMAP_BITS_PER_BYTE)
                .ok_or_else(|| reject("bitmap transfer overflow"))?
        };
        let end = (offset + origin as u64)
            .checked_mul(BITMAP_BITS_PER_BYTE)
            .and_then(|n| n.checked_add(u64::from(u32_at(data, BITMAP_RANGE_FIRST_OFFSET).ok()?)))
            .and_then(|n| n.checked_add(u64::from(u32_at(data, BITMAP_RANGE_COUNT_OFFSET).ok()?)))
            .ok_or_else(|| reject("bitmap interval overflow"))?;
        if end > units {
            return Err(reject("bitmap interval exceeds addressable units"));
        }
    }
    // The logged LCN list may describe much more than the changed interval.
    // Validate each mapping, but retain and edit only clusters touched by the
    // operation. This avoids allocating the entire transfer in memory.
    let (start, end) = match code {
        operation::NOOP => (0, 0),
        operation::UPDATE_NONRESIDENT_VALUE => {
            if op.attribute_offset != 0 {
                return Err(reject("nonresident value offset layout"));
            }
            let start =
                origin.checked_add(usize::from(op.record_offset)).ok_or_else(|| reject("raw patch overflow"))?;
            let end = start.checked_add(data.len()).ok_or_else(|| reject("raw patch overflow"))?;
            if end > length {
                return Err(reject("raw patch bounds"));
            }
            (start, end)
        }
        operation::SET_BITMAP_BITS | operation::CLEAR_BITMAP_BITS => {
            if data.len() != BITMAP_RANGE_BYTES || op.record_offset != 0 || op.attribute_offset != 0 {
                return Err(reject("bitmap operation layout"));
            }
            let first = origin
                .checked_mul(BITMAP_BITS_PER_BYTE as usize)
                .and_then(|n| n.checked_add(u32_at(data, BITMAP_RANGE_FIRST_OFFSET).ok()? as usize))
                .ok_or_else(|| reject("bitmap interval overflow"))?;
            let end = first
                .checked_add(u32_at(data, BITMAP_RANGE_COUNT_OFFSET)? as usize)
                .ok_or_else(|| reject("bitmap interval overflow"))?;
            if first == end || end > length * BITMAP_BITS_PER_BYTE as usize {
                return Err(reject("bitmap range bounds"));
            }
            (first / BITMAP_BITS_PER_BYTE as usize, end.div_ceil(BITMAP_BITS_PER_BYTE as usize))
        }
        _ => return Err(reject("unsupported raw metadata action")),
    };
    let mut touched = BTreeSet::new();
    for i in 0..count {
        if !undo && u64_at(op.lcns, i * WORD_BYTES)? == 0 {
            continue;
        }
        let spans = stream_spans(
            volume,
            disk,
            boot,
            mft,
            file,
            open,
            offset + (i * cluster) as u64,
            cluster as u64,
            targets,
            target_images,
        )?;
        let source = 0;
        let span = spans
            .iter()
            .find(|s| source >= s.source_offset && source < s.source_offset + s.length)
            .ok_or_else(|| reject("missing raw cluster mapping"))?;
        let physical = span.physical_offset + source - span.source_offset;
        if physical % cluster as u64 != 0 || physical / cluster as u64 != u64_at(op.lcns, i * WORD_BYTES)? {
            return Err(reject("raw logged LCN disagrees with mapping"));
        }
        if i * cluster >= end || (i + 1) * cluster <= start {
            continue;
        }
        let key = (physical, cluster);
        if !touched.insert(key) {
            return Err(reject("raw log aliases one physical cluster"));
        }
        if let Some(t) = targets.get(key)? {
            if t.state.kind() != ReplayTargetKind::Raw {
                return Err(reject("raw target aliases a protected record"));
            }
        } else {
            let mut before = vec![0; cluster];
            disk.read_exact_at(physical, &mut before)?;
            let before_index = target_images.len();
            target_images.push(&before)?;
            let bytes_index = target_images.len();
            target_images.push(&before)?;
            targets.insert(
                key,
                ReplayTarget {
                    spans: vec![WriteSpan { physical_offset: physical, source_offset: 0, length: cluster as u64 }],
                    mirror: None,
                    bytes: bytes_index,
                    before: before_index,
                    state: ReplayState::Raw { verified_sectors: 0 },
                    changed: false,
                    undo: false,
                },
            )?;
        }
        let mut t = targets.get(key)?.ok_or_else(|| reject("missing raw target"))?;
        let mut bytes = target_images.get(t.bytes)?;
        let old = bytes.clone();
        match code {
            operation::UPDATE_NONRESIDENT_VALUE => {
                let lo = start.max(i * cluster);
                let hi = end.min((i + 1) * cluster);
                if op.redo_code == operation::UPDATE_NONRESIDENT_VALUE
                    && op.undo_code == operation::UPDATE_NONRESIDENT_VALUE
                    && op.redo.len() == op.undo.len()
                    && !op.redo.is_empty()
                {
                    let expected = if undo { op.redo } else { op.undo };
                    let replacement = if undo { op.undo } else { op.redo };
                    let current = &bytes[lo - i * cluster..hi - i * cluster];
                    let from = lo - start;
                    let to = hi - start;
                    if current != &expected[from..to] && current != &replacement[from..to] {
                        let sector = (lo - i * cluster) / NTFS_SECTOR_BYTES;
                        let bitmap =
                            open.kind == ATTR_BITMAP || (owner == system_record::BITMAP && open.kind == ATTR_DATA);
                        let first = sector < u64::BITS as usize && !t.state.sector_verified(sector);
                        let known = if !undo && bitmap && first && lo % NTFS_SECTOR_BYTES == 0 {
                            match evidence.as_deref_mut() {
                                Some(proof) => {
                                    proof.later_bitmap_image(open, op, lsn, physical, cluster, current)?
                                }
                                None => false,
                            }
                        } else {
                            false
                        };
                        if !known {
                            return Err(reject("raw replay preimage does not match logged bytes"));
                        }
                        // Rebuild this sector from the oldest preimage in the
                        // private plan; subsequent redo/undo still checks every
                        // transition. Keep its real disk preimage for commit.
                        bytes[lo - i * cluster..hi - i * cluster].copy_from_slice(&expected[from..to]);
                    }
                    let sector = (lo - i * cluster) / NTFS_SECTOR_BYTES;
                    if lo % NTFS_SECTOR_BYTES == 0 && hi - lo == NTFS_SECTOR_BYTES && sector < u64::BITS as usize {
                        t.state.verify_sector(sector);
                    }
                }
                let dest = &mut bytes[lo - i * cluster..hi - i * cluster];
                let value = &data[lo - start..hi - start];
                if owner == system_record::BITMAP && open.kind == ATTR_DATA {
                    let units = boot.total_sectors / u64::from(boot.sectors_per_cluster);
                    let byte = offset.checked_add(lo as u64).ok_or_else(|| reject("bitmap offset overflow"))?;
                    check_bitmap_padding(byte, units, dest, value)?;
                    if op.redo_code == op.undo_code && op.redo.len() == op.undo.len() {
                        let inverse = if undo { op.redo } else { op.undo };
                        check_bitmap_padding(byte, units, &inverse[lo - start..hi - start], value)?;
                    }
                }
                dest.copy_from_slice(value);
            }
            operation::SET_BITMAP_BITS | operation::CLEAR_BITMAP_BITS => {
                let first =
                    origin * BITMAP_BITS_PER_BYTE as usize + u32_at(data, BITMAP_RANGE_FIRST_OFFSET)? as usize;
                let end = first + u32_at(data, BITMAP_RANGE_COUNT_OFFSET)? as usize;
                for bit in first.max(i * cluster * BITMAP_BITS_PER_BYTE as usize)
                    ..end.min((i + 1) * cluster * BITMAP_BITS_PER_BYTE as usize)
                {
                    let cell = &mut bytes[bit / BITMAP_BITS_PER_BYTE as usize - i * cluster];
                    if code == operation::SET_BITMAP_BITS {
                        *cell |= 1 << (bit % BITMAP_BITS_PER_BYTE as usize);
                    } else {
                        *cell &= !(1 << (bit % BITMAP_BITS_PER_BYTE as usize));
                    }
                }
            }
            _ => {}
        }
        t.changed |= bytes != old;
        target_images.replace(t.bytes, &bytes)?;
        t.undo |= undo;
        targets.replace(key, &t)?;
    }
    Ok(())
}

fn mft_data_open(mft: &MftRecord<'_>) -> io::Result<OpenAttribute> {
    Ok(OpenAttribute {
        reference: ntfs_rs::mft::file_reference(system_record::MFT, mft.sequence_number()?)?,
        kind: ATTR_DATA,
        index_bytes: 0,
        name: Vec::new(),
    })
}

/// Physical spans of one MFT record through the current $MFT:$DATA,
/// following record 0's attribute list into $MFT extension records.
fn mft_record_spans<R: ReadAt, D: ReadAt>(
    volume: &mut Volume<R>,
    disk: &mut D,
    boot: ntfs_rs::boot::BootSector,
    mft: &MftRecord<'_>,
    targets: &TargetTable,
    target_images: &RecordStore,
    number: u64,
) -> io::Result<Vec<WriteSpan>> {
    let open = mft_data_open(mft)?;
    let offset =
        number.checked_mul(u64::from(boot.record_bytes)).ok_or_else(|| reject("MFT record offset overflow"))?;
    stream_spans(volume, disk, boot, mft, mft, &open, offset, u64::from(boot.record_bytes), targets, target_images)
}

/// Inventory $MFT:$DATA in bounded logical windows for write-set checks.
fn mft_extents_into<R: ReadAt, D: ReadAt>(
    protected: &mut checker::consistency::DiskInventory,
    volume: &mut Volume<R>,
    disk: &mut D,
    boot: ntfs_rs::boot::BootSector,
    mft: &MftRecord<'_>,
    targets: &TargetTable,
    target_images: &RecordStore,
) -> io::Result<()> {
    let size = named(mft, ATTR_DATA, &[])?.data_size()?;
    let open = mft_data_open(mft)?;
    let mut offset = 0_u64;
    while offset < size {
        let length = (size - offset).min(MFT_SCAN_WINDOW_BYTES);
        for span in stream_spans(volume, disk, boot, mft, mft, &open, offset, length, targets, target_images)? {
            let end = span.physical_offset.checked_add(span.length).ok_or_else(|| reject("MFT extent overflow"))?;
            protected.push([span.physical_offset, end, PROTECTED_MFT_RANGE, 0])?;
        }
        offset += length;
    }
    Ok(())
}

/// The decoded $MFTMirr copy of a mirrored $MFT record whose primary
/// copy an interrupted write tore; None for a record Windows does not
/// mirror or a mirror copy that is not whole either.
fn mirrored_record<D: ReadAt>(
    disk: &mut D,
    boot: ntfs_rs::boot::BootSector,
    owner: u64,
    logical: u64,
    size: usize,
) -> io::Result<Option<Vec<u8>>> {
    let end = logical.checked_add(size as u64).ok_or_else(|| reject("mirror overflow"))?;
    if owner != system_record::MFT || end > boot.mirrored_bytes() {
        return Ok(None);
    }
    let mirror = boot
        .mft_mirror_lcn
        .checked_mul(u64::from(boot.cluster_bytes))
        .and_then(|base| base.checked_add(logical))
        .ok_or_else(|| reject("mirror overflow"))?;
    let mut bytes = vec![0; size];
    disk.read_exact_at(mirror, &mut bytes)?;
    Ok(MftRecord::parse(&mut bytes, boot.bytes_per_sector).is_ok().then_some(bytes))
}

fn stream_spans<R: ReadAt, D: ReadAt>(
    volume: &mut Volume<R>,
    disk: &mut D,
    boot: ntfs_rs::boot::BootSector,
    mft: &MftRecord<'_>,
    base: &MftRecord<'_>,
    open: &OpenAttribute,
    offset: u64,
    length: u64,
    targets: &TargetTable,
    target_images: &RecordStore,
) -> io::Result<Vec<WriteSpan>> {
    let end = offset.checked_add(length).ok_or_else(|| reject("stream range overflow"))?;
    let mut spans = Vec::new();
    // The byte range of the stream that one segment maps.
    let segment = |a: Attribute<'_>| -> io::Result<(u64, u64)> {
        if !a.nonresident || a.flags()? != ntfs_rs::mft::attribute_layout::NO_FLAGS {
            return Err(reject("nonresident ordinary metadata extent required"));
        }
        let start = a
            .first_vcn()?
            .checked_mul(u64::from(boot.cluster_bytes))
            .ok_or_else(|| reject("extent start overflow"))?;
        let stop = a
            .last_vcn()?
            .checked_add(1)
            .and_then(|n| n.checked_mul(u64::from(boot.cluster_bytes)))
            .ok_or_else(|| reject("extent end overflow"))?;
        Ok((start, stop))
    };
    let mut include = |a: Attribute<'_>| -> io::Result<()> {
        let (start, stop) = segment(a)?;
        let from = offset.max(start);
        let to = end.min(stop);
        if from < to {
            plan_nonresident_recovery(a, boot, from, to - from, |mut s| {
                s.source_offset += from - offset;
                spans.push(s);
                Ok(())
            })?;
        }
        Ok(())
    };
    let mut list = None;
    let mut base_covers = false;
    for a in base.attributes() {
        let a = a?;
        if a.kind == open.kind && a.name_utf16le()? == open.name {
            let (start, stop) = segment(a)?;
            base_covers |= start <= offset && end <= stop;
            include(a)?;
        }
        if a.kind == ATTR_ATTRIBUTE_LIST {
            if list.replace(a).is_some() {
                return Err(reject("duplicate attribute list"));
            }
        }
    }
    // A range the base record maps by itself needs no extension record.
    // $MFT's own extension records lie in such a range, and after a power
    // cut one of them may still await the redo that this lookup serves.
    if let Some(list) = list.filter(|_| !base_covers) {
        let size = list.data_size()?;
        let size = size as usize;
        let backing = checker::consistency::scratch_file()?;
        backing.set_len(size as u64)?;
        let mut mapped = if size == 0 { None } else { Some(unsafe { memmap2::MmapMut::map_mut(&backing)? }) };
        let mut empty = [];
        let bytes = mapped.as_deref_mut().unwrap_or(&mut empty);
        if list.nonresident {
            let mut read_error = None;
            let mapped = plan_nonresident_recovery(list, boot, 0, size as u64, |s| {
                let result = (|| -> io::Result<()> {
                    let destination = &mut bytes[s.source_offset as usize..(s.source_offset + s.length) as usize];
                    disk.read_exact_at(s.physical_offset, destination)?;
                    let cluster = u64::from(boot.cluster_bytes);
                    let fragment_end = s.physical_offset + s.length;
                    let mut at = s.physical_offset / cluster * cluster;
                    while at < fragment_end {
                        if let Some(target) = targets.get((at, cluster as usize))? {
                            if target.state.kind() == ReplayTargetKind::Raw {
                                let target_bytes = target_images.get(target.bytes)?;
                                let from = at.max(s.physical_offset);
                                let to = (at + cluster).min(fragment_end);
                                let src = (from - at) as usize;
                                let dst = (from - s.physical_offset) as usize;
                                destination[dst..dst + (to - from) as usize]
                                    .copy_from_slice(&target_bytes[src..src + (to - from) as usize]);
                            }
                        }
                        at = at.checked_add(cluster).ok_or_else(|| reject("cluster offset overflow"))?;
                    }
                    Ok(())
                })();
                if let Err(error) = result {
                    read_error = Some(error);
                    return Err(ntfs_rs::Error::Io);
                }
                Ok(())
            });
            if let Some(error) = read_error {
                return Err(error);
            }
            mapped?;
        } else {
            bytes.copy_from_slice(list.resident_value()?);
        }
        let mut seen = checker::consistency::DiskInventory::new();
        for e in ntfs_rs::attrlist::AttributeList::new(&bytes) {
            let e = e?;
            if e.kind != open.kind || e.name_utf16le != open.name {
                continue;
            }
            seen.push([e.first_vcn, u64::from(e.attribute_id), e.file_reference, 0])?;
            if e.file_reference == open.reference {
                continue;
            }
            let number = ntfs_rs::mft::reference_number(e.file_reference);
            let mut record = vec![0; boot.record_bytes as usize];
            let data = named(mft, ATTR_DATA, &[])?;
            let mut record_spans = Vec::new();
            let direct = plan_nonresident_recovery(
                data,
                boot,
                number * u64::from(boot.record_bytes),
                u64::from(boot.record_bytes),
                |s| {
                    record_spans.push(s);
                    Ok(())
                },
            );
            if direct.is_err() {
                record_spans.clear();
                let mapped = checker::consistency::mft_image(volume)?;
                let mapped = MftRecord::from_decoded(&mapped)?;
                plan_nonresident_recovery(
                    named(&mapped, ATTR_DATA, &[])?,
                    boot,
                    number * u64::from(boot.record_bytes),
                    u64::from(boot.record_bytes),
                    |s| {
                        record_spans.push(s);
                        Ok(())
                    },
                )?;
            }
            let key = (
                record_spans.first().ok_or_else(|| reject("missing extension extent"))?.physical_offset,
                record.len(),
            );
            // The listed extension, as this base names it.
            let current = |record: &[u8]| -> io::Result<bool> {
                let extension = MftRecord::from_decoded(record)?;
                Ok(u64::from(extension.sequence_number()?)
                    == u64::from(ntfs_rs::mft::reference_sequence(e.file_reference))
                    && extension.base_file_reference()? == open.reference)
            };
            let planned = match targets.get(key)? {
                Some(t) => {
                    record.copy_from_slice(&target_images.get(t.bytes)?);
                    current(&record)?
                }
                None => false,
            };
            // After a power cut the planned image of an extension record
            // can still be the one from before it joined this base while
            // the record on disk is already current, and the reverse.
            // Either one that belongs to this base names its extents.
            if !planned {
                for span in &record_spans {
                    disk.read_exact_at(
                        span.physical_offset,
                        &mut record[span.source_offset as usize..(span.source_offset + span.length) as usize],
                    )?;
                }
                let on_disk = MftRecord::parse(&mut record, boot.bytes_per_sector).is_ok() && current(&record)?;
                if !on_disk {
                    // The redo that initializes it comes later in this history.
                    match targets.later_extensions.get(&key.0) {
                        Some(later) if current(later)? => record.copy_from_slice(later),
                        _ => return Err(reject("stale or foreign extension reference")),
                    }
                }
            }
            let extension = MftRecord::from_decoded(&record)?;
            let mut found = false;
            for a in extension.attributes() {
                let a = a?;
                if a.id == e.attribute_id && a.kind == open.kind && a.name_utf16le()? == open.name {
                    if found || a.first_vcn()? != e.first_vcn {
                        return Err(reject("ambiguous extension attribute"));
                    }
                    include(a)?;
                    found = true;
                }
            }
            if !found {
                return Err(reject("missing extension attribute"));
            }
        }
        let mut ordered = seen.finish()?;
        let mut previous = None;
        while let Some(row) = checker::consistency::inventory_next(&mut ordered)? {
            if previous == Some(row) {
                return Err(reject("duplicate recovery extent entry"));
            }
            previous = Some(row);
        }
    }
    spans.sort_by_key(|s| s.source_offset);
    let mut covered = 0;
    for s in &spans {
        if s.source_offset != covered {
            return Err(reject("stream extent gap or overlap"));
        }
        covered += s.length;
    }
    if covered != length {
        return Err(reject("incomplete stream extent mapping"));
    }
    Ok(spans)
}

#[cfg(test)]
mod state_tests {
    include!("../tests/recovery/replay_state_tests.rs");
}
