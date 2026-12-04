//! Module: ntfs_rs::stream_writer
//! Purpose: Write and resize DATA streams through bounded transactions.
//! Created: 2026-10-01
//! Architecture: Writer operations edit MFT and allocation images in caller-owned scratch.
//! Append windows and preallocations lie past the initialized size and are
//! not zeroed on disk; new bytes are durable before the commit that publishes
//! them; initialized overwrites touch no metadata. Adapters own serialization
//! and barriers.

use super::allocation::{bitmap_tail_start, BITMAP_PATCHES, NAMESPACE_BITMAP_RESERVE};
use super::bytes::{u16_at, u32_at};
use super::change_journal as usn;
use super::mft::{reference_number, reference_sequence};
use super::mft::{Attribute, MftRecord, ATTR_DATA};
use super::record_edit as edit;
use super::resident_writer::unnamed;
use super::resident_writer::{WriteIo, Writer, MAX_WRITE, METADATA_SCRATCH_BYTES};
use super::tx::{stage, Tx, IO_CHUNK};
use super::volume::{ReadAt, Volume};
use super::write_plan::{plan_nonresident_overwrite, plan_nonresident_recovery};
use super::{Error, Result};

/// Bytes one resize step may allocate or free, and one fallocate
/// transaction first attempts.
const STEP_BYTES: u64 = 64 * 1024 * 1024;
/// A contiguous allocation can start partway through its first bitmap sector.
const PARTIAL_BITMAP_SECTORS: usize = 1;
/// Bytes one write may allocate before the file is grown separately.
pub(super) const GROW_BYTES: u64 = 2 * 1024 * 1024;
/// Smallest append window, and the file size from which appends get one.
const WINDOW_BYTES: u64 = 64 * 1024;

/// The clusters a byte budget covers on a volume: at least one.
fn budget(bytes: u64, cluster: u64) -> u64 {
    (bytes / cluster).max(1)
}

fn step_bytes(cluster: u64) -> u64 {
    let bitmap_clusters = (BITMAP_PATCHES - NAMESPACE_BITMAP_RESERVE - PARTIAL_BITMAP_SECTORS) as u64
        * super::allocation::CLUSTERS_PER_BITMAP_SECTOR;
    STEP_BYTES.min(bitmap_clusters * cluster).max(cluster)
}
/// Assembly buffer for blocks that are not entirely caller data.
const CHUNK: usize = 1 << 16;
/// Journal scratch handed to Tx::commit.
const JOURNAL: usize = 64 * 1024;
/// Resident bytes carried across a resident-to-nonresident conversion.
const SAVED: usize = 1024;

enum Op<'a> {
    Write(u64, &'a [u8]),
    Resize(u64),
    Allocate(u64, bool),
}

/// Grow(to): the operation needs the file resized to to first (a resize
/// step that is not yet complete reports the same thing).
enum Step {
    Done,
    Grow(u64),
    Preallocate(u64),
    Allocate(u64, u64),
}

impl Writer {
    /// Restore missing allocation bits in one logical $Bitmap sector. The
    /// caller freezes the volume and holds the writer lock. The offset is a
    /// hint only: derive ownership again from live MFT records, and never
    /// accept replacement bitmap bytes from userspace. Clearing unowned bits
    /// requires the complete offline audit and stays in the spotfix planner.
    pub fn repair_allocation_sector<I: WriteIo>(
        &mut self,
        io: &mut I,
        logical: u64,
        scratch: &mut [u8],
    ) -> Result<bool> {
        if !self.initialized || self.failed {
            return Err(Error::Io);
        }
        if scratch.len() < METADATA_SCRATCH_BYTES {
            return Err(Error::Truncated);
        }
        if logical % 512 != 0 {
            return Err(Error::InvalidAttribute);
        }
        self.drain(io, scratch)?;
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, rest) = Tx::new(self, &mut volume, scratch)?;
        let record_bytes = tx.record_bytes();
        if rest.len() < JOURNAL + record_bytes + 3 * 512 {
            return Err(Error::Truncated);
        }
        let (journal, rest) = rest.split_at_mut(JOURNAL);
        let (raw, rest) = rest.split_at_mut(record_bytes);
        let (bits, rest) = rest.split_at_mut(512);
        let (owned, rest) = rest.split_at_mut(512);
        let current = &mut rest[..512];
        owned.fill(0);
        let first = logical.checked_mul(8).ok_or(Error::Overflow)?;
        let limit = self.boot.total_sectors / u64::from(self.boot.sectors_per_cluster);
        if first >= limit {
            return Err(Error::InvalidRunlist);
        }
        let end = first.saturating_add(4096).min(limit);
        super::allocation::visit_owned_runs(
            &mut volume,
            &MftRecord::from_decoded(tx.mft_zero())?,
            raw,
            bits,
            |_, _, run| {
                let start = run.lcn.ok_or(Error::InvalidRunlist)?;
                let stop = start.checked_add(run.len).ok_or(Error::Overflow)?.min(end);
                for bit in start.max(first)..stop {
                    owned[((bit - first) / 8) as usize] |= 1 << (bit % 8);
                }
                Ok(())
            },
        )?;
        let bitmap = MftRecord::from_decoded(tx.bitmap_record)?;
        let allocation = unnamed(&bitmap, ATTR_DATA)?;
        if allocation.data_size()? < limit.div_ceil(8) {
            return Err(Error::InvalidAttribute);
        }
        current.fill(0xff);
        let size = (allocation.data_size()? - logical).min(512) as usize;
        volume.read_attribute(allocation, logical, &mut current[..size])?;
        let mut changed = false;
        for bit in first..end {
            let byte = ((bit - first) / 8) as usize;
            let mask = 1 << (bit % 8);
            if owned[byte] & mask != 0 && current[byte] & mask == 0 {
                tx.clusters.change(&mut volume, allocation, bit, 1, true, limit)?;
                changed = true;
            }
        }
        if !changed {
            return Ok(false);
        }
        drop(volume);
        tx.commit(self, io, journal)?;
        self.drain(io, scratch)?;
        Ok(true)
    }

    /// Repair referenced allocation bits and one proven cross-linked DATA
    /// interval. Caller quiesces data/mmap/DIO on the mounted volume. A full
    /// physical-record inventory proves new space has no surviving owner.
    /// Return bits: 1 = allocation repaired, 2 = a shared interval relocated.
    pub fn repair_data<I: WriteIo>(&mut self, io: &mut I, reference: u64, scratch: &mut [u8]) -> Result<u32> {
        use super::allocation::visit_owned_runs;
        use super::runlist::{DataRuns, Extent};
        if !self.initialized || self.failed {
            return Err(Error::Io);
        }
        if scratch.len() < METADATA_SCRATCH_BYTES {
            return Err(Error::Truncated);
        }
        let number = reference_number(reference);
        if number < 24 || reference_sequence(reference) == 0 {
            return Err(Error::Unsupported);
        }
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, rest) = Tx::new(self, &mut volume, scratch)?;
        let record_bytes = tx.record_bytes();
        if rest.len() < JOURNAL + CHUNK + record_bytes + 2 * 512 {
            return Err(Error::Truncated);
        }
        let (journal, rest) = rest.split_at_mut(JOURNAL);
        let (raw, rest) = rest.split_at_mut(record_bytes);
        let (bits, rest) = rest.split_at_mut(512);
        let (map, chunk) = rest.split_at_mut(512);
        let file = tx.load_record(&mut volume, reference)?;
        let record = MftRecord::from_decoded(tx.record(file))?;
        if record.flags()? & 2 != 0
            || record.base_file_reference()? != 0
            || record.local_attribute(super::mft::ATTR_ATTRIBUTE_LIST, &[])?.is_some()
            || super::bytes::u64_at(tx.record(file), 8)? > self.current_lsn
        {
            return Err(Error::Unsupported);
        }
        let data = unnamed(&record, ATTR_DATA)?;
        if !data.nonresident {
            return Ok(0);
        }
        if data.flags()? != 0 || data.first_vcn()? != 0 || data.allocated_size()? > 64 * 1024 * 1024 {
            return Err(Error::Unsupported);
        }
        let at = data.record_offset();
        let id = u16_at(tx.record(file), at + 14)?;
        let empty = Extent { vcn: 0, len: 0, lcn: None };
        let mut runs = [empty; 64];
        let mut count = 0;
        for run in DataRuns::new(data.data_runs()?, 0) {
            let run = run?;
            if count == 62 || run.lcn.is_none() {
                return Err(Error::Unsupported);
            }
            runs[count] = run;
            count += 1;
        }
        let mut collision = None;
        visit_owned_runs(&mut volume, &MftRecord::from_decoded(tx.mft_zero())?, raw, bits, |owner, attr, other| {
            let other_start = other.lcn.ok_or(Error::InvalidRunlist)?;
            for (i, run) in runs[..count].iter().enumerate() {
                if owner == number && attr == id && other.vcn == run.vcn {
                    continue;
                }
                let start = run.lcn.ok_or(Error::InvalidRunlist)?.max(other_start);
                let end = (run.lcn.unwrap() + run.len).min(other_start + other.len);
                if start < end && collision.is_none() {
                    collision = Some((i, start, (end - start).min(256)));
                }
            }
            Ok(())
        })?;
        // Only set referenced bits. Never free old shared clusters: another
        // surviving owner still references every byte of the cloned interval.
        let mut changed = 0;
        {
            let bitmap = MftRecord::from_decoded(tx.bitmap_record)?;
            let allocation = unnamed(&bitmap, ATTR_DATA)?;
            let limit = self.boot.total_sectors / u64::from(self.boot.sectors_per_cluster);
            for run in &runs[..count] {
                let mut bit = run.lcn.unwrap();
                let end = bit.checked_add(run.len).ok_or(Error::Overflow)?;
                while bit < end {
                    let logical = bit / 4096 * 512;
                    volume.read_attribute(allocation, logical, map)?;
                    tx.clusters.overlay(logical, map);
                    let stop = end.min((bit / 4096 + 1) * 4096);
                    while bit < stop {
                        if map[(bit / 8 - logical) as usize] & (1 << (bit % 8)) == 0 {
                            tx.clusters.change(&mut volume, allocation, bit, 1, true, limit)?;
                            changed |= 1;
                        }
                        bit += 1;
                    }
                }
            }
        }
        if let Some((index, old, length)) = collision {
            let new = tx.allocate_clusters(&mut volume, length, None)?;
            visit_owned_runs(&mut volume, &MftRecord::from_decoded(tx.mft_zero())?, raw, bits, |_, _, run| {
                let lcn = run.lcn.ok_or(Error::InvalidRunlist)?;
                if new < lcn + run.len && lcn < new + length {
                    return Err(Error::InvalidRunlist);
                }
                Ok(())
            })?;
            let source = runs[index];
            let prefix = old - source.lcn.unwrap();
            let mut replacement = [empty; 64];
            let mut n = 0;
            for (i, &run) in runs[..count].iter().enumerate() {
                if i != index {
                    replacement[n] = run;
                    n += 1;
                    continue;
                }
                if prefix != 0 {
                    replacement[n] = Extent { len: prefix, ..run };
                    n += 1;
                }
                replacement[n] = Extent { vcn: run.vcn + prefix, len: length, lcn: Some(new) };
                n += 1;
                let tail = run.len - prefix - length;
                if tail != 0 {
                    replacement[n] = Extent { vcn: run.vcn + prefix + length, len: tail, lcn: Some(old + length) };
                    n += 1;
                }
            }
            edit::set_runs(tx.record_mut(file), at, &replacement[..n])?;
            if edit::used(tx.record(file))? > tx.record_bytes() {
                return Err(Error::NoSpace);
            }
            edit::validate(tx.record(file))?;
            let cluster = tx.cluster_bytes();
            let mut copied = 0;
            while copied < length * cluster {
                let n = ((length * cluster - copied) as usize).min(CHUNK);
                volume.reader_mut().read_exact_at(old * cluster + copied, &mut chunk[..n])?;
                stage(self, &mut **volume.reader_mut(), &[(new * cluster + copied, &chunk[..n])], true)?;
                copied += n as u64;
            }
            changed |= 2;
        }
        if changed == 0 {
            return Ok(0);
        }
        drop(volume);
        tx.commit(self, io, journal)?;
        self.drain(io, scratch)?;
        for window in &mut self.windows {
            if window.0 == reference {
                *window = (0, 0, 0);
            }
        }
        Ok(changed)
    }

    /// Write data at offset, extending the stream as needed. Bytes between
    /// the old end and offset read as zero.
    pub fn write<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        offset: u64,
        data: &[u8],
        scratch: &mut [u8],
    ) -> Result<()> {
        if data.len() > MAX_WRITE {
            return Err(Error::Unsupported);
        }
        if data.is_empty() {
            return Ok(());
        }
        for _ in 0..3 {
            match self.step(io, reference, &[], Op::Write(offset, data), scratch)? {
                Step::Done => return Ok(()),
                Step::Grow(to) => self.resize(io, reference, to, scratch)?,
                Step::Preallocate(to) => self.allocate_file(io, reference, to, true, scratch)?,
                Step::Allocate(offset, length) => {
                    self.fallocate(io, reference, offset, length, 1, scratch)?;
                }
            }
        }
        Err(Error::Unsupported)
    }

    /// Set the stream length. Growth is zero-filled lazily (initialized size
    /// stays put); every step allocates or frees at least one cluster.
    pub fn resize<I: WriteIo>(&mut self, io: &mut I, reference: u64, size: u64, scratch: &mut [u8]) -> Result<()> {
        for w in &mut self.windows {
            if w.0 == reference {
                w.1 = 0;
                w.2 = 0;
            }
        }
        while let Step::Grow(_) = self.step(io, reference, &[], Op::Resize(size), scratch)? {}
        Ok(())
    }

    /// Add an empty named $DATA to an existing EFS file using its recipient key.
    pub fn create_efs_stream<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        name: &[u8],
        scratch: &mut [u8],
    ) -> Result<()> {
        use super::mft::{attribute_layout as af, system_record};
        if !self.initialized || self.failed {
            return Err(Error::Io);
        }
        if scratch.len() < METADATA_SCRATCH_BYTES || reference_number(reference) < system_record::RESERVED {
            return Err(Error::Unsupported);
        }
        let width = super::upcase::CODE_UNIT_BYTES;
        if name.is_empty()
            || name.len() % width != 0
            || name.len() / width > usize::from(u8::MAX)
            || super::bytes::units(name).any(|c| [0, b':' as u16, b'/' as u16, b'\\' as u16].contains(&c))
        {
            return Err(Error::InvalidAttribute);
        }
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, rest) = Tx::new(self, &mut volume, scratch)?;
        let (journal, work) = rest.split_at_mut(JOURNAL);
        let slot = tx.load_family(&mut volume, reference)?;
        tx.load_upcase(&mut volume)?;
        let record = MftRecord::from_decoded(tx.record(slot))?;
        if record.flags()? != 1
            || record.base_file_reference()? != 0
            || super::std_info::read(&record)?.attributes & super::std_info::ENCRYPTED == 0
        {
            return Err(Error::Unsupported);
        }
        for attr in record.attributes() {
            let attr = attr?;
            if attr.kind == ATTR_DATA
                && super::index_tree::names_equal_ignoring_case(tx.upcase, attr.name_utf16le()?, name)
            {
                return Err(Error::Exists);
            }
        }
        let data = super::resident_writer::writable_stream(&record, ATTR_DATA, &[])?;
        super::encoded_stream::read(&mut volume, &record, data, 0, &mut [], work, true)?;
        let len = edit::build_nonresident(ATTR_DATA, name, &[], 0, 0, 0, work)?;
        edit::p16(work, af::FLAGS_OFFSET, af::ENCRYPTED)?;
        let attribute = &work[..len];
        let at = edit::insertion_offset(tx.record(slot), attribute, Some(tx.upcase))?;
        edit::insert_at(tx.record_mut(slot), attribute, at)?;
        self.file_change(&mut tx, &mut volume, slot, usn::STREAM_CHANGE | usn::CLOSE)?;
        drop(volume);
        tx.commit(self, io, journal)
    }

    /// Write the default stream or an existing encrypted named stream. An exact
    /// UTF-16LE name keeps the target distinct from other streams on the file.
    pub fn write_stream<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        name: &[u8],
        offset: u64,
        data: &[u8],
        scratch: &mut [u8],
    ) -> Result<()> {
        if name.is_empty() {
            return self.write(io, reference, offset, data, scratch);
        }
        if data.len() > MAX_WRITE {
            return Err(Error::Unsupported);
        }
        if data.is_empty() {
            return Ok(());
        }
        self.step(io, reference, name, Op::Write(offset, data), scratch)?;
        Ok(())
    }

    /// Resize the selected stream without disturbing the default stream's append window.
    pub fn resize_stream<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        name: &[u8],
        size: u64,
        scratch: &mut [u8],
    ) -> Result<()> {
        if name.is_empty() {
            return self.resize(io, reference, size, scratch);
        }
        self.step(io, reference, name, Op::Resize(size), scratch)?;
        Ok(())
    }

    /// Reserve real clusters without initializing them; reads past initialized
    /// size remain zero. Explicit preallocation survives close and remount.
    pub fn allocate_file<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        end: u64,
        keep_size: bool,
        scratch: &mut [u8],
    ) -> Result<()> {
        while let Step::Grow(_) = self.step(io, reference, &[], Op::Allocate(end, keep_size), scratch)? {}
        for w in &mut self.windows {
            if w.0 == reference {
                *w = (0, 0, 0);
            }
        }
        Ok(())
    }

    /// Linux allocation/range operations. One transaction can change only
    /// BITMAP_PATCHES bitmap sectors, so preallocation and hole punching run
    /// as pieces bounded by geometry and the bitmap plan, halving a piece
    /// that does not fit. NoSpace can still reflect mapping capacity.
    /// As on other Linux filesystems, a failure can leave earlier pieces applied.
    pub fn fallocate<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        offset: u64,
        length: u64,
        mode: u32,
        scratch: &mut [u8],
    ) -> Result<u64> {
        if !matches!(mode, 0 | 1 | 3) || length == 0 || !self.initialized || self.failed {
            return self.fallocate_once(io, reference, offset, length, mode, scratch);
        }
        let end = offset.checked_add(length).ok_or(Error::Overflow)?;
        let block = u64::from(self.boot.cluster_bytes);
        let mut piece = step_bytes(block);
        let mut at = offset;
        loop {
            // Interior boundaries are cluster-aligned, so every piece keeps
            // the request's own partial-cluster edges.
            let next = (at / block * block).checked_add(piece).ok_or(Error::Overflow)?.min(end);
            let last = next == end;
            // Only the final piece of an ordinary allocation publishes the new size.
            let piece_mode = if mode == 0 && !last { 1 } else { mode };
            match self.fallocate_once(io, reference, at, next - at, piece_mode, scratch) {
                Ok(size) if last => return Ok(size),
                Ok(_) => at = next,
                Err(Error::NoSpace) if piece > block => piece = (piece / 2 / block).max(1) * block,
                Err(error) => return Err(error),
            }
        }
    }

    /// One fallocate transaction: new mappings and released clusters are
    /// published together; replacement data precedes the commit.
    fn fallocate_once<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        offset: u64,
        length: u64,
        mode: u32,
        scratch: &mut [u8],
    ) -> Result<u64> {
        // A resident file is first given clusters, then the step runs again:
        // here, not from within the step, whose frame is too large to lie
        // beneath another operation and its commit on a kernel stack.
        loop {
            let mut resident = false;
            let size = self.fallocate_step(io, reference, offset, length, mode, scratch, &mut resident)?;
            if !resident {
                return Ok(size);
            }
            self.allocate_file(io, reference, size.max(1), true, scratch)?;
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fallocate_step<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        offset: u64,
        length: u64,
        mode: u32,
        scratch: &mut [u8],
        resident: &mut bool,
    ) -> Result<u64> {
        if !matches!(mode, 0 | 1 | 3 | 8 | 16 | 17 | 32 | 64 | 65) || length == 0 {
            return Err(Error::InvalidAttribute);
        }
        let end = offset.checked_add(length).ok_or(Error::Overflow)?;
        if scratch.len() < METADATA_SCRATCH_BYTES || !self.initialized || self.failed {
            return Err(Error::Io);
        }
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, rest) = Tx::new(self, &mut volume, scratch)?;
        let (journal, rest) = rest.split_at_mut(JOURNAL);
        let (image, rest) = rest.split_at_mut(super::tx::RECORD_IMAGE);
        let block = &mut rest[..CHUNK];
        let cluster = tx.cluster_bytes();
        let slot = tx.load_family(&mut volume, reference)?;
        let family = MftRecord::from_decoded(tx.record(slot))?;
        if super::std_info::read(&family)?.attributes & (super::std_info::ENCRYPTED | super::std_info::COMPRESSED) != 0
            || unnamed(&family, ATTR_DATA)?.flags()? & !super::mft::attribute_layout::SPARSE != 0 {
            return Err(Error::Unsupported);
        }
        if self.has_change_journal() && mode == 3 {
            let data = unnamed(&MftRecord::from_decoded(tx.record(slot))?, ATTR_DATA)?;
            if data.nonresident {
                let init = data.initialized_size()?;
                let first_end = offset.next_multiple_of(cluster).min(end);
                self.copy_change_range(&mut tx, &mut volume, slot, offset, first_end.min(init), block)?;
                let last_start = end / cluster * cluster;
                if last_start >= first_end {
                    self.copy_change_range(&mut tx, &mut volume, slot, last_start.max(offset), end.min(init), block)?;
                }
            }
        }
        image.copy_from_slice(tx.record(slot));
        let record = MftRecord::from_decoded(image)?;
        if record.flags()? != 1 {
            return Err(Error::InvalidAttribute);
        }
        let old = unnamed(&record, ATTR_DATA)?;
        if old.flags()? & !0x8000 != 0 {
            return Err(Error::Unsupported);
        }
        let size = old.data_size()?;
        let init = old.initialized_size()?;
        let shift = mode == 8 || mode == 32;
        if shift && (offset % cluster != 0 || length % cluster != 0 || offset >= size || (mode == 8 && end >= size)) {
            return Err(Error::InvalidAttribute);
        }
        if mode == 3 && offset >= old.allocated_size()? {
            return Ok(size);
        }
        if !old.nonresident {
            // The caller gives the file clusters and runs the step again.
            *resident = true;
            return Ok(size);
        }
        let allocated = old.allocated_size()?;
        if init > size || size > allocated {
            return Err(Error::InvalidAttribute);
        }
        // Validate all old ownership before the first write, including ranges
        // to be released; no hole owns physical storage.
        let mut covered = 0u64;
        for r in super::runlist::DataRuns::new(old.data_runs()?, 0) {
            let r = r?;
            if r.vcn != covered {
                return Err(Error::InvalidRunlist);
            }
            covered = covered.checked_add(r.len).ok_or(Error::Overflow)?;
            if let Some(lcn) = r.lcn {
                if tx.protected_overlap(lcn, r.len)?
                    || lcn
                        .checked_add(r.len)
                        .and_then(|n| n.checked_mul(cluster))
                        .filter(|&n| n <= self.boot.total_sectors * u64::from(self.boot.bytes_per_sector))
                        .is_none()
                {
                    return Err(Error::InvalidRunlist);
                }
            }
        }
        if covered.checked_mul(cluster) != Some(allocated) {
            return Err(Error::InvalidRunlist);
        }
        let new_size = match mode {
            8 => size - length,
            32 => size.checked_add(length).ok_or(Error::Overflow)?,
            _ if mode & 1 != 0 => size,
            _ => size.max(end),
        };
        let new_init = match mode {
            8 if offset < init => offset.max(init.saturating_sub(length)),
            32 if offset < init => init.checked_add(length).ok_or(Error::Overflow)?,
            _ => init,
        }
        .min(new_size);
        let from = if mode == 3 { offset.div_ceil(cluster) } else { offset / cluster };
        let to = if mode == 3 { end / cluster } else { end.div_ceil(cluster) };
        let mut attr = [0u8; 128];
        let n = edit::build_nonresident(ATTR_DATA, &[], &[], 0, 0, 0, &mut attr)?;
        edit::p16(&mut attr, 12, old.flags()?)?;
        let at = old.record_offset();
        edit::remove(tx.record_mut(slot), at)?;
        let at = edit::insert(tx.record_mut(slot), &attr[..n])?;
        let mut logical = 0u64;
        let mut inserted = false;
        let limit = if matches!(mode, 3 | 8 | 32) { covered } else { covered.max(to) };
        let mut iterator = super::runlist::DataRuns::new(old.data_runs()?, 0);
        let mut source = 0u64;
        while source < limit {
            let r = if source < covered {
                iterator.next().ok_or(Error::InvalidRunlist)??
            } else {
                super::runlist::Extent { vcn: covered, len: limit - covered, lcn: None }
            };
            let mut v = r.vcn;
            let stop = r.vcn + r.len;
            while v < stop {
                if mode == 32 && !inserted && v >= from {
                    edit::append_extent(tx.record_mut(slot), at, None, length / cluster)?;
                    logical += length / cluster;
                    inserted = true;
                }
                let next = if v < from {
                    stop.min(from)
                } else if v < to {
                    stop.min(to)
                } else {
                    stop
                };
                let count = next - v;
                let lcn = r.lcn.map(|l| l + v - r.vcn);
                let inside = v >= from && v < to && mode != 32;
                if inside && matches!(mode, 3 | 8) {
                    if let Some(lcn) = lcn {
                        tx.free_clusters(&mut volume, lcn, count)?;
                    }
                    if mode == 3 {
                        edit::append_extent(tx.record_mut(slot), at, None, count)?;
                        logical += count;
                    }
                } else if inside && (matches!(mode, 16 | 17) || lcn.is_none()) {
                    let mut done = 0;
                    while done < count {
                        let mut n = (count - done).min(budget(step_bytes(cluster), cluster));
                        let (new_lcn, n) = loop {
                            match tx.allocate_data_run(&mut volume, n, None, true) {
                                Err(Error::NoSpace) if n > 1 => n = n.div_ceil(2),
                                other => break other?,
                            }
                        };
                        // Clusters wholly past the initialized size need no
                        // zeroes on disk: every reader returns zero there, and
                        // a later write zero-fills up to its own start.
                        let unread = !matches!(mode, 16 | 17) && (v + done) * cluster >= init;
                        let mut bytes = if unread { n * cluster } else { 0 };
                        while bytes < n * cluster {
                            let len = ((n * cluster - bytes) as usize).min(block.len());
                            block[..len].fill(0);
                            let start = (v + done) * cluster + bytes;
                            if matches!(mode, 16 | 17) {
                                // Preserve bytes outside an unaligned zero range.
                                let head = offset.min(init).min(start + len as u64);
                                if start < head {
                                    volume.read_attribute(old, start, &mut block[..(head - start) as usize])?;
                                }
                                let tail = end.max(start);
                                let keep = init.min(start + len as u64);
                                if tail < keep {
                                    volume.read_attribute(
                                        old,
                                        tail,
                                        &mut block[(tail - start) as usize..(keep - start) as usize],
                                    )?;
                                }
                            }
                            stage(
                                self,
                                &mut **volume.reader_mut(),
                                &[(new_lcn * cluster + bytes, &block[..len])],
                                true,
                            )?;
                            bytes += len as u64;
                        }
                        edit::append_extent(tx.record_mut(slot), at, Some(new_lcn), n)?;
                        logical += n;
                        done += n;
                    }
                    if let Some(lcn) = lcn {
                        tx.free_clusters(&mut volume, lcn, count)?;
                    }
                } else {
                    edit::append_extent(tx.record_mut(slot), at, lcn, count)?;
                    logical += count;
                }
                v = next;
            }
            source = stop;
        }
        if mode == 3 {
            // Edge bytes remain allocated. Zero only initialized bytes, with
            // all destinations validated before staging either edge.
            for (a, b) in [
                (offset, (offset.div_ceil(cluster) * cluster).min(end).min(init)),
                ((end / cluster * cluster).max(offset), end.min(init)),
            ] {
                if a >= b {
                    continue;
                }
                let r = super::runlist::DataRuns::new(old.data_runs()?, 0)
                    .find_map(|r| match r {
                        Ok(r) if r.vcn <= a / cluster && a / cluster < r.vcn + r.len => Some(Ok(r)),
                        Err(e) => Some(Err(e)),
                        _ => None,
                    })
                    .ok_or(Error::InvalidRunlist)??;
                if r.lcn.is_none() {
                    continue;
                }
                // An edge is shorter than a cluster, which may exceed the buffer.
                let zeroes = &mut block[..((b - a) as usize).min(CHUNK)];
                zeroes.fill(0);
                super::write_plan::plan_nonresident_recovery(old, self.boot, a, b - a, |span| {
                    for done in (0..span.length).step_by(zeroes.len()) {
                        let n = (span.length - done).min(zeroes.len() as u64) as usize;
                        stage(self, &mut **volume.reader_mut(), &[(span.physical_offset + done, &zeroes[..n])], false)?;
                    }
                    Ok(())
                })?;
            }
        }
        edit::set_sizes(
            tx.record_mut(slot),
            at,
            logical.checked_mul(cluster).ok_or(Error::Overflow)?,
            new_size,
            new_init,
        )?;
        let sparse = super::bytes::u16_at(tx.record(slot), at + 12)? & 0x8000 != 0;
        let si = edit::require(tx.record(slot), 0x10, &[])?;
        let value = edit::resident_value_offset(tx.record(slot), si)?;
        let flags = super::bytes::u32_at(tx.record(slot), value + 32)?;
        edit::p32(
            tx.record_mut(slot),
            value + 32,
            if sparse { flags | super::std_info::SPARSE } else { flags & !super::std_info::SPARSE },
        )?;
        let reason = if new_size < size {
            usn::TRUNCATE
        } else if new_size > size {
            usn::EXTEND
        } else {
            usn::OVERWRITE
        };
        let range_start = if shift { offset } else { offset.min(size) };
        let range_end = if shift { size.max(new_size) } else { end.min(size.max(new_size)) };
        self.data_change(&mut tx, &mut volume, slot, reason | usn::CLOSE, size.max(new_size), range_start, range_end)?;
        drop(volume);
        tx.commit(self, io, journal)?;
        for w in &mut self.windows {
            if w.0 == reference {
                *w = (0, 0, 0);
            }
        }
        Ok(new_size)
    }

    /// Replacing initialized bytes on a journaled volume must not expose new
    /// data before its USN is durable. Copy just the affected allocated clusters.
    fn copy_change_range<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        start: u64,
        end: u64,
        block: &mut [u8],
    ) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        let workspace = core::mem::take(&mut tx.family);
        let result = (|| {
            let image = &mut workspace[..super::tx::RECORD_IMAGE];
            image.copy_from_slice(tx.record(slot));
            let record = MftRecord::from_decoded(image)?;
            let stream = unnamed(&record, ATTR_DATA)?;
            let at = stream.record_offset();
            let cluster = tx.cluster_bytes();
            let first = start / cluster;
            let after = end.div_ceil(cluster);
            let initialized = stream.initialized_size()?;
            let allocated = stream.allocated_size()?;
            let size = stream.data_size()?;
            edit::truncate_runs(tx.record_mut(slot), at, 0)?;
            for extent in super::runlist::DataRuns::new(stream.data_runs()?, 0) {
                let run = extent?;
                let stop = run.vcn.checked_add(run.len).ok_or(Error::Overflow)?;
                let from = first.max(run.vcn);
                let to = after.min(stop);
                let Some(lcn) = run.lcn.filter(|_| from < to) else {
                    edit::append_extent(tx.record_mut(slot), at, run.lcn, run.len)?;
                    continue;
                };
                if from > run.vcn {
                    edit::append_run(tx.record_mut(slot), at, lcn, from - run.vcn)?;
                }
                let old_lcn = lcn.checked_add(from - run.vcn).ok_or(Error::Overflow)?;
                if tx.protected_overlap(old_lcn, to - from)? {
                    return Err(Error::InvalidRunlist);
                }
                for vcn in from..to {
                    let new = tx.allocate_clusters(volume, 1, None)?;
                    let logical = vcn.checked_mul(cluster).ok_or(Error::Overflow)?;
                    let mut copied = 0;
                    while copied < cluster {
                        let len = (cluster - copied).min(block.len() as u64) as usize;
                        let data = &mut block[..len];
                        data.fill(0);
                        let present = initialized.saturating_sub(logical + copied).min(len as u64) as usize;
                        if present > 0 {
                            volume.read_attribute(stream, logical + copied, &mut data[..present])?;
                        }
                        stage(self, &mut **volume.reader_mut(), &[(new * cluster + copied, data)], true)?;
                        copied += len as u64;
                    }
                    edit::append_run(tx.record_mut(slot), at, new, 1)?;
                }
                tx.free_clusters(volume, old_lcn, to - from)?;
                if stop > to {
                    edit::append_run(tx.record_mut(slot), at, lcn + (to - run.vcn), stop - to)?;
                }
            }
            edit::set_sizes(tx.record_mut(slot), at, allocated, size, initialized)
        })();
        tx.family = workspace;
        result
    }

    /// Return unused append-window clusters without changing the file length.
    #[inline(never)]
    fn stream_data_size<I: WriteIo>(&mut self, io: &mut I, reference: u64, scratch: &mut [u8]) -> Result<u64> {
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, _) = Tx::new(self, &mut volume, scratch)?;
        let slot = tx.load_family(&mut volume, reference)?;
        unnamed(&MftRecord::from_decoded(tx.record(slot))?, ATTR_DATA)?.data_size()
    }

    #[inline(never)]
    pub fn trim<I: WriteIo>(&mut self, io: &mut I, reference: u64, scratch: &mut [u8]) -> Result<()> {
        if !self.windows.iter().any(|w| w.0 == reference) {
            return Ok(());
        }
        if scratch.len() < METADATA_SCRATCH_BYTES {
            return Err(Error::Unsupported);
        }
        let size = self.stream_data_size(io, reference, scratch)?;
        self.resize(io, reference, size, scratch)?;
        for w in &mut self.windows {
            if w.0 == reference {
                *w = (0, 0, 0);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn step<I: WriteIo>(
        &mut self,
        io: &mut I,
        reference: u64,
        name: &[u8],
        op: Op<'_>,
        scratch: &mut [u8],
    ) -> Result<Step> {
        if !self.initialized || self.failed {
            return Err(Error::Io);
        }
        if scratch.len() < METADATA_SCRATCH_BYTES || reference_number(reference) < 16 {
            return Err(Error::Unsupported);
        }
        let end = match op {
            Op::Write(offset, data) => offset.checked_add(data.len() as u64).ok_or(Error::Overflow)?,
            Op::Resize(size) | Op::Allocate(size, _) => size,
        };
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, rest) = Tx::new(self, &mut volume, scratch)?;
        let cluster = tx.cluster_bytes();
        let (journal, work) = rest.split_at_mut(JOURNAL);
        let slot = tx.load_family(&mut volume, reference)?;
        let (mut at, resident_len) = {
            let record = MftRecord::from_decoded(tx.record(slot))?;
            if record.flags()? != 1 || record.base_file_reference()? != 0 {
                return Err(Error::Unsupported);
            }
            let attr = super::resident_writer::writable_stream(&record, ATTR_DATA, name)?;
            let flags = attr.flags()?;
            let attributes = super::std_info::read(&record)?.attributes;
            if !name.is_empty() && attributes & super::std_info::ENCRYPTED == 0 {
                return Err(Error::Unsupported);
            }
            if flags & (super::mft::attribute_layout::COMPRESSED | super::mft::attribute_layout::ENCRYPTED) != 0
                || attributes & (super::std_info::COMPRESSED | super::std_info::ENCRYPTED) != 0
            {
                let old_size = attr.data_size()?;
                let (offset, input, size) = match &op {
                    Op::Write(offset, data) => (*offset, *data, end.max(old_size)),
                    Op::Resize(size) => (0, &[][..], *size),
                    Op::Allocate(..) => return Err(Error::Unsupported),
                };
                super::encoded_stream::change(self, &mut tx, &mut volume, slot, name, offset, input, size, work)?;
                self.record_stream_change(&mut tx, &mut volume, slot, name, &op, old_size, size)?;
                drop(volume);
                tx.commit(self, io, journal)?;
                return Ok(Step::Done);
            }
            if attr.flags()? & !0x8000 != 0 {
                return Err(Error::Unsupported);
            }
            if attr.nonresident && attr.flags()? & 0x8000 != 0 {
                if let Op::Write(offset, data) = op {
                    let from = offset.min(attr.initialized_size()?) / cluster;
                    let to = (offset + data.len() as u64).div_ceil(cluster);
                    for run in super::runlist::DataRuns::new(attr.data_runs()?, 0) {
                        let run = run?;
                        if run.lcn.is_none() && run.vcn < to && from < run.vcn + run.len {
                            return Ok(Step::Allocate(from * cluster, (to - from) * cluster));
                        }
                    }
                }
            }
            let at = attr.record_offset();
            let len = if attr.nonresident { None } else { Some(u64::from(u32_at(tx.record(slot), at + 16)?)) };
            (at, len)
        };

        let (saved, chunk) = work.split_at_mut(SAVED);
        let chunk = chunk.get_mut(..CHUNK).ok_or(Error::Truncated)?;
        let mut converted = 0;
        if let Some(length) = resident_len {
            let rec = tx.record(slot);
            let value = usize::from(u16_at(rec, at + 20)?);
            let room = (edit::capacity(rec)? - edit::used(rec)? + edit::attr_len(rec, at)?)
                .saturating_sub(value)
                .min(512) as u64;
            let need = if matches!(op, Op::Resize(_)) { end } else { length.max(end) };
            if need <= room && !matches!(op, Op::Allocate(..)) {
                let (n, keep) = (need as usize, length.min(need) as usize);
                saved[..n].fill(0);
                saved[..keep].copy_from_slice(&edit::resident_value(rec, at)?[..keep]);
                if let Op::Write(offset, data) = op {
                    saved[offset as usize..offset as usize + data.len()].copy_from_slice(data);
                }
                edit::set_resident_value(tx.record_mut(slot), at, &saved[..n])?;
                self.record_stream_change(&mut tx, &mut volume, slot, name, &op, length, need)?;
                drop(volume);
                tx.commit(self, io, journal)?;
                return Ok(Step::Done);
            }
            // Too large for the record: keep the bytes, continue as an empty
            // nonresident stream that already covers them.
            converted = length as usize;
            saved.get_mut(..converted).ok_or(Error::NoSpace)?.copy_from_slice(edit::resident_value(rec, at)?);
            let mut image = [0_u8; 128];
            let n = edit::build_nonresident(ATTR_DATA, &[], &[], 0, length, length, &mut image)?;
            edit::remove(tx.record_mut(slot), at)?;
            at = edit::insert(tx.record_mut(slot), &image[..n])?;
        }

        let (alloc, size, init) = edit::sizes(tx.record(slot), at)?;
        let (step, grow, window_clusters) =
            (budget(step_bytes(cluster), cluster), budget(GROW_BYTES, cluster), budget(WINDOW_BYTES, cluster));
        let cur = alloc / cluster;
        let wanted = |bytes: u64| bytes.div_ceil(cluster).saturating_sub(cur);

        // Shrink: free the tail in bounded steps.
        if let Op::Resize(to) = op {
            if to == size && converted == 0 && cur == to.div_ceil(cluster) {
                return Ok(Step::Done);
            }
            if to <= size && (to < size || cur > to.div_ceil(cluster)) {
                let keep = to.div_ceil(cluster);
                let minimum = keep.max(cur.saturating_sub(step));
                let next = if minimum < cur {
                    let record = MftRecord::from_decoded(tx.record(slot))?;
                    let data = super::resident_writer::writable_stream(&record, ATTR_DATA, name)?;
                    let sectors = BITMAP_PATCHES.saturating_sub(tx.clusters.count + NAMESPACE_BITMAP_RESERVE);
                    bitmap_tail_start(data, minimum, sectors)?.ok_or(Error::NoSpace)?
                } else {
                    cur
                };
                let last = next == keep;
                if next < cur {
                    tx.free_attribute_tail(&mut volume, slot, at, next)?;
                    edit::truncate_runs(tx.record_mut(slot), at, next)?;
                }
                let alloc = next * cluster;
                let previous_size = size;
                let size = if last { to } else { size.min(alloc) };
                edit::set_sizes(tx.record_mut(slot), at, alloc, size, init.min(size))?;
                if size < previous_size {
                    self.record_stream_change(&mut tx, &mut volume, slot, name, &op, previous_size, size)?;
                }
                drop(volume);
                tx.commit(self, io, journal)?;
                return Ok(if last { Step::Done } else { Step::Grow(to) });
            }
        }

        let want = match op {
            Op::Write(..) => wanted(end.max(size)).min(grow + 1),
            Op::Resize(_) | Op::Allocate(..) => wanted(end).min(step),
        };
        if matches!(op, Op::Write(..)) && want > grow {
            return Ok(Step::Grow(end));
        }
        let window_slot =
            self.windows.iter().position(|w| w.0 == reference).or_else(|| self.windows.iter().position(|w| w.0 == 0));
        // An append window pays for itself only when appends follow. A file
        // still smaller than one window is usually complete after a write or
        // two (a copied small file): it gets exactly its clusters, with no
        // window to trim at close.
        let window = want > 0
            && size >= WINDOW_BYTES
            && window_slot.is_some()
            && matches!(op, Op::Write(offset, _) if offset >= size);
        // The window grows with the file, up to one growth step: a long
        // append allocates rarely and in long contiguous runs.
        let requested = if window { want.max(cur.clamp(window_clusters, grow)).min(grow) } else { want };
        let in_place = matches!(op, Op::Write(..)) && converted == 0 && end <= init && want == 0;
        let new_size = if in_place {
            size
        } else {
            // Resize and preallocation can publish bounded partial progress;
            // a write needs its complete target mapping before copying data.
            let required = if matches!(op, Op::Write(..)) { want } else { want.min(1) };
            let got = match extend(&mut tx, &mut volume, slot, at, requested, required) {
                Err(Error::NoSpace)
                    if matches!(op, Op::Write(..))
                        && converted == 0
                        && want > 1
                        && tx.clusters.count >= BITMAP_PATCHES.saturating_sub(NAMESPACE_BITMAP_RESERVE) =>
                {
                    return Ok(Step::Preallocate(end));
                }
                result => result?,
            };
            let alloc = alloc + got * cluster;
            let (size, init) = match op {
                Op::Write(..) => (size.max(end), init.max(end)),
                Op::Resize(to) => (to.min(alloc), init),
                Op::Allocate(to, keep) => (if keep { size } else { size.max(to.min(alloc)) }, init),
            };
            edit::set_sizes(tx.record_mut(slot), at, alloc, size, init)?;
            size
        };
        if self.has_change_journal() && converted == 0 {
            if let Op::Write(offset, data) = op {
                let stop = (offset + data.len() as u64).min(init);
                self.copy_change_range(&mut tx, &mut volume, slot, offset, stop, chunk)?;
            }
        }
        self.record_stream_change(&mut tx, &mut volume, slot, name, &op, size, new_size)?;
        drop(volume);

        let record = MftRecord::from_decoded(tx.record(slot))?;
        let attr = unnamed(&record, ATTR_DATA)?;
        let allocation = attr.allocated_size()?;
        let window_end = if window { allocation } else { 0 };
        // Validate every destination before the first data write, including
        // block padding and all extents of $MFT (not just its first cluster).
        if let Op::Write(offset, data) = op {
            let block = (IO_CHUNK as u64).min(cluster);
            let start = offset.min(init) / block * block;
            let stop = ((offset + data.len() as u64).div_ceil(block) * block).max(window_end);
            if in_place {
                plan_nonresident_overwrite(attr, self.boot, offset, data.len() as u64, |_| Ok(()))?;
            }
            plan_nonresident_recovery(attr, self.boot, start, stop - start, |span| {
                let first = span.physical_offset / cluster;
                let after = (span.physical_offset + span.length).div_ceil(cluster);
                if tx.protected_overlap(first, after - first)? {
                    return Err(Error::InvalidRunlist);
                }
                Ok(())
            })?;
        }
        if converted != 0 {
            put(self, io, attr, 0, &saved[..converted], 0, chunk, true)?;
        }
        if let Op::Write(offset, data) = op {
            // New bytes must be durable before the commit that publishes
            // them; the commit path enforces that ordering. The rest of an
            // append window lies past the initialized size, where every
            // reader returns zero, so it needs no zeroes on disk.
            put(self, io, attr, offset, data, init, chunk, !in_place)?;
        }
        if !in_place || self.change_journal.is_some() {
            tx.commit(self, io, journal)?;
        }
        if window_end > end {
            self.windows[window_slot.unwrap()] = (reference, end, window_end);
        }
        Ok(match op {
            Op::Resize(to) if new_size < to => Step::Grow(to),
            Op::Allocate(to, _) if allocation < to => Step::Grow(to),
            _ => Step::Done,
        })
    }
}

impl Writer {
    fn record_stream_change<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        name: &[u8],
        op: &Op<'_>,
        old_size: u64,
        new_size: u64,
    ) -> Result<()> {
        if !self.has_change_journal() {
            return Ok(());
        }
        let (extend, truncate, overwrite) = if name.is_empty() {
            (usn::EXTEND, usn::TRUNCATE, usn::OVERWRITE)
        } else {
            (usn::NAMED_EXTEND, usn::NAMED_TRUNCATE, usn::NAMED_OVERWRITE)
        };
        let mut reason = if new_size > old_size {
            extend
        } else if new_size < old_size {
            truncate
        } else {
            0
        };
        let (from, to) = if let Op::Write(offset, bytes) = op {
            if !bytes.is_empty() && *offset < old_size {
                reason |= overwrite;
            }
            ((*offset).min(old_size), offset.checked_add(bytes.len() as u64).ok_or(Error::Overflow)?)
        } else {
            (new_size.min(old_size), new_size.max(old_size))
        };
        if reason == 0 {
            return Ok(());
        }
        if !name.is_empty() {
            // The file's default-stream range tracking cannot identify an alternate stream.
            return self.file_change(tx, volume, slot, reason | usn::CLOSE);
        }
        let tracked_size = match op {
            Op::Resize(requested) => old_size.max(*requested),
            _ => new_size.max(old_size),
        };
        self.data_change(tx, volume, slot, reason | usn::CLOSE, tracked_size, from, to)
    }
}

/// Append want clusters to the stream, in several runs when free space is
/// fragmented. Returns the clusters obtained (want unless it fails).
fn extend<R: ReadAt>(
    tx: &mut Tx<'_>,
    volume: &mut Volume<R>,
    slot: usize,
    at: usize,
    want: u64,
    required: u64,
) -> Result<u64> {
    // Keep bitmap-sector headroom for a replacement attribute list or $UsnJrnl.
    let bitmap_limit = BITMAP_PATCHES.saturating_sub(NAMESPACE_BITMAP_RESERVE);
    let mut got = 0;
    while got < want {
        if tx.clusters.count >= bitmap_limit {
            if got >= required {
                return Ok(got);
            }
            if got > 0 {
                return Err(Error::NoSpace);
            }
        }
        let hint = edit::last_run_end(tx.record(slot), at)?;
        let mut n = want - got;
        let (lcn, n) = loop {
            match tx.allocate_data_run(volume, n, hint, true) {
                Err(Error::NoSpace) if got >= required => return Ok(got),
                Err(Error::NoSpace) if n > 1 => n = n.div_ceil(2),
                other => break other?,
            }
        };
        edit::append_run(tx.record_mut(slot), at, lcn, n)?;
        got += n;
    }
    Ok(got)
}

/// Read out.len() bytes at stream offset at, which lie inside the mapping.
fn get<I: WriteIo>(io: &mut I, attr: Attribute<'_>, writer: &Writer, at: u64, out: &mut [u8]) -> Result<()> {
    plan_nonresident_recovery(attr, writer.boot, at, out.len() as u64, |span| {
        let from = span.source_offset as usize;
        io.read_exact_at(span.physical_offset, &mut out[from..from + span.length as usize])
    })?;
    Ok(())
}

/// Stage data at stream offset offset into the mapped clusters. Bytes of
/// touched blocks that are neither caller data nor initialized (the gap from
/// init up to offset, and the block tail past the end) are written as
/// zero; initialized bytes around the write are preserved.
fn put<I: WriteIo>(
    writer: &mut Writer,
    io: &mut I,
    attr: Attribute<'_>,
    offset: u64,
    data: &[u8],
    init: u64,
    buf: &mut [u8],
    exposure: bool,
) -> Result<()> {
    let block = (IO_CHUNK as u64).min(u64::from(writer.boot.cluster_bytes));
    let end = offset + data.len() as u64;
    let mut start = offset.min(init) / block * block;
    let stop = end.div_ceil(block) * block;
    while start < stop {
        // Whole blocks of caller data need no assembly: stage them directly.
        let whole = offset <= start && start + block <= end;
        let next = if whole { end / block * block } else { stop.min(start + buf.len() as u64) };
        let n = (next - start) as usize;
        let chunk: &[u8] = if whole {
            &data[(start - offset) as usize..(next - offset) as usize]
        } else {
            let chunk = &mut buf[..n];
            chunk.fill(0);
            let keep = init.min(next);
            if start < keep {
                let head = offset.min(keep);
                if start < head {
                    get(io, attr, writer, start, &mut chunk[..(head - start) as usize])?;
                }
                let tail = end.max(start);
                if tail < keep {
                    get(io, attr, writer, tail, &mut chunk[(tail - start) as usize..(keep - start) as usize])?;
                }
            }
            let (left, right) = (offset.max(start), end.min(next));
            if left < right {
                chunk[(left - start) as usize..(right - start) as usize]
                    .copy_from_slice(&data[(left - offset) as usize..(right - offset) as usize]);
            }
            chunk
        };
        plan_nonresident_recovery(attr, writer.boot, start, n as u64, |span| {
            let from = span.source_offset as usize;
            stage(writer, io, &[(span.physical_offset, &chunk[from..from + span.length as usize])], exposure)
        })?;
        start = next;
    }
    Ok(())
}
