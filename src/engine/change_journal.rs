//! Module: ntfs_rs::change_journal
//! Purpose: Append USN change records during ordinary NTFS mutations.
//! Created: 2026-12-01
//! Architecture: The writer stages bytes beyond the visible journal tail. Its
//! metadata transaction publishes the new tail, file USN and file edit together.

use super::bytes::{p16, p32, p64, u32_at, u64_at};
use super::filename::{FileNameValue, DOS, MAX_NAME_BYTES};
use super::mft::{
    attribute_layout, reference_number, reference_sequence, Attribute, MftRecord, ATTR_DATA, ATTR_FILE_NAME,
};
use super::record_edit as edit;
use super::resident_writer::{WriteIo, Writer};
use super::runlist::DataRuns;
use super::std_info;
use super::tx::Tx;
use super::volume::{ReadAt, Volume};
use super::{Error, Result};

pub(crate) const FILE_NAME: &[u16] =
    &[b'$' as u16, b'U' as u16, b's' as u16, b'n' as u16, b'J' as u16, b'r' as u16, b'n' as u16, b'l' as u16];
pub const J_NAME: &[u8] = b"$\0J\0";
pub const MAX_NAME: &[u8] = b"$\0M\0a\0x\0";
pub const CONFIG_BYTES: usize = 32;
pub const ID_OFFSET: usize = 16;
pub const LOW_OFFSET: usize = 24;
pub const PAGE_BYTES: u64 = 4096;
pub const ALIGNMENT: u64 = 8;
pub const MAJOR_OFFSET: usize = 4;
pub const V2_MAJOR: u16 = 2;
pub const V2_BYTES: usize = 60;
pub const V2_NUMBER_OFFSET: usize = 24;
pub const V2_NAME_LENGTH: usize = 56;
pub const V2_NAME_OFFSET: usize = 58;
const INFO_NAME: &[u8] = b"$\0I\0n\0f\0o\0";
const INFO_BYTES: usize = 40;
const INFO_V2_SIGNATURE: u32 = 0x0002_494a;
const TRACK_RANGES: u32 = 1;
const INFO_FLAGS: usize = 4;
const INFO_THRESHOLD: usize = 8;
const INFO_CHUNK: usize = 16;
const INFO_START: usize = 24;
const CONFIG_DELTA: usize = 8;
pub const V4_MAJOR: u16 = 4;
pub const V4_BYTES: usize = 64;
pub const WIDE_NUMBER_OFFSET: usize = 40;
pub const EXTENT_COUNT: usize = 60;
pub const EXTENT_SIZE: usize = 62;
pub const EXTENT_BYTES: usize = 16;
const V4_REASON: usize = 48;
const V4_PARENT: usize = 24;
const REMAINING_EXTENTS: usize = 56;
const REF_OFFSET: usize = 8;
const PARENT_OFFSET: usize = 16;
const TIME_OFFSET: usize = 32;
const REASON_OFFSET: usize = 40;
const SECURITY_OFFSET: usize = 48;
const ATTRIBUTES_OFFSET: usize = 52;
const SI_SECURITY: usize = 52;
const SI_USN: usize = 64;
const MAX_EVENT: usize = (V2_BYTES + MAX_NAME_BYTES).next_multiple_of(ALIGNMENT as usize);

pub(crate) const OVERWRITE: u32 = 0x1;
pub(crate) const EXTEND: u32 = 0x2;
pub(crate) const TRUNCATE: u32 = 0x4;
pub(crate) const NAMED_OVERWRITE: u32 = 0x10;
pub(crate) const NAMED_EXTEND: u32 = 0x20;
pub(crate) const NAMED_TRUNCATE: u32 = 0x40;
pub(crate) const STREAM_CHANGE: u32 = 0x0020_0000;
pub(crate) const CREATE: u32 = 0x100;
pub(crate) const DELETE: u32 = 0x200;
pub(crate) const EA: u32 = 0x400;
pub(crate) const SECURITY: u32 = 0x800;
pub(crate) const OLD_NAME: u32 = 0x1000;
pub(crate) const NEW_NAME: u32 = 0x2000;
pub(crate) const BASIC_INFO: u32 = 0x8000;
pub(crate) const HARD_LINK: u32 = 0x10000;
pub(crate) const CLOSE: u32 = 0x80000000;

#[derive(Clone, Copy)]
struct Tracking {
    chunk: u64,
    threshold: u64,
}

/// A changed byte interval associated with a live NTFS file reference.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct ChangedRange {
    pub reference: u64,
    pub start: u64,
    pub end: u64,
}

/// A rename can also close its replaced destination and a new whiteout.
const MAX_NAMESPACE_CHANGES: usize = 3;

#[derive(Default, Copy, Clone)]
pub(crate) struct RangeEdits {
    pending: Option<ChangedRange>,
    reasons: [(u64, u32); MAX_NAMESPACE_CHANGES],
}

impl RangeEdits {
    fn remember(&mut self, reference: u64, reason: u32) -> Result<()> {
        let index = self
            .reasons
            .iter()
            .position(|r| r.0 == reference)
            .or_else(|| self.reasons.iter().position(|r| r.0 == 0))
            .ok_or(Error::Unsupported)?;
        self.reasons[index] = (reference, reason);
        Ok(())
    }

    fn closed(&self, reference: u64) -> bool {
        self.reasons.contains(&(reference, 0))
    }

    pub(crate) fn commit<I: WriteIo>(self, writer: &mut Writer, io: &mut I) -> Result<()> {
        for (reference, reason) in self.reasons {
            if reference != 0 {
                io.set_change_reasons(reference, reason);
            }
        }
        if self.pending.is_none()
            && (writer.range_count == 0 || !self.reasons.iter().any(|&(r, mask)| r != 0 && mask == 0))
        {
            return Ok(());
        }
        let count = writer.range_count;
        // Space was reserved before journal publication. This call never grows it.
        let append = self.pending.filter(|r| !self.closed(r.reference));
        let rows = io.change_ranges(count + usize::from(append.is_some()))?;
        let mut keep = 0;
        let mut addition = append;
        for i in 0..count {
            let row = rows[i];
            if self.closed(row.reference) {
                continue;
            }
            if let Some(new) = &mut addition {
                if row.reference == new.reference && row.start <= new.end && new.start <= row.end {
                    new.start = new.start.min(row.start);
                    new.end = new.end.max(row.end);
                    continue;
                }
            }
            rows[keep] = row;
            keep += 1;
        }
        if let Some(new) = addition {
            let index = rows[..keep].partition_point(|r| (r.reference, r.start) < (new.reference, new.start));
            rows.copy_within(index..keep, index + 1);
            rows[index] = new;
            keep += 1;
        }
        writer.range_count = keep;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Journal {
    pub(crate) reference: u64,
    maximum: u64,
    delta: u64,
    tracking: Option<Tracking>,
}

impl Journal {
    pub(crate) fn open<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        reference: u64,
        raw: &mut [u8],
        work: &mut [u8],
    ) -> Result<Self> {
        volume.read_mft_record(mft, reference_number(reference), raw)?;
        let record = MftRecord::parse(raw, volume.boot.bytes_per_sector)?;
        if record.sequence_number()? != reference_sequence(reference)
            || record.flags()? & 3 != 1
            || record.base_file_reference()? != 0
        {
            return Err(Error::InvalidRecord);
        }
        let mut config = None;
        let mut info = None;
        let mut end = None;
        // The family visitor borrows the volume. Save the parameter stream's
        // physical owner and read its value after the traversal.
        volume.visit_record_family(mft, &record, work, |owner, attr| {
            if attr.kind == ATTR_DATA && (!attr.nonresident || attr.first_vcn()? == 0) {
                match attr.name_utf16le()? {
                    MAX_NAME if config.is_none() && attr.flags()? == 0 && attr.data_size()? == CONFIG_BYTES as u64 => {
                        config = Some((owner, attr.record_offset()));
                    }
                    J_NAME
                        if end.is_none()
                            && attr.nonresident
                            && attr.flags()? == attribute_layout::SPARSE
                            && attr.data_size()? == attr.initialized_size()? =>
                    {
                        end = Some(attr.data_size()?);
                    }
                    INFO_NAME if info.is_none() && attr.flags()? == 0 && attr.data_size()? == INFO_BYTES as u64 => {
                        info = Some((owner, attr.record_offset()));
                    }
                    MAX_NAME | J_NAME | INFO_NAME => return Err(Error::Unsupported),
                    _ => {}
                }
            }
            Ok(())
        })?;
        let (owner, offset) = config.ok_or(Error::InvalidAttribute)?;
        volume.read_mft_record(mft, reference_number(owner), raw)?;
        let rec = MftRecord::parse(raw, volume.boot.bytes_per_sector)?;
        let mut config = [0; CONFIG_BYTES];
        volume.read_attribute(rec.attribute_at(offset)?, 0, &mut config)?;
        let maximum = u64_at(&config, 0)?;
        let delta = u64_at(&config, CONFIG_DELTA)?;
        let lowest = u64_at(&config, LOW_OFFSET)?;
        let end = end.ok_or(Error::InvalidAttribute)?;
        if maximum == 0
            || delta == 0
            || u64_at(&config, ID_OFFSET)? == 0
            || lowest > end
            || lowest % ALIGNMENT != 0
            || end % ALIGNMENT != 0
            || end > i64::MAX as u64
        {
            return Err(Error::InvalidAttribute);
        }
        let tracking = if let Some((owner, offset)) = info {
            volume.read_mft_record(mft, reference_number(owner), raw)?;
            let record = MftRecord::parse(raw, volume.boot.bytes_per_sector)?;
            let mut data = [0; INFO_BYTES];
            volume.read_attribute(record.attribute_at(offset)?, 0, &mut data)?;
            if u32_at(&data, 0)? != INFO_V2_SIGNATURE || u32_at(&data, INFO_FLAGS)? & !TRACK_RANGES != 0 {
                return Err(Error::Unsupported);
            }
            let chunk = u64_at(&data, INFO_CHUNK)?;
            let threshold = u64_at(&data, INFO_THRESHOLD)?;
            if u32_at(&data, INFO_FLAGS)? & TRACK_RANGES == 0 {
                None
            } else {
                if !chunk.is_power_of_two() || threshold == 0 || u64_at(&data, INFO_START)? > end {
                    return Err(Error::InvalidAttribute);
                }
                Some(Tracking { chunk, threshold })
            }
        } else {
            None
        };
        Ok(Self { reference, maximum, delta, tracking })
    }
}

impl Writer {
    pub fn has_change_journal(&self) -> bool {
        self.change_journal.is_some()
    }

    /// Publish the accumulated reasons on last close, including after idle parking.
    #[inline(never)]
    pub fn close_changes<I: WriteIo>(&mut self, io: &mut I, reference: u64, scratch: &mut [u8]) -> Result<()> {
        if !self.has_change_journal() {
            return Ok(());
        }
        self.resume(io, scratch)?;
        let mut volume = Volume::new(&mut *io, self.boot)?;
        let (mut tx, workspace) = Tx::new(self, &mut volume, scratch)?;
        let file = tx.load_family(&mut volume, reference)?;
        self.file_change(&mut tx, &mut volume, file, CLOSE)?;
        drop(volume);
        tx.commit(self, io, workspace)
    }

    /// Chunk alignment is the volume's configured tracking granularity.
    pub(crate) fn data_change<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        file: usize,
        reason: u32,
        size: u64,
        from: u64,
        to: u64,
    ) -> Result<()> {
        if let Some(tracking) = self.change_journal.and_then(|j| j.tracking) {
            if size >= tracking.threshold && from < to {
                let reference = tx.record_reference(file)?;
                tx.range_edits.pending = Some(ChangedRange {
                    reference,
                    start: from / tracking.chunk * tracking.chunk,
                    end: to
                        .checked_next_multiple_of(tracking.chunk)
                        .filter(|end| *end <= i64::MAX as u64)
                        .ok_or(Error::Overflow)?,
                });
            }
        }
        self.file_change(tx, volume, file, reason)
    }

    /// Use the on-disk name when an operation identifies its file by reference.
    pub(crate) fn file_change<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        file: usize,
        reason: u32,
    ) -> Result<()> {
        if self.change_journal.is_none() || reason == 0 {
            return Ok(());
        }
        let mut name = [0; MAX_NAME_BYTES];
        for slot in 0..super::tx::MAX_RECORDS {
            if !tx.family_member(file, slot)? {
                continue;
            }
            for attr in MftRecord::from_decoded(tx.record(slot))?.attributes() {
                let attr = attr?;
                if attr.kind == ATTR_FILE_NAME {
                    let key = FileNameValue::parse(attr.resident_value()?)?;
                    if key.name.namespace != DOS {
                        let n = key.name.utf16le.len();
                        name[..n].copy_from_slice(key.name.utf16le);
                        return self.named_change(tx, volume, file, key.parent_reference, &name[..n], reason);
                    }
                }
            }
        }
        // A nameless temporary file first becomes visible when linked.
        if MftRecord::from_decoded(tx.record(file))?.link_count()? == 0 {
            tx.range_edits.pending = None;
            return Ok(());
        }
        Err(Error::InvalidRecord)
    }

    pub(crate) fn named_change<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        file: usize,
        parent: u64,
        name: &[u8],
        reason: u32,
    ) -> Result<()> {
        let Some(journal) = self.change_journal else { return Ok(()) };
        if name.len() > MAX_NAME_BYTES || name.is_empty() || name.len() % 2 != 0 {
            return Err(Error::InvalidAttribute);
        }
        let reference = tx.record_reference(file)?;
        let (handle_open, persisted) = volume.reader_mut().change_status(reference);
        let previous = tx.range_edits.reasons.iter().find(|r| r.0 == reference).map_or(persisted, |r| r.1);
        let old = reason & OLD_NAME != 0;
        let rename = reason & (OLD_NAME | NEW_NAME) != 0;
        let closing = reason == CLOSE;
        if closing && previous == 0 {
            return Ok(());
        }
        let open = !closing && reason & DELETE == 0 && handle_open;
        let change = reason & !CLOSE;
        if open && tx.range_edits.pending.is_some() {
            volume.reader_mut().change_ranges(self.range_count.checked_add(1).ok_or(Error::Overflow)?)?;
        }
        if open && !rename && previous & change == change {
            return Ok(());
        }
        tx.change_journal = None;
        let slot = tx.load_family(volume, journal.reference);
        tx.change_journal = Some(journal);
        let slot = slot?;
        let combined = if rename { change } else { change | previous };
        if !closing {
            self.append_event(tx, volume, slot, file, parent, name, combined)?;
        }
        let summary = if old { previous } else { (previous & !OLD_NAME) | change };
        if !open && !old {
            self.append_ranges(tx, volume, slot, reference, parent, summary | CLOSE)?;
            self.append_event(tx, volume, slot, file, parent, name, summary | CLOSE)?;
        }
        if open || previous != 0 || tx.range_edits.pending.is_some() {
            tx.range_edits.remember(reference, if open { summary } else { 0 })?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_event<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        file: usize,
        parent: u64,
        name: &[u8],
        reason: u32,
    ) -> Result<()> {
        let reference = tx.record_reference(file)?;
        let si = edit::require(tx.record(file), std_info::SI, &[])?;
        let info = edit::resident_value(tx.record(file), si)?;
        let security = if info.len() == std_info::LEGACY_BYTES { 0 } else { u32_at(info, SI_SECURITY)? };
        let attrs = u32_at(info, std_info::TIMES_BYTES)?;
        let directory = MftRecord::from_decoded(tx.record(file))?.flags()? & 2 != 0;
        let mut event = [0; MAX_EVENT];
        let len = (V2_BYTES + name.len()).next_multiple_of(ALIGNMENT as usize);
        p32(&mut event, 0, len as u32)?;
        p16(&mut event, MAJOR_OFFSET, V2_MAJOR)?;
        p64(&mut event, REF_OFFSET, reference)?;
        p64(&mut event, PARENT_OFFSET, parent)?;
        p64(&mut event, TIME_OFFSET, volume.reader_mut().change_time()?)?;
        p32(&mut event, REASON_OFFSET, reason)?;
        p32(&mut event, SECURITY_OFFSET, security)?;
        p32(&mut event, ATTRIBUTES_OFFSET, attrs | if directory { std_info::DIRECTORY } else { 0 })?;
        p16(&mut event, V2_NAME_LENGTH, name.len() as u16)?;
        p16(&mut event, V2_NAME_OFFSET, V2_BYTES as u16)?;
        event[V2_BYTES..V2_BYTES + name.len()].copy_from_slice(name);
        let pos = self.append_record(tx, volume, slot, &mut event[..len], V2_NUMBER_OFFSET)?;
        if edit::resident_value(tx.record(file), si)?.len() == std_info::LEGACY_BYTES {
            let mut extended = [0; std_info::CURRENT_BYTES];
            extended[..std_info::LEGACY_BYTES].copy_from_slice(edit::resident_value(tx.record(file), si)?);
            edit::set_resident_value(tx.record_mut(file), si, &extended)?;
        }
        let value = edit::resident_value_offset(tx.record(file), si)?;
        p64(tx.record_mut(file), value + SI_USN, pos)
    }

    fn append_record<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        event: &mut [u8],
        usn_field: usize,
    ) -> Result<u64> {
        let at = edit::require(tx.record(slot), ATTR_DATA, J_NAME)?;
        let (allocated, tail, initialized) = edit::sizes(tx.record(slot), at)?;
        if initialized != tail {
            return Err(Error::InvalidAttribute);
        }
        let len = event.len();
        let next = tail.checked_add(len as u64).ok_or(Error::Overflow)?;
        let pos = if tail / PAGE_BYTES != (next - 1) / PAGE_BYTES {
            tail.checked_next_multiple_of(PAGE_BYTES).ok_or(Error::Overflow)?
        } else {
            tail
        };
        let end = pos.checked_add(len as u64).filter(|n| *n <= i64::MAX as u64).ok_or(Error::Overflow)?;
        let cluster = tx.cluster_bytes();
        let mut allocation = allocated;
        if allocation % cluster != 0 || tail > allocation {
            return Err(Error::InvalidAttribute);
        }
        // Windows locates the first readable USN after the last hole. A hole
        // beyond EOF would hide earlier records, even though no data was lost.
        let visible = tail.div_ceil(cluster);
        if visible < allocation / cluster {
            let attr = MftRecord::from_decoded(tx.record(slot))?.attribute_at(at)?;
            for run in DataRuns::new(attr.data_runs()?, 0) {
                let run = run?;
                if run.lcn.is_none() && run.vcn + run.len > visible {
                    let keep = visible.max(run.vcn);
                    tx.free_attribute_tail(volume, slot, at, keep)?;
                    edit::truncate_runs(tx.record_mut(slot), at, keep)?;
                    allocation = keep * cluster;
                    break;
                }
            }
        }
        while end > allocation {
            let minimum = end.div_ceil(cluster) - allocation / cluster;
            // Respect the allocation delta without requiring a large contiguous
            // run on a fragmented or nearly full device.
            let delta = self.change_journal.ok_or(Error::InvalidAttribute)?.delta;
            let mut count = minimum.max(delta.min(super::stream_writer::GROW_BYTES).div_ceil(cluster));
            let hint = edit::last_run_end(tx.record(slot), at)?;
            let lcn = loop {
                match tx.allocate_apart(volume, count, hint) {
                    Err(Error::NoSpace) if count > 1 => count = count.div_ceil(2),
                    result => break result?,
                }
            };
            edit::append_run(tx.record_mut(slot), at, lcn, count)?;
            allocation =
                allocation.checked_add(count.checked_mul(cluster).ok_or(Error::Overflow)?).ok_or(Error::Overflow)?;
        }
        self.materialize_tail(tx, volume, slot, at, tail, end)?;
        self.trim_change_history(tx, volume, slot, at, end)?;
        edit::set_sizes(tx.record_mut(slot), at, allocation, end, end)?;
        p64(event, usn_field, pos)?;
        let attr = MftRecord::from_decoded(tx.record(slot))?.attribute_at(at)?;
        let io = &mut **volume.reader_mut();
        // A record may start on the next page. Clearing the gap is necessary
        // even on preallocated storage reused from another file.
        if pos != tail {
            self.append_bytes(tx, io, attr, tail, &[0; MAX_EVENT][..(pos - tail) as usize])?;
        }
        self.append_bytes(tx, io, attr, pos, event)?;
        Ok(pos)
    }

    fn append_ranges<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        reference: u64,
        parent: u64,
        reason: u32,
    ) -> Result<()> {
        if self.change_journal.is_none_or(|j| j.tracking.is_none()) {
            return Ok(());
        }
        let rows = volume.reader_mut().change_ranges(self.range_count)?;
        let first = rows[..self.range_count].partition_point(|r| r.reference < reference);
        let stop = rows[..self.range_count].partition_point(|r| r.reference <= reference);
        let pending = tx.range_edits.pending.filter(|r| r.reference == reference);
        let mut index = first;
        let mut extra = pending;
        // A standalone operation has one new range. With live handles the VFS
        // retains a sorted, coalesced set until the final close.
        if extra.is_some() && first != stop {
            return Err(Error::InvalidAttribute);
        }
        let mut remaining = stop - first + usize::from(extra.is_some());
        const EXTENTS_PER_RECORD: usize = (MAX_EVENT - V4_BYTES) / EXTENT_BYTES;
        while remaining != 0 {
            let count = remaining.min(EXTENTS_PER_RECORD);
            remaining -= count;
            let mut event = [0; MAX_EVENT];
            let len = V4_BYTES + count * EXTENT_BYTES;
            p32(&mut event, 0, len as u32)?;
            p16(&mut event, MAJOR_OFFSET, V4_MAJOR)?;
            p64(&mut event, REF_OFFSET, reference)?;
            p64(&mut event, V4_PARENT, parent)?;
            p32(&mut event, V4_REASON, reason)?;
            p32(&mut event, REMAINING_EXTENTS, u32::try_from(remaining).map_err(|_| Error::Overflow)?)?;
            p16(&mut event, EXTENT_COUNT, count as u16)?;
            p16(&mut event, EXTENT_SIZE, EXTENT_BYTES as u16)?;
            for offset in (V4_BYTES..len).step_by(EXTENT_BYTES) {
                let span = if let Some(new) = extra.take() {
                    new
                } else {
                    let span = volume.reader_mut().change_ranges(self.range_count)?[index];
                    index += 1;
                    span
                };
                p64(&mut event, offset, span.start)?;
                p64(&mut event, offset + size_of::<u64>(), span.end - span.start)?;
            }
            self.append_record(tx, volume, slot, &mut event[..len], WIDE_NUMBER_OFFSET)?;
        }
        Ok(())
    }

    /// A restarted or preallocated journal can end in a hole. Materializing
    /// its final cluster must preserve the zeros in its already visible prefix.
    fn materialize_tail<I: WriteIo>(
        &mut self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        at: usize,
        tail: u64,
        end: u64,
    ) -> Result<()> {
        let stream = MftRecord::from_decoded(tx.record(slot))?.attribute_at(at)?;
        let cluster = tx.cluster_bytes();
        let first = tail / cluster;
        let after = end.div_ceil(cluster);
        let mut missing = false;
        for run in DataRuns::new(stream.data_runs()?, 0) {
            let run = run?;
            missing |= run.lcn.is_none() && run.vcn < after && first < run.vcn + run.len;
        }
        if !missing {
            return Ok(());
        }
        let scratch = core::mem::take(&mut tx.family);
        let result = (|| {
            let pairs = MftRecord::from_decoded(tx.record(slot))?.attribute_at(at)?.data_runs()?;
            let (copy, zeros) = scratch.split_at_mut_checked(pairs.len()).ok_or(Error::NoSpace)?;
            if zeros.is_empty() {
                return Err(Error::NoSpace);
            }
            copy.copy_from_slice(pairs);
            zeros.fill(0);
            edit::truncate_runs(tx.record_mut(slot), at, 0)?;
            for run in DataRuns::new(copy, 0) {
                let run = run?;
                let from = first.max(run.vcn);
                let stop = run.vcn + run.len;
                let to = after.min(stop);
                if run.lcn.is_some() || from >= to {
                    edit::append_extent(tx.record_mut(slot), at, run.lcn, run.len)?;
                    continue;
                }
                if from > run.vcn {
                    edit::append_extent(tx.record_mut(slot), at, None, from - run.vcn)?;
                }
                for vcn in from..to {
                    let lcn = tx.allocate_apart(volume, 1, None)?;
                    let prefix = tail.saturating_sub(vcn * cluster).min(cluster);
                    let mut offset = 0;
                    while offset < prefix {
                        let n = (prefix - offset).min(zeros.len() as u64);
                        volume.reader_mut().write_at(lcn * cluster + offset, &zeros[..n as usize])?;
                        offset += n;
                    }
                    edit::append_run(tx.record_mut(slot), at, lcn, 1)?;
                }
                if to < stop {
                    edit::append_extent(tx.record_mut(slot), at, None, stop - to)?;
                }
            }
            Ok(())
        })();
        tx.family = scratch;
        result
    }

    /// Retire whole journal pages as holes so later records keep their original USNs.
    fn trim_change_history<I: WriteIo>(
        &self,
        tx: &mut Tx<'_>,
        volume: &mut Volume<&mut I>,
        slot: usize,
        at: usize,
        end: u64,
    ) -> Result<()> {
        use super::allocation::{SectorBudget, BITMAP_PATCHES, CLUSTERS_PER_BITMAP_SECTOR, LIST_BITMAP_SECTORS};

        let journal = self.change_journal.ok_or(Error::InvalidAttribute)?;
        let cluster = tx.cluster_bytes();
        let unit = cluster.max(PAGE_BYTES);
        let unit_clusters = unit / cluster;
        let limit = journal.maximum.max(unit);
        let delta = journal.delta.max(unit);
        if end.saturating_sub(limit) < delta {
            return Ok(());
        }
        let stream = MftRecord::from_decoded(tx.record(slot))?.attribute_at(at)?;
        let mut runs = DataRuns::new(stream.data_runs()?, 0);
        let first = runs
            .find_map(|r| match r {
                Ok(r) if r.lcn.is_some() => Some(Ok(r.vcn)),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .transpose()?
            .ok_or(Error::InvalidRunlist)?;
        let first_byte = first.checked_mul(cluster).ok_or(Error::Overflow)?;
        if end.saturating_sub(first_byte).saturating_sub(limit) < delta {
            return Ok(());
        }
        let target_cutoff = ((end - limit) / unit * unit) / cluster;
        if target_cutoff <= first {
            return Ok(());
        }
        // Bound retired runs to remaining bitmap-sector headroom so fragmented
        // history trims incrementally instead of failing a caller with NoSpace.
        let Some(mut budget) = SectorBudget::new(&tx.clusters, BITMAP_PATCHES.saturating_sub(LIST_BITMAP_SECTORS))?
        else {
            return Ok(());
        };
        let mut cutoff = first;
        for run in DataRuns::new(stream.data_runs()?, 0) {
            let run = run?;
            let run_end = run.vcn.checked_add(run.len).ok_or(Error::Overflow)?;
            if run_end <= first {
                continue;
            }
            if run.vcn >= target_cutoff {
                break;
            }
            let start_vcn = run.vcn.max(first);
            let limit_vcn = run_end.min(target_cutoff);
            if let Some(lcn) = run.lcn {
                let mut vcn = start_vcn;
                let mut phys = lcn.checked_add(start_vcn - run.vcn).ok_or(Error::Overflow)?;
                while vcn < limit_vcn {
                    let sector_end = (phys / CLUSTERS_PER_BITMAP_SECTOR + 1)
                        .checked_mul(CLUSTERS_PER_BITMAP_SECTOR)
                        .ok_or(Error::Overflow)?;
                    let step = (limit_vcn - vcn).min(sector_end - phys);
                    if !budget.add_run(phys, step)? {
                        break;
                    }
                    vcn += step;
                    phys += step;
                }
                cutoff = vcn;
                if vcn < limit_vcn {
                    break;
                }
            } else {
                cutoff = limit_vcn;
            }
        }
        let cutoff = cutoff / unit_clusters * unit_clusters;
        if cutoff <= first {
            return Ok(());
        }
        // Retain a copy of the pairs while rebuilding their shorter logical map.
        let pair_bytes = stream.data_runs()?.len();
        let scratch = core::mem::take(&mut tx.family);
        let result = (|| {
            let pairs = MftRecord::from_decoded(tx.record(slot))?.attribute_at(at)?.data_runs()?;
            let copy = scratch.get_mut(..pair_bytes).ok_or(Error::NoSpace)?;
            copy.copy_from_slice(pairs);
            edit::truncate_runs(tx.record_mut(slot), at, 0)?;
            edit::append_extent(tx.record_mut(slot), at, None, cutoff)?;
            for run in DataRuns::new(copy, 0) {
                let run = run?;
                let removed = cutoff.saturating_sub(run.vcn).min(run.len);
                if let Some(lcn) = run.lcn {
                    if removed > 0 {
                        tx.free_clusters(volume, lcn, removed)?;
                    }
                }
                if run.len > removed {
                    edit::append_extent(tx.record_mut(slot), at, run.lcn.map(|lcn| lcn + removed), run.len - removed)?;
                }
            }
            Ok(())
        })();
        tx.family = scratch;
        result
    }

    fn append_bytes<I: WriteIo>(
        &mut self,
        tx: &Tx<'_>,
        io: &mut I,
        attr: Attribute<'_>,
        at: u64,
        data: &[u8],
    ) -> Result<()> {
        super::write_plan::plan_nonresident_recovery(attr, self.boot, at, data.len() as u64, |span| {
            let cluster = tx.cluster_bytes();
            let start = span.physical_offset;
            let end = start.checked_add(span.length).ok_or(Error::Overflow)?;
            if tx.protected_overlap(start / cluster, end.div_ceil(cluster) - start / cluster)? {
                return Err(Error::InvalidRunlist);
            }
            let offset = span.source_offset as usize;
            self.exposure_dirty = true;
            self.data_dirty = true;
            if let Err(error) = io.write_at(start, &data[offset..offset + span.length as usize]) {
                self.failed = true;
                return Err(error);
            }
            Ok(())
        })?;
        Ok(())
    }
}
