//! Module: recovery_io::spot_repair::records
//! Purpose: Record, allocation, cross-link, security and bad-cluster spot repairs.
//! Created: 2026-11-28
//! Architecture: Each handler mirrors one untfs.dll NTFS_SPOTFIX_COMMANDS method.
//!     Every check and edit is scoped to the logged records, streams and
//!     cluster ranges plus the system files the command names ($Bitmap,
//!     $BadClus, $Secure); nothing scans the MFT or the volume. The volume
//!     bitmap is the allocation authority, as in Windows. Two deliberate
//!     deviations: a cross-linked B always receives a private copy of the
//!     clusters it shares with A (Windows deletes B's stream unless A is
//!     $Boot), and no command leaves an allocated cluster without an owner.

use super::index::entry_key;
use super::*;
use ntfs_rs::corruption::AllocationRequest;
use ntfs_rs::mft::attribute_layout as af;
use ntfs_rs::mft::MftRecord as Mft;
use ntfs_rs::mft::ATTR_STANDARD_INFORMATION;
use ntfs_rs::mft::{record_layout, system_record, ATTR_FILE_NAME, ATTR_INDEX_ALLOCATION, ATTR_INDEX_ROOT};
use ntfs_rs::record_edit as e;
use ntfs_rs::runlist::{DataRuns, Extent};
use ntfs_rs::security::{sds_layout, SDS_HEADER_BYTES};

#[cfg(test)]
#[path = "../tests/checker/spot_records.rs"]
mod tests;

/// Command payloads start after the record and command headers.
const PAYLOAD_OFFSET: usize = ntfs_rs::corruption::RECORD_HEADER_BYTES;
/// CrossLink: Windows copies A's clusters into B only when A is $Boot.
const BOOT_RECORD: u64 = system_record::BOOT;
const BAD_STREAM: &[u8] = b"$\0B\0a\0d\0";
const SDS_STREAM: &[u8] = b"$\0S\0D\0S\0";
const SII_INDEX: &[u8] = b"$\0S\0I\0I\0";
const SDH_INDEX: &[u8] = b"$\0S\0D\0H\0";
/// Mapped ranges are read, copied and zeroed in bounded chunks.
const CHUNK_BYTES: u64 = 1024 * 1024;
const BITMAP_WINDOW_BYTES: u64 = 64 * 1024;
/// $SII and $SDH collations.
const SII_COLLATION: u32 = 16;
const SDH_COLLATION: u32 = 18;
/// InvalidSid zeroes SecurityId only in a 0x48-byte $STANDARD_INFORMATION.
const CURRENT_STANDARD_INFORMATION: usize = 0x48;
const SECURITY_ID_OFFSET: usize = 0x34;
/// Above this many references Windows publishes a canned descriptor instead.
const MAX_ZEROED_REFERENCES: usize = 4;
/// LoneFrsAllocationCheck2 fixes the total allocated size for these flags.
const COMPRESSION_FLAGS: u16 = 0x80ff;
const ATTR_REPARSE_POINT: u32 = 0xc0;
const ATTR_EA_INFORMATION: u32 = 0xd0;
const ATTR_EA: u32 = 0xe0;
/// ValidateReparsePoint limits: header bytes, the largest value, a Microsoft tag.
const REPARSE_HEADER_BYTES: u64 = 8;
const REPARSE_GUID_HEADER_BYTES: u64 = 0x18;
const MAX_REPARSE_BYTES: u64 = 0x4000;
const MICROSOFT_REPARSE_TAG: u32 = 0x8000_0000;
/// ValidateEa limits.
const EA_INFORMATION_BYTES: u64 = 8;
const MAX_EA_BYTES: u64 = 0x40000;
const EA_ENTRY_HEADER_BYTES: usize = 8;
const NEED_EA: u8 = 0x80;

pub(super) fn total_clusters(boot: BootSector) -> u64 {
    boot.total_sectors / u64::from(boot.sectors_per_cluster)
}

// ----- Stream mapping -------------------------------------------------------

/// NTFS_EXTENT_LIST::QueryLcnFromVcn: the LCN at vcn and the clusters left in
/// its run. Sparse VCNs map to no LCN.
fn lcn_at(runs: &[Extent], vcn: u64) -> Option<(Option<u64>, u64)> {
    runs.iter()
        .find(|run| run.vcn <= vcn && vcn - run.vcn < run.len)
        .map(|run| (run.lcn.map(|lcn| lcn + (vcn - run.vcn)), run.len - (vcn - run.vcn)))
}

fn stream_runs(attribute: Attribute<'_>) -> io::Result<Vec<Extent>> {
    Ok(DataRuns::new(attribute.data_runs()?, attribute.first_vcn()?).collect::<ntfs_rs::Result<Vec<_>>>()?)
}

/// Whether the logged VCN still maps the logged LCN for the whole count
/// within one run, as the Windows handlers require.
/// NTFS_EXTENT_LIST::QueryLcnFromVcn over the stream's extent list (an MCB,
/// in which runs continuing on disk are one extent, also across pieces).
fn maps_range(runs: &[Extent], vcn: u64, lcn: u64, count: u64) -> bool {
    count != 0
        && lcn != u64::MAX
        && lcn_at(&super::family::coalesce(runs), vcn)
            .is_some_and(|(mapped, left)| mapped == Some(lcn) && left >= count)
}

enum Stream {
    /// QueryAttribute found no such attribute.
    Missing,
    Resident,
    Runs(Vec<Extent>),
}

fn query_stream(family: &RepairFamily, kind: u32, name: &[u8]) -> io::Result<Stream> {
    let found = if kind == ATTR_ATTRIBUTE_LIST {
        // The assembled image drops the list; it lives in the base record.
        let base = Mft::from_decoded(&family.members[&family.reference].1)?;
        base.attributes()
            .collect::<ntfs_rs::Result<Vec<_>>>()?
            .into_iter()
            .find(|attribute| attribute.kind == kind && attribute.name_utf16le().is_ok_and(|n| n == name))
    } else {
        Mft::from_decoded(&family.logical)?.local_attribute(kind, name)?
    };
    Ok(match found {
        None => Stream::Missing,
        Some(attribute) if !attribute.nonresident => Stream::Resident,
        Some(attribute) => Stream::Runs(stream_runs(attribute)?),
    })
}

fn merge_runs(runs: Vec<Extent>) -> Vec<Extent> {
    let mut merged: Vec<Extent> = Vec::with_capacity(runs.len());
    for run in runs.into_iter().filter(|run| run.len != 0) {
        if let Some(last) = merged.last_mut() {
            let physical = match (last.lcn, run.lcn) {
                (None, None) => true,
                (Some(a), Some(b)) => a + last.len == b,
                _ => false,
            };
            if last.vcn + last.len == run.vcn && physical {
                last.len += run.len;
                continue;
            }
        }
        merged.push(run);
    }
    merged
}

fn mapped_clusters(runs: &[Extent]) -> u64 {
    runs.iter().filter(|run| run.lcn.is_some()).map(|run| run.len).sum()
}

/// The runs with VCNs [first, first + count) replaced: (edited runs, the
/// runs replaced), or None when the runs do not describe the whole range.
fn replace_range(
    runs: &[Extent],
    first: u64,
    count: u64,
    replacement: &[Extent],
) -> Option<(Vec<Extent>, Vec<Extent>)> {
    let end = first + count;
    let mut edited = Vec::with_capacity(runs.len() + replacement.len() + 2);
    let mut replaced = Vec::new();
    for &run in runs {
        let run_end = run.vcn + run.len;
        if run_end <= first || run.vcn >= end {
            edited.push(run);
            continue;
        }
        let shift = |vcn: u64| run.lcn.map(|lcn| lcn + (vcn - run.vcn));
        if run.vcn < first {
            edited.push(Extent { vcn: run.vcn, len: first - run.vcn, lcn: run.lcn });
        }
        let (low, high) = (run.vcn.max(first), run_end.min(end));
        replaced.push(Extent { vcn: low, len: high - low, lcn: shift(low) });
        if run_end > end {
            edited.push(Extent { vcn: end, len: run_end - end, lcn: shift(end) });
        }
    }
    if replaced.iter().map(|run| run.len).sum::<u64>() != count
        || replacement.iter().map(|run| run.len).sum::<u64>() != count
    {
        return None;
    }
    edited.extend_from_slice(replacement);
    edited.sort_by_key(|run| run.vcn);
    Some((merge_runs(edited), replaced))
}

/// Replace the mapping of stream VCNs [first, first + count) with replacement
/// (absolute VCNs). Inside the one member piece that holds them, only mapping
/// pairs and, for compressed or sparse streams, the total allocated size
/// change; attribute IDs, piece bounds and list entries stay. A range across
/// pieces, or a mapping that no longer fits its record, is stored as
/// InsertIntoFile does (Family::store_stream). $MFT's own $DATA is always
/// stored again: NTFS_MFT_FILE::Flush writes it through InsertIntoFile
/// (InsertMftDataIntoFile). The Effects publish any clusters that store took
/// once the caller commits.
#[allow(clippy::too_many_arguments)]
fn stage_remap<R: ReadAt>(
    allocation: super::family::Allocation,
    volume: &mut Volume<R>,
    mft: &Mft<'_>,
    number: u64,
    kind: u32,
    name: &[u8],
    first: u64,
    count: u64,
    replacement: &[Extent],
    staged: &mut RepairPlan,
) -> io::Result<Result<super::family::Effects, &'static str>> {
    if number == system_record::MFT && kind == ATTR_DATA && name.is_empty() {
        return remap_stream(
            allocation.clone(),
            volume,
            mft,
            number,
            kind,
            name,
            first,
            count,
            replacement,
            &[],
            staged,
        );
    }
    let mut family = RepairFamily::load(volume, mft, number)?;
    let mut target = None;
    let mut head = None;
    for (&reference, (_, image)) in &family.members {
        for attribute in Mft::from_decoded(image)?.attributes() {
            let attribute = attribute?;
            if attribute.kind != kind || !attribute.nonresident || attribute.name_utf16le()? != name {
                continue;
            }
            if attribute.first_vcn()? == 0 {
                head = Some((reference, attribute.record_offset()));
            }
            if attribute.first_vcn()? <= first && first + count - 1 <= attribute.last_vcn()? {
                target = Some((reference, attribute.record_offset()));
            }
        }
    }
    let Some((owner, at)) = target else {
        return remap_stream(
            allocation.clone(),
            volume,
            mft,
            number,
            kind,
            name,
            first,
            count,
            replacement,
            &[],
            staged,
        );
    };
    let image = &mut family.members.get_mut(&owner).unwrap().1;
    let runs = stream_runs(Mft::from_decoded(image)?.attribute_at(at)?)?;
    let Some((edited, replaced)) = replace_range(&runs, first, count, replacement) else {
        return Ok(Err("stream range is not fully described"));
    };
    match e::set_runs(image, at, &edited) {
        Ok(()) => {}
        Err(ntfs_rs::Error::NoSpace) => {
            return remap_stream(
                allocation.clone(),
                volume,
                mft,
                number,
                kind,
                name,
                first,
                count,
                replacement,
                &[],
                staged,
            );
        }
        Err(error) => return Err(invalid(error)),
    }
    let delta = mapped_clusters(replacement) as i64 - mapped_clusters(&replaced) as i64;
    if delta != 0 {
        let (reference, at) = head.ok_or_else(|| reject("stream has no first extent"))?;
        let image = &mut family.members.get_mut(&reference).unwrap().1;
        let flags = le16(image, at + af::FLAGS_OFFSET);
        if flags & (af::COMPRESSED | af::SPARSE) != 0
            && usize::from(le16(image, at + af::MAPPING_PAIRS_OFFSET)) >= af::EXTENDED_HEADER_BYTES
        {
            let field = at + af::COMPRESSED_SIZE_OFFSET;
            let total = u64_at(image, field)? as i64 + delta * i64::from(volume.boot.cluster_bytes);
            e::p64(image, field, total as u64)?;
        }
    }
    // The record's Flush refreshes its FILE_NAMEs' duplicated information.
    super::family::refresh_duplicated(volume, &mut family.members, family.reference)?;
    let data = mft.stream(ATTR_DATA, &[])?;
    for (reference, (before, image)) in family.members.iter() {
        let mut decoded = before.clone();
        if Mft::parse(&mut decoded, volume.boot.bytes_per_sector).is_ok() && decoded == *image {
            continue;
        }
        e::validate(image)?;
        let mut after = image.clone();
        protect_mft_record(&mut after, volume.boot.bytes_per_sector)?;
        repair_record_patch(volume, data, reference_number(*reference), before, &after, staged)?;
    }
    Ok(Ok(super::family::Effects::default()))
}

/// stage_remap over the whole stream: its mapping with the range replaced
/// is stored again in pieces (Family::store_stream).
#[allow(clippy::too_many_arguments)]
fn remap_stream<R: ReadAt>(
    allocation: super::family::Allocation,
    volume: &mut Volume<R>,
    mft: &Mft<'_>,
    number: u64,
    kind: u32,
    name: &[u8],
    first: u64,
    count: u64,
    replacement: &[Extent],
    blocked: &[(u64, u64)],
    staged: &mut RepairPlan,
) -> io::Result<Result<super::family::Effects, &'static str>> {
    let mut family = Members::load(allocation.clone(), volume, mft, number)?;
    let Some((mut stream, _)) = family.stream(kind, name)? else {
        return Ok(Err("stream range is not held by its stream"));
    };
    let Some((edited, _)) = replace_range(&stream.runs, first, count, replacement) else {
        return Ok(Err("stream range is not fully described"));
    };
    stream.runs = edited;
    let taken: Vec<(u64, u64)> = replacement.iter().filter_map(|run| run.lcn.map(|lcn| (lcn, run.len))).collect();
    family.block(&taken);
    family.block(blocked);
    family.store_stream(volume, mft, &stream)?;
    Ok(Ok(family.stage(volume, mft, staged)?))
}

// ----- Volume bitmap --------------------------------------------------------

pub(super) fn volume_bitmap<R: ReadAt>(volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<Vec<u8>> {
    checked_family_image(volume, mft, system_record::BITMAP)
}

/// Visit the bitmap bytes covering [lcn, lcn + count) in bounded windows.
fn bitmap_windows<R: ReadAt>(
    volume: &mut Volume<R>,
    bitmap: Attribute<'_>,
    lcn: u64,
    count: u64,
    mut visit: impl FnMut(&mut Volume<R>, u64, &mut Vec<u8>) -> io::Result<()>,
) -> io::Result<()> {
    let end = lcn.checked_add(count).filter(|end| *end <= total_clusters(volume.boot));
    let end = end.ok_or_else(|| reject("cluster range exceeds the volume"))?;
    let mut byte = lcn / 8;
    while byte < end.div_ceil(8) {
        let window = (end.div_ceil(8) - byte).min(BITMAP_WINDOW_BYTES);
        let mut bytes = vec![0; window as usize];
        volume.read_attribute(bitmap, byte, &mut bytes)?;
        visit(volume, byte, &mut bytes)?;
        byte += window;
    }
    Ok(())
}

/// (byte index in window, bit, cluster) for each cluster of [lcn, end) the window holds.
fn bits_in(window_byte: u64, bytes: usize, lcn: u64, end: u64) -> impl Iterator<Item = (usize, u8)> {
    (0..bytes).flat_map(move |index| {
        let base = (window_byte + index as u64) * 8;
        (0..8u8).filter_map(move |bit| {
            let cluster = base + u64::from(bit);
            (cluster >= lcn && cluster < end).then_some((index, bit))
        })
    })
}

/// How many clusters of [lcn, lcn + count) are allocated.
fn allocated_count<R: ReadAt>(volume: &mut Volume<R>, bitmap: Attribute<'_>, lcn: u64, count: u64) -> io::Result<u64> {
    let mut allocated = 0;
    bitmap_windows(volume, bitmap, lcn, count, |_, byte, bytes| {
        allocated +=
            bits_in(byte, bytes.len(), lcn, lcn + count).filter(|&(i, bit)| bytes[i] & (1 << bit) != 0).count() as u64;
        Ok(())
    })?;
    Ok(allocated)
}

/// Set the volume bitmap of [lcn, lcn + count) and publish it into the run's
/// plan immediately, so a later read or allocation sees it.
pub(super) fn set_clusters(context: &mut Context<'_>, lcn: u64, count: u64, allocated: bool) -> io::Result<()> {
    if count == 0 {
        return Ok(());
    }
    let mut staged = context.staging()?;
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        bitmap_windows(&mut volume, bitmap, lcn, count, |volume, byte, bytes| {
            let before = bytes.clone();
            for (index, bit) in bits_in(byte, bytes.len(), lcn, lcn + count) {
                if allocated {
                    bytes[index] |= 1 << bit;
                } else {
                    bytes[index] &= !(1 << bit);
                }
            }
            if *bytes != before {
                stage_overwrite(volume, bitmap, byte, bytes, &mut staged)?;
            }
            Ok(())
        })?;
    }
    context.commit(staged)
}

/// NTFS_BITMAP::AllocateClusters: free clusters of the volume bitmap, as one
/// contiguous run, or else halving the request as NTFS_ATTRIBUTE::Hotfix
/// does. Found runs join blocked; bits are set by the caller.
pub(super) fn find_free<R: ReadAt>(
    volume: &mut Volume<R>,
    bitmap: Attribute<'_>,
    count: u64,
    contiguous: bool,
    blocked: &mut Vec<(u64, u64)>,
) -> io::Result<Option<Vec<(u64, u64)>>> {
    use ntfs_rs::allocation::{find_free_run_planned, BitmapPlan, BITMAP_PLAN_BYTES};
    let mut storage = vec![0; BITMAP_PLAN_BYTES];
    let plan = BitmapPlan::new(&mut storage)?;
    let mut scratch = [0; 512];
    let limit = total_clusters(volume.boot);
    let mut found = Vec::new();
    let (mut left, mut want) = (count, count);
    while left != 0 {
        let now = want.min(left);
        match find_free_run_planned(volume, bitmap, &plan, blocked, now, limit, None, 1, &mut scratch) {
            Ok(lcn) => {
                blocked.push((lcn, now));
                found.push((lcn, now));
                left -= now;
            }
            Err(ntfs_rs::Error::NoSpace) if !contiguous && now > 1 => want = now / 2,
            Err(ntfs_rs::Error::NoSpace) => return Ok(None),
            Err(error) => return Err(invalid(error)),
        }
    }
    Ok(Some(found))
}

/// Stage physical clusters from (or zeros when from is None) into to.
fn stage_clusters<R: ReadAt>(
    volume: &mut Volume<R>,
    from: Option<u64>,
    to: u64,
    count: u64,
    staged: &mut RepairPlan,
) -> io::Result<()> {
    let cluster = u64::from(volume.boot.cluster_bytes);
    let length = count * cluster;
    let mut at = 0;
    while at < length {
        crate::cancellation::checkpoint()?;
        let n = (length - at).min(CHUNK_BYTES) as usize;
        let mut before = vec![0; n];
        let mut after = vec![0; n];
        volume.read_physical(to * cluster + at, &mut before)?;
        if let Some(from) = from {
            volume.read_physical(from * cluster + at, &mut after)?;
        }
        if before != after {
            staged.push(Patch::new(to * cluster + at, before, after))?;
        }
        at += n as u64;
    }
    Ok(())
}

// ----- Surface reads and $BadClus -------------------------------------------

#[cfg(test)]
thread_local! {
    /// Physical byte ranges the tests report as unreadable (EIO).
    static INJECTED_EIO: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Test corpora: report these physical byte ranges as unreadable.
#[cfg(test)]
pub(super) fn inject_unreadable(ranges: &[(u64, u64)]) {
    INJECTED_EIO.with(|faults| *faults.borrow_mut() = ranges.to_vec());
}

#[cfg(test)]
struct InjectedFaults<R> {
    inner: R,
    at: u64,
}

#[cfg(test)]
impl<R: Read> Read for InjectedFaults<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let (start, end) = (self.at, self.at + buffer.len() as u64);
        if INJECTED_EIO.with(|faults| faults.borrow().iter().any(|&(first, last)| first < end && start < last)) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let n = self.inner.read(buffer)?;
        self.at += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
impl<R: Seek> Seek for InjectedFaults<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.at = self.inner.seek(position)?;
        Ok(self.at)
    }
}

/// Physical byte intervals of range that cannot be read, with uncached device
/// reads where the source is a block device. range is sector aligned.
fn unreadable_bytes(context: &Context<'_>, range: std::ops::Range<u64>) -> io::Result<Vec<(u64, u64)>> {
    let boot = context.boot;
    let mut input = crate::linux::open_image(context.source)?;
    let mut direct = open_block_direct(&input, false)?;
    let sector = direct.as_ref().map_or(u32::from(boot.bytes_per_sector), |(_, sector)| *sector);
    let reader = direct.as_mut().map_or(&mut input, |(file, _)| file);
    let mut failed: Vec<(u64, u64)> = Vec::new();
    let mut record = |offset: u64, length: u64| -> io::Result<()> {
        failed.push((offset, length));
        Ok(())
    };
    #[cfg(test)]
    if INJECTED_EIO.with(|faults| !faults.borrow().is_empty()) {
        let mut faulty = InjectedFaults { inner: reader, at: 0 };
        scan_surface_reader(&mut faulty, range, sector, &mut |_, _| Ok(()), &mut record, &mut |_| {})?;
        return Ok(failed);
    }
    scan_surface_reader(reader, range, sector, &mut |_, _| Ok(()), &mut record, &mut |_| {})?;
    Ok(failed)
}

/// Physical cluster runs of [lcn, lcn + count) that cannot be read.
fn unreadable_clusters(context: &Context<'_>, lcn: u64, count: u64) -> io::Result<Vec<(u64, u64)>> {
    let cluster = u64::from(context.boot.cluster_bytes);
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (offset, length) in unreadable_bytes(context, lcn * cluster..(lcn + count) * cluster)? {
        let (first, last) = (offset / cluster, (offset + length).div_ceil(cluster));
        match runs.last_mut() {
            Some(previous) if previous.0 + previous.1 >= first => previous.1 = previous.1.max(last - previous.0),
            _ => runs.push((first, last - first)),
        }
    }
    Ok(runs)
}

/// AddToBadClustersFile: map each cluster run at its own VCN in
/// $BadClus:$Bad. Clusters already mapped there are left alone.
fn add_bad_clusters(context: &mut Context<'_>, runs: &[(u64, u64)]) -> io::Result<Result<(), &'static str>> {
    for &(lcn, count) in runs {
        let mut pending: Vec<(u64, u64)> = Vec::new();
        {
            let mut volume = context.volume()?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = Mft::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, system_record::BADCLUS)?;
            let Stream::Runs(mapping) = query_stream(&family, ATTR_DATA, BAD_STREAM)? else {
                return Ok(Err("$BadClus:$Bad is missing or resident"));
            };
            for cluster in lcn..lcn + count {
                match lcn_at(&mapping, cluster) {
                    Some((None, _)) => match pending.last_mut() {
                        Some((start, length)) if *start + *length == cluster => *length += 1,
                        _ => pending.push((cluster, 1)),
                    },
                    Some((Some(mapped), _)) if mapped == cluster => {}
                    _ => return Ok(Err("$BadClus:$Bad does not cover the bad cluster")),
                }
            }
        }
        for (start, length) in pending {
            let mut staged = context.staging()?;
            let effects = {
                let mut volume = context.volume()?;
                let zero = checker::consistency::mft_image(&mut volume)?;
                let mft = Mft::from_decoded(&zero)?;
                let identity = [Extent { vcn: start, len: length, lcn: Some(start) }];
                let result = stage_remap(
                    context.allocation.clone(),
                    &mut volume,
                    &mft,
                    system_record::BADCLUS,
                    ATTR_DATA,
                    BAD_STREAM,
                    start,
                    length,
                    &identity,
                    &mut staged,
                )?;
                match result {
                    Ok(found) => found,
                    Err(reason) => return Ok(Err(reason)),
                }
            };
            context.commit(staged)?;
            effects.publish(context)?;
            context.touched.records.insert(system_record::BADCLUS);
        }
    }
    Ok(Ok(()))
}

// ----- BadRecord ------------------------------------------------------------

/// NTFS_FRS_STRUCTURE::LoneFrsAllocationCheck2 at fix level 4, where
/// UseClusters is a no-op: per nonresident attribute of a list-less record.
enum AllocationFinding {
    /// Windows deletes the attribute and leaves its clusters allocated.
    Delete,
    /// Compressed or sparse: the total allocated size is set from the mapping.
    TotalAllocated { offset: usize, value: u64 },
}

fn allocation_findings(image: &[u8], cluster: u64) -> io::Result<Vec<AllocationFinding>> {
    let record = Mft::from_decoded(image)?;
    let mut findings = Vec::new();
    for attribute in record.attributes() {
        let attribute = attribute?;
        if !attribute.nonresident {
            continue;
        }
        if attribute.first_vcn()? != 0 {
            findings.push(AllocationFinding::Delete);
            continue;
        }
        let covered = attribute.last_vcn()?.wrapping_add(1).wrapping_mul(cluster);
        if covered != attribute.allocated_size()? {
            findings.push(AllocationFinding::Delete);
            continue;
        }
        let at = attribute.record_offset();
        if attribute.flags()? & COMPRESSION_FLAGS != 0
            && usize::from(le16(image, at + af::MAPPING_PAIRS_OFFSET)) >= af::EXTENDED_HEADER_BYTES
        {
            let total = mapped_clusters(&stream_runs(attribute)?) * cluster;
            if u64_at(image, at + af::COMPRESSED_SIZE_OFFSET)? != total {
                findings
                    .push(AllocationFinding::TotalAllocated { offset: at + af::COMPRESSED_SIZE_OFFSET, value: total });
            }
        }
    }
    Ok(findings)
}

fn attribute_value<R: ReadAt>(volume: &mut Volume<R>, attribute: Attribute<'_>, bytes: u64) -> io::Result<Vec<u8>> {
    let mut value = vec![0; bytes as usize];
    volume.read_attribute(attribute, 0, &mut value)?;
    Ok(value)
}

/// ValidateReparsePoint (18005d9b8): a $REPARSE_POINT of 8..=0x4000 bytes
/// whose data length agrees with its tag kind and whose tag exceeds 1.
fn reparse_invalid<R: ReadAt>(volume: &mut Volume<R>, record: &Mft<'_>) -> io::Result<bool> {
    let Some(attribute) = record.local_attribute(ATTR_REPARSE_POINT, &[])? else {
        return Ok(false);
    };
    let length = attribute.data_size()?;
    if !(REPARSE_HEADER_BYTES..=MAX_REPARSE_BYTES).contains(&length) {
        return Ok(true);
    }
    let header = attribute_value(volume, attribute, REPARSE_HEADER_BYTES)?;
    let tag = u32_at(&header, 0)?;
    let data = u64::from(le16(&header, 4));
    let sized = (data + REPARSE_HEADER_BYTES == length && tag & MICROSOFT_REPARSE_TAG != 0)
        || data + REPARSE_GUID_HEADER_BYTES == length;
    Ok(!sized || tag <= 1)
}

enum EaFinding {
    Clean,
    /// Windows purges $EA and $EA_INFORMATION (whichever exist).
    Purge,
    /// $EA_INFORMATION is rewritten with these sizes.
    Information([u8; EA_INFORMATION_BYTES as usize]),
}

/// ValidateEa (18005d0c0): $EA and $EA_INFORMATION exist together, the
/// packed entries chain exactly, and the summary matches them.
fn ea_finding<R: ReadAt>(volume: &mut Volume<R>, record: &Mft<'_>) -> io::Result<EaFinding> {
    let information = record.local_attribute(ATTR_EA_INFORMATION, &[])?;
    let ea = record.local_attribute(ATTR_EA, &[])?;
    let (information, ea) = match (information, ea) {
        (None, None) => return Ok(EaFinding::Clean),
        (Some(information), Some(ea)) => (information, ea),
        _ => return Ok(EaFinding::Purge),
    };
    let summary_bytes = information.data_size()?;
    let ea_bytes = ea.data_size()?;
    if summary_bytes < EA_INFORMATION_BYTES || summary_bytes > u64::from(u32::MAX) || ea_bytes > MAX_EA_BYTES {
        return Ok(EaFinding::Purge);
    }
    let summary = attribute_value(volume, information, EA_INFORMATION_BYTES)?;
    let entries = attribute_value(volume, ea, ea_bytes)?;
    let (mut packed, mut unpacked, mut need) = (0_u32, 0_u32, 0_u32);
    let mut at = 0_usize;
    while at < entries.len() {
        if entries.len() < at + EA_ENTRY_HEADER_BYTES + 1 {
            return Ok(EaFinding::Purge);
        }
        let name = usize::from(entries[at + 5]);
        let value = usize::from(le16(&entries, at + 6));
        let size = (name + value + 5) as u32;
        let aligned = ((size + 3) & !3) + 4;
        if at + aligned as usize > entries.len()
            || entries[at + EA_ENTRY_HEADER_BYTES + name] != 0
            || u32_at(&entries, at)? != aligned
        {
            return Ok(EaFinding::Purge);
        }
        packed += size;
        unpacked += aligned;
        need += u32::from(entries[at + 4] & NEED_EA != 0);
        at += aligned as usize;
    }
    if packed > u32::from(u16::MAX) {
        return Ok(EaFinding::Purge);
    }
    let mut expected = [0; EA_INFORMATION_BYTES as usize];
    expected[0..2].copy_from_slice(&(packed as u16).to_le_bytes());
    expected[2..4].copy_from_slice(&(need as u16).to_le_bytes());
    expected[4..8].copy_from_slice(&unpacked.to_le_bytes());
    Ok(if summary == expected { EaFinding::Clean } else { EaFinding::Information(expected) })
}

// ----- BadRecord: family member editing ---------------------------------------

/// FILE_NAME value layout.
const NAME_PARENT: usize = 0;
const NAME_ALLOCATED: usize = 0x28;
const NAME_SIZE: usize = 0x30;
const NAME_LENGTH: usize = 0x40;
const NAME_NAMESPACE: usize = 0x41;
const NAME_HEADER: usize = 0x42;
const NAMESPACE_WIN32: u8 = 1;
const NAMESPACE_DOS: u8 = 2;
const NAMESPACE_MASK: u8 = 3;
/// $STANDARD_INFORMATION file attributes and the flags VerifyAndFixFileNames keeps.
const SI_ATTRIBUTES: usize = 0x20;
const FILE_DEVICE: u32 = 0x40;
const FILE_SPARSE: u32 = 0x200;
const FILE_REPARSE: u32 = 0x400;
const FILE_ENCRYPTED: u32 = 0x4000;
const EFS_STREAM: &[u8] = b"$\0E\0F\0S\0";
/// Attribute list entry fields.
const LIST_LENGTH: usize = 4;
const LIST_REFERENCE: usize = 16;
const LIST_MINIMUM: usize = 26;
const ATTR_OBJECT_ID: u32 = 0x40;
/// Records below this keep canonical system names and generic system records.
const FIRST_FILE_RECORD: u64 = ntfs_rs::mft_growth::FIRST_USER_RECORD;

/// The offset of the first attribute of kind and name in one physical record,
/// without the attribute-list cross-check of record_edit::find.
fn locate(image: &[u8], kind: u32, name: &[u8]) -> io::Result<Option<usize>> {
    for attribute in Mft::from_decoded(image)?.attributes() {
        let attribute = attribute?;
        if attribute.kind == kind && attribute.name_utf16le()? == name {
            return Ok(Some(attribute.record_offset()));
        }
    }
    Ok(None)
}

use super::family::Family as Members;

/// System streams whose clusters a spot repair cannot move: the boot sector
/// names the $MFT and $MFTMirr clusters, $Boot starts at cluster 0,
/// $BadClus:$Bad maps the whole volume and $Bitmap is what a move edits.
/// Windows hotfixes and deletes these like any other stream.
fn fixed_location(number: u64) -> bool {
    matches!(
        number,
        system_record::MFT
            | system_record::MFT_MIRROR
            | system_record::BITMAP
            | system_record::BOOT
            | system_record::BADCLUS
    )
}

/// Free every allocated cluster of runs (the runs' owner is being dropped).
fn free_runs(context: &mut Context<'_>, runs: &[(u64, u64)]) -> io::Result<()> {
    for &(lcn, length) in runs {
        if lcn.checked_add(length).is_none_or(|end| end > total_clusters(context.boot)) {
            return give_up("dropped stream maps clusters outside the volume");
        }
        set_clusters(context, lcn, length, false)?;
    }
    Ok(())
}

// ----- BadRecord: file names (VerifyAndFixFileNames) -----------------------

fn utf16(value: &[u8]) -> Vec<u16> {
    let length = usize::from(value[NAME_LENGTH]);
    value[NAME_HEADER..NAME_HEADER + 2 * length].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

/// NTFS_SA::IsNtfsName (180066210): nonempty, no control or reserved characters.
fn is_ntfs_name(name: &[u16]) -> bool {
    !name.is_empty()
        && name.iter().all(|&c| c > 0x1f && !matches!(c, 0x22 | 0x2a | 0x2f | 0x3a | 0x3c | 0x3e | 0x3f | 0x5c | 0x7c))
}

/// NTFS_SA::IsDosName (1800660d0): an 8.3 name (or ".") without reserved
/// characters, base and extension not ending in a space.
fn is_dos_name(name: &[u16]) -> bool {
    let length = name.len();
    if length >= 13 {
        return false;
    }
    let (mut dot, mut base, mut extension) = (false, length, 0);
    for (index, &c) in name.iter().enumerate() {
        if c < 0x20
            || matches!(
                c,
                0x22 | 0x2a | 0x2b | 0x2c | 0x2f | 0x3a | 0x3b | 0x3c | 0x3d | 0x3e | 0x3f | 0x5b | 0x5c | 0x5d | 0x7c
            )
        {
            return false;
        }
        if c == 0x2e {
            if dot {
                return false;
            }
            extension = length - index - 1;
            base = index;
            dot = true;
        }
    }
    if base == 0 {
        return dot && length == 1;
    }
    if base < 9 && name[base - 1] != 0x20 {
        if extension == 0 {
            return !dot;
        }
        return extension < 4 && name[base + extension] != 0x20;
    }
    false
}

/// What VerifyAndFixFileNames does to one name.
enum NameFix {
    Delete,
    /// An exact duplicate: its twin keeps the parent's index entry.
    DeleteDuplicate,
    Namespace(u8),
}

/// The FILE_NAME fixes of VerifyAndFixFileNames (1800267ec) when FrsVerify
/// calls it (no duplicated-information refresh): names failing IsNtfsName or
/// IsDosName for their namespace are deleted; a Win32 name without its DOS
/// partner (or the reverse), several of either, or a pair under different
/// parents become POSIX names (:LAB_180028a7b); a DOS name equal to its Win32
/// partner is deleted and the Win32 name becomes Win32-and-DOS (:LAB_180028c33).
/// Exact duplicates take the other branch (:877): DeleteDuplicateFileNames
/// (180020784) and no namespace fixes in that call. Twins with identical
/// values in one record never reach it on Windows: NTFS_FRS_STRUCTURE::Sort
/// deletes both first, leaving a nameless file whose parent still indexes it
/// (Windows runs duplicate-name*); here the twin alone goes.
fn name_fixes(names: &[(u64, u16, Vec<u8>)], base: u64, upcase: &[u8]) -> io::Result<Vec<(usize, NameFix)>> {
    let mut fixes = Vec::new();
    let mut live = Vec::new();
    for (index, (_, _, value)) in names.iter().enumerate() {
        let name = utf16(value);
        let namespace = value[NAME_NAMESPACE] & NAMESPACE_MASK;
        let valid = (namespace & NAMESPACE_WIN32 == 0 || is_ntfs_name(&name))
            && (namespace & NAMESPACE_DOS == 0 || is_dos_name(&name))
            && (namespace != 0 || is_ntfs_name(&name));
        if valid {
            live.push(index);
        } else {
            fixes.push((index, NameFix::Delete));
        }
    }
    // DeleteDuplicateFileNames: the names sorted by DFileName::Compare
    // (18001fa70: parent, then the exact name, a name in the base record
    // first); in each run of equal ones the first stays and the others are
    // deleted by attribute (180020adb). The namespace is not compared.
    let identity = |index: usize| -> io::Result<(u64, Vec<u16>, bool)> {
        let (member, _, value) = &names[index];
        Ok((u64_at(value, NAME_PARENT)?, utf16(value), *member != base))
    };
    let mut sorted = live.iter().map(|&index| Ok((identity(index)?, index))).collect::<io::Result<Vec<_>>>()?;
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut duplicates = false;
    for pair in sorted.windows(2) {
        if (pair[0].0).0 == (pair[1].0).0 && (pair[0].0).1 == (pair[1].0).1 {
            fixes.push((pair[1].1, NameFix::DeleteDuplicate));
            duplicates = true;
        }
    }
    if duplicates {
        return Ok(fixes);
    }
    let (mut win32, mut dos, mut mismatch) = (Vec::new(), Vec::new(), false);
    for &index in &live {
        let namespace = names[index].2[NAME_NAMESPACE] & NAMESPACE_MASK;
        if namespace & NAMESPACE_WIN32 != 0 {
            win32.push(index);
        }
        if namespace & NAMESPACE_DOS != 0 {
            dos.push(index);
        }
    }
    if let (Some(&w), Some(&d)) = (win32.first(), dos.first()) {
        mismatch = u64_at(&names[w].2, NAME_PARENT)? != u64_at(&names[d].2, NAME_PARENT)?;
    }
    let posix = match (win32.len(), dos.len()) {
        (0, 0) => false,
        (1, 1) => mismatch,
        _ => true,
    };
    if posix {
        for &index in &live {
            if names[index].2[NAME_NAMESPACE] & NAMESPACE_MASK != 0 {
                fixes.push((index, NameFix::Namespace(0)));
            }
        }
    } else if let (Some(&w), Some(&d)) = (win32.first(), dos.first()) {
        let same = |a: &[u8], b: &[u8]| {
            a[NAME_LENGTH] == b[NAME_LENGTH]
                && ntfs_rs::index_tree::compare_names(upcase, &a[NAME_HEADER..], &b[NAME_HEADER..])
                    == std::cmp::Ordering::Equal
        };
        if w != d && same(&names[w].2, &names[d].2) {
            fixes.push((d, NameFix::Delete));
            fixes.push((w, NameFix::Namespace(NAMESPACE_WIN32 | NAMESPACE_DOS)));
        }
    }
    Ok(fixes)
}

/// Derive standard-information flags from DATA, EFS and reparse attributes.
/// Retain unrelated flags while normalizing the legacy encrypted-file bit.
fn si_attributes(current: u32, sparse: bool, efs: bool, reparse: bool) -> u32 {
    let mut flags = current;
    flags = if sparse { flags | FILE_SPARSE } else { flags & !FILE_SPARSE };
    if flags & FILE_DEVICE != 0 {
        flags = (flags & !FILE_DEVICE) | FILE_ENCRYPTED;
    }
    flags = if efs { flags | FILE_ENCRYPTED } else { flags & !FILE_ENCRYPTED };
    if reparse {
        flags | FILE_REPARSE
    } else {
        flags & !FILE_REPARSE
    }
}

// ----- BadRecord: header damage ---------------------------------------------

/// The damaged base's attributes when the header alone is damaged: the
/// signature and allocated size are restored in a copy; the update sequence
/// array and the attribute chain must still be intact.
fn salvage(raw: &[u8], bytes_per_sector: u16) -> Option<Vec<u8>> {
    let mut image = raw.to_vec();
    image[..4].copy_from_slice(b"FILE");
    let capacity = (image.len() as u32).to_le_bytes();
    image[record_layout::CAPACITY_OFFSET..record_layout::CAPACITY_OFFSET + 4].copy_from_slice(&capacity);
    let record = Mft::parse(&mut image, bytes_per_sector).ok()?;
    record.attributes().all(|attribute| attribute.is_ok_and(|a| a.validate_value().is_ok())).then_some(())?;
    Some(image)
}

/// VerifyAndFix header damage (18002bb60:97-170) on the fixing pass: Windows
/// clears IN_USE and the MFT bit (FrsVerify 18007ce4b) and stops; the record's
/// clusters stay allocated and its directory entries stay (Windows run
/// craft/header). Under the mixed rule the record is freed only when its
/// attributes are still readable: its family's provably owned clusters are
/// freed, its extensions retired and the $I30 entries its names claim removed.
/// A record whose attributes are unreadable, a nonempty directory and a
/// record indexed elsewhere ($ObjId, $Reparse) keep the full check.
fn free_damaged_record(context: &mut Context<'_>, reference: u64) -> io::Result<Step> {
    let number = reference_number(reference);
    if number < FIRST_FILE_RECORD {
        return give_up("damaged system record needs a full check");
    }
    let mut work = context.fork()?;
    let (members, names) = {
        let mut volume = work.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let mut raw = vec![0; work.boot.record_bytes as usize];
        volume.read_mft_record(&mft, number, &mut raw)?;
        let Some(base) = salvage(&raw, work.boot.bytes_per_sector) else {
            return give_up("damaged record's attributes are unreadable; its clusters and names are unknown");
        };
        let mut members = BTreeMap::from([(reference, (raw, base))]);
        // Extensions named by a readable attribute list must point back.
        if let Some(list) = Mft::from_decoded(&members[&reference].1)?
            .attributes()
            .find_map(|a| a.ok().filter(|a| a.kind == ATTR_ATTRIBUTE_LIST).map(|a| a.record_offset()))
        {
            let image = members[&reference].1.clone();
            let attribute = Mft::from_decoded(&image)?.attribute_at(list)?;
            let value = attribute_value(&mut volume, attribute, attribute.data_size()?)?;
            let mut cursor = 0;
            while cursor + LIST_MINIMUM <= value.len() {
                let length = usize::from(le16(&value, cursor + LIST_LENGTH));
                if length < LIST_MINIMUM {
                    return give_up("damaged record's attribute list is malformed");
                }
                let member = u64_at(&value, cursor + LIST_REFERENCE)?;
                cursor += length;
                if member == reference || members.contains_key(&member) {
                    continue;
                }
                let Some(raw) = allocated_record(&mut volume, &mft, reference_number(member))? else {
                    return give_up("damaged record's extension is not allocated");
                };
                let mut decoded = raw.clone();
                let valid = Mft::parse(&mut decoded, work.boot.bytes_per_sector).is_ok_and(|record| {
                    record.base_file_reference().is_ok_and(|base| base == reference)
                        && record.flags().is_ok_and(|flags| flags & record_layout::IN_USE != 0)
                        && record.sequence_number().is_ok_and(|sequence| sequence == reference_sequence(member))
                });
                if !valid {
                    return give_up("damaged record's extension does not verify");
                }
                members.insert(member, (raw, decoded));
            }
        }
        let mut names = Vec::new();
        let mut runs = Vec::new();
        let bitmap_image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&bitmap_image)?.stream(ATTR_DATA, &[])?;
        for (_, image) in members.values() {
            for attribute in Mft::from_decoded(image)?.attributes() {
                let attribute = attribute?;
                match attribute.kind {
                    ATTR_OBJECT_ID | ATTR_REPARSE_POINT => {
                        return give_up("damaged record is indexed in $ObjId or $Reparse");
                    }
                    ATTR_INDEX_ALLOCATION => return give_up("damaged directory still names children"),
                    ATTR_INDEX_ROOT => {
                        let value = attribute.resident_value()?;
                        let first = 0x10 + u32_at(value, 0x10)? as usize;
                        if value.len() < first + 16 || le16(value, first + 12) & 2 == 0 {
                            return give_up("damaged directory still names children");
                        }
                    }
                    ATTR_FILE_NAME if !attribute.nonresident => names.push(attribute.resident_value()?.to_vec()),
                    _ => {}
                }
                if attribute.nonresident {
                    for run in stream_runs(attribute)? {
                        let Some(lcn) = run.lcn else { continue };
                        // Ownership: the run lies in the volume and is allocated.
                        if lcn.checked_add(run.len).is_none_or(|end| end > total_clusters(work.boot))
                            || allocated_count(&mut volume, bitmap, lcn, run.len)? != run.len
                        {
                            return give_up("damaged record's clusters are not provably its own");
                        }
                        runs.push((lcn, run.len));
                    }
                }
            }
        }
        (members, (names, runs))
    };
    let (names, runs) = names;
    // The $I30 entries the record's names claim, parent by parent.
    let mut edits = Vec::new();
    {
        let mut volume = work.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let upcase: std::rc::Rc<[u8]> = load_upcase(&mut volume, &mft)?.into();
        let parents: BTreeSet<u64> =
            names.iter().map(|value| u64_at(value, NAME_PARENT)).collect::<ntfs_rs::Result<_>>()?;
        for parent in parents {
            let family = match frs_structure(&mut volume, &mft, parent, false)? {
                Frs::Live(family) => family,
                Frs::NotApplicable => continue,
                Frs::Corrupt(_) => return give_up("damaged record's parent does not verify"),
            };
            let mut index = super::index::Edit::open(&mut volume, family, ntfs_rs::index_tree::I30, &upcase)?;
            for value in names.iter().filter(|value| u64_at(value, NAME_PARENT).is_ok_and(|p| p == parent)) {
                if index.matches(value).any(|entry| u64_at(entry, 0).is_ok_and(|r| r == reference)) {
                    index.delete(value, reference)?;
                }
            }
            edits.push((reference_number(parent), index));
        }
    }
    let mut staged = work.staging()?;
    {
        let mut volume = work.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(work.boot.record_bytes);
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        let data = mft.stream(ATTR_DATA, &[])?;
        for (member, (before, decoded)) in members {
            let member_number = reference_number(member);
            if member == reference {
                // As Windows: only IN_USE changes in the damaged header.
                let mut after = before.clone();
                let flags = le16(&after, record_layout::FLAGS_OFFSET) & !record_layout::IN_USE;
                after[record_layout::FLAGS_OFFSET..record_layout::FLAGS_OFFSET + 2]
                    .copy_from_slice(&flags.to_le_bytes());
                repair_record_patch(&mut volume, data, member_number, &before, &after, &mut staged)?;
            } else {
                let mut after = decoded;
                let flags = le16(&after, record_layout::FLAGS_OFFSET) & !record_layout::IN_USE;
                after[record_layout::FLAGS_OFFSET..record_layout::FLAGS_OFFSET + 2]
                    .copy_from_slice(&flags.to_le_bytes());
                protect_mft_record(&mut after, work.boot.bytes_per_sector)?;
                repair_record_patch(&mut volume, data, member_number, &before, &after, &mut staged)?;
            }
            if bitmap_bit(&mut volume, bitmap, member_number, slots, &mut bits)? {
                repair_record_bit(&mut volume, &mft, member_number, false, &mut staged)?;
            }
        }
    }
    work.commit(staged)?;
    for (parent, index) in edits {
        if index.publish(&mut work)? {
            work.touched.directories.insert(parent);
            work.touched.records.insert(parent);
        }
    }
    free_runs(&mut work, &runs)?;
    println!("spotfix_record frn={number} freed_header_damage names_removed={} clusters_freed={runs:?}", names.len());
    context.adopt(work);
    Ok(Step::Fixed)
}

// ----- BadRecord: unreadable records (HotFixFrsEntry) -----------------------

/// The $MFT VCNs and physical clusters holding record number.
fn record_location<R: ReadAt>(volume: &mut Volume<R>, mft: &Mft<'_>, number: u64) -> io::Result<(u64, u64, Vec<u64>)> {
    let (record, cluster) = (u64::from(volume.boot.record_bytes), u64::from(volume.boot.cluster_bytes));
    let first = number * record / cluster;
    let count = record.div_ceil(cluster);
    let runs = stream_runs(mft.stream(ATTR_DATA, &[])?)?;
    let mut lcns = Vec::new();
    for vcn in first..first + count {
        match lcn_at(&runs, vcn) {
            Some((Some(lcn), _)) => lcns.push(lcn),
            _ => return Err(reject("MFT record is not mapped")),
        }
    }
    Ok((first, count, lcns))
}

/// Whether record number's bytes read back from the device.
fn record_readable(context: &Context<'_>, number: u64) -> io::Result<bool> {
    let mut volume = context.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = Mft::from_decoded(&zero)?;
    let spans = {
        let record = u64::from(context.boot.record_bytes);
        overwrite_spans(mft.stream(ATTR_DATA, &[])?, context.boot, number * record, record)?
    };
    drop(volume);
    for span in spans {
        if !unreadable_bytes(context, span.physical_offset..span.physical_offset + span.length)?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// NTFS_SPOTFIX_COMMANDS::HotFixFrsEntry (18007f28c) through
/// NTFS_SA::HotfixMftData (18005375c) and HotFixMftDataGenerateFrs
/// (1800533d0): the $MFT clusters holding the record move to new clusters
/// (NTFS_ATTRIBUTE::Hotfix, read back by AccountForBadClusters), the record is
/// rewritten empty (zeroed, MFT bit clear), every other record of those
/// clusters is copied if it reads and rewritten empty if it does not, and the
/// old clusters go to $BadClus. Windows then reports the record fixed. A lost
/// record that was in use leaves clusters and directory entries nobody can
/// find without a volume scan: the hotfix is kept and a full check forced.
/// Generic system records (11-15) and the fixed metadata are left to it too.
/// HotFixFrsEntry (18007f28c) hands HotfixMftData the logged file reference
/// where it expects a record number, so the $MFT VCN it looks up carries the
/// sequence number in its high bits and the lookup fails ("cannot get the
/// LCN ... for VCN 0x40000000006e of the MFT", Windows run 2026-12-01):
/// Windows hotfixes an unreadable record only when the command logged it
/// with sequence 0, and otherwise reports unexpected corruption and forces a
/// full check, writing nothing. Here the record the reference names is
/// hotfixed whatever its sequence, as HotfixMftData is meant to be called.
fn hotfix_logged(context: &mut Context<'_>, reference: u64) -> io::Result<Step> {
    let sequence = ntfs_rs::mft::reference_sequence(reference);
    if sequence != 0 {
        println!("spotfix_record frn={} hotfix logged_sequence={sequence}", reference_number(reference));
    }
    hotfix_record(context, reference_number(reference))
}

fn hotfix_record(context: &mut Context<'_>, number: u64) -> io::Result<Step> {
    if number < system_record::RESERVED {
        return give_up("unreadable system record needs a full check");
    }
    let mut work = context.fork()?;
    let boot = work.boot;
    let (record, cluster) = (u64::from(boot.record_bytes), u64::from(boot.cluster_bytes));
    let mut lost = Vec::new();
    let (old, fresh, replacement_bad, effects) = {
        let mut volume = work.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let (first_vcn, count, old) = record_location(&mut volume, &mft, number)?;
        let image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        let mut blocked = Vec::new();
        let mut replacement_bad = Vec::new();
        let fresh = loop {
            let Some(fresh) = find_free(&mut volume, bitmap, count, false, &mut blocked)? else {
                return give_up("no free clusters to hotfix the MFT record");
            };
            let mut unreadable = Vec::new();
            for &(lcn, length) in &fresh {
                unreadable.extend(unreadable_clusters(&work, lcn, length)?);
            }
            if unreadable.is_empty() {
                break fresh;
            }
            blocked.retain(|run| !fresh.contains(run));
            blocked.extend_from_slice(&unreadable);
            replacement_bad.extend_from_slice(&unreadable);
        };
        let targets: Vec<u64> = fresh.iter().flat_map(|&(lcn, length)| lcn..lcn + length).collect();
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / record;
        let mft_bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        let mut staged = work.staging()?;
        for (index, (&from, &to)) in old.iter().zip(&targets).enumerate() {
            let mut content = vec![0; cluster as usize];
            if record <= cluster {
                for slot in 0..cluster / record {
                    let neighbour = ((first_vcn + index as u64) * cluster) / record + slot;
                    let at = (slot * record) as usize;
                    let physical = from * cluster + slot * record;
                    let readable =
                        neighbour != number && unreadable_bytes(&work, physical..physical + record)?.is_empty();
                    if readable {
                        volume.read_physical(physical, &mut content[at..at + record as usize])?;
                    } else if neighbour < slots && bitmap_bit(&mut volume, mft_bitmap, neighbour, slots, &mut bits)? {
                        lost.push(neighbour);
                    }
                }
            } else if number < slots && bitmap_bit(&mut volume, mft_bitmap, number, slots, &mut bits)? {
                lost.push(number);
            }
            let mut before = vec![0; cluster as usize];
            volume.read_physical(to * cluster, &mut before)?;
            staged.push(Patch::new(to * cluster, before, content))?;
        }
        lost.sort_unstable();
        lost.dedup();
        if lost.iter().any(|&record| record < system_record::RESERVED) {
            return give_up("unreadable system record needs a full check");
        }
        let replacement = merge_runs(
            targets
                .iter()
                .enumerate()
                .map(|(i, &lcn)| Extent { vcn: first_vcn + i as u64, len: 1, lcn: Some(lcn) })
                .collect(),
        );
        let effects = match remap_stream(
            context.allocation.clone(),
            &mut volume,
            &mft,
            system_record::MFT,
            ATTR_DATA,
            &[],
            first_vcn,
            count,
            &replacement,
            &replacement_bad,
            &mut staged,
        )? {
            Ok(effects) => effects,
            Err(reason) => return give_up(reason),
        };
        drop(volume);
        work.commit(staged)?;
        (old, fresh, replacement_bad, effects)
    };
    for &(lcn, length) in fresh.iter().chain(&replacement_bad) {
        set_clusters(&mut work, lcn, length, true)?;
    }
    effects.publish(&mut work)?;
    if !lost.is_empty() {
        let mut staged = work.staging()?;
        {
            let mut volume = work.volume()?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = Mft::from_decoded(&zero)?;
            for &number in &lost {
                repair_record_bit(&mut volume, &mft, number, false, &mut staged)?;
            }
        }
        work.commit(staged)?;
    }
    let bad: Vec<(u64, u64)> = old.iter().map(|&lcn| (lcn, 1)).chain(replacement_bad.iter().copied()).collect();
    if let Err(reason) = add_bad_clusters(&mut work, &bad)? {
        return give_up(reason);
    }
    work.touched.records.insert(system_record::MFT);
    work.touched.records.insert(system_record::BADCLUS);
    println!("spotfix_record frn={number} hotfix old={old:?} new={fresh:?} lost_in_use={lost:?}");
    context.adopt(work);
    if lost.is_empty() {
        Ok(Step::Fixed)
    } else {
        Ok(Step::Failed("unreadable in-use record was rewritten empty; its clusters and names need a full check"))
    }
}

// ----- BadRecord ------------------------------------------------------------

/// Repair the addressed record family, including filenames, permissions and
/// allocation metadata. Preserve existing unnamed DATA; add an empty stream
/// only when absent. Damaged system records require a full check.
pub(super) fn bad_record(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let reference = record.record_reference()?.ok_or_else(|| reject("record command without a reference"))?;
    let number = reference_number(reference);
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(context.boot.record_bytes);
        if number >= slots {
            return Ok(Step::Clean);
        }
    }
    if !record_readable(context, number)? {
        return hotfix_logged(context, reference);
    }
    let family = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        match frs_verify(&mut volume, &mft, reference, true)? {
            Frs::NotApplicable => return Ok(Step::Clean),
            Frs::Corrupt("record is unreadable") => {
                drop(volume);
                return hotfix_logged(context, reference);
            }
            Frs::Corrupt(reason) => {
                let mut raw = vec![0; context.boot.record_bytes as usize];
                volume.read_mft_record(&mft, number, &mut raw)?;
                let header = reason.starts_with("record ") && reason != "record family is damaged";
                let fixups = !Mft::record_intact(&raw, context.boot.bytes_per_sector);
                drop(volume);
                // PostReadMultiSectorFixup marks a torn record 'BAAD': header damage too.
                if header && (reason != "record fixups or attributes are damaged" || fixups) {
                    return free_damaged_record(context, reference);
                }
                return Ok(Step::Failed(reason));
            }
            Frs::Live(family) => family,
        }
    };
    crate::progress_display::FileProgress::new().record(number, &Mft::from_decoded(&family.logical)?);
    // Dispatch already stages this command in an isolated plan.
    fix_live_record(context, family)
}

/// VerifyAndFixFrsSd (180071914): an inline $SECURITY_DESCRIPTOR that does
/// not validate is replaced by CANNED #4 (first), and a current-size
/// $STANDARD_INFORMATION beside an inline descriptor has its security id
/// zeroed (second).
fn inline_descriptor<R: ReadAt>(volume: &mut Volume<R>, logical: &Mft<'_>) -> io::Result<(bool, bool)> {
    let Some(inline) = logical.local_attribute(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[])? else {
        return Ok((false, false));
    };
    let length = inline.data_size()?;
    let valid = length <= ntfs_rs::security::MAX_STORED_DESCRIPTOR as u64
        && attribute_value(volume, inline, length).is_ok_and(|value| descriptor_fits(&value));
    let current = logical
        .local_attribute(ATTR_STANDARD_INFORMATION, &[])?
        .is_some_and(|si| si.resident_value().is_ok_and(|value| value.len() == CURRENT_STANDARD_INFORMATION));
    Ok((!valid, current && matches!(logical.security_id(), Ok(Some(id)) if id != 0)))
}

/// NTFS_FRS_STRUCTURE::VerifyAndFix (18002bb60) on one family member, the
/// findings that count without the fix flag: Sort (18002b5a0) deletes both of
/// two attributes with the same type and upcased name when either is
/// nonresident or unindexed, or both indexed values are equal (so exact twin
/// FILE_NAMEs both go); its swaps of misordered neighbours do not count (a
/// Windows run with a record's FILE_NAMEs out of value order found no
/// corruption under AllocateRecord). The first $STANDARD_INFORMATION of a
/// system record (below 16) carries hidden and system, and a base record holds
/// $STANDARD_INFORMATION and something more.
fn structure_damage<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &Mft<'_>,
    image: &[u8],
    number: u64,
    base: bool,
    upcase: &mut Option<Vec<u8>>,
) -> io::Result<Option<&'static str>> {
    let record = Mft::from_decoded(image)?;
    let attributes: Vec<Attribute<'_>> = record.attributes().collect::<ntfs_rs::Result<_>>()?;
    let mut keys = Vec::with_capacity(attributes.len());
    for attribute in &attributes {
        let name = attribute.name_utf16le()?;
        let mut folded: Vec<u16> = name.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
        if !folded.is_empty() {
            if upcase.is_none() {
                *upcase = Some(load_upcase(volume, mft)?);
            }
            let table = upcase.as_deref().unwrap();
            folded.iter_mut().for_each(|unit| *unit = ntfs_rs::upcase::fold_unit(table, *unit));
        }
        let indexed = attribute.resident_flags().is_ok_and(|flags| flags & 1 != 0);
        let value = if indexed { Some(attribute.resident_value()?) } else { None };
        keys.push((attribute.kind, folded, value));
    }
    // The order Sort leaves, then each pair it would delete.
    keys.sort();
    for pair in keys.windows(2) {
        let ((kind, name, value), (next_kind, next_name, next_value)) = (&pair[0], &pair[1]);
        if kind != next_kind || name != next_name {
            continue;
        }
        match (value, next_value) {
            (Some(value), Some(next)) if value != next => {}
            (Some(_), Some(_)) => return Ok(Some("two indexed attributes are identical")),
            _ => return Ok(Some("two attributes share a type and name")),
        }
    }
    let si = attributes.iter().find(|attribute| attribute.kind == ATTR_STANDARD_INFORMATION);
    if number < FIRST_FILE_RECORD {
        if let Some(value) = si.and_then(|si| si.resident_value().ok()) {
            if value.len() >= SI_ATTRIBUTES + 4 && u32_at(value, SI_ATTRIBUTES)? & 6 != 6 {
                return Ok(Some("system record is not hidden and system"));
            }
        }
    }
    if base {
        if si.is_none() {
            return Ok(Some("base record has no $STANDARD_INFORMATION"));
        }
        if attributes.iter().all(|attribute| attribute.kind == ATTR_STANDARD_INFORMATION) {
            return Ok(Some("base record holds only $STANDARD_INFORMATION"));
        }
    }
    Ok(None)
}

/// What FrsVerify (18007c588) finds in a live family without its fix flag,
/// as every command but FRS calls it: the structure check of each member,
/// the attribute list's own check (RepairFamily::load), LoneFrsAllocationCheck2
/// on a list-less record, VerifyAndFixFrsSd, ValidateReparsePoint, ValidateEa
/// and the MFT bit of each member. VerifyAndFixFileNames runs too, but its
/// findings mark the record only when fixing (18007ccf3), so namespace and
/// $STANDARD_INFORMATION flag repairs are left to BadRecord.
pub(super) fn read_only_damage<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &Mft<'_>,
    family: &RepairFamily,
) -> io::Result<Option<&'static str>> {
    let mut upcase = None;
    for (&member, (_, image)) in &family.members {
        if let Some(reason) =
            structure_damage(volume, mft, image, reference_number(member), member == family.reference, &mut upcase)?
        {
            return Ok(Some(reason));
        }
    }
    let base = &family.members[&family.reference].1;
    let cluster = u64::from(volume.boot.cluster_bytes);
    if locate(base, ATTR_ATTRIBUTE_LIST, &[])?.is_none() && !allocation_findings(base, cluster)?.is_empty() {
        return Ok(Some("record allocation sizes disagree with their mapping"));
    }
    let logical = Mft::from_decoded(&family.logical)?;
    if inline_descriptor(volume, &logical)? != (false, false) {
        return Ok(Some("record security descriptor needs repair"));
    }
    if reparse_invalid(volume, &logical)? {
        return Ok(Some("record reparse point is invalid"));
    }
    if !matches!(ea_finding(volume, &logical)?, EaFinding::Clean) {
        return Ok(Some("record extended attributes are invalid"));
    }
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    for &member in family.members.keys() {
        let member = reference_number(member);
        if member >= slots || !bitmap_bit(volume, bitmap, member, slots, &mut bits)? {
            return Ok(Some("family member is free in the MFT bitmap"));
        }
    }
    Ok(None)
}

fn fix_live_record(work: &mut Context<'_>, family: RepairFamily) -> io::Result<Step> {
    let reference = family.reference;
    let number = reference_number(reference);
    let cluster = u64::from(work.boot.cluster_bytes);
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = Mft::from_decoded(&zero)?;
    let mut members = Members::open(work.allocation.clone(), &mut volume, reference, family.members)?;
    let listed = members.listed();
    let mut freed = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    // LoneFrsAllocationCheck2 (18002a268) at fix level 4: a list-less record's
    // attribute starting past VCN 0, or whose allocated size disagrees with its
    // mapping, is deleted (DeleteAttributeRecord); compressed or sparse total
    // allocated sizes are set from the mapping.
    let mut data_dropped = false;
    if !listed {
        for finding in allocation_findings(&members.map[&reference].1, cluster)? {
            match finding {
                AllocationFinding::TotalAllocated { offset, value } => {
                    e::p64(members.base(), offset, value)?;
                    fixes.push("total-allocated".into());
                }
                AllocationFinding::Delete => {}
            }
        }
        let doomed: Vec<(u16, u32, bool)> = Mft::from_decoded(&members.map[&reference].1)?
            .attributes()
            .filter_map(|a| a.ok())
            .filter(|a| a.nonresident)
            .filter(|a| {
                a.first_vcn().is_ok_and(|vcn| vcn != 0)
                    || a.last_vcn()
                        .ok()
                        .zip(a.allocated_size().ok())
                        .is_some_and(|(last, size)| last.wrapping_add(1).wrapping_mul(cluster) != size)
            })
            .map(|a| (a.id, a.kind, a.name_utf16le().is_ok_and(<[u8]>::is_empty)))
            .collect();
        for (id, kind, unnamed) in doomed {
            if number < FIRST_FILE_RECORD || kind != ATTR_DATA {
                return give_up("attribute deletion outside a file's $DATA needs a full check");
            }
            let mut runs = Vec::new();
            members.remove(reference, id, &mut runs)?;
            // Free only the clusters the dropped stream still holds allocated.
            let image = volume_bitmap(&mut volume, &mft)?;
            let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
            for (lcn, length) in runs {
                if lcn.checked_add(length).is_none_or(|end| end > total_clusters(work.boot)) {
                    return give_up("deleted attribute maps clusters outside the volume");
                }
                for cluster in lcn..lcn + length {
                    if allocated_count(&mut volume, bitmap, cluster, 1)? == 1 {
                        match freed.last_mut() {
                            Some((start, run)) if *start + *run == cluster => *run += 1,
                            _ => freed.push((cluster, 1)),
                        }
                    }
                }
            }
            data_dropped |= unnamed;
            fixes.push(format!("deleted-attribute-{kind:#x}"));
        }
    }
    let logical = Mft::from_decoded(&family.logical)?;
    let (canned_inline, zero_security_id) = inline_descriptor(&mut volume, &logical)?;
    let mut purge = Vec::new();
    if canned_inline {
        purge.push(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR);
    }
    let reparse_bad = reparse_invalid(&mut volume, &logical)?;
    if reparse_bad {
        purge.push(ATTR_REPARSE_POINT);
    }
    let mut information = None;
    match ea_finding(&mut volume, &logical)? {
        EaFinding::Clean => {}
        EaFinding::Purge => purge.extend([ATTR_EA_INFORMATION, ATTR_EA]),
        EaFinding::Information(value) => information = Some(value),
    }
    for &kind in &purge {
        for (member, id) in members.find(kind, &[])? {
            members.remove(member, id, &mut freed)?;
            fixes.push(format!("purged-{kind:#x}"));
        }
    }
    if canned_inline {
        let canned =
            StreamChange::resident(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[], &CANNED_SECURITY_4)?.attribute.unwrap();
        members.insert(&mut volume, &mft, &canned)?;
        fixes.push("canned-inline-descriptor".into());
    }
    if let Some(value) = information {
        let [(member, id)] = members.find(ATTR_EA_INFORMATION, &[])?[..] else {
            return give_up("$EA_INFORMATION is not unique");
        };
        let at = members.offset(member, id)?;
        let image = &mut members.map.get_mut(&member).unwrap().1;
        if e::is_nonresident(image, at)? {
            return give_up("nonresident $EA_INFORMATION needs a full check");
        }
        let start = e::resident_value_offset(image, at)?;
        image[start..start + value.len()].copy_from_slice(&value);
        fixes.push("ea-information".into());
    }
    // VerifyAndFixFileNames (1800267ec), as FrsVerify calls it.
    let si_at = locate(&members.map[&reference].1, ATTR_STANDARD_INFORMATION, &[])?;
    let Some(si_at) = si_at else {
        return give_up("record has no $STANDARD_INFORMATION in its base");
    };
    {
        let present = |members: &Members, kind: u32, name: &[u8]| members.find(kind, name).map(|f| !f.is_empty());
        let mut sparse = false;
        let efs = present(&members, ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, EFS_STREAM)?;
        let reparse = present(&members, ATTR_REPARSE_POINT, &[])?;
        let data: Vec<(u64, u16)> = members
            .map
            .iter()
            .flat_map(|(&member, (_, image))| {
                Mft::from_decoded(image)
                    .map(|record| {
                        record
                            .attributes()
                            .filter_map(|a| a.ok())
                            .filter(|a| a.kind == ATTR_DATA)
                            .map(|a| a.id)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(move |id| (member, id))
            })
            .collect();
        for (member, id) in data {
            let at = members.offset(member, id)?;
            let image = &mut members.map.get_mut(&member).unwrap().1;
            let flags = le16(image, at + af::FLAGS_OFFSET);
            sparse |= flags & af::SPARSE != 0;
            if flags & af::ENCRYPTED != 0 && (!e::is_nonresident(image, at)? || !efs) {
                e::p16(image, at + af::FLAGS_OFFSET, flags & !af::ENCRYPTED)?;
                fixes.push("data-encrypted-flag".into());
            }
        }
        let base = members.base();
        let start = e::resident_value_offset(base, si_at)?;
        if e::resident_value(base, si_at)?.len() < SI_ATTRIBUTES + 4 {
            return give_up("standard information is damaged");
        }
        let current = u32_at(base, start + SI_ATTRIBUTES)?;
        let wanted = si_attributes(current, sparse, efs, reparse);
        if wanted != current {
            base[start + SI_ATTRIBUTES..start + SI_ATTRIBUTES + 4].copy_from_slice(&wanted.to_le_bytes());
            fixes.push(format!("si-attributes-{current:#x}-to-{wanted:#x}"));
        }
        if zero_security_id {
            base[start + SECURITY_ID_OFFSET..start + SECURITY_ID_OFFSET + 4].fill(0);
            fixes.push("security-id-zeroed".into());
        }
        // The directory flag follows the $I30 root.
        let root = present(&members, ATTR_INDEX_ROOT, ntfs_rs::index_tree::I30)?;
        let flags = le16(members.base(), record_layout::FLAGS_OFFSET);
        let directory = flags & record_layout::DIRECTORY != 0;
        if directory != root {
            let flags = if root { flags | record_layout::DIRECTORY } else { flags & !record_layout::DIRECTORY };
            e::p16(members.base(), record_layout::FLAGS_OFFSET, flags)?;
            fixes.push("directory-flag".into());
        }
    }
    // FILE_NAME validity and namespaces; the parents' keys follow.
    let names: Vec<(u64, u16, Vec<u8>)> = members
        .find(ATTR_FILE_NAME, &[])?
        .into_iter()
        .map(|(member, id)| {
            let at = members.offset(member, id)?;
            let image = &members.map[&member].1;
            if e::is_nonresident(image, at)? {
                return give_up("file name is nonresident");
            }
            let value = e::resident_value(image, at)?.to_vec();
            if value.len() < NAME_HEADER || value.len() < NAME_HEADER + 2 * usize::from(value[NAME_LENGTH]) {
                return give_up("file name is damaged");
            }
            Ok((member, id, value))
        })
        .collect::<io::Result<_>>()?;
    // A name whose parent is not a live directory: VerifyAndFixFileNames does
    // not look at parents (no FrsVerify of them in 1800267ec), so Windows
    // leaves it; the full check keeps it, as before.
    for (_, _, value) in &names {
        let parent = u64_at(value, NAME_PARENT)?;
        if reference_number(parent) == number && number != system_record::ROOT {
            return give_up("file name names its own record as parent");
        }
        let live = match frs_structure(&mut volume, &mft, parent, false)? {
            Frs::Live(parent) => Mft::from_decoded(&parent.logical)?.flags()? & record_layout::DIRECTORY != 0,
            Frs::NotApplicable | Frs::Corrupt(_) => false,
        };
        if !live {
            return give_up("file name parent is not a live directory");
        }
    }
    let upcase: std::rc::Rc<[u8]> = load_upcase(&mut volume, &mft)?.into();
    let name_changes = name_fixes(&names, reference, &upcase)?;
    if !name_changes.is_empty() && number < FIRST_FILE_RECORD {
        return give_up("system file names need a full check");
    }
    let mut key_changes: Vec<(u64, Vec<u8>, Option<u8>)> = Vec::new();
    let mut doomed_names = Vec::new();
    for (index, change) in &name_changes {
        let (member, id, value) = &names[*index];
        let parent = u64_at(value, NAME_PARENT)?;
        match change {
            NameFix::Delete => {
                doomed_names.push((*member, *id));
                key_changes.push((parent, value.clone(), None));
                fixes.push("deleted-file-name".into());
            }
            NameFix::DeleteDuplicate => {
                doomed_names.push((*member, *id));
                fixes.push("deleted-duplicate-file-name".into());
            }
            NameFix::Namespace(namespace) => {
                let at = members.offset(*member, *id)?;
                let image = &mut members.map.get_mut(member).unwrap().1;
                let start = e::resident_value_offset(image, at)?;
                image[start + NAME_NAMESPACE] = *namespace;
                key_changes.push((parent, value.clone(), Some(*namespace)));
                fixes.push(format!("file-name-namespace-{}", namespace));
            }
        }
    }
    for (member, id) in doomed_names {
        members.remove(member, id, &mut freed)?;
    }
    // Windows deletes the unnamed $DATA above (Delete); its FILE_NAME copies
    // then carry zero sizes, as after the Windows run craft/lone.
    if data_dropped {
        for (member, id) in members.find(ATTR_FILE_NAME, &[])? {
            let at = members.offset(member, id)?;
            let image = &mut members.map.get_mut(&member).unwrap().1;
            let start = e::resident_value_offset(image, at)?;
            image[start + NAME_ALLOCATED..start + NAME_SIZE + 8].fill(0);
        }
    }
    // Link count: one per name that is not DOS-only.
    let links = members
        .find(ATTR_FILE_NAME, &[])?
        .into_iter()
        .map(|(member, id)| {
            let at = members.offset(member, id)?;
            Ok(e::resident_value(&members.map[&member].1, at)?[NAME_NAMESPACE] & NAMESPACE_MASK != NAMESPACE_DOS)
        })
        .collect::<io::Result<Vec<bool>>>()?
        .into_iter()
        .filter(|counted| *counted)
        .count() as u16;
    if number >= FIRST_FILE_RECORD && links != 0 && le16(members.base(), record_layout::LINK_COUNT_OFFSET) != links {
        e::p16(members.base(), record_layout::LINK_COUNT_OFFSET, links)?;
        fixes.push("hardlink-count".into());
    }
    // MFT bit of each in-use family member (FrsVerify end, VerifyAndFixMultiFrsFile).
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(work.boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut clear = Vec::new();
    for &member in members.map.keys() {
        let member = reference_number(member);
        // A record this edit allocated gets its bit when the family is staged.
        if members.is_new(member) {
            continue;
        }
        if member >= slots {
            return give_up("family member lies outside the MFT");
        }
        if !bitmap_bit(&mut volume, bitmap, member, slots, &mut bits)? {
            clear.push(member);
        }
    }
    if fixes.is_empty() && clear.is_empty() {
        return Ok(Step::Clean);
    }
    // AssureHasDataAttribute, as intended: an empty $DATA when none exists.
    let directory = le16(members.base(), record_layout::FLAGS_OFFSET) & record_layout::DIRECTORY != 0;
    if !directory && members.find(ATTR_DATA, &[])?.is_empty() {
        let empty = StreamChange::resident(ATTR_DATA, &[], &[])?.attribute.unwrap();
        members.insert(&mut volume, &mft, &empty)?;
        fixes.push("data-added".into());
    }
    let mut staged = work.staging()?;
    let effects = members.stage(&mut volume, &mft, &mut staged)?;
    for &member in &clear {
        repair_record_bit(&mut volume, &mft, member, true, &mut staged)?;
    }
    // Parent $I30 keys of deleted or renamespaced names.
    let mut edits = Vec::new();
    let parents: BTreeSet<u64> = key_changes.iter().map(|change| change.0).collect();
    for parent in parents {
        let family = match frs_structure(&mut volume, &mft, parent, false)? {
            Frs::Live(family) => family,
            Frs::NotApplicable => continue,
            Frs::Corrupt(_) => return give_up("file name parent does not verify"),
        };
        let mut index = super::index::Edit::open(&mut volume, family, ntfs_rs::index_tree::I30, &upcase)?;
        for (_, value, namespace) in key_changes.iter().filter(|change| change.0 == parent) {
            let entry = index
                .matches(value)
                .find(|entry| {
                    u64_at(entry, 0).is_ok_and(|r| r == reference)
                        && entry_key(entry)[NAME_NAMESPACE] == value[NAME_NAMESPACE]
                })
                .map(<[u8]>::to_vec);
            let Some(mut entry) = entry else { continue };
            index.delete(value, reference)?;
            if let Some(namespace) = namespace {
                entry[super::index::ENTRY_BYTES + NAME_NAMESPACE] = *namespace;
                index.insert(entry)?;
            }
        }
        edits.push((reference_number(parent), index));
    }
    drop(volume);
    work.commit(staged)?;
    effects.publish(work)?;
    for (parent, index) in edits {
        if index.publish(work)? {
            work.touched.directories.insert(parent);
            work.touched.records.insert(parent);
        }
    }
    free_runs(work, &freed)?;
    println!("spotfix_record frn={number} fixes={fixes:?} mft_bits_set={clear:?} freed={freed:?}");
    work.touched.records.insert(number);
    Ok(Step::Fixed)
}

// ----- AllocateRecord -------------------------------------------------------

/// Preserve allocated bits and restore missing bits only inside the logged mapping.
fn allocate(context: &mut Context<'_>, request: &AllocationRequest<'_>) -> io::Result<Step> {
    let count = u64::from(request.clusters);
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let family = match frs_verify(&mut volume, &mft, request.reference, false)? {
            Frs::NotApplicable => return Ok(Step::Clean),
            Frs::Corrupt(reason) => return Ok(Step::Failed(reason)),
            Frs::Live(family) => family,
        };
        crate::progress_display::FileProgress::new()
            .record(reference_number(request.reference), &Mft::from_decoded(&family.logical)?);
        let Stream::Runs(runs) = query_stream(&family, request.kind, request.name)? else {
            return Ok(Step::Clean);
        };
        if !maps_range(&runs, request.vcn, request.lcn, count)
            || request.lcn.checked_add(count).is_none_or(|end| end > total_clusters(context.boot))
        {
            return Ok(Step::Clean);
        }
        let image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        if allocated_count(&mut volume, bitmap, request.lcn, count)? == count {
            return Ok(Step::Clean);
        }
    }
    println!("spotfix_allocate frn={} lcn={} clusters={count}", reference_number(request.reference), request.lcn);
    set_clusters(context, request.lcn, count, true)?;
    Ok(Step::Fixed)
}

/// Acknowledging a range must not hide a second hole in the same stream.
/// Check after all queued commands so adjacent requests can complete together.
pub(super) fn verify_allocation(context: &Context<'_>, request: &AllocationRequest<'_>) -> io::Result<()> {
    let mut volume = context.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = Mft::from_decoded(&zero)?;
    let Frs::Live(family) = frs_structure(&mut volume, &mft, request.reference, false)? else {
        return Err(reject("allocation target is stale; run --repair"));
    };
    let Stream::Runs(runs) = query_stream(&family, request.kind, request.name)? else {
        return Err(reject("allocation stream changed; run --repair"));
    };
    if !maps_range(&runs, request.vcn, request.lcn, u64::from(request.clusters)) {
        return Err(reject("allocation mapping changed; run --repair"));
    }
    let image = volume_bitmap(&mut volume, &mft)?;
    let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
    for run in runs {
        if let Some(lcn) = run.lcn {
            if allocated_count(&mut volume, bitmap, lcn, run.len)? != run.len {
                return Err(reject("target stream has unrecorded allocation damage; run --repair"));
            }
        }
    }
    Ok(())
}

pub(super) fn allocate_record(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let request = record.allocation()?.ok_or_else(|| reject("allocation command without a request"))?;
    allocate(context, &request)
}

// ----- CrossLink ------------------------------------------------------------

enum Claim {
    /// FrsVerify not applicable, or (for B) the attribute is missing or resident.
    Absent,
    Mapped,
    /// The attribute exists but no longer maps the logged range: Windows stops.
    Stale,
}

fn claim<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &Mft<'_>,
    request: &AllocationRequest<'_>,
    keeper: bool,
) -> io::Result<Result<Claim, &'static str>> {
    let family = match frs_verify(volume, mft, request.reference, false)? {
        Frs::NotApplicable => return Ok(Ok(Claim::Absent)),
        Frs::Corrupt(reason) => return Ok(Err(reason)),
        Frs::Live(family) => family,
    };
    let runs = match query_stream(&family, request.kind, request.name)? {
        Stream::Runs(runs) => runs,
        // A's QueryAttribute must find a nonresident attribute.
        Stream::Missing if keeper => return Ok(Err("cross-link keeper attribute is missing")),
        Stream::Resident if keeper => return Ok(Err("cross-link keeper attribute is resident")),
        Stream::Missing | Stream::Resident => return Ok(Ok(Claim::Absent)),
    };
    let count = u64::from(request.clusters);
    Ok(Ok(if maps_range(&runs, request.vcn, request.lcn, count) { Claim::Mapped } else { Claim::Stale }))
}

/// NTFS_SPOTFIX_COMMANDS::CrossLink (18007b070:71-252). A keeps the clusters.
/// Windows deletes B's stream unless A is $Boot, when it gives B new clusters
/// holding a copy of A's. Here B always receives new clusters for the clusters
/// it shares with A, holding their current bytes; B's other clusters stay,
/// so no cluster is left without an owner. When only one side still maps
/// its range Windows runs FRSAllocate on it.
///
/// A system stream that cannot move (fixed_location) keeps its clusters and
/// the other side takes the copy; Windows would delete either system stream.
pub(super) fn cross_link(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let [a, b] = record.cross_link()?.ok_or_else(|| reject("cross-link command without requests"))?;
    let fixed = |reference: u64| fixed_location(reference_number(reference));
    let [a, b] = if fixed(b.reference) && !fixed(a.reference) { [b, a] } else { [a, b] };
    let count = u64::from(a.clusters);
    let (keeper, copy) = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let keeper = match claim(&mut volume, &mft, &a, true)? {
            Ok(Claim::Stale) => return Ok(Step::Clean),
            Ok(claim) => claim,
            Err(reason) => return Ok(Step::Failed(reason)),
        };
        let copy = match claim(&mut volume, &mft, &b, false)? {
            Ok(Claim::Stale) => return Ok(Step::Clean),
            Ok(claim) => claim,
            Err(reason) => return Ok(Step::Failed(reason)),
        };
        (keeper, copy)
    };
    match (keeper, copy) {
        (Claim::Absent, Claim::Absent) => return Ok(Step::Clean),
        (Claim::Absent, _) => return allocate(context, &b),
        (_, Claim::Absent) => return allocate(context, &a),
        _ => {}
    }
    let (low, high) = (a.lcn.max(b.lcn), (a.lcn + count).min(b.lcn + count));
    if low >= high {
        return Ok(Step::Clean);
    }
    let same_stream =
        reference_number(a.reference) == reference_number(b.reference) && a.kind == b.kind && a.name == b.name;
    if same_stream && a.vcn < b.vcn + count && b.vcn < a.vcn + count {
        return Ok(Step::Failed("cross-link names one stream range twice"));
    }
    let copy_number = reference_number(b.reference);
    if fixed_location(copy_number) {
        return Ok(Step::Failed("cross-link between fixed-location system streams needs a full check"));
    }
    let shared = high - low;
    let first_vcn = b.vcn + (low - b.lcn);
    let mut staged = context.staging()?;
    let fresh = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        let Some(fresh) = find_free(&mut volume, bitmap, shared, true, &mut Vec::new())? else {
            return Ok(Step::Failed("no free clusters for the cross-linked copy"));
        };
        let lcn = fresh[0].0;
        let replacement = [Extent { vcn: first_vcn, len: shared, lcn: Some(lcn) }];
        let result = stage_remap(
            context.allocation.clone(),
            &mut volume,
            &mft,
            copy_number,
            b.kind,
            b.name,
            first_vcn,
            shared,
            &replacement,
            &mut staged,
        )?;
        let effects = match result {
            Ok(effects) => effects,
            Err(reason) => return Ok(Step::Failed(reason)),
        };
        stage_clusters(&mut volume, Some(low), lcn, shared, &mut staged)?;
        (lcn, effects)
    };
    let (fresh, effects) = fresh;
    println!(
        "spotfix_crosslink keeper={} keeper_is_boot={} copy={copy_number} vcn={first_vcn} shared_lcn={low} clusters={shared} new_lcn={fresh}",
        reference_number(a.reference),
        reference_number(a.reference) == BOOT_RECORD,
    );
    context.commit(staged)?;
    set_clusters(context, fresh, shared, true)?;
    effects.publish(context)?;
    context.touched.records.insert(copy_number);
    if b.kind == ATTR_INDEX_ALLOCATION {
        context.touched.directories.insert(copy_number);
    }
    Ok(Step::Fixed)
}

// ----- Security -------------------------------------------------------------

/// Every row of one $Secure view index; None when IndexVerify would fail.
fn view_rows<R: ReadAt>(
    volume: &mut Volume<R>,
    secure: &Mft<'_>,
    name: &[u8],
    collation: u32,
) -> io::Result<Option<Vec<Vec<u8>>>> {
    let Ok(Some(root)) = secure.local_attribute(ATTR_INDEX_ROOT, name) else {
        return Ok(None);
    };
    if root.nonresident {
        return Ok(None);
    }
    let (Ok(allocation), Ok(bitmap)) =
        (secure.local_attribute(ATTR_INDEX_ALLOCATION, name), secure.local_attribute(ATTR_BITMAP, name))
    else {
        return Ok(None);
    };
    let mut rows = Vec::new();
    let result = visit_view_index(volume, root.resident_value()?, allocation, bitmap, 0, collation, &mut |row| {
        rows.push(row.to_vec());
        Ok(())
    });
    Ok(result.ok().map(|()| rows))
}

/// The SDS header a $SII/$SDH row carries, if the row has the native shape
/// the QueryEntry callers accept (reserved zero, 0x14 data bytes).
fn row_header(row: &[u8]) -> Option<[u8; SDS_HEADER_BYTES]> {
    let data = usize::from(le16(row, 0));
    let length = usize::from(le16(row, 2));
    if row[4..8] != [0; 4] || length != SDS_HEADER_BYTES || data + length > row.len() {
        return None;
    }
    row[data..data + length].try_into().ok()
}

fn header_entry(header: &[u8; SDS_HEADER_BYTES]) -> io::Result<ntfs_rs::security_store::SecurityIndexEntry> {
    Ok(ntfs_rs::security_store::SecurityIndexEntry {
        hash: u32_at(header, sds_layout::HASH_OFFSET)?,
        security_id: u32_at(header, sds_layout::SECURITY_ID_OFFSET)?,
        offset: u64_at(header, sds_layout::OFFSET_OFFSET)?,
        length: u32_at(header, sds_layout::LENGTH_OFFSET)?,
    })
}

/// NTFS_SA::VerifyOneSdEntry, reduced: the descriptor the header names parses
/// with the same header and both $SDS copies agree.
fn descriptor_valid<R: ReadAt>(
    volume: &mut Volume<R>,
    sds: Attribute<'_>,
    header: &[u8; SDS_HEADER_BYTES],
) -> io::Result<bool> {
    let entry = header_entry(header)?;
    let length = entry.length as usize;
    let size = sds.data_size()?;
    if !(SDS_HEADER_BYTES..=SDS_HEADER_BYTES + ntfs_rs::security::MAX_STORED_DESCRIPTOR).contains(&length)
        || entry.offset % sds_layout::ALIGNMENT != 0
        || entry.offset % sds_layout::PAIR_BYTES + length as u64 > sds_layout::PRIMARY_REGION_BYTES
        || entry.offset + sds_layout::PRIMARY_REGION_BYTES + length as u64 > size
    {
        return Ok(false);
    }
    let mut primary = vec![0; length];
    let mut mirror = vec![0; length];
    volume.read_attribute(sds, entry.offset, &mut primary)?;
    volume.read_attribute(sds, entry.offset + sds_layout::PRIMARY_REGION_BYTES, &mut mirror)?;
    Ok(primary == mirror
        && ntfs_rs::security::SdsEntry::parse(&primary, entry.offset)
            .is_ok_and(|parsed| parsed.matches_index_header(header)))
}

/// Publish headers as one $Secure view index through the index editor's
/// rebuild (its existing allocation); a larger index forces a full check.
fn rebuild_secure_view(
    context: &mut Context<'_>,
    name: &[u8],
    hashed: bool,
    headers: &[[u8; SDS_HEADER_BYTES]],
) -> io::Result<Step> {
    let mut rows = Vec::with_capacity(headers.len());
    for header in headers {
        let mut row = [0; ntfs_rs::security_store::index_layout::HASH_ENTRY_BYTES];
        let length = header_entry(header)?.index_entry(hashed, &mut row)?;
        rows.push(row[..length].to_vec());
    }
    settle(index::rebuild_view(context, system_record::SECURE, name, rows))
}

struct Secure {
    sii: Vec<Vec<u8>>,
    sdh: Vec<Vec<u8>>,
}

/// FrsVerify of $Secure, IndexVerify of $SII and $SDH and the $SDS query both
/// security commands start with. Err carries the handler's result.
fn secure_prologue(context: &Context<'_>) -> io::Result<Result<Secure, Step>> {
    let mut volume = context.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = Mft::from_decoded(&zero)?;
    // Both handlers verify the fixed reference 0x0009000000000009.
    let reference = system_record::SECURE | (system_record::SECURE << 48);
    let family = match frs_verify(&mut volume, &mft, reference, false)? {
        Frs::NotApplicable => return Ok(Err(Step::Clean)),
        Frs::Corrupt(reason) => return Ok(Err(Step::Failed(reason))),
        Frs::Live(family) => family,
    };
    let secure = Mft::from_decoded(&family.logical)?;
    let sii = view_rows(&mut volume, &secure, SII_INDEX, SII_COLLATION)?;
    let sdh = view_rows(&mut volume, &secure, SDH_INDEX, SDH_COLLATION)?;
    let (Some(sii), Some(sdh)) = (sii, sdh) else {
        return Ok(Err(Step::Failed("$Secure index is damaged")));
    };
    match secure.local_attribute(ATTR_DATA, SDS_STREAM) {
        Ok(Some(sds)) if sds.nonresident => {}
        _ => return Ok(Err(Step::Failed("$Secure:$SDS is missing"))),
    }
    Ok(Ok(Secure { sii, sdh }))
}

/// One $SDS half as VerifySecurityDescriptorBlock leaves it (CResizeParams).
#[derive(Default)]
struct HalfReport {
    /// [0]: the half's bytes were changed in place.
    modified: bool,
    /// [3]: anything was wrong, index lookups included.
    problem: bool,
    /// +0x28: the walk stopped at a damaged entry.
    terminated: bool,
    /// [1] with +0x18: the stream end ValidateSDSStream resizes $SDS to
    /// (plus the mirror half); only set in the stream's last block.
    truncate: Option<u64>,
    /// +8: the end of the last entry walked (relative to the half).
    end: usize,
    /// The NUMBER_SET of live IDs; its cardinality picks the surviving half.
    ids: BTreeSet<u32>,
    /// CProblemSid lists (+0x38 $SII, +0x60 $SDH): headers whose index entry
    /// is missing or differs.
    sii: Vec<[u8; SDS_HEADER_BYTES]>,
    sdh: Vec<[u8; SDS_HEADER_BYTES]>,
}

/// $SII/$SDH rows start with a 16-byte index entry header; QueryEntry
/// callers read the copied SDS header right after the key.
const INDEX_ENTRY_HEADER_BYTES: usize = 16;
/// VerifySecurityDescriptorBlock entry limits (180077cc1, 180077ccb).
const MIN_SDS_ENTRY: usize = 0x3c;
const MAX_SDS_ENTRY: usize = 0x20000;
const SDS_HALF: usize = sds_layout::PRIMARY_REGION_BYTES as usize;

/// FindSecurityIndexEntryAndValidate (1800215c8) read-only: the entry with
/// this key exists and carries exactly this header.
fn index_matches(rows: &[Vec<u8>], key: &[u8], header: &[u8; SDS_HEADER_BYTES]) -> bool {
    let at = INDEX_ENTRY_HEADER_BYTES + key.len();
    rows.iter().find(|row| entry_key(row) == key).is_some_and(|row| row.get(at..at + SDS_HEADER_BYTES) == Some(header))
}

/// IFS_SYSTEM::CheckValidSecurityDescriptor plus RtlLengthSecurityDescriptor
/// <= length (180077d2b-180077d57), approximated by the self-relative parser
/// and the components' long-aligned lengths.
fn descriptor_fits(descriptor: &[u8]) -> bool {
    use ntfs_rs::security::{AclState, SecurityDescriptor};
    let Ok(parsed) = SecurityDescriptor::parse(descriptor) else {
        return false;
    };
    let aligned = |bytes: usize| (bytes + 3) & !3;
    let mut length = ntfs_rs::security::DESCRIPTOR_HEADER_BYTES;
    for sid in [parsed.owner, parsed.group].into_iter().flatten() {
        length += aligned(sid.raw().len());
    }
    for acl in [parsed.sacl, parsed.dacl] {
        if let AclState::Present(acl) = acl {
            length += aligned(acl.raw().len());
        }
    }
    length <= descriptor.len()
}

/// NTFS_SA::VerifySecurityDescriptorBlock (180077ab0) over one half of the
/// block at `block`, `length` bytes long (spotfix passes at most 256 KiB, so
/// the zero-scan branch at 18007837a, taken only for 512 KiB and more, never
/// runs). `tail` is the stream size less the block offset: at most 512 KiB
/// means the stream's last block. Entries are walked in place:
/// - an all-zero header, a length outside 0x3c..=0x20000 or past the half, or
///   a remainder too short for the entry stops the walk (1800785dd); in the
///   last block the stream is to end after the previous entry, elsewhere the
///   rest of the half is zeroed;
/// - an ID of 0 is a free entry and is skipped;
/// - an invalid descriptor or an ID already seen in this half has its hash,
///   ID and offset and its descriptor bytes zeroed (length kept, 1800781ab);
/// - a wrong hash or offset is rewritten from the descriptor and position;
/// - a live header whose $SII or $SDH entry is missing or differs is listed.
fn verify_half(half: &mut [u8], length: u64, block: u64, tail: u64, secure: &Secure) -> io::Result<HalfReport> {
    let mut report = HalfReport::default();
    let last_block = tail <= sds_layout::PAIR_BYTES;
    let entry_end = |half: &[u8], at: usize| -> io::Result<usize> {
        Ok(at + u32_at(half, at + sds_layout::LENGTH_OFFSET)? as usize)
    };
    let mut remaining = length as i64;
    let mut at = 0_usize;
    let mut previous: Option<usize> = None;
    while remaining > 0 {
        let straddles = at != SDS_HALF && at + SDS_HEADER_BYTES > SDS_HALF;
        if straddles {
            if let Some(before) = previous {
                if u32_at(half, before + sds_layout::SECURITY_ID_OFFSET)? != 0
                    && entry_end(half, before)? + SDS_HEADER_BYTES <= SDS_HALF
                {
                    // 18007822e: the stream ends with the previous entry.
                    let end = entry_end(half, before)?;
                    report.end = end;
                    if last_block {
                        report.truncate = Some(block + end as u64);
                    } else if half[at..SDS_HALF].iter().any(|byte| *byte != 0) {
                        half[at..SDS_HALF].fill(0);
                        report.modified = true;
                    }
                    return Ok(report);
                }
            }
        }
        let entry = if at == SDS_HALF || straddles {
            None
        } else {
            let header = &half[at..at + SDS_HEADER_BYTES];
            let entry = u32_at(header, sds_layout::LENGTH_OFFSET)? as usize;
            (entry != 0 || header[..sds_layout::OFFSET_OFFSET].iter().any(|byte| *byte != 0)).then_some(entry)
        };
        let aligned = entry.map_or(0, |entry| entry.next_multiple_of(sds_layout::ALIGNMENT as usize));
        let damaged = entry.is_none_or(|entry| {
            at + entry > SDS_HALF
                || !(MIN_SDS_ENTRY..=MAX_SDS_ENTRY).contains(&entry)
                || remaining < MIN_SDS_ENTRY as i64
                || (remaining != entry as i64 && remaining < aligned as i64)
        });
        if damaged {
            // 1800785dd: stop here.
            if last_block {
                report.truncate = Some(match previous {
                    Some(before) if straddles => {
                        report.end = before;
                        block + before as u64
                    }
                    Some(before) => {
                        report.end = entry_end(half, before)?;
                        block + report.end as u64
                    }
                    // CResizeParams +0x10 on entry: zero for the first block walked.
                    None => 0,
                });
            } else if at + SDS_HEADER_BYTES <= SDS_HALF {
                if let Some(before) = previous {
                    report.end = entry_end(half, before)?;
                }
                half[at..SDS_HALF].fill(0);
                report.modified = true;
            } else {
                if let Some(before) = previous {
                    report.ids.remove(&u32_at(half, before + sds_layout::SECURITY_ID_OFFSET)?);
                    half[before..SDS_HALF].fill(0);
                }
                report.modified = true;
            }
            report.problem = true;
            report.terminated = true;
            return Ok(report);
        }
        let entry = entry.unwrap_or_default();
        let id = u32_at(half, at + sds_layout::SECURITY_ID_OFFSET)?;
        if id != 0 {
            let descriptor = at + SDS_HEADER_BYTES..at + entry;
            if !descriptor_fits(&half[descriptor.clone()]) || report.ids.contains(&id) {
                half[at..at + sds_layout::LENGTH_OFFSET].fill(0);
                half[descriptor].fill(0);
                report.modified = true;
                report.problem = true;
            } else {
                report.ids.insert(id);
                let hash = ntfs_rs::security::security_hash(&half[descriptor]);
                if u32_at(half, at + sds_layout::HASH_OFFSET)? != hash {
                    half[at + sds_layout::HASH_OFFSET..][..4].copy_from_slice(&hash.to_le_bytes());
                    report.modified = true;
                    report.problem = true;
                }
                let position = block + at as u64;
                if u64_at(half, at + sds_layout::OFFSET_OFFSET)? != position {
                    half[at + sds_layout::OFFSET_OFFSET..][..8].copy_from_slice(&position.to_le_bytes());
                    report.modified = true;
                    report.problem = true;
                }
                let header: [u8; SDS_HEADER_BYTES] = half[at..at + SDS_HEADER_BYTES].try_into().unwrap();
                if !index_matches(
                    &secure.sii,
                    &header[sds_layout::SECURITY_ID_OFFSET..sds_layout::OFFSET_OFFSET],
                    &header,
                ) {
                    report.sii.push(header);
                    report.problem = true;
                }
                if !index_matches(&secure.sdh, &header[..sds_layout::OFFSET_OFFSET], &header) {
                    report.sdh.push(header);
                    report.problem = true;
                }
            }
        }
        if remaining == entry as i64 {
            report.end = at + entry;
            return Ok(report);
        }
        remaining -= aligned as i64;
        previous = Some(at);
        at += aligned;
    }
    Ok(report)
}

fn index_key_range(hashed: bool) -> std::ops::Range<usize> {
    if hashed {
        sds_layout::HASH_OFFSET..sds_layout::OFFSET_OFFSET
    } else {
        sds_layout::SECURITY_ID_OFFSET..sds_layout::OFFSET_OFFSET
    }
}

/// The SDS headers of a $SII or $SDH view, each row keyed as the rebuild
/// would key it; None when a row cannot be reproduced.
fn index_headers(rows: &[Vec<u8>], hashed: bool) -> Option<Vec<[u8; SDS_HEADER_BYTES]>> {
    let key_range = index_key_range(hashed);
    rows.iter().map(|row| row_header(row).filter(|header| entry_key(row) == &header[key_range.clone()])).collect()
}

/// FindSecurityIndexEntryAndValidate (1800215c8) writing: each listed header
/// replaces the entry with its key (code 2) or is inserted (code 4); other
/// entries are kept. The index is published through the rebuild.
fn publish_headers(
    context: &mut Context<'_>,
    mut headers: Vec<[u8; SDS_HEADER_BYTES]>,
    name: &[u8],
    hashed: bool,
    problems: &[[u8; SDS_HEADER_BYTES]],
    mut changed: bool,
) -> io::Result<Option<Step>> {
    let key_range = index_key_range(hashed);
    for problem in problems {
        let key = &problem[key_range.clone()];
        match headers.iter_mut().find(|header| &header[key_range.clone()] == key) {
            Some(header) if header == problem => {}
            Some(header) => {
                *header = *problem;
                changed = true;
            }
            None => {
                headers.push(*problem);
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(None);
    }
    match rebuild_secure_view(context, name, hashed, &headers)? {
        Step::Failed(reason) => Ok(Some(Step::Failed(reason))),
        _ => Ok(None),
    }
}

/// NTFS_SA::FixProblemSids (1800724b4) at the spotfix fix level: the listed
/// headers replace or join the index; a row the rebuild cannot reproduce
/// forces a full check.
fn fix_problem_sids(
    context: &mut Context<'_>,
    rows: &[Vec<u8>],
    name: &[u8],
    hashed: bool,
    problems: &[[u8; SDS_HEADER_BYTES]],
) -> io::Result<Option<Step>> {
    let Some(headers) = index_headers(rows, hashed) else {
        return Ok(Some(Step::Failed("$Secure index entry is not reproducible")));
    };
    publish_headers(context, headers, name, hashed, problems, false)
}

/// NTFS_ATTRIBUTE::Resize / Write of $SDS: set the data length to `size` and
/// the valid length to `initialized` (None keeps it, capped at the size). A
/// size past the allocation gains free clusters at the stream's end, as
/// Write extends an attribute; a size that frees whole clusters releases
/// them, as Resize does. $SDS held by one piece whose mapping still fits its
/// record is rewritten in place; otherwise it is stored as InsertIntoFile
/// does, in pieces that each fit an empty record (Family::store_stream).
fn set_sds_sizes(context: &mut Context<'_>, size: u64, initialized: Option<u64>) -> io::Result<Option<&'static str>> {
    let mut staged = context.staging()?;
    let (fresh, released, effects) = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let mut family = Members::load(context.allocation.clone(), &mut volume, &mft, system_record::SECURE)?;
        let Some((mut stream, pieces)) = family.stream(ATTR_DATA, SDS_STREAM)? else {
            return Ok(Some("$SDS has no first extent"));
        };
        let cluster = u64::from(volume.boot.cluster_bytes);
        let allocated = size.next_multiple_of(cluster);
        let (mut fresh, mut released) = (Vec::new(), Vec::new());
        let current = stream.allocated;
        if allocated != current {
            let have: u64 = stream.runs.iter().map(|run| run.len).sum();
            if have * cluster != current {
                return Ok(Some("$SDS mapping disagrees with its allocation"));
            }
            if allocated > current {
                let bitmap_image = volume_bitmap(&mut volume, &mft)?;
                let bitmap = Mft::from_decoded(&bitmap_image)?.stream(ATTR_DATA, &[])?;
                let Some(found) =
                    find_free(&mut volume, bitmap, (allocated - current) / cluster, false, &mut Vec::new())?
                else {
                    return Ok(Some("no free clusters to grow $SDS"));
                };
                let mut vcn = have;
                // Clusters that continue the last run join it, as NTFS maps them.
                for &(lcn, count) in &found {
                    match stream.runs.last_mut() {
                        Some(last) if last.lcn.is_some_and(|end| end + last.len == lcn) => last.len += count,
                        _ => stream.runs.push(Extent { vcn, len: count, lcn: Some(lcn) }),
                    }
                    vcn += count;
                }
                family.block(&found);
                fresh = found;
            } else {
                let keep = allocated / cluster;
                for run in &stream.runs {
                    let (start, end) = (run.vcn.max(keep), run.vcn + run.len);
                    if let (Some(lcn), true) = (run.lcn, start < end) {
                        released.push((lcn + (start - run.vcn), end - start));
                    }
                }
                stream.runs.retain(|run| run.vcn < keep);
                if let Some(last) = stream.runs.last_mut() {
                    last.len = last.len.min(keep - last.vcn);
                }
            }
            stream.allocated = allocated;
        }
        stream.initialized = initialized.unwrap_or(stream.initialized).min(size);
        stream.data = size;
        let mut in_place = false;
        if pieces == 1 {
            let (reference, at) = family.located(ATTR_DATA, SDS_STREAM)?.ok_or_else(|| reject("$SDS vanished"))?;
            let image = &mut family.map.get_mut(&reference).unwrap().1;
            if allocated == current || e::set_runs(image, at, &stream.runs).is_ok() {
                e::p64(image, at + af::ALLOCATED_SIZE_OFFSET, stream.allocated).map_err(invalid)?;
                e::p64(image, at + af::DATA_SIZE_OFFSET, stream.data).map_err(invalid)?;
                e::p64(image, at + af::INITIALIZED_SIZE_OFFSET, stream.initialized).map_err(invalid)?;
                in_place = true;
            }
        }
        if !in_place {
            family.store_stream(&mut volume, &mft, &stream)?;
        }
        let effects = family.stage(&mut volume, &mft, &mut staged)?;
        (fresh, released, effects)
    };
    context.commit(staged)?;
    for (lcn, count) in fresh {
        set_clusters(context, lcn, count, true)?;
    }
    for (lcn, count) in released {
        set_clusters(context, lcn, count, false)?;
    }
    effects.publish(context)?;
    Ok(None)
}

/// Stage `after` over the $SDS bytes at `at` where it differs from `before`
/// (one span from the first to the last differing byte).
fn stage_sds_diff(context: &mut Context<'_>, at: u64, before: &[u8], after: &[u8]) -> io::Result<()> {
    let differs = |(index, (a, b)): (usize, (&u8, &u8))| (a != b).then_some(index);
    let first = before.iter().zip(after).enumerate().find_map(differs);
    let last = before.iter().zip(after).enumerate().rev().find_map(differs);
    let (Some(first), Some(last)) = (first, last) else {
        return Ok(());
    };
    let mut staged = context.staging()?;
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
        let sds = Mft::from_decoded(&image)?.stream(ATTR_DATA, SDS_STREAM)?;
        stage_overwrite(&mut volume, sds, at + first as u64, &after[first..=last], &mut staged)?;
    }
    context.commit(staged)
}

/// CANNED_SECURITY #4 (ifsutil.dll CANNED_SECURITY::Initialize, 180015040,
/// built at run time: owner SYSTEM, group Administrators, a DACL granting
/// both 0x1f01ff). Bytes as Windows wrote them in runs craft-sid5 ($SDS
/// entry) and craft-inline-bad (inline $SECURITY_DESCRIPTOR).
const CANNED_SECURITY_4: [u8; 100] = [
    0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x34, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0xff, 0x01, 0x1f, 0x00, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0xff, 0x01, 0x1f, 0x00, 0x01,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00,
    0x00, 0x20, 0x02, 0x00, 0x00,
];

/// NTFS_SA::GenerateUsedNotFoundEntries (1800736f4) for one ID: CANNED #4 is
/// appended after the last entry of the stream's last block (offset aligned
/// to 16), the rest of that primary half is zeroed, the primary bytes up to
/// the new end are written over the mirror, and $SDS ends at the padded new
/// entry (Resize to block + 256 KiB + used; Write raises the valid length).
/// A stream ending on a 512 KiB boundary starts a new block there; a primary
/// half without room is first written whole over its mirror half and the
/// entry opens the next block (180073a8c). Write allocates what the new
/// end needs. Returns the new header.
fn append_canned_descriptor(
    context: &mut Context<'_>,
    id: u32,
) -> io::Result<Result<[u8; SDS_HEADER_BYTES], &'static str>> {
    let entry_bytes = SDS_HEADER_BYTES + CANNED_SECURITY_4.len();
    let padded = entry_bytes.next_multiple_of(sds_layout::ALIGNMENT as usize);
    let half = sds_layout::PRIMARY_REGION_BYTES;
    // The last block as it stands: its start, primary half and mirror bytes.
    let (size, last) = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
        let sds = Mft::from_decoded(&image)?.stream(ATTR_DATA, SDS_STREAM)?;
        let size = sds.data_size()?;
        if size % sds_layout::PAIR_BYTES == 0 {
            (size, None)
        } else if size % half == 0 || size % sds_layout::PAIR_BYTES < half {
            return Ok(Err("$SDS does not end in a mirror half; canned append not reproduced"));
        } else {
            let block = size & !(sds_layout::PAIR_BYTES - 1);
            let mut primary = vec![0; SDS_HALF];
            let mut mirror = vec![0; (size - block - half) as usize];
            if volume.read_attribute(sds, block, &mut primary).is_err()
                || volume.read_attribute(sds, block + half, &mut mirror).is_err()
            {
                return Ok(Err("$SDS last block is unreadable"));
            }
            (size, Some((block, primary, mirror)))
        }
    };
    // (block, bytes on disk, new primary, used) of the block taking the entry,
    // and the full block to flush first when the last one has no room.
    let mut flush = None;
    let (block, original, mut primary, mut mirror_before, used) = match last {
        Some((block, primary, mirror)) => {
            let used = mirror.len().next_multiple_of(sds_layout::ALIGNMENT as usize);
            if SDS_HALF - used >= padded {
                (block, primary.clone(), primary, mirror, used)
            } else {
                flush = Some((block, primary, mirror));
                (block + sds_layout::PAIR_BYTES, vec![!0; SDS_HALF], vec![0; SDS_HALF], Vec::new(), 0)
            }
        }
        None => (size, vec![!0; SDS_HALF], vec![0; SDS_HALF], Vec::new(), 0),
    };
    let mut header = [0; SDS_HEADER_BYTES];
    header[sds_layout::HASH_OFFSET..][..4]
        .copy_from_slice(&ntfs_rs::security::security_hash(&CANNED_SECURITY_4).to_le_bytes());
    header[sds_layout::SECURITY_ID_OFFSET..][..4].copy_from_slice(&id.to_le_bytes());
    header[sds_layout::OFFSET_OFFSET..][..8].copy_from_slice(&(block + used as u64).to_le_bytes());
    header[sds_layout::LENGTH_OFFSET..][..4].copy_from_slice(&(entry_bytes as u32).to_le_bytes());
    primary[used..].fill(0);
    primary[used..used + SDS_HEADER_BYTES].copy_from_slice(&header);
    primary[used + SDS_HEADER_BYTES..used + entry_bytes].copy_from_slice(&CANNED_SECURITY_4);
    let end = used + padded;
    let new_size = block + half + end as u64;
    if let Some(reason) = set_sds_sizes(context, new_size, Some(new_size))? {
        return Ok(Err(reason));
    }
    if let Some((old, old_primary, mut old_mirror)) = flush {
        old_mirror.resize(SDS_HALF, !0);
        stage_sds_diff(context, old + half, &old_mirror, &old_primary)?;
    }
    stage_sds_diff(context, block, &original, &primary)?;
    mirror_before.resize(end, !0);
    stage_sds_diff(context, block + half, &mirror_before, &primary[..end])?;
    Ok(Ok(header))
}

/// Validate the addressed mirrored SDS block and repair its security indexes.
/// Prefer the verified half with more live descriptors and retain readable
/// descriptor bodies. An unsafe shrink or unresolved block requires a full check.
pub(super) fn security_entry(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let offset = u64_at(record.bytes(), PAYLOAD_OFFSET)?;
    let secure = match secure_prologue(context)? {
        Ok(secure) => secure,
        Err(step) => return Ok(step),
    };
    let (block, tail, length, size, valid_is_size, runs) = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
        let sds = Mft::from_decoded(&image)?.stream(ATTR_DATA, SDS_STREAM)?;
        let size = sds.data_size()?;
        let block = offset & !(sds_layout::PAIR_BYTES - 1);
        let tail = size.wrapping_sub(block);
        let Some(length) =
            tail.min(sds_layout::PAIR_BYTES).checked_sub(sds_layout::PRIMARY_REGION_BYTES).filter(|l| *l != 0)
        else {
            return Ok(Step::Clean);
        };
        if block > size {
            // ReadWithAltExtents comes up short; ProbeAndRepairDescriptorsSegment
            // cannot hotfix clusters past the allocation and the command fails
            // (Windows run store-outside).
            return Ok(Step::Failed("$SDS block lies past the stream"));
        }
        (block, tail, length, size, sds.initialized_size()? == size, stream_runs(sds)?)
    };
    let used = length as usize;
    let mut fork = context.fork()?;
    let probe = match probe_block(&mut fork, &runs, block, used)? {
        Ok(probe) => probe,
        Err(reason) => return Ok(Step::Failed(reason)),
    };
    let Probe { mut primary, mut mirror, disk_primary: original_primary, disk_mirror: original_mirror, hotfixed, bad } =
        probe;
    let identical = primary[..used] == mirror[..used];
    let mut raise_valid = false;
    let primary_report = verify_half(&mut primary, length, block, tail, &secure)?;
    let (chosen, copied) = if identical {
        // A probed block is written back whatever the walk found (local_3d4).
        let copy = primary_report.problem || !hotfixed.is_empty();
        if copy {
            mirror[..used].copy_from_slice(&primary[..used]);
        }
        (primary_report, copy)
    } else {
        let mirror_report = verify_half(&mut mirror, length, block, tail, &secure)?;
        let keep_primary = primary_report.ids.len() > mirror_report.ids.len()
            || (primary_report.ids.len() == mirror_report.ids.len()
                && !primary_report.problem
                && mirror_report.problem);
        if keep_primary {
            if !valid_is_size {
                // 180074e09: the primary is cleared after its last entry and
                // written over the whole mirror half; Write raises the valid
                // length to the size (Windows run craft-vdl-mirror).
                primary[primary_report.end..].fill(0);
                raise_valid = true;
            }
            mirror[..used].copy_from_slice(&primary[..used]);
            (primary_report, true)
        } else {
            primary[..used].copy_from_slice(&mirror[..used]);
            (mirror_report, true)
        }
    };
    // 1800750ef: Resize($SDS, end + 256 KiB). An end of 0 outside block 0
    // makes Windows revalidate the whole stream instead (18007510e).
    let resize = match chosen.truncate {
        None => None,
        Some(0) if block != 0 => {
            return Ok(Step::Failed("Windows would revalidate the whole $SDS stream; not reproduced"));
        }
        Some(end) => {
            let kept = ((end - block) as usize).min(used);
            if mirror[kept..used].iter().any(|byte| *byte != 0) {
                return Ok(Step::Failed(
                    "Windows would shrink $SDS at a damaged entry, discarding later descriptor bytes",
                ));
            }
            Some(end + sds_layout::PRIMARY_REGION_BYTES)
        }
    };
    let write = copied || chosen.modified;
    // Index problems, a stopped walk and the in-place fixes all set the
    // problem flag, which always leads to a copy.
    if !write && resize.is_none() {
        println!("spotfix_security_entry block={block:#x} length={length:#x} clean");
        return Ok(Step::Clean);
    }
    if raise_valid {
        if let Some(reason) = set_sds_sizes(&mut fork, size, Some(size))? {
            return Ok(Step::Failed(reason));
        }
    }
    if write {
        stage_sds_diff(&mut fork, block, &original_primary, &primary)?;
        stage_sds_diff(&mut fork, block + sds_layout::PRIMARY_REGION_BYTES, &original_mirror[..used], &mirror[..used])?;
    }
    // CorruptSDEntry (18007ae6e): the replaced clusters join $BadClus.
    if !bad.is_empty() {
        if let Err(reason) = add_bad_clusters(&mut fork, &bad)? {
            return Ok(Step::Failed(reason));
        }
    }
    if let Some(size) = resize {
        if let Some(reason) = set_sds_sizes(&mut fork, size, None)? {
            return Ok(Step::Failed(reason));
        }
    }
    let mut indexed = false;
    for (rows, name, hashed, problems) in
        [(&secure.sii, SII_INDEX, false, &chosen.sii), (&secure.sdh, SDH_INDEX, true, &chosen.sdh)]
    {
        if problems.is_empty() {
            continue;
        }
        if let Some(step) = fix_problem_sids(&mut fork, rows, name, hashed, problems)? {
            return Ok(step);
        }
        indexed = true;
    }
    println!(
        "spotfix_security_entry block={block:#x} length={length:#x} identical={identical} copied={copied} modified={} stopped={} shrunk={resize:?} valid_raised={raise_valid} hotfixed={hotfixed:?} sii_fixed={} sdh_fixed={} index_rebuilt={indexed}",
        chosen.modified,
        chosen.terminated,
        chosen.sii.len(),
        chosen.sdh.len()
    );
    fork.touched.records.insert(system_record::SECURE);
    context.adopt(fork);
    Ok(Step::Fixed)
}

/// One $SDS block as ProbeAndRepairDescriptorsSegment leaves it.
struct Probe {
    /// The halves after the per-cluster copies (the mirror holds `used` bytes).
    primary: Vec<u8>,
    mirror: Vec<u8>,
    /// What the stream holds now: the bytes read, zeros on new clusters.
    disk_primary: Vec<u8>,
    disk_mirror: Vec<u8>,
    /// (old LCN, new LCN) of each hotfixed cluster.
    hotfixed: Vec<(u64, u64)>,
    /// Clusters for $BadClus: the hotfixed ones and unreadable replacements.
    bad: Vec<(u64, u64)>,
}

/// The block read of ValidateSDSStream with NTFS_SA::ProbeAndRepairDescriptors
/// Segment (180073e88) for a short read: cluster by cluster over the primary
/// half (and the mirror cluster beside it while it lies within the used
/// length), a readable copy replaces an unreadable one, an unreadable cluster
/// with no readable partner becomes zeros, and every unreadable cluster is
/// hotfixed (NTFS_ATTRIBUTE::Hotfix: a new cluster, the stream remapped; the
/// new cluster is zero-filled here and receives the block when it is written).
/// Clusters above 256 KiB (HotfixPreserveData) are not reproduced.
fn probe_block(
    context: &mut Context<'_>,
    runs: &[Extent],
    block: u64,
    used: usize,
) -> io::Result<Result<Probe, &'static str>> {
    let cluster = context.boot.cluster_bytes as usize;
    if cluster > SDS_HALF || SDS_HALF % cluster != 0 {
        return Ok(Err("cluster exceeds an $SDS half; HotfixPreserveData is not reproduced"));
    }
    let half = sds_layout::PRIMARY_REGION_BYTES;
    let first = block / cluster as u64;
    let last = (block + half + used as u64).div_ceil(cluster as u64);
    let mut unreadable = BTreeSet::new();
    let mut vcn = first;
    while vcn < last {
        let Some((lcn, left)) = lcn_at(runs, vcn) else {
            return Ok(Err("$SDS block is not fully mapped"));
        };
        let count = left.min(last - vcn);
        if let Some(lcn) = lcn {
            for (bad, length) in unreadable_clusters(context, lcn, count)? {
                unreadable.extend(bad..bad + length);
            }
        }
        vcn += count;
    }
    let physical = |vcn: u64| lcn_at(runs, vcn).and_then(|(lcn, _)| lcn);
    let mut primary = vec![0; SDS_HALF];
    let mut mirror = vec![0; SDS_HALF];
    let mut lost = BTreeSet::new();
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
        let sds = Mft::from_decoded(&image)?.stream(ATTR_DATA, SDS_STREAM)?;
        for chunk in 0..SDS_HALF / cluster {
            let range = chunk * cluster..(chunk + 1) * cluster;
            let vcn = first + chunk as u64;
            if physical(vcn).is_some_and(|lcn| unreadable.contains(&lcn))
                || volume.read_attribute(sds, block + range.start as u64, &mut primary[range.clone()]).is_err()
            {
                lost.insert(vcn);
            }
            if range.start < used {
                let range = range.start..range.end.min(used);
                let vcn = vcn + (half / cluster as u64);
                if physical(vcn).is_some_and(|lcn| unreadable.contains(&lcn))
                    || volume.read_attribute(sds, block + half + range.start as u64, &mut mirror[range]).is_err()
                {
                    lost.insert(vcn);
                }
            }
        }
    }
    let (mut disk_primary, mut disk_mirror) = (primary.clone(), mirror[..used].to_vec());
    let mirror_offset = half / cluster as u64;
    for chunk in 0..SDS_HALF / cluster {
        let range = chunk * cluster..(chunk + 1) * cluster;
        let needed = range.start < used;
        let mirror_range = range.start..range.end.min(used.max(range.start));
        let primary_lost = lost.contains(&(first + chunk as u64));
        let mirror_lost = needed && lost.contains(&(first + mirror_offset + chunk as u64));
        if primary_lost {
            disk_primary[range.clone()].fill(0);
        }
        if mirror_lost {
            disk_mirror[mirror_range.clone()].fill(0);
        }
        match (primary_lost, mirror_lost) {
            (false, false) => {}
            (false, true) => {
                let bytes = primary[mirror_range.clone()].to_vec();
                mirror[mirror_range].copy_from_slice(&bytes);
            }
            (true, false) if needed => {
                let bytes = mirror[mirror_range.clone()].to_vec();
                primary[mirror_range.clone()].copy_from_slice(&bytes);
                primary[mirror_range.end..range.end].fill(0);
            }
            (true, false) => primary[range].fill(0),
            (true, true) => {
                primary[range].fill(0);
                mirror[mirror_range].fill(0);
            }
        }
    }
    let mut hotfixed = Vec::new();
    let mut bad = Vec::new();
    let mut blocked = Vec::new();
    for &vcn in &lost {
        let Some(old) = physical(vcn) else {
            return Ok(Err("unreadable $SDS cluster is not mapped"));
        };
        let mut staged = context.staging()?;
        let fresh = {
            let mut volume = context.volume()?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = Mft::from_decoded(&zero)?;
            let image = volume_bitmap(&mut volume, &mft)?;
            let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
            let fresh = loop {
                let Some(fresh) = find_free(&mut volume, bitmap, 1, true, &mut blocked)? else {
                    return Ok(Err("no free cluster to hotfix the $SDS block"));
                };
                let lcn = fresh[0].0;
                if unreadable_clusters(context, lcn, 1)?.is_empty() {
                    break lcn;
                }
                bad.push((lcn, 1));
            };
            let replacement = [Extent { vcn, len: 1, lcn: Some(fresh) }];
            let effects = match stage_remap(
                context.allocation.clone(),
                &mut volume,
                &mft,
                system_record::SECURE,
                ATTR_DATA,
                SDS_STREAM,
                vcn,
                1,
                &replacement,
                &mut staged,
            )? {
                Ok(effects) => effects,
                Err(reason) => return Ok(Err(reason)),
            };
            stage_clusters(&mut volume, None, fresh, 1, &mut staged)?;
            (fresh, effects)
        };
        let (fresh, effects) = fresh;
        context.commit(staged)?;
        set_clusters(context, fresh, 1, true)?;
        effects.publish(context)?;
        for &(lcn, length) in &bad {
            set_clusters(context, lcn, length, true)?;
        }
        hotfixed.push((old, fresh));
        bad.push((old, 1));
    }
    Ok(Ok(Probe { primary, mirror, disk_primary, disk_mirror, hotfixed, bad }))
}

/// InvalidSid above four references (180083640-1800836a4): the ID's stale
/// index entries are gone and GenerateUsedNotFoundEntries publishes CANNED
/// #4 under it, entered in $SII and $SDH; the referencing records keep the ID
/// (Windows run craft-sid5: five files, 0x12345678 appended at 0x530,
/// SecurityIds untouched).
fn canned_security_id(
    context: &mut Context<'_>,
    secure: &Secure,
    id: u32,
    doomed: Option<([u8; SDS_HEADER_BYTES], Option<usize>)>,
) -> io::Result<Step> {
    let (Some(mut sii), Some(mut sdh)) = (index_headers(&secure.sii, false), index_headers(&secure.sdh, true)) else {
        return Ok(Step::Failed("$Secure index entry is not reproducible"));
    };
    if let Some((header, matched)) = doomed {
        sii.retain(|other| *other != header);
        if let Some(ordinal) = matched {
            sdh.remove(ordinal);
        }
    }
    let mut fork = context.fork()?;
    let header = match append_canned_descriptor(&mut fork, id)? {
        Ok(header) => header,
        Err(reason) => return Ok(Step::Failed(reason)),
    };
    for (headers, name, hashed) in [(sii, SII_INDEX, false), (sdh, SDH_INDEX, true)] {
        if let Some(step) = publish_headers(&mut fork, headers, name, hashed, &[header], true)? {
            return Ok(step);
        }
    }
    println!(
        "spotfix_invalid_sid id={id} canned_offset={:#x} index_entries_replaced={}",
        u64_at(&header, sds_layout::OFFSET_OFFSET)?,
        doomed.is_some()
    );
    fork.touched.records.insert(system_record::SECURE);
    context.adopt(fork);
    Ok(Step::Fixed)
}

/// NTFS_SPOTFIX_COMMANDS::InvalidSid (180083180): look the ID up in $SII. A
/// valid descriptor with its $SDH entry is clean; a valid one without it fails;
/// an invalid one loses both index entries. Then, for up to four references,
/// every listed record that verifies clean with a 0x48-byte
/// $STANDARD_INFORMATION naming the ID gets SecurityId 0. Above four Windows
/// appends CANNED_SECURITY #4 under the ID instead (canned_security_id).
pub(super) fn invalid_security_id(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let request = record.invalid_security_id()?.ok_or_else(|| reject("security command without a request"))?;
    let id = request.security_id;
    let references = request.references().collect::<ntfs_rs::Result<Vec<_>>>()?;
    let secure = match secure_prologue(context)? {
        Ok(secure) => secure,
        Err(step) => return Ok(step),
    };
    let key = id.to_le_bytes();
    let mut volume = context.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = Mft::from_decoded(&zero)?;
    let mut doomed = None;
    if let Some(row) = secure.sii.iter().find(|row| entry_key(row) == key) {
        let Some(header) = row_header(row).filter(|header| header[sds_layout::SECURITY_ID_OFFSET..][..4] == key) else {
            return Ok(Step::Failed("$SII entry is malformed"));
        };
        let image = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
        let sds = Mft::from_decoded(&image)?.stream(ATTR_DATA, SDS_STREAM)?;
        let valid = descriptor_valid(&mut volume, sds, &header)?;
        let mut matched = None;
        for (ordinal, row) in secure.sdh.iter().enumerate() {
            if entry_key(row) != &header[..8] {
                continue;
            }
            let Some(other) = row_header(row) else {
                return Ok(Step::Failed("$SDH entry is malformed"));
            };
            if other == header {
                matched = Some(ordinal);
                break;
            }
        }
        match (valid, matched) {
            (true, Some(_)) => return Ok(Step::Clean),
            (true, None) => return Ok(Step::Failed("valid security descriptor has no $SDH entry")),
            (false, matched) => doomed = Some((header, matched)),
        }
    }
    if references.len() > MAX_ZEROED_REFERENCES {
        drop(volume);
        return canned_security_id(context, &secure, id, doomed);
    }
    let mut staged = context.staging()?;
    let mut zeroed = Vec::new();
    for &reference in &references {
        let family = match frs_verify(&mut volume, &mft, reference, false)? {
            Frs::Live(family) => family,
            Frs::NotApplicable | Frs::Corrupt(_) => continue,
        };
        let base = Mft::from_decoded(&family.members[&family.reference].1)?;
        if base.local_attribute(ATTR_STANDARD_INFORMATION, &[]).ok().flatten().is_none() {
            return Ok(Step::Failed("record has no $STANDARD_INFORMATION"));
        }
        let mut hit = false;
        family.patch_resident_values(
            &mut volume,
            &mft,
            ATTR_STANDARD_INFORMATION,
            &[],
            &mut |value| {
                let field = SECURITY_ID_OFFSET..SECURITY_ID_OFFSET + key.len();
                if value.len() == CURRENT_STANDARD_INFORMATION && value[field.clone()] == key {
                    value[field].fill(0);
                    hit = true;
                }
                Ok(())
            },
            &mut staged,
        )?;
        if hit {
            zeroed.push(reference_number(reference));
        }
    }
    drop(volume);
    context.commit(staged)?;
    context.touched.records.extend(zeroed.iter().copied());
    if let Some((header, matched)) = doomed {
        let sii: Vec<_> =
            secure.sii.iter().filter_map(|row| row_header(row)).filter(|other| *other != header).collect();
        let sdh: Vec<_> = secure
            .sdh
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| Some(*ordinal) != matched)
            .filter_map(|(_, row)| row_header(row))
            .collect();
        if sii.len() + 1 != secure.sii.len() || sdh.len() + usize::from(matched.is_some()) != secure.sdh.len() {
            return Ok(Step::Failed("$Secure index holds malformed entries"));
        }
        for (name, hashed, headers) in [(SDH_INDEX, true, &sdh), (SII_INDEX, false, &sii)] {
            if let Step::Failed(reason) = rebuild_secure_view(context, name, hashed, headers)? {
                return Ok(Step::Failed(reason));
            }
        }
    }
    println!("spotfix_invalid_sid id={id} zeroed={zeroed:?} index_entries_removed={}", doomed.is_some());
    Ok(Step::Fixed)
}

// ----- Surface --------------------------------------------------------------

/// NTFS_SPOTFIX_COMMANDS::BadClusters (180078dc0): FrsVerify without the fix
/// flag; the logged VCN range must lie in one mapped run that is not entirely
/// free. Unreadable clusters are hotfixed (NTFS_ATTRIBUTE::Hotfix: new
/// clusters, the stream remapped, no copy; the new clusters are zero-filled
/// here rather than left with stale bytes), the old clusters move to
/// $BadClus, and the stream is stored again (InsertIntoFile: purged and cut
/// into pieces anew, also when one piece held the whole range).
pub(super) fn bad_clusters(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let request = record.surface()?.ok_or_else(|| reject("surface command without a request"))?;
    let (reference, kind, name) = request.attribute.ok_or_else(|| reject("bad-cluster command without a stream"))?;
    let number = reference_number(reference);
    let count = u64::from(request.clusters);
    let lcn = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let family = match frs_verify(&mut volume, &mft, reference, false)? {
            Frs::NotApplicable => return Ok(Step::Clean),
            Frs::Corrupt(reason) => return Ok(Step::Failed(reason)),
            Frs::Live(family) => family,
        };
        let Stream::Runs(runs) = query_stream(&family, kind, name)? else {
            return Ok(Step::Clean);
        };
        let Some((Some(lcn), left)) = lcn_at(&runs, request.start).filter(|_| count != 0) else {
            return Ok(Step::Clean);
        };
        if left < count || lcn + left > total_clusters(context.boot) {
            return Ok(Step::Clean);
        }
        let image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        if allocated_count(&mut volume, bitmap, lcn, left)? == 0 {
            return Ok(Step::Clean);
        }
        lcn
    };
    let bad = unreadable_clusters(context, lcn, count)?;
    if bad.is_empty() {
        return Ok(Step::Clean);
    }
    if fixed_location(number) {
        return Ok(Step::Failed("surface damage in a fixed-location system stream needs a full check"));
    }
    let mut blocked = Vec::new();
    let mut replacement_bad = Vec::new();
    for &(bad_lcn, bad_count) in &bad {
        let vcn = request.start + (bad_lcn - lcn);
        let mut staged = context.staging()?;
        let fresh = {
            let mut volume = context.volume()?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = Mft::from_decoded(&zero)?;
            let image = volume_bitmap(&mut volume, &mft)?;
            let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
            // AccountForBadClusters: replacement clusters must read back; an
            // unreadable one becomes a bad cluster and the search repeats.
            let fresh = loop {
                let Some(fresh) = find_free(&mut volume, bitmap, bad_count, false, &mut blocked)? else {
                    return Ok(Step::Failed("no free clusters to hotfix the bad range"));
                };
                let mut unreadable = Vec::new();
                for &(lcn, length) in &fresh {
                    unreadable.extend(unreadable_clusters(context, lcn, length)?);
                }
                if unreadable.is_empty() {
                    break fresh;
                }
                blocked.retain(|run| !fresh.contains(run));
                blocked.extend_from_slice(&unreadable);
                replacement_bad.extend_from_slice(&unreadable);
            };
            let mut replacement = Vec::new();
            let mut at = vcn;
            for &(lcn, length) in &fresh {
                replacement.push(Extent { vcn: at, len: length, lcn: Some(lcn) });
                stage_clusters(&mut volume, None, lcn, length, &mut staged)?;
                at += length;
            }
            // NTFS_ATTRIBUTE::InsertIntoFile after the hotfix: the stream is
            // purged and stored again in pieces, wherever they now fall.
            let result = remap_stream(
                context.allocation.clone(),
                &mut volume,
                &mft,
                number,
                kind,
                name,
                vcn,
                bad_count,
                &replacement,
                &replacement_bad,
                &mut staged,
            )?;
            let effects = match result {
                Ok(effects) => effects,
                Err(reason) => return Ok(Step::Failed(reason)),
            };
            (fresh, effects)
        };
        let (fresh, effects) = fresh;
        context.commit(staged)?;
        for &(lcn, length) in &fresh {
            set_clusters(context, lcn, length, true)?;
        }
        effects.publish(context)?;
        println!("spotfix_bad_clusters frn={number} vcn={vcn} bad_lcn={bad_lcn} clusters={bad_count} new={fresh:?}");
    }
    context.touched.records.insert(number);
    if kind == ATTR_INDEX_ALLOCATION {
        context.touched.directories.insert(number);
    }
    for &(lcn, length) in &replacement_bad {
        set_clusters(context, lcn, length, true)?;
    }
    if let Err(reason) = add_bad_clusters(context, &[bad, replacement_bad].concat())? {
        return Ok(Step::Failed(reason));
    }
    Ok(Step::Fixed)
}

/// NTFS_SPOTFIX_COMMANDS::BadFreeClusters (180079290): read the free range;
/// each unreadable free cluster becomes allocated and moves to $BadClus. The
/// binary tests and sets the range's start LCN instead of the current cluster
/// (rbp at 18007944b and 1800794b8, while the read and NUMBER_SET::Add use
/// rdi); the evident intent, the current cluster, is implemented.
pub(super) fn bad_free_clusters(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let request = record.surface()?.ok_or_else(|| reject("surface command without a request"))?;
    let clusters = total_clusters(context.boot);
    let start = request.start.min(clusters);
    let count = (start + u64::from(request.clusters)).min(clusters) - start;
    if count == 0 {
        return Ok(Step::Clean);
    }
    let bad = unreadable_clusters(context, start, count)?;
    let mut marked: Vec<(u64, u64)> = Vec::new();
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let image = volume_bitmap(&mut volume, &mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        for &(lcn, length) in &bad {
            for cluster in lcn..lcn + length {
                if allocated_count(&mut volume, bitmap, cluster, 1)? != 0 {
                    continue;
                }
                match marked.last_mut() {
                    Some((first, run)) if *first + *run == cluster => *run += 1,
                    _ => marked.push((cluster, 1)),
                }
            }
        }
    }
    if marked.is_empty() {
        return Ok(Step::Clean);
    }
    for &(lcn, length) in &marked {
        set_clusters(context, lcn, length, true)?;
    }
    if let Err(reason) = add_bad_clusters(context, &marked)? {
        return Ok(Step::Failed(reason));
    }
    println!("spotfix_bad_free_clusters marked={marked:?}");
    Ok(Step::Fixed)
}
