//! Module: slate_ntfs_tools::recovery_io::clusters
//! Purpose: Repair $BadClus reservations and relocate cross-linked cluster extents.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that reconciles bad-cluster declarations and
//!     disputed cluster ownership through the shared disk-backed RepairPlan.

use super::*;

pub(super) fn badclus_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    bad: &File,
    rescan: bool,
) -> io::Result<()> {
    use checker::consistency::inventory_next;
    use ntfs_rs::runlist::{DataRuns, Extent};
    let mut targets = bad.try_clone()?;
    targets.seek(SeekFrom::Start(0))?;
    let mut next = inventory_next(&mut targets)?.map(|row| row[0]);
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = RepairFamily::load(&mut volume, &mft, 8)?;
    let mut decoded = family.logical.clone();
    let record = MftRecord::from_decoded(&decoded)?;
    let attr =
        record.local_attribute(ATTR_DATA, b"$\0B\0a\0d\0")?.ok_or_else(|| reject("missing $BadClus:$Bad authority"))?;
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    if !attr.nonresident || attr.first_vcn()? != 0 {
        return Err(reject("unsupported $BadClus:$Bad geometry"));
    }
    let at = attr.record_offset();
    let mut replacement = RunSpool::new()?;
    let mut released = RunSpool::new()?;
    let logical_bytes = clusters * u64::from(boot.cluster_bytes);
    let mut changed = attr.data_size()? != logical_bytes
        || attr.allocated_size()? != logical_bytes
        || attr.initialized_size()? > logical_bytes;
    let mut end = 0;
    for run in DataRuns::new(attr.data_runs()?, 0) {
        let mut run = run?;
        if run.vcn != end {
            return Err(reject("$BadClus mapping has a gap"));
        }
        if run.lcn.is_some_and(|lcn| lcn != run.vcn) {
            return Err(reject("$BadClus has a nonidentity physical mapping"));
        }
        end = run.vcn.checked_add(run.len).ok_or_else(|| reject("$BadClus mapping overflow"))?;
        if rescan && run.lcn.is_some() {
            released.push(run)?;
            run.lcn = None;
            changed = true;
        }
        let mut cursor = run.vcn;
        while let Some(cluster) = next.filter(|cluster| *cluster < end) {
            if cluster < cursor || cluster >= clusters {
                return Err(reject("invalid rescue bad-cluster order"));
            }
            if cluster > cursor {
                replacement.push(Extent {
                    vcn: cursor,
                    len: cluster - cursor,
                    lcn: run.lcn.map(|lcn| lcn + cursor - run.vcn),
                })?;
            }
            if run.lcn.is_some_and(|lcn| lcn + cluster - run.vcn != cluster) {
                return Err(reject("$BadClus maps a different physical cluster"));
            }
            if run.lcn.is_none() {
                changed = true;
            }
            replacement.push(Extent { vcn: cluster, len: 1, lcn: Some(cluster) })?;
            cursor = cluster + 1;
            next = inventory_next(&mut targets)?.map(|row| row[0]);
            while next == Some(cluster) {
                next = inventory_next(&mut targets)?.map(|row| row[0]);
            }
        }
        if cursor < end {
            replacement.push(Extent {
                vcn: cursor,
                len: end - cursor,
                lcn: run.lcn.map(|lcn| lcn + cursor - run.vcn),
            })?;
        }
    }
    if end != clusters || next.is_some() {
        return Err(reject("$BadClus does not span the volume"));
    }
    let physical_bytes = replacement
        .mapped_clusters()?
        .checked_mul(u64::from(boot.cluster_bytes))
        .ok_or_else(|| reject("$BadClus allocation overflow"))?;
    let flags = attr.flags()?;
    let header_bytes = ntfs_rs::bytes::u16_at(&decoded, at + 32)? as usize;
    if flags & 0x8001 != 0 && header_bytes >= 72 {
        changed |= u64_at(&decoded, at + 64)? != physical_bytes;
    }
    if !changed {
        return Ok(());
    }
    ntfs_rs::record_edit::p64(&mut decoded, at + 40, logical_bytes)?;
    ntfs_rs::record_edit::p64(&mut decoded, at + 48, logical_bytes)?;
    if u64_at(&decoded, at + 56)? > logical_bytes {
        ntfs_rs::record_edit::p64(&mut decoded, at + 56, 0)?;
    }
    if flags & 0x8001 != 0 && header_bytes >= 72 {
        ntfs_rs::record_edit::p64(&mut decoded, at + 64, physical_bytes)?;
    }
    let changes = relocation::mapping_descriptors(
        &decoded[at..at + ntfs_rs::record_edit::attr_len(&decoded, at)?],
        replacement.len() as usize,
        |i| replacement.get(i as u64),
        (boot.record_bytes as usize).saturating_sub(384),
        relocation::DESCRIPTOR_CAPACITY,
    )?;
    let mut extra = RepairPlan::new(patches.length)?;
    let mut space = RepairSpace::new(&mut volume, &mft)?;
    space.protect_extents(&replacement)?;
    let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
    drop(volume);
    if !commit_store(result, extra, source, boot, patches)? {
        return badclus_repairs(source, boot, patches, bad, rescan);
    }
    if rescan {
        reclaim_unowned_ranges(source, boot, patches, &released)?;
    }
    Ok(())
}

// Release only checked ranges with no owner in the complete projected family.
// This makes verified space available to later relocations before final audit.
pub(super) fn reclaim_unowned_ranges(
    source: &Path,
    boot: BootSector,
    patches: &mut RepairPlan,
    released: &RunSpool,
) -> io::Result<()> {
    const BITMAP_WINDOW_BYTES: usize = 64 * 1024;
    if released.len() == 0 {
        return Ok(());
    }
    let audit = checker::consistency::audit_reader(
        PlannedImage::open(source, patches)?,
        boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        Default::default(),
        patches.index_cache_bytes,
    )?;
    if !audit.complete {
        return Ok(());
    }
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let mut ownership = std::io::BufReader::new(repair_owned_ranges(&mut volume, &mft)?);
    let mut owner = checker::consistency::inventory_next(&mut ownership)?;
    let bitmap_image = checked_family_image(&mut volume, &mft, ntfs_rs::mft::system_record::BITMAP)?;
    let bitmap = MftRecord::from_decoded(&bitmap_image)?;
    let allocation = bitmap.stream(ATTR_DATA, &[])?;
    let mut extra = RepairPlan::new(patches.length)?;
    let mut block = u64::MAX;
    let mut before = Vec::new();
    let mut after = Vec::new();
    // Stream VCN order need not match physical order. The ownership cursor
    // advances only forward, so sort release ranges before checking any bit.
    let mut ordered = checker::consistency::DiskInventory::new();
    for index in 0..released.len() {
        let run = released.get(index)?;
        ordered.push([run.vcn, run.vcn + run.len, 0, 0])?;
    }
    let mut ordered = std::io::BufReader::new(ordered.finish()?);
    while let Some([first, last, _, _]) = checker::consistency::inventory_next(&mut ordered)? {
        for cluster in first..last {
            while owner.is_some_and(|row| row[1] <= cluster) {
                owner = checker::consistency::inventory_next(&mut ownership)?;
            }
            if owner.is_some_and(|row| row[0] <= cluster) {
                continue;
            }
            let byte = cluster / u64::from(u8::BITS);
            let next = byte / BITMAP_WINDOW_BYTES as u64 * BITMAP_WINDOW_BYTES as u64;
            if block != next {
                crate::cancellation::checkpoint()?;
                if before != after {
                    stage_overwrite(&mut volume, allocation, block, &after, &mut extra)?;
                }
                block = next;
                let length = allocation
                    .data_size()?
                    .checked_sub(block)
                    .ok_or_else(|| reject("released bad cluster exceeds allocation bitmap"))?
                    .min(BITMAP_WINDOW_BYTES as u64) as usize;
                before.resize(length, 0);
                volume.read_attribute(allocation, block, &mut before)?;
                after.clone_from(&before);
            }
            let value = after
                .get_mut((byte - block) as usize)
                .ok_or_else(|| reject("released bad cluster exceeds allocation bitmap"))?;
            *value &= !(1 << (cluster % u64::from(u8::BITS)));
        }
    }
    if before != after {
        stage_overwrite(&mut volume, allocation, block, &after, &mut extra)?;
    }
    drop(volume);
    compose_plan(patches, extra)
}

/// Claim the physical clusters of one attribute in a scratch bitmap. A repeated
/// bit is also a conflict when it occurs in two runs of the same stream.
pub(super) fn claim_stream_clusters(bitmap: &mut File, attr: Attribute<'_>, clusters: u64) -> io::Result<bool> {
    const BITS: u64 = u8::BITS as u64;
    let mut overlap = false;
    let mut block = [0_u8; BITMAP_CACHE_BYTES];
    for run in ntfs_rs::runlist::DataRuns::new(attr.data_runs()?, attr.first_vcn()?) {
        let run = run?;
        let Some(mut start) = run.lcn else { continue };
        let end = start
            .checked_add(run.len)
            .filter(|&end| end <= clusters)
            .ok_or_else(|| reject("cluster claim exceeds the volume"))?;
        while start < end {
            let first = start / BITS;
            let count = (end.div_ceil(BITS) - first).min(block.len() as u64) as usize;
            bitmap.seek(SeekFrom::Start(first))?;
            bitmap.read_exact(&mut block[..count])?;
            for (index, byte) in block[..count].iter_mut().enumerate() {
                let bit = (first + index as u64) * BITS;
                let mask = (u8::MAX << start.saturating_sub(bit)) & (u8::MAX >> (bit + BITS).saturating_sub(end));
                overlap |= *byte & mask != 0;
                *byte |= mask;
            }
            bitmap.seek(SeekFrom::Start(first))?;
            bitmap.write_all(&block[..count])?;
            start = (first + count as u64) * BITS;
        }
    }
    Ok(overlap)
}

pub(super) const FILENAME_ALLOCATED_SIZE: usize =
    ntfs_rs::filename_metadata::DUPLICATED_INFORMATION_OFFSET + ntfs_rs::std_info::TIMES_BYTES;
pub(super) const FILENAME_SIZES: std::ops::Range<usize> =
    FILENAME_ALLOCATED_SIZE..FILENAME_ALLOCATED_SIZE + 2 * std::mem::size_of::<u64>();

/// Protect metadata first. Admit ordinary streams in base-record and attribute
/// order. Rebuild the inventory after removing a stream so its uncontested tail
/// cannot cause a second, unrelated file to be discarded.
pub(super) fn discard_crosslinked_stream(
    source: &Path,
    boot: BootSector,
    patches: &mut RepairPlan,
    truncated: &mut checker::consistency::DiskInventory,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<bool> {
    use ntfs_rs::{
        mft::{record_layout, system_record},
        std_info,
    };
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(boot.record_bytes);
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let mut claimed = checker::consistency::scratch_file()?;
    claimed.set_len(clusters.div_ceil(u64::from(u8::BITS)))?;
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    for ordinary_pass in [false, true] {
        for number in 0..slots {
            checker::consistency::scan_progress(progress, Phase::Allocation, boot, number, slots);
            if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
                continue;
            }
            volume.read_mft_record(&mft, number, &mut raw)?;
            let physical = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            // Family assembly replaces the physical attribute list. Its own
            // nonresident storage is protected separately on each member.
            let mut listed = false;
            for item in physical.attributes() {
                let attr = item?;
                if attr.kind == ATTR_ATTRIBUTE_LIST {
                    listed = true;
                    if !ordinary_pass && attr.nonresident {
                        claim_stream_clusters(&mut claimed, attr, clusters)?;
                    }
                }
            }
            if physical.base_file_reference()? != 0 {
                continue;
            }
            let logical;
            let base = if listed {
                logical = checked_family_image(&mut volume, &mft, number)?;
                MftRecord::from_decoded(&logical)?
            } else {
                physical
            };
            let ordinary = number >= system_record::RESERVED
                && base.flags()? & record_layout::DIRECTORY == 0
                && std_info::read(&base)
                    .is_ok_and(|info| info.attributes & (std_info::SYSTEM | std_info::DIRECTORY) == 0);
            for attr in base.attributes() {
                let attr = attr?;
                if !attr.nonresident
                    || attr.kind == ATTR_ATTRIBUTE_LIST
                    || (ordinary && attr.kind == ATTR_DATA) != ordinary_pass
                {
                    continue;
                }
                if !claim_stream_clusters(&mut claimed, attr, clusters)? || !ordinary_pass {
                    continue;
                }
                let name = attr.name_utf16le()?;
                let change = if name.is_empty() {
                    StreamChange::resident(ATTR_DATA, name, &[])?
                } else {
                    StreamChange::remove(ATTR_DATA, name)
                };
                let mut family = RepairFamily::load(&mut volume, &mft, number)?;
                if name.is_empty() {
                    // A default stream supplies both cached sizes on every hard link.
                    for (_, image) in family.members.values_mut() {
                        let mut offsets = Vec::new();
                        for item in MftRecord::from_decoded(image)?.attributes() {
                            let item = item?;
                            if item.kind == ntfs_rs::mft::ATTR_FILE_NAME {
                                ntfs_rs::filename_metadata::FileNameValue::parse(item.resident_value()?)?;
                                offsets.push(item.record_offset() + item.resident_value_offset()?);
                            }
                        }
                        for offset in offsets {
                            image[offset..][FILENAME_SIZES].fill(0);
                        }
                    }
                    truncated.push([number, family.reference, 0, 0])?;
                }
                let mut space = RepairSpace::new(&mut volume, &mft)?;
                let mut extra = RepairPlan::new(patches.length)?;
                let result = family.store(&mut volume, &mft, vec![change], &mut space, &mut extra);
                drop(volume);
                let _ = commit_store(result, extra, source, boot, patches)?;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(super) fn crosslink_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    unresolved: Option<&File>,
    mut discarded: Option<&mut checker::consistency::DiskInventory>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    while crosslink_repair_one(source, boot, patches, unresolved, discarded.as_deref_mut(), progress)? {}
    Ok(())
}
pub(super) fn crosslink_repair_one(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    unresolved: Option<&File>,
    mut discarded: Option<&mut checker::consistency::DiskInventory>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<bool> {
    use checker::consistency::{inventory_next, DiskInventory};
    use ntfs_rs::runlist::DataRuns;
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let data = mft.stream(ATTR_DATA, &[])?;
    let slots = data.initialized_size()? / u64::from(boot.record_bytes);
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut runs = DiskInventory::new();
    for number in 0..slots {
        checker::consistency::scan_progress(progress, Phase::Allocation, boot, number, slots);
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(&mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        for attr in record.attributes() {
            let attr = attr?;
            if !attr.nonresident {
                continue;
            }
            let owner = if record.base_file_reference()? == 0 {
                number
            } else {
                reference_number(record.base_file_reference()?)
            };
            let eligible = !matches!(owner, 0 | 1 | 2 | 6 | 7 | 8)
                && attr.kind != ATTR_ATTRIBUTE_LIST
                && attr.flags()? & !0xc001 == 0;
            for run in DataRuns::new(attr.data_runs()?, attr.first_vcn()?) {
                let run = run?;
                if let Some(lcn) = run.lcn {
                    let end = lcn
                        .checked_add(run.len)
                        .filter(|end| *end <= clusters)
                        .ok_or_else(|| reject("out-of-volume ownership cannot be repaired by cloning"))?;
                    runs.push([lcn, end, number, u64::from(attr.id) | (u64::from(eligible) << 16)])?;
                }
            }
        }
    }
    let mut runs = std::io::BufReader::new(runs.finish()?);
    let mut affected = DiskInventory::new();
    let mut active = [0; 4];
    while let Some(run) = inventory_next(&mut runs)? {
        if run[0] < active[1] {
            let end = run[1].min(active[1]);
            if run[3] >> 16 != 0 {
                affected.push([run[2], u64::from(run[3] as u16), run[0], end])?;
            } else if active[3] >> 16 != 0 {
                affected.push([active[2], u64::from(active[3] as u16), run[0], end])?;
            } else {
                let mut rebuild_bitmap = false;
                let mut relocate_log = None;
                for claim in [active, run] {
                    volume.read_mft_record(&mft, claim[2], &mut raw)?;
                    let owner = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
                    let base = owner.base_file_reference()?;
                    let number = if base == 0 { claim[2] } else { reference_number(base) };
                    if !matches!(number, 2 | 6) {
                        continue;
                    }
                    for a in owner.attributes() {
                        let a = a?;
                        if a.id == claim[3] as u16 && a.kind == ATTR_DATA && a.name_utf16le()?.is_empty() {
                            if number == 6 {
                                rebuild_bitmap = true;
                            } else {
                                relocate_log = Some((claim[2], a.id));
                            }
                        }
                    }
                }
                if rebuild_bitmap {
                    drop(volume);
                    reserved::bitmap(source, boot, patches)?;
                    return Ok(true);
                }
                if let Some((number, id)) = relocate_log {
                    if reserved::inactive_log(&mut volume, &mft)? {
                        drop(volume);
                        relocation::relocate(source, boot, patches, number, id, None, None)?;
                        return Ok(true);
                    }
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData,
                format!("reserved system-file cross-link at LCNs {}..{}: record {} attribute {} and record {} attribute {} claim the same bytes; independent content evidence is absent and source bytes are preserved",
                    run[0], run[1].min(active[1]), active[2], active[3] as u16,
                    run[2], run[3] as u16)));
            }
        }
        if run[1] > active[1] {
            active = run;
        }
    }
    let mut affected = std::io::BufReader::new(affected.finish()?);
    drop(volume);
    let mut exhausted = 0_u64;
    while let Some(row) = inventory_next(&mut affected)? {
        crate::cancellation::checkpoint()?;
        if let Some(changed) = discarded.as_deref_mut() {
            if discard_crosslinked_stream(source, boot, patches, changed, progress)? {
                return Ok(true);
            }
        }
        match relocation::relocate(source, boot, patches, row[0], row[1] as u16, unresolved, Some((row[2], row[3]))) {
            Ok(()) => return Ok(true),
            Err(error) if unresolved.is_some() && error.kind() == io::ErrorKind::StorageFull => {
                exhausted += 1;
            }
            Err(error) => return Err(error),
        }
    }
    if exhausted != 0 {
        return Err(io::Error::new(io::ErrorKind::StorageFull,
            format!("{exhausted} damaged allocation intervals lack replacement space after all owners were attempted; retain the recovery archive")));
    }
    Ok(false)
}
