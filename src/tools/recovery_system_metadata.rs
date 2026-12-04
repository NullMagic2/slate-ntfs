//! Module: slate_ntfs_tools::recovery_io::system_metadata
//! Purpose: Repair $Secure descriptors/indexes, $Extend view indexes and $UsnJrnl.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that validates and rebuilds NTFS system
//!     metadata indexes and change-journal history through the shared RepairPlan.

use super::*;

// Load agreeing headers only when damaged SDS entries need independent evidence.
// The disk-backed catalog rejects overlapping claims and avoids rescanning a
// large live index for each deleted slot left by a completed cleanup.
pub(super) enum SecurityIndexHeaders {
    Pending,
    Unavailable,
    Validated(File),
}

pub(super) fn security_header_at<R: ReadAt>(
    cache: &mut SecurityIndexHeaders,
    volume: &mut Volume<R>,
    secure: &MftRecord<'_>,
    offset: u64,
) -> io::Result<Option<[u8; ntfs_rs::security::SDS_HEADER_BYTES]>> {
    use checker::consistency::{inventory_find, inventory_next, DiskInventory};
    use ntfs_rs::security_store::{visit_record_index_headers, SecurityIndexEntry};
    if matches!(cache, SecurityIndexHeaders::Pending) {
        let mut entries = DiskInventory::new();
        let mut walk = vec![0; volume.boot.index_block_bytes as usize];
        let mut lookup = walk.clone();
        let mut failed = None;
        let result = visit_record_index_headers(volume, secure, &mut walk, &mut lookup, |_, entry| {
            entries
                .push([entry.offset, u64::from(entry.security_id), u64::from(entry.hash), u64::from(entry.length)])
                .map_err(|error| {
                    failed = Some(error);
                    ntfs_rs::Error::Io
                })
        });
        match result {
            Ok(()) => {
                let mut entries = entries.finish()?;
                let mut end = 0;
                while let Some(row) = inventory_next(&mut entries)? {
                    if row[0] < end {
                        *cache = SecurityIndexHeaders::Unavailable;
                        return Ok(None);
                    }
                    end = row[0].checked_add(row[3]).ok_or_else(|| reject("indexed descriptor range overflow"))?;
                }
                *cache = SecurityIndexHeaders::Validated(entries);
            }
            Err(error @ (ntfs_rs::Error::Io | ntfs_rs::Error::Overflow)) => {
                return Err(failed.unwrap_or_else(|| invalid(error)));
            }
            Err(_) => *cache = SecurityIndexHeaders::Unavailable,
        }
    }
    let SecurityIndexHeaders::Validated(entries) = cache else {
        return Ok(None);
    };
    Ok(inventory_find(entries, offset)?.map(|row| {
        SecurityIndexEntry { offset: row[0], security_id: row[1] as u32, hash: row[2] as u32, length: row[3] as u32 }
            .header()
    }))
}

// Restore header bytes from agreeing indexes only if the remaining ACL bytes
// validate against their hash. Absence permits the restricted fallback;
// conflicting valid payloads remain an error.
pub(super) fn indexed_security_descriptor<R: ReadAt>(
    volume: &mut Volume<R>,
    sds: Attribute<'_>,
    offset: u64,
    header: &[u8; ntfs_rs::security::SDS_HEADER_BYTES],
) -> io::Result<Option<Vec<u8>>> {
    use ntfs_rs::security::{sds_layout, SdsEntry, SDS_HEADER_BYTES};
    let length = u32_at(header, sds_layout::LENGTH_OFFSET)? as usize;
    let mut selected = None;
    for position in [offset, offset + sds_layout::PRIMARY_REGION_BYTES] {
        let mut bytes = vec![0; length];
        volume.read_attribute(sds, position, &mut bytes)?;
        bytes[..SDS_HEADER_BYTES].copy_from_slice(header);
        if SdsEntry::parse(&bytes, offset).is_err() {
            continue;
        }
        if selected.as_ref().is_some_and(|old| old != &bytes) {
            return Err(reject("indexed descriptor payloads conflict; permissions preserved"));
        }
        selected = Some(bytes);
    }
    Ok(selected)
}

pub(super) fn default_security_entry(id: u32, offset: u64) -> io::Result<Vec<u8>> {
    use ntfs_rs::security::{security_hash, SDS_HEADER_BYTES};
    let mut bytes = vec![0; SDS_HEADER_BYTES + ntfs_rs::security_create::RECOVERY_DESCRIPTOR_BYTES];
    ntfs_rs::security_create::recovery_descriptor(&mut bytes[SDS_HEADER_BYTES..])?;
    let entry = ntfs_rs::security_store::SecurityIndexEntry {
        hash: security_hash(&bytes[SDS_HEADER_BYTES..]),
        security_id: id,
        offset,
        length: bytes.len() as u32,
    };
    bytes[..SDS_HEADER_BYTES].copy_from_slice(&entry.header());
    Ok(bytes)
}

// $SDS duplicates descriptors in alternating 256-KiB blocks. Only a complete
// hash-valid descriptor is authority; final $SII/$SDH auditing must agree with
// its identity/header before a restored counterpart can be published.
pub(super) fn security_repairs(source: &Path, boot: ntfs_rs::boot::BootSector, patches: &mut RepairPlan) -> io::Result<()> {
    use ntfs_rs::security::{sds_layout, DESCRIPTOR_HEADER_BYTES, MAX_STORED_DESCRIPTOR, SDS_HEADER_BYTES};
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let raw = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
    let secure = MftRecord::from_decoded(&raw)?;
    let sds = secure.local_attribute(ATTR_DATA, b"$\0S\0D\0S\0")?.ok_or_else(|| reject("missing $SDS authority"))?;
    let size = sds.data_size()?;
    let mut extra = RepairPlan::new(patches.length)?;
    let mut headers = checker::consistency::scratch_file()?;
    let mut by_id = checker::consistency::DiskInventory::new();
    let mut by_hash = checker::consistency::DiskInventory::new();
    let mut descriptor_count = 0_u64;
    let mut indexed_headers = SecurityIndexHeaders::Pending;
    let mut repack = false;
    for block in (0..size).step_by(sds_layout::PAIR_BYTES as usize) {
        let mut at = 0_u64;
        while at + SDS_HEADER_BYTES as u64 <= sds_layout::PRIMARY_REGION_BYTES
            && block + sds_layout::PRIMARY_REGION_BYTES + at + SDS_HEADER_BYTES as u64 <= size
        {
            let offset = block + at;
            let mut heads = [[0; SDS_HEADER_BYTES]; 2];
            for (i, head) in heads.iter_mut().enumerate() {
                volume.read_attribute(sds, offset + i as u64 * sds_layout::PRIMARY_REGION_BYTES, head)?;
            }
            let empty = heads.iter().all(|header| header.iter().all(|byte| *byte == 0));
            let deleted_length = u32_at(&heads[0], sds_layout::LENGTH_OFFSET)? as usize;
            let deleted = heads[0] == heads[1]
                && heads[0][..sds_layout::LENGTH_OFFSET].iter().all(|byte| *byte == 0)
                && (SDS_HEADER_BYTES + DESCRIPTOR_HEADER_BYTES..=SDS_HEADER_BYTES + MAX_STORED_DESCRIPTOR)
                    .contains(&deleted_length)
                && at + deleted_length as u64 <= sds_layout::PRIMARY_REGION_BYTES
                && offset + sds_layout::PRIMARY_REGION_BYTES + deleted_length as u64 <= size;
            let indexed = if empty || deleted {
                let header = security_header_at(&mut indexed_headers, &mut volume, &secure, offset)?;
                if header.is_none() {
                    if deleted {
                        at += (deleted_length as u64 + sds_layout::ALIGNMENT - 1) & !(sds_layout::ALIGNMENT - 1);
                        continue;
                    }
                    break;
                }
                header
            } else {
                None
            };
            let mut copies = [None, None];
            for i in 0..2 {
                let n = u32_at(&heads[i], sds_layout::LENGTH_OFFSET)? as usize;
                if !(SDS_HEADER_BYTES + DESCRIPTOR_HEADER_BYTES..=SDS_HEADER_BYTES + MAX_STORED_DESCRIPTOR).contains(&n)
                    || at + n as u64 > sds_layout::PRIMARY_REGION_BYTES
                    || offset + sds_layout::PRIMARY_REGION_BYTES + n as u64 > size
                {
                    continue;
                }
                let mut bytes = vec![0; n];
                volume.read_attribute(sds, offset + i as u64 * sds_layout::PRIMARY_REGION_BYTES, &mut bytes)?;
                if ntfs_rs::security::SdsEntry::parse(&bytes, offset)
                    .is_ok_and(|e| e.security_id >= sds_layout::FIRST_SECURITY_ID)
                {
                    copies[i] = Some(bytes);
                }
            }
            let mut replacement = false;
            let (bytes, damaged, consumed) = match (&copies[0], &copies[1]) {
                (Some(a), Some(b)) if a == b => (a.clone(), [false, false], a.len()),
                (Some(_), Some(_)) => {
                    return Err(reject("valid security descriptor copies disagree; permissions not guessed"))
                }
                (Some(a), None) => (a.clone(), [false, true], a.len()),
                (None, Some(b)) => (b.clone(), [true, false], b.len()),
                _ => {
                    let header = match indexed {
                        Some(header) => Some(header),
                        None => security_header_at(&mut indexed_headers, &mut volume, &secure, offset)?,
                    }
                    .ok_or_else(|| {
                        reject("descriptor headers lack agreeing independent indexes; permissions preserved")
                    })?;
                    let length = u32_at(&header, sds_layout::LENGTH_OFFSET)? as usize;
                    let bytes = match indexed_security_descriptor(&mut volume, sds, offset, &header)? {
                        Some(bytes) => bytes,
                        None => {
                            replacement = true;
                            repack = true;
                            let id = u32_at(&header, sds_layout::SECURITY_ID_OFFSET)?;
                            eprintln!(
                                "security repair: shared ID {id} receives restricted SYSTEM/Administrators defaults"
                            );
                            default_security_entry(id, offset)?
                        }
                    };
                    (bytes, [true, true], length)
                }
            };
            let entry = ntfs_rs::security::SdsEntry::parse(&bytes, offset)?;
            let header_at = headers.seek(SeekFrom::End(0))?;
            headers.write_all(&bytes)?;
            by_id.push([u64::from(entry.security_id), u64::from(entry.hash), header_at, 0])?;
            by_hash.push([u64::from(entry.hash), u64::from(entry.security_id), header_at, 0])?;
            descriptor_count += 1;
            for (i, damaged) in damaged.into_iter().enumerate() {
                if !damaged || replacement {
                    continue;
                }
                let logical = offset + i as u64 * sds_layout::PRIMARY_REGION_BYTES;
                let mut before = vec![0; bytes.len()];
                volume.read_attribute(sds, logical, &mut before)?;
                stage_change(sds, boot, logical, bytes.len() as u64, &before, &bytes, &mut extra)?;
            }
            at += (consumed as u64 + sds_layout::ALIGNMENT - 1) & !(sds_layout::ALIGNMENT - 1);
        }
    }
    drop(volume);
    compose_plan(patches, extra)?;
    let mut by_id = by_id.finish()?;
    let by_hash = by_hash.finish()?;
    if repack {
        metadata::repack_security_stream(source, boot, patches, &mut headers, &mut by_id)?;
    }
    // $SDS is the independent authority. A missing or damaged index can be
    // reconstructed from every validated descriptor header without changing
    // any descriptor or guessing among conflicting copies.
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let raw = checked_family_image(&mut volume, &mft, system_record::SECURE)?;
    let secure = MftRecord::from_decoded(&raw)?;
    let mut rebuild = [false; 2];
    let mut walk = vec![0; boot.index_block_bytes as usize];
    let mut descriptor = vec![0; MAX_STORED_DESCRIPTOR + SDS_HEADER_BYTES];
    for (index, name) in [b"$\0S\0I\0I\0".as_slice(), b"$\0S\0D\0H\0".as_slice()].into_iter().enumerate() {
        rebuild[index] = if secure.local_attribute(0x90, name)?.is_none() {
            true
        } else {
            match ntfs_rs::security_store::validate_index_against_sds(
                &mut volume,
                &secure,
                index == 1,
                &mut walk,
                &mut descriptor,
            ) {
                Ok(count) => count != descriptor_count,
                Err(ntfs_rs::Error::Io | ntfs_rs::Error::Overflow) => {
                    return Err(reject("cannot read or size $Secure index safely"))
                }
                Err(_) => true,
            }
        };
    }
    if !rebuild[0] && !rebuild[1] {
        drop(volume);
        return metadata::security_defaults(source, boot, patches, &mut by_id);
    }
    if descriptor_count == 0 {
        return Err(reject("$Secure indexes have no authoritative descriptors"));
    }
    for (index, inventory) in [by_id, by_hash].into_iter().enumerate() {
        if !rebuild[index] {
            continue;
        }
        let name: &[u8] = if index == 0 { b"$\0S\0I\0I\0" } else { b"$\0S\0D\0H\0" };
        let mut rows = std::io::BufReader::new(inventory);
        rows.seek(SeekFrom::Start(0))?;
        let mut entries = Vec::new();
        let mut previous = None;
        while let Some([primary, secondary, offset, _]) = checker::consistency::inventory_next(&mut rows)? {
            if previous == Some((primary, secondary)) {
                return Err(reject("duplicate $SDS index key"));
            }
            previous = Some((primary, secondary));
            let mut header = [0_u8; SDS_HEADER_BYTES];
            headers.seek(SeekFrom::Start(offset))?;
            headers.read_exact(&mut header)?;
            let entry = ntfs_rs::security_store::SecurityIndexEntry {
                hash: u32_at(&header, sds_layout::HASH_OFFSET)?,
                security_id: u32_at(&header, sds_layout::SECURITY_ID_OFFSET)?,
                offset: u64_at(&header, sds_layout::OFFSET_OFFSET)?,
                length: u32_at(&header, sds_layout::LENGTH_OFFSET)?,
            };
            let mut row = [0; ntfs_rs::security_store::index_layout::HASH_ENTRY_BYTES];
            let length = entry.index_entry(index == 1, &mut row)?;
            entries.push(row[..length].to_vec());
        }
        let family = RepairFamily::load(&mut volume, &mft, system_record::SECURE)?;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut updates = RepairPlan::new(patches.length)?;
        let result = family::install_view(
            &mut volume,
            &mft,
            family,
            name,
            if index == 0 { 16 } else { 18 },
            &entries,
            &mut space,
            &mut updates,
        );
        drop(volume);
        let _ = commit_store(result, updates, source, boot, patches)?;
        // Reload after publication so a second index uses the updated family
        // and cannot reserve the same MFT extension as the first index.
        return security_repairs(source, boot, patches);
    }
    Ok(())
}

pub(super) fn view_node_slots(value: &[u8], head: usize) -> io::Result<Vec<(Option<Vec<u8>>, Option<u64>)>> {
    use ntfs_rs::bytes::u16_at;
    if head + 16 > value.len() {
        return Err(reject("truncated view index node"));
    }
    let first = u32_at(value, head)? as usize;
    let used = u32_at(value, head + 4)? as usize;
    let allocated = u32_at(value, head + 8)? as usize;
    let children = value[head + 12];
    if !matches!(children, 0 | 1)
        || first < 16
        || used < first + 16
        || allocated < used
        || head.checked_add(allocated).is_none_or(|n| n > value.len())
    {
        return Err(reject("invalid view index node bounds"));
    }
    let mut at = head + first;
    let end = head + used;
    let mut slots = Vec::new();
    while at < end {
        if at + 16 > end {
            return Err(reject("truncated view index slot"));
        }
        let size = u16_at(value, at + 8)? as usize;
        let flags = u16_at(value, at + 12)?;
        let key = u16_at(value, at + 10)? as usize;
        if size < 16
            || size % 8 != 0
            || at + size > end
            || flags & !3 != 0
            || usize::from(flags & 1) != usize::from(children)
        {
            return Err(reject("damaged view index slot"));
        }
        let child = if flags & 1 != 0 {
            if size < 24 {
                return Err(reject("short view index child pointer"));
            }
            Some(u64_at(value, at + size - 8)?)
        } else {
            None
        };
        if flags & 2 != 0 {
            if key != 0 || size != if child.is_some() { 24 } else { 16 } || at + size != end {
                return Err(reject("damaged view index terminator"));
            }
            slots.push((None, child));
            return Ok(slots);
        }
        let data = u16_at(value, at)? as usize;
        let data_size = u16_at(value, at + 2)? as usize;
        let available = size - if child.is_some() { 8 } else { 0 };
        if key == 0
            || 16 + key > available
            || (data_size == 0 && data != 0 && data < 16 + key)
            || (data_size != 0 && (data < 16 + key || data.checked_add(data_size).is_none_or(|n| n > available)))
        {
            return Err(reject("view index key/data bounds are damaged"));
        }
        slots.push((Some(value[at..at + size].to_vec()), child));
        at += size;
    }
    Err(reject("view index has no terminal slot"))
}

pub(super) fn visit_view_index<R: ReadAt>(
    volume: &mut Volume<R>,
    root: &[u8],
    allocation: Option<Attribute<'_>>,
    bitmap: Option<Attribute<'_>>,
    kind: u32,
    collation: u32,
    visitor: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    if root.len() < 48
        || u32_at(root, 0)? != kind
        || u32_at(root, 4)? != collation
        || u32_at(root, 8)? != volume.boot.index_block_bytes
    {
        return Err(reject("view index root geometry or identity is invalid"));
    }
    let block_bytes = u64::from(volume.boot.index_block_bytes);
    let unit = if volume.boot.index_block_bytes < volume.boot.cluster_bytes {
        512_u64
    } else {
        u64::from(volume.boot.cluster_bytes)
    };
    if block_bytes % unit != 0 || u64::from(root[12]) != block_bytes / unit {
        return Err(reject("view index VCN unit is inconsistent"));
    }
    let root_slots = view_node_slots(root, 16)?;
    let has_children = root[28] == 1;
    if !has_children {
        if allocation.is_some() || bitmap.is_some() {
            return Err(reject("leaf view index has unexplained allocation"));
        }
        for (row, _) in root_slots {
            if let Some(row) = row {
                visitor(&row)?;
            }
        }
        return Ok(());
    }
    let allocation = allocation.ok_or_else(|| reject("view index allocation is missing"))?;
    let bitmap = bitmap.ok_or_else(|| reject("view index bitmap is missing"))?;
    let allocated = allocation.data_size()?;
    if allocated % block_bytes != 0 {
        return Err(reject("view index allocation has a partial page"));
    }
    let max_blocks = allocated / block_bytes;
    let mut visited = BTreeSet::new();
    fn descend<R: ReadAt>(
        volume: &mut Volume<R>,
        allocation: Attribute<'_>,
        bitmap: Attribute<'_>,
        vcn: u64,
        depth: usize,
        unit: u64,
        max_blocks: u64,
        visited: &mut BTreeSet<u64>,
        visitor: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if depth >= 64 {
            return Err(reject("view index exceeds supported depth"));
        }
        let vcn_per_block = u64::from(volume.boot.index_block_bytes) / unit;
        if vcn % vcn_per_block != 0 || vcn / vcn_per_block >= max_blocks || !visited.insert(vcn) {
            return Err(reject("view index child is repeated or out of bounds"));
        }
        let bit = vcn / vcn_per_block;
        let mut mark = [0_u8; 1];
        volume.read_attribute(bitmap, bit / 8, &mut mark)?;
        if mark[0] & (1 << (bit % 8)) == 0 {
            return Err(reject("view index child has no allocation bit"));
        }
        let mut page = vec![0; volume.boot.index_block_bytes as usize];
        volume.read_nonresident(allocation, vcn * unit, &mut page)?;
        ntfs_rs::index::IndexBlock::parse(&mut page, volume.boot.bytes_per_sector, vcn)?;
        let slots = view_node_slots(&page, 24)?;
        for (row, child) in slots {
            if let Some(child) = child {
                descend(volume, allocation, bitmap, child, depth + 1, unit, max_blocks, visited, visitor)?;
            }
            if let Some(row) = row {
                visitor(&row)?;
            }
        }
        Ok(())
    }
    for (row, child) in root_slots {
        if let Some(child) = child {
            descend(volume, allocation, bitmap, child, 1, unit, max_blocks, &mut visited, visitor)?;
        }
        if let Some(row) = row {
            visitor(&row)?;
        }
    }
    volume.validate_index_bitmap(bitmap, max_blocks, visited.len() as u64)?;
    Ok(())
}

pub(super) fn extend_metadata_file<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    wanted: &str,
) -> io::Result<Option<u64>> {
    let mut extend_raw = vec![0; volume.boot.record_bytes as usize];
    volume.read_mft_record(mft, 11, &mut extend_raw)?;
    let extend = MftRecord::parse(&mut extend_raw, volume.boot.bytes_per_sector)?;
    let parent = 11 | (u64::from(extend.sequence_number()?) << 48);
    let name: Vec<u8> = wanted.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = data.initialized_size()? / u64::from(volume.boot.record_bytes);
    let mut bits = (u64::MAX, [0; 8192]);
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    let mut result = None;
    for number in 16..slots {
        if !bitmap_bit(volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
        if record.base_file_reference()? != 0 {
            continue;
        }
        let logical;
        let record = if record.attributes().any(|a| a.is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST)) {
            logical = RepairFamily::load(volume, mft, number)?.logical;
            MftRecord::from_decoded(&logical)?
        } else {
            record
        };
        for attr in record.attributes() {
            let attr = attr?;
            if attr.kind != ntfs_rs::mft::ATTR_FILE_NAME || attr.nonresident {
                continue;
            }
            let value = attr.resident_value()?;
            if value.len() < 66
                || u64_at(value, 0)? != parent
                || value[64] as usize * 2 != name.len()
                || &value[66..] != name
            {
                continue;
            }
            if result.replace(number).is_some_and(|old| old != number) {
                return Err(reject("duplicate $Extend system-file identity"));
            }
        }
    }
    Ok(result)
}

pub(crate) use metadata::{filename_directory_type, filename_value_error, root_filename_valid};
#[cfg(test)]
pub(super) use semantic::object_id_repairs;
pub(super) use semantic::quota_repairs;

// All four timestamps may lag without establishing structural damage. Ignore
// the unused upper word of the EA summary unless it is part of a reparse tag.
pub(crate) fn cached_name_fields(info: &[u8; ntfs_rs::filename_metadata::DUPLICATED_INFORMATION_BYTES]) -> &[u8] {
    const FLAGS: usize = ntfs_rs::std_info::TIMES_BYTES + std::mem::size_of::<[u64; 2]>();
    if u32_at(info, FLAGS).expect("validated duplicate information") & ntfs_rs::std_info::REPARSE_POINT != 0 {
        info
    } else {
        &info[..info.len() - std::mem::size_of::<u16>()]
    }
}

/// Resolve the live duplicated metadata through the validated base family.
/// Cached FILE_NAME values are unsuitable because data and timestamp changes
/// can legitimately leave them stale until the next namespace operation.
pub(crate) fn filename_index_information<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    number: u64,
    upcase: Option<&[u8]>,
) -> io::Result<([u8; 56], Option<Vec<Vec<u8>>>)> {
    let family = RepairFamily::load(volume, mft, number)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    if record.local_attribute(0x10, &[])?.is_none() {
        return Err(reject("file has no standard information for index metadata"));
    }
    let projected = if number >= 16 && record.flags()? & 2 == 0 {
        metadata::filename_alias_projection(&record, upcase)?
    } else {
        None
    };
    Ok((ntfs_rs::filename_metadata::duplicated_information(volume, &record)?, projected))
}

pub(crate) fn audit_system_metadata_with_index_check<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    mode: checker::consistency::IndexCheck,
    upcase: Option<&[u8]>,
    emit: &mut impl FnMut(&'static str, Option<u64>, String, bool),
) -> io::Result<()> {
    // Physical reference counts and alias normalization can be informational.
    // A pending quota rescan is persistent status, not a structural error.
    // Index keys still use the effective family identities.
    metadata::audit(volume, mft, mode, upcase, &mut |code, number, detail| {
        let is_error = !matches!(
            code,
            "hardlink-count-invalid"
                | "filename-alias-invalid"
                | "quota-rescan-required"
                | "quota-usage-rescan"
                | "quota-sid-rescan"
        );
        emit(code, number, detail, is_error)
    })
}

pub(super) use ntfs_rs::change_journal::{
    CONFIG_BYTES as USN_MAX_BYTES,
    ID_OFFSET as USN_ID_OFFSET,
    LOW_OFFSET as USN_LOW_OFFSET,
    PAGE_BYTES as USN_PAGE_BYTES,
    ALIGNMENT as USN_ALIGNMENT,
    MAJOR_OFFSET as USN_MAJOR_OFFSET,
    V2_MAJOR as USN_V2_MAJOR,
    V4_MAJOR as USN_V4_MAJOR,
    V2_BYTES as USN_V2_BYTES,
    V4_BYTES as USN_V4_BYTES,
    V2_NUMBER_OFFSET as USN_V2_NUMBER_OFFSET,
    WIDE_NUMBER_OFFSET as USN_WIDE_NUMBER_OFFSET,
    V2_NAME_LENGTH as USN_V2_NAME_LENGTH,
    V2_NAME_OFFSET as USN_V2_NAME_OFFSET,
    EXTENT_COUNT as USN_EXTENT_COUNT,
    EXTENT_SIZE as USN_EXTENT_SIZE,
    EXTENT_BYTES as USN_EXTENT_BYTES,
    J_NAME as USN_J_NAME,
    MAX_NAME as USN_MAX_NAME,
};
pub(super) const USN_RESTART_ALIGNMENT: u64 = 8192;
pub(super) const USN_COMMON_BYTES: usize = 8;
pub(super) const USN_V3_MAJOR: u16 = 3;
pub(super) const USN_V3_BYTES: usize = 76;
pub(super) const USN_V3_NAME_LENGTH: usize = 72;
pub(super) const USN_V3_NAME_OFFSET: usize = 74;
pub(super) const USN_EXTENT_LENGTH: usize = 8;
pub(super) const USN_ADVANCE_BYTES: u64 = 64 * 1024;
pub(super) const USN_ADVANCE_LIMIT: u64 = 2 * 1024 * 1024 * 1024 * 1024;

pub(super) fn usn_damaged<R: ReadAt>(volume: &mut Volume<R>, j: Attribute<'_>, config: &[u8; USN_MAX_BYTES]) -> io::Result<bool> {
    use ntfs_rs::{bytes::u16_at, runlist::DataRuns};
    let end = j.data_size()?;
    let low = u64_at(config, USN_LOW_OFFSET)?;
    if !j.nonresident
        || j.flags()? & !ntfs_rs::mft::attribute_layout::SPARSE != 0
        || u64_at(config, USN_ID_OFFSET)? == 0
        || low > end
        || low % USN_ALIGNMENT != 0
        || end % USN_ALIGNMENT != 0
    {
        return Ok(true);
    }
    let cluster = u64::from(volume.boot.cluster_bytes);
    let mut allocated_seen = false;
    for extent in DataRuns::new(j.data_runs()?, j.first_vcn()?) {
        let extent = extent?;
        let start = extent.vcn.checked_mul(cluster).ok_or_else(|| reject("USN run offset overflow"))?;
        if start >= end {
            break;
        }
        let extent_end = extent
            .vcn
            .checked_add(extent.len)
            .and_then(|n| n.checked_mul(cluster))
            .ok_or_else(|| reject("USN run end overflow"))?
            .min(end);
        if extent_end <= low {
            continue;
        }
        if extent.lcn.is_none() && allocated_seen {
            return Ok(true);
        }
        allocated_seen |= extent.lcn.is_some();
    }
    let mut expected = low;
    let mut started = false;
    for extent in DataRuns::new(j.data_runs()?, j.first_vcn()?) {
        if expected == end {
            break;
        }
        let extent = extent?;
        let start = extent.vcn.checked_mul(cluster).ok_or_else(|| reject("USN run offset overflow"))?;
        let limit = extent
            .vcn
            .checked_add(extent.len)
            .and_then(|n| n.checked_mul(cluster))
            .ok_or_else(|| reject("USN run end overflow"))?
            .min(end);
        if limit <= expected {
            continue;
        }
        if extent.lcn.is_none() {
            if started {
                return Ok(true);
            }
            expected = limit;
            continue;
        }
        if expected < start {
            return Ok(true);
        }
        while expected < limit {
            let page_end = (expected / USN_PAGE_BYTES + 1)
                .checked_mul(USN_PAGE_BYTES)
                .ok_or_else(|| reject("USN page offset overflow"))?
                .min(end);
            let count = usize::try_from(page_end - expected).map_err(|_| reject("USN page size overflow"))?;
            let mut page = vec![0; count];
            volume.read_attribute(j, expected, &mut page)?;
            let mut at = 0;
            while at < page.len() {
                let remaining = page.len() - at;
                if remaining < USN_COMMON_BYTES || u32_at(&page, at)? == 0 {
                    if page[at..].iter().any(|byte| *byte != 0) {
                        return Ok(true);
                    }
                    break;
                }
                let length = u32_at(&page, at)? as usize;
                let major = u16_at(&page, at + USN_MAJOR_OFFSET)?;
                if major < USN_V2_MAJOR
                    || length < USN_COMMON_BYTES
                    || length as u64 % USN_ALIGNMENT != 0
                    || length > remaining
                {
                    return Ok(true);
                }
                let record = &page[at..at + length];
                let minimum = match major {
                    USN_V2_MAJOR => USN_V2_BYTES,
                    USN_V3_MAJOR => USN_V3_BYTES,
                    USN_V4_MAJOR => USN_V4_BYTES + USN_EXTENT_BYTES,
                    _ => USN_COMMON_BYTES,
                };
                if length < minimum {
                    return Ok(true);
                }
                if matches!(major, USN_V2_MAJOR..=USN_V4_MAJOR) {
                    let number_at = if major == USN_V2_MAJOR { USN_V2_NUMBER_OFFSET } else { USN_WIDE_NUMBER_OFFSET };
                    if u64_at(record, number_at)? != expected + at as u64 {
                        return Ok(true);
                    }
                }
                if matches!(major, USN_V2_MAJOR | USN_V3_MAJOR) {
                    let (length_at, offset_at) = if major == USN_V2_MAJOR {
                        (USN_V2_NAME_LENGTH, USN_V2_NAME_OFFSET)
                    } else {
                        (USN_V3_NAME_LENGTH, USN_V3_NAME_OFFSET)
                    };
                    let size = u16_at(record, length_at)? as usize;
                    let name_at = u16_at(record, offset_at)? as usize;
                    if size % std::mem::size_of::<u16>() != 0
                        || name_at < minimum
                        || name_at % std::mem::size_of::<u16>() != 0
                        || name_at + size > length
                    {
                        return Ok(true);
                    }
                } else if major == USN_V4_MAJOR {
                    let count = u16_at(record, USN_EXTENT_COUNT)? as usize;
                    let width = u16_at(record, USN_EXTENT_SIZE)? as usize;
                    if count == 0 || width < USN_EXTENT_BYTES || USN_V4_BYTES + count * width > length {
                        return Ok(true);
                    }
                    for index in 0..count {
                        let at = USN_V4_BYTES + index * width;
                        let offset = i64::from_le_bytes(record[at..at + USN_EXTENT_LENGTH].try_into().unwrap());
                        let span = i64::from_le_bytes(
                            record[at + USN_EXTENT_LENGTH..at + USN_EXTENT_BYTES].try_into().unwrap(),
                        );
                        if offset < 0 || span <= 0 || offset.checked_add(span).is_none() {
                            return Ok(true);
                        }
                    }
                }
                // Future versions retain their framed bytes; known fields stay bounded.
                at += length;
                started = true;
            }
            expected = page_end;
        }
    }
    Ok(expected != end)
}

pub(super) fn largest_file_usn<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<u64> {
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = data.initialized_size()? / u64::from(volume.boot.record_bytes);
    let mut cache = (u64::MAX, [0; models::BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    let mut largest = 0;
    for number in 0..slots {
        if !bitmap_bit(volume, bitmap, number, slots, &mut cache)? {
            continue;
        }
        volume.read_mft_record(mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
        if record.base_file_reference()? != 0 {
            continue;
        }
        let family = RepairFamily::load(volume, mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        if let Some(si) = record.local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])? {
            let value = si.resident_value()?;
            if value.len() == semantic::SI_MODERN_BYTES {
                largest = largest.max(u64_at(value, semantic::SI_USN_OFFSET)?);
            }
        }
    }
    Ok(largest)
}

pub(super) fn usn_advance_position(largest: u64) -> u64 {
    largest
        .checked_add(USN_ALIGNMENT)
        .and_then(|n| n.checked_add(USN_ADVANCE_BYTES - 1))
        .map(|n| n / USN_ADVANCE_BYTES * USN_ADVANCE_BYTES)
        .filter(|n| *n <= USN_ADVANCE_LIMIT)
        .unwrap_or(0)
}



// Invalid history has no replacement records. Publish a sparse valid boundary;
// the original source or durable preimages retain its previous storage mapping.
pub(super) fn usn_repairs(source: &Path, boot: BootSector, patches: &mut RepairPlan, nt4_mount: bool) -> io::Result<()> {
    use ntfs_rs::{mft::attribute_layout as af, record_edit as edit, runlist::Extent};
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let largest = largest_file_usn(&mut volume, &mft)?;
    let Some(number) = extend_metadata_file(&mut volume, &mft, "$UsnJrnl")? else {
        drop(volume);
        if largest != 0 {
            metadata::reset_usns(source, boot, patches)?;
        }
        return Ok(());
    };
    let family = RepairFamily::load(&mut volume, &mft, number)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    let max = record.local_attribute(ATTR_DATA, USN_MAX_NAME)?;
    let j = record.local_attribute(ATTR_DATA, USN_J_NAME)?;
    let mut config = [0; USN_MAX_BYTES];
    if let Some(max) = max {
        if max.flags()? != 0 {
            return Err(reject("unsupported USN parameter storage flags"));
        }
        let count = usize::try_from(max.data_size()?.min(USN_MAX_BYTES as u64)).unwrap();
        volume.read_attribute(max, 0, &mut config[..count])?;
    }
    let full_max = max.is_some_and(|a| a.data_size().is_ok_and(|n| n >= USN_MAX_BYTES as u64));
    let mut damaged = !full_max || j.is_none();
    if let Some(j) = j {
        if j.nonresident && j.flags()? & !af::SPARSE == 0 {
            damaged |= usn_damaged(&mut volume, j, &config)?;
            damaged |= largest != 0 && largest >= j.data_size()?;
        } else {
            damaged = true;
        }
    }
    let fix_sparse = j.is_some_and(|j| j.flags().is_ok_and(|flags| flags == 0));
    if !damaged && !fix_sparse && !nt4_mount {
        return Ok(());
    }
    let cluster = u64::from(boot.cluster_bytes);
    let mut low = usn_advance_position(largest);
    if nt4_mount {
        let end = j.map(|stream| stream.data_size()).transpose()?.unwrap_or(0);
        let boundary = end
            .checked_next_multiple_of(cluster.max(USN_RESTART_ALIGNMENT))
            .filter(|boundary| *boundary <= i64::MAX as u64 && (!damaged || *boundary <= USN_ADVANCE_LIMIT))
            .ok_or_else(|| reject("change-journal boundary out of range"))?;
        low = if damaged { low.max(boundary) } else { boundary };
    }
    let old_id = u64_at(&config, USN_ID_OFFSET)?;
    if nt4_mount {
        let mut id = patches.recovery_created.max(1);
        if id == old_id {
            id = old_id.wrapping_add(1).max(1);
        }
        config[USN_ID_OFFSET..USN_LOW_OFFSET].copy_from_slice(&id.to_le_bytes());
    } else if damaged && (old_id == 0 || (low == 0 && largest != 0)) {
        let id = if old_id == 0 { patches.recovery_created.max(1) } else { old_id.wrapping_add(1).max(1) };
        config[USN_ID_OFFSET..USN_LOW_OFFSET].copy_from_slice(&id.to_le_bytes());
    }
    if damaged || nt4_mount {
        config[USN_LOW_OFFSET..USN_MAX_BYTES].copy_from_slice(&low.to_le_bytes());
    }
    let (runs, data, initialized) = if damaged {
        let runs = if low == 0 { Vec::new() } else { vec![Extent { vcn: 0, lcn: None, len: low.div_ceil(cluster) }] };
        (runs, low, low)
    } else {
        let j = j.unwrap();
        let mut runs = ntfs_rs::runlist::DataRuns::new(j.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
        if nt4_mount {
            // The old journal generation is no longer readable. Keep any preallocated tail
            // for the next generation, including the remainder of a run crossing the boundary.
            let first = low / cluster;
            runs.retain_mut(|run| {
                let skip = first.saturating_sub(run.vcn).min(run.len);
                run.vcn += skip;
                run.len -= skip;
                run.lcn = run.lcn.map(|lcn| lcn + skip);
                run.len != 0
            });
            if first != 0 {
                runs.insert(0, Extent { vcn: 0, lcn: None, len: first });
            }
            (runs, low, low)
        } else {
            (runs, j.data_size()?, j.initialized_size()?)
        }
    };
    let clusters = runs.last().map_or(0, |run| run.vcn + run.len);
    let coverage = clusters.checked_mul(cluster).ok_or_else(|| reject("change-journal size overflow"))?;
    let physical = runs.iter().filter(|run| run.lcn.is_some()).map(|run| run.len * cluster).sum();
    let mut sparse = vec![0; boot.record_bytes as usize];
    let used = edit::build_nonresident(ATTR_DATA, USN_J_NAME, &runs, coverage, data, initialized, &mut sparse)?;
    sparse.truncate(used);
    edit::p16(&mut sparse, af::FLAGS_OFFSET, af::SPARSE)?;
    edit::p16(&mut sparse, af::COMPRESSION_UNIT_OFFSET, af::COMPRESSION_UNIT_SHIFT)?;
    edit::p64(&mut sparse, af::COMPRESSED_SIZE_OFFSET, physical)?;
    let mut changes = vec![StreamChange::replace(sparse)?];
    let mut extra = RepairPlan::new(patches.length)?;
    if damaged || nt4_mount {
        if let Some(max) = max.filter(|a| a.nonresident && a.data_size().is_ok_and(|n| n >= USN_MAX_BYTES as u64)) {
            stage_overwrite(&mut volume, max, 0, &config, &mut extra)?;
        } else {
            let mut value = max
                .filter(|a| !a.nonresident)
                .map(|a| a.resident_value().map(Vec::from))
                .transpose()?
                .unwrap_or_default();
            value.resize(value.len().max(USN_MAX_BYTES), 0);
            value[..USN_MAX_BYTES].copy_from_slice(&config);
            changes.push(StreamChange::resident(ATTR_DATA, USN_MAX_NAME, &value)?);
        }
    }
    let mut space = RepairSpace::new(&mut volume, &mft)?;
    let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
    drop(volume);
    if !commit_store(result, extra, source, boot, patches)? {
        return usn_repairs(source, boot, patches, nt4_mount);
    }
    if damaged && low == 0 && largest != 0 {
        metadata::reset_usns(source, boot, patches)?;
    }
    Ok(())
}

// Windows sets volume flag 0x0010 while it deletes the change journal and its
// checker finishes an interrupted deletion: the journal file goes away and no
// file keeps a sequence number into it. The $Extend entry and the journal's
// clusters are left to the directory and allocation phases that follow.
pub(super) fn usn_deletion(source: &Path, boot: ntfs_rs::boot::BootSector, patches: &mut RepairPlan) -> io::Result<()> {
    let mut extra = RepairPlan::new(patches.length)?;
    {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        if planned_volume_info(&mut volume, &mft)?.flags & ntfs_rs::volume_info::VOLUME_DELETE_USN_UNDERWAY == 0 {
            return Ok(());
        }
        let mut raw = vec![0; boot.record_bytes as usize];
        let data = mft.stream(ATTR_DATA, &[])?;
        if let Some(number) = extend_metadata_file(&mut volume, &mft, "$UsnJrnl")? {
            volume.read_mft_record(&mft, number, &mut raw)?;
            let sequence = MftRecord::parse(&mut raw, boot.bytes_per_sector)?.sequence_number()?;
            let reference = number | (u64::from(sequence) << 48);
            for (member, (before, mut after)) in repair_members(&mut volume, &mft, reference)? {
                let member = ntfs_rs::mft::reference_number(member);
                retire_record(&mut volume, &mft, member, &before, &mut after, &mut extra, false)?;
                protect_mft_record(&mut after, boot.bytes_per_sector)?;
                repair_record_patch(&mut volume, data, member, &before, &after, &mut extra)?;
            }
        }
    }
    compose_plan(patches, extra)?;
    metadata::reset_usns(source, boot, patches)
}

