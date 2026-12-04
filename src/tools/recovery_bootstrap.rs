//! Module: slate_ntfs_tools::recovery_io::bootstrap
//! Purpose: Validate and repair boot sectors and mirrored critical MFT records.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that resolves authoritative boot geometry and
//!     critical mirror records before structural planning or journal verification.

use super::*;

pub(super) const SECTOR_BYTES: usize = NTFS_SECTOR_BYTES;
/// Each protected 512-byte stride ends with one update-sequence word.
pub(super) const USA_WORD_BYTES: usize = std::mem::size_of::<u16>();
pub(super) const SECTOR_TAIL: usize = SECTOR_BYTES - USA_WORD_BYTES;
/// Logical sector sizes probed for a terminal backup boot sector.
pub(super) const BACKUP_SECTOR_SIZES: [u64; 4] = [512, 1024, 2048, 4096];
pub(super) const ATTRIBUTE_ALIGNMENT: usize = ntfs_rs::mft::attribute_layout::ALIGNMENT;

pub(super) fn u16_field(raw: &[u8], at: usize) -> io::Result<u16> {
    Ok(ntfs_rs::bytes::u16_at(raw, at)?)
}

/// Reserved records carry the sequence of their checked slot, minimum one.
pub(super) fn reserved_sequence(number: u64) -> u16 {
    number.max(1) as u16
}

pub(super) fn put_u16(raw: &mut [u8], at: usize, value: u16) {
    raw[at..at + USA_WORD_BYTES].copy_from_slice(&value.to_le_bytes());
}

/// Bytes [at, at + count words) of the update-sequence array, cleared for comparison.
pub(super) fn clear_usa(raw: &mut [u8]) -> ntfs_rs::Result<()> {
    let at = usize::from(ntfs_rs::bytes::u16_at(raw, record_layout::USA_OFFSET)?);
    let count = usize::from(ntfs_rs::bytes::u16_at(raw, record_layout::USA_COUNT_OFFSET)?);
    raw[at..at + USA_WORD_BYTES * count].fill(0);
    Ok(())
}

// Conflicting valid copies have no established authority and must be refused.
// Complementary sectors can recover a record even when neither copy is intact,
// but generation, LSN, sequence and USA evidence must agree. Never combine
// two valid but different versions of a sector.
pub(super) fn reconstruct_mirror_sectors(primary: &[u8], mirror: &[u8], sector: u16) -> io::Result<Vec<u8>> {
    if primary.len() != mirror.len() || primary.len() % SECTOR_BYTES != 0 {
        return Err(reject("mirror geometry differs"));
    }
    let first = usize::from(u16_field(primary, record_layout::FIRST_ATTRIBUTE_OFFSET)?);
    let usa = usize::from(u16_field(primary, record_layout::USA_OFFSET)?);
    let count = usize::from(u16_field(primary, record_layout::USA_COUNT_OFFSET)?);
    let minimum_usa = if usa == usize::from(record_layout::LEGACY_USA) {
        usize::from(record_layout::LEGACY_USA)
    } else {
        record_layout::HEADER_BYTES
    };
    if first < record_layout::HEADER_BYTES
        || first > SECTOR_TAIL
        || count != primary.len() / SECTOR_BYTES + 1
        || usa < minimum_usa
        || usa + count * USA_WORD_BYTES > first
        || primary.get(..first) != mirror.get(..first)
        || !primary.starts_with(b"FILE")
    {
        return Err(reject("damaged mirror copies lack matching generation and fixup evidence"));
    }
    let token = &primary[usa..usa + USA_WORD_BYTES];
    let mut result = primary.to_vec();
    for at in (0..primary.len()).step_by(SECTOR_BYTES) {
        let a = &primary[at..at + SECTOR_BYTES];
        let b = &mirror[at..at + SECTOR_BYTES];
        match (&a[SECTOR_TAIL..] == token, &b[SECTOR_TAIL..] == token) {
            (true, true) if a != b => return Err(reject("surviving mirrored sectors disagree")),
            (true, _) => {}
            (false, true) => result[at..at + SECTOR_BYTES].copy_from_slice(b),
            (false, false) => return Err(reject("both copies lost the same MFT sector; evidence preserved")),
        }
    }
    let mut decoded = result.clone();
    MftRecord::parse(&mut decoded, sector)?;
    ntfs_rs::record_edit::validate(&decoded)?;
    Ok(result)
}

// Valid redundant records may differ in publication LSN and cached times.
// Every other header, attribute and value byte must still agree.
pub(super) fn bootstrap_metadata_matches(primary: &[u8], mirror: &[u8]) -> io::Result<bool> {
    use ntfs_rs::std_info;

    if primary.len() != mirror.len() {
        return Ok(false);
    }
    let times = |raw: &[u8]| -> io::Result<Option<std::ops::Range<usize>>> {
        let record = MftRecord::from_decoded(raw)?;
        let Some(attribute) = record.local_attribute(std_info::SI, &[])? else {
            return Ok(None);
        };
        let length = attribute.resident_value().map(|value| value.len());
        if attribute.nonresident || !matches!(length?, std_info::LEGACY_BYTES | std_info::CURRENT_BYTES) {
            return Ok(None);
        }
        let start = attribute.record_offset() + attribute.resident_value_offset()?;
        Ok(Some(start..start + std_info::TIMES_BYTES))
    };
    let (Some(primary_times), Some(mirror_times)) = (times(primary)?, times(mirror)?) else {
        return Ok(false);
    };
    if primary_times != mirror_times {
        return Ok(false);
    }
    let lsn = record_layout::LSN_OFFSET..record_layout::LSN_END;
    Ok(primary
        .iter()
        .zip(mirror)
        .enumerate()
        .all(|(offset, (a, b))| a == b || lsn.contains(&offset) || primary_times.contains(&offset)))
}

// A power cut between primary and mirror dirty-flag writes leaves two intact
// $Volume copies differing only in VOLUME_IS_DIRTY; keep the dirty copy.
pub(super) fn volume_dirty_copy<'a>(
    primary: &[u8],
    backup: &[u8],
    original: &'a [u8],
    mirror: &'a [u8],
) -> io::Result<Option<&'a [u8]>> {
    use ntfs_rs::volume_info::{VolumeInfo, ATTR_VOLUME_INFORMATION, VOLUME_FLAGS_OFFSET, VOLUME_IS_DIRTY};

    let primary_record = MftRecord::from_decoded(primary)?;
    let backup_record = MftRecord::from_decoded(backup)?;
    let (Ok(primary_info), Ok(backup_info)) =
        (VolumeInfo::from_record(&primary_record), VolumeInfo::from_record(&backup_record))
    else {
        return Ok(None);
    };
    if (primary_info.flags | VOLUME_IS_DIRTY) != (backup_info.flags | VOLUME_IS_DIRTY) {
        return Ok(None);
    }
    let primary_attr = primary_record.stream(ATTR_VOLUME_INFORMATION, &[])?;
    let backup_attr = backup_record.stream(ATTR_VOLUME_INFORMATION, &[])?;
    let primary_at = primary_attr.record_offset() + primary_attr.resident_value_offset()? + VOLUME_FLAGS_OFFSET;
    let backup_at = backup_attr.record_offset() + backup_attr.resident_value_offset()? + VOLUME_FLAGS_OFFSET;
    if primary_at != backup_at {
        return Ok(None);
    }
    let merged = (primary_info.flags | VOLUME_IS_DIRTY).to_le_bytes();
    let mut primary_merged = primary.to_vec();
    let mut backup_merged = backup.to_vec();
    primary_merged[primary_at..primary_at + 2].copy_from_slice(&merged);
    backup_merged[backup_at..backup_at + 2].copy_from_slice(&merged);
    if !bootstrap_metadata_matches(&primary_merged, &backup_merged)? {
        return Ok(None);
    }
    Ok(Some(if primary_info.is_dirty() { original } else { mirror }))
}

// Resolve boot authority independently of mutable MFT publication during resume.
pub(crate) fn bootstrap_boot(source: &Path) -> io::Result<(ntfs_rs::boot::BootSector, Vec<Patch>)> {
    use ntfs_rs::boot::{BootSector, BOOT_SECTOR_BYTES};

    let file = crate::linux::open_image(source)?;
    let length = image_length(&file)?;
    let mut image = Image(file);
    let mut primary = vec![0; BOOT_SECTOR_BYTES];
    image.read_exact_at(0, &mut primary)?;
    if let Ok(boot) = BootSector::parse(&primary) {
        let sector = u64::from(boot.bytes_per_sector);
        let backup_at = boot.total_sectors.checked_mul(sector).ok_or_else(|| reject("boot geometry overflow"))?;
        if backup_at.checked_add(sector) != Some(length) {
            return Err(reject("repair requires an exact volume image including its backup boot sector"));
        }
        primary.resize(sector as usize, 0);
        image.read_exact_at(0, &mut primary)?;
        let mut backup = vec![0; primary.len()];
        image.read_exact_at(backup_at, &mut backup)?;
        if primary == backup {
            return Ok((boot, Vec::new()));
        }
        if let Ok(mut backup_boot) = BootSector::parse(&backup) {
            // The primary owns its serial and boot code when both copies
            // describe the same geometry and metadata locations.

            backup_boot.serial_number = boot.serial_number;
            if backup_boot != boot {
                return Err(reject("valid boot sectors describe different geometry or metadata locations"));
            }
        }
        return Ok((boot, vec![Patch::new(backup_at, backup, primary)]));
    }
    let mut found = None;
    for sector in BACKUP_SECTOR_SIZES {
        let Some(at) = length.checked_sub(sector) else {
            continue;
        };
        let mut backup = vec![0; sector as usize];
        image.read_exact_at(at, &mut backup)?;
        let Ok(boot) = BootSector::parse(&backup) else {
            continue;
        };
        if u64::from(boot.bytes_per_sector) != sector || boot.total_sectors.checked_mul(sector) != Some(at) {
            continue;
        }
        if found.is_some() {
            return Err(reject("multiple backup boot geometries validate"));
        }
        primary.resize(sector as usize, 0);
        image.read_exact_at(0, &mut primary)?;
        found = Some((boot, vec![Patch::new(0, primary.clone(), backup)]));
    }
    found.ok_or_else(|| reject("no valid primary or terminal backup boot sector"))
}

/// Inspect the $MFT base record's own mapping and bitmap descriptors.
pub(super) fn mft_base_needs_family_rebuild(record: &MftRecord<'_>, record_bytes: u64) -> io::Result<bool> {
    let mut minimum_bitmap = 0;
    let mut minimum_actual_bitmap = 0;
    let mut mft_size_mismatch = false;
    for attribute in record.attributes() {
        let attribute = attribute?;
        if attribute.kind == ATTR_DATA && attribute.name_utf16le()?.is_empty() {
            mft_size_mismatch |= attribute.data_size()? != attribute.initialized_size()?;
            let slots = attribute.initialized_size()? / record_bytes;
            minimum_bitmap = slots.div_ceil(u64::BITS.into()) * std::mem::size_of::<u64>() as u64;
            minimum_actual_bitmap = slots.div_ceil(u8::BITS.into());
        }
    }
    let (mut has_list, mut has_bitmap, mut resident_bitmap) = (false, false, false);
    let (mut bitmap_size_invalid, mut bitmap_actual_missing) = (false, false);
    for attribute in record.attributes() {
        let attribute = attribute?;
        has_list |= attribute.kind == ATTR_ATTRIBUTE_LIST;
        if attribute.kind != ATTR_BITMAP || !attribute.name_utf16le()?.is_empty() {
            continue;
        }
        has_bitmap = true;
        resident_bitmap |= !attribute.nonresident;
        let (size, initialized) = (attribute.data_size()?, attribute.initialized_size()?);
        bitmap_size_invalid |=
            size % std::mem::size_of::<u64>() as u64 != 0 || size < minimum_bitmap || initialized < minimum_bitmap;
        bitmap_actual_missing |= initialized < minimum_actual_bitmap;
    }
    // Missing real bits need checked record-state derivation;
    // reserved resident padding alone can grow locally.

    Ok(has_list
        || mft_size_mismatch
        || bitmap_actual_missing
        || (bitmap_size_invalid && !resident_bitmap)
        || !has_bitmap)
}

// A framed critical record can lack its required payload. Other surviving
// attributes must agree before the complete redundant copy gains authority.
pub(super) fn critical_payload_present(raw: &[u8], number: u64) -> io::Result<bool> {
    let record = MftRecord::from_decoded(raw)?;
    if number == system_record::VOLUME {
        return Ok(ntfs_rs::volume_info::VolumeInfo::from_record(&record).is_ok());
    }
    let mut found = false;
    for item in record.attributes() {
        let attr = item?;
        if attr.kind == ATTR_DATA && attr.name_utf16le()?.is_empty() {
            if found || !attr.nonresident || attr.first_vcn()? != 0 {
                return Ok(false);
            }
            found = true;
        }
    }
    Ok(found)
}

pub(super) fn critical_residual_matches(primary: &[u8], mirror: &[u8], number: u64) -> io::Result<bool> {
    let kind = if number == system_record::VOLUME { ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION } else { ATTR_DATA };
    let without_payload = |raw: &[u8]| -> io::Result<Vec<u8>> {
        let mut image = raw.to_vec();
        let offsets = MftRecord::from_decoded(&image)?
            .attributes()
            .collect::<ntfs_rs::Result<Vec<_>>>()?
            .into_iter()
            .filter(|attr| attr.kind == kind && attr.name_utf16le().is_ok_and(|name| name.is_empty()))
            .map(|attr| attr.record_offset())
            .collect::<Vec<_>>();
        for offset in offsets.into_iter().rev() {
            ntfs_rs::record_edit::remove(&mut image, offset)?;
        }
        Ok(image)
    };
    bootstrap_metadata_matches(&without_payload(primary)?, &without_payload(mirror)?)
}

pub(super) fn bootstrap_repairs(source: &Path) -> io::Result<(ntfs_rs::boot::BootSector, Vec<Patch>)> {
    use family::MftMappingState;

    let (boot, mut patches) = bootstrap_boot(source)?;
    let mut image = Image::open(source)?;
    let record_bytes = u64::from(boot.record_bytes);
    let sector = u64::from(boot.bytes_per_sector);
    let mirror_at = boot.mft_mirror_lcn * u64::from(boot.cluster_bytes);
    let mirror_slots = system_record::MIRRORED.max(u64::from(boot.cluster_bytes / boot.record_bytes));
    let bytes = mirror_slots * record_bytes;
    let main_at = boot.mft_byte_offset()?;
    let volume_end = boot.total_sectors * sector;
    if main_at < sector
        || mirror_at < sector
        || main_at.checked_add(bytes).is_none_or(|end| end > volume_end)
        || mirror_at.checked_add(bytes).is_none_or(|end| end > volume_end)
        || (main_at < mirror_at + bytes && mirror_at < main_at + bytes)
    {
        return Err(reject("invalid or overlapping MFT bootstrap locations"));
    }
    let ready = |raw: &mut [u8]| -> io::Result<bool> {
        let record = MftRecord::parse(raw, boot.bytes_per_sector)?;
        Ok(family::mft_mapping_state(&record, boot)? == MftMappingState::Ready)
    };
    // The mirror reserves at least one cluster, but only the first four
    // critical records are required for bootstrap. Spare slots may be unused.

    for number in 0..system_record::MIRRORED {
        let mut original = vec![0; record_bytes as usize];
        let mut mirror = original.clone();
        let mut fragments = Vec::new();
        if number == system_record::MFT {
            image.read_exact_at(main_at, &mut original)?;
            fragments.push((main_at, 0, record_bytes as usize));
        } else {
            let mut volume = PlannedImage::volume(source, &patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let data = mft.stream(ATTR_DATA, &[])?;
            plan_nonresident_overwrite(data, boot, number * record_bytes, record_bytes, |span| {
                fragments.push((span.physical_offset, span.source_offset as usize, span.length as usize));
                Ok(())
            })?;
            volume.read_mft_record(&mft, number, &mut original)?;
        }
        let mirror_offset = mirror_at + number * record_bytes;
        image.read_exact_at(mirror_offset, &mut mirror)?;
        let normalize = |raw: &[u8]| -> ntfs_rs::Result<Vec<u8>> {
            let mut raw = raw.to_vec();
            let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            if record.flags()? & record_layout::IN_USE == 0
                || record.base_file_reference()? != 0
                || (number >= system_record::RESERVED && record.sequence_number()? == 0)
            {
                return Err(ntfs_rs::Error::InvalidRecord);
            }
            record.attributes().try_for_each(|attribute| attribute.map(|_| ()))?;
            let identity = record.physical_record_number()?;
            if identity.is_some_and(|identity| identity as u32 != number as u32) {
                return Err(ntfs_rs::Error::InvalidRecord);
            }
            // Reserved identities are determined by their checked slot.

            if number < system_record::RESERVED {
                put_u16(&mut raw, record_layout::SEQUENCE_OFFSET, reserved_sequence(number));
            }
            if identity.is_some() {
                put_u16(&mut raw, record_layout::NUMBER_HIGH_OFFSET, (number >> u32::BITS) as u16);
            }
            clear_usa(&mut raw)?;
            Ok(raw)
        };
        let mut primary_record = normalize(&original);
        let mut mirror_record = normalize(&mirror);
        if let (Ok(primary), Ok(backup)) = (&primary_record, &mirror_record) {
            let primary_ready = critical_payload_present(primary, number)?;
            let backup_ready = critical_payload_present(backup, number)?;
            if primary_ready != backup_ready {
                if !critical_residual_matches(primary, backup, number)? {
                    return Err(reject("critical copies disagree beyond the missing payload; authority is ambiguous"));
                }
                if primary_ready {
                    mirror_record = Err(ntfs_rs::Error::InvalidAttribute);
                } else {
                    primary_record = Err(ntfs_rs::Error::InvalidAttribute);
                }
            }
        }
        if let (true, Ok(primary), Ok(backup)) = (number == system_record::MFT, &primary_record, &mirror_record) {
            if primary == backup {
                let record = MftRecord::from_decoded(primary)?;
                let state = family::mft_mapping_state(&record, boot)?;
                let needs_family = mft_base_needs_family_rebuild(&record, record_bytes)?;
                let canonical = || -> io::Result<Vec<u8>> {
                    let mut canonical = primary.clone();
                    protect_mft_record(&mut canonical, boot.bytes_per_sector)?;
                    Ok(canonical)
                };
                let family_rebuild =
                    state == MftMappingState::Reconstruct || (state == MftMappingState::Ready && needs_family);
                if family_rebuild {
                    // Validate the family before dependent reads. Already
                    // canonical descriptors need no family publication.

                    let restored = family::reconstruct_mft_family(source, boot, &patches, &canonical()?)?;
                    if !restored.is_empty() {
                        let mut reader =
                            PlannedImage { image: PlannedImage::open(source, &patches)?, patches: &restored };
                        let mut raw = vec![0; record_bytes as usize];
                        reader.read_exact_at(main_at, &mut raw)?;
                        if !ready(&mut raw)? {
                            return Err(reject("consolidated MFT lacks its critical anchor"));
                        }
                        patches.extend(restored);
                        continue;
                    }
                }
                match state {
                    MftMappingState::Ready => {}
                    MftMappingState::WrongAnchor => {
                        return Err(reject("MFT mapping contradicts its critical-record anchor"));
                    }
                    MftMappingState::Reconstruct => {
                        // Intact redundant bases retain their other metadata.
                        // Rebuild a lost mapping before any dependent record read.

                        let mut reader = PlannedImage::open(source, &patches)?;
                        let mut restored = family::reconstruct_mft_data(&mut reader, boot, &canonical()?)?;
                        put_u16(&mut restored, record_layout::SEQUENCE_OFFSET, reserved_sequence(number));
                        if u16_field(&restored, record_layout::USA_OFFSET)? != record_layout::LEGACY_USA {
                            put_u16(&mut restored, record_layout::NUMBER_HIGH_OFFSET, 0);
                        }
                        if !ready(&mut restored.clone())? {
                            return Err(reject("reconstructed MFT mapping lacks its critical anchor"));
                        }
                        patches.push(Patch::new(main_at, original, restored.clone()));
                        patches.push(Patch::new(mirror_offset, mirror, restored));
                        continue;
                    }
                }
            }
        }
        let canonical_identity = |raw: &[u8]| -> io::Result<bool> {
            Ok((number >= system_record::RESERVED
                || u16_field(raw, record_layout::SEQUENCE_OFFSET)? == reserved_sequence(number))
                && (u16_field(raw, record_layout::USA_OFFSET)? == record_layout::LEGACY_USA
                    || u16_field(raw, record_layout::NUMBER_HIGH_OFFSET)? == (number >> u32::BITS) as u16))
        };
        let restored = match (primary_record, mirror_record) {
            (Ok(a), Ok(b)) if a == b => {
                if canonical_identity(&original)? && canonical_identity(&mirror)? {
                    None
                } else {
                    Some(original.clone())
                }
            }
            (Ok(primary), Ok(backup)) => {
                if !bootstrap_metadata_matches(&primary, &backup)? {
                    if number == system_record::VOLUME {
                        if let Some(dirty_copy) = volume_dirty_copy(&primary, &backup, &original, &mirror)? {
                            Some(dirty_copy.to_vec())
                        } else {
                            return Err(reject("valid MFT/mirror records disagree; authority is ambiguous"));
                        }
                    } else {
                        return Err(reject("valid MFT/mirror records disagree; authority is ambiguous"));
                    }
                } else {
                    if number == system_record::MFT {
                        let record = MftRecord::from_decoded(&primary)?;
                        if family::mft_mapping_state(&record, boot)? != MftMappingState::Ready {
                            return Err(reject("primary MFT lacks a validated critical-record mapping"));
                        }
                        let mut volume = PlannedImage::volume(source, &patches, boot)?;
                        let raw = checker::read_record(&mut volume, &record, system_record::VOLUME)?;
                        ntfs_rs::volume_info::VolumeInfo::from_record(&MftRecord::from_decoded(&raw)?)?;
                    }
                    Some(original.clone())
                }
            }
            (Err(_), Err(_)) => {
                let restored = reconstruct_mirror_sectors(&original, &mirror, boot.bytes_per_sector)?;
                normalize(&restored)?;
                Some(restored)
            }
            (Ok(_), Err(_)) => Some(original.clone()),
            (Err(_), Ok(_)) => Some(mirror.clone()),
        };
        if let Some(mut restored) = restored {
            // These fields precede every protected sector tail, so correcting
            // them preserves the validated update-sequence protection.

            if number < system_record::RESERVED {
                put_u16(&mut restored, record_layout::SEQUENCE_OFFSET, reserved_sequence(number));
            }
            // On the legacy layout these bytes hold USA, not an identity.

            if u16_field(&restored, record_layout::USA_OFFSET)? != record_layout::LEGACY_USA {
                put_u16(&mut restored, record_layout::NUMBER_HIGH_OFFSET, (number >> u32::BITS) as u16);
            }
            for (physical, start, length) in fragments {
                let range = start..start + length;
                if original[range.clone()] != restored[range.clone()] {
                    patches.push(Patch::new(physical, original[range.clone()].to_vec(), restored[range].to_vec()));
                }
            }
            if mirror != restored {
                patches.push(Patch::new(mirror_offset, mirror, restored.clone()));
            }
            if number == system_record::MFT {
                let mut decoded = restored.clone();
                let record = MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
                if mft_base_needs_family_rebuild(&record, record_bytes)? {
                    // A restored base may expose a family repair in the same plan.
                    // Complete it before dependent reads and publication checks.
                    let family = family::reconstruct_mft_family(source, boot, &patches, &restored)?;
                    patches.extend(family);
                }
            }
        }
    }
    // Confirm both bootstrap addresses against the restored stream mappings.
    // The physical mirror was validated above; its derived stream mapping is
    // repaired against that evidence by canonical_streams.

    let mut volume = PlannedImage::volume(source, &patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    checker::read_record(&mut volume, &mft, system_record::MFT_MIRROR)?;
    plan_nonresident_overwrite(mft.stream(ATTR_DATA, &[])?, boot, 0, record_bytes, |span| {
        if span.physical_offset != main_at + span.source_offset {
            return Err(ntfs_rs::Error::InvalidRunlist);
        }
        Ok(())
    })?;
    Ok((boot, patches))
}

