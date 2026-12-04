//! Module: slate_ntfs_tools::recovery_io::models::metadata
//! Purpose: Audit and repair filenames, links, reparse, security, and system tables.
//! Created: 2026-10-02
//! Architecture: Runs structural metadata passes over RepairFamily snapshots and
//!     composes validated patches into the active RepairPlan.

use super::CoreIo;
use super::*;
use ntfs_rs::index::COLLATION_FILENAME;
use ntfs_rs::mft::attribute_definition as attrdef;
use ntfs_rs::mft::system_record;
use ntfs_rs::{
    bytes::u16_at,
    record_edit as e,
    security::{
        sds_layout::{
            ALIGNMENT as SDS_ALIGNMENT, FIRST_SECURITY_ID, OFFSET_OFFSET as SDS_OFFSET_FIELD,
            PAIR_BYTES as SDS_PAIR_BYTES, PRIMARY_REGION_BYTES as SDS_MIRROR_REGION_BYTES,
        },
        DESCRIPTOR_HEADER_BYTES as SECURITY_DESCRIPTOR_HEADER_BYTES, MAX_SID_SUBAUTHORITIES, SDS_HEADER_BYTES,
        SID_HEADER_BYTES, SID_SUBAUTHORITY_BYTES,
    },
};
use ntfs_rs::{
    filename_metadata as filename,
    mft::{attribute_layout, record_layout},
};

use ntfs_rs::reparse::HEADER_BYTES as REPARSE_HEADER_BYTES;
const REPARSE_KEY_WORDS: usize = 3;
const REPARSE_KEY_BYTES: usize = REPARSE_KEY_WORDS * semantic::VIEW_U32_BYTES;
const DOS_NAME_UNITS: usize = 12;
const DOS_STEM_UNITS: usize = 8;
const DOS_EXTENSION_UNITS: usize = 3;
const ASCII_PRINTABLE_MIN: u16 = b' ' as u16;
const SI_FLAGS_OFFSET: usize = 32;
const SI_FLAGS_END: usize = SI_FLAGS_OFFSET + std::mem::size_of::<u32>();
const SI_SECURITY_ID_OFFSET: usize = 52;
const SI_TIMES_BYTES: usize = SI_FLAGS_OFFSET;
const TIME_BYTES: usize = std::mem::size_of::<u64>();
const RESIDENT_INDEXED_OFFSET: usize = 22;
const RESIDENT_INDEXED: u8 = 1;
const RECORD_LINKS_OFFSET: usize = 18;
const ORPHAN_NAME_UNITS: usize = 240;
const ORPHAN_ORDINAL_UNITS: usize = 8;
const ORPHAN_ORDINAL_END: usize = filename::HEADER_BYTES + ORPHAN_ORDINAL_UNITS * filename::CODE_UNIT_BYTES;
const FALLBACK_DIRECTORY_MIN_UNITS: usize = 11;
const FALLBACK_DIRECTORY_PREFIX_UNITS: usize = 3;
const CHK_SUFFIX_UNITS: usize = 4;
const DECIMAL_RADIX: u32 = 10;
const HEX_DIGIT_BITS: u32 = 4;
const DIGIT_ZERO: u16 = b'0' as u16;
const DIGIT_NINE: u16 = b'9' as u16;
const HEX_A: u16 = b'A' as u16;
const HEX_F: u16 = b'F' as u16;
const RECOVERY_FOLDER_UNITS: usize = 9;
const RECOVERY_FOLDER_PREFIX_UNITS: usize = 6;
const RECOVERY_FOLDER_DIGITS: u32 = 3;
const RECOVERY_FOLDER_COUNT: usize = (DECIMAL_RADIX as usize).pow(RECOVERY_FOLDER_DIGITS);
const RECOVERY_DIRECTORY_FLAGS: u32 = ntfs_rs::std_info::HIDDEN | ntfs_rs::std_info::SYSTEM;
const NEW_INDEX_ROOT_ROOM: usize = 128;
const FIRST_PRUNABLE_SECURITY_ID: u64 = 260;
const EA_INFORMATION_BYTES: usize = 8;
const SID_REVISION_OFFSET: usize = 0;
const SID_COUNT_OFFSET: usize = 1;
const ALIAS_PAIR_MEMBERS: usize = 2;
const MAX_ATTRDEF_STREAM_BYTES: u64 = 16 * 1024 * 1024;
const UPCASE_CHECKSUM_OFFSET: usize = ntfs_rs::upcase::INFORMATION_CHECKSUM_OFFSET;
const UPCASE_CHECKSUM_BYTES: usize = ntfs_rs::upcase::INFORMATION_CHECKSUM_BYTES;

const R: &[u8] = b"$\0R\0";
const O: &[u8] = b"$\0O\0";
const UPCASE_INFO: &[u8] = b"$\0I\0n\0f\0o\0";

fn base_numbers<Rd: ReadAt>(volume: &mut Volume<Rd>, mft: &MftRecord<'_>) -> io::Result<File> {
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    let mut rows = checker::consistency::DiskInventory::new();
    for number in 0..slots {
        if !bitmap_bit(volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
        if record.base_file_reference()? == 0 {
            rows.push([number, 0, 0, 0])?;
        }
    }
    rows.finish()
}

fn planned_base_numbers(source: &Path, boot: ntfs_rs::boot::BootSector, patches: &RepairPlan) -> io::Result<File> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    base_numbers(&mut volume, &MftRecord::from_decoded(&zero)?)
}

fn reparse_tag<Rd: ReadAt>(volume: &mut Volume<Rd>, record: &MftRecord<'_>) -> io::Result<Option<u32>> {
    let Some(attr) = record.local_attribute(ntfs_rs::reparse::ATTR_REPARSE, &[])? else {
        return Ok(None);
    };
    let size = attr.data_size()? as usize;
    if !(REPARSE_HEADER_BYTES..=ntfs_rs::reparse::MAX_CREATE).contains(&size) || attr.flags()? != 0 {
        return Err(reject("invalid reparse attribute size or flags"));
    }
    let mut value = vec![0; size];
    volume.read_attribute(attr, 0, &mut value)?;
    Ok(Some(ntfs_rs::reparse::validate(&value)?))
}

fn reparse_key(tag: u32, reference: u64) -> [u32; REPARSE_KEY_WORDS] {
    [tag, reference as u32, (reference >> u32::BITS) as u32]
}

fn reparse_rows<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
) -> io::Result<BTreeSet<[u32; REPARSE_KEY_WORDS]>> {
    let mut numbers = base_numbers(volume, mft)?;
    let mut wanted = BTreeSet::new();
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(volume, mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        if let Some(tag) = reparse_tag(volume, &record)? {
            wanted.insert(reparse_key(tag, family.reference));
        }
    }
    Ok(wanted)
}

fn compare_reparse<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    record: &MftRecord<'_>,
    wanted: &BTreeSet<[u32; REPARSE_KEY_WORDS]>,
) -> io::Result<bool> {
    let Some(root) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, R)? else {
        return Ok(false);
    };
    let mut expected = wanted.iter();
    let mut equal = true;
    visit_view_index(
        volume,
        root.resident_value()?,
        record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, R)?,
        record.local_attribute(ATTR_BITMAP, R)?,
        0,
        semantic::COLLATION_U32_SEQUENCE,
        &mut |row| {
            if u16_at(row, semantic::VIEW_KEY_LENGTH_OFFSET)? != REPARSE_KEY_BYTES as u16
                || u16_at(row, semantic::VIEW_DATA_LENGTH_OFFSET)? != 0
            {
                equal = false;
            } else {
                let key = std::array::from_fn(|i| {
                    u32_at(row, semantic::VIEW_HEADER_BYTES + i * semantic::VIEW_U32_BYTES).unwrap()
                });
                if expected.next() != Some(&key) {
                    equal = false;
                }
            }
            Ok(())
        },
    )?;
    Ok(equal && expected.next().is_none())
}

// Lost billing identities cannot authorize invented SID mappings.
// Clear only derived accounting; the marked quota rescan reconstructs it.
pub(crate) fn clear_quota_owners(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    unknown: &BTreeSet<u32>,
) -> io::Result<()> {
    edit_standard_information(source, boot, patches, &mut |value| {
        if value.len() == semantic::SI_MODERN_BYTES && unknown.contains(&u32_at(value, semantic::SI_OWNER_OFFSET)?)
        {
            value[semantic::SI_OWNER_OFFSET..semantic::SI_OWNER_OFFSET + semantic::VIEW_U32_BYTES].fill(0);
            value[semantic::SI_QUOTA_CHARGE_OFFSET..semantic::SI_QUOTA_CHARGE_OFFSET + semantic::VIEW_U64_BYTES]
                .fill(0);
        }
        Ok(())
    })
}

pub(crate) fn reset_usns(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    edit_standard_information(source, boot, patches, &mut |value| {
        if value.len() == semantic::SI_MODERN_BYTES {
            value[semantic::SI_USN_OFFSET..semantic::SI_MODERN_BYTES].fill(0);
        }
        Ok(())
    })
}

fn edit_standard_information(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    edit: &mut impl FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut numbers = planned_base_numbers(source, boot, patches)?;
    while let Some([number, ..]) = checker::consistency::inventory_next(&mut numbers)? {
        loop {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let base = MftRecord::from_decoded(&family.members[&family.reference].1)?;
            let kind = ntfs_rs::mft::ATTR_STANDARD_INFORMATION;
            let mut extra = RepairPlan::new(patches.length)?;
            if !base.attributes().any(|a| a.is_ok_and(|a| a.kind == kind)) {
                let record = MftRecord::from_decoded(&family.logical)?;
                let Some(attribute) = record.local_attribute(kind, &[])? else { break };
                let mut value = attribute.resident_value()?.to_vec();
                edit(&mut value)?;
                let mut space = RepairSpace::new(&mut volume, &mft)?;
                let result = family.store(
                    &mut volume,
                    &mft,
                    vec![StreamChange::resident(kind, &[], &value)?],
                    &mut space,
                    &mut extra,
                );
                drop(volume);
                if commit_store(result, extra, source, boot, patches).map_err(|e| {
                    io::Error::new(e.kind(), format!("publishing standard information for {number}: {e}"))
                })? {
                    break;
                }
                continue;
            }
            family.patch_resident_values(&mut volume, &mft, kind, &[], edit, &mut extra)?;
            drop(volume);
            compose_plan(patches, extra)?;
            break;
        }
    }
    Ok(())
}

pub(crate) fn object_id_value(attribute: ntfs_rs::mft::Attribute<'_>) -> ntfs_rs::Result<&[u8]> {
    if attribute.nonresident || attribute.flags()? != 0 || attribute.resident_flags()? != 0 {
        return Err(ntfs_rs::Error::InvalidAttribute);
    }
    let value = attribute.resident_value()?;
    if value.len() != semantic::OBJECT_ID_BYTES || value.iter().all(|byte| *byte == 0) {
        return Err(ntfs_rs::Error::InvalidAttribute);
    }
    Ok(value)
}

// Invalid optional metadata and unrecognized file types cannot authorize views.
// Release them through the checked family publisher; ordinary DATA and ACLs survive.
pub(crate) fn optional_attribute_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    let mut numbers = planned_base_numbers(source, boot, patches)?;
    while let Some([number, ..]) = checker::consistency::inventory_next(&mut numbers)? {
        loop {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            let mut changes = Vec::new();
            for attribute in record.attributes() {
                let attribute = attribute?;
                if !attrdef::STANDARD.iter().any(|definition| definition.kind() == attribute.kind) {
                    changes.push(StreamChange::remove(attribute.kind, attribute.name_utf16le()?));
                }
            }
            if let Some(attribute) = record.local_attribute(semantic::ATTR_OBJECT_ID, &[])? {
                if object_id_value(attribute).is_err() {
                    changes.push(StreamChange::remove(semantic::ATTR_OBJECT_ID, &[]));
                }
            }
            match reparse_tag(&mut volume, &record) {
                Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
                    changes.push(StreamChange::remove(ntfs_rs::reparse::ATTR_REPARSE, &[]));
                }
                Err(error) => return Err(error),
                _ => {}
            }
            if changes.is_empty() {
                break;
            }
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            let mut extra = RepairPlan::new(patches.length)?;
            let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
            drop(volume);
            if commit_store(result, extra, source, boot, patches)? {
                break;
            }
        }
    }
    Ok(())
}

pub(crate) fn reparse_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let wanted = reparse_rows(&mut volume, &mft)?;
    let Some(owner) = extend_metadata_file(&mut volume, &mft, "$Reparse")? else {
        if wanted.is_empty() {
            return Ok(());
        }
        return Err(reject("reparse points exist but the $Reparse file identity is missing"));
    };
    let family = RepairFamily::load(&mut volume, &mft, owner)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    match compare_reparse(&mut volume, &record, &wanted) {
        Ok(true) => return Ok(()),
        Err(error) if !matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
            return Err(error)
        }
        _ => {}
    }
    let rows = wanted
        .into_iter()
        .map(|key| {
            let key = key.map(u32::to_le_bytes);
            semantic::view_entry(key.as_flattened(), &[])
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut extra = RepairPlan::new(patches.length)?;
    let mut space = RepairSpace::new(&mut volume, &mft)?;
    let result = family::install_view(
        &mut volume,
        &mft,
        family,
        R,
        semantic::COLLATION_U32_SEQUENCE,
        &rows,
        &mut space,
        &mut extra,
    );
    drop(volume);
    if !commit_store(result, extra, source, boot, patches)? {
        return reparse_repairs(source, boot, patches);
    }
    Ok(())
}

// Value framing is independent of name content and namespace presentation.
// A rejected name cannot authorize a directory link or an index key.
pub(crate) fn filename_value_valid(value: &[u8]) -> bool {
    filename_value_error(value).is_none()
}

// Namespace identity occupies the low two bits. Preserve the raw byte and
// report the specific rule that prevents this value from identifying a name.
pub(crate) fn filename_value_error(value: &[u8]) -> Option<&'static str> {
    if ntfs_rs::filename::FileNameValue::parse(value).is_err() {
        return Some("filename length does not match its declared UTF-16 name");
    }
    let name = &value[filename::HEADER_BYTES..];
    if name.is_empty() {
        return Some("filename is empty");
    }
    if name.chunks_exact(filename::CODE_UNIT_BYTES).any(|unit| {
        let character = u16::from_le_bytes([unit[0], unit[1]]);
        character < ASCII_PRINTABLE_MIN
            || character == u16::from(b'/')
            || ntfs_rs::linux_names::WINDOWS_RESERVED_CHARS.map(|c| c as u16).contains(&character)
    }) {
        return Some("filename contains a forbidden character");
    }
    if value[filename::NAMESPACE_OFFSET] & filename::DOS == 0 || name == [b'.', 0] {
        return None;
    }
    let count = name.len() / filename::CODE_UNIT_BYTES;
    if count > DOS_NAME_UNITS {
        return Some("DOS filename exceeds its 8.3 name limits");
    }
    let mut dot = None;
    for (index, unit) in name.chunks_exact(filename::CODE_UNIT_BYTES).enumerate() {
        let character = u16::from_le_bytes([unit[0], unit[1]]);
        if [b'+', b',', b';', b'=', b'[', b']'].map(u16::from).contains(&character) {
            return Some("DOS filename contains a forbidden character");
        }
        if character == u16::from(b'.') && dot.replace(index).is_some() {
            return Some("DOS filename contains multiple extension separators");
        }
    }
    let stem = dot.unwrap_or(count);
    let last = |index: usize| {
        u16::from_le_bytes([name[index * filename::CODE_UNIT_BYTES], name[index * filename::CODE_UNIT_BYTES + 1]])
    };
    if !(1..=DOS_STEM_UNITS).contains(&stem)
        || last(stem - 1) == u16::from(b' ')
        || dot.is_some_and(|index| {
            !(1..=DOS_EXTENSION_UNITS).contains(&(count - index - 1)) || last(count - 1) == u16::from(b' ')
        })
    {
        return Some("DOS filename has an invalid stem or extension");
    }
    None
}

// The MFT header counts surviving physical FILE_NAME attributes, including a
// separate DOS alias. Namespace presentation alone cannot reduce this count.
fn link_count(record: &MftRecord<'_>) -> io::Result<u16> {
    let mut count = 0_u64;
    for item in record.attributes() {
        let attr = item?;
        if attr.kind != ntfs_rs::mft::ATTR_FILE_NAME {
            continue;
        }
        let value = attr.resident_value()?;
        if !filename_value_valid(value) {
            return Err(reject("filename framing cannot establish a link count"));
        }
        count += 1;
    }
    u16::try_from(count).map_err(|_| reject("hard-link count exceeds its on-disk field"))
}

#[cfg(test)]
mod filename_metadata_tests {
    include!("../tests/recovery/metadata_filename_metadata_tests.rs");
}

fn ea_summary<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    record: &MftRecord<'_>,
) -> io::Result<Option<[u8; EA_INFORMATION_BYTES]>> {
    let Some(ea) = record.local_attribute(ntfs_rs::ea::EA, &[])? else {
        return Ok(None);
    };
    let size = ea.data_size()? as usize;
    if size > ntfs_rs::ea::MAX_STREAM {
        return Err(reject("EA stream exceeds NTFS size bound"));
    }
    let mut value = vec![0; size];
    volume.read_attribute(ea, 0, &mut value)?;
    let mut buffer = vec![0; ntfs_rs::ea::MAX_STREAM];
    let mut builder = ntfs_rs::ea::Builder::new(&mut buffer);
    let mut names = BTreeSet::new();
    ntfs_rs::ea::visit(&value, |name, value, flags| {
        if !names.insert(name.to_vec()) {
            return Err(ntfs_rs::Error::InvalidAttribute);
        }
        builder.push(name, value, flags)
    })?;
    if builder.len() != size {
        return Err(reject("EA stream has noncanonical framing"));
    }
    Ok(Some(builder.info()))
}

pub(crate) fn file_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    let mut numbers = planned_base_numbers(source, boot, patches)?;
    let mut space = None;
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        loop {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            let links = link_count(&record)?;
            let ea = ea_summary(&mut volume, &record)?;
            let info = record.local_attribute(ntfs_rs::ea::EA_INFO, &[])?;
            let change = match (ea, info) {
                (Some(expected), Some(old)) if old.resident_value()? == expected => None,
                (Some(expected), _) => Some(StreamChange::resident(ntfs_rs::ea::EA_INFO, &[], &expected)?),
                (None, Some(_)) => Some(StreamChange::remove(ntfs_rs::ea::EA_INFO, &[])),
                _ => None,
            };
            let mut extra = RepairPlan::new(patches.length)?;
            if let Some(change) = change {
                if space.is_none() {
                    space = Some(RepairSpace::new(&mut volume, &mft)?);
                }
                let result = family.store(&mut volume, &mft, vec![change], space.as_mut().unwrap(), &mut extra);
                drop(volume);
                if !commit_store(result, extra, source, boot, patches)? {
                    // Growth changes the MFT mapping. Reopen this family and
                    // discard reservations from the unpublished attempt.
                    space = None;
                }
                // Read the newly published base before editing its header.
                continue;
            }
            if let Some(si) = record.local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])? {
                let value = si.resident_value()?;
                if !matches!(value.len(), semantic::SI_LEGACY_BYTES | semantic::SI_MODERN_BYTES) {
                    return Err(reject("unknown standard-information layout"));
                }
                let old_flags = u32_at(&value, SI_FLAGS_OFFSET)?;
                let flags = (old_flags & !ntfs_rs::std_info::REPARSE_POINT)
                    | if record.local_attribute(ntfs_rs::reparse::ATTR_REPARSE, &[])?.is_some() {
                        ntfs_rs::std_info::REPARSE_POINT
                    } else {
                        0
                    };
                if flags != old_flags {
                    family.patch_resident_values(
                        &mut volume,
                        &mft,
                        ntfs_rs::mft::ATTR_STANDARD_INFORMATION,
                        &[],
                        &mut |value| {
                            value[SI_FLAGS_OFFSET..SI_FLAGS_END].copy_from_slice(&flags.to_le_bytes());
                            Ok(())
                        },
                        &mut extra,
                    )?;
                    drop(volume);
                    compose_plan(patches, extra)?;
                    continue;
                }
            }
            // FILE_NAME caches can lag STANDARD_INFORMATION and DATA until a
            // namespace operation. Preserve them when the name itself is valid;
            // differing cached metadata does not justify rewriting this family.
            // Reserved records have special namespace/reference conventions.
            if number < system_record::RESERVED || u16_at(&family.logical, RECORD_LINKS_OFFSET)? == links {
                break;
            }
            let mut before = vec![0; boot.record_bytes as usize];
            volume.read_mft_record(&mft, number, &mut before)?;
            let mut after = before.clone();
            MftRecord::parse(&mut after, boot.bytes_per_sector)?;
            e::p16(&mut after, RECORD_LINKS_OFFSET, links)?;
            e::validate(&after)?;
            protect_mft_record(&mut after, boot.bytes_per_sector)?;
            repair_record_patch(&mut volume, mft.stream(ATTR_DATA, &[])?, number, &before, &after, &mut extra)?;
            drop(volume);
            compose_plan(patches, extra)?;
            break;
        }
    }
    Ok(())
}

// A framed directory root identifies the ordinary object's type. A damaged
// present root remains a directory-recovery decision, not evidence of a file.
pub(crate) fn filename_directory_type(record: &MftRecord<'_>) -> io::Result<Option<bool>> {
    let Some(root) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, ntfs_rs::index_tree::I30)? else {
        return Ok(Some(false));
    };
    if root.nonresident {
        return Ok(None);
    }
    let value = root.resident_value()?;
    Ok(ntfs_rs::index::IndexRoot::parse(value).ok().map(|_| true))
}

// The root has one combined-name claim to itself. This reserved identity is
// mandatory even when an index with missing or renamed keys is well framed.
pub(crate) fn root_filename_valid(record: &MftRecord<'_>, reference: u64) -> io::Result<bool> {
    let mut found = false;
    for attribute in record.attributes() {
        let attribute = attribute?;
        if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
            continue;
        }
        if attribute.nonresident {
            return Ok(false);
        }
        let value = attribute.resident_value()?;
        if found
            || attribute.resident_flags()? & RESIDENT_INDEXED == 0
            || value.len() != filename::HEADER_BYTES + filename::CODE_UNIT_BYTES
            || u64_at(value, filename::PARENT_REFERENCE_OFFSET)? != reference
            || value[filename::NAME_LENGTH_OFFSET] != 1
            || value[filename::NAMESPACE_OFFSET] & filename::WIN32_AND_DOS != filename::WIN32_AND_DOS
            || value[filename::HEADER_BYTES..] != [b'.', 0]
        {
            return Ok(false);
        }
        found = true;
    }
    Ok(found)
}

fn system_filename(number: u64) -> Option<&'static str> {
    Some(match number {
        system_record::MFT => "$MFT",
        system_record::MFT_MIRROR => "$MFTMirr",
        system_record::LOG => "$LogFile",
        system_record::VOLUME => "$Volume",
        system_record::ATTRDEF => "$AttrDef",
        system_record::ROOT => ".",
        system_record::BITMAP => "$Bitmap",
        system_record::BOOT => "$Boot",
        system_record::BADCLUS => "$BadClus",
        system_record::SECURE => "$Secure",
        system_record::UPCASE => "$UpCase",
        system_record::EXTEND => "$Extend",
        _ => return None,
    })
}

// Conventional system identities require one indexed combined-name claim.
// Parent validation remains with directory traversal, except the root's self link.
pub(crate) fn system_filename_valid(record: &MftRecord<'_>, reference: u64) -> io::Result<bool> {
    let number = ntfs_rs::mft::reference_number(reference);
    if number == system_record::ROOT {
        return root_filename_valid(record, reference);
    }
    let name = system_filename(number).ok_or_else(|| reject("unknown system filename"))?;
    let text: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut found = false;
    for attribute in record.attributes() {
        let attribute = attribute?;
        if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
            continue;
        }
        if attribute.nonresident {
            return Ok(false);
        }
        let value = attribute.resident_value()?;
        if found
            || attribute.resident_flags()? & RESIDENT_INDEXED == 0
            || !filename_value_valid(value)
            || value[filename::NAMESPACE_OFFSET] & filename::WIN32_AND_DOS != filename::WIN32_AND_DOS
            || value[filename::HEADER_BYTES..] != text
        {
            return Ok(false);
        }
        found = true;
    }
    Ok(found)
}

// Alias classes belong to the complete ordinary-file family. An inconsistent
// set retains its paths as POSIX names; one equivalent pair retains Win32 text.
fn normalize_file_aliases(names: &mut Vec<(Vec<u8>, u8)>, upcase: Option<&[u8]>) -> io::Result<bool> {
    let mut long = None;
    let mut dos = None;
    let mut inconsistent = false;
    for (index, (value, _)) in names.iter().enumerate() {
        if value[filename::NAMESPACE_OFFSET] & filename::WIN32 != 0 && long.replace(index).is_some() {
            inconsistent = true;
        }
        if value[filename::NAMESPACE_OFFSET] & filename::DOS != 0 && dos.replace(index).is_some() {
            inconsistent = true;
        }
    }
    match (long, dos) {
        (None, None) => return Ok(false),
        (Some(long), Some(dos)) => {
            inconsistent |= names[long].0[..filename::DUPLICATED_INFORMATION_OFFSET]
                != names[dos].0[..filename::DUPLICATED_INFORMATION_OFFSET];
            if !inconsistent && long != dos {
                let mut long_dos = names[long].0.clone();
                long_dos[filename::NAMESPACE_OFFSET] |= filename::DOS;
                if filename_value_valid(&long_dos) {
                    if let Some(table) = upcase {
                        if table.len() != ntfs_rs::upcase::UPCASE_BYTES {
                            return Err(reject("alias comparison requires a complete case table"));
                        }
                        let a = &names[long].0[filename::HEADER_BYTES..];
                        let b = &names[dos].0[filename::HEADER_BYTES..];
                        if ntfs_rs::index_tree::names_equal_ignoring_case(table, a, b) {
                            names[long].0[filename::NAMESPACE_OFFSET] |= filename::DOS;
                            names.remove(dos);
                            return Ok(true);
                        }
                    }
                }
            }
        }
        _ => inconsistent = true,
    }
    if inconsistent {
        for (value, _) in names {
            value[filename::NAMESPACE_OFFSET] &= !filename::WIN32_AND_DOS;
        }
    }
    Ok(inconsistent)
}

// Index comparison observes the effective complete-family alias identities.
// This projection does not change the stored values or their cached metadata.
pub(crate) fn filename_alias_projection(
    record: &MftRecord<'_>,
    upcase: Option<&[u8]>,
) -> io::Result<Option<Vec<Vec<u8>>>> {
    let mut names = Vec::new();
    for attribute in record.attributes() {
        let attribute = attribute?;
        if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
            continue;
        }
        if attribute.nonresident || attribute.resident_flags()? & RESIDENT_INDEXED == 0 {
            continue;
        }
        let value = attribute.resident_value()?;
        if !filename_value_valid(value) {
            continue;
        }
        names.push((value.to_vec(), attribute.resident_flags()?));
    }
    if normalize_file_aliases(&mut names, upcase)? {
        Ok(Some(names.into_iter().map(|(value, _)| value).collect()))
    } else {
        Ok(None)
    }
}

pub(crate) fn audit<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    mode: checker::consistency::IndexCheck,
    upcase: Option<&[u8]>,
    emit: &mut impl FnMut(&'static str, Option<u64>, String),
) -> io::Result<()> {
    audit_definitions(volume, mft, emit)?;
    let mut numbers = base_numbers(volume, mft)?;
    let mut objects = BTreeMap::<[u32; semantic::OBJECT_ID_WORDS], (u64, Vec<u8>)>::new();
    let mut reparse = BTreeSet::new();
    let mut charges = BTreeMap::<u32, u64>::new();
    let mut file_usn = 0_u64;
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(volume, mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let actual = u16_at(&family.logical, RECORD_LINKS_OFFSET)?;
        if number != system_record::ROOT
            && system_filename(number).is_some()
            && !system_filename_valid(&record, family.reference)?
        {
            emit(
                "system-filename-invalid",
                Some(number),
                "reserved filename differs from its conventional indexed identity".into(),
            );
        }
        match link_count(&record) {
            Ok(wanted) if number >= system_record::RESERVED && wanted != actual => {
                emit("hardlink-count-invalid", Some(number), format!("stored={actual} expected={wanted}"))
            }
            Err(error) => emit("filename-invalid", Some(number), error.to_string()),
            _ => {}
        }
        let mut filename_keys = BTreeSet::new();
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME
                || attribute.nonresident
                || attribute.resident_flags()? & RESIDENT_INDEXED == 0
            {
                continue;
            }
            let value = attribute.resident_value()?;
            if !filename_value_valid(value) {
                continue;
            }
            // Cached metadata and namespace presentation do not distinguish
            // two claims for the same exact parent and spelling.
            let key = (u64_at(value, filename::PARENT_REFERENCE_OFFSET)?, value[filename::HEADER_BYTES..].to_vec());
            if !filename_keys.insert(key) {
                emit(
                    "filename-duplicate",
                    Some(number),
                    "multiple filename claims have the same parent and exact spelling".into(),
                );
            }
        }
        if number >= system_record::RESERVED
            && record.flags()? & record_layout::DIRECTORY == 0
            && filename_alias_projection(&record, upcase)?.is_some()
        {
            emit(
                "filename-alias-invalid",
                Some(number),
                "Win32 and DOS claims do not form a consistent distinct alias set".into(),
            );
        }
        match ea_summary(volume, &record) {
            Ok(expected) => {
                let info = record.local_attribute(ntfs_rs::ea::EA_INFO, &[])?;
                let equal = match (expected, info) {
                    (None, None) => true,
                    (Some(value), Some(info)) => info.resident_value()? == value,
                    _ => false,
                };
                // The assembled image omits ATTRIBUTE_LIST; compare every family.
                if !equal {
                    emit(
                        "ea-family-summary-invalid",
                        Some(number),
                        "EA_INFORMATION differs from the complete family EA stream".into(),
                    );
                }
            }
            Err(error) => emit("ea-family-invalid", Some(number), error.to_string()),
        }
        if let Some(si) = record.local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])? {
            let value = si.resident_value()?;
            if value.len() >= SI_FLAGS_END
                && (u32_at(value, SI_FLAGS_OFFSET)? & ntfs_rs::std_info::REPARSE_POINT != 0)
                    != record.local_attribute(ntfs_rs::reparse::ATTR_REPARSE, &[])?.is_some()
            {
                emit(
                    "reparse-flag-mismatch",
                    Some(number),
                    "standard information reparse flag differs from attribute presence".into(),
                );
            }
        }
        // FILE_NAME retains metadata from namespace publication. Ordinary
        // writes may update standard information and DATA without refreshing
        // that cache; the directory index is checked against the live summary.
        match reparse_tag(volume, &record) {
            Ok(Some(tag)) => {
                reparse.insert(reparse_key(tag, family.reference));
            }
            Ok(None) => {}
            Err(error) => emit("reparse-invalid", Some(number), error.to_string()),
        }
        if let Some(attribute) = record.local_attribute(semantic::ATTR_OBJECT_ID, &[])? {
            match object_id_value(attribute) {
                Ok(value) => {
                    let key = std::array::from_fn(|i| u32_at(value, i * semantic::VIEW_U32_BYTES).unwrap());
                    if let Some((previous, _)) = objects.insert(key, (family.reference, value.to_vec())) {
                        emit(
                            "object-id-duplicate",
                            Some(number),
                            format!("also claimed by reference {previous:#x}"),
                        );
                    }
                }
                Err(error) => emit("object-id-invalid", Some(number), error.to_string()),
            }
        }
        if let Some(si) = record.local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])? {
            let value = si.resident_value()?;
            if value.len() == semantic::SI_MODERN_BYTES {
                file_usn = file_usn.max(u64_at(value, semantic::SI_USN_OFFSET)?);
                let owner = u32_at(value, semantic::SI_OWNER_OFFSET)?;
                let charge = u64_at(value, semantic::SI_QUOTA_CHARGE_OFFSET)?;
                if owner != 0 || charge != 0 {
                    if owner < semantic::FIRST_QUOTA_OWNER {
                        emit("quota-file-owner-invalid", Some(number), format!("reserved owner {owner}"));
                    } else {
                        let total = charges.entry(owner).or_default();
                        *total = total.checked_add(charge).ok_or_else(|| reject("quota accounting overflow"))?;
                    }
                }
            }
        }
    }
    match extend_metadata_file(volume, mft, "$Reparse")? {
        Some(number) => {
            let family = RepairFamily::load(volume, mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            match compare_reparse(volume, &record, &reparse) {
                Ok(true) => {}
                Ok(false) => emit(
                    "reparse-index-mismatch",
                    Some(number),
                    "$R keys differ from valid per-file reparse attributes".into(),
                ),
                Err(error) => emit("reparse-index-invalid", Some(number), error.to_string()),
            }
        }
        None if !reparse.is_empty() => emit(
            "reparse-file-missing",
            Some(system_record::EXTEND),
            "reparse points have no $Reparse system index".into(),
        ),
        None => {}
    }
    audit_objects(volume, mft, &objects, mode, emit)?;
    audit_quotas(volume, mft, &charges, emit)?;
    if let Some(number) = extend_metadata_file(volume, mft, "$UsnJrnl")? {
        let family = RepairFamily::load(volume, mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let check = (|| -> io::Result<bool> {
            let max = record.local_attribute(ATTR_DATA, b"$\0M\0a\0x\0")?.ok_or_else(|| reject("missing $Max"))?;
            let j = record.local_attribute(ATTR_DATA, b"$\0J\0")?.ok_or_else(|| reject("missing $J"))?;
            if max.data_size()? < USN_MAX_BYTES as u64
                || !j.nonresident
                || j.flags()? & !attribute_layout::SPARSE != 0
            {
                return Err(reject("invalid USN stream geometry"));
            }
            let mut config = [0; USN_MAX_BYTES];
            volume.read_attribute(max, 0, &mut config)?;
            Ok(usn_damaged(volume, j, &config)?
                || j.flags()? != attribute_layout::SPARSE
                || (file_usn != 0 && file_usn >= j.data_size()?))
        })();
        match check {
            Ok(false) => {}
            Ok(true) => emit(
                "usn-history-invalid",
                Some(number),
                "USN history, valid boundary or sparse storage requires repair".into(),
            ),
            Err(error) => emit("usn-invalid", Some(number), error.to_string()),
        }
    }
    if extend_metadata_file(volume, mft, "$UsnJrnl")?.is_none() && file_usn != 0 {
        emit("usn-orphaned-file-numbers", None, "per-file USNs have no change journal".into());
    }
    Ok(())
}

fn audit_objects<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    objects: &BTreeMap<[u32; semantic::OBJECT_ID_WORDS], (u64, Vec<u8>)>,
    mode: checker::consistency::IndexCheck,
    emit: &mut impl FnMut(&'static str, Option<u64>, String),
) -> io::Result<()> {
    let Some(number) = extend_metadata_file(volume, mft, "$ObjId")? else {
        if !objects.is_empty() {
            emit(
                "object-id-file-missing",
                Some(system_record::EXTEND),
                "per-file object IDs have no $ObjId lookup".into(),
            );
        }
        return Ok(());
    };
    let family = RepairFamily::load(volume, mft, number)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    let Some(root) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, O)? else {
        emit("object-id-index-missing", Some(number), "$O root is missing".into());
        return Ok(());
    };
    let mut seen = BTreeSet::new();
    let mut previous = None;
    let result = visit_view_index(
        volume,
        root.resident_value()?,
        record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, O)?,
        record.local_attribute(ATTR_BITMAP, O)?,
        0,
        semantic::COLLATION_U32_SEQUENCE,
        &mut |row| {
            if u16_at(row, semantic::VIEW_KEY_LENGTH_OFFSET)? != semantic::OBJECT_ID_BYTES as u16 {
                return Err(reject("object lookup key length is invalid"));
            }
            let key: [u32; semantic::OBJECT_ID_WORDS] = std::array::from_fn(|i| {
                u32_at(row, semantic::VIEW_HEADER_BYTES + i * semantic::VIEW_U32_BYTES).unwrap()
            });
            if previous.is_some_and(|p| p >= key) {
                emit("object-id-index-order", Some(number), "keys are not strictly ordered".into());
            }
            previous = Some(key);
            if !seen.insert(key) {
                emit("object-id-index-duplicate", Some(number), "duplicate lookup key".into());
            }
            let at = u16_at(row, semantic::VIEW_DATA_OFFSET)? as usize;
            let size = u16_at(row, semantic::VIEW_DATA_LENGTH_OFFSET)? as usize;
            if !matches!(size, semantic::VIEW_U64_BYTES | semantic::OBJECT_PAYLOAD_BYTES) {
                return Err(reject("object lookup value has invalid length"));
            }
            if mode == checker::consistency::IndexCheck::Quick {
                return Ok(());
            }
            if size != semantic::OBJECT_PAYLOAD_BYTES {
                return Err(reject("object lookup has no complete birth information"));
            }
            match objects.get(&key) {
                None => {
                    emit(semantic::OBJECT_ID_INDEX_STALE, Some(number), "lookup has no matching per-file identity".into())
                }
                Some((reference, _)) => {
                    if u64_at(row, at)? != *reference {
                        emit(
                            "object-id-index-mismatch",
                            Some(ntfs_rs::mft::reference_number(*reference)),
                            "lookup reference differs from the per-file object identity".into(),
                        );
                    }
                }
            }
            Ok(())
        },
    );
    if let Err(error) = result {
        emit("object-id-index-invalid", Some(number), error.to_string());
    }
    for (key, (reference, _)) in objects {
        if mode == checker::consistency::IndexCheck::Full && !seen.contains(key) {
            emit(
                "object-id-index-missing",
                Some(ntfs_rs::mft::reference_number(*reference)),
                "per-file identity is absent from $O".into(),
            );
        }
    }
    Ok(())
}

const QUOTA_SID_REVISION: u8 = 1;
const MAX_QUOTA_SID_PADDING: usize = semantic::VIEW_ALIGNMENT - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QuotaSidError {
    Identity,
    Framing,
}

/// Auditing and repair use the same SID identity and zero-padding rules.
/// The borrowed result lets callers allocate only when retaining an owned key.
pub(crate) fn quota_sid_bytes(value: &[u8], padded: bool) -> std::result::Result<&[u8], QuotaSidError> {
    if value.len() < SID_HEADER_BYTES
        || value[SID_REVISION_OFFSET] != QUOTA_SID_REVISION
        || value[SID_COUNT_OFFSET] > MAX_SID_SUBAUTHORITIES
    {
        return Err(QuotaSidError::Identity);
    }
    let length = SID_HEADER_BYTES + usize::from(value[SID_COUNT_OFFSET]) * SID_SUBAUTHORITY_BYTES;
    if length > value.len()
        || (!padded && length != value.len())
        || value.len() - length > MAX_QUOTA_SID_PADDING
        || value[length..].iter().any(|&byte| byte != 0)
    {
        return Err(QuotaSidError::Framing);
    }
    Ok(&value[..length])
}

pub(super) fn quota_sid(value: &[u8], padded: bool) -> io::Result<&[u8]> {
    quota_sid_bytes(value, padded).map_err(|error| {
        reject(match error {
            QuotaSidError::Identity => "invalid quota SID",
            QuotaSidError::Framing => "invalid quota SID length or padding",
        })
    })
}

#[cfg(test)]
mod quota_sid_tests {
    include!("../tests/recovery/metadata_quota_sid_tests.rs");
}

fn audit_quotas<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    charges: &BTreeMap<u32, u64>,
    emit: &mut impl FnMut(&'static str, Option<u64>, String),
) -> io::Result<()> {
    let Some(number) = extend_metadata_file(volume, mft, "$Quota")? else {
        if !charges.is_empty() {
            emit(
                "quota-file-missing",
                Some(system_record::EXTEND),
                "per-file charges have no $Quota controls".into(),
            );
        }
        return Ok(());
    };
    let family = RepairFamily::load(volume, mft, number)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    let q = b"$\0Q\0";
    let Some(root) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, q)? else {
        emit("quota-controls-missing", Some(number), "$Q root is missing".into());
        return Ok(());
    };
    let mut owners = BTreeMap::<Vec<u8>, BTreeSet<u32>>::new();
    let mut ids = BTreeSet::new();
    let mut previous = None;
    let mut rescan = false;
    let result = visit_view_index(
        volume,
        root.resident_value()?,
        record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, q)?,
        record.local_attribute(ATTR_BITMAP, q)?,
        0,
        semantic::COLLATION_QUOTA_ID,
        &mut |row| {
            let (id, value) = semantic::quota_control(row)?;
            if previous.is_some_and(|p| p >= id) {
                emit("quota-control-order", Some(number), "owner IDs are not strictly ordered".into());
            }
            previous = Some(id);
            if !ids.insert(id) {
                emit("quota-control-duplicate", Some(number), format!("owner={id}"));
            }
            if id == semantic::QUOTA_DEFAULT_ID {
                rescan = u32_at(value, semantic::QUOTA_FLAGS_OFFSET)? & semantic::QUOTA_OUT_OF_DATE != 0;
            } else {
                let sid = quota_sid(&value[semantic::QUOTA_CONTROL_BYTES..], true)?.to_vec();
                let candidates = owners.entry(sid).or_default();
                if !candidates.is_empty() {
                    let code = if rescan { "quota-sid-rescan" } else { "quota-sid-duplicate" };
                    emit(code, Some(number), "SID has competing owner controls".into());
                }
                candidates.insert(id);
                let expected = charges.get(&id).copied().unwrap_or(0);
                if u64_at(value, semantic::QUOTA_CHARGE_OFFSET)? != expected {
                    let code = if rescan { "quota-usage-rescan" } else { "quota-usage-mismatch" };
                    emit(code, Some(number), format!("owner={id} expected={expected}"));
                }
            }
            Ok(())
        },
    );
    if let Err(error) = result {
        emit("quota-controls-invalid", Some(number), error.to_string());
        return Ok(());
    }
    if !ids.contains(&semantic::QUOTA_DEFAULT_ID) {
        emit("quota-defaults-missing", Some(number), "$Q has no default policy control".into());
    }
    if rescan {
        emit("quota-rescan-required", Some(number), "quota accounting is marked out of date".into());
    }
    for id in charges.keys() {
        if !ids.contains(id) {
            emit("quota-owner-missing", Some(number), format!("charged owner={id} has no control"));
        }
    }
    let Some(root) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, O)? else {
        emit("quota-lookup-missing", Some(number), "$O root is missing".into());
        return Ok(());
    };
    let mut seen = BTreeSet::new();
    let mut previous = None;
    let result = visit_view_index(
        volume,
        root.resident_value()?,
        record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, O)?,
        record.local_attribute(ATTR_BITMAP, O)?,
        0,
        semantic::COLLATION_SID,
        &mut |row| {
            let size = u16_at(row, semantic::VIEW_KEY_LENGTH_OFFSET)? as usize;
            let sid =
                quota_sid(&row[semantic::VIEW_HEADER_BYTES..semantic::VIEW_HEADER_BYTES + size], false)?.to_vec();
            if previous.as_ref().is_some_and(|p| p >= &sid) {
                emit("quota-lookup-order", Some(number), "SID keys are not strictly ordered".into());
            }
            previous = Some(sid.clone());
            if !seen.insert(sid.clone()) {
                emit("quota-lookup-duplicate", Some(number), "duplicate SID lookup".into());
            }
            let at = u16_at(row, semantic::VIEW_DATA_OFFSET)? as usize;
            let target = u32_at(row, at)?;
            if u16_at(row, semantic::VIEW_DATA_LENGTH_OFFSET)? != semantic::VIEW_U32_BYTES as u16
                || !owners.get(&sid).is_some_and(|ids| ids.contains(&target))
            {
                emit("quota-lookup-mismatch", Some(number), "SID lookup disagrees with owner controls".into());
            }
            Ok(())
        },
    );
    if let Err(error) = result {
        emit("quota-lookup-invalid", Some(number), error.to_string());
    }
    if owners.keys().any(|sid| !seen.contains(sid)) {
        emit("quota-lookup-missing", Some(number), "owner controls are missing from SID lookup".into());
    }
    Ok(())
}

fn recovery_filename<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    record: &MftRecord<'_>,
    parent: u64,
    name: &str,
) -> io::Result<Vec<u8>> {
    let text: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    if text.len() > filename::MAX_NAME_BYTES {
        return Err(reject("recovery filename is too long"));
    }
    let mut value = vec![0; filename::HEADER_BYTES + text.len()];
    value[..filename::DUPLICATED_INFORMATION_OFFSET].copy_from_slice(&parent.to_le_bytes());
    value[filename::DUPLICATED_INFORMATION_OFFSET..filename::NAME_LENGTH_OFFSET]
        .copy_from_slice(&ntfs_rs::filename_metadata::duplicated_information(volume, record)?);
    value[filename::NAME_LENGTH_OFFSET] = (text.len() / filename::CODE_UNIT_BYTES) as u8;
    value[filename::NAMESPACE_OFFSET] = filename::WIN32;
    value[filename::HEADER_BYTES..].copy_from_slice(&text);
    Ok(value)
}

// Count complete decoded characters so shortening a valid name cannot
// manufacture an unpaired surrogate. Existing unpaired units stay intact.
pub(crate) fn recovery_name_prefix(name: &[u16], limit: usize) -> &[u16] {
    let mut length = 0;
    for character in core::char::decode_utf16(name.iter().copied()) {
        let next = length + character.map_or(1, char::len_utf16);
        if next > limit {
            break;
        }
        length = next;
    }
    &name[..length]
}

// Recovery ordinals occupy eight reversed hexadecimal digits. Keep names within
// 240 UTF-16 units and retain a suffix when shortening would cut an extension.
pub(crate) fn orphan_filename<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    record: &MftRecord<'_>,
    parent: u64,
    ordinal: u32,
    preferred: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let prefix: String = format!("{ordinal:0width$X}", width = ORPHAN_ORDINAL_UNITS).chars().rev().collect();
    let mut text: Vec<u16> = prefix.encode_utf16().collect();
    if let Some(preferred) = preferred {
        if preferred.is_empty()
            || preferred.len() % filename::CODE_UNIT_BYTES != 0
            || preferred.len() > filename::MAX_NAME_BYTES
        {
            return Err(reject("invalid preferred recovery name"));
        }
        text.push(u16::from(b'-'));
        let name: Vec<u16> = ntfs_rs::bytes::units(preferred).collect();
        let available = ORPHAN_NAME_UNITS - text.len();
        if name.len() > available {
            let excess = name.len() - available;
            if let Some(dot) = (excess + 1..name.len()).find(|&at| name[at] == u16::from(b'.')) {
                text.extend_from_slice(recovery_name_prefix(&name, dot - excess));
                text.extend_from_slice(&name[dot..]);
            } else {
                text.extend_from_slice(recovery_name_prefix(&name, available));
            }
        } else {
            text.extend_from_slice(&name);
        }
    } else {
        let suffix = if record.flags()? & record_layout::DIRECTORY != 0 { "_dir.chk" } else { "file.chk" };
        text.extend(suffix.encode_utf16());
    }
    let mut value = vec![0; filename::HEADER_BYTES];
    value[..filename::DUPLICATED_INFORMATION_OFFSET].copy_from_slice(&parent.to_le_bytes());
    value[filename::DUPLICATED_INFORMATION_OFFSET..filename::NAME_LENGTH_OFFSET]
        .copy_from_slice(&ntfs_rs::filename_metadata::duplicated_information(volume, record)?);
    value[filename::NAME_LENGTH_OFFSET] = text.len() as u8;
    value[filename::NAMESPACE_OFFSET] = filename::POSIX;
    value.extend(text.into_iter().flat_map(u16::to_le_bytes));
    Ok(value)
}

// Earlier recovered objects may already occupy ordinals in the plan's folder.
// File names and fallback directory names use independent counters.
pub(crate) fn next_recovery_ordinal<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    parent: u64,
    directory_fallback: bool,
) -> io::Result<u32> {
    let mut numbers = base_numbers(volume, mft)?;
    let mut next = 0u32;
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(volume, mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME || attribute.nonresident {
                continue;
            }
            let value = attribute.resident_value()?;
            if value.len() < filename::HEADER_BYTES || u64_at(value, filename::PARENT_REFERENCE_OFFSET)? != parent {
                continue;
            }
            if directory_fallback {
                let text: Vec<_> = ntfs_rs::bytes::units(&value[filename::HEADER_BYTES..]).collect();
                if text.len() >= FALLBACK_DIRECTORY_MIN_UNITS
                    && text[..FALLBACK_DIRECTORY_PREFIX_UNITS] == [b'd', b'i', b'r'].map(u16::from)
                    && text[text.len() - CHK_SUFFIX_UNITS..] == [b'.', b'c', b'h', b'k'].map(u16::from)
                    && text[FALLBACK_DIRECTORY_PREFIX_UNITS..text.len() - CHK_SUFFIX_UNITS]
                        .iter()
                        .all(|unit| (DIGIT_ZERO..=DIGIT_NINE).contains(unit))
                {
                    let mut ordinal = 0u32;
                    for digit in &text[FALLBACK_DIRECTORY_PREFIX_UNITS..text.len() - CHK_SUFFIX_UNITS] {
                        ordinal = ordinal
                            .checked_mul(DECIMAL_RADIX)
                            .and_then(|value| value.checked_add(u32::from(*digit - DIGIT_ZERO)))
                            .ok_or_else(|| reject("recovery directory ordinal exhausted"))?;
                    }
                    next = next
                        .max(ordinal.checked_add(1).ok_or_else(|| reject("recovery directory ordinal exhausted"))?);
                    continue;
                }
            }
            if value.len() < ORPHAN_ORDINAL_END {
                continue;
            }
            let mut ordinal = 0u32;
            let mut valid = true;
            for unit in
                value[filename::HEADER_BYTES..ORPHAN_ORDINAL_END].chunks_exact(filename::CODE_UNIT_BYTES).rev()
            {
                let unit = u16::from_le_bytes([unit[0], unit[1]]);
                let digit = match unit {
                    DIGIT_ZERO..=DIGIT_NINE => u32::from(unit - DIGIT_ZERO),
                    HEX_A..=HEX_F => u32::from(unit - HEX_A) + DECIMAL_RADIX,
                    _ => {
                        valid = false;
                        break;
                    }
                };
                ordinal = (ordinal << HEX_DIGIT_BITS) | digit;
            }
            let suffix: Vec<_> = ntfs_rs::bytes::units(&value[ORPHAN_ORDINAL_END..]).collect();
            let directory = suffix == "_dir.chk".encode_utf16().collect::<Vec<_>>();
            if valid && directory == directory_fallback {
                next =
                    next.max(ordinal.checked_add(1).ok_or_else(|| reject("recovery filename ordinal exhausted"))?);
            }
        }
    }
    Ok(next)
}

fn unique_filename_changes<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    reference: u64,
    directory: bool,
    upcase: &[u8],
) -> io::Result<Option<Vec<StreamChange>>> {
    let mut resident = Vec::new();
    let mut changed = false;
    for (member, (_, image)) in repair_members(volume, mft, reference)? {
        for attribute in MftRecord::from_decoded(&image)?.attributes() {
            let attribute = attribute?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                continue;
            }
            if attribute.nonresident {
                changed = true;
                continue;
            }
            let value = attribute.resident_value()?;
            if !filename_value_valid(value) {
                // The attribute frame is intact, but its name cannot identify
                // a link. Retain other streams and any valid sibling names.
                changed = true;
                continue;
            }
            if image[attribute.record_offset() + RESIDENT_INDEXED_OFFSET] & 1 == 0 {
                changed = true;
                continue;
            }
            resident.push((value.to_vec(), attribute.resident_flags()?, member == reference));
        }
    }
    // Identical stored pairs cancel within their physical placement class.
    // Different cache bodies or namespace bytes remain for family-wide
    // identity reconciliation below.
    resident.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
    let mut names = Vec::new();
    let mut start = 0;
    while start < resident.len() {
        let mut end = start + 1;
        while end < resident.len() && resident[end].2 == resident[start].2 && resident[end].0 == resident[start].0 {
            end += 1;
        }
        changed |= end - start > 1;
        if (end - start) % ALIAS_PAIR_MEMBERS != 0 {
            let (value, flags, _) = &resident[end - 1];
            names.push((value.clone(), *flags));
        }
        start = end;
    }
    let mut keys = BTreeMap::<(u64, Vec<u8>), (Vec<u8>, u8)>::new();
    for (value, resident_flags) in names {
        let key = (u64_at(&value, filename::PARENT_REFERENCE_OFFSET)?, value[filename::HEADER_BYTES..].to_vec());
        if let Some((previous, _)) = keys.get_mut(&key) {
            changed = true;
            // Separate Win32 and DOS claims cannot serve as one another's
            // aliases at the same exact key. An existing combined claim can.
            previous[filename::NAMESPACE_OFFSET] = match (
                previous[filename::NAMESPACE_OFFSET] & filename::WIN32_AND_DOS,
                value[filename::NAMESPACE_OFFSET] & filename::WIN32_AND_DOS,
            ) {
                (filename::WIN32, filename::DOS) | (filename::DOS, filename::WIN32) => {
                    (previous[filename::NAMESPACE_OFFSET] | value[filename::NAMESPACE_OFFSET])
                        & !filename::WIN32_AND_DOS
                }
                _ => previous[filename::NAMESPACE_OFFSET] | value[filename::NAMESPACE_OFFSET],
            };
        } else {
            keys.insert(key, (value, resident_flags));
        }
    }
    let mut names: Vec<_> = keys.into_values().collect();
    if !directory {
        changed |= normalize_file_aliases(&mut names, Some(upcase))?;
    }
    let mut changes = Vec::new();
    for (value, resident_flags) in names {
        let mut change = StreamChange::resident(ntfs_rs::mft::ATTR_FILE_NAME, &[], &value)?;
        change.attribute.as_mut().unwrap()[RESIDENT_INDEXED_OFFSET] = resident_flags;
        changes.push(change);
    }
    if changes.is_empty() {
        changes.push(StreamChange::remove(ntfs_rs::mft::ATTR_FILE_NAME, &[]));
    } else if directory && (changed || changes.len() == 1) {
        // Multi-claim directory repair still needs the original alias namespace
        // to prove which old index links survive. Normalize an unchanged family
        // here only when its sole claim cannot have an alias partner.
        changed |= super::normalize_surviving_aliases(&mut changes)?;
    }
    Ok(changed.then_some(changes))
}

/// Restore names only for intact allocated base objects. Lost attribute
/// contents and ambiguous extension ownership never become empty placeholders.
pub(crate) fn namespace_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    changed: &mut File,
) -> io::Result<()> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let table = checked_family_image(&mut volume, &mft, system_record::UPCASE)?;
    let table = MftRecord::from_decoded(&table)?;
    let mut upcase = vec![0; ntfs_rs::upcase::UPCASE_BYTES];
    volume.read_attribute(table.stream(ATTR_DATA, &[])?, 0, &mut upcase)?;
    ntfs_rs::upcase::validate_mapping(&upcase)?;
    let root = RepairFamily::load(&mut volume, &mft, system_record::ROOT)?.reference;
    let mut numbers = base_numbers(&mut volume, &mft)?;
    drop(volume);
    let mut space = None;
    let mut recovery_parent = None;
    let mut file_ordinal = 0u32;
    let mut directory_ordinal = 0u32;
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        if number < system_record::RESERVED && system_filename(number).is_none() {
            continue;
        }
        loop {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let reference = family.reference;
            let record = MftRecord::from_decoded(&family.logical)?;
            if let Some(name) = system_filename(number) {
                if !system_filename_valid(&record, reference)?
                    || u64_at(
                        record.stream(ntfs_rs::mft::ATTR_FILE_NAME, &[])?.resident_value()?,
                        filename::PARENT_REFERENCE_OFFSET,
                    )? != root
                {
                    drop(volume);
                    super::repair_system_filename(source, boot, patches, reference, name, root)?;
                    checker::consistency::audit_slot(changed, number, Some(Some(reference)))?;
                    space = None;
                    continue;
                }
                break;
            }
            if let Some(directory) = filename_directory_type(&record)? {
                let old = record.flags()?;
                let flags =
                    (old & !record_layout::DIRECTORY) | if directory { record_layout::DIRECTORY } else { 0 };
                if flags != old {
                    let mut before = vec![0; boot.record_bytes as usize];
                    volume.read_mft_record(&mft, number, &mut before)?;
                    let mut after = before.clone();
                    MftRecord::parse(&mut after, boot.bytes_per_sector)?;
                    e::p16(&mut after, record_layout::FLAGS_OFFSET, flags)?;
                    e::validate(&after)?;
                    protect_mft_record(&mut after, boot.bytes_per_sector)?;
                    let mut extra = RepairPlan::new(patches.length)?;
                    repair_record_patch(
                        &mut volume,
                        mft.stream(ATTR_DATA, &[])?,
                        number,
                        &before,
                        &after,
                        &mut extra,
                    )?;
                    drop(volume);
                    compose_plan(patches, extra)?;
                    checker::consistency::audit_slot(changed, number, Some(Some(reference)))?;
                    continue;
                }
            }
            if let Some(changes) = unique_filename_changes(
                &mut volume,
                &mft,
                family.reference,
                record.flags()? & record_layout::DIRECTORY != 0,
                &upcase,
            )? {
                let mut extra = RepairPlan::new(patches.length)?;
                if space.is_none() {
                    space = Some(RepairSpace::new(&mut volume, &mft)?);
                }
                let result = family.store(&mut volume, &mft, changes, space.as_mut().unwrap(), &mut extra);
                drop(volume);
                if !commit_store(result, extra, source, boot, patches)? {
                    space = None;
                    continue;
                }
                checker::consistency::audit_slot(changed, number, Some(Some(reference)))?;
                continue;
            }
            if record.attributes().any(|a| a.is_ok_and(|a| a.kind == ntfs_rs::mft::ATTR_FILE_NAME)) {
                break;
            }
            // Reclaim Slate deletion orphans instead of reconnecting already
            // deleted files into found.000 and retaining their clusters.
            if number >= ntfs_rs::mft_growth::FIRST_USER_RECORD && record.link_count()? == 0 {
                let mut ea_bytes = vec![0; ntfs_rs::ea::MAX_STREAM];
                let marked_orphan = ntfs_rs::ea::read_stream(&mut volume, &record, &mut ea_bytes)
                    .ok()
                    .and_then(|len| ntfs_rs::ea::find(&ea_bytes[..len], ntfs_rs::file_lifecycle::ORPHAN).ok())
                    .flatten()
                    .is_some();
                if marked_orphan {
                    let mut extra = RepairPlan::new(patches.length)?;
                    let data = mft.stream(ATTR_DATA, &[])?;
                    for (member, (before, mut after)) in repair_members(&mut volume, &mft, reference)? {
                        let member = ntfs_rs::mft::reference_number(member);
                        retire_record(&mut volume, &mft, member, &before, &mut after, &mut extra, false)?;
                        protect_mft_record(&mut after, boot.bytes_per_sector)?;
                        repair_record_patch(&mut volume, data, member, &before, &after, &mut extra)?;
                    }
                    drop(volume);
                    compose_plan(patches, extra)?;
                    checker::consistency::audit_slot(changed, number, Some(Some(reference)))?;
                    space = None;
                    break;
                }
            }
            let Some(parent) = recovery_parent else {
                // Allocating the folder can grow the MFT and consume free slots.
                // Reload the family and allocation state before publishing names.
                drop(volume);
                let parent = recovery_directory(source, boot, patches)
                    .map_err(|error| io::Error::new(error.kind(), format!("recovery directory: {error}")))?;
                checker::consistency::audit_slot(
                    changed,
                    ntfs_rs::mft::reference_number(parent),
                    Some(Some(parent)),
                )?;
                recovery_parent = Some(parent);
                space = None;
                continue;
            };
            let directory = record.flags()? & record_layout::DIRECTORY != 0;
            let ordinal = if directory { directory_ordinal } else { file_ordinal };
            let value = orphan_filename(&mut volume, &record, parent, ordinal, None)?;
            let mut attribute = StreamChange::resident(ntfs_rs::mft::ATTR_FILE_NAME, &[], &value)?;
            attribute.attribute.as_mut().unwrap()[RESIDENT_INDEXED_OFFSET] = RESIDENT_INDEXED;
            let mut extra = RepairPlan::new(patches.length)?;
            if space.is_none() {
                space = Some(RepairSpace::new(&mut volume, &mft)?);
            }
            let result = family.store(&mut volume, &mft, vec![attribute], space.as_mut().unwrap(), &mut extra);
            drop(volume);
            if !commit_store(result, extra, source, boot, patches)? {
                space = None;
                continue;
            }
            checker::consistency::audit_slot(changed, number, Some(Some(reference)))?;
            let counter = if directory { &mut directory_ordinal } else { &mut file_ordinal };
            *counter += 1;
            break;
        }
    }
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    // Only derived system files are recreated. Quota policies and journal
    // histories cannot be manufactured from unrelated files.
    let mut needs_object = false;
    let mut needs_reparse = false;
    numbers.seek(SeekFrom::Start(0))?;
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        needs_object |= record.local_attribute(semantic::ATTR_OBJECT_ID, &[])?.is_some();
        needs_reparse |= record.local_attribute(ntfs_rs::reparse::ATTR_REPARSE, &[])?.is_some();
    }
    for (needed, name, index) in [(needs_object, "$ObjId", O), (needs_reparse, "$Reparse", R)] {
        if needed && extend_metadata_file(&mut volume, &mft, name)?.is_none() {
            drop(volume);
            create_indexed_file(source, boot, patches, name, index, None)?;
            return namespace_repairs(source, boot, patches, changed);
        }
    }
    Ok(())
}

// New indexed objects inherit their explicit parent's security identity.
// Reuse the repair allocator so bitmap and record edits stay ordered.
fn create_indexed_file(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    name: &str,
    index: &[u8],
    directory: Option<(u64, u32)>,
) -> io::Result<u64> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let parent = RepairFamily::load(
        &mut volume,
        &mft,
        directory.map_or(system_record::EXTEND, |(reference, _)| ntfs_rs::mft::reference_number(reference)),
    )?;
    if directory.is_some_and(|(reference, _)| parent.reference != reference) {
        return Err(reject("recovery directory parent identity changed"));
    }
    let record = MftRecord::from_decoded(&parent.logical)?;
    let mut si = record
        .local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])?
        .ok_or_else(|| reject("metadata parent has no security identity"))?
        .resident_value()?
        .to_vec();
    if !matches!(si.len(), semantic::SI_LEGACY_BYTES | semantic::SI_MODERN_BYTES) {
        return Err(reject("unknown parent standard-information layout"));
    }
    let flags = if let Some((_, flags)) = directory {
        flags
    } else {
        (u32_at(&si, SI_FLAGS_OFFSET)?
            & !(ntfs_rs::std_info::DIRECTORY
                | ntfs_rs::std_info::SPARSE
                | ntfs_rs::std_info::REPARSE_POINT
                | ntfs_rs::std_info::COMPRESSED
                | ntfs_rs::std_info::ENCRYPTED))
            | RECOVERY_DIRECTORY_FLAGS
    };
    // Capture one creation time for the fresh recovery folder. Its group
    // directories inherit that batch time; existing objects keep their times.
    if directory.is_some_and(|(_, flags)| flags == RECOVERY_DIRECTORY_FLAGS) {
        let created = patches.recovery_created;
        for time in si[..SI_TIMES_BYTES].chunks_exact_mut(TIME_BYTES) {
            time.copy_from_slice(&created.to_le_bytes());
        }
    }
    si[SI_FLAGS_OFFSET..SI_FLAGS_END].copy_from_slice(&flags.to_le_bytes());
    // New system metadata has no inherited quota charge or USN history.
    if si.len() == semantic::SI_MODERN_BYTES {
        si[semantic::SI_OWNER_OFFSET..SI_SECURITY_ID_OFFSET].fill(0);
        si[semantic::SI_QUOTA_CHARGE_OFFSET..semantic::SI_MODERN_BYTES].fill(0);
    }
    let descriptor = if let Some(attribute) = record.local_attribute(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[])? {
        let size = attribute.data_size()? as usize;
        if !(SECURITY_DESCRIPTOR_HEADER_BYTES..=ntfs_rs::security::MAX_STORED_DESCRIPTOR).contains(&size) {
            return Err(reject("parent security descriptor size is unsupported"));
        }
        let mut bytes = vec![0; size];
        volume.read_attribute(attribute, 0, &mut bytes)?;
        ntfs_rs::security::validate_storable(&bytes)?;
        Some((bytes, attribute.nonresident))
    } else {
        None
    };
    if descriptor.is_none()
        && (si.len() != semantic::SI_MODERN_BYTES || u32_at(&si, SI_SECURITY_ID_OFFSET)? < FIRST_SECURITY_ID)
    {
        return Err(reject("parent has no validated descriptor identity for new metadata"));
    }
    let mut extra = RepairPlan::new(patches.length)?;
    let mut cursor = ntfs_rs::mft_growth::FIRST_USER_RECORD;
    let allocation = repair_new_extension(&mut volume, &mft, 0, &mut cursor, &mut extra, u64::MAX);
    let (reference, (before, mut after)) = match allocation {
        Ok(pair) => pair,
        Err(error) if error.kind() == io::ErrorKind::OutOfMemory => {
            drop(volume);
            repair_mft_growth(source, boot, patches)?;
            return create_indexed_file(source, boot, patches, name, index, directory);
        }
        Err(error) => return Err(error),
    };
    let mut attrs = vec![StreamChange::resident(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[], &si)?];
    if let Some((bytes, nonresident)) = descriptor {
        if nonresident {
            // A copied descriptor owns fresh storage; sharing its parent's
            // extents would create a metadata cross-link.
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            let attribute = space.stream(
                &mut volume,
                ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR,
                &[],
                &mut bytes.as_slice(),
                bytes.len() as u64,
                &mut extra,
            )?;
            e::insert(&mut after, &attribute)?;
        } else {
            attrs.push(StreamChange::resident(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[], &bytes)?);
        }
    }
    for attr in attrs {
        e::insert(&mut after, &attr.attribute.unwrap())?;
    }
    if directory.is_some() {
        e::p16(&mut after, record_layout::FLAGS_OFFSET, record_layout::IN_USE | record_layout::DIRECTORY)?;
    }
    let mut filename = recovery_filename(&mut volume, &MftRecord::from_decoded(&after)?, parent.reference, name)?;
    if directory.is_some() {
        filename[filename::NAMESPACE_OFFSET] = filename::WIN32_AND_DOS;
    }
    let mut attr = StreamChange::resident(ntfs_rs::mft::ATTR_FILE_NAME, &[], &filename)?.attribute.unwrap();
    attr[RESIDENT_INDEXED_OFFSET] = RESIDENT_INDEXED;
    e::insert(&mut after, &attr)?;
    let (root, _, _) = rebuilt_index(
        boot,
        checker::consistency::scratch_file()?,
        0,
        0,
        NEW_INDEX_ROOT_ROOM,
        if directory.is_some() { ntfs_rs::mft::ATTR_FILE_NAME } else { 0 },
        if directory.is_some() { COLLATION_FILENAME } else { semantic::COLLATION_U32_SEQUENCE },
    )?;
    e::insert(
        &mut after,
        &StreamChange::resident(ntfs_rs::mft::ATTR_INDEX_ROOT, index, &root)?.attribute.unwrap(),
    )?;
    e::p16(&mut after, RECORD_LINKS_OFFSET, 1)?;
    e::p64(&mut after, record_layout::BASE_REFERENCE_OFFSET, 0)?;
    e::validate(&after)?;
    protect_mft_record(&mut after, boot.bytes_per_sector)?;
    repair_record_patch(
        &mut volume,
        mft.stream(ATTR_DATA, &[])?,
        ntfs_rs::mft::reference_number(reference),
        &before,
        &after,
        &mut extra,
    )?;
    drop(volume);
    compose_plan(patches, extra)?;
    Ok(reference)
}

fn recovery_folder_ordinal(text: &[u8], upcase: &[u8]) -> io::Result<Option<usize>> {
    if text.len() != RECOVERY_FOLDER_UNITS * filename::CODE_UNIT_BYTES {
        return Ok(None);
    }
    let mut folded = [0; RECOVERY_FOLDER_UNITS];
    for (index, unit) in text.chunks_exact(filename::CODE_UNIT_BYTES).enumerate() {
        let unit = u16::from_le_bytes([unit[0], unit[1]]);
        folded[index] = u16_at(upcase, usize::from(unit) * filename::CODE_UNIT_BYTES)?;
    }
    if folded[..RECOVERY_FOLDER_PREFIX_UNITS] != [b'F', b'O', b'U', b'N', b'D', b'.'].map(u16::from)
        || folded[RECOVERY_FOLDER_PREFIX_UNITS..].iter().any(|unit| !(DIGIT_ZERO..=DIGIT_NINE).contains(unit))
    {
        return Ok(None);
    }
    Ok(Some(
        usize::from(folded[RECOVERY_FOLDER_PREFIX_UNITS] - DIGIT_ZERO) * (DECIMAL_RADIX as usize).pow(2)
            + usize::from(folded[RECOVERY_FOLDER_PREFIX_UNITS + 1] - DIGIT_ZERO) * DECIMAL_RADIX as usize
            + usize::from(folded[RECOVERY_FOLDER_PREFIX_UNITS + 2] - DIGIT_ZERO),
    ))
}

// Existing found folders reserve their names. Only a folder allocated by this
// plan may receive additional recovered objects during the same repair.
pub(crate) fn recovery_directory(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<u64> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let root = RepairFamily::load(&mut volume, &mft, system_record::ROOT)?.reference;
    let table = checked_family_image(&mut volume, &mft, system_record::UPCASE)?;
    let table = MftRecord::from_decoded(&table)?;
    let mut upcase = vec![0; ntfs_rs::upcase::UPCASE_BYTES];
    volume.read_attribute(table.stream(ATTR_DATA, &[])?, 0, &mut upcase)?;
    let mut occupied = [false; RECOVERY_FOLDER_COUNT];
    let mut numbers = base_numbers(&mut volume, &mft)?;
    let mut original = Volume::new(Image(crate::linux::open_image(source)?), boot)?;
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME || attribute.nonresident {
                continue;
            }
            let value = attribute.resident_value()?;
            if value.len() < filename::HEADER_BYTES || u64_at(value, filename::PARENT_REFERENCE_OFFSET)? != root {
                continue;
            }
            let Some(ordinal) = recovery_folder_ordinal(&value[filename::HEADER_BYTES..], &upcase)? else {
                continue;
            };
            occupied[ordinal] = true;
            if record.flags()? & record_layout::DIRECTORY == 0 {
                continue;
            }
            let mut before = vec![0; boot.record_bytes as usize];
            original.read_mft_record(&mft, number, &mut before)?;
            // Only a free or newly formatted source slot proves this directory
            // belongs to the current plan. Existing found folders stay occupied.
            if before.iter().all(|byte| *byte == 0)
                || (before.get(..record_layout::SIGNATURE_BYTES) == Some(b"FILE")
                    && u16_at(&before, record_layout::FLAGS_OFFSET)? & record_layout::IN_USE == 0)
            {
                return Ok(family.reference);
            }
        }
    }
    let ordinal = occupied
        .iter()
        .position(|present| !present)
        .ok_or_else(|| reject("all recovery directory names are occupied"))?;
    drop(volume);
    create_indexed_file(
        source,
        boot,
        patches,
        &format!("found.{ordinal:03}"),
        ntfs_rs::index_tree::I30,
        Some((root, RECOVERY_DIRECTORY_FLAGS)),
    )
}

// Missing-parent groups share the fallback directory counter, but retain their
// children's names. Their ordinary flags differ from the enclosing found folder.
pub(crate) fn recovery_subdirectory(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    parent: u64,
    ordinal: u32,
) -> io::Result<u64> {
    create_indexed_file(
        source,
        boot,
        patches,
        &format!("dir{ordinal:04}.chk"),
        ntfs_rs::index_tree::I30,
        Some((parent, 0)),
    )
}

// Publication reuses the family allocator for both cleanup and replacement.
// The payload remains external and is rewound after allocation retries.
pub(crate) fn store_security_stream(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    payload: &mut File,
    bytes: u64,
) -> io::Result<()> {
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::SECURE)?;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        payload.seek(SeekFrom::Start(0))?;
        let changes = space.stream_changes(&mut volume, ATTR_DATA, b"$\0S\0D\0S\0", payload, bytes, &mut extra)?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if commit_store(result, extra, source, boot, patches)? {
            return Ok(());
        }
    }
}

fn write_mirrored_sds_entry(payload: &mut File, offset: u64, bytes: &[u8]) -> io::Result<()> {
    for at in [offset, offset + SDS_MIRROR_REGION_BYTES] {
        payload.seek(SeekFrom::Start(at))?;
        payload.write_all(bytes)?;
    }
    Ok(())
}

// Keep every accepted permission body, including opaque ACL policy. Only
// descriptor offsets change when a replacement requires a different length.
pub(crate) fn repack_security_stream(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    descriptors: &mut File,
    catalog: &mut File,
) -> io::Result<()> {
    let mut payload = checker::consistency::scratch_file()?;
    let mut offset = 0_u64;
    let mut previous = None;
    catalog.seek(SeekFrom::Start(0))?;
    while let Some([id, _, position, _]) = checker::consistency::inventory_next(catalog)? {
        if previous.replace(id) == Some(id) {
            return Err(reject("duplicate descriptor identity prevents permission replacement"));
        }
        let mut header = [0; SDS_HEADER_BYTES];
        descriptors.seek(SeekFrom::Start(position))?;
        descriptors.read_exact(&mut header)?;
        let length = u32_at(&header, ntfs_rs::security::sds_layout::LENGTH_OFFSET)? as usize;
        if offset % SDS_PAIR_BYTES + length as u64 > SDS_MIRROR_REGION_BYTES {
            offset = (offset / SDS_PAIR_BYTES + 1) * SDS_PAIR_BYTES;
        }
        let mut bytes = vec![0; length];
        bytes[..SDS_HEADER_BYTES].copy_from_slice(&header);
        descriptors.read_exact(&mut bytes[SDS_HEADER_BYTES..])?;
        bytes[SDS_OFFSET_FIELD..SDS_OFFSET_FIELD + std::mem::size_of::<u64>()]
            .copy_from_slice(&offset.to_le_bytes());
        ntfs_rs::security::SdsEntry::parse(&bytes, offset)?;
        descriptors.seek(SeekFrom::Start(position))?;
        descriptors.write_all(&bytes[..SDS_HEADER_BYTES])?;
        write_mirrored_sds_entry(&mut payload, offset, &bytes)?;
        offset += (length as u64 + SDS_ALIGNMENT - 1) & !(SDS_ALIGNMENT - 1);
    }
    let length = offset + SDS_MIRROR_REGION_BYTES;
    payload.set_len(length)?;
    store_security_stream(source, boot, patches, &mut payload, length)
}

// Undefined per-file identities receive explicit restricted permissions.
// Valid inline descriptors take precedence and only their conflicting ID is
// cleared. Device read failures and ambiguous attribute families still refuse.
pub(crate) fn security_defaults(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    indexed: &mut File,
) -> io::Result<()> {
    let mut numbers = planned_base_numbers(source, boot, patches)?;
    while let Some([number, ..]) = checker::consistency::inventory_next(&mut numbers)? {
        loop {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            let inline = record.local_attribute(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[])?;
            let id = record.security_id()?;
            if inline.is_none() && id == Some(0) {
                break;
            }
            if inline.is_none()
                && id.is_some_and(|id| id >= FIRST_SECURITY_ID)
                && checker::consistency::inventory_find(indexed, u64::from(id.unwrap()))?.is_some()
            {
                break;
            }
            let mut accepted = None;
            if let Some(attribute) = inline {
                let length = attribute.data_size()? as usize;
                if (SECURITY_DESCRIPTOR_HEADER_BYTES..=ntfs_rs::security::MAX_STORED_DESCRIPTOR).contains(&length)
                    && attribute.flags()? == 0
                {
                    let mut bytes = vec![0; length];
                    volume.read_attribute(attribute, 0, &mut bytes)?;
                    if ntfs_rs::security::SecurityDescriptor::parse(&bytes).is_ok() {
                        accepted = Some(bytes);
                    }
                }
            }
            if accepted.is_some() && id.unwrap_or(0) == 0 {
                break;
            }
            let replaced = accepted.is_none();
            let descriptor = match accepted {
                Some(bytes) => bytes,
                None => {
                    let mut bytes = vec![0; ntfs_rs::security_create::RECOVERY_DESCRIPTOR_BYTES];
                    ntfs_rs::security_create::recovery_descriptor(&mut bytes)?;
                    bytes
                }
            };
            let mut changes = Vec::new();
            if inline.is_some() || id.is_none() {
                changes.push(StreamChange::resident(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[], &descriptor)?);
            }
            if id.is_some_and(|id| id != 0) {
                let mut info = record
                    .local_attribute(ntfs_rs::std_info::SI, &[])?
                    .ok_or_else(|| reject("missing standard information during permission repair"))?
                    .resident_value()?
                    .to_vec();
                info[SI_SECURITY_ID_OFFSET..SI_SECURITY_ID_OFFSET + std::mem::size_of::<u32>()].fill(0);
                changes.push(StreamChange::resident(ntfs_rs::std_info::SI, &[], &info)?);
            }
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            let mut extra = RepairPlan::new(patches.length)?;
            let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
            drop(volume);
            if commit_store(result, extra, source, boot, patches)? {
                if replaced {
                    eprintln!(
                        "security repair: record {number} receives restricted SYSTEM/Administrators defaults"
                    );
                }
                break;
            }
        }
    }
    Ok(())
}

/// Compact validated descriptors without renumbering security IDs or changing
/// any surviving ACL, owner, group, SACL or mandatory integrity label.
pub(crate) fn security_cleanup(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let mut numbers = base_numbers(&mut volume, &mft)?;
    let mut referenced = BTreeSet::new();
    while let Some([number, _, _, _]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        if record.local_attribute(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[])?.is_none() {
            if let Some(id) = record.security_id()?.filter(|id| *id >= FIRST_SECURITY_ID) {
                referenced.insert(id);
            }
        }
    }
    let family = RepairFamily::load(&mut volume, &mft, system_record::SECURE)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    let name = b"$\0S\0D\0S\0";
    let sds = record.local_attribute(ATTR_DATA, name)?.ok_or_else(|| reject("missing $SDS"))?;
    let mut inventory = checker::consistency::DiskInventory::new();
    let mut failed = None;
    ntfs_rs::security_store::visit_record_descriptors(
        &mut volume,
        &record,
        &mut vec![0; boot.index_block_bytes as usize],
        &mut vec![0; boot.index_block_bytes as usize],
        &mut vec![0; ntfs_rs::security::MAX_STORED_DESCRIPTOR + SDS_HEADER_BYTES],
        |entry| {
            if let Err(error) =
                inventory.push([u64::from(entry.security_id), entry.offset, u64::from(entry.length), 0])
            {
                failed = Some(error);
                return Err(ntfs_rs::Error::Io);
            }
            Ok(())
        },
    )
    .map_err(|error| failed.unwrap_or_else(|| invalid(error)))?;
    let mut inventory = inventory.finish()?;
    let mut payload = checker::consistency::scratch_file()?;
    let mut pair = 0_u64;
    let mut at = 0_u64;
    let mut discarded = 0_u64;
    let mut retained = 0_u64;
    while let Some([id, offset, length, _]) = checker::consistency::inventory_next(&mut inventory)? {
        // Keep the established initial templates as well as referenced IDs.
        if id >= FIRST_PRUNABLE_SECURITY_ID && !referenced.contains(&(id as u32)) {
            discarded += 1;
            continue;
        }
        let padded = (length + SDS_ALIGNMENT - 1) & !(SDS_ALIGNMENT - 1);
        if padded > SDS_MIRROR_REGION_BYTES {
            return Err(reject("descriptor does not fit an SDS block"));
        }
        if at + padded > SDS_MIRROR_REGION_BYTES {
            pair += SDS_PAIR_BYTES;
            at = 0;
        }
        let mut bytes = vec![0; length as usize];
        volume.read_attribute(sds, offset, &mut bytes)?;
        ntfs_rs::security::SdsEntry::parse(&bytes, offset)?;
        bytes[SDS_OFFSET_FIELD..SDS_OFFSET_FIELD + std::mem::size_of::<u64>()]
            .copy_from_slice(&(pair + at).to_le_bytes());
        write_mirrored_sds_entry(&mut payload, pair + at, &bytes)?;
        referenced.remove(&(id as u32));
        at += padded;
        retained += 1;
    }
    if !referenced.is_empty() {
        return Err(reject("referenced security IDs have no valid descriptor; cleanup refused"));
    }
    if discarded == 0 || retained == 0 {
        return Ok(());
    }
    let bytes = pair + SDS_MIRROR_REGION_BYTES + at;
    payload.set_len(bytes)?;
    drop(volume);
    store_security_stream(source, boot, patches, &mut payload, bytes)?;
    // Index offsets follow the compacted SDS. Rebuild from the new headers.
    security_repairs(source, boot, patches)
}

// Standard NTFS 3.x type definitions. Private definitions remain volume
// metadata and are retained verbatim when their framing is intact.
fn standard_definitions() -> BTreeMap<u32, Vec<u8>> {
    attrdef::STANDARD.iter().map(|definition| (definition.kind(), definition.encode().to_vec())).collect()
}

#[cfg(test)]
mod attribute_definition_tests {
    include!("../tests/recovery/metadata_attribute_definitions.rs");
}

fn definition_valid(row: &[u8]) -> bool {
    let kind = u32_at(row, attrdef::TYPE_OFFSET).unwrap();
    let end = row[..attrdef::NAME_BYTES].chunks_exact(filename::CODE_UNIT_BYTES).position(|b| b == [0, 0]);
    let min = i64::from_le_bytes(row[attrdef::MINIMUM_OFFSET..attrdef::MAXIMUM_OFFSET].try_into().unwrap());
    let max = i64::from_le_bytes(row[attrdef::MAXIMUM_OFFSET..attrdef::ROW_BYTES].try_into().unwrap());
    kind != 0
        && kind < attrdef::TYPE_LIMIT
        && kind % attrdef::TYPE_ALIGNMENT == 0
        && end.is_some_and(|end| {
            end > 1
                && row[..filename::CODE_UNIT_BYTES] == u16::from(b'$').to_le_bytes()
                && char::decode_utf16(
                    row[..end * filename::CODE_UNIT_BYTES]
                        .chunks_exact(filename::CODE_UNIT_BYTES)
                        .map(|b| u16::from_le_bytes(b.try_into().unwrap())),
                )
                .all(|unit| unit.is_ok())
                && row[end * filename::CODE_UNIT_BYTES..attrdef::NAME_BYTES].iter().all(|b| *b == 0)
        })
        && min >= 0
        && (max == attrdef::UNBOUNDED || max >= min)
}

fn definition_bytes<Rd: ReadAt>(volume: &mut Volume<Rd>, record: &MftRecord<'_>) -> io::Result<Option<Vec<u8>>> {
    let Some(data) = record.local_attribute(ATTR_DATA, &[])? else {
        return Ok(None);
    };
    let bytes = data.data_size()?;
    if bytes > MAX_ATTRDEF_STREAM_BYTES {
        return Err(reject("attribute definition table is too large"));
    }
    if data.flags()? != 0 {
        return Err(reject("attribute definition stream has unsupported storage flags"));
    }
    let mut value = vec![0; bytes as usize];
    volume.read_attribute(data, 0, &mut value)?;
    Ok(Some(value))
}

fn definitions_valid(value: &[u8]) -> bool {
    if value.len() < attrdef::ROW_BYTES || value.len() % attrdef::ROW_BYTES != 0 {
        return false;
    }
    let mut expected = standard_definitions();
    let mut previous = 0;
    for (i, row) in value.chunks_exact(attrdef::ROW_BYTES).enumerate() {
        if row.iter().all(|b| *b == 0) {
            return expected.is_empty() && value[i * attrdef::ROW_BYTES..].iter().all(|b| *b == 0);
        }
        let kind = u32_at(row, attrdef::TYPE_OFFSET).unwrap();
        if !definition_valid(row) || kind <= previous {
            return false;
        }
        previous = kind;
        if let Some(standard) = expected.remove(&kind) {
            if row != standard {
                return false;
            }
        }
    }
    false
}

fn defined_attribute_types<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    kinds: &BTreeSet<u32>,
) -> io::Result<bool> {
    let mut numbers = base_numbers(volume, mft)?;
    while let Some([number, ..]) = checker::consistency::inventory_next(&mut numbers)? {
        let family = RepairFamily::load(volume, mft, number)?;
        for attribute in MftRecord::from_decoded(&family.logical)?.attributes() {
            let kind = attribute?.kind;
            if !kinds.contains(&kind) || !attrdef::STANDARD.iter().any(|definition| definition.kind() == kind) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn definition_kinds(value: &[u8]) -> BTreeSet<u32> {
    value
        .chunks_exact(attrdef::ROW_BYTES)
        .map(|row| u32_at(row, attrdef::TYPE_OFFSET).unwrap())
        .filter(|kind| *kind != 0)
        .collect()
}

fn store_data_stream<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    family: RepairFamily,
    bytes: &[u8],
    plan_length: u64,
) -> io::Result<(io::Result<()>, RepairPlan)> {
    let mut space = RepairSpace::new(volume, mft)?;
    let mut extra = RepairPlan::new(plan_length)?;
    let changes = space.stream_changes(volume, ATTR_DATA, &[], &mut &bytes[..], bytes.len() as u64, &mut extra)?;
    let result = family.store(volume, mft, changes, &mut space, &mut extra);
    Ok((result, extra))
}

fn audit_definitions<Rd: ReadAt>(
    volume: &mut Volume<Rd>,
    mft: &MftRecord<'_>,
    emit: &mut impl FnMut(&'static str, Option<u64>, String),
) -> io::Result<()> {
    let result = (|| -> io::Result<bool> {
        let family = RepairFamily::load(volume, mft, system_record::ATTRDEF)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let Some(value) = definition_bytes(volume, &record)? else { return Ok(false) };
        if !definitions_valid(&value) || record.stream(ATTR_DATA, &[])?.initialized_size()? != value.len() as u64 {
            return Ok(false);
        }
        defined_attribute_types(volume, mft, &definition_kinds(&value))
    })();
    match result {
        Ok(true) => {}
        Ok(false) => emit(
            "attribute-definitions-invalid",
            Some(system_record::ATTRDEF),
            "$AttrDef definitions, ordering, terminator or live attribute types are invalid".into(),
        ),
        Err(error) => emit("attribute-definitions-invalid", Some(system_record::ATTRDEF), error.to_string()),
    }
    Ok(())
}

pub(crate) fn system_table_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::ATTRDEF)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let old = definition_bytes(&mut volume, &record)?;
        let initialized = if let Some(data) = record.local_attribute(ATTR_DATA, &[])? {
            data.initialized_size()? == data.data_size()?
        } else {
            false
        };
        if let Some(value) = old.as_ref().filter(|value| initialized && definitions_valid(value)) {
            if !defined_attribute_types(&mut volume, &mft, &definition_kinds(value))? {
                return Err(reject("existing attribute type has no recoverable definition"));
            }
            break;
        }
        let mut rows = standard_definitions();
        let mut ambiguous = BTreeSet::new();
        if let Some(value) = old {
            for row in value.chunks_exact(attrdef::ROW_BYTES) {
                if row.iter().all(|b| *b == 0) {
                    continue;
                }
                let kind = u32_at(row, attrdef::TYPE_OFFSET).unwrap();
                if attrdef::STANDARD.iter().any(|definition| definition.kind() == kind) {
                    continue;
                }
                if !definition_valid(row) {
                    continue;
                }
                if let Some(previous) = rows.insert(kind, row.to_vec()) {
                    if previous != row {
                        ambiguous.insert(kind);
                    }
                }
            }
        }
        for kind in ambiguous {
            rows.remove(&kind);
        }
        // Never publish a table which leaves an existing private type undefined.
        if !defined_attribute_types(&mut volume, &mft, &rows.keys().copied().collect())? {
            return Err(reject("existing attribute type has no recoverable definition"));
        }
        let mut value: Vec<u8> = rows.into_values().flatten().collect();
        value.resize(value.len() + attrdef::ROW_BYTES, 0);
        let (result, extra) = store_data_stream(&mut volume, &mft, family, &value, patches.length)?;
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            continue;
        }
        break;
    }
    let (after, mapping_replaced) = loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::UPCASE)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let data = record.local_attribute(ATTR_DATA, &[])?;
        let mut before = vec![0; ntfs_rs::upcase::UPCASE_BYTES];
        let complete = if let Some(data) = data {
            if data.flags()? != 0 {
                return Err(reject("unsupported case-mapping stream flags"));
            }
            let count = data.data_size()?.min(before.len() as u64) as usize;
            volume.read_attribute(data, 0, &mut before[..count])?;
            count == before.len() && data.data_size()? == count as u64 && data.initialized_size()? == count as u64
        } else {
            false
        };
        let information = record.local_attribute(ATTR_DATA, UPCASE_INFO)?;
        let mut header = [0; ntfs_rs::upcase::INFORMATION_BYTES];
        let trusted = complete
            && ntfs_rs::upcase::validate_mapping(&before).is_ok()
            && if let Some(info) = information {
                if info.flags()? != 0 || info.data_size()? < header.len() as u64 {
                    false
                } else {
                    volume.read_attribute(info, 0, &mut header)?;
                    info.initialized_size()? == info.data_size()?
                        && ntfs_rs::upcase::validate_information(&before, &header, info.data_size()?).is_ok()
                }
            } else {
                false
            };
        let after = if trusted { before.clone() } else { ntfs_rs::upcase::RECOVERY_MAPPING.to_vec() };
        let mapping_replaced = !complete || before != after;
        if mapping_replaced {
            let (result, extra) = store_data_stream(&mut volume, &mft, family, &after, patches.length)?;
            drop(volume);
            if !commit_store(result, extra, source, boot, patches)? {
                continue;
            }
        } else {
            drop(volume);
        }
        break (after, mapping_replaced);
    };
    // Publish mapping bytes and their information checksum in one repair plan.
    // Intact information keeps its version fields, trailing bytes and ownership.
    let checksum = ntfs_rs::upcase::information_checksum(&after).to_le_bytes();
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::UPCASE)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let information = record.local_attribute(ATTR_DATA, UPCASE_INFO)?;
        let mut header = [0; ntfs_rs::upcase::INFORMATION_BYTES];
        let framed = if let Some(info) = information {
            info.flags()? == 0
                && info.data_size()? >= header.len() as u64
                && info.initialized_size()? == info.data_size()?
                && {
                    volume.read_attribute(info, 0, &mut header)?;
                    u64::from(u32_at(&header, 0)?) == info.data_size()?
                }
        } else {
            false
        };
        if !mapping_replaced
            && framed
            && header[UPCASE_CHECKSUM_OFFSET..UPCASE_CHECKSUM_OFFSET + UPCASE_CHECKSUM_BYTES] == checksum
        {
            break;
        }
        let mut extra = RepairPlan::new(patches.length)?;
        let result = if framed && !mapping_replaced {
            let info = information.ok_or_else(|| reject("missing information stream"))?;
            if info.nonresident {
                plan_nonresident_overwrite(
                    info,
                    boot,
                    UPCASE_CHECKSUM_OFFSET as u64,
                    UPCASE_CHECKSUM_BYTES as u64,
                    |span| {
                        let start = span.source_offset as usize;
                        let end = start + span.length as usize;
                        extra
                            .push(Patch::new(
                                span.physical_offset,
                                header[UPCASE_CHECKSUM_OFFSET + start..UPCASE_CHECKSUM_OFFSET + end].to_vec(),
                                checksum[start..end].to_vec(),
                            ))
                            .io()
                    },
                )
                .map(|_| ())
                .map_err(invalid)
            } else {
                family
                    .patch_resident_values(
                        &mut volume,
                        &mft,
                        ATTR_DATA,
                        UPCASE_INFO,
                        &mut |value| {
                            value[UPCASE_CHECKSUM_OFFSET..UPCASE_CHECKSUM_OFFSET + UPCASE_CHECKSUM_BYTES]
                                .copy_from_slice(&checksum);
                            Ok(())
                        },
                        &mut extra,
                    )
                    .map(|_| ())
            }
        } else {
            let information = ntfs_rs::upcase::build_information(&after);
            let change = StreamChange::resident(ATTR_DATA, UPCASE_INFO, &information)?;
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            family.store(&mut volume, &mft, vec![change], &mut space, &mut extra)
        };
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            continue;
        }
        break;
    }
    Ok(())
}
