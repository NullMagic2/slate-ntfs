//! Module: slate_ntfs_tools::recovery_io::directories
//! Purpose: Repair MFT record framing, table growth, directory indexes and cycles.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that stages record, MFT-growth, orphan and
//!     directory-index edits through the shared disk-backed RepairPlan.

use super::*;

// Recover only header fields derived from the surviving, fixup-validated
// attribute chain. Neither sequence numbers nor missing attribute contents
// can be inferred from a directory name or a plausible-looking raw sector.
pub(super) fn decode_repair_record(raw: &[u8], sector: u16) -> io::Result<(Vec<u8>, bool)> {
    use ntfs_rs::record_edit::{attr_len, p16, p32, validate};

    let mut decoded = raw.to_vec();
    if MftRecord::parse(&mut decoded, sector).is_ok() && validate(&decoded).is_ok() {
        let next = u16_field(&decoded, record_layout::NEXT_ATTRIBUTE_ID_OFFSET)?;
        if !MftRecord::from_decoded(&decoded)?.attributes().any(|a| a.is_ok_and(|a| a.id == next)) {
            return Ok((decoded, false));
        }
    }
    let capacity = u32::try_from(decoded.len()).map_err(|_| reject("record too large"))?;
    let reset = |decoded: &mut Vec<u8>| -> io::Result<()> {
        decoded.copy_from_slice(raw);
        p32(decoded, record_layout::USED_OFFSET, capacity)?;
        p32(decoded, record_layout::CAPACITY_OFFSET, capacity)?;
        Ok(())
    };
    reset(&mut decoded)?;
    if MftRecord::parse(&mut decoded, sector).is_err() {
        // The canonical first attribute follows the complete USA. Its offset
        // is derivable; record contents and sequence numbers are not. Sector
        // tail mismatches still fail parse, so this never bypasses torn writes.

        reset(&mut decoded)?;
        let usa = usize::from(u16_field(raw, record_layout::USA_OFFSET)?);
        let count = usize::from(u16_field(raw, record_layout::USA_COUNT_OFFSET)?);
        let first = (usa + count * USA_WORD_BYTES).next_multiple_of(ATTRIBUTE_ALIGNMENT);
        if first < record_layout::HEADER_BYTES || first + record_layout::END_MARKER_BYTES > raw.len() {
            return Err(reject("no derivable record framing"));
        }
        p16(&mut decoded, record_layout::FIRST_ATTRIBUTE_OFFSET, first as u16)?;
        MftRecord::parse(&mut decoded, sector)?;
    }
    let first = usize::from(u16_field(&decoded, record_layout::FIRST_ATTRIBUTE_OFFSET)?);
    let mut end = first;
    for attribute in MftRecord::from_decoded(&decoded)?.attributes() {
        let at = attribute?.record_offset();
        end = at + attr_len(&decoded, at)?;
    }
    if u32_at(&decoded, end)? != record_layout::END_MARKER || end + record_layout::END_MARKER_BYTES > decoded.len() {
        return Err(reject("damaged attribute chain has no authoritative end marker"));
    }
    p32(&mut decoded, record_layout::USED_OFFSET, (end + record_layout::END_MARKER_BYTES) as u32)?;
    // Reordering an intact chain changes no attribute ID, value or mapping.
    // Keep order within each type, including multiple FILE_NAME attributes.

    let mut attributes = Vec::new();
    let mut ids = BTreeSet::new();
    for attribute in MftRecord::from_decoded(&decoded)?.attributes() {
        let attribute = attribute?;
        if !ids.insert(attribute.id) {
            return Err(reject("duplicate attribute IDs require unambiguous family evidence"));
        }
        let start = attribute.record_offset();
        attributes.push((attribute.kind, decoded[start..start + attr_len(&decoded, start)?].to_vec()));
    }
    attributes.sort_by_key(|attribute| attribute.0);
    let mut cursor = first;
    for (_, attribute) in attributes {
        decoded[cursor..cursor + attribute.len()].copy_from_slice(&attribute);
        cursor += attribute.len();
    }
    if ids.contains(&u16_field(&decoded, record_layout::NEXT_ATTRIBUTE_ID_OFFSET)?) {
        let next = ids.last().copied().unwrap_or(0).checked_add(1);
        let next = next.ok_or_else(|| reject("attribute identifier space is exhausted"))?;
        p16(&mut decoded, record_layout::NEXT_ATTRIBUTE_ID_OFFSET, next)?;
    }
    validate(&decoded)?;
    Ok((decoded, true))
}

pub(super) const BITMAP_CACHE_BYTES: usize = 8192;
pub(super) type BitmapCache = (u64, [u8; BITMAP_CACHE_BYTES]);

pub(super) fn bitmap_byte<R: ReadAt>(
    volume: &mut Volume<R>,
    attribute: Attribute<'_>,
    offset: u64,
    bytes: u64,
    cache: &mut BitmapCache,
) -> io::Result<u8> {
    if offset >= bytes {
        return Err(reject("bitmap index outside stream"));
    }
    let window = offset / BITMAP_CACHE_BYTES as u64 * BITMAP_CACHE_BYTES as u64;
    if cache.0 != window {
        let n = (bytes - window).min(BITMAP_CACHE_BYTES as u64) as usize;
        volume.read_attribute(attribute, window, &mut cache.1[..n])?;
        cache.0 = window;
    }
    Ok(cache.1[(offset - window) as usize])
}

/// Whether bit is set in a bitmap stream holding bits entries.
pub(super) fn bitmap_bit<R: ReadAt>(
    volume: &mut Volume<R>,
    attribute: Attribute<'_>,
    bit: u64,
    bits: u64,
    cache: &mut BitmapCache,
) -> io::Result<bool> {
    Ok(bitmap_byte(volume, attribute, bit / 8, bits.div_ceil(8), cache)? & (1 << (bit % 8)) != 0)
}

/// Index root value: attribute type, collation and sizes, then the index header.
pub(super) const INDEX_HEADER_OFFSET: usize = 16;
pub(super) const INDEX_HEADER_BYTES: usize = 16;
pub(super) const INDEX_ROOT_MIN_BYTES: usize = 48;
/// Index header fields relative to the header, and entry fields relative to an entry.
pub(super) const HEADER_FIRST_ENTRY: usize = 0;
pub(super) const HEADER_ENTRIES_END: usize = 4;
pub(super) const HEADER_ALLOCATED: usize = 8;
pub(super) const HEADER_FLAGS: usize = 12;
pub(super) const ENTRY_LENGTH: usize = 8;
pub(super) const ENTRY_KEY_LENGTH: usize = 10;
pub(super) const ENTRY_FLAGS: usize = 12;
pub(super) const ENTRY_HEADER_BYTES: usize = 16;
pub(super) const ENTRY_HAS_CHILD: u16 = 1;
pub(super) const ENTRY_LAST: u16 = 2;
pub(super) const CHILD_VCN_BYTES: usize = std::mem::size_of::<u64>();

// Index framing is common to $I30, $SII/$SDH, $R, $ObjId:$O and $Quota's
// indexes. Reconstruct only derived header lengths/child flags from a complete
// entry chain. Keys, values, quota limits, IDs and permissions are untouched.
pub(super) fn repaired_index_header(value: &[u8]) -> io::Result<Option<[u8; INDEX_HEADER_BYTES]>> {
    if value.len() < INDEX_ROOT_MIN_BYTES {
        return Err(reject("truncated index root"));
    }
    let first = u32_at(value, INDEX_HEADER_OFFSET + HEADER_FIRST_ENTRY)? as usize;
    if first < INDEX_HEADER_BYTES || first % ATTRIBUTE_ALIGNMENT != 0 || first + INDEX_HEADER_OFFSET > value.len() {
        return Err(reject("unknown index entry start"));
    }
    let mut at = INDEX_HEADER_OFFSET + first;
    let mut children = None;
    loop {
        if at + ENTRY_HEADER_BYTES > value.len() {
            return Err(reject("index root has no terminal entry"));
        }
        let n = usize::from(u16_field(value, at + ENTRY_LENGTH)?);
        let key = usize::from(u16_field(value, at + ENTRY_KEY_LENGTH)?);
        let flags = u16_field(value, at + ENTRY_FLAGS)?;
        let child = flags & ENTRY_HAS_CHILD != 0;
        let fixed = ENTRY_HEADER_BYTES + usize::from(child) * CHILD_VCN_BYTES;
        if flags & !(ENTRY_HAS_CHILD | ENTRY_LAST) != 0
            || n < fixed
            || n % ATTRIBUTE_ALIGNMENT != 0
            || at + n > value.len()
            || key > n - fixed
            || children.is_some_and(|old| old != child)
        {
            return Err(reject("damaged index entries cannot be inferred from the header"));
        }
        children = Some(child);
        at += n;
        if flags & ENTRY_LAST != 0 {
            if key != 0 || n != fixed {
                return Err(reject("invalid index terminator"));
            }
            break;
        }
    }
    // An existing allocated tail is not evidence of another live entry.
    // Nonzero unknown tail data remains unresolved rather than being dropped.

    if value[at..].iter().any(|b| *b != 0) {
        return Ok(None);
    }
    let current = &value[INDEX_HEADER_OFFSET..INDEX_HEADER_OFFSET + INDEX_HEADER_BYTES];
    let mut head: [u8; INDEX_HEADER_BYTES] = current.try_into().unwrap();
    head[HEADER_ENTRIES_END..HEADER_ALLOCATED].copy_from_slice(&((at - INDEX_HEADER_OFFSET) as u32).to_le_bytes());
    head[HEADER_ALLOCATED..HEADER_FLAGS].copy_from_slice(&((value.len() - INDEX_HEADER_OFFSET) as u32).to_le_bytes());
    head[HEADER_FLAGS] = u8::from(children == Some(true));
    Ok((head != current).then_some(head))
}

// Restoring an MFT allocation bit is provisional: the subsequent complete
// graph, sequence, ownership and security audit must validate the revived
// record. Only an exact framed empty placeholder can lose a stale claim;
// a name alone cannot authorize clearing or reviving a record.
pub(super) fn record_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    let reader = PlannedImage { image: Image(crate::linux::open_image(source)?), patches };
    let mut volume = Volume::new(reader, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let initialized = data.initialized_size()?;
    let slots = initialized / u64::from(boot.record_bytes);
    if initialized % u64::from(boot.record_bytes) != 0 || !(16..=0x0000_ffff_ffff_ffff).contains(&slots) {
        return Err(reject("invalid MFT repair record count"));
    }
    let mut bits = (u64::MAX, [0; 8192]);
    let mut extra = RepairPlan::new(patches.length)?;
    let mut original = vec![0; boot.record_bytes as usize];
    let mut files = crate::progress_display::FileProgress::new();
    for number in 0..slots {
        checker::consistency::scan_progress(progress, Phase::ScanMft, boot, number, slots);
        volume.read_mft_record(&mft, number, &mut original).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("MFT record {number} has no readable mapped copy: {error}; source bytes preserved"),
            )
        })?;
        let allocated = bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)?;
        let in_use = original.get(..4) == Some(b"FILE") && ntfs_rs::bytes::u16_at(&original, 22)? & 1 != 0;
        if !allocated && !in_use {
            continue;
        }
        if !in_use {
            let mut decoded = original.clone();
            let record = MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
            if !family::mft_empty_free_slot(&record, number)?
                || !family::mft_empty_slot_unowned(&mut volume, &mft, &record, number)?
            {
                return Err(reject("allocated MFT slot has no in-use record; ownership is ambiguous"));
            }
            if bitmap.nonresident {
                repair_record_bit(&mut volume, &mft, number, false, &mut extra)?;
            } else {
                // Read every earlier record edit before changing this resident
                // byte, and compose its true preimage only after the view drops.
                let mut current = Volume::new(
                    PlannedImage {
                        image: PlannedImage { image: Image(crate::linux::open_image(source)?), patches },
                        patches: &extra,
                    },
                    boot,
                )?;
                let family = family::RepairFamily::load(&mut current, &mft, 0)?;
                let mut stage = RepairPlan::new(patches.length)?;
                family.patch_resident_values(
                    &mut current,
                    &mft,
                    ATTR_BITMAP,
                    &[],
                    &mut |value| {
                        let byte = value
                            .get_mut((number / 8) as usize)
                            .ok_or_else(|| reject("resident MFT bit exceeds its checked value"))?;
                        *byte &= !(1 << (number % 8));
                        Ok(())
                    },
                    &mut stage,
                )?;
                drop(current);
                compose_plan(&mut extra, stage)?;
            }
            bits.0 = u64::MAX;
            continue;
        }
        let (mut after, mut changed) = decode_repair_record(&original, boot.bytes_per_sector)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData,
                format!("MFT record {number} has no trustworthy decoded copy (source checksum {:016x}): {error}; source bytes preserved",
                    repair_checksum(0, &original))))?;
        let record = MftRecord::from_decoded(&after)?;
        files.record(number, &record);
        let sequence = record.sequence_number()?;
        if number >= 16 && sequence == 0 {
            return Err(reject("in-use record has a zero sequence number"));
        }
        let mut fields = Vec::new();
        if number < 16 && sequence != number.max(1) as u16 {
            fields.push((16, (number.max(1) as u16).to_le_bytes().to_vec()));
        }
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind == ntfs_rs::mft::ATTR_FILE_NAME {
                if attribute.nonresident {
                    if (12..16).contains(&number) {
                        return Err(reject("nonresident system FILE_NAME requires reconstruction"));
                    }
                    // FILE_NAME must be resident. Namespace repair removes this
                    // framed claim without reading its mapped value.
                } else {
                    // The indexed bit governs name admission. Keep every other
                    // resident bit and leave unindexed claims for semantic removal.
                    attribute.resident_flags()?;
                }
            }
            if attribute.kind == ntfs_rs::mft::ATTR_INDEX_ROOT && !attribute.nonresident {
                // A completely damaged directory tree is rebuilt separately;
                // framing repair is used only when the entire chain validates.
                if let Ok(Some(header)) = repaired_index_header(attribute.resident_value()?) {
                    fields.push((attribute.record_offset() + attribute.resident_value_offset()? + 16, header.to_vec()));
                }
            }
            if attribute.kind == ntfs_rs::reparse::ATTR_REPARSE {
                let size = attribute.data_size()?;
                if (8..=ntfs_rs::reparse::MAX_CREATE as u64).contains(&size) {
                    let mut value = vec![0; size as usize];
                    volume.read_attribute(attribute, 0, &mut value)?;
                    let tag = u32_at(&value, 0)?;
                    if ntfs_rs::reparse::is_link_tag(tag)
                        && usize::from(ntfs_rs::bytes::u16_at(&value, 4)?) + 8 != value.len()
                    {
                        let length = ((value.len() - 8) as u16).to_le_bytes();
                        let before = value[4..6].to_vec();
                        value[4..6].copy_from_slice(&length);
                        if ntfs_rs::reparse::validate(&value).is_err() {
                            continue;
                        }
                        if attribute.nonresident {
                            stage_change(attribute, boot, 4, 2, &before, &length, &mut extra)?;
                        } else {
                            fields.push((
                                attribute.record_offset() + attribute.resident_value_offset()? + 4,
                                length.to_vec(),
                            ));
                        }
                    }
                }
            }
        }
        // Complete-family EA summaries are repaired after family assembly.
        // They may require an extension record rather than base-local space.
        let identity = MftRecord::from_decoded(&after)?.physical_record_number()?;
        // A legacy header has no physical identity field. Preserve its USA;
        // modern records can be corrected against the validated owning slot.
        if identity.is_some_and(|identity| identity != number) {
            ntfs_rs::record_edit::p32(&mut after, 44, number as u32)?;
            ntfs_rs::record_edit::p16(&mut after, 42, (number >> 32) as u16)?;
            changed = true;
        }
        if !allocated {
            let offset = number / 8;
            let before = bitmap_byte(&mut volume, bitmap, offset, slots.div_ceil(8), &mut bits)?;
            let after = before | (1 << (number % 8));
            plan_nonresident_overwrite(bitmap, boot, offset, 1, |span| {
                extra
                    .push(Patch::new(span.physical_offset, vec![before], vec![after]))
                    .map_err(|_| ntfs_rs::Error::Io)?;
                Ok(())
            })?;
            bits.1[(offset - bits.0) as usize] = after;
        }
        changed |= !fields.is_empty();
        if !changed {
            continue;
        }
        for (at, value) in fields {
            after[at..at + value.len()].copy_from_slice(&value);
        }
        ntfs_rs::record_edit::validate(&after)?;
        protect_mft_record(&mut after, boot.bytes_per_sector)?;
        repair_record_patch(&mut volume, data, number, &original, &after, &mut extra)?;
    }
    progress(RepairProgress::new(
        Phase::ScanMft,
        slots * u64::from(boot.record_bytes) / 512,
        slots * u64::from(boot.record_bytes) / 512,
    ));
    drop(volume);
    compose_plan(patches, extra)
}

// Construct ordinary NTFS B-tree pages; separator entries are promoted, not
// duplicated in leaves. Reuse validated allocation without guessing new runs.
pub(super) fn repair_entry_next(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    reader.read_exact(&mut header[1..])?;
    let n = u32::from_le_bytes(header) as usize;
    if !(16..=65536).contains(&n) {
        return Err(reject("invalid scratch index entry"));
    }
    let mut entry = vec![0; n];
    reader.read_exact(&mut entry)?;
    Ok(Some(entry))
}
pub(super) fn repair_entry_write(writer: &mut impl Write, entry: &[u8]) -> io::Result<()> {
    writer.write_all(&(entry.len() as u32).to_le_bytes())?;
    writer.write_all(entry)
}

pub(super) fn rebuilt_index(
    boot: ntfs_rs::boot::BootSector,
    mut entries: File,
    mut count: u64,
    mut entry_bytes: u64,
    root_room: usize,
    key_kind: u32,
    collation: u32,
) -> io::Result<(Vec<u8>, File, u64)> {
    use ntfs_rs::record_edit::{p16, p32, p64};
    let bytes = boot.index_block_bytes as usize;
    let unit = if bytes < boot.cluster_bytes as usize { 512 } else { boot.cluster_bytes as usize };
    if bytes % unit != 0 || bytes / unit > 255 {
        return Err(reject("invalid index VCN geometry"));
    }
    let first = (40 + (bytes / 512 + 1) * 2 + 7) & !7;
    let mut pages = checker::consistency::scratch_file()?;
    let mut page_count = 0_u64;
    let mut tail = None;
    let encode = |entries: &[Vec<u8>], tail: Option<u64>, block: Option<u64>| -> io::Result<Vec<u8>> {
        let start = if block.is_some() { first } else { 32 };
        let end = start + entries.iter().map(Vec::len).sum::<usize>() + if tail.is_some() { 24 } else { 16 };
        let mut out = vec![0; if block.is_some() { bytes } else { end }];
        if end > out.len() {
            return Err(reject("index node does not fit"));
        }
        let head = if let Some(vcn) = block {
            out[..4].copy_from_slice(b"INDX");
            p16(&mut out, 4, 40)?;
            p16(&mut out, 6, (bytes / 512 + 1) as u16)?;
            p64(&mut out, 16, vcn)?;
            24
        } else {
            p32(&mut out, 0, key_kind)?;
            p32(&mut out, 4, collation)?;
            p32(&mut out, 8, bytes as u32)?;
            out[12] = (bytes / unit) as u8;
            16
        };
        p32(&mut out, head, (start - head) as u32)?;
        p32(&mut out, head + 4, (end - head) as u32)?;
        let allocation = (out.len() - head) as u32;
        p32(&mut out, head + 8, allocation)?;
        out[head + 12] = u8::from(tail.is_some());
        let mut at = start;
        for entry in entries {
            out[at..at + entry.len()].copy_from_slice(entry);
            at += entry.len();
        }
        p16(&mut out, at + 8, if tail.is_some() { 24 } else { 16 })?;
        p16(&mut out, at + 12, if tail.is_some() { 3 } else { 2 })?;
        if let Some(vcn) = tail {
            p64(&mut out, at + 16, vcn)?;
        }
        if let Some(vcn) = block {
            ntfs_rs::mft::protect_fixups(&mut out)?;
            ntfs_rs::index::IndexBlock::parse(&mut out.clone(), boot.bytes_per_sector, vcn)?;
        } else if key_kind == 0x30 && collation == 1 {
            ntfs_rs::index::IndexRoot::parse(&out)?;
        } else if !matches!((key_kind, collation), (0, 16 | 17 | 18 | 19)) {
            return Err(reject("unsupported repaired index collation"));
        }
        Ok(out)
    };
    loop {
        entries.seek(SeekFrom::Start(0))?;
        let mut input = std::io::BufReader::new(entries);
        if 32 + entry_bytes + if tail.is_some() { 24 } else { 16 } <= root_room as u64 {
            let mut group = Vec::new();
            while let Some(entry) = repair_entry_next(&mut input)? {
                group.push(entry);
            }
            pages.seek(SeekFrom::Start(0))?;
            return Ok((encode(&group, tail, None)?, pages, page_count));
        }
        let mut pending = repair_entry_next(&mut input)?;
        let mut remaining = count;
        let mut parents = checker::consistency::scratch_file()?;
        let mut parent_count = 0_u64;
        let mut parent_bytes = 0_u64;
        let last;
        loop {
            let mut group = Vec::new();
            let mut size = first + if tail.is_some() { 24 } else { 16 };
            while pending.as_ref().is_some_and(|e| size + e.len() <= bytes) {
                let entry = pending.take().unwrap();
                size += entry.len();
                group.push(entry);
                remaining = remaining.checked_sub(1).ok_or_else(|| reject("index input count mismatch"))?;
                pending = repair_entry_next(&mut input)?;
            }
            if group.is_empty() {
                return Err(reject("directory key does not fit index page"));
            }
            let vcn = page_count.checked_mul((bytes / unit) as u64).ok_or_else(|| reject("index VCN overflow"))?;
            if pending.is_none() {
                if remaining != 0 {
                    return Err(reject("truncated index input"));
                }
                pages.write_all(&encode(&group, tail, Some(vcn))?)?;
                page_count += 1;
                last = vcn;
                break;
            }
            let mut separator = if remaining == 1 && group.len() > 1 {
                group.pop().unwrap()
            } else {
                let entry = pending.take().unwrap();
                pending = repair_entry_next(&mut input)?;
                remaining = remaining.checked_sub(1).ok_or_else(|| reject("index input count mismatch"))?;
                entry
            };
            let end_child = if tail.is_some() { Some(u64_at(&separator, separator.len() - 8)?) } else { None };
            pages.write_all(&encode(&group, end_child, Some(vcn))?)?;
            page_count += 1;
            if tail.is_none() {
                separator.resize(separator.len() + 8, 0);
            }
            let n = separator.len();
            p16(&mut separator, 8, n as u16)?;
            p16(&mut separator, 12, 1)?;
            p64(&mut separator, n - 8, vcn)?;
            repair_entry_write(&mut parents, &separator)?;
            parent_count += 1;
            parent_bytes += n as u64;
            if pending.is_none() {
                return Err(reject("cannot build an empty right index branch"));
            }
        }
        entries = parents;
        count = parent_count;
        entry_bytes = parent_bytes;
        tail = Some(last);
    }
}

// Reuse the same physical ownership inventory for allocations by directory
// rebuilding and cross-link relocation. Bitmap-free alone is never authority.
pub(super) fn repair_owned_ranges<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<File> {
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
    let mut bits = (u64::MAX, [0; 8192]);
    repair_owned_ranges_with_bits(volume, mft, |volume, number| {
        Ok(bitmap_bit(volume, bitmap, number, slots, &mut bits)?)
    })
}
pub(super) fn repair_owned_ranges_with_bits<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    mut allocated: impl FnMut(&mut Volume<R>, u64) -> io::Result<bool>,
) -> io::Result<File> {
    let boot = volume.boot;
    let data = mft.stream(ATTR_DATA, &[])?;
    let slots = data.initialized_size()? / u64::from(boot.record_bytes);
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut inventory = checker::consistency::DiskInventory::new();
    // Bootstrap anchors remain occupied when their derived descriptors are
    // missing. Reconstruction must never allocate over the surviving evidence.
    inventory.push([0, 1, 7, 0])?;
    let mirror_clusters =
        u64::from(boot.cluster_bytes).max(4 * u64::from(boot.record_bytes)).div_ceil(u64::from(boot.cluster_bytes));
    let mirror_end = boot
        .mft_mirror_lcn
        .checked_add(mirror_clusters)
        .filter(|&n| n <= clusters)
        .ok_or_else(|| reject("mirror anchor exceeds volume"))?;
    inventory.push([boot.mft_mirror_lcn, mirror_end, 1, 0])?;
    for number in 0..slots {
        if !allocated(volume, number)? {
            continue;
        }
        volume.read_mft_record(mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        for a in record.attributes() {
            let a = a?;
            if !a.nonresident {
                continue;
            }
            for run in ntfs_rs::runlist::DataRuns::new(a.data_runs()?, a.first_vcn()?) {
                let run = run?;
                if let Some(lcn) = run.lcn {
                    let end = lcn
                        .checked_add(run.len)
                        .filter(|n| *n <= clusters)
                        .ok_or_else(|| reject("invalid allocation owner"))?;
                    inventory.push([lcn, end, number, u64::from(a.id)])?;
                }
            }
        }
    }
    inventory.finish()
}
// Scan bitmap and ownership together. A bitmap-free cluster with a surviving
// owner is unavailable, as is any cluster already reserved by this plan.
pub(super) fn repair_reserve_fragments<R: ReadAt>(
    volume: &mut Volume<R>,
    allocation: Attribute<'_>,
    owned: &mut (impl Read + Seek),
    reserved: &mut File,
    count: u64,
    cursor: &mut u64,
) -> io::Result<Vec<ntfs_rs::runlist::Extent>> {
    use checker::consistency::inventory_next;
    use ntfs_rs::runlist::Extent;
    if count == 0 {
        return Err(reject("empty repair allocation"));
    }
    let clusters = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    owned.seek(SeekFrom::Start(0))?;
    reserved.seek(SeekFrom::Start(0))?;
    let mut owner = inventory_next(owned)?;
    let mut reservation = inventory_next(reserved)?;
    let mut cache = (u64::MAX, [0; 8192]);
    let mut at = (*cursor).max(1);
    let mut remaining = count;
    let mut extents: Vec<Extent> = Vec::new();
    while at < clusters && remaining != 0 {
        while owner.is_some_and(|r| r[1] <= at) {
            owner = inventory_next(owned)?;
        }
        while reservation.is_some_and(|r| r[1] <= at) {
            reservation = inventory_next(reserved)?;
        }
        if let Some(row) = owner.filter(|r| r[0] <= at) {
            at = row[1];
            continue;
        }
        if let Some(row) = reservation.filter(|r| r[0] <= at) {
            at = row[1];
            continue;
        }
        let byte = bitmap_byte(volume, allocation, at / 8, clusters.div_ceil(8), &mut cache)?;
        if byte & (1 << (at % 8)) == 0 {
            if let Some(last) = extents.last_mut().filter(|r| r.lcn.unwrap() + r.len == at) {
                last.len += 1;
            } else {
                extents.push(Extent { vcn: count - remaining, lcn: Some(at), len: 1 });
            }
            remaining -= 1;
        }
        at += 1;
    }
    if remaining != 0 {
        return Err(io::Error::new(io::ErrorKind::StorageFull, "insufficient unowned free clusters for relocation"));
    }
    reserved.seek(SeekFrom::End(0))?;
    for run in &extents {
        checker::consistency::inventory_write(reserved, [run.lcn.unwrap(), run.lcn.unwrap() + run.len, 0, 0])?;
    }
    *cursor = at;
    Ok(extents)
}

pub(super) fn repair_reserve<R: ReadAt>(
    volume: &mut Volume<R>,
    allocation: Attribute<'_>,
    owned: &mut (impl Read + Seek),
    reserved: &mut File,
    count: u64,
    cursor: &mut u64,
) -> io::Result<u64> {
    use checker::consistency::inventory_next;
    use ntfs_rs::allocation::{find_free_run_planned, BitmapPlan, BITMAP_PLAN_BYTES};
    if count == 0 {
        return Err(reject("empty repair allocation"));
    }
    let clusters = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    let mut storage = vec![0; BITMAP_PLAN_BYTES];
    let plan = BitmapPlan::new(&mut storage)?;
    let mut scan = [0; 512];
    let mut blocked = Vec::new();
    let length = reserved.metadata()?.len();
    if length != 0 {
        reserved.seek(SeekFrom::Start(length - 32))?;
        let row = inventory_next(reserved)?.ok_or_else(|| reject("truncated reservations"))?;
        blocked.push((row[0], row[1] - row[0]));
    }
    let lcn = loop {
        let candidate =
            find_free_run_planned(volume, allocation, &plan, &blocked, count, clusters, None, *cursor, &mut scan)?;
        if candidate < *cursor {
            return Err(reject("no unowned repair allocation remains"));
        }
        let end = candidate
            .checked_add(count)
            .filter(|n| *n <= clusters)
            .ok_or_else(|| reject("repair allocation overflow"))?;
        let mut conflict = None;
        owned.seek(SeekFrom::Start(0))?;
        while let Some(row) = inventory_next(owned)? {
            if row[0] >= end {
                break;
            }
            if row[1] > candidate {
                conflict = Some(row[1]);
                break;
            }
        }
        reserved.seek(SeekFrom::Start(0))?;
        while let Some(row) = inventory_next(reserved)? {
            if row[0] >= end {
                break;
            }
            if row[1] > candidate {
                conflict = Some(conflict.unwrap_or(0).max(row[1]));
            }
        }
        match conflict {
            Some(next) => *cursor = next,
            None => break candidate,
        }
    };
    *cursor = lcn + count;
    reserved.seek(SeekFrom::End(0))?;
    checker::consistency::inventory_write(reserved, [lcn, *cursor, 0, 0])?;
    Ok(lcn)
}
// Keep the original attribute ID when replacing a stream. Family-list entries
// remain valid; newly inserted attributes are added by the next family pass.
pub(super) fn repair_replace(record: &mut [u8], attribute: &[u8]) -> io::Result<()> {
    use ntfs_rs::record_edit as e;
    let kind = u32_at(attribute, 0)?;
    let name = e::attr_name(attribute, 0)?;
    let old = e::find(record, kind, name)?;
    let id = old.map(|at| ntfs_rs::bytes::u16_at(record, at + 14)).transpose()?;
    if let Some(at) = old {
        e::remove(record, at)?;
    }
    let at = e::insert(record, attribute)?;
    if let Some(id) = id {
        e::p16(record, at + 14, id)?;
    }
    Ok(())
}

pub(super) fn repair_members<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    reference: u64,
) -> io::Result<BTreeMap<u64, (Vec<u8>, Vec<u8>)>> {
    let boot = volume.boot;
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(mft, reference_number(reference), &mut raw)?;
    let before = raw.clone();
    let base = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
    if u64::from(base.sequence_number()?) != reference >> 48 || base.base_file_reference()? != 0 {
        return Err(reject("invalid family base"));
    }
    let mut refs = BTreeSet::new();
    for a in base.attributes() {
        let a = a?;
        if a.kind != ATTR_ATTRIBUTE_LIST {
            continue;
        }
        let n = a.data_size()? as usize;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(n).map_err(io::Error::other)?;
        bytes.resize(n, 0);
        volume.read_attribute(a, 0, &mut bytes)?;
        for entry in ntfs_rs::attrlist::AttributeList::new(&bytes) {
            refs.insert(entry?.file_reference);
        }
    }
    let mut members = BTreeMap::from([(reference, (before, raw))]);
    for member in refs {
        if member == reference {
            continue;
        }
        let mut raw = vec![0; boot.record_bytes as usize];
        volume.read_mft_record(mft, reference_number(member), &mut raw)?;
        let before = raw.clone();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        if u64::from(record.sequence_number()?) != member >> 48
            || record.base_file_reference()? != reference
            || record.flags()? & 1 == 0
        {
            return Err(reject("stale or foreign directory family member"));
        }
        members.insert(member, (before, raw));
    }
    Ok(members)
}

pub(super) fn repair_record_bit<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    number: u64,
    allocated: bool,
    extra: &mut RepairPlan,
) -> io::Result<()> {
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    if !bitmap.nonresident {
        return repair_resident_record_bit(volume, mft, number, allocated, extra);
    }
    let mut error = None;
    plan_nonresident_overwrite(bitmap, volume.boot, number / 8, 1, |span| {
        let result = (|| -> io::Result<()> {
            let mut old = vec![0; 1];
            volume.read_physical(span.physical_offset, &mut old)?;
            extra.overlay(span.physical_offset, &mut old)?;
            let mask = 1 << (number % 8);
            if (old[0] & mask != 0) == allocated {
                return Err(reject("MFT reservation collision"));
            }
            let new = vec![if allocated { old[0] | mask } else { old[0] & !mask }];
            extra.push(Patch::new(span.physical_offset, old, new))
        })();
        if let Err(e) = result {
            error = Some(e);
            return Err(ntfs_rs::Error::Io);
        }
        Ok(())
    })
    .map_err(|e| error.unwrap_or_else(|| invalid(e)))?;
    Ok(())
}

/// A volume's own bytes as a reader, to view them through staged edits.
pub(super) struct VolumeReader<'a, R>(pub(super) &'a mut Volume<R>);

impl<R: ReadAt> ReadAt for VolumeReader<'_, R> {
    fn read_exact_at(&mut self, offset: u64, output: &mut [u8]) -> ntfs_rs::Result<()> {
        self.0.read_physical(offset, output)
    }
}

/// A resident MFT bitmap's bit, changed in the record that holds it as the
/// edits staged so far left that record.
pub(super) fn repair_resident_record_bit<R: ReadAt>(
    volume: &mut Volume<R>,
    _mft: &MftRecord<'_>,
    number: u64,
    allocated: bool,
    extra: &mut RepairPlan,
) -> io::Result<()> {
    let boot = volume.boot;
    let mut stage = RepairPlan::new(extra.length)?;
    {
        let mut current = Volume::new(PlannedImage { image: VolumeReader(volume), patches: &*extra }, boot)?;
        let zero = checker::consistency::mft_image(&mut current)?;
        let current_mft = MftRecord::from_decoded(&zero)?;
        let family = family::RepairFamily::load(&mut current, &current_mft, 0)?;
        let changed = family.patch_resident_values(
            &mut current,
            &current_mft,
            ATTR_BITMAP,
            &[],
            &mut |value| {
                let byte = value
                    .get_mut((number / 8) as usize)
                    .ok_or_else(|| reject("record lies past the resident MFT bitmap"))?;
                let mask = 1 << (number % 8);
                if (*byte & mask != 0) == allocated {
                    return Err(reject("MFT reservation collision"));
                }
                *byte ^= mask;
                Ok(())
            },
            &mut stage,
        )?;
        if !changed {
            return Err(reject("$MFT has no resident bitmap value"));
        }
    }
    compose_plan(extra, stage)
}

pub(super) fn repair_new_extension<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    base: u64,
    cursor: &mut u64,
    extra: &mut RepairPlan,
    limit: u64,
) -> io::Result<(u64, (Vec<u8>, Vec<u8>))> {
    use ntfs_rs::record_edit as e;
    let boot = volume.boot;
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = (data.initialized_size()? / u64::from(boot.record_bytes)).min(limit);
    let mut bits = (u64::MAX, [0; 8192]);
    while *cursor < slots {
        let number = *cursor;
        *cursor += 1;
        let reserved_mft = reference_number(base) == 0 && (16..24).contains(&number);
        if bitmap_bit(volume, bitmap, number, slots, &mut bits)? && !reserved_mft {
            continue;
        }
        // Earlier family updates in the same stage may already own this slot.
        let mut staged = [0_u8];
        if bitmap.nonresident {
            volume.read_attribute(bitmap, number / u8::BITS as u64, &mut staged)?;
            for span in overwrite_spans(bitmap, boot, number / u8::BITS as u64, 1)? {
                extra.overlay(span.physical_offset, &mut staged)?;
            }
        } else {
            let mut current = Volume::new(PlannedImage { image: VolumeReader(volume), patches: &*extra }, boot)?;
            let zero = checker::consistency::mft_image(&mut current)?;
            let current_mft = MftRecord::from_decoded(&zero)?;
            current.read_attribute(current_mft.stream(ATTR_BITMAP, &[])?, number / u8::BITS as u64, &mut staged)?;
        }
        let already_allocated = staged[0] & (1 << (number % 8)) != 0;
        if already_allocated && !reserved_mft {
            continue;
        }
        let mut before = vec![0; boot.record_bytes as usize];
        volume.read_mft_record(mft, number, &mut before)?;
        let mut decoded = before.clone();
        let Ok(record) = MftRecord::parse(&mut decoded, boot.bytes_per_sector) else {
            continue;
        };
        if record.flags()? & 1 != 0 || record.sequence_number()? == 0 {
            continue;
        }
        if reserved_mft && record.attributes().next().is_some() {
            continue;
        }
        let sequence = record.sequence_number()?;
        let mut after = vec![0; boot.record_bytes as usize];
        e::format_extension(&mut after, number, base, sequence)?;
        if !already_allocated {
            repair_record_bit(volume, mft, number, true, extra)?;
        }
        return Ok((number | (u64::from(sequence) << 48), (before, after)));
    }
    Err(io::Error::new(io::ErrorKind::OutOfMemory,
        format!("file family {base:016x} needs an extension but all {slots} initialized MFT slots are unavailable; source and planned preimages preserved")))
}

// Grow an $MFT mapping when initialized record slots are exhausted.
// New FILE images and zeroed allocation bits precede publication of record
// zero; the final complete allocation audit claims newly reserved clusters.
pub(super) fn repair_mft_growth(source: &Path, boot: ntfs_rs::boot::BootSector, patches: &mut RepairPlan) -> io::Result<()> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let logical = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&logical)?;
    let resident_bitmap = !mft.stream(ATTR_BITMAP, &[])?.nonresident;
    drop(volume);
    if resident_bitmap {
        return growth::repack(source, boot, patches);
    }
    match repair_mft_growth_in_place(source, boot, patches) {
        Ok(()) => Ok(()),
        Err(first) => growth::repack(source, boot, patches)
            .map_err(|second| io::Error::new(second.kind(), format!("MFT growth: {first}; family repack: {second}"))),
    }
}

pub(super) fn repair_mft_growth_in_place(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<()> {
    use ntfs_rs::record_edit as edit;
    let reader = PlannedImage { image: Image(crate::linux::open_image(source)?), patches };
    let mut volume = Volume::new(reader, boot)?;
    let mut original = vec![0; boot.record_bytes as usize];
    volume.read_mft_zero(&mut original)?;
    let mut after = original.clone();
    MftRecord::parse(&mut after, boot.bytes_per_sector)?;
    // A complete, sequence-checked logical MFT image supplies the physical
    // mapping of a split stream. Never publish that synthetic image: only
    // record zero and the checked final extension are written below.
    let logical_before = checker::consistency::mft_image(&mut volume)?;
    let logical_mft = MftRecord::from_decoded(&logical_before)?;
    let logical_data = logical_mft.stream(ATTR_DATA, &[])?;
    let base = MftRecord::from_decoded(&after)?;
    let split_data = base.local_attribute(ATTR_DATA, &[]).is_err();
    if !split_data {
        base.stream(ATTR_DATA, &[])?;
    }
    base.stream(ATTR_BITMAP, &[])?;
    let data_at = if split_data {
        let mut found = None;
        for item in base.attributes() {
            let attr = item?;
            if attr.kind == ATTR_DATA && attr.name_utf16le()?.is_empty() {
                if attr.first_vcn()? != 0 || found.replace(attr.record_offset()).is_some() {
                    return Err(reject("split MFT base data attribute is ambiguous"));
                }
            }
        }
        found.ok_or_else(|| reject("split MFT has no base data attribute"))?
    } else {
        edit::require(&after, ATTR_DATA, &[])?
    };
    let (allocated, data, initialized) = edit::sizes(&after, data_at)?;
    let record_bytes = u64::from(boot.record_bytes);
    let old_slots = initialized / record_bytes;
    let capacity = allocated / record_bytes;
    if initialized != data
        || initialized % record_bytes != 0
        || allocated % u64::from(boot.cluster_bytes) != 0
        || old_slots >= u64::from(u32::MAX)
    {
        return Err(reject("MFT size geometry cannot be grown without guessing"));
    }
    let new_slots = if capacity > old_slots {
        capacity.min(old_slots + 64)
    } else {
        old_slots
            .checked_add(64)
            .filter(|n| *n <= u64::from(u32::MAX))
            .ok_or_else(|| reject("MFT slot number overflow"))?
    };
    let new_bytes = new_slots.checked_mul(record_bytes).ok_or_else(|| reject("MFT size overflow"))?;
    if split_data
        && logical_data.last_vcn()?.checked_add(1).and_then(|n| n.checked_mul(u64::from(boot.cluster_bytes)))
            != Some(allocated)
    {
        return Err(reject("split MFT allocation does not match its complete extent family"));
    }
    let mut stage = RepairPlan::new(patches.length)?;
    let mut owned = std::io::BufReader::new(repair_owned_ranges(&mut volume, &logical_mft)?);
    let mut reserved = checker::consistency::scratch_file()?;
    let allocation_raw = checked_family_image(&mut volume, &logical_mft, 6)?;
    let allocation_record = MftRecord::from_decoded(&allocation_raw)?;
    let allocation = allocation_record.stream(ATTR_DATA, &[])?;
    let mut cursor = 1;
    let mut split_run = None;
    let mut split_tail = None;
    let new_allocated = if new_bytes > allocated {
        let clusters = (new_bytes - allocated).div_ceil(u64::from(boot.cluster_bytes));
        let lcn = repair_reserve(&mut volume, allocation, &mut owned, &mut reserved, clusters, &mut cursor)?;
        if split_data {
            let list = base
                .attributes()
                .collect::<ntfs_rs::Result<Vec<_>>>()?
                .into_iter()
                .find(|a| a.kind == ATTR_ATTRIBUTE_LIST)
                .ok_or_else(|| reject("split MFT list disappeared"))?;
            if list.nonresident {
                return Err(reject("split MFT list needs an independently mapped resident prefix"));
            }
            let mut tail = None;
            for item in ntfs_rs::attrlist::AttributeList::new(list.resident_value()?) {
                let entry = item?;
                if entry.kind == ATTR_DATA
                    && entry.name_utf16le.is_empty()
                    && tail.is_none_or(|(vcn, _, _)| entry.first_vcn > vcn)
                {
                    tail = Some((entry.first_vcn, entry.file_reference, entry.attribute_id));
                }
            }
            let (first_vcn, reference, id) = tail.ok_or_else(|| reject("split MFT has no listed final extent"))?;
            let number = reference_number(reference);
            if first_vcn == 0 || number == 0 || number >= old_slots {
                return Err(reject("split MFT final extent is not bootstrappable from initialized records"));
            }
            let mut before = vec![0; boot.record_bytes as usize];
            volume.read_mft_record(&logical_mft, number, &mut before)?;
            let mut extension = before.clone();
            let record = MftRecord::parse(&mut extension, boot.bytes_per_sector)?;
            if u64::from(record.sequence_number()?) != reference >> 48
                || record.base_file_reference()? != (u64::from(base.sequence_number()?) << 48)
                || record.flags()? & 1 == 0
            {
                return Err(reject("split MFT final extension has a conflicting identity"));
            }
            let mut at = None;
            for item in record.attributes() {
                let attr = item?;
                if attr.id == id {
                    if attr.kind != ATTR_DATA
                        || !attr.nonresident
                        || !attr.name_utf16le()?.is_empty()
                        || attr.first_vcn()? != first_vcn
                        || attr.last_vcn()? != logical_data.last_vcn()?
                    {
                        return Err(reject("split MFT final extent disagrees with its validated mapping"));
                    }
                    at = Some(attr.record_offset());
                }
            }
            let at = at.ok_or_else(|| reject("split MFT final extension attribute is absent"))?;
            edit::append_run(&mut extension, at, lcn, clusters)?;
            edit::validate(&extension)?;
            protect_mft_record(&mut extension, boot.bytes_per_sector)?;
            split_run = Some((lcn, clusters));
            split_tail = Some((number, before, extension));
        } else {
            edit::append_run(&mut after, data_at, lcn, clusters)?;
        }
        allocated
            .checked_add(clusters * u64::from(boot.cluster_bytes))
            .ok_or_else(|| reject("MFT allocation size overflow"))?
    } else {
        allocated
    };
    edit::set_sizes(&mut after, data_at, new_allocated, new_bytes, new_bytes)?;
    let bitmap_at = edit::require(&after, ATTR_BITMAP, &[])?;
    let bitmap_bytes = new_slots.div_ceil(64) * 8;
    let bitmap_resident = !edit::is_nonresident(&after, bitmap_at)?;
    if split_data && !bitmap_resident {
        let (bitmap_allocated, _, _) = edit::sizes(&after, bitmap_at)?;
        if bitmap_bytes > bitmap_allocated {
            return Err(reject("split MFT bitmap needs another extent; existing mapping is preserved"));
        }
    }
    if bitmap_resident {
        let old = edit::resident_value(&after, bitmap_at)?;
        if old.len() as u64 * 8 < old_slots {
            return Err(reject("MFT bitmap is shorter than initialized records"));
        }
        let mut value = vec![0; old.len().max(bitmap_bytes as usize)];
        value[..old.len()].copy_from_slice(old);
        for slot in old_slots..new_slots {
            value[(slot / 8) as usize] &= !(1 << (slot % 8));
        }
        edit::set_resident_value(&mut after, bitmap_at, &value)?;
    } else {
        let (b_alloc, b_data, b_init) = edit::sizes(&after, bitmap_at)?;
        if b_init != b_data || b_data * 8 < old_slots {
            return Err(reject("MFT bitmap size evidence is inconsistent"));
        }
        let mut b_alloc = b_alloc;
        if bitmap_bytes > b_alloc {
            let clusters = (bitmap_bytes - b_alloc).div_ceil(u64::from(boot.cluster_bytes));
            let lcn = repair_reserve(&mut volume, allocation, &mut owned, &mut reserved, clusters, &mut cursor)?;
            edit::append_run(&mut after, bitmap_at, lcn, clusters)?;
            b_alloc = b_alloc
                .checked_add(clusters * u64::from(boot.cluster_bytes))
                .ok_or_else(|| reject("MFT bitmap allocation overflow"))?;
        }
        let bitmap_at = edit::require(&after, ATTR_BITMAP, &[])?;
        edit::set_sizes(&mut after, bitmap_at, b_alloc, bitmap_bytes.max(b_data), bitmap_bytes.max(b_data))?;
    }
    edit::validate(&after)?;
    let mut logical_after = logical_before.clone();
    let logical_data_at = edit::require(&logical_after, ATTR_DATA, &[])?;
    if split_data {
        if let Some((lcn, clusters)) = split_run {
            edit::append_run(&mut logical_after, logical_data_at, lcn, clusters)?;
        }
        edit::set_sizes(&mut logical_after, logical_data_at, new_allocated, new_bytes, new_bytes)?;
        if !bitmap_resident {
            let at = edit::require(&after, ATTR_BITMAP, &[])?;
            let (allocated, data, initialized) = edit::sizes(&after, at)?;
            let logical_at = edit::require(&logical_after, ATTR_BITMAP, &[])?;
            edit::set_sizes(&mut logical_after, logical_at, allocated, data, initialized)?;
        }
    } else {
        logical_after = after.clone();
    }
    edit::validate(&logical_after)?;
    let new_mft = MftRecord::from_decoded(&logical_after)?;
    let new_data = new_mft.stream(ATTR_DATA, &[])?;
    for number in old_slots..new_slots {
        let mut record = vec![0; boot.record_bytes as usize];
        edit::format_empty(&mut record, number)?;
        protect_mft_record(&mut record, boot.bytes_per_sector)?;
        stage_overwrite(&mut volume, new_data, number * record_bytes, &record, &mut stage)?;
    }
    if !bitmap_resident {
        let bitmap = new_mft.stream(ATTR_BITMAP, &[])?;
        let first = old_slots / 8;
        let end = new_slots.div_ceil(8);
        for span in overwrite_spans(bitmap, boot, first, end - first)? {
            let mut before = vec![0; span.length as usize];
            volume.read_physical(span.physical_offset, &mut before)?;
            let mut changed = before.clone();
            for (i, byte) in changed.iter_mut().enumerate() {
                let logical = first + span.source_offset + i as u64;
                let bit_start = (logical * 8).max(old_slots);
                let bit_end = ((logical + 1) * 8).min(new_slots);
                for slot in bit_start..bit_end {
                    *byte &= !(1 << (slot % 8));
                }
            }
            if changed != before {
                stage.push(Patch::new(span.physical_offset, before, changed))?;
            }
        }
    }
    if let Some((number, before, changed)) = split_tail {
        repair_record_patch(&mut volume, logical_data, number, &before, &changed, &mut stage)?;
    }
    protect_mft_record(&mut after, boot.bytes_per_sector)?;
    repair_record_patch(&mut volume, logical_data, 0, &original, &after, &mut stage)?;
    drop(volume);
    compose_plan(patches, stage)
}
/// Physical spans of a nonresident overwrite, so callers can act with io errors.
pub(super) fn overwrite_spans(data: Attribute<'_>, boot: BootSector, offset: u64, length: u64) -> io::Result<Vec<WriteSpan>> {
    let mut spans = Vec::new();
    plan_nonresident_overwrite(data, boot, offset, length, |span| {
        spans.push(span);
        Ok(())
    })?;
    Ok(spans)
}

/// Stage after at a stream offset; each preimage is read from its physical span.
pub(super) fn stage_overwrite<R: ReadAt>(
    volume: &mut Volume<R>,
    data: Attribute<'_>,
    offset: u64,
    after: &[u8],
    stage: &mut RepairPlan,
) -> io::Result<()> {
    for span in overwrite_spans(data, volume.boot, offset, after.len() as u64)? {
        let start = span.source_offset as usize;
        let mut before = vec![0; span.length as usize];
        volume.read_physical(span.physical_offset, &mut before)?;
        stage.push(Patch::new(span.physical_offset, before, after[start..start + span.length as usize].to_vec()))?;
    }
    Ok(())
}

/// Stage before to after over length stream bytes, one patch per physical span.
pub(super) fn stage_change(
    data: Attribute<'_>,
    boot: BootSector,
    offset: u64,
    length: u64,
    before: &[u8],
    after: &[u8],
    extra: &mut RepairPlan,
) -> io::Result<()> {
    for span in overwrite_spans(data, boot, offset, length)? {
        let (start, end) = (span.source_offset as usize, (span.source_offset + span.length) as usize);
        extra.push(Patch::new(span.physical_offset, before[start..end].to_vec(), after[start..end].to_vec()))?;
    }
    Ok(())
}

pub(super) fn repair_record_patch<R: ReadAt>(
    volume: &mut Volume<R>,
    data: Attribute<'_>,
    number: u64,
    before: &[u8],
    after: &[u8],
    extra: &mut RepairPlan,
) -> io::Result<()> {
    let boot = volume.boot;
    stage_change(data, boot, number * u64::from(boot.record_bytes), after.len() as u64, before, after, extra)?;
    if number < boot.mirrored_bytes() / u64::from(boot.record_bytes) {
        let physical = boot.mft_mirror_lcn * u64::from(boot.cluster_bytes) + number * u64::from(boot.record_bytes);
        let mut original = vec![0; after.len()];
        volume.read_physical(physical, &mut original)?;
        extra.push(Patch::new(physical, original, after.to_vec()))?;
    }
    Ok(())
}

// A removed partner leaves an ordinary name. DOS aliases are paired with
// surviving Win32 names under the same parent, independently of other links.
pub(super) fn normalize_surviving_aliases(changes: &mut [StreamChange]) -> io::Result<bool> {
    let mut long_parents = std::collections::BTreeSet::new();
    for change in changes.iter() {
        let attribute = change.attribute.as_ref().unwrap();
        let at = usize::from(ntfs_rs::bytes::u16_at(attribute, 20)?);
        if attribute[at + 65] & 1 != 0 {
            long_parents.insert(u64_at(attribute, at)?);
        }
    }
    let single = changes.len() == 1;
    let mut changed = false;
    for change in changes {
        let attribute = change.attribute.as_mut().unwrap();
        let at = usize::from(ntfs_rs::bytes::u16_at(attribute, 20)?);
        let namespace = attribute[at + 65];
        if (single && matches!(namespace & 3, 1 | 2))
            || (namespace & 3 == 2 && !long_parents.contains(&u64_at(attribute, at)?))
        {
            attribute[at + 65] &= !3;
            changed = true;
        }
    }
    Ok(changed)
}

fn filename_change(value: &[u8], resident_flags: u8) -> io::Result<StreamChange> {
    let mut change = StreamChange::resident(ntfs_rs::mft::ATTR_FILE_NAME, &[], value)?;
    change.attribute.as_mut().unwrap()[22] = resident_flags;
    Ok(change)
}

// Drop the selected conflicting claim across its complete family. A remaining alias
// becomes an ordinary name; an object without names keeps its data and receives
// a generated name under the fresh recovery folder.
pub(super) fn remove_colliding_filename(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    reference: u64,
    owner: u64,
    id: u16,
    keep_basename: bool,
) -> io::Result<()> {
    let mut recovery_names = None;
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let family = RepairFamily::load(&mut volume, &mft, reference_number(reference))?;
        if family.reference != reference {
            return Err(reject("colliding filename base identity changed"));
        }
        let record = MftRecord::from_decoded(&family.logical)?;
        let mut changes = Vec::new();
        let mut preferred = None;
        for (member, (_, image)) in repair_members(&mut volume, &mft, reference)? {
            for attr in MftRecord::from_decoded(&image)?.attributes() {
                let attr = attr?;
                if attr.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                    continue;
                }
                let value = attr.resident_value()?;
                if value.len() < 66 || value.len() != 66 + usize::from(value[64]) * 2 {
                    return Err(reject("invalid colliding filename length"));
                }
                if member == owner && attr.id == id {
                    preferred = Some(value[66..].to_vec());
                    continue;
                }
                changes.push(filename_change(value, attr.resident_flags()?)?);
            }
        }
        let preferred = preferred.ok_or_else(|| reject("colliding filename family changed before repacking"))?;
        normalize_surviving_aliases(&mut changes)?;
        let recovered = changes.is_empty();
        if recovered {
            let Some(names) = recovery_names.as_ref() else {
                drop(volume);
                recovery_names = Some(recovery_name_ordinals(source, boot, patches)?);
                continue;
            };
            let basename = keep_basename.then_some(preferred.as_slice());
            let value = metadata::orphan_filename(&mut volume, &record, names.parent, names.next_file, basename)?;
            changes.push(filename_change(&value, 1)?);
        }
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            continue;
        }
        return Ok(());
    }
}

/// Compose a family store into the plan. MFT exhaustion instead grows the
/// MFT; false asks the caller to rebuild its view and retry the store.
pub(super) fn commit_store(
    result: io::Result<()>,
    extra: RepairPlan,
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<bool> {
    if result.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::OutOfMemory) {
        repair_mft_growth(source, boot, patches)?;
        return Ok(false);
    }
    result?;
    extra.iter().try_for_each(|patch| patches.compose(patch?))?;
    Ok(true)
}

// Group only distinct objects without a valid link. Parent sequences do not
// identify a missing directory, but its low32 number must fit the MFT slots.
// Sorted disk catalogs keep this decision bounded by the existing spool limit.
pub(super) fn missing_parent_groups(filename_owners: &mut File, directories: &mut File, slots: u64) -> io::Result<File> {
    use checker::consistency::{inventory_find, inventory_next, DiskInventory};
    filename_owners.seek(SeekFrom::Start(0))?;
    let mut eligible = DiskInventory::new();
    let mut previous = None;
    let mut valid_link = false;
    while let Some([reference, _, parent, _]) = inventory_next(filename_owners)? {
        if previous != Some(reference) {
            if let Some(reference) = previous.filter(|_| !valid_link) {
                eligible.push([reference, 0, 0, 0])?;
            }
            previous = Some(reference);
            valid_link = false;
        }
        valid_link |= inventory_find(directories, parent)?.is_some();
    }
    if let Some(reference) = previous.filter(|_| !valid_link) {
        eligible.push([reference, 0, 0, 0])?;
    }
    let mut eligible = eligible.finish()?;
    let mut candidates = DiskInventory::new();
    filename_owners.seek(SeekFrom::Start(0))?;
    while let Some([reference, _, parent, _]) = inventory_next(filename_owners)? {
        let number = reference_number(parent);
        if number <= u64::from(u32::MAX) && number < slots && inventory_find(&mut eligible, reference)?.is_some() {
            candidates.push([number, reference, 0, 0])?;
        }
    }
    let mut candidates = candidates.finish()?;
    // Earlier groups consume their objects. Re-count each later parent before
    // allocating a folder, so an overlapping claim cannot leave an empty group.
    let mut assigned = checker::consistency::scratch_file()?;
    let mut groups = DiskInventory::new();
    let length = candidates.metadata()?.len();
    while candidates.stream_position()? < length {
        let start = candidates.stream_position()?;
        let parent = inventory_next(&mut candidates)?.ok_or_else(|| reject("missing-parent catalog ended early"))?[0];
        candidates.seek(SeekFrom::Start(start))?;
        let mut count = 0u64;
        let mut previous = None;
        while let Some(row) = inventory_next(&mut candidates)? {
            if row[0] != parent {
                candidates.seek(SeekFrom::Current(-32))?;
                break;
            }
            if previous != Some(row[1])
                && checker::consistency::audit_slot(&mut assigned, reference_number(row[1]), None)?.is_none()
            {
                count += 1;
            }
            previous = Some(row[1]);
        }
        let end = candidates.stream_position()?;
        if count < 2 {
            continue;
        }
        candidates.seek(SeekFrom::Start(start))?;
        while candidates.stream_position()? < end {
            let row = inventory_next(&mut candidates)?.ok_or_else(|| reject("missing-parent catalog ended early"))?;
            let number = reference_number(row[1]);
            if checker::consistency::audit_slot(&mut assigned, number, None)?.is_none() {
                checker::consistency::audit_slot(&mut assigned, number, Some(Some(parent)))?;
                groups.push(row)?;
            }
        }
    }
    groups.finish()
}

// Reuse one recovery folder and its ordinals across an orphan batch.
pub(super) struct RecoveryNames {
    parent: u64,
    next_file: u32,
    next_directory: u32,
}

// Seed a recovery batch from names already published in this repair plan.
pub(super) fn recovery_name_ordinals(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
) -> io::Result<RecoveryNames> {
    let parent = metadata::recovery_directory(source, boot, patches)?;
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let logical = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&logical)?;
    Ok(RecoveryNames {
        parent,
        next_file: metadata::next_recovery_ordinal(&mut volume, &mft, parent, false)?,
        next_directory: metadata::next_recovery_ordinal(&mut volume, &mft, parent, true)?,
    })
}

// Remove invalid parent claims across the complete family. A surviving valid
// link keeps the object reachable; missing-parent groups retain their names,
// while isolated objects receive one generated name in the fresh found folder.
pub(super) fn reconnect_orphan(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    reference: u64,
    directories: &mut File,
    dropped_parent: Option<u64>,
    group: Option<(u64, u64)>,
    recovery_names: &mut Option<RecoveryNames>,
) -> io::Result<()> {
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let family = RepairFamily::load(&mut volume, &mft, reference_number(reference))?;
        if family.reference != reference || reference_number(reference) < 16 {
            return Err(reject("orphan base identity is unavailable"));
        }
        let record = MftRecord::from_decoded(&family.logical)?;
        let mut changes = Vec::new();
        let mut preferred = None;
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                continue;
            }
            let value = attribute.resident_value()?;
            if value.len() < 66 || value.len() != 66 + usize::from(value[64]) * 2 {
                return Err(reject("invalid orphan filename length"));
            }
            let parent = u64_at(value, 0)?;
            let grouped = group.filter(|(number, _)| reference_number(parent) == *number);
            let valid =
                dropped_parent != Some(parent) && checker::consistency::inventory_find(directories, parent)?.is_some();
            if valid || grouped.is_some() {
                let mut value = value.to_vec();
                if let Some((_, parent)) = grouped {
                    value[..8].copy_from_slice(&parent.to_le_bytes());
                }
                changes.push(filename_change(&value, attribute.resident_flags()?)?);
            } else {
                let units: Vec<_> = ntfs_rs::bytes::units(&value[66..]).collect();
                if String::from_utf16(&units).is_ok_and(|name| name.eq_ignore_ascii_case("hiberfil.sys")) {
                    return Err(reject("orphaned hibernation file must be resolved before repair"));
                }
                if dropped_parent.is_none() && !units.is_empty() && (preferred.is_none() || value[65] & 1 != 0) {
                    preferred = Some(value[66..].to_vec());
                }
            }
        }
        let recovered = changes.is_empty();
        if group.is_none() && dropped_parent.is_none() {
            normalize_surviving_aliases(&mut changes)?;
        }
        if recovered {
            let Some(names) = recovery_names.as_mut() else {
                drop(volume);
                *recovery_names = Some(recovery_name_ordinals(source, boot, patches)?);
                continue;
            };
            let ordinal =
                if preferred.is_none() && record.flags()? & 2 != 0 { names.next_directory } else { names.next_file };
            let value = metadata::orphan_filename(&mut volume, &record, names.parent, ordinal, preferred.as_deref())?;
            changes.push(filename_change(&value, 1)?);
        }
        let directory_fallback = preferred.is_none() && record.flags()? & 2 != 0;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            continue;
        }
        if recovered {
            let names = recovery_names.as_mut().unwrap();
            let counter = if directory_fallback { &mut names.next_directory } else { &mut names.next_file };
            *counter += 1;
        }
        return Ok(());
    }
}

// Split directory aliases retain their actual valid parents. An indexed DOS
// claim survives as an ordinary link; an unindexed DOS partner is discarded.
// POSIX links may form a multi-parent DAG, and cycle repair remains separate.
pub(super) fn reconnect_directory(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    reference: u64,
) -> io::Result<()> {
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let family = RepairFamily::load(&mut volume, &mft, reference_number(reference))?;
        if family.reference != reference {
            return Err(reject("conflicting directory identity changed"));
        }
        let record = MftRecord::from_decoded(&family.logical)?;
        let mut values = Vec::new();
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind == ntfs_rs::mft::ATTR_FILE_NAME {
                let value = attribute.resident_value()?;
                if value.len() < 66 || value.len() != 66 + usize::from(value[64]) * 2 {
                    return Err(reject("invalid directory alias length"));
                }
                values.push((value.to_vec(), attribute.resident_flags()?));
            }
        }
        if values.is_empty() {
            return Err(reject("conflicting directory has no filename"));
        }
        if values.iter().all(|(value, _)| value[65] & 3 == 0) {
            return Ok(());
        }
        let mut changes = Vec::new();
        for (mut value, resident_flags) in values {
            let parent = u64_at(&value, 0)?;
            let family = RepairFamily::load(&mut volume, &mft, reference_number(parent))?;
            let directory = MftRecord::from_decoded(&family.logical)?;
            if family.reference != parent || directory.flags()? & 2 == 0 {
                return Err(reject("directory alias parent identity changed"));
            }
            if value[65] & 3 == 2 {
                let mut indexed = false;
                let mut buffer = vec![0; boot.index_block_bytes as usize];
                let valid_index = volume
                    .visit_directory(&directory, &mut buffer, |key| {
                        indexed |= key.file_reference == reference
                            && key.name.namespace == value[65]
                            && key.name.utf16le == &value[66..]
                            && u64_at(key.file_name_value, 0)? == parent;
                        Ok(())
                    })
                    .is_ok();
                if !valid_index || !indexed {
                    continue;
                }
            }
            value[65] &= !3;
            changes.push(filename_change(&value, resident_flags)?);
        }
        if changes.is_empty() {
            return Err(reject("directory has no surviving parent claim"));
        }
        let mut extra = RepairPlan::new(patches.length)?;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            continue;
        }
        return Ok(());
    }
}

// Fixed system identities have one combined-name key under the root. Restore
// its canonical parent, namespace and text while retaining other attributes.
pub(super) fn repair_system_filename(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    reference: u64,
    name: &str,
    parent: u64,
) -> io::Result<()> {
    let number = reference_number(reference);
    let text: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        if family.reference != reference {
            return Err(reject("system filename identity changed"));
        }
        let record = MftRecord::from_decoded(&family.logical)?;
        let mut changes = Vec::new();
        let mut conventional = false;
        let mut external = false;
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                continue;
            }
            if attribute.nonresident {
                external = true;
                continue;
            }
            let value = attribute.resident_value()?;
            if attribute.resident_flags()? & 1 == 0
                || value.len() < 66
                || value.len() != 66 + usize::from(value[64]) * 2
            {
                external = true;
                continue;
            }
            if u64_at(value, ntfs_rs::filename_metadata::PARENT_REFERENCE_OFFSET)? != parent
                || value[65] & 3 != 3
                || value[66..] != text
                || conventional
            {
                external = true;
                continue;
            }
            conventional = true;
            changes.push(filename_change(value, attribute.resident_flags()?)?);
        }
        if conventional && !external {
            return Ok(());
        }
        if !conventional {
            let mut value = vec![0; 66 + text.len()];
            value[..8].copy_from_slice(&parent.to_le_bytes());
            value[8..64].copy_from_slice(&ntfs_rs::filename_metadata::duplicated_information(&mut volume, &record)?);
            value[64] = (text.len() / 2) as u8;
            value[65] = 3;
            value[66..].copy_from_slice(&text);
            changes.push(filename_change(&value, 1)?);
        }
        let mut extra = RepairPlan::new(patches.length)?;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            continue;
        }
        return Ok(());
    }
}

// Walk FILE_NAME parent edges before publishing indexes. Several valid POSIX
// parents form a DAG; a single-parent lookup would miss cycles in other edges.
// Colors and DFS frames are disk-backed, bounded by the allocated MFT slots.
pub(super) fn directory_parent_cycle(
    directories: &mut File,
    parents: &mut File,
    slots: u64,
    changed: &mut File,
) -> io::Result<Option<(u64, u64)>> {
    use checker::consistency::{audit_slot, inventory_next, scratch_file, DiskInventory};
    let edges = parents.metadata()?.len() / 32;
    let first = |parents: &mut File, reference: u64| -> io::Result<u64> {
        let (mut left, mut right) = (0, edges);
        while left < right {
            let middle = left + (right - left) / 2;
            parents.seek(SeekFrom::Start(middle * 32))?;
            let row = inventory_next(parents)?.ok_or_else(|| reject("directory parent catalog ended early"))?;
            if row[0] < reference {
                left = middle + 1;
            } else {
                right = middle;
            }
        }
        Ok(left)
    };
    let mut colors = scratch_file()?;
    let mut stack = scratch_file()?;
    // Sequence bits validate identities; they must not choose which directory
    // loses a cyclic link. Keep the lookup catalog intact and order DFS roots
    // separately by their MFT numbers.
    let mut roots = DiskInventory::new();
    directories.seek(SeekFrom::Start(0))?;
    while let Some([reference, _, _, _]) = inventory_next(directories)? {
        roots.push([reference_number(reference), reference, 0, 0])?;
    }
    let mut roots = roots.finish()?;
    while let Some([_, reference, _, _]) = inventory_next(&mut roots)? {
        let number = reference_number(reference);
        if number >= slots {
            return Err(reject("directory reference exceeds MFT slots"));
        }
        if audit_slot(&mut colors, number, None)?.is_some() {
            continue;
        }
        audit_slot(&mut colors, number, Some(Some(1)))?;
        stack.seek(SeekFrom::Start(0))?;
        stack.write_all(&reference.to_le_bytes())?;
        stack.write_all(&first(parents, reference)?.to_le_bytes())?;
        let mut depth = 1u64;
        while depth != 0 {
            let frame = (depth - 1) * 16;
            stack.seek(SeekFrom::Start(frame))?;
            let mut bytes = [0; 16];
            stack.read_exact(&mut bytes)?;
            let node = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let next = u64::from_le_bytes(bytes[8..].try_into().unwrap());
            parents.seek(SeekFrom::Start(next * 32))?;
            let edge = inventory_next(parents)?;
            let Some([_, parent, _, _]) = edge.filter(|row| row[0] == node) else {
                audit_slot(&mut colors, reference_number(node), Some(Some(2)))?;
                depth -= 1;
                continue;
            };
            stack.seek(SeekFrom::Start(frame + 8))?;
            stack.write_all(&(next + 1).to_le_bytes())?;
            let number = reference_number(parent);
            if number >= slots {
                return Err(reject("directory parent exceeds MFT slots"));
            }
            match audit_slot(&mut colors, number, None)? {
                Some(1) => {
                    // Remove the ancestor's edge into this cycle. Other parent
                    // claims retain valid paths, including Win32/DOS partners.
                    // Mark every cycle member so reduced checking also rebuilds
                    // balanced stale keys along these affected paths.
                    let mut selected = None;
                    for ancestor in 0..depth {
                        stack.seek(SeekFrom::Start(ancestor * 16))?;
                        stack.read_exact(&mut bytes)?;
                        let reference = u64::from_le_bytes(bytes[..8].try_into().unwrap());
                        if reference == parent {
                            let next = u64::from_le_bytes(bytes[8..].try_into().unwrap());
                            parents.seek(SeekFrom::Start((next - 1) * 32))?;
                            let edge =
                                inventory_next(parents)?.ok_or_else(|| reject("cyclic directory edge disappeared"))?;
                            selected = Some((parent, edge[1]));
                        }
                        if selected.is_some() {
                            audit_slot(changed, reference_number(reference), Some(Some(reference)))?;
                        }
                    }
                    return selected.map(Some).ok_or_else(|| reject("cyclic directory ancestor is absent"));
                }
                Some(_) => {}
                None => {
                    if depth >= slots {
                        return Err(reject("directory graph exceeds MFT slots"));
                    }
                    audit_slot(&mut colors, number, Some(Some(1)))?;
                    stack.seek(SeekFrom::Start(depth * 16))?;
                    stack.write_all(&parent.to_le_bytes())?;
                    stack.write_all(&first(parents, parent)?.to_le_bytes())?;
                    depth += 1;
                }
            }
        }
    }
    Ok(None)
}

pub(super) fn directory_repairs_with_options(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    options: checker::consistency::AuditOptions,
    mut changed: File,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    use ntfs_rs::mft::{ATTR_FILE_NAME, ATTR_INDEX_ALLOCATION, ATTR_INDEX_ROOT};
    use ntfs_rs::record_edit;
    const I30: &[u8] = b"$\0I\x003\x000\0";
    // Earlier namespace repairs can leave balanced counts in their old indexes.
    // Retain their bounded slot marks and all later marks across directory retries.
    // Rebuild inventories after each structural edit without retaining one
    // stack frame per damaged directory or exhausted allocation attempt.
    let mut recovery_groups = checker::consistency::scratch_file()?;
    'retry: loop {
        let reader = PlannedImage { image: Image(crate::linux::open_image(source)?), patches };
        // Keep balanced indexes in reduced mode. Structural failures and depleted
        // references are marked by the shared checker and rebuilt from their owners.
        let mut reduced = if options.index_check == checker::consistency::IndexCheck::Quick {
            Some(checker::consistency::audit_reader(
                PlannedImage { image: Image(crate::linux::open_image(source)?), patches },
                boot,
                |_, _, _| Ok(()),
                |_| Ok(()),
                options,
                patches.index_cache_bytes,
            )?)
        } else {
            None
        };
        let mut volume = Volume::new(reader, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let data = mft.stream(ATTR_DATA, &[])?;
        let slots = data.initialized_size()? / u64::from(boot.record_bytes);
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let mut bits = (u64::MAX, [0; 8192]);
        let mut raw = vec![0; boot.record_bytes as usize];
        use checker::consistency::{inventory_find, inventory_next, scratch_file, DiskInventory};
        let upcase_image = checked_family_image(&mut volume, &mft, ntfs_rs::mft::system_record::UPCASE)?;
        let upcase_record = MftRecord::from_decoded(&upcase_image)?;
        let mut upcase = vec![0; ntfs_rs::upcase::UPCASE_BYTES];
        volume.read_attribute(upcase_record.stream(ATTR_DATA, &[])?, 0, &mut upcase)?;
        let upcase = std::rc::Rc::new(upcase);
        let values = std::rc::Rc::new(std::cell::RefCell::new(scratch_file()?));
        fn value(file: &mut File, row: [u64; 4]) -> io::Result<Vec<u8>> {
            if !(82..=608).contains(&row[3]) {
                return Err(reject("invalid directory work entry"));
            }
            let mut entry = vec![0; row[3] as usize];
            file.seek(SeekFrom::Start(row[2]))?;
            file.read_exact(&mut entry)?;
            Ok(entry)
        }
        let order_values = values.clone();
        let order_upcase = upcase.clone();
        let mut names = DiskInventory::ordered(move |a, b| {
            if a[0] != b[0] {
                return Ok(a[0].cmp(&b[0]));
            }
            let mut file = order_values.borrow_mut();
            let left = value(&mut file, *a)?;
            let right = value(&mut file, *b)?;
            let order = ntfs_rs::index_tree::compare_names(
                &order_upcase,
                &left[82..82 + left[80] as usize * 2],
                &right[82..82 + right[80] as usize * 2],
            );
            Ok(order.then_with(|| (reference_number(a[1])).cmp(&(reference_number(b[1])))).then_with(|| a.cmp(b)))
        });
        let mut directories = DiskInventory::new();
        let mut references = DiskInventory::new();
        let mut name_owners = DiskInventory::new();
        let mut filename_owners = DiskInventory::new();
        let mut root_reference = None;
        for number in 0..slots {
            checker::consistency::scan_progress(progress, Phase::Directories, boot, number, slots);
            if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
                continue;
            }
            volume.read_mft_record(&mft, number, &mut raw)?;
            let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            let own = number | (u64::from(record.sequence_number()?) << 48);
            let base = record.base_file_reference()?;
            let reference = if base == 0 { own } else { base };
            if base == 0 {
                references.push([own, 0, 0, 0])?;
            }
            if base == 0 && record.flags()? & 2 != 0 {
                directories.push([own, 0, 0, 0])?;
                if number == 5 {
                    root_reference = Some(own);
                    let logical = checked_family_image(&mut volume, &mft, 5)?;
                    let root = MftRecord::from_decoded(&logical)?;
                    if !metadata::root_filename_valid(&root, own)? {
                        drop(volume);
                        checker::consistency::audit_slot(&mut changed, 5, Some(Some(own)))?;
                        repair_system_filename(source, boot, patches, own, ".", own)?;
                        continue 'retry;
                    }
                }
            }
            for attr in record.attributes() {
                let attr = attr?;
                if attr.kind != ATTR_FILE_NAME {
                    continue;
                }
                let filename = attr.resident_value()?;
                let mut entry = [0; 608];
                let n = ntfs_rs::index_tree::directory_entry(reference, filename, &mut entry)?;
                let offset = {
                    let mut file = values.borrow_mut();
                    let at = file.seek(SeekFrom::End(0))?;
                    file.write_all(&entry[..n])?;
                    at
                };
                names.push([u64_at(filename, 0)?, reference, offset, n as u64])?;
                name_owners.push([offset, own, u64::from(attr.id), 0])?;
                filename_owners.push([reference, own, u64_at(filename, 0)?, 0])?;
            }
        }
        let root_reference = root_reference.ok_or_else(|| reject("root directory identity is unavailable"))?;
        let mut directories = directories.finish()?;
        let mut references = references.finish()?;
        let mut name_owners = name_owners.finish()?;
        let mut names = std::io::BufReader::new(names.finish()?);
        let mut orphans = DiskInventory::ordered(|a, b| {
            Ok((reference_number(a[0])).cmp(&(reference_number(b[0]))).then_with(|| a.cmp(b)))
        });
        let mut filename_owners = filename_owners.finish()?;
        filename_owners.seek(SeekFrom::Start(0))?;
        while let Some(row) = inventory_next(&mut filename_owners)? {
            if inventory_find(&mut directories, row[2])?.is_none() {
                orphans.push([row[0], 0, 0, 0])?;
            }
        }
        while let Some(row) = inventory_next(&mut names)? {
            if inventory_find(&mut references, row[1])?.is_none() {
                return Err(reject("extension names have no validated base; bytes preserved"));
            }
        }
        let mut orphans = std::io::BufReader::new(orphans.finish()?);
        if orphans.get_ref().metadata()?.len() != 0 {
            drop(volume);
            let mut groups = missing_parent_groups(&mut filename_owners, &mut directories, slots)?;
            let mut grouped = DiskInventory::new();
            let mut current = None;
            let mut enclosing = None;
            let mut ordinal = 0;
            while let Some([parent, reference, _, _]) = inventory_next(&mut groups)? {
                let folder = if let Some((_, folder)) = current.filter(|(prior, _)| *prior == parent) {
                    folder
                } else {
                    let enclosing = if let Some(enclosing) = enclosing {
                        enclosing
                    } else {
                        let parent = metadata::recovery_directory(source, boot, patches)?;
                        let mut volume = PlannedImage::volume(source, patches, boot)?;
                        let logical = checker::consistency::mft_image(&mut volume)?;
                        let mft = MftRecord::from_decoded(&logical)?;
                        ordinal = metadata::next_recovery_ordinal(&mut volume, &mft, parent, true)?;
                        enclosing = Some(parent);
                        checker::consistency::audit_slot(&mut changed, reference_number(parent), Some(Some(parent)))?;
                        parent
                    };
                    let folder = metadata::recovery_subdirectory(source, boot, patches, enclosing, ordinal)?;
                    ordinal += 1;
                    current = Some((parent, folder));
                    checker::consistency::audit_slot(
                        &mut recovery_groups, reference_number(folder), Some(Some(folder)),
                    )?;
                    checker::consistency::audit_slot(&mut changed, reference_number(folder), Some(Some(folder)))?;
                    folder
                };
                grouped.push([reference, parent, folder, 0])?;
            }
            let mut grouped = grouped.finish()?;
            let mut previous = None;
            let mut recovery_names = None;
            while let Some([reference, _, _, _]) = inventory_next(&mut orphans)? {
                if previous == Some(reference) {
                    continue;
                }
                previous = Some(reference);
                checker::consistency::audit_slot(&mut changed, reference_number(reference), Some(Some(reference)))?;
                reconnect_orphan(
                    source,
                    boot,
                    patches,
                    reference,
                    &mut directories,
                    None,
                    inventory_find(&mut grouped, reference)?.map(|row| (row[1], row[2])),
                    &mut recovery_names,
                )?;
            }
            continue 'retry;
        }
        // A directory key must have one owner. Remove only an exact competing
        // FILE_NAME claim; its preimage remains in the source or repair journal.
        names.seek(SeekFrom::Start(0))?;
        let mut previous: Option<([u64; 4], Vec<u8>)> = None;
        let mut collision = None;
        while let Some(row) = inventory_next(&mut names)? {
            let entry = value(&mut values.borrow_mut(), row)?;
            let text = &entry[82..82 + entry[80] as usize * 2];
            if let Some((prior, prior_text)) = &previous {
                if prior[0] == row[0]
                    && ntfs_rs::index_tree::compare_names(&upcase, prior_text, text) == std::cmp::Ordering::Equal
                {
                    // Ordinary competing names prefer a valid existing key;
                    // otherwise the earlier object number keeps the key.
                    let prior_entry = value(&mut values.borrow_mut(), *prior)?;
                    let logical = checked_family_image(&mut volume, &mft, reference_number(row[0]))?;
                    let directory = MftRecord::from_decoded(&logical)?;
                    let mut indexed = [false; 2];
                    let mut buffer = vec![0; boot.index_block_bytes as usize];
                    let valid_index = volume
                        .visit_directory(&directory, &mut buffer, |key| {
                            for (index, (candidate, expected)) in
                                [(*prior, &prior_entry), (row, &entry)].iter().enumerate()
                            {
                                if key.file_reference == candidate[1]
                                    && key.name.namespace == expected[81]
                                    && key.name.utf16le == &expected[82..82 + expected[80] as usize * 2]
                                    && u64_at(key.file_name_value, 0)? == candidate[0]
                                {
                                    indexed[index] = true;
                                }
                            }
                            Ok(())
                        })
                        .is_ok();
                    let mut loser = if valid_index && indexed == [false, true] { *prior } else { row };
                    let reserved = [*prior, row]
                        .into_iter()
                        .find(|candidate| reference_number(candidate[1]) < ntfs_rs::mft::system_record::RESERVED);
                    if let Some(reserved) = reserved {
                        use ntfs_rs::mft::{record_layout, system_record};
                        let ordinary = if reserved == *prior { row } else { *prior };
                        let number = reference_number(reserved[1]);
                        if number > system_record::EXTEND
                            || reference_number(ordinary[1]) < system_record::RESERVED
                            || reserved[0] != root_reference
                        {
                            return Err(reject("reserved filename collision lacks canonical authority"));
                        }
                        let family = RepairFamily::load(&mut volume, &mft, number)?;
                        let record = MftRecord::from_decoded(&family.logical)?;
                        let kind = record_layout::IN_USE
                            | if matches!(number, system_record::ROOT | system_record::EXTEND) {
                                record_layout::DIRECTORY
                            } else {
                                0
                            };
                        if family.reference != reserved[1]
                            || record.base_file_reference()? != 0
                            || record.flags()? & (record_layout::IN_USE | record_layout::DIRECTORY) != kind
                            || record.flags()? & !record_layout::KNOWN_FLAGS != 0
                            || !metadata::system_filename_valid(&record, family.reference)?
                        {
                            return Err(reject("reserved filename collision has ambiguous family identity"));
                        }
                        let filename = record.stream(ATTR_FILE_NAME, &[])?;
                        if u64_at(filename.resident_value()?, 0)? != root_reference {
                            return Err(reject("canonical system filename has a foreign root"));
                        }
                        // Keep the independently validated system identity.
                        // Only the ordinary conflicting claim is reconnected.
                        loser = ordinary;
                    }
                    collision = Some(loser);
                    break;
                }
            }
            previous = Some((row, text.to_vec()));
        }
        if let Some(row) = collision {
            checker::consistency::audit_slot(&mut changed, reference_number(row[1]), Some(Some(row[1])))?;
            let owner = inventory_find(&mut name_owners, row[2])?
                .ok_or_else(|| reject("colliding name has no attribute owner"))?;
            let number = reference_number(owner[1]);
            if reference_number(row[1]) < ntfs_rs::mft::system_record::RESERVED {
                return Err(reject("system filename collision requires independent reconstruction"));
            }
            volume.read_mft_record(&mft, number, &mut raw)?;
            MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            let record = MftRecord::from_decoded(&raw)?;
            if u64::from(record.sequence_number()?) != owner[1] >> 48 {
                return Err(reject("colliding filename owner changed"));
            }
            let entry = value(&mut values.borrow_mut(), row)?;
            let mut found = false;
            for attr in record.attributes() {
                let attr = attr?;
                if attr.kind != ATTR_FILE_NAME || u64::from(attr.id) != owner[2] {
                    continue;
                }
                let old = attr.resident_value()?;
                if old.len() < 66
                    || old[65] != entry[81]
                    || u64_at(old, 0)? != row[0]
                    || old[66..] != entry[82..82 + entry[80] as usize * 2]
                {
                    return Err(reject("colliding filename identity disagrees with index key"));
                }
                found = true;
            }
            if !found {
                return Err(reject("colliding filename attribute is absent"));
            }
            drop(volume);
            // A collision inside a newly grouped missing parent has no
            // unique original basename. Give the displaced object a .chk name.
            let grouped = checker::consistency::audit_slot(&mut recovery_groups, reference_number(row[0]), None)?
                == Some(row[0]);
            remove_colliding_filename(source, boot, patches, row[1], owner[1], owner[2] as u16, !grouped)?;
            continue 'retry;
        }
        // Reconcile split aliases while preserving native-valid POSIX links.
        // All parent edges remain available for the separate cycle walk.
        let mut parent_claims = DiskInventory::ordered(|a, b| {
            Ok(a[0]
                .cmp(&b[0])
                .then_with(|| (reference_number(a[1])).cmp(&(reference_number(b[1]))))
                .then_with(|| a.cmp(b)))
        });
        names.seek(SeekFrom::Start(0))?;
        while let Some(row) = inventory_next(&mut names)? {
            if row[1] == root_reference || inventory_find(&mut directories, row[1])?.is_none() {
                continue;
            }
            let entry = value(&mut values.borrow_mut(), row)?;
            parent_claims.push([row[1], row[0], u64::from(entry[81]), 0])?;
        }
        let mut parents = parent_claims.finish()?;
        let mut conflict = None;
        let mut previous = None;
        let mut alias_parent = None;
        let mut different_aliases = false;
        while let Some(row) = inventory_next(&mut parents)? {
            if previous != Some(row[0]) {
                if different_aliases {
                    conflict = previous;
                    break;
                }
                previous = Some(row[0]);
                alias_parent = None;
                different_aliases = false;
            }
            if row[2] & 3 != 0 {
                if let Some(parent) = alias_parent {
                    different_aliases |= row[1] != parent;
                } else {
                    alias_parent = Some(row[1]);
                }
            }
        }
        if conflict.is_none() && different_aliases {
            conflict = previous;
        }
        if let Some(reference) = conflict {
            drop(volume);
            checker::consistency::audit_slot(&mut changed, reference_number(reference), Some(Some(reference)))?;
            reconnect_directory(source, boot, patches, reference)?;
            continue 'retry;
        }
        let cycle = if options.skip_directory_cycles {
            None
        } else {
            directory_parent_cycle(&mut directories, &mut parents, slots, &mut changed)?
        };
        if let Some((reference, parent)) = cycle {
            drop(volume);
            checker::consistency::audit_slot(&mut changed, reference_number(reference), Some(Some(reference)))?;
            reconnect_orphan(source, boot, patches, reference, &mut directories, Some(parent), None, &mut None)?;
            continue 'retry;
        }
        let mut scratch = vec![0; volume.directory_scratch_bytes()];
        let mut extra = RepairPlan::new(patches.length)?;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut record_cursor = ntfs_rs::mft_growth::FIRST_USER_RECORD;
        let mut changed_parents = DiskInventory::new();
        if reduced.is_some() && changed.metadata()?.len() != 0 {
            names.seek(SeekFrom::Start(0))?;
            while let Some(row) = inventory_next(&mut names)? {
                if checker::consistency::audit_slot(&mut changed, reference_number(row[1]), None)?.is_some() {
                    changed_parents.push([row[0], 0, 0, 0])?;
                }
            }
        }
        let mut changed_parents = changed_parents.finish()?;
        names.seek(SeekFrom::Start(0))?;
        directories.seek(SeekFrom::Start(0))?;
        let mut pending = inventory_next(&mut names)?;
        while let Some([reference, _, _, _]) = inventory_next(&mut directories)? {
            let number = reference & 0x0000ffffffffffff;
            if let Some(audit) = reduced.as_mut() {
                let mut needs_repair = audit.index_directory_needs_repair(number)?
                    || inventory_find(&mut changed_parents, reference)?.is_some();
                // A moved name can retain the same global count. Rebuild its
                // old index even when the reduced audit considers it balanced.
                if !needs_repair && changed.metadata()?.len() != 0 {
                    let logical = checked_family_image(&mut volume, &mft, number)?;
                    let directory = MftRecord::from_decoded(&logical)?;
                    volume.visit_directory(&directory, &mut scratch[..boot.index_block_bytes as usize], |entry| {
                        let number = reference_number(entry.file_reference);
                        if number < slots
                            && checker::consistency::audit_slot(&mut changed, number, None)
                                .map_err(|_| ntfs_rs::Error::Io)?
                                .is_some()
                        {
                            needs_repair = true;
                        }
                        Ok(())
                    })?;
                }
                if needs_repair {
                    // Rebuilding this parent can publish other moved keys whose
                    // old indexes still have balanced counts. Include those
                    // objects before choosing which source indexes to retain.
                    let position = names.stream_position()?;
                    let mut candidate = pending;
                    let mut expanded = false;
                    while let Some(row) = candidate.filter(|row| row[0] == reference) {
                        let number = reference_number(row[1]);
                        if number < slots && checker::consistency::audit_slot(&mut changed, number, None)?.is_none() {
                            checker::consistency::audit_slot(&mut changed, number, Some(Some(row[1])))?;
                            expanded = true;
                        }
                        candidate = inventory_next(&mut names)?;
                    }
                    names.seek(SeekFrom::Start(position))?;
                    if expanded {
                        // Retries only add bounded slot marks, so this closure
                        // converges without republishing an unchanged index.
                        continue 'retry;
                    }
                }
                if !needs_repair {
                    while pending.is_some_and(|row| row[0] == reference) {
                        pending = inventory_next(&mut names)?;
                    }
                    if pending.is_some_and(|row| row[0] < reference) {
                        return Err(reject("directory work order mismatch"));
                    }
                    continue;
                }
            }
            let mut expected = scratch_file()?;
            let mut count = 0_u64;
            let mut entry_bytes = 0_u64;
            let mut previous: Option<Vec<u8>> = None;
            while let Some(row) = pending.filter(|r| r[0] == reference) {
                let entry = value(&mut values.borrow_mut(), row)?;
                let text = &entry[82..82 + entry[80] as usize * 2];
                if previous
                    .as_ref()
                    .is_some_and(|p| ntfs_rs::index_tree::compare_names(&upcase, p, text) != std::cmp::Ordering::Less)
                {
                    return Err(reject("colliding directory names are ambiguous; no name discarded"));
                }
                previous = Some(text.to_vec());
                repair_entry_write(&mut expected, &entry)?;
                count += 1;
                entry_bytes += entry.len() as u64;
                pending = inventory_next(&mut names)?;
            }
            if pending.is_some_and(|r| r[0] < reference) {
                return Err(reject("directory work order mismatch"));
            }
            // Resolve once with the offline family's dynamic capacity. A short
            // traversal buffer must never turn an intact split directory into
            // an unconditional rebuild on every validation pass.
            let mut family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            expected.seek(SeekFrom::Start(0))?;
            let mut scratch_error = None;
            let good = volume
                .audit_directory(&record, &mut scratch, false, |e| {
                    let wanted = match repair_entry_next(&mut expected) {
                        Ok(Some(entry)) => entry,
                        Ok(None) => return Err(ntfs_rs::Error::InvalidIndex),
                        Err(error) => {
                            scratch_error = Some(error);
                            return Err(ntfs_rs::Error::Io);
                        }
                    };
                    // Match authoritative namespace identity. Cached times,
                    // sizes and flags may differ without invalidating the key.
                    if e.file_reference != u64_at(&wanted, 0)?
                        || e.file_name_value[..8] != wanted[16..24]
                        || e.name.namespace != wanted[81]
                        || e.name.utf16le != &wanted[82..82 + wanted[80] as usize * 2]
                    {
                        return Err(ntfs_rs::Error::InvalidIndex);
                    }
                    Ok(())
                })
                .is_ok();
            if let Some(error) = scratch_error {
                return Err(error);
            }
            if good && repair_entry_next(&mut expected)?.is_none() {
                continue;
            }
            let members = &mut family.members;
            let mut ids = BTreeMap::new();
            for (&member, (_, image)) in members.iter_mut() {
                let mut remove = Vec::new();
                for a in MftRecord::from_decoded(image)?.attributes() {
                    let a = a?;
                    if matches!(a.kind, ATTR_INDEX_ROOT | ATTR_INDEX_ALLOCATION | ATTR_BITMAP)
                        && a.name_utf16le()? == I30
                    {
                        ids.entry((member, a.kind)).or_insert(a.id);
                        remove.push(a.record_offset());
                    }
                }
                for at in remove.into_iter().rev() {
                    record_edit::remove(image, at)?;
                }
            }
            let (&mut_owner, _) = members
                .iter()
                .max_by_key(|(_, (_, image))| {
                    record_edit::capacity(image)
                        .unwrap_or(0)
                        .saturating_sub(record_edit::used(image).unwrap_or(usize::MAX))
                })
                .ok_or_else(|| reject("empty directory family"))?;
            let mut owner = mut_owner;
            let room = |image: &[u8]| -> io::Result<usize> {
                Ok(record_edit::capacity(image)?.saturating_sub(record_edit::used(image)?).saturating_sub(256))
            };
            if room(&members[&owner].1)? < 56 {
                let (new, image) = match repair_new_extension(
                    &mut volume,
                    &mft,
                    reference,
                    &mut record_cursor,
                    &mut extra,
                    u64::MAX,
                ) {
                    Ok(extension) => extension,
                    Err(error) if error.kind() == io::ErrorKind::OutOfMemory => {
                        drop(volume);
                        compose_plan(patches, extra)?;
                        repair_mft_growth(source, boot, patches)?;
                        continue 'retry;
                    }
                    Err(error) => return Err(error),
                };
                members.insert(new, image);
                owner = new;
            }
            let mut raw = members[&owner].1.clone();
            let (value, mut pages, page_count) =
                rebuilt_index(boot, expected, count, entry_bytes, room(&raw)?, 0x30, 1)?;
            let root_id = ids.get(&(owner, ATTR_INDEX_ROOT)).copied();
            let allocation_id = ids.get(&(owner, ATTR_INDEX_ALLOCATION)).copied();
            let bitmap_id = ids.get(&(owner, ATTR_BITMAP)).copied();
            let mut attribute = vec![0; boot.record_bytes as usize];
            let n = record_edit::build_resident(ATTR_INDEX_ROOT, I30, &value, &mut attribute)?;
            let at = record_edit::insert(&mut raw, &attribute[..n])?;
            if let Some(id) = root_id {
                record_edit::p16(&mut raw, at + 14, id)?;
            }
            if page_count != 0 {
                let bytes = page_count
                    .checked_mul(u64::from(boot.index_block_bytes))
                    .ok_or_else(|| reject("index size overflow"))?;
                let clusters = bytes.div_ceil(u64::from(boot.cluster_bytes));
                let lcn = space.allocate(&mut volume, clusters)?;
                let allocated = clusters * u64::from(boot.cluster_bytes);
                stage_cluster_fill(&mut volume, lcn, allocated, &mut extra, |offset, after| {
                    let valid = bytes.saturating_sub(offset).min(after.len() as u64) as usize;
                    pages.read_exact(&mut after[..valid])
                })?;
                let n = record_edit::build_nonresident(
                    ATTR_INDEX_ALLOCATION,
                    I30,
                    &[ntfs_rs::runlist::Extent { vcn: 0, lcn: Some(lcn), len: clusters }],
                    allocated,
                    bytes,
                    bytes,
                    &mut attribute,
                )?;
                let at = record_edit::insert(&mut raw, &attribute[..n])?;
                if let Some(id) = allocation_id {
                    record_edit::p16(&mut raw, at + 14, id)?;
                }
                let size = page_count.div_ceil(8).div_ceil(8) * 8;
                let count = size.div_ceil(u64::from(boot.cluster_bytes));
                let lcn = space.allocate(&mut volume, count)?;
                let allocated = count * u64::from(boot.cluster_bytes);
                stage_cluster_fill(&mut volume, lcn, allocated, &mut extra, |offset, after| {
                    for (i, b) in after.iter_mut().enumerate() {
                        let bits = page_count.saturating_sub((offset + i as u64) * 8).min(8);
                        *b = ((1u16 << bits) - 1) as u8;
                    }
                    Ok(())
                })?;
                let n = record_edit::build_nonresident(
                    ATTR_BITMAP,
                    I30,
                    &[ntfs_rs::runlist::Extent { vcn: 0, lcn: Some(lcn), len: count }],
                    allocated,
                    size,
                    size,
                    &mut attribute,
                )?;
                let at = record_edit::insert(&mut raw, &attribute[..n])?;
                if let Some(id) = bitmap_id {
                    record_edit::p16(&mut raw, at + 14, id)?;
                }
            }
            members.get_mut(&owner).unwrap().1 = raw;
            let result = family.publish(&mut volume, &mft, &mut space, &mut extra);
            if result.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::OutOfMemory) {
                // A failed publication can have staged partial reservations.
                // Discard this pass and rebuild it after growing the table.
                drop(volume);
                drop(extra);
                repair_mft_growth(source, boot, patches)?;
                continue 'retry;
            }
            result?;
        }
        if pending.is_some() {
            return Err(reject("directory work has no owning directory"));
        }
        drop(volume);
        return compose_plan(patches, extra);
    }
}

// Separate competing data owners by cloning surviving bytes. $BadClus runs
// participate in ownership too: readable data overlapping one is relocated,
// while the bad-cluster reservation stays allocated. Unreadable bytes abort
// the plan; neither zero filling nor choosing one owner's content is allowed.
pub(super) const RUN_SPOOL_WORDS: usize = 3;
pub(super) const RUN_SPOOL_BYTES: u64 = (RUN_SPOOL_WORDS * models::storage::WORD_BYTES) as u64;

pub(super) struct RunSpool {
    file: std::sync::Mutex<File>,
    count: u64,
    last: Option<ntfs_rs::runlist::Extent>,
}
impl RunSpool {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self { file: std::sync::Mutex::new(checker::consistency::scratch_file()?), count: 0, last: None })
    }
    pub(super) fn len(&self) -> u64 {
        self.count
    }
    fn write_at(&mut self, number: u64, run: ntfs_rs::runlist::Extent) -> io::Result<()> {
        let at = number.checked_mul(RUN_SPOOL_BYTES).ok_or_else(|| reject("run spool offset overflow"))?;
        let file = self.file.get_mut().map_err(|_| io::Error::other("run spool poisoned"))?;
        models::storage::write_words(file, at, [run.vcn, run.len, run.lcn.unwrap_or(u64::MAX)])
    }
    pub(super) fn push(&mut self, run: ntfs_rs::runlist::Extent) -> io::Result<()> {
        if let Some(mut last) = self.last {
            let contiguous = last.vcn.checked_add(last.len) == Some(run.vcn);
            let physical = match (last.lcn, run.lcn) {
                (None, None) => true,
                (Some(a), Some(b)) => a.checked_add(last.len) == Some(b),
                _ => false,
            };
            if contiguous && physical {
                last.len = last.len.checked_add(run.len).ok_or_else(|| reject("run length overflow"))?;
                self.write_at(self.count - 1, last)?;
                self.last = Some(last);
                return Ok(());
            }
        }
        self.write_at(self.count, run)?;
        self.count += 1;
        self.last = Some(run);
        Ok(())
    }
    pub(super) fn get(&self, number: u64) -> io::Result<ntfs_rs::runlist::Extent> {
        if number >= self.count {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let at = number.checked_mul(RUN_SPOOL_BYTES).ok_or_else(|| reject("run spool offset overflow"))?;
        let mut file = self.file.lock().map_err(|_| io::Error::other("run spool poisoned"))?;
        let [vcn, len, lcn] = models::storage::read_words(&mut *file, at)?;
        Ok(ntfs_rs::runlist::Extent { vcn, len, lcn: if lcn == u64::MAX { None } else { Some(lcn) } })
    }
    pub(super) fn mapped_clusters(&self) -> io::Result<u64> {
        let mut total = 0_u64;
        let mut file = self.file.lock().map_err(|_| io::Error::other("run spool poisoned"))?;
        file.seek(SeekFrom::Start(0))?;
        for _ in 0..self.count {
            let mut row = [0_u8; 24];
            file.read_exact(&mut row)?;
            if u64::from_le_bytes(row[16..24].try_into().unwrap()) != u64::MAX {
                let length = u64::from_le_bytes(row[8..16].try_into().unwrap());
                total = total.checked_add(length).ok_or_else(|| reject("run allocation overflow"))?;
            }
        }
        Ok(total)
    }
}

