//! Module: slate_ntfs_tools::recovery_io::models::semantic
//! Purpose: Audit and repair NTFS view indexes, object IDs, and quota metadata.
//! Created: 2026-10-02
//! Architecture: Validates non-filename B-tree views ($O, $Q, $R) and builds
//!     canonical replacement entries for system metadata repair passes.

use super::*;
use ntfs_rs::bytes::u16_at;

pub(crate) const OBJECT_ID_INDEX_STALE: &str = "object-id-index-stale";

pub(crate) const VIEW_HEADER_BYTES: usize = 16;
pub(crate) const VIEW_ALIGNMENT: usize = std::mem::size_of::<u64>();
pub(crate) const VIEW_DATA_OFFSET: usize = 0;
pub(crate) const VIEW_DATA_LENGTH_OFFSET: usize = 2;
pub(crate) const VIEW_LENGTH_OFFSET: usize = 8;
pub(crate) const VIEW_KEY_LENGTH_OFFSET: usize = 10;
pub(crate) const VIEW_FLAGS_OFFSET: usize = 12;
pub(crate) const VIEW_CHILD: u16 = 1;
pub(crate) const VIEW_END: u16 = 2;
pub(crate) const VIEW_CHILD_BYTES: usize = std::mem::size_of::<u64>();
pub(crate) const VIEW_U32_BYTES: usize = std::mem::size_of::<u32>();
pub(crate) const VIEW_U16_BYTES: usize = std::mem::size_of::<u16>();
pub(crate) const VIEW_U64_BYTES: usize = std::mem::size_of::<u64>();
pub(crate) const VIEW_ROOT_NODE_OFFSET: usize = 16;
const VIEW_BLOCK_NODE_OFFSET: usize = 24;
const VIEW_NODE_HEADER_BYTES: usize = 16;
const VIEW_NODE_USED_OFFSET: usize = 4;
const VIEW_ROOT_COLLATION_OFFSET: usize = 4;
const VIEW_ROOT_BLOCK_SIZE_OFFSET: usize = 8;
pub(crate) const VIEW_ROOT_MIN_BYTES: usize = 32;
pub(crate) const COLLATION_QUOTA_ID: u32 = 16;
pub(crate) const COLLATION_SID: u32 = 17;
pub(crate) const COLLATION_U32_SEQUENCE: u32 = 19;
pub(crate) const ATTR_OBJECT_ID: u32 = 0x40;
pub(crate) const OBJECT_ID_BYTES: usize = 16;
pub(crate) const OBJECT_ID_WORDS: usize = OBJECT_ID_BYTES / VIEW_U32_BYTES;
pub(crate) const OBJECT_PAYLOAD_BYTES: usize = 56;
pub(crate) const QUOTA_CONTROL_BYTES: usize = 48;
pub(crate) const QUOTA_CONTROL_REVISION: u32 = 2;
pub(crate) const QUOTA_DEFAULT_ID: u32 = 1;
pub(crate) const FIRST_QUOTA_OWNER: u32 = 0x100;
pub(crate) const QUOTA_FLAGS_OFFSET: usize = 4;
pub(crate) const QUOTA_CHARGE_OFFSET: usize = 8;
pub(crate) const QUOTA_CHANGE_TIME_OFFSET: usize = 16;
pub(crate) const QUOTA_THRESHOLD_OFFSET: usize = 24;
pub(crate) const QUOTA_LIMIT_OFFSET: usize = 32;
pub(crate) const QUOTA_OUT_OF_DATE: u32 = 0x200;
const QUOTA_TRACKING_ENABLED: u32 = 1;
const QUOTA_TRACKING_POLICY: u32 = 0x70;
const QUOTA_DEFAULT_LIMITS: u32 = 1;
const QUOTA_LEGACY_REVISION: u32 = 1;
pub(crate) const SI_LEGACY_BYTES: usize = 48;
pub(crate) const SI_MODERN_BYTES: usize = 72;
pub(crate) const SI_OWNER_OFFSET: usize = 48;
pub(crate) const SI_QUOTA_CHARGE_OFFSET: usize = 56;
/// The last change-journal sequence number, the final field of the modern layout.
pub(crate) const SI_USN_OFFSET: usize = 64;

fn leaf(row: &[u8]) -> io::Result<Vec<u8>> {
    let mut row = row.to_vec();
    if u16_at(&row, VIEW_FLAGS_OFFSET)? & VIEW_CHILD != 0 {
        row.truncate(row.len() - VIEW_CHILD_BYTES);
    }
    let length = row.len() as u16;
    row[VIEW_LENGTH_OFFSET..VIEW_LENGTH_OFFSET + VIEW_U16_BYTES].copy_from_slice(&length.to_le_bytes());
    row[VIEW_FLAGS_OFFSET..VIEW_FLAGS_OFFSET + VIEW_U16_BYTES].fill(0);
    Ok(row)
}

// Data follows the key immediately. Alignment padding belongs at the end.
pub(crate) fn view_entry(key: &[u8], value: &[u8]) -> io::Result<Vec<u8>> {
    let at = VIEW_HEADER_BYTES + key.len();
    let length = (at + value.len() + VIEW_ALIGNMENT - 1) & !(VIEW_ALIGNMENT - 1);
    if length > u16::MAX as usize {
        return Err(reject("view entry is too large"));
    }
    let mut row = vec![0; length];
    row[..VIEW_U16_BYTES].copy_from_slice(&(at as u16).to_le_bytes());
    row[VIEW_DATA_LENGTH_OFFSET..VIEW_DATA_LENGTH_OFFSET + VIEW_U16_BYTES]
        .copy_from_slice(&(value.len() as u16).to_le_bytes());
    row[VIEW_LENGTH_OFFSET..VIEW_LENGTH_OFFSET + VIEW_U16_BYTES].copy_from_slice(&(length as u16).to_le_bytes());
    row[VIEW_KEY_LENGTH_OFFSET..VIEW_KEY_LENGTH_OFFSET + VIEW_U16_BYTES]
        .copy_from_slice(&(key.len() as u16).to_le_bytes());
    row[VIEW_HEADER_BYTES..VIEW_HEADER_BYTES + key.len()].copy_from_slice(key);
    row[at..at + value.len()].copy_from_slice(value);
    Ok(row)
}

#[cfg(test)]
mod quota_sid_tests {
    include!("../tests/recovery/semantic_quota_sid_tests.rs");
}

// STANDARD_INFORMATION records carry the per-file quota charge, once per
// base record regardless of hard-link count or extension count.
fn quota_usage<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<Option<BTreeMap<u32, u64>>> {
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    let mut result = BTreeMap::<u32, u64>::new();
    for number in 0..slots {
        if !bitmap_bit(volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
        if record.base_file_reference()? != 0 {
            continue;
        }
        let family = RepairFamily::load(volume, mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let Some(si) = record.local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])? else {
            return Ok(None);
        };
        let value = si.resident_value()?;
        if value.len() == SI_LEGACY_BYTES {
            continue;
        }
        if value.len() != SI_MODERN_BYTES {
            return Err(reject("quota charge has an unknown standard-information layout"));
        }
        let owner = u32_at(value, SI_OWNER_OFFSET)?;
        let charge = u64_at(value, SI_QUOTA_CHARGE_OFFSET)?;
        if owner == 0 && charge == 0 {
            continue;
        }
        let total = result.entry(owner).or_default();
        *total = total.checked_add(charge).ok_or_else(|| reject("quota charge overflow"))?;
    }
    Ok(Some(result))
}

fn quota_rows<R: ReadAt>(
    volume: &mut Volume<R>,
    record: &MftRecord<'_>,
    name: &[u8],
    collation: u32,
) -> io::Result<(Vec<Vec<u8>>, bool)> {
    let Some(root) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, name)? else {
        return Ok((Vec::new(), true));
    };
    let allocation = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, name)?;
    let bitmap = record.local_attribute(ATTR_BITMAP, name)?;
    let mut rows = Vec::new();
    let read = visit_view_index(volume, root.resident_value()?, allocation, bitmap, 0, collation, &mut |row| {
        rows.push(row.to_vec());
        Ok(())
    });
    let intact = match read {
        Ok(()) => true,
        Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => false,
        Err(error) => return Err(error),
    };
    if intact && allocation.is_none() && bitmap.is_none() {
        return Ok((rows, false));
    }
    let (complete, framed) = match recover_view_rows(volume, root.resident_value()?, allocation, bitmap, collation)
    {
        Ok(rows) => (rows, true),
        Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
            (salvage_view_rows(volume, root.resident_value()?, allocation, bitmap)?, false)
        }
        Err(error) => return Err(error),
    };
    if !intact {
        return Ok((complete, true));
    }
    let mut damaged = !framed || complete.len() != rows.len();
    let mut known = rows.iter().map(|row| leaf(row)).collect::<io::Result<BTreeSet<_>>>()?;
    for row in complete {
        if known.insert(leaf(&row)?) {
            rows.push(row);
            damaged = true;
        }
    }
    Ok((rows, damaged))
}

fn quota_control_header(row: &[u8]) -> io::Result<(u32, &[u8])> {
    if u16_at(row, VIEW_KEY_LENGTH_OFFSET)? as usize != VIEW_U32_BYTES {
        return Err(reject("quota owner key is not a ULONG"));
    }
    let at = u16_at(row, VIEW_DATA_OFFSET)? as usize;
    let size = u16_at(row, VIEW_DATA_LENGTH_OFFSET)? as usize;
    let value = row.get(at..at + size).ok_or_else(|| reject("short quota control"))?;
    if size < QUOTA_CONTROL_BYTES || !matches!(u32_at(value, 0)?, QUOTA_LEGACY_REVISION | QUOTA_CONTROL_REVISION) {
        return Err(reject("quota control version or size is invalid"));
    }
    let id = u32_at(row, VIEW_HEADER_BYTES)?;
    if id == QUOTA_DEFAULT_ID {
        if size != QUOTA_CONTROL_BYTES {
            return Err(reject("quota defaults contain unknown fields"));
        }
    } else if id < FIRST_QUOTA_OWNER {
        return Err(reject("reserved quota owner ID"));
    }
    Ok((id, value))
}

pub(crate) fn quota_control(row: &[u8]) -> io::Result<(u32, &[u8])> {
    let (id, value) = quota_control_header(row)?;
    if id != QUOTA_DEFAULT_ID {
        metadata::quota_sid(&value[QUOTA_CONTROL_BYTES..], true)?;
    }
    Ok((id, value))
}

fn quota_defaults(timestamp: u64) -> Vec<u8> {
    let mut value = vec![0; QUOTA_CONTROL_BYTES];
    value[..VIEW_U32_BYTES].copy_from_slice(&QUOTA_CONTROL_REVISION.to_le_bytes());
    value[QUOTA_FLAGS_OFFSET..QUOTA_FLAGS_OFFSET + VIEW_U32_BYTES]
        .copy_from_slice(&(QUOTA_TRACKING_ENABLED | QUOTA_OUT_OF_DATE).to_le_bytes());
    value[QUOTA_CHANGE_TIME_OFFSET..QUOTA_CHANGE_TIME_OFFSET + VIEW_U64_BYTES]
        .copy_from_slice(&timestamp.to_le_bytes());
    value[QUOTA_THRESHOLD_OFFSET..QUOTA_THRESHOLD_OFFSET + VIEW_U64_BYTES].fill(u8::MAX);
    value[QUOTA_LIMIT_OFFSET..QUOTA_LIMIT_OFFSET + VIEW_U64_BYTES].fill(u8::MAX);
    value
}

pub(crate) fn quota_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    nt4_mount: bool,
) -> io::Result<()> {
    while quota_repair_pass(source, boot, patches, nt4_mount)? {}
    Ok(())
}

fn quota_repair_pass(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    nt4_mount: bool,
) -> io::Result<bool> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let Some(owner) = extend_metadata_file(&mut volume, &mft, "$Quota")? else {
        return Ok(false);
    };
    let family = RepairFamily::load(&mut volume, &mft, owner)?;
    let record = MftRecord::from_decoded(&family.logical)?;
    let q = b"$\0Q\0";
    let o = b"$\0O\0";
    let (q_rows, q_damaged) = quota_rows(&mut volume, &record, q, COLLATION_QUOTA_ID)?;
    let (o_rows, o_damaged) = quota_rows(&mut volume, &record, o, COLLATION_SID)?;
    let mut rescan = q_damaged || o_damaged || !patches.is_empty();
    let mut controls = BTreeMap::<u32, Vec<u8>>::new();
    let mut damaged_policies = BTreeMap::<u32, Vec<u8>>::new();
    for row in &q_rows {
        let Ok((id, value)) = quota_control_header(row) else {
            rescan = true;
            continue;
        };
        let mut value = value.to_vec();
        if id != QUOTA_DEFAULT_ID {
            match metadata::quota_sid(&value[QUOTA_CONTROL_BYTES..], true) {
                Ok(sid) => value.truncate(QUOTA_CONTROL_BYTES + sid.len()),
                Err(_) => {
                    damaged_policies.entry(id).or_insert_with(|| value[..QUOTA_CONTROL_BYTES].to_vec());
                    rescan = true;
                    continue;
                }
            }
        }
        // The first framed control retains its custom limits and timestamps.
        if controls.contains_key(&id) {
            rescan = true;
            continue;
        }
        controls.insert(id, value);
    }
    if let std::collections::btree_map::Entry::Vacant(entry) = controls.entry(QUOTA_DEFAULT_ID) {
        entry.insert(quota_defaults(patches.recovery_created));
        rescan = true;
    }
    let mut lookup = BTreeMap::<Vec<u8>, u32>::new();
    let mut lost = BTreeMap::<u32, Vec<u8>>::new();
    let mut ambiguous = BTreeSet::new();
    for row in &o_rows {
        let size = u16_at(row, VIEW_KEY_LENGTH_OFFSET)? as usize;
        let Ok(sid) = metadata::quota_sid(&row[VIEW_HEADER_BYTES..VIEW_HEADER_BYTES + size], false) else {
            rescan = true;
            continue;
        };
        let at = u16_at(row, VIEW_DATA_OFFSET)? as usize;
        if u16_at(row, VIEW_DATA_LENGTH_OFFSET)? as usize != VIEW_U32_BYTES {
            rescan = true;
            continue;
        }
        let id = u32_at(row, at)?;
        if id < FIRST_QUOTA_OWNER || lookup.contains_key(sid) {
            rescan = true;
            continue;
        }
        lookup.insert(sid.to_vec(), id);
        if !controls.contains_key(&id) {
            if lost.get(&id).is_some_and(|old| old != sid) {
                ambiguous.insert(id);
            } else {
                lost.insert(id, sid.to_vec());
            }
        }
    }
    for (id, sid) in lost {
        if controls.iter().any(|(&owner, value)| owner != QUOTA_DEFAULT_ID && value[QUOTA_CONTROL_BYTES..] == sid) {
            rescan = true;
            continue;
        }
        if ambiguous.contains(&id) {
            rescan = true;
            continue;
        }
        // A surviving lookup establishes the SID, not the destroyed custom limit.
        // Inherit current defaults and leave accounting explicitly out of date.
        let mut value = if let Some(value) = damaged_policies.remove(&id) {
            value
        } else {
            let mut value = controls[&QUOTA_DEFAULT_ID].clone();
            value[QUOTA_FLAGS_OFFSET..QUOTA_FLAGS_OFFSET + VIEW_U32_BYTES]
                .copy_from_slice(&QUOTA_DEFAULT_LIMITS.to_le_bytes());
            value
        };
        value[QUOTA_CHARGE_OFFSET..QUOTA_CHARGE_OFFSET + VIEW_U64_BYTES].fill(0);
        value.extend_from_slice(&sid);
        controls.insert(id, value);
        rescan = true;
    }
    let usage = quota_usage(&mut volume, &mft)?;
    let mut unknown = BTreeSet::new();
    if let Some(usage) = &usage {
        unknown.extend(usage.keys().filter(|id| **id < FIRST_QUOTA_OWNER || !controls.contains_key(id)).copied());
        rescan |= !unknown.is_empty();
        for (&id, value) in &mut controls {
            if id == QUOTA_DEFAULT_ID {
                continue;
            }
            let total = usage.get(&id).copied().unwrap_or(0);
            value[QUOTA_CHARGE_OFFSET..QUOTA_CHARGE_OFFSET + VIEW_U64_BYTES].copy_from_slice(&total.to_le_bytes());
        }
    } else {
        rescan = true;
    }
    let mut authority = BTreeMap::<Vec<u8>, u32>::new();
    for (&id, value) in &controls {
        if id == QUOTA_DEFAULT_ID {
            continue;
        }
        let sid = value[QUOTA_CONTROL_BYTES..].to_vec();
        let preferred = lookup
            .get(&sid)
            .copied()
            .filter(|target| controls.get(target).is_some_and(|v| v[QUOTA_CONTROL_BYTES..] == sid))
            .unwrap_or(id);
        if let std::collections::btree_map::Entry::Vacant(entry) = authority.entry(sid) {
            entry.insert(preferred);
        } else {
            // Preserve both readable policies; the volume rescan resolves accounting.
            rescan = true;
        }
    }
    let wanted_o: Vec<_> =
        authority.iter().map(|(sid, id)| view_entry(sid, &id.to_le_bytes())).collect::<io::Result<_>>()?;
    let original_o: Vec<_> = o_rows.iter().map(|row| leaf(row)).collect::<io::Result<_>>()?;
    let o_dirty = o_damaged || original_o != wanted_o;
    let original_q: Vec<_> = q_rows.iter().map(|row| leaf(row)).collect::<io::Result<_>>()?;
    let mut wanted_q: Vec<_> =
        controls.iter().map(|(id, value)| view_entry(&id.to_le_bytes(), value)).collect::<io::Result<_>>()?;
    rescan |= nt4_mount && u32_at(&controls[&QUOTA_DEFAULT_ID], QUOTA_FLAGS_OFFSET)? & QUOTA_TRACKING_POLICY != 0;
    rescan |= o_dirty || q_damaged || original_q != wanted_q;
    if rescan {
        let value = controls.get_mut(&QUOTA_DEFAULT_ID).unwrap();
        let flags = u32_at(value, QUOTA_FLAGS_OFFSET)? | QUOTA_OUT_OF_DATE;
        value[QUOTA_FLAGS_OFFSET..QUOTA_FLAGS_OFFSET + VIEW_U32_BYTES].copy_from_slice(&flags.to_le_bytes());
        wanted_q[0] = view_entry(&QUOTA_DEFAULT_ID.to_le_bytes(), value)?;
    }
    if q_damaged || original_q != wanted_q {
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        let result = family::install_view(
            &mut volume,
            &mft,
            family,
            q,
            COLLATION_QUOTA_ID,
            &wanted_q,
            &mut space,
            &mut extra,
        );
        drop(volume);
        commit_store(result, extra, source, boot, patches)?;
        return Ok(true);
    }
    if !unknown.is_empty() {
        drop(volume);
        metadata::clear_quota_owners(source, boot, patches, &unknown)?;
        return Ok(true);
    }
    if o_dirty {
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        let result =
            family::install_view(&mut volume, &mft, family, o, COLLATION_SID, &wanted_o, &mut space, &mut extra);
        drop(volume);
        commit_store(result, extra, source, boot, patches)?;
        return Ok(true);
    }
    Ok(false)
}

// Recover an index with damaged topology only when every allocated node is
// intact. This is stricter than derived object-ID recovery: quota controls
// contain policies which cannot be recreated from per-file metadata.
fn recover_view_rows<R: ReadAt>(
    volume: &mut Volume<R>,
    root: &[u8],
    allocation: Option<Attribute<'_>>,
    bitmap: Option<Attribute<'_>>,
    collation: u32,
) -> io::Result<Vec<Vec<u8>>> {
    if root.len() < VIEW_ROOT_MIN_BYTES
        || u32_at(root, 0)? != 0
        || u32_at(root, VIEW_ROOT_COLLATION_OFFSET)? != collation
        || u32_at(root, VIEW_ROOT_BLOCK_SIZE_OFFSET)? != volume.boot.index_block_bytes
    {
        return Err(reject("control index geometry is damaged"));
    }
    let mut rows = Vec::new();
    let mut collect = |bytes: &[u8], head| -> io::Result<()> {
        for (row, _) in view_node_slots(bytes, head)? {
            if let Some(row) = row {
                rows.push(row);
            }
        }
        Ok(())
    };
    collect(root, VIEW_ROOT_NODE_OFFSET)?;
    match (allocation, bitmap) {
        (None, None) => {}
        (Some(allocation), Some(bitmap)) => {
            let bytes = u64::from(volume.boot.index_block_bytes);
            let initialized = allocation.initialized_size()?;
            if initialized % bytes != 0 {
                return Err(reject("control index has a partial allocated page"));
            }
            let pages = initialized / bytes;
            let bitmap_bytes = bitmap.data_size()?;
            if bitmap_bytes < pages.div_ceil(BITMAP_BITS_PER_BYTE) {
                return Err(reject("control index bitmap is truncated"));
            }
            let unit = if bytes < u64::from(volume.boot.cluster_bytes) {
                NTFS_SECTOR_BYTES as u64
            } else {
                u64::from(volume.boot.cluster_bytes)
            };
            let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
            // Allocated pages beyond the readable stream cannot be discarded.
            for byte in 0..bitmap_bytes {
                let bits = bitmap_byte(volume, bitmap, byte, bitmap_bytes, &mut cache)?;
                for bit in 0..BITMAP_BITS_PER_BYTE {
                    if bits & (1 << bit) == 0 {
                        continue;
                    }
                    let page = byte * BITMAP_BITS_PER_BYTE + bit;
                    if page >= pages {
                        return Err(reject("control index allocates an unavailable page"));
                    }
                    let mut raw = vec![0; bytes as usize];
                    volume.read_attribute(allocation, page * bytes, &mut raw)?;
                    ntfs_rs::index::IndexBlock::parse(&mut raw, volume.boot.bytes_per_sector, page * bytes / unit)?;
                    collect(&raw, VIEW_BLOCK_NODE_OFFSET)?;
                }
            }
        }
        _ => return Err(reject("control index allocation/bitmap pair is incomplete")),
    }
    Ok(rows)
}

// Salvage only framed rows in the resident root and bitmap-allocated,
// fixup-valid pages. Never search slack or unallocated pages for controls.
fn salvage_view_rows<R: ReadAt>(
    volume: &mut Volume<R>,
    root: &[u8],
    allocation: Option<Attribute<'_>>,
    bitmap: Option<Attribute<'_>>,
) -> io::Result<Vec<Vec<u8>>> {
    fn node(bytes: &[u8], head: usize, rows: &mut Vec<Vec<u8>>) {
        if bytes.len() < head + VIEW_NODE_HEADER_BYTES {
            return;
        }
        let first = u32_at(bytes, head).unwrap() as usize;
        let used = u32_at(bytes, head + VIEW_NODE_USED_OFFSET).unwrap() as usize;
        if first < VIEW_NODE_HEADER_BYTES
            || first % VIEW_ALIGNMENT != 0
            || used < first
            || used > bytes.len() - head
        {
            return;
        }
        let mut at = head + first;
        let end = head + used;
        while at + VIEW_HEADER_BYTES <= end {
            let size = u16_at(bytes, at + VIEW_LENGTH_OFFSET).unwrap() as usize;
            let flags = u16_at(bytes, at + VIEW_FLAGS_OFFSET).unwrap();
            if size < VIEW_HEADER_BYTES
                || size % VIEW_ALIGNMENT != 0
                || size > end - at
                || flags & !(VIEW_CHILD | VIEW_END) != 0
            {
                break;
            }
            if flags & VIEW_END != 0 {
                break;
            }
            let available = size - if flags & VIEW_CHILD != 0 { VIEW_CHILD_BYTES } else { 0 };
            let data = u16_at(bytes, at).unwrap() as usize;
            let length = u16_at(bytes, at + VIEW_DATA_LENGTH_OFFSET).unwrap() as usize;
            let key_bytes = u16_at(bytes, at + VIEW_KEY_LENGTH_OFFSET).unwrap() as usize;
            if data >= VIEW_HEADER_BYTES + key_bytes && data + length <= available {
                rows.push(bytes[at..at + size].to_vec());
            }
            at += size;
        }
    }
    let mut rows = Vec::new();
    node(root, VIEW_ROOT_NODE_OFFSET, &mut rows);
    if let (Some(allocation), Some(bitmap)) = (allocation, bitmap) {
        let bytes = u64::from(volume.boot.index_block_bytes);
        let unit = if bytes < u64::from(volume.boot.cluster_bytes) {
            NTFS_SECTOR_BYTES as u64
        } else {
            u64::from(volume.boot.cluster_bytes)
        };
        let pages = allocation.initialized_size()? / bytes;
        let bits = bitmap.data_size()?.saturating_mul(BITMAP_BITS_PER_BYTE);
        let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        for page in 0..pages.min(bits) {
            if !bitmap_bit(volume, bitmap, page, bits, &mut cache)? {
                continue;
            }
            let mut raw = vec![0; bytes as usize];
            volume.read_attribute(allocation, page * bytes, &mut raw)?;
            if ntfs_rs::index::IndexBlock::parse(&mut raw, volume.boot.bytes_per_sector, page * bytes / unit)
                .is_ok()
            {
                node(&raw, VIEW_BLOCK_NODE_OFFSET, &mut rows);
            }
        }
    }
    Ok(rows)
}

fn remove_object_claim(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    number: u64,
) -> io::Result<()> {
    loop {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        let result = family.store(
            &mut volume,
            &mft,
            vec![StreamChange::remove(ATTR_OBJECT_ID, &[])],
            &mut space,
            &mut extra,
        );
        drop(volume);
        if commit_store(result, extra, source, boot, patches)? {
            return Ok(());
        }
    }
}

pub(crate) fn object_id_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    mut mode: checker::consistency::IndexCheck,
) -> io::Result<()> {
    while object_id_repair_pass(source, boot, patches, mode)? {
        mode = checker::consistency::IndexCheck::Full;
    }
    Ok(())
}

fn object_id_repair_pass(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    mode: checker::consistency::IndexCheck,
) -> io::Result<bool> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let Some(owner) = extend_metadata_file(&mut volume, &mft, "$ObjId")? else {
        return Ok(false);
    };
    let family = RepairFamily::load(&mut volume, &mft, owner)?;
    let index_record = MftRecord::from_decoded(&family.logical)?;
    let name = b"$\0O\0";
    let mut index_rows = Vec::new();
    let mut index_damaged = false;
    if let Some(root) = index_record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, name)? {
        let allocation = index_record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, name)?;
        let bitmap = index_record.local_attribute(ATTR_BITMAP, name)?;
        if let Err(error) = visit_view_index(
            &mut volume,
            root.resident_value()?,
            allocation,
            bitmap,
            0,
            COLLATION_U32_SEQUENCE,
            &mut |row| {
                index_rows.push(row.to_vec());
                Ok(())
            },
        ) {
            if !matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) {
                return Err(error);
            }
            index_rows = salvage_view_rows(&mut volume, root.resident_value()?, allocation, bitmap)?;
            index_damaged = true;
        }
    } else {
        index_damaged = true;
    }
    let mut preferred = BTreeMap::new();
    let mut keys = BTreeSet::new();
    let mut owners = BTreeSet::new();
    let mut retained = Vec::new();
    for row in index_rows {
        if u16_at(&row, VIEW_KEY_LENGTH_OFFSET)? as usize != OBJECT_ID_BYTES {
            index_damaged = true;
            continue;
        }
        let key: [u32; OBJECT_ID_WORDS] =
            std::array::from_fn(|i| u32_at(&row, VIEW_HEADER_BYTES + i * VIEW_U32_BYTES).unwrap());
        // Index order establishes the retained key and its independent birth fields.
        if !keys.insert(key) || u16_at(&row, VIEW_DATA_LENGTH_OFFSET)? as usize != OBJECT_PAYLOAD_BYTES {
            index_damaged = true;
            continue;
        }
        let reference = u64_at(&row, u16_at(&row, VIEW_DATA_OFFSET)? as usize)?;
        let number = ntfs_rs::mft::reference_number(reference);
        if !owners.insert(number) {
            index_damaged = true;
            continue;
        }
        preferred.insert(key, number);
        retained.push(row);
    }
    let index_rows = retained;
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = data.initialized_size()? / u64::from(boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut objects = BTreeMap::<[u32; OBJECT_ID_WORDS], Vec<u8>>::new();
    let mut losers = BTreeSet::new();

    for number in 0..slots {
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(&mft, number, &mut raw)?;
        let base = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        if base.base_file_reference()? != 0 {
            continue;
        }
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let Some(attr) = record.local_attribute(ATTR_OBJECT_ID, &[])? else {
            continue;
        };
        let value = metadata::object_id_value(attr)
            .map_err(|_| reject("object-ID attribute has no trustworthy identity"))?;
        let key = std::array::from_fn(|i| u32_at(value, i * VIEW_U32_BYTES).unwrap());
        let mut payload = family.reference.to_le_bytes().to_vec();
        payload.resize(OBJECT_PAYLOAD_BYTES, 0);
        let row = view_entry(&value[..OBJECT_ID_BYTES], &payload)?;
        if let Some(previous) = objects.get(&key) {
            let at = u16_at(previous, VIEW_DATA_OFFSET)? as usize;
            let old = u64_at(previous, at)?;
            let loser = if preferred.get(&key) == Some(&number) { old } else { family.reference };
            // The indexed slot wins even when its generation needs correction.
            losers.insert(ntfs_rs::mft::reference_number(loser));
            if loser == family.reference {
                continue;
            }
        }
        objects.insert(key, row);
    }
    if !losers.is_empty() {
        drop(volume);
        for number in losers {
            remove_object_claim(source, boot, patches, number)?;
        }
        return Ok(true);
    }
    if mode == checker::consistency::IndexCheck::Quick && !index_damaged {
        return Ok(false);
    }
    let mut dirty = index_damaged;
    let mut seen = BTreeSet::new();
    let mut original_order = Vec::new();
    for row in &index_rows {
        let key: [u32; OBJECT_ID_WORDS] =
            std::array::from_fn(|i| u32_at(row, VIEW_HEADER_BYTES + i * VIEW_U32_BYTES).unwrap());
        seen.insert(key);
        original_order.push(key);
        if let Some(expected) = objects.get_mut(&key) {
            let at = u16_at(row, VIEW_DATA_OFFSET)? as usize;
            let expected_at = u16_at(expected, VIEW_DATA_OFFSET)? as usize;
            if ntfs_rs::mft::reference_number(u64_at(row, at)?)
                != ntfs_rs::mft::reference_number(u64_at(expected, expected_at)?)
            {
                dirty = true;
                continue;
            }
            let mut kept = leaf(row)?;
            if row[at..at + VIEW_U64_BYTES] != expected[expected_at..expected_at + VIEW_U64_BYTES] {
                kept[at..at + VIEW_U64_BYTES].copy_from_slice(&expected[expected_at..expected_at + VIEW_U64_BYTES]);
                dirty = true;
            }
            *expected = kept;
        } else {
            // A derived lookup does not establish a missing primary attribute.
            dirty = true;
        }
    }
    if seen.len() != objects.len() || original_order.windows(2).any(|w| w[0] >= w[1]) {
        dirty = true;
    }
    if !dirty {
        return Ok(false);
    }
    let rows: Vec<_> = objects.into_values().collect();
    let mut space = RepairSpace::new(&mut volume, &mft)?;
    let mut extra = RepairPlan::new(patches.length)?;
    let result = family::install_view(
        &mut volume,
        &mft,
        family,
        name,
        COLLATION_U32_SEQUENCE,
        &rows,
        &mut space,
        &mut extra,
    );
    drop(volume);
    Ok(!commit_store(result, extra, source, boot, patches)?)
}
