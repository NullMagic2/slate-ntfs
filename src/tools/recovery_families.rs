//! Module: slate_ntfs_tools::recovery_io::families
//! Purpose: Reconcile NTFS attribute-list families and retire empty extensions.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that builds external family inventories and
//!     regenerates attribute lists through the shared RepairPlan and allocator.

use super::*;

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct FamilyKey {
    pub(crate) kind: u32,
    pub(crate) name: Vec<u8>,
    pub(crate) vcn: u64,
    pub(crate) reference: u64,
    pub(crate) id: u16,
}

impl FamilyKey {
    fn from_list_entry(entry: &ntfs_rs::attrlist::ListEntry<'_>) -> Self {
        Self {
            kind: entry.kind,
            name: entry.name_utf16le.to_vec(),
            vcn: entry.first_vcn,
            reference: entry.file_reference,
            id: entry.attribute_id,
        }
    }
}

pub(crate) fn family_key_order(a: &FamilyKey, b: &FamilyKey) -> std::cmp::Ordering {
    a.kind
        .cmp(&b.kind)
        .then_with(|| ntfs_rs::bytes::units(&a.name).cmp(ntfs_rs::bytes::units(&b.name)))
        .then_with(|| a.vcn.cmp(&b.vcn))
        .then_with(|| a.reference.cmp(&b.reference))
        .then_with(|| a.id.cmp(&b.id))
}

pub(super) fn read_family_key(spool: &std::sync::Mutex<File>, row: &[u64; 4]) -> io::Result<FamilyKey> {
    let n = row[2] as usize;
    if !(20..=532).contains(&n) {
        return Err(reject("invalid family key length"));
    }
    let mut bytes = vec![0; n];
    let mut file = spool.lock().map_err(|_| reject("family key spool poisoned"))?;
    file.seek(SeekFrom::Start(row[1]))?;
    file.read_exact(&mut bytes)?;
    let name_len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    if name_len % 2 != 0 || name_len + 20 != n {
        return Err(reject("invalid family key name"));
    }
    let tail = 2 + name_len;
    Ok(FamilyKey {
        kind: u32::try_from(row[0]).map_err(|_| reject("invalid family kind"))?,
        name: bytes[2..tail].to_vec(),
        vcn: u64::from_le_bytes(bytes[tail..tail + 8].try_into().unwrap()),
        reference: u64::from_le_bytes(bytes[tail + 8..tail + 16].try_into().unwrap()),
        id: u16::from_le_bytes(bytes[tail + 16..tail + 18].try_into().unwrap()),
    })
}

pub(crate) struct FamilyKeys {
    rows: File,
    spool: std::sync::Arc<std::sync::Mutex<File>>,
    previous: Option<FamilyKey>,
}
impl FamilyKeys {
    pub(crate) fn rewind(&mut self) -> io::Result<()> {
        self.rows.seek(SeekFrom::Start(0))?;
        self.previous = None;
        Ok(())
    }
    pub(crate) fn next(&mut self) -> io::Result<Option<FamilyKey>> {
        checker::consistency::inventory_next(&mut self.rows)?.map(|row| read_family_key(&self.spool, &row)).transpose()
    }
    pub(crate) fn next_unique(&mut self) -> io::Result<Option<FamilyKey>> {
        while let Some(key) = self.next()? {
            if self.previous.as_ref() == Some(&key) {
                continue;
            }
            self.previous = Some(key.clone());
            return Ok(Some(key));
        }
        Ok(None)
    }
    pub(crate) fn contains(&mut self, key: &FamilyKey) -> io::Result<bool> {
        let saved = self.rows.stream_position()?;
        let (mut low, mut high) = (0, self.rows.metadata()?.len() / 32);
        while low < high {
            let mid = low + (high - low) / 2;
            self.rows.seek(SeekFrom::Start(mid * 32))?;
            let row = checker::consistency::inventory_next(&mut self.rows)?
                .ok_or_else(|| reject("short family key inventory"))?;
            match family_key_order(&read_family_key(&self.spool, &row)?, key) {
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Equal => {
                    self.rows.seek(SeekFrom::Start(saved))?;
                    return Ok(true);
                }
                std::cmp::Ordering::Greater => high = mid,
            }
        }
        self.rows.seek(SeekFrom::Start(saved))?;
        Ok(false)
    }
}

pub(crate) struct FamilyKeysBuilder {
    rows: checker::consistency::DiskInventory,
    spool: std::sync::Arc<std::sync::Mutex<File>>,
}
impl FamilyKeysBuilder {
    pub(crate) fn new() -> io::Result<Self> {
        let spool = std::sync::Arc::new(std::sync::Mutex::new(checker::consistency::scratch_file()?));
        let lookup = spool.clone();
        let rows = checker::consistency::DiskInventory::ordered(move |a, b| {
            if a[0] != b[0] {
                return Ok(a[0].cmp(&b[0]));
            }
            Ok(family_key_order(&read_family_key(&lookup, a)?, &read_family_key(&lookup, b)?))
        });
        Ok(Self { rows, spool })
    }
    pub(crate) fn push(&mut self, key: FamilyKey) -> io::Result<()> {
        if key.name.len() > 510 || key.name.len() % 2 != 0 {
            return Err(reject("invalid family key name"));
        }
        let mut file = self.spool.lock().map_err(|_| reject("family key spool poisoned"))?;
        let offset = file.seek(SeekFrom::End(0))?;
        file.write_all(&(key.name.len() as u16).to_le_bytes())?;
        file.write_all(&key.name)?;
        file.write_all(&key.vcn.to_le_bytes())?;
        file.write_all(&key.reference.to_le_bytes())?;
        file.write_all(&key.id.to_le_bytes())?;
        drop(file);
        self.rows.push([u64::from(key.kind), offset, (key.name.len() + 20) as u64, 0])
    }
    pub(crate) fn finish(self) -> io::Result<FamilyKeys> {
        Ok(FamilyKeys { rows: self.rows.finish()?, spool: self.spool, previous: None })
    }
}

// Retire only an authenticated empty extension. Its caller still publishes the
// protected record against the original preimage through the existing plan.
pub(super) fn retire_empty_extension<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    reference: u64,
    before: &[u8],
    after: &mut [u8],
    extra: &mut RepairPlan,
    preserve_identity: bool,
) -> io::Result<()> {
    let record = MftRecord::from_decoded(after)?;
    if record.flags()? & 1 == 0
        || u64::from(record.sequence_number()?) != reference >> 48
        || record.attributes().next().is_some()
    {
        return Err(reject("extension retirement requires an intact empty current record"));
    }
    retire_record(volume, mft, ntfs_rs::mft::reference_number(reference), before, after, extra, preserve_identity)
}

// An empty extension whose base is absent or reused belongs to no family, so no
// family phase reaches it. It holds no payload; free it while keeping its identity.
pub(super) fn dead_base_extension_repairs(source: &Path, boot: BootSector, patches: &mut RepairPlan) -> io::Result<()> {
    use ntfs_rs::mft::record_layout;
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = data.initialized_size()? / u64::from(boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut extra = RepairPlan::new(patches.length)?;
    for number in ntfs_rs::mft_growth::FIRST_USER_RECORD..slots {
        crate::cancellation::checkpoint()?;
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(&mft, number, &mut raw)?;
        let before = raw.clone();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let base = record.base_file_reference()?;
        if base == record_layout::NO_BASE_REFERENCE
            || record.flags()? & record_layout::IN_USE == 0
            || record.attributes().next().is_some()
        {
            continue;
        }
        let reference = number | (u64::from(record.sequence_number()?) << 48);
        if family_reference_live(&mut volume, &mft, base, slots, bitmap, &mut bits)? {
            continue;
        }
        retire_empty_extension(&mut volume, &mft, reference, &before, &mut raw, &mut extra, true)?;
        ntfs_rs::record_edit::validate(&raw)?;
        protect_mft_record(&mut raw, boot.bytes_per_sector)?;
        repair_record_patch(&mut volume, data, number, &before, &raw, &mut extra)?;
    }
    drop(volume);
    compose_plan(patches, extra)
}

/// Free one MFT record: clear its bitmap bit and its in-use flag. Unless its
/// identity is preserved, the sequence number advances so stale references
/// cannot match and the record no longer names a base.
pub(super) fn retire_record<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    number: u64,
    before: &[u8],
    after: &mut [u8],
    extra: &mut RepairPlan,
    preserve_identity: bool,
) -> io::Result<()> {
    use ntfs_rs::mft::record_layout;
    repair_record_bit(volume, mft, number, false, extra)?;
    if !preserve_identity {
        ntfs_rs::record_edit::p16(after, record_layout::SEQUENCE_OFFSET, ntfs_rs::mft::next_sequence(before)?)?;
        ntfs_rs::record_edit::p64(after, record_layout::BASE_REFERENCE_OFFSET, 0)?;
    }
    let flags = ntfs_rs::bytes::u16_at(after, record_layout::FLAGS_OFFSET)?;
    ntfs_rs::record_edit::p16(after, record_layout::FLAGS_OFFSET, flags & !record_layout::IN_USE).map_err(invalid)
}

// An index-only record has no independent file identity or critical payload.
// Header ownership may be recovered only through a qualified directory claim.
pub(super) fn index_only_extension(record: &MftRecord<'_>, reference: u64) -> io::Result<bool> {
    if (reference_number(reference)) < 24 || record.flags()? & 1 == 0 || record.link_count()? != 0 {
        return Ok(false);
    }
    let mut count = 0;
    for attribute in record.attributes() {
        let attribute = attribute?;
        if !matches!(attribute.kind, 0x90 | 0xa0 | 0xb0) || attribute.name_utf16le()? != b"$\0I\x003\x000\0" {
            return Ok(false);
        }
        count += 1;
    }
    Ok(count != 0)
}

// Unreadable allocated records retain authority. Only absence or a different
// decoded generation proves that an old back-reference no longer names a base.
pub(super) fn family_reference_live<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    reference: u64,
    slots: u64,
    bitmap: Attribute<'_>,
    bits: &mut (u64, [u8; 8192]),
) -> io::Result<bool> {
    let number = reference_number(reference);
    if reference_sequence(reference) == 0 || number >= slots || !bitmap_bit(volume, bitmap, number, slots, bits)? {
        return Ok(false);
    }
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    volume.read_mft_record(mft, number, &mut raw)?;
    let record = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
    Ok(u64::from(record.sequence_number()?) == reference >> 48)
}

// The allocated base generation, directory flag and one intact local standard
// information value establish identity without inventing a missing pathname.
pub(super) fn directory_base_authority(record: &MftRecord<'_>, reference: u64) -> io::Result<bool> {
    if reference_sequence(reference) == 0
        || record.flags()? & 3 != 3
        || record.base_file_reference()? != 0
        || u64::from(record.sequence_number()?) != reference >> 48
        || record.physical_record_number()?.is_some_and(|number| number != (reference_number(reference)))
    {
        return Ok(false);
    }
    let mut standard = 0;
    for attribute in record.attributes() {
        let attribute = attribute?;
        if attribute.kind == 0x10 {
            if attribute.nonresident || !attribute.name_utf16le()?.is_empty() || attribute.resident_value()?.len() < 48
            {
                return Ok(false);
            }
            standard += 1;
        }
    }
    Ok(standard == 1)
}

// Root framing, geometry and full parent identities establish a usable local
// derivation target; allocation pages need not be trusted to replace membership.
pub(super) fn directory_root_authority(value: &[u8], reference: u64, boot: ntfs_rs::boot::BootSector) -> io::Result<bool> {
    let index = match ntfs_rs::index::IndexRoot::parse(value) {
        Ok(index) => index,
        Err(_) => return Ok(false),
    };
    if index.index_block_bytes() != boot.index_block_bytes || index.vcn_unit_bytes(boot.cluster_bytes).is_err() {
        return Ok(false);
    }
    let mut offset = index.first_entry_offset();
    loop {
        let slot = match index.slot_at(offset) {
            Ok(slot) => slot,
            Err(_) => return Ok(false),
        };
        if slot.child_vcn.is_some() != index.has_children() {
            return Ok(false);
        }
        if let Some(entry) = slot.entry {
            if !metadata::filename_value_valid(entry.file_name_value) || u64_at(entry.file_name_value, 0)? != reference
            {
                return Ok(false);
            }
        } else {
            return Ok(true);
        }
        offset = slot.next_offset;
    }
}

pub(super) fn directory_family_authority<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    record: &MftRecord<'_>,
    reference: u64,
    bytes: &[u8],
    slots: u64,
    bitmap: Attribute<'_>,
    bits: &mut (u64, [u8; 8192]),
    raw: &mut [u8],
) -> io::Result<bool> {
    if !directory_base_authority(record, reference)? {
        return Ok(false);
    }
    let mut selected = None;
    for attribute in record.attributes() {
        let attribute = attribute?;
        if attribute.kind != 0x90
            || attribute.name_utf16le()? != b"$\0I\x003\x000\0"
            || attribute.nonresident
            || !attribute
                .resident_value()
                .ok()
                .map(|value| directory_root_authority(value, reference, volume.boot))
                .transpose()?
                .unwrap_or(false)
        {
            continue;
        }
        let key = FamilyKey { kind: 0x90, name: b"$\0I\x003\x000\0".to_vec(), vcn: 0, reference, id: attribute.id };
        if selected.as_ref().is_some_and(|previous| previous != &key) {
            return Ok(false);
        }
        selected = Some(key);
    }
    // Local and extension roots share one authority decision. Every original
    // row must be framed before it can prove the absence of a second root.
    for entry in ntfs_rs::attrlist::AttributeList::new(bytes) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => return Ok(false),
        };
        if entry.kind != 0x90 || entry.name_utf16le != b"$\0I\x003\x000\0" || entry.first_vcn != 0 {
            continue;
        }
        let key = FamilyKey::from_list_entry(&entry);
        if !derived_family_key_valid(volume, mft, &key, reference, false, slots, bitmap, bits, raw)? {
            continue;
        }
        let member = MftRecord::from_decoded(raw)?;
        for attribute in member.attributes() {
            let attribute = attribute?;
            if attribute.kind != key.kind || attribute.id != key.id || attribute.name_utf16le()? != key.name {
                continue;
            }
            if attribute.nonresident
                || !attribute
                    .resident_value()
                    .ok()
                    .map(|value| directory_root_authority(value, reference, volume.boot))
                    .transpose()?
                    .unwrap_or(false)
            {
                continue;
            }
            if selected.as_ref().is_some_and(|previous| previous != &key) {
                return Ok(false);
            }
            selected = Some(key.clone());
        }
    }
    Ok(selected.is_some())
}

// Generation-bearing physical identity and exact attribute coordinates must
// agree before a derived row can contribute directory-family ownership.
pub(super) fn derived_family_key_valid<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    key: &FamilyKey,
    base: u64,
    directory_authority: bool,
    slots: u64,
    bitmap: Attribute<'_>,
    bits: &mut (u64, [u8; 8192]),
    raw: &mut [u8],
) -> io::Result<bool> {
    let member = reference_number(key.reference);
    if member >= slots || reference_sequence(key.reference) == 0 || !bitmap_bit(volume, bitmap, member, slots, bits)? {
        return Ok(false);
    }
    volume.read_mft_record(mft, member, raw)?;
    let physical = MftRecord::parse(raw, volume.boot.bytes_per_sector)?;
    let expected_parent = if key.reference == base { 0 } else { base };
    if physical.flags()? & 1 == 0
        || physical.physical_record_number()?.is_some_and(|n| n != member)
        || u64::from(physical.sequence_number()?) != key.reference >> 48
    {
        return Ok(false);
    }
    let parent = physical.base_file_reference()?;
    if parent != expected_parent
        && (!directory_authority
            || key.reference == base
            || !index_only_extension(&physical, key.reference)?
            || family_reference_live(volume, mft, parent, slots, bitmap, bits)?)
    {
        return Ok(false);
    }
    let mut matches = 0;
    for attribute in physical.attributes() {
        let attribute = attribute?;
        let vcn = if attribute.nonresident { attribute.first_vcn()? } else { 0 };
        if attribute.kind == key.kind
            && attribute.id == key.id
            && attribute.name_utf16le()? == key.name
            && vcn == key.vcn
        {
            matches += 1;
        }
    }
    if matches > 1 {
        return Err(reject("derived index list has competing attribute owners"));
    }
    Ok(matches == 1)
}

// A damaged derived length has one boundary only when its known name and zero
// padding end at a fully framed suffix whose keys still match physical owners.
// The suffix proof includes critical streams; a later damaged row stays strict.
pub(super) fn derived_list_boundary<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    bytes: &[u8],
    offset: usize,
    base: u64,
    slots: u64,
    bitmap: Attribute<'_>,
    bits: &mut (u64, [u8; 8192]),
    raw: &mut [u8],
) -> io::Result<Option<usize>> {
    let header = bytes.get(offset..offset + 26).ok_or_else(|| reject("truncated family list header"))?;
    let kind = u32_at(header, 0)?;
    if !matches!(kind, 0x90 | 0xa0 | 0xb0) || header[6] != 4 || header[7] < 26 || header[7] % 2 != 0 {
        return Ok(None);
    }
    let name_start = offset + usize::from(header[7]);
    let name_end = name_start + 8;
    if bytes.get(name_start..name_end) != Some(b"$\0I\x003\x000\0".as_slice()) {
        return Ok(None);
    }
    let key = FamilyKey {
        kind,
        name: b"$\0I\x003\x000\0".to_vec(),
        vcn: u64_at(header, 8)?,
        reference: u64_at(header, 16)?,
        id: ntfs_rs::bytes::u16_at(header, 24)?,
    };
    if !derived_family_key_valid(volume, mft, &key, base, false, slots, bitmap, bits, raw)? {
        return Ok(None);
    }
    // A framed row cannot start inside zero padding. The first nonzero byte
    // identifies its aligned start; an all-zero remainder ends at the list end.
    let next = match bytes[name_end..].iter().position(|byte| *byte != 0) {
        Some(nonzero) => (name_end + nonzero) & !7,
        None => bytes.len(),
    };
    let minimum_boundary = (name_end + 7) & !7;
    if next < minimum_boundary
        || next % 8 != 0
        || next - offset > u16::MAX as usize
        || bytes[name_end..next].iter().any(|byte| *byte != 0)
    {
        return Ok(None);
    }
    for entry in ntfs_rs::attrlist::AttributeList::new(&bytes[next..]) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => return Ok(None),
        };
        if entry.kind == ATTR_ATTRIBUTE_LIST || reference_sequence(entry.file_reference) == 0 {
            return Ok(None);
        }
        let key = FamilyKey::from_list_entry(&entry);
        if !derived_family_key_valid(volume, mft, &key, base, false, slots, bitmap, bits, raw)? {
            return Ok(None);
        }
    }
    Ok(Some(next))
}

// Reconstruct list bytes from a qualified key. Physical attribute contents and
// IDs remain untouched; only the derived membership descriptor is republished.
pub(super) fn family_key_bytes(key: &FamilyKey) -> io::Result<Vec<u8>> {
    if key.name.len() > 510 || key.name.len() % 2 != 0 {
        return Err(reject("invalid reconstructed family name"));
    }
    let descriptor = ntfs_rs::attrlist::ListEntry {
        kind: key.kind,
        first_vcn: key.vcn,
        file_reference: key.reference,
        attribute_id: key.id,
        name_utf16le: &key.name,
    };
    let mut entry = vec![0; descriptor.encoded_len()?];
    descriptor.encode(&mut entry)?;
    Ok(entry)
}

// Intact attribute coordinates and physical generations establish membership.
// Unique directory authority can restore index-only headers; competing live
// payload owners and missing critical attribute contents remain protected.
pub(super) fn family_repairs(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    progress: &mut dyn FnMut(RepairProgress),
    rebuilt_directories: bool,
) -> io::Result<()> {
    // A retry removes unusable derived attributes; it never adds an index.
    // Rebuild the ownership catalogs before allocating or following their runs.
    let mut cleared = checker::consistency::DiskInventory::new();
    while family_repairs_pass(source, boot, patches, progress, rebuilt_directories, &mut cleared)? {}
    // Preserve only the proven directory identities whose indexes were cleared.
    // The empty roots are private placeholders for the complete FN rebuild.
    let mut cleared = cleared.finish()?;
    let mut previous = None;
    while let Some([reference, _, _, _]) = checker::consistency::inventory_next(&mut cleared)? {
        if previous == Some(reference) {
            continue;
        }
        previous = Some(reference);
        let number = reference_number(reference);
        loop {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            if family.reference != reference || !directory_base_authority(&record, reference)? {
                return Err(reject("cleared directory identity changed"));
            }
            if record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, ntfs_rs::index_tree::I30)?.is_some() {
                break;
            }
            let (root, _, _) = rebuilt_index(
                boot,
                checker::consistency::scratch_file()?,
                0,
                0,
                boot.record_bytes as usize,
                ntfs_rs::mft::ATTR_FILE_NAME,
                ntfs_rs::index::COLLATION_FILENAME,
            )?;
            let change = StreamChange::resident(ntfs_rs::mft::ATTR_INDEX_ROOT, ntfs_rs::index_tree::I30, &root)?;
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            let mut extra = RepairPlan::new(patches.length)?;
            let result = family.store(&mut volume, &mft, vec![change], &mut space, &mut extra);
            drop(volume);
            if commit_store(result, extra, source, boot, patches)? {
                break;
            }
        }
    }
    Ok(())
}

pub(super) fn family_repairs_pass(
    source: &Path,
    boot: ntfs_rs::boot::BootSector,
    patches: &mut RepairPlan,
    progress: &mut dyn FnMut(RepairProgress),
    rebuilt_directories: bool,
    cleared: &mut checker::consistency::DiskInventory,
) -> io::Result<bool> {
    use ntfs_rs::attrlist::AttributeList;
    use ntfs_rs::record_edit as edit;
    // Physical list offsets fit a record. The high bit records derived rows
    // removed from the retained list without changing its original preimage.
    const REMOVED_INDEX_ROWS: u64 = 1 << 63;
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = data.initialized_size()? / u64::from(boot.record_bytes);
    let mut bits = (u64::MAX, [0; 8192]);
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut member_raw = vec![0; boot.record_bytes as usize];
    let mut families = checker::consistency::DiskInventory::new();
    let mut owners = checker::consistency::DiskInventory::new();
    let mut children = checker::consistency::DiskInventory::new();
    let mut directory_bases = checker::consistency::DiskInventory::new();
    let mut physical_roots = checker::consistency::DiskInventory::new();
    let mut physical_members = checker::consistency::DiskInventory::new();
    let mut names_complete = true;
    let mut lists = checker::consistency::scratch_file()?;
    for number in 0..slots {
        checker::consistency::scan_progress(progress, Phase::Families, boot, number, slots);
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(&mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let reference = number | (u64::from(record.sequence_number()?) << 48);
        let parent = record.base_file_reference()?;
        let weak_owner = index_only_extension(&record, reference)?
            && (parent == 0 || !family_reference_live(&mut volume, &mft, parent, slots, bitmap, &mut bits)?);
        if parent != 0 {
            children.push([parent, reference, 0, 0])?;
            owners.push([reference, parent, u64::from(weak_owner), 0])?;
        }
        let strong_directory = directory_base_authority(&record, reference)?;
        if strong_directory {
            directory_bases.push([reference, 0, 0, 0])?;
        }
        let owner = if parent == 0 { reference } else { parent };
        let mut has_index = false;
        let mut list = None;
        for attr in record.attributes() {
            let attr = attr?;
            if matches!(attr.kind, 0x90 | 0xa0 | 0xb0) && attr.name_utf16le()? == b"$\0I\x003\x000\0" {
                has_index = true;
                if attr.kind == ntfs_rs::mft::ATTR_INDEX_ROOT {
                    let usable = !attr.nonresident
                        && record.flags()? & ntfs_rs::mft::record_layout::IN_USE != 0
                        && record.physical_record_number()?.is_none_or(|physical| physical == number)
                        && match attr.resident_value() {
                            Ok(value) => directory_root_authority(value, owner, boot)?,
                            Err(_) => false,
                        };
                    physical_roots.push([owner, reference, u64::from(attr.id), u64::from(usable)])?;
                }
            }
            if attr.kind == ntfs_rs::mft::ATTR_FILE_NAME && !attr.nonresident {
                names_complete &=
                    attr.resident_value().is_ok_and(|v| ntfs_rs::filename::FileNameValue::parse(v).is_ok());
            }
            if attr.kind == ATTR_ATTRIBUTE_LIST && list.replace(attr).is_some() {
                return Err(reject("duplicate family list"));
            }
        }
        physical_members.push([owner, reference, u64::from(has_index), 0])?;
        let Some(list) = list else {
            if parent == 0 {
                families.push([reference, 0, 0, u64::MAX])?;
                owners.push([reference, reference, u64::from(weak_owner), 0])?;
            }
            continue;
        };
        if record.base_file_reference()? != 0 || list.flags()? != 0 || !list.name_utf16le()?.is_empty() {
            return Err(reject("invalid family list authority"));
        }
        let size = list.data_size()? as usize;
        let list_flags = (list.record_offset() as u64) * 2 + u64::from(list.nonresident);
        if size == 0 || size as u64 > patches.length {
            return Err(reject("invalid family list size"));
        }
        let backing = checker::consistency::scratch_file()?;
        backing.set_len(size as u64)?;
        let mut bytes = unsafe { memmap2::MmapMut::map_mut(&backing)? };
        for at in (0..size).step_by(1024 * 1024) {
            let end = at.saturating_add(1024 * 1024).min(size);
            volume.read_attribute(list, at as u64, &mut bytes[at..end])?;
        }
        let directory_authority = directory_family_authority(
            &mut volume,
            &mft,
            &record,
            reference,
            &bytes,
            slots,
            bitmap,
            &mut bits,
            &mut member_raw,
        )?;
        let offset = lists.stream_position()?;
        let mut retained_size = 0_u64;
        let mut entry_offset = 0;
        let mut removed_index_rows = false;
        while entry_offset < bytes.len() {
            let header =
                bytes.get(entry_offset..entry_offset + 26).ok_or_else(|| reject("truncated family list header"))?;
            let declared = usize::from(ntfs_rs::bytes::u16_at(header, 4)?);
            let mut framed = declared >= 32 && declared % 8 == 0 && declared <= bytes.len() - entry_offset;
            let raw_kind = u32_at(header, 0)?;
            if framed
                && matches!(raw_kind, 0x90 | 0xa0 | 0xb0)
                && header[6] == 4
                && header[7] >= 26
                && header[7] % 2 == 0
            {
                let name_start = entry_offset + usize::from(header[7]);
                let name_end = name_start + 8;
                if bytes.get(name_start..name_end) == Some(b"$\0I\x003\x000\0".as_slice()) {
                    // A shortened row cannot contain its known physical name.
                    // Otherwise retain valid framing, including arbitrary padding;
                    // the physical-key merge restores omitted strong members.
                    framed = name_end <= entry_offset + declared;
                    if framed && AttributeList::new(&bytes[entry_offset + declared..]).any(|entry| entry.is_err()) {
                        // An overlong derived row can consume the next header.
                        // Retry its boundary only against qualified physical keys.
                        framed = false;
                    }
                }
            }
            let next_offset = if framed {
                entry_offset + declared
            } else if (directory_authority || strong_directory)
                && matches!(raw_kind, 0x90 | 0xa0 | 0xb0)
                && bytes.len() - entry_offset == 40
            {
                // The retained single-row case needs no following boundary.
                // Its full physical key is still checked before reconstruction.
                bytes.len()
            } else if directory_authority || strong_directory {
                derived_list_boundary(
                    &mut volume,
                    &mft,
                    &bytes,
                    entry_offset,
                    reference,
                    slots,
                    bitmap,
                    &mut bits,
                    &mut member_raw,
                )?
                .ok_or_else(|| reject("family list boundaries cannot establish membership"))?
            } else {
                return Err(reject("family list boundaries cannot establish membership"));
            };
            let parsed = if framed {
                AttributeList::new(&bytes[entry_offset..next_offset])
                    .next()
                    .ok_or_else(|| reject("empty family list row"))?
            } else {
                Err(ntfs_rs::Error::InvalidAttributeList)
            };
            let (key, reconstructed) = match parsed {
                Ok(entry) => (
                    FamilyKey {
                        kind: entry.kind,
                        name: entry.name_utf16le.to_vec(),
                        vcn: entry.first_vcn,
                        reference: entry.file_reference,
                        id: entry.attribute_id,
                    },
                    false,
                ),
                Err(_) if (directory_authority || strong_directory) && matches!(raw_kind, 0x90 | 0xa0 | 0xb0) => {
                    let key = FamilyKey {
                        kind: raw_kind,
                        name: b"$\0I\x003\x000\0".to_vec(),
                        vcn: u64_at(header, 8)?,
                        reference: u64_at(header, 16)?,
                        id: ntfs_rs::bytes::u16_at(header, 24)?,
                    };
                    if !derived_family_key_valid(
                        &mut volume,
                        &mft,
                        &key,
                        reference,
                        directory_authority,
                        slots,
                        bitmap,
                        &mut bits,
                        &mut member_raw,
                    )? {
                        return Err(reject("malformed index list row lacks physical authority"));
                    }
                    (key, true)
                }
                Err(error) => return Err(invalid(error)),
            };
            let derived_index = matches!(key.kind, 0x90 | 0xa0 | 0xb0) && key.name == b"$\0I\x003\x000\0";
            if key.kind == ATTR_ATTRIBUTE_LIST || (!derived_index && reference_sequence(key.reference) == 0) {
                return Err(reject("ambiguous family list entry"));
            }
            if derived_index
                && !derived_family_key_valid(
                    &mut volume,
                    &mft,
                    &key,
                    reference,
                    directory_authority,
                    slots,
                    bitmap,
                    &mut bits,
                    &mut member_raw,
                )?
            {
                removed_index_rows = true;
                entry_offset = next_offset;
                continue;
            }
            owners.push([key.reference, reference, 0, 0])?;
            if reconstructed {
                let row = family_key_bytes(&key)?;
                lists.write_all(&row)?;
                retained_size += row.len() as u64;
                removed_index_rows = true;
            } else {
                lists.write_all(&bytes[entry_offset..next_offset])?;
                retained_size += (next_offset - entry_offset) as u64;
            }
            entry_offset = next_offset;
        }
        owners.push([reference, reference, 0, 0])?;
        families.push([
            reference,
            offset,
            retained_size,
            list_flags | if removed_index_rows { REMOVED_INDEX_ROWS } else { 0 },
        ])?;
    }
    progress(RepairProgress::new(
        Phase::Families,
        slots * u64::from(boot.record_bytes) / 512,
        slots * u64::from(boot.record_bytes) / 512,
    ));
    let mut physical_roots = physical_roots.finish()?;
    let mut directory_bases = directory_bases.finish()?;
    let mut invalid_roots = checker::consistency::DiskInventory::new();
    let mut root = checker::consistency::inventory_next(&mut physical_roots)?;
    while let Some([reference, _, _, _]) = checker::consistency::inventory_next(&mut directory_bases)? {
        while root.is_some_and(|row| row[0] < reference) {
            root = checker::consistency::inventory_next(&mut physical_roots)?;
        }
        let mut count = 0_u64;
        let mut usable = 0_u64;
        while let Some(row) = root.filter(|row| row[0] == reference) {
            count += 1;
            usable += row[3];
            root = checker::consistency::inventory_next(&mut physical_roots)?;
        }
        // Several roots in one genuine family are derived ambiguity. Critical
        // keys are checked before discarding and rebuilding these descriptors.
        if count != 1 || usable != 1 {
            invalid_roots.push([reference, 0, 0, 0])?;
        }
    }
    let mut invalid_roots = invalid_roots.finish()?;
    let mut physical_members = physical_members.finish()?;
    let mut clearing = checker::consistency::DiskInventory::new();
    while let Some([owner, _, has_index, _]) = checker::consistency::inventory_next(&mut physical_members)? {
        if has_index != 0 && checker::consistency::inventory_find(&mut invalid_roots, owner)?.is_some() {
            clearing.push([owner, 0, 0, 0])?;
        }
    }
    let mut clearing = clearing.finish()?;
    if clearing.metadata()?.len() != 0 {
        if !names_complete {
            return Err(reject("rootless directory needs a complete decoded filename inventory"));
        }
        // Every retained critical row must agree with its physical owner before
        // derived descriptors are removed. Header-only DATA reassignment is forbidden.
        let mut family_rows = families.finish()?;
        let list_map = if lists.metadata()?.len() == 0 { None } else { Some(unsafe { memmap2::Mmap::map(&lists)? }) };
        while let Some([base, offset, size, _]) = checker::consistency::inventory_next(&mut family_rows)? {
            if checker::consistency::inventory_find(&mut clearing, base)?.is_none() || size == 0 {
                continue;
            }
            let bytes = list_map
                .as_ref()
                .ok_or_else(|| reject("missing critical list spool"))?
                .get(offset as usize..(offset + size) as usize)
                .ok_or_else(|| reject("critical list spool range"))?;
            for entry in AttributeList::new(bytes) {
                let entry = entry?;
                if matches!(entry.kind, 0x90 | 0xa0 | 0xb0) && entry.name_utf16le == b"$\0I\x003\x000\0" {
                    continue;
                }
                let key = FamilyKey::from_list_entry(&entry);
                if !derived_family_key_valid(
                    &mut volume,
                    &mft,
                    &key,
                    base,
                    false,
                    slots,
                    bitmap,
                    &mut bits,
                    &mut member_raw,
                )? {
                    return Err(reject("rootless directory has unaccounted critical stream membership"));
                }
            }
        }
        clearing.seek(SeekFrom::Start(0))?;
        while let Some([base, _, _, _]) = checker::consistency::inventory_next(&mut clearing)? {
            cleared.push([base, 0, 0, 0])?;
        }
        physical_members.seek(SeekFrom::Start(0))?;
        let mut extra = RepairPlan::new(patches.length)?;
        while let Some([owner, reference, _, _]) = checker::consistency::inventory_next(&mut physical_members)? {
            if checker::consistency::inventory_find(&mut clearing, owner)?.is_none() {
                continue;
            }
            let number = reference_number(reference);
            volume.read_mft_record(&mft, number, &mut raw)?;
            let before = raw.clone();
            let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            if record.flags()? & 1 == 0
                || record.physical_record_number()?.is_some_and(|physical| physical != number)
                || u64::from(record.sequence_number()?) != reference >> 48
                || record.base_file_reference()? != if owner == reference { 0 } else { owner }
            {
                return Err(reject("rootless directory member identity changed"));
            }
            let mut remove = Vec::new();
            for attr in record.attributes() {
                let attr = attr?;
                if (matches!(attr.kind, 0x90 | 0xa0 | 0xb0) && attr.name_utf16le()? == b"$\0I\x003\x000\0")
                    || (owner == reference && attr.kind == ATTR_ATTRIBUTE_LIST)
                {
                    remove.push(attr.record_offset());
                }
            }
            if remove.is_empty() {
                continue;
            }
            for at in remove.into_iter().rev() {
                edit::remove(&mut raw, at)?;
            }
            if owner != reference && MftRecord::from_decoded(&raw)?.attributes().next().is_none() {
                retire_empty_extension(&mut volume, &mft, reference, &before, &mut raw, &mut extra, true)?;
            }
            edit::validate(&raw)?;
            protect_mft_record(&mut raw, boot.bytes_per_sector)?;
            repair_record_patch(&mut volume, data, number, &before, &raw, &mut extra)?;
        }
        drop(volume);
        compose_plan(patches, extra)?;
        return Ok(true);
    }
    let mut owners = std::io::BufReader::new(owners.finish()?);
    let mut transfers = checker::consistency::DiskInventory::new();
    let mut pending_owner = checker::consistency::inventory_next(&mut owners)?;
    while let Some(first) = pending_owner {
        let mut selected = None;
        let mut weak = None;
        while let Some(row) = pending_owner.filter(|r| r[0] == first[0]) {
            if row[2] == 0 {
                if selected.is_some_and(|owner| owner != row[1]) {
                    return Err(reject("record claimed by competing live families"));
                }
                selected = Some(row[1]);
            } else {
                weak = Some(row[1]);
            }
            pending_owner = checker::consistency::inventory_next(&mut owners)?;
        }
        if let (Some(base), Some(old)) = (selected, weak) {
            if base != old {
                // Only qualified derived rows can replace weak index-only
                // header ownership. Real file bases and payload owners stay strict.
                transfers.push([first[0], base, 0, 0])?;
                children.push([base, first[0], 0, 0])?;
            }
        }
    }
    let mut transfers = transfers.finish()?;
    let mut children = std::io::BufReader::new(children.finish()?);
    let mut child = checker::consistency::inventory_next(&mut children)?;
    let mut families = std::io::BufReader::new(families.finish()?);
    let lists_map = if lists.metadata()?.len() == 0 { None } else { Some(unsafe { memmap2::Mmap::map(&lists)? }) };
    let mut owned = std::io::BufReader::new(repair_owned_ranges(&mut volume, &mft)?);
    let mut reserved = checker::consistency::scratch_file()?;
    let mut cursor = 1;
    let allocation_raw = checked_family_image(&mut volume, &mft, 6)?;
    let allocation_record = MftRecord::from_decoded(&allocation_raw)?;
    let allocation_map = allocation_record.stream(ATTR_DATA, &[])?;
    let mut extra = RepairPlan::new(patches.length)?;
    while let Some([base, offset, size, flags]) = checker::consistency::inventory_next(&mut families)? {
        if checker::consistency::inventory_find(&mut transfers, base)?.is_some_and(|row| row[1] != base) {
            continue;
        }
        let absent = flags == u64::MAX;
        let external = !absent && flags & 1 != 0;
        let list_at = ((flags & !REMOVED_INDEX_ROWS) / 2) as usize;
        let bytes: &[u8] = if size == 0 {
            &[]
        } else {
            lists_map
                .as_ref()
                .ok_or_else(|| reject("missing family list spool"))?
                .get(offset as usize..(offset + size) as usize)
                .ok_or_else(|| reject("family list spool range"))?
        };
        let mut listed = FamilyKeysBuilder::new()?;
        let mut members = checker::consistency::DiskInventory::new();
        members.push([base, 0, 0, 0])?;
        let mut removed_index_entries = !absent && flags & REMOVED_INDEX_ROWS != 0;
        for entry in AttributeList::new(&bytes) {
            let entry = entry?;
            let number = reference_number(entry.file_reference);
            if rebuilt_directories
                && matches!(entry.kind, 0x90 | 0xa0 | 0xb0)
                && entry.name_utf16le == b"$\0I\x003\x000\0"
                && number < slots
                && !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)?
            {
                removed_index_entries = true;
                continue;
            }
            listed.push(FamilyKey {
                kind: entry.kind,
                name: entry.name_utf16le.to_vec(),
                vcn: entry.first_vcn,
                reference: entry.file_reference,
                id: entry.attribute_id,
            })?;
            members.push([entry.file_reference, 0, 0, 0])?;
        }
        while let Some(row) = child.filter(|r| r[0] < base) {
            let _ = row;
            child = checker::consistency::inventory_next(&mut children)?;
        }
        while let Some(row) = child.filter(|r| r[0] == base) {
            members.push([row[1], 0, 0, 0])?;
            child = checker::consistency::inventory_next(&mut children)?;
        }
        let mut members = std::io::BufReader::new(members.finish()?);
        if absent {
            let first = checker::consistency::inventory_next(&mut members)?;
            let second = checker::consistency::inventory_next(&mut members)?;
            if first == Some([base, 0, 0, 0]) && second.is_none() {
                continue;
            }
            members.seek(SeekFrom::Start(0))?;
        }
        let mut listed = listed.finish()?;
        let mut previous_key = None;
        while let Some(key) = listed.next()? {
            if previous_key.as_ref() == Some(&key) {
                if !matches!(key.kind, 0x90 | 0xa0 | 0xb0) || key.name != b"$\0I\x003\x000\0" {
                    return Err(reject("ambiguous non-index family list entry"));
                }
                removed_index_entries = true;
            }
            previous_key = Some(key);
        }
        listed.rewind()?;
        volume.read_mft_record(&mft, reference_number(base), &mut member_raw)?;
        let base_record = MftRecord::parse(&mut member_raw, boot.bytes_per_sector)?;
        let cleanup_derived = removed_index_entries
            && directory_family_authority(
                &mut volume,
                &mft,
                &base_record,
                base,
                bytes,
                slots,
                bitmap,
                &mut bits,
                &mut raw,
            )?;
        let mut expected = FamilyKeysBuilder::new()?;
        let mut previous_member = None;
        while let Some([reference, _, _, _]) = checker::consistency::inventory_next(&mut members)? {
            if previous_member == Some(reference) {
                continue;
            }
            previous_member = Some(reference);
            let number = reference_number(reference);
            if number >= slots || !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
                return Err(reject("family refers to unallocated record"));
            }
            volume.read_mft_record(&mft, number, &mut raw)?;
            let before = raw.clone();
            MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            let record = MftRecord::from_decoded(&raw)?;
            if u64::from(record.sequence_number()?) != reference >> 48 {
                return Err(reject("stale family sequence"));
            }
            let parent = record.base_file_reference()?;
            let mut has_standard = false;
            let mut remove = Vec::new();
            for attr in record.attributes() {
                let attr = attr?;
                has_standard |= attr.kind == 0x10;
                if attr.kind == ATTR_ATTRIBUTE_LIST {
                    if reference != base {
                        return Err(reject("extension owns another list"));
                    }
                    continue;
                }
                let key = FamilyKey {
                    kind: attr.kind,
                    name: attr.name_utf16le()?.to_vec(),
                    vcn: if attr.nonresident { attr.first_vcn()? } else { 0 },
                    reference,
                    id: ntfs_rs::bytes::u16_at(&raw, attr.record_offset() + 14)?,
                };
                if cleanup_derived
                    && reference != base
                    && matches!(key.kind, 0x90 | 0xa0 | 0xb0)
                    && key.name == b"$\0I\x003\x000\0"
                    && !listed.contains(&key)?
                {
                    // Header membership alone cannot restore a rejected derived
                    // descriptor. Retain mixed-member payloads and rebuild names.
                    remove.push(attr.record_offset());
                    removed_index_entries = true;
                } else {
                    expected.push(key)?;
                }
            }
            if reference != base && parent != base {
                let transferred =
                    checker::consistency::inventory_find(&mut transfers, reference)?.is_some_and(|row| row[1] == base);
                if number < 24
                    || (parent != 0 && !transferred)
                    || has_standard
                    || ntfs_rs::bytes::u16_at(&raw, 18)? != 0
                {
                    return Err(reject("extension identity conflicts with family authority"));
                }
                edit::p64(&mut raw, 32, base)?;
            }
            if reference != base {
                for at in remove.into_iter().rev() {
                    edit::remove(&mut raw, at)?;
                }
                if MftRecord::from_decoded(&raw)?.attributes().next().is_none() {
                    retire_empty_extension(&mut volume, &mft, reference, &before, &mut raw, &mut extra, true)?;
                }
                let mut original = before.clone();
                MftRecord::parse(&mut original, boot.bytes_per_sector)?;
                if original != raw {
                    edit::validate(&raw)?;
                    protect_mft_record(&mut raw, boot.bytes_per_sector)?;
                    repair_record_patch(&mut volume, data, number, &before, &raw, &mut extra)?;
                }
            }
        }
        listed.rewind()?;
        let mut expected = expected.finish()?;
        let (mut left, mut right) = (listed.next_unique()?, expected.next_unique()?);
        let mut different = removed_index_entries;
        while left.is_some() || right.is_some() {
            match (&left, &right) {
                (Some(a), Some(b)) if family_key_order(a, b) == std::cmp::Ordering::Equal => {
                    left = listed.next_unique()?;
                    right = expected.next_unique()?;
                }
                (Some(a), Some(b)) if family_key_order(a, b) == std::cmp::Ordering::Greater => {
                    different = true;
                    right = expected.next_unique()?;
                }
                (Some(a), _) => {
                    if !rebuilt_directories || !matches!(a.kind, 0x90 | 0xa0 | 0xb0) || a.name != b"$\0I\x003\x000\0" {
                        return Err(reject("listed attribute contents are missing; originals preserved"));
                    }
                    different = true;
                    left = listed.next_unique()?;
                }
                (None, Some(_)) => {
                    different = true;
                    right = expected.next_unique()?;
                }
                (None, None) => break,
            }
        }
        if different {
            let number = reference_number(base);

            let mut value_file = checker::consistency::scratch_file()?;
            expected.rewind()?;
            while let Some(key) = expected.next_unique()? {
                value_file.write_all(&family_key_bytes(&key)?)?;
            }
            let value_size = value_file.metadata()?.len();
            if value_size == 0 {
                return Err(reject("empty reconstructed family list"));
            }
            let value_map = unsafe { memmap2::Mmap::map(&value_file)? };
            let value: &[u8] = &value_map;
            volume.read_mft_record(&mft, number, &mut raw)?;
            let before = raw.clone();
            MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            if !external && !absent && edit::set_resident_value(&mut raw, list_at, &value).is_ok() {
                // Resident list still fits, with its original ID and owner.
            } else {
                // Retry from the untouched image: failed sizing must not become a
                // partial publication. Spill a growing list into ordinary NTFS runs.
                raw = before.clone();
                MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
                let mut attribute = vec![0; boot.record_bytes as usize];
                let resident = edit::build_resident(ATTR_ATTRIBUTE_LIST, &[], &value, &mut attribute);
                let mut candidate = raw.clone();
                let resident = resident.ok().filter(|&n| repair_replace(&mut candidate, &attribute[..n]).is_ok());
                if resident.is_some() {
                    raw = candidate;
                } else {
                    let bytes = value.len() as u64;
                    let clusters = bytes.div_ceil(u64::from(boot.cluster_bytes));
                    let lcn =
                        repair_reserve(&mut volume, allocation_map, &mut owned, &mut reserved, clusters, &mut cursor)?;
                    let allocated = clusters * u64::from(boot.cluster_bytes);
                    stage_cluster_fill(&mut volume, lcn, allocated, &mut extra, |offset, after| {
                        let valid = bytes.saturating_sub(offset).min(after.len() as u64) as usize;
                        after[..valid].copy_from_slice(&value[offset as usize..offset as usize + valid]);
                        Ok(())
                    })?;
                    let n = edit::build_nonresident(
                        ATTR_ATTRIBUTE_LIST,
                        &[],
                        &[ntfs_rs::runlist::Extent { vcn: 0, lcn: Some(lcn), len: clusters }],
                        allocated,
                        bytes,
                        bytes,
                        &mut attribute,
                    )?;
                    repair_replace(&mut raw, &attribute[..n])?;
                }
            }
            edit::validate(&raw)?;
            protect_mft_record(&mut raw, boot.bytes_per_sector)?;
            repair_record_patch(&mut volume, data, number, &before, &raw, &mut extra)?;
        }
    }
    drop(volume);
    compose_plan(patches, extra)?;
    Ok(false)
}

