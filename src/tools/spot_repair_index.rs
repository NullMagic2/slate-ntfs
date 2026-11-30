//! Module: recovery_io::spot_repair::index
//! Purpose: Named-index spot repairs and the one index editor every spot
//!     repair uses.
//! Created: 2026-11-28
//! Architecture: Each handler mirrors one untfs.dll NTFS_SPOTFIX_COMMANDS method:
//!     FrsVerify on the owning directory, IndexVerify on the named index, then
//!     the method's own checks. Every index edit, here and in the namespace
//!     handlers, publishes one rebuilt index (its current entries plus or minus
//!     keys, sorted with the index's collation) through the index's existing
//!     allocation, so no cluster is allocated or freed in the volume bitmap.
//!     Where Windows discards readable entries (IndexOffset truncation,
//!     IndexAttribute purge, a cut subtree) the rebuild salvages every entry of
//!     that one index that parses and still names its live object (a FILE_NAME,
//!     or for a view index the object its data names). The owner selects the
//!     index as GetIndexAttributes does: $I30, or the $Secure, $ObjId, $Reparse
//!     and $Quota:$Q view indexes; $Quota:$O (SID collation) forces a full check.

use super::family::{self, Family, Stream};
use super::*;
use ntfs_rs::bytes::u16_at;
use ntfs_rs::filename_metadata::FileNameValue;
use ntfs_rs::index_tree::{compare_names, names_equal_ignoring_case, I30};
use ntfs_rs::mft::{record_layout, ATTR_FILE_NAME, ATTR_INDEX_ALLOCATION, ATTR_INDEX_ROOT};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::rc::Rc;

#[cfg(test)]
#[path = "../tests/checker/spot_index.rs"]
mod tests;

/// Command payloads start after the record and command headers.
const PAYLOAD_OFFSET: usize = ntfs_rs::corruption::RECORD_HEADER_BYTES;
/// File reference, attribute type, reserved bytes and name length.
const ATTRIBUTE_REQUEST_BYTES: usize = 14;
const ROOT_HEADER: usize = 0x10;
const BLOCK_HEADER: usize = 0x18;
const ROOT_MINIMUM_BYTES: usize = 0x20;
const MAX_INDEX_BLOCK_BYTES: u32 = 0x1000;
const FIXUP_STRIDE: usize = 512;
const MINIMUM_USA_OFFSET: usize = 0x28;
pub(super) const ENTRY_BYTES: usize = 16;
const ENTRY_CHILD: u16 = 1;
const ENTRY_END: u16 = 2;
const NODE_LARGE: u8 = 1;
const NO_CHILD: u64 = u64::MAX;
const MAX_DEPTH: usize = 32;
/// Entries start past the index header; a logged offset below it names none.
const FIRST_ENTRY_OFFSET: usize = 0x10;
/// NtfsCollate COLLATION_FILE_NAME and the FILE_NAME indexed attribute type.
const FILE_NAME_COLLATION: u32 = 1;
/// COLLATION_NTOFS_ULONG ($SII), _SECURITY_HASH ($SDH) and _ULONGS ($O, $R):
/// view indexes (type 0) whose keys compare as little-endian 32-bit words.
const ULONG_COLLATION: u32 = 0x10;
const SID_COLLATION: u32 = 0x11;
const SECURITY_HASH_COLLATION: u32 = 0x12;
const ULONGS_COLLATION: u32 = 0x13;
/// IsIndexEntryCorrupt type 5: a key holds the FILE_NAME header and one unit.
const MINIMUM_FILE_NAME_KEY: usize = 0x44;
const FILE_NAME_LENGTH_OFFSET: usize = 0x40;
const FILE_NAME_HEADER_BYTES: usize = 0x42;
const MAX_NAMESPACE: u8 = 3;

// ----- Collation ------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Collation {
    /// $I30: FILE_NAME keys, COLLATION_FILE_NAME.
    FileName,
    /// $O, $R, $SII and $SDH: keys compared word by word.
    /// The key length of the view, 0 when any length is accepted.
    Ulongs(usize),
    /// $Quota:$O: SID keys, COLLATION_NTOFS_SID.
    Sid,
}

/// NtfsCollate type 0x11: the key lengths compared as little-endian bytes,
/// then the keys. On a valid SID the length follows from its subauthority
/// count, so this is ntfs.sys' plain memcmp of the SIDs.
fn sid_order(a: &[u8], b: &[u8]) -> Ordering {
    let (x, y) = ((a.len() as u32).to_le_bytes(), (b.len() as u32).to_le_bytes());
    x.cmp(&y).then_with(|| a.cmp(b))
}

/// COLLATION_NTOFS_ULONGS: little-endian 32-bit words, first to last. On a
/// 4-byte key it is COLLATION_NTOFS_ULONG; on {hash, security id} it is
/// COLLATION_NTOFS_SECURITY_HASH.
fn ulongs_order(a: &[u8], b: &[u8]) -> Ordering {
    let word = |bytes: &[u8]| bytes.iter().rev().fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
    for (x, y) in a.chunks(4).zip(b.chunks(4)) {
        match word(x).cmp(&word(y)) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    a.len().cmp(&b.len())
}

impl Collation {
    /// The index's total order over keys.
    fn order(self, upcase: &[u8], a: &[u8], b: &[u8]) -> Ordering {
        match self {
            Self::FileName => compare_names(upcase, key_name(a), key_name(b)),
            Self::Ulongs(_) => ulongs_order(a, b),
            Self::Sid => sid_order(a, b),
        }
    }

    /// Whether a lookup of key finds this entry key: filenames compare upcased
    /// only, the way a name lookup collates.
    fn same(self, upcase: &[u8], a: &[u8], b: &[u8]) -> bool {
        match self {
            Self::FileName => names_equal_ignoring_case(upcase, key_name(a), key_name(b)),
            Self::Ulongs(_) => ulongs_order(a, b) == Ordering::Equal,
            Self::Sid => a == b,
        }
    }
}

// ----- Common prologue: FrsVerify and IndexVerify --------------------------

#[derive(Clone, Copy)]
pub(super) struct Geometry {
    block_bytes: usize,
    vcns_per_block: u64,
    /// Blocks the $INDEX_ALLOCATION data covers.
    pub(super) blocks: u64,
}

impl Geometry {
    fn block_of(&self, vcn: u64) -> Option<u64> {
        (vcn != NO_CHILD && vcn % self.vcns_per_block == 0 && vcn / self.vcns_per_block < self.blocks)
            .then_some(vcn / self.vcns_per_block)
    }
}

/// One named index of a verified family.
pub(super) struct Target {
    reference: u64,
    family: RepairFamily,
    name: Vec<u8>,
    collation: Collation,
    upcase: Rc<[u8]>,
    pub(super) geometry: Geometry,
    /// IndexVerify accepted the root header (VerifyAndFixIndex, root only).
    root_good: bool,
    has_allocation: bool,
    has_bitmap: bool,
    /// The system view index the index commands repair, None for $I30.
    view: Option<View>,
}

impl Target {
    /// The geometry and attributes of the named index; the root is checked by
    /// each caller's IndexVerify.
    fn open<R: ReadAt>(
        volume: &mut Volume<R>,
        family: RepairFamily,
        name: &[u8],
        upcase: Rc<[u8]>,
    ) -> io::Result<Self> {
        let logical = MftRecord::from_decoded(&family.logical)?;
        let allocation = logical.local_attribute(ATTR_INDEX_ALLOCATION, name)?;
        let has_bitmap = logical.local_attribute(ATTR_BITMAP, name)?.is_some();
        let boot = volume.boot;
        let block_bytes = boot.index_block_bytes as usize;
        let unit = if boot.index_block_bytes < boot.cluster_bytes { 512 } else { u64::from(boot.cluster_bytes) };
        let blocks = match allocation {
            Some(a) if a.nonresident && a.first_vcn()? == 0 => a.data_size()? / block_bytes as u64,
            _ => 0,
        };
        let geometry = Geometry { block_bytes, vcns_per_block: block_bytes as u64 / unit, blocks };
        let collation = if is_i30(name) { Collation::FileName } else { Collation::Ulongs(0) };
        let has_allocation = allocation.is_some();
        Ok(Self {
            reference: family.reference,
            family,
            name: name.to_vec(),
            collation,
            upcase,
            geometry,
            root_good: false,
            has_allocation,
            has_bitmap,
            view: None,
        })
    }
    fn number(&self) -> u64 {
        reference_number(self.reference)
    }
    fn set_view(&mut self, view: Option<View>) {
        if let Some(view) = view {
            self.view = Some(view);
            self.collation = match view {
                View::QuotaSid => Collation::Sid,
                _ => Collation::Ulongs(view.key_bytes()),
            };
        }
    }
    fn record(&self) -> io::Result<MftRecord<'_>> {
        Ok(MftRecord::from_decoded(&self.family.logical)?)
    }
    fn root_value(&self) -> io::Result<Option<Vec<u8>>> {
        match self.record()?.local_attribute(ATTR_INDEX_ROOT, &self.name)? {
            Some(root) if !root.nonresident => Ok(Some(root.resident_value()?.to_vec())),
            _ => Ok(None),
        }
    }
    /// Indexed attribute type and collation rule a rebuilt root declares.
    fn root_kind(&self) -> io::Result<(u32, u32)> {
        Ok(match self.collation {
            Collation::FileName => (ATTR_FILE_NAME, FILE_NAME_COLLATION),
            Collation::Ulongs(_) | Collation::Sid if self.view.is_some() => (0, self.view.unwrap().collation()),
            Collation::Ulongs(_) => match self.root_value()? {
                Some(root) if root.len() >= ROOT_MINIMUM_BYTES && is_view_collation(u32_at(&root, 4)?) => {
                    (0, u32_at(&root, 4)?)
                }
                _ => (0, ULONGS_COLLATION),
            },
            Collation::Sid => (0, SID_COLLATION),
        })
    }
    fn order(&self, a: &[u8], b: &[u8]) -> Ordering {
        self.collation.order(&self.upcase, a, b)
    }
    fn ordered(&self, entries: &[Vec<u8>]) -> bool {
        entries.windows(2).all(|pair| self.order(entry_key(&pair[0]), entry_key(&pair[1])) == Ordering::Less)
    }
}

fn is_view_collation(collation: u32) -> bool {
    matches!(collation, ULONG_COLLATION | SID_COLLATION | SECURITY_HASH_COLLATION | ULONGS_COLLATION)
}

/// A system view index the index commands repair, by owner and name as
/// NTFS_SA::GetIndexAttributes (18007e058) maps them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    /// $Extend\$ObjId:$O, COLLATION_NTOFS_ULONGS: GUID key, FRN first in the data.
    ObjectId,
    /// $Extend\$Reparse:$R, ULONGS: {tag, FRN} key, no data.
    Reparse,
    /// $Secure:$SII, ULONG: security ID key, the $SDS header as data.
    SecurityId,
    /// $Secure:$SDH, SECURITY_HASH: {hash, security ID} key, the $SDS header as data.
    SecurityHash,
    /// $Extend\$Quota:$Q, ULONG: owner ID key, the quota record as data.
    QuotaOwner,
    /// $Extend\$Quota:$O, SID: owner SID key, the owner ID as data.
    QuotaSid,
}

impl View {
    fn name(self) -> &'static [u8] {
        match self {
            Self::ObjectId => b"$\0O\0",
            Self::Reparse => b"$\0R\0",
            Self::SecurityId => b"$\0S\0I\0I\0",
            Self::SecurityHash => b"$\0S\0D\0H\0",
            Self::QuotaOwner => b"$\0Q\0",
            Self::QuotaSid => b"$\0O\0",
        }
    }
    fn collation(self) -> u32 {
        match self {
            Self::ObjectId | Self::Reparse => ULONGS_COLLATION,
            Self::SecurityId | Self::QuotaOwner => ULONG_COLLATION,
            Self::SecurityHash => SECURITY_HASH_COLLATION,
            Self::QuotaSid => SID_COLLATION,
        }
    }
    fn key_bytes(self) -> usize {
        match self {
            Self::ObjectId => 16,
            Self::Reparse => 12,
            Self::SecurityId | Self::QuotaOwner => 4,
            Self::SecurityHash => 8,
            Self::QuotaSid => 0,
        }
    }

    /// The view index this owner and name select; Err for a view the spot
    /// repair leaves to the full check. GetIndexAttributes maps $Secure:$SII
    /// to (0x11, type 4), the $Quota:$O pair, which no $SII on disk uses
    /// (it is COLLATION_NTOFS_ULONG); the on-disk collation is kept.
    fn of(family: &RepairFamily, name: &[u8]) -> io::Result<Result<Option<Self>, &'static str>> {
        // WSTRING::Stricmp: the names are ASCII.
        let named = |view: Self| {
            name.len() == view.name().len() && name.to_ascii_uppercase() == view.name().to_ascii_uppercase()
        };
        if reference_number(family.reference) == ntfs_rs::mft::system_record::SECURE {
            return Ok(Ok([Self::SecurityId, Self::SecurityHash].into_iter().find(|&view| named(view))));
        }
        let mut owner = None;
        for attribute in MftRecord::from_decoded(&family.logical)?.attributes() {
            let attribute = attribute?;
            if attribute.kind != ATTR_FILE_NAME || attribute.nonresident {
                continue;
            }
            if let Ok(value) = FileNameValue::parse(attribute.resident_value()?) {
                if reference_number(value.parent_reference) == ntfs_rs::mft::system_record::EXTEND {
                    owner = Some(value.name.utf16le.to_vec());
                }
            }
        }
        let utf16 = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let Some(owner) = owner else { return Ok(Ok(None)) };
        Ok(Ok(if owner == utf16("$ObjId") && named(Self::ObjectId) {
            Some(Self::ObjectId)
        } else if owner == utf16("$Reparse") && named(Self::Reparse) {
            Some(Self::Reparse)
        } else if owner == utf16("$Quota") && named(Self::QuotaOwner) {
            Some(Self::QuotaOwner)
        } else if owner == utf16("$Quota") && named(Self::QuotaSid) {
            Some(Self::QuotaSid)
        } else {
            None
        }))
    }
}

/// Whether an entry still names a live object: a FILE_NAME for $I30, the
/// owning object for a view (view_entry_live).
fn entry_live<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    target: &Target,
    entry: &[u8],
    cache: &mut LiveNames,
) -> io::Result<bool> {
    match target.view {
        None => names_live_file(volume, mft, target.reference, entry, cache),
        Some(view) => view_entry_live(volume, mft, view, entry),
    }
}

/// A view entry is kept when its data matches the object it indexes:
/// $O the object's $OBJECT_ID, $R the record's reparse tag, $SII/$SDH the
/// $SDS header the entry carries. $Q and $Quota:$O have nothing to match
/// beyond their shape.
fn view_entry_live<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    view: View,
    entry: &[u8],
) -> io::Result<bool> {
    const ATTR_OBJECT_ID: u32 = 0x40;
    const ATTR_REPARSE_POINT: u32 = 0xc0;
    const SDS_HEADER: usize = 0x14;
    let key = entry_key(entry);
    let (data, data_len) = (usize::from(u16_at(entry, 0)?), usize::from(u16_at(entry, 2)?));
    let data = entry.get(data..data + data_len).unwrap_or(&[]);
    let live = |volume: &mut Volume<R>, reference: u64| -> io::Result<Option<RepairFamily>> {
        Ok(match frs_structure(volume, mft, reference, false)? {
            Frs::Live(family) => Some(family),
            _ => None,
        })
    };
    Ok(match view {
        View::ObjectId => {
            let Some(family) = (if data.len() >= 8 { live(volume, u64_at(data, 0)?)? } else { None }) else {
                return Ok(false);
            };
            let record = MftRecord::from_decoded(&family.logical)?;
            match record.local_attribute(ATTR_OBJECT_ID, &[])? {
                Some(object) if !object.nonresident => object.resident_value()?.get(..16) == Some(key),
                _ => false,
            }
        }
        View::Reparse => {
            let Some(family) = live(volume, u64_at(key, 4)?)? else { return Ok(false) };
            let record = MftRecord::from_decoded(&family.logical)?;
            match record.local_attribute(ATTR_REPARSE_POINT, &[])? {
                Some(point) if point.data_size()? >= 4 => {
                    let mut tag = [0; 4];
                    volume.read_attribute(point, 0, &mut tag)?;
                    tag == key[..4]
                }
                _ => false,
            }
        }
        View::SecurityId | View::SecurityHash => {
            let expected = if view == View::SecurityId { data.get(4..8) } else { data.get(..8) };
            if data.len() != SDS_HEADER || expected != Some(key) {
                return Ok(false);
            }
            let image = checked_family_image(volume, mft, ntfs_rs::mft::system_record::SECURE)?;
            let sds = MftRecord::from_decoded(&image)?.stream(ATTR_DATA, b"$\0S\0D\0S\0")?;
            let offset = u64_at(data, 8)?;
            let mut stored = [0; SDS_HEADER];
            offset + SDS_HEADER as u64 <= sds.data_size()?
                && volume.read_attribute(sds, offset, &mut stored).is_ok()
                && stored[..] == *data
        }
        View::QuotaOwner => !data.is_empty(),
        // The owner ID; a SID key holds revision 1 and its subauthorities.
        View::QuotaSid => data.len() == 4 && key.len() >= 8 && key[0] == 1 && key.len() == 8 + 4 * usize::from(key[1]),
    })
}

/// WSTRING::Stricmp against $I30.
fn is_i30(name: &[u8]) -> bool {
    name.len() == I30.len()
        && name.chunks_exact(2).zip(I30.chunks_exact(2)).all(|(a, b)| a[1] == 0 && a[0].to_ascii_uppercase() == b[0])
}

/// FrsVerify on the directory, the index-name check of GetIndexAttributes,
/// then IndexVerify. Err carries the handler's result for a stopped prologue.
fn prologue(context: &Context<'_>, record: Record<'_>) -> io::Result<Result<Target, Step>> {
    let request = record.index_request()?.ok_or_else(|| reject("index command without an index request"))?;
    let mut volume = context.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = match frs_verify(&mut volume, &mft, request.reference, false)? {
        Frs::NotApplicable => return Ok(Err(Step::Clean)),
        Frs::Corrupt(_) => return Ok(Err(Step::Failed("index owner record is corrupt"))),
        Frs::Live(family) => family,
    };
    // GetIndexAttributes (18007e058): the owner decides the index. $Secure,
    // $ObjId, $Quota and $Reparse hold view indexes; any other record has
    // exactly $I30.
    let view = match View::of(&family, request.name)? {
        Ok(view) => view,
        Err(reason) => return Ok(Err(Step::Failed(reason))),
    };
    if view.is_none() && !is_i30(request.name) {
        return Ok(Err(Step::Failed("index name is not repaired by spot repair")));
    }
    let name = view.map_or(I30, View::name);
    let (kind, collation) = view.map_or((ATTR_FILE_NAME, FILE_NAME_COLLATION), |view| (0, view.collation()));
    let logical = MftRecord::from_decoded(&family.logical)?;
    // A view owner is no directory; its index stands in for the flag.
    let directory = view.is_some() || logical.flags()? & record_layout::DIRECTORY != 0;
    let root = logical.local_attribute(ATTR_INDEX_ROOT, name)?;
    let allocation = logical.local_attribute(ATTR_INDEX_ALLOCATION, name)?;
    let bitmap = logical.local_attribute(ATTR_BITMAP, name)?;
    if root.is_none() && allocation.is_none() && bitmap.is_none() && !directory {
        return Ok(Err(Step::Failed("record has no such index")));
    }
    let boot = volume.boot;
    let unit = if boot.index_block_bytes < boot.cluster_bytes { 512 } else { boot.cluster_bytes };
    let mut root_good = directory && (allocation.is_none() || bitmap.is_some());
    match root {
        Some(root) if !root.nonresident => {
            let value = root.resident_value()?;
            let bytes = if value.len() >= ROOT_MINIMUM_BYTES { u32_at(value, 8)? } else { 0 };
            root_good &= value.len() >= ROOT_MINIMUM_BYTES
                && u32_at(value, 0)? == kind
                && u32_at(value, 4)? == collation
                && bytes.is_power_of_two()
                && bytes <= MAX_INDEX_BLOCK_BYTES
                && bytes == boot.index_block_bytes
                && u32::from(value[12]) == boot.index_block_bytes / unit
                && (value[ROOT_HEADER + 12] & NODE_LARGE == 0 || allocation.is_some());
        }
        _ => root_good = false,
    }
    if allocation.is_some_and(|a| !a.nonresident) {
        root_good = false;
    }
    let upcase = load_upcase(&mut volume, &mft)?.into();
    let mut target = Target::open(&mut volume, family, name, upcase)?;
    target.root_good = root_good;
    target.set_view(view);
    Ok(Ok(target))
}

// ----- Index nodes ----------------------------------------------------------

#[derive(Clone, Copy)]
struct Slot {
    at: usize,
    len: usize,
    end: bool,
    child: Option<u64>,
    key_len: usize,
}

impl Slot {
    fn key<'a>(&self, node: &'a [u8]) -> &'a [u8] {
        &node[self.at + ENTRY_BYTES..self.at + ENTRY_BYTES + self.key_len]
    }
    /// The entry as a leaf entry: no child VCN and no flags.
    fn leaf(&self, node: &[u8]) -> Vec<u8> {
        let len = self.len - if self.child.is_some() { 8 } else { 0 };
        let mut entry = node[self.at..self.at + len].to_vec();
        entry[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        entry[12..16].fill(0);
        entry
    }
}

/// NTFS_INDEX_TREE::IsIndexEntryCorrupt with the hardening checks. A filename
/// index (type 5) also needs a parseable FILE_NAME key; a view entry needs
/// room for its key. limit is the end of the node buffer, as Windows passes it.
fn entry_slot(collation: Collation, node: &[u8], at: usize, limit: usize) -> Option<Slot> {
    let limit = limit.min(node.len());
    if at.checked_add(ENTRY_BYTES)? > limit {
        return None;
    }
    let len = usize::from(u16_at(node, at + 8).ok()?);
    let key_len = usize::from(u16_at(node, at + 10).ok()?);
    let flags = u16_at(node, at + 12).ok()?;
    let child = flags & ENTRY_CHILD != 0;
    let fixed = ENTRY_BYTES + if child { 8 } else { 0 };
    if len % 8 != 0 || len < fixed || at + len > limit || flags & !(ENTRY_CHILD | ENTRY_END) != 0 {
        return None;
    }
    let child = if child { Some(u64_at(node, at + len - 8).ok()?) } else { None };
    if flags & ENTRY_END != 0 {
        return (len == fixed).then_some(Slot { at, len, end: true, child, key_len: 0 });
    }
    let slot = Slot { at, len, end: false, child, key_len };
    if let Collation::Ulongs(_) | Collation::Sid = collation {
        let key_bytes = if let Collation::Ulongs(bytes) = collation { bytes } else { 0 };
        let (data, data_len) = (usize::from(u16_at(node, at).ok()?), usize::from(u16_at(node, at + 2).ok()?));
        let room = len - if child.is_some() { 8 } else { 0 };
        let data_fits = data_len == 0 || (data >= ENTRY_BYTES + key_len && data + data_len <= room);
        return (fixed + key_len <= len && data_fits && (key_bytes == 0 || key_len == key_bytes)).then_some(slot);
    }
    if key_len < MINIMUM_FILE_NAME_KEY
        || len != (fixed + key_len).next_multiple_of(8)
        || node[at + ENTRY_BYTES + FILE_NAME_LENGTH_OFFSET] == 0
        || usize::from(node[at + ENTRY_BYTES + FILE_NAME_LENGTH_OFFSET]) * 2 > key_len - FILE_NAME_HEADER_BYTES
    {
        return None;
    }
    let value = FileNameValue::parse_prefix(slot.key(node)).ok()?;
    (value.name.namespace <= MAX_NAMESPACE).then_some(slot)
}

/// Header-checked entry chain of one node: first-entry offset, bytes in use
/// and allocated size, child flags agreeing with the node, END last.
fn node_slots(collation: Collation, node: &[u8], header: usize) -> Option<Vec<Slot>> {
    let first = u32_at(node, header).ok()? as usize;
    let used = u32_at(node, header + 4).ok()? as usize;
    let allocated = u32_at(node, header + 8).ok()? as usize;
    let large = *node.get(header + 12)?;
    if first < 0x10
        || first % 8 != 0
        || used < first
        || allocated < used
        || header + allocated > node.len()
        || large > 1
    {
        return None;
    }
    let (mut at, stop) = (header + first, header + used);
    let mut slots = Vec::new();
    loop {
        let slot = entry_slot(collation, node, at, stop)?;
        if slot.child.is_some() != (large == NODE_LARGE) {
            return None;
        }
        slots.push(slot);
        at += slot.len;
        if slot.end {
            return (at == stop).then_some(slots);
        }
    }
}

fn apply_block_fixups(block: &mut [u8]) -> Option<()> {
    let usa = usize::from(u16_at(block, 4).ok()?);
    let count = usize::from(u16_at(block, 6).ok()?);
    if block.len() % FIXUP_STRIDE != 0
        || count != block.len() / FIXUP_STRIDE + 1
        || usa % 2 != 0
        || usa < MINIMUM_USA_OFFSET
        || usa + count * 2 > block.len()
    {
        return None;
    }
    let token = [block[usa], block[usa + 1]];
    for sector in 0..count - 1 {
        let tail = (sector + 1) * FIXUP_STRIDE - 2;
        if block[tail..tail + 2] != token {
            return None;
        }
        let saved = usa + 2 + sector * 2;
        block.copy_within(saved..saved + 2, tail);
    }
    Some(())
}

/// Read one index block by VCN. Windows' ValidateIndexBufferHeader and
/// ValidateIndexHeader decide validity; Ok(None) is an invalid block.
fn read_block<R: ReadAt>(volume: &mut Volume<R>, target: &Target, vcn: u64) -> io::Result<Option<Vec<u8>>> {
    let Some(block) = target.geometry.block_of(vcn) else {
        return Ok(None);
    };
    let Some(data) = salvage_block(volume, target, block)? else {
        return Ok(None);
    };
    let bytes = target.geometry.block_bytes;
    let usa_end = usize::from(u16_at(&data, 4)?) + usize::from(u16_at(&data, 6)?) * 2;
    let first = u32_at(&data, BLOCK_HEADER)? as usize;
    if u64_at(&data, 0x10)? != vcn
        || first < 0x10
        || first % 8 != 0
        || usa_end > first + BLOCK_HEADER
        || u32_at(&data, BLOCK_HEADER + 8)? as usize != bytes - BLOCK_HEADER
        || entry_slot(target.collation, &data, BLOCK_HEADER + first, bytes).is_none()
    {
        return Ok(None);
    }
    Ok(Some(data))
}

/// A block whose signature and fixups survive, whatever its header claims.
fn salvage_block<R: ReadAt>(volume: &mut Volume<R>, target: &Target, block: u64) -> io::Result<Option<Vec<u8>>> {
    let Some(allocation) = target.record()?.local_attribute(ATTR_INDEX_ALLOCATION, &target.name)? else {
        return Ok(None);
    };
    let bytes = target.geometry.block_bytes;
    let mut data = vec![0; bytes];
    if volume.read_attribute(allocation, block * bytes as u64, &mut data).is_err()
        || data[..4] != *b"INDX"
        || apply_block_fixups(&mut data).is_none()
    {
        return Ok(None);
    }
    Ok(Some(data))
}

/// Every entry that still parses at an 8-byte aligned offset of the node,
/// from where a well-formed node starts its entries. A damaged length or
/// header does not hide the entries after it; END entries only carry children.
fn salvage_slots(collation: Collation, node: &[u8], start: usize) -> Vec<Slot> {
    let mut slots = Vec::new();
    let mut at = start;
    while at + ENTRY_BYTES <= node.len() {
        match entry_slot(collation, node, at, node.len()) {
            Some(slot) => {
                slots.push(slot);
                at += if slot.end { 8 } else { slot.len };
            }
            None => at += 8,
        }
    }
    slots
}

// ----- Traversal ------------------------------------------------------------

struct Frame {
    node: Vec<u8>,
    slots: Vec<Slot>,
    position: usize,
    descended: bool,
}

/// Every entry of a structurally valid index in collation (in-order) order.
/// cut_cycles skips a block reached again instead of rejecting the index.
fn walk<R: ReadAt>(
    volume: &mut Volume<R>,
    target: &Target,
    cut_cycles: bool,
) -> io::Result<Result<Vec<Vec<u8>>, &'static str>> {
    Ok(walk_blocks(volume, target, cut_cycles)?.map(|(entries, _)| entries))
}

/// walk, also returning the VCNs of the blocks it reached.
fn walk_blocks<R: ReadAt>(
    volume: &mut Volume<R>,
    target: &Target,
    cut_cycles: bool,
) -> io::Result<Result<(Vec<Vec<u8>>, BTreeSet<u64>), &'static str>> {
    let Some(root) = target.root_value()? else {
        return Ok(Err("index has no root"));
    };
    let Some(slots) = node_slots(target.collation, &root, ROOT_HEADER) else {
        return Ok(Err("index root entries are damaged"));
    };
    let mut stack = vec![Frame { node: root, slots, position: 0, descended: false }];
    let mut visited = BTreeSet::new();
    let mut entries = Vec::new();
    while let Some(frame) = stack.last_mut() {
        let slot = frame.slots[frame.position];
        if !frame.descended {
            frame.descended = true;
            if let Some(vcn) = slot.child {
                if !visited.insert(vcn) {
                    if cut_cycles {
                        continue;
                    }
                    return Ok(Err("index block is referenced twice"));
                }
                if stack.len() == MAX_DEPTH {
                    return Ok(Err("index is too deep"));
                }
                crate::cancellation::checkpoint()?;
                let Some(node) = read_block(volume, target, vcn)? else {
                    return Ok(Err("index block is invalid"));
                };
                let Some(slots) = node_slots(target.collation, &node, BLOCK_HEADER) else {
                    return Ok(Err("index block entries are damaged"));
                };
                stack.push(Frame { node, slots, position: 0, descended: false });
                continue;
            }
        }
        if !slot.end {
            entries.push(slot.leaf(&frame.node));
        }
        frame.position += 1;
        frame.descended = false;
        if frame.position == frame.slots.len() {
            stack.pop();
        }
    }
    Ok(Ok((entries, visited)))
}

fn key_name(key: &[u8]) -> &[u8] {
    FileNameValue::parse_prefix(key).map(|value| value.name.utf16le).unwrap_or(&[])
}

/// The key of a complete entry, cut at the entry's end.
pub(super) fn entry_key(entry: &[u8]) -> &[u8] {
    let key_len = usize::from(u16::from_le_bytes([entry[10], entry[11]]));
    &entry[ENTRY_BYTES..(ENTRY_BYTES + key_len).min(entry.len())]
}

type LiveNames = BTreeMap<u64, Option<Vec<(u64, u8, Vec<u8>)>>>;

/// Whether one FILE_NAME of the referenced live record (correct sequence)
/// carries this key's parent, namespace and name. Duplicated information
/// (times, sizes, flags) may differ, as index copies lag their records.
fn names_live_file<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    directory: u64,
    entry: &[u8],
    cache: &mut LiveNames,
) -> io::Result<bool> {
    let reference = u64_at(entry, 0)?;
    let Ok(key) = FileNameValue::parse_prefix(entry_key(entry)) else {
        return Ok(false);
    };
    if key.parent_reference != directory {
        return Ok(false);
    }
    if !cache.contains_key(&reference) {
        let names = match frs_structure(volume, mft, reference, false)? {
            Frs::Live(family) => {
                let mut names = Vec::new();
                for attribute in MftRecord::from_decoded(&family.logical)?.attributes() {
                    let attribute = attribute?;
                    if attribute.kind != ATTR_FILE_NAME || attribute.nonresident {
                        continue;
                    }
                    if let Ok(value) = FileNameValue::parse(attribute.resident_value()?) {
                        names.push((value.parent_reference, value.name.namespace, value.name.utf16le.to_vec()));
                    }
                }
                Some(names)
            }
            Frs::NotApplicable | Frs::Corrupt(_) => None,
        };
        cache.insert(reference, names);
    }
    Ok(cache[&reference].as_ref().is_some_and(|names| {
        names.iter().any(|(parent, namespace, name)| {
            *parent == directory && *namespace == key.name.namespace && name.as_slice() == key.name.utf16le
        })
    }))
}

#[derive(Default)]
struct Salvage {
    entries: Vec<Vec<u8>>,
    parsed: usize,
    stale: usize,
    skipped_blocks: usize,
}

/// Every entry of this one index (its root and every block of its allocation,
/// in use or not) that parses and names a live FILE_NAME under it. Only the
/// live-name check admits an entry, so stale copies are never resurrected.
fn salvage<R: ReadAt>(volume: &mut Volume<R>, target: &Target) -> io::Result<Salvage> {
    let zero = checker::consistency::mft_image(volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let mut result = Salvage::default();
    let mut found = Vec::new();
    let mut take = |node: &[u8], start: usize| {
        found.extend(
            salvage_slots(target.collation, node, start)
                .into_iter()
                .filter(|slot| !slot.end)
                .map(|slot| slot.leaf(node)),
        );
    };
    if let Some(root) = target.root_value()? {
        take(&root, ROOT_HEADER + FIRST_ENTRY_OFFSET);
    }
    for block in 0..target.geometry.blocks {
        crate::cancellation::checkpoint()?;
        let Some(node) = salvage_block(volume, target, block)? else {
            result.skipped_blocks += 1;
            continue;
        };
        let usa_end = usize::from(u16_at(&node, 4)?) + usize::from(u16_at(&node, 6)?) * 2;
        take(&node, usa_end.next_multiple_of(8));
    }
    result.parsed = found.len();
    let mut cache = LiveNames::new();
    for entry in found {
        if entry_live(volume, &mft, target, &entry, &mut cache)? {
            result.entries.push(entry);
        } else {
            result.stale += 1;
        }
    }
    Ok(result)
}

// ----- Publication ----------------------------------------------------------

/// Publish entries as this index: sorted with its collation, exact duplicates
/// dropped, written over the index's existing (initialized) allocation. Blocks
/// no longer used are cleared in the index bitmap; the volume bitmap is
/// unchanged. Gives up when the entries need space the index does not own.
fn rebuild(context: &mut Context<'_>, target: &Target, mut entries: Vec<Vec<u8>>) -> io::Result<Step> {
    entries.sort_by(|a, b| target.order(entry_key(a), entry_key(b)));
    entries.dedup_by(|b, a| target.order(entry_key(a), entry_key(b)) == Ordering::Equal);
    let boot = context.boot;
    let directory = target.collation == Collation::FileName;
    let (key_kind, collation) = target.root_kind()?;
    let mut staged = context.staging()?;
    let page_count = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let members = repair_members(&mut volume, &mft, target.reference)?;
        let mut family = Family::open(context.allocation.clone(), &mut volume, target.reference, members)?;
        let find_root = |family: &Family| family.located(ATTR_INDEX_ROOT, &target.name);
        if find_root(&family)?.is_none() {
            // A lost root is recreated empty, as the full check's
            // VerifyAndFix does, and filled below like any other.
            let mut empty = [0_u8; ROOT_HEADER + FIRST_ENTRY_OFFSET + ENTRY_BYTES];
            empty[..4].copy_from_slice(&key_kind.to_le_bytes());
            empty[4..8].copy_from_slice(&collation.to_le_bytes());
            empty[8..12].copy_from_slice(&boot.index_block_bytes.to_le_bytes());
            let node = ROOT_HEADER;
            empty[node..node + 4].copy_from_slice(&(FIRST_ENTRY_OFFSET as u32).to_le_bytes());
            let used = (FIRST_ENTRY_OFFSET + ENTRY_BYTES) as u32;
            empty[node + 4..node + 8].copy_from_slice(&used.to_le_bytes());
            empty[node + 8..node + 12].copy_from_slice(&used.to_le_bytes());
            let end = ROOT_HEADER + FIRST_ENTRY_OFFSET;
            empty[end + 8..end + 10].copy_from_slice(&(ENTRY_BYTES as u16).to_le_bytes());
            empty[end + 12..end + 14].copy_from_slice(&ENTRY_END.to_le_bytes());
            let root = StreamChange::resident(ATTR_INDEX_ROOT, &target.name, &empty)?.attribute.unwrap();
            family.insert(&mut volume, &mft, &root)?;
        }
        let Some((owner, root_at)) = find_root(&family)? else {
            return give_up("index root is missing and cannot be recreated in place");
        };
        let image = &family.map[&owner].1;
        let room = (ntfs_rs::record_edit::capacity(image)? - ntfs_rs::record_edit::used(image)?
            + ntfs_rs::record_edit::attr_len(image, root_at)?)
        .saturating_sub(usize::from(u16_at(image, root_at + 20)?))
            & !7;
        let mut input = checker::consistency::scratch_file()?;
        let mut bytes = 0_u64;
        for entry in &entries {
            repair_entry_write(&mut input, entry)?;
            bytes += entry.len() as u64;
        }
        let Ok((value, mut pages, page_count)) =
            rebuilt_index(boot, input, entries.len() as u64, bytes, room, key_kind, collation)
        else {
            return give_up("index entries do not fit a rebuilt index");
        };
        // The root shrinks to separators before any allocation joins its record.
        let image = &mut family.map.get_mut(&owner).unwrap().1;
        if ntfs_rs::record_edit::set_resident_value(image, root_at, &value).is_err() {
            // InsertIntoFile: the root is stored again wherever it fits.
            let root = StreamChange::resident(ATTR_INDEX_ROOT, &target.name, &value)?.attribute.unwrap();
            family.store_resident(&mut volume, &mft, &root)?;
        }
        let grown = grow(&mut volume, &mft, &mut family, target, page_count)?;
        // A view index whose entries fit its root keeps no allocation (the
        // view-index walk rejects a leaf root that owns blocks); its clusters
        // are released. Directories keep an emptied allocation, as Windows does.
        let mut released = Vec::new();
        if page_count == 0 && !directory {
            for kind in [ATTR_INDEX_ALLOCATION, ATTR_BITMAP] {
                for (member, id) in family.find(kind, &target.name)? {
                    family.remove(member, id, &mut released)?;
                }
            }
        }
        if page_count > 0 {
            let (allocation, _) = family
                .stream(ATTR_INDEX_ALLOCATION, &target.name)?
                .ok_or_else(|| reject("index allocation vanished"))?;
            let mut page = vec![0; target.geometry.block_bytes];
            for number in 0..page_count {
                pages.read_exact(&mut page)?;
                family::stage_mapped(&mut volume, &allocation.runs, number * page.len() as u64, &page, &mut staged)?;
            }
        }
        if let Some((reference, at)) = family.located(ATTR_BITMAP, &target.name)? {
            let image = &mut family.map.get_mut(&reference).unwrap().1;
            let bitmap = MftRecord::from_decoded(image)?.attribute_at(at)?;
            let size = bitmap.data_size()? as usize;
            let mut bits = vec![0; size.max(page_count.div_ceil(64) as usize * 8)];
            for block in 0..page_count {
                bits[(block / 8) as usize] |= 1 << (block % 8);
            }
            if bitmap.nonresident {
                if bits.len() > size {
                    return give_up("index bitmap is too small");
                }
                stage_overwrite(&mut volume, bitmap, 0, &bits, &mut staged)?;
            } else if ntfs_rs::record_edit::set_resident_value(image, at, &bits).is_err() {
                let attribute = StreamChange::resident(ATTR_BITMAP, &target.name, &bits)?.attribute.unwrap();
                family.store_resident(&mut volume, &mft, &attribute)?;
            }
        }
        if directory {
            let base = family.base();
            let flags = u16_at(base, record_layout::FLAGS_OFFSET)? | record_layout::DIRECTORY;
            base[record_layout::FLAGS_OFFSET..record_layout::FLAGS_OFFSET + 2].copy_from_slice(&flags.to_le_bytes());
        }
        let effects = family.stage(&mut volume, &mft, &mut staged)?;
        (page_count, grown, released, effects)
    };
    let (page_count, grown, released, effects) = page_count;
    println!("spotfix_index_rebuild directory={} entries={} blocks={page_count}", target.number(), entries.len());
    context.commit(staged)?;
    for &(lcn, count) in &grown {
        println!("spotfix_index_grow directory={} lcn={lcn} clusters={count}", target.number());
        records::set_clusters(context, lcn, count, true)?;
    }
    for &(lcn, count) in &released {
        println!("spotfix_index_release record={} lcn={lcn} clusters={count}", target.number());
        records::set_clusters(context, lcn, count, false)?;
    }
    effects.publish(context)?;
    context.touched.records.insert(target.number());
    if directory {
        context.touched.directories.insert(target.number());
    }
    Ok(Step::Fixed)
}

/// Make the index's allocation hold `blocks` initialized blocks, as the index
/// tree does through NTFS_ATTRIBUTE::Resize: free clusters from the volume
/// bitmap (one run, else halving requests, NTFS_BITMAP::AllocateClusters)
/// join the end of its mapping, contiguous ones merged as NTFS_EXTENT_LIST
/// does. An allocation held by one piece whose mapping still fits its record
/// is rewritten in place; otherwise, and for a new allocation, the stream is
/// stored as InsertIntoFile does (Family::store_stream), in pieces that each
/// fit an empty record. A missing $BITMAP is inserted first. Returns the
/// clusters to mark allocated once the edits are staged.
fn grow<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    family: &mut Family,
    target: &Target,
    blocks: u64,
) -> io::Result<Vec<(u64, u64)>> {
    use ntfs_rs::mft::attribute_layout as af;
    use ntfs_rs::record_edit as e;
    use ntfs_rs::runlist::Extent;
    if blocks > 0 && family.located(ATTR_BITMAP, &target.name)?.is_none() {
        let mut attribute = vec![0; volume.boot.record_bytes as usize];
        let n = e::build_resident(ATTR_BITMAP, &target.name, &[0; 8], &mut attribute)?;
        family.insert(volume, mft, &attribute[..n])?;
    }
    let cluster = u64::from(volume.boot.cluster_bytes);
    let bytes = blocks * target.geometry.block_bytes as u64;
    let clusters = bytes.div_ceil(cluster);
    let (mut stream, pieces) = match family.stream(ATTR_INDEX_ALLOCATION, &target.name)? {
        Some((stream, _)) if stream.flags != 0 => return give_up("index allocation is compressed or sparse"),
        Some(found) => found,
        None if family.located(ATTR_INDEX_ALLOCATION, &target.name)?.is_some() => {
            return give_up("index allocation is resident");
        }
        None if blocks == 0 => return Ok(Vec::new()),
        None => (
            Stream {
                kind: ATTR_INDEX_ALLOCATION,
                name: target.name.to_vec(),
                flags: 0,
                unit: 0,
                runs: Vec::new(),
                allocated: 0,
                data: 0,
                initialized: 0,
            },
            0,
        ),
    };
    if pieces > 0 && bytes <= stream.initialized {
        return Ok(Vec::new());
    }
    let have: u64 = stream.runs.iter().map(|run| run.len).sum();
    if have * cluster != stream.allocated {
        return give_up("index allocation and its mapping disagree");
    }
    let mut fresh = Vec::new();
    if clusters > have {
        let image = records::volume_bitmap(volume, mft)?;
        let bitmap = MftRecord::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        let Some(found) = records::find_free(volume, bitmap, clusters - have, false, &mut Vec::new())? else {
            return give_up("no free clusters to grow the index allocation");
        };
        family.block(&found);
        fresh = found;
    }
    let mut vcn = have;
    for &(lcn, count) in &fresh {
        match stream.runs.last_mut() {
            Some(last) if last.lcn.is_some_and(|end| end + last.len == lcn) => last.len += count,
            _ => stream.runs.push(Extent { vcn, len: count, lcn: Some(lcn) }),
        }
        vcn += count;
    }
    stream.allocated = clusters.max(have) * cluster;
    stream.data = bytes;
    stream.initialized = bytes;
    if pieces == 1 {
        let (reference, at) =
            family.located(ATTR_INDEX_ALLOCATION, &target.name)?.ok_or_else(|| reject("index allocation vanished"))?;
        let image = &mut family.map.get_mut(&reference).unwrap().1;
        if e::set_runs(image, at, &stream.runs).is_ok() {
            e::p64(image, at + af::ALLOCATED_SIZE_OFFSET, stream.allocated)?;
            e::p64(image, at + af::DATA_SIZE_OFFSET, stream.data)?;
            e::p64(image, at + af::INITIALIZED_SIZE_OFFSET, stream.initialized)?;
            return Ok(fresh);
        }
    }
    family.store_stream(volume, mft, &stream)?;
    Ok(fresh)
}

/// Publish entries as the named view index of one record ($Secure's $SII and
/// $SDH for InvalidSecurityId), read as it stands in the run's plan.
pub(super) fn rebuild_view(
    context: &mut Context<'_>,
    number: u64,
    name: &[u8],
    entries: Vec<Vec<u8>>,
) -> io::Result<Step> {
    let target = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, number)?;
        Target::open(&mut volume, family, name, Rc::new([]))?
    };
    rebuild(context, &target, entries)
}

/// One index edited as a list by a multi-step command (Connect, BreakCycle):
/// its verified entries, changed in memory and published by one rebuild.
pub(super) struct Edit {
    pub(super) target: Target,
    pub(super) entries: Vec<Vec<u8>>,
    changed: bool,
}

/// IndexVerify as the namespace commands apply it: a supported resident root
/// with the volume's block geometry, an uncompressed allocation with its
/// bitmap, a walk that reaches every block once, keys in collation order and a
/// bitmap naming exactly the reached blocks. Err names the first failure.
fn verify<R: ReadAt>(volume: &mut Volume<R>, target: &Target) -> io::Result<Result<Vec<Vec<u8>>, &'static str>> {
    let logical = target.record()?;
    let Some(root) = logical.local_attribute(ATTR_INDEX_ROOT, &target.name)? else {
        return Ok(Err("index is missing"));
    };
    if root.nonresident {
        return Ok(Err("index root is nonresident"));
    }
    let value = root.resident_value()?;
    if value.len() < ROOT_MINIMUM_BYTES {
        return Ok(Err("index does not verify"));
    }
    let supported = match target.collation {
        Collation::FileName => u32_at(value, 0)? == ATTR_FILE_NAME && u32_at(value, 4)? == FILE_NAME_COLLATION,
        Collation::Ulongs(_) | Collation::Sid => is_view_collation(u32_at(value, 4)?),
    };
    if !supported {
        return Ok(Err("index collation is unsupported"));
    }
    let boot = volume.boot;
    let unit = if boot.index_block_bytes < boot.cluster_bytes { 512 } else { boot.cluster_bytes };
    if u32_at(value, 8)? != boot.index_block_bytes
        || boot.index_block_bytes % unit != 0
        || u64::from(value[12]) != target.geometry.vcns_per_block
    {
        return Ok(Err("index block geometry does not verify"));
    }
    let bitmap = match (
        logical.local_attribute(ATTR_INDEX_ALLOCATION, &target.name)?,
        logical.local_attribute(ATTR_BITMAP, &target.name)?,
    ) {
        (Some(allocation), Some(bitmap)) => {
            if !allocation.nonresident || allocation.flags()? != 0 {
                return Ok(Err("index allocation does not verify"));
            }
            let mut bits = vec![0; usize::try_from(bitmap.data_size()?).map_err(|_| reject("index bitmap size"))?];
            volume.read_attribute(bitmap, 0, &mut bits)?;
            bits
        }
        (None, None) => Vec::new(),
        _ => return give_up("index allocation and bitmap disagree"),
    };
    if value[ROOT_HEADER + 12] & NODE_LARGE != 0 && target.geometry.blocks == 0 {
        return Ok(Err("index root names blocks it does not own"));
    }
    let (entries, reached) = match walk_blocks(volume, &target, false)? {
        Ok(walked) => walked,
        Err(reason) => return give_up(reason),
    };
    if !target.ordered(&entries) {
        return Ok(Err("index keys are out of order"));
    }
    let mut named = BTreeSet::new();
    for block in (0..bitmap.len() as u64 * 8).filter(|&block| bitmap[(block / 8) as usize] & (1 << (block % 8)) != 0) {
        if block >= target.geometry.blocks {
            return Ok(Err("index bitmap names blocks past its allocation"));
        }
        named.insert(block * target.geometry.vcns_per_block);
    }
    if named != reached {
        return Ok(Err("index bitmap disagrees with the tree"));
    }
    Ok(Ok(entries))
}

impl Edit {
    /// IndexVerify as the namespace commands apply it; an index that does not
    /// verify gives up.
    pub(super) fn open<R: ReadAt>(
        volume: &mut Volume<R>,
        family: RepairFamily,
        name: &[u8],
        upcase: &Rc<[u8]>,
    ) -> io::Result<Self> {
        let target = Self::target(volume, family, name, upcase)?;
        match verify(volume, &target)? {
            Ok(entries) => Ok(Self { target, entries, changed: false }),
            Err(reason) => give_up(reason),
        }
    }

    /// Connect's parent index. One that fails IndexVerify Windows replaces by
    /// a new empty index (180079d60:180-220); under the mixed rule the new
    /// index instead holds every entry of the old one that parses and names a
    /// live FILE_NAME or object (IndexAttribute's salvage); $O and $R use the
    /// view salvage.
    pub(super) fn open_or_salvage<R: ReadAt>(
        volume: &mut Volume<R>,
        family: RepairFamily,
        name: &[u8],
        upcase: &Rc<[u8]>,
    ) -> io::Result<Self> {
        let mut target = Self::target(volume, family, name, upcase)?;
        // Connect sends $O only to $ObjId and $R only to $Reparse (Reconnect).
        let view = [View::ObjectId, View::Reparse].into_iter().find(|view| view.name() == name);
        let reason = match verify(volume, &target)? {
            Ok(entries) => return Ok(Self { target, entries, changed: false }),
            Err(reason) if target.collation == Collation::FileName || view.is_some() => reason,
            Err(reason) => return give_up(reason),
        };
        target.set_view(view);
        let found = salvage(volume, &target)?;
        println!(
            "spotfix_index_salvage directory={} reason=connect parent: {reason} parsed={} kept={} stale={} skipped_blocks={}",
            target.number(),
            found.parsed,
            found.entries.len(),
            found.stale,
            found.skipped_blocks
        );
        Ok(Self { target, entries: found.entries, changed: true })
    }

    fn target<R: ReadAt>(
        volume: &mut Volume<R>,
        family: RepairFamily,
        name: &[u8],
        upcase: &Rc<[u8]>,
    ) -> io::Result<Target> {
        let target = Target::open(volume, family, name, upcase.clone())?;
        if target.collation == Collation::FileName && upcase.is_empty() {
            return Err(reject("filename index requires the upcase table"));
        }
        Ok(target)
    }

    /// Every entry a lookup of key finds.
    pub(super) fn matches<'a>(&'a self, key: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
        let (collation, upcase) = (self.target.collation, &self.target.upcase);
        self.entries.iter().map(Vec::as_slice).filter(move |entry| collation.same(upcase, key, entry_key(entry)))
    }

    fn position(&self, key: &[u8]) -> Option<usize> {
        self.entries.iter().position(|entry| self.target.order(key, entry_key(entry)) == Ordering::Equal)
    }

    /// Add a leaf entry whose key is not yet indexed.
    pub(super) fn insert(&mut self, entry: Vec<u8>) -> io::Result<()> {
        if self.position(entry_key(&entry)).is_some() {
            return give_up("index entry already exists");
        }
        self.entries.push(entry);
        self.changed = true;
        Ok(())
    }

    /// Remove key, which must be indexed for reference (NTFS_INDEX_TREE::DeleteEntry).
    pub(super) fn delete(&mut self, key: &[u8], reference: u64) -> io::Result<()> {
        let Some(at) = self.position(key) else {
            return give_up("index entry to delete is missing");
        };
        if u64_at(&self.entries[at], 0)? != reference {
            return give_up("index entry to delete names another record");
        }
        self.entries.remove(at);
        self.changed = true;
        Ok(())
    }

    /// Rebuild the index from its edited entries; false when nothing changed.
    pub(super) fn publish(self, context: &mut Context<'_>) -> io::Result<bool> {
        if !self.changed {
            return Ok(false);
        }
        rebuild(context, &self.target, self.entries)?;
        Ok(true)
    }
}

/// Windows discards readable entries here; salvage them into one rebuilt index.
fn salvage_index(context: &mut Context<'_>, target: &Target, reason: &str) -> io::Result<Step> {
    let found = {
        let mut volume = context.volume()?;
        salvage(&mut volume, target)?
    };
    println!(
        "spotfix_index_salvage directory={} reason={reason} parsed={} kept={} stale={} skipped_blocks={}",
        target.number(),
        found.parsed,
        found.entries.len(),
        found.stale,
        found.skipped_blocks
    );
    rebuild(context, target, found.entries)
}

/// NTFS_FILE_RECORD_SEGMENT::SortIndex over the whole index: an ordered index
/// is clean; otherwise every entry is reinserted in collation order.
fn sort_index(context: &mut Context<'_>, target: &Target) -> io::Result<Step> {
    let entries = {
        let mut volume = context.volume()?;
        match walk(&mut volume, target, false)? {
            Ok(entries) => entries,
            Err(reason) => return Ok(Step::Failed(reason)),
        }
    };
    if target.ordered(&entries) {
        return Ok(Step::Clean);
    }
    let entries = with_orphans(context, target, entries)?;
    rebuild(context, target, entries)
}

/// Reachable entries, which Windows keeps, plus live entries only a block scan
/// finds: the rebuilt bitmap must not drop blocks an older fault orphaned.
fn with_orphans(context: &Context<'_>, target: &Target, mut entries: Vec<Vec<u8>>) -> io::Result<Vec<Vec<u8>>> {
    let found = {
        let mut volume = context.volume()?;
        salvage(&mut volume, target)?
    };
    let reachable = entries.len();
    entries.extend(found.entries);
    println!(
        "spotfix_index_entries directory={} reachable={reachable} live_scanned={}",
        target.number(),
        found.parsed - found.stale
    );
    Ok(entries)
}

// ----- Command payloads -----------------------------------------------------

fn payload_after_attribute(record: Record<'_>) -> io::Result<usize> {
    let request = record.index_request()?.ok_or_else(|| reject("index command without an index request"))?;
    Ok(PAYLOAD_OFFSET + ATTRIBUTE_REQUEST_BYTES + request.name.len())
}

/// The key of an IndexSubtree or IndexEntry request. Windows reads it as the
/// FILE_NAME key (GetValueParameters, IndexSubTree's search entry). A payload
/// that is not an exact key but a whole INDEX_ENTRY around one is unwrapped.
fn request_key(record: Record<'_>, target: &Target) -> io::Result<Option<Vec<u8>>> {
    let at = payload_after_attribute(record)?;
    let bytes = record.bytes();
    let length = usize::from(u16_at(bytes, at)?);
    let key = &bytes[at + 2..at + 2 + length];
    // GetValueParameters: a view key is the fixed-size key of its index.
    if let Some(view) = target.view {
        return Ok((key.len() == view.key_bytes()).then(|| key.to_vec()));
    }
    // GetValueParameters: the payload is the bare FILE_NAME key holding its
    // declared name. A wrapped INDEX_ENTRY parses as another key: not found.
    if key.len() < MINIMUM_FILE_NAME_KEY
        || key.len() < FILE_NAME_HEADER_BYTES + usize::from(key[FILE_NAME_LENGTH_OFFSET]) * 2
    {
        return Ok(None);
    }
    Ok(Some(key.to_vec()))
}

enum Search {
    NotFound,
    /// The node holding the key and the key's slot in it.
    Found(Vec<u8>, Slot),
    Invalid(&'static str),
}

/// IndexSearchBuffer descent from the root. Blocks on the path must validate.
fn search<R: ReadAt>(volume: &mut Volume<R>, target: &Target, key: &[u8]) -> io::Result<Search> {
    let Some(mut node) = target.root_value()? else {
        return Ok(Search::Invalid("index has no root"));
    };
    let mut header = ROOT_HEADER;
    for _ in 0..MAX_DEPTH {
        let mut at = header + u32_at(&node, header)? as usize;
        let descend = loop {
            let Some(slot) = entry_slot(target.collation, &node, at, node.len()) else {
                return Ok(Search::Invalid("index entry on the search path is corrupt"));
            };
            if slot.end {
                break slot;
            }
            match target.order(key, slot.key(&node)) {
                Ordering::Equal => return Ok(Search::Found(node, slot)),
                Ordering::Less => break slot,
                Ordering::Greater => at += slot.len,
            }
        };
        let Some(vcn) = descend.child.filter(|&vcn| vcn != NO_CHILD) else {
            return Ok(Search::NotFound);
        };
        let Some(block) = read_block(volume, target, vcn)? else {
            return Ok(Search::Invalid("index block on the search path is invalid"));
        };
        node = block;
        header = BLOCK_HEADER;
    }
    Ok(Search::Invalid("index is too deep"))
}

// ----- Handlers -------------------------------------------------------------

/// NTFS_SPOTFIX_COMMANDS::IndexAttribute: the root (first entry, entries,
/// allocated size) and its direct child blocks. Windows purges a bad index
/// and clears the directory flag; the index is salvaged instead.
pub(super) fn index_attribute(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return salvage_index(context, &target, "root");
    }
    let root = target.root_value()?.unwrap();
    let first = u32_at(&root, ROOT_HEADER)? as usize;
    if first < FIRST_ENTRY_OFFSET
        || ROOT_HEADER + first > root.len()
        || u32_at(&root, ROOT_HEADER + 8)? as usize != root.len() - ROOT_HEADER
    {
        return salvage_index(context, &target, "root header");
    }
    let mut at = ROOT_HEADER + first;
    loop {
        let Some(slot) = entry_slot(target.collation, &root, at, root.len()) else {
            return salvage_index(context, &target, "root entry");
        };
        if let Some(vcn) = slot.child {
            let valid = {
                let mut volume = context.volume()?;
                read_block(&mut volume, &target, vcn)?.is_some()
            };
            if !valid {
                return salvage_index(context, &target, "child block");
            }
        }
        if slot.end {
            break;
        }
        at += slot.len;
    }
    if !target.has_allocation && target.has_bitmap {
        return Ok(Step::Failed("index bitmap without an index allocation"));
    }
    Ok(Step::Clean)
}

/// NTFS_SPOTFIX_COMMANDS::IndexSubTree: find the key; if its entry's child
/// block is invalid Windows sets the down pointer to -1. The index is
/// salvaged instead, which also keeps the entries of the lost subtree.
pub(super) fn index_subtree(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return Ok(Step::Failed("index root is corrupt"));
    }
    let Some(key) = request_key(record, &target)? else {
        return Ok(Step::Failed("index key is malformed"));
    };
    let valid = {
        let mut volume = context.volume()?;
        match search(&mut volume, &target, &key)? {
            Search::NotFound => return Ok(Step::Clean),
            Search::Invalid(reason) => return Ok(Step::Failed(reason)),
            Search::Found(_, slot) => match slot.child {
                None => return Ok(Step::Clean),
                Some(vcn) => read_block(&mut volume, &target, vcn)?.is_some(),
            },
        }
    };
    if valid {
        return Ok(Step::Clean);
    }
    salvage_index(context, &target, "subtree")
}

/// NTFS_SPOTFIX_COMMANDS::IndexOffset (and IndexOffsetIndexRoot for offset 0
/// of the root): the entry chain of one node up to the logged offset.
pub(super) fn index_offset(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return Ok(Step::Failed("index root is corrupt"));
    }
    let at = payload_after_attribute(record)?;
    let bytes = record.bytes();
    let vcn = u64_at(bytes, at)?;
    let lcn = u64_at(bytes, at + 8)?;
    let offset = u32_at(bytes, at + 20)? as usize;
    let (node, header) = if vcn != NO_CHILD {
        let Some(block) = target.geometry.block_of(vcn) else {
            return Ok(Step::Clean);
        };
        let mut volume = context.volume()?;
        if lcn != NO_CHILD && lcn != 0 {
            let allocation = target.record()?.stream(ATTR_INDEX_ALLOCATION, I30)?;
            let cluster = block * target.geometry.block_bytes as u64 / u64::from(context.boot.cluster_bytes);
            let mapped = ntfs_rs::runlist::DataRuns::new(allocation.data_runs()?, 0)
                .filter_map(|run| run.ok())
                .find(|run| (run.vcn..run.vcn + run.len).contains(&cluster))
                .and_then(|run| run.lcn.map(|lcn| lcn + cluster - run.vcn));
            if mapped != Some(lcn) {
                return Ok(Step::Failed("logged cluster does not map the logged index block"));
            }
        }
        let Some(node) = read_block(&mut volume, &target, vcn)? else {
            return Ok(Step::Failed("logged index block is invalid"));
        };
        (node, BLOCK_HEADER)
    } else {
        if offset == 0 {
            // IndexOffsetIndexRoot corrects collation and block geometry by
            // index name; IndexVerify has already accepted those fields.
            return Ok(Step::Clean);
        }
        (target.root_value()?.unwrap(), ROOT_HEADER)
    };
    let limit = node.len();
    let mut entry_offset = u32_at(&node, header)? as usize;
    let mut at = header + entry_offset;
    if entry_slot(target.collation, &node, at, limit).is_none() {
        return Ok(Step::Failed("first index entry is corrupt"));
    }
    let last = loop {
        let slot = entry_slot(target.collation, &node, at, limit).unwrap();
        if offset >= FIRST_ENTRY_OFFSET && entry_offset == offset {
            let large = node[header + 12] & NODE_LARGE != 0;
            let bad_child = match slot.child {
                Some(vcn) if vcn != NO_CHILD => {
                    let mut volume = context.volume()?;
                    read_block(&mut volume, &target, vcn)?.is_none()
                }
                _ => false,
            };
            if large != slot.child.is_some() || bad_child {
                return salvage_index(context, &target, "entry child");
            }
        }
        if slot.end {
            break slot;
        }
        let next = at + slot.len;
        if entry_slot(target.collation, &node, next, limit).is_none() {
            // Windows turns the previous entry into the END entry, losing it
            // and every later entry of the node.
            if entry_offset + slot.len == offset {
                return salvage_index(context, &target, "truncation");
            }
            return Ok(Step::Failed("index entry corruption is not at the logged offset"));
        }
        entry_offset += slot.len;
        at = next;
    };
    let end = last.at + last.len - header;
    let used = u32_at(&node, header + 4)? as usize;
    let allocated = u32_at(&node, header + 8)? as usize;
    if used != end || allocated != limit - header || (vcn == NO_CHILD && used != allocated) {
        return salvage_index(context, &target, "header sizes");
    }
    Ok(Step::Clean)
}

/// NTFS_SPOTFIX_COMMANDS::IndexEntry: find the key; delete the entry when its
/// target is stale or corrupt or has no matching FILE_NAME.
pub(super) fn index_entry(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return Ok(Step::Failed("index root is corrupt"));
    }
    let Some(key) = request_key(record, &target)? else {
        return Ok(Step::Failed("index key is malformed"));
    };
    let doomed = {
        let mut volume = context.volume()?;
        let (node, slot) = match search(&mut volume, &target, &key)? {
            Search::NotFound => return Ok(Step::Clean),
            Search::Invalid(reason) => return Ok(Step::Failed(reason)),
            Search::Found(node, slot) => (node, slot),
        };
        let entry = slot.leaf(&node);
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        if entry_live(&mut volume, &mft, &target, &entry, &mut LiveNames::new())? {
            return Ok(Step::Clean);
        }
        entry
    };
    let entries = {
        let mut volume = context.volume()?;
        match walk(&mut volume, &target, false)? {
            Ok(entries) => entries,
            Err(reason) => return Ok(Step::Failed(reason)),
        }
    };
    let before = entries.len();
    let entries: Vec<_> = entries.into_iter().filter(|entry| *entry != doomed).collect();
    if entries.len() + 1 != before {
        return Ok(Step::Failed("index entry to delete is not unique"));
    }
    println!("spotfix_index_entry directory={} deleted_reference={:#x}", target.number(), u64_at(&doomed, 0)?);
    // The deleted entry names no live file, so the scan cannot restore it.
    let entries = with_orphans(context, &target, entries)?;
    rebuild(context, &target, entries)
}

/// NTFS_SPOTFIX_COMMANDS::IndexOrder: SortIndex over the whole index.
pub(super) fn index_order(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return Ok(Step::Failed("index root is corrupt"));
    }
    sort_index(context, &target)
}

/// NTFS_SPOTFIX_COMMANDS::IndexSort: the logged block (a VCN) must validate;
/// a leaf is clean; otherwise SortIndex over the whole index.
pub(super) fn index_sort(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return Ok(Step::Failed("index root is corrupt"));
    }
    let at = payload_after_attribute(record)?;
    let vcn = u64_at(record.bytes(), at)?;
    let count = u32_at(record.bytes(), at + 8)? as usize;
    let node = {
        let mut volume = context.volume()?;
        match read_block(&mut volume, &target, vcn)? {
            Some(node) => node,
            None => return Ok(Step::Failed("logged index block is invalid")),
        }
    };
    if node[BLOCK_HEADER + 12] & NODE_LARGE == 0 {
        return Ok(Step::Clean);
    }
    let mut at = BLOCK_HEADER + u32_at(&node, BLOCK_HEADER)? as usize;
    for _ in 0..count {
        match entry_slot(target.collation, &node, at, node.len()) {
            Some(slot) if !slot.end => at += slot.len,
            _ => return Ok(Step::Failed("logged index entry is corrupt")),
        }
    }
    if entry_slot(target.collation, &node, at, node.len()).is_none() {
        return Ok(Step::Failed("logged index entry is corrupt"));
    }
    sort_index(context, &target)
}

/// NTFS_SPOTFIX_COMMANDS::IndexCycle: confirm each logged block holds a down
/// pointer to the next (the last to the first). FixIndexCycle cuts the closing
/// pointer and reinserts that entry as a leaf; for an END entry it first moves
/// the previous entry's child into the END entry. The rebuilt index holds
/// every reachable entry once, with no block reached twice, plus the live
/// entries of the subtree the closing pointer orphaned.
pub(super) fn index_cycle(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let target = match prologue(context, record)? {
        Ok(target) => target,
        Err(step) => return Ok(step),
    };
    if !target.root_good {
        return Ok(Step::Failed("index root is corrupt"));
    }
    let at = payload_after_attribute(record)?;
    let bytes = record.bytes();
    let count = u32_at(bytes, at)? as usize;
    let vcns = (0..count).map(|i| u64_at(bytes, at + 4 + i * 8)).collect::<ntfs_rs::Result<Vec<_>>>()?;
    if !target.has_allocation {
        return Ok(Step::Failed("index has no allocation"));
    }
    {
        let mut volume = context.volume()?;
        for (i, &vcn) in vcns.iter().enumerate() {
            let next = vcns[(i + 1) % count];
            let Some(node) = read_block(&mut volume, &target, vcn)? else {
                return Ok(Step::Failed("logged index block is invalid"));
            };
            if node[BLOCK_HEADER + 12] & NODE_LARGE == 0 {
                return Ok(Step::Clean);
            }
            let mut at = BLOCK_HEADER + u32_at(&node, BLOCK_HEADER)? as usize;
            loop {
                let len = usize::from(u16_at(&node, at + 8)?);
                let key_len = usize::from(u16_at(&node, at + 10)?);
                let flags = u16_at(&node, at + 12)?;
                if len < key_len + ENTRY_BYTES || at + len > node.len() {
                    return Ok(Step::Failed("index entry in the cycle is corrupt"));
                }
                if flags & ENTRY_CHILD != 0 && len >= ENTRY_BYTES + 8 && u64_at(&node, at + len - 8)? == next {
                    break;
                }
                if flags & ENTRY_END != 0 {
                    return Ok(Step::Clean);
                }
                at += len;
            }
        }
    }
    // Every reachable entry stays, as after FixIndexCycle. The subtree the
    // closing pointer replaced is unreachable: its live entries are salvaged.
    let entries = {
        let mut volume = context.volume()?;
        match walk(&mut volume, &target, true)? {
            Ok(entries) => entries,
            Err(reason) => return Ok(Step::Failed(reason)),
        }
    };
    let entries = with_orphans(context, &target, entries)?;
    rebuild(context, &target, entries)
}
