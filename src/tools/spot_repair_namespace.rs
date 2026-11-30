//! Module: recovery_io::spot_repair::namespace
//! Purpose: Connect, BreakCycle and OrphanChildFrs spot repairs.
//! Created: 2026-11-28
//! Architecture: Each handler mirrors one untfs.dll NTFS_SPOTFIX_COMMANDS method.
//!     A command stages into a fork of the run's plan and publishes it only
//!     when the whole command succeeds, so a failed command leaves nothing half
//!     done. Index keys are added and removed through the index module's
//!     editor: the named index is read whole, edited as a list and rebuilt in
//!     its existing allocation, never from a volume-wide cluster search.

use super::family::{Effects, Family};
use super::index::{entry_key, Edit, ENTRY_BYTES};
use super::*;
use ntfs_rs::bytes::u16_at;
use ntfs_rs::corruption::{ConnectRequest, CONNECT_CURRENT_PARENT};
use ntfs_rs::index_tree::{directory_entry, reparse_entry};
use ntfs_rs::mft::{record_layout, system_record, ATTR_FILE_NAME, ATTR_OBJECT_ID};
use ntfs_rs::record_edit::{p16, p64};
use std::rc::Rc;

#[cfg(test)]
#[path = "../tests/checker/spot_namespace.rs"]
mod tests;

const I30: &[u8] = ntfs_rs::index_tree::I30;
const OBJECT_ID_INDEX: &[u8] = b"$\0O\0";
const REPARSE_INDEX: &[u8] = ntfs_rs::index_tree::R;
const OBJECT_ID_TABLE: &[u8] = b"$\0O\0b\0j\0I\0d\0";
const ATTR_REPARSE_POINT: u32 = 0xc0;
// BreakCycle counts 0x7fff parent steps before it gives up (1800795f0:96-170).
const CYCLE_STEPS: u32 = 0x7fff;
// OrphanChildFrs rewrites these as generic system records (180083b20:93).
const GENERIC_SYSTEM_RECORDS: std::ops::RangeInclusive<u64> = 11..=15;
const NAME_HEADER: usize = 66;
const NAME_LENGTH: usize = 64;
const NAME_NAMESPACE: usize = 65;
const NAMESPACE_MASK: u8 = 3;
const NAMESPACE_DOS: u8 = 2;
const NAMESPACE_POSIX: u8 = 0;
const DUPLICATED: std::ops::Range<usize> = 8..64;
const RESIDENT_INDEXED: u8 = 1;
const ENTRY_LENGTH: usize = 8;
const ENTRY_KEY_LENGTH: usize = 10;
const GUID_BYTES: usize = 16;
// ReconnectObjId builds 0x58-byte entries: data offset 0x20, 0x38 data bytes,
// the child reference first (180087710:62-70).
const OBJECT_ID_ENTRY: usize = 0x58;
const OBJECT_ID_DATA: usize = 0x20;
const OBJECT_ID_DATA_BYTES: usize = 0x38;
const REFERENCE_BYTES: usize = 8;
const REPARSE_ENTRY_BYTES: usize = 32;
const REPARSE_VALUE_BYTES: std::ops::RangeInclusive<u64> = 0xc..=0x4000;
const REPARSE_TAG_BYTES: usize = 4;

pub(super) fn orphan_children(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let references = record
        .orphan_children()?
        .ok_or_else(|| reject("not an orphan-children record"))?
        .collect::<ntfs_rs::Result<Vec<_>>>()?;
    let mut work = context.fork()?;
    let step = orphans(&mut work, &references)?;
    publish_if_fixed(context, work, &step);
    Ok(step)
}

pub(super) fn connect(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let request = record.connect()?.ok_or_else(|| reject("not a connect record"))?;
    let mut work = context.fork()?;
    let step = connect_children(&mut work, request)?;
    publish_if_fixed(context, work, &step);
    Ok(step)
}

pub(super) fn break_cycle(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let request = record.break_cycle()?.ok_or_else(|| reject("not a break-cycle record"))?;
    let mut work = context.fork()?;
    let step = cycle(&mut work, request.child_reference, request.parent_reference)?;
    publish_if_fixed(context, work, &step);
    Ok(step)
}

/// A command's fork reaches the run only when the command fixed something; a
/// command that gives up returns early and its fork is dropped.
fn publish_if_fixed<'a>(context: &mut Context<'a>, work: Context<'a>, step: &Step) {
    if matches!(step, Step::Fixed) {
        context.adopt(work);
    }
}

// ----- FILE_NAME values -----------------------------------------------------

type Names = Vec<(Vec<u8>, u8)>;

fn family_names(logical: &[u8]) -> io::Result<Names> {
    let mut names = Vec::new();
    for attribute in MftRecord::from_decoded(logical)?.attributes() {
        let attribute = attribute?;
        if attribute.kind != ATTR_FILE_NAME {
            continue;
        }
        if attribute.nonresident {
            return give_up("filename attribute is nonresident");
        }
        let value = attribute.resident_value()?;
        if value.len() < NAME_HEADER || value.len() != NAME_HEADER + 2 * usize::from(value[NAME_LENGTH]) {
            return give_up("filename attribute is malformed");
        }
        names.push((value.to_vec(), attribute.resident_flags()?));
    }
    Ok(names)
}

fn name_parent(value: &[u8]) -> io::Result<u64> {
    Ok(u64_at(value, 0)?)
}

fn name_text(value: &[u8]) -> io::Result<&[u8]> {
    let length = 2 * usize::from(*value.get(NAME_LENGTH).ok_or_else(|| invalid(ntfs_rs::Error::Truncated))?);
    value.get(NAME_HEADER..NAME_HEADER + length).ok_or_else(|| invalid(ntfs_rs::Error::Truncated))
}

fn filename_value(parent: u64, information: &[u8], text: &str, namespace: u8) -> Vec<u8> {
    let text: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut value = vec![0; NAME_HEADER + text.len()];
    value[..8].copy_from_slice(&parent.to_le_bytes());
    value[DUPLICATED].copy_from_slice(information);
    value[NAME_LENGTH] = (text.len() / 2) as u8;
    value[NAME_NAMESPACE] = namespace;
    value[NAME_HEADER..].copy_from_slice(&text);
    value
}

fn duplicated_information<R: ReadAt>(volume: &mut Volume<R>, logical: &[u8]) -> io::Result<Vec<u8>> {
    match ntfs_rs::filename_metadata::duplicated_information(volume, &MftRecord::from_decoded(logical)?) {
        Ok(information) => Ok(information.to_vec()),
        Err(_) => give_up("child has no usable standard information"),
    }
}

/// Publish a family's complete FILE_NAME set: names that no longer belong
/// leave their records (DeleteResidentAttribute), new ones are inserted as
/// InsertIntoFile does (Family::insert: the base, a child with room, or a new
/// extension record), names that stay are untouched. The MFT header counts
/// every FILE_NAME attribute, a separate DOS alias included (as
/// DeleteIndexFileName does at 0x18007b887..0x18007b89a). The Effects
/// publish any clusters a nonresident attribute list took.
fn store_names<R: ReadAt>(
    allocation: super::family::Allocation,
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    family: RepairFamily,
    names: &Names,
    extra: &mut RepairPlan,
) -> io::Result<Effects> {
    let count = u16::try_from(names.len()).map_err(|_| reject("filename count exceeds its field"))?;
    let mut edit = Family::open(allocation.clone(), volume, family.reference, family.members)?;
    let mut wanted: Vec<&(Vec<u8>, u8)> = names.iter().collect();
    for (member, id) in edit.find(ATTR_FILE_NAME, &[])? {
        let at = edit.offset(member, id)?;
        let attribute = MftRecord::from_decoded(&edit.map[&member].1)?.attribute_at(at)?;
        let current = (attribute.resident_value()?.to_vec(), attribute.resident_flags()?);
        match wanted.iter().position(|name| **name == current) {
            Some(position) => {
                wanted.remove(position);
            }
            None => edit.remove(member, id, &mut Vec::new())?,
        }
    }
    for (value, flags) in wanted {
        let mut attribute = StreamChange::resident(ATTR_FILE_NAME, &[], value)?.attribute.unwrap();
        attribute[ntfs_rs::mft::attribute_layout::RESIDENT_FLAGS_OFFSET] = *flags;
        edit.insert(volume, mft, &attribute)?;
    }
    p16(edit.base(), record_layout::LINK_COUNT_OFFSET, count)?;
    edit.stage(volume, mft, extra)
}

// ----- Index keys -----------------------------------------------------------

enum Presence {
    Missing,
    /// This record already holds an entry with exactly this name.
    Present,
    /// The name is indexed for another record.
    Conflict,
}

/// Whether reference holds this exact filename in the index, or another record does.
fn presence(index: &Edit, value: &[u8], reference: u64) -> io::Result<Presence> {
    let text = name_text(value)?;
    let mut conflict = false;
    for entry in index.matches(value) {
        if u64_at(entry, 0)? != reference {
            conflict = true;
        } else if name_text(entry_key(entry))? == text {
            return Ok(Presence::Present);
        }
    }
    Ok(if conflict { Presence::Conflict } else { Presence::Missing })
}

fn directory_entry_bytes(reference: u64, value: &[u8]) -> io::Result<Vec<u8>> {
    let mut entry = vec![0; ENTRY_BYTES + value.len() + 8];
    let length = directory_entry(reference, value, &mut entry)?;
    entry.truncate(length);
    Ok(entry)
}

fn object_id_entry(guid: &[u8], child: u64) -> io::Result<Vec<u8>> {
    let mut entry = vec![0; OBJECT_ID_ENTRY];
    p16(&mut entry, 0, OBJECT_ID_DATA as u16)?;
    p16(&mut entry, 2, OBJECT_ID_DATA_BYTES as u16)?;
    p16(&mut entry, ENTRY_LENGTH, OBJECT_ID_ENTRY as u16)?;
    p16(&mut entry, ENTRY_KEY_LENGTH, GUID_BYTES as u16)?;
    entry[ENTRY_BYTES..ENTRY_BYTES + GUID_BYTES].copy_from_slice(guid);
    p64(&mut entry, OBJECT_ID_DATA, child)?;
    Ok(entry)
}

fn reparse_point_entry(tag: u32, child: u64) -> io::Result<Vec<u8>> {
    let mut entry = vec![0; REPARSE_ENTRY_BYTES];
    let length = reparse_entry(tag, child, &mut entry)?;
    entry.truncate(length);
    Ok(entry)
}

// ----- Connect --------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reconnect {
    FileName,
    ObjectId,
    Reparse,
}

// Connect (180079d60): verify the parent, verify its named index, then
// reconnect each child in order (Reconnect 180086cac dispatches on the name).
fn connect_children(work: &mut Context<'_>, request: ConnectRequest<'_>) -> io::Result<Step> {
    let parent = request.parent_reference;
    let target = match request.name {
        I30 => Reconnect::FileName,
        OBJECT_ID_INDEX => Reconnect::ObjectId,
        REPARSE_INDEX => Reconnect::Reparse,
        _ => return give_up("connect names an unsupported index"),
    };
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = match frs_verify(&mut volume, &mft, parent, false)? {
        Frs::NotApplicable => return Ok(Step::Clean),
        Frs::Corrupt(_) => return give_up("connect parent does not verify"),
        Frs::Live(family) => family,
    };
    // Reconnect sends $O only to $Extend\$ObjId (180086cac:69-76).
    if target == Reconnect::ObjectId && !object_id_table(&family)? {
        return give_up("object id connect parent is not $ObjId");
    }
    let upcase: Rc<[u8]> =
        if target == Reconnect::FileName { load_upcase(&mut volume, &mft)?.into() } else { Rc::new([]) };
    // A parent index that fails IndexVerify is replaced by a new one holding
    // its salvageable entries (Windows: an empty one, 180079d60:180-220).
    let mut index = Edit::open_or_salvage(&mut volume, family, request.name, &upcase)?;
    let prior = request.target_reference;
    let children = request.references().collect::<ntfs_rs::Result<Vec<_>>>()?;
    // Windows re-points a name away from the prior parent without reading that
    // parent; a valid prior parent that still indexes it would keep a stale
    // key, which is removed here (what its next full check would do).
    let mut prior_index = None;
    if target == Reconnect::FileName
        && prior != CONNECT_CURRENT_PARENT
        && reference_number(prior) != reference_number(parent)
        && children.iter().all(|child| reference_number(*child) != reference_number(prior))
    {
        if let Frs::Live(family) = frs_verify(&mut volume, &mft, prior, false)? {
            prior_index = optional(Edit::open(&mut volume, family, I30, &upcase))?;
        }
    }
    drop(volume);
    let mut changed = false;
    for child in children {
        crate::cancellation::checkpoint()?;
        if reference_number(child) == reference_number(parent) {
            return give_up("connect child is its own parent");
        }
        changed |= match target {
            Reconnect::FileName => {
                let indexes = Indexes { parent: &mut index, prior: prior_index.as_mut() };
                let staged = reconnect_filename(work, indexes, &upcase, parent, prior, child)?;
                if let Some((store, effects)) = staged.store {
                    work.commit(store)?;
                    effects.publish(work)?;
                    work.touched.records.insert(reference_number(child));
                }
                staged.changed
            }
            Reconnect::ObjectId => reconnect_object_id(work, &mut index, child)?,
            Reconnect::Reparse => reconnect_reparse_point(work, &mut index, child)?,
        };
    }
    // Each rebuild marks its record (and directory) touched.
    let index_changed = index.publish(work)?;
    if let Some(prior_index) = prior_index {
        prior_index.publish(work)?;
    }
    Ok(if changed || index_changed { Step::Fixed } else { Step::Clean })
}

/// An index that fails to open or verify is left alone.
fn optional(result: io::Result<Edit>) -> io::Result<Option<Edit>> {
    match result {
        Ok(index) => Ok(Some(index)),
        Err(error) if error.get_ref().is_some_and(|inner| inner.is::<GiveUp>()) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The parent's index, and the prior parent's when it verifies.
struct Indexes<'a> {
    parent: &'a mut Edit,
    prior: Option<&'a mut Edit>,
}

/// Whether child is an ancestor of directory along single parent names; an
/// ambiguous or unreadable step proves nothing.
fn ancestor<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>, directory: u64, child: u64) -> io::Result<bool> {
    let mut current = directory;
    for _ in 0..CYCLE_STEPS {
        if reference_number(current) == reference_number(child) {
            return Ok(true);
        }
        if reference_number(current) == system_record::ROOT {
            return Ok(false);
        }
        let Ok(family) = RepairFamily::load(volume, mft, reference_number(current)) else {
            return Ok(false);
        };
        let Ok(names) = family_names(&family.logical) else {
            return Ok(false);
        };
        let up: Vec<_> = names
            .iter()
            .filter(|(value, _)| value[NAME_NAMESPACE] & NAMESPACE_MASK != NAMESPACE_DOS)
            .map(|(value, _)| name_parent(value))
            .collect::<io::Result<_>>()?;
        let [next] = up[..] else {
            return Ok(false);
        };
        current = next;
    }
    Ok(false)
}

fn object_id_table(family: &RepairFamily) -> io::Result<bool> {
    for (value, _) in family_names(&family.logical)? {
        if reference_number(name_parent(&value)?) == system_record::EXTEND && name_text(&value)? == OBJECT_ID_TABLE {
            return Ok(true);
        }
    }
    Ok(false)
}

enum Prior {
    /// The prior parent is valid and indexes the child under this name.
    Indexed,
    Invalid,
}

// VerifyParent (18008901c): a prior parent that is stale or does not index
// the child under this name is invalid; one whose index does not verify
// makes the command fail.
fn verify_prior<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    upcase: &Rc<[u8]>,
    value: &[u8],
    child: u64,
) -> io::Result<Prior> {
    let family = match frs_verify(volume, mft, name_parent(value)?, false)? {
        Frs::NotApplicable => return Ok(Prior::Invalid),
        // Windows deletes a name whose parent fails FrsVerify; keep it and stop.
        Frs::Corrupt(_) => return give_up("prior parent does not verify"),
        Frs::Live(family) => family,
    };
    let index = Edit::open(volume, family, I30, upcase)?;
    for entry in index.matches(value) {
        if u64_at(entry, 0)? == child {
            return Ok(Prior::Indexed);
        }
    }
    Ok(Prior::Invalid)
}

/// A child's changes: whether anything changed, and its staged family store.
struct Staged {
    changed: bool,
    store: Option<(RepairPlan, Effects)>,
}

// ReconnectFileName (180086f28).
fn reconnect_filename(
    work: &Context<'_>,
    indexes: Indexes<'_>,
    upcase: &Rc<[u8]>,
    parent: u64,
    prior: u64,
    child: u64,
) -> io::Result<Staged> {
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = match frs_verify(&mut volume, &mft, child, false)? {
        Frs::NotApplicable => return Ok(Staged { changed: false, store: None }),
        Frs::Corrupt(_) => return give_up("connect child does not verify"),
        Frs::Live(family) => family,
    };
    let directory = MftRecord::from_decoded(&family.logical)?.flags()? & record_layout::DIRECTORY != 0;
    let information = duplicated_information(&mut volume, &family.logical)?;
    let original = family_names(&family.logical)?;
    let mut names = original.clone();
    let mut inserts = Vec::new();
    let Indexes { parent: index, prior: mut prior_index } = indexes;
    if prior != CONNECT_CURRENT_PARENT {
        // Names claiming the prior parent move here when this index lacks
        // them (180086f28:134-165); a child without names fails (:89-92).
        if names.is_empty() {
            return give_up("connect child has no filename");
        }
        for (value, _) in &mut names {
            if name_parent(value)? != prior {
                continue;
            }
            let mut key = value.clone();
            key[..8].copy_from_slice(&parent.to_le_bytes());
            key[DUPLICATED].copy_from_slice(&information);
            match presence(index, &key, child)? {
                Presence::Present => continue,
                // Windows leaves the stale claim when the name is taken here.
                Presence::Conflict => return give_up("reconnected name is indexed for another record"),
                Presence::Missing => {}
            }
            if parent != prior {
                // A verified prior parent drops its key for the moved name.
                if let Some(prior_index) = prior_index.as_deref_mut() {
                    if let Presence::Present = presence(prior_index, value, child)? {
                        prior_index.delete(value, child)?;
                    }
                }
                value.clone_from(&key);
            }
            inserts.push(key);
        }
        return finish_filename(
            work.allocation.clone(),
            work.plan.length,
            volume,
            &mft,
            family,
            &original,
            &names,
            index,
            &inserts,
            child,
        );
    }
    // Names under other parents keep the child when that parent is valid and
    // indexes it (stop, success); otherwise they are deleted (:177-194).
    let mut at = 0;
    while at < names.len() {
        if name_parent(&names[at].0)? == parent {
            at += 1;
            continue;
        }
        match verify_prior(&mut volume, &mft, upcase, &names[at].0, child)? {
            Prior::Indexed => {
                return finish_filename(
                    work.allocation.clone(),
                    work.plan.length,
                    volume,
                    &mft,
                    family,
                    &original,
                    &names,
                    index,
                    &[],
                    child,
                )
            }
            Prior::Invalid => {
                names.remove(at);
            }
        }
    }
    // Windows checks one name under this parent (:104-115); each is checked
    // here so an alias keeps its key too.
    let mut here = false;
    for (value, _) in &names {
        if name_parent(value)? != parent {
            continue;
        }
        here = true;
        let mut key = value.clone();
        key[DUPLICATED].copy_from_slice(&information);
        match presence(index, &key, child)? {
            Presence::Present => {}
            Presence::Conflict => return give_up("child name is indexed for another record"),
            Presence::Missing => inserts.push(key),
        }
    }
    if !here {
        // dir_%08X.chk or file%08X.chk: the first ordinal no other record
        // holds, POSIX namespace, duplicated information from the child (:198-245).
        let mut ordinal = 0_u32;
        loop {
            if ordinal == u32::MAX {
                return give_up("no free reconnection filename");
            }
            let text = if directory { format!("dir_{ordinal:08X}.chk") } else { format!("file{ordinal:08X}.chk") };
            let value = filename_value(parent, &information, &text, NAMESPACE_POSIX);
            match presence(index, &value, child)? {
                Presence::Conflict => ordinal += 1,
                Presence::Present => {
                    names.push((value, RESIDENT_INDEXED));
                    break;
                }
                Presence::Missing => {
                    names.push((value.clone(), RESIDENT_INDEXED));
                    inserts.push(value);
                    break;
                }
            }
        }
    }
    finish_filename(
        work.allocation.clone(),
        work.plan.length,
        volume,
        &mft,
        family,
        &original,
        &names,
        index,
        &inserts,
        child,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_filename<R: ReadAt>(
    allocation: super::family::Allocation,
    length: u64,
    mut volume: Volume<R>,
    mft: &MftRecord<'_>,
    family: RepairFamily,
    original: &Names,
    names: &Names,
    index: &mut Edit,
    inserts: &[Vec<u8>],
    child: u64,
) -> io::Result<Staged> {
    // Windows reconnects a directory even under its own descendant; that
    // would cut the subtree off in a cycle, so the full check decides instead.
    if (!inserts.is_empty() || names != original)
        && MftRecord::from_decoded(&family.logical)?.flags()? & record_layout::DIRECTORY != 0
    {
        let parent = inserts.first().map(|key| name_parent(key)).transpose()?;
        let added = names.iter().filter(|name| !original.contains(name)).map(|(value, _)| name_parent(value));
        for directory in parent.into_iter().map(Ok).chain(added) {
            if ancestor(&mut volume, mft, directory?, child)? {
                return give_up("reconnection would put a directory under its own descendant");
            }
        }
    }
    for key in inserts {
        index.insert(directory_entry_bytes(child, key)?)?;
    }
    let mut store = None;
    if names != original {
        let mut extra = RepairPlan::new(length)?;
        let effects = store_names(allocation, &mut volume, mft, family, names, &mut extra)?;
        store = Some((extra, effects));
    }
    Ok(Staged { changed: store.is_some() || !inserts.is_empty(), store })
}

// ReconnectObjId (180087710): each object id must be in $O for this child.
fn reconnect_object_id(work: &Context<'_>, index: &mut Edit, child: u64) -> io::Result<bool> {
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = match frs_verify(&mut volume, &mft, child, false)? {
        Frs::NotApplicable => return Ok(false),
        Frs::Corrupt(_) => return give_up("connect child does not verify"),
        Frs::Live(family) => family,
    };
    let mut keys = Vec::new();
    for attribute in MftRecord::from_decoded(&family.logical)?.attributes() {
        let attribute = attribute?;
        if attribute.kind != ATTR_OBJECT_ID {
            continue;
        }
        if attribute.nonresident || attribute.resident_value()?.len() < GUID_BYTES {
            return give_up("object id attribute is malformed");
        }
        keys.push(attribute.resident_value()?[..GUID_BYTES].to_vec());
    }
    let mut inserted = false;
    for key in keys {
        let found = index.matches(&key).next().map(<[u8]>::to_vec);
        match found {
            None => {
                index.insert(object_id_entry(&key, child)?)?;
                inserted = true;
            }
            // Windows also rejects data shorter than 0x48 bytes (0x180087896),
            // which its own 0x38-byte entries are; a well-formed entry for this
            // child is accepted as present here.
            Some(entry) => {
                let (offset, bytes) = (usize::from(u16_at(&entry, 0)?), usize::from(u16_at(&entry, 2)?));
                if offset + bytes > usize::from(u16_at(&entry, ENTRY_LENGTH)?)
                    || bytes < REFERENCE_BYTES
                    || u64_at(&entry, OBJECT_ID_DATA)? != child
                {
                    return give_up("object id is indexed for another record");
                }
            }
        }
    }
    Ok(inserted)
}

// ReconnectReparsePoint (180087a20): key {tag, child}; no reparse point fails.
fn reconnect_reparse_point(work: &Context<'_>, index: &mut Edit, child: u64) -> io::Result<bool> {
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = match frs_verify(&mut volume, &mft, child, false)? {
        Frs::NotApplicable => return Ok(false),
        Frs::Corrupt(_) => return give_up("connect child does not verify"),
        Frs::Live(family) => family,
    };
    let mut tags = Vec::new();
    for attribute in MftRecord::from_decoded(&family.logical)?.attributes() {
        let attribute = attribute?;
        if attribute.kind != ATTR_REPARSE_POINT {
            continue;
        }
        if !REPARSE_VALUE_BYTES.contains(&attribute.data_size()?) {
            return give_up("reparse point is malformed");
        }
        let mut tag = [0; REPARSE_TAG_BYTES];
        volume.read_attribute(attribute, 0, &mut tag)?;
        tags.push(u32::from_le_bytes(tag));
    }
    if tags.is_empty() {
        return give_up("connect child has no reparse point");
    }
    let mut inserted = false;
    for tag in tags {
        let entry = reparse_point_entry(tag, child)?;
        if index.matches(entry_key(&entry)).next().is_none() {
            index.insert(entry)?;
            inserted = true;
        }
    }
    Ok(inserted)
}

// ----- BreakCycle -----------------------------------------------------------

// BreakCycle (1800795f0): walk up from the parent along the single non-DOS
// name; reaching the child proves the cycle, and the child's names under the
// parent go with their index keys (DeleteIndexFileName 18007b7ac). The child
// is not reconnected elsewhere.
fn cycle(work: &mut Context<'_>, child: u64, parent: u64) -> io::Result<Step> {
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let child_family = match frs_verify(&mut volume, &mft, child, false)? {
        Frs::NotApplicable => return Ok(Step::Clean),
        Frs::Corrupt(_) => return give_up("cycle child does not verify"),
        Frs::Live(family) => family,
    };
    let parent_family = match frs_verify(&mut volume, &mft, parent, false)? {
        Frs::NotApplicable => return Ok(Step::Clean),
        Frs::Corrupt(_) => return give_up("cycle parent does not verify"),
        Frs::Live(family) => family,
    };
    let mut current = parent;
    let mut steps = 0;
    while reference_number(current) != reference_number(child) {
        if reference_number(current) == system_record::ROOT {
            return Ok(Step::Clean);
        }
        steps += 1;
        if steps == CYCLE_STEPS {
            return give_up("cycle walk exceeded its step limit");
        }
        let Ok(family) = RepairFamily::load(&mut volume, &mft, reference_number(current)) else {
            return give_up("cycle walk cannot read a record");
        };
        let mut up = Vec::new();
        for (value, _) in family_names(&family.logical)? {
            if value[NAME_NAMESPACE] & NAMESPACE_MASK != NAMESPACE_DOS {
                up.push(name_parent(&value)?);
            }
        }
        let [next] = up[..] else {
            return give_up("cycle walk needs exactly one parent name");
        };
        current = next;
    }
    let names = family_names(&child_family.logical)?;
    drop(child_family);
    let (removed, kept): (Names, Names) =
        names.into_iter().partition(|(value, _)| name_parent(value).is_ok_and(|p| p == parent));
    if removed.is_empty() {
        return Ok(Step::Clean);
    }
    // Windows leaves the child nameless and unreachable; refuse that instead,
    // so the forced full check reconnects it with its subtree.
    if kept.is_empty() {
        return give_up("breaking the cycle would leave the child without a name");
    }
    let upcase: Rc<[u8]> = load_upcase(&mut volume, &mft)?.into();
    let mut index = Edit::open(&mut volume, parent_family, I30, &upcase)?;
    for (value, _) in &removed {
        index.delete(value, child)?;
    }
    drop(volume);
    index.publish(work)?;
    // Reload: with a self-cycle the child and parent share records.
    let mut volume = work.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = RepairFamily::load(&mut volume, &mft, reference_number(child))?;
    let kept: Names = family_names(&family.logical)?
        .into_iter()
        .filter(|(value, _)| name_parent(value).is_ok_and(|p| p != parent))
        .collect();
    let mut extra = work.staging()?;
    let effects = store_names(work.allocation.clone(), &mut volume, &mft, family, &kept, &mut extra)?;
    drop(volume);
    work.commit(extra)?;
    effects.publish(work)?;
    work.touched.records.extend([reference_number(child), reference_number(parent)]);
    work.touched.directories.insert(reference_number(parent));
    Ok(Step::Fixed)
}

// ----- OrphanChildFrs -------------------------------------------------------

// OrphanChildFrs (180083b20): an extension whose base is stale, or whose base
// list does not name it exactly, loses its in-use flag, base reference and
// MFT bitmap bit (:134-138); its sequence number stays.
fn orphans(work: &mut Context<'_>, references: &[u64]) -> io::Result<Step> {
    let mut fixed = false;
    for &child in references {
        crate::cancellation::checkpoint()?;
        let mut volume = work.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let number = reference_number(child);
        // FrsVerifyChild (18007d160): range, allocation, an extension and its
        // generation decide applicability; the in-use flag is not read.
        let Some(raw) = allocated_record(&mut volume, &mft, number)? else {
            continue;
        };
        let mut decoded = raw.clone();
        let (base, empty) = {
            let Ok(record) = MftRecord::parse(&mut decoded, volume.boot.bytes_per_sector) else {
                return give_up("orphan candidate does not verify");
            };
            if record.base_file_reference()? == record_layout::NO_BASE_REFERENCE
                || record.sequence_number()? != reference_sequence(child)
            {
                continue;
            }
            (record.base_file_reference()?, record.attributes().next().is_none())
        };
        match frs_verify(&mut volume, &mft, base, false)? {
            Frs::Live(family) => {
                if lists_member(&mut volume, &family, child)? {
                    continue;
                }
            }
            // Windows treats an unverifiable base as absent and retires the
            // child; keep it for the full check instead.
            Frs::Corrupt(_) => return give_up("orphan candidate's base does not verify"),
            Frs::NotApplicable => {}
        }
        // Retiring or rewriting a record that still holds attributes would
        // discard their values or leak their clusters; Windows does it anyway.
        if !empty {
            return give_up("orphaned extension still holds attributes");
        }
        let mut extra = work.staging()?;
        let mut after = if GENERIC_SYSTEM_RECORDS.contains(&number) {
            // InitializeGenericSystemFrs and NTFS_FRS_STRUCTURE::Write
            // (180083b20:92-127). NTFS_BITMAP::RecordAllocated changes nothing:
            // FrsVerifyChild only reaches here with the MFT bit set.
            generic_system_record(volume.boot.record_bytes as usize, number, reference_sequence(child))?
        } else {
            let mut after = decoded;
            retire_record(&mut volume, &mft, number, &raw, &mut after, &mut extra, true)?;
            p64(&mut after, record_layout::BASE_REFERENCE_OFFSET, record_layout::NO_BASE_REFERENCE)?;
            after
        };
        ntfs_rs::record_edit::validate(&after)?;
        protect_mft_record(&mut after, volume.boot.bytes_per_sector)?;
        repair_record_patch(&mut volume, mft.stream(ATTR_DATA, &[])?, number, &raw, &after, &mut extra)?;
        drop(volume);
        work.commit(extra)?;
        fixed = true;
    }
    Ok(if fixed { Step::Fixed } else { Step::Clean })
}

/// Attributes of NTFS_FILE_RECORD_SEGMENT::InitializeGenericSystemFrs
/// (180022474): $STANDARD_INFORMATION (0x30 bytes, HIDDEN | SYSTEM, the four
/// times set below), the canned security descriptor #3 (AddSecurityDescriptor)
/// and an empty $DATA, attribute IDs 0, 2, 1. Byte-identical to the record a
/// Windows /spotfix wrote for an orphaned record 12 apart from the times.
const GENERIC_SYSTEM_ATTRIBUTES: &str = concat!(
    "10000000480000000000180000000000300000001800000000000000000000000000000000000000000000000000000000000000",
    "0000000006000000000000000000000000000000",
    "50000000800000000000180000000200640000001800000001000480480000005400000000000000140000000200340002000000",
    "000014009f011200010100000000000512000000000018009f011200010200000000000520000000200200000101000000000005",
    "120000000102000000000005200000002002000000000000",
    "800000001800000000001800000001000000000018000000",
    "ffffffff00000000",
);
const SI_TIMES: std::ops::Range<usize> = 0x18..0x38;

/// A generic system file record: in use, no base, next attribute ID 3.
fn generic_system_record(record_bytes: usize, number: u64, sequence: u16) -> io::Result<Vec<u8>> {
    use ntfs_rs::record_edit::p32;
    let attributes: Vec<u8> = (0..GENERIC_SYSTEM_ATTRIBUTES.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&GENERIC_SYSTEM_ATTRIBUTES[at..at + 2], 16).unwrap())
        .collect();
    let count = record_bytes / 512 + 1;
    let usa = ntfs_rs::mft::record_layout::CURRENT_USA as usize;
    let first = (usa + count * 2).next_multiple_of(8);
    let mut record = vec![0; record_bytes];
    record[..4].copy_from_slice(b"FILE");
    p16(&mut record, record_layout::USA_OFFSET, usa as u16)?;
    p16(&mut record, record_layout::USA_COUNT_OFFSET, count as u16)?;
    p16(&mut record, record_layout::SEQUENCE_OFFSET, sequence)?;
    p16(&mut record, record_layout::FIRST_ATTRIBUTE_OFFSET, first as u16)?;
    p16(&mut record, record_layout::FLAGS_OFFSET, record_layout::IN_USE)?;
    p32(&mut record, 0x18, (first + attributes.len()) as u32)?;
    p32(&mut record, 0x1c, record_bytes as u32)?;
    p16(&mut record, 0x28, 3)?;
    p32(&mut record, 0x2c, number as u32)?;
    record[first..first + attributes.len()].copy_from_slice(&attributes);
    let since_1601 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64 / 100)
        + 116_444_736_000_000_000;
    for at in SI_TIMES.step_by(8) {
        p64(&mut record, first + at, since_1601)?;
    }
    Ok(record)
}

// FindChildFrsReference (18007bdb4): an entry with this exact segment reference.
fn lists_member<R: ReadAt>(volume: &mut Volume<R>, family: &RepairFamily, child: u64) -> io::Result<bool> {
    const LIST_LENGTH: usize = 4;
    const LIST_REFERENCE: usize = 16;
    const LIST_MINIMUM: usize = 26;
    let base = &family.members.get(&family.reference).ok_or_else(|| reject("family base is missing"))?.1;
    let record = MftRecord::from_decoded(base)?;
    let mut lists = record.attributes().filter(|a| a.as_ref().is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST));
    let Some(list) = lists.next().transpose()? else {
        return Ok(false);
    };
    let mut bytes = vec![0; usize::try_from(list.data_size()?).map_err(|_| reject("attribute list size"))?];
    volume.read_attribute(list, 0, &mut bytes)?;
    let mut at = 0;
    while at + LIST_MINIMUM <= bytes.len() {
        let length = usize::from(u16_at(&bytes, at + LIST_LENGTH)?);
        if length < LIST_MINIMUM {
            return give_up("base attribute list is malformed");
        }
        if u64_at(&bytes, at + LIST_REFERENCE)? == child {
            return Ok(true);
        }
        at += length;
    }
    Ok(false)
}
