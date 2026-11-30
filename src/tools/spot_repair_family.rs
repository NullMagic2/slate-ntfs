//! Module: recovery_io::spot_repair::family
//! Purpose: Edit validated record families and publish their allocation changes.
//! Created: 2026-11-30
//! Architecture: Spot handlers stage family edits through shared record encoders.
//! Context owns allocation and pending-growth state; durable RepairPlan publication
//! remains the responsibility of recovery_io.

use super::*;
use ntfs_rs::allocation::fitting_run_prefix as partition;
use ntfs_rs::bytes::u32_at;
use ntfs_rs::mft::attribute_layout as af;
use ntfs_rs::mft::{
    record_layout, MftRecord as Mft, ATTR_FILE_NAME, ATTR_INDEX_ALLOCATION, ATTR_INDEX_ROOT, ATTR_STANDARD_INFORMATION,
};
use ntfs_rs::record_edit as e;
use ntfs_rs::record_edit::attribute_room as empty_record_room;
use ntfs_rs::runlist::{DataRuns, Extent};
use std::cell::RefCell;
use std::rc::Rc;

/// Physical records of one family: reference -> (image as read, edited image).
pub(super) type Members = BTreeMap<u64, (Vec<u8>, Vec<u8>)>;

use ntfs_rs::attrlist::FAMILY_LIST_RESERVE_BYTES as MFT_BASE_RESERVE;
const MFT_DATA_RESERVE: usize = MFT_BASE_RESERVE + af::EXTENDED_HEADER_BYTES;
/// Attribute flags that give a nonresident record its compressed size.
const COMPRESSED_FLAGS: u16 = 0x80ff;
/// The resident "indexed" flag; such an attribute in a base counts a link.
const RESIDENT_INDEXED: u8 = 1;
/// The $MFT extension that InsertExternalAttributeRecord takes first for
/// $MFT's $DATA, and never for its other attributes.
const MFT_DATA_EXTENSION: u64 = 0xf;
/// Records 11-15 are reinitialized, not freed, when left empty.
const GENERIC_SYSTEM: std::ops::RangeInclusive<u64> = 11..=15;
/// ReInitializeGenericSystemFrs: hidden and system.
const GENERIC_ATTRIBUTES: u32 = 6;
const RECORD_ALIGNMENT: usize = 8;
/// NTFS time of the Unix epoch, in 100 ns units.
const NTFS_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const STANDARD_TIMES: usize = 4;
const STANDARD_ATTRIBUTES_OFFSET: usize = 0x20;
const TIME_BYTES: usize = 8;
/// A resident attribute's value offset field.
const RESIDENT_VALUE_OFFSET: usize = 0x14;
/// DUPLICATED_INFORMATION in a FILE_NAME value: times, sizes, attributes,
/// then the EA sizes or reparse tag.
const DUP_START: usize = 8;
const DUPLICATED_BYTES: usize = 0x38;
const DUP_ALLOCATED: usize = 0x20;
const DUP_DATA: usize = 0x28;
const DUP_ATTRIBUTES: usize = 0x30;
const DUP_EXTRA: usize = 0x34;
const DUPLICATED_DIRECTORY: u32 = 0x1000_0000;
const DUPLICATED_VIEW_INDEX: u32 = 0x2000_0000;
const RECORD_VIEW_INDEX: u16 = 8;
const STANDARD_BYTES: usize = 0x30;
const RESIDENT_VALUE_LENGTH: usize = 0x10;
const REPARSE_POINT: u32 = 0xc0;
const EA_INFORMATION: u32 = 0xd0;
const EA_INFORMATION_BYTES: usize = 8;
const NAME_LENGTH: usize = 0x40;
const NAME_TEXT: usize = 0x42;
/// Index header: the root value's and an INDX block's; entry fields.
const ROOT_HEADER: usize = 0x10;
const BLOCK_HEADER: usize = 0x18;
const ROOT_BLOCK_BYTES: usize = 8;
const ENTRY_HEADER: usize = 0x10;
const ENTRY_LENGTH: usize = 8;
const ENTRY_KEY_LENGTH: usize = 10;
const ENTRY_FLAGS: usize = 12;
const ENTRY_LAST: u16 = 2;
const INDEX_SIGNATURE: &[u8; 4] = b"INDX";

/// An MFT grown during this command and not yet written: NTFS_MASTER_FILE_
/// TABLE's in-memory $DATA and bitmap after Extend, which NTFS_MFT_FILE::
/// Flush writes at the end of the run.
#[derive(Clone)]
struct Growth {
    /// Mapped bytes of $MFT's $DATA before the first growth: records from
    /// here on are reached only through the grown mapping.
    old_bytes: u64,
    /// Records the MFT bitmap described before the first growth.
    old_slots: u64,
    /// $MFT's $DATA after Extend.
    data: Stream,
    /// Records taken from the grown part (their bits are set at flush).
    taken: Vec<u64>,
    /// Clusters Extend took.
    clusters: Vec<(u64, u64)>,
}

/// Allocation state belongs to one repair context, never to a worker thread.
#[derive(Clone, Default)]
pub(super) struct AllocationState {
    volume_cursor: u64,
    pending: Option<Growth>,
}

pub(super) type Allocation = Rc<RefCell<AllocationState>>;

pub(super) fn has_pending(state: &Allocation) -> bool {
    state.borrow().pending.is_some()
}

fn pending(state: &Allocation) -> Option<Growth> {
    state.borrow().pending.clone()
}

fn align(value: usize) -> usize {
    value.next_multiple_of(RECORD_ALIGNMENT)
}

/// The runs as an NTFS_EXTENT_LIST (an MCB) holds them: adjacent holes and
/// adjacent runs that continue on disk are one extent.
pub(super) fn coalesce(runs: &[Extent]) -> Vec<Extent> {
    let mut out: Vec<Extent> = Vec::with_capacity(runs.len());
    for run in runs.iter().filter(|run| run.len > 0) {
        if let Some(last) = out.last_mut() {
            let joins = last.vcn + last.len == run.vcn
                && match (last.lcn, run.lcn) {
                    (None, None) => true,
                    (Some(end), Some(lcn)) => end + last.len == lcn,
                    _ => false,
                };
            if joins {
                last.len += run.len;
                continue;
            }
        }
        out.push(*run);
    }
    out
}

fn runs_of(attribute: ntfs_rs::mft::Attribute<'_>) -> io::Result<Vec<Extent>> {
    Ok(DataRuns::new(attribute.data_runs()?, attribute.first_vcn()?).collect::<ntfs_rs::Result<Vec<_>>>()?)
}

fn end_vcn(runs: &[Extent]) -> u64 {
    runs.last().map_or(0, |run| run.vcn + run.len)
}

/// Stage `after` at stream byte `offset` through the stream's mapping.
pub(super) fn stage_mapped<R: ReadAt>(
    volume: &mut Volume<R>,
    runs: &[Extent],
    offset: u64,
    after: &[u8],
    staged: &mut RepairPlan,
) -> io::Result<()> {
    let mut done = 0_usize;
    while done < after.len() {
        let (physical, length) = mapped_span(volume, runs, offset + done as u64, after.len() - done)?;
        let mut before = vec![0; length];
        volume.read_physical(physical, &mut before)?;
        staged.push(Patch::new(physical, before, after[done..done + length].to_vec()))?;
        done += length;
    }
    Ok(())
}

/// Read stream bytes at `offset` straight through the mapping.
fn read_mapped<R: ReadAt>(volume: &mut Volume<R>, runs: &[Extent], offset: u64, out: &mut [u8]) -> io::Result<()> {
    let mut done = 0_usize;
    while done < out.len() {
        let (physical, length) = mapped_span(volume, runs, offset + done as u64, out.len() - done)?;
        volume.read_physical(physical, &mut out[done..done + length])?;
        done += length;
    }
    Ok(())
}

/// The physical offset of stream byte `position` and how many of `wanted`
/// bytes continue there.
fn mapped_span<R: ReadAt>(
    volume: &Volume<R>,
    runs: &[Extent],
    position: u64,
    wanted: usize,
) -> io::Result<(u64, usize)> {
    let cluster = u64::from(volume.boot.cluster_bytes);
    let vcn = position / cluster;
    let run = runs
        .iter()
        .find(|run| run.vcn <= vcn && vcn < run.vcn + run.len)
        .ok_or_else(|| reject("stream write past its mapping"))?;
    let lcn = run.lcn.ok_or_else(|| reject("stream write into a hole"))?;
    let span_end = (run.vcn + run.len) * cluster;
    let length = ((span_end - position) as usize).min(wanted);
    Ok(((lcn + (vcn - run.vcn)) * cluster + position % cluster, length))
}

fn ntfs_now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    NTFS_UNIX_EPOCH + (since.as_nanos() / 100) as u64
}

/// One $ATTRIBUTE_LIST entry.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    kind: u32,
    vcn: u64,
    reference: u64,
    id: u16,
    name: Vec<u8>,
}

/// A nonresident stream as NTFS_ATTRIBUTE holds it before InsertIntoFile:
/// its whole mapping from VCN zero and the sizes every piece carries.
#[derive(Clone, Debug)]
pub(super) struct Stream {
    pub(super) kind: u32,
    pub(super) name: Vec<u8>,
    pub(super) flags: u16,
    pub(super) unit: u8,
    pub(super) runs: Vec<Extent>,
    pub(super) allocated: u64,
    pub(super) data: u64,
    pub(super) initialized: u64,
}

/// Volume clusters a staged family edit takes or gives back. They are
/// published after the edit's records, as the other spot handlers do; a
/// pending MFT growth is written then too.
#[derive(Default)]
pub(super) struct Effects {
    pub(super) claimed: Vec<(u64, u64)>,
    pub(super) released: Vec<(u64, u64)>,
}

impl Effects {
    fn publish_allocations(self, context: &mut Context<'_>) -> io::Result<()> {
        for (lcn, count) in self.claimed {
            super::records::set_clusters(context, lcn, count, true)?;
        }
        for (lcn, count) in self.released {
            super::records::set_clusters(context, lcn, count, false)?;
        }
        Ok(())
    }

    pub(super) fn publish(self, context: &mut Context<'_>) -> io::Result<()> {
        self.publish_allocations(context)?;
        flush_table(context)
    }
}

/// One family being edited: its physical records, its attribute list as
/// NTFS_ATTRIBUTE_LIST holds it, and the records and clusters it takes.
pub(super) struct Family {
    allocation: Allocation,
    pub(super) reference: u64,
    pub(super) map: Members,
    /// None when the family has no list (and needs none yet).
    list: Option<Vec<Entry>>,
    list_changed: bool,
    /// The list's mapping while it is nonresident.
    list_runs: Option<Vec<Extent>>,
    /// Children in the order Windows sets them up (this+0x1c0).
    order: Vec<u64>,
    upcase: Option<Rc<[u8]>>,
    /// MFT records allocated by this edit.
    created: Vec<u64>,
    /// Clusters this edit or its caller took and must not reuse.
    blocked: Vec<(u64, u64)>,
    effects: Effects,
    /// List bytes for the list's clusters: (physical offset, bytes).
    writes: Vec<(u64, Vec<u8>)>,
}

impl Family {
    pub(super) fn load<R: ReadAt>(
        allocation: Allocation,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        number: u64,
    ) -> io::Result<Self> {
        let family = RepairFamily::load(volume, mft, number)?;
        Self::open(allocation, volume, family.reference, family.members)
    }

    /// Take a loaded family's records and read its attribute list.
    pub(super) fn open<R: ReadAt>(
        allocation: Allocation,
        volume: &mut Volume<R>,
        reference: u64,
        map: Members,
    ) -> io::Result<Self> {
        let (list, list_runs) = {
            let base = &map.get(&reference).ok_or_else(|| reject("family base is missing"))?.1;
            match Mft::from_decoded(base)?
                .attributes()
                .find(|a| a.as_ref().is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST))
            {
                None => (None, None),
                Some(attribute) => {
                    let attribute = attribute?;
                    let (bytes, runs) = if attribute.nonresident {
                        let size = attribute.data_size()?;
                        if size > ntfs_rs::attrlist::MAX_ATTRIBUTE_LIST_BYTES as u64 {
                            return give_up("attribute list is too large");
                        }
                        let mut value = vec![0; size as usize];
                        volume.read_attribute(attribute, 0, &mut value)?;
                        (value, Some(runs_of(attribute)?))
                    } else {
                        (attribute.resident_value()?.to_vec(), None)
                    };
                    let mut entries = Vec::new();
                    for entry in ntfs_rs::attrlist::AttributeList::new(&bytes) {
                        let Ok(entry) = entry else {
                            return give_up("attribute list is malformed");
                        };
                        entries.push(Entry {
                            kind: entry.kind,
                            vcn: entry.first_vcn,
                            reference: entry.file_reference,
                            id: entry.attribute_id,
                            name: entry.name_utf16le.to_vec(),
                        });
                    }
                    (Some(entries), runs)
                }
            }
        };
        Ok(Self {
            allocation,
            reference,
            map,
            list,
            list_changed: false,
            list_runs,
            order: Vec::new(),
            upcase: None,
            created: Vec::new(),
            blocked: Vec::new(),
            effects: Effects::default(),
            writes: Vec::new(),
        })
    }

    pub(super) fn base(&mut self) -> &mut Vec<u8> {
        &mut self.map.get_mut(&self.reference).unwrap().1
    }

    fn is_table(&self) -> bool {
        reference_number(self.reference) == system_record::MFT
    }

    /// Whether the family has an attribute list or extension records.
    pub(super) fn listed(&self) -> bool {
        self.list.is_some() || self.map.len() > 1
    }

    /// Whether this edit allocated MFT record `number`.
    pub(super) fn is_new(&self, number: u64) -> bool {
        self.created.contains(&number)
    }

    /// Clusters the caller found free and will claim: never handed out here.
    pub(super) fn block(&mut self, runs: &[(u64, u64)]) {
        self.blocked.extend_from_slice(runs);
    }

    /// Clusters nobody may take now: this edit's, its caller's and a
    /// pending growth's.
    fn unavailable(&self) -> Vec<(u64, u64)> {
        let mut blocked = self.blocked.clone();
        if let Some(growth) = pending(&self.allocation) {
            blocked.extend_from_slice(&growth.clusters);
        }
        blocked
    }

    /// (member, attribute id) of every attribute of kind and name.
    pub(super) fn find(&self, kind: u32, name: &[u8]) -> io::Result<Vec<(u64, u16)>> {
        let mut found = Vec::new();
        for (&member, (_, image)) in &self.map {
            for attribute in Mft::from_decoded(image)?.attributes() {
                let attribute = attribute?;
                if attribute.kind == kind && attribute.name_utf16le()? == name {
                    found.push((member, attribute.id));
                }
            }
        }
        Ok(found)
    }

    pub(super) fn offset(&self, member: u64, id: u16) -> io::Result<usize> {
        for attribute in Mft::from_decoded(&self.map[&member].1)?.attributes() {
            let attribute = attribute?;
            if attribute.id == id {
                return Ok(attribute.record_offset());
            }
        }
        Err(reject("family attribute disappeared"))
    }

    /// The member and offset of the first attribute of kind and name.
    pub(super) fn located(&self, kind: u32, name: &[u8]) -> io::Result<Option<(u64, usize)>> {
        match self.find(kind, name)?.first() {
            Some(&(member, id)) => Ok(Some((member, self.offset(member, id)?))),
            None => Ok(None),
        }
    }

    /// A nonresident stream assembled from its pieces in every member, and
    /// how many pieces it has; None when absent or resident.
    pub(super) fn stream(&self, kind: u32, name: &[u8]) -> io::Result<Option<(Stream, usize)>> {
        let mut pieces = Vec::new();
        for (_, image) in self.map.values() {
            for attribute in Mft::from_decoded(image)?.attributes() {
                let attribute = attribute?;
                if attribute.kind != kind || attribute.name_utf16le()? != name {
                    continue;
                }
                if !attribute.nonresident {
                    return Ok(None);
                }
                let unit = image[attribute.record_offset() + af::COMPRESSION_UNIT_OFFSET];
                pieces.push((
                    attribute.first_vcn()?,
                    attribute.flags()?,
                    unit,
                    attribute.allocated_size()?,
                    attribute.data_size()?,
                    attribute.initialized_size()?,
                    runs_of(attribute)?,
                ));
            }
        }
        pieces.sort_by_key(|piece| piece.0);
        let Some(head) = pieces.first() else { return Ok(None) };
        if head.0 != 0 {
            return give_up("stream has no first piece");
        }
        let mut stream = Stream {
            kind,
            name: name.to_vec(),
            flags: head.1,
            unit: head.2,
            runs: Vec::new(),
            allocated: head.3,
            data: head.4,
            initialized: head.5,
        };
        for piece in &pieces {
            let next = end_vcn(&stream.runs);
            if piece.6.first().is_some_and(|run| run.vcn != next) {
                return give_up("stream pieces are not contiguous");
            }
            stream.runs.extend_from_slice(&piece.6);
        }
        Ok(Some((stream, pieces.len())))
    }

    /// SetupChild: a child joins the set-up children once.
    fn touch(&mut self, child: u64) {
        if child != self.reference && self.map.contains_key(&child) && !self.order.contains(&child) {
            self.order.push(child);
        }
    }

    fn ensure_upcase<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<()> {
        if self.upcase.is_none() {
            self.upcase = Some(load_upcase(volume, mft)?.into());
        }
        Ok(())
    }

    /// AddEntry at FindEntry's position: after smaller types, after names
    /// that collate before it, after the same name's lower VCNs; an equal
    /// entry goes before its twins.
    fn add_entry(&mut self, entry: Entry) -> io::Result<()> {
        let upcase = self.upcase.clone();
        let list = self.list.as_mut().ok_or_else(|| reject("family has no attribute list"))?;
        fn key(entry: &Entry) -> ntfs_rs::attrlist::ListEntry<'_> {
            ntfs_rs::attrlist::ListEntry {
                kind: entry.kind,
                first_vcn: entry.vcn,
                file_reference: entry.reference,
                attribute_id: entry.id,
                name_utf16le: &entry.name,
            }
        }
        if upcase.is_none() && (entry.name.len() != 0 || list.iter().any(|item| !item.name.is_empty())) {
            return Err(reject("attribute list order needs $UpCase"));
        }
        let upcase = upcase.as_deref().unwrap_or(&[]);
        let at = list.partition_point(|current| key(current).compare(&key(&entry), upcase).is_lt());
        list.insert(at, entry);
        self.list_changed = true;
        Ok(())
    }

    /// The list entry of the attribute at `at` in member.
    fn entry_at(&self, member: u64, at: usize) -> io::Result<Entry> {
        let attribute = Mft::from_decoded(&self.map[&member].1)?.attribute_at(at)?;
        Ok(Entry {
            kind: attribute.kind,
            vcn: if attribute.nonresident { attribute.first_vcn()? } else { 0 },
            reference: member,
            id: attribute.id,
            name: attribute.name_utf16le()?.to_vec(),
        })
    }

    fn unlist(&mut self, member: u64, id: u16) {
        if let Some(list) = &mut self.list {
            let before = list.len();
            list.retain(|entry| !(entry.reference == member && entry.id == id));
            self.list_changed |= list.len() != before;
        }
    }

    /// Remove one attribute and its list entry; its mapped runs go to freed.
    pub(super) fn remove(&mut self, member: u64, id: u16, freed: &mut Vec<(u64, u64)>) -> io::Result<()> {
        let at = self.offset(member, id)?;
        let image = &mut self.map.get_mut(&member).unwrap().1;
        let attribute = Mft::from_decoded(image)?.attribute_at(at)?;
        let kind = attribute.kind;
        if attribute.nonresident {
            freed.extend(runs_of(attribute)?.into_iter().filter_map(|run| run.lcn.map(|lcn| (lcn, run.len))));
        }
        e::remove(image, at)?;
        if kind != ATTR_ATTRIBUTE_LIST {
            self.unlist(member, id);
        }
        self.touch(member);
        Ok(())
    }

    /// PurgeAttribute: every record of kind and name leaves the family and
    /// the list; the clusters it maps stay with the caller.
    pub(super) fn purge(&mut self, kind: u32, name: &[u8]) -> io::Result<()> {
        if let Some(list) = &self.list {
            let children: Vec<u64> = list
                .iter()
                .filter(|entry| entry.kind == kind && entry.name == name)
                .map(|entry| entry.reference)
                .collect();
            for child in children {
                self.touch(child);
            }
        }
        for (member, id) in self.find(kind, name)? {
            self.remove(member, id, &mut Vec::new())?;
        }
        Ok(())
    }

    fn present_in(&self, member: u64, kind: u32, name: &[u8]) -> io::Result<bool> {
        for attribute in Mft::from_decoded(&self.map[&member].1)?.attributes() {
            let attribute = attribute?;
            if attribute.kind == kind && attribute.name_utf16le()? == name {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn holds_any(&self, member: u64) -> io::Result<bool> {
        Ok(Mft::from_decoded(&self.map[&member].1)?.attributes().next().is_some())
    }

    /// InsertAttributeRecord's local test: the record has room, and a
    /// nonresident piece never joins another piece of its stream.
    fn fits(&self, member: u64, attribute: &[u8], reserve: usize) -> io::Result<bool> {
        let image = &self.map[&member].1;
        let room = (e::capacity(image)? - e::used(image)?).saturating_sub(reserve);
        let nonresident = attribute[af::NONRESIDENT_OFFSET] != 0;
        Ok(attribute.len() <= room
            && (!nonresident || !self.present_in(member, u32_at(attribute, 0)?, e::attr_name(attribute, 0)?)?))
    }

    /// InsertAttributeRecord on the base: there when it fits, else
    /// InsertExternalAttributeRecord. Returns the member that holds it.
    pub(super) fn insert<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        attribute: &[u8],
    ) -> io::Result<u64> {
        match self.place(volume, mft, attribute)? {
            Some(member) => Ok(member),
            None => give_up("$MFT's own records have no place for the attribute"),
        }
    }

    /// InsertAttributeRecord, None where Windows returns failure ($MFT's
    /// $DATA with no record that may hold the piece).
    fn place<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>, attribute: &[u8]) -> io::Result<Option<u64>> {
        let kind = u32_at(attribute, 0)?;
        let reserve = if self.is_table() && kind != ATTR_ATTRIBUTE_LIST { MFT_BASE_RESERVE } else { 0 };
        if self.fits(self.reference, attribute, reserve)? {
            let base = self.reference;
            let at = e::insert(self.base(), attribute)?;
            if kind != ATTR_ATTRIBUTE_LIST && self.list.is_some() {
                self.ensure_upcase(volume, mft)?;
                let entry = self.entry_at(base, at)?;
                self.add_entry(entry)?;
            }
            // A resident indexed attribute in a base record counts a link.
            if attribute[af::NONRESIDENT_OFFSET] == 0 && attribute[af::RESIDENT_FLAGS_OFFSET] & RESIDENT_INDEXED != 0 {
                let image = self.base();
                let links = u16::from_le_bytes([
                    image[record_layout::LINK_COUNT_OFFSET],
                    image[record_layout::LINK_COUNT_OFFSET + 1],
                ]);
                e::p16(image, record_layout::LINK_COUNT_OFFSET, links.wrapping_add(1))?;
            }
            return Ok(Some(base));
        }
        self.external(volume, mft, attribute)
    }
    /// Use an existing extension or reserve one. Table mapping continuations
    /// must remain reachable through their earlier segments, and foreign
    /// system records retain their existing owners.
    fn external<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        attribute: &[u8],
    ) -> io::Result<Option<u64>> {
        let kind = u32_at(attribute, 0)?;
        if kind == ATTR_STANDARD_INFORMATION || kind == ATTR_ATTRIBUTE_LIST {
            return give_up("attribute must stay in its base record");
        }
        let table = self.is_table();
        let table_data = table && kind == ATTR_DATA;
        // A piece may only go where the pieces before it can be read from.
        let position = if attribute[af::NONRESIDENT_OFFSET] != 0 {
            u64::from_le_bytes(attribute[af::FIRST_VCN_OFFSET..af::FIRST_VCN_OFFSET + 8].try_into().unwrap())
                * u64::from(volume.boot.cluster_bytes)
        } else {
            0
        };
        let record_bytes = u64::from(volume.boot.record_bytes);
        let reachable = move |number: u64| position > reference_number(number) * record_bytes;
        self.ensure_upcase(volume, mft)?;
        if self.list.is_none() {
            self.create_list()?;
        }
        let listed: Vec<u64> = self.list.iter().flatten().map(|entry| entry.reference).collect();
        for child in listed {
            self.touch(child);
        }
        for child in self.order.clone() {
            if table_data {
                if self.holds_any(child)? || !reachable(child) {
                    continue;
                }
            } else if table
                && (reference_number(child) == MFT_DATA_EXTENSION || self.present_in(child, ATTR_DATA, &[])?)
            {
                continue;
            }
            if self.fits(child, attribute, 0)? {
                let at = e::insert(&mut self.map.get_mut(&child).unwrap().1, attribute)?;
                let entry = self.entry_at(child, at)?;
                self.add_entry(entry)?;
                return Ok(Some(child));
            }
        }
        // Windows overwrites record 15 whatever it holds; one another file
        // uses keeps that file, and the piece goes where Windows puts it once
        // record 15 is taken (the lowest free record).
        let number = if !table_data {
            self.allocate_number(volume, mft)?
        } else if !self.order.iter().any(|&child| reference_number(child) == MFT_DATA_EXTENSION)
            && !self.foreign_extension(volume, mft)?
        {
            MFT_DATA_EXTENSION
        } else {
            match self.allocate_lowest(volume, mft)? {
                Some(number) => number,
                None => return Ok(None),
            }
        };
        if table_data && !reachable(number) {
            self.release_number(number);
            return Ok(None);
        }
        let child = self.new_record(volume, mft, number)?;
        let Ok(at) = e::insert(&mut self.map.get_mut(&child).unwrap().1, attribute) else {
            return give_up("attribute does not fit an empty record");
        };
        self.order.push(child);
        let entry = self.entry_at(child, at)?;
        self.add_entry(entry)?;
        Ok(Some(child))
    }

    /// CreateAttributeList: one entry per base attribute, in AddEntry order.
    fn create_list(&mut self) -> io::Result<()> {
        let base = self.reference;
        let offsets: Vec<usize> = Mft::from_decoded(&self.map[&base].1)?
            .attributes()
            .map(|a| a.map(|a| a.record_offset()))
            .collect::<ntfs_rs::Result<_>>()?;
        self.list = Some(Vec::new());
        self.list_changed = true;
        for at in offsets {
            let entry = self.entry_at(base, at)?;
            self.add_entry(entry)?;
        }
        Ok(())
    }

    /// Records the MFT bitmap describes now, and whether `number` is taken
    /// (in use on disk, taken by this edit, or taken from a pending growth).
    fn table_slots<R: ReadAt>(&self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<u64> {
        let record = u64::from(volume.boot.record_bytes);
        Ok(match pending(&self.allocation) {
            Some(growth) => growth.data.data / record,
            None => mft.stream(ATTR_DATA, &[])?.initialized_size()? / record,
        })
    }
    /// Find a free slot within the requested record domain, including staged growth.
    fn take<R: ReadAt>(&self, volume: &mut Volume<R>, mft: &Mft<'_>, hint: u64) -> io::Result<Option<u64>> {
        let record = u64::from(volume.boot.record_bytes);
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let growth = pending(&self.allocation);
        let disk_slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / record;
        let slots = self.table_slots(volume, mft)?;
        let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        let mut free = |number: u64| -> io::Result<bool> {
            if self.created.contains(&number) {
                return Ok(false);
            }
            match &growth {
                Some(growth) if number >= growth.old_slots => Ok(!growth.taken.contains(&number)),
                _ => Ok(!bitmap_bit(volume, bitmap, number, disk_slots, &mut cache)?),
            }
        };
        for number in hint..slots {
            if free(number)? {
                return Ok(Some(number));
            }
        }
        Ok(None)
    }

    /// Note a record as this edit's, and as taken from a pending growth
    /// when it lies there.
    fn claim_number(&mut self, number: u64) {
        self.created.push(number);
        {
            if let Some(growth) = self.allocation.borrow_mut().pending.as_mut() {
                if number >= growth.old_slots && !growth.taken.contains(&number) {
                    growth.taken.push(number);
                }
            }
        }
    }

    /// NTFS_BITMAP::SetFree of a record this edit took and no longer uses.
    fn release_number(&mut self, number: u64) {
        self.created.retain(|&taken| taken != number);
        {
            if let Some(growth) = self.allocation.borrow_mut().pending.as_mut() {
                growth.taken.retain(|&taken| taken != number);
            }
        }
    }
    /// Allocate a free user slot, growing the table only when needed.
    fn allocate_number<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<u64> {
        let first = ntfs_rs::mft_growth::FIRST_USER_RECORD;
        let number = match self.take(volume, mft, first)? {
            Some(number) => number,
            None => {
                self.extend(volume, mft)?;
                self.take(volume, mft, first)?.ok_or_else(|| reject("the grown MFT has no free user record"))?
            }
        };
        self.claim_number(number);
        Ok(number)
    }
    /// Prefer a reserved table-extension slot that bootstrap mappings can read.
    fn allocate_lowest<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<Option<u64>> {
        let found = self.take(volume, mft, ntfs_rs::mft_growth::FIRST_TABLE_EXTENSION)?;
        if let Some(number) = found {
            self.claim_number(number);
        }
        Ok(found)
    }
    /// Add the shared growth quantum and retain its unpublished allocation.
    fn extend<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<()> {
        let record = u64::from(volume.boot.record_bytes);
        let cluster = u64::from(volume.boot.cluster_bytes);
        let mut growth = match pending(&self.allocation) {
            Some(growth) => growth,
            None => {
                let data = mft.stream(ATTR_DATA, &[])?;
                if !data.nonresident {
                    return give_up("a resident $MFT cannot grow");
                }
                let runs = runs_of(data)?;
                Growth {
                    old_bytes: end_vcn(&runs) * cluster,
                    old_slots: data.initialized_size()? / record,
                    data: Stream {
                        kind: ATTR_DATA,
                        name: Vec::new(),
                        flags: data.flags()?,
                        unit: 0,
                        runs,
                        allocated: data.allocated_size()?,
                        data: data.data_size()?,
                        initialized: data.initialized_size()?,
                    },
                    taken: Vec::new(),
                    clusters: Vec::new(),
                }
            }
        };
        let have = end_vcn(&growth.data.runs);
        let size = have * cluster + ntfs_rs::mft_growth::GROWTH_RECORDS * record;
        let want = size.div_ceil(cluster);
        let taken = self.grow_runs(volume, mft, &mut growth.data.runs, want)?;
        growth.clusters.extend_from_slice(&taken);
        growth.data.allocated = want * cluster;
        growth.data.data = size;
        growth.data.initialized = size;
        println!(
            "spotfix_mft_extend records={} runs={:?}",
            size / record,
            growth.data.runs.iter().map(|run| (run.lcn, run.len)).collect::<Vec<_>>()
        );
        self.allocation.borrow_mut().pending = Some(growth);
        Ok(())
    }

    /// NTFS_BITMAP::AllocateClusters on the volume bitmap: `count` free
    /// clusters forward from the hint (the cursor when there is none), else
    /// backward from the hint's end.
    fn allocate_clusters<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        hint: u64,
        count: u64,
    ) -> io::Result<Option<u64>> {
        let total = super::records::total_clusters(volume.boot);
        let image = super::records::volume_bitmap(volume, mft)?;
        let bitmap = Mft::from_decoded(&image)?.stream(ATTR_DATA, &[])?;
        let blocked = self.unavailable();
        let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        let mut used = |lcn: u64| -> io::Result<bool> {
            Ok(blocked.iter().any(|&(start, length)| start <= lcn && lcn < start + length)
                || bitmap_bit(volume, bitmap, lcn, total, &mut cache)?)
        };
        let mut hint = if hint == 0 { self.allocation.borrow().volume_cursor } else { hint };
        if total < hint + count {
            hint = total / 2;
        }
        let (mut run, mut lcn) = (0, hint);
        while run < count && lcn < total {
            run = if used(lcn)? { 0 } else { run + 1 };
            lcn += 1;
        }
        if run == count {
            self.allocation.borrow_mut().volume_cursor = lcn;
            return Ok(Some(lcn - count));
        }
        let (mut needed, mut lcn) = (count, hint + count - 1);
        while needed > 0 {
            if lcn == 0 {
                return Ok(None);
            }
            needed = if used(lcn)? { count } else { needed - 1 };
            lcn -= 1;
        }
        self.allocation.borrow_mut().volume_cursor = 0;
        Ok(Some(lcn + 1))
    }

    /// The image of MFT slot `number` as it is now (through a pending
    /// growth's mapping past the old one).
    fn read_slot<R: ReadAt>(&self, volume: &mut Volume<R>, mft: &Mft<'_>, number: u64) -> io::Result<Vec<u8>> {
        let record = u64::from(volume.boot.record_bytes);
        let mut image = vec![0; record as usize];
        match pending(&self.allocation) {
            Some(growth) if number * record >= growth.old_bytes => {
                read_mapped(volume, &growth.data.runs, number * record, &mut image)?
            }
            _ => volume.read_mft_record(mft, number, &mut image)?,
        }
        Ok(image)
    }

    /// Stage a record write where the record lives (a pending growth's
    /// mapping past the old one; records 0-3 are mirrored).
    fn patch_record<R: ReadAt>(
        allocation: &Allocation,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        number: u64,
        before: &[u8],
        after: &[u8],
        staged: &mut RepairPlan,
    ) -> io::Result<()> {
        let record = u64::from(volume.boot.record_bytes);
        match pending(allocation) {
            Some(growth) if number * record >= growth.old_bytes => {
                stage_mapped(volume, &growth.data.runs, number * record, after, staged)
            }
            _ => repair_record_patch(volume, mft.stream(ATTR_DATA, &[])?, number, before, after, staged),
        }
    }
    /// Format an owned extension record and retain its original physical preimage.
    fn new_record<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>, number: u64) -> io::Result<u64> {
        let before = self.read_slot(volume, mft, number)?;
        if number == MFT_DATA_EXTENSION {
            if self.foreign_extension(volume, mft)? {
                return give_up("record 15 is in use by another file");
            }
            if !self.created.contains(&number) {
                self.created.push(number);
            }
        }
        let mut after = vec![0; before.len()];
        let sequence = (number as u16).max(1);
        e::format_extension(&mut after, number, self.reference, sequence)?;
        let reference = number | (u64::from(sequence) << 48);
        self.map.insert(reference, (before, after));
        println!(
            "spotfix_family_new_record base={} record={number} sequence={sequence}",
            reference_number(self.reference)
        );
        Ok(reference)
    }

    /// Record 15 in use by another file: an in-use record that is neither
    /// the generic system layout ($STANDARD_INFORMATION, optional
    /// $SECURITY_DESCRIPTOR, optional empty unnamed resident $DATA) nor an
    /// extension of this family.
    fn foreign_extension<R: ReadAt>(&self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<bool> {
        let mut decoded = self.read_slot(volume, mft, MFT_DATA_EXTENSION)?;
        if Mft::parse(&mut decoded, volume.boot.bytes_per_sector).is_err() {
            if decoded.len() >= record_layout::BASE_REFERENCE_END && decoded[..4] == *b"FILE" {
                let flags = le16(&decoded, record_layout::FLAGS_OFFSET);
                let base = u64::from_le_bytes(
                    decoded[record_layout::BASE_REFERENCE_OFFSET..record_layout::BASE_REFERENCE_END]
                        .try_into()
                        .unwrap(),
                );
                if flags & record_layout::IN_USE != 0
                    && base != 0
                    && reference_number(base) != reference_number(self.reference)
                {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let current = Mft::from_decoded(&decoded)?;
        let base = current.base_file_reference()?;
        let generic = base == 0
            && current.attributes().all(|a| {
                a.is_ok_and(|a| match a.kind {
                    ATTR_STANDARD_INFORMATION | ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR => true,
                    ATTR_DATA => {
                        !a.nonresident
                            && a.name_utf16le().is_ok_and(|name| name.is_empty())
                            && a.resident_value().is_ok_and(|value| value.is_empty())
                    }
                    _ => false,
                })
            });
        let own = base != 0 && reference_number(base) == reference_number(self.reference);
        Ok(current.flags()? & record_layout::IN_USE != 0 && !generic && !own)
    }

    /// Store a resident attribute as InsertIntoFile does: its old record goes
    /// and the new one is inserted wherever it fits.
    pub(super) fn store_resident<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        attribute: &[u8],
    ) -> io::Result<u64> {
        if attribute.len() > empty_record_room(volume.boot.record_bytes as usize) {
            return give_up("resident attribute does not fit an empty record");
        }
        self.purge(u32_at(attribute, 0)?, e::attr_name(attribute, 0)?)?;
        self.insert(volume, mft, attribute)
    }
    /// Available mapping bytes after the shared header and UTF-16 name.
    fn piece_room<R: ReadAt>(volume: &Volume<R>, stream: &Stream) -> io::Result<usize> {
        empty_record_room(volume.boot.record_bytes as usize)
            .checked_sub(align(af::EXTENDED_HEADER_BYTES + stream.name.len()))
            .ok_or_else(|| reject("record too small for a nonresident attribute"))
    }

    /// Store a nonresident stream as NTFS_ATTRIBUTE::InsertIntoFile does: its
    /// records are purged and its mapping is cut into pieces that each fit an
    /// empty record (PartitionExtentList), each inserted like any attribute.
    /// $MFT's $DATA goes through InsertMftDataIntoFile.
    pub(super) fn store_stream<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        stream: &Stream,
    ) -> io::Result<()> {
        if self.is_table() && stream.kind == ATTR_DATA && stream.name.is_empty() {
            return self.store_table_data(volume, mft, stream);
        }
        self.purge(stream.kind, &stream.name)?;
        let room = Self::piece_room(volume, stream)?;
        let runs = coalesce(&stream.runs);
        let mut remaining = &runs[..];
        let mut pieces = 0;
        loop {
            let count = if pieces == 0 { partition(remaining, room)? } else { partition(remaining, room)? };
            if count == 0 && !remaining.is_empty() {
                return give_up("a mapping pair does not fit an empty record");
            }
            let mut piece = self.piece(volume, stream, &remaining[..count])?;
            // Deliberate deviation: InsertIntoFile gives every piece its own
            // clusters as compressed size, and Windows' own full check then
            // finds the first piece's total wrong ("total allocated size ...
            // incorrect", 2026-11-30 run). The first piece carries the
            // stream's total; later pieces keep Windows' value.
            if pieces == 0 && stream.flags & COMPRESSED_FLAGS != 0 {
                let mapped: u64 = runs.iter().filter(|run| run.lcn.is_some()).map(|run| run.len).sum();
                e::p64(&mut piece, af::COMPRESSED_SIZE_OFFSET, mapped * u64::from(volume.boot.cluster_bytes))?;
            }
            self.insert(volume, mft, &piece)?;
            pieces += 1;
            remaining = &remaining[count..];
            if remaining.is_empty() {
                break;
            }
        }
        if pieces > 1 {
            println!(
                "spotfix_family_stream base={} kind={:#x} pieces={pieces}",
                reference_number(self.reference),
                stream.kind
            );
        }
        Ok(())
    }
    /// Keep the first table mapping in its base record. If it cannot fit,
    /// externalize list/bitmap storage before relocating the bitmap descriptor.
    fn store_table_data<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        stream: &Stream,
    ) -> io::Result<()> {
        self.purge(ATTR_DATA, &[])?;
        let room = empty_record_room(volume.boot.record_bytes as usize);
        let later = Self::piece_room(volume, stream)?;
        let mut evicted = None;
        for strategy in 0..4 {
            let retry = match strategy {
                0 => true,
                1 => self.list_nonresident(volume, mft, room / 4)?,
                2 => self.bitmap_nonresident(volume, mft, room / 4)?,
                _ => {
                    evicted = self.evict_bitmap()?;
                    evicted.is_some()
                }
            };
            if !retry {
                continue;
            }
            let base = &self.map[&self.reference].1;
            let free = e::capacity(base)? - e::used(base)?;
            if free > MFT_DATA_RESERVE
                && self.place_table_pieces(volume, mft, stream, free - MFT_DATA_RESERVE, later)?
            {
                if let Some(bitmap) = &evicted {
                    if self.place(volume, mft, bitmap)?.is_none() {
                        return give_up("$MFT's bitmap has no place after its mapping");
                    }
                }
                println!("spotfix_table_data strategy={strategy} pieces={}", self.find(ATTR_DATA, &[])?.len());
                return Ok(());
            }
            self.purge(ATTR_DATA, &[])?;
        }
        give_up("$MFT's mapping does not fit its records")
    }

    /// One attempt of InsertMftDataIntoFile; false when a piece found no
    /// record.
    fn place_table_pieces<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        stream: &Stream,
        first: usize,
        later: usize,
    ) -> io::Result<bool> {
        let runs = coalesce(&stream.runs);
        let mut remaining = &runs[..];
        let mut pieces = 0;
        loop {
            let count = if pieces == 0 { partition(remaining, first)? } else { partition(remaining, later)? };
            if count == 0 && !remaining.is_empty() {
                return give_up("a mapping pair of $MFT does not fit its record");
            }
            let piece = self.piece(volume, stream, &remaining[..count])?;
            if self.place(volume, mft, &piece)?.is_none() {
                return Ok(false);
            }
            pieces += 1;
            remaining = &remaining[count..];
            if remaining.is_empty() {
                return Ok(true);
            }
        }
    }

    /// MftMakeNonResident(0x20): a resident list at least `least` bytes long
    /// becomes nonresident and is saved; true when it did.
    fn list_nonresident<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>, least: usize) -> io::Result<bool> {
        if self.list.is_none() || self.list_runs.is_some() || self.list_bytes()?.len() < least {
            return Ok(false);
        }
        let bytes = self.list_bytes()?.len() as u64;
        let count = bytes.div_ceil(u64::from(volume.boot.cluster_bytes)).max(1);
        self.list_runs = Some(self.make_nonresident(volume, mft, count)?);
        self.list_changed = true;
        self.save_list(volume, mft)?;
        Ok(true)
    }

    /// MftMakeNonResident(0xB0): the base's resident bitmap, when at least
    /// `least` bytes long, becomes nonresident (NTFS_ATTRIBUTE::
    /// MakeNonresident) and is stored again; true when it did.
    fn bitmap_nonresident<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        least: usize,
    ) -> io::Result<bool> {
        let base = self.reference;
        let Some(attribute) = Mft::from_decoded(&self.map[&base].1)?
            .attributes()
            .find(|a| a.as_ref().is_ok_and(|a| a.kind == ATTR_BITMAP))
            .transpose()?
        else {
            return Ok(false);
        };
        if attribute.nonresident {
            return Ok(false);
        }
        let value = attribute.resident_value()?.to_vec();
        if value.len() < least {
            return Ok(false);
        }
        let name = attribute.name_utf16le()?.to_vec();
        let cluster = u64::from(volume.boot.cluster_bytes);
        let count = (value.len() as u64).div_ceil(cluster).max(1);
        let runs = self.make_nonresident(volume, mft, count)?;
        let mut content = vec![0; (count * cluster) as usize];
        content[..value.len()].copy_from_slice(&value);
        for run in &runs {
            let at = (run.vcn * cluster) as usize;
            let end = at + (run.len * cluster) as usize;
            self.writes.push((run.lcn.unwrap() * cluster, content[at..end].to_vec()));
        }
        let stream = Stream {
            kind: ATTR_BITMAP,
            name,
            flags: 0,
            unit: 0,
            runs,
            allocated: count * cluster,
            data: value.len() as u64,
            initialized: value.len() as u64,
        };
        self.store_stream(volume, mft, &stream)?;
        Ok(true)
    }

    /// MftEvictFromBaseRecord: the base's bitmap record leaves it (with its
    /// list entry) to be inserted again after the mapping.
    fn evict_bitmap(&mut self) -> io::Result<Option<Vec<u8>>> {
        let base = self.reference;
        let Some(attribute) = Mft::from_decoded(&self.map[&base].1)?
            .attributes()
            .find(|a| a.as_ref().is_ok_and(|a| a.kind == ATTR_BITMAP))
            .transpose()?
        else {
            return Ok(None);
        };
        let (at, id) = (attribute.record_offset(), attribute.id);
        let record = self.map[&base].1[at..at + e::attr_len(&self.map[&base].1, at)?].to_vec();
        self.remove(base, id, &mut Vec::new())?;
        Ok(Some(record))
    }

    /// Test fixtures: put an attribute into one given member, with its list
    /// entry (to fill a child record).
    #[cfg(test)]
    pub(super) fn insert_into<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        member: u64,
        attribute: &[u8],
    ) -> io::Result<()> {
        let at = e::insert(&mut self.map.get_mut(&member).unwrap().1, attribute)?;
        if self.list.is_some() {
            self.ensure_upcase(volume, mft)?;
            let entry = self.entry_at(member, at)?;
            self.add_entry(entry)?;
        }
        Ok(())
    }

    /// Test fixtures: a new extension of this family in a given record (one
    /// AllocateFileRecordSegment would not hand out), holding `attribute`.
    #[cfg(test)]
    pub(super) fn insert_at<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        number: u64,
        attribute: &[u8],
    ) -> io::Result<u64> {
        self.ensure_upcase(volume, mft)?;
        if self.list.is_none() {
            self.create_list()?;
        }
        let child = self.new_record(volume, mft, number)?;
        if !self.created.contains(&number) {
            self.claim_number(number);
        }
        self.order.push(child);
        self.insert_into(volume, mft, child, attribute)?;
        Ok(child)
    }

    /// Test fixtures: the resident list made nonresident now (as the NTFS
    /// driver leaves $MFT's at mount).
    #[cfg(test)]
    pub(super) fn list_to_nonresident<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<bool> {
        self.list_nonresident(volume, mft, 0)
    }

    /// Test fixtures: store a stream as pieces cut before the given run
    /// indexes, each inserted like any attribute (a split stream to repair).
    #[cfg(test)]
    pub(super) fn store_split<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        stream: &Stream,
        cuts: &[usize],
    ) -> io::Result<()> {
        self.purge(stream.kind, &stream.name)?;
        let mut start = 0;
        for end in cuts.iter().copied().chain(std::iter::once(stream.runs.len())) {
            let piece = self.piece(volume, stream, &stream.runs[start..end])?;
            self.insert(volume, mft, &piece)?;
            start = end;
        }
        Ok(())
    }

    /// Test fixtures: the encoded attribute list's length, if any.
    #[cfg(test)]
    pub(super) fn list_len(&self) -> io::Result<Option<usize>> {
        Ok(match self.list {
            Some(_) => Some(self.list_bytes()?.len()),
            None => None,
        })
    }

    /// Test fixtures: the next MFT records AllocateFileRecordSegment would
    /// hand out, without taking them.
    #[cfg(test)]
    pub(super) fn free_records<R: ReadAt>(volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<u64> {
        let record = u64::from(volume.boot.record_bytes);
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / record;
        let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        let mut free = 0;
        for number in ntfs_rs::mft_growth::FIRST_USER_RECORD..slots {
            if !bitmap_bit(volume, bitmap, number, slots, &mut cache)? {
                free += 1;
            }
        }
        Ok(free)
    }
    /// Encode a stream segment through the shared record builder.
    fn piece<R: ReadAt>(&self, volume: &Volume<R>, stream: &Stream, runs: &[Extent]) -> io::Result<Vec<u8>> {
        let first = runs.first().map_or(0, |run| run.vcn);
        let mut image = vec![0; empty_record_room(volume.boot.record_bytes as usize)];
        let length = e::build_nonresident_at(
            stream.kind,
            &stream.name,
            runs,
            first,
            stream.allocated,
            stream.data,
            stream.initialized,
            &mut image,
        )?;
        image.truncate(length);
        e::p16(&mut image, af::FLAGS_OFFSET, stream.flags)?;
        image[af::COMPRESSION_UNIT_OFFSET] = stream.unit;
        if stream.flags & COMPRESSED_FLAGS != 0 {
            let mapped: u64 = runs.iter().filter(|run| run.lcn.is_some()).map(|run| run.len).sum();
            e::p64(&mut image, af::COMPRESSED_SIZE_OFFSET, mapped * u64::from(volume.boot.cluster_bytes))?;
        }
        Ok(image)
    }

    fn list_bytes(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for entry in self.list.iter().flatten() {
            let encoded = ntfs_rs::attrlist::ListEntry {
                kind: entry.kind,
                first_vcn: entry.vcn,
                file_reference: entry.reference,
                attribute_id: entry.id,
                name_utf16le: &entry.name,
            };
            let start = bytes.len();
            bytes.resize(start + encoded.encoded_len()?, 0);
            encoded.encode(&mut bytes[start..])?;
        }
        Ok(bytes)
    }

    /// NTFS_ATTRIBUTE::MakeNonresident's clusters: AllocateClusters with no
    /// hint (the volume bitmap's cursor), the request halved when it fails.
    fn make_nonresident<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        count: u64,
    ) -> io::Result<Vec<Extent>> {
        let mut runs = Vec::new();
        let (mut vcn, mut chunk) = (0, count);
        while vcn < count {
            chunk = chunk.min(count - vcn);
            match self.allocate_clusters(volume, mft, 0, chunk)? {
                Some(lcn) => {
                    runs.push(Extent { vcn, len: chunk, lcn: Some(lcn) });
                    self.take_clusters(lcn, chunk);
                    vcn += chunk;
                }
                None if chunk > 1 => chunk /= 2,
                None => return give_up("no free clusters for a nonresident attribute"),
            }
        }
        Ok(coalesce(&runs))
    }

    /// NTFS_EXTENT_LIST::Resize growing `runs` to `want` clusters: the first
    /// request starts at the last mapped cluster, later ones at the cursor;
    /// a request that fails is halved. Returns the clusters taken.
    fn grow_runs<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        runs: &mut Vec<Extent>,
        want: u64,
    ) -> io::Result<Vec<(u64, u64)>> {
        let mut taken = Vec::new();
        let mut hint = match runs.last() {
            Some(Extent { lcn: Some(lcn), len, .. }) => lcn + len - 1,
            _ => 0,
        };
        let have = end_vcn(runs);
        let (mut left, mut chunk) = (want.saturating_sub(have), want.saturating_sub(have));
        while left > 0 {
            chunk = chunk.min(left);
            match self.allocate_clusters(volume, mft, hint, chunk)? {
                Some(lcn) => {
                    let vcn = end_vcn(runs);
                    match runs.last_mut() {
                        Some(last) if last.lcn.is_some_and(|end| end + last.len == lcn) => last.len += chunk,
                        _ => runs.push(Extent { vcn, len: chunk, lcn: Some(lcn) }),
                    }
                    self.take_clusters(lcn, chunk);
                    taken.push((lcn, chunk));
                    left -= chunk;
                    hint = 0;
                }
                None if chunk > 1 => chunk /= 2,
                None => return give_up("no free clusters to grow a stream"),
            }
        }
        Ok(taken)
    }

    fn take_clusters(&mut self, lcn: u64, count: u64) {
        self.blocked.push((lcn, count));
        self.effects.claimed.push((lcn, count));
    }
    /// Grow or release list clusters to match its current encoded length.
    fn resize_list<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        runs: &mut Vec<Extent>,
        bytes: u64,
    ) -> io::Result<()> {
        let cluster = u64::from(volume.boot.cluster_bytes);
        let want = bytes.div_ceil(cluster);
        let have: u64 = runs.iter().map(|run| run.len).sum();
        if want > have {
            self.grow_runs(volume, mft, runs, want)?;
        } else if want < have {
            for run in runs.iter() {
                let start = run.vcn.max(want);
                if let (Some(lcn), true) = (run.lcn, start < run.vcn + run.len) {
                    self.effects.released.push((lcn + (start - run.vcn), run.vcn + run.len - start));
                }
            }
            runs.retain(|run| run.vcn < want);
            if let Some(last) = runs.last_mut() {
                last.len = last.len.min(want - last.vcn);
            }
        }
        Ok(())
    }

    /// The nonresident list's record over its mapping.
    fn list_record<R: ReadAt>(&self, volume: &Volume<R>, runs: &[Extent], bytes: u64) -> io::Result<Vec<u8>> {
        let cluster = u64::from(volume.boot.cluster_bytes);
        let clusters: u64 = runs.iter().map(|run| run.len).sum();
        let stream = Stream {
            kind: ATTR_ATTRIBUTE_LIST,
            name: Vec::new(),
            flags: 0,
            unit: 0,
            runs: runs.to_vec(),
            allocated: clusters * cluster,
            data: bytes,
            initialized: bytes,
        };
        self.piece(volume, &stream, runs)
    }

    /// SaveAttributeList: WriteList, then the list's record goes into the
    /// base; a resident list that does not fit becomes nonresident, and a
    /// nonresident one that does not fit makes the base's largest attribute
    /// (never $STANDARD_INFORMATION) move to a child, until it fits.
    fn save_list<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<()> {
        if !self.list_changed || self.list.is_none() {
            return Ok(());
        }
        let base = self.reference;
        if let Some(at) = Mft::from_decoded(&self.map[&base].1)?
            .attributes()
            .find(|a| a.as_ref().is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST))
            .transpose()?
            .map(|a| a.record_offset())
        {
            e::remove(self.base(), at)?;
        }
        let mut runs = self.list_runs.take();
        let room = empty_record_room(volume.boot.record_bytes as usize);
        loop {
            let bytes = self.list_bytes()?;
            match &mut runs {
                None => {
                    let resident = StreamChange::resident(ATTR_ATTRIBUTE_LIST, &[], &bytes)?.attribute.unwrap();
                    if resident.len() <= room && self.fits(base, &resident, 0)? {
                        e::insert(self.base(), &resident)?;
                        self.list_changed = false;
                        return Ok(());
                    }
                    let count = (bytes.len() as u64).div_ceil(u64::from(volume.boot.cluster_bytes)).max(1);
                    runs = Some(self.make_nonresident(volume, mft, count)?);
                }
                Some(mapping) => {
                    let mut mapping = std::mem::take(mapping);
                    self.resize_list(volume, mft, &mut mapping, bytes.len() as u64)?;
                    let record = self.list_record(volume, &mapping, bytes.len() as u64)?;
                    if self.fits(base, &record, 0)? {
                        e::insert(self.base(), &record)?;
                        self.write_list(volume, &mapping, &bytes)?;
                        println!(
                            "spotfix_family_list base={} nonresident clusters={:?}",
                            reference_number(base),
                            mapping.iter().map(|run| (run.lcn, run.len)).collect::<Vec<_>>()
                        );
                        self.list_runs = Some(mapping);
                        self.list_changed = false;
                        return Ok(());
                    }
                    runs = Some(mapping);
                    self.move_largest(volume, mft)?;
                }
            }
        }
    }

    /// Move the base's largest attribute (the first of equals; never
    /// $STANDARD_INFORMATION) to a child, with its list entry.
    fn move_largest<R: ReadAt>(&mut self, volume: &mut Volume<R>, mft: &Mft<'_>) -> io::Result<()> {
        let base = self.reference;
        let mut largest: Option<(usize, usize)> = None;
        for attribute in Mft::from_decoded(&self.map[&base].1)?.attributes() {
            let attribute = attribute?;
            if attribute.kind == ATTR_STANDARD_INFORMATION {
                continue;
            }
            let length = e::attr_len(&self.map[&base].1, attribute.record_offset())?;
            if largest.is_none_or(|(_, size)| length > size) {
                largest = Some((attribute.record_offset(), length));
            }
        }
        let Some((at, length)) = largest else {
            return give_up("the base record cannot hold its attribute list");
        };
        let entry = self.entry_at(base, at)?;
        let moved = self.map[&base].1[at..at + length].to_vec();
        if let Some(list) = &mut self.list {
            if let Some(position) = list.iter().position(|row| *row == entry) {
                list.remove(position);
            }
        }
        e::remove(self.base(), at)?;
        let Some(child) = self.external(volume, mft, &moved)? else {
            return give_up("the base record cannot hold its attribute list");
        };
        println!(
            "spotfix_family_moved base={} kind={:#x} to={}",
            reference_number(base),
            entry.kind,
            reference_number(child)
        );
        Ok(())
    }

    /// WriteList's data into the list's clusters, the last cluster padded
    /// with zeros. Only the last save's data is written.
    fn write_list<R: ReadAt>(&mut self, volume: &mut Volume<R>, runs: &[Extent], bytes: &[u8]) -> io::Result<()> {
        let cluster = u64::from(volume.boot.cluster_bytes) as usize;
        let mut offset = 0;
        let starts: Vec<u64> = runs.iter().filter_map(|run| run.lcn.map(|lcn| lcn * cluster as u64)).collect();
        self.writes.retain(|(physical, _)| !starts.contains(physical));
        for run in runs {
            let lcn = run.lcn.ok_or_else(|| reject("attribute list mapping has a hole"))?;
            let length = run.len as usize * cluster;
            let mut after = vec![0; length];
            let end = bytes.len().min(offset + length);
            if offset < end {
                after[..end - offset].copy_from_slice(&bytes[offset..end]);
            }
            self.writes.push((lcn * cluster as u64, after));
            offset += length;
        }
        Ok(())
    }

    /// ReInitializeGenericSystemFrs: an emptied record 11-15 becomes a fresh
    /// generic system record ($STANDARD_INFORMATION stamped now, hidden and
    /// system; an empty $DATA; the security descriptor the other generic
    /// records carry), not a free one.
    fn reinitialize_generic<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        number: u64,
        image: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut template = None;
        for other in GENERIC_SYSTEM.filter(|&other| other != number && other > 11) {
            let mut raw = vec![0; volume.boot.record_bytes as usize];
            volume.read_mft_record(mft, other, &mut raw)?;
            if Mft::parse(&mut raw, volume.boot.bytes_per_sector).is_err() {
                continue;
            }
            let record = Mft::from_decoded(&raw)?;
            let kinds: Vec<u32> = record.attributes().filter_map(|a| a.ok().map(|a| a.kind)).collect();
            if record.base_file_reference()? == 0
                && kinds == [ATTR_STANDARD_INFORMATION, ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, ATTR_DATA]
            {
                template = Some(raw);
                break;
            }
        }
        let Some(template) = template else {
            return give_up("an emptied generic system record has no template");
        };
        let source = Mft::from_decoded(&template)?;
        let piece = |kind: u32| -> io::Result<Vec<u8>> {
            let attribute = source.stream(kind, &[])?;
            let at = attribute.record_offset();
            Ok(template[at..at + e::attr_len(&template, at)?].to_vec())
        };
        let mut standard = piece(ATTR_STANDARD_INFORMATION)?;
        let value = usize::from(u16::from_le_bytes([standard[0x14], standard[0x15]]));
        let now = ntfs_now();
        for time in 0..STANDARD_TIMES {
            e::p64(&mut standard, value + time * TIME_BYTES, now)?;
        }
        e::p32(&mut standard, value + STANDARD_ATTRIBUTES_OFFSET, GENERIC_ATTRIBUTES)?;
        let data = piece(ATTR_DATA)?;
        let descriptor = piece(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR)?;
        let mut fresh = vec![0; image.len()];
        e::format_empty(&mut fresh, number)?;
        e::p16(&mut fresh, record_layout::SEQUENCE_OFFSET, number as u16)?;
        e::p16(&mut fresh, record_layout::FLAGS_OFFSET, record_layout::IN_USE)?;
        e::p16(&mut fresh, record_layout::LINK_COUNT_OFFSET, 1)?;
        for attribute in [&standard, &data, &descriptor] {
            e::insert(&mut fresh, attribute)?;
        }
        *image = fresh;
        println!("spotfix_family_generic record={number}");
        Ok(())
    }

    /// Flush: the list is saved, empty children are freed (records 11-15
    /// are reinitialized), and every changed or new record, the new records'
    /// MFT bits and the list's data are staged. The returned Effects publish
    /// the volume bitmap and a pending MFT growth.
    pub(super) fn stage<R: ReadAt>(
        mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        staged: &mut RepairPlan,
    ) -> io::Result<Effects> {
        self.save_list(volume, mft)?;
        let base = self.reference;
        refresh_duplicated(volume, &mut self.map, base)?;
        Ok(self.stage_members(volume, mft, staged, true)?.effects)
    }

    fn stage_members<R: ReadAt>(
        mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        staged: &mut RepairPlan,
        bits: bool,
    ) -> io::Result<Staged> {
        let mut created = self.created.clone();
        let mut retired = Vec::new();
        let growth = pending(&self.allocation);
        let table_bits = bits && self.is_table();
        for (member, (before, mut image)) in std::mem::take(&mut self.map) {
            let number = reference_number(member);
            let new = created.contains(&number);
            let empty = member != self.reference && Mft::from_decoded(&image)?.attributes().next().is_none();
            if empty && GENERIC_SYSTEM.contains(&number) {
                created.retain(|&taken| taken != number);
                Self::reinitialize_generic(volume, mft, number, &mut image)?;
            } else if empty && new {
                created.retain(|&taken| taken != number);
                self.release_number(number);
                continue;
            } else if empty {
                if !bits || table_bits {
                    let record = Mft::from_decoded(&image)?;
                    if record.flags()? & record_layout::IN_USE == 0
                        || u64::from(record.sequence_number()?) != member >> 48
                    {
                        return Err(reject("extension retirement requires an intact empty current record"));
                    }
                    let flags = le16(&image, record_layout::FLAGS_OFFSET) & !record_layout::IN_USE;
                    e::p16(&mut image, record_layout::FLAGS_OFFSET, flags)?;
                    retired.push(number);
                } else {
                    retire_empty_extension(volume, mft, member, &before, &mut image, staged, true)?;
                }
            } else if !new {
                let mut decoded = before.clone();
                if Mft::parse(&mut decoded, volume.boot.bytes_per_sector).is_ok() && decoded == image {
                    continue;
                }
            }
            e::validate(&image)?;
            protect_mft_record(&mut image, volume.boot.bytes_per_sector)?;
            Self::patch_record(&self.allocation, volume, mft, number, &before, &image, staged)?;
        }
        for (physical, after) in std::mem::take(&mut self.writes) {
            let mut before = vec![0; after.len()];
            volume.read_physical(physical, &mut before)?;
            staged.push(Patch::new(physical, before, after))?;
        }
        if bits {
            let old_slots = growth.as_ref().map_or(u64::MAX, |growth| growth.old_slots);
            let to_set: Vec<u64> = created.iter().copied().filter(|&number| number < old_slots).collect();
            if table_bits && (!to_set.is_empty() || !retired.is_empty()) {
                let boot = volume.boot;
                let (current_zero, patch_set, patch_clear) = {
                    let mut current =
                        Volume::new(PlannedImage { image: VolumeReader(volume), patches: &*staged }, boot)?;
                    let zero = checker::consistency::mft_image(&mut current)?;
                    let current_mft = Mft::from_decoded(&zero)?;
                    let record = u64::from(boot.record_bytes);
                    let slots = current_mft.stream(ATTR_DATA, &[])?.initialized_size()? / record;
                    let bitmap = current_mft.stream(ATTR_BITMAP, &[])?;
                    let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
                    let mut patch_set = Vec::new();
                    for number in to_set {
                        if !bitmap_bit(&mut current, bitmap, number, slots, &mut cache)? {
                            patch_set.push(number);
                        }
                    }
                    let mut patch_clear = Vec::new();
                    for &number in &retired {
                        if bitmap_bit(&mut current, bitmap, number, slots, &mut cache)? {
                            patch_clear.push(number);
                        }
                    }
                    (zero, patch_set, patch_clear)
                };
                if !patch_set.is_empty() || !patch_clear.is_empty() {
                    let current_mft = Mft::from_decoded(&current_zero)?;
                    let mut bit_stage = RepairPlan::new(staged.length)?;
                    {
                        let mut current =
                            Volume::new(PlannedImage { image: VolumeReader(volume), patches: &*staged }, boot)?;
                        for number in patch_set {
                            repair_record_bit(&mut current, &current_mft, number, true, &mut bit_stage)?;
                        }
                        for number in patch_clear {
                            repair_record_bit(&mut current, &current_mft, number, false, &mut bit_stage)?;
                        }
                    }
                    for patch in bit_stage.iter() {
                        staged.compose(patch?)?;
                    }
                }
            } else if !to_set.is_empty() {
                let record = u64::from(volume.boot.record_bytes);
                let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / record;
                let bitmap = mft.stream(ATTR_BITMAP, &[])?;
                let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
                for number in to_set {
                    // Record 15 taken for $MFT's $DATA is already allocated.
                    if !bitmap_bit(volume, bitmap, number, slots, &mut cache)? {
                        repair_record_bit(volume, mft, number, true, staged)?;
                    }
                }
            }
        }
        Ok(Staged { effects: self.effects, created, retired })
    }

    /// Resize $MFT's bitmap to bytes, keeping it resident when it fits an
    /// empty record and converting it to nonresident otherwise.
    fn resize_table_bitmap<R: ReadAt>(
        &mut self,
        volume: &mut Volume<R>,
        mft: &Mft<'_>,
        bytes: u64,
        defer_valid_length: bool,
    ) -> io::Result<Option<Stream>> {
        let cluster = u64::from(volume.boot.cluster_bytes);
        let (member, at) = self.located(ATTR_BITMAP, &[])?.ok_or_else(|| reject("$MFT has no bitmap"))?;
        let attribute = Mft::from_decoded(&self.map[&member].1)?.attribute_at(at)?;
        if attribute.nonresident {
            if defer_valid_length && attribute.data_size()? == bytes && attribute.initialized_size()? >= bytes {
                return Ok(None);
            }
            let (mut stream, _) = self.stream(ATTR_BITMAP, &[])?.ok_or_else(|| reject("$MFT has no bitmap"))?;
            let resized = stream.data != bytes;
            let want = bytes.div_ceil(cluster);
            let have = end_vcn(&stream.runs);
            if want > have {
                self.grow_runs(volume, mft, &mut stream.runs, want)?;
            } else if !defer_valid_length && want < have {
                for run in &stream.runs {
                    let start = run.vcn.max(want);
                    if let (Some(lcn), true) = (run.lcn, start < run.vcn + run.len) {
                        self.effects.released.push((lcn + (start - run.vcn), run.vcn + run.len - start));
                    }
                }
                stream.runs.retain(|run| run.vcn < want);
                if let Some(last) = stream.runs.last_mut() {
                    last.len = last.len.min(want - last.vcn);
                }
            }
            stream.allocated = end_vcn(&stream.runs) * cluster;
            stream.data = bytes;
            stream.initialized = if defer_valid_length && resized { stream.initialized.min(bytes) } else { bytes };
            self.store_stream(volume, mft, &stream)?;
            return Ok((defer_valid_length && stream.initialized < bytes).then(|| {
                stream.initialized = bytes;
                stream
            }));
        }
        let mut value = attribute.resident_value()?.to_vec();
        if defer_valid_length && value.len() as u64 == bytes {
            return Ok(None);
        }
        value.resize(bytes as usize, 0);
        let resized = StreamChange::resident(ATTR_BITMAP, &[], &value)?.attribute.unwrap();
        if resized.len() <= empty_record_room(volume.boot.record_bytes as usize) {
            self.store_resident(volume, mft, &resized)?;
        } else {
            let count = bytes.div_ceil(cluster).max(1);
            let runs = self.make_nonresident(volume, mft, count)?;
            let mut content = vec![0; (count * cluster) as usize];
            content[..value.len()].copy_from_slice(&value);
            for run in &runs {
                let at = (run.vcn * cluster) as usize;
                let end = at + (run.len * cluster) as usize;
                self.writes.push((run.lcn.unwrap() * cluster, content[at..end].to_vec()));
            }
            let stream = Stream {
                kind: ATTR_BITMAP,
                name: Vec::new(),
                flags: 0,
                unit: 0,
                runs,
                allocated: count * cluster,
                data: bytes,
                initialized: bytes,
            };
            self.store_stream(volume, mft, &stream)?;
        }
        Ok(None)
    }
}

struct Staged {
    effects: Effects,
    created: Vec<u64>,
    retired: Vec<u64>,
}
/// Refresh filename caches from validated standard information and DATA
/// sizes; this does not change their names or parent identities.
pub(super) fn refresh_duplicated<R: ReadAt>(volume: &mut Volume<R>, map: &mut Members, base: u64) -> io::Result<()> {
    if let Some(info) = duplicated(volume, map, base)? {
        write_duplicated(map, &info)?;
    }
    Ok(())
}

/// QueryDuplicatedInformation for a family; None without a resident
/// $STANDARD_INFORMATION in its base.
fn duplicated<R: ReadAt>(
    volume: &mut Volume<R>,
    map: &Members,
    base: u64,
) -> io::Result<Option<[u8; DUPLICATED_BYTES]>> {
    let mut info = [0_u8; DUPLICATED_BYTES];
    {
        let record = Mft::from_decoded(&map[&base].1)?;
        let Some(standard) = record
            .attributes()
            .find(|a| a.as_ref().is_ok_and(|a| a.kind == ATTR_STANDARD_INFORMATION && !a.nonresident))
            .transpose()?
        else {
            return Ok(None);
        };
        let standard = standard.resident_value()?;
        if standard.len() < STANDARD_BYTES {
            return Ok(None);
        }
        info[..STANDARD_TIMES * TIME_BYTES].copy_from_slice(&standard[..STANDARD_TIMES * TIME_BYTES]);
        let mut attributes = u32_at(standard, STANDARD_ATTRIBUTES_OFFSET)?;
        let flags = record.flags()?;
        if flags & record_layout::DIRECTORY != 0 {
            attributes |= DUPLICATED_DIRECTORY;
        }
        if flags & RECORD_VIEW_INDEX != 0 {
            attributes |= DUPLICATED_VIEW_INDEX;
        }
        info[DUP_ATTRIBUTES..DUP_ATTRIBUTES + 4].copy_from_slice(&attributes.to_le_bytes());
    }
    let mut reparse = None;
    let mut ea = None;
    let mut sizes = None;
    for (_, image) in map.values() {
        for attribute in Mft::from_decoded(image)?.attributes() {
            let attribute = attribute?;
            match attribute.kind {
                REPARSE_POINT if reparse.is_none() => {
                    let mut tag = [0; 4];
                    volume.read_attribute(attribute, 0, &mut tag)?;
                    reparse = Some(tag);
                }
                EA_INFORMATION if ea.is_none() && !attribute.nonresident => {
                    ea = Some(attribute.resident_value()?.to_vec());
                }
                ATTR_DATA if attribute.name_utf16le()?.is_empty() => {
                    if !attribute.nonresident {
                        let length = attribute.resident_value()?.len() as u64;
                        sizes = Some((align(length as usize) as u64, length));
                    } else if attribute.first_vcn()? == 0 {
                        let at = attribute.record_offset();
                        let allocated = if attribute.flags()? & COMPRESSED_FLAGS != 0 {
                            u64::from_le_bytes(
                                image[at + af::COMPRESSED_SIZE_OFFSET..at + af::COMPRESSED_SIZE_OFFSET + 8]
                                    .try_into()
                                    .unwrap(),
                            )
                        } else {
                            attribute.allocated_size()?
                        };
                        sizes = Some((allocated, attribute.data_size()?));
                    }
                }
                _ => {}
            }
        }
    }
    if let Some((allocated, data)) = sizes {
        info[DUP_ALLOCATED..DUP_ALLOCATED + 8].copy_from_slice(&allocated.to_le_bytes());
        info[DUP_DATA..DUP_DATA + 8].copy_from_slice(&data.to_le_bytes());
    }
    if let Some(tag) = reparse {
        info[DUP_EXTRA..DUP_EXTRA + 4].copy_from_slice(&tag);
    } else if let Some(value) = ea.filter(|value| value.len() == EA_INFORMATION_BYTES) {
        let packed = u16::from_le_bytes([value[0], value[1]]);
        info[DUP_EXTRA..DUP_EXTRA + 2].copy_from_slice(&packed.to_le_bytes());
        let unpacked = u32_at(&value, 4)?;
        if u32::from(packed) <= unpacked && unpacked - u32::from(packed) < 0x10000 {
            info[DUP_EXTRA + 2..DUP_EXTRA + 4].copy_from_slice(&((unpacked - u32::from(packed)) as u16).to_le_bytes());
        }
    }
    Ok(Some(info))
}

/// UpdateFileNames without an index tree: the duplicated information into
/// every resident FILE_NAME of the family.
fn write_duplicated(map: &mut Members, info: &[u8; DUPLICATED_BYTES]) -> io::Result<()> {
    for (_, image) in map.values_mut() {
        let offsets: Vec<usize> = Mft::from_decoded(image)?
            .attributes()
            .filter_map(|a| a.ok())
            .filter(|a| a.kind == ATTR_FILE_NAME && !a.nonresident)
            .map(|a| a.record_offset())
            .collect();
        for at in offsets {
            let value_length = u32_at(image, at + RESIDENT_VALUE_LENGTH)? as usize;
            let value = at
                + usize::from(u16::from_le_bytes([
                    image[at + RESIDENT_VALUE_OFFSET],
                    image[at + RESIDENT_VALUE_OFFSET + 1],
                ]));
            if value_length < NAME_TEXT + 2 || value_length < NAME_TEXT + 2 * usize::from(image[value + NAME_LENGTH]) {
                continue;
            }
            image[value + DUP_START..value + DUP_START + DUPLICATED_BYTES].copy_from_slice(info);
        }
    }
    Ok(())
}

/// $MFT's entries in one index node take its duplicated information; true
/// when one changed.
fn refresh_node(node: &mut [u8], header: usize, info: &[u8; DUPLICATED_BYTES]) -> io::Result<bool> {
    let name: Vec<u8> = "$MFT".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let first = header + u32_at(node, header)? as usize;
    let end = (header + u32_at(node, header + 4)? as usize).min(node.len());
    let (mut at, mut changed) = (first, false);
    while at + ENTRY_HEADER <= end {
        let length = usize::from(u16::from_le_bytes([node[at + ENTRY_LENGTH], node[at + ENTRY_LENGTH + 1]]));
        let key_length =
            usize::from(u16::from_le_bytes([node[at + ENTRY_KEY_LENGTH], node[at + ENTRY_KEY_LENGTH + 1]]));
        let flags = u16::from_le_bytes([node[at + ENTRY_FLAGS], node[at + ENTRY_FLAGS + 1]]);
        if length < ENTRY_HEADER || at + length > end || flags & ENTRY_LAST != 0 {
            break;
        }
        let key = at + ENTRY_HEADER;
        let reference = u64::from_le_bytes(node[at..at + 8].try_into().unwrap());
        if reference_number(reference) == system_record::MFT
            && key_length >= NAME_TEXT + name.len()
            && usize::from(node[key + NAME_LENGTH]) * 2 == name.len()
            && node[key + NAME_TEXT..key + NAME_TEXT + name.len()] == name[..]
        {
            let field = key + DUP_START..key + DUP_START + DUPLICATED_BYTES;
            if node[field.clone()] != info[..] {
                node[field].copy_from_slice(info);
                changed = true;
            }
        }
        at += length;
    }
    Ok(changed)
}

/// Undo an INDX block's update sequence; false when a sector tail is torn.
fn unprotect(block: &mut [u8], sector: usize) -> bool {
    let usa = usize::from(u16::from_le_bytes([block[4], block[5]]));
    let count = usize::from(u16::from_le_bytes([block[6], block[7]]));
    if count == 0 || usa + 2 * count > block.len() || (count - 1) * sector != block.len() {
        return false;
    }
    let token = [block[usa], block[usa + 1]];
    for index in 1..count {
        let tail = index * sector - 2;
        if block[tail..tail + 2] != token {
            return false;
        }
        block[tail] = block[usa + 2 * index];
        block[tail + 1] = block[usa + 2 * index + 1];
    }
    true
}

/// NTFS_INDEX_TREE::UpdateFileName for $MFT: NTFS_MFT_FILE::Flush passes
/// the root's $I30 to the record's Flush, so $MFT's root entry takes its
/// duplicated information (in place: the key's order does not change); the
/// root's own record is flushed too, refreshing its names.
fn refresh_root_entry<R: ReadAt>(
    allocation: Allocation,
    volume: &mut Volume<R>,
    mft: &Mft<'_>,
    info: &[u8; DUPLICATED_BYTES],
    staged: &mut RepairPlan,
) -> io::Result<()> {
    let i30: Vec<u8> = "$I30".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut root = Family::load(allocation, volume, mft, system_record::ROOT)?;
    let Some((member, at)) = root.located(ATTR_INDEX_ROOT, &i30)? else {
        return Ok(());
    };
    let mut value = Mft::from_decoded(&root.map[&member].1)?.attribute_at(at)?.resident_value()?.to_vec();
    let block_bytes = u32_at(&value, ROOT_BLOCK_BYTES)? as u64;
    if refresh_node(&mut value, ROOT_HEADER, info)? {
        e::set_resident_value(&mut root.map.get_mut(&member).unwrap().1, at, &value)?;
    }
    if let (Some((stream, _)), Some((owner, bitmap_at))) =
        (root.stream(ATTR_INDEX_ALLOCATION, &i30)?, root.located(ATTR_BITMAP, &i30)?)
    {
        let attribute = Mft::from_decoded(&root.map[&owner].1)?.attribute_at(bitmap_at)?;
        let bits = if attribute.nonresident {
            let mut bytes = vec![0; attribute.data_size()? as usize];
            volume.read_attribute(attribute, 0, &mut bytes)?;
            bytes
        } else {
            attribute.resident_value()?.to_vec()
        };
        let sector = usize::from(volume.boot.bytes_per_sector);
        for block in 0..stream.data / block_bytes.max(1) {
            if bits.get((block / 8) as usize).is_none_or(|byte| byte & (1 << (block % 8)) == 0) {
                continue;
            }
            let mut node = vec![0; block_bytes as usize];
            read_mapped(volume, &stream.runs, block * block_bytes, &mut node)?;
            if &node[..4] != INDEX_SIGNATURE || !unprotect(&mut node, sector) {
                continue;
            }
            if refresh_node(&mut node, BLOCK_HEADER, info)? {
                ntfs_rs::mft::protect_fixups(&mut node)?;
                stage_mapped(volume, &stream.runs, block * block_bytes, &node, staged)?;
            }
        }
    }
    root.stage(volume, mft, staged)?;
    Ok(())
}
/// Publish pending table growth; a context without growth requires no rewrite.
pub(super) fn flush_table(context: &mut Context<'_>) -> io::Result<()> {
    if !has_pending(&context.allocation) {
        return Ok(());
    }
    flush_growth(context)?;
    context.allocation.borrow_mut().pending = None;
    Ok(())
}

fn flush_growth(context: &mut Context<'_>) -> io::Result<()> {
    let record = u64::from(context.boot.record_bytes);
    // The records: bitmap attribute sizes, $DATA, then the family. A record
    // $MFT's bitmap takes here may grow the MFT again (Extend), and the pass
    // then runs again with the new size, as NTFS_MFT_FILE::Flush loops until
    // $MFT's $DATA keeps its size.
    let mut staged = context.staging()?;
    let staged_table = {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let mut table = Family::load(context.allocation.clone(), &mut volume, &mft, system_record::MFT)?;
        loop {
            let growth = pending(&context.allocation).unwrap();
            let bytes = ntfs_rs::mft_growth::bitmap_bytes(growth.data.data / record);
            let later_bitmap = table.resize_table_bitmap(&mut volume, &mft, bytes, true)?;
            if pending(&context.allocation).unwrap().data.data != growth.data.data {
                println!(
                    "spotfix_mft_flush regrown records={}",
                    pending(&context.allocation).unwrap().data.data / record
                );
                continue;
            }
            table.store_table_data(&mut volume, &mft, &growth.data)?;
            table.save_list(&mut volume, &mft)?;
            if pending(&context.allocation).unwrap().data.data != growth.data.data {
                println!(
                    "spotfix_mft_flush regrown records={}",
                    pending(&context.allocation).unwrap().data.data / record
                );
                continue;
            }
            if let Some(stream) = later_bitmap {
                table.store_stream(&mut volume, &mft, &stream)?;
                table.save_list(&mut volume, &mft)?;
                if pending(&context.allocation).unwrap().data.data != growth.data.data {
                    println!(
                        "spotfix_mft_flush regrown records={}",
                        pending(&context.allocation).unwrap().data.data / record
                    );
                    continue;
                }
            }
            break;
        }
        let base = table.reference;
        refresh_duplicated(&mut volume, &mut table.map, base)?;
        table.stage_members(&mut volume, &mft, &mut staged, false)?
    };
    context.commit(staged)?;
    finalize_growth(context, staged_table.effects, &staged_table.created, &staged_table.retired)
}

/// Post-commit half of a growth flush: write $MFT's bitmap bytes (resident or
/// nonresident, reflecting whatever residency the committed $MFT now holds),
/// zero unused grown slots, refresh $MFT's root index entry and publish
/// cluster bitmap effects.
fn finalize_growth(
    context: &mut Context<'_>,
    effects: Effects,
    table_created: &[u64],
    table_retired: &[u64],
) -> io::Result<()> {
    let record = u64::from(context.boot.record_bytes);
    let growth = pending(&context.allocation).unwrap();
    let slots = growth.data.data / record;
    let bytes = ntfs_rs::mft_growth::bitmap_bytes(slots);
    let mut staged = context.staging()?;
    {
        let mut volume = context.volume()?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = Mft::from_decoded(&zero)?;
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let resident_bitmap = !bitmap.nonresident;
        let mut current = vec![0; bytes as usize];
        volume.read_attribute(bitmap, 0, &mut current)?;
        let mut wanted = current.clone();
        let old_bytes = (growth.old_slots.div_ceil(8) as usize).min(wanted.len());
        for byte in old_bytes..wanted.len() {
            wanted[byte] = 0;
        }
        for bit in growth.old_slots..(old_bytes as u64 * 8) {
            wanted[(bit / 8) as usize] &= !(1 << (bit % 8));
        }
        for &number in table_retired {
            if number < slots {
                wanted[(number / 8) as usize] &= !(1 << (number % 8));
            }
        }
        for &number in growth.taken.iter().chain(table_created) {
            if number < slots {
                wanted[(number / 8) as usize] |= 1 << (number % 8);
            }
        }
        if resident_bitmap {
            let mut table = Family::load(context.allocation.clone(), &mut volume, &mft, system_record::MFT)?;
            let (member, at) = table.located(ATTR_BITMAP, &[])?.unwrap();
            e::set_resident_value(&mut table.map.get_mut(&member).unwrap().1, at, &wanted)?;
            table.stage_members(&mut volume, &mft, &mut staged, false)?;
        } else {
            let runs = runs_of(bitmap)?;
            let mut physical = vec![0; bytes as usize];
            read_mapped(&mut volume, &runs, 0, &mut physical)?;
            let mut byte = 0;
            while byte < wanted.len() {
                if physical[byte] == wanted[byte] {
                    byte += 1;
                    continue;
                }
                let start = byte;
                while byte < wanted.len() && physical[byte] != wanted[byte] {
                    byte += 1;
                }
                stage_mapped(&mut volume, &runs, start as u64, &wanted[start..byte], &mut staged)?;
            }
        }
        let data = runs_of(mft.stream(ATTR_DATA, &[])?)?;
        let zeros = vec![0; record as usize];
        for number in growth.old_bytes / record..slots {
            if growth.taken.contains(&number) || table_created.contains(&number) {
                continue;
            }
            let mut slot = vec![0; record as usize];
            read_mapped(&mut volume, &data, number * record, &mut slot)?;
            if slot != zeros {
                stage_mapped(&mut volume, &data, number * record, &zeros, &mut staged)?;
            }
        }
        let table = Family::load(context.allocation.clone(), &mut volume, &mft, system_record::MFT)?;
        if let Some(info) = duplicated(&mut volume, &table.map, table.reference)? {
            refresh_root_entry(context.allocation.clone(), &mut volume, &mft, &info, &mut staged)?;
        }
        println!(
            "spotfix_mft_flush records={slots} bitmap_bytes={bytes} taken={:?} table_records={table_created:?}",
            growth.taken
        );
    }
    context.commit(staged)?;
    effects.publish_allocations(context)
}

#[cfg(test)]
#[path = "../tests/checker/spot_family.rs"]
mod tests;
