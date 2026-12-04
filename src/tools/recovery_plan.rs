//! Module: slate_ntfs_tools::recovery_io::models::plan
//! Purpose: Represent recovery patches, replay plans, and composed planned images.
//! Created: 2026-10-02
//! Architecture: PatchSet and RepairPlan store byte-verified edits in scratch files;
//!     PlannedImage overlays composed edits during offline recovery planning.

use super::storage::{read_words, write_words, RecordStore, WORD_BYTES};
use super::CoreIo;
use super::{checker, reject, Image};
use checker::consistency::{inventory_lower_bound, inventory_next, DiskInventory, Row, INVENTORY_BYTES};
use ntfs_rs::volume::ReadAt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Encoded PatchSet rows: physical offset, image size, undo and continuation
/// flags, then the before and after images.
const PATCH_SIZE_OFFSET: usize = WORD_BYTES;
const PATCH_UNDO_OFFSET: usize = PATCH_SIZE_OFFSET + WORD_BYTES;
const PATCH_CONTINUATION_OFFSET: usize = PATCH_UNDO_OFFSET + 1;
const PATCH_HEADER_BYTES: usize = PATCH_CONTINUATION_OFFSET + 1;
use super::ENCODED_BOOL_TRUE;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Patch {
    pub(crate) physical: u64,
    pub(crate) before: Vec<u8>,
    pub(crate) after: Vec<u8>,
    pub(crate) undo: bool,
    // Physical fragments of one logical metadata record share a flush.
    pub(crate) continuation: bool,
}

impl Patch {
    /// An ordinary redo patch that owns its own flush.
    pub(crate) fn new(physical: u64, before: Vec<u8>, after: Vec<u8>) -> Self {
        Self { physical, before, after, undo: false, continuation: false }
    }

    fn end(&self) -> u64 {
        self.physical + self.after.len() as u64
    }

    /// Write the after image only while the target still holds the before image.
    pub(crate) fn apply_to(&self, output: &File, changed: &str) -> io::Result<()> {
        let mut observed = vec![0; self.before.len()];
        output.read_exact_at(&mut observed, self.physical)?;
        if observed != self.before {
            return Err(reject(changed));
        }
        output.write_all_at(&self.after, self.physical)
    }

    /// Overlay validated extents; caller iteration order decides later overrides.
    pub(crate) fn copy_after_into(&self, at: u64, out: &mut [u8]) {
        let lo = at.max(self.physical);
        let hi = (at + out.len() as u64).min(self.end());
        if lo < hi {
            out[(lo - at) as usize..(hi - at) as usize]
                .copy_from_slice(&self.after[(lo - self.physical) as usize..(hi - self.physical) as usize]);
        }
    }
}

pub(crate) struct PatchSet {
    rows: RecordStore,
    /// Sorted (physical, number, size) rows built once the plan is complete.
    physical: Option<File>,
}

impl PatchSet {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self { rows: RecordStore::new()?, physical: None })
    }

    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(crate) fn encode(patch: &Patch) -> io::Result<Vec<u8>> {
        if patch.before.len() != patch.after.len() {
            return Err(reject("patch size mismatch"));
        }
        let mut row = Vec::with_capacity(PATCH_HEADER_BYTES + 2 * patch.after.len());
        row.extend_from_slice(&patch.physical.to_le_bytes());
        row.extend_from_slice(&(patch.before.len() as u64).to_le_bytes());
        row.push(u8::from(patch.undo));
        row.push(u8::from(patch.continuation));
        row.extend_from_slice(&patch.before);
        row.extend_from_slice(&patch.after);
        Ok(row)
    }

    pub(crate) fn push(&mut self, patch: Patch) -> io::Result<()> {
        self.rows.push(&Self::encode(&patch)?)
    }

    pub(crate) fn extend(&mut self, patches: impl IntoIterator<Item = Patch>) -> io::Result<()> {
        patches.into_iter().try_for_each(|patch| self.push(patch))
    }

    pub(crate) fn get(&self, number: usize) -> io::Result<Patch> {
        let row = self.rows.get(number)?;
        if row.len() < PATCH_HEADER_BYTES {
            return Err(reject("short replay patch"));
        }
        let size = ntfs_rs::bytes::u64_at(&row, PATCH_SIZE_OFFSET)? as usize;
        if Some(row.len()) != size.checked_mul(2).and_then(|images| images.checked_add(PATCH_HEADER_BYTES))
            || row[PATCH_UNDO_OFFSET] > ENCODED_BOOL_TRUE
            || row[PATCH_CONTINUATION_OFFSET] > ENCODED_BOOL_TRUE
        {
            return Err(reject("invalid replay patch"));
        }
        Ok(Patch {
            physical: ntfs_rs::bytes::u64_at(&row, 0)?,
            before: row[PATCH_HEADER_BYTES..PATCH_HEADER_BYTES + size].to_vec(),
            after: row[PATCH_HEADER_BYTES + size..].to_vec(),
            undo: row[PATCH_UNDO_OFFSET] != 0,
            continuation: row[PATCH_CONTINUATION_OFFSET] != 0,
        })
    }

    pub(crate) fn replace(&self, number: usize, patch: &Patch) -> io::Result<()> {
        self.rows.replace(number, &Self::encode(patch)?)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = io::Result<Patch>> + '_ {
        (0..self.len()).map(|number| self.get(number))
    }

    pub(crate) fn matches(&self, other: &Self) -> io::Result<bool> {
        same_patches(self.len(), other.len(), |number| Ok((self.get(number)?, other.get(number)?)))
    }

    pub(crate) fn clear(&mut self) -> io::Result<()> {
        *self = Self::new()?;
        Ok(())
    }

    pub(crate) fn build_index(&mut self) -> io::Result<()> {
        let mut entries = DiskInventory::new();
        for number in 0..self.len() {
            let patch = self.get(number)?;
            entries.push([patch.physical, number as u64, patch.after.len() as u64, 0])?;
        }
        let mut index = entries.finish()?;
        let mut previous_end = 0;
        while let Some([at, _, size, _]) = inventory_next(&mut index)? {
            if at < previous_end {
                return Err(reject("overlapping replay targets"));
            }
            previous_end = at.checked_add(size).ok_or_else(|| reject("replay target overflow"))?;
        }
        self.physical = Some(index);
        Ok(())
    }

    pub(crate) fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(out.len() as u64).ok_or_else(|| reject("replay read overflow"))?;
        let index = self.physical.as_ref().ok_or_else(|| reject("missing replay patch index"))?;
        let count = index.metadata()?.len() / INVENTORY_BYTES as u64;
        // Start one row early: a patch beginning before at may still overlap it.

        let first = inventory_lower_bound(index, at)?.saturating_sub(1);
        for position in first..count {
            let [physical, number, size, _] = read_words::<4>(index, position * INVENTORY_BYTES as u64)?;
            if physical >= end {
                break;
            }
            let patch = self.get(number as usize)?;
            if patch.physical != physical || patch.after.len() as u64 != size {
                return Err(reject("replay patch index mismatch"));
            }
            patch.copy_after_into(at, out);
        }
        Ok(())
    }
}

/// Compare two equally ordered patch sequences by value.
fn same_patches(
    left: usize,
    right: usize,
    mut pair: impl FnMut(usize) -> io::Result<(Patch, Patch)>,
) -> io::Result<bool> {
    if left != right {
        return Ok(false);
    }
    for number in 0..left {
        let (a, b) = pair(number)?;
        if a != b {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) struct ReplayPlan {
    pub(crate) preparation: PatchSet,
    pub(crate) patches: PatchSet,
    pub(crate) publication: PatchSet,
    // Advanced-history diagnostics. Legacy plans leave these at zero.
    pub(crate) tail_pages: usize,
    pub(crate) transaction_instances: usize,
    pub(crate) compensation_records: usize,
}

impl ReplayPlan {
    pub(crate) fn matches(&self, other: &Self) -> io::Result<bool> {
        Ok(self.tail_pages == other.tail_pages
            && self.transaction_instances == other.transaction_instances
            && self.compensation_records == other.compensation_records
            && self.preparation.matches(&other.preparation)?
            && self.patches.matches(&other.patches)?
            && self.publication.matches(&other.publication)?)
    }
}

// Read the proposed recovery result without changing the source. A torn root
// index must be repairable before it can be used to look for hiberfil.sys.
pub(crate) struct PlannedImage<'a, P: ?Sized, R = Image> {
    pub(crate) image: R,
    pub(crate) patches: &'a P,
}

impl<'a, P: PatchOverlay + ?Sized> PlannedImage<'a, P> {
    // Every projection opens a fresh read-only handle. Never retain a view
    // across plan mutation or merge the separate validation passes.
    pub(crate) fn open(source: &std::path::Path, patches: &'a P) -> io::Result<Self> {
        crate::cancellation::checkpoint()?;
        Ok(Self { image: Image::open(source)?, patches })
    }

    pub(crate) fn volume(
        source: &std::path::Path,
        patches: &'a P,
        boot: ntfs_rs::boot::BootSector,
    ) -> io::Result<ntfs_rs::volume::Volume<Self>> {
        Ok(ntfs_rs::volume::Volume::new(Self::open(source, patches)?, boot)?)
    }
}

pub(crate) trait PatchOverlay {
    fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()>;
}

impl PatchOverlay for [Patch] {
    fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()> {
        self.iter().for_each(|patch| patch.copy_after_into(at, out));
        Ok(())
    }
}

impl PatchOverlay for Vec<Patch> {
    fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()> {
        self.as_slice().overlay(at, out)
    }
}

impl PatchOverlay for PatchSet {
    fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()> {
        PatchSet::overlay(self, at, out)
    }
}

impl PatchOverlay for RepairPlan {
    fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()> {
        RepairPlan::overlay(self, at, out)
    }
}

impl<P: PatchOverlay + ?Sized, R: ReadAt> ReadAt for PlannedImage<'_, P, R> {
    fn read_exact_at(&mut self, at: u64, out: &mut [u8]) -> ntfs_rs::Result<()> {
        self.image.read_exact_at(at, out)?;
        self.patches.overlay(at, out).io()
    }
}

pub(crate) const WRITE_VIEW_BYTES: usize = 128 * 1024;
const VIEW_BYTES: u64 = WRITE_VIEW_BYTES as u64;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WriteViewStats {
    pub peak_bytes: u64,
    pub hits: u64,
    pub spills: u64,
}

struct PayloadView {
    bytes: Vec<u8>,
    touched: u64,
}

// Only private pending payloads enter these views. Eviction writes to the
// existing scratch file; it never publishes bytes or grants device authority.
struct PlanPayload {
    file: File,
    length: u64,
    views: BTreeMap<u64, PayloadView>,
    max_views: usize,
    clock: u64,
    stats: WriteViewStats,
}

impl PlanPayload {
    fn new(file: File, budget: u64) -> io::Result<Self> {
        Ok(Self {
            length: file.metadata()?.len(),
            file,
            views: BTreeMap::new(),
            max_views: (budget / VIEW_BYTES) as usize,
            clock: 0,
            stats: WriteViewStats::default(),
        })
    }

    /// Load the view at offset, evicting the least recently used one;
    /// false means this access streams through the scratch file instead.
    fn admit(&mut self, offset: u64) -> io::Result<bool> {
        self.clock += 1;
        if let Some(view) = self.views.get_mut(&offset) {
            view.touched = self.clock;
            return Ok(true);
        }
        if self.max_views == 0 {
            return Ok(false);
        }
        if self.views.len() == self.max_views {
            let oldest = *self.views.iter().min_by_key(|(_, view)| view.touched).unwrap().0;
            let valid = self.length.saturating_sub(oldest).min(VIEW_BYTES) as usize;
            // Retain the full pending view if the backing write fails.

            self.file.write_all_at(&self.views[&oldest].bytes[..valid], oldest)?;
            self.views.remove(&oldest);
            self.stats.spills += 1;
        }
        let mut bytes = vec![0; WRITE_VIEW_BYTES];
        let mut done = 0;
        while done < bytes.len() {
            match self.file.read_at(&mut bytes[done..], offset + done as u64) {
                Ok(0) => break,
                Ok(read) => done += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        self.views.insert(offset, PayloadView { bytes, touched: self.clock });
        self.stats.peak_bytes = self.stats.peak_bytes.max(self.views.len() as u64 * VIEW_BYTES);
        Ok(true)
    }

    fn write_at(&mut self, mut at: u64, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let offset = at / VIEW_BYTES * VIEW_BYTES;
            let within = (at - offset) as usize;
            let count = bytes.len().min(WRITE_VIEW_BYTES - within);
            if self.admit(offset)? {
                self.views.get_mut(&offset).unwrap().bytes[within..within + count].copy_from_slice(&bytes[..count]);
            } else {
                self.file.write_all_at(&bytes[..count], at)?;
            }
            at += count as u64;
            self.length = self.length.max(at);
            bytes = &bytes[count..];
        }
        Ok(())
    }

    fn read_at(&mut self, mut at: u64, mut output: &mut [u8]) -> io::Result<()> {
        if at + output.len() as u64 > self.length {
            return Err(reject("pending payload read exceeds its recorded length"));
        }
        while !output.is_empty() {
            let offset = at / VIEW_BYTES * VIEW_BYTES;
            let within = (at - offset) as usize;
            let count = output.len().min(WRITE_VIEW_BYTES - within);
            if let Some(view) = self.views.get_mut(&offset) {
                self.clock += 1;
                view.touched = self.clock;
                output[..count].copy_from_slice(&view.bytes[within..within + count]);
                self.stats.hits += 1;
            } else {
                self.file.read_exact_at(&mut output[..count], at)?;
            }
            at += count as u64;
            output = &mut output[count..];
        }
        Ok(())
    }
}

const REPAIR_UNIT_BYTES: usize = super::REPAIR_CHUNK_BYTES as usize;
const PLAN_SECTOR_BYTES: u64 = super::NTFS_SECTOR_BYTES as u64;
/// A sector-index word holds a biased link offset; zero ends the chain.
const PLAN_LINK_ABSENT: u64 = 0;
const PLAN_LINK_OFFSET_BIAS: u64 = 1;
const PLAN_LINK_BYTES: u64 = 2 * WORD_BYTES as u64;

// Structural plans retain descriptors, payloads and a sparse sector index on
// disk. No volume-wide vector of patch bytes or interval nodes is retained.
// Each descriptor is at most 64 KiB, independently redoable from the durable
// external journal; the full dependency plan remains guarded until validation.
struct RepairStorage {
    /// One word per sector: the head of its descriptor link chain.
    sector_index: File,
    /// Rows of (physical, payload offset, size, 0).
    descriptors: File,
    payload: PlanPayload,
    /// Rows of (descriptor number, next link).
    links: File,
    links_len: u64,
}

impl RepairStorage {
    fn descriptor(&self, number: u64) -> io::Result<Row> {
        read_words(&self.descriptors, number * INVENTORY_BYTES as u64)
            .map_err(|_| reject("truncated plan descriptor"))
    }

    /// Visit every descriptor linked from the sectors covering physical..end.
    fn visit(
        &self,
        physical: u64,
        end: u64,
        mut visit: impl FnMut(u64, u64, Row) -> io::Result<()>,
    ) -> io::Result<()> {
        for sector in physical / PLAN_SECTOR_BYTES..end.div_ceil(PLAN_SECTOR_BYTES) {
            let [mut link] = read_words(&self.sector_index, sector * WORD_BYTES as u64)?;
            while link != PLAN_LINK_ABSENT {
                let [number, next] = read_words(&self.links, link - PLAN_LINK_OFFSET_BIAS)?;
                visit(sector, number, self.descriptor(number)?)?;
                link = next;
            }
        }
        Ok(())
    }
}

pub(crate) struct RepairPlan {
    pub(crate) length: u64,
    pub(crate) recovery_created: u64,
    pub(crate) count: usize,
    pub(crate) index_cache_bytes: u64,
    storage: std::cell::RefCell<RepairStorage>,
}

impl RepairPlan {
    pub(crate) fn write_view_stats(&self) -> WriteViewStats {
        self.storage.borrow().payload.stats
    }

    pub(crate) fn new(length: u64) -> io::Result<Self> {
        Self::with_scan_budget(length, None)
    }

    pub(crate) fn with_scan_budget(length: u64, budget: Option<checker::ScanBudget>) -> io::Result<Self> {
        let scratch = checker::consistency::scratch_file;
        let sector_index = scratch()?;
        sector_index.set_len(length.div_ceil(PLAN_SECTOR_BYTES) * WORD_BYTES as u64)?;
        let elapsed =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?;
        Ok(Self {
            length,
            recovery_created: ntfs_rs::std_info::from_unix(elapsed.as_secs() as i64, elapsed.subsec_nanos()),
            count: 0,
            index_cache_bytes: budget
                .map_or(checker::consistency::INDEX_CACHE_BYTES, |budget| budget.index_cache_bytes),
            storage: std::cell::RefCell::new(RepairStorage {
                sector_index,
                descriptors: scratch()?,
                payload: PlanPayload::new(scratch()?, budget.map_or(0, |budget| budget.write_view_cache_bytes))?,
                links: scratch()?,
                links_len: 0,
            }),
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.count
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(crate) fn get(&self, number: usize) -> io::Result<Patch> {
        if number >= self.count {
            return Err(reject("invalid plan descriptor"));
        }
        let storage = &mut *self.storage.borrow_mut();
        let [physical, offset, size, _] = storage.descriptor(number as u64)?;
        if size == 0 || size > REPAIR_UNIT_BYTES as u64 {
            return Err(reject("invalid plan unit"));
        }
        let mut before = vec![0; size as usize];
        let mut after = before.clone();
        storage.payload.read_at(offset, &mut before)?;
        storage.payload.read_at(offset + size, &mut after)?;
        Ok(Patch::new(physical, before, after))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = io::Result<Patch>> + '_ {
        (0..self.count).map(|i| self.get(i))
    }

    pub(crate) fn matches(&self, other: &Self) -> io::Result<bool> {
        same_patches(self.count, other.count, |number| Ok((self.get(number)?, other.get(number)?)))
    }

    pub(crate) fn push(&mut self, patch: Patch) -> io::Result<()> {
        if patch.before.len() != patch.after.len()
            || patch.after.is_empty()
            || patch.physical.checked_add(patch.after.len() as u64).is_none_or(|end| end > self.length)
        {
            return Err(reject("invalid structural repair range"));
        }
        let storage = self.storage.get_mut();
        for start in (0..patch.after.len()).step_by(REPAIR_UNIT_BYTES) {
            let size = (patch.after.len() - start).min(REPAIR_UNIT_BYTES);
            let (before, after) = (&patch.before[start..start + size], &patch.after[start..start + size]);
            let physical = patch.physical + start as u64;
            let end = physical + size as u64;
            let mut existing = None;
            storage.visit(physical, end, |_, _, [at, payload, bytes, _]| {
                if physical < at + bytes && at < end {
                    if at != physical || bytes != size as u64 {
                        return Err(reject("overlapping structural repair targets"));
                    }
                    existing = Some(payload + bytes);
                }
                Ok(())
            })?;
            if let Some(after_at) = existing {
                let mut current = vec![0; size];
                storage.payload.read_at(after_at, &mut current)?;
                if current != before {
                    return Err(reject("conflicting repair preimages"));
                }
                storage.payload.write_at(after_at, after)?;
                continue;
            }
            let offset = storage.payload.length;
            storage.payload.write_at(offset, before)?;
            storage.payload.write_at(offset + size as u64, after)?;
            let number = self.count as u64;
            write_words(&storage.descriptors, number * INVENTORY_BYTES as u64, [physical, offset, size as u64, 0])?;
            for sector in physical / PLAN_SECTOR_BYTES..end.div_ceil(PLAN_SECTOR_BYTES) {
                let at = sector * WORD_BYTES as u64;
                let [previous] = read_words(&storage.sector_index, at)?;
                write_words(&storage.links, storage.links_len, [number, previous])?;
                write_words(&storage.sector_index, at, [storage.links_len + PLAN_LINK_OFFSET_BIAS])?;
                storage.links_len += PLAN_LINK_BYTES;
            }
            self.count += 1;
        }
        Ok(())
    }

    pub(crate) fn overlay(&self, at: u64, out: &mut [u8]) -> io::Result<()> {
        let end = at
            .checked_add(out.len() as u64)
            .filter(|end| *end <= self.length)
            .ok_or_else(|| reject("plan read outside source"))?;
        let storage = &mut *self.storage.borrow_mut();
        let mut reads = Vec::new();
        storage.visit(at, end, |sector, _, [physical, payload, size, _]| {
            let lo = at.max(physical).max(sector * PLAN_SECTOR_BYTES);
            let hi = end.min(physical + size).min((sector + 1) * PLAN_SECTOR_BYTES);
            if lo < hi {
                reads.push((payload + size + lo - physical, lo, hi));
            }
            Ok(())
        })?;
        for (source, lo, hi) in reads {
            storage.payload.read_at(source, &mut out[(lo - at) as usize..(hi - at) as usize])?;
        }
        Ok(())
    }

    // Combine successive edits of the same record without losing its original
    // preimage. Other overlaps remain an error in the final plan validation.
    pub(crate) fn compose(&mut self, patch: Patch) -> io::Result<()> {
        if patch.before.len() != patch.after.len() || patch.after.is_empty() {
            return Err(reject("invalid composed repair range"));
        }
        let end = patch
            .physical
            .checked_add(patch.after.len() as u64)
            .filter(|&end| end <= self.length)
            .ok_or_else(|| reject("composed repair exceeds volume"))?;
        let mut numbers = BTreeSet::new();
        self.storage.get_mut().visit(patch.physical, end, |_, number, [physical, _, size, _]| {
            if physical < end && patch.physical < physical + size {
                numbers.insert(number as usize);
            }
            Ok(())
        })?;
        let mut old = numbers.into_iter().map(|n| self.get(n)).collect::<io::Result<Vec<_>>>()?;
        old.sort_by_key(|p| p.physical);
        let mut updates = Vec::new();
        let mut cursor = patch.physical;
        let slice = |from: u64, to: u64| {
            let (a, b) = ((from - patch.physical) as usize, (to - patch.physical) as usize);
            Patch::new(from, patch.before[a..b].to_vec(), patch.after[a..b].to_vec())
        };
        for previous in old {
            let from = patch.physical.max(previous.physical);
            let to = end.min(previous.end());
            let source = (from - patch.physical) as usize;
            let destination = (from - previous.physical) as usize;
            let size = (to - from) as usize;
            if previous.after[destination..destination + size] != patch.before[source..source + size] {
                return Err(reject("conflicting composed repair preimages"));
            }
            if cursor < from {
                updates.push(slice(cursor, from));
            }
            let mut after = previous.after.clone();
            after[destination..destination + size].copy_from_slice(&patch.after[source..source + size]);
            updates.push(Patch::new(previous.physical, previous.after, after));
            cursor = to;
        }
        if cursor < end {
            updates.push(slice(cursor, end));
        }
        updates.into_iter().try_for_each(|update| self.push(update))
    }
}

#[cfg(test)]
mod tests {
    include!("../tests/recovery/plan_tests.rs");
}
#[cfg(test)]
include!("../tests/recovery/plan_support.rs");
