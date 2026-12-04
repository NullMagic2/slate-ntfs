//! Module: slate_ntfs_tools::recovery_io::models::storage
//! Purpose: Provide disk-backed scratch stores, word arrays, and hash tables for recovery.
//! Created: 2026-10-02
//! Architecture: Recovery planners keep variable-length rows, sparse word arrays,
//!     and open-addressed slot tables in private scratch files rather than RAM.

use super::{SCRATCH_CAPACITY_GROWTH, SCRATCH_INITIAL_CAPACITY, SCRATCH_LOAD_DENOMINATOR};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub(crate) const WORD_BYTES: usize = std::mem::size_of::<u64>();
const INDEX_ENTRY_WORDS: usize = 2;
const INDEX_ENTRY_BYTES: usize = WORD_BYTES * INDEX_ENTRY_WORDS;
const MAPPING_ALIGNMENT: u64 = 64 * 1024;
const BIASED_ABSENT: u64 = 0;
const BIASED_OFFSET: u64 = 1;

// Fixed-word scratch rows share byte framing; each caller retains its own
// key policy, sparse-row handling and checked index-offset diagnostics.
pub(crate) fn read_words<const WORDS: usize>(file: &File, offset: u64) -> io::Result<[u64; WORDS]> {
    let mut bytes = [[0; WORD_BYTES]; WORDS];
    file.read_exact_at(bytes.as_flattened_mut(), offset)?;
    Ok(bytes.map(u64::from_le_bytes))
}

pub(crate) fn write_words<const WORDS: usize>(file: &File, offset: u64, words: [u64; WORDS]) -> io::Result<()> {
    file.write_all_at(words.map(u64::to_le_bytes).as_flattened(), offset)
}

pub(crate) fn decode_words<const WORDS: usize>(bytes: &[u8]) -> Option<[u64; WORDS]> {
    let prefix = bytes.get(..WORDS * WORD_BYTES)?;
    Some(std::array::from_fn(|i| {
        let start = i * WORD_BYTES;
        u64::from_le_bytes(prefix[start..start + WORD_BYTES].try_into().unwrap())
    }))
}

pub(crate) fn push_words(out: &mut Vec<u8>, words: &[u64]) {
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

/// Allocate and mutably map a private zero-filled scratch file.
pub(crate) fn mapped_scratch_file(bytes: u64) -> io::Result<(File, memmap2::MmapMut)> {
    let backing = super::checker::consistency::scratch_file()?;
    backing.set_len(bytes)?;
    let map = unsafe { memmap2::MmapMut::map_mut(&backing)? };
    Ok((backing, map))
}

/// Sparse direct-indexed disk array of fixed-width word rows.
/// Unwritten slots beyond EOF read back as zeros.
pub(crate) struct WordArray<const WORDS: usize> {
    file: File,
}

impl<const WORDS: usize> WordArray<WORDS> {
    const ROW_BYTES: u64 = (WORDS * WORD_BYTES) as u64;

    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self { file: super::checker::consistency::scratch_file()? })
    }

    pub(crate) fn with_slots(slots: u64) -> io::Result<Self> {
        let array = Self::new()?;
        let bytes = slots.checked_mul(Self::ROW_BYTES).ok_or_else(|| super::reject("word array overflow"))?;
        array.file.set_len(bytes)?;
        Ok(array)
    }

    fn offset(index: u64) -> io::Result<u64> {
        index.checked_mul(Self::ROW_BYTES).ok_or_else(|| super::reject("word array offset overflow"))
    }

    pub(crate) fn read(&self, index: u64) -> io::Result<[u64; WORDS]> {
        let at = Self::offset(index)?;
        let end = at.checked_add(Self::ROW_BYTES).ok_or_else(|| super::reject("word array offset overflow"))?;
        if self.file.metadata()?.len() < end {
            return Ok([0; WORDS]);
        }
        read_words(&self.file, at)
    }

    pub(crate) fn write(&self, index: u64, row: [u64; WORDS]) -> io::Result<()> {
        write_words(&self.file, Self::offset(index)?, row)
    }

    pub(crate) fn get_biased(&self, index: u64, word: usize) -> io::Result<Option<usize>> {
        let value = self.read(index)?[word];
        if value == BIASED_ABSENT {
            Ok(None)
        } else {
            usize::try_from(value - BIASED_OFFSET).map(Some).map_err(|_| super::reject("word array index overflow"))
        }
    }

    pub(crate) fn set_biased(&self, index: u64, word: usize, value: Option<usize>) -> io::Result<()> {
        let mut row = self.read(index)?;
        row[word] = match value {
            Some(n) => (n as u64).checked_add(BIASED_OFFSET).ok_or_else(|| super::reject("word array index overflow"))?,
            None => BIASED_ABSENT,
        };
        self.write(index, row)
    }
}

/// Open-addressed linear-probing disk hash table of fixed-width word slots.
pub(crate) struct DiskHashTable<const WORDS: usize> {
    slots: File,
    capacity: u64,
    count: u64,
}

impl<const WORDS: usize> DiskHashTable<WORDS> {
    const SLOT_BYTES: u64 = (WORDS * WORD_BYTES) as u64;

    pub(crate) fn new() -> io::Result<Self> {
        let slots = super::checker::consistency::scratch_file()?;
        slots.set_len(SCRATCH_INITIAL_CAPACITY * Self::SLOT_BYTES)?;
        Ok(Self { slots, capacity: SCRATCH_INITIAL_CAPACITY, count: 0 })
    }

    pub(crate) fn capacity(&self) -> u64 {
        self.capacity
    }

    fn slot_offset(position: u64) -> io::Result<u64> {
        position.checked_mul(Self::SLOT_BYTES).ok_or_else(|| super::reject("scratch table overflow"))
    }

    pub(crate) fn read_slot(&self, position: u64) -> io::Result<[u64; WORDS]> {
        read_words(&self.slots, Self::slot_offset(position)?)
    }

    pub(crate) fn write_slot(&self, position: u64, row: [u64; WORDS]) -> io::Result<()> {
        write_words(&self.slots, Self::slot_offset(position)?, row)
    }

    pub(crate) fn probe(
        &self,
        hash: u64,
        mut is_empty: impl FnMut(&[u64; WORDS]) -> bool,
        mut matches: impl FnMut(&[u64; WORDS]) -> io::Result<bool>,
    ) -> io::Result<(u64, Option<[u64; WORDS]>)> {
        let mut at = hash & (self.capacity - 1);
        for _ in 0..self.capacity {
            let row = self.read_slot(at)?;
            if is_empty(&row) {
                return Ok((at, None));
            }
            if matches(&row)? {
                return Ok((at, Some(row)));
            }
            at = (at + 1) & (self.capacity - 1);
        }
        Err(super::reject("scratch table full"))
    }

    pub(crate) fn maybe_grow(
        &mut self,
        mut is_empty: impl FnMut(&[u64; WORDS]) -> bool,
        mut slot_hash: impl FnMut(&[u64; WORDS]) -> u64,
    ) -> io::Result<bool> {
        if self.count < self.capacity / SCRATCH_LOAD_DENOMINATOR {
            return Ok(false);
        }
        let next = self.capacity.checked_mul(SCRATCH_CAPACITY_GROWTH).ok_or_else(|| super::reject("scratch table overflow"))?;
        let output = super::checker::consistency::scratch_file()?;
        output.set_len(next.checked_mul(Self::SLOT_BYTES).ok_or_else(|| super::reject("scratch table overflow"))?)?;
        for position in 0..self.capacity {
            let row = self.read_slot(position)?;
            if is_empty(&row) {
                continue;
            }
            let mut at = slot_hash(&row) & (next - 1);
            loop {
                let target = read_words(&output, Self::slot_offset(at)?)?;
                if is_empty(&target) {
                    write_words(&output, Self::slot_offset(at)?, row)?;
                    break;
                }
                at = (at + 1) & (next - 1);
            }
        }
        self.slots = output;
        self.capacity = next;
        Ok(true)
    }

    pub(crate) fn record_insert(&mut self) {
        self.count += 1;
    }
}

/// Recovery payloads and schedule rows are held in private scratch files. The fixed-width
/// offset table is also disk backed, so the active history does not require a
/// Vec of every record payload or an index proportional to the log size.
pub(crate) struct RecordStore {
    data: File,
    index: File,
    data_len: u64,
    count: usize,
}

pub(crate) struct RecordView {
    map: memmap2::Mmap,
    start: usize,
    len: usize,
}

impl std::ops::Deref for RecordView {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.map[self.start..self.start + self.len]
    }
}

impl RecordStore {
    /// Byte offset and length of one stored row.
    fn descriptor(&self, number: usize) -> io::Result<(u64, usize)> {
        if number >= self.count {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let [offset, len] = read_words(&self.index, (number * INDEX_ENTRY_BYTES) as u64)?;
        Ok((offset, len as usize))
    }

    pub(crate) fn new() -> io::Result<Self> {
        let scratch = super::checker::consistency::scratch_file;
        Ok(Self { data: scratch()?, index: scratch()?, data_len: 0, count: 0 })
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.data.write_all_at(bytes, self.data_len)?;
        write_words(&self.index, (self.count * INDEX_ENTRY_BYTES) as u64, [self.data_len, bytes.len() as u64])?;
        self.data_len += bytes.len() as u64;
        self.count += 1;
        Ok(())
    }

    pub(crate) fn len(&self) -> usize {
        self.count
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(crate) fn index(&self, number: usize) -> io::Result<usize> {
        let raw: [u8; WORD_BYTES] =
            self.get(number)?.try_into().map_err(|_| io::Error::other("invalid schedule entry"))?;
        Ok(u64::from_le_bytes(raw) as usize)
    }

    pub(crate) fn get(&self, number: usize) -> io::Result<Vec<u8>> {
        let (offset, len) = self.descriptor(number)?;
        let mut result = vec![0; len];
        self.data.read_exact_at(&mut result, offset)?;
        Ok(result)
    }

    /// Map one record from its private spool without allocating a payload-sized
    /// Vec. A fixed 64 KiB boundary keeps mapping offsets aligned.
    pub(crate) fn view(&self, number: usize) -> io::Result<RecordView> {
        let (offset, len) = self.descriptor(number)?;
        if len == 0 {
            return Err(io::Error::other("empty record mapping"));
        }
        let aligned = offset / MAPPING_ALIGNMENT * MAPPING_ALIGNMENT;
        let start = (offset - aligned) as usize;
        // The anonymous scratch file is owned by this store and is never
        // truncated. Callers map immutable rows and must end a view before
        // replacing that row; append operations preserve mapped bytes.
        let map = unsafe { memmap2::MmapOptions::new().offset(aligned).len(start + len).map(&self.data)? };
        Ok(RecordView { map, start, len })
    }

    pub(crate) fn replace(&self, number: usize, bytes: &[u8]) -> io::Result<()> {
        let (offset, len) = self.descriptor(number)?;
        if len != bytes.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        self.data.write_all_at(bytes, offset)
    }
}

#[cfg(test)]
mod tests {
    include!("../tests/recovery/storage_tests.rs");
}
