//! Module: slate_ntfs_tools::recovery_io::models
//! Purpose: Coordinate reusable recovery data, replay analysis, and metadata repair planners.
//! Created: 2026-10-02
//! Architecture: Shared constants, scratch storage, and patch plans live here;
//!     domain planners reside in focused recovery_* sibling modules.

use super::*;

// Recovery policies share these units; wire-field offsets belong to core MFT views.
const BITMAP_BITS_PER_BYTE: u64 = u8::BITS as u64;
const BITMAP_WORD_BITS: u64 = u64::BITS as u64;
const BITMAP_WORD_BYTES: u64 = std::mem::size_of::<u64>() as u64;
pub(super) const BITMAP_CACHE_BYTES: usize = 8 * 1024;
const REPAIR_CHUNK_BYTES: u64 = 64 * 1024;
pub(super) const NTFS_SECTOR_BYTES: usize = 512;
const RESTART_PROBE_BYTES: usize = NTFS_SECTOR_BYTES;
const RESTART_COPY_COUNT: u64 = 2;
const FIXUP_WORD_BYTES: usize = std::mem::size_of::<u16>();
const FIRST_ALLOCATABLE_CLUSTER: u64 = 1;
const SCRATCH_INITIAL_CAPACITY: u64 = 1024;
const SCRATCH_CAPACITY_GROWTH: u64 = 2;
const SCRATCH_LOAD_DENOMINATOR: u64 = 2;
const ENCODED_BOOL_TRUE: u8 = 1;

/// Scratch spool failures surface as I/O errors in the core error domain.
trait CoreIo<T> {
    fn io(self) -> ntfs_rs::Result<T>;
}

impl<T, E> CoreIo<T> for std::result::Result<T, E> {
    fn io(self) -> ntfs_rs::Result<T> {
        self.map_err(|_| ntfs_rs::Error::Io)
    }
}

#[path = "recovery_storage.rs"]
pub(super) mod storage;

#[path = "recovery_plan.rs"]
pub(super) mod plan;

#[path = "recovery_lifetimes.rs"]
mod lifetimes;

#[path = "recovery_log.rs"]
mod log_analysis;
pub(super) use log_analysis::{dirty, log, transactions};

#[path = "recovery_replay.rs"]
pub(super) mod replay;

#[path = "recovery_mft_family.rs"]
mod mft_family;
pub(super) use mft_family::{family, growth};

#[path = "recovery_volume_ops.rs"]
mod volume_ops;
pub(super) use volume_ops::{log_resize, relocation, reserved};

#[path = "recovery_semantic.rs"]
pub(super) mod semantic;

#[path = "recovery_metadata.rs"]
pub(super) mod metadata;

#[path = "recovery_completion.rs"]
mod completion_ops;
pub use completion_ops::journal;
pub(super) use completion_ops::{completion, summaries, widths};
