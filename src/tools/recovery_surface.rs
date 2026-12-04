//! Module: slate_ntfs_tools::recovery_io::surface
//! Purpose: Read-only physical surface scanning with sector-level EIO retries.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io used by surface_check and rescue capture.
//!     Claims the source exclusively and switches block devices to direct I/O.

use super::*;

const MIN_SECTOR_BYTES: u32 = 512;
const MAX_SECTOR_BYTES: u32 = 65536;
const SURFACE_BULK_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct SurfaceReport {
    pub total_bytes: u64,
    pub unreadable_bytes: u64,
    // Failed read attempts include bulk requests whose sector retries recover.
    pub io_error_count: u64,
}

// Classify each source byte once after any retries. Callbacks own durable
// publication; progress cannot advance beyond an unreported failed interval.
pub(crate) fn scan_surface_reader<R: Read + Seek>(
    input: &mut R,
    range: std::ops::Range<u64>,
    sector: u32,
    readable: &mut dyn FnMut(u64, &[u8]) -> io::Result<()>,
    unreadable: &mut dyn FnMut(u64, u64) -> io::Result<()>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<SurfaceReport> {
    if !sector.is_power_of_two()
        || !(MIN_SECTOR_BYTES..=MAX_SECTOR_BYTES).contains(&sector)
        || range.start >= range.end
        || range.start % u64::from(sector) != 0
        || range.end % u64::from(sector) != 0
    {
        return Err(reject("invalid surface-scan sector geometry"));
    }
    // Extra backing bytes allow sector-aligned direct I/O without an allocator
    // dependency. Short resume ranges allocate only the bytes they can consume.
    let capacity = (range.end - range.start).min(SURFACE_BULK_BYTES) as usize;
    let alignment = sector as usize;
    let (mut bulk_storage, bulk_start) = aligned_sector_buffer(capacity, alignment);
    let buffer = &mut bulk_storage[bulk_start..bulk_start + capacity];
    let (mut retry_storage, retry_start) = aligned_sector_buffer(alignment, alignment);
    let retry = &mut retry_storage[retry_start..retry_start + alignment];
    let mut offset = range.start;
    let mut failed = 0;
    let mut io_errors = 0;
    let mut pending = None::<(u64, u64)>;
    let total = (range.end - range.start) / NTFS_SECTOR_BYTES as u64;
    let mut completed = 0;
    progress(RepairProgress::new(Phase::Failed, 0, total));
    while offset < range.end {
        crate::cancellation::checkpoint()?;
        let count = (range.end - offset).min(buffer.len() as u64) as usize;
        input.seek(SeekFrom::Start(offset))?;
        match input.read_exact(&mut buffer[..count]) {
            Ok(()) => {
                if let Some((start, length)) = pending.take() {
                    unreadable(start, length)?;
                }
                readable(offset, &buffer[..count])?;
            }
            Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                io_errors += 1;
                // A partial bulk read can fail after advancing the descriptor.
                // Retry from each absolute sector boundary, including its prefix.
                for at in (0..count).step_by(alignment) {
                    crate::cancellation::checkpoint()?;
                    let physical = offset + at as u64;
                    input.seek(SeekFrom::Start(physical))?;
                    match input.read_exact(retry) {
                        Ok(()) => {
                            if let Some((start, length)) = pending.take() {
                                unreadable(start, length)?;
                            }
                            readable(physical, retry)?;
                        }
                        Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                            io_errors += 1;
                            let interval = pending.get_or_insert((physical, 0));
                            interval.1 += u64::from(sector);
                            failed += u64::from(sector);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) => return Err(error),
        }
        offset += count as u64;
        let published = pending.map_or(offset, |(start, _)| start);
        let current = (published - range.start) / NTFS_SECTOR_BYTES as u64;
        if current > completed {
            completed = current;
            progress(RepairProgress::new(Phase::Failed, completed, total));
        }
    }
    if let Some((start, length)) = pending {
        unreadable(start, length)?;
    }
    if completed != total {
        progress(RepairProgress::new(Phase::Failed, total, total));
    }
    Ok(SurfaceReport { total_bytes: range.end - range.start, unreadable_bytes: failed, io_error_count: io_errors })
}

// Diagnostics and durable rescue must observe the same uncached block bytes
// while holding one source claim. Images use ordinary read-only file I/O.
pub(crate) fn open_surface_source(source: &Path) -> io::Result<(File, u64, u32)> {
    let input = {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

        // Device aliases resolve once; compare the claimed target with the
        // opened descriptor before reading. Regular images still refuse links.
        let requested = std::fs::metadata(source)?;
        let block_path =
            if requested.file_type().is_block_device() { Some(std::fs::canonicalize(source)?) } else { None };
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(block_path.as_deref().unwrap_or(source))?;
        if block_path.is_some() {
            let opened = input.metadata()?;
            if !opened.file_type().is_block_device()
                || opened.dev() != requested.dev()
                || opened.ino() != requested.ino()
                || opened.rdev() != requested.rdev()
            {
                return Err(reject("surface-scan block target changed before opening"));
            }
        }
        crate::linux::try_lock_file(&input, true)?;
        input
    };

    let identity = input.metadata()?;
    let length = image_length(&input)?;
    let mut sector = MIN_SECTOR_BYTES;
    {
        use std::os::{fd::AsRawFd, unix::fs::FileTypeExt};

        if identity.file_type().is_block_device() {
            crate::linux::ioctl(&input, crate::linux::BLKSSZGET, (&mut sector as *mut u32).cast())?;
            if !sector.is_power_of_two() || !(MIN_SECTOR_BYTES..=MAX_SECTOR_BYTES).contains(&sector) {
                return Err(reject("unsupported raw source sector geometry"));
            }
            // Bypass ordinary block page cache after prior buffered reads.
            // Buffers and ranges satisfy logical-sector direct I/O alignment.
            let flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(input.as_raw_fd(), libc::F_SETFL, flags | libc::O_DIRECT) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    if length == 0 || length % u64::from(sector) != 0 {
        return Err(reject("invalid raw source length"));
    }
    Ok((input, length, sector))
}

/// Read every allocated/free physical sector. Report each failed interval;
/// EIO identifies unreadable bytes during this scan. Other failures stop it.
/// This does not mark clusters, change a bitmap, or clear a dirty flag.
pub fn surface_check(
    source: &Path,
    progress: &mut dyn FnMut(RepairProgress),
    unreadable: &mut dyn FnMut(u64, u64),
) -> io::Result<SurfaceReport> {
    let (mut input, length, sector) = open_surface_source(source)?;
    let identity = input.metadata()?;
    let mut terminal = None;
    let report = scan_surface_reader(
        &mut input,
        0..length,
        sector,
        &mut |_, _| Ok(()),
        &mut |offset, length| {
            unreadable(offset, length);
            Ok(())
        },
        &mut |value| {
            if value.completed_sectors == value.total_sectors {
                terminal = Some(value);
            } else {
                progress(value);
            }
        },
    )?;
    let current = input.metadata()?;
    if image_length(&input)? != length || (identity.is_file() && current.modified()? != identity.modified()?) {
        return Err(reject("source changed during surface scan"));
    }
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        let path_identity = if identity.file_type().is_block_device() {
            std::fs::metadata(source)?
        } else {
            std::fs::symlink_metadata(source)?
        };
        if current.dev() != identity.dev()
            || current.ino() != identity.ino()
            || current.rdev() != identity.rdev()
            || current.ctime() != identity.ctime()
            || current.ctime_nsec() != identity.ctime_nsec()
            || path_identity.dev() != identity.dev()
            || path_identity.ino() != identity.ino()
            || path_identity.rdev() != identity.rdev()
        {
            return Err(reject("source identity changed during surface scan"));
        }
    }
    if let Some(value) = terminal {
        progress(value);
    }
    Ok(report)
}
