//! Module: slate_ntfs_tools::linux
//! Purpose: Share Linux ioctl numbers, open flags and descriptor helpers.
//! Created: 2026-10-03
//! Architecture: checker, recovery_io and ntfs_utils call these wrappers instead
//!     of declaring their own syscalls; libc supplies the raw system interface.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};

/// Linux fs.h and Slate driver request numbers absent from libc. The request
/// type is unsigned long on glibc but int on musl, which the static package
/// tools use; a u32 cast keeps the same 32-bit request number on both.
pub const BLKROGET: libc::Ioctl = 0x125e;
pub const BLKFLSBUF: libc::Ioctl = 0x1261;
pub const BLKSSZGET: libc::Ioctl = 0x1268;
pub const BLKGETSIZE64: libc::Ioctl = 0x8008_1272_u32 as libc::Ioctl;
pub const FIFREEZE: libc::Ioctl = 0xc004_5877_u32 as libc::Ioctl;
pub const FITHAW: libc::Ioctl = 0xc004_5878_u32 as libc::Ioctl;
/// _IO('N', 0xe0 + operation): typed repair of the opened inode.
pub const SLATE_REPAIR_INODE: libc::Ioctl = 0x4ee0;
/// _IOW('N', 0xe2/0xe3, u64): EA summary of a record, or one bitmap sector.
pub const SLATE_REPAIR_EA_RECORD: libc::Ioctl = 0x4008_4ee2;
pub const SLATE_REPAIR_ALLOCATION: libc::Ioctl = 0x4008_4ee3;
/// _IOW('N', 0xe6, u64): bind an offline-check request to the assessed serial.
pub const SLATE_REQUIRE_OFFLINE_CHECK: libc::Ioctl = 0x4008_4ee6;
/// _IOW('N', 0xe7, {u64 serial, u64 limit_bytes}): return a read-only scan fd.
pub const SLATE_SCAN_SNAPSHOT: libc::Ioctl = 0x4010_4ee7;
/// _IOR('N', 0xe8, u64): snapshot byte length, or its latched failure.
pub const SLATE_SCAN_STATUS: libc::Ioctl = 0x8008_4ee8_u32 as libc::Ioctl;

#[repr(C)]
pub(crate) struct ScanSnapshotRequest {
    pub serial: u64,
    pub limit_bytes: u64,
}
/// User-supplied paths are opened without following links or blocking.
pub const NO_FOLLOW_NONBLOCK: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK;
/// Owner-only permissions for reports, journals, queues and staged images.
pub const PRIVATE_FILE_MODE: u32 = 0o600;
/// Owner-only traversal for private recovery and test directories.
pub const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
/// Permission bits forbidden on private recovery files and directories.
pub const PRIVATE_FORBIDDEN_MODE: u32 = 0o077;

/// Issue one ioctl; negative results become the current OS error.
pub fn ioctl(file: &impl AsRawFd, request: libc::Ioctl, argument: *mut libc::c_void) -> io::Result<i32> {
    // SAFETY: callers pass the argument type documented for each request.

    let result = unsafe { libc::ioctl(file.as_raw_fd(), request, argument) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

/// A stable path to an already-opened descriptor; it survives path renames.
pub fn fd_path(file: &impl AsRawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Anonymous snapshot descriptors cannot be reopened through procfs. Duplicate
/// only a verified snapshot; ordinary files and devices keep normal open rules.
pub(crate) fn open_image(path: &Path) -> io::Result<File> {
    use std::io::{Seek, SeekFrom};

    match File::open(path) {
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
            let fd = path
                .to_str()
                .and_then(|path| path.strip_prefix("/proc/self/fd/"))
                .and_then(|number| number.parse::<libc::c_int>().ok())
                .filter(|fd| *fd >= 0)
                .ok_or(error)?;
            // SAFETY: fcntl validates the source fd and returns a new owned fd.
            let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if duplicate < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: this successful duplication transfers ownership to File.
            let mut file = unsafe { File::from_raw_fd(duplicate) };
            scan_snapshot_length(&file)?;
            file.seek(SeekFrom::Start(0))?;
            Ok(file)
        }
        result => result,
    }
}

/// Final validation also detects failure after a scanner filled its read cache.
pub(crate) fn scan_snapshot_length(file: &impl AsRawFd) -> io::Result<u64> {
    let mut length = 0_u64;
    ioctl(file, SLATE_SCAN_STATUS, (&mut length as *mut u64).cast())?;
    Ok(length)
}

/// Byte length of a regular image or a block device.
pub fn image_length(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = file.metadata()?;
    if metadata.is_file() {
        return Ok(metadata.len());
    }
    if !metadata.file_type().is_block_device() {
        return scan_snapshot_length(file).map_err(|_| {
            io::Error::new(io::ErrorKind::Unsupported, "requires an image, block device or scan snapshot")
        });
    }
    let mut length = 0_u64;
    ioctl(file, BLKGETSIZE64, (&mut length as *mut u64).cast())?;
    Ok(length)
}

pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.

    unsafe { libc::geteuid() }
}

/// Decode procfs mount names without assuming that paths are UTF-8.
pub(crate) fn mount_path(mut field: &[u8]) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStringExt;

    let mut path = Vec::with_capacity(field.len());
    loop {
        let (decoded, rest) = match field {
            [b'\\', b'0', b'4', b'0', rest @ ..] => (b' ', rest),
            [b'\\', b'0', b'1', b'1', rest @ ..] => (b'\t', rest),
            [b'\\', b'0', b'1', b'2', rest @ ..] => (b'\n', rest),
            [b'\\', b'1', b'3', b'4', rest @ ..] => (b'\\', rest),
            [byte, rest @ ..] => (*byte, rest),
            [] => break,
        };
        path.push(decoded);
        field = rest;
    }
    std::ffi::OsString::from_vec(path).into()
}

/// Resolve the held descriptor's mount and require a mounted Slate filesystem.
pub fn require_slate_mount(file: &File) -> io::Result<()> {
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    let mount_id = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
        .ok_or_else(|| io::Error::other("cannot identify mounted repair target"))?;
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
    let slate = mounts.lines().any(|line| {
        line.split_whitespace().next() == Some(mount_id)
            && line.split_once(" - ").is_some_and(|(_, fields)| fields.split_whitespace().next() == Some("ntfsrs"))
    });
    if !slate {
        return Err(io::Error::other("online repair requires a mounted Slate filesystem"));
    }
    Ok(())
}

/// The directory that will hold path; an empty parent means the current directory.
pub fn parent_directory(path: &Path) -> &Path {
    path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Open the parent directory of path for durable metadata flushes.
pub(crate) fn open_parent_directory(path: &Path) -> io::Result<File> {
    File::open(parent_directory(path))
}

/// Require a regular file owned by this user with no group or world access.
pub(crate) fn verify_private_file(file: &File, message: &str) -> io::Result<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != effective_uid() || metadata.mode() & PRIVATE_FORBIDDEN_MODE != 0 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, message));
    }
    Ok(metadata)
}

/// Acquire a non-blocking shared or exclusive advisory lock on file.
pub(crate) fn try_lock_file(file: &File, exclusive: bool) -> io::Result<()> {
    let operation = if exclusive { libc::LOCK_EX | libc::LOCK_NB } else { libc::LOCK_SH | libc::LOCK_NB };
    // SAFETY: flock operates on the valid open descriptor owned by file.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Drop cached block pages so buffered scans see the same bytes as direct I/O.
pub(crate) fn flush_block_cache(file: &File) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    if !file.metadata()?.file_type().is_block_device() {
        return Ok(());
    }
    match ioctl(file, BLKFLSBUF, std::ptr::null_mut()) {
        Ok(_) => Ok(()),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOTTY | libc::EPERM | libc::EACCES)) => Ok(()),
        Err(error) => Err(error),
    }
}
