//! Module: slate_ntfs_tools::offline_check
//! Purpose: Run the complete offline check and repair of one unmounted volume.
//! Created: 2026-10-04
//! Architecture: Sequences the backend's journaled steps (replay, structural repair,
//! journal resize) as child processes of the ntfs-chkdsk command, each followed by a
//! check. ntfs-chkdsk --repair and fsck.ntfsrs share this sequence.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::recovery_journal::{self, JournalKind};
use crate::{checker, progress_display, recovery_io};

/// Shared with the mount helper (mount.ntfs), which refuses while it is held.
const LOCK_DIRECTORY: &str = "/run/slate-ntfs";
const LOCK_WAIT_POLL: Duration = Duration::from_millis(100);
const MAX_STATUS_BYTES: u64 = 1024;
// Estimated shares of the complete workflow, including optional recovery work.
const CHECK_PROGRESS_END: u32 = 15;
const REPLAY_PROGRESS_END: u32 = 30;
const RECHECK_PROGRESS_END: u32 = 35;
const REPAIR_PROGRESS_END: u32 = 85;
const RESIZE_PROGRESS_END: u32 = 90;

/// One volume to check, and how.
#[derive(Debug)]
pub struct Request {
    pub device: PathBuf,
    /// External journal for repair preimages; a default path when absent.
    pub journal: Option<PathBuf>,
    /// File that receives every finding.
    pub log: Option<PathBuf>,
    /// Scan even a volume that is marked clean.
    pub force: bool,
    /// The ntfs-chkdsk command that performs each step.
    pub checker: PathBuf,
    /// Name that prefixes messages.
    pub program: &'static str,
    pub audit: crate::checker::consistency::AuditOptions,
    pub cleanup_security: bool,
}

fn check(request: &Request, repair_summaries: bool, start: u32, end: u32) -> io::Result<i32> {
    let Request { checker, device, program, .. } = request;
    let mut command = Command::new(checker);
    let operation = crate::boot_repair::index_arguments(&mut command, request.audit, "--check");
    if let Some(log) = &request.log {
        command.arg("--log").arg(log);
    }
    println!("{program}: checking {}", device.display());
    let mut stale = false;
    let result = progress_display::run_range_observing(
        command.arg("--progress").arg(operation).arg(device),
        start,
        end,
        |line| {
            let code = line.strip_prefix("finding=").and_then(|finding| finding.split_once(' '));
            stale |= code.is_some_and(|(code, _)| code == checker::consistency::STALE_DIRECTORY_ENTRY);
        },
    )?
    .code()
    .unwrap_or(8);
    if result != 0 {
        return Ok(result);
    }
    // Structural assessment may pass while the dirty flag or recovery state
    // still needs attention. Keep that distinction in fsck's exit status.
    Ok(if (repair_summaries && stale) || requests_attention(device)? { 4 } else { 0 })
}

/// The volume's flags, journal or hibernation state ask for a check or for
/// work before it may be written. Reads a few records; scans nothing.
pub fn requests_attention(device: &Path) -> io::Result<bool> {
    let probe = checker::probe(device)?;
    let recovery = checker::inspect_recovery(checker::Image::open(device)?, probe.boot)?;
    // An active log client with nothing left to replay is our own durable
    // empty checkpoint, which the writer accepts.
    let unreplayed = recovery.log == ntfs_rs::logfile::LogState::ReplayRequired
        && !recovery_io::replay_is_empty(device).unwrap_or(false);
    Ok(probe.info.needs_check()
        || probe.info.has_work_requests()
        || probe.info.has_unsupported_flags()
        || unreplayed
        || recovery.log == ntfs_rs::logfile::LogState::NeedsReview
        || ntfs_rs::hibernation::write_gate(recovery.hibernation, false)
            != ntfs_rs::hibernation::HibernationWriteGate::Clear)
}

fn pending_journal(options: &Request) -> io::Result<Option<PathBuf>> {
    if let Some(journal) = &options.journal {
        return Ok(recovery_journal::exists(journal)?.then(|| journal.clone()));
    }
    use std::os::unix::fs::FileTypeExt;
    if !fs::metadata(&options.device)?.file_type().is_block_device() {
        return Ok(None);
    }
    recovery_journal::pending(&options.device, JournalKind::Repair)
}

/// Journal transactions still wait to be replayed, or an interrupted replay
/// waits to resume. Structural repair must only ever see the replayed volume.
fn replay_pending(device: &Path) -> io::Result<bool> {
    use std::os::unix::fs::FileTypeExt;
    if !fs::metadata(device)?.file_type().is_block_device() {
        return Ok(false);
    }
    if recovery_journal::pending(device, JournalKind::Replay)?.is_some() {
        return Ok(true);
    }
    let recovery =
        checker::probe(device).and_then(|probe| checker::inspect_recovery(checker::Image::open(device)?, probe.boot));
    match recovery {
        Ok(status) => Ok(status.log == ntfs_rs::logfile::LogState::ReplayRequired
            && !recovery_io::replay_is_empty(device).unwrap_or(false)),
        // Structural repair can reconstruct the metadata needed to inspect
        // the journal. Its planner checks replay and hibernation before writes.
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(false),
        Err(error) => Err(error),
    }
}

fn new_journal(options: &Request) -> io::Result<PathBuf> {
    if let Some(journal) = &options.journal {
        return Ok(journal.clone());
    }
    recovery_journal::new(&options.device, JournalKind::Repair)
}

/// Find each mounted view of the device, including binds and paths with escapes.
fn mount_points(device: &Path) -> io::Result<Vec<(PathBuf, bool)>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata = fs::metadata(device)?;
    if !metadata.file_type().is_block_device() {
        return Ok(Vec::new());
    }
    let target = metadata.rdev();
    let device_id = format!("{}:{}", libc::major(target), libc::minor(target));
    let mounts = fs::read("/proc/self/mountinfo")?;
    let mut points = Vec::new();
    for line in mounts.split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b' ');
        let (Some(id), Some(place), Some(options)) = (fields.nth(2), fields.nth(1), fields.next()) else {
            continue;
        };
        // Userspace filesystems can report a virtual device number. Identify
        // their backing block device by the mount source in that case.
        let source_matches = || {
            fields
                .skip_while(|field| *field != b"-")
                .nth(2)
                .filter(|source| source.starts_with(b"/"))
                .and_then(|source| fs::metadata(crate::linux::mount_path(source)).ok())
                .is_some_and(|meta| meta.file_type().is_block_device() && meta.rdev() == target)
        };
        if id == device_id.as_bytes() || source_matches() {
            points.push((crate::linux::mount_path(place), options.split(|&b| b == b',').any(|option| option == b"ro")));
        }
    }
    Ok(points)
}

/// Unmount place; false when it is busy or the caller may not.
fn unmount(place: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Ok(place) = std::ffi::CString::new(place.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: place is a live NUL-terminated path for this call.
    unsafe { libc::umount2(place.as_ptr(), 0) == 0 }
}

/// Scheduled state already fences automount before this ordinary unmount.
pub fn unmount_for_repair(device: &Path) -> io::Result<()> {
    let device = fs::canonicalize(device)?;
    match mount_points(&device)?.as_slice() {
        [] => Ok(()),
        [(place, _)] if place != Path::new("/") && unmount(place) => Ok(()),
        _ => Err(io::Error::from_raw_os_error(libc::EBUSY)),
    }
}

/// Exclusive offline lock paired with a companion status file written while
/// the lock is held and removed before the lock descriptor closes.
struct OfflineLock {
    status_path: PathBuf,
    _lock: fs::File,
}

impl OfflineLock {
    fn set_activity(&self, holder: &str, activity: &str) {
        let _ = write_lock_status(&self.status_path, holder, activity);
    }
}

impl Drop for OfflineLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.status_path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockStatus {
    pid: Option<u32>,
    holder: Option<String>,
    activity: Option<String>,
}

fn sanitize_field(value: &str) -> Option<String> {
    let clean: String = value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let trimmed = clean.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn parse_lock_status(text: &str) -> LockStatus {
    let mut status = LockStatus { pid: None, holder: None, activity: None };
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "pid" => status.pid = value.trim().parse::<u32>().ok().filter(|&pid| pid != 0),
            "holder" => status.holder = sanitize_field(value),
            "activity" => status.activity = sanitize_field(value),
            _ => {}
        }
    }
    status
}

fn read_lock_status(status_path: &Path) -> Option<LockStatus> {
    let file = fs::File::open(status_path).ok()?;
    let mut text = String::new();
    file.take(MAX_STATUS_BYTES).read_to_string(&mut text).ok()?;
    let status = parse_lock_status(&text);
    (status.holder.is_some() || status.activity.is_some()).then_some(status)
}

fn write_lock_status(status_path: &Path, holder: &str, activity: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let pid = std::process::id();
    let clean_holder = sanitize_field(holder).unwrap_or_else(|| "ntfs-chkdsk".to_owned());
    let clean_activity = sanitize_field(activity).unwrap_or_else(|| "checking or repairing offline".to_owned());
    let temp = PathBuf::from(format!("{}.{pid}", status_path.display()));
    let mut file = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&temp)?;
    writeln!(file, "pid={pid}\nholder={clean_holder}\nactivity={clean_activity}")?;
    drop(file);
    if let Err(error) = fs::rename(&temp, status_path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

fn format_wait_message(program: &str, device: &Path, status: Option<&LockStatus>) -> String {
    let Some(status) = status.filter(|s| s.holder.is_some() || s.activity.is_some()) else {
        return format!("{program}: waiting for the mount helper to finish with {}", device.display());
    };
    let actor = match status.holder.as_deref() {
        None | Some("mount.ntfs") => "the mount helper",
        Some(other) => other,
    };
    let pid = status.pid.map(|pid| format!(" (pid {pid})")).unwrap_or_default();
    match status.activity.as_deref() {
        Some(activity) => format!("{program}: waiting for {actor}{pid} on {}: {activity}", device.display()),
        None => format!("{program}: waiting for {actor}{pid} to finish with {}", device.display()),
    }
}

fn acquire_lock_at(
    lock_path: &Path,
    status_path: &Path,
    device: &Path,
    program: &str,
    poll_interval: Duration,
    report: &mut dyn FnMut(&str),
) -> io::Result<OfflineLock> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let lock = OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(lock_path)?;
    let mut last_message: Option<String> = None;
    loop {
        crate::cancellation::checkpoint()?;
        // SAFETY: flock only needs the live descriptor owned by lock.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            let guard = OfflineLock { status_path: status_path.to_path_buf(), _lock: lock };
            guard.set_activity(program, "checking or repairing offline");
            return Ok(guard);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK) && error.raw_os_error() != Some(libc::EAGAIN) {
            return Err(error);
        }
        let status = read_lock_status(status_path);
        let message = format_wait_message(program, device, status.as_ref());
        if last_message.as_deref() != Some(message.as_str()) {
            report(&message);
            last_message = Some(message);
        }
        std::thread::sleep(poll_interval);
    }
}

/// Keep the mount helper away from a block device for this whole run. Each
/// repair step closes the device, which makes udev offer it for mounting
/// again; the helper refuses while this lock is held, and holds it itself
/// while it mounts or recovers, so the two never work on one device at once.
fn offline_lock(device: &Path, program: &str) -> io::Result<Option<OfflineLock>> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
    let metadata = fs::metadata(device)?;
    if !metadata.file_type().is_block_device() {
        return Ok(None);
    }
    let rdev = metadata.rdev();
    fs::DirBuilder::new().recursive(true).mode(0o755).create(LOCK_DIRECTORY)?;
    let stem = format!("{LOCK_DIRECTORY}/offline-{:x}:{:x}", libc::major(rdev), libc::minor(rdev));
    let lock_path = PathBuf::from(format!("{stem}.lock"));
    let status_path = PathBuf::from(format!("{stem}.status"));
    acquire_lock_at(&lock_path, &status_path, device, program, LOCK_WAIT_POLL, &mut |line| eprintln!("{line}"))
        .map(Some)
}

/// Check the device and, with consent, bring it to a state the driver may
/// write: resume interrupted work, replay the journal, repair structures and
/// answer Windows' requests. `consent` is absent for a read-only check;
/// otherwise it is asked once, with whether interrupted work would resume,
/// before the first write.
///
/// Returns the fsck exit status: 0 clean, 1 repaired, 4 unresolved, 8 failed.
pub fn run(options: Request, consent: Option<&mut dyn FnMut(&Path, bool) -> bool>) -> io::Result<i32> {
    run_with_unmount(options, consent, false)
}

/// An explicit unmount request uses ordinary unmount semantics; busy handles
/// keep the volume mounted and no repair publication is authorized.
pub fn run_with_unmount(
    options: Request,
    consent: Option<&mut dyn FnMut(&Path, bool) -> bool>,
    unmount_writable: bool,
) -> io::Result<i32> {
    let result = run_with_unmount_inner(options, consent, unmount_writable);
    if matches!(result, Ok(0 | 1)) {
        progress_display::complete();
    }
    result
}

fn prepare_offline(device: &Path, program: &str, repair: bool, unmount_writable: bool) -> io::Result<bool> {
    let mounts = mount_points(device)?;
    if mounts.len() > 1 {
        eprintln!("{program}: {} has multiple mount points; unmount them first", device.display());
        return Ok(false);
    }
    if let Some((place, read_only)) = mounts.first() {
        // The mount helper mounts a volume it could not recover read-only,
        // and does so again after every unmount. Holding the lock, a repair
        // may end that mount itself; nothing can be lost from a read-only one.
        let place_display = place.display();
        if !(repair && place != Path::new("/") && (*read_only || unmount_writable) && unmount(place)) {
            let hint = if *read_only { "close the programs using it" } else { "unmount it first" };
            eprintln!("{program}: {} is mounted at {place_display}; {hint}", device.display());
            return Ok(false);
        }
        println!("{program}: unmounted {place_display} for offline repair");
    }
    Ok(true)
}

/// Execute only logged work under the same mount lock and exclusive claim as offline repair.
pub fn targeted_repair(
    device: &Path,
    unmount: bool,
    progress: &mut dyn FnMut(recovery_io::RepairProgress),
) -> io::Result<i32> {
    let device = fs::canonicalize(device)?;
    let _lock = offline_lock(&device, "ntfs-chkdsk")?;
    if !prepare_offline(&device, "ntfs-chkdsk", true, unmount)? {
        return Ok(8);
    }
    if recovery_journal::pending(&device, JournalKind::Replay)?.is_some() {
        eprintln!("ntfs-chkdsk: unfinished recovery journal; resume with --repair");
        return Ok(4);
    }
    let pending = recovery_journal::pending(&device, JournalKind::Repair)?;
    let resume = pending.is_some();
    let journal = match pending {
        Some(path) => path,
        None => recovery_journal::new(&device, JournalKind::Repair)?,
    };
    match recovery_io::quick_repair_in_place(&device, &journal, resume, progress) {
        Ok(()) => {
            let repaired = journal.with_extension("journal.completed").try_exists()?;
            let message = if repaired { "logged repairs verified" } else { "no logged repairs needed" };
            println!("ntfs-chkdsk: {message}");
            progress(
                recovery_io::RepairProgress::new(recovery_io::Phase::Complete, 0, 0)
                    .within(0, recovery_io::COMPLETE_PERCENT),
            );
            Ok(i32::from(repaired))
        }
        Err(error)
            if !journal.try_exists()?
                && matches!(error.kind(), io::ErrorKind::Unsupported | io::ErrorKind::InvalidData) =>
        {
            eprintln!("ntfs-chkdsk: quick repair unresolved: {error}");
            Ok(4)
        }
        Err(error) => Err(error),
    }
}

fn run_with_unmount_inner(
    mut options: Request,
    consent: Option<&mut dyn FnMut(&Path, bool) -> bool>,
    unmount_writable: bool,
) -> io::Result<i32> {
    // Callers may supply /dev/disk/by-uuid links. Resolve once; the backend
    // then claims the resulting device with O_EXCL and O_NOFOLLOW.
    options.device = fs::canonicalize(&options.device)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", options.device.display())))?;
    let program = options.program;
    let lock = offline_lock(&options.device, program)?;
    if !prepare_offline(&options.device, program, consent.is_some(), unmount_writable)? {
        return Ok(8);
    }
    let checker = options.checker.clone();
    let pending = pending_journal(&options)?;
    // Like other fsck programs, trust a volume that asks for nothing: Windows
    // does not scan one either. A scan remains one --force away.
    if !options.force && !options.cleanup_security && pending.is_none() {
        match requests_attention(&options.device) {
            Ok(false) => {
                println!(
                    "{program}: {} is marked clean and its journal is empty; not scanned (use --force for a full check)",
                    options.device.display()
                );
                return Ok(0);
            }
            Ok(true) => {}
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
            Err(error) => return Err(error),
        }
    }
    let Some(consent) = consent else {
        return check(&options, false, 0, recovery_io::COMPLETE_PERCENT);
    };
    // An interrupted journal resize resumes on its own path below.
    let pending_resize = pending.as_deref().map(recovery_io::retained_log_resize_request).transpose()?.flatten();
    let resize_pending = pending_resize.is_some();
    if pending.is_none() {
        let result = check(&options, true, 0, CHECK_PROGRESS_END)?;
        if (result == 0 && !options.cleanup_security) || result == 16 || result >= 128 {
            return Ok(result);
        }
    }
    if !consent(&options.device, pending.is_some()) {
        return Ok(4);
    }
    if pending.is_none() && replay_pending(&options.device)? {
        if let Some(lock) = &lock {
            lock.set_activity(program, "replaying the journal");
        }
        println!("{program}: replaying the journal of {}", options.device.display());
        let replayed = progress_display::run_range(
            Command::new(&checker).arg("--progress").arg("--recover-for-mount").arg(&options.device),
            CHECK_PROGRESS_END,
            REPLAY_PROGRESS_END,
        )?
        .code()
        .unwrap_or(8);
        if replayed >= 128 {
            return Ok(replayed);
        }
        if replayed == 0 {
            let checked = check(&options, true, REPLAY_PROGRESS_END, RECHECK_PROGRESS_END)?;
            if checked == 0 && !options.cleanup_security {
                return Ok(1);
            }
            if checked >= 128 {
                return Ok(checked);
            }
        }
        // Replay alone was refused or left findings: structural repair
        // replays the journal itself before it repairs.
    }
    if !resize_pending {
        let resume = pending.is_some();
        if let Some(lock) = &lock {
            lock.set_activity(program, if resume { "resuming offline repair" } else { "repairing offline" });
        }
        let journal = match &pending {
            Some(journal) => journal.clone(),
            None => new_journal(&options)?,
        };
        println!(
            "{program}: {} {}; journal={}",
            if resume { "resuming repair of" } else { "repairing" },
            options.device.display(),
            journal.display()
        );
        let operation = if resume { "--resume-current-repair" } else { "--repair-in-place" };
        let mut command = Command::new(&checker);
        if options.cleanup_security {
            command.arg("--security-cleanup");
        }
        let operation = crate::boot_repair::index_arguments(&mut command, options.audit, operation);
        let result = progress_display::run_range(
            command.arg("--progress").arg(operation).arg(&options.device).arg(&journal),
            RECHECK_PROGRESS_END,
            REPAIR_PROGRESS_END,
        )?
        .code()
        .unwrap_or(8);
        if result != 0 {
            return Ok(result);
        }
        // Structural repair already replayed and validated the volume; retire
        // any obsolete replay journal so later mounts do not see stale state.
        let _ = recovery_journal::retire_pending(&options.device, JournalKind::Replay)?;
    }
    // Preserve an interrupted request exactly. A new maintenance request only
    // changes sizes outside the supported range; fragmentation is not a defect.
    let probe = checker::probe(&options.device)?;
    if resize_pending || probe.info.flags & ntfs_rs::volume_info::VOLUME_RESIZE_LOG_FILE != 0 {
        if let Some(lock) = &lock {
            lock.set_activity(program, "resizing the journal");
        }
        let bytes = pending_resize.unwrap_or(recovery_io::LogResizeRequest::Automatic.word());
        let request = recovery_io::LogResizeRequest::from_word(bytes).map_err(io::Error::other)?;
        let (operation, journal) = match pending.filter(|_| resize_pending) {
            Some(journal) => ("--resume-log-resize", journal),
            None => ("--resize-log-in-place", new_journal(&options)?),
        };
        println!(
            "{program}: answering the journal resize request on {} with size policy {request}; journal={}",
            options.device.display(),
            journal.display()
        );
        let result = progress_display::run_range(
            Command::new(&checker)
                .arg("--progress")
                .arg(operation)
                .arg(request.to_string())
                .arg(&options.device)
                .arg(&journal),
            REPAIR_PROGRESS_END,
            RESIZE_PROGRESS_END,
        )?
        .code()
        .unwrap_or(8);
        if result != 0 {
            return Ok(result);
        }
    }
    // Only completed work followed by a successful full check reports 1.
    let checked = check(&options, true, RESIZE_PROGRESS_END, recovery_io::COMPLETE_PERCENT)?;
    Ok(if checked == 0 { 1 } else { checked })
}

#[cfg(test)]
#[path = "../tests/checker/offline_check.rs"]
mod tests;
