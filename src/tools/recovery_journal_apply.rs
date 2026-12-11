//! Module: slate_ntfs_tools::recovery_io::journal_apply
//! Purpose: Claim unmounted block devices and execute journaled in-place repairs.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that owns exclusive device claims, direct
//!     sector I/O, atomic journal staging, preimage verification and guarded
//!     obsolete-journal replacement while sharing structural planners with recovery_io.

use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

use super::*;

pub(super) const LOG_RESIZE_JOURNAL_MAGIC: &[u8; 8] = b"SLTLRS01";
const NATIVE_SPOTFIX_JOURNAL_MAGIC: &[u8; 8] = b"SLTSPN01";
pub(super) const LOG_RESIZE_REQUEST_OFFSET: usize = 40;
pub(super) const LOG_RESIZE_HEADER_BYTES: usize = LOG_RESIZE_REQUEST_OFFSET + std::mem::size_of::<u64>();
pub(super) const RECOVERY_POLICY_OFFSET: usize = 56;
const MINIMUM_JOURNAL_HEADER_BYTES: usize = 40;
const JOURNAL_CHECKSUM_BYTES: u64 = 8;
const MINIMUM_JOURNAL_ENTRY_BYTES: u64 = 18;
const MAX_PATCH_BYTES: u64 = 64 * 1024 * 1024;
const DIRECT_TRANSFER_CAP_BYTES: u64 = 1024 * 1024;
const MIN_SECTOR_BYTES: u32 = 512;
const MAX_SECTOR_BYTES: u32 = 65536;

// A journal entry is one redo unit. New journals split large data writes at
// 64 KiB; complete metadata records retain their existing publication order.
pub(super) fn read_repair_patch(reader: &mut impl Read, length: u64) -> io::Result<Patch> {
    let mut header = [0; 16];
    reader.read_exact(&mut header)?;
    let physical = u64_at(&header, 0)?;
    let size = u64_at(&header, 8)?;
    if size == 0 || size > MAX_PATCH_BYTES || physical.checked_add(size).is_none_or(|end| end > length) {
        return Err(reject("invalid repair journal range"));
    }
    let mut before = vec![0; size as usize];
    let mut after = before.clone();
    reader.read_exact(&mut before)?;
    reader.read_exact(&mut after)?;
    Ok(Patch::new(physical, before, after))
}

/// Offline block-device repair, with a durable external redo/preimage journal.
/// Linux O_EXCL claims the device against mounted filesystems and other claims.
pub fn spotfix_in_place(
    source: &Path,
    queue: &Path,
    journal: &Path,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    let device = claim_in_place_source(source)?;
    let queue = checker::SpotfixQueue::open(queue)?;
    let ticket = queue.ticket;
    apply_in_place_journal(
        device,
        journal,
        false,
        Some(&queue),
        if ticket.index_audit == checker::consistency::AuditOptions::default() {
            InPlaceOperation::Repair
        } else {
            InPlaceOperation::RepairWithOptions(RepairOptions { index_audit: ticket.index_audit, ..Default::default() })
        },
        repair_stop_after()?,
        progress,
    )
}

/// Consume a verified native log under the same exclusive claim and durable
/// preimage journal used by ordinary repairs.
pub fn native_spotfix_in_place(
    source: &Path,
    journal: &Path,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    repair_in_place_queued(source, journal, false, None, InPlaceOperation::NativeSpotfix, progress)
}

/// Exported commands have no volume serial, so the caller must supply it.
/// Metadata requests use complete structural repair; surface requests require
/// the recovery API. Input is retained, including on refused or interrupted work.
pub fn spotfix_commands_in_place(
    source: &Path,
    commands: &Path,
    journal: &Path,
    expected_serial: u64,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<checker::SpotfixCommandSummary> {
    let device = claim_in_place_source(source)?;
    let summary = checker::inspect_spotfix_commands(commands)?;
    spotfix_commands_claimed(device, journal, expected_serial, summary, repair_stop_after()?, progress)
}

pub(super) fn spotfix_commands_claimed(
    device: File,
    journal: &Path,
    expected_serial: u64,
    summary: checker::SpotfixCommandSummary,
    stop_after: Option<u64>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<checker::SpotfixCommandSummary> {
    let stable = crate::linux::fd_path(&device);
    if checker::probe(&stable)?.boot.serial_number != expected_serial {
        return Err(reject("corruption commands target another volume; no writes made"));
    }
    if summary.surface_requests != 0 {
        return Err(reject(
            "corruption commands require surface recovery with an archive and loss map; no writes made",
        ));
    }
    if summary.metadata_requests == 0 && summary.full_check_requests == 0 {
        let plan = structural_repair_plan(&stable, progress, PlanInputs::default())?;
        if !plan.is_empty() {
            return Err(reject("no-op or scan commands cannot authorize metadata changes; run a full repair"));
        }
        return Ok(summary);
    }
    apply_in_place_journal(device, journal, false, None, InPlaceOperation::Repair, stop_after, progress)?;
    Ok(summary)
}

pub(super) struct RecoveryJournal {
    pub(super) index_audit: checker::consistency::AuditOptions,
    pub(super) archive: File,
    pub(super) loss_map: File,
    pub(super) archive_checksum: u64,
    pub(super) loss_map_checksum: u64,
    pub(super) changes: Option<RepairPlan>,
    pub(super) template: Option<std::path::PathBuf>,
    pub(super) bad: File,
    pub(super) cluster_bytes: u32,
    pub(super) rescan_bad_clusters: bool,
    pub(super) latest_classification: bool,
}

impl RecoveryJournal {
    // Retained files authorize recorded loss and redo bytes without recapturing.
    fn verify_binding(&self) -> io::Result<()> {
        if file_checksum(&self.archive)? != self.archive_checksum
            || file_checksum(&self.loss_map)? != self.loss_map_checksum
        {
            return Err(reject("recovery archive or loss map changed; no writes made"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum InPlaceOperation<'a> {
    Repair,
    NativeSpotfix,
    Quick,
    Replay(completion::CompletionMode),
    ResizeLog(u64),
    RepairWithOptions(RepairOptions),
    Recover(&'a RecoveryJournal),
}

use completion::CompletionMode as Mode;

impl InPlaceOperation<'_> {
    fn completed_flags(self, flags: u16) -> u16 {
        use ntfs_rs::volume_info::{flags_after_check, flags_after_repair, VOLUME_RESIZE_LOG_FILE};
        match self {
            Self::Repair | Self::RepairWithOptions(_) => flags_after_repair(flags_after_mount_repair(flags)),
            Self::Recover(_) => flags_after_check(flags_after_mount_repair(flags)),
            Self::NativeSpotfix => flags_after_repair(flags),
            Self::Quick => {
                flags & !(ntfs_rs::volume_info::VOLUME_IS_DIRTY | ntfs_rs::volume_info::VOLUME_SPOT_FIX_REQUIRED)
            }
            Self::Replay(_) => flags_after_check(flags),
            Self::ResizeLog(_) => flags & !VOLUME_RESIZE_LOG_FILE,
        }
    }

    pub(super) fn header_bytes(self) -> usize {
        match self {
            Self::Quick | Self::Repair | Self::NativeSpotfix | Self::Replay(Mode::Replay(_) | Mode::Summaries(_)) => 40,
            Self::ResizeLog(_) | Self::RepairWithOptions(_) => 48,
            Self::Recover(recovery) if recovery.index_audit.skip_directory_cycles => {
                RECOVERY_POLICY_OFFSET + std::mem::size_of::<u64>()
            }
            Self::Recover(_) => RECOVERY_POLICY_OFFSET,
            Self::Replay(Mode::Widths(_) | Mode::WidthsAndAliases(_)) => 80,
        }
    }

    pub(super) fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Repair => b"SLTRPR01",
            Self::NativeSpotfix => NATIVE_SPOTFIX_JOURNAL_MAGIC,
            Self::Quick => b"SLTQCK01",
            Self::Replay(Mode::Replay(_)) => b"SLTRPL01",
            Self::Replay(Mode::Summaries(_)) => b"SLTRDS01",
            Self::Replay(Mode::Widths(_)) => b"SLTRW001",
            Self::Replay(Mode::WidthsAndAliases(_)) => b"SLTRWA01",
            Self::ResizeLog(_) => LOG_RESIZE_JOURNAL_MAGIC,
            Self::RepairWithOptions(options) if options.cleanup_security && options.discard_crosslinked_data => {
                b"SLTSCL01"
            }
            Self::RepairWithOptions(options) if options.cleanup_security => b"SLTSDC01",
            Self::RepairWithOptions(options) if options.discard_crosslinked_data => b"SLTCLX01",
            Self::RepairWithOptions(_) => b"SLTRPI01",
            Self::Recover(recovery) if recovery.index_audit.skip_directory_cycles && recovery.rescan_bad_clusters => {
                b"SLTRCP02"
            }
            Self::Recover(recovery) if recovery.index_audit.skip_directory_cycles => b"SLTRCP01",
            Self::Recover(recovery) if recovery.rescan_bad_clusters && recovery.latest_classification => b"SLTRCB02",
            Self::Recover(recovery) if recovery.rescan_bad_clusters => b"SLTRCB01",
            Self::Recover(_) => b"SLTRCV01",
        }
    }

    fn scheduled_operation(self) -> crate::boot_repair::Operation {
        use crate::boot_repair::Operation;
        match self {
            Self::Repair => Operation::Repair { audit: Default::default(), cleanup_security: false },
            Self::NativeSpotfix => Operation::Other,
            Self::Quick => Operation::Quick,
            Self::RepairWithOptions(options) if options.discard_crosslinked_data => Operation::Other,
            Self::RepairWithOptions(options) => {
                Operation::Repair { audit: options.index_audit, cleanup_security: options.cleanup_security }
            }
            Self::Replay(CompletionMode::Replay(_)) => Operation::Replay,
            Self::Replay(_) => Operation::Other,
            Self::ResizeLog(bytes) => Operation::Resize(bytes),
            Self::Recover(recovery) => Operation::Surface(recovery.rescan_bad_clusters, recovery.index_audit),
        }
    }

    fn supports_supersede(self) -> bool {
        matches!(self, Self::Repair)
            || matches!(self, Self::RepairWithOptions(options) if !options.discard_crosslinked_data)
    }
}

pub(super) fn index_policy_word(options: checker::consistency::AuditOptions) -> u64 {
    options.index_policy_word()
}

fn select_repair_operation(
    journal: &Path,
    resume: bool,
    options: RepairOptions,
) -> io::Result<InPlaceOperation<'static>> {
    if options.rescan_bad_clusters {
        return Err(reject("use recovery mode to reassess bad clusters"));
    }
    if !options.cleanup_security
        && !options.discard_crosslinked_data
        && options.index_audit == checker::consistency::AuditOptions::default()
    {
        if resume && journal_matches(journal, InPlaceOperation::Quick.magic())? {
            Ok(InPlaceOperation::Quick)
        } else if resume && retained_native_spotfix(journal)? {
            Ok(InPlaceOperation::NativeSpotfix)
        } else {
            Ok(InPlaceOperation::Repair)
        }
    } else {
        Ok(InPlaceOperation::RepairWithOptions(options))
    }
}

pub fn repair_in_place(
    source: &Path,
    journal: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<()> {
    let operation = select_repair_operation(journal, resume, options)?;
    repair_in_place_queued(source, journal, resume, None, operation, progress)
}

pub(crate) fn quick_repair_in_place(
    source: &Path,
    journal: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    if resume && !journal_matches(journal, InPlaceOperation::Quick.magic())? {
        return Err(reject("unfinished offline repair requires --repair"));
    }
    repair_in_place_queued(source, journal, resume, None, InPlaceOperation::Quick, progress)
}

pub(crate) fn validate_log_size(bytes: u64) -> io::Result<()> {
    log_resize::validate_size(bytes)
}

/// Resume ordinary repair, allowing a verified current state to replace an obsolete plan.
pub fn resume_current_repair(
    source: &Path,
    journal: &Path,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<()> {
    let operation = select_repair_operation(journal, true, options)?;
    let policy = if operation.supports_supersede() { ResumePolicy::Current } else { ResumePolicy::Exact };
    apply_repair_journal(
        claim_in_place_source(source)?,
        journal,
        true,
        None,
        operation,
        repair_stop_after()?,
        progress,
        policy,
    )
}

fn read_prefix(file: &mut File, output: &mut [u8]) -> io::Result<bool> {
    let mut read = 0;
    while read < output.len() {
        let count = file.read(&mut output[read..])?;
        if count == 0 {
            return Ok(false);
        }
        read += count;
    }
    Ok(true)
}

pub(super) fn retained_native_spotfix(path: &Path) -> io::Result<bool> {
    journal_matches(path, NATIVE_SPOTFIX_JOURNAL_MAGIC)
}

fn journal_matches(path: &Path, expected: &[u8; 8]) -> io::Result<bool> {
    let mut file = open_retained_journal(path)?;
    let mut magic = [0; 8];
    Ok(read_prefix(&mut file, &mut magic)? && &magic == expected)
}

fn open_retained_journal(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).custom_flags(crate::linux::NO_FOLLOW_NONBLOCK).open(path)?;
    crate::linux::verify_private_file(&file, "unsafe retained repair journal ownership or permissions")?;
    Ok(file)
}

// Read policy only for routing. The exclusive backend still authenticates every
// journal byte, device identity and preimage before writing to the target.
pub(crate) fn retained_log_resize_request(path: &Path) -> io::Result<Option<u64>> {
    let mut file = open_retained_journal(path)?;
    let mut header = [0; LOG_RESIZE_HEADER_BYTES];
    if !read_prefix(&mut file, &mut header)? || &header[..LOG_RESIZE_JOURNAL_MAGIC.len()] != LOG_RESIZE_JOURNAL_MAGIC {
        return Ok(None);
    }
    let word = u64_at(&header, LOG_RESIZE_REQUEST_OFFSET)?;
    log_resize::validate_size(word)?;
    Ok(Some(word))
}

/// Resize an exclusively claimed offline device using a durable external journal.
pub fn resize_log_in_place(
    source: &Path,
    journal: &Path,
    bytes: u64,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    log_resize::validate_size(bytes)?;
    repair_in_place_queued(source, journal, resume, None, InPlaceOperation::ResizeLog(bytes), progress)
}

pub(super) fn repair_in_place_queued(
    source: &Path,
    journal: &Path,
    resume: bool,
    queued: Option<&checker::SpotfixQueue>,
    operation: InPlaceOperation<'_>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    apply_in_place_journal(
        claim_in_place_source(source)?,
        journal,
        resume,
        queued,
        operation,
        repair_stop_after()?,
        progress,
    )
}

fn repair_stop_after() -> io::Result<Option<u64>> {
    std::env::var("SLATE_NTFS_TEST_REPAIR_STOP_AFTER_SYNC")
        .ok()
        .map(|value| value.parse::<u64>().map_err(|_| reject("invalid repair stop point")))
        .transpose()
}

/// Retire captured unreadable clusters on an exclusively claimed offline device.
pub fn recover_archive_in_place(
    source: &Path,
    archive: &Path,
    loss_map: &Path,
    journal: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<FileRecoveryReport> {
    recover_archive_in_place_with_options(
        source,
        archive,
        loss_map,
        journal,
        resume,
        progress,
        RepairOptions::default(),
    )
}

/// Retain the selected maintenance policy in the durable journal identity.
pub fn recover_archive_in_place_with_options(
    source: &Path,
    archive: &Path,
    loss_map: &Path,
    journal: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<FileRecoveryReport> {
    validate_recovery_options(options)?;
    crate::boot_repair::authorize_recovery_artifacts(archive, loss_map, journal)?;
    if options.rescan_bad_clusters && !resume {
        capture_surface(source, archive, archive.try_exists()?, true, progress)?;
    }
    recover_archive_on_claimed_source(
        claim_in_place_source(source)?,
        archive,
        loss_map,
        journal,
        resume,
        progress,
        options,
    )
}

fn claim_recovery_artifact(path: &Path, target: u64) -> io::Result<File> {
    let file = OpenOptions::new().read(true).custom_flags(crate::linux::NO_FOLLOW_NONBLOCK).open(path)?;
    let meta = crate::linux::verify_private_file(&file, "recovery artifacts require private external regular files")?;
    if meta.dev() == target {
        return Err(reject("recovery artifacts require private external regular files"));
    }
    crate::linux::try_lock_file(&file, false)?;
    Ok(file)
}

// Private descriptor tests bypass only the public block-device claim.
pub(super) fn recover_archive_on_claimed_source(
    mut device: File,
    archive: &Path,
    loss_map: &Path,
    journal: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<FileRecoveryReport> {
    let identity = device.metadata()?;
    let length = image_length(&device)?;
    for path in [archive, loss_map, journal] {
        if crate::linux::open_parent_directory(path)?.metadata()?.dev() == identity.rdev() {
            return Err(reject("recovery artifacts must reside outside the target device"));
        }
    }
    let scheduled_identity = crate::boot_repair::authorized_identity(&device)?;
    let mut archive_claim = claim_recovery_artifact(archive, identity.rdev())?;
    let mut header = [0; 72];
    archive_claim.read_exact(&mut header)?;
    if &header[..8] != b"SLTRSC01"
        || repair_checksum(0, &header[..64]) != u64_at(&header, 64)?
        || u64_at(&header, 8)? != length
        || (u64_at(&header, 32)? != identity.rdev() && !scheduled_identity)
    {
        return Err(reject("recovery archive belongs to another claimed source"));
    }
    let recovery;
    let report;
    let template;
    if resume {
        let mut map = claim_recovery_artifact(loss_map, identity.rdev())?;
        report = read_recovery_report(&mut map)?;
        let mut direct = open_in_place_direct(&device)?;
        let mut raw_boot = [0; 512];
        read_in_place_range(&mut device, &mut direct, 0, &mut raw_boot)?;
        let boot = ntfs_rs::boot::BootSector::parse(&raw_boot)?;
        let mut completed_name = journal.as_os_str().to_owned();
        completed_name.push(".completed");
        let retained = if journal.try_exists()? { journal } else { Path::new(&completed_name) };
        let mut retained = claim_recovery_artifact(retained, identity.rdev())?;
        let mut magic = [0; 8];
        retained.read_exact(&mut magic)?;
        let latest_classification = options.rescan_bad_clusters && &magic != b"SLTRCB01";
        let bad = rescue_classified_bad_clusters(
            archive_claim.try_clone()?,
            length,
            boot.cluster_bytes,
            latest_classification,
        )?;
        recovery = RecoveryJournal {
            index_audit: options.index_audit,
            archive_checksum: file_checksum(&archive_claim)?,
            loss_map_checksum: file_checksum(&map)?,
            archive: archive_claim,
            loss_map: map,
            changes: None,
            template: None,
            bad,
            cluster_bytes: boot.cluster_bytes,
            rescan_bad_clusters: options.rescan_bad_clusters,
            latest_classification,
        };
        template = None;
    } else {
        let mut prepared = prepare_archive_recovery(archive, loss_map, journal, progress, options)?;
        let opened_archive = archive_claim.metadata()?;
        let prepared_archive = prepared.archive.metadata()?;
        if prepared.archive_header != header
            || prepared.length != length
            || (opened_archive.dev(), opened_archive.ino()) != (prepared_archive.dev(), prepared_archive.ino())
            || file_checksum(&archive_claim)? != prepared.archive_checksum
        {
            return Err(reject("recovery archive identity changed during preparation"));
        }
        if prepared.fixed_metadata {
            return Err(reject("fixed critical metadata requires recovery to a replacement image"));
        }
        validate_recovery_plan(&prepared.plan, &mut prepared.bad, prepared.boot.cluster_bytes)?;
        let mut captured = File::open(&prepared.template)?;
        let mut direct = open_in_place_direct(&device)?;
        if direct.as_ref().is_some_and(|(_, sector)| *sector != prepared.sector as u32) {
            return Err(reject("recovery archive logical sector geometry changed"));
        }
        let reader = direct.as_mut().map_or(&mut device, |(file, _)| file);
        verify_recovery_source(
            reader,
            &mut captured,
            &mut prepared.locations,
            &mut prepared.bad,
            length,
            prepared.sector as u32,
            prepared.boot.cluster_bytes,
            progress,
        )?;
        let current = device.metadata()?;
        if image_length(&device)? != length
            || (
                current.dev(),
                current.ino(),
                current.rdev(),
                current.mtime(),
                current.mtime_nsec(),
                current.ctime(),
                current.ctime_nsec(),
            ) != (
                identity.dev(),
                identity.ino(),
                identity.rdev(),
                identity.mtime(),
                identity.mtime_nsec(),
                identity.ctime(),
                identity.ctime_nsec(),
            )
        {
            return Err(reject("claimed source changed during recovery verification"));
        }
        let map = claim_recovery_artifact(loss_map, identity.rdev())?;
        let published_map = prepared.loss_map.metadata()?;
        let claimed_map = map.metadata()?;
        if (published_map.dev(), published_map.ino()) != (claimed_map.dev(), claimed_map.ino())
            || file_checksum(&map)? != prepared.loss_map_checksum
        {
            return Err(reject("published loss map changed during recovery preparation"));
        }
        report = prepared.report;
        template = Some(prepared.template);
        recovery = RecoveryJournal {
            index_audit: options.index_audit,
            archive: prepared.archive,
            loss_map: map,
            archive_checksum: prepared.archive_checksum,
            loss_map_checksum: prepared.loss_map_checksum,
            changes: Some(prepared.plan),
            template: template.clone(),
            bad: prepared.bad,
            cluster_bytes: prepared.boot.cluster_bytes,
            rescan_bad_clusters: options.rescan_bad_clusters,
            latest_classification: options.rescan_bad_clusters,
        };
    }
    apply_in_place_journal(
        device,
        journal,
        resume,
        None,
        InPlaceOperation::Recover(&recovery),
        repair_stop_after()?,
        progress,
    )?;
    if let Some(template) = template {
        std::fs::remove_file(template)?;
    }
    Ok(report)
}

// Keep source ownership and writability checks identical for every journaled
// operation, before any proposal or external recovery artifact is produced.
fn claim_in_place_source(source: &Path) -> io::Result<File> {
    let identity = std::fs::metadata(source)?;
    if !identity.file_type().is_block_device() {
        return Err(reject("in-place repair requires an unmounted block/loop device"));
    }
    let canonical = std::fs::canonicalize(source)?;
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(canonical)?;
    let opened = device.metadata()?;
    if !opened.file_type().is_block_device()
        || (opened.dev(), opened.ino(), opened.rdev()) != (identity.dev(), identity.ino(), identity.rdev())
    {
        return Err(reject("opened device differs from the verified block target"));
    }
    crate::boot_repair::authorized_identity(&device)?;
    let mut read_only: libc::c_int = 0;
    crate::linux::ioctl(&device, crate::linux::BLKROGET, (&mut read_only as *mut libc::c_int).cast())?;
    if read_only != 0 {
        return Err(reject("in-place repair requires a writable block device"));
    }
    Ok(device)
}

fn open_in_place_direct(device: &File) -> io::Result<Option<(File, u32)>> {
    open_block_direct(device, true)
}

// A buffered read can fail because kernel read-ahead reached a neighboring
// bad cluster. Retry only the requested aligned sectors through the same device.
pub(crate) fn retry_device_read(device: &mut File, offset: u64, output: &mut [u8]) -> io::Result<()> {
    let mut direct = open_block_direct(device, false)?;
    if direct.is_none() {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    read_in_place_range(device, &mut direct, offset, output)
}

pub(super) fn open_block_direct(device: &File, write: bool) -> io::Result<Option<(File, u32)>> {
    let identity = device.metadata()?;
    if !identity.file_type().is_block_device() {
        return Ok(None);
    }
    let stable = crate::linux::fd_path(device);
    let direct =
        OpenOptions::new().read(true).write(write).custom_flags(libc::O_DIRECT | libc::O_NONBLOCK).open(stable)?;
    let opened = direct.metadata()?;
    if !opened.file_type().is_block_device()
        || (opened.dev(), opened.ino(), opened.rdev()) != (identity.dev(), identity.ino(), identity.rdev())
    {
        return Err(reject("direct descriptor differs from the claimed device"));
    }
    let mut sector: libc::c_int = 0;
    crate::linux::ioctl(&direct, crate::linux::BLKSSZGET, (&mut sector as *mut libc::c_int).cast())?;
    let sector = u32::try_from(sector).map_err(|_| reject("invalid logical sector size"))?;
    if !(MIN_SECTOR_BYTES..=MAX_SECTOR_BYTES).contains(&sector)
        || !sector.is_power_of_two()
        || image_length(device)? % u64::from(sector) != 0
    {
        return Err(reject("invalid claimed device logical sector geometry"));
    }
    Ok(Some((direct, sector)))
}

fn read_in_place_range(
    device: &mut File,
    direct: &mut Option<(File, u32)>,
    offset: u64,
    output: &mut [u8],
) -> io::Result<()> {
    if let Some((file, sector)) = direct {
        transfer_in_place_sectors(file, *sector, offset, output, false)
    } else {
        device.seek(SeekFrom::Start(offset))?;
        device.read_exact(output)
    }
}

fn write_in_place_range(
    device: &mut File,
    direct: &mut Option<(File, u32)>,
    offset: u64,
    payload: &mut [u8],
) -> io::Result<()> {
    if let Some((file, sector)) = direct {
        // Merge against fresh whole logical sectors so a small flag update
        // cannot publish unrelated bytes from an old buffered page.
        transfer_in_place_sectors(file, *sector, offset, payload, true)?;
        file.sync_all()
    } else {
        device.seek(SeekFrom::Start(offset))?;
        device.write_all(payload)?;
        device.sync_all()
    }
}

pub(super) fn transfer_in_place_sectors<R: Read + Write + Seek>(
    file: &mut R,
    sector: u32,
    offset: u64,
    payload: &mut [u8],
    write: bool,
) -> io::Result<()> {
    if !(MIN_SECTOR_BYTES..=MAX_SECTOR_BYTES).contains(&sector) || !sector.is_power_of_two() || payload.is_empty() {
        return Err(reject("invalid in-place transfer geometry"));
    }
    let unit = u64::from(sector);
    let end = offset.checked_add(payload.len() as u64).ok_or_else(|| reject("in-place interval overflow"))?;
    let terminal = end.div_ceil(unit).checked_mul(unit).ok_or_else(|| reject("in-place sector interval overflow"))?;
    let first = offset / unit * unit;
    let capacity = (terminal - first).min(DIRECT_TRANSFER_CAP_BYTES) as usize;
    let (mut backing, alignment) = aligned_sector_buffer(capacity, sector as usize);
    let aligned = &mut backing[alignment..alignment + capacity];
    let mut physical = first;
    while physical < terminal {
        let length = (terminal - physical).min(capacity as u64) as usize;
        let bytes = &mut aligned[..length];
        file.seek(SeekFrom::Start(physical))?;
        file.read_exact(bytes)?;
        let from = physical.max(offset);
        let to = (physical + length as u64).min(end);
        let part = &mut payload[(from - offset) as usize..(to - offset) as usize];
        let current = &mut bytes[(from - physical) as usize..(to - physical) as usize];
        if write {
            current.copy_from_slice(part);
            file.seek(SeekFrom::Start(physical))?;
            file.write_all(bytes)?;
        } else {
            part.copy_from_slice(current);
        }
        physical += length as u64;
    }
    Ok(())
}

pub(super) enum ResumePolicy<'a> {
    Exact,
    Current,
    Superseding(&'a File),
}

struct RetainedJournal {
    count: u64,
    total: u64,
    guards: Vec<Patch>,
    finalizers: Vec<Patch>,
    matching_finalizers: Vec<Patch>,
}

enum JournalValidation {
    Ready(RetainedJournal),
    Supersede { exact: &'static str, summary: &'static str, require_bootstrap: bool },
}

impl JournalValidation {
    fn supersede(exact: &'static str, summary: &'static str, require_bootstrap: bool) -> io::Result<Self> {
        Ok(Self::Supersede { exact, summary, require_bootstrap })
    }
}

fn primary_bootstrap_intact(source: &Path) -> io::Result<bool> {
    let Ok(probe) = checker::probe(source) else {
        return Ok(false);
    };
    let mut image = Image::open(source)?;
    let Ok(offset) = probe.boot.mft_byte_offset() else {
        return Ok(false);
    };
    let mut raw = vec![0_u8; probe.boot.record_bytes as usize];
    if image.read_exact_at(offset, &mut raw).is_err() {
        return Ok(false);
    }
    Ok(MftRecord::record_intact(&raw, probe.boot.bytes_per_sector))
}

fn verify_journal_checksum(reader: &mut std::io::BufReader<&File>, journal_length: u64) -> io::Result<bool> {
    if journal_length < JOURNAL_CHECKSUM_BYTES {
        return Ok(false);
    }
    reader.seek(SeekFrom::Start(0))?;
    let crc = stream_checksum(reader, Some(journal_length - JOURNAL_CHECKSUM_BYTES))?;
    let mut checksum = [0_u8; 8];
    reader.read_exact(&mut checksum)?;
    Ok(crc == u64::from_le_bytes(checksum))
}

fn archive_superseded_journal(previous: &File, journal: &Path, backup: &Path, parent: &File) -> io::Result<()> {
    let previous_meta = previous.metadata()?;
    let active_meta = std::fs::symlink_metadata(journal)?;
    if (previous_meta.dev(), previous_meta.ino()) != (active_meta.dev(), active_meta.ino()) {
        return Err(reject("retained repair changed during replacement; no writes made"));
    }
    std::fs::hard_link(journal, backup)?;
    parent.sync_all()
}

fn verify_spotfix_queue(
    queue: &checker::SpotfixQueue,
    operation: InPlaceOperation<'_>,
    rdev: u64,
    stable: &Path,
) -> io::Result<()> {
    let ticket = queue.ticket;
    let index_audit = match operation {
        InPlaceOperation::Repair => checker::consistency::AuditOptions::default(),
        InPlaceOperation::RepairWithOptions(options)
            if options.discard_crosslinked_data || options.cleanup_security =>
        {
            return Err(reject("spotfix cannot authorize optional data or security maintenance"));
        }
        InPlaceOperation::RepairWithOptions(options) => options.index_audit,
        InPlaceOperation::Quick
        | InPlaceOperation::NativeSpotfix
        | InPlaceOperation::ResizeLog(_)
        | InPlaceOperation::Recover(_)
        | InPlaceOperation::Replay(_) => {
            return Err(reject("spotfix queue cannot authorize this operation"));
        }
    };
    if index_audit != ticket.index_audit {
        return Err(reject("spotfix repair policy disagrees with queued scan"));
    }
    let probe = checker::probe(stable)?;
    ticket.verify_volume(rdev, probe.boot)?;
    let mut audit = checker::consistency::audit(stable, probe.boot, ticket.index_audit)?;
    if audit.errors != ticket.errors || audit.fingerprint != ticket.fingerprint {
        return Err(reject("spotfix findings changed since online scan; run a new scan"));
    }
    queue.verify(&mut audit)
}

fn validate_retained_journal(
    reader: &mut std::io::BufReader<&File>,
    journal_length: u64,
    device: &mut File,
    direct: &mut Option<(File, u32)>,
    stable: &Path,
    rdev: u64,
    length: u64,
    scheduled_identity: bool,
    operation: InPlaceOperation<'_>,
    can_supersede: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<JournalValidation> {
    let header_bytes = operation.header_bytes();
    if journal_length < MINIMUM_JOURNAL_HEADER_BYTES as u64 + JOURNAL_CHECKSUM_BYTES {
        return JournalValidation::supersede(
            "truncated repair journal",
            "earlier repair journal is incomplete or damaged",
            false,
        );
    }
    // Under current-repair resume, authenticate the CRC before inspecting mode
    // headers so truncated or torn journals are always treated as unapplied.
    if can_supersede && !verify_journal_checksum(reader, journal_length)? {
        return JournalValidation::supersede(
            "repair journal checksum mismatch",
            "earlier repair journal is incomplete or damaged",
            false,
        );
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut prefix = [0_u8; MINIMUM_JOURNAL_HEADER_BYTES];
    reader.read_exact(&mut prefix)?;
    let saved_rdev = u64_at(&prefix, 8)?;
    let saved_length = u64_at(&prefix, 16)?;
    let saved_serial = u64_at(&prefix, 24)?;
    let count = u64_at(&prefix, 32)?;
    if can_supersede && (saved_length != length || bootstrap_boot(stable)?.0.serial_number != saved_serial) {
        return JournalValidation::supersede(
            "repair journal volume serial mismatch",
            "earlier repair journal belongs to another volume",
            false,
        );
    }
    if journal_length < header_bytes as u64 + JOURNAL_CHECKSUM_BYTES {
        return JournalValidation::supersede(
            "truncated repair journal",
            "earlier repair used different options or device identity",
            true,
        );
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut header = vec![0; header_bytes];
    reader.read_exact(&mut header)?;
    if &header[..8] != operation.magic()
        || (saved_rdev != rdev && !scheduled_identity)
        || saved_length != length
        || count < 4
        || count > (journal_length - header_bytes as u64 - JOURNAL_CHECKSUM_BYTES) / MINIMUM_JOURNAL_ENTRY_BYTES
    {
        return JournalValidation::supersede(
            "repair journal identity/count mismatch",
            "earlier repair used different options or device identity",
            true,
        );
    }
    if let Some(target) = match operation {
        InPlaceOperation::Replay(mode) => mode.width_target(),
        _ => None,
    } {
        if u64_at(&header, 40)? != target.record || header[48..80] != target.raw_sha256 {
            return Err(reject("mapping-width journal target or preimage digest mismatch"));
        }
    }
    if let InPlaceOperation::ResizeLog(bytes) = operation {
        if u64_at(&header, LOG_RESIZE_REQUEST_OFFSET)? != bytes {
            return Err(reject("log resize journal size mismatch"));
        }
    }
    if let InPlaceOperation::RepairWithOptions(options) = operation {
        if u64_at(&header, 40)? != index_policy_word(options.index_audit) {
            return JournalValidation::supersede(
                "repair journal index checking policy mismatch",
                "earlier repair used a different checking policy",
                true,
            );
        }
    }
    if let InPlaceOperation::Recover(recovery) = operation {
        if u64_at(&header, 40)? != recovery.archive_checksum || u64_at(&header, 48)? != recovery.loss_map_checksum {
            return Err(reject("recovery journal archive or loss map mismatch"));
        }
        if recovery.index_audit.skip_directory_cycles
            && u64_at(&header, RECOVERY_POLICY_OFFSET)? != index_policy_word(recovery.index_audit)
        {
            return Err(reject("recovery journal checking policy mismatch"));
        }
    }
    if !can_supersede {
        // A damaged primary boot may still await its recorded redo. Reuse the
        // checked terminal-backup authority without depending on MFT state.
        let (boot, _) = bootstrap_boot(stable)?;
        if boot.serial_number != saved_serial {
            return Err(reject("repair journal volume serial mismatch"));
        }
        if !verify_journal_checksum(reader, journal_length)? {
            return Err(reject("repair journal checksum mismatch"));
        }
    }
    reader.seek(SeekFrom::Start(header_bytes as u64))?;
    let mut guards = Vec::new();
    let mut finalizers = Vec::new();
    let mut total = 0_u64;
    for index in 0..count {
        crate::cancellation::checkpoint()?;
        let patch = match read_repair_patch(reader, length) {
            Ok(patch) => patch,
            Err(_) if can_supersede => {
                return JournalValidation::supersede(
                    "invalid repair journal range",
                    "earlier repair journal is damaged",
                    false,
                );
            }
            Err(error) => return Err(error),
        };
        if let InPlaceOperation::Recover(recovery) = operation {
            validate_retired_range(&patch, &mut recovery.bad.try_clone()?, recovery.cluster_bytes)?;
        }
        total = total
            .checked_add(sector_work(patch.physical, patch.after.len()))
            .ok_or_else(|| reject("repair work size overflow"))?;
        if index < 2 {
            guards.push(patch);
        } else if index >= count - 2 {
            finalizers.push(patch);
        }
    }
    if reader.stream_position()? != journal_length - JOURNAL_CHECKSUM_BYTES {
        return JournalValidation::supersede(
            "trailing repair journal data",
            "earlier repair journal is damaged",
            false,
        );
    }
    let Some(matching_finalizers) = guards
        .iter()
        .map(|guard| finalizers.iter().find(|finalizer| finalizer.physical == guard.physical).cloned())
        .collect::<Option<Vec<_>>>()
    else {
        return JournalValidation::supersede(
            "repair journal guard/finalizer mismatch",
            "earlier repair journal is damaged",
            false,
        );
    };
    if !guards_and_finalizers_valid(operation, &guards, &matching_finalizers) {
        return JournalValidation::supersede(
            "invalid repair journal dirty guards; no writes made",
            "earlier repair journal is damaged",
            false,
        );
    }
    let mut verified = 0;
    progress(RepairProgress::new(Phase::Verification, 0, total));
    reader.seek(SeekFrom::Start(header_bytes as u64))?;
    for index in 0..count {
        crate::cancellation::checkpoint()?;
        let patch = read_repair_patch(reader, length)?;
        let mut observed = vec![0; patch.before.len()];
        read_in_place_range(device, direct, patch.physical, &mut observed)?;
        if index >= 2 && index < count - 2 {
            for (guard, finalizer) in guards.iter().zip(&matching_finalizers) {
                for i in 0..2 {
                    if let Some(at) =
                        (guard.physical + i as u64).checked_sub(patch.physical).filter(|at| *at < observed.len() as u64)
                    {
                        let byte = &mut observed[at as usize];
                        if *byte != guard.before[i] && *byte != guard.after[i] && *byte != finalizer.after[i] {
                            return JournalValidation::supersede(
                                "repair dirty-guard conflict; no writes made",
                                "earlier repair no longer matches",
                                true,
                            );
                        }
                        *byte = guard.after[i];
                    }
                }
            }
        }
        let original_guard = index >= count - 2
            && guards.iter().any(|guard| guard.physical == patch.physical && observed == guard.before);
        let finalized_guard = index < 2 && observed == matching_finalizers[index as usize].after;
        if !original_guard
            && !finalized_guard
            && observed.iter().zip(&patch.before).zip(&patch.after).any(|((&now, &old), &new)| now != old && now != new)
        {
            return JournalValidation::supersede(
                "repair preimage conflict; no writes made",
                "earlier repair no longer matches",
                true,
            );
        }
        verified += sector_work(patch.physical, patch.after.len());
        progress(RepairProgress::new(Phase::Verification, verified, total));
    }
    Ok(JournalValidation::Ready(RetainedJournal { count, total, guards, finalizers, matching_finalizers }))
}

fn guards_and_finalizers_valid(
    operation: InPlaceOperation<'_>,
    guards: &[Patch],
    matching_finalizers: &[Patch],
) -> bool {
    guards.iter().zip(matching_finalizers).all(|(guard, finalizer)| {
        if guard.before.len() != 2
            || guard.after.len() != 2
            || finalizer.before.len() != 2
            || finalizer.after.len() != 2
            || guard.physical != finalizer.physical
            || guard.after != finalizer.before
        {
            return false;
        }
        let before = u16::from_le_bytes([guard.before[0], guard.before[1]]);
        let after = u16::from_le_bytes([guard.after[0], guard.after[1]]);
        if after != before | ntfs_rs::volume_info::VOLUME_IS_DIRTY {
            return false;
        }
        if operation.completed_flags(before).to_le_bytes().as_slice() == finalizer.after {
            return true;
        }
        match operation {
            InPlaceOperation::NativeSpotfix
                if settled_word(guard, force_full_check_flags).as_slice() == finalizer.after =>
            {
                true
            }
            InPlaceOperation::Repair
            | InPlaceOperation::NativeSpotfix
            | InPlaceOperation::RepairWithOptions(_)
            | InPlaceOperation::Recover(_) => {
                // Retained older journals restore the original word or clear only
                // the dirty bit; newer journals clear check/repair flags too.
                guard.before == finalizer.after
                    || (before & !ntfs_rs::volume_info::VOLUME_IS_DIRTY).to_le_bytes().as_slice() == finalizer.after
                    || settled_word(guard, ntfs_rs::volume_info::flags_after_check).as_slice() == finalizer.after
                    || settled_word(guard, ntfs_rs::volume_info::flags_after_repair).as_slice() == finalizer.after
            }
            InPlaceOperation::Quick | InPlaceOperation::ResizeLog(_) | InPlaceOperation::Replay(_) => false,
        }
    })
}

fn validate_post_repair(
    operation: InPlaceOperation<'_>,
    stable: &Path,
    length: u64,
    finalizers: &Vec<Patch>,
    matching_finalizers: &[Patch],
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    match operation {
        InPlaceOperation::Replay(_) => completion::validate_completed_targets(stable, length, matching_finalizers),
        InPlaceOperation::Quick => {
            spot_repair::verify_quick_targets(stable, checker::probe(stable)?.boot, &RepairPlan::new(length)?)
        }
        InPlaceOperation::NativeSpotfix => {
            if !native_spotfix_plan(stable, progress)?.is_empty() {
                return Err(reject("post-spotfix validation failed; dirty flags and journal retained"));
            }
            Ok(())
        }
        InPlaceOperation::ResizeLog(bytes) => log_resize::validate_in_place_result(stable, bytes, finalizers),
        InPlaceOperation::Repair | InPlaceOperation::RepairWithOptions(_) | InPlaceOperation::Recover(_) => {
            let (options, label) = match operation {
                InPlaceOperation::Repair => (RepairOptions::default(), "post-repair"),
                InPlaceOperation::RepairWithOptions(options) => (options, "post-repair"),
                InPlaceOperation::Recover(recovery) => {
                    (RepairOptions { index_audit: recovery.index_audit, ..Default::default() }, "post-recovery")
                }
                _ => unreachable!(),
            };
            let remaining = structural_repair_plan(
                stable,
                progress,
                PlanInputs { options, mount_work_applied: true, ..Default::default() },
            )?;
            if !remaining.is_empty() {
                return Err(reject(&format!(
                    "{label} validation failed ({} remaining edits); dirty flags and journal retained",
                    remaining.len()
                )));
            }
            Ok(())
        }
    }
}

// Strict callers and interrupted transaction controls retain exact resume semantics.
pub(super) fn apply_in_place_journal(
    device: File,
    journal: &Path,
    resume: bool,
    queued: Option<&checker::SpotfixQueue>,
    operation: InPlaceOperation<'_>,
    stop_after: Option<u64>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    apply_repair_journal(device, journal, resume, queued, operation, stop_after, progress, ResumePolicy::Exact)
}

// Policy is scoped to this claimed descriptor; a replacement cannot recursively replace itself.
pub(super) fn apply_repair_journal(
    mut device: File,
    journal: &Path,
    resume: bool,
    queued: Option<&checker::SpotfixQueue>,
    operation: InPlaceOperation<'_>,
    stop_after: Option<u64>,
    progress: &mut dyn FnMut(RepairProgress),
    policy: ResumePolicy<'_>,
) -> io::Result<()> {
    const APPLY_PROGRESS_BOUNDS: &[u32] = &[0, 60, 75, 99, 100];
    let mut progress = crate::progress_display::ProgressStages::new(progress, APPLY_PROGRESS_BOUNDS);
    crate::boot_repair::authorize_operation(operation.scheduled_operation(), journal)?;
    crate::cancellation::checkpoint()?;
    let mut sync_point = 0_u64;
    let mut stop = || -> io::Result<()> {
        crate::cancellation::checkpoint()?;
        sync_point += 1;
        if stop_after == Some(sync_point) {
            Err(reject("injected in-place repair interruption"))
        } else {
            Ok(())
        }
    };
    let identity = device.metadata()?;
    let scheduled_identity = crate::boot_repair::authorized_identity(&device)?;
    let length = image_length(&device)?;
    let mut direct = open_in_place_direct(&device)?;
    crate::linux::flush_block_cache(&device)?;
    let replay_only = matches!(operation, InPlaceOperation::Replay(_));
    let retained_completion = replay_only || matches!(operation, InPlaceOperation::Recover(_)) || scheduled_identity;
    if let InPlaceOperation::Replay(mode) = operation {
        if let Some(expected) = mode.expected_serial() {
            let mut boot = [0; 512];
            read_in_place_range(&mut device, &mut direct, 0, &mut boot)?;
            if ntfs_rs::boot::BootSector::parse(&boot)?.serial_number != expected {
                return Err(reject("claimed device volume serial differs from the authorized target; no writes made"));
            }
        }
    }
    let stable = crate::linux::fd_path(&device);
    if let Some(queue) = queued {
        verify_spotfix_queue(queue, operation, identity.rdev(), &stable)?;
    }
    let parent = crate::linux::open_parent_directory(journal)?;
    let mut completed = journal.as_os_str().to_owned();
    completed.push(".completed");
    let completed = Path::new(&completed);
    let already_linked = if completed.try_exists()? {
        let a = std::fs::symlink_metadata(completed)?;
        if !resume || !a.is_file() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        match std::fs::symlink_metadata(journal) {
            Ok(b) if b.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino()) => {}
            Err(error) if retained_completion && error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        }
        true
    } else {
        false
    };
    if parent.metadata()?.dev() == identity.rdev() {
        return Err(reject("repair journal must reside outside the target device"));
    }
    if let InPlaceOperation::Recover(recovery) = operation {
        recovery.verify_binding()?;
    }
    let journal_file = if resume {
        let retained =
            if retained_completion && already_linked && !journal.try_exists()? { completed } else { journal };
        open_retained_journal(retained)?
    } else {
        match stage_and_publish_journal(
            &mut device,
            &mut direct,
            &stable,
            identity.rdev(),
            length,
            journal,
            completed,
            &parent,
            operation,
            &policy,
            &mut stop,
            &mut progress.callback(),
        )? {
            Some(file) => file,
            None => return Ok(()),
        }
    };
    stop()?; // Durable external journal, before any target write.
    crate::linux::try_lock_file(&journal_file, true)?;
    let can_supersede = resume
        && matches!(policy, ResumePolicy::Current)
        && operation.supports_supersede()
        && queued.is_none()
        && !scheduled_identity
        && !already_linked;
    let journal_length = journal_file.metadata()?.len();
    let header_bytes = operation.header_bytes();
    let mut reader = std::io::BufReader::new(&journal_file);
    let validation = validate_retained_journal(
        &mut reader,
        journal_length,
        &mut device,
        &mut direct,
        &stable,
        identity.rdev(),
        length,
        scheduled_identity,
        operation,
        can_supersede,
        &mut progress.callback(),
    )?;
    let retained = match validation {
        JournalValidation::Ready(retained) => retained,
        JournalValidation::Supersede { exact, summary, require_bootstrap } => {
            if !can_supersede {
                return Err(reject(exact));
            }
            eprintln!("ntfs-chkdsk: {summary}; checking current filesystem state");
            if require_bootstrap && !primary_bootstrap_intact(&stable)? {
                return Err(reject("current filesystem has structural conflicts; earlier recovery data retained"));
            }
            drop(reader);
            drop(direct);
            return apply_repair_journal(
                device,
                journal,
                false,
                None,
                operation,
                stop_after,
                &mut progress.callback(),
                ResumePolicy::Superseding(&journal_file),
            );
        }
    };
    if let InPlaceOperation::Recover(recovery) = operation {
        recovery.verify_binding()?;
    }
    if replay_only {
        completion::validate_journal_candidate(
            &stable,
            &mut reader,
            header_bytes,
            retained.count,
            length,
            &retained.guards,
            &retained.matching_finalizers,
        )?;
    }
    // Complete each logged range from either its preimage, postimage, or a
    // sector/byte mixture caused by interruption. Foreign bytes stop repair.
    progress.next();
    let mut done = 0;
    reader.seek(SeekFrom::Start(header_bytes as u64))?;
    let mut _final_publication = None;
    for index in 0..retained.count {
        crate::cancellation::checkpoint()?;
        let mut patch = read_repair_patch(&mut reader, length)?;
        if index == retained.count - 2 {
            crate::linux::flush_block_cache(&device)?;
            progress.next();
            validate_post_repair(
                operation,
                &stable,
                length,
                &retained.finalizers,
                &retained.matching_finalizers,
                &mut progress.callback(),
            )?;
            crate::cancellation::checkpoint()?;
            // Once validated, complete both flag words and the journal rename
            // as one publication unit before honoring another request.
            _final_publication = Some(crate::cancellation::defer());
        }
        let mut observed = vec![0; patch.before.len()];
        read_in_place_range(&mut device, &mut direct, patch.physical, &mut observed)?;
        let finalized_guard = index < 2 && observed == retained.matching_finalizers[index as usize].after;
        if !finalized_guard
            && observed.iter().zip(&patch.before).zip(&patch.after).any(|((&now, &old), &new)| now != old && now != new)
        {
            return Err(reject("repair preimage conflict; dirty flags and journal retained"));
        }
        if observed != patch.after {
            write_in_place_range(&mut device, &mut direct, patch.physical, &mut patch.after)?;
            read_in_place_range(&mut device, &mut direct, patch.physical, &mut observed)?;
            if observed != patch.after {
                return Err(reject("durable repair readback differs; dirty flags and journal retained"));
            }
        }
        stop()?; // One preimage-checked redo unit is durable.
        done += sector_work(patch.physical, patch.after.len());
        progress.report(RepairProgress::new(Phase::Repair, done, retained.total));
    }
    journal_file.sync_all()?;
    stop()?; // Completion record/journal durable; link not published.
    progress.next();
    progress.report(RepairProgress::new(Phase::Publication, 0, 0));
    if !already_linked {
        std::fs::hard_link(journal, completed)?;
        parent.sync_all()?;
    }
    stop()?; // Completed name durable; original journal still available.
    if !retained_completion || journal.try_exists()? {
        std::fs::remove_file(journal)?;
    }
    parent.sync_all()?;
    stop()?; // Final name only; successful operation can be audited.
    progress.report(RepairProgress::new(Phase::Complete, retained.total, retained.total));
    Ok(())
}

fn stage_and_publish_journal(
    device: &mut File,
    direct: &mut Option<(File, u32)>,
    stable: &Path,
    rdev: u64,
    length: u64,
    journal: &Path,
    completed: &Path,
    parent: &File,
    operation: InPlaceOperation<'_>,
    policy: &ResumePolicy<'_>,
    stop: &mut dyn FnMut() -> io::Result<()>,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<Option<File>> {
    const STAGING_PROGRESS_BOUNDS: &[u32] = &[0, 90, 100];
    let mut progress = crate::progress_display::ProgressStages::new(progress, STAGING_PROGRESS_BOUNDS);
    let planned;
    let mut force_full_check = false;
    let changes = if let InPlaceOperation::Recover(recovery) = operation {
        recovery.changes.as_ref().ok_or_else(|| reject("fresh recovery requires a verified repair plan"))?
    } else {
        planned = match operation {
            InPlaceOperation::Replay(mode) => completion::completion_plan(stable, mode)?,
            InPlaceOperation::Repair => {
                structural_repair_plan(stable, &mut progress.callback(), PlanInputs::default())?
            }
            InPlaceOperation::Quick => spot_repair::quick_plan(stable, &mut progress.callback())?,
            InPlaceOperation::NativeSpotfix => {
                let outcome = native_spotfix_outcome(stable, &mut progress.callback())?;
                force_full_check = outcome.force_full_check;
                outcome.plan
            }
            InPlaceOperation::RepairWithOptions(options) => {
                structural_repair_plan(stable, &mut progress.callback(), PlanInputs { options, ..Default::default() })?
            }
            InPlaceOperation::ResizeLog(bytes) => log_resize::plan_resize(stable, bytes, &mut progress.callback())?,
            InPlaceOperation::Recover(_) => unreachable!(),
        };
        &planned
    };
    let guard_source = match operation {
        InPlaceOperation::Recover(recovery) => {
            recovery.template.as_deref().ok_or_else(|| reject("fresh recovery requires its validated template"))?
        }
        _ => stable,
    };
    let (boot, initial) = if matches!(operation, InPlaceOperation::Quick) {
        let (boot, fixes) = bootstrap_boot(guard_source)?;
        if !fixes.is_empty() {
            return Err(reject("boot copies need structural repair; run --repair"));
        }
        // Derive guards from the actual primary and mirror, without MFT reconstruction.
        completion::volume_flag_patches(stable, &RepairPlan::new(length)?, boot, |flags| {
            InPlaceOperation::Quick.completed_flags(flags)
        })?;
        (boot, fixes)
    } else {
        bootstrap_repairs(guard_source)?
    };
    let mut bootstrap = RepairPlan::new(length)?;
    for patch in initial {
        bootstrap.push(patch)?;
    }
    let mut volume = PlannedImage::volume(guard_source, &bootstrap, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::VOLUME, &mut raw)?;
    let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
    let info = ntfs_rs::volume_info::VolumeInfo::from_record(&record)?;
    let resize_requested = matches!(operation, InPlaceOperation::ResizeLog(_))
        && info.flags & ntfs_rs::volume_info::VOLUME_RESIZE_LOG_FILE != 0;
    let deletion_requested = matches!(
        operation,
        InPlaceOperation::Repair | InPlaceOperation::NativeSpotfix | InPlaceOperation::RepairWithOptions(_)
    ) && info.flags & ntfs_rs::volume_info::VOLUME_DELETE_USN_UNDERWAY != 0;
    let nothing_to_change = changes.is_empty()
        && !force_full_check
        && !info.needs_check()
        && !resize_requested
        && !deletion_requested
        && !matches!(operation, InPlaceOperation::Recover(_));
    if nothing_to_change {
        if let ResumePolicy::Superseding(previous) = policy {
            crate::cancellation::checkpoint()?;
            let _journal_publication = crate::cancellation::defer();
            let mut archived = journal.as_os_str().to_owned();
            archived.push(format!(".replacement-{}.superseded", unique_nonce()?));
            archive_superseded_journal(previous, journal, Path::new(&archived), parent)?;
            stop()?; // Old journal durably archived; original name remains active.
            std::fs::rename(journal, completed)?;
            parent.sync_all()?;
            stop()?; // Active journal retired without touching a clean volume.
        }
        progress.next();
        progress.report(RepairProgress::new(Phase::Complete, 0, 0));
        return Ok(None);
    }
    let attr = record.stream(ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION, &[])?;
    let at = attr.record_offset() + attr.resident_value_offset()? + ntfs_rs::volume_info::VOLUME_FLAGS_OFFSET;
    if at % 512 >= 509 {
        return Err(reject("volume flags overlap a protected sector tail"));
    }
    let dirty_u16 = info.flags | ntfs_rs::volume_info::VOLUME_IS_DIRTY;
    let dirty = dirty_u16.to_le_bytes();
    let target_flags =
        if force_full_check { force_full_check_flags(info.flags) } else { operation.completed_flags(info.flags) };
    let mut guard_locations = Vec::new();
    plan_nonresident_overwrite(
        mft.stream(ATTR_DATA, &[])?,
        boot,
        system_record::VOLUME * u64::from(boot.record_bytes) + at as u64,
        2,
        |span| {
            if span.length != 2 {
                return Err(ntfs_rs::Error::Unsupported);
            }
            guard_locations.push(span.physical_offset);
            Ok(())
        },
    )?;
    guard_locations.push(
        boot.mft_mirror_lcn * u64::from(boot.cluster_bytes)
            + system_record::VOLUME * u64::from(boot.record_bytes)
            + at as u64,
    );
    let mut guards = Vec::with_capacity(guard_locations.len());
    for physical in guard_locations {
        let mut original = [0; 2];
        read_in_place_range(device, direct, physical, &mut original)?;
        let original_u16 = u16::from_le_bytes(original);
        let guard_target = if force_full_check {
            force_full_check_flags(original_u16)
        } else {
            operation.completed_flags(original_u16)
        };
        if (original_u16 | ntfs_rs::volume_info::VOLUME_IS_DIRTY) != dirty_u16 || guard_target != target_flags {
            return Err(reject("bootstrap changed volume flags before dirty-guard admission"));
        }
        guards.push(Patch::new(physical, original.to_vec(), dirty.to_vec()));
    }
    let mut finalizers: Vec<_> = guards
        .iter()
        .map(|patch| Patch::new(patch.physical, patch.after.clone(), target_flags.to_le_bytes().to_vec()))
        .collect();
    // Clear the mirror first; the primary dirty flag is the final gate.
    finalizers.reverse();
    progress.next();
    let count = changes.len() as u64 + 4;
    let total =
        changes.iter().try_fold(operation.header_bytes() as u64 + 8 + 4 * 20, |sum, patch| -> io::Result<u64> {
            sum.checked_add(16 + 2 * patch?.after.len() as u64).ok_or_else(|| reject("journal size overflow"))
        })?;
    crate::cancellation::checkpoint()?;
    let _journal_publication = crate::cancellation::defer();
    let nonce = unique_nonce()?;
    let mut staged_name = journal.as_os_str().to_owned();
    if matches!(policy, ResumePolicy::Superseding(_)) {
        staged_name.push(format!(".replacement-{nonce}"));
    } else {
        if recovery_journal::exists(journal)? {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        staged_name.push(format!(".staging-{nonce}"));
    }
    let staged = std::path::PathBuf::from(staged_name);
    let journal_file =
        OpenOptions::new().create_new(true).read(true).write(true).mode(PRIVATE_FILE_MODE).open(&staged)?;
    let write_result = (|| -> io::Result<()> {
        let mut writer = std::io::BufWriter::new(&journal_file);
        let mut crc = 0;
        let mut written = 0_u64;
        let mut emit = |bytes: &[u8]| -> io::Result<()> {
            writer.write_all(bytes)?;
            crc = repair_checksum(crc, bytes);
            written += bytes.len() as u64;
            progress.report(RepairProgress::new(Phase::Journal, written.div_ceil(512), total.div_ceil(512)));
            Ok(())
        };
        emit(operation.magic())?;
        for value in [rdev, length, boot.serial_number, count] {
            emit(&value.to_le_bytes())?;
        }
        match operation {
            InPlaceOperation::Replay(Mode::Widths(target) | Mode::WidthsAndAliases(target)) => {
                emit(&target.record.to_le_bytes())?;
                emit(&target.raw_sha256)?;
            }
            InPlaceOperation::ResizeLog(bytes) => emit(&bytes.to_le_bytes())?,
            InPlaceOperation::RepairWithOptions(options) => {
                emit(&index_policy_word(options.index_audit).to_le_bytes())?
            }
            InPlaceOperation::Recover(recovery) => {
                emit(&recovery.archive_checksum.to_le_bytes())?;
                emit(&recovery.loss_map_checksum.to_le_bytes())?;
                if recovery.index_audit.skip_directory_cycles {
                    emit(&index_policy_word(recovery.index_audit).to_le_bytes())?;
                }
            }
            InPlaceOperation::Quick
            | InPlaceOperation::Repair
            | InPlaceOperation::NativeSpotfix
            | InPlaceOperation::Replay(Mode::Replay(_) | Mode::Summaries(_)) => {}
        }
        let ordered = guards.iter().cloned().map(Ok).chain(changes.iter()).chain(finalizers.into_iter().map(Ok));
        for (number, patch) in ordered.enumerate() {
            let mut patch = patch?;
            if let InPlaceOperation::Recover(recovery) = operation {
                validate_retired_range(&patch, &mut recovery.bad.try_clone()?, recovery.cluster_bytes)?;
            }
            if number >= 2 && (number as u64) < count - 2 {
                for guard in &guards {
                    for i in 0..2 {
                        if let Some(index) =
                            (guard.physical + i).checked_sub(patch.physical).filter(|n| *n < patch.after.len() as u64)
                        {
                            patch.before[index as usize] = dirty[i as usize];
                            patch.after[index as usize] = dirty[i as usize];
                        }
                    }
                }
            }
            emit(&patch.physical.to_le_bytes())?;
            emit(&(patch.after.len() as u64).to_le_bytes())?;
            emit(&patch.before)?;
            emit(&patch.after)?;
        }
        drop(emit);
        writer.write_all(&crc.to_le_bytes())?;
        writer.flush()?;
        drop(writer);
        journal_file.sync_all()?;
        parent.sync_all()
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&staged);
        return Err(error);
    }
    if let ResumePolicy::Superseding(previous) = policy {
        let publish_result = (|| -> io::Result<()> {
            stop()?; // Fresh replacement durable; original journal remains active.
            let mut archived = staged.as_os_str().to_owned();
            archived.push(".superseded");
            archive_superseded_journal(previous, journal, Path::new(&archived), parent)?;
            stop()?; // Old journal has a durable backup; original name remains active.
            std::fs::rename(&staged, journal)?;
            parent.sync_all()?;
            stop() // New active journal and old backup are durable before device writes.
        })();
        if let Err(error) = publish_result {
            let _ = std::fs::remove_file(&staged);
            return Err(error);
        }
    } else {
        let link = std::fs::hard_link(&staged, journal);
        let _ = std::fs::remove_file(&staged);
        link?;
        parent.sync_all()?;
    }
    Ok(Some(journal_file))
}
