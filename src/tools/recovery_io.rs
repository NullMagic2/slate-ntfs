//! Module: slate_ntfs_tools::recovery_io
//! Purpose: Coordinate and apply guarded offline recovery and durable repair operations.
//! Created: 2026-09-30
//! Architecture: The CLI calls this userspace layer; checker and core parsers
//!     validate inputs while repair journals order and preserve disk writes.

use crate::checker::{self, invalid, Image};
use crate::linux::PRIVATE_FILE_MODE;
use ntfs_rs::boot::BootSector;
use ntfs_rs::bytes::{u32_at, u64_at};
use ntfs_rs::hibernation::{write_gate, HibernationWriteGate};
use ntfs_rs::logfile::RestartPage;
use ntfs_rs::mft::{reference_number, reference_sequence};
use ntfs_rs::mft::{Attribute, MftRecord, ATTR_ATTRIBUTE_LIST, ATTR_BITMAP, ATTR_DATA};
use ntfs_rs::replay::protect_mft_record;
use ntfs_rs::volume::{ReadAt, Volume};
use ntfs_rs::volume_info::{flags_after_mount_repair, MOUNT_REPAIR_FLAGS, VOLUME_MOUNTED_ON_NT4};
use ntfs_rs::write_plan::{plan_nonresident_overwrite, WriteSpan};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
#[path = "recovery.rs"]
mod models;

#[path = "recovery_bootstrap.rs"]
mod bootstrap;
#[path = "recovery_clusters.rs"]
mod clusters;
#[path = "recovery_directories.rs"]
mod directories;
#[path = "recovery_evidence.rs"]
mod evidence;
#[path = "recovery_families.rs"]
mod families;
#[path = "recovery_journal_apply.rs"]
mod journal_apply;
#[path = "recovery_rescue.rs"]
mod rescue;
#[path = "spot_repair.rs"]
mod spot_repair;
#[path = "recovery_surface.rs"]
mod surface;
#[path = "recovery_system_metadata.rs"]
mod system_metadata;

pub(crate) use bootstrap::bootstrap_boot;
use bootstrap::*;
use clusters::*;
use directories::*;
pub use evidence::export_repair_evidence;
use families::*;
pub(crate) use families::{family_key_order, FamilyKey, FamilyKeysBuilder};
use family::{RepairFamily, RepairSpace, StreamChange};
use journal_apply::*;
pub use journal_apply::{
    native_spotfix_in_place, recover_archive_in_place, recover_archive_in_place_with_options, repair_in_place,
    resize_log_in_place, resume_current_repair, spotfix_commands_in_place, spotfix_in_place,
};
pub(crate) use journal_apply::{
    quick_repair_in_place, retained_log_resize_request, retry_device_read, validate_log_size,
};
pub use models::journal as recovery_journal;
pub(crate) use models::plan::WriteViewStats;
pub(crate) use models::plan::WRITE_VIEW_BYTES;
use models::plan::{Patch, PatchSet, PlannedImage, RepairPlan, ReplayPlan};
use models::{completion, family, growth, log, log_resize, metadata, relocation, replay, reserved, semantic, widths};
use rescue::*;
pub use rescue::{
    extract_rescue_to, recover_rescue_to, recover_rescue_to_with_options, reintegrate_rescue_to, repair_rescue_to,
    rescue_to_with_progress, FileRecoveryReport,
};
#[cfg(test)]
use spot_repair::native_log_unusable;
use spot_repair::{
    acknowledge_native_plan, native_log_in_plan, native_spotfix_outcome, native_spotfix_plan, settle_native_log,
};
use surface::*;
pub use surface::{surface_check, SurfaceReport};
use system_metadata::*;
pub(crate) use system_metadata::{
    audit_system_metadata_with_index_check, cached_name_fields, filename_directory_type, filename_index_information,
    filename_value_error, root_filename_valid,
};
#[cfg(test)]
#[path = "../tests/recovery/planner.rs"]
mod recovery_semantic_checks;

pub(crate) fn checked_family_image<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    number: u64,
) -> io::Result<Vec<u8>> {
    Ok(RepairFamily::load(volume, mft, number)?.logical)
}

/// The flags word a completed operation publishes over a journal guard's
/// original word; settle is the operation's rule from volume_info.
// NTFS_SPOTFIX_COMMANDS::ForceFullChkdsk: SetVolumeFlag(0x0101).
fn force_full_check_flags(flags: u16) -> u16 {
    flags | ntfs_rs::volume_info::VOLUME_IS_DIRTY | ntfs_rs::volume_info::VOLUME_FULL_CHECK_REQUIRED
}

fn settled_word(guard: &Patch, settle: fn(u16) -> u16) -> [u8; 2] {
    settle(u16::from_le_bytes([guard.before[0], guard.before[1]])).to_le_bytes()
}

/// Read $VOLUME_INFORMATION through the planned image.
fn planned_volume_info<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
) -> io::Result<ntfs_rs::volume_info::VolumeInfo> {
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    volume.read_mft_record(mft, ntfs_rs::mft::system_record::VOLUME, &mut raw)?;
    Ok(ntfs_rs::volume_info::VolumeInfo::from_record(&MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?)?)
}

fn reject(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

/// Prefix an error with the recovery stage that produced it. A bare format
/// error such as InvalidLog otherwise cannot tell a damaged restart area from
/// an unsupported record found while planning.
pub(crate) fn stage<E: Into<io::Error>>(name: &'static str) -> impl FnOnce(E) -> io::Error {
    move |error| {
        let error = error.into();
        io::Error::new(error.kind(), format!("{name}: {error}"))
    }
}

/// Repair phases reported to the CLI and the C and Python bindings; the
/// numeric values are part of that interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Phase {
    Planning = 0,
    ScanMft = 1,
    Families = 2,
    Directories = 3,
    Allocation = 4,
    Security = 5,
    Audit = 6,
    Copy = 7,
    Replay = 8,
    Journal = 9,
    Repair = 10,
    Verification = 11,
    Publication = 12,
    Complete = 13,
    Failed = 14,
    MetadataIndexes = 15,
}

impl Phase {
    const ALL: [Self; 16] = [
        Self::Planning,
        Self::ScanMft,
        Self::Families,
        Self::Directories,
        Self::Allocation,
        Self::Security,
        Self::Audit,
        Self::Copy,
        Self::Replay,
        Self::Journal,
        Self::Repair,
        Self::Verification,
        Self::Publication,
        Self::Complete,
        Self::Failed,
        Self::MetadataIndexes,
    ];

    /// The phase a reported numeric value names.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|phase| *phase as u32 == code)
    }

    /// What the phase is doing, for people.
    pub fn label(self) -> &'static str {
        match self {
            Self::Planning => "planning",
            Self::ScanMft => "scanning file records",
            Self::Families => "checking attribute lists",
            Self::Directories => "checking directories",
            Self::Allocation => "checking cluster allocation",
            Self::Security => "checking security descriptors",
            Self::Audit => "cross-checking the volume",
            Self::Copy => "copying",
            Self::Replay => "replaying the journal",
            Self::Journal => "saving the repair journal",
            Self::Repair => "writing repairs",
            Self::Verification => "verifying written data",
            Self::Publication => "publishing the result",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::MetadataIndexes => "checking metadata indexes and journals",
        }
    }
}

pub const COMPLETE_PERCENT: u32 = 100;
pub const UNKNOWN_PERCENT: f64 = -1.0;

/// Phase-relative coverage uses 512-byte sectors; repeated phases restart it.
/// Overall progress is an explicitly budgeted estimate, not elapsed-time coverage.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct RepairProgress {
    pub phase: u32,
    pub sector_bytes: u32,
    pub completed_sectors: u64,
    pub total_sectors: u64,
    pub percentage: f64,
    /// Estimated whole-operation coverage, or -1 when no stage budget is supplied.
    pub overall_percentage: f64,
}

impl RepairProgress {
    pub fn new(phase: Phase, completed_sectors: u64, total_sectors: u64) -> Self {
        let percentage = match (phase, total_sectors) {
            (Phase::Complete, _) => f64::from(COMPLETE_PERCENT),
            (_, 0) => UNKNOWN_PERCENT,
            _ => (completed_sectors as f64 * f64::from(COMPLETE_PERCENT) / total_sectors as f64)
                .min(f64::from(COMPLETE_PERCENT)),
        };
        Self {
            phase: phase as u32,
            sector_bytes: NTFS_SECTOR_BYTES as u32,
            completed_sectors,
            total_sectors,
            percentage,
            overall_percentage: UNKNOWN_PERCENT,
        }
    }

    /// Map a nested operation into its caller's estimated stage budget.
    pub fn within(mut self, start: u32, end: u32) -> Self {
        let percent = if self.overall_percentage >= 0.0 { self.overall_percentage } else { self.percentage };
        self.overall_percentage = f64::from(start)
            + f64::from(end - start) * percent.clamp(0.0, f64::from(COMPLETE_PERCENT)) / f64::from(COMPLETE_PERCENT);
        self
    }
}

/// The line ntfs-chkdsk --progress writes for each report; parse_line
/// reads it back, so both sides share one format.
impl std::fmt::Display for RepairProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "progress phase={} completed_sectors={} total_sectors={} sector_bytes={} percentage={} overall_percentage={}",
            self.phase, self.completed_sectors, self.total_sectors, self.sector_bytes, self.percentage,
            self.overall_percentage
        )
    }
}

impl RepairProgress {
    /// Read a line written by Display; any other line is not progress.
    pub fn parse_line(line: &str) -> Option<Self> {
        let mut fields = line.strip_prefix("progress ")?.split(' ');
        let mut field = |name: &str| fields.next()?.strip_prefix(name)?.strip_prefix('=');
        let mut progress = Self {
            phase: field("phase")?.parse().ok()?,
            completed_sectors: field("completed_sectors")?.parse().ok()?,
            total_sectors: field("total_sectors")?.parse().ok()?,
            sector_bytes: field("sector_bytes")?.parse().ok()?,
            percentage: field("percentage")?.parse().ok()?,
            overall_percentage: UNKNOWN_PERCENT,
        };
        if let Some(value) = fields.next() {
            progress.overall_percentage = value.strip_prefix("overall_percentage=")?.parse().ok()?;
        }
        Some(progress)
    }
}

use crate::linux::image_length;

// Strict legacy history and expanded LFS discovery share the copy-only adapter.
use log::History;
use models::NTFS_SECTOR_BYTES;
use ntfs_rs::mft::{record_layout, system_record};
const IMAGE_COPY_BUFFER_BYTES: usize = 1024 * 1024;
/// Smallest log stream a supported restart pair and record area can occupy.
const MINIMUM_REPLAY_LOG_BYTES: u64 = 16 * 1024;

#[cfg(test)]
#[path = "../tests/writer/crash.rs"]
mod writer_crash;

fn plan(path: &Path) -> io::Result<ReplayPlan> {
    let boot = checker::open_volume(path)?.boot;
    if checker::probe(path).is_ok_and(|probe| probe.info.has_unsupported_flags()) {
        return Err(reject("replay requires supported volume flags; dirty state is permitted for recovery"));
    }
    plan_reader(|| Ok(Image(File::open(path)?)), boot)
}

/// Copy the complete $LogFile stream into a private, unlinked spool. Reading
/// in bounded windows means a large native log needs no matching heap buffer.
pub(crate) fn read_log_stream<R: ReadAt>(volume: &mut Volume<R>) -> io::Result<memmap2::MmapMut> {
    let zero = checker::consistency::mft_image(volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let log_image = checked_family_image(volume, &mft, system_record::LOG)?;
    let log_record = MftRecord::from_decoded(&log_image)?;
    let data = log_record.stream(ATTR_DATA, &[])?;
    let size = data.data_size()?;
    if size < MINIMUM_REPLAY_LOG_BYTES {
        return Err(reject("invalid log size for replay"));
    }
    let spool = checker::consistency::scratch_file()?;
    spool.set_len(size)?;
    // SAFETY: the spool is private and unlinked; no other mapping or writer exists.
    let mut log = unsafe { memmap2::MmapMut::map_mut(&spool)? };
    for at in (0..size).step_by(IMAGE_COPY_BUFFER_BYTES) {
        let end = (at + IMAGE_COPY_BUFFER_BYTES as u64).min(size);
        volume.read_attribute(data, at, &mut log[at as usize..end as usize])?;
    }
    Ok(log)
}

/// Save what is needed to reproduce a refused recovery offline: the boot
/// sector, the complete $LogFile and the refusal text. Reads only the source.
pub fn capture_refused_log(source: &Path, directory: &Path, reason: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(directory)?;
    let mut boot_bytes = [0; NTFS_SECTOR_BYTES];
    let mut image = Image(crate::linux::open_image(source)?);
    image.read_exact_at(0, &mut boot_bytes)?;
    let boot = ntfs_rs::boot::BootSector::parse(&boot_bytes)?;
    std::fs::write(directory.join("boot.bin"), boot_bytes)?;
    std::fs::write(directory.join("reason.txt"), format!("{reason}\n"))?;
    let mut volume = Volume::new(image, boot)?;
    let log = read_log_stream(&mut volume)?;
    std::fs::write(directory.join("logfile.bin"), &log[..])?;
    Ok(())
}

// Recovery and write admission must inspect the same projected bytes. Reuse
// the ordinary replay planner rather than copying an entire volume to scratch.
fn plan_reader<R: ReadAt>(
    reader: impl Fn() -> io::Result<R>,
    boot: ntfs_rs::boot::BootSector,
) -> io::Result<ReplayPlan> {
    let mut volume = Volume::new(reader()?, boot)?;
    // Before replay a torn root folder leaves hibernation unknown; the check
    // of the replayed view below decides then.
    if let Ok(status) = checker::inspect_recovery(reader()?, boot) {
        if status.hibernation != ntfs_rs::hibernation::HibernationState::Unknown
            && write_gate(status.hibernation, false) != HibernationWriteGate::Clear
        {
            return Err(reject("hibernation blocks replay writes"));
        }
    }
    let mut log = read_log_stream(&mut volume).map_err(stage("locating $LogFile"))?;
    let history: History = log::discover(&mut log, boot.bytes_per_sector).map_err(stage("reading the log history"))?;
    let mut planned = replay::plan(volume, reader()?, &history).map_err(stage("planning redo and undo"))?;
    planned.patches.build_index()?;
    let mut view = PlannedImage { image: reader()?, patches: &planned.patches };
    // A torn $Volume record must be restored by a checked logged image;
    // never infer a clean state from a failed parse or from the mirror alone.
    let mut recovered = Volume::new(&mut view, boot)?;
    let mapping = checker::consistency::mft_image(&mut recovered)?;
    let info = planned_volume_info(&mut recovered, &MftRecord::from_decoded(&mapping)?)?;
    if info.has_unsupported_flags() {
        return Err(reject("unsupported recovered volume flags"));
    }
    drop(recovered);
    let status = checker::inspect_recovery(view, boot)?;
    if write_gate(status.hibernation, false) != HibernationWriteGate::Clear {
        return Err(reject("hibernation blocks replay writes"));
    }
    Ok(planned)
}

pub(crate) fn flush(file: &mut File, count: &mut usize, stop_after: Option<usize>) -> io::Result<()> {
    file.sync_all()?;
    *count += 1;
    if stop_after == Some(*count) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            format!("injected stop after durable boundary {}; output remains dirty", count),
        ));
    }
    Ok(())
}

/// Validate the complete executable plan without creating or changing a file.
pub fn describe_plan(source: &Path) -> io::Result<()> {
    let planned = plan(source)?;
    println!(
        "replay_supported=1\nmetadata_patches={}\npublication_patches={}\ncompensation_patches={}\ntail_pages={}\ntransaction_instances={}\ncompensation_records={}\nwrite_mount_ready=0",
        planned.patches.len(),
        planned.publication.len(),
        planned.preparation.len(),
        planned.tail_pages,
        planned.transaction_instances,
        planned.compensation_records
    );
    for patch in planned.patches.iter() {
        let patch = patch?;
        println!(
            "action={} physical_offset={} bytes={}",
            if patch.undo { "undo" } else { "redo" },
            patch.physical,
            patch.after.len()
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/recovery/usn.rs"]
mod usn_history_tests;

/// Optional offline maintenance. Defaults preserve bad-cluster declarations
/// and unused descriptors. Existing C/Python APIs keep these defaults.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RepairOptions {
    pub rescan_bad_clusters: bool,
    pub cleanup_security: bool,
    /// Discard a losing ordinary data stream in full. The default clones its disputed clusters.
    pub discard_crosslinked_data: bool,
    pub index_audit: checker::consistency::AuditOptions,
}

/// Validate a stable mounted snapshot without granting write authority.
pub(crate) fn preflight_frozen_repairs(
    source: &Path,
    index_audit: checker::consistency::AuditOptions,
    budget: checker::ScanBudget,
) -> io::Result<WriteViewStats> {
    structural_repair_plan(
        source,
        &mut |_| {},
        PlanInputs {
            frozen_preflight: true,
            options: RepairOptions { index_audit, ..Default::default() },
            budget: Some(budget),
            ..Default::default()
        },
    )
    .map(|plan| plan.write_view_stats())
}

/// Optional inputs of a structural repair plan; defaults describe a plain copy repair.
#[derive(Default)]
pub(crate) struct PlanInputs<'a> {
    pub(crate) bad: Option<&'a File>,
    pub(crate) frozen_preflight: bool,
    /// In-place verification reads the completed metadata while the original flag guards are still on disk.
    pub(crate) mount_work_applied: bool,
    pub(crate) options: RepairOptions,
    pub(crate) recovery_created: Option<u64>,
    pub(crate) budget: Option<checker::ScanBudget>,
    pub(crate) unresolved: Option<&'a File>,
    /// Only native spot repair may publish over pending native-log requests;
    /// it acknowledges them after this plan.
    pub(crate) native_log_authorized: bool,
}

// Bootstrap, records, families, allocation, indexes, families, security,
// system metadata, candidate audit, final audit and journal settlement.
const PLAN_PROGRESS_BOUNDS: &[u32] = &[0, 5, 20, 28, 38, 54, 60, 65, 70, 82, 94, 100];

fn structural_repair_plan(
    source: &Path,
    progress: &mut dyn FnMut(RepairProgress),
    inputs: PlanInputs<'_>,
) -> io::Result<RepairPlan> {
    let PlanInputs {
        bad,
        frozen_preflight,
        mount_work_applied,
        mut options,
        recovery_created,
        budget,
        unresolved,
        native_log_authorized,
    } = inputs;
    let mut progress = crate::progress_display::ProgressStages::new(progress, PLAN_PROGRESS_BOUNDS);
    progress.report(RepairProgress::new(Phase::Planning, 0, 0));
    let (boot, initial) = bootstrap_repairs(source).map_err(stage("bootstrapping structural repair"))?;
    // Only this primary plan receives the auxiliary allowance. Nested staging
    // plans remain file backed, so concurrent plans cannot multiply the budget.
    let mut patches = RepairPlan::with_scan_budget(image_length(&crate::linux::open_image(source)?)?, budget)?;
    if let Some(created) = recovery_created {
        patches.recovery_created = created;
    }

    for patch in initial {
        patches.push(patch)?;
    }
    // Pending journal transactions come first: every repair phase below then
    // works on the replayed volume, as it would after a mount by Windows.
    let mut replayed = RepairPlan::new(patches.length)?;
    {
        let projected = || -> io::Result<_> { Ok(PlannedImage::open(source, &patches)?) };
        let pending = checker::inspect_recovery(projected()?, boot)
            .is_ok_and(|recovery| recovery.log == ntfs_rs::logfile::LogState::ReplayRequired);
        if pending && !frozen_preflight {
            progress.report(RepairProgress::new(Phase::Replay, 0, 0));
            let replay = plan_reader(projected, boot).map_err(stage("replaying the journal before repair"))?;
            for patch in replay.preparation.iter().chain(replay.patches.iter()).chain(replay.publication.iter()) {
                replayed.push(patch?)?;
            }
        }
    }
    compose_plan(&mut patches, replayed)?;
    let mut resident_bitmap = RepairPlan::new(patches.length)?;
    {
        let mut volume = PlannedImage::volume(source, &patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        family::mft_resident_bitmap_repairs(&mut volume, &mft, false, |patch| resident_bitmap.push(patch))?;
    }
    compose_plan(&mut patches, resident_bitmap)?;
    progress.next();
    record_repairs(source, boot, &mut patches, &mut progress.callback()).map_err(stage("repairing MFT records"))?;
    dead_base_extension_repairs(source, boot, &mut patches)
        .map_err(stage("freeing empty extensions of absent bases"))?;
    reserved::ensure_bitmap(source, boot, &mut patches).map_err(stage("repairing the volume bitmap stream"))?;
    progress.next();
    family_repairs(source, boot, &mut patches, &mut progress.callback(), false)
        .map_err(stage("repairing attribute families before directory repair"))?;
    reserved::canonical_streams(source, boot, &mut patches).map_err(stage("repairing reserved metadata streams"))?;
    let mount_work = {
        let mut volume = PlannedImage::volume(source, &patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        planned_volume_info(&mut volume, &MftRecord::from_decoded(&zero)?)?.flags & MOUNT_REPAIR_FLAGS
    };
    if mount_work != 0 {
        options.index_audit.index_check = checker::consistency::IndexCheck::Full;
        options.index_audit.skip_directory_cycles = false;
    }
    let nt4_mount = mount_work & VOLUME_MOUNTED_ON_NT4 != 0 && !mount_work_applied;
    usn_deletion(source, boot, &mut patches).map_err(stage("processing change journal deletion"))?;
    progress.next();
    progress.report(RepairProgress::new(Phase::Allocation, 0, 0));
    let no_bad = checker::consistency::scratch_file()?;
    badclus_repairs(source, boot, &mut patches, bad.unwrap_or(&no_bad), options.rescan_bad_clusters)
        .map_err(stage("repairing bad-cluster metadata"))?;
    let mut truncated = checker::consistency::DiskInventory::new();
    let discarded = options.discard_crosslinked_data.then_some(&mut truncated);
    crosslink_repairs(source, boot, &mut patches, unresolved, discarded, &mut progress.callback())
        .map_err(stage("repairing cluster ownership"))?;
    reserved::restart_copies(source, boot, &mut patches).map_err(stage("repairing journal restart copies"))?;
    progress.next();
    progress.report(RepairProgress::new(Phase::Directories, 0, 0));
    metadata::optional_attribute_repairs(source, boot, &mut patches)
        .map_err(stage("repairing optional and unrecognized attributes"))?;
    metadata::system_table_repairs(source, boot, &mut patches).map_err(stage("repairing system tables"))?;
    let mut changed_names = checker::consistency::scratch_file()?;
    metadata::namespace_repairs(source, boot, &mut patches, &mut changed_names)
        .map_err(stage("repairing namespace links"))?;
    metadata::file_repairs(source, boot, &mut patches)
        .map_err(stage("repairing file metadata before directory repair"))?;
    directory_repairs_with_options(
        source,
        boot,
        &mut patches,
        options.index_audit,
        changed_names,
        &mut progress.callback(),
    )
    .map_err(stage("repairing directory indexes"))?;
    if options.discard_crosslinked_data {
        models::summaries::refresh_truncated_streams(source, boot, &mut patches, truncated.finish()?)?;
    }
    // Index rebuilding can move attributes between physical members. Restore
    // list membership before resolving families for their final link counts.
    progress.next();
    family_repairs(source, boot, &mut patches, &mut progress.callback(), true)
        .map_err(stage("repairing attribute families after directory repair"))?;
    metadata::file_repairs(source, boot, &mut patches)
        .map_err(stage("repairing file metadata after directory repair"))?;
    progress.next();
    progress.report(RepairProgress::new(Phase::Security, 0, 0));
    security_repairs(source, boot, &mut patches).map_err(stage("repairing security metadata"))?;
    if options.cleanup_security {
        metadata::security_cleanup(source, boot, &mut patches).map_err(stage("compacting security metadata"))?;
    }
    progress.next();
    progress.report(RepairProgress::new(Phase::MetadataIndexes, 0, 0));
    metadata::reparse_repairs(source, boot, &mut patches).map_err(stage("repairing reparse metadata"))?;
    semantic::object_id_repairs(source, boot, &mut patches, options.index_audit.index_check)
        .map_err(stage("repairing object-ID metadata"))?;
    quota_repairs(source, boot, &mut patches, nt4_mount).map_err(stage("repairing quota metadata"))?;
    usn_repairs(source, boot, &mut patches, nt4_mount).map_err(stage("repairing change journal metadata"))?;
    // Allocation may grow the MFT during earlier phases. Clear only bits
    // beyond its final checked physical mapping, retaining every real slot.
    let mut padding = RepairPlan::new(patches.length)?;
    {
        let mut volume = PlannedImage::volume(source, &patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        family::mft_bitmap_padding_repairs(&mut volume, &mft, |patch| padding.push(patch))?;
    }
    compose_plan(&mut patches, padding)?;
    progress.next();
    progress.report(RepairProgress::new(Phase::Audit, 0, 0));
    let reader = || -> io::Result<_> { Ok(PlannedImage::open(source, &patches)?) };
    let mut volume = Volume::new(reader()?, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let info = planned_volume_info(&mut volume, &mft)?;
    if info.has_unsupported_flags()
        || (info.major_version, info.minor_version) != ntfs_rs::volume_info::SUPPORTED_NTFS_VERSION
    {
        return Err(reject(
            "structural repair requires NTFS 3.1 with supported volume flags; dirty state is permitted for recovery",
        ));
    }
    drop(volume);
    let mut recovery = checker::inspect_recovery(reader()?, boot)?;
    let mut clean_checkpoint_complete = false;
    if recovery.log == ntfs_rs::logfile::LogState::CleanShutdown {
        // Retained clean history is safe for structural writes only after the
        // validated replay plan needs no metadata or compensation writes.
        let checkpoint = plan_reader(reader, boot)?;
        if !checkpoint.preparation.is_empty() || !checkpoint.patches.is_empty() {
            return Err(reject("clean journal checkpoint requires metadata recovery"));
        }
        for patch in checkpoint.publication.iter() {
            patches.compose(patch?)?;
        }
        let projected = || Ok(PlannedImage::open(source, &patches)?);
        let remaining = plan_reader(projected, boot)?;
        clean_checkpoint_complete =
            remaining.preparation.is_empty() && remaining.patches.is_empty() && remaining.publication.is_empty();
        recovery = checker::inspect_recovery(projected()?, boot)?;
    }
    let reader = || -> io::Result<_> { Ok(PlannedImage::open(source, &patches)?) };
    let log_complete = matches!(
        recovery.log,
        ntfs_rs::logfile::LogState::Uninitialized
            | ntfs_rs::logfile::LogState::NoActiveClients
            | ntfs_rs::logfile::LogState::CheckedVolume
    ) || clean_checkpoint_complete
        || (recovery.log == ntfs_rs::logfile::LogState::ReplayRequired
            && (frozen_preflight
                || plan_reader(reader, boot)
                    .is_ok_and(|p| p.preparation.is_empty() && p.patches.is_empty() && p.publication.is_empty())));
    if !log_complete || write_gate(recovery.hibernation, false) != HibernationWriteGate::Clear {
        return Err(reject("allocation repair requires an inactive journal and no hibernation"));
    }
    let mut volume = Volume::new(reader()?, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let mut candidates = checker::consistency::DiskInventory::new();
    let audit = checker::consistency::audit_reader_with_progress(
        reader()?,
        boot,
        |offset, before, after| {
            candidates.push([offset, u64::from(before), u64::from(after), 0])?;
            Ok(())
        },
        |_| Ok(()),
        options.index_audit,
        patches.index_cache_bytes,
        &mut progress.callback(),
    )?;
    if !audit.complete
        || audit.errors
            != audit
                .findings
                .iter()
                .filter(|f| {
                    f.is_error
                        && matches!(
                            f.code.as_str(),
                            "cluster-marked-free" | "cluster-marked-free-count" | "unreferenced-clusters"
                        )
                })
                .count() as u64
    {
        return Err(reject("audit has unsupported layouts or errors beyond allocation/mirror repair; run --audit"));
    }
    let allocation_image = checked_family_image(&mut volume, &mft, 6)?;
    let record = MftRecord::from_decoded(&allocation_image)?;
    let allocation = record.stream(ATTR_DATA, &[])?;
    drop(volume);
    let mut candidates = std::io::BufReader::new(candidates.finish()?);
    let mut pending: Option<Patch> = None;
    while let Some([offset, before, after, _]) = checker::consistency::inventory_next(&mut candidates)? {
        plan_nonresident_overwrite(allocation, boot, offset, 1, |span| {
            if pending
                .as_ref()
                .is_some_and(|p| p.physical + p.after.len() as u64 != span.physical_offset || p.after.len() == 65536)
            {
                patches.compose(pending.take().unwrap()).map_err(|_| ntfs_rs::Error::Io)?;
            }
            let p = pending.get_or_insert_with(|| Patch::new(span.physical_offset, Vec::new(), Vec::new()));
            p.before.push(before as u8);
            p.after.push(after as u8);
            Ok(())
        })?;
    }
    if let Some(patch) = pending {
        patches.compose(patch)?;
    }
    // Index keys must describe the post-replay, repaired stream. Refresh after
    // the allocation corrections and audit the resulting candidate before publication.
    models::summaries::refresh_index_summaries(source, boot, &mut patches, &audit)
        .map_err(stage("refreshing cached directory entry metadata"))?;
    let proposed = PlannedImage::open(source, &patches)?;
    progress.next();
    let final_audit = checker::consistency::audit_reader_with_progress(
        proposed,
        boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        options.index_audit,
        patches.index_cache_bytes,
        &mut progress.callback(),
    )?;
    if !final_audit.passed()
        || final_audit.findings.iter().any(|finding| finding.code == checker::consistency::STALE_DIRECTORY_ENTRY)
    {
        return Err(reject("proposed structural repair does not pass the selected checking mode"));
    }
    if mount_work != 0 && !mount_work_applied {
        for patch in completion::volume_flag_patches(source, &patches, boot, flags_after_mount_repair)? {
            patches.compose(patch)?;
        }
    }
    // Preflight only assesses feasibility; the offline repair settles the log.
    progress.next();
    if native_log_authorized || frozen_preflight {
        progress.report(RepairProgress::new(Phase::Complete, 0, 0));
        return Ok(patches);
    }
    let patches = settle_native_log(source, boot, patches, false, &mut progress.callback())?;
    progress.report(RepairProgress::new(Phase::Complete, 0, 0));
    Ok(patches)
}

/// Confirm that recovery has no pending preparation, redo or publication writes.
pub fn replay_is_empty(source: &Path) -> io::Result<bool> {
    let plan = plan(source)?;
    Ok(plan.preparation.is_empty() && plan.patches.is_empty() && plan.publication.is_empty())
}

/// Confirm that replay would change no metadata; it may still publish a checkpoint.
pub(crate) fn replay_changes_nothing(source: &Path) -> io::Result<bool> {
    let plan = plan(source)?;
    Ok(plan.preparation.is_empty() && plan.patches.is_empty())
}

/// Print exact physical edits without creating or writing an image.
pub fn describe_repair(source: &Path, options: RepairOptions) -> io::Result<()> {
    describe_repair_with_progress(source, options, &mut |_| {})
}

/// Describe the plan while forwarding the same phase reports as full repair.
pub fn describe_repair_with_progress(
    source: &Path,
    options: RepairOptions,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    let plan = structural_repair_plan(source, progress, PlanInputs { options, ..Default::default() })?;
    let bytes = plan.iter().try_fold(0_u64, |sum, p| -> io::Result<u64> {
        sum.checked_add(p?.after.len() as u64).ok_or_else(|| reject("repair size overflow"))
    })?;
    progress(RepairProgress::new(Phase::Complete, 0, 0));
    println!("repair_supported=1 ranges={} bytes={bytes}", plan.len());
    for patch in plan.iter() {
        let patch = patch?;
        println!(
            "physical={} length={} set_bits={} cleared_bits={}",
            patch.physical,
            patch.after.len(),
            patch.before.iter().zip(&patch.after).map(|(a, b)| (b & !a).count_ones()).sum::<u32>(),
            patch.before.iter().zip(&patch.after).map(|(a, b)| (a & !b).count_ones()).sum::<u32>()
        );
    }
    Ok(())
}

/// Repair validated redundant metadata and allocation in a new offline image.
/// Publication is separate from repair: interrupted work keeps the explicit
/// .repair-incomplete suffix. Only an audited, synced result gets the final name.
pub fn repair_to(
    source: &Path,
    destination: &Path,
    stop_after: Option<usize>,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<()> {
    repair_to_with_maintenance(source, destination, stop_after, progress, None, options)
}

/// Private, synced copy of an offline image under destination plus suffix.
/// The source was opened by the caller, so changes since then are detected.
struct StagedCopy {
    output: File,
    temporary: std::path::PathBuf,
}

impl StagedCopy {
    fn create(
        input: &mut File,
        original: &std::fs::Metadata,
        destination: &Path,
        suffix: &str,
        progress: &mut dyn FnMut(RepairProgress),
    ) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::symlink_metadata(destination) {
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut temporary = destination.as_os_str().to_owned();
        temporary.push(suffix);
        let temporary = std::path::PathBuf::from(temporary);
        let mut output =
            OpenOptions::new().create_new(true).read(true).write(true).mode(PRIVATE_FILE_MODE).open(&temporary)?;
        let copied = copy_image(input, &mut output, original.len().div_ceil(NTFS_SECTOR_BYTES as u64), progress)?;
        if copied != original.len() || input.metadata()?.modified()? != original.modified()? {
            return Err(reject("source changed during copy"));
        }
        output.sync_all()?;
        crate::linux::open_parent_directory(destination)?.sync_all()?;
        Ok(Self { output, temporary })
    }
}

/// Publish a validated staged copy; hard_link never replaces a racing destination.
fn publish_staged(output: &File, temporary: &Path, destination: &Path) -> io::Result<()> {
    output.sync_all()?;
    let parent = crate::linux::open_parent_directory(destination)?;
    std::fs::hard_link(temporary, destination)?;
    parent.sync_all()?;
    std::fs::remove_file(temporary)?;
    parent.sync_all()
}

// Image-copy callers retain source-stability checks and durable publication.
fn copy_image(
    input: &mut File,
    output: &mut File,
    total: u64,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<u64> {
    let mut copied = 0_u64;
    let mut buffer = vec![0; IMAGE_COPY_BUFFER_BYTES];
    progress(RepairProgress::new(Phase::Copy, 0, total));
    loop {
        crate::cancellation::checkpoint()?;
        let n = input.read(&mut buffer)?;
        if n == 0 {
            return Ok(copied);
        }
        output.write_all(&buffer[..n])?;
        copied += n as u64;
        progress(RepairProgress::new(Phase::Copy, copied.div_ceil(NTFS_SECTOR_BYTES as u64), total));
    }
}

fn repair_to_with_maintenance(
    source: &Path,
    destination: &Path,
    stop_after: Option<usize>,
    progress: &mut dyn FnMut(RepairProgress),
    bad: Option<&File>,
    options: RepairOptions,
) -> io::Result<()> {
    let mut input = crate::linux::open_image(source)?;
    let original = input.metadata()?;
    if !original.is_file() {
        return Err(reject("source must be an offline regular image file"));
    }
    // Replay the supported native/Slate history on the private copy before
    // deriving structural repairs. Never discard an unrecognized journal.
    let replay = checker::probe(source)
        .ok()
        .and_then(|p| checker::inspect_recovery(Image::open(source).ok()?, p.boot).ok())
        .is_some_and(|r| r.log == ntfs_rs::logfile::LogState::ReplayRequired);
    let replay_plan = if replay { Some(plan(source)?) } else { None };
    let planned = if replay {
        None
    } else {
        Some(structural_repair_plan(source, progress, PlanInputs { bad, options, ..Default::default() })?)
    };
    if stop_after.is_some_and(|n| n == 0 || planned.as_ref().is_some_and(|p| n > p.len() + 1)) {
        return Err(reject("test flush boundary is outside this repair plan"));
    }
    let StagedCopy { mut output, temporary, .. } =
        StagedCopy::create(&mut input, &original, destination, ".repair-incomplete", progress)?;
    let temporary = temporary.as_path();
    let mut flushes = 0;
    flush(&mut output, &mut flushes, stop_after)?;
    if let Some(replay_plan) = replay_plan {
        progress(RepairProgress::new(Phase::Replay, 0, 0));
        if !plan(temporary)?.matches(&replay_plan)? {
            return Err(reject("copied journal changed"));
        }
        recover_created_copy(temporary, &mut output, &mut flushes, stop_after)?;
    }
    // Recovery directories use the pre-copy plan's creation time, so the
    // independently checked copy must still match every planned physical byte.
    let actual = structural_repair_plan(
        temporary,
        progress,
        PlanInputs {
            bad,
            options,
            recovery_created: planned.as_ref().map(|plan| plan.recovery_created),
            ..Default::default()
        },
    )?;
    if let Some(expected) = planned {
        if !expected.matches(&actual)? {
            return Err(reject("copied image does not match the repair plan"));
        }
    }
    let planned = actual;
    let total = planned.iter().try_fold(0_u64, |total, patch| -> io::Result<u64> {
        let p = patch?;
        total.checked_add(sector_work(p.physical, p.after.len())).ok_or_else(|| reject("repair work overflow"))
    })?;
    let mut done = 0;
    progress(RepairProgress::new(Phase::Repair, 0, total));
    for patch in planned.iter() {
        crate::cancellation::checkpoint()?;
        let patch = patch?;
        patch.apply_to(&output, "allocation preimage changed")?;
        flush(&mut output, &mut flushes, stop_after)?;
        done += sector_work(patch.physical, patch.after.len());
        progress(RepairProgress::new(Phase::Repair, done, total));
    }
    progress(RepairProgress::new(Phase::Verification, 0, 0));
    if !structural_repair_plan(temporary, progress, PlanInputs { options, ..Default::default() })?.is_empty() {
        return Err(reject("post-repair allocation audit failed"));
    }
    progress(RepairProgress::new(Phase::Publication, 0, 0));
    publish_staged(&output, temporary, destination)?;
    progress(RepairProgress::new(Phase::Complete, total, total));
    Ok(())
}

// CRC-64/ECMA protects the external repair journal against torn/truncated
// storage. This is not an NTFS attribute or a change to the NTFS log format.
fn repair_checksum(mut crc: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        crc ^= u64::from(byte) << 56;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc >> 63 != 0 { 0x42f0e1eba9ea3693 } else { 0 };
        }
    }
    crc
}

const CHECKSUM_BUFFER_BYTES: usize = 65536;

fn stream_checksum(reader: &mut impl Read, limit: Option<u64>) -> io::Result<u64> {
    let mut crc = 0_u64;
    let mut remaining = limit;
    let mut buffer = [0_u8; CHECKSUM_BUFFER_BYTES];
    loop {
        let want = remaining.map_or(buffer.len(), |left| left.min(buffer.len() as u64) as usize);
        if want == 0 {
            return Ok(crc);
        }
        let count = reader.read(&mut buffer[..want])?;
        if count == 0 {
            if remaining.is_some() {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            return Ok(crc);
        }
        crc = repair_checksum(crc, &buffer[..count]);
        if let Some(left) = remaining.as_mut() {
            *left -= count as u64;
        }
    }
}

fn recovery_file_checksum(file: &File) -> io::Result<u64> {
    let mut handle = file.try_clone()?;
    handle.seek(SeekFrom::Start(0))?;
    stream_checksum(&mut handle, None)
}

use recovery_file_checksum as file_checksum;

fn aligned_sector_buffer(capacity: usize, alignment: usize) -> (Vec<u8>, usize) {
    let backing = vec![0_u8; capacity + alignment - 1];
    let offset = backing.as_ptr().align_offset(alignment);
    (backing, offset)
}

fn unique_nonce() -> io::Result<u128> {
    Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_nanos())
}

fn compose_plan(target: &mut RepairPlan, staged: RepairPlan) -> io::Result<()> {
    for patch in staged.iter() {
        target.compose(patch?)?;
    }
    Ok(())
}

fn sector_work(physical: u64, length: usize) -> u64 {
    (physical % NTFS_SECTOR_BYTES as u64 + length as u64).div_ceil(NTFS_SECTOR_BYTES as u64)
}

fn open_nofollow_read(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)
}

fn stage_cluster_fill<R: ReadAt>(
    volume: &mut Volume<R>,
    lcn: u64,
    allocated: u64,
    extra: &mut RepairPlan,
    mut fill: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    let base = lcn * u64::from(volume.boot.cluster_bytes);
    let mut offset = 0;
    while offset < allocated {
        let count = (allocated - offset).min(CHECKSUM_BUFFER_BYTES as u64) as usize;
        let mut after = vec![0; count];
        fill(offset, &mut after)?;
        let physical = base + offset;
        let mut before = vec![0; count];
        volume.read_physical(physical, &mut before)?;
        extra.push(Patch::new(physical, before, after))?;
        offset += count as u64;
    }
    Ok(())
}

pub use completion::{replay_in_place, validate_replay, CompletionMode};
pub use widths::WidthRepairTarget;

/// Never opens source for writing and never overwrites an existing output.
/// stop_after is a test-only fault-injection hook after each durable boundary.
pub fn replay_to(source: &Path, destination: &Path, stop_after: Option<usize>) -> io::Result<()> {
    let mut input = crate::linux::open_image(source)?;
    if !input.metadata()?.is_file() {
        return Err(reject("source must be an offline regular image file"));
    }
    let planned = plan(source)?; // Refuse unsupported inputs before output creation.
    let boundaries = planned
        .preparation
        .iter()
        .chain(planned.patches.iter())
        .chain(planned.publication.iter())
        .try_fold(0_usize, |count, patch| -> io::Result<usize> { Ok(count + usize::from(!patch?.continuation)) })?;
    if stop_after.is_some_and(|n| n == 0 || n > 1 + boundaries) {
        return Err(reject("test flush boundary is outside this replay plan"));
    }
    let mut output = OpenOptions::new().create_new(true).read(true).write(true).open(destination)?;
    io::copy(&mut input, &mut output)?;
    // Make the new directory entry durable before changing the copied image.
    output.sync_all()?;
    crate::linux::open_parent_directory(destination)?.sync_all()?;
    let mut flushes = 0;
    flush(&mut output, &mut flushes, stop_after)?;
    // Re-plan the actual copy, rejecting changed source contents or targets.
    if !plan(destination)?.matches(&planned)? {
        return Err(reject("image changed during copy"));
    }
    recover_created_copy(destination, &mut output, &mut flushes, stop_after)
}

/// Internal adapter for an output created exclusively by this process. Never
/// expose this as a device/in-place repair API without exclusive ownership.
pub(crate) fn recover_created_copy(
    destination: &Path,
    output: &mut File,
    flushes: &mut usize,
    stop_after: Option<usize>,
) -> io::Result<()> {
    let planned = plan(destination)?;
    let mut redo = 0;
    let mut undo = 0;
    let mut pending: Vec<Patch> = Vec::new();
    for patch in planned.preparation.iter().chain(planned.patches.iter()).chain(planned.publication.iter()) {
        let patch = patch?;
        patch.apply_to(output, "physical preimage changed")?;
        let continuation = patch.continuation;
        pending.push(patch);
        if continuation {
            continue;
        }
        flush(output, flushes, stop_after)?;
        for written in pending.drain(..) {
            let mut observed = vec![0; written.after.len()];
            std::os::unix::fs::FileExt::read_exact_at(&*output, &mut observed, written.physical)?;
            if observed != written.after {
                return Err(reject("durable replay readback differs"));
            }
        }
    }
    if !pending.is_empty() {
        return Err(reject("unterminated metadata transfer"));
    }
    for patch in planned.patches.iter() {
        let patch = patch?;
        if patch.undo {
            undo += 1;
        } else {
            redo += 1;
        }
    }
    let verified = plan(destination)?;
    if !verified.preparation.is_empty() || !verified.patches.is_empty() || !verified.publication.is_empty() {
        return Err(reject("checkpoint publication did not converge"));
    }
    let dirty = u8::from(checker::probe(destination)?.info.is_dirty());
    println!("redo_records={redo}\nundo_records={undo}\ndurable_boundaries={flushes}\ndirty={dirty}\ncheckpoint_published=1\nwrite_mount_ready=0");
    Ok(())
}

#[cfg(test)]
mod mirror_reconstruction_checks {
    include!("../tests/recovery/coordinator_mirror_reconstruction_checks.rs");
}

#[cfg(test)]
mod semantic_view_checks {
    include!("../tests/recovery/coordinator_semantic_view_checks.rs");
}

#[cfg(test)]
mod mft_list_growth_checks {
    include!("../tests/recovery/coordinator_mft_list_growth_checks.rs");
}

#[cfg(test)]
mod split_mft_growth_checks {
    include!("../tests/recovery/coordinator_split_mft_growth_checks.rs");
}

#[cfg(test)]
mod unrecoverable_evidence_checks {
    include!("../tests/recovery/coordinator_unrecoverable_evidence_checks.rs");
}

#[cfg(test)]
#[path = "../tests/checker/surface_scan.rs"]
mod surface_scan_tests;

pub use log_resize::{resize_to as resize_log_to, LogResizeRequest};

#[cfg(test)]
#[path = "../tests/checker/log_resize_journal.rs"]
mod log_resize_journal_tests;

#[cfg(test)]
#[path = "../tests/checker/in_place_recovery.rs"]
mod in_place_recovery_tests;

#[cfg(test)]
#[path = "../tests/checker/file_recovery.rs"]
mod file_recovery_tests;

#[cfg(test)]
#[path = "../tests/checker/index_repair_journal.rs"]
mod index_repair_journal_tests;

#[cfg(test)]
#[path = "../tests/checker/cycle_skip.rs"]
mod cycle_skip_tests;

#[cfg(test)]
include!("../tests/recovery/coordinator_support.rs");

#[cfg(test)]
#[path = "../tests/checker/bad_cluster_reassessment.rs"]
mod bad_cluster_reassessment_tests;

#[cfg(test)]
#[path = "../tests/checker/critical_file_recovery.rs"]
mod critical_file_recovery_tests;

#[cfg(test)]
#[path = "../tests/checker/encoded_file_recovery.rs"]
mod encoded_file_recovery_tests;
