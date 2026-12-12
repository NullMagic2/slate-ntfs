//! Module: recovery_io::spot_repair
//! Purpose: Windows-style spot repair of the native $Repair:$Corrupt log.
//! Created: 2026-11-28
//! Architecture: Child of recovery_io so handlers stage edits through the same
//!     disk-backed RepairPlan helpers as general repair. Mirrors untfs.dll
//!     NTFS_SPOTFIX_COMMANDS::SpotFixCommandLoop: records run in log order, each
//!     verifies its own targets and fixes only them; the first failure stops the
//!     loop, leaves the remaining records pending and forces a full check
//!     (ForceFullChkdsk sets VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED).
//!     Publication rests on scoped checks of touched objects, not a volume audit.

use super::*;
use ntfs_rs::corruption::{Command, Record};
use std::collections::BTreeSet;

#[path = "spot_repair_family.rs"]
mod family;
#[path = "spot_repair_index.rs"]
mod index;
#[path = "spot_repair_namespace.rs"]
mod namespace;
#[path = "spot_repair_records.rs"]
mod records;

/// Result of one command, as untfs.dll reports it through the status bytes
/// (state[0] found, state[1] failed, state[2] not applicable).
pub(super) enum Step {
    /// Nothing to do: the target is clean, stale or not applicable.
    Clean,
    /// The corruption was found and fixed.
    Fixed,
    /// The command cannot be completed; Windows stops and forces a full check.
    Failed(&'static str),
}

/// Objects a handler changed. Scoped publication checks exactly these.
#[derive(Default)]
pub(super) struct Touched {
    /// Base record numbers whose families changed.
    pub(super) records: BTreeSet<u64>,
    /// Directories whose $I30 index changed.
    pub(super) directories: BTreeSet<u64>,
}

pub(super) struct SpotOutcome {
    pub(super) plan: RepairPlan,
    pub(super) force_full_check: bool,
}

/// Shared state for one spot-repair run.
pub(super) struct Context<'a> {
    pub(super) source: &'a Path,
    pub(super) boot: BootSector,
    pub(super) plan: RepairPlan,
    pub(super) touched: Touched,
    allocation: family::Allocation,
}

impl<'a> Context<'a> {
    /// A read view of the volume with every staged edit applied.
    pub(super) fn volume(&self) -> io::Result<Volume<PlannedImage<'_, RepairPlan>>> {
        Ok(PlannedImage::volume(self.source, &self.plan, self.boot)?)
    }

    /// An empty plan for staging one edit.
    pub(super) fn staging(&self) -> io::Result<RepairPlan> {
        RepairPlan::new(self.plan.length)
    }

    /// Compose a staged edit into this context's plan.
    pub(super) fn commit(&mut self, staged: RepairPlan) -> io::Result<()> {
        compose_plan(&mut self.plan, staged)
    }

    /// A private copy of the plan for one multi-step command: later steps read
    /// earlier ones, and nothing reaches the run unless the command adopts it.
    pub(super) fn fork(&self) -> io::Result<Self> {
        let mut plan = RepairPlan::new(self.plan.length)?;
        plan.recovery_created = self.plan.recovery_created;
        plan.index_cache_bytes = self.plan.index_cache_bytes;
        for patch in self.plan.iter() {
            plan.push(patch?)?;
        }
        Ok(Self {
            source: self.source,
            boot: self.boot,
            plan,
            touched: Touched::default(),
            allocation: std::rc::Rc::new(std::cell::RefCell::new(self.allocation.borrow().clone())),
        })
    }

    /// Publish a fork whose command fixed its targets.
    pub(super) fn adopt(&mut self, fork: Self) {
        self.plan = fork.plan;
        self.allocation = fork.allocation;
        self.touched.records.extend(fork.touched.records);
        self.touched.directories.extend(fork.touched.directories);
    }
}

/// A command that cannot be completed: Windows stops and forces a full check.
/// Raised as an io::Error so helpers can use `?`; dispatch turns it into
/// Step::Failed.
#[derive(Debug)]
struct GiveUp(&'static str);

impl std::fmt::Display for GiveUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for GiveUp {}

pub(super) fn give_up<T>(reason: &'static str) -> io::Result<T> {
    Err(io::Error::other(GiveUp(reason)))
}

fn settle(result: io::Result<Step>) -> io::Result<Step> {
    match result {
        Err(error) => match error.get_ref().and_then(|inner| inner.downcast_ref::<GiveUp>()) {
            Some(reason) => Ok(Step::Failed(reason.0)),
            None => Err(error),
        },
        step => step,
    }
}

pub(super) enum Frs {
    /// Out of range, MFT bit clear without the fix flag, free, an extension or
    /// of another sequence (FrsVerify state[2]).
    NotApplicable,
    /// Damage FrsVerify finds. Without the fix flag Windows reports it and the
    /// calling command fails; with it Windows frees or rewrites the record.
    Corrupt(&'static str),
    Live(RepairFamily),
}

/// The raw image of an allocated MFT slot, or None for a free or absent one.
pub(super) fn allocated_record<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    number: u64,
) -> io::Result<Option<Vec<u8>>> {
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    if number >= slots || !bitmap_bit(volume, mft.stream(ATTR_BITMAP, &[])?, number, slots, &mut bits)? {
        return Ok(None);
    }
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    volume.read_mft_record(mft, number, &mut raw)?;
    Ok(Some(raw))
}

pub(super) fn le16(raw: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([raw[at], raw[at + 1]])
}

/// NTFS_FRS_STRUCTURE::VerifyAndFix (18002bb60:97-170): the header checks that
/// make Windows clear IN_USE and free the record.
fn header_damage(raw: &[u8]) -> Option<&'static str> {
    use ntfs_rs::mft::record_layout;
    const MINIMUM_USA_OFFSET: u16 = 0x2a;
    const CURRENT_MINIMUM_USA: u16 = 0x30;
    const FIXUP_STRIDE: usize = 512;
    const CAPACITY_OFFSET: usize = 0x1c;
    if raw[..4] != *b"FILE" {
        return Some("record signature is damaged");
    }
    let usa = le16(raw, record_layout::USA_OFFSET);
    let count = usize::from(le16(raw, record_layout::USA_COUNT_OFFSET));
    let first = usize::from(le16(raw, record_layout::FIRST_ATTRIBUTE_OFFSET));
    let capacity = u32::from_le_bytes(raw[CAPACITY_OFFSET..CAPACITY_OFFSET + 4].try_into().unwrap()) as usize;
    if usa < MINIMUM_USA_OFFSET || usa & 1 != 0 || count != raw.len() / FIXUP_STRIDE + 1 {
        return Some("record update sequence array is damaged");
    }
    if first < usize::from(usa) + count * 2 || raw.len() < first + 4 || first % 8 != 0 {
        return Some("record first attribute offset is damaged");
    }
    if capacity != raw.len() {
        return Some("record allocated size is damaged");
    }
    if usa != record_layout::LEGACY_USA && usa < CURRENT_MINIMUM_USA {
        return Some("record header is too short");
    }
    None
}

/// NTFS_SPOTCHECKING_UTILS::FrsVerify (18007c588), the one record check every
/// handler uses: frs_structure, then without the fix flag (every command but
/// FRS) the read-only record checks (records::read_only_damage), whose
/// findings make the record Corrupt and the handler stop with "unexpected
/// corruption", as Windows runs of AllocateRecord and CrossLink on a damaged
/// record do. BadRecord passes the fix flag and repairs instead.
pub(super) fn frs_verify<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    reference: u64,
    fix: bool,
) -> io::Result<Frs> {
    let verified = frs_structure(volume, mft, reference, fix)?;
    if let (false, Frs::Live(family)) = (fix, &verified) {
        if let Some(reason) = records::read_only_damage(volume, mft, family)? {
            return Ok(Frs::Corrupt(reason));
        }
    }
    Ok(verified)
}

/// FrsVerify up to its record checks (18007c588:93-133), also the liveness
/// probe of salvage and parent lookups that Windows makes without FrsVerify.
/// Range and MFT bit (skipped with the fix flag, as the
/// FRS command passes it), then the in-use, base and sequence identity of the
/// raw header (it lies before any fixup word) decide applicability; a handler
/// treats NotApplicable as clean or stale. An unreadable record, the
/// VerifyAndFix header limits, fixups and attributes, and an assembled family
/// then decide Corrupt (a handler fails or keeps the record for the full
/// check). This is the strictest of the former copies (the records one):
/// identity is read before parsing, so a free or foreign record whose fixups
/// are damaged is not applicable rather than corrupt, and a read error is
/// corruption (HotFixFrsEntry) rather than an I/O error.
pub(super) fn frs_structure<R: ReadAt>(
    volume: &mut Volume<R>,
    mft: &MftRecord<'_>,
    reference: u64,
    fix: bool,
) -> io::Result<Frs> {
    use ntfs_rs::mft::record_layout;
    let number = reference_number(reference);
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
    if number >= slots {
        return Ok(Frs::NotApplicable);
    }
    let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    if !fix && !bitmap_bit(volume, mft.stream(ATTR_BITMAP, &[])?, number, slots, &mut cache)? {
        return Ok(Frs::NotApplicable);
    }
    let mut raw = vec![0; volume.boot.record_bytes as usize];
    if volume.read_mft_record(mft, number, &mut raw).is_err() {
        return Ok(Frs::Corrupt("record is unreadable"));
    }
    let flags = le16(&raw, record_layout::FLAGS_OFFSET);
    let sequence = le16(&raw, record_layout::SEQUENCE_OFFSET);
    if flags & record_layout::IN_USE == 0
        || raw[record_layout::BASE_REFERENCE_OFFSET..record_layout::BASE_REFERENCE_END].iter().any(|byte| *byte != 0)
        || sequence != reference_sequence(reference)
    {
        return Ok(Frs::NotApplicable);
    }
    if let Some(reason) = header_damage(&raw) {
        return Ok(Frs::Corrupt(reason));
    }
    if MftRecord::parse(&mut raw, volume.boot.bytes_per_sector).is_err() {
        return Ok(Frs::Corrupt("record fixups or attributes are damaged"));
    }
    match RepairFamily::load(volume, mft, number) {
        Ok(family) => Ok(Frs::Live(family)),
        Err(_) => Ok(Frs::Corrupt("record family is damaged")),
    }
}

/// The volume's $UpCase table, for filename collation.
pub(super) fn load_upcase<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<Vec<u8>> {
    let image = checked_family_image(volume, mft, ntfs_rs::mft::system_record::UPCASE)?;
    let mut table = vec![0; ntfs_rs::upcase::UPCASE_BYTES];
    volume.read_attribute(MftRecord::from_decoded(&image)?.stream(ATTR_DATA, &[])?, 0, &mut table)?;
    Ok(table)
}

/// Test corpora: report these physical byte ranges as unreadable.
#[cfg(test)]
pub(super) fn inject_unreadable(ranges: &[(u64, u64)]) {
    records::inject_unreadable(ranges);
}

fn run(
    source: &Path,
    boot: BootSector,
    plan: RepairPlan,
    original: &checker::NativeSpotfixStatus,
    quick: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<SpotOutcome> {
    let state = original.state.ok_or_else(|| reject("spot repair requires a retained native log"))?;
    let records = records_in_plan(source, boot, &plan)?;
    if records.len() as u64 != u64::from(state.checkpoint.pending) {
        return Err(reject("native log record count disagrees with its checkpoint; no writes made"));
    }
    let mut context = Context { source, boot, plan, touched: Touched::default(), allocation: Default::default() };
    let mut completed = 0_u32;
    let mut force_full_check = false;
    for bytes in &records {
        crate::cancellation::checkpoint()?;
        progress(RepairProgress::new(Phase::Planning, u64::from(completed), records.len() as u64));
        let record = Record::parse(bytes)?;
        if let Some(index) = record.index_request()? {
            if std::env::var_os(crate::progress_display::FILE_PROGRESS_ENV).is_some() {
                eprintln!("{}{} ", crate::progress_display::FILE_PREFIX, reference_number(index.reference));
            }
        }
        let mut command = context.fork()?;
        let step = dispatch(&mut command, record)?;
        if matches!(step, Step::Clean | Step::Fixed) {
            if family::has_pending(&command.allocation) {
                return Err(reject("successful command left unpublished MFT growth"));
            }
            context.adopt(command);
        }
        match step {
            Step::Clean | Step::Fixed => completed += 1,
            Step::Failed(reason) => {
                println!("spotfix_record={} failed={reason}", completed + 1);
                force_full_check = true;
                break;
            }
        }
    }
    // SpotFixVerify's closing NTFS_MFT_FILE::Flush; a failure there fails
    // the run as it does in Windows.
    if !force_full_check {
        if let Step::Failed(reason) = settle(family::flush_table(&mut context).map(|()| Step::Fixed))? {
            println!("spotfix_table_settle failed={reason}");
            force_full_check = true;
        }
    }
    if quick && !force_full_check {
        for bytes in &records {
            let record = Record::parse(bytes)?;
            if let Some(request) = record.allocation()? {
                records::verify_allocation(&context, &request)?;
            }
            if let Some(reference) = record.record_reference()? {
                let mut volume = context.volume()?;
                let zero = checker::consistency::mft_image(&mut volume)?;
                let mft = MftRecord::from_decoded(&zero)?;
                if !matches!(frs_verify(&mut volume, &mft, reference, false)?, Frs::Live(_)) {
                    return Err(reject("file record target is stale or unresolved; run --repair"));
                }
            }
        }
    }
    match verify_touched(&context) {
        Ok(()) => {}
        // EnsureSystemFilesInUse or a scoped recheck failed: Windows fails the
        // run and forces a full check, so nothing is published or acknowledged.
        // Damaged structures and refused states come back as InvalidData or
        // Unsupported; any other error is a genuine I/O failure.
        Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
            println!("spotfix_verify failed={error}");
            return Ok(SpotOutcome { plan: context.staging()?, force_full_check: true });
        }
        Err(error) => return Err(error),
    }
    let Context { plan, .. } = context;
    let plan = acknowledge_native_plan(source, boot, plan, original, completed)?;
    Ok(SpotOutcome { plan, force_full_check })
}

// Records are retained in ring order; acknowledgement retires them from the front.
#[cfg(test)]
fn pending_records(source: &Path, boot: BootSector) -> io::Result<Vec<Vec<u8>>> {
    let empty = RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?;
    records_in_plan(source, boot, &empty)
}

fn records_in_plan(source: &Path, boot: BootSector, plan: &RepairPlan) -> io::Result<Vec<Vec<u8>>> {
    let mut volume = PlannedImage::volume(source, plan, boot)?;
    let image = checker::consistency::mft_image(&mut volume)?;
    let mut records = Vec::new();
    checker::visit_native_spotfix_reader(&mut volume, &MftRecord::from_decoded(&image)?, |record| {
        records.push(record.bytes().to_vec());
        Ok(())
    })?;
    Ok(records)
}

fn dispatch(context: &mut Context<'_>, record: Record<'_>) -> io::Result<Step> {
    let command = record.command.ok_or_else(|| reject("unknown spot-repair command"))?;
    settle(match command {
        // ProcessInput acknowledges these verbs without changing the volume.
        Command::NoOp | Command::FullCheck | Command::ProactiveScan => Ok(Step::Clean),
        Command::BadRecord => records::bad_record(context, record),
        Command::AllocateRecord => records::allocate_record(context, record),
        Command::CrossLink => records::cross_link(context, record),
        Command::SecurityEntry => records::security_entry(context, record),
        Command::InvalidSecurityId => records::invalid_security_id(context, record),
        Command::BadClusters => records::bad_clusters(context, record),
        Command::BadFreeClusters => records::bad_free_clusters(context, record),
        Command::OrphanChildren => namespace::orphan_children(context, record),
        Command::Connect => namespace::connect(context, record),
        Command::BreakCycle => namespace::break_cycle(context, record),
        Command::IndexAttribute => index::index_attribute(context, record),
        Command::IndexSubtree => index::index_subtree(context, record),
        Command::IndexOffset => index::index_offset(context, record),
        Command::IndexEntry => index::index_entry(context, record),
        Command::IndexOrder => index::index_order(context, record),
        Command::IndexSort => index::index_sort(context, record),
        Command::IndexCycle => index::index_cycle(context, record),
    })
}

// Mirrors the scope of FrsVerify/IndexVerify after untfs flushes a command:
// only changed families and indexes are rechecked, then the system files.
fn verify_touched(context: &Context<'_>) -> io::Result<()> {
    use ntfs_rs::mft::record_layout;
    let mut volume = context.volume()?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(context.boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    // EnsureSystemFilesInUse: the fixed metadata records stay allocated. It
    // reads each record alone (records 12-15 may be $MFT's extensions).
    for number in 0..ntfs_rs::mft_growth::FIRST_USER_RECORD.min(16) {
        let mut image = vec![0; context.boot.record_bytes as usize];
        volume.read_mft_record(&mft, number, &mut image)?;
        MftRecord::parse(&mut image, context.boot.bytes_per_sector)?;
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)?
            || MftRecord::from_decoded(&image)?.flags()? & record_layout::IN_USE == 0
        {
            return Err(reject("spot repair left a system file unallocated; no writes made"));
        }
    }
    for &number in &context.touched.records {
        let image = checked_family_image(&mut volume, &mft, number)?;
        let record = MftRecord::from_decoded(&image)?;
        if record.flags()? & record_layout::IN_USE != 0 && !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            return Err(reject("spot repair left an in-use record unallocated; no writes made"));
        }
    }
    let mut scratch = vec![0; volume.directory_scratch_bytes()];
    for &number in &context.touched.directories {
        let image = checked_family_image(&mut volume, &mft, number)?;
        let record = MftRecord::from_decoded(&image)?;
        volume.audit_directory(&record, &mut scratch, true, |_| Ok(())).map_err(invalid)?;
    }
    Ok(())
}

// Spot repair acknowledges each request of a verifiable log. A full repair, or
// spot repair of an unusable log, resets the log as Windows does after /F
// (NTFS_SA::VerifyAndFix -> ClearVerifyCorruptStreams). One deviation: a clean
// volume whose log holds no requests is left unwritten.
pub(super) fn settle_native_log(
    source: &Path,
    boot: BootSector,
    patches: RepairPlan,
    acknowledge: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<RepairPlan> {
    let status = native_log_in_plan(source, boot, &patches)?;
    if status.reset || (status.state.is_none() && !status.unusable) {
        return Ok(patches);
    }
    let unusable = native_log_unusable(&status);
    let pending = status.state.is_some_and(|state| state.checkpoint.pending != 0);
    if acknowledge && !unusable {
        if !pending {
            return Ok(patches);
        }
        if status.commands.surface_requests != 0 {
            verify_native_surface(source, boot, progress)?;
        }
        let count = status.state.map_or(0, |state| state.checkpoint.pending);
        return acknowledge_native_plan(source, boot, patches, &status, count);
    }
    if !unusable && !pending && patches.is_empty() {
        return Ok(patches);
    }
    reset_native_log(source, boot, patches)
}

pub(super) fn native_log_unusable(status: &checker::NativeSpotfixStatus) -> bool {
    status.unusable || status.state.is_some_and(|state| !state.checksummed || state.invalid_checkpoints != 0)
}

// Windows NTFS_SA::ClearVerifyCorruptStreams writes this signature over the
// start of $Repair:$Verify and $Repair:$Corrupt after a full check.
fn reset_native_log(source: &Path, boot: BootSector, mut patches: RepairPlan) -> io::Result<RepairPlan> {
    use ntfs_rs::corruption::{LOG_RESET_SIGNATURE, STREAM_NAME, VERIFY_STREAM_NAME};
    let mut volume = PlannedImage::volume(source, &patches, boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let family = checker::native_spotfix_family(&mut volume, &mft)?
        .ok_or_else(|| reject("native repair-log family disappeared"))?;
    let record = MftRecord::from_decoded(&family)?;
    let mut reset = RepairPlan::new(patches.length)?;
    for name in [VERIFY_STREAM_NAME, STREAM_NAME] {
        let Some(stream) = record.local_attribute(ATTR_DATA, name)? else { continue };
        if stream.flags()? != 0 || stream.data_size()? < LOG_RESET_SIGNATURE.len() as u64 {
            return Err(reject("unsupported repair-log storage; no writes made"));
        }
        if stream.nonresident {
            stage_overwrite(&mut volume, stream, 0, LOG_RESET_SIGNATURE, &mut reset)?;
        } else {
            let number = record
                .physical_record_number()?
                .ok_or_else(|| reject("repair-log record has no stored number; no writes made"))?;
            RepairFamily::load(&mut volume, &mft, number)?.patch_resident_values(
                &mut volume,
                &mft,
                ATTR_DATA,
                name,
                &mut |value| {
                    value[..LOG_RESET_SIGNATURE.len()].copy_from_slice(LOG_RESET_SIGNATURE);
                    Ok(())
                },
                &mut reset,
            )?;
        }
    }
    drop(volume);
    compose_plan(&mut patches, reset)?;
    if !native_log_in_plan(source, boot, &patches)?.reset {
        return Err(reject("native log reset candidate failed validation"));
    }
    Ok(patches)
}

pub(super) fn native_log_in_plan(
    source: &Path,
    boot: BootSector,
    patches: &RepairPlan,
) -> io::Result<checker::NativeSpotfixStatus> {
    let mut volume = PlannedImage::volume(source, patches, boot)?;
    let image = checker::consistency::mft_image(&mut volume)?;
    checker::inspect_native_spotfix_reader(&mut volume, &MftRecord::from_decoded(&image)?)
}

// Recheck only queued physical ranges with uncached device reads. A persistent
// failure requires retained recovery evidence before any acknowledgement.
fn verify_native_surface(source: &Path, boot: BootSector, progress: &mut dyn FnMut(RepairProgress)) -> io::Result<()> {
    use ntfs_rs::mft::{record_layout, system_record};
    let mut volume = Volume::new(Image(crate::linux::open_image(source)?), boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let mut ranges = checker::consistency::DiskInventory::new();
    let mut log_volume = Volume::new(Image(crate::linux::open_image(source)?), boot)?;
    checker::visit_native_spotfix_reader(&mut log_volume, &mft, |record| {
        let Some(request) = record.surface()? else {
            return Ok(());
        };
        let end = request
            .start
            .checked_add(u64::from(request.clusters))
            .ok_or_else(|| reject("native surface range overflow"))?;
        if let Some((reference, kind, name)) = request.attribute {
            let number = reference_number(reference);
            let image = checked_family_image(&mut volume, &mft, number)?;
            let base = MftRecord::from_decoded(&image)?;
            if base.sequence_number()? != reference_sequence(reference) || base.flags()? & record_layout::IN_USE == 0 {
                return Ok(());
            }
            let Some(stream) = base.local_attribute(kind, name)? else {
                return Ok(());
            };
            if !stream.nonresident || request.start == u64::MAX {
                return Ok(());
            }
            let mut covered = 0;
            for run in ntfs_rs::runlist::DataRuns::new(stream.data_runs()?, stream.first_vcn()?) {
                let run = run?;
                let run_end = run.vcn.checked_add(run.len).ok_or_else(|| reject("native surface run overflow"))?;
                let first = request.start.max(run.vcn);
                let last = end.min(run_end);
                if first < last {
                    covered += last - first;
                    if let Some(lcn) = run.lcn {
                        let length = last - first;
                        let first =
                            lcn.checked_add(first - run.vcn).ok_or_else(|| reject("native surface LCN overflow"))?;
                        let last = first.checked_add(length).ok_or_else(|| reject("native surface LCN overflow"))?;
                        if last > clusters {
                            return Err(reject("native surface mapping exceeds the volume"));
                        }
                        ranges.push([first, last, 0, 0])?;
                    }
                }
            }
            if covered != u64::from(request.clusters) {
                return Err(reject("native surface request exceeds the current stream mapping"));
            }
        } else {
            if end > clusters {
                return Err(reject("native free-cluster request exceeds the volume"));
            }
            let image = checked_family_image(&mut volume, &mft, system_record::BITMAP)?;
            let bitmap = MftRecord::from_decoded(&image)?;
            let bitmap = bitmap.stream(ATTR_DATA, &[])?;
            let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
            for lcn in request.start..end {
                crate::cancellation::checkpoint()?;
                if !bitmap_bit(&mut volume, bitmap, lcn, clusters, &mut cache)? {
                    ranges.push([lcn, lcn + 1, 0, 0])?;
                }
            }
        }
        Ok(())
    })?;
    let mut input = crate::linux::open_image(source)?;
    let mut direct = open_block_direct(&input, false)?;
    let sector = direct.as_ref().map_or(u32::from(boot.bytes_per_sector), |(_, sector)| *sector);
    let reader = direct.as_mut().map_or(&mut input, |(file, _)| file);
    let mut ranges = ranges.finish()?;
    let mut pending: Option<(u64, u64)> = None;
    let mut scan = |first: u64, last: u64| -> io::Result<()> {
        let report = scan_surface_reader(
            reader,
            first * u64::from(boot.cluster_bytes)..last * u64::from(boot.cluster_bytes),
            sector,
            &mut |_, _| Ok(()),
            &mut |_, _| Ok(()),
            progress,
        )?;
        if report.unreadable_bytes != 0 {
            return Err(reject(
                "native surface damage requires --recover-in-place with --archive and --loss-map; log retained",
            ));
        }
        Ok(())
    };
    while let Some([first, last, ..]) = checker::consistency::inventory_next(&mut ranges)? {
        if let Some((start, end)) = pending {
            if first <= end {
                pending = Some((start, end.max(last)));
                continue;
            }
            scan(start, end)?;
        }
        pending = Some((first, last));
    }
    if let Some((first, last)) = pending {
        scan(first, last)?;
    }
    Ok(())
}

pub(super) fn native_spotfix_plan(source: &Path, progress: &mut dyn FnMut(RepairProgress)) -> io::Result<RepairPlan> {
    Ok(native_spotfix_outcome(source, progress)?.plan)
}

// Windows /spotfix: an unusable log forces a full check and stays retained; a
// verifiable log runs record by record (spot_repair). A reset or empty log needs
// nothing. Plain repair resets the log instead (settle_native_log).
pub(super) fn native_spotfix_outcome(
    source: &Path,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<SpotOutcome> {
    let probe = checker::probe(source)?;
    if probe.info.flags & MOUNT_REPAIR_FLAGS != 0 {
        return Err(reject("volume requires full structural repair before spot repair"));
    }
    let boot = probe.boot;
    let empty = RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?;
    let original = native_log_in_plan(source, boot, &empty)?;
    if original.state.is_none() && !original.reset && !original.unusable && !original.discarded {
        return Err(reject("no retained native corruption log; use an external scan queue"));
    }
    if native_log_unusable(&original) {
        return Ok(SpotOutcome { plan: empty, force_full_check: true });
    }
    if original.state.is_none_or(|state| state.checkpoint.pending == 0) {
        return Ok(SpotOutcome { plan: empty, force_full_check: false });
    }
    run(source, boot, empty, &original, false, progress)
}

// Quick repair accepts only work named by a validated transaction or corruption record.
fn quick_volume_flags(source: &Path, boot: BootSector, plan: &RepairPlan) -> io::Result<u16> {
    use ntfs_rs::volume_info::{
        SUPPORTED_NTFS_VERSION, VOLUME_IS_DIRTY, VOLUME_SPOT_FIX_REQUIRED, WRITABLE_VOLUME_FLAGS,
    };
    let mut volume = PlannedImage::volume(source, plan, boot)?;
    let image = checker::consistency::mft_image(&mut volume)?;
    let info = planned_volume_info(&mut volume, &MftRecord::from_decoded(&image)?)?;
    if (info.major_version, info.minor_version) != SUPPORTED_NTFS_VERSION
        || info.flags & !(WRITABLE_VOLUME_FLAGS | VOLUME_IS_DIRTY | VOLUME_SPOT_FIX_REQUIRED) != 0
    {
        return Err(reject("volume requires work outside quick repair; run --repair"));
    }
    Ok(info.flags)
}

fn quick_log(source: &Path, boot: BootSector, changes: &RepairPlan) -> io::Result<Option<ReplayPlan>> {
    use ntfs_rs::logfile::LogState;
    let reader = || Ok(PlannedImage::open(source, changes)?);
    let status = checker::inspect_recovery(reader()?, boot)?;
    if write_gate(status.hibernation, false) != HibernationWriteGate::Clear {
        return Err(reject("hibernation blocks quick repair"));
    }
    match status.log {
        LogState::ReplayRequired | LogState::CleanShutdown => Ok(Some(plan_reader(reader, boot)?)),
        LogState::NeedsReview => Err(reject("journal needs review; run --repair")),
        LogState::CheckedVolume | LogState::NoActiveClients | LogState::Uninitialized => Ok(None),
    }
}

pub(super) fn verify_quick_targets(source: &Path, boot: BootSector, changes: &RepairPlan) -> io::Result<()> {
    quick_volume_flags(source, boot, changes)?;
    let status = native_log_in_plan(source, boot, changes)?;
    if native_log_unusable(&status) || status.commands.records != 0 {
        return Err(reject("corruption queue did not converge; run --repair"));
    }
    if quick_log(source, boot, changes)?
        .is_some_and(|log| !log.patches.is_empty() || !log.preparation.is_empty() || !log.publication.is_empty())
    {
        return Err(reject("transaction replay did not converge; run --repair"));
    }
    Ok(())
}

pub(super) fn quick_plan(source: &Path, progress: &mut dyn FnMut(RepairProgress)) -> io::Result<RepairPlan> {
    use ntfs_rs::volume_info::{VOLUME_IS_DIRTY, VOLUME_SPOT_FIX_REQUIRED};
    progress(RepairProgress::new(Phase::Planning, 0, 0));
    let boot = checker::probe(source)?.boot;
    let mut changes = RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?;
    let flags = quick_volume_flags(source, boot, &changes)?;
    progress(RepairProgress::new(Phase::Replay, 0, 0));
    let mut logged_edits = 0;
    if let Some(log) = quick_log(source, boot, &changes)? {
        logged_edits = log.patches.len();
        for patch in log.preparation.iter().chain(log.patches.iter()).chain(log.publication.iter()) {
            changes.push(patch?)?;
        }
    }
    let projected_flags = quick_volume_flags(source, boot, &changes)?;
    if (flags ^ projected_flags) & !(VOLUME_IS_DIRTY | VOLUME_SPOT_FIX_REQUIRED) != 0 {
        return Err(reject("replay changes persistent volume settings; run --repair"));
    }
    let queue = native_log_in_plan(source, boot, &changes)?;
    if native_log_unusable(&queue) || queue.commands.full_check_requests != 0 || queue.commands.scan_requests != 0 {
        return Err(reject("corruption queue needs a full check; run --repair"));
    }
    let targets = queue.commands.metadata_requests + queue.commands.surface_requests;
    if targets == 0
        && ((flags | projected_flags) & VOLUME_SPOT_FIX_REQUIRED != 0
            || ((flags | projected_flags) & VOLUME_IS_DIRTY != 0 && logged_edits == 0))
    {
        return Err(reject("dirty volume has no recorded repair target; run --repair"));
    }
    println!("quick_repair_targets={targets} replay_metadata_edits={logged_edits}");
    if queue.commands.records != 0 {
        let outcome = run(source, boot, changes, &queue, true, progress)?;
        if outcome.force_full_check {
            return Err(reject("queued repair could not be verified; run --repair"));
        }
        changes = outcome.plan;
    }
    if !changes.is_empty() {
        progress(RepairProgress::new(Phase::Verification, 0, 0));
        verify_quick_targets(source, boot, &changes)?;
    }
    Ok(changes)
}

// Recovery and spot repair share checkpoint identity and publication ordering.
// Acknowledgement must follow every repair and precede clean-flag finalizers.
pub(super) fn acknowledge_native_plan(
    source: &Path,
    boot: BootSector,
    mut patches: RepairPlan,
    original: &checker::NativeSpotfixStatus,
    count: u32,
) -> io::Result<RepairPlan> {
    let state = original.state.ok_or_else(|| reject("native acknowledgement requires a retained checkpoint"))?;
    if !state.checksummed || state.invalid_checkpoints != 0 {
        return Err(reject("native corruption log has unverifiable checkpoints; no writes made"));
    }
    let candidate = native_log_in_plan(source, boot, &patches)?;
    if candidate.fingerprint != original.fingerprint
        || candidate.commands != original.commands
        || candidate.state.is_none_or(|candidate| {
            candidate.geometry != state.geometry
                || candidate.checkpoint != state.checkpoint
                || !candidate.checksummed
                || candidate.invalid_checkpoints != 0
        })
    {
        return Err(reject("native corruption log changed during reconstruction; no writes made"));
    }
    if count > state.checkpoint.pending {
        return Err(reject("native acknowledgement exceeds the pending requests"));
    }
    if count != 0 {
        let mut volume = PlannedImage::volume(source, &patches, boot)?;
        let mft_image = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&mft_image)?;
        let family = checker::native_spotfix_family(&mut volume, &mft)?
            .ok_or_else(|| reject("native repair-log family disappeared"))?;
        let record = MftRecord::from_decoded(&family)?;
        let data = record.stream(ATTR_DATA, ntfs_rs::corruption::STREAM_NAME)?;
        for slot in 0..state.geometry.checkpoint_slots {
            let offset = state.geometry.checkpoint_offset(slot)?;
            for span in overwrite_spans(data, boot, offset, u64::from(state.geometry.block_bytes))? {
                let end = span.physical_offset + span.length;
                for previous in patches.iter() {
                    let previous = previous?;
                    if span.physical_offset < previous.physical + previous.after.len() as u64 && previous.physical < end
                    {
                        return Err(reject("native acknowledgement overlaps reconstruction; no writes made"));
                    }
                }
            }
        }
        let mut positions = checker::consistency::scratch_file()?;
        let mut failure = None;
        let mut block = vec![0; state.geometry.block_bytes as usize];
        ntfs_rs::corruption::visit_log_positions(
            |offset, output| volume.read_attribute(data, offset, output),
            state.geometry,
            &mut block,
            &mut vec![0; ntfs_rs::corruption::MAX_LOG_RECORD_BYTES],
            |_, sequence| {
                positions.write_all(&sequence.to_le_bytes()).map_err(|error| {
                    failure = Some(error);
                    ntfs_rs::Error::Io
                })
            },
        )
        .map_err(|error| failure.unwrap_or_else(|| error.into()))?;
        drop(volume);
        positions.rewind()?;
        let mut current = state;
        let mut position = [0; std::mem::size_of::<u64>()];
        positions.read_exact(&mut position)?;
        for ordinal in 1..=count {
            let next = if current.checkpoint.pending > 1 {
                positions.read_exact(&mut position)?;
                Some(u64::from_le_bytes(position))
            } else {
                None
            };
            let (advanced, offset) = current.acknowledge_next(next, ordinal, &mut block)?;
            let mut volume = PlannedImage::volume(source, &patches, boot)?;
            let mut acknowledgement = RepairPlan::new(patches.length)?;
            stage_overwrite(&mut volume, data, offset, &block, &mut acknowledgement)?;
            drop(volume);
            compose_plan(&mut patches, acknowledgement)?;
            current = advanced;
        }
        let settled = native_log_in_plan(source, boot, &patches)?;
        if settled.state.is_none_or(|settled| {
            settled.checkpoint.pending != state.checkpoint.pending - count
                || settled.invalid_checkpoints != 0
                || !settled.checksummed
        }) {
            return Err(reject("native acknowledgement candidate failed validation"));
        }
    }
    Ok(patches)
}
