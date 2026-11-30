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
        for patch in staged.iter() {
            self.plan.compose(patch?)?;
        }
        Ok(())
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

pub(super) fn run(
    source: &Path,
    boot: BootSector,
    original: &checker::NativeSpotfixStatus,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<SpotOutcome> {
    let state = original.state.ok_or_else(|| reject("spot repair requires a retained native log"))?;
    let records = pending_records(source, boot)?;
    if records.len() as u64 != u64::from(state.checkpoint.pending) {
        return Err(reject("native log record count disagrees with its checkpoint; no writes made"));
    }
    let mut context = Context {
        source,
        boot,
        plan: RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?,
        touched: Touched::default(),
        allocation: Default::default(),
    };
    let mut completed = 0_u32;
    let mut force_full_check = false;
    for bytes in &records {
        crate::cancellation::checkpoint()?;
        progress(RepairProgress::new(Phase::Planning, u64::from(completed), records.len() as u64));
        let record = Record::parse(bytes)?;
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
fn pending_records(source: &Path, boot: BootSector) -> io::Result<Vec<Vec<u8>>> {
    let empty = RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?;
    let mut volume = PlannedImage::volume(source, &empty, boot)?;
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
