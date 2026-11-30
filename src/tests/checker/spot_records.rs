//! Module: spot_records_tests
//! Purpose: Exercise record, allocation, cross-link, security and surface spot repairs.
//! Created: 2026-11-28
//! Architecture: Fixture runs plan native_spotfix_outcome over disposable images
//!     and audit the planned candidate; synthetic cases stage damage into a
//!     Context plan over a clean image and call one handler directly. Sources
//!     are never written.

use super::*;
use ntfs_rs::corruption::{AllocationRequest, Command, RECORD_HEADER_BYTES};
use std::time::Instant;

fn env_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")))
}

fn audit(source: &Path, boot: BootSector, plan: &RepairPlan) -> (bool, Vec<String>) {
    let audit = match checker::consistency::audit_reader(
        PlannedImage::open(source, plan).unwrap(),
        boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        Default::default(),
        plan.index_cache_bytes,
    ) {
        Ok(audit) => audit,
        Err(error) => return (false, vec![format!("audit-error {error}")]),
    };
    let mut findings = Vec::new();
    audit
        .for_each_finding(|code, record, error, detail| {
            if error {
                findings.push(format!("{code} record={record:?} {detail}"));
            }
            Ok(())
        })
        .unwrap();
    (audit.passed(), findings)
}

fn source_identity(source: &Path) -> (u64, std::time::SystemTime) {
    let metadata = std::fs::metadata(source).unwrap();
    (metadata.len(), metadata.modified().unwrap())
}

fn describe(record: Record<'_>) -> String {
    let command = record.command.map_or_else(|| format!("code{}", record.code), |command| format!("{command:?}"));
    let detail = match record.command {
        Some(Command::BadRecord) => format!("frn={:#x}", record.record_reference().unwrap().unwrap()),
        Some(Command::AllocateRecord) => {
            let a = record.allocation().unwrap().unwrap();
            format!("frn={:#x} type={:#x} vcn={} lcn={} count={}", a.reference, a.kind, a.vcn, a.lcn, a.clusters)
        }
        Some(Command::CrossLink) => {
            let [a, b] = record.cross_link().unwrap().unwrap();
            format!(
                "A=({:#x} {:#x} vcn={} lcn={}) B=({:#x} {:#x} vcn={} lcn={}) count={}",
                a.reference, a.kind, a.vcn, a.lcn, b.reference, b.kind, b.vcn, b.lcn, a.clusters
            )
        }
        Some(Command::InvalidSecurityId) => {
            let request = record.invalid_security_id().unwrap().unwrap();
            let references: Vec<_> = request.references().map(|r| format!("{:#x}", r.unwrap())).collect();
            format!("id={} refs={references:?}", request.security_id)
        }
        Some(Command::SecurityEntry) => format!("offset={:#x}", u64_at(record.bytes(), RECORD_HEADER_BYTES).unwrap()),
        Some(Command::BadClusters | Command::BadFreeClusters) => {
            let request = record.surface().unwrap().unwrap();
            format!(
                "attr={:?} start={} count={}",
                request.attribute.map(|a| (a.0, a.1)),
                request.start,
                request.clusters
            )
        }
        _ => String::new(),
    };
    format!("{command} {detail}")
}

// ----- Outcome checks -------------------------------------------------------

const STREAM_CHECK_LIMIT: u64 = 64 * 1024 * 1024;

fn empty_plan(source: &Path) -> RepairPlan {
    RepairPlan::new(image_length(&crate::linux::open_image(source).unwrap()).unwrap()).unwrap()
}

/// The runs and (bounded) bytes of one stream in the planned image.
fn stream_state(
    source: &Path,
    boot: BootSector,
    plan: &RepairPlan,
    reference: u64,
    kind: u32,
    name: &[u8],
) -> Option<(Vec<ntfs_rs::runlist::Extent>, Vec<u8>)> {
    let mut volume = PlannedImage::volume(source, plan, boot).ok()?;
    let zero = checker::consistency::mft_image(&mut volume).ok()?;
    let mft = MftRecord::from_decoded(&zero).ok()?;
    let family = RepairFamily::load(&mut volume, &mft, reference_number(reference)).ok()?;
    let record = MftRecord::from_decoded(&family.logical).ok()?;
    if u64::from(record.sequence_number().ok()?) != reference >> 48 {
        return None;
    }
    let attribute = record.local_attribute(kind, name).ok()??;
    if !attribute.nonresident {
        return None;
    }
    let runs =
        ntfs_rs::runlist::DataRuns::new(attribute.data_runs().ok()?, 0).collect::<ntfs_rs::Result<Vec<_>>>().ok()?;
    let size = attribute.allocated_size().ok()?.min(STREAM_CHECK_LIMIT);
    let mut bytes = vec![0; size as usize];
    volume.read_attribute(attribute, 0, &mut bytes).ok()?;
    Some((runs, bytes))
}

fn lcns(runs: &[ntfs_rs::runlist::Extent]) -> BTreeSet<u64> {
    runs.iter().filter_map(|run| run.lcn.map(|lcn| lcn..lcn + run.len)).flatten().collect()
}

fn bits_allocated(source: &Path, boot: BootSector, plan: &RepairPlan, lcn: u64, count: u64) -> u64 {
    let mut volume = PlannedImage::volume(source, plan, boot).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, 6).unwrap();
    let bitmap = MftRecord::from_decoded(&image).unwrap().stream(ATTR_DATA, &[]).unwrap();
    let mut cache = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    (lcn..(lcn + count).min(clusters))
        .filter(|&c| bitmap_bit(&mut volume, bitmap, c, clusters, &mut cache).unwrap())
        .count() as u64
}

fn claim_line(
    label: &str,
    source: &Path,
    boot: BootSector,
    plan: &RepairPlan,
    request: &AllocationRequest<'_>,
) -> String {
    let empty = empty_plan(source);
    let before = stream_state(source, boot, &empty, request.reference, request.kind, request.name);
    let after = stream_state(source, boot, plan, request.reference, request.kind, request.name);
    match (before, after) {
        (Some((runs_before, bytes_before)), Some((runs_after, bytes_after))) => format!(
            "{label}: bytes_unchanged={} runs_unchanged={}",
            bytes_before == bytes_after,
            runs_before == runs_after
        ),
        (None, None) => format!("{label}: absent"),
        _ => format!("{label}: presence changed"),
    }
}

/// What a command's targets look like in the candidate, for review.
fn outcome_checks(source: &Path, boot: BootSector, plan: &RepairPlan, record: Record<'_>) -> Vec<String> {
    let empty = empty_plan(source);
    let mut lines = Vec::new();
    match record.command {
        Some(Command::AllocateRecord) => {
            let a = record.allocation().unwrap().unwrap();
            let count = u64::from(a.clusters);
            lines.push(format!(
                "allocate lcn={} bits_before={} bits_after={} of {count}",
                a.lcn,
                bits_allocated(source, boot, &empty, a.lcn, count),
                bits_allocated(source, boot, plan, a.lcn, count)
            ));
        }
        Some(Command::CrossLink) => {
            let [a, b] = record.cross_link().unwrap().unwrap();
            lines.push(claim_line("A", source, boot, plan, &a));
            lines.push(claim_line("B", source, boot, plan, &b));
            let after_a = stream_state(source, boot, plan, a.reference, a.kind, a.name);
            let after_b = stream_state(source, boot, plan, b.reference, b.kind, b.name);
            if let (Some((runs_a, _)), Some((runs_b, _))) = (after_a, after_b) {
                let shared = lcns(&runs_a).intersection(&lcns(&runs_b)).count();
                lines.push(format!("A/B shared clusters after={shared}"));
                let fresh: Vec<_> = lcns(&runs_b)
                    .difference(&lcns(
                        &stream_state(source, boot, &empty, b.reference, b.kind, b.name)
                            .map(|s| s.0)
                            .unwrap_or_default(),
                    ))
                    .copied()
                    .collect();
                if let (Some(&first), Some(&last)) = (fresh.first(), fresh.last()) {
                    lines.push(format!(
                        "B new clusters {}..={} allocated_after={} allocated_before={}",
                        first,
                        last,
                        bits_allocated(source, boot, plan, first, last - first + 1),
                        bits_allocated(source, boot, &empty, first, last - first + 1)
                    ));
                }
            }
        }
        _ => {}
    }
    lines
}

// ----- Fixture runs ---------------------------------------------------------

/// Every pending native-log image under SLATE_SPOT_RECORD_CASES (directories,
/// colon separated): records, outcome, forced full check, full audit of the
/// candidate and an unchanged source.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CASES: directories of disposable native-log images"]
fn spot_records_fixtures() {
    let directories = std::env::var_os("SLATE_SPOT_RECORD_CASES").unwrap();
    for directory in std::env::split_paths(&directories) {
        let mut images: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "img"))
            .collect();
        images.sort();
        for source in images {
            let Ok(original) = checker::native_spotfix_status(&source) else {
                println!("case={} status=unreadable", source.display());
                continue;
            };
            let Some(state) = original.state.filter(|state| state.checkpoint.pending != 0) else {
                println!("case={} pending=0", source.display());
                continue;
            };
            let identity = source_identity(&source);
            let boot = checker::probe(&source).unwrap().boot;
            for bytes in pending_records(&source, boot).unwrap() {
                println!("case={} record: {}", source.display(), describe(Record::parse(&bytes).unwrap()));
            }
            let empty = RepairPlan::new(image_length(&crate::linux::open_image(&source).unwrap()).unwrap()).unwrap();
            let (_, baseline) = audit(&source, boot, &empty);
            let started = Instant::now();
            match native_spotfix_outcome(&source, &mut |_| {}) {
                Ok(outcome) => {
                    let elapsed = started.elapsed();
                    let (passed, findings) = audit(&source, boot, &outcome.plan);
                    println!(
                        "case={} forced_full_check={} patches={} audit_passed={passed} findings_before={} after={} spot_ms={}",
                        source.display(),
                        outcome.force_full_check,
                        outcome.plan.len(),
                        baseline.len(),
                        findings.len(),
                        elapsed.as_millis()
                    );
                    for finding in findings.iter().filter(|finding| !baseline.contains(finding)).take(8) {
                        println!("case={} NEW finding: {finding}", source.display());
                    }
                    for finding in findings.iter().filter(|finding| baseline.contains(finding)).take(4) {
                        println!("case={} residual finding: {finding}", source.display());
                    }
                    for bytes in pending_records(&source, boot).unwrap() {
                        for line in outcome_checks(&source, boot, &outcome.plan, Record::parse(&bytes).unwrap()) {
                            println!("case={} check: {line}", source.display());
                        }
                    }
                }
                Err(error) => println!("case={} error={error}", source.display()),
            }
            let after = checker::native_spotfix_status(&source).unwrap().state.unwrap();
            assert_eq!(after.checkpoint, state.checkpoint, "{}: source changed", source.display());
            assert_eq!(source_identity(&source), identity, "{}: source changed", source.display());
        }
    }
}

/// Spot repair against the general planner on one fixture image.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_TIMING: one disposable native-log image"]
fn spot_records_timing() {
    let source = env_path("SLATE_SPOT_RECORD_TIMING");
    let started = Instant::now();
    let spot = native_spotfix_outcome(&source, &mut |_| {}).unwrap();
    let spot_time = started.elapsed();
    let started = Instant::now();
    let general = structural_repair_plan(&source, &mut |_| {}, PlanInputs::default());
    let general_time = started.elapsed();
    println!(
        "timing source={} spot_ms={} spot_patches={} forced={} general_ms={} general={}",
        source.display(),
        spot_time.as_millis(),
        spot.plan.len(),
        spot.force_full_check,
        general_time.as_millis(),
        general.map(|plan| format!("patches={}", plan.len())).unwrap_or_else(|error| format!("error={error}"))
    );
}

// ----- Synthetic cases ------------------------------------------------------

const DATA: u32 = ATTR_DATA;

fn command_record(command: Command, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; RECORD_HEADER_BYTES];
    bytes[0] = ntfs_rs::corruption::VERSION;
    bytes[ntfs_rs::corruption::COMMAND_OFFSET..][..2].copy_from_slice(&(command as u16).to_le_bytes());
    let length = (ntfs_rs::corruption::COMMAND_HEADER_BYTES + payload.len()) as u32;
    bytes[ntfs_rs::corruption::COMMAND_LENGTH_OFFSET..][..4].copy_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(payload);
    let total = bytes.len() as u32;
    bytes[ntfs_rs::corruption::LENGTH_OFFSET..][..4].copy_from_slice(&total.to_le_bytes());
    Record::parse(&bytes).unwrap();
    bytes
}

fn attribute_payload(reference: u64, kind: u32, name: &[u8]) -> Vec<u8> {
    let mut bytes = reference.to_le_bytes().to_vec();
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes.push(0);
    bytes.push((name.len() / 2) as u8);
    bytes.extend_from_slice(name);
    bytes
}

fn extent_payload(vcn: u64, lcn: u64, count: u32) -> Vec<u8> {
    let mut bytes = vcn.to_le_bytes().to_vec();
    bytes.extend_from_slice(&lcn.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes
}

fn clean_context(source: &Path) -> Context<'_> {
    let boot = checker::probe(source).unwrap().boot;
    Context { source, boot, plan: empty_plan(source), touched: Touched::default() }
}

fn run(context: &mut Context<'_>, command: Command, payload: &[u8]) -> &'static str {
    let bytes = command_record(command, payload);
    let record = Record::parse(&bytes).unwrap();
    let step = settle(match command {
        Command::BadRecord => bad_record(context, record),
        Command::AllocateRecord => allocate_record(context, record),
        Command::CrossLink => cross_link(context, record),
        Command::SecurityEntry => security_entry(context, record),
        Command::InvalidSecurityId => invalid_security_id(context, record),
        Command::BadClusters => bad_clusters(context, record),
        Command::BadFreeClusters => bad_free_clusters(context, record),
        _ => unreachable!(),
    })
    .unwrap();
    match step {
        Step::Clean => "clean",
        Step::Fixed => "fixed",
        Step::Failed(reason) => {
            println!("failed: {reason}");
            "failed"
        }
    }
}

fn reference_of(context: &Context<'_>, number: u64) -> u64 {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, number).unwrap();
    number | (u64::from(MftRecord::from_decoded(&image).unwrap().sequence_number().unwrap()) << 48)
}

fn state(context: &Context<'_>, reference: u64) -> (Vec<ntfs_rs::runlist::Extent>, Vec<u8>) {
    stream_state(context.source, context.boot, &context.plan, reference, DATA, &[]).unwrap()
}

fn audit_context(context: &Context<'_>) -> bool {
    let (passed, findings) = audit(context.source, context.boot, &context.plan);
    for finding in &findings {
        println!("finding: {finding}");
    }
    passed
}

fn bits(context: &Context<'_>, lcn: u64, count: u64) -> u64 {
    bits_allocated(context.source, context.boot, &context.plan, lcn, count)
}

/// Stage bytes at a physical offset into the context plan (synthetic damage).
fn poke(context: &mut Context<'_>, physical: u64, after: &[u8]) {
    let mut before = vec![0; after.len()];
    context.volume().unwrap().read_physical(physical, &mut before).unwrap();
    let mut staged = empty_plan(context.source);
    staged.push(Patch::new(physical, before, after.to_vec())).unwrap();
    context.commit(staged).unwrap();
}

/// A nonresident user file with at least `clusters` clusters in its first run.
fn mapped_file(context: &Context<'_>, after: u64, clusters: u64) -> (u64, Vec<ntfs_rs::runlist::Extent>) {
    for number in after + 1..after + 4096 {
        let Some((runs, _)) =
            stream_state(context.source, context.boot, &context.plan, reference_of(context, number), DATA, &[])
        else {
            continue;
        };
        if runs.first().is_some_and(|run| run.lcn.is_some() && run.len >= clusters) {
            return (reference_of(context, number), runs);
        }
    }
    panic!("no mapped user file");
}

fn free_run(context: &Context<'_>, count: u64) -> u64 {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, 6).unwrap();
    let bitmap = MftRecord::from_decoded(&image).unwrap().stream(DATA, &[]).unwrap();
    find_free(&mut volume, bitmap, count, true, &mut Vec::new()).unwrap().unwrap()[0].0
}

fn bad_mapping(context: &Context<'_>, lcn: u64) -> Option<u64> {
    let (runs, _) =
        stream_state(context.source, context.boot, &context.plan, reference_of(context, 8), DATA, BAD_STREAM)
            .map(|(runs, _)| (runs, ()))
            .unwrap_or_else(|| {
                let mut volume = context.volume().unwrap();
                let zero = checker::consistency::mft_image(&mut volume).unwrap();
                let mft = MftRecord::from_decoded(&zero).unwrap();
                let family = RepairFamily::load(&mut volume, &mft, 8).unwrap();
                let Stream::Runs(runs) = query_stream(&family, DATA, BAD_STREAM).unwrap() else { panic!() };
                (runs, ())
            });
    lcn_at(&runs, lcn).and_then(|(mapped, _)| mapped)
}

fn clean_source() -> std::path::PathBuf {
    env_path("SLATE_SPOT_RECORD_CLEAN")
}

/// With SLATE_SPOT_EXPORT set, write the damaged image and its command record
/// under it (NAME/damaged.img, NAME/command.bin) for windows_spotfix.py.
fn export(context: &Context<'_>, name: &str, command: Command, payload: &[u8]) {
    let Some(root) = std::env::var_os("SLATE_SPOT_EXPORT") else { return };
    let dir = std::path::Path::new(&root).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    materialize(context, &dir.join("damaged.img"));
    std::fs::write(dir.join("command.bin"), command_record(command, payload)).unwrap();
    println!("exported {name} -> {}", dir.display());
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_allocate_record() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, runs) = mapped_file(&context, 23, 2);
    let lcn = runs[0].lcn.unwrap();
    let payload = [attribute_payload(file, DATA, &[]), extent_payload(0, lcn, 2)].concat();
    assert_eq!(run(&mut context, Command::AllocateRecord, &payload), "clean");
    set_clusters(&mut context, lcn, 2, false).unwrap();
    assert_eq!(bits(&context, lcn, 2), 0);
    assert_eq!(run(&mut context, Command::AllocateRecord, &payload), "fixed");
    assert_eq!(bits(&context, lcn, 2), 2);
    assert!(audit_context(&context));
    // Partly allocated: Windows leaves it alone.
    let mut context = clean_context(&source);
    set_clusters(&mut context, lcn + 1, 1, false).unwrap();
    assert_eq!(run(&mut context, Command::AllocateRecord, &payload), "clean");
    assert_eq!(bits(&context, lcn, 2), 1);
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_allocate frn={} lcn={lcn} fixed_then_partial_clean", reference_number(file));
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_cross_link_copies_shared_clusters() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (keeper, keeper_runs) = mapped_file(&context, 23, 2);
    let (copy, copy_runs) = mapped_file(&context, reference_number(keeper), 3);
    let (a_lcn, b_lcn) = (keeper_runs[0].lcn.unwrap(), copy_runs[0].lcn.unwrap());
    let (_, keeper_bytes) = state(&context, keeper);
    let (_, copy_original) = state(&context, copy);
    // Damage: B's VCNs 1..3 now claim A's first two clusters; B's own clusters leak free.
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let replacement = [ntfs_rs::runlist::Extent { vcn: 1, len: 2, lcn: Some(a_lcn) }];
        stage_remap(&mut volume, &mft, reference_number(copy), DATA, &[], 1, 2, &replacement, &mut staged)
            .unwrap()
            .unwrap();
    }
    context.commit(staged).unwrap();
    set_clusters(&mut context, b_lcn + 1, 2, false).unwrap();
    println!("damage a_lcn={a_lcn} b_lcn={b_lcn} copy_runs={copy_runs:?} bits_b={}", bits(&context, b_lcn + 1, 2));
    let (_, copy_damaged) = state(&context, copy);
    let cluster = context.boot.cluster_bytes as usize;
    assert_eq!(copy_damaged[cluster..3 * cluster], keeper_bytes[..2 * cluster]);
    let payload = [
        attribute_payload(keeper, DATA, &[]),
        extent_payload(0, a_lcn, 2),
        attribute_payload(copy, DATA, &[]),
        extent_payload(1, a_lcn, 2),
    ]
    .concat();
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "fixed");
    let (keeper_after_runs, keeper_after) = state(&context, keeper);
    let (copy_after_runs, copy_after) = state(&context, copy);
    assert_eq!(keeper_after, keeper_bytes, "A's data changed");
    assert_eq!(keeper_after_runs, keeper_runs, "A's mapping changed");
    assert_eq!(copy_after, copy_damaged, "B does not hold A's bytes plus its own data");
    assert_eq!(copy_after[..cluster], copy_original[..cluster], "B's other data changed");
    assert_eq!(copy_after[3 * cluster..], copy_original[3 * cluster..], "B's other data changed");
    assert!(lcns(&keeper_after_runs).is_disjoint(&lcns(&copy_after_runs)));
    let moved = copy_after_runs.iter().find(|run| run.vcn <= 1 && 1 < run.vcn + run.len).unwrap();
    let fresh = moved.lcn.unwrap() + (1 - moved.vcn);
    assert_eq!(bits(&context, fresh, 2), 2);
    // B's original clusters 1..3 were leaked free by the damage; they stay free
    // unless the allocation reused them for the copy.
    let reused = (b_lcn + 1..b_lcn + 3).filter(|lcn| (fresh..fresh + 2).contains(lcn)).count() as u64;
    assert_eq!(bits(&context, b_lcn + 1, 2), reused);
    assert!(audit_context(&context));
    // Applying the command again finds nothing to do.
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "clean");
    assert_eq!(source_identity(&source), identity);
    println!(
        "synthetic_crosslink keeper={} copy={} shared={a_lcn}+2 new={fresh} audit=passed",
        reference_number(keeper),
        reference_number(copy)
    );
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_clusters_hotfix() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, runs) = mapped_file(&context, 23, 3);
    let lcn = runs[0].lcn.unwrap();
    let (_, before) = state(&context, file);
    let cluster = u64::from(context.boot.cluster_bytes);
    let payload = [attribute_payload(file, DATA, &[]), extent_payload(0, 0, 3)].concat();
    assert_eq!(run(&mut context, Command::BadClusters, &payload), "clean");
    INJECTED_EIO.with(|faults| faults.borrow_mut().push(((lcn + 1) * cluster + 512, (lcn + 1) * cluster + 1024)));
    let step = run(&mut context, Command::BadClusters, &payload);
    INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
    assert_eq!(step, "fixed");
    let (after_runs, after) = state(&context, file);
    let moved = after_runs.iter().find(|run| run.vcn <= 1 && 1 < run.vcn + run.len).unwrap();
    let fresh = moved.lcn.unwrap() + (1 - moved.vcn);
    assert_ne!(fresh, lcn + 1);
    assert_eq!(after[..cluster as usize], before[..cluster as usize]);
    assert!(after[cluster as usize..2 * cluster as usize].iter().all(|byte| *byte == 0));
    assert_eq!(after[2 * cluster as usize..], before[2 * cluster as usize..]);
    assert_eq!(bad_mapping(&context, lcn + 1), Some(lcn + 1));
    assert_eq!(bits(&context, lcn + 1, 1), 1);
    assert_eq!(bits(&context, fresh, 1), 1);
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_bad_clusters frn={} bad_lcn={} new={fresh} audit=passed", reference_number(file), lcn + 1);
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_free_clusters() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let lcn = free_run(&context, 4);
    let cluster = u64::from(context.boot.cluster_bytes);
    let mut payload = lcn.to_le_bytes().to_vec();
    payload.extend_from_slice(&4_u32.to_le_bytes());
    assert_eq!(run(&mut context, Command::BadFreeClusters, &payload), "clean");
    INJECTED_EIO.with(|faults| faults.borrow_mut().push(((lcn + 1) * cluster, (lcn + 3) * cluster)));
    let step = run(&mut context, Command::BadFreeClusters, &payload);
    INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
    assert_eq!(step, "fixed");
    assert_eq!(bits(&context, lcn, 1), 0);
    assert_eq!(bits(&context, lcn + 1, 2), 2);
    assert_eq!(bits(&context, lcn + 3, 1), 0);
    assert_eq!(bad_mapping(&context, lcn + 1), Some(lcn + 1));
    assert_eq!(bad_mapping(&context, lcn + 2), Some(lcn + 2));
    assert_eq!(bad_mapping(&context, lcn), None);
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_bad_free lcn={lcn} marked={}..={} audit=passed", lcn + 1, lcn + 2);
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_record() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, _) = mapped_file(&context, 23, 1);
    let number = reference_number(file);
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    // Stale sequence: not applicable.
    let stale = file.wrapping_add(1 << 48);
    assert_eq!(run(&mut context, Command::BadRecord, &stale.to_le_bytes()), "clean");
    // A clear MFT bit is set again.
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        repair_record_bit(&mut volume, &mft, number, false, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    assert!(audit_context(&context));
    // A damaged signature is freed by Windows; here it forces a full check.
    let mut context = clean_context(&source);
    let physical = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        overwrite_spans(mft.stream(DATA, &[]).unwrap(), context.boot, number * u64::from(context.boot.record_bytes), 4)
            .unwrap()[0]
            .physical_offset
    };
    poke(&mut context, physical, b"BAAD");
    // Windows frees it (craft/header); here its clusters and names go too.
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    assert!(audit_context(&context));
    // An invalid inline $SECURITY_DESCRIPTOR becomes CANNED #4 and the
    // SecurityId beside it is zeroed (VerifyAndFixFrsSd).
    let mut context = clean_context(&source);
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let (before, image) = family.members.get_mut(&family.reference).unwrap();
        let mut invalid = [0_u8; 52];
        invalid[0] = 7;
        let attribute =
            StreamChange::resident(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[], &invalid).unwrap().attribute.unwrap();
        e::insert(image, &attribute).unwrap();
        let mut after = image.clone();
        protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
        repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    let had_id = security_id_of(&context, number).is_some_and(|id| id != 0);
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, number).unwrap();
        let record = MftRecord::from_decoded(&image).unwrap();
        let inline = record.local_attribute(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[]).unwrap().unwrap();
        assert_eq!(inline.resident_value().unwrap(), &CANNED_SECURITY_4[..]);
    }
    if had_id {
        assert_eq!(security_id_of(&context, number), Some(0));
    }
    assert!(audit_context(&context));
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_bad_record frn={number} mft_bit=fixed signature=freed inline_canned=fixed");
}

fn set_security_id(context: &mut Context<'_>, number: u64, id: u32) -> bool {
    let mut staged = empty_plan(context.source);
    let mut hit = false;
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        family
            .patch_resident_values(
                &mut volume,
                &mft,
                ATTR_STANDARD_INFORMATION,
                &[],
                &mut |value| {
                    if value.len() == CURRENT_STANDARD_INFORMATION {
                        value[SECURITY_ID_OFFSET..SECURITY_ID_OFFSET + 4].copy_from_slice(&id.to_le_bytes());
                        hit = true;
                    }
                    Ok(())
                },
                &mut staged,
            )
            .unwrap();
    }
    context.commit(staged).unwrap();
    hit
}

fn security_id_of(context: &Context<'_>, number: u64) -> Option<u32> {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, number).unwrap();
    MftRecord::from_decoded(&image).unwrap().security_id().unwrap()
}

fn sid_payload(id: u32, references: &[u64]) -> Vec<u8> {
    let mut payload = id.to_le_bytes().to_vec();
    payload.extend_from_slice(&(references.len() as u32).to_le_bytes());
    for reference in references {
        payload.extend_from_slice(&reference.to_le_bytes());
    }
    payload
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_invalid_security_id() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, _) = mapped_file(&context, 23, 1);
    let number = reference_number(file);
    let valid = security_id_of(&context, number).unwrap();
    // A valid descriptor with both index entries is clean.
    assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(valid, &[file])), "clean");
    assert!(set_security_id(&mut context, number, 0x7777));
    assert!(!audit_context(&context));
    // More than four references: CANNED #4 is appended under the ID and the
    // records keep it (GenerateUsedNotFoundEntries).
    let many = [file; 5];
    let mut canned = context.fork().unwrap();
    assert_eq!(run(&mut canned, Command::InvalidSecurityId, &sid_payload(0x7777, &many)), "fixed");
    assert_eq!(security_id_of(&canned, number), Some(0x7777));
    assert!(audit_context(&canned));
    assert_eq!(run(&mut canned, Command::InvalidSecurityId, &sid_payload(0x7777, &many)), "clean");
    assert_eq!(run(&mut canned, Command::SecurityEntry, &0_u64.to_le_bytes()), "clean");
    assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(0x7777, &[file])), "fixed");
    assert_eq!(security_id_of(&context, number), Some(0));
    assert!(audit_context(&context));
    // An invalid descriptor loses its $SII/$SDH entries; references are zeroed.
    let mut context = clean_context(&source);
    let secure = match secure_prologue(&context).unwrap() {
        Ok(secure) => secure,
        Err(_) => panic!("clean $Secure"),
    };
    let header = row_header(secure.sii.iter().find(|row| entry_key(row) == valid.to_le_bytes()).unwrap()).unwrap();
    let entry = header_entry(&header).unwrap();
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, 9).unwrap();
        let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
        for copy in [0, sds_layout::PRIMARY_REGION_BYTES] {
            let at = entry.offset + copy + SDS_HEADER_BYTES as u64;
            let mut byte = [0];
            volume.read_attribute(sds, at, &mut byte).unwrap();
            byte[0] ^= 0x5a;
            stage_overwrite(&mut volume, sds, at, &byte, &mut staged).unwrap();
        }
    }
    context.commit(staged).unwrap();
    assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(valid, &[file])), "fixed");
    assert_eq!(security_id_of(&context, number), Some(0));
    let after = match secure_prologue(&context).unwrap() {
        Ok(secure) => secure,
        Err(_) => panic!("rebuilt $Secure indexes do not walk"),
    };
    assert_eq!(after.sii.len() + 1, secure.sii.len());
    assert_eq!(after.sdh.len() + 1, secure.sdh.len());
    let passed = audit_context(&context);
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_invalid_sid frn={number} zero_path=fixed invalid_descriptor_path=fixed audit_after_index_removal={passed}");
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_security_entry() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let secure = match secure_prologue(&context).unwrap() {
        Ok(secure) => secure,
        Err(_) => panic!("clean $Secure"),
    };
    let header = row_header(&secure.sii[0]).unwrap();
    let entry = header_entry(&header).unwrap();
    assert_eq!(run(&mut context, Command::SecurityEntry, &entry.offset.to_le_bytes()), "clean");
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, 9).unwrap();
        let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
        let at = entry.offset + sds_layout::PRIMARY_REGION_BYTES + SDS_HEADER_BYTES as u64;
        let mut byte = [0];
        volume.read_attribute(sds, at, &mut byte).unwrap();
        byte[0] ^= 0x5a;
        stage_overwrite(&mut volume, sds, at, &byte, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    // ValidateSDSStream: the mirror loses the invalid descriptor, so the
    // primary keeps more IDs and is copied over it.
    assert_eq!(run(&mut context, Command::SecurityEntry, &entry.offset.to_le_bytes()), "fixed");
    assert_eq!(run(&mut context, Command::SecurityEntry, &entry.offset.to_le_bytes()), "clean");
    assert!(audit_context(&context));
    // A wrong primary hash: VerifySecurityDescriptorBlock rewrites it, the
    // halves tie on IDs and the clean mirror wins.
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, 9).unwrap();
        let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
        let mut byte = [0];
        volume.read_attribute(sds, entry.offset, &mut byte).unwrap();
        byte[0] ^= 1;
        stage_overwrite(&mut volume, sds, entry.offset, &byte, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    assert_eq!(run(&mut context, Command::SecurityEntry, &entry.offset.to_le_bytes()), "fixed");
    assert_eq!(run(&mut context, Command::SecurityEntry, &entry.offset.to_le_bytes()), "clean");
    assert!(audit_context(&context));
    // An offset past the stream: the block read fails (full check).
    assert_eq!(run(&mut context, Command::SecurityEntry, &u64::MAX.to_le_bytes()), "failed");
    assert_eq!(source_identity(&source), identity);
    println!(
        "synthetic_security_entry offset={:#x} clean mirror_damage=fixed primary_hash=fixed outside=failed",
        entry.offset
    );
}

/// ProbeAndRepairDescriptorsSegment: an unreadable primary cluster of the
/// $SDS block takes the mirror's bytes on a new cluster (and the reverse);
/// the old cluster joins $BadClus.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_security_entry_probe() {
    let source = clean_source();
    let identity = source_identity(&source);
    for mirror_side in [false, true] {
        let mut context = clean_context(&source);
        let cluster = u64::from(context.boot.cluster_bytes);
        let (runs, before) = sds_state(&context);
        let vcn = if mirror_side { sds_layout::PRIMARY_REGION_BYTES / cluster } else { 0 };
        let (Some(lcn), _) = lcn_at(&runs, vcn).unwrap() else { panic!("unmapped $SDS") };
        INJECTED_EIO.with(|faults| faults.borrow_mut().push((lcn * cluster, (lcn + 1) * cluster)));
        let step = run(&mut context, Command::SecurityEntry, &0_u64.to_le_bytes());
        INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
        assert_eq!(step, "fixed");
        let (after_runs, after) = sds_state(&context);
        assert_ne!(lcn_at(&after_runs, vcn).unwrap().0, Some(lcn));
        assert_eq!(after, before);
        assert_eq!(bad_mapping(&context, lcn), Some(lcn));
        assert!(audit_context(&context));
        assert_eq!(run(&mut context, Command::SecurityEntry, &0_u64.to_le_bytes()), "clean");
        println!("synthetic_security_entry_probe mirror_side={mirror_side} bad_lcn={lcn} audit=passed");
    }
    assert_eq!(source_identity(&source), identity);
}

/// $Secure:$SDS runs and its data bytes in the planned image.
fn sds_state(context: &Context<'_>) -> (Vec<ntfs_rs::runlist::Extent>, Vec<u8>) {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, 9).unwrap();
    let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
    let runs = stream_runs(sds).unwrap();
    let mut bytes = vec![0; sds.data_size().unwrap() as usize];
    volume.read_attribute(sds, 0, &mut bytes).unwrap();
    (runs, bytes)
}

/// Windows-written surface logs (native-many / native-mixed) with the logged
/// clusters reported unreadable: the whole run, acknowledgement included.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_NATIVE_SURFACE: native-log images with surface requests (read only)"]
fn native_surface_logs_with_unreadable_clusters() {
    let sources = std::env::var_os("SLATE_SPOT_RECORD_NATIVE_SURFACE").unwrap();
    for source in std::env::split_paths(&sources) {
        let identity = source_identity(&source);
        let boot = checker::probe(&source).unwrap().boot;
        let cluster = u64::from(boot.cluster_bytes);
        let empty = empty_plan(&source);
        let mut physical = Vec::new();
        for bytes in pending_records(&source, boot).unwrap() {
            let record = Record::parse(&bytes).unwrap();
            let Some(request) = record.surface().unwrap() else { continue };
            match request.attribute {
                None => physical.push((request.start, u64::from(request.clusters))),
                Some((reference, kind, name)) => {
                    let (runs, _) = stream_state(&source, boot, &empty, reference, kind, name).unwrap();
                    let (lcn, _) = lcn_at(&runs, request.start).unwrap();
                    physical.push((lcn.unwrap(), u64::from(request.clusters)));
                }
            }
        }
        INJECTED_EIO.with(|faults| {
            faults.borrow_mut().extend(physical.iter().map(|&(lcn, count)| (lcn * cluster, (lcn + count) * cluster)))
        });
        let outcome = native_spotfix_outcome(&source, &mut |_| {});
        INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
        let outcome = outcome.unwrap();
        let (passed, findings) = audit(&source, boot, &outcome.plan);
        for finding in &findings {
            println!("finding: {finding}");
        }
        let settled = native_log_in_plan(&source, boot, &outcome.plan).unwrap();
        let context = Context { source: &source, boot, plan: outcome.plan, touched: Touched::default() };
        for &(lcn, count) in &physical {
            for cluster in lcn..lcn + count {
                assert_eq!(
                    bad_mapping(&context, cluster),
                    Some(cluster),
                    "{}: LCN {cluster} not in $BadClus",
                    source.display()
                );
                assert_eq!(bits(&context, cluster, 1), 1);
            }
        }
        assert!(!outcome.force_full_check);
        assert!(passed, "{}", source.display());
        assert!(settled.state.is_some_and(|state| state.checkpoint.pending == 0));
        assert_eq!(source_identity(&source), identity);
        println!("native_surface source={} bad_ranges={physical:?} audit=passed acknowledged=1", source.display());
    }
}

// ----- Windows ground-truth crafting ----------------------------------------

/// Physical offset of each byte span of MFT record number.
fn record_spans(context: &Context<'_>, number: u64) -> Vec<WriteSpan> {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let bytes = u64::from(context.boot.record_bytes);
    overwrite_spans(mft.stream(DATA, &[]).unwrap(), context.boot, number * bytes, bytes).unwrap()
}

/// Overwrite raw (protected) record bytes at an offset inside the record.
fn poke_record(context: &mut Context<'_>, number: u64, offset: usize, bytes: &[u8]) {
    let span = record_spans(context, number).into_iter().find(|span| {
        span.source_offset as usize <= offset && offset + bytes.len() <= (span.source_offset + span.length) as usize
    });
    let span = span.unwrap();
    poke(context, span.physical_offset + (offset as u64 - span.source_offset), bytes);
}

/// Edit resident values of one attribute kind of a family in place.
fn edit_values(context: &mut Context<'_>, number: u64, kind: u32, edit: &mut impl FnMut(&mut [u8]) -> io::Result<()>) {
    let mut staged = empty_plan(context.source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        family.patch_resident_values(&mut volume, &mft, kind, &[], edit, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
}

/// Copy the source to out and apply the context's plan there.
fn materialize(context: &Context<'_>, out: &Path) {
    assert!(std::process::Command::new("cp")
        .arg("--sparse=always")
        .arg(context.source)
        .arg(out)
        .status()
        .unwrap()
        .success());
    let file = OpenOptions::new().read(true).write(true).open(out).unwrap();
    for patch in context.plan.iter() {
        patch.unwrap().apply_to(&file, "crafted image changed").unwrap();
    }
    file.sync_all().unwrap();
}

fn names_of(context: &Context<'_>, number: u64) -> Vec<(u64, u8, String)> {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, number).unwrap();
    let mut names = Vec::new();
    for attribute in MftRecord::from_decoded(&image).unwrap().attributes() {
        let attribute = attribute.unwrap();
        if attribute.kind == ATTR_FILE_NAME {
            let value = attribute.resident_value().unwrap();
            let name: Vec<u16> =
                value[66..66 + 2 * value[64] as usize].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            names.push((u64_at(value, 0).unwrap(), value[65], String::from_utf16_lossy(&name)));
        }
    }
    names
}

/// Damaged copies of SLATE_SPOT_CRAFT_BASE plus their BadRecord command files,
/// written under SLATE_SPOT_CRAFT_OUT for windows_spotfix.py submit/spotfix.
#[test]
#[ignore = "requires SLATE_SPOT_CRAFT_BASE (read only) and SLATE_SPOT_CRAFT_OUT"]
fn craft_bad_record_cases() {
    let base = env_path("SLATE_SPOT_CRAFT_BASE");
    let out = env_path("SLATE_SPOT_CRAFT_OUT");
    std::fs::create_dir_all(&out).unwrap();
    let probe = clean_context(&base);
    let (file, runs) = mapped_file(&probe, 400, 1);
    let number = reference_number(file);
    println!("craft target frn={number} ref={file:#x} runs={runs:?} names={:?}", names_of(&probe, number));
    let command = command_record(Command::BadRecord, &file.to_le_bytes());
    let mut cases: Vec<(&str, Context<'_>)> = Vec::new();
    // header: a damaged signature; attributes stay readable.
    let mut context = clean_context(&base);
    poke_record(&mut context, number, 0, b"BAAD");
    cases.push(("header", context));
    // names: wrong SI reparse/sparse flags and a namespace without its partner.
    let mut context = clean_context(&base);
    edit_values(&mut context, number, ATTR_STANDARD_INFORMATION, &mut |value| {
        let flags = u32_at(value, 0x20)? | 0x400 | 0x200;
        value[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        Ok(())
    });
    edit_values(&mut context, number, ATTR_FILE_NAME, &mut |value| {
        if value[65] == 0 {
            value[65] = 1;
        }
        Ok(())
    });
    cases.push(("names", context));
    // lone: $DATA allocated size disagrees with its mapping (LoneFrsAllocationCheck2).
    let mut context = clean_context(&base);
    let mut staged = empty_plan(&base);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let (before, image) = family.members.get_mut(&file).unwrap();
        let at = ntfs_rs::record_edit::require(image, DATA, &[]).unwrap();
        let allocated = u64_at(image, at + 40).unwrap();
        ntfs_rs::record_edit::p64(image, at + 40, allocated + u64::from(context.boot.cluster_bytes)).unwrap();
        let mut after = image.clone();
        protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
        repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    cases.push(("lone", context));
    for (name, context) in &cases {
        let dir = out.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        materialize(context, &dir.join("damaged.img"));
        std::fs::write(dir.join("command.bin"), &command).unwrap();
        println!("crafted {name} -> {}", dir.display());
    }
}

/// Read-only description of record number in each image of
/// SLATE_SPOT_INSPECT (colon separated): header, MFT bit, attributes, names,
/// SI flags, cluster bits, parent $I30 entries naming it, full audit.
#[test]
#[ignore = "requires SLATE_SPOT_INSPECT images and SLATE_SPOT_INSPECT_RECORD"]
fn inspect_record_outcome() {
    let number: u64 = std::env::var("SLATE_SPOT_INSPECT_RECORD").unwrap().parse().unwrap();
    for image in std::env::split_paths(&std::env::var_os("SLATE_SPOT_INSPECT").unwrap()) {
        println!("== {}", image.display());
        let context = clean_context(&image);
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let slots = mft.stream(DATA, &[]).unwrap().initialized_size().unwrap() / u64::from(context.boot.record_bytes);
        let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
        let bit = bitmap_bit(&mut volume, mft.stream(ATTR_BITMAP, &[]).unwrap(), number, slots, &mut bits).unwrap();
        let mut raw = vec![0; context.boot.record_bytes as usize];
        volume.read_mft_record(&mft, number, &mut raw).unwrap();
        println!(
            "raw sig={:?} flags={:#x} seq={} links={} mft_bit={bit} zero={}",
            String::from_utf8_lossy(&raw[..4]),
            le16(&raw, 0x16),
            le16(&raw, 0x10),
            le16(&raw, 0x12),
            raw.iter().all(|b| *b == 0)
        );
        let mut decoded = raw.clone();
        if let Ok(record) = MftRecord::parse(&mut decoded, context.boot.bytes_per_sector) {
            for attribute in record.attributes() {
                let attribute = attribute.unwrap();
                let extra = if attribute.nonresident {
                    let runs = stream_runs(attribute).unwrap();
                    let mapped: Vec<_> = runs
                        .iter()
                        .filter_map(|r| {
                            r.lcn.map(|l| (l, r.len, bits_allocated(&image, context.boot, &context.plan, l, r.len)))
                        })
                        .collect();
                    format!(
                        "alloc={} data={} runs(lcn,len,bits)={mapped:?}",
                        attribute.allocated_size().unwrap(),
                        attribute.data_size().unwrap()
                    )
                } else {
                    let value = attribute.resident_value().unwrap();
                    match attribute.kind {
                        0x10 => format!("si_flags={:#x} sid={:?}", u32_at(value, 0x20).unwrap(), value.get(0x34..0x38)),
                        0x30 => format!(
                            "parent={:#x} ns={} name_len={} dup_flags={:#x} dup_alloc={} dup_size={}",
                            u64_at(value, 0).unwrap(),
                            value[65],
                            value[64],
                            u32_at(value, 0x38).unwrap(),
                            u64_at(value, 0x28).unwrap(),
                            u64_at(value, 0x30).unwrap()
                        ),
                        _ => format!("len={}", value.len()),
                    }
                };
                println!(
                    "  attr {:#x} id={} flags={:#x} nonres={} {extra}",
                    attribute.kind,
                    attribute.id,
                    attribute.flags().unwrap(),
                    attribute.nonresident
                );
            }
        } else {
            println!("  record does not parse");
        }
        drop(volume);
        // Parent $I30 entries naming the record.
        let upcase: std::rc::Rc<[u8]> = {
            let mut volume = context.volume().unwrap();
            let zero = checker::consistency::mft_image(&mut volume).unwrap();
            load_upcase(&mut volume, &MftRecord::from_decoded(&zero).unwrap()).unwrap().into()
        };
        for parent in [5_u64, 45] {
            let mut volume = context.volume().unwrap();
            let zero = checker::consistency::mft_image(&mut volume).unwrap();
            let mft = MftRecord::from_decoded(&zero).unwrap();
            let family = RepairFamily::load(&mut volume, &mft, parent).unwrap();
            match super::super::index::Edit::open(&mut volume, family, ntfs_rs::index_tree::I30, &upcase) {
                Ok(edit) => {
                    for entry in edit.entries.iter().filter(|e| reference_number(u64_at(e, 0).unwrap()) == number) {
                        let key = super::super::index::entry_key(entry);
                        println!(
                            "  parent {parent} entry ref={:#x} ns={} dup_flags={:#x} dup_size={}",
                            u64_at(entry, 0).unwrap(),
                            key[65],
                            u32_at(key, 0x38).unwrap(),
                            u64_at(key, 0x30).unwrap()
                        );
                    }
                }
                Err(error) => println!("  parent {parent} index: {error}"),
            }
        }
        let (passed, findings) = audit(&image, context.boot, &context.plan);
        println!("  audit_passed={passed}");
        for finding in findings.iter().take(10) {
            println!("  finding: {finding}");
        }
    }
}

// ----- BadRecord gaps -------------------------------------------------------

fn raw_record(context: &Context<'_>, number: u64) -> (Vec<u8>, bool) {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let slots = mft.stream(DATA, &[]).unwrap().initialized_size().unwrap() / u64::from(context.boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let bit = bitmap_bit(&mut volume, mft.stream(ATTR_BITMAP, &[]).unwrap(), number, slots, &mut bits).unwrap();
    let mut raw = vec![0; context.boot.record_bytes as usize];
    volume.read_mft_record(&mft, number, &mut raw).unwrap();
    (raw, bit)
}

fn parent_names(context: &Context<'_>, parent: u64, reference: u64) -> Vec<Vec<u8>> {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let upcase: std::rc::Rc<[u8]> = load_upcase(&mut volume, &mft).unwrap().into();
    let family = RepairFamily::load(&mut volume, &mft, parent).unwrap();
    let edit = super::super::index::Edit::open(&mut volume, family, ntfs_rs::index_tree::I30, &upcase).unwrap();
    edit.entries.iter().filter(|e| u64_at(e, 0).unwrap() == reference).cloned().collect()
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_record_header_damage() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, runs) = mapped_file(&context, 400, 1);
    let number = reference_number(file);
    let names = names_of(&context, number);
    let parent = reference_number(names[0].0);
    assert_eq!(parent_names(&context, parent, file).len(), names.len());
    poke_record(&mut context, number, 0, b"BAAD");
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let (raw, bit) = raw_record(&context, number);
    assert_eq!(&raw[..4], b"BAAD");
    assert_eq!(le16(&raw, 0x16) & 1, 0);
    assert!(!bit);
    for run in &runs {
        assert_eq!(bits(&context, run.lcn.unwrap(), run.len), 0, "owned clusters stay allocated");
    }
    assert!(parent_names(&context, parent, file).is_empty(), "directory entry stays");
    assert!(audit_context(&context));
    // Attributes unreadable too: the full check keeps it.
    let mut context = clean_context(&source);
    poke_record(&mut context, number, 0, b"BAAD");
    poke_record(&mut context, number, 0x38, &[0xee; 0x100]);
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "failed");
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_header frn={number} freed clusters={runs:?} parent={parent} audit=passed; unreadable attributes=failed");
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_record_hotfix() {
    let source = clean_source();
    let identity = source_identity(&source);
    let context = clean_context(&source);
    let record = u64::from(context.boot.record_bytes);
    let cluster = u64::from(context.boot.cluster_bytes);
    // A free slot whose cluster neighbours are in use, and an in-use record.
    let (file, _) = mapped_file(&context, 400, 1);
    let used = reference_number(file);
    let per_cluster = (cluster / record).max(1);
    let slots = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        MftRecord::from_decoded(&zero).unwrap().stream(DATA, &[]).unwrap().initialized_size().unwrap() / record
    };
    let free = (used + 1..slots).find(|&n| !raw_record(&context, n).1).unwrap();
    for (target, expected) in [(free, "fixed"), (used, "failed")] {
        let mut context = clean_context(&source);
        let group = target / per_cluster * per_cluster;
        let before: Vec<_> = (group..group + per_cluster).map(|n| raw_record(&context, n).0).collect();
        let span = &record_spans(&context, target)[0];
        let old_lcn = span.physical_offset / cluster;
        INJECTED_EIO.with(|f| f.borrow_mut().push((span.physical_offset, span.physical_offset + record)));
        let step = run(&mut context, Command::BadRecord, &target.to_le_bytes());
        INJECTED_EIO.with(|f| f.borrow_mut().clear());
        assert_eq!(step, expected);
        let moved = record_spans(&context, target)[0].physical_offset / cluster;
        assert_ne!(moved, old_lcn);
        assert_eq!(bad_mapping(&context, old_lcn), Some(old_lcn));
        assert_eq!(bits(&context, moved, 1), 1);
        for (n, old) in (group..group + per_cluster).zip(&before) {
            let (raw, bit) = raw_record(&context, n);
            if n == target {
                assert!(raw.iter().all(|b| *b == 0) && !bit, "record {n} not rewritten empty");
            } else {
                assert_eq!(&raw, old, "neighbour {n} not copied");
            }
        }
        let passed = audit_context(&context);
        assert_eq!(passed, expected == "fixed");
        println!(
            "synthetic_hotfix target={target} old_lcn={old_lcn} new_lcn={moved} step={step} audit_passed={passed}"
        );
    }
    assert_eq!(source_identity(&source), identity);
}

#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_record_names_and_lone() {
    let source = clean_source();
    let identity = source_identity(&source);
    let probe = clean_context(&source);
    let (file, runs) = mapped_file(&probe, 400, 1);
    let number = reference_number(file);
    let (_, data) = state(&probe, file);
    let names = names_of(&probe, number);
    // SI reparse/sparse bits without their attributes, a lone Win32 name.
    let mut context = clean_context(&source);
    edit_values(&mut context, number, ATTR_STANDARD_INFORMATION, &mut |value| {
        let flags = u32_at(value, 0x20)? | 0x600;
        value[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        Ok(())
    });
    edit_values(&mut context, number, ATTR_FILE_NAME, &mut |value| {
        value[65] = 1;
        Ok(())
    });
    let original_namespace = names[0].1;
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    assert_eq!(names_of(&context, number)[0].1, 0, "lone Win32 name is not POSIX");
    let (raw, _) = raw_record(&context, number);
    let mut decoded = raw.clone();
    let record = MftRecord::parse(&mut decoded, context.boot.bytes_per_sector).unwrap();
    let si = record.local_attribute(ATTR_STANDARD_INFORMATION, &[]).unwrap().unwrap().resident_value().unwrap();
    assert_eq!(u32_at(si, 0x20).unwrap() & 0x600, 0);
    assert_eq!(state(&context, file).1, data, "data changed");
    let passed = audit_context(&context);
    assert!(passed || original_namespace != 0);
    // $DATA allocated size disagrees with its mapping: deleted, clusters freed.
    let mut context = clean_context(&source);
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let (before, image) = family.members.get_mut(&file).unwrap();
        let at = e::require(image, DATA, &[]).unwrap();
        let allocated = u64_at(image, at + 40).unwrap();
        e::p64(image, at + 40, allocated + u64::from(context.boot.cluster_bytes)).unwrap();
        let mut after = image.clone();
        protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
        repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    for run in &runs {
        assert_eq!(bits(&context, run.lcn.unwrap(), run.len), 0);
    }
    let (raw, _) = raw_record(&context, number);
    let mut decoded = raw.clone();
    let record = MftRecord::parse(&mut decoded, context.boot.bytes_per_sector).unwrap();
    let data_attribute = record.local_attribute(DATA, &[]).unwrap().unwrap();
    assert!(!data_attribute.nonresident && data_attribute.resident_value().unwrap().is_empty());
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
    println!(
        "synthetic_names frn={number} audit_passed={passed}; synthetic_lone deleted $DATA freed={runs:?} audit=passed"
    );
}

/// An attribute-list family: an orphan $EA_INFORMATION (no $EA) in the base
/// with its list entry is purged and the list loses the entry
/// (SLATE_SPOT_RECORD_LISTED=image:record).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_LISTED=IMAGE:RECORD of an attribute-list family (read only)"]
fn synthetic_bad_record_listed_purge() {
    let spec = std::env::var("SLATE_SPOT_RECORD_LISTED").unwrap();
    let (image, number) = spec.rsplit_once(':').unwrap();
    let source = std::path::PathBuf::from(image);
    let number: u64 = number.parse().unwrap();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let file = reference_of(&context, number);
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        assert!(family.members.len() > 1, "not an attribute-list family");
        let (before, image) = family.members.get_mut(&file).unwrap();
        let attribute = StreamChange::resident(ATTR_EA_INFORMATION, &[], &[0; 8]).unwrap().attribute.unwrap();
        let at = e::insert(image, &attribute).unwrap();
        let id = le16(image, at + 14);
        let list_at = locate(image, ATTR_ATTRIBUTE_LIST, &[]).unwrap().unwrap();
        let list = e::resident_value(image, list_at).unwrap().to_vec();
        let mut entry = vec![0_u8; 32];
        entry[0..4].copy_from_slice(&ATTR_EA_INFORMATION.to_le_bytes());
        entry[4..6].copy_from_slice(&32_u16.to_le_bytes());
        entry[7] = 26;
        entry[16..24].copy_from_slice(&file.to_le_bytes());
        entry[24..26].copy_from_slice(&id.to_le_bytes());
        let mut rebuilt = Vec::new();
        let mut cursor = 0;
        let mut placed = false;
        while cursor < list.len() {
            let length = usize::from(le16(&list, cursor + 4));
            if !placed && u32_at(&list, cursor).unwrap() > ATTR_EA_INFORMATION {
                rebuilt.extend_from_slice(&entry);
                placed = true;
            }
            rebuilt.extend_from_slice(&list[cursor..cursor + length]);
            cursor += length;
        }
        if !placed {
            rebuilt.extend_from_slice(&entry);
        }
        e::set_resident_value(image, list_at, &rebuilt).unwrap();
        let mut after = image.clone();
        protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
        repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    let damaged = audit(context.source, context.boot, &context.plan).1;
    println!("damaged findings={damaged:?}");
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, number).unwrap();
        assert!(MftRecord::from_decoded(&image).unwrap().local_attribute(ATTR_EA_INFORMATION, &[]).unwrap().is_none());
    }
    let after = audit(context.source, context.boot, &context.plan).1;
    println!("after findings={after:?}");
    assert!(after.iter().all(|finding| damaged.contains(finding) && !finding.starts_with("ea-")));
    assert_eq!(after.len() + 1, damaged.len());
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_listed_purge frn={number} purged $EA_INFORMATION from an attribute-list family; only the fixture cross-link remains");
}

fn name_value(parent: u64, name: &str, namespace: u8) -> Vec<u8> {
    let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut value = vec![0; NAME_HEADER];
    value[NAME_PARENT..NAME_PARENT + 8].copy_from_slice(&parent.to_le_bytes());
    value[NAME_LENGTH] = (units.len() / 2) as u8;
    value[NAME_NAMESPACE] = namespace;
    value.extend(units);
    value
}

/// DeleteDuplicateFileNames: exact twins (parent and name, any namespace)
/// keep the base record's copy; a case difference is no duplicate.
#[test]
fn duplicate_file_names_keep_the_base_copy() {
    let (base, extension, parent) = (40_u64 | 1 << 48, 41_u64 | 1 << 48, 5_u64 | 5 << 48);
    let names = vec![
        (extension, 3, name_value(parent, "A.TXT", 3)),
        (base, 4, name_value(parent, "A.TXT", 3)),
        (base, 5, name_value(parent, "A.TXT", 3)),
    ];
    let fixes = name_fixes(&names, base, &[]).unwrap();
    let deleted: Vec<usize> =
        fixes.iter().filter_map(|(index, fix)| matches!(fix, NameFix::DeleteDuplicate).then_some(*index)).collect();
    assert_eq!(deleted, [2, 0]);
    assert!(fixes.iter().all(|(_, fix)| matches!(fix, NameFix::DeleteDuplicate)));
    let differs = vec![(base, 3, name_value(parent, "ab", 0)), (base, 4, name_value(parent, "AB", 0))];
    assert!(name_fixes(&differs, base, &[]).unwrap().is_empty());
}

fn sds_sync_mirror(context: &mut Context<'_>, from: u64, to: u64) {
    let mut staged = empty_plan(context.source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, 9).unwrap();
        let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
        let mut primary = vec![0; (to - from) as usize];
        volume.read_attribute(sds, from, &mut primary).unwrap();
        stage_overwrite(&mut volume, sds, sds_layout::PRIMARY_REGION_BYTES + from, &primary, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
}

fn sds_sizes(context: &Context<'_>) -> (u64, u64) {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, 9).unwrap();
    let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
    (sds.data_size().unwrap(), sds.allocated_size().unwrap())
}

/// GenerateUsedNotFoundEntries growing $SDS: a stream ending on a block
/// boundary, and a last primary half without room, both put CANNED #4 at
/// the start of a new 512 KiB block; the allocation grows to hold it.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_canned_descriptor_grows_sds() {
    let source = clean_source();
    let identity = source_identity(&source);
    let base = clean_context(&source);
    let (file, _) = mapped_file(&base, 23, 1);
    let number = reference_number(file);
    let (size, _) = sds_sizes(&base);
    let half = sds_layout::PRIMARY_REGION_BYTES;
    let block = size & !(sds_layout::PAIR_BYTES - 1);
    let used = size - block - half;
    for (case, end) in [("boundary", block + sds_layout::PAIR_BYTES), ("full-half", block + half + half - 0x40)] {
        let mut context = base.fork().unwrap();
        assert_eq!(set_sds_sizes(&mut context, end, Some(end)).unwrap(), None);
        sds_sync_mirror(&mut context, block + used, block + (end - block - half));
        assert!(audit_context(&context), "{case}: prepared $SDS does not audit");
        assert!(set_security_id(&mut context, number, 0x7777));
        let many = [file; 5];
        export(&context, &format!("sds-{case}"), Command::InvalidSecurityId, &sid_payload(0x7777, &many));
        assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(0x7777, &many)), "fixed", "{case}");
        let (grown, allocated) = sds_sizes(&context);
        let next = block + sds_layout::PAIR_BYTES;
        assert_eq!(grown, next + half + 0x80, "{case}");
        assert!(allocated >= grown);
        let mut header = [0; SDS_HEADER_BYTES];
        {
            let mut volume = context.volume().unwrap();
            let zero = checker::consistency::mft_image(&mut volume).unwrap();
            let mft = MftRecord::from_decoded(&zero).unwrap();
            let image = checked_family_image(&mut volume, &mft, 9).unwrap();
            let sds = MftRecord::from_decoded(&image).unwrap().stream(DATA, SDS_STREAM).unwrap();
            volume.read_attribute(sds, next, &mut header).unwrap();
        }
        assert_eq!(u32_at(&header, sds_layout::SECURITY_ID_OFFSET).unwrap(), 0x7777, "{case}");
        assert_eq!(u64_at(&header, sds_layout::OFFSET_OFFSET).unwrap(), next, "{case}");
        assert!(audit_context(&context), "{case}");
        assert_eq!(run(&mut context, Command::SecurityEntry, &next.to_le_bytes()), "clean", "{case}");
        // The spot walk of a block that is no longer last meets the zero tail
        // after its entries as damage (VerifySecurityDescriptorBlock with a
        // length under 512 KiB, 180077c4b -> 1800785dd): Windows zero-fills
        // what is already zero and reports a fix.
        assert_eq!(run(&mut context, Command::SecurityEntry, &block.to_le_bytes()), "fixed", "{case}");
        assert!(audit_context(&context), "{case}");
        println!("synthetic_canned_growth case={case} size={grown:#x} allocated={allocated:#x} audit=passed");
    }
    assert_eq!(source_identity(&source), identity);
}

/// CrossLink with $Boot, which cannot move: the user file takes the copy
/// whatever order the command names them in.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_cross_link_with_fixed_system_stream() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let boot_file = reference_of(&context, system_record::BOOT);
    let (boot_runs, boot_bytes) = state(&context, boot_file);
    let boot_lcn = boot_runs[0].lcn.unwrap();
    let count = boot_runs[0].len.min(2);
    let (copy, copy_runs) = mapped_file(&context, 23, 1 + count);
    let b_lcn = copy_runs[0].lcn.unwrap();
    let (_, copy_original) = state(&context, copy);
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let replacement = [ntfs_rs::runlist::Extent { vcn: 1, len: count, lcn: Some(boot_lcn) }];
        stage_remap(&mut volume, &mft, reference_number(copy), DATA, &[], 1, count, &replacement, &mut staged)
            .unwrap()
            .unwrap();
    }
    context.commit(staged).unwrap();
    set_clusters(&mut context, b_lcn + 1, count, false).unwrap();
    let payload = [
        attribute_payload(copy, DATA, &[]),
        extent_payload(1, boot_lcn, count as u32),
        attribute_payload(boot_file, DATA, &[]),
        extent_payload(0, boot_lcn, count as u32),
    ]
    .concat();
    export(&context, "crosslink-boot", Command::CrossLink, &payload);
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "fixed");
    let (boot_after_runs, boot_after) = state(&context, boot_file);
    let (copy_after_runs, copy_after) = state(&context, copy);
    assert_eq!(boot_after_runs, boot_runs, "$Boot moved");
    assert_eq!(boot_after, boot_bytes);
    let cluster = context.boot.cluster_bytes as usize;
    let shared = count as usize * cluster;
    assert_eq!(copy_after[cluster..cluster + shared], boot_bytes[..shared]);
    assert_eq!(copy_after[..cluster], copy_original[..cluster]);
    assert!(lcns(&boot_after_runs).is_disjoint(&lcns(&copy_after_runs)));
    assert!(audit_context(&context));
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "clean");
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_crosslink_boot copy={} audit=passed", reference_number(copy));
}

/// CrossLink and BadClusters on $LogFile, a system stream that can move.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_movable_system_stream() {
    let source = clean_source();
    let identity = source_identity(&source);
    let base = clean_context(&source);
    let log = reference_of(&base, system_record::LOG);
    let (log_runs, log_bytes) = state(&base, log);
    let log_lcn = log_runs[0].lcn.unwrap();
    let cluster = u64::from(base.boot.cluster_bytes);
    let vcn = 8;
    assert!(log_runs[0].len > vcn + 2);
    // Cross-link: the keeper user file and $LogFile VCNs 8..10 share clusters.
    let mut context = base.fork().unwrap();
    let (keeper, keeper_runs) = mapped_file(&context, 23, 2);
    let a_lcn = keeper_runs[0].lcn.unwrap();
    let (_, keeper_bytes) = state(&context, keeper);
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let replacement = [ntfs_rs::runlist::Extent { vcn, len: 2, lcn: Some(a_lcn) }];
        stage_remap(&mut volume, &mft, system_record::LOG, DATA, &[], vcn, 2, &replacement, &mut staged)
            .unwrap()
            .unwrap();
    }
    context.commit(staged).unwrap();
    set_clusters(&mut context, log_lcn + vcn, 2, false).unwrap();
    let payload = [
        attribute_payload(keeper, DATA, &[]),
        extent_payload(0, a_lcn, 2),
        attribute_payload(log, DATA, &[]),
        extent_payload(vcn, a_lcn, 2),
    ]
    .concat();
    export(&context, "crosslink-log", Command::CrossLink, &payload);
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "fixed");
    let (keeper_after_runs, keeper_after) = state(&context, keeper);
    let (log_after_runs, log_after) = state(&context, log);
    assert_eq!(keeper_after_runs, keeper_runs);
    assert_eq!(keeper_after, keeper_bytes);
    let at = (vcn * cluster) as usize;
    assert_eq!(log_after[at..at + 2 * cluster as usize], keeper_bytes[..2 * cluster as usize]);
    assert!(lcns(&keeper_after_runs).is_disjoint(&lcns(&log_after_runs)));
    assert!(audit_context(&context));
    // BadClusters: $LogFile VCN 8 unreadable is hotfixed; $Boot is not moved.
    let mut context = base.fork().unwrap();
    let payload = [attribute_payload(log, DATA, &[]), extent_payload(vcn, 0, 1)].concat();
    let bad = (log_lcn + vcn) * cluster;
    INJECTED_EIO.with(|faults| faults.borrow_mut().push((bad, bad + 512)));
    let step = run(&mut context, Command::BadClusters, &payload);
    INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
    assert_eq!(step, "fixed");
    let (after_runs, after) = state(&context, log);
    let moved = after_runs.iter().find(|run| run.vcn <= vcn && vcn < run.vcn + run.len).unwrap();
    assert_ne!(moved.lcn.unwrap() + (vcn - moved.vcn), log_lcn + vcn);
    assert_eq!(after[..at], log_bytes[..at]);
    assert_eq!(bad_mapping(&context, log_lcn + vcn), Some(log_lcn + vcn));
    assert!(audit_context(&context));
    let boot_file = reference_of(&base, system_record::BOOT);
    let (boot_runs, _) = state(&base, boot_file);
    let mut context = base.fork().unwrap();
    let payload = [attribute_payload(boot_file, DATA, &[]), extent_payload(0, 0, 1)].concat();
    let bad = boot_runs[0].lcn.unwrap() * cluster + 512;
    INJECTED_EIO.with(|faults| faults.borrow_mut().push((bad, bad + 512)));
    let step = run(&mut context, Command::BadClusters, &payload);
    INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
    assert_eq!(step, "failed");
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_movable_system log_lcn={log_lcn} audit=passed");
}

/// Add `attribute` to the base record of a listed family with its list entry
/// (synthetic damage for the listed-family cases).
fn add_listed(image: &mut Vec<u8>, file: u64, attribute: &[u8]) {
    let kind = u32_at(attribute, 0).unwrap();
    let at = e::insert(image, attribute).unwrap();
    let id = le16(image, at + 14);
    let list_at = locate(image, ATTR_ATTRIBUTE_LIST, &[]).unwrap().unwrap();
    let list = e::resident_value(image, list_at).unwrap().to_vec();
    let entry =
        ntfs_rs::attrlist::ListEntry { kind, first_vcn: 0, file_reference: file, attribute_id: id, name_utf16le: &[] };
    let mut encoded = vec![0; entry.encoded_len().unwrap()];
    entry.encode(&mut encoded).unwrap();
    let mut cursor = 0;
    while cursor < list.len() && u32_at(&list, cursor).unwrap() <= kind {
        cursor += usize::from(le16(&list, cursor + 4));
    }
    let rebuilt = [&list[..cursor], &encoded, &list[cursor..]].concat();
    e::set_resident_value(image, list_at, &rebuilt).unwrap();
}

/// An attribute-list family whose inline $SECURITY_DESCRIPTOR is invalid:
/// it is purged and CANNED #4 inserted with its list entry
/// (SLATE_SPOT_RECORD_LISTED=image:record).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_LISTED=IMAGE:RECORD of an attribute-list family (read only)"]
fn synthetic_bad_record_listed_canned_descriptor() {
    let spec = std::env::var("SLATE_SPOT_RECORD_LISTED").unwrap();
    let (image, number) = spec.rsplit_once(':').unwrap();
    let source = std::path::PathBuf::from(image);
    let number: u64 = number.parse().unwrap();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let file = reference_of(&context, number);
    let baseline = audit(context.source, context.boot, &context.plan).1;
    let mut staged = empty_plan(&source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let (before, image) = family.members.get_mut(&file).unwrap();
        assert!(locate(image, ATTR_ATTRIBUTE_LIST, &[]).unwrap().is_some(), "not an attribute-list family");
        match locate(image, ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[]).unwrap() {
            Some(at) => {
                let start = e::resident_value_offset(image, at).unwrap();
                let length = u32_at(image, at + 16).unwrap() as usize;
                image[start..start + length].fill(0xee);
            }
            None => {
                let bad = StreamChange::resident(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[], &[0xee; 24])
                    .unwrap()
                    .attribute
                    .unwrap();
                add_listed(image, file, &bad);
            }
        }
        let mut after = image.clone();
        protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
        repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
    export(&context, "listed-canned", Command::BadRecord, &file.to_le_bytes());
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, number).unwrap();
        let record = MftRecord::from_decoded(&image).unwrap();
        let inline = record.local_attribute(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &[]).unwrap().unwrap();
        assert_eq!(inline.resident_value().unwrap(), &CANNED_SECURITY_4[..]);
    }
    // Only the source's own findings (split-head's 442/444 cross-link) remain.
    assert_eq!(audit(context.source, context.boot, &context.plan).1, baseline);
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_listed_canned frn={number} audit=passed");
}

/// An exact twin of a file's $FILE_NAME in its base record, with the link
/// count as it was ("duplicate-name") or counting the twin as a link
/// ("duplicate-name-linked"): BadRecord deletes one copy
/// (DeleteDuplicateFileNames) and leaves the index alone.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_bad_record_duplicate_name() {
    let source = clean_source();
    let identity = source_identity(&source);
    for (case, linked) in [("duplicate-name", false), ("duplicate-name-linked", true)] {
        let mut context = clean_context(&source);
        let (file, _) = mapped_file(&context, 400, 1);
        let number = reference_number(file);
        let names = names_of(&context, number);
        let mut staged = empty_plan(&source);
        {
            let mut volume = context.volume().unwrap();
            let zero = checker::consistency::mft_image(&mut volume).unwrap();
            let mft = MftRecord::from_decoded(&zero).unwrap();
            let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
            let (before, image) = family.members.get_mut(&file).unwrap();
            let at = e::require(image, ATTR_FILE_NAME, &[]).unwrap();
            let twin = image[at..at + e::attr_len(image, at).unwrap()].to_vec();
            e::insert(image, &twin).unwrap();
            if linked {
                let links = le16(image, ntfs_rs::mft::record_layout::LINK_COUNT_OFFSET) + 1;
                e::p16(image, ntfs_rs::mft::record_layout::LINK_COUNT_OFFSET, links).unwrap();
            }
            let mut after = image.clone();
            protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
            repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged)
                .unwrap();
        }
        context.commit(staged).unwrap();
        assert_eq!(names_of(&context, number).len(), names.len() + 1);
        export(&context, case, Command::BadRecord, &file.to_le_bytes());
        assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed", "{case}");
        assert_eq!(names_of(&context, number), names, "{case}");
        assert!(audit_context(&context), "{case}");
        assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean", "{case}");
        println!("synthetic_duplicate_name case={case} frn={number} audit=passed");
    }
    assert_eq!(source_identity(&source), identity);
}

/// Insert `attribute` into the base record of `number` (synthetic damage).
fn insert_into_base(context: &mut Context<'_>, number: u64, attribute: &[u8], links: u16) {
    let mut staged = empty_plan(context.source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let (before, image) = family.members.get_mut(&family.reference).unwrap();
        e::insert(image, attribute).unwrap();
        let count = le16(image, ntfs_rs::mft::record_layout::LINK_COUNT_OFFSET) + links;
        e::p16(image, ntfs_rs::mft::record_layout::LINK_COUNT_OFFSET, count).unwrap();
        let mut after = image.clone();
        protect_mft_record(&mut after, context.boot.bytes_per_sector).unwrap();
        repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), number, before, &after, &mut staged).unwrap();
    }
    context.commit(staged).unwrap();
}

/// FrsVerify without the fix flag, as AllocateRecord calls it: an exact twin
/// FILE_NAME (Sort deletes both) or an invalid inline descriptor
/// (VerifyAndFixFrsSd) makes the record corrupt and the command fail, as the
/// Windows runs did ("unexpected corruption"); FILE_NAMEs merely out of value
/// order do not (Windows run probe/order: no corruption found).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_read_only_verify() {
    let source = clean_source();
    let identity = source_identity(&source);
    let probe = clean_context(&source);
    let (file, runs) = mapped_file(&probe, 400, 1);
    let number = reference_number(file);
    let lcn = runs[0].lcn.unwrap();
    let payload = [attribute_payload(file, DATA, &[]), extent_payload(0, lcn, 1)].concat();
    let name = {
        let mut volume = probe.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let image = checked_family_image(&mut volume, &mft, number).unwrap();
        let at = e::require(&image, ATTR_FILE_NAME, &[]).unwrap();
        image[at..at + e::attr_len(&image, at).unwrap()].to_vec()
    };
    let lower_parent = {
        let mut name = name.clone();
        let value = usize::from(le16(&name, 20));
        name[value..value + 8].copy_from_slice(&(system_record::ROOT | 5 << 48).to_le_bytes());
        name
    };
    for (case, expected) in [("twin", "failed"), ("descriptor", "failed"), ("order", "fixed")] {
        let mut context = clean_context(&source);
        match case {
            "twin" => insert_into_base(&mut context, number, &name, 0),
            "order" => insert_into_base(&mut context, number, &lower_parent, 1),
            _ => edit_values(&mut context, number, ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, &mut |value| {
                value.fill(0xee);
                Ok(())
            }),
        }
        set_clusters(&mut context, lcn, 1, false).unwrap();
        assert_eq!(run(&mut context, Command::AllocateRecord, &payload), expected, "{case}");
        assert_eq!(bits(&context, lcn, 1), u64::from(expected == "fixed"), "{case}");
    }
    assert_eq!(source_identity(&source), identity);
    println!("synthetic_read_only_verify frn={number} twin=failed descriptor=failed order=fixed");
}

// ----- Families without room (InsertExternalAttributeRecord, SaveAttributeList) -----

/// Filler stream names (resident named $DATA).
fn filler_name(index: usize) -> Vec<u8> {
    format!("f{index:03}").encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn filler(index: usize, value: usize) -> Vec<u8> {
    StreamChange::resident(DATA, &filler_name(index), &vec![0x46; value]).unwrap().attribute.unwrap()
}

/// The resident value that makes a named filler leave `leave` bytes of `room`.
fn filler_value(room: usize, leave: usize) -> usize {
    room.saturating_sub(leave + 32) & !7
}

fn free_room(image: &[u8]) -> usize {
    e::capacity(image).unwrap() - e::used(image).unwrap()
}

/// Edit `number`'s family with the spot repair's own editor and publish it
/// (fixture crafting).
fn craft_family(
    context: &mut Context<'_>,
    number: u64,
    edit: &mut dyn FnMut(&mut Members, &mut Volume<PlannedImage<'_, RepairPlan>>, &MftRecord<'_>) -> io::Result<()>,
) {
    let mut staged = empty_plan(context.source);
    let effects = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = Members::load(&mut volume, &mft, number).unwrap();
        edit(&mut family, &mut volume, &mft).unwrap();
        family.stage(&mut volume, &mft, &mut staged).unwrap()
    };
    context.commit(staged).unwrap();
    effects.publish(context).unwrap();
}

/// The inline descriptor becomes 24 invalid bytes (VerifyAndFixFrsSd purges
/// it and inserts CANNED #4, 128 bytes as an attribute).
fn bad_descriptor(
    family: &mut Members,
    volume: &mut Volume<PlannedImage<'_, RepairPlan>>,
    mft: &MftRecord<'_>,
) -> io::Result<()> {
    let sd = ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR;
    match family.find(sd, &[])?[..] {
        [(member, id)] => {
            let at = family.offset(member, id)?;
            e::set_resident_value(&mut family.map.get_mut(&member).unwrap().1, at, &[0xee; 24])?;
        }
        [] => {
            let bad = StreamChange::resident(sd, &[], &[0xee; 24])?.attribute.unwrap();
            family.insert(volume, mft, &bad)?;
        }
        _ => panic!("several descriptors"),
    }
    Ok(())
}

/// Fill one member so `leave` bytes stay free.
fn fill_member(
    family: &mut Members,
    volume: &mut Volume<PlannedImage<'_, RepairPlan>>,
    mft: &MftRecord<'_>,
    member: u64,
    index: usize,
    leave: usize,
) -> io::Result<()> {
    let value = filler_value(free_room(&family.map[&member].1), leave);
    if value > 0 {
        family.insert_into(volume, mft, member, &filler(index, value))?;
    }
    Ok(())
}

/// Physical layout of a family: per member, (kind, name, id, first VCN of a
/// nonresident piece); and the list's residency and (kind, member) rows.
type Layout = (Vec<(u64, Vec<(u32, String, u16, Option<u64>)>)>, Option<(bool, Vec<(u32, u64)>)>);

fn layout(context: &Context<'_>, number: u64) -> Layout {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
    let mut members = Vec::new();
    let mut list = None;
    for (&reference, (_, image)) in &family.members {
        let mut rows = Vec::new();
        for attribute in MftRecord::from_decoded(image).unwrap().attributes() {
            let attribute = attribute.unwrap();
            let name = String::from_utf16_lossy(
                &attribute
                    .name_utf16le()
                    .unwrap()
                    .chunks_exact(2)
                    .map(|u| u16::from_le_bytes([u[0], u[1]]))
                    .collect::<Vec<_>>(),
            );
            if attribute.kind == ATTR_ATTRIBUTE_LIST {
                let bytes = if attribute.nonresident {
                    let mut value = vec![0; attribute.data_size().unwrap() as usize];
                    volume.read_attribute(attribute, 0, &mut value).unwrap();
                    value
                } else {
                    attribute.resident_value().unwrap().to_vec()
                };
                let rows = ntfs_rs::attrlist::AttributeList::new(&bytes)
                    .map(|entry| entry.map(|entry| (entry.kind, reference_number(entry.file_reference))).unwrap())
                    .collect();
                list = Some((attribute.nonresident, rows));
            }
            let vcn = attribute.nonresident.then(|| attribute.first_vcn().unwrap());
            rows.push((attribute.kind, name, attribute.id, vcn));
        }
        members.push((reference_number(reference), rows));
    }
    (members, list)
}

/// The records AllocateFileRecordSegment hands out from a fresh hint: free
/// records from a cluster's worth of records on, less the lowest free one.
fn windows_new_records(context: &Context<'_>, count: usize) -> Vec<u64> {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let slots = mft.stream(DATA, &[]).unwrap().initialized_size().unwrap() / u64::from(context.boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let bitmap = mft.stream(ATTR_BITMAP, &[]).unwrap();
    let free: Vec<u64> = (1..slots)
        .filter(|&n| !bitmap_bit(&mut volume, bitmap, n, slots, &mut bits).unwrap())
        .take(count + 8)
        .collect();
    let hint = u64::from(context.boot.cluster_bytes) / u64::from(context.boot.record_bytes);
    free.iter().skip(1).copied().filter(|&n| n >= hint).take(count).collect()
}

fn member_holds(layout: &Layout, number: u64, kind: u32) -> bool {
    layout.0.iter().any(|(member, rows)| *member == number && rows.iter().any(|row| row.0 == kind))
}

/// A list-less base with no room for CANNED #4: Windows creates the list,
/// takes a new extension record (AllocateFileRecordSegment), and saves the
/// list (resident, else nonresident, then moving the largest base attribute).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_full_base_takes_an_extension() {
    let source = clean_source();
    let identity = source_identity(&source);
    let probe = clean_context(&source);
    let (file, _) = mapped_file(&probe, 400, 1);
    let number = reference_number(file);
    let predicted = windows_new_records(&probe, 2);
    let mut context = clean_context(&source);
    super::super::family::reset_mft_hint();
    craft_family(&mut context, number, &mut |family, volume, mft| {
        assert!(!family.listed(), "file already has an attribute list");
        bad_descriptor(family, volume, mft)?;
        let base = family.reference;
        fill_member(family, volume, mft, base, 0, 8)
    });
    assert_eq!(free_room(&raw_family_base(&context, number)), 8);
    export(&context, "full-base", Command::BadRecord, &file.to_le_bytes());
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let after = layout(&context, number);
    println!("full-base frn={number} predicted={predicted:?} layout={after:?}");
    let (_, list) = after.1.clone().expect("an attribute list");
    assert!(list.contains(&(ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR, predicted[0])));
    assert!(member_holds(&after, predicted[0], ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR));
    let (raw, bit) = raw_record(&context, predicted[0]);
    assert!(bit);
    assert_eq!(le16(&raw, ntfs_rs::mft::record_layout::SEQUENCE_OFFSET), predicted[0] as u16);
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
}

/// An attribute-list family whose base and every extension are full: CANNED
/// #4 takes a new extension record and the resident list its entry.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_full_family_takes_an_extension() {
    let source = clean_source();
    let identity = source_identity(&source);
    let probe = clean_context(&source);
    let (file, _) = mapped_file(&probe, 400, 1);
    let number = reference_number(file);
    let mut context = clean_context(&source);
    super::super::family::reset_mft_hint();
    // A listed family: a stream just too large for the base goes to an
    // extension, leaving the base room for a resident list.
    craft_family(&mut context, number, &mut |family, volume, mft| {
        let room = free_room(&family.map[&family.reference].1);
        family.insert(volume, mft, &filler(0, room.saturating_sub(320)))?;
        let room = free_room(&family.map[&family.reference].1);
        family.insert(volume, mft, &filler(1, room + 8))?;
        Ok(())
    });
    let crafted = layout(&context, number);
    println!("full-family listed={crafted:?}");
    assert!(crafted.1.as_ref().is_some_and(|(nonresident, _)| !nonresident), "{crafted:?}");
    assert!(audit_context(&context), "crafted family does not audit");
    let predicted = windows_new_records(&context, 1);
    // Damage: an invalid descriptor and every extension full.
    craft_family(&mut context, number, &mut |family, volume, mft| {
        bad_descriptor(family, volume, mft)?;
        let children: Vec<u64> = family.map.keys().copied().filter(|&m| m != family.reference).collect();
        for (index, member) in children.into_iter().enumerate() {
            fill_member(family, volume, mft, member, index + 2, 8)?;
        }
        Ok(())
    });
    // The base filler (at least its 32-byte header) and its 40-byte list
    // entry leave under 80 bytes: with the purged 48-byte descriptor that
    // is still short of CANNED #4's 128.
    craft_family(&mut context, number, &mut |family, volume, mft| {
        let base = family.reference;
        let room = free_room(&family.map[&base].1);
        let length = room.saturating_sub(80).max(32) & !7;
        family.insert_into(volume, mft, base, &filler(9, length - 32))
    });
    let before = layout(&context, number);
    println!("full-family crafted={before:?}");
    assert!(before.1.as_ref().is_some_and(|(nonresident, _)| !nonresident), "{before:?}");
    assert!(free_room(&raw_family_base(&context, number)) < 80);
    export(&context, "full-family", Command::BadRecord, &file.to_le_bytes());
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let after = layout(&context, number);
    println!("full-family frn={number} predicted={predicted:?} layout={after:?}");
    assert!(member_holds(&after, predicted[0], ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR));
    assert_eq!(after.0.len(), before.0.len() + 1);
    assert!(after.1.as_ref().is_some_and(|(nonresident, _)| !nonresident));
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
}

/// A family whose attribute list is nonresident: CANNED #4 lands in an
/// extension with room and the list's clusters are rewritten.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_nonresident_list_takes_an_entry() {
    let source = clean_source();
    let identity = source_identity(&source);
    let probe = clean_context(&source);
    let (file, _) = mapped_file(&probe, 400, 1);
    let number = reference_number(file);
    let mut context = clean_context(&source);
    super::super::family::reset_mft_hint();
    craft_family(&mut context, number, &mut |family, volume, mft| {
        for index in 0..48 {
            family.insert(volume, mft, &filler(index, 160))?;
        }
        Ok(())
    });
    let crafted = layout(&context, number);
    assert!(crafted.1.as_ref().is_some_and(|(nonresident, _)| *nonresident), "{crafted:?}");
    assert!(audit_context(&context), "crafted family does not audit");
    craft_family(&mut context, number, &mut |family, volume, mft| {
        bad_descriptor(family, volume, mft)?;
        let base = family.reference;
        fill_member(family, volume, mft, base, 100, 8)
    });
    let before = layout(&context, number);
    println!("nonresident-list crafted={before:?}");
    export(&context, "nonresident-list", Command::BadRecord, &file.to_le_bytes());
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let after = layout(&context, number);
    println!("nonresident-list frn={number} layout={after:?}");
    let (nonresident, rows) = after.1.clone().unwrap();
    assert!(nonresident);
    assert_eq!(rows.len(), before.1.as_ref().unwrap().1.len());
    assert!(rows.iter().any(|row| row.0 == ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR));
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
}

fn raw_family_base(context: &Context<'_>, number: u64) -> Vec<u8> {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
    family.members[&family.reference].1.clone()
}

/// $SDS split into two pieces (base and an extension) grows: InsertIntoFile
/// purges both pieces and stores the mapping again in pieces that fit an
/// empty record (here one, back in the base); the emptied extension is freed.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_split_sds_grows() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, _) = mapped_file(&context, 23, 1);
    let number = reference_number(file);
    let (size, _) = sds_sizes(&context);
    let half = sds_layout::PRIMARY_REGION_BYTES;
    let block = size & !(sds_layout::PAIR_BYTES - 1);
    let used = size - block - half;
    let end = block + sds_layout::PAIR_BYTES;
    super::super::family::reset_mft_hint();
    assert_eq!(set_sds_sizes(&mut context, end, Some(end)).unwrap(), None);
    sds_sync_mirror(&mut context, block + used, block + (end - block - half));
    // Fragment $SDS: one cluster in the middle moves, then the mapping is split.
    let (runs, _) = sds_state(&context);
    let middle = runs.iter().map(|run| run.len).sum::<u64>() / 2;
    let moved = free_run(&context, 1);
    let mut staged = empty_plan(context.source);
    {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let old = lcn_at(&runs, middle).unwrap().0.unwrap();
        stage_clusters(&mut volume, Some(old), moved, 1, &mut staged).unwrap();
        let replacement = [Extent { vcn: middle, len: 1, lcn: Some(moved) }];
        let effects =
            stage_remap(&mut volume, &mft, 9, DATA, SDS_STREAM, middle, 1, &replacement, &mut staged).unwrap().unwrap();
        assert!(effects.claimed.is_empty());
    }
    context.commit(staged).unwrap();
    let old = lcn_at(&runs, middle).unwrap().0.unwrap();
    set_clusters(&mut context, moved, 1, true).unwrap();
    set_clusters(&mut context, old, 1, false).unwrap();
    craft_family(&mut context, 9, &mut |family, volume, mft| {
        let (stream, pieces) = family.stream(DATA, SDS_STREAM)?.unwrap();
        assert_eq!(pieces, 1);
        assert!(stream.runs.len() >= 3, "{:?}", stream.runs);
        family.store_split(volume, mft, &stream, &[2])
    });
    let split = layout(&context, 9);
    println!("sds-split crafted={split:?}");
    assert_eq!(split.0.iter().filter(|(_, rows)| rows.iter().any(|row| row.1 == "$SDS")).count(), 2);
    assert!(audit_context(&context), "split $SDS does not audit");
    assert!(set_security_id(&mut context, number, 0x7777));
    let many = [file; 5];
    export(&context, "sds-split", Command::InvalidSecurityId, &sid_payload(0x7777, &many));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(0x7777, &many)), "fixed");
    let after = layout(&context, 9);
    println!("sds-split layout={after:?}");
    let (grown, allocated) = sds_sizes(&context);
    assert_eq!(grown, end + half + 0x80);
    assert!(allocated >= grown);
    assert_eq!(after.0.len(), 1, "the emptied extension is freed");
    let extension = split.0.iter().map(|(member, _)| *member).find(|&member| member != 9).unwrap();
    assert!(!raw_record(&context, extension).1);
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
}

/// Move one $SDS cluster to the lowest free one (copied), through
/// stage_remap. The vacated cluster stays allocated; returns it.
fn move_sds_cluster(context: &mut Context<'_>, vcn: u64) -> u64 {
    let (runs, _) = sds_state(context);
    let old = lcn_at(&runs, vcn).unwrap().0.unwrap();
    let moved = free_run(context, 1);
    let mut staged = empty_plan(context.source);
    let effects = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        stage_clusters(&mut volume, Some(old), moved, 1, &mut staged).unwrap();
        let replacement = [Extent { vcn, len: 1, lcn: Some(moved) }];
        stage_remap(&mut volume, &mft, 9, DATA, SDS_STREAM, vcn, 1, &replacement, &mut staged).unwrap().unwrap()
    };
    context.commit(staged).unwrap();
    set_clusters(context, moved, 1, true).unwrap();
    effects.publish(context).unwrap();
    old
}

fn sds_pieces(layout: &Layout) -> usize {
    layout.0.iter().map(|(_, rows)| rows.iter().filter(|row| row.1 == "$SDS").count()).sum()
}

/// $SDS fragmented until its mapping no longer fits one record: stage_remap
/// stores it as InsertIntoFile does (PartitionExtentList), first out of the
/// full $Secure base into a new extension record, then in several pieces;
/// a canned descriptor written past its end stores every piece again.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_fragmented_sds_grows() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, _) = mapped_file(&context, 23, 1);
    let number = reference_number(file);
    let (size, _) = sds_sizes(&context);
    let half = sds_layout::PRIMARY_REGION_BYTES;
    let block = size & !(sds_layout::PAIR_BYTES - 1);
    let used = size - block - half;
    // Two empty 512 KiB blocks follow the last one, so the stream has
    // clusters enough to fragment past one record's mapping.
    let end = block + 3 * sds_layout::PAIR_BYTES;
    super::super::family::reset_mft_hint();
    assert_eq!(set_sds_sizes(&mut context, end, Some(end)).unwrap(), None);
    sds_sync_mirror(&mut context, block + used, block + sds_layout::PAIR_BYTES - half);
    let clusters = end / u64::from(context.boot.cluster_bytes);
    let mut vcn = 1;
    let mut vacated = Vec::new();
    while sds_pieces(&layout(&context, 9)) < 2 {
        assert!(vcn < clusters, "$SDS never needed a second piece");
        vacated.push(move_sds_cluster(&mut context, vcn));
        vcn += 2;
    }
    for lcn in vacated {
        set_clusters(&mut context, lcn, 1, false).unwrap();
    }
    let fragmented = layout(&context, 9);
    let (runs, _) = sds_state(&context);
    println!("sds-fragmented runs={} pieces={} layout={fragmented:?}", runs.len(), sds_pieces(&fragmented));
    assert!(audit_context(&context), "fragmented $SDS does not audit");
    // A remap across the two pieces' boundary (as CrossLink or BadClusters
    // makes) stores the stream again.
    let boundary = fragmented
        .0
        .iter()
        .flat_map(|(_, rows)| rows.iter())
        .filter_map(|row| row.3.filter(|&v| row.1 == "$SDS" && v > 0))
        .min()
        .unwrap();
    {
        let (runs, _) = sds_state(&context);
        let fresh = free_run(&context, 2);
        let mut staged = empty_plan(context.source);
        let effects = {
            let mut volume = context.volume().unwrap();
            let zero = checker::consistency::mft_image(&mut volume).unwrap();
            let mft = MftRecord::from_decoded(&zero).unwrap();
            for (index, vcn) in [boundary - 1, boundary].into_iter().enumerate() {
                let old = lcn_at(&runs, vcn).unwrap().0.unwrap();
                stage_clusters(&mut volume, Some(old), fresh + index as u64, 1, &mut staged).unwrap();
            }
            let replacement = [Extent { vcn: boundary - 1, len: 2, lcn: Some(fresh) }];
            stage_remap(&mut volume, &mft, 9, DATA, SDS_STREAM, boundary - 1, 2, &replacement, &mut staged)
                .unwrap()
                .unwrap()
        };
        context.commit(staged).unwrap();
        set_clusters(&mut context, fresh, 2, true).unwrap();
        for vcn in [boundary - 1, boundary] {
            set_clusters(&mut context, lcn_at(&runs, vcn).unwrap().0.unwrap(), 1, false).unwrap();
        }
        effects.publish(&mut context).unwrap();
        let (remapped, _) = sds_state(&context);
        assert_eq!(lcn_at(&remapped, boundary - 1).unwrap().0, Some(fresh));
        assert_eq!(lcn_at(&remapped, boundary).unwrap().0, Some(fresh + 1));
        println!("sds-fragmented straddle vcn={} layout={:?}", boundary - 1, layout(&context, 9));
        assert!(audit_context(&context), "straddling remap does not audit");
    }
    assert!(set_security_id(&mut context, number, 0x7777));
    let many = [file; 5];
    export(&context, "sds-fragmented", Command::InvalidSecurityId, &sid_payload(0x7777, &many));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(0x7777, &many)), "fixed");
    let after = layout(&context, 9);
    let (grown, allocated) = sds_sizes(&context);
    println!("sds-fragmented size={grown:#x} allocated={allocated:#x} pieces={} layout={after:?}", sds_pieces(&after));
    assert!(allocated >= grown && grown >= end);
    assert!(sds_pieces(&after) >= 2);
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
}

// ----- $MFT growth, $MFT's own family, compressed streams --------------------

type FamilyStream = super::super::family::Stream;

/// $MFT's mapping, data and initialized sizes, and bitmap bytes as the
/// merged table image holds them.
fn table_state(context: &Context<'_>) -> (Vec<Extent>, u64, u64, Vec<u8>) {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let data = mft.stream(DATA, &[]).unwrap();
    let runs = DataRuns::new(data.data_runs().unwrap(), 0).collect::<ntfs_rs::Result<Vec<_>>>().unwrap();
    let bitmap = mft.stream(ATTR_BITMAP, &[]).unwrap();
    let mut bits = vec![0; bitmap.data_size().unwrap() as usize];
    volume.read_attribute(bitmap, 0, &mut bits).unwrap();
    (runs, data.data_size().unwrap(), data.initialized_size().unwrap(), bits)
}

fn free_records(context: &Context<'_>) -> u64 {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    Members::free_records(&mut volume, &mft).unwrap()
}

/// Free bytes of an empty FILE record.
fn empty_room(context: &Context<'_>) -> usize {
    let mut image = vec![0; context.boot.record_bytes as usize];
    e::format_empty(&mut image, 99).unwrap();
    free_room(&image)
}

/// Fill every free MFT record but the lowest with extension records of one
/// user file (listed filler attributes): AllocateFileRecordSegment holds the
/// lowest free record, so the next record a family takes grows the MFT.
fn fill_mft(context: &mut Context<'_>, filler_file: u64) {
    let free = free_records(context);
    let value = filler_value(empty_room(context), 8);
    craft_family(context, reference_number(filler_file), &mut |family, volume, mft| {
        for index in 0..free as usize - 1 {
            family.insert(volume, mft, &filler(100 + index, value))?;
        }
        Ok(())
    });
    assert_eq!(free_records(context), 1);
}

/// The audit finds nothing but the target's planted invalid descriptor.
fn audit_but_descriptor(context: &Context<'_>, number: u64) -> bool {
    let (_, findings) = audit(context.source, context.boot, &context.plan);
    let planted = format!("security-invalid record=Some({number})");
    for finding in &findings {
        println!("finding: {finding}");
    }
    findings.iter().all(|finding| finding.starts_with(&planted))
}

/// The target of the full-MFT cases: a list-less user file whose base keeps
/// 8 bytes free after its descriptor turns invalid (BadRecord then needs a
/// new extension record for CANNED #4).
fn full_target(context: &mut Context<'_>) -> u64 {
    let (file, _) = mapped_file(context, 400, 1);
    super::super::family::reset_mft_hint();
    craft_family(context, reference_number(file), &mut |family, volume, mft| {
        assert!(!family.listed(), "file already has an attribute list");
        bad_descriptor(family, volume, mft)?;
        let base = family.reference;
        fill_member(family, volume, mft, base, 0, 8)
    });
    file
}

/// A full MFT: AllocateFileRecordSegment finds only the held record, so
/// Extend grows $MFT's $DATA by eight records (contiguous after its last
/// cluster), the bitmap by one quad-word, and the new extension record is
/// the first grown one; the other grown records are zero.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_full_mft_grows() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let file = full_target(&mut context);
    let number = reference_number(file);
    let (filler_file, _) = mapped_file(&context, 23, 1);
    assert_ne!(filler_file, file);
    fill_mft(&mut context, filler_file);
    let (runs, size, _, bitmap) = table_state(&context);
    let record = u64::from(context.boot.record_bytes);
    let slots = size / record;
    println!("mft-full crafted slots={slots} runs={runs:?} bitmap_bytes={}", bitmap.len());
    assert!(audit_but_descriptor(&context, number), "full MFT does not audit");
    export(&context, "mft-full", Command::BadRecord, &file.to_le_bytes());
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let (grown_runs, grown, initialized, grown_bitmap) = table_state(&context);
    let after = layout(&context, number);
    println!(
        "mft-full grown_runs={grown_runs:?} size={grown:#x} initialized={initialized:#x} bitmap_bytes={} layout={after:?}",
        grown_bitmap.len()
    );
    assert_eq!(grown, size + 8 * record);
    assert_eq!(initialized, grown);
    assert_eq!(grown_bitmap.len() as u64, (slots + 8).div_ceil(8).next_multiple_of(8));
    assert!(member_holds(&after, slots, ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR));
    let (raw, bit) = raw_record(&context, slots);
    assert!(bit);
    assert_eq!(le16(&raw, ntfs_rs::mft::record_layout::SEQUENCE_OFFSET), slots as u16);
    for other in slots + 1..slots + 8 {
        let (raw, bit) = raw_record(&context, other);
        assert!(!bit && raw.iter().all(|byte| *byte == 0), "grown record {other} is not zero");
    }
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
}

/// A full MFT whose next cluster is taken and whose base record is crowded:
/// the grown $DATA has two runs, InsertMftDataIntoFile's first piece (the
/// base's free space less 0xB8) holds one, and the other goes to record 15
/// (InsertExternalAttributeRecord's $MFT rule), with a new attribute list.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_full_mft_splits_its_mapping() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let file = full_target(&mut context);
    let number = reference_number(file);
    let (filler_file, _) = mapped_file(&context, 23, 1);
    assert_ne!(filler_file, file);
    crowd_mft_split(&mut context, filler_file);
    fill_mft(&mut context, filler_file);
    println!("mft-split crafted table={:?}", layout(&context, 0));
    assert!(audit_but_descriptor(&context, number), "crowded full MFT does not audit");
    export(&context, "mft-split", Command::BadRecord, &file.to_le_bytes());
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let (grown_runs, grown, ..) = table_state(&context);
    let table = layout(&context, 0);
    println!("mft-split grown_runs={grown_runs:?} size={grown:#x} table={table:?}");
    assert_eq!(grown_runs.len(), 2);
    assert!(member_holds(&table, 15, DATA), "the second piece is not in record 15");
    assert!(table.1.is_some(), "$MFT has no attribute list");
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
}

/// A compressed stream in four pieces is cross-linked with $Boot over its
/// first two pieces' boundary: CrossLink copies the shared clusters and
/// InsertIntoFile
/// stores the stream again in pieces that fit an empty record (three, the
/// later ones one run short of full: PartitionExtentList's leading hole).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_compressed_stream_splits() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    // $Boot keeps its clusters (Windows copies them for the other side only
    // when A is $Boot; any other keeper deletes B's stream).
    let keeper = reference_of(&context, system_record::BOOT);
    let (boot_runs, _) = state(&context, keeper);
    let a_lcn = boot_runs[0].lcn.unwrap();
    assert!(boot_runs[0].len >= 2);
    // A user file (the low records include $Extend\$RmMetadata's logs, which
    // Windows recreates when it mounts the volume).
    let (copy, old_runs) = mapped_file(&context, 400, 1);
    let cluster = u64::from(context.boot.cluster_bytes);
    let (units, unit_clusters, shared_unit) = (420_u64, 16_u64, 60_u64);
    let base = free_run(&context, units + 1);
    let mut runs = Vec::new();
    for unit in 0..units {
        let vcn = unit * unit_clusters;
        if unit == shared_unit {
            runs.push(Extent { vcn, len: 1, lcn: Some(base + unit) });
            runs.push(Extent { vcn: vcn + 1, len: 1, lcn: Some(a_lcn) });
            runs.push(Extent { vcn: vcn + 2, len: 1, lcn: Some(a_lcn + 1) });
            runs.push(Extent { vcn: vcn + 3, len: 1, lcn: Some(base + units) });
            runs.push(Extent { vcn: vcn + 4, len: unit_clusters - 4, lcn: None });
        } else {
            runs.push(Extent { vcn, len: 1, lcn: Some(base + unit) });
            runs.push(Extent { vcn: vcn + 1, len: unit_clusters - 1, lcn: None });
        }
    }
    let index_of = |unit: u64| (2 * unit + if unit > shared_unit { 3 } else { 0 }) as usize;
    let cuts = [index_of(shared_unit) + 2, index_of(200), index_of(340)];
    let size = units * unit_clusters * cluster;
    let stream = FamilyStream {
        kind: DATA,
        name: Vec::new(),
        flags: 0x0001,
        unit: 4,
        runs,
        allocated: size,
        data: size,
        initialized: size,
    };
    craft_family(&mut context, reference_number(copy), &mut |family, volume, mft| {
        family.store_split(volume, mft, &stream, &cuts)
    });
    set_clusters(&mut context, base, units + 1, true).unwrap();
    for run in &old_runs {
        if let Some(lcn) = run.lcn {
            set_clusters(&mut context, lcn, run.len, false).unwrap();
        }
    }
    let crafted = layout(&context, reference_number(copy));
    let pieces = |layout: &Layout| -> usize {
        layout.0.iter().map(|(_, rows)| rows.iter().filter(|row| row.0 == DATA && row.1.is_empty()).count()).sum()
    };
    println!("compressed-split crafted pieces={} layout={crafted:?}", pieces(&crafted));
    assert_eq!(pieces(&crafted), 4);
    let (_, findings) = audit(context.source, context.boot, &context.plan);
    println!("compressed-split planted={findings:?}");
    assert!(findings.iter().all(|finding| finding.starts_with("cross-linked-clusters")));
    let shared = shared_unit * unit_clusters + 1;
    let payload = [
        attribute_payload(copy, DATA, &[]),
        extent_payload(shared, a_lcn, 2),
        attribute_payload(keeper, DATA, &[]),
        extent_payload(0, a_lcn, 2),
    ]
    .concat();
    export(&context, "compressed-split", Command::CrossLink, &payload);
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "fixed");
    let after = layout(&context, reference_number(copy));
    let after_runs = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = Members::load(&mut volume, &mft, reference_number(copy)).unwrap();
        family.stream(DATA, &[]).unwrap().unwrap().0.runs
    };
    println!("compressed-split pieces={} layout={after:?}", pieces(&after));
    assert_eq!(pieces(&after), 3);
    let moved = lcn_at(&after_runs, shared).unwrap().0.unwrap();
    assert_ne!(moved, a_lcn);
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::CrossLink, &payload), "clean");
    assert_eq!(source_identity(&source), identity);
}

/// $SDS fragmented past two records' mapping, then grown: InsertIntoFile
/// stores it in three or more pieces, the later ones one run short of full
/// (PartitionExtentList's extent list starts with a hole before the
/// remainder's first VCN).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_sds_three_pieces() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (file, _) = mapped_file(&context, 23, 1);
    let number = reference_number(file);
    let (size, _) = sds_sizes(&context);
    let half = sds_layout::PRIMARY_REGION_BYTES;
    let block = size & !(sds_layout::PAIR_BYTES - 1);
    let used = size - block - half;
    let end = block + 6 * sds_layout::PAIR_BYTES;
    super::super::family::reset_mft_hint();
    assert_eq!(set_sds_sizes(&mut context, end, Some(end)).unwrap(), None);
    sds_sync_mirror(&mut context, block + used, block + sds_layout::PAIR_BYTES - half);
    let clusters = end / u64::from(context.boot.cluster_bytes);
    let mut vcn = 1;
    let mut vacated = Vec::new();
    while sds_pieces(&layout(&context, 9)) < 3 {
        assert!(vcn < clusters, "$SDS never needed a third piece");
        vacated.push(move_sds_cluster(&mut context, vcn));
        vcn += 2;
    }
    for lcn in vacated {
        set_clusters(&mut context, lcn, 1, false).unwrap();
    }
    let fragmented = layout(&context, 9);
    println!("sds-three crafted pieces={} layout={fragmented:?}", sds_pieces(&fragmented));
    assert!(audit_context(&context), "fragmented $SDS does not audit");
    assert!(set_security_id(&mut context, number, 0x7777));
    let many = [file; 5];
    export(&context, "sds-three", Command::InvalidSecurityId, &sid_payload(0x7777, &many));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::InvalidSecurityId, &sid_payload(0x7777, &many)), "fixed");
    let after = layout(&context, 9);
    println!("sds-three pieces={} layout={after:?}", sds_pieces(&after));
    assert!(sds_pieces(&after) >= 3);
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
}

/// With SLATE_SPOT_EXPORT set, write the unreadable volume byte ranges of a
/// case (NAME/bad.txt, "start end" per line) for the Windows guest's blkdebug.
fn export_bad(name: &str, ranges: &[(u64, u64)]) {
    let Some(root) = std::env::var_os("SLATE_SPOT_EXPORT") else { return };
    let text: String = ranges.iter().map(|(start, end)| format!("{start} {end}\n")).collect();
    std::fs::write(std::path::Path::new(&root).join(name).join("bad.txt"), text).unwrap();
}

/// A compressed stream in four pieces cut where PartitionExtentList would
/// not cut it, with one unreadable data cluster: BadClusters hotfixes the
/// cluster (Hotfix) and stores the stream again (InsertIntoFile), so its
/// pieces are cut anew, each with the compressed header and its own
/// compressed size.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_compressed_bad_clusters() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    // A user file (the low records include $Extend\$RmMetadata's logs, which
    // Windows recreates when it mounts the volume).
    let (copy, old_runs) = mapped_file(&context, 400, 1);
    let cluster = u64::from(context.boot.cluster_bytes);
    let (units, unit_clusters, bad_unit) = (420_u64, 16_u64, 100_u64);
    let base = free_run(&context, units);
    let mut runs = Vec::new();
    for unit in 0..units {
        let vcn = unit * unit_clusters;
        runs.push(Extent { vcn, len: 1, lcn: Some(base + unit) });
        runs.push(Extent { vcn: vcn + 1, len: unit_clusters - 1, lcn: None });
    }
    let size = units * unit_clusters * cluster;
    let stream = FamilyStream {
        kind: DATA,
        name: Vec::new(),
        flags: 0x0001,
        unit: 4,
        runs,
        allocated: size,
        data: size,
        initialized: size,
    };
    craft_family(&mut context, reference_number(copy), &mut |family, volume, mft| {
        family.store_split(volume, mft, &stream, &[2 * 60, 2 * 200, 2 * 340])
    });
    set_clusters(&mut context, base, units, true).unwrap();
    for run in &old_runs {
        if let Some(lcn) = run.lcn {
            set_clusters(&mut context, lcn, run.len, false).unwrap();
        }
    }
    let pieces = |layout: &Layout| -> usize {
        layout.0.iter().map(|(_, rows)| rows.iter().filter(|row| row.0 == DATA && row.1.is_empty()).count()).sum()
    };
    let crafted = layout(&context, reference_number(copy));
    println!("compressed-bad crafted pieces={} layout={crafted:?}", pieces(&crafted));
    assert_eq!(pieces(&crafted), 4);
    assert!(audit_context(&context), "compressed fixture does not audit");
    let vcn = bad_unit * unit_clusters;
    let bad_lcn = base + bad_unit;
    let bad = [(bad_lcn * cluster, (bad_lcn + 1) * cluster)];
    let payload = [attribute_payload(copy, DATA, &[]), extent_payload(vcn, 0, 1)].concat();
    export(&context, "compressed-bad", Command::BadClusters, &payload);
    export_bad("compressed-bad", &bad);
    super::super::family::reset_mft_hint();
    INJECTED_EIO.with(|faults| *faults.borrow_mut() = bad.to_vec());
    let step = run(&mut context, Command::BadClusters, &payload);
    INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
    assert_eq!(step, "fixed");
    let after = layout(&context, reference_number(copy));
    let after_runs = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = Members::load(&mut volume, &mft, reference_number(copy)).unwrap();
        family.stream(DATA, &[]).unwrap().unwrap().0.runs
    };
    println!("compressed-bad pieces={} layout={after:?}", pieces(&after));
    // Windows (2026-11-30, blkdebug EIO on the cluster): three pieces from
    // VCN 0, 2817 and 5649, in records 21, 22 and 23.
    let starts: Vec<u64> = after
        .0
        .iter()
        .flat_map(|(_, rows)| rows.iter())
        .filter_map(|row| row.3.filter(|_| row.0 == DATA && row.1.is_empty()))
        .collect();
    assert_eq!(pieces(&after), 3);
    assert!(starts.contains(&2817) && starts.contains(&5649), "{starts:?}");
    // The first piece carries the stream's total compressed size (Windows
    // writes its own clusters there and then fails its own check).
    let mapped: u64 = after_runs.iter().filter(|run| run.lcn.is_some()).map(|run| run.len).sum();
    let head_size = {
        let mut volume = context.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = Members::load(&mut volume, &mft, reference_number(copy)).unwrap();
        let (member, at) = family.located(DATA, &[]).unwrap().unwrap();
        u64_at(&family.map[&member].1, at + af::COMPRESSED_SIZE_OFFSET).unwrap()
    };
    assert_eq!(head_size, mapped * cluster);
    assert_ne!(lcn_at(&after_runs, vcn).unwrap().0, Some(bad_lcn));
    assert_eq!(bad_mapping(&context, bad_lcn), Some(bad_lcn));
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
}

/// Crowd $MFT's base with a named $LOGGED_UTILITY_STREAM so that `left`
/// bytes stay free once its $DATA leaves it (InsertMftDataIntoFile's view).
fn crowd_table(context: &mut Context<'_>, left: usize) {
    craft_family(context, 0, &mut |family, volume, mft| {
        let base = family.map[&family.reference].1.clone();
        let (_, at) = family.located(DATA, &[])?.unwrap();
        let length = free_room(&base) + e::attr_len(&base, at)? - left;
        let value = vec![0x46; length - 0x20];
        let crowd = StreamChange::resident(ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, &filler_name(0), &value)?
            .attribute
            .unwrap();
        assert_eq!(crowd.len(), length);
        family.insert(volume, mft, &crowd).map(|_| ())
    });
}

/// Crowd $MFT's base with its own resident attribute list (exempt from the
/// 0x73-byte reserve): a large filler moves to a new extension, small
/// listed fillers join it until no more than `left` bytes would stay free
/// once $MFT's $DATA leaves the base.
fn crowd_table_list(context: &mut Context<'_>, left: usize) {
    craft_family(context, 0, &mut |family, volume, mft| {
        let big = StreamChange::resident(ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, &filler_name(0), &[0x46; 600])?
            .attribute
            .unwrap();
        let child = family.insert(volume, mft, &big)?;
        assert_ne!(child, family.reference, "the large filler stayed in the base");
        let base = family.map[&family.reference].1.clone();
        let (_, at) = family.located(DATA, &[])?.unwrap();
        let data = e::attr_len(&base, at)?;
        let used = e::used(&base)?;
        let capacity = e::capacity(&base)?;
        let mut index = 1;
        loop {
            let list = (0x18 + family.list_len()?.unwrap()).next_multiple_of(8);
            if capacity - used - list + data <= left {
                break;
            }
            let small =
                StreamChange::resident(ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, &filler_name(index), &[0x46; 8])?
                    .attribute
                    .unwrap();
            family.insert_into(volume, mft, child, &small)?;
            index += 1;
        }
        Ok(())
    });
}

/// An unreadable free MFT record: HotfixMftData moves its $MFT cluster
/// (neighbours copied, the record rewritten empty, the old cluster to
/// $BadClus) and NTFS_MFT_FILE::Flush stores $MFT's $DATA again through
/// InsertMftDataIntoFile: in the base (plain), split with the rest in
/// record 15 when the base is crowded (split), or after MftMakeNonResident
/// moves $MFT's resident attribute list out of a base it crowds (list).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_mft_hotfix_mapping() {
    let source = clean_source();
    let identity = source_identity(&source);
    for case in ["mft-hotfix", "mft-hotfix-split", "mft-hotfix-list"] {
        let mut context = clean_context(&source);
        match case {
            "mft-hotfix-split" => crowd_table(&mut context, 0xb8 + 8),
            "mft-hotfix-list" => crowd_table_list(&mut context, 0xb8),
            _ => {}
        }
        let record = u64::from(context.boot.record_bytes);
        let cluster = u64::from(context.boot.cluster_bytes);
        let (file, _) = mapped_file(&context, 400, 1);
        let slots = table_state(&context).1 / record;
        let target = (reference_number(file) + 1..slots).find(|&n| !raw_record(&context, n).1).unwrap();
        let span = &record_spans(&context, target)[0];
        let old_lcn = span.physical_offset / cluster;
        let bad = [(span.physical_offset, span.physical_offset + record)];
        assert!(audit_context(&context), "{case}: crafted volume does not audit");
        // With its sequence number Windows' hotfix fails (see hotfix_logged);
        // here the record is hotfixed the same way as with sequence 0.
        let logged = (target | (1 << 48)).to_le_bytes();
        let mut sequenced = context.fork().unwrap();
        super::super::family::reset_mft_hint();
        INJECTED_EIO.with(|faults| *faults.borrow_mut() = bad.to_vec());
        let with_sequence = run(&mut sequenced, Command::BadRecord, &logged);
        INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
        assert_eq!(with_sequence, "fixed", "{case}");
        let sequenced = format!("{:?}", (table_state(&sequenced), layout(&sequenced, 0)));
        let payload = target.to_le_bytes();
        export(&context, case, Command::BadRecord, &payload);
        export_bad(case, &bad);
        super::super::family::reset_mft_hint();
        INJECTED_EIO.with(|faults| *faults.borrow_mut() = bad.to_vec());
        let step = run(&mut context, Command::BadRecord, &payload);
        INJECTED_EIO.with(|faults| faults.borrow_mut().clear());
        assert_eq!(step, "fixed", "{case}");
        let (runs, ..) = table_state(&context);
        let table = layout(&context, 0);
        println!("{case} target={target} old_lcn={old_lcn} runs={runs:?} table={table:?}");
        assert_eq!(runs.len(), 3, "{case}");
        assert_eq!(bad_mapping(&context, old_lcn), Some(old_lcn));
        assert_eq!(format!("{:?}", (table_state(&context), layout(&context, 0))), sequenced, "{case}");
        match case {
            "mft-hotfix" => assert_eq!(table.0.len(), 1),
            "mft-hotfix-split" => assert!(member_holds(&table, 15, DATA)),
            _ => assert_eq!(table.1.as_ref().map(|list| list.0), Some(true), "$MFT's list stayed resident"),
        }
        assert!(audit_context(&context), "{case}");
    }
    assert_eq!(source_identity(&source), identity);
}

/// $MFT's bitmap made resident in its base record (its cluster freed).
fn make_bitmap_resident(context: &mut Context<'_>) {
    let mut freed = Vec::new();
    craft_family(context, 0, &mut |family, volume, mft| {
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let mut bytes = vec![0; bitmap.data_size()? as usize];
        volume.read_attribute(bitmap, 0, &mut bytes)?;
        freed = DataRuns::new(bitmap.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
        let resident = StreamChange::resident(ATTR_BITMAP, &[], &bytes)?.attribute.unwrap();
        family.store_resident(volume, mft, &resident).map(|_| ())
    });
    for run in freed {
        set_clusters(context, run.lcn.unwrap(), run.len, false).unwrap();
    }
}

fn bitmap_resident(context: &Context<'_>) -> bool {
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    !MftRecord::from_decoded(&zero).unwrap().stream(ATTR_BITMAP, &[]).unwrap().nonresident
}

/// A resident $MFT bitmap: AllocateFileRecordSegment takes the new
/// extension record from its bits, and its bit is set in the record that
/// holds the bitmap; on a full MFT the grown bitmap stays resident, one
/// quad-word longer (NTFS_BITMAP::Write).
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_resident_mft_bitmap() {
    let source = clean_source();
    let identity = source_identity(&source);
    for case in ["mft-resident", "mft-resident-full"] {
        let mut context = clean_context(&source);
        make_bitmap_resident(&mut context);
        assert!(bitmap_resident(&context));
        let file = full_target(&mut context);
        let number = reference_number(file);
        if case == "mft-resident-full" {
            let (filler_file, _) = mapped_file(&context, 23, 1);
            fill_mft(&mut context, filler_file);
        }
        let record = u64::from(context.boot.record_bytes);
        let (_, size, _, bitmap) = table_state(&context);
        let slots = size / record;
        assert!(audit_but_descriptor(&context, number), "{case}: crafted volume does not audit");
        export(&context, case, Command::BadRecord, &file.to_le_bytes());
        super::super::family::reset_mft_hint();
        assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed", "{case}");
        let (_, grown, _, grown_bitmap) = table_state(&context);
        let after = layout(&context, number);
        println!("{case} slots={slots} size={grown:#x} bitmap_bytes={} layout={after:?}", grown_bitmap.len());
        assert!(bitmap_resident(&context), "{case}");
        let new = after.0.iter().map(|(member, _)| reference_number(*member)).find(|&n| n != number).unwrap();
        assert!(member_holds(&after, new, ntfs_rs::mft::ATTR_SECURITY_DESCRIPTOR), "{case}");
        assert!(raw_record(&context, new).1, "{case}: record {new} has no bit");
        if case == "mft-resident-full" {
            assert_eq!(new, slots);
            assert_eq!(grown, size + 8 * record);
            assert_eq!(grown_bitmap.len() as u64, (slots + 8).div_ceil(8).next_multiple_of(8));
        } else {
            assert_eq!((grown, grown_bitmap.len()), (size, bitmap.len()));
        }
        assert!(audit_context(&context), "{case}");
        super::super::family::reset_mft_hint();
        assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean", "{case}");
    }
    assert_eq!(source_identity(&source), identity);
}

/// Record 15 becomes an extension of `owner`, holding one listed filler.
fn foreign_record_15(context: &mut Context<'_>, owner: u64) {
    craft_family(context, reference_number(owner), &mut |family, volume, mft| {
        family.insert_at(volume, mft, 15, &filler(90, 64)).map(|_| ())
    });
}

fn lowest_free(context: &Context<'_>) -> u64 {
    (16..).find(|&n| !raw_record(context, n).1).unwrap()
}

/// The full-MFT case whose grown mapping splits (mft-split), with record 15
/// an extension of another file: Windows overwrites it; here that file
/// keeps it and the second piece of $MFT's $DATA goes where Windows puts it
/// once record 15 is taken, the lowest free record.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_mft_record_15_foreign() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let file = full_target(&mut context);
    let number = reference_number(file);
    let (filler_file, _) = mapped_file(&context, 23, 1);
    crowd_mft_split(&mut context, filler_file);
    foreign_record_15(&mut context, filler_file);
    fill_mft(&mut context, filler_file);
    let lowest = lowest_free(&context);
    let owner_before = raw_record(&context, 15).0;
    println!("mft-record15 crafted lowest={lowest} table={:?}", layout(&context, 0));
    assert!(audit_but_descriptor(&context, number), "crafted volume does not audit");
    export(&context, "mft-record15", Command::BadRecord, &file.to_le_bytes());
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let (grown_runs, ..) = table_state(&context);
    let table = layout(&context, 0);
    println!("mft-record15 grown_runs={grown_runs:?} table={table:?}");
    assert_eq!(grown_runs.len(), 2);
    assert!(member_holds(&table, lowest, DATA), "the second piece is not in record {lowest}");
    assert_eq!(raw_record(&context, 15).0, owner_before, "record 15 changed");
    assert!(audit_context(&context));
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "clean");
    assert_eq!(source_identity(&source), identity);
}

/// mft-split's crafting: the cluster after $MFT goes to `filler_file`, and
/// $MFT's base keeps 0xB8 + 8 bytes once its $DATA leaves it.
fn crowd_mft_split(context: &mut Context<'_>, filler_file: u64) {
    take_next_cluster(context, filler_file);
    crowd_table(context, 0xb8 + 8);
}

/// The cluster after $MFT's last one goes to `filler_file`.
fn take_next_cluster(context: &mut Context<'_>, filler_file: u64) {
    let cluster = u64::from(context.boot.cluster_bytes);
    let (runs, ..) = table_state(context);
    let last = runs.last().unwrap();
    let next = last.lcn.unwrap() + last.len;
    assert_eq!(bits(context, next, 1), 0, "the cluster after $MFT is in use");
    craft_family(context, reference_number(filler_file), &mut |family, volume, mft| {
        let stream = FamilyStream {
            kind: DATA,
            name: filler_name(0),
            flags: 0,
            unit: 0,
            runs: vec![Extent { vcn: 0, len: 1, lcn: Some(next) }],
            allocated: cluster,
            data: cluster,
            initialized: cluster,
        };
        family.store_stream(volume, mft, &stream)
    });
    set_clusters(context, next, 1, true).unwrap();
}

/// $MFT grows again while its own records are written: a full MFT, a family
/// edit that takes seven of the eight grown records (only the record
/// AllocateFileRecordSegment holds is left), and a flush that must move
/// $MFT's bitmap out of its crowded base (the second piece of its $DATA has
/// no record: record 15 is another file's and the lowest free record lies
/// past what the earlier pieces map; $MFT's list is nonresident, as the
/// NTFS driver leaves it, and its one child is full). Extend runs during the
/// flush, and the flush runs again with the new size, as NTFS_MFT_FILE::
/// Flush loops; the second pass finds room for the mapping in the base.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_mft_regrows_during_flush() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let (target, _) = mapped_file(&context, 400, 1);
    let (filler_file, _) = mapped_file(&context, 23, 1);
    take_next_cluster(&mut context, filler_file);
    let full = filler_value(empty_room(&context), 8);
    craft_family(&mut context, 0, &mut |family, volume, mft| {
        let big = StreamChange::resident(ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, &filler_name(100), &vec![0x46; full])?
            .attribute
            .unwrap();
        let child = family.insert(volume, mft, &big)?;
        assert_ne!(child, family.reference, "the large filler stayed in the base");
        assert!(family.list_to_nonresident(volume, mft)?);
        Ok(())
    });
    // Strategy 0 then holds one run, and the bitmap no longer fits the base
    // once the whole mapping is there.
    crowd_table(&mut context, 0xc0);
    foreign_record_15(&mut context, filler_file);
    fill_mft(&mut context, filler_file);
    let value = filler_value(empty_room(&context), 8);
    let lowest = lowest_free(&context);
    craft_family(&mut context, reference_number(filler_file), &mut |family, volume, mft| {
        family.insert_at(volume, mft, lowest, &filler(300, value)).map(|_| ())
    });
    assert_eq!(free_records(&context), 0);
    let record = u64::from(context.boot.record_bytes);
    let (_, size, ..) = table_state(&context);
    let slots = size / record;
    assert!(audit_context(&context), "crafted volume does not audit");
    super::super::family::reset_mft_hint();
    craft_family(&mut context, reference_number(target), &mut |family, volume, mft| {
        for index in 0..7 {
            family.insert(volume, mft, &filler(400 + index, value))?;
        }
        Ok(())
    });
    let (grown_runs, grown, initialized, bitmap) = table_state(&context);
    let table = layout(&context, 0);
    println!("mft-regrow slots={slots} grown_runs={grown_runs:?} size={grown:#x} table={table:?}");
    assert_eq!(grown, size + 16 * record);
    assert_eq!(initialized, grown);
    assert_eq!(bitmap.len() as u64, (slots + 16).div_ceil(8).next_multiple_of(8));
    let bitmap_member = table
        .0
        .iter()
        .find(|(_, attributes)| attributes.iter().any(|a| a.0 == ATTR_BITMAP))
        .map(|(member, _)| reference_number(*member))
        .unwrap();
    assert!(bitmap_member >= slots + 8, "$MFT's bitmap is in record {bitmap_member}");
    for number in slots..slots + 16 {
        let (raw, bit) = raw_record(&context, number);
        assert_eq!(bit, raw.iter().any(|b| *b != 0), "grown record {number}");
    }
    assert!(audit_context(&context));
    assert_eq!(source_identity(&source), identity);
}

/// Closing flush (settle_table) growing $MFT on a full MFT (with both a
/// nonresident and a resident $MFT bitmap): a crowded base forces $MFT's
/// bitmap into a new extension record during the closing flush itself, so
/// Extend runs inside settle_table and the closing flush absorbs the growth.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_mft_grows_during_closing_flush() {
    let source = clean_source();
    let identity = source_identity(&source);
    for resident in [false, true] {
        let mut context = clean_context(&source);
        if resident {
            make_bitmap_resident(&mut context);
            assert!(bitmap_resident(&context));
        }
        let (filler_file, _) = mapped_file(&context, 23, 1);
        take_next_cluster(&mut context, filler_file);
        let full = filler_value(empty_room(&context), 8);
        craft_family(&mut context, 0, &mut |family, volume, mft| {
            let big =
                StreamChange::resident(ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, &filler_name(100), &vec![0x46; full])?
                    .attribute
                    .unwrap();
            let child = family.insert(volume, mft, &big)?;
            assert_ne!(child, family.reference);
            assert!(family.list_to_nonresident(volume, mft)?);
            Ok(())
        });
        // Leave the base with less than MFT_BASE_RESERVE (0x73) free bytes once
        // the bitmap leaves it, and record 21 full, so settle_table must move
        // $MFT's bitmap into a newly grown extension record.
        craft_family(&mut context, 0, &mut |family, volume, mft| {
            let base = family.map[&family.reference].1.clone();
            let length = (free_room(&base) - 0x50) & !7;
            let crowd = StreamChange::resident(
                ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM,
                &filler_name(0),
                &vec![0x46; length - 0x20],
            )?
            .attribute
            .unwrap();
            assert_eq!(crowd.len(), length);
            // Insert directly into base (bypassing MFT_BASE_RESERVE), as a
            // resident list or pre-existing base attribute can leave < 0x73 free.
            family.insert_into(volume, mft, family.reference, &crowd)
        });
        foreign_record_15(&mut context, filler_file);
        fill_mft(&mut context, filler_file);
        let value = filler_value(empty_room(&context), 8);
        let lowest = lowest_free(&context);
        craft_family(&mut context, reference_number(filler_file), &mut |family, volume, mft| {
            family.insert_at(volume, mft, lowest, &filler(300, value)).map(|_| ())
        });
        assert_eq!(free_records(&context), 0);
        let record = u64::from(context.boot.record_bytes);
        let (_, size, ..) = table_state(&context);
        let slots = size / record;
        assert!(audit_context(&context), "resident={resident}: crafted volume does not audit");
        super::super::family::reset_mft_hint();
        super::super::family::settle_table(&mut context).unwrap();
        let (_, grown, initialized, bitmap) = table_state(&context);
        let table = layout(&context, 0);
        assert!(grown > size, "resident={resident}: expected $MFT growth during closing flush");
        assert_eq!(initialized, grown, "resident={resident}");
        let grown_slots = grown / record;
        assert_eq!(bitmap.len() as u64, grown_slots.div_ceil(8).next_multiple_of(8), "resident={resident}");
        assert_eq!(bitmap_resident(&context), resident, "resident={resident}");
        let bitmap_member = table
            .0
            .iter()
            .find(|(_, attributes)| attributes.iter().any(|a| a.0 == ATTR_BITMAP))
            .map(|(member, _)| reference_number(*member))
            .unwrap();
        assert!(bitmap_member >= slots, "resident={resident}: bitmap stayed in record {bitmap_member}");
        for number in slots..grown_slots {
            let (raw, bit) = raw_record(&context, number);
            assert_eq!(bit, raw.iter().any(|b| *b != 0), "resident={resident}: grown record {number}");
        }
        assert!(audit_context(&context), "resident={resident}: post-closing-flush volume failed audit");
    }
    assert_eq!(source_identity(&source), identity);
}

/// Record 15 owned by another file as a base record without a local
/// $FILE_NAME (e.g., holding $ATTRIBUTE_LIST or non-empty $DATA): must not
/// be mistaken for a generic system placeholder and overwritten by $MFT.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_mft_record_15_foreign_base() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    let file = full_target(&mut context);
    let (filler_file, _) = mapped_file(&context, 23, 1);
    crowd_mft_split(&mut context, filler_file);
    // Replace record 15's empty generic $DATA with a non-empty resident $DATA
    // (still base_file_reference == 0 and no local $FILE_NAME).
    {
        let mut staged = context.staging().unwrap();
        {
            let mut volume = context.volume().unwrap();
            let zero = checker::consistency::mft_image(&mut volume).unwrap();
            let mft = MftRecord::from_decoded(&zero).unwrap();
            let mut raw = vec![0; context.boot.record_bytes as usize];
            volume.read_mft_record(&mft, 15, &mut raw).unwrap();
            let before = raw.clone();
            MftRecord::parse(&mut raw, context.boot.bytes_per_sector).unwrap();
            let data_at = MftRecord::from_decoded(&raw)
                .unwrap()
                .attributes()
                .find(|a| a.as_ref().is_ok_and(|a| a.kind == DATA))
                .unwrap()
                .unwrap()
                .record_offset();
            ntfs_rs::record_edit::remove(&mut raw, data_at).unwrap();
            let payload = StreamChange::resident(DATA, &[], b"foreign-base-payload").unwrap().attribute.unwrap();
            ntfs_rs::record_edit::insert(&mut raw, &payload).unwrap();
            ntfs_rs::record_edit::validate(&raw).unwrap();
            protect_mft_record(&mut raw, context.boot.bytes_per_sector).unwrap();
            repair_record_patch(&mut volume, mft.stream(DATA, &[]).unwrap(), 15, &before, &raw, &mut staged).unwrap();
        }
        context.commit(staged).unwrap();
    }
    fill_mft(&mut context, filler_file);
    let lowest = lowest_free(&context);
    let record15_before = raw_record(&context, 15).0;
    super::super::family::reset_mft_hint();
    assert_eq!(run(&mut context, Command::BadRecord, &file.to_le_bytes()), "fixed");
    let (grown_runs, ..) = table_state(&context);
    let table = layout(&context, 0);
    assert_eq!(grown_runs.len(), 2);
    assert!(member_holds(&table, lowest, DATA), "second piece did not land in lowest free record {lowest}");
    assert_eq!(raw_record(&context, 15).0, record15_before, "foreign base record 15 was overwritten");
    assert_eq!(source_identity(&source), identity);
}

/// Unreadable in-use record logged with a nonzero sequence number on a volume
/// with a resident $MFT bitmap and crowded $MFT base: hotfix moves/grows $MFT,
/// clears the lost record's bit in the updated resident $MFT bitmap, records
/// the old cluster in $BadClus, and forces a full check.
#[test]
#[ignore = "requires SLATE_SPOT_RECORD_CLEAN: a clean disposable image (read only)"]
fn synthetic_unreadable_in_use_nonzero_sequence_resident_bitmap() {
    let source = clean_source();
    let identity = source_identity(&source);
    let mut context = clean_context(&source);
    make_bitmap_resident(&mut context);
    assert!(bitmap_resident(&context));
    let (filler_file, _) = mapped_file(&context, 23, 1);
    let full = filler_value(empty_room(&context), 8);
    craft_family(&mut context, 0, &mut |family, volume, mft| {
        let big =
            StreamChange::resident(ntfs_rs::mft::ATTR_LOGGED_UTILITY_STREAM, &filler_name(100), &vec![0x46; full])?
                .attribute
                .unwrap();
        let child = family.insert(volume, mft, &big)?;
        assert_ne!(child, family.reference);
        assert!(family.list_to_nonresident(volume, mft)?);
        Ok(())
    });
    crowd_table(&mut context, 0xc0);
    foreign_record_15(&mut context, filler_file);
    let record = u64::from(context.boot.record_bytes);
    let cluster = u64::from(context.boot.cluster_bytes);
    let per_cluster = (cluster / record).max(1);
    let (file, _) = mapped_file(&context, 400, 1);
    let used = reference_number(file);
    let nonzero_ref = used | (4 << 48);
    let group = used / per_cluster * per_cluster;
    let before: Vec<_> = (group..group + per_cluster).map(|n| raw_record(&context, n).0).collect();
    let span = &record_spans(&context, used)[0];
    let old_lcn = span.physical_offset / cluster;
    super::super::family::reset_mft_hint();
    INJECTED_EIO.with(|f| f.borrow_mut().push((span.physical_offset, span.physical_offset + record)));
    let step = run(&mut context, Command::BadRecord, &nonzero_ref.to_le_bytes());
    INJECTED_EIO.with(|f| f.borrow_mut().clear());
    assert_eq!(step, "failed");
    let moved = record_spans(&context, used)[0].physical_offset / cluster;
    assert_ne!(moved, old_lcn);
    assert_eq!(bad_mapping(&context, old_lcn), Some(old_lcn));
    assert_eq!(bits(&context, moved, 1), 1);
    assert!(bitmap_resident(&context));
    for (n, old) in (group..group + per_cluster).zip(&before) {
        let (raw, bit) = raw_record(&context, n);
        if n == used {
            assert!(raw.iter().all(|b| *b == 0) && !bit, "in-use record {n} was not zeroed and cleared in resident bitmap");
        } else {
            assert_eq!(&raw, old, "neighbour {n} was not preserved");
        }
    }
    assert_eq!(source_identity(&source), identity);
}
