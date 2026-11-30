//! Module: recovery_io::spot_repair::index::tests
//! Purpose: Native-log fixture tests for named-index spot repair.
//! Created: 2026-11-28
//! Architecture: Ignored tests over disposable images named by environment
//!     variables. Every candidate is a plan over a read-only source: the
//!     source identity, a full audit of the candidate, salvaged entries and
//!     the exact set of changed records and clusters are checked.
//!
//! SLATE_SPOT_INDEX_FIXTURES: colon-separated directories or images; images
//!     with a pending native corruption log are tested (directories are
//!     searched three levels deep).
//! SLATE_SPOT_INDEX_TIMING_IMAGE: one image timed against the general plan.

use super::*;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Instant;

const SEARCH_DEPTH: usize = 3;

fn find_images(path: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        if path.extension().is_some_and(|e| e == "img") {
            out.push(path.to_path_buf());
        }
        return;
    }
    if depth == 0 {
        return;
    }
    let Ok(dir) = std::fs::read_dir(path) else { return };
    let mut children: Vec<_> = dir.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for child in children {
        find_images(&child, depth - 1, out);
    }
}

fn fixture_images() -> Vec<PathBuf> {
    let list = std::env::var_os("SLATE_SPOT_INDEX_FIXTURES").expect("set SLATE_SPOT_INDEX_FIXTURES");
    let mut images = Vec::new();
    for path in std::env::split_paths(&list) {
        find_images(&path, SEARCH_DEPTH, &mut images);
    }
    images.retain(|image| {
        checker::native_spotfix_status(image)
            .ok()
            .and_then(|status| status.state)
            .is_some_and(|state| state.checkpoint.pending > 0)
    });
    images
}

/// Length, inode, modification and change times: any write alters them.
fn identity(path: &Path) -> (u64, u64, i64, i64, i64, i64) {
    let m = std::fs::metadata(path).unwrap();
    (m.len(), m.ino(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())
}

fn audit(source: &Path, boot: BootSector, plan: &RepairPlan) -> (u64, bool, Vec<String>) {
    let audit = checker::consistency::audit_reader(
        PlannedImage::open(source, plan).unwrap(),
        boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        checker::consistency::AuditOptions::default(),
        checker::consistency::INDEX_CACHE_BYTES,
    )
    .unwrap();
    let mut findings = Vec::new();
    audit
        .for_each_finding(|code, record, error, _| {
            findings.push(format!(
                "{code}{}{}",
                record.map(|r| format!("@{r}")).unwrap_or_default(),
                if error { "!" } else { "" }
            ));
            Ok(())
        })
        .unwrap();
    (audit.errors, audit.complete, findings)
}

type Names = BTreeSet<(u64, Vec<u8>)>;

fn names(entries: &[Vec<u8>]) -> Names {
    entries
        .iter()
        .map(|e| (u64_at(e, 0).unwrap(), e[ENTRY_BYTES..ENTRY_BYTES + usize::from(u16_at(e, 10).unwrap())].to_vec()))
        .map(|(r, key)| (r, key_name(&key).to_vec()))
        .collect()
}

struct Requested {
    number: u64,
    /// Entries a salvage of the source keeps: they must survive a rebuild.
    survivors: Option<Names>,
    before: Option<Names>,
    allowed: Vec<(u64, u64)>,
}

/// Physical byte ranges of one nonresident attribute.
fn ranges(attribute: ntfs_rs::mft::Attribute<'_>, cluster: u64) -> Vec<(u64, u64)> {
    ntfs_rs::runlist::DataRuns::new(attribute.data_runs().unwrap(), attribute.first_vcn().unwrap())
        .filter_map(|run| run.ok())
        .filter_map(|run| run.lcn.map(|lcn| (lcn * cluster, (lcn + run.len) * cluster)))
        .collect()
}

fn requested(context: &Context<'_>, record: Record<'_>) -> Option<Requested> {
    let request = record.index_request().unwrap()?;
    let target = prologue(context, record).unwrap().ok()?;
    let mut volume = context.volume().unwrap();
    let survivors = salvage(&mut volume, &target).ok().map(|s| names(&s.entries));
    let before = walk(&mut volume, &target, true).unwrap().ok().map(|e| names(&e));
    let cluster = u64::from(context.boot.cluster_bytes);
    let mut allowed = Vec::new();
    for kind in [ATTR_INDEX_ALLOCATION, ATTR_BITMAP] {
        if let Some(a) = target.record().unwrap().local_attribute(kind, I30).unwrap().filter(|a| a.nonresident) {
            allowed.extend(ranges(a, cluster));
        }
    }
    Some(Requested { number: reference_number(request.reference), survivors, before, allowed })
}

/// Every changed byte lies in a requested directory's records or index
/// streams, the $Volume record, or the native log record and streams.
fn check_changes(source: &Path, boot: BootSector, plan: &RepairPlan, requests: &[Requested]) -> Vec<String> {
    let empty = RepairPlan::new(image_length(&crate::linux::open_image(source).unwrap()).unwrap()).unwrap();
    let mut volume = PlannedImage::volume(source, &empty, boot).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let cluster = u64::from(boot.cluster_bytes);
    let record_bytes = u64::from(boot.record_bytes);
    let mut mft_runs = Vec::new();
    for run in ntfs_rs::runlist::DataRuns::new(mft.stream(ATTR_DATA, &[]).unwrap().data_runs().unwrap(), 0) {
        let run = run.unwrap();
        mft_runs.push((run.vcn, run.lcn.unwrap(), run.len));
    }
    let mirror = boot.mft_mirror_lcn * cluster;
    let mut allowed_records: BTreeSet<u64> = requests.iter().map(|r| r.number).collect();
    allowed_records.insert(ntfs_rs::mft::system_record::VOLUME);
    let mut allowed: Vec<(u64, u64)> = requests.iter().flat_map(|r| r.allowed.iter().copied()).collect();
    // SpotFixVerify's closing NTFS_MFT_FILE::Flush: $MFT's record (its bitmap
    // resized, its names refreshed), the root's names and $MFT's root entry,
    // and the volume bitmap bits of $MFT bitmap clusters it frees.
    allowed_records.insert(ntfs_rs::mft::system_record::MFT);
    allowed_records.insert(ntfs_rs::mft::system_record::ROOT);
    {
        let bitmap_file = checked_family_image(&mut volume, &mft, ntfs_rs::mft::system_record::BITMAP).unwrap();
        let volume_bitmap = MftRecord::from_decoded(&bitmap_file).unwrap().stream(ATTR_DATA, &[]).unwrap();
        let volume_runs: Vec<_> =
            ntfs_rs::runlist::DataRuns::new(volume_bitmap.data_runs().unwrap(), 0).map(|run| run.unwrap()).collect();
        let root = checked_family_image(&mut volume, &mft, ntfs_rs::mft::system_record::ROOT).unwrap();
        let i30: Vec<u8> = "$I30".encode_utf16().flat_map(u16::to_le_bytes).collect();
        if let Ok(Some(allocation)) =
            MftRecord::from_decoded(&root).unwrap().local_attribute(ATTR_INDEX_ALLOCATION, &i30)
        {
            allowed.extend(ranges(allocation, cluster));
        }
        for run in ntfs_rs::runlist::DataRuns::new(mft.stream(ATTR_BITMAP, &[]).unwrap().data_runs().unwrap(), 0) {
            let run = run.unwrap();
            let Some(lcn) = run.lcn else { continue };
            let byte = lcn / 8;
            let vcn = byte / cluster;
            if let Some(owner) = volume_runs.iter().find(|r| r.vcn <= vcn && vcn < r.vcn + r.len) {
                let physical = (owner.lcn.unwrap() + vcn - owner.vcn) * cluster + byte % cluster;
                allowed.push((physical, physical + run.len.div_ceil(8) + 1));
            }
        }
    }
    // The native log: any record holding a $Corrupt or $Verify stream.
    let slots = mft.stream(ATTR_DATA, &[]).unwrap().initialized_size().unwrap() / record_bytes;
    let mut raw = vec![0; boot.record_bytes as usize];
    for number in 0..slots {
        if volume.read_mft_record(&mft, number, &mut raw).is_err() {
            continue;
        }
        let Ok(record) = MftRecord::parse(&mut raw, boot.bytes_per_sector) else { continue };
        let mut log = false;
        for a in record.attributes().filter_map(|a| a.ok()) {
            if a.kind == ATTR_DATA
                && matches!(a.name_utf16le(), Ok(n) if n == ntfs_rs::corruption::STREAM_NAME || n == ntfs_rs::corruption::VERIFY_STREAM_NAME)
            {
                log = true;
                if a.nonresident {
                    allowed.extend(ranges(a, cluster));
                }
            }
        }
        if log {
            allowed_records.insert(number);
            if record.base_file_reference().unwrap() != 0 {
                allowed_records.insert(reference_number(record.base_file_reference().unwrap()));
            }
        }
        if requests.iter().any(|r| reference_number(record.base_file_reference().unwrap()) == r.number) {
            allowed_records.insert(number);
        }
    }
    let mut problems = Vec::new();
    for patch in plan.iter() {
        let patch = patch.unwrap();
        for (i, (b, a)) in patch.before.iter().zip(&patch.after).enumerate() {
            if b == a {
                continue;
            }
            let at = patch.physical + i as u64;
            if allowed.iter().any(|&(s, e)| (s..e).contains(&at)) {
                continue;
            }
            let lcn = at / cluster;
            let record = mft_runs
                .iter()
                .find(|&&(_, l, n)| (l..l + n).contains(&lcn))
                .map(|&(v, l, _)| ((v + lcn - l) * cluster + at % cluster) / record_bytes)
                .or_else(|| (mirror..mirror + 4 * record_bytes).contains(&at).then(|| (at - mirror) / record_bytes));
            match record {
                Some(number) if allowed_records.contains(&number) => {}
                _ => {
                    problems.push(format!("byte {at:#x} (record {record:?})"));
                    break;
                }
            }
        }
    }
    problems
}

/// Run native spot repair on every pending fixture and audit each candidate.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_FIXTURES"]
fn spot_index_fixtures() {
    let images = fixture_images();
    assert!(!images.is_empty(), "no fixture with a pending native log");
    let mut rows = Vec::new();
    for image in images {
        let before = identity(&image);
        let boot = checker::probe(&image).unwrap().boot;
        let empty = RepairPlan::new(image_length(&crate::linux::open_image(&image).unwrap()).unwrap()).unwrap();
        let (errors_before, _, findings_before) = audit(&image, boot, &empty);
        let context =
            Context { source: &image, boot, plan: empty, touched: Touched::default(), allocation: Default::default() };
        let mut requests = Vec::new();
        let mut commands = Vec::new();
        for bytes in pending_records(&image, boot).unwrap() {
            let record = Record::parse(&bytes).unwrap();
            commands.push(format!("{:?}", record.command));
            if let Some(request) = requested(&context, record) {
                requests.push(request);
            }
        }
        drop(context);
        println!("== {} commands={commands:?}", image.display());
        let start = Instant::now();
        let outcome = native_spotfix_outcome(&image, &mut |_| {});
        let elapsed = start.elapsed();
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                println!("   refused: {error}");
                rows.push(format!("{}: refused ({error})", image.display()));
                assert_eq!(identity(&image), before);
                continue;
            }
        };
        let (errors_after, complete, findings_after) = audit(&image, boot, &outcome.plan);
        let problems = check_changes(&image, boot, &outcome.plan, &requests);
        assert!(problems.is_empty(), "{}: unrelated changes {problems:?}", image.display());
        // A rebuilt index keeps every entry a salvage of the source finds.
        let candidate = Context {
            source: &image,
            boot,
            plan: outcome.plan,
            touched: Touched::default(),
            allocation: Default::default(),
        };
        let mut index_notes = Vec::new();
        for (bytes, request) in pending_records(&image, boot).unwrap().iter().zip(&requests) {
            let record = Record::parse(bytes).unwrap();
            let Some(target) = prologue(&candidate, record).unwrap().ok() else { continue };
            let mut volume = candidate.volume().unwrap();
            let after = walk(&mut volume, &target, true).unwrap().ok().map(|e| names(&e));
            if after == request.before {
                index_notes.push(format!("dir {} same entries", request.number));
                continue;
            }
            let after = walk(&mut volume, &target, false)
                .unwrap()
                .map(|e| names(&e))
                .unwrap_or_else(|e| panic!("{}: changed index {} is not valid: {e}", image.display(), request.number));
            let survivors = request.survivors.clone().unwrap_or_default();
            let missing: Vec<_> = survivors.difference(&after).collect();
            let lost = request.before.as_ref().map(|b| b.difference(&after).count());
            index_notes.push(format!(
                "dir {} rebuilt entries={} salvageable={} missing_salvageable={} lost_from_reachable={lost:?}",
                request.number,
                after.len(),
                survivors.len(),
                missing.len()
            ));
            assert!(missing.is_empty(), "{}: salvageable entries lost: {missing:?}", image.display());
        }
        assert_eq!(identity(&image), before, "{}: source changed", image.display());
        let row = format!(
            "{}: force_full_check={} patches={} spot_ms={} audit_errors {}->{} complete={complete} {index_notes:?} findings_after={:?}",
            image.display(),
            outcome.force_full_check,
            candidate.plan.len(),
            elapsed.as_millis(),
            errors_before,
            errors_after,
            findings_after.iter().take(12).collect::<Vec<_>>(),
        );
        println!("   {row}");
        println!("   findings_before={:?}", findings_before.iter().take(12).collect::<Vec<_>>());
        rows.push(row);
    }
    println!("\nSUMMARY");
    for row in rows {
        println!("{row}");
    }
}

/// Spot repair against the general structural plan on one image.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_TIMING_IMAGE"]
fn spot_index_timing() {
    let image =
        PathBuf::from(std::env::var_os("SLATE_SPOT_INDEX_TIMING_IMAGE").expect("set SLATE_SPOT_INDEX_TIMING_IMAGE"));
    let before = identity(&image);
    let start = Instant::now();
    let spot = native_spotfix_outcome(&image, &mut |_| {}).unwrap();
    let spot_time = start.elapsed();
    let start = Instant::now();
    let general =
        structural_repair_plan(&image, &mut |_| {}, PlanInputs { native_log_authorized: true, ..Default::default() });
    let general_time = start.elapsed();
    println!(
        "timing image={} spot_ms={} spot_patches={} force_full_check={} structural_ms={} structural={:?}",
        image.display(),
        spot_time.as_millis(),
        spot.plan.len(),
        spot.force_full_check,
        general_time.as_millis(),
        general.map(|plan| plan.len()).map_err(|e| e.to_string())
    );
    assert_eq!(identity(&image), before);
}

// ----- Synthetic damage over a clean image -----------------------------------
//
// SLATE_SPOT_INDEX_CLEAN_IMAGE names a clean image whose directory
// SLATE_SPOT_INDEX_DIRECTORY (default 39) has a two-level $I30 index. Damage is
// staged as a plan over the read-only image and each handler runs on a crafted
// command record, as SpotFixCommandLoop would dispatch it.

const RECORD_FLAGS: u16 = 0x002c;

fn command(code: u16, reference: u64, tail: &[u8]) -> Vec<u8> {
    command_named(code, reference, I30, tail)
}

fn command_named(code: u16, reference: u64, name: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut payload = reference.to_le_bytes().to_vec();
    payload.extend([0; 5]);
    payload.push((name.len() / 2) as u8);
    payload.extend(name);
    payload.extend(tail);
    let mut bytes = vec![0; PAYLOAD_OFFSET];
    bytes[0] = ntfs_rs::corruption::VERSION;
    bytes[2..4].copy_from_slice(&RECORD_FLAGS.to_le_bytes());
    bytes[ntfs_rs::corruption::COMMAND_OFFSET..ntfs_rs::corruption::COMMAND_OFFSET + 2]
        .copy_from_slice(&code.to_le_bytes());
    let length = (ntfs_rs::corruption::COMMAND_HEADER_BYTES + payload.len()) as u32;
    bytes[ntfs_rs::corruption::COMMAND_LENGTH_OFFSET..ntfs_rs::corruption::COMMAND_LENGTH_OFFSET + 4]
        .copy_from_slice(&length.to_le_bytes());
    bytes.extend(payload);
    let total = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&total.to_le_bytes());
    Record::parse(&bytes).unwrap();
    bytes
}

struct Clean {
    image: PathBuf,
    boot: BootSector,
    reference: u64,
    entries: Names,
}

fn clean() -> Clean {
    let image =
        PathBuf::from(std::env::var_os("SLATE_SPOT_INDEX_CLEAN_IMAGE").expect("set SLATE_SPOT_INDEX_CLEAN_IMAGE"));
    let number = std::env::var("SLATE_SPOT_INDEX_DIRECTORY").map(|n| n.parse().unwrap()).unwrap_or(39_u64);
    let boot = checker::probe(&image).unwrap().boot;
    let context = context(&image, boot, None);
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, number, &mut raw).unwrap();
    let sequence = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap().sequence_number().unwrap();
    let reference = number | u64::from(sequence) << 48;
    drop(volume);
    let target = target(&context, reference);
    let mut volume = context.volume().unwrap();
    let entries = names(&walk(&mut volume, &target, false).unwrap().unwrap());
    Clean { image, boot, reference, entries }
}

fn context<'a>(image: &'a Path, boot: BootSector, plan: Option<RepairPlan>) -> Context<'a> {
    let plan = plan
        .unwrap_or_else(|| RepairPlan::new(image_length(&crate::linux::open_image(image).unwrap()).unwrap()).unwrap());
    Context { source: image, boot, plan, touched: Touched::default(), allocation: Default::default() }
}

fn target(context: &Context<'_>, reference: u64) -> Target {
    let bytes = command(Command::IndexOrder as u16, reference, &[]);
    match prologue(context, Record::parse(&bytes).unwrap()).unwrap() {
        Ok(target) => target,
        Err(_) => panic!("directory prologue stopped"),
    }
}

/// Stage edited bytes of one index block (decoded, then protected again).
fn damage_block(clean: &Clean, vcn: u64, edit: impl FnOnce(&mut Vec<u8>)) -> RepairPlan {
    let context = context(&clean.image, clean.boot, None);
    let target = target(&context, clean.reference);
    let mut volume = context.volume().unwrap();
    let mut block = read_block(&mut volume, &target, vcn).unwrap().unwrap();
    edit(&mut block);
    ntfs_rs::mft::protect_fixups(&mut block).unwrap();
    let mut plan = RepairPlan::new(image_length(&crate::linux::open_image(&clean.image).unwrap()).unwrap()).unwrap();
    let allocation = target.record().unwrap().stream(ATTR_INDEX_ALLOCATION, I30).unwrap();
    let offset = target.geometry.block_of(vcn).unwrap() * block.len() as u64;
    stage_overwrite(&mut volume, allocation, offset, &block, &mut plan).unwrap();
    plan
}

/// Stage an edited $INDEX_ROOT value in the directory's base record.
fn damage_root(clean: &Clean, edit: impl FnOnce(&mut [u8])) -> RepairPlan {
    let context = context(&clean.image, clean.boot, None);
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let mut members = repair_members(&mut volume, &mft, clean.reference).unwrap();
    let (before, after) = members.get_mut(&clean.reference).unwrap();
    let at = ntfs_rs::record_edit::find(after, ATTR_INDEX_ROOT, I30).unwrap().unwrap();
    let start = ntfs_rs::record_edit::resident_value_offset(after, at).unwrap();
    let length = u32_at(after, at + 16).unwrap() as usize;
    edit(&mut after[start..start + length]);
    let mut after = after.clone();
    protect_mft_record(&mut after, clean.boot.bytes_per_sector).unwrap();
    let mut plan = RepairPlan::new(image_length(&crate::linux::open_image(&clean.image).unwrap()).unwrap()).unwrap();
    repair_record_patch(
        &mut volume,
        mft.stream(ATTR_DATA, &[]).unwrap(),
        reference_number(clean.reference),
        before,
        &after,
        &mut plan,
    )
    .unwrap();
    plan
}

/// Run one handler over a damaged plan; check publication, audit and entries.
fn run(clean: &Clean, damage: RepairPlan, record: &[u8]) -> (bool, u64, Names, Vec<String>) {
    let before = identity(&clean.image);
    let mut context = context(&clean.image, clean.boot, Some(damage));
    let record = Record::parse(record).unwrap();
    let step = dispatch(&mut context, record).unwrap();
    let fixed = matches!(step, Step::Fixed);
    if let Step::Failed(reason) = step {
        println!("   failed: {reason}");
    }
    verify_touched(&context).unwrap();
    let (errors, complete, findings) = audit(&clean.image, clean.boot, &context.plan);
    assert!(complete);
    let target = target(&context, clean.reference);
    let mut volume = context.volume().unwrap();
    let entries = walk(&mut volume, &target, false).unwrap().map(|e| names(&e)).unwrap_or_default();
    drop(volume);
    assert_eq!(identity(&clean.image), before);
    (fixed, errors, entries, findings)
}

fn root_slots(clean: &Clean) -> (Vec<u8>, Vec<Slot>) {
    let context = context(&clean.image, clean.boot, None);
    let root = target(&context, clean.reference).root_value().unwrap().unwrap();
    let slots = node_slots(Collation::FileName, &root, ROOT_HEADER).unwrap();
    (root, slots)
}

/// The first node with at least three entries: the root or the block below it.
fn branch(clean: &Clean) -> (Option<u64>, Vec<u8>, Vec<Slot>) {
    let (root, slots) = root_slots(clean);
    if slots.len() >= 3 {
        return (None, root, slots);
    }
    let vcn = slots[0].child.expect("index with blocks");
    let context = context(&clean.image, clean.boot, None);
    let target = target(&context, clean.reference);
    let mut volume = context.volume().unwrap();
    let node = read_block(&mut volume, &target, vcn).unwrap().unwrap();
    let slots = node_slots(Collation::FileName, &node, BLOCK_HEADER).unwrap();
    assert!(slots.len() >= 3 && slots[0].child.is_some());
    (Some(vcn), node, slots)
}

/// The first key of a leaf below the branch slot.
fn leaf_key(clean: &Clean, vcn: u64) -> Vec<u8> {
    let context = context(&clean.image, clean.boot, None);
    let target = target(&context, clean.reference);
    let mut volume = context.volume().unwrap();
    let node = read_block(&mut volume, &target, vcn).unwrap().unwrap();
    let slots = node_slots(Collation::FileName, &node, BLOCK_HEADER).unwrap();
    slots[0].key(&node).to_vec()
}

/// IndexOffset at a corrupt entry: Windows truncates the node there; salvage
/// keeps every entry but the one whose framing is destroyed.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_truncation_salvage() {
    let clean = clean();
    let (_, _, slots) = branch(&clean);
    let vcn = slots[1].child.unwrap();
    let mut lost = None;
    let mut entry_offset = 0;
    let damage = damage_block(&clean, vcn, |block| {
        let slots = node_slots(Collation::FileName, block, BLOCK_HEADER).unwrap();
        let victim = slots[3];
        lost = Some(names(&[victim.leaf(block)]));
        entry_offset = victim.at - BLOCK_HEADER;
        block[victim.at + 8..victim.at + 10].copy_from_slice(&3_u16.to_le_bytes());
    });
    let mut tail = vcn.to_le_bytes().to_vec();
    tail.extend(u64::MAX.to_le_bytes());
    tail.extend(1_u32.to_le_bytes());
    tail.extend((entry_offset as u32).to_le_bytes());
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexOffset as u16, clean.reference, &tail));
    let lost = lost.unwrap();
    println!("truncation: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    let expected: Names = clean.entries.difference(&lost).cloned().collect();
    assert_eq!(entries, expected);
    // Only the destroyed entry's file loses its link; a full check reconnects it.
    assert!(findings
        .iter()
        .filter(|f| f.ends_with('!'))
        .all(|f| f.starts_with("missing-directory-link") || f.starts_with("unreachable-record")));
}

/// IndexOffset whose node header sizes disagree with its entries.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_header_salvage() {
    let clean = clean();
    let (_, _, slots) = branch(&clean);
    let vcn = slots[2].child.unwrap();
    let damage = damage_block(&clean, vcn, |block| {
        let used = u32_at(block, BLOCK_HEADER + 4).unwrap() + 8;
        block[BLOCK_HEADER + 4..BLOCK_HEADER + 8].copy_from_slice(&used.to_le_bytes());
    });
    let mut tail = vcn.to_le_bytes().to_vec();
    tail.extend(u64::MAX.to_le_bytes());
    tail.extend(1_u32.to_le_bytes());
    tail.extend(0_u32.to_le_bytes());
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexOffset as u16, clean.reference, &tail));
    println!("header: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    assert_eq!(errors, 0);
    assert_eq!(entries, clean.entries);
}

/// IndexSubtree for a key whose child block pointer is invalid: Windows sets
/// the pointer to -1 and loses the subtree; salvage keeps all of it.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_subtree_salvage() {
    let clean = clean();
    let (vcn, node, slots) = branch(&clean);
    let victim = slots[1];
    let key = victim.key(&node).to_vec();
    let at = victim.at + victim.len - 8;
    let bad = 0x7fff_0000_u64.to_le_bytes();
    let damage = match vcn {
        None => damage_root(&clean, |value| value[at..at + 8].copy_from_slice(&bad)),
        Some(vcn) => damage_block(&clean, vcn, |block| block[at..at + 8].copy_from_slice(&bad)),
    };
    let mut tail = (key.len() as u16).to_le_bytes().to_vec();
    tail.extend(&key);
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexSubtree as u16, clean.reference, &tail));
    println!("subtree: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    assert_eq!(errors, 0);
    assert_eq!(entries, clean.entries);
}

/// IndexAttribute over a root whose entries are framed badly: the root is
/// purged on Windows; every entry is salvaged here.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_attribute_salvage() {
    let clean = clean();
    let (_, slots) = root_slots(&clean);
    let victim = *slots.last().unwrap();
    let damage = damage_root(&clean, |value| {
        value[victim.at + 8..victim.at + 10].copy_from_slice(&5_u16.to_le_bytes());
    });
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexAttribute as u16, clean.reference, &[]));
    println!("attribute: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    assert_eq!(errors, 0);
    assert_eq!(entries, clean.entries);
}

/// IndexEntry for a key whose entry no longer names its file: deleted.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_entry_delete() {
    let clean = clean();
    let (_, _, slots) = branch(&clean);
    let vcn = slots[1].child.unwrap();
    let mut key = None;
    let damage = damage_block(&clean, vcn, |block| {
        let slots = node_slots(Collation::FileName, block, BLOCK_HEADER).unwrap();
        let victim = slots[2];
        // Another parent in the key: the file's FILE_NAME no longer matches.
        let parent = victim.at + ENTRY_BYTES;
        block[parent + 6] ^= 1;
        key = Some(victim.key(block).to_vec());
    });
    let key = key.unwrap();
    let mut tail = (key.len() as u16).to_le_bytes().to_vec();
    tail.extend(&key);
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexEntry as u16, clean.reference, &tail));
    println!("entry: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    assert_eq!(clean.entries.difference(&entries).count(), 1);
}

/// IndexCycle over a block whose entry points back at the block itself: the
/// cycle is cut and the orphaned leaf's entries are salvaged.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_cycle_cut() {
    let clean = clean();
    let (vcn, _, slots) = branch(&clean);
    let Some(vcn) = vcn else {
        println!("cycle: index has no internal block; skipped");
        return;
    };
    let at = slots[1].at + slots[1].len - 8;
    let damage = damage_block(&clean, vcn, |block| block[at..at + 8].copy_from_slice(&vcn.to_le_bytes()));
    let mut tail = 1_u32.to_le_bytes().to_vec();
    tail.extend(vcn.to_le_bytes());
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexCycle as u16, clean.reference, &tail));
    println!("cycle: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    assert_eq!(errors, 0);
    assert_eq!(entries, clean.entries);
}

/// A clean index stays untouched under every index command.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_clean_commands() {
    let clean = clean();
    let (_, _, slots) = branch(&clean);
    let vcn = slots[0].child.unwrap();
    let key = leaf_key(&clean, vcn);
    let mut keyed = (key.len() as u16).to_le_bytes().to_vec();
    keyed.extend(&key);
    let mut offset = vcn.to_le_bytes().to_vec();
    offset.extend(u64::MAX.to_le_bytes());
    offset.extend(1_u32.to_le_bytes());
    offset.extend(0x40_u32.to_le_bytes());
    let mut cycle = 2_u32.to_le_bytes().to_vec();
    cycle.extend(vcn.to_le_bytes());
    cycle.extend(vcn.to_le_bytes());
    let mut sort = vcn.to_le_bytes().to_vec();
    sort.extend(0_u32.to_le_bytes());
    for (code, tail) in [
        (Command::IndexAttribute, Vec::new()),
        (Command::IndexSubtree, keyed.clone()),
        (Command::IndexOffset, offset),
        (Command::IndexEntry, keyed),
        (Command::IndexOrder, Vec::new()),
        (Command::IndexSort, sort),
        (Command::IndexCycle, cycle),
    ] {
        let damage = RepairPlan::new(image_length(&crate::linux::open_image(&clean.image).unwrap()).unwrap()).unwrap();
        let mut context = context(&clean.image, clean.boot, Some(damage));
        let bytes = command(code as u16, clean.reference, &tail);
        let step = dispatch(&mut context, Record::parse(&bytes).unwrap()).unwrap();
        if let Step::Failed(reason) = step {
            panic!("{code:?} failed on a clean index: {reason}");
        }
        assert!(matches!(step, Step::Clean), "{code:?} changed a clean index");
        assert!(context.plan.is_empty());
    }
}

/// COLLATION_NTOFS_SID as NtfsCollate type 0x11 orders keys: length first.
#[test]
fn sid_collation_orders_by_length_then_bytes() {
    let system = [1_u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let local = [1_u8, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0];
    let admins = [1_u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
    let order = |a: &[u8], b: &[u8]| Collation::Sid.order(&[], a, b);
    assert_eq!(order(&system, &local), Ordering::Less);
    assert_eq!(order(&local, &admins), Ordering::Less);
    assert_eq!(order(&admins, &system), Ordering::Greater);
    assert!(Collation::Sid.same(&[], &admins, &admins));
}

/// The directory's $INDEX_ROOT removed: IndexAttribute recreates it and the
/// salvaged entries fill the rebuilt index.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_missing_root_recreated() {
    let clean = clean();
    let context = context(&clean.image, clean.boot, None);
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let mut members = repair_members(&mut volume, &mft, clean.reference).unwrap();
    let (before, after) = members.get_mut(&clean.reference).unwrap();
    let at = ntfs_rs::record_edit::find(after, ATTR_INDEX_ROOT, I30).unwrap().unwrap();
    ntfs_rs::record_edit::remove(after, at).unwrap();
    let mut after = after.clone();
    protect_mft_record(&mut after, clean.boot.bytes_per_sector).unwrap();
    let mut damage = RepairPlan::new(image_length(&crate::linux::open_image(&clean.image).unwrap()).unwrap()).unwrap();
    repair_record_patch(
        &mut volume,
        mft.stream(ATTR_DATA, &[]).unwrap(),
        reference_number(clean.reference),
        before,
        &after,
        &mut damage,
    )
    .unwrap();
    drop(volume);
    let (fixed, errors, entries, findings) =
        run(&clean, damage, &command(Command::IndexAttribute as u16, clean.reference, &[]));
    println!("missing-root: fixed={fixed} errors={errors} entries={} findings={findings:?}", entries.len());
    assert!(fixed);
    assert_eq!(errors, 0);
    assert_eq!(entries, clean.entries);
}

/// $Extend\$Quota:$O, the SID-collated view: a damaged root entry is
/// salvaged and the index rebuilt under COLLATION_NTOFS_SID.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_quota_owner_sid_view() {
    const O: &[u8] = b"$\0O\0";
    let clean = clean();
    let reader = context(&clean.image, clean.boot, None);
    let mut volume = reader.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let quota = (16..64)
        .find_map(|number| {
            let mut raw = vec![0; clean.boot.record_bytes as usize];
            volume.read_mft_record(&mft, number, &mut raw).ok()?;
            let record = MftRecord::parse(&mut raw, clean.boot.bytes_per_sector).ok()?;
            record.local_attribute(ATTR_INDEX_ROOT, O).ok()??;
            record.local_attribute(ATTR_INDEX_ROOT, b"$\0Q\0").ok()??;
            Some(number | u64::from(record.sequence_number().ok()?) << 48)
        })
        .expect("no $Quota record");
    let mut members = repair_members(&mut volume, &mft, quota).unwrap();
    let (before, after) = members.get_mut(&quota).unwrap();
    let at = ntfs_rs::record_edit::find(after, ATTR_INDEX_ROOT, O).unwrap().unwrap();
    let start = ntfs_rs::record_edit::resident_value_offset(after, at).unwrap();
    let value = after[start..].to_vec();
    assert_eq!(u32_at(&value, 4).unwrap(), SID_COLLATION);
    let original = node_slots(Collation::Sid, &value, ROOT_HEADER).expect("clean $O root").len();
    // The END entry's flags gain an undefined bit: the root no longer parses.
    let end = ROOT_HEADER + u32_at(&value, ROOT_HEADER).unwrap() as usize;
    let mut end_at = end;
    while u16_at(&value, end_at + 12).unwrap() & ENTRY_END == 0 {
        end_at += usize::from(u16_at(&value, end_at + 8).unwrap());
    }
    after[start + end_at + 12] |= 0x10;
    let mut after = after.clone();
    protect_mft_record(&mut after, clean.boot.bytes_per_sector).unwrap();
    let mut damage = RepairPlan::new(image_length(&crate::linux::open_image(&clean.image).unwrap()).unwrap()).unwrap();
    repair_record_patch(
        &mut volume,
        mft.stream(ATTR_DATA, &[]).unwrap(),
        reference_number(quota),
        before,
        &after,
        &mut damage,
    )
    .unwrap();
    drop(volume);
    let before_identity = identity(&clean.image);
    let mut context = context(&clean.image, clean.boot, Some(damage));
    let bytes = command_named(Command::IndexAttribute as u16, quota, O, &[]);
    let step = dispatch(&mut context, Record::parse(&bytes).unwrap()).unwrap();
    if let Step::Failed(reason) = step {
        panic!("$Quota:$O failed: {reason}");
    }
    assert!(matches!(step, Step::Fixed));
    verify_touched(&context).unwrap();
    let (errors, complete, findings) = audit(&clean.image, clean.boot, &context.plan);
    println!("quota-sid: errors={errors} findings={findings:?}");
    assert!(complete);
    assert_eq!(errors, 0);
    let mut volume = context.volume().unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let image = checked_family_image(&mut volume, &mft, reference_number(quota)).unwrap();
    let root = MftRecord::from_decoded(&image).unwrap().local_attribute(ATTR_INDEX_ROOT, O).unwrap().unwrap();
    let value = root.resident_value().unwrap();
    assert_eq!(u32_at(value, 4).unwrap(), SID_COLLATION);
    assert_eq!(node_slots(Collation::Sid, value, ROOT_HEADER).unwrap().len(), original);
    drop(volume);
    assert_eq!(identity(&clean.image), before_identity);
}

/// Split a clean directory's allocation: one middle cluster moves (copied),
/// then the mapping is stored as two pieces, the second in an extension
/// record. Returns the plan and the extension's record number.
fn split_allocation(clean: &Clean) -> (RepairPlan, u64) {
    use ntfs_rs::runlist::Extent;
    let mut work = context(&clean.image, clean.boot, None);
    let number = reference_number(clean.reference);
    let mut staged = work.staging().unwrap();
    let (old, moved, effects, extension) = {
        let mut volume = work.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut family = Family::load(work.allocation.clone(), &mut volume, &mft, number).unwrap();
        let (mut stream, pieces) = family.stream(ATTR_INDEX_ALLOCATION, I30).unwrap().unwrap();
        assert_eq!(pieces, 1);
        let clusters: u64 = stream.runs.iter().map(|run| run.len).sum();
        assert!(clusters >= 3, "allocation too small to split");
        let middle = clusters / 2;
        let run = *stream.runs.iter().find(|run| run.vcn <= middle && middle < run.vcn + run.len).unwrap();
        let old = run.lcn.unwrap() + (middle - run.vcn);
        let image = records::volume_bitmap(&mut volume, &mft).unwrap();
        let bitmap = MftRecord::from_decoded(&image).unwrap().stream(ATTR_DATA, &[]).unwrap();
        let moved = records::find_free(&mut volume, bitmap, 1, true, &mut Vec::new()).unwrap().unwrap()[0].0;
        let cluster = u64::from(clean.boot.cluster_bytes);
        let mut bytes = vec![0; cluster as usize];
        volume.read_physical(old * cluster, &mut bytes).unwrap();
        let mut before = vec![0; bytes.len()];
        volume.read_physical(moved * cluster, &mut before).unwrap();
        staged.push(Patch::new(moved * cluster, before, bytes)).unwrap();
        let mut runs = Vec::new();
        for run in &stream.runs {
            let end = run.vcn + run.len;
            if middle < run.vcn || middle >= end {
                runs.push(*run);
                continue;
            }
            if middle > run.vcn {
                runs.push(Extent { vcn: run.vcn, len: middle - run.vcn, lcn: run.lcn });
            }
            runs.push(Extent { vcn: middle, len: 1, lcn: Some(moved) });
            if end > middle + 1 {
                runs.push(Extent {
                    vcn: middle + 1,
                    len: end - middle - 1,
                    lcn: run.lcn.map(|lcn| lcn + middle + 1 - run.vcn),
                });
            }
        }
        stream.runs = runs;
        let cut = stream.runs.iter().position(|run| run.vcn == middle).unwrap();
        family.store_split(&mut volume, &mft, &stream, &[cut]).unwrap();
        let extension = family.map.keys().copied().find(|&member| member != family.reference).map(reference_number);
        let effects = family.stage(&mut volume, &mft, &mut staged).unwrap();
        (old, moved, effects, extension.expect("the second piece takes an extension record"))
    };
    work.commit(staged).unwrap();
    records::set_clusters(&mut work, moved, 1, true).unwrap();
    records::set_clusters(&mut work, old, 1, false).unwrap();
    effects.publish(&mut work).unwrap();
    (work.plan, extension)
}

/// IndexOffset in a directory whose allocation is split across its base
/// and an extension record: the rebuild writes every block through the
/// whole mapping and keeps every entry.
#[test]
#[ignore = "needs SLATE_SPOT_INDEX_CLEAN_IMAGE"]
fn spot_index_split_allocation_salvage() {
    let clean = clean();
    let (plan, extension) = split_allocation(&clean);
    let (errors, complete, findings) = audit(&clean.image, clean.boot, &plan);
    assert!(complete);
    assert_eq!(errors, 0, "split allocation does not audit: {findings:?}");
    let mut work = context(&clean.image, clean.boot, Some(plan));
    let target = target(&work, clean.reference);
    let (_, _, slots) = branch(&clean);
    let vcn = slots[slots.len() - 1].child.unwrap_or(slots[0].child.unwrap());
    let mut staged = work.staging().unwrap();
    {
        let mut volume = work.volume().unwrap();
        let mut block = read_block(&mut volume, &target, vcn).unwrap().unwrap();
        let used = u32_at(&block, BLOCK_HEADER + 4).unwrap() + 8;
        block[BLOCK_HEADER + 4..BLOCK_HEADER + 8].copy_from_slice(&used.to_le_bytes());
        ntfs_rs::mft::protect_fixups(&mut block).unwrap();
        let allocation = target.record().unwrap().stream(ATTR_INDEX_ALLOCATION, I30).unwrap();
        let offset = target.geometry.block_of(vcn).unwrap() * block.len() as u64;
        stage_overwrite(&mut volume, allocation, offset, &block, &mut staged).unwrap();
    }
    work.commit(staged).unwrap();
    let mut tail = vcn.to_le_bytes().to_vec();
    tail.extend(u64::MAX.to_le_bytes());
    tail.extend(1_u32.to_le_bytes());
    tail.extend(0_u32.to_le_bytes());
    let (fixed, errors, entries, findings) =
        run(&clean, work.plan, &command(Command::IndexOffset as u16, clean.reference, &tail));
    println!(
        "split allocation: extension={extension} fixed={fixed} errors={errors} entries={} findings={findings:?}",
        entries.len()
    );
    assert!(fixed);
    assert_eq!(errors, 0);
    assert_eq!(entries, clean.entries);
}
