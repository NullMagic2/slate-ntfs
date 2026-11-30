//! Module: recovery_io::spot_repair::namespace::tests
//! Purpose: Check Connect, BreakCycle and OrphanChildFrs spot repairs on disposable native-log fixtures.
//! Created: 2026-11-28
//! Architecture: Read-only. Plans are built over unchanged sources and audited as
//!     candidate images; fixture directories come from environment variables.

use super::*;
use ntfs_rs::bytes::units;
use ntfs_rs::mft::ATTR_INDEX_ALLOCATION;
use std::path::PathBuf;

struct Case {
    source: PathBuf,
    boot: BootSector,
    plan: RepairPlan,
    force: bool,
    pending: u32,
    errors: Vec<String>,
}

fn identity(path: &Path) -> (u64, std::time::SystemTime) {
    let metadata = std::fs::metadata(path).unwrap();
    (metadata.len(), metadata.modified().unwrap())
}

fn run(source: &Path) -> Case {
    let before = identity(source);
    let outcome = native_spotfix_outcome(source, &mut |_| {})
        .unwrap_or_else(|error| panic!("{}: spot repair error: {error}", source.display()));
    let boot = checker::probe(source).unwrap().boot;
    let audit = checker::consistency::audit_reader(
        PlannedImage::open(source, &outcome.plan).unwrap(),
        boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        Default::default(),
        outcome.plan.index_cache_bytes,
    )
    .unwrap();
    assert!(audit.complete, "{}: candidate audit incomplete", source.display());
    let mut errors = Vec::new();
    audit
        .for_each_finding(|code, record, error, _| {
            if error {
                errors.push(format!("{code}@{}", record.map_or("-".into(), |r| r.to_string())));
            }
            Ok(())
        })
        .unwrap();
    let pending = native_log_in_plan(source, boot, &outcome.plan).unwrap().state.map_or(0, |s| s.checkpoint.pending);
    // The source is never opened for writing: identity and every preimage hold.
    assert_eq!(identity(source), before, "{}: source changed", source.display());
    let mut image = crate::linux::open_image(source).unwrap();
    for patch in outcome.plan.iter() {
        let patch = patch.unwrap();
        let mut current = vec![0; patch.before.len()];
        image.seek(SeekFrom::Start(patch.physical)).unwrap();
        image.read_exact(&mut current).unwrap();
        assert_eq!(current, patch.before, "{}: preimage at {} differs", source.display(), patch.physical);
    }
    Case { source: source.to_path_buf(), boot, plan: outcome.plan, force: outcome.force_full_check, pending, errors }
}

impl Case {
    fn volume(&self) -> Volume<PlannedImage<'_, RepairPlan>> {
        PlannedImage::volume(&self.source, &self.plan, self.boot).unwrap()
    }

    /// (parent number, text) of every FILE_NAME, and the stored link count.
    fn names(&self, number: u64) -> (Vec<(u64, String)>, u16) {
        let mut volume = self.volume();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let names = family_names(&family.logical)
            .unwrap()
            .into_iter()
            .map(|(value, _)| {
                let text: Vec<u16> = units(name_text(&value).unwrap()).collect();
                (reference_number(name_parent(&value).unwrap()), String::from_utf16(&text).unwrap())
            })
            .collect();
        (names, u16_at(&family.logical, record_layout::LINK_COUNT_OFFSET).unwrap())
    }

    /// Names under which a directory's $I30 indexes child.
    fn indexed(&self, directory: u64, child: u64) -> Vec<String> {
        let mut volume = self.volume();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = RepairFamily::load(&mut volume, &mft, directory).unwrap();
        let record = MftRecord::from_decoded(&family.logical).unwrap();
        let mut scratch = vec![0; volume.directory_scratch_bytes()];
        let mut found = Vec::new();
        volume
            .visit_directory(&record, &mut scratch, |entry| {
                if reference_number(entry.file_reference) == child {
                    found.push(String::from_utf16(&units(entry.name.utf16le).collect::<Vec<_>>()).unwrap());
                }
                Ok(())
            })
            .unwrap();
        found
    }

    fn allocated(&self, number: u64) -> bool {
        let mut volume = self.volume();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        allocated_record(&mut volume, &mft, number).unwrap().is_some()
    }

    /// Unnamed DATA, security and standard information of every user base
    /// record allocated in both images stay byte-identical.
    fn assert_preserved(&self) {
        let empty = RepairPlan::new(self.plan.length).unwrap();
        let mut old = PlannedImage::volume(&self.source, &empty, self.boot).unwrap();
        let mut new = self.volume();
        let zero = checker::consistency::mft_image(&mut old).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let new_zero = checker::consistency::mft_image(&mut new).unwrap();
        let new_mft = MftRecord::from_decoded(&new_zero).unwrap();
        let slots = mft.stream(ATTR_DATA, &[]).unwrap().initialized_size().unwrap() / u64::from(self.boot.record_bytes);
        let mut compared = 0;
        for number in system_record::RESERVED..slots {
            let (Some(_), Some(_)) = (
                allocated_record(&mut old, &mft, number).unwrap(),
                allocated_record(&mut new, &new_mft, number).unwrap(),
            ) else {
                continue;
            };
            let Ok(before) = RepairFamily::load(&mut old, &mft, number) else { continue };
            let before_record = MftRecord::from_decoded(&before.logical).unwrap();
            if before_record.base_file_reference().unwrap() != 0 || before_record.flags().unwrap() & 1 == 0 {
                continue;
            }
            let after = RepairFamily::load(&mut new, &new_mft, number).unwrap();
            let after_record = MftRecord::from_decoded(&after.logical).unwrap();
            for kind in [0x10, 0x50] {
                let value = |record: &MftRecord<'_>| {
                    record.local_attribute(kind, &[]).unwrap().map(|a| a.resident_value().map(<[u8]>::to_vec).ok())
                };
                assert_eq!(value(&before_record), value(&after_record), "record {number} attribute {kind:#x}");
            }
            assert_eq!(before_record.security_id().unwrap(), after_record.security_id().unwrap(), "record {number}");
            if let (Ok(a), Ok(b)) = (before_record.stream(ATTR_DATA, &[]), after_record.stream(ATTR_DATA, &[])) {
                let size = a.data_size().unwrap();
                assert_eq!(size, b.data_size().unwrap(), "record {number} data size");
                if size <= 4 << 20 {
                    let (mut x, mut y) = (vec![0; size as usize], vec![0; size as usize]);
                    if old.read_attribute(a, 0, &mut x).is_ok() {
                        new.read_attribute(b, 0, &mut y).unwrap();
                        assert!(x == y, "record {number} data differs");
                        compared += 1;
                    }
                }
            }
        }
        assert!(compared > 0, "no data compared");
    }
}

/// Findings by code, records listed up to a few per code.
fn summary(errors: &[String]) -> String {
    let mut codes = BTreeMap::<&str, Vec<&str>>::new();
    for error in errors {
        let (code, record) = error.split_once('@').unwrap();
        codes.entry(code).or_default().push(record);
    }
    let parts: Vec<_> = codes
        .iter()
        .map(|(code, records)| {
            let shown = records.iter().take(3).copied().collect::<Vec<_>>().join(",");
            let more = if records.len() > 3 { format!("+{}", records.len() - 3) } else { String::new() };
            format!("{code}[{shown}{more}]")
        })
        .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(" ")
    }
}

fn cases(variable: &str) -> Vec<PathBuf> {
    let mut images = Vec::new();
    for directory in std::env::split_paths(&std::env::var_os(variable).unwrap()) {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "img") {
                images.push(path);
            }
        }
    }
    images.sort();
    images
}

fn label(path: &Path) -> String {
    let case = path.file_stem().unwrap().to_string_lossy();
    let family = path.parent().and_then(Path::parent).and_then(Path::file_name).unwrap().to_string_lossy();
    format!("{family}/{case}")
}

// Every case: outcome, pending records, remaining audit errors, preservation.
#[test]
#[ignore = "requires SLATE_SPOT_NAMESPACE_CONTROLS: colon-separated fixture control directories"]
fn namespace_spotfix_survey() {
    for source in cases("SLATE_SPOT_NAMESPACE_CONTROLS") {
        let case = run(&source);
        assert_eq!(case.force, case.pending != 0, "{}: a forced full check leaves records pending", label(&source));
        case.assert_preserved();
        println!(
            "spot_case={} force_full_check={} pending={} patches={} audit_errors={}",
            label(&source),
            case.force,
            case.pending,
            case.plan.len(),
            summary(&case.errors)
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// Every record handled, the candidate passes the full audit.
    Repaired,
    /// Damage outside the named objects (or stale targets): the log is
    /// acknowledged as Windows would, and the full audit still reports it.
    Findings,
    /// The first record fails: nothing staged, the log stays pending.
    Forced,
    /// The first record succeeds; the trailing native command belongs to
    /// another handler, which may or may not complete.
    Mixed,
}

fn expect_family(variable: &str, table: &[(&str, Expect)], check: impl Fn(&str, &Case)) {
    let images = cases(variable);
    assert!(!images.is_empty(), "{variable} holds no images");
    for source in images {
        let case_name = source.file_stem().unwrap().to_string_lossy().to_string();
        let expect = table
            .iter()
            .find(|(name, _)| *name == case_name)
            .unwrap_or_else(|| panic!("{}: no expectation", label(&source)))
            .1;
        let case = run(&source);
        let name = label(&source);
        match expect {
            Expect::Repaired => {
                assert!(!case.force && case.pending == 0, "{name}: forced={} pending={}", case.force, case.pending);
                assert!(case.errors.is_empty(), "{name}: {}", summary(&case.errors));
            }
            Expect::Findings => {
                assert!(!case.force && case.pending == 0, "{name}: forced={} pending={}", case.force, case.pending);
                assert!(!case.errors.is_empty(), "{name}: expected remaining findings");
            }
            Expect::Forced => {
                assert!(case.force && case.pending != 0, "{name}: expected a forced full check");
                assert!(case.plan.is_empty(), "{name}: a failed first record staged {} patches", case.plan.len());
            }
            Expect::Mixed => assert!(case.pending <= 1, "{name}: first record still pending"),
        }
        case.assert_preserved();
        check(&case_name, &case);
        println!(
            "spot_case={name} expect={expect:?} force_full_check={} pending={} patches={} audit_errors={}",
            case.force,
            case.pending,
            case.plan.len(),
            summary(&case.errors)
        );
    }
}

/// Each name is indexed in its parent and the link count counts every name.
fn assert_linked(case: &Case, number: u64, expected: &[(u64, &str)]) {
    let (names, links) = case.names(number);
    let mut actual = names.clone();
    actual.sort();
    let mut wanted: Vec<_> = expected.iter().map(|(parent, text)| (*parent, text.to_string())).collect();
    wanted.sort();
    assert_eq!(actual, wanted, "record {number} names");
    assert_eq!(usize::from(links), names.len(), "record {number} link count");
    for (parent, text) in names {
        assert!(case.indexed(parent, number).contains(&text), "record {number}: {text} missing from {parent}");
    }
}

fn single_text(case: &Case, number: u64) -> String {
    let (names, _) = case.names(number);
    assert_eq!(names.len(), 1, "record {number} names");
    names[0].1.clone()
}

#[test]
#[ignore = "requires SLATE_SPOT_CONNECT: b20-connect controls"]
fn connect_reindexes_named_children() {
    use Expect::*;
    let table = [
        ("single", Repaired),
        ("multiple", Repaired),
        ("duplicate", Repaired),
        ("obsolete", Repaired),
        ("hint", Repaired),
        ("directory", Repaired),
        ("two-parents", Repaired),
        ("wrong-parent", Repaired),
        ("clean", Repaired),
        ("stale-clean", Repaired),
        ("empty", Repaired),
        ("partial", Findings),
        ("empty-missing", Findings),
        ("stale-child", Findings),
        ("stale-parent", Findings),
        ("wrong-child", Findings),
        ("wrong-name", Forced),
        ("mixed", Mixed),
    ];
    expect_family("SLATE_SPOT_CONNECT", &table, |name, case| match name {
        "single" | "hint" | "duplicate" | "obsolete" => {
            let text = single_text(case, 424);
            assert_linked(case, 424, &[(39, &text)]);
        }
        "multiple" => {
            for number in [424, 425] {
                let text = single_text(case, number);
                assert_linked(case, number, &[(39, &text)]);
            }
        }
        "directory" => {
            let text = single_text(case, 39);
            assert_linked(case, 39, &[(5, &text)]);
        }
        // The name under a valid parent that does not index it is deleted
        // and a generated one is made under the connect parent.
        "wrong-parent" => assert_linked(case, 424, &[(5, "file00000000.chk")]),
        _ => {}
    });
}

#[test]
#[ignore = "requires SLATE_SPOT_REPARENT: b20-reparent controls"]
fn connect_moves_names_from_prior_parent() {
    use Expect::*;
    let table = [
        ("single", Repaired),
        ("destination-directory", Repaired),
        ("multiple", Repaired),
        ("duplicate", Repaired),
        ("obsolete", Repaired),
        ("same-parent", Repaired),
        ("live-prior", Repaired),
        ("missing-prior", Repaired),
        ("clean", Repaired),
        ("empty-clean", Repaired),
        ("conflict", Repaired),
        ("hardlink", Repaired),
        ("dos-alias", Repaired),
        ("partial", Findings),
        ("stale-child", Findings),
        ("stale-parent", Findings),
        ("wrong-prior", Findings),
        ("collision", Forced),
        ("cycle", Forced),
        ("mixed", Mixed),
    ];
    expect_family("SLATE_SPOT_REPARENT", &table, |name, case| match name {
        "single" | "duplicate" | "obsolete" | "live-prior" | "missing-prior" | "clean" | "conflict" => {
            let text = single_text(case, 424);
            assert_linked(case, 424, &[(5, &text)]);
            if name == "clean" {
                // The live prior parent no longer keeps a key for the moved name.
                assert!(case.indexed(39, 424).is_empty());
            }
        }
        "destination-directory" => {
            let text = single_text(case, 424);
            assert_linked(case, 424, &[(45, &text)]);
        }
        "same-parent" => {
            let text = single_text(case, 424);
            assert_linked(case, 424, &[(39, &text)]);
        }
        "multiple" => {
            for number in [424, 425] {
                let text = single_text(case, number);
                assert_linked(case, number, &[(5, &text)]);
            }
        }
        "hardlink" => {
            let (names, _) = case.names(424);
            let moved = names.iter().find(|(_, text)| text != "b20-surviving-link").unwrap().1.clone();
            assert_linked(case, 424, &[(5, &moved), (45, "b20-surviving-link")]);
        }
        "dos-alias" => {
            let (names, _) = case.names(424);
            let long = names.iter().find(|(_, text)| text != "B20R~1.TXT").unwrap().1.clone();
            assert_linked(case, 424, &[(5, &long), (5, "B20R~1.TXT")]);
        }
        _ => {}
    });
}

#[test]
#[ignore = "requires SLATE_SPOT_RECONNECTION: b20-reconnection controls"]
fn connect_generates_reconnection_names() {
    use Expect::*;
    let table = [
        ("nameless-file", Repaired),
        ("nameless-directory", Repaired),
        ("nameless-many", Repaired),
        ("nameless-reversed", Repaired),
        ("occupied-file", Repaired),
        ("occupied-directory", Repaired),
        ("implicit-invalid", Repaired),
        ("implicit-unindexed", Repaired),
        ("explicit-over-default", Repaired),
        ("current-over-default", Repaired),
        ("ambiguous-nameless", Repaired),
        ("ambiguous-missing", Repaired),
        ("stale-and-current", Repaired),
        ("nameless-index", Findings),
        ("uncovered-nameless", Findings),
        ("merge-existing", Findings),
        ("collision", Forced),
        ("collision-case", Forced),
        ("collision-hardlink", Forced),
        ("collision-alias", Forced),
        ("incoming-collision", Forced),
    ];
    expect_family("SLATE_SPOT_RECONNECTION", &table, |name, case| {
        let expected: &[(u64, &[(u64, &str)])] = match name {
            "nameless-file"
            | "nameless-index"
            | "implicit-invalid"
            | "implicit-unindexed"
            | "ambiguous-nameless"
            | "ambiguous-missing"
            | "stale-and-current"
            | "uncovered-nameless"
            | "current-over-default" => &[(424, &[(5, "file00000000.chk")])],
            // Log order decides: the first Connect already names the child.
            "explicit-over-default" => &[(424, &[(45, "file00000000.chk")])],
            "nameless-directory" => &[(39, &[(5, "dir_00000000.chk")])],
            "nameless-many" => &[(424, &[(5, "file00000000.chk")]), (425, &[(5, "file00000001.chk")])],
            "nameless-reversed" => &[(424, &[(5, "file00000001.chk")]), (425, &[(5, "file00000000.chk")])],
            // Occupied ordinals collate case-insensitively, as a lookup does.
            "occupied-file" => &[(424, &[(5, "file00000011.chk")])],
            "occupied-directory" => &[(39, &[(5, "dir_00000001.chk")])],
            _ => &[],
        };
        for (number, names) in expected {
            assert_linked(case, *number, names);
        }
    });
}

#[test]
#[ignore = "requires SLATE_SPOT_CYCLE: b20-cycle controls (both builds)"]
fn break_cycle_drops_cyclic_names() {
    use Expect::*;
    let table = [
        ("pair", Repaired),
        ("ancestor", Repaired),
        ("self", Repaired),
        ("multiple", Repaired),
        ("twin", Repaired),
        ("duplicate", Repaired),
        ("obsolete", Repaired),
        ("clean", Repaired),
        ("stale-clean", Repaired),
        ("partial", Findings),
        ("stale-child", Findings),
        ("stale-parent", Findings),
        ("disconnected", Forced),
        ("indirect-anchor", Forced),
        ("wrong-edge", Forced),
        ("wrong-type", Forced),
        ("mixed", Mixed),
    ];
    expect_family("SLATE_SPOT_CYCLE", &table, |name, case| {
        if matches!(name, "pair" | "self" | "multiple" | "twin" | "duplicate" | "obsolete") {
            // Only the anchoring name survives (under the root, or 444 in the deep build).
            let (names, _) = case.names(39);
            assert!(names.len() == 1 && ![39, 45].contains(&names[0].0), "39 names {names:?}");
            assert_linked(case, 39, &[(names[0].0, &names[0].1)]);
            assert!(case.indexed(45, 39).is_empty(), "45 still indexes 39");
            assert!(case.indexed(39, 39).is_empty(), "39 still indexes itself");
        }
        if name == "ancestor" {
            let (names, links) = case.names(444);
            assert!(names.iter().all(|(parent, _)| *parent != 45), "444 keeps its cyclic name");
            assert_eq!(usize::from(links), names.len());
            assert!(case.indexed(45, 444).is_empty());
        }
    });
}

#[test]
#[ignore = "requires SLATE_SPOT_ORPHAN: b20-orphan controls"]
fn orphan_children_retire_unlisted_extensions() {
    use Expect::*;
    let table = [
        ("single", Repaired),
        ("multiple", Repaired),
        ("duplicate", Repaired),
        ("obsolete", Repaired),
        ("stale-base", Repaired),
        ("missing-base", Repaired),
        ("clean", Repaired),
        ("empty", Repaired),
        ("stale-clean", Repaired),
        ("listed", Repaired),
        ("stale", Findings),
        ("wrong-reference", Findings),
        ("partial", Findings),
        ("nonempty", Forced),
        ("mixed", Mixed),
    ];
    expect_family("SLATE_SPOT_ORPHAN", &table, |name, case| match name {
        "single" | "duplicate" | "obsolete" | "stale-base" | "missing-base" | "partial" => {
            assert!(!case.allocated(445));
        }
        "multiple" => assert!(!case.allocated(445) && !case.allocated(446)),
        "listed" | "nonempty" | "stale" | "wrong-reference" => assert!(case.allocated(445)),
        _ => {}
    });
}

// Delete and reinsert every key of a multi-block directory through the index
// editor; each published state must walk, verify and pass the directory
// audit, and finally hold exactly the original keys.
#[test]
#[ignore = "requires SLATE_SPOT_INDEX_IMAGE: an image whose record 39 is a multi-block directory"]
fn index_editor_keeps_directory_trees_valid() {
    const DIRECTORY: u64 = 39;
    fn directory(work: &Context<'_>) -> Edit {
        let mut volume = work.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let upcase: Rc<[u8]> = load_upcase(&mut volume, &mft).unwrap().into();
        let family = RepairFamily::load(&mut volume, &mft, DIRECTORY).unwrap();
        let record = MftRecord::from_decoded(&family.logical).unwrap();
        let mut scratch = vec![0; volume.directory_scratch_bytes()];
        volume.audit_directory(&record, &mut scratch, true, |_| Ok(())).unwrap();
        Edit::open(&mut volume, family, I30, &upcase).unwrap()
    }
    fn open(work: &Context<'_>) -> (Vec<(u64, Vec<u8>)>, u64) {
        let index = directory(work);
        let mut keys: Vec<_> =
            index.entries.iter().map(|entry| (u64_at(entry, 0).unwrap(), entry_key(entry).to_vec())).collect();
        keys.sort();
        (keys, index.target.geometry.blocks)
    }
    // Apply edits in order and publish them as one rebuild.
    fn edit(work: &mut Context<'_>, keys: &[(u64, Vec<u8>)], insert: bool) -> io::Result<bool> {
        let mut index = directory(work);
        for (reference, key) in keys {
            if insert {
                index.insert(directory_entry_bytes(*reference, key)?)?;
            } else {
                index.delete(key, *reference)?;
            }
        }
        index.publish(work)
    }
    let source = PathBuf::from(std::env::var_os("SLATE_SPOT_INDEX_IMAGE").unwrap());
    let boot = checker::probe(&source).unwrap().boot;
    let mut work = Context {
        source: &source,
        boot,
        plan: RepairPlan::new(image_length(&crate::linux::open_image(&source).unwrap()).unwrap()).unwrap(),
        touched: Touched::default(),
        allocation: Default::default(),
    };
    let (original, capacity) = open(&work);
    assert!(capacity > 1 && original.len() > 100, "directory {DIRECTORY} is not multi-block");
    let odd: Vec<_> = original.iter().skip(1).step_by(2).cloned().collect();
    let mut reversed: Vec<_> = original.iter().step_by(2).cloned().collect();
    reversed.reverse();
    assert!(edit(&mut work, &odd, false).unwrap());
    assert_eq!(open(&work).0.len(), original.len() - odd.len());
    assert!(edit(&mut work, &reversed, false).unwrap());
    assert!(open(&work).0.is_empty(), "every key deleted");
    // Drop the emptied allocation and bitmap, as for a directory that never
    // left its root: reinsertion must grow a new $INDEX_ALLOCATION.
    let freed = {
        let mut volume = work.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let reference = RepairFamily::load(&mut volume, &mft, DIRECTORY).unwrap().reference;
        let mut members = repair_members(&mut volume, &mft, reference).unwrap();
        let (before, image) = members.get_mut(&reference).unwrap();
        let mut freed = Vec::new();
        for kind in [ATTR_INDEX_ALLOCATION, ATTR_BITMAP] {
            let at = ntfs_rs::record_edit::find(image, kind, I30).unwrap().unwrap();
            let attribute = MftRecord::from_decoded(image).unwrap().attribute_at(at).unwrap();
            if attribute.nonresident {
                for run in ntfs_rs::runlist::DataRuns::new(attribute.data_runs().unwrap(), 0) {
                    let run = run.unwrap();
                    freed.push((run.lcn.unwrap(), run.len));
                }
            }
            ntfs_rs::record_edit::remove(image, at).unwrap();
        }
        let mut after = image.clone();
        protect_mft_record(&mut after, boot.bytes_per_sector).unwrap();
        let mut staged = work.staging().unwrap();
        repair_record_patch(&mut volume, mft.stream(ATTR_DATA, &[]).unwrap(), DIRECTORY, before, &after, &mut staged)
            .unwrap();
        drop(volume);
        work.commit(staged).unwrap();
        freed
    };
    for (lcn, count) in freed {
        super::records::set_clusters(&mut work, lcn, count, false).unwrap();
    }
    assert_eq!(open(&work).1, 0, "allocation dropped");
    // Reinsert in a scattered order: the rebuild grows the allocation from
    // free clusters.
    let mut scattered = original.clone();
    let count = scattered.len();
    for at in 0..count {
        scattered.swap(at, (at * 7919 + 13) % count);
    }
    assert!(edit(&mut work, &scattered, true).unwrap());
    assert_eq!(open(&work).0, original, "reinsertion restores the inserted keys");
    let audit = checker::consistency::audit_reader(
        PlannedImage::open(&source, &work.plan).unwrap(),
        boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        Default::default(),
        work.plan.index_cache_bytes,
    )
    .unwrap();
    assert!(audit.passed(), "rebuilt directory fails the full audit");
    println!(
        "index_editor directory={DIRECTORY} keys={count} blocks={capacity} reinserted={count} patches={}",
        work.plan.len()
    );
}

#[test]
#[ignore = "requires SLATE_SPOT_TIMING_IMAGES: colon-separated images with native logs"]
fn spot_repair_is_faster_than_structural_repair() {
    for source in std::env::split_paths(&std::env::var_os("SLATE_SPOT_TIMING_IMAGES").unwrap()) {
        let started = std::time::Instant::now();
        let spot = native_spotfix_outcome(&source, &mut |_| {}).unwrap();
        let spot_time = started.elapsed();
        let started = std::time::Instant::now();
        let structural = structural_repair_plan(&source, &mut |_| {}, PlanInputs::default());
        let structural_time = started.elapsed();
        println!(
            "timing image={} spot_ms={} spot_patches={} structural_ms={} structural={}",
            source.display(),
            spot_time.as_millis(),
            spot.plan.len(),
            structural_time.as_millis(),
            structural.map_or_else(|error| format!("refused:{error}"), |plan| format!("patches:{}", plan.len()))
        );
    }
}

// $ObjId:$O and $Reparse:$R use ULONGS collation. Insert as many synthetic
// keys as the index's own space holds, then delete them again: each
// published state verifies, and the final index holds the original keys and
// passes the full audit.
#[test]
#[ignore = "requires SLATE_SPOT_INDEX_IMAGE: an image with $Extend\\$ObjId and $Extend\\$Reparse"]
fn view_index_editor_round_trips_synthetic_keys() {
    fn lookup(work: &Context<'_>, text: &str) -> u64 {
        let mut volume = work.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let upcase: Rc<[u8]> = load_upcase(&mut volume, &mft).unwrap().into();
        let family = RepairFamily::load(&mut volume, &mft, system_record::EXTEND).unwrap();
        let index = Edit::open(&mut volume, family, I30, &upcase).unwrap();
        let key = filename_value(0, &[0; 56], text, 3);
        let entries: Vec<_> = index.matches(&key).collect();
        assert_eq!(entries.len(), 1, "{text} in $Extend");
        reference_number(u64_at(entries[0], 0).unwrap())
    }
    fn view(work: &Context<'_>, number: u64, name: &[u8]) -> Edit {
        let mut volume = work.volume().unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let no_upcase: Rc<[u8]> = Rc::new([]);
        Edit::open(&mut volume, family, name, &no_upcase).unwrap()
    }
    fn keys_of(work: &Context<'_>, number: u64, name: &[u8]) -> (Vec<Vec<u8>>, u64) {
        let index = view(work, number, name);
        let mut entries = index.entries.clone();
        entries.sort();
        (entries, index.target.geometry.blocks)
    }
    // Apply edits and publish them as one rebuild; Err when the index lacks
    // the space (nothing published).
    fn edit(work: &mut Context<'_>, number: u64, name: &[u8], entries: &[Vec<u8>], insert: bool) -> io::Result<()> {
        let mut index = view(work, number, name);
        for entry in entries {
            if insert {
                index.insert(entry.clone()).unwrap();
            } else {
                index.delete(entry_key(entry), u64_at(entry, 0).unwrap()).unwrap();
            }
        }
        index.publish(work).map(|_| ()).inspect_err(|error| {
            assert!(error.to_string().contains("needs more index allocation"), "{error}");
        })
    }
    let source = PathBuf::from(std::env::var_os("SLATE_SPOT_INDEX_IMAGE").unwrap());
    let boot = checker::probe(&source).unwrap().boot;
    let mut work = Context {
        source: &source,
        boot,
        plan: RepairPlan::new(image_length(&crate::linux::open_image(&source).unwrap()).unwrap()).unwrap(),
        touched: Touched::default(),
        allocation: Default::default(),
    };
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for (table, name) in [("$ObjId", OBJECT_ID_INDEX), ("$Reparse", REPARSE_INDEX)] {
        let number = lookup(&work, table);
        let (original, blocks) = keys_of(&work, number, name);
        let mut synthetic = Vec::new();
        for _ in 0..400 {
            let reference = (next() & 0xffff_ffff) | (1 << 48);
            let entry = if name == OBJECT_ID_INDEX {
                let mut guid = next().to_le_bytes().to_vec();
                guid.extend(next().to_le_bytes());
                object_id_entry(&guid, reference).unwrap()
            } else {
                reparse_point_entry(0x8000_0000 | (next() as u32 & 0x1f), reference).unwrap()
            };
            synthetic.push(entry);
        }
        // Without spare allocation only the root holds keys; fit what it can:
        // the largest prefix whose rebuild succeeds on a fork of the plan.
        let fits = |work: &Context<'_>, count: usize| {
            edit(&mut work.fork().unwrap(), number, name, &synthetic[..count], true).is_ok()
        };
        let fitted = if fits(&work, synthetic.len()) {
            synthetic.len()
        } else {
            let (mut low, mut high) = (0, synthetic.len());
            while high - low > 1 {
                let middle = (low + high) / 2;
                if fits(&work, middle) {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            low
        };
        assert!(fitted > 0, "{table}: no synthetic key fits");
        edit(&mut work, number, name, &synthetic[..fitted], true).unwrap();
        let (with_synthetic, _) = keys_of(&work, number, name);
        assert_eq!(with_synthetic.len(), original.len() + fitted);
        edit(&mut work, number, name, &synthetic[..fitted], false).unwrap();
        assert_eq!(keys_of(&work, number, name).0, original, "{table}: original keys restored");
        println!(
            "view_index={table} record={number} original={} inserted_then_deleted={fitted} blocks={blocks}",
            original.len()
        );
    }
    assert!(audited(&work), "view index round trip fails the full audit");
}

fn audited(work: &Context<'_>) -> bool {
    checker::consistency::audit_reader(
        PlannedImage::open(work.source, &work.plan).unwrap(),
        work.boot,
        |_, _, _| Ok(()),
        |_| Ok(()),
        Default::default(),
        work.plan.index_cache_bytes,
    )
    .unwrap()
    .passed()
}
