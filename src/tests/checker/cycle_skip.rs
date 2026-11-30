//! Module: cycle_skip_tests
//! Purpose: Verify selected cycle coverage, queue policy and interrupted repair.
//! Created: 2026-11-28
//! Architecture: Exercises the shared audit and durable journal on disposable
//!     images, with complete checks proving that skipped cycles remain visible.

use super::*;
use checker::consistency::{AuditOptions, IndexCachePasses, IndexCheck};
use std::path::PathBuf;

fn copy(source: &Path, target: &Path) {
    assert!(std::process::Command::new("cp")
        .args(["--reflink=auto", "--sparse=always", "--"])
        .arg(source)
        .arg(target)
        .status()
        .unwrap()
        .success());
}

fn same_bytes(left: &Path, right: &Path) -> bool {
    let mut left = File::open(left).unwrap();
    let mut right = File::open(right).unwrap();
    if left.metadata().unwrap().len() != right.metadata().unwrap().len() {
        return false;
    }
    const COMPARISON_BYTES: usize = 64 * checker::KIB as usize;
    let mut a = vec![0; COMPARISON_BYTES];
    let mut b = a.clone();
    loop {
        let length = left.read(&mut a).unwrap();
        if length == 0 {
            return true;
        }
        right.read_exact(&mut b[..length]).unwrap();
        if a[..length] != b[..length] {
            return false;
        }
    }
}

#[test]
fn cycle_policy_preserves_legacy_words_and_rejects_unknown_flags() {
    const SKIP_CYCLES: u64 = 0x2_0000;
    const QUICK_AUTO: u64 = 0x1_ffff;
    const FULL_AUTO: u64 = 0xffff;
    for mode in [IndexCheck::Full, IndexCheck::Quick] {
        for passes in [
            IndexCachePasses::Auto,
            IndexCachePasses::Streaming,
            IndexCachePasses::Count(std::num::NonZeroU16::new(2).unwrap()),
        ] {
            for skipped in [false, true] {
                let policy =
                    AuditOptions { skip_directory_cycles: skipped, index_check: mode, index_cache_passes: passes };
                let word = policy.index_policy_word();
                assert_eq!(AuditOptions::from_index_policy_word(word), Some(policy));
                assert_eq!(word & SKIP_CYCLES != 0, skipped);
            }
        }
    }
    assert_eq!(AuditOptions::from_index_policy_word(FULL_AUTO), Some(AuditOptions::default()));
    assert_eq!(
        AuditOptions::from_index_policy_word(QUICK_AUTO),
        Some(AuditOptions { index_check: IndexCheck::Quick, ..Default::default() })
    );
    assert!(AuditOptions::from_index_policy_word(u64::MAX).is_none());
}

#[test]
#[ignore = "requires SLATE_CYCLE_SKIP_SOURCE, SLATE_CYCLE_SKIP_DAMAGED and SLATE_CYCLE_SKIP_OUTPUT"]
fn selected_cycle_policy_survives_queues_repair_and_every_resume() {
    use super::index_repair_journal_tests::repair_journal_boundaries;
    let source = PathBuf::from(std::env::var_os("SLATE_CYCLE_SKIP_SOURCE").unwrap());
    let damaged = PathBuf::from(std::env::var_os("SLATE_CYCLE_SKIP_DAMAGED").unwrap());
    let output = PathBuf::from(std::env::var_os("SLATE_CYCLE_SKIP_OUTPUT").unwrap());
    std::fs::create_dir_all(&output).unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    let selected = AuditOptions {
        skip_directory_cycles: true,
        index_check: IndexCheck::Quick,
        index_cache_passes: IndexCachePasses::Count(std::num::NonZeroU16::new(2).unwrap()),
    };
    let options = RepairOptions { index_audit: selected, ..Default::default() };
    let full = checker::consistency::audit(&source, boot, Default::default()).unwrap();
    assert!(full.findings.iter().any(|finding| finding.code == "directory-cycle"));
    let skipped = checker::consistency::audit(&source, boot, selected).unwrap();
    assert!(skipped.passed() && !skipped.directory_cycles_checked);
    let mut audit = checker::consistency::audit(&damaged, boot, selected).unwrap();
    assert!(audit.errors > 0 && !audit.directory_cycles_checked);
    let queue = output.join("scan.queue");
    checker::publish_spotfix_queue(&queue, &File::open(&output).unwrap(), 0, boot, &mut audit, selected).unwrap();
    let ticket = checker::read_spotfix_ticket(&queue).unwrap();
    assert_eq!(ticket.index_audit, selected);
    checker::verify_spotfix_worklist(&queue, &mut audit, ticket).unwrap();
    let mut wrong =
        checker::consistency::audit(&damaged, boot, AuditOptions { skip_directory_cycles: false, ..selected }).unwrap();
    assert!(checker::verify_spotfix_worklist(&queue, &mut wrong, ticket).is_err());
    let retained = checker::SpotfixQueue::open(&queue).unwrap();
    let reference = output.join("reference.img");
    copy(&damaged, &reference);
    let journal = output.join("reference.journal");
    apply_in_place_journal(
        OpenOptions::new().read(true).write(true).open(&reference).unwrap(),
        &journal,
        false,
        Some(&retained),
        InPlaceOperation::RepairWithOptions(options),
        None,
        &mut |_| {},
    )
    .unwrap();
    let completed = journal.with_extension("journal.completed");
    // The journal sync, both guard syncs, each patch and final publication are
    // all injected independently, following the shared journal boundary contract.
    let boundaries = repair_journal_boundaries(&completed);
    for boundary in 1..=boundaries {
        let target = output.join("interrupted.img");
        let journal = output.join(format!("boundary-{boundary}.journal"));
        copy(&damaged, &target);
        let open = || OpenOptions::new().read(true).write(true).open(&target).unwrap();
        let result = apply_in_place_journal(
            open(),
            &journal,
            false,
            Some(&retained),
            InPlaceOperation::RepairWithOptions(options),
            Some(boundary),
            &mut |_| {},
        );
        if let Err(error) = result {
            assert!(error.to_string().contains("injected"), "{boundary}: {error}");
        }
        if journal.exists() {
            let changed =
                RepairOptions { index_audit: AuditOptions { skip_directory_cycles: false, ..selected }, ..options };
            let error = apply_in_place_journal(
                open(),
                &journal,
                true,
                None,
                InPlaceOperation::RepairWithOptions(changed),
                None,
                &mut |_| {},
            )
            .unwrap_err();
            assert!(error.to_string().contains("policy mismatch"), "{error}");
            apply_in_place_journal(
                open(),
                &journal,
                true,
                None,
                InPlaceOperation::RepairWithOptions(options),
                None,
                &mut |_| {},
            )
            .unwrap();
        }
        assert!(same_bytes(&target, &reference), "{boundary}: resume differs");
        assert!(checker::consistency::audit(&target, boot, selected).unwrap().passed());
        assert!(checker::consistency::audit(&target, boot, Default::default())
            .unwrap()
            .findings
            .iter()
            .any(|finding| finding.code == "directory-cycle"));
    }
    println!(
        "cycle_skip_resume_boundaries={boundaries} queue_policy=preserved changed_policy=refused cycle_retained=1"
    );
}

#[test]
#[ignore = "requires SLATE_CYCLE_SKIP_SURFACE and SLATE_CYCLE_SKIP_SURFACE_OUTPUT"]
fn surface_journals_bind_cycle_policy_without_changing_legacy_formats() {
    use std::os::unix::fs::PermissionsExt;
    let source = PathBuf::from(std::env::var_os("SLATE_CYCLE_SKIP_SURFACE").unwrap());
    let output = PathBuf::from(std::env::var_os("SLATE_CYCLE_SKIP_SURFACE_OUTPUT").unwrap());
    std::fs::create_dir_all(&output).unwrap();
    std::fs::set_permissions(&output, std::fs::Permissions::from_mode(crate::linux::PRIVATE_DIRECTORY_MODE)).unwrap();
    let original = std::fs::read(&source).unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    for reassess in [false, true] {
        let directory = output.join(if reassess { "reassess" } else { "recover" });
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(crate::linux::PRIVATE_DIRECTORY_MODE))
            .unwrap();
        let target = directory.join("target.img");
        copy(&source, &target);
        let archive = directory.join("capture.rescue");
        super::file_recovery_tests::error_archive(&target, &archive, &original, &[], false);
        let map = directory.join("loss.tsv");
        let journal = directory.join("repair.journal");
        let options = RepairOptions {
            index_audit: AuditOptions { skip_directory_cycles: true, ..Default::default() },
            rescan_bad_clusters: reassess,
            ..Default::default()
        };
        let prepared = prepare_archive_recovery(&archive, &map, &journal, &mut |_| {}, options).unwrap();
        let mut recovery = RecoveryJournal {
            index_audit: options.index_audit,
            archive: prepared.archive,
            loss_map: prepared.loss_map,
            archive_checksum: prepared.archive_checksum,
            loss_map_checksum: prepared.loss_map_checksum,
            changes: Some(prepared.plan),
            template: Some(prepared.template),
            bad: prepared.bad,
            cluster_bytes: boot.cluster_bytes,
            rescan_bad_clusters: reassess,
            latest_classification: reassess,
        };
        let reference = directory.join("reference.img");
        copy(&source, &reference);
        apply_in_place_journal(
            OpenOptions::new().read(true).write(true).open(&reference).unwrap(),
            &directory.join("reference.journal"),
            false,
            None,
            InPlaceOperation::Recover(&recovery),
            None,
            &mut |_| {},
        )
        .unwrap();
        let open = || OpenOptions::new().read(true).write(true).open(&target).unwrap();
        let error = apply_in_place_journal(
            open(),
            &journal,
            false,
            None,
            InPlaceOperation::Recover(&recovery),
            Some(3),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected"), "{error}");
        let mut magic = [0; 8];
        File::open(&journal).unwrap().read_exact(&mut magic).unwrap();
        assert_eq!(&magic, if reassess { b"SLTRCP02" } else { b"SLTRCP01" });
        recovery.index_audit = AuditOptions::default();
        let legacy = InPlaceOperation::Recover(&recovery);
        assert_eq!(legacy.header_bytes(), RECOVERY_POLICY_OFFSET);
        assert_eq!(legacy.magic(), if reassess { b"SLTRCB02" } else { b"SLTRCV01" });
        let before = std::fs::read(&target).unwrap();
        assert!(apply_in_place_journal(open(), &journal, true, None, legacy, None, &mut |_| {},).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), before);
        recovery.index_audit = options.index_audit;
        apply_in_place_journal(open(), &journal, true, None, InPlaceOperation::Recover(&recovery), None, &mut |_| {})
            .unwrap();
        assert!(checker::consistency::audit(&target, boot, options.index_audit).unwrap().passed());
        assert!(same_bytes(&reference, &target));
        let full_source = checker::consistency::audit(&source, boot, Default::default()).unwrap();
        if full_source.findings.iter().any(|finding| finding.code == "directory-cycle") {
            assert!(checker::consistency::audit(&target, boot, Default::default())
                .unwrap()
                .findings
                .iter()
                .any(|finding| finding.code == "directory-cycle"));
        }
    }
    println!("cycle_skip_surface_modes=2 changed_policy=refused legacy_formats=preserved");
}
