//! Module: index_repair_journal_tests
//! Purpose: Verify queued policies and MFT families survive interrupted offline repair.
//! Created: 2026-10-01
//! Architecture: Runs the durable journal engine on private disposable files;
//!     the public entry point separately requires an exclusive device claim.

use super::*;
use std::os::unix::fs::PermissionsExt;

pub(super) fn repair_journal_count(journal: &Path) -> u64 {
    const COUNT_OFFSET: usize = 32;
    let mut header = vec![0; InPlaceOperation::Repair.header_bytes()];
    File::open(journal).unwrap().read_exact(&mut header).unwrap();
    u64_at(&header, COUNT_OFFSET).unwrap()
}

pub(super) fn repair_journal_boundaries(journal: &Path) -> u64 {
    const JOURNAL_PUBLICATION_POINTS: u64 = 4;
    repair_journal_count(journal) + JOURNAL_PUBLICATION_POINTS
}

#[test]
#[ignore = "requires SLATE_NATIVE_SPOTFIX_SURFACE: dirty copies of the native surface controls"]
fn native_surface_requests_recheck_readable_ranges() {
    // Readable ranges need no remapping. Windows treats a range that is not one
    // mapped run (BadClusters) or lies past the volume (BadFreeClusters, clamped)
    // as nothing to do, so every request here is acknowledged.
    let directory = std::path::PathBuf::from(std::env::var_os("SLATE_NATIVE_SPOTFIX_SURFACE").unwrap());
    for name in ["allocated", "free", "stale", "resident", "absent", "allocated-outside", "free-outside"] {
        let source = directory.join(format!("{name}.img"));
        let boot = checker::probe(&source).unwrap().boot;
        assert_eq!(checker::native_spotfix_status(&source).unwrap().commands.surface_requests, 1, "{name}");
        let outcome = native_spotfix_outcome(&source, &mut |_| {}).unwrap();
        assert!(!outcome.force_full_check, "{name}");
        let plan = outcome.plan;
        assert_eq!(native_log_in_plan(&source, boot, &plan).unwrap().state.unwrap().checkpoint.pending, 0, "{name}");
        assert!(
            checker::consistency::audit_reader(
                PlannedImage::open(&source, &plan).unwrap(),
                boot,
                |_, _, _| Ok(()),
                |_| Ok(()),
                Default::default(),
                plan.index_cache_bytes,
            )
            .unwrap()
            .passed(),
            "{name}"
        );
        assert_eq!(checker::native_spotfix_status(&source).unwrap().state.unwrap().checkpoint.pending, 1);
        println!("native_surface_case={name} audit=passed pending_candidate=0 source_unchanged=1");
    }
}

#[test]
#[ignore = "requires SLATE_NATIVE_SPOTFIX_SOURCE, SLATE_NATIVE_CORRUPT_ACK and SLATE_SPOTFIX_OUTPUT"]
fn native_spotfix_acknowledgement_survives_every_publication_boundary() {
    use std::os::unix::fs::FileExt;
    const DIRTY_GUARDS: u64 = 2;
    const TEAR_OFFSET: usize = 24;
    const TEAR_BYTES: usize = 16;
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NATIVE_SPOTFIX_SOURCE").unwrap());
    let expected_log = std::fs::read(std::env::var_os("SLATE_NATIVE_CORRUPT_ACK").unwrap()).unwrap();
    let output = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_OUTPUT").unwrap()).join("publication");
    std::fs::create_dir_all(output.parent().unwrap()).unwrap();
    std::fs::create_dir(&output).unwrap();
    let status = checker::native_spotfix_status(&source).unwrap();
    assert!(status.state.unwrap().checkpoint.pending > 0);
    let boot = checker::probe(&source).unwrap().boot;
    let ordinary = structural_repair_plan(&source, &mut |_| {}, PlanInputs::default()).unwrap();
    assert!(native_log_in_plan(&source, boot, &ordinary).unwrap().reset);
    let planned = native_spotfix_plan(&source, &mut |_| {}).unwrap();
    let mut volume = PlannedImage::volume(&source, &planned, boot).unwrap();
    let mft_image = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&mft_image).unwrap();
    let family = checker::native_spotfix_family(&mut volume, &mft).unwrap().unwrap();
    let record = MftRecord::from_decoded(&family).unwrap();
    let data = record.stream(ATTR_DATA, ntfs_rs::corruption::STREAM_NAME).unwrap();
    let mut actual = vec![0; expected_log.len()];
    volume.read_attribute(data, 0, &mut actual).unwrap();
    assert!(actual == expected_log, "candidate differs from the native acknowledgement");
    drop(volume);
    let reference = output.join("reference.img");
    let image = output.join("interrupted.img");
    std::fs::copy(&source, &reference).unwrap();
    std::fs::copy(&source, &image).unwrap();
    let open = |path: &Path| OpenOptions::new().read(true).write(true).open(path).unwrap();
    let reference_journal = output.join("reference.journal");
    apply_in_place_journal(
        open(&reference),
        &reference_journal,
        false,
        None,
        InPlaceOperation::NativeSpotfix,
        None,
        &mut |_| {},
    )
    .unwrap();
    let completed = reference_journal.with_extension("journal.completed");
    assert!(retained_native_spotfix(&completed).unwrap());
    let boundaries = repair_journal_boundaries(&completed);
    let mut reader = File::open(&completed).unwrap();
    let mut header = vec![0; InPlaceOperation::NativeSpotfix.header_bytes()];
    reader.read_exact(&mut header).unwrap();
    let count = repair_journal_count(&completed);
    let mut patches = Vec::new();
    for _ in 0..count {
        patches.push(read_repair_patch(&mut reader, std::fs::metadata(&source).unwrap().len()).unwrap());
    }
    let reset = || {
        let file = open(&image);
        for patch in &patches {
            file.write_all_at(&patch.before, patch.physical).unwrap();
        }
        for guard in patches.iter().take(DIRTY_GUARDS as usize) {
            file.write_all_at(&guard.before, guard.physical).unwrap();
        }
        file.sync_all().unwrap();
    };
    for boundary in 1..=boundaries {
        reset();
        let journal = output.join(format!("{boundary}.journal"));
        let error = apply_in_place_journal(
            open(&image),
            &journal,
            false,
            None,
            InPlaceOperation::NativeSpotfix,
            Some(boundary),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected"), "{boundary}: {error}");
        if journal.exists() {
            if boundary == count - 1 {
                let acknowledgement = &patches[(count - DIRTY_GUARDS - 1) as usize];
                assert!(acknowledgement.before.len() >= TEAR_OFFSET + TEAR_BYTES);
                open(&image)
                    .write_all_at(
                        &acknowledgement.before[TEAR_OFFSET..TEAR_OFFSET + TEAR_BYTES],
                        acknowledgement.physical + TEAR_OFFSET as u64,
                    )
                    .unwrap();
            }
            apply_in_place_journal(
                open(&image),
                &journal,
                true,
                None,
                InPlaceOperation::NativeSpotfix,
                None,
                &mut |_| {},
            )
            .unwrap();
        }
        compare_recovery_files(&mut File::open(&image).unwrap(), &mut File::open(&reference).unwrap()).unwrap();
        assert_eq!(checker::native_spotfix_stored_status(&image).unwrap().state.unwrap().checkpoint.pending, 0);
    }
    let noop = output.join("empty.journal");
    apply_in_place_journal(open(&image), &noop, false, None, InPlaceOperation::NativeSpotfix, None, &mut |_| {})
        .unwrap();
    assert!(!noop.exists());
    std::fs::remove_file(image).unwrap();
    println!("native_spotfix_boundaries={boundaries} native_ack_bytes=matched torn_ack_resume=passed ordinary_repair_reset=1");
}

#[test]
#[ignore = "requires SLATE_NATIVE_SPOTFIX_CONTROLS and SLATE_SPOTFIX_OUTPUT"]
fn native_unusable_logs_force_a_full_check_then_reset() {
    use ntfs_rs::volume_info::{VOLUME_FULL_CHECK_REQUIRED, VOLUME_IS_DIRTY};
    let controls = std::path::PathBuf::from(std::env::var_os("SLATE_NATIVE_SPOTFIX_CONTROLS").unwrap());
    let output = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_OUTPUT").unwrap()).join("unusable");
    std::fs::create_dir_all(output.parent().unwrap()).unwrap();
    std::fs::create_dir(&output).unwrap();
    for name in ["bad-checkpoint", "unknown-command"] {
        let image = output.join(format!("{name}.img"));
        std::fs::copy(controls.join(format!("{name}.img")), &image).unwrap();
        assert!(native_log_unusable(&checker::native_spotfix_status(&image).unwrap()), "{name}");
        let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
        // Windows /spotfix: ForceFullChkdsk sets the flags and keeps the log.
        let journal = output.join(format!("{name}-spotfix.journal"));
        apply_in_place_journal(open(), &journal, false, None, InPlaceOperation::NativeSpotfix, None, &mut |_| {})
            .unwrap_or_else(|error| panic!("{name} spotfix: {error}"));
        let flags = checker::probe(&image).unwrap().info.flags;
        assert_eq!(
            flags & (VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED),
            VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED
        );
        assert!(native_log_unusable(&checker::native_spotfix_status(&image).unwrap()), "{name}: log changed");
        // Windows /F: the full repair resets the log and clears the request.
        let journal = output.join(format!("{name}-repair.journal"));
        apply_in_place_journal(open(), &journal, false, None, InPlaceOperation::Repair, None, &mut |_| {})
            .unwrap_or_else(|error| panic!("{name} repair: {error}"));
        let after = checker::native_spotfix_stored_status(&image).unwrap();
        assert!(after.reset && !after.unusable, "{name}: {after:?}");
        assert_eq!(checker::probe(&image).unwrap().info.flags & (VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED), 0);
        assert!(structural_repair_plan(&image, &mut |_| {}, PlanInputs::default()).unwrap().is_empty());
        std::fs::remove_file(&image).unwrap();
        println!("native_unusable={name} spotfix=full_check_forced repair=log_reset clean_after=1");
    }
}

#[test]
#[ignore = "requires SLATE_NATIVE_SPOTFIX_CONTROLS"]
fn native_full_check_reset_does_not_replay_stale_commands() {
    let controls = std::path::PathBuf::from(std::env::var_os("SLATE_NATIVE_SPOTFIX_CONTROLS").unwrap());
    let source = controls.join("reset-log.img");
    let status = checker::native_spotfix_status(&source).unwrap();
    assert!(status.reset && status.state.is_none());
    assert_eq!(status.commands.records, 0);
    let plan = structural_repair_plan(&source, &mut |_| {}, PlanInputs::default()).unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    let settled = native_log_in_plan(&source, boot, &plan).unwrap();
    assert!(settled.reset && settled.state.is_none());
    println!("native_reset_marker=accepted stale_commands=0 full_audit=passed");
}

fn command_stream(code: u16) -> Vec<u8> {
    use ntfs_rs::bytes::{p16, p32};
    use ntfs_rs::corruption as layout;
    let mut bytes = vec![0; layout::RECORD_HEADER_BYTES];
    bytes[layout::VERSION_OFFSET] = layout::VERSION;
    p16(&mut bytes, layout::COMMAND_OFFSET, code).unwrap();
    p32(&mut bytes, layout::LENGTH_OFFSET, layout::RECORD_HEADER_BYTES as u32).unwrap();
    p32(&mut bytes, layout::COMMAND_LENGTH_OFFSET, layout::COMMAND_HEADER_BYTES as u32).unwrap();
    bytes
}

#[test]
fn exported_commands_validate_the_entire_stream_before_dispatch() {
    use ntfs_rs::corruption::Command;
    let mut file = checker::consistency::scratch_file().unwrap();
    let mut bytes = command_stream(Command::NoOp as u16);
    bytes.extend(command_stream(Command::FullCheck as u16));
    file.write_all(&bytes).unwrap();
    let summary = checker::read_spotfix_commands(&mut file).unwrap();
    assert_eq!((summary.records, summary.no_ops, summary.full_check_requests), (2, 1, 1));
    file.write_all(&[0]).unwrap();
    assert!(checker::read_spotfix_commands(&mut file).is_err());
}

#[test]
fn exported_commands_refuse_unknown_codes_and_oversized_records() {
    use ntfs_rs::bytes::p32;
    use ntfs_rs::corruption as layout;
    let mut file = checker::consistency::scratch_file().unwrap();
    file.write_all(&command_stream(u16::MAX)).unwrap();
    assert!(checker::read_spotfix_commands(&mut file).unwrap_err().to_string().contains("unsupported"));
    file.set_len(0).unwrap();
    file.rewind().unwrap();
    let mut bytes = command_stream(layout::Command::NoOp as u16);
    bytes.resize(layout::MAX_COMMAND_BYTES + 1, 0);
    let length = bytes.len() as u32;
    p32(&mut bytes, layout::LENGTH_OFFSET, length).unwrap();
    file.write_all(&bytes).unwrap();
    assert!(checker::read_spotfix_commands(&mut file).is_err());
    file.set_len(0).unwrap();
    assert!(checker::read_spotfix_commands(&mut file).is_err());
}

#[test]
#[ignore = "requires SLATE_SPOTFIX_COMMANDS and SLATE_SPOTFIX_FIXTURES owned controls"]
fn exported_spotfix_commands_use_guarded_repair_and_resume() {
    use ntfs_rs::corruption::Command;
    let commands = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_COMMANDS").unwrap());
    let fixtures = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_FIXTURES").unwrap());
    let output = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_OUTPUT").unwrap());
    std::fs::create_dir(&output).unwrap();
    let source = fixtures.join("ea.img");
    let clean = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_CLEAN").unwrap());
    let expected_path = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_EXPECTED").unwrap());
    let original = std::fs::read(&source).unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    let image = output.join("working.img");
    let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
    let expected = std::fs::read(expected_path).unwrap();
    let mut full_boundaries = 0;
    for code in Command::NoOp as u16..=Command::IndexCycle as u16 {
        let command = Command::from_code(code).unwrap();
        let summary = checker::inspect_spotfix_commands(&commands.join(format!("verb-{code}.bin"))).unwrap();
        let journal = output.join(format!("verb-{code}.journal"));
        std::fs::write(&image, &original).unwrap();
        let result = spotfix_commands_claimed(open(), &journal, boot.serial_number, summary, None, &mut |_| {});
        if command.requires_surface_recovery() || matches!(command, Command::NoOp | Command::ProactiveScan) {
            assert!(result.is_err(), "{command:?}");
            assert!(!journal.exists());
            assert!(std::fs::read(&image).unwrap() == original);
            if !command.requires_surface_recovery() {
                std::fs::copy(&clean, &image).unwrap();
                spotfix_commands_claimed(open(), &journal, boot.serial_number, summary, None, &mut |_| {}).unwrap();
                assert!(!journal.exists());
                assert!(std::fs::read(&image).unwrap() == std::fs::read(&clean).unwrap());
            }
        } else {
            result.unwrap();
            assert!(std::fs::read(&image).unwrap() == expected, "{command:?}: repair differs");
            if command == Command::FullCheck {
                full_boundaries = repair_journal_boundaries(&journal.with_extension("journal.completed"));
                std::fs::copy(&image, output.join("full-check-result.img")).unwrap();
            }
        }
        println!("exported_command={command:?} passed=1");
    }
    let summary = checker::inspect_spotfix_commands(&commands.join("verb-1.bin")).unwrap();
    let bad_serial_journal = output.join("wrong-serial.journal");
    std::fs::write(&image, &original).unwrap();
    assert!(spotfix_commands_claimed(open(), &bad_serial_journal, !boot.serial_number, summary, None, &mut |_| {})
        .unwrap_err()
        .to_string()
        .contains("another volume"));
    assert!(!bad_serial_journal.exists());
    assert!(std::fs::read(&image).unwrap() == original);
    for boundary in 1..=full_boundaries {
        std::fs::write(&image, &original).unwrap();
        let journal = output.join(format!("interrupt-{boundary}.journal"));
        let error =
            spotfix_commands_claimed(open(), &journal, boot.serial_number, summary, Some(boundary), &mut |_| {})
                .unwrap_err();
        assert!(error.to_string().contains("injected"), "{boundary}: {error}");
        if journal.exists() {
            apply_in_place_journal(open(), &journal, true, None, InPlaceOperation::Repair, None, &mut |_| {}).unwrap();
        }
        assert!(std::fs::read(&image).unwrap() == expected, "{boundary}: resume differs");
    }
    assert!(std::fs::read(&source).unwrap() == original);
    std::fs::remove_file(image).unwrap();
    println!("exported_commands=20 interruption_boundaries={full_boundaries} source_unchanged=1");
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_WINDOWS_CLEAN_IMAGE, a retained clean Windows volume"]
fn persistent_volume_setting_keeps_assessment_and_write_admission_separate() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_WINDOWS_CLEAN_IMAGE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-setting-check-{}-{nonce}", std::process::id(),));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let image = directory.join("setting.img");
    std::fs::copy(&source, &image).unwrap();
    let mut volume = checker::open_volume(&image).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let family = RepairFamily::load(&mut volume, &mft, 3).unwrap();
    let mut edits = RepairPlan::new(original.len() as u64).unwrap();
    family
        .patch_resident_values(
            &mut volume,
            &mft,
            ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION,
            &[],
            &mut |value| {
                value[10..12].copy_from_slice(&ntfs_rs::volume_info::VOLUME_NO_SHORT_NAMES.to_le_bytes());
                Ok(())
            },
            &mut edits,
        )
        .unwrap();
    drop(volume);
    let mut file = OpenOptions::new().write(true).open(&image).unwrap();
    for edit in edits.iter() {
        let edit = edit.unwrap();
        file.seek(SeekFrom::Start(edit.physical)).unwrap();
        file.write_all(&edit.after).unwrap();
    }
    file.sync_all().unwrap();
    drop(file);
    let before = std::fs::read(&image).unwrap();
    let report = checker::check_device(&image, Default::default(), None).unwrap();
    assert!(report.passed());
    assert_eq!(report.volume_flags, 0x80);
    assert_eq!(report.log_state, "clean-shutdown");
    assert!(!report.write_ready());
    assert_eq!(std::fs::read(&image).unwrap(), before);
    let repaired = directory.join("repaired.img");
    repair_to(&image, &repaired, None, &mut |_| {}, Default::default()).unwrap();
    let report = checker::check_device(&repaired, Default::default(), None).unwrap();
    assert!(report.passed() && report.write_ready());
    assert_eq!(report.volume_flags, 0x80);
    assert_eq!(report.log_state, "empty-checkpoint");
    assert_eq!(std::fs::read(&image).unwrap(), before);
    assert_eq!(std::fs::read(&source).unwrap(), original);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_INDEX_STALE_IMAGE, a disposable inactive NTFS image"]
fn selected_index_policy_is_bound_to_the_journal_and_every_resume() {
    use checker::consistency::{AuditOptions, IndexCachePasses, IndexCheck};
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_INDEX_STALE_IMAGE").unwrap());
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-index-journal-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let options = AuditOptions { index_check: IndexCheck::Quick, ..Default::default() };
    let boot = checker::probe(&source).unwrap().boot;
    assert!(checker::consistency::audit(&source, boot, options).unwrap().passed());
    assert!(!checker::consistency::audit(&source, boot, Default::default()).unwrap().passed());
    let damaged = directory.join("damaged.img");
    std::fs::copy(&source, &damaged).unwrap();
    let mut volume = checker::open_volume(&damaged).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let bitmap_image = checked_family_image(&mut volume, &mft, 6).unwrap();
    let record = MftRecord::from_decoded(&bitmap_image).unwrap();
    let allocation = record.stream(ATTR_DATA, &[]).unwrap();
    let offset = boot.mft_lcn / 8;
    let mut byte = [0];
    volume.read_attribute(allocation, offset, &mut byte).unwrap();
    let mut physical = None;
    plan_nonresident_overwrite(allocation, boot, offset, 1, |span| {
        physical = Some(span.physical_offset);
        Ok(())
    })
    .unwrap();
    drop(volume);
    let mut file = OpenOptions::new().write(true).open(&damaged).unwrap();
    file.seek(SeekFrom::Start(physical.unwrap())).unwrap();
    file.write_all(&[byte[0] & !(1 << (boot.mft_lcn % 8))]).unwrap();
    file.sync_all().unwrap();
    let repair_options = RepairOptions { index_audit: options, ..Default::default() };
    let plan =
        structural_repair_plan(&damaged, &mut |_| {}, PlanInputs { options: repair_options, ..Default::default() })
            .unwrap();
    assert!(!plan.is_empty());
    let expected = directory.join("expected.img");
    repair_to(&damaged, &expected, None, &mut |_| {}, repair_options).unwrap();
    let expected_bytes = std::fs::read(&expected).unwrap();
    let boundaries = plan.len() as u64 + 8;
    let original = std::fs::read(&damaged).unwrap();
    let queue = directory.join("scan.queue");
    let mut audit = checker::consistency::audit(&damaged, boot, options).unwrap();
    let worklist = audit.worklist_file().unwrap();
    worklist.seek(SeekFrom::Start(0)).unwrap();
    let mut rows = Vec::new();
    worklist.read_to_end(&mut rows).unwrap();
    let digest = |bytes: &[u8]| {
        bytes.iter().fold(0xcbf29ce484222325_u64, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3))
    };
    // Independently encode a quick-mode queue for this real damaged image.
    // A regular test file has device identity zero at the journal boundary.
    let mut header = b"SLTSPT04".to_vec();
    for word in [
        0,
        boot.serial_number,
        boot.total_sectors,
        audit.fingerprint,
        audit.errors,
        rows.len() as u64,
        digest(&rows),
        0x1_ffff,
    ] {
        header.extend_from_slice(&word.to_le_bytes());
    }
    header.extend_from_slice(&digest(&header).to_le_bytes());
    header.extend_from_slice(&rows);
    std::fs::write(&queue, header).unwrap();
    std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ticket = checker::read_spotfix_ticket(&queue).unwrap();
    assert_eq!(ticket.index_audit, options);
    checker::verify_spotfix_worklist(&queue, &mut audit, ticket).unwrap();
    let retained_queue = checker::SpotfixQueue::open(&queue).unwrap();
    let mismatched_journal = directory.join("mismatched.journal");
    let error = apply_in_place_journal(
        OpenOptions::new().read(true).write(true).open(&damaged).unwrap(),
        &mismatched_journal,
        false,
        Some(&retained_queue),
        InPlaceOperation::Repair,
        None,
        &mut |_| {},
    )
    .unwrap_err();
    assert!(error.to_string().contains("policy disagrees"));
    assert!(!mismatched_journal.exists());
    assert_eq!(std::fs::read(&damaged).unwrap(), original);
    for boundary in 1..=boundaries {
        let image = directory.join(format!("{boundary}.img"));
        let journal = directory.join(format!("{boundary}.journal"));
        std::fs::copy(&damaged, &image).unwrap();
        let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
        let error = apply_in_place_journal(
            open(),
            &journal,
            false,
            Some(&retained_queue),
            InPlaceOperation::RepairWithOptions(RepairOptions { index_audit: options, ..Default::default() }),
            Some(boundary),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected"), "{boundary}: {error}");
        if boundary == 1 {
            assert_eq!(std::fs::read(&image).unwrap(), original);
        }
        if journal.exists() {
            let before = std::fs::read(&image).unwrap();
            let changed = AuditOptions { index_cache_passes: IndexCachePasses::Streaming, ..options };
            let error = apply_in_place_journal(
                open(),
                &journal,
                true,
                None,
                InPlaceOperation::RepairWithOptions(RepairOptions { index_audit: changed, ..Default::default() }),
                None,
                &mut |_| {},
            )
            .unwrap_err();
            assert!(error.to_string().contains("policy mismatch"));
            assert_eq!(std::fs::read(&image).unwrap(), before);
            let error =
                apply_in_place_journal(open(), &journal, true, None, InPlaceOperation::Repair, None, &mut |_| {})
                    .unwrap_err();
            assert!(error.to_string().contains("identity/count mismatch"));
            assert_eq!(std::fs::read(&image).unwrap(), before);
            apply_in_place_journal(
                open(),
                &journal,
                true,
                None,
                InPlaceOperation::RepairWithOptions(RepairOptions { index_audit: options, ..Default::default() }),
                None,
                &mut |_| {},
            )
            .unwrap();
        }
        assert!(checker::consistency::audit(&image, boot, options).unwrap().passed());
        assert!(!checker::consistency::audit(&image, boot, Default::default()).unwrap().passed());
        assert!(journal.with_extension("journal.completed").exists());
        let actual = std::fs::read(&image).unwrap();
        assert!(
            actual == expected_bytes,
            "boundary {boundary}: first differing byte {:?}",
            actual.iter().zip(&expected_bytes).position(|(a, b)| a != b),
        );
        eprintln!("Passed index repair journal boundary {boundary}/{boundaries}.");
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_ORPHAN_IMAGE, two objects sharing a missing parent"]
fn recovery_directory_times_survive_every_stored_journal_boundary() {
    use checker::consistency::{AuditOptions, IndexCheck};
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_ORPHAN_IMAGE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-orphan-journal-{}-{nonce}", std::process::id(),));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let prepared = directory.join("prepared.img");
    let template = directory.join("stored.journal");
    std::fs::copy(&source, &prepared).unwrap();
    let options = AuditOptions { index_check: IndexCheck::Quick, ..Default::default() };
    let operation = InPlaceOperation::RepairWithOptions(RepairOptions { index_audit: options, ..Default::default() });
    let open = |path: &Path| OpenOptions::new().read(true).write(true).open(path).unwrap();
    let error =
        apply_in_place_journal(open(&prepared), &template, false, None, operation, Some(1), &mut |_| {}).unwrap_err();
    assert!(error.to_string().contains("injected"));
    assert_eq!(std::fs::read(&prepared).unwrap(), original);

    // All interrupted resumes use this same durable plan and creation time.
    // Independently applying its stored redo bytes supplies the exact oracle.
    let stored = std::fs::read(&template).unwrap();
    let count = u64_at(&stored, 32).unwrap();
    let mut reader = std::io::Cursor::new(&stored);
    reader.set_position(operation.header_bytes() as u64);
    let mut expected = original.clone();
    for _ in 0..count {
        let patch = read_repair_patch(&mut reader, original.len() as u64).unwrap();
        let start = patch.physical as usize;
        assert_eq!(expected[start..start + patch.before.len()], patch.before);
        expected[start..start + patch.after.len()].copy_from_slice(&patch.after);
    }
    let expected_path = directory.join("expected.img");
    std::fs::write(&expected_path, &expected).unwrap();
    let boot = checker::probe(&expected_path).unwrap().boot;
    assert!(checker::consistency::audit(&expected_path, boot, Default::default()).unwrap().passed());
    let mut volume = checker::open_volume(&expected_path).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let slots = mft.stream(ATTR_DATA, &[]).unwrap().initialized_size().unwrap() / u64::from(boot.record_bytes);
    let mut old_volume = checker::open_volume(&source).unwrap();
    let old_zero = checker::consistency::mft_image(&mut old_volume).unwrap();
    let old_mft = MftRecord::from_decoded(&old_zero).unwrap();
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut old_raw = raw.clone();
    let mut times = Vec::new();
    for number in 16..slots {
        volume.read_mft_record(&mft, number, &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        if record.flags().unwrap() != 3 {
            continue;
        }
        old_volume.read_mft_record(&old_mft, number, &mut old_raw).unwrap();
        let old = MftRecord::parse(&mut old_raw, boot.bytes_per_sector).unwrap();
        if old.flags().unwrap() & 1 != 0 {
            continue;
        }
        let standard = record.local_attribute(0x10, &[]).unwrap().unwrap();
        let value = standard.resident_value().unwrap();
        for offset in [0, 8, 16, 24] {
            times.push(u64_at(value, offset).unwrap());
        }
    }
    assert_eq!(times.len(), 8, "one found folder and one grouped directory");
    assert!(times[0] > 0);
    assert!(times.iter().all(|time| *time == times[0]));
    drop(volume);
    drop(old_volume);

    let boundaries = count + 4;
    for boundary in 1..=boundaries {
        let image = directory.join(format!("{boundary}.img"));
        let journal = directory.join(format!("{boundary}.journal"));
        std::fs::copy(&source, &image).unwrap();
        std::fs::write(&journal, &stored).unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = apply_in_place_journal(open(&image), &journal, true, None, operation, Some(boundary), &mut |_| {})
            .unwrap_err();
        assert!(error.to_string().contains("injected"), "{boundary}: {error}");
        if journal.exists() {
            assert_eq!(std::fs::read(&journal).unwrap(), stored);
            apply_in_place_journal(open(&image), &journal, true, None, operation, None, &mut |_| {}).unwrap();
        }
        assert!(journal.with_extension("journal.completed").exists());
        assert_eq!(std::fs::read(&image).unwrap(), expected, "boundary {boundary}");
        assert!(checker::consistency::audit(&image, boot, Default::default()).unwrap().passed());
        assert_eq!(std::fs::read(&source).unwrap(), original);
        eprintln!("Passed recovery-directory journal boundary {boundary}/{boundaries}.");
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_RESIDENT_MFT_IMAGE, a disposable fragmented resident-bitmap MFT"]
fn resident_mft_externalization_survives_every_journal_boundary() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_RESIDENT_MFT_IMAGE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let boot = ntfs_rs::boot::BootSector::parse(&original[..512]).unwrap();
    let start = boot.mft_byte_offset().unwrap() as usize;
    let mut raw = original[start..start + boot.record_bytes as usize].to_vec();
    let zero = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    assert!(!zero.stream(ATTR_BITMAP, &[]).unwrap().nonresident);
    assert!(!zero.attributes().any(|item| {
        let item = item.unwrap();
        item.kind == ATTR_DATA && item.name_utf16le().unwrap().is_empty()
    }));
    mft_publication_journal_boundaries(&source);
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_MFT_BITMAP_IMAGE, a disposable damaged MFT bitmap"]
fn mft_bitmap_reconstruction_survives_every_journal_boundary() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_MFT_BITMAP_IMAGE").unwrap());
    mft_publication_journal_boundaries(&source);
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_WINDOWS_CLEAN_IMAGE, a retained clean Windows volume"]
fn dirty_only_volume_journal_preserves_settings_and_legacy_resume() {
    use ntfs_rs::volume_info::{VOLUME_FLAGS_OFFSET, VOLUME_IS_DIRTY, WRITABLE_VOLUME_FLAGS};
    const DIRTY_SETTINGS: u16 = WRITABLE_VOLUME_FLAGS | VOLUME_IS_DIRTY;
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_WINDOWS_CLEAN_IMAGE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-dirty-only-journal-{}-{nonce}", std::process::id(),));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let image = directory.join("dirty.img");
    repair_to(&source, &image, None, &mut |_| {}, Default::default()).unwrap();
    let boot = checker::probe(&image).unwrap().boot;
    let mut volume = checker::open_volume(&image).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let family = RepairFamily::load(&mut volume, &mft, 3).unwrap();
    let mut edits = RepairPlan::new(std::fs::metadata(&image).unwrap().len()).unwrap();
    family
        .patch_resident_values(
            &mut volume,
            &mft,
            ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION,
            &[],
            &mut |value| {
                value[VOLUME_FLAGS_OFFSET..VOLUME_FLAGS_OFFSET + size_of::<u16>()]
                    .copy_from_slice(&DIRTY_SETTINGS.to_le_bytes());
                Ok(())
            },
            &mut edits,
        )
        .unwrap();
    drop(volume);
    let open = |path: &Path| OpenOptions::new().read(true).write(true).open(path).unwrap();
    let mut file = open(&image);
    for edit in edits.iter() {
        let edit = edit.unwrap();
        file.seek(SeekFrom::Start(edit.physical)).unwrap();
        file.write_all(&edit.after).unwrap();
    }
    file.sync_all().unwrap();
    drop(file);
    let dirty = std::fs::read(&image).unwrap();
    let report = checker::check_device(&image, Default::default(), None).unwrap();
    assert_eq!(report.log_state, "empty-checkpoint");
    assert_eq!(report.volume_flags, DIRTY_SETTINGS);
    assert!(structural_repair_plan(&image, &mut |_| {}, PlanInputs::default()).unwrap().is_empty());
    mft_publication_journal_boundaries(&image);

    // A zero-change plan must still record both real guard preimages and
    // mirror-first clean finalizers. Retained old journals restore original
    // flags; new normal repair must subsequently clear only the dirty bit.
    let journal = directory.join("legacy.journal");
    let error =
        apply_in_place_journal(open(&image), &journal, false, None, InPlaceOperation::Repair, Some(1), &mut |_| {})
            .unwrap_err();
    assert!(error.to_string().contains("injected"), "{error}");
    let mut stored = std::fs::read(&journal).unwrap();
    let count = u64_at(&stored, 32).unwrap();
    assert_eq!(count, 4);
    let mut reader = std::io::Cursor::new(&stored);
    reader.set_position(InPlaceOperation::Repair.header_bytes() as u64);
    let mut records = Vec::new();
    let mut offsets = Vec::new();
    for _ in 0..count {
        let patch = read_repair_patch(&mut reader, dirty.len() as u64).unwrap();
        offsets.push(reader.position() as usize - patch.after.len());
        records.push(patch);
    }
    assert_eq!(records[2].physical, records[1].physical);
    assert_eq!(records[3].physical, records[0].physical);
    for index in 0..2 {
        assert_eq!(records[index].before, DIRTY_SETTINGS.to_le_bytes());
        assert_eq!(records[index].after, DIRTY_SETTINGS.to_le_bytes());
        assert_eq!(records[index + 2].after, WRITABLE_VOLUME_FLAGS.to_le_bytes());
    }
    drop(reader);
    for index in 2..4 {
        stored[offsets[index]..offsets[index] + 2].copy_from_slice(&DIRTY_SETTINGS.to_le_bytes());
    }
    let trailer = stored.len() - 8;
    let checksum = repair_checksum(0, &stored[..trailer]).to_le_bytes();
    stored[trailer..].copy_from_slice(&checksum);
    std::fs::write(&journal, stored).unwrap();
    apply_in_place_journal(open(&image), &journal, true, None, InPlaceOperation::Repair, None, &mut |_| {}).unwrap();
    assert_eq!(std::fs::read(&image).unwrap(), dirty);
    assert_eq!(checker::check_device(&image, Default::default(), None).unwrap().volume_flags, DIRTY_SETTINGS);
    let current = directory.join("current.journal");
    apply_in_place_journal(open(&image), &current, false, None, InPlaceOperation::Repair, None, &mut |_| {}).unwrap();
    let report = checker::check_device(&image, Default::default(), None).unwrap();
    assert_eq!(report.volume_flags, WRITABLE_VOLUME_FLAGS);
    assert_eq!(report.log_state, "empty-checkpoint");
    assert!(report.passed() && report.write_ready());
    assert!(checker::consistency::audit(&image, boot, Default::default()).unwrap().passed());
    assert_eq!(std::fs::read(&source).unwrap(), original);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_NT4_IMAGE with a populated change journal and the NT4 mount marker"]
fn interrupted_nt4_repair_publishes_one_journal_generation() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_NT4_IMAGE").unwrap());
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-nt4-repair-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let image = directory.join("volume.img");
    let journal = directory.join("repair.journal");
    std::fs::copy(&source, &image).unwrap();
    let original = checker::probe(&source).unwrap().info.flags;
    assert_ne!(original & VOLUME_MOUNTED_ON_NT4, 0);
    let history = |path: &Path| {
        let mut volume = checker::open_volume(path).unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let number = extend_metadata_file(&mut volume, &mft, "$UsnJrnl").unwrap().unwrap();
        let family = RepairFamily::load(&mut volume, &mft, number).unwrap();
        let record = MftRecord::from_decoded(&family.logical).unwrap();
        let mut config = [0; USN_MAX_BYTES];
        volume.read_attribute(record.stream(ATTR_DATA, USN_MAX_NAME).unwrap(), 0, &mut config).unwrap();
        let stream = record.stream(ATTR_DATA, USN_J_NAME).unwrap();
        (u64_at(&config, USN_ID_OFFSET).unwrap(), u64_at(&config, USN_LOW_OFFSET).unwrap(), stream.data_size().unwrap())
    };
    let before = history(&image);
    let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
    let options = RepairOptions {
        index_audit: checker::consistency::AuditOptions {
            index_check: checker::consistency::IndexCheck::Quick,
            skip_directory_cycles: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let operation = InPlaceOperation::RepairWithOptions(options);
    let error = apply_in_place_journal(open(), &journal, false, None, operation, Some(1), &mut |_| {}).unwrap_err();
    assert!(error.to_string().contains("injected"), "{error}");
    let count = u64_at(&std::fs::read(&journal).unwrap(), 32).unwrap();
    // Interrupt again just after the mirror publishes its final word.
    let error = apply_in_place_journal(open(), &journal, true, None, operation, Some(count), &mut |_| {}).unwrap_err();
    assert!(error.to_string().contains("injected"), "{error}");
    assert_ne!(checker::probe(&image).unwrap().info.flags & VOLUME_MOUNTED_ON_NT4, 0);
    let applied = history(&image);
    assert_ne!(applied.0, before.0);
    let alignment = USN_RESTART_ALIGNMENT.max(u64::from(checker::probe(&source).unwrap().boot.cluster_bytes));
    assert_eq!(applied.1, before.2.next_multiple_of(alignment));
    assert_eq!(applied.2, applied.1);
    apply_in_place_journal(open(), &journal, true, None, operation, None, &mut |_| {}).unwrap();
    assert_eq!(history(&image), applied);
    assert_eq!(history(&source), before);
    let info = checker::probe(&image).unwrap().info;
    assert_eq!(info.flags, ntfs_rs::volume_info::flags_after_repair(flags_after_mount_repair(original)));
    assert!(info.supports_writes());
    std::fs::remove_dir_all(directory).unwrap();
}

// Share the independent preimage/redo oracle across physical MFT publication
// cases. Every variant also exercises backup boot selection and serial refusal.
fn mft_publication_journal_boundaries(source: &Path) {
    let original = std::fs::read(source).unwrap();
    let boot = ntfs_rs::boot::BootSector::parse(&original[..512]).unwrap();
    let pristine = original;
    for damage_boot in [false, true] {
        let mut original = pristine.clone();
        if damage_boot {
            original[510..512].fill(0);
        }
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let directory =
            std::env::temp_dir().join(format!("slate-resident-mft-journal-{}-{nonce}", std::process::id(),));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let prepared = directory.join("prepared.img");
        let template = directory.join("stored.journal");
        std::fs::write(&prepared, &original).unwrap();
        let open = |path: &Path| OpenOptions::new().read(true).write(true).open(path).unwrap();
        let operation = InPlaceOperation::Repair;
        let error = apply_in_place_journal(open(&prepared), &template, false, None, operation, Some(1), &mut |_| {})
            .unwrap_err();
        assert!(error.to_string().contains("injected"), "{error}");
        assert_eq!(std::fs::read(&prepared).unwrap(), original);

        // The stored preimages independently prove publication order, and applying
        // its redo bytes yields an exact oracle for every interrupted resume.
        let stored = std::fs::read(&template).unwrap();
        let mismatched = directory.join("mismatched-serial.img");
        let mismatch_journal = directory.join("mismatched-serial.journal");
        let mut different = original.clone();
        let serial = boot.serial_number.wrapping_add(1).to_le_bytes();
        different[72..80].copy_from_slice(&serial);
        let backup = (boot.total_sectors * u64::from(boot.bytes_per_sector)) as usize;
        different[backup + 72..backup + 80].copy_from_slice(&serial);
        std::fs::write(&mismatched, &different).unwrap();
        std::fs::write(&mismatch_journal, &stored).unwrap();
        std::fs::set_permissions(&mismatch_journal, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error =
            apply_in_place_journal(open(&mismatched), &mismatch_journal, true, None, operation, None, &mut |_| {})
                .unwrap_err();
        assert!(error.to_string().contains("serial mismatch"), "{error}");
        assert_eq!(std::fs::read(&mismatched).unwrap(), different);
        assert_eq!(std::fs::read(&mismatch_journal).unwrap(), stored);
        let count = u64_at(&stored, 32).unwrap();
        let mut reader = std::io::Cursor::new(&stored);
        reader.set_position(operation.header_bytes() as u64);
        let mut expected = original.clone();
        for _ in 0..count {
            let patch = read_repair_patch(&mut reader, original.len() as u64).unwrap();
            let start = patch.physical as usize;
            assert_eq!(expected[start..start + patch.before.len()], patch.before);
            expected[start..start + patch.after.len()].copy_from_slice(&patch.after);
        }
        let expected_path = directory.join("expected.img");
        std::fs::write(&expected_path, &expected).unwrap();
        assert!(checker::consistency::audit(&expected_path, boot, Default::default()).unwrap().passed());
        let mut volume = checker::open_volume(&expected_path).unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let bitmap = mft.stream(ATTR_BITMAP, &[]).unwrap();
        assert!(bitmap.nonresident);
        let slots = mft.stream(ATTR_DATA, &[]).unwrap().initialized_size().unwrap() / u64::from(boot.record_bytes);
        let minimum_bitmap = slots.div_ceil(64) * 8;
        assert!(bitmap.data_size().unwrap() >= minimum_bitmap);
        assert_eq!(bitmap.data_size().unwrap() % 8, 0);
        assert!(bitmap.initialized_size().unwrap() >= minimum_bitmap);
        drop(volume);

        let boundaries = count + 4;
        for boundary in 1..=boundaries {
            let image = directory.join(format!("{boundary}.img"));
            let journal = directory.join(format!("{boundary}.journal"));
            std::fs::write(&image, &original).unwrap();
            std::fs::write(&journal, &stored).unwrap();
            std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).unwrap();
            let error =
                apply_in_place_journal(open(&image), &journal, true, None, operation, Some(boundary), &mut |_| {})
                    .unwrap_err();
            assert!(error.to_string().contains("injected"), "{boundary}: {error}");
            if journal.exists() {
                assert_eq!(std::fs::read(&journal).unwrap(), stored);
                apply_in_place_journal(open(&image), &journal, true, None, operation, None, &mut |_| {}).unwrap();
            }
            assert!(journal.with_extension("journal.completed").exists());
            assert_eq!(std::fs::read(&image).unwrap(), expected, "boundary {boundary}");
            assert!(checker::consistency::audit(&image, boot, Default::default()).unwrap().passed());
            assert_eq!(std::fs::read(&source).unwrap(), pristine);
            eprintln!("Passed repair journal boundary {boundary}/{boundaries}; damaged primary boot: {damage_boot}.");
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn security_cleanup_and_crosslink_policy_have_distinct_journal_identities() {
    let mut identities = std::collections::BTreeSet::new();
    identities.insert(*InPlaceOperation::Repair.magic());
    for cleanup_security in [false, true] {
        for discard_crosslinked_data in [false, true] {
            let operation = InPlaceOperation::RepairWithOptions(RepairOptions {
                cleanup_security,
                discard_crosslinked_data,
                ..Default::default()
            });
            assert!(identities.insert(*operation.magic()));
            assert_eq!(operation.header_bytes(), InPlaceOperation::ResizeLog(0).header_bytes());
        }
    }
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_SECURITY_IMAGE, a private image with invalid permissions"]
fn permission_replacement_resumes_without_changing_its_cleanup_policy() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_SECURITY_IMAGE").unwrap());
    optional_metadata_repair_resumes(&source);
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_OBJECT_REPARSE_IMAGE, a private image with damaged optional indexes"]
fn object_and_reparse_repair_resumes_without_changing_its_policy() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_OBJECT_REPARSE_IMAGE").unwrap());
    optional_metadata_repair_resumes(&source);
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_QUOTA_IMAGE, a private image with damaged quota policies"]
fn quota_repair_resumes_with_its_rescan_state_and_policy_bytes() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_QUOTA_IMAGE").unwrap());
    optional_metadata_repair_resumes(&source);
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_USN_IMAGE, a private image with damaged change journal history"]
fn usn_repair_resumes_without_reintroducing_invalid_history() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_USN_IMAGE").unwrap());
    optional_metadata_repair_resumes(&source);
}

#[test]
#[ignore = "requires SLATE_NTFS_TEST_SYSTEM_TABLE_IMAGE, a private image with damaged system tables"]
fn system_table_repair_resumes_with_mapping_and_information_together() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_NTFS_TEST_SYSTEM_TABLE_IMAGE").unwrap());
    optional_metadata_repair_resumes(&source);
}

fn optional_metadata_repair_resumes(source: &std::path::Path) {
    const FIRST_JOURNAL_BOUNDARY: u64 = 1;
    const FIRST_PUBLICATION_BOUNDARY: u64 = 5;
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-metadata-journal-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let options = RepairOptions { cleanup_security: true, ..Default::default() };
    let plan = structural_repair_plan(&source, &mut |_| {}, PlanInputs { options, ..Default::default() }).unwrap();
    assert!(!plan.is_empty());
    let expected = directory.join("expected.img");
    std::fs::copy(source, &expected).unwrap();
    let expected_device = OpenOptions::new().read(true).write(true).open(&expected).unwrap();
    // Compare the same admission policy, including final dirty-flag publication.
    apply_in_place_journal(
        expected_device,
        &directory.join("expected.journal"),
        false,
        None,
        InPlaceOperation::RepairWithOptions(options),
        None,
        &mut |_| {},
    )
    .unwrap();
    let expected_bytes = std::fs::read(&expected).unwrap();
    const GUARD_PATCHES: u64 = 2;
    const FINALIZER_PATCHES: u64 = GUARD_PATCHES;
    let publication_middle = FIRST_JOURNAL_BOUNDARY + GUARD_PATCHES + (plan.len() as u64).div_ceil(2);
    let late_publication = FIRST_JOURNAL_BOUNDARY + GUARD_PATCHES + plan.len() as u64 + FINALIZER_PATCHES;
    let boundaries = [FIRST_JOURNAL_BOUNDARY, FIRST_PUBLICATION_BOUNDARY, publication_middle, late_publication];
    for (iteration, boundary) in boundaries.into_iter().enumerate() {
        let image = directory.join(format!("{iteration}-{boundary}.img"));
        let journal = directory.join(format!("{iteration}-{boundary}.journal"));
        std::fs::copy(&source, &image).unwrap();
        let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
        let operation = InPlaceOperation::RepairWithOptions(options);
        let error =
            apply_in_place_journal(open(), &journal, false, None, operation, Some(boundary), &mut |_| {}).unwrap_err();
        assert!(error.to_string().contains("injected"), "{boundary}: {error}");
        if journal.exists() {
            let interrupted = std::fs::read(&image).unwrap();
            let error =
                apply_in_place_journal(open(), &journal, true, None, InPlaceOperation::Repair, None, &mut |_| {})
                    .unwrap_err();
            assert!(error.to_string().contains("identity/count mismatch"));
            assert_eq!(std::fs::read(&image).unwrap(), interrupted);
            apply_in_place_journal(open(), &journal, true, None, operation, None, &mut |_| {}).unwrap();
        } else {
            apply_in_place_journal(open(), &journal, false, None, operation, None, &mut |_| {}).unwrap();
        }
        assert_eq!(std::fs::read(&image).unwrap(), expected_bytes, "boundary {boundary}");
        eprintln!("Passed optional metadata repair journal boundary {boundary}.");
    }
    assert_eq!(std::fs::read(&source).unwrap(), original);
    std::fs::remove_dir_all(directory).unwrap();
}

// Ground truth: Windows logged each corpus command itself (logged/windows.img)
// and Windows /spotfix repaired a copy (spotfix/windows.img). Our in-place
// spot repair runs on another copy (ours/spot.img) for side-by-side checks.
#[test]
#[ignore = "requires SLATE_SPOTFIX_CORPUS: directories with logged/windows.img from the Windows guest"]
fn native_spotfix_corpus() {
    use ntfs_rs::volume_info::{VOLUME_FULL_CHECK_REQUIRED, VOLUME_IS_DIRTY};
    let corpus = std::path::PathBuf::from(std::env::var_os("SLATE_SPOTFIX_CORPUS").unwrap());
    let mut cases: Vec<_> = std::fs::read_dir(&corpus).unwrap().map(|entry| entry.unwrap().path()).collect();
    cases.sort();
    for case in cases {
        let logged = case.join("logged/windows.img");
        if !logged.exists() {
            continue;
        }
        let ours = case.join("ours");
        let _ = std::fs::remove_dir_all(&ours);
        std::fs::create_dir(&ours).unwrap();
        let image = ours.join("spot.img");
        assert!(std::process::Command::new("cp")
            .arg("--sparse=always")
            .arg(&logged)
            .arg(&image)
            .status()
            .unwrap()
            .success());
        let before = checker::native_spotfix_stored_status(&image).unwrap();
        let journal = ours.join("spot.journal");
        // bad.txt: volume byte ranges ("start end") that read as EIO, as the
        // Windows guest saw them (blkdebug).
        let bad: Vec<(u64, u64)> = std::fs::read_to_string(case.join("bad.txt"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace().map(|part| part.parse::<u64>().unwrap());
                Some((parts.next()?, parts.next()?))
            })
            .collect();
        super::spot_repair::inject_unreadable(&bad);
        let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
        let result =
            apply_in_place_journal(open(), &journal, false, None, InPlaceOperation::NativeSpotfix, None, &mut |_| {});
        super::spot_repair::inject_unreadable(&[]);
        assert!(result.is_ok(), "{}: {result:?}", case.display());
        let after = checker::native_spotfix_stored_status(&image).unwrap();
        let flags = checker::probe(&image).unwrap().info.flags;
        if flags & VOLUME_FULL_CHECK_REQUIRED == 0 {
            assert_eq!(after.state.map_or(0, |state| state.checkpoint.pending), 0, "{}", case.display());
        }
        assert!(
            after.state.map_or(0, |state| state.checkpoint.pending)
                <= before.state.map_or(0, |state| state.checkpoint.pending)
        );
        let boot = checker::probe(&image).unwrap().boot;
        let audit = checker::consistency::audit(&image, boot, Default::default()).unwrap();
        let errors: Vec<_> =
            audit.findings.iter().filter(|f| f.is_error).map(|f| format!("{}@{:?}", f.code, f.record)).collect();
        println!(
            "corpus_case={} result={} pending {}->{} full_check_flags={} audit_errors={:?}",
            case.file_name().unwrap().to_string_lossy(),
            result.as_ref().map_or_else(|error| format!("error:{error}"), |_| "ok".into()),
            before.state.map_or(0, |state| state.checkpoint.pending),
            after.state.map_or(0, |state| state.checkpoint.pending),
            u8::from(
                flags & (VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED) == VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED
            ),
            errors
        );
    }
}
