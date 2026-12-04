// Module: slate_ntfs_tools::recovery_io::models::completion::tests
// Purpose: Exercise completion recovery contracts with independent regression fixtures.
// Created: 2026-10-02
// Architecture: Extracted unchanged from the owner's inline tests; recovery.rs
// includes this file in the original private scope so production internals stay private.

use super::*;

#[test]
#[ignore = "requires SLATE_REPLAY_COMPLETION_SOURCE pointing to an owned dirty-orphan image"]
fn replay_journal_resumes_at_every_durable_boundary() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_REPLAY_COMPLETION_SOURCE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let serial = checker::probe(&source).unwrap().boot.serial_number;
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let retained = std::env::var_os("SLATE_REPLAY_COMPLETION_OUTPUT_DIRECTORY").map(std::path::PathBuf::from);
    let directory = retained
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(format!("slate-replay-resume-{}-{nonce}", std::process::id())));
    std::fs::create_dir(&directory).unwrap();
    let image = directory.join("volume.img");
    let journal = directory.join("preimages.journal");
    let completed = directory.join("preimages.journal.completed");
    let open_image = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
    std::fs::write(&image, &original).unwrap();
    let error = apply_in_place_journal(
        open_image(),
        &journal,
        false,
        None,
        InPlaceOperation::Replay(CompletionMode::Replay(Some(serial ^ 1))),
        None,
        &mut |_| {},
    )
    .unwrap_err();
    assert!(error.to_string().contains("volume serial differs"));
    assert!(!journal.exists());
    assert_eq!(std::fs::read(&image).unwrap(), original);

    // Descriptor tests use private regular files. The public API separately
    // requires an exclusive block-device claim; no device is used here.
    let mut finished = false;
    for boundary in 1..128 {
        std::fs::write(&image, &original).unwrap();
        let result = apply_in_place_journal(
            open_image(),
            &journal,
            false,
            None,
            InPlaceOperation::Replay(CompletionMode::Replay(Some(serial))),
            Some(boundary),
            &mut |_| {},
        );
        if let Err(error) = result {
            assert!(error.to_string().contains("injected in-place repair interruption"));
            apply_in_place_journal(
                open_image(),
                &journal,
                true,
                None,
                InPlaceOperation::Replay(CompletionMode::Replay(Some(serial))),
                None,
                &mut |_| {},
            )
            .unwrap();
        } else {
            finished = true;
        }
        let report = checker::check_device(&image, Default::default(), None).unwrap();
        assert!(report.passed() && report.write_ready());
        assert_eq!(report.volume_flags & 1, 0);
        assert!(!journal.exists() && completed.exists());
        if !finished || retained.is_none() {
            std::fs::remove_file(&completed).unwrap();
        }
        if finished {
            println!("replay_resume_durable_boundaries={}", boundary - 1);
            break;
        }
    }
    assert!(finished, "the fixture's journal must fit the boundary matrix");
    assert_eq!(std::fs::read(&source).unwrap(), original);
    if retained.is_none() {
        std::fs::remove_dir_all(directory).unwrap();
    }
}

// The fixture has durable native history, a marked orphan and intact peer
// data. Tests alter only private read overlays, keeping its bytes unchanged.
#[test]
#[ignore = "requires SLATE_REPLAY_COMPLETION_SOURCE pointing to an owned dirty-orphan image"]
fn completion_requires_a_valid_orphan_marker_and_complete_audit() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_REPLAY_COMPLETION_SOURCE").unwrap());
    let before = std::fs::metadata(&source).unwrap();
    let mut changes = RepairPlan::new(image_length(&File::open(&source).unwrap()).unwrap()).unwrap();
    let replay = plan(&source).unwrap();
    for patch in replay.preparation.iter().chain(replay.patches.iter()).chain(replay.publication.iter()) {
        changes.push(patch.unwrap()).unwrap();
    }
    let boot = checker::probe(&source).unwrap().boot;
    let flags = clean_flags(&source, &changes, boot).unwrap();
    let mut volume = Volume::new(PlannedImage::open(&source, &changes).unwrap(), boot).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let data = mft.stream(ATTR_DATA, &[]).unwrap();
    let slots = data.initialized_size().unwrap() / u64::from(boot.record_bytes);
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut marker = None;
    for number in 24..slots {
        volume.read_mft_record(&mft, number, &mut raw).unwrap();
        let record_start = raw.as_ptr() as usize;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        if record.flags().unwrap() & 1 == 0 {
            continue;
        }
        let Some(attr) = ntfs_rs::ea::attribute(&record).unwrap() else {
            continue;
        };
        if attr.nonresident {
            continue;
        }
        let stream = attr.resident_value().unwrap();
        ntfs_rs::ea::visit(stream, |name, _, _| {
            if name == ntfs_rs::file_lifecycle::ORPHAN {
                let offset = name.as_ptr() as usize - record_start;
                assert!(offset % usize::from(boot.bytes_per_sector) < usize::from(boot.bytes_per_sector) - 2);
                plan_nonresident_overwrite(
                    data,
                    boot,
                    number * u64::from(boot.record_bytes) + offset as u64,
                    1,
                    |span| {
                        marker = Some(Patch::new(span.physical_offset, vec![b'$'], vec![b'?']));
                        Ok(())
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    }
    let marker = marker.expect("fixture must contain one resident Slate marker after replay");
    changes.compose(marker).unwrap();
    complete_orphans(&source, &mut changes, boot).unwrap();
    let error = candidate(&source, &changes, &flags, boot).unwrap_err();
    assert!(error.to_string().contains("failed complete audit"));
    let valid = completion_plan(&source, CompletionMode::Replay(None)).unwrap();
    let flags = clean_flags(&source, &valid, boot).unwrap();
    candidate(&source, &valid, &flags, boot).unwrap();
    let after = std::fs::metadata(&source).unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
}

#[test]
#[ignore = "requires SLATE_DIRECTORY_REPAIR_SOURCE pointing to an owned split-directory image"]
fn split_directory_repair_resumes_at_every_durable_boundary() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_DIRECTORY_REPAIR_SOURCE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-directory-repair-resume-{}-{nonce}", std::process::id(),));
    std::fs::create_dir(&directory).unwrap();
    let image = directory.join("volume.img");
    let journal = directory.join("preimages.journal");
    let completed = directory.join("preimages.journal.completed");
    let open_image = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
    let mut finished = false;
    for boundary in 1..128 {
        std::fs::write(&image, &original).unwrap();
        let result = apply_in_place_journal(
            open_image(),
            &journal,
            false,
            None,
            InPlaceOperation::Repair,
            Some(boundary),
            &mut |_| {},
        );
        if let Err(error) = result {
            assert!(error.to_string().contains("injected in-place repair interruption"));
            if journal.exists() {
                apply_in_place_journal(open_image(), &journal, true, None, InPlaceOperation::Repair, None, &mut |_| {})
                    .unwrap();
            } else {
                // The final interruption can occur after successful publication
                // has already renamed the journal to its completed record.
                assert!(completed.exists());
            }
        } else {
            finished = true;
        }
        assert!(structural_repair_plan(&image, &mut |_| {}, PlanInputs::default()).unwrap().is_empty());
        let report = checker::check_device(&image, Default::default(), None).unwrap();
        assert!(report.passed() && report.write_ready());
        assert_eq!(report.volume_flags & 1, 0);
        assert!(!journal.exists() && completed.exists());
        std::fs::remove_file(&completed).unwrap();
        if finished {
            println!("directory_repair_resume_durable_boundaries={}", boundary - 1);
            break;
        }
    }
    assert!(finished, "the fixture's journal must fit the boundary matrix");
    assert_eq!(std::fs::read(&source).unwrap(), original);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "isolated worker for cooperative repair cancellation"]
fn repair_cancellation_worker() {
    let directory = std::path::PathBuf::from(std::env::var_os("SLATE_CANCEL_REPAIR_DIR").unwrap());
    let stage = std::env::var("SLATE_CANCEL_REPAIR_STAGE").unwrap();
    crate::cancellation::install().unwrap();
    let mut fired = false;
    let mut writes = 0;
    let result = apply_in_place_journal(
        OpenOptions::new().read(true).write(true).open(directory.join("volume.img")).unwrap(),
        &directory.join("preimages.journal"),
        false,
        None,
        InPlaceOperation::Repair,
        None,
        &mut |value| {
            let phase = Phase::from_code(value.phase).unwrap();
            if phase == Phase::Repair {
                writes += 1;
            }
            let trigger = match stage.as_str() {
                "journal" => phase == Phase::Journal,
                "verification" => phase == Phase::Verification,
                "metadata" => phase == Phase::Repair && writes == 3,
                "validation" => writes > 0 && phase == Phase::Planning,
                "publication" => phase == Phase::Publication,
                _ => panic!("unknown cancellation stage"),
            };
            if trigger && !fired {
                fired = true;
                // Use the real signal handler, with no terminal or privileged device.
                assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            }
        },
    );
    assert!(fired, "requested boundary must be reached");
    if stage == "publication" {
        result.unwrap();
        assert!(crate::cancellation::exit_code().is_none());
    } else {
        assert!(result.is_err());
        assert_eq!(crate::cancellation::exit_code(), Some(143));
        std::process::exit(143);
    }
}

#[test]
#[ignore = "requires SLATE_DIRECTORY_REPAIR_SOURCE pointing to an owned split-directory image"]
fn confirmed_cancellation_retains_resumable_repair() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_DIRECTORY_REPAIR_SOURCE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-cancel-repair-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let image = directory.join("volume.img");
    let journal = directory.join("preimages.journal");
    let completed = directory.join("preimages.journal.completed");
    for stage in ["journal", "verification", "metadata", "validation", "publication"] {
        std::fs::write(&image, &original).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "repair_cancellation_worker", "--nocapture", "--test-threads=1"])
            .env("SLATE_CANCEL_REPAIR_DIR", &directory)
            .env("SLATE_CANCEL_REPAIR_STAGE", stage)
            .status()
            .unwrap();
        if stage == "publication" {
            assert!(status.success());
            assert!(!journal.exists());
        } else {
            assert_eq!(status.code(), Some(143), "{stage}");
            assert!(journal.exists() && !completed.exists());
            if matches!(stage, "journal" | "verification") {
                assert_eq!(std::fs::read(&image).unwrap(), original);
            } else {
                assert!(checker::probe(&image).unwrap().info.is_dirty());
            }
            // Resume authenticates the complete journal, its checksum and all
            // preimages before applying any remaining ranges.
            apply_in_place_journal(
                OpenOptions::new().read(true).write(true).open(&image).unwrap(),
                &journal,
                true,
                None,
                InPlaceOperation::Repair,
                None,
                &mut |_| {},
            )
            .unwrap();
        }
        let report = checker::check_device(&image, Default::default(), None).unwrap();
        assert!(report.passed() && report.write_ready(), "{stage}");
        assert_eq!(report.volume_flags & 1, 0);
        assert!(!journal.exists() && completed.exists());
        std::fs::remove_file(&completed).unwrap();
        println!("cancel_and_resume_stage={stage}");
    }
    assert_eq!(std::fs::read(&source).unwrap(), original);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires the full-volume marked-orphan fixture from writer_lifecycle"]
fn full_volume_orphan_completion_resumes_without_free_clusters() {
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_FULL_ORPHAN_RECOVERY_SOURCE").unwrap());
    let output = std::path::PathBuf::from(std::env::var_os("SLATE_FULL_ORPHAN_RECOVERY_OUTPUT").unwrap());
    std::fs::create_dir(&output).unwrap();
    let image = output.join("recovered.img");
    let journal = output.join("replay.journal");
    let original = std::fs::read(&source).unwrap();
    std::fs::write(&image, &original).unwrap();
    let open_image = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
    let operation = InPlaceOperation::Replay(CompletionMode::Replay(None));
    let number = std::env::var("SLATE_FULL_ORPHAN_REFERENCE").unwrap().parse::<u64>().unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    let changes = completion_plan(&source, CompletionMode::Replay(None)).unwrap();
    let mut volume = Volume::new(Image::open(&source).unwrap(), boot).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, ntfs_rs::mft::reference_number(number), &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let list = record.attributes().map(|result| result.unwrap()).find(|attr| attr.kind == ntfs_rs::mft::ATTR_ATTRIBUTE_LIST).unwrap();
    let mut list_ranges = Vec::new();
    plan_nonresident_overwrite(list, boot, 0, list.initialized_size().unwrap(), |span| {
        list_ranges.push(span.physical_offset..span.physical_offset + span.length);
        Ok(())
    })
    .unwrap();
    let overwrite = changes.iter().map(|result| result.unwrap()).position(|patch| {
        patch.before != patch.after && list_ranges.iter().any(|span| patch.physical < span.end && span.start < patch.physical + patch.after.len() as u64)
    })
    .expect("recovery must rewrite the original list allocation");
    // The journal sync and flag guards precede the first changed list patch.
    let interruption = (overwrite as u64) + JOURNAL_FLAG_GUARDS + 2;
    let interrupted = apply_in_place_journal(
        open_image(),
        &journal,
        false,
        None,
        operation,
        Some(interruption),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(interrupted.to_string().contains("injected in-place repair interruption"));
    assert!(journal.exists());
    apply_in_place_journal(open_image(), &journal, true, None, operation, None, &mut |_| {}).unwrap();
    let report = checker::check_device(&image, Default::default(), None).unwrap();
    assert!(report.passed() && report.write_ready());
    assert_eq!(report.volume_flags & ntfs_rs::volume_info::VOLUME_IS_DIRTY, 0);
    assert!(!journal.exists() && output.join("replay.journal.completed").exists());
    assert!(std::fs::read(&source).unwrap() == original);
}

#[test]
#[ignore = "requires SLATE_CURRENT_REPAIR_SOURCE pointing to an owned clean disposable image"]
fn obsolete_repair_preserves_current_bytes_and_replaces_journal_durably() {
    use ntfs_rs::mft::system_record;
    const CURRENT_BYTE: u8 = 0x33;
    const OLD_BYTE: u8 = 0x11;
    const OBSOLETE_BYTE: u8 = 0x22;
    const BITS_PER_BYTE: u64 = u8::BITS as u64;
    const JOURNAL_ENTRY_COUNT: u64 = 5;
    let source = std::path::PathBuf::from(std::env::var_os("SLATE_CURRENT_REPAIR_SOURCE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    let mut volume = Volume::new(Image::open(&source).unwrap(), boot).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let mut bitmap_raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::BITMAP, &mut bitmap_raw).unwrap();
    let bitmap_record = MftRecord::parse(&mut bitmap_raw, boot.bytes_per_sector).unwrap();
    let bitmap = bitmap_record.stream(ATTR_DATA, &[]).unwrap();
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let free = (0..clusters)
        .find(|cluster| {
            let mut byte = [0];
            volume.read_attribute(bitmap, cluster / BITS_PER_BYTE, &mut byte).unwrap();
            byte[0] & (1 << (cluster % BITS_PER_BYTE)) == 0
        })
        .expect("fixture needs one unallocated cluster");
    let physical = free * u64::from(boot.cluster_bytes);
    let mut current = original.clone();
    current[physical as usize] = CURRENT_BYTE;
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::VOLUME, &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let info = ntfs_rs::volume_info::VolumeInfo::from_record(&record).unwrap();
    let attribute = record.stream(ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION, &[]).unwrap();
    let offset = attribute.record_offset()
        + attribute.resident_value_offset().unwrap()
        + ntfs_rs::volume_info::VOLUME_FLAGS_OFFSET;
    let before = info.flags.to_le_bytes().to_vec();
    let dirty = (info.flags | ntfs_rs::volume_info::VOLUME_IS_DIRTY).to_le_bytes().to_vec();
    let mut guards = Vec::new();
    plan_nonresident_overwrite(
        mft.stream(ATTR_DATA, &[]).unwrap(),
        boot,
        system_record::VOLUME * u64::from(boot.record_bytes) + offset as u64,
        before.len() as u64,
        |span| {
            guards.push(Patch::new(span.physical_offset, before.clone(), dirty.clone()));
            Ok(())
        },
    )
    .unwrap();
    guards.push(Patch::new(
        boot.mft_mirror_lcn * u64::from(boot.cluster_bytes)
            + system_record::VOLUME * u64::from(boot.record_bytes)
            + offset as u64,
        before.clone(),
        dirty.clone(),
    ));
    let mut encoded = InPlaceOperation::Repair.magic().to_vec();
    for word in [0, original.len() as u64, boot.serial_number, JOURNAL_ENTRY_COUNT] {
        encoded.extend_from_slice(&word.to_le_bytes());
    }
    let changes = guards
        .iter()
        .cloned()
        .chain([Patch::new(physical, vec![OLD_BYTE], vec![OBSOLETE_BYTE])])
        .chain(guards.iter().rev().map(|guard| Patch::new(guard.physical, dirty.clone(), before.clone())));
    for change in changes {
        encoded.extend_from_slice(&change.physical.to_le_bytes());
        encoded.extend_from_slice(&(change.before.len() as u64).to_le_bytes());
        encoded.extend_from_slice(&change.before);
        encoded.extend_from_slice(&change.after);
    }
    encoded.extend_from_slice(&repair_checksum(0, &encoded).to_le_bytes());
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-current-repair-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    const LAST_REPLACEMENT_BOUNDARY: u64 = 11;
    for boundary in std::iter::once(None).chain((1..=LAST_REPLACEMENT_BOUNDARY).map(Some)) {
        let case = directory.join(format!("boundary-{boundary:?}"));
        std::fs::create_dir(&case).unwrap();
        let image = case.join("volume.img");
        let journal = case.join("repair.journal");
        std::fs::write(&image, &current).unwrap();
        std::fs::write(&journal, &encoded).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(crate::linux::PRIVATE_FILE_MODE)).unwrap();
        let open = || OpenOptions::new().read(true).write(true).open(&image).unwrap();
        assert!(checker::consistency::audit(&image, boot, Default::default()).unwrap().passed());
        let error = apply_in_place_journal(open(), &journal, true, None, InPlaceOperation::Repair, None, &mut |_| {})
            .unwrap_err();
        assert!(error.to_string().contains("preimage conflict"));
        assert_eq!(std::fs::read(&image).unwrap(), current);
        let result = apply_repair_journal(
            open(),
            &journal,
            true,
            None,
            InPlaceOperation::Repair,
            boundary,
            &mut |_| {},
            ResumePolicy::Current,
        );
        if let Err(error) = result {
            assert!(error.to_string().contains("injected in-place repair interruption"));
            if journal.exists() {
                apply_repair_journal(
                    open(),
                    &journal,
                    true,
                    None,
                    InPlaceOperation::Repair,
                    None,
                    &mut |_| {},
                    ResumePolicy::Current,
                )
                .unwrap();
            }
        }
        assert_eq!(std::fs::read(&image).unwrap(), current);
        let archived: Vec<_> = std::fs::read_dir(&case)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "superseded"))
            .collect();
        assert!(!archived.is_empty());
        for path in archived {
            assert_eq!(std::fs::read(path).unwrap(), encoded);
        }
        assert!(journal.with_extension("journal.completed").exists());
        assert!(!journal.exists());
    }
    let refused = directory.join("refused");
    std::fs::create_dir(&refused).unwrap();
    let image = refused.join("volume.img");
    let journal = refused.join("repair.journal");
    let mut damaged = current.clone();
    let mft_offset = (boot.mft_lcn * u64::from(boot.cluster_bytes)) as usize;
    damaged[mft_offset] = b'X';
    std::fs::write(&image, &damaged).unwrap();
    std::fs::write(&journal, &encoded).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(crate::linux::PRIVATE_FILE_MODE)).unwrap();
    let result = apply_repair_journal(
        OpenOptions::new().read(true).write(true).open(&image).unwrap(),
        &journal,
        true,
        None,
        InPlaceOperation::Repair,
        None,
        &mut |_| {},
        ResumePolicy::Current,
    );
    assert!(result.is_err());
    assert_eq!(std::fs::read(&journal).unwrap(), encoded);
    assert_eq!(std::fs::read(&image).unwrap(), damaged);
    assert_eq!(std::fs::read_dir(&refused).unwrap().count(), 2);
    std::fs::remove_dir_all(directory).unwrap();
    assert_eq!(std::fs::read(source).unwrap(), original);
}

#[test]
fn short_retained_journals_do_not_error_during_routing() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-short-journal-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    for (name, bytes) in [("empty.journal", &[][..]), ("partial.journal", b"SLTLRS01partial")] {
        let path = directory.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(crate::linux::PRIVATE_FILE_MODE)).unwrap();
        assert!(!retained_native_spotfix(&path).unwrap());
        assert_eq!(retained_log_resize_request(&path).unwrap(), None);
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires SLATE_CURRENT_REPAIR_SOURCE pointing to an owned clean disposable image"]
fn current_repair_recovers_from_obsolete_corrupt_foreign_and_mismatched_journals() {
    use ntfs_rs::mft::system_record;
    use std::os::unix::fs::PermissionsExt;

    const CURRENT_BYTE: u8 = 0x33;
    const OLD_BYTE: u8 = 0x11;
    const OBSOLETE_BYTE: u8 = 0x22;
    const BITS_PER_BYTE: u64 = u8::BITS as u64;
    const JOURNAL_ENTRY_COUNT: u64 = 5;
    const FOREIGN_SERIAL_DELTA: u64 = 1;
    const FOREIGN_LENGTH_DELTA: u64 = 4096;
    const CORRUPT_LOG_MAGIC: &[u8; 4] = b"BAD!";

    let source = std::path::PathBuf::from(std::env::var_os("SLATE_CURRENT_REPAIR_SOURCE").unwrap());
    let original = std::fs::read(&source).unwrap();
    let boot = checker::probe(&source).unwrap().boot;
    let mut volume = Volume::new(Image::open(&source).unwrap(), boot).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();

    let mut bitmap_raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::BITMAP, &mut bitmap_raw).unwrap();
    let bitmap_record = MftRecord::parse(&mut bitmap_raw, boot.bytes_per_sector).unwrap();
    let bitmap = bitmap_record.stream(ATTR_DATA, &[]).unwrap();
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let free = (0..clusters)
        .find(|cluster| {
            let mut byte = [0];
            volume.read_attribute(bitmap, cluster / BITS_PER_BYTE, &mut byte).unwrap();
            byte[0] & (1 << (cluster % BITS_PER_BYTE)) == 0
        })
        .expect("fixture needs one unallocated cluster");
    let occupied = (0..clusters)
        .find(|cluster| {
            let mut byte = [0];
            volume.read_attribute(bitmap, cluster / BITS_PER_BYTE, &mut byte).unwrap();
            byte[0] & (1 << (cluster % BITS_PER_BYTE)) != 0
        })
        .expect("fixture needs one allocated cluster");
    let free_physical = free * u64::from(boot.cluster_bytes);
    let mut bitmap_physical = None;
    plan_nonresident_overwrite(bitmap, boot, occupied / BITS_PER_BYTE, 1, |span| {
        bitmap_physical = Some(span.physical_offset);
        Ok(())
    })
    .unwrap();
    let occupied_bitmap_offset = bitmap_physical.unwrap() as usize;
    let mut free_bitmap_physical = None;
    plan_nonresident_overwrite(bitmap, boot, free / BITS_PER_BYTE, 1, |span| {
        free_bitmap_physical = Some(span.physical_offset);
        Ok(())
    })
    .unwrap();
    let free_bitmap_offset = free_bitmap_physical.unwrap() as usize;

    let mut vol_raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::VOLUME, &mut vol_raw).unwrap();
    let vol_record = MftRecord::parse(&mut vol_raw, boot.bytes_per_sector).unwrap();
    let info = ntfs_rs::volume_info::VolumeInfo::from_record(&vol_record).unwrap();
    let attr = vol_record.stream(ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION, &[]).unwrap();
    let flags_offset = attr.record_offset()
        + attr.resident_value_offset().unwrap()
        + ntfs_rs::volume_info::VOLUME_FLAGS_OFFSET;
    let mut primary_flags_at = None;
    plan_nonresident_overwrite(
        mft.stream(ATTR_DATA, &[]).unwrap(),
        boot,
        system_record::VOLUME * u64::from(boot.record_bytes) + flags_offset as u64,
        2,
        |span| {
            primary_flags_at = Some(span.physical_offset);
            Ok(())
        },
    )
    .unwrap();
    let primary_flags_at = primary_flags_at.unwrap();
    let mirror_flags_at = boot.mft_mirror_lcn * u64::from(boot.cluster_bytes)
        + system_record::VOLUME * u64::from(boot.record_bytes)
        + flags_offset as u64;

    let mut log_raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::LOG, &mut log_raw).unwrap();
    let log_record = MftRecord::parse(&mut log_raw, boot.bytes_per_sector).unwrap();
    let log_data = log_record.stream(ATTR_DATA, &[]).unwrap();
    let mut log_physical = None;
    plan_nonresident_overwrite(log_data, boot, 0, CORRUPT_LOG_MAGIC.len() as u64, |span| {
        log_physical = Some(span.physical_offset);
        Ok(())
    })
    .unwrap();
    let log_physical = log_physical.unwrap() as usize;

    let build_journal = |magic: &[u8; 8], extra: &[u8], volume_len: u64, serial: u64| -> Vec<u8> {
        let before = info.flags.to_le_bytes().to_vec();
        let dirty = (info.flags | ntfs_rs::volume_info::VOLUME_IS_DIRTY).to_le_bytes().to_vec();
        let guards = [
            Patch::new(primary_flags_at, before.clone(), dirty.clone()),
            Patch::new(mirror_flags_at, before.clone(), dirty.clone()),
        ];
        let mut encoded = magic.to_vec();
        for word in [0, volume_len, serial, JOURNAL_ENTRY_COUNT] {
            encoded.extend_from_slice(&word.to_le_bytes());
        }
        encoded.extend_from_slice(extra);
        let changes = guards
            .iter()
            .cloned()
            .chain([Patch::new(free_physical, vec![OLD_BYTE], vec![OBSOLETE_BYTE])])
            .chain(guards.iter().rev().map(|guard| Patch::new(guard.physical, dirty.clone(), before.clone())));
        for change in changes {
            encoded.extend_from_slice(&change.physical.to_le_bytes());
            encoded.extend_from_slice(&(change.before.len() as u64).to_le_bytes());
            encoded.extend_from_slice(&change.before);
            encoded.extend_from_slice(&change.after);
        }
        encoded.extend_from_slice(&repair_checksum(0, &encoded).to_le_bytes());
        encoded
    };

    let make_repairable = || {
        let mut damaged = original.clone();
        damaged[free_physical as usize] = CURRENT_BYTE;
        // Clear an allocated bit and set an unreferenced free bit, plus mark dirty.
        damaged[occupied_bitmap_offset] &= !(1 << (occupied % BITS_PER_BYTE));
        damaged[free_bitmap_offset] |= 1 << (free % BITS_PER_BYTE);
        let dirty_bytes = (info.flags | ntfs_rs::volume_info::VOLUME_IS_DIRTY).to_le_bytes();
        damaged[primary_flags_at as usize..primary_flags_at as usize + 2].copy_from_slice(&dirty_bytes);
        damaged[mirror_flags_at as usize..mirror_flags_at as usize + 2].copy_from_slice(&dirty_bytes);
        damaged
    };

    let stale_default = build_journal(InPlaceOperation::Repair.magic(), &[], original.len() as u64, boot.serial_number);
    let mut bad_crc = stale_default.clone();
    *bad_crc.last_mut().unwrap() ^= 0xff;
    let foreign_serial = build_journal(
        InPlaceOperation::Repair.magic(),
        &[],
        original.len() as u64,
        boot.serial_number.wrapping_add(FOREIGN_SERIAL_DELTA),
    );
    let foreign_length = build_journal(
        InPlaceOperation::Repair.magic(),
        &[],
        original.len() as u64 + FOREIGN_LENGTH_DELTA,
        boot.serial_number,
    );
    let quick_options = RepairOptions {
        index_audit: checker::consistency::AuditOptions {
            index_check: checker::consistency::IndexCheck::Quick,
            ..Default::default()
        },
        ..Default::default()
    };
    let stale_quick = build_journal(
        InPlaceOperation::RepairWithOptions(quick_options).magic(),
        &index_policy_word(quick_options.index_audit).to_le_bytes(),
        original.len() as u64,
        boot.serial_number,
    );

    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-reliable-repair-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();

    // 1. Stale, truncated, corrupt-CRC, foreign-volume and different-mode
    // journals must all supersede cleanly and repair real filesystem errors.
    let cases: Vec<(&str, Vec<u8>, InPlaceOperation<'_>, Vec<u8>)> = vec![
        ("stale-preimage-repairable", stale_default.clone(), InPlaceOperation::Repair, make_repairable()),
        ("truncated-empty", Vec::new(), InPlaceOperation::Repair, make_repairable()),
        ("truncated-short", b"SLTRPR01short".to_vec(), InPlaceOperation::Repair, make_repairable()),
        ("bad-crc", bad_crc, InPlaceOperation::Repair, make_repairable()),
        ("foreign-serial", foreign_serial, InPlaceOperation::Repair, make_repairable()),
        ("foreign-length", foreign_length, InPlaceOperation::Repair, make_repairable()),
        ("quick-journal-default-repair", stale_quick, InPlaceOperation::Repair, make_repairable()),
        (
            "default-journal-quick-repair",
            stale_default.clone(),
            InPlaceOperation::RepairWithOptions(quick_options),
            make_repairable(),
        ),
    ];
    for (name, retained, operation, damaged) in cases {
        let case = directory.join(name);
        std::fs::create_dir(&case).unwrap();
        let image = case.join("volume.img");
        let journal = case.join("repair.journal");
        std::fs::write(&image, &damaged).unwrap();
        std::fs::write(&journal, &retained).unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(crate::linux::PRIVATE_FILE_MODE)).unwrap();
        assert!(!checker::consistency::audit(&image, boot, Default::default()).unwrap().passed(), "{name}");
        apply_repair_journal(
            OpenOptions::new().read(true).write(true).open(&image).unwrap(),
            &journal,
            true,
            None,
            operation,
            None,
            &mut |_| {},
            ResumePolicy::Current,
        )
        .unwrap_or_else(|error| panic!("{name} failed: {error}"));
        let audit = checker::consistency::audit(&image, boot, Default::default()).unwrap();
        assert!(audit.passed(), "{name}: audit failed after repair");
        assert!(!checker::probe(&image).unwrap().info.is_dirty(), "{name}: dirty flag remained set");
        assert!(!journal.exists(), "{name}: active journal was not removed");
        assert!(journal.with_extension("journal.completed").exists(), "{name}: completed journal missing");
        let archived: Vec<_> = std::fs::read_dir(&case)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "superseded"))
            .collect();
        assert_eq!(archived.len(), 1, "{name}: old journal must be archived");
        assert_eq!(std::fs::read(&archived[0]).unwrap(), retained, "{name}: archived journal bytes differ");
        // Verify no staging files leaked.
        assert!(
            std::fs::read_dir(&case)
                .unwrap()
                .all(|entry| !entry.unwrap().file_name().to_string_lossy().contains(".staging-")),
            "{name}: staging file leaked"
        );
    }

    // 2. External volume-flag change (dirty-guard conflict) supersedes cleanly.
    {
        let case = directory.join("dirty-guard-conflict");
        std::fs::create_dir(&case).unwrap();
        let image = case.join("volume.img");
        let journal = case.join("repair.journal");
        let mut flagged = make_repairable();
        let full_check = (ntfs_rs::volume_info::VOLUME_IS_DIRTY | ntfs_rs::volume_info::VOLUME_FULL_CHECK_REQUIRED)
            .to_le_bytes();
        flagged[primary_flags_at as usize..primary_flags_at as usize + 2].copy_from_slice(&full_check);
        flagged[mirror_flags_at as usize..mirror_flags_at as usize + 2].copy_from_slice(&full_check);
        std::fs::write(&image, &flagged).unwrap();
        std::fs::write(&journal, &stale_default).unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(crate::linux::PRIVATE_FILE_MODE)).unwrap();
        apply_repair_journal(
            OpenOptions::new().read(true).write(true).open(&image).unwrap(),
            &journal,
            true,
            None,
            InPlaceOperation::Repair,
            None,
            &mut |_| {},
            ResumePolicy::Current,
        )
        .unwrap();
        assert!(checker::consistency::audit(&image, boot, Default::default()).unwrap().passed());
        assert!(!checker::probe(&image).unwrap().info.needs_check());
        assert!(!journal.exists());
    }

    // 3. Primary and mirror $Volume dirty-bit disagreement must repair cleanly.
    for (name, primary_dirty, mirror_dirty) in [("primary-only-dirty", true, false), ("mirror-only-dirty", false, true)]
    {
        let case = directory.join(name);
        std::fs::create_dir(&case).unwrap();
        let image = case.join("volume.img");
        let journal = case.join("repair.journal");
        let mut mismatched = original.clone();
        mismatched[occupied_bitmap_offset] &= !(1 << (occupied % BITS_PER_BYTE));
        let clean_bytes = (info.flags & !ntfs_rs::volume_info::VOLUME_IS_DIRTY).to_le_bytes();
        let dirty_bytes = (info.flags | ntfs_rs::volume_info::VOLUME_IS_DIRTY).to_le_bytes();
        mismatched[primary_flags_at as usize..primary_flags_at as usize + 2]
            .copy_from_slice(if primary_dirty { &dirty_bytes } else { &clean_bytes });
        mismatched[mirror_flags_at as usize..mirror_flags_at as usize + 2]
            .copy_from_slice(if mirror_dirty { &dirty_bytes } else { &clean_bytes });
        std::fs::write(&image, &mismatched).unwrap();
        apply_in_place_journal(
            OpenOptions::new().read(true).write(true).open(&image).unwrap(),
            &journal,
            false,
            None,
            InPlaceOperation::Repair,
            None,
            &mut |_| {},
        )
        .unwrap_or_else(|error| panic!("{name} failed: {error}"));
        assert!(checker::consistency::audit(&image, boot, Default::default()).unwrap().passed(), "{name}");
        assert!(!checker::probe(&image).unwrap().info.is_dirty(), "{name}");
        assert!(!journal.exists(), "{name}");
    }

    // 4. Unrepairable corruption (damaged $LogFile) refuses without modifying
    // either the volume or the retained journal.
    {
        let case = directory.join("unrepairable-refused");
        std::fs::create_dir(&case).unwrap();
        let image = case.join("volume.img");
        let journal = case.join("repair.journal");
        let mut unrepairable = make_repairable();
        unrepairable[log_physical..log_physical + CORRUPT_LOG_MAGIC.len()].copy_from_slice(CORRUPT_LOG_MAGIC);
        std::fs::write(&image, &unrepairable).unwrap();
        std::fs::write(&journal, &stale_default).unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(crate::linux::PRIVATE_FILE_MODE)).unwrap();
        let error = apply_repair_journal(
            OpenOptions::new().read(true).write(true).open(&image).unwrap(),
            &journal,
            true,
            None,
            InPlaceOperation::Repair,
            None,
            &mut |_| {},
            ResumePolicy::Current,
        )
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        assert_eq!(std::fs::read(&journal).unwrap(), stale_default);
        assert_eq!(std::fs::read(&image).unwrap(), unrepairable);
        assert_eq!(std::fs::read_dir(&case).unwrap().count(), 2);
    }

    // 5. Fresh non-superseding repair refuses AlreadyExists without leaving staging files.
    {
        let case = directory.join("existing-journal-refused");
        std::fs::create_dir(&case).unwrap();
        let image = case.join("volume.img");
        let journal = case.join("repair.journal");
        std::fs::write(&image, make_repairable()).unwrap();
        std::fs::write(&journal, b"keep-existing").unwrap();
        let error = apply_in_place_journal(
            OpenOptions::new().read(true).write(true).open(&image).unwrap(),
            &journal,
            false,
            None,
            InPlaceOperation::Repair,
            None,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&journal).unwrap(), b"keep-existing");
        assert_eq!(std::fs::read_dir(&case).unwrap().count(), 2);
    }

    std::fs::remove_dir_all(directory).unwrap();
    assert_eq!(std::fs::read(source).unwrap(), original);
}

#[test]
#[ignore = "requires SLATE_CURRENT_REPAIR_SOURCE with a disposable NTFS image"]
fn structural_repair_reclaims_slate_orphans_instead_of_reconnecting() {
    use ntfs_rs::resident_writer::{WriteIo, Writer, METADATA_SCRATCH_BYTES};
    use ntfs_rs::volume::ReadAt;
    use std::os::unix::fs::FileExt;

    struct RwImage(File);

    impl ReadAt for RwImage {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> ntfs_rs::Result<()> {
            self.0.read_exact_at(buf, offset).map_err(|_| ntfs_rs::Error::Io)
        }
    }

    impl WriteIo for RwImage {
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> ntfs_rs::Result<()> {
            self.0.write_all_at(buf, offset).map_err(|_| ntfs_rs::Error::Io)
        }

        fn flush(&mut self) -> ntfs_rs::Result<()> {
            self.0.sync_all().map_err(|_| ntfs_rs::Error::Io)
        }
    }

    let source = std::env::var_os("SLATE_CURRENT_REPAIR_SOURCE").expect("set SLATE_CURRENT_REPAIR_SOURCE");
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-orphan-repair-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let image_path = directory.join("volume.img");
    let repaired_path = directory.join("repaired.img");
    std::fs::copy(&source, &image_path).unwrap();

    let before_audit = checker::check_device(&image_path, Default::default(), None).unwrap();
    assert!(before_audit.passed());
    let baseline_allocated = before_audit.audit.allocated_clusters;

    let boot = checker::probe(&image_path).unwrap().boot;
    let file = OpenOptions::new().read(true).write(true).open(&image_path).unwrap();
    let mut image = RwImage(file.try_clone().unwrap());
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    let root = {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let zero = checker::consistency::mft_image(&mut volume).unwrap();
        let mft = MftRecord::from_decoded(&zero).unwrap();
        let mut raw = vec![0; boot.record_bytes as usize];
        volume.read_mft_record(&mft, ntfs_rs::mft::system_record::ROOT, &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        ntfs_rs::mft::file_reference(ntfs_rs::mft::system_record::ROOT, record.sequence_number().unwrap()).unwrap()
    };
    let mut descriptor = [0_u8; ntfs_rs::security_create::RECOVERY_DESCRIPTOR_BYTES];
    let sd_len = ntfs_rs::security_create::recovery_descriptor(&mut descriptor).unwrap();
    let reference = writer
        .file_lifecycle(&mut image, root, "deleted-large.bin", None, &descriptor[..sd_len], 0, &mut scratch)
        .unwrap();
    let payload = vec![0x3c_u8; 16 * boot.cluster_bytes as usize];
    writer.write(&mut image, reference, 0, &payload, &mut scratch).unwrap();
    writer.remove_node(&mut image, root, "deleted-large.bin", reference, true, &mut scratch).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    drop(image);
    file.sync_all().unwrap();
    drop(file);

    // Structural repair must retire the $SLATE_ORPHAN and free its clusters
    // instead of reconnecting it into found.000.
    repair_to(&image_path, &repaired_path, None, &mut |_| {}, RepairOptions::default()).unwrap();
    let after_audit = checker::check_device(&repaired_path, Default::default(), None).unwrap();
    assert!(after_audit.passed());
    assert!(
        after_audit.audit.allocated_clusters <= baseline_allocated,
        "expected orphan clusters to be freed (before={}, after={})",
        baseline_allocated,
        after_audit.audit.allocated_clusters
    );
    let mut volume = checker::open_volume(&repaired_path).unwrap();
    let zero = checker::consistency::mft_image(&mut volume).unwrap();
    let mft = MftRecord::from_decoded(&zero).unwrap();
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, ntfs_rs::mft::system_record::ROOT, &mut raw).unwrap();
    let root_record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let mut found_dir = false;
    let mut buf = vec![0; boot.index_block_bytes as usize];
    volume
        .visit_directory(&root_record, &mut buf, |entry| {
            let name: String = entry.name.code_units().map(|c| char::from_u32(u32::from(c)).unwrap_or('?')).collect();
            if name.to_ascii_lowercase().starts_with("found.") {
                found_dir = true;
            }
            Ok(())
        })
        .unwrap();
    assert!(!found_dir, "reclaimed $SLATE_ORPHAN must not create found.000");

    std::fs::remove_dir_all(directory).unwrap();
}
