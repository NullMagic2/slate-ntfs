//! Module: writer_lifecycle::checked_markers
//! Purpose: Verify inactive-log handoff and durable higher-generation publication.
//! Created: 2026-11-25
//! Architecture: Runs the writer on private checked-marker and empty-checkpoint fixtures;
//! independent readers inspect the retained resulting image.

use super::*;
use ntfs_rs::logfile::{classify_restart_pair, LogState, RestartPage, LOG_PAGE_BYTES};
use ntfs_rs::mft::{system_record, MftRecord, ATTR_DATA};
use ntfs_rs::volume::Volume;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const TEST_DIRECTORY_MODE: u32 = 0o700;
const SECTOR_BYTES: usize = 512;

#[test]
#[ignore = "requires SLATE_CHECKED_LOG_SOURCE with an authenticated checked log"]
fn checked_log_handoff_preserves_metadata_floor_and_survives_clean_restart() {
    let source = PathBuf::from(std::env::var_os("SLATE_CHECKED_LOG_SOURCE").unwrap());
    verified_log_handoff(source);
}

#[test]
#[ignore = "requires SLATE_CURRENT_LFS_SOURCE with a clean volume and durable empty LFS 2.0 checkpoint"]
fn current_lfs_checkpoint_handoff_preserves_generation_and_flush_order() {
    let source = PathBuf::from(std::env::var_os("SLATE_CURRENT_LFS_SOURCE").unwrap());
    verified_log_handoff(source);
}

#[test]
#[ignore = "requires SLATE_FOREIGN_LFS_SOURCE with an empty first-page checkpoint and nonzero client sequence"]
fn foreign_client_checkpoint_handoff_preserves_first_page() {
    let source = PathBuf::from(std::env::var_os("SLATE_FOREIGN_LFS_SOURCE").unwrap());
    verified_log_handoff(source);
}

fn verified_log_handoff(source: PathBuf) {
    let original = std::fs::read(&source).unwrap();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory = std::env::temp_dir().join(format!("slate-checked-handoff-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(TEST_DIRECTORY_MODE)).unwrap();
    let output = directory.join("handoff.img");
    std::fs::copy(&source, &output).unwrap();
    let mut image = Image {
        file: OpenOptions::new().read(true).write(true).open(&output).unwrap(),
        flushes: 0,
        last: (0, 0),
        held: Vec::new(),
        writes: 0,
        fail_write: None,
        fail_flush: None,
    };
    let mut header = [0; SECTOR_BYTES];
    image.read_exact_at(0, &mut header).unwrap();
    let boot = BootSector::parse(&header).unwrap();
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut floor = 0;
    {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mut zero = vec![0; boot.record_bytes as usize];
        volume.read_mft_zero(&mut zero).unwrap();
        let mft = MftRecord::parse(&mut zero, boot.bytes_per_sector).unwrap();
        let bytes = mft.stream(ATTR_DATA, &[]).unwrap().initialized_size().unwrap();
        let mut raw = vec![0; boot.record_bytes as usize];
        for number in 0..bytes / u64::from(boot.record_bytes) {
            volume.read_mft_record(&mft, number, &mut raw).unwrap();
            if let Ok(record) = MftRecord::parse(&mut raw, boot.bytes_per_sector) {
                if record.flags().unwrap() & ntfs_rs::mft::record_layout::IN_USE != 0 {
                    floor = floor.max(ntfs_rs::bytes::u64_at(&raw, ntfs_rs::mft::record_layout::LSN_OFFSET).unwrap());
                }
            }
        }
    }
    let mut initialization_boundaries = (0, 0);
    for pass in 0..2 {
        let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
        writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
        writer.initialize(&mut image, &mut scratch).unwrap();
        if pass == 0 {
            initialization_boundaries = (image.writes, image.flushes);
        }
        writer.finish(&mut image, &mut scratch).unwrap();
    }
    assert!(image.writes > 0 && image.flushes > 0);
    let mut volume = Volume::new(&mut image, boot).unwrap();
    let mut zero = vec![0; boot.record_bytes as usize];
    volume.read_mft_zero(&mut zero).unwrap();
    let mft = MftRecord::parse(&mut zero, boot.bytes_per_sector).unwrap();
    let mut raw = vec![0; boot.record_bytes as usize];
    volume.read_mft_record(&mft, system_record::LOG, &mut raw).unwrap();
    let log = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let data = log.stream(ATTR_DATA, &[]).unwrap();
    let mut pages = [vec![0; LOG_PAGE_BYTES as usize], vec![0; LOG_PAGE_BYTES as usize]];
    for (index, page) in pages.iter_mut().enumerate() {
        volume.read_attribute(data, index as u64 * LOG_PAGE_BYTES, page).unwrap();
    }
    let [first, second] = pages.each_mut().map(|page| RestartPage::parse(page, boot.bytes_per_sector).unwrap());
    assert!(first.current_lsn > floor);
    assert_eq!(classify_restart_pair(Ok(first), Ok(second)), LogState::CleanShutdown);
    drop(volume);
    image.file.sync_all().unwrap();
    drop(image);
    assert_eq!(std::fs::read(&source).unwrap(), original);
    if let Some(keep) = std::env::var_os("SLATE_CHECKED_LOG_KEEP") {
        std::fs::copy(&output, keep).unwrap();
    }
    let mut refused = 0;
    let mut retried = 0;
    for fail_flush in [false, true] {
        let limit = if fail_flush { initialization_boundaries.1 } else { initialization_boundaries.0 };
        for boundary in 1..=limit {
            let candidate = directory.join("interrupted.img");
            std::fs::copy(&source, &candidate).unwrap();
            let mut image = Image {
                file: OpenOptions::new().read(true).write(true).open(&candidate).unwrap(),
                flushes: 0,
                last: (0, 0),
                held: Vec::new(),
                writes: 0,
                fail_write: (!fail_flush).then_some(boundary),
                fail_flush: fail_flush.then_some(boundary),
            };
            let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
            writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
            assert!(writer.initialize(&mut image, &mut scratch).is_err());
            let writes = image.writes;
            assert!(writer.finish(&mut image, &mut scratch).is_err());
            assert_eq!(image.writes, writes, "a failed writer must stay poisoned");
            image.fail_write = None;
            image.fail_flush = None;
            match Writer::prepare(&mut image, boot, &mut scratch) {
                Ok(mut recovered) => {
                    recovered.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
                    if recovered.initialize(&mut image, &mut scratch).is_ok() {
                        recovered.finish(&mut image, &mut scratch).unwrap();
                        retried += 1;
                    } else {
                        let writes = image.writes;
                        assert!(recovered.finish(&mut image, &mut scratch).is_err());
                        assert_eq!(image.writes, writes);
                        refused += 1;
                    }
                }
                Err(_) => {
                    assert_eq!(image.writes, writes, "refused admission must not write");
                    refused += 1;
                }
            }
            drop(image);
            std::fs::remove_file(candidate).unwrap();
        }
    }
    println!(
        "checked_handoff_write_boundaries={} flush_boundaries={} safe_retries={retried} safe_refusals={refused}",
        initialization_boundaries.0, initialization_boundaries.1
    );
    assert!(std::fs::read(&source).unwrap() == original);
    std::fs::remove_dir_all(directory).unwrap();
}
