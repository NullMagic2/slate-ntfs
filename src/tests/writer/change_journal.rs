//! Module: writer_lifecycle::change_journal
//! Purpose: Verify journal visibility after interrupted writes and sparse-tail growth.
//! Created: 2026-12-01
//! Architecture: The lifecycle harness injects failures into a private copy of a Windows journaled volume.

use super::*;
use ntfs_rs::change_journal::J_NAME;
use ntfs_rs::mft::{file_reference, reference_number, MftRecord, ATTR_DATA};
use ntfs_rs::volume::Volume;

fn journal_snapshot(image: &mut Image, boot: BootSector) -> (u64, Vec<u8>, u64) {
    let mut table = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
    let mut raw = vec![0; record_of(boot)];
    let mut work = vec![0; METADATA_SCRATCH_BYTES];
    let mut volume = Volume::new(image, boot).unwrap();
    let mft = volume.load_mft(&mut table).unwrap();
    volume.read_mft_record(&mft, ntfs_rs::mft::system_record::ROOT, &mut raw).unwrap();
    let root = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let root = file_reference(ntfs_rs::mft::system_record::ROOT, root.sequence_number().unwrap()).unwrap();
    volume.read_mft_record(&mft, ntfs_rs::mft::system_record::EXTEND, &mut raw).unwrap();
    let directory = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let mut journal = None;
    volume
        .visit_directory(&directory, &mut work, |entry| {
            if entry.name.code_units().eq("$UsnJrnl".encode_utf16()) {
                journal = Some(entry.file_reference);
            }
            Ok(())
        })
        .unwrap();
    volume.read_mft_record(&mft, reference_number(journal.unwrap()), &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    let stream = record.stream(ATTR_DATA, J_NAME).unwrap();
    let mut first_readable = 0;
    for extent in ntfs_rs::runlist::DataRuns::new(stream.data_runs().unwrap(), 0) {
        let extent = extent.unwrap();
        if extent.lcn.is_none() {
            first_readable = (extent.vcn + extent.len) * cluster_of(boot);
        }
    }
    let mut bytes = vec![0; stream.data_size().unwrap() as usize];
    volume.read_attribute(stream, 0, &mut bytes).unwrap();
    (root, bytes, first_readable)
}

#[test]
#[ignore = "set SLATE_USN_SOURCE to a clean Windows fixture with an active change journal"]
fn failed_overwrite_preserves_visible_data_and_change_history() {
    let source = std::env::var("SLATE_USN_SOURCE").unwrap();
    for fail_flush in [false, true] {
        let (mut image, path, boot) = open_copy(&source, "usn-overwrite");
        let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
        let (root, _, _) = journal_snapshot(&mut image, boot);
        let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
        assert!(writer.has_change_journal());
        writer.initialize(&mut image, &mut scratch).unwrap();
        let file = writer.file_lifecycle(&mut image, root, "usn-copy.bin", None, &NULL_DACL, 1, &mut scratch).unwrap();
        let original = vec![0x59; 2 * cluster_of(boot) as usize];
        writer.write(&mut image, file, 0, &original, &mut scratch).unwrap();
        writer.checkpoint(&mut image, &mut scratch).unwrap();
        let (_, before, _) = journal_snapshot(&mut image, boot);
        if fail_flush {
            image.fail_flush = Some(image.flushes + 1);
        } else {
            image.fail_write = Some(image.writes + 1);
        }
        assert_eq!(writer.write(&mut image, file, cluster_of(boot) - 2, b"overlap", &mut scratch), Err(Error::Io));
        assert_eq!(read_resolved(&mut image, boot, file), original);
        assert_eq!(journal_snapshot(&mut image, boot).1, before);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "set SLATE_USN_SPARSE_TAIL to a fixture with a sparse reservation past journal EOF"]
fn sparse_preallocation_keeps_existing_and_new_records_readable() {
    let source = std::env::var("SLATE_USN_SPARSE_TAIL").unwrap();
    let (mut image, path, boot) = open_copy(&source, "usn-tail");
    let (root, before, first_readable) = journal_snapshot(&mut image, boot);
    assert!(first_readable > before.len() as u64);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    writer.file_lifecycle(&mut image, root, "journal-tail", None, &NULL_DACL, 1, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    let (_, after, first_readable) = journal_snapshot(&mut image, boot);
    assert_eq!(first_readable, 0);
    assert!(after.starts_with(&before) && after.len() > before.len());
    std::fs::remove_file(path).unwrap();
}
