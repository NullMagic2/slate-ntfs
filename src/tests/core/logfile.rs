//! Module: ntfs_rs::logfile::tests
//! Purpose: Verify log framing, checked publication formats and restart authority.
//! Created: 2026-11-25
//! Architecture: Exercises the shared allocation-free formats; image and device
//! checks separately validate durable publication and writable handoff.

use super::*;

const TEST_SECTOR_BYTES: u16 = 512;

fn page(active: bool, lsn: u64) -> [u8; 4096] {
    let mut page = [0_u8; 4096];
    page[..4].copy_from_slice(b"RSTR");
    page[4..6].copy_from_slice(&0x1e_u16.to_le_bytes());
    page[6..8].copy_from_slice(&9_u16.to_le_bytes());
    page[0x10..0x14].copy_from_slice(&4096_u32.to_le_bytes());
    page[0x14..0x18].copy_from_slice(&4096_u32.to_le_bytes());
    page[0x18..0x1a].copy_from_slice(&0x30_u16.to_le_bytes());
    page[0x1a..0x1c].copy_from_slice(&1_u16.to_le_bytes());
    page[0x1c..0x1e].copy_from_slice(&1_u16.to_le_bytes());
    let ra = 0x30;
    page[ra..ra + 8].copy_from_slice(&lsn.to_le_bytes());
    page[ra + 8..ra + 10].copy_from_slice(&1_u16.to_le_bytes());
    page[ra + 0x0a..ra + 0x0c].copy_from_slice(&NO_CLIENT.to_le_bytes());
    page[ra + 0x0c..ra + 0x0e].copy_from_slice(&(if active { 0_u16 } else { NO_CLIENT }).to_le_bytes());
    page[ra + 0x10..ra + 0x14].copy_from_slice(&46_u32.to_le_bytes());
    page[ra + 0x14..ra + 0x16].copy_from_slice(&0xe0_u16.to_le_bytes());
    page[ra + 0x16..ra + 0x18].copy_from_slice(&0x40_u16.to_le_bytes());
    page[ra + 0x18..ra + 0x20].copy_from_slice(&0x100000_u64.to_le_bytes());
    page[ra + 0x24..ra + 0x26].copy_from_slice(&0x30_u16.to_le_bytes());
    page[ra + 0x26..ra + 0x28].copy_from_slice(&0x40_u16.to_le_bytes());
    if active {
        let client = ra + 0x40;
        page[client..client + 8].copy_from_slice(&8_u64.to_le_bytes());
        page[client + 8..client + 0x10].copy_from_slice(&9_u64.to_le_bytes());
        page[client + 0x10..client + 0x14].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        page[client + 0x14..client + 0x16].copy_from_slice(&2_u16.to_le_bytes());
        page[client + 0x1c..client + 0x20].copy_from_slice(&8_u32.to_le_bytes());
        page[client + 0x20..client + 0x28].copy_from_slice(&[b'N', 0, b'T', 0, b'F', 0, b'S', 0]);
    }
    page[0x1e..0x20].copy_from_slice(&0x1234_u16.to_le_bytes());
    for sector in 0..8 {
        let tail = (sector + 1) * 512 - 2;
        let original = [page[tail], page[tail + 1]];
        page[0x20 + sector * 2..0x22 + sector * 2].copy_from_slice(&original);
        page[tail..tail + 2].copy_from_slice(&0x1234_u16.to_le_bytes());
    }
    page
}

#[test]
fn equal_checkpoint_lsn_cannot_choose_conflicting_client_states() {
    let a = RestartPage::parse(&mut page(false, 10), 512).unwrap();
    let b = RestartPage::parse(&mut page(true, 10), 512).unwrap();
    assert_eq!(classify_restart_pair(Ok(a), Ok(b)), LogState::NeedsReview);
    assert_eq!(classify_restart_pair(Ok(b), Ok(a)), LogState::NeedsReview);
}

#[test]
fn restart_pair_uses_newer_copy() {
    let mut first = page(true, 10);
    let mut second = page(false, 11);
    assert_eq!(
        classify_restart_pair(RestartPage::parse(&mut first, 512), RestartPage::parse(&mut second, 512)),
        LogState::NoActiveClients
    );
    let mut first = page(false, 10);
    let mut second = page(true, 11);
    assert_eq!(
        classify_restart_pair(RestartPage::parse(&mut first, 512), RestartPage::parse(&mut second, 512)),
        LogState::ReplayRequired
    );
}

#[test]
fn clean_shutdown_retains_a_valid_client_without_requiring_replay() {
    let mut first = page(true, 10);
    let mut second = page(true, 11);
    second[0x3e..0x40].copy_from_slice(&2_u16.to_le_bytes());
    let first = RestartPage::parse(&mut first, 512).unwrap();
    let second = RestartPage::parse(&mut second, 512).unwrap();
    assert!(second.active_clients);
    assert!(second.client.is_some());
    assert!(second.clean_shutdown);
    assert_eq!(classify_restart_pair(Ok(first), Ok(second)), LogState::CleanShutdown);

    // A later dirty copy supersedes the earlier clean shutdown.
    let newer = RestartPage::parse(&mut page(true, 12), 512).unwrap();
    assert_eq!(classify_restart_pair(Ok(second), Ok(newer)), LogState::ReplayRequired);
}

#[test]
fn clean_shutdown_does_not_hide_torn_or_conflicting_restart_copies() {
    let mut clean = page(true, 11);
    clean[0x3e..0x40].copy_from_slice(&2_u16.to_le_bytes());
    let parsed = RestartPage::parse(&mut clean.clone(), 512).unwrap();
    let dirty = RestartPage::parse(&mut page(true, 11), 512).unwrap();
    assert_eq!(classify_restart_pair(Ok(parsed), Ok(dirty)), LogState::ReplayRequired);
    assert_eq!(classify_restart_pair(Ok(dirty), Ok(parsed)), LogState::ReplayRequired);
    let mut conflicting = dirty;
    conflicting.client.as_mut().unwrap().sequence += 1;
    assert_eq!(classify_restart_pair(Ok(parsed), Ok(conflicting)), LogState::NeedsReview);
    clean[510] ^= 1;
    assert_eq!(classify_restart_pair(Ok(parsed), RestartPage::parse(&mut clean, 512)), LogState::NeedsReview);
}

#[test]
fn torn_or_invalid_copy_requires_review() {
    let mut first = page(false, 10);
    let mut second = page(false, 11);
    second[510] ^= 1;
    assert_eq!(
        classify_restart_pair(RestartPage::parse(&mut first, 512), RestartPage::parse(&mut second, 512)),
        LogState::NeedsReview
    );
}

#[test]
fn validates_active_ntfs_client_and_rejects_wrong_name() {
    let mut bytes = page(true, 10);
    let restart = RestartPage::parse(&mut bytes, 512).unwrap();
    assert_eq!(restart.client.unwrap().restart_lsn, 9);
    let mut bytes = page(true, 10);
    bytes[0x30 + 0x40 + 0x20] = b'X';
    assert!(matches!(RestartPage::parse(&mut bytes, 512), Err(Error::InvalidLog)));
}

#[test]
fn checked_marker_preserves_geometry_and_suppresses_old_clients() {
    let mut first = page(true, 10);
    let mut second = page(true, 9);
    // Client bytes are historical after checked-volume publication.
    first[0x30 + 0x40 + 0x20] = b'X';
    let tail = first[16..].to_vec();
    encode_checked_marker(&mut first, 12).unwrap();
    encode_checked_marker(&mut second, 12).unwrap();
    assert_eq!(&first[16..], tail);
    assert_eq!(&first[..8], b"CHKD\0\0\0\0");
    let a = RestartPage::parse(&mut first, 512).unwrap();
    let b = RestartPage::parse(&mut second, 512).unwrap();
    assert_eq!(a.current_lsn, 12);
    assert!(!a.active_clients);
    assert!(a.client.is_none());
    assert_eq!(classify_restart_pair(Ok(a), Ok(b)), LogState::CheckedVolume);
}

#[test]
fn checked_marker_pairs_reject_partial_or_conflicting_publication() {
    let regular = RestartPage::parse(&mut page(false, 10), 512).unwrap();
    let mut a = page(false, 10);
    encode_checked_marker(&mut a, 12).unwrap();
    let checked = RestartPage::parse(&mut a, 512).unwrap();
    assert_eq!(classify_restart_pair(Ok(checked), Ok(regular)), LogState::NeedsReview);
    let mut b = page(false, 10);
    encode_checked_marker(&mut b, 13).unwrap();
    let other = RestartPage::parse(&mut b, 512).unwrap();
    assert_eq!(classify_restart_pair(Ok(checked), Ok(other)), LogState::NeedsReview);
    let mut bad = page(false, 10);
    bad[4..8].fill(0);
    assert!(RestartPage::parse(&mut bad, 512).is_err());
    encode_checked_marker(&mut bad, 12).unwrap();
    bad[4] = 1;
    assert!(RestartPage::parse(&mut bad, 512).is_err());
    bad[4] = 0;
    bad[0x18..0x1a].copy_from_slice(&4096u16.to_le_bytes());
    assert!(RestartPage::parse(&mut bad, 512).is_err());
    assert!(encode_checked_marker(&mut [0; 15], 12).is_err());
}

#[test]
fn checkpoint_header_and_lsn_mapping_are_bounded() {
    let mut bytes = [0_u8; 0x40];
    bytes[..4].copy_from_slice(&1_u32.to_le_bytes());
    bytes[8..0x10].copy_from_slice(&80_u64.to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&96_u64.to_le_bytes());
    bytes[0x3c..0x40].copy_from_slice(&0x28_u32.to_le_bytes());
    let parsed = NtfsCheckpoint::parse(&bytes).unwrap();
    assert_eq!(parsed.start_lsn, 80);
    assert_eq!(parsed.transactions_bytes, 0x28);
    assert_eq!(lsn_stream_offset(0x1234, 46, 0x100000), Ok(0x91a0));
    assert_eq!(lsn_stream_offset(0x20000, 46, 0x100000), Err(Error::InvalidLog));
    bytes[0x28..0x30].fill(0);
    assert_eq!(NtfsCheckpoint::parse(&bytes), Err(Error::InvalidLog));
}

#[test]
fn restart_table_rejects_free_chain_cycles() {
    let mut bytes = [0_u8; 0x68];
    bytes[..2].copy_from_slice(&0x28_u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&2_u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&1_u16.to_le_bytes());
    bytes[0x10..0x14].copy_from_slice(&0x40_u32.to_le_bytes());
    bytes[0x14..0x18].copy_from_slice(&0x40_u32.to_le_bytes());
    bytes[0x18..0x1c].copy_from_slice(&u32::MAX.to_le_bytes());
    let table = RestartTable::parse(&bytes).unwrap();
    let mut count = 0;
    table
        .visit_allocated(|_| {
            count += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(count, 1);
    bytes[0x40..0x44].copy_from_slice(&0x40_u32.to_le_bytes());
    assert_eq!(RestartTable::parse(&bytes), Err(Error::InvalidLog));
}

fn record_page() -> [u8; 4096] {
    let mut page = [0_u8; 4096];
    page[..4].copy_from_slice(b"RCRD");
    page[4..6].copy_from_slice(&0x28_u16.to_le_bytes());
    page[6..8].copy_from_slice(&9_u16.to_le_bytes());
    page[8..16].copy_from_slice(&42_u64.to_le_bytes());
    page[0x10..0x14].copy_from_slice(&1_u32.to_le_bytes());
    page[0x14..0x16].copy_from_slice(&1_u16.to_le_bytes());
    page[0x16..0x18].copy_from_slice(&1_u16.to_le_bytes());
    page[0x18..0x1a].copy_from_slice(&0x98_u16.to_le_bytes());
    page[0x20..0x28].copy_from_slice(&42_u64.to_le_bytes());
    page[0x3c..0x40].copy_from_slice(&0x2000_u32.to_le_bytes());
    page[0x40..0x48].copy_from_slice(&42_u64.to_le_bytes());
    page[0x58..0x5c].copy_from_slice(&0x28_u32.to_le_bytes());
    page[0x60..0x64].copy_from_slice(&1_u32.to_le_bytes());
    page[0x64..0x68].copy_from_slice(&1_u32.to_le_bytes());
    page[0x28..0x2a].copy_from_slice(&0x1234_u16.to_le_bytes());
    for sector in 0..8 {
        let tail = (sector + 1) * 512 - 2;
        let original = [page[tail], page[tail + 1]];
        page[0x2a + sector * 2..0x2c + sector * 2].copy_from_slice(&original);
        page[tail..tail + 2].copy_from_slice(&0x1234_u16.to_le_bytes());
    }
    page
}

#[test]
fn parses_single_page_lfs_and_ntfs_operation() {
    let mut bytes = record_page();
    bytes[0x10..0x14].copy_from_slice(&3_u32.to_le_bytes());
    let page = RecordPage::parse(&mut bytes, 512, 0x40).unwrap();
    assert_eq!(page.last_end_lsn, 42);
    let mut seen = 0;
    assert_eq!(
        page.visit_single_page_records(|record| {
            assert_eq!(record.this_lsn, 42);
            assert_eq!(record.transaction_id, 1);
            let op = record.ntfs_operation()?;
            assert_eq!((op.redo_code, op.undo_code), (0, 0));
            seen += 1;
            Ok(())
        }),
        Ok(1)
    );
    assert_eq!(seen, 1);
}

#[test]
fn refuses_torn_or_overrunning_record_page() {
    let mut bytes = record_page();
    bytes[510] ^= 1;
    assert!(matches!(RecordPage::parse(&mut bytes, 512, 0x40), Err(Error::InvalidLog)));
    let mut bytes = record_page();
    bytes[0x18..0x1a].copy_from_slice(&0x90_u16.to_le_bytes());
    let page = RecordPage::parse(&mut bytes, 512, 0x40).unwrap();
    assert_eq!(page.visit_single_page_records(|_| Ok(())), Err(Error::InvalidLog));
}

#[test]
fn accepts_header_only_continuation_page() {
    let mut bytes = record_page();
    bytes[0x10..0x14].copy_from_slice(&0_u32.to_le_bytes());
    bytes[0x14..0x16].copy_from_slice(&3_u16.to_le_bytes());
    bytes[0x16..0x18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[0x18..0x1a].copy_from_slice(&0_u16.to_le_bytes());
    let page = RecordPage::parse(&mut bytes, 512, 0x40).unwrap();
    assert_eq!((page.page_count, page.page_position), (3, 2));
    assert_eq!(page.contained_record_at(0x40), Err(Error::InvalidLog));
}

#[test]
fn refuses_operation_payload_outside_record() {
    let mut payload = [0_u8; 0x28];
    payload[4..6].copy_from_slice(&0x28_u16.to_le_bytes());
    payload[6..8].copy_from_slice(&8_u16.to_le_bytes());
    assert_eq!(NtfsLogOperation::parse(&payload), Err(Error::InvalidLog));
    let mut payload = [0_u8; 0x28];
    payload[0..2].copy_from_slice(&7_u16.to_le_bytes());
    assert_eq!(NtfsLogOperation::parse(&payload), Err(Error::InvalidLog));
}

#[test]
fn operation_and_lfs_encoders_round_trip() {
    let mut payload = [0xa5_u8; 128];
    let payload_len = encode_ntfs_operation(
        &NtfsOperationInput {
            redo_code: 7,
            undo_code: 7,
            target_attribute: 9,
            target_vcn: 123,
            lcns: &[456, 789],
            redo: &[1, 2, 3],
            undo: &[4, 5],
        },
        &mut payload,
    )
    .unwrap();
    let parsed = NtfsLogOperation::parse(&payload[..payload_len]).unwrap();
    assert_eq!((parsed.redo_code, parsed.undo_code), (7, 7));
    assert_eq!(parsed.target_attribute, 9);
    assert_eq!(parsed.target_vcn, 123);
    assert_eq!(parsed.redo, &[1, 2, 3]);
    assert_eq!(parsed.undo, &[4, 5]);
    assert_eq!(parsed.lcns.len(), 16);
    assert_eq!(u64_at(parsed.lcns, 0).unwrap(), 456);
    assert_eq!(u64_at(parsed.lcns, 8).unwrap(), 789);

    let mut record_bytes = [0_u8; 256];
    let record_len = encode_lfs_record(
        &LfsRecordInput {
            this_lsn: 42,
            previous_lsn: 41,
            undo_next_lsn: 40,
            client_sequence: 2,
            client_index: 0,
            record_type: 1,
            transaction_id: 77,
            flags: 0,
            payload: &payload[..payload_len],
        },
        &mut record_bytes,
    )
    .unwrap();
    let record = LfsRecord::parse(&record_bytes[..record_len]).unwrap();
    assert_eq!(record.this_lsn, 42);
    assert_eq!(record.previous_lsn, 41);
    assert_eq!(record.undo_next_lsn, 40);
    assert_eq!(record.transaction_id, 77);
    assert_eq!(record.ntfs_operation().unwrap(), parsed);
    record_bytes[0x28..0x2a].copy_from_slice(&4_u16.to_le_bytes());
    assert_eq!(LfsRecord::parse(&record_bytes[..record_len]).unwrap().this_lsn, 42);
}

#[test]
fn lfs_absent_buffer_flags_round_trip_and_reject_unknown_bits() {
    let mut bytes = [0xa5; 64];
    let mut input = LfsRecordInput {
        this_lsn: 42,
        previous_lsn: 0,
        undo_next_lsn: 0,
        client_sequence: 0,
        client_index: 0,
        record_type: 1,
        transaction_id: 24,
        flags: 0,
        payload: &[],
    };
    for flags in 0..=7 {
        input.flags = flags;
        let length = encode_lfs_record(&input, &mut bytes).unwrap();
        assert_eq!(u16_at(&bytes, 0x28).unwrap(), flags);
        let parsed = LfsRecord::parse(&bytes[..length]).unwrap();
        assert_eq!(parsed.multi_page, flags & 1 != 0);
    }
    let before = bytes;
    input.flags = 8;
    assert_eq!(encode_lfs_record(&input, &mut bytes), Err(Error::InvalidLog));
    assert_eq!(bytes, before);
    bytes[0x28..0x2a].copy_from_slice(&8_u16.to_le_bytes());
    assert_eq!(LfsRecord::parse(&bytes), Err(Error::InvalidLog));
}

#[test]
fn failed_encoding_preserves_caller_buffer() {
    let mut payload = [0xa5_u8; 16];
    assert_eq!(
        encode_ntfs_operation(
            &NtfsOperationInput {
                redo_code: 7,
                undo_code: 7,
                target_attribute: 1,
                target_vcn: 0,
                lcns: &[],
                redo: &[1],
                undo: &[2],
            },
            &mut payload,
        ),
        Err(Error::Truncated)
    );
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(
        encode_lfs_record(
            &LfsRecordInput {
                this_lsn: 0,
                previous_lsn: 0,
                undo_next_lsn: 0,
                client_sequence: 0,
                client_index: 0,
                record_type: 1,
                transaction_id: 0,
                flags: 0,
                payload: &[1],
            },
            &mut payload,
        ),
        Err(Error::Truncated)
    );
    assert_eq!(payload, [0xa5; 16]);
}

#[test]
fn encoded_record_page_round_trips_and_detects_torn_sector() {
    let mut payload = [0_u8; 64];
    let payload_len = encode_ntfs_operation(
        &NtfsOperationInput {
            redo_code: 0,
            undo_code: 0,
            target_attribute: 0,
            target_vcn: 0,
            lcns: &[],
            redo: &[],
            undo: &[],
        },
        &mut payload,
    )
    .unwrap();
    let mut bytes = [0_u8; 128];
    let record_len = encode_lfs_record(
        &LfsRecordInput {
            this_lsn: 99,
            previous_lsn: 98,
            undo_next_lsn: 0,
            client_sequence: 1,
            client_index: 0,
            record_type: 1,
            transaction_id: 4,
            flags: 0,
            payload: &payload[..payload_len],
        },
        &mut bytes,
    )
    .unwrap();
    let mut page = [0_u8; 4096];
    encode_single_record_page(&mut page, 512, 0x40, 0x2000, &bytes[..record_len]).unwrap();
    let mut valid = page;
    let parsed = RecordPage::parse(&mut valid, 512, 0x40).unwrap();
    assert_eq!(parsed.file_offset, 0x2000);
    assert_eq!(parsed.contained_record_at(0x40).unwrap().this_lsn, 99);
    assert_eq!(parsed.contained_record_at(0x48), Err(Error::InvalidLog));
    assert_eq!(
        parsed.visit_single_page_records(|record| {
            assert_eq!(record.this_lsn, 99);
            assert_eq!(record.ntfs_operation()?.redo_code, 0);
            Ok(())
        }),
        Ok(1)
    );
    page[510] ^= 1;
    assert!(matches!(RecordPage::parse(&mut page, 512, 0x40), Err(Error::InvalidLog)));
}

#[test]
fn signature_only_marker_changes_exactly_four_bytes_and_retains_restart_lsn() {
    use checked_marker_layout::{SIGNATURE, SIGNATURE_BYTES};
    const PRIMARY_LSN: u64 = 10;
    const SECONDARY_LSN: u64 = 9;
    let mut first = page(true, PRIMARY_LSN);
    let original = first;
    encode_checked_signature(&mut first).unwrap();
    assert_eq!(&first[..SIGNATURE_BYTES], SIGNATURE);
    assert_eq!(first[SIGNATURE_BYTES..], original[SIGNATURE_BYTES..]);
    let primary = RestartPage::parse(&mut first, TEST_SECTOR_BYTES).unwrap();
    let secondary = RestartPage::parse(&mut page(true, SECONDARY_LSN), TEST_SECTOR_BYTES).unwrap();
    assert!(primary.chkdsk_marker && primary.checked_marker_lsn.is_none());
    assert_eq!(primary.current_lsn, PRIMARY_LSN);
    assert_eq!(classify_restart_pair(Ok(primary), Ok(secondary)), LogState::CheckedVolume);
    assert_eq!(classify_restart_pair(Ok(secondary), Ok(primary)), LogState::NeedsReview);
    assert_eq!(classify_restart_pair(Ok(primary), Ok(primary)), LogState::NeedsReview);
}

#[test]
fn checked_marker_encoders_reject_short_buffers_without_changing_any_byte() {
    use checked_marker_layout::{PREFIX_BYTES, SIGNATURE_BYTES};
    const GUARD: u8 = 0xa5;
    const LSN: u64 = 0x0102_0304_0506_0708;
    for length in 0..PREFIX_BYTES {
        let mut bytes = [GUARD; PREFIX_BYTES];
        assert!(encode_checked_marker(&mut bytes[..length], LSN).is_err());
        assert_eq!(bytes, [GUARD; PREFIX_BYTES]);
    }
    for length in 0..SIGNATURE_BYTES {
        let mut bytes = [GUARD; PREFIX_BYTES];
        assert!(encode_checked_signature(&mut bytes[..length]).is_err());
        assert_eq!(bytes, [GUARD; PREFIX_BYTES]);
    }
    let mut bytes = [GUARD; PREFIX_BYTES];
    encode_checked_signature(&mut bytes[..SIGNATURE_BYTES]).unwrap();
    assert_eq!(&bytes[SIGNATURE_BYTES..], &[GUARD; PREFIX_BYTES - SIGNATURE_BYTES]);
}

#[test]
fn signature_only_marker_requires_intact_redundancy_and_unambiguous_framing() {
    const LSN: u64 = 10;
    let mut first = page(true, LSN);
    encode_checked_signature(&mut first).unwrap();
    let mut second = page(true, LSN);
    let primary = RestartPage::parse(&mut first, TEST_SECTOR_BYTES).unwrap();
    second[usize::from(TEST_SECTOR_BYTES) - core::mem::size_of::<u16>()] ^= 1;
    assert_eq!(
        classify_restart_pair(Ok(primary), RestartPage::parse(&mut second, TEST_SECTOR_BYTES)),
        LogState::NeedsReview
    );
    let mut corrupted = page(true, LSN);
    encode_checked_signature(&mut corrupted).unwrap();
    corrupted[checked_marker_layout::LSN_OFFSET] = 1;
    assert!(RestartPage::parse(&mut corrupted, TEST_SECTOR_BYTES).is_err());
}

#[test]
#[ignore = "requires SLATE_CHECKED_CAPTURE_DIR with independently captured publication windows"]
fn checked_marker_encoders_match_captured_publication_bytes() {
    use checked_marker_layout::{LSN_OFFSET, PREFIX_BYTES};
    let directory = std::path::PathBuf::from(std::env::var_os("SLATE_CHECKED_CAPTURE_DIR").unwrap());
    for label in ["OBS", "SING", "PAIR"] {
        let mut source = std::fs::read(directory.join(std::format!("{label}B.bin"))).unwrap();
        let expected = std::fs::read(directory.join(std::format!("{label}C.bin"))).unwrap();
        if label == "SING" {
            encode_checked_signature(&mut source).unwrap();
        } else {
            let page = RestartPage::peek_system_page_bytes(&source).unwrap() as usize;
            let lsn = u64_at(&expected, LSN_OFFSET).unwrap();
            for offset in [0, page] {
                encode_checked_marker(&mut source[offset..offset + PREFIX_BYTES], lsn).unwrap();
            }
        }
        assert_eq!(source, expected, "captured {label} publication differs");
    }
}
