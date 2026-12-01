//! Module: ntfs_rs::volume_info::tests
//! Purpose: Check volume-information decoding and flag policy across all on-disk values.
//! Created: 2026-12-01
//! Architecture: Exercises the policy used by mounted writes, offline checks and repair.

use super::*;

fn volume_record(flags: u16) -> [u8; 1024] {
    let mut b = [0_u8; 1024];
    b[0..4].copy_from_slice(b"FILE");
    b[4..6].copy_from_slice(&0x30_u16.to_le_bytes());
    b[6..8].copy_from_slice(&3_u16.to_le_bytes());
    b[0x14..0x16].copy_from_slice(&0x38_u16.to_le_bytes());
    b[0x16..0x18].copy_from_slice(&1_u16.to_le_bytes());
    b[0x18..0x1c].copy_from_slice(&0x68_u32.to_le_bytes());
    b[0x30..0x32].copy_from_slice(&0x1234_u16.to_le_bytes());
    b[0x32..0x34].copy_from_slice(&0xabcd_u16.to_le_bytes());
    b[0x34..0x36].copy_from_slice(&0xef01_u16.to_le_bytes());
    b[510..512].copy_from_slice(&0x1234_u16.to_le_bytes());
    b[1022..1024].copy_from_slice(&0x1234_u16.to_le_bytes());
    b[0x38..0x3c].copy_from_slice(&ATTR_VOLUME_INFORMATION.to_le_bytes());
    b[0x3c..0x40].copy_from_slice(&0x28_u32.to_le_bytes());
    b[0x48..0x4c].copy_from_slice(&12_u32.to_le_bytes());
    b[0x4c..0x4e].copy_from_slice(&0x18_u16.to_le_bytes());
    b[0x58] = 3;
    b[0x59] = 1;
    b[0x5a..0x5c].copy_from_slice(&flags.to_le_bytes());
    b[0x60..0x64].copy_from_slice(&u32::MAX.to_le_bytes());
    b
}

#[test]
fn reports_dirty_and_clean_volume_flags() {
    for (flags, dirty) in [(0, false), (1, true), (2, false), (3, true)] {
        let mut bytes = volume_record(flags);
        let record = MftRecord::parse(&mut bytes, 512).unwrap();
        let info = VolumeInfo::from_record(&record).unwrap();
        assert_eq!((info.major_version, info.minor_version), (3, 1));
        assert_eq!(info.is_dirty(), dirty);
    }
}

#[test]
fn rejects_missing_volume_information() {
    let mut bytes = volume_record(1);
    bytes[0x38..0x3c].copy_from_slice(&0x80_u32.to_le_bytes());
    let record = MftRecord::parse(&mut bytes, 512).unwrap();
    assert_eq!(VolumeInfo::from_record(&record), Err(Error::InvalidAttribute));
}

#[test]
fn only_supported_clean_settings_allow_writes() {
    const EXPECTED_WRITABLE_MASK: u16 = 0xbc84;
    for flags in 0..=u16::MAX {
        let info = VolumeInfo { major_version: 3, minor_version: 1, flags };
        assert_eq!(info.supports_writes(), flags & !EXPECTED_WRITABLE_MASK == 0);
        let requests = CHECK_REQUEST_FLAGS | WORK_REQUEST_FLAGS;
        assert_eq!(!info.has_unsupported_flags(), flags & !(EXPECTED_WRITABLE_MASK | requests) == 0);
        assert_eq!(info.has_work_requests(), flags & WORK_REQUEST_FLAGS != 0);
        assert_eq!(info.needs_check(), flags & CHECK_REQUEST_FLAGS != 0);
        assert_eq!(flags_after_mount_repair(flags), flags & !0x0048);
    }
    // Windows left 0x0181 on a volume it wanted checked; a passing check
    // keeps only the short-name setting, as chkdsk /f does.
    assert_eq!(flags_after_check(0x0181), VOLUME_NO_SHORT_NAMES);
    assert_eq!(flags_after_check(0x8181), VOLUME_NO_SHORT_NAMES | VOLUME_MODIFIED_BY_CHECK);
    // Together the two masks are what Windows' checker clears.
    assert_eq!(CHECK_REQUEST_FLAGS | VOLUME_DELETE_USN_UNDERWAY | VOLUME_RESIZE_LOG_FILE, 0x4333);
    // A check alone leaves work requests in place; a repair finishes the
    // journal deletion, and only the resize operation clears its request.
    assert_eq!(flags_after_check(0x4333), VOLUME_DELETE_USN_UNDERWAY | VOLUME_RESIZE_LOG_FILE);
    assert_eq!(flags_after_repair(0x4333), VOLUME_RESIZE_LOG_FILE);
    // A successful check only consumes requests it handles.
    for flags in [VOLUME_MOUNTED_ON_NT4, VOLUME_CRASHED, VOLUME_NO_CORRUPTION_LOG] {
        assert_eq!(flags_after_repair(flags | VOLUME_IS_DIRTY), flags);
        assert!(!VolumeInfo { major_version: 3, minor_version: 1, flags }.has_unsupported_flags());
    }
    for (major_version, minor_version) in [(1, 2), (3, 0), (3, 2), (4, 1)] {
        for flags in [
            VOLUME_UPGRADE_ON_MOUNT,
            VOLUME_TXF_DISABLED,
            VOLUME_SCRUB_DISABLED,
            VOLUME_HEAT_DISABLED,
            VOLUME_MOUNTED_ON_NT4,
            VOLUME_CRASHED,
            VOLUME_NO_CORRUPTION_LOG,
        ] {
            let info = VolumeInfo { major_version, minor_version, flags };
            assert!(info.has_unsupported_flags());
            assert!(!info.supports_writes());
        }
    }
}

#[test]
fn every_flag_has_one_name_in_disk_bit_order() {
    for (bit, (mask, name)) in VOLUME_FLAG_NAMES.iter().enumerate() {
        assert_eq!(*mask, 1 << bit);
        assert!(!name.is_empty());
        assert!(VOLUME_FLAG_NAMES[..bit].iter().all(|(_, previous)| previous != name));
    }
}
