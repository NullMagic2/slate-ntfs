//! Module: spot_family_tests
//! Purpose: Check the family editor's pure rules: attribute-list entry order
//!     (AddEntry/FindEntry), mapping-pair sizes, piece partition and the room
//!     of an empty record.
//! Created: 2026-11-30
//! Architecture: Builds Family values without a volume; inserts into images,
//!     list saves, new extension records and stream pieces run against real
//!     volumes in the synthetic spot_records tests.

use super::*;

fn family(entries: Vec<Entry>) -> Family {
    Family {
        allocation: Default::default(),
        reference: 40 | 1 << 48,
        map: Members::new(),
        list: Some(entries),
        list_changed: false,
        list_runs: None,
        order: Vec::new(),
        upcase: Some(ntfs_rs::upcase::RECOVERY_MAPPING.to_vec().into()),
        created: Vec::new(),
        blocked: Vec::new(),
        effects: Effects::default(),
        writes: Vec::new(),
    }
}

fn entry(kind: u32, name: &str, vcn: u64, id: u16) -> Entry {
    Entry { kind, vcn, reference: 40 | 1 << 48, id, name: name.encode_utf16().flat_map(u16::to_le_bytes).collect() }
}

fn ids(family: &Family) -> Vec<u16> {
    family.list.as_ref().unwrap().iter().map(|entry| entry.id).collect()
}

#[test]
fn list_entries_follow_find_entry_order() {
    let mut list = family(vec![
        entry(0x10, "", 0, 0),
        entry(0x30, "", 0, 1),
        entry(0x80, "", 0, 2),
        entry(0x80, "b", 0, 3),
        entry(0x80, "b", 8, 4),
    ]);
    // An equal entry goes before its twin (FindEntry stops at the first equal).
    list.add_entry(entry(0x30, "", 0, 10)).unwrap();
    assert_eq!(ids(&list), [0, 10, 1, 2, 3, 4]);
    // Names collate through $UpCase: "A" sorts before "b", after the unnamed one.
    list.add_entry(entry(0x80, "A", 0, 11)).unwrap();
    assert_eq!(ids(&list), [0, 10, 1, 2, 11, 3, 4]);
    // The same name orders by lowest VCN; an equal VCN goes first.
    list.add_entry(entry(0x80, "b", 4, 12)).unwrap();
    list.add_entry(entry(0x80, "b", 8, 13)).unwrap();
    assert_eq!(ids(&list), [0, 10, 1, 2, 11, 3, 12, 13, 4]);
    // A larger type goes last; a smaller one before every larger one.
    list.add_entry(entry(0x100, "", 0, 14)).unwrap();
    list.add_entry(entry(0x20, "", 0, 15)).unwrap();
    assert_eq!(ids(&list), [0, 15, 10, 1, 2, 11, 3, 12, 13, 4, 14]);
    assert!(list.list_changed);
}

#[test]
fn empty_record_room_matches_insert_into_file() {
    // 1 KiB: header 0x38 plus the end marker; 4 KiB: header 0x48.
    assert_eq!(empty_record_room(1024), 1024 - 0x40);
    assert_eq!(empty_record_room(4096), 4096 - 0x50);
}

#[test]
fn partition_keeps_the_terminator_inside_the_room() {
    // Each run: header + one length byte + one delta byte.
    let runs: Vec<Extent> =
        (0..10).map(|i| Extent { vcn: i, len: 1, lcn: Some(if i == 0 { 1 } else { 1 + 2 * i }) }).collect();
    assert_eq!(partition(&runs, 7).unwrap(), 2);
    assert_eq!(partition(&runs, 6).unwrap(), 1);
    assert_eq!(partition(&runs, 3).unwrap(), 0);
    assert_eq!(partition(&runs, 1000).unwrap(), 10);
}

#[test]
fn later_pieces_use_all_valid_mapping_space() {
    let runs = [Extent { vcn: 10, len: 1, lcn: Some(1) }, Extent { vcn: 11, len: 1, lcn: Some(3) }];
    assert_eq!(partition(&runs, 7).unwrap(), 2);
    let mut encoded = [0; 7];
    assert_eq!(ntfs_rs::allocation::encode_runs_at(10, &runs, &mut encoded).unwrap(), encoded.len());
}

#[test]
fn coalesce_joins_runs_an_extent_list_merges() {
    let runs = vec![
        Extent { vcn: 0, len: 2, lcn: Some(100) },
        Extent { vcn: 2, len: 3, lcn: Some(102) },
        Extent { vcn: 5, len: 1, lcn: None },
        Extent { vcn: 6, len: 4, lcn: None },
        Extent { vcn: 10, len: 1, lcn: Some(200) },
        Extent { vcn: 11, len: 1, lcn: Some(300) },
    ];
    assert_eq!(
        coalesce(&runs),
        vec![
            Extent { vcn: 0, len: 5, lcn: Some(100) },
            Extent { vcn: 5, len: 5, lcn: None },
            Extent { vcn: 10, len: 1, lcn: Some(200) },
            Extent { vcn: 11, len: 1, lcn: Some(300) },
        ]
    );
}

#[test]
fn allocator_handles_belong_to_one_context_and_forks_are_isolated() {
    const RECORD_BYTES: u32 = 1024;
    const CLUSTER_BYTES: u32 = 4096;
    let boot = BootSector {
        bytes_per_sector: ntfs_rs::boot::MIN_SECTOR_BYTES,
        sectors_per_cluster: CLUSTER_BYTES / u32::from(ntfs_rs::boot::MIN_SECTOR_BYTES),
        cluster_bytes: CLUSTER_BYTES,
        total_sectors: 0,
        mft_lcn: 0,
        mft_mirror_lcn: 0,
        record_bytes: RECORD_BYTES,
        index_block_bytes: CLUSTER_BYTES,
        serial_number: 0,
    };
    let mut context = Context {
        source: Path::new("unused-state-test"),
        boot,
        plan: RepairPlan::new(u64::from(CLUSTER_BYTES)).unwrap(),
        touched: Touched::default(),
        allocation: Default::default(),
    };
    let independent: Allocation = Default::default();
    context.allocation.borrow_mut().volume_cursor = u64::from(CLUSTER_BYTES);
    let fork = context.fork().unwrap();
    assert!(!Rc::ptr_eq(&fork.allocation, &context.allocation));
    assert_eq!(fork.allocation.borrow().volume_cursor, u64::from(CLUSTER_BYTES));
    fork.allocation.borrow_mut().volume_cursor += 1;
    assert_eq!(context.allocation.borrow().volume_cursor, u64::from(CLUSTER_BYTES));
    assert_eq!(independent.borrow().volume_cursor, 0);
    drop(fork);
    let adopted = context.fork().unwrap();
    adopted.allocation.borrow_mut().volume_cursor += 1;
    context.adopt(adopted);
    assert_eq!(context.allocation.borrow().volume_cursor, u64::from(CLUSTER_BYTES) + 1);
    assert!(!has_pending(&context.allocation));
}
