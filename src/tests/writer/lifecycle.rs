//! Module: writer_lifecycle
//! Purpose: Exercise journal ordering, admission and file mutations on private image copies.
//! Created: 2026-10-01
//! Architecture: Host integration tests run the same writer used by the kernel adapter.

use ntfs_rs::{
    batch::BATCH_BYTES,
    boot::BootSector,
    resident_writer::{WriteIo, Writer, METADATA_SCRATCH_BYTES},
    volume::ReadAt,
    volume_info::{self, VOLUME_IS_DIRTY, VOLUME_NO_SHORT_NAMES},
    Error, Result,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
};

#[path = "change_journal.rs"]
mod change_journal;
#[path = "checked_markers.rs"]
mod checked_markers;
#[path = "compressed_completion.rs"]
mod compressed_completion;
#[path = "concurrent_reclaim.rs"]
mod concurrent_reclaim;
#[path = "geometry.rs"]
mod geometry;
#[path = "hard_links.rs"]
mod hard_links;

#[path = "hidden_move.rs"]
mod hidden_move;
#[path = "index_bitmap.rs"]
mod index_bitmap;
#[path = "legacy_names.rs"]
mod legacy_names;
#[path = "native_storage.rs"]
mod native_storage;
#[path = "security_family.rs"]
mod security_family;

const NULL_DACL: [u8; 20] = [1, 0, 4, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

struct Image {
    file: File,
    flushes: usize,
    last: (u64, usize),
    held: Vec<(u64, Vec<u8>)>,
    writes: usize,
    fail_write: Option<usize>,
    fail_flush: Option<usize>,
}
impl ReadAt for Image {
    fn read_exact_at(&mut self, offset: u64, data: &mut [u8]) -> Result<()> {
        self.last = (offset, data.len());
        self.file.seek(SeekFrom::Start(offset)).and_then(|_| self.file.read_exact(data)).map_err(|_| Error::Io)?;
        for (at, bytes) in &self.held {
            let from = offset.max(*at);
            let to = (offset + data.len() as u64).min(*at + bytes.len() as u64);
            if from < to {
                data[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&bytes[(from - *at) as usize..(to - *at) as usize]);
            }
        }
        Ok(())
    }
}
impl WriteIo for Image {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.writes += 1;
        if self.fail_write == Some(self.writes) {
            return Err(Error::Io);
        }
        self.last = (offset, data.len());
        self.file.seek(SeekFrom::Start(offset)).and_then(|_| self.file.write_all(data)).map_err(|_| Error::Io)
    }
    fn flush(&mut self) -> Result<()> {
        self.flushes += 1;
        if self.fail_flush == Some(self.flushes) {
            return Err(Error::Io);
        }
        self.file.sync_all().map_err(|_| Error::Io)
    }
    fn hold_at(&mut self, offset: u64, data: &[u8], _first: bool) -> Result<()> {
        if let Some((_, bytes)) = self.held.iter_mut().find(|(at, _)| *at == offset) {
            bytes.clear();
            bytes.extend_from_slice(data);
        } else {
            self.held.push((offset, data.to_vec()));
        }
        Ok(())
    }
    fn release_at(&mut self, offset: u64, _len: usize) {
        self.held.retain(|(at, _)| *at != offset);
    }
    fn change_time(&self) -> Result<u64> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| Error::Io)?;
        Ok(ntfs_rs::std_info::from_unix(now.as_secs() as i64, now.subsec_nanos()))
    }
}
#[test]
fn create_and_delete_on_exclusive_image_copy() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let path = std::env::temp_dir().join(format!("slate-lifecycle-{}.img", std::process::id()));
    let mut target = OpenOptions::new().create_new(true).read(true).write(true).open(&path).unwrap();
    std::io::copy(&mut File::open(source).unwrap(), &mut target).unwrap();
    let mut image = Image {
        file: target,
        flushes: 0,
        last: (0, 0),
        held: Vec::new(),
        writes: 0,
        fail_write: None,
        fail_flush: None,
    };
    let mut raw = [0; 512];
    image.read_exact_at(0, &mut raw).unwrap();
    let boot = BootSector::parse(&raw).unwrap();
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    let mut sd = [0u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
    let result = writer.file_lifecycle(&mut image, (5u64 << 48) | 5, "created.bin", None, &sd, 0, &mut scratch);
    let reference = result.unwrap_or_else(|e| {
        panic!("create {e:?}, flushes {}, last {:?}, image {}", image.flushes, image.last, path.display())
    });
    let data = vec![0x5a; 64 * 1024];
    writer.write(&mut image, reference, 0, &data, &mut scratch).unwrap();
    writer.resize(&mut image, reference, 1 << 20, &mut scratch).unwrap();
    writer.write(&mut image, reference, (1 << 20) - 4096, &data[..4096], &mut scratch).unwrap();
    assert!(writer.pending() > 0);
    writer.drain(&mut image, &mut scratch).unwrap();
    assert_eq!(writer.pending(), 0);
    assert!(!image.held.is_empty());
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    let first = writer.file_lifecycle(&mut image, (5u64 << 48) | 5, "queued-a", None, &sd, 0, &mut scratch).unwrap();
    let second = writer.file_lifecycle(&mut image, (5u64 << 48) | 5, "queued-b", None, &sd, 0, &mut scratch).unwrap();
    assert!(writer.pending() > 0);
    writer.drain(&mut image, &mut scratch).unwrap();
    for (name, reference) in [("queued-a", first), ("queued-b", second)] {
        writer.file_lifecycle(&mut image, (5u64 << 48) | 5, name, Some(reference), &[], 0, &mut scratch).unwrap();
    }
    writer.file_lifecycle(&mut image, (5u64 << 48) | 5, "created.bin", Some(reference), &[], 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn real_batch_drain_poisoned_at_write_and_flush_boundaries() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    for fail_flush in [false, true] {
        let mut point = 0;
        let mut limit = 0;
        loop {
            let path =
                std::env::temp_dir().join(format!("slate-drain-{}-{fail_flush}-{point}.img", std::process::id()));
            std::fs::copy(&source, &path).unwrap();
            let mut image = Image {
                file: OpenOptions::new().read(true).write(true).open(&path).unwrap(),
                flushes: 0,
                last: (0, 0),
                held: Vec::new(),
                writes: 0,
                fail_write: None,
                fail_flush: None,
            };
            let mut raw = [0; 512];
            image.read_exact_at(0, &mut raw).unwrap();
            let boot = BootSector::parse(&raw).unwrap();
            let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
            let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
            writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
            writer.initialize(&mut image, &mut scratch).unwrap();
            let mut sd = [0u8; 20];
            sd[0] = 1;
            sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
            writer.file_lifecycle(&mut image, (5u64 << 48) | 5, "created.bin", None, &sd, 0, &mut scratch).unwrap();
            assert!(writer.pending() > 0);
            image.writes = 0;
            image.flushes = 0;
            let held_before = image.held.clone();
            if point == 0 {
                writer.drain(&mut image, &mut scratch).unwrap();
                limit = if fail_flush { image.flushes } else { image.writes };
                assert!(limit > 0);
            } else if fail_flush {
                image.fail_flush = Some(point);
            } else {
                image.fail_write = Some(point);
            }
            if point != 0 {
                assert_eq!(
                    writer.drain(&mut image, &mut scratch),
                    Err(Error::Io),
                    "fail_flush={fail_flush} point={point} writes={} flushes={}",
                    image.writes,
                    image.flushes
                );
                // Failed commits retain private overlays until teardown;
                // poisoning prevents them from reaching checkpoint writeback.
                assert_eq!(image.held, held_before);
                assert_eq!(writer.drain(&mut image, &mut scratch), Err(Error::Io));
                assert_eq!(writer.checkpoint(&mut image, &mut scratch), Err(Error::Io));
            }
            drop(image);
            std::fs::remove_file(path).unwrap();
            point += 1;
            if point > limit {
                break;
            }
        }
    }
}

fn open_copy(source: &str, tag: &str) -> (Image, std::path::PathBuf, BootSector) {
    let path = std::env::temp_dir().join(format!("slate-{tag}-{}.img", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::fs::copy(source, &path).unwrap();
    let mut image = Image {
        file: OpenOptions::new().read(true).write(true).open(&path).unwrap(),
        flushes: 0,
        last: (0, 0),
        held: Vec::new(),
        writes: 0,
        fail_write: None,
        fail_flush: None,
    };
    let mut raw = [0; 512];
    image.read_exact_at(0, &mut raw).unwrap();
    let boot = BootSector::parse(&raw).unwrap();
    (image, path, boot)
}

/// Records one growth of the file table adds in the table tests: the
/// writer's step, or a whole cluster of records where that is more, so that
/// every growth needs new clusters.
fn growth_step(boot: BootSector) -> u64 {
    ntfs_rs::mft_growth::GROWTH_RECORDS.max(cluster_of(boot) / record_of(boot) as u64)
}
/// Whether each growth step in the fragmentation fixture needs a new cluster.
fn many_extents_fit(boot: BootSector) -> bool {
    cluster_of(boot) <= ntfs_rs::mft_growth::GROWTH_RECORDS * record_of(boot) as u64
}

/// The file record of $Volume.
const VOLUME_RECORD: u64 = ntfs_rs::mft::system_record::VOLUME;
/// Long names that overflow one 1 KiB file record several times.
const LONG_NAMES: usize = 12;
/// The geometry that the hand-built layouts of two tests presume.
const LAYOUT_CLUSTER: u64 = 4096;
const LAYOUT_RECORD: usize = 1024;

/// Bytes in one file record of a volume.
fn record_of(boot: BootSector) -> usize {
    boot.record_bytes as usize
}

/// Bytes in one cluster of a volume.
fn cluster_of(boot: BootSector) -> u64 {
    u64::from(boot.cluster_bytes)
}

/// Clusters the root folder's index holds outside its record. A new name
/// can move the index there, and NTFS keeps the block when the name goes.
fn root_index_clusters(image: &mut Image, boot: BootSector) -> u64 {
    use ntfs_rs::{mft::MftRecord, volume::Volume};
    let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
    let mut raw = vec![0u8; record_of(boot)];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    let mft = volume.load_mft(&mut space).unwrap();
    volume.read_mft_record(&mft, ntfs_rs::mft::system_record::ROOT, &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let allocation = record.attributes().map(|a| a.unwrap()).find(|a| a.kind == ntfs_rs::mft::ATTR_INDEX_ALLOCATION);
    allocation.map_or(0, |a| a.allocated_size().unwrap() / cluster_of(boot))
}

fn start(image: &mut Image, boot: BootSector, scratch: &mut [u8]) -> Writer {
    let mut writer = Writer::BLANK;
    writer.attach_journal_map(Box::leak(vec![0; ntfs_rs::resident_writer::JOURNAL_MAP_WORDS].into_boxed_slice()));
    writer.prepare_in(&mut *image, boot, scratch, |_| {}).unwrap();
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(&mut *image, scratch).unwrap();
    writer
}

/// Decoded view of one MFT record: flags, header link count, $FILE_NAME
/// values and the complete EA stream.
struct Node {
    flags: u16,
    links: u16,
    names: Vec<Vec<u8>>,
    eas: Vec<u8>,
    has_attribute_list: bool,
    data_size: u64,
}

fn node(image: &mut Image, boot: BootSector, reference: u64) -> Node {
    use ntfs_rs::{ea, mft::MftRecord, volume::Volume};
    let mut zero = vec![0u8; record_of(boot)];
    let mut raw = vec![0u8; record_of(boot)];
    let mut eas = vec![0u8; ea::MAX_STREAM];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    volume.read_mft_zero(&mut zero).unwrap();
    let mft = MftRecord::parse(&mut zero, 512).unwrap();
    volume.read_mft_record(&mft, reference & 0x0000_ffff_ffff_ffff, &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let mut names = Vec::new();
    let mut has_attribute_list = false;
    let mut data_size = 0;
    for a in record.attributes() {
        let a = a.unwrap();
        if a.kind == 0x30 {
            names.push(a.resident_value().unwrap().to_vec());
        } else if a.kind == 0x20 {
            has_attribute_list = true;
        } else if a.kind == 0x80 && a.name_utf16le().unwrap().is_empty() {
            data_size = a.data_size().unwrap();
        }
    }
    let flags = record.flags().unwrap();
    let links = record.link_count().unwrap();
    let n = if flags & 1 != 0 { ea::read_stream(&mut volume, &record, &mut eas).unwrap() } else { 0 };
    eas.truncate(n);
    Node { flags, links, names, eas, has_attribute_list, data_size }
}

fn filename_extension_records(image: &mut Image, boot: BootSector, reference: u64) -> usize {
    use ntfs_rs::{attrlist::AttributeList, mft::MftRecord, volume::Volume};
    use std::collections::BTreeSet;

    let number = reference & 0x0000_ffff_ffff_ffff;
    let mut zero = vec![0u8; record_of(boot)];
    let mut raw = vec![0u8; record_of(boot)];
    let mut extension = vec![0u8; record_of(boot)];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    volume.read_mft_zero(&mut zero).unwrap();
    let mft = MftRecord::parse(&mut zero, 512).unwrap();
    volume.read_mft_record(&mft, number, &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let attr = record
        .attributes()
        .map(Result::unwrap)
        .find(|a| a.kind == 0x20)
        .expect("hard-link spill must create $ATTRIBUTE_LIST");
    let mut list = vec![0; attr.data_size().unwrap() as usize];
    volume.read_attribute(attr, 0, &mut list).unwrap();
    let mut refs = BTreeSet::new();
    for entry in AttributeList::new(&list) {
        let entry = entry.unwrap();
        if entry.kind != 0x30 || entry.file_reference & 0x0000_ffff_ffff_ffff == number {
            continue;
        }
        let ext_number = entry.file_reference & 0x0000_ffff_ffff_ffff;
        volume.read_mft_record(&mft, ext_number, &mut extension).unwrap();
        let ext = MftRecord::parse(&mut extension, 512).unwrap();
        assert_eq!(ext.base_file_reference().unwrap(), reference);
        assert_eq!(ext.sequence_number().unwrap(), (entry.file_reference >> 48) as u16);
        assert!(ext.attributes().any(|a| { a.is_ok_and(|a| a.kind == 0x30 && a.id == entry.attribute_id) }));
        refs.insert(entry.file_reference);
    }
    refs.len()
}

fn read_resolved(image: &mut Image, boot: BootSector, reference: u64) -> Vec<u8> {
    use ntfs_rs::{mft::MftRecord, volume::Volume};
    let mut zero = vec![0u8; record_of(boot)];
    let mut raw = vec![0u8; record_of(boot)];
    let mut extension = vec![0u8; 2 * ntfs_rs::tx::RECORD_IMAGE + record_of(boot)];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    volume.read_mft_zero(&mut zero).unwrap();
    let mft = MftRecord::parse(&mut zero, 512).unwrap();
    volume.read_mft_record(&mft, reference & 0x0000_ffff_ffff_ffff, &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let size = volume.data_size_resolved(&mft, &record, reference & 0x0000_ffff_ffff_ffff, &mut extension).unwrap();
    let mut data = vec![0u8; size as usize];
    volume.read_data_resolved(&mft, &record, reference & 0x0000_ffff_ffff_ffff, &mut extension, 0, &mut data).unwrap();
    data
}

/// Interleaved appends force hundreds of physical fragments. Verify every
/// byte after journal checkpoint and writer restart, including sparse reads
/// and later writes through the reassembled attribute family.
#[test]
fn fragmented_copy_survives_checkpoint_restart_and_sparse_overwrite() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "fragmented-copy");
    // Append windows grow with a file and would keep these copies in a few
    // long runs. Leave no free run longer than 16 clusters, so that each
    // stream still needs more runs than its base record holds.
    fragment_free_space(&mut image, boot, 17);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let mut files = Vec::new();
    for name in ["fragmented-a", "fragmented-b"] {
        files.push(
            writer.file_lifecycle(&mut image, (5_u64 << 48) | 5, name, None, &descriptor, 0, &mut scratch).unwrap(),
        );
    }

    let mut expected = [Vec::new(), Vec::new()];
    let mut block = vec![0; 64 * 1024];
    for index in 0..384 {
        for (file, &reference) in files.iter().enumerate() {
            block.fill((index * 7 + file * 31) as u8);
            writer.write(&mut image, reference, (index * block.len()) as u64, &block, &mut scratch).unwrap_or_else(
                |error| {
                    panic!("fragment {index}, file {file}: {error:?}");
                },
            );
            expected[file].extend_from_slice(&block);
        }
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    let mut writer = start(&mut image, boot, &mut scratch);
    for (file, &reference) in files.iter().enumerate() {
        // Whether the interleaved copy spills into extension records depends
        // on the cluster size; with 4 KiB clusters it must.
        if cluster_of(boot) == LAYOUT_CLUSTER && record_of(boot) == LAYOUT_RECORD {
            assert!(node(&mut image, boot, reference).has_attribute_list);
        }
        assert_eq!(read_resolved(&mut image, boot, reference), expected[file]);
    }

    // Punch whole clusters in a split stream, read zeros, then allocate and
    // overwrite the hole. This exercises real sparse flags and bitmap edits.
    let offset = 128 * 64 * 1024;
    writer.fallocate(&mut image, files[0], offset as u64, 8192, 3, &mut scratch).unwrap();
    expected[0][offset..offset + 8192].fill(0);
    assert_eq!(read_resolved(&mut image, boot, files[0]), expected[0]);
    writer.write(&mut image, files[0], offset as u64, &block[..8192], &mut scratch).unwrap();
    expected[0][offset..offset + 8192].copy_from_slice(&block[..8192]);
    writer.finish(&mut image, &mut scratch).unwrap();
    for (file, &reference) in files.iter().enumerate() {
        assert_eq!(read_resolved(&mut image, boot, reference), expected[file]);
    }
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// One transaction can change only sixteen bitmap sectors (256 MiB of
/// 4 KiB clusters). Larger preallocation and hole punching must still
/// succeed as committed pieces instead of reporting a full volume.
#[test]
fn large_fallocate_and_punch_span_many_bitmap_sectors() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "large-fallocate");
    let used = |image: &mut Image| -> u64 {
        read_resolved(image, boot, 6).iter().map(|byte| u64::from(byte.count_ones())).sum()
    };
    let size = 600_u64 << 20;
    assert!(
        boot.total_sectors * u64::from(boot.bytes_per_sector) > 2 * size,
        "SLATE_LIFECYCLE_SOURCE needs at least 1.2 GB for this test"
    );
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let file = writer
        .file_lifecycle(&mut image, (5_u64 << 48) | 5, "preallocated", None, &descriptor, 0, &mut scratch)
        .unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    let before = used(&mut image);

    let mut writer = start(&mut image, boot, &mut scratch);
    assert_eq!(writer.fallocate(&mut image, file, 0, size, 0, &mut scratch).unwrap(), size);
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    assert_eq!(node(&mut image, boot, file).data_size, size);
    let allocated = used(&mut image);
    assert!(allocated - before >= size / cluster_of(boot), "{} clusters allocated", allocated - before);

    // An unaligned punch keeps its partial edge clusters and frees the rest.
    let punch = 400_u64 << 20;
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.fallocate(&mut image, file, 4096 + 100, punch, 3, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, file).data_size, size);
    assert_eq!(
        allocated - used(&mut image),
        (4096 + 100 + punch) / cluster_of(boot) - (4096 + 100_u64).div_ceil(cluster_of(boot))
    );
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Deleting a closed file whose runs span more bitmap sectors than one
/// transaction may edit must not report ENOSPC: the last name is removed
/// and the clusters are reclaimed in bounded steps.
#[test]
fn deleting_large_file_spans_many_bitmap_sectors() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "large-delete");
    let used = |image: &mut Image| -> u64 {
        read_resolved(image, boot, 6).iter().map(|byte| u64::from(byte.count_ones())).sum()
    };
    let size = 600_u64 << 20;
    assert!(
        boot.total_sectors * u64::from(boot.bytes_per_sector) > 2 * size,
        "SLATE_LIFECYCLE_SOURCE needs at least 1.2 GB for this test"
    );
    let root = (5_u64 << 48) | 5;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let before = used(&mut image) - root_index_clusters(&mut image, boot);
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let file = writer.file_lifecycle(&mut image, root, "large-victim", None, &descriptor, 0, &mut scratch).unwrap();
    assert_eq!(writer.fallocate(&mut image, file, 0, size, 0, &mut scratch).unwrap(), size);
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(used(&mut image) - before >= size / cluster_of(boot));

    let mut writer = start(&mut image, boot, &mut scratch);
    let removal = writer
        .with_compatibility(true, |w| w.remove_node(&mut image, root, "large-victim", file, false, &mut scratch))
        .unwrap();
    assert_eq!(removal, ntfs_rs::file_lifecycle::Removal::Freed);
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    let after = used(&mut image) - root_index_clusters(&mut image, boot);
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
    assert_eq!(after, before, "every cluster of the deleted file must be free");
}

/// Linux fallocate mode bits, as the kernel adapter passes them through.
const FALLOC_KEEP_SIZE: u32 = 1;
const FALLOC_PUNCH_HOLE: u32 = 2;
/// Files and data sizes for the allocation-count test: resident, one cluster
/// and many clusters, so that releases and growth cross bitmap bytes.
const COUNTED_FILES: usize = 24;
const COUNTED_SIZES: [usize; 3] = [300, 5000, 300_000];

/// Statfs applies Writer::allocated_delta to one $Bitmap count. After every
/// kind of allocation change, pending or drained, the delta must equal a
/// fresh count of the bitmap as readers see it.
#[test]
fn allocated_delta_matches_bitmap_count() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "allocated-delta");
    let used = |image: &mut Image| -> i64 {
        read_resolved(image, boot, ntfs_rs::mft::system_record::BITMAP).iter().map(|b| i64::from(b.count_ones())).sum()
    };
    let root = (5_u64 << 48) | 5;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let before = used(&mut image);
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let mut check = |writer: &Writer, image: &mut Image, step: &str| {
        assert_eq!(used(image) - before, writer.allocated_delta(), "after {step}");
    };
    let mut files = Vec::new();
    for i in 0..COUNTED_FILES {
        let name = format!("counted-{i}");
        let file = writer.file_lifecycle(&mut image, root, &name, None, &descriptor, 0, &mut scratch).unwrap();
        let data = vec![b'c'; COUNTED_SIZES[i % COUNTED_SIZES.len()]];
        writer.write(&mut image, file, 0, &data, &mut scratch).unwrap();
        files.push((name, file));
        if writer.crowded() {
            writer.make_room(&mut image, &mut scratch).unwrap();
        }
    }
    check(&writer, &mut image, "writes");
    assert!(writer.allocated_delta() > 0, "the writes must allocate clusters");
    let cluster = cluster_of(boot);
    for (i, (_, file)) in files.iter().enumerate() {
        match i % 4 {
            0 => writer.resize(&mut image, *file, 64 * cluster, &mut scratch).unwrap(),
            1 => writer.resize(&mut image, *file, 0, &mut scratch).unwrap(),
            2 => {
                writer.fallocate(&mut image, *file, 0, 32 * cluster, FALLOC_KEEP_SIZE, &mut scratch).unwrap();
            }
            _ => {
                writer.fallocate(&mut image, *file, 0, 16 * cluster, 0, &mut scratch).unwrap();
                let mode = FALLOC_PUNCH_HOLE | FALLOC_KEEP_SIZE;
                writer.fallocate(&mut image, *file, cluster, 4 * cluster, mode, &mut scratch).unwrap();
            }
        }
        check(&writer, &mut image, "resize and fallocate");
    }
    writer.drain(&mut image, &mut scratch).unwrap();
    check(&writer, &mut image, "drain");
    for (name, file) in files.iter().step_by(2) {
        writer.remove_node(&mut image, root, name.as_str(), *file, false, &mut scratch).unwrap();
        check(&writer, &mut image, "removal");
    }
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    check(&writer, &mut image, "checkpoint");
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Names the replacement test puts in one folder: enough for its index to
/// split into blocks that deletions empty and later creations reuse.
const REPLACED_NAMES: usize = 200;

/// Replacing every file of a folder by name, as Proton does when it sets up a
/// Wine prefix, reuses index blocks that a deletion still in the pending batch
/// freed. Creation must accept them, as the kernel driver drains only when the
/// batch is crowded.
#[test]
fn replacing_files_reuses_index_blocks_freed_by_pending_deletions() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "replace-names");
    let root = (5_u64 << 48) | 5;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let names: Vec<String> = (0..REPLACED_NAMES).map(|i| format!("builtin_{i:04}.dll")).collect();
    let mut files = Vec::with_capacity(REPLACED_NAMES);
    for name in &names {
        files.push(writer.file_lifecycle(&mut image, root, name, None, &descriptor, 0, &mut scratch).unwrap());
        if writer.crowded() {
            writer.drain(&mut image, &mut scratch).unwrap();
        }
    }
    writer.drain(&mut image, &mut scratch).unwrap();

    for (name, file) in names.iter().zip(files.iter_mut()) {
        let removal = writer.remove_node(&mut image, root, name.as_str(), *file, true, &mut scratch).unwrap();
        assert_eq!(removal, ntfs_rs::file_lifecycle::Removal::Orphaned);
        writer.reclaim_orphan(&mut image, *file, &mut scratch).unwrap();
        *file = writer
            .file_lifecycle(&mut image, root, name, None, &descriptor, 0, &mut scratch)
            .unwrap_or_else(|e| panic!("recreating {name} after its deletion: {e:?}"));
        if writer.crowded() {
            writer.drain(&mut image, &mut scratch).unwrap();
        }
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Hard-link creation is not constrained by the free bytes in the base FILE
/// record.  Long names spill into multiple extension records, are described by
/// a checked resident $ATTRIBUTE_LIST, survive remount, and collapse back to
/// a base-only family when those links are removed.
#[test]
fn hard_links_spill_across_multiple_extension_records() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let root = (5u64 << 48) | 5;
    let (mut image, path, boot) = open_copy(&source, "hard-link-extensions");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
    let reference = writer.file_lifecycle(&mut image, root, "link-base", None, &sd, 0, &mut scratch).unwrap();

    let mut names = Vec::new();
    // Enough long names to fill several records of this volume's size.
    let count = LONG_NAMES * (record_of(boot) / LAYOUT_RECORD).min(2);
    for i in 0..count {
        let name = format!("hard-link-extension-{i:02}-{}", "x".repeat(180));
        writer.with_compatibility(true, |w| w.hard_link(&mut image, reference, root, &name, &mut scratch)).unwrap();
        names.push(name);
    }
    writer.drain(&mut image, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    let linked = node(&mut image, boot, reference);
    assert_eq!(usize::from(linked.links), count + 1);
    assert!(linked.has_attribute_list);
    assert!(
        filename_extension_records(&mut image, boot, reference) >= 2,
        "the long names must occupy multiple filename extension records"
    );

    writer.finish(&mut image, &mut scratch).unwrap();
    let mut writer = start(&mut image, boot, &mut scratch);
    assert_eq!(usize::from(node(&mut image, boot, reference).links), count + 1);
    assert!(filename_extension_records(&mut image, boot, reference) >= 2);

    for name in names {
        writer
            .with_compatibility(true, |w| w.remove_node(&mut image, root, &name, reference, false, &mut scratch))
            .unwrap();
    }
    writer.drain(&mut image, &mut scratch).unwrap();
    let collapsed = node(&mut image, boot, reference);
    assert_eq!(collapsed.links, 1);
    assert!(!collapsed.has_attribute_list, "empty filename extension records and their list must be reclaimed");
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Links the many-names test adds to one file: NTFS's customary limit,
/// far past what a transaction could hold as one whole record family.
const MANY_LINKS: usize = 1024;
/// Scratch for the family visitor of a file with that many names.
const FAMILY_VISIT_BYTES: usize = 1 << 20;

/// FILE_NAME attributes across a file's whole record family, read without
/// assembling it.
fn family_name_count(image: &mut Image, boot: BootSector, reference: u64) -> usize {
    use ntfs_rs::{mft::MftRecord, volume::Volume};
    let mut zero = vec![0u8; record_of(boot)];
    let mut raw = vec![0u8; record_of(boot)];
    let mut work = vec![0u8; FAMILY_VISIT_BYTES];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    volume.read_mft_zero(&mut zero).unwrap();
    let mft = MftRecord::parse(&mut zero, 512).unwrap();
    volume.read_mft_record(&mft, reference & 0x0000_ffff_ffff_ffff, &mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let mut names = 0;
    volume
        .visit_record_family(&mft, &record, &mut work, |_, a| {
            names += usize::from(a.kind == ntfs_rs::mft::ATTR_FILE_NAME);
            Ok(())
        })
        .unwrap();
    names
}

/// A link loads only the records it changes, so one file can gather
/// MANY_LINKS names, densely packed, and lose them all again.
#[test]
fn file_keeps_many_hard_links() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let root = (5u64 << 48) | 5;
    let (mut image, path, boot) = open_copy(&source, "many-hard-links");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
    let reference = writer.file_lifecycle(&mut image, root, "many-base", None, &sd, 0, &mut scratch).unwrap();
    let names: Vec<String> = (1..MANY_LINKS).map(|i| format!("many-link-{i:04}")).collect();
    for name in &names {
        writer.with_compatibility(true, |w| w.hard_link(&mut image, reference, root, name, &mut scratch)).unwrap();
        if writer.crowded() {
            writer.make_room(&mut image, &mut scratch).unwrap();
        }
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(usize::from(node(&mut image, boot, reference).links), MANY_LINKS);
    assert_eq!(family_name_count(&mut image, boot, reference), MANY_LINKS);
    // Names fill records instead of taking one each: about ten fit in 1 KiB.
    let records = filename_extension_records(&mut image, boot, reference);
    assert!(records * 8 <= MANY_LINKS * record_of(boot) / LAYOUT_RECORD, "{records} records hold the names");

    let mut writer = start(&mut image, boot, &mut scratch);
    for name in &names {
        writer
            .with_compatibility(true, |w| w.remove_node(&mut image, root, name, reference, false, &mut scratch))
            .unwrap();
        if writer.crowded() {
            writer.make_room(&mut image, &mut scratch).unwrap();
        }
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    let collapsed = node(&mut image, boot, reference);
    assert_eq!(collapsed.links, 1);
    assert!(!collapsed.has_attribute_list, "emptied extension records and their list must be reclaimed");
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Truncation edits the base unnamed stream while a resident attribute list
/// owns filename extension records.  This is a regression test for the VFS
/// setattr path: resizing must neither discard the list nor make extension
/// hard links stale.
#[test]
fn truncate_preserves_filename_extension_records() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let root = (5u64 << 48) | 5;
    let (mut image, path, boot) = open_copy(&source, "truncate-extensions");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
    let reference = writer.file_lifecycle(&mut image, root, "truncate-base", None, &sd, 0, &mut scratch).unwrap();

    let mut names = Vec::new();
    for i in 0..10 {
        let name = format!("truncate-extension-{i:02}-{}", "x".repeat(180));
        writer.with_compatibility(true, |w| w.hard_link(&mut image, reference, root, &name, &mut scratch)).unwrap();
        names.push(name);
    }
    writer.drain(&mut image, &mut scratch).unwrap();
    let before = node(&mut image, boot, reference);
    assert_eq!(before.links, 11);
    assert!(before.has_attribute_list, "long hard links must create an $ATTRIBUTE_LIST");
    assert!(before.names.len() < usize::from(before.links), "at least one $FILE_NAME must live in an extension record");

    let original = vec![0x5au8; 32 * 1024];
    writer.write(&mut image, reference, 0, &original, &mut scratch).unwrap();
    writer.resize(&mut image, reference, 5000, &mut scratch).unwrap();
    writer.resize(&mut image, reference, 12_000, &mut scratch).unwrap();
    writer.write(&mut image, reference, 9000, b"extension-tail", &mut scratch).unwrap();
    writer.resize(&mut image, reference, 10_000, &mut scratch).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();

    let after = node(&mut image, boot, reference);
    assert_eq!(after.links, 11);
    assert!(after.has_attribute_list);
    assert_eq!(after.data_size, 10_000);
    let data = read_resolved(&mut image, boot, reference);
    assert_eq!(data.len(), 10_000);
    assert_eq!(&data[..5000], &original[..5000]);
    assert!(data[5000..9000].iter().all(|byte| *byte == 0));
    assert_eq!(&data[9000..9014], b"extension-tail");
    assert!(data[9014..].iter().all(|byte| *byte == 0));

    writer.finish(&mut image, &mut scratch).unwrap();
    let mut writer = start(&mut image, boot, &mut scratch);
    let remounted = node(&mut image, boot, reference);
    assert_eq!((remounted.links, remounted.data_size), (11, 10_000));
    assert!(remounted.has_attribute_list);
    assert_eq!(read_resolved(&mut image, boot, reference), data);

    for name in names {
        writer
            .with_compatibility(true, |w| w.remove_node(&mut image, root, &name, reference, false, &mut scratch))
            .unwrap();
    }
    writer.file_lifecycle(&mut image, root, "truncate-base", Some(reference), &[], 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

fn ea_value(stream: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    ntfs_rs::ea::find(stream, name).unwrap().map(<[u8]>::to_vec)
}

fn failed_mount_orphan_read(source: &std::path::Path, reference: u64) {
    use ntfs_rs::{
        mft::{reference_number, ATTR_DATA},
        volume::{mft_space_bytes, Volume},
    };

    struct UnreadableRecord<'a> {
        image: &'a mut Image,
        address: u64,
    }
    impl ReadAt for UnreadableRecord<'_> {
        fn read_exact_at(&mut self, offset: u64, data: &mut [u8]) -> Result<()> {
            if (offset..offset + data.len() as u64).contains(&self.address) {
                return Err(Error::Io);
            }
            self.image.read_exact_at(offset, data)
        }
    }
    impl WriteIo for UnreadableRecord<'_> {
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
            self.image.write_at(offset, data)
        }

        fn flush(&mut self) -> Result<()> {
            self.image.flush()
        }
    }

    let (mut image, path, boot) = open_copy(source.to_str().unwrap(), "mount-orphan-read");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut table = vec![0; mft_space_bytes(record_of(boot))];
    let mut volume = Volume::new(&mut image, boot).unwrap();
    let mft = volume.load_mft(&mut table).unwrap();
    let data = mft.stream(ATTR_DATA, &[]).unwrap();
    let mut address = None;
    let logical = reference_number(reference) * u64::from(boot.record_bytes);
    ntfs_rs::write_plan::plan_nonresident_overwrite(data, boot, logical, 1, |span| {
        address = Some(span.physical_offset);
        Ok(())
    })
    .unwrap();

    let mut writer = Writer::BLANK;
    let admission = writer.prepare_mount(&mut image, boot, &mut scratch, |_| {}).unwrap();
    let mut unreadable = UnreadableRecord { image: &mut image, address: address.unwrap() };
    assert_eq!(writer.initialize_mount(&mut unreadable, admission, &mut scratch), Err(Error::Io));
    assert!(writer.failed());
    assert_eq!(writer.finish(&mut unreadable, &mut scratch), Err(Error::Io));
    let (mft, rest) = scratch.split_at_mut(record_of(boot));
    let info = Volume::new(&mut image, boot).unwrap().read_volume_info(mft, &mut rest[..record_of(boot)]).unwrap();
    assert!(info.is_dirty());
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// mknod(2) and O_TMPFILE at the engine level: special files are ordinary
/// records typed by $LXMOD (plus the WSL 8-byte $LXDEV for devices);
/// temporary files are nameless marked orphans that hard_link publishes,
/// reclaim_orphan frees on close, and reclaim_orphans frees after a crash.
#[test]
fn special_files_and_temporary_files() {
    use ntfs_rs::{
        file_lifecycle::{NodeKind, ORPHAN},
        unix_metadata::{device_bytes, DEVICE, MODE},
    };
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let root = (5u64 << 48) | 5;
    let (mut image, path, boot) = open_copy(&source, "special");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());

    // Special files, Linux view.
    let specials = [
        ("fifo", 0o010600u32, 0u32, 0u32),
        ("sock", 0o140755, 0, 0),
        ("null", 0o020666, 1, 3),
        ("disk", 0o060640, 259, 0x12345),
    ];
    let mut created = Vec::new();
    for (name, mode, major, minor) in specials {
        let reference = writer
            .with_compatibility(true, |w| {
                w.create_node(
                    &mut image,
                    root,
                    name,
                    NodeKind::Special(mode, major, minor),
                    &sd,
                    0,
                    Some(mode & 0o7777),
                    &[],
                    &mut scratch,
                )
            })
            .unwrap_or_else(|e| panic!("mknod {name}: {e:?}"));
        created.push((name, mode, major, minor, reference));
    }
    // A regular type is not a special node; the native view has no special files.
    for (linux, mode) in [(true, 0o100644u32), (true, 0o040755), (false, 0o010644)] {
        let result = writer.with_compatibility(linux, |w| {
            w.create_node(&mut image, root, "refused", NodeKind::Special(mode, 0, 0), &sd, 0, None, &[], &mut scratch)
        });
        assert_eq!(result, Err(Error::Unsupported), "mode {mode:o} linux {linux}");
    }
    writer.drain(&mut image, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    for &(name, mode, major, minor, reference) in &created {
        let n = node(&mut image, boot, reference);
        assert_eq!((n.flags, n.links, n.names.len()), (1, 1, 1), "{name}");
        assert_eq!(ea_value(&n.eas, MODE), Some(mode.to_le_bytes().to_vec()), "{name}");
        let device = ea_value(&n.eas, DEVICE);
        if matches!(mode & 0o170000, 0o020000 | 0o060000) {
            assert_eq!(device, Some(device_bytes(major, minor).to_vec()), "{name}");
            assert_eq!(ntfs_rs::unix_metadata::device_from(&device.unwrap()), Some((major, minor)));
        } else {
            assert_eq!(device, None, "{name}");
        }
        assert_eq!(ea_value(&n.eas, ORPHAN), None);
    }
    // chmod keeps the special type.
    let fifo = created[0].4;
    writer.set_unix_mode(&mut image, fifo, 0o640, &mut scratch).unwrap();
    // Hard links to special files, then removal of every name.
    writer.with_compatibility(true, |w| w.hard_link(&mut image, fifo, root, "fifo-2", &mut scratch)).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    let n = node(&mut image, boot, fifo);
    assert_eq!(ea_value(&n.eas, MODE), Some(0o010640u32.to_le_bytes().to_vec()));
    assert_eq!((n.links, n.names.len()), (2, 2));
    for &(name, _, _, _, reference) in &created {
        writer
            .with_compatibility(true, |w| w.remove_node(&mut image, root, name, reference, false, &mut scratch))
            .unwrap();
    }
    assert_eq!(node(&mut image, boot, fifo).links, 1);
    writer.with_compatibility(true, |w| w.remove_node(&mut image, root, "fifo-2", fifo, false, &mut scratch)).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    for &(name, _, _, _, reference) in &created {
        assert_eq!(node(&mut image, boot, reference).flags & 1, 0, "{name} freed");
    }

    // O_TMPFILE, then linkat(AT_EMPTY_PATH).
    let temporary = |writer: &mut Writer, image: &mut Image, scratch: &mut [u8]| {
        writer
            .with_compatibility(true, |w| {
                w.create_node(&mut *image, root, "", NodeKind::Temporary, &sd, 0, Some(0o600), &[], scratch)
            })
            .unwrap()
    };
    let published = temporary(&mut writer, &mut image, &mut scratch);
    let n = node(&mut image, boot, published);
    assert_eq!((n.flags, n.links, n.names.len()), (1, 0, 0));
    assert!(ea_value(&n.eas, ORPHAN).is_some());
    assert_eq!(ea_value(&n.eas, MODE), Some(0o100600u32.to_le_bytes().to_vec()));
    let data = vec![0x6b; 10_000];
    writer.write(&mut image, published, 0, &data, &mut scratch).unwrap();
    writer.with_compatibility(true, |w| w.hard_link(&mut image, published, root, "published", &mut scratch)).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    let n = node(&mut image, boot, published);
    assert_eq!((n.flags, n.links, n.names.len()), (1, 1, 1));
    assert_eq!(ea_value(&n.eas, ORPHAN), None);
    assert_eq!(ea_value(&n.eas, MODE), Some(0o100600u32.to_le_bytes().to_vec()));
    let name = &n.names[0];
    assert_eq!(u64::from_le_bytes(name[48..56].try_into().unwrap()), 10_000);
    assert!(u64::from_le_bytes(name[40..48].try_into().unwrap()) >= 10_000);
    assert_eq!(&name[..8], &root.to_le_bytes());
    // A published file is no longer an orphan and cannot be reclaimed as one.
    assert!(writer.reclaim_orphan(&mut image, published, &mut scratch).is_err());
    writer.finish(&mut image, &mut scratch).unwrap();
    let mut writer = start(&mut image, boot, &mut scratch);

    // Final close without a name frees the record and its clusters.
    let closed = temporary(&mut writer, &mut image, &mut scratch);
    writer.write(&mut image, closed, 0, &data, &mut scratch).unwrap();
    writer.reclaim_orphan(&mut image, closed, &mut scratch).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, closed).flags & 1, 0);

    // Crash while a temporary file is open: the next mount frees it.
    let lost = temporary(&mut writer, &mut image, &mut scratch);
    writer.write(&mut image, lost, 0, &data, &mut scratch).unwrap();
    // Unmount with the handle still open. After a power cut, log replay
    // (covered by the crash suites) yields this same state: a committed,
    // nameless record carrying the orphan mark.
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(ea_value(&node(&mut image, boot, lost).eas, ORPHAN).is_some());
    failed_mount_orphan_read(&path, lost);
    let mut writer = Writer::BLANK;
    let admission = writer.prepare_mount(&mut image, boot, &mut scratch, |_| {}).unwrap();
    writer.initialize_mount(&mut image, admission, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, lost).flags & 1, 0);
    assert_eq!(node(&mut image, boot, published).links, 1);
    // Leave one of each special type for offline checkers (SLATE_KEEP_IMAGE).
    for (name, mode, major, minor) in specials {
        writer
            .with_compatibility(true, |w| {
                w.create_node(
                    &mut image,
                    root,
                    name,
                    NodeKind::Special(mode, major, minor),
                    &sd,
                    0,
                    None,
                    &[],
                    &mut scratch,
                )
            })
            .unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn unsupported_geometry_reports_reason_without_io() {
    struct NoIo;
    impl ReadAt for NoIo {
        fn read_exact_at(&mut self, _: u64, _: &mut [u8]) -> Result<()> {
            panic!("unsupported geometry must be rejected before disk access")
        }
    }
    // Index blocks of another size than 4 KiB are the geometry still refused.
    let boot = BootSector {
        bytes_per_sector: 512,
        sectors_per_cluster: 8,
        cluster_bytes: 4096,
        total_sectors: 65536,
        mft_lcn: 4,
        mft_mirror_lcn: 8,
        record_bytes: 1024,
        index_block_bytes: 8192,
        serial_number: 1,
    };
    let mut reason = None;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let error = Writer::prepare_with_diagnostics(&mut NoIo, boot, &mut scratch, |message| reason = Some(message))
        .err()
        .unwrap();
    assert_eq!(error, Error::Unsupported);
    assert!(reason.unwrap().starts_with("unsupported write geometry"));
}

/// Imported mappings can touch more bitmap sectors than one transaction holds.
/// Keep the logical file small and scatter its allocation across the volume.
#[test]
#[ignore = "requires SLATE_LIFECYCLE_LARGE_SOURCE with a fresh 1 GiB volume"]
fn scattered_orphan_reclamation_exceeds_one_bitmap_transaction() {
    use ntfs_rs::{
        file_lifecycle::NodeKind,
        mft::{Attribute, MftRecord, ATTR_DATA},
        record_edit,
        replay::protect_mft_record,
        runlist::{DataRuns, Extent},
        volume::Volume,
    };

    fn physical(attr: Attribute<'_>, offset: u64) -> u64 {
        for run in DataRuns::new(attr.data_runs().unwrap(), 0) {
            let run = run.unwrap();
            let cluster = LAYOUT_CLUSTER;
            if offset >= run.vcn * cluster && offset < (run.vcn + run.len) * cluster {
                return run.lcn.unwrap() * cluster + offset - run.vcn * cluster;
            }
        }
        panic!("fixture offset outside its mapping");
    }

    let source = std::env::var("SLATE_LIFECYCLE_LARGE_SOURCE").unwrap();
    for list_storage in [false, true] {
        let (mut image, path, boot) = open_copy(&source, "scattered-orphan");
        assert_eq!(cluster_of(boot), LAYOUT_CLUSTER, "this layout is built by hand for 4 KiB clusters");
        assert!(boot.total_sectors * u64::from(boot.bytes_per_sector) >= 38 * 4096 * 4096);
        let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
        let mut writer = start(&mut image, boot, &mut scratch);
        let mut sd = [0; 20];
        sd[0] = 1;
        sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
        let reference = writer
            .with_compatibility(true, |writer| {
                writer.create_node(
                    &mut image,
                    (5u64 << 48) | 5,
                    "",
                    NodeKind::Temporary,
                    &sd,
                    0,
                    None,
                    &[],
                    &mut scratch,
                )
            })
            .unwrap();
        let extension = if list_storage {
            Some(
                writer
                    .with_compatibility(true, |writer| {
                        writer.create_node(
                            &mut image,
                            (5u64 << 48) | 5,
                            "",
                            NodeKind::Temporary,
                            &sd,
                            0,
                            None,
                            &[],
                            &mut scratch,
                        )
                    })
                    .unwrap(),
            )
        } else {
            None
        };
        writer.finish(&mut image, &mut scratch).unwrap();

        let mut data_runs: Vec<_> = (1..=20)
            .enumerate()
            .map(|(vcn, sector)| Extent { vcn: vcn as u64, len: 1, lcn: Some(sector * 4096 + 1024) })
            .collect();
        let mut list_runs: Vec<_> = if list_storage {
            (25..=37)
                .enumerate()
                .map(|(vcn, sector)| Extent { vcn: vcn as u64, len: 1, lcn: Some(sector * 4096 + 1024) })
                .collect()
        } else {
            Vec::new()
        };
        let mut zero = vec![0u8; record_of(boot)];
        let mut raw = vec![0u8; record_of(boot)];
        let mut bitmap_raw = vec![0u8; record_of(boot)];
        let mut extension_raw = vec![0u8; record_of(boot)];
        let (record_offset, extension_offset, bits) = {
            let mut volume = Volume::new(&mut image, boot).unwrap();
            volume.read_mft_zero(&mut zero).unwrap();
            let mft = MftRecord::parse(&mut zero, 512).unwrap();
            let data = mft.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
            let offset = physical(data, (reference & 0x0000_ffff_ffff_ffff) * record_of(boot) as u64);
            let extension_offset = extension.map(|reference| {
                volume.read_mft_record(&mft, reference & 0x0000_ffff_ffff_ffff, &mut extension_raw).unwrap();
                physical(data, (reference & 0x0000_ffff_ffff_ffff) * record_of(boot) as u64)
            });
            volume.read_mft_record(&mft, reference & 0x0000_ffff_ffff_ffff, &mut raw).unwrap();
            volume.read_mft_record(&mft, 6, &mut bitmap_raw).unwrap();
            let bitmap_record = MftRecord::parse(&mut bitmap_raw, 512).unwrap();
            let bitmap = bitmap_record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
            for run in data_runs.iter_mut().chain(&mut list_runs) {
                let sector = run.lcn.unwrap() / 4096;
                run.lcn = (sector * 4096..(sector + 1) * 4096).find(|&lcn| {
                    let mut byte = [0];
                    volume.read_attribute(bitmap, lcn / 8, &mut byte).unwrap();
                    byte[0] & (1 << (lcn % 8)) == 0
                });
                assert!(run.lcn.is_some(), "fixture needs a free cluster in each sector");
            }
            let bits: Vec<_> = data_runs
                .iter()
                .chain(&list_runs)
                .map(|run| {
                    let lcn = run.lcn.unwrap();
                    (physical(bitmap, lcn / 8), 1u8 << (lcn % 8))
                })
                .collect();
            (offset, extension_offset, bits)
        };
        MftRecord::parse(&mut raw, 512).unwrap();
        let at = record_edit::require(&raw, ATTR_DATA, &[]).unwrap();
        record_edit::remove(&mut raw, at).unwrap();
        let mut attr = [0; 1024];
        let n = record_edit::build_nonresident(ATTR_DATA, &[], &data_runs, 20 * 4096, 20 * 4096, 20 * 4096, &mut attr)
            .unwrap();
        record_edit::insert(&mut raw, &attr[..n]).unwrap();
        if list_storage {
            // A small list may reserve many scattered clusters. Assembly must
            // account for those freed bits before choosing a data tail.
            // Put the orphan marker in an allocated extension record, so
            // mount-time discovery must resolve the family before inspecting EAs.
            let at = record_edit::require(&raw, 0xe0, &[]).unwrap();
            record_edit::remove(&mut raw, at).unwrap();
            let ext = MftRecord::parse(&mut extension_raw, 512).unwrap();
            let offsets: Vec<_> =
                ext.attributes().map(|a| a.unwrap()).filter(|a| a.kind != 0xe0).map(|a| a.record_offset()).collect();
            for at in offsets.into_iter().rev() {
                record_edit::remove(&mut extension_raw, at).unwrap();
            }
            extension_raw[32..40].copy_from_slice(&reference.to_le_bytes());
            let record = MftRecord::from_decoded(&raw).unwrap();
            let ext = MftRecord::from_decoded(&extension_raw).unwrap();
            let mut list = [0; 4096];
            let mut len = 0;
            for (owner, entry) in
                record.attributes().map(|a| (reference, a)).chain(ext.attributes().map(|a| (extension.unwrap(), a)))
            {
                let entry = entry.unwrap();
                list[len..len + 4].copy_from_slice(&entry.kind.to_le_bytes());
                list[len + 4..len + 6].copy_from_slice(&32u16.to_le_bytes());
                list[len + 16..len + 24].copy_from_slice(&owner.to_le_bytes());
                list[len + 24..len + 26].copy_from_slice(&entry.id.to_le_bytes());
                len += 32;
            }
            image.write_at(list_runs[0].lcn.unwrap() * 4096, &list).unwrap();
            let n = record_edit::build_nonresident(0x20, &[], &list_runs, 13 * 4096, len as u64, len as u64, &mut attr)
                .unwrap();
            record_edit::insert(&mut raw, &attr[..n]).unwrap();
        }
        for &(offset, mask) in &bits {
            let mut byte = [0];
            image.read_exact_at(offset, &mut byte).unwrap();
            assert_eq!(byte[0] & mask, 0, "fixture allocation must be free");
            byte[0] |= mask;
            image.write_at(offset, &byte).unwrap();
        }
        protect_mft_record(&mut raw, 512).unwrap();
        image.write_at(record_offset, &raw).unwrap();
        if let Some(offset) = extension_offset {
            protect_mft_record(&mut extension_raw, 512).unwrap();
            image.write_at(offset, &extension_raw).unwrap();
        }
        image.flush().unwrap();
        let mut writer = start(&mut image, boot, &mut scratch);
        assert_eq!(
            writer
                .reclaim_orphans(&mut image, &mut scratch)
                .unwrap_or_else(|error| panic!("list_storage={list_storage}: {error:?}")),
            1,
            "list_storage={list_storage}"
        );
        writer.finish(&mut image, &mut scratch).unwrap();
        assert_eq!(node(&mut image, boot, reference).flags & 1, 0);
        if let Some(reference) = extension {
            assert_eq!(node(&mut image, boot, reference).flags & 1, 0);
        }
        {
            let mut volume = Volume::new(&mut image, boot).unwrap();
            volume.read_mft_zero(&mut zero).unwrap();
            let mft = MftRecord::parse(&mut zero, 512).unwrap();
            let bitmap = mft.local_attribute(0xb0, &[]).unwrap().unwrap();
            for reference in std::iter::once(reference).chain(extension) {
                let number = reference & 0x0000_ffff_ffff_ffff;
                let mut byte = [0];
                volume.read_attribute(bitmap, number / 8, &mut byte).unwrap();
                assert_eq!(
                    byte[0] & (1 << (number % 8)),
                    0,
                    "base and extension records must be released in the MFT bitmap"
                );
            }
        }
        for &(offset, mask) in &bits {
            let mut byte = [0];
            image.read_exact_at(offset, &mut byte).unwrap();
            assert_eq!(byte[0] & mask, 0, "orphan allocation must be released");
        }
        drop(image);
        std::fs::remove_file(path).unwrap();
    }
}

// Locate the flags through checked MFT mapping; never assume a contiguous $MFT.
// Only test-owned copies are edited, with matching protected main/mirror records.
fn set_volume_state(image: &mut Image, boot: BootSector, flags: u16, version: (u8, u8)) {
    use ntfs_rs::{
        mft::{MftRecord, ATTR_DATA},
        replay::protect_mft_record,
        volume::Volume,
        volume_info::ATTR_VOLUME_INFORMATION,
        write_plan::plan_nonresident_overwrite,
    };
    let mut zero = vec![0u8; record_of(boot)];
    let mut raw = vec![0u8; record_of(boot)];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    volume.read_mft_zero(&mut zero).unwrap();
    let mft = MftRecord::parse(&mut zero, 512).unwrap();
    volume.read_mft_record(&mft, 3, &mut raw).unwrap();
    let data = mft.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
    let mut physical = None;
    let record = record_of(boot) as u64;
    plan_nonresident_overwrite(data, boot, VOLUME_RECORD * record, record, |span| {
        assert_eq!(span.length, record);
        assert!(physical.replace(span.physical_offset).is_none());
        Ok(())
    })
    .unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let attr = record.local_attribute(ATTR_VOLUME_INFORMATION, &[]).unwrap().unwrap();
    let at = attr.record_offset() + attr.resident_value_offset().unwrap() + 8;
    raw[at] = version.0;
    raw[at + 1] = version.1;
    raw[at + 2..at + 4].copy_from_slice(&flags.to_le_bytes());
    protect_mft_record(&mut raw, 512).unwrap();
    image.write_at(physical.unwrap(), &raw).unwrap();
    image.write_at(boot.mft_mirror_lcn * cluster_of(boot) + VOLUME_RECORD * record_of(boot) as u64, &raw).unwrap();
    image.flush().unwrap();
}

/// Read the primary flags and check the mirrored copy independently.
fn volume_flags(image: &mut Image, boot: BootSector) -> u16 {
    use ntfs_rs::{mft::MftRecord, volume::Volume, volume_info::VolumeInfo};
    let mut zero = vec![0u8; record_of(boot)];
    let mut raw = vec![0u8; record_of(boot)];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    let flags = volume.read_volume_info(&mut zero, &mut raw).unwrap().flags;
    image
        .read_exact_at(boot.mft_mirror_lcn * cluster_of(boot) + VOLUME_RECORD * record_of(boot) as u64, &mut raw)
        .unwrap();
    let mirror = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
    assert_eq!(VolumeInfo::from_record(&mirror).unwrap().flags, flags);
    flags
}

#[test]
fn offline_check_request_survives_parking_and_clean_shutdown() {
    use ntfs_rs::volume_info::{VOLUME_FULL_CHECK_REQUIRED, VOLUME_IS_DIRTY};
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "offline-check-request");
    let original_flags = volume_flags(&mut image, boot);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.require_offline_check(&mut image, boot.serial_number, &mut scratch).unwrap();
    let flags = original_flags | VOLUME_IS_DIRTY | VOLUME_FULL_CHECK_REQUIRED;
    assert_eq!(volume_flags(&mut image, boot), flags);
    let before = (image.writes, image.flushes);
    writer.require_offline_check(&mut image, boot.serial_number, &mut scratch).unwrap();
    assert_eq!((image.writes, image.flushes), before);
    writer.park(&mut image, &mut scratch).unwrap();
    assert!(writer.parked());
    let before = (image.writes, image.flushes);
    assert!(writer.require_offline_check(&mut image, boot.serial_number ^ 1, &mut scratch).is_err());
    assert_eq!((image.writes, image.flushes), before);
    assert!(!writer.require_offline_check(&mut image, boot.serial_number, &mut scratch).unwrap());
    assert_eq!((image.writes, image.flushes), before);
    assert!(!writer.resume_mount(&mut image, &mut scratch).unwrap());
    assert_eq!((image.writes, image.flushes), before);
    assert!(writer.parked());
    assert_eq!(volume_flags(&mut image, boot), flags);
    writer.resume(&mut image, &mut scratch).unwrap();
    writer.set_volume_label(&mut image, &"pending check".encode_utf16().collect::<Vec<_>>(), &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(volume_flags(&mut image, boot), flags);
    assert!(Writer::prepare(&mut image, boot, &mut scratch).is_err());
    drop(image);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn protected_remount_reuses_only_the_unchanged_clean_checkpoint() {
    use ntfs_rs::volume_info::SUPPORTED_NTFS_VERSION;

    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "protected-remount");
    let original = volume_flags(&mut image, boot);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.park(&mut image, &mut scratch).unwrap();
    assert_eq!(volume_flags(&mut image, boot), original);
    assert!(writer.resume_mount(&mut image, &mut scratch).unwrap());
    assert_eq!(volume_flags(&mut image, boot), original | VOLUME_IS_DIRTY);
    writer.park(&mut image, &mut scratch).unwrap();

    set_volume_state(&mut image, boot, original ^ VOLUME_NO_SHORT_NAMES, SUPPORTED_NTFS_VERSION);
    let before = (image.writes, image.flushes);
    assert!(!writer.resume_mount(&mut image, &mut scratch).unwrap());
    assert_eq!((image.writes, image.flushes), before);
    assert!(writer.parked());
    set_volume_state(&mut image, boot, original, SUPPORTED_NTFS_VERSION);

    // A second session advances the checkpoint with the same flags.
    let mut other = start(&mut image, boot, &mut scratch);
    other.finish(&mut image, &mut scratch).unwrap();
    let before = (image.writes, image.flushes);
    assert!(!writer.resume_mount(&mut image, &mut scratch).unwrap());
    assert_eq!((image.writes, image.flushes), before);
    assert!(!writer.failed());
    assert_eq!(volume_flags(&mut image, boot), original);
    drop(image);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn offline_check_request_failure_poisoning_preserves_dirty_shutdown() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let mut checked = 0;
    for fail_flush in [false, true] {
        let mut limit = 0;
        let mut point = 0;
        loop {
            let (mut image, path, boot) = open_copy(&source, "offline-check-failure");
            let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
            let mut writer = start(&mut image, boot, &mut scratch);
            let before = if fail_flush { image.flushes } else { image.writes };
            if point != 0 {
                if fail_flush {
                    image.fail_flush = Some(before + point);
                } else {
                    image.fail_write = Some(before + point);
                }
            }
            let result = writer.require_offline_check(&mut image, boot.serial_number, &mut scratch);
            if point == 0 {
                result.unwrap();
                limit = (if fail_flush { image.flushes } else { image.writes }) - before;
            } else {
                assert!(result.is_err());
                assert!(writer.failed());
                let writes = image.writes;
                assert!(writer.finish(&mut image, &mut scratch).is_err());
                assert_eq!(image.writes, writes);
                checked += 1;
            }
            drop(image);
            std::fs::remove_file(path).unwrap();
            point += 1;
            if point > limit {
                break;
            }
        }
    }
    assert!(checked > 0);
    println!("offline_check_request_failed_boundaries={checked}");
}

#[test]
fn persistent_settings_survive_writes_and_clean_shutdown() {
    for flags in [
        volume_info::VOLUME_UPGRADE_ON_MOUNT,
        VOLUME_NO_SHORT_NAMES,
        volume_info::VOLUME_TXF_DISABLED,
        volume_info::VOLUME_SCRUB_DISABLED,
        volume_info::VOLUME_NO_CORRUPTION_LOG,
        volume_info::VOLUME_HEAT_DISABLED,
        volume_info::VOLUME_MODIFIED_BY_CHECK,
        volume_info::WRITABLE_VOLUME_FLAGS,
    ] {
        persistent_flags_survive(flags);
    }
}

/// Exercise dirty and clean transitions with Windows settings in both volume records.
fn persistent_flags_survive(flags: u16) {
    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "persistent-flags");
    set_volume_state(&mut image, boot, flags, (3, 1));
    let before = image.writes;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
    assert_eq!(image.writes, before, "admission must not write");
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    assert_eq!(volume_flags(&mut image, boot), flags | VOLUME_IS_DIRTY);
    let mut sd = [0; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let root = (5_u64 << 48) | 5;
    let reference = writer.file_lifecycle(&mut image, root, "flag-test.bin", None, &sd, 0, &mut scratch).unwrap();
    writer.write(&mut image, reference, 0, b"persistent setting", &mut scratch).unwrap();
    writer.file_lifecycle(&mut image, root, "flag-test.bin", Some(reference), &[], 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(volume_flags(&mut image, boot), flags);
    Writer::prepare(&mut image, boot, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn dirty_repair_unknown_flags_and_unsupported_versions_still_block_admission() {
    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "rejected-flags");
    let mut states: Vec<_> = volume_info::VOLUME_FLAG_NAMES
        .iter()
        .filter(|(flag, _)| flag & volume_info::WRITABLE_VOLUME_FLAGS == 0)
        .map(|(flag, _)| (flag | VOLUME_NO_SHORT_NAMES, (3, 1)))
        .collect();
    states.extend([(volume_info::VOLUME_UPGRADE_ON_MOUNT, (3, 0)), (VOLUME_NO_SHORT_NAMES, (4, 1))]);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    for (flags, version) in states {
        set_volume_state(&mut image, boot, flags, version);
        let before = image.writes;
        let mut reason = None;
        let error = Writer::prepare_with_diagnostics(&mut image, boot, &mut scratch, |message| reason = Some(message))
            .err()
            .unwrap();
        assert_eq!(error, Error::Unsupported);
        let expected = match (flags, version) {
            (_, (3, 0) | (4, 1)) => "unsupported NTFS version:",
            (word, _) if word & volume_info::MOUNT_REPAIR_FLAGS != 0 => "full offline repair required:",
            (word, _) if word & VOLUME_IS_DIRTY != 0 => "volume is dirty:",
            (word, _) if word & (volume_info::CHECK_REQUEST_FLAGS | volume_info::WORK_REQUEST_FLAGS) != 0 => {
                "pending volume work:"
            }
            _ => "unsupported volume flags:",
        };
        assert!(reason.unwrap().starts_with(expected));
        assert_eq!(image.writes, before, "rejected admission must not write");
        assert_eq!(volume_flags(&mut image, boot), flags);
    }
    drop(image);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn standalone_names_preserve_native_case_policy() {
    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "native-standalone");
    let flags = volume_flags(&mut image, boot) | VOLUME_NO_SHORT_NAMES;
    set_volume_state(&mut image, boot, flags, (3, 1));
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let root = (5_u64 << 48) | 5;
    let reference = writer.file_lifecycle(&mut image, root, "native-name.txt", None, &sd, 0, &mut scratch).unwrap();
    writer.hard_link(&mut image, reference, root, "native-link.txt", &mut scratch).unwrap();
    writer.move_entry(&mut image, root, reference, "NATIVE-NAME.TXT", root, "renamed-name.txt", &mut scratch).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    let renamed = node(&mut image, boot, reference);
    assert_eq!(renamed.links, 2);
    assert_eq!(renamed.names.len(), 2);
    assert!(renamed.names.iter().all(|name| name[65] == 0));
    writer.remove_node(&mut image, root, "NATIVE-LINK.TXT", reference, false, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, reference).links, 1);
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// A user-owned mixed-case 8.3 name reserves its spelling even in the Linux view.
#[test]
fn dos_aliases_follow_volume_policy_and_directory_collisions() {
    use ntfs_rs::{filename, namespace_writer::RenameTarget};

    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    for disabled in [false, true] {
        let (mut image, path, boot) = open_copy(&source, "dos-collisions");
        let flags = volume_flags(&mut image, boot) & !VOLUME_NO_SHORT_NAMES;
        set_volume_state(&mut image, boot, if disabled { flags | VOLUME_NO_SHORT_NAMES } else { flags }, (3, 1));
        let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
        let mut writer = Writer::prepare(&mut image, boot, &mut scratch).unwrap();
        writer.set_linux_compatibility(true).unwrap();
        writer.initialize(&mut image, &mut scratch).unwrap();
        let root = (5u64 << 48) | 5;
        let occupied = "collis~1.txt";
        let long = "collision filename.txt";
        let other = "other long filename.txt";
        let create = |w: &mut Writer, im: &mut Image, n: &str, scratch: &mut [u8]| {
            w.file_lifecycle(im, root, n, None, &NULL_DACL, 0, scratch).unwrap()
        };
        create(&mut writer, &mut image, occupied, &mut scratch);
        let first = create(&mut writer, &mut image, long, &mut scratch);
        let second = create(&mut writer, &mut image, other, &mut scratch);
        writer.rename_ex(&mut image, root, first, long, root, other, RenameTarget::Exchange(second), &mut scratch).unwrap();
        let mut aliases = vec![(first, "OTHERL~1.TXT"), (second, "COLLIS~2.TXT")];
        for (name, alias) in [
            ("collision family name 2.txt", "COLLIS~3.TXT"),
            ("collision family name 3.txt", "COLLIS~4.TXT"),
            ("collision family name 4.txt", "CO960E~1.TXT"),
            ("猫猫.猫", "1BCE~1"),
        ] {
            aliases.push((create(&mut writer, &mut image, name, &mut scratch), alias));
        }
        writer.finish(&mut image, &mut scratch).unwrap();
        for (reference, expected) in aliases {
            let stored = node(&mut image, boot, reference);
            let aliases: Vec<_> = stored.names.iter().filter(|v| v[filename::NAMESPACE_OFFSET] == filename::DOS)
                .map(|v| ntfs_rs::bytes::units(&v[filename::HEADER_BYTES..]).collect::<Vec<_>>()).collect();
            if disabled {
                assert!(aliases.is_empty());
                assert_eq!(stored.links, 1);
            } else {
                assert_eq!(aliases, [expected.encode_utf16().collect::<Vec<_>>()]);
                assert_eq!(stored.links, 2);
            }
        }
        drop(image);
        std::fs::remove_file(path).unwrap();
    }
}

/// The native view stores Win32-forbidden punctuation escaped, so a program
/// that needs such a name works on an ordinary mount; rules escaping cannot
/// satisfy still refuse the name.
#[test]
fn native_view_escapes_forbidden_punctuation() {
    use ntfs_rs::linux_names::RESERVED_ESCAPE;
    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "native-escape");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let root = (5_u64 << 48) | 5;
    let reference = writer.file_lifecycle(&mut image, root, "c:", None, &sd, 0, &mut scratch).unwrap();
    for refused in ["trailing.", "trailing ", "NUL.txt"] {
        let result = writer.file_lifecycle(&mut image, root, refused, None, &sd, 0, &mut scratch);
        assert_eq!(result, Err(Error::Unsupported), "{refused:?}");
    }
    writer.drain(&mut image, &mut scratch).unwrap();
    let stored = node(&mut image, boot, reference);
    let expected: Vec<u8> =
        [u16::from(b'c'), u16::from(b':') | RESERVED_ESCAPE].iter().flat_map(|u| u.to_le_bytes()).collect();
    assert!(stored.names.iter().any(|name| name[ntfs_rs::filename::HEADER_BYTES..] == expected[..]));
    writer.move_entry(&mut image, root, reference, "c:", root, "d?", &mut scratch).unwrap();
    writer.remove_node(&mut image, root, "d?", reference, false, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

// Native Windows fixtures retain compression and DOS aliases that Slate's
// formatter does not generate. Run explicitly with the VM-produced volume.
#[test]
#[ignore = "requires SLATE_WINDOWS_DELETE_SOURCE with the native Windows fixture"]
fn windows_compressed_delete_and_short_name_move() {
    use ntfs_rs::{file_lifecycle::Removal, mft::MftRecord, volume::Volume};

    fn child(image: &mut Image, boot: BootSector, parent: u64, name: &str) -> u64 {
        let mut volume = Volume::new(&mut *image, boot).unwrap();
        let mut zero = vec![0u8; record_of(boot)];
        let mut raw = vec![0u8; record_of(boot)];
        let mut work = vec![0; METADATA_SCRATCH_BYTES];
        volume.read_mft_zero(&mut zero).unwrap();
        let mft = MftRecord::parse(&mut zero, 512).unwrap();
        volume.read_mft_record(&mft, parent & 0x0000_ffff_ffff_ffff, &mut raw).unwrap();
        let dir = MftRecord::parse(&mut raw, 512).unwrap();
        let mut found = None;
        volume
            .visit_directory(&dir, &mut work, |entry| {
                if entry.name.code_units().eq(name.encode_utf16()) {
                    found = Some(entry.file_reference);
                }
                Ok(())
            })
            .unwrap();
        found.unwrap_or_else(|| panic!("missing {name}"))
    }

    let source = std::env::var("SLATE_WINDOWS_DELETE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "windows-delete");
    let root = (5_u64 << 48) | 5;
    let destination = child(&mut image, boot, root, "destination");
    let ordinary = child(&mut image, boot, root, "ordinary long filename.txt");
    assert_eq!(node(&mut image, boot, ordinary).names.len(), 2);
    let compressed = child(&mut image, boot, root, "compressed long filename.txt");
    let (compressed_records, compressed_clusters) = hard_links::owned_storage(&mut image, boot, compressed);
    assert!(!compressed_clusters.is_empty(), "native compressed fixture must own storage");
    {
        let mut zero = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
        let mut raw = vec![0; record_of(boot)];
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut zero).unwrap();
        volume.read_mft_record(&mft, ntfs_rs::mft::reference_number(compressed), &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        let data = record.local_attribute(ntfs_rs::mft::ATTR_DATA, &[]).unwrap().unwrap();
        assert_ne!(data.flags().unwrap() & ntfs_rs::mft::attribute_layout::COMPRESSED, 0);
    }
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let parent_sd = {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mut zero = vec![0u8; record_of(boot)];
        let mut raw = vec![0u8; record_of(boot)];
        let mut secure = vec![0u8; record_of(boot)];
        let mut index = vec![0; METADATA_SCRATCH_BYTES];
        let mut result = vec![0; 0x20014];
        volume.read_mft_zero(&mut zero).unwrap();
        let mft = MftRecord::parse(&mut zero, 512).unwrap();
        volume.read_mft_record(&mft, 5, &mut raw).unwrap();
        let root_record = MftRecord::parse(&mut raw, 512).unwrap();
        ntfs_rs::security_store::read_descriptor(&mut volume, &mft, &root_record, &mut secure, &mut index, &mut result)
            .unwrap()
            .raw()
            .to_vec()
    };
    let owner = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
    let group = [1, 2, 0, 0, 0, 0, 0, 22, 2, 0, 0, 0, 232, 3, 0, 0];
    let mut descriptor = [0; 512];
    let n = ntfs_rs::security_create::descriptor(&parent_sd, &owner, &group, 0o40777, true, &mut descriptor)
        .expect("inherit native directory descriptor");
    let sd = &descriptor[..n];
    let mut file_sd = [0; 512];
    let file_n =
        ntfs_rs::security_create::descriptor(&parent_sd, &owner, &group, 0o100666, false, &mut file_sd).unwrap();
    let created = writer
        .create_node(
            &mut image,
            root,
            "trash-me.txt",
            ntfs_rs::file_lifecycle::NodeKind::File,
            &file_sd[..file_n],
            0,
            None,
            &[],
            &mut scratch,
        )
        .unwrap();
    writer.write(&mut image, created, 0, b"trash content", &mut scratch).unwrap();
    let trash = writer
        .create_node(
            &mut image,
            root,
            ".Trash-1000",
            ntfs_rs::file_lifecycle::NodeKind::Directory,
            &sd,
            0,
            None,
            &[],
            &mut scratch,
        )
        .expect("create native Trash directory");
    let trash_names = node(&mut image, boot, trash).names;
    assert!(trash_names.iter().any(|name| name[ntfs_rs::filename::NAMESPACE_OFFSET] == ntfs_rs::filename::DOS));
    writer
        .move_entry(&mut image, root, ordinary, "ordinary long filename.txt", destination, "moved.txt", &mut scratch)
        .unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, ordinary).names.len(), 1);
    assert_eq!(node(&mut image, boot, ordinary).names[0][ntfs_rs::filename::NAMESPACE_OFFSET], ntfs_rs::filename::WIN32_AND_DOS);
    assert_eq!(node(&mut image, boot, ordinary).links, 1);
    writer.remove_node(&mut image, destination, "moved.txt", ordinary, false, &mut scratch).unwrap();
    writer
        .move_entry(
            &mut image,
            root,
            compressed,
            "compressed long filename.txt",
            destination,
            "moved compressed.txt",
            &mut scratch,
        )
        .unwrap();
    assert_eq!(
        writer.remove_node(&mut image, destination, "moved compressed.txt", compressed, true, &mut scratch).unwrap(),
        Removal::Orphaned
    );
    writer.drain(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, compressed).links, 0);
    writer.reclaim_orphan(&mut image, compressed, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, compressed).flags & 1, 0);
    let mft_bits = hard_links::bitmap(&mut image, boot, ntfs_rs::mft::system_record::MFT, ntfs_rs::mft::ATTR_BITMAP);
    let cluster_bits =
        hard_links::bitmap(&mut image, boot, ntfs_rs::mft::system_record::BITMAP, ntfs_rs::mft::ATTR_DATA);
    for record in compressed_records {
        assert!(!hard_links::allocated(&mft_bits, record), "compressed MFT record {record} leaked");
    }
    for cluster in compressed_clusters {
        assert!(!hard_links::allocated(&cluster_bits, cluster), "compressed cluster {cluster} leaked");
    }
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

/// Make one bitmap-free slot look like a never-used Windows MFT record.
fn zero_free_record(image: &mut Image, boot: BootSector) -> u64 {
    use ntfs_rs::{
        mft::{MftRecord, ATTR_BITMAP, ATTR_DATA},
        volume::Volume,
    };
    // Some formatters initialize only the reserved records. Establish the
    // test's free-slot prerequisite before replacing a tombstone with zeros.
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(image, boot, &mut scratch);
    writer.ensure_free_records(image, 1, &mut scratch).unwrap();
    writer.finish(image, &mut scratch).unwrap();
    let (number, physical) = {
        let mut volume = Volume::new(&mut *image, boot).unwrap();
        let mut zero = vec![0u8; record_of(boot)];
        volume.read_mft_zero(&mut zero).unwrap();
        let mft = MftRecord::parse(&mut zero, 512).unwrap();
        let data = mft.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
        let bitmap = mft.local_attribute(ATTR_BITMAP, &[]).unwrap().unwrap();
        let mut found = None;
        for number in 24..data.initialized_size().unwrap() / record_of(boot) as u64 {
            let mut bit = [0];
            volume.read_attribute(bitmap, number / 8, &mut bit).unwrap();
            if bit[0] & (1 << (number % 8)) == 0 {
                found = Some(number);
                break;
            }
        }
        let number = found.expect("fresh fixture has a free MFT slot");
        (number, ntfs_rs::tx::map_one(data, boot, number * record_of(boot) as u64, record_of(boot) as u64).unwrap())
    };
    image.write_at(physical, &vec![0; record_of(boot)]).unwrap();
    image.flush().unwrap();
    number
}

#[test]
fn zero_free_mft_slots_are_durable_before_allocation() {
    use ntfs_rs::mft::{system_record, ATTR_BITMAP};
    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    for fail_flush in [false, true] {
        let (mut image, path, boot) =
            open_copy(&source, if fail_flush { "zero-slot-flush" } else { "zero-slot-create" });
        let original_flags = volume_flags(&mut image, boot);
        assert_eq!(original_flags & VOLUME_IS_DIRTY, 0);
        let number = zero_free_record(&mut image, boot);
        let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
        let mut writer = start(&mut image, boot, &mut scratch);
        let before = image.flushes;
        if fail_flush {
            image.fail_flush = Some(before + 1);
        }
        let root = (5_u64 << 48) | 5;
        let result = writer.create_node(
            &mut image,
            root,
            ".Trash-1000",
            ntfs_rs::file_lifecycle::NodeKind::Directory,
            &NULL_DACL,
            0,
            None,
            &[],
            &mut scratch,
        );
        if fail_flush {
            assert_eq!(result, Err(Error::Io));
            assert_eq!(writer.finish(&mut image, &mut scratch), Err(Error::Io));
            assert_eq!(volume_flags(&mut image, boot), original_flags | VOLUME_IS_DIRTY);
            assert_eq!(node(&mut image, boot, number).flags & 1, 0);
        } else {
            let reference = result.unwrap();
            assert_eq!(reference, (1_u64 << 48) | number);
            assert!(image.flushes > before, "blank-slot undo image must be durable");
            writer.finish(&mut image, &mut scratch).unwrap();
            assert_eq!(node(&mut image, boot, reference).flags, 3);
            assert_eq!(volume_flags(&mut image, boot), original_flags);
        }
        let bitmap = hard_links::bitmap(&mut image, boot, system_record::MFT, ATTR_BITMAP);
        assert_eq!(hard_links::allocated(&bitmap, number), !fail_flush);
        drop(image);
        std::fs::remove_file(path).unwrap();
    }
}

/// Imported DATA families can exceed the writer's edited-record cache. Moving
/// a name must preserve those physical segments, and deletion must retire them
/// through bounded transactions without leaving allocated extension records.
#[test]
fn namespace_edits_and_cleanup_stream_large_data_families() {
    use ntfs_rs::{
        file_lifecycle::{NodeKind, Removal},
        mft::{MftRecord, ATTR_DATA},
        record_edit as edit,
        replay::protect_mft_record,
        runlist::{DataRuns, Extent},
        volume::Volume,
    };

    fn physical(attribute: ntfs_rs::mft::Attribute<'_>, offset: u64) -> u64 {
        for run in DataRuns::new(attribute.data_runs().unwrap(), attribute.first_vcn().unwrap()) {
            let run = run.unwrap();
            let cluster = LAYOUT_CLUSTER;
            if offset >= run.vcn * cluster && offset < (run.vcn + run.len) * cluster {
                return run.lcn.unwrap() * cluster + offset - run.vcn * cluster;
            }
        }
        panic!("fixture offset is outside its allocation");
    }

    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    let root = (5_u64 << 48) | 5;
    use ntfs_rs::mft::attribute_layout as af;
    const ORDINARY_SEGMENTS: usize = 21;
    const SPLIT_UNIT_SEGMENTS: usize = 24;
    const EXPORTED_SEGMENT_CLUSTERS: u64 = 2;
    for (unit, shared_record, compressed) in [
        (1_u64, false, false),
        (af::COMPRESSION_UNIT_CLUSTERS, false, true),
        (1, true, false),
        (8, false, true),
        (EXPORTED_SEGMENT_CLUSTERS, false, true),
        (1, false, true),
    ] {
        eprintln!("family_profile segment_clusters={unit} compressed={compressed} shared_record={shared_record}");
        let (mut image, path, boot) =
            open_copy(&source, &format!("streaming-family-{unit}-{shared_record}-{compressed}"));
        if cluster_of(boot) != LAYOUT_CLUSTER || record_of(boot) != LAYOUT_RECORD {
            // This layout is built by hand for the default geometry.
            std::fs::remove_file(path).unwrap();
            return;
        }
        let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
        let mut writer = start(&mut image, boot, &mut scratch);
        let mut descriptor = [0; 20];
        descriptor[0] = 1;
        descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
        let reference =
            writer.file_lifecycle(&mut image, root, "streaming-source", None, &descriptor, 0, &mut scratch).unwrap();
        let data_segments = if compressed && unit == 1 {
            af::COMPRESSION_UNIT_CLUSTERS as usize * 2
        } else if compressed && unit < af::COMPRESSION_UNIT_CLUSTERS {
            SPLIT_UNIT_SEGMENTS
        } else {
            ORDINARY_SEGMENTS
        };
        let segments = data_segments as u64 + u64::from(shared_record);
        let length = segments * unit * 4096;
        let payload = vec![0x5a; length as usize];
        writer.resize(&mut image, reference, length, &mut scratch).unwrap();
        for (index, bytes) in payload.chunks(64 * 1024).enumerate() {
            writer.write(&mut image, reference, (index * 64 * 1024) as u64, bytes, &mut scratch).unwrap();
        }
        let extensions: Vec<_> = (0..data_segments - 1)
            .map(|_| {
                writer
                    .with_compatibility(true, |writer| {
                        writer.create_node(
                            &mut image,
                            root,
                            "",
                            NodeKind::Temporary,
                            &descriptor,
                            0,
                            None,
                            &[],
                            &mut scratch,
                        )
                    })
                    .unwrap()
            })
            .collect();
        writer.finish(&mut image, &mut scratch).unwrap();

        let mut zero = vec![0u8; record_of(boot)];
        let mut base = vec![0u8; record_of(boot)];
        let mut bitmap_raw = vec![0u8; record_of(boot)];
        let mut physical_records = Vec::new();
        let mut data_clusters = Vec::new();
        let (base_offset, list_lcn, list_bit, list_mask) = {
            let mut volume = Volume::new(&mut image, boot).unwrap();
            volume.read_mft_zero(&mut zero).unwrap();
            let mft = MftRecord::parse(&mut zero, 512).unwrap();
            let mft_data = mft.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
            volume.read_mft_record(&mft, reference & 0x0000_ffff_ffff_ffff, &mut base).unwrap();
            let record = MftRecord::parse(&mut base, 512).unwrap();
            let data = record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
            for run in DataRuns::new(data.data_runs().unwrap(), 0) {
                let run = run.unwrap();
                data_clusters.extend(run.lcn.unwrap()..run.lcn.unwrap() + run.len);
            }
            for extension in &extensions {
                physical_records.push(physical(mft_data, (extension & 0x0000_ffff_ffff_ffff) * record_of(boot) as u64));
            }
            volume.read_mft_record(&mft, 6, &mut bitmap_raw).unwrap();
            let bitmap_record = MftRecord::parse(&mut bitmap_raw, 512).unwrap();
            let bitmap = bitmap_record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
            let mut bits = vec![0; bitmap.data_size().unwrap() as usize];
            volume.read_attribute(bitmap, 0, &mut bits).unwrap();
            let list_lcn = (1..boot.total_sectors / 8)
                .find(|&cluster| bits[cluster as usize / 8] & (1 << (cluster % 8)) == 0)
                .unwrap();
            (
                physical(mft_data, (reference & 0x0000_ffff_ffff_ffff) * record_of(boot) as u64),
                list_lcn,
                physical(bitmap, list_lcn / 8),
                1_u8 << (list_lcn % 8),
            )
        };
        assert_eq!(data_clusters.len(), (segments * unit) as usize);
        let at = edit::require(&base, ATTR_DATA, &[]).unwrap();
        edit::remove(&mut base, at).unwrap();
        let mut attribute = [0; 1024];
        let mut listed = Vec::new();
        let mut originals = Vec::new();
        for segment in 0..data_segments {
            let owner = if segment == 0 { reference } else { extensions[segment - 1] };
            let mut raw = if segment == 0 {
                base.clone()
            } else {
                let mut raw = vec![0u8; record_of(boot)];
                edit::format_empty(&mut raw, owner & 0x0000_ffff_ffff_ffff).unwrap();
                edit::p16(&mut raw, 16, (owner >> 48) as u16).unwrap();
                edit::p16(&mut raw, 22, 1).unwrap();
                edit::p64(&mut raw, 32, reference).unwrap();
                raw
            };
            let first = segment as u64 * unit;
            let runs: Vec<_> = (0..unit)
                .map(|n| Extent { vcn: first + n, len: 1, lcn: Some(data_clusters[(first + n) as usize]) })
                .collect();
            let n = edit::build_nonresident_at(ATTR_DATA, &[], &runs, first, length, length, length, &mut attribute)
                .unwrap();
            if compressed {
                edit::p16(&mut attribute, af::FLAGS_OFFSET, af::COMPRESSED).unwrap();
                edit::p16(&mut attribute, af::COMPRESSION_UNIT_OFFSET, af::COMPRESSION_UNIT_SHIFT).unwrap();
                edit::p64(&mut attribute, af::COMPRESSED_SIZE_OFFSET, length).unwrap();
            }
            edit::insert(&mut raw, &attribute[..n]).unwrap();
            for entry in MftRecord::from_decoded(&raw).unwrap().attributes() {
                let entry = entry.unwrap();
                listed.push((
                    entry.kind,
                    entry.name_utf16le().unwrap().to_vec(),
                    if entry.nonresident { entry.first_vcn().unwrap() } else { 0 },
                    owner,
                    entry.id,
                ));
            }
            if segment == 0 {
                base = raw.clone();
            } else {
                protect_mft_record(&mut raw, 512).unwrap();
                image.write_at(physical_records[segment - 1], &raw).unwrap();
                originals.push(raw);
            }
        }
        if shared_record {
            // Imported records may put the final continuation before the first
            // descriptor physically. Deleting that tail must relocate the head
            // by identity before updating its stream sizes.
            let first = data_segments as u64 * unit;
            let n = edit::build_nonresident_at(
                ATTR_DATA,
                &[],
                &[Extent { vcn: first, len: unit, lcn: Some(data_clusters[first as usize]) }],
                first,
                length,
                length,
                length,
                &mut attribute,
            )
            .unwrap();
            let at = edit::require(&base, ATTR_DATA, &[]).unwrap();
            let used = edit::used(&base).unwrap();
            let id = ntfs_rs::bytes::u16_at(&base, 40).unwrap();
            assert!(used + n <= base.len());
            base.copy_within(at..used, at + n);
            base[at..at + n].copy_from_slice(&attribute[..n]);
            edit::p16(&mut base, at + 14, id).unwrap();
            edit::p16(&mut base, 40, id + 1).unwrap();
            edit::p32(&mut base, 24, (used + n) as u32).unwrap();
            edit::validate(&base).unwrap();
            listed.push((ATTR_DATA, Vec::new(), first, reference, id));
        }
        listed.sort();
        let mut list = vec![0; 4096];
        let mut used = 0;
        for (kind, name, vcn, owner, id) in listed {
            let n = (26 + name.len() + 7).max(32) & !7;
            edit::p32(&mut list, used, kind).unwrap();
            edit::p16(&mut list, used + 4, n as u16).unwrap();
            list[used + 6] = (name.len() / 2) as u8;
            list[used + 7] = 26;
            edit::p64(&mut list, used + 8, vcn).unwrap();
            edit::p64(&mut list, used + 16, owner).unwrap();
            edit::p16(&mut list, used + 24, id).unwrap();
            list[used + 26..used + 26 + name.len()].copy_from_slice(&name);
            used += n;
        }
        image.write_at(list_lcn * 4096, &list).unwrap();
        let mut bit = [0];
        image.read_exact_at(list_bit, &mut bit).unwrap();
        bit[0] |= list_mask;
        image.write_at(list_bit, &bit).unwrap();
        let n = edit::build_nonresident(
            0x20,
            &[],
            &[Extent { vcn: 0, len: 1, lcn: Some(list_lcn) }],
            4096,
            used as u64,
            used as u64,
            &mut attribute,
        )
        .unwrap();
        edit::insert(&mut base, &attribute[..n]).unwrap();
        protect_mft_record(&mut base, 512).unwrap();
        image.write_at(base_offset, &base).unwrap();
        image.flush().unwrap();

        let mut writer = start(&mut image, boot, &mut scratch);
        writer
            .move_entry(&mut image, root, reference, "streaming-source", root, "streaming-moved", &mut scratch)
            .unwrap();
        writer.checkpoint(&mut image, &mut scratch).unwrap();
        for (offset, before) in physical_records.iter().zip(&originals) {
            let mut after = vec![0u8; record_of(boot)];
            image.read_exact_at(*offset, &mut after).unwrap();
            assert_eq!(after, *before, "namespace edits must preserve DATA continuations");
        }
        if !compressed {
            assert_eq!(read_resolved(&mut image, boot, reference), payload);
        } else {
            // Fully allocated compressed units contain ordinary bytes. Check
            // those bytes directly because the generic resolved reader accepts
            // unencoded DATA only; the namespace editor never reads DATA.
            let mut stored = Vec::new();
            for cluster in &data_clusters {
                let mut bytes = [0; 4096];
                image.read_exact_at(cluster * 4096, &mut bytes).unwrap();
                stored.extend_from_slice(&bytes);
            }
            assert_eq!(stored, payload);
        }
        let removal = writer.remove_node(&mut image, root, "streaming-moved", reference, true, &mut scratch).unwrap();
        assert_eq!(removal, Removal::Orphaned);
        writer.finish(&mut image, &mut scratch).unwrap();
        let export_unit = std::env::var("SLATE_COMPRESSED_ORPHAN_EXPORT_SEGMENT_CLUSTERS")
            .ok()
            .map(|value| value.parse::<u64>().unwrap())
            .unwrap_or(EXPORTED_SEGMENT_CLUSTERS);
        if compressed && unit == export_unit {
            if let Some(export) = std::env::var_os("SLATE_COMPRESSED_ORPHAN_EXPORT") {
                let export = std::path::PathBuf::from(export);
                std::fs::copy(&path, &export).unwrap();
                std::fs::write(export.with_extension("reference"), reference.to_string()).unwrap();
            }
        }
        let mut writer = start(&mut image, boot, &mut scratch);
        if compressed && unit < af::COMPRESSION_UNIT_CLUSTERS {
            while !writer.reclaim_orphan_step(&mut image, reference, &mut scratch).unwrap() {
                writer.finish(&mut image, &mut scratch).unwrap();
                writer = start(&mut image, boot, &mut scratch);
            }
        } else {
            assert_eq!(writer.reclaim_orphans(&mut image, &mut scratch).unwrap(), 1);
        }
        writer.finish(&mut image, &mut scratch).unwrap();
        for owner in std::iter::once(reference).chain(extensions.iter().copied()) {
            assert_eq!(node(&mut image, boot, owner).flags & 1, 0);
        }
        let mut volume = Volume::new(&mut image, boot).unwrap();
        volume.read_mft_zero(&mut zero).unwrap();
        let mft = MftRecord::parse(&mut zero, 512).unwrap();
        volume.read_mft_record(&mft, 6, &mut bitmap_raw).unwrap();
        let bitmap_record = MftRecord::parse(&mut bitmap_raw, 512).unwrap();
        let bitmap = bitmap_record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
        for cluster in data_clusters {
            volume.read_attribute(bitmap, cluster / 8, &mut bit).unwrap();
            assert_eq!(bit[0] & (1 << (cluster % 8)), 0);
        }
        drop(volume);
        drop(image);
        std::fs::remove_file(path).unwrap();
    }
}

/// Mirrors the kernel's rm -r: every unlink leaves an orphan that eviction
/// reclaims. Emptying a directory whose index blocks are scattered across
/// more bitmap sectors than one transaction may edit must not report ENOSPC;
/// the empty allocation is kept, reused, and released with the directory.
#[test]
fn emptying_directory_with_scattered_index_blocks() {
    use ntfs_rs::file_lifecycle::{NodeKind, Removal};
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "scattered-index");
    let used = |image: &mut Image| -> u64 {
        read_resolved(image, boot, 6).iter().map(|byte| u64::from(byte.count_ones())).sum()
    };
    assert!(
        boot.total_sectors * u64::from(boot.bytes_per_sector) > 1_600 << 20,
        "SLATE_LIFECYCLE_SOURCE needs at least 1.6 GB for this test"
    );
    let root = (5_u64 << 48) | 5;
    let mft = 1_u64 << 48;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let before = used(&mut image)
        - node(&mut image, boot, mft).data_size.div_ceil(cluster_of(boot))
        - root_index_clusters(&mut image, boot);
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0_u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let dir = writer
        .create_node(&mut image, root, "victim-dir", NodeKind::Directory, &sd, 0, None, &[], &mut scratch)
        .unwrap();
    // Data allocated between index block splits spreads the index blocks.
    let mut files = Vec::new();
    for i in 0..3000 {
        let name = format!("file-number-{i:05}-with-a-longish-name.dat");
        let file = writer.file_lifecycle(&mut image, dir, &name, None, &sd, 0, &mut scratch).unwrap();
        let length = [0_u64, 100, 5000, 70_000, 1 << 20][i % 5];
        if length > 0 {
            writer.fallocate(&mut image, file, 0, length, 0, &mut scratch).unwrap();
        }
        files.push((name, file));
    }
    let large = writer.file_lifecycle(&mut image, dir, "large.iso", None, &sd, 0, &mut scratch).unwrap();
    writer.fallocate(&mut image, large, 0, 700 << 20, 0, &mut scratch).unwrap();
    files.push(("large.iso".into(), large));
    writer.finish(&mut image, &mut scratch).unwrap();

    let mut writer = start(&mut image, boot, &mut scratch);
    for (name, file) in &files {
        let removal = writer
            .with_compatibility(true, |w| w.remove_node(&mut image, dir, name, *file, true, &mut scratch))
            .unwrap_or_else(|e| panic!("unlink {name}: {e:?}"));
        assert_eq!(removal, Removal::Orphaned);
        writer.reclaim_orphan(&mut image, *file, &mut scratch).unwrap();
    }
    // The kept, empty allocation is reused by the next entry.
    let again = writer.file_lifecycle(&mut image, dir, "again", None, &sd, 0, &mut scratch).unwrap();
    writer.with_compatibility(true, |w| w.remove_node(&mut image, dir, "again", again, false, &mut scratch)).unwrap();
    let removal = writer
        .with_compatibility(true, |w| w.remove_node(&mut image, root, "victim-dir", dir, true, &mut scratch))
        .unwrap();
    assert_eq!(removal, Removal::Orphaned);
    writer.reclaim_orphan(&mut image, dir, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    // $MFT keeps its grown records; everything else must be free again.
    let after = used(&mut image)
        - node(&mut image, boot, mft).data_size.div_ceil(cluster_of(boot))
        - root_index_clusters(&mut image, boot);
    assert_eq!(after, before, "every cluster of the directory and its files must be free");
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires SLATE_SPLIT_TABLE_SOURCE: a volume whose $MFT map is split across records"]
fn split_file_table_is_admitted_and_grows() {
    use ntfs_rs::{mft::MftRecord, volume::Volume};
    let source = std::env::var("SLATE_SPLIT_TABLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "split-table");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut reason = None;
    let mut writer = Writer::prepare_with_diagnostics(&mut image, boot, &mut scratch, |message| reason = Some(message))
        .unwrap_or_else(|error| panic!("admission refused: {error:?} {reason:?}"));
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    let records = |image: &mut Image| {
        let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
        let mut volume = Volume::new(&mut *image, boot).unwrap();
        let mft = volume.load_mft(&mut space).unwrap();
        mft.stream(ntfs_rs::mft::ATTR_DATA, &[]).unwrap().data_size().unwrap() / record_of(boot) as u64
    };
    let before = records(&mut image);
    let root = (5_u64 << 48) | 5;
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    // Enough new files to exhaust the free records and grow the table again.
    for index in 0..3000 {
        let name = format!("split-{index}");
        writer.file_lifecycle(&mut image, root, &name, None, &descriptor, 0, &mut scratch).unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(records(&mut image) > before, "the table must have grown");
    // Record 0 still names its extension records through an attribute list.
    let mut raw = vec![0u8; record_of(boot)];
    Volume::new(&mut image, boot).unwrap().read_mft_zero(&mut raw).unwrap();
    assert!(MftRecord::parse(&mut raw, 512).unwrap().attributes().any(|a| a.unwrap().kind == 0x20));
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Grow through the former admission boundary and use a real file above it.
#[test]
#[ignore = "requires SLATE_LARGE_TABLE_SOURCE with room for over a million initialized records"]
fn large_table_growth_and_high_record_admission() {
    use ntfs_rs::{
        mft::{system_record, MftRecord, ATTR_BITMAP, ATTR_DATA, FILE_REFERENCE_NUMBER_MASK},
        volume::{mft_space_bytes, Volume},
        write_plan::plan_nonresident_overwrite,
    };
    const BOUNDARY: u64 = 1 << 20;
    const GROW_BATCH: u64 = 1 << 15;
    const PAYLOAD: &[u8] = b"high record payload";
    let source = std::env::var("SLATE_LARGE_TABLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "large-table");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut count = table_map(&mut image, boot).1;
    while count < BOUNDARY {
        count = writer.extend_mft(&mut image, GROW_BATCH.min(BOUNDARY - count), &mut scratch).unwrap();
    }
    assert_eq!(count, BOUNDARY);
    writer.finish(&mut image, &mut scratch).unwrap();
    let mut writer = start(&mut image, boot, &mut scratch);
    let step = growth_step(boot);
    assert_eq!(writer.extend_mft(&mut image, step, &mut scratch).unwrap(), BOUNDARY + step);
    writer.finish(&mut image, &mut scratch).unwrap();

    let mut writer = start(&mut image, boot, &mut scratch);
    let mut space = vec![0; mft_space_bytes(record_of(boot))];
    let mut volume = Volume::new(&mut image, boot).unwrap();
    let table = volume.load_mft(&mut space).unwrap();
    let bitmap = table.stream(ATTR_BITMAP, &[]).unwrap();
    let mut prefix = Vec::new();
    plan_nonresident_overwrite(bitmap, boot, 0, BOUNDARY / u64::from(u8::BITS), |span| {
        prefix.push((span.physical_offset, span.length as usize));
        Ok(())
    })
    .unwrap();
    // Steer only the allocator's reads. The first high bit is in a separate
    // bitmap sector, so committing the new file cannot publish the overlay.
    let mut originals = Vec::new();
    for &(offset, len) in &prefix {
        let mut bytes = vec![0; len];
        image.read_exact_at(offset, &mut bytes).unwrap();
        originals.push(bytes);
        image.held.push((offset, vec![u8::MAX; len]));
    }
    let root = (5_u64 << 48) | system_record::ROOT;
    let file = writer.file_lifecycle(&mut image, root, "w11-high.bin", None, &NULL_DACL, 0, &mut scratch).unwrap();
    let number = file & FILE_REFERENCE_NUMBER_MASK;
    assert_eq!(number, BOUNDARY);
    image.held.retain(|(offset, _)| !prefix.iter().any(|(start, _)| start == offset));
    writer.write(&mut image, file, 0, PAYLOAD, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    for ((offset, len), original) in prefix.into_iter().zip(originals) {
        let mut stored = vec![0; len];
        image.read_exact_at(offset, &mut stored).unwrap();
        assert_eq!(stored, original);
    }
    assert_eq!(read_resolved(&mut image, boot, file), PAYLOAD);
    let mut volume = Volume::new(&mut image, boot).unwrap();
    let table = volume.load_mft(&mut space).unwrap();
    let mut visited = Vec::new();
    let resume = volume
        .scan_mft_records(&table, number - 1, &mut scratch, |id, raw| {
            assert_eq!(MftRecord::parse(raw, 512)?.physical_record_number()?, Some(id));
            visited.push(id);
            Ok(false)
        })
        .unwrap();
    assert_eq!(visited, [number]);
    assert_eq!(resume, number + 1);
    assert_eq!(
        volume.scan_mft_records(&table, resume, &mut scratch, |_, _| panic!("unexpected allocated record")).unwrap(),
        BOUNDARY + step
    );

    // Model a dense allocation bitmap without changing the independent Windows
    // fixture. Every initialized slot must be visited once, in record order.
    let bitmap = table.stream(ATTR_BITMAP, &[]).unwrap();
    plan_nonresident_overwrite(bitmap, boot, 0, bitmap.data_size().unwrap(), |span| {
        image.held.push((span.physical_offset, vec![u8::MAX; span.length as usize]));
        Ok(())
    })
    .unwrap();
    let mut next = 0;
    let mut volume = Volume::new(&mut image, boot).unwrap();
    volume
        .scan_mft_records(&table, 0, &mut scratch, |id, _| {
            assert_eq!(id, next);
            next += 1;
            Ok(true)
        })
        .unwrap();
    assert_eq!(next, BOUNDARY + step);
    image.held.clear();

    // A malformed live record above the boundary must still fail the audit.
    let mut signature = None;
    plan_nonresident_overwrite(
        table.stream(ATTR_DATA, &[]).unwrap(),
        boot,
        number * u64::from(boot.record_bytes),
        1,
        |span| {
            signature = Some(span.physical_offset);
            Ok(())
        },
    )
    .unwrap();
    let signature = signature.unwrap();
    let mut original = [0];
    image.read_exact_at(signature, &mut original).unwrap();
    assert_eq!(&original, b"F");
    image.held.push((signature, b"X".to_vec()));
    assert!(matches!(Writer::prepare(&mut image, boot, &mut scratch), Err(Error::InvalidRecord)));
    image.held.clear();
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {} with {} slots and live record {}", path.display(), BOUNDARY + step, number);
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

/// A split table may have more physical members and mapping bytes than an
/// ordinary file transaction can hold. Earlier segments retain their owners.
#[test]
#[ignore = "requires SLATE_WIDE_TABLE_SOURCE with a full, fragmented final map segment"]
fn grows_wide_table_without_rewriting_earlier_extensions() {
    let source = std::env::var("SLATE_WIDE_TABLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "wide-table");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let (owners, _) = table_extensions(&mut image, boot);
    let (before, records) = table_map(&mut image, boot);
    assert!(owners.len() > ntfs_rs::tx::MAX_RECORDS);
    let old_prefix = |image: &mut Image| {
        let mut table = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
        let mut volume = ntfs_rs::volume::Volume::new(image, boot).unwrap();
        let mft = volume.load_mft(&mut table).unwrap();
        assert!(
            mft.stream(ntfs_rs::mft::ATTR_DATA, &[]).unwrap().data_runs().unwrap().len() > ntfs_rs::tx::RECORD_IMAGE
        );
        let mut raw = vec![0; record_of(boot)];
        volume.read_mft_record(&mft, owners[0], &mut raw).unwrap();
        raw
    };
    let prefix = old_prefix(&mut image);
    let mut writer = start(&mut image, boot, &mut scratch);
    let total = writer.extend_mft(&mut image, growth_step(boot), &mut scratch).unwrap();
    assert!(total > records);
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(prefix, old_prefix(&mut image));
    let (after, actual) = table_map(&mut image, boot);
    assert_eq!(total, actual);
    assert!(after.starts_with(&before));
    assert!(table_extensions(&mut image, boot).0.len() > owners.len());
    let mut writer = start(&mut image, boot, &mut scratch);
    let root = (5_u64 << 48) | 5;
    writer.file_lifecycle(&mut image, root, "wide-table-growth", None, &NULL_DACL, 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

/// Exercise both sides of the MFT zone with real files on a nearly full volume.
#[test]
#[ignore = "set SLATE_ZONE_SOURCE to a freshly formatted small NTFS image"]
fn mft_zone_is_available_to_files_and_table_under_pressure() {
    use ntfs_rs::mft::{system_record, ATTR_DATA};
    use std::collections::BTreeSet;

    let source = std::env::var("SLATE_ZONE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "mft-zone");
    let cluster = cluster_of(boot);
    let limit = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let length = limit / 8;
    let start_lcn = boot.mft_lcn.min(limit - length).max(1);
    let zone = start_lcn..start_lcn + length;
    let table_clusters = |image: &mut Image| -> BTreeSet<u64> {
        table_map(image, boot).0.into_iter().flat_map(|r| r.lcn.unwrap()..r.lcn.unwrap() + r.len).collect()
    };
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let root = (5_u64 << 48) | system_record::ROOT;
    let hole = writer.file_lifecycle(&mut image, root, "outside", None, &NULL_DACL, 0, &mut scratch).unwrap();
    let data = writer.file_lifecycle(&mut image, root, "pressure", None, &NULL_DACL, 0, &mut scratch).unwrap();
    let step = growth_step(boot);
    let hole_bytes = 2 * step * u64::from(boot.record_bytes);
    writer.fallocate(&mut image, hole, 0, hole_bytes, 0, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    let outside = hard_links::owned_storage(&mut image, boot, hole).1;
    assert!(!outside.is_empty() && outside.iter().all(|n| !zone.contains(n)));

    let before = table_clusters(&mut image);
    writer.extend_mft(&mut image, step, &mut scratch).unwrap();
    let inside = table_clusters(&mut image);
    assert!(inside.len() > before.len() && inside.difference(&before).all(|n| zone.contains(n)));

    let bits = hard_links::bitmap(&mut image, boot, system_record::BITMAP, ATTR_DATA);
    let free = (1..limit).filter(|&n| !hard_links::allocated(&bits, n));
    let outside_count = free.clone().filter(|n| !zone.contains(n)).count() as u64;
    let available = free.count() as u64;
    writer.fallocate(&mut image, data, 0, outside_count * cluster, 0, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    let allocated = hard_links::owned_storage(&mut image, boot, data).1;
    assert_eq!(allocated.len() as u64, outside_count);
    assert!(allocated.iter().all(|n| !zone.contains(n)));

    // Leave just one cluster free. A later table growth needs a larger extent.
    let spill = (available - outside_count - 1) * cluster;
    writer.fallocate(&mut image, data, outside_count * cluster, spill, 0, &mut scratch).unwrap();
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    let allocated = hard_links::owned_storage(&mut image, boot, data).1;
    assert_eq!(allocated.iter().filter(|n| zone.contains(n)).count() as u64, spill / cluster);
    let full_bitmap = hard_links::bitmap(&mut image, boot, system_record::BITMAP, ATTR_DATA);
    assert_eq!(writer.extend_mft(&mut image, step, &mut scratch), Err(Error::NoSpace));
    assert_eq!(table_clusters(&mut image), inside);
    assert_eq!(hard_links::bitmap(&mut image, boot, system_record::BITMAP, ATTR_DATA), full_bitmap);
    writer.remove_node(&mut image, root, "outside", hole, false, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.extend_mft(&mut image, step, &mut scratch).unwrap();
    let final_map = table_clusters(&mut image);
    assert!(final_map.len() > inside.len() && final_map.difference(&inside).all(|n| outside.contains(n)));
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

/// A staging failure must leave the old split table reachable on disk.
#[test]
#[ignore = "requires SLATE_WIDE_TABLE_SOURCE: a clean table with a full final segment"]
fn failed_wide_table_growth_preserves_the_published_map() {
    let source = std::env::var("SLATE_WIDE_TABLE_SOURCE").unwrap();
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    for fail_flush in [false, true] {
        let (mut image, path, boot) = open_copy(&source, "wide-table-io-failure");
        let before = table_map(&mut image, boot);
        let owners = table_extensions(&mut image, boot);
        let mut writer = start(&mut image, boot, &mut scratch);
        if fail_flush {
            image.fail_flush = Some(image.flushes + 1);
        } else {
            image.fail_write = Some(image.writes + 1);
        }
        assert_eq!(writer.extend_mft(&mut image, growth_step(boot), &mut scratch), Err(Error::Io));
        image.held.clear();
        assert_eq!(before, table_map(&mut image, boot));
        assert_eq!(owners, table_extensions(&mut image, boot));
        drop(image);
        std::fs::remove_file(path).unwrap();
    }
}

/// A journal Windows left in several pieces, or made larger than its
/// default, is admitted and used across the boundaries between pieces:
/// enough changes to wrap the whole journal.
#[test]
#[ignore = "requires SLATE_SPLIT_JOURNAL_SOURCE: a clean volume whose $LogFile is in pieces or enlarged"]
fn journal_in_several_pieces_is_admitted_and_wraps() {
    use ntfs_rs::{mft::MftRecord, runlist::DataRuns, volume::Volume};
    let source = std::env::var("SLATE_SPLIT_JOURNAL_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "split-journal");
    let (pieces, journal_bytes) = {
        let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
        let mut raw = vec![0u8; record_of(boot)];
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut space).unwrap();
        volume.read_mft_record(&mft, 2, &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, 512).unwrap();
        let data = record.stream(ntfs_rs::mft::ATTR_DATA, &[]).unwrap();
        (DataRuns::new(data.data_runs().unwrap(), 0).count(), data.data_size().unwrap())
    };
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    // Without lent storage the map holds only a few pieces and says so.
    if pieces > 4 {
        let mut reason = None;
        let refused = Writer::BLANK.prepare_in(&mut image, boot, &mut scratch, |message| reason = Some(message));
        assert!(refused.is_err() && reason.is_some_and(|text| text.contains("journal layout")));
    }
    let mut reason = None;
    let mut writer = Writer::BLANK;
    writer.attach_journal_map(Box::leak(vec![0; ntfs_rs::resident_writer::JOURNAL_MAP_WORDS].into_boxed_slice()));
    writer
        .prepare_in(&mut image, boot, &mut scratch, |message| reason = Some(message))
        .unwrap_or_else(|error| panic!("admission refused: {error:?} {reason:?}"));
    assert_eq!(writer.journal_pieces(), pieces);
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    let root = (5_u64 << 48) | 5;
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let began = writer.activity();
    // The activity counter advances with every journaled byte, in 8-byte
    // units. Each file is removed again, so no journal is too large to wrap.
    while (writer.activity() - began) * 8 < 2 * journal_bytes {
        let file =
            writer.file_lifecycle(&mut image, root, "journal-filler", None, &descriptor, 0, &mut scratch).unwrap();
        writer.remove_node(&mut image, root, "journal-filler", file, false, &mut scratch).unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    // A second session starts from the clean journal the first one left.
    let mut writer = Writer::BLANK;
    writer.attach_journal_map(Box::leak(vec![0; ntfs_rs::resident_writer::JOURNAL_MAP_WORDS].into_boxed_slice()));
    writer.prepare_in(&mut image, boot, &mut scratch, |_| {}).unwrap();
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(&mut image, &mut scratch).unwrap();
    writer.file_lifecycle(&mut image, root, "after-wrap", None, &descriptor, 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Mark every `period`-th cluster allocated directly in $Bitmap, before any
/// writer session, so that no free run is longer than `period - 1` clusters
/// and two allocations of that length can never be neighbours.
fn fragment_free_space(image: &mut Image, boot: BootSector, period: u64) {
    use ntfs_rs::{runlist::DataRuns, volume::Volume};
    let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
    let mut raw = vec![0u8; record_of(boot)];
    let runs: Vec<_> = {
        let mut volume = Volume::new(&mut *image, boot).unwrap();
        let mft = volume.load_mft(&mut space).unwrap();
        volume.read_mft_record(&mft, 6, &mut raw).unwrap();
        let record = ntfs_rs::mft::MftRecord::parse(&mut raw, 512).unwrap();
        let data = record.stream(ntfs_rs::mft::ATTR_DATA, &[]).unwrap();
        DataRuns::new(data.data_runs().unwrap(), 0).map(|run| run.unwrap()).collect()
    };
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    for run in runs {
        let cluster = cluster_of(boot);
        let mut bits = vec![0; (run.len * cluster) as usize];
        let physical = run.lcn.unwrap() * cluster;
        image.read_exact_at(physical, &mut bits).unwrap();
        for (index, byte) in bits.iter_mut().enumerate() {
            for bit in 0..8 {
                let lcn = (run.vcn * cluster + index as u64) * 8 + bit;
                if lcn < clusters && lcn % period == period - 1 {
                    *byte |= 1 << bit;
                }
            }
        }
        std::os::unix::fs::FileExt::write_all_at(&image.file, &bits, physical).unwrap();
    }
}

/// What the table's map names: its extents and its record count.
fn table_map(image: &mut Image, boot: BootSector) -> (Vec<ntfs_rs::runlist::Extent>, u64) {
    use ntfs_rs::{runlist::DataRuns, volume::Volume};
    let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    let mft = volume.load_mft(&mut space).unwrap();
    let data = mft.stream(ntfs_rs::mft::ATTR_DATA, &[]).unwrap();
    let runs = DataRuns::new(data.data_runs().unwrap(), 0).map(|run| run.unwrap()).collect();
    (runs, data.data_size().unwrap() / record_of(boot) as u64)
}

/// The numbers of the records that record 0's attribute list names beside
/// record 0 itself, and the length of that list.
fn table_extensions(image: &mut Image, boot: BootSector) -> (Vec<u64>, usize) {
    use ntfs_rs::{attrlist::AttributeList, mft::MftRecord, volume::Volume};
    let mut raw = vec![0u8; record_of(boot)];
    let mut volume = Volume::new(&mut *image, boot).unwrap();
    volume.read_mft_zero(&mut raw).unwrap();
    let record = MftRecord::parse(&mut raw, 512).unwrap();
    let list = record.attributes().map(|a| a.unwrap()).find(|a| a.kind == ntfs_rs::mft::ATTR_ATTRIBUTE_LIST).unwrap();
    let mut entries = vec![0; list.data_size().unwrap() as usize];
    volume.read_attribute(list, 0, &mut entries).unwrap();
    let mut numbers: Vec<_> = AttributeList::new(&entries)
        .map(|entry| ntfs_rs::mft::reference_number(entry.unwrap().file_reference))
        .filter(|number| *number != 0)
        .collect();
    numbers.dedup();
    (numbers, entries.len())
}

/// A copy of the lifecycle source whose table grows in whole steps and
/// whose free space holds no run longer than one such step.
fn open_fragmented(tag: &str, scratch: &mut [u8]) -> (Image, std::path::PathBuf, BootSector) {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, tag);
    // A first growth rounds the table to whole steps, whatever the formatter
    // left; every later step then takes the same number of clusters.
    let mut writer = start(&mut image, boot, scratch);
    writer.extend_mft(&mut image, growth_step(boot), scratch).unwrap();
    writer.finish(&mut image, scratch).unwrap();
    // Leave no longer free run anywhere.
    let step_clusters = (growth_step(boot) * record_of(boot) as u64).div_ceil(cluster_of(boot));
    fragment_free_space(&mut image, boot, step_clusters + 1);
    (image, path, boot)
}

/// Growth goes on once the reserved extension records are full: the map
/// continues in ordinary free records, which a later session finds through
/// the segments before them. When the map can take no more, growth is
/// refused for lack of space and the session goes on.
#[test]
fn file_table_map_outgrows_the_reserved_extension_records() {
    use ntfs_rs::volume::Volume;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let (mut image, path, boot) = open_fragmented("table-outgrow", &mut scratch);
    if !many_extents_fit(boot) {
        std::fs::remove_file(path).unwrap();
        return;
    }
    let mut writer = start(&mut image, boot, &mut scratch);
    const MOST_GROWTHS: usize = 8000;
    let mut growths = 0;
    while growths < MOST_GROWTHS {
        match writer.extend_mft(&mut image, growth_step(boot), &mut scratch) {
            Ok(_) => growths += 1,
            Err(Error::NoSpace) => break,
            Err(error) => panic!("growth {growths} failed: {error:?}"),
        }
    }
    let root = (5_u64 << 48) | 5;
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    writer.file_lifecycle(&mut image, root, "after-growth", None, &descriptor, 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    let (holders, list_bytes) = table_extensions(&mut image, boot);
    let beyond = holders.iter().filter(|number| **number >= 24).count();
    eprintln!(
        "{growths} growths, {} extension records ({beyond} beyond the reserved), list of {list_bytes} bytes",
        holders.len()
    );
    // The assembled map outgrows the reserved records only where they are
    // smaller than it: with 1 KiB records, not with 4 KiB ones.
    let reserved = (ntfs_rs::mft_growth::FIRST_USER_RECORD - ntfs_rs::mft_growth::FIRST_TABLE_EXTENSION) as usize;
    if ntfs_rs::tx::RECORD_IMAGE / record_of(boot) > reserved {
        assert!(beyond > 0, "the map must continue beyond the reserved records: {holders:?}");
    }

    // A new session reads the same map and reaches the last record through it.
    let (runs, records) = table_map(&mut image, boot);
    assert!(runs.len() >= growths, "nearly every growth must have added an extent, found {}", runs.len());
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
    let mut raw = vec![0u8; record_of(boot)];
    {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut space).unwrap();
        volume.read_mft_record(&mft, records - 1, &mut raw).unwrap();
        assert_eq!(&raw[..4], b"FILE");
    }
    for index in 0..2000 {
        writer
            .file_lifecycle(&mut image, root, &format!("outgrow-{index}"), None, &descriptor, 0, &mut scratch)
            .unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    if std::env::var_os("SLATE_KEEP_IMAGE").is_some() {
        eprintln!("kept {}", path.display());
    } else {
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn file_table_map_spills_into_several_extension_records() {
    use ntfs_rs::{mft::MftRecord, volume::Volume};
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let (mut image, path, boot) = open_fragmented("table-spill", &mut scratch);
    if !many_extents_fit(boot) {
        std::fs::remove_file(path).unwrap();
        return;
    }
    let mut writer = start(&mut image, boot, &mut scratch);
    let map = |image: &mut Image| table_map(image, boot);
    // Each growth is forced into a new extent, enough of them that neither
    // record 0 nor one extension record can hold the map.
    // Enough extents for several records of this volume's size.
    let growths = 800 * record_of(boot) / LAYOUT_RECORD;
    for step in 0..growths {
        writer
            .extend_mft(&mut image, growth_step(boot), &mut scratch)
            .unwrap_or_else(|error| panic!("growth {step} failed: {error:?}"));
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    let extents = map(&mut image).0.len();
    assert!(extents >= growths, "nearly every growth must have added an extent, found {extents}");

    let extensions = |image: &mut Image| {
        let mut raw = vec![0u8; record_of(boot)];
        (16..24)
            .filter(|number| {
                let at = boot.mft_lcn * cluster_of(boot) + number * record_of(boot) as u64;
                image.read_exact_at(at, &mut raw).unwrap();
                MftRecord::parse(&mut raw, 512).is_ok_and(|record| {
                    record.flags().unwrap() & 1 != 0 && record.base_file_reference().unwrap() & 0xffff_ffff_ffff == 0
                })
            })
            .count()
    };
    assert!(extensions(&mut image) >= 2, "the map must occupy several extension records");

    // A new session reads the same map and reaches the last record through it.
    let (runs, records) = map(&mut image);
    assert_eq!(runs.len(), extents);
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut space = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
    let mut raw = vec![0u8; record_of(boot)];
    {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut space).unwrap();
        volume.read_mft_record(&mft, records - 1, &mut raw).unwrap();
        assert_eq!(&raw[..4], b"FILE");
    }
    // Files land in records that only the extension records map.
    let root = (5_u64 << 48) | 5;
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    for index in 0..2000 {
        writer.file_lifecycle(&mut image, root, &format!("spill-{index}"), None, &descriptor, 0, &mut scratch).unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn copying_small_files_shares_flushes() {
    let source =
        std::env::var("SLATE_LIFECYCLE_SOURCE").expect("Set SLATE_LIFECYCLE_SOURCE to a fresh disposable image");
    let (mut image, path, boot) = open_copy(&source, "small-files");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let root = (5_u64 << 48) | 5;
    let mut descriptor = [0_u8; 20];
    descriptor[0] = 1;
    descriptor[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let data = [0x5a_u8; 6000];
    const FILES: usize = 400;
    let (flushes, writes) = (image.flushes, image.writes);
    for index in 0..FILES {
        let file = writer
            .file_lifecycle(&mut image, root, &format!("small-{index}"), None, &descriptor, 0, &mut scratch)
            .unwrap();
        writer.write(&mut image, file, 0, &data, &mut scratch).unwrap();
        writer.trim(&mut image, file, &mut scratch).unwrap();
    }
    let (flushes, writes) = (image.flushes - flushes, image.writes - writes);
    writer.finish(&mut image, &mut scratch).unwrap();
    // A copy of many small files is one stream of work: its journal commits
    // and their flushes are shared between files, never one per file.
    assert!(flushes * 4 < FILES, "{FILES} small files took {flushes} flushes and {writes} device writes");
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Renaming "Texto" to "TeXto" changes only the case: the native view must
/// accept it, and still refuse a second name that differs only in case.
#[test]
fn native_case_only_directory_rename() {
    use ntfs_rs::file_lifecycle::NodeKind;
    let source = std::env::var("SLATE_LIFECYCLE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "case-only-rename");
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut sd = [0; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    let root = (5_u64 << 48) | 5;
    let dir =
        writer.create_node(&mut image, root, "Texto", NodeKind::Directory, &sd, 0, None, &[], &mut scratch).unwrap();
    let child = writer.file_lifecycle(&mut image, dir, "nota.txt", None, &sd, 0, &mut scratch).unwrap();
    writer.move_entry(&mut image, root, dir, "Texto", root, "TeXto", &mut scratch).unwrap();
    writer.drain(&mut image, &mut scratch).unwrap();
    let renamed = node(&mut image, boot, dir);
    assert_eq!(renamed.names.len(), 1);
    let expected: Vec<u8> = "TeXto".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(&renamed.names[0][66..], &expected[..]);
    let duplicate = writer.create_node(&mut image, root, "texto", NodeKind::Directory, &sd, 0, None, &[], &mut scratch);
    assert_eq!(duplicate, Err(Error::Exists));
    writer.remove_node(&mut image, dir, "nota.txt", child, false, &mut scratch).unwrap();
    writer.remove_node(&mut image, root, "TeXto", dir, false, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// A large log must checkpoint before the native u16 attribute-table offsets wrap.
#[test]
#[ignore = "requires SLATE_LIFECYCLE_LARGE_SOURCE with a journal larger than the native attribute table"]
fn open_attribute_slots_checkpoint_before_u16_exhaustion() {
    use ntfs_rs::{
        logfile::{open_attribute_layout, RestartPage, LOG_PAGE_BYTES},
        mft::{system_record, MftRecord, ATTR_DATA},
        volume::Volume,
    };
    let source = std::env::var("SLATE_LIFECYCLE_LARGE_SOURCE").unwrap();
    let (mut image, path, boot) = open_copy(&source, "open-attribute-exhaustion");
    let (log, bytes) = {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mut zero = vec![0; ntfs_rs::volume::mft_space_bytes(record_of(boot))];
        let mft = volume.load_mft(&mut zero).unwrap();
        let mut raw = vec![0; record_of(boot)];
        volume.read_mft_record(&mft, system_record::LOG, &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        let data = record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
        let run = ntfs_rs::runlist::DataRuns::new(data.data_runs().unwrap(), 0).next().unwrap().unwrap();
        (run.lcn.unwrap() * cluster_of(boot), data.data_size().unwrap())
    };
    const EXTRA_TRANSACTIONS: usize = 2;
    const CHECKPOINT_PAGE_MARGIN: usize = 16;
    let operations = open_attribute_layout::MAX_ENTRIES + EXTRA_TRANSACTIONS;
    assert!(
        bytes > (operations + CHECKPOINT_PAGE_MARGIN) as u64 * LOG_PAGE_BYTES,
        "fixture must hit the table bound before the ring fills"
    );
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut page = vec![0; LOG_PAGE_BYTES as usize];
    image.read_exact_at(log, &mut page).unwrap();
    let before = RestartPage::parse(&mut page, boot.bytes_per_sector).unwrap().current_lsn;
    for index in 0..operations {
        let label: Vec<_> = format!("slots-{index}").encode_utf16().collect();
        writer.set_volume_label(&mut image, &label, &mut scratch).unwrap();
        writer.drain(&mut image, &mut scratch).unwrap();
    }
    image.read_exact_at(log, &mut page).unwrap();
    let after = RestartPage::parse(&mut page, boot.bytes_per_sector).unwrap().current_lsn;
    assert!(after > before, "attribute-table exhaustion must publish a durable checkpoint");
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    drop(image);
    std::fs::remove_file(path).unwrap();
}

/// Truncating a small imported file can free more bitmap sectors than one
/// transaction holds. Copy-over must preserve the remaining prefix and finish.
#[test]
#[ignore = "requires SLATE_LIFECYCLE_LARGE_SOURCE with a fresh 1 GiB volume and SLATE_NTFS_CHECKER"]
fn scattered_file_truncate_spans_bitmap_transactions() {
    use ntfs_rs::{
        allocation::{BITMAP_PATCHES, CLUSTERS_PER_BITMAP_SECTOR},
        mft::{file_reference, reference_number, system_record, Attribute, MftRecord, ATTR_DATA},
        record_edit,
        replay::protect_mft_record,
        runlist::Extent,
        volume::{mft_space_bytes, Volume},
        write_plan::plan_nonresident_overwrite,
    };
    const KEEP_PREFIX_CLUSTERS: usize = 3;
    const REPLACEMENT: &[u8] = b"replacement executable contents";
    const BITS_PER_BYTE: u64 = u8::BITS as u64;

    fn physical(attribute: Attribute<'_>, boot: BootSector, offset: u64) -> u64 {
        let mut found = None;
        plan_nonresident_overwrite(attribute, boot, offset, 1, |span| {
            found = Some(span.physical_offset);
            Ok(())
        })
        .unwrap();
        found.unwrap()
    }

    let source = std::env::var("SLATE_LIFECYCLE_LARGE_SOURCE").unwrap();
    let checker = std::env::var("SLATE_NTFS_CHECKER").unwrap();
    for run_count in [BITMAP_PATCHES + 1, BITMAP_PATCHES * 2 + 1] {
        for keep in [0, KEEP_PREFIX_CLUSTERS] {
            let (mut image, path, boot) = open_copy(&source, "scattered-truncate");
            let cluster = cluster_of(boot);
            assert!(
                boot.total_sectors / u64::from(boot.sectors_per_cluster)
                    > (run_count as u64 + 1) * CLUSTERS_PER_BITMAP_SECTOR
            );
            let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
            let mut table = vec![0; mft_space_bytes(record_of(boot))];
            let mut raw = vec![0; record_of(boot)];
            let root = {
                let mut volume = Volume::new(&mut image, boot).unwrap();
                let mft = volume.load_mft(&mut table).unwrap();
                volume.read_mft_record(&mft, system_record::ROOT, &mut raw).unwrap();
                let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
                file_reference(system_record::ROOT, record.sequence_number().unwrap()).unwrap()
            };
            let mut writer = start(&mut image, boot, &mut scratch);
            let reference =
                writer.file_lifecycle(&mut image, root, "scattered-copy", None, &NULL_DACL, 0, &mut scratch).unwrap();
            writer.finish(&mut image, &mut scratch).unwrap();
            let mut runs = Vec::new();
            let mut bits = Vec::new();
            let record_offset = {
                let mut volume = Volume::new(&mut image, boot).unwrap();
                let mft = volume.load_mft(&mut table).unwrap();
                volume.read_mft_record(&mft, reference_number(reference), &mut raw).unwrap();
                let mut bitmap_raw = vec![0; record_of(boot)];
                volume.read_mft_record(&mft, system_record::BITMAP, &mut bitmap_raw).unwrap();
                let bitmap_record = MftRecord::parse(&mut bitmap_raw, boot.bytes_per_sector).unwrap();
                let bitmap = bitmap_record.stream(ATTR_DATA, &[]).unwrap();
                for sector in 1..=run_count as u64 {
                    let first = sector * CLUSTERS_PER_BITMAP_SECTOR;
                    let lcn = (first..first + CLUSTERS_PER_BITMAP_SECTOR)
                        .find(|&lcn| {
                            let mut byte = [0];
                            volume.read_attribute(bitmap, lcn / BITS_PER_BYTE, &mut byte).unwrap();
                            byte[0] & (1 << (lcn % BITS_PER_BYTE)) == 0
                        })
                        .unwrap();
                    runs.push(Extent { vcn: runs.len() as u64, lcn: Some(lcn), len: 1 });
                    bits.push((physical(bitmap, boot, lcn / BITS_PER_BYTE), 1u8 << (lcn % BITS_PER_BYTE)));
                }
                physical(
                    mft.stream(ATTR_DATA, &[]).unwrap(),
                    boot,
                    reference_number(reference) * record_of(boot) as u64,
                )
            };
            MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
            let at = record_edit::require(&raw, ATTR_DATA, &[]).unwrap();
            record_edit::remove(&mut raw, at).unwrap();
            let size = run_count as u64 * cluster;
            let mut attribute = vec![0; record_of(boot)];
            let length =
                record_edit::build_nonresident(ATTR_DATA, &[], &runs, size, size, size, &mut attribute).unwrap();
            record_edit::insert(&mut raw, &attribute[..length]).unwrap();
            for (index, (&(offset, mask), run)) in bits.iter().zip(&runs).enumerate() {
                let mut byte = [0];
                image.read_exact_at(offset, &mut byte).unwrap();
                assert_eq!(byte[0] & mask, 0);
                byte[0] |= mask;
                image.write_at(offset, &byte).unwrap();
                image.write_at(run.lcn.unwrap() * cluster, &vec![index as u8 + 1; cluster as usize]).unwrap();
            }
            protect_mft_record(&mut raw, boot.bytes_per_sector).unwrap();
            image.write_at(record_offset, &raw).unwrap();
            image.flush().unwrap();
            if run_count == BITMAP_PATCHES + 1 && keep == 0 {
                if let Some(destination) = std::env::var_os("SLATE_TRUNCATE_VM_FIXTURE") {
                    let mut output = OpenOptions::new().write(true).create_new(true).open(destination).unwrap();
                    std::io::copy(&mut File::open(&path).unwrap(), &mut output).unwrap();
                }
            }
            let mut writer = start(&mut image, boot, &mut scratch);
            writer
                .resize(&mut image, reference, keep as u64 * cluster, &mut scratch)
                .unwrap_or_else(|error| panic!("run_count={run_count} keep={keep}: {error:?}"));
            writer.finish(&mut image, &mut scratch).unwrap();
            assert_eq!(node(&mut image, boot, reference).data_size, keep as u64 * cluster);
            for (index, &(offset, mask)) in bits.iter().enumerate() {
                let mut byte = [0];
                image.read_exact_at(offset, &mut byte).unwrap();
                assert_eq!(byte[0] & mask != 0, index < keep);
            }
            let expected: Vec<_> = (0..keep).flat_map(|index| vec![index as u8 + 1; cluster as usize]).collect();
            assert_eq!(read_resolved(&mut image, boot, reference), expected);
            if keep == 0 {
                let mut writer = start(&mut image, boot, &mut scratch);
                writer.write(&mut image, reference, 0, REPLACEMENT, &mut scratch).unwrap();
                writer.finish(&mut image, &mut scratch).unwrap();
                assert_eq!(read_resolved(&mut image, boot, reference), REPLACEMENT);
            }
            drop(image);
            let checked = std::process::Command::new(&checker).arg("--check").arg(&path).output().unwrap();
            assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stdout));
            assert!(String::from_utf8_lossy(&checked.stdout).contains("audit_complete=1"));
            std::fs::remove_file(path).unwrap();
        }
    }
}

/// Same-cluster nonresident shrink and fragmented writes spanning more than
/// BITMAP_PATCHES bitmap sectors must not fail with false NoSpace.
#[test]
#[ignore = "requires SLATE_LIFECYCLE_LARGE_SOURCE with a fresh 1 GiB volume and SLATE_NTFS_CHECKER"]
fn same_cluster_shrink_and_fragmented_write_avoid_false_nospace() {
    use ntfs_rs::{
        allocation::{BITMAP_PATCHES, CLUSTERS_PER_BITMAP_SECTOR},
        mft::{file_reference, system_record, Attribute, MftRecord, ATTR_DATA},
        volume::{mft_space_bytes, Volume},
        write_plan::plan_nonresident_overwrite,
    };
    const BITS_PER_BYTE: u64 = u8::BITS as u64;

    fn physical(attribute: Attribute<'_>, boot: BootSector, offset: u64) -> u64 {
        let mut found = None;
        plan_nonresident_overwrite(attribute, boot, offset, 1, |span| {
            found = Some(span.physical_offset);
            Ok(())
        })
        .unwrap();
        found.unwrap()
    }

    let source = std::env::var("SLATE_LIFECYCLE_LARGE_SOURCE").unwrap();
    let checker = std::env::var("SLATE_NTFS_CHECKER").unwrap();
    let (mut image, path, boot) = open_copy(&source, "shrink-and-fragmented-write");
    let cluster = cluster_of(boot);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut table = vec![0; mft_space_bytes(record_of(boot))];
    let mut raw = vec![0; record_of(boot)];
    let root = {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut table).unwrap();
        volume.read_mft_record(&mft, system_record::ROOT, &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        file_reference(system_record::ROOT, record.sequence_number().unwrap()).unwrap()
    };

    // 1. Shrinking a nonresident file within its final cluster must not report NoSpace.
    let mut writer = start(&mut image, boot, &mut scratch);
    let shrink_ref = writer.file_lifecycle(&mut image, root, "same-cluster", None, &NULL_DACL, 0, &mut scratch).unwrap();
    let initial = vec![0x5a_u8; (cluster as usize).saturating_sub(256).max(1024)];
    writer.write(&mut image, shrink_ref, 0, &initial, &mut scratch).unwrap();
    let shorter = (initial.len() / 2) as u64;
    writer.resize(&mut image, shrink_ref, shorter, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(node(&mut image, boot, shrink_ref).data_size, shorter);
    assert_eq!(read_resolved(&mut image, boot, shrink_ref), initial[..shorter as usize]);

    // 2. Writing across > BITMAP_PATCHES scattered 1-cluster runs splits via Preallocate.
    let scattered_sectors = BITMAP_PATCHES + 4;
    let total_clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    assert!(total_clusters > (scattered_sectors as u64 + 1) * CLUSTERS_PER_BITMAP_SECTOR);
    let mut writer = start(&mut image, boot, &mut scratch);
    let write_ref = writer.file_lifecycle(&mut image, root, "scattered-write", None, &NULL_DACL, 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    // Temporarily mark every cluster occupied except one free cluster in each
    // of scattered_sectors distinct bitmap sectors, then restore the rest after.
    let mut saved_bitmap = Vec::new();
    let mut free_lcns = Vec::new();
    {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut table).unwrap();
        let mut bitmap_raw = vec![0; record_of(boot)];
        volume.read_mft_record(&mft, system_record::BITMAP, &mut bitmap_raw).unwrap();
        let bitmap_record = MftRecord::parse(&mut bitmap_raw, boot.bytes_per_sector).unwrap();
        let bitmap = bitmap_record.stream(ATTR_DATA, &[]).unwrap();
        let bitmap_len = total_clusters.div_ceil(BITS_PER_BYTE);
        let mut original = vec![0_u8; bitmap_len as usize];
        volume.read_attribute(bitmap, 0, &mut original).unwrap();
        for sector in 1..=scattered_sectors as u64 {
            let first = sector * CLUSTERS_PER_BITMAP_SECTOR;
            let lcn = (first..first + CLUSTERS_PER_BITMAP_SECTOR)
                .find(|&lcn| original[(lcn / BITS_PER_BYTE) as usize] & (1 << (lcn % BITS_PER_BYTE)) == 0)
                .unwrap();
            free_lcns.push(lcn);
        }
        let mut modified = vec![0xff_u8; bitmap_len as usize];
        for &lcn in &free_lcns {
            modified[(lcn / BITS_PER_BYTE) as usize] &= !(1 << (lcn % BITS_PER_BYTE));
        }
        let mut offset = 0_u64;
        while offset < bitmap_len {
            let chunk = (bitmap_len - offset).min(cluster) as usize;
            let phys = physical(bitmap, boot, offset);
            saved_bitmap.push((phys, original[offset as usize..offset as usize + chunk].to_vec()));
            image.write_at(phys, &modified[offset as usize..offset as usize + chunk]).unwrap();
            offset += chunk as u64;
        }
        image.flush().unwrap();
    }
    let payload: Vec<u8> = (0..(BITMAP_PATCHES + 2) * cluster as usize).map(|i| (i % 251) as u8).collect();
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.write(&mut image, write_ref, 0, &payload, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();
    assert_eq!(read_resolved(&mut image, boot, write_ref), payload);
    // Restore the artificially masked bitmap bits (keeping the file's newly allocated bits set).
    {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut table).unwrap();
        let mut bitmap_raw = vec![0; record_of(boot)];
        volume.read_mft_record(&mft, system_record::BITMAP, &mut bitmap_raw).unwrap();
        let bitmap_record = MftRecord::parse(&mut bitmap_raw, boot.bytes_per_sector).unwrap();
        let bitmap = bitmap_record.stream(ATTR_DATA, &[]).unwrap();
        let bitmap_len = total_clusters.div_ceil(BITS_PER_BYTE);
        let mut current = vec![0_u8; bitmap_len as usize];
        volume.read_attribute(bitmap, 0, &mut current).unwrap();
        let mut cursor = 0_usize;
        for (phys, orig) in saved_bitmap {
            let mut merged = orig;
            for &lcn in &free_lcns {
                let byte = (lcn / BITS_PER_BYTE) as usize;
                let mask = 1_u8 << (lcn % BITS_PER_BYTE);
                if byte >= cursor && byte < cursor + merged.len() && current[byte] & mask != 0 {
                    merged[byte - cursor] |= mask;
                }
            }
            image.write_at(phys, &merged).unwrap();
            cursor += merged.len();
        }
        image.flush().unwrap();
    }
    drop(image);
    let checked = std::process::Command::new(&checker).arg("--check").arg(&path).output().unwrap();
    assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stdout));
    assert!(String::from_utf8_lossy(&checked.stdout).contains("audit_complete=1"));
    std::fs::remove_file(path).unwrap();
}

/// Trimming fragmented USN change history spanning more than BITMAP_PATCHES
/// bitmap sectors must advance incrementally instead of failing with NoSpace.
#[test]
#[ignore = "requires SLATE_LIFECYCLE_LARGE_SOURCE with a fresh 1 GiB volume and SLATE_NTFS_CHECKER"]
fn fragmented_usn_journal_trims_within_bitmap_budget() {
    use ntfs_rs::{
        allocation::{BITMAP_PATCHES, CLUSTERS_PER_BITMAP_SECTOR},
        bytes::p64,
        change_journal::{CONFIG_BYTES, ID_OFFSET, J_NAME, MAX_NAME},
        mft::{attribute_layout, file_reference, reference_number, system_record, Attribute, MftRecord, ATTR_DATA},
        record_edit as edit,
        replay::protect_mft_record,
        runlist::{DataRuns, Extent},
        volume::{mft_space_bytes, Volume},
        write_plan::plan_nonresident_overwrite,
    };
    const BITS_PER_BYTE: u64 = u8::BITS as u64;
    const DELTA_OFFSET: usize = 8;
    const JOURNAL_ID: u64 = 0x01d9_0000_0000_0001;

    fn physical(attribute: Attribute<'_>, boot: BootSector, offset: u64) -> u64 {
        let mut found = None;
        plan_nonresident_overwrite(attribute, boot, offset, 1, |span| {
            found = Some(span.physical_offset);
            Ok(())
        })
        .unwrap();
        found.unwrap()
    }

    let source = std::env::var("SLATE_LIFECYCLE_LARGE_SOURCE").unwrap();
    let checker = std::env::var("SLATE_NTFS_CHECKER").unwrap();
    let (mut image, path, boot) = open_copy(&source, "fragmented-usn-trim");
    let cluster = cluster_of(boot);
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut table = vec![0; mft_space_bytes(record_of(boot))];
    let mut raw = vec![0; record_of(boot)];
    let (root, extend) = {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut table).unwrap();
        volume.read_mft_record(&mft, system_record::ROOT, &mut raw).unwrap();
        let root_rec = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        let root = file_reference(system_record::ROOT, root_rec.sequence_number().unwrap()).unwrap();
        volume.read_mft_record(&mft, system_record::EXTEND, &mut raw).unwrap();
        let ext_rec = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        let extend = file_reference(system_record::EXTEND, ext_rec.sequence_number().unwrap()).unwrap();
        (root, extend)
    };

    let mut writer = start(&mut image, boot, &mut scratch);
    let usn_ref = writer.file_lifecycle(&mut image, extend, "$UsnJrnl", None, &NULL_DACL, 0, &mut scratch).unwrap();
    writer.finish(&mut image, &mut scratch).unwrap();

    // Populate $UsnJrnl with $Max and a sparse $J stream whose allocated runs
    // span more than BITMAP_PATCHES distinct $Bitmap sectors.
    let scattered_runs = BITMAP_PATCHES + 4;
    let total_clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    assert!(total_clusters > (scattered_runs as u64 + 1) * CLUSTERS_PER_BITMAP_SECTOR);
    let mut free_lcns = Vec::with_capacity(scattered_runs);
    {
        let mut bitmap_writes = Vec::new();
        let usn_num = reference_number(usn_ref);
        let rec_phys = {
            let mut volume = Volume::new(&mut image, boot).unwrap();
            let mft = volume.load_mft(&mut table).unwrap();
            let mut bitmap_raw = vec![0; record_of(boot)];
            volume.read_mft_record(&mft, system_record::BITMAP, &mut bitmap_raw).unwrap();
            let bitmap_record = MftRecord::parse(&mut bitmap_raw, boot.bytes_per_sector).unwrap();
            let bitmap = bitmap_record.stream(ATTR_DATA, &[]).unwrap();
            let bitmap_len = total_clusters.div_ceil(BITS_PER_BYTE);
            let mut bits = vec![0_u8; bitmap_len as usize];
            volume.read_attribute(bitmap, 0, &mut bits).unwrap();
            for sector in 1..=scattered_runs as u64 {
                let first = sector * CLUSTERS_PER_BITMAP_SECTOR;
                let lcn = (first..first + CLUSTERS_PER_BITMAP_SECTOR)
                    .find(|&lcn| bits[(lcn / BITS_PER_BYTE) as usize] & (1 << (lcn % BITS_PER_BYTE)) == 0)
                    .unwrap();
                bits[(lcn / BITS_PER_BYTE) as usize] |= 1 << (lcn % BITS_PER_BYTE);
                free_lcns.push(lcn);
            }
            let mut offset = 0_u64;
            while offset < bitmap_len {
                let chunk = (bitmap_len - offset).min(cluster) as usize;
                let phys = physical(bitmap, boot, offset);
                bitmap_writes.push((phys, bits[offset as usize..offset as usize + chunk].to_vec()));
                offset += chunk as u64;
            }
            volume.read_mft_record(&mft, usn_num, &mut raw).unwrap();
            let mft_data = mft.stream(ATTR_DATA, &[]).unwrap();
            physical(mft_data, boot, usn_num * u64::from(boot.record_bytes))
        };
        for (phys, bytes) in bitmap_writes {
            image.write_at(phys, &bytes).unwrap();
        }
        let zero_cluster = vec![0_u8; cluster as usize];
        for &lcn in &free_lcns {
            image.write_at(lcn * cluster, &zero_cluster).unwrap();
        }

        MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        if let Some(at) = edit::find(&raw, ATTR_DATA, &[]).unwrap() {
            edit::remove(&mut raw, at).unwrap();
        }
        let mut max_cfg = [0_u8; CONFIG_BYTES];
        p64(&mut max_cfg, 0, 2 * cluster).unwrap();
        p64(&mut max_cfg, DELTA_OFFSET, cluster).unwrap();
        p64(&mut max_cfg, ID_OFFSET, JOURNAL_ID).unwrap();
        let mut attr_buf = vec![0_u8; record_of(boot)];
        let max_len = edit::build_resident(ATTR_DATA, MAX_NAME, &max_cfg, &mut attr_buf).unwrap();
        edit::insert(&mut raw, &attr_buf[..max_len]).unwrap();

        let mut extents = Vec::with_capacity(scattered_runs + 1);
        extents.push(Extent { vcn: 0, lcn: None, len: 1 });
        for (i, &lcn) in free_lcns.iter().enumerate() {
            extents.push(Extent { vcn: 1 + i as u64, lcn: Some(lcn), len: 1 });
        }
        let logical_bytes = (extents.len() as u64) * cluster;
        let physical_bytes = (free_lcns.len() as u64) * cluster;
        let j_len = edit::build_nonresident(
            ATTR_DATA,
            J_NAME,
            &extents,
            logical_bytes,
            logical_bytes,
            logical_bytes,
            &mut attr_buf,
        )
        .unwrap();
        p64(&mut attr_buf[..j_len], attribute_layout::COMPRESSED_SIZE_OFFSET, physical_bytes).unwrap();
        edit::insert(&mut raw, &attr_buf[..j_len]).unwrap();
        protect_mft_record(&mut raw, boot.bytes_per_sector).unwrap();

        image.write_at(rec_phys, &raw).unwrap();
        image.flush().unwrap();
    }

    let mut writer = start(&mut image, boot, &mut scratch);
    assert!(writer.has_change_journal());
    for name in ["usn-a", "usn-b", "usn-c"] {
        writer.file_lifecycle(&mut image, root, name, None, &NULL_DACL, 0, &mut scratch).unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();

    // Verify incremental trimming retired the scattered head runs into a hole.
    {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mft = volume.load_mft(&mut table).unwrap();
        volume.read_mft_record(&mft, reference_number(usn_ref), &mut raw).unwrap();
        let rec = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        let stream = rec.stream(ATTR_DATA, J_NAME).unwrap();
        let first_run = DataRuns::new(stream.data_runs().unwrap(), 0).next().unwrap().unwrap();
        assert!(first_run.lcn.is_none());
        assert!(first_run.len > BITMAP_PATCHES as u64, "expected trimmed hole past head runs, got {}", first_run.len);
    }

    drop(image);
    let checked = std::process::Command::new(&checker).arg("--check").arg(&path).output().unwrap();
    assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stdout));
    assert!(String::from_utf8_lossy(&checked.stdout).contains("audit_complete=1"));
    std::fs::remove_file(path).unwrap();
}
