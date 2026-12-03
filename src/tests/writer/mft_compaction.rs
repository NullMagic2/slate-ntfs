//! Module: ntfs_rs::mft_growth::tests
//! Purpose: Capture every write and flush while compacting a live MFT tail.
//! Created: 2026-12-03
//! Architecture: Private image fixtures call the real compactor and export
//! interrupted states for recovery, content checks and Windows validation.

use super::super::{
    batch::BATCH_BYTES,
    boot::BootSector,
    mft::system_record,
    runlist::{DataRuns, Extent},
};
use super::*;
use std::{
    boxed::Box,
    fs,
    io::{Seek, SeekFrom, Write},
    path::Path,
    vec,
    vec::Vec,
};

const WITNESS_FILES: usize = 36;
const TAIL_CLUSTERS: u64 = 3;
const NULL_DACL: [u8; 20] = [1, 0, 4, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const FIXTURE_PAYLOAD: &[u8] = b"retained across MFT tail compaction\n";

struct Image {
    bytes: Vec<u8>,
    held: Vec<(u64, Vec<u8>)>,
    trace: Vec<Option<(u64, Vec<u8>)>>,
}

impl ReadAt for Image {
    fn read_exact_at(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        out.copy_from_slice(&self.bytes[at as usize..at as usize + out.len()]);
        for (offset, bytes) in &self.held {
            let from = at.max(*offset);
            let to = (at + out.len() as u64).min(offset + bytes.len() as u64);
            if from < to {
                out[(from - at) as usize..(to - at) as usize]
                    .copy_from_slice(&bytes[(from - offset) as usize..(to - offset) as usize]);
            }
        }
        Ok(())
    }
}

impl WriteIo for Image {
    fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<()> {
        self.bytes[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        self.trace.push(Some((at, bytes.to_vec())));
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.trace.push(None);
        Ok(())
    }

    fn hold_at(&mut self, at: u64, bytes: &[u8], _: bool) -> Result<()> {
        self.held.retain(|(offset, _)| *offset != at);
        self.held.push((at, bytes.to_vec()));
        Ok(())
    }

    fn release_at(&mut self, at: u64, _: usize) {
        self.held.retain(|(offset, _)| *offset != at);
    }
}

fn export_image(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap();
    file.set_len(bytes.len() as u64).unwrap();
    for (index, chunk) in bytes.chunks(IO_CHUNK).enumerate() {
        if chunk.iter().any(|byte| *byte != 0) {
            file.seek(SeekFrom::Start((index * IO_CHUNK) as u64)).unwrap();
            file.write_all(chunk).unwrap();
        }
    }
}

fn start(image: &mut Image, boot: BootSector, scratch: &mut [u8]) -> Writer {
    let mut writer = Writer::prepare(image, boot, scratch).unwrap();
    writer.attach_batch(Box::leak(vec![0; BATCH_BYTES].into_boxed_slice())).unwrap();
    writer.initialize(image, scratch).unwrap();
    writer
}

fn scatter_tail(image: &mut Image, boot: BootSector, live_tail_record: u64) {
    let record_bytes = boot.record_bytes as usize;
    let cluster = u64::from(boot.cluster_bytes);
    let first = boot.mft_lcn * cluster;
    let mut zero = image.bytes[first as usize..first as usize + record_bytes].to_vec();
    let record = MftRecord::parse(&mut zero, boot.bytes_per_sector).unwrap();
    let data = record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
    let runs = DataRuns::new(data.data_runs().unwrap(), 0).collect::<Result<Vec<_>>>().unwrap();
    let original = *runs.last().unwrap();
    assert!(original.len > TAIL_CLUSTERS);
    let live_vcn = live_tail_record * u64::from(boot.record_bytes) / cluster;
    assert!(live_vcn >= original.vcn + original.len - TAIL_CLUSTERS);
    assert!(live_vcn < original.vcn + original.len);
    let sizes = (data.allocated_size().unwrap(), data.data_size().unwrap(), data.initialized_size().unwrap());
    let id = data.id;
    let mut mapping = runs[..runs.len() - 1].to_vec();
    mapping.push(Extent { len: original.len - TAIL_CLUSTERS, ..original });
    let bitmap_at = first + system_record::BITMAP * u64::from(boot.record_bytes);
    let mut bitmap_record = image.bytes[bitmap_at as usize..bitmap_at as usize + record_bytes].to_vec();
    let record = MftRecord::parse(&mut bitmap_record, boot.bytes_per_sector).unwrap();
    let bitmap = record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
    let bitmap_runs = DataRuns::new(bitmap.data_runs().unwrap(), 0).collect::<Result<Vec<_>>>().unwrap();
    assert_eq!(bitmap_runs.len(), 1);
    let bits_at = bitmap_runs[0].lcn.unwrap() * cluster;
    let mut candidate = boot.total_sectors / u64::from(boot.sectors_per_cluster) / 2;
    for index in 0..TAIL_CLUSTERS {
        let relative = original.len - TAIL_CLUSTERS + index;
        let vcn = original.vcn + relative;
        let old = original.lcn.unwrap() + relative;
        while image.bytes[(bits_at + candidate / u64::from(u8::BITS)) as usize]
            & (1 << (candidate % u64::from(u8::BITS)))
            != 0
        {
            candidate += 1;
        }
        let source = (old * cluster) as usize;
        let target = (candidate * cluster) as usize;
        image.bytes.copy_within(source..source + cluster as usize, target);
        image.bytes[(bits_at + old / u64::from(u8::BITS)) as usize] &= !(1 << (old % u64::from(u8::BITS)));
        image.bytes[(bits_at + candidate / u64::from(u8::BITS)) as usize] |= 1 << (candidate % u64::from(u8::BITS));
        mapping.push(Extent { vcn, len: 1, lcn: Some(candidate) });
        candidate += TAIL_CLUSTERS;
    }
    let at = record_edit::require(&zero, ATTR_DATA, &[]).unwrap();
    record_edit::remove(&mut zero, at).unwrap();
    let mut attribute = vec![0; record_bytes];
    let length =
        record_edit::build_nonresident(ATTR_DATA, &[], &mapping, sizes.0, sizes.1, sizes.2, &mut attribute).unwrap();
    record_edit::p16(&mut attribute, super::super::mft::attribute_layout::ID_OFFSET, id).unwrap();
    record_edit::insert(&mut zero, &attribute[..length]).unwrap();
    protect_mft_record(&mut zero, boot.bytes_per_sector).unwrap();
    image.bytes[first as usize..first as usize + record_bytes].copy_from_slice(&zero);
    let mirror = (boot.mft_mirror_lcn * cluster) as usize;
    image.bytes[mirror..mirror + record_bytes].copy_from_slice(&zero);
}

#[test]
#[ignore = "requires SLATE_COMPACTION_SOURCE and a new SLATE_COMPACTION_OUTPUT directory"]
fn every_tail_compaction_write_and_flush() {
    let source = std::env::var_os("SLATE_COMPACTION_SOURCE").unwrap();
    let output = std::env::var_os("SLATE_COMPACTION_OUTPUT").unwrap();
    let output = Path::new(&output);
    fs::create_dir(output).unwrap();
    let mut image = Image { bytes: fs::read(source).unwrap(), held: Vec::new(), trace: Vec::new() };
    let boot = BootSector::parse(&image.bytes).unwrap();
    let root = {
        let mut volume = Volume::new(&mut image, boot).unwrap();
        let mut table = vec![0; super::super::volume::mft_space_bytes(boot.record_bytes as usize)];
        let mft = volume.load_mft(&mut table).unwrap();
        let mut raw = vec![0; boot.record_bytes as usize];
        volume.read_mft_record(&mft, system_record::ROOT, &mut raw).unwrap();
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector).unwrap();
        super::super::mft::file_reference(system_record::ROOT, record.sequence_number().unwrap()).unwrap()
    };
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut writer = start(&mut image, boot, &mut scratch);
    let mut live_tail_record = 0;
    for index in 0..WITNESS_FILES {
        if index == WITNESS_FILES - 1 {
            writer.checkpoint(&mut image, &mut scratch).unwrap();
            let at = (boot.mft_lcn * u64::from(boot.cluster_bytes)) as usize;
            let mut zero = image.bytes[at..at + boot.record_bytes as usize].to_vec();
            let record = MftRecord::parse(&mut zero, boot.bytes_per_sector).unwrap();
            let data = record.local_attribute(ATTR_DATA, &[]).unwrap().unwrap();
            live_tail_record = data.initialized_size().unwrap() / u64::from(boot.record_bytes) - 1;
            writer.next_record = live_tail_record;
        }
        let name = std::format!("tail-witness-{index:02}.bin");
        let reference = writer.file_lifecycle(&mut image, root, &name, None, &NULL_DACL, 0, &mut scratch).unwrap();
        if index == WITNESS_FILES - 1 {
            assert_eq!(super::super::mft::reference_number(reference), live_tail_record);
        }
        writer.write(&mut image, reference, 0, FIXTURE_PAYLOAD, &mut scratch).unwrap();
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    scatter_tail(&mut image, boot, live_tail_record);
    export_image(&output.join("fragmented.img"), &image.bytes);
    let mut writer = start(&mut image, boot, &mut scratch);
    writer.checkpoint(&mut image, &mut scratch).unwrap();
    let mut visible = image.bytes.clone();
    let mut durable = visible.clone();
    image.trace.clear();
    writer.compact_mft_tail(&mut image, &mut scratch).unwrap();
    assert!(image.held.is_empty());
    let writes = image.trace.iter().filter(|event| event.is_some()).count();
    let boundaries = image.trace.len();
    assert!(writes > TAIL_CLUSTERS as usize);
    export_image(&output.join("cut-0000.img"), &durable);
    for (point, event) in image.trace.iter().enumerate() {
        match event {
            Some((at, bytes)) => visible[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes),
            None => durable.copy_from_slice(&visible),
        }
        export_image(&output.join(std::format!("cut-{:04}.img", point + 1)), &visible);
    }
    writer.finish(&mut image, &mut scratch).unwrap();
    export_image(&output.join("complete.img"), &image.bytes);
    std::eprintln!("PASS MFT tail compaction captured {boundaries} boundaries ({writes} writes); live tail record {live_tail_record}");
}
