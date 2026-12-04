//! Module: slate_ntfs_tools::recovery_io::evidence
//! Purpose: Export raw physical evidence for unrecoverable NTFS structural conflicts.
//! Created: 2026-12-03
//! Architecture: Read-only child of recovery_io that locates the first MFT or
//!     reserved system-file conflict without a unique reconstruction and writes
//!     its checksummed raw extents to an external report file.

use super::*;

struct EvidenceSpan {
    label: String,
    physical: u64,
    length: u64,
}

struct UnrecoverableEvidence {
    code: &'static str,
    detail: String,
    spans: Vec<EvidenceSpan>,
}

fn mft_evidence_spans(
    data: Attribute<'_>,
    boot: ntfs_rs::boot::BootSector,
    number: u64,
    label: &str,
    spans: &mut Vec<EvidenceSpan>,
) -> io::Result<()> {
    plan_nonresident_overwrite(
        data,
        boot,
        number.checked_mul(u64::from(boot.record_bytes)).ok_or_else(|| reject("evidence offset overflow"))?,
        u64::from(boot.record_bytes),
        |span| {
            spans.push(EvidenceSpan { label: label.to_owned(), physical: span.physical_offset, length: span.length });
            Ok(())
        },
    )
    .map(|_| ())
    .map_err(invalid)
}

// Produce evidence for the first issue which has no unique reconstruction.
// The physical bytes stay on the source; this report is an external copy with
// exact offsets, so a later recovery attempt can revisit the refused choice.
fn unrecoverable_evidence(source: &Path) -> io::Result<UnrecoverableEvidence> {
    use ntfs_rs::runlist::DataRuns;
    let mut volume = checker::open_volume(source)?;
    let boot = volume.boot;
    let source_bytes = crate::linux::open_image(source)?.metadata()?.len();
    let logical = match checker::consistency::mft_image(&mut volume) {
        Ok(image) => image,
        Err(error) => {
            let mut spans = Vec::new();
            for (label, lcn) in [("mft-zero", boot.mft_lcn), ("mft-zero-mirror", boot.mft_mirror_lcn)] {
                let physical =
                    lcn.checked_mul(u64::from(boot.cluster_bytes)).ok_or_else(|| reject("evidence offset overflow"))?;
                if physical.checked_add(u64::from(boot.record_bytes)).is_some_and(|end| end <= source_bytes) {
                    spans.push(EvidenceSpan {
                        label: label.to_owned(),
                        physical,
                        length: u64::from(boot.record_bytes),
                    });
                }
            }
            return Ok(UnrecoverableEvidence {
                code: "unresolved-mft-bootstrap",
                detail: format!("validated MFT mapping unavailable: {error}"),
                spans,
            });
        }
    };
    let mft = MftRecord::from_decoded(&logical)?;
    let data = mft.stream(ATTR_DATA, &[])?;
    let bitmap = mft.stream(ATTR_BITMAP, &[])?;
    let initialized = data.initialized_size()?;
    if initialized % u64::from(boot.record_bytes) != 0 {
        return Err(reject("MFT record count is not integral"));
    }
    let slots = initialized / u64::from(boot.record_bytes);
    let mut bits = (u64::MAX, [0; BITMAP_CACHE_BYTES]);
    let mut raw = vec![0; boot.record_bytes as usize];
    for number in 0..slots {
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        let read = volume.read_mft_record(&mft, number, &mut raw);
        let in_use = read.is_ok() && raw.get(..4) == Some(b"FILE") && ntfs_rs::bytes::u16_at(&raw, 22)? & 1 != 0;
        let decoded = if read.is_ok() && in_use {
            decode_repair_record(&raw, boot.bytes_per_sector).map(|_| ())
        } else {
            Err(reject("allocated record is unreadable or not in use"))
        };
        if let Err(error) = decoded {
            let mut spans = Vec::new();
            mft_evidence_spans(data, boot, number, &format!("mft-record-{number}"), &mut spans)?;
            let mirror_count = boot.mirrored_bytes() / u64::from(boot.record_bytes);
            if number < mirror_count {
                let physical =
                    boot.mft_mirror_lcn * u64::from(boot.cluster_bytes) + number * u64::from(boot.record_bytes);
                spans.push(EvidenceSpan {
                    label: format!("mft-mirror-record-{number}"),
                    physical,
                    length: u64::from(boot.record_bytes),
                });
            }
            return Ok(UnrecoverableEvidence {
                code: "unrecoverable-mft-record",
                detail: format!("allocated record {number} has no trustworthy decoded contents: {error}"),
                spans,
            });
        }
    }
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let mut runs = checker::consistency::DiskInventory::new();
    for number in 0..slots {
        if !bitmap_bit(&mut volume, bitmap, number, slots, &mut bits)? {
            continue;
        }
        volume.read_mft_record(&mft, number, &mut raw)?;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let owner =
            if record.base_file_reference()? == 0 { number } else { reference_number(record.base_file_reference()?) };
        if !matches!(owner, 0 | 1 | 2 | 6 | 7 | 8) {
            continue;
        }
        for item in record.attributes() {
            let attr = item?;
            if !attr.nonresident {
                continue;
            }
            for run in DataRuns::new(attr.data_runs()?, attr.first_vcn()?) {
                let run = run?;
                if let Some(lcn) = run.lcn {
                    let end = lcn
                        .checked_add(run.len)
                        .filter(|end| *end <= clusters)
                        .ok_or_else(|| reject("reserved evidence extent lies outside volume"))?;
                    runs.push([lcn, end, number, u64::from(attr.id)])?;
                }
            }
        }
    }
    let mut runs = std::io::BufReader::new(runs.finish()?);
    let mut active = None::<[u64; 4]>;
    while let Some(run) = checker::consistency::inventory_next(&mut runs)? {
        if let Some(previous) = active {
            if run[0] < previous[1] {
                let start = run[0] * u64::from(boot.cluster_bytes);
                let length = (run[1].min(previous[1]) - run[0]) * u64::from(boot.cluster_bytes);
                let mut spans = vec![EvidenceSpan { label: "shared-clusters".to_owned(), physical: start, length }];
                mft_evidence_spans(data, boot, previous[2], "first-owner-record", &mut spans)?;
                if run[2] != previous[2] {
                    mft_evidence_spans(data, boot, run[2], "second-owner-record", &mut spans)?;
                }
                return Ok(UnrecoverableEvidence {
                    code: "unresolved-reserved-crosslink",
                    detail: format!(
                        "LCNs {}..{} are claimed by record {} attribute {} and record {} attribute {}; no independent contents establish both owners",
                        run[0],
                        run[1].min(previous[1]),
                        previous[2],
                        previous[3],
                        run[2],
                        run[3]
                    ),
                    spans,
                });
            }
            if run[1] > previous[1] {
                active = Some(run);
            }
        } else {
            active = Some(run);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no unrecoverable MFT record or reserved system-file cross-link was found",
    ))
}

/// Copy the first unrecoverable issue's exact raw evidence to a new text file.
/// This never changes the source image or calls the repair writer.
pub fn export_repair_evidence(source: &Path, destination: &Path) -> io::Result<()> {
    let initial = std::fs::metadata(source)?;
    if !initial.is_file() {
        return Err(reject("evidence export requires an offline regular image"));
    }
    let issue = unrecoverable_evidence(source)?;
    let mut input = crate::linux::open_image(source)?;
    let identity = input.metadata()?;
    if identity.len() != initial.len() || identity.modified()? != initial.modified()? {
        return Err(reject("source changed during evidence scan"));
    }
    for span in &issue.spans {
        if span.physical.checked_add(span.length).is_none_or(|end| end > identity.len()) {
            return Err(reject("evidence span lies outside the source"));
        }
    }
    let mut output = OpenOptions::new().write(true).create_new(true).open(destination)?;
    writeln!(output, "slate_ntfs_evidence_version=1")?;
    writeln!(output, "source_bytes={}", identity.len())?;
    writeln!(output, "issue={}", issue.code)?;
    writeln!(output, "detail={}", issue.detail)?;
    for span in issue.spans {
        writeln!(output, "span={} physical={} length={}", span.label, span.physical, span.length)?;
        input.seek(SeekFrom::Start(span.physical))?;
        let mut remaining = span.length;
        let mut crc = 0;
        let mut buffer = [0_u8; 4096];
        while remaining != 0 {
            let n = remaining.min(buffer.len() as u64) as usize;
            input.read_exact(&mut buffer[..n])?;
            crc = repair_checksum(crc, &buffer[..n]);
            for line in buffer[..n].chunks(64) {
                for byte in line {
                    write!(output, "{byte:02x}")?;
                }
                writeln!(output)?;
            }
            remaining -= n as u64;
        }
        writeln!(output, "crc64_ecma={crc:016x}")?;
    }
    if input.metadata()?.len() != identity.len() || input.metadata()?.modified()? != identity.modified()? {
        return Err(reject("source changed during evidence export; report must be treated as incomplete"));
    }
    writeln!(output, "source_unchanged=1")?;
    output.sync_all()?;
    Ok(())
}
