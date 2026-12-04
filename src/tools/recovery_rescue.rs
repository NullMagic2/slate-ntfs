//! Module: slate_ntfs_tools::recovery_io::rescue
//! Purpose: Capture bad-sector rescue archives and run archive-backed recovery.
//! Created: 2026-12-03
//! Architecture: Child of recovery_io that owns sector-rescue archives, loss maps
//!     and archive-to-image recovery while sharing structural planning and surface scans.

use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

use super::*;

fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(PRIVATE_FILE_MODE)
        .open(path)
}

fn write_hex_or_dash(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return output.write_all(b"-");
    }
    for byte in bytes {
        write!(output, "{byte:02x}")?;
    }
    Ok(())
}

// Saved good bytes remain authoritative when the source becomes unreadable.
// Every newly confirmed failed interval is staged for durable error history.
pub(super) fn verify_rescue_payload<R: Read + Seek>(
    input: &mut R,
    offset: u64,
    saved: &[u8],
    sector: u32,
    failed: &mut dyn FnMut(u64, u64) -> io::Result<()>,
) -> io::Result<()> {
    for (index, saved) in saved.chunks(sector as usize).enumerate() {
        let at = offset + index as u64 * u64::from(sector);
        scan_surface_reader(
            input,
            at..at + u64::from(sector),
            sector,
            &mut |_, current| {
                if current != saved {
                    return Err(reject("rescue source changed; retained data preserved"));
                }
                Ok(())
            },
            failed,
            &mut |_| {},
        )?;
    }
    Ok(())
}

pub(super) const RESCUE_HEADER_BYTES: usize = 72;
pub(super) const RESCUE_IDENTITY_START: usize = 16;
pub(super) const RESCUE_IDENTITY_END: usize = 40;
pub(super) const RESCUE_CHECKSUM_OFFSET: usize = RESCUE_HEADER_BYTES - std::mem::size_of::<u64>();
pub(super) const RESCUE_READABLE_OUTCOME: u8 = 1;
pub(super) const RESCUE_FAILED_OUTCOME: u8 = 5;

// Device-node identities may change between boots. Only a protected scheduled
// job can authorize that difference; retain the captured header and checksum.
pub(super) fn rescue_header_matches(captured: &[u8], expected: &[u8], scheduled_identity: bool) -> io::Result<bool> {
    if captured.len() != RESCUE_HEADER_BYTES || expected.len() != RESCUE_HEADER_BYTES {
        return Ok(false);
    }
    if repair_checksum(0, &captured[..RESCUE_CHECKSUM_OFFSET]) != u64_at(captured, RESCUE_CHECKSUM_OFFSET)? {
        return Ok(false);
    }
    Ok(captured == expected
        || (scheduled_identity
            && captured[..RESCUE_IDENTITY_START] == expected[..RESCUE_IDENTITY_START]
            && captured[RESCUE_IDENTITY_END..RESCUE_CHECKSUM_OFFSET]
                == expected[RESCUE_IDENTITY_END..RESCUE_CHECKSUM_OFFSET]))
}

/// Preserve readable sectors in an external, checksummed rescue archive.
/// The archive is NOT a mountable volume: failed ranges have explicit records
/// and no fabricated payload. Resume authenticates the archive and retries only
/// ranges without a durable good copy. Returns the unresolved 512-byte sectors.
pub fn rescue_to_with_progress(
    source: &Path,
    archive: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<u64> {
    capture_surface(source, archive, resume, false, progress)
}

// Reassessment always obtains a fresh full classification. Retained payload
// still authorizes data recovery, but cannot replace a current surface read.
pub(super) fn capture_surface(
    source: &Path,
    archive: &Path,
    resume: bool,
    reassess: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<u64> {
    let (mut input, length, sector) = open_surface_source(source)?;
    let identity = input.metadata()?;
    let parent = crate::linux::open_parent_directory(archive)?;
    if identity.file_type().is_block_device() && parent.metadata()?.dev() == identity.rdev() {
        return Err(reject("rescue archive must reside outside the damaged device"));
    }
    let mut expected = b"SLTRSC01".to_vec();
    for word in [
        length,
        identity.dev(),
        identity.ino(),
        identity.rdev(),
        if identity.is_file() { identity.mtime() as u64 } else { 0 },
        if identity.is_file() { identity.mtime_nsec() as u64 } else { 0 },
        u64::from(sector),
    ] {
        expected.extend_from_slice(&word.to_le_bytes());
    }
    expected.extend_from_slice(&repair_checksum(0, &expected).to_le_bytes());
    let mut options = OpenOptions::new();
    options.read(true).write(true).custom_flags(libc::O_NOFOLLOW).mode(PRIVATE_FILE_MODE);
    if !resume {
        options.create_new(true);
    }
    let mut output = options.open(archive)?;
    let meta = crate::linux::verify_private_file(&output, "unsafe rescue archive")?;
    if (meta.dev(), meta.ino()) == (identity.dev(), identity.ino()) {
        return Err(reject("unsafe rescue archive"));
    }
    crate::linux::try_lock_file(&output, true)?;
    if resume {
        let mut header = vec![0; expected.len()];
        output.read_exact(&mut header)?;
        let scheduled_identity =
            identity.file_type().is_block_device() && crate::boot_repair::authorized_identity(&input)?;
        if !rescue_header_matches(&header, &expected, scheduled_identity)? {
            return Err(reject("rescue archive source identity/geometry mismatch"));
        }
    } else {
        output.write_all(&expected)?;
        output.sync_all()?;
        parent.sync_all()?;
    }
    let total = length / 512;
    let mut coverage = checker::consistency::scratch_file()?;
    coverage.set_len(total.div_ceil(8))?;
    // A sparse disk bitmap records durable good sectors; it is never held in RAM.
    fn covered(file: &mut File, offset: u64, bytes: u64, mark: bool) -> io::Result<u64> {
        let first = offset / 512;
        let end = first + bytes / 512;
        let start = first / 8;
        let size = (end.div_ceil(8) - start) as usize;
        let mut bits = [0_u8; 17];
        if size > bits.len() {
            return Err(reject("rescue coverage range too large"));
        }
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut bits[..size])?;
        let mut count = 0;
        for bit in first..end {
            let index = (bit / 8 - start) as usize;
            let mask = 1 << (bit % 8);
            if bits[index] & mask != 0 {
                count += 1;
            }
            if mark {
                bits[index] |= mask;
            }
        }
        if mark {
            file.seek(SeekFrom::Start(start))?;
            file.write_all(&bits[..size])?;
        }
        Ok(count)
    }
    let mut buffer = [0; 65536];
    let mut recovered = 0;
    let archive_length = output.metadata()?.len();
    let mut error_history = checker::consistency::DiskInventory::new();
    let mut reassessment_retry = false;
    let mut position = expected.len() as u64;
    // Only an incomplete trailing append is truncated. A complete record with
    // a bad checksum is evidence of corruption, and is retained/refused.
    while position < archive_length {
        if archive_length - position < 32 {
            output.set_len(position)?;
            output.sync_all()?;
            break;
        }
        output.seek(SeekFrom::Start(position))?;
        let mut header = [0; 32];
        output.read_exact(&mut header)?;
        let offset = u64_at(&header, 0)?;
        let size = u64_at(&header, 8)?;
        let status = u64_at(&header, 16)?;
        if size == 0
            || size > 65536
            || size % u64::from(sector) != 0
            || offset % u64::from(sector) != 0
            || offset.checked_add(size).is_none_or(|end| end > length)
            || ![0, 5].contains(&status)
        {
            return Err(reject("invalid rescue archive range/status"));
        }
        let payload = if status == 0 { size as usize } else { 0 };
        if archive_length - position - 32 < payload as u64 {
            output.set_len(position)?;
            output.sync_all()?;
            break;
        }
        output.read_exact(&mut buffer[..payload])?;
        let crc = repair_checksum(repair_checksum(0, &header[..24]), &buffer[..payload]);
        if crc != u64_at(&header, 24)? {
            return Err(reject("rescue record checksum mismatch; archive preserved"));
        }
        reassessment_retry |= reassess && status == u64::from(RESCUE_FAILED_OUTCOME);
        if status == 0 {
            // Device identity alone cannot prove that another OS did not write
            // the volume between rescue attempts. Compare every still-readable
            // sector with its retained copy while the source claim is held.
            verify_rescue_payload(&mut input, offset, &buffer[..payload], sector, &mut |at, bytes| {
                error_history.push([at, bytes, 0, 0])
            })?;
            recovered += size / 512 - covered(&mut coverage, offset, size, true)?;
        }
        position += 32 + payload as u64;
    }
    output.seek(SeekFrom::End(0))?;
    // Retained good bytes remain authority, but a later failed source read is
    // also durable evidence for cluster retirement. Validate old records first.
    let mut history = error_history.finish()?;
    while let Some(row) = checker::consistency::inventory_next(&mut history)? {
        reassessment_retry |= reassess;
        let mut entry = Vec::with_capacity(32);
        for word in [row[0], row[1], 5] {
            entry.extend_from_slice(&word.to_le_bytes());
        }
        entry.extend_from_slice(&repair_checksum(0, &entry).to_le_bytes());
        output.write_all(&entry)?;
    }
    output.sync_all()?;
    progress(RepairProgress::new(Phase::Copy, recovered, total));
    fn append_entry(
        output: &mut File,
        coverage: &mut File,
        recovered: &mut u64,
        at: u64,
        size: u64,
        payload: &[u8],
    ) -> io::Result<()> {
        let status = if payload.is_empty() { 5_u64 } else { 0 };
        let mut entry = Vec::with_capacity(32);
        for word in [at, size, status] {
            entry.extend_from_slice(&word.to_le_bytes());
        }
        entry.extend_from_slice(&repair_checksum(repair_checksum(0, &entry), payload).to_le_bytes());
        output.write_all(&entry)?;
        output.write_all(payload)?;
        output.sync_all()?;
        if status == 0 {
            *recovered += size / 512 - covered(coverage, at, size, true)?;
        }
        Ok(())
    }
    let mut offset = 0;
    while offset < length {
        let size = (length - offset).min(buffer.len() as u64);
        let good = if reassessment_retry { 0 } else { covered(&mut coverage, offset, size, false)? };
        if good != size / 512 {
            let stride = if good == 0 { size } else { u64::from(sector) };
            let mut at = offset;
            while at < offset + size {
                if reassessment_retry || covered(&mut coverage, at, stride, false)? != stride / 512 {
                    // Both callbacks write the same archive in scanner order.
                    // A borrowed tuple keeps their shared state local and small.
                    let state = std::cell::RefCell::new((&mut output, &mut coverage, &mut recovered));
                    scan_surface_reader(
                        &mut input,
                        at..at + stride,
                        sector,
                        &mut |physical, bytes| {
                            for (index, bytes) in bytes.chunks(65536).enumerate() {
                                let mut state = state.borrow_mut();
                                let (output, coverage, recovered) = &mut *state;
                                append_entry(
                                    output,
                                    coverage,
                                    recovered,
                                    physical + index as u64 * 65536,
                                    bytes.len() as u64,
                                    bytes,
                                )?;
                            }
                            Ok(())
                        },
                        &mut |physical, bytes| {
                            let mut done = 0;
                            while done < bytes {
                                let size = (bytes - done).min(65536);
                                let mut state = state.borrow_mut();
                                let (output, coverage, recovered) = &mut *state;
                                append_entry(output, coverage, recovered, physical + done, size, &[])?;
                                done += size;
                            }
                            Ok(())
                        },
                        &mut |_| {},
                    )?;
                    progress(RepairProgress::new(Phase::Copy, recovered, total));
                }
                at += stride;
            }
        }
        offset += size;
    }
    let now = input.metadata()?;
    if identity.is_file()
        && (now.len(), now.mtime(), now.mtime_nsec()) != (identity.len(), identity.mtime(), identity.mtime_nsec())
    {
        return Err(reject("source changed during rescue; archive retained for review"));
    }
    let path_identity = std::fs::metadata(source)?;
    if image_length(&input)? != length
        || (now.dev(), now.ino(), now.rdev(), now.ctime(), now.ctime_nsec())
            != (identity.dev(), identity.ino(), identity.rdev(), identity.ctime(), identity.ctime_nsec())
        || (path_identity.dev(), path_identity.ino(), path_identity.rdev())
            != (identity.dev(), identity.ino(), identity.rdev())
    {
        return Err(reject("source identity changed during rescue; archive retained"));
    }
    output.sync_all()?;
    progress(RepairProgress::new(if recovered == total { Phase::Complete } else { Phase::Failed }, recovered, total));
    Ok(total - recovered)
}

/// Extract a complete sector rescue archive to a new image. An incomplete
/// archive remains evidence, not a filesystem image: missing sectors are never
/// silently represented by sparse-file zeros. The final name is published only
/// after every sector, duplicate and checksum has been checked twice.
pub fn extract_rescue_to(archive: &Path, destination: &Path) -> io::Result<u64> {
    extract_rescue_image(archive, destination, false).map(|image| image.good_sectors)
}

pub(super) struct RescueImage {
    good_sectors: u64,
    sector: u64,
    length: u64,
    locations: File,
    archive_header: [u8; 72],
    archive_checksum: u64,
}

// Missing bytes are allowed only in private recovery scratch. Its caller must
// prove their ownership and publish an explicit loss map before any final image.
pub(super) fn extract_rescue_image(archive: &Path, destination: &Path, allow_missing: bool) -> io::Result<RescueImage> {
    extract_rescue_file(open_nofollow_read(archive)?, destination, allow_missing)
}

pub(super) fn extract_rescue_file(mut input: File, destination: &Path, allow_missing: bool) -> io::Result<RescueImage> {
    // Each hook models an interruption immediately after a publication step.
    // It is inert unless the disposable-image matrix explicitly enables it.
    let stop_after = std::env::var("SLATE_NTFS_TEST_RESCUE_STOP_AFTER")
        .ok()
        .map(|value| value.parse::<u8>().map_err(|_| reject("invalid rescue stop point")))
        .transpose()?;
    let stop = |step| -> io::Result<()> {
        if stop_after == Some(step) {
            Err(reject("injected rescue publication interruption"))
        } else {
            Ok(())
        }
    };
    input.seek(SeekFrom::Start(0))?;
    if !input.metadata()?.is_file() {
        return Err(reject("rescue archive must be a regular file"));
    }
    let mut header = [0_u8; 72];
    input.read_exact(&mut header)?;
    if &header[..8] != b"SLTRSC01" || repair_checksum(0, &header[..64]) != u64_at(&header, 64)? {
        return Err(reject("invalid rescue archive header"));
    }
    let length = u64_at(&header, 8)?;
    let sector = u64_at(&header, 56)?;
    if length == 0 || !(512..=65536).contains(&sector) || !sector.is_power_of_two() || length % sector != 0 {
        return Err(reject("invalid rescue archive geometry"));
    }
    let total = length / sector;
    let mut locations = checker::consistency::scratch_file()?;
    locations.set_len(total.checked_mul(8).ok_or_else(|| reject("rescue map overflow"))?)?;
    let archive_length = input.metadata()?.len();
    let mut first_pass_crc = 0_u64;
    let mut good = 0_u64;
    for pass in 0..2 {
        input.seek(SeekFrom::Start(72))?;
        let mut position = 72_u64;
        let mut pass_crc = 0_u64;
        let mut buffer = [0_u8; 65536];
        while position < archive_length {
            if archive_length - position < 32 {
                return Err(reject("incomplete rescue archive tail"));
            }
            let mut entry = [0_u8; 32];
            input.read_exact(&mut entry)?;
            let offset = u64_at(&entry, 0)?;
            let size = u64_at(&entry, 8)?;
            let status = u64_at(&entry, 16)?;
            if size == 0
                || size > 65536
                || size % sector != 0
                || offset % sector != 0
                || offset.checked_add(size).is_none_or(|end| end > length)
                || ![0, 5].contains(&status)
            {
                return Err(reject("invalid rescue archive entry"));
            }
            let payload = if status == 0 { size as usize } else { 0 };
            if archive_length - position - 32 < payload as u64 {
                return Err(reject("incomplete rescue archive payload"));
            }
            input.read_exact(&mut buffer[..payload])?;
            if repair_checksum(repair_checksum(0, &entry[..24]), &buffer[..payload]) != u64_at(&entry, 24)? {
                return Err(reject("rescue archive checksum mismatch"));
            }
            pass_crc = repair_checksum(pass_crc, &entry);
            pass_crc = repair_checksum(pass_crc, &buffer[..payload]);
            if status == 0 {
                for (index, bytes) in buffer[..payload].chunks(sector as usize).enumerate() {
                    let sector_number = offset / sector + index as u64;
                    locations.seek(SeekFrom::Start(sector_number * 8))?;
                    let mut saved = [0_u8; 8];
                    locations.read_exact(&mut saved)?;
                    let previous = u64::from_le_bytes(saved);
                    if previous == 0 || previous == u64::MAX {
                        if pass == 0 {
                            locations.seek(SeekFrom::Current(-8))?;
                            locations.write_all(&(position + 33 + index as u64 * sector).to_le_bytes())?;
                            good += 1;
                        } else {
                            return Err(reject("rescue archive changed during extraction"));
                        }
                    } else if pass == 0 {
                        let next = input.stream_position()?;
                        input.seek(SeekFrom::Start(previous - 1))?;
                        let mut original = vec![0_u8; sector as usize];
                        input.read_exact(&mut original)?;
                        input.seek(SeekFrom::Start(next))?;
                        if original != bytes {
                            return Err(reject("conflicting rescue copies of one sector"));
                        }
                    }
                }
            }
            if status == 5 && pass == 0 {
                for number in offset / sector..(offset + size) / sector {
                    locations.seek(SeekFrom::Start(number * 8))?;
                    let mut saved = [0; 8];
                    locations.read_exact(&mut saved)?;
                    if saved == [0; 8] {
                        locations.seek(SeekFrom::Current(-8))?;
                        locations.write_all(&u64::MAX.to_le_bytes())?;
                    }
                }
            }
            position += 32 + payload as u64;
        }
        if pass == 0 {
            first_pass_crc = pass_crc;
            if good != total && !allow_missing {
                return Err(reject("rescue archive lacks sectors; no image published"));
            }
            // The second pass verifies the same archive bytes before creating an
            // output. The source archive is never modified by extraction.
        } else if pass_crc != first_pass_crc {
            return Err(reject("rescue archive changed during extraction"));
        }
    }
    stop(1)?; // Archive validated twice; no output created.
    let parent = crate::linux::open_parent_directory(destination)?;
    let temporary = recovery_private_name(destination, "rescue-incomplete")?;
    let mut target =
        OpenOptions::new().read(true).write(true).create_new(true).mode(PRIVATE_FILE_MODE).open(&temporary)?;
    stop(2)?; // Private output name exists, but cannot be mistaken for success.
    target.set_len(length)?;
    input.seek(SeekFrom::Start(72))?;
    let mut position = 72_u64;
    let mut copied_crc = 0_u64;
    let mut buffer = [0_u8; 65536];
    while position < archive_length {
        let mut entry = [0_u8; 32];
        input.read_exact(&mut entry)?;
        let offset = u64_at(&entry, 0)?;
        let payload = if u64_at(&entry, 16)? == 0 { u64_at(&entry, 8)? as usize } else { 0 };
        input.read_exact(&mut buffer[..payload])?;
        copied_crc = repair_checksum(copied_crc, &entry);
        copied_crc = repair_checksum(copied_crc, &buffer[..payload]);
        if payload != 0 {
            target.seek(SeekFrom::Start(offset))?;
            target.write_all(&buffer[..payload])?;
        }
        position += 32 + payload as u64;
    }
    if copied_crc != first_pass_crc {
        return Err(reject("rescue archive changed; incomplete output retained separately"));
    }
    target.sync_all()?;
    stop(3)?; // Complete private output is durable; final name absent.
    std::fs::hard_link(&temporary, destination)?;
    stop(4)?; // Final name points only to a complete, synced image.
    parent.sync_all()?;
    stop(5)?; // Final name is durable; private name may remain.
    std::fs::remove_file(temporary)?;
    parent.sync_all()?;
    Ok(RescueImage {
        good_sectors: good * sector / 512,
        sector,
        length,
        locations,
        archive_header: header,
        archive_checksum: first_pass_crc,
    })
}

// Read the authenticated archive after resume. Every recorded EIO is evidence
// that its containing cluster should be retired, even if a later read recovered
// the bytes. The returned inventory is sorted on disk, not kept in memory.
pub(super) fn rescue_bad_clusters(input: File, expected_length: u64, cluster_bytes: u32) -> io::Result<File> {
    rescue_classified_bad_clusters(input, expected_length, cluster_bytes, false)
}

// Latest authenticated outcomes govern reassessment. The full error history
// remains in the archive and continues governing ordinary recovery.
pub(super) fn rescue_classified_bad_clusters(
    mut input: File,
    expected_length: u64,
    cluster_bytes: u32,
    reassess: bool,
) -> io::Result<File> {
    input.seek(SeekFrom::Start(0))?;
    let mut header = [0_u8; 72];
    input.read_exact(&mut header)?;
    if &header[..8] != b"SLTRSC01"
        || repair_checksum(0, &header[..64]) != u64_at(&header, 64)?
        || u64_at(&header, 8)? != expected_length
    {
        return Err(reject("rescue archive identity changed before bad-cluster planning"));
    }
    let sector = u64_at(&header, 56)?;
    if sector == 0
        || sector > u64::from(cluster_bytes)
        || u64::from(cluster_bytes) % sector != 0
        || expected_length % sector != 0
    {
        return Err(reject("rescue sector geometry does not fit NTFS clusters"));
    }
    let mut inventory = checker::consistency::DiskInventory::new();
    let mut classifications = reassess.then(checker::consistency::scratch_file).transpose()?;
    if let Some(file) = &classifications {
        file.set_len(expected_length / sector)?;
    }
    let mut bytes = [0_u8; 65536];
    let archive_length = input.metadata()?.len();
    let mut position = 72_u64;
    while position < archive_length {
        if archive_length - position < 32 {
            return Err(reject("truncated rescue entry"));
        }
        let mut entry = [0_u8; 32];
        input.read_exact(&mut entry)?;
        let offset = u64_at(&entry, 0)?;
        let length = u64_at(&entry, 8)?;
        let status = u64_at(&entry, 16)?;
        if length == 0
            || length > 65536
            || length % sector != 0
            || offset % sector != 0
            || offset.checked_add(length).is_none_or(|end| end > expected_length)
            || ![0, 5].contains(&status)
        {
            return Err(reject("invalid rescue entry geometry/status"));
        }
        let payload = if status == 0 { length as usize } else { 0 };
        if archive_length - position - 32 < payload as u64 {
            return Err(reject("truncated rescue payload"));
        }
        input.read_exact(&mut bytes[..payload])?;
        if repair_checksum(repair_checksum(0, &entry[..24]), &bytes[..payload]) != u64_at(&entry, 24)? {
            return Err(reject("rescue entry checksum changed"));
        }
        if let Some(file) = &mut classifications {
            file.seek(SeekFrom::Start(offset / sector))?;
            let count = (length / sector) as usize;
            let outcome = if status == 0 { RESCUE_READABLE_OUTCOME } else { RESCUE_FAILED_OUTCOME };
            bytes[..count].fill(outcome);
            file.write_all(&bytes[..count])?;
        } else if status == 5 {
            let first = offset / u64::from(cluster_bytes);
            let last = (offset + length - 1) / u64::from(cluster_bytes);
            for cluster in first..=last {
                inventory.push([cluster, 0, 0, 0])?;
            }
        }
        position += 32 + payload as u64;
    }
    if let Some(mut file) = classifications {
        file.seek(SeekFrom::Start(0))?;
        let mut offset = 0;
        loop {
            crate::cancellation::checkpoint()?;
            let count = file.read(&mut bytes)?;
            if count == 0 {
                break;
            }
            for (index, outcome) in bytes[..count].iter().enumerate() {
                match *outcome {
                    RESCUE_READABLE_OUTCOME => {}
                    RESCUE_FAILED_OUTCOME => {
                        inventory.push([(offset + index as u64) * sector / u64::from(cluster_bytes), 0, 0, 0])?
                    }
                    _ => return Err(reject("bad-cluster reassessment requires complete surface coverage")),
                }
            }
            offset += count as u64;
        }
    }
    inventory.finish()
}

/// Retry unresolved archive sectors against the same source identity, then
/// publish a complete physical image without changing NTFS mappings.
pub fn reintegrate_rescue_to(
    source: &Path,
    archive: &Path,
    destination: &Path,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<u64> {
    let missing = rescue_to_with_progress(source, archive, true, progress)?;
    if missing != 0 {
        return Err(reject("rescue still has unreadable sectors; no image published"));
    }
    extract_rescue_to(archive, destination)
}

/// Recover readable sectors privately, retire prior EIO clusters in $BadClus:$Bad,
/// and relocate their surviving owners. Publish only after the full structural
/// audit; unsupported ownership retains private evidence without publishing
/// the requested destination.
pub fn repair_rescue_to(
    source: &Path,
    archive: &Path,
    destination: &Path,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<u64> {
    let missing = rescue_to_with_progress(source, archive, true, progress)?;
    if missing != 0 {
        return Err(reject("rescue still has unreadable sectors; no image published"));
    }
    let private = recovery_private_name(destination, "rescue-source")?;
    let sectors = extract_rescue_to(archive, &private)?;
    let boot = checker::probe(&private)?.boot;
    let length = image_length(&File::open(&private)?)?;
    let bad = rescue_bad_clusters(File::open(archive)?, length, boot.cluster_bytes)?;
    repair_to_with_maintenance(&private, destination, None, progress, Some(&bad), RepairOptions::default())?;
    std::fs::remove_file(&private)?;
    crate::linux::open_parent_directory(destination)?.sync_all()?;
    Ok(sectors)
}

/// A metadata-consistent output can still contain explicitly documented file
/// loss. Recovered bytes count authenticated physical source payload, never
/// zero replacements or a guarantee of decoded plaintext integrity.
#[derive(Debug)]
pub struct FileRecoveryReport {
    pub recovered_bytes: u64,
    pub unreadable_bytes: u64,
    pub lost_file_bytes: u64,
    pub encoded_storage_loss_bytes: u64,
    pub affected_compressed_bytes: u64,
}

impl FileRecoveryReport {
    pub fn has_data_loss(&self) -> bool {
        self.lost_file_bytes != 0 || self.encoded_storage_loss_bytes != 0 || self.affected_compressed_bytes != 0
    }
}

pub fn recover_rescue_to(
    source: &Path,
    archive: &Path,
    loss_map: &Path,
    destination: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<FileRecoveryReport> {
    recover_rescue_to_with_options(source, archive, loss_map, destination, resume, progress, RepairOptions::default())
}

/// Reassess old bad-cluster reservations only after the archive classifies
/// every source sector; unresolved bytes retain the ordinary loss safeguards.
pub fn recover_rescue_to_with_options(
    source: &Path,
    archive: &Path,
    loss_map: &Path,
    destination: &Path,
    resume: bool,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<FileRecoveryReport> {
    validate_recovery_options(options)?;
    capture_surface(source, archive, resume, options.rescan_bad_clusters, progress)?;
    recover_archive_to(archive, loss_map, destination, progress, options)
}

pub(super) fn validate_recovery_options(options: RepairOptions) -> io::Result<()> {
    if options.cleanup_security
        || options.discard_crosslinked_data
        || (checker::consistency::AuditOptions { skip_directory_cycles: false, ..options.index_audit })
            != checker::consistency::AuditOptions::default()
    {
        return Err(reject(
            "file recovery accepts bad-cluster reassessment and cycle skipping; other maintenance is unsupported",
        ));
    }
    Ok(())
}

pub(super) struct PreparedRecovery {
    pub(super) plan: RepairPlan,
    pub(super) report: FileRecoveryReport,
    pub(super) template: std::path::PathBuf,
    pub(super) archive: File,
    pub(super) archive_header: [u8; 72],
    pub(super) archive_checksum: u64,
    pub(super) loss_map: File,
    pub(super) loss_map_checksum: u64,
    pub(super) locations: File,
    pub(super) bad: File,
    pub(super) sector: u64,
    pub(super) length: u64,
    pub(super) boot: ntfs_rs::boot::BootSector,
    pub(super) image_checksum: u64,
    pub(super) fixed_metadata: bool,
}

// Copy recovery and guarded device recovery share one classifier and plan.
// This wrapper publishes only after the plan's authenticated preimages, final
// audit and loss-map-bound image digest have all been checked on the copy.
pub(super) fn recover_archive_to(
    archive: &Path,
    loss_map: &Path,
    destination: &Path,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<FileRecoveryReport> {
    let prepared = prepare_archive_recovery(archive, loss_map, destination, progress, options)?;
    let ready = recovery_private_name(destination, "recovery-ready")?;
    let mut input = File::open(&prepared.template)?;
    let mut output = create_private_file(&ready)?;
    if copy_image(&mut input, &mut output, prepared.length.div_ceil(NTFS_SECTOR_BYTES as u64), progress)?
        != prepared.length
    {
        return Err(reject("recovery template changed during copy"));
    }
    for patch in prepared.plan.iter() {
        let patch = patch?;
        patch.apply_to(&output, "recovery copy preimage changed")?;
    }
    output.sync_all()?;
    if !structural_repair_plan(
        &ready,
        progress,
        PlanInputs {
            options: RepairOptions { index_audit: options.index_audit, ..Default::default() },
            ..Default::default()
        },
    )?
    .is_empty()
    {
        return Err(reject("recovery copy final audit failed"));
    }
    if file_checksum(&output)? != prepared.image_checksum {
        return Err(reject("recovery copy differs from its durable loss map"));
    }
    let map_identity = prepared.loss_map.metadata()?;
    let published_identity = std::fs::symlink_metadata(loss_map)?;
    if published_identity.dev() != map_identity.dev()
        || published_identity.ino() != map_identity.ino()
        || file_checksum(&prepared.loss_map)? != prepared.loss_map_checksum
    {
        return Err(reject("published recovery loss map changed before image publication"));
    }
    let parent = crate::linux::open_parent_directory(destination)?;
    publish_verified_recovery_file(&ready, destination, &mut output, "unsafe existing recovery image")?;
    parent.sync_all()?;
    recovery_publication_stop("image-published")?;
    std::fs::remove_file(&prepared.template)?;
    std::fs::remove_file(ready)?;
    parent.sync_all()?;
    Ok(prepared.report)
}

pub(super) fn recovery_publication_stop(step: &str) -> io::Result<()> {
    if std::env::var("SLATE_NTFS_TEST_FILE_RECOVERY_STOP_AFTER").ok().as_deref() == Some(step) {
        Err(reject("injected file recovery publication interruption"))
    } else {
        Ok(())
    }
}

// Only the fixed summary prefix is needed after a journal has authenticated
// the whole retained map. An attacker-sized row cannot grow this parser's RAM.
pub(super) const BAD_CLUSTER_REASSESSMENT_STATUS: &str = "bad_cluster_reassessment=1 complete_surface_classification=1";

pub(super) fn read_recovery_report(map: &mut File) -> io::Result<FileRecoveryReport> {
    map.seek(SeekFrom::Start(0))?;
    let mut prefix = [0; 1024];
    let n = map.read(&mut prefix)?;
    let text = std::str::from_utf8(&prefix[..n]).map_err(|_| reject("invalid recovery loss map text"))?;
    let mut lines = text.lines();
    let schema = match lines.next() {
        Some("SLATE_FILE_RECOVERY_LOSS_MAP 1") => 1,
        Some("SLATE_FILE_RECOVERY_LOSS_MAP 2") => 2,
        _ => return Err(reject("unsupported recovery loss map schema")),
    };
    let source = lines.next().ok_or_else(|| reject("missing recovery source identity"))?;
    if !source.starts_with("source_header=") || source.len() != 158 {
        return Err(reject("invalid recovery source identity"));
    }
    let image = lines.next().ok_or_else(|| reject("missing recovery image summary"))?;
    let number = |fields: &str, key: &str| -> io::Result<u64> {
        fields
            .split_whitespace()
            .find_map(|field| field.strip_prefix(key))
            .ok_or_else(|| reject("missing recovery byte count"))?
            .parse()
            .map_err(|_| reject("invalid recovery byte count"))
    };
    let length = number(image, "image_bytes=")?;
    let summary = lines.next().ok_or_else(|| reject("missing recovery byte summary"))?;
    let report = FileRecoveryReport {
        recovered_bytes: number(summary, "recovered_bytes=")?,
        unreadable_bytes: number(summary, "unreadable_bytes=")?,
        lost_file_bytes: number(summary, "lost_file_bytes=")?,
        encoded_storage_loss_bytes: if schema == 2 { number(summary, "encoded_storage_loss_bytes=")? } else { 0 },
        affected_compressed_bytes: if schema == 2 { number(summary, "affected_compressed_bytes=")? } else { 0 },
    };
    if report.recovered_bytes.checked_add(report.unreadable_bytes) != Some(length)
        || report.lost_file_bytes > length
        || report.encoded_storage_loss_bytes > report.unreadable_bytes
    {
        return Err(reject("inconsistent recovery byte summary"));
    }
    let mut status = lines.next().ok_or_else(|| reject("missing recovery loss status"))?;
    if status == BAD_CLUSTER_REASSESSMENT_STATUS {
        status = lines.next().ok_or_else(|| reject("missing recovery loss status"))?;
    }
    if number(status, "metadata_consistent=")? != 1
        || number(status, "surface_clean=")? != 0
        || number(status, "data_loss=")? != u64::from(report.has_data_loss())
    {
        return Err(reject("inconsistent recovery loss status"));
    }
    Ok(report)
}

pub(super) fn recovery_bytes_available(locations: &File, sector: u64, offset: u64, length: u64) -> io::Result<bool> {
    use models::storage::{read_words, WORD_BYTES};
    for at in (offset..offset + length).step_by(sector as usize) {
        let [location] = read_words(locations, at / sector * WORD_BYTES as u64)?;
        if matches!(location, 0 | u64::MAX) {
            return Ok(false);
        }
    }
    Ok(true)
}

// Both boot and MFT copies require complete captured authority and agreement
// with every readable target byte. Restored bytes never count as captured data.
pub(super) fn restore_authenticated_metadata(
    file: &mut File,
    image: &RescueImage,
    restored: &mut BTreeMap<u64, u64>,
    target: u64,
    source: u64,
    bytes: &[u8],
) -> io::Result<()> {
    use models::storage::{read_words, WORD_BYTES};
    let sector = image.sector;
    if recovery_bytes_available(&image.locations, sector, target, bytes.len() as u64)?
        || !recovery_bytes_available(&image.locations, sector, source, bytes.len() as u64)?
    {
        return Ok(());
    }
    if target % sector != 0 || source % sector != 0 || bytes.len() as u64 % sector != 0 {
        return Err(reject("critical redundant copy does not cover recovery-sector geometry"));
    }
    let mut before = vec![0; bytes.len()];
    file.seek(SeekFrom::Start(target))?;
    file.read_exact(&mut before)?;
    for offset in (0..bytes.len()).step_by(sector as usize) {
        crate::cancellation::checkpoint()?;
        let at = target + offset as u64;
        if recovery_bytes_available(&image.locations, sector, at, sector)? {
            if before[offset..offset + sector as usize] != bytes[offset..offset + sector as usize] {
                return Err(reject("readable critical metadata contradicts its redundant copy"));
            }
        } else {
            let [location] = read_words(&image.locations, at / sector * WORD_BYTES as u64)?;
            if location != u64::MAX {
                return Err(reject("critical metadata has unattempted sectors"));
            }
            file.seek(SeekFrom::Start(at))?;
            file.write_all(&bytes[offset..offset + sector as usize])?;
            restored.insert(at, source + offset as u64);
        }
    }
    Ok(())
}

// Reconstruct only fixed metadata with complete authenticated redundant bytes.
// Readable target bytes must agree; absent bytes never become captured payload.
pub(super) fn restore_recovery_metadata(path: &Path, image: &mut RescueImage) -> io::Result<(BootSector, BTreeMap<u64, u64>)> {
    let (boot, boot_changes) = bootstrap_boot(path)?;
    let sector = image.sector;
    let mut restored = BTreeMap::new();
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let backup = boot.total_sectors * u64::from(boot.bytes_per_sector);
    for patch in boot_changes {
        restore_authenticated_metadata(
            &mut file,
            image,
            &mut restored,
            patch.physical,
            if patch.physical == 0 { backup } else { 0 },
            &patch.after,
        )?;
    }
    let records = ntfs_rs::mft::system_record::MIRRORED;
    let record_bytes = u64::from(boot.record_bytes);
    let chunk = record_bytes.max(sector);
    if records * record_bytes % chunk != 0 {
        if !recovery_bytes_available(&image.locations, sector, boot.mft_byte_offset()?, records * record_bytes)?
            || !recovery_bytes_available(
                &image.locations,
                sector,
                boot.mft_mirror_lcn * u64::from(boot.cluster_bytes),
                records * record_bytes,
            )?
        {
            return Err(reject("mirrored MFT prefix does not cover recovery-sector geometry"));
        }
        file.sync_all()?;
        return Ok((boot, restored));
    }
    for offset in (0..records * record_bytes).step_by(chunk as usize) {
        crate::cancellation::checkpoint()?;
        let primary = boot.mft_byte_offset()? + offset;
        let mirror = boot.mft_mirror_lcn * u64::from(boot.cluster_bytes) + offset;
        for (target, source) in [(primary, mirror), (mirror, primary)] {
            if recovery_bytes_available(&image.locations, sector, target, chunk)?
                || !recovery_bytes_available(&image.locations, sector, source, chunk)?
            {
                continue;
            }
            if target % sector != 0 || source % sector != 0 {
                return Err(reject("mirrored MFT locations do not align with recovery sectors"));
            }
            let mut raw = vec![0; chunk as usize];
            file.seek(SeekFrom::Start(source))?;
            file.read_exact(&mut raw)?;
            for (index, encoded) in raw.chunks_exact(record_bytes as usize).enumerate() {
                let number = offset / record_bytes + index as u64;
                let mut decoded = encoded.to_vec();
                let record = MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
                if record.base_file_reference()? != 0
                    || record.physical_record_number()?.is_some_and(|slot| slot != number)
                    || !critical_payload_present(&decoded, number)?
                {
                    return Err(reject("redundant critical record has no matching slot authority"));
                }
                ntfs_rs::record_edit::validate(&decoded)?;
            }
            restore_authenticated_metadata(&mut file, image, &mut restored, target, source, &raw)?;
        }
    }
    file.sync_all()?;
    Ok((boot, restored))
}

// A healthy replacement image retains fixed-metadata read failures in its map,
// rather than reserving source-device locations that it has reconstructed.
pub(super) fn recovery_bad_without_fixed_metadata(mut bad: File, restored: &BTreeSet<u64>) -> io::Result<File> {
    let mut output = checker::consistency::DiskInventory::new();
    bad.seek(SeekFrom::Start(0))?;
    while let Some(row) = checker::consistency::inventory_next(&mut bad)? {
        if !restored.contains(&row[0]) {
            output.push(row)?;
        }
    }
    output.finish()
}

// Authenticated sector locations distinguish absent bytes from genuine zero
// payload. Only checked free space and uniquely owned supported nonresident DATA may be
// represented by zeros in the private proposal; metadata remains mandatory.
pub(super) fn prepare_archive_recovery(
    archive: &Path,
    loss_map: &Path,
    work_base: &Path,
    progress: &mut dyn FnMut(RepairProgress),
    options: RepairOptions,
) -> io::Result<PreparedRecovery> {
    let mut archive_claim = open_nofollow_read(archive)?;
    if !archive_claim.metadata()?.is_file() || crate::linux::try_lock_file(&archive_claim, false).is_err() {
        return Err(reject("recovery archive cannot be claimed for reading"));
    }
    let private = recovery_private_name(work_base, "recovery-source")?;
    let mut image = extract_rescue_file(archive_claim.try_clone()?, &private, true)?;
    let (boot, restored_metadata) = restore_recovery_metadata(&private, &mut image)?;
    let cluster = u64::from(boot.cluster_bytes);
    if image.sector > cluster || cluster % image.sector != 0 {
        return Err(reject("recovery sector does not fit an NTFS cluster"));
    }
    let empty = RepairPlan::new(image.length)?;
    let native = native_log_in_plan(&private, boot, &empty)?;
    let native_surface = native.commands.surface_requests != 0;
    if native_surface && native.state.is_none_or(|state| !state.checksummed || state.invalid_checkpoints != 0) {
        return Err(reject("surface recovery requires a verifiable native corruption log"));
    }
    // Allocation and family ownership must already agree. Structural recovery
    // cannot invent unreadable metadata to authorize a lossy file rewrite.
    let audit = checker::consistency::audit(&private, boot, options.index_audit)?;
    if !audit.complete || audit.errors != 0 {
        return Err(reject("unreadable or inconsistent metadata prevents file recovery"));
    }
    let mut volume = Volume::new(Image(File::open(&private)?), boot)?;
    let zero = checker::consistency::mft_image(&mut volume)?;
    let mft = MftRecord::from_decoded(&zero)?;
    let mut ownership = repair_owned_ranges(&mut volume, &mft)?;
    let bitmap_image = checked_family_image(&mut volume, &mft, 6)?;
    let bitmap_record = MftRecord::from_decoded(&bitmap_image)?;
    let allocation = bitmap_record.stream(ATTR_DATA, &[])?;
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    let mut allocation_cache = (u64::MAX, [0; 8192]);
    let mut owner = checker::consistency::inventory_next(&mut ownership)?;
    let mut next_owner = checker::consistency::inventory_next(&mut ownership)?;
    let mut rows = checker::consistency::scratch_file()?;
    let mut lost_file_bytes = 0_u64;
    let mut encoded_storage_loss_bytes = 0_u64;
    let mut affected_compressed_bytes = 0_u64;
    let mut compressed_units = checker::consistency::DiskInventory::new();
    let mut unresolved_clusters = checker::consistency::DiskInventory::new();
    let mut raw = vec![0; boot.record_bytes as usize];
    for physical in (0..image.length).step_by(image.sector as usize) {
        crate::cancellation::checkpoint()?;
        image.locations.seek(SeekFrom::Start(physical / image.sector * 8))?;
        let mut location = [0; 8];
        image.locations.read_exact(&mut location)?;
        if location == [0; 8] {
            return Err(reject("rescue archive has unattempted sectors; finish its surface scan first"));
        }
        if u64::from_le_bytes(location) != u64::MAX {
            continue;
        }
        if let Some(alternate) = restored_metadata.get(&physical) {
            writeln!(rows, "metadata-redundant\t0\t-\t{alternate}\t0\t{physical}\t{}", image.sector)?;
            continue;
        }
        let lcn = physical / cluster;
        if lcn >= clusters {
            return Err(reject("unreadable trailing volume metadata"));
        }
        unresolved_clusters.push([lcn, lcn + 1, 0, 0])?;
        while owner.is_some_and(|row| row[1] <= lcn) {
            owner = next_owner;
            next_owner = checker::consistency::inventory_next(&mut ownership)?;
        }
        if next_owner.is_some_and(|row| row[0] <= lcn) {
            return Err(reject("unreadable bytes have competing physical owners"));
        }
        let claim = owner.filter(|row| row[0] <= lcn && lcn < row[1]);
        let Some(claim) = claim else {
            if bitmap_byte(&mut volume, allocation, lcn / 8, clusters.div_ceil(8), &mut allocation_cache)?
                & (1 << (lcn % 8))
                != 0
            {
                return Err(reject("unreadable allocated cluster lacks a validated owner"));
            }
            writeln!(rows, "free\t0\t-\t0\t0\t{physical}\t{}", image.sector)?;
            continue;
        };
        volume.read_mft_record(&mft, claim[2], &mut raw)?;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let attr = record
            .attributes()
            .collect::<ntfs_rs::Result<Vec<_>>>()?
            .into_iter()
            .find(|a| u64::from(a.id) == claim[3])
            .ok_or_else(|| reject("unreadable allocation owner disappeared"))?;
        let owner_number = match record.base_file_reference()? {
            0 => claim[2],
            reference => reference_number(reference),
        };
        let name = attr.name_utf16le()?.to_vec();
        if owner_number == 8 && attr.kind == ATTR_DATA && name == b"$\0B\0a\0d\0" {
            let family = RepairFamily::load(&mut volume, &mft, 8)?;
            let base = MftRecord::from_decoded(&family.logical)?;
            let bad = base
                .local_attribute(ATTR_DATA, &name)?
                .ok_or_else(|| reject("declared bad-cluster stream disappeared"))?;
            if !bad.nonresident
                || bad.flags()? & !0x8000 != 0
                || bad.data_size()? != clusters * cluster
                || bitmap_byte(&mut volume, allocation, lcn / 8, clusters.div_ceil(8), &mut allocation_cache)?
                    & (1 << (lcn % 8))
                    == 0
            {
                return Err(reject("invalid declared bad-cluster reservation"));
            }
            let mut declared = false;
            let mut end = 0;
            for run in ntfs_rs::runlist::DataRuns::new(bad.data_runs()?, 0) {
                let run = run?;
                if run.vcn != end || run.lcn.is_some_and(|physical| physical != run.vcn) {
                    return Err(reject("nonidentity declared bad-cluster mapping"));
                }
                end = run
                    .vcn
                    .checked_add(run.len)
                    .filter(|end| *end <= clusters)
                    .ok_or_else(|| reject("declared bad-cluster mapping exceeds volume"))?;
                declared |= run.lcn.is_some() && run.vcn <= lcn && lcn < end;
            }
            if end != clusters || !declared {
                return Err(reject("unreadable cluster is not a checked bad-cluster reservation"));
            }
            writeln!(rows, "declared-bad\t0\t-\t0\t0\t{physical}\t{}", image.sector)?;
            continue;
        }
        if owner_number < 16 || attr.kind != ATTR_DATA {
            return Err(reject("unreadable critical or non-DATA metadata cannot be zero filled"));
        }
        let family = RepairFamily::load(&mut volume, &mft, owner_number)?;
        let base = MftRecord::from_decoded(&family.logical)?;
        let stream = base
            .local_attribute(ATTR_DATA, &name)?
            .ok_or_else(|| reject("unreadable DATA stream has no complete family"))?;
        relocation::validate_data_stream(&family.logical, stream, boot)?;
        let flags = stream.flags()?;
        let mut logical = None;
        for run in ntfs_rs::runlist::DataRuns::new(stream.data_runs()?, 0) {
            let run = run?;
            if let Some(start) = run.lcn {
                let end = start
                    .checked_add(run.len)
                    .filter(|end| *end <= clusters)
                    .ok_or_else(|| reject("invalid recovery stream extent"))?;
                if start <= lcn && lcn < end {
                    logical = Some(
                        run.vcn
                            .checked_mul(cluster)
                            .and_then(|offset| offset.checked_add(physical - start * cluster))
                            .ok_or_else(|| reject("recovery logical interval overflow"))?,
                    );
                }
            }
        }
        let logical = logical.ok_or_else(|| reject("family does not own unreadable bytes"))?;
        let initialized = stream.initialized_size()?;
        let reference = owner_number | (u64::from(base.sequence_number()?) << 48);
        let encoded = flags & 0x4001 != 0;
        let lost = if encoded {
            encoded_storage_loss_bytes = encoded_storage_loss_bytes
                .checked_add(image.sector)
                .ok_or_else(|| reject("encoded storage loss count overflow"))?;
            0
        } else {
            initialized.saturating_sub(logical).min(image.sector)
        };
        if flags & 1 != 0 {
            let (start, end) = relocation::compressed_loss_range(&family.logical, stream, boot, lcn)?
                .ok_or_else(|| reject("compressed family does not own unreadable bytes"))?;
            let end = end.min(initialized);
            if start < end {
                compressed_units.push([reference, stream.record_offset() as u64, start, end])?;
            }
        }
        lost_file_bytes = lost_file_bytes.checked_add(lost).ok_or_else(|| reject("lost file byte count overflow"))?;
        let kind = if flags & 1 != 0 {
            "compressed-storage-loss"
        } else if flags & 0x4000 != 0 {
            "ciphertext-loss"
        } else if lost == 0 {
            "uninitialized"
        } else {
            "file-loss"
        };
        write!(rows, "{kind}\t{reference:016x}\t")?;
        write_hex_or_dash(&mut rows, &name)?;
        writeln!(rows, "\t{logical}\t{lost}\t{physical}\t{}", image.sector)?;
    }
    // Physical encoded errors and decoded unit loss are separate evidence.
    // Sort on disk so repeated bad sectors cannot count the same unit twice.
    let mut units = compressed_units.finish()?;
    let mut previous = None;
    while let Some(unit) = checker::consistency::inventory_next(&mut units)? {
        if previous == Some(unit) {
            continue;
        }
        previous = Some(unit);
        let [reference, attribute_offset, start, end] = unit;
        affected_compressed_bytes = affected_compressed_bytes
            .checked_add(end - start)
            .ok_or_else(|| reject("compressed unit loss count overflow"))?;
        let family = RepairFamily::load(&mut volume, &mft, reference_number(reference))?;
        let base = MftRecord::from_decoded(&family.logical)?;
        let stream = base
            .attributes()
            .collect::<ntfs_rs::Result<Vec<_>>>()?
            .into_iter()
            .find(|attr| attr.kind == ATTR_DATA && attr.record_offset() as u64 == attribute_offset)
            .ok_or_else(|| reject("compressed loss stream identity disappeared"))?;
        write!(rows, "compressed-unit-zeroed\t{reference:016x}\t")?;
        write_hex_or_dash(&mut rows, stream.name_utf16le()?)?;
        writeln!(rows, "\t{start}\t{}\t0\t0", end - start)?;
    }
    drop(volume);
    let bad = rescue_classified_bad_clusters(
        archive_claim.try_clone()?,
        image.length,
        boot.cluster_bytes,
        options.rescan_bad_clusters,
    )?;
    let restored_clusters = restored_metadata.keys().map(|offset| offset / cluster).collect();
    let bad = recovery_bad_without_fixed_metadata(bad, &restored_clusters)?;
    let unresolved_clusters = unresolved_clusters.finish()?;
    let plan = structural_repair_plan(
        &private,
        progress,
        PlanInputs {
            bad: Some(&bad),
            unresolved: Some(&unresolved_clusters),
            options,
            native_log_authorized: native_surface,
            ..Default::default()
        },
    )?;
    let plan = if native_surface {
        let count = native.state.map_or(0, |state| state.checkpoint.pending);
        acknowledge_native_plan(&private, boot, plan, &native, count)?
    } else {
        plan
    };
    let mut proposed = PlannedImage { image: Image(File::open(&private)?), patches: &plan };
    let mut digest = 0_u64;
    let mut buffer = [0; 65536];
    let mut offset = 0;
    while offset < image.length {
        let n = (image.length - offset).min(buffer.len() as u64) as usize;
        proposed.read_exact_at(offset, &mut buffer[..n])?;
        digest = repair_checksum(digest, &buffer[..n]);
        offset += n as u64;
    }
    archive_claim.seek(SeekFrom::Start(0))?;
    let mut retained_header = [0; 72];
    archive_claim.read_exact(&mut retained_header)?;
    if retained_header != image.archive_header {
        return Err(reject("rescue archive identity changed during file recovery"));
    }
    if stream_checksum(&mut archive_claim, None)? != image.archive_checksum {
        return Err(reject("rescue archive changed during file recovery"));
    }
    let recovered_bytes = image.good_sectors * 512;
    let unreadable_bytes = image.length - recovered_bytes;
    let map_parent = crate::linux::open_parent_directory(loss_map)?;
    let map_private = recovery_private_name(loss_map, "recovery-incomplete")?;
    let mut map = create_private_file(&map_private)?;
    writeln!(map, "SLATE_FILE_RECOVERY_LOSS_MAP 2")?;
    write!(map, "source_header=")?;
    for byte in image.archive_header {
        write!(map, "{byte:02x}")?;
    }
    writeln!(map, "\nimage_bytes={} image_crc64={digest:016x}", image.length)?;
    writeln!(
        map,
        concat!(
            "recovered_bytes={} unreadable_bytes={} lost_file_bytes={} ",
            "encoded_storage_loss_bytes={} affected_compressed_bytes={}"
        ),
        recovered_bytes, unreadable_bytes, lost_file_bytes, encoded_storage_loss_bytes, affected_compressed_bytes,
    )?;
    if options.rescan_bad_clusters {
        writeln!(map, "{BAD_CLUSTER_REASSESSMENT_STATUS}")?;
    }
    writeln!(
        map,
        concat!(
            "metadata_consistent=1 data_loss={} surface_clean=0 ",
            "recovered_basis=authenticated_physical_source encoded_integrity=not_certified"
        ),
        u8::from(lost_file_bytes != 0 || encoded_storage_loss_bytes != 0 || affected_compressed_bytes != 0)
    )?;
    if options.index_audit.skip_directory_cycles {
        writeln!(map, "directory_cycles_checked=0")?;
    }
    writeln!(
        map,
        concat!(
            "class\trecord_reference\tstream_utf16le_hex\tstream_offset_or_unit_start\t",
            "decoded_loss_bytes\tphysical_offset\tunreadable_bytes"
        )
    )?;
    rows.seek(SeekFrom::Start(0))?;
    io::copy(&mut rows, &mut map)?;
    map.sync_all()?;
    map_parent.sync_all()?;
    recovery_publication_stop("map-private")?;
    publish_verified_recovery_file(&map_private, loss_map, &mut map, "unsafe existing recovery loss map")?;
    map_parent.sync_all()?;
    recovery_publication_stop("map-published")?;
    let mut published_map = open_nofollow_read(loss_map)?;
    crate::linux::verify_private_file(&published_map, "unsafe published recovery loss map")?;
    map.seek(SeekFrom::Start(0))?;
    compare_recovery_files(&mut published_map, &mut map)?;
    crate::linux::try_lock_file(&published_map, false)
        .map_err(|_| reject("published recovery loss map cannot be claimed"))?;
    let loss_map_checksum = file_checksum(&published_map)?;
    let archive_checksum = file_checksum(&archive_claim)?;
    std::fs::remove_file(map_private)?;
    map_parent.sync_all()?;
    Ok(PreparedRecovery {
        plan,
        report: FileRecoveryReport {
            recovered_bytes,
            unreadable_bytes,
            lost_file_bytes,
            encoded_storage_loss_bytes,
            affected_compressed_bytes,
        },
        template: private,
        archive: archive_claim,
        archive_header: image.archive_header,
        archive_checksum,
        loss_map: published_map,
        loss_map_checksum,
        locations: image.locations,
        bad,
        sector: image.sector,
        length: image.length,
        boot,
        image_checksum: digest,
        fixed_metadata: !restored_metadata.is_empty(),
    })
}

// Private names retain evidence from earlier attempts. Creation and final
// hard links still use no-replace operations, so a racing name is refused.
pub(super) fn recovery_private_name(destination: &Path, suffix: &str) -> io::Result<std::path::PathBuf> {
    let parent = crate::linux::parent_directory(destination);
    let original = destination.file_name().ok_or_else(|| reject("invalid recovery output name"))?;
    for attempt in 0..1000 {
        let mut name = original.to_os_string();
        name.push(format!(".{suffix}-{}-{attempt}", std::process::id()));
        let candidate = parent.join(name);
        match std::fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
    Err(reject("no private recovery name available"))
}

// Publish private_path at destination without replacing a different file.
pub(super) fn publish_verified_recovery_file(
    private_path: &Path,
    destination: &Path,
    expected: &mut File,
    unsafe_message: &str,
) -> io::Result<()> {
    match std::fs::hard_link(private_path, destination) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut old = open_nofollow_read(destination)?;
            crate::linux::verify_private_file(&old, unsafe_message)?;
            expected.seek(SeekFrom::Start(0))?;
            compare_recovery_files(&mut old, expected)
        }
        Err(error) => Err(error),
    }
}

// An interrupted publication may be resumed only when both retained names
// describe exactly the same bytes. Existing output is never overwritten.
pub(super) fn compare_recovery_files(left: &mut File, right: &mut File) -> io::Result<()> {
    if !left.metadata()?.is_file() || left.metadata()?.len() != right.metadata()?.len() {
        return Err(reject("existing recovery output does not match this archive"));
    }
    let mut a = [0; 65536];
    let mut b = [0; 65536];
    loop {
        let n = left.read(&mut a)?;
        if n == 0 {
            return Ok(());
        }
        right.read_exact(&mut b[..n])?;
        if a[..n] != b[..n] {
            return Err(reject("existing recovery output does not match this archive"));
        }
    }
}

// Compare every captured good byte that remains readable under the new claim.
// Saved payload can survive a new EIO inside an already retired cluster;
// those bytes still never authorize a target preimage or write.
pub(super) fn verify_recovery_source<R: Read + Seek>(
    device: &mut R,
    template: &mut File,
    locations: &mut File,
    bad: &mut File,
    length: u64,
    sector: u32,
    cluster: u32,
    progress: &mut dyn FnMut(RepairProgress),
) -> io::Result<()> {
    if !(512..=65536).contains(&sector)
        || !sector.is_power_of_two()
        || cluster < sector
        || cluster % sector != 0
        || length % u64::from(sector) != 0
    {
        return Err(reject("invalid in-place recovery geometry"));
    }
    let mut start = None;
    locations.seek(SeekFrom::Start(0))?;
    for offset in (0..=length).step_by(sector as usize) {
        let readable = if offset == length {
            false
        } else {
            let mut saved = [0; 8];
            locations.read_exact(&mut saved)?;
            let location = u64::from_le_bytes(saved);
            if location == 0 {
                return Err(reject("unattempted sector cannot authorize in-place recovery"));
            }
            location != u64::MAX
        };
        if readable && start.is_none() {
            start = Some(offset);
        }
        if let Some(first) = start {
            if !readable || offset - first == 1024 * 1024 {
                let mut expected = vec![0; sector as usize];
                scan_surface_reader(
                    device,
                    first..offset,
                    sector,
                    &mut |at, bytes| {
                        template.seek(SeekFrom::Start(at))?;
                        for chunk in bytes.chunks(sector as usize) {
                            template.read_exact(&mut expected)?;
                            if chunk != expected {
                                return Err(reject("source changed since recovery capture"));
                            }
                        }
                        Ok(())
                    },
                    &mut |at, length| {
                        for lcn in at / u64::from(cluster)..=(at + length - 1) / u64::from(cluster) {
                            if checker::consistency::inventory_find(bad, lcn)?.is_none() {
                                return Err(reject("readable recovery preimage now returns EIO"));
                            }
                        }
                        Ok(())
                    },
                    &mut |_| {},
                )?;
                start = readable.then_some(offset);
            }
        }
        if offset % (1024 * 1024) == 0 || offset == length {
            progress(RepairProgress::new(Phase::Failed, offset / 512, length / 512));
        }
    }
    Ok(())
}

pub(super) fn validate_recovery_plan(changes: &RepairPlan, bad: &mut File, cluster: u32) -> io::Result<()> {
    for patch in changes.iter() {
        validate_retired_range(&patch?, bad, cluster)?;
    }
    Ok(())
}

pub(super) fn validate_retired_range(patch: &Patch, bad: &mut File, cluster: u32) -> io::Result<()> {
    if cluster == 0 {
        return Err(reject("invalid retired-cluster geometry"));
    }
    let end = patch
        .physical
        .checked_add(patch.after.len() as u64)
        .ok_or_else(|| reject("recovery patch interval overflow"))?;
    if end == patch.physical {
        return Err(reject("empty recovery patch"));
    }
    for lcn in patch.physical / u64::from(cluster)..=(end - 1) / u64::from(cluster) {
        if checker::consistency::inventory_find(bad, lcn)?.is_some() {
            return Err(reject("recovery patch intersects a retired physical cluster"));
        }
    }
    Ok(())
}
