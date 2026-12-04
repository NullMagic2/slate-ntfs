//! Module: ntfs_rs::encoded_stream
//! Purpose: Read and replace NTFS compression units and EFS ciphertext.
//! Created: 2026-12-01
//! Architecture: Readers decode into caller scratch. Writers stage new physical
//! clusters before committing the mapping, releasing replaced storage in the same Tx.

use super::aes::wipe_bytes;
use super::bytes::u16_at;
use super::efs;
use super::mft::{attribute_layout as af, Attribute, MftRecord, ATTR_DATA, ATTR_LOGGED_UTILITY_STREAM};
use super::record_edit as edit;
use super::resident_writer::{WriteIo, Writer};
use super::runlist::{DataRuns, Extent};
use super::tx::{stage, Tx, RECORD_IMAGE};
use super::volume::{ReadAt, Volume};
use super::{Error, Result};

pub const MAX_UNIT: usize = 65536;
pub const WORK: usize = 2 * MAX_UNIT;
pub(crate) enum Encoding {
    Compressed,
    Encrypted(efs::FileKey),
}

impl Encoding {
    pub(crate) fn open<R: ReadAt>(
        volume: &mut Volume<R>,
        record: &MftRecord<'_>,
        attr: Attribute<'_>,
        work: &mut [u8],
        keyed: bool,
    ) -> Result<Self> {
        let flags = attr.flags()?;
        let si = super::std_info::read(record)?.attributes;
        let empty = !attr.nonresident && attr.data_size()? == 0 && flags == 0;
        if (flags == af::ENCRYPTED || empty) && si & super::std_info::ENCRYPTED != 0 {
            if !keyed {
                return Err(Error::NotPermitted);
            }
            let meta =
                record.local_attribute(ATTR_LOGGED_UTILITY_STREAM, efs::STREAM)?.ok_or(Error::InvalidAttribute)?;
            let len = usize::try_from(meta.data_size()?).map_err(|_| Error::Overflow)?;
            if len > efs::MAX_METADATA {
                return Err(Error::InvalidAttribute);
            }
            let bytes = work.get_mut(..len).ok_or(Error::Truncated)?;
            volume.read_attribute(meta, 0, bytes)?;
            let key = efs::unlock(bytes, &mut |hash, wrapped, key| volume.reader_mut().unwrap_efs_algorithm(hash, wrapped, key))?;
            Ok(Self::Encrypted(key))
        } else if (flags == af::COMPRESSED
            || (!attr.nonresident && flags == 0 && si & super::std_info::COMPRESSED != 0))
            && si & super::std_info::ENCRYPTED == 0
        {
            if attr.nonresident && u16_at(attr.raw(), af::COMPRESSION_UNIT_OFFSET)? != af::COMPRESSION_UNIT_SHIFT {
                return Err(Error::Unsupported);
            }
            Ok(Self::Compressed)
        } else {
            Err(Error::Unsupported)
        }
    }

    fn clusters(&self) -> u64 {
        match self {
            Self::Compressed => af::COMPRESSION_UNIT_CLUSTERS,
            Self::Encrypted(_) => 1,
        }
    }

    fn unit_bytes(&self, cluster: u64) -> Result<usize> {
        let bytes = cluster.checked_mul(self.clusters()).ok_or(Error::Overflow)?;
        if bytes > MAX_UNIT as u64 {
            return Err(Error::Unsupported);
        }
        Ok(bytes as usize)
    }

    /// A compression unit is either entirely sparse, entirely raw or an allocated
    /// prefix followed by holes. An encrypted unit always owns its storage.
    fn load<R: ReadAt>(
        &self,
        volume: &mut Volume<R>,
        attr: Attribute<'_>,
        vcn: u64,
        plain: &mut [u8],
        packed: &mut [u8],
    ) -> Result<()> {
        let cluster = u64::from(volume.boot.cluster_bytes);
        let start = vcn.checked_mul(cluster).ok_or(Error::Overflow)?;
        plain.fill(0);
        let initialized = attr.initialized_size()?;
        if start >= initialized {
            return Ok(());
        }
        if !attr.nonresident {
            if matches!(self, Self::Encrypted(_)) {
                return Err(Error::Unsupported);
            }
            let data = attr.resident_value()?;
            plain.get_mut(..data.len()).ok_or(Error::InvalidAttribute)?.copy_from_slice(data);
            return Ok(());
        }
        let mut used = 0;
        let mut hole = false;
        for run in DataRuns::new(attr.data_runs()?, 0) {
            let Some(run) = intersect(run?, vcn, vcn + self.clusters())? else {
                continue;
            };
            if let Some(lcn) = run.lcn {
                if hole {
                    return Err(Error::InvalidRunlist);
                }
                let len = usize::try_from(run.len * cluster).map_err(|_| Error::Overflow)?;
                let destination = packed.get_mut(used..used + len).ok_or(Error::InvalidRunlist)?;
                volume.reader_mut().read_exact_at(lcn.checked_mul(cluster).ok_or(Error::Overflow)?, destination)?;
                used += len;
            } else {
                hole = true;
            }
        }
        if used == plain.len() {
            plain.copy_from_slice(&packed[..used]);
            if let Self::Encrypted(key) = self {
                efs::crypt(key, start, plain, true)?;
            }
        } else if matches!(self, Self::Encrypted(_)) {
            return Err(Error::InvalidRunlist);
        } else if used != 0 {
            super::lznt1::decode(&packed[..used], plain)?;
        }
        let valid = (initialized - start).min(plain.len() as u64) as usize;
        plain[valid..].fill(0);
        Ok(())
    }

    fn store(&self, offset: u64, cluster: u64, plain: &mut [u8], packed: &mut [u8]) -> Result<usize> {
        if let Self::Encrypted(key) = self {
            packed.copy_from_slice(plain);
            efs::crypt(key, offset, packed, false)?;
            return Ok(packed.len());
        }
        if plain.iter().all(|&b| b == 0) {
            return Ok(0);
        }
        if let Some(len) = super::lznt1::encode(plain, packed) {
            let physical = (len as u64).next_multiple_of(cluster) as usize;
            if physical < plain.len() {
                packed[len..physical].fill(0);
                return Ok(physical);
            }
        }
        packed.copy_from_slice(plain);
        Ok(plain.len())
    }
}

fn intersect(run: Extent, from: u64, end: u64) -> Result<Option<Extent>> {
    let start = run.vcn.max(from);
    let stop = run.vcn.checked_add(run.len).ok_or(Error::Overflow)?.min(end);
    if start >= stop {
        return Ok(None);
    }
    Ok(Some(Extent {
        vcn: start,
        len: stop - start,
        lcn: match run.lcn {
            Some(lcn) => Some(lcn.checked_add(start - run.vcn).ok_or(Error::Overflow)?),
            None => None,
        },
    }))
}

fn validate(attr: Attribute<'_>, cluster: u64, clusters: u64, volume_clusters: u64) -> Result<u64> {
    if attr.initialized_size()? > attr.data_size()? {
        return Err(Error::InvalidAttribute);
    }
    if !attr.nonresident {
        return Ok(0);
    }
    let mut end = 0u64;
    if attr.first_vcn()? != 0 {
        return Err(Error::InvalidRunlist);
    }
    for run in DataRuns::new(attr.data_runs()?, 0) {
        let run = run?;
        if run.vcn != end
            || run.lcn.is_some_and(|l| l == 0 || l.checked_add(run.len).is_none_or(|n| n > volume_clusters))
        {
            return Err(Error::InvalidRunlist);
        }
        end = end.checked_add(run.len).ok_or(Error::Overflow)?;
    }
    if end % clusters != 0
        || end.checked_mul(cluster) != Some(attr.allocated_size()?)
        || attr.data_size()? > attr.allocated_size()?
        || attr.last_vcn()? != end.wrapping_sub(1)
    {
        return Err(Error::InvalidRunlist);
    }
    Ok(end)
}

pub fn read<R: ReadAt>(
    volume: &mut Volume<R>,
    record: &MftRecord<'_>,
    attr: Attribute<'_>,
    offset: u64,
    output: &mut [u8],
    work: &mut [u8],
    keyed: bool,
) -> Result<()> {
    let encoding = Encoding::open(volume, record, attr, work, keyed)?;
    let cluster = u64::from(volume.boot.cluster_bytes);
    validate(
        attr,
        cluster,
        encoding.clusters(),
        volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster),
    )?;
    let unit = encoding.unit_bytes(cluster)?;
    let end = offset.checked_add(output.len() as u64).ok_or(Error::Overflow)?;
    if end > attr.data_size()? {
        return Err(Error::InvalidAttribute);
    }
    let (plain, packed) = work.get_mut(..2 * unit).ok_or(Error::Truncated)?.split_at_mut(unit);
    let result = (|| {
        let mut at = offset;
        while at < end {
            let inner = (at % unit as u64) as usize;
            let vcn = (at - inner as u64) / cluster;
            encoding.load(volume, attr, vcn, plain, packed)?;
            let n = (unit - inner).min((end - at) as usize);
            output[(at - offset) as usize..(at - offset) as usize + n].copy_from_slice(&plain[inner..inner + n]);
            at += n as u64;
        }
        Ok(())
    })();
    wipe_bytes(plain);
    result
}

/// Replace the affected units. Old physical runs stay allocated until all new
/// data has been staged, so a failed edit cannot overwrite the published file.
#[inline(never)]
pub(crate) fn change<I: WriteIo>(
    writer: &mut Writer,
    tx: &mut Tx<'_>,
    volume: &mut Volume<&mut I>,
    slot: usize,
    name: &[u8],
    offset: u64,
    input: &[u8],
    new_size: u64,
    work: &mut [u8],
) -> Result<()> {
    let (image, work) = work.split_at_mut_checked(RECORD_IMAGE).ok_or(Error::Truncated)?;
    image.copy_from_slice(tx.record(slot));
    let record = MftRecord::from_decoded(image)?;
    let old = record.stream(ATTR_DATA, name)?;
    let enc = Encoding::open(volume, &record, old, work, true)?;
    let cluster = tx.cluster_bytes();
    let stride = enc.clusters();
    let unit = enc.unit_bytes(cluster)?;
    let old_end =
        validate(old, cluster, stride, volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster))?;
    if old.nonresident {
        for extent in DataRuns::new(old.data_runs()?, 0) {
            let extent = extent?;
            if let Some(lcn) = extent.lcn {
                if tx.protected_overlap(lcn, extent.len)? {
                    return Err(Error::InvalidRunlist);
                }
            }
        }
    }
    let init = old.initialized_size()?.min(new_size);
    let write_end = offset.checked_add(input.len() as u64).ok_or(Error::Overflow)?;
    let new_end = new_size.div_ceil(unit as u64).checked_mul(stride).ok_or(Error::Overflow)?;
    let mut from = new_end.min(old_end);
    let mut to = new_end;
    if !input.is_empty() {
        from = init.min(offset) / unit as u64 * stride;
        to = write_end.div_ceil(unit as u64) * stride;
    }
    if !old.nonresident && init != 0 {
        from = 0;
        to = to.max(stride);
    }
    if new_end == 0 {
        to = 0;
    }
    if work.len() < 2 * unit {
        return Err(Error::Truncated);
    }
    let result = (|| {
        let at = old.record_offset();
        if old.nonresident {
            edit::truncate_runs(tx.record_mut(slot), at, from.min(old_end))?;
        } else {
            // Unit scratch also accommodates a maximum-length attribute name.
            let header = &mut *work;
            let n = edit::build_nonresident(ATTR_DATA, name, &[], 0, 0, 0, header)?;
            edit::replace_stream(tx.record_mut(slot), at, &header[..n])?;
        }
        let (plain, packed) = work.get_mut(..2 * unit).ok_or(Error::Truncated)?.split_at_mut(unit);
        let mut vcn = from;
        while vcn < to {
            let pos = vcn.checked_mul(cluster).ok_or(Error::Overflow)?;
            if matches!(enc, Encoding::Compressed) && pos >= init && (input.is_empty() || pos + unit as u64 <= offset) {
                let stop = if input.is_empty() { to } else { (offset / unit as u64 * stride).min(to) };
                edit::append_extent(tx.record_mut(slot), at, None, stop - vcn)?;
                vcn = stop;
                continue;
            }
            enc.load(volume, old, vcn, plain, packed)?;
            let keep = init.saturating_sub(pos).min(unit as u64) as usize;
            plain[keep..].fill(0);
            let start = pos.max(offset);
            let stop = (pos + unit as u64).min(write_end);
            if start < stop {
                plain[(start - pos) as usize..(stop - pos) as usize]
                    .copy_from_slice(&input[(start - offset) as usize..(stop - offset) as usize]);
            }
            let n = enc.store(pos, cluster, plain, packed)?;
            let mut done = 0;
            while done < n {
                let (lcn, len) = tx.allocate_data_run(volume, ((n - done) as u64) / cluster, None, true)?;
                let count = (len * cluster) as usize;
                stage(writer, &mut **volume.reader_mut(), &[(lcn * cluster, &packed[done..done + count])], true)?;
                edit::append_extent(tx.record_mut(slot), at, Some(lcn), len)?;
                done += count;
            }
            if n < unit {
                edit::append_extent(tx.record_mut(slot), at, None, stride - n as u64 / cluster)?;
            }
            vcn += stride;
        }
        if old.nonresident {
            for run in DataRuns::new(old.data_runs()?, 0) {
                let run = run?;
                if let Some(tail) = intersect(run, to, new_end)? {
                    edit::append_extent(tx.record_mut(slot), at, tail.lcn, tail.len)?;
                }
                for discarded in [intersect(run, from, to)?, intersect(run, new_end, old_end)?].into_iter().flatten() {
                    if let Some(lcn) = discarded.lcn {
                        tx.free_clusters(volume, lcn, discarded.len)?;
                    }
                }
            }
        }
        edit::p16(
            tx.record_mut(slot),
            at + af::FLAGS_OFFSET,
            match enc {
                Encoding::Compressed => af::COMPRESSED,
                Encoding::Encrypted(_) => af::ENCRYPTED,
            },
        )?;
        if matches!(enc, Encoding::Compressed) {
            edit::p16(tx.record_mut(slot), at + af::COMPRESSION_UNIT_OFFSET, af::COMPRESSION_UNIT_SHIFT)?;
        }
        edit::set_sizes(
            tx.record_mut(slot),
            at,
            new_end.checked_mul(cluster).ok_or(Error::Overflow)?,
            new_size,
            if input.is_empty() { init } else { init.max(write_end) },
        )
    })();
    wipe_bytes(&mut work[..unit]);
    result
}
