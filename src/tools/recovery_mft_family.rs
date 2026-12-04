//! Module: slate_ntfs_tools::recovery_io::models::mft_family
//! Purpose: Reconstruct MFT families, manage repair allocations, and repack growth.
//! Created: 2026-10-02
//! Architecture: family owns MFT scan/reconstruction, RepairFamily, and RepairSpace;
//!     growth repacks MFT mapping pairs when extension records grow.

use super::*;

pub(crate) mod family {
    use super::*;
    use ntfs_rs::mft::system_record;
    use ntfs_rs::mft::{attribute_layout as af, file_reference, record_layout as rf};
    use ntfs_rs::{record_edit as e, runlist::Extent};

    pub(crate) const MFT_ATTRIBUTE_RESERVE_BYTES: usize = 384;
    pub(crate) const NONRESIDENT_BUILD_OVERHEAD_BYTES: usize = 96;
    pub(crate) const MAX_MAPPING_PAIR_BYTES: usize = 1 + 2 * std::mem::size_of::<u64>();
    const MIN_ALLOCATED_MAPPING_PAIR_BYTES: u64 = 3;
    const MFT_MAPPING_HEADER_BYTES: usize = 64;
    const RESIDENT_BUILD_OVERHEAD_BYTES: usize = 32;
    const EMPTY_ATTRIBUTE_SCRATCH_BYTES: usize = 32;
    use ntfs_rs::attrlist::FAMILY_LIST_RESERVE_BYTES as ATTRIBUTE_LIST_SPACE_RESERVE_BYTES;
    const FAMILY_MEMBER_SLACK_BYTES: usize = 24;
    const ATTRIBUTE_LIST_HEADER_BYTES: usize = 26;
    const ATTRIBUTE_LIST_TYPE_OFFSET: usize = 0;
    const ATTRIBUTE_LIST_LENGTH_OFFSET: usize = 4;
    const ATTRIBUTE_LIST_NAME_LENGTH_OFFSET: usize = 6;
    const ATTRIBUTE_LIST_NAME_OFFSET_OFFSET: usize = 7;
    const ATTRIBUTE_LIST_VCN_OFFSET: usize = 8;
    const ATTRIBUTE_LIST_REFERENCE_OFFSET: usize = 16;
    const ATTRIBUTE_LIST_ID_OFFSET: usize = 24;
    const MIN_INDEX_ROOT_ROOM: usize = 64;
    const RESIDENT_INDEX_BITMAP_MAX_BYTES: usize = 64;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum MftMappingState {
        Ready,
        Reconstruct,
        WrongAnchor,
    }

    /// Distinguish recoverable descriptor loss from a contradictory critical run.
    /// Family continuation ownership is validated by the caller after bootstrap.
    pub(crate) fn mft_mapping_state(
        record: &MftRecord<'_>,
        boot: ntfs_rs::boot::BootSector,
    ) -> io::Result<MftMappingState> {
        let mut found = None;
        let mut has_list = false;
        for attribute in record.attributes() {
            let attribute = attribute?;
            has_list |= attribute.kind == ATTR_ATTRIBUTE_LIST;
            if attribute.kind != ATTR_DATA || !attribute.name_utf16le()?.is_empty() {
                continue;
            }
            if !attribute.nonresident {
                return Ok(MftMappingState::Reconstruct);
            }
            if attribute.first_vcn()? == 0 && found.replace(attribute).is_some() {
                return Ok(MftMappingState::Reconstruct);
            }
        }
        let Some(data) = found else {
            return Ok(MftMappingState::Reconstruct);
        };
        if data.flags()? != 0 {
            return Ok(MftMappingState::Reconstruct);
        }
        let mut runs = ntfs_rs::runlist::DataRuns::new(data.data_runs()?, 0);
        let Some(Ok(first)) = runs.next() else {
            return Ok(MftMappingState::Reconstruct);
        };
        let critical = system_record::MIRRORED * u64::from(boot.record_bytes);
        if first.lcn != Some(boot.mft_lcn) || first.len < critical.div_ceil(u64::from(boot.cluster_bytes)) {
            return Ok(MftMappingState::WrongAnchor);
        }
        // A readable contradictory anchor remains ambiguous even when the size
        // fields also need reconstruction.
        let minimum = system_record::RESERVED * u64::from(boot.record_bytes);
        if data.data_size()? < minimum
            || data.initialized_size()? < minimum
            || data.initialized_size()? > data.data_size()?
        {
            return Ok(MftMappingState::Reconstruct);
        }
        if ntfs_rs::write_plan::plan_nonresident_recovery(data, boot, 0, critical, |_| Ok(())).is_err() {
            return Ok(MftMappingState::Reconstruct);
        }
        if !has_list && plan_nonresident_overwrite(data, boot, 0, data.initialized_size()?, |_| Ok(())).is_err() {
            return Ok(MftMappingState::Reconstruct);
        }
        Ok(MftMappingState::Ready)
    }

    /// Recover candidate mapping from contiguous physical FILE identity groups.
    /// Raw headers establish duplicate precedence; the caller validates fixups,
    /// attributes, family ownership and the completed volume before publication.
    pub(crate) fn scan_mft_mapping<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
    ) -> io::Result<(RunSpool, u64)> {
        scan_mft_mapping_policy(image, boot, true)
    }

    fn scan_mft_mapping_policy<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        allow_isolated_duplicates: bool,
    ) -> io::Result<(RunSpool, u64)> {
        let cluster = u64::from(boot.cluster_bytes);
        let record_bytes = u64::from(boot.record_bytes);
        let volume_bytes = boot
            .total_sectors
            .checked_mul(u64::from(boot.bytes_per_sector))
            .ok_or_else(|| reject("MFT scan geometry overflow"))?;
        let mut candidates = checker::consistency::DiskInventory::new();
        let mut raw = vec![0; record_bytes as usize];
        let mut maximum = None;
        let mut group: Option<(u64, u64, u64)> = None;
        let mut physical = 0_u64;
        while physical.checked_add(record_bytes).is_some_and(|end| end <= volume_bytes) {
            image.read_exact_at(physical, &mut raw)?;
            let identity = mft_scan_identity(&raw).filter(|&number| {
                number.checked_mul(record_bytes).is_some_and(|logical| {
                    logical.checked_add(record_bytes).is_some_and(|end| end <= volume_bytes)
                        && logical % cluster == physical % cluster
                })
            });
            if let Some((start, first, last)) = group {
                if identity != last.checked_add(1) || physical != start + (last - first + 1) * record_bytes {
                    mft_scan_group(&mut candidates, start, first, last, record_bytes, cluster)?;
                    group = None;
                }
            }
            if let Some(number) = identity {
                maximum = Some(maximum.map_or(number, |old: u64| old.max(number)));
                group = Some(match group {
                    Some((start, first, _)) => (start, first, number),
                    None => (physical, number, number),
                });
            }
            physical += if identity.is_some() { record_bytes } else { record_bytes.min(cluster) };
        }
        if let Some((start, first, last)) = group {
            mft_scan_group(&mut candidates, start, first, last, record_bytes, cluster)?;
        }
        let bytes = maximum
            .and_then(|number| number.checked_add(1))
            .and_then(|records| records.checked_mul(record_bytes))
            .filter(|&bytes| bytes >= system_record::RESERVED * record_bytes)
            .ok_or_else(|| reject("MFT scan lacks the required initialized record range"))?;
        let clusters = bytes.div_ceil(cluster);
        let critical_clusters = (system_record::MIRRORED * record_bytes).div_ceil(cluster);
        let mut input = std::io::BufReader::new(candidates.finish()?);
        let mut pending = checker::consistency::inventory_next(&mut input)?;
        let mut runs = RunSpool::new()?;
        let mut cluster_raw = vec![0; cluster as usize];
        for vcn in 0..clusters {
            if pending.is_none_or(|[row_vcn, _, _, _]| row_vcn != vcn) {
                return Err(reject("MFT scan leaves an unmapped cluster"));
            }
            let mut selected: Option<(u64, u64, u64)> = None;
            while pending.is_some_and(|[row_vcn, _, _, _]| row_vcn == vcn) {
                let [_, lcn, _, mut end] = pending.unwrap();
                while pending.is_some_and(|[row_vcn, row_lcn, _, _]| row_vcn == vcn && row_lcn == lcn) {
                    let [_, _, _, next_end] = pending.unwrap();
                    end = end.max(next_end);
                    pending = checker::consistency::inventory_next(&mut input)?;
                }
                if vcn < critical_clusters {
                    if lcn == boot.mft_lcn + vcn {
                        selected = Some((lcn, end, 0));
                    } else if lcn != boot.mft_mirror_lcn + vcn {
                        return Err(reject("MFT scan has a contradictory critical-record copy"));
                    }
                    continue;
                }
                if selected.is_some() && !allow_isolated_duplicates {
                    return Err(reject("MFT header repair has competing physical record copies"));
                }
                let score = mft_scan_cluster_score(image, boot, vcn, lcn, &mut cluster_raw)?;
                match selected {
                    Some((_, previous_end, _)) if end.min(previous_end) - vcn > 1 => {
                        return Err(reject("MFT scan has overlapping multi-cluster record copies"));
                    }
                    Some((_, _, previous_score)) if score <= previous_score => {}
                    _ => selected = Some((lcn, end, score)),
                }
            }
            let lcn = selected.ok_or_else(|| reject("MFT scan lacks its primary critical-record anchor"))?.0;
            runs.push(Extent { vcn, lcn: Some(lcn), len: 1 })?;
        }
        Ok((runs, bytes))
    }

    fn mft_scan_identity(raw: &[u8]) -> Option<u64> {
        if raw.get(..rf::SIGNATURE_BYTES) != Some(b"FILE")
            || ntfs_rs::bytes::u16_at(raw, rf::USA_OFFSET).ok()? < rf::HEADER_BYTES as u16
        {
            return None;
        }
        Some(
            u64::from(u32_at(raw, rf::NUMBER_LOW_OFFSET).ok()?)
                | (u64::from(ntfs_rs::bytes::u16_at(raw, rf::NUMBER_HIGH_OFFSET).ok()?) << rf::NUMBER_HIGH_SHIFT),
        )
    }

    // Group boundaries retain the overlap width needed to reject competing ranges.
    fn mft_scan_group(
        candidates: &mut checker::consistency::DiskInventory,
        physical: u64,
        first: u64,
        last: u64,
        record_bytes: u64,
        cluster: u64,
    ) -> io::Result<()> {
        let first_vcn = first * record_bytes / cluster;
        let end_vcn = ((last + 1) * record_bytes).div_ceil(cluster);
        for vcn in first_vcn..end_vcn {
            candidates.push([vcn, physical / cluster + vcn - first_vcn, first_vcn, end_vcn])?;
        }
        Ok(())
    }

    // A torn USA must not promote a later copy over an equally complete raw group.
    fn mft_scan_cluster_score<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        vcn: u64,
        lcn: u64,
        raw: &mut [u8],
    ) -> io::Result<u64> {
        image.read_exact_at(lcn * u64::from(boot.cluster_bytes), raw)?;
        let mut expected = vcn * u64::from(boot.cluster_bytes) / u64::from(boot.record_bytes);
        let mut score = 0;
        for record in raw.chunks(boot.record_bytes as usize) {
            score += u64::from(mft_scan_identity(record) == Some(expected));
            expected += 1;
        }
        Ok(score)
    }

    /// Read a complete base list through the ordinary checked attribute reader.
    /// External lists must be fully initialized and physically covered before
    /// their entries can authorize continuation ownership.
    pub(crate) fn mft_attribute_list<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        attribute: Attribute<'_>,
    ) -> io::Result<Vec<u8>> {
        if !attribute.nonresident {
            return Ok(attribute.resident_value()?.to_vec());
        }
        let length = attribute.data_size()?;
        let volume_bytes = boot
            .total_sectors
            .checked_mul(u64::from(boot.bytes_per_sector))
            .ok_or_else(|| reject("MFT list geometry overflow"))?;
        if attribute.flags()? != 0
            || attribute.first_vcn()? != 0
            || attribute.initialized_size()? != length
            || length > volume_bytes
        {
            return Err(reject("MFT list lacks a complete physical stream"));
        }
        plan_nonresident_overwrite(attribute, boot, 0, length, |_| Ok(()))?;
        let length = length as usize;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(io::Error::other)?;
        bytes.resize(length, 0);
        Volume::new(image, boot)?.read_attribute(attribute, 0, &mut bytes)?;
        Ok(bytes)
    }

    // A zero sequence or stale sequence in a same-base backreference can be
    // restored from the intact list only when all other attributes keep exact
    // membership. Distinct nonzero sequences and different base numbers refuse.
    fn mft_member_header_repairs<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        record: &MftRecord<'_>,
        runs: &RunSpool,
    ) -> io::Result<Vec<Patch>> {
        let Some(list) = record
            .attributes()
            .find_map(|attribute| attribute.ok().filter(|attribute| attribute.kind == ATTR_ATTRIBUTE_LIST))
        else {
            return Ok(Vec::new());
        };
        let list = mft_attribute_list(image, boot, list)?;
        let entries = ntfs_rs::attrlist::AttributeList::new(&list).collect::<ntfs_rs::Result<Vec<_>>>()?;
        let base_reference = file_reference(0, record.sequence_number()?)?;
        let mut references = BTreeMap::new();
        for entry in &entries {
            if entry.kind != ATTR_DATA || !entry.name_utf16le.is_empty() || entry.first_vcn == 0 {
                continue;
            }
            let number = ntfs_rs::mft::reference_number(entry.file_reference);
            if references.insert(number, entry.file_reference).is_some_and(|old| old != entry.file_reference) {
                return Err(reject("MFT list has competing continuation identities"));
            }
        }
        let mut patches = Vec::new();
        for (number, reference) in references {
            let before = mft_scan_read_record(image, boot, runs, number)?;
            let mut decoded = before.clone();
            let member = MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
            // The checked mapping binds legacy records to this listed slot.
            // Their USA is preserved; all independent ownership checks remain.
            let sequence = u64::from(member.sequence_number()?);
            let owner = member.base_file_reference()?;
            if sequence == u64::from(ntfs_rs::mft::reference_sequence(reference)) && owner == base_reference {
                continue;
            }
            if number < system_record::RESERVED
                || member.physical_record_number()?.is_some_and(|identity| identity != number)
                || member.flags()? & rf::IN_USE == 0
                || u64::from(ntfs_rs::mft::reference_sequence(reference)) == 0
                || (sequence != 0 && sequence != u64::from(ntfs_rs::mft::reference_sequence(reference)))
                || owner == 0
                || ntfs_rs::mft::reference_number(owner) != 0
            {
                return Err(reject("MFT continuation header lacks unambiguous ownership"));
            }
            let attributes = member.attributes().collect::<ntfs_rs::Result<Vec<_>>>()?;
            let matches = |attribute: &Attribute<'_>, entry: &ntfs_rs::attrlist::ListEntry<'_>| {
                attribute.id == entry.attribute_id
                    && attribute.kind == entry.kind
                    && attribute.name_utf16le().is_ok_and(|name| name == entry.name_utf16le)
                    && if attribute.nonresident {
                        attribute.first_vcn().ok() == Some(entry.first_vcn)
                    } else {
                        entry.first_vcn == 0
                    }
            };
            for attribute in &attributes {
                if attribute.kind == ATTR_DATA && attribute.name_utf16le()?.is_empty() {
                    continue;
                }
                if entries.iter().filter(|entry| entry.file_reference == reference && matches(attribute, entry)).count()
                    != 1
                {
                    return Err(reject("MFT header repair would change non-DATA membership"));
                }
            }
            for entry in entries.iter().filter(|entry| {
                entry.file_reference == reference && (entry.kind != ATTR_DATA || !entry.name_utf16le.is_empty())
            }) {
                if attributes.iter().filter(|attribute| matches(attribute, entry)).count() != 1 {
                    return Err(reject("MFT header repair lacks a surviving listed attribute"));
                }
            }
            decoded[rf::SEQUENCE_OFFSET..rf::SEQUENCE_END]
                .copy_from_slice(&((u64::from(ntfs_rs::mft::reference_sequence(reference))) as u16).to_le_bytes());
            decoded[rf::BASE_REFERENCE_OFFSET..rf::BASE_REFERENCE_END].copy_from_slice(&base_reference.to_le_bytes());
            protect_mft_record(&mut decoded, boot.bytes_per_sector)?;
            let start = number * u64::from(boot.record_bytes);
            let end = start + u64::from(boot.record_bytes);
            let cluster = u64::from(boot.cluster_bytes);
            for index in 0..runs.len() {
                let run = runs.get(index)?;
                let first = start.max(run.vcn * cluster);
                let stop = end.min((run.vcn + run.len) * cluster);
                if first >= stop {
                    continue;
                }
                let offset = (first - start) as usize;
                let length = (stop - first) as usize;
                patches.push(Patch::new(
                    run.lcn.ok_or_else(|| reject("MFT header repair is sparse"))? * cluster + first - run.vcn * cluster,
                    before[offset..offset + length].to_vec(),
                    decoded[offset..offset + length].to_vec(),
                ));
            }
        }
        if !patches.is_empty() {
            // Header authority requires one physical mapping, even where an
            // ordinary descriptor repair permits a calibrated isolated duplicate.
            scan_mft_mapping_policy(image, boot, false)?;
        }
        Ok(patches)
    }

    // Retained descriptors must agree with the mapping. A complete scanned
    // mapping can replace damaged DATA descriptors only in checked owned members.
    fn mft_reconstruction_prefix<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        record: &MftRecord<'_>,
        runs: &RunSpool,
        bytes: u64,
        rebuild_descriptors: bool,
    ) -> io::Result<(u64, Option<u16>)> {
        let last = runs.get(runs.len().checked_sub(1).ok_or_else(|| reject("empty MFT mapping"))?)?;
        let clusters = last
            .vcn
            .checked_add(last.len)
            .filter(|&clusters| clusters >= bytes.div_ceil(u64::from(boot.cluster_bytes)))
            .ok_or_else(|| reject("MFT mapping is shorter than its initialized range"))?;
        let mut list = None;
        for attribute in record.attributes() {
            let attribute = attribute?;
            if attribute.kind == ATTR_ATTRIBUTE_LIST && list.replace(attribute).is_some() {
                return Err(reject("MFT base has competing attribute lists"));
            }
        }
        let Some(list) = list else {
            return Ok((clusters, None));
        };
        let list_bytes = mft_attribute_list(image, boot, list)?;
        let entries = ntfs_rs::attrlist::AttributeList::new(&list_bytes).collect::<ntfs_rs::Result<Vec<_>>>()?;
        let base_reference = file_reference(0, record.sequence_number()?)?;
        let mut data: Vec<_> =
            entries.into_iter().filter(|entry| entry.kind == ATTR_DATA && entry.name_utf16le.is_empty()).collect();
        data.sort_by_key(|entry| entry.first_vcn);
        let first = data.first().ok_or_else(|| reject("MFT list omits its base DATA identity"))?;
        if first.first_vcn != 0 || first.file_reference != base_reference {
            return Err(reject("MFT list lacks its owned base DATA identity"));
        }
        let prefix = data.get(1).map_or(clusters, |entry| entry.first_vcn);
        if prefix < (system_record::MIRRORED * u64::from(boot.record_bytes)).div_ceil(u64::from(boot.cluster_bytes)) {
            return Err(reject("MFT continuation interrupts its critical prefix"));
        }
        let mut next = prefix;
        for (index, entry) in data.iter().enumerate().skip(1) {
            if entry.first_vcn != next || entry.file_reference == base_reference {
                return Err(reject("MFT DATA continuation is not an external contiguous segment"));
            }
            let number = ntfs_rs::mft::reference_number(entry.file_reference);
            let mut raw = mft_scan_read_record(image, boot, runs, number)?;
            let member = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
            let identity = member.physical_record_number()?;
            if identity.is_some_and(|identity| identity != number)
                || member.sequence_number()? as u64 != u64::from(ntfs_rs::mft::reference_sequence(entry.file_reference))
                || member.base_file_reference()? != base_reference
                || member.flags()? & rf::IN_USE == 0
            {
                return Err(reject("MFT DATA continuation has a stale or foreign owner"));
            }
            if rebuild_descriptors {
                let end = data.get(index + 1).map_or(clusters, |next| next.first_vcn);
                if end <= next || end > clusters {
                    return Err(reject("MFT DATA continuation has a contradictory list range"));
                }
                for attribute in member.attributes() {
                    attribute?;
                }
                next = end;
                continue;
            }
            let attributes = member.attributes().collect::<ntfs_rs::Result<Vec<_>>>()?;
            let attribute = attributes
                .into_iter()
                .find(|attribute| {
                    attribute.id == entry.attribute_id
                        && attribute.kind == ATTR_DATA
                        && attribute.name_utf16le().is_ok_and(|name| name.is_empty())
                })
                .ok_or_else(|| reject("MFT DATA continuation is missing its listed attribute"))?;
            if !attribute.nonresident || attribute.flags()? != 0 || attribute.first_vcn()? != next {
                return Err(reject("MFT DATA continuation has a contradictory descriptor"));
            }
            let end = attribute
                .last_vcn()?
                .checked_add(1)
                .filter(|&end| end > next && end <= clusters)
                .ok_or_else(|| reject("MFT DATA continuation exceeds the recovered stream"))?;
            ntfs_rs::write_plan::plan_nonresident_recovery(
                attribute,
                boot,
                next * u64::from(boot.cluster_bytes),
                (end - next) * u64::from(boot.cluster_bytes),
                |_| Ok(()),
            )?;
            for extent in ntfs_rs::runlist::DataRuns::new(attribute.data_runs()?, next) {
                let extent = extent?;
                let mut covered = extent.vcn;
                for index in 0..runs.len() {
                    let expected = runs.get(index)?;
                    let start = extent.vcn.max(expected.vcn);
                    let stop = (extent.vcn + extent.len).min(expected.vcn + expected.len);
                    if start >= stop {
                        continue;
                    }
                    if start != covered
                        || extent.lcn.map(|lcn| lcn + start - extent.vcn)
                            != expected.lcn.map(|lcn| lcn + start - expected.vcn)
                    {
                        return Err(reject("MFT continuation differs from the recovered physical mapping"));
                    }
                    covered = stop;
                }
                if covered != extent.vcn + extent.len {
                    return Err(reject("MFT continuation lacks recovered physical coverage"));
                }
            }
            next = end;
        }
        if next != clusters {
            return Err(reject("MFT family lacks the complete recovered tail"));
        }
        Ok((prefix, Some(first.attribute_id)))
    }

    // Read one bounded physical record through candidate runs; decoding and
    // ownership checks remain mandatory before those bytes can authorize repair.
    fn mft_scan_read_record<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        runs: &RunSpool,
        number: u64,
    ) -> io::Result<Vec<u8>> {
        let cluster = u64::from(boot.cluster_bytes);
        let start = number
            .checked_mul(u64::from(boot.record_bytes))
            .ok_or_else(|| reject("MFT candidate record offset overflow"))?;
        let end = start
            .checked_add(u64::from(boot.record_bytes))
            .ok_or_else(|| reject("MFT candidate record range overflow"))?;
        let mut raw = vec![0; boot.record_bytes as usize];
        let mut covered = start;
        for index in 0..runs.len() {
            let run = runs.get(index)?;
            let first = start.max(run.vcn * cluster);
            let stop = end.min((run.vcn + run.len) * cluster);
            if first >= stop {
                continue;
            }
            if first != covered {
                return Err(reject("MFT candidate record has a mapping gap"));
            }
            let physical =
                run.lcn.ok_or_else(|| reject("MFT candidate record is sparse"))? * cluster + first - run.vcn * cluster;
            image.read_exact_at(physical, &mut raw[(first - start) as usize..(stop - start) as usize])?;
            covered = stop;
        }
        if covered != end {
            return Err(reject("MFT candidate record is incompletely mapped"));
        }
        Ok(raw)
    }

    /// Rebuild DATA in an intact base whose mapping fits one physical record.
    /// The proposed protected record still requires caller validation/publication.
    pub(crate) fn reconstruct_mft_data<R: ReadAt>(
        image: &mut R,
        boot: ntfs_rs::boot::BootSector,
        raw: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut decoded = raw.to_vec();
        let record = MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
        if record.attributes().any(|attribute| attribute.is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST)) {
            return Err(reject("MFT mapping reconstruction requires family publication"));
        }
        let (runs, bytes) = scan_mft_mapping(image, boot)?;
        let mut proposed = mft_mapping_image(&decoded, boot, &runs, bytes, bytes, None, decoded.len())?;
        protect_mft_record(&mut proposed, boot.bytes_per_sector)?;
        Ok(proposed)
    }

    // Keep complete mapping in decoded scratch. Physical publication and its
    // descriptor capacity belong to the caller's ordinary family publisher.
    fn mft_mapping_image(
        decoded: &[u8],
        boot: ntfs_rs::boot::BootSector,
        runs: &RunSpool,
        data_bytes: u64,
        initialized: u64,
        listed_identity: Option<u16>,
        capacity: usize,
    ) -> io::Result<Vec<u8>> {
        let parsed = MftRecord::from_decoded(decoded)?;
        if parsed.base_file_reference()? != 0
            || parsed.flags()? & rf::IN_USE == 0
            || parsed.physical_record_number()?.is_some_and(|number| number != system_record::MFT)
        {
            return Err(reject("MFT reconstruction lacks a valid boot-anchored base record"));
        }
        let mut remove = Vec::new();
        let mut identity = listed_identity;
        for attribute in parsed.attributes() {
            let attribute = attribute?;
            if attribute.kind == ATTR_ATTRIBUTE_LIST {
                remove.push(attribute.record_offset());
            } else if attribute.kind == ATTR_DATA && attribute.name_utf16le()?.is_empty() {
                remove.push(attribute.record_offset());
                identity.get_or_insert(attribute.id);
            }
        }
        // Even the shortest descriptor takes three bytes. Bound caller-owned
        // scratch before collecting spooled extents; physical capacity belongs
        // to the family publisher or the single-record caller.
        if capacity < decoded.len() || runs.len() > capacity as u64 / MIN_ALLOCATED_MAPPING_PAIR_BYTES {
            return Err(reject("reconstructed MFT mapping requires extension records"));
        }
        let extents = (0..runs.len()).map(|number| runs.get(number)).collect::<io::Result<Vec<_>>>()?;
        let mut attribute = vec![0; capacity];
        let allocated = runs
            .mapped_clusters()?
            .checked_mul(u64::from(boot.cluster_bytes))
            .ok_or_else(|| reject("MFT reconstructed allocation overflow"))?;
        let length =
            e::build_nonresident(ATTR_DATA, &[], &extents, allocated, data_bytes, initialized, &mut attribute)?;
        attribute.truncate(length);
        let mut record = decoded.to_vec();
        record.resize(capacity, 0);
        e::p32(&mut record, rf::CAPACITY_OFFSET, u32::try_from(capacity).map_err(io::Error::other)?)?;
        for offset in remove.into_iter().rev() {
            e::remove(&mut record, offset)?;
        }
        let offset = e::insert(&mut record, &attribute)?;
        if let Some(identity) = identity {
            e::p16(&mut record, offset + af::ID_OFFSET, identity)?;
        }
        e::validate(&record)?;
        Ok(record)
    }

    // Capacity comes from the complete checked mapping, independently of stream
    // length fields. Slots in an allocated but uninitialized suffix remain real.
    fn mft_physical_capacity<R: ReadAt>(volume: &Volume<R>, mft: &MftRecord<'_>) -> io::Result<u64> {
        let data = mft.stream(ATTR_DATA, &[])?;
        if !data.nonresident || data.flags()? != 0 {
            return Err(reject("MFT padding lacks a dense physical mapping"));
        }
        let mut clusters = 0_u64;
        for extent in ntfs_rs::runlist::DataRuns::new(data.data_runs()?, 0) {
            let extent = extent?;
            if extent.vcn != clusters || extent.lcn.is_none() {
                return Err(reject("MFT padding lacks continuous physical coverage"));
            }
            clusters = clusters.checked_add(extent.len).ok_or_else(|| reject("MFT capacity overflow"))?;
        }
        let bytes = clusters
            .checked_mul(u64::from(volume.boot.cluster_bytes))
            .ok_or_else(|| reject("MFT capacity overflow"))?;
        ntfs_rs::write_plan::plan_nonresident_recovery(data, volume.boot, 0, bytes, |_| Ok(()))?;
        Ok(bytes / u64::from(volume.boot.record_bytes))
    }

    // A resident value remains in its checked owner with its existing attribute ID.
    // Missing allocation bits are refused; growth only supplies reserved padding.
    pub(crate) fn mft_resident_bitmap_repairs<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        clear_padding: bool,
        mut emit: impl FnMut(Patch) -> io::Result<()>,
    ) -> io::Result<()> {
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        if bitmap.nonresident {
            return Ok(());
        }
        if bitmap.flags()? != 0 {
            return Err(reject("unsupported resident MFT bitmap flags"));
        }
        let old = bitmap.resident_value()?;
        let initialized = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
        if (old.len() as u64) < initialized.div_ceil(BITMAP_BITS_PER_BYTE) {
            return Err(reject("resident MFT bitmap lacks actual allocation bits"));
        }
        let size = ((old.len() as u64).div_ceil(BITMAP_WORD_BYTES) * BITMAP_WORD_BYTES)
            .max(initialized.div_ceil(BITMAP_WORD_BITS) * BITMAP_WORD_BYTES);
        let mut value = old.to_vec();
        value.resize(size as usize, 0);
        if clear_padding {
            let slots = mft_physical_capacity(volume, mft)?;
            let offset = (slots / BITMAP_BITS_PER_BYTE) as usize;
            if offset < value.len() {
                let partial = slots % BITMAP_BITS_PER_BYTE;
                value[offset] &= if partial == 0 { 0 } else { (1_u8 << partial) - 1 };
                value[offset + 1..].fill(0);
            }
        }
        if value == old {
            return Ok(());
        }
        let family = RepairFamily::load(volume, mft, system_record::MFT)?;
        let mut plan = RepairPlan::new(
            volume
                .boot
                .total_sectors
                .checked_mul(u64::from(volume.boot.bytes_per_sector))
                .ok_or_else(|| reject("MFT bitmap publication length overflow"))?,
        )?;
        let mut target = None;
        for (&reference, (_, member)) in &family.members {
            for attribute in MftRecord::from_decoded(member)?.attributes() {
                let attribute = attribute?;
                if attribute.kind == ATTR_BITMAP
                    && attribute.name_utf16le()?.is_empty()
                    && target.replace((reference, attribute.record_offset())).is_some()
                {
                    return Err(reject("competing resident MFT bitmap owners"));
                }
            }
        }
        let (reference, offset) = target.ok_or_else(|| reject("missing resident MFT bitmap owner"))?;
        let (before, member) = &family.members[&reference];
        let mut after = member.clone();
        e::set_resident_value(&mut after, offset, &value)?;
        e::validate(&after)?;
        protect_mft_record(&mut after, volume.boot.bytes_per_sector)?;
        repair_record_patch(
            volume,
            mft.stream(ATTR_DATA, &[])?,
            ntfs_rs::mft::reference_number(reference),
            before,
            &after,
            &mut plan,
        )?;
        for patch in plan.iter() {
            emit(patch?)?;
        }
        Ok(())
    }

    // Only bits beyond complete dense physical capacity are padding. Declared
    // initialization may be damaged, so bits inside that mapping remain intact.
    pub(crate) fn mft_bitmap_padding_repairs<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        mut emit: impl FnMut(Patch) -> io::Result<()>,
    ) -> io::Result<()> {
        let slots = mft_physical_capacity(volume, mft)?;
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        if !bitmap.nonresident {
            return mft_resident_bitmap_repairs(volume, mft, true, emit);
        }
        let end = bitmap.initialized_size()?;
        let mut offset = slots / BITMAP_BITS_PER_BYTE;
        while offset < end {
            let count = (end - offset).min(REPAIR_CHUNK_BYTES) as usize;
            let mut before = vec![0; count];
            volume.read_attribute(bitmap, offset, &mut before)?;
            let mut after = vec![0; count];
            if offset == slots / BITMAP_BITS_PER_BYTE && slots % BITMAP_BITS_PER_BYTE != 0 {
                after[0] = before[0] & ((1_u8 << (slots % BITMAP_BITS_PER_BYTE)) - 1);
            }
            if after != before {
                for span in overwrite_spans(bitmap, volume.boot, offset, count as u64)? {
                    let start = span.source_offset as usize;
                    let stop = start + span.length as usize;
                    emit(Patch::new(span.physical_offset, before[start..stop].to_vec(), after[start..stop].to_vec()))?;
                }
            }
            offset += count as u64;
        }
        Ok(())
    }

    // With no usable list, a unique complete mapping can locate members whose
    // physical identity and exact base backreference independently agree.
    fn mft_unlisted_members<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        reference: u64,
    ) -> io::Result<BTreeMap<u64, (Vec<u8>, Vec<u8>)>> {
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
        let volume_clusters = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
        let mut members = BTreeMap::new();
        for number in 0..slots {
            let mut raw = vec![0; volume.boot.record_bytes as usize];
            volume.read_mft_record(mft, number, &mut raw)?;
            let before = raw.clone();
            let member = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
            if member.flags()? & rf::IN_USE == 0 {
                continue;
            }
            let owner = member.base_file_reference()?;
            if number != 0 && owner != reference {
                if owner != 0 {
                    // A foreign continuation cannot authorize the lost MFT list,
                    // especially when it claims those same physical DATA runs.
                    for attribute in member.attributes() {
                        let attribute = attribute?;
                        if attribute.kind != ATTR_DATA
                            || !attribute.nonresident
                            || !attribute.name_utf16le()?.is_empty()
                        {
                            continue;
                        }
                        for claimed in ntfs_rs::runlist::DataRuns::new(attribute.data_runs()?, attribute.first_vcn()?) {
                            let claimed = claimed?;
                            let Some(start) = claimed.lcn else { continue };
                            let end = start
                                .checked_add(claimed.len)
                                .filter(|&end| end <= volume_clusters)
                                .ok_or_else(|| reject("foreign MFT candidate DATA exceeds the volume"))?;
                            for mapped in ntfs_rs::runlist::DataRuns::new(mft.stream(ATTR_DATA, &[])?.data_runs()?, 0) {
                                let mapped = mapped?;
                                let Some(lcn) = mapped.lcn else { continue };
                                let mapped_end = lcn
                                    .checked_add(mapped.len)
                                    .filter(|&end| end <= volume_clusters)
                                    .ok_or_else(|| reject("recovered MFT DATA exceeds the volume"))?;
                                if start < mapped_end && lcn < end {
                                    return Err(reject("unlisted MFT DATA has a competing foreign owner"));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            let sequence = u64::from(member.sequence_number()?);
            if member.physical_record_number()? != Some(number)
                || sequence == 0
                || (number == 0
                    && (member.base_file_reference()? != 0
                        || sequence != u64::from(ntfs_rs::mft::reference_sequence(reference))))
            {
                return Err(reject("unlisted MFT member lacks its physical ownership identity"));
            }
            for attribute in member.attributes() {
                let attribute = attribute?;
                if number != 0 && attribute.kind == ATTR_ATTRIBUTE_LIST {
                    return Err(reject("unlisted MFT member has competing family topology"));
                }
            }
            members.insert(file_reference(number, sequence as u16)?, (before, raw));
        }
        if !members.contains_key(&reference) {
            return Err(reject("unlisted MFT family lacks its critical base"));
        }
        Ok(members)
    }

    // A stale allocation claim can be cleared only for a framed, modern empty
    // placeholder. Missing flags on a record with any surviving attributes do not
    // establish that its ownership has ended.
    pub(crate) fn mft_empty_free_slot(record: &MftRecord<'_>, number: u64) -> io::Result<bool> {
        if number < system_record::RESERVED
            || record.physical_record_number()? != Some(number)
            || record.flags()? != 0
            || record.sequence_number()? == 0
        {
            return Ok(false);
        }
        if let Some(attribute) = record.attributes().next() {
            attribute?;
            return Ok(false);
        }
        Ok(true)
    }

    // A historical backreference is harmless only when its readable live base
    // has no membership for this empty slot. Reuse ordinary family validation;
    // unreadable or contradictory live ownership cannot authorize clearing.
    pub(crate) fn mft_empty_slot_unowned<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        record: &MftRecord<'_>,
        number: u64,
    ) -> io::Result<bool> {
        let owner = record.base_file_reference()?;
        if owner == 0 {
            return Ok(true);
        }
        let base = ntfs_rs::mft::reference_number(owner);
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
        if base >= slots {
            return Ok(true);
        }
        let mut raw = vec![0; volume.boot.record_bytes as usize];
        volume.read_mft_record(mft, base, &mut raw)?;
        let candidate = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
        if candidate.flags()? & rf::IN_USE == 0 {
            return Ok(true);
        }
        let family = RepairFamily::load(volume, mft, base)?;
        Ok(!family.members.keys().any(|reference| ntfs_rs::mft::reference_number(*reference) == number))
    }

    // Reconcile missing bitmap bits with every framed, uniquely mapped record.
    // Retain readable claims; only framed empty slots can lose stale claims.
    // Validate live families before exposing any derived free space.
    fn mft_missing_bitmap_bits<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        members: &BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    ) -> io::Result<Option<(File, u64)>> {
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let known = bitmap.initialized_size()?;
        let slots = mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes);
        if bitmap.flags()? != 0 || known > bitmap.data_size()? {
            return Err(reject("unsupported MFT bitmap initialization"));
        }
        let readable = !bitmap.nonresident
            || (bitmap.first_vcn()? == 0
                && plan_nonresident_overwrite(bitmap, volume.boot, 0, known, |_| Ok(())).is_ok());
        let known = if readable { known } else { 0 };
        if readable && known >= slots.div_ceil(BITMAP_BITS_PER_BYTE) {
            return Ok(None);
        }
        let bytes = bitmap
            .data_size()?
            .checked_add(BITMAP_WORD_BYTES - 1)
            .map(|bytes| (bytes & !(BITMAP_WORD_BYTES - 1)).max(slots.div_ceil(BITMAP_WORD_BITS) * BITMAP_WORD_BYTES))
            .ok_or_else(|| reject("derived MFT bitmap length overflow"))?;
        let mut value = checker::consistency::scratch_file()?;
        let mut cache = (u64::MAX, [0_u8; BITMAP_CACHE_BYTES]);
        let mut byte = 0_u8;
        let boot = volume.boot;
        let mut raw = vec![0; boot.record_bytes as usize];
        for number in 0..slots {
            if number % BITMAP_BITS_PER_BYTE == 0 {
                byte = if number / BITMAP_BITS_PER_BYTE < known {
                    bitmap_byte(volume, bitmap, number / BITMAP_BITS_PER_BYTE, known, &mut cache)?
                } else {
                    0
                };
            }
            volume.read_mft_record(mft, number, &mut raw)?;
            let sequence = MftRecord::parse(&mut raw, boot.bytes_per_sector)?.sequence_number()?;
            // Checked table members can already carry a private placeholder for
            // an unreadable bitmap descriptor. Reuse that same generation here.
            if let Some((_, decoded)) = file_reference(number, sequence).ok().and_then(|id| members.get(&id)) {
                raw.copy_from_slice(decoded);
            }
            e::validate(&raw)?;
            let record = MftRecord::from_decoded(&raw)?;
            let identity = record.physical_record_number()?;
            let legacy_live = identity.is_none()
                && number >= system_record::RESERVED
                && record.flags()? & rf::IN_USE != 0
                && record.sequence_number()? != 0;
            if (identity != Some(number) && !legacy_live) || record.flags()? & !rf::KNOWN_FLAGS != 0 {
                return Err(reject("missing MFT bit lacks a checked mapped record identity"));
            }
            // Legacy live slots require the complete mapped family below.
            // List references, sequences and backreferences establish members;
            // USA bytes cannot identify a record or establish unused space.
            if record.flags()? & rf::IN_USE == 0 {
                if byte & (1 << (number % BITMAP_BITS_PER_BYTE)) != 0 {
                    if !mft_empty_free_slot(&record, number)? {
                        return Err(reject("claimed free MFT slot lacks an empty physical record"));
                    }
                    let owner = record.base_file_reference()?;
                    // This MFT family's membership was already validated against
                    // the recovered mapping; its damaged raw base is not authority.
                    let unowned = if owner != 0 && ntfs_rs::mft::reference_number(owner) == 0 {
                        !members.keys().any(|reference| ntfs_rs::mft::reference_number(*reference) == number)
                    } else {
                        mft_empty_slot_unowned(volume, mft, &record, number)?
                    };
                    if !unowned {
                        return Err(reject("claimed empty MFT slot still has live ownership"));
                    }
                    byte &= !(1 << (number % BITMAP_BITS_PER_BYTE));
                }
                if number % BITMAP_BITS_PER_BYTE == BITMAP_BITS_PER_BYTE - 1 || number + 1 == slots {
                    value.write_all(&[byte])?;
                    byte = 0;
                }
                continue;
            }
            let sequence = u64::from(record.sequence_number()?);
            if sequence == 0 {
                return Err(reject("missing MFT bit has an unowned live record"));
            }
            let reference = file_reference(number, sequence as u16)?;
            let owner = record.base_file_reference()?;
            if !members.contains_key(&reference) {
                let base = if owner == 0 { reference } else { owner };
                let family = RepairFamily::load(volume, mft, ntfs_rs::mft::reference_number(base))?;
                if family.reference != base || !family.members.contains_key(&reference) {
                    return Err(reject("missing MFT bit has a stale or foreign family owner"));
                }
                for (&identity, (_, decoded)) in &family.members {
                    let member = MftRecord::from_decoded(decoded)?;
                    let expected_owner =
                        if identity == family.reference { rf::NO_BASE_REFERENCE } else { family.reference };
                    let mapped_legacy_member = member.physical_record_number()?.is_none()
                        && ntfs_rs::mft::reference_number(identity) >= system_record::RESERVED
                        && member.base_file_reference()? == expected_owner;
                    if (member.physical_record_number()? != Some(ntfs_rs::mft::reference_number(identity))
                        && !mapped_legacy_member)
                        || member.flags()? & rf::IN_USE == 0
                        || u64::from(member.sequence_number()?) != u64::from(ntfs_rs::mft::reference_sequence(identity))
                    {
                        return Err(reject("missing MFT bit has a contradictory family identity"));
                    }
                }
            }
            byte |= 1 << (number % BITMAP_BITS_PER_BYTE);
            if number % BITMAP_BITS_PER_BYTE == BITMAP_BITS_PER_BYTE - 1 || number + 1 == slots {
                value.write_all(&[byte])?;
                byte = 0;
            }
        }
        let mut present = value.stream_position()?;
        let zeros = [0_u8; BITMAP_CACHE_BYTES];
        while present < bytes {
            let count = (bytes - present).min(zeros.len() as u64) as usize;
            value.write_all(&zeros[..count])?;
            present += count as u64;
        }
        value.rewind()?;
        Ok(Some((value, bytes)))
    }

    // Replace one unreadable first segment only in private decoded scratch. Its
    // owner and ID remain available to the ordinary family publisher; independently
    // validated physical records must supply every actual bit before allocation.
    fn mft_unreadable_bitmap(decoded: &mut [u8], boot: ntfs_rs::boot::BootSector) -> io::Result<bool> {
        let mut damaged_bitmap = None;
        for attribute in MftRecord::from_decoded(decoded)?.attributes() {
            let attribute = attribute?;
            if attribute.kind == ATTR_BITMAP
                && attribute.name_utf16le()?.is_empty()
                && attribute.nonresident
                && attribute.first_vcn()? == 0
                && ntfs_rs::write_plan::plan_nonresident_recovery(attribute, boot, 0, 0, |_| Ok(())).is_err()
            {
                if attribute.flags()? != 0
                    || damaged_bitmap.replace((attribute.record_offset(), attribute.id)).is_some()
                {
                    return Err(reject("MFT bitmap has unsupported or competing descriptors"));
                }
            }
        }
        if let Some((offset, identity)) = damaged_bitmap {
            // Unreadable bytes provide no allocation claims. A private empty
            // descriptor permits checked record-state derivation below; it is
            // never published or used by an allocator.
            e::remove(decoded, offset)?;
            let mut empty = [0; EMPTY_ATTRIBUTE_SCRATCH_BYTES];
            let length = e::build_resident(ATTR_BITMAP, &[], &[], &mut empty)?;
            let at = e::insert(decoded, &empty[..length])?;
            e::p16(decoded, at + af::ID_OFFSET, identity)?;
        }
        Ok(damaged_bitmap.is_some())
    }

    /// Consolidate checked MFT DATA segments through ordinary family publication.
    /// The temporary full mapping is never itself published. Every returned
    /// preimage is read from the real input view, including the mirrored base.
    pub(crate) fn reconstruct_mft_family(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        previous: &Vec<Patch>,
        raw: &[u8],
    ) -> io::Result<Vec<Patch>> {
        let mut decoded = raw.to_vec();
        MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
        let damaged_bitmap = mft_unreadable_bitmap(&mut decoded, boot)?;
        let mut damaged_list = None;
        let mut surviving_list = None;
        let mut list_count = 0;
        let volume_bytes = boot
            .total_sectors
            .checked_mul(u64::from(boot.bytes_per_sector))
            .ok_or_else(|| reject("MFT list geometry overflow"))?;
        let mut reader = PlannedImage::open(source, previous)?;
        for attribute in MftRecord::from_decoded(&decoded)?.attributes() {
            let attribute = attribute?;
            if attribute.kind != ATTR_ATTRIBUTE_LIST {
                continue;
            }
            list_count += 1;
            if list_count > 1 {
                return Err(reject("MFT base has competing attribute lists"));
            }
            let bytes = match mft_attribute_list(&mut reader, boot, attribute) {
                Ok(bytes) => Some(bytes),
                Err(error)
                    if error.kind() == io::ErrorKind::InvalidData
                        && attribute.nonresident
                        && attribute.flags()? == 0
                        && attribute.name_utf16le()?.is_empty()
                        && attribute.first_vcn()? == 0
                        && attribute.data_size()? <= volume_bytes
                        && attribute.allocated_size()? <= volume_bytes
                        && attribute.initialized_size()? == attribute.data_size()? =>
                {
                    None
                }
                Err(error) => return Err(error),
            };
            let (rebuild, retain) = if let Some(bytes) = &bytes {
                match ntfs_rs::attrlist::AttributeList::new(bytes).collect::<ntfs_rs::Result<Vec<_>>>() {
                    Err(_) => (true, false),
                    Ok(entries) => {
                        // An omitted base DATA row supplies no contrary owner.
                        // Every remaining readable identity stays authoritative.
                        let absent = !entries.iter().any(|entry| {
                            entry.kind == ATTR_DATA && entry.name_utf16le.is_empty() && entry.first_vcn == 0
                        });
                        (absent, absent)
                    }
                }
            } else {
                (true, false)
            };
            if rebuild {
                if damaged_list.replace(attribute.record_offset()).is_some() {
                    return Err(reject("MFT list has competing damaged descriptors"));
                }
                if retain {
                    surviving_list = bytes;
                }
            }
        }
        let mut canonical_raw = raw.to_vec();
        if let Some(offset) = damaged_list {
            // Retain the record's other bytes; real member ownership must be
            // established through the complete mapping before list publication.
            e::remove(&mut decoded, offset)?;
            e::validate(&decoded)?;
            canonical_raw = decoded.clone();
            protect_mft_record(&mut canonical_raw, boot.bytes_per_sector)?;
        } else if damaged_bitmap {
            canonical_raw = decoded.clone();
            protect_mft_record(&mut canonical_raw, boot.bytes_per_sector)?;
        }
        let record = MftRecord::from_decoded(&decoded)?;
        let has_list = record.attributes().any(|attribute| attribute.is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST));
        // The caller may already have repaired an admitted reserved identity.
        // Use that private base for member reads; rebase all preimages below.
        let main_at = boot.mft_byte_offset()?;
        let mut before = vec![0; raw.len()];
        PlannedImage::open(source, previous)?.read_exact_at(main_at, &mut before)?;
        let mut canonical = previous.clone();
        canonical.push(Patch::new(main_at, before, canonical_raw));
        let mut original = PlannedImage::volume(source, &canonical, boot)?;
        let mut runs = RunSpool::new()?;
        let state = mft_mapping_state(&record, boot)?;
        let mut rebuild_descriptors = state == MftMappingState::Reconstruct;
        let (data_bytes, initialized) = match state {
            MftMappingState::Ready => {
                match checker::consistency::mft_image(&mut original) {
                    Ok(logical) => {
                        let mft = MftRecord::from_decoded(&logical)?;
                        let data = mft.stream(ATTR_DATA, &[])?;
                        for run in ntfs_rs::runlist::DataRuns::new(data.data_runs()?, 0) {
                            runs.push(run?)?;
                        }
                        (data.initialized_size()?, data.initialized_size()?)
                    }
                    Err(_) => {
                        // An intact critical anchor can precede damaged listed
                        // DATA. Complete physical identities supply its mapping;
                        // continuation ownership remains checked below.
                        let mut reader = PlannedImage::open(source, previous)?;
                        let (recovered, bytes) = scan_mft_mapping(&mut reader, boot)?;
                        runs = recovered;
                        rebuild_descriptors = true;
                        (bytes, bytes)
                    }
                }
            }
            MftMappingState::Reconstruct => {
                let mut reader = PlannedImage::open(source, previous)?;
                let (recovered, bytes) = scan_mft_mapping(&mut reader, boot)?;
                runs = recovered;
                (bytes, bytes)
            }
            MftMappingState::WrongAnchor => return Err(reject("MFT family contradicts its critical anchor")),
        };
        let mut reader = PlannedImage::open(source, previous)?;
        let headers = mft_member_header_repairs(&mut reader, boot, &record, &runs)?;
        let headers_repaired = !headers.is_empty();
        drop(original);
        canonical.extend(headers);
        let mut reader = PlannedImage::open(source, &canonical)?;
        let (_, identity) =
            mft_reconstruction_prefix(&mut reader, boot, &record, &runs, initialized, rebuild_descriptors)?;
        let capacity = usize::try_from(runs.len())
            .ok()
            .and_then(|count| count.checked_mul(MAX_MAPPING_PAIR_BYTES))
            .and_then(|bytes| bytes.checked_add(decoded.len()))
            .and_then(|bytes| bytes.checked_add(MFT_MAPPING_HEADER_BYTES))
            .filter(|&capacity| u32::try_from(capacity).is_ok())
            .ok_or_else(|| reject("MFT mapping scratch size overflow"))?;
        let mapping = mft_mapping_image(&decoded, boot, &runs, data_bytes, initialized, identity, capacity)?;
        let mapped_base = MftRecord::from_decoded(&mapping)?;
        let reference = file_reference(0, mapped_base.sequence_number()?)?;
        let mut original = PlannedImage::volume(source, &canonical, boot)?;
        let mut members = if has_list {
            repair_members(&mut original, &mapped_base, reference)?
        } else {
            let members = mft_unlisted_members(&mut original, &mapped_base, reference)?;
            if members.len() > 1 {
                scan_mft_mapping_policy(&mut reader, boot, false)?;
            }
            members
        };
        if let Some(bytes) = &surviving_list {
            let mut seen = BTreeSet::new();
            for entry in ntfs_rs::attrlist::AttributeList::new(bytes) {
                let entry = entry?;
                if !seen.insert((
                    entry.file_reference,
                    entry.kind,
                    entry.attribute_id,
                    entry.first_vcn,
                    entry.name_utf16le.to_vec(),
                )) {
                    return Err(reject("MFT list has duplicate surviving membership"));
                }
                let (_, decoded) = members
                    .get(&entry.file_reference)
                    .ok_or_else(|| reject("MFT list has a surviving foreign membership"))?;
                let record = MftRecord::from_decoded(decoded)?;
                let mut matches = 0;
                for attribute in record.attributes() {
                    let attribute = attribute?;
                    if attribute.kind == entry.kind
                        && attribute.id == entry.attribute_id
                        && attribute.name_utf16le()? == entry.name_utf16le
                        && if attribute.nonresident {
                            attribute.first_vcn()? == entry.first_vcn
                        } else {
                            entry.first_vcn == 0
                        }
                    {
                        matches += 1;
                    }
                }
                if matches != 1 {
                    return Err(reject("MFT list has a contradictory surviving attribute"));
                }
            }
        }
        let mut bitmap_members = Vec::new();
        for (&owner, (_, member)) in &mut members {
            if owner != reference && mft_unreadable_bitmap(member, boot)? {
                bitmap_members.push(owner);
            }
        }
        let list_rebuild = damaged_list.is_some() || (!has_list && members.len() > 1);
        // The bitmap and other streams may live in surviving members. Assemble
        // their checked attributes with the full mapping only in private scratch.
        let capacity = members
            .len()
            .checked_add(1)
            .and_then(|count| count.checked_mul(boot.record_bytes as usize))
            .map(|capacity| capacity.max(mapping.len()))
            .filter(|&capacity| u32::try_from(capacity).is_ok())
            .ok_or_else(|| reject("MFT family scratch size overflow"))?;
        let mut logical = mapping.clone();
        logical.resize(capacity, 0);
        e::p32(&mut logical, rf::CAPACITY_OFFSET, capacity as u32)?;
        for (&owner, (_, member)) in &members {
            if owner == reference {
                continue;
            }
            for attribute in MftRecord::from_decoded(member)?.attributes() {
                let attribute = attribute?;
                if attribute.kind == ATTR_ATTRIBUTE_LIST
                    || (attribute.kind == ATTR_DATA && attribute.name_utf16le()?.is_empty())
                {
                    continue;
                }
                let start = attribute.record_offset();
                let end = start + e::attr_len(member, start)?;
                e::merge_attribute(&mut logical, &member[start..end])?;
            }
        }
        let bitmap_absent = !MftRecord::from_decoded(&logical)?.attributes().any(|attribute| {
            attribute.is_ok_and(|a| a.kind == ATTR_BITMAP && a.name_utf16le().is_ok_and(|name| name.is_empty()))
        });
        if bitmap_absent {
            let mut empty = [0; EMPTY_ATTRIBUTE_SCRATCH_BYTES];
            let length = e::build_resident(ATTR_BITMAP, &[], &[], &mut empty)?;
            e::insert(&mut logical, &empty[..length])?;
        }
        e::validate(&logical)?;
        let mut reconstructed_bitmap = {
            let mft = MftRecord::from_decoded(&logical)?;
            let bitmap = mft.stream(ATTR_BITMAP, &[])?;
            let unreadable_bitmap = bitmap.nonresident
                && plan_nonresident_overwrite(bitmap, boot, 0, bitmap.initialized_size()?, |_| Ok(())).is_err();
            if bitmap_absent
                || unreadable_bitmap
                || bitmap.initialized_size()?
                    < (initialized / u64::from(boot.record_bytes)).div_ceil(BITMAP_BITS_PER_BYTE)
            {
                let (unique, bytes) = scan_mft_mapping_policy(&mut reader, boot, false)?;
                if bytes < initialized {
                    return Err(reject("missing MFT bitmap bits have competing physical mapping"));
                }
                let mut expected_index = 0;
                for index in 0..unique.len() {
                    let actual = unique.get(index)?;
                    let end = actual
                        .vcn
                        .checked_add(actual.len)
                        .ok_or_else(|| reject("unique MFT mapping range overflow"))?
                        .min(initialized.div_ceil(u64::from(boot.cluster_bytes)));
                    if actual.vcn >= end {
                        break;
                    }
                    let mut at = actual.vcn;
                    while at < end {
                        let expected = runs.get(expected_index)?;
                        let expected_end = expected
                            .vcn
                            .checked_add(expected.len)
                            .ok_or_else(|| reject("selected MFT mapping range overflow"))?;
                        if at < expected.vcn
                            || at >= expected_end
                            || actual.lcn.and_then(|lcn| lcn.checked_add(at - actual.vcn))
                                != expected.lcn.and_then(|lcn| lcn.checked_add(at - expected.vcn))
                        {
                            return Err(reject("missing MFT bitmap bits contradict the selected mapping"));
                        }
                        at = end.min(expected_end);
                        if at == expected_end {
                            expected_index += 1;
                        }
                    }
                }
            }
            mft_missing_bitmap_bits(&mut original, &mft, &members)?
        };
        let mft = MftRecord::from_decoded(&logical)?;
        let data = mft.stream(ATTR_DATA, &[])?;
        let attribute =
            logical[data.record_offset()..data.record_offset() + e::attr_len(&logical, data.record_offset())?].to_vec();
        let mut changes = relocation::mapping_descriptors(
            &attribute,
            runs.len() as usize,
            |index| runs.get(index as u64),
            (boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES),
            relocation::DESCRIPTOR_CAPACITY,
        )?;
        // A large mapping may require several physical descriptors. Once their
        // checked segmentation already matches the publisher, retain its IDs.
        if state == MftMappingState::Ready {
            let mut current = Vec::new();
            for (_, member) in members.values() {
                for item in MftRecord::from_decoded(member)?.attributes() {
                    let item = item?;
                    if item.kind == ATTR_DATA && item.name_utf16le()?.is_empty() {
                        let at = item.record_offset();
                        let mut attribute = member[at..at + e::attr_len(member, at)?].to_vec();
                        attribute[af::ID_OFFSET..af::ID_END].fill(0);
                        current.push((item.first_vcn()?, attribute));
                    }
                }
            }
            current.sort_by_key(|(first_vcn, _)| *first_vcn);
            let unchanged = current.len() == changes.len()
                && current.iter().zip(&changes).all(|((_, current), change)| {
                    change.attribute.as_ref().is_some_and(|proposed| {
                        current[..af::ID_OFFSET] == proposed[..af::ID_OFFSET]
                            && current[af::ID_END..] == proposed[af::ID_END..]
                    })
                });
            if unchanged && !headers_repaired && !list_rebuild {
                changes.clear();
            }
        }
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let bitmap_bytes = bitmap.data_size()?;
        let bitmap_initialized = bitmap.initialized_size()?;
        let slots = initialized / u64::from(boot.record_bytes);
        let minimum = slots.div_ceil(BITMAP_WORD_BITS) * BITMAP_WORD_BYTES;
        let data_bytes = bitmap_bytes
            .checked_add(BITMAP_WORD_BYTES - 1)
            .map(|bytes| (bytes & !(BITMAP_WORD_BYTES - 1)).max(minimum))
            .ok_or_else(|| reject("MFT bitmap data length overflow"))?;
        let initialized_bytes = bitmap_initialized.max(minimum);
        let mut padding = Vec::new();
        let resident_bits = if bitmap.nonresident || reconstructed_bitmap.is_some() {
            None
        } else {
            if bitmap.flags()? != 0 || bitmap_initialized < slots.div_ceil(BITMAP_BITS_PER_BYTE) {
                return Err(reject("resident MFT bitmap lacks actual allocation bits"));
            }
            let mut bits = bitmap.resident_value()?.to_vec();
            bits.resize(data_bytes as usize, 0);
            Some(bits)
        };
        let bitmap_resize = data_bytes != bitmap_bytes || initialized_bytes != bitmap_initialized;
        if bitmap_resize && bitmap.nonresident && reconstructed_bitmap.is_none() {
            if bitmap.flags()? != 0 || bitmap_initialized < slots.div_ceil(BITMAP_BITS_PER_BYTE) {
                return Err(reject("MFT bitmap lacks complete initialized allocation bits"));
            }
            // The admitted extra bytes represent slots beyond the stream. Preserve
            // every existing bit and clear only this bounded new padding range.
            let mut proposed = logical.clone();
            e::set_sizes(
                &mut proposed,
                bitmap.record_offset(),
                bitmap.allocated_size()?,
                data_bytes,
                initialized_bytes,
            )?;
            let record = MftRecord::from_decoded(&proposed)?;
            let bitmap = record.stream(ATTR_BITMAP, &[])?;
            plan_nonresident_overwrite(
                bitmap,
                boot,
                bitmap_initialized,
                initialized_bytes - bitmap_initialized,
                |span| {
                    padding.push((span.physical_offset, span.length as usize));
                    Ok(())
                },
            )?;
            let extents =
                ntfs_rs::runlist::DataRuns::new(bitmap.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
            let at = bitmap.record_offset();
            changes.extend(relocation::mapping_descriptors(
                &proposed[at..at + e::attr_len(&proposed, at)?],
                extents.len(),
                |index| Ok(extents[index]),
                (boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES),
                relocation::DESCRIPTOR_CAPACITY,
            )?);
        }
        // Existing resident bits can remain local for a fitting single-base edit.
        // Spill them before family allocation or retirement, never by inventing bits.
        let base = &members[&reference].1;
        let mut base_space = e::capacity(base)?
            .checked_sub(e::used(base)?)
            .ok_or_else(|| reject("MFT base capacity is inconsistent"))?;
        for item in MftRecord::from_decoded(base)?.attributes() {
            let item = item?;
            if (item.kind == ATTR_DATA && item.name_utf16le()?.is_empty()) || item.kind == ATTR_ATTRIBUTE_LIST {
                base_space = base_space
                    .checked_add(e::attr_len(base, item.record_offset())?)
                    .ok_or_else(|| reject("MFT base capacity overflow"))?;
            }
        }
        let data_changes = changes.iter().filter(|change| change.kind == ATTR_DATA);
        let descriptors = data_changes.clone().count();
        let needs_base_space = data_changes
            .filter_map(|change| change.attribute.as_ref())
            .any(|attribute| base_space < attribute.len().saturating_add(ATTRIBUTE_LIST_SPACE_RESERVE_BYTES));
        let bitmap_spill = reconstructed_bitmap.is_some()
            || (resident_bits.is_some()
                && (bitmap_resize
                    || (!changes.is_empty() && (members.len() > 1 || descriptors > 1 || needs_base_space))));
        if changes.is_empty() && !bitmap_spill {
            return Ok(Vec::new());
        }
        let family = RepairFamily { reference, logical: logical.clone(), members };
        // Inventory reads still use the complete logical mapping above. Remove
        // only broken DATA from the private physical base so it cannot supply
        // contradictory allocation claims; protect the recovered extents below.
        let mut protected = decoded.clone();
        let mut remove = Vec::new();
        for item in record.attributes() {
            let item = item?;
            if item.name_utf16le()?.is_empty()
                && (item.kind == ATTR_DATA
                    || (item.kind == ATTR_BITMAP
                        && reconstructed_bitmap.is_some()
                        && item.nonresident
                        && plan_nonresident_overwrite(item, boot, 0, item.initialized_size()?, |_| Ok(())).is_err()))
            {
                remove.push(item.record_offset());
            }
        }
        for offset in remove.into_iter().rev() {
            e::remove(&mut protected, offset)?;
        }
        e::validate(&protected)?;
        protect_mft_record(&mut protected, boot.bytes_per_sector)?;
        let mut provisional = canonical.clone();
        provisional.push(Patch::new(boot.mft_byte_offset()?, raw.to_vec(), protected));
        for owner in bitmap_members {
            let (before, decoded) = &family.members[&owner];
            let mut after = decoded.clone();
            protect_mft_record(&mut after, boot.bytes_per_sector)?;
            let offset = (ntfs_rs::mft::reference_number(owner))
                .checked_mul(u64::from(boot.record_bytes))
                .ok_or_else(|| reject("MFT bitmap member offset overflow"))?;
            plan_nonresident_overwrite(
                mft.stream(ATTR_DATA, &[])?,
                boot,
                offset,
                u64::from(boot.record_bytes),
                |span| {
                    let start = span.source_offset as usize;
                    let end = start + span.length as usize;
                    provisional.push(Patch::new(
                        span.physical_offset,
                        before[start..end].to_vec(),
                        after[start..end].to_vec(),
                    ));
                    Ok(())
                },
            )?;
        }
        let mut volume = PlannedImage::volume(source, &provisional, boot)?;
        let mut space = if let Some((bits, _)) = &mut reconstructed_bitmap {
            RepairSpace::from_ownership_bitmap(&mut volume, &mft, bits)
        } else {
            RepairSpace::from_ownership(&mut volume, &mft)
        }
        .map_err(|error| io::Error::other(format!("MFT family ownership: {error}")))?;
        space.protect_extents(&runs)?;
        let mut plan = RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?;
        for (physical, length) in padding {
            let mut before = vec![0; length];
            volume.read_physical(physical, &mut before)?;
            plan.push(Patch::new(physical, before, vec![0; length]))?;
        }
        if bitmap_spill {
            let attribute = if let Some((bits, bytes)) = &mut reconstructed_bitmap {
                bits.rewind()?;
                space.stream(&mut volume, ATTR_BITMAP, &[], bits, *bytes, &mut plan)?
            } else {
                let bits = resident_bits.as_ref().ok_or_else(|| reject("missing resident bitmap evidence"))?;
                space.stream(&mut volume, ATTR_BITMAP, &[], &mut &bits[..], bits.len() as u64, &mut plan)?
            };
            let mut publication = logical.clone();
            repair_replace(&mut publication, &attribute)?;
            let mft = MftRecord::from_decoded(&publication)?;
            changes.push(StreamChange::replace(attribute)?);
            drop(volume);
            // Allocation reads the newly staged bitmap, while source bytes and the
            // caller's earlier plan remain untouched until full publication succeeds.
            let mut volume =
                Volume::new(PlannedImage { image: PlannedImage::open(source, &provisional)?, patches: &plan }, boot)?;
            let mut family_stage = RepairPlan::new(plan.length)?;
            family
                .store(&mut volume, &mft, changes, &mut space, &mut family_stage)
                .map_err(|error| io::Error::other(format!("MFT family publication: {error}")))?;
            drop(volume);
            for patch in family_stage.iter() {
                plan.compose(patch?)?;
            }
        } else {
            family
                .store(&mut volume, &mft, changes, &mut space, &mut plan)
                .map_err(|error| io::Error::other(format!("MFT family publication: {error}")))?;
        }
        let mut input = PlannedImage::open(source, previous)?;
        plan.iter()
            .map(|patch| {
                let mut patch = patch?;
                input.read_exact_at(patch.physical, &mut patch.before)?;
                Ok(patch)
            })
            .collect()
    }

    pub(crate) struct RepairFamily {
        pub reference: u64,
        pub logical: Vec<u8>,
        pub(in crate::recovery_io) members: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    }

    pub(crate) struct StreamChange {
        pub kind: u32,
        pub name: Vec<u8>,
        pub attribute: Option<Vec<u8>>,
    }
    impl StreamChange {
        pub fn remove(kind: u32, name: &[u8]) -> Self {
            Self { kind, name: name.to_vec(), attribute: None }
        }
        pub fn replace(attribute: Vec<u8>) -> io::Result<Self> {
            Ok(Self {
                kind: u32_at(&attribute, 0)?,
                name: e::attr_name(&attribute, 0)?.to_vec(),
                attribute: Some(attribute),
            })
        }
        pub fn resident(kind: u32, name: &[u8], value: &[u8]) -> io::Result<Self> {
            let mut image = vec![0; RESIDENT_BUILD_OVERHEAD_BYTES + name.len() + value.len()];
            let n = e::build_resident(kind, name, value, &mut image)?;
            image.truncate(n);
            Self::replace(image)
        }
    }

    impl RepairFamily {
        pub fn load<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>, number: u64) -> io::Result<Self> {
            Self::load_checked(volume, mft, number).map_err(|error| {
                io::Error::new(error.kind(), format!("loading attribute family for MFT record {number}: {error}"))
            })
        }

        fn load_checked<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>, number: u64) -> io::Result<Self> {
            let mut raw = vec![0; volume.boot.record_bytes as usize];
            volume.read_mft_record(mft, number, &mut raw)?;
            let base = MftRecord::parse(&mut raw, volume.boot.bytes_per_sector)?;
            let reference = file_reference(number, base.sequence_number()?)?;
            let members = repair_members(volume, mft, reference)?;
            let record = MftRecord::from_decoded(&members[&reference].1)?;
            let list_bytes = record
                .attributes()
                .collect::<ntfs_rs::Result<Vec<_>>>()?
                .into_iter()
                .find(|a| a.kind == ATTR_ATTRIBUTE_LIST)
                .map(|a| a.data_size())
                .transpose()?
                .unwrap_or(0);
            let list_bytes = list_bytes as usize;
            let capacity = members
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_mul(raw.len()))
                .filter(|n| u32::try_from(*n).is_ok())
                .ok_or_else(|| reject("family assembly size overflow"))?;
            let work_size = list_bytes
                .checked_add(raw.len())
                .and_then(|n| n.checked_add(members.len() * FAMILY_MEMBER_SLACK_BYTES))
                .ok_or_else(|| reject("family scratch size overflow"))?;
            let mut logical = vec![0; capacity];
            let mut work = vec![0; work_size];
            if record.physical_record_number()?.is_none() {
                volume.resolve_record_at(mft, number, &record, &mut logical, &mut work)?;
            } else {
                volume.resolve_record(mft, &record, &mut logical, &mut work)?;
            }
            Ok(Self { reference, logical, members })
        }

        /// Edit fixed-size resident values in their current physical records.
        /// Attribute IDs, list entries and extension ownership stay intact.
        pub fn patch_resident_values<R: ReadAt>(
            mut self,
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            kind: u32,
            name: &[u8],
            edit: &mut impl FnMut(&mut [u8]) -> io::Result<()>,
            extra: &mut RepairPlan,
        ) -> io::Result<bool> {
            let mut changed = false;
            for (&reference, (before, image)) in &mut self.members {
                let mut spans = Vec::new();
                for attr in MftRecord::from_decoded(image)?.attributes() {
                    let attr = attr?;
                    if attr.kind == kind && attr.name_utf16le()? == name {
                        let value = attr.resident_value()?;
                        spans.push((attr.record_offset() + attr.resident_value_offset()?, value.len()));
                    }
                }
                let decoded_before = image.clone();
                for (start, length) in spans {
                    edit(&mut image[start..start + length])?;
                }
                if *image == decoded_before {
                    continue;
                }
                e::validate(image)?;
                protect_mft_record(image, volume.boot.bytes_per_sector)?;
                repair_record_patch(
                    volume,
                    mft.stream(ATTR_DATA, &[])?,
                    ntfs_rs::mft::reference_number(reference),
                    before,
                    image,
                    extra,
                )?;
                changed = true;
            }
            Ok(changed)
        }

        fn is_mft(&self) -> bool {
            ntfs_rs::mft::reference_number(self.reference) == 0
        }

        fn extension_cursor(&self) -> u64 {
            if self.is_mft() { system_record::RESERVED } else { ntfs_rs::mft_growth::FIRST_USER_RECORD }
        }

        fn retain_mft_list(&self) -> io::Result<bool> {
            Ok(self.is_mft()
                && MftRecord::from_decoded(&self.members[&self.reference].1)?
                    .attributes()
                    .any(|a| a.is_ok_and(|a| a.kind == ATTR_ATTRIBUTE_LIST)))
        }

        fn make_base_room<R: ReadAt>(
            &mut self,
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            required: usize,
            keep_data: bool,
            cursor: &mut u64,
            extra: &mut RepairPlan,
            message: &str,
        ) -> io::Result<()> {
            loop {
                let base = &self.members[&self.reference].1;
                if e::capacity(base)? - e::used(base)? >= required {
                    return Ok(());
                }
                let candidate = MftRecord::from_decoded(base)?
                    .attributes()
                    .collect::<ntfs_rs::Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|a| {
                        a.kind != ntfs_rs::mft::ATTR_STANDARD_INFORMATION
                            && a.kind != ATTR_ATTRIBUTE_LIST
                            && !(keep_data && a.kind == ATTR_DATA)
                    })
                    .max_by_key(|a| e::attr_len(base, a.record_offset()).unwrap_or(0))
                    .ok_or_else(|| reject(message))?;
                let at = candidate.record_offset();
                let moved = base[at..at + e::attr_len(base, at)?].to_vec();
                e::remove(&mut self.members.get_mut(&self.reference).unwrap().1, at)?;
                self.insert(volume, mft, &moved, cursor, extra, true)?;
            }
        }

        fn insert<R: ReadAt>(
            &mut self,
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            attribute: &[u8],
            cursor: &mut u64,
            extra: &mut RepairPlan,
            skip_base: bool,
        ) -> io::Result<()> {
            let kind = u32_at(attribute, 0)?;
            let name = e::attr_name(attribute, 0)?;
            if kind == ntfs_rs::mft::ATTR_STANDARD_INFORMATION {
                if skip_base {
                    return Err(reject("standard information must remain in its base record"));
                }
                self.make_base_room(
                    volume,
                    mft,
                    attribute.len() + ATTRIBUTE_LIST_SPACE_RESERVE_BYTES,
                    self.is_mft(),
                    cursor,
                    extra,
                    "base record cannot accommodate standard information",
                )?;
                e::insert(&mut self.members.get_mut(&self.reference).unwrap().1, attribute)?;
                return Ok(());
            }
            let mft_tail = self.is_mft()
                && kind == ATTR_DATA
                && name.is_empty()
                && attribute[af::NONRESIDENT_OFFSET] != 0
                && u64_at(attribute, af::FIRST_VCN_OFFSET)? != 0;
            let limit = if mft_tail {
                u64_at(attribute, af::FIRST_VCN_OFFSET)?
                    .checked_mul(u64::from(volume.boot.cluster_bytes))
                    .ok_or_else(|| reject("MFT prefix overflow"))?
                    / u64::from(volume.boot.record_bytes)
            } else {
                u64::MAX
            };
            // Leave room for the list descriptor in the base. A resident list may
            // spill to disk without moving the base's standard information.
            let mut candidates: Vec<_> = self
                .members
                .iter()
                .map(|(&r, (_, image))| {
                    let free = e::capacity(image).unwrap_or(0).saturating_sub(e::used(image).unwrap_or(usize::MAX));
                    (r, free.saturating_sub(if r == self.reference { ATTRIBUTE_LIST_SPACE_RESERVE_BYTES } else { 0 }))
                })
                .collect();
            candidates.sort_by_key(|&(r, free)| (std::cmp::Reverse(free), r));
            for (r, free) in candidates {
                if ntfs_rs::mft::reference_number(r) >= limit {
                    continue;
                }
                if skip_base && r == self.reference {
                    continue;
                }
                if free < attribute.len() {
                    continue;
                }
                let mut candidate = self.members[&r].1.clone();
                if kind != ntfs_rs::mft::ATTR_FILE_NAME
                    && MftRecord::from_decoded(&candidate)?
                        .attributes()
                        .any(|a| a.is_ok_and(|a| a.kind == kind && a.name_utf16le().is_ok_and(|n| n == name)))
                {
                    continue;
                }
                match e::insert(&mut candidate, attribute) {
                    Ok(_) => {
                        self.members.get_mut(&r).unwrap().1 = candidate;
                        return Ok(());
                    }
                    Err(ntfs_rs::Error::NoSpace) => continue,
                    Err(error) => return Err(invalid(error)),
                }
            }
            let (reference, mut pair) = repair_new_extension(volume, mft, self.reference, cursor, extra, limit)?;
            e::insert(&mut pair.1, attribute)?;
            self.members.insert(reference, pair);
            Ok(())
        }

        pub fn store<R: ReadAt>(
            mut self,
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            changes: Vec<StreamChange>,
            space: &mut RepairSpace,
            extra: &mut RepairPlan,
        ) -> io::Result<()> {
            let retain_list = self.retain_mft_list()?;
            // A single MFT base can publish existing attributes without changing
            // allocation bits. Extension reservation still requires an external map.
            if !mft.stream(ATTR_BITMAP, &[])?.nonresident && !(self.is_mft() && self.members.len() == 1) {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "MFT bitmap must be externalized before updating attribute families",
                ));
            }
            let mut keys = BTreeSet::new();
            let mut stream_ends = BTreeMap::new();
            for change in &changes {
                let segmented = change.attribute.as_ref().is_some_and(|a| a[af::NONRESIDENT_OFFSET] != 0);
                if segmented {
                    let a = change.attribute.as_ref().ok_or_else(|| reject("cannot remove MFT DATA"))?;
                    let key = (change.kind, change.name.clone());
                    if stream_ends.get(&key) == Some(&0) {
                        return Err(reject("empty replacement stream cannot have continuation extents"));
                    }
                    let end = stream_ends.entry(key).or_insert(0);
                    if u64_at(a, af::FIRST_VCN_OFFSET)? != *end {
                        return Err(reject("replacement stream extents are not contiguous"));
                    }
                    let last = u64_at(a, af::LAST_VCN_OFFSET)?;
                    let empty = *end == 0
                        && last == u64::MAX
                        && u64_at(a, af::ALLOCATED_SIZE_OFFSET)? == 0
                        && u64_at(a, af::DATA_SIZE_OFFSET)? == 0
                        && u64_at(a, af::INITIALIZED_SIZE_OFFSET)? == 0
                        && a.get(ntfs_rs::bytes::u16_at(a, af::MAPPING_PAIRS_OFFSET)? as usize) == Some(&0);
                    // An empty nonresident stream uses the wrapped last-VCN sentinel.
                    *end = if empty {
                        0
                    } else {
                        last.checked_add(1).ok_or_else(|| reject("replacement stream extent overflow"))?
                    };
                }
                if !keys.insert((change.kind, change.name.clone()))
                    && !segmented
                    && change.kind != ntfs_rs::mft::ATTR_FILE_NAME
                {
                    return Err(reject("duplicate family stream change"));
                }
            }
            for (_, image) in self.members.values_mut() {
                let mut remove = Vec::new();
                for item in MftRecord::from_decoded(image)?.attributes() {
                    let attr = item?;
                    if attr.kind == ATTR_ATTRIBUTE_LIST || keys.contains(&(attr.kind, attr.name_utf16le()?.to_vec())) {
                        remove.push(attr.record_offset());
                    }
                }
                for at in remove.into_iter().rev() {
                    e::remove(image, at)?;
                }
            }
            let mut cursor = self.extension_cursor();
            for change in changes {
                if let Some(attribute) = change.attribute {
                    if self.is_mft()
                        && change.kind == ATTR_DATA
                        && change.name.is_empty()
                        && u64_at(&attribute, af::FIRST_VCN_OFFSET)? == 0
                    {
                        // The MFT must bootstrap from record zero. Move unrelated
                        // attributes out before installing its complete mapping.
                        self.make_base_room(
                            volume,
                            mft,
                            attribute.len() + ATTRIBUTE_LIST_SPACE_RESERVE_BYTES,
                            true,
                            &mut cursor,
                            extra,
                            "MFT mapping needs more than one extent record",
                        )?;
                        e::insert(&mut self.members.get_mut(&self.reference).unwrap().1, &attribute)?;
                    } else {
                        let continuation = self.is_mft() && change.kind == ATTR_DATA && change.name.is_empty();
                        self.insert(volume, mft, &attribute, &mut cursor, extra, continuation)?;
                    }
                }
            }
            self.publish_checked(volume, mft, space, extra, retain_list, cursor)
        }

        /// Publish edited physical members together with their complete attribute
        /// list. Directory rebuilds may add, move or remove index attributes;
        /// no later repair phase may observe their old family coordinates.
        pub fn publish<R: ReadAt>(
            mut self,
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            space: &mut RepairSpace,
            extra: &mut RepairPlan,
        ) -> io::Result<()> {
            let retain_list = self.retain_mft_list()?;
            for (_, image) in self.members.values_mut() {
                let mut remove = Vec::new();
                for attribute in MftRecord::from_decoded(image)?.attributes() {
                    let attribute = attribute?;
                    if attribute.kind == ATTR_ATTRIBUTE_LIST {
                        remove.push(attribute.record_offset());
                    }
                }
                for at in remove.into_iter().rev() {
                    e::remove(image, at)?;
                }
            }
            let cursor = self.extension_cursor();
            self.publish_checked(volume, mft, space, extra, retain_list, cursor)
        }

        fn publish_checked<R: ReadAt>(
            mut self,
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            space: &mut RepairSpace,
            extra: &mut RepairPlan,
            retain_list: bool,
            mut cursor: u64,
        ) -> io::Result<()> {
            let mft_family = self.is_mft();
            let mut freed = Vec::new();
            for (&r, (_, image)) in &self.members {
                if r != self.reference && MftRecord::from_decoded(image)?.attributes().next().is_none() {
                    freed.push(r);
                }
            }
            for r in freed {
                let (before, mut after) = self.members.remove(&r).unwrap();
                retire_empty_extension(volume, mft, r, &before, &mut after, extra, mft_family)?;
                protect_mft_record(&mut after, volume.boot.bytes_per_sector)?;
                repair_record_patch(
                    volume,
                    mft.stream(ATTR_DATA, &[])?,
                    ntfs_rs::mft::reference_number(r),
                    &before,
                    &after,
                    extra,
                )?;
            }
            if self.members.len() > 1 || retain_list {
                // Make descriptor room by moving a complete attribute, never a
                // partial value. Existing family membership was validated at load.
                self.make_base_room(
                    volume,
                    mft,
                    ATTRIBUTE_LIST_SPACE_RESERVE_BYTES,
                    mft_family,
                    &mut cursor,
                    extra,
                    "family base has no movable attribute for its list",
                )?;
                let mut entries = Vec::new();
                for (&reference, (_, image)) in &self.members {
                    for item in MftRecord::from_decoded(image)?.attributes() {
                        let a = item?;
                        entries.push(FamilyKey {
                            kind: a.kind,
                            name: a.name_utf16le()?.to_vec(),
                            vcn: if a.nonresident { a.first_vcn()? } else { 0 },
                            reference,
                            id: a.id,
                        });
                    }
                }
                entries.sort_by(family_key_order);
                let mut list = Vec::new();
                for key in entries {
                    let n = (ATTRIBUTE_LIST_HEADER_BYTES + key.name.len() + af::ALIGNMENT - 1) & !(af::ALIGNMENT - 1);
                    let start = list.len();
                    list.resize(start + n, 0);
                    let row = &mut list[start..];
                    e::p32(row, ATTRIBUTE_LIST_TYPE_OFFSET, key.kind)?;
                    e::p16(row, ATTRIBUTE_LIST_LENGTH_OFFSET, n as u16)?;
                    row[ATTRIBUTE_LIST_NAME_LENGTH_OFFSET] = (key.name.len() / std::mem::size_of::<u16>()) as u8;
                    row[ATTRIBUTE_LIST_NAME_OFFSET_OFFSET] = ATTRIBUTE_LIST_HEADER_BYTES as u8;
                    e::p64(row, ATTRIBUTE_LIST_VCN_OFFSET, key.vcn)?;
                    e::p64(row, ATTRIBUTE_LIST_REFERENCE_OFFSET, key.reference)?;
                    e::p16(row, ATTRIBUTE_LIST_ID_OFFSET, key.id)?;
                    row[ATTRIBUTE_LIST_HEADER_BYTES..ATTRIBUTE_LIST_HEADER_BYTES + key.name.len()]
                        .copy_from_slice(&key.name);
                }
                let resident = StreamChange::resident(ATTR_ATTRIBUTE_LIST, &[], &list)?.attribute.unwrap();
                let mut candidate = self.members[&self.reference].1.clone();
                if e::insert(&mut candidate, &resident).is_ok() {
                    self.members.get_mut(&self.reference).unwrap().1 = candidate;
                } else {
                    let attribute =
                        space.stream(volume, ATTR_ATTRIBUTE_LIST, &[], &mut &list[..], list.len() as u64, extra)?;
                    e::insert(&mut self.members.get_mut(&self.reference).unwrap().1, &attribute)?;
                }
            }
            // Extensions become durable before the base publishes its new list.
            let base = self.members.remove(&self.reference).unwrap();
            for (reference, (before, after)) in self.members.into_iter().chain(std::iter::once((self.reference, base)))
            {
                let mut decoded = before.clone();
                if MftRecord::parse(&mut decoded, volume.boot.bytes_per_sector).is_ok() && decoded == after {
                    continue;
                }
                e::validate(&after)?;
                let mut after = after;
                protect_mft_record(&mut after, volume.boot.bytes_per_sector)?;
                repair_record_patch(
                    volume,
                    mft.stream(ATTR_DATA, &[])?,
                    ntfs_rs::mft::reference_number(reference),
                    &before,
                    &after,
                    extra,
                )?;
            }
            Ok(())
        }
    }

    pub(crate) struct RepairSpace {
        owned: std::io::BufReader<File>,
        reserved: File,
        cursor: u64,
        bitmap: Vec<u8>,
        ownership_only: bool,
    }
    impl RepairSpace {
        pub fn protect_extents(&mut self, runs: &RunSpool) -> io::Result<()> {
            let mut all = checker::consistency::DiskInventory::new();
            self.owned.seek(SeekFrom::Start(0))?;
            while let Some(row) = checker::consistency::inventory_next(&mut self.owned)? {
                all.push(row)?;
            }
            for number in 0..runs.len() {
                let run = runs.get(number)?;
                if let Some(lcn) = run.lcn {
                    all.push([lcn, lcn.checked_add(run.len).ok_or_else(|| reject("reserved range overflow"))?, 0, 0])?;
                }
            }
            self.owned = std::io::BufReader::new(all.finish()?);
            Ok(())
        }
        pub fn from_ownership<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<Self> {
            Ok(Self {
                owned: std::io::BufReader::new(repair_owned_ranges(volume, mft)?),
                reserved: checker::consistency::scratch_file()?,
                cursor: FIRST_ALLOCATABLE_CLUSTER,
                bitmap: Vec::new(),
                ownership_only: true,
            })
        }
        fn from_ownership_bitmap<R: ReadAt>(
            volume: &mut Volume<R>,
            mft: &MftRecord<'_>,
            bits: &mut File,
        ) -> io::Result<Self> {
            let bytes = (mft.stream(ATTR_DATA, &[])?.initialized_size()? / u64::from(volume.boot.record_bytes))
                .div_ceil(BITMAP_BITS_PER_BYTE);
            let mut cache = (u64::MAX, [0_u8; BITMAP_CACHE_BYTES]);
            let owned = repair_owned_ranges_with_bits(volume, mft, |_, number| {
                let offset = number / BITMAP_BITS_PER_BYTE;
                let start = offset / cache.1.len() as u64 * cache.1.len() as u64;
                if start != cache.0 {
                    let count = (bytes - start).min(cache.1.len() as u64) as usize;
                    bits.seek(SeekFrom::Start(start))?;
                    bits.read_exact(&mut cache.1[..count])?;
                    cache.0 = start;
                }
                Ok(cache.1[(offset - start) as usize] & (1 << (number % BITMAP_BITS_PER_BYTE)) != 0)
            })?;
            Ok(Self {
                owned: std::io::BufReader::new(owned),
                reserved: checker::consistency::scratch_file()?,
                cursor: FIRST_ALLOCATABLE_CLUSTER,
                bitmap: Vec::new(),
                ownership_only: true,
            })
        }
        pub fn claim_range(&mut self, lcn: u64, count: u64) -> io::Result<()> {
            if lcn < self.cursor || count == 0 {
                return Err(reject("repair reservation is out of order"));
            }
            self.cursor = lcn.checked_add(count).ok_or_else(|| reject("repair reservation overflow"))?;
            self.reserved.seek(SeekFrom::End(0))?;
            checker::consistency::inventory_write(&mut self.reserved, [lcn, self.cursor, 0, 0])?;
            Ok(())
        }
        pub fn new<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<Self> {
            let owned = std::io::BufReader::new(repair_owned_ranges(volume, mft)?);
            let bitmap = RepairFamily::load(volume, mft, system_record::BITMAP)?.logical;
            Ok(Self {
                owned,
                reserved: checker::consistency::scratch_file()?,
                cursor: FIRST_ALLOCATABLE_CLUSTER,
                bitmap,
                ownership_only: false,
            })
        }
        fn refuses(&self) -> io::Result<()> {
            if !self.ownership_only && self.bitmap.is_empty() {
                return Err(reject("scoped repair cannot allocate clusters"));
            }
            Ok(())
        }
        pub fn allocate<R: ReadAt>(&mut self, volume: &mut Volume<R>, count: u64) -> io::Result<u64> {
            self.refuses()?;
            if self.ownership_only {
                return Ok(reserved::unowned_extents(
                    &mut self.owned,
                    &mut self.reserved,
                    count,
                    &mut self.cursor,
                    volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster),
                    true,
                )?[0]
                    .lcn
                    .unwrap());
            }
            let record = MftRecord::from_decoded(&self.bitmap)?;
            repair_reserve(
                volume,
                record.stream(ATTR_DATA, &[])?,
                &mut self.owned,
                &mut self.reserved,
                count,
                &mut self.cursor,
            )
        }
        pub fn fragments<R: ReadAt>(&mut self, volume: &mut Volume<R>, count: u64) -> io::Result<Vec<Extent>> {
            self.refuses()?;
            if self.ownership_only {
                return reserved::unowned_extents(
                    &mut self.owned,
                    &mut self.reserved,
                    count,
                    &mut self.cursor,
                    volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster),
                    false,
                );
            }
            let record = MftRecord::from_decoded(&self.bitmap)?;
            repair_reserve_fragments(
                volume,
                record.stream(ATTR_DATA, &[])?,
                &mut self.owned,
                &mut self.reserved,
                count,
                &mut self.cursor,
            )
        }
        pub fn stream<R: ReadAt>(
            &mut self,
            volume: &mut Volume<R>,
            kind: u32,
            name: &[u8],
            input: &mut impl Read,
            bytes: u64,
            extra: &mut RepairPlan,
        ) -> io::Result<Vec<u8>> {
            let cluster = u64::from(volume.boot.cluster_bytes);
            let count = bytes.div_ceil(cluster);
            if count == 0 {
                return Err(reject("cannot allocate an empty nonresident stream"));
            }
            let runs = self.fragments(volume, count)?;
            let allocated = count.checked_mul(cluster).ok_or_else(|| reject("repair stream size overflow"))?;
            let mut offset = 0;
            let mut run_number = 0;
            while offset < allocated {
                let n = (allocated - offset).min(REPAIR_CHUNK_BYTES) as usize;
                let mut after = vec![0; n];
                while runs.get(run_number).is_some_and(|r| offset / cluster >= r.vcn + r.len) {
                    run_number += 1;
                }
                let run = runs
                    .get(run_number)
                    .filter(|r| offset / cluster >= r.vcn)
                    .ok_or_else(|| reject("repair stream mapping gap"))?;
                let n = n.min(((run.vcn + run.len) * cluster - offset) as usize);
                // Read only this fragment; the next one may be physically distant.
                after.truncate(n);
                let valid = bytes.saturating_sub(offset).min(n as u64) as usize;
                input.read_exact(&mut after[..valid])?;
                let physical = run.lcn.unwrap() * cluster + offset - run.vcn * cluster;
                let mut before = vec![0; n];
                volume.read_physical(physical, &mut before)?;
                extra.push(Patch::new(physical, before, after))?;
                offset += n as u64;
            }
            let mut attr = vec![0; NONRESIDENT_BUILD_OVERHEAD_BYTES + name.len() + runs.len() * MAX_MAPPING_PAIR_BYTES];
            let n = e::build_nonresident(kind, name, &runs, allocated, bytes, bytes, &mut attr)?;
            attr.truncate(n);
            Ok(attr)
        }
        pub fn stream_changes<R: ReadAt>(
            &mut self,
            volume: &mut Volume<R>,
            kind: u32,
            name: &[u8],
            input: &mut impl Read,
            bytes: u64,
            extra: &mut RepairPlan,
        ) -> io::Result<Vec<StreamChange>> {
            let attribute = self.stream(volume, kind, name, input, bytes, extra)?;
            let offset = ntfs_rs::bytes::u16_at(&attribute, af::MAPPING_PAIRS_OFFSET)? as usize;
            let runs = ntfs_rs::runlist::DataRuns::new(&attribute[offset..], 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
            relocation::mapping_descriptors(
                &attribute,
                runs.len(),
                |i| Ok(runs[i]),
                (volume.boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES),
                relocation::DESCRIPTOR_CAPACITY,
            )
        }
    }

    pub(crate) fn install_view<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        family: RepairFamily,
        name: &[u8],
        collation: u32,
        rows: &[Vec<u8>],
        space: &mut RepairSpace,
        extra: &mut RepairPlan,
    ) -> io::Result<()> {
        let mut entries = checker::consistency::scratch_file()?;
        let mut bytes = 0;
        for row in rows {
            repair_entry_write(&mut entries, row)?;
            bytes += row.len() as u64;
        }
        let room =
            (volume.boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES).max(MIN_INDEX_ROOT_ROOM);
        let (root, mut pages, count) =
            rebuilt_index(volume.boot, entries, rows.len() as u64, bytes, room, 0, collation)?;
        let mut changes = vec![StreamChange::resident(ntfs_rs::mft::ATTR_INDEX_ROOT, name, &root)?];
        if count == 0 {
            changes.push(StreamChange::remove(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, name));
            changes.push(StreamChange::remove(ATTR_BITMAP, name));
        } else {
            changes.extend(
                space.stream_changes(
                    volume,
                    ntfs_rs::mft::ATTR_INDEX_ALLOCATION,
                    name,
                    &mut pages,
                    count
                        .checked_mul(u64::from(volume.boot.index_block_bytes))
                        .ok_or_else(|| reject("index size overflow"))?,
                    extra,
                )?,
            );
            let mut bitmap = vec![0; (count.div_ceil(BITMAP_WORD_BITS) * BITMAP_WORD_BYTES) as usize];
            for (i, byte) in bitmap.iter_mut().enumerate() {
                *byte = ((1_u16 << count.saturating_sub(i as u64 * BITMAP_BITS_PER_BYTE).min(BITMAP_BITS_PER_BYTE)) - 1)
                    as u8;
            }
            if bitmap.len() <= RESIDENT_INDEX_BITMAP_MAX_BYTES {
                changes.push(StreamChange::resident(ATTR_BITMAP, name, &bitmap)?);
            } else {
                changes.extend(space.stream_changes(
                    volume,
                    ATTR_BITMAP,
                    name,
                    &mut &bitmap[..],
                    bitmap.len() as u64,
                    extra,
                )?);
            }
        }
        family.store(volume, mft, changes, space, extra)
    }

    #[cfg(test)]
    mod mft_scan_checks {
        include!("../tests/recovery/family_mft_scan_checks.rs");
    }
}

pub(crate) mod growth {
    use super::family::{MAX_MAPPING_PAIR_BYTES, MFT_ATTRIBUTE_RESERVE_BYTES, NONRESIDENT_BUILD_OVERHEAD_BYTES};
    use super::*;
    use ntfs_rs::mft::record_layout as rf;
    use ntfs_rs::mft::system_record;
    use ntfs_rs::{
        record_edit as e,
        runlist::{DataRuns, Extent},
    };

    const SYNTHETIC_MAPPING_RESERVE_BYTES: usize = 512;

    pub(crate) fn repack(source: &Path, boot: ntfs_rs::boot::BootSector, patches: &mut RepairPlan) -> io::Result<()> {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::MFT)?;
        let data = mft.stream(ATTR_DATA, &[])?;
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let initialized = data.initialized_size()?;
        let allocated = data.allocated_size()?;
        let cluster = u64::from(boot.cluster_bytes);
        let record = u64::from(boot.record_bytes);
        if initialized != data.data_size()? || initialized % record != 0 || allocated % cluster != 0 {
            return Err(reject("MFT growth requires consistent stream sizes"));
        }
        let old_slots = initialized / record;
        let new_slots = if allocated > initialized {
            (allocated / record).min(old_slots + ntfs_rs::mft_growth::GROWTH_RECORDS)
        } else {
            old_slots + ntfs_rs::mft_growth::GROWTH_RECORDS
        };
        if new_slots > u64::from(u32::MAX) {
            return Err(reject("MFT slot number overflow"));
        }
        let new_bytes = new_slots * record;
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut runs = DataRuns::new(data.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
        if runs.iter().any(|r| r.lcn.is_none())
            || runs.last().and_then(|r| r.vcn.checked_add(r.len)).and_then(|n| n.checked_mul(cluster))
                != Some(allocated)
        {
            return Err(reject("MFT allocation differs from its validated extents"));
        }
        let new_allocated = if new_bytes > allocated {
            let count = (new_bytes - allocated).div_ceil(cluster);
            let lcn = space.allocate(&mut volume, count)?;
            runs.push(Extent { vcn: allocated / cluster, lcn: Some(lcn), len: count });
            allocated + count * cluster
        } else {
            allocated
        };
        let attr_capacity = runs
            .len()
            .checked_mul(MAX_MAPPING_PAIR_BYTES)
            .and_then(|n| n.checked_add(NONRESIDENT_BUILD_OVERHEAD_BYTES))
            .ok_or_else(|| reject("MFT mapping size overflow"))?;
        let mut data_attr = vec![0; attr_capacity];
        let n = e::build_nonresident(ATTR_DATA, &[], &runs, new_allocated, new_bytes, new_bytes, &mut data_attr)?;
        data_attr.truncate(n);
        // Split by encoded size; the family writer still owns MFT bootstrap placement.
        let base_room = (boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES);
        let mut data_changes = relocation::mapping_descriptors(
            &data_attr,
            runs.len(),
            |i| Ok(runs[i]),
            base_room,
            "MFT mapping pair exceeds record capacity",
        )?;
        let old_bitmap = bitmap.data_size()? as usize;
        if old_bitmap as u64 * BITMAP_BITS_PER_BYTE < old_slots || bitmap.initialized_size()? != old_bitmap as u64 {
            return Err(reject("MFT bitmap size evidence is inconsistent"));
        }
        let mut bits = vec![0; old_bitmap.max((new_slots.div_ceil(BITMAP_WORD_BITS) * BITMAP_WORD_BYTES) as usize)];
        volume.read_attribute(bitmap, 0, &mut bits[..old_bitmap])?;
        for slot in old_slots..new_slots {
            bits[(slot / BITMAP_BITS_PER_BYTE) as usize] &= !(1 << (slot % BITMAP_BITS_PER_BYTE));
        }
        let mut stage = RepairPlan::new(patches.length)?;
        let bitmap_attr = space.stream(&mut volume, ATTR_BITMAP, &[], &mut &bits[..], bits.len() as u64, &mut stage)?;
        // A synthetic image is a mapping for the planner only. It is never written.
        let mapping_bytes = (data_attr.len() + bitmap_attr.len() + SYNTHETIC_MAPPING_RESERVE_BYTES)
            .div_ceil(boot.record_bytes as usize)
            * boot.record_bytes as usize;
        let mut mapping = vec![0; mapping_bytes];
        e::format_empty(&mut mapping, system_record::MFT)?;
        e::p16(
            &mut mapping,
            rf::SEQUENCE_OFFSET,
            (u64::from(ntfs_rs::mft::reference_sequence(family.reference))) as u16,
        )?;
        e::insert(&mut mapping, &data_attr)?;
        e::insert(&mut mapping, &bitmap_attr)?;
        let new_mft = MftRecord::from_decoded(&mapping)?;
        let new_data = new_mft.stream(ATTR_DATA, &[])?;
        for number in old_slots..new_slots {
            let mut after = vec![0; boot.record_bytes as usize];
            e::format_empty(&mut after, number)?;
            protect_mft_record(&mut after, boot.bytes_per_sector)?;
            stage_overwrite(&mut volume, new_data, number * record, &after, &mut stage)?;
        }
        drop(volume);
        // Read newly formatted slots through a separate immutable preview; keep
        // the caller's plan unchanged until the complete family update succeeds.
        let mut preview = RepairPlan::new(patches.length)?;
        for patch in patches.iter().chain(stage.iter()) {
            preview.compose(patch?)?;
        }
        let mut volume = PlannedImage::volume(source, &preview, boot)?;
        let mut family_stage = RepairPlan::new(patches.length)?;
        data_changes.push(StreamChange::replace(bitmap_attr)?);
        family.store(&mut volume, &new_mft, data_changes, &mut space, &mut family_stage)?;
        drop(volume);
        // Normalize overlapping subranges (bitmap bits and formatted slots) while
        // retaining the original before-image of every physical byte.
        for patch in family_stage.iter() {
            stage.compose(patch?)?;
        }
        for patch in stage.iter() {
            patches.compose(patch?)?;
        }
        Ok(())
    }
    #[cfg(test)]
    mod descriptor_tests {
        include!("../tests/recovery/growth_descriptors.rs");
    }
}
