//! Module: slate_ntfs_tools::recovery_io::models::volume_ops
//! Purpose: Plan $LogFile resizes, stream relocations, and reserved-system repairs.
//! Created: 2026-10-02
//! Architecture: log_resize, relocation, and reserved emit composed RepairPlan
//!     edits without mutating the source volume directly.

use super::*;

pub(crate) mod log_resize {
    use super::family::{MAX_MAPPING_PAIR_BYTES, NONRESIDENT_BUILD_OVERHEAD_BYTES};
    use super::*;
    use crate::checker::{KIB, MIB};
    use ntfs_rs::mft::record_layout as rf;
    use ntfs_rs::mft::system_record;
    use ntfs_rs::{
        boot::BootSector,
        logfile::{
            checked_marker_layout::PREFIX_BYTES as CHECKED_MARKER_BYTES, classify_restart_pair, encode_checked_marker,
            LogState,
        },
        record_edit as e,
        runlist::{DataRuns, Extent},
    };

    const GIB: u64 = MIB * KIB;
    const AUTOMATIC_REQUEST: u64 = u64::MAX;
    const DEFAULT_REQUEST: u64 = AUTOMATIC_REQUEST - 1;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum LogResizeRequest {
        Bytes(u64),
        Automatic,
        Default,
    }

    impl LogResizeRequest {
        pub fn parse(text: &str) -> Result<Self, &'static str> {
            match text {
                "auto" => return Ok(Self::Automatic),
                "default" => return Ok(Self::Default),
                _ => {}
            }
            let split = text.find(|character: char| !character.is_ascii_digit()).unwrap_or(text.len());
            let (number, unit) = text.split_at(split);
            let scale = match unit.to_ascii_lowercase().as_str() {
                "" | "b" => 1,
                "k" | "kib" => KIB,
                "m" | "mib" => MIB,
                "g" | "gib" => GIB,
                _ => return Err("use auto, default, bytes or a K, M, G, KiB, MiB, GiB suffix"),
            };
            let bytes = number
                .parse::<u64>()
                .ok()
                .and_then(|number| number.checked_mul(scale))
                .ok_or("invalid or overflowing log size")?;
            validate_bytes(bytes)?;
            Ok(Self::Bytes(bytes))
        }

        // Reserved out-of-range words keep policy identity in existing protected
        // jobs and journals. Older readers reject them rather than resizing blindly.
        pub fn word(self) -> u64 {
            match self {
                Self::Bytes(bytes) => bytes,
                Self::Automatic => AUTOMATIC_REQUEST,
                Self::Default => DEFAULT_REQUEST,
            }
        }

        pub fn from_word(word: u64) -> Result<Self, &'static str> {
            match word {
                AUTOMATIC_REQUEST => Ok(Self::Automatic),
                DEFAULT_REQUEST => Ok(Self::Default),
                bytes => {
                    validate_bytes(bytes)?;
                    Ok(Self::Bytes(bytes))
                }
            }
        }

        pub fn target(self, boot: BootSector, current: u64) -> u64 {
            match self {
                Self::Bytes(bytes) => bytes,
                Self::Automatic if (MIN_LOG_BYTES..=u64::from(u32::MAX)).contains(&current) => current,
                Self::Automatic | Self::Default => checker::default_logfile_size(boot),
            }
        }
    }

    impl std::fmt::Display for LogResizeRequest {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Bytes(bytes) => write!(formatter, "{bytes}"),
                Self::Automatic => formatter.write_str("auto"),
                Self::Default => formatter.write_str("default"),
            }
        }
    }

    fn validate_bytes(bytes: u64) -> Result<(), &'static str> {
        if !(MIN_LOG_BYTES..=u64::from(u32::MAX)).contains(&bytes) || bytes % LOG_SIZE_ALIGNMENT_BYTES != 0 {
            return Err("log size must be a multiple of 1 KiB, at least 2 MiB, and below 4 GiB");
        }
        Ok(())
    }

    const MIN_LOG_BYTES: u64 = 2 * MIB;
    const LOG_SIZE_ALIGNMENT_BYTES: u64 = KIB;
    use ntfs_rs::volume_info::VOLUME_RESIZE_LOG_FILE;
    use ntfs_rs::volume_info::{SUPPORTED_NTFS_VERSION, VOLUME_FLAGS_OFFSET};
    const VOLUME_FLAGS_END: usize = VOLUME_FLAGS_OFFSET + std::mem::size_of::<u16>();

    pub(crate) fn validate_size(word: u64) -> io::Result<()> {
        LogResizeRequest::from_word(word)
            .map(|_| ())
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))
    }

    fn needs_consolidation(family: &RepairFamily) -> io::Result<bool> {
        let base = MftRecord::from_decoded(&family.members[&family.reference].1)?;
        Ok(family.members.len() != 1
            || base
                .attributes()
                .any(|attribute| attribute.is_ok_and(|attribute| attribute.kind == ATTR_ATTRIBUTE_LIST)))
    }

    fn validate_base_record<R: ReadAt>(reader: R, boot: BootSector) -> io::Result<()> {
        let mut volume = Volume::new(reader, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::LOG)?;
        if needs_consolidation(&family)? {
            return Err(reject("log attributes must fit the base record without an attribute list"));
        }
        Ok(())
    }

    // The log must fit its base record. Reuse family publication to retire the
    // validated old extensions; allocation reconciliation releases old list storage.
    fn publish_log<R: ReadAt>(
        mut family: RepairFamily,
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        attribute: &[u8],
        space: &mut RepairSpace,
        extra: &mut RepairPlan,
    ) -> io::Result<()> {
        let logical = MftRecord::from_decoded(&family.logical)?;
        for (_, image) in family.members.values_mut() {
            let offsets = MftRecord::from_decoded(image)?
                .attributes()
                .map(|attribute| attribute.map(|attribute| attribute.record_offset()))
                .collect::<ntfs_rs::Result<Vec<_>>>()?;
            for offset in offsets.into_iter().rev() {
                e::remove(image, offset)?;
            }
        }
        let base = &mut family.members.get_mut(&family.reference).unwrap().1;
        for original in logical.attributes() {
            let original = original?;
            if original.kind == ATTR_ATTRIBUTE_LIST || original.kind == ATTR_DATA && original.name_utf16le()?.is_empty()
            {
                continue;
            }
            let at = original.record_offset();
            e::insert(base, &family.logical[at..at + e::attr_len(&family.logical, at)?])?;
        }
        e::insert(base, attribute).map_err(|error| {
            io::Error::new(io::ErrorKind::Unsupported, format!("log mapping must fit its base record: {error:?}"))
        })?;
        family.publish(volume, mft, space, extra)
    }

    // Preserve every surviving physical extent. Only the missing tail needs free
    // storage; shrinking must also work when no free clusters remain.
    fn resized_runs<R: ReadAt>(
        volume: &mut Volume<R>,
        data: Attribute<'_>,
        bytes: u64,
        space: &mut RepairSpace,
    ) -> io::Result<Vec<Extent>> {
        let cluster = u64::from(volume.boot.cluster_bytes);
        let old = data.allocated_size()? / cluster;
        let wanted = bytes.div_ceil(cluster);
        let mut runs = Vec::new();
        let mut end = 0;
        for run in DataRuns::new(data.data_runs()?, 0) {
            let run = run?;
            if run.vcn != end || run.lcn.is_none() {
                return Err(reject("log stream has a gap or sparse allocation"));
            }
            end = end.checked_add(run.len).ok_or_else(|| reject("log mapping overflow"))?;
            if run.vcn < wanted {
                runs.push(Extent { len: run.len.min(wanted - run.vcn), ..run });
            }
        }
        if end != old {
            return Err(reject("log allocation and mapping disagree"));
        }
        if wanted > old {
            for mut run in space.fragments(volume, wanted - old)? {
                run.vcn += old;
                if let Some(last) = runs
                    .last_mut()
                    .filter(|last| last.vcn + last.len == run.vcn && last.lcn.unwrap() + last.len == run.lcn.unwrap())
                {
                    last.len += run.len;
                } else {
                    runs.push(run);
                }
            }
        }
        Ok(runs)
    }

    fn restart_pages<R: ReadAt>(volume: &mut Volume<R>, data: Attribute<'_>) -> io::Result<(u32, u64)> {
        let size = data.data_size()?;
        let mut prefix = [0; RESTART_PROBE_BYTES];
        volume.read_attribute(data, 0, &mut prefix)?;
        let bytes = RestartPage::peek_system_page_bytes(&prefix)?;
        if u64::from(bytes) * RESTART_COPY_COUNT > size {
            return Err(reject("log restart pair is truncated"));
        }
        let mut pages = [vec![0; bytes as usize], vec![0; bytes as usize]];
        for (n, page) in pages.iter_mut().enumerate() {
            volume.read_attribute(data, n as u64 * u64::from(bytes), page)?;
        }
        let [a, b] = pages.each_mut().map(|p| RestartPage::parse(p, volume.boot.bytes_per_sector));
        let (a, b) = (a?, b?);
        if (!a.chkdsk_marker && a.log_bytes != size)
            || (!b.chkdsk_marker && b.log_bytes != size)
            || classify_restart_pair(Ok(a), Ok(b)) == LogState::NeedsReview
        {
            return Err(reject("log restart copies disagree"));
        }
        // The enclosing recovery gate validates active-client checkpoints before
        // they reach this operation. Record data is never interpreted as free.
        Ok((bytes, if a.current_lsn >= b.current_lsn { a.current_lsn } else { b.current_lsn }))
    }

    fn map_bytes<R: ReadAt>(
        volume: &mut Volume<R>,
        data: Attribute<'_>,
        offset: u64,
        bytes: u64,
        extra: &mut RepairPlan,
        mut contents: impl FnMut(u64, &mut [u8]),
    ) -> io::Result<()> {
        for span in overwrite_spans(data, volume.boot, offset, bytes)? {
            let mut at = 0;
            while at < span.length {
                let n = (span.length - at).min(REPAIR_CHUNK_BYTES) as usize;
                let physical = span.physical_offset + at;
                let mut before = vec![0; n];
                volume.read_physical(physical, &mut before)?;
                let mut after = before.clone();
                contents(span.source_offset + at, &mut after);
                extra.push(Patch::new(physical, before, after))?;
                at += n as u64;
            }
        }
        Ok(())
    }

    // Allocation follows the complete proposed ownership inventory, including
    // descriptors that moved into extension records while the log was resized.
    fn reconcile_allocation(
        source: &Path,
        boot: BootSector,
        patches: &mut RepairPlan,
        pending_log_index: bool,
    ) -> io::Result<()> {
        let mut candidates = checker::consistency::DiskInventory::new();
        let audit = checker::consistency::audit_reader(
            PlannedImage { image: Image(crate::linux::open_image(source)?), patches },
            boot,
            |at, before, after| {
                candidates.push([at, u64::from(before), u64::from(after), 0])?;
                Ok(())
            },
            |_| Ok(()),
            checker::consistency::AuditOptions::default(),
            checker::consistency::INDEX_CACHE_BYTES,
        )?;
        if !audit.complete
            || audit.errors
                != audit
                    .findings
                    .iter()
                    .filter(|f| {
                        f.is_error
                            && (matches!(
                                f.code.as_str(),
                                "cluster-marked-free" | "cluster-marked-free-count" | "unreferenced-clusters"
                            ) || (pending_log_index
                                && f.code == "index-duplicate-information"
                                && f.record == Some(system_record::LOG)))
                    })
                    .count() as u64
        {
            return Err(reject("resized log has errors beyond allocation updates"));
        }
        let mut candidates = candidates.finish()?;
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::BITMAP)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let data = record.stream(ATTR_DATA, &[])?;
        let mut extra = RepairPlan::new(patches.length)?;
        if data.nonresident {
            while let Some([at, before, after, _]) = checker::consistency::inventory_next(&mut candidates)? {
                let mut mismatch = false;
                map_bytes(&mut volume, data, at, 1, &mut extra, |_, out| {
                    mismatch |= out[0] != before as u8;
                    out[0] = after as u8;
                })?;
                if mismatch {
                    return Err(reject("allocation preimage changed while planning log resize"));
                }
            }
        } else {
            family.patch_resident_values(
                &mut volume,
                &mft,
                ATTR_DATA,
                &[],
                &mut |value| {
                    candidates.seek(SeekFrom::Start(0))?;
                    while let Some([at, before, after, _]) = checker::consistency::inventory_next(&mut candidates)? {
                        let byte = value.get_mut(at as usize).ok_or_else(|| reject("resident bitmap is truncated"))?;
                        if *byte != before as u8 {
                            return Err(reject("resident bitmap preimage changed"));
                        }
                        *byte = after as u8;
                    }
                    Ok(())
                },
                &mut extra,
            )?;
        }
        drop(volume);
        compose_plan(patches, extra)?;
        Ok(())
    }

    pub(crate) fn plan_resize(
        source: &Path,
        bytes: u64,
        progress: &mut dyn FnMut(RepairProgress),
    ) -> io::Result<RepairPlan> {
        validate_size(bytes)?;
        let probe = checker::probe(source)?;
        let boot = probe.boot;
        let request = LogResizeRequest::from_word(bytes).map_err(reject)?;
        let current = checker::inspect_logfile_size(Image::open(source)?, boot)?;
        let bytes = request.target(boot, current.data_bytes);
        if (probe.info.major_version, probe.info.minor_version) != SUPPORTED_NTFS_VERSION
            || !ntfs_rs::volume_info::flags_allow_writes(probe.info.flags & !VOLUME_RESIZE_LOG_FILE)
        {
            return Err(reject("log resizing requires clean NTFS 3.1"));
        }
        let recovery = checker::inspect_recovery(Image::open(source)?, boot)?;
        if write_gate(recovery.hibernation, false) != HibernationWriteGate::Clear
            || !(matches!(recovery.log, LogState::NoActiveClients | LogState::CheckedVolume)
                || (recovery.log == LogState::ReplayRequired && replay_is_empty(source)?)
                // A cleanly shut down Windows journal has nothing left to apply.
                || (recovery.log == LogState::CleanShutdown && replay_changes_nothing(source)?))
        {
            return Err(reject("log resizing requires a validated inactive journal and no hibernation"));
        }
        progress(RepairProgress::new(Phase::Planning, 0, 0));
        if !checker::consistency::audit(source, boot, Default::default())?.passed() {
            return Err(reject("run a complete repair before resizing the log"));
        }
        let mut patches = RepairPlan::new(image_length(&crate::linux::open_image(source)?)?)?;
        let mut volume = checker::open_volume(source)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::LOG)?;
        let consolidate = needs_consolidation(&family)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let data = record.stream(ATTR_DATA, &[])?;
        let old_bytes = data.data_size()?;
        let cluster = u64::from(boot.cluster_bytes);
        if record.flags()? & (rf::IN_USE | rf::DIRECTORY) != rf::IN_USE
            || !data.nonresident
            || data.flags()? != 0
            || data.initialized_size()? != old_bytes
            || data.allocated_size()? % cluster != 0
        {
            return Err(reject("log data must be fully initialized and nonsparse"));
        }
        let (page_bytes, lsn) = restart_pages(&mut volume, data)?;
        if bytes < u64::from(page_bytes) * RESTART_COPY_COUNT {
            return Err(reject("new log is smaller than the restart pair"));
        }
        // A log that already has the wanted size needs no new mapping. A resize
        // request from Windows is then answered by the checked markers alone.
        let same_size = old_bytes == bytes;
        if same_size && !consolidate && probe.info.flags & VOLUME_RESIZE_LOG_FILE == 0 {
            return Ok(patches);
        }
        let mut marker = [0; CHECKED_MARKER_BYTES];
        encode_checked_marker(&mut marker, lsn)?;
        for offset in [0, u64::from(page_bytes)] {
            map_bytes(&mut volume, data, offset, CHECKED_MARKER_BYTES as u64, &mut patches, |at, out| {
                out.copy_from_slice(&marker[at as usize..at as usize + out.len()]);
            })?;
        }
        if same_size && !consolidate {
            drop(volume);
        } else {
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            let runs = resized_runs(&mut volume, data, bytes, &mut space)?;
            let mut attribute = vec![0; NONRESIDENT_BUILD_OVERHEAD_BYTES + runs.len() * MAX_MAPPING_PAIR_BYTES];
            let used = e::build_nonresident(
                ATTR_DATA,
                &[],
                &runs,
                bytes.div_ceil(cluster) * cluster,
                bytes,
                bytes,
                &mut attribute,
            )?;
            attribute.truncate(used);
            let mut temporary = vec![0; boot.record_bytes as usize];
            e::format_empty(&mut temporary, system_record::LOG)?;
            // This logical record supplies an attribute view only. Keep the physical
            // header geometry while giving fragmented mappings enough scratch space.
            temporary.resize(temporary.len() + attribute.len(), 0);
            let capacity = u32::try_from(temporary.len()).map_err(io::Error::other)?;
            e::p32(&mut temporary, rf::CAPACITY_OFFSET, capacity)?;
            e::insert(&mut temporary, &attribute)?;
            let replacement = MftRecord::from_decoded(&temporary)?;
            let replacement_data = replacement.stream(ATTR_DATA, &[])?;
            if bytes > old_bytes {
                map_bytes(&mut volume, replacement_data, old_bytes, bytes - old_bytes, &mut patches, |_, out| {
                    out.fill(u8::MAX)
                })?;
            }
            // Keep metadata edits separate until every member and list can be stored.
            let mut extra = RepairPlan::new(patches.length)?;
            publish_log(family, &mut volume, &mft, &attribute, &mut space, &mut extra)?;
            drop(volume);
            compose_plan(&mut patches, extra)?;
            metadata::file_repairs(source, boot, &mut patches)?;
            // Released tail clusters are available to index publication even when the
            // original volume is full. Only the log's cached index values may be stale
            // at this intermediate stage; the final audit requires every value to match.
            reconcile_allocation(source, boot, &mut patches, true)?;
            directory_repairs_with_options(
                source,
                boot,
                &mut patches,
                checker::consistency::AuditOptions::default(),
                checker::consistency::scratch_file()?,
                &mut |_| {},
            )?;
            reconcile_allocation(source, boot, &mut patches, false)?;
        }
        if probe.info.flags & VOLUME_RESIZE_LOG_FILE != 0 {
            let mut volume = PlannedImage::volume(source, &patches, boot)?;
            let zero = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&zero)?;
            let family = RepairFamily::load(&mut volume, &mft, system_record::VOLUME)?;
            let mut extra = RepairPlan::new(patches.length)?;
            family.patch_resident_values(
                &mut volume,
                &mft,
                ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION,
                &[],
                &mut |value| {
                    let flags = ntfs_rs::bytes::u16_at(value, VOLUME_FLAGS_OFFSET)?;
                    value[VOLUME_FLAGS_OFFSET..VOLUME_FLAGS_END]
                        .copy_from_slice(&(flags & !VOLUME_RESIZE_LOG_FILE).to_le_bytes());
                    Ok(())
                },
                &mut extra,
            )?;
            drop(volume);
            compose_plan(&mut patches, extra)?;
        }
        validate_base_record(PlannedImage::open(source, &patches)?, boot)?;
        if !checker::consistency::audit_reader(
            PlannedImage::open(source, &patches)?,
            boot,
            |_, _, _| Ok(()),
            |_| Ok(()),
            checker::consistency::AuditOptions::default(),
            checker::consistency::INDEX_CACHE_BYTES,
        )?
        .passed()
        {
            return Err(reject("proposed log resize does not pass the complete audit"));
        }
        if checker::inspect_recovery(PlannedImage::open(source, &patches)?, boot)?.log != LogState::CheckedVolume {
            return Err(reject("proposed checked-volume markers do not validate"));
        }
        Ok(patches)
    }

    // The real device stays dirty until the hypothetical clean result passes every
    // audit. Both dirty guards are overlaid, so validation cannot publish clean state.
    pub(crate) fn validate_in_place_result(source: &Path, bytes: u64, finalizers: &Vec<Patch>) -> io::Result<()> {
        let boot = checker::probe(source)?.boot;
        let view = || -> io::Result<_> { Ok(PlannedImage::open(source, finalizers)?) };
        let size = checker::inspect_logfile_size(view()?, boot)?;
        let recovery = checker::inspect_recovery(view()?, boot)?;
        let bytes = LogResizeRequest::from_word(bytes).map_err(reject)?.target(boot, size.data_bytes);
        validate_base_record(view()?, boot)?;
        if size.data_bytes != bytes
            || size.initialized_bytes != bytes
            || recovery.log != LogState::CheckedVolume
            || write_gate(recovery.hibernation, false) != HibernationWriteGate::Clear
            || !checker::consistency::audit_reader(
                view()?,
                boot,
                |_, _, _| Ok(()),
                |_| Ok(()),
                checker::consistency::AuditOptions::default(),
                checker::consistency::INDEX_CACHE_BYTES,
            )?
            .passed()
        {
            return Err(reject("post-resize validation failed; dirty flags and journal retained"));
        }
        Ok(())
    }

    /// Resize the log in a newly published image after validating the complete
    /// source and proposed result. Existing log extents and history are retained.
    pub fn resize_to(
        source: &Path,
        destination: &Path,
        bytes: u64,
        stop_after: Option<usize>,
        progress: &mut dyn FnMut(RepairProgress),
    ) -> io::Result<()> {
        let planned = plan_resize(source, bytes, progress)?;
        let request = bytes;
        let boot = checker::probe(source)?.boot;
        let current = checker::inspect_logfile_size(Image::open(source)?, boot)?;
        let bytes = LogResizeRequest::from_word(bytes).map_err(reject)?.target(boot, current.data_bytes);
        if stop_after.is_some_and(|n| n == 0 || n > planned.len() + 1) {
            return Err(reject("test flush boundary is outside this resize plan"));
        }
        let mut input = crate::linux::open_image(source)?;
        let original = input.metadata()?;
        if !original.is_file() {
            return Err(reject("copy log resizing requires an offline regular image"));
        }
        let StagedCopy { mut output, temporary } =
            StagedCopy::create(&mut input, &original, destination, ".log-resize-incomplete", progress)?;
        let temporary = temporary.as_path();
        let mut flushes = 0;
        flush(&mut output, &mut flushes, stop_after)?;
        let actual = plan_resize(temporary, request, progress)?;
        if !planned.matches(&actual)? {
            return Err(reject("copied image does not match log resize plan"));
        }
        for patch in actual.iter() {
            let patch = patch?;
            patch.apply_to(&output, "log resize preimage changed")?;
            flush(&mut output, &mut flushes, stop_after)?;
        }
        let probe = checker::probe(temporary)?;
        if checker::inspect_logfile_size(Image::open(temporary)?, probe.boot)?.data_bytes != bytes
            || !checker::check_device(temporary, Default::default(), None)?.write_ready()
        {
            return Err(reject("resized image does not pass final validation"));
        }
        publish_staged(&output, temporary, destination)?;
        let total = original.len().div_ceil(NTFS_SECTOR_BYTES as u64);
        progress(RepairProgress::new(Phase::Complete, total, total));
        Ok(())
    }
}

pub(crate) mod relocation {
    use super::family::{MAX_MAPPING_PAIR_BYTES, MFT_ATTRIBUTE_RESERVE_BYTES, NONRESIDENT_BUILD_OVERHEAD_BYTES};
    use super::*;
    use ntfs_rs::mft::attribute_layout::{self as af, COMPRESSION_UNIT_CLUSTERS, COMPRESSION_UNIT_SHIFT};
    use ntfs_rs::mft::system_record;
    use ntfs_rs::{
        record_edit as e,
        runlist::{DataRuns, Extent},
    };

    const MAX_COMPRESSED_CLUSTER_BYTES: u32 = 4096;
    const ENCODED_DATA_FLAGS: u16 = af::COMPRESSED | af::ENCRYPTED | af::SPARSE;
    const COMPRESSED_DATA_FLAGS: u16 = af::COMPRESSED | af::SPARSE;

    /// Validate encoded DATA without granting ordinary file-write authority.
    pub(crate) fn validate_data_stream(
        record: &[u8],
        attr: Attribute<'_>,
        boot: ntfs_rs::boot::BootSector,
    ) -> io::Result<()> {
        let flags = attr.flags()?;
        if !attr.nonresident
            || flags & !ENCODED_DATA_FLAGS != 0
            || flags & (af::ENCRYPTED | af::COMPRESSED) == (af::ENCRYPTED | af::COMPRESSED)
        {
            return Err(reject("unsupported recovery DATA encoding"));
        }
        if flags & af::COMPRESSED != 0 {
            compression_layout(record, attr, boot)?;
        }
        Ok(())
    }

    // A missing encoded cluster invalidates its decoded unit, even when the
    // physical sector lies beyond that unit's initialized logical prefix.
    pub(crate) fn compressed_loss_range(
        record: &[u8],
        attr: Attribute<'_>,
        boot: ntfs_rs::boot::BootSector,
        failed_lcn: u64,
    ) -> io::Result<Option<(u64, u64)>> {
        let runs = compression_layout(record, attr, boot)?;
        for run in runs {
            if let Some(lcn) = run.lcn {
                let end = lcn.checked_add(run.len).ok_or_else(|| reject("compressed physical extent overflow"))?;
                if lcn <= failed_lcn && failed_lcn < end {
                    let first = (run.vcn + failed_lcn - lcn) / COMPRESSION_UNIT_CLUSTERS * COMPRESSION_UNIT_CLUSTERS;
                    let cluster = u64::from(boot.cluster_bytes);
                    let start = first.checked_mul(cluster).ok_or_else(|| reject("compressed logical unit overflow"))?;
                    let end = first
                        .checked_add(COMPRESSION_UNIT_CLUSTERS)
                        .and_then(|vcn| vcn.checked_mul(cluster))
                        .ok_or_else(|| reject("compressed logical unit overflow"))?;
                    return Ok(Some((start, end)));
                }
            }
        }
        Ok(None)
    }

    fn compression_layout(
        record: &[u8],
        attr: Attribute<'_>,
        boot: ntfs_rs::boot::BootSector,
    ) -> io::Result<Vec<Extent>> {
        let at = attr.record_offset();
        let flags = attr.flags()?;
        let header = record
            .get(at..at + e::attr_len(record, at)?)
            .ok_or_else(|| reject("truncated compressed DATA descriptor"))?;
        if !attr.nonresident
            || flags & af::COMPRESSED == 0
            || flags & !COMPRESSED_DATA_FLAGS != 0
            || attr.first_vcn()? != 0
            || ntfs_rs::bytes::u16_at(header, af::MAPPING_PAIRS_OFFSET)? < af::EXTENDED_HEADER_BYTES as u16
            || ntfs_rs::bytes::u16_at(header, af::COMPRESSION_UNIT_OFFSET)? != COMPRESSION_UNIT_SHIFT
            || boot.cluster_bytes > MAX_COMPRESSED_CLUSTER_BYTES
        {
            return Err(reject("unsupported compressed DATA unit geometry"));
        }
        let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
        let runs = DataRuns::new(attr.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
        let mut end = 0_u64;
        let mut sparse_end = 0_u64;
        let mut physical = 0_u64;
        for run in &runs {
            if run.len == 0 || run.vcn != end {
                return Err(reject("compressed DATA mapping has a gap"));
            }
            end = run.vcn.checked_add(run.len).ok_or_else(|| reject("compressed DATA mapping overflow"))?;
            if let Some(lcn) = run.lcn {
                if run.vcn < sparse_end || lcn.checked_add(run.len).is_none_or(|end| end > clusters) {
                    return Err(reject("compressed unit has allocated bytes after its sparse tail"));
                }
                physical =
                    physical.checked_add(run.len).ok_or_else(|| reject("compressed physical allocation overflow"))?;
            } else {
                sparse_end = end
                    .checked_add(COMPRESSION_UNIT_CLUSTERS - 1)
                    .ok_or_else(|| reject("compressed unit boundary overflow"))?
                    / COMPRESSION_UNIT_CLUSTERS
                    * COMPRESSION_UNIT_CLUSTERS;
            }
        }
        let coverage =
            end.checked_mul(u64::from(boot.cluster_bytes)).ok_or_else(|| reject("compressed DATA size overflow"))?;
        let physical = physical
            .checked_mul(u64::from(boot.cluster_bytes))
            .ok_or_else(|| reject("compressed physical size overflow"))?;
        if end == 0
            || end % COMPRESSION_UNIT_CLUSTERS != 0
            || attr.last_vcn()?.checked_add(1) != Some(end)
            || attr.data_size()? > coverage
            || attr.initialized_size()? > attr.data_size()?
            || attr.allocated_size()? != coverage
            || u64_at(header, af::COMPRESSED_SIZE_OFFSET)? != physical
        {
            return Err(reject("compressed DATA size and mapping disagree"));
        }
        Ok(runs)
    }

    fn damaged_compression_units(
        unresolved: Option<&File>,
        runs: &[Extent],
        clusters: u64,
    ) -> io::Result<Vec<(u64, u64)>> {
        let Some(unresolved) = unresolved else {
            return Ok(Vec::new());
        };
        let mut missing = std::io::BufReader::new(unresolved.try_clone()?);
        missing.seek(SeekFrom::Start(0))?;
        let mut units = checker::consistency::DiskInventory::new();
        let mut previous = 0;
        // Historical EIO reservations can have subsequently authenticated bytes.
        // Only unresolved archive sectors authorize discarding a decoded unit.
        while let Some([bad_lcn, bad_end, reserved, extra]) = checker::consistency::inventory_next(&mut missing)? {
            if bad_lcn < previous || bad_lcn >= bad_end || bad_end > clusters || reserved != 0 || extra != 0 {
                return Err(reject("invalid unresolved encoded-cluster catalog"));
            }
            previous = bad_lcn;
            for run in runs {
                let Some(lcn) = run.lcn else {
                    continue;
                };
                let end = lcn.checked_add(run.len).ok_or_else(|| reject("compressed physical extent overflow"))?;
                let first = lcn.max(bad_lcn);
                let last = end.min(bad_end);
                if first < last {
                    let start = (run.vcn + first - lcn) / COMPRESSION_UNIT_CLUSTERS * COMPRESSION_UNIT_CLUSTERS;
                    let end = (run.vcn + last - lcn)
                        .checked_add(COMPRESSION_UNIT_CLUSTERS - 1)
                        .ok_or_else(|| reject("compressed unit range overflow"))?
                        / COMPRESSION_UNIT_CLUSTERS
                        * COMPRESSION_UNIT_CLUSTERS;
                    units.push([start, end, 0, 0])?;
                }
            }
        }
        let mut units = std::io::BufReader::new(units.finish()?);
        let mut merged: Vec<(u64, u64)> = Vec::new();
        while let Some([start, end, _, _]) = checker::consistency::inventory_next(&mut units)? {
            if let Some(previous) = merged.last_mut().filter(|previous| start <= previous.1) {
                previous.1 = previous.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        Ok(merged)
    }

    // Whole sparse units are the canonical zero representation. Keep every
    // unaffected encoded extent and its VCN; never patch compressed payload bytes
    // as though their physical offsets were decoded logical offsets.
    fn zero_compression_units(runs: &[Extent], units: &[(u64, u64)]) -> Vec<Extent> {
        let mut result = Vec::new();
        for run in runs {
            let mut cursor = run.vcn;
            let end = run.vcn + run.len;
            for &(start, stop) in units {
                let first = cursor.max(start);
                let last = end.min(stop);
                if first >= last {
                    continue;
                }
                if cursor < first {
                    result.push(Extent {
                        vcn: cursor,
                        len: first - cursor,
                        lcn: run.lcn.map(|lcn| lcn + cursor - run.vcn),
                    });
                }
                result.push(Extent { vcn: first, len: last - first, lcn: None });
                cursor = last;
            }
            if cursor < end {
                result.push(Extent { vcn: cursor, len: end - cursor, lcn: run.lcn.map(|lcn| lcn + cursor - run.vcn) });
            }
        }
        result
    }

    pub(crate) fn relocate(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        patches: &mut RepairPlan,
        number: u64,
        id: u16,
        unresolved: Option<&File>,
        conflict: Option<(u64, u64)>,
    ) -> io::Result<()> {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let mut raw = vec![0; boot.record_bytes as usize];
        volume.read_mft_record(&mft, number, &mut raw)?;
        let physical = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let attr = physical
            .attributes()
            .collect::<ntfs_rs::Result<Vec<_>>>()?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| reject("relocation attribute disappeared"))?;
        let (kind, name) = (attr.kind, attr.name_utf16le()?.to_vec());
        let base = physical.base_file_reference()?;
        let owner = if base == 0 { number } else { ntfs_rs::mft::reference_number(base) };
        let family = RepairFamily::load(&mut volume, &mft, owner)?;
        let file = MftRecord::from_decoded(&family.logical)?;
        let attr = file.local_attribute(kind, &name)?.ok_or_else(|| reject("relocation stream disappeared"))?;
        let compressed = owner >= system_record::RESERVED && kind == ATTR_DATA && attr.flags()? & af::COMPRESSED != 0;
        let mut released = RunSpool::new()?;
        let runs = if compressed {
            let runs = compression_layout(&family.logical, attr, boot)?;
            for run in &runs {
                if let Some(lcn) = run.lcn {
                    released.push(Extent { vcn: lcn, lcn: None, len: run.len })?;
                }
            }
            let units =
                damaged_compression_units(unresolved, &runs, boot.total_sectors / u64::from(boot.sectors_per_cluster))?;
            zero_compression_units(&runs, &units)
        } else {
            if owner >= system_record::RESERVED && kind == ATTR_DATA {
                validate_data_stream(&family.logical, attr, boot)?;
            }
            DataRuns::new(attr.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?
        };
        let mut space = RepairSpace::new(&mut volume, &mft)?;
        let mut extra = RepairPlan::new(patches.length)?;
        let mut source_image = Image(crate::linux::open_image(source)?);
        let cluster = u64::from(boot.cluster_bytes);
        let mut replacement = Vec::new();
        // Retire only the reported physical interval. Later ownership passes
        // visit other damaged intervals without allocating another whole file.
        let mut moved = compressed
            && conflict.is_some_and(|(first, last)| {
                runs.iter().all(|run| run.lcn.is_none_or(|lcn| lcn >= last || lcn + run.len <= first))
            });
        for run in runs {
            let Some(old) = run.lcn else {
                replacement.push(run);
                continue;
            };
            let end = old
                .checked_add(run.len)
                .filter(|end| *end <= boot.total_sectors / u64::from(boot.sectors_per_cluster))
                .ok_or_else(|| reject("relocation extent exceeds the volume"))?;
            let (start, stop) = if let Some((first, last)) = conflict {
                if moved || old >= last || end <= first {
                    replacement.push(run);
                    continue;
                }
                (old.max(first), end.min(last))
            } else {
                (old, end)
            };
            if old < start {
                replacement.push(Extent { len: start - old, ..run });
            }
            for mut destination in space.fragments(&mut volume, stop - start)? {
                let from = start * cluster + destination.vcn * cluster;
                let to = destination.lcn.unwrap() * cluster;
                let length = destination.len * cluster;
                let mut at = 0;
                while at < length {
                    let n = (length - at).min(REPAIR_CHUNK_BYTES) as usize;
                    let mut before = vec![0; n];
                    let mut after = vec![0; n];
                    volume.read_physical(to + at, &mut before)?;
                    if owner < system_record::RESERVED || kind != ATTR_DATA {
                        volume.read_physical(from + at, &mut after)?;
                    } else {
                        source_image.read_exact_at(from + at, &mut after)?;
                    }
                    extra.push(Patch::new(to + at, before, after))?;
                    at += n as u64;
                }
                destination.vcn += run.vcn + (start - old);
                replacement.push(destination);
            }
            moved = true;
            if stop < end {
                replacement.push(Extent { vcn: run.vcn + (stop - old), lcn: Some(stop), len: end - stop });
            }
        }
        if conflict.is_some() && !moved {
            return Err(reject("reported cluster overlap is absent from its owning stream"));
        }
        let mut descriptor_image = family.logical.clone();
        if compressed {
            let physical = replacement
                .iter()
                .filter(|run| run.lcn.is_some())
                .try_fold(0_u64, |size, run| size.checked_add(run.len))
                .and_then(|clusters| clusters.checked_mul(cluster))
                .ok_or_else(|| reject("replacement compressed allocation overflow"))?;
            e::p64(&mut descriptor_image, attr.record_offset() + af::COMPRESSED_SIZE_OFFSET, physical)?;
        }
        let descriptor_file = MftRecord::from_decoded(&descriptor_image)?;
        let descriptor =
            descriptor_file.local_attribute(kind, &name)?.ok_or_else(|| reject("replacement stream disappeared"))?;
        let changes = descriptors(
            &descriptor_image,
            descriptor,
            &replacement,
            (boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES),
        )?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            return relocate(source, boot, patches, number, id, unresolved, conflict);
        }
        if compressed && unresolved.is_some() {
            reclaim_unowned_ranges(source, boot, patches, &released)?;
        }
        Ok(())
    }

    // Keep original flags, compression unit, size fields, name and extended
    // header. Only mapping pairs and continuation VCN bounds change.
    pub(crate) fn descriptors(
        record: &[u8],
        attr: Attribute<'_>,
        runs: &[Extent],
        room: usize,
    ) -> io::Result<Vec<StreamChange>> {
        let at = attr.record_offset();
        mapping_descriptors(
            &record[at..at + e::attr_len(record, at)?],
            runs.len(),
            |i| Ok(runs[i]),
            room,
            DESCRIPTOR_CAPACITY,
        )
    }

    pub(crate) const DESCRIPTOR_CAPACITY: &str = "relocation descriptor cannot fit an MFT record";

    // Capacity failure belongs to the caller; descriptor framing and continuation
    // encoding stay shared between relocation and ordinary MFT growth.
    pub(crate) fn mapping_descriptors(
        attribute: &[u8],
        count: usize,
        mut get: impl FnMut(usize) -> io::Result<Extent>,
        room: usize,
        capacity_error: &'static str,
    ) -> io::Result<Vec<StreamChange>> {
        let offset = ntfs_rs::bytes::u16_at(attribute, af::MAPPING_PAIRS_OFFSET)? as usize;
        let header = attribute.get(..offset).ok_or_else(|| reject("truncated stream header"))?;
        let name = e::attr_name(attribute, 0)?;
        let flags = ntfs_rs::bytes::u16_at(attribute, af::FLAGS_OFFSET)?;
        let mut changes = Vec::new();
        let mut first = 0;
        while first < count {
            let base = get(first)?;
            let mut encode = |end: usize| -> io::Result<Vec<u8>> {
                let normalized: Vec<_> = (first..end)
                    .map(|i| get(i).map(|r| Extent { vcn: r.vcn - base.vcn, ..r }))
                    .collect::<io::Result<_>>()?;
                let mut built =
                    vec![0; NONRESIDENT_BUILD_OVERHEAD_BYTES + name.len() + normalized.len() * MAX_MAPPING_PAIR_BYTES];
                let used = ntfs_rs::allocation::encode_runs(&normalized, &mut built)?;
                // Pad the mapping payload and complete attribute independently;
                // a retained header can have an unaligned mapping offset.
                let pairs_end = (used + af::ALIGNMENT - 1) & !(af::ALIGNMENT - 1);
                let mut out = header.to_vec();
                out.extend_from_slice(&built[..pairs_end]);
                out.resize((out.len() + af::ALIGNMENT - 1) & !(af::ALIGNMENT - 1), 0);
                let size = out.len() as u32;
                e::p32(&mut out, af::LENGTH_OFFSET, size)?;
                e::p64(&mut out, af::FIRST_VCN_OFFSET, base.vcn)?;
                let last = get(end - 1)?;
                e::p64(&mut out, af::LAST_VCN_OFFSET, last.vcn + last.len - 1)?;
                if first != 0 {
                    out[af::ALLOCATED_SIZE_OFFSET..af::SIZE_FIELDS_END].fill(0);
                    if flags & COMPRESSED_DATA_FLAGS != 0 && offset >= af::EXTENDED_HEADER_BYTES {
                        out[af::COMPRESSED_SIZE_OFFSET..af::EXTENDED_HEADER_BYTES].fill(0);
                    }
                }
                Ok(out)
            };
            let (mut lo, mut hi) = (first + 1, count + 1);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if encode(mid)?.len() <= room {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let end = lo - 1;
            if end == first {
                return Err(reject(capacity_error));
            }
            changes.push(StreamChange::replace(encode(end)?)?);
            first = end;
        }
        Ok(changes)
    }
}

pub(crate) mod reserved {
    use super::family::{MAX_MAPPING_PAIR_BYTES, MFT_ATTRIBUTE_RESERVE_BYTES, NONRESIDENT_BUILD_OVERHEAD_BYTES};
    use super::*;
    use ntfs_rs::mft::record_layout as rf;
    use ntfs_rs::mft::system_record;
    use ntfs_rs::{record_edit as e, runlist::Extent};

    const MIN_INACTIVE_LOG_BYTES: u64 = RESTART_COPY_COUNT * RESTART_PROBE_BYTES as u64;
    const RESTART_AREA_OFFSET: usize = 24;
    const RESTART_AREA_LENGTH_OFFSET: usize = 20;
    const RESTART_HEADER_BYTES: usize = 30;
    const BOOT_CODE_BYTES: u64 = 8192;

    // When $Bitmap is missing, allocate only from the complete ownership inventory.
    // An unreadable bitmap never establishes that its clusters are free.
    pub(crate) fn unowned_extents(
        owned: &mut (impl Read + Seek),
        reserved: &mut File,
        count: u64,
        cursor: &mut u64,
        clusters: u64,
        contiguous: bool,
    ) -> io::Result<Vec<Extent>> {
        use checker::consistency::inventory_next;
        if count == 0 {
            return Err(reject("empty ownership allocation"));
        }
        owned.seek(SeekFrom::Start(0))?;
        reserved.seek(SeekFrom::Start(0))?;
        let (mut owner, mut claim) = (inventory_next(owned)?, inventory_next(reserved)?);
        let mut at = (*cursor).max(FIRST_ALLOCATABLE_CLUSTER);
        let mut left = count;
        let mut runs = Vec::new();
        while at < clusters && left != 0 {
            while owner.is_some_and(|r| r[1] <= at) {
                owner = inventory_next(owned)?;
            }
            while claim.is_some_and(|r| r[1] <= at) {
                claim = inventory_next(reserved)?;
            }
            if let Some(row) = owner.filter(|r| r[0] <= at) {
                at = row[1];
                continue;
            }
            if let Some(row) = claim.filter(|r| r[0] <= at) {
                at = row[1];
                continue;
            }
            let end = clusters.min(owner.map_or(clusters, |r| r[0])).min(claim.map_or(clusters, |r| r[0]));
            let take = left.min(end - at);
            if !contiguous || take == count {
                runs.push(Extent { vcn: count - left, lcn: Some(at), len: take });
                left -= take;
                at += take;
            } else {
                at = end;
            }
        }
        if left != 0 {
            return Err(reject("insufficient unowned storage for reserved metadata"));
        }
        reserved.seek(SeekFrom::End(0))?;
        for run in &runs {
            checker::consistency::inventory_write(reserved, [run.lcn.unwrap(), run.lcn.unwrap() + run.len, 0, 0])?;
        }
        *cursor = at;
        Ok(runs)
    }

    pub(crate) fn ensure_bitmap(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        patches: &mut RepairPlan,
    ) -> io::Result<()> {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::BITMAP)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let needed = (boot.total_sectors / u64::from(boot.sectors_per_cluster)).div_ceil(BITMAP_BITS_PER_BYTE);
        if let Some(data) = record.local_attribute(ATTR_DATA, &[])? {
            if data.data_size()? >= needed && data.initialized_size()? >= needed {
                return Ok(());
            }
        }
        drop(volume);
        bitmap(source, boot, patches)
    }

    pub(crate) fn inactive_log<R: ReadAt>(volume: &mut Volume<R>, mft: &MftRecord<'_>) -> io::Result<bool> {
        use ntfs_rs::logfile::{classify_restart_pair, LogState};
        let family = RepairFamily::load(volume, mft, system_record::LOG)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let data = record.stream(ATTR_DATA, &[])?;
        let size = data.data_size()?;
        if size < MIN_INACTIVE_LOG_BYTES || data.initialized_size()? != size || data.flags()? != 0 {
            return Ok(false);
        }
        let mut prefix = [0; RESTART_PROBE_BYTES];
        volume.read_attribute(data, 0, &mut prefix)?;
        if prefix.iter().all(|&b| b == u8::MAX) {
            let mut offset = 0;
            let mut chunk = [0; REPAIR_CHUNK_BYTES as usize];
            while offset < size {
                let n = (size - offset).min(chunk.len() as u64) as usize;
                volume.read_attribute(data, offset, &mut chunk[..n])?;
                if chunk[..n].iter().any(|&b| b != u8::MAX) {
                    return Ok(false);
                }
                offset += n as u64;
            }
            return Ok(true);
        }
        let Ok(bytes) = RestartPage::peek_system_page_bytes(&prefix) else {
            return Ok(false);
        };
        if u64::from(bytes) * RESTART_COPY_COUNT > size {
            return Ok(false);
        }
        let mut a = vec![0; bytes as usize];
        let mut b = a.clone();
        volume.read_attribute(data, 0, &mut a)?;
        volume.read_attribute(data, u64::from(bytes), &mut b)?;
        let a = RestartPage::parse(&mut a, volume.boot.bytes_per_sector);
        let b = RestartPage::parse(&mut b, volume.boot.bytes_per_sector);
        Ok(a.is_ok_and(|r| r.chkdsk_marker || r.log_bytes == size)
            && b.is_ok_and(|r| r.chkdsk_marker || r.log_bytes == size)
            && matches!(classify_restart_pair(a, b), LogState::NoActiveClients | LogState::CheckedVolume))
    }

    // A stale valid restart is insufficient evidence for replacing a torn newer
    // checkpoint. Require the complete control area in an intact first sector,
    // and agreement of every other surviving sector after USA normalization.
    pub(crate) fn matching_restart_copy(bad: &[u8], good: &[u8], sector: u16) -> bool {
        let mut decoded = good.to_vec();
        let Ok(restart) = RestartPage::parse(&mut decoded, sector) else {
            return false;
        };
        if restart.active_clients || restart.chkdsk_marker || bad.len() != good.len() {
            return false;
        }
        // Match NTFS multi-sector transfer protection, which uses 512-byte
        // strides even when the volume advertises larger logical sectors.
        let sector = NTFS_SECTOR_BYTES;
        if bad.len() % sector != 0 {
            return false;
        }
        let usa = ntfs_rs::bytes::u16_at(good, rf::USA_OFFSET).unwrap() as usize;
        let count = ntfs_rs::bytes::u16_at(good, rf::USA_COUNT_OFFSET).unwrap() as usize;
        let area = ntfs_rs::bytes::u16_at(good, RESTART_AREA_OFFSET).unwrap() as usize;
        let length = ntfs_rs::bytes::u16_at(&decoded, area + RESTART_AREA_LENGTH_OFFSET).unwrap() as usize;
        if usa + count * FIXUP_WORD_BYTES > sector - FIXUP_WORD_BYTES
            || area + length > sector - FIXUP_WORD_BYTES
            || bad.get(..RESTART_HEADER_BYTES) != good.get(..RESTART_HEADER_BYTES)
            || count != bad.len() / sector + 1
        {
            return false;
        }
        let token = &bad[usa..usa + FIXUP_WORD_BYTES];
        let mut torn = false;
        for (i, bytes) in bad.chunks_exact(sector).enumerate() {
            if &bytes[sector - FIXUP_WORD_BYTES..] != token {
                if i == 0 {
                    return false;
                }
                torn = true;
                continue;
            }
            let mut candidate = bytes.to_vec();
            candidate[sector - FIXUP_WORD_BYTES..]
                .copy_from_slice(&bad[usa + FIXUP_WORD_BYTES * (i + 1)..usa + FIXUP_WORD_BYTES * (i + 2)]);
            let mut expected = decoded[i * sector..(i + 1) * sector].to_vec();
            if i == 0 {
                candidate[usa..usa + count * FIXUP_WORD_BYTES].fill(0);
                expected[usa..usa + count * FIXUP_WORD_BYTES].fill(0);
            }
            if candidate != expected {
                return false;
            }
        }
        torn
    }

    pub(crate) fn restart_copies(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        patches: &mut RepairPlan,
    ) -> io::Result<()> {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::LOG)?;
        let record = MftRecord::from_decoded(&family.logical)?;
        let data = record.stream(ATTR_DATA, &[])?;
        let mut prefix = [0; RESTART_PROBE_BYTES];
        volume.read_attribute(data, 0, &mut prefix)?;
        let Ok(bytes) = RestartPage::peek_system_page_bytes(&prefix) else {
            return Ok(());
        };
        if u64::from(bytes) * RESTART_COPY_COUNT > data.data_size()? {
            return Ok(());
        }
        let mut copies = [vec![0; bytes as usize], vec![0; bytes as usize]];
        for (i, page) in copies.iter_mut().enumerate() {
            volume.read_attribute(data, i as u64 * u64::from(bytes), page)?;
        }
        let parsed = copies.each_ref().map(|p| RestartPage::parse(&mut p.clone(), boot.bytes_per_sector));
        let (bad, good) = match parsed {
            [Ok(_), Err(_)] => (1, 0),
            [Err(_), Ok(_)] => (0, 1),
            _ => return Ok(()),
        };
        if parsed[good].unwrap().log_bytes != data.data_size()?
            || !matching_restart_copy(&copies[bad], &copies[good], boot.bytes_per_sector)
        {
            return Ok(());
        }
        let mut extra = RepairPlan::new(patches.length)?;
        stage_change(
            data,
            boot,
            bad as u64 * u64::from(bytes),
            u64::from(bytes),
            &copies[bad],
            &copies[good],
            &mut extra,
        )?;
        drop(volume);
        compose_plan(patches, extra)?;
        Ok(())
    }

    // Bootstrap has already compared the boot sectors and decoded primary/mirror
    // records. Their physical locations are independent of these stream mappings.
    pub(crate) fn canonical_streams(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        patches: &mut RepairPlan,
    ) -> io::Result<()> {
        for number in [system_record::MFT_MIRROR, system_record::BOOT] {
            let mut volume = PlannedImage::volume(source, patches, boot)?;
            let logical = checker::consistency::mft_image(&mut volume)?;
            let mft = MftRecord::from_decoded(&logical)?;
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            let data = record.local_attribute(ATTR_DATA, &[])?;
            let cluster = u64::from(boot.cluster_bytes);
            let bytes = if number == system_record::MFT_MIRROR {
                cluster.max(system_record::MIRRORED * u64::from(boot.record_bytes))
            } else {
                // The boot file reserves the complete boot-code area. Its size is
                // fixed by cluster geometry, so a missing or damaged descriptor
                // cannot supply the reconstruction length.
                BOOT_CODE_BYTES.div_ceil(cluster) * cluster
            };
            let lcn = if number == system_record::MFT_MIRROR { boot.mft_mirror_lcn } else { 0 };
            let count = bytes.div_ceil(cluster);
            let canonical = if let Some(data) = data.filter(|data| data.nonresident) {
                let sizes = if number == system_record::BOOT {
                    // A complete boot reservation can retain a shorter valid
                    // length. Reconstruct sizes only when rebuilding its mapping.
                    data.initialized_size()? <= data.data_size()? && data.data_size()? <= bytes
                } else {
                    data.data_size()? == bytes && data.initialized_size()? == bytes
                };
                let mapping = if number == system_record::BOOT {
                    let mut runs = ntfs_rs::runlist::DataRuns::new(data.data_runs()?, data.first_vcn()?);
                    data.first_vcn()? == 0
                        && data.last_vcn()? == count - 1
                        && runs.next().is_some_and(|run| {
                            run.is_ok_and(|run| run.vcn == 0 && run.lcn == Some(0) && run.len == count)
                        })
                        && runs.next().is_none()
                } else {
                    plan_nonresident_overwrite(data, boot, 0, bytes, |span| {
                        if span.physical_offset != lcn * cluster + span.source_offset {
                            return Err(ntfs_rs::Error::InvalidRunlist);
                        }
                        Ok(())
                    })
                    .is_ok()
                };
                data.flags()? == 0 && data.allocated_size()? == count * cluster && sizes && mapping
            } else {
                false
            };
            if canonical {
                continue;
            }
            // The canonical bytes must be readable in full before changing their
            // owner. Do not copy the corrupt descriptor's competing stream.
            let mut contents = vec![0; bytes as usize];
            volume.read_physical(lcn * cluster, &mut contents)?;
            if number == system_record::MFT_MIRROR {
                for (n, copy) in contents.chunks_exact(boot.record_bytes as usize).enumerate() {
                    let mut primary = vec![0; copy.len()];
                    volume.read_mft_record(&mft, n as u64, &mut primary)?;
                    let mut mirror = copy.to_vec();
                    MftRecord::parse(&mut primary, boot.bytes_per_sector)?;
                    MftRecord::parse(&mut mirror, boot.bytes_per_sector)?;
                    // Update sequence array values are physical write details.
                    for raw in [&mut primary, &mut mirror] {
                        let at = ntfs_rs::bytes::u16_at(raw, rf::USA_OFFSET)? as usize;
                        let n = ntfs_rs::bytes::u16_at(raw, rf::USA_COUNT_OFFSET)? as usize;
                        raw[at..at + FIXUP_WORD_BYTES * n].fill(0);
                    }
                    if primary != mirror {
                        return Err(reject("mirror reconstruction evidence changed"));
                    }
                }
            } else {
                let parsed = ntfs_rs::boot::BootSector::parse(&contents)?;
                if parsed.mft_lcn != boot.mft_lcn
                    || parsed.mft_mirror_lcn != boot.mft_mirror_lcn
                    || parsed.total_sectors != boot.total_sectors
                    || parsed.serial_number != boot.serial_number
                {
                    return Err(reject("boot reconstruction evidence changed"));
                }
            }
            let mut attribute = vec![0; boot.record_bytes as usize];
            let used = e::build_nonresident(
                ATTR_DATA,
                &[],
                &[Extent { vcn: 0, lcn: Some(lcn), len: count }],
                count * cluster,
                bytes,
                bytes,
                &mut attribute,
            )?;
            attribute.truncate(used);
            let mut space = RepairSpace::new(&mut volume, &mft)?;
            // Canonical locations are occupied even if a damaged descriptor no
            // longer claims them; extension/list allocation cannot reuse them.
            if lcn != 0 {
                space.claim_range(lcn, count)?;
            } else if count > 1 {
                space.claim_range(1, count - 1)?;
            }
            let mut extra = RepairPlan::new(patches.length)?;
            let result =
                family.store(&mut volume, &mft, vec![StreamChange::replace(attribute)?], &mut space, &mut extra);
            drop(volume);
            if !commit_store(result, extra, source, boot, patches)? {
                return canonical_streams(source, boot, patches);
            }
        }
        Ok(())
    }

    pub(crate) fn bitmap(source: &Path, boot: ntfs_rs::boot::BootSector, patches: &mut RepairPlan) -> io::Result<()> {
        let mut volume = PlannedImage::volume(source, patches, boot)?;
        let logical = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&logical)?;
        let family = RepairFamily::load(&mut volume, &mft, system_record::BITMAP)?;
        let cluster = u64::from(boot.cluster_bytes);
        let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
        let bytes = clusters.div_ceil(BITMAP_WORD_BITS) * BITMAP_WORD_BYTES;
        let count = bytes.div_ceil(cluster);
        let mut owned = repair_owned_ranges(&mut volume, &mft)?;
        let mut space = RepairSpace::from_ownership(&mut volume, &mft)?;
        let runs = space.fragments(&mut volume, count)?;
        let mut payload = checker::consistency::scratch_file()?;
        payload.set_len(count * cluster)?;
        owned.seek(SeekFrom::Start(0))?;
        // Start with all unowned clusters free, then preserve every declared
        // owner, including disputed claims, until the final complete audit.
        fn mark(file: &mut File, start: u64, end: u64) -> io::Result<()> {
            let mut at = start;
            while at < end {
                if at % BITMAP_BITS_PER_BYTE == 0 && end - at >= BITMAP_BITS_PER_BYTE {
                    let bytes = ((end - at) / BITMAP_BITS_PER_BYTE).min(REPAIR_CHUNK_BYTES) as usize;
                    file.seek(SeekFrom::Start(at / BITMAP_BITS_PER_BYTE))?;
                    file.write_all(&vec![u8::MAX; bytes])?;
                    at += bytes as u64 * BITMAP_BITS_PER_BYTE;
                    continue;
                }
                let byte = at / BITMAP_BITS_PER_BYTE;
                let next = ((byte + 1) * BITMAP_BITS_PER_BYTE).min(end);
                let mut value = [0];
                file.seek(SeekFrom::Start(byte))?;
                file.read_exact(&mut value)?;
                for bit in at..next {
                    value[0] |= 1 << (bit % BITMAP_BITS_PER_BYTE);
                }
                file.seek(SeekFrom::Start(byte))?;
                file.write_all(&value)?;
                at = next;
            }
            Ok(())
        }
        mark(&mut payload, 0, 1)?;
        for run in &runs {
            mark(&mut payload, run.lcn.unwrap(), run.lcn.unwrap() + run.len)?;
        }
        mark(&mut payload, clusters, bytes * BITMAP_BITS_PER_BYTE)?;
        while let Some(row) = checker::consistency::inventory_next(&mut owned)? {
            mark(&mut payload, row[0], row[1])?;
        }
        let mut extra = RepairPlan::new(patches.length)?;
        payload.seek(SeekFrom::Start(0))?;
        let mut offset = 0;
        while offset < count * cluster {
            let n = (count * cluster - offset).min(REPAIR_CHUNK_BYTES) as usize;
            let mut before = vec![0; n];
            let mut after = vec![0; n];
            let run = runs
                .iter()
                .find(|r| offset / cluster >= r.vcn && offset / cluster < r.vcn + r.len)
                .ok_or_else(|| reject("bitmap reconstruction mapping gap"))?;
            let n = n.min(((run.vcn + run.len) * cluster - offset) as usize);
            before.resize(n, 0);
            after.resize(n, 0);
            let physical = run.lcn.unwrap() * cluster + offset - run.vcn * cluster;
            volume.read_physical(physical, &mut before)?;
            payload.read_exact(&mut after)?;
            extra.push(Patch::new(physical, before, after))?;
            offset += n as u64;
        }
        let mut attribute = vec![0; NONRESIDENT_BUILD_OVERHEAD_BYTES + runs.len() * MAX_MAPPING_PAIR_BYTES];
        let n = e::build_nonresident(ATTR_DATA, &[], &runs, count * cluster, bytes, bytes, &mut attribute)?;
        attribute.truncate(n);
        let changes = relocation::mapping_descriptors(
            &attribute,
            runs.len(),
            |i| Ok(runs[i]),
            (boot.record_bytes as usize).saturating_sub(MFT_ATTRIBUTE_RESERVE_BYTES),
            relocation::DESCRIPTOR_CAPACITY,
        )?;
        let result = family.store(&mut volume, &mft, changes, &mut space, &mut extra);
        drop(volume);
        if !commit_store(result, extra, source, boot, patches)? {
            return bitmap(source, boot, patches);
        }
        Ok(())
    }
}
