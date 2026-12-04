//! Module: slate_ntfs_tools::recovery_io::models::completion_ops
//! Purpose: Manage repair journals, replay completion, index summaries, and run widths.
//! Created: 2026-10-02
//! Architecture: journal manages private recovery journals; completion drives
//!     replay and mount-flag finalization; summaries and widths repair indexes/runs.

use super::*;

pub mod journal {

    use std::fs::{self, File};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
    const PRIVATE_FORBIDDEN_MODE: u32 = 0o077;
    const SHARED_FORBIDDEN_MODE: u32 = 0o022;

    #[derive(Clone, Copy)]
    pub enum JournalKind {
        Repair,
        Replay,
    }

    impl JournalKind {
        fn directory(self) -> &'static str {
            match self {
                Self::Repair => "fsck",
                Self::Replay => "replay",
            }
        }
    }

    pub fn exists(path: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn protected_directory(path: &Path, private: bool) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path)?;
        let forbidden = if private { PRIVATE_FORBIDDEN_MODE } else { SHARED_FORBIDDEN_MODE };
        if !metadata.is_dir() || metadata.uid() != crate::linux::effective_uid() || metadata.mode() & forbidden != 0 {
            return Err(io::Error::other("unsafe recovery journal directory ownership or permissions"));
        }
        Ok(())
    }

    // Separate operation directories prevent automatic replay from selecting a
    // pending structural repair. The backend checks volume identity and preimages.
    fn directory(device: &Path, kind: JournalKind, create: bool) -> io::Result<PathBuf> {
        use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
        let metadata = fs::metadata(device)?;
        if !metadata.file_type().is_block_device() {
            return Err(io::Error::other("recovery requires an unmounted block/loop device"));
        }
        let directory = match std::env::var_os(crate::boot_repair::JOURNAL_ROOT_ENV) {
            Some(root) => PathBuf::from(root).join(kind.directory()),
            None => PathBuf::from(format!("/var/lib/slate-ntfs/{}/device-{:016x}", kind.directory(), metadata.rdev())),
        };
        if !directory.is_absolute() {
            return Err(io::Error::other("recovery journal storage must be absolute"));
        }
        // The nearest existing parent owns newly created directories. Higher
        // ancestors may lie on an NTFS root while the store is a separate mount.
        let existing = directory
            .ancestors()
            .find(|path| path.exists())
            .ok_or_else(|| io::Error::other("recovery storage has no existing parent"))?;
        if fs::metadata(existing)?.dev() == metadata.rdev() {
            return Err(io::Error::other("recovery journal must reside outside the target device"));
        }
        for path in directory.ancestors().collect::<Vec<_>>().into_iter().rev() {
            let private = path == directory;
            if exists(path)? {
                protected_directory(path, private)?;
            } else if create {
                fs::DirBuilder::new().mode(PRIVATE_DIRECTORY_MODE).create(path)?;
                protected_directory(path, private)?;
                if let Some(parent) = path.parent() {
                    File::open(parent)?.sync_all()?;
                }
            }
        }
        Ok(directory)
    }

    pub fn pending(device: &Path, kind: JournalKind) -> io::Result<Option<PathBuf>> {
        let directory = directory(device, kind, false)?;
        if !exists(&directory)? {
            return Ok(None);
        }
        let mut pending = None;
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "journal") && pending.replace(path).is_some() {
                return Err(io::Error::other("multiple pending recoveries; select one with --journal PATH"));
            }
        }
        Ok(pending)
    }

    pub fn new(device: &Path, kind: JournalKind) -> io::Result<PathBuf> {
        let directory = directory(device, kind, true)?;
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?;
        // Completed journals retain their names. New dirty events get fresh names;
        // interrupted work remains discoverable through its original journal.
        Ok(directory.join(format!("recovery-{}-{}.journal", elapsed.as_nanos(), std::process::id(),)))
    }

    /// Archive obsolete pending journals after a complete structural repair
    /// so retained preimages survive without blocking future mounts or replays.
    pub fn retire_pending(device: &Path, kind: JournalKind) -> io::Result<usize> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !fs::metadata(device)?.file_type().is_block_device() {
            return Ok(0);
        }
        let directory = directory(device, kind, false)?;
        if !exists(&directory)? {
            return Ok(0);
        }
        let parent = File::open(&directory)?;
        let mut retired = 0_usize;
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            if !path.extension().is_some_and(|extension| extension == "journal") {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file()
                || metadata.uid() != crate::linux::effective_uid()
                || metadata.mode() & PRIVATE_FORBIDDEN_MODE != 0
            {
                return Err(io::Error::other("unsafe recovery journal ownership or permissions"));
            }
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
            let mut archived = path.as_os_str().to_owned();
            archived.push(format!(".superseded-{nonce}-{retired}"));
            fs::hard_link(&path, Path::new(&archived))?;
            parent.sync_all()?;
            fs::remove_file(&path)?;
            parent.sync_all()?;
            retired += 1;
        }
        Ok(retired)
    }
}

pub(crate) mod completion {
    use super::*;
    use ntfs_rs::boot::BootSector;
    use ntfs_rs::mft::system_record;
    use ntfs_rs::resident_writer::{WriteIo, Writer};

    use ntfs_rs::volume_info::{SUPPORTED_NTFS_VERSION, VOLUME_FLAGS_OFFSET};
    const VOLUME_FLAGS_BYTES: u64 = std::mem::size_of::<u16>() as u64;
    // The historical guard refuses the field and the byte preceding a USA tail.
    const FLAGS_TAIL_GUARD_BYTES: usize = 3;
    const FLAG_TARGET_COUNT: usize = 2;
    const JOURNAL_FLAG_GUARDS: u64 = 2;

    // Core transactions write only to the disk-backed plan. The source remains
    // read-only until the complete result enters the external repair journal.
    struct PlannedWriter<'a> {
        image: Image,
        changes: &'a mut RepairPlan,
    }

    impl ReadAt for PlannedWriter<'_> {
        fn read_exact_at(&mut self, at: u64, out: &mut [u8]) -> ntfs_rs::Result<()> {
            PlannedImage { image: &mut self.image, patches: &*self.changes }.read_exact_at(at, out)
        }
    }

    impl WriteIo for PlannedWriter<'_> {
        fn write_at(&mut self, at: u64, data: &[u8]) -> ntfs_rs::Result<()> {
            let mut before = vec![0; data.len()];
            self.read_exact_at(at, &mut before)?;
            self.changes.compose(Patch::new(at, before, data.to_vec())).io()
        }

        fn protects_staged_metadata(&self) -> bool {
            true
        }

        fn flush(&mut self) -> ntfs_rs::Result<()> {
            crate::cancellation::checkpoint().io()
        }
    }

    // Only an otherwise valid recovered volume can enter orphan cleanup. Core
    // validates each zero-link marker and family; unmarked lost files remain
    // audit errors and cannot be discarded by journal completion.
    fn complete_orphans(source: &Path, changes: &mut RepairPlan, boot: BootSector) -> io::Result<()> {
        let flags = clean_flags(source, changes, boot)?;
        let audit = checker::consistency::audit_reader(
            PlannedImage { image: PlannedImage::open(source, changes)?, patches: flags.as_slice() },
            boot,
            |_, _, _| Ok(()),
            |_| Ok(()),
            checker::consistency::AuditOptions::default(),
            checker::consistency::INDEX_CACHE_BYTES,
        )?;
        if audit.passed() || !audit.complete {
            return Ok(());
        }
        let mut only_unreachable = true;
        audit.for_each_finding(|code, _, error, _| {
            if error && code != "unreachable-record" {
                only_unreachable = false;
            }
            Ok(())
        })?;
        if !only_unreachable {
            return Ok(());
        }
        for flag in flags {
            changes.compose(flag)?;
        }
        let mut image = PlannedWriter { image: Image::open(source)?, changes };
        let mut scratch = vec![0; ntfs_rs::resident_writer::METADATA_SCRATCH_BYTES];
        let mut writer = Writer::prepare(&mut image, boot, &mut scratch)?;
        writer.initialize(&mut image, &mut scratch)?;
        let freed = writer.reclaim_orphans(&mut image, &mut scratch)?;
        writer.finish(&mut image, &mut scratch)?;
        println!("reclaimed_deletion_orphans={freed}");
        Ok(())
    }

    // Locate both words through checked mappings and fixups. Preserve persistent settings.
    fn clean_flags(source: &Path, changes: &RepairPlan, boot: BootSector) -> io::Result<Vec<Patch>> {
        volume_flag_patches(source, changes, boot, ntfs_rs::volume_info::flags_after_check)
    }

    pub(crate) fn volume_flag_patches(
        source: &Path,
        changes: &RepairPlan,
        boot: BootSector,
        settle: fn(u16) -> u16,
    ) -> io::Result<Vec<Patch>> {
        let mut volume = Volume::new(PlannedImage::open(source, changes)?, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let mut raw = vec![0; boot.record_bytes as usize];
        volume.read_mft_record(&mft, system_record::VOLUME, &mut raw)?;
        let record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let info = ntfs_rs::volume_info::VolumeInfo::from_record(&record)?;
        if (info.major_version, info.minor_version) != SUPPORTED_NTFS_VERSION || info.has_unsupported_flags() {
            return Err(reject("journal completion requires NTFS 3.1 and supported persistent flags"));
        }
        let attr = record.stream(ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION, &[])?;
        let at = attr.record_offset() + attr.resident_value_offset()? + VOLUME_FLAGS_OFFSET;
        if at % usize::from(boot.bytes_per_sector) >= usize::from(boot.bytes_per_sector) - FLAGS_TAIL_GUARD_BYTES {
            return Err(reject("volume flags overlap a protected sector tail"));
        }
        let before = info.flags.to_le_bytes().to_vec();
        let after = settle(info.flags).to_le_bytes().to_vec();
        let mut flags = Vec::new();
        plan_nonresident_overwrite(
            mft.stream(ATTR_DATA, &[])?,
            boot,
            system_record::VOLUME * u64::from(boot.record_bytes) + at as u64,
            VOLUME_FLAGS_BYTES,
            |span| {
                if span.length != VOLUME_FLAGS_BYTES {
                    return Err(ntfs_rs::Error::Unsupported);
                }
                flags.push(Patch::new(span.physical_offset, before.clone(), after.clone()));
                Ok(())
            },
        )?;
        let mirror =
            boot.mft_mirror_lcn * u64::from(boot.cluster_bytes) + system_record::VOLUME * u64::from(boot.record_bytes);
        volume.read_physical(mirror, &mut raw)?;
        let mirror_record = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        let mirror_info = ntfs_rs::volume_info::VolumeInfo::from_record(&mirror_record)?;
        let mirror_attr = mirror_record.stream(ntfs_rs::volume_info::ATTR_VOLUME_INFORMATION, &[])?;
        let mirror_at = mirror_attr.record_offset() + mirror_attr.resident_value_offset()? + VOLUME_FLAGS_OFFSET;
        if mirror_at != at
            || (mirror_info.major_version, mirror_info.minor_version) != SUPPORTED_NTFS_VERSION
            || settle(mirror_info.flags) != settle(info.flags)
        {
            return Err(reject("recovered primary and mirror volume settings disagree"));
        }
        flags.push(Patch::new(mirror + at as u64, mirror_info.flags.to_le_bytes().to_vec(), after));
        if flags.len() != FLAG_TARGET_COUNT {
            return Err(reject("unsupported volume flag mapping"));
        }
        Ok(flags)
    }

    fn candidate(source: &Path, changes: &RepairPlan, flags: &[Patch], boot: BootSector) -> io::Result<()> {
        let audit = checker::consistency::audit_reader(
            PlannedImage { image: PlannedImage::open(source, changes)?, patches: flags },
            boot,
            |_, _, _| Ok(()),
            |_| Ok(()),
            checker::consistency::AuditOptions::default(),
            checker::consistency::INDEX_CACHE_BYTES,
        )?;
        if !audit.passed() {
            audit.write_report(&mut io::stderr().lock())?;
            return Err(reject(&format!(
                "journal-only recovery candidate failed complete audit: errors={}, complete={}; structural repair is required separately",
                audit.errors, audit.complete,
            )));
        }
        // Use the mount adapter's workspace: a root with an attribute list
        // needs room to assemble its index during the final admission check.
        let mut scratch = vec![0; ntfs_rs::resident_writer::METADATA_SCRATCH_BYTES];
        let mut image = PlannedImage { image: PlannedImage::open(source, changes)?, patches: flags };
        let mut reason = None;
        Writer::prepare_with_diagnostics(&mut image, boot, &mut scratch, |message| reason = Some(message)).map_err(
            |error| {
                reject(&format!(
                    "journal-only recovery candidate fails writable admission: {} ({error})",
                    reason.unwrap_or("metadata, journal or mirror validation failed")
                ))
            },
        )?;
        Ok(())
    }

    /// Journal completion variant; each carries the volume serial it is bound to.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum CompletionMode {
        Replay(Option<u64>),
        Summaries(Option<u64>),
        Widths(WidthRepairTarget),
        WidthsAndAliases(WidthRepairTarget),
    }

    impl CompletionMode {
        pub(crate) fn expected_serial(self) -> Option<u64> {
            match self {
                Self::Replay(serial) | Self::Summaries(serial) => serial,
                Self::Widths(target) | Self::WidthsAndAliases(target) => target.expected_serial,
            }
        }

        pub(crate) fn width_target(self) -> Option<WidthRepairTarget> {
            match self {
                Self::Widths(target) | Self::WidthsAndAliases(target) => Some(target),
                Self::Replay(_) | Self::Summaries(_) => None,
            }
        }
    }

    pub(crate) fn completion_plan(source: &Path, mode: CompletionMode) -> io::Result<RepairPlan> {
        let probe = checker::probe(source)?;
        if (probe.info.major_version, probe.info.minor_version) != SUPPORTED_NTFS_VERSION
            || probe.info.has_unsupported_flags()
        {
            return Err(reject("journal completion requires NTFS 3.1 and supported persistent flags"));
        }
        let length = image_length(&crate::linux::open_image(source)?)?;
        let mut changes = RepairPlan::new(length)?;
        let recovery = checker::inspect_recovery(PlannedImage::open(source, &changes)?, probe.boot)
            .map_err(crate::recovery_io::stage("reading the restart area"))?;
        // An uninitialized log has no history to replay. Its metadata must still
        // pass the complete audit and the writer's fresh admission checks below.
        let replay = if recovery.log == ntfs_rs::logfile::LogState::Uninitialized { None } else { Some(plan(source)?) };
        // An external journal protects the entire operation while the volume stays
        // dirty. Merge sequential changes to the same target into its final image;
        // any unsupported overlapping target geometry fails before journal creation.
        if let Some(replay) = replay {
            for patch in replay.preparation.iter().chain(replay.patches.iter()).chain(replay.publication.iter()) {
                changes.push(patch?)?;
            }
        }
        if let Some(target) = mode.width_target() {
            let corrected = widths::append_width_repair(source, &mut changes, probe.boot, target)?;
            println!("mapping_width_corrections={corrected}");
        }
        let flags =
            clean_flags(source, &changes, probe.boot).map_err(crate::recovery_io::stage("restoring volume flags"))?;
        if matches!(mode, CompletionMode::Summaries(_)) {
            // This opt-in mode accepts only derived summary findings after a complete
            // structural audit. Recheck the entire corrected candidate before any
            // external journal is created or any source write becomes possible.
            let audit = checker::consistency::audit_reader(
                PlannedImage { image: PlannedImage::open(source, &changes)?, patches: flags.as_slice() },
                probe.boot,
                |_, _, _| Ok(()),
                |_| Ok(()),
                checker::consistency::AuditOptions::default(),
                checker::consistency::INDEX_CACHE_BYTES,
            )?;
            let corrected = summaries::plan_summaries(source, probe.boot, &mut changes, &audit)?;
            println!("index_summary_corrections={corrected}");
        }
        if let CompletionMode::WidthsAndAliases(target) = mode {
            let audit = checker::consistency::audit_reader(
                PlannedImage { image: PlannedImage::open(source, &changes)?, patches: flags.as_slice() },
                probe.boot,
                |_, _, _| Ok(()),
                |_| Ok(()),
                checker::consistency::AuditOptions::default(),
                checker::consistency::INDEX_CACHE_BYTES,
            )?;
            let corrected = widths::append_alias_repairs(source, &mut changes, probe.boot, target, &audit)?;
            println!("alias_namespace_corrections={corrected}");
        }
        complete_orphans(source, &mut changes, probe.boot)
            .map_err(crate::recovery_io::stage("finishing interrupted deletions"))?;
        let flags = clean_flags(source, &changes, probe.boot)?;
        candidate(source, &changes, &flags, probe.boot)
            .map_err(crate::recovery_io::stage("checking the recovered volume"))?;
        Ok(changes)
    }

    /// Read-only candidate validation. Block devices must be unmounted so an
    /// exclusive claim makes the source stable; regular images must be quiescent.
    pub fn validate_replay(source: &Path, mode: CompletionMode) -> io::Result<()> {
        use std::os::{
            fd::AsRawFd,
            unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        };
        let file = crate::linux::open_image(source)?;
        let original = file.metadata()?;
        let file = if original.file_type().is_block_device() {
            // Device aliases are resolved before the no-follow exclusive claim.
            // The already-open target binds that claim to the observed device.
            let resolved = std::fs::canonicalize(source)?;
            let claimed = OpenOptions::new().read(true).custom_flags(libc::O_EXCL | libc::O_NOFOLLOW).open(resolved)?;
            let metadata = claimed.metadata()?;
            if !metadata.file_type().is_block_device()
                || (metadata.dev(), metadata.ino(), metadata.rdev())
                    != (original.dev(), original.ino(), original.rdev())
            {
                return Err(reject("validation device changed before its exclusive claim"));
            }
            claimed
        } else {
            file
        };
        let stable = std::path::PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        if let Some(expected) = mode.expected_serial() {
            let mut reader = Image(file.try_clone()?);
            let mut boot = [0; NTFS_SECTOR_BYTES];
            reader.read_exact_at(0, &mut boot)?;
            if BootSector::parse(&boot)?.serial_number != expected {
                return Err(reject("claimed source volume serial differs from the authorized target"));
            }
        }
        let before = file.metadata()?;
        let changes = completion_plan(&stable, mode)?;
        let after = file.metadata()?;
        if before.is_file() && (before.len() != after.len() || before.modified()? != after.modified()?) {
            return Err(reject("image changed during completion validation"));
        }
        println!("replay_completion_supported=1 metadata_and_journal_targets={} complete_audit=passed candidate_write_admission=accepted source_unchanged=1", changes.len());
        Ok(())
    }

    /// Apply checked journal recovery under the same exclusive claim and durable
    /// external preimage protocol as repair. Each mode has a distinct journal identity.
    pub fn replay_in_place(
        source: &Path,
        journal: &Path,
        resume: bool,
        mode: CompletionMode,
        progress: &mut dyn FnMut(RepairProgress),
    ) -> io::Result<()> {
        repair_in_place_queued(source, journal, resume, None, InPlaceOperation::Replay(mode), progress)
    }

    pub(crate) fn validate_journal_candidate(
        source: &Path,
        reader: &mut (impl Read + Seek),
        header_bytes: usize,
        count: u64,
        length: u64,
        guards: &[Patch],
        finalizers: &[Patch],
    ) -> io::Result<()> {
        let mut changes = RepairPlan::new(length)?;
        reader.seek(SeekFrom::Start(header_bytes as u64))?;
        for index in 0..count {
            let patch = read_repair_patch(reader, length)?;
            if index >= JOURNAL_FLAG_GUARDS && index < count - JOURNAL_FLAG_GUARDS {
                // Resume can observe preimages, postimages or interrupted mixtures.
                // Authentication happened before this call; the overlay reconstructs
                // only the logged final result without changing the target.
                changes.push(patch)?;
            }
        }
        let mut boot = [0; NTFS_SECTOR_BYTES];
        PlannedImage::open(source, &changes)?.read_exact_at(0, &mut boot)?;
        let boot = BootSector::parse(&boot)?;
        let flags = clean_flags(source, &changes, boot)?;
        if flags.iter().zip(finalizers).zip(guards).any(|((expected, finalizer), guard)| {
            expected.physical != finalizer.physical
                || expected.physical != guard.physical
                || expected.after != finalizer.after
                || expected.after
                    != ntfs_rs::volume_info::flags_after_check(u16::from_le_bytes(guard.before[..].try_into().unwrap()))
                        .to_le_bytes()
        }) {
            return Err(reject("replay journal flag targets or persistent settings disagree"));
        }
        candidate(source, &changes, &flags, boot)
    }

    pub(crate) fn validate_completed_targets(source: &Path, length: u64, finalizers: &[Patch]) -> io::Result<()> {
        let empty = RepairPlan::new(length)?;
        let boot = checker::probe(source)?.boot;
        let recovery = checker::inspect_recovery(PlannedImage::open(source, &empty)?, boot)?;
        if recovery.log != ntfs_rs::logfile::LogState::Uninitialized {
            let replay = plan(source)?;
            if !replay.preparation.is_empty() || !replay.patches.is_empty() || !replay.publication.is_empty() {
                return Err(reject("journal checkpoint has not converged; dirty flags retained"));
            }
        }
        let flags = clean_flags(source, &empty, boot)?;
        if flags
            .iter()
            .zip(finalizers)
            .any(|(expected, finalizer)| expected.physical != finalizer.physical || expected.after != finalizer.after)
        {
            return Err(reject("post-replay volume identity changed; dirty flags retained"));
        }
        candidate(source, &empty, &flags, boot)
    }

    #[cfg(test)]
    mod tests {
        include!("../tests/recovery/completion_tests.rs");
    }
}

pub(crate) mod summaries {
    use super::*;
    use checker::consistency::{inventory_find, inventory_next, DiskInventory};
    use ntfs_rs::index::{IndexBlock, IndexEntry, IndexRoot};
    use ntfs_rs::mft::system_record;
    use ntfs_rs::{filename_metadata as filename, mft::record_layout};

    use ntfs_rs::index_tree::I30;

    const SUMMARY_NAMESPACE_OFFSET: usize = filename::NAMESPACE_OFFSET - filename::DUPLICATED_INFORMATION_OFFSET;
    const INDEX_SUMMARY_OFFSET: usize = semantic::VIEW_HEADER_BYTES + filename::DUPLICATED_INFORMATION_OFFSET;
    const DIRECTORY_BITMAP_READ_BYTES: usize = 512;

    struct Edit {
        offset: usize,
        before: Vec<u8>,
        after: Vec<u8>,
    }

    // Derive ordinary summaries from the complete authoritative family. Reserved
    // records retain their special cached-information convention. Revalidate each
    // filename identity independently even though the complete audit passed it.
    fn entry_edit<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        parent: u64,
        entry: IndexEntry<'_>,
        offset: usize,
        targets: &mut File,
    ) -> io::Result<Option<Edit>> {
        let number = ntfs_rs::mft::reference_number(entry.file_reference);
        if inventory_find(targets, number)?.is_none() {
            return Ok(None);
        }
        let family = RepairFamily::load(volume, mft, number)?;
        if family.reference != entry.file_reference {
            return Err(reject("summary target sequence changed"));
        }
        let record = MftRecord::from_decoded(&family.logical)?;
        let mut filename = None;
        for item in record.attributes() {
            let attribute = item?;
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                continue;
            }
            let value = attribute.resident_value()?;
            if value.len() < filename::HEADER_BYTES {
                return Err(reject("summary filename is truncated"));
            }
            if u64_at(value, filename::PARENT_REFERENCE_OFFSET)? == parent
                && value[filename::NAMESPACE_OFFSET] == entry.name.namespace
                && value[filename::HEADER_BYTES..] == *entry.name.utf16le
            {
                if filename.replace(value).is_some() {
                    return Err(reject("summary filename identity is ambiguous"));
                }
            }
        }
        let filename = filename.ok_or_else(|| reject("summary filename identity changed"))?;
        let expected = if number < system_record::RESERVED {
            filename[filename::DUPLICATED_INFORMATION_OFFSET..filename::NAME_LENGTH_OFFSET].try_into().unwrap()
        } else {
            ntfs_rs::filename_metadata::duplicated_information(volume, &record)?
        };
        let before: [u8; filename::DUPLICATED_INFORMATION_BYTES] = entry.file_name_value
            [filename::DUPLICATED_INFORMATION_OFFSET..filename::NAME_LENGTH_OFFSET]
            .try_into()
            .unwrap();
        let after = cached_name_fields(&expected);
        if before.starts_with(after) {
            return Ok(None);
        }
        Ok(Some(Edit { offset, before: before[..after.len()].to_vec(), after: after.to_vec() }))
    }

    fn apply(bytes: &mut [u8], edits: &[Edit]) -> io::Result<()> {
        for edit in edits {
            let value = bytes
                .get_mut(edit.offset..edit.offset + edit.before.len())
                .ok_or_else(|| reject("summary field lies outside its validated node"))?;
            if value != edit.before {
                return Err(reject("summary node preimage changed during planning"));
            }
            value.copy_from_slice(&edit.after);
        }
        Ok(())
    }

    pub(crate) fn plan_summaries(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        changes: &mut RepairPlan,
        audit: &checker::consistency::Audit,
    ) -> io::Result<u64> {
        if !audit.passed() {
            return Err(reject("summary repair requires a complete audit without structural errors"));
        }
        refresh_index_summaries(source, boot, changes, audit)
    }

    /// Call after admitting the structural findings. Only validated directory
    /// entries with stale duplicate information contribute a target and parent.
    pub(crate) fn refresh_index_summaries(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        changes: &mut RepairPlan,
        audit: &checker::consistency::Audit,
    ) -> io::Result<u64> {
        let mut targets = DiskInventory::new();
        let mut parents = DiskInventory::new();
        let mut summaries = 0;
        audit.for_each_finding(|code, record, _, detail| {
            if code != checker::consistency::STALE_DIRECTORY_ENTRY {
                return Ok(());
            }
            let number = record.ok_or_else(|| reject("summary finding has no target"))?;
            let parent = detail
                .strip_prefix("parent ")
                .and_then(|text| text.split_whitespace().next())
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or_else(|| reject("summary finding has no validated parent"))?;
            targets.push([number, 0, 0, 0])?;
            parents.push([parent, 0, 0, 0])?;
            summaries += 1;
            Ok(())
        })?;
        if summaries == 0 {
            return Ok(0);
        }
        let targets = targets.finish()?;
        let parents = parents.finish()?;
        plan_index_values(source, boot, changes, targets, parents, Some(summaries), None)
    }

    // Shared checked-node publication keeps namespace and summary corrections on
    // the same physical preimage, fixup and allocated-block validation path.
    pub(crate) fn plan_alias_indexes(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        changes: &mut RepairPlan,
        targets: File,
        parent: u64,
        count: u64,
    ) -> io::Result<u64> {
        let mut parents = DiskInventory::new();
        parents.push([ntfs_rs::mft::reference_number(parent), 0, 0, 0])?;
        if usize::from(boot.bytes_per_sector) != NTFS_SECTOR_BYTES {
            return Err(reject("index field publication requires 512-byte sector geometry"));
        }
        plan_index_values(source, boot, changes, targets, parents.finish()?, Some(count), Some(parent))
    }

    fn alias_entry_edit<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        parent: u64,
        entry: IndexEntry<'_>,
        offset: usize,
        targets: &mut File,
    ) -> io::Result<Option<Edit>> {
        let number = ntfs_rs::mft::reference_number(entry.file_reference);
        if inventory_find(targets, number)?.is_none() {
            return Ok(None);
        }
        let family = RepairFamily::load(volume, mft, number)?;
        if family.reference != entry.file_reference {
            return Err(reject("alias index target sequence changed"));
        }
        let record = MftRecord::from_decoded(&family.logical)?;
        let value = widths::alias_filename(&record, number, parent)?;
        if u64_at(entry.file_name_value, filename::PARENT_REFERENCE_OFFSET)? != parent
            || entry.name.namespace != filename::WIN32
            || entry.name.utf16le != &value[filename::HEADER_BYTES..]
        {
            return Err(reject("alias index key does not match its exact stored filename"));
        }
        Ok(Some(Edit {
            offset: offset + SUMMARY_NAMESPACE_OFFSET,
            before: vec![filename::WIN32],
            after: vec![filename::POSIX],
        }))
    }

    /// Refresh only the directory keys of streams whose default data was truncated.
    /// Read parent references after namespace repair so recovered hard links are included.
    pub(crate) fn refresh_truncated_streams(
        source: &Path,
        boot: BootSector,
        changes: &mut RepairPlan,
        mut targets: File,
    ) -> io::Result<()> {
        if targets.metadata()?.len() == 0 {
            return Ok(());
        }
        let mut volume = PlannedImage::volume(source, changes, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let mut parents = DiskInventory::new();
        while let Some([number, reference, _, _]) = inventory_next(&mut targets)? {
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            if family.reference != reference {
                return Err(reject("truncated stream owner changed"));
            }
            for item in MftRecord::from_decoded(&family.logical)?.attributes() {
                let attr = item?;
                if attr.kind == ntfs_rs::mft::ATTR_FILE_NAME {
                    let name = filename::FileNameValue::parse(attr.resident_value()?)?;
                    parents.push([ntfs_rs::mft::reference_number(name.parent_reference), 0, 0, 0])?;
                }
            }
        }
        drop(volume);
        plan_index_values(source, boot, changes, targets, parents.finish()?, None, None)?;
        Ok(())
    }

    fn select_entry_edit<R: ReadAt>(
        volume: &mut Volume<R>,
        mft: &MftRecord<'_>,
        parent: u64,
        entry: IndexEntry<'_>,
        summary_offset: usize,
        targets: &mut File,
        alias_mode: bool,
    ) -> io::Result<Option<Edit>> {
        if alias_mode {
            alias_entry_edit(volume, mft, parent, entry, summary_offset, targets)
        } else {
            entry_edit(volume, mft, parent, entry, summary_offset, targets)
        }
    }

    fn plan_index_values(
        source: &Path,
        boot: ntfs_rs::boot::BootSector,
        changes: &mut RepairPlan,
        mut targets: File,
        parents: File,
        expected_count: Option<u64>,
        alias_parent: Option<u64>,
    ) -> io::Result<u64> {
        let mut parents = std::io::BufReader::new(parents);
        let mut extra = RepairPlan::new(changes.length)?;
        let mut volume = PlannedImage::volume(source, changes, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let mut previous = None;
        let mut repaired = 0_u64;
        while let Some([number, _, _, _]) = inventory_next(&mut parents)? {
            if previous == Some(number) {
                continue;
            }
            previous = Some(number);
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            if record.flags()? & record_layout::DIRECTORY == 0 {
                return Err(reject("summary parent is no longer a directory"));
            }
            if alias_parent.is_some_and(|parent| parent != family.reference) {
                return Err(reject("alias parent generation changed"));
            }
            let root_attribute = record
                .local_attribute(ntfs_rs::mft::ATTR_INDEX_ROOT, I30)?
                .ok_or_else(|| reject("summary parent has no root"))?;
            let root = IndexRoot::parse(root_attribute.resident_value()?)?;
            let unit = root.vcn_unit_bytes(boot.cluster_bytes)?;
            let mut edits = Vec::new();
            let mut cursor = root.first_entry_offset();
            loop {
                let slot = root.slot_at(cursor)?;
                let Some(entry) = slot.entry else { break };
                if let Some(edit) = select_entry_edit(
                    &mut volume,
                    &mft,
                    family.reference,
                    entry,
                    cursor + INDEX_SUMMARY_OFFSET,
                    &mut targets,
                    alias_parent.is_some(),
                )? {
                    edits.push(edit);
                }
                cursor = slot.next_offset;
            }
            repaired += edits.len() as u64;
            if let Some(allocation) = record.local_attribute(ntfs_rs::mft::ATTR_INDEX_ALLOCATION, I30)? {
                let bitmap = record
                    .local_attribute(ATTR_BITMAP, I30)?
                    .ok_or_else(|| reject("summary allocation has no bitmap"))?;
                let blocks = allocation.data_size()? / u64::from(boot.index_block_bytes);
                let mut bitmap_bytes = [0; DIRECTORY_BITMAP_READ_BYTES];
                let mut before = vec![0; boot.index_block_bytes as usize];
                for start in (0..blocks.div_ceil(BITMAP_BITS_PER_BYTE)).step_by(bitmap_bytes.len()) {
                    let length =
                        (blocks.div_ceil(BITMAP_BITS_PER_BYTE) - start).min(bitmap_bytes.len() as u64) as usize;
                    volume.read_attribute(bitmap, start, &mut bitmap_bytes[..length])?;
                    for (byte, bits) in bitmap_bytes[..length].iter().enumerate() {
                        for bit in 0..BITMAP_BITS_PER_BYTE {
                            if bits & (1 << bit) == 0 {
                                continue;
                            }
                            let block_number = (start + byte as u64) * BITMAP_BITS_PER_BYTE + bit;
                            if block_number >= blocks {
                                return Err(reject("summary bitmap padding is allocated"));
                            }
                            let offset = block_number * u64::from(boot.index_block_bytes);
                            volume.read_nonresident(allocation, offset, &mut before)?;
                            let mut after = before.clone();
                            let block = IndexBlock::parse(&mut after, boot.bytes_per_sector, offset / unit)?;
                            let mut block_edits = Vec::new();
                            let mut cursor = block.first_entry_offset();
                            loop {
                                let slot = block.slot_at(cursor)?;
                                let Some(entry) = slot.entry else { break };
                                if let Some(edit) = select_entry_edit(
                                    &mut volume,
                                    &mft,
                                    family.reference,
                                    entry,
                                    cursor + INDEX_SUMMARY_OFFSET,
                                    &mut targets,
                                    alias_parent.is_some(),
                                )? {
                                    block_edits.push(edit);
                                }
                                cursor = slot.next_offset;
                            }
                            if block_edits.is_empty() {
                                continue;
                            }
                            repaired += block_edits.len() as u64;
                            apply(&mut after, &block_edits)?;
                            ntfs_rs::mft::protect_fixups(&mut after)?;
                            stage_change(allocation, boot, offset, before.len() as u64, &before, &after, &mut extra)?;
                        }
                    }
                }
            }
            if !edits.is_empty() {
                family.patch_resident_values(
                    &mut volume,
                    &mft,
                    ntfs_rs::mft::ATTR_INDEX_ROOT,
                    I30,
                    &mut |bytes| apply(bytes, &edits),
                    &mut extra,
                )?;
            }
        }
        if expected_count.is_some_and(|expected| repaired != expected) {
            return Err(reject("index field correction count differs from the complete audit"));
        }
        drop(volume);
        compose_plan(changes, extra)?;
        Ok(repaired)
    }

    #[cfg(test)]
    mod tests {
        include!("../tests/recovery/summaries_tests.rs");
    }
}

pub(crate) mod widths {
    use super::*;
    use ntfs_rs::boot::BootSector;
    use ntfs_rs::bytes::u16_at;
    use ntfs_rs::runlist::{DataRuns, Extent, MappingPairError, MappingPairHeader};
    use ntfs_rs::{
        filename_metadata as filename,
        mft::{attribute_layout, record_layout},
    };

    const SHA256_BYTES: usize = 32;
    const RESIDENT_INDEXED: u8 = 1;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct WidthRepairTarget {
        pub record: u64,
        pub raw_sha256: [u8; SHA256_BYTES],
        pub expected_serial: Option<u64>,
    }

    fn mapping_pair_error(error: MappingPairError) -> io::Error {
        reject(match error {
            MappingPairError::MissingHeader => "missing mapping terminator",
            MappingPairError::InvalidWidths => "width correction requires dense physical mappings",
            MappingPairError::OffsetOverflow => "mapping width overflow",
            MappingPairError::Truncated => "truncated mapping pair",
        })
    }

    // Only the compact positive length defect is admitted. Signed physical deltas
    // remain signed, and the original size fields must independently prove coverage.
    fn compact_runs(bytes: &[u8], boot: BootSector) -> io::Result<(Vec<Extent>, u64)> {
        let mut runs = Vec::new();
        let mut cursor = 0;
        let mut vcn = 0_u64;
        let mut previous = 0_i64;
        let mut corrected = 0;
        loop {
            let Some(header) = MappingPairHeader::read(bytes, cursor).map_err(mapping_pair_error)? else {
                if bytes[cursor..].iter().any(|&byte| byte != 0) {
                    return Err(reject("nonzero mapping padding"));
                }
                break;
            };
            // Dense admission precedes body reads, retaining the original refusal
            // for a sparse header even when that header has no payload bytes.
            if header.delta_width() == 0 {
                return Err(reject("width correction requires dense physical mappings"));
            }
            let pair = header.decode(bytes).map_err(mapping_pair_error)?;
            let length = pair.length;
            if length == 0 || length > i64::MAX as u64 {
                return Err(reject("mapping length is not positive and representable"));
            }
            if pair.negative_length {
                // A set top bit proves this positive unsigned value already uses
                // its minimal width; the signed-positive limit was checked above.
                corrected += 1;
            }
            previous = previous
                .checked_add(pair.delta.unwrap())
                .filter(|&lcn| lcn >= 0)
                .ok_or_else(|| reject("mapping physical delta overflow"))?;
            let lcn = previous as u64;
            let physical_end = lcn
                .checked_add(length)
                .filter(|&end| end <= boot.total_sectors / u64::from(boot.sectors_per_cluster))
                .ok_or_else(|| reject("mapping exceeds volume"))?;
            if runs.iter().any(|run: &Extent| {
                let start = run.lcn.unwrap();
                start < physical_end && lcn < start + run.len
            }) {
                return Err(reject("mapping contains overlapping physical extents"));
            }
            runs.push(Extent { vcn, len: length, lcn: Some(lcn) });
            vcn = vcn.checked_add(length).ok_or_else(|| reject("mapping VCN overflow"))?;
            cursor = pair.next_offset;
        }
        if corrected == 0 || runs.is_empty() {
            return Err(reject("pinned record has no compact mapping length defect"));
        }
        Ok((runs, corrected))
    }

    fn canonical_record(protected: &[u8], boot: BootSector, target: WidthRepairTarget) -> io::Result<(Vec<u8>, u64)> {
        if target.record < ntfs_rs::mft_growth::FIRST_USER_RECORD
            || ntfs_rs::sha256::digest(protected) != target.raw_sha256
        {
            return Err(reject("mapping target record or protected preimage digest mismatch"));
        }
        let mut decoded = protected.to_vec();
        MftRecord::parse(&mut decoded, boot.bytes_per_sector)?;
        let record = MftRecord::from_decoded(&decoded)?;
        if record.physical_record_number()? != Some(target.record)
            || record.sequence_number()? == 0
            || record.flags()? != record_layout::IN_USE
            || record.base_file_reference()? != 0
        {
            return Err(reject("mapping target is not an identified allocated plain base record"));
        }
        let mut data = None;
        for entry in record.attributes() {
            let attribute = entry?;
            if attribute.kind == ATTR_ATTRIBUTE_LIST {
                return Err(reject("mapping width correction does not admit split families"));
            }
            if attribute.kind == ATTR_DATA {
                if data.is_some() || !attribute.name_utf16le()?.is_empty() {
                    return Err(reject("mapping width correction requires one unnamed DATA stream"));
                }
                data = Some(attribute);
            }
        }
        let data = data.ok_or_else(|| reject("mapping target has no DATA stream"))?;
        let at = data.record_offset();
        if !data.nonresident
            || data.flags()? != 0
            || data.first_vcn()? != 0
            || u16_at(&decoded, at + attribute_layout::COMPRESSION_UNIT_OFFSET)? != 0
        {
            return Err(reject("mapping target DATA is not plain dense nonresident storage"));
        }
        let (runs, corrected) = compact_runs(data.data_runs()?, boot)?;
        let clusters = runs
            .last()
            .unwrap()
            .vcn
            .checked_add(runs.last().unwrap().len)
            .ok_or_else(|| reject("mapping size overflow"))?;
        let allocated =
            clusters.checked_mul(u64::from(boot.cluster_bytes)).ok_or_else(|| reject("mapping allocation overflow"))?;
        let sizes = (data.allocated_size()?, data.data_size()?, data.initialized_size()?);
        if data.last_vcn()?.checked_add(1) != Some(clusters)
            || sizes.0 != allocated
            || sizes.2 > sizes.1
            || sizes.1 > sizes.0
            || sizes.1.div_ceil(u64::from(boot.cluster_bytes)) != clusters
        {
            return Err(reject("mapping coverage disagrees with original DATA sizes"));
        }
        ntfs_rs::record_edit::set_runs(&mut decoded, at, &runs)?;
        ntfs_rs::record_edit::validate(&decoded)?;
        let check = MftRecord::from_decoded(&decoded)?;
        let check_data = check.stream(ATTR_DATA, &[])?;
        let encoded = DataRuns::new(check_data.data_runs()?, 0).collect::<ntfs_rs::Result<Vec<_>>>()?;
        if encoded != runs
            || (check_data.allocated_size()?, check_data.data_size()?, check_data.initialized_size()?) != sizes
        {
            return Err(reject("canonical mapping changed extents or DATA sizes"));
        }
        protect_mft_record(&mut decoded, boot.bytes_per_sector)?;
        Ok((decoded, corrected))
    }

    fn record_spans(data: Attribute<'_>, boot: BootSector, number: u64) -> io::Result<Vec<(u64, usize, usize)>> {
        let offset =
            number.checked_mul(u64::from(boot.record_bytes)).ok_or_else(|| reject("record offset overflow"))?;
        Ok(overwrite_spans(data, boot, offset, u64::from(boot.record_bytes))?
            .into_iter()
            .map(|span| (span.physical_offset, span.source_offset as usize, span.length as usize))
            .collect())
    }

    // Bind both the original physical record and its replay-projected location.
    // Pending replay may not silently supply a different record for this authority.
    pub(crate) fn append_width_repair(
        source: &Path,
        changes: &mut RepairPlan,
        boot: BootSector,
        target: WidthRepairTarget,
    ) -> io::Result<u64> {
        if target.expected_serial.is_some_and(|serial| serial != boot.serial_number) {
            return Err(reject("mapping target volume serial mismatch"));
        }
        let mut original = Volume::new(Image(crate::linux::open_image(source)?), boot)?;
        let zero = checker::consistency::mft_image(&mut original)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let table = mft.stream(ATTR_DATA, &[])?;
        let offset = target
            .record
            .checked_mul(u64::from(boot.record_bytes))
            .and_then(|offset| offset.checked_add(u64::from(boot.record_bytes)))
            .ok_or_else(|| reject("mapping target offset overflow"))?;
        if target.record < ntfs_rs::mft_growth::FIRST_USER_RECORD || offset > table.initialized_size()? {
            return Err(reject("mapping target is outside initialized MFT"));
        }
        let bitmap = mft.stream(ATTR_BITMAP, &[])?;
        let byte = bitmap_byte(
            &mut original,
            bitmap,
            target.record / BITMAP_BITS_PER_BYTE,
            bitmap.data_size()?,
            &mut (u64::MAX, [0; BITMAP_CACHE_BYTES]),
        )?;
        if byte & (1 << (target.record % BITMAP_BITS_PER_BYTE)) == 0 {
            return Err(reject("mapping target allocation bit is not set"));
        }
        let mut before = vec![0; boot.record_bytes as usize];
        original.read_mft_record(&mft, target.record, &mut before)?;
        let spans = record_spans(table, boot, target.record)?;
        let mut projected = PlannedImage::volume(source, changes, boot)?;
        let projected_zero = checker::consistency::mft_image(&mut projected)?;
        let projected_mft = MftRecord::from_decoded(&projected_zero)?;
        let projected_bitmap = projected_mft.stream(ATTR_BITMAP, &[])?;
        let projected_byte = bitmap_byte(
            &mut projected,
            projected_bitmap,
            target.record / BITMAP_BITS_PER_BYTE,
            projected_bitmap.data_size()?,
            &mut (u64::MAX, [0; BITMAP_CACHE_BYTES]),
        )?;
        if projected_byte & (1 << (target.record % BITMAP_BITS_PER_BYTE)) == 0 {
            return Err(reject("pending replay clears the pinned record allocation bit"));
        }
        let mut projected_raw = vec![0; before.len()];
        projected.read_mft_record(&projected_mft, target.record, &mut projected_raw)?;
        if projected_raw != before || record_spans(projected_mft.stream(ATTR_DATA, &[])?, boot, target.record)? != spans
        {
            return Err(reject("pending replay changes the pinned record or physical location"));
        }
        drop(projected);
        let (after, corrected) = canonical_record(&before, boot, target)?;
        for (physical, start, length) in spans {
            changes.compose(Patch::new(
                physical,
                before[start..start + length].to_vec(),
                after[start..start + length].to_vec(),
            ))?;
        }
        Ok(corrected)
    }

    // Only a complete, single ordinary base claim is admitted. Alias corrections
    // preserve its full parent reference, spelling, flags and cached information.
    pub(crate) fn alias_filename<'a>(record: &MftRecord<'a>, number: u64, parent: u64) -> io::Result<&'a [u8]> {
        if number < ntfs_rs::mft_growth::FIRST_USER_RECORD
            || record.physical_record_number()? != Some(number)
            || record.flags()? != record_layout::IN_USE
            || record.sequence_number()? == 0
            || record.base_file_reference()? != 0
        {
            return Err(reject("alias target is not an identified ordinary base file"));
        }
        let mut found = None;
        for item in record.attributes() {
            let attribute = item?;
            if attribute.kind == ATTR_ATTRIBUTE_LIST {
                return Err(reject("alias correction does not admit split file families"));
            }
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                continue;
            }
            if found.is_some()
                || attribute.nonresident
                || attribute.resident_flags()? != RESIDENT_INDEXED
                || !attribute.name_utf16le()?.is_empty()
            {
                return Err(reject("alias correction requires one indexed resident filename"));
            }
            let value = attribute.resident_value()?;
            if !metadata::filename_value_valid(value)
                || value[filename::NAMESPACE_OFFSET] != filename::WIN32
                || u64_at(value, filename::PARENT_REFERENCE_OFFSET)? != parent
            {
                return Err(reject("alias target filename identity or namespace is unsupported"));
            }
            found = Some(value);
        }
        found.ok_or_else(|| reject("alias target has no filename"))
    }

    // A complete audit bounds this opt-in correction set. Index namespace alone
    // may change; any topology, ownership or unrelated error stops publication.
    pub(crate) fn append_alias_repairs(
        source: &Path,
        changes: &mut RepairPlan,
        boot: BootSector,
        target: WidthRepairTarget,
        audit: &checker::consistency::Audit,
    ) -> io::Result<u64> {
        use checker::consistency::{inventory_next, DiskInventory};
        if !audit.complete {
            return Err(reject("alias correction requires a complete candidate audit"));
        }
        let mut targets = DiskInventory::new();
        let mut count = 0_u64;
        audit.for_each_finding(|code, record, is_error, detail| {
            if !is_error {
                return Ok(());
            }
            let valid_detail = detail
                .strip_prefix("parent ")
                .and_then(|text| text.split_once(' '))
                .is_some_and(|(_, rest)| rest == "index namespace 1 differs from effective filename namespace 0");
            if code != "index-filename-namespace" || !valid_detail {
                return Err(reject("alias correction refuses topology, ownership or unrelated errors"));
            }
            let number = record.ok_or_else(|| reject("alias finding has no file identity"))?;
            targets.push([number, 0, 0, 0])?;
            count += 1;
            Ok(())
        })?;
        if count != audit.errors {
            return Err(reject("alias correction inventory is incomplete"));
        }
        if count == 0 {
            return Ok(0);
        }
        let mut targets = targets.finish()?;
        let mut extra = RepairPlan::new(changes.length)?;
        let mut volume = PlannedImage::volume(source, changes, boot)?;
        let zero = checker::consistency::mft_image(&mut volume)?;
        let mft = MftRecord::from_decoded(&zero)?;
        let pinned = RepairFamily::load(&mut volume, &mft, target.record)?;
        let pinned_record = MftRecord::from_decoded(&pinned.logical)?;
        let pinned_name = pinned_record.stream(ntfs_rs::mft::ATTR_FILE_NAME, &[])?;
        let parent = u64_at(pinned_name.resident_value()?, 0)?;
        alias_filename(&pinned_record, target.record, parent)?;
        let directory = RepairFamily::load(&mut volume, &mft, ntfs_rs::mft::reference_number(parent))?;
        let parent_record = MftRecord::from_decoded(&directory.logical)?;
        if directory.reference != parent
            || parent_record.flags()? != (record_layout::IN_USE | record_layout::DIRECTORY)
            || parent_record.base_file_reference()? != 0
            || parent_record.local_attribute(ntfs_rs::mft::ATTR_STANDARD_INFORMATION, &[])?.is_none()
        {
            return Err(reject("alias correction parent generation or directory identity is invalid"));
        }
        let mut previous = None;
        let mut found = 0;
        while let Some([number, _, _, _]) = inventory_next(&mut targets)? {
            if previous == Some(number) {
                return Err(reject("alias target has competing index namespace findings"));
            }
            previous = Some(number);
            let family = RepairFamily::load(&mut volume, &mft, number)?;
            let record = MftRecord::from_decoded(&family.logical)?;
            let expected = alias_filename(&record, number, parent)?.to_vec();
            family.patch_resident_values(
                &mut volume,
                &mft,
                ntfs_rs::mft::ATTR_FILE_NAME,
                &[],
                &mut |value| {
                    if value != expected {
                        return Err(reject("alias filename preimage changed during planning"));
                    }
                    value[filename::NAMESPACE_OFFSET] = filename::POSIX;
                    Ok(())
                },
                &mut extra,
            )?;
            found += 1;
        }
        if found != count {
            return Err(reject("alias finding count differs from validated file identities"));
        }
        drop(volume);
        targets.seek(SeekFrom::Start(0))?;
        summaries::plan_alias_indexes(source, boot, changes, targets, parent, count)?;
        compose_plan(changes, extra)?;
        Ok(count)
    }

    #[cfg(test)]
    mod tests {
        include!("../tests/recovery/widths_tests.rs");
    }
}
