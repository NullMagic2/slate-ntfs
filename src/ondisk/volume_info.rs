//! Module: ntfs_rs::volume_info
//! Purpose: Decode volume version and state without conflating settings with damage.
//! Created: 2026-10-01
//! Architecture: Shared volume-state policy for the writer, checker and recovery tools.

use super::bytes::u16_at;
use super::mft::MftRecord;
use super::{Error, Result};

pub const SUPPORTED_NTFS_VERSION: (u8, u8) = (3, 1);
pub const ATTR_VOLUME_INFORMATION: u32 = 0x70;
pub const VOLUME_FLAGS_OFFSET: usize = 10;
const VERSION_MAJOR_OFFSET: usize = 8;
const VERSION_MINOR_OFFSET: usize = 9;
const VOLUME_INFO_BYTES: usize = VOLUME_FLAGS_OFFSET + core::mem::size_of::<u16>();

pub const VOLUME_IS_DIRTY: u16 = 0x0001;
/// Request to resize $LogFile; the log-resize operation clears it.
pub const VOLUME_RESIZE_LOG_FILE: u16 = 0x0002;
/// Requests a legacy filesystem upgrade at mount time.
pub const VOLUME_UPGRADE_ON_MOUNT: u16 = 0x0004;
/// NT 4.0 mounted the volume. Object IDs, quotas and the change journal may need work.
pub const VOLUME_MOUNTED_ON_NT4: u16 = 0x0008;
/// Windows was deleting the change journal; a check finishes the deletion.
pub const VOLUME_DELETE_USN_UNDERWAY: u16 = 0x0010;
/// The object-ID index needs repair, which a full check performs.
pub const VOLUME_REPAIR_OBJECT_IDS: u16 = 0x0020;
/// Filesystem corruption triggered a Windows bug check.
pub const VOLUME_CRASHED: u16 = 0x0040;
/// Disables creation of short filenames and the filename tunneling cache.
pub const VOLUME_NO_SHORT_NAMES: u16 = 0x0080;
/// Windows found damage it could not heal online and requires a full check.
pub const VOLUME_FULL_CHECK_REQUIRED: u16 = 0x0100;
/// Windows queued confirmed damage for an offline spot fix.
pub const VOLUME_SPOT_FIX_REQUIRED: u16 = 0x0200;
/// Windows transactional NTFS is disabled.
pub const VOLUME_TXF_DISABLED: u16 = 0x0400;
/// Windows volume scrubbing is disabled.
pub const VOLUME_SCRUB_DISABLED: u16 = 0x0800;
/// Suppresses creation of the Windows corruption logs.
pub const VOLUME_NO_CORRUPTION_LOG: u16 = 0x1000;
/// Windows storage heat collection is disabled.
pub const VOLUME_HEAT_DISABLED: u16 = 0x2000;
/// Windows check-session marker cleared at full-check completion.
pub const VOLUME_CHECK_UNDERWAY: u16 = 0x4000;
/// A check changed the volume. Informational: Windows mounts such a volume as
/// clean and clears the flag itself, so it is preserved for Windows to see.
pub const VOLUME_MODIFIED_BY_CHECK: u16 = 0x8000;
/// Requests a completed, passing full check satisfies; the check audits the
/// object-ID index like every other structure. Windows' checker clears these
/// together with the resize and journal deletion requests (mask 0x4333).
pub const CHECK_REQUEST_FLAGS: u16 = VOLUME_IS_DIRTY
    | VOLUME_REPAIR_OBJECT_IDS
    | VOLUME_FULL_CHECK_REQUIRED
    | VOLUME_SPOT_FIX_REQUIRED
    | VOLUME_CHECK_UNDERWAY;
/// Requests for specific work. Recovery tolerates them; each is cleared only
/// by the operation that performs its work. They block writes until then.
pub const WORK_REQUEST_FLAGS: u16 = VOLUME_RESIZE_LOG_FILE | VOLUME_DELETE_USN_UNDERWAY | MOUNT_REPAIR_FLAGS;
/// Require a full offline structural repair before writable admission.
pub const MOUNT_REPAIR_FLAGS: u16 = VOLUME_MOUNTED_ON_NT4 | VOLUME_CRASHED;
/// On NTFS 3.1 the upgrade request can survive a writable mount. Keep it for Windows.
/// Slate leaves disabled services off and preserves their settings across write sessions.
const NTFS_31_PRESERVED_FLAGS: u16 = VOLUME_UPGRADE_ON_MOUNT
    | VOLUME_TXF_DISABLED
    | VOLUME_SCRUB_DISABLED
    | VOLUME_HEAT_DISABLED
    | VOLUME_NO_CORRUPTION_LOG;
pub const WRITABLE_VOLUME_FLAGS: u16 = NTFS_31_PRESERVED_FLAGS | VOLUME_NO_SHORT_NAMES | VOLUME_MODIFIED_BY_CHECK;

pub const VOLUME_FLAG_NAMES: [(u16, &str); u16::BITS as usize] = [
    (VOLUME_IS_DIRTY, "dirty"),
    (VOLUME_RESIZE_LOG_FILE, "resize-log-file"),
    (VOLUME_UPGRADE_ON_MOUNT, "upgrade-on-mount"),
    (VOLUME_MOUNTED_ON_NT4, "mounted-on-nt4"),
    (VOLUME_DELETE_USN_UNDERWAY, "delete-usn-underway"),
    (VOLUME_REPAIR_OBJECT_IDS, "repair-object-ids"),
    (VOLUME_CRASHED, "corruption-caused-crash"),
    (VOLUME_NO_SHORT_NAMES, "short-names-disabled"),
    (VOLUME_FULL_CHECK_REQUIRED, "full-check-required"),
    (VOLUME_SPOT_FIX_REQUIRED, "spot-fix-required"),
    (VOLUME_TXF_DISABLED, "txf-disabled"),
    (VOLUME_SCRUB_DISABLED, "scrub-disabled"),
    (VOLUME_NO_CORRUPTION_LOG, "corruption-log-creation-disabled"),
    (VOLUME_HEAT_DISABLED, "heat-collection-disabled"),
    (VOLUME_CHECK_UNDERWAY, "check-session"),
    (VOLUME_MODIFIED_BY_CHECK, "modified-by-check"),
];

pub fn flags_allow_writes(flags: u16) -> bool {
    flags & !WRITABLE_VOLUME_FLAGS == 0
}

/// The flags word a completed, passing full check publishes.
pub fn flags_after_check(flags: u16) -> u16 {
    flags & !CHECK_REQUEST_FLAGS
}

/// Clear completed check requests and a finished change-journal deletion.
pub fn flags_after_repair(flags: u16) -> u16 {
    flags_after_check(flags) & !VOLUME_DELETE_USN_UNDERWAY
}

/// Retire one-time mount markers after reconciling the associated metadata.
pub fn flags_after_mount_repair(flags: u16) -> u16 {
    flags & !MOUNT_REPAIR_FLAGS
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeInfo {
    pub major_version: u8,
    pub minor_version: u8,
    pub flags: u16,
}

impl VolumeInfo {
    /// Read the resident $VOLUME_INFORMATION attribute of MFT record 3.
    /// The caller must have validated the record's fixups first.
    pub fn from_record(record: &MftRecord<'_>) -> Result<Self> {
        if record.flags()? & 1 == 0 || record.base_file_reference()? != 0 {
            return Err(Error::InvalidRecord);
        }
        let mut info = None;
        for item in record.attributes() {
            let attr = item?;
            if attr.kind != ATTR_VOLUME_INFORMATION {
                continue;
            }
            if info.is_some() || attr.nonresident || !attr.name_utf16le()?.is_empty() {
                return Err(Error::InvalidAttribute);
            }
            let value = attr.resident_value()?;
            if value.len() != VOLUME_INFO_BYTES {
                return Err(Error::InvalidAttribute);
            }
            info = Some(Self {
                major_version: value[VERSION_MAJOR_OFFSET],
                minor_version: value[VERSION_MINOR_OFFSET],
                flags: u16_at(value, VOLUME_FLAGS_OFFSET)?,
            });
        }
        info.ok_or(Error::InvalidAttribute)
    }

    pub fn is_dirty(self) -> bool {
        self.flags & VOLUME_IS_DIRTY != 0
    }

    /// The volume carries a request that only a completed check may clear.
    pub fn needs_check(self) -> bool {
        self.flags & CHECK_REQUEST_FLAGS != 0
    }

    /// The volume carries a request for specific work, such as a log resize.
    pub fn has_work_requests(self) -> bool {
        self.flags & WORK_REQUEST_FLAGS != 0
    }

    /// Recovery accepts the supported settings and outstanding work it can perform.
    pub fn has_unsupported_flags(self) -> bool {
        (self.major_version, self.minor_version) != SUPPORTED_NTFS_VERSION
            && self.flags & (NTFS_31_PRESERVED_FLAGS | MOUNT_REPAIR_FLAGS) != 0
    }

    /// This is only the version/flag gate; journal and hibernation checks remain separate.
    pub fn supports_writes(self) -> bool {
        (self.major_version, self.minor_version) == SUPPORTED_NTFS_VERSION && flags_allow_writes(self.flags)
    }
}

#[cfg(test)]
#[path = "../tests/core/volume_info.rs"]
mod tests;
