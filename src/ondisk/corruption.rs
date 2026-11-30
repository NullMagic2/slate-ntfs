//! Module: ntfs_rs::corruption
//! Purpose: Decode bounded NTFS corruption commands and their context records.
//! Created: 2026-11-26
//! Architecture: Supplies allocation-free input validation to offline checking;
//!     callers own volume identity, command authorization and durable publication.

use super::bytes::{p32, p64, range, u16_at, u32_at, u64_at, u8_at, units};
use super::mft::reference_number;
use super::{Error, Result};

pub const VERSION: u8 = 1;
pub const VERSION_OFFSET: usize = 0;
pub const FLAGS_OFFSET: usize = 2;
pub const LENGTH_OFFSET: usize = 4;
pub const INSTANCE_OFFSET: usize = 8;
pub const INSTANCE_BYTES: usize = 16;
pub const COMMAND_OFFSET: usize = INSTANCE_OFFSET + INSTANCE_BYTES;
pub const COMMAND_LENGTH_OFFSET: usize = COMMAND_OFFSET + 4;
pub const COMMAND_HEADER_BYTES: usize = 8;
pub const RECORD_HEADER_BYTES: usize = COMMAND_OFFSET + COMMAND_HEADER_BYTES;
pub const MAX_COMMAND_BYTES: usize = 16 * 1024;
pub const CONNECT_CURRENT_PARENT: u64 = 0;
pub const REPAIR_PATH: &[&[u8]] = &[b"$Extend", b"$RmMetadata", b"$Repair"];
pub const STREAM_NAME: &[u8] = b"$\0C\0o\0r\0r\0u\0p\0t\0";
/// Windows resets this companion stream together with $Corrupt after a full check.
pub const VERIFY_STREAM_NAME: &[u8] = b"$\0V\0e\0r\0i\0f\0y\0";
const PAYLOAD_OFFSET: usize = RECORD_HEADER_BYTES;
const FLAGS_EXCLUSIVE_REPAIR: u16 = 0x0006;
const FLAGS_EXCLUSIVE_OUTCOME: u16 = 0x0c00;
const FLAGS_SELF_HEALING: u16 = 0x0102;
const FLAGS_VERIFICATION: u16 = 0x0060;
const FLAGS_REQUIRE_SELF_HEALING: u16 = 0x0100;
const FLAGS_REQUIRE_VERIFIED: u16 = 0x0040;
const FILE_REFERENCE_BYTES: usize = core::mem::size_of::<u64>();
const COUNT_BYTES: usize = core::mem::size_of::<u32>();
const SECURITY_ID_BYTES: usize = core::mem::size_of::<u32>();
const ATTRIBUTE_HEADER_BYTES: usize = 14;
const ATTRIBUTE_KIND_OFFSET: usize = FILE_REFERENCE_BYTES;
const ATTRIBUTE_NAME_LENGTH_OFFSET: usize = 13;
const UTF16_BYTES: usize = core::mem::size_of::<u16>();
const EXTENT_BYTES: usize = 20;
const EXTENT_LCN_OFFSET: usize = FILE_REFERENCE_BYTES;
const EXTENT_COUNT_OFFSET: usize = FILE_REFERENCE_BYTES * 2;
const MAX_REFERENCE_COUNT: usize = 1024;
const CONTEXT_HEADER_BYTES: usize = 4;
const CONTEXT_LENGTH_OFFSET: usize = 2;
const STRING_CONTEXT_HEADER_BYTES: usize = 14;
const STRING_CONTEXT_COUNT_OFFSET: usize = 12;
const INTEGER_CONTEXT_BYTES: usize = 12;
const SOURCE_CONTEXT_BYTES: usize = 36;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Command {
    NoOp = 0,
    FullCheck = 1,
    ProactiveScan = 2,
    BadRecord = 3,
    OrphanChildren = 4,
    BadClusters = 5,
    BadFreeClusters = 6,
    CrossLink = 7,
    SecurityEntry = 8,
    InvalidSecurityId = 9,
    IndexAttribute = 10,
    IndexSubtree = 11,
    IndexOffset = 12,
    IndexEntry = 13,
    IndexOrder = 14,
    Connect = 15,
    BreakCycle = 16,
    AllocateRecord = 17,
    IndexSort = 18,
    IndexCycle = 19,
}

impl Command {
    pub fn from_code(value: u16) -> Option<Self> {
        const COMMANDS: &[Command] = &[
            Command::NoOp,
            Command::FullCheck,
            Command::ProactiveScan,
            Command::BadRecord,
            Command::OrphanChildren,
            Command::BadClusters,
            Command::BadFreeClusters,
            Command::CrossLink,
            Command::SecurityEntry,
            Command::InvalidSecurityId,
            Command::IndexAttribute,
            Command::IndexSubtree,
            Command::IndexOffset,
            Command::IndexEntry,
            Command::IndexOrder,
            Command::Connect,
            Command::BreakCycle,
            Command::AllocateRecord,
            Command::IndexSort,
            Command::IndexCycle,
        ];
        COMMANDS.get(usize::from(value)).copied()
    }

    /// Persistent surface damage needs retained recovery and data-loss accounting.
    pub fn requires_surface_recovery(self) -> bool {
        matches!(self, Self::BadClusters | Self::BadFreeClusters)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub command: Option<Command>,
    pub code: u16,
    pub flags: u16,
    pub instance: &'a [u8],
    bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct SecurityIdRequest<'a> {
    pub security_id: u32,
    references: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct CycleRequest {
    pub child_reference: u64,
    pub parent_reference: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ConnectRequest<'a> {
    pub parent_reference: u64,
    pub name: &'a [u8],
    /// A nonzero value selects an exact prior FILE_NAME parent claim.
    pub target_reference: u64,
    references: &'a [u8],
}

impl<'a> ConnectRequest<'a> {
    pub fn references(self) -> impl Iterator<Item = Result<u64>> + 'a {
        self.references.chunks_exact(FILE_REFERENCE_BYTES).map(|reference| u64_at(reference, 0))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct IndexRequest<'a> {
    pub reference: u64,
    pub name: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct AllocationRequest<'a> {
    pub reference: u64,
    pub kind: u32,
    pub name: &'a [u8],
    pub vcn: u64,
    pub lcn: u64,
    pub clusters: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct SurfaceRequest<'a> {
    pub attribute: Option<(u64, u32, &'a [u8])>,
    pub start: u64,
    pub clusters: u32,
}

impl<'a> SecurityIdRequest<'a> {
    pub fn references(self) -> impl Iterator<Item = Result<u64>> + 'a {
        self.references.chunks_exact(FILE_REFERENCE_BYTES).map(|reference| u64_at(reference, 0))
    }
}

impl<'a> Record<'a> {
    /// Parse one exact record. Stream framing and input-size budgets belong to
    /// the caller; no command executes while its trailing contexts are unchecked.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < RECORD_HEADER_BYTES
            || u8_at(bytes, VERSION_OFFSET)? != VERSION
            || u32_at(bytes, LENGTH_OFFSET)? as usize != bytes.len()
        {
            return Err(Error::InvalidRecord);
        }
        let flags = u16_at(bytes, FLAGS_OFFSET)?;
        if flags & FLAGS_EXCLUSIVE_REPAIR == FLAGS_EXCLUSIVE_REPAIR
            || flags & FLAGS_EXCLUSIVE_OUTCOME == FLAGS_EXCLUSIVE_OUTCOME
            || flags & FLAGS_SELF_HEALING == FLAGS_REQUIRE_SELF_HEALING
            || flags & FLAGS_VERIFICATION == FLAGS_REQUIRE_VERIFIED
        {
            return Err(Error::InvalidRecord);
        }
        let length = u32_at(bytes, COMMAND_LENGTH_OFFSET)? as usize;
        if length < COMMAND_HEADER_BYTES {
            return Err(Error::InvalidRecord);
        }
        let end = COMMAND_OFFSET.checked_add(length).ok_or(Error::Overflow)?;
        range(bytes, COMMAND_OFFSET, length)?;
        let code = u16_at(bytes, COMMAND_OFFSET)?;
        let command = Command::from_code(code);
        let record = Self { command, code, flags, instance: range(bytes, INSTANCE_OFFSET, INSTANCE_BYTES)?, bytes };
        if let Some(command) = command {
            let expected = record.payload_end(command, &bytes[..end])?;
            if expected != end {
                return Err(Error::InvalidRecord);
            }
        }
        validate_contexts(&bytes[end..])?;
        Ok(record)
    }

    pub fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Only a file-record command identifies a complete family by this field.
    /// Other commands carry distinct attribute, index or security identities.
    pub fn record_reference(self) -> Result<Option<u64>> {
        if self.command == Some(Command::BadRecord) {
            Ok(Some(u64_at(self.bytes, PAYLOAD_OFFSET)?))
        } else {
            Ok(None)
        }
    }

    pub fn invalid_security_id(self) -> Result<Option<SecurityIdRequest<'a>>> {
        if self.command != Some(Command::InvalidSecurityId) {
            return Ok(None);
        }
        let start = PAYLOAD_OFFSET + SECURITY_ID_BYTES;
        let count = u32_at(self.bytes, start)? as usize;
        Ok(Some(SecurityIdRequest {
            security_id: u32_at(self.bytes, PAYLOAD_OFFSET)?,
            references: range(self.bytes, start + COUNT_BYTES, count * FILE_REFERENCE_BYTES)?,
        }))
    }

    pub fn break_cycle(self) -> Result<Option<CycleRequest>> {
        if self.command != Some(Command::BreakCycle) {
            return Ok(None);
        }
        Ok(Some(CycleRequest {
            child_reference: u64_at(self.bytes, PAYLOAD_OFFSET)?,
            parent_reference: u64_at(self.bytes, PAYLOAD_OFFSET + FILE_REFERENCE_BYTES)?,
        }))
    }

    pub fn orphan_children(self) -> Result<Option<impl Iterator<Item = Result<u64>> + 'a>> {
        if self.command != Some(Command::OrphanChildren) {
            return Ok(None);
        }
        let count = u32_at(self.bytes, PAYLOAD_OFFSET)? as usize;
        let references = range(self.bytes, PAYLOAD_OFFSET + COUNT_BYTES, count * FILE_REFERENCE_BYTES)?;
        Ok(Some(references.chunks_exact(FILE_REFERENCE_BYTES).map(|reference| u64_at(reference, 0))))
    }

    pub fn connect(self) -> Result<Option<ConnectRequest<'a>>> {
        if self.command != Some(Command::Connect) {
            return Ok(None);
        }
        let end = attribute_end(self.bytes, PAYLOAD_OFFSET)?;
        let count = u32_at(self.bytes, end + FILE_REFERENCE_BYTES)? as usize;
        Ok(Some(ConnectRequest {
            parent_reference: u64_at(self.bytes, PAYLOAD_OFFSET)?,
            name: range(
                self.bytes,
                PAYLOAD_OFFSET + ATTRIBUTE_HEADER_BYTES,
                end - PAYLOAD_OFFSET - ATTRIBUTE_HEADER_BYTES,
            )?,
            target_reference: u64_at(self.bytes, end)?,
            references: range(self.bytes, end + FILE_REFERENCE_BYTES + COUNT_BYTES, count * FILE_REFERENCE_BYTES)?,
        }))
    }

    pub fn index_order(self) -> Result<Option<IndexRequest<'a>>> {
        if self.command != Some(Command::IndexOrder) {
            return Ok(None);
        }
        self.index_request()
    }

    pub fn index_request(self) -> Result<Option<IndexRequest<'a>>> {
        if !matches!(
            self.command,
            Some(
                Command::IndexAttribute
                    | Command::IndexSubtree
                    | Command::IndexOffset
                    | Command::IndexEntry
                    | Command::IndexOrder
                    | Command::IndexSort
                    | Command::IndexCycle
            )
        ) {
            return Ok(None);
        }
        let end = attribute_end(self.bytes, PAYLOAD_OFFSET)?;
        Ok(Some(IndexRequest {
            reference: u64_at(self.bytes, PAYLOAD_OFFSET)?,
            name: range(
                self.bytes,
                PAYLOAD_OFFSET + ATTRIBUTE_HEADER_BYTES,
                end - PAYLOAD_OFFSET - ATTRIBUTE_HEADER_BYTES,
            )?,
        }))
    }

    pub fn allocation(self) -> Result<Option<AllocationRequest<'a>>> {
        if self.command != Some(Command::AllocateRecord) {
            return Ok(None);
        }
        Ok(Some(self.mapped_attribute(PAYLOAD_OFFSET)?.0))
    }

    pub fn cross_link(self) -> Result<Option<[AllocationRequest<'a>; 2]>> {
        if self.command != Some(Command::CrossLink) {
            return Ok(None);
        }
        let (first, end) = self.mapped_attribute(PAYLOAD_OFFSET)?;
        let (second, _) = self.mapped_attribute(end)?;
        Ok(Some([first, second]))
    }

    fn mapped_attribute(self, at: usize) -> Result<(AllocationRequest<'a>, usize)> {
        let end = attribute_end(self.bytes, at)?;
        Ok((
            AllocationRequest {
                reference: u64_at(self.bytes, at)?,
                kind: u32_at(self.bytes, at + ATTRIBUTE_KIND_OFFSET)?,
                name: range(self.bytes, at + ATTRIBUTE_HEADER_BYTES, end - at - ATTRIBUTE_HEADER_BYTES)?,
                vcn: u64_at(self.bytes, end)?,
                lcn: u64_at(self.bytes, end + EXTENT_LCN_OFFSET)?,
                clusters: u32_at(self.bytes, end + EXTENT_COUNT_OFFSET)?,
            },
            end + EXTENT_BYTES,
        ))
    }

    /// Allocated requests address stream VCNs; free-space requests address LCNs.
    pub fn surface(self) -> Result<Option<SurfaceRequest<'a>>> {
        let (attribute, extent) = match self.command {
            Some(Command::BadClusters) => {
                let end = attribute_end(self.bytes, PAYLOAD_OFFSET)?;
                let attribute = (
                    u64_at(self.bytes, PAYLOAD_OFFSET)?,
                    u32_at(self.bytes, PAYLOAD_OFFSET + ATTRIBUTE_KIND_OFFSET)?,
                    range(
                        self.bytes,
                        PAYLOAD_OFFSET + ATTRIBUTE_HEADER_BYTES,
                        end - PAYLOAD_OFFSET - ATTRIBUTE_HEADER_BYTES,
                    )?,
                );
                (Some(attribute), end)
            }
            Some(Command::BadFreeClusters) => (None, PAYLOAD_OFFSET),
            _ => return Ok(None),
        };
        let count = if attribute.is_some() { EXTENT_COUNT_OFFSET } else { FILE_REFERENCE_BYTES };
        Ok(Some(SurfaceRequest {
            attribute,
            start: u64_at(self.bytes, extent)?,
            clusters: u32_at(self.bytes, extent + count)?,
        }))
    }

    fn payload_end(self, command: Command, bytes: &[u8]) -> Result<usize> {
        use Command::*;
        let at = PAYLOAD_OFFSET;
        Ok(match command {
            NoOp => return Ok(bytes.len()),
            FullCheck | ProactiveScan => at,
            BadRecord => {
                validate_reference(bytes, at)?;
                at + FILE_REFERENCE_BYTES
            }
            OrphanChildren if u32_at(bytes, at)? == 0 => at + COUNT_BYTES,
            OrphanChildren => reference_array(bytes, at)?,
            BadFreeClusters => {
                if u64_at(bytes, at)? > u32::MAX as u64 || u32_at(bytes, at + FILE_REFERENCE_BYTES)? == 0 {
                    return Err(Error::InvalidRecord);
                }
                at + FILE_REFERENCE_BYTES + COUNT_BYTES
            }
            SecurityEntry => at + FILE_REFERENCE_BYTES,
            InvalidSecurityId => reference_array(bytes, at + SECURITY_ID_BYTES)?,
            BreakCycle => {
                validate_reference(bytes, at)?;
                validate_reference(bytes, at + FILE_REFERENCE_BYTES)?;
                at + FILE_REFERENCE_BYTES * 2
            }
            CrossLink => {
                let first = attribute_end(bytes, at)?;
                validate_extent(bytes, first)?;
                let second = attribute_end(bytes, first + EXTENT_BYTES)?;
                validate_extent(bytes, second)?;
                if u32_at(bytes, first + EXTENT_COUNT_OFFSET)? != u32_at(bytes, second + EXTENT_COUNT_OFFSET)? {
                    return Err(Error::InvalidRecord);
                }
                second + EXTENT_BYTES
            }
            BadClusters | IndexOffset | AllocateRecord => {
                let end = attribute_end(bytes, at)?;
                validate_extent(bytes, end)?;
                end + EXTENT_BYTES + if command == IndexOffset { COUNT_BYTES } else { 0 }
            }
            IndexAttribute | IndexOrder => attribute_end(bytes, at)?,
            IndexSubtree | IndexEntry => {
                let end = attribute_end(bytes, at)?;
                end + UTF16_BYTES + u16_at(bytes, end)? as usize
            }
            Connect => {
                let parent = attribute_end(bytes, at)?;
                validate_reference(bytes, parent)?;
                let end = parent + FILE_REFERENCE_BYTES;
                if u32_at(bytes, end)? == 0 {
                    end + COUNT_BYTES
                } else {
                    reference_array(bytes, end)?
                }
            }
            IndexSort => {
                let end = attribute_end(bytes, at)?;
                validate_cluster(u64_at(bytes, end)?)?;
                end + FILE_REFERENCE_BYTES + COUNT_BYTES
            }
            IndexCycle => {
                let end = attribute_end(bytes, at)?;
                let count = u32_at(bytes, end)? as usize;
                if count == 0 {
                    return Err(Error::InvalidRecord);
                }
                let values =
                    range(bytes, end + COUNT_BYTES, count.checked_mul(FILE_REFERENCE_BYTES).ok_or(Error::Overflow)?)?;
                for value in values.chunks_exact(FILE_REFERENCE_BYTES) {
                    if u64_at(value, 0)? > u32::MAX as u64 {
                        return Err(Error::InvalidRecord);
                    }
                }
                end + COUNT_BYTES + values.len()
            }
        })
    }
}

fn validate_reference(bytes: &[u8], at: usize) -> Result<()> {
    if reference_number(u64_at(bytes, at)?) > u32::MAX as u64 {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

fn reference_array(bytes: &[u8], at: usize) -> Result<usize> {
    let count = u32_at(bytes, at)? as usize;
    if !(1..=MAX_REFERENCE_COUNT).contains(&count) {
        return Err(Error::InvalidRecord);
    }
    let start = at + COUNT_BYTES;
    let values = range(bytes, start, count * FILE_REFERENCE_BYTES)?;
    for value in values.chunks_exact(FILE_REFERENCE_BYTES) {
        validate_reference(value, 0)?;
    }
    Ok(start + values.len())
}

fn attribute_end(bytes: &[u8], at: usize) -> Result<usize> {
    validate_reference(bytes, at)?;
    let length = u8_at(bytes, at + ATTRIBUTE_NAME_LENGTH_OFFSET)? as usize * UTF16_BYTES;
    let end = at + ATTRIBUTE_HEADER_BYTES;
    if units(range(bytes, end, length)?).any(|unit| unit == 0) {
        return Err(Error::InvalidRecord);
    }
    Ok(end + length)
}

fn validate_cluster(value: u64) -> Result<()> {
    if value > u32::MAX as u64 && value != u64::MAX {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

fn validate_extent(bytes: &[u8], at: usize) -> Result<()> {
    let cluster = u64_at(bytes, at)?;
    validate_cluster(cluster)?;
    validate_cluster(u64_at(bytes, at + EXTENT_LCN_OFFSET)?)?;
    if u32_at(bytes, at + EXTENT_COUNT_OFFSET)? == 0 && cluster != u64::MAX {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

fn validate_contexts(mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let kind = u16_at(bytes, 0)?;
        let length = u16_at(bytes, CONTEXT_LENGTH_OFFSET)? as usize;
        if length < CONTEXT_HEADER_BYTES {
            return Err(Error::InvalidRecord);
        }
        let context = range(bytes, 0, length)?;
        let expected = match kind {
            0 => {
                let count = u16_at(context, STRING_CONTEXT_COUNT_OFFSET)?;
                let mut end = STRING_CONTEXT_HEADER_BYTES;
                for _ in 0..count {
                    let size = u16_at(context, end)? as usize;
                    if size == 0 {
                        return Err(Error::InvalidRecord);
                    }
                    end += UTF16_BYTES;
                    range(context, end, size)?;
                    end += size;
                }
                end
            }
            1 => INTEGER_CONTEXT_BYTES,
            3 => SOURCE_CONTEXT_BYTES,
            _ => length,
        };
        if expected != length {
            return Err(Error::InvalidRecord);
        }
        bytes = &bytes[length..];
    }
    Ok(())
}

pub const LOG_SUPER_BYTES: usize = 20;
pub const LOG_RESET_SIGNATURE: &[u8; 4] = b"Jack";
pub const LOG_BLOCK_BYTES_OFFSET: usize = 8;
pub const MAX_LOG_BLOCK_BYTES: usize = 64 * 1024;
pub const LOG_ENVELOPE_BYTES: usize = 20;
pub const LOG_RECORD_PREFIX_BYTES: usize = 24;
pub const MAX_LOG_RECORD_BYTES: usize = LOG_ENVELOPE_BYTES + LOG_RECORD_PREFIX_BYTES + MAX_COMMAND_BYTES;
const LOG_SIGNATURE: &[u8; 4] = b"TSCr";
const LOG_CHECKPOINT_SIGNATURE: &[u8; 4] = b"CrHd";
const LOG_RECORD_SIGNATURE: &[u8; 4] = b"CrRc";
const LOG_VERSION_OFFSET: usize = 4;
const LOG_SLOTS_OFFSET: usize = 12;
const LOG_CHECKSUM_OFFSET: usize = 16;
const LOG_TOTAL_BYTES_OFFSET: usize = 4;
const LOG_PAYLOAD_OFFSET: usize = 8;
const LOG_CHECKSUM_KIND_OFFSET: usize = 12;
const LOG_CHECKSUM_NONE: u32 = 0;
const LOG_CHECKSUM_CRC32: u32 = 2;
const LOG_MIN_BLOCK_BYTES: u32 = 4096;
const LOG_MIN_ENVELOPE_BYTES: usize = 16;
const LOG_CHECKPOINT_PAYLOAD_BYTES: usize = 40;
const LOG_CHECKPOINT_BYTES: usize = LOG_ENVELOPE_BYTES + LOG_CHECKPOINT_PAYLOAD_BYTES;
const LOG_PENDING_OFFSET: usize = 0;
const LOG_HEADER_SEQUENCE_OFFSET: usize = 4;
const LOG_FIRST_ACK_SEQUENCE: u32 = 1;
const LOG_FIRST_SEQUENCE_OFFSET: usize = 8;
const LOG_LAST_SEQUENCE_OFFSET: usize = 16;
const LOG_TAIL_SEQUENCE_OFFSET: usize = 24;
const LOG_RECORD_SEQUENCE_OFFSET: usize = 8;
const LOG_SEQUENCE_GENERATION_SHIFT: u32 = 48;
const LOG_SEQUENCE_POSITION_MASK: u64 = (1_u64 << LOG_SEQUENCE_GENERATION_SHIFT) - 1;
const LOG_GENERATION_WINDOW_PADDING: u32 = 5;
const CRC32_POLYNOMIAL: u32 = 0xedb8_8320;

/// Reflected IEEE CRC-32, with the zero initial value used by log headers.
pub fn log_crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..u8::BITS {
            crc = (crc >> 1) ^ if crc & 1 != 0 { CRC32_POLYNOMIAL } else { 0 };
        }
    }
    !crc
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogGeometry {
    pub block_bytes: u32,
    pub checkpoint_slots: u32,
    pub data_start: u64,
    pub data_end: u64,
}

impl LogGeometry {
    pub fn parse(prefix: &[u8], stream_bytes: u64) -> Result<Self> {
        if range(prefix, 0, LOG_SIGNATURE.len())? != LOG_SIGNATURE
            || u16_at(prefix, LOG_VERSION_OFFSET)? != u16::from(VERSION)
            || log_crc32(range(prefix, 0, LOG_CHECKSUM_OFFSET)?) != u32_at(prefix, LOG_CHECKSUM_OFFSET)?
        {
            return Err(Error::InvalidLog);
        }
        let block_bytes = u32_at(prefix, LOG_BLOCK_BYTES_OFFSET)?;
        let checkpoint_slots = u32_at(prefix, LOG_SLOTS_OFFSET)?;
        if !(LOG_MIN_BLOCK_BYTES..=MAX_LOG_BLOCK_BYTES as u32).contains(&block_bytes)
            || !block_bytes.is_power_of_two()
            || checkpoint_slots < 2
            || checkpoint_slots % 2 != 0
            || checkpoint_slots
                .checked_add(LOG_GENERATION_WINDOW_PADDING)
                .is_none_or(|window| window >= u16::MAX as u32 / 2)
            || stream_bytes > LOG_SEQUENCE_POSITION_MASK
            || stream_bytes % u64::from(block_bytes) != 0
        {
            return Err(Error::Unsupported);
        }
        let half = u64::from(checkpoint_slots / 2);
        let data_start = (half + 1) * u64::from(block_bytes);
        let data_end = stream_bytes.checked_sub(half * u64::from(block_bytes)).ok_or(Error::InvalidLog)?;
        if data_end <= data_start {
            return Err(Error::InvalidLog);
        }
        Ok(Self { block_bytes, checkpoint_slots, data_start, data_end })
    }

    pub fn checkpoint_offset(self, slot: u32) -> Result<u64> {
        if slot >= self.checkpoint_slots {
            return Err(Error::InvalidLog);
        }
        let bank = if slot % 2 == 0 { u64::from(self.block_bytes) } else { self.data_end };
        Ok(bank + u64::from(slot / 2) * u64::from(self.block_bytes))
    }

    fn compare(self, left: u64, right: u64) -> Result<core::cmp::Ordering> {
        use core::cmp::Ordering;
        let a = (left >> LOG_SEQUENCE_GENERATION_SHIFT) as u16;
        let b = (right >> LOG_SEQUENCE_GENERATION_SHIFT) as u16;
        if a == b {
            return Ok((left & LOG_SEQUENCE_POSITION_MASK).cmp(&(right & LOG_SEQUENCE_POSITION_MASK)));
        }
        let window = self.checkpoint_slots + LOG_GENERATION_WINDOW_PADDING;
        if u32::from(a.wrapping_sub(b)) <= window {
            Ok(Ordering::Greater)
        } else if u32::from(b.wrapping_sub(a)) <= window {
            Ok(Ordering::Less)
        } else {
            Err(Error::InvalidLog)
        }
    }

    fn advance(self, sequence: u64, length: usize) -> Result<u64> {
        let at = sequence & LOG_SEQUENCE_POSITION_MASK;
        if !(self.data_start..self.data_end).contains(&at) || length as u64 >= self.data_end - self.data_start {
            return Err(Error::InvalidLog);
        }
        let end = at + length as u64;
        let mut generation = (sequence >> LOG_SEQUENCE_GENERATION_SHIFT) as u16;
        let next = if end >= self.data_end {
            generation = generation.wrapping_add(1);
            self.data_start + end - self.data_end
        } else {
            end
        };
        Ok((u64::from(generation) << LOG_SEQUENCE_GENERATION_SHIFT) | next)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogCheckpoint {
    pub slot: u32,
    pub pending: u32,
    pub sequence: u32,
    pub first: u64,
    pub last: u64,
    pub tail: u64,
    pub checksummed: bool,
}

fn log_payload<'a>(bytes: &'a [u8], signature: &[u8; 4]) -> Result<(&'a [u8], bool)> {
    if range(bytes, 0, signature.len())? != signature {
        return Err(Error::InvalidLog);
    }
    let total = u32_at(bytes, LOG_TOTAL_BYTES_OFFSET)? as usize;
    let start = u32_at(bytes, LOG_PAYLOAD_OFFSET)? as usize;
    if !matches!(start, LOG_MIN_ENVELOPE_BYTES | LOG_ENVELOPE_BYTES) || total <= start {
        return Err(Error::InvalidLog);
    }
    let payload = range(bytes, start, total - start)?;
    let checksummed = match u32_at(bytes, LOG_CHECKSUM_KIND_OFFSET)? {
        LOG_CHECKSUM_NONE => false,
        LOG_CHECKSUM_CRC32 if start == LOG_ENVELOPE_BYTES => {
            if log_crc32(payload) != u32_at(bytes, LOG_CHECKSUM_OFFSET)? {
                return Err(Error::InvalidLog);
            }
            true
        }
        _ => return Err(Error::Unsupported),
    };
    Ok((payload, checksummed))
}

impl LogCheckpoint {
    fn parse(bytes: &[u8], slot: u32, geometry: LogGeometry) -> Result<Self> {
        let (payload, checksummed) = log_payload(bytes, LOG_CHECKPOINT_SIGNATURE)?;
        let checkpoint = Self {
            slot,
            pending: u32_at(payload, LOG_PENDING_OFFSET)?,
            sequence: u32_at(payload, LOG_HEADER_SEQUENCE_OFFSET)?,
            first: u64_at(payload, LOG_FIRST_SEQUENCE_OFFSET)?,
            last: u64_at(payload, LOG_LAST_SEQUENCE_OFFSET)?,
            tail: u64_at(payload, LOG_TAIL_SEQUENCE_OFFSET)?,
            checksummed,
        };
        let first = checkpoint.first & LOG_SEQUENCE_POSITION_MASK;
        let last = checkpoint.last & LOG_SEQUENCE_POSITION_MASK;
        let tail = checkpoint.tail & LOG_SEQUENCE_POSITION_MASK;
        if checkpoint.pending == 0 {
            if first != 0 || checkpoint.first != checkpoint.last {
                return Err(Error::InvalidLog);
            }
        } else if !(geometry.data_start..geometry.data_end).contains(&first)
            || !(geometry.data_start..geometry.data_end).contains(&last)
            || geometry.compare(checkpoint.first, checkpoint.last)? == core::cmp::Ordering::Greater
        {
            return Err(Error::InvalidLog);
        }
        if !(geometry.data_start..=geometry.data_end).contains(&tail) {
            return Err(Error::InvalidLog);
        }
        Ok(checkpoint)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LogState {
    pub geometry: LogGeometry,
    pub checkpoint: LogCheckpoint,
    pub invalid_checkpoints: u32,
    pub checksummed: bool,
}

impl LogState {
    /// Publication is withheld when a damaged checkpoint might hide work.
    /// The returned block belongs after validated repair targets, before clean
    /// finalizers; source preimages must remain in the external repair journal.
    pub fn acknowledge(self, block: &mut [u8]) -> Result<Option<u64>> {
        if self.checkpoint.pending == 0 {
            return Ok(None);
        }
        if self.checkpoint.pending != 1 {
            return Err(Error::Unsupported);
        }
        self.acknowledge_next(None, LOG_FIRST_ACK_SEQUENCE, block).map(|(_, offset)| Some(offset))
    }

    /// Advance exactly one validated request. The caller supplies the next
    /// retained record position and the acknowledgement ordinal for this run.
    pub fn acknowledge_next(self, next: Option<u64>, ordinal: u32, block: &mut [u8]) -> Result<(Self, u64)> {
        if !self.checksummed
            || self.invalid_checkpoints != 0
            || block.len() != self.geometry.block_bytes as usize
            || block.len() < LOG_CHECKPOINT_BYTES
            || self.geometry.checkpoint_slots < 2
            || self.checkpoint.pending == 0
            || ordinal == 0
        {
            return Err(Error::Unsupported);
        }
        let mut checkpoint = self.checkpoint;
        checkpoint.slot = (checkpoint.slot + 1) % self.geometry.checkpoint_slots;
        checkpoint.pending -= 1;
        checkpoint.sequence = ordinal;
        if checkpoint.pending == 0 {
            if next.is_some() {
                return Err(Error::InvalidLog);
            }
            let generation = ((checkpoint.tail >> LOG_SEQUENCE_GENERATION_SHIFT) as u16).wrapping_add(1);
            checkpoint.first = u64::from(generation) << LOG_SEQUENCE_GENERATION_SHIFT;
            checkpoint.last = checkpoint.first;
            checkpoint.tail = checkpoint.first | self.geometry.data_start;
        } else {
            let next = next.ok_or(Error::InvalidLog)?;
            if !(self.geometry.data_start..self.geometry.data_end).contains(&(next & LOG_SEQUENCE_POSITION_MASK))
                || self.geometry.compare(self.checkpoint.first, next)? != core::cmp::Ordering::Less
                || self.geometry.compare(next, self.checkpoint.last)? == core::cmp::Ordering::Greater
            {
                return Err(Error::InvalidLog);
            }
            checkpoint.first = next;
        }
        block.fill(0);
        block[..LOG_CHECKPOINT_SIGNATURE.len()].copy_from_slice(LOG_CHECKPOINT_SIGNATURE);
        p32(block, LOG_TOTAL_BYTES_OFFSET, LOG_CHECKPOINT_BYTES as u32)?;
        p32(block, LOG_PAYLOAD_OFFSET, LOG_ENVELOPE_BYTES as u32)?;
        p32(block, LOG_CHECKSUM_KIND_OFFSET, LOG_CHECKSUM_CRC32)?;
        let payload = &mut block[LOG_ENVELOPE_BYTES..LOG_CHECKPOINT_BYTES];
        p32(payload, LOG_PENDING_OFFSET, checkpoint.pending)?;
        p32(payload, LOG_HEADER_SEQUENCE_OFFSET, checkpoint.sequence)?;
        p64(payload, LOG_FIRST_SEQUENCE_OFFSET, checkpoint.first)?;
        p64(payload, LOG_LAST_SEQUENCE_OFFSET, checkpoint.last)?;
        p64(payload, LOG_TAIL_SEQUENCE_OFFSET, checkpoint.tail)?;
        let checksum = log_crc32(payload);
        p32(block, LOG_CHECKSUM_OFFSET, checksum)?;
        Ok((Self { checkpoint, ..self }, self.geometry.checkpoint_offset(checkpoint.slot)?))
    }
}

fn ring_read(
    read: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
    geometry: LogGeometry,
    at: u64,
    output: &mut [u8],
) -> Result<()> {
    if !(geometry.data_start..geometry.data_end).contains(&at)
        || output.len() as u64 > geometry.data_end - geometry.data_start
    {
        return Err(Error::InvalidLog);
    }
    let first = output.len().min((geometry.data_end - at) as usize);
    read(at, &mut output[..first])?;
    if first < output.len() {
        read(geometry.data_start, &mut output[first..])?;
    }
    Ok(())
}

/// Visit a complete retained log. Visitors may collect work, but must not
/// execute it until this function has validated every entry and checkpoint.
pub fn visit_log(
    read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    geometry: LogGeometry,
    block: &mut [u8],
    scratch: &mut [u8],
    mut visit: impl FnMut(Record<'_>) -> Result<()>,
) -> Result<LogState> {
    visit_log_positions(read, geometry, block, scratch, |record, _| visit(record))
}

/// Preserve native ring order for durable retirement without retaining every
/// command in memory. As with visit_log, complete validation precedes execution.
pub fn visit_log_positions(
    mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    geometry: LogGeometry,
    block: &mut [u8],
    scratch: &mut [u8],
    mut visit: impl FnMut(Record<'_>, u64) -> Result<()>,
) -> Result<LogState> {
    use core::cmp::Ordering;
    if block.len() != geometry.block_bytes as usize || scratch.len() < LOG_ENVELOPE_BYTES {
        return Err(Error::Truncated);
    }
    let mut selected: Option<LogCheckpoint> = None;
    let mut invalid_checkpoints = 0;
    for slot in 0..geometry.checkpoint_slots {
        read(geometry.checkpoint_offset(slot)?, block)?;
        if block.iter().all(|&byte| byte == 0) {
            continue;
        }
        let checkpoint = match LogCheckpoint::parse(block, slot, geometry) {
            Ok(value) => value,
            Err(Error::Io) => return Err(Error::Io),
            Err(_) => {
                invalid_checkpoints += 1;
                continue;
            }
        };
        if let Some(previous) = selected {
            let mut order = geometry.compare(checkpoint.last, previous.last)?;
            if order == Ordering::Equal {
                order = geometry.compare(checkpoint.first, previous.first)?;
            }
            if order == Ordering::Equal {
                if (checkpoint.pending, checkpoint.tail) != (previous.pending, previous.tail) {
                    return Err(Error::InvalidLog);
                }
                continue;
            }
            if order == Ordering::Less {
                continue;
            }
        }
        selected = Some(checkpoint);
    }
    let checkpoint = selected.ok_or(Error::InvalidLog)?;
    let mut checksummed = checkpoint.checksummed;
    let mut count = 0;
    let mut sequence = checkpoint.first;
    let mut consumed = 0;
    while count < checkpoint.pending {
        let at = sequence & LOG_SEQUENCE_POSITION_MASK;
        ring_read(&mut read, geometry, at, &mut scratch[..LOG_ENVELOPE_BYTES])?;
        let length = u32_at(scratch, LOG_TOTAL_BYTES_OFFSET)? as usize;
        if !(LOG_ENVELOPE_BYTES + LOG_RECORD_PREFIX_BYTES + RECORD_HEADER_BYTES..=MAX_LOG_RECORD_BYTES)
            .contains(&length)
            || length > scratch.len()
        {
            return Err(Error::InvalidLog);
        }
        consumed += length as u64;
        if consumed > geometry.data_end - geometry.data_start {
            return Err(Error::InvalidLog);
        }
        ring_read(&mut read, geometry, at, &mut scratch[..length])?;
        let (payload, crc) = log_payload(&scratch[..length], LOG_RECORD_SIGNATURE)?;
        if u64_at(payload, LOG_RECORD_SEQUENCE_OFFSET)? != sequence {
            return Err(Error::InvalidLog);
        }
        checksummed &= crc;
        visit(Record::parse(payload.get(LOG_RECORD_PREFIX_BYTES..).ok_or(Error::Truncated)?)?, sequence)?;
        count += 1;
        if count == checkpoint.pending {
            if sequence != checkpoint.last {
                return Err(Error::InvalidLog);
            }
        } else {
            sequence = geometry.advance(sequence, length)?;
            if geometry.compare(sequence, checkpoint.last)? == Ordering::Greater {
                return Err(Error::InvalidLog);
            }
        }
    }
    Ok(LogState { geometry, checkpoint, invalid_checkpoints, checksummed })
}

#[cfg(test)]
#[path = "../tests/core/corruption.rs"]
mod tests;
