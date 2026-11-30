//! Module: ntfs_rs::corruption::tests
//! Purpose: Check complete command payloads, references and trailing contexts.
//! Created: 2026-11-26
//! Architecture: Exercises the shared decoder without executing repairs;
//!     device tests separately verify authorization and durable publication.

use super::*;
use crate::bytes::{p16, p32, p64};
use std::vec;
use std::vec::Vec;

const TEST_REFERENCE: u64 = (7_u64 << 48) | 64;
const TEST_CLUSTER: u64 = 120;
const TEST_SECURITY_ID: u32 = 256;
const TEST_VALUE: &[u8] = b"value";
const INVALID_REFERENCE: u64 = 1_u64 << 32;
const INVALID_CLUSTER: u64 = u32::MAX as u64 + 1;

fn reference() -> Vec<u8> {
    TEST_REFERENCE.to_le_bytes().to_vec()
}

fn attribute() -> Vec<u8> {
    let name = "$I30".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    let mut value = vec![0; ATTRIBUTE_HEADER_BYTES];
    p64(&mut value, 0, TEST_REFERENCE).unwrap();
    value[ATTRIBUTE_NAME_LENGTH_OFFSET] = (name.len() / UTF16_BYTES) as u8;
    value.extend_from_slice(&name);
    value
}

fn extent() -> Vec<u8> {
    let mut value = vec![0; EXTENT_BYTES];
    p64(&mut value, 0, TEST_CLUSTER).unwrap();
    p32(&mut value, EXTENT_COUNT_OFFSET, 1).unwrap();
    value
}

fn reference_list() -> Vec<u8> {
    let mut value = 1_u32.to_le_bytes().to_vec();
    value.extend(reference());
    value
}

fn command_bytes(command: Command) -> Vec<u8> {
    use Command::*;
    let payload = match command {
        NoOp | FullCheck | ProactiveScan => vec![],
        BadRecord | SecurityEntry => reference(),
        OrphanChildren => reference_list(),
        BadFreeClusters => {
            let mut value = TEST_CLUSTER.to_le_bytes().to_vec();
            value.extend_from_slice(&1_u32.to_le_bytes());
            value
        }
        InvalidSecurityId => {
            let mut value = TEST_SECURITY_ID.to_le_bytes().to_vec();
            value.extend(reference_list());
            value
        }
        BreakCycle => reference().repeat(2),
        CrossLink => {
            let mut value = attribute();
            value.extend(extent());
            value.repeat(2)
        }
        BadClusters | IndexOffset | AllocateRecord => {
            let mut value = attribute();
            value.extend(extent());
            if command == IndexOffset {
                value.extend_from_slice(&0_u32.to_le_bytes());
            }
            value
        }
        IndexAttribute | IndexOrder => attribute(),
        IndexSubtree | IndexEntry => {
            let mut value = attribute();
            value.extend_from_slice(&(TEST_VALUE.len() as u16).to_le_bytes());
            value.extend_from_slice(TEST_VALUE);
            value
        }
        Connect => {
            let mut value = attribute();
            value.extend(reference());
            value.extend(reference_list());
            value
        }
        IndexSort => {
            let mut value = attribute();
            value.extend_from_slice(&TEST_CLUSTER.to_le_bytes());
            value.extend_from_slice(&0_u32.to_le_bytes());
            value
        }
        IndexCycle => {
            let mut value = attribute();
            value.extend_from_slice(&1_u32.to_le_bytes());
            value.extend_from_slice(&TEST_CLUSTER.to_le_bytes());
            value
        }
    };
    let mut bytes = vec![0; RECORD_HEADER_BYTES];
    bytes[VERSION_OFFSET] = VERSION;
    p16(&mut bytes, COMMAND_OFFSET, command as u16).unwrap();
    p32(&mut bytes, COMMAND_LENGTH_OFFSET, (COMMAND_HEADER_BYTES + payload.len()) as u32).unwrap();
    bytes.extend(payload);
    let length = bytes.len() as u32;
    p32(&mut bytes, LENGTH_OFFSET, length).unwrap();
    bytes
}

#[test]
fn connect_accepts_empty_worklist_and_rejects_extra_payload() {
    let mut bytes = command_bytes(Command::Connect);
    let count = attribute_end(&bytes, PAYLOAD_OFFSET).unwrap() + FILE_REFERENCE_BYTES;
    bytes.truncate(count + COUNT_BYTES);
    p32(&mut bytes, count, 0).unwrap();
    let length = bytes.len();
    p32(&mut bytes, LENGTH_OFFSET, length as u32).unwrap();
    p32(&mut bytes, COMMAND_LENGTH_OFFSET, (length - COMMAND_OFFSET) as u32).unwrap();
    let request = Record::parse(&bytes).unwrap().connect().unwrap().unwrap();
    assert_eq!(request.references().count(), 0);
    let prior = attribute_end(&bytes, PAYLOAD_OFFSET).unwrap();
    p64(&mut bytes, prior, INVALID_REFERENCE).unwrap();
    assert!(Record::parse(&bytes).is_err());
    p64(&mut bytes, prior, CONNECT_CURRENT_PARENT).unwrap();
    bytes.push(1);
    let length = bytes.len();
    p32(&mut bytes, LENGTH_OFFSET, length as u32).unwrap();
    p32(&mut bytes, COMMAND_LENGTH_OFFSET, (length - COMMAND_OFFSET) as u32).unwrap();
    assert!(Record::parse(&bytes).is_err());
}

#[test]
fn orphan_children_accepts_empty_worklist_and_rejects_extra_payload() {
    let mut bytes = command_bytes(Command::OrphanChildren);
    bytes.truncate(PAYLOAD_OFFSET + COUNT_BYTES);
    p32(&mut bytes, PAYLOAD_OFFSET, 0).unwrap();
    let length = bytes.len();
    p32(&mut bytes, LENGTH_OFFSET, length as u32).unwrap();
    p32(&mut bytes, COMMAND_LENGTH_OFFSET, (length - COMMAND_OFFSET) as u32).unwrap();
    assert_eq!(Record::parse(&bytes).unwrap().orphan_children().unwrap().unwrap().count(), 0);
    bytes.push(0);
    let length = bytes.len();
    p32(&mut bytes, LENGTH_OFFSET, length as u32).unwrap();
    p32(&mut bytes, COMMAND_LENGTH_OFFSET, (length - COMMAND_OFFSET) as u32).unwrap();
    assert!(Record::parse(&bytes).is_err());
}

#[test]
fn all_twenty_commands_validate_complete_payloads() {
    for code in Command::NoOp as u16..=Command::IndexCycle as u16 {
        let command = Command::from_code(code).unwrap();
        let bytes = command_bytes(command);
        let record = Record::parse(&bytes).unwrap();
        assert_eq!(record.command, Some(command));
        assert_eq!(record.bytes(), bytes);
        assert_eq!(record.record_reference().unwrap(), (command == Command::BadRecord).then_some(TEST_REFERENCE));
        if let Some(sides) = record.cross_link().unwrap() {
            assert_eq!(command, Command::CrossLink);
            for side in sides {
                assert_eq!(side.reference, TEST_REFERENCE);
                assert_eq!(side.kind, 0);
                assert_eq!(side.name, crate::index_tree::I30);
                assert_eq!((side.vcn, side.lcn, side.clusters), (TEST_CLUSTER, 0, 1));
            }
        } else {
            assert_ne!(command, Command::CrossLink);
        }
        if let Some(references) = record.orphan_children().unwrap() {
            assert_eq!(command, Command::OrphanChildren);
            assert_eq!(references.collect::<Result<Vec<_>>>().unwrap(), vec![TEST_REFERENCE]);
        } else {
            assert_ne!(command, Command::OrphanChildren);
        }
        let index_command = matches!(
            command,
            Command::IndexAttribute
                | Command::IndexSubtree
                | Command::IndexOffset
                | Command::IndexEntry
                | Command::IndexOrder
                | Command::IndexSort
                | Command::IndexCycle
        );
        if let Some(request) = record.index_request().unwrap() {
            assert!(index_command);
            assert_eq!(request.reference, TEST_REFERENCE);
            assert_eq!(request.name, crate::index_tree::I30);
        } else {
            assert!(!index_command);
        }
        if let Some(request) = record.break_cycle().unwrap() {
            assert_eq!(command, Command::BreakCycle);
            assert_eq!(request.child_reference, TEST_REFERENCE);
            assert_eq!(request.parent_reference, TEST_REFERENCE);
        } else {
            assert_ne!(command, Command::BreakCycle);
        }
        if let Some(request) = record.connect().unwrap() {
            assert_eq!(command, Command::Connect);
            assert_eq!(request.parent_reference, TEST_REFERENCE);
            assert_eq!(request.target_reference, TEST_REFERENCE);
            assert_eq!(request.name, crate::index_tree::I30);
            assert_eq!(request.references().collect::<Result<Vec<_>>>().unwrap(), vec![TEST_REFERENCE]);
        } else {
            assert_ne!(command, Command::Connect);
        }
        if let Some(request) = record.allocation().unwrap() {
            assert_eq!(command, Command::AllocateRecord);
            assert_eq!(request.reference, TEST_REFERENCE);
            assert_eq!(request.kind, 0);
            assert_eq!(request.name, crate::index_tree::I30);
            assert_eq!(request.vcn, TEST_CLUSTER);
            assert_eq!(request.lcn, 0);
            assert_eq!(request.clusters, 1);
        } else {
            assert_ne!(command, Command::AllocateRecord);
        }
        if let Some(request) = record.surface().unwrap() {
            assert!(matches!(command, Command::BadClusters | Command::BadFreeClusters));
            assert_eq!(request.start, TEST_CLUSTER);
            assert_eq!(request.clusters, 1);
            if let Some((reference, _, name)) = request.attribute {
                assert_eq!(command, Command::BadClusters);
                assert_eq!(reference, TEST_REFERENCE);
                assert_eq!(name, crate::index_tree::I30);
            } else {
                assert_eq!(command, Command::BadFreeClusters);
            }
        } else {
            assert!(!command.requires_surface_recovery());
        }
        if let Some(request) = record.index_order().unwrap() {
            assert_eq!(command, Command::IndexOrder);
            assert_eq!(request.reference, TEST_REFERENCE);
            assert_eq!(request.name, crate::index_tree::I30);
        } else {
            assert_ne!(command, Command::IndexOrder);
        }
        if let Some(request) = record.invalid_security_id().unwrap() {
            assert_eq!(command, Command::InvalidSecurityId);
            assert_eq!(request.security_id, TEST_SECURITY_ID);
            assert_eq!(request.references().collect::<Result<Vec<_>>>().unwrap(), vec![TEST_REFERENCE]);
        } else {
            assert_ne!(command, Command::InvalidSecurityId);
        }
        for end in 0..bytes.len() {
            assert!(Record::parse(&bytes[..end]).is_err(), "{command:?}, length={end}");
        }
    }
}

#[test]
fn command_lengths_cannot_consume_contexts_or_next_records() {
    let mut bytes = command_bytes(Command::IndexEntry);
    let original = bytes.clone();
    for size in [0, COMMAND_HEADER_BYTES - 1, bytes.len(), u32::MAX as usize] {
        p32(&mut bytes, COMMAND_LENGTH_OFFSET, size as u32).unwrap();
        assert!(Record::parse(&bytes).is_err());
    }
    bytes = original;
    bytes.push(0);
    let length = bytes.len() as u32;
    p32(&mut bytes, LENGTH_OFFSET, length).unwrap();
    assert!(Record::parse(&bytes).is_err());
}

#[test]
fn invalid_references_extent_bounds_and_empty_arrays_are_rejected() {
    let mut record = command_bytes(Command::BadRecord);
    p64(&mut record, PAYLOAD_OFFSET, INVALID_REFERENCE).unwrap();
    assert!(Record::parse(&record).is_err());
    let mut record = command_bytes(Command::OrphanChildren);
    p32(&mut record, PAYLOAD_OFFSET, 0).unwrap();
    assert!(Record::parse(&record).is_err());
    let mut record = command_bytes(Command::BadFreeClusters);
    p64(&mut record, PAYLOAD_OFFSET, INVALID_CLUSTER).unwrap();
    assert!(Record::parse(&record).is_err());
    let mut record = command_bytes(Command::CrossLink);
    let first = attribute_end(&record, PAYLOAD_OFFSET).unwrap();
    p64(&mut record, first, INVALID_CLUSTER).unwrap();
    assert!(Record::parse(&record).is_err());
    p64(&mut record, first, u64::MAX).unwrap();
    p32(&mut record, first + EXTENT_COUNT_OFFSET, 0).unwrap();
    assert!(Record::parse(&record).is_err());
    let second = attribute_end(&record, first + EXTENT_BYTES).unwrap();
    p64(&mut record, second, u64::MAX).unwrap();
    p32(&mut record, second + EXTENT_COUNT_OFFSET, 0).unwrap();
    assert!(Record::parse(&record).is_ok());
}

#[test]
fn flags_and_nonzero_attribute_names_are_validated() {
    for flags in [FLAGS_EXCLUSIVE_REPAIR, FLAGS_EXCLUSIVE_OUTCOME, FLAGS_REQUIRE_SELF_HEALING, FLAGS_REQUIRE_VERIFIED] {
        let mut bytes = command_bytes(Command::IndexAttribute);
        p16(&mut bytes, FLAGS_OFFSET, flags).unwrap();
        assert!(Record::parse(&bytes).is_err());
    }
    let mut bytes = command_bytes(Command::IndexAttribute);
    p16(&mut bytes, PAYLOAD_OFFSET + ATTRIBUTE_HEADER_BYTES, 0).unwrap();
    assert!(Record::parse(&bytes).is_err());
}

#[test]
fn every_trailing_context_is_checked() {
    let mut bytes = command_bytes(Command::FullCheck);
    let mut context = vec![0; STRING_CONTEXT_HEADER_BYTES];
    p16(&mut context, STRING_CONTEXT_COUNT_OFFSET, 1).unwrap();
    context.extend_from_slice(&1_u16.to_le_bytes());
    context.push(b'A');
    let length = context.len() as u16;
    p16(&mut context, CONTEXT_LENGTH_OFFSET, length).unwrap();
    bytes.extend(context);
    let mut unknown = vec![0; CONTEXT_HEADER_BYTES];
    p16(&mut unknown, 0, u16::MAX).unwrap();
    p16(&mut unknown, CONTEXT_LENGTH_OFFSET, CONTEXT_HEADER_BYTES as u16).unwrap();
    bytes.extend(unknown);
    let length = bytes.len() as u32;
    p32(&mut bytes, LENGTH_OFFSET, length).unwrap();
    assert!(Record::parse(&bytes).is_ok());
    let last = bytes.len() - CONTEXT_HEADER_BYTES;
    p16(&mut bytes, last + CONTEXT_LENGTH_OFFSET, 0).unwrap();
    assert!(Record::parse(&bytes).is_err());
}

#[test]
fn unknown_commands_are_framed_but_never_assumed_supported() {
    let mut bytes = command_bytes(Command::NoOp);
    p16(&mut bytes, COMMAND_OFFSET, u16::MAX).unwrap();
    let record = Record::parse(&bytes).unwrap();
    assert_eq!(record.command, None);
    assert_eq!(record.code, u16::MAX);
}

const TEST_LOG_BLOCK: usize = 4096;
const TEST_LOG_SLOTS: u32 = 8;
const TEST_LOG_BLOCKS: usize = 16;

fn envelope(signature: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; LOG_ENVELOPE_BYTES];
    bytes[..signature.len()].copy_from_slice(signature);
    p32(&mut bytes, LOG_TOTAL_BYTES_OFFSET, (LOG_ENVELOPE_BYTES + payload.len()) as u32).unwrap();
    p32(&mut bytes, LOG_PAYLOAD_OFFSET, LOG_ENVELOPE_BYTES as u32).unwrap();
    p32(&mut bytes, LOG_CHECKSUM_KIND_OFFSET, LOG_CHECKSUM_CRC32).unwrap();
    p32(&mut bytes, LOG_CHECKSUM_OFFSET, log_crc32(payload)).unwrap();
    bytes.extend_from_slice(payload);
    bytes
}

fn seed_log(commands: &[Command], wrapped: bool) -> Vec<u8> {
    const WRAP_TAIL_BYTES: u64 = 30;
    let mut bytes = vec![0; TEST_LOG_BLOCK * TEST_LOG_BLOCKS];
    bytes[..LOG_SIGNATURE.len()].copy_from_slice(LOG_SIGNATURE);
    p16(&mut bytes, LOG_VERSION_OFFSET, u16::from(VERSION)).unwrap();
    p32(&mut bytes, LOG_BLOCK_BYTES_OFFSET, TEST_LOG_BLOCK as u32).unwrap();
    p32(&mut bytes, LOG_SLOTS_OFFSET, TEST_LOG_SLOTS).unwrap();
    let checksum = log_crc32(&bytes[..LOG_CHECKSUM_OFFSET]);
    p32(&mut bytes, LOG_CHECKSUM_OFFSET, checksum).unwrap();
    let geometry = LogGeometry::parse(&bytes[..LOG_SUPER_BYTES], bytes.len() as u64).unwrap();
    let mut sequence = if wrapped {
        (u64::from(u16::MAX) << LOG_SEQUENCE_GENERATION_SHIFT) | (geometry.data_end - WRAP_TAIL_BYTES)
    } else {
        (1_u64 << LOG_SEQUENCE_GENERATION_SHIFT) | geometry.data_start
    };
    let first = sequence;
    let mut last = sequence;
    for &command in commands {
        let mut payload = vec![0; LOG_RECORD_PREFIX_BYTES];
        p64(&mut payload, LOG_RECORD_SEQUENCE_OFFSET, sequence).unwrap();
        payload.extend(command_bytes(command));
        let raw = envelope(LOG_RECORD_SIGNATURE, &payload);
        let at = (sequence & LOG_SEQUENCE_POSITION_MASK) as usize;
        let before_wrap = raw.len().min(geometry.data_end as usize - at);
        bytes[at..at + before_wrap].copy_from_slice(&raw[..before_wrap]);
        let restart = geometry.data_start as usize;
        bytes[restart..restart + raw.len() - before_wrap].copy_from_slice(&raw[before_wrap..]);
        last = sequence;
        sequence = geometry.advance(sequence, raw.len()).unwrap();
    }
    let mut payload = vec![0; LOG_CHECKPOINT_PAYLOAD_BYTES];
    p32(&mut payload, LOG_PENDING_OFFSET, commands.len() as u32).unwrap();
    p32(&mut payload, LOG_HEADER_SEQUENCE_OFFSET, 1).unwrap();
    p64(&mut payload, LOG_FIRST_SEQUENCE_OFFSET, first).unwrap();
    p64(&mut payload, LOG_LAST_SEQUENCE_OFFSET, last).unwrap();
    p64(&mut payload, LOG_TAIL_SEQUENCE_OFFSET, sequence).unwrap();
    let raw = envelope(LOG_CHECKPOINT_SIGNATURE, &payload);
    bytes[TEST_LOG_BLOCK..TEST_LOG_BLOCK + raw.len()].copy_from_slice(&raw);
    bytes
}

fn inspect_log(bytes: &[u8]) -> Result<(LogState, Vec<Command>)> {
    let geometry = LogGeometry::parse(bytes, bytes.len() as u64)?;
    let mut commands = Vec::new();
    let state = visit_log(
        |offset, output| {
            output.copy_from_slice(range(bytes, offset as usize, output.len())?);
            Ok(())
        },
        geometry,
        &mut vec![0; geometry.block_bytes as usize],
        &mut vec![0; MAX_LOG_RECORD_BYTES],
        |record| {
            commands.push(record.command.ok_or(Error::Unsupported)?);
            Ok(())
        },
    )?;
    Ok((state, commands))
}

#[test]
fn log_crc_and_geometry_reject_overflow_and_wrong_authority() {
    const CRC_CONTROL: u32 = 0xcbf4_3926;
    assert_eq!(log_crc32(b"123456789"), CRC_CONTROL);
    let mut bytes = seed_log(&[Command::NoOp], false);
    let geometry = LogGeometry::parse(&bytes, bytes.len() as u64).unwrap();
    assert_eq!(geometry.checkpoint_offset(0).unwrap(), TEST_LOG_BLOCK as u64);
    assert_eq!(geometry.checkpoint_offset(1).unwrap(), geometry.data_end);
    assert!(geometry.checkpoint_offset(TEST_LOG_SLOTS).is_err());
    p32(&mut bytes, LOG_SLOTS_OFFSET, u32::MAX).unwrap();
    let checksum = log_crc32(&bytes[..LOG_CHECKSUM_OFFSET]);
    p32(&mut bytes, LOG_CHECKSUM_OFFSET, checksum).unwrap();
    assert!(LogGeometry::parse(&bytes, bytes.len() as u64).is_err());
}

#[test]
fn native_log_visits_wrapped_records_and_generation_rollover() {
    for wrapped in [false, true] {
        let bytes = seed_log(&[Command::NoOp, Command::FullCheck], wrapped);
        let (state, commands) = inspect_log(&bytes).unwrap();
        assert_eq!(commands, [Command::NoOp, Command::FullCheck]);
        assert_eq!(state.checkpoint.pending, 2);
        assert_eq!(state.invalid_checkpoints, 0);
        assert!(state.checksummed);
    }
}

#[test]
fn native_log_acknowledges_to_the_next_alternating_checkpoint() {
    for wrapped in [false, true] {
        let mut bytes = seed_log(&[Command::NoOp, Command::FullCheck], wrapped);
        let (state, _) = inspect_log(&bytes).unwrap();
        let mut block = vec![0; TEST_LOG_BLOCK];
        assert_eq!(state.acknowledge(&mut block), Err(Error::Unsupported));
        let (remaining, offset) = state.acknowledge_next(Some(state.checkpoint.last), 1, &mut block).unwrap();
        assert_eq!(offset, state.geometry.data_end);
        bytes[offset as usize..offset as usize + block.len()].copy_from_slice(&block);
        let (partial, commands) = inspect_log(&bytes).unwrap();
        assert_eq!(commands, [Command::FullCheck]);
        assert_eq!(partial.checkpoint, remaining.checkpoint);
        let (_, offset) = remaining.acknowledge_next(None, 2, &mut block).unwrap();
        bytes[offset as usize..offset as usize + block.len()].copy_from_slice(&block);
        let (empty, commands) = inspect_log(&bytes).unwrap();
        assert!(commands.is_empty());
        assert_eq!(empty.checkpoint.pending, 0);
        assert_eq!(empty.checkpoint.slot, 2);
        assert_eq!(empty.checkpoint.sequence, 2);
        assert!(empty.acknowledge(&mut block).unwrap().is_none());
    }
}

#[test]
fn native_log_refuses_checksum_damage_and_unverified_acknowledgement() {
    let mut bytes = seed_log(&[Command::NoOp], false);
    let (state, _) = inspect_log(&bytes).unwrap();
    let at = state.geometry.data_start as usize;
    bytes[at + LOG_CHECKSUM_OFFSET] ^= 1;
    assert!(inspect_log(&bytes).is_err());
    bytes[at + LOG_CHECKSUM_OFFSET] ^= 1;
    p32(&mut bytes, at + LOG_CHECKSUM_KIND_OFFSET, LOG_CHECKSUM_NONE).unwrap();
    let (legacy, _) = inspect_log(&bytes).unwrap();
    assert!(!legacy.checksummed);
    assert_eq!(legacy.acknowledge(&mut vec![0; TEST_LOG_BLOCK]), Err(Error::Unsupported));
}

#[test]
fn native_log_retires_batches_across_checkpoint_and_generation_wrap() {
    for wrapped in [false, true] {
        let commands = vec![Command::NoOp; TEST_LOG_SLOTS as usize + 3];
        let mut bytes = seed_log(&commands, wrapped);
        let geometry = LogGeometry::parse(&bytes, bytes.len() as u64).unwrap();
        let mut positions = Vec::new();
        let mut block = vec![0; TEST_LOG_BLOCK];
        let mut state = visit_log_positions(
            |offset, output| {
                output.copy_from_slice(&bytes[offset as usize..offset as usize + output.len()]);
                Ok(())
            },
            geometry,
            &mut block,
            &mut vec![0; MAX_LOG_RECORD_BYTES],
            |_, position| {
                positions.push(position);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(state.acknowledge_next(None, 1, &mut block).unwrap_err(), Error::InvalidLog);
        assert_eq!(state.acknowledge_next(Some(positions[0]), 1, &mut block).unwrap_err(), Error::InvalidLog);
        assert_eq!(state.acknowledge_next(Some(positions[1]), 0, &mut block).unwrap_err(), Error::Unsupported);
        for number in 0..commands.len() {
            let (advanced, offset) =
                state.acknowledge_next(positions.get(number + 1).copied(), number as u32 + 1, &mut block).unwrap();
            bytes[offset as usize..offset as usize + block.len()].copy_from_slice(&block);
            let (observed, remaining) = inspect_log(&bytes).unwrap();
            assert_eq!(observed.checkpoint, advanced.checkpoint);
            assert_eq!(remaining.len(), commands.len() - number - 1);
            state = advanced;
        }
        assert_eq!(state.checkpoint.pending, 0);
        assert_eq!(state.checkpoint.sequence, commands.len() as u32);
    }
}

#[test]
fn native_log_conflicts_and_bad_checkpoint_fallback_cannot_publish() {
    let mut bytes = seed_log(&[Command::NoOp], false);
    let (state, _) = inspect_log(&bytes).unwrap();
    let other = state.geometry.checkpoint_offset(1).unwrap() as usize;
    let mut header = bytes[TEST_LOG_BLOCK..TEST_LOG_BLOCK * 2].to_vec();
    header[LOG_CHECKSUM_OFFSET] ^= 1;
    bytes[other..other + header.len()].copy_from_slice(&header);
    let (damaged, _) = inspect_log(&bytes).unwrap();
    assert_eq!(damaged.invalid_checkpoints, 1);
    assert_eq!(damaged.acknowledge(&mut header), Err(Error::Unsupported));
    header = bytes[TEST_LOG_BLOCK..TEST_LOG_BLOCK * 2].to_vec();
    p64(&mut header, LOG_ENVELOPE_BYTES + LOG_TAIL_SEQUENCE_OFFSET, state.checkpoint.tail + 1).unwrap();
    let checksum = log_crc32(&header[LOG_ENVELOPE_BYTES..LOG_CHECKPOINT_BYTES]);
    p32(&mut header, LOG_CHECKSUM_OFFSET, checksum).unwrap();
    bytes[other..other + header.len()].copy_from_slice(&header);
    assert!(inspect_log(&bytes).is_err());
}

#[test]
fn native_log_propagates_io_errors_without_accepting_an_older_checkpoint() {
    let bytes = seed_log(&[Command::NoOp], false);
    let geometry = LogGeometry::parse(&bytes, bytes.len() as u64).unwrap();
    let error = visit_log(
        |_, _| Err(Error::Io),
        geometry,
        &mut vec![0; TEST_LOG_BLOCK],
        &mut vec![0; MAX_LOG_RECORD_BYTES],
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(error, Error::Io);
}

#[test]
#[ignore = "requires SLATE_NATIVE_CORRUPT_LOG and SLATE_NATIVE_CORRUPT_ACK native captures"]
fn native_log_checkpoint_matches_native_acknowledgement() {
    let mut bytes = std::fs::read(std::env::var_os("SLATE_NATIVE_CORRUPT_LOG").unwrap()).unwrap();
    let expected = std::fs::read(std::env::var_os("SLATE_NATIVE_CORRUPT_ACK").unwrap()).unwrap();
    let (state, commands) = inspect_log(&bytes).unwrap();
    assert_eq!(commands, [Command::BadRecord]);
    let mut block = vec![0; state.geometry.block_bytes as usize];
    let offset = state.acknowledge(&mut block).unwrap().unwrap() as usize;
    bytes[offset..offset + block.len()].copy_from_slice(&block);
    assert!(bytes == expected, "acknowledgement differs from the retained native output");
    let (settled, commands) = inspect_log(&bytes).unwrap();
    assert!(commands.is_empty());
    assert_eq!(settled.checkpoint.pending, 0);
}
