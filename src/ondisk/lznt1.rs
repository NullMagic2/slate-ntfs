//! Module: ntfs_rs::lznt1
//! Purpose: Encode and decode NTFS compression units as independent LZNT1 chunks.
//! Created: 2026-12-01
//! Architecture: The stream editor owns allocation and gives the codec bounded buffers.

use super::{Error, Result};
const CHUNK: usize = 4096;
const SIGNATURE: u16 = 0x3000;
const PACKED: u16 = 0x8000;
const SIZE_MASK: u16 = 0xfff;
const MIN_MATCH: usize = 3;
const HASH_SLOTS: usize = 256;

fn length_bits(position: usize) -> u32 {
    let distance_bits = usize::BITS - position.saturating_sub(1).leading_zeros();
    u16::BITS - distance_bits.max(4)
}

pub fn decode(mut input: &[u8], output: &mut [u8]) -> Result<()> {
    output.fill(0);
    for chunk in output.chunks_mut(CHUNK) {
        if input.is_empty() {
            break;
        }
        let header = super::bytes::u16_at(input, 0)?;
        if header == 0 {
            break;
        }
        if header & !(PACKED | SIZE_MASK) != SIGNATURE {
            return Err(Error::InvalidAttribute);
        }
        let size = usize::from(header & SIZE_MASK) + 1;
        let (mut src, rest) = input[2..].split_at_checked(size).ok_or(Error::Truncated)?;
        input = rest;
        if header & PACKED == 0 {
            if size != chunk.len() {
                return Err(Error::InvalidAttribute);
            }
            chunk.copy_from_slice(src);
            continue;
        }
        let mut pos = 0;
        while let Some((&flags, tokens)) = src.split_first() {
            src = tokens;
            for bit in 0..u8::BITS {
                if src.is_empty() {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    *chunk.get_mut(pos).ok_or(Error::InvalidAttribute)? = src[0];
                    pos += 1;
                    src = &src[1..];
                } else {
                    let word = usize::from(super::bytes::u16_at(src, 0)?);
                    src = &src[2..];
                    let bits = length_bits(pos);
                    let distance = (word >> bits) + 1;
                    let length = (word & ((1 << bits) - 1)) + MIN_MATCH;
                    if distance > pos || length > chunk.len() - pos {
                        return Err(Error::InvalidAttribute);
                    }
                    for _ in 0..length {
                        chunk[pos] = chunk[pos - distance];
                        pos += 1;
                    }
                }
            }
        }
    }
    Ok(())
}

fn packed(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let mut last = [u16::MAX; HASH_SLOTS];
    let mut used = 0;
    let mut pos = 0;
    while pos < src.len() {
        let flag = used;
        *dst.get_mut(used)? = 0;
        used += 1;
        for bit in 0..u8::BITS {
            if pos == src.len() {
                break;
            }
            let mut length = 0;
            let mut distance = 0;
            let bits = length_bits(pos);
            if let Some(triple) = src.get(pos..pos + MIN_MATCH) {
                let slot = usize::from(triple[0] ^ triple[1].rotate_left(3) ^ triple[2].rotate_left(5));
                let prev = usize::from(last[slot]);
                last[slot] = pos as u16;
                if prev < pos && pos - prev <= 1 << (u16::BITS - bits) {
                    distance = pos - prev;
                    let limit = (src.len() - pos).min((1 << bits) - 1 + MIN_MATCH);
                    while length < limit && src[prev + length] == src[pos + length] {
                        length += 1;
                    }
                }
            }
            if length >= MIN_MATCH {
                let token = (((distance - 1) << bits) | (length - MIN_MATCH)) as u16;
                dst.get_mut(used..used + 2)?.copy_from_slice(&token.to_le_bytes());
                dst[flag] |= 1 << bit;
                used += 2;
                pos += length;
            } else {
                *dst.get_mut(used)? = src[pos];
                used += 1;
                pos += 1;
            }
        }
    }
    Some(used)
}

/// Return None when the unit is better stored as ordinary allocated clusters.
pub fn encode(input: &[u8], output: &mut [u8]) -> Option<usize> {
    let mut used = 0;
    for chunk in input.chunks(CHUNK) {
        let dst = output.get_mut(used + 2..)?;
        let (len, flag) = match packed(chunk, dst.get_mut(..chunk.len().min(dst.len()))?) {
            Some(len) if len < chunk.len() => (len, PACKED),
            _ => {
                dst.get_mut(..chunk.len())?.copy_from_slice(chunk);
                (chunk.len(), 0)
            }
        };
        output[used..used + 2].copy_from_slice(&(SIGNATURE | flag | (len - 1) as u16).to_le_bytes());
        used += 2 + len;
    }
    Some(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_reference_and_invalid_distance() {
        let mut out = [0; CHUNK];
        // One literal followed by a distance-one copy uses bytes just emitted.
        decode(&[3, 0xb0, 2, b'x', 0xfc, 0x0f], &mut out).unwrap();
        assert!(out.iter().all(|&byte| byte == b'x'));
        assert!(decode(&[2, 0xb0, 1, 0, 0], &mut out).is_err());
    }

    #[test]
    fn roundtrip_across_chunk_headers() {
        let mut bytes = [0; CHUNK * 2];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = ((index % 113) ^ (index / CHUNK)) as u8;
        }
        let mut encoded = [0; CHUNK * 2];
        let length = encode(&bytes, &mut encoded).unwrap();
        let mut decoded = [0; CHUNK * 2];
        decode(&encoded[..length], &mut decoded).unwrap();
        assert_eq!(bytes.as_slice(), decoded.as_slice());
    }
}
