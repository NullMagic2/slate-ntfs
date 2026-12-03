//! Module: ntfs_rs::efs
//! Purpose: Build RSA recipient metadata and process AES-256, DESX and 3DES file sectors.
//! Created: 2026-12-01
//! Architecture: The credential provider unwraps the file key. Disk I/O uses
//! the expanded key for one operation, independently of filesystem permissions.

use super::aes::{wipe_bytes, AesKey, Software, BLOCK};
use super::bytes::{range, u32_at};
use super::{Error, Result};
use des::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use md5::{Digest, Md5};

pub const STREAM: &[u8] = b"$\0E\0F\0S\0";
pub const KEY_BYTES: usize = 32;
pub const SECTOR: usize = 512;
pub const MAX_METADATA: usize = 256 * 1024;
pub const FINGERPRINT: usize = 20;
const ARRAY_OFFSETS: [usize; 2] = [64, 68];
const CREDENTIAL_OFFSET: usize = 4;
const WRAPPED_SIZE: usize = 8;
const WRAPPED_OFFSET: usize = 12;
const CREDENTIAL_TYPE: usize = 8;
const CERTIFICATE: u32 = 3;
const THUMB_HEADER_SIZE: usize = 12;
const THUMB_HEADER_OFFSET: usize = 16;
const THUMB_SIZE: usize = 4;
const IV_WORDS: [u64; 2] = [0x5816657be9161312, 0x1989adbe44918961];

pub const GUID_BYTES: usize = 16;
pub const MAX_WRAPPED_KEY: usize = 1024;
const HEADER_BYTES: usize = 84;
const DDF_HEADER: usize = 20;
const CERT_HEADER: usize = 28;
const THUMB_HEADER: usize = 20;
const CERT_BYTES: usize = CERT_HEADER + THUMB_HEADER + FINGERPRINT;
const DDF_ARRAY: usize = HEADER_BYTES + size_of::<u32>();
const WRAPPED_START: usize = DDF_ARRAY + DDF_HEADER + CERT_BYTES;

/// Emit a version-two RSA recipient entry. The caller generates a fresh GUID
/// and wraps a new file key; plaintext key bytes never enter this metadata.
pub(crate) fn new_metadata<I: super::resident_writer::WriteIo>(io: &mut I, out: &mut [u8]) -> Result<usize> {
    use super::bytes::p32;
    let out = out.get_mut(..WRAPPED_START + MAX_WRAPPED_KEY).ok_or(Error::Truncated)?;
    out.fill(0);
    let mut guid = [0; GUID_BYTES];
    let mut hash = [0; FINGERPRINT];
    let n = io.wrap_new_efs(&mut guid, &mut hash, &mut out[WRAPPED_START..])?;
    if n == 0 || n > MAX_WRAPPED_KEY {
        return Err(Error::InvalidAttribute);
    }
    let size = WRAPPED_START + n;
    p32(out, 0, size as u32)?;
    p32(out, 8, 2)?;
    out[16..16 + GUID_BYTES].copy_from_slice(&guid);
    p32(out, ARRAY_OFFSETS[0], HEADER_BYTES as u32)?;
    p32(out, HEADER_BYTES, 1)?;
    let entry = &mut out[DDF_ARRAY..size];
    p32(entry, 0, (size - DDF_ARRAY) as u32)?;
    p32(entry, CREDENTIAL_OFFSET, DDF_HEADER as u32)?;
    p32(entry, WRAPPED_SIZE, n as u32)?;
    p32(entry, WRAPPED_OFFSET, (DDF_HEADER + CERT_BYTES) as u32)?;
    let cert = &mut entry[DDF_HEADER..DDF_HEADER + CERT_BYTES];
    p32(cert, 0, CERT_BYTES as u32)?;
    p32(cert, CREDENTIAL_TYPE, CERTIFICATE)?;
    p32(cert, THUMB_HEADER_SIZE, (THUMB_HEADER + FINGERPRINT) as u32)?;
    p32(cert, THUMB_HEADER_OFFSET, CERT_HEADER as u32)?;
    let thumb = &mut cert[CERT_HEADER..];
    p32(thumb, 0, THUMB_HEADER as u32)?;
    p32(thumb, THUMB_SIZE, FINGERPRINT as u32)?;
    thumb[THUMB_HEADER..].copy_from_slice(&hash);
    Ok(size)
}

pub const AES_256: u32 = 0x6610;
pub const TRIPLE_DES: u32 = 0x6603;
pub const DESX: u32 = 0x6604;
const LEGACY_IV: u64 = 0x169119629891ad13;
const DES_BLOCK: usize = 8;

/// File cipher selected by the algorithm identifier inside the wrapped key.
pub enum FileKey {
    Aes(AesKey),
    TripleDes(des::TdesEde3),
    Desx { des: des::Des, input: u64, output: u64 },
}

impl Drop for FileKey {
    fn drop(&mut self) {
        if let Self::Desx { input, output, .. } = self {
            *input = 0;
            *output = 0;
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl FileKey {
    fn from_raw(algorithm: u32, key: &[u8; KEY_BYTES]) -> Result<Self> {
        match algorithm {
            AES_256 => Ok(Self::Aes(AesKey::new(key)?)),
            TRIPLE_DES => Ok(Self::TripleDes(
                des::TdesEde3::new_from_slice(&key[..3 * DES_BLOCK]).map_err(|_| Error::InvalidAttribute)?,
            )),
            DESX => {
                let seed = &key[..2 * DES_BLOCK];
                let mut schedule = Md5::new().chain_update(seed).chain_update(b"Dan Simon  \0").finalize();
                let mut whitening = Md5::new().chain_update(seed).chain_update(b"Scott Field\0").finalize();
                let mut des_key = [0; DES_BLOCK];
                for (n, pair) in schedule.chunks_exact(DES_BLOCK).enumerate() {
                    for i in 0..4 {
                        des_key[4 * n + i] = pair[i] ^ pair[4 + i];
                    }
                }
                let des = des::Des::new((&des_key).into());
                let output = u64::from_le_bytes(whitening[..DES_BLOCK].try_into().unwrap());
                let input = u64::from_le_bytes(whitening[DES_BLOCK..].try_into().unwrap());
                wipe_bytes(&mut des_key);
                wipe_bytes(&mut schedule);
                wipe_bytes(&mut whitening);
                Ok(Self::Desx { des, input, output })
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn legacy_sector(&self, bytes: &mut [u8], position: u64, decrypt: bool) {
        let mut chain = LEGACY_IV.wrapping_add(position);
        for chunk in bytes.chunks_exact_mut(DES_BLOCK) {
            let source = u64::from_le_bytes(chunk.try_into().unwrap());
            let mut block = (if decrypt { source } else { source ^ chain }).to_le_bytes();
            match self {
                Self::TripleDes(key) if decrypt => key.decrypt_block((&mut block).into()),
                Self::TripleDes(key) => key.encrypt_block((&mut block).into()),
                Self::Desx { des, input, output } => {
                    let (first, last) = if decrypt { (*output, *input) } else { (*input, *output) };
                    block = (u64::from_le_bytes(block) ^ first).to_le_bytes();
                    // EFS DESX applies the inverse DES primitive on encryption.
                    if decrypt {
                        des.encrypt_block((&mut block).into());
                    } else {
                        des.decrypt_block((&mut block).into());
                    }
                    block = (u64::from_le_bytes(block) ^ last).to_le_bytes();
                }
                Self::Aes(_) => unreachable!(),
            }
            let result = u64::from_le_bytes(block);
            chunk.copy_from_slice(&(if decrypt { result ^ chain } else { result }).to_le_bytes());
            chain = if decrypt { source } else { result };
        }
    }
}

pub type Unlock<'a> = dyn FnMut(&[u8], &[u8], &mut [u8; KEY_BYTES]) -> u32 + 'a;

fn field(bytes: &[u8], offset: usize) -> Result<usize> {
    Ok(u32_at(bytes, offset)? as usize)
}

pub fn unlock(metadata: &[u8], provider: &mut Unlock<'_>) -> Result<FileKey> {
    let data = range(metadata, 0, field(metadata, 0)?)?;
    for offset in ARRAY_OFFSETS {
        let start = field(data, offset)?;
        if start == 0 {
            continue;
        }
        let array = data.get(start..).ok_or(Error::InvalidAttribute)?;
        let count = field(array, 0)?;
        let mut entries = array.get(size_of::<u32>()..).ok_or(Error::InvalidAttribute)?;
        for _ in 0..count {
            let (entry, rest) = entries.split_at_checked(field(entries, 0)?).ok_or(Error::InvalidAttribute)?;
            entries = rest;
            let credential = entry.get(field(entry, CREDENTIAL_OFFSET)?..).ok_or(Error::InvalidAttribute)?;
            let credential = range(credential, 0, field(credential, 0)?)?;
            if u32_at(credential, CREDENTIAL_TYPE)? != CERTIFICATE {
                continue;
            }
            let thumb = credential.get(field(credential, THUMB_HEADER_OFFSET)?..).ok_or(Error::InvalidAttribute)?;
            let header = range(thumb, 0, field(credential, THUMB_HEADER_SIZE)?)?;
            if field(header, THUMB_SIZE)? != FINGERPRINT {
                continue;
            }
            let hash = range(thumb, field(header, 0)?, FINGERPRINT)?;
            let wrapped = range(entry, field(entry, WRAPPED_OFFSET)?, field(entry, WRAPPED_SIZE)?)?;
            let mut key = [0; KEY_BYTES];
            let found = provider(hash, wrapped, &mut key);
            let result = (found != 0).then(|| FileKey::from_raw(found, &key));
            wipe_bytes(&mut key);
            if let Some(result) = result {
                return result;
            }
        }
    }
    Err(Error::NotPermitted)
}

pub fn crypt(key: &FileKey, offset: u64, bytes: &mut [u8], decrypt: bool) -> Result<()> {
    if offset % SECTOR as u64 != 0 || bytes.len() % SECTOR != 0 {
        return Err(Error::InvalidAttribute);
    }
    for (index, sector) in bytes.chunks_exact_mut(SECTOR).enumerate() {
        let position = offset.checked_add((index * SECTOR) as u64).ok_or(Error::Overflow)?;
        let FileKey::Aes(key) = key else {
            key.legacy_sector(sector, position, decrypt);
            continue;
        };
        let mut previous = [0; BLOCK];
        for (dst, base) in previous.chunks_exact_mut(size_of::<u64>()).zip(IV_WORDS) {
            dst.copy_from_slice(&base.wrapping_add(position).to_le_bytes());
        }
        for block in sector.chunks_exact_mut(BLOCK) {
            let ciphertext: [u8; BLOCK] = block.try_into().map_err(|_| Error::InvalidAttribute)?;
            if decrypt {
                key.decrypt_blocks(&Software, block);
            }
            for (x, p) in block.iter_mut().zip(previous) {
                *x ^= p;
            }
            if decrypt {
                previous = ciphertext;
            } else {
                key.encrypt_blocks(&Software, block);
                previous.copy_from_slice(block);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_sectors_match_independent_vectors() {
        // The reference ciphertext uses an incrementing key and two sectors
        // of incrementing plaintext. Each sector has its own offset-derived IV.
        const VECTORS: [(u32, [u8; 16], [u8; 16]); 2] = [
            (
                TRIPLE_DES,
                [60, 231, 215, 240, 121, 42, 207, 4, 196, 194, 2, 225, 41, 153, 144, 193],
                [212, 26, 21, 65, 112, 146, 251, 90, 62, 185, 109, 145, 42, 63, 112, 91],
            ),
            (
                DESX,
                [237, 223, 201, 30, 220, 78, 46, 67, 72, 122, 6, 80, 148, 21, 64, 164],
                [191, 227, 90, 229, 168, 112, 135, 83, 190, 113, 64, 85, 89, 57, 166, 251],
            ),
        ];
        for (algorithm, first, second) in VECTORS {
            let raw = core::array::from_fn(|i| i as u8);
            let key = FileKey::from_raw(algorithm, &raw).unwrap();
            let plain: [u8; 2 * SECTOR] = core::array::from_fn(|i| i as u8);
            let mut ciphertext = plain;
            crypt(&key, 0, &mut ciphertext, false).unwrap();
            assert_eq!(&ciphertext[..first.len()], &first);
            assert_eq!(&ciphertext[SECTOR..SECTOR + second.len()], &second);
            crypt(&key, 0, &mut ciphertext, true).unwrap();
            assert_eq!(ciphertext, plain);
        }
    }
}
