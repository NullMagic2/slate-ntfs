//! Module: ntfs_rs::short_names
//! Purpose: Select and publish directory-local DOS names under the volume's 8.3 policy.
//! Created: 2026-12-01
//! Architecture: Namespace writers use the transaction's directory index to reserve an
//! available spelling and publish the paired FILE_NAME and index entry together.

use super::bytes::{u16_at, units};
use super::filename::{
    CODE_UNIT_BYTES, DOS, HEADER_BYTES, NAMESPACE_OFFSET, NAME_LENGTH_OFFSET, POSIX, WIN32, WIN32_AND_DOS,
};
use super::index_tree::{directory_entry, Tree, T_NEW};
use super::mft::{record_layout::LINK_COUNT_OFFSET, ATTR_FILE_NAME};
use super::record_edit;
use super::tx::Tx;
use super::volume::{ReadAt, Volume};
use super::{Error, Result};

const BASE: usize = 8;
const EXTENSION: usize = 3;
const FULL: usize = BASE + 1 + EXTENSION;
const PLAIN_PREFIX: usize = BASE - 2;
const HASH_PREFIX: usize = 2;
const PLAIN_ATTEMPTS: u32 = 4;
const DECIMAL: u32 = 10;
const MAX_SUFFIX: u32 = DECIMAL.pow((BASE - 1) as u32) - 1;
const HEX: &[u8] = b"0123456789ABCDEF";

#[derive(Clone, Copy)]
pub(super) struct Alias {
    bytes: [u8; FULL * CODE_UNIT_BYTES],
    len: usize,
}

impl Alias {
    fn push(&mut self, byte: u8) {
        self.bytes[self.len] = byte;
        self.len += CODE_UNIT_BYTES;
    }
}

fn dos_char(unit: u16) -> Option<u8> {
    let byte = u8::try_from(unit).ok()?;
    if !byte.is_ascii_graphic() || byte == b'.' {
        return None;
    }
    Some(if b"\"*+,/:;<=>?[\\]|".contains(&byte) { b'_' } else { byte.to_ascii_uppercase() })
}

fn fits(name: &[u8]) -> bool {
    let mut base = 0;
    let mut ext = None;
    for unit in units(name) {
        if unit == u16::from(b'.') {
            if ext.is_some() {
                return false;
            }
            ext = Some(0);
        } else {
            if dos_char(unit).is_none_or(|b| u16::from(b) != unit && u16::from(b.to_ascii_lowercase()) != unit) {
                return false;
            }
            *ext.as_mut().unwrap_or(&mut base) += 1;
        }
    }
    (1..=BASE).contains(&base) && ext.is_none_or(|n| (1..=EXTENSION).contains(&n))
}

/// The four hexadecimal digits distinguish crowded prefixes and names with few DOS characters.
fn checksum(name: &[u8]) -> u16 {
    const MULTIPLIER: u16 = 37;
    const MIX: i32 = 314_159_269;
    const MODULUS: u32 = 1_000_000_007;
    let hash = units(name).fold(0u16, |h, c| h.wrapping_mul(MULTIPLIER).wrapping_add(c));
    (i32::from(hash).wrapping_mul(MIX).unsigned_abs() % MODULUS) as u16
}

struct Parts {
    stem: [u8; PLAIN_PREFIX],
    stem_len: usize,
    extension: [u8; EXTENSION],
    ext_len: usize,
    hash: u16,
}

impl Parts {
    fn new(name: &[u8]) -> Self {
        let mut last_dot = None;
        let mut started = false;
        for (i, c) in units(name).enumerate() {
            if c == u16::from(b'.') {
                if started {
                    last_dot = Some(i * CODE_UNIT_BYTES);
                }
            } else {
                started = true;
            }
        }
        let (base, ext) = last_dot.map_or((name, &[][..]), |i| (&name[..i], &name[i + CODE_UNIT_BYTES..]));
        let mut parts =
            Self { stem: [0; PLAIN_PREFIX], stem_len: 0, extension: [0; EXTENSION], ext_len: 0, hash: checksum(name) };
        for c in units(base).filter_map(dos_char).take(PLAIN_PREFIX) {
            parts.stem[parts.stem_len] = c;
            parts.stem_len += 1;
        }
        for c in units(ext).filter_map(dos_char).take(EXTENSION) {
            parts.extension[parts.ext_len] = c;
            parts.ext_len += 1;
        }
        parts
    }

    fn candidate(&self, suffix: u32, hashed: bool) -> Alias {
        let mut prefix = self.stem;
        let mut len = self.stem_len;
        if hashed {
            len = len.min(HASH_PREFIX);
            for nibble in self.hash.to_le_bytes() {
                for digit in [nibble & 0xf, nibble >> 4] {
                    prefix[len] = HEX[usize::from(digit)];
                    len += 1;
                }
            }
        }
        let mut digits = [0; BASE - 1];
        let mut i = digits.len();
        let mut n = suffix;
        loop {
            i -= 1;
            digits[i] = b'0' + (n % DECIMAL) as u8;
            n /= DECIMAL;
            if n == 0 {
                break;
            }
        }
        let mut alias = Alias { bytes: [0; FULL * CODE_UNIT_BYTES], len: 0 };
        for &c in &prefix[..len.min(i)] {
            alias.push(c);
        }
        alias.push(b'~');
        for &c in &digits[i..] {
            alias.push(c);
        }
        if self.ext_len > 0 {
            alias.push(b'.');
            for &c in &self.extension[..self.ext_len] {
                alias.push(c);
            }
        }
        alias
    }
}

fn taken<R: ReadAt>(tx: &mut Tx<'_>, volume: &mut Volume<R>, tree: &Tree, name: &[u8]) -> Result<bool> {
    let mut value = [0; HEADER_BYTES + FULL * CODE_UNIT_BYTES];
    value[NAME_LENGTH_OFFSET] = (name.len() / CODE_UNIT_BYTES) as u8;
    value[NAMESPACE_OFFSET] = DOS;
    value[HEADER_BYTES..HEADER_BYTES + name.len()].copy_from_slice(name);
    directory_entry(0, &value[..HEADER_BYTES + name.len()], tx.temp_mut(T_NEW))?;
    tx.tree_name_taken(volume, tree, T_NEW)
}

pub(super) fn select<R: ReadAt>(
    tx: &mut Tx<'_>,
    volume: &mut Volume<R>,
    tree: &Tree,
    enabled: bool,
    name: &[u8],
    reserved: &[u8],
) -> Result<(u8, Option<Alias>)> {
    if !enabled {
        return Ok((POSIX, None));
    }
    if fits(name) && !taken(tx, volume, tree, name)? {
        return Ok((WIN32_AND_DOS, None));
    }
    let parts = Parts::new(name);
    let mut hashed = parts.stem_len <= HASH_PREFIX;
    let mut suffix = 1;
    while suffix <= MAX_SUFFIX {
        let alias = parts.candidate(suffix, hashed);
        let candidate = &alias.bytes[..alias.len];
        if !super::index_tree::names_equal_ignoring_case(tx.upcase, candidate, reserved)
            && !taken(tx, volume, tree, candidate)?
        {
            return Ok((WIN32, Some(alias)));
        }
        if !hashed && suffix == PLAIN_ATTEMPTS {
            hashed = true;
            suffix = 1;
        } else {
            suffix += 1;
        }
    }
    Err(Error::NoSpace)
}

pub(super) fn publish<R: ReadAt>(
    tx: &mut Tx<'_>,
    volume: &mut Volume<R>,
    tree: &Tree,
    base: usize,
    long: &[u8],
    alias: Option<Alias>,
) -> Result<()> {
    let Some(alias) = alias else {
        return Ok(());
    };
    let mut value = [0; HEADER_BYTES + FULL * CODE_UNIT_BYTES];
    value[..HEADER_BYTES].copy_from_slice(&long[..HEADER_BYTES]);
    value[NAMESPACE_OFFSET] = DOS;
    value[NAME_LENGTH_OFFSET] = (alias.len / CODE_UNIT_BYTES) as u8;
    let used = HEADER_BYTES + alias.len;
    value[HEADER_BYTES..used].copy_from_slice(&alias.bytes[..alias.len]);
    let mut attr = [0; 2 * (HEADER_BYTES + FULL * CODE_UNIT_BYTES)];
    let n = record_edit::build_resident(ATTR_FILE_NAME, &[], &value[..used], &mut attr)?;
    tx.insert_family_name(volume, base, &attr[..n], false)?;
    let links = u16_at(tx.record(base), LINK_COUNT_OFFSET)?.checked_add(1).ok_or(Error::Overflow)?;
    record_edit::p16(tx.record_mut(base), LINK_COUNT_OFFSET, links)?;
    directory_entry(tx.record_reference(base)?, &value[..used], tx.temp_mut(T_NEW))?;
    tx.tree_insert(volume, tree, T_NEW)
}
