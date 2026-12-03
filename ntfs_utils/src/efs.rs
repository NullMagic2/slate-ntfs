//! Module: ntfs_utils::efs
//! Purpose: Transfer an encrypted file on an offline image with a user-supplied recipient key.
//! Created: 2026-12-01
//! Architecture: The caller owns the descriptors and private key. Reads and copy-on-write
//! stream replacements use the same volume engine as mounted files.

use ntfs_rs::{
    aes::wipe_bytes,
    boot::BootSector,
    efs, encoded_stream,
    mft::{self, MftRecord, ATTR_DATA},
    resident_writer::{WriteIo, Writer, METADATA_SCRATCH_BYTES},
    std_info,
    tx::RECORD_IMAGE,
    volume::{mft_space_bytes, ReadAt, Volume},
    Error, Result,
};
use std::{
    ffi::CStr,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{BorrowedFd, RawFd},
        unix::fs::FileExt,
    },
};

type Unlock = unsafe extern "C" fn(*const u8, *const u8, usize, *mut u8) -> bool;

type Wrap = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8, usize) -> usize;
type UnlockAlgorithm = unsafe extern "C" fn(*const u8, *const u8, usize, *mut u8) -> u32;
enum Recipient {
    Aes(Unlock),
    Any(UnlockAlgorithm),
}
struct Image(File, Recipient, Option<Wrap>);

impl ReadAt for Image {
    fn read_exact_at(&mut self, pos: u64, bytes: &mut [u8]) -> Result<()> {
        self.0.read_exact_at(bytes, pos).map_err(|_| Error::Io)
    }
    fn unwrap_efs_algorithm(&mut self, hash: &[u8], wrapped: &[u8], key: &mut [u8; efs::KEY_BYTES]) -> u32 {
        // SAFETY: unlock receives these buffers only for this synchronous call.
        unsafe {
            match self.1 {
                Recipient::Aes(f) => {
                    if f(hash.as_ptr(), wrapped.as_ptr(), wrapped.len(), key.as_mut_ptr()) {
                        efs::AES_256
                    } else {
                        0
                    }
                }
                Recipient::Any(f) => f(hash.as_ptr(), wrapped.as_ptr(), wrapped.len(), key.as_mut_ptr()),
            }
        }
    }
}
impl WriteIo for Image {
    fn wrap_new_efs(
        &mut self,
        id: &mut [u8; efs::GUID_BYTES],
        hash: &mut [u8; efs::FINGERPRINT],
        out: &mut [u8],
    ) -> Result<usize> {
        let wrap = self.2.ok_or(Error::NotPermitted)?;
        // SAFETY: the callback receives three writable slices for this call alone.
        Ok(unsafe { wrap(id.as_mut_ptr(), hash.as_mut_ptr(), out.as_mut_ptr(), out.len()) })
    }
    fn write_at(&mut self, pos: u64, bytes: &[u8]) -> Result<()> {
        self.0.write_all_at(bytes, pos).map_err(|_| Error::Io)
    }
    fn flush(&mut self) -> Result<()> {
        self.0.sync_all().map_err(|_| Error::Io)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum Operation {
    Read = 0,
    Replace = 1,
    Create = 2,
    CreateFile = 3,
    CreateDirectory = 4,
}

fn transfer(image: &mut Image, path: &str, stream: &[u8], pipe: &mut File, operation: Operation) -> io::Result<()> {
    if !image.0.metadata()?.is_file() {
        return Err(io::Error::other("requires a regular offline image"));
    }
    let mut sector = [0; 512];
    image.read_exact_at(0, &mut sector)?;
    let boot = BootSector::parse(&sector)?;
    let mut volume = Volume::new(&mut *image, boot)?;
    let mut storage = vec![0; mft_space_bytes(boot.record_bytes as usize)];
    let mft = volume.load_mft(&mut storage)?;
    let mut scratch = vec![0; METADATA_SCRATCH_BYTES];
    let mut raw = vec![0; boot.record_bytes as usize];
    let mut resolved = vec![0; RECORD_IMAGE];
    let mut number = mft::system_record::ROOT;
    let mut seq = None;
    let creating = matches!(operation, Operation::CreateFile | Operation::CreateDirectory);
    let (target, child) = if creating {
        let (parent, name) = path.rsplit_once('/').ok_or(io::ErrorKind::InvalidInput)?;
        if name.is_empty() || matches!(name, "." | "..") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        (parent, name)
    } else {
        (path, "")
    };
    let path = target.trim_start_matches('/');
    if target.ends_with('/') && !path.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut parts = path.split_terminator('/');
    let reference;
    loop {
        volume.read_mft_record(&mft, number, &mut raw)?;
        let base = MftRecord::parse(&mut raw, boot.bytes_per_sector)?;
        if seq.is_some_and(|s| base.sequence_number() != Ok(s)) {
            return Err(Error::InvalidRecord.into());
        }
        volume.resolve_record_streams_at(&mft, number, &base, &mut resolved, &mut scratch)?;
        let record = MftRecord::from_decoded(&resolved)?;
        let Some(part) = parts.next() else {
            if creating && record.flags()? != 3 {
                return Err(io::ErrorKind::NotADirectory.into());
            }
            if !creating && (record.flags()? != 1 || std_info::read(&record)?.attributes & std_info::ENCRYPTED == 0) {
                return Err(io::Error::other("expected an existing EFS-encrypted regular file"));
            }
            reference = mft::file_reference(number, record.sequence_number()?)?;
            break;
        };
        if part.is_empty() || matches!(part, "." | "..") || record.flags()? != 3 {
            return Err(io::Error::other("invalid image path"));
        }
        let mut found = None;
        volume.visit_directory(&record, &mut scratch, |entry| {
            if entry.name.code_units().eq(part.encode_utf16()) && found.replace(entry.file_reference).is_some() {
                return Err(Error::InvalidIndex);
            }
            Ok(())
        })?;
        let child = found.ok_or(io::ErrorKind::NotFound)?;
        number = mft::reference_number(child);
        seq = Some(mft::reference_sequence(child));
    }
    let record = MftRecord::from_decoded(&resolved)?;
    let parent_sd;
    let mut descriptor = Vec::new();
    let mut size = 0;
    let data = if creating {
        use ntfs_rs::{security, security_create, security_store};
        let mut parent = vec![0; security::MAX_STORED_DESCRIPTOR];
        let inherited =
            security_store::read_descriptor(&mut volume, &mft, &record, &mut raw, &mut scratch, &mut parent)?;
        // Offline creation uses the caller's Unix user and group SIDs, and
        // inherits applicable Windows access and audit entries from the parent.
        let unix_sid = |kind: u8, id: u32| {
            let mut sid = [1, 2, 0, 0, 0, 0, 0, 22, kind, 0, 0, 0, 0, 0, 0, 0];
            sid[12..].copy_from_slice(&id.to_le_bytes());
            sid
        };
        let directory = operation == Operation::CreateDirectory;
        descriptor.resize(security::MAX_STORED_DESCRIPTOR, 0);
        let used = security_create::descriptor(
            inherited.raw(),
            &unix_sid(1, unsafe { libc::geteuid() }),
            &unix_sid(2, unsafe { libc::getegid() }),
            if directory { 0o700 } else { 0o600 },
            directory,
            &mut descriptor,
        )?;
        parent_sd = &descriptor[..used];
        None
    } else {
        parent_sd = &[][..];
        let attr = record.stream(ATTR_DATA, if operation == Operation::Create { &[] } else { stream })?;
        encoded_stream::read(&mut volume, &record, attr, 0, &mut [], &mut scratch, true)?;
        size = attr.data_size()?;
        Some(attr)
    };
    let mut bytes = vec![0; encoded_stream::MAX_UNIT];
    let mut pos = 0;
    let result = if operation != Operation::Read {
        drop(volume);
        (|| {
            let mut writer = Writer::BLANK;
            writer.prepare_in(image, boot, &mut scratch, |_| {})?;
            writer.initialize(image, &mut scratch)?;
            let reference = if creating {
                use ntfs_rs::file_lifecycle::NodeKind;
                let directory = operation == Operation::CreateDirectory;
                let kind = if directory { NodeKind::EncryptedDirectory } else { NodeKind::EncryptedFile };
                let timestamp = image.change_time()?;
                let new =
                    writer.create_node(image, reference, child, kind, parent_sd, timestamp, None, &[], &mut scratch)?;
                if directory {
                    writer.finish(image, &mut scratch)?;
                    return Ok(());
                }
                new
            } else {
                reference
            };
            if operation == Operation::Create {
                writer.create_efs_stream(image, reference, stream, &mut scratch)?;
            }
            loop {
                let n = pipe.read(&mut bytes)?;
                if n == 0 {
                    break;
                }
                writer.write_stream(image, reference, stream, pos, &bytes[..n], &mut scratch)?;
                pos += n as u64;
            }
            writer.resize_stream(image, reference, stream, pos, &mut scratch)?;
            writer.finish(image, &mut scratch)?;
            Ok(())
        })()
    } else {
        (|| {
            let data = data.ok_or(Error::InvalidAttribute)?;
            while pos < size {
                let n = (size - pos).min(bytes.len() as u64) as usize;
                encoded_stream::read(&mut volume, &record, data, pos, &mut bytes[..n], &mut scratch, true)?;
                pipe.write_all(&bytes[..n])?;
                pos += n as u64;
            }
            Ok(())
        })()
    };
    wipe_bytes(&mut bytes);
    result
}

/// SAFETY: Both descriptors and the NUL-terminated path are live throughout this call.
/// For writes, the image is an exclusively held working copy. The callback fills a
/// 32-byte key only when its own certificate matches the 20-byte fingerprint.
#[no_mangle]
pub unsafe extern "C" fn ntfs_utils_efs_transfer(
    image: RawFd,
    path: *const libc::c_char,
    pipe: RawFd,
    write: bool,
    unlock: Option<Unlock>,
    message: *mut libc::c_char,
    length: usize,
) -> i32 {
    // SAFETY: The existing ABI selects the unnamed stream with a null name.
    unsafe {
        ntfs_utils_efs_transfer_stream(image, path, std::ptr::null(), pipe, u32::from(write), unlock, message, length)
    }
}

/// SAFETY: Descriptor and buffer lifetimes match ntfs_utils_efs_transfer.
/// A non-null stream points to a live NUL-terminated UTF-8 attribute name.
#[no_mangle]
pub unsafe extern "C" fn ntfs_utils_efs_transfer_stream(
    image: RawFd,
    path: *const libc::c_char,
    stream: *const libc::c_char,
    pipe: RawFd,
    operation: u32,
    unlock: Option<Unlock>,
    message: *mut libc::c_char,
    length: usize,
) -> i32 {
    unsafe { transfer_ffi(image, path, stream, pipe, operation, unlock.map(Recipient::Aes), None, message, length) }
}

/// SAFETY: The stream transfer contract also applies to the synchronous wrap
/// callback, whose first two output buffers hold a GUID and SHA-1 identifier.
#[no_mangle]
pub unsafe extern "C" fn ntfs_utils_efs_transfer_with_key(
    image: RawFd,
    path: *const libc::c_char,
    stream: *const libc::c_char,
    pipe: RawFd,
    operation: u32,
    unlock: Option<UnlockAlgorithm>,
    wrap: Option<Wrap>,
    message: *mut libc::c_char,
    length: usize,
) -> i32 {
    unsafe { transfer_ffi(image, path, stream, pipe, operation, unlock.map(Recipient::Any), wrap, message, length) }
}

unsafe fn transfer_ffi(
    image: RawFd,
    path: *const libc::c_char,
    stream: *const libc::c_char,
    pipe: RawFd,
    operation: u32,
    unlock: Option<Recipient>,
    wrap: Option<Wrap>,
    message: *mut libc::c_char,
    length: usize,
) -> i32 {
    let Some(unlock) = unlock else { return 1 };
    if path.is_null() || image < 0 || pipe < 0 {
        return 1;
    }
    let result = std::panic::catch_unwind(|| -> io::Result<()> {
        let operation = match operation {
            x if x == Operation::Read as u32 => Operation::Read,
            x if x == Operation::Replace as u32 => Operation::Replace,
            x if x == Operation::Create as u32 && !stream.is_null() => Operation::Create,
            x if x == Operation::CreateFile as u32 && stream.is_null() && wrap.is_some() => Operation::CreateFile,
            x if x == Operation::CreateDirectory as u32 && stream.is_null() && wrap.is_some() => {
                Operation::CreateDirectory
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid EFS stream operation")),
        };
        let file = |fd| unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().map(File::from);
        let path = unsafe { CStr::from_ptr(path) }.to_str().map_err(io::Error::other)?;
        let mut name = Vec::new();
        if !stream.is_null() {
            let stream = unsafe { CStr::from_ptr(stream) }.to_str().map_err(io::Error::other)?;
            if stream.is_empty() || stream.encode_utf16().count() > usize::from(u8::MAX) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid NTFS stream name length"));
            }
            name.extend(stream.encode_utf16().flat_map(u16::to_le_bytes));
        }
        transfer(&mut Image(file(image)?, unlock, wrap), path, &name, &mut file(pipe)?, operation)
    });
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            unsafe { super::ffi::write_error(message, length, &error.to_string()) };
            2
        }
        Err(_) => 5,
    }
}
