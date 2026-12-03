//! Module: kernel.tests.space
//! Purpose: Prevent free-space workspace mismatches from becoming kernel panics.
//! Created: 2026-12-03
//! Architecture: The userspace kernel-probe harness calls the real FFI against
//! a regular image and verifies bounded failures before any host driver use.

use super::{c_void, kernel_adapter, read_at, File, Read};
use kernel_adapter::format::boot::{BootSector, BOOT_SECTOR_BYTES};

const LEGACY_SPACE_SCRATCH_BYTES: usize = 256 * 1024;
const INVALID_ARGUMENT: i32 = -22;
const IO_ERROR: i32 = -5;
const UNCHANGED: [u64; 3] = [u64::MAX, u64::MAX, u64::MAX];

struct Fixture {
    file: File,
    boot: [u8; BOOT_SECTOR_BYTES],
    scratch_bytes: usize,
}

fn fixture() -> Option<Fixture> {
    let path = std::env::var_os("NTFS_RS_TEST_IMAGE")?;
    assert!(std::fs::metadata(&path).unwrap().is_file(), "Use a regular disposable image, never a device");
    let mut file = File::open(path).unwrap();
    let mut boot = [0; BOOT_SECTOR_BYTES];
    file.read_exact(&mut boot).unwrap();
    // SAFETY: the boot buffer is live for this synchronous size query.
    let scratch_bytes = unsafe { kernel_adapter::ntfs_rs_read_scratch_size(boot.as_ptr(), boot.len()) };
    assert!(scratch_bytes > 0);
    Some(Fixture { file, boot, scratch_bytes: scratch_bytes as usize })
}

#[test]
fn free_space_rejects_legacy_and_short_workspaces_without_output_changes() {
    let Some(mut source) = fixture() else { return };
    assert!(source.scratch_bytes > LEGACY_SPACE_SCRATCH_BYTES);
    for size in [0, 1, LEGACY_SPACE_SCRATCH_BYTES, source.scratch_bytes - 1] {
        let mut scratch = vec![0; size];
        let mut output = UNCHANGED;
        // SAFETY: disjoint buffers and the regular image remain live through the call.
        let status = unsafe {
            kernel_adapter::ntfs_rs_space(
                source.boot.as_ptr(),
                (&mut source.file as *mut File).cast(),
                read_at,
                scratch.as_mut_ptr(),
                scratch.len(),
                output.as_mut_ptr(),
            )
        };
        assert_eq!(status, INVALID_ARGUMENT, "scratch size {size}");
        assert_eq!(output, UNCHANGED);
    }
}

#[test]
fn free_space_accepts_the_reported_dynamic_workspace() {
    let Some(mut source) = fixture() else { return };
    let mut scratch = vec![0; source.scratch_bytes];
    let mut output = UNCHANGED;
    // SAFETY: the adapter receives its reported workspace and live output words.
    let status = unsafe {
        kernel_adapter::ntfs_rs_space(
            source.boot.as_ptr(),
            (&mut source.file as *mut File).cast(),
            read_at,
            scratch.as_mut_ptr(),
            scratch.len(),
            output.as_mut_ptr(),
        )
    };
    assert_eq!(status, 0);
    let geometry = BootSector::parse(&source.boot).unwrap();
    assert_eq!(output[0], geometry.total_sectors / u64::from(geometry.sectors_per_cluster));
    assert!(output[1] > 0 && output[1] <= output[0]);
    assert_eq!(output[2], u64::from(geometry.cluster_bytes));
}

#[test]
fn free_space_returns_io_errors_without_publishing_counts() {
    let Some(source) = fixture() else { return };
    unsafe extern "C" fn fail_read(_: *mut c_void, _: u64, _: *mut u8, _: usize) -> i32 {
        IO_ERROR
    }
    let mut scratch = vec![0; source.scratch_bytes];
    let mut output = UNCHANGED;
    // SAFETY: the failing callback does not dereference its unused context.
    let status = unsafe {
        kernel_adapter::ntfs_rs_space(
            source.boot.as_ptr(),
            core::ptr::null_mut(),
            fail_read,
            scratch.as_mut_ptr(),
            scratch.len(),
            output.as_mut_ptr(),
        )
    };
    assert_eq!(status, IO_ERROR);
    assert_eq!(output, UNCHANGED);
}
