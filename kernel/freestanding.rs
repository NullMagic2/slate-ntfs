//! Module: kernel::freestanding
//! Purpose: Supply runtime primitives for freestanding Rust kernel code.
//! Created: 2026-10-01
//! Architecture: The kernel build links these routines without a userspace Rust runtime.

// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]

#[path = "ntfs_parser.rs"]
mod parser;

use core::fmt::{self, Write};

const PANIC_MESSAGE_BYTES: usize = 256;

extern "C" {
    fn ntfs_rs_panic(message: *const u8, length: usize) -> !;
}

struct PanicBuffer {
    bytes: [u8; PANIC_MESSAGE_BYTES],
    length: usize,
}

impl PanicBuffer {
    fn new() -> Self {
        Self { bytes: [0; PANIC_MESSAGE_BYTES], length: 0 }
    }
}

impl Write for PanicBuffer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let remaining = self.bytes.len().saturating_sub(self.length);
        let take = text.len().min(remaining);
        if take != 0 {
            self.bytes[self.length..self.length + take].copy_from_slice(&text.as_bytes()[..take]);
            self.length += take;
        }
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut buffer = PanicBuffer::new();
    if let Some(location) = info.location() {
        let _ = write!(buffer, "{}:{}:{}: ", location.file(), location.line(), location.column());
    }
    let _ = write!(buffer, "{}", info.message());
    // SAFETY: The C bridge logs length bytes from buffer before calling BUG().
    unsafe { ntfs_rs_panic(buffer.bytes.as_ptr(), buffer.length) }
}
