// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The macOS sandbox ("Seatbelt"), as one safe function.
//!
//! macOS has no Rust API for it, so this calls `sandbox_init(3)` from
//! libSystem directly. This is FeroShell's only `unsafe` code, kept in a
//! crate of its own so the SSH worker itself stays `forbid(unsafe_code)`.
//!
//! `sandbox_init` is marked deprecated in the SDK headers but is what
//! `sandbox-exec`, Chromium's renderers and the Swift toolchain still use;
//! with flags 0 it takes a profile written in the sandbox profile language
//! (SBPL). It confines the whole process, for good: a sandbox cannot be
//! lifted or widened afterwards.
//!
//! On other systems this crate is empty.

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{CStr, c_char, c_int};

    // From <sandbox.h>.
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    /// Confine this process with `profile` (SBPL source).
    ///
    /// # Errors
    /// The text macOS gives when the profile is refused.
    #[allow(unsafe_code)]
    pub fn init(profile: &CStr) -> Result<(), String> {
        let mut error: *mut c_char = std::ptr::null_mut();
        // SAFETY: `profile` is a valid NUL-terminated string that lives
        // for the whole call; `error` is a valid place for the one pointer
        // sandbox_init may write. Flags 0 means "profile is SBPL source".
        let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &raw mut error) };
        if rc == 0 {
            return Ok(());
        }
        if error.is_null() {
            return Err(format!("sandbox_init failed ({rc})"));
        }
        // SAFETY: on failure sandbox_init set `error` to a NUL-terminated
        // string it allocated; we read it once, copy it, and free it once
        // with the matching sandbox_free_error, never touching it again.
        let text = unsafe {
            let text = CStr::from_ptr(error).to_string_lossy().into_owned();
            sandbox_free_error(error);
            text
        };
        Err(text)
    }
}

#[cfg(target_os = "macos")]
pub use imp::init;
