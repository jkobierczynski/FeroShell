// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! FIDO2 security keys for SSH, in pure Rust: a small CTAP2 client
//! (CTAPHID framing, the CBOR SSH needs, PIN protocols one and two) and
//! OpenSSH's `sk-` keys on top. No libfido2, no C.
//!
//! Devices: Linux through `/dev/hidraw*`. macOS (IOKit) and Windows
//! (`webauthn.dll`) are not done yet; [`devices`] says so there.
//!
//! Everything a security key sends is treated as hostile input: lengths
//! are checked, CBOR decoding is bounded, and signatures are verified
//! against the key's public key before use.

pub mod cbor;
pub mod ctap2;
pub mod ctaphid;
#[cfg(target_os = "linux")]
pub mod hidraw;
pub mod pin;
#[cfg(any(test, feature = "soft-key"))]
pub mod soft;
pub mod ssh;
#[cfg(windows)]
pub mod windows;

use std::fmt;

use zeroize::Zeroizing;

pub use ctaphid::{Device, Transport};

pub type Result<T> = std::result::Result<T, Error>;

/// What went wrong, in words for the user.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(std::io::Error),
    /// The key answered in a way CTAP does not allow.
    Protocol(&'static str),
    /// A CTAP2 status from the key.
    Ctap(u8),
    /// A CTAPHID error from the key.
    Hid(u8),
    /// No security key is plugged in.
    NoDevice,
    /// Several keys are plugged in and none holds this key, or it is not
    /// clear which to use.
    WrongKey,
    /// The key does not speak CTAP2 (only U2F).
    NotCtap2,
    Unsupported(&'static str),
    Cancelled,
    /// No touch in time.
    Timeout,
    /// The key needs a PIN for this, but has none set.
    PinNotSet,
    /// Too many wrong PINs: the key must be reset.
    PinBlocked,
    /// Three wrong PINs in a row: unplug the key and plug it in again.
    PinAuthBlocked,
    /// The operating system's security key service failed.
    Platform(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => f.write_str(
                "no permission to use the security key (on Linux, see the udev rule in the docs)",
            ),
            Error::Io(e) => write!(f, "the security key cannot be reached: {e}"),
            Error::Protocol(m) => write!(f, "the security key answered wrongly: {m}"),
            Error::Ctap(s) => write!(f, "the security key refused: {}", ctap_status(*s)),
            Error::Hid(e) => write!(f, "the security key reported a transport error ({e:#04x})"),
            Error::NoDevice => f.write_str("no security key found; plug one in"),
            Error::WrongKey => f.write_str("the security key plugged in does not hold this key"),
            Error::NotCtap2 => f.write_str("this security key only speaks U2F, not FIDO2"),
            Error::Unsupported(m) => f.write_str(m),
            Error::Cancelled => f.write_str("cancelled"),
            Error::Timeout => f.write_str("the security key was not touched in time"),
            Error::PinNotSet => f.write_str(
                "this needs a PIN on the security key, and none is set (set one with the key maker's tool)",
            ),
            Error::PinBlocked => {
                f.write_str("the security key's PIN is blocked after too many wrong tries; it must be reset")
            }
            Error::PinAuthBlocked => f.write_str(
                "too many wrong PINs in a row: unplug the security key, plug it in again and retry",
            ),
            Error::Platform(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<cbor::DecodeError> for Error {
    fn from(e: cbor::DecodeError) -> Self {
        Error::Protocol(e.0)
    }
}

impl From<ssh_key::Error> for Error {
    fn from(_: ssh_key::Error) -> Self {
        Error::Protocol("a key or signature SSH cannot use")
    }
}

/// CTAP2 status codes worth naming.
#[must_use]
pub fn ctap_status(s: u8) -> String {
    let name = match s {
        0x19 => "this key is already registered",
        0x26 => "unsupported algorithm",
        0x27 => "operation denied",
        0x2e => "no such credential on this key",
        0x2f => "it was not touched in time",
        0x30 => "not allowed",
        0x31 => "wrong PIN",
        0x32 => "PIN blocked",
        0x33 => "PIN check failed",
        0x34 => "PIN blocked until the key is plugged in again",
        0x35 => "no PIN set",
        0x36 => "PIN required",
        0x37 => "the PIN does not meet the key's rules",
        0x3b => "user verification failed",
        0x3c => "not permitted",
        _ => return format!("error {s:#04x}"),
    };
    name.to_owned()
}

/// How the library talks to the user while a key works.
pub trait Prompts: Sync {
    /// The key waits for a touch now.
    fn touch(&self) {}

    /// The PIN, or `None` to cancel. `retries` is what the key has left;
    /// `wrong` says the last PIN was wrong.
    fn pin(&self, _retries: Option<u32>, _wrong: bool) -> Option<Zeroizing<String>> {
        None
    }

    /// Stop waiting (the key is told to cancel).
    fn cancelled(&self) -> bool {
        false
    }
}

/// No prompts: no PIN, never cancelled.
pub struct NoPrompts;

impl Prompts for NoPrompts {}

/// The security keys present, opened.
///
/// # Errors
/// [`Error::NoDevice`] if there are none (on Linux, keys that could not be
/// opened give their error instead, usually a permission problem);
/// [`Error::Unsupported`] on platforms without a backend yet.
pub fn devices() -> Result<Vec<Device>> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        let mut first_error = None;
        for f in hidraw::find() {
            match hidraw::Hidraw::open(&f.path)
                .map_err(Error::Io)
                .and_then(|t| Device::open(Box::new(t), f.name))
            {
                Ok(d) => out.push(d),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        if out.is_empty() {
            return Err(first_error.unwrap_or(Error::NoDevice));
        }
        Ok(out)
    }
    #[cfg(target_os = "macos")]
    {
        Err(Error::Unsupported(
            "security keys are not supported on macOS yet",
        ))
    }
    #[cfg(windows)]
    {
        Err(Error::Unsupported(
            "security keys are not supported on Windows yet",
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(Error::Unsupported(
            "security keys are not supported on this system",
        ))
    }
}

/// The device to sign with `key` on: the only one, or the one that holds
/// it.
///
/// # Errors
/// As [`devices`]; [`Error::WrongKey`] if several keys are present and
/// none says it holds this key.
pub fn device_for(mut devices: Vec<Device>, key: &ssh_key::PrivateKey) -> Result<Device> {
    if devices.len() <= 1 {
        return devices.pop().ok_or(Error::NoDevice);
    }
    let mut maybe = None;
    for (i, d) in devices.iter_mut().enumerate() {
        match ssh::holds(d, key) {
            Some(true) => return Ok(devices.swap_remove(i)),
            None if maybe.is_none() => maybe = Some(i),
            _ => {}
        }
    }
    match maybe {
        Some(i) => Ok(devices.swap_remove(i)),
        None => Err(Error::WrongKey),
    }
}

/// `s` without control characters (device names reach the UI).
#[cfg(target_os = "linux")]
pub(crate) fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}
