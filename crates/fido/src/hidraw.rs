// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Linux: security keys as `/dev/hidraw*` devices, found through sysfs by
//! their HID report descriptor (usage page 0xF1D0, the FIDO Alliance's).
//! Plain file I/O, no C library: the device is opened non-blocking and
//! polled, so a read can time out. Most desktops give the logged-in user
//! access to security keys (systemd's `uaccess` tag); elsewhere a udev rule
//! does (see the docs).

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::ctaphid::{REPORT, Transport};

/// `O_NONBLOCK` on Linux for the architectures FeroShell is built for.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "powerpc64",
    target_arch = "s390x",
    target_arch = "loongarch64"
))]
const O_NONBLOCK: i32 = 0o4000;

const SYSFS: &str = "/sys/class/hidraw";

/// A FIDO device node and its product name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub path: PathBuf,
    pub name: String,
}

/// The FIDO devices present.
#[must_use]
pub fn find() -> Vec<Found> {
    find_in(Path::new(SYSFS), Path::new("/dev"))
}

pub(crate) fn find_in(sysfs: &Path, dev: &Path) -> Vec<Found> {
    let Ok(dir) = std::fs::read_dir(sysfs) else {
        return Vec::new();
    };
    let mut out: Vec<Found> = dir
        .flatten()
        .filter_map(|e| {
            let node = e.file_name().to_str()?.to_owned();
            if !node.starts_with("hidraw") {
                return None;
            }
            let d = e.path().join("device");
            let desc = std::fs::read(d.join("report_descriptor")).ok()?;
            if !is_fido(&desc) {
                return None;
            }
            let name = std::fs::read_to_string(d.join("uevent"))
                .ok()
                .and_then(|u| {
                    u.lines()
                        .find_map(|l| l.strip_prefix("HID_NAME=").map(str::to_owned))
                })
                .unwrap_or_else(|| node.clone());
            Some(Found {
                path: dev.join(&node),
                name: crate::printable(&name),
            })
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Does this HID report descriptor describe a FIDO device: usage page
/// 0xF1D0, usage 0x01 (CTAPHID), at the top level?
#[must_use]
pub fn is_fido(desc: &[u8]) -> bool {
    let mut page = None;
    let mut i = 0;
    while i < desc.len() {
        let prefix = desc[i];
        if prefix == 0xfe {
            // A long item: size in the next byte; never ours.
            let Some(&n) = desc.get(i + 1) else {
                return false;
            };
            i += 3 + usize::from(n);
            continue;
        }
        let size = match prefix & 3 {
            3 => 4,
            n => usize::from(n),
        };
        let Some(data) = desc.get(i + 1..i + 1 + size) else {
            return false;
        };
        let value = data
            .iter()
            .rev()
            .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        match prefix & 0xfc {
            // Usage Page (global)
            0x04 => page = Some(value),
            // Usage (local); the first one at the top level decides.
            0x08 => return page == Some(0xf1d0) && value == 0x01,
            // Collection before any usage: not a FIDO top level.
            0xa0 => return false,
            _ => {}
        }
        i += 1 + size;
    }
    false
}

/// An open `/dev/hidraw*`.
pub struct Hidraw {
    file: File,
}

impl Hidraw {
    /// Open the device for reading and writing.
    ///
    /// # Errors
    /// No such device, or no permission (see the docs for the udev rule).
    pub fn open(path: &Path) -> std::io::Result<Self> {
        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        ))]
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(path)?;
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )))]
        let file = {
            let _ = OpenOptions::new();
            return Err(std::io::Error::new(
                ErrorKind::Unsupported,
                "security keys are not supported on this architecture",
            ));
        };
        Ok(Self { file })
    }
}

impl Transport for Hidraw {
    fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()> {
        // Report number 0 (FIDO devices use unnumbered reports), then the
        // report.
        let mut out = [0u8; REPORT + 1];
        out[1..].copy_from_slice(report);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.file.write(&out) {
                Ok(n) if n == out.len() => return Ok(()),
                Ok(_) => return Err(std::io::Error::new(ErrorKind::WriteZero, "short HID write")),
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; REPORT];
        loop {
            match self.file.read(&mut buf) {
                Ok(REPORT) => return Ok(Some(buf)),
                Ok(0) => {
                    return Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "the security key was removed",
                    ));
                }
                // Shorter reports are not CTAPHID's; skip them.
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A YubiKey 5's FIDO interface descriptor.
    const YUBIKEY_FIDO: &[u8] = &[
        0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75,
        0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95,
        0x40, 0x91, 0x02, 0xc0,
    ];

    /// A USB keyboard's.
    const KEYBOARD: &[u8] = &[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0];

    #[test]
    fn fido_descriptors_are_recognised() {
        assert!(is_fido(YUBIKEY_FIDO));
        assert!(!is_fido(KEYBOARD));
        assert!(!is_fido(&[]));
        assert!(!is_fido(&[0x06, 0xd0])); // truncated
        assert!(!is_fido(&[0x06, 0xd0, 0xf1, 0x09, 0x02])); // FIDO page, other usage
        assert!(!is_fido(&[0xfe, 0xff])); // long item past the end
    }

    #[test]
    fn sysfs_is_searched() {
        let root = std::env::temp_dir().join(format!("fido-sysfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (node, desc, name) in [
            ("hidraw0", KEYBOARD, "Some Keyboard"),
            (
                "hidraw3",
                YUBIKEY_FIDO,
                "Yubico YubiKey\u{1b}[31m OTP+FIDO+CCID",
            ),
        ] {
            let d = root.join(node).join("device");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("report_descriptor"), desc).unwrap();
            std::fs::write(
                d.join("uevent"),
                format!("DRIVER=hid-generic\nHID_NAME={name}\n"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(root.join("notahidraw")).unwrap();
        let found = find_in(&root, Path::new("/dev"));
        assert_eq!(
            found,
            [Found {
                path: PathBuf::from("/dev/hidraw3"),
                name: "Yubico YubiKey[31m OTP+FIDO+CCID".into(),
            }]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
