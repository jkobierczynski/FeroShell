// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! The opt-in update check's update file (as FeroSSH's).
//!
//! Each release publishes `update.txt` and its Ed25519 signature
//! `update.txt.sig` (base64) next to the downloads. FeroShell fetches both
//! from the latest release, checks the signature against the public key
//! built into the program (`update-key.pub`), and only then reads the file:
//!
//! ```text
//! FeroShell update 1
//! version 0.4.0
//! released 2026-12-10
//! url https://github.com/jkobierczynski/FeroShell/releases/tag/v0.4.0
//! ```
//!
//! Nothing in the file is looked at before the signature checks out, and
//! the file only ever leads to a page on the project's Releases: FeroShell
//! never downloads or runs an update by itself.

use std::cmp::Ordering;
use std::fmt;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, VerifyingKey};

/// Where the latest release's update file and signature are published.
pub const UPDATE_URL: &str =
    "https://github.com/jkobierczynski/FeroShell/releases/latest/download/update.txt";
pub const SIGNATURE_URL: &str =
    "https://github.com/jkobierczynski/FeroShell/releases/latest/download/update.txt.sig";

/// The only pages an update file may point to.
const RELEASES: &str = "https://github.com/jkobierczynski/FeroShell/releases/";

/// The first line of every update file.
const MAGIC: &str = "FeroShell update 1";

/// The most an update file or signature may be; anything longer is refused
/// unread.
pub const MAX_SIZE: usize = 4096;

/// Seconds between automatic checks, when they are on: a week.
pub const INTERVAL_SECS: u64 = 7 * 24 * 60 * 60;

/// The release signing key's public half (base64 of the 32 key bytes; see
/// `docs/releasing.md`). Empty until the project has a key, and then
/// update checks are not offered.
const PUBLIC_KEY: &str = include_str!("../update-key.pub");

/// The built-in public key, if this build has one.
#[must_use]
pub fn public_key() -> Option<[u8; 32]> {
    decode_key(PUBLIC_KEY)
}

fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes = Base64::decode_vec(text.trim()).ok()?;
    bytes.try_into().ok()
}

/// A release version: major.minor.patch, with an optional pre-release
/// such as `-rc1`, which sorts before the release itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub pre: Option<String>,
}

impl Version {
    /// `1.2.3`, `v1.2.3` or `1.2.3-rc1`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.trim().trim_start_matches('v');
        let (core, pre) = match text.split_once('-') {
            Some((core, pre))
                if !pre.is_empty()
                    && pre.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') =>
            {
                (core, Some(pre.to_owned()))
            }
            Some(_) => return None,
            None => (text, None),
        };
        let mut parts = core.split('.').map(|p| {
            (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse::<u32>().ok())
                .flatten()
        });
        let version = Version {
            major: parts.next()??,
            minor: parts.next()??,
            patch: parts.next()??,
            pre,
        };
        parts.next().is_none().then_some(version)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

/// What a verified update file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub version: Version,
    /// The release date as written, `YYYY-MM-DD`.
    pub released: String,
    /// The release's page on GitHub.
    pub url: String,
}

/// Why an update file was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    /// The signature is malformed or does not match the file and key.
    BadSignature,
    /// Signed, but not an update file this version understands.
    BadFile,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::TooLarge => "the update file is too large",
            Error::BadSignature => {
                "the update file's signature does not match FeroShell's key, so it was ignored"
            }
            Error::BadFile => "the update file could not be read",
        })
    }
}

impl std::error::Error for Error {}

/// Checks `signature` (base64, as in `update.txt.sig`) over `file` with
/// `key`, and only then reads the file.
///
/// # Errors
/// A file or signature too large, a signature that does not check out, or
/// a signed file that is not an update file.
pub fn verify(file: &[u8], signature: &[u8], key: &[u8; 32]) -> Result<Update, Error> {
    if file.len() > MAX_SIZE || signature.len() > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    let signature = std::str::from_utf8(signature).map_err(|_| Error::BadSignature)?;
    let signature = Base64::decode_vec(signature.trim()).map_err(|_| Error::BadSignature)?;
    let signature = Signature::from_slice(&signature).map_err(|_| Error::BadSignature)?;
    VerifyingKey::from_bytes(key)
        .map_err(|_| Error::BadSignature)?
        .verify_strict(file, &signature)
        .map_err(|_| Error::BadSignature)?;
    parse(file).ok_or(Error::BadFile)
}

fn parse(file: &[u8]) -> Option<Update> {
    let text = std::str::from_utf8(file).ok()?;
    let mut lines = text.lines();
    if lines.next()?.trim_end() != MAGIC {
        return None;
    }
    let (mut version, mut released, mut url) = (None, None, None);
    for line in lines {
        let Some((key, value)) = line.trim_end().split_once(' ') else {
            continue;
        };
        match key {
            "version" => version = Version::parse(value),
            "released" => {
                released = Some(value.to_owned()).filter(|r| {
                    r.len() == 10 && r.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                });
            }
            "url" => url = Some(value.to_owned()),
            // Later versions of the file may add lines.
            _ => {}
        }
    }
    let url = url.filter(|u| safe_url(u))?;
    Some(Update {
        version: version?,
        released: released.unwrap_or_default(),
        url,
    })
}

/// A page under the project's Releases, with nothing a shell could take
/// for anything but a URL.
fn safe_url(url: &str) -> bool {
    url.starts_with(RELEASES)
        && url
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.-_:".contains(&b))
}

/// Whether `update` is newer than the running `current` version.
#[must_use]
pub fn is_newer(update: &Update, current: &str) -> bool {
    Version::parse(current).is_none_or(|current| update.version > current)
}

/// Whether an automatic check is due, `last` and `now` in seconds since
/// 1970. A clock that went backwards counts as due.
#[must_use]
pub fn due(last: Option<u64>, now: u64) -> bool {
    last.is_none_or(|last| now < last || now - last >= INTERVAL_SECS)
}

/// The update file for a release, as the release workflow writes it.
#[must_use]
pub fn file_for(version: &Version, released: &str) -> String {
    format!("{MAGIC}\nversion {version}\nreleased {released}\nurl {RELEASES}tag/v{version}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn keys() -> (SigningKey, [u8; 32]) {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let public = signing.verifying_key().to_bytes();
        (signing, public)
    }

    fn signed(signing: &SigningKey, file: &str) -> Vec<u8> {
        Base64::encode_string(&signing.sign(file.as_bytes()).to_bytes()).into_bytes()
    }

    #[test]
    fn a_signed_file_is_read() {
        let (signing, public) = keys();
        let v = Version::parse("0.4.0").unwrap();
        let file = file_for(&v, "2026-12-10");
        let update = verify(file.as_bytes(), &signed(&signing, &file), &public).unwrap();
        assert_eq!(update.version, v);
        assert_eq!(update.released, "2026-12-10");
        assert_eq!(
            update.url,
            "https://github.com/jkobierczynski/FeroShell/releases/tag/v0.4.0"
        );
        assert!(is_newer(&update, "0.3.0"));
        assert!(!is_newer(&update, "0.4.0"));
        assert!(!is_newer(&update, "0.5.0-rc1"));
    }

    #[test]
    fn anything_else_is_refused_before_it_is_read() {
        let (signing, public) = keys();
        let file = file_for(&Version::parse("9.9.9").unwrap(), "2026-12-10");
        let sig = signed(&signing, &file);
        // Changed after signing.
        let changed = file.replace("9.9.9", "9.9.8");
        assert_eq!(
            verify(changed.as_bytes(), &sig, &public),
            Err(Error::BadSignature)
        );
        // Another key.
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert_eq!(
            verify(file.as_bytes(), &sig, &other),
            Err(Error::BadSignature)
        );
        // Not base64, too long.
        assert_eq!(
            verify(file.as_bytes(), b"!!", &public),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify(&[b'x'; MAX_SIZE + 1], &sig, &public),
            Err(Error::TooLarge)
        );
        // Signed, but pointing elsewhere, or not an update file.
        for bad in [
            "FeroShell update 1\nversion 1.0.0\nurl https://evil.example/x\n",
            "FeroShell update 1\nversion 1.0.0\nurl https://github.com/jkobierczynski/FeroShell/releases/x;rm\n",
            "FeroSSH update 1\nversion 1.0.0\nurl https://github.com/jkobierczynski/FeroShell/releases/x\n",
            "FeroShell update 1\nversion one\nurl https://github.com/jkobierczynski/FeroShell/releases/x\n",
        ] {
            assert_eq!(
                verify(bad.as_bytes(), &signed(&signing, bad), &public),
                Err(Error::BadFile),
                "{bad}"
            );
        }
    }

    #[test]
    fn versions_sort_and_checks_fall_due() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("1.0.0") > v("1.0.0-rc2"));
        assert!(v("1.0.0-rc2") > v("1.0.0-rc1"));
        assert!(v("v1.10.0") > v("1.9.9"));
        for bad in ["1.0", "1.0.0.0", "1.0.0-", "a.b.c", "1.0.0-x;y", ""] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert_eq!(v("1.2.3-rc1").to_string(), "1.2.3-rc1");
        assert!(due(None, 5));
        assert!(!due(Some(100), 100 + INTERVAL_SECS - 1));
        assert!(due(Some(100), 100 + INTERVAL_SECS));
        assert!(due(Some(100), 50));
    }

    #[test]
    fn the_built_in_key_is_none_or_32_bytes() {
        // Empty until the project has a key.
        assert!(PUBLIC_KEY.trim().is_empty() || public_key().is_some());
        assert_eq!(decode_key("  \n"), None);
        assert_eq!(decode_key(&Base64::encode_string(&[1; 31])), None);
        assert_eq!(decode_key(&Base64::encode_string(&[1; 32])), Some([1; 32]));
    }
}
