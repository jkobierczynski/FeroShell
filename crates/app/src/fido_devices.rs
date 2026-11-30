// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The security keys FeroShell talks to.
//!
//! Built with the `soft-security-key` feature (debug builds only), and
//! with `FEROSHELL_SOFT_SECURITY_KEY` naming a file, FeroShell uses a
//! software security key instead of real ones: for trying the security
//! key support without one. Its secret lives in that file (made on first
//! use), so its keys keep working across runs. It "touches" itself after
//! two seconds; `FEROSHELL_SOFT_SECURITY_KEY_PIN` gives it a PIN. It is
//! no security key at all: anyone with the file can log in with its keys.

#[cfg(all(feature = "soft-security-key", not(debug_assertions)))]
compile_error!("the software security key is for debug builds only");

/// The security keys plugged in (or the software one).
///
/// # Errors
/// None found, or none can be opened.
pub fn devices() -> Result<Vec<feroshell_fido::Device>, feroshell_fido::Error> {
    #[cfg(feature = "soft-security-key")]
    match soft::key() {
        Some(Ok(key)) => {
            return Ok(vec![feroshell_fido::Device::open(
                key.transport(),
                "FeroShell software test key".into(),
            )?]);
        }
        // Asked for and broken: say so rather than use real keys.
        Some(Err(e)) => {
            return Err(feroshell_fido::Error::Io(std::io::Error::other(e.clone())));
        }
        None => {}
    }
    feroshell_fido::devices()
}

/// Real security keys on Windows go through Windows' own security key
/// service, which shows its own PIN and touch dialogs (and can use a
/// phone); the software key never does.
pub fn through_windows() -> bool {
    #[cfg(feature = "soft-security-key")]
    if soft::key().is_some() {
        return false;
    }
    cfg!(windows)
}

/// Sign through Windows (see [`through_windows`]).
///
/// # Errors
/// Cancelled, the wrong key, or Windows failed; elsewhere, always.
pub fn windows_sign(
    key: &russh::keys::ssh_key::PrivateKey,
    data: &[u8],
) -> Result<russh::keys::ssh_key::Signature, feroshell_fido::Error> {
    #[cfg(windows)]
    {
        feroshell_fido::windows::sign(key, data)
    }
    #[cfg(not(windows))]
    {
        let _ = (key, data);
        Err(feroshell_fido::Error::Unsupported("only on Windows"))
    }
}

/// Make a key through Windows (see [`through_windows`]).
///
/// # Errors
/// Cancelled, or Windows or the key refused; elsewhere, always.
pub fn windows_enroll(
    e: &feroshell_fido::ssh::Enrollment,
) -> Result<russh::keys::ssh_key::PrivateKey, feroshell_fido::Error> {
    #[cfg(windows)]
    {
        feroshell_fido::windows::enroll(e)
    }
    #[cfg(not(windows))]
    {
        let _ = e;
        Err(feroshell_fido::Error::Unsupported("only on Windows"))
    }
}

#[cfg(feature = "soft-security-key")]
mod soft {
    use std::path::Path;
    use std::sync::OnceLock;
    use std::time::Duration;

    use feroshell_fido::soft::{Config, SoftKey, Touch};

    /// `None` when not asked for; the error when the file is unusable.
    pub fn key() -> Option<&'static Result<SoftKey, String>> {
        static KEY: OnceLock<Option<Result<SoftKey, String>>> = OnceLock::new();
        KEY.get_or_init(|| {
            let path = std::env::var_os("FEROSHELL_SOFT_SECURITY_KEY")?;
            let master = match master(Path::new(&path)) {
                Ok(m) => m,
                Err(e) => {
                    let e = format!(
                        "software security key file {} (FEROSHELL_SOFT_SECURITY_KEY): {e}",
                        Path::new(&path).display()
                    );
                    eprintln!("FeroShell: {e}");
                    return Some(Err(e));
                }
            };
            eprintln!(
                "FeroShell: using the software security key in {} instead of real security keys",
                Path::new(&path).display()
            );
            Some(Ok(SoftKey::new(Config {
                pin: std::env::var("FEROSHELL_SOFT_SECURITY_KEY_PIN").ok(),
                touch: Touch::After(Duration::from_secs(2)),
                master: Some(master),
                ..Config::default()
            })))
        })
        .as_ref()
    }

    /// The 32-byte secret in `path` (hex), made if the file is missing.
    fn master(path: &Path) -> std::io::Result<[u8; 32]> {
        use std::io::Write as _;
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let t = text.trim();
                let mut m = [0u8; 32];
                if t.len() != 64 || !t.is_ascii() {
                    return Err(std::io::Error::other("not 64 hex digits"));
                }
                for (i, b) in m.iter_mut().enumerate() {
                    *b = u8::from_str_radix(&t[2 * i..2 * i + 2], 16)
                        .map_err(|_| std::io::Error::other("not 64 hex digits"))?;
                }
                Ok(m)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut m = [0u8; 32];
                getrandom::fill(&mut m).map_err(std::io::Error::other)?;
                let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
                let mut f = crate::logging::create_new(path)?;
                f.write_all(format!("{hex}\n").as_bytes())?;
                Ok(m)
            }
            Err(e) => Err(e),
        }
    }
}
