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
    if let Some(key) = soft::key() {
        return Ok(vec![feroshell_fido::Device::open(
            key.transport(),
            "FeroShell software test key".into(),
        )?]);
    }
    feroshell_fido::devices()
}

#[cfg(feature = "soft-security-key")]
mod soft {
    use std::path::Path;
    use std::sync::OnceLock;
    use std::time::Duration;

    use feroshell_fido::soft::{Config, SoftKey, Touch};

    pub fn key() -> Option<&'static SoftKey> {
        static KEY: OnceLock<Option<SoftKey>> = OnceLock::new();
        KEY.get_or_init(|| {
            let path = std::env::var_os("FEROSHELL_SOFT_SECURITY_KEY")?;
            let master = match master(Path::new(&path)) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!(
                        "FeroShell: software security key {}: {e}",
                        Path::new(&path).display()
                    );
                    return None;
                }
            };
            eprintln!(
                "FeroShell: using the software security key in {} instead of real security keys",
                Path::new(&path).display()
            );
            Some(SoftKey::new(Config {
                pin: std::env::var("FEROSHELL_SOFT_SECURITY_KEY_PIN").ok(),
                touch: Touch::After(Duration::from_secs(2)),
                master: Some(master),
                ..Config::default()
            }))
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
