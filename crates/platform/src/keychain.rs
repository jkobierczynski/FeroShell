// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The OS keychain as a [`Secrets`] store, through `keyring-core` and one
//! native store per OS:
//!
//! - Windows: Credential Manager (`windows-native-keyring-store`)
//! - macOS: the login Keychain (`apple-native-keyring-store`)
//! - Linux: the Secret Service over D-Bus (GNOME Keyring, KWallet, KeePassXC;
//!   `zbus-secret-service-keyring-store`, pure Rust)
//!
//! Entries use the service name `FeroShell` and the account name from
//! [`SecretId::account`]. The store is opened on first use; calls block
//! (D-Bus, unlock prompts), so make them off the UI thread.

use std::io;
use std::sync::{Arc, OnceLock};

use fero_core::traits::{SecretId, Secrets};
use keyring_core::api::CredentialStore;
use keyring_core::{Entry, Error};
use zeroize::Zeroizing;

const SERVICE: &str = "FeroShell";

/// The OS keychain.
#[derive(Default)]
pub struct Keychain {
    store: OnceLock<Result<Arc<CredentialStore>, String>>,
}

impl std::fmt::Debug for Keychain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keychain").finish_non_exhaustive()
    }
}

impl Keychain {
    /// A keychain handle. Nothing is opened until first use.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Human-readable name of the backing store, for settings and messages.
    #[must_use]
    pub fn backend_name() -> &'static str {
        if cfg!(windows) {
            "Windows Credential Manager"
        } else if cfg!(target_os = "macos") {
            "macOS Keychain"
        } else {
            "Secret Service (GNOME Keyring / KWallet)"
        }
    }

    fn store(&self) -> io::Result<&Arc<CredentialStore>> {
        self.store
            .get_or_init(|| open_store().map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|e| io::Error::other(format!("{}: {e}", Self::backend_name())))
    }

    fn entry(&self, id: &SecretId) -> io::Result<Entry> {
        Entry::new_in_store(self.store()?, SERVICE, &id.account()).map_err(to_io)
    }
}

#[cfg(windows)]
fn open_store() -> keyring_core::Result<Arc<CredentialStore>> {
    Ok(windows_native_keyring_store::Store::new()?)
}

#[cfg(target_os = "macos")]
fn open_store() -> keyring_core::Result<Arc<CredentialStore>> {
    Ok(apple_native_keyring_store::keychain::Store::new()?)
}

#[cfg(target_os = "linux")]
fn open_store() -> keyring_core::Result<Arc<CredentialStore>> {
    Ok(zbus_secret_service_keyring_store::Store::new()?)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn open_store() -> keyring_core::Result<Arc<CredentialStore>> {
    Err(Error::NotSupportedByStore("no keychain on this OS".into()))
}

fn to_io(e: Error) -> io::Error {
    io::Error::other(e.to_string())
}

impl Secrets for Keychain {
    fn get(&self, id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
        match self.entry(id)?.get_password() {
            Ok(p) => Ok(Some(Zeroizing::new(p))),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(to_io(e)),
        }
    }

    fn set(&self, id: &SecretId, secret: &str) -> io::Result<()> {
        self.entry(id)?.set_password(secret).map_err(to_io)
    }

    fn delete(&self, id: &SecretId) -> io::Result<()> {
        match self.entry(id)?.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(e) => Err(to_io(e)),
        }
    }
}
