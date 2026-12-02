// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The master password vault: with it, the saved sessions, the settings
//! and remembered key passphrases are kept in one encrypted file,
//! `sessions.vault` in the config folder, and the connection log as
//! `connections.log.sealed` beside the plain one, both in the format of
//! [`feroshell_sealed`] (Argon2id, ChaCha20-Poly1305). Nothing of them is
//! written in plain text while it is set.
//!
//! [`Persist`] is the one place those are read and written: plain files
//! without a vault, the vault with one. The profile store, the settings
//! file, the secret store and the connection log all go through it, so
//! setting, changing or removing the master password switches them all
//! at once while FeroShell runs.
//!
//! Each write reads the vault file again and replaces only its own part,
//! so two windows that save different parts keep each other's. A file
//! sealed under another salt (the master password was changed in another
//! window) is never overwritten.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use fero_core::traits::{SecretId, Secrets, Storage, StorageKey};
use feroshell_platform::{FileStorage, Paths};
use feroshell_sealed::{Key, OpenError};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The vault's file name, in the config folder.
pub const FILE: &str = "sessions.vault";

/// The sealed connection log's suffix (`connections.log.sealed`).
const SEALED: &str = "sealed";

/// The shortest master password accepted.
pub const MIN_LEN: usize = 10;

/// A key for a new vault (tests use the lowest costs, to stay quick).
fn new_key(password: &str) -> Result<Key, String> {
    #[cfg(test)]
    return Key::with_kdf(password, feroshell_sealed::Kdf::LOWEST);
    #[cfg(not(test))]
    Key::new(password)
}

/// What the vault holds.
#[derive(Default, Serialize, Deserialize)]
struct Content {
    /// What this is (refuses an export opened as a vault).
    kind: String,
    /// Its version; a newer one is refused.
    format: u32,
    /// `profiles.toml`'s text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profiles: Option<String>,
    /// `settings.toml`'s text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settings: Option<String>,
    /// Remembered key passphrases, by keychain account name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    passphrases: BTreeMap<String, String>,
}

const KIND: &str = "feroshell-vault";
const FORMAT: u32 = 1;

impl Content {
    fn new() -> Self {
        Content {
            kind: KIND.into(),
            format: FORMAT,
            profiles: None,
            settings: None,
            passphrases: BTreeMap::new(),
        }
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| bad("the vault is not text inside"))?;
        let c: Content =
            toml::from_str(text).map_err(|e| bad(&format!("the vault could not be read: {e}")))?;
        if c.kind != KIND {
            return Err(bad("this is not a FeroShell vault"));
        }
        if c.format > FORMAT {
            return Err(bad("the vault was written by a newer FeroShell"));
        }
        Ok(c)
    }

    fn to_bytes(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        toml::to_string(self)
            .map(|t| Zeroizing::new(t.into_bytes()))
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

impl Drop for Content {
    fn drop(&mut self) {
        for v in self.passphrases.values_mut() {
            v.zeroize();
        }
        if let Some(p) = &mut self.profiles {
            p.zeroize();
        }
        if let Some(s) = &mut self.settings {
            s.zeroize();
        }
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

/// An open vault: its files and the key they are sealed with.
struct Vault {
    key: Key,
}

/// Why the vault did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockError {
    /// Not the master password.
    WrongPassword,
    /// Anything else, as a message.
    Other(String),
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnlockError::WrongPassword => f.write_str("That is not the master password."),
            UnlockError::Other(e) => f.write_str(e),
        }
    }
}

/// Where FeroShell's sessions, settings, passphrases and connection log
/// are read and written: plain files, or the vault.
pub struct Persist {
    paths: Paths,
    vault: RwLock<Option<Vault>>,
}

impl std::fmt::Debug for Persist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Persist")
            .field("vault", &self.is_vault())
            .finish_non_exhaustive()
    }
}

/// The vault file for `paths`.
#[must_use]
pub fn vault_path(paths: &Paths) -> PathBuf {
    paths.config_dir.join(FILE)
}

/// The sealed connection log for `paths`.
#[must_use]
pub fn sealed_log_path(paths: &Paths) -> PathBuf {
    let mut name = paths
        .connection_log
        .file_name()
        .unwrap_or_default()
        .to_owned();
    name.push(format!(".{SEALED}"));
    paths.connection_log.with_file_name(name)
}

/// Whether FeroShell must ask for the master password at start.
#[must_use]
pub fn exists(paths: &Paths) -> bool {
    vault_path(paths).exists()
}

/// Reads a sealed file, `None` when it is not there.
fn read_text(path: &Path) -> io::Result<Option<String>> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > (feroshell_sealed::MAX_CONTENT as u64) * 2 => {
            return Err(bad(&format!("{} is too big", path.display())));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn open_err(path: &Path, e: OpenError) -> io::Error {
    match e {
        OpenError::WrongPassphrase => bad(&format!(
            "{} no longer opens with this master password (was it changed in \
             another FeroShell window?); restart FeroShell",
            path.display()
        )),
        e => bad(&format!("{}: {e}", path.display())),
    }
}

/// Removes `path`; a missing file is fine.
fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

impl Persist {
    /// Plain files, no vault.
    #[must_use]
    pub fn plain(paths: Paths) -> Arc<Self> {
        Arc::new(Persist {
            paths,
            vault: RwLock::new(None),
        })
    }

    /// Opens the vault with the master password (slow: run it off the UI
    /// thread).
    ///
    /// # Errors
    /// The wrong password, or the file could not be read.
    pub fn unlock(paths: Paths, password: &str) -> Result<Arc<Self>, UnlockError> {
        let path = vault_path(&paths);
        let text = read_text(&path)
            .map_err(|e| UnlockError::Other(format!("{}: {e}", path.display())))?
            .ok_or_else(|| UnlockError::Other(format!("{} is gone", path.display())))?;
        let (content, key) = feroshell_sealed::open(password, &text).map_err(|e| match e {
            OpenError::WrongPassphrase => UnlockError::WrongPassword,
            e => UnlockError::Other(format!("{}: {e}", path.display())),
        })?;
        Content::parse(&content).map_err(|e| UnlockError::Other(e.to_string()))?;
        Ok(Arc::new(Persist {
            paths,
            vault: RwLock::new(Some(Vault { key })),
        }))
    }

    /// Whether the vault is in use.
    #[must_use]
    pub fn is_vault(&self) -> bool {
        self.vault.read().is_ok_and(|v| v.is_some())
    }

    /// Where the files are.
    #[must_use]
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Where the sessions and settings are kept, for messages.
    #[must_use]
    pub fn vault_path(&self) -> PathBuf {
        vault_path(&self.paths)
    }

    /// The connection log file in use.
    #[must_use]
    pub fn log_path(&self) -> PathBuf {
        if self.is_vault() {
            sealed_log_path(&self.paths)
        } else {
            self.paths.connection_log.clone()
        }
    }

    fn lock_err() -> io::Error {
        io::Error::other("vault lock poisoned")
    }

    /// The vault's content, read from its file now.
    fn read_content(&self, vault: &Vault) -> io::Result<Content> {
        let path = self.vault_path();
        let text = read_text(&path)?.ok_or_else(|| {
            bad(&format!(
                "{} is gone (was the master password removed in another FeroShell \
                 window?); restart FeroShell",
                path.display()
            ))
        })?;
        let bytes = vault.key.open(&text).map_err(|e| open_err(&path, e))?;
        Content::parse(&bytes)
    }

    fn write_content(&self, key: &Key, content: &Content) -> io::Result<()> {
        let sealed = key.seal(&content.to_bytes()?).map_err(io::Error::other)?;
        crate::portable::write_replacing(&self.vault_path(), sealed.as_bytes())
    }

    /// Reads the vault, changes it with `f` and writes it.
    fn update(&self, f: impl FnOnce(&mut Content)) -> io::Result<()> {
        let guard = self.vault.write().map_err(|_| Self::lock_err())?;
        let vault = guard.as_ref().ok_or_else(|| io::Error::other("no vault"))?;
        let mut content = self.read_content(vault)?;
        f(&mut content);
        self.write_content(&vault.key, &content)
    }

    /// One part of the vault, or `Err(None)` without a vault.
    fn part<T>(&self, f: impl FnOnce(&Content) -> T) -> Result<io::Result<T>, ()> {
        let guard = self.vault.read().map_err(|_| ())?;
        let Some(vault) = guard.as_ref() else {
            return Err(());
        };
        Ok(self.read_content(vault).map(|c| f(&c)))
    }

    /// The settings file's text, `None` when there is none.
    ///
    /// # Errors
    /// It could not be read.
    pub fn read_settings(&self) -> io::Result<Option<String>> {
        match self.part(|c| c.settings.clone()) {
            Ok(r) => r,
            Err(()) => feroshell_platform::read_file(&self.paths.settings())?
                .map(|b| String::from_utf8(b).map_err(|_| bad("settings.toml is not text")))
                .transpose(),
        }
    }

    /// Writes the settings.
    ///
    /// # Errors
    /// They could not be written.
    pub fn write_settings(&self, text: &str) -> io::Result<()> {
        if self.is_vault() {
            self.update(|c| c.settings = Some(text.to_owned()))
        } else {
            feroshell_platform::write_file_atomic(&self.paths.settings(), text.as_bytes())
        }
    }

    /// A plain settings file that cannot be read is put aside as
    /// `settings.toml.bad`; in the vault it is overwritten at the next
    /// save. Says where it was put, if anywhere.
    #[must_use]
    pub fn put_aside_bad_settings(&self) -> Option<PathBuf> {
        if self.is_vault() {
            return None;
        }
        let p = self.paths.settings();
        let to = p.with_extension("toml.bad");
        std::fs::rename(&p, &to).ok().map(|()| to)
    }

    /// The connection log's text, `None` when there is none.
    ///
    /// # Errors
    /// It could not be read.
    pub fn read_log(&self) -> io::Result<Option<String>> {
        let guard = self.vault.read().map_err(|_| Self::lock_err())?;
        match guard.as_ref() {
            Some(v) => {
                let path = sealed_log_path(&self.paths);
                match read_text(&path)? {
                    None => Ok(None),
                    Some(t) => {
                        let b = v.key.open(&t).map_err(|e| open_err(&path, e))?;
                        String::from_utf8(b.to_vec())
                            .map(Some)
                            .map_err(|_| bad("the connection log is not text"))
                    }
                }
            }
            None => match std::fs::read_to_string(&self.paths.connection_log) {
                Ok(t) => Ok(Some(t)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
        }
    }

    /// Writes the whole connection log, or `Ok(false)` without a vault
    /// (the caller then writes the plain file its own way).
    ///
    /// # Errors
    /// It could not be written.
    pub fn write_sealed_log(&self, text: &str) -> io::Result<bool> {
        let guard = self.vault.read().map_err(|_| Self::lock_err())?;
        let Some(v) = guard.as_ref() else {
            return Ok(false);
        };
        let sealed = v.key.seal(text.as_bytes()).map_err(io::Error::other)?;
        crate::portable::write_replacing(&sealed_log_path(&self.paths), sealed.as_bytes())?;
        Ok(true)
    }

    fn get_passphrase(&self, account: &str) -> Result<io::Result<Option<Zeroizing<String>>>, ()> {
        self.part(|c| {
            c.passphrases
                .get(account)
                .map(|p| Zeroizing::new(p.clone()))
        })
    }

    /// Moves the sessions, settings, connection log and the given
    /// remembered passphrases into a new vault under `password`, then
    /// removes their plain files. Slow: run it off the UI thread.
    /// Says what was left behind, if anything.
    ///
    /// # Errors
    /// The vault could not be made; nothing changed then.
    pub fn set(
        &self,
        password: &str,
        passphrases: Vec<(String, Zeroizing<String>)>,
    ) -> Result<Vec<String>, String> {
        let mut guard = self
            .vault
            .write()
            .map_err(|_| "vault lock poisoned".to_owned())?;
        if guard.is_some() {
            return Err("A master password is set already.".into());
        }
        let path = self.vault_path();
        if path.exists() {
            return Err(format!(
                "{} is there already; move it away first.",
                path.display()
            ));
        }
        let text = |p: &Path| -> Result<Option<String>, String> {
            feroshell_platform::read_file(p)
                .map_err(|e| format!("{}: {e}", p.display()))?
                .map(|b| String::from_utf8(b).map_err(|_| format!("{} is not text", p.display())))
                .transpose()
        };
        let mut content = Content::new();
        content.profiles = text(&self.paths.profiles())?;
        content.settings = text(&self.paths.settings())?;
        for (account, p) in passphrases {
            content.passphrases.insert(account, p.to_string());
        }
        let log = match std::fs::read_to_string(&self.paths.connection_log) {
            Ok(t) => Some(Zeroizing::new(t)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", self.paths.connection_log.display())),
        };
        let key = new_key(password)?;
        let sealed = key.seal(&content.to_bytes().map_err(|e| e.to_string())?)?;
        // Read it back before anything plain goes.
        Content::parse(
            &key.open(&sealed)
                .map_err(|e| format!("The vault did not read back: {e}"))?,
        )
        .map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&self.paths.config_dir)
            .map_err(|e| format!("{}: {e}", self.paths.config_dir.display()))?;
        let sealed_log = log.as_ref().map(|l| key.seal(l.as_bytes())).transpose()?;
        if let Some(s) = &sealed_log {
            crate::portable::write_replacing(&sealed_log_path(&self.paths), s.as_bytes())
                .map_err(|e| format!("{}: {e}", sealed_log_path(&self.paths).display()))?;
        }
        if let Err(e) = crate::portable::write_replacing(&path, sealed.as_bytes()) {
            let _ = remove(&sealed_log_path(&self.paths));
            return Err(format!("{}: {e}", path.display()));
        }
        *guard = Some(Vault { key });
        drop(guard);
        let mut left = Vec::new();
        for p in [
            self.paths.profiles(),
            self.paths.settings(),
            self.paths.connection_log.clone(),
        ] {
            if let Err(e) = remove(&p) {
                left.push(format!("{} could not be removed: {e}", p.display()));
            }
        }
        Ok(left)
    }

    /// Checks `password` against the vault (slow).
    ///
    /// # Errors
    /// The wrong password, or no vault.
    pub fn check(&self, password: &str) -> Result<(), UnlockError> {
        let text = read_text(&self.vault_path())
            .map_err(|e| UnlockError::Other(e.to_string()))?
            .ok_or_else(|| UnlockError::Other("The vault file is gone.".into()))?;
        feroshell_sealed::open(password, &text)
            .map(|_| ())
            .map_err(|e| match e {
                OpenError::WrongPassphrase => UnlockError::WrongPassword,
                e => UnlockError::Other(e.to_string()),
            })
    }

    /// Seals the vault and the connection log under `new` (slow).
    ///
    /// # Errors
    /// The current password is wrong, or a file could not be written
    /// (the old key stays in use then).
    pub fn change(&self, current: &str, new: &str) -> Result<(), UnlockError> {
        self.check(current)?;
        let other = |e: String| UnlockError::Other(e);
        let key = new_key(new).map_err(other)?;
        let mut guard = self
            .vault
            .write()
            .map_err(|_| other("vault lock poisoned".into()))?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| other("No master password is set.".into()))?;
        let content = self.read_content(vault).map_err(|e| other(e.to_string()))?;
        let log_path = sealed_log_path(&self.paths);
        let log = match read_text(&log_path).map_err(|e| other(e.to_string()))? {
            Some(t) => Some(
                vault
                    .key
                    .open(&t)
                    .map_err(|e| other(open_err(&log_path, e).to_string()))?,
            ),
            None => None,
        };
        // The log first: if the vault then fails, the log is resealed
        // with the old key again.
        if let Some(l) = &log {
            let s = key.seal(l).map_err(other)?;
            crate::portable::write_replacing(&log_path, s.as_bytes())
                .map_err(|e| other(e.to_string()))?;
        }
        if let Err(e) = self.write_content(&key, &content) {
            if let Some(l) = &log
                && let Ok(s) = vault.key.seal(l)
            {
                let _ = crate::portable::write_replacing(&log_path, s.as_bytes());
            }
            return Err(other(e.to_string()));
        }
        *guard = Some(Vault { key });
        Ok(())
    }

    /// Writes the sessions, settings and connection log back as plain
    /// files and removes the vault (slow). The remembered passphrases are
    /// returned for the caller to put back in the keychain.
    ///
    /// # Errors
    /// The current password is wrong, or a file could not be written (the
    /// vault stays then).
    pub fn remove_vault(
        &self,
        current: &str,
    ) -> Result<Vec<(String, Zeroizing<String>)>, UnlockError> {
        self.check(current)?;
        let other = |e: String| UnlockError::Other(e);
        let mut guard = self
            .vault
            .write()
            .map_err(|_| other("vault lock poisoned".into()))?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| other("No master password is set.".into()))?;
        let content = self.read_content(vault).map_err(|e| other(e.to_string()))?;
        let log_path = sealed_log_path(&self.paths);
        let log = match read_text(&log_path).map_err(|e| other(e.to_string()))? {
            Some(t) => Some(
                vault
                    .key
                    .open(&t)
                    .map_err(|e| other(open_err(&log_path, e).to_string()))?,
            ),
            None => None,
        };
        let plain = |p: &Path, text: &[u8]| {
            crate::portable::write_replacing(p, text)
                .map_err(|e| other(format!("{}: {e}", p.display())))
        };
        if let Some(t) = &content.profiles {
            plain(&self.paths.profiles(), t.as_bytes())?;
        }
        if let Some(t) = &content.settings {
            plain(&self.paths.settings(), t.as_bytes())?;
        }
        if let Some(l) = &log {
            plain(&self.paths.connection_log, l)?;
        }
        remove(&self.vault_path()).map_err(|e| other(e.to_string()))?;
        let _ = remove(&log_path);
        *guard = None;
        Ok(content
            .passphrases
            .iter()
            .map(|(a, p)| (a.clone(), Zeroizing::new(p.clone())))
            .collect())
    }
}

/// The profiles (and `known_hosts`) as fero-core's [`Storage`]: the
/// profiles from the vault when there is one.
pub struct PersistStorage {
    persist: Arc<Persist>,
    files: FileStorage,
}

impl PersistStorage {
    /// Storage through `persist`.
    #[must_use]
    pub fn new(persist: Arc<Persist>) -> Self {
        let files = persist.paths.storage();
        PersistStorage { persist, files }
    }
}

impl Storage for PersistStorage {
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>> {
        if *key == StorageKey::Profiles
            && let Ok(r) = self
                .persist
                .part(|c| c.profiles.as_ref().map(|p| p.as_bytes().to_vec()))
        {
            return r;
        }
        self.files.read(key)
    }

    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()> {
        if *key == StorageKey::Profiles && self.persist.is_vault() {
            let text = String::from_utf8(data.to_vec()).map_err(|_| bad("profiles not text"))?;
            return self.persist.update(|c| c.profiles = Some(text));
        }
        self.files.write(key, data)
    }
}

/// Remembered key passphrases: in the vault when there is one (those
/// still in the keychain from before keep working), else the keychain.
pub struct PersistSecrets {
    persist: Arc<Persist>,
    keychain: Arc<dyn Secrets>,
}

impl PersistSecrets {
    /// Secrets through `persist`, with `keychain` as the OS keychain.
    #[must_use]
    pub fn new(persist: Arc<Persist>, keychain: Arc<dyn Secrets>) -> Self {
        PersistSecrets { persist, keychain }
    }
}

impl Secrets for PersistSecrets {
    fn get(&self, id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
        match self.persist.get_passphrase(&id.account()) {
            Ok(Ok(Some(p))) => Ok(Some(p)),
            Ok(Ok(None)) | Err(()) => self.keychain.get(id),
            Ok(Err(e)) => Err(e),
        }
    }

    fn set(&self, id: &SecretId, secret: &str) -> io::Result<()> {
        if self.persist.is_vault() {
            let secret = secret.to_owned();
            self.persist.update(|c| {
                c.passphrases.insert(id.account(), secret);
            })
        } else {
            self.keychain.set(id, secret)
        }
    }

    fn delete(&self, id: &SecretId) -> io::Result<()> {
        if self.persist.is_vault() {
            self.persist.update(|c| {
                if let Some(mut p) = c.passphrases.remove(&id.account()) {
                    p.zeroize();
                }
            })?;
        }
        self.keychain.delete(id)
    }
}

/// The secret named by a keychain account name, the reverse of
/// [`SecretId::account`].
#[must_use]
pub fn secret_id(account: &str) -> Option<SecretId> {
    if account == SecretId::HistoryKey.account() {
        return Some(SecretId::HistoryKey);
    }
    account
        .strip_prefix("key-passphrase:")
        .filter(|f| !f.is_empty())
        .map(|f| SecretId::KeyPassphrase {
            fingerprint: f.to_owned(),
        })
}

/// No keychain: portable FeroShell keeps nothing on the PC it runs on
/// (a master password keeps passphrases in the vault on the stick).
#[derive(Debug, Default)]
pub struct NoKeychain;

impl Secrets for NoKeychain {
    fn get(&self, _id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
        Ok(None)
    }

    fn set(&self, _id: &SecretId, _secret: &str) -> io::Result<()> {
        Err(io::Error::other(
            "portable FeroShell keeps no passwords on this PC",
        ))
    }

    fn delete(&self, _id: &SecretId) -> io::Result<()> {
        Ok(())
    }
}

/// The remembered passphrases of key files FeroShell knows of (the
/// sessions' key files and the usual ones in `~/.ssh`), by account name,
/// as found in `keychain`.
pub fn known_passphrases(
    key_files: &[String],
    keychain: &dyn Secrets,
) -> Vec<(SecretId, Zeroizing<String>)> {
    let mut files: Vec<String> = key_files.to_vec();
    for name in [
        "id_ed25519",
        "id_ecdsa",
        "id_rsa",
        "id_ed25519_sk",
        "id_ecdsa_sk",
    ] {
        files.push(format!("~/.ssh/{name}"));
    }
    let mut out: Vec<(SecretId, Zeroizing<String>)> = Vec::new();
    for f in files {
        let path = feroshell_platform::expand_home(&f);
        let Ok(text) = std::fs::read_to_string(&path).map(Zeroizing::new) else {
            continue;
        };
        let Ok(info) = fero_core::ssh::inspect_private_key(&text) else {
            continue;
        };
        let Some(fingerprint) = info.fingerprint.filter(|_| info.encrypted) else {
            continue;
        };
        let id = SecretId::KeyPassphrase { fingerprint };
        if out.iter().any(|(i, _)| *i == id) {
            continue;
        }
        if let Ok(Some(p)) = keychain.get(&id) {
            out.push((id, p));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// An in-memory keychain.
    #[derive(Default)]
    struct FakeKeychain(Mutex<BTreeMap<String, String>>);

    impl Secrets for FakeKeychain {
        fn get(&self, id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&id.account())
                .map(|s| Zeroizing::new(s.clone())))
        }
        fn set(&self, id: &SecretId, secret: &str) -> io::Result<()> {
            self.0.lock().unwrap().insert(id.account(), secret.into());
            Ok(())
        }
        fn delete(&self, id: &SecretId) -> io::Result<()> {
            self.0.lock().unwrap().remove(&id.account());
            Ok(())
        }
    }

    fn paths(name: &str) -> Paths {
        let dir =
            std::env::temp_dir().join(format!("feroshell-vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Paths {
            config_dir: dir.join("cfg"),
            known_hosts: dir.join("known_hosts"),
            ssh_config: dir.join("ssh_config"),
            log_dir: dir.join("logs"),
            connection_log: dir.join("state/connections.log"),
            portable: false,
        }
    }

    fn id(f: &str) -> SecretId {
        SecretId::KeyPassphrase {
            fingerprint: f.into(),
        }
    }

    const PW: &str = "not-the-password-1";

    #[test]
    fn set_unlock_change_remove() {
        let p = paths("cycle");
        std::fs::create_dir_all(&p.config_dir).unwrap();
        std::fs::create_dir_all(p.connection_log.parent().unwrap()).unwrap();
        std::fs::write(p.profiles(), "# sessions\nweb.example.org\n").unwrap();
        std::fs::write(p.settings(), "font_size = 13.0\n").unwrap();
        std::fs::write(&p.connection_log, "# FeroShell connection log\nline\n").unwrap();
        let persist = Persist::plain(p.clone());
        assert!(!exists(&p));
        let left = persist
            .set(PW, vec![("acct".into(), Zeroizing::new("kp".into()))])
            .unwrap();
        assert!(left.is_empty(), "{left:?}");
        assert!(persist.is_vault() && exists(&p));
        // Nothing plain is left, and nothing readable is in the vault.
        assert!(!p.profiles().exists() && !p.settings().exists());
        assert!(!p.connection_log.exists());
        let raw = std::fs::read_to_string(vault_path(&p)).unwrap();
        assert!(!raw.contains("example") && !raw.contains("font_size"));
        let log = std::fs::read_to_string(sealed_log_path(&p)).unwrap();
        assert!(!log.contains("line"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(vault_path(&p))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }

        // Another window opens it.
        assert_eq!(
            Persist::unlock(p.clone(), "wrong-password-x").unwrap_err(),
            UnlockError::WrongPassword
        );
        let other = Persist::unlock(p.clone(), PW).unwrap();
        assert_eq!(
            other.read_settings().unwrap().as_deref(),
            Some("font_size = 13.0\n")
        );
        assert!(other.read_log().unwrap().unwrap().contains("line"));
        // Each window's part survives the other's save.
        let storage = PersistStorage::new(persist.clone());
        storage.write(&StorageKey::Profiles, b"changed").unwrap();
        other.write_settings("font_size = 15.0\n").unwrap();
        assert_eq!(
            PersistStorage::new(other.clone())
                .read(&StorageKey::Profiles)
                .unwrap()
                .unwrap(),
            b"changed"
        );
        assert_eq!(
            persist.read_settings().unwrap().as_deref(),
            Some("font_size = 15.0\n")
        );

        // Change: the other window no longer writes over it.
        assert_eq!(
            persist.change("wrong-password-x", "not-the-password-2"),
            Err(UnlockError::WrongPassword)
        );
        persist.change(PW, "not-the-password-2").unwrap();
        assert!(other.write_settings("x = 1\n").is_err());
        assert!(persist.read_log().unwrap().unwrap().contains("line"));
        assert!(Persist::unlock(p.clone(), PW).is_err());
        let again = Persist::unlock(p.clone(), "not-the-password-2").unwrap();
        assert_eq!(
            again.read_settings().unwrap().as_deref(),
            Some("font_size = 15.0\n")
        );

        // Remove: plain files again, passphrases handed back.
        let back = persist.remove_vault("not-the-password-2").unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].0, "acct");
        assert_eq!(&*back[0].1, "kp");
        assert!(!persist.is_vault() && !exists(&p) && !sealed_log_path(&p).exists());
        assert_eq!(std::fs::read_to_string(p.profiles()).unwrap(), "changed");
        assert_eq!(
            persist.read_settings().unwrap().as_deref(),
            Some("font_size = 15.0\n")
        );
        assert!(
            std::fs::read_to_string(&p.connection_log)
                .unwrap()
                .contains("line")
        );
        // The window that still had it open is refused, not recreating it.
        assert!(again.write_settings("y = 1\n").is_err());
        assert!(!exists(&p));
        let _ = std::fs::remove_dir_all(p.config_dir.parent().unwrap());
    }

    #[test]
    fn account_names_round_trip() {
        let i = id("SHA256:abc");
        assert_eq!(secret_id(&i.account()), Some(i));
        assert_eq!(secret_id("key-passphrase:"), None);
        assert_eq!(secret_id("other"), None);
        assert_eq!(
            secret_id(&SecretId::HistoryKey.account()),
            Some(SecretId::HistoryKey)
        );
    }

    #[test]
    fn secrets_go_to_the_vault_with_one() {
        let p = paths("secrets");
        let persist = Persist::plain(p.clone());
        let keychain = Arc::new(FakeKeychain::default());
        let s = PersistSecrets::new(persist.clone(), keychain.clone());
        s.set(&id("old"), "in-keychain").unwrap();
        assert!(keychain.get(&id("old")).unwrap().is_some());
        persist.set(PW, Vec::new()).unwrap();
        // From before: still found in the keychain.
        assert_eq!(&*s.get(&id("old")).unwrap().unwrap(), "in-keychain");
        // New ones go in the vault only.
        s.set(&id("new"), "in-vault").unwrap();
        assert!(keychain.get(&id("new")).unwrap().is_none());
        assert_eq!(&*s.get(&id("new")).unwrap().unwrap(), "in-vault");
        // Forgetting removes it from both.
        s.delete(&id("old")).unwrap();
        assert!(s.get(&id("old")).unwrap().is_none());
        s.delete(&id("new")).unwrap();
        assert!(s.get(&id("new")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(p.config_dir.parent().unwrap());
    }

    #[test]
    fn refuses_what_is_not_a_vault() {
        let p = paths("foreign");
        std::fs::create_dir_all(&p.config_dir).unwrap();
        // An export sealed with the same password is not a vault.
        let key = new_key(PW).unwrap();
        let sealed = key.seal(b"format = 1\nkind = \"export\"\n").unwrap();
        std::fs::write(vault_path(&p), sealed).unwrap();
        assert!(matches!(
            Persist::unlock(p.clone(), PW),
            Err(UnlockError::Other(_))
        ));
        std::fs::write(vault_path(&p), "hello").unwrap();
        assert!(matches!(
            Persist::unlock(p.clone(), PW),
            Err(UnlockError::Other(_))
        ));
        // A vault there already is never replaced by setting one.
        let persist = Persist::plain(p.clone());
        assert!(persist.set(PW, Vec::new()).is_err());
        assert_eq!(std::fs::read_to_string(vault_path(&p)).unwrap(), "hello");
        let _ = std::fs::remove_dir_all(p.config_dir.parent().unwrap());
    }
}
