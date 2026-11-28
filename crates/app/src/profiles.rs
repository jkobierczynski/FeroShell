// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The saved session profiles, read and written through fero-core's
//! [`Storage`] trait (`StorageKey::Profiles`, a TOML file).

use std::sync::Arc;

use fero_core::config::{Profile, ProfileList};
use fero_core::traits::{Storage, StorageKey};

/// Profiles plus where they are stored.
pub struct ProfileStore {
    storage: Arc<dyn Storage>,
    /// The profiles, in display order.
    pub list: ProfileList,
    /// The stored data could not be read: refuse to overwrite it.
    unreadable: bool,
}

impl std::fmt::Debug for ProfileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileStore")
            .field("profiles", &self.list.profiles.len())
            .finish_non_exhaustive()
    }
}

impl ProfileStore {
    /// Load the profiles. If the stored data cannot be read, start empty and
    /// return a message. Saving is then refused, so the user's file is never
    /// overwritten by an empty list.
    #[must_use]
    pub fn load(storage: Arc<dyn Storage>) -> (Self, Option<String>) {
        let (list, warning) = match storage.read(&StorageKey::Profiles) {
            Ok(None) => (ProfileList::new(), None),
            Ok(Some(data)) => match std::str::from_utf8(&data)
                .map_err(|e| e.to_string())
                .and_then(|t| toml::from_str::<ProfileList>(t).map_err(|e| e.to_string()))
            {
                Ok(l) => (l, None),
                Err(e) => (
                    ProfileList::new(),
                    Some(format!("the saved sessions could not be read: {e}")),
                ),
            },
            Err(e) => (
                ProfileList::new(),
                Some(format!("the saved sessions could not be read: {e}")),
            ),
        };
        let unreadable = warning.is_some();
        (
            Self {
                storage,
                list,
                unreadable,
            },
            warning,
        )
    }

    /// Write all profiles.
    ///
    /// # Errors
    /// A message if writing failed.
    pub fn save(&self) -> Result<(), String> {
        if self.unreadable {
            return Err(
                "sessions are not saved because the existing sessions file could not be read; \
                 fix or move profiles.toml and restart FeroShell"
                    .into(),
            );
        }
        let text = toml::to_string_pretty(&self.list).map_err(|e| e.to_string())?;
        let text =
            format!("# FeroShell saved sessions. Passwords are never stored here.\n\n{text}");
        self.storage
            .write(&StorageKey::Profiles, text.as_bytes())
            .map_err(|e| format!("cannot save sessions: {e}"))
    }

    /// Add or replace a profile and save.
    ///
    /// # Errors
    /// A message if writing failed (the change is kept in memory).
    pub fn upsert(&mut self, profile: Profile) -> Result<(), String> {
        self.list.upsert(profile);
        self.save()
    }

    /// Delete a profile and save.
    ///
    /// # Errors
    /// A message if writing failed.
    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        self.list.remove(id);
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fero_core::traits::MemoryStorage;

    #[test]
    fn round_trip_through_storage() {
        let storage = Arc::new(MemoryStorage::new());
        let (mut s, w) = ProfileStore::load(storage.clone());
        assert!(w.is_none());
        let p = Profile::new("web", "web.example.org", "jurgen");
        s.upsert(p.clone()).unwrap();
        let (t, _) = ProfileStore::load(storage.clone());
        assert_eq!(t.list.profiles, vec![p.clone()]);
        let text =
            String::from_utf8(storage.read(&StorageKey::Profiles).unwrap().unwrap()).unwrap();
        assert!(text.starts_with("# FeroShell saved sessions"), "{text}");
        s.remove(&p.id).unwrap();
        assert!(ProfileStore::load(storage).0.list.profiles.is_empty());
    }

    #[test]
    fn unreadable_data_gives_a_warning() {
        let storage = Arc::new(MemoryStorage::new());
        storage
            .write(&StorageKey::Profiles, b"[[profile]\n")
            .unwrap();
        let (mut s, w) = ProfileStore::load(storage.clone());
        assert!(s.list.profiles.is_empty());
        assert!(w.unwrap().contains("could not be read"));
        // The unreadable file is never overwritten.
        assert!(s.upsert(Profile::new("n", "h", "u")).is_err());
        assert_eq!(
            storage.read(&StorageKey::Profiles).unwrap().unwrap(),
            b"[[profile]\n"
        );
    }
}
