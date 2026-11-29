// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Shared connections: a new terminal on a host that is already connected
//! opens another channel on that connection instead of logging in again
//! (no second password, one-time code or security-key touch).
//!
//! The pool is keyed by everything that decides how a connection is made
//! and who it logs in as (host, port, user, authentication, algorithm
//! switches, keepalive and the jump hosts on the way), so a terminal only
//! joins a connection it would have made the same way itself. Each
//! terminal on a connection holds a [`Lease`]; the last one to go
//! disconnects it.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use fero_core::config::{AuthPreference, Profile};

use crate::remote::Remote as Session;

/// What makes two connections the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key(Vec<String>);

/// One hop's part of a [`Key`].
fn hop(p: &Profile) -> String {
    let auth = match &p.auth {
        AuthPreference::Agent => "agent".to_owned(),
        AuthPreference::KeyFile { path } => format!("key:{path}"),
        AuthPreference::Password => "password".to_owned(),
        AuthPreference::KeyboardInteractive => "kbd".to_owned(),
        // A method added later: its full description keeps it apart.
        other => format!("{other:?}"),
    };
    format!(
        "{}@{}:{} auth={auth} rsa={} keepalive={}",
        p.user,
        p.host.to_ascii_lowercase(),
        p.port,
        p.allow_rsa_sha2,
        p.keepalive_secs,
    )
}

/// The key of a connection to `target` through `jumps` (in order).
#[must_use]
pub fn key(target: &Profile, jumps: &[Profile]) -> Key {
    Key(jumps
        .iter()
        .chain(std::iter::once(target))
        .map(hop)
        .collect())
}

struct Entry {
    session: Arc<Session>,
    users: usize,
}

static POOL: LazyLock<Mutex<HashMap<Key, Entry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn pool() -> std::sync::MutexGuard<'static, HashMap<Key, Entry>> {
    POOL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A terminal's hold on a shared connection.
#[derive(Debug)]
pub struct Lease {
    key: Key,
    session: Arc<Session>,
}

impl Lease {
    /// Whether this is the only terminal left on the connection (then it
    /// disconnects when done).
    #[must_use]
    pub fn last(&self) -> bool {
        pool()
            .get(&self.key)
            .is_none_or(|e| !Arc::ptr_eq(&e.session, &self.session) || e.users <= 1)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut p = pool();
        if let Some(e) = p.get_mut(&self.key)
            && Arc::ptr_eq(&e.session, &self.session)
        {
            e.users -= 1;
            if e.users == 0 {
                p.remove(&self.key);
            }
        }
    }
}

/// Join the live connection for `key`, if there is one. A connection that
/// has ended (dropped, closed) is forgotten.
#[must_use]
pub fn join(key: &Key) -> Option<(Arc<Session>, Lease)> {
    let mut p = pool();
    let e = p.get_mut(key)?;
    if e.session.end_reason().is_some() {
        p.remove(key);
        return None;
    }
    e.users += 1;
    let session = e.session.clone();
    Some((
        session.clone(),
        Lease {
            key: key.clone(),
            session,
        },
    ))
}

/// Offer a new connection for others to join. When another terminal
/// registered one for the same key meanwhile (two started at once), this
/// one stays private: `None`.
#[must_use]
pub fn register(key: Key, session: &Arc<Session>) -> Option<Lease> {
    let mut p = pool();
    if let Some(e) = p.get(&key)
        && e.session.end_reason().is_none()
    {
        return None;
    }
    p.insert(
        key.clone(),
        Entry {
            session: session.clone(),
            users: 1,
        },
    );
    Some(Lease {
        key,
        session: session.clone(),
    })
}

/// How many connections are shared now (for tests and the status line).
#[cfg(test)]
fn len() -> usize {
    pool().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(dest: &str) -> Profile {
        Profile::parse_destination(dest, "me")
    }

    #[test]
    fn key_covers_what_makes_a_connection() {
        let a = profile("alice@web1:22");
        assert_eq!(key(&a, &[]), key(&profile("alice@WEB1"), &[]));
        let mut other_auth = a.clone();
        other_auth.auth = AuthPreference::Password;
        let mut rsa = a.clone();
        rsa.allow_rsa_sha2 = !rsa.allow_rsa_sha2;
        // Names, groups, forwards, tmux and logging are not part of it.
        let mut cosmetic = a.clone();
        cosmetic.name = "Web".into();
        cosmetic.group = "prod".into();
        cosmetic.tmux_session = "main".into();
        cosmetic.log_session = true;
        assert_eq!(key(&a, &[]), key(&cosmetic, &[]));
        for different in [
            key(&profile("bob@web1"), &[]),
            key(&profile("alice@web1:2222"), &[]),
            key(&profile("alice@web2"), &[]),
            key(&other_auth, &[]),
            key(&rsa, &[]),
            key(&a, &[profile("jump@bastion")]),
        ] {
            assert_ne!(key(&a, &[]), different);
        }
        assert_ne!(
            key(&a, &[profile("jump@bastion")]),
            key(&a, &[profile("jump@bastion2")])
        );
        assert_eq!(len(), 0);
    }
}
