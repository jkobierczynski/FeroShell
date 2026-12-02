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
//!
//! Terminals that start together (a workspace, several tabs at once) do
//! not each log in: the first one [`claim`]s the key and makes the
//! connection, the others wait for it and then join it (or, when it
//! failed, the next one tries).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use tokio::sync::watch;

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
        "{}@{}:{} auth={auth} rsa={} legacy={} keepalive={} agent={} x11={}",
        p.user,
        p.host.to_ascii_lowercase(),
        p.port,
        p.allow_rsa_sha2,
        p.legacy_algorithms,
        p.keepalive_secs,
        // sshd gives every shell of a connection the agent once one asked:
        // a terminal without forwarding must not share such a connection.
        p.forward_agent,
        // The same goes for the X11 display.
        p.forward_x11,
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
    users: Arc<AtomicUsize>,
}

static POOL: LazyLock<Mutex<HashMap<Key, Entry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn pool() -> std::sync::MutexGuard<'static, HashMap<Key, Entry>> {
    POOL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Connections being made now, each with the claim's number and what
/// waiters wait on (it ends when the [`Maker`] is dropped).
type Opening = HashMap<Key, (u64, watch::Receiver<()>)>;

static OPENING: LazyLock<Mutex<Opening>> = LazyLock::new(|| Mutex::new(HashMap::new()));

static CLAIMS: AtomicU64 = AtomicU64::new(1);

fn opening() -> std::sync::MutexGuard<'static, Opening> {
    OPENING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a terminal does about a connection for its key.
pub enum Claim {
    /// One is up: another channel on it.
    Join(Arc<Session>, Lease),
    /// Another terminal is making it: wait (`changed()` returns once that
    /// one is done, made or not), then claim again.
    Wait(watch::Receiver<()>),
    /// Make it, then [`Maker::register`] it for the others.
    Make(Maker),
}

/// The right to make the connection for a key; waiters go on when it is
/// dropped.
pub struct Maker {
    key: Key,
    id: u64,
    _done: watch::Sender<()>,
}

impl Maker {
    /// Offer the connection made to the others (see [`register`]).
    #[must_use]
    pub fn register(self, session: &Arc<Session>) -> Option<Lease> {
        register(self.key.clone(), session)
    }
}

impl Drop for Maker {
    fn drop(&mut self) {
        let mut o = opening();
        if o.get(&self.key).is_some_and(|(id, _)| *id == self.id) {
            o.remove(&self.key);
        }
    }
}

/// Join the connection for `key`, wait for the one being made, or make it.
#[must_use]
pub fn claim(key: &Key) -> Claim {
    if let Some((session, lease)) = join(key) {
        return Claim::Join(session, lease);
    }
    let mut o = opening();
    if let Some((_, rx)) = o.get(key) {
        return Claim::Wait(rx.clone());
    }
    let id = CLAIMS.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = watch::channel(());
    o.insert(key.clone(), (id, rx));
    Claim::Make(Maker {
        key: key.clone(),
        id,
        _done: tx,
    })
}

/// A terminal's hold on a shared connection.
#[derive(Debug)]
pub struct Lease {
    key: Key,
    session: Arc<Session>,
    /// The terminals on this connection (also once another connection
    /// took its place in the pool, see [`replace`]).
    users: Arc<AtomicUsize>,
}

impl Lease {
    /// Whether this is the only terminal left on the connection (then it
    /// disconnects when done).
    #[must_use]
    pub fn last(&self) -> bool {
        self.users.load(Ordering::SeqCst) <= 1
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut p = pool();
        let left = self.users.fetch_sub(1, Ordering::SeqCst) - 1;
        if left == 0
            && p.get(&self.key)
                .is_some_and(|e| Arc::ptr_eq(&e.session, &self.session))
        {
            p.remove(&self.key);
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
    e.users.fetch_add(1, Ordering::SeqCst);
    let session = e.session.clone();
    Some((
        session.clone(),
        Lease {
            key: key.clone(),
            session,
            users: e.users.clone(),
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
    Some(insert(&mut p, key, session))
}

fn insert(p: &mut HashMap<Key, Entry>, key: Key, session: &Arc<Session>) -> Lease {
    let users = Arc::new(AtomicUsize::new(1));
    p.insert(
        key.clone(),
        Entry {
            session: session.clone(),
            users: users.clone(),
        },
    );
    Lease {
        key,
        session: session.clone(),
        users,
    }
}

/// The connection for `key` refused another session (sshd's
/// `MaxSessions`, 10 by default; tinysshd takes one): `session`, a login of
/// its own, takes its place for the terminals that open next, so they
/// share that one instead. The terminals on the old connection keep it.
#[must_use]
pub fn replace(key: Key, session: &Arc<Session>) -> Lease {
    insert(&mut pool(), key, session)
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

    #[test]
    fn the_first_claim_makes_the_others_wait() {
        let k = key(&profile("carol@claims"), &[]);
        let Claim::Make(maker) = claim(&k) else {
            panic!("the first claim should make it");
        };
        let Claim::Wait(rx) = claim(&k) else {
            panic!("the second claim should wait");
        };
        assert!(rx.has_changed().is_ok(), "still being made");
        drop(maker);
        assert!(
            rx.has_changed().is_err(),
            "the maker is gone: waiters go on"
        );
        // Nothing was made: the next claim makes it.
        assert!(matches!(claim(&k), Claim::Make(_)));
    }
}
