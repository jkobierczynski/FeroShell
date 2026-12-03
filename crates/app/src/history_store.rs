// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Command history on disk (Edit › Suggest commands as you type): one
//! file per host in a `history` folder beside the connection log (local
//! to this computer, not the roaming config), in the format of
//! [`feroshell_sealed`]. The key is a random one FeroShell makes the first
//! time and keeps as a secret ([`SecretId::HistoryKey`]): in the master
//! password vault when there is one, else in the OS keychain. Without
//! either (portable FeroShell without a master password) nothing is
//! written and history lasts while FeroShell runs. The file name is a hash
//! of the host, so a listing does not name hosts.
//!
//! [`Histories`] does the reading and writing on a thread of its own (the
//! keychain may block): the window asks it for a host's history and gets
//! it a frame or so later.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};

use fero_core::traits::{SecretId, Secrets};
use feroshell_sealed::{Kdf, Key};
use zeroize::Zeroizing;

use crate::suggest::History;

/// The folder the histories are kept in: beside the connection log.
pub fn dir(connection_log: &Path) -> PathBuf {
    connection_log
        .parent()
        .map_or_else(|| PathBuf::from("history"), |p| p.join("history"))
}

fn file(dir: &Path, key: &str) -> PathBuf {
    // FNV-1a, 64 bits: a name, not a secret (the host is checked inside).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    dir.join(format!("{h:016x}.sealed"))
}

/// The key's secret: 32 random bytes as hex. A cheap key derivation is
/// enough, since it is not a password anyone could guess.
struct Crypto {
    secret: Zeroizing<String>,
    /// For sealing; made once (each file sealed by this process shares
    /// its salt).
    key: Key,
}

impl Crypto {
    /// The kept secret, or a new one when there is none and it can be
    /// kept. `None` when no secret can be kept.
    fn get_or_make(secrets: &dyn Secrets) -> Option<Self> {
        let id = SecretId::HistoryKey;
        let secret = match secrets.get(&id) {
            Ok(Some(s)) if s.len() == 64 => s,
            Ok(_) => {
                let mut raw = Zeroizing::new([0u8; 32]);
                getrandom::fill(&mut raw[..]).ok()?;
                let s: Zeroizing<String> =
                    Zeroizing::new(raw.iter().map(|b| format!("{b:02x}")).collect());
                secrets.set(&id, &s).ok()?;
                s
            }
            Err(_) => return None,
        };
        let key = Key::with_kdf(&secret, Kdf::LOWEST).ok()?;
        Some(Self { secret, key })
    }

    fn read(&self, dir: &Path, key: &str) -> Result<Option<History>, ()> {
        let Ok(text) = std::fs::read_to_string(file(dir, key)) else {
            return Ok(None);
        };
        let (plain, _) = feroshell_sealed::open(&self.secret, &text).map_err(|_| ())?;
        let plain = std::str::from_utf8(&plain).map_err(|_| ())?;
        History::parse(plain, key).map(Some).ok_or(())
    }

    fn save(&self, dir: &Path, history: &History) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let path = file(dir, &history.key);
        let plain = Zeroizing::new(history.to_text().into_bytes());
        let sealed = self.key.seal(&plain)?;
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        std::fs::write(&tmp, sealed).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

enum Job {
    Load(String),
    Record(String, String),
    Remove(String, String),
    Clear(String),
    ClearAll,
    /// Answers once every job before it is done.
    #[cfg(test)]
    Flush(Sender<()>),
}

#[derive(Default)]
struct Shared {
    /// The histories read so far, by host.
    map: HashMap<String, History>,
    /// Hosts asked for (loaded or loading).
    asked: HashSet<String>,
    /// Lines forgotten (Shift+Delete) that the built-in list would offer
    /// again: not offered while FeroShell runs, unless run again.
    dismissed: HashSet<(String, String)>,
}

/// Every host's command history, read and written on a thread of its own.
/// Clones share it.
#[derive(Clone)]
pub struct Histories {
    shared: Arc<Mutex<Shared>>,
    tx: Sender<Job>,
}

impl std::fmt::Debug for Histories {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Histories")
    }
}

fn lock(m: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Histories {
    /// Keeps the files in `dir`, with the key in `secrets`; `repaint` runs
    /// when a history was read.
    pub fn new(
        dir: PathBuf,
        secrets: Arc<dyn Secrets>,
        repaint: impl Fn() + Send + 'static,
    ) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = channel();
        let s = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("command-history".into())
            .spawn(move || worker(&dir, secrets.as_ref(), &s, &rx, &repaint));
        if let Err(e) = spawned {
            eprintln!("FeroShell: command history: no thread ({e})");
        }
        Self { shared, tx }
    }

    /// What could finish `typed` on host `key` (see [`crate::suggest::choices`]);
    /// the host's history is read the first time it is asked for.
    pub fn choices(&self, key: &str, typed: &str) -> Vec<String> {
        let mut s = lock(&self.shared);
        if s.asked.insert(key.to_owned()) {
            let _ = self.tx.send(Job::Load(key.to_owned()));
        }
        let mut out = crate::suggest::choices(s.map.get(key), typed);
        out.retain(|c| !s.dismissed.contains(&(key.to_owned(), c.clone())));
        drop(s);
        out
    }

    /// Keeps `line` as host `key`'s most recent command.
    pub fn record(&self, key: &str, line: &str) {
        let mut s = lock(&self.shared);
        s.asked.insert(key.to_owned());
        s.dismissed.remove(&(key.to_owned(), line.to_owned()));
        s.map
            .entry(key.to_owned())
            .or_insert_with(|| History::new(key))
            .record(line);
        drop(s);
        let _ = self.tx.send(Job::Record(key.to_owned(), line.to_owned()));
    }

    /// Forgets `line` of host `key`.
    pub fn remove(&self, key: &str, line: &str) {
        let mut s = lock(&self.shared);
        s.dismissed.insert((key.to_owned(), line.to_owned()));
        if let Some(h) = s.map.get_mut(key) {
            h.remove(line);
        }
        drop(s);
        let _ = self.tx.send(Job::Remove(key.to_owned(), line.to_owned()));
    }

    /// Forgets host `key`'s history.
    pub fn clear(&self, key: &str) {
        let mut s = lock(&self.shared);
        s.map.insert(key.to_owned(), History::new(key));
        s.dismissed.retain(|(k, _)| k != key);
        drop(s);
        let _ = self.tx.send(Job::Clear(key.to_owned()));
    }

    /// Forgets every host's history.
    pub fn clear_all(&self) {
        let mut s = lock(&self.shared);
        s.map.clear();
        s.asked.clear();
        s.dismissed.clear();
        drop(s);
        let _ = self.tx.send(Job::ClearAll);
    }

    /// Waits until every change so far is on disk.
    #[cfg(test)]
    fn flush(&self) {
        let (tx, rx) = channel();
        if self.tx.send(Job::Flush(tx)).is_ok() {
            let _ = rx.recv();
        }
    }
}

fn worker(
    dir: &Path,
    secrets: &dyn Secrets,
    shared: &Mutex<Shared>,
    rx: &Receiver<Job>,
    repaint: &dyn Fn(),
) {
    // Made on the first job: the keychain is only touched once history is
    // used.
    let mut crypto: Option<Option<Crypto>> = None;
    while let Ok(job) = rx.recv() {
        let c = crypto
            .get_or_insert_with(|| Crypto::get_or_make(secrets))
            .as_ref();
        match job {
            Job::Load(key) => {
                let Some(c) = c else { continue };
                if let Ok(Some(found)) = c.read(dir, &key) {
                    let mut s = lock(shared);
                    // Commands run while it was read come after its own.
                    let mut merged = found;
                    if let Some(now) = s.map.get(&key) {
                        for line in now.to_text().lines().skip(2) {
                            merged.record(line);
                        }
                    }
                    s.map.insert(key, merged);
                    drop(s);
                    repaint();
                }
            }
            Job::Record(key, line) => change(c, dir, &key, |h| h.record(&line)),
            Job::Remove(key, line) => change(c, dir, &key, |h| h.remove(&line)),
            Job::Clear(key) => {
                let _ = std::fs::remove_file(file(dir, &key));
            }
            Job::ClearAll => clear_all(dir),
            #[cfg(test)]
            Job::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// Changes host `key`'s history as kept on disk (another window may have
/// changed it) and saves it.
fn change(c: Option<&Crypto>, dir: &Path, key: &str, f: impl FnOnce(&mut History) -> bool) {
    let Some(c) = c else { return };
    // A file this key cannot read (the key was lost with the keychain)
    // starts over.
    let mut history = c
        .read(dir, key)
        .ok()
        .flatten()
        .unwrap_or_else(|| History::new(key));
    if f(&mut history)
        && let Err(e) = c.save(dir, &history)
    {
        eprintln!("FeroShell: command history not saved: {e}");
    }
}

fn clear_all(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path
            .extension()
            .is_some_and(|x| x == "sealed" || x == "tmp")
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io;
    use std::time::{Duration, Instant};

    use super::*;

    #[derive(Default)]
    struct Mem(Mutex<HashMap<String, String>>);

    impl Secrets for Mem {
        fn get(&self, id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&id.account())
                .map(|s| Zeroizing::new(s.clone())))
        }
        fn set(&self, id: &SecretId, secret: &str) -> io::Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert(id.account(), secret.to_owned());
            Ok(())
        }
        fn delete(&self, id: &SecretId) -> io::Result<()> {
            self.0.lock().unwrap().remove(&id.account());
            Ok(())
        }
    }

    fn wait(mut f: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !f() {
            assert!(Instant::now() < end, "timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "feroshell-history-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .map(|r| r.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn history_is_kept_encrypted_and_read_again() {
        let dir = temp_dir("kept");
        let secrets: Arc<dyn Secrets> = Arc::new(Mem::default());
        let h = Histories::new(dir.clone(), Arc::clone(&secrets), || {});
        h.record("me@box:22", "systemctl status nginx");
        h.record("me@box:22", "journalctl -u nginx");
        // The worker saves after each command: wait for both, not for the
        // first file to appear.
        h.flush();
        assert_eq!(files(&dir).len(), 1);
        assert!(
            std::fs::read_to_string(&files(&dir)[0])
                .is_ok_and(|t| t.starts_with("FeroShell encrypted file"))
        );
        // Nothing of the commands or the host shows in the folder.
        let text = std::fs::read_to_string(&files(&dir)[0]).unwrap();
        assert!(!text.contains("nginx") && !text.contains("box"));
        let name = files(&dir)[0].display().to_string();
        assert!(!name.contains("box"));
        let has = |h: &Histories, typed: &str, line: &str| {
            h.choices("me@box:22", typed).iter().any(|c| c == line)
        };
        // Another window (a new FeroShell) reads it back. The file is
        // written after each command, so a window opened between the two
        // writes reads only the first: open new ones until both are there.
        let mut again = None;
        wait(|| {
            let h = Histories::new(dir.clone(), Arc::clone(&secrets), || {});
            wait(|| has(&h, "sys", "systemctl status nginx"));
            let both = has(&h, "j", "journalctl -u nginx");
            if both {
                again = Some(h);
            }
            both
        });
        let again = again.expect("read back");
        // Forgotten: gone from the file too.
        again.remove("me@box:22", "journalctl -u nginx");
        assert!(!has(&again, "jo", "journalctl -u nginx"));
        again.flush();
        // A new window reads it without.
        let third = Histories::new(dir.clone(), Arc::clone(&secrets), || {});
        wait(|| has(&third, "sys", "systemctl status nginx"));
        assert!(!has(&third, "jo", "journalctl -u nginx"));
        // Without the key, the file reads as nothing.
        let other = Histories::new(dir.clone(), Arc::new(Mem::default()), || {});
        other.choices("me@box:22", "sys");
        std::thread::sleep(Duration::from_millis(500));
        assert!(!has(&other, "sys", "systemctl status nginx"));
        again.clear_all();
        wait(|| files(&dir).is_empty());
    }

    #[test]
    fn nothing_is_written_without_a_place_for_the_key() {
        let dir = temp_dir("none");
        let none: Arc<dyn Secrets> = Arc::new(crate::vault::NoKeychain);
        let h = Histories::new(dir.clone(), none, || {});
        h.record("me@box:22", "uptime -p");
        std::thread::sleep(Duration::from_millis(300));
        assert!(files(&dir).is_empty());
        // Still offered while FeroShell runs.
        assert!(
            h.choices("me@box:22", "up")
                .iter()
                .any(|c| c == "uptime -p")
        );
    }
}
