// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! File transfer's "Edit locally", as FeroSSH's: a server file downloaded
//! into a folder of its own under the temp folder, opened in a text editor,
//! and put back over the server's file each time the editor saves it. Here
//! is the bookkeeping: which download to wait for, which files to watch,
//! and when a save has settled enough to send. The transfers themselves go
//! through the queue.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How often the edits are looked at.
pub const TICK: Duration = Duration::from_secs(1);
/// Edit folders older than this are removed when a new edit starts.
pub const KEEP: Duration = Duration::from_secs(7 * 24 * 3600);

/// What a local file looks like on disk: changed when either part changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub modified: SystemTime,
    pub len: u64,
}

impl Stamp {
    pub fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            modified: meta.modified().ok()?,
            len: meta.len(),
        })
    }
}

/// Where a transfer of the queue is, as far as an edit cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    /// Waiting, running, being checked or paused.
    Pending,
    Done,
    /// Failed or cancelled: the queue says why.
    Failed,
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    /// Coming down in transfer `id`.
    Fetching(u64),
    /// In the editor; `sent` is what the server has.
    Open { sent: Option<Stamp> },
    /// Seen changed: sent once it stays this way for a tick, so a save
    /// that comes in pieces goes up whole.
    Settling { sent: Option<Stamp>, seen: Stamp },
    /// Going up in transfer `id`, as it was at `sending`.
    Sending { id: u64, sending: Stamp },
}

#[derive(Debug)]
struct Edit {
    /// The tab whose connection the file is on, and its name.
    tab: u64,
    host: String,
    remote: String,
    local: PathBuf,
    /// The name to show.
    name: String,
    phase: Phase,
}

/// What the files page does for the edits.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// The download is in: open it in an editor.
    Open(PathBuf),
    /// Saved: put `local` back over `remote` on tab `tab`'s connection,
    /// then say which transfer does it with [`Edits::sending`].
    PutBack {
        tab: u64,
        host: String,
        local: PathBuf,
        remote: String,
    },
    /// Something for the line under the lists: news, or (`Problem`) what
    /// went wrong.
    Notice(String),
    Problem(String),
}

/// The files being edited, across tabs.
#[derive(Debug, Default)]
pub struct Edits {
    list: Vec<Edit>,
}

impl Edits {
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Watch download `id` of `remote` (on tab `tab`) into `local`. An
    /// edit of the same file under way is replaced.
    pub fn start(&mut self, tab: (u64, &str), remote: &str, local: PathBuf, name: &str, id: u64) {
        let (tab, host) = tab;
        self.list.retain(|e| !(e.tab == tab && e.remote == remote));
        self.list.push(Edit {
            tab,
            host: host.to_owned(),
            remote: remote.to_owned(),
            local,
            name: name.to_owned(),
            phase: Phase::Fetching(id),
        });
    }

    /// The put-back of the edit of `local` runs as transfer `id`.
    pub fn sending(&mut self, local: &Path, id: u64, sending: Stamp) {
        if let Some(e) = self.list.iter_mut().find(|e| e.local == local) {
            e.phase = Phase::Sending { id, sending };
        }
    }

    /// Stop watching the edits of tabs `live` does not hold.
    pub fn retain(&mut self, live: impl Fn(u64) -> bool) {
        self.list.retain(|e| live(e.tab));
    }

    /// Move every edit on: `job` gives a transfer's state (`None` when it
    /// is gone from the queue), `stamp` a local file's.
    pub fn tick(
        &mut self,
        job: impl Fn(u64) -> Option<Job>,
        stamp: impl Fn(&Path) -> Option<Stamp>,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        self.list.retain_mut(|e| {
            match e.phase {
                Phase::Fetching(id) => match job(id) {
                    Some(Job::Done) => {
                        let Some(now) = stamp(&e.local) else {
                            return false;
                        };
                        e.phase = Phase::Open { sent: Some(now) };
                        out.push(Action::Open(e.local.clone()));
                        out.push(Action::Notice(format!(
                            "Editing {} locally: each save goes back to the server.",
                            e.name
                        )));
                    }
                    Some(Job::Pending) => {}
                    // Failed, cancelled or cleared: the queue said why.
                    Some(Job::Failed) | None => return false,
                },
                // A file that is briefly gone (an editor that saves by
                // writing a new file and renaming it) is waited for.
                Phase::Open { sent } => {
                    if let Some(now) = stamp(&e.local)
                        && Some(now) != sent
                    {
                        e.phase = Phase::Settling { sent, seen: now };
                    }
                }
                Phase::Settling { sent, seen } => match stamp(&e.local) {
                    Some(now) if now == seen => {
                        out.push(Action::PutBack {
                            tab: e.tab,
                            host: e.host.clone(),
                            local: e.local.clone(),
                            remote: e.remote.clone(),
                        });
                        // Until told which transfer: settled as sent, so a
                        // failure to start waits for the next save.
                        e.phase = Phase::Open { sent: Some(now) };
                    }
                    Some(now) => e.phase = Phase::Settling { sent, seen: now },
                    None => e.phase = Phase::Open { sent },
                },
                Phase::Sending { id, sending } => match job(id) {
                    Some(Job::Pending) => {}
                    Some(Job::Done) => {
                        e.phase = Phase::Open {
                            sent: Some(sending),
                        };
                        out.push(Action::Notice(format!("Saved {} to the server.", e.name)));
                    }
                    // Failed or cancelled (the queue shows why) or cleared
                    // from it: the next save tries again.
                    Some(Job::Failed) | None => {
                        e.phase = Phase::Open {
                            sent: Some(sending),
                        };
                        out.push(Action::Problem(format!(
                            "{} was not saved to the server: save it again to retry.",
                            e.name
                        )));
                    }
                },
            }
            true
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    fn at(secs: u64, len: u64) -> Stamp {
        Stamp {
            modified: SystemTime::UNIX_EPOCH + Duration::from_secs(secs),
            len,
        }
    }

    #[test]
    fn opens_after_the_download_and_sends_settled_saves() {
        let jobs: RefCell<HashMap<u64, Job>> = RefCell::new(HashMap::new());
        let disk: RefCell<Option<Stamp>> = RefCell::new(None);
        let mut edits = Edits::default();
        let local = PathBuf::from("/tmp/e/1/a.conf");
        jobs.borrow_mut().insert(1, Job::Pending);
        edits.start((7, "h"), "/etc/a.conf", local.clone(), "a.conf", 1);
        let tick = |edits: &mut Edits| {
            edits.tick(|id| jobs.borrow().get(&id).copied(), |_| *disk.borrow())
        };
        assert!(tick(&mut edits).is_empty());
        jobs.borrow_mut().insert(1, Job::Done);
        *disk.borrow_mut() = Some(at(10, 5));
        let out = tick(&mut edits);
        assert_eq!(out[0], Action::Open(local.clone()));
        assert!(matches!(&out[1], Action::Notice(t) if t.contains("a.conf")));
        assert!(tick(&mut edits).is_empty(), "nothing saved yet");

        // A save in two writes: sent once it holds still for a tick.
        *disk.borrow_mut() = Some(at(20, 3));
        assert!(tick(&mut edits).is_empty());
        *disk.borrow_mut() = Some(at(20, 9));
        assert!(tick(&mut edits).is_empty());
        assert_eq!(
            tick(&mut edits),
            [Action::PutBack {
                tab: 7,
                host: "h".into(),
                local: local.clone(),
                remote: "/etc/a.conf".into(),
            }]
        );
        jobs.borrow_mut().insert(2, Job::Pending);
        edits.sending(&local, 2, at(20, 9));
        // Saved again while it goes up: sent again afterwards.
        *disk.borrow_mut() = Some(at(30, 9));
        assert!(tick(&mut edits).is_empty());
        jobs.borrow_mut().insert(2, Job::Done);
        let out = tick(&mut edits);
        assert!(matches!(&out[0], Action::Notice(t) if t.starts_with("Saved")));
        assert!(tick(&mut edits).is_empty(), "the newer save settles");
        assert!(matches!(tick(&mut edits)[0], Action::PutBack { .. }));

        // A failed put-back is retried at the next save, not before.
        jobs.borrow_mut().insert(3, Job::Failed);
        edits.sending(&local, 3, at(30, 9));
        let out = tick(&mut edits);
        assert!(matches!(&out[0], Action::Problem(t) if t.contains("not saved")));
        assert!(tick(&mut edits).is_empty());

        // Saved by writing a new file and renaming it: briefly gone.
        *disk.borrow_mut() = None;
        assert!(tick(&mut edits).is_empty());
        *disk.borrow_mut() = Some(at(40, 9));
        assert!(tick(&mut edits).is_empty());
        assert!(matches!(tick(&mut edits)[0], Action::PutBack { .. }));
        assert!(!edits.is_empty());
    }

    #[test]
    fn a_failed_download_or_a_closed_tab_ends_the_edit() {
        let mut edits = Edits::default();
        edits.start((1, "h"), "/a", PathBuf::from("/x/a"), "a", 1);
        edits.start((2, "h"), "/b", PathBuf::from("/x/b"), "b", 2);
        // The same file again replaces its edit.
        edits.start((2, "h"), "/b", PathBuf::from("/x/b2"), "b", 3);
        let out = edits.tick(
            |id| Some(if id == 1 { Job::Failed } else { Job::Pending }),
            |_| Some(at(1, 1)),
        );
        assert!(out.is_empty());
        assert_eq!(edits.list.len(), 1);
        edits.retain(|tab| tab != 2);
        assert!(edits.is_empty());
    }
}
