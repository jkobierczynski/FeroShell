// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! File transfer's work beyond a single file: whole folders, what to do
//! when a file is already there, permissions, and deleting folders on the
//! server.
//!
//! Folders are walked before anything is sent, so the conflict question can
//! be asked about the files that clash. Inside a folder, links are not
//! followed (a link the user picked on purpose is). Server names become
//! local names only through [`fero_core::sanitize::local_file_name`], one
//! path component at a time, so a server cannot steer a download out of the
//! folder it goes to.

use std::path::{Path, PathBuf};

use fero_core::sftp::{EntryKind, join};

use crate::remote::{DirEntry, RemoteSftp as Sftp};

/// At most this many files in one send; the rest is left out with a note.
pub const MAX_FILES: usize = 20_000;
/// Folders deeper than this are left out.
pub const MAX_DEPTH: usize = 32;

/// Permission bits as the Permissions box shows them: `755`, or `2775`
/// with special bits.
#[must_use]
pub fn mode_text(mode: u32) -> String {
    let m = mode & 0o7777;
    if m > 0o777 {
        format!("{m:04o}")
    } else {
        format!("{m:03o}")
    }
}

/// The permission bits typed in the Permissions box, given the entry's
/// mode now (`old`) and whether it is a folder. Takes octal (`755`,
/// `0640`, `2775`), the nine letters `ls -l` shows (`rwxr-x---`), or
/// chmod's symbolic clauses (`u+x`, `go-w`, `a=r,u+w`, `+X`). Three octal
/// digits or nine letters keep a folder's setgid and sticky bits, as GNU
/// chmod does. (FeroSSH's `parse_mode`.)
///
/// # Errors
/// What is wrong with `text`, in words for the user.
pub fn parse_mode(text: &str, old: u32, dir: bool) -> Result<u32, String> {
    let text = text.trim();
    let old = old & 0o7777;
    let keep = if dir { old & 0o7000 } else { 0 };
    if text.is_empty() {
        return Err("Type permissions, such as 755 or u+x.".into());
    }
    if text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        if text.len() > 4 {
            return Err(format!("{text} is too long for permissions."));
        }
        let m = u32::from_str_radix(text, 8).map_err(|e| e.to_string())?;
        return Ok(if text.len() <= 3 { m | keep } else { m });
    }
    let letters = text
        .strip_prefix(['-', 'd'])
        .filter(|t| t.len() == 9)
        .unwrap_or(text);
    if letters.len() == 9 && letters.bytes().all(|b| b"rwx-".contains(&b)) {
        let mut m = 0;
        for (i, (b, want)) in letters.bytes().zip(b"rwxrwxrwx".iter()).enumerate() {
            if b == *want {
                m |= 1 << (8 - i);
            } else if b != b'-' {
                return Err(format!("{text}: {} is out of place.", b as char));
            }
        }
        return Ok(m | keep);
    }
    let mut m = old;
    for clause in text.split(',') {
        let bad = || format!("{clause} is not a permission change (try 755 or u+x).");
        let ops_at = clause.find(['+', '-', '=']).ok_or_else(bad)?;
        let (who_text, mut rest) = clause.split_at(ops_at);
        let mut who = 0u32;
        for c in who_text.chars() {
            who |= match c {
                'u' => 0o4700,
                'g' => 0o2070,
                'o' => 0o1007,
                'a' => 0o7777,
                _ => return Err(bad()),
            };
        }
        if who == 0 {
            who = 0o7777;
        }
        while let Some(op) = rest.chars().next() {
            let perms_end = rest
                .get(1..)
                .and_then(|r| r.find(['+', '-', '=']))
                .map_or(rest.len(), |n| n + 1);
            let perms = rest.get(1..perms_end).unwrap_or_default();
            rest = rest.get(perms_end..).unwrap_or_default();
            let mut bits = 0u32;
            for c in perms.chars() {
                bits |= match c {
                    'r' => 0o444,
                    'w' => 0o222,
                    'x' => 0o111,
                    'X' if dir || old & 0o111 != 0 => 0o111,
                    'X' => 0,
                    's' => 0o6000,
                    't' => 0o1000,
                    _ => return Err(bad()),
                };
            }
            let bits = bits & who;
            m = match op {
                '+' => m | bits,
                '-' => m & !bits,
                '=' => (m & !(who & 0o777)) | bits,
                _ => return Err(bad()),
            };
        }
    }
    Ok(m)
}

/// What to do with a file that is there already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Overwrite,
    Skip,
    /// Send it under a free name: `a (1).txt`.
    KeepBoth,
}

/// One file of a send, ready to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub upload: bool,
    pub remote: String,
    pub local: PathBuf,
    pub total: Option<u64>,
    /// The path as the question shows it (relative to where it goes).
    pub shown: String,
    /// The target is there already.
    pub exists: bool,
    /// Uploads: a free name for Keep both, when the target exists.
    pub alt_remote: Option<String>,
}

/// A send, walked.
#[derive(Debug, Default)]
pub struct Plan {
    pub files: Vec<Planned>,
    /// What was left out, and why.
    pub notes: Vec<String>,
}

impl Plan {
    fn note(&mut self, n: String) {
        if self.notes.len() < 20 {
            self.notes.push(n);
        }
    }

    fn full(&mut self) -> bool {
        if self.files.len() >= MAX_FILES {
            if !self.notes.iter().any(|n| n.starts_with("More than")) {
                self.note(format!(
                    "More than {MAX_FILES} files: the rest was left out."
                ));
            }
            return true;
        }
        false
    }
}

/// `name (n).ext` for `n`: the names Keep both tries.
#[must_use]
pub fn numbered(name: &str, n: u32) -> String {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    format!("{stem} ({n}){ext}")
}

/// Walk what is sent from the server (`entries`, in folder `cwd`) into the
/// local folder `dir`. Local folders are made on the way; a file in the
/// way of one is reported, not replaced.
pub async fn plan_download(sftp: &Sftp, cwd: &str, entries: Vec<DirEntry>, dir: &Path) -> Plan {
    let mut plan = Plan::default();
    let mut links = 0usize;
    // (remote folder, local folder, shown prefix, depth)
    let mut folders: Vec<(String, PathBuf, String, usize)> = Vec::new();
    for e in entries {
        let Some(local_name) = fero_core::sanitize::local_file_name(&e.name) else {
            plan.note(format!("{}: no usable local name", e.display_name));
            continue;
        };
        let remote = join(cwd, &e.name);
        let local = dir.join(&local_name);
        // A link picked on purpose is followed.
        let (is_dir, size) = match e.kind {
            EntryKind::Dir => (true, None),
            EntryKind::Symlink => match sftp.stat(&remote).await {
                Ok(t) => (t.is_dir(), t.size),
                Err(err) => {
                    plan.note(format!("{}: {err}", e.display_name));
                    continue;
                }
            },
            EntryKind::File => (false, e.size),
            _ => {
                plan.note(format!("{}: not a file or folder", e.display_name));
                continue;
            }
        };
        if is_dir {
            folders.push((remote, local, local_name, 0));
        } else {
            if plan.full() {
                break;
            }
            plan.files.push(Planned {
                upload: false,
                remote,
                exists: local.exists(),
                local,
                total: size,
                shown: local_name,
                alt_remote: None,
            });
        }
    }
    while let Some((remote, local, shown, depth)) = folders.pop() {
        if depth >= MAX_DEPTH {
            plan.note(format!("{shown}: too deep, left out"));
            continue;
        }
        if local.exists() && !local.is_dir() {
            plan.note(format!("{shown}: a file of that name is in the way"));
            continue;
        }
        if let Err(e) = std::fs::create_dir_all(&local) {
            plan.note(format!("{shown}: {e}"));
            continue;
        }
        let children = match sftp.list(&remote).await {
            Ok(c) => c,
            Err(e) => {
                plan.note(format!("{shown}: {e}"));
                continue;
            }
        };
        for c in children {
            if c.name == "." || c.name == ".." {
                continue;
            }
            let Some(name) = fero_core::sanitize::local_file_name(&c.name) else {
                plan.note(format!("{shown}/{}: no usable local name", c.display_name));
                continue;
            };
            let child_shown = format!("{shown}/{name}");
            let child_remote = join(&remote, &c.name);
            let child_local = local.join(&name);
            match c.kind {
                EntryKind::Dir => folders.push((child_remote, child_local, child_shown, depth + 1)),
                EntryKind::File => {
                    if plan.full() {
                        return plan;
                    }
                    plan.files.push(Planned {
                        upload: false,
                        remote: child_remote,
                        exists: child_local.exists(),
                        local: child_local,
                        total: c.size,
                        shown: child_shown,
                        alt_remote: None,
                    });
                }
                EntryKind::Symlink => links += 1,
                _ => {}
            }
        }
    }
    if links > 0 {
        plan.note(format!(
            "{links} link(s) inside the folders were not followed."
        ));
    }
    plan
}

/// A free server name for Keep both, next to `remote`.
async fn free_remote(sftp: &Sftp, remote: &str) -> Option<String> {
    let (dir, name) = remote.rsplit_once('/').unwrap_or(("", remote));
    for n in 1..1000 {
        let candidate = format!("{dir}/{}", numbered(name, n));
        if sftp.stat(&candidate).await.is_err() {
            return Some(candidate);
        }
    }
    None
}

/// What is there on the server at `remote`: `None` nothing, `Some(dir?)`.
async fn remote_kind(sftp: &Sftp, remote: &str) -> Option<bool> {
    sftp.stat(remote).await.ok().map(|e| e.is_dir())
}

/// Walk what is sent from this computer (`paths`) into the server folder
/// `cwd`. Server folders are made on the way.
pub async fn plan_upload(sftp: &Sftp, cwd: &str, paths: Vec<PathBuf>) -> Plan {
    let mut plan = Plan::default();
    let mut links = 0usize;
    // (local path, remote path, shown, depth, picked)
    let mut todo: Vec<(PathBuf, String, String, usize, bool)> = Vec::new();
    for p in paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            plan.note(format!("{}: the name is not valid UTF-8", p.display()));
            continue;
        };
        todo.push((p, join(cwd, &name), name, 0, true));
    }
    // Files first in the order picked, then what the folders hold.
    todo.reverse();
    while let Some((local, remote, shown, depth, picked)) = todo.pop() {
        // A link picked on purpose is followed; inside folders it is not.
        let meta = if picked {
            std::fs::metadata(&local)
        } else {
            std::fs::symlink_metadata(&local)
        };
        let meta = match meta {
            Ok(m) => m,
            Err(e) => {
                plan.note(format!("{shown}: {e}"));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            links += 1;
            continue;
        }
        if meta.is_dir() {
            if depth >= MAX_DEPTH {
                plan.note(format!("{shown}: too deep, left out"));
                continue;
            }
            match remote_kind(sftp, &remote).await {
                Some(true) => {}
                Some(false) => {
                    plan.note(format!("{shown}: a file of that name is on the server"));
                    continue;
                }
                None => {
                    if let Err(e) = sftp.mkdir(&remote).await {
                        plan.note(format!("{shown}: {e}"));
                        continue;
                    }
                }
            }
            let mut children: Vec<_> = match std::fs::read_dir(&local) {
                Ok(rd) => rd.filter_map(Result::ok).collect(),
                Err(e) => {
                    plan.note(format!("{shown}: {e}"));
                    continue;
                }
            };
            children.sort_by_key(std::fs::DirEntry::file_name);
            for c in children.into_iter().rev() {
                let os = c.file_name();
                let Some(name) = os.to_str() else {
                    plan.note(format!(
                        "{shown}/{}: the name is not valid UTF-8",
                        os.to_string_lossy()
                    ));
                    continue;
                };
                todo.push((
                    c.path(),
                    join(&remote, name),
                    format!("{shown}/{name}"),
                    depth + 1,
                    false,
                ));
            }
        } else if meta.is_file() {
            if plan.full() {
                break;
            }
            let there = remote_kind(sftp, &remote).await;
            if there == Some(true) {
                plan.note(format!("{shown}: a folder of that name is on the server"));
                continue;
            }
            let exists = there.is_some();
            let alt_remote = if exists {
                free_remote(sftp, &remote).await
            } else {
                None
            };
            plan.files.push(Planned {
                upload: true,
                remote,
                local,
                total: Some(meta.len()),
                shown,
                exists,
                alt_remote,
            });
        }
    }
    if links > 0 {
        plan.note(format!(
            "{links} link(s) inside the folders were not followed."
        ));
    }
    plan
}

/// Delete `targets` on the server (name, is a folder): folders with all
/// they hold. Links are removed, never followed. Returns how many entries
/// went, or the first error (with what went before it).
///
/// # Errors
/// The first entry that could not be deleted.
pub async fn delete_remote(sftp: &Sftp, targets: Vec<(String, bool)>) -> Result<usize, String> {
    let mut gone = 0usize;
    for (path, is_dir) in targets {
        if !is_dir {
            sftp.remove_file(&path)
                .await
                .map_err(|e| format!("{path}: {e}"))?;
            gone += 1;
            continue;
        }
        // Folders in the order found; deleted deepest first.
        let mut folders = vec![(path.clone(), 0usize)];
        let mut i = 0;
        while i < folders.len() {
            let (dir, depth) = folders[i].clone();
            i += 1;
            if depth >= MAX_DEPTH {
                return Err(format!("{dir}: too deep to delete"));
            }
            let children = sftp.list(&dir).await.map_err(|e| format!("{dir}: {e}"))?;
            for c in children {
                if c.name == "." || c.name == ".." {
                    continue;
                }
                let p = join(&dir, &c.name);
                if c.kind == EntryKind::Dir {
                    folders.push((p, depth + 1));
                } else {
                    sftp.remove_file(&p)
                        .await
                        .map_err(|e| format!("{p}: {e}"))?;
                    gone += 1;
                }
            }
        }
        for (dir, _) in folders.iter().rev() {
            sftp.remove_dir(dir)
                .await
                .map_err(|e| format!("{dir}: {e}"))?;
            gone += 1;
        }
    }
    Ok(gone)
}

/// A name typed for a new or renamed local entry: one path component.
///
/// # Errors
/// Why it cannot be a name.
pub fn local_name_ok(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() || name == "." || name == ".." {
        return Err("Type a name.".into());
    }
    if name.contains('/') || (cfg!(windows) && name.contains(['\\', ':'])) {
        return Err(format!("{name}: a name cannot hold a folder separator."));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_permissions_in_three_forms() {
        assert_eq!(mode_text(0o100_755), "755");
        assert_eq!(mode_text(0o42_775), "2775");
        let file = |t| parse_mode(t, 0o644, false);
        assert_eq!(file("755"), Ok(0o755));
        assert_eq!(file("0640"), Ok(0o640));
        assert_eq!(file("4755"), Ok(0o4755));
        assert_eq!(file("rwxr-x---"), Ok(0o750));
        assert_eq!(file("-rw-r--r--"), Ok(0o644));
        assert_eq!(file("u+x"), Ok(0o744));
        assert_eq!(file("+x"), Ok(0o755));
        assert_eq!(file("go-r"), Ok(0o600));
        assert_eq!(file("a=r,u+w"), Ok(0o644));
        assert_eq!(file("u=rwx,g=rx,o="), Ok(0o750));
        assert_eq!(file("u+x-w"), Ok(0o544));
        assert_eq!(file("+X"), Ok(0o644), "X needs a folder or an x bit");
        assert_eq!(parse_mode("+X", 0o744, false), Ok(0o755));
        assert_eq!(parse_mode("+X", 0o644, true), Ok(0o755));
        assert_eq!(file("u+s"), Ok(0o4644));
        assert_eq!(file("+t"), Ok(0o1644));
        // A folder keeps setgid and sticky through three digits.
        assert_eq!(parse_mode("755", 0o2775, true), Ok(0o2755));
        assert_eq!(parse_mode("0755", 0o2775, true), Ok(0o755));
        assert_eq!(parse_mode("755", 0o4775, false), Ok(0o755));
        for bad in [
            "",
            "8",
            "77777",
            "rwz------",
            "q+x",
            "u",
            "u+y",
            "wrx------",
        ] {
            assert!(file(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn keep_both_names() {
        assert_eq!(numbered("a.txt", 1), "a (1).txt");
        assert_eq!(numbered("archive.tar.gz", 2), "archive.tar (2).gz");
        assert_eq!(numbered(".bashrc", 1), ".bashrc (1)");
        assert_eq!(numbered("Makefile", 3), "Makefile (3)");
    }

    #[test]
    fn local_names() {
        assert_eq!(local_name_ok(" new "), Ok("new"));
        assert!(local_name_ok("..").is_err());
        assert!(local_name_ok("a/b").is_err());
        assert!(local_name_ok("").is_err());
    }
}
