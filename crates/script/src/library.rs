// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The example scripts that ship inside FeroShell: the same few hundred
//! one-liners FeroSSH ships, for Linux, system administration, Windows,
//! networking, databases, containers, the cloud, security and more. They
//! are embedded in the binary (one bundle file per category) and written,
//! when the user says yes, as ordinary script files under
//! `scripts/Library/<category>`, so they read, run, copy and change like
//! any other script.
//!
//! Nothing is written behind the user's back: the Scripts page asks
//! ([`should_ask`]), and [`write`] adds the missing ones, overwriting the
//! ones already there only when asked to. "Don't ask again" is kept in
//! [`DECLINED`] with how many were missing then, so the question comes
//! back only when more are missing (a newer FeroShell ships more).

use std::io;
use std::path::{Path, PathBuf};

use crate::file::parse_blocks;
use crate::steps::Snippet;
use crate::store::{file_for, file_text};

/// The folder, below the scripts folder, the library is written into.
pub const FOLDER: &str = "Library";

/// The file, in the scripts folder, that says the user declined the
/// library: it holds how many scripts were missing then.
pub const DECLINED: &str = ".library-declined";

/// The bundles built in: a category and its file of `Snippet` blocks.
const BUNDLES: &[(&str, &str)] = &[
    ("Linux", include_str!("../library/Linux.scripts")),
    (
        "System administration",
        include_str!("../library/System administration.scripts"),
    ),
    ("Windows", include_str!("../library/Windows.scripts")),
    ("Networking", include_str!("../library/Networking.scripts")),
    (
        "Network devices",
        include_str!("../library/Network devices.scripts"),
    ),
    (
        "Security & hardening",
        include_str!("../library/Security & hardening.scripts"),
    ),
    (
        "Monitoring & logs",
        include_str!("../library/Monitoring & logs.scripts"),
    ),
    (
        "Storage & backup",
        include_str!("../library/Storage & backup.scripts"),
    ),
    ("Databases", include_str!("../library/Databases.scripts")),
    (
        "Web servers & TLS",
        include_str!("../library/Web servers & TLS.scripts"),
    ),
    (
        "Containers & Kubernetes",
        include_str!("../library/Containers & Kubernetes.scripts"),
    ),
    ("DevOps", include_str!("../library/DevOps.scripts")),
    ("Cloud", include_str!("../library/Cloud.scripts")),
    (
        "Virtualization",
        include_str!("../library/Virtualization.scripts"),
    ),
    (
        "Development",
        include_str!("../library/Development.scripts"),
    ),
    ("Hacking", include_str!("../library/Hacking.scripts")),
];

/// Every library script, each in category `Library/<category>`.
#[must_use]
pub fn scripts() -> Vec<Snippet> {
    let mut out = Vec::new();
    for (category, text) in BUNDLES {
        for mut s in parse_blocks(text) {
            if s.name.trim().is_empty() || s.lines.is_empty() {
                continue;
            }
            s.category = format!("{FOLDER}/{category}");
            out.push(s);
        }
    }
    out
}

/// Each library file: where it goes under the scripts folder and what it
/// holds.
fn wanted() -> Vec<(String, String)> {
    scripts()
        .iter()
        .map(|s| (file_for(s), file_text(s)))
        .collect()
}

/// `rel` (`/` between parts) under `dir`, if it stays within it.
fn under(dir: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = dir.to_path_buf();
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains(['\\', ':']) {
            return None;
        }
        p.push(part);
    }
    Some(p)
}

/// How the library stands against the scripts folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Library scripts not in the folder.
    pub missing: usize,
    /// Library scripts already there.
    pub present: usize,
}

impl Status {
    /// The whole library.
    #[must_use]
    pub fn total(&self) -> usize {
        self.missing + self.present
    }
}

/// Looks over the scripts folder without changing anything.
#[must_use]
pub fn status(scripts_dir: &Path) -> Status {
    let (mut missing, mut present) = (0, 0);
    for (rel, _) in wanted() {
        match under(scripts_dir, &rel) {
            Some(p) if p.exists() => present += 1,
            Some(_) => missing += 1,
            None => {}
        }
    }
    Status { missing, present }
}

/// Whether to ask the user to add the library: some of it is missing,
/// and they have not declined that many (or more) before.
#[must_use]
pub fn should_ask(scripts_dir: &Path, status: Status) -> bool {
    let declined = std::fs::read_to_string(scripts_dir.join(DECLINED))
        .ok()
        .and_then(|t| t.trim().parse::<usize>().ok());
    status.missing > 0 && declined.is_none_or(|n| status.missing > n)
}

/// Remembers that the user does not want the `missing` library scripts.
///
/// # Errors
/// The folder cannot be written.
pub fn decline(scripts_dir: &Path, missing: usize) -> io::Result<()> {
    std::fs::create_dir_all(scripts_dir)?;
    std::fs::write(scripts_dir.join(DECLINED), format!("{missing}\n"))
}

/// What a [`write`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// Scripts written.
    pub written: usize,
    /// Scripts left as the user had them.
    pub kept: usize,
}

/// Writes the library into the scripts folder: the missing scripts
/// always, the ones already there only when `overwrite`.
///
/// # Errors
/// The first file that could not be written; what was written stays.
pub fn write(scripts_dir: &Path, overwrite: bool) -> io::Result<Written> {
    let (mut written, mut kept) = (0, 0);
    for (rel, text) in wanted() {
        let Some(path) = under(scripts_dir, &rel) else {
            continue;
        };
        if path.exists() && !overwrite {
            kept += 1;
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("library-tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &path)?;
        written += 1;
    }
    let _ = std::fs::remove_file(scripts_dir.join(DECLINED));
    Ok(Written { written, kept })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_bundle_parses_into_scripts_with_unique_files() {
        let all = scripts();
        assert!(all.len() > 300, "{}", all.len());
        for (category, _) in BUNDLES {
            let c = format!("{FOLDER}/{category}");
            assert!(all.iter().any(|s| s.category == c), "{category} is empty");
        }
        let mut files: Vec<String> = all.iter().map(file_for).collect();
        files.sort();
        let n = files.len();
        files.dedup();
        assert_eq!(files.len(), n, "two scripts share a file");
        for (rel, text) in wanted() {
            assert!(crate::store::parse_file(&text, "x").is_some(), "{rel}");
        }
    }

    #[test]
    fn writing_adds_the_missing_and_keeps_the_users_edits() {
        let d = std::env::temp_dir().join(format!("feroshell-library-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let st = status(&d);
        assert_eq!(st.present, 0);
        assert!(should_ask(&d, st));
        decline(&d, st.missing).unwrap();
        assert!(!should_ask(&d, status(&d)));

        let (rel, _) = wanted().into_iter().next().unwrap();
        let mine = under(&d, &rel).unwrap();
        std::fs::create_dir_all(mine.parent().unwrap()).unwrap();
        std::fs::write(&mine, "mine").unwrap();
        let done = write(&d, false).unwrap();
        assert_eq!((done.written, done.kept), (st.missing - 1, 1));
        assert_eq!(std::fs::read_to_string(&mine).unwrap(), "mine");
        assert_eq!(status(&d).missing, 0);
        assert!(!d.join(DECLINED).exists());

        // One deleted later: asked again, unless declined for that one.
        std::fs::remove_file(&mine).unwrap();
        assert!(should_ask(&d, status(&d)));
        decline(&d, 1).unwrap();
        assert!(!should_ask(&d, status(&d)));

        let done = write(&d, true).unwrap();
        assert_eq!(done.written, st.total());
        assert_ne!(std::fs::read_to_string(&mine).unwrap(), "mine");
        let _ = std::fs::remove_dir_all(&d);
    }
}
