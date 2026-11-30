// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The Local list's folder: reading it into [`filelist::Item`]s.
//!
//! Links are shown as links (with whether they lead to a folder); their
//! targets are not followed for anything else. Names that are not valid
//! UTF-8 are shown with replacement characters and kept as they are for
//! building paths.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::filelist::{Item, Kind};

/// A local folder as listed.
#[derive(Debug, Default)]
pub struct Listing {
    pub items: Vec<Item>,
    /// The file system's own names, for names that are not valid UTF-8
    /// (by the name the list shows).
    raw: HashMap<String, OsString>,
}

impl Listing {
    /// `name`'s path in `dir`.
    #[must_use]
    pub fn path(&self, dir: &Path, name: &str) -> PathBuf {
        match self.raw.get(name) {
            Some(os) => dir.join(os),
            None => dir.join(name),
        }
    }
}

/// Read `dir`. Entries that cannot be read are left out.
///
/// # Errors
/// When the folder cannot be read.
pub fn list(dir: &Path) -> std::io::Result<Listing> {
    let mut out = Listing::default();
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let os = entry.file_name();
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        let ft = meta.file_type();
        let (kind, target_dir, size) = if ft.is_symlink() {
            let target = std::fs::metadata(entry.path()).ok();
            (
                Kind::Link,
                target.as_ref().is_some_and(std::fs::Metadata::is_dir),
                target.filter(std::fs::Metadata::is_file).map(|m| m.len()),
            )
        } else if ft.is_dir() {
            (Kind::Dir, false, None)
        } else {
            (Kind::File, false, Some(meta.len()))
        };
        let name = match os.to_str() {
            Some(s) => s.to_owned(),
            None => {
                let lossy = os.to_string_lossy().into_owned();
                // Two non-UTF-8 names could look the same: keep them apart.
                let mut name = lossy.clone();
                let mut n = 1;
                while out.raw.contains_key(&name) {
                    n += 1;
                    name = format!("{lossy} ({n})");
                }
                out.raw.insert(name.clone(), os.clone());
                name
            }
        };
        out.items.push(Item {
            display: fero_core::sanitize::single_line(&name),
            name,
            kind,
            target_dir,
            size,
            modified: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
            mode: mode(&meta),
        });
    }
    Ok(out)
}

#[cfg(unix)]
fn mode(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode(_: &std::fs::Metadata) -> Option<u32> {
    None
}

/// The folder above `dir` (itself at the top: `/`, or a Windows drive).
#[must_use]
pub fn parent(dir: &Path) -> PathBuf {
    dir.parent()
        .map_or_else(|| dir.to_path_buf(), Path::to_path_buf)
}

/// A folder typed into the Local path box: `~` is the home folder, and a
/// relative path is taken from `from`.
#[must_use]
pub fn typed(from: &Path, text: &str) -> PathBuf {
    let p = feroshell_platform::expand_home(text.trim());
    if p.is_absolute() { p } else { from.join(p) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_files_folders_and_links() {
        let dir = std::env::temp_dir().join(format!("feroshell-localfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"hello").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("sub"), dir.join("to-sub")).unwrap();
            std::os::unix::fs::symlink(dir.join("a.txt"), dir.join("to-a")).unwrap();
        }
        let l = list(&dir).unwrap();
        let get = |n: &str| l.items.iter().find(|i| i.name == n).unwrap();
        assert_eq!(get("a.txt").kind, Kind::File);
        assert_eq!(get("a.txt").size, Some(5));
        assert!(get("sub").is_dir_like());
        #[cfg(unix)]
        {
            assert_eq!(get("to-sub").kind, Kind::Link);
            assert!(get("to-sub").is_dir_like());
            assert!(!get("to-a").is_dir_like());
            assert_eq!(get("to-a").size, Some(5));
            assert_eq!(l.path(&dir, "a.txt"), dir.join("a.txt"));
        }
        assert_eq!(parent(&dir.join("sub")), dir);
        assert_eq!(parent(Path::new("/")), PathBuf::from("/"));
        assert_eq!(typed(&dir, "sub"), dir.join("sub"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keeps_names_that_are_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("feroshell-localfs8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let odd = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
        std::fs::write(dir.join(odd), b"").unwrap();
        let l = list(&dir).unwrap();
        let shown = &l.items[0].name;
        assert!(shown.contains('\u{fffd}'));
        assert_eq!(l.path(&dir, shown), dir.join(odd));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
