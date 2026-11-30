// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Opening a file downloaded for File transfer's "Edit locally" in an
//! editor: one that shows it, never one that runs it. The file comes from
//! a server, so its kind (a script, an `.exe`, a `.desktop` file) must not
//! decide that it runs.
//!
//! - **Windows** (as FeroSSH): the file type's *Edit* verb, else Notepad.
//!   Never *Open*, which runs scripts and programs.
//! - **macOS**: `open -t`, the default text editor whatever the file's kind.
//! - **Linux and the like**: the application set for plain text
//!   (`xdg-mime query default text/plain`), started from its desktop entry
//!   with the file as its argument, no shell; else the first of some common
//!   graphical editors on the `PATH`. Never `xdg-open`, which goes by the
//!   file's kind.

use std::path::Path;

/// Open `path` in a text editor, without waiting for it.
///
/// # Errors
/// No editor was found or it could not be started.
pub fn open_in_editor(path: &Path) -> std::io::Result<()> {
    imp::open(path)
}

#[cfg(windows)]
// The two shell calls below; each block says why it is sound.
#[allow(unsafe_code)]
mod imp {
    use std::path::Path;

    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, w};

    pub fn open(path: &Path) -> std::io::Result<()> {
        let file = HSTRING::from(path.as_os_str());
        // SAFETY: the strings live through the call; no window is passed,
        // and ShellExecuteW only reads them.
        let done = unsafe { ShellExecuteW(None, w!("edit"), &file, None, None, SW_SHOWNORMAL) };
        if done.0 as isize > 32 {
            return Ok(());
        }
        let quoted = HSTRING::from(format!("\"{}\"", path.display()));
        // SAFETY: as above.
        let done = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                w!("notepad.exe"),
                &quoted,
                None,
                SW_SHOWNORMAL,
            )
        };
        if done.0 as isize > 32 {
            Ok(())
        } else {
            Err(std::io::Error::other("Notepad could not be started"))
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::path::Path;

    pub fn open(path: &Path) -> std::io::Result<()> {
        super::spawn("open", &["-t".as_ref(), path.as_os_str()])
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    /// Graphical editors tried, in this order, when no application is set
    /// for plain text or it cannot be used.
    const EDITORS: &[&str] = &[
        "gnome-text-editor",
        "gedit",
        "kate",
        "kwrite",
        "mousepad",
        "xed",
        "pluma",
        "featherpad",
        "geany",
        "leafpad",
    ];

    pub fn open(path: &Path) -> std::io::Result<()> {
        if let Some(argv) = text_application().and_then(|e| super::exec_line(&e, path))
            && let Some((program, args)) = argv.split_first()
        {
            let args: Vec<&std::ffi::OsStr> = args.iter().map(OsString::as_os_str).collect();
            if super::spawn(program, &args).is_ok() {
                return Ok(());
            }
        }
        for editor in EDITORS {
            if let Some(program) = on_path(editor) {
                return super::spawn(&program, &[path.as_os_str()]);
            }
        }
        Err(std::io::Error::other(
            "no text editor found: set an application for plain text files",
        ))
    }

    /// The `Exec` line of the desktop entry set for `text/plain`, if it
    /// is a graphical one.
    fn text_application() -> Option<String> {
        let out = std::process::Command::new("xdg-mime")
            .args(["query", "default", "text/plain"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let id = String::from_utf8(out.stdout).ok()?;
        let id = id.trim();
        if id.is_empty() || id.contains("..") || !id.ends_with(".desktop") {
            return None;
        }
        data_dirs().into_iter().find_map(|d| {
            let apps = d.join("applications");
            // An id `a-b.desktop` may be `a/b.desktop` (the spec's
            // subfolders).
            [apps.join(id), apps.join(id.replacen('-', "/", 1))]
                .into_iter()
                .find_map(|p| std::fs::read_to_string(p).ok())
                .and_then(|text| super::desktop_exec(&text))
        })
    }

    fn data_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            Some(h) => dirs.push(PathBuf::from(h)),
            None => {
                if let Some(home) = std::env::var_os("HOME") {
                    dirs.push(PathBuf::from(home).join(".local/share"));
                }
            }
        }
        let rest = std::env::var_os("XDG_DATA_DIRS")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        dirs.extend(std::env::split_paths(&rest).filter(|p| p.is_absolute()));
        dirs
    }

    fn on_path(name: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    }
}

/// The `Exec` value of a desktop entry's `[Desktop Entry]` group, unless
/// the entry is hidden or runs in a terminal (no terminal is open to run
/// it in).
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn desktop_exec(text: &str) -> Option<String> {
    let mut in_entry = false;
    let mut exec = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match (key.trim(), value.trim()) {
            ("Exec", v) => exec = Some(v.to_owned()),
            ("Terminal" | "Hidden", "true") => return None,
            _ => {}
        }
    }
    exec
}

/// A desktop entry's `Exec` line made into a program and its arguments for
/// `file`, as the Desktop Entry spec says: words split on spaces, `"`
/// quoting with `\` escapes inside, `%f %F %u %U` the file, `%%` a `%`,
/// the other field codes left out. The file is added at the end when the
/// line has no place for it. `None` for a line that cannot be used.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn exec_line(exec: &str, file: &Path) -> Option<Vec<std::ffi::OsString>> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            '\\' if quoted => cur.push(chars.next()?),
            ' ' | '\t' if !quoted => {
                if any || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            _ => cur.push(c),
        }
    }
    if quoted {
        return None;
    }
    if any || !cur.is_empty() {
        words.push(cur);
    }
    let mut out = Vec::new();
    let mut placed = false;
    for w in words {
        if matches!(w.as_str(), "%f" | "%F" | "%u" | "%U") {
            if !placed {
                out.push(file.as_os_str().to_owned());
                placed = true;
            }
            continue;
        }
        let mut s = String::new();
        let mut it = w.chars();
        while let Some(c) = it.next() {
            if c == '%' {
                // %i, %c, %k and the deprecated ones are left out; a file
                // code inside a word is not used.
                if it.next() == Some('%') {
                    s.push('%');
                }
            } else {
                s.push(c);
            }
        }
        if !s.is_empty() {
            out.push(s.into());
        }
    }
    if out.is_empty() {
        return None;
    }
    if !placed {
        out.push(file.as_os_str().to_owned());
    }
    Some(out)
}

/// Start `program` with `args`, not waiting for it and not keeping its
/// output.
#[cfg_attr(windows, allow(dead_code))]
fn spawn<P: AsRef<std::ffi::OsStr>>(program: P, args: &[&std::ffi::OsStr]) -> std::io::Result<()> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    // Reap it when it ends (an editor that hands the file to a running
    // window ends at once), so no zombie is left behind.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn exec_lines_are_split_as_the_spec_says() {
        let f = Path::new("/tmp/e/a b.conf");
        assert_eq!(
            exec_line("gnome-text-editor %U", f),
            Some(os(&["gnome-text-editor", "/tmp/e/a b.conf"]))
        );
        assert_eq!(
            exec_line(r#""/opt/My Editor/ed" --new-window %f --x=100%%"#, f),
            Some(os(&[
                "/opt/My Editor/ed",
                "--new-window",
                "/tmp/e/a b.conf",
                "--x=100%"
            ]))
        );
        assert_eq!(
            exec_line("kate -b %i %c", f),
            Some(os(&["kate", "-b", "/tmp/e/a b.conf"]))
        );
        assert_eq!(
            exec_line(r#"ed "a\"b" %F %F"#, f),
            Some(os(&["ed", "a\"b", "/tmp/e/a b.conf"]))
        );
        assert_eq!(exec_line(r#"ed "open"#, f), None);
        assert_eq!(exec_line("  ", f), None);
    }

    #[test]
    fn terminal_and_hidden_entries_are_not_used() {
        let entry = "[Desktop Entry]\nName=Ed\nExec=ed %F\n";
        assert_eq!(desktop_exec(entry).as_deref(), Some("ed %F"));
        assert_eq!(desktop_exec(&format!("{entry}Terminal=true\n")), None);
        assert_eq!(desktop_exec(&format!("{entry}Hidden=true\n")), None);
        assert_eq!(
            desktop_exec(&format!("{entry}NoDisplay=true\n")).as_deref(),
            Some("ed %F")
        );
        // Another group's Exec does not count.
        assert_eq!(
            desktop_exec("[Desktop Action new]\nExec=rm %f\n[Desktop Entry]\nExec=ed\n").as_deref(),
            Some("ed")
        );
    }
}
