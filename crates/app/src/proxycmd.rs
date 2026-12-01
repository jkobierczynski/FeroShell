// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Runs a host's `ProxyCommand` (from `~/.ssh/config`): a local program
//! whose standard input and output carry the SSH connection, such as
//! `ssh -W %h:%p gateway` or a corporate tunnel tool. As in FeroSSH:
//!
//! - It runs only after the user allowed its line (before the tokens are
//!   filled in); allowed lines are kept in `approved-proxy-commands.txt` in
//!   the config folder, one per line.
//! - It runs without a shell and without a window, with the user's own
//!   rights, in the window process (outside the workers' sandbox, as it
//!   must reach what the sandbox cannot). The worker still gets only the
//!   connection's bytes, which are encrypted end to end.
//! - The program is found by its full path, or in the absolute folders on
//!   `PATH`; never in the current folder or FeroShell's own.
//! - What it prints on its standard error is kept (the end of it), so a
//!   failed connection can say why.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// How much of what the command printed on its standard error is kept.
const MAX_ERRORS: usize = 4096;

/// The file of allowed `ProxyCommand` lines in `config_dir`.
#[must_use]
pub fn approvals_path(config_dir: &Path) -> PathBuf {
    config_dir.join("approved-proxy-commands.txt")
}

/// The line the user allows: the command's words as the config gives them
/// (tokens not filled in), joined with spaces, a word with whitespace or a
/// quote in single quotes.
#[must_use]
pub fn line(argv: &[String]) -> String {
    argv.iter()
        .map(|w| {
            if w.is_empty()
                || w.chars()
                    .any(|c| c.is_whitespace() || c == '\'' || c == '"')
            {
                format!("'{}'", w.replace('\'', r"'\''"))
            } else {
                w.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Where allowed command lines are kept: a file, or (portable FeroShell,
/// whose folder travels) memory only, so each run asks again.
#[derive(Debug, Clone)]
pub enum Approvals {
    File(PathBuf),
    Memory(std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>),
}

impl Approvals {
    /// Approvals kept for this run only.
    #[must_use]
    pub fn memory() -> Self {
        Approvals::Memory(std::sync::Arc::default())
    }

    /// Whether `line` was allowed.
    #[must_use]
    pub fn approved(&self, line: &str) -> bool {
        match self {
            Approvals::File(f) => approved(f, line),
            Approvals::Memory(m) => m.lock().is_ok_and(|s| s.contains(line)),
        }
    }

    /// Remember that `line` is allowed.
    ///
    /// # Errors
    /// When the file cannot be written.
    pub fn approve(&self, line: &str) -> io::Result<()> {
        match self {
            Approvals::File(f) => approve(f, line),
            Approvals::Memory(m) => {
                m.lock()
                    .map_err(|_| io::Error::other("approvals unavailable"))?
                    .insert(line.to_owned());
                Ok(())
            }
        }
    }

    /// Where they are kept, for the dialog: `None` for memory.
    #[must_use]
    pub fn file(&self) -> Option<&Path> {
        match self {
            Approvals::File(f) => Some(f),
            Approvals::Memory(_) => None,
        }
    }
}

impl From<&PathBuf> for Approvals {
    fn from(p: &PathBuf) -> Self {
        Approvals::File(p.clone())
    }
}

impl From<&Approvals> for Approvals {
    fn from(a: &Approvals) -> Self {
        a.clone()
    }
}

/// Whether `line` was allowed.
#[must_use]
pub fn approved(file: &Path, line: &str) -> bool {
    std::fs::read_to_string(file).is_ok_and(|t| t.lines().any(|l| l == line))
}

/// Remember that `line` is allowed.
///
/// # Errors
/// When the file cannot be written.
pub fn approve(file: &Path, line: &str) -> io::Result<()> {
    if line.contains(['\n', '\r']) {
        return Err(io::Error::other("a command line cannot hold a line break"));
    }
    let mut text = std::fs::read_to_string(file).unwrap_or_default();
    if text.lines().any(|l| l == line) {
        return Ok(());
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(file, text)
}

/// The program to run for `name`: a full path as it is, or a bare name
/// looked up in the absolute folders of `path` (as `PATH` holds them).
/// Relative paths (`./x`, `bin/x`) and relative `PATH` entries are
/// refused, so nothing runs from the current folder.
///
/// # Errors
/// `NotFound` with a message that says where it looked.
pub fn locate(name: &str, path: Option<&std::ffi::OsStr>) -> io::Result<PathBuf> {
    let given = Path::new(name);
    if given.is_absolute() {
        return if is_program(given) {
            Ok(given.to_path_buf())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{name} is not a program that can be run"),
            ))
        };
    }
    if name.is_empty() || name.contains(['/', '\\']) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{name}: give a full path or a program on PATH (relative paths are not run)"),
        ));
    }
    let dirs = path.map(std::env::split_paths).into_iter().flatten();
    for dir in dirs.filter(|d| d.is_absolute()) {
        for candidate in names(name) {
            let p = dir.join(&candidate);
            if is_program(&p) {
                return Ok(p);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "{name} is not in a folder on PATH (FeroShell does not run programs from the \
             current folder; give the full path)"
        ),
    ))
}

/// The file names to try for `name`: on Windows also with `.exe`, `.com`,
/// `.bat` and `.cmd` when it has no extension.
fn names(name: &str) -> Vec<String> {
    let mut out = vec![name.to_owned()];
    if cfg!(windows) && Path::new(name).extension().is_none() {
        out.splice(
            0..0,
            [".exe", ".com", ".cmd", ".bat"].map(|e| format!("{name}{e}")),
        );
    }
    out
}

#[cfg(unix)]
fn is_program(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_program(p: &Path) -> bool {
    p.is_file()
}

/// A running `ProxyCommand`: reading gives its output (the server's bytes),
/// writing goes to its input. Dropping it kills the program.
pub struct CommandStream {
    out: ChildStdout,
    input: ChildStdin,
    _child: Child,
}

impl std::fmt::Debug for CommandStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandStream").finish_non_exhaustive()
    }
}

impl AsyncRead for CommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.out).poll_read(cx, buf)
    }
}

impl AsyncWrite for CommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.input).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.input).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.input).poll_shutdown(cx)
    }
}

/// The end of what a command printed on its standard error.
#[derive(Debug, Clone, Default)]
pub struct Errors(Arc<Mutex<Vec<u8>>>);

impl Errors {
    /// Its last lines, one line each made safe to show; empty if it
    /// printed nothing.
    #[must_use]
    pub fn text(&self) -> String {
        let bytes = self.0.lock().map(|e| e.clone()).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<String> = text
            .lines()
            .map(fero_core::sanitize::single_line)
            .filter(|l| !l.trim().is_empty())
            .collect();
        lines[lines.len().saturating_sub(5)..].join(" / ")
    }
}

/// Start `program` (found with [`locate`]) with `args`.
///
/// # Errors
/// When it cannot be found or started.
pub fn spawn(program: &str, args: &[String]) -> io::Result<(CommandStream, Errors)> {
    let exe = locate(program, std::env::var_os("PATH").as_deref())?;
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW: no console flashes up for a console tool.
        command.creation_flags(0x0800_0000);
    }
    let mut child = command.spawn()?;
    let (Some(out), Some(input)) = (child.stdout.take(), child.stdin.take()) else {
        return Err(io::Error::other("the command's input or output is missing"));
    };
    let errors = Errors::default();
    if let Some(mut err) = child.stderr.take() {
        let kept = errors.0.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok(n) = err.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if let Ok(mut e) = kept.lock() {
                    e.extend_from_slice(buf.get(..n).unwrap_or_default());
                    let extra = e.len().saturating_sub(MAX_ERRORS);
                    e.drain(..extra);
                }
            }
        });
    }
    Ok((
        CommandStream {
            out,
            input,
            _child: child,
        },
        errors,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn the_line_quotes_words_with_spaces() {
        assert_eq!(
            line(&words(&["ssh", "-W", "%h:%p", "gw"])),
            "ssh -W %h:%p gw"
        );
        assert_eq!(
            line(&words(&["tool", "a b", "it's", ""])),
            r"tool 'a b' 'it'\''s' ''"
        );
    }

    #[test]
    fn memory_approvals_stay_in_memory() {
        let a = Approvals::memory();
        let b = a.clone();
        assert!(!a.approved("nc %h %p"));
        a.approve("nc %h %p").unwrap();
        assert!(b.approved("nc %h %p"));
        assert!(!Approvals::memory().approved("nc %h %p"));
        assert_eq!(a.file(), None);
    }

    #[test]
    fn approvals_are_kept_per_line() {
        let dir = std::env::temp_dir().join(format!("feroshell-proxycmd-{}", std::process::id()));
        let file = approvals_path(&dir);
        let _ = std::fs::remove_file(&file);
        assert!(!approved(&file, "ssh -W %h:%p gw"));
        approve(&file, "ssh -W %h:%p gw").unwrap();
        approve(&file, "ssh -W %h:%p gw").unwrap();
        assert!(approved(&file, "ssh -W %h:%p gw"));
        assert!(!approved(&file, "ssh -W %h:%p gw2"));
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
        assert!(approve(&file, "a\nb").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn locate_uses_absolute_path_folders_only() {
        let path = std::ffi::OsString::from(".:bin:/usr/bin:/bin");
        let sh = locate("sh", Some(&path)).unwrap();
        assert!(sh.is_absolute());
        assert!(locate("./sh", Some(&path)).is_err());
        assert!(locate("bin/sh", Some(&path)).is_err());
        assert!(locate("no-such-program-here", Some(&path)).is_err());
        assert_eq!(locate("/bin/sh", None).unwrap(), PathBuf::from("/bin/sh"));
        assert!(locate("/etc/hostname", None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_command_carries_bytes_both_ways_and_keeps_its_errors() {
        use tokio::io::AsyncWriteExt;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (mut s, errors) = spawn(
                "sh",
                &words(&["-c", "echo oops >&2; read l; echo \"got $l\""]),
            )
            .unwrap();
            s.write_all(b"hello\n").await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert_eq!(out, "got hello\n");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert_eq!(errors.text(), "oops");
        });
    }
}
