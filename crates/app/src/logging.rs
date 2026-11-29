// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session logs: a terminal's output written to a file, as plain text or
//! as the raw byte stream.
//!
//! The session task hands each chunk of output to a [`LogSink`]. Plain
//! text goes through [`TextLog`], which drops escape sequences and keeps
//! what a line ends up showing (carriage returns, backspaces and line
//! erases from shells and progress bars are applied); full-screen
//! programs (vim, less, htop: the alternate screen) are left out with a
//! note. A thread per log does the file writes, so the session never
//! waits on the disk.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::cast::CastEncoder;
use crate::seal::{self, Sealer};

/// How a log is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    /// Readable text: no colours or escape sequences.
    #[default]
    Text,
    /// Every byte as the server sent it (`cat` it in a terminal to replay
    /// it with colours).
    Raw,
}

/// Longest line kept; the rest of a longer one is dropped.
const MAX_LINE: usize = 4096;

/// Longest escape sequence parameter list kept.
const MAX_PARAMS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    Esc,
    Csi,
    /// OSC: until BEL or ESC \.
    Osc,
    /// DCS, SOS, PM, APC: until ESC \.
    Str,
    /// After ESC inside an OSC or string.
    StrEsc,
    /// ESC ( and friends: one more byte.
    Charset,
}

/// Terminal output to plain text, line by line.
#[derive(Debug)]
pub struct TextLog {
    state: State,
    params: Vec<u8>,
    line: Vec<char>,
    col: usize,
    utf8: Vec<u8>,
    alt: bool,
    timestamps: bool,
}

impl TextLog {
    /// A new converter; with `timestamps`, each line starts with the
    /// local time it was completed.
    #[must_use]
    pub fn new(timestamps: bool) -> Self {
        Self {
            state: State::Ground,
            params: Vec::new(),
            line: Vec::new(),
            col: 0,
            utf8: Vec::new(),
            alt: false,
            timestamps,
        }
    }

    /// Feed output; completed lines are appended to `out`.
    pub fn feed(&mut self, bytes: &[u8], out: &mut String) {
        for &b in bytes {
            match self.state {
                State::Ground => self.ground(b, out),
                State::Esc => {
                    self.state = match b {
                        b'[' => {
                            self.params.clear();
                            State::Csi
                        }
                        b']' => State::Osc,
                        b'P' | b'X' | b'^' | b'_' => State::Str,
                        b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/' | b'#' | b'%' => {
                            State::Charset
                        }
                        _ => State::Ground,
                    };
                }
                State::Csi => match b {
                    0x30..=0x3f => {
                        if self.params.len() < MAX_PARAMS {
                            self.params.push(b);
                        }
                    }
                    0x20..=0x2f => {}
                    0x40..=0x7e => {
                        self.csi(b, out);
                        self.state = State::Ground;
                    }
                    0x1b => self.state = State::Esc,
                    // A control character inside a sequence acts and the
                    // sequence goes on (as terminals do), except these.
                    0x18 | 0x1a => self.state = State::Ground,
                    _ => {}
                },
                State::Osc => match b {
                    0x07 => self.state = State::Ground,
                    0x1b => self.state = State::StrEsc,
                    _ => {}
                },
                State::Str => {
                    if b == 0x1b {
                        self.state = State::StrEsc;
                    }
                }
                State::StrEsc | State::Charset => self.state = State::Ground,
            }
        }
    }

    /// Write out a line not yet ended (at the end of a log).
    pub fn finish(&mut self, out: &mut String) {
        if !self.line.is_empty() {
            self.end_line(out);
        }
    }

    fn ground(&mut self, b: u8, out: &mut String) {
        if !self.utf8.is_empty() || b >= 0x80 {
            self.utf8.push(b);
            let want = match self.utf8[0] {
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => 1,
            };
            if self.utf8.len() >= want {
                let s = String::from_utf8_lossy(&self.utf8).into_owned();
                self.utf8.clear();
                for c in s.chars() {
                    self.put(c);
                }
            }
            return;
        }
        match b {
            0x1b => self.state = State::Esc,
            b'\n' => self.end_line(out),
            b'\r' => self.col = 0,
            0x08 => self.col = self.col.saturating_sub(1),
            b'\t' => {
                self.put(' ');
                while !self.col.is_multiple_of(8) {
                    self.put(' ');
                }
            }
            0x20..=0x7e => self.put(char::from(b)),
            _ => {}
        }
    }

    fn put(&mut self, c: char) {
        if self.alt || self.col >= MAX_LINE {
            return;
        }
        while self.line.len() < self.col {
            self.line.push(' ');
        }
        if self.col < self.line.len() {
            self.line[self.col] = c;
        } else {
            self.line.push(c);
        }
        self.col += 1;
    }

    fn end_line(&mut self, out: &mut String) {
        if !self.alt {
            if self.timestamps {
                out.push_str(
                    &jiff::ZonedDateTime::now()
                        .strftime("[%Y-%m-%d %H:%M:%S] ")
                        .to_string(),
                );
            }
            let text: String = self.line.iter().collect();
            out.push_str(text.trim_end());
            out.push('\n');
        }
        self.line.clear();
        self.col = 0;
    }

    fn csi(&mut self, final_byte: u8, out: &mut String) {
        let params = String::from_utf8_lossy(&self.params).into_owned();
        let private = params.starts_with('?');
        let n = |default: usize| -> usize {
            params
                .trim_start_matches('?')
                .split(';')
                .next()
                .and_then(|p| p.parse().ok())
                .filter(|v| *v > 0)
                .unwrap_or(default)
        };
        match final_byte {
            // Erase in line: to the end, to the start, or all of it.
            b'K' => match n(0) {
                0 => self.line.truncate(self.col),
                1 => {
                    for c in self.line.iter_mut().take(self.col + 1) {
                        *c = ' ';
                    }
                }
                _ => self.line.clear(),
            },
            b'C' => self.col = (self.col + n(1)).min(MAX_LINE),
            b'D' => self.col = self.col.saturating_sub(n(1)),
            b'G' => self.col = (n(1) - 1).min(MAX_LINE),
            // Delete characters.
            b'P' => {
                let end = (self.col + n(1)).min(self.line.len());
                if self.col < end {
                    self.line.drain(self.col..end);
                }
            }
            // Erase characters.
            b'X' => {
                let end = (self.col + n(1)).min(self.line.len());
                for c in self.line.iter_mut().take(end).skip(self.col) {
                    *c = ' ';
                }
            }
            // Insert blanks.
            b'@' => {
                if self.col <= self.line.len() {
                    for _ in 0..n(1).min(MAX_LINE) {
                        self.line.insert(self.col, ' ');
                    }
                    self.line.truncate(MAX_LINE);
                }
            }
            // The alternate screen of full-screen programs.
            b'h' | b'l' if private => {
                let alt_mode = params
                    .trim_start_matches('?')
                    .split(';')
                    .any(|p| matches!(p, "1049" | "1047" | "47"));
                if alt_mode {
                    let enter = final_byte == b'h';
                    if enter && !self.alt {
                        self.finish(out);
                        out.push_str("[full-screen program: its screen is not logged]\n");
                        self.alt = true;
                    } else if !enter {
                        self.alt = false;
                        self.line.clear();
                        self.col = 0;
                    }
                }
            }
            _ => {}
        }
    }
}

enum Msg {
    Data(Vec<u8>),
    Close,
}

/// What a sink writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    /// A log in this format.
    Log(LogFormat),
    /// An asciicast recording of a terminal this size.
    Cast { cols: u16, rows: u16 },
}

enum Encoder {
    Text(TextLog),
    Raw,
    Cast(CastEncoder),
}

/// An open session log or recording, sealed as it is written (see
/// [`crate::seal`]).
pub struct LogSink {
    path: PathBuf,
    encoder: Encoder,
    tx: mpsc::Sender<Msg>,
    error: Arc<Mutex<Option<String>>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for LogSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogSink")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// A file name part made of `name`: letters, digits, `-`, `_` and `.`
/// kept, everything else `_`, at most 60 characters.
#[must_use]
pub fn file_part(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect();
    let s = s.trim_matches('.').to_owned();
    if s.is_empty() { "session".into() } else { s }
}

/// Create `dir` (private to the user where the system allows it).
fn make_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

pub(crate) fn create_new(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// A new file `<name>_<date>_<time><suffix>.<ext>` in `dir` (`-2`, `-3`
/// when that name is taken), with its chain started.
fn new_file(
    dir: &Path,
    name: &str,
    suffix: &str,
    ext: &str,
) -> io::Result<(File, PathBuf, Sealer)> {
    make_dir(dir)?;
    let stamp = jiff::ZonedDateTime::now().strftime("%Y-%m-%d_%H%M%S");
    let base = format!("{}_{stamp}{suffix}", file_part(name));
    let mut n = 1;
    loop {
        let file_name = if n == 1 {
            format!("{base}.{ext}")
        } else {
            format!("{base}-{n}.{ext}")
        };
        let path = dir.join(file_name);
        // The chain is made first: a leftover chain with this name means
        // the name is taken too.
        if seal::chain_path(&path).exists() && n < 100 {
            n += 1;
            continue;
        }
        match create_new(&path) {
            Ok(f) => {
                let sealer = Sealer::new(&path, create_new)?;
                return Ok((f, path, sealer));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Write `lines` (a terminal's scrollback and screen) as a sealed text
/// log `<name>_<date>_<time>_saved.log` in `dir`; returns its path.
///
/// # Errors
/// When the file cannot be written.
pub fn save_lines(dir: &Path, name: &str, lines: &[String]) -> io::Result<PathBuf> {
    let (file, path, mut sealer) = new_file(dir, name, "_saved", "log")?;
    let mut w = BufWriter::new(file);
    let now = jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S");
    let mut body = format!("--- {now} output of {name} saved from the terminal ---\n");
    for l in lines {
        body.push_str(l);
        body.push('\n');
    }
    w.write_all(body.as_bytes())?;
    w.flush()?;
    w.get_ref().sync_all()?;
    sealer.update(body.as_bytes());
    sealer.finish()?;
    Ok(path)
}

impl LogSink {
    /// Start a new log or recording for session `name` in `dir`:
    /// `<name>_<date>_<time>.log` (`.raw.log` for raw, `.cast` for a
    /// recording), a new file each time, sealed in `<file>.chain`.
    ///
    /// # Errors
    /// When the folder or the files cannot be made.
    pub fn open(dir: &Path, name: &str, kind: SinkKind, timestamps: bool) -> io::Result<Self> {
        let ext = match kind {
            SinkKind::Log(LogFormat::Text) => "log",
            SinkKind::Log(LogFormat::Raw) => "raw.log",
            SinkKind::Cast { .. } => "cast",
        };
        let (file, path, sealer) = new_file(dir, name, "", ext)?;
        let mut first = Vec::new();
        let encoder = match kind {
            SinkKind::Log(LogFormat::Text) => Encoder::Text(TextLog::new(timestamps)),
            SinkKind::Log(LogFormat::Raw) => Encoder::Raw,
            SinkKind::Cast { cols, rows } => {
                let (enc, header) = CastEncoder::new(cols, rows, name);
                first = header.into_bytes();
                Encoder::Cast(enc)
            }
        };
        let (tx, rx) = mpsc::channel::<Msg>();
        let error = Arc::new(Mutex::new(None));
        let err = error.clone();
        let writer = std::thread::Builder::new()
            .name("session-log".into())
            .spawn(move || write_loop(file, sealer, &rx, &err))?;
        if !first.is_empty() {
            let _ = tx.send(Msg::Data(first));
        }
        Ok(Self {
            path,
            encoder,
            tx,
            error,
            writer: Some(writer),
        })
    }

    /// Where the log is written.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The first write error, if any (the log stops then).
    #[must_use]
    pub fn error(&self) -> Option<String> {
        self.error.lock().ok().and_then(|e| e.clone())
    }

    /// Terminal output.
    pub fn write(&mut self, bytes: &[u8]) {
        let data = match &mut self.encoder {
            Encoder::Text(t) => {
                let mut s = String::new();
                t.feed(bytes, &mut s);
                s.into_bytes()
            }
            Encoder::Raw => bytes.to_vec(),
            Encoder::Cast(c) => c.output(bytes).into_bytes(),
        };
        if !data.is_empty() {
            let _ = self.tx.send(Msg::Data(data));
        }
    }

    /// The terminal changed size (recordings note it).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        if let Encoder::Cast(c) = &self.encoder {
            let _ = self.tx.send(Msg::Data(c.resize(cols, rows).into_bytes()));
        }
    }

    /// A line of FeroShell's own (start, reconnect, stop), with the time.
    /// Recordings hold only what the host sent, so they get none.
    pub fn note(&mut self, text: &str) {
        let now = jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S");
        let line = match &mut self.encoder {
            Encoder::Text(t) => {
                let mut line = String::new();
                t.finish(&mut line);
                line.push_str(&format!("--- {now} {text} ---\n"));
                line
            }
            Encoder::Raw => format!("\r\n--- {now} {text} ---\r\n"),
            Encoder::Cast(_) => return,
        };
        let _ = self.tx.send(Msg::Data(line.into_bytes()));
    }

    /// Finish the log: the last line and seal, everything on disk.
    pub fn close(mut self) -> PathBuf {
        self.note("log closed");
        let _ = self.tx.send(Msg::Close);
        if let Some(w) = self.writer.take() {
            let _ = w.join();
        }
        self.path.clone()
    }
}

/// The writer thread: writes what comes, seals at least every
/// [`seal::SEAL_EVERY`] while output comes, and finishes the chain at the
/// end.
fn write_loop(
    file: File,
    mut sealer: Sealer,
    rx: &mpsc::Receiver<Msg>,
    err: &Mutex<Option<String>>,
) {
    let fail = |e: io::Error| {
        if let Ok(mut slot) = err.lock() {
            slot.get_or_insert_with(|| e.to_string());
        }
    };
    let mut w = BufWriter::new(file);
    loop {
        let first = match rx.recv_timeout(seal::SEAL_EVERY) {
            Ok(m) => Some(m),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            // The sink is gone without a Close: finish anyway.
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(Msg::Close),
        };
        let mut close = false;
        let mut batch: Vec<Msg> = first.into_iter().collect();
        // Write what has queued up, then flush once.
        while let Ok(m) = rx.try_recv() {
            batch.push(m);
        }
        for m in batch {
            match m {
                Msg::Data(d) => {
                    if let Err(e) = w.write_all(&d) {
                        fail(e);
                        return;
                    }
                    sealer.update(&d);
                }
                Msg::Close => close = true,
            }
        }
        // Seal only what is on disk.
        if let Err(e) = w.flush() {
            fail(e);
            return;
        }
        if close {
            let done = w.get_ref().sync_all().and_then(|()| sealer.finish());
            if let Err(e) = done {
                fail(e);
            }
            return;
        }
        if let Err(e) = sealer.maybe_seal() {
            fail(e);
            return;
        }
    }
}

impl Drop for LogSink {
    fn drop(&mut self) {
        if self.writer.is_some() {
            let mut rest = String::new();
            if let Encoder::Text(t) = &mut self.encoder {
                t.finish(&mut rest);
            }
            if !rest.is_empty() {
                let _ = self.tx.send(Msg::Data(rest.into_bytes()));
            }
            let _ = self.tx.send(Msg::Close);
        }
    }
}

/// A log or recording in the log folder.
#[derive(Debug, Clone)]
pub struct LogFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<std::time::SystemTime>,
}

/// The newest `limit` logs and recordings in `dir` (not their chains).
#[must_use]
pub fn recent(dir: &Path, limit: usize) -> Vec<LogFile> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<LogFile> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.ends_with(".log") || n.ends_with(".cast")
        })
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            meta.is_file().then(|| LogFile {
                path: e.path(),
                size: meta.len(),
                modified: meta.modified().ok(),
            })
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.modified));
    files.truncate(limit);
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(input: &[u8]) -> String {
        let mut t = TextLog::new(false);
        let mut out = String::new();
        t.feed(input, &mut out);
        t.finish(&mut out);
        out
    }

    #[test]
    fn colours_and_titles_are_dropped() {
        assert_eq!(
            text(b"\x1b]0;user@host: ~\x07\x1b[01;32muser@host\x1b[00m:~$ ls\r\nfile\r\n"),
            "user@host:~$ ls\nfile\n"
        );
        // OSC ended by ESC \, DCS, charset selection.
        assert_eq!(
            text(b"a\x1b]8;;http://x\x1b\\b\x1bP+q\x1b\\c\x1b(Bd\n"),
            "abcd\n"
        );
    }

    #[test]
    fn line_editing_shows_the_result() {
        // A progress bar redrawn with \r, then a line erased and retyped.
        assert_eq!(text(b"10%\r50%\r100%\n"), "100%\n");
        assert_eq!(text(b"$ lss\x08 \x08\n"), "$ ls\n");
        assert_eq!(text(b"$ wrong\r\x1b[K$ right\n"), "$ right\n");
        // Cursor left, then overwrite.
        assert_eq!(text(b"abcd\x1b[2Dxy\n"), "abxy\n");
        // Readline inserting a character: insert blank, then write it.
        assert_eq!(text(b"ac\x1b[D\x1b[@b\n"), "abc\n");
        assert_eq!(text(b"abcd\x1b[3D\x1b[P\n"), "acd\n");
        assert_eq!(text(b"a\tb\n"), "a       b\n");
    }

    #[test]
    fn full_screen_programs_are_left_out() {
        let out = text(b"$ vim f\r\n\x1b[?1049h\x1b[Hlots of screen\r\n~\r\n\x1b[?1049l$ ok\n");
        assert_eq!(
            out,
            "$ vim f\n[full-screen program: its screen is not logged]\n$ ok\n"
        );
    }

    #[test]
    fn utf8_split_across_chunks() {
        let mut t = TextLog::new(false);
        let mut out = String::new();
        let s = "héllo ✓\n".as_bytes();
        for b in s {
            t.feed(&[*b], &mut out);
        }
        assert_eq!(out, "héllo ✓\n");
    }

    #[test]
    fn timestamps_start_each_line() {
        let mut t = TextLog::new(true);
        let mut out = String::new();
        t.feed(b"one\ntwo\n", &mut out);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with('[') && lines[0].ends_with("] one"),
            "{out}"
        );
        assert_eq!(lines[0].len(), "[2026-01-01 00:00:00] one".len());
    }

    #[test]
    fn a_very_long_line_is_cut() {
        let long = vec![b'x'; MAX_LINE * 2];
        assert_eq!(text(&long).trim_end().len(), MAX_LINE);
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(file_part("web-01 (prod)"), "web-01__prod_");
        assert_eq!(file_part("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(file_part("..."), "session");
        assert_eq!(file_part(""), "session");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("feroshell-log-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn writes_a_text_log_and_a_raw_log() {
        let dir = temp_dir("write");
        let mut log = LogSink::open(&dir, "web 01", SinkKind::Log(LogFormat::Text), false).unwrap();
        let name = log
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            name.starts_with("web_01_") && name.ends_with(".log"),
            "{name}"
        );
        log.write(b"\x1b[1mhello\x1b[0m\r\nprompt$ ");
        let path = log.close();
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.starts_with("hello\nprompt$\n--- "), "{body}");
        assert!(body.trim_end().ends_with("log closed ---"), "{body}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        // Same second, same name: a second file, not appended.
        let mut again =
            LogSink::open(&dir, "web 01", SinkKind::Log(LogFormat::Raw), false).unwrap();
        again.write(b"\x1b[1mraw\x1b[0m");
        let raw = again.close();
        assert_ne!(raw, path);
        assert!(fs::read(&raw).unwrap().starts_with(b"\x1b[1mraw\x1b[0m"));
        // Each with its chain, and both in the index; both check out.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
        for p in [&path, &raw] {
            assert!(
                matches!(
                    seal::verify(p),
                    seal::Verdict::Intact { finished: true, .. }
                ),
                "{:?}",
                seal::verify(p)
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropping_a_log_keeps_its_last_line() {
        let dir = temp_dir("drop");
        let mut log = LogSink::open(&dir, "x", SinkKind::Log(LogFormat::Text), false).unwrap();
        let path = log.path().to_owned();
        log.write(b"no newline yet");
        drop(log);
        // The writer thread finishes on its own.
        for _ in 0..50 {
            if fs::read_to_string(&path).is_ok_and(|b| b.contains("no newline yet")) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "no newline yet\n");
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn saved_output_and_recordings() {
        let dir = temp_dir("saved");
        let lines = vec!["$ uptime".to_owned(), " 10:00 up 3 days".to_owned()];
        let saved = save_lines(&dir, "db", &lines).unwrap();
        let name = saved.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.starts_with("db_") && name.ends_with("_saved.log"),
            "{name}"
        );
        let body = fs::read_to_string(&saved).unwrap();
        assert!(body.ends_with("$ uptime\n 10:00 up 3 days\n"), "{body}");
        assert!(matches!(
            seal::verify(&saved),
            seal::Verdict::Intact { finished: true, .. }
        ));

        let mut rec =
            LogSink::open(&dir, "db", SinkKind::Cast { cols: 80, rows: 24 }, false).unwrap();
        rec.note("not in a recording");
        rec.write(b"\x1b[32mok\x1b[0m\r\n");
        rec.resize(100, 30);
        let cast = rec.close();
        assert!(cast.to_string_lossy().ends_with(".cast"));
        let parsed = crate::cast::parse(&fs::read_to_string(&cast).unwrap()).unwrap();
        assert_eq!((parsed.cols, parsed.rows), (80, 24));
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].1, "\x1b[32mok\x1b[0m\r\n");
        assert!(matches!(
            seal::verify(&cast),
            seal::Verdict::Intact { finished: true, .. }
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
