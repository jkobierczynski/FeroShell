// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! ZMODEM (`rz` and `sz`) in a terminal tab, as FeroSSH's: the server's
//! output is watched for a transfer starting, the user is asked, and the
//! transfer runs from `feroshell_zmodem` with files from and to this
//! computer.
//!
//! [`Zmodem`] sits between the shell channel and the terminal and has no
//! I/O of its own but the files: the session loop feeds it and carries out
//! each [`Step`]. While a transfer runs the terminal shows only its
//! progress and typing goes nowhere, but Ctrl+C cancels.
//!
//! What the server says is checked, not trusted: nothing is received or
//! sent before the user says yes (any output can start a transfer), a name
//! becomes one plain file name in the download folder
//! (`fero_core::sanitize::local_file_name`), files arrive as `.part` made
//! with `create_new` and never replace an existing file, and reads stay
//! inside the files the user picked. Received files are not marked as
//! downloaded (no Mark-of-the-Web), as SFTP downloads are not.
//!
//! It runs in the window's process, next to the terminal parser that reads
//! the same bytes; the parsers are fuzzed (`fuzz/fuzz_targets/zmodem_feed.rs`).

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use fero_core::sanitize;
use feroshell_zmodem::{
    Detector, MAX_FILE, MAX_READ, Receiver, RxEvent, Sender, Start, TxEvent, Upload, frame::CANCEL,
};

/// Output held back while the user decides; a sender says little then,
/// so more than this is dropped.
const MAX_HELD: usize = 64 * 1024;
/// How long a possible start's first bytes wait for the rest.
const SHOW_HELD: Duration = Duration::from_millis(50);
/// How often the progress line changes.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
/// What one [`Zmodem::more`] reads before the bytes go out: the channel's
/// own flow control then paces the files.
const BATCH: usize = 256 * 1024;
/// After a transfer stopped part way, the server's output is dropped until
/// it has been quiet this long: what was already on its way is file data,
/// and shown it would be garbage with terminal queries in it.
const SETTLE: Duration = Duration::from_millis(500);
/// ...but not longer than this, for a server that does not stop.
const SETTLE_MAX: Duration = Duration::from_secs(20);
/// The most files one `rz` is sent.
pub const MAX_FILES: usize = 1000;

const DIM: &str = "\x1b[0;90m";
const AMBER: &str = "\x1b[0;33m";
const RESET: &str = "\x1b[0m";
/// Back to the start of the line and clear it: progress changes in place.
const LINE: &str = "\r\x1b[K";

/// What the user is asked once a transfer starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// The server's `sz` offers files.
    Receive,
    /// The server's `rz` wants files.
    Send,
}

/// Something for the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// The server's output, as it came (logged like any other).
    Output(Vec<u8>),
    /// FeroShell's own line about the transfer (not logged).
    Note(String),
}

/// What the session does next.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// For the terminal, in order.
    pub out: Vec<Out>,
    /// For the server.
    pub server: Vec<u8>,
    /// Ask the user.
    pub ask: Option<Ask>,
}

impl Step {
    /// Output that passes through unchanged.
    #[must_use]
    pub fn output(bytes: Vec<u8>) -> Self {
        Self {
            out: vec![Out::Output(bytes)],
            ..Self::default()
        }
    }

    fn push_output(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(Out::Output(last)) = self.out.last_mut() {
            last.extend_from_slice(bytes);
        } else {
            self.out.push(Out::Output(bytes.to_vec()));
        }
    }

    fn line(&mut self, text: &str) {
        self.out.push(Out::Note(format!(
            "{LINE}{DIM}{}{RESET}\r\n",
            sanitize::single_line(text)
        )));
    }

    fn warn(&mut self, text: &str) {
        self.out.push(Out::Note(format!(
            "{LINE}{AMBER}{}{RESET}\r\n",
            sanitize::single_line(text)
        )));
    }

    fn progress(&mut self, name: &str, done: u64, size: Option<u64>) {
        let text = match size {
            Some(size) if size > 0 => format!(
                "{name}: {} of {} ({}%)",
                crate::files::human_size(done),
                crate::files::human_size(size),
                done.saturating_mul(100) / size
            ),
            _ => format!("{name}: {}", crate::files::human_size(done)),
        };
        self.out.push(Out::Note(format!(
            "{LINE}{DIM}{}{RESET}",
            sanitize::single_line(&text)
        )));
    }
}

/// A file coming in.
#[derive(Debug)]
struct Incoming {
    /// The name it gets.
    name: String,
    part: PathBuf,
    out: File,
    size: Option<u64>,
    got: u64,
}

/// A picked file going out.
#[derive(Debug)]
struct Outgoing {
    name: String,
    file: File,
    size: u64,
}

#[derive(Debug)]
enum Mode {
    Watching,
    /// A start seen; the user decides. The output from the start on waits.
    Asking {
        start: Start,
        held: Vec<u8>,
    },
    Receiving {
        rx: Box<Receiver>,
        folder: PathBuf,
        file: Option<Incoming>,
        saved: usize,
    },
    Sending {
        tx: Box<Sender>,
        files: Vec<Outgoing>,
        /// A read the sender asked for and has not had: (file, offset, len).
        pending: Option<(u32, u64, u32)>,
        /// Files finished, sent or skipped: the sender goes in order, so
        /// this is the current file.
        finished: usize,
        sent: usize,
    },
    /// Stopped part way: dropping what was still on its way.
    Settling {
        since: Instant,
        dropped: u64,
    },
}

/// ZMODEM on one shell channel.
#[derive(Debug)]
pub struct Zmodem {
    detector: Detector,
    mode: Mode,
    shown: Instant,
}

impl Default for Zmodem {
    fn default() -> Self {
        Self::new()
    }
}

impl Zmodem {
    #[must_use]
    pub fn new() -> Self {
        Self {
            detector: Detector::new(),
            mode: Mode::Watching,
            shown: Instant::now(),
        }
    }

    /// Not in a transfer, and holding nothing back: output may bypass it
    /// (ZMODEM turned off).
    #[must_use]
    pub fn idle(&self) -> bool {
        matches!(self.mode, Mode::Watching) && !self.detector.holding()
    }

    /// Asking or in a transfer: typing goes to it, not the server.
    #[must_use]
    pub fn busy(&self) -> bool {
        !matches!(self.mode, Mode::Watching | Mode::Settling { .. })
    }

    /// Bytes from the server.
    pub fn on_server(&mut self, bytes: &[u8]) -> Step {
        let mut step = Step::default();
        self.server_bytes(bytes, &mut step);
        step
    }

    /// Typing while busy: Ctrl+C cancels, the rest goes nowhere. `None`
    /// when not busy: it goes to the server.
    pub fn on_input(&mut self, bytes: &[u8]) -> Option<Step> {
        if !self.busy() {
            return None;
        }
        let mut step = Step::default();
        if bytes.contains(&0x03) {
            self.cancel("Cancelled with Ctrl+C.", &mut step);
        }
        Some(step)
    }

    /// The user said yes to `sz`: files go into `folder`.
    pub fn receive(&mut self, folder: PathBuf) -> Step {
        let mut step = Step::default();
        let Mode::Asking {
            start: Start::Receive,
            held,
        } = &mut self.mode
        else {
            return self.decline("Declined.");
        };
        let held = std::mem::take(held);
        step.line(&format!(
            "ZMODEM: receiving into {}. Ctrl+C cancels.",
            folder.display()
        ));
        self.mode = Mode::Receiving {
            rx: Box::new(Receiver::new()),
            folder,
            file: None,
            saved: 0,
        };
        self.drain(&mut step);
        self.server_bytes(&held, &mut step);
        step
    }

    /// The user picked `paths` for `rz`; declined when none can be sent.
    pub fn send(&mut self, paths: &[PathBuf]) -> Step {
        let mut step = Step::default();
        let Mode::Asking {
            start: Start::Send,
            held,
        } = &mut self.mode
        else {
            return self.decline("Declined.");
        };
        let held = std::mem::take(held);
        let mut files = Vec::new();
        let mut uploads = Vec::new();
        for path in paths.iter().take(MAX_FILES) {
            if let Some((file, upload)) = open_outgoing(path, &mut step) {
                files.push(file);
                uploads.push(upload);
            }
        }
        if files.is_empty() {
            if paths.is_empty() {
                step.line("ZMODEM: nothing picked, so nothing sent.");
            }
            self.mode = Mode::Asking {
                start: Start::Send,
                held,
            };
            let mut rest = self.decline("Nothing to send.");
            step.out.append(&mut rest.out);
            step.server.append(&mut rest.server);
            return step;
        }
        let count = files.len();
        step.line(&format!(
            "ZMODEM: sending {count} file{}. Ctrl+C cancels.",
            if count == 1 { "" } else { "s" }
        ));
        self.mode = Mode::Sending {
            tx: Box::new(Sender::new(uploads)),
            files,
            pending: None,
            finished: 0,
            sent: 0,
        };
        self.server_bytes(&held, &mut step);
        step
    }

    /// The user said no (or closed the question): the server's transfer
    /// is cancelled and its output shows again.
    pub fn decline(&mut self, why: &str) -> Step {
        let mut step = Step::default();
        if let Mode::Asking { .. } = self.mode {
            self.mode = Mode::Watching;
            step.server.extend_from_slice(&CANCEL);
            step.warn(&format!("ZMODEM: {why}"));
        }
        step
    }

    /// The sender waits for file bytes: call [`Zmodem::more`] once what
    /// it gave went out.
    #[must_use]
    pub fn wants_more(&self) -> bool {
        matches!(
            self.mode,
            Mode::Sending {
                pending: Some(_),
                ..
            }
        )
    }

    /// Reads the next part of the file being sent.
    pub fn more(&mut self) -> Step {
        let mut step = Step::default();
        self.drain(&mut step);
        step
    }

    /// How long the server may stay quiet before [`Zmodem::timeout`], if
    /// anything waits on it.
    #[must_use]
    pub fn patience(&self) -> Option<Duration> {
        match &self.mode {
            Mode::Receiving { rx, .. } => rx.patience(),
            Mode::Sending { tx, .. } => tx.patience(),
            Mode::Watching => self.detector.holding().then_some(SHOW_HELD),
            Mode::Settling { .. } => Some(SETTLE),
            Mode::Asking { .. } => None,
        }
    }

    /// The server said nothing for [`Zmodem::patience`].
    pub fn timeout(&mut self) -> Step {
        let mut step = Step::default();
        match &mut self.mode {
            Mode::Receiving { rx, .. } => rx.timeout(),
            Mode::Sending { tx, .. } => tx.timeout(),
            // What looked like a start was not one.
            Mode::Watching => step.push_output(&self.detector.flush()),
            Mode::Settling { dropped, .. } => {
                if *dropped > 0 {
                    step.line(&format!(
                        "ZMODEM: dropped {} the server had already sent.",
                        crate::files::human_size(*dropped)
                    ));
                }
                self.mode = Mode::Watching;
            }
            Mode::Asking { .. } => {}
        }
        self.drain(&mut step);
        step
    }

    fn server_bytes(&mut self, mut bytes: &[u8], step: &mut Step) {
        loop {
            let used = match &mut self.mode {
                Mode::Watching => {
                    let (shown, found) = self.detector.scan(bytes);
                    step.push_output(&shown);
                    if let Some(found) = found {
                        step.ask = Some(match found.start {
                            Start::Receive => Ask::Receive,
                            Start::Send => Ask::Send,
                        });
                        let mut held = found.rest;
                        held.truncate(MAX_HELD);
                        self.mode = Mode::Asking {
                            start: found.start,
                            held,
                        };
                    }
                    return;
                }
                Mode::Asking { held, .. } => {
                    let room = MAX_HELD.saturating_sub(held.len()).min(bytes.len());
                    held.extend_from_slice(bytes.get(..room).unwrap_or_default());
                    return;
                }
                Mode::Settling { since, dropped } => {
                    if since.elapsed() < SETTLE_MAX {
                        *dropped += bytes.len() as u64;
                        return;
                    }
                    // It does not stop: show it after all.
                    self.mode = Mode::Watching;
                    continue;
                }
                Mode::Receiving { rx, .. } => rx.feed(bytes),
                Mode::Sending { tx, .. } => tx.feed(bytes),
            };
            self.drain(step);
            // The transfer ended part way: the rest is output again, or
            // dropped after a failure.
            match bytes.get(used..) {
                Some(rest)
                    if !rest.is_empty()
                        && matches!(self.mode, Mode::Watching | Mode::Settling { .. }) =>
                {
                    bytes = rest;
                }
                _ => return,
            }
        }
    }

    fn cancel(&mut self, why: &str, step: &mut Step) {
        match &mut self.mode {
            Mode::Receiving { rx, .. } => rx.cancel(why),
            Mode::Sending { tx, .. } => tx.cancel(why),
            Mode::Asking { .. } => {
                let mut s = self.decline(why);
                step.out.append(&mut s.out);
                step.server.append(&mut s.server);
                return;
            }
            Mode::Watching | Mode::Settling { .. } => return,
        }
        self.drain(step);
    }

    /// Carries out what the transfer asked for, moves its output into
    /// `step`, and goes back to watching once it has ended.
    fn drain(&mut self, step: &mut Step) {
        let mut failed = false;
        let ended = match &mut self.mode {
            Mode::Receiving {
                rx,
                folder,
                file,
                saved,
            } => {
                loop {
                    step.server.extend(rx.take_output());
                    let Some(event) = rx.next_event() else { break };
                    match event {
                        RxEvent::File(info) => {
                            if file.is_some() {
                                rx.cancel("The sender offered a file before the last one ended.");
                                continue;
                            }
                            match open_incoming(folder, &info.name, info.size) {
                                Ok(incoming) => {
                                    step.progress(&incoming.name, 0, incoming.size);
                                    *file = Some(incoming);
                                    rx.accept();
                                }
                                Err(why) => {
                                    step.warn(&why);
                                    rx.skip();
                                }
                            }
                        }
                        RxEvent::Data(bytes) => {
                            if let Some(incoming) = file {
                                match incoming.out.write_all(&bytes) {
                                    Ok(()) => {
                                        incoming.got += bytes.len() as u64;
                                        if self.shown.elapsed() >= PROGRESS_EVERY {
                                            self.shown = Instant::now();
                                            step.progress(
                                                &incoming.name,
                                                incoming.got,
                                                incoming.size,
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        let why = format!("cannot write {}: {e}", incoming.name);
                                        rx.cancel(&why);
                                    }
                                }
                            }
                        }
                        RxEvent::FileDone => {
                            if let Some(incoming) = file.take() {
                                match keep(folder, incoming) {
                                    Ok(path) => {
                                        *saved += 1;
                                        step.line(&format!("Saved {}", path.display()));
                                    }
                                    Err(why) => step.warn(&why),
                                }
                            }
                        }
                        RxEvent::Done => {
                            step.line(&format!("ZMODEM: done, {}.", count(*saved, "received")))
                        }
                        RxEvent::Failed(error) => {
                            failed = true;
                            if let Some(incoming) = file.take() {
                                let _ = std::fs::remove_file(&incoming.part);
                            }
                            step.warn(&format!(
                                "ZMODEM stopped: {error} ({}.)",
                                count(*saved, "received")
                            ));
                        }
                    }
                }
                rx.ended()
            }
            Mode::Sending {
                tx,
                files,
                pending,
                finished,
                sent,
            } => {
                let mut read = 0usize;
                loop {
                    if let Some((index, offset, len)) = *pending {
                        if read >= BATCH {
                            // The rest after these bytes went out.
                            break;
                        }
                        *pending = None;
                        let bytes = files
                            .get_mut(index as usize)
                            .map(|f| read_at(f, offset, len))
                            .unwrap_or_default();
                        read += bytes.len();
                        if let Some(f) = files.get(index as usize)
                            && self.shown.elapsed() >= PROGRESS_EVERY
                        {
                            self.shown = Instant::now();
                            step.progress(&f.name, offset + bytes.len() as u64, Some(f.size));
                        }
                        tx.provide(offset, &bytes);
                    }
                    step.server.extend(tx.take_output());
                    let Some(event) = tx.next_event() else { break };
                    match event {
                        TxEvent::Read { file, offset, len } => {
                            *pending = Some((file, offset, len.min(MAX_READ)));
                        }
                        TxEvent::FileDone { skipped } => {
                            if let Some(f) = files.get(*finished) {
                                if skipped {
                                    step.warn(&format!(
                                        "{}: the server did not take it (it may have the file \
                                         already).",
                                        f.name
                                    ));
                                } else {
                                    step.line(&format!(
                                        "Sent {} ({})",
                                        f.name,
                                        crate::files::human_size(f.size)
                                    ));
                                }
                            }
                            *finished += 1;
                            if !skipped {
                                *sent += 1;
                            }
                        }
                        TxEvent::Done => {
                            step.line(&format!("ZMODEM: done, {}.", count(*sent, "sent")));
                        }
                        TxEvent::Failed(error) => {
                            failed = true;
                            *pending = None;
                            step.warn(&format!(
                                "ZMODEM stopped: {error} ({}.)",
                                count(*sent, "sent")
                            ));
                        }
                    }
                }
                tx.ended()
            }
            Mode::Watching | Mode::Asking { .. } | Mode::Settling { .. } => false,
        };
        if ended {
            self.mode = if failed {
                Mode::Settling {
                    since: Instant::now(),
                    dropped: 0,
                }
            } else {
                Mode::Watching
            };
        }
    }
}

impl Drop for Zmodem {
    fn drop(&mut self) {
        if let Mode::Receiving {
            file: Some(incoming),
            ..
        } = &self.mode
        {
            let _ = std::fs::remove_file(&incoming.part);
        }
    }
}

fn count(n: usize, what: &str) -> String {
    format!("{n} file{} {what}", if n == 1 { "" } else { "s" })
}

/// Opens a picked file for `rz`: a regular file the sender can describe.
fn open_outgoing(path: &Path, step: &mut Step) -> Option<(Outgoing, Upload)> {
    let shown = path.display().to_string();
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            step.warn(&format!("{shown}: {e}"));
            return None;
        }
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            step.warn(&format!("{shown}: {e}"));
            return None;
        }
    };
    if !meta.is_file() {
        step.warn(&format!("{shown}: not a file, so not sent"));
        return None;
    }
    if meta.len() > MAX_FILE {
        step.warn(&format!(
            "{shown}: larger than ZMODEM can describe (4 GiB), so not sent"
        ));
        return None;
    }
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        step.warn(&format!("{shown}: no file name"));
        return None;
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Some((
        Outgoing {
            name: name.clone(),
            file,
            size: meta.len(),
        },
        Upload {
            name: name.into_bytes(),
            size: meta.len(),
            mtime,
        },
    ))
}

/// Up to `len` bytes of `f` from `offset`; empty when it cannot be read
/// (the sender then cancels).
fn read_at(f: &mut Outgoing, offset: u64, len: u32) -> Vec<u8> {
    if f.file.seek(SeekFrom::Start(offset)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    match (&mut f.file).take(u64::from(len)).read_to_end(&mut buf) {
        Ok(_) => buf,
        Err(_) => Vec::new(),
    }
}

/// The local name for the server's `name`: its last part, made safe.
fn local_name(name: &[u8]) -> Option<String> {
    let name = String::from_utf8_lossy(name);
    let last = name.rsplit(['/', '\\']).find(|p| !p.is_empty())?;
    sanitize::local_file_name(last)
}

/// A `.part` file for an offered file, never over anything that exists.
fn open_incoming(folder: &Path, name: &[u8], size: Option<u64>) -> Result<Incoming, String> {
    let shown = sanitize::single_line(&String::from_utf8_lossy(name));
    let Some(name) = local_name(name) else {
        return Err(format!("Skipped \"{shown}\": not a usable file name."));
    };
    if size.is_some_and(|s| s > MAX_FILE) {
        return Err(format!("Skipped {name}: too large."));
    }
    std::fs::create_dir_all(folder).map_err(|e| format!("Skipped {name}: {e}"))?;
    for n in 0..100u32 {
        let part = folder.join(if n == 0 {
            format!("{name}.part")
        } else {
            format!("{name}.{n}.part")
        });
        match OpenOptions::new().write(true).create_new(true).open(&part) {
            Ok(out) => {
                return Ok(Incoming {
                    name,
                    part,
                    out,
                    size,
                    got: 0,
                });
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("Skipped {name}: {e}")),
        }
    }
    Err(format!(
        "Skipped {name}: too many partial files of that name."
    ))
}

/// Gives a finished `.part` its name: `name`, or `name (2)` and so on
/// when that exists. Returns where it is.
fn keep(folder: &Path, incoming: Incoming) -> Result<PathBuf, String> {
    let Incoming {
        name, part, out, ..
    } = incoming;
    if let Err(e) = out.sync_all() {
        let _ = std::fs::remove_file(&part);
        return Err(format!("{name}: {e}"));
    }
    drop(out);
    for n in 1..1000u32 {
        let to = folder.join(if n == 1 {
            name.clone()
        } else {
            crate::fileops::numbered(&name, n)
        });
        // A hard link fails when the name exists, so nothing is replaced.
        match std::fs::hard_link(&part, &to) {
            Ok(()) => {
                let _ = std::fs::remove_file(&part);
                return Ok(to);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => {
                // No hard links here (some network file systems): check,
                // then rename.
                if to.symlink_metadata().is_ok() {
                    continue;
                }
                return match std::fs::rename(&part, &to) {
                    Ok(()) => Ok(to),
                    Err(e) => Err(format!("{name}: {e} (kept as {})", part.display())),
                };
            }
        }
    }
    Err(format!("{name}: no free name (kept as {})", part.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;

    /// lrzsz's `sz` or `rz`: in `FEROSHELL_LRZSZ`, else on the PATH.
    fn lrzsz(program: &str) -> Option<PathBuf> {
        let dirs = std::env::var_os("FEROSHELL_LRZSZ")
            .into_iter()
            .chain(std::env::var_os("PATH"))
            .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>());
        for dir in dirs {
            let p = dir.join(program);
            if p.is_file() {
                return Some(p);
            }
        }
        assert!(
            std::env::var_os("FEROSHELL_REQUIRE_LRZSZ").is_none(),
            "lrzsz's {program} is required (FEROSHELL_REQUIRE_LRZSZ) but not found"
        );
        eprintln!("skipped: lrzsz's {program} is not installed (set FEROSHELL_LRZSZ)");
        None
    }

    fn dir(test: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("feroshell-zm-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn bytes(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761).max(1);
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    /// What the user does when asked.
    enum Answer {
        Receive(PathBuf),
        Send(Vec<PathBuf>),
        Decline,
    }

    struct Run {
        /// The server's output and FeroShell's lines, as the terminal would get them.
        shown: String,
        notes: String,
        asked: Vec<Ask>,
    }

    /// Runs `program args` as "the server" and pumps its bytes through a
    /// [`Zmodem`]: `before` is typed first (as if at a prompt).
    fn run(
        program: &Path,
        args: &[&str],
        cwd: &Path,
        answer: Answer,
        cancel_after: Option<u64>,
    ) -> Run {
        let mut child: Child = Command::new(program)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 16 * 1024];
            while let Ok(n) = stdout.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut z = Zmodem::new();
        let mut answer = Some(answer);
        let mut run = Run {
            shown: String::new(),
            notes: String::new(),
            asked: Vec::new(),
        };
        let mut got = 0u64;
        let started = Instant::now();
        let mut apply = |z: &mut Zmodem,
                         mut step: Step,
                         run: &mut Run,
                         stdin: &mut std::process::ChildStdin| {
            loop {
                for o in step.out.drain(..) {
                    match o {
                        Out::Output(b) => run.shown.push_str(&String::from_utf8_lossy(&b)),
                        Out::Note(n) => run.notes.push_str(&n),
                    }
                }
                let _ = stdin.write_all(&step.server);
                let _ = stdin.flush();
                if let Some(ask) = step.ask {
                    run.asked.push(ask);
                    step = match answer.take() {
                        Some(Answer::Receive(folder)) => z.receive(folder),
                        Some(Answer::Send(paths)) => z.send(&paths),
                        Some(Answer::Decline) | None => z.decline("Declined."),
                    };
                    continue;
                }
                if z.wants_more() {
                    step = z.more();
                    continue;
                }
                break;
            }
        };
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "hung: {}",
                run.notes
            );
            let wait = z.patience().unwrap_or(Duration::from_millis(200));
            match rx.recv_timeout(wait) {
                Ok(b) => {
                    got += b.len() as u64;
                    let step = z.on_server(&b);
                    apply(&mut z, step, &mut run, &mut stdin);
                    if cancel_after.is_some_and(|n| got >= n) && z.busy() {
                        let step = z.on_input(b"\x03").unwrap();
                        apply(&mut z, step, &mut run, &mut stdin);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let step = z.timeout();
                    apply(&mut z, step, &mut run, &mut stdin);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let step = z.timeout();
        apply(&mut z, step, &mut run, &mut stdin);
        let _ = child.wait();
        assert!(!z.busy(), "still busy: {}", run.notes);
        run
    }

    #[test]
    fn sz_files_arrive_whole_and_nothing_is_replaced() {
        let Some(sz) = lrzsz("sz") else { return };
        let remote = dir("sz-remote");
        let local = dir("sz-local");
        let big = bytes(700_000, 1);
        let small = b"hello\n".to_vec();
        std::fs::write(remote.join("big.bin"), &big).unwrap();
        std::fs::write(remote.join("small.txt"), &small).unwrap();
        // Already here: must not be replaced.
        std::fs::write(local.join("small.txt"), b"mine").unwrap();
        let run = run(
            &sz,
            &["big.bin", "small.txt"],
            &remote,
            Answer::Receive(local.clone()),
            None,
        );
        assert_eq!(run.asked, vec![Ask::Receive]);
        assert_eq!(std::fs::read(local.join("big.bin")).unwrap(), big);
        assert_eq!(std::fs::read(local.join("small.txt")).unwrap(), b"mine");
        assert_eq!(std::fs::read(local.join("small (2).txt")).unwrap(), small);
        assert!(
            run.notes.contains("done, 2 files received"),
            "{}",
            run.notes
        );
        let parts = std::fs::read_dir(&local)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".part")
            })
            .count();
        assert_eq!(parts, 0);
    }

    #[test]
    fn rz_gets_the_picked_files() {
        let Some(rz) = lrzsz("rz") else { return };
        let remote = dir("rz-remote");
        let local = dir("rz-local");
        let a = bytes(500_000, 2);
        std::fs::write(local.join("a.bin"), &a).unwrap();
        std::fs::write(local.join("b.txt"), b"bee\n").unwrap();
        let run = run(
            &rz,
            &[],
            &remote,
            Answer::Send(vec![
                local.join("a.bin"),
                local.join("b.txt"),
                local.join("missing"),
            ]),
            None,
        );
        assert_eq!(run.asked, vec![Ask::Send]);
        assert_eq!(std::fs::read(remote.join("a.bin")).unwrap(), a);
        assert_eq!(std::fs::read(remote.join("b.txt")).unwrap(), b"bee\n");
        assert!(run.notes.contains("missing"), "{}", run.notes);
        assert!(run.notes.contains("done, 2 files sent"), "{}", run.notes);
    }

    #[test]
    fn declining_cancels_the_servers_transfer() {
        let Some(sz) = lrzsz("sz") else { return };
        let remote = dir("decline-remote");
        std::fs::write(remote.join("x"), b"x").unwrap();
        let run = run(&sz, &["x"], &remote, Answer::Decline, None);
        assert_eq!(run.asked, vec![Ask::Receive]);
        assert!(run.notes.contains("Declined"), "{}", run.notes);
    }

    #[test]
    fn ctrl_c_stops_a_download_and_leaves_no_part_file() {
        let Some(sz) = lrzsz("sz") else { return };
        let remote = dir("cancel-remote");
        let local = dir("cancel-local");
        std::fs::write(remote.join("huge.bin"), bytes(8_000_000, 3)).unwrap();
        let run = run(
            &sz,
            &["huge.bin"],
            &remote,
            Answer::Receive(local.clone()),
            Some(1_000_000),
        );
        assert!(run.notes.contains("ZMODEM stopped"), "{}", run.notes);
        assert_eq!(std::fs::read_dir(&local).unwrap().count(), 0);
        // What sz had already sent is dropped, not shown as output.
        assert!(
            run.shown.len() < 100,
            "shown {} bytes: {:?}",
            run.shown.len(),
            &run.shown[..run.shown.len().min(200)]
        );
    }

    #[test]
    fn ordinary_output_passes_through_unchanged() {
        let mut z = Zmodem::new();
        let text = b"ls -l\r\n**not a header** \x18 nothing\r\n";
        let mut shown = Vec::new();
        for b in text {
            for o in z.on_server(&[*b]).out {
                if let Out::Output(o) = o {
                    shown.extend(o);
                }
            }
        }
        for o in z.timeout().out {
            if let Out::Output(o) = o {
                shown.extend(o);
            }
        }
        assert_eq!(shown, text);
        assert!(z.idle());
    }

    #[test]
    fn a_servers_file_name_becomes_one_plain_local_name() {
        assert_eq!(local_name(b"../../.bashrc").as_deref(), Some(".bashrc"));
        assert_eq!(local_name(b"/etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(local_name(b"C:\\Windows\\x.dll").as_deref(), Some("x.dll"));
        assert_eq!(local_name(b".."), None);
        assert_eq!(local_name(b""), None);
        assert_eq!(
            local_name(b"a\x1b[31mb")
                .as_deref()
                .map(|n| n.contains('\x1b')),
            Some(false)
        );
    }
}
