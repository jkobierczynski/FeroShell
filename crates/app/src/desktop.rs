// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski
// Ported from FeroSSH's desktop.rs (MIT OR Apache-2.0, same author).

//! A remote desktop in a tab: the window's half of the VNC and RDP viewer
//! (phase 24).
//!
//! Three parties: the desktop server, reached only through a tunnel (a
//! direct-tcpip channel of an SSH connection); the viewer process
//! (`feroshell-viewer`), which parses everything the server sends and has
//! no network, file or process access; and this side, which moves bytes
//! between the two and keeps the picture. What the viewer sends back is
//! checked frame by frame ([`FromViewer::decode`]) and rectangle by
//! rectangle ([`Framebuffer::apply`]) before it reaches the screen; a
//! viewer that misbehaves ends the session.
//!
//! Threads: one reads the tunnel and queues the bytes for the viewer, one
//! writes the queue to the viewer, and one reads the viewer, sending its
//! bytes for the server down the tunnel and the rest to the window. The
//! server's bytes in the queue, plus [`MESSAGE_COST`] for each message
//! holding them, are held to [`MAX_QUEUED_NET`]: past it the tunnel is not
//! read until the viewer catches up, so a slow (or stuck) viewer slows the
//! server down instead of filling the window's memory, however small the
//! pieces the server sends.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use feroshell_viewer_proto::framebuffer::{Applied, Framebuffer};
use feroshell_viewer_proto::keysym;
pub use feroshell_viewer_proto::pipe::Protocol;
use feroshell_viewer_proto::pipe::{
    FromViewer, MAX_NET, Secret, ToViewer, encode_wiped, read_frame, write_frame,
};
use ferostream_client::transport::AgentFile;
use zeroize::Zeroizing;

pub mod keys;

/// The longest password typed at a prompt, in bytes. Its buffer is this
/// big from the start and never grows, as a growing `String` would leave
/// copies of the first characters in freed memory, out of reach of
/// `Zeroizing`.
const MAX_TYPED_PASSWORD: usize = 256;

/// An empty buffer for a password typed at a prompt.
fn password_buffer() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(MAX_TYPED_PASSWORD))
}

/// Adds a typed character to a password, unless the buffer would have to
/// move: past [`MAX_TYPED_PASSWORD`] the rest is dropped.
fn type_into(typed: &mut Zeroizing<String>, c: char) {
    if typed.len() + c.len_utf8() <= MAX_TYPED_PASSWORD {
        typed.push(c);
    }
}

/// The most bytes from the server queued for the viewer at once,
/// counting [`MESSAGE_COST`] for each message.
const MAX_QUEUED_NET: usize = 4 * 1024 * 1024;
/// What one queued message costs beyond its bytes: more than its `Vec`,
/// its slot in the channel and the allocator's share take, so that a
/// server sending its bytes one at a time fills the budget no less than
/// one sending them in big reads.
const MESSAGE_COST: usize = 256;

/// What a message of `n` of the server's bytes counts in the budget.
fn cost(n: usize) -> usize {
    n.saturating_add(MESSAGE_COST)
}

/// How many of the server's bytes wait in the queue for the viewer.
#[derive(Debug, Default)]
struct Budget {
    /// Bytes queued, and whether the viewer's writer stopped.
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

impl Budget {
    /// Waits until a message of `n` bytes fits, and counts it in.
    /// `false` once the writer stopped, as nobody will take it, and for
    /// more than [`MAX_NET`] bytes, which no message holds.
    fn take(&self, n: usize) -> bool {
        if n > MAX_NET {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let (queued, closed) = *state;
            if closed {
                return false;
            }
            if queued + cost(n) <= MAX_QUEUED_NET {
                state.0 = queued + cost(n);
                return true;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// A message of `n` bytes went to the viewer.
    fn give(&self, n: usize) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = state.0.saturating_sub(cost(n));
        self.changed.notify_all();
    }

    /// The writer stopped.
    fn close(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.changed.notify_all();
    }
}

/// Closes the budget when the writer thread ends, however it ends.
struct CloseOnDrop(Arc<Budget>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

// ------------------------------------------------------------------ tunnel

/// The way to the desktop server: blocking reads and writes for the
/// desktop's threads, and a way to cut it that also ends a read waiting
/// on it.
pub struct Tunnel {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub close: Arc<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel").finish_non_exhaustive()
    }
}

/// Reads what a tokio task received, blocking (on a plain thread).
struct ChunkReader {
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    left: Vec<u8>,
    at: usize,
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.at >= self.left.len() {
            match self.rx.blocking_recv() {
                Some(chunk) => {
                    self.left = chunk;
                    self.at = 0;
                }
                None => return Ok(0),
            }
        }
        let rest = self.left.get(self.at..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), rest.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.at += n;
        Ok(n)
    }
}

/// Hands writes to a tokio task, blocking while it is behind.
struct ChunkWriter(tokio::sync::mpsc::Sender<Vec<u8>>);

impl Write for ChunkWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0
            .blocking_send(buf.to_vec())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Tunnel {
    /// A TCP connection (the tests' servers).
    #[cfg(test)]
    ///
    /// # Errors
    /// It could not be made.
    pub fn tcp(addr: &str) -> std::io::Result<Self> {
        let s = std::net::TcpStream::connect(addr)?;
        let _ = s.set_nodelay(true);
        let closer = s.try_clone()?;
        Ok(Self {
            reader: Box::new(s.try_clone()?),
            writer: Box::new(s),
            close: Arc::new(move || {
                let _ = closer.shutdown(std::net::Shutdown::Both);
            }),
        })
    }

    /// An SSH channel (or any async stream), pumped by two tasks on
    /// `rt`. Cutting it stops both, which ends a blocked read and makes
    /// writes fail.
    pub fn from_async<S>(stream: S, rt: &tokio::runtime::Handle) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let stop = Arc::new(tokio::sync::Notify::new());
        let stopped = Arc::clone(&stop);
        rt.spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                tokio::select! {
                    () = stopped.notified() => return,
                    r = rd.read(&mut buf) => match r {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let chunk = buf.get(..n).unwrap_or_default().to_vec();
                            if in_tx.send(chunk).await.is_err() {
                                return;
                            }
                        }
                    },
                }
            }
        });
        let stopped = Arc::clone(&stop);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    () = stopped.notified() => break,
                    chunk = out_rx.recv() => match chunk {
                        Some(c) => {
                            if wr.write_all(&c).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                }
            }
            let _ = wr.shutdown().await;
        });
        Self {
            reader: Box::new(ChunkReader {
                rx: in_rx,
                left: Vec::new(),
                at: 0,
            }),
            writer: Box::new(ChunkWriter(out_tx)),
            // Both tasks wait on it: notify_waiters reaches the one
            // waiting now, notify_one stores a permit for the other.
            close: Arc::new(move || {
                stop.notify_waiters();
                stop.notify_one();
            }),
        }
    }
}

impl Tunnel {
    /// A command's exec channel (a remote app's agent): its output is
    /// the stream, its input what is written. The end of its error output
    /// is kept in `stderr`, to say why it ended.
    pub fn from_channel(
        channel: crate::remote::Channel,
        rt: &tokio::runtime::Handle,
        stderr: Arc<Mutex<Vec<u8>>>,
    ) -> Self {
        use fero_core::ssh::ChannelEvent;
        /// The end of the error output kept.
        const KEEP: usize = 4096;
        let (mut rd, wr) = channel.split();
        let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let stop = Arc::new(tokio::sync::Notify::new());
        let stopped = Arc::clone(&stop);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    () = stopped.notified() => return,
                    e = rd.next_event() => match e {
                        None | Some(ChannelEvent::Eof) => return,
                        Some(ChannelEvent::Data(d)) => {
                            if in_tx.send(d).await.is_err() {
                                return;
                            }
                        }
                        Some(ChannelEvent::ExtendedData { data, .. }) => {
                            let mut kept = stderr.lock().unwrap_or_else(PoisonError::into_inner);
                            kept.extend_from_slice(&data);
                            let extra = kept.len().saturating_sub(KEEP);
                            kept.drain(..extra);
                        }
                        Some(_) => {}
                    },
                }
            }
        });
        let stopped = Arc::clone(&stop);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    () = stopped.notified() => break,
                    chunk = out_rx.recv() => match chunk {
                        Some(c) => {
                            if wr.write(&c).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                }
            }
            let _ = wr.close().await;
        });
        Self {
            reader: Box::new(ChunkReader {
                rx: in_rx,
                left: Vec::new(),
                at: 0,
            }),
            writer: Box::new(ChunkWriter(out_tx)),
            close: Arc::new(move || {
                stop.notify_waiters();
                stop.notify_one();
            }),
        }
    }
}

/// The agent binaries offered to remote apps' hosts: next to this
/// program, as FeroStream ships them (`ferostream-agent` for x86-64,
/// `ferostream-agent-<arch>` for others), or in `FEROSTREAM_AGENT_DIR`.
#[must_use]
pub fn agent_files() -> Vec<AgentFile> {
    let dir = std::env::var_os("FEROSTREAM_AGENT_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
        });
    dir.map(|d| ferostream_client::transport::find_agent_files(&d))
        .unwrap_or_default()
}

/// The command that starts the agent on the host: as a new session, the
/// agent copied over first when the host lacks this one.
#[must_use]
pub fn agent_command(files: &[AgentFile]) -> String {
    use ferostream_client::transport::{AttachTo, Place, remote_command};
    remote_command(files, &AttachTo::New, &Place::default())
}

/// The agent for `arch`, as the host's command asked for it: read again
/// and checked against what the command was told.
fn agent_bytes(files: &[AgentFile], arch: &str) -> Result<Vec<u8>, String> {
    let f = files.iter().find(|f| f.arch == arch).ok_or_else(|| {
        format!("The host asked for a FeroStream agent for {arch}, which FeroShell does not have.")
    })?;
    let data = std::fs::read(&f.path).map_err(|e| format!("{}: {e}", f.path.display()))?;
    if data.len() as u64 != f.size || ferostream_client::transport::cksum(&data) != f.crc {
        return Err(format!(
            "{} changed while the remote app started; try again.",
            f.path.display()
        ));
    }
    Ok(data)
}

// --------------------------------------------------------------- the viewer

/// The viewer process's pipe and what keeps it running (dropping it ends
/// the process).
pub struct Viewer {
    pub to: Box<dyn Write + Send>,
    pub from: Box<dyn Read + Send>,
    pub process: Box<dyn Send>,
}

impl std::fmt::Debug for Viewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Viewer").finish_non_exhaustive()
    }
}

/// Where the viewer program is: `FEROSHELL_VIEWER`, else next to this
/// program, else (running from a source checkout) the viewer's own
/// build next to it: `viewer/target/<profile>/` beside `target/<profile>/`,
/// since the viewer is a workspace of its own that `cargo build` at the
/// top does not build.
#[must_use]
pub fn viewer_path() -> PathBuf {
    if let Some(p) = std::env::var_os("FEROSHELL_VIEWER") {
        return PathBuf::from(p);
    }
    let name = format!("feroshell-viewer{}", std::env::consts::EXE_SUFFIX);
    let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
    else {
        return PathBuf::from(name);
    };
    let beside = dir.join(&name);
    if beside.is_file() {
        return beside;
    }
    checkout_viewer(&dir, &name).unwrap_or(beside)
}

/// The viewer's build in a source checkout, for a program in
/// `<checkout>/target/<profile>/` (or `target/<triple>/<profile>/`).
fn checkout_viewer(dir: &std::path::Path, name: &str) -> Option<PathBuf> {
    let profile = dir.file_name()?;
    let mut up = dir.parent()?;
    let mut triple = None;
    if up.file_name()? != "target" {
        triple = up.file_name();
        up = up.parent()?;
    }
    if up.file_name()? != "target" {
        return None;
    }
    let mut p = up.parent()?.join("viewer").join("target");
    if let Some(t) = triple {
        p.push(t);
    }
    p.push(profile);
    p.push(name);
    p.is_file().then_some(p)
}

/// Why the viewer could not be started, saying how to get it when it
/// is not there.
fn missing_viewer(path: &std::path::Path, e: &dyn std::fmt::Display) -> std::io::Error {
    if path.is_file() {
        return std::io::Error::other(format!("{}: {e}", path.display()));
    }
    std::io::Error::other(format!(
        "the desktop viewer is not installed: {} does not exist. It is a separate \
         program; from a source checkout build it with `cargo build --release` in the \
         `viewer` folder (FeroShell finds viewer/target/release by itself), or set \
         FEROSHELL_VIEWER to where it is.",
        path.display()
    ))
}

/// A plain child process, killed when dropped.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Blocking reads and writes on an async pipe, from a plain thread.
#[cfg(windows)]
struct BlockOn<T>(T, tokio::runtime::Handle);

#[cfg(windows)]
impl<T: tokio::io::AsyncRead + Unpin> Read for BlockOn<T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        let Self(inner, rt) = self;
        rt.block_on(inner.read(buf))
    }
}

#[cfg(windows)]
impl<T: tokio::io::AsyncWrite + Unpin> Write for BlockOn<T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncWriteExt;
        let Self(inner, rt) = self;
        rt.block_on(inner.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let Self(inner, rt) = self;
        rt.block_on(inner.flush())
    }
}

/// Starts the viewer process: sandboxed (it confines itself; on Windows
/// it starts in the worker's AppContainer, which has no capabilities, so
/// no network) unless FeroShell runs with `--no-sandbox`. Call it from a
/// plain or blocking thread, not a runtime's worker.
///
/// # Errors
/// It could not be started.
pub fn start_viewer(rt: &tokio::runtime::Handle) -> std::io::Result<Viewer> {
    let path = viewer_path();
    let no_sandbox = crate::remote::sandbox_disabled();
    #[cfg(windows)]
    if !no_sandbox {
        let c = rt
            .block_on(feroshell_appcontainer::spawn(&path, &[]))
            .map_err(|e| missing_viewer(&path, &e))?;
        return Ok(Viewer {
            to: Box::new(BlockOn(c.stdin, rt.clone())),
            from: Box::new(BlockOn(c.stdout, rt.clone())),
            process: Box::new(c.process),
        });
    }
    #[cfg(not(windows))]
    let _ = rt;
    let mut cmd = std::process::Command::new(&path);
    if no_sandbox {
        cmd.arg("--no-sandbox");
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window for the viewer.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| {
        if path.is_file() {
            std::io::Error::new(
                e.kind(),
                format!("could not start the desktop viewer {}: {e}", path.display()),
            )
        } else {
            missing_viewer(&path, &e)
        }
    })?;
    let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(std::io::Error::other("no pipe to the desktop viewer"));
    };
    Ok(Viewer {
        to: Box::new(to),
        from: Box::new(from),
        process: Box::new(KillOnDrop(child)),
    })
}

// ----------------------------------------------------------------- session

/// What the window should do after [`Desktop::poll`].
#[derive(Debug, PartialEq, Eq)]
pub enum Update {
    /// The picture changed.
    Redraw,
    /// The desktop's name, for the tab.
    Title(String),
    Bell,
    /// Show this prompt; typing goes to it until Enter.
    Ask(String),
    /// The session is over, and why.
    Ended(String),
    /// Text copied on the remote desktop, for this PC's clipboard.
    Clipboard(String),
    /// Something the user should know about the session, for the pane.
    Note(String),
}

/// Where the session stands.
enum Phase {
    Connecting,
    /// Asking for the user name (RDP), with what was typed so far.
    User(String),
    Password(Zeroizing<String>),
    Running,
    Ended,
}

/// Names the phase only: never what was typed at a prompt.
impl std::fmt::Debug for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Phase::Connecting => "Connecting",
            Phase::User(_) => "User",
            Phase::Password(_) => "Password",
            Phase::Running => "Running",
            Phase::Ended => "Ended",
        })
    }
}

enum FromThreads {
    Viewer(FromViewer),
    Ended(String),
}

/// What to open: the protocol, the screen size to ask an RDP server
/// for, the Windows keyboard layout id, and the user name to offer.
#[derive(Clone)]
pub struct Session {
    pub protocol: Protocol,
    pub width: u16,
    pub height: u16,
    pub layout: u32,
    pub user: String,
    /// The VNC password, when FeroShell knows it: given when the server
    /// asks, without a prompt.
    pub password: Option<Zeroizing<String>>,
    /// Keep `width` x `height` rather than follow the pane's size.
    pub fixed: bool,
    /// Which ways copied text may travel: to the host, from the host.
    pub clipboard: (bool, bool),
    /// Where an RDP desktop's certificate is pinned.
    pub pins: Option<PinStore>,
    /// A remote app: the program and its arguments (empty: `xterm`).
    pub program: Vec<String>,
    /// A remote app: the agents the host may ask to have copied over.
    pub agents: Vec<AgentFile>,
}

/// Everything but the password.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("protocol", &self.protocol)
            .field("size", &(self.width, self.height))
            .field("layout", &self.layout)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| ".."))
            .field("fixed", &self.fixed)
            .field("clipboard", &self.clipboard)
            .field("pins", &self.pins)
            .field("program", &self.program)
            .finish_non_exhaustive()
    }
}

/// Where an RDP server's certificate is pinned on first use: a file of
/// `key sha256` lines, and this desktop's key in it.
#[derive(Clone, Debug)]
pub struct PinStore {
    pub path: PathBuf,
    pub key: String,
}

/// The key a desktop is pinned under: the SSH host it is reached through
/// and the address it is reached at from there.
#[must_use]
pub fn pin_key(ssh_host: &str, ssh_port: u16, host: &str, port: u16) -> String {
    format!("[{ssh_host}]:{ssh_port}/rdp:[{host}]:{port}")
}

impl PinStore {
    /// The pinned SHA-256: `None` only when the file or this desktop's
    /// line is not there. A file that cannot be read, or a line that is
    /// not a SHA-256, is an error: taken as no pin, it would trust any
    /// certificate as a first one.
    fn pin(&self) -> Result<Option<[u8; 32]>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{} ({e})", self.path.display())),
        };
        let Some(hex) = text.lines().find_map(|l| {
            // A line with the key and nothing after it is a damaged one,
            // not a missing one.
            let l = l.trim();
            let (k, sha) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            k.eq_ignore_ascii_case(&self.key)
                .then(|| sha.trim().to_owned())
        }) else {
            return Ok(None);
        };
        let bad = || {
            format!(
                "{}: the line for {} is not a SHA-256 fingerprint",
                self.path.display(),
                self.key
            )
        };
        if hex.len() != 64 {
            return Err(bad());
        }
        let bytes: Vec<u8> = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        bytes.try_into().map(Some).map_err(|_| bad())
    }

    /// Pins `sha256` (hex) for this desktop, replacing its line.
    fn remember(&self, sha256: &str) -> Result<(), String> {
        remember_pin(&self.path, &self.key, sha256)
    }
}

/// Writes `key sha256` into the pin file at `path`, replacing any line
/// for `key`, through a file of its own next to it renamed over it.
fn remember_pin(path: &Path, key: &str, sha256: &str) -> Result<(), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let old = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    let mut text: String = old
        .lines()
        .filter(|l| {
            let l = l.trim();
            let k = l.split_once(char::is_whitespace).map_or(l, |(k, _)| k);
            !k.eq_ignore_ascii_case(key)
        })
        .map(|l| format!("{l}\n"))
        .collect();
    text.push_str(&format!("{key} {sha256}\n"));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!(
        "tmp{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A tab title from the desktop's name: no control or bidi characters,
/// so a taken-over viewer cannot spoof the tab.
fn clean_title(name: &str) -> String {
    name.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .take(256)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The picture, for the window.
#[derive(Debug)]
pub struct Image<'a> {
    pub width: u32,
    pub height: u32,
    /// `0x00RRGGBB`, row by row.
    pub pixels: &'a [u32],
    /// Changed since [`Desktop::drawn`]: left, top, right, bottom.
    pub dirty: Option<(u32, u32, u32, u32)>,
}

/// Where a `width` x `height` picture goes in `area` (left, top, right,
/// bottom): as big as fits, its shape kept, centred; at its own size when
/// that is only a little smaller than the area.
#[must_use]
pub fn fit(area: (f32, f32, f32, f32), width: u32, height: u32) -> (f32, f32, f32, f32) {
    /// Pixels short of filling the area that a picture is left unscaled.
    const SNAP: f32 = 8.0;
    let (l, t, r, b) = area;
    let (aw, ah) = ((r - l).max(0.0), (b - t).max(0.0));
    if width == 0 || height == 0 {
        return (l, t, l, t);
    }
    #[allow(clippy::cast_precision_loss)]
    let (w0, h0) = (width as f32, height as f32);
    let mut scale = (aw / w0).min(ah / h0);
    if scale > 1.0 && (scale - 1.0) * w0.max(h0) < SNAP {
        scale = 1.0;
    }
    let (w, h) = ((w0 * scale).round(), (h0 * scale).round());
    let x = (l + (aw - w) / 2.0).round();
    let y = (t + (ah - h) / 2.0).round();
    (x, y, x + w, y + h)
}

/// One remote desktop session.
pub struct Desktop {
    protocol: Protocol,
    /// The user name offered when the prompt is left empty.
    user: String,
    /// The password to answer the server's first ask with.
    preset: Option<Zeroizing<String>>,
    /// The size stays as asked for: pane changes only scale the picture.
    fixed: bool,
    to_viewer: Sender<ToViewer>,
    from: Receiver<FromThreads>,
    close: Arc<dyn Fn() + Send + Sync>,
    fb: Framebuffer,
    /// Changed since the last drawn frame: left, top, right, bottom.
    dirty: Option<(u32, u32, u32, u32)>,
    phase: Phase,
    buttons: u8,
    /// The pane size the viewer was last given.
    size: (u16, u16),
    /// Which ways copied text may travel: to the host, from the host.
    clip: (bool, bool),
    /// The last text the desktop copied here, and the last sent to it
    /// (line ends as `\n`): neither is sent to it again.
    clip_in: Option<String>,
    clip_out: Option<String>,
    /// Where the RDP certificate is pinned, and the pin given to the
    /// viewer (none the first time).
    pins: Option<(PinStore, Option<[u8; 32]>)>,
    /// Keeps the viewer process alive; dropping it ends the process.
    _process: Box<dyn Send>,
}

impl std::fmt::Debug for Desktop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Desktop")
            .field("phase", &self.phase)
            .field("size", &(self.fb.width(), self.fb.height()))
            .finish_non_exhaustive()
    }
}

/// Wheel up and down, as VNC buttons 4 and 5 (the RDP viewer turns them
/// into wheel turns).
const WHEEL_UP: u8 = 1 << 3;
const WHEEL_DOWN: u8 = 1 << 4;

impl Desktop {
    /// Starts `session` through `tunnel` in `viewer`. `notify` wakes the
    /// window when something arrives.
    ///
    /// # Errors
    /// The RDP certificate pins could not be read, or a thread could not
    /// be started.
    pub fn start(
        tunnel: Tunnel,
        session: Session,
        viewer: Viewer,
        notify: impl Fn() + Send + Clone + 'static,
    ) -> std::io::Result<Self> {
        // Read first: without them nothing connects.
        let pins = match (session.protocol, session.pins.clone()) {
            (Protocol::Rdp, Some(store)) => {
                let pin = store.pin().map_err(|why| {
                    (tunnel.close)();
                    std::io::Error::other(format!(
                        "the RDP certificate pins could not be read: {why}. Fix or remove \
                         that file; FeroShell does not connect without them"
                    ))
                })?;
                Some((store, pin))
            }
            _ => None,
        };
        let Tunnel {
            reader: mut net_in,
            writer: mut net_out,
            close,
        } = tunnel;
        let Viewer {
            to: mut pipe_out,
            from: mut pipe_in,
            process,
        } = viewer;
        let (tx, queue) = mpsc::channel::<ToViewer>();
        let (events, from) = mpsc::channel();
        let _ = tx.send(ToViewer::Start {
            protocol: session.protocol,
            width: session.width,
            height: session.height,
            layout: session.layout,
            user: session.user.clone(),
        });
        // Before the password, which the viewer waits for to log in.
        if let Some(pin) = pins.as_ref().and_then(|(_, p)| *p) {
            let _ = tx.send(ToViewer::PinnedFingerprint(pin));
        }
        let (to_host, from_host) = session.clipboard;
        let _ = tx.send(ToViewer::ClipboardRules { to_host, from_host });
        if session.protocol == Protocol::Stream {
            let _ = tx.send(ToViewer::Program(session.program.clone()));
        }
        let agents = session.agents;

        // Window and tunnel to viewer.
        let ended = events.clone();
        let wake = notify.clone();
        let budget = Arc::new(Budget::default());
        let written = Arc::clone(&budget);
        std::thread::Builder::new()
            .name("desktop-to-viewer".into())
            .spawn(move || {
                let _closer = CloseOnDrop(Arc::clone(&written));
                for msg in queue {
                    let last = msg == ToViewer::Closed;
                    let net = match &msg {
                        ToViewer::Net(b) => Some(b.len()),
                        _ => None,
                    };
                    let failed = write_frame(&mut pipe_out, &encode_wiped(&msg)).is_err();
                    if let Some(n) = net {
                        written.give(n);
                    }
                    if failed {
                        let _ =
                            ended.send(FromThreads::Ended("The desktop viewer stopped.".into()));
                        wake();
                        return;
                    }
                    if last {
                        return;
                    }
                }
            })?;

        // Tunnel to viewer.
        let to = tx.clone();
        std::thread::Builder::new()
            .name("desktop-from-net".into())
            .spawn(move || {
                let mut buf = vec![0u8; MAX_NET];
                loop {
                    match net_in.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            let _ = to.send(ToViewer::Closed);
                            return;
                        }
                        Ok(n) => {
                            // Waits while the viewer is behind.
                            if !budget.take(n) {
                                return;
                            }
                            let bytes = buf.get(..n).unwrap_or_default().to_vec();
                            if to.send(ToViewer::Net(bytes)).is_err() {
                                return;
                            }
                        }
                    }
                }
            })?;

        // Viewer to tunnel and window.
        let cut = Arc::clone(&close);
        std::thread::Builder::new()
            .name("desktop-from-viewer".into())
            .spawn(move || {
                let why = loop {
                    let frame = match read_frame(&mut pipe_in) {
                        Ok(Some(f)) => f,
                        Ok(None) => break "The desktop viewer stopped.".to_owned(),
                        Err(_) => break "The desktop viewer sent a bad frame.".to_owned(),
                    };
                    let Some(msg) = FromViewer::decode(&frame) else {
                        break "The desktop viewer sent a bad message.".to_owned();
                    };
                    match msg {
                        FromViewer::Net(bytes) => {
                            if net_out.write_all(&bytes).is_err() {
                                break "The tunnel to the remote desktop closed.".to_owned();
                            }
                        }
                        FromViewer::Failed(why) => break why,
                        // The host wants the agent: it goes on the same
                        // stream, before the agent's own output starts.
                        FromViewer::Upload(arch) => match agent_bytes(&agents, &arch) {
                            Ok(data) => {
                                if net_out.write_all(&data).is_err() {
                                    break "The remote app's connection closed.".to_owned();
                                }
                            }
                            Err(why) => break why,
                        },
                        other => {
                            if events.send(FromThreads::Viewer(other)).is_err() {
                                return;
                            }
                            notify();
                        }
                    }
                };
                cut();
                let _ = events.send(FromThreads::Ended(why));
                notify();
            })?;

        Ok(Self {
            protocol: session.protocol,
            user: session.user,
            preset: session.password,
            fixed: session.fixed,
            to_viewer: tx,
            from,
            close,
            fb: Framebuffer::default(),
            dirty: None,
            phase: Phase::Connecting,
            buttons: 0,
            size: (session.width, session.height),
            clip: session.clipboard,
            clip_in: None,
            clip_out: None,
            pins,
            _process: process,
        })
    }

    /// The RDP server's certificate, as the viewer saw it before logging
    /// in. The viewer refuses a server whose certificate is not the pin it
    /// was given; without one it waits for this side's answer before it
    /// logs in. The pins are read again here, so a desktop pinned
    /// meanwhile (by another tab) is checked against that pin rather than
    /// overwritten: the first certificate wins.
    fn fingerprint(&mut self, sha: [u8; 32], out: &mut Vec<Update>) {
        let Some((store, pin)) = self.pins.as_mut() else {
            // Nowhere to pin it: the viewer goes on, on the SSH host key
            // alone.
            self.send(ToViewer::PinnedFingerprint(sha));
            return;
        };
        let now = match store.pin() {
            Ok(now) => now.or(*pin),
            Err(why) => {
                let why = format!("The RDP certificate pins could not be read: {why}.");
                return self.end(why, out);
            }
        };
        match now {
            Some(p) if p == sha => {
                // The viewer waits for this only when it had no pin.
                if pin.is_none() {
                    *pin = Some(sha);
                    self.send(ToViewer::PinnedFingerprint(sha));
                }
            }
            Some(_) => self.end(
                "The RDP server's certificate is not the one it had the first time this \
                 desktop was opened."
                    .into(),
                out,
            ),
            None => {
                *pin = Some(sha);
                let note = Update::Note(match store.remember(&hex(&sha)) {
                    Ok(()) => format!(
                        "First time on this desktop: its RDP certificate (SHA-256 {}) is \
                         now pinned, and a server with another one is not logged in to.",
                        hex(&sha)
                    ),
                    Err(e) => format!(
                        "The RDP certificate (SHA-256 {}) could not be pinned ({e}); it \
                         is trusted for this session only.",
                        hex(&sha)
                    ),
                });
                out.push(note);
                // Lets the viewer log in.
                self.send(ToViewer::PinnedFingerprint(sha));
            }
        }
    }

    fn send(&self, msg: ToViewer) {
        let _ = self.to_viewer.send(msg);
    }

    fn end(&mut self, why: String, out: &mut Vec<Update>) {
        if !matches!(self.phase, Phase::Ended) {
            self.phase = Phase::Ended;
            (self.close)();
            self.send(ToViewer::Closed);
            out.push(Update::Ended(why));
        }
    }

    /// Takes what arrived and applies it to the picture.
    pub fn poll(&mut self) -> Vec<Update> {
        let mut out = Vec::new();
        let mut drawn = false;
        while let Ok(item) = self.from.try_recv() {
            if matches!(self.phase, Phase::Ended) {
                continue;
            }
            let msg = match item {
                FromThreads::Viewer(m) => m,
                FromThreads::Ended(why) => {
                    self.end(why, &mut out);
                    continue;
                }
            };
            match self.fb.apply(msg) {
                Ok(Applied::Drawn) => {
                    if matches!(self.phase, Phase::Connecting) {
                        self.phase = Phase::Running;
                    }
                    drawn = true;
                }
                Ok(Applied::Other(FromViewer::Name(n))) => {
                    out.push(Update::Title(clean_title(&n)));
                }
                Ok(Applied::Other(FromViewer::Bell)) => out.push(Update::Bell),
                // FeroShell had a password for this server: one that now
                // lets anyone in was swapped, or had the password option
                // taken out of its offer on the way.
                Ok(Applied::Other(FromViewer::NoPassword)) if self.preset.is_some() => self.end(
                    "This VNC server asked for no password, though FeroShell had one for \
                     it. Something between may have removed the password from its offer, \
                     so FeroShell did not open the desktop."
                        .into(),
                    &mut out,
                ),
                Ok(Applied::Other(FromViewer::NoPassword)) => out.push(Update::Note(
                    "This VNC server asks for no password: anyone who can reach its port \
                     can see and control this desktop."
                        .into(),
                )),
                // The window decides, whatever the viewer does.
                Ok(Applied::Other(FromViewer::Clipboard(text))) if self.clip.1 => {
                    let plain = text.replace("\r\n", "\n");
                    self.clip_out = None;
                    self.clip_in = Some(plain);
                    out.push(Update::Clipboard(text));
                }
                Ok(Applied::Other(FromViewer::Fingerprint(sha))) => self.fingerprint(sha, &mut out),
                Ok(Applied::Other(FromViewer::NeedPassword)) => match self.protocol {
                    Protocol::Vnc if self.preset.is_some() => {
                        if let Some(pw) = self.preset.take() {
                            self.send(ToViewer::Password(Secret::new(pw.as_bytes().to_vec())));
                        }
                    }
                    Protocol::Vnc => {
                        self.phase = Phase::Password(password_buffer());
                        out.push(Update::Ask("VNC password: ".into()));
                    }
                    Protocol::Rdp => {
                        self.phase = Phase::User(String::new());
                        out.push(Update::Ask(self.user_prompt()));
                    }
                    Protocol::Stream => {}
                },
                Ok(Applied::Other(_)) => {}
                Err(why) => self.end(why, &mut out),
            }
        }
        if drawn {
            if let Some((l, t, r, b)) = self.fb.take_dirty() {
                let d = (u32::from(l), u32::from(t), u32::from(r), u32::from(b));
                self.dirty = Some(match self.dirty {
                    None => d,
                    Some(o) => (o.0.min(d.0), o.1.min(d.1), o.2.max(d.2), o.3.max(d.3)),
                });
            }
            out.push(Update::Redraw);
        }
        out
    }

    /// Whether the picture is up: input goes to the desktop.
    #[must_use]
    pub fn running(&self) -> bool {
        matches!(self.phase, Phase::Running) && self.fb.width() > 0
    }

    /// Whether the session is over.
    #[cfg(test)]
    pub fn ended(&self) -> bool {
        matches!(self.phase, Phase::Ended)
    }

    /// The protocol.
    #[must_use]
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    fn user_prompt(&self) -> String {
        if self.user.is_empty() {
            "User name: ".into()
        } else {
            format!("User name [{}]: ", self.user)
        }
    }

    /// The picture.
    #[must_use]
    pub fn image(&self) -> Option<Image<'_>> {
        self.running().then(|| Image {
            width: u32::from(self.fb.width()),
            height: u32::from(self.fb.height()),
            pixels: self.fb.pixels(),
            dirty: self.dirty,
        })
    }

    /// The window drew the picture.
    pub fn drawn(&mut self) {
        self.dirty = None;
    }

    /// A key went down or up, as a Windows virtual-key code, scan code and
    /// extended flag; `true` when the desktop took the whole key, so its
    /// character must not follow. RDP sends every key as a scan code and
    /// the server's layout types it; VNC sends keys that type nothing here
    /// and the rest by character.
    pub fn key(&mut self, vk: u16, extended: bool, scan: u16, down: bool) -> bool {
        if !self.running() {
            return false;
        }
        self.send(ToViewer::Key {
            vk,
            scan,
            extended,
            down,
        });
        match self.protocol {
            Protocol::Rdp => true,
            Protocol::Vnc | Protocol::Stream => keysym::special(vk, extended, scan).is_some(),
        }
    }

    /// A typed character. While a prompt is up it goes there; the result
    /// is what to echo in the pane.
    pub fn char(&mut self, c: char) -> Option<String> {
        let enter = matches!(c, '\r' | '\n');
        match &mut self.phase {
            Phase::User(typed) => match c {
                _ if enter => {
                    let user = if typed.is_empty() {
                        self.user.clone()
                    } else {
                        typed.clone()
                    };
                    self.send(ToViewer::User(user));
                    self.phase = Phase::Password(password_buffer());
                    Some("\r\nPassword: ".into())
                }
                '\u{8}' | '\u{7f}' => typed.pop().map(|_| "\u{8} \u{8}".into()),
                c if !c.is_control() => {
                    typed.push(c);
                    Some(c.to_string())
                }
                _ => None,
            },
            Phase::Password(typed) => {
                match c {
                    _ if enter => {
                        let password = Secret::new(typed.as_bytes().to_vec());
                        self.phase = Phase::Connecting;
                        self.send(ToViewer::Password(password));
                        return Some("\r\n".into());
                    }
                    '\u{8}' | '\u{7f}' => {
                        typed.pop();
                    }
                    c if !c.is_control() => type_into(typed, c),
                    _ => {}
                }
                None
            }
            _ => {
                if self.running() && self.protocol != Protocol::Rdp {
                    self.send(ToViewer::Char(c));
                }
                None
            }
        }
    }

    /// The remote screen point under (`x`, `y`) when the picture fills
    /// `area` (left, top, right, bottom, in window points).
    fn point(&self, area: (f32, f32, f32, f32), x: f32, y: f32) -> (u16, u16) {
        let (w, h) = (u32::from(self.fb.width()), u32::from(self.fb.height()));
        let (l, t, r, b) = fit(area, w, h);
        let map = |v: f32, lo: f32, hi: f32, size: u32| -> u16 {
            if hi <= lo || size == 0 {
                return 0;
            }
            #[allow(clippy::cast_precision_loss)]
            let scaled = ((v - lo) / (hi - lo) * size as f32).floor();
            #[allow(clippy::cast_precision_loss)]
            let max = (size - 1) as f32;
            // In 0..=size-1 by the clamp.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let p = scaled.clamp(0.0, max) as u16;
            p
        };
        (map(x, l, r, w), map(y, t, b, h))
    }

    /// The mouse moved, or a button (bit 0 left, 1 middle, 2 right) went
    /// down or up, over a picture filling `area`.
    pub fn mouse(
        &mut self,
        area: (f32, f32, f32, f32),
        x: f32,
        y: f32,
        buttons: Option<(u8, bool)>,
    ) {
        if !self.running() {
            return;
        }
        if let Some((bit, down)) = buttons {
            if down {
                self.buttons |= bit;
            } else {
                self.buttons &= !bit;
            }
        }
        let (px, py) = self.point(area, x, y);
        self.send(ToViewer::Pointer {
            buttons: self.buttons,
            x: px,
            y: py,
        });
    }

    /// The wheel turned by `notches` (positive: away from the user).
    pub fn wheel(&mut self, area: (f32, f32, f32, f32), x: f32, y: f32, notches: i32) {
        if !self.running() || notches == 0 {
            return;
        }
        let (px, py) = self.point(area, x, y);
        let bit = if notches > 0 { WHEEL_UP } else { WHEEL_DOWN };
        for _ in 0..notches.unsigned_abs().min(10) {
            for buttons in [self.buttons | bit, self.buttons] {
                self.send(ToViewer::Pointer {
                    buttons,
                    x: px,
                    y: py,
                });
            }
        }
    }

    /// The pane is now `width` x `height` pixels: a server that can gives
    /// the desktop that size; the picture of one that cannot is scaled.
    pub fn resize(&mut self, width: u16, height: u16) {
        if !self.fixed
            && width > 0
            && height > 0
            && (width, height) != self.size
            && !matches!(self.phase, Phase::Ended)
        {
            self.size = (width, height);
            self.send(ToViewer::Resize { width, height });
        }
    }

    /// Whether this PC's clipboard text may go to the desktop.
    #[must_use]
    pub fn takes_clipboard(&self) -> bool {
        self.clip.0 && self.running()
    }

    /// Offers this PC's clipboard text to the desktop, unless it is what
    /// the desktop itself copied or was already given.
    pub fn offer_clipboard(&mut self, text: &str) {
        if !self.takes_clipboard() {
            return;
        }
        let Some(text) = feroshell_viewer_proto::pipe::clip_text(text) else {
            return;
        };
        let plain = text.replace("\r\n", "\n");
        if self.clip_in.as_ref() == Some(&plain) || self.clip_out.as_ref() == Some(&plain) {
            return;
        }
        self.clip_out = Some(plain);
        self.send(ToViewer::Clipboard(text));
    }

    /// The pane lost the keyboard: let go of held keys.
    pub fn focus_lost(&mut self) {
        if self.running() {
            self.send(ToViewer::Release);
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        (self.close)();
        self.send(ToViewer::Closed);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests;
