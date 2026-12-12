// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Messages between the FeroShell window and its SSH workers, and how they
//! are written on the pipe.
//!
//! Each SSH connection (each hop of a jump chain) runs in its own worker
//! process, `feroshell-worker`, which speaks SSH with fero-core. The worker
//! holds no keys, reads no files and opens no sockets: the window gives it
//! its transport as a stream ([`Message::OpenTransport`]), serves an SSH
//! agent for it in which every signature is checked
//! ([`Message::OpenAgent`]), and holds the sockets and files of forwards
//! and file transfers. Everything else the worker needs (a host key
//! decision, keyboard-interactive answers) it asks for.
//!
//! # Framing
//!
//! A frame is a little-endian `u32` body length followed by the body. The
//! body is the protocol version, a message tag and the fields in a fixed
//! order: integers little-endian, strings and byte strings as a `u32`
//! length and the bytes, lists as a `u32` count and the items, options as
//! a 0/1 byte and the value. Each side treats the other as untrusted:
//! lengths are capped, unknown tags and versions are errors, strings must
//! be UTF-8, booleans 0 or 1, nothing may follow the last field, and
//! decoding never panics. An accepted frame re-encodes to the same bytes;
//! the fuzz target checks that.
//!
//! # Requests and streams
//!
//! Requests carry an id chosen by the side that asks; the answer is a
//! [`Message::Reply`] with that id. The two sides number their requests
//! independently. Streams (shells, tunnels, the transport, file contents)
//! carry a channel id; the window's ids are below [`WORKER_IDS`], the
//! worker's from there on. Each direction of a stream may have at most
//! [`STREAM_WINDOW`] bytes in flight; the receiver hands credit back with
//! [`Message::Window`] as it delivers them, so one slow stream never
//! stalls the pipe for the others.

#![forbid(unsafe_code)]

use std::fmt;

use zeroize::Zeroizing;

pub mod mux;
pub mod userauth;

/// Protocol version, in every frame. Bump on any change on the wire.
pub const PROTOCOL_VERSION: u8 = 2;

/// Largest body of a frame.
pub const MAX_FRAME: usize = 1 << 20;

/// Largest data payload in one [`Message::Data`].
pub const MAX_DATA: usize = 32 * 1024;

/// Bytes one direction of a stream may have in flight.
pub const STREAM_WINDOW: u32 = 512 * 1024;

/// Channel ids from here on are the worker's.
pub const WORKER_IDS: u32 = 1 << 31;

/// Longest string field (host names, paths, messages).
pub const MAX_STRING: usize = 64 * 1024;

/// Most items in a list field.
pub const MAX_LIST: usize = 4096;

/// A secret string (password, keyboard-interactive answer), wiped when
/// dropped and never printed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(pub Zeroizing<String>);

impl Secret {
    #[must_use]
    pub fn new(s: &str) -> Self {
        Self(Zeroizing::new(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// An `x11-req`'s authorisation: the made-up cookie the server gets
/// (`MIT-MAGIC-COOKIE-1`) and the screen.
#[derive(Clone, PartialEq, Eq)]
pub struct X11Auth {
    pub cookie: Vec<u8>,
    pub screen: u32,
}

impl std::fmt::Debug for X11Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Auth")
            .field("screen", &self.screen)
            .finish_non_exhaustive()
    }
}

/// How to connect: fero-core's `ConnectOptions` in wire form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connect {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// RSA keys with SHA-2 signatures allowed (never SHA-1).
    pub allow_rsa_sha2: bool,
    /// Older algorithms offered too (fero-core's legacy set).
    pub legacy: bool,
    /// Keepalive interval in seconds; 0 for none.
    pub keepalive_secs: u32,
    pub keepalive_max: u32,
    /// Seconds for the connection and key exchange; 0 for no limit.
    pub timeout_secs: u32,
    /// The lines of `known_hosts` that concern this host (and every
    /// `@revoked` line); the rest of the file stays with the window.
    pub known_hosts: Vec<u8>,
    /// After the login, propose `known_hosts` changes from the server's
    /// list of its host keys ([`Message::HostKeysUpdate`]).
    pub update_host_keys: bool,
    /// Look unknown host keys up in DNS (SSHFP).
    pub verify_dns: VerifyDns,
}

/// Whether to look host keys up in DNS (fero-core's `VerifyHostKeyDns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerifyDns {
    #[default]
    No,
    /// Look and show the result when asking.
    Ask,
    /// A DNSSEC-validated match is enough for an unknown key.
    Yes,
}

/// What DNS says about an unknown host key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DnsVerdict {
    /// Not looked up.
    #[default]
    NotChecked,
    /// An SSHFP record holds the key's fingerprint; `validated`: the DNS
    /// server says it checked the answer with DNSSEC.
    Match { validated: bool },
    /// SSHFP records for this kind of key name another key.
    Mismatch { validated: bool },
    /// No SSHFP record for this kind of key.
    NotListed,
    /// The lookup failed: why.
    Failed(String),
}

/// A pseudo-terminal: size in characters and pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pty {
    pub cols: u32,
    pub rows: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
}

/// One file transfer or file system call on an SFTP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpOp {
    Canonicalize(String),
    /// Answered with [`Reply::Entries`] (in several replies when long).
    List(String),
    Stat(String),
    Mkdir(String),
    RemoveFile(String),
    RemoveDir(String),
    Rename {
        from: String,
        to: String,
    },
    /// Read the file from `offset` into stream `chan` (opened by the
    /// worker toward the window); answered with [`Reply::Count`] at the end.
    Download {
        path: String,
        offset: u64,
        chan: u32,
    },
    /// Write what the window sends on stream `chan` to the file from
    /// `offset`; answered with [`Reply::Count`] once the stream ends.
    Upload {
        path: String,
        offset: u64,
        chan: u32,
    },
    Close,
    /// Set the permission bits (`mode & 0o7777`).
    SetPermissions {
        path: String,
        mode: u32,
    },
}

/// Kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// One file or directory on the server. The name is as the server sent
/// it; the window sanitises it for display itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    pub modified: Option<u64>,
    pub permissions: Option<u32>,
}

/// Authentication methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    None,
    Password,
    PublicKey,
    HostBased,
    KeyboardInteractive,
    GssapiWithMic,
}

/// Outcome of an authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    Success,
    Failure {
        remaining: Vec<AuthMethod>,
        partial_success: bool,
    },
}

/// How the worker is confined, reported once in [`Message::Ready`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sandbox {
    /// Confined; `detail` says how, for the user (e.g. "seccomp, Landlock
    /// ABI 6").
    On { detail: String },
    /// The sandbox could not be applied. The worker serves nothing after
    /// reporting this; the window refuses to use it.
    Failed { reason: String },
    /// Turned off by the user (`--no-sandbox`).
    Off,
    /// This platform has no worker sandbox (yet).
    Unsupported,
}

/// The algorithms the key exchange picked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Negotiated {
    pub kex: String,
    pub host_key: String,
    pub cipher: String,
    /// `none` with an AEAD cipher.
    pub mac: String,
    /// The host certificate the server proved itself with ("CA SHA256:…,
    /// key ID …"); empty when it showed a plain key.
    pub host_cert: String,
    /// The plain host key it was accepted with: its type and SHA-256
    /// fingerprint ("ED25519 SHA256:…", as FeroSSH shows it); empty with a
    /// certificate.
    pub host_key_fingerprint: String,
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    ServerDisconnected { reason: String, message: String },
    Lost(String),
}

/// Kind of an SFTP failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SftpErrorKind {
    NotFound,
    PermissionDenied,
    Unsupported,
    ConnectionLost,
    Failure,
}

/// A failed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorInfo {
    /// The network: refused, reset, unreachable… `io_kind` is one of
    /// the [`IoKind`] codes.
    Transient {
        io_kind: IoKind,
        message: String,
    },
    Timeout {
        host: String,
        seconds: u64,
    },
    TunnelRefused {
        server: String,
        destination: String,
        reason: String,
    },
    ForwardRefused {
        server: String,
        listen: String,
    },
    HostKeyChanged {
        host: String,
        presented: String,
        expected: Vec<String>,
    },
    HostKeyRevoked {
        host: String,
        fingerprint: String,
    },
    HostKeyNotAccepted {
        host: String,
        fingerprint: String,
    },
    AuthCancelled,
    Cancelled,
    Sftp {
        kind: SftpErrorKind,
        message: String,
    },
    Other(String),
}

/// The I/O error kinds the window tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoKind {
    Other,
    ConnectionRefused,
    TimedOut,
    HostUnreachable,
    NetworkUnreachable,
    ConnectionReset,
    UnexpectedEof,
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Done,
    Error(ErrorInfo),
    Connected(Negotiated),
    Auth(AuthResult),
    /// The port a remote forward listens on.
    Port(u16),
    /// A directory listing; `more` when another reply follows.
    Entries {
        entries: Vec<Entry>,
        more: bool,
    },
    Entry(Entry),
    Path(String),
    /// Bytes transferred.
    Count(u64),
    /// A host key decision.
    Accept(bool),
    /// Keyboard-interactive answers; `None` when the user cancelled.
    Answers(Option<Vec<Secret>>),
    /// A DNS server's answer to the SSHFP query with this id.
    DnsAnswer {
        id: u16,
        answer: Vec<u8>,
    },
}

/// One keyboard-interactive question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdPrompt {
    pub prompt: String,
    pub echo: bool,
}

/// Every message on the pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    // ---- window → worker -------------------------------------------------
    /// Open the SSH connection (transport, key exchange, host key check).
    /// The worker asks for the transport with [`Message::OpenTransport`].
    Connect {
        req: u32,
        connect: Connect,
    },
    /// Ask which methods the server accepts (a `none` request).
    AuthNone {
        req: u32,
    },
    AuthPassword {
        req: u32,
        password: Secret,
    },
    /// Keyboard-interactive; questions come as [`Message::KbdPrompt`].
    AuthKbd {
        req: u32,
    },
    /// Public key authentication with the agent the window serves on a
    /// stream the worker opens with [`Message::OpenAgent`].
    AuthAgent {
        req: u32,
    },
    /// A shell (`command` empty) or a command, as stream `chan`. With
    /// `agent`, the server is asked to forward the agent;
    /// its agent channels then come as [`Message::AgentChannel`].
    OpenShell {
        req: u32,
        chan: u32,
        command: Option<String>,
        pty: Option<Pty>,
        agent: bool,
        /// Ask for X11 forwarding with this made-up cookie and screen; the
        /// server's X11 channels then come as [`Message::X11Channel`].
        x11: Option<X11Auth>,
    },
    /// A TCP connection from the server to `host:port`, as stream `chan`.
    OpenTunnel {
        req: u32,
        chan: u32,
        host: String,
        port: u16,
        originator: String,
        originator_port: u16,
    },
    /// Have the server listen; connections come as [`Message::Incoming`].
    /// With `socks`, a SOCKS proxy on the server (`ssh -R port`): the
    /// worker reads each connection's SOCKS request and hands it on with
    /// its target; the window then writes one byte on the stream, 1 if it
    /// reached the target and 0 if not, before anything else.
    RemoteForward {
        req: u32,
        fwd: u32,
        address: String,
        port: u16,
        socks: bool,
    },
    CancelRemoteForward {
        req: u32,
        fwd: u32,
    },
    OpenSftp {
        req: u32,
        sftp: u32,
    },
    Sftp {
        req: u32,
        sftp: u32,
        op: SftpOp,
    },
    Disconnect {
        req: u32,
    },
    Resize {
        chan: u32,
        pty: Pty,
    },

    // ---- worker → window -------------------------------------------------
    /// The worker is running, and how it is confined. Always its first
    /// message.
    Ready {
        sandbox: Sandbox,
    },
    /// Open the transport to `host:port` as stream `chan`.
    OpenTransport {
        req: u32,
        chan: u32,
        host: String,
        port: u16,
    },
    /// An unknown host key: ask the user.
    HostKeyUnknown {
        req: u32,
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
        /// The key, `type base64`.
        key: String,
        /// What DNS (SSHFP) says about it.
        dns: DnsVerdict,
    },
    /// Ask a DNS server for `host`'s SSHFP records (the window sends the
    /// query, the worker reads the answer): [`Reply::DnsAnswer`].
    SshfpLookup {
        req: u32,
        host: String,
    },
    /// The server's own list of its host keys (after the login) would
    /// change `known_hosts` for the host connected to: keys to add (proven:
    /// the server signed with each) and keys to remove, as `type base64`.
    HostKeysUpdate {
        added: Vec<String>,
        removed: Vec<String>,
    },
    /// The worker's `known_hosts` after adding a key the user accepted:
    /// what the window sent plus one line. The window checks that line
    /// (the host, and a key with the fingerprint the user accepted) and
    /// appends it to the real file.
    KnownHostsWrite {
        data: Vec<u8>,
    },
    KbdPrompt {
        req: u32,
        name: String,
        instructions: String,
        prompts: Vec<KbdPrompt>,
    },
    /// A stream to the agent the window serves.
    OpenAgent {
        chan: u32,
    },
    /// A program on the server opened the forwarded agent: its agent
    /// protocol, as stream `chan`. The window decides what to answer.
    AgentChannel {
        chan: u32,
    },
    /// An X program on the server connected to the forwarded display, as
    /// stream `chan`; unread (its setup carries the made-up cookie).
    X11Channel {
        chan: u32,
        originator: String,
    },
    /// A connection to remote forward `fwd`, as stream `chan`. For a SOCKS
    /// forward, the host and port its client asked for.
    Incoming {
        chan: u32,
        fwd: u32,
        originator: String,
        originator_port: u16,
        target: Option<(String, u16)>,
    },
    /// The SSH connection ended.
    Ended {
        end: SessionEnd,
    },

    // ---- both ways ---------------------------------------------------
    Reply {
        req: u32,
        reply: Reply,
    },
    Data {
        chan: u32,
        data: Vec<u8>,
    },
    /// Extended data (`ext == 1`: stderr).
    ExtData {
        chan: u32,
        ext: u32,
        data: Vec<u8>,
    },
    Eof {
        chan: u32,
    },
    Close {
        chan: u32,
    },
    /// `credit` more bytes may be sent on `chan`.
    Window {
        chan: u32,
        credit: u32,
    },
    /// A command's exit status, on its stream.
    ExitStatus {
        chan: u32,
        status: u32,
    },
}

/// Which side sends a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Window,
    Worker,
}

impl Message {
    /// `true` if `side` may send this message.
    #[must_use]
    pub fn sent_by(&self, side: Side) -> bool {
        use Message as M;
        match self {
            M::Connect { .. }
            | M::AuthNone { .. }
            | M::AuthPassword { .. }
            | M::AuthKbd { .. }
            | M::AuthAgent { .. }
            | M::OpenShell { .. }
            | M::OpenTunnel { .. }
            | M::RemoteForward { .. }
            | M::CancelRemoteForward { .. }
            | M::OpenSftp { .. }
            | M::Sftp { .. }
            | M::Disconnect { .. }
            | M::Resize { .. } => side == Side::Window,
            M::Ready { .. }
            | M::OpenTransport { .. }
            | M::HostKeyUnknown { .. }
            | M::SshfpLookup { .. }
            | M::HostKeysUpdate { .. }
            | M::KnownHostsWrite { .. }
            | M::KbdPrompt { .. }
            | M::OpenAgent { .. }
            | M::AgentChannel { .. }
            | M::X11Channel { .. }
            | M::Incoming { .. }
            | M::Ended { .. } => side == Side::Worker,
            M::Reply { .. }
            | M::Data { .. }
            | M::ExtData { .. }
            | M::Eof { .. }
            | M::Close { .. }
            | M::Window { .. }
            | M::ExitStatus { .. } => true,
        }
    }
}

/// Why a frame was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bad message from the other process: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

// ---------------------------------------------------------------- writing

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn len(&mut self, n: usize) {
        // Lengths are checked against the caps before encoding.
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }
    fn bytes(&mut self, v: &[u8]) {
        self.len(v.len());
        self.0.extend_from_slice(v);
    }
    fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }
    fn opt<T>(&mut self, v: Option<&T>, f: impl FnOnce(&mut Self, &T)) {
        match v {
            None => self.u8(0),
            Some(x) => {
                self.u8(1);
                f(self, x);
            }
        }
    }
    fn list<T>(&mut self, v: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.len(v.len());
        for x in v {
            f(self, x);
        }
    }
}

// ---------------------------------------------------------------- reading

struct R<'a>(&'a [u8]);

type Res<T> = Result<T, DecodeError>;

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.0.len() < n {
            return Err(DecodeError("message too short"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Res<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Res<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Res<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn bool(&mut self) -> Res<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError("bad boolean")),
        }
    }
    fn len(&mut self, cap: usize) -> Res<usize> {
        let n = usize::try_from(self.u32()?).map_err(|_| DecodeError("length too large"))?;
        if n > cap {
            return Err(DecodeError("length too large"));
        }
        Ok(n)
    }
    fn bytes_capped(&mut self, cap: usize) -> Res<Vec<u8>> {
        let n = self.len(cap)?;
        Ok(self.take(n)?.to_vec())
    }
    fn bytes(&mut self) -> Res<Vec<u8>> {
        self.bytes_capped(MAX_FRAME)
    }
    fn str(&mut self) -> Res<String> {
        let n = self.len(MAX_STRING)?;
        let b = self.take(n)?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| DecodeError("text is not UTF-8"))
    }
    fn secret(&mut self) -> Res<Secret> {
        let n = self.len(MAX_STRING)?;
        let b = self.take(n)?;
        std::str::from_utf8(b)
            .map(Secret::new)
            .map_err(|_| DecodeError("text is not UTF-8"))
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Res<T>) -> Res<Option<T>> {
        if self.bool()? {
            f(self).map(Some)
        } else {
            Ok(None)
        }
    }
    fn list<T>(&mut self, mut f: impl FnMut(&mut Self) -> Res<T>) -> Res<Vec<T>> {
        let n = self.len(MAX_LIST)?;
        let mut v = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            v.push(f(self)?);
        }
        Ok(v)
    }
}

// ------------------------------------------------------------- the fields

fn w_pty(w: &mut W, p: &Pty) {
    w.u32(p.cols);
    w.u32(p.rows);
    w.u32(p.pixel_width);
    w.u32(p.pixel_height);
}

fn r_pty(r: &mut R<'_>) -> Res<Pty> {
    Ok(Pty {
        cols: r.u32()?,
        rows: r.u32()?,
        pixel_width: r.u32()?,
        pixel_height: r.u32()?,
    })
}

fn w_entry(w: &mut W, e: &Entry) {
    w.str(&e.name);
    w.u8(match e.kind {
        EntryKind::File => 0,
        EntryKind::Dir => 1,
        EntryKind::Symlink => 2,
        EntryKind::Other => 3,
    });
    w.opt(e.size.as_ref(), |w, v| w.u64(*v));
    w.opt(e.modified.as_ref(), |w, v| w.u64(*v));
    w.opt(e.permissions.as_ref(), |w, v| w.u32(*v));
}

fn r_entry(r: &mut R<'_>) -> Res<Entry> {
    Ok(Entry {
        name: r.str()?,
        kind: match r.u8()? {
            0 => EntryKind::File,
            1 => EntryKind::Dir,
            2 => EntryKind::Symlink,
            3 => EntryKind::Other,
            _ => return Err(DecodeError("bad entry kind")),
        },
        size: r.opt(R::u64)?,
        modified: r.opt(R::u64)?,
        permissions: r.opt(R::u32)?,
    })
}

const METHODS: [AuthMethod; 6] = [
    AuthMethod::None,
    AuthMethod::Password,
    AuthMethod::PublicKey,
    AuthMethod::HostBased,
    AuthMethod::KeyboardInteractive,
    AuthMethod::GssapiWithMic,
];

fn code<T: PartialEq>(all: &[T], v: &T) -> u8 {
    all.iter()
        .position(|x| x == v)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(u8::MAX)
}

fn from_code<T: Copy>(all: &[T], c: u8, what: &'static str) -> Res<T> {
    all.get(usize::from(c)).copied().ok_or(DecodeError(what))
}

const IO_KINDS: [IoKind; 7] = [
    IoKind::Other,
    IoKind::ConnectionRefused,
    IoKind::TimedOut,
    IoKind::HostUnreachable,
    IoKind::NetworkUnreachable,
    IoKind::ConnectionReset,
    IoKind::UnexpectedEof,
];

const SFTP_KINDS: [SftpErrorKind; 5] = [
    SftpErrorKind::NotFound,
    SftpErrorKind::PermissionDenied,
    SftpErrorKind::Unsupported,
    SftpErrorKind::ConnectionLost,
    SftpErrorKind::Failure,
];

fn w_end(w: &mut W, e: &SessionEnd) {
    match e {
        SessionEnd::ServerDisconnected { reason, message } => {
            w.u8(0);
            w.str(reason);
            w.str(message);
        }
        SessionEnd::Lost(m) => {
            w.u8(1);
            w.str(m);
        }
    }
}

fn r_end(r: &mut R<'_>) -> Res<SessionEnd> {
    Ok(match r.u8()? {
        0 => SessionEnd::ServerDisconnected {
            reason: r.str()?,
            message: r.str()?,
        },
        1 => SessionEnd::Lost(r.str()?),
        _ => return Err(DecodeError("bad session end")),
    })
}

fn w_error(w: &mut W, e: &ErrorInfo) {
    match e {
        ErrorInfo::Transient { io_kind, message } => {
            w.u8(0);
            w.u8(code(&IO_KINDS, io_kind));
            w.str(message);
        }
        ErrorInfo::Timeout { host, seconds } => {
            w.u8(1);
            w.str(host);
            w.u64(*seconds);
        }
        ErrorInfo::TunnelRefused {
            server,
            destination,
            reason,
        } => {
            w.u8(2);
            w.str(server);
            w.str(destination);
            w.str(reason);
        }
        ErrorInfo::ForwardRefused { server, listen } => {
            w.u8(3);
            w.str(server);
            w.str(listen);
        }
        ErrorInfo::HostKeyChanged {
            host,
            presented,
            expected,
        } => {
            w.u8(4);
            w.str(host);
            w.str(presented);
            w.list(expected, |w, s| w.str(s));
        }
        ErrorInfo::HostKeyRevoked { host, fingerprint } => {
            w.u8(5);
            w.str(host);
            w.str(fingerprint);
        }
        ErrorInfo::HostKeyNotAccepted { host, fingerprint } => {
            w.u8(6);
            w.str(host);
            w.str(fingerprint);
        }
        ErrorInfo::AuthCancelled => w.u8(7),
        ErrorInfo::Cancelled => w.u8(8),
        ErrorInfo::Sftp { kind, message } => {
            w.u8(9);
            w.u8(code(&SFTP_KINDS, kind));
            w.str(message);
        }
        ErrorInfo::Other(m) => {
            w.u8(10);
            w.str(m);
        }
    }
}

fn r_error(r: &mut R<'_>) -> Res<ErrorInfo> {
    Ok(match r.u8()? {
        0 => ErrorInfo::Transient {
            io_kind: from_code(&IO_KINDS, r.u8()?, "bad I/O error kind")?,
            message: r.str()?,
        },
        1 => ErrorInfo::Timeout {
            host: r.str()?,
            seconds: r.u64()?,
        },
        2 => ErrorInfo::TunnelRefused {
            server: r.str()?,
            destination: r.str()?,
            reason: r.str()?,
        },
        3 => ErrorInfo::ForwardRefused {
            server: r.str()?,
            listen: r.str()?,
        },
        4 => ErrorInfo::HostKeyChanged {
            host: r.str()?,
            presented: r.str()?,
            expected: r.list(R::str)?,
        },
        5 => ErrorInfo::HostKeyRevoked {
            host: r.str()?,
            fingerprint: r.str()?,
        },
        6 => ErrorInfo::HostKeyNotAccepted {
            host: r.str()?,
            fingerprint: r.str()?,
        },
        7 => ErrorInfo::AuthCancelled,
        8 => ErrorInfo::Cancelled,
        9 => ErrorInfo::Sftp {
            kind: from_code(&SFTP_KINDS, r.u8()?, "bad SFTP error kind")?,
            message: r.str()?,
        },
        10 => ErrorInfo::Other(r.str()?),
        _ => return Err(DecodeError("bad error kind")),
    })
}

fn w_reply(w: &mut W, reply: &Reply) {
    match reply {
        Reply::Done => w.u8(0),
        Reply::Error(e) => {
            w.u8(1);
            w_error(w, e);
        }
        Reply::Connected(n) => {
            w.u8(2);
            w.str(&n.kex);
            w.str(&n.host_key);
            w.str(&n.cipher);
            w.str(&n.mac);
            w.str(&n.host_cert);
            w.str(&n.host_key_fingerprint);
        }
        Reply::Auth(a) => {
            w.u8(3);
            match a {
                AuthResult::Success => w.u8(0),
                AuthResult::Failure {
                    remaining,
                    partial_success,
                } => {
                    w.u8(1);
                    w.list(remaining, |w, m| w.u8(code(&METHODS, m)));
                    w.bool(*partial_success);
                }
            }
        }
        Reply::Port(p) => {
            w.u8(4);
            w.u16(*p);
        }
        Reply::Entries { entries, more } => {
            w.u8(5);
            w.list(entries, w_entry);
            w.bool(*more);
        }
        Reply::Entry(e) => {
            w.u8(6);
            w_entry(w, e);
        }
        Reply::Path(p) => {
            w.u8(7);
            w.str(p);
        }
        Reply::Count(n) => {
            w.u8(8);
            w.u64(*n);
        }
        Reply::Accept(b) => {
            w.u8(10);
            w.bool(*b);
        }
        Reply::Answers(a) => {
            w.u8(11);
            w.opt(a.as_ref(), |w, v| w.list(v, |w, s| w.str(s.as_str())));
        }
        Reply::DnsAnswer { id, answer } => {
            w.u8(12);
            w.u16(*id);
            w.bytes(answer);
        }
    }
}

fn r_reply(r: &mut R<'_>) -> Res<Reply> {
    Ok(match r.u8()? {
        0 => Reply::Done,
        1 => Reply::Error(r_error(r)?),
        2 => Reply::Connected(Negotiated {
            kex: r.str()?,
            host_key: r.str()?,
            cipher: r.str()?,
            mac: r.str()?,
            host_cert: r.str()?,
            host_key_fingerprint: r.str()?,
        }),
        3 => Reply::Auth(match r.u8()? {
            0 => AuthResult::Success,
            1 => AuthResult::Failure {
                remaining: r.list(|r| from_code(&METHODS, r.u8()?, "bad auth method"))?,
                partial_success: r.bool()?,
            },
            _ => return Err(DecodeError("bad auth result")),
        }),
        4 => Reply::Port(r.u16()?),
        5 => Reply::Entries {
            entries: r.list(r_entry)?,
            more: r.bool()?,
        },
        6 => Reply::Entry(r_entry(r)?),
        7 => Reply::Path(r.str()?),
        8 => Reply::Count(r.u64()?),
        10 => Reply::Accept(r.bool()?),
        11 => Reply::Answers(r.opt(|r| r.list(R::secret))?),
        12 => Reply::DnsAnswer {
            id: r.u16()?,
            answer: r.bytes_capped(64 * 1024)?,
        },
        _ => return Err(DecodeError("bad reply kind")),
    })
}

fn w_op(w: &mut W, op: &SftpOp) {
    match op {
        SftpOp::Canonicalize(p) => {
            w.u8(0);
            w.str(p);
        }
        SftpOp::List(p) => {
            w.u8(1);
            w.str(p);
        }
        SftpOp::Stat(p) => {
            w.u8(2);
            w.str(p);
        }
        SftpOp::Mkdir(p) => {
            w.u8(3);
            w.str(p);
        }
        SftpOp::RemoveFile(p) => {
            w.u8(4);
            w.str(p);
        }
        SftpOp::RemoveDir(p) => {
            w.u8(5);
            w.str(p);
        }
        SftpOp::Rename { from, to } => {
            w.u8(6);
            w.str(from);
            w.str(to);
        }
        SftpOp::Download { path, offset, chan } => {
            w.u8(7);
            w.str(path);
            w.u64(*offset);
            w.u32(*chan);
        }
        SftpOp::Upload { path, offset, chan } => {
            w.u8(8);
            w.str(path);
            w.u64(*offset);
            w.u32(*chan);
        }
        SftpOp::Close => w.u8(9),
        SftpOp::SetPermissions { path, mode } => {
            w.u8(10);
            w.str(path);
            w.u32(*mode);
        }
    }
}

fn r_op(r: &mut R<'_>) -> Res<SftpOp> {
    Ok(match r.u8()? {
        0 => SftpOp::Canonicalize(r.str()?),
        1 => SftpOp::List(r.str()?),
        2 => SftpOp::Stat(r.str()?),
        3 => SftpOp::Mkdir(r.str()?),
        4 => SftpOp::RemoveFile(r.str()?),
        5 => SftpOp::RemoveDir(r.str()?),
        6 => SftpOp::Rename {
            from: r.str()?,
            to: r.str()?,
        },
        7 => SftpOp::Download {
            path: r.str()?,
            offset: r.u64()?,
            chan: r.u32()?,
        },
        8 => SftpOp::Upload {
            path: r.str()?,
            offset: r.u64()?,
            chan: r.u32()?,
        },
        9 => SftpOp::Close,
        10 => SftpOp::SetPermissions {
            path: r.str()?,
            mode: r.u32()?,
        },
        _ => return Err(DecodeError("bad SFTP operation")),
    })
}

// ---------------------------------------------------------------- frames

impl Message {
    /// The frame for this message: length, version, tag, fields.
    ///
    /// # Errors
    /// The message is too large for a frame, or a field is longer than
    /// its cap (the other side would refuse it).
    pub fn encode(&self) -> Result<Vec<u8>, DecodeError> {
        let mut w = W(vec![0, 0, 0, 0, PROTOCOL_VERSION]);
        self.write(&mut w);
        let body = w.0.len() - 4;
        if body > MAX_FRAME {
            return Err(DecodeError("message too large"));
        }
        // Encoding is only accepted if decoding gives the message back:
        // this catches fields over their caps.
        let frame = {
            let mut f = w.0;
            f[..4].copy_from_slice(&u32::try_from(body).unwrap_or(u32::MAX).to_le_bytes());
            f
        };
        match Message::decode(&frame[4..]) {
            Ok(m) if &m == self => Ok(frame),
            Ok(_) => Err(DecodeError("message does not survive encoding")),
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn write(&self, w: &mut W) {
        use Message as M;
        match self {
            M::Connect { req, connect: c } => {
                w.u8(1);
                w.u32(*req);
                w.str(&c.host);
                w.u16(c.port);
                w.str(&c.user);
                w.bool(c.allow_rsa_sha2);
                w.bool(c.legacy);
                w.u32(c.keepalive_secs);
                w.u32(c.keepalive_max);
                w.u32(c.timeout_secs);
                w.bytes(&c.known_hosts);
                w.bool(c.update_host_keys);
                w.u8(match c.verify_dns {
                    VerifyDns::No => 0,
                    VerifyDns::Ask => 1,
                    VerifyDns::Yes => 2,
                });
            }
            M::AuthNone { req } => {
                w.u8(2);
                w.u32(*req);
            }
            M::AuthPassword { req, password } => {
                w.u8(3);
                w.u32(*req);
                w.str(password.as_str());
            }
            M::AuthKbd { req } => {
                w.u8(4);
                w.u32(*req);
            }
            M::AuthAgent { req } => {
                w.u8(5);
                w.u32(*req);
            }
            M::OpenShell {
                req,
                chan,
                command,
                pty,
                agent,
                x11,
            } => {
                w.u8(6);
                w.u32(*req);
                w.u32(*chan);
                w.opt(command.as_ref(), |w, s| w.str(s));
                w.opt(pty.as_ref(), w_pty);
                w.bool(*agent);
                w.opt(x11.as_ref(), |w, x| {
                    w.bytes(&x.cookie);
                    w.u32(x.screen);
                });
            }
            M::OpenTunnel {
                req,
                chan,
                host,
                port,
                originator,
                originator_port,
            } => {
                w.u8(7);
                w.u32(*req);
                w.u32(*chan);
                w.str(host);
                w.u16(*port);
                w.str(originator);
                w.u16(*originator_port);
            }
            M::RemoteForward {
                req,
                fwd,
                address,
                port,
                socks,
            } => {
                w.u8(8);
                w.u32(*req);
                w.u32(*fwd);
                w.str(address);
                w.u16(*port);
                w.bool(*socks);
            }
            M::CancelRemoteForward { req, fwd } => {
                w.u8(9);
                w.u32(*req);
                w.u32(*fwd);
            }
            M::OpenSftp { req, sftp } => {
                w.u8(10);
                w.u32(*req);
                w.u32(*sftp);
            }
            M::Sftp { req, sftp, op } => {
                w.u8(11);
                w.u32(*req);
                w.u32(*sftp);
                w_op(w, op);
            }
            M::Disconnect { req } => {
                w.u8(13);
                w.u32(*req);
            }
            M::Resize { chan, pty } => {
                w.u8(14);
                w.u32(*chan);
                w_pty(w, pty);
            }
            M::Ready { sandbox } => {
                w.u8(40);
                match sandbox {
                    Sandbox::On { detail } => {
                        w.u8(0);
                        w.str(detail);
                    }
                    Sandbox::Failed { reason } => {
                        w.u8(1);
                        w.str(reason);
                    }
                    Sandbox::Off => w.u8(2),
                    Sandbox::Unsupported => w.u8(3),
                }
            }
            M::OpenTransport {
                req,
                chan,
                host,
                port,
            } => {
                w.u8(41);
                w.u32(*req);
                w.u32(*chan);
                w.str(host);
                w.u16(*port);
            }
            M::HostKeyUnknown {
                req,
                host,
                port,
                algorithm,
                fingerprint,
                key,
                dns,
            } => {
                w.u8(42);
                w.u32(*req);
                w.str(host);
                w.u16(*port);
                w.str(algorithm);
                w.str(fingerprint);
                w.str(key);
                match dns {
                    DnsVerdict::NotChecked => w.u8(0),
                    DnsVerdict::Match { validated } => {
                        w.u8(1);
                        w.bool(*validated);
                    }
                    DnsVerdict::Mismatch { validated } => {
                        w.u8(2);
                        w.bool(*validated);
                    }
                    DnsVerdict::NotListed => w.u8(3),
                    DnsVerdict::Failed(why) => {
                        w.u8(4);
                        w.str(why);
                    }
                }
            }
            M::SshfpLookup { req, host } => {
                w.u8(50);
                w.u32(*req);
                w.str(host);
            }
            M::HostKeysUpdate { added, removed } => {
                w.u8(51);
                w.list(added, |w, k| w.str(k));
                w.list(removed, |w, k| w.str(k));
            }
            M::KnownHostsWrite { data } => {
                w.u8(43);
                w.bytes(data);
            }
            M::KbdPrompt {
                req,
                name,
                instructions,
                prompts,
            } => {
                w.u8(44);
                w.u32(*req);
                w.str(name);
                w.str(instructions);
                w.list(prompts, |w, p| {
                    w.str(&p.prompt);
                    w.bool(p.echo);
                });
            }
            M::OpenAgent { chan } => {
                w.u8(45);
                w.u32(*chan);
            }
            M::AgentChannel { chan } => {
                w.u8(48);
                w.u32(*chan);
            }
            M::X11Channel { chan, originator } => {
                w.u8(49);
                w.u32(*chan);
                w.str(originator);
            }
            M::Incoming {
                chan,
                fwd,
                originator,
                originator_port,
                target,
            } => {
                w.u8(46);
                w.u32(*chan);
                w.u32(*fwd);
                w.str(originator);
                w.u16(*originator_port);
                w.opt(target.as_ref(), |w, (host, port)| {
                    w.str(host);
                    w.u16(*port);
                });
            }
            M::Ended { end } => {
                w.u8(47);
                w_end(w, end);
            }
            M::Reply { req, reply } => {
                w.u8(80);
                w.u32(*req);
                w_reply(w, reply);
            }
            M::Data { chan, data } => {
                w.u8(81);
                w.u32(*chan);
                w.bytes(data);
            }
            M::ExtData { chan, ext, data } => {
                w.u8(82);
                w.u32(*chan);
                w.u32(*ext);
                w.bytes(data);
            }
            M::Eof { chan } => {
                w.u8(83);
                w.u32(*chan);
            }
            M::Close { chan } => {
                w.u8(84);
                w.u32(*chan);
            }
            M::Window { chan, credit } => {
                w.u8(85);
                w.u32(*chan);
                w.u32(*credit);
            }
            M::ExitStatus { chan, status } => {
                w.u8(86);
                w.u32(*chan);
                w.u32(*status);
            }
        }
    }

    /// Decode a frame body (without the length prefix).
    ///
    /// # Errors
    /// Anything that is not exactly one well-formed message.
    #[allow(clippy::too_many_lines)]
    pub fn decode(body: &[u8]) -> Result<Message, DecodeError> {
        use Message as M;
        if body.len() > MAX_FRAME {
            return Err(DecodeError("message too large"));
        }
        let mut r = R(body);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(DecodeError(
                "other protocol version (mixed FeroShell versions?)",
            ));
        }
        let m = match r.u8()? {
            1 => M::Connect {
                req: r.u32()?,
                connect: Connect {
                    host: r.str()?,
                    port: r.u16()?,
                    user: r.str()?,
                    allow_rsa_sha2: r.bool()?,
                    legacy: r.bool()?,
                    keepalive_secs: r.u32()?,
                    keepalive_max: r.u32()?,
                    timeout_secs: r.u32()?,
                    known_hosts: r.bytes()?,
                    update_host_keys: r.bool()?,
                    verify_dns: match r.u8()? {
                        0 => VerifyDns::No,
                        1 => VerifyDns::Ask,
                        2 => VerifyDns::Yes,
                        _ => return Err(DecodeError("bad VerifyHostKeyDNS")),
                    },
                },
            },
            2 => M::AuthNone { req: r.u32()? },
            3 => M::AuthPassword {
                req: r.u32()?,
                password: r.secret()?,
            },
            4 => M::AuthKbd { req: r.u32()? },
            5 => M::AuthAgent { req: r.u32()? },
            6 => M::OpenShell {
                req: r.u32()?,
                chan: r.u32()?,
                command: r.opt(R::str)?,
                pty: r.opt(r_pty)?,
                agent: r.bool()?,
                x11: r.opt(|r| {
                    Ok(X11Auth {
                        cookie: r.bytes()?,
                        screen: r.u32()?,
                    })
                })?,
            },
            7 => M::OpenTunnel {
                req: r.u32()?,
                chan: r.u32()?,
                host: r.str()?,
                port: r.u16()?,
                originator: r.str()?,
                originator_port: r.u16()?,
            },
            8 => M::RemoteForward {
                req: r.u32()?,
                fwd: r.u32()?,
                address: r.str()?,
                port: r.u16()?,
                socks: r.bool()?,
            },
            9 => M::CancelRemoteForward {
                req: r.u32()?,
                fwd: r.u32()?,
            },
            10 => M::OpenSftp {
                req: r.u32()?,
                sftp: r.u32()?,
            },
            11 => M::Sftp {
                req: r.u32()?,
                sftp: r.u32()?,
                op: r_op(&mut r)?,
            },
            13 => M::Disconnect { req: r.u32()? },
            14 => M::Resize {
                chan: r.u32()?,
                pty: r_pty(&mut r)?,
            },
            40 => M::Ready {
                sandbox: match r.u8()? {
                    0 => Sandbox::On { detail: r.str()? },
                    1 => Sandbox::Failed { reason: r.str()? },
                    2 => Sandbox::Off,
                    3 => Sandbox::Unsupported,
                    _ => return Err(DecodeError("bad sandbox state")),
                },
            },
            41 => M::OpenTransport {
                req: r.u32()?,
                chan: r.u32()?,
                host: r.str()?,
                port: r.u16()?,
            },
            42 => M::HostKeyUnknown {
                req: r.u32()?,
                host: r.str()?,
                port: r.u16()?,
                algorithm: r.str()?,
                fingerprint: r.str()?,
                key: r.str()?,
                dns: match r.u8()? {
                    0 => DnsVerdict::NotChecked,
                    1 => DnsVerdict::Match {
                        validated: r.bool()?,
                    },
                    2 => DnsVerdict::Mismatch {
                        validated: r.bool()?,
                    },
                    3 => DnsVerdict::NotListed,
                    4 => DnsVerdict::Failed(r.str()?),
                    _ => return Err(DecodeError("bad DNS verdict")),
                },
            },
            50 => M::SshfpLookup {
                req: r.u32()?,
                host: r.str()?,
            },
            51 => M::HostKeysUpdate {
                added: r.list(R::str)?,
                removed: r.list(R::str)?,
            },
            43 => M::KnownHostsWrite { data: r.bytes()? },
            44 => M::KbdPrompt {
                req: r.u32()?,
                name: r.str()?,
                instructions: r.str()?,
                prompts: r.list(|r| {
                    Ok(KbdPrompt {
                        prompt: r.str()?,
                        echo: r.bool()?,
                    })
                })?,
            },
            45 => M::OpenAgent { chan: r.u32()? },
            48 => M::AgentChannel { chan: r.u32()? },
            49 => M::X11Channel {
                chan: r.u32()?,
                originator: r.str()?,
            },
            46 => M::Incoming {
                chan: r.u32()?,
                fwd: r.u32()?,
                originator: r.str()?,
                originator_port: r.u16()?,
                target: r.opt(|r| Ok((r.str()?, r.u16()?)))?,
            },
            47 => M::Ended {
                end: r_end(&mut r)?,
            },
            80 => M::Reply {
                req: r.u32()?,
                reply: r_reply(&mut r)?,
            },
            81 => M::Data {
                chan: r.u32()?,
                data: r.bytes_capped(MAX_DATA)?,
            },
            82 => M::ExtData {
                chan: r.u32()?,
                ext: r.u32()?,
                data: r.bytes_capped(MAX_DATA)?,
            },
            83 => M::Eof { chan: r.u32()? },
            84 => M::Close { chan: r.u32()? },
            85 => M::Window {
                chan: r.u32()?,
                credit: r.u32()?,
            },
            86 => M::ExitStatus {
                chan: r.u32()?,
                status: r.u32()?,
            },
            _ => return Err(DecodeError("unknown message")),
        };
        if !r.0.is_empty() {
            return Err(DecodeError("extra bytes after the message"));
        }
        Ok(m)
    }
}

/// Split complete frames off the front of `buf`: each call returns the next
/// body, if a whole frame is there.
///
/// # Errors
/// A length over [`MAX_FRAME`].
pub fn next_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, DecodeError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let n = usize::try_from(n).map_err(|_| DecodeError("message too large"))?;
    if n > MAX_FRAME {
        return Err(DecodeError("message too large"));
    }
    if buf.len() < 4 + n {
        return Ok(None);
    }
    let body = buf[4..4 + n].to_vec();
    buf.drain(..4 + n);
    Ok(Some(body))
}

#[cfg(test)]
mod tests;
