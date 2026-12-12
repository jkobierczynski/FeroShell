// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! An SSH connection run by a worker process (`feroshell-worker`).
//!
//! [`Remote`] has the same shape as fero-core's `Session` (connect,
//! authenticate, shells, tunnels, remote forwards, SFTP), but the SSH
//! protocol runs in a child process, one per connection (one per hop of a
//! jump chain). This side:
//! - opens the transport: a TCP connection, or a tunnel through the
//!   previous hop's worker, only to the host and port of this connection;
//! - asks the user about unknown host keys and writes `known_hosts`
//!   itself, after checking the line the worker proposes;
//! - serves the SSH agent the worker logs in with, checking every
//!   signature ([`crate::agent`]);
//! - asks keyboard-interactive questions;
//! - holds the local ends of forwards and file transfers.
//!
//! Text from the worker is sanitised again here: a worker is only as
//! trustworthy as the server it talks to.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fero_core::hostkeys::{KnownHosts, KnownHostsStore, UnknownHostKey};
use fero_core::sanitize::{multi_line, single_line};
use fero_core::sftp::EntryKind;
use fero_core::ssh::{
    AuthMethod, AuthResult, ChannelEvent, ConnectOptions, KbdInteractivePrompter, KbdPrompt,
    KbdRequest, PrivateKey, PtyRequest, PublicKey, SessionEnd,
};
use fero_core::traits::BoxFuture;
use fero_core::traits::{AgentConnector, Connector, Storage, StorageKey};
use feroshell_ipc::mux::{Inbound, Mux, MuxStream, StreamEvent, StreamSender};
use feroshell_ipc::{
    DnsVerdict, ErrorInfo, IoKind, Message, Pty, Reply, Sandbox, Secret, SftpOp, Side, VerifyDns,
};
use feroshell_platform::{FileStorage, TcpConnector};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::agent::{self, KeySource};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Set by `--no-sandbox`: workers run unconfined.
static NO_SANDBOX: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether FeroShell runs with `--no-sandbox` (the desktop viewer is
/// started the same way as the worker).
pub fn sandbox_disabled() -> bool {
    NO_SANDBOX.load(std::sync::atomic::Ordering::Relaxed)
}

/// `--no-sandbox`: start workers without their sandbox from now on.
pub fn disable_sandbox() {
    NO_SANDBOX.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// How long a worker may take to start and confine itself.
const WORKER_START: std::time::Duration = std::time::Duration::from_secs(30);

/// `--check-sandbox`: start a worker as for a connection and run its own
/// check, its report going to our standard output. We prepare what it
/// tries to reach (a directory with a file, a listening port), so each
/// probe is refused by the sandbox and not because nothing is there. The
/// exit code is the worker's.
pub fn check_sandbox() -> std::process::ExitCode {
    #[cfg(windows)]
    {
        // The release build has no console of its own.
        let _ = feroshell_appcontainer::attach_parent_console();
    }
    let path = worker_path();
    let dir = std::env::temp_dir().join(format!("feroshell-sandbox-check-{}", std::process::id()));
    let prepared = std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(dir.join("probe.txt"), b"probe"))
        .and_then(|()| std::net::TcpListener::bind("127.0.0.1:0"))
        .and_then(|l| Ok((l, std::net::UdpSocket::bind("127.0.0.1:0")?)));
    let (listener, udp) = match prepared {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FeroShell: could not prepare the check: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(0)
        .to_string();
    let udp_port = udp.local_addr().map(|a| a.port()).unwrap_or(0).to_string();
    let dir_arg = dir.to_string_lossy().into_owned();
    let args = [
        "--check-sandbox",
        "--probe-dir",
        &dir_arg,
        "--probe-port",
        &port,
        "--probe-udp",
        &udp_port,
    ];
    let result = run_check(&path, &args);
    let _ = std::fs::remove_dir_all(&dir);
    drop(listener);
    let (code, text) = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("FeroShell: could not start {}: {e}", path.display());
            return std::process::ExitCode::FAILURE;
        }
    };
    // Did the worker's datagram reach us? It must not have.
    let _ = udp.set_read_timeout(Some(std::time::Duration::from_millis(300)));
    let mut buf = [0u8; 64];
    let arrived = udp.recv(&mut buf).is_ok();
    let (text, code) = with_udp_line(&text, code, arrived);
    print!("{text}");
    if code == 0 {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

/// The worker's report with the window's own line about the UDP probe,
/// before the verdict (which a delivered datagram turns into a failure).
fn with_udp_line(text: &str, code: i32, arrived: bool) -> (String, i32) {
    const PASSED: &str = "All checks passed.";
    const FAILED: &str = "Some checks FAILED.";
    let Some(at) = text.rfind(PASSED).or_else(|| text.rfind(FAILED)) else {
        // No verdict: the sandbox was not on; nothing to add.
        return (text.to_owned(), code);
    };
    let (word, mark) = if arrived {
        ("allowed", "WRONG")
    } else {
        ("blocked", "ok")
    };
    let line = format!("  {:<34} {word:<8} {mark}\n", "send UDP to another process");
    let mut verdict = text[at..].to_owned();
    let mut code = code;
    if arrived {
        verdict = verdict.replacen(PASSED, FAILED, 1);
        code = 1;
    }
    (format!("{}{line}{verdict}", &text[..at]), code)
}

#[cfg(not(windows))]
fn run_check(path: &Path, args: &[&str]) -> std::io::Result<(i32, String)> {
    let out = std::process::Command::new(path)
        .args(args)
        .stderr(std::process::Stdio::inherit())
        .output()?;
    Ok((
        out.status.code().unwrap_or(1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

/// `--remove-sandbox-profile`: on Windows, unregister the AppContainer.
#[cfg(windows)]
pub fn remove_sandbox_profile() -> std::process::ExitCode {
    let _ = feroshell_appcontainer::attach_parent_console();
    match feroshell_appcontainer::remove_profile() {
        Ok(()) => {
            println!("Removed the FeroShell SSH worker AppContainer.");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FeroShell: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// `--remove-sandbox-profile`: only Windows registers anything.
#[cfg(not(windows))]
pub fn remove_sandbox_profile() -> std::process::ExitCode {
    println!("Nothing to remove: only Windows registers a sandbox profile.");
    std::process::ExitCode::SUCCESS
}

/// On Windows the worker must be started in its AppContainer, its report
/// read from its pipe.
#[cfg(windows)]
fn run_check(path: &Path, args: &[&str]) -> std::io::Result<(i32, String)> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let mut c = feroshell_appcontainer::spawn(path, args).await?;
        drop(c.stdin);
        let mut text = Vec::new();
        tokio::time::timeout(WORKER_START, c.stdout.read_to_end(&mut text))
            .await
            .map_err(|_| std::io::Error::other("the check did not finish"))??;
        let code = tokio::time::timeout(WORKER_START, c.process.wait())
            .await
            .map_err(|_| std::io::Error::other("the check did not finish"))??;
        Ok((
            i32::try_from(code).unwrap_or(1),
            String::from_utf8_lossy(&text).into_owned(),
        ))
    })
}

/// A running worker process: plain, or (Windows) in its AppContainer and
/// job. Either way it is killed when this is dropped.
enum WorkerProcess {
    Plain(#[allow(dead_code)] Box<tokio::process::Child>),
    #[cfg(windows)]
    Contained(#[allow(dead_code)] feroshell_appcontainer::Process),
}

/// Start a worker, sandboxed unless `--no-sandbox`; its pipe.
async fn start_worker() -> Result<(Mux, mpsc::UnboundedReceiver<Inbound>, WorkerProcess)> {
    let no_sandbox = NO_SANDBOX.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(windows)]
    if !no_sandbox {
        let c = feroshell_appcontainer::spawn(&worker_path(), &[])
            .await
            .map_err(|e| Error::Worker(format!("could not start it: {e}")))?;
        let (mux, inbound) = Mux::start(Side::Window, c.stdout, c.stdin);
        return Ok((mux, inbound, WorkerProcess::Contained(c.process)));
    }
    let mut cmd = tokio::process::Command::new(worker_path());
    if no_sandbox {
        cmd.arg("--no-sandbox");
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // No console window for the worker.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Worker(format!("could not start {}: {e}", worker_path().display())))?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(Error::Worker("no pipe to the worker".into()));
    };
    let (mux, inbound) = Mux::start(Side::Window, stdout, stdin);
    Ok((mux, inbound, WorkerProcess::Plain(Box::new(child))))
}

/// Where the worker binary is: next to this program, or
/// `FEROSHELL_WORKER`.
#[must_use]
pub fn worker_path() -> PathBuf {
    if let Some(p) = std::env::var_os("FEROSHELL_WORKER") {
        return PathBuf::from(p);
    }
    let name = format!("feroshell-worker{}", std::env::consts::EXE_SUFFIX);
    // Unit tests run from a folder below target/<profile> (deps, or
    // build/<package>/<hash>/out); the worker is in target/<profile>.
    #[cfg(test)]
    if let Some(p) = std::env::current_exe().ok().and_then(|exe| {
        exe.ancestors()
            .skip(2)
            .take(4)
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
    }) {
        return p;
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(&name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

// ------------------------------------------------------------------ errors

/// A failed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The worker process failed or broke the protocol.
    Worker(String),
    /// What the worker (fero-core) reported.
    Remote(ErrorInfo),
}

impl Error {
    /// The network went away (worth reconnecting).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Error::Remote(
                ErrorInfo::Transient { .. }
                    | ErrorInfo::Timeout { .. }
                    | ErrorInfo::TunnelRefused { .. }
            )
        )
    }

    /// The I/O error kind behind a network failure.
    #[must_use]
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        use std::io::ErrorKind as K;
        match self {
            Error::Remote(ErrorInfo::Transient { io_kind, .. }) => Some(match io_kind {
                IoKind::ConnectionRefused => K::ConnectionRefused,
                IoKind::TimedOut => K::TimedOut,
                IoKind::HostUnreachable => K::HostUnreachable,
                IoKind::NetworkUnreachable => K::NetworkUnreachable,
                IoKind::ConnectionReset => K::ConnectionReset,
                IoKind::UnexpectedEof => K::UnexpectedEof,
                IoKind::Other => K::Other,
            }),
            _ => None,
        }
    }

    fn unexpected() -> Self {
        Error::Worker("the SSH worker gave an unexpected answer".into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = single_line;
        match self {
            Error::Worker(m) => write!(f, "SSH worker: {}", s(m)),
            Error::Remote(e) => match e {
                ErrorInfo::Transient { message, .. } | ErrorInfo::Other(message) => {
                    f.write_str(&s(message))
                }
                ErrorInfo::Timeout { host, seconds } => {
                    write!(f, "{} did not answer within {seconds} seconds", s(host))
                }
                ErrorInfo::TunnelRefused {
                    server,
                    destination,
                    reason,
                } => write!(
                    f,
                    "{} could not open a connection to {}: {}",
                    s(server),
                    s(destination),
                    s(reason)
                ),
                ErrorInfo::ForwardRefused { server, listen } => write!(
                    f,
                    "{} refused to listen on {} (remote forwarding may be disabled, or the port is in use)",
                    s(server),
                    s(listen)
                ),
                ErrorInfo::HostKeyChanged {
                    host,
                    presented,
                    expected,
                } => write!(
                    f,
                    "HOST KEY FOR {} HAS CHANGED. Presented {}, expected one of: {}. \
                     This could be a man-in-the-middle attack. The connection was blocked.",
                    s(host),
                    s(presented),
                    s(&expected.join(", "))
                ),
                ErrorInfo::HostKeyRevoked { host, fingerprint } => {
                    write!(f, "host key {} for {} is revoked", s(fingerprint), s(host))
                }
                ErrorInfo::HostKeyNotAccepted { host, fingerprint } => write!(
                    f,
                    "unknown host key for {} ({}) was not accepted",
                    s(host),
                    s(fingerprint)
                ),
                ErrorInfo::AuthCancelled => f.write_str("authentication cancelled"),
                ErrorInfo::Cancelled => f.write_str("cancelled"),
                ErrorInfo::Sftp { message, .. } => write!(f, "SFTP: {}", s(message)),
            },
        }
    }
}

impl std::error::Error for Error {}

/// The result of a request.
pub type Result<T, E = Error> = std::result::Result<T, E>;

fn gone(e: &feroshell_ipc::mux::Gone) -> Error {
    Error::Worker(e.to_string())
}

fn remote_err(reply: Reply) -> Error {
    match reply {
        Reply::Error(e) => Error::Remote(e),
        _ => Error::unexpected(),
    }
}

fn done(r: std::result::Result<Reply, feroshell_ipc::mux::Gone>) -> Result<()> {
    match r.map_err(|e| gone(&e))? {
        Reply::Done => Ok(()),
        other => Err(remote_err(other)),
    }
}

// --------------------------------------------------------------- transport

/// What the worker's transport is.
#[derive(Clone)]
pub enum Transport {
    /// A TCP connection from this process.
    Tcp,
    /// A tunnel through the previous hop.
    Via(Arc<Remote>),
    /// A connection already made (through a proxy or a `ProxyCommand`),
    /// with any server bytes
    /// that came with the proxy's reply; taken once.
    Ready(ReadyStream),
}

/// A connection made through a proxy or a `ProxyCommand`, and the server
/// bytes that came with a proxy's reply, handed to the worker once.
pub type ReadyStream = Arc<Mutex<Option<(Box<dyn AsyncStream>, Vec<u8>)>>>;

// ------------------------------------------------------------- host keys

/// Decides about unknown host keys, told what DNS says about them.
pub trait HostKeyAsker: Send + Sync {
    /// Show the key (and the DNS verdict) and ask; `true` trusts it.
    fn confirm_unknown<'a>(
        &'a self,
        key: &'a UnknownHostKey,
        dns: &'a DnsVerdict,
    ) -> BoxFuture<'a, bool>;
}

/// The host key checks a profile asks for beyond `known_hosts`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostKeyChecks {
    /// Apply the server's list of its host keys (`UpdateHostKeys`).
    pub update_host_keys: bool,
    /// Look unknown keys up in DNS (`VerifyHostKeyDNS`).
    pub verify_dns: VerifyDns,
}

/// Most keys one update may add or remove (fero-core proposes at most 16).
const MAX_UPDATE: usize = 16;

/// The update the worker proposes, checked: keys that parse, at most
/// [`MAX_UPDATE`] each way, none both added and removed.
fn check_update(added: &[String], removed: &[String]) -> Option<(Vec<PublicKey>, Vec<PublicKey>)> {
    if added.len() > MAX_UPDATE || removed.len() > MAX_UPDATE {
        return None;
    }
    let parse = |v: &[String]| -> Option<Vec<PublicKey>> {
        v.iter().map(|k| PublicKey::from_openssh(k).ok()).collect()
    };
    let (a, r) = (parse(added)?, parse(removed)?);
    if a.iter()
        .any(|k| r.iter().any(|x| x.key_data() == k.key_data()))
    {
        return None;
    }
    Some((a, r))
}

// ------------------------------------------------------------------ state

/// The notes of a connection, taken apart from it ([`Remote::note_drain`]).
pub struct NoteDrain(Arc<State>);

impl NoteDrain {
    /// What happened since the last time, oldest first.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.0.notes))
    }
}

struct State {
    host: String,
    port: u16,
    known_hosts: PathBuf,
    /// The `known_hosts` lines given to the worker.
    served: Vec<u8>,
    host_keys: Arc<dyn HostKeyAsker>,
    checks: HostKeyChecks,
    transport: Mutex<Option<Transport>>,
    /// Fingerprints the user accepted, not yet written.
    approved: Mutex<Vec<String>>,
    /// While an agent login runs: what signs.
    agent: Mutex<Option<agent::Policy>>,
    /// Agent forwarding, once a terminal asked for it: what answers the
    /// server's agent channels. Without it they close at once.
    forwarding: Mutex<Option<Arc<crate::agent_fwd::Forwarding>>>,
    /// X11 forwarding, once a terminal asked for it.
    x11: Mutex<Option<Arc<crate::x11::X11Forwarding>>>,
    /// While keyboard-interactive runs: who answers.
    kbd: Mutex<Option<Arc<dyn KbdInteractivePrompter>>>,
    forwards: Mutex<HashMap<u32, mpsc::UnboundedSender<Forwarded>>>,
    ended: Mutex<Option<SessionEnd>>,
    notes: Mutex<Vec<String>>,
}

/// One SSH connection in a worker process.
pub struct Remote {
    mux: Mux,
    state: Arc<State>,
    user: String,
    allow_rsa_sha2: bool,
    negotiated: feroshell_ipc::Negotiated,
    /// How the worker is confined.
    sandbox: Sandbox,
    /// Killed when this is dropped.
    _child: WorkerProcess,
    /// The previous hop, kept open while this connection runs through it.
    via: Option<Arc<Remote>>,
    next_id: std::sync::atomic::AtomicU32,
}

impl fmt::Debug for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Remote")
            .field("host", &self.state.host)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// The lines of `known_hosts` that concern `host:port`, and every
/// `@revoked` line: all the worker needs to check a host key.
#[must_use]
pub fn known_hosts_for(data: &[u8], host: &str, port: u16) -> Vec<u8> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let keep = t.starts_with("@revoked")
            || (t.starts_with("@cert-authority")
                && KnownHosts::parse(t.as_bytes()).has_authority(host, port))
            || (!t.starts_with('#')
                && !t.is_empty()
                && !KnownHosts::parse(t.as_bytes())
                    .known_algorithms(host, port)
                    .is_empty());
        if keep {
            out.extend_from_slice(t.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

/// The line the worker wants to add to `known_hosts`, if it is one line
/// for `host:port` with a key whose fingerprint is in `approved` (which
/// loses that fingerprint).
fn check_new_line(
    served: &[u8],
    data: &[u8],
    host: &str,
    port: u16,
    approved: &mut Vec<String>,
) -> Option<String> {
    let mut base = served.to_vec();
    if !base.is_empty() && !base.ends_with(b"\n") {
        base.push(b'\n');
    }
    let added = data.strip_prefix(base.as_slice())?;
    let line = std::str::from_utf8(added).ok()?.strip_suffix('\n')?;
    if line.contains(['\n', '\r']) || line.len() > 16 * 1024 {
        return None;
    }
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();
    let [hosts, key_type, key] = fields.as_slice() else {
        return None;
    };
    if hosts.starts_with('@') || hosts.contains('*') || hosts.contains('?') || hosts.contains('!') {
        return None;
    }
    let public = PublicKey::from_openssh(&format!("{key_type} {key}")).ok()?;
    let fp = public
        .fingerprint(fero_core::ssh::HashAlg::Sha256)
        .to_string();
    let i = approved.iter().position(|a| *a == fp)?;
    if KnownHosts::parse(line.as_bytes())
        .known_algorithms(host, port)
        .is_empty()
    {
        return None;
    }
    approved.remove(i);
    Some(line.to_owned())
}

fn append_known_host(path: &Path, line: &str) -> std::io::Result<()> {
    let store = FileStorage::new(path);
    let mut data = store.read(&StorageKey::KnownHosts)?.unwrap_or_default();
    if !data.is_empty() && !data.ends_with(b"\n") {
        data.push(b'\n');
    }
    data.extend_from_slice(line.as_bytes());
    data.push(b'\n');
    store.write(&StorageKey::KnownHosts, &data)
}

fn transient(e: &std::io::Error) -> ErrorInfo {
    use std::io::ErrorKind as K;
    ErrorInfo::Transient {
        io_kind: match e.kind() {
            K::ConnectionRefused => IoKind::ConnectionRefused,
            K::TimedOut => IoKind::TimedOut,
            K::HostUnreachable => IoKind::HostUnreachable,
            K::NetworkUnreachable | K::NetworkDown => IoKind::NetworkUnreachable,
            K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe => IoKind::ConnectionReset,
            K::UnexpectedEof => IoKind::UnexpectedEof,
            _ => IoKind::Other,
        },
        message: e.to_string(),
    }
}

fn error_info(e: Error) -> ErrorInfo {
    match e {
        Error::Remote(i) => i,
        Error::Worker(m) => ErrorInfo::Other(m),
    }
}

/// Handle what the worker asks, until it goes.
async fn dispatch(mux: Mux, state: Arc<State>, mut inbound: mpsc::UnboundedReceiver<Inbound>) {
    while let Some(Inbound { msg, stream }) = inbound.recv().await {
        let mux = mux.clone();
        let st = state.clone();
        match msg {
            Message::OpenTransport {
                req, host, port, ..
            } => {
                let Some(stream) = stream else { continue };
                tokio::spawn(
                    async move { open_transport(&mux, &st, req, &host, port, stream).await },
                );
            }
            Message::HostKeyUnknown {
                req,
                host,
                port,
                algorithm,
                fingerprint,
                key,
                dns,
            } => {
                tokio::spawn(async move {
                    // The key must be the one whose fingerprint is shown.
                    let key = PublicKey::from_openssh(&key).ok().map(|k| {
                        let mut u = UnknownHostKey::new(&st.host, st.port, &k);
                        u.algorithm = single_line(&algorithm);
                        u
                    });
                    let accept = match key {
                        Some(k)
                            if host == st.host
                                && port == st.port
                                && k.fingerprint == fingerprint =>
                        {
                            let dns = match dns {
                                DnsVerdict::Failed(why) => DnsVerdict::Failed(single_line(&why)),
                                d if st.checks.verify_dns == VerifyDns::No => {
                                    let _ = d;
                                    DnsVerdict::NotChecked
                                }
                                d => d,
                            };
                            // VerifyHostKeyDNS yes: a match DNSSEC vouches
                            // for is enough, as in OpenSSH.
                            if st.checks.verify_dns == VerifyDns::Yes
                                && dns == (DnsVerdict::Match { validated: true })
                            {
                                lock(&st.notes).push(format!(
                                    "the host key {fingerprint} was trusted because DNS \
                                     (DNSSEC-validated SSHFP records) lists it"
                                ));
                                true
                            } else {
                                st.host_keys.confirm_unknown(&k, &dns).await
                            }
                        }
                        _ => false,
                    };
                    if accept {
                        lock(&st.approved).push(fingerprint);
                    }
                    let _ = mux.reply(req, Reply::Accept(accept));
                });
            }
            Message::SshfpLookup { req, host } => {
                tokio::spawn(async move {
                    let reply = if host != st.host || st.checks.verify_dns == VerifyDns::No {
                        Reply::Error(ErrorInfo::Other("not asked for".into()))
                    } else {
                        match crate::dns::sshfp(&host).await {
                            Ok((id, answer)) => Reply::DnsAnswer { id, answer },
                            Err(why) => Reply::Error(ErrorInfo::Other(why)),
                        }
                    };
                    let _ = mux.reply(req, reply);
                });
            }
            Message::HostKeysUpdate { added, removed } => {
                if !st.checks.update_host_keys {
                    continue;
                }
                let note = match check_update(&added, &removed) {
                    None => "the SSH worker proposed a known_hosts change that was refused".into(),
                    Some((a, r)) => {
                        let update = fero_core::ssh::HostKeyUpdate::new(
                            &st.host,
                            st.port,
                            a.clone(),
                            r.clone(),
                        );
                        let store =
                            KnownHostsStore::new(Arc::new(FileStorage::new(&st.known_hosts)));
                        match store.apply_update(&update) {
                            Err(e) => format!("could not update known_hosts: {e}"),
                            Ok(()) => {
                                let fps = |v: &[PublicKey]| {
                                    v.iter()
                                        .map(|k| {
                                            k.fingerprint(fero_core::ssh::HashAlg::Sha256)
                                                .to_string()
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                };
                                let mut parts = Vec::new();
                                if !a.is_empty() {
                                    parts.push(format!("added {}", fps(&a)));
                                }
                                if !r.is_empty() {
                                    parts.push(format!("removed {}", fps(&r)));
                                }
                                format!(
                                    "known_hosts updated from the server's own list of its host keys: {}",
                                    parts.join("; ")
                                )
                            }
                        }
                    }
                };
                lock(&st.notes).push(note);
            }
            Message::KnownHostsWrite { data } => {
                let line = {
                    let mut approved = lock(&st.approved);
                    check_new_line(&st.served, &data, &st.host, st.port, &mut approved)
                };
                match line {
                    Some(line) => {
                        if let Err(e) = append_known_host(&st.known_hosts, &line) {
                            lock(&st.notes).push(format!("could not save the host key: {e}"));
                        }
                    }
                    None => lock(&st.notes).push(
                        "the SSH worker proposed a known_hosts change that was refused".into(),
                    ),
                }
            }
            Message::KbdPrompt {
                req,
                name,
                instructions,
                prompts,
            } => {
                let who = lock(&st.kbd).clone();
                tokio::spawn(async move {
                    let answers = match who {
                        None => None,
                        Some(p) => {
                            let request = KbdRequest {
                                name: single_line(&name),
                                instructions: multi_line(&instructions),
                                prompts: prompts
                                    .iter()
                                    .map(|q| KbdPrompt {
                                        prompt: single_line(&q.prompt),
                                        echo: q.echo,
                                    })
                                    .collect(),
                            };
                            p.respond(&request)
                                .await
                                .map(|a| a.iter().map(|s| Secret::new(s)).collect::<Vec<_>>())
                        }
                    };
                    let _ = mux.reply(req, Reply::Answers(answers));
                });
            }
            Message::OpenAgent { .. } => {
                let policy = lock(&st.agent).clone();
                if let (Some(policy), Some(stream)) = (policy, stream) {
                    tokio::spawn(agent::serve(stream.into_io(), policy));
                }
                // Otherwise the stream closes at once: no agent now.
            }
            Message::AgentChannel { .. } => {
                let f = lock(&st.forwarding).clone();
                if let (Some(f), Some(stream)) = (f, stream) {
                    tokio::spawn(crate::agent_fwd::serve(stream.into_io(), f));
                }
            }
            Message::X11Channel { .. } => {
                let x = lock(&st.x11).clone();
                if let (Some(x), Some(stream)) = (x, stream) {
                    tokio::spawn(crate::x11::serve(stream.into_io(), x));
                }
            }
            Message::Incoming { fwd, target, .. } => {
                let tx = lock(&st.forwards).get(&fwd).cloned();
                // A SOCKS target the worker read from the server: checked
                // again here. A bad one drops the stream, which the worker
                // reads as a refusal.
                let target = match target {
                    None => Some(None),
                    Some((host, port)) if socks_target_ok(&host, port) => Some(Some((host, port))),
                    Some(_) => None,
                };
                if let (Some(tx), Some(stream), Some(target)) = (tx, stream, target) {
                    let _ = tx.send(Forwarded {
                        stream: stream.into_io(),
                        target,
                    });
                }
            }
            Message::Ended { end } => {
                let end = match end {
                    feroshell_ipc::SessionEnd::Lost(m) => SessionEnd::Lost(single_line(&m)),
                    feroshell_ipc::SessionEnd::ServerDisconnected { reason, message } => {
                        SessionEnd::ServerDisconnected {
                            reason: single_line(&reason),
                            message: single_line(&message),
                        }
                    }
                };
                lock(&st.ended).get_or_insert(end);
            }
            _ => {}
        }
    }
    lock(&state.ended).get_or_insert_with(|| SessionEnd::Lost("the SSH worker stopped".into()));
    lock(&state.forwards).clear();
}

async fn open_transport(mux: &Mux, st: &State, req: u32, host: &str, port: u16, stream: MuxStream) {
    // Only this connection's host, only once.
    let transport = if host == st.host && port == st.port {
        lock(&st.transport).take()
    } else {
        None
    };
    // Server bytes that came with a proxy's reply, for the worker first.
    let mut rest = Vec::new();
    let conn: std::result::Result<Box<dyn AsyncStream>, ErrorInfo> = match transport {
        None => Err(ErrorInfo::Other("transport refused".into())),
        Some(Transport::Tcp) => TcpConnector
            .connect(host, port)
            .await
            .map(|s| Box::new(s) as Box<dyn AsyncStream>)
            .map_err(|e| transient(&e)),
        Some(Transport::Via(via)) => via
            .open_tunnel_from(host, port, "127.0.0.1", 0)
            .await
            .map(|s| Box::new(s) as Box<dyn AsyncStream>)
            .map_err(error_info),
        Some(Transport::Ready(ready)) => match lock(&ready).take() {
            Some((s, early)) => {
                rest = early;
                Ok(s)
            }
            None => Err(ErrorInfo::Other("transport refused".into())),
        },
    };
    match conn {
        Ok(c) => {
            if mux.reply(req, Reply::Done).is_ok() {
                let mut io = stream.into_io();
                if !rest.is_empty() && io.write_all(&rest).await.is_err() {
                    return;
                }
                // One SSH connection: when either side ends, it is over.
                // Waiting for both would keep a ProxyCommand running whose
                // server already left (its input never closes otherwise).
                let (mut io_r, mut io_w) = tokio::io::split(io);
                let (mut c_r, mut c_w) = tokio::io::split(c);
                tokio::select! {
                    _ = tokio::io::copy(&mut io_r, &mut c_w) => {}
                    _ = tokio::io::copy(&mut c_r, &mut io_w) => {}
                }
            }
        }
        Err(e) => {
            let _ = mux.reply(req, Reply::Error(e));
        }
    }
}

/// A byte stream the worker's connection can run over.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

fn auth_result(r: Reply) -> Result<AuthResult> {
    match r {
        Reply::Auth(feroshell_ipc::AuthResult::Success) => Ok(AuthResult::Success),
        Reply::Auth(feroshell_ipc::AuthResult::Failure {
            remaining,
            partial_success,
        }) => Ok(AuthResult::Failure {
            remaining_methods: remaining
                .iter()
                .map(|m| match m {
                    feroshell_ipc::AuthMethod::None => AuthMethod::None,
                    feroshell_ipc::AuthMethod::Password => AuthMethod::Password,
                    feroshell_ipc::AuthMethod::PublicKey => AuthMethod::PublicKey,
                    feroshell_ipc::AuthMethod::HostBased => AuthMethod::HostBased,
                    feroshell_ipc::AuthMethod::KeyboardInteractive => {
                        AuthMethod::KeyboardInteractive
                    }
                    feroshell_ipc::AuthMethod::GssapiWithMic => AuthMethod::GssapiWithMic,
                })
                .collect(),
            partial_success,
        }),
        other => Err(remote_err(other)),
    }
}

fn pty(p: &PtyRequest) -> Pty {
    Pty {
        cols: p.cols,
        rows: p.rows,
        pixel_width: p.pixel_width,
        pixel_height: p.pixel_height,
    }
}

impl Remote {
    /// Start a worker and connect it: transport, key exchange, host key
    /// check (unknown keys go to `host_keys`).
    ///
    /// # Errors
    /// The worker could not start, or the connection failed.
    pub async fn connect(
        options: &ConnectOptions,
        transport: Transport,
        known_hosts: &Path,
        host_keys: Arc<dyn HostKeyAsker>,
        checks: HostKeyChecks,
    ) -> Result<Remote> {
        let (mux, mut inbound, child) = start_worker().await?;
        // Until the connection is made, any way out closes the pipe, so the
        // worker ends even if it outlives `child` (started through a
        // wrapper, say).
        let mut pipe = ClosePipe(Some(mux.clone()));
        // First the worker says it runs and how it is confined.
        let sandbox = match tokio::time::timeout(WORKER_START, inbound.recv()).await {
            Ok(Some(Inbound {
                msg: Message::Ready { sandbox },
                ..
            })) => sandbox,
            Ok(Some(_)) => return Err(Error::Worker("it did not start properly".into())),
            Ok(None) => return Err(Error::Worker("it stopped while starting".into())),
            Err(_) => return Err(Error::Worker("it did not start in time".into())),
        };
        if let Sandbox::Failed { reason } = &sandbox {
            return Err(Error::Worker(format!(
                "its sandbox could not be set up ({}). Start FeroShell with \
                 --no-sandbox to connect without it.",
                single_line(reason)
            )));
        }
        let via = match &transport {
            Transport::Via(v) => Some(v.clone()),
            Transport::Tcp | Transport::Ready(_) => None,
        };
        let all = std::fs::read(known_hosts).unwrap_or_default();
        let served = known_hosts_for(&all, &options.host, options.port);
        let state = Arc::new(State {
            host: options.host.clone(),
            port: options.port,
            known_hosts: known_hosts.to_owned(),
            served: served.clone(),
            host_keys,
            checks,
            transport: Mutex::new(Some(transport)),
            approved: Mutex::new(Vec::new()),
            agent: Mutex::new(None),
            forwarding: Mutex::new(None),
            x11: Mutex::new(None),
            kbd: Mutex::new(None),
            forwards: Mutex::new(HashMap::new()),
            ended: Mutex::new(None),
            notes: Mutex::new(Vec::new()),
        });
        tokio::spawn(dispatch(mux.clone(), state.clone(), inbound));
        let secs = |d: Option<std::time::Duration>| {
            d.map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX).max(1))
        };
        let connect = feroshell_ipc::Connect {
            host: options.host.clone(),
            port: options.port,
            user: options.user.clone(),
            allow_rsa_sha2: options.algorithms.allow_rsa_sha2,
            legacy: options.algorithms.legacy,
            keepalive_secs: secs(options.keepalive_interval),
            keepalive_max: u32::try_from(options.keepalive_max).unwrap_or(3),
            timeout_secs: secs(options.connect_timeout),
            known_hosts: served,
            update_host_keys: checks.update_host_keys,
            verify_dns: checks.verify_dns,
        };
        let reply = mux
            .request(|req| Message::Connect { req, connect })
            .await
            .map_err(|e| gone(&e))?;
        let negotiated = match reply {
            Reply::Connected(n) => feroshell_ipc::Negotiated {
                kex: single_line(&n.kex),
                host_key: single_line(&n.host_key),
                cipher: single_line(&n.cipher),
                mac: single_line(&n.mac),
                host_cert: single_line(&n.host_cert),
                host_key_fingerprint: single_line(&n.host_key_fingerprint),
            },
            other => return Err(remote_err(other)),
        };
        pipe.0 = None;
        Ok(Remote {
            mux,
            state,
            user: options.user.clone(),
            allow_rsa_sha2: options.algorithms.allow_rsa_sha2,
            negotiated,
            sandbox,
            _child: child,
            via,
            next_id: std::sync::atomic::AtomicU32::new(1),
        })
    }

    fn id(&self) -> u32 {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// How this connection's worker is confined.
    #[must_use]
    pub fn sandbox(&self) -> &Sandbox {
        &self.sandbox
    }

    /// The algorithms the key exchange picked.
    #[must_use]
    pub fn negotiated(&self) -> &feroshell_ipc::Negotiated {
        &self.negotiated
    }

    /// Why the connection ended, once it has.
    #[must_use]
    pub fn end_reason(&self) -> Option<SessionEnd> {
        let own = lock(&self.state.ended).clone();
        own.or_else(|| self.via.as_ref().and_then(|v| v.end_reason()))
    }

    /// Things to tell the user (a refused `known_hosts` change).
    #[must_use]
    /// Takes the notes later, apart from this connection object.
    pub fn note_drain(&self) -> NoteDrain {
        NoteDrain(self.state.clone())
    }

    pub fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.state.notes))
    }

    /// Which methods the server accepts.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn auth_methods(&self) -> Result<AuthResult> {
        let r = self
            .mux
            .request(|req| Message::AuthNone { req })
            .await
            .map_err(|e| gone(&e))?;
        auth_result(r)
    }

    /// Password authentication.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn authenticate_password(&self, password: &Zeroizing<String>) -> Result<AuthResult> {
        let password = Secret::new(password);
        let r = self
            .mux
            .request(|req| Message::AuthPassword { req, password })
            .await
            .map_err(|e| gone(&e))?;
        auth_result(r)
    }

    /// Keyboard-interactive authentication; `prompter` answers.
    ///
    /// # Errors
    /// The worker failed, or the user cancelled (`AuthCancelled`).
    pub async fn authenticate_keyboard_interactive(
        &self,
        prompter: Arc<dyn KbdInteractivePrompter>,
    ) -> Result<AuthResult> {
        *lock(&self.state.kbd) = Some(prompter);
        let r = self.mux.request(|req| Message::AuthKbd { req }).await;
        *lock(&self.state.kbd) = None;
        auth_result(r.map_err(|e| gone(&e))?)
    }

    async fn authenticate_with(
        &self,
        source: KeySource,
        security_key: Option<Arc<dyn agent::SecurityKeyUi>>,
    ) -> Result<AuthResult> {
        *lock(&self.state.agent) = Some(agent::Policy {
            source,
            user: self.user.clone(),
            allow_rsa_sha2: self.allow_rsa_sha2,
            security_key,
        });
        let r = self.mux.request(|req| Message::AuthAgent { req }).await;
        *lock(&self.state.agent) = None;
        auth_result(r.map_err(|e| gone(&e))?)
    }

    /// Public key authentication with a key this process holds; the
    /// worker never sees it.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn authenticate_key(&self, key: Arc<PrivateKey>) -> Result<AuthResult> {
        self.authenticate_with(KeySource::Key(key), None).await
    }

    /// Public key authentication with a FIDO security key (`sk-…`): `ui`
    /// asks for the touch and PIN. The security key signs in this
    /// process; the worker never talks to it.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn authenticate_security_key(
        &self,
        key: Arc<PrivateKey>,
        ui: Arc<dyn agent::SecurityKeyUi>,
    ) -> Result<AuthResult> {
        self.authenticate_with(KeySource::Key(key), Some(ui)).await
    }

    /// Public key authentication with the identities of `agent`.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn authenticate_agent(&self, agent: Arc<dyn AgentConnector>) -> Result<AuthResult> {
        self.authenticate_with(KeySource::System(agent), None).await
    }

    /// The agent forwarding of this connection, made by the first terminal
    /// that forwards it (with `make`); later ones share it.
    pub fn agent_forwarding(
        &self,
        make: impl FnOnce() -> crate::agent_fwd::Forwarding,
    ) -> Arc<crate::agent_fwd::Forwarding> {
        lock(&self.state.forwarding)
            .get_or_insert_with(|| Arc::new(make()))
            .clone()
    }

    /// The X11 forwarding of this connection, made by the first terminal
    /// that forwards X11 (with `make`); later ones share it (and its
    /// made-up cookie, as sshd keeps one display per connection).
    ///
    /// # Errors
    /// What `make` returns.
    pub fn x11_forwarding(
        &self,
        make: impl FnOnce() -> std::result::Result<crate::x11::X11Forwarding, crate::x11::X11Error>,
    ) -> std::result::Result<Arc<crate::x11::X11Forwarding>, crate::x11::X11Error> {
        let mut g = lock(&self.state.x11);
        if let Some(x) = g.as_ref() {
            return Ok(x.clone());
        }
        let x = Arc::new(make()?);
        *g = Some(x.clone());
        Ok(x)
    }

    /// A shell (or `command`) with a terminal, asking the server to forward
    /// the agent when `agent` is set, and X11 with `x11`. Set up
    /// [`Remote::agent_forwarding`] and [`Remote::x11_forwarding`] first:
    /// the server's channels are refused without them.
    ///
    /// # Errors
    /// The server refused, or the worker failed.
    pub async fn open_with_agent(
        &self,
        command: Option<&str>,
        p: &PtyRequest,
        agent: bool,
        x11: Option<&crate::x11::X11Forwarding>,
    ) -> Result<Channel> {
        let x11 = x11.map(|x| {
            let (cookie, screen) = x.request();
            feroshell_ipc::X11Auth { cookie, screen }
        });
        self.open_full(command.map(str::to_owned), Some(p), agent, x11)
            .await
    }

    /// A command, with a terminal if `p` is given.
    ///
    /// # Errors
    /// The server refused, or the worker failed.
    pub async fn open_exec(&self, command: &str, p: Option<&PtyRequest>) -> Result<Channel> {
        self.open(Some(command.to_owned()), p, false).await
    }

    async fn open(
        &self,
        command: Option<String>,
        p: Option<&PtyRequest>,
        agent: bool,
    ) -> Result<Channel> {
        self.open_full(command, p, agent, None).await
    }

    async fn open_full(
        &self,
        command: Option<String>,
        p: Option<&PtyRequest>,
        agent: bool,
        x11: Option<feroshell_ipc::X11Auth>,
    ) -> Result<Channel> {
        let stream = self.mux.open_stream();
        let chan = stream.id();
        let pty = p.map(pty);
        let r = self
            .mux
            .request(|req| Message::OpenShell {
                req,
                chan,
                command,
                pty,
                agent,
                x11,
            })
            .await
            .map_err(|e| gone(&e))?;
        match r {
            Reply::Done => Ok(Channel { stream }),
            other => Err(remote_err(other)),
        }
    }

    /// A TCP connection from the server to `host:port`.
    ///
    /// # Errors
    /// The server refused (`TunnelRefused`), or the worker failed.
    pub async fn open_tunnel_from(
        &self,
        host: &str,
        port: u16,
        originator: &str,
        originator_port: u16,
    ) -> Result<DuplexStream> {
        let stream = self.mux.open_stream();
        let chan = stream.id();
        let r = self
            .mux
            .request(|req| Message::OpenTunnel {
                req,
                chan,
                host: host.to_owned(),
                port,
                originator: originator.to_owned(),
                originator_port,
            })
            .await
            .map_err(|e| gone(&e))?;
        match r {
            Reply::Done => Ok(stream.into_io()),
            other => Err(remote_err(other)),
        }
    }

    /// Have the server listen on `address:port` (0: any port). With
    /// `socks`, as a SOCKS proxy: each connection comes with its target,
    /// and the caller writes one byte on it first, 1 if it reached the
    /// target and 0 if not.
    ///
    /// # Errors
    /// The server refused (`ForwardRefused`), or the worker failed.
    pub async fn request_remote_forward(
        &self,
        address: &str,
        port: u16,
        socks: bool,
    ) -> Result<RemoteForward> {
        let fwd = self.id();
        let (tx, rx) = mpsc::unbounded_channel();
        lock(&self.state.forwards).insert(fwd, tx);
        let r = self
            .mux
            .request(|req| Message::RemoteForward {
                req,
                fwd,
                address: address.to_owned(),
                port,
                socks,
            })
            .await;
        match r {
            Ok(Reply::Port(port)) => Ok(RemoteForward {
                fwd,
                port,
                incoming: rx,
            }),
            Ok(other) => {
                lock(&self.state.forwards).remove(&fwd);
                Err(remote_err(other))
            }
            Err(e) => {
                lock(&self.state.forwards).remove(&fwd);
                Err(gone(&e))
            }
        }
    }

    /// Stop a remote forward.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn cancel_remote_forward(&self, forward: RemoteForward) -> Result<()> {
        lock(&self.state.forwards).remove(&forward.fwd);
        let fwd = forward.fwd;
        done(
            self.mux
                .request(|req| Message::CancelRemoteForward { req, fwd })
                .await,
        )
    }

    /// Start SFTP on this connection.
    ///
    /// # Errors
    /// The server refused the subsystem, or the worker failed.
    pub async fn open_sftp(&self) -> Result<RemoteSftp> {
        let sftp = self.id();
        done(
            self.mux
                .request(|req| Message::OpenSftp { req, sftp })
                .await,
        )?;
        Ok(RemoteSftp {
            mux: self.mux.clone(),
            sftp,
        })
    }

    /// End the connection.
    ///
    /// # Errors
    /// The worker failed.
    pub async fn disconnect(&self) -> Result<()> {
        done(self.mux.request(|req| Message::Disconnect { req }).await)
    }
}

/// Closes the pipe to a worker when dropped, unless disarmed.
struct ClosePipe(Option<Mux>);

impl Drop for ClosePipe {
    fn drop(&mut self) {
        if let Some(mux) = &self.0 {
            mux.close();
        }
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        // The worker ends its SSH connection when the pipe closes; the
        // process is killed in any case when `_child` is dropped.
        self.mux.close();
    }
}

// --------------------------------------------------------------- channels

/// A shell or command.
#[derive(Debug)]
pub struct Channel {
    stream: MuxStream,
}

impl Channel {
    /// Reading and writing halves.
    #[must_use]
    pub fn split(self) -> (ChannelReader, ChannelWriter) {
        let sender = self.stream.sender();
        (
            ChannelReader {
                stream: self.stream,
            },
            ChannelWriter { sender },
        )
    }
}

/// What the server sends on a channel.
#[derive(Debug)]
pub struct ChannelReader {
    stream: MuxStream,
}

impl ChannelReader {
    /// The next event; `None` when the channel closed.
    pub async fn next_event(&mut self) -> Option<ChannelEvent> {
        Some(match self.stream.next().await? {
            StreamEvent::Data(d) => ChannelEvent::Data(d),
            StreamEvent::Ext(ext, data) => ChannelEvent::ExtendedData { data, ext },
            StreamEvent::Eof => ChannelEvent::Eof,
            StreamEvent::Exit(s) => ChannelEvent::ExitStatus(s),
        })
    }
}

/// Input for a channel.
#[derive(Debug, Clone)]
pub struct ChannelWriter {
    sender: StreamSender,
}

impl ChannelWriter {
    /// Send input.
    ///
    /// # Errors
    /// The channel or the worker went.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        self.sender
            .data(data)
            .await
            .map_err(|e| Error::Worker(e.to_string()))
    }

    /// Change the terminal size.
    ///
    /// # Errors
    /// Never (a resize is sent without waiting); kept for the same shape
    /// as fero-core.
    #[allow(clippy::unused_async)]
    pub async fn resize(&self, cols: u32, rows: u32, pw: u32, ph: u32) -> Result<()> {
        self.sender.resize(Pty {
            cols,
            rows,
            pixel_width: pw,
            pixel_height: ph,
        });
        Ok(())
    }

    /// No more input: the program reading it sees the end.
    pub fn eof(&self) {
        self.sender.eof();
    }

    /// Close the channel.
    ///
    /// # Errors
    /// Never; see [`ChannelWriter::resize`].
    #[allow(clippy::unused_async)]
    pub async fn close(&self) -> Result<()> {
        self.sender.close();
        Ok(())
    }
}

// --------------------------------------------------------- remote forwards

/// A connection to a remote forward.
#[derive(Debug)]
pub struct Forwarded {
    pub stream: DuplexStream,
    /// For a SOCKS forward, where its client wants to go.
    pub target: Option<(String, u16)>,
}

/// A host and port a SOCKS client on the server asked for: a name or an
/// address of at most 255 bytes without spaces or control characters, and
/// a port.
fn socks_target_ok(host: &str, port: u16) -> bool {
    port != 0
        && !host.is_empty()
        && host.len() <= 255
        && !host.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A port the server listens on for us.
#[derive(Debug)]
pub struct RemoteForward {
    fwd: u32,
    port: u16,
    incoming: mpsc::UnboundedReceiver<Forwarded>,
}

impl RemoteForward {
    /// The port the server listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The next connection; `None` once the connection ended.
    pub async fn accept(&mut self) -> Option<Forwarded> {
        self.incoming.recv().await
    }
}

// ------------------------------------------------------------------- SFTP

/// One file or directory on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The name exactly as the server sent it (only for building paths).
    pub name: String,
    /// The name, sanitised for display.
    pub display_name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    pub modified: Option<u64>,
    pub permissions: Option<u32>,
}

impl DirEntry {
    /// `true` for directories.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }
}

fn dir_entry(e: feroshell_ipc::Entry) -> DirEntry {
    DirEntry {
        display_name: single_line(&e.name),
        kind: match e.kind {
            feroshell_ipc::EntryKind::File => EntryKind::File,
            feroshell_ipc::EntryKind::Dir => EntryKind::Dir,
            feroshell_ipc::EntryKind::Symlink => EntryKind::Symlink,
            feroshell_ipc::EntryKind::Other => EntryKind::Other,
        },
        name: e.name,
        size: e.size,
        modified: e.modified,
        permissions: e.permissions,
    }
}

/// An SFTP session in the worker.
#[derive(Debug, Clone)]
pub struct RemoteSftp {
    mux: Mux,
    sftp: u32,
}

impl Drop for RemoteSftp {
    fn drop(&mut self) {
        // The worker closes the SFTP channel: otherwise it would hold one
        // of the connection's sessions (sshd's MaxSessions, 10 by default)
        // until the connection ends, and a shared connection runs out.
        // Request 0 is never one being waited for, so the reply is dropped.
        let _ = self.mux.send(&Message::Sftp {
            req: 0,
            sftp: self.sftp,
            op: SftpOp::Close,
        });
    }
}

impl RemoteSftp {
    async fn op(&self, op: SftpOp) -> Result<Reply> {
        let sftp = self.sftp;
        let r = self
            .mux
            .request(|req| Message::Sftp { req, sftp, op })
            .await
            .map_err(|e| gone(&e))?;
        match r {
            Reply::Error(e) => Err(Error::Remote(e)),
            r => Ok(r),
        }
    }

    async fn unit(&self, op: SftpOp) -> Result<()> {
        match self.op(op).await? {
            Reply::Done => Ok(()),
            _ => Err(Error::unexpected()),
        }
    }

    /// The absolute form of `path`.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        match self.op(SftpOp::Canonicalize(path.to_owned())).await? {
            Reply::Path(p) => Ok(p),
            _ => Err(Error::unexpected()),
        }
    }

    /// The entries of `dir`.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn list(&self, dir: &str) -> Result<Vec<DirEntry>> {
        let sftp = self.sftp;
        let mut req_id = 0;
        let mut rx = self
            .mux
            .request_many(|req| {
                req_id = req;
                Message::Sftp {
                    req,
                    sftp,
                    op: SftpOp::List(dir.to_owned()),
                }
            })
            .map_err(|e| gone(&e))?;
        let mut out = Vec::new();
        let result = loop {
            let Some(r) = rx.recv().await else {
                break Err(Error::Worker("the SSH worker stopped".into()));
            };
            match r {
                Reply::Entries { entries, more } => {
                    out.extend(entries.into_iter().map(dir_entry));
                    // A listing of millions of names is not plausible.
                    if out.len() > 1_000_000 {
                        break Err(Error::Worker("the directory listing is too long".into()));
                    }
                    if !more {
                        break Ok(());
                    }
                }
                other => break Err(remote_err(other)),
            }
        };
        self.mux.finish(req_id);
        result.map(|()| out)
    }

    /// One entry.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn stat(&self, path: &str) -> Result<DirEntry> {
        match self.op(SftpOp::Stat(path.to_owned())).await? {
            Reply::Entry(e) => Ok(dir_entry(e)),
            _ => Err(Error::unexpected()),
        }
    }

    /// Create a directory.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn mkdir(&self, path: &str) -> Result<()> {
        self.unit(SftpOp::Mkdir(path.to_owned())).await
    }

    /// Delete a file.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn remove_file(&self, path: &str) -> Result<()> {
        self.unit(SftpOp::RemoveFile(path.to_owned())).await
    }

    /// Delete an empty directory.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn remove_dir(&self, path: &str) -> Result<()> {
        self.unit(SftpOp::RemoveDir(path.to_owned())).await
    }

    /// Rename or move.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.unit(SftpOp::Rename {
            from: from.to_owned(),
            to: to.to_owned(),
        })
        .await
    }

    /// Set the permission bits of `path`.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn set_permissions(&self, path: &str, mode: u32) -> Result<()> {
        self.unit(SftpOp::SetPermissions {
            path: path.to_owned(),
            mode,
        })
        .await
    }

    /// Copy the remote file at `path`, from byte `offset`, to `local`.
    /// `progress` gets the bytes so far; `false` cancels.
    ///
    /// # Errors
    /// SFTP or local I/O errors, or `Cancelled`.
    pub async fn download<W>(
        &self,
        path: &str,
        offset: u64,
        local: &mut W,
        progress: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Result<u64>
    where
        W: AsyncWrite + Unpin + Send + ?Sized,
    {
        let mut stream = self.mux.open_stream();
        let chan = stream.id();
        let sftp = self.sftp;
        let mut req_id = 0;
        let mut rx = self
            .mux
            .request_many(|req| {
                req_id = req;
                Message::Sftp {
                    req,
                    sftp,
                    op: SftpOp::Download {
                        path: path.to_owned(),
                        offset,
                        chan,
                    },
                }
            })
            .map_err(|e| gone(&e))?;
        let mut copied = 0u64;
        let mut failed = None;
        while let Some(ev) = stream.next().await {
            match ev {
                StreamEvent::Data(d) => {
                    if let Err(e) = local.write_all(&d).await {
                        failed = Some(Error::Remote(ErrorInfo::Other(format!(
                            "could not write the local file: {e}"
                        ))));
                        break;
                    }
                    copied += d.len() as u64;
                    if !progress(copied) {
                        failed = Some(Error::Remote(ErrorInfo::Cancelled));
                        break;
                    }
                }
                StreamEvent::Eof => break,
                _ => {}
            }
        }
        // Closing the stream stops the worker if it is still sending.
        drop(stream);
        let reply = rx.recv().await;
        self.mux.finish(req_id);
        if let Some(e) = failed {
            return Err(e);
        }
        local
            .flush()
            .await
            .map_err(|e| Error::Remote(ErrorInfo::Other(e.to_string())))?;
        match reply {
            Some(Reply::Count(_)) => Ok(copied),
            Some(other) => Err(remote_err(other)),
            None => Err(Error::Worker("the SSH worker stopped".into())),
        }
    }

    /// Copy `local` to the remote file at `path`, writing from `offset`
    /// (0: create or truncate). `progress` as in [`RemoteSftp::download`].
    ///
    /// # Errors
    /// SFTP or local I/O errors, or `Cancelled`.
    pub async fn upload<R>(
        &self,
        local: &mut R,
        path: &str,
        offset: u64,
        progress: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send + ?Sized,
    {
        let stream = self.mux.open_stream();
        let chan = stream.id();
        let tx = stream.sender();
        let sftp = self.sftp;
        let mut req_id = 0;
        let mut rx = self
            .mux
            .request_many(|req| {
                req_id = req;
                Message::Sftp {
                    req,
                    sftp,
                    op: SftpOp::Upload {
                        path: path.to_owned(),
                        offset,
                        chan,
                    },
                }
            })
            .map_err(|e| gone(&e))?;
        let mut buf = vec![0u8; feroshell_ipc::MAX_DATA];
        let mut sent = 0u64;
        let mut failed = None;
        loop {
            let n = match local.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    failed = Some(Error::Remote(ErrorInfo::Other(format!(
                        "could not read the local file: {e}"
                    ))));
                    break;
                }
            };
            if n == 0 {
                tx.eof();
                break;
            }
            if let Err(e) = tx.data(&buf[..n]).await {
                failed = Some(Error::Worker(e.to_string()));
                break;
            }
            sent += n as u64;
            if !progress(sent) {
                failed = Some(Error::Remote(ErrorInfo::Cancelled));
                break;
            }
        }
        if failed.is_some() {
            // The worker sees the stream close and stops writing.
            drop(stream);
        }
        let reply = rx.recv().await;
        self.mux.finish(req_id);
        if let Some(e) = failed {
            return Err(e);
        }
        match reply {
            Some(Reply::Count(n)) if n == sent => Ok(sent),
            Some(Reply::Count(_)) => Err(Error::Remote(ErrorInfo::Other(
                "the server did not take the whole file".into(),
            ))),
            Some(other) => Err(remote_err(other)),
            None => Err(Error::Worker("the SSH worker stopped".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delivered_datagram_fails_the_check() {
        let report = "  start a program  blocked  ok\nAll checks passed.\n";
        let (text, code) = with_udp_line(report, 0, false);
        assert_eq!(code, 0);
        assert!(
            text.contains("send UDP to another process        blocked  ok\nAll checks passed.")
        );
        let (text, code) = with_udp_line(report, 0, true);
        assert_eq!(code, 1);
        assert!(
            text.contains("allowed  WRONG\nSome checks FAILED."),
            "{text}"
        );
        // No verdict (sandbox off or failed): left alone.
        assert_eq!(
            with_udp_line("  sandbox: FAILED: x\n", 1, true),
            ("  sandbox: FAILED: x\n".to_owned(), 1)
        );
    }

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIY7X8pBajSYlWnKp+YLHfZYUiROD3G8/34+3CMq0HC8";

    fn fp() -> String {
        PublicKey::from_openssh(KEY)
            .unwrap()
            .fingerprint(fero_core::ssh::HashAlg::Sha256)
            .to_string()
    }

    #[test]
    fn the_worker_sees_only_this_hosts_lines() {
        let file = format!(
            "# comment\nother.example {KEY}\nexample.org {KEY}\n[example.org]:2222 {KEY}\n@revoked * {KEY}\n"
        );
        let served =
            String::from_utf8(known_hosts_for(file.as_bytes(), "example.org", 22)).unwrap();
        assert_eq!(served, format!("example.org {KEY}\n@revoked * {KEY}\n"));
        let served =
            String::from_utf8(known_hosts_for(file.as_bytes(), "example.org", 2222)).unwrap();
        assert_eq!(
            served,
            format!("[example.org]:2222 {KEY}\n@revoked * {KEY}\n")
        );
    }

    #[test]
    fn only_the_accepted_key_is_written() {
        let served = b"example.org ssh-ed25519 AAAA\n".to_vec();
        let line = format!("example.org {KEY}");
        let data = [served.clone(), format!("{line}\n").into_bytes()].concat();
        // Not accepted: refused.
        let mut approved = vec![];
        assert_eq!(
            check_new_line(&served, &data, "example.org", 22, &mut approved),
            None
        );
        // Accepted: written once.
        let mut approved = vec![fp()];
        assert_eq!(
            check_new_line(&served, &data, "example.org", 22, &mut approved),
            Some(line.clone())
        );
        assert!(approved.is_empty());
        // Another host, a wildcard, two lines, a changed start: refused.
        let mut approved = vec![fp()];
        assert_eq!(
            check_new_line(&served, &data, "other.org", 22, &mut approved),
            None
        );
        let wild = [served.clone(), format!("* {KEY}\n").into_bytes()].concat();
        assert_eq!(
            check_new_line(&served, &wild, "example.org", 22, &mut approved),
            None
        );
        let two = [data.clone(), format!("{line}\n").into_bytes()].concat();
        assert_eq!(
            check_new_line(&served, &two, "example.org", 22, &mut approved),
            None
        );
        let rewritten = format!("{line}\n").into_bytes();
        assert_eq!(
            check_new_line(&served, &rewritten, "example.org", 22, &mut approved),
            None
        );
        assert_eq!(approved, vec![fp()]);
    }
}
