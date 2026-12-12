// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The SSH worker: one SSH connection, run with fero-core, in a process of
//! its own, driven over its standard input and output by the FeroShell
//! window (see `feroshell-ipc`).
//!
//! The worker holds no keys and needs no files or sockets of its own: the
//! window gives it the transport as a stream, serves the SSH agent it
//! signs with (and checks every signature), decides about host keys and
//! holds the local end of forwards and file transfers. What the worker
//! does is the part that parses what the server sends: the SSH protocol,
//! SFTP, forwarded channels. So it can be locked into an operating
//! system sandbox (see [`sandbox`]) that allows little more than reading
//! and writing its pipes.

#![forbid(unsafe_code)]

pub use feroshell_sandbox as sandbox;

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fero_core::hostkeys::{HostKeyPolicy, KnownHostsStore, UnknownHostKey};
use fero_core::sftp::Sftp;
use fero_core::ssh::{
    AlgorithmPolicy, ChannelEvent, ChannelWriter, ConnectOptions, KbdInteractivePrompter,
    KbdRequest, PtyRequest, Session, SessionEnd,
};
use fero_core::traits::{AgentConnector, BoxFuture, BoxedStream, Connector, Storage, StorageKey};
use feroshell_ipc::mux::{Inbound, Mux, MuxStream, StreamEvent};
use feroshell_ipc::{
    AuthMethod, AuthResult, DnsVerdict, Entry, EntryKind, ErrorInfo, IoKind, Message, Negotiated,
    Pty, Reply, Sandbox, SftpErrorKind, SftpOp, Side, VerifyDns,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{RwLock, mpsc, oneshot};
use zeroize::Zeroizing;

/// Run the worker on standard input and output until the window closes
/// the pipe. Returns the process exit code.
pub fn main() -> std::process::ExitCode {
    let mut no_sandbox = false;
    let mut check_sandbox = false;
    let mut targets = sandbox::Targets::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-sandbox" => no_sandbox = true,
            "--check-sandbox" => check_sandbox = true,
            "--probe-dir" => targets.dir = args.next().map(Into::into),
            "--probe-port" => targets.port = args.next().and_then(|p| p.parse().ok()),
            "--probe-udp" => targets.udp = args.next().and_then(|p| p.parse().ok()),
            a => {
                eprintln!("feroshell-worker: unknown option {a} (it is started by FeroShell)");
                return std::process::ExitCode::from(2);
            }
        }
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("feroshell-worker: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if check_sandbox {
        return sandbox::check(&rt, targets, "SSH worker");
    }
    // The runtime made its event loop; from here on the worker only uses
    // what it already has.
    let sandbox = sandbox::apply(no_sandbox);
    rt.block_on(async {
        let (mux, inbound) = Mux::start(Side::Worker, tokio::io::stdin(), tokio::io::stdout());
        serve(mux, inbound, sandbox).await;
    });
    std::process::ExitCode::SUCCESS
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Worker {
    /// The connection; written during authentication, read otherwise.
    session: RwLock<Option<Session>>,
    /// Shells and commands, for resizing.
    shells: Mutex<HashMap<u32, Arc<ChannelWriter>>>,
    sftp: Mutex<HashMap<u32, Arc<Sftp>>>,
    /// Remote forwards: stopping one cancels it on the server.
    forwards: Mutex<HashMap<u32, oneshot::Sender<()>>>,
    /// The server's agent channels are passed to the window (once asked).
    agent_forwarding: std::sync::atomic::AtomicBool,
    /// The server's X11 channels are passed to the window (once asked).
    x11_forwarding: std::sync::atomic::AtomicBool,
    /// After the login, look for `known_hosts` changes (`UpdateHostKeys`);
    /// cleared once looked.
    update_host_keys: std::sync::atomic::AtomicBool,
}

/// Serve the window until it goes. Public for tests that run a worker in
/// a task over an in-memory pipe.
pub async fn serve(mux: Mux, mut inbound: mpsc::UnboundedReceiver<Inbound>, sandbox: Sandbox) {
    let failed = matches!(sandbox, Sandbox::Failed { .. });
    let _ = mux.send(&Message::Ready { sandbox });
    if failed {
        // Unconfined: serve nothing, wait for the window to close the pipe.
        while inbound.recv().await.is_some() {}
        return;
    }
    let w = Arc::new(Worker::default());
    while let Some(ib) = inbound.recv().await {
        let w = w.clone();
        let mux = mux.clone();
        // Resizes keep their order; everything else runs on its own.
        if let Message::Resize { chan, pty } = ib.msg {
            let writer = lock(&w.shells).get(&chan).cloned();
            if let Some(writer) = writer {
                let _ = writer
                    .resize(pty.cols, pty.rows, pty.pixel_width, pty.pixel_height)
                    .await;
            }
            continue;
        }
        tokio::spawn(async move { handle(&w, &mux, ib).await });
    }
    // The window has gone: end the connection politely.
    if let Some(s) = w.session.read().await.as_ref() {
        let _ = s.disconnect().await;
    }
}

async fn handle(w: &Arc<Worker>, mux: &Mux, ib: Inbound) {
    let Inbound { msg, stream } = ib;
    match msg {
        Message::Connect { req, connect } => {
            let r = connect_session(w, mux, connect).await;
            let _ = mux.reply(req, r);
        }
        Message::AuthNone { req } => {
            let mut g = w.session.write().await;
            let r = match g.as_mut() {
                None => Err(not_connected()),
                Some(s) => s.auth_methods().await.wire(),
            };
            let ok = matches!(r, Ok(fero_core::ssh::AuthResult::Success));
            let _ = mux.reply(req, auth_reply(r));
            if ok {
                after_login(w, mux);
            }
        }
        Message::AuthPassword { req, password } => {
            let pw = Zeroizing::new(password.as_str().to_owned());
            let mut g = w.session.write().await;
            let r = match g.as_mut() {
                None => Err(not_connected()),
                Some(s) => s.authenticate_password(&pw).await.wire(),
            };
            let ok = matches!(r, Ok(fero_core::ssh::AuthResult::Success));
            let _ = mux.reply(req, auth_reply(r));
            if ok {
                after_login(w, mux);
            }
        }
        Message::AuthKbd { req } => {
            let prompter = IpcKbd(mux.clone());
            let mut g = w.session.write().await;
            let r = match g.as_mut() {
                None => Err(not_connected()),
                Some(s) => s.authenticate_keyboard_interactive(&prompter).await.wire(),
            };
            let ok = matches!(r, Ok(fero_core::ssh::AuthResult::Success));
            let _ = mux.reply(req, auth_reply(r));
            if ok {
                after_login(w, mux);
            }
        }
        Message::AuthAgent { req } => {
            let agent = IpcAgent(mux.clone());
            let mut g = w.session.write().await;
            let r = match g.as_mut() {
                None => Err(not_connected()),
                Some(s) => s.authenticate_agent(&agent).await.wire(),
            };
            let ok = matches!(r, Ok(fero_core::ssh::AuthResult::Success));
            let _ = mux.reply(req, auth_reply(r));
            if ok {
                after_login(w, mux);
            }
        }
        Message::OpenShell {
            req,
            chan,
            command,
            pty,
            agent,
            x11,
        } => {
            if let Some(stream) = stream {
                if agent {
                    pass_agent_channels(w, mux).await;
                }
                if x11.is_some() {
                    pass_x11_channels(w, mux).await;
                }
                let options = fero_core::ssh::ChannelOptions::default()
                    .with_agent(agent)
                    .with_x11(
                        x11.map(|x| fero_core::ssh::X11Request::mit_cookie(&x.cookie, x.screen)),
                    );
                open_shell(w, mux, req, chan, command, pty, &options, stream).await;
            }
        }
        Message::OpenTunnel {
            req,
            host,
            port,
            originator,
            originator_port,
            ..
        } => {
            let Some(stream) = stream else { return };
            let g = w.session.read().await;
            let r = match g.as_ref() {
                None => Err(not_connected()),
                Some(s) => s
                    .open_tunnel_from(&host, port, &originator, originator_port)
                    .await
                    .wire(),
            };
            drop(g);
            match r {
                Ok(mut tunnel) => {
                    let _ = mux.reply(req, Reply::Done);
                    let mut io = stream.into_io();
                    let _ = fero_core::forward::pump(&mut io, &mut tunnel).await;
                }
                Err(e) => {
                    let _ = mux.reply(req, Reply::Error(e));
                }
            }
        }
        Message::RemoteForward {
            req,
            fwd,
            address,
            port,
            socks,
        } => remote_forward(w, mux, req, fwd, &address, port, socks).await,
        Message::CancelRemoteForward { req, fwd } => {
            if let Some(stop) = lock(&w.forwards).remove(&fwd) {
                let _ = stop.send(());
            }
            let _ = mux.reply(req, Reply::Done);
        }
        Message::OpenSftp { req, sftp } => {
            let g = w.session.read().await;
            let r = match g.as_ref() {
                None => Err(not_connected()),
                Some(s) => s.open_sftp().await.wire(),
            };
            drop(g);
            let reply = match r {
                Ok(s) => {
                    lock(&w.sftp).insert(sftp, Arc::new(s));
                    Reply::Done
                }
                Err(e) => Reply::Error(e),
            };
            let _ = mux.reply(req, reply);
        }
        Message::Sftp { req, sftp, op } => {
            let s = lock(&w.sftp).get(&sftp).cloned();
            let reply = match s {
                Some(s) => sftp_op(w, mux, req, sftp, &s, op, stream).await,
                None => Reply::Error(ErrorInfo::Other("no such file transfer session".into())),
            };
            let _ = mux.reply(req, reply);
        }
        Message::Disconnect { req } => {
            if let Some(s) = w.session.read().await.as_ref() {
                let _ = s.disconnect().await;
            }
            let _ = mux.reply(req, Reply::Done);
        }
        // Not for the worker (the mux refuses them) or handled in `serve`.
        _ => {}
    }
}

fn not_connected() -> ErrorInfo {
    ErrorInfo::Other("not connected".into())
}

/// fero-core results in wire form.
trait Wire<T> {
    fn wire(self) -> Result<T, ErrorInfo>;
}

impl<T> Wire<T> for fero_core::Result<T> {
    fn wire(self) -> Result<T, ErrorInfo> {
        self.map_err(|e| error_info(&e))
    }
}

fn auth_reply(r: Result<fero_core::ssh::AuthResult, ErrorInfo>) -> Reply {
    match r {
        Ok(fero_core::ssh::AuthResult::Success) => Reply::Auth(AuthResult::Success),
        Ok(fero_core::ssh::AuthResult::Failure {
            remaining_methods,
            partial_success,
        }) => Reply::Auth(AuthResult::Failure {
            remaining: remaining_methods.iter().filter_map(method).collect(),
            partial_success,
        }),
        Err(e) => Reply::Error(e),
    }
}

fn method(m: &fero_core::ssh::AuthMethod) -> Option<AuthMethod> {
    use fero_core::ssh::AuthMethod as A;
    Some(match m {
        A::None => AuthMethod::None,
        A::Password => AuthMethod::Password,
        A::PublicKey => AuthMethod::PublicKey,
        A::HostBased => AuthMethod::HostBased,
        A::KeyboardInteractive => AuthMethod::KeyboardInteractive,
        A::GssapiWithMic => AuthMethod::GssapiWithMic,
        _ => return None,
    })
}

/// fero-core's error in wire form.
#[must_use]
pub fn error_info(e: &fero_core::Error) -> ErrorInfo {
    use fero_core::Error as E;
    match e {
        E::Timeout { host, seconds } => ErrorInfo::Timeout {
            host: host.clone(),
            seconds: *seconds,
        },
        E::TunnelRefused {
            server,
            destination,
            reason,
        } => ErrorInfo::TunnelRefused {
            server: server.clone(),
            destination: destination.clone(),
            reason: reason.clone(),
        },
        E::ForwardRefused { server, listen } => ErrorInfo::ForwardRefused {
            server: server.clone(),
            listen: listen.clone(),
        },
        E::HostKeyChanged {
            host,
            presented,
            expected,
        } => ErrorInfo::HostKeyChanged {
            host: host.clone(),
            presented: presented.clone(),
            expected: expected.clone(),
        },
        E::HostKeyRevoked { host, fingerprint } => ErrorInfo::HostKeyRevoked {
            host: host.clone(),
            fingerprint: fingerprint.clone(),
        },
        E::HostKeyNotAccepted { host, fingerprint } => ErrorInfo::HostKeyNotAccepted {
            host: host.clone(),
            fingerprint: fingerprint.clone(),
        },
        E::AuthCancelled => ErrorInfo::AuthCancelled,
        E::Cancelled => ErrorInfo::Cancelled,
        E::Sftp { kind, message } => ErrorInfo::Sftp {
            kind: match kind {
                fero_core::SftpErrorKind::NotFound => SftpErrorKind::NotFound,
                fero_core::SftpErrorKind::PermissionDenied => SftpErrorKind::PermissionDenied,
                fero_core::SftpErrorKind::Unsupported => SftpErrorKind::Unsupported,
                fero_core::SftpErrorKind::ConnectionLost => SftpErrorKind::ConnectionLost,
                _ => SftpErrorKind::Failure,
            },
            message: message.clone(),
        },
        e if e.is_transient() => ErrorInfo::Transient {
            io_kind: io_kind(e.io_kind()),
            message: e.to_string(),
        },
        e => ErrorInfo::Other(e.to_string()),
    }
}

fn io_kind(k: Option<io::ErrorKind>) -> IoKind {
    use io::ErrorKind as K;
    match k {
        Some(K::ConnectionRefused) => IoKind::ConnectionRefused,
        Some(K::TimedOut) => IoKind::TimedOut,
        Some(K::HostUnreachable) => IoKind::HostUnreachable,
        Some(K::NetworkUnreachable | K::NetworkDown) => IoKind::NetworkUnreachable,
        Some(K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe) => IoKind::ConnectionReset,
        Some(K::UnexpectedEof) => IoKind::UnexpectedEof,
        _ => IoKind::Other,
    }
}

/// The window's answer to "open the transport", as fero-core expects it
/// from a connector.
fn io_error(e: &ErrorInfo) -> io::Error {
    use io::ErrorKind as K;
    match e {
        ErrorInfo::Transient { io_kind, message } => io::Error::new(
            match io_kind {
                IoKind::ConnectionRefused => K::ConnectionRefused,
                IoKind::TimedOut => K::TimedOut,
                IoKind::HostUnreachable => K::HostUnreachable,
                IoKind::NetworkUnreachable => K::NetworkUnreachable,
                IoKind::ConnectionReset => K::ConnectionReset,
                IoKind::UnexpectedEof => K::UnexpectedEof,
                IoKind::Other => K::Other,
            },
            message.clone(),
        ),
        ErrorInfo::Other(m) => io::Error::other(m.clone()),
        other => io::Error::other(format!("{other:?}")),
    }
}

// ------------------------------------------------------------- connecting

/// The transport, from the window.
struct IpcConnector(Mux);

impl Connector for IpcConnector {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let stream = self.0.open_stream();
            let chan = stream.id();
            let reply = self
                .0
                .request(|req| Message::OpenTransport {
                    req,
                    chan,
                    host: host.to_owned(),
                    port,
                })
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            match reply {
                Reply::Done => Ok(Box::new(stream.into_io()) as BoxedStream),
                Reply::Error(e) => Err(io_error(&e)),
                _ => Err(io::Error::other("unexpected answer")),
            }
        })
    }
}

/// The agent the window serves.
struct IpcAgent(Mux);

impl AgentConnector for IpcAgent {
    fn connect(&self) -> BoxFuture<'_, io::Result<BoxedStream>> {
        Box::pin(async move {
            let stream = self.0.open_stream();
            self.0
                .send(&Message::OpenAgent { chan: stream.id() })
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            Ok(Box::new(stream.into_io()) as BoxedStream)
        })
    }
}

/// `known_hosts` as the window sent it; additions go back to the window.
struct IpcKnownHosts {
    data: Mutex<Vec<u8>>,
    mux: Mux,
}

impl Storage for IpcKnownHosts {
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>> {
        match key {
            StorageKey::KnownHosts => Ok(Some(lock(&self.data).clone())),
            _ => Ok(None),
        }
    }

    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()> {
        if *key != StorageKey::KnownHosts {
            return Err(io::Error::other("the worker stores nothing else"));
        }
        *lock(&self.data) = data.to_vec();
        self.mux
            .send(&Message::KnownHostsWrite {
                data: data.to_vec(),
            })
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

/// Unknown host keys go to the window, which asks the user (with what
/// DNS says about them, when asked to look).
struct IpcHostKeys {
    mux: Mux,
    verify_dns: VerifyDns,
}

impl HostKeyPolicy for IpcHostKeys {
    fn confirm_unknown<'a>(&'a self, key: &'a UnknownHostKey) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let dns = if self.verify_dns == VerifyDns::No {
                DnsVerdict::NotChecked
            } else {
                sshfp_verdict(&self.mux, &key.host, &key.key).await
            };
            let r = self
                .mux
                .request(|req| Message::HostKeyUnknown {
                    req,
                    host: key.host.clone(),
                    port: key.port,
                    algorithm: key.algorithm.clone(),
                    fingerprint: key.fingerprint.clone(),
                    key: key.key.to_openssh().unwrap_or_default(),
                    dns,
                })
                .await;
            matches!(r, Ok(Reply::Accept(true)))
        })
    }
}

/// What the host's SSHFP records say about `key`. The window sends the
/// query; the answer, which comes from the network, is read here.
async fn sshfp_verdict(mux: &Mux, host: &str, key: &russh::keys::PublicKey) -> DnsVerdict {
    use fero_core::sshfp;
    let Some(name) = sshfp::wire_name(host) else {
        return DnsVerdict::Failed(format!("{host} is not a DNS name"));
    };
    let reply = mux
        .request(|req| Message::SshfpLookup {
            req,
            host: host.to_owned(),
        })
        .await;
    let (id, answer) = match reply {
        Ok(Reply::DnsAnswer { id, answer }) => (id, answer),
        Ok(Reply::Error(ErrorInfo::Other(why))) => return DnsVerdict::Failed(why),
        _ => return DnsVerdict::Failed("no answer".into()),
    };
    match sshfp::parse(&answer, id, &name) {
        Err(e) => DnsVerdict::Failed(e.to_string()),
        Ok(a) => match sshfp::check(key, &a.records) {
            sshfp::Verdict::Match => DnsVerdict::Match {
                validated: a.authenticated,
            },
            sshfp::Verdict::Mismatch => DnsVerdict::Mismatch {
                validated: a.authenticated,
            },
            sshfp::Verdict::NotListed => DnsVerdict::NotListed,
        },
    }
}

/// How long to wait after the login for the server's list of host keys
/// (OpenSSH's sshd sends it at once).
const HOST_KEYS_WAIT: Duration = Duration::from_secs(5);

/// After a successful login: propose `known_hosts` changes from the
/// server's list of its host keys, once, if the profile wants that.
fn after_login(w: &Arc<Worker>, mux: &Mux) {
    if !w
        .update_host_keys
        .swap(false, std::sync::atomic::Ordering::Relaxed)
    {
        return;
    }
    let (w, mux) = (w.clone(), mux.clone());
    tokio::spawn(async move {
        let update = match w.session.read().await.as_ref() {
            Some(s) => s.host_key_update(HOST_KEYS_WAIT).await,
            None => return,
        };
        if let Ok(Some(u)) = update {
            let line = |k: &russh::keys::PublicKey| k.to_openssh().unwrap_or_default();
            let _ = mux.send(&Message::HostKeysUpdate {
                added: u.added.iter().map(line).collect(),
                removed: u.removed.iter().map(line).collect(),
            });
        }
    });
}

/// Keyboard-interactive questions go to the window.
struct IpcKbd(Mux);

impl KbdInteractivePrompter for IpcKbd {
    fn respond<'a>(
        &'a self,
        request: &'a KbdRequest,
    ) -> BoxFuture<'a, Option<Vec<Zeroizing<String>>>> {
        Box::pin(async move {
            let r = self
                .0
                .request(|req| Message::KbdPrompt {
                    req,
                    name: request.name.clone(),
                    instructions: request.instructions.clone(),
                    prompts: request
                        .prompts
                        .iter()
                        .map(|p| feroshell_ipc::KbdPrompt {
                            prompt: p.prompt.clone(),
                            echo: p.echo,
                        })
                        .collect(),
                })
                .await;
            match r {
                Ok(Reply::Answers(Some(a))) => Some(
                    a.into_iter()
                        .map(|s| Zeroizing::new(s.as_str().to_owned()))
                        .collect(),
                ),
                _ => None,
            }
        })
    }
}

fn secs(n: u32) -> Option<Duration> {
    (n > 0).then(|| Duration::from_secs(u64::from(n)))
}

async fn connect_session(w: &Arc<Worker>, mux: &Mux, c: feroshell_ipc::Connect) -> Reply {
    if w.session.read().await.is_some() {
        return Reply::Error(ErrorInfo::Other("already connected".into()));
    }
    let mut options = ConnectOptions::new(c.host, c.port, c.user).with_algorithms(
        AlgorithmPolicy::default()
            .with_rsa_sha2(c.allow_rsa_sha2)
            .with_legacy(c.legacy),
    );
    options.keepalive_interval = secs(c.keepalive_secs);
    options.keepalive_max = usize::try_from(c.keepalive_max).unwrap_or(3);
    options.connect_timeout = secs(c.timeout_secs);
    let known = KnownHostsStore::new(Arc::new(IpcKnownHosts {
        data: Mutex::new(c.known_hosts),
        mux: mux.clone(),
    }));
    let policy = Arc::new(IpcHostKeys {
        mux: mux.clone(),
        verify_dns: c.verify_dns,
    });
    w.update_host_keys
        .store(c.update_host_keys, std::sync::atomic::Ordering::Relaxed);
    match Session::connect(&options, &IpcConnector(mux.clone()), known, policy).await {
        Ok(s) => {
            let n = s
                .negotiated()
                .map_or_else(Negotiated::default, |n| Negotiated {
                    kex: n.kex,
                    host_key: n.host_key,
                    cipher: n.cipher,
                    mac: n.mac,
                    host_cert: s
                        .host_certificate()
                        .map(|c| format!("CA {}, key ID {}", c.ca_fingerprint, c.key_id))
                        .unwrap_or_default(),
                    host_key_fingerprint: s
                        .host_key()
                        .map(|k| {
                            format!("{} {}", key_kind(&k), fero_core::hostkeys::fingerprint(&k))
                        })
                        .unwrap_or_default(),
                });
            *w.session.write().await = Some(s);
            tokio::spawn(watch_end(w.clone(), mux.clone()));
            Reply::Connected(n)
        }
        Err(e) => Reply::Error(error_info(&e)),
    }
}

/// Tell the window once the connection has ended.
async fn watch_end(w: Arc<Worker>, mux: Mux) {
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if mux.is_gone() {
            return;
        }
        let end = match w.session.try_read() {
            Ok(g) => g.as_ref().and_then(Session::end_reason),
            // Authenticating: look again later.
            Err(_) => None,
        };
        if let Some(end) = end {
            let end = match end {
                SessionEnd::ServerDisconnected { reason, message } => {
                    feroshell_ipc::SessionEnd::ServerDisconnected { reason, message }
                }
                SessionEnd::Lost(m) => feroshell_ipc::SessionEnd::Lost(m),
                _ => feroshell_ipc::SessionEnd::Lost("the connection ended".into()),
            };
            let _ = mux.send(&Message::Ended { end });
            return;
        }
    }
}

// ------------------------------------------------------------ channels

/// From now on, hand the server's agent channels to the window, which
/// decides what to answer: the worker reads nothing on them and has no
/// agent of its own.
async fn pass_agent_channels(w: &Arc<Worker>, mux: &Mux) {
    if w.agent_forwarding
        .swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        return;
    }
    let mut channels = match w.session.read().await.as_ref() {
        Some(s) => s.accept_agent_forwarding(),
        None => return,
    };
    let mux = mux.clone();
    tokio::spawn(async move {
        while let Some(mut agent) = channels.recv().await {
            let stream = mux.open_stream();
            if mux
                .send(&Message::AgentChannel { chan: stream.id() })
                .is_err()
            {
                break;
            }
            tokio::spawn(async move {
                let mut io = stream.into_io();
                let _ = fero_core::forward::pump(&mut io, &mut agent).await;
            });
        }
    });
}

/// From now on, hand the server's X11 channels to the window, unread: the
/// window checks the made-up cookie and puts the real one in its place.
async fn pass_x11_channels(w: &Arc<Worker>, mux: &Mux) {
    if w.x11_forwarding
        .swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        return;
    }
    let mut channels = match w.session.read().await.as_ref() {
        Some(s) => s.accept_x11(),
        None => return,
    };
    let mux = mux.clone();
    tokio::spawn(async move {
        while let Some(mut x) = channels.recv().await {
            let stream = mux.open_stream();
            let msg = Message::X11Channel {
                chan: stream.id(),
                originator: x.originator_address.clone(),
            };
            if mux.send(&msg).is_err() {
                break;
            }
            tokio::spawn(async move {
                let mut io = stream.into_io();
                let _ = fero_core::forward::pump(&mut io, &mut x.stream).await;
            });
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn open_shell(
    w: &Arc<Worker>,
    mux: &Mux,
    req: u32,
    chan: u32,
    command: Option<String>,
    pty: Option<Pty>,
    options: &fero_core::ssh::ChannelOptions,
    mut stream: MuxStream,
) {
    let pty = pty.map(|p| {
        let mut r = PtyRequest::new(p.cols, p.rows);
        r.pixel_width = p.pixel_width;
        r.pixel_height = p.pixel_height;
        r
    });
    let g = w.session.read().await;
    let r = match g.as_ref() {
        None => Err(not_connected()),
        Some(s) => {
            let pty = match (&command, pty) {
                (None, None) => Some(PtyRequest::new(80, 24)),
                (_, pty) => pty,
            };
            s.open_session(command.as_deref(), pty.as_ref(), options)
                .await
                .wire()
        }
    };
    drop(g);
    let channel = match r {
        Ok(c) => c,
        Err(e) => {
            let _ = mux.reply(req, Reply::Error(e));
            return;
        }
    };
    let (mut reader, writer) = channel.split();
    let writer = Arc::new(writer);
    lock(&w.shells).insert(chan, writer.clone());
    let _ = mux.reply(req, Reply::Done);
    let tx = stream.sender();
    let from_server = async {
        while let Some(ev) = reader.next_event().await {
            let ok = match ev {
                ChannelEvent::Data(d) => tx.data(&d).await.is_ok(),
                ChannelEvent::ExtendedData { data, ext } => tx.ext(ext, &data).await.is_ok(),
                ChannelEvent::Eof => {
                    tx.eof();
                    true
                }
                ChannelEvent::ExitStatus(s) => {
                    tx.exit(s);
                    true
                }
                _ => true,
            };
            if !ok {
                break;
            }
        }
    };
    let to_server = async {
        while let Some(ev) = stream.next().await {
            match ev {
                StreamEvent::Data(d) => {
                    if writer.write(&d).await.is_err() {
                        break;
                    }
                }
                StreamEvent::Eof => {
                    let _ = writer.eof().await;
                }
                _ => {}
            }
        }
        // The window closed the stream (or went away).
        let _ = writer.close().await;
    };
    tokio::select! {
        () = from_server => {}
        () = to_server => {}
    }
    // Closed on every way out (the window gone while output still came
    // too): russh does not close a channel that is dropped, and an open
    // one holds a session (sshd's MaxSessions) until the connection ends.
    // Closing one the server already closed sends nothing.
    let _ = writer.close().await;
    lock(&w.shells).remove(&chan);
    // Dropping the stream sends Close.
}

/// How long a client of a remote SOCKS forward may take to say where it
/// wants to go.
const SOCKS_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the window may take to reach a SOCKS client's target.
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// SOCKS clients of one remote forward still saying where they go; more
/// are closed at once.
const MAX_SOCKS_PENDING: usize = 64;

async fn remote_forward(
    w: &Arc<Worker>,
    mux: &Mux,
    req: u32,
    fwd: u32,
    address: &str,
    port: u16,
    socks: bool,
) {
    let g = w.session.read().await;
    let r = match g.as_ref() {
        None => Err(not_connected()),
        Some(s) => s.request_remote_forward(address, port).await.wire(),
    };
    drop(g);
    let mut remote = match r {
        Ok(r) => r,
        Err(e) => {
            let _ = mux.reply(req, Reply::Error(e));
            return;
        }
    };
    let (stop_tx, mut stop) = oneshot::channel();
    lock(&w.forwards).insert(fwd, stop_tx);
    let _ = mux.reply(req, Reply::Port(remote.port()));
    let pending = Arc::new(tokio::sync::Semaphore::new(MAX_SOCKS_PENDING));
    loop {
        tokio::select! {
            _ = &mut stop => {
                if let Some(s) = w.session.read().await.as_ref() {
                    let _ = s.cancel_remote_forward(remote).await;
                }
                return;
            }
            conn = remote.accept() => {
                let Some(mut conn) = conn else { break };
                if socks {
                    // Dropping a connection over the limit closes it.
                    if let Ok(permit) = pending.clone().try_acquire_owned() {
                        tokio::spawn(serve_socks(mux.clone(), fwd, conn, permit));
                    }
                    continue;
                }
                let stream = mux.open_stream();
                let msg = Message::Incoming {
                    chan: stream.id(),
                    fwd,
                    originator: conn.originator_address.clone(),
                    originator_port: conn.originator_port,
                    target: None,
                };
                if mux.send(&msg).is_err() {
                    break;
                }
                tokio::spawn(async move {
                    let mut io = stream.into_io();
                    let _ = fero_core::forward::pump(&mut io, &mut conn.stream).await;
                });
            }
        }
    }
    lock(&w.forwards).remove(&fwd);
}

/// One connection to a remote SOCKS forward. Its request is read here,
/// in the sandbox, since it comes from the server; the window gets only
/// the host and port, connects, and says with one byte whether it could.
async fn serve_socks(
    mux: Mux,
    fwd: u32,
    mut conn: fero_core::ssh::ForwardedConnection,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let request = tokio::time::timeout(
        SOCKS_TIMEOUT,
        fero_core::forward::socks_accept(&mut conn.stream),
    )
    .await;
    drop(permit);
    // Not SOCKS, not CONNECT, or too slow: refused where the protocol
    // has a refusal, and closed.
    let Ok(Ok(request)) = request else { return };
    let stream = mux.open_stream();
    let msg = Message::Incoming {
        chan: stream.id(),
        fwd,
        originator: conn.originator_address.clone(),
        originator_port: conn.originator_port,
        target: Some((request.host.clone(), request.port)),
    };
    if mux.send(&msg).is_err() {
        let _ = request.reply(&mut conn.stream, false).await;
        return;
    }
    let mut io = stream.into_io();
    let reached = matches!(
        tokio::time::timeout(SOCKS_CONNECT_TIMEOUT, io.read_u8()).await,
        Ok(Ok(1))
    );
    let _ = request.reply(&mut conn.stream, reached).await;
    if reached {
        let _ = fero_core::forward::pump(&mut io, &mut conn.stream).await;
    }
}

// ----------------------------------------------------------------- SFTP

fn entry(e: &fero_core::sftp::DirEntry) -> Entry {
    use fero_core::sftp::EntryKind as K;
    Entry {
        name: e.name.clone(),
        kind: match e.kind {
            K::File => EntryKind::File,
            K::Dir => EntryKind::Dir,
            K::Symlink => EntryKind::Symlink,
            _ => EntryKind::Other,
        },
        size: e.size,
        modified: e.modified,
        permissions: e.permissions,
    }
}

/// Bytes of names in one listing reply (well under a frame).
const LIST_PART: usize = 256 * 1024;

async fn sftp_op(
    w: &Arc<Worker>,
    mux: &Mux,
    req: u32,
    id: u32,
    s: &Sftp,
    op: SftpOp,
    stream: Option<MuxStream>,
) -> Reply {
    let r = match op {
        SftpOp::Canonicalize(p) => s.canonicalize(&p).await.wire().map(Reply::Path),
        SftpOp::Stat(p) => s.stat(&p).await.wire().map(|e| Reply::Entry(entry(&e))),
        SftpOp::Mkdir(p) => s.mkdir(&p).await.wire().map(|()| Reply::Done),
        SftpOp::RemoveFile(p) => s.remove_file(&p).await.wire().map(|()| Reply::Done),
        SftpOp::RemoveDir(p) => s.remove_dir(&p).await.wire().map(|()| Reply::Done),
        SftpOp::Rename { from, to } => s.rename(&from, &to).await.wire().map(|()| Reply::Done),
        SftpOp::SetPermissions { path, mode } => s
            .set_permissions(&path, mode)
            .await
            .wire()
            .map(|()| Reply::Done),
        SftpOp::Close => {
            lock(&w.sftp).remove(&id);
            s.close().await.wire().map(|()| Reply::Done)
        }
        SftpOp::List(p) => s.list(&p).await.wire().map(|all| {
            let mut part = Vec::new();
            let mut size = 0;
            for e in &all {
                if size > LIST_PART || part.len() == feroshell_ipc::MAX_LIST {
                    let entries = std::mem::take(&mut part);
                    let _ = mux.reply(
                        req,
                        Reply::Entries {
                            entries,
                            more: true,
                        },
                    );
                    size = 0;
                }
                size += e.name.len() + 64;
                part.push(entry(e));
            }
            Reply::Entries {
                entries: part,
                more: false,
            }
        }),
        SftpOp::Download { path, offset, .. } => match stream {
            None => Err(ErrorInfo::Other("no stream".into())),
            Some(stream) => {
                let mut io = stream.into_io();
                let r = s
                    .download(&path, offset, &mut io, &mut |_| true)
                    .await
                    .wire();
                let _ = io.shutdown().await;
                r.map(Reply::Count)
            }
        },
        SftpOp::Upload { path, offset, .. } => match stream {
            None => Err(ErrorInfo::Other("no stream".into())),
            Some(stream) => {
                let mut io = stream.into_io();
                s.upload(&mut io, &path, offset, &mut |_| true)
                    .await
                    .wire()
                    .map(Reply::Count)
            }
        },
    };
    r.unwrap_or_else(Reply::Error)
}

/// A host key's type as OpenSSH (and FeroSSH's connection log) shows it:
/// `ED25519`, `ECDSA`, `RSA`.
fn key_kind(key: &fero_core::ssh::PublicKey) -> &'static str {
    use russh::keys::ssh_key::public::KeyData;
    match key.key_data() {
        KeyData::Ed25519(_) => "ED25519",
        KeyData::SkEd25519(_) => "ED25519-SK",
        KeyData::Ecdsa(_) => "ECDSA",
        KeyData::SkEcdsaSha2NistP256(_) => "ECDSA-SK",
        KeyData::Rsa(_) => "RSA",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_keep_their_kind() {
        let e = fero_core::Error::Io(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert!(matches!(
            error_info(&e),
            ErrorInfo::Transient {
                io_kind: IoKind::ConnectionRefused,
                ..
            }
        ));
        assert_eq!(
            error_info(&fero_core::Error::AuthCancelled),
            ErrorInfo::AuthCancelled
        );
        let back = io_error(&ErrorInfo::Transient {
            io_kind: IoKind::TimedOut,
            message: "x".into(),
        });
        assert_eq!(back.kind(), io::ErrorKind::TimedOut);
    }
}
