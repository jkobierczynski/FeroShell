// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! One SSH shell session, run on a background tokio runtime.
//!
//! The UI thread talks to it through a [`SessionHandle`]: it reads the
//! shared [`Terminal`] under a mutex to draw, and sends input, resizes and
//! the host key answer through the handle. The session calls a `wake`
//! callback whenever the UI should redraw.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fero_core::hostkeys::{HostKeyPolicy, KnownHostsStore, UnknownHostKey};
use fero_core::ssh::{
    AlgorithmPolicy, ChannelEvent, ConnectOptions, PtyRequest, Session, decode_private_key,
};
use fero_core::term::{Terminal, TerminalEvent, TerminalSettings};
use fero_core::traits::BoxFuture;
use feroshell_platform::{FileStorage, SystemAgent, TcpConnector};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::config::{Auth, Config};

/// Connection state, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// TCP connect and key exchange.
    Connecting,
    /// Waiting for the user to accept or reject an unknown host key.
    HostKey(UnknownHostKey),
    /// Authenticating.
    Authenticating,
    /// Shell is running. Contains a one-line summary of the algorithms.
    Connected(String),
    /// The shell ended normally.
    Closed(String),
    /// Something went wrong.
    Failed(String),
}

enum Cmd {
    Input(Vec<u8>),
    Resize(u16, u16, u32, u32),
    Close,
}

type Wake = Arc<dyn Fn() + Send + Sync>;

struct Shared {
    status: Mutex<Status>,
    hostkey_reply: Mutex<Option<oneshot::Sender<bool>>>,
    title: Mutex<Option<String>>,
    bytes_in: AtomicU64,
    wake: Wake,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn set_status(&self, s: Status) {
        *lock(&self.status) = s;
        (self.wake)();
    }
}

/// Handle to a running session. Dropping it closes the connection.
pub struct SessionHandle {
    terminal: Arc<Mutex<Terminal>>,
    shared: Arc<Shared>,
    cmd: mpsc::UnboundedSender<Cmd>,
    size: Mutex<(u16, u16)>,
    // Keeps the runtime (and with it the session task) alive.
    _runtime: tokio::runtime::Runtime,
}

impl std::fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHandle").finish_non_exhaustive()
    }
}

impl SessionHandle {
    /// Start connecting. `wake` is called (from a background thread)
    /// whenever the UI should redraw.
    ///
    /// # Panics
    /// If the tokio runtime cannot be created.
    pub fn start(
        config: &Config,
        cols: u16,
        rows: u16,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let (cols, rows) = (cols.max(2), rows.max(1));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("feroshell-ssh")
            .enable_all()
            .build()
            .expect("tokio runtime");
        let terminal = Arc::new(Mutex::new(Terminal::new(
            cols,
            rows,
            TerminalSettings::default()
                .with_scrollback_lines(10_000)
                .with_title_change(true),
        )));
        let shared = Arc::new(Shared {
            status: Mutex::new(Status::Connecting),
            hostkey_reply: Mutex::new(None),
            title: Mutex::new(None),
            bytes_in: AtomicU64::new(0),
            wake: Arc::new(wake),
        });
        let (tx, rx) = mpsc::unbounded_channel();
        let task_term = terminal.clone();
        let task_shared = shared.clone();
        let cfg = config.clone();
        runtime.spawn(async move {
            let status = match run(&cfg, &task_term, &task_shared, rx, cols, rows).await {
                Ok(msg) => Status::Closed(msg),
                Err(e) => Status::Failed(e),
            };
            task_shared.set_status(status);
        });
        Self {
            terminal,
            shared,
            cmd: tx,
            size: Mutex::new((cols, rows)),
            _runtime: runtime,
        }
    }

    /// The terminal screen. Hold the lock only while drawing.
    pub fn terminal(&self) -> MutexGuard<'_, Terminal> {
        lock(&self.terminal)
    }

    /// Current connection state.
    #[must_use]
    pub fn status(&self) -> Status {
        lock(&self.shared.status).clone()
    }

    /// Window title set by the server (sanitised), if any.
    #[must_use]
    pub fn title(&self) -> Option<String> {
        lock(&self.shared.title).clone()
    }

    /// Bytes received from the server so far.
    #[must_use]
    pub fn bytes_received(&self) -> u64 {
        self.shared.bytes_in.load(Ordering::Relaxed)
    }

    /// Answer the host key question shown for [`Status::HostKey`].
    pub fn answer_host_key(&self, accept: bool) {
        if let Some(tx) = lock(&self.shared.hostkey_reply).take() {
            let _ = tx.send(accept);
        }
    }

    /// Send bytes to the shell (keyboard input, paste). Jumps back to the
    /// live screen, as terminals do when you type.
    pub fn send(&self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        self.terminal().scroll_to_bottom();
        let _ = self.cmd.send(Cmd::Input(bytes));
    }

    /// The grid size in cells.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        *lock(&self.size)
    }

    /// Resize the grid. Does nothing if the size did not change; otherwise
    /// resizes the local screen and sends a window-change to the server.
    pub fn resize(&self, cols: u16, rows: u16, pixel_width: u32, pixel_height: u32) {
        let (cols, rows) = (cols.max(2), rows.max(1));
        {
            let mut size = lock(&self.size);
            if *size == (cols, rows) {
                return;
            }
            *size = (cols, rows);
        }
        self.terminal().resize(cols, rows);
        let _ = self
            .cmd
            .send(Cmd::Resize(cols, rows, pixel_width, pixel_height));
        (self.shared.wake)();
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::Close);
    }
}

/// Asks the UI about unknown host keys.
struct UiPolicy {
    shared: Arc<Shared>,
    accept_new: bool,
}

impl HostKeyPolicy for UiPolicy {
    fn confirm_unknown<'a>(&'a self, key: &'a UnknownHostKey) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if self.accept_new {
                return true;
            }
            let (tx, rx) = oneshot::channel();
            *lock(&self.shared.hostkey_reply) = Some(tx);
            self.shared.set_status(Status::HostKey(key.clone()));
            let accepted = rx.await.unwrap_or(false);
            self.shared.set_status(Status::Connecting);
            accepted
        })
    }
}

async fn run(
    cfg: &Config,
    terminal: &Mutex<Terminal>,
    shared: &Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let options = ConnectOptions::new(&cfg.host, cfg.port, &cfg.user)
        .with_algorithms(AlgorithmPolicy::default().with_rsa_sha2(cfg.allow_rsa));
    let known_hosts = KnownHostsStore::new(Arc::new(FileStorage::new(&cfg.known_hosts)));
    let policy = Arc::new(UiPolicy {
        shared: shared.clone(),
        accept_new: cfg.accept_new,
    });
    let mut session = Session::connect(&options, &TcpConnector, known_hosts, policy)
        .await
        .map_err(|e| e.to_string())?;

    shared.set_status(Status::Authenticating);
    let auth = match &cfg.auth {
        Auth::Agent => session.authenticate_agent(&SystemAgent).await,
        Auth::Key(path) => {
            let text = Zeroizing::new(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
            );
            let key = decode_private_key(&text, None).map_err(|e| e.to_string())?;
            session.authenticate_key(Arc::new(key)).await
        }
    }
    .map_err(|e| e.to_string())?;
    if !auth.is_success() {
        return Err(format!("authentication failed: {auth:?}"));
    }

    // The size may have changed while connecting.
    let (cols, rows) = {
        let t = lock(terminal);
        (
            u16::try_from(t.cols()).unwrap_or(cols),
            u16::try_from(t.rows()).unwrap_or(rows),
        )
    };
    let pty = PtyRequest::new(u32::from(cols), u32::from(rows));
    let channel = session.open_shell(&pty).await.map_err(|e| e.to_string())?;
    let summary = session
        .negotiated()
        .map(|n| format!("{} · {} · {}", n.kex, n.host_key, n.cipher))
        .unwrap_or_default();
    shared.set_status(Status::Connected(summary));

    let (mut reader, writer) = channel.split();
    let mut exit = None;
    loop {
        tokio::select! {
            ev = reader.next_event() => match ev {
                Some(ChannelEvent::Data(d) | ChannelEvent::ExtendedData { data: d, .. }) => {
                    shared.bytes_in.fetch_add(d.len() as u64, Ordering::Relaxed);
                    let (responses, events) = {
                        let mut t = lock(terminal);
                        t.advance(&d);
                        (t.take_responses(), t.take_events())
                    };
                    for e in events {
                        match e {
                            TerminalEvent::Title(s) => *lock(&shared.title) = Some(s),
                            TerminalEvent::ResetTitle => *lock(&shared.title) = None,
                            _ => {}
                        }
                    }
                    if !responses.is_empty() {
                        writer.write(&responses).await.map_err(|e| e.to_string())?;
                    }
                    (shared.wake)();
                }
                Some(ChannelEvent::ExitStatus(s)) => exit = Some(s),
                Some(_) => {}
                None => break,
            },
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => writer.write(&b).await.map_err(|e| e.to_string())?,
                Some(Cmd::Resize(c, r, pw, ph)) => writer
                    .resize(u32::from(c), u32::from(r), pw, ph)
                    .await
                    .map_err(|e| e.to_string())?,
                Some(Cmd::Close) | None => {
                    let _ = writer.close().await;
                    break;
                }
            },
        }
    }
    let _ = session.disconnect().await;
    Ok(match exit {
        Some(s) => format!("shell exited with status {s}"),
        None => "connection closed".into(),
    })
}
