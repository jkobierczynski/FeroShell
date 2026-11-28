// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! One SSH shell session, run as a task on the app's tokio runtime.
//!
//! The UI thread talks to it through a [`SessionHandle`]: it reads the shared
//! [`Terminal`] under a mutex to draw, answers [`Prompt`]s (host key,
//! passphrase, password, keyboard-interactive), and sends input and resizes.
//! The task calls a `wake` callback whenever the UI should redraw.
//!
//! Authentication: the profile's method first; if the server still wants
//! more (or the method failed) and offers keyboard-interactive or password,
//! those are asked for next. Passwords are never stored. A key passphrase is
//! looked up in, and on request saved to, the [`Secrets`] store, keyed by the
//! key's fingerprint.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fero_core::config::{AuthPreference, Profile};
use fero_core::hostkeys::{HostKeyPolicy, KnownHostsStore, UnknownHostKey};
use fero_core::sftp::Sftp;
use fero_core::ssh::{
    AuthMethod, AuthResult, ChannelEvent, KbdInteractivePrompter, KbdRequest, PtyRequest, Session,
    decode_private_key, inspect_private_key,
};
use fero_core::term::{Terminal, TerminalEvent, TerminalSettings};
use fero_core::traits::{BoxFuture, SecretId, Secrets};
use feroshell_platform::{FileStorage, SystemAgent, TcpConnector};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

/// Everything a session needs to start.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// What to connect to.
    pub profile: Profile,
    /// `known_hosts` file.
    pub known_hosts: PathBuf,
    /// Terminal behaviour (scrollback, OSC 52, titles).
    pub terminal: TerminalSettings,
    /// Offer to remember key passphrases in the keychain.
    pub offer_keychain: bool,
}

/// Why a session ended badly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The server's host key differs from the recorded one. Blocked; there
    /// is deliberately no way to connect anyway.
    HostKeyChanged {
        /// `host` or `[host]:port`.
        host: String,
        /// Fingerprint presented now.
        presented: String,
        /// Fingerprints on record.
        expected: Vec<String>,
        /// The `known_hosts` file holding the old key.
        known_hosts: PathBuf,
    },
    /// The host key is marked `@revoked`.
    HostKeyRevoked {
        /// `host` or `[host]:port`.
        host: String,
        /// Fingerprint presented.
        fingerprint: String,
    },
    /// Anything else, as a message.
    Other(String),
}

impl Failure {
    /// One-line description.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Failure::HostKeyChanged { host, .. } => {
                format!("blocked: the host key of {host} has changed")
            }
            Failure::HostKeyRevoked { host, .. } => {
                format!("blocked: the host key of {host} is revoked")
            }
            Failure::Other(m) => m.clone(),
        }
    }
}

/// Connection state, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// TCP connect and key exchange.
    Connecting,
    /// Authenticating.
    Authenticating,
    /// Shell is running. Contains a one-line summary of the algorithms.
    Connected(String),
    /// The shell ended normally, or the tab closed it.
    Closed(String),
    /// Something went wrong.
    Failed(Failure),
}

impl Status {
    /// The session is over (closed or failed).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(self, Status::Closed(_) | Status::Failed(_))
    }
}

/// A question for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    /// Unknown host key: accept (and record) or reject.
    HostKey(UnknownHostKey),
    /// Passphrase for an encrypted key.
    Passphrase {
        /// The key path as configured.
        key_path: String,
        /// Its fingerprint, if known.
        fingerprint: Option<String>,
        /// The previous passphrase was wrong.
        retry: bool,
        /// Offer "remember in keychain".
        can_remember: bool,
    },
    /// Password (never stored).
    Password {
        /// `user@host`.
        destination: String,
        /// The previous password was wrong.
        retry: bool,
    },
    /// Keyboard-interactive challenge (text already sanitised by fero-core).
    KeyboardInteractive(KbdRequest),
}

/// The user's answer to a [`Prompt`].
#[derive(Debug)]
pub enum Answer {
    /// Host key accepted (`true`) or rejected.
    HostKey(bool),
    /// A passphrase or password.
    Secret {
        /// The secret.
        value: Zeroizing<String>,
        /// Save it in the keychain (passphrases only).
        remember: bool,
    },
    /// One answer per keyboard-interactive prompt.
    Responses(Vec<Zeroizing<String>>),
    /// Dialog cancelled.
    Cancel,
}

/// Result of opening SFTP on a session.
pub type SftpResult = Result<Arc<Sftp>, String>;

enum Cmd {
    Input(Vec<u8>),
    Resize(u16, u16, u32, u32),
    OpenSftp(oneshot::Sender<SftpResult>),
}

type Wake = Arc<dyn Fn() + Send + Sync>;

struct PendingPrompt {
    id: u64,
    prompt: Prompt,
    reply: oneshot::Sender<Answer>,
}

struct Shared {
    status: Mutex<Status>,
    prompt: Mutex<Option<PendingPrompt>>,
    next_prompt_id: AtomicU64,
    title: Mutex<Option<String>>,
    notices: Mutex<Vec<String>>,
    clipboard: Mutex<Option<String>>,
    bell: AtomicBool,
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

    fn notice(&self, msg: String) {
        lock(&self.notices).push(msg);
        (self.wake)();
    }

    /// Show `prompt` and wait for the answer. A closed tab answers `Cancel`.
    async fn ask(&self, prompt: Prompt) -> Answer {
        let (tx, rx) = oneshot::channel();
        let id = self.next_prompt_id.fetch_add(1, Ordering::Relaxed);
        *lock(&self.prompt) = Some(PendingPrompt {
            id,
            prompt,
            reply: tx,
        });
        (self.wake)();
        let answer = rx.await.unwrap_or(Answer::Cancel);
        (self.wake)();
        answer
    }
}

/// Handle to a running session. Dropping it ends the session.
pub struct SessionHandle {
    terminal: Arc<Mutex<Terminal>>,
    shared: Arc<Shared>,
    cmd: mpsc::UnboundedSender<Cmd>,
    size: Mutex<(u16, u16)>,
    // Dropping this cancels the task (connect, prompts or shell).
    _cancel: oneshot::Sender<()>,
}

impl std::fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHandle").finish_non_exhaustive()
    }
}

impl SessionHandle {
    /// Start connecting on `runtime`. `wake` is called (from a background
    /// thread) whenever the UI should redraw. Pass the previous terminal to
    /// keep its scrollback when reconnecting.
    pub fn start(
        runtime: &tokio::runtime::Handle,
        config: SessionConfig,
        secrets: Arc<dyn Secrets>,
        reuse_terminal: Option<Arc<Mutex<Terminal>>>,
        cols: u16,
        rows: u16,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let (cols, rows) = (cols.max(2), rows.max(1));
        let terminal = match reuse_terminal {
            Some(t) => {
                {
                    let mut term = lock(&t);
                    term.resize(cols, rows);
                    term.advance(b"\r\n\x1b[0m\x1b[2m--- reconnecting ---\x1b[0m\r\n");
                }
                t
            }
            None => Arc::new(Mutex::new(Terminal::new(
                cols,
                rows,
                config.terminal.clone(),
            ))),
        };
        let shared = Arc::new(Shared {
            status: Mutex::new(Status::Connecting),
            prompt: Mutex::new(None),
            next_prompt_id: AtomicU64::new(1),
            title: Mutex::new(None),
            notices: Mutex::new(Vec::new()),
            clipboard: Mutex::new(None),
            bell: AtomicBool::new(false),
            wake: Arc::new(wake),
        });
        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let task_term = terminal.clone();
        let task_shared = shared.clone();
        runtime.spawn(async move {
            let status = tokio::select! {
                r = run(&config, secrets, &task_term, &task_shared, rx, cols, rows) => match r {
                    Ok(msg) => Status::Closed(msg),
                    Err(f) => Status::Failed(f),
                },
                _ = cancel_rx => Status::Closed("closed".into()),
            };
            // A prompt left open by a cancelled task is withdrawn.
            lock(&task_shared.prompt).take();
            task_shared.set_status(status);
        });
        Self {
            terminal,
            shared,
            cmd: tx,
            size: Mutex::new((cols, rows)),
            _cancel: cancel_tx,
        }
    }

    /// The terminal screen. Hold the lock only while drawing.
    pub fn terminal(&self) -> MutexGuard<'_, Terminal> {
        lock(&self.terminal)
    }

    /// The shared terminal, to keep it across a reconnect.
    #[must_use]
    pub fn terminal_arc(&self) -> Arc<Mutex<Terminal>> {
        self.terminal.clone()
    }

    /// Current connection state.
    #[must_use]
    pub fn status(&self) -> Status {
        lock(&self.shared.status).clone()
    }

    /// The open question, if any, with an id that changes per question.
    #[must_use]
    pub fn prompt(&self) -> Option<(u64, Prompt)> {
        lock(&self.shared.prompt)
            .as_ref()
            .map(|p| (p.id, p.prompt.clone()))
    }

    /// Answer the open question `id`. Stale ids are ignored.
    pub fn answer(&self, id: u64, answer: Answer) {
        let mut slot = lock(&self.shared.prompt);
        if slot.as_ref().is_some_and(|p| p.id == id)
            && let Some(p) = slot.take()
        {
            let _ = p.reply.send(answer);
        }
    }

    /// Window title set by the server (sanitised), if any.
    #[must_use]
    pub fn title(&self) -> Option<String> {
        lock(&self.shared.title).clone()
    }

    /// Messages for the user (for example a keychain error), oldest first.
    #[must_use]
    pub fn take_notices(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.shared.notices))
    }

    /// Text the server asked to put on the clipboard (only when allowed in
    /// the settings).
    #[must_use]
    pub fn take_clipboard(&self) -> Option<String> {
        lock(&self.shared.clipboard).take()
    }

    /// `true` once after the terminal rang the bell.
    #[must_use]
    pub fn take_bell(&self) -> bool {
        self.shared.bell.swap(false, Ordering::Relaxed)
    }

    /// Send bytes to the shell (keyboard input, paste). Jumps back to the
    /// live screen, as terminals do when you type.
    pub fn send(&self, bytes: Vec<u8>) {
        if bytes.is_empty() || !matches!(self.status(), Status::Connected(_)) {
            return;
        }
        self.terminal().scroll_to_bottom();
        let _ = self.cmd.send(Cmd::Input(bytes));
    }

    /// Open SFTP on a new channel of this connection (no new login). The
    /// answer arrives on the returned channel; `wake` is called then.
    pub fn open_sftp(&self) -> oneshot::Receiver<SftpResult> {
        let (tx, rx) = oneshot::channel();
        if matches!(self.status(), Status::Connected(_)) {
            let _ = self.cmd.send(Cmd::OpenSftp(tx));
        } else {
            let _ = tx.send(Err("the session is not connected".into()));
        }
        rx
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

/// Asks the UI about unknown host keys.
struct UiHostKeys(Arc<Shared>);

impl HostKeyPolicy for UiHostKeys {
    fn confirm_unknown<'a>(&'a self, key: &'a UnknownHostKey) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            matches!(
                self.0.ask(Prompt::HostKey(key.clone())).await,
                Answer::HostKey(true)
            )
        })
    }
}

/// Asks the UI keyboard-interactive questions.
struct UiKbd(Arc<Shared>);

impl KbdInteractivePrompter for UiKbd {
    fn respond<'a>(
        &'a self,
        request: &'a KbdRequest,
    ) -> BoxFuture<'a, Option<Vec<Zeroizing<String>>>> {
        Box::pin(async move {
            match self
                .0
                .ask(Prompt::KeyboardInteractive(request.clone()))
                .await
            {
                Answer::Responses(r) => Some(r),
                _ => None,
            }
        })
    }
}

fn other(e: impl std::fmt::Display) -> Failure {
    Failure::Other(e.to_string())
}

fn cancelled() -> Failure {
    Failure::Other("authentication cancelled".into())
}

const ATTEMPTS: usize = 3;

async fn run(
    cfg: &SessionConfig,
    secrets: Arc<dyn Secrets>,
    terminal: &Mutex<Terminal>,
    shared: &Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    cols: u16,
    rows: u16,
) -> Result<String, Failure> {
    cfg.profile.validate().map_err(other)?;
    let options = cfg.profile.connect_options();
    let known_hosts = KnownHostsStore::new(Arc::new(FileStorage::new(&cfg.known_hosts)));
    let policy = Arc::new(UiHostKeys(shared.clone()));
    let mut session = Session::connect(&options, &TcpConnector, known_hosts, policy)
        .await
        .map_err(|e| match e {
            fero_core::Error::HostKeyChanged {
                host,
                presented,
                expected,
            } => Failure::HostKeyChanged {
                host,
                presented,
                expected,
                known_hosts: cfg.known_hosts.clone(),
            },
            fero_core::Error::HostKeyRevoked { host, fingerprint } => {
                Failure::HostKeyRevoked { host, fingerprint }
            }
            e => other(e),
        })?;

    shared.set_status(Status::Authenticating);
    authenticate(&mut session, cfg, &secrets, shared).await?;

    // The size may have changed while connecting.
    let (cols, rows) = {
        let t = lock(terminal);
        (
            u16::try_from(t.cols()).unwrap_or(cols),
            u16::try_from(t.rows()).unwrap_or(rows),
        )
    };
    let pty = PtyRequest::new(u32::from(cols), u32::from(rows));
    let channel = session.open_shell(&pty).await.map_err(other)?;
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
                    let (responses, events) = {
                        let mut t = lock(terminal);
                        t.advance(&d);
                        (t.take_responses(), t.take_events())
                    };
                    for e in events {
                        match e {
                            TerminalEvent::Title(s) => *lock(&shared.title) = Some(s),
                            TerminalEvent::ResetTitle => *lock(&shared.title) = None,
                            TerminalEvent::Bell => shared.bell.store(true, Ordering::Relaxed),
                            TerminalEvent::ClipboardWrite(s) => *lock(&shared.clipboard) = Some(s),
                            _ => {}
                        }
                    }
                    if !responses.is_empty() {
                        writer.write(&responses).await.map_err(other)?;
                    }
                    (shared.wake)();
                }
                Some(ChannelEvent::ExitStatus(s)) => exit = Some(s),
                Some(_) => {}
                None => break,
            },
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => writer.write(&b).await.map_err(other)?,
                Some(Cmd::Resize(c, r, pw, ph)) => writer
                    .resize(u32::from(c), u32::from(r), pw, ph)
                    .await
                    .map_err(other)?,
                Some(Cmd::OpenSftp(reply)) => {
                    let r = session
                        .open_sftp()
                        .await
                        .map(Arc::new)
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                    (shared.wake)();
                }
                None => {
                    let _ = writer.close().await;
                    break;
                }
            },
        }
    }
    let _ = session.disconnect().await;
    Ok(match exit {
        Some(0) => "the shell exited".into(),
        Some(s) => format!("the shell exited with status {s}"),
        None => "the connection was closed".into(),
    })
}

fn remaining(r: &AuthResult) -> &[AuthMethod] {
    match r {
        AuthResult::Success => &[],
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    }
}

async fn authenticate(
    session: &mut Session,
    cfg: &SessionConfig,
    secrets: &Arc<dyn Secrets>,
    shared: &Arc<Shared>,
) -> Result<(), Failure> {
    let mut notes = Vec::new();
    let pref = &cfg.profile.auth;
    let mut result = match pref {
        AuthPreference::Agent => match session.authenticate_agent(&SystemAgent).await {
            Ok(r) => r,
            Err(e) => {
                notes.push(format!("SSH agent: {e}"));
                session.auth_methods().await.map_err(other)?
            }
        },
        AuthPreference::KeyFile { path } => {
            key_file(session, path, cfg.offer_keychain, secrets, shared).await?
        }
        AuthPreference::Password => password(session, &cfg.profile, shared).await?,
        AuthPreference::KeyboardInteractive => keyboard(session, shared).await?,
        _ => session.auth_methods().await.map_err(other)?,
    };
    // Fall back to (or continue with, after partial success) the methods
    // that need the user.
    if !result.is_success()
        && remaining(&result).contains(&AuthMethod::KeyboardInteractive)
        && *pref != AuthPreference::KeyboardInteractive
    {
        result = keyboard(session, shared).await?;
    }
    if !result.is_success()
        && remaining(&result).contains(&AuthMethod::Password)
        && *pref != AuthPreference::Password
    {
        result = password(session, &cfg.profile, shared).await?;
    }
    if result.is_success() {
        return Ok(());
    }
    let offered: Vec<String> = remaining(&result)
        .iter()
        .map(|m| format!("{m:?}").to_lowercase())
        .collect();
    let mut msg = "authentication failed".to_owned();
    if !notes.is_empty() {
        msg.push_str(&format!(" ({})", notes.join("; ")));
    }
    if !offered.is_empty() {
        msg.push_str(&format!("; the server accepts: {}", offered.join(", ")));
    }
    Err(Failure::Other(msg))
}

async fn password(
    session: &mut Session,
    profile: &Profile,
    shared: &Arc<Shared>,
) -> Result<AuthResult, Failure> {
    let mut last = session.auth_methods().await.map_err(other)?;
    for attempt in 0..ATTEMPTS {
        let answer = shared
            .ask(Prompt::Password {
                destination: profile.destination(),
                retry: attempt > 0,
            })
            .await;
        let Answer::Secret { value, .. } = answer else {
            return Err(cancelled());
        };
        last = session.authenticate_password(&value).await.map_err(other)?;
        if last.is_success() || !remaining(&last).contains(&AuthMethod::Password) {
            break;
        }
    }
    Ok(last)
}

async fn keyboard(session: &mut Session, shared: &Arc<Shared>) -> Result<AuthResult, Failure> {
    let prompter = UiKbd(shared.clone());
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let r = match session.authenticate_keyboard_interactive(&prompter).await {
            Ok(r) => r,
            Err(fero_core::Error::AuthCancelled) => return Err(cancelled()),
            Err(e) => return Err(other(e)),
        };
        let done = r.is_success() || !remaining(&r).contains(&AuthMethod::KeyboardInteractive);
        last = Some(r);
        if done {
            break;
        }
    }
    last.ok_or_else(cancelled)
}

async fn keychain<T: Send + 'static>(
    secrets: &Arc<dyn Secrets>,
    f: impl FnOnce(&dyn Secrets) -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    let s = secrets.clone();
    tokio::task::spawn_blocking(move || f(&*s))
        .await
        .map_err(std::io::Error::other)?
}

async fn key_file(
    session: &mut Session,
    path: &str,
    offer_keychain: bool,
    secrets: &Arc<dyn Secrets>,
    shared: &Arc<Shared>,
) -> Result<AuthResult, Failure> {
    let full = feroshell_platform::expand_home(path);
    let text = Zeroizing::new(
        std::fs::read_to_string(&full)
            .map_err(|e| Failure::Other(format!("cannot read key {}: {e}", full.display())))?,
    );
    let info = inspect_private_key(&text)
        .map_err(|e| Failure::Other(format!("{path} is not a usable private key: {e}")))?;
    let key = if info.encrypted {
        let id = info
            .fingerprint
            .clone()
            .map(|fingerprint| SecretId::KeyPassphrase { fingerprint });
        let mut key = None;
        let mut saved_failed = false;
        // Only offer "remember" if the keychain answered.
        let mut keychain_ok = false;
        if let Some(id) = id.clone() {
            match keychain(secrets, move |s| s.get(&id)).await {
                Ok(Some(saved)) => {
                    keychain_ok = true;
                    match decode_private_key(&text, Some(&saved)) {
                        Ok(k) => key = Some(k),
                        Err(_) => saved_failed = true,
                    }
                }
                Ok(None) => keychain_ok = true,
                Err(e) => shared.notice(format!("keychain not available: {e}")),
            }
        }
        let mut attempt = 0;
        while key.is_none() {
            if attempt == ATTEMPTS {
                return Err(Failure::Other(format!("wrong passphrase for {path}")));
            }
            let answer = shared
                .ask(Prompt::Passphrase {
                    key_path: path.to_owned(),
                    fingerprint: info.fingerprint.clone(),
                    retry: attempt > 0 || saved_failed,
                    can_remember: offer_keychain && keychain_ok && id.is_some(),
                })
                .await;
            attempt += 1;
            let Answer::Secret { value, remember } = answer else {
                return Err(cancelled());
            };
            if let Ok(k) = decode_private_key(&text, Some(&value)) {
                if let (true, Some(id)) = (remember, id.clone()) {
                    let v = value.clone();
                    match keychain(secrets, move |s| s.set(&id, &v)).await {
                        Ok(()) => shared.notice("passphrase saved in the keychain".into()),
                        Err(e) => shared.notice(format!("could not save the passphrase: {e}")),
                    }
                }
                key = Some(k);
            }
        }
        key.ok_or_else(cancelled)?
    } else {
        decode_private_key(&text, None).map_err(other)?
    };
    session.authenticate_key(Arc::new(key)).await.map_err(other)
}
