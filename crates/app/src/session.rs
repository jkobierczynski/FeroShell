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
//!
//! Jump hosts: the profile's route (resolved by the app, see
//! [`SessionConfig::jumps`]) is connected hop by hop, each with its own host
//! key check and authentication; the shell runs on the last connection.
//! [`SessionHandle::hop`] says which jump host is being connected, so the UI
//! can name it in progress text and prompts.
//!
//! Port forwards: once connected, the profile's forwards (and any added to
//! the tab before a reconnect) are started by a [`Forwarder`]; the UI reads
//! them with [`SessionHandle::forwards`] and changes them with
//! [`SessionHandle::forward_command`]. They stop when the connection ends.
//!
//! tmux control mode: when the shell runs `tmux -CC` (or the profile asks
//! for a tmux session), the channel's output switches to tmux's control
//! protocol. The task then keeps one [`Terminal`] per tmux pane and
//! publishes the windows and layouts as a [`TmuxView`]; the UI shows them
//! as tabs and splits and sends [`TmuxCmd`]s back.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::zmodem::{Out as ZmOut, Step as ZmStep, Zmodem};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fero_core::config::{AuthPreference, Kind, Profile};
use fero_core::forward::Forward;
use fero_core::hostkeys::UnknownHostKey;
use fero_core::ssh::{
    AuthMethod, AuthResult, ChannelEvent, KbdInteractivePrompter, KbdRequest, PtyRequest,
    SessionEnd, decode_private_key, inspect_private_key,
};
use fero_core::term::{Terminal, TerminalEvent, TerminalSettings};
use fero_core::tmux::{self, Controller, Demux, Layout, PaneId, Segment, Split, WindowId};
use fero_core::traits::{BoxFuture, SecretId, Secrets};
use feroshell_ipc::ErrorInfo;
use feroshell_ipc::{DnsVerdict, VerifyDns};
use feroshell_platform::SystemAgent;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::cast::Recording;
use crate::forwards::{ForwardInfo, Forwarder, FwdCmd};
use crate::logging::LogSink;
use crate::remote::{Error as RemoteError, Remote as Session, RemoteSftp as Sftp, Transport};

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
    /// After a reconnect: reattach this tmux session (it was attached with
    /// `tmux -CC` typed into the shell when the connection was lost).
    pub reattach_tmux: Option<TmuxTarget>,
    /// The jump hosts to pass through, in connection order
    /// (`ProfileList::jump_chain`), or why the route is not usable.
    pub jumps: Result<Vec<Profile>, String>,
    /// Forwards added to the tab by hand, restarted after a reconnect
    /// (the profile's own forwards always start).
    pub extra_forwards: Vec<Forward>,
    /// Write "--- reconnecting ---" into a reused terminal.
    pub mark_reconnect: bool,
    /// Start the shell in this folder (the one another terminal on the
    /// host reported with OSC 7), instead of the home folder.
    pub start_dir: Option<String>,
    /// Open a channel on a connection to the same host that is already
    /// up, instead of logging in again ([`crate::connections`]).
    pub share: bool,
    /// The file of allowed `ProxyCommand` lines ([`crate::proxycmd`]).
    pub proxy_approvals: crate::proxycmd::Approvals,
    /// The file of allowed password command lines ([`crate::passwordcmd`]).
    pub password_approvals: crate::proxycmd::Approvals,
    /// The escape character typed keys are read for (`None`: off).
    pub escape: Option<u8>,
    /// ZMODEM is offered ([`crate::zmodem`]); shared with the settings, so
    /// turning it on or off takes effect in open tabs.
    pub zmodem: Arc<AtomicBool>,
    /// The terminal's log (shared with the sessions before and after a
    /// reconnect, so one log covers them all).
    pub log: SessionLog,
    /// What the security rules forbid on this connection and the jump
    /// hosts on its way ([`crate::security`]).
    pub security: crate::security::SessionLimits,
    /// Session › Replace host key…: the key the user agreed to for this
    /// host and port (its fingerprint), trusted without asking again.
    pub trust_host_key: Option<TrustedKey>,
}

/// A new host key the user already agreed to (Replace host key…).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// The host as connected to.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// `SHA256:…`, as shown when the user agreed.
    pub fingerprint: String,
}

impl TrustedKey {
    /// Whether `key` is the one agreed to.
    #[must_use]
    pub fn covers(&self, key: &UnknownHostKey) -> bool {
        key.port == self.port
            && key.host.eq_ignore_ascii_case(&self.host)
            && key.fingerprint == self.fingerprint
    }
}

/// A terminal's log and recording, when they are being written.
pub type SessionLog = Arc<Mutex<Logs>>;

/// The files a terminal's output goes to.
#[derive(Debug, Default)]
pub struct Logs {
    /// The session log (text or raw).
    pub log: Option<LogSink>,
    /// The asciicast recording.
    pub recording: Option<LogSink>,
    /// The logs of tmux panes (Session › Log of a tmux window tab, or
    /// Session › Coding agents › Log agent panes): the session log does
    /// not hold tmux windows.
    pub panes: HashMap<PaneId, LogSink>,
    /// The session that writes notes (the newest one after a reconnect,
    /// so the one it replaced does not note its end after the new start).
    owner: u64,
}

/// Numbers sessions for [`Logs::owner`].
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// Which of a terminal's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSlot {
    Log,
    Recording,
}

impl Logs {
    fn slot(&mut self, which: LogSlot) -> &mut Option<LogSink> {
        match which {
            LogSlot::Log => &mut self.log,
            LogSlot::Recording => &mut self.recording,
        }
    }
}

/// The jump host a session is connecting to or authenticating with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// Its display name.
    pub name: String,
    /// `user@host[:port]`.
    pub destination: String,
    /// 1-based position on the route.
    pub index: usize,
    /// Number of jump hosts on the route.
    pub count: usize,
}

/// A tmux session to reattach to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxTarget {
    /// The server's socket path (empty: the default server).
    pub socket: String,
    /// The session name.
    pub session: String,
}

impl TmuxTarget {
    /// The command to type into a shell to reattach. Both parts came from
    /// tmux and are quoted.
    #[must_use]
    pub fn command(&self) -> String {
        let mut c = "tmux".to_owned();
        if !self.socket.is_empty() {
            c.push_str(&format!(" -S {}", tmux::quote(&self.socket)));
        }
        c.push_str(&format!(" -CC attach -t {}", tmux::quote(&self.session)));
        c
    }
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
        /// The name of the jump host this is, if it is one.
        /// Boxed to keep `Failure` under clippy's `result_large_err` size
        /// on Windows, where `PathBuf` is larger.
        jump_host: Option<Box<str>>,
    },
    /// The host key is marked `@revoked`.
    HostKeyRevoked {
        /// `host` or `[host]:port`.
        host: String,
        /// Fingerprint presented.
        fingerprint: String,
        /// The name of the jump host this is, if it is one.
        /// Boxed to keep `Failure` under clippy's `result_large_err` size
        /// on Windows, where `PathBuf` is larger.
        jump_host: Option<Box<str>>,
    },
    /// The open session's connection dropped (becomes [`Status::Lost`]).
    Dropped(String),
    /// The server (or a jump host) could not be reached, or did not
    /// answer in time: trying again later may work.
    Unreachable(String),
    /// Anything else, as a message.
    Other(String),
}

impl Failure {
    /// One-line description.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Failure::HostKeyChanged {
                host, jump_host, ..
            } => {
                format!(
                    "blocked: the host key of {host}{} has changed",
                    jump_note(jump_host.as_deref())
                )
            }
            Failure::HostKeyRevoked {
                host, jump_host, ..
            } => {
                format!(
                    "blocked: the host key of {host}{} is revoked",
                    jump_note(jump_host.as_deref())
                )
            }
            Failure::Dropped(m) | Failure::Unreachable(m) | Failure::Other(m) => m.clone(),
        }
    }

    /// The same failure, on the way to the target: name the jump host.
    #[must_use]
    pub fn on_jump_host(self, name: &str) -> Self {
        match self {
            Failure::Other(m) => Failure::Other(format!("jump host {name}: {m}")),
            Failure::Unreachable(m) => Failure::Unreachable(format!("jump host {name}: {m}")),
            Failure::Dropped(m) => Failure::Dropped(format!("jump host {name}: {m}")),
            Failure::HostKeyChanged {
                host,
                presented,
                expected,
                known_hosts,
                ..
            } => Failure::HostKeyChanged {
                host,
                presented,
                expected,
                known_hosts,
                jump_host: Some(name.into()),
            },
            Failure::HostKeyRevoked {
                host, fingerprint, ..
            } => Failure::HostKeyRevoked {
                host,
                fingerprint,
                jump_host: Some(name.into()),
            },
        }
    }
}

/// ` (jump host NAME)`, or nothing.
#[must_use]
pub fn jump_note(jump_host: Option<&str>) -> String {
    jump_host.map_or_else(String::new, |n| format!(" (jump host {n})"))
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
    /// The connection dropped under the open shell (network gone,
    /// keepalives unanswered, the server went away without a word): an
    /// automatic reconnect may bring it back.
    Lost(String),
}

impl Status {
    /// The session is over (closed or failed).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(
            self,
            Status::Closed(_) | Status::Failed(_) | Status::Lost(_)
        )
    }
}

/// A question for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    /// Unknown host key: accept (and record) or reject.
    /// An unknown host key, and what DNS (SSHFP) says about it.
    HostKey(UnknownHostKey, DnsVerdict),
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
    /// Run this `ProxyCommand` (its line, tokens not filled in)? Allowed
    /// lines are remembered.
    ProxyCommand {
        /// The command line.
        line: String,
        /// Allowing is remembered on disk (not when portable: this run only).
        kept: bool,
    },
    /// Run this password command (its line, tokens not filled in) for a
    /// login? Allowed lines are remembered.
    PasswordCommand {
        /// The command line.
        line: String,
        /// `user@host` of the login it is for.
        destination: String,
        /// Allowing is remembered on disk (not when portable: this run only).
        kept: bool,
    },
    /// A program on the server asks the forwarded agent for a signature.
    AgentSign(crate::agent_fwd::Question),
    /// The PIN of a security key (never stored).
    SecurityKeyPin {
        /// The key, as its path or fingerprint.
        key: String,
        /// Tries the security key has left, if it said.
        retries: Option<u32>,
        /// The previous PIN was wrong.
        retry: bool,
    },
    /// Touch the security key; answering (Cancel) stops waiting. Taken
    /// back when the key was touched.
    SecurityKeyTouch {
        /// The key, as its path or fingerprint.
        key: String,
        /// Making a new key rather than logging in.
        enrolling: bool,
    },
    /// The password of a proxy's user (kept in memory, never stored).
    ProxyPassword {
        /// The proxy, as its URL.
        proxy: String,
        /// The proxy refused the previous one.
        retry: bool,
    },
    /// The server started a ZMODEM transfer (`sz` or `rz`); its output
    /// waits until this is answered.
    Zmodem(crate::zmodem::Ask),
    /// A security rule asks before connecting: the question, naming the
    /// user, host and port and the way there.
    ConfirmConnect(String),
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
    /// Allowed (`true`) or not, for a yes-or-no prompt.
    Allow(bool),
    /// About a forwarded agent's signature.
    Sign(crate::agent_fwd::Decision),
    /// Receive the server's files into this folder.
    ZmodemReceive(PathBuf),
    /// Send these files to the server's `rz`.
    ZmodemSend(Vec<PathBuf>),
    /// Dialog cancelled.
    Cancel,
}

/// Result of opening SFTP on a session.
pub type SftpResult = Result<Arc<Sftp>, String>;

/// A tmux window, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxWindow {
    /// Id.
    pub id: WindowId,
    /// Index (the number tmux shows).
    pub index: u32,
    /// Name (sanitised).
    pub name: String,
    /// The name was given (`rename-window`, here or elsewhere), not tmux's
    /// automatic one after the program running.
    pub named: bool,
    /// The coding agent it was started for (`@ferossh-agent`).
    pub agent: Option<String>,
    /// The git worktree its agent works in (`@ferossh-worktree`).
    pub worktree: Option<crate::worktree::Worktree>,
    /// Layout, once known.
    pub layout: Option<Layout>,
    /// Active pane.
    pub active_pane: Option<PaneId>,
}

/// The tmux session shown in control mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TmuxView {
    /// Session name.
    pub session: String,
    /// Windows by index.
    pub windows: Vec<TmuxWindow>,
    /// The session's active window.
    pub active_window: Option<WindowId>,
    /// The server's sessions, once listed (Switch tmux session).
    pub sessions: Option<Vec<String>>,
    /// The tmux version (`3.4`), once the server said it.
    pub version: Option<String>,
    /// The session's layout mode as FeroSSH keeps it (`@ferossh-mode`:
    /// `ferossh` or `tmux`), if set.
    pub mode: Option<String>,
    /// The layout FeroShell and FeroSSH keep in the session
    /// (`@ferossh-layout`), if set.
    pub saved_layout: Option<String>,
    /// Whether the saved layout has been read since attaching (it is read
    /// before the windows are listed).
    pub options_read: bool,
    /// The session's key settings, as tmux expands
    /// [`fero_core::tmux::KEYS_FORMAT`] (`C-b None 0 500`), once read.
    pub keys: Option<String>,
}

impl TmuxView {
    /// Whether tmux can size each window apart (3.3 and later): then
    /// every window is one native pane (FeroShell layout).
    #[must_use]
    pub fn native(&self) -> bool {
        self.version
            .as_deref()
            .is_some_and(|v| fero_core::tmux::at_least(v, 3, 3))
            && self.mode.as_deref() != Some("tmux")
    }

    /// A window by id.
    #[must_use]
    pub fn window(&self, id: WindowId) -> Option<&TmuxWindow> {
        self.windows.iter().find(|w| w.id == id)
    }
}

/// Something for tmux to do.
#[derive(Debug, Clone)]
pub enum TmuxCmd {
    /// Set the size of the area the windows are drawn in.
    Resize(u16, u16),
    /// Open a window.
    NewWindow,
    /// Split a pane.
    Split(PaneId, Split),
    /// Make a window active.
    SelectWindow(WindowId),
    /// Make a pane active.
    SelectPane(PaneId),
    /// Close a pane.
    KillPane(PaneId),
    /// Close a window.
    KillWindow(WindowId),
    /// Leave control mode; the tmux session keeps running.
    Detach,
    /// List the server's sessions (into [`TmuxView::sessions`]).
    ListSessions,
    /// Attach to another session.
    SwitchSession(String),
    /// Start a new session and attach to it.
    NewSession,
    /// Detach the session's other clients.
    DetachOthers,
    /// Give a window its own size (FeroShell layout).
    ResizeWindow(WindowId, u16, u16),
    /// Open a window in the background, in this folder if given; its id
    /// comes back with the token ([`SessionHandle::take_tmux_created`]).
    NewWindowFor(u64, Option<String>),
    /// [`TmuxCmd::NewWindowFor`] in the folder this pane's shell is in, as
    /// tmux knows it; the given folder if tmux does not.
    NewWindowBeside(u64, PaneId, Option<String>),
    /// Set a session option (the saved layout).
    SetOption(String, String),
    /// Session › tmux › Stop sharing.
    StopSharing,
    /// Forget a pane's scrollback in tmux too.
    ClearHistory(PaneId),
    /// Start a coding agent in a window of its own, in this pane's folder
    /// as tmux knows it (else the folder given); its window comes back
    /// with the token, as for [`TmuxCmd::NewWindowFor`].
    StartAgent(u64, Option<PaneId>, Option<String>, String),
    /// [`TmuxCmd::StartAgent`] in a git worktree's folder, its window
    /// marked with it.
    StartAgentInWorktree(u64, crate::worktree::Worktree, String),
    /// Name a window; an empty name gives it back to tmux's automatic
    /// name.
    RenameWindow(WindowId, String),
}

/// How long a typed Share or Join line waits for control mode to start;
/// a control mode starting later is something else.
const SHARE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Session › tmux › Share this session, for other accounts: waiting for
/// control mode on the shared server to say its version.
#[derive(Debug, Clone)]
struct ShareAsked {
    accounts: Vec<String>,
    can_type: bool,
    at: Instant,
}

/// Sharing and joining, between the line typed and control mode.
#[derive(Debug, Default)]
struct Sharing {
    /// A line to type at the shell once control mode has ended (after
    /// detaching to share or join).
    after_detach: Option<Vec<u8>>,
    /// Share typed: open the server to these accounts once attached.
    share: Option<ShareAsked>,
    /// Join typed: the next control mode is joined (`true`: to type).
    join: Option<(bool, Instant)>,
    /// The share being opened in this control mode.
    opening: Option<ShareAsked>,
    /// This control mode joined someone's session: watching (`false`) or
    /// to type along (`true`).
    joined: Option<bool>,
    /// Told the user they only watch.
    told_watching: bool,
}

enum Cmd {
    Input(Vec<u8>),
    Resize(u16, u16, u32, u32),
    OpenSftp(oneshot::Sender<SftpResult>),
    Exec(
        String,
        oneshot::Sender<Result<crate::remote::Channel, String>>,
    ),
    /// A TCP connection from the server to `host:port`: a remote
    /// desktop's tunnel.
    Tunnel(
        String,
        u16,
        oneshot::Sender<Result<tokio::io::DuplexStream, String>>,
    ),
    Keys(PaneId, Vec<u8>),
    KeyName(PaneId, String, Vec<u8>),
    Tmux(TmuxCmd),
    Forward(FwdCmd),
    /// `~.`: end this connection's shell, as the user asked.
    Disconnect,
    /// File › Disconnect: the same, from the menu.
    HangUp,
    /// `~B`: a break, on a serial console or Telnet.
    Break,
}

mod desktop;
mod direct;
mod mosh;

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
    /// What the security rules forbid on this connection.
    limits: Mutex<crate::security::Policy>,
    bell: AtomicBool,
    wake: Wake,
    /// Control mode: the windows, and one terminal per pane.
    tmux: Mutex<Option<TmuxView>>,
    panes: Mutex<HashMap<PaneId, Arc<Mutex<Terminal>>>>,
    /// Windows opened with [`TmuxCmd::NewWindowFor`]: (token, window).
    tmux_created: Mutex<Vec<(u64, WindowId)>>,
    /// The attached tmux session, kept when the connection drops so a
    /// reconnect can reattach; cleared when control mode ends.
    tmux_session: Mutex<Option<TmuxTarget>>,
    /// tmux's reason for ending control mode.
    tmux_exit: Mutex<Option<String>>,
    /// The jump host being connected; `None` for the target.
    hop: Mutex<Option<Hop>>,
    /// The port forwards and what they are doing.
    forwards: Arc<Mutex<Vec<ForwardInfo>>>,
    /// Reached the shell at some point.
    was_connected: AtomicBool,
    /// The host key the server was accepted with ("ssh-ed25519
    /// SHA256:…"), or its host certificate; for the connection log.
    host_key: Mutex<String>,
    /// The forwards added to the tab that this session was to restore.
    extra_forwards: Vec<Forward>,
    log: SessionLog,
    /// This session's number, for [`Logs::owner`].
    serial: u64,
    /// Shell integration marks of the shell (`None`) and each tmux pane.
    scanners: Mutex<HashMap<Option<PaneId>, crate::shell::Scanner>>,
    /// The titles tmux panes' programs set (OSC 0 and 2).
    pane_titles: Mutex<HashMap<PaneId, String>>,
    /// When the shell (`None`) and each tmux pane last printed something.
    last_output: Mutex<HashMap<Option<PaneId>, Instant>>,
    /// The shell's output since [`SessionHandle::take_tap`], while a
    /// script waits for text (`None`: not kept).
    tap: Mutex<Option<Vec<u8>>>,
    /// Keys the user typed into the shell so far, so a script running in
    /// it stops when they type (see [`SessionHandle::keys_typed`]).
    keys_typed: AtomicU64,
    /// Sharing and joining tmux sessions.
    sharing: Mutex<Sharing>,
    /// Edit › Stop following at a match, per terminal (`None`: the shell,
    /// else a tmux pane).
    stop_at: Mutex<HashMap<Option<PaneId>, Arc<crate::highlight::Highlighter>>>,
    /// Longer messages that need reading (how to join a shared session),
    /// for a dialog rather than a toast.
    tells: Mutex<Vec<String>>,
    /// A saved remote desktop's tab: where what is typed goes (its
    /// prompts), see [`SessionHandle::desktop_keys`].
    desktop_keys: Mutex<Option<mpsc::UnboundedSender<Cmd>>>,
}

/// The most output a script tap keeps between frames.
const MAX_TAP: usize = 256 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn new(
        wake: Wake,
        reattach: Option<TmuxTarget>,
        extra_forwards: Vec<Forward>,
        log: SessionLog,
    ) -> Arc<Self> {
        Arc::new(Shared {
            status: Mutex::new(Status::Connecting),
            prompt: Mutex::new(None),
            next_prompt_id: AtomicU64::new(1),
            title: Mutex::new(None),
            notices: Mutex::new(Vec::new()),
            clipboard: Mutex::new(None),
            limits: Mutex::new(crate::security::Policy::default()),
            bell: AtomicBool::new(false),
            wake,
            tmux: Mutex::new(None),
            panes: Mutex::new(HashMap::new()),
            tmux_created: Mutex::new(Vec::new()),
            // Kept through attempts that fail before attaching.
            tmux_session: Mutex::new(reattach),
            tmux_exit: Mutex::new(None),
            hop: Mutex::new(None),
            forwards: Arc::new(Mutex::new(Vec::new())),
            was_connected: AtomicBool::new(false),
            host_key: Mutex::new(String::new()),
            extra_forwards,
            log,
            serial: NEXT_SESSION.fetch_add(1, Ordering::Relaxed),
            scanners: Mutex::new(HashMap::new()),
            pane_titles: Mutex::new(HashMap::new()),
            last_output: Mutex::new(HashMap::new()),
            tap: Mutex::new(None),
            keys_typed: AtomicU64::new(0),
            sharing: Mutex::new(Sharing::default()),
            desktop_keys: Mutex::new(None),
            stop_at: Mutex::new(HashMap::new()),
            tells: Mutex::new(Vec::new()),
        })
    }

    /// A message to read, in a dialog.
    fn tell(&self, msg: String) {
        lock(&self.tells).push(msg);
        (self.wake)();
    }

    fn set_status(&self, s: Status) {
        if matches!(s, Status::Connected(_)) {
            self.was_connected.store(true, Ordering::Relaxed);
        }
        // Only the ends of a connection that was up.
        let mut logs = lock(&self.log);
        let owner = logs.owner == self.serial;
        if self.was_connected.load(Ordering::Relaxed)
            && owner
            && let Some(log) = logs.log.as_mut()
        {
            match &s {
                Status::Lost(m) => log.note(&format!("connection lost: {m}")),
                Status::Closed(m) => log.note(&format!("session ended: {m}")),
                _ => {}
            }
        }
        drop(logs);
        *lock(&self.status) = s;
        (self.wake)();
    }

    fn notice(&self, msg: String) {
        lock(&self.notices).push(msg);
        (self.wake)();
    }

    /// Show `prompt` and wait for the answer. A closed tab answers `Cancel`.
    async fn ask(&self, prompt: Prompt) -> Answer {
        let (_, rx) = self.show(prompt);
        let answer = rx.await.unwrap_or(Answer::Cancel);
        (self.wake)();
        answer
    }

    /// Show `prompt` without waiting for the answer.
    fn show(&self, prompt: Prompt) -> (u64, oneshot::Receiver<Answer>) {
        let (tx, rx) = oneshot::channel();
        let id = self.next_prompt_id.fetch_add(1, Ordering::Relaxed);
        *lock(&self.prompt) = Some(PendingPrompt {
            id,
            prompt,
            reply: tx,
        });
        (self.wake)();
        (id, rx)
    }

    /// Take prompt `id` back if it is still shown.
    fn withdraw(&self, id: u64) {
        let mut p = lock(&self.prompt);
        if p.as_ref().is_some_and(|p| p.id == id) {
            *p = None;
            drop(p);
            (self.wake)();
        }
    }
}

/// Opens exec channels on a session while it is connected; see
/// [`SessionHandle::exec_opener`].
#[derive(Clone)]
pub struct ExecOpener {
    cmd: mpsc::WeakUnboundedSender<Cmd>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ExecOpener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecOpener").finish_non_exhaustive()
    }
}

/// Why a file-transfer-only connection runs no command (a SHA-256 check,
/// the status bar's sampling).
pub const NO_COMMANDS: &str = "the connection is for file transfer only: it runs no commands";

impl ExecOpener {
    /// Run `command` on a new exec channel (no PTY), as
    /// [`SessionHandle::open_exec`].
    pub fn open(
        &self,
        command: String,
    ) -> oneshot::Receiver<Result<crate::remote::Channel, String>> {
        let (tx, rx) = oneshot::channel();
        let connected = matches!(lock(&self.shared.status).clone(), Status::Connected(_));
        match self.cmd.upgrade().filter(|_| connected) {
            Some(cmd) => {
                let _ = cmd.send(Cmd::Exec(command, tx));
            }
            None => {
                let _ = tx.send(Err("the session is not connected".into()));
            }
        }
        rx
    }
}

/// Handle to a running session. Dropping it ends the session.
/// The keys typed into a text tab ([`SessionHandle::text`]).
pub struct TextKeys(mpsc::UnboundedReceiver<Cmd>);

impl std::fmt::Debug for TextKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextKeys").finish_non_exhaustive()
    }
}

impl TextKeys {
    /// What was typed since the last call, one entry per send.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        let mut keys = Vec::new();
        while let Ok(c) = self.0.try_recv() {
            if let Cmd::Input(bytes) = c {
                keys.push(bytes);
            }
        }
        keys
    }
}

pub struct SessionHandle {
    terminal: Arc<Mutex<Terminal>>,
    shared: Arc<Shared>,
    cmd: mpsc::UnboundedSender<Cmd>,
    size: Mutex<(u16, u16)>,
    /// The escape character (`None`: escapes are off).
    escape: Option<u8>,
    /// A serial console or Telnet, where `~B` sends a break.
    can_break: bool,
    /// Escape sequences typed into the shell.
    escapes: Mutex<crate::escape::Escapes>,
    /// A tmux window shown as a native pane: its window and pane on the
    /// gateway's connection (see [`SessionHandle::tmux_window`]).
    link: Option<(WindowId, PaneId)>,
    /// A text tab ([`SessionHandle::text`]): typing does not scroll it.
    text: bool,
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
                    // Once per drop, not once per attempt.
                    if config.mark_reconnect {
                        term.advance(b"\r\n\x1b[0m\x1b[2m--- reconnecting ---\x1b[0m\r\n");
                    }
                }
                t
            }
            None => Arc::new(Mutex::new(Terminal::new(
                cols,
                rows,
                config.terminal.clone(),
            ))),
        };
        let shared = Shared::new(
            Arc::new(wake),
            config.reattach_tmux.clone(),
            config.extra_forwards.clone(),
            config.log.clone(),
        );
        *lock(&shared.limits) = config.security.target;
        if !config.mark_reconnect && !config.security.lines.is_empty() {
            let mut term = lock(&terminal);
            for line in &config.security.lines {
                term.advance(format!("\x1b[0;90m{line}\x1b[0m\r\n").as_bytes());
            }
        }
        {
            let mut logs = lock(&shared.log);
            // The one before it no longer notes anything.
            logs.owner = shared.serial;
            if config.mark_reconnect
                && let Some(log) = logs.log.as_mut()
            {
                log.note("reconnecting");
            }
        }
        // A desktop's prompts take passwords: no `~` escapes in them.
        // Nor in a local shell (as FeroSSH): no connection to control.
        let escape = if config.profile.kind.is_desktop() || config.profile.kind == Kind::Local {
            None
        } else {
            config.escape
        };
        let can_break = matches!(config.profile.kind, Kind::Serial | Kind::Telnet);
        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let task_term = terminal.clone();
        let task_shared = shared.clone();
        runtime.spawn(async move {
            let status = tokio::select! {
                r = run(&config, secrets, &task_term, &task_shared, rx, cols, rows) => match r {
                    Ok(msg) => Status::Closed(msg),
                    Err(Failure::Dropped(m)) => Status::Lost(m),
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
            escape,
            can_break,
            escapes: Mutex::default(),
            link: None,
            text: false,
            _cancel: cancel_tx,
        }
    }

    /// Play a recording in a terminal of this size: no connection; Space
    /// pauses, Left and Right seek 5 seconds, Up and Down change the
    /// speed, Home starts over.
    pub fn play(
        runtime: &tokio::runtime::Handle,
        recording: Recording,
        settings: TerminalSettings,
        cols: u16,
        rows: u16,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let (cols, rows) = (cols.max(2), rows.max(1));
        let terminal = Arc::new(Mutex::new(Terminal::new(cols, rows, settings)));
        let shared = Shared::new(Arc::new(wake), None, Vec::new(), SessionLog::default());
        *lock(&shared.title) = Some(format!("▶ {}", recording.title));
        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (task_term, task_shared) = (terminal.clone(), shared.clone());
        runtime.spawn(async move {
            tokio::select! {
                () = player(recording, &task_term, &task_shared, rx) => {}
                _ = cancel_rx => {}
            }
            task_shared.set_status(Status::Closed("closed".into()));
        });
        Self {
            terminal,
            shared,
            cmd: tx,
            size: Mutex::new((cols, rows)),
            escape: None,
            can_break: false,
            escapes: Mutex::default(),
            link: None,
            text: false,
            _cancel: cancel_tx,
        }
    }

    /// A tab that shows only what FeroShell writes into it (the diff tab
    /// of Session › Coding agents › Show what changed here): no host, no
    /// task; what is typed there comes back through [`TextKeys`] and goes
    /// nowhere else. `status` is its status line.
    pub fn text(
        title: &str,
        status: &str,
        settings: TerminalSettings,
        cols: u16,
        rows: u16,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> (Self, TextKeys) {
        let (cols, rows) = (cols.max(2), rows.max(1));
        let terminal = Arc::new(Mutex::new(Terminal::new(cols, rows, settings)));
        let shared = Shared::new(Arc::new(wake), None, Vec::new(), SessionLog::default());
        *lock(&shared.title) = Some(title.to_owned());
        shared.set_status(Status::Connected(status.to_owned()));
        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel_tx, _) = oneshot::channel::<()>();
        let handle = Self {
            terminal,
            shared,
            cmd: tx,
            size: Mutex::new((cols, rows)),
            escape: None,
            can_break: false,
            escapes: Mutex::default(),
            link: None,
            text: true,
            _cancel: cancel_tx,
        };
        (handle, TextKeys(rx))
    }

    /// What is typed into a saved remote desktop's tab from now on (its
    /// prompts), instead of the connection under it.
    pub fn desktop_keys(&self) -> TextKeys {
        let (tx, rx) = mpsc::unbounded_channel();
        *lock(&self.shared.desktop_keys) = Some(tx);
        TextKeys(rx)
    }

    /// A text tab's status line ([`SessionHandle::text`]).
    pub fn set_text_status(&self, status: &str) {
        self.shared.set_status(Status::Connected(status.to_owned()));
    }

    /// The host key the server was accepted with, for the connection
    /// log: "ssh-ed25519 SHA256:…" or "host certificate: CA …, key ID …";
    /// empty before the login.
    pub fn host_key(&self) -> String {
        lock(&self.shared.host_key).clone()
    }

    /// The jump host being connected or authenticated with, while that
    /// happens.
    pub fn hop(&self) -> Option<Hop> {
        lock(&self.shared.hop).clone()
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

    /// The terminal's log, kept across reconnects.
    pub fn log_arc(&self) -> SessionLog {
        self.shared.log.clone()
    }

    /// Where the terminal is being logged to, if it is.
    pub fn log_path(&self) -> Option<PathBuf> {
        self.file_path(LogSlot::Log)
    }

    /// Where the terminal's log or recording goes, if one runs. A tmux
    /// window tab's log is its pane's.
    pub fn file_path(&self, which: LogSlot) -> Option<PathBuf> {
        let mut logs = lock(&self.shared.log);
        match self.pane_log(which) {
            Some(p) => logs.panes.get(&p),
            None => logs.slot(which).as_ref(),
        }
        .map(|l| l.path().to_owned())
    }

    /// The pane whose own log [`LogSlot::Log`] means for this terminal: a
    /// tmux window tab's pane.
    fn pane_log(&self, which: LogSlot) -> Option<PaneId> {
        (which == LogSlot::Log).then_some(self.link?.1)
    }

    /// Start writing the log `sink`; a log already running is closed
    /// first. Returns the path of the log closed.
    pub fn set_log(&self, sink: Option<LogSink>) -> Option<PathBuf> {
        self.set_file(LogSlot::Log, sink)
    }

    /// Start or stop the log or recording; returns the path of the one
    /// closed.
    pub fn set_file(&self, which: LogSlot, sink: Option<LogSink>) -> Option<PathBuf> {
        let mut logs = lock(&self.shared.log);
        let old = match self.pane_log(which) {
            Some(p) => match sink {
                Some(s) => logs.panes.insert(p, s),
                None => logs.panes.remove(&p),
            },
            None => std::mem::replace(logs.slot(which), sink),
        };
        drop(logs);
        old.map(LogSink::close)
    }

    /// A write error of a running log or recording (it has stopped then).
    pub fn log_error(&self) -> Option<(LogSlot, String)> {
        let pane = self.pane_log(LogSlot::Log);
        let mut logs = lock(&self.shared.log);
        if let Some(e) = pane
            .and_then(|p| logs.panes.get(&p))
            .and_then(LogSink::error)
        {
            return Some((LogSlot::Log, e));
        }
        [LogSlot::Log, LogSlot::Recording]
            .into_iter()
            .filter(|w| pane.is_none() || *w != LogSlot::Log)
            .find_map(|w| {
                logs.slot(w)
                    .as_ref()
                    .and_then(LogSink::error)
                    .map(|e| (w, e))
            })
    }

    /// Everything the terminal holds, scrollback first, as text lines.
    pub fn all_text_lines(&self) -> Vec<String> {
        self.terminal().all_text_lines()
    }

    /// Current connection state.
    #[must_use]
    pub fn status(&self) -> Status {
        if let Some((w, _)) = self.link
            && lock(&self.shared.tmux)
                .as_ref()
                .is_none_or(|v| v.window(w).is_none())
        {
            return Status::Closed("tmux window closed".into());
        }
        lock(&self.shared.status).clone()
    }

    /// The open question, if any, with an id that changes per question.
    #[must_use]
    pub fn prompt(&self) -> Option<(u64, Prompt)> {
        // The connection's questions are asked in its own (hidden) tab.
        if self.link.is_some() {
            return None;
        }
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

    /// Window title set by the server (sanitised), if any. For a tmux
    /// window, as FeroSSH: the name given to the window (`rename-window`,
    /// here or elsewhere), else the title its program set, else tmux's
    /// automatic name (the program running).
    #[must_use]
    pub fn title(&self) -> Option<String> {
        if let Some((w, pane)) = self.link {
            let view = lock(&self.shared.tmux);
            let window = view.as_ref().and_then(|v| v.window(w))?;
            if window.named {
                return Some(window.name.clone());
            }
            let pane = window.active_pane.unwrap_or(pane);
            let titles = lock(&self.shared.pane_titles);
            return window_title(window, titles.get(&pane).map(String::as_str));
        }
        lock(&self.shared.title).clone()
    }

    /// The coding agent this tmux window pane runs (its window is marked
    /// `@ferossh-agent`), if it is one.
    #[must_use]
    pub fn tmux_agent(&self) -> Option<String> {
        let (w, _) = self.link?;
        lock(&self.shared.tmux).as_ref()?.window(w)?.agent.clone()
    }

    /// The git worktree of the agent this tmux window pane runs, and the
    /// window, if it has one (`@ferossh-worktree`).
    #[must_use]
    pub fn tmux_worktree(&self) -> Option<(WindowId, crate::worktree::Worktree)> {
        let (w, _) = self.link?;
        let v = lock(&self.shared.tmux)
            .as_ref()?
            .window(w)?
            .worktree
            .clone()?;
        Some((w, v))
    }

    /// When this terminal (a tmux window pane: its pane) last printed
    /// something.
    #[must_use]
    pub fn last_output(&self) -> Option<Instant> {
        lock(&self.shared.last_output)
            .get(&self.link.map(|(_, p)| p))
            .copied()
    }

    /// The screen's lines as text (no scrollback).
    #[must_use]
    pub fn screen_lines(&self) -> Vec<String> {
        self.terminal().screen_lines()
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

    /// What the security rules forbid on this connection.
    #[must_use]
    pub fn limits(&self) -> crate::security::Policy {
        *lock(&self.shared.limits)
    }

    /// The notifications programs asked for (OSC 9, OSC 777) since the
    /// last call, from the shell and every tmux pane.
    #[must_use]
    pub fn take_notes(&self) -> Vec<crate::shell::Note> {
        lock(&self.shared.scanners)
            .values_mut()
            .flat_map(crate::shell::Scanner::take_notes)
            .collect()
    }

    /// `true` once after the terminal rang the bell.
    #[must_use]
    pub fn take_bell(&self) -> bool {
        self.shared.bell.swap(false, Ordering::Relaxed)
    }

    /// Keeps the shell's output for [`Self::take_tap`] (`true`), or
    /// stops (`false`).
    pub fn set_tap(&self, on: bool) {
        *lock(&self.shared.tap) = on.then(Vec::new);
    }

    /// Whether the shell's output is kept for [`Self::take_tap`].
    #[must_use]
    pub fn tapped(&self) -> bool {
        lock(&self.shared.tap).is_some()
    }

    /// How many keys the user typed into the shell so far.
    #[must_use]
    pub fn keys_typed(&self) -> u64 {
        self.shared.keys_typed.load(Ordering::Relaxed)
    }

    /// The shell's output since the last call, while tapped.
    #[must_use]
    pub fn take_tap(&self) -> Vec<u8> {
        lock(&self.shared.tap)
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Writes `text` into the terminal here only: not sent, logged or
    /// tapped (a script's own messages).
    pub fn show_local(&self, text: &str) {
        let mut t = lock(&self.terminal);
        t.advance(text.as_bytes());
        // A query in it is answered to nobody. (The host's own output
        // has its answers taken as it is fed, under this lock.)
        let _ = t.take_responses();
    }
    /// The tmux session in control mode, if any.
    #[must_use]
    pub fn tmux(&self) -> Option<TmuxView> {
        if self.link.is_some() {
            return None;
        }
        lock(&self.shared.tmux).clone()
    }

    /// The tmux session this connection is in control mode with, also
    /// from a window's pane ([`Self::tmux`] is only the gateway's).
    #[must_use]
    pub fn tmux_any(&self) -> Option<TmuxView> {
        lock(&self.shared.tmux).clone()
    }

    /// The tmux window this pane shows, when it is one.
    #[must_use]
    pub fn tmux_link(&self) -> Option<WindowId> {
        self.link.map(|(w, _)| w)
    }

    /// The tmux pane this pane shows, if it is one.
    #[must_use]
    pub fn tmux_pane_link(&self) -> Option<PaneId> {
        self.link.map(|(_, p)| p)
    }

    /// The tmux window this pane shows, when tmux has split it into more
    /// than one pane (another client did, or an older FeroSSH): it is
    /// then shown in tmux's own layout.
    #[must_use]
    pub fn tmux_split_window(&self) -> Option<TmuxWindow> {
        let (w, _) = self.link?;
        let tmux = lock(&self.shared.tmux);
        let window = tmux.as_ref()?.window(w)?;
        (window.layout.as_ref()?.panes().len() > 1).then(|| window.clone())
    }

    /// Forget the size last sent, so the next [`TermIo::resize`] sends it
    /// again (after tmux's layout sized the window).
    ///
    /// [`TermIo::resize`]: crate::view::TermIo::resize
    pub fn forget_size(&self) {
        *lock(&self.size) = (0, 0);
    }

    /// Whether `other` is a pane on the same connection (the gateway or
    /// another of its windows).
    #[must_use]
    pub fn same_connection(&self, other: &SessionHandle) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// The windows opened with [`TmuxCmd::NewWindowFor`] since the last
    /// call: (token, window).
    #[must_use]
    pub fn take_tmux_created(&self) -> Vec<(u64, WindowId)> {
        std::mem::take(&mut *lock(&self.shared.tmux_created))
    }

    /// Window `window` of this connection's tmux session as a pane of its
    /// own, sharing the connection (FeroShell layout): typing goes to the
    /// window's pane, a resize sizes the window, and it reads as closed
    /// once the window is gone. `None` until tmux has shown its pane.
    #[must_use]
    pub fn tmux_window(&self, window: WindowId) -> Option<SessionHandle> {
        let pane = lock(&self.shared.tmux)
            .as_ref()?
            .window(window)?
            .layout
            .as_ref()?
            .panes()
            .first()
            .copied()?;
        let terminal = lock(&self.shared.panes).get(&pane)?.clone();
        let size = {
            let t = lock(&terminal);
            (
                u16::try_from(t.cols()).unwrap_or(80),
                u16::try_from(t.rows()).unwrap_or(24),
            )
        };
        let (cancel, _) = oneshot::channel();
        Some(SessionHandle {
            terminal,
            shared: self.shared.clone(),
            cmd: self.cmd.clone(),
            size: Mutex::new(size),
            escape: None,
            can_break: false,
            escapes: Mutex::default(),
            link: Some((window, pane)),
            text: false,
            _cancel: cancel,
        })
    }

    /// The tmux session to reattach after a reconnect, if control mode was
    /// active when the connection ended.
    #[must_use]
    pub fn tmux_session(&self) -> Option<TmuxTarget> {
        lock(&self.shared.tmux_session).clone()
    }

    /// The shell's working directory, as it last reported it (OSC 7); for
    /// a tmux pane when `pane` is given.
    #[must_use]
    pub fn cwd(&self, pane: Option<PaneId>) -> Option<crate::shell::Cwd> {
        let pane = pane.or(self.link.map(|(_, p)| p));
        // A shell that does not report it: its prompt on the cursor's line.
        let terminal = match pane {
            Some(p) => lock(&self.shared.panes).get(&p).cloned(),
            None => Some(self.terminal.clone()),
        };
        let line = terminal.map(|t| {
            let t = lock(&t);
            let row = i32::try_from(t.cursor().0).unwrap_or(0);
            crate::selection::Selection {
                anchor: crate::selection::GridPoint { line: row, col: 0 },
                head: crate::selection::GridPoint {
                    line: row,
                    col: t.grid_columns().saturating_sub(1),
                },
            }
            .text(&t)
        });
        let mut scanners = lock(&self.shared.scanners);
        let s = scanners.entry(pane).or_default();
        if let Some(line) = line {
            s.see_line(&line);
        }
        s.cwd().cloned()
    }

    /// A tmux pane, for drawing and typing.
    #[must_use]
    pub fn tmux_pane(&self, pane: PaneId) -> Option<PaneIo> {
        let terminal = lock(&self.shared.panes).get(&pane)?.clone();
        Some(PaneIo {
            pane,
            terminal,
            cmd: self.cmd.clone(),
            shared: self.shared.clone(),
        })
    }

    /// Session › tmux › Attach tmux: start tmux in control mode in this
    /// shell, attached to the profile's tmux session or `main` (made if
    /// missing), as the user would type it. Nothing in control mode
    /// already or on a full-screen program (the line would go to it).
    pub fn attach_tmux(&self, profile: &Profile) -> Result<(), &'static str> {
        if self.tmux().is_some() {
            return Err("This tab is already attached to tmux");
        }
        if !matches!(self.status(), Status::Connected(_)) {
            return Err("Attach tmux needs a connected shell");
        }
        if self.full_screen() {
            return Err("A full-screen program is running; leave it first, then Attach tmux");
        }
        let line = profile
            .tmux_command()
            .unwrap_or_else(|| "tmux -CC new-session -A -s main".to_owned());
        self.type_at_prompt(&line);
        Ok(())
    }

    /// Session › Coding agents › Start … in tmux, from a shell outside
    /// tmux: the agent starts in tmux session `agents` (made if missing),
    /// which this shell then attaches in control mode
    /// ([`crate::coding_agents::start_line`]).
    pub fn start_agent_here(
        &self,
        command: &str,
        worktree: Option<&crate::worktree::Worktree>,
    ) -> Result<(), &'static str> {
        if self.tmux().is_some() || self.link.is_some() {
            return Err("This tab is already attached to tmux");
        }
        if !matches!(self.status(), Status::Connected(_)) {
            return Err("Starting a coding agent needs a connected shell");
        }
        if self.full_screen() {
            return Err("A full-screen program is running; leave it first, then start the agent");
        }
        self.type_at_prompt(&crate::coding_agents::start_line(command, worktree));
        Ok(())
    }

    /// A full-screen program runs in the shell (the alternate screen).
    fn full_screen(&self) -> bool {
        self.terminal()
            .term()
            .mode()
            .contains(fero_core::term::alacritty_terminal::term::TermMode::ALT_SCREEN)
    }

    /// Type `line` at the shell's prompt and press Enter, as the user
    /// would.
    fn type_at_prompt(&self, line: &str) {
        // Ctrl+U first: whatever was half typed at the prompt goes.
        let mut bytes = vec![0x15];
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\r');
        self.send(bytes);
    }

    /// Edit › Stop following at a match for the shell (`None`) or a tmux
    /// pane of this tab; `None` stops watching.
    pub fn set_stop_at(
        &self,
        pane: Option<PaneId>,
        stop: Option<Arc<crate::highlight::Highlighter>>,
    ) {
        set_stop_at(&self.shared, pane.or(self.link.map(|(_, p)| p)), stop);
    }

    /// The pattern set with [`SessionHandle::set_stop_at`].
    #[must_use]
    pub fn stop_pattern(&self, pane: Option<PaneId>) -> Option<String> {
        lock(&self.shared.stop_at)
            .get(&pane.or(self.link.map(|(_, p)| p)))
            .and_then(|h| h.pattern().map(str::to_owned))
    }

    /// Edit › Clear scrollback for the shell (`None`) or a tmux pane, also
    /// in tmux.
    pub fn clear_scrollback(&self, pane: Option<PaneId>) {
        let pane = pane.or(self.link.map(|(_, p)| p));
        match pane.and_then(|p| lock(&self.shared.panes).get(&p).cloned()) {
            Some(t) => {
                lock(&t).clear_scrollback();
                if let Some(p) = pane {
                    self.tmux_command(TmuxCmd::ClearHistory(p));
                }
            }
            None => self.terminal().clear_scrollback(),
        }
    }

    /// Messages to read in a dialog (sharing tmux sessions).
    pub fn take_tells(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.shared.tells))
    }

    /// Whether this tab's tmux control mode joined someone's session:
    /// watching (`Some(false)`) or to type along (`Some(true)`).
    #[must_use]
    pub fn tmux_joined(&self) -> Option<bool> {
        lock(&self.shared.tmux)
            .as_ref()
            .and(lock(&self.shared.sharing).joined)
    }

    /// Type `line` at the shell: now, or after detaching when in control
    /// mode (the shell's input is tmux's then).
    fn type_line(&self, line: String) -> Result<(), &'static str> {
        if !matches!(self.status(), Status::Connected(_)) {
            return Err("This needs a connected shell");
        }
        // Ctrl+U first: whatever was half typed at the prompt goes.
        let mut bytes = vec![0x15];
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\r');
        if lock(&self.shared.tmux).is_some() {
            lock(&self.shared.sharing).after_detach = Some(bytes);
            let _ = self.cmd.send(Cmd::Tmux(TmuxCmd::Detach));
            return Ok(());
        }
        if self
            .terminal()
            .term()
            .mode()
            .contains(fero_core::term::alacritty_terminal::term::TermMode::ALT_SCREEN)
        {
            return Err("A full-screen program is running; leave it first");
        }
        self.send(bytes);
        Ok(())
    }

    /// Session › tmux › Share this session, for other accounts: session
    /// `name` on this account's shared tmux server (started if needed),
    /// open to `accounts` (valid account names) once tmux's version says
    /// it can keep the promise: read-only unless `can_type`.
    ///
    /// # Errors
    ///
    /// Why nothing was typed.
    pub fn share_tmux(
        &self,
        name: &str,
        accounts: Vec<String>,
        can_type: bool,
    ) -> Result<(), &'static str> {
        if self.tmux_joined().is_some() {
            return Err("This tab joined someone else's tmux session: it cannot share it");
        }
        if accounts.is_empty() {
            return Err("No accounts to share with");
        }
        {
            let mut sh = lock(&self.shared.sharing);
            sh.share = Some(ShareAsked {
                accounts,
                can_type,
                at: Instant::now(),
            });
            sh.join = None;
        }
        let r = self.type_line(tmux::share::share_line(name));
        if r.is_err() {
            lock(&self.shared.sharing).share = None;
        }
        r
    }

    /// Session › tmux › Join a shared session: watch (or, with
    /// `can_type`, join to type) session `session` (tmux's most recent for
    /// `None`) that account `owner` shares, or of this account's own tmux
    /// for `None`. `owner` must be a valid account name.
    ///
    /// # Errors
    ///
    /// Why nothing was typed.
    pub fn join_tmux(
        &self,
        owner: Option<&str>,
        session: Option<&str>,
        can_type: bool,
    ) -> Result<(), &'static str> {
        {
            let mut sh = lock(&self.shared.sharing);
            sh.join = Some((can_type, Instant::now()));
            sh.share = None;
        }
        let r = self.type_line(tmux::share::join_line(owner, session, can_type));
        if r.is_err() {
            lock(&self.shared.sharing).join = None;
        }
        r
    }

    /// Ask tmux to do something (control mode only).
    pub fn tmux_command(&self, c: TmuxCmd) {
        if lock(&self.shared.tmux).is_some() {
            let _ = self.cmd.send(Cmd::Tmux(c));
        }
    }

    /// Send bytes to the shell (keyboard input, paste). Jumps back to the
    /// live screen, as terminals do when you type. Ignored in tmux control
    /// mode: the shell's input is tmux's command channel then.
    pub fn send(&self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        if let Some((_, pane)) = self.link {
            self.terminal().scroll_to_bottom();
            let _ = self.cmd.send(Cmd::Keys(pane, bytes));
            return;
        }
        let mut bytes = bytes;
        let left_command = {
            let mut esc = lock(&self.escapes);
            // A paste while the `~C` line is open leaves it, unrun.
            let open = esc.in_command();
            if open {
                esc.cancel();
            }
            // A held escape character goes first, as ssh would send it.
            if esc.take_pending()
                && let Some(e) = self.escape
            {
                bytes.insert(0, e);
            }
            esc.sent(&bytes);
            open
        };
        if left_command {
            self.echo("\r\n");
        }
        self.send_raw(bytes);
    }

    /// Bytes for the shell that do not count as typed text (mouse reports).
    fn send_raw(&self, bytes: Vec<u8>) {
        if let Some((_, pane)) = self.link {
            if !bytes.is_empty() {
                let _ = self.cmd.send(Cmd::Keys(pane, bytes));
            }
            return;
        }
        if bytes.is_empty()
            || !matches!(self.status(), Status::Connected(_))
            || self.tmux().is_some()
        {
            return;
        }
        if !self.text {
            self.terminal().scroll_to_bottom();
        }
        let _ = self.cmd.send(Cmd::Input(bytes));
    }

    /// A key the user typed into the shell: read for escape sequences
    /// first (`~.`, `~C`, `~#`, `~?`), then sent as `bytes`.
    pub fn typed(&self, typed: crate::escape::Typed, bytes: Vec<u8>) {
        use crate::escape::Outcome;
        self.shared.keys_typed.fetch_add(1, Ordering::Relaxed);
        // Escapes belong to the shell; in tmux control mode, or when not
        // connected, keys go their usual way.
        if self.link.is_some()
            || self.tmux().is_some()
            || !matches!(self.status(), Status::Connected(_))
        {
            self.send(bytes);
            return;
        }
        let outcome = lock(&self.escapes).key(self.escape, typed);
        let e = self.escape.unwrap_or(b'~');
        match outcome {
            Outcome::Pass => self.send(bytes),
            Outcome::Taken => {}
            Outcome::EscapeThenPass => {
                let mut b = vec![e];
                b.extend(bytes);
                self.send(b);
            }
            Outcome::SendEscape => self.send(vec![e]),
            Outcome::Echo(t) => self.echo(&t),
            Outcome::Run(x) => self.run_escape(x),
            Outcome::Command(line) => self.run_command(&line),
        }
    }

    /// Shows `text` in the terminal without sending it (ssh's own output).
    fn echo(&self, text: &str) {
        {
            let mut t = self.terminal();
            t.scroll_to_bottom();
            t.advance(text.as_bytes());
        }
        (self.shared.wake)();
    }

    /// File › Disconnect: end this terminal's shell (the connection too
    /// when no other terminal shares it).
    pub fn disconnect(&self) {
        let _ = self.cmd.send(Cmd::HangUp);
    }

    fn run_escape(&self, x: crate::escape::Escape) {
        use crate::escape::{Escape, help, shown};
        let e = shown(self.escape.unwrap_or(b'~'));
        match x {
            Escape::Disconnect => {
                self.echo(&format!("{e}.\r\n"));
                let _ = self.cmd.send(Cmd::Disconnect);
            }
            Escape::Help => self.echo(&format!("{e}?{}", help(&e))),
            Escape::Forwards => {
                let mut out = format!("{e}#\r\nThe forwards of this connection:\r\n");
                let list = self.forwards();
                if list.is_empty() {
                    out.push_str("  (none)\r\n");
                }
                for f in list {
                    let state = match &f.state {
                        crate::forwards::FwdState::Starting => "starting".to_owned(),
                        crate::forwards::FwdState::Listening(_) => "listening".to_owned(),
                        crate::forwards::FwdState::Failed(why) => format!("failed: {why}"),
                        crate::forwards::FwdState::Stopped => "stopped".to_owned(),
                    };
                    let state = fero_core::sanitize::single_line(&state);
                    out.push_str(&format!(
                        "  {}  {state}, {} open, {} so far\r\n",
                        f.forward, f.open, f.total
                    ));
                }
                self.echo(&out);
            }
            Escape::CommandLine => self.echo(&format!("{e}C\r\nssh> ")),
            Escape::Unsupported('B') if self.can_break => {
                self.echo(&format!("{e}B\r\n"));
                let _ = self.cmd.send(Cmd::Break);
            }
            Escape::Unsupported(c) => {
                let c = if c.is_control() {
                    format!("^{}", char::from((c as u8) + 0x40))
                } else {
                    c.to_string()
                };
                self.echo(&format!(
                    "{e}{c}\r\n{e}{c} is not supported in FeroShell ({e}? lists what is).\r\n"
                ));
            }
        }
    }

    fn run_command(&self, line: &str) {
        use crate::escape::{COMMAND_HELP, CommandLine, parse_command};
        match parse_command(line) {
            CommandLine::Nothing => self.echo("\r\n"),
            CommandLine::Help => self.echo(COMMAND_HELP),
            CommandLine::Add(f) => {
                self.forward_command(FwdCmd::Add(f));
                self.echo("\r\nForwarding port.\r\n");
            }
            CommandLine::Cancel(c) => {
                let found = self.forwards().into_iter().find(|f| c.matches(&f.forward));
                match found {
                    Some(f) => {
                        self.forward_command(FwdCmd::Remove(f.id));
                        self.echo("\r\nCanceled forwarding.\r\n");
                    }
                    None => self.echo("\r\nUnknown port forwarding.\r\n"),
                }
            }
            CommandLine::Bad(why) => self.echo(&format!("\r\n{why}\r\n")),
        }
    }

    /// A handle that types into this shell, for broadcasting input from
    /// another terminal.
    #[must_use]
    pub fn shell_io(&self) -> ShellIo {
        ShellIo {
            terminal: self.terminal.clone(),
            shared: self.shared.clone(),
            cmd: self.cmd.clone(),
        }
    }

    /// The port forwards of this connection.
    #[must_use]
    pub fn forwards(&self) -> Vec<ForwardInfo> {
        lock(&self.shared.forwards).clone()
    }

    /// Whether this session reached the shell at some point.
    pub fn was_connected(&self) -> bool {
        self.shared.was_connected.load(Ordering::Relaxed)
    }

    /// The forwards added to the tab (not saved with the session, not
    /// stopped by hand) that a reconnect brings back. A session that
    /// never connected passes on the ones it was given.
    pub fn carried_forwards(&self) -> Vec<Forward> {
        if !self.was_connected() {
            return self.shared.extra_forwards.clone();
        }
        self.forwards()
            .into_iter()
            .filter(|f| !f.saved && !f.paused)
            .map(|f| f.forward)
            .collect()
    }

    /// Add, stop, start or remove a forward (while connected).
    pub fn forward_command(&self, c: FwdCmd) {
        if matches!(self.status(), Status::Connected(_)) {
            let _ = self.cmd.send(Cmd::Forward(c));
        }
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

    /// Run `command` on a new exec channel of this connection (no new
    /// login, no PTY); the channel arrives on the returned receiver.
    pub fn open_exec(
        &self,
        command: String,
    ) -> oneshot::Receiver<Result<crate::remote::Channel, String>> {
        let (tx, rx) = oneshot::channel();
        if matches!(self.status(), Status::Connected(_)) {
            let _ = self.cmd.send(Cmd::Exec(command, tx));
        } else {
            let _ = tx.send(Err("the session is not connected".into()));
        }
        rx
    }

    /// A TCP connection from the server to `host:port` over this
    /// connection (a direct-tcpip channel, as a local forward opens), for
    /// a remote desktop; it arrives on the returned receiver.
    pub fn open_tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> oneshot::Receiver<Result<tokio::io::DuplexStream, String>> {
        let (tx, rx) = oneshot::channel();
        if matches!(self.status(), Status::Connected(_)) {
            let _ = self.cmd.send(Cmd::Tunnel(host.to_owned(), port, tx));
        } else {
            let _ = tx.send(Err("the session is not connected".into()));
        }
        rx
    }

    /// Opens exec channels on this connection for as long as it lives,
    /// without keeping it alive (for checks a transfer runs later).
    #[must_use]
    pub fn exec_opener(&self) -> ExecOpener {
        ExecOpener {
            cmd: self.cmd.downgrade(),
            shared: self.shared.clone(),
        }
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
        if let Some((window, _)) = self.link {
            let _ = self
                .cmd
                .send(Cmd::Tmux(TmuxCmd::ResizeWindow(window, cols, rows)));
            (self.shared.wake)();
            return;
        }
        if let Some(rec) = lock(&self.shared.log).recording.as_mut() {
            rec.resize(cols, rows);
        }
        let _ = self
            .cmd
            .send(Cmd::Resize(cols, rows, pixel_width, pixel_height));
        (self.shared.wake)();
    }
}

/// One tmux pane: its terminal, and typing into it.
pub struct PaneIo {
    pane: PaneId,
    terminal: Arc<Mutex<Terminal>>,
    cmd: mpsc::UnboundedSender<Cmd>,
    shared: Arc<Shared>,
}

/// Edit › Stop following at a match: set (or with `None`, clear) the
/// pattern of one terminal (`None`: the shell, else a tmux pane).
fn set_stop_at(
    shared: &Shared,
    pane: Option<PaneId>,
    stop: Option<Arc<crate::highlight::Highlighter>>,
) {
    let mut all = lock(&shared.stop_at);
    match stop {
        Some(s) => {
            all.insert(pane, s);
        }
        None => {
            all.remove(&pane);
        }
    }
}

/// A stop rule's hit in one terminal (`None`: the shell, else a tmux pane).
fn take_stop(shared: &Shared, pane: Option<PaneId>) -> Option<(crate::shell::StopHit, u64)> {
    let mut scanners = lock(&shared.scanners);
    let s = scanners.get_mut(&pane)?;
    let hit = s.take_stop()?;
    Some((hit, s.lines()))
}

impl crate::view::TermIo for PaneIo {
    fn terminal(&self) -> MutexGuard<'_, Terminal> {
        lock(&self.terminal)
    }

    fn take_stop(&self) -> Option<(crate::shell::StopHit, u64)> {
        take_stop(&self.shared, Some(self.pane))
    }

    fn stop_at(&self) -> Option<Arc<crate::highlight::Highlighter>> {
        lock(&self.shared.stop_at).get(&Some(self.pane)).cloned()
    }

    fn send(&self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            lock(&self.terminal).scroll_to_bottom();
            let _ = self.cmd.send(Cmd::Keys(self.pane, bytes));
        }
    }

    /// tmux decides pane sizes (see [`TmuxCmd::Resize`]).
    fn resize(&self, _cols: u16, _rows: u16, _pw: u32, _ph: u32) {}

    fn send_key(&self, key: crate::input::Key, mods: crate::input::Mods, encoded: Vec<u8>) {
        match crate::input::tmux_key_name(key, mods) {
            Some(name) => {
                lock(&self.terminal).scroll_to_bottom();
                let _ = self.cmd.send(Cmd::KeyName(self.pane, name, encoded));
            }
            None => self.send(encoded),
        }
    }
}

/// Types into a session's shell (see [`SessionHandle::shell_io`]).
pub struct ShellIo {
    terminal: Arc<Mutex<Terminal>>,
    shared: Arc<Shared>,
    cmd: mpsc::UnboundedSender<Cmd>,
}

impl crate::view::TermIo for ShellIo {
    fn terminal(&self) -> MutexGuard<'_, Terminal> {
        lock(&self.terminal)
    }

    fn send(&self, bytes: Vec<u8>) {
        if bytes.is_empty()
            || !matches!(*lock(&self.shared.status), Status::Connected(_))
            || lock(&self.shared.tmux).is_some()
        {
            return;
        }
        lock(&self.terminal).scroll_to_bottom();
        let _ = self.cmd.send(Cmd::Input(bytes));
    }

    /// Never drawn, so never resized.
    fn resize(&self, _cols: u16, _rows: u16, _pw: u32, _ph: u32) {}
}

impl crate::view::TermIo for SessionHandle {
    fn terminal(&self) -> MutexGuard<'_, Terminal> {
        SessionHandle::terminal(self)
    }

    fn take_stop(&self) -> Option<(crate::shell::StopHit, u64)> {
        take_stop(&self.shared, self.link.map(|(_, p)| p))
    }

    fn stop_at(&self) -> Option<Arc<crate::highlight::Highlighter>> {
        lock(&self.shared.stop_at)
            .get(&self.link.map(|(_, p)| p))
            .cloned()
    }

    fn send(&self, bytes: Vec<u8>) {
        SessionHandle::send(self, bytes);
    }

    fn typed(&self, typed: crate::escape::Typed, bytes: Vec<u8>) {
        SessionHandle::typed(self, typed, bytes);
    }

    fn send_key(&self, key: crate::input::Key, mods: crate::input::Mods, encoded: Vec<u8>) {
        if let Some((_, pane)) = self.link {
            self.shared.keys_typed.fetch_add(1, Ordering::Relaxed);
            self.terminal().scroll_to_bottom();
            let _ = self.cmd.send(match crate::input::tmux_key_name(key, mods) {
                Some(name) => Cmd::KeyName(pane, name, encoded),
                None => Cmd::Keys(pane, encoded),
            });
            return;
        }
        SessionHandle::typed(self, crate::escape::Typed::of_key(key, &encoded), encoded);
    }

    fn send_mouse(&self, bytes: Vec<u8>) {
        self.send_raw(bytes);
    }

    fn resize(&self, cols: u16, rows: u16, pw: u32, ph: u32) {
        SessionHandle::resize(self, cols, rows, pw, ph);
    }
}

impl crate::agent_fwd::Asker for Shared {
    fn ask_sign(&self, q: crate::agent_fwd::Question) -> BoxFuture<'_, crate::agent_fwd::Decision> {
        Box::pin(async move {
            match self.ask(Prompt::AgentSign(q)).await {
                Answer::Sign(d) => d,
                // Closed or replaced: no.
                _ => crate::agent_fwd::Decision::Refuse,
            }
        })
    }
}

/// Asks the UI about unknown host keys.
struct UiHostKeys(Arc<Shared>, Option<TrustedKey>);

impl crate::remote::HostKeyAsker for UiHostKeys {
    fn confirm_unknown<'a>(
        &'a self,
        key: &'a UnknownHostKey,
        dns: &'a DnsVerdict,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            // Agreed to twice with Replace host key…: the very same key.
            if self.1.as_ref().is_some_and(|t| t.covers(key)) {
                return true;
            }
            matches!(
                self.0.ask(Prompt::HostKey(key.clone(), dns.clone())).await,
                Answer::HostKey(true)
            )
        })
    }
}

/// Asks the UI keyboard-interactive questions.
struct UiKbd {
    shared: Arc<Shared>,
    from_command: Option<Arc<CommandPassword>>,
    /// A security rule allows keys only: a hidden field asking for a
    /// password ends the login (a one-time code is still asked).
    keys_only: bool,
    /// The login was ended for that.
    refused: AtomicBool,
}

impl KbdInteractivePrompter for UiKbd {
    fn respond<'a>(
        &'a self,
        request: &'a KbdRequest,
    ) -> BoxFuture<'a, Option<Vec<Zeroizing<String>>>> {
        Box::pin(async move {
            if self.keys_only
                && request
                    .prompts
                    .iter()
                    .any(|p| !p.echo && crate::security::is_password_label(&p.prompt))
            {
                self.refused.store(true, Ordering::Relaxed);
                return None;
            }
            // A lone password prompt takes the password command's password
            // (once: a refused one is not sent again).
            let prompts: Vec<(String, bool)> = request
                .prompts
                .iter()
                .map(|p| (p.prompt.clone(), p.echo))
                .collect();
            if let Some(c) = &self.from_command
                && crate::passwordcmd::answers_kbd(&prompts)
                && let Some(pw) = c.take().await
            {
                return Some(vec![pw]);
            }
            match self
                .shared
                .ask(Prompt::KeyboardInteractive(request.clone()))
                .await
            {
                Answer::Responses(r) => Some(r),
                _ => None,
            }
        })
    }
}

/// Short words for the common network errors ("connection refused"
/// rather than "I/O error: Connection refused (os error 111)").
fn unreachable_text(e: &RemoteError) -> String {
    use std::io::ErrorKind as K;
    match e.io_kind() {
        Some(K::ConnectionRefused) => "connection refused".into(),
        Some(K::TimedOut) => "connection timed out".into(),
        Some(K::HostUnreachable) => "host unreachable".into(),
        Some(K::NetworkUnreachable | K::NetworkDown) => "network unreachable".into(),
        Some(K::ConnectionReset | K::ConnectionAborted | K::UnexpectedEof) => {
            "the connection was reset".into()
        }
        _ => e.to_string(),
    }
}

/// How the connection ended, once the worker has said so: a channel can
/// end (its stream closed with the connection) a moment before the
/// worker's word on why arrives. Without it a dropped connection looked
/// like a clean close, and was not reconnected.
async fn end_soon(session: &Session) -> Option<SessionEnd> {
    for _ in 0..20 {
        if let Some(end) = session.end_reason() {
            return Some(end);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    session.end_reason()
}

/// A write failed in an open session: a dropped connection if the
/// session says so.
fn broken(session: &Session, e: impl std::fmt::Display) -> Failure {
    match session.end_reason() {
        Some(end) if end.is_drop() => Failure::Dropped(end_text(&end)),
        _ => other(e),
    }
}

fn end_text(end: &SessionEnd) -> String {
    match end {
        SessionEnd::Lost(m) => format!("connection lost: {m}"),
        SessionEnd::ServerDisconnected { message, .. } if !message.is_empty() => {
            format!("connection lost: {message}")
        }
        _ => "connection lost".into(),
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
    if cfg.security.ask_first {
        let question = crate::security::confirm_question(
            &cfg.profile,
            cfg.jumps.as_deref().unwrap_or_default(),
        );
        if !matches!(
            shared.ask(Prompt::ConfirmConnect(question)).await,
            Answer::Allow(true)
        ) {
            return Ok("not connected: a security rule asked first, and the answer was no".into());
        }
    }
    match cfg.profile.kind {
        Kind::Serial => return direct::serial(&cfg.profile, terminal, shared, cmd).await,
        Kind::Local => {
            return direct::local(
                &cfg.profile,
                terminal,
                shared,
                cmd,
                cfg.start_dir.clone(),
                cols,
                rows,
            )
            .await;
        }
        Kind::Telnet => {
            return direct::telnet(&cfg.profile, terminal, shared, cmd, cols, rows).await;
        }
        _ => {}
    }
    let jumps = cfg.jumps.clone().map_err(Failure::Other)?;
    if cfg.profile.kind.is_desktop() {
        return desktop::run(cfg, &jumps, &secrets, shared, cmd).await;
    }
    let key = cfg
        .share
        .then(|| crate::connections::key(&cfg.profile, &jumps));
    // A connection to this host that is already up: another channel on it.
    // One being made by another terminal (started at the same time): wait
    // for it rather than logging in twice.
    let mut maker = None;
    let joined = loop {
        let Some(k) = key.as_ref() else { break None };
        match crate::connections::claim(k) {
            crate::connections::Claim::Join(session, lease) => break Some((session, lease)),
            crate::connections::Claim::Make(m) => {
                maker = Some(m);
                break None;
            }
            crate::connections::Claim::Wait(mut rx) => {
                shared.set_status(Status::Connecting);
                let _ = rx.changed().await;
            }
        }
    };
    let (mut session, mut lease, mut shared_conn) = if let Some((session, lease)) = joined {
        (session, Some(lease), true)
    } else {
        let session = login(cfg, &jumps, &secrets, shared).await?;
        let lease = maker.and_then(|m| m.register(&session));
        (session, lease, false)
    };

    if cfg.profile.kind == Kind::Mosh {
        return mosh::run(
            cfg, &jumps, terminal, shared, cmd, session, lease, cols, rows,
        )
        .await;
    }
    if matches!(cfg.profile.kind, Kind::Sftp | Kind::Tunnels) {
        return files_only(cfg, terminal, shared, cmd, session, lease, shared_conn).await;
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
    let tmux_profile = cfg.profile.tmux_command();
    // A new terminal on a host already open starts where that one is.
    let start = cfg
        .start_dir
        .as_deref()
        .filter(|_| cfg.reattach_tmux.is_none())
        .and_then(crate::shell::start_in);
    let agent = cfg.profile.forward_agent;
    if agent {
        let f = session.agent_forwarding(|| {
            crate::agent_fwd::Forwarding::new(
                format!("{}@{}", cfg.profile.user, cfg.profile.host),
                cfg.profile.allow_rsa_sha2,
                Arc::new(SystemAgent),
            )
        });
        let asker: Arc<dyn crate::agent_fwd::Asker> = shared.clone();
        f.add_asker(&asker);
    }
    let x11 = if cfg.profile.forward_x11 {
        let s = shared.clone();
        match session
            .x11_forwarding(|| crate::x11::X11Forwarding::from_env(Box::new(move |m| s.notice(m))))
        {
            Ok(x) => Some(x),
            Err(e) => {
                // The shell still starts, without X11.
                shared.notice(e.to_string());
                None
            }
        }
    } else {
        None
    };
    let command = tmux_profile.as_deref().or(start.as_deref());
    let channel = match session
        .open_with_agent(command, &pty, agent, x11.as_deref())
        .await
    {
        Ok(c) => c,
        // A shared connection that is still up refused another session
        // (sshd's MaxSessions, 10 by default; tinysshd takes one): this
        // terminal logs in on its own, and the ones that open next share
        // that login instead (as FeroSSH does).
        Err(_) if shared_conn && session.end_reason().is_none() => {
            drop(lease.take());
            let own = login(cfg, &jumps, &secrets, shared).await?;
            lease = key.clone().map(|k| crate::connections::replace(k, &own));
            session = own;
            shared_conn = false;
            if agent {
                let f = session.agent_forwarding(|| {
                    crate::agent_fwd::Forwarding::new(
                        format!("{}@{}", cfg.profile.user, cfg.profile.host),
                        cfg.profile.allow_rsa_sha2,
                        Arc::new(SystemAgent),
                    )
                });
                let asker: Arc<dyn crate::agent_fwd::Asker> = shared.clone();
                f.add_asker(&asker);
            }
            // No X11 on the new login: its display was set up on the old.
            session
                .open_with_agent(command, &pty, agent, None)
                .await
                .map_err(other)?
        }
        Err(e) => return Err(other(e)),
    };
    let summary = connected_summary(&session, shared, shared_conn);
    shared.set_status(Status::Connected(summary));
    let mut forwarder = Forwarder::new(
        session.clone(),
        shared.forwards.clone(),
        shared.wake.clone(),
    );
    // The profile's forwards belong to the terminal that made the
    // connection: a second one on it would find the ports taken.
    if !shared_conn {
        for f in &cfg.profile.forwards {
            forwarder.add(f.clone(), true);
        }
    }
    for f in &cfg.extra_forwards {
        forwarder.add(f.clone(), false);
    }

    let (mut reader, writer) = channel.split();
    if tmux_profile.is_none()
        && let Some(name) = &cfg.reattach_tmux
    {
        // Typed into the new shell, as the user did before. The name came
        // from tmux and is quoted for the shell.
        let line = format!("{}\r", name.command());
        writer.write(line.as_bytes()).await.map_err(other)?;
    }
    // Also for a profile's tmux command: control mode starts when tmux
    // announces it, so an error (no tmux on the server, a tmux too old for
    // control mode) shows as ordinary output in the tab.
    let mut demux = Demux::new();
    let mut ctl: Option<Controller> = None;
    let mut detached = false;
    let mut exit = None;
    let mut by_user = false;
    // Ended with the escape `~.`.
    let mut escaped = false;
    let mut hung_up = false;
    let mut zm = Zmodem::new();
    // The open ZMODEM question: (prompt id, answer).
    let mut zm_prompt: Option<(u64, oneshot::Receiver<Answer>)> = None;
    loop {
        let mut step: Option<ZmStep> = None;
        let zm_wait = zm.patience();
        let zm_more = zm.wants_more();
        tokio::select! {
            () = std::future::ready(()), if zm_more => step = Some(zm.more()),
            () = tokio::time::sleep(zm_wait.unwrap_or_default()), if zm_wait.is_some() => {
                step = Some(zm.timeout());
            }
            a = async { (&mut zm_prompt.as_mut().expect("guarded").1).await }, if zm_prompt.is_some() => {
                zm_prompt = None;
                step = Some(match a {
                    Ok(Answer::ZmodemReceive(dir)) => zm.receive(dir),
                    Ok(Answer::ZmodemSend(paths)) => zm.send(&paths),
                    _ => zm.decline("Declined."),
                });
            }
            ev = reader.next_event() => match ev {
                Some(ChannelEvent::Data(d)) => {
                    // ZMODEM watches the shell's output (not tmux control
                    // mode's), and finishes a transfer turned off part way.
                    step = Some(if ctl.is_none() && (cfg.zmodem.load(Ordering::Relaxed) || !zm.idle()) {
                        zm.on_server(&d)
                    } else {
                        ZmStep::output(d.to_vec())
                    });
                }
                Some(ChannelEvent::ExtendedData { data, .. }) => step = Some(ZmStep::output(data.to_vec())),
                Some(ChannelEvent::ExitStatus(s)) => exit = Some(s),
                Some(_) => {}
                None => break,
            },
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => {
                    if ctl.is_none() {
                        // During a transfer typing goes to it (Ctrl+C cancels).
                        match zm.on_input(&b) {
                            Some(st) => step = Some(st),
                            None => writer.write(&b).await.map_err(|e| broken(&session, e))?,
                        }
                    }
                }
                Some(Cmd::Keys(pane, b)) => {
                    if let Some(c) = &mut ctl
                        && may_type(shared)
                    {
                        c.send_keys(pane, &b);
                        writer.write(&c.take_output()).await.map_err(|e| broken(&session, e))?;
                    }
                }
                Some(Cmd::KeyName(pane, name, encoded)) => {
                    if let Some(c) = &mut ctl
                        && may_type(shared)
                    {
                        if !c.send_key(pane, &name) {
                            c.send_keys(pane, &encoded);
                        }
                        writer.write(&c.take_output()).await.map_err(|e| broken(&session, e))?;
                    }
                }
                Some(Cmd::Tmux(t)) => {
                    if let Some(c) = &mut ctl
                        && allowed_when_joined(shared, &t)
                    {
                        tmux_command(c, t);
                        writer.write(&c.take_output()).await.map_err(|e| broken(&session, e))?;
                    }
                }
                Some(Cmd::Resize(c, r, pw, ph)) => writer
                    .resize(u32::from(c), u32::from(r), pw, ph)
                    .await
                    .map_err(|e| broken(&session, e))?,
                Some(Cmd::Forward(c)) => forwarder.command(c),
                // Only serial consoles and Telnet send breaks.
                Some(Cmd::Break) => {}
                Some(Cmd::Disconnect) => {
                    by_user = true;
                    escaped = true;
                    let _ = writer.close().await;
                    break;
                }
                Some(Cmd::HangUp) => {
                    by_user = true;
                    hung_up = true;
                    let _ = writer.close().await;
                    break;
                }
                Some(Cmd::OpenSftp(reply)) => {
                    let r = session
                        .open_sftp()
                        .await
                        .map(Arc::new)
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                    (shared.wake)();
                }
                Some(Cmd::Exec(command, reply)) => {
                    let r = session
                        .open_exec(&command, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                }
                Some(Cmd::Tunnel(host, port, reply)) => {
                    let r = session
                        .open_tunnel_from(&host, port, "127.0.0.1", 0)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                }
                None => {
                    by_user = true;
                    let _ = writer.close().await;
                    break;
                }
            },
        }
        let Some(mut st) = step else { continue };
        for out in std::mem::take(&mut st.out) {
            let b = match out {
                // FeroShell's own line about a transfer: shown, not logged.
                ZmOut::Note(n) => {
                    lock(terminal).advance(n.as_bytes());
                    continue;
                }
                ZmOut::Output(b) => b,
            };
            for seg in demux.feed(&b) {
                match seg {
                    Segment::Terminal(bytes) => {
                        let responses = feed_terminal(terminal, shared, &bytes, None);
                        if !responses.is_empty() && ctl.is_none() {
                            writer
                                .write(&responses)
                                .await
                                .map_err(|e| broken(&session, e))?;
                        }
                    }
                    Segment::ControlStart => {
                        if let Some(log) = lock(&shared.log).log.as_mut() {
                            log.note("tmux control mode: tmux windows are not logged");
                        }
                        ctl = Some(start_control(terminal, shared, cfg));
                    }
                    Segment::Control(item) => {
                        if let Some(c) = &mut ctl {
                            for e in c.handle(item) {
                                tmux_event(c, shared, cfg, e);
                            }
                        }
                    }
                    Segment::ControlEnd => {
                        ctl = None;
                        detached = true;
                        if let Some(line) = end_control(terminal, shared) {
                            writer.write(&line).await.map_err(|e| broken(&session, e))?;
                        }
                    }
                }
            }
            if let Some(c) = &mut ctl {
                let out = c.take_output();
                if !out.is_empty() {
                    writer.write(&out).await.map_err(|e| broken(&session, e))?;
                }
            }
        }
        if !st.server.is_empty() {
            writer
                .write(&st.server)
                .await
                .map_err(|e| broken(&session, e))?;
        }
        if let Some(ask) = st.ask {
            zm_prompt = Some(shared.show(Prompt::Zmodem(ask)));
        }
        (shared.wake)();
    }
    if let Some((id, _)) = zm_prompt {
        shared.withdraw(id);
    }
    drop(forwarder);
    // The channel ended without an exit status and not because the tab
    // closed it: did the connection drop under it?
    if exit.is_none()
        && !by_user
        && let Some(end) = end_soon(&session).await
        && end.is_drop()
    {
        if ctl.is_some() {
            *lock(&shared.tmux) = None;
            lock(&shared.panes).clear();
            lock(&shared.pane_titles).clear();
        }
        return Err(Failure::Dropped(end_text(&end)));
    }
    // Others may still use the connection: only the last one closes it.
    if lease.as_ref().is_none_or(crate::connections::Lease::last) {
        let _ = session.disconnect().await;
    }
    drop(lease);
    if ctl.is_some() {
        // The connection ended in control mode: keep the session name for
        // a reconnect, drop the panes.
        *lock(&shared.tmux) = None;
        lock(&shared.panes).clear();
        lock(&shared.pane_titles).clear();
    }
    Ok(match exit {
        _ if escaped => "closed with the escape sequence".into(),
        _ if hung_up => "closed with File › Disconnect".into(),
        _ if detached && tmux_profile.is_some() => "tmux detached".into(),
        Some(0) => "the shell exited".into(),
        Some(s) => format!("the shell exited with status {s}"),
        None => "the connection was closed".into(),
    })
}

/// What the status line says about a connection just made (and the host
/// key it remembers for the tab).
fn connected_summary(session: &Session, shared: &Shared, shared_conn: bool) -> String {
    *lock(&shared.host_key) = {
        let n = session.negotiated();
        if n.host_cert.is_empty() {
            n.host_key_fingerprint.clone()
        } else {
            format!("host certificate: {}", n.host_cert)
        }
    };
    {
        let n = session.negotiated();
        let sandbox = match session.sandbox() {
            feroshell_ipc::Sandbox::On { .. } => " · sandboxed",
            feroshell_ipc::Sandbox::Off => " · no sandbox",
            feroshell_ipc::Sandbox::Failed { .. } | feroshell_ipc::Sandbox::Unsupported => "",
        };
        let joined = if shared_conn {
            " · shared connection"
        } else {
            ""
        };
        let old: Vec<&str> = [&n.kex, &n.cipher, &n.mac]
            .into_iter()
            .map(String::as_str)
            .filter(|a| fero_core::ssh::is_legacy(a))
            .collect();
        let legacy = if old.is_empty() {
            String::new()
        } else {
            format!(" · ⚠ older algorithms: {}", old.join(", "))
        };
        // The details go in a notice: the status line is short of room.
        let cert = if n.host_cert.is_empty() {
            ""
        } else {
            shared.notice(format!(
                "The server proved itself with a host certificate: {}.",
                n.host_cert
            ));
            " · host certificate"
        };
        format!(
            "{} · {} · {}{cert}{sandbox}{joined}{legacy}",
            n.kex, n.host_key, n.cipher
        )
    }
}

/// A file-transfer-only connection, once logged in: no shell is asked for
/// (an account limited to `internal-sftp` would end the connection with
/// it). The tab says so; SFTP and exec channels and the profile's forwards
/// are served until the tab closes or the connection drops.
/// What a tunnels-only tab shows: where it is logged in and its forwards
/// (their state is in the Forwards pane).
fn tunnels_text(p: &Profile, extra: &[Forward]) -> String {
    let mut text = format!(
        "\x1b[?25l\r\n  SSH tunnels only: no shell on {}@{}.\r\n",
        terminal_safe(&p.user),
        terminal_safe(&p.host)
    );
    let all: Vec<_> = p.forwards.iter().chain(extra).collect();
    if all.is_empty() {
        text.push_str("  No forwards yet: add them in Port forwards.\r\n");
    } else {
        text.push_str("  Forwards (their state is in Port forwards):\r\n");
        for f in all {
            text.push_str("    ");
            text.push_str(&terminal_safe(&f.to_string()));
            text.push_str("\r\n");
        }
    }
    text.push_str("  Close the tab to log out and stop them.\r\n");
    text
}

/// `s` without control characters, for text written to the terminal.
fn terminal_safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

async fn files_only(
    cfg: &SessionConfig,
    terminal: &Mutex<Terminal>,
    shared: &Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    session: Arc<Session>,
    lease: Option<crate::connections::Lease>,
    shared_conn: bool,
) -> Result<String, Failure> {
    let summary = connected_summary(&session, shared, shared_conn);
    let p = &cfg.profile;
    // SSH tunnels only (`ssh -N`): the server may run commands, there is
    // just no shell in the tab.
    let tunnels = p.kind == Kind::Tunnels;
    let text = if tunnels {
        shared.set_status(Status::Connected(format!("tunnels only · {summary}")));
        tunnels_text(p, &cfg.extra_forwards)
    } else {
        shared.set_status(Status::Connected(format!("file transfer only · {summary}")));
        format!(
            "\x1b[?25l\r\n  File transfer only: no shell on {}@{}.\r\n  The files are in File transfer. Close the tab to log out.\r\n",
            p.user, p.host
        )
    };
    feed_terminal(terminal, shared, text.as_bytes(), None);
    (shared.wake)();
    let mut forwarder = Forwarder::new(
        session.clone(),
        shared.forwards.clone(),
        shared.wake.clone(),
    );
    if !shared_conn {
        for f in &p.forwards {
            forwarder.add(f.clone(), true);
        }
    }
    for f in &cfg.extra_forwards {
        forwarder.add(f.clone(), false);
    }
    // Nothing to read from: look for a dropped connection now and then.
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut by_user = false;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if session.end_reason().is_some() {
                    break;
                }
            }
            c = cmd.recv() => match c {
                Some(Cmd::OpenSftp(reply)) => {
                    let r = session
                        .open_sftp()
                        .await
                        .map(Arc::new)
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                    (shared.wake)();
                }
                Some(Cmd::Exec(command, reply)) if tunnels => {
                    let r = session
                        .open_exec(&command, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                }
                // `internal-sftp` takes an exec channel for its own and
                // never answers: say no at once.
                Some(Cmd::Exec(_, reply)) => {
                    let _ = reply.send(Err(NO_COMMANDS.into()));
                }
                // A tunnel is not a command: SFTP-only connections open
                // them as their forwards do.
                Some(Cmd::Tunnel(host, port, reply)) => {
                    let r = session
                        .open_tunnel_from(&host, port, "127.0.0.1", 0)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = reply.send(r);
                }
                Some(Cmd::Forward(c)) => forwarder.command(c),
                Some(Cmd::Disconnect | Cmd::HangUp) | None => {
                    by_user = true;
                    break;
                }
                // Keys and sizes: no shell to send them to.
                Some(_) => {}
            },
        }
    }
    drop(forwarder);
    if !by_user
        && let Some(end) = end_soon(&session).await
        && end.is_drop()
    {
        return Err(Failure::Dropped(end_text(&end)));
    }
    if lease.as_ref().is_none_or(crate::connections::Lease::last) {
        let _ = session.disconnect().await;
    }
    drop(lease);
    Ok(if by_user {
        "logged out".into()
    } else {
        "the connection was closed".into()
    })
}

/// Feed terminal bytes; returns the terminal's answers (device attributes,
/// cursor reports) for the other side. Pane terminals don't set the title.
/// What a key does in the player.
#[derive(Debug, Clone, Copy, PartialEq)]
enum PlayKey {
    Pause,
    Seek(f64),
    Faster,
    Slower,
    Restart,
}

fn play_keys(bytes: &[u8]) -> Vec<PlayKey> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let (key, len) = if rest.starts_with(b"\x1b[C") || rest.starts_with(b"\x1bOC") {
            (Some(PlayKey::Seek(5.0)), 3)
        } else if rest.starts_with(b"\x1b[D") || rest.starts_with(b"\x1bOD") {
            (Some(PlayKey::Seek(-5.0)), 3)
        } else if rest.starts_with(b"\x1b[A") || rest.starts_with(b"\x1bOA") {
            (Some(PlayKey::Faster), 3)
        } else if rest.starts_with(b"\x1b[B") || rest.starts_with(b"\x1bOB") {
            (Some(PlayKey::Slower), 3)
        } else if rest.starts_with(b"\x1b[H") || rest.starts_with(b"\x1bOH") {
            (Some(PlayKey::Restart), 3)
        } else if rest[0] == b' ' {
            (Some(PlayKey::Pause), 1)
        } else {
            (None, 1)
        };
        out.extend(key);
        i += len;
    }
    out
}

fn clock(secs: f64) -> String {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let s = secs.max(0.0) as u64;
    format!("{}:{:02}", s / 60, s % 60)
}

/// Play `rec` into `terminal`, at its own pace, until the tab closes.
async fn player(
    rec: Recording,
    terminal: &Mutex<Terminal>,
    shared: &Shared,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
) {
    let total = rec.duration();
    let (mut pos, mut next, mut speed, mut paused) = (0.0f64, 0usize, 1.0f64, false);
    let mut last = Instant::now();
    let mut shown = String::new();
    loop {
        if !paused {
            pos = (pos + last.elapsed().as_secs_f64() * speed).min(total);
        }
        last = Instant::now();
        let mut fed = false;
        {
            let mut t = lock(terminal);
            while next < rec.events.len() && rec.events[next].0 <= pos {
                t.advance(rec.events[next].1.as_bytes());
                next += 1;
                fed = true;
            }
            // A recording cannot be answered or change anything here.
            let _ = (t.take_responses(), t.take_events());
        }
        let ended = next >= rec.events.len();
        let state = if ended {
            "■ end".to_owned()
        } else if paused {
            "❚❚ paused".to_owned()
        } else {
            "▶".to_owned()
        };
        let text = format!(
            "recording {state} {} / {} · ×{speed} · Space pause, ←/→ 5 s, ↑/↓ speed, Home restart",
            clock(pos),
            clock(total)
        );
        if text != shown {
            shared.set_status(Status::Connected(text.clone()));
            shown = text;
        } else if fed {
            (shared.wake)();
        }
        let wait = if paused || ended {
            0.5
        } else {
            ((rec.events[next].0 - pos) / speed).clamp(0.0, 0.25)
        };
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs_f64(wait)) => {}
            c = cmd.recv() => match c {
                None => return,
                Some(Cmd::Input(bytes)) => {
                    for k in play_keys(&bytes) {
                        if !paused {
                            pos = (pos + last.elapsed().as_secs_f64() * speed).min(total);
                        }
                        last = Instant::now();
                        let target = match k {
                            PlayKey::Pause => {
                                paused = !paused;
                                None
                            }
                            PlayKey::Faster => {
                                speed = (speed * 2.0).min(16.0);
                                None
                            }
                            PlayKey::Slower => {
                                speed = (speed / 2.0).max(0.25);
                                None
                            }
                            PlayKey::Seek(d) => Some((pos + d).clamp(0.0, total)),
                            PlayKey::Restart => Some(0.0),
                        };
                        if let Some(target) = target {
                            if target < pos {
                                // Back: from the start again, at once.
                                lock(terminal).advance(b"\x1bc");
                                next = 0;
                            }
                            pos = target;
                        }
                    }
                }
                Some(_) => {}
            }
        }
    }
}

fn feed_terminal(
    terminal: &Mutex<Terminal>,
    shared: &Shared,
    bytes: &[u8],
    pane_id: Option<PaneId>,
) -> Vec<u8> {
    let pane = pane_id.is_some();
    if !bytes.is_empty() {
        lock(&shared.last_output).insert(pane_id, Instant::now());
    }
    let (responses, events) = {
        let mut t = lock(terminal);
        let mut scanners = lock(&shared.scanners);
        let scanner = scanners.entry(pane_id).or_default();
        scanner.own_stop = lock(&shared.stop_at).get(&pane_id).cloned();
        crate::shell::feed(&mut t, scanner, bytes);
        drop(scanners);
        (t.take_responses(), t.take_events())
    };
    // The shell's output; tmux windows (panes) are not logged.
    if !pane {
        let mut logs = lock(&shared.log);
        if let Some(log) = logs.log.as_mut() {
            log.write(bytes);
        }
        if let Some(rec) = logs.recording.as_mut() {
            rec.write(bytes);
        }
        drop(logs);
        if let Some(tap) = lock(&shared.tap).as_mut() {
            // A script reads it each frame; output it missed is dropped
            // from the front.
            tap.extend_from_slice(bytes);
            if tap.len() > MAX_TAP {
                let cut = tap.len() - MAX_TAP;
                tap.drain(..cut);
            }
        }
    }
    for e in events {
        match e {
            TerminalEvent::Title(s) => match pane_id {
                None => *lock(&shared.title) = Some(s),
                Some(p) => {
                    lock(&shared.pane_titles).insert(p, s);
                }
            },
            TerminalEvent::ResetTitle => match pane_id {
                None => *lock(&shared.title) = None,
                Some(p) => {
                    lock(&shared.pane_titles).remove(&p);
                }
            },
            TerminalEvent::Bell => shared.bell.store(true, Ordering::Relaxed),
            // A security rule may keep the server off the clipboard.
            TerminalEvent::ClipboardWrite(s) if !lock(&shared.limits).no_clipboard => {
                *lock(&shared.clipboard) = Some(s);
            }
            _ => {}
        }
    }
    responses
}

/// Scrollback fetched per pane when attaching.
const TMUX_HISTORY: u32 = 2000;

fn start_control(terminal: &Mutex<Terminal>, shared: &Shared, cfg: &SessionConfig) -> Controller {
    let (cols, rows) = {
        let mut t = lock(terminal);
        t.advance(b"\r\n\x1b[0m\x1b[2m--- tmux control mode ---\x1b[0m\r\n");
        (
            u16::try_from(t.cols()).unwrap_or(80),
            u16::try_from(t.rows()).unwrap_or(24),
        )
    };
    *lock(&shared.tmux) = Some(TmuxView::default());
    lock(&shared.panes).clear();
    lock(&shared.pane_titles).clear();
    {
        // A Share or Join typed lately is this control mode.
        let mut sh = lock(&shared.sharing);
        let fresh = |at: Instant| at.elapsed() < SHARE_WAIT;
        sh.opening = sh.share.take().filter(|a| fresh(a.at));
        sh.joined = sh.join.take().filter(|(_, at)| fresh(*at)).map(|(t, _)| t);
        sh.told_watching = false;
        sh.after_detach = None;
    }
    let history = u32::try_from(cfg.terminal.scrollback_lines)
        .unwrap_or(TMUX_HISTORY)
        .min(TMUX_HISTORY);
    Controller::new(cols, rows, history)
}

/// Control mode ended: the shell shows again. A line to type there now
/// (Share or Join asked while attached), if any.
fn end_control(terminal: &Mutex<Terminal>, shared: &Shared) -> Option<Vec<u8>> {
    *lock(&shared.tmux) = None;
    *lock(&shared.tmux_session) = None;
    lock(&shared.panes).clear();
    lock(&shared.pane_titles).clear();
    // The reason is sanitised by fero-core.
    let reason = lock(&shared.tmux_exit)
        .take()
        .unwrap_or_else(|| "detached".into());
    lock(terminal).advance(format!("\x1b[0m\x1b[2m--- tmux: {reason} ---\x1b[0m\r\n").as_bytes());
    let mut sh = lock(&shared.sharing);
    sh.joined = None;
    sh.opening = None;
    sh.after_detach.take()
}

/// Whether keys may go to tmux: not while only watching someone's session
/// (tmux would refuse each one); says so once.
fn may_type(shared: &Shared) -> bool {
    let mut sh = lock(&shared.sharing);
    if sh.joined != Some(false) {
        return true;
    }
    if !std::mem::replace(&mut sh.told_watching, true) {
        drop(sh);
        shared.notice(
            "You are watching this tmux session read-only: typing does not reach it".into(),
        );
    }
    false
}

/// Whether tmux command `t` may go to a session joined from someone else:
/// one that joined changes nothing of the owner's (windows, splits, sizes,
/// the saved layout), as FeroSSH does. Says why when the user asked for it.
fn allowed_when_joined(shared: &Shared, t: &TmuxCmd) -> bool {
    if lock(&shared.sharing).joined.is_none() {
        return true;
    }
    match t {
        TmuxCmd::Resize(..) | TmuxCmd::Detach | TmuxCmd::ListSessions => true,
        // Done by themselves (layout kept, focus followed): left out quietly.
        TmuxCmd::SetOption(..)
        | TmuxCmd::ResizeWindow(..)
        | TmuxCmd::SelectWindow(_)
        | TmuxCmd::SelectPane(_)
        | TmuxCmd::ClearHistory(_) => false,
        _ => {
            shared.notice(
                "This tmux session is someone else's: you joined it, so its windows and panes \
                 are theirs to change"
                    .into(),
            );
            false
        }
    }
}

/// What to tell when session `session` on the shared server at `socket` is
/// open to the accounts asked.
fn shared_text(session: &str, socket: &str, asked: &ShareAsked) -> String {
    let owner = tmux::share::share_owner(socket).unwrap_or_default();
    format!(
        "Sharing tmux session {session} with {} ({}). They join with Session › tmux › Join a \
         shared session, shared by account {owner}, or: tmux -S {socket} attach -E{} -t {session}. \
         Session › tmux › Stop sharing ends it.",
        asked.accounts.join(", "),
        if asked.can_type {
            "they can type, and so run commands as you"
        } else {
            "watch only"
        },
        if asked.can_type { "" } else { " -r" },
    )
}

/// A tmux window's tab title: the name given to it, else the title its
/// (active) pane's program set, else tmux's automatic name.
fn window_title(window: &TmuxWindow, own: Option<&str>) -> Option<String> {
    if window.named {
        return Some(window.name.clone());
    }
    own.filter(|t| !t.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| Some(window.name.clone()).filter(|n| !n.is_empty()))
}

/// tmux before 3.0 has no `send-keys -H`, so typing would not work.
fn tmux_too_old(version: &str) -> bool {
    let digits: String = version
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse::<u32>().is_ok_and(|major| major < 3)
}

fn tmux_command(c: &mut Controller, t: TmuxCmd) {
    match t {
        TmuxCmd::Resize(cols, rows) => c.resize(cols, rows),
        TmuxCmd::NewWindow => c.new_window(),
        TmuxCmd::Split(p, d) => c.split(p, d),
        TmuxCmd::SelectWindow(w) => c.select_window(w),
        TmuxCmd::SelectPane(p) => c.select_pane(p),
        TmuxCmd::KillPane(p) => c.kill_pane(p),
        TmuxCmd::KillWindow(w) => c.kill_window(w),
        TmuxCmd::Detach => c.detach(),
        TmuxCmd::ListSessions => c.list_sessions(),
        TmuxCmd::SwitchSession(s) => c.switch_session(&s),
        TmuxCmd::NewSession => c.new_session(),
        TmuxCmd::DetachOthers => c.detach_others(),
        TmuxCmd::ResizeWindow(w, cols, rows) => c.resize_window(w, cols, rows),
        TmuxCmd::NewWindowFor(token, dir) => c.new_window_for(token, dir.as_deref()),
        TmuxCmd::NewWindowBeside(token, pane, dir) => {
            c.new_window_beside(token, pane, dir.as_deref());
        }
        TmuxCmd::SetOption(name, value) => c.set_option(&name, &value),
        TmuxCmd::ClearHistory(p) => c.clear_history(p),
        TmuxCmd::StartAgentInWorktree(token, w, command) => {
            c.start_agent_in_worktree(token, &w.path, &crate::worktree::option_value(&w), &command);
        }
        TmuxCmd::StartAgent(token, pane, dir, command) => {
            c.start_agent(token, pane, dir.as_deref(), &command);
        }
        TmuxCmd::RenameWindow(w, name) => c.rename_window(w, &name),
        TmuxCmd::StopSharing => {
            c.stop_sharing();
        }
    }
}

/// Publish the controller's windows for the UI.
fn publish(c: &Controller, shared: &Shared) {
    let mut view = lock(&shared.tmux);
    let Some(v) = view.as_mut() else { return };
    let mut windows: Vec<TmuxWindow> = c
        .windows()
        .values()
        .map(|w| TmuxWindow {
            id: w.id,
            index: w.index,
            name: w.name.clone(),
            named: w.named,
            agent: w.agent.clone(),
            worktree: w
                .worktree
                .as_deref()
                .and_then(crate::worktree::parse_option),
            layout: w.layout.clone(),
            active_pane: w.active_pane,
        })
        .collect();
    windows.sort_by_key(|w| w.index);
    v.windows = windows;
}

fn tmux_event(c: &mut Controller, shared: &Shared, cfg: &SessionConfig, e: tmux::Event) {
    use tmux::Event as E;
    let new_term = |cols: u16, rows: u16| {
        Arc::new(Mutex::new(Terminal::new(
            cols.max(2),
            rows.max(1),
            cfg.terminal.clone(),
        )))
    };
    match e {
        E::Server { version, socket } => {
            if let Some(t) = lock(&shared.tmux_session).as_mut() {
                t.socket.clone_from(&socket);
            }
            let opening = lock(&shared.sharing).opening.take();
            if let Some(asked) = opening {
                let session = lock(&shared.tmux)
                    .as_ref()
                    .map(|v| v.session.clone())
                    .unwrap_or_default();
                shared.tell(match c.open_share(&asked.accounts, asked.can_type) {
                    Ok(socket) => shared_text(&session, &socket, &asked),
                    Err(why) => why.to_string(),
                });
            }
            if let Some(v) = lock(&shared.tmux).as_mut() {
                v.version = Some(version.clone());
            }
            if tmux_too_old(&version) {
                shared.notice(format!(
                    "tmux {version} is too old for control mode (3.0 or later is needed)"
                ));
            }
        }
        E::Exit { reason } => *lock(&shared.tmux_exit) = reason,
        E::Attached { session } => {
            // A session joined from someone else is not joined again by
            // itself after a dropped connection (it would be writable).
            let joined = lock(&shared.sharing).joined.is_some();
            *lock(&shared.tmux_session) = (!joined).then(|| TmuxTarget {
                socket: String::new(),
                session: session.clone(),
            });
            if let Some(v) = lock(&shared.tmux).as_mut() {
                *v = TmuxView {
                    session,
                    version: v.version.take(),
                    ..TmuxView::default()
                };
            }
            lock(&shared.panes).clear();
            lock(&shared.pane_titles).clear();
            // For the tmux keybindings (each session has its own prefix).
            c.read_keys();
        }
        E::Keys(k) => {
            if let Some(v) = lock(&shared.tmux).as_mut() {
                v.keys = Some(k);
            }
        }
        E::WindowAdded(_)
        | E::WindowRenamed { .. }
        | E::ActivePane { .. }
        | E::WindowAgent { .. } => publish(c, shared),
        E::WindowClosed(_) => {
            publish(c, shared);
            let live: Vec<PaneId> = c
                .windows()
                .values()
                .filter_map(|w| w.layout.as_ref())
                .flat_map(Layout::panes)
                .collect();
            lock(&shared.panes).retain(|p, _| live.contains(p));
            lock(&shared.pane_titles).retain(|p, _| live.contains(p));
            // The log of a pane that closed ends with it.
            lock(&shared.log).panes.retain(|p, _| live.contains(p));
        }
        E::Layout { window, layout } => {
            {
                let mut panes = lock(&shared.panes);
                // Panes that left this window's layout are closed (or moved;
                // then the other window's layout adds them back).
                let in_layout = layout.panes();
                let others: Vec<PaneId> = c
                    .windows()
                    .values()
                    .filter(|w| w.id != window)
                    .filter_map(|w| w.layout.as_ref())
                    .flat_map(Layout::panes)
                    .collect();
                panes.retain(|p, _| in_layout.contains(p) || others.contains(p));
                for p in in_layout {
                    let Some(cell) = layout.find(p) else { continue };
                    match panes.get(&p) {
                        Some(t) => lock(t).resize(cell.cols.max(2), cell.rows.max(1)),
                        None => {
                            panes.insert(p, new_term(cell.cols, cell.rows));
                        }
                    }
                }
            }
            publish(c, shared);
        }
        E::ActiveWindow(w) => {
            if let Some(v) = lock(&shared.tmux).as_mut() {
                v.active_window = Some(w);
            }
        }
        E::PaneSnapshot { pane, data } => {
            let size = c
                .window_of(pane)
                .and_then(|w| {
                    c.windows()[&w]
                        .layout
                        .as_ref()?
                        .find(pane)
                        .map(|l| (l.cols, l.rows))
                })
                .unwrap_or((80, 24));
            let t = new_term(size.0, size.1);
            lock(&shared.scanners).remove(&Some(pane));
            let responses = feed_terminal(&t, shared, &data, Some(pane));
            drop(responses); // answers to old queries are stale
            let mut panes = lock(&shared.panes);
            match panes.get(&pane) {
                // Refilled in place: a pane shown on its own holds on to it.
                Some(old) => {
                    let fresh = std::mem::replace(
                        &mut *lock(&t),
                        Terminal::new(2, 1, cfg.terminal.clone()),
                    );
                    *lock(old) = fresh;
                }
                None => {
                    panes.insert(pane, t);
                }
            }
        }
        E::PaneOutput { pane, data } => {
            let t = lock(&shared.panes).get(&pane).cloned();
            if let Some(t) = t {
                let responses = feed_terminal(&t, shared, &data, Some(pane));
                if let Some(log) = lock(&shared.log).panes.get_mut(&pane) {
                    log.write(&data);
                }
                if !responses.is_empty() {
                    c.send_keys(pane, &responses);
                }
            }
        }
        E::CommandFailed { message, .. } => shared.notice(format!("tmux: {message}")),
        E::Sessions(names) => {
            if let Some(v) = lock(&shared.tmux).as_mut() {
                v.sessions = Some(names);
            }
        }
        E::WindowCreated { token, window } => lock(&shared.tmux_created).push((token, window)),
        E::SessionOption { name, value } => {
            if let Some(v) = lock(&shared.tmux).as_mut() {
                if name == fero_core::tmux::saved::MODE_OPTION {
                    v.mode = value;
                } else if name == fero_core::tmux::saved::OPTION {
                    v.saved_layout = value;
                    v.options_read = true;
                }
            }
        }
        E::DetachedOthers(n) => shared.notice(match n {
            0 => "No other clients were attached to this tmux session".to_owned(),
            1 => "Detached 1 other client from this tmux session".to_owned(),
            n => format!("Detached {n} other clients from this tmux session"),
        }),
        E::Message(m) => shared.notice(format!("tmux: {m}")),
        E::ShareRefused { account, message } => {
            shared.tell(format!("tmux did not let {account} in: {message}"));
        }
        E::Unshared(u) => shared.tell(u.text()),
        _ => {}
    }
}

/// Log in to the target through the jump hosts: a connection of this
/// terminal's own.
async fn login(
    cfg: &SessionConfig,
    jumps: &[Profile],
    secrets: &Arc<dyn Secrets>,
    shared: &Arc<Shared>,
) -> Result<Arc<Session>, Failure> {
    let mut via: Option<(Arc<Session>, String)> = None;
    for (i, hop) in jumps.iter().enumerate() {
        *lock(&shared.hop) = Some(Hop {
            name: hop.name.clone(),
            destination: hop.destination(),
            index: i + 1,
            count: jumps.len(),
        });
        shared.set_status(Status::Connecting);
        let s = connect_one(hop, via.take(), cfg, secrets, shared)
            .await
            .map_err(|f| f.on_jump_host(&hop.name))?;
        via = Some((Arc::new(s), hop.name.clone()));
    }
    *lock(&shared.hop) = None;
    shared.set_status(Status::Connecting);
    Ok(Arc::new(
        connect_one(&cfg.profile, via, cfg, secrets, shared).await?,
    ))
}

/// Connect to `profile` (directly, or through `via`) and authenticate.
async fn connect_one(
    profile: &Profile,
    via: Option<(Arc<Session>, String)>,
    cfg: &SessionConfig,
    secrets: &Arc<dyn Secrets>,
    shared: &Arc<Shared>,
) -> Result<Session, Failure> {
    let options = profile.connect_options();
    let policy = Arc::new(UiHostKeys(shared.clone(), cfg.trust_host_key.clone()));
    // Each connection (each hop) runs in its own worker process; a hop
    // after the first gets its transport through the one before.
    let mut command_errors = None;
    let (transport, via_name) = match via {
        None => match &profile.proxy {
            None if !profile.proxy_command.is_empty() => {
                let (t, errors) = through_command(profile, cfg, shared).await?;
                command_errors = Some(errors);
                (t, None)
            }
            None => (Transport::Tcp, None),
            Some(server) => (through_proxy(profile, server, shared).await?, None),
        },
        Some((via, name)) => (Transport::Via(via), Some(name)),
    };
    let checks = crate::remote::HostKeyChecks {
        update_host_keys: profile.update_host_keys,
        verify_dns: match profile.verify_host_key_dns {
            fero_core::config::VerifyHostKeyDns::Ask => VerifyDns::Ask,
            fero_core::config::VerifyHostKeyDns::Yes => VerifyDns::Yes,
            _ => VerifyDns::No,
        },
    };
    let connected = Session::connect(&options, transport, &cfg.known_hosts, policy, checks).await;
    if connected.is_err() && command_errors.is_some() {
        // Its last words may still be on their way from its stderr.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    let command_said = connected
        .is_err()
        .then(|| command_errors.map(|e| e.text()))
        .flatten()
        .filter(|t| !t.is_empty());
    let session = connected
        .map_err(|e| match e {
            // The previous jump host could not reach this one.
            e @ RemoteError::Remote(ErrorInfo::TunnelRefused { .. }) => match &via_name {
                Some(name) => Failure::Unreachable(format!("jump host {name}: {e}")),
                None => Failure::Unreachable(e.to_string()),
            },
            RemoteError::Remote(ErrorInfo::HostKeyChanged {
                host,
                presented,
                expected,
            }) => Failure::HostKeyChanged {
                host: fero_core::sanitize::single_line(&host),
                presented: fero_core::sanitize::single_line(&presented),
                expected: expected
                    .iter()
                    .map(|e| fero_core::sanitize::single_line(e))
                    .collect(),
                known_hosts: cfg.known_hosts.clone(),
                jump_host: None,
            },
            RemoteError::Remote(ErrorInfo::HostKeyRevoked { host, fingerprint }) => {
                Failure::HostKeyRevoked {
                    host: fero_core::sanitize::single_line(&host),
                    fingerprint: fero_core::sanitize::single_line(&fingerprint),
                    jump_host: None,
                }
            }
            e if e.is_transient() => Failure::Unreachable(unreachable_text(&e)),
            e => other(e),
        })
        .map_err(|f| match f {
            Failure::Other(m) if !options.algorithms.legacy && legacy_would_help(&m) => {
                Failure::Other(format!(
                    "{m}\n\nThis server only offers older algorithms. To connect, turn on \
                     \"Allow older algorithms\" in the session's Advanced settings (for a host \
                     from ~/.ssh/config: name them in its KexAlgorithms, Ciphers or MACs)."
                ))
            }
            f => f,
        })
        .map_err(|f| match (f, command_said.as_deref()) {
            // What the ProxyCommand printed says more than the SSH error.
            (Failure::Unreachable(m) | Failure::Other(m), Some(said)) => {
                Failure::Unreachable(format!("{m}. The ProxyCommand said: {said}"))
            }
            (f, _) => f,
        })?;
    for note in session.take_notes() {
        shared.notice(note);
    }
    shared.set_status(Status::Authenticating);
    let limits = cfg.security.route.login(&profile.id);
    authenticate(
        &session,
        profile,
        Keychain {
            read: !limits.no_saved_password,
            offer: cfg.offer_keychain && !limits.no_saved_password,
        },
        limits.keys_only,
        &cfg.password_approvals,
        secrets,
        shared,
    )
    .await?;
    // What happens just after the login (a known_hosts update from the
    // server's list of its host keys) is told for a little while.
    let notes = session.note_drain();
    let later = shared.clone();
    tokio::spawn(async move {
        for _ in 0..10 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            for note in notes.take() {
                later.notice(note);
            }
        }
    });
    Ok(session)
}

/// Whether a failed negotiation names an algorithm the legacy switch would
/// offer (russh says "No common … - ours: [..], theirs: [..]").
fn legacy_would_help(message: &str) -> bool {
    message.contains("No common")
        && message.split("theirs:").nth(1).is_some_and(|theirs| {
            fero_core::ssh::LEGACY_ALGORITHMS
                .iter()
                .any(|a| theirs.contains(&format!("\"{a}\"")))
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

/// Whether a login may use the keychain: read a saved passphrase, and
/// offer to save one. A security rule (`save_password = false`) turns
/// both off.
#[derive(Clone, Copy, Debug)]
struct Keychain {
    read: bool,
    offer: bool,
}

/// Why a keys-only login ended at a password.
const KEYS_ONLY: &str = "a security rule allows keys only on this connection, and the \
                         server asked for a password; use a key, the agent or a security key";

#[allow(clippy::too_many_lines)]
async fn authenticate(
    session: &Session,
    profile: &Profile,
    keychain: Keychain,
    keys_only: bool,
    password_approvals: &crate::proxycmd::Approvals,
    secrets: &Arc<dyn Secrets>,
    shared: &Arc<Shared>,
) -> Result<(), Failure> {
    let mut notes = Vec::new();
    let pref = &profile.auth;
    // Keys only: no password from a password command either.
    let from_command = if keys_only {
        None
    } else {
        CommandPassword::new(profile, password_approvals, shared)
    };
    if keys_only && *pref == AuthPreference::Password {
        notes
            .push("a security rule allows keys only, so the password login was skipped".to_owned());
    }
    let mut result = match pref {
        AuthPreference::Agent => match session.authenticate_agent(Arc::new(SystemAgent)).await {
            Ok(r) => r,
            Err(e) => {
                notes.push(format!("SSH agent: {e}"));
                session.auth_methods().await.map_err(other)?
            }
        },
        AuthPreference::KeyFile { path } => {
            key_file(session, path, keychain, secrets, shared).await?
        }
        AuthPreference::Password if keys_only => session.auth_methods().await.map_err(other)?,
        AuthPreference::Password => {
            password(session, profile, from_command.as_ref(), shared).await?
        }
        AuthPreference::KeyboardInteractive => {
            keyboard(session, from_command.clone(), keys_only, shared).await?
        }
        _ => session.auth_methods().await.map_err(other)?,
    };
    // Fall back to (or continue with, after partial success) the methods
    // that need the user.
    if !result.is_success()
        && remaining(&result).contains(&AuthMethod::KeyboardInteractive)
        && *pref != AuthPreference::KeyboardInteractive
    {
        result = keyboard(session, from_command.clone(), keys_only, shared).await?;
    }
    if !result.is_success()
        && remaining(&result).contains(&AuthMethod::Password)
        && *pref != AuthPreference::Password
        && !keys_only
    {
        result = password(session, profile, from_command.as_ref(), shared).await?;
    }
    if result.is_success() {
        return Ok(());
    }
    let offered: Vec<String> = remaining(&result)
        .iter()
        .map(|m| format!("{m:?}").to_lowercase())
        .collect();
    let mut msg = "authentication failed".to_owned();
    if keys_only && remaining(&result).contains(&AuthMethod::Password) {
        notes.push("a security rule allows keys only, so no password was asked".to_owned());
    }
    if !notes.is_empty() {
        msg.push_str(&format!(" ({})", notes.join("; ")));
    }
    if !offered.is_empty() {
        msg.push_str(&format!("; the server accepts: {}", offered.join(", ")));
    }
    Err(Failure::Other(msg))
}

/// A connection to `profile`'s host through its `ProxyCommand`, once the
/// user allowed the command's line.
async fn through_command(
    profile: &Profile,
    cfg: &SessionConfig,
    shared: &Arc<Shared>,
) -> Result<(Transport, crate::proxycmd::Errors), Failure> {
    let line = crate::proxycmd::line(&profile.proxy_command);
    if !cfg.proxy_approvals.approved(&line) {
        let answer = shared
            .ask(Prompt::ProxyCommand {
                line: line.clone(),
                kept: cfg.proxy_approvals.file().is_some(),
            })
            .await;
        if !matches!(answer, Answer::Allow(true)) {
            return Err(Failure::Other("the ProxyCommand was not run".into()));
        }
        if let Err(e) = cfg.proxy_approvals.approve(&line) {
            shared.notice(format!("Could not remember the allowed ProxyCommand: {e}"));
        }
    }
    // The name as typed, for %n.
    let alias = fero_core::ssh_config::parse_destination(&profile.name)
        .map_or_else(|| profile.name.clone(), |(_, alias, _)| alias);
    let (program, args) = fero_core::ssh_config::expand_proxy_command(
        &profile.proxy_command,
        &profile.host,
        profile.port,
        &profile.user,
        &alias,
    )
    .ok_or_else(|| Failure::Other("the ProxyCommand is empty".into()))?;
    let (stream, errors) = crate::proxycmd::spawn(&program, &args)
        .map_err(|e| Failure::Unreachable(format!("ProxyCommand {program}: {e}")))?;
    Ok((
        Transport::Ready(Arc::new(Mutex::new(Some((
            Box::new(stream) as Box<dyn crate::remote::AsyncStream>,
            Vec::new(),
        ))))),
        errors,
    ))
}

/// Proxy passwords typed this run, by proxy URL: asked once, kept in
/// memory (zeroed when dropped), never written anywhere.
static PROXY_PASSWORDS: std::sync::LazyLock<Mutex<HashMap<String, Zeroizing<String>>>> =
    std::sync::LazyLock::new(Mutex::default);

/// A connection to `profile`'s host through `server`, with the proxy's
/// handshake done here (outside the worker), so a refused password can
/// be asked again.
async fn through_proxy(
    profile: &Profile,
    server: &fero_core::proxy::ProxyServer,
    shared: &Arc<Shared>,
) -> Result<Transport, Failure> {
    use fero_core::proxy::{ProxyError, handshake};
    let url = server.to_string();
    let mut retry = false;
    for _ in 0..ATTEMPTS {
        let password = match &server.user {
            None => None,
            Some(_) => {
                let saved = (!retry)
                    .then(|| lock(&PROXY_PASSWORDS).get(&url).cloned())
                    .flatten();
                match saved {
                    Some(p) => Some(p),
                    None => {
                        let answer = shared
                            .ask(Prompt::ProxyPassword {
                                proxy: url.clone(),
                                retry,
                            })
                            .await;
                        let Answer::Secret { value, .. } = answer else {
                            return Err(cancelled());
                        };
                        Some(value)
                    }
                }
            }
        };
        let client = server
            .client(
                &profile.host,
                profile.port,
                password.as_deref().map(String::as_str),
            )
            .ok_or_else(|| Failure::Other(format!("{} cannot be sent to a proxy", profile.host)))?;
        let mut tcp = tokio::net::TcpStream::connect((server.host.as_str(), server.port))
            .await
            .map_err(|e| Failure::Unreachable(format!("proxy {url}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        match handshake(&mut tcp, client).await {
            Ok(rest) => {
                if let Some(p) = password {
                    lock(&PROXY_PASSWORDS).insert(url, p);
                }
                return Ok(Transport::Ready(Arc::new(Mutex::new(Some((
                    Box::new(tcp) as Box<dyn crate::remote::AsyncStream>,
                    rest,
                ))))));
            }
            Err(ProxyError::Auth(m)) if server.user.is_some() => {
                lock(&PROXY_PASSWORDS).remove(&url);
                retry = true;
                shared.notice(fero_core::sanitize::single_line(&m));
            }
            Err(ProxyError::Auth(m)) => {
                return Err(Failure::Other(format!(
                    "{m} Add the user name to the session's proxy (socks5://user@...)."
                )));
            }
            Err(e) => return Err(Failure::Unreachable(format!("proxy {url}: {e}"))),
        }
    }
    Err(Failure::Other(format!(
        "the proxy {url} refused the password"
    )))
}

/// The password of a profile's password command ([`crate::passwordcmd`]),
/// fetched the first time a login asks for it and handed out once: a
/// refused password is not sent again, the user is asked instead.
struct CommandPassword {
    line: String,
    profile: Profile,
    approvals: crate::proxycmd::Approvals,
    shared: Arc<Shared>,
    /// `None` once handed out (or when the command gave none).
    state: tokio::sync::Mutex<Option<()>>,
}

impl CommandPassword {
    fn new(
        profile: &Profile,
        approvals: impl Into<crate::proxycmd::Approvals>,
        shared: &Arc<Shared>,
    ) -> Option<Arc<Self>> {
        let line = profile.password_command.trim();
        (!line.is_empty()).then(|| {
            Arc::new(Self {
                line: line.to_owned(),
                profile: profile.clone(),
                approvals: approvals.into(),
                shared: shared.clone(),
                state: tokio::sync::Mutex::new(Some(())),
            })
        })
    }

    /// The password, the first time; `None` after that, or when the
    /// command was not allowed or gave none (the user is told why).
    async fn take(&self) -> Option<Zeroizing<String>> {
        let mut state = self.state.lock().await;
        state.take()?;
        let destination = self.profile.destination();
        if !self.approvals.approved(&self.line) {
            let answer = self
                .shared
                .ask(Prompt::PasswordCommand {
                    line: self.line.clone(),
                    destination: destination.clone(),
                    kept: self.approvals.file().is_some(),
                })
                .await;
            if !matches!(answer, Answer::Allow(true)) {
                return None;
            }
            if let Err(e) = self.approvals.approve(&self.line) {
                self.shared.notice(format!(
                    "Could not remember the allowed password command: {e}"
                ));
            }
        }
        let p = &self.profile;
        let tokens = crate::passwordcmd::Tokens {
            name: &p.name,
            host: &p.host,
            user: &p.user,
            port: p.port,
        };
        let (program, args) = crate::passwordcmd::command(&self.line, &tokens)?;
        match crate::passwordcmd::run(&program, &args).await {
            Ok(pw) => Some(pw),
            Err(e) => {
                self.shared.notice(format!(
                    "The password command for {destination} gave no password ({e}); asking instead."
                ));
                None
            }
        }
    }
}

async fn password(
    session: &Session,
    profile: &Profile,
    from_command: Option<&Arc<CommandPassword>>,
    shared: &Arc<Shared>,
) -> Result<AuthResult, Failure> {
    let mut last = session.auth_methods().await.map_err(other)?;
    let mut refused = false;
    if let Some(c) = from_command
        && let Some(pw) = c.take().await
    {
        last = session.authenticate_password(&pw).await.map_err(other)?;
        if last.is_success() || !remaining(&last).contains(&AuthMethod::Password) {
            return Ok(last);
        }
        shared.notice(format!(
            "{} refused the password from the password command; asking instead.",
            profile.destination()
        ));
        refused = true;
    }
    for attempt in 0..ATTEMPTS {
        let answer = shared
            .ask(Prompt::Password {
                destination: profile.destination(),
                retry: refused || attempt > 0,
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

async fn keyboard(
    session: &Session,
    from_command: Option<Arc<CommandPassword>>,
    keys_only: bool,
    shared: &Arc<Shared>,
) -> Result<AuthResult, Failure> {
    let ui = Arc::new(UiKbd {
        shared: shared.clone(),
        from_command,
        keys_only,
        refused: AtomicBool::new(false),
    });
    let prompter: Arc<dyn KbdInteractivePrompter> = ui.clone();
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let r = match session
            .authenticate_keyboard_interactive(prompter.clone())
            .await
        {
            Ok(r) => r,
            Err(RemoteError::Remote(ErrorInfo::AuthCancelled))
                if ui.refused.load(Ordering::Relaxed) =>
            {
                return Err(Failure::Other(KEYS_ONLY.into()));
            }
            Err(RemoteError::Remote(ErrorInfo::AuthCancelled)) => return Err(cancelled()),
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
    session: &Session,
    path: &str,
    use_keychain: Keychain,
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
        if let Some(id) = id.clone().filter(|_| use_keychain.read) {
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
                    can_remember: use_keychain.offer && keychain_ok && id.is_some(),
                })
                .await;
            attempt += 1;
            let Answer::Secret { value, remember } = answer else {
                return Err(cancelled());
            };
            if let Ok(k) = decode_private_key(&text, Some(&value)) {
                if let (true, true, Some(id)) = (remember, use_keychain.offer, id.clone()) {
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
    if feroshell_fido::ssh::is_security_key(&key) {
        let ui = Arc::new(UiSecurityKey::new(shared.clone(), path.to_owned()));
        let r = session
            .authenticate_security_key(Arc::new(key), ui.clone())
            .await;
        // The worker only hears "agent failure" when the security key did
        // not sign; say why instead.
        if !matches!(r, Ok(AuthResult::Success)) {
            match ui.outcome() {
                Some(SkOutcome::Cancelled) => return Err(cancelled()),
                Some(SkOutcome::Failed(why)) => return Err(Failure::Other(why)),
                Some(SkOutcome::Signed) | None => {}
            }
        }
        return r.map_err(other);
    }
    session.authenticate_key(Arc::new(key)).await.map_err(other)
}

/// Asks for a security key's touch and PIN in the tab.
struct UiSecurityKey {
    shared: Arc<Shared>,
    key: String,
    runtime: tokio::runtime::Handle,
    /// The touch question on screen.
    touch: Mutex<Option<u64>>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    outcome: Mutex<Option<SkOutcome>>,
}

/// How the last signature with a security key ended.
#[derive(Debug, Clone)]
enum SkOutcome {
    Signed,
    Cancelled,
    Failed(String),
}

impl UiSecurityKey {
    fn new(shared: Arc<Shared>, key: String) -> Self {
        Self {
            shared,
            key,
            runtime: tokio::runtime::Handle::current(),
            touch: Mutex::new(None),
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            outcome: Mutex::new(None),
        }
    }

    fn outcome(&self) -> Option<SkOutcome> {
        lock(&self.outcome).clone()
    }
}

impl feroshell_fido::Prompts for UiSecurityKey {
    fn touch(&self) {
        let (id, rx) = self.shared.show(Prompt::SecurityKeyTouch {
            key: self.key.clone(),
            enrolling: false,
        });
        *lock(&self.touch) = Some(id);
        let cancel = self.cancel.clone();
        self.runtime.spawn(async move {
            // Cancel clicked; a question taken back answers nothing.
            if let Ok(Answer::Cancel) = rx.await {
                cancel.store(true, Ordering::Relaxed);
            }
        });
    }

    fn pin(&self, retries: Option<u32>, wrong: bool) -> Option<Zeroizing<String>> {
        let answer = self
            .runtime
            .block_on(self.shared.ask(Prompt::SecurityKeyPin {
                key: self.key.clone(),
                retries,
                retry: wrong,
            }));
        match answer {
            Answer::Secret { value, .. } => Some(value),
            _ => None,
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

impl crate::agent::SecurityKeyUi for UiSecurityKey {
    fn done(&self, result: Result<(), &feroshell_fido::Error>) {
        if let Some(id) = lock(&self.touch).take() {
            self.shared.withdraw(id);
        }
        self.cancel.store(false, Ordering::Relaxed);
        *lock(&self.outcome) = Some(match result {
            Ok(()) => SkOutcome::Signed,
            Err(feroshell_fido::Error::Cancelled) => SkOutcome::Cancelled,
            Err(e) => SkOutcome::Failed(format!("security key: {e}")),
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_tunnels_only_tab_lists_its_forwards() {
        let mut p = Profile::new("web", "web.example", "me");
        let empty = tunnels_text(&p, &[]);
        assert!(empty.contains("me@web.example"), "{empty}");
        assert!(empty.contains("No forwards yet"));
        use fero_core::forward::ForwardKind;
        p.forwards = vec![Forward::parse(ForwardKind::Local, "8080:db:80").unwrap()];
        p.user = "me\x1b[2J".into();
        let t = tunnels_text(&p, &[Forward::parse(ForwardKind::Dynamic, "1080").unwrap()]);
        assert!(!t.contains("\x1b[2J"), "{t:?}");
        assert!(t.contains("8080") && t.contains("1080"), "{t}");
    }

    use super::*;

    #[test]
    fn a_tmux_tab_shows_the_given_name_then_the_programs_title() {
        let w = |name: &str, named| TmuxWindow {
            id: WindowId(1),
            index: 1,
            name: name.into(),
            named,
            agent: None,
            worktree: None,
            layout: None,
            active_pane: None,
        };
        assert_eq!(
            window_title(&w("db", true), Some("vim x")).as_deref(),
            Some("db")
        );
        assert_eq!(
            window_title(&w("vim", false), Some("vim x")).as_deref(),
            Some("vim x")
        );
        assert_eq!(
            window_title(&w("vim", false), Some(" ")).as_deref(),
            Some("vim")
        );
        assert_eq!(
            window_title(&w("bash", false), None).as_deref(),
            Some("bash")
        );
        assert_eq!(window_title(&w("", false), None), None);
    }

    /// The password source ([`crate::passwordcmd`]) against an in-process
    /// russh server: an unprivileged OpenSSH server cannot check passwords.
    #[cfg(unix)]
    mod password_command {
        use super::*;
        use fero_core::ssh::PrivateKey;
        use russh::keys::ssh_key::private::Ed25519Keypair;
        use russh::server::{self, Auth, Response};
        use russh::{MethodKind, MethodSet};
        use std::borrow::Cow;

        const GOOD: &str = "correct horse";

        fn server_key() -> PrivateKey {
            // Fixed seed: a test-only key that never leaves this process.
            PrivateKey::from(Ed25519Keypair::from_seed(&[9u8; 32]))
        }

        #[derive(Clone)]
        struct Server;

        impl server::Handler for Server {
            type Error = russh::Error;

            async fn auth_password(
                &mut self,
                _: &str,
                password: &str,
            ) -> Result<Auth, Self::Error> {
                Ok(if password == GOOD {
                    Auth::Accept
                } else {
                    Auth::Reject {
                        proceed_with_methods: Some(MethodSet::from(
                            &[MethodKind::Password, MethodKind::KeyboardInteractive][..],
                        )),
                        partial_success: false,
                    }
                })
            }

            async fn auth_keyboard_interactive<'a>(
                &'a mut self,
                _: &str,
                _: &str,
                response: Option<Response<'a>>,
            ) -> Result<Auth, Self::Error> {
                Ok(match response {
                    None => Auth::Partial {
                        name: Cow::Borrowed(""),
                        instructions: Cow::Borrowed(""),
                        prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
                    },
                    Some(r) => {
                        let a: Vec<Vec<u8>> = r.map(|b| b.to_vec()).collect();
                        if a == [GOOD.as_bytes().to_vec()] {
                            Auth::Accept
                        } else {
                            Auth::reject()
                        }
                    }
                })
            }
        }

        /// A login session with the in-process server, through the real
        /// worker; `None` (test skipped) when the worker is not built,
        /// unless CI requires it.
        async fn connect(dir: &std::path::Path) -> Option<Session> {
            if !crate::remote::worker_path().exists() {
                assert!(
                    std::env::var_os("FEROSHELL_REQUIRE_SSHD").is_none(),
                    "no worker at {}",
                    crate::remote::worker_path().display()
                );
                eprintln!("skipped: build feroshell-worker first");
                return None;
            }
            let (client, server_end) = tokio::io::duplex(64 * 1024);
            let config = Arc::new(server::Config {
                keys: vec![server_key()],
                auth_rejection_time: Duration::from_millis(0),
                auth_rejection_time_initial: Some(Duration::from_millis(0)),
                ..Default::default()
            });
            tokio::spawn(async move {
                if let Ok(s) = server::run_stream(config, server_end, Server).await {
                    let _ = s.await;
                }
            });
            let known_hosts = dir.join("known_hosts");
            let public = server_key().public_key().to_openssh().unwrap();
            std::fs::write(&known_hosts, format!("pw.test {public}\n")).unwrap();
            let shared = Shared::new(Arc::new(|| {}), None, Vec::new(), SessionLog::default());
            let stream: Box<dyn crate::remote::AsyncStream> = Box::new(client);
            Some(
                Session::connect(
                    &Profile::new("web", "pw.test", "alice").connect_options(),
                    Transport::Ready(Arc::new(Mutex::new(Some((stream, Vec::new()))))),
                    &known_hosts,
                    Arc::new(UiHostKeys(shared, None)),
                    crate::remote::HostKeyChecks {
                        update_host_keys: false,
                        verify_dns: VerifyDns::No,
                    },
                )
                .await
                .unwrap(),
            )
        }

        /// What the user was asked, answered by `reply`.
        type Asked = Arc<Mutex<Vec<Prompt>>>;

        /// Answers every prompt the login raises with `reply`.
        fn answering(shared: &Arc<Shared>, reply: fn(&Prompt) -> Answer) -> Asked {
            let asked: Asked = Arc::default();
            let (shared, seen) = (shared.clone(), asked.clone());
            tokio::spawn(async move {
                loop {
                    let p = lock(&shared.prompt).take();
                    if let Some(p) = p {
                        lock(&seen).push(p.prompt.clone());
                        let _ = p.reply.send(reply(&p.prompt));
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            asked
        }

        fn setup(command: &str) -> (Profile, tempfile_dir::Dir, Arc<Shared>) {
            let mut profile = Profile::new("web", "pw.test", "alice");
            profile.password_command = command.into();
            let dir = tempfile_dir::Dir::new();
            let shared = Shared::new(Arc::new(|| {}), None, Vec::new(), SessionLog::default());
            (profile, dir, shared)
        }

        fn allow_then_good(p: &Prompt) -> Answer {
            match p {
                Prompt::PasswordCommand { .. } => Answer::Allow(true),
                _ => Answer::Secret {
                    value: Zeroizing::new(GOOD.into()),
                    remember: false,
                },
            }
        }

        fn deny_then_good(p: &Prompt) -> Answer {
            match p {
                Prompt::PasswordCommand { .. } => Answer::Allow(false),
                _ => allow_then_good(p),
            }
        }

        #[tokio::test]
        async fn asks_once_then_logs_in_with_the_commands_password() {
            let (profile, dir, shared) = setup("printf \"correct horse\\nignored\"");
            let approvals = crate::passwordcmd::approvals_path(&dir.0);
            let asked = answering(&shared, allow_then_good);
            let Some(session) = connect(&dir.0).await else {
                return;
            };
            let c = CommandPassword::new(&profile, &approvals, &shared);
            assert!(
                password(&session, &profile, c.as_ref(), &shared)
                    .await
                    .unwrap()
                    .is_success()
            );
            assert!(matches!(
                lock(&asked).as_slice(),
                [Prompt::PasswordCommand { line, destination, kept: true }]
                    if line == "printf \"correct horse\\nignored\"" && destination == "alice@pw.test"
            ));
            assert!(crate::proxycmd::approved(
                &approvals,
                &profile.password_command
            ));
            // Allowed now: the next login asks nothing.
            lock(&asked).clear();
            let Some(session) = connect(&dir.0).await else {
                return;
            };
            let c = CommandPassword::new(&profile, &approvals, &shared);
            assert!(
                password(&session, &profile, c.as_ref(), &shared)
                    .await
                    .unwrap()
                    .is_success()
            );
            assert!(lock(&asked).is_empty());
            assert!(lock(&shared.notices).is_empty());
        }

        #[tokio::test]
        async fn a_refused_or_missing_password_falls_back_to_the_prompt() {
            // Wrong password: said so, then asked (as a retry).
            let (profile, dir, shared) = setup("printf wrong");
            let approvals = crate::passwordcmd::approvals_path(&dir.0);
            let asked = answering(&shared, allow_then_good);
            let Some(session) = connect(&dir.0).await else {
                return;
            };
            let c = CommandPassword::new(&profile, &approvals, &shared);
            assert!(
                password(&session, &profile, c.as_ref(), &shared)
                    .await
                    .unwrap()
                    .is_success()
            );
            assert!(matches!(
                lock(&asked).as_slice(),
                [
                    Prompt::PasswordCommand { .. },
                    Prompt::Password { retry: true, .. }
                ]
            ));
            assert!(lock(&shared.notices)[0].contains("refused the password"));

            // The command fails: its error is shown, then the prompt.
            let (profile, dir, shared) = setup("sh -c \"echo vault locked >&2; exit 1\"");
            let approvals = crate::passwordcmd::approvals_path(&dir.0);
            let asked = answering(&shared, allow_then_good);
            let Some(session) = connect(&dir.0).await else {
                return;
            };
            let c = CommandPassword::new(&profile, &approvals, &shared);
            assert!(
                password(&session, &profile, c.as_ref(), &shared)
                    .await
                    .unwrap()
                    .is_success()
            );
            assert!(matches!(
                lock(&asked).as_slice(),
                [
                    Prompt::PasswordCommand { .. },
                    Prompt::Password { retry: false, .. }
                ]
            ));
            let notices = lock(&shared.notices).clone();
            assert!(
                notices[0].contains("sh ended with status 1: vault locked"),
                "{notices:?}"
            );

            // Not allowed: not run, not remembered, just the prompt.
            let (profile, dir, shared) = setup("printf \"correct horse\"");
            let approvals = crate::passwordcmd::approvals_path(&dir.0);
            let asked = answering(&shared, deny_then_good);
            let Some(session) = connect(&dir.0).await else {
                return;
            };
            let c = CommandPassword::new(&profile, &approvals, &shared);
            assert!(
                password(&session, &profile, c.as_ref(), &shared)
                    .await
                    .unwrap()
                    .is_success()
            );
            assert_eq!(lock(&asked).len(), 2);
            assert!(!crate::proxycmd::approved(
                &approvals,
                &profile.password_command
            ));
        }

        #[tokio::test]
        async fn answers_a_keyboard_interactive_password_prompt() {
            let (profile, dir, shared) = setup("printf \"correct horse\"");
            let approvals = crate::passwordcmd::approvals_path(&dir.0);
            crate::proxycmd::approve(&approvals, &profile.password_command).unwrap();
            let asked = answering(&shared, allow_then_good);
            let Some(session) = connect(&dir.0).await else {
                return;
            };
            let c = CommandPassword::new(&profile, &approvals, &shared);
            assert!(
                keyboard(&session, c, false, &shared)
                    .await
                    .unwrap()
                    .is_success()
            );
            assert!(lock(&asked).is_empty());
        }

        /// A scratch folder removed afterwards.
        mod tempfile_dir {
            pub struct Dir(pub std::path::PathBuf);
            impl Dir {
                pub fn new() -> Self {
                    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                    let p = std::env::temp_dir().join(format!(
                        "feroshell-pwcmd-{}-{}",
                        std::process::id(),
                        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ));
                    std::fs::create_dir_all(&p).unwrap();
                    Self(p)
                }
            }
            impl Drop for Dir {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
        }
    }

    #[test]
    fn legacy_hint_only_when_the_server_offers_an_older_algorithm() {
        assert!(legacy_would_help(
            r#"SSH error: No common Kex algorithm - ours: ["curve25519-sha256"], theirs: ["ecdh-sha2-nistp256", "ext-info-s"]"#
        ));
        assert!(!legacy_would_help(
            r#"SSH error: No common Kex algorithm - ours: ["curve25519-sha256"], theirs: ["diffie-hellman-group1-sha1"]"#
        ));
        assert!(!legacy_would_help(
            "SSH error: connection reset ecdh-sha2-nistp256"
        ));
    }

    #[test]
    fn player_keys() {
        assert_eq!(
            play_keys(b" \x1b[C\x1bOD\x1b[A\x1b[Bx\x1b[H"),
            [
                PlayKey::Pause,
                PlayKey::Seek(5.0),
                PlayKey::Seek(-5.0),
                PlayKey::Faster,
                PlayKey::Slower,
                PlayKey::Restart
            ]
        );
        assert_eq!(clock(75.9), "1:15");
    }

    #[test]
    fn reattach_command_is_quoted() {
        let t = TmuxTarget {
            socket: "/tmp/tmux-1000/my sock".into(),
            session: "it's".into(),
        };
        assert_eq!(
            t.command(),
            r"tmux -S '/tmp/tmux-1000/my sock' -CC attach -t 'it'\''s'"
        );
        let d = TmuxTarget {
            socket: String::new(),
            session: "main".into(),
        };
        assert_eq!(d.command(), "tmux -CC attach -t 'main'");
    }

    #[test]
    fn failure_stays_small() {
        // clippy's result_large_err fires at 128 bytes. PathBuf is 8 bytes
        // larger on Windows, so elsewhere keep room for that.
        let windows_extra = if cfg!(windows) { 0 } else { 8 };
        assert!(std::mem::size_of::<Failure>() + windows_extra < 128);
    }

    #[test]
    fn jump_host_failures_name_the_hop() {
        let f = Failure::Other("authentication failed".into()).on_jump_host("bastion");
        assert_eq!(f.summary(), "jump host bastion: authentication failed");
        let f = Failure::HostKeyChanged {
            host: "[10.0.0.1]:2222".into(),
            presented: "SHA256:new".into(),
            expected: vec!["SHA256:old".into()],
            known_hosts: PathBuf::from("known_hosts"),
            jump_host: None,
        }
        .on_jump_host("bastion");
        assert_eq!(
            f.summary(),
            "blocked: the host key of [10.0.0.1]:2222 (jump host bastion) has changed"
        );
        // The host itself stays as recorded, for ssh-keygen -R.
        assert!(matches!(f, Failure::HostKeyChanged { host, .. } if host == "[10.0.0.1]:2222"));
    }

    #[test]
    fn old_tmux_versions() {
        assert!(tmux_too_old("2.9a"));
        assert!(!tmux_too_old("3.0"));
        assert!(!tmux_too_old("3.4"));
        assert!(!tmux_too_old("next-3.6"));
        assert!(!tmux_too_old("openbsd-7.4"));
    }
}
