// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The FeroShell window: menu bar, optional tab bar and side pane, one
//! terminal per tab, and the dialogs.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, FontId, Key, Rect, RichText, Vec2};
use fero_core::config::{AuthPreference, Profile};
use fero_core::term::TerminalSettings;
use fero_core::traits::{SecretId, Secrets};
use feroshell_platform::{Keychain, Paths};

use crate::broadcast::{Fanout, Scope};
use crate::dialogs::{
    self, Editor, EditorResult, FailedChoice, PromptState, QuickConnect, QuickResult,
};
use crate::files::{ActiveTab, Files};
use crate::find::FindBar;
use crate::fonts;
use crate::forwards::{ForwardsPage, ForwardsTab};
use crate::keys::{Command, Keymap};
use crate::logging::{LogSink, SinkKind};
use crate::palette::{EditorOutcome, Entry as PaletteEntry, KeyEditor, PaletteState, Target};
use crate::profiles::ProfileStore;
use crate::reconnect::{Retry, Seen, Step};
use crate::session::{
    Answer, Failure, LogSlot, Prompt, SessionConfig, SessionHandle, SessionLog, Status, TmuxCmd,
};
use crate::settings::{FONT_SIZE_RANGE, SettingsFile, TabBar};
use crate::sidepane::{FileInfo, Page, PaneAction, SidePane};
use crate::splits::{Dir, Divider, Layout, MAX_PANES, Side, Toward, drop_preview, drop_side};
use crate::ssh_hosts::{SshConfig, is_from_config};
use crate::tmux_ui::{PanelAction, TmuxTab};

mod desktop_tab;
mod diff_tab;
mod stop_bar;
mod tmux_keys;
mod tmux_panes;
mod tmux_share;
mod worktrees;
use crate::view::TerminalView;
use crate::view::{MenuItem, TermIo};
use fero_core::tmux::{PaneId, Split, WindowId};

/// What `main` read from the command line.
pub struct Start {
    /// A session name or `[user@]host[:port]` to connect to.
    pub destination: Option<String>,
    /// Open this workspace at start (`--workspace NAME`).
    pub workspace: Option<String>,
    /// `-N`: the destination's forwards only, no shell.
    pub tunnels_only: bool,
    /// `--local [command]`: a local shell (the command, if any) instead
    /// of a destination.
    pub local: Option<String>,
}

impl Start {
    /// Reads the sessions and settings through `persist` (the vault once
    /// it is open).
    #[must_use]
    pub fn startup(self, persist: Arc<crate::vault::Persist>) -> Startup {
        let paths = persist.paths().clone();
        let settings = SettingsFile::load_persisted(persist.clone());
        let profiles =
            ProfileStore::load(Arc::new(crate::vault::PersistStorage::new(persist.clone())));
        let default_user = feroshell_platform::user_name().unwrap_or_else(|| "user".into());
        let home = feroshell_platform::home_dir().unwrap_or_default();
        let ssh_config = SshConfig::load(paths.ssh_config.clone(), &home, &default_user);
        let tunnels_only = self.tunnels_only;
        let local = self
            .local
            .map(|c| local_shell_profile(Some(c.as_str()).filter(|c| !c.is_empty())));
        let connect = local.or_else(|| {
            self.destination.map(|d| {
                let mut p = resolve_destination(&d, &profiles.0, &ssh_config, &default_user);
                if tunnels_only {
                    tunnels_only_profile(&mut p);
                }
                p
            })
        });
        Startup {
            paths,
            persist,
            settings,
            profiles,
            ssh_config,
            connect,
            workspace: self.workspace,
        }
    }
}

/// The window: the lock screen until the master password is typed, then
/// FeroShell.
pub enum Root {
    Locked(Box<crate::vault_ui::LockScreen>, Start),
    Open(Box<App>),
    /// Between the two, for one moment.
    Opening,
}

impl eframe::App for Root {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        if let Root::Locked(lock, _) = self
            && let Some(persist) = lock.show(ui)
        {
            let Root::Locked(_, start) = std::mem::replace(self, Root::Opening) else {
                unreachable!()
            };
            let startup = start.startup(persist);
            let [w, h] = startup.settings.0.settings.window_size;
            let ctx = ui.ctx().clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(w, h)));
            *self = Root::Open(Box::new(App::new(&ctx, startup)));
            ctx.request_repaint();
            return;
        }
        if let Root::Open(app) = self {
            app.ui(ui, frame);
        }
    }

    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        if let Root::Open(app) = self {
            app.on_exit(gl);
        }
    }
}

/// Everything the app needs from `main`.
pub struct Startup {
    /// Where files live.
    pub paths: Paths,
    /// Plain files or the master password vault.
    pub persist: Arc<crate::vault::Persist>,
    /// Loaded settings (plus a warning to show, if any).
    pub settings: (SettingsFile, Option<String>),
    /// Loaded profiles (plus a warning).
    pub profiles: (ProfileStore, Option<String>),
    /// `~/.ssh/config`.
    pub ssh_config: SshConfig,
    /// Connect to this at start (from the command line).
    pub connect: Option<Profile>,
    /// Open this workspace at start (`--workspace NAME`).
    pub workspace: Option<String>,
}

struct Tab {
    id: u64,
    profile: Profile,
    session: SessionHandle,
    view: TerminalView,
    prompt: PromptState,
    activity: bool,
    /// The last notification a program asked for while the tab was not in
    /// view (cleared when it is shown).
    notice: Option<String>,
    /// When the last desktop notification for this tab went out.
    notified_at: Option<Instant>,
    /// The quiet watch and whether it waits for the user (coding agents,
    /// Session › Notify when this pane goes quiet).
    attn: crate::attention::Attention,
    tmux: TmuxTab,
    /// Bumped whenever the session is replaced (a reconnect).
    generation: u64,
    /// Reconnecting by itself after a drop.
    retry: Option<Retry>,
    /// The tab (in the tab bar) this terminal is a pane of; its layout
    /// is `App::layouts[group]`.
    group: u64,
    /// Left out when input is broadcast.
    no_broadcast: bool,
    /// This terminal's own font size (`None`: the default from the
    /// settings). Changed with the zoom keys while it has the keyboard.
    font_size: Option<f32>,
    /// A theme picked for this terminal (View › Theme), over the session's.
    theme: Option<String>,
    /// A font family picked for this terminal (View › Font (this pane)),
    /// over the session's and the settings'.
    font: Option<String>,
    /// A recording played back (no connection) from this file.
    playback: Option<std::path::PathBuf>,
    /// A diff tab (Show what changed here): no connection of its own.
    diff: Option<Box<diff_tab::DiffTab>>,
    /// A remote desktop tab (Session › Remote desktop): the picture over
    /// a text tab for its messages and prompts.
    desktop: Option<Box<desktop_tab::DesktopTab>>,
    /// The find bar, while open.
    find: Option<FindBar>,
    /// A name the user gave it (Rename terminal); over what the server
    /// sets.
    name: Option<String>,
    /// What the connection log has of this terminal's connection.
    connlog: TabLog,
    /// Where it was when it was hidden, to show it there again.
    hidden_from: Option<HiddenFrom>,
    /// Word wrap is off in this pane (Window › Word wrap in this pane):
    /// long lines stay one row, scrolled across.
    no_wrap: bool,
}

/// Where a hidden terminal was: its place in its tab's split, and the
/// tab's place in the tab bar.
#[derive(Debug, Clone)]
struct HiddenFrom {
    spot: Option<crate::splits::Spot>,
    tab_at: usize,
}

/// Where a terminal's connection is in the connection log.
#[derive(Debug, Default)]
struct TabLog {
    /// The connection ([`Tab::generation`]) this is about.
    generation: u64,
    /// Logged as connected, at this time (seconds since 1970).
    up_since: Option<u64>,
    /// Its end is logged.
    ended: bool,
}

/// The connection log's fields for `tab`'s connection (time and kind to
/// be set): FeroSSH's columns.
fn connlog_base(
    profiles: &fero_core::config::ProfileList,
    hosts: &SshConfig,
    tab: &Tab,
) -> crate::connlog::Entry {
    let p = &tab.profile;
    let mut via: Vec<String> = Vec::new();
    if let Some(x) = &p.proxy {
        via.push(format!("proxy {}:{}", x.host, x.port));
    }
    if !p.proxy_command.is_empty() {
        via.push("ProxyCommand".to_owned());
    }
    match profiles.jump_chain(p) {
        // FeroSSH's form: each hop as user@host:port.
        Ok(hops) => via.extend(hops.iter().map(Profile::destination)),
        Err(_) => via.extend(p.jump.iter().map(|j| {
            match j {
                fero_core::config::JumpHost::Profile(id) => profiles
                    .get(id)
                    .map(Profile::destination)
                    .or_else(|| hosts.get(id).map(|h| h.profile.destination()))
                    .unwrap_or_else(|| id.clone()),
                fero_core::config::JumpHost::Destination(d) => d.clone(),
                _ => String::new(),
            }
        })),
    }
    crate::connlog::Entry {
        time: crate::connlog::now(),
        kind: crate::connlog::Kind::Connected,
        protocol: "ssh".to_owned(),
        name: tab.name.clone().unwrap_or_else(|| p.name.clone()),
        address: p.destination(),
        via: via.join(" > "),
        host_key: tab.session.host_key(),
        details: String::new(),
        target: p.id.clone(),
    }
}

/// What happened to `tab`'s connection since the log last looked, as
/// entries to add. `closing`: FeroShell ends it now, saying this.
fn connlog_events(
    profiles: &fero_core::config::ProfileList,
    hosts: &SshConfig,
    tab: &mut Tab,
    closing: Option<&str>,
) -> Vec<crate::connlog::Entry> {
    use crate::connlog::{Kind, duration, now, reason};
    let mut out = Vec::new();
    if tab.local() {
        return out;
    }
    if tab.connlog.generation != tab.generation {
        tab.connlog = TabLog {
            generation: tab.generation,
            ..TabLog::default()
        };
    }
    if tab.connlog.ended {
        return out;
    }
    let status = tab.session.status();
    let finished = status.is_finished();
    // Up now, or was (a connection that ended between two looks).
    if tab.connlog.up_since.is_none()
        && (matches!(status, Status::Connected(_)) || (finished && tab.session.was_connected()))
    {
        let e = connlog_base(profiles, hosts, tab);
        tab.connlog.up_since = Some(e.time);
        out.push(e);
    }
    if !finished && closing.is_none() {
        return out;
    }
    tab.connlog.ended = true;
    let mut e = connlog_base(profiles, hosts, tab);
    let up = tab.connlog.up_since;
    let why = match (closing, &status) {
        (Some(c), _) if up.is_some() => format!("{c}."),
        (Some(c), _) => format!("{c} before the login finished."),
        (None, Status::Closed(m) | Status::Lost(m)) => reason(m),
        (None, Status::Failed(f)) => reason(&f.summary()),
        (None, _) => String::new(),
    };
    if let Status::Failed(
        Failure::HostKeyChanged { presented: k, .. }
        | Failure::HostKeyRevoked { fingerprint: k, .. },
    ) = &status
        && e.host_key.is_empty()
    {
        e.host_key.clone_from(k);
    }
    match up {
        Some(since) => {
            e.kind = if closing.is_none() && matches!(status, Status::Lost(_)) {
                Kind::Lost
            } else {
                Kind::Disconnected
            };
            let up_for = format!("Up {}.", duration(now().saturating_sub(since)));
            e.details = if why.is_empty() {
                up_for
            } else {
                format!("{up_for} {why}")
            };
        }
        None => {
            e.kind = Kind::Failed;
            e.details = why;
        }
    }
    out.push(e);
    out
}

/// An upload for Paste and drop files.
struct PasteJob {
    tab: u64,
    pane: Option<PaneId>,
    host: String,
    done: tokio::sync::oneshot::Receiver<crate::paste_upload::Done>,
}

impl Tab {
    /// A tab with no host of its own: a recording played back or a diff
    /// tab.
    fn local(&self) -> bool {
        self.playback.is_some() || self.diff.is_some() || self.desktop.is_some()
    }

    fn title(&self) -> String {
        let t = self.name.clone().unwrap_or_else(|| {
            self.session
                .title()
                .unwrap_or_else(|| self.profile.name.clone())
        });
        let mut s: String = t.chars().take(32).collect();
        if t.chars().count() > 32 {
            s.push('…');
        }
        s
    }

    fn connected(&self) -> bool {
        !self.session.status().is_finished()
    }

    /// The shown tmux window and its focused pane, in control mode.
    fn tmux_focus(&self) -> Option<(WindowId, PaneId)> {
        // A tmux window shown as a pane, split by tmux: its focused pane.
        if self.session.tmux_link().is_some() {
            let w = self.session.tmux_split_window()?;
            return Some((w.id, self.tmux.focused(&w)?));
        }
        let view = self.session.tmux()?;
        let id = self.tmux.window?;
        let w = view.windows.iter().find(|w| w.id == id)?;
        Some((id, self.tmux.focused(w)?))
    }
}

enum Modal {
    About,
    Shortcuts,
    ConfirmQuit,
    ConfirmCloseTab(u64),
    ConfirmClosePane(u64),
    ConfirmDelete(String),
    ConfirmKillPane(u64, PaneId),
    ConfirmKillWindow(u64, WindowId),
    /// Session › Coding agents › Start … in an existing worktree…: tab,
    /// agent command, the worktrees.
    PickWorktree(u64, String, Vec<crate::worktree::Worktree>),
    /// Remove this agent's worktree…: tab, worktree, its window.
    ConfirmRemoveWorktree(u64, crate::worktree::Worktree, WindowId),
    /// Starting an agent on a Production connection: how, tab, command,
    /// the host's name.
    ConfirmAgentOnProduction(AgentStart, u64, String, String),
    /// Run on hosts…: these hosts have the Production theme or tag.
    ConfirmRunOnProduction(Vec<String>),
    /// Forward web servers they start: an agent's web server listens
    /// here now. Agent tab title, its port there, the address here.
    OpenAgentWebServer(String, u16, String),
    /// Settings › Offer to forward web servers: a terminal printed the
    /// address of a web server on its server. Tab, `user@host`, the
    /// server.
    OfferWebServer(u64, String, crate::coding_agents::LocalUrl),
    /// Answer from the notification: tab, agent, host, the question.
    AnswerAgent(u64, String, String, crate::coding_agents::Question),
    /// Session › tmux › Switch tmux session.
    TmuxSessions(u64),
    /// Session › tmux › Detach other clients.
    ConfirmDetachOthers(u64),
    /// Edit › Clear command history › Every host's.
    ConfirmClearHistory,
    /// An OSC 8 link whose text does not say where it goes.
    ConfirmLink(crate::render::Link),
    /// The tmux keybindings (prefix `?`): the help text, one key per line
    /// with a tab before what it does.
    TmuxKeys(String),
    /// Help › Check for updates found a newer release.
    UpdateAvailable(feroshell_update::Update),
}

/// The settings ticked in the menus.
#[allow(clippy::struct_excessive_bools)]
struct MenuTicks {
    copy_on_select: bool,
    auto_responses: bool,
    font_ligatures: bool,
    suggest: bool,
    right_click_paste: bool,
    full_screen_key: bool,
    auto_reconnect: bool,
    tools_rail: bool,
    tools_pinned: bool,
    tab_strip: bool,
    status_bar: bool,
    notifications: bool,
    bell: bool,
    web_offer: bool,
    timestamps: bool,
    highlight: bool,
    share: bool,
    zmodem: bool,
    tmux_keys: bool,
    reopen_layout: bool,
    window_colours: crate::ui_colours::WindowColours,
}

/// Amber: a dropped connection, maybe coming back.
const LOST: Color32 = Color32::from_rgb(0xe0, 0xa0, 0x40);

/// The colour of the logging mark.
const REC: Color32 = Color32::from_rgb(0xe0, 0x50, 0x50);

/// Points between the panes of a split tab.
/// The divider is a single line of this width.
const DIVIDER_GAP: f32 = 1.0;
/// Margin around each pane of a split, where its outline is drawn.
const PANE_INSET: f32 = 3.0;
/// How far Alt+Shift+arrows move a pane border, as a share of the split.
const GROW_STEP: f32 = 0.02;
/// Seconds a dragged pane rests over a tab before that tab is shown.
const TAB_HOVER_SHOW: f64 = 0.6;
/// How often a busy terminal's screen is read for web servers.
const WEB_SCAN_EVERY: Duration = Duration::from_millis(300);
/// How long a web server's forward may take to listen here before the
/// browser is given up on (FeroSSH's `PREVIEW_WAIT`).
const WEB_FORWARD_WAIT: Duration = Duration::from_secs(30);

/// View › Theme: the themes in columns by group (as in FeroSSH), the one
/// in use ticked; resting on one shows it on the focused pane.
#[allow(clippy::too_many_arguments)]
fn theme_menu(
    ui: &mut egui::Ui,
    current: Option<&str>,
    picked: bool,
    preview: &mut Option<String>,
    action: &mut Option<Action>,
) {
    use crate::theme::{Group, Theme};
    // Both kinds of entries set it.
    let chosen = std::cell::RefCell::new(None);
    let mut entry = |ui: &mut egui::Ui, name: &str| {
        let on = current.is_some_and(|c| c == name);
        let r = ui.selectable_label(on, name);
        if r.hovered() {
            *preview = Some(name.to_owned());
        }
        if r.clicked() {
            *chosen.borrow_mut() = Some(Action::SetTheme(Some(name.to_owned())));
            ui.close();
        }
    };
    let names = |g: Group| {
        Theme::builtin()
            .iter()
            .filter(move |t| t.group() == g)
            .map(|t| t.name.as_ref())
    };
    let item = |ui: &mut egui::Ui, label: &str, enabled: bool, a: Action| {
        if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
            *chosen.borrow_mut() = Some(a);
            ui.close();
        }
    };
    ui.horizontal_top(|ui| {
        for col in [
            &[Group::Dark][..],
            &[Group::Light],
            &[Group::Warning, Group::Classic],
        ] {
            ui.vertical(|ui| {
                ui.set_min_width(170.0);
                for g in col {
                    ui.label(RichText::new(g.label()).weak().small());
                    for n in names(*g) {
                        entry(ui, n);
                    }
                    ui.add_space(6.0);
                }
                if !col.contains(&Group::Classic) {
                    return;
                }
                // The commands, here rather than under the columns: the
                // dark column is as tall as a small window.
                ui.separator();
                item(
                    ui,
                    "Back to the session's theme",
                    picked,
                    Action::SetTheme(None),
                );
                item(
                    ui,
                    "Save theme for this session",
                    true,
                    Action::SaveSessionTheme,
                );
                if let Some(c) = current {
                    item(
                        ui,
                        "Use as default theme",
                        true,
                        Action::SetDefaultTheme(c.to_owned()),
                    );
                }
                item(ui, "Open themes folder", true, Action::OpenThemesFolder);
            });
        }
    });
    if let Some(a) = chosen.into_inner() {
        *action = Some(a);
    }
}

/// A custom theme as Settings › Custom themes lists it.
struct CustomRow {
    name: String,
    /// Its font and size, when it sets them.
    detail: String,
    warnings: Vec<String>,
}

/// Settings › Custom themes (font and colours), as FeroSSH's: the theme
/// files, ticked when the focused pane uses one, previewed on hover; the
/// files that cannot be used, greyed with why.
fn custom_theme_menu(
    ui: &mut egui::Ui,
    current: Option<&str>,
    rows: &[CustomRow],
    problems: &[(String, String)],
    preview: &mut Option<String>,
    action: &mut Option<Action>,
) {
    if rows.is_empty() && problems.is_empty() {
        ui.add_enabled(false, egui::Button::new("(none yet)"));
    }
    for row in rows {
        let on = current.is_some_and(|c| c.eq_ignore_ascii_case(&row.name));
        let mut label = row.name.clone();
        if !row.warnings.is_empty() {
            label.push_str(" (see file)");
        }
        let mut r = ui
            .add(egui::Button::selectable(on, label).right_text(RichText::new(&row.detail).weak()));
        if !row.warnings.is_empty() {
            r = r.on_hover_text(row.warnings.join("\n"));
        }
        if r.hovered() {
            *preview = Some(row.name.clone());
        }
        if r.clicked() {
            *action = Some(Action::UseCustomTheme(row.name.clone()));
            ui.close();
        }
    }
    for (file, why) in problems {
        ui.add_enabled(false, egui::Button::new(format!("{file}: {why}")));
    }
    ui.separator();
    if ui.button("Save this look as a theme…").clicked() {
        *action = Some(Action::SaveTheme);
        ui.close();
    }
    if ui.button("Open themes folder").clicked() {
        *action = Some(Action::OpenThemesFolder);
        ui.close();
    }
}

/// Tabs are easy to hit and stand out from each other (as in FeroSSH).
const TAB_HEIGHT: f32 = 30.0;
const TAB_MIN_WIDTH: f32 = 110.0;
/// The widest a tab gets, and the narrowest before the row wraps.
const TAB_MAX_WIDTH: f32 = 260.0;
const TAB_FIT_WIDTH: f32 = 90.0;

/// The frame of one tab in the tab strip, as FeroSSH's: flat cells, the
/// selected one in the window colour (the pane's background when the
/// window follows the terminal theme), the others on the strip.
fn tab_frame(palette: &crate::ui_colours::Palette, active: bool) -> egui::Frame {
    let fill = if active {
        palette.active
    } else {
        palette.strip
    };
    egui::Frame::NONE
        .fill(crate::ui_colours::c32(fill))
        .inner_margin(egui::Margin::symmetric(12, 6))
}

/// Codes of a pane's context menu entries (see `App::pane_menu`).
const PANE_NEW_TAB: u32 = 1;
const PANE_LARGER: u32 = 2;
const PANE_SMALLER: u32 = 3;
const PANE_DEFAULT_FONT: u32 = 4;
const PANE_RECEIVE: u32 = 5;
const PANE_CLOSE: u32 = 6;
const PANE_RENAME: u32 = 9;
const PANE_HIDE: u32 = 10;
const PANE_WRAP: u32 = 11;
const VIEW_MENU_BAR: u32 = 7;
const VIEW_FULL_SCREEN: u32 = 8;
/// "Move to tab" entries: this plus the index in `pane_menu_targets`.
const PANE_INTO_TAB: u32 = 100;

/// How far a divider's grab zone reaches into the panes on each side.
const DIVIDER_REACH: f32 = 6.0;

/// Where a divider can be grabbed.
fn grab_zone(d: &Divider) -> Rect {
    d.rect.expand2(match d.dir {
        Dir::Right => Vec2::new(DIVIDER_REACH, 0.0),
        Dir::Down => Vec2::new(0.0, DIVIDER_REACH),
    })
}

/// Red: input goes to more than one terminal.
const BROADCAST: Color32 = Color32::from_rgb(0xd0, 0x40, 0x40);

/// The host a terminal's command history is kept under.
fn history_key(p: &Profile) -> String {
    format!("{}@{}:{}", p.user, p.host, p.port)
}

fn retry_text(r: &Retry) -> String {
    let left = r.wait_left(Instant::now()).as_secs_f32().ceil();
    if left > 0.0 {
        format!("reconnecting in {left:.0} s (attempt {})", r.attempts() + 1)
    } else {
        format!("reconnecting (attempt {})…", r.attempts().max(1))
    }
}

/// Commands from menus, shortcuts, buttons and the side pane, applied at
/// the end of the frame.
/// Shell integration commands on the focused terminal.
#[derive(Debug, Clone, Copy)]
enum ShellCmd {
    /// Up (true) or down to the next prompt.
    Jump(bool),
    SelectOutput,
    CopyLastOutput,
}

/// Session › Replace host key…: what the blocked login showed.
struct ReplaceKey {
    tab: u64,
    /// `host` or `[host]:port`.
    host: String,
    presented: String,
    expected: Vec<String>,
    known_hosts: std::path::PathBuf,
    /// The first question was answered yes.
    sure: bool,
}

/// The ways Session › Coding agents starts an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentStart {
    /// Start … in tmux.
    Tmux,
    /// Start … in a new git worktree.
    NewWorktree,
    /// Start … in an existing worktree….
    ExistingWorktree,
}

/// What a login prompt asks for, in words for a run's report.
fn prompt_what(p: &Prompt) -> &'static str {
    match p {
        Prompt::HostKey(..) => "an unknown host key to be accepted",
        Prompt::Passphrase { .. } => "a key passphrase",
        Prompt::Password { retry: true, .. } => "the password again (the one given was refused)",
        Prompt::Password { .. } => "a password",
        Prompt::KeyboardInteractive(_) => "a code or answer (keyboard-interactive)",
        Prompt::ProxyCommand { .. } => "allowing its ProxyCommand",
        Prompt::PasswordCommand { .. } => "allowing its password command",
        Prompt::SecurityKeyPin { .. } => "a security key PIN",
        Prompt::SecurityKeyTouch { .. } => "a touch of the security key",
        Prompt::ProxyPassword { .. } => "the proxy's password",
        Prompt::ConfirmConnect(_) => "a yes to connect (a security rule asks first)",
        Prompt::AgentSign(_) | Prompt::Zmodem(_) => "an answer",
    }
}

/// Whether a connection counts as Production for Session › Coding agents
/// › Ask before starting on Production: its theme is Production, or its
/// tag (group), or a part of it between slashes, is `production`.
fn is_production(theme: &str, tags: &[String]) -> bool {
    theme.eq_ignore_ascii_case("production")
        || tags.iter().any(|tag| {
            tag.split(['/', ',', ' '])
                .any(|t| t.trim().eq_ignore_ascii_case("production"))
        })
}

/// The options of Session › Coding agents that are on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentOption {
    KittyKeyboard,
    ConfirmProduction,
    WebServers,
    Log,
    AnswerFromNotification,
}

impl AgentOption {
    fn flag(self, s: &mut crate::settings::Settings) -> &mut bool {
        match self {
            Self::KittyKeyboard => &mut s.kitty_keyboard,
            Self::ConfirmProduction => &mut s.agent_confirm_production,
            Self::WebServers => &mut s.agent_web_servers,
            Self::Log => &mut s.agent_log,
            Self::AnswerFromNotification => &mut s.agent_answer_from_notification,
        }
    }

    /// The menu entry and its hover text.
    fn label(self) -> (&'static str, &'static str) {
        match self {
            Self::KittyKeyboard => (
                "Kitty keyboard protocol",
                "Programs may turn on the kitty keyboard protocol, so Shift+Enter, Ctrl+I and \
                 Escape reach them as keys of their own (Claude Code, Codex and others use it). \
                 Off: they get the keys xterm sends.",
            ),
            Self::ConfirmProduction => (
                "Ask before starting on Production",
                "Starting an agent on a connection with the Production theme or a production \
                 tag asks first.",
            ),
            Self::WebServers => (
                "Forward web servers they start",
                "An address on the server's own machine (http://localhost:5173) printed in an \
                 agent's pane is forwarded through the connection and offered to open here.",
            ),
            Self::Log => (
                "Log agent panes",
                "An agent's pane is logged from when it starts, as Session › Log this session, \
                 to the log folder of Settings.",
            ),
            Self::AnswerFromNotification => (
                "Answer from the notification",
                "An agent out of sight that asks yes or no (Claude Code, Codex, aider) shows a \
                 desktop notification of the question, and FeroShell asks it in a dialog, so it \
                 is answered without switching to its tab. Needs Settings › Desktop \
                 notifications.",
            ),
        }
    }
}

enum Action {
    Shell(ShellCmd),
    /// Open the workspace of this name from the workspaces folder.
    OpenWorkspace(String),
    /// Ask for a name and save the layout as a workspace.
    SaveWorkspace,
    /// Make an SSH key on a FIDO2 security key.
    NewSecurityKey,
    /// Make an Ed25519 key file.
    NewKeyFile,
    /// Write the sessions, themes and workspaces to an encrypted file.
    ExportSessions,
    /// Settings › Master password…
    MasterPassword,
    /// Read an encrypted export.
    ImportSessions,
    /// Add a public key to this tab's server.
    CopyKey(u64),
    /// Session › tmux › Attach tmux, in this tab's shell.
    AttachTmux(u64),
    /// Session › Coding agents › Start … in tmux, from this tab.
    StartAgent(u64, String),
    /// Start … in a new git worktree.
    StartAgentWorktree(u64, String),
    /// Start … in an existing worktree….
    ListWorktrees(u64, String),
    /// One of the three above, asked about (on Production) and confirmed.
    StartAgentConfirmed(AgentStart, u64, String),
    /// Remove this agent's worktree (confirmed).
    RemoveWorktree(u64, crate::worktree::Worktree, WindowId),
    /// Show what changed here (side-by-side git diff).
    ShowChanges(u64),
    /// Session › Remote desktop › Open … (RDP or VNC).
    AskDesktop(crate::desktop::Protocol),
    /// Session › tmux › Switch tmux session: list them and pick.
    TmuxSessions(u64),
    /// Session › tmux › Share this session.
    ShareTmux(u64),
    /// Session › tmux › Join a shared session.
    JoinTmux(u64),
    /// Session › tmux › Stop sharing.
    StopSharing(u64),
    OpenWorkspacesFolder,
    /// Move the active tab this many places along the tab bar.
    MoveTabBy(isize),
    /// Join the active tab into the tab before it.
    JoinTab,
    OpenDownloadFolder,
    /// Ask for a new name for terminal `id`.
    Rename(u64),
    /// Help › Check for updates (`true`: the quiet weekly one).
    CheckUpdates(bool),
    /// Help › Check for updates weekly.
    ToggleWeeklyUpdateCheck,
    /// Session › Coding agents › Agent dashboard.
    AgentDashboard,
    /// Session › Notify when this pane goes quiet.
    ToggleQuietWatch(u64),
    /// Session › Coding agents › Paste and drop files.
    TogglePasteUploads,
    /// Session › Coding agents: turn one of its options on or off.
    ToggleAgentOption(AgentOption),
    /// Session › Coding agents › Shift+Enter types a new line.
    SetShiftEnter(crate::input::ShiftEnter),
    /// Upload these for terminal `.0` and type their paths there.
    PasteUpload(u64, Vec<crate::paste_upload::Item>),
    /// Name terminal `id` (`None`: back to what the server or profile says).
    SetName(u64, Option<String>),
    /// Take terminal `id` out of view; it keeps running.
    Hide(u64),
    /// Show terminal `id` (bringing it back if hidden).
    Show(u64),
    ShowSessions,
    ToggleFullScreen,
    ToggleMenuBar,
    /// Open the test pattern page in a new tab.
    TestPattern,
    /// The active terminal's session again in a new tab, in the folder its
    /// shell is in.
    DuplicateTab,
    /// Open a link from a terminal (checked again here).
    OpenLink(crate::render::Link),
    /// Open it without asking (after the confirmation).
    FollowLink(String),
    /// Give the focused terminal this theme (`None`: its session's again).
    SetTheme(Option<String>),
    /// Keep the focused terminal's theme for its session.
    SaveSessionTheme,
    /// View › Font (this pane): the focused pane's own font (`None`: back
    /// to the session's or the settings').
    SetFont(Option<String>),
    /// Make this theme the default.
    SetDefaultTheme(String),
    OpenThemesFolder,
    /// Tools › Open scripts folder.
    OpenScriptsFolder,
    /// Settings › Open links: `SCHEMES[n]` links open here, or no longer.
    OpenLinks(usize, bool),
    /// Settings › Custom themes: give the focused pane a custom theme's
    /// colours, font, size and window colours.
    UseCustomTheme(String),
    /// Settings › Custom themes › Save this look as a theme….
    SaveTheme,
    QuickConnect,
    /// File › Open local shell.
    OpenLocalShell,
    NewProfile,
    EditProfile(String),
    DuplicateProfile(String),
    DeleteProfile(String),
    Connect(Profile),
    /// File › Recent connections: connect to this name or destination.
    ConnectRecent(String),
    /// File › Recent connections › Clear this list.
    ClearRecent,
    CloseTab(u64),
    ForceCloseTab(u64),
    Reconnect(u64),
    /// Edit › Stop following at a match: the bar for the pattern.
    StopAtMatch(u64),
    /// Edit › Follow new output.
    FollowOutput,
    /// Edit › Save selection as script….
    SaveSelectionScript,
    /// Edit › Record keystrokes as script: start, or stop and edit.
    RecordKeystrokes,
    /// Edit › Right-click pastes, from the palette.
    ToggleRightClickPaste,
    /// Settings › Font ligatures.
    ToggleLigatures,
    /// Edit › Clear scrollback.
    ClearScrollback,
    /// Edit › Clear command history: the active terminal's host (`false`)
    /// or, after asking, every host (`true`).
    ClearHistory(bool),
    /// Every host's command history, confirmed.
    ClearAllHistory,
    /// File › Disconnect: end the connection, or stop the retries.
    Disconnect(u64),
    /// File › Reconnect automatically, on or off.
    ToggleAutoReconnect,
    /// Session › Replace host key… (after a host key change).
    ReplaceHostKey(u64),
    /// Skip the wait of an automatic reconnect.
    RetryNow(u64),
    /// Stop reconnecting by itself.
    StopRetry(u64),
    Copy,
    Paste,
    SelectAll,
    ToggleSidePane,
    ShowFiles,
    NextTab(isize),
    Zoom(f32),
    ZoomReset,
    /// Make the focused terminal's font size the default for all.
    ZoomForAll,
    /// Change one terminal's font size (Ctrl+wheel over it).
    ZoomTerminal(u64, f32),
    ShowModal(Modal),
    Quit,
    ForceQuit,
    ForgetPassphrase(String),
    /// Show a tmux window of a tab (`None`: the control-mode panel).
    TmuxShow(u64, Option<WindowId>),
    /// Send a command to a tab's tmux.
    Tmux(u64, TmuxCmd),
    /// Split the focused pane of the active tab: a tmux split in tmux
    /// control mode, otherwise a new connection beside it.
    Split(Split),
    /// Connect in a split of the active tab.
    ConnectSplit(Profile),
    /// Connect all in one new tab, split.
    ConnectGroup(Vec<Profile>),
    /// Close one pane of a split tab (after confirmation if connected).
    ClosePane(u64),
    /// Close the tab `id` is a pane of, with all its panes.
    ForceCloseGroup(u64),
    /// Give the keyboard to this terminal (and show its tab).
    Focus(u64),
    /// Move the keyboard to the next pane that way.
    FocusMove(Toward),
    /// Move the border nearest the active pane (Alt+Shift+arrows).
    GrowPane(Toward),
    /// File › Upload files…: the File transfer with its Upload box open.
    UploadFiles,
    /// Where typed input goes.
    Broadcast(Scope),
    /// Leave a terminal out of broadcasts, or take it back.
    ToggleReceive(u64),
    /// Word wrap in this pane on or off.
    ToggleWrap(u64),
    /// Move a pane somewhere else.
    MovePane(u64, Drop),
    /// Move all panes of a tab (by group) into another tab.
    MoveTab(u64, Drop),
    /// Give each pane of a tab (by group) a tab of its own.
    Unsplit(u64),
    /// Show the active tab's port forwards in the side pane.
    ShowForwards,
    /// Start or stop logging a terminal.
    ToggleLog(u64),
    /// Start or stop recording a terminal (asciicast).
    ToggleRecording(u64),
    /// Write a terminal's scrollback and screen to a log.
    SaveOutput(u64),
    /// The same for every terminal.
    SaveAllOutput,
    /// Play a recording in a new tab.
    Play(std::path::PathBuf),
    /// The Logs page of the side pane.
    ShowLogs,
    /// Open the find bar on the current terminal (or focus it).
    Find,
    /// The next match: older (up) or newer.
    FindStep(bool),
    /// Open the command palette.
    Palette,
    /// Open the key bindings editor.
    KeyBindings,
    /// Open the side pane on this page.
    ShowPage(Page),
    /// Show the log folder in the file manager.
    OpenLogFolder,
}

struct Toast {
    text: String,
    until: Instant,
}

/// The application.
pub struct App {
    runtime: tokio::runtime::Runtime,
    /// The ZMODEM setting, shared with the sessions.
    zmodem: Arc<std::sync::atomic::AtomicBool>,
    paths: Paths,
    /// The connection log (Connection log tool).
    connlog: crate::connlog::Store,
    connlog_page: crate::connlog_ui::Page,
    known_hosts_page: crate::known_hosts_ui::Page,
    /// Tools › Security rules.
    security_page: crate::security_ui::Page,
    theme_rules_page: crate::theme_rules_ui::Page,
    /// Tools › Scripts.
    scripts_page: crate::scripts_ui::Page,
    /// The scripts running in terminals, one per terminal at most.
    script_runs: Vec<crate::script_run::Run>,
    /// Run on hosts…: the hosts being picked, the run waiting for the
    /// Production question, and the run with its report.
    run_picker: Option<crate::batch::Picker>,
    run_pending: Option<(Vec<String>, crate::batch::Run)>,
    run_report: Option<crate::batch::Report>,
    /// Edit › Record keystrokes as script, while it records.
    key_recording: Option<crate::keyrec::KeyRecording>,
    /// Auto-responses: each terminal's watch, and the keys typed there
    /// when it was last fed (typing resumes a paused watch).
    watches: HashMap<u64, (feroshell_script::trigger::Watch, u64)>,
    /// The active terminal and the one before it, for a script's
    /// `@pane last`.
    focus_trail: (Option<u64>, Option<u64>),
    keychain: Arc<dyn Secrets>,
    /// Every host's command history (Edit › Suggest commands as you type).
    histories: crate::history_store::Histories,
    /// The OS keychain itself (`keychain` goes to the vault when set);
    /// none when portable.
    os_keychain: Arc<dyn Secrets>,
    /// Allowed `ProxyCommand` lines (in memory only when portable).
    proxy_approvals: crate::proxycmd::Approvals,
    /// Allowed password command lines (in memory only when portable).
    password_approvals: crate::proxycmd::Approvals,
    /// Plain files or the master password vault.
    persist: Arc<crate::vault::Persist>,
    /// Settings › Master password…
    vault_dialog: Option<crate::vault_ui::VaultDialog>,
    settings: SettingsFile,
    profiles: ProfileStore,
    /// The built-in themes and the theme files.
    themes: crate::theme::Library,
    /// When the theme files were last read.
    themes_read: std::time::Instant,
    /// The window is full screen (as the system last said).
    fullscreen: bool,
    /// The keyword rules last put in use, to notice settings changes.
    highlight_applied: Option<(bool, Vec<crate::highlight::HighlightRule>)>,
    /// The theme under the pointer in View › Theme, shown on the active
    /// tab while it rests there.
    theme_preview: Option<String>,
    tabs: Vec<Tab>,
    active: usize,
    next_tab_id: u64,
    side_pane: SidePane,
    side_pane_open: bool,
    editor: Option<Editor>,
    quick: Option<QuickConnect>,
    modal: Option<Modal>,
    /// Agents' questions waiting for the modal to be free (Session ›
    /// Coding agents › Answer from the notification).
    questions: Vec<(u64, String, String, crate::coding_agents::Question)>,
    /// Terminals hidden from view (Session › Hide terminal), still running.
    hidden: Vec<Tab>,
    /// Tabs running tmux in control mode whose windows are shown as panes
    /// (see `tmux_panes`): out of the tab bar until control mode ends.
    tmux_gateways: Vec<Tab>,
    /// Splits waiting for the tmux window they asked for, by token.
    tmux_splits: HashMap<u64, tmux_panes::PendingSplit>,
    /// Where windows that tmux opened for a split go, until shown:
    /// (gateway, window) to (pane beside, direction) or a new tab.
    tmux_places: HashMap<(u64, WindowId), tmux_panes::Place>,
    /// The layout kept in each gateway's tmux session.
    tmux_sync: HashMap<u64, tmux_panes::SyncState>,
    /// The tmux keybindings' state (prefix pressed, repeating, the tab and
    /// pane that had the keyboard before).
    tmux_key_state: tmux_keys::KeyState,
    /// Tabs (by group) showing one pane zoomed to fill them (tmux prefix
    /// `z`): until `z` again or another pane takes the keyboard.
    zoomed: HashMap<u64, u64>,
    /// The session manager tool's state.
    session_mgr: crate::sessions::Manager,
    /// Save layout as workspace: the name typed, and whether that name's
    /// file is there (then the button replaces it).
    save_workspace: Option<(String, bool)>,
    /// Session › Remote desktop › Open …, while its dialog is up.
    desktop_ask: Option<desktop_tab::DesktopAsk>,
    /// Save this look as a theme…: the name typed.
    save_theme: Option<String>,
    /// Session › Replace host key…, while its two questions are up.
    replace_key: Option<ReplaceKey>,
    /// The key agreed to there, for that tab's next login.
    trust_next: Option<(u64, crate::session::TrustedKey)>,
    /// Tools › Theme manager.
    theme_page: crate::theme_ui::Page,
    /// Theme manager › Use in a rule…: the form.
    theme_rule: Option<crate::theme_ui::RuleDraft>,
    /// Theme manager › Edit colours…: the theme being changed.
    colour_edit: Option<crate::theme_ui::ColourEdit>,
    /// A workspace to open on the next frame (the last layout, at start).
    pending_workspace: Option<crate::workspace::Workspace>,
    /// The side pane's page and whether it was open before the command
    /// palette took it (it goes back after a run or Close).
    palette_return: Option<(Page, bool)>,
    /// The server status bar's samples of the focused terminal's server.
    status_feed: Option<crate::stats::Feed>,
    /// What the command line asked for, run from the second frame on.
    startup_actions: Vec<Action>,
    /// The window colours applied to egui now (set again when they change).
    ui_colours: Option<crate::ui_colours::UiColours>,
    toasts: Vec<Toast>,
    /// Sharing tmux sessions: the dialogs and messages to read.
    sharing: tmux_share::Sharing,
    /// Edit › Stop following at a match, while its bar is open.
    stop_bar: Option<stop_bar::StopBar>,
    font_family: String,
    /// Whether the fonts egui has were loaded with their ligatures.
    font_ligatures: bool,
    /// The pane fonts given to egui (with the terminal font), and those
    /// it has now (usable in text: see `fonts::active_pane_fonts`).
    pane_fonts: Vec<String>,
    pane_fonts_active: std::collections::BTreeSet<String>,
    /// Settings › Open links: whether ssh:// and sftp:// links open here
    /// (read from the system at start and after each change).
    open_links: [bool; 2],
    window_title: String,
    last_save: Instant,
    actions: Vec<Action>,
    quitting: bool,
    default_user: String,
    files: Files,
    forwards: ForwardsPage,
    ssh_config: SshConfig,
    /// The split layout of each tab, by group id.
    layouts: HashMap<u64, Layout>,
    /// Where typed input goes.
    broadcast: Scope,
    /// A divider being dragged: the tab and the divider.
    dragging: Option<(u64, Divider)>,
    /// A pane or tab being dragged somewhere else.
    pane_drag: Option<DragSrc>,
    /// A tab being dragged from the tab strip.
    strip_drag: Option<StripDrag>,
    /// Ctrl+Shift pressed on this pane: a drag of it may start (the
    /// terminal must not select meanwhile).
    pane_press: Option<u64>,
    /// The tab the dragged pane rests over, since when: after a moment
    /// that tab is shown, to drop the pane onto one of its panes.
    drag_hover: Option<(u64, f64)>,
    /// Where the panes of the shown tab were drawn (drop targets).
    pane_rects: Vec<(u64, Rect)>,
    /// An update check under way: whether it is the quiet weekly one, and
    /// its outcome when it comes.
    update_check: Option<(
        bool,
        std::sync::mpsc::Receiver<crate::update_check::Outcome>,
    )>,
    /// Pastes and drops being uploaded for Paste and drop files: the
    /// terminal (and tmux pane) the paths are typed into, its host, and
    /// the upload's outcome when it comes.
    paste_jobs: Vec<PasteJob>,
    /// Worktree scripts under way ([`worktrees`]).
    worktree_jobs: Vec<worktrees::WorktreeJob>,
    /// The tabs a pane's context menu can move it into, this frame.
    pane_menu_targets: Vec<(u64, String)>,
    /// Where each tab's entry in the tab bar was drawn, by group.
    tab_rects: Vec<(u64, Rect)>,
    /// The tab bar (dropping a pane there gives it a new tab).
    tab_bar_rect: Rect,
    /// The keys of every command (defaults plus the user's changes).
    keymap: Keymap,
    /// The command palette, while open.
    palette: Option<PaletteState>,
    /// The key bindings editor, while open.
    key_editor: Option<KeyEditor>,
    new_security_key: Option<crate::newkey::NewSecurityKey>,
    new_key_file: Option<crate::keyfile::NewKeyFile>,
    export_dialog: Option<crate::portable::ExportDialog>,
    import_dialog: Option<crate::portable::ImportDialog>,
    copy_key: Option<crate::keyfile::CopyKey>,
    /// The `.pub` of the key file made last, for the copy dialog.
    made_key: Option<std::path::PathBuf>,
}

/// A tab dragged from the tab strip, as FeroSSH's: along the strip it
/// moves there; below it, the window shows another tab (`home`), and
/// dropping it on one of that tab's panes joins the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StripDrag {
    /// The dragged tab.
    group: u64,
    /// Its terminal, when it has only one (it then moves as that pane).
    single: Option<u64>,
    /// Below the strip: `home` is shown to drop into.
    out: bool,
    /// The tab shown below the strip: the one shown before the drag, a
    /// neighbour, or another tab the pointer rested over.
    home: Option<u64>,
}

/// What is being dragged to a new place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DragSrc {
    /// One pane (by terminal id). Tabs dragged from the strip are
    /// [`StripDrag`].
    Pane(u64),
}

/// Where a dragged pane or tab goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drop {
    /// Next to this pane, on that side (also in another tab).
    Beside(u64, Side),
    /// In this pane's place, which takes the dragged one's.
    Swap(u64),
    /// Into this tab (by group), beside its focused pane.
    IntoTab(u64),
    /// A tab of its own.
    NewTab,
}

impl App {
    /// Create the app (called by eframe once the window exists).
    ///
    /// # Panics
    /// If the tokio runtime cannot be created.
    #[must_use]
    /// Where remembered key passphrases go, for messages.
    fn keychain_name(&self) -> &'static str {
        if self.persist.is_vault() {
            "the master password vault"
        } else {
            Keychain::backend_name()
        }
    }

    /// Settings › Master password…
    fn open_vault_dialog(&mut self) {
        let mut passphrases = Vec::new();
        if !self.persist.is_vault() {
            // What the vault is to hold must be written first.
            if let Err(e) = self.settings.save_now() {
                self.toast(e);
                return;
            }
            let key_files: Vec<String> = self
                .profiles
                .list
                .profiles
                .iter()
                .filter_map(|p| match &p.auth {
                    fero_core::config::AuthPreference::KeyFile { path } => Some(path.clone()),
                    _ => None,
                })
                .collect();
            // A keychain prompt here is acceptable: the user asked.
            passphrases = crate::vault::known_passphrases(&key_files, &*self.os_keychain);
        }
        self.vault_dialog = Some(crate::vault_ui::VaultDialog::new(
            self.persist.clone(),
            passphrases,
        ));
    }

    /// Acts on a finished master password change; says how it went.
    fn vault_done(&mut self, done: crate::vault_ui::Done) -> Result<String, String> {
        use crate::vault_ui::Done;
        // The connection log moved: read it from where it is now.
        self.connlog.reload();
        match done {
            Done::Set { taken, left } => {
                let mut msg = format!(
                    "The master password is set. FeroShell asks for it at each start. \
                     Kept in {}.",
                    self.persist.vault_path().display()
                );
                let mut kept = 0;
                for id in &taken {
                    if self.os_keychain.delete(id).is_err() {
                        kept += 1;
                    }
                }
                if kept > 0 {
                    msg.push_str(&format!(
                        "\n{} could not be removed from the keychain.",
                        crate::portable::count(kept, "key passphrase", "key passphrases")
                    ));
                }
                for l in left {
                    msg.push('\n');
                    msg.push_str(&l);
                }
                Ok(msg)
            }
            Done::Changed => Ok("The master password was changed.".into()),
            Done::Removed(passphrases) => {
                let mut failed = 0;
                for (account, p) in &passphrases {
                    let ok = crate::vault::secret_id(account)
                        .is_some_and(|id| self.os_keychain.set(&id, p).is_ok());
                    if !ok {
                        failed += 1;
                    }
                }
                let mut msg = String::from(
                    "The master password was removed: the sessions, settings and connection \
                     log are plain files again.",
                );
                if self.paths.portable && !passphrases.is_empty() {
                    msg.push_str(&format!(
                        " Portable FeroShell keeps no passwords on this PC: {} must be typed again.",
                        crate::portable::count(
                            passphrases.len(),
                            "remembered key passphrase",
                            "remembered key passphrases"
                        )
                    ));
                } else if !passphrases.is_empty() {
                    msg.push_str(&format!(
                        " {} went back to {}.",
                        crate::portable::count(
                            passphrases.len() - failed,
                            "remembered key passphrase",
                            "remembered key passphrases"
                        ),
                        Keychain::backend_name()
                    ));
                }
                if failed > 0 && !self.paths.portable {
                    msg.push_str(&format!(
                        " {} could not be stored there and must be typed again.",
                        crate::portable::count(failed, "passphrase", "passphrases")
                    ));
                }
                Ok(msg)
            }
        }
    }

    pub fn new(egui_ctx: &egui::Context, startup: Startup) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("feroshell-ssh")
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (settings, settings_warning) = startup.settings;
        let (profiles, profiles_warning) = startup.profiles;
        let font_family = settings.settings.font_family().to_owned();
        let font_ligatures = settings.settings.font_ligatures;
        let (keymap, key_problems) = Keymap::with_overrides(&settings.settings.key_bindings);
        fonts::set_sizes(egui_ctx);
        if let Err(e) = fonts::install(egui_ctx, &font_family, &[], font_ligatures) {
            eprintln!("{e}");
        }
        let themes = crate::theme::Library::load(&startup.paths.config_dir.join("themes"));
        if startup.paths.portable {
            let _ = crate::files::EDIT_BASE.set(startup.paths.config_dir.join("edit"));
        }
        // Portable: nothing goes to this PC's keychain.
        let os_keychain: Arc<dyn Secrets> = if startup.paths.portable {
            Arc::new(crate::vault::NoKeychain)
        } else {
            Arc::new(Keychain::new())
        };
        // Portable: allowed command lines are not kept in a folder that
        // travels; each run asks again.
        let (proxy_approvals, password_approvals) = if startup.paths.portable {
            (
                crate::proxycmd::Approvals::memory(),
                crate::proxycmd::Approvals::memory(),
            )
        } else {
            (
                crate::proxycmd::Approvals::File(crate::proxycmd::approvals_path(
                    &startup.paths.config_dir,
                )),
                crate::proxycmd::Approvals::File(crate::passwordcmd::approvals_path(
                    &startup.paths.config_dir,
                )),
            )
        };
        let keychain: Arc<dyn Secrets> = Arc::new(crate::vault::PersistSecrets::new(
            startup.persist.clone(),
            os_keychain.clone(),
        ));
        let repaint = egui_ctx.clone();
        let histories = crate::history_store::Histories::new(
            crate::history_store::dir(&startup.paths.connection_log),
            keychain.clone(),
            move || repaint.request_repaint(),
        );
        let mut app = Self {
            runtime,
            zmodem: Arc::new(std::sync::atomic::AtomicBool::new(settings.settings.zmodem)),
            connlog: crate::connlog::Store::persisted(startup.persist.clone()),
            connlog_page: crate::connlog_ui::Page::default(),
            known_hosts_page: crate::known_hosts_ui::Page::default(),
            security_page: crate::security_ui::Page::default(),
            theme_rules_page: crate::theme_rules_ui::Page::default(),
            scripts_page: crate::scripts_ui::Page::default(),
            script_runs: Vec::new(),
            run_picker: None,
            run_pending: None,
            run_report: None,
            key_recording: None,
            watches: HashMap::new(),
            focus_trail: (None, None),
            paths: startup.paths,
            keychain,
            histories,
            os_keychain,
            proxy_approvals,
            password_approvals,
            persist: startup.persist,
            vault_dialog: None,
            side_pane_open: settings.settings.side_pane_open,
            themes,
            theme_preview: None,
            themes_read: std::time::Instant::now(),
            highlight_applied: None,
            fullscreen: false,
            settings,
            profiles,
            tabs: Vec::new(),
            active: 0,
            next_tab_id: 1,
            side_pane: SidePane::default(),
            editor: None,
            quick: None,
            modal: None,
            questions: Vec::new(),
            hidden: Vec::new(),
            tmux_gateways: Vec::new(),
            tmux_splits: HashMap::new(),
            tmux_places: HashMap::new(),
            tmux_sync: HashMap::new(),
            tmux_key_state: tmux_keys::KeyState::default(),
            zoomed: HashMap::new(),
            session_mgr: crate::sessions::Manager::default(),
            save_workspace: None,
            desktop_ask: None,
            save_theme: None,
            replace_key: None,
            trust_next: None,
            theme_page: crate::theme_ui::Page::default(),
            theme_rule: None,
            colour_edit: None,
            pending_workspace: None,
            startup_actions: Vec::new(),
            palette_return: None,
            status_feed: None,
            ui_colours: None,
            toasts: Vec::new(),
            sharing: tmux_share::Sharing::default(),
            stop_bar: None,
            font_family,
            font_ligatures,
            pane_fonts: Vec::new(),
            pane_fonts_active: std::collections::BTreeSet::new(),
            open_links: crate::url_handlers::SCHEMES.map(crate::url_handlers::is_on),
            window_title: String::new(),
            last_save: Instant::now(),
            actions: Vec::new(),
            quitting: false,
            default_user: feroshell_platform::user_name().unwrap_or_else(|| "user".into()),
            files: Files::default(),
            forwards: ForwardsPage::default(),
            ssh_config: startup.ssh_config,
            layouts: HashMap::new(),
            broadcast: Scope::Off,
            dragging: None,
            pane_drag: None,
            strip_drag: None,
            pane_press: None,
            drag_hover: None,
            pane_rects: Vec::new(),
            update_check: None,
            paste_jobs: Vec::new(),
            worktree_jobs: Vec::new(),
            pane_menu_targets: Vec::new(),
            tab_rects: Vec::new(),
            tab_bar_rect: Rect::NOTHING,
            keymap,
            palette: None,
            key_editor: None,
            new_security_key: None,
            new_key_file: None,
            export_dialog: None,
            import_dialog: None,
            copy_key: None,
            made_key: None,
        };
        for w in [settings_warning, profiles_warning].into_iter().flatten() {
            app.toast(w);
        }
        if !key_problems.is_empty() {
            app.toast(format!(
                "Some key bindings in the settings were skipped: {}",
                key_problems.join("; ")
            ));
        }
        if let Some(name) = startup.workspace {
            app.startup_actions.push(Action::OpenWorkspace(name));
        } else if let Some(p) = startup.connect {
            app.startup_actions.push(Action::Connect(p));
        } else if app.settings.settings.reopen_last_layout {
            let last = app.last_layout_path();
            if last.is_file() {
                match crate::workspace::read(&last) {
                    Ok(ws) => app.pending_workspace = Some(ws),
                    Err(e) => app.toast(format!("The last layout did not open: {e}")),
                }
            }
        }
        app
    }

    /// The log folder in use.
    fn log_dir(&self) -> std::path::PathBuf {
        self.settings
            .settings
            .log_dir()
            .unwrap_or_else(|| self.paths.log_dir.clone())
    }

    /// A new log or recording for session `name` in the log folder.
    /// Ok: the sink and a message saying where it goes.
    fn open_sink(&self, name: &str, kind: SinkKind) -> Result<(LogSink, String), String> {
        let dir = self.log_dir();
        match LogSink::open(&dir, name, kind, self.settings.settings.log_timestamps) {
            Ok(mut sink) => {
                sink.note(&format!("log of {name} started"));
                let what = if matches!(kind, SinkKind::Cast { .. }) {
                    "Recording to"
                } else {
                    "Logging to"
                };
                let msg = format!("{what} {}", sink.path().display());
                Ok((sink, msg))
            }
            Err(e) => Err(format!("Cannot write to {}: {e}", dir.display())),
        }
    }

    fn log_kind(&self) -> SinkKind {
        SinkKind::Log(self.settings.settings.log_format)
    }

    /// Start logging `session` (a terminal of session `name`).
    /// Start the log of `session`; whether it could be opened.
    fn start_log(&mut self, session: &SessionHandle, name: &str) -> bool {
        let (msg, ok) = match self.open_sink(name, self.log_kind()) {
            Ok((sink, msg)) => {
                session.set_log(Some(sink));
                (msg, true)
            }
            Err(msg) => (msg, false),
        };
        self.toast(msg);
        ok
    }

    /// Start or stop the log or the recording of terminal `id`.
    fn toggle_file(&mut self, id: u64, which: LogSlot) {
        let Some(i) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        if self.tabs[i].local() {
            self.toast("A recording being played or a diff tab is not logged");
            return;
        }
        if which == LogSlot::Log
            && self.tabs[i].session.limits().log_session
            && self.tabs[i].session.log_path().is_some()
        {
            self.toast("A security rule keeps this session logged; the log cannot be turned off");
            return;
        }
        if let Some(path) = self.tabs[i].session.set_file(which, None) {
            let what = match which {
                LogSlot::Log => "Log",
                LogSlot::Recording => "Recording",
            };
            self.toast(format!("{what} saved: {}", path.display()));
            return;
        }
        let kind = match which {
            LogSlot::Log => self.log_kind(),
            LogSlot::Recording => {
                let (cols, rows) = self.tabs[i].session.size();
                SinkKind::Cast { cols, rows }
            }
        };
        let msg = match self.open_sink(&self.tabs[i].profile.name, kind) {
            Ok((sink, msg)) => {
                self.tabs[i].session.set_file(which, Some(sink));
                msg
            }
            Err(msg) => msg,
        };
        self.toast(msg);
    }

    /// Write what terminal `i` holds (scrollback and screen) to a log.
    fn save_output(&self, i: usize) -> Result<std::path::PathBuf, String> {
        let t = &self.tabs[i];
        let lines = t.session.all_text_lines();
        crate::logging::save_lines(&self.log_dir(), &t.profile.name, &lines)
            .map_err(|e| format!("Cannot save the output of {}: {e}", t.profile.name))
    }

    /// Open recording `path` in a new tab, playing.
    fn play(&mut self, ctx: &egui::Context, path: &std::path::Path) {
        self.play_file(ctx, path);
    }

    fn play_file(&mut self, ctx: &egui::Context, path: &std::path::Path) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                self.toast(format!("Cannot read {}: {e}", path.display()));
                return;
            }
        };
        let mut rec = match crate::cast::parse(&text) {
            Ok(r) => r,
            Err(e) => {
                self.toast(format!("Cannot play {}: {e}", path.display()));
                return;
            }
        };
        let file = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if rec.title.trim().is_empty() {
            rec.title.clone_from(&file);
        }
        self.play_recording(ctx, rec, &file, Some(path.to_owned()));
    }

    /// Play `rec` in a new tab named `name`; `path` is its file, if any
    /// (none for the test pattern; it is a recording all the same: no
    /// logging, no reconnect).
    fn play_recording(
        &mut self,
        ctx: &egui::Context,
        rec: crate::cast::Recording,
        name: &str,
        path: Option<std::path::PathBuf>,
    ) {
        let s = &self.settings.settings;
        // No clipboard writes or title changes from a recording.
        let settings = TerminalSettings::default().with_scrollback_lines(s.scrollback_lines);
        let wake_ctx = ctx.clone();
        let session =
            SessionHandle::play(self.runtime.handle(), rec, settings, 80, 24, move || {
                wake_ctx.request_repaint()
            });
        let mut profile = Profile::new(format!("▶ {name}"), "", "");
        profile.auto_reconnect = false;
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        let tab = Tab {
            id,
            profile,
            session,
            view: TerminalView::default(),
            prompt: PromptState::default(),
            activity: false,
            notice: None,
            notified_at: None,
            attn: crate::attention::Attention::default(),
            tmux: TmuxTab::default(),
            generation: 0,
            retry: None,
            group: id,
            no_broadcast: true,
            font_size: None,
            theme: None,
            font: None,
            playback: Some(path.unwrap_or_default()),
            diff: None,
            desktop: None,
            find: None,
            name: None,
            connlog: TabLog::default(),
            hidden_from: None,
            no_wrap: false,
        };
        self.layouts.insert(tab.group, Layout::single(tab.id));
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    /// Open the find bar on the current terminal, or put the keyboard in
    /// it. It starts with the selected text (one line), or what was
    /// searched last.
    fn open_find(&mut self) {
        let regex = self.settings.settings.find_regex;
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        if t.tmux.active {
            self.toast(
                "Find works in plain terminals; in a tmux window use tmux's own search for now",
            );
            return;
        }
        let selected = t
            .view
            .selected_text(&t.session)
            .filter(|s| !s.contains('\n') && !s.trim().is_empty());
        match &mut t.find {
            Some(bar) => {
                if let Some(s) = selected {
                    bar.text = s;
                }
                bar.focus = true;
            }
            None => {
                let text = selected.unwrap_or_default();
                t.find = Some(FindBar::new(&text, regex));
            }
        }
    }

    /// Everything the palette offers now: the commands that apply, the
    /// saved sessions and the `~/.ssh/config` hosts.
    fn palette_entries(&self) -> Vec<PaletteEntry> {
        let mut out: Vec<PaletteEntry> = Command::ALL
            .iter()
            .filter(|c| **c != Command::Palette && self.command_action(**c).is_some())
            .map(|c| PaletteEntry {
                target: Target::Command(*c),
                title: c.info().title.to_owned(),
                detail: c.info().menu.to_owned(),
                keys: self.keymap.labels(*c),
            })
            .collect();
        for p in &self.profiles.list.profiles {
            out.push(PaletteEntry {
                target: Target::Session(p.id.clone()),
                title: p.name.clone(),
                detail: p.destination(),
                keys: String::new(),
            });
        }
        for h in self.ssh_config.hosts() {
            out.push(PaletteEntry {
                target: Target::Host(h.profile.id.clone()),
                title: h.profile.name.clone(),
                detail: h.profile.destination(),
                keys: String::new(),
            });
        }
        for name in crate::workspace::list(&self.workspaces_dir()) {
            out.push(PaletteEntry {
                target: Target::Workspace(name.clone()),
                title: name,
                detail: String::new(),
                keys: String::new(),
            });
        }
        out
    }

    /// Run what was picked in the palette.
    fn run_target(&mut self, target: &Target) {
        crate::palette::remember(&mut self.settings.settings.palette_recent, target.key());
        match target {
            Target::Command(c) => match self.command_action(*c) {
                Some(a) => self.actions.push(a),
                None => self.toast(format!("{} does not apply here", c.info().title)),
            },
            Target::Session(id) => {
                if let Some(p) = self.profiles.list.get(id).cloned() {
                    self.actions.push(Action::Connect(p));
                }
            }
            Target::Host(id) => {
                if let Some(h) = self.ssh_config.get(id) {
                    self.actions.push(Action::Connect(h.profile.clone()));
                }
            }
            Target::Workspace(name) => self.actions.push(Action::OpenWorkspace(name.clone())),
        }
    }

    fn toast(&mut self, text: impl Into<String>) {
        let text = text.into();
        // The same message again (a notification repeated) is not stacked.
        if self.toasts.iter().any(|t| t.text == text) {
            return;
        }
        self.toasts.push(Toast {
            text,
            until: Instant::now() + Duration::from_secs(6),
        });
    }

    /// The font of terminal `index`: its own size, or the default; its
    /// own family (or its session's), once egui has it, else the
    /// settings' font.
    fn font_of(&self, index: usize) -> FontId {
        let tab = self.tabs.get(index);
        let size = tab
            .and_then(|t| t.font_size)
            .unwrap_or(self.settings.settings.font_size);
        match tab
            .and_then(|t| self.pane_font(t))
            .filter(|f| self.pane_fonts_active.contains(f))
        {
            Some(f) => FontId::new(size, fonts::pane_family(&f)),
            None => FontId::monospace(size),
        }
    }

    /// The font family terminal `t` asks for: its own pick, else its
    /// session's saved font; `None` for the settings' font.
    fn pane_font(&self, t: &Tab) -> Option<String> {
        let s = &self.settings.settings;
        t.font
            .clone()
            .or_else(|| s.session_fonts.get(&self.session_key(&t.profile)).cloned())
            .or_else(|| {
                // A theme rule's font, when the font is here.
                let p = &t.profile;
                s.theme_rules
                    .iter()
                    .filter(|r| r.matches(&p.name, &p.host, &crate::security::tags_of(p)))
                    .find_map(|r| r.font.clone())
                    .filter(|f| fonts::installed(f))
            })
            .filter(|f| !f.eq_ignore_ascii_case(self.settings.settings.font_family()))
    }

    /// Give egui every pane font in use (a frame later they can be drawn
    /// with), and note those it has.
    fn update_pane_fonts(&mut self, ctx: &egui::Context) {
        self.pane_fonts_active = fonts::active_pane_fonts(ctx);
        let mut wanted: Vec<String> = self
            .tabs
            .iter()
            .filter_map(|t| self.pane_font(t))
            // The theme manager's picked font, for its preview.
            .chain(
                (self.side_pane_open && self.side_pane.page == Page::Themes)
                    .then(|| self.theme_page.picked_font().map(str::to_owned))
                    .flatten(),
            )
            .filter(|f| fonts::installed(f))
            .collect();
        wanted.sort();
        wanted.dedup();
        // Added ones are loaded at once; unused ones stay until the next
        // change, which saves reading fonts again while picking.
        if wanted.iter().any(|f| !self.pane_fonts.contains(f)) {
            self.pane_fonts.extend(wanted);
            self.pane_fonts.sort();
            self.pane_fonts.dedup();
            if let Err(e) = fonts::install(
                ctx,
                &self.font_family,
                &self.pane_fonts,
                self.font_ligatures,
            ) {
                self.toast(e);
            }
        }
    }

    fn active_tab(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    fn session_config(&self, profile: Profile) -> SessionConfig {
        let s = &self.settings.settings;
        // Resolved now, so a reconnect uses the jump hosts as saved then.
        // Jump hosts from ~/.ssh/config are resolved through it.
        let jumps = self
            .ssh_config
            .route_list(&profile, &self.profiles.list)
            .and_then(|list| list.jump_chain(&profile).map_err(|e| e.to_string()));
        let mut profile = profile;
        let security = self.security_limits(&profile, jumps.as_deref().unwrap_or_default());
        // What the rules forbid, whatever the connection itself says.
        profile.forward_agent &= !security.target.no_agent_forwarding;
        profile.log_session |= security.target.log_session;
        SessionConfig {
            jumps,
            profile,
            known_hosts: self.paths.known_hosts.clone(),
            terminal: TerminalSettings::default()
                .with_scrollback_lines(s.scrollback_lines)
                .with_clipboard_write(s.allow_clipboard_write && !security.target.no_clipboard)
                .with_title_change(s.allow_title_change)
                .with_kitty_keyboard(s.kitty_keyboard),
            // Portable: only the vault on the stick can keep them.
            offer_keychain: s.offer_keychain && (!self.paths.portable || self.persist.is_vault()),
            reattach_tmux: None,
            extra_forwards: Vec::new(),
            mark_reconnect: false,
            start_dir: None,
            // A keys-only login is never another pane's (password) one.
            share: s.share_connections && !security.route.any_keys_only(),
            proxy_approvals: self.proxy_approvals.clone(),
            password_approvals: self.password_approvals.clone(),
            escape: crate::escape::parse_escape_char(&s.escape_char).unwrap_or(Some(b'~')),
            log: SessionLog::default(),
            zmodem: self.zmodem.clone(),
            security,
            trust_host_key: None,
        }
    }

    /// Replace host key…: two questions, then the old keys go and the tab
    /// logs in again trusting the key that was shown.
    fn replace_key_dialog(&mut self, ctx: &egui::Context) {
        let Some(r) = &mut self.replace_key else {
            return;
        };
        let mut done = None;
        let modal =
            egui::Modal::new(egui::Id::unique(("replace-key", r.tab, r.sure))).show(ctx, |ui| {
                ui.set_width(520.0);
                ui.heading(if r.sure {
                    "Are you sure?"
                } else {
                    "Replace host key"
                });
                let text = if r.sure {
                    crate::hostkey_replace::second_question(&r.host, &r.presented)
                } else {
                    crate::hostkey_replace::first_question(&r.host, &r.presented, &r.expected)
                };
                ui.add(egui::Label::new(text).wrap().selectable(true));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let label = if r.sure {
                        "Replace and reconnect"
                    } else {
                        "Replace…"
                    };
                    if ui
                        .button(RichText::new(label).color(crate::ui_colours::on(ui, LOST)))
                        .clicked()
                    {
                        done = Some(true);
                    }
                    // The safe choice has the focus: Enter does not replace.
                    let cancel = ui.button("Cancel");
                    if !ui.memory(|m| m.focused().is_some()) {
                        cancel.request_focus();
                    }
                    if cancel.clicked() {
                        done = Some(false);
                    }
                });
            });
        if modal.should_close() && done.is_none() {
            done = Some(false);
        }
        match done {
            Some(true) if !r.sure => r.sure = true,
            Some(true) => {
                let r = self.replace_key.take().expect("open");
                let (host, port) = crate::hostkey_replace::parse_token(&r.host);
                match crate::hostkey_replace::forget_in_file(&r.known_hosts, &host, port) {
                    Ok(plan) => {
                        self.toast(crate::hostkey_replace::done_note(&r.host, &plan));
                        self.trust_next = Some((
                            r.tab,
                            crate::session::TrustedKey {
                                host,
                                port,
                                fingerprint: r.presented,
                            },
                        ));
                        self.actions.push(Action::Reconnect(r.tab));
                    }
                    Err(e) => self.toast(format!("The host key was not replaced: {e}")),
                }
            }
            Some(false) => self.replace_key = None,
            None => {}
        }
    }

    /// The connection editor for `p`, offering the tags in use.
    fn editor_for(&self, p: Profile, is_new: bool) -> Editor {
        let mut e = Editor::new(p, is_new);
        e.known_tags = crate::tags::all_used(
            self.profiles
                .list
                .profiles
                .iter()
                .chain(self.ssh_config.hosts().iter().map(|h| &h.profile)),
        );
        e
    }

    /// The saved connections as the theme rules see them.
    fn theme_targets(&self) -> Vec<crate::theme_ui::Target> {
        self.profiles
            .list
            .profiles
            .iter()
            .chain(self.ssh_config.hosts().iter().map(|h| &h.profile))
            .map(|p| (p.name.clone(), p.host.clone(), crate::security::tags_of(p)))
            .collect()
    }

    /// Tools › Theme rules, over the saved connections.
    fn show_theme_rules(&mut self, ui: &mut egui::Ui) -> Option<crate::theme_rules_ui::Change> {
        let all = self.theme_targets();
        let themes: Vec<String> = crate::theme::Theme::builtin()
            .iter()
            .map(|t| t.name.to_string())
            .chain(self.themes.custom.iter().map(|c| c.theme.name.to_string()))
            .collect();
        let rules = self.settings.settings.theme_rules.clone();
        self.theme_rules_page.show(ui, &rules, &all, &themes)
    }

    /// Tools › Security rules, over the saved connections.
    fn show_security_rules(&mut self, ui: &mut egui::Ui) -> Option<crate::security_ui::Change> {
        let all: Vec<crate::security::Known> = self
            .profiles
            .list
            .profiles
            .iter()
            .chain(self.ssh_config.hosts().iter().map(|h| &h.profile))
            .map(crate::security::Known::of)
            .collect();
        let rules = self.settings.settings.security_rules.clone();
        self.security_page.show(ui, &rules, &all)
    }

    /// What the security rules mean for connecting to `profile` through
    /// `jumps`.
    fn security_limits(
        &self,
        profile: &Profile,
        jumps: &[Profile],
    ) -> crate::security::SessionLimits {
        let rules = &self.settings.settings.security_rules;
        if rules.is_empty() {
            return crate::security::SessionLimits::default();
        }
        let saved: Vec<Profile> = self
            .profiles
            .list
            .profiles
            .iter()
            .chain(self.ssh_config.hosts().iter().map(|h| &h.profile))
            .cloned()
            .collect();
        crate::security::for_route(rules, profile, jumps, &saved)
    }

    fn start_session(
        &self,
        ctx: &egui::Context,
        profile: Profile,
        reuse: Option<&SessionHandle>,
        start_dir: Option<String>,
        trust_host_key: Option<crate::session::TrustedKey>,
    ) -> SessionHandle {
        let wake_ctx = ctx.clone();
        let (cols, rows) = reuse.map_or((80, 24), SessionHandle::size);
        let mut config = self.session_config(profile);
        config.trust_host_key = trust_host_key;
        // A reconnect starts in the folder the shell was in.
        config.start_dir = start_dir.or_else(|| reuse.and_then(|r| r.cwd(None)).map(|c| c.path));
        // A tmux session attached by hand is reattached the same way; one
        // from the profile is reattached by the profile's own command.
        if config.profile.tmux_session.trim().is_empty() {
            config.reattach_tmux = reuse.and_then(SessionHandle::tmux_session);
        }
        // Forwards added to the tab come back, unless stopped by hand.
        config.extra_forwards = reuse
            .map(SessionHandle::carried_forwards)
            .unwrap_or_default();
        // A retry after a failed attempt adds no second marker.
        config.mark_reconnect = reuse.is_some_and(SessionHandle::was_connected);
        // A rule's question comes before a new connection, not before a
        // reconnect of one already allowed.
        config.security.ask_first = config.security.any.confirm_connect && reuse.is_none();
        // One log goes on through reconnects.
        if let Some(r) = reuse {
            config.log = r.log_arc();
        }
        SessionHandle::start(
            self.runtime.handle(),
            config,
            self.keychain.clone(),
            reuse.map(SessionHandle::terminal_arc),
            cols,
            rows,
            move || wake_ctx.request_repaint(),
        )
    }

    /// Open a checked link: a web page in the browser, `ssh://` as a new
    /// tab, `sftp://` as a new tab with Files open.
    fn follow_link(&mut self, ctx: &egui::Context, url: &str) {
        use crate::links::Target;
        match crate::links::classify(url) {
            Err(e) => self.toast(format!("Link not opened: {e}")),
            Ok(Target::Web(u)) => {
                if let Err(e) = feroshell_platform::open_url(&u) {
                    self.toast(format!("Could not open the browser: {e}"));
                }
            }
            Ok(Target::Sftp(_)) => {
                let profile =
                    match sftp_profile(url, &self.profiles, &self.ssh_config, &self.default_user) {
                        Ok(p) => p,
                        Err(e) => {
                            self.toast(format!("Link not opened: {e}"));
                            return;
                        }
                    };
                if let Err(e) = profile.validate() {
                    self.toast(format!("Link not opened: {e}"));
                    return;
                }
                self.open_tab(ctx, profile);
            }
            Ok(Target::Ssh(d)) => {
                // As `ssh user@host` would: through ~/.ssh/config.
                let text = d.text();
                let profile = match self.ssh_config.resolve(&text) {
                    Some(h) => h.profile,
                    None => {
                        let mut p = Profile::parse_destination(&text, &self.default_user);
                        p.name = p.destination();
                        p.auth = AuthPreference::Agent;
                        p
                    }
                };
                if let Err(e) = profile.validate() {
                    self.toast(format!("Link not opened: {e}"));
                    return;
                }
                self.open_tab(ctx, profile);
            }
        }
    }

    /// What a session's saved theme is filed under: a saved session by
    /// its id, anything else (ssh_config hosts, quick connects) by name.
    fn session_key(&self, p: &Profile) -> String {
        if self.profiles.list.profiles.iter().any(|x| x.id == p.id) {
            p.id.clone()
        } else {
            p.name.clone()
        }
    }

    /// The theme terminal `index` draws with: its own pick, else its
    /// session's saved theme, else the first matching rule's, else the
    /// default; then the rule's tint, if any, over it.
    fn theme_of(&self, index: usize) -> crate::theme::Theme {
        let Some(t) = self.tabs.get(index) else {
            return crate::theme::Theme::default();
        };
        let s = &self.settings.settings;
        let p = &t.profile;
        // The first matching rule that sets each wins (FeroSSH's rule): a
        // rule that only sets a font does not hide the theme of the next.
        let matching: Vec<&crate::theme::ThemeRule> = s
            .theme_rules
            .iter()
            .filter(|r| r.matches(&p.name, &p.host, &crate::security::tags_of(p)))
            .collect();
        let rule = matching.iter().copied().find(|r| !r.theme.is_empty());
        let tint = matching
            .iter()
            .find(|r| r.tint != crate::theme::Tint::None)
            .and_then(|r| r.tint.mix());
        // The preview shows on the focused pane, which a pick would change.
        let previewed = index == self.active;
        let name = self
            .theme_preview
            .as_deref()
            .filter(|_| previewed)
            .or(t.theme.as_deref())
            .or_else(|| {
                s.session_themes
                    .get(&self.session_key(p))
                    .map(String::as_str)
            })
            .or_else(|| rule.map(|r| r.theme.as_str()).filter(|n| !n.is_empty()))
            .unwrap_or(&s.theme);
        let theme = self
            .themes
            .find(name)
            .or_else(|| self.themes.find(&s.theme))
            .unwrap_or_default();
        match tint {
            Some((colour, amount)) => theme.tinted(colour, amount),
            None => theme,
        }
    }

    /// Takes an opened export in: its sessions (saved), theme and
    /// workspace files, and its settings when `with_settings`.
    fn import_bundle(
        &mut self,
        bundle: &crate::portable::Bundle,
        with_settings: bool,
    ) -> Result<String, String> {
        let mut list = self.profiles.list.clone();
        let mut said = crate::portable::apply(bundle, &mut list, &self.paths.config_dir)?;
        let before = std::mem::replace(&mut self.profiles.list, list);
        if let Err(e) = self.profiles.save() {
            self.profiles.list = before;
            return Err(e);
        }
        if with_settings && let Some(s) = &bundle.settings {
            let window_size = self.settings.settings.window_size;
            self.settings.settings = s.clone().sanitized();
            self.settings.settings.window_size = window_size;
            // Now: an idle window draws no frame to save them on.
            self.settings.save_if_changed()?;
            said.push_str(" Your settings were replaced.");
        }
        self.themes = crate::theme::Library::load(&self.paths.config_dir.join("themes"));
        self.themes_read = std::time::Instant::now();
        Ok(said)
    }

    /// Settings › Custom themes: the focused pane gets the theme's colours,
    /// its font (when installed) and size; its window colours replace
    /// Settings › Window colours.
    fn use_custom_theme(&mut self, name: &str) {
        use crate::theme::WindowSpec;
        use crate::ui_colours::WindowColours;
        let Some(c) = self.themes.custom_named(name).cloned() else {
            self.toast(format!("No theme {name} in the themes folder"));
            return;
        };
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        t.theme = Some(c.theme.name.to_string());
        if let Some(size) = c.size {
            t.font_size = Some(size.clamp(6.0, 72.0));
        }
        let mut missing = None;
        if let Some(f) = c.font {
            if fonts::installed(&f) {
                t.font = Some(f);
            } else {
                missing = Some(f);
            }
        }
        match c.window {
            Some(WindowSpec::Look(look)) => self.settings.settings.window_colours = look,
            Some(WindowSpec::Colours(..)) => {
                self.settings.settings.window_colours = WindowColours::Theme;
            }
            None => {}
        }
        if let Some(f) = missing {
            self.toast(format!(
                "{name}: the font {f} is not installed here; the pane keeps its font"
            ));
        }
    }

    /// Write the focused pane's look (colours, font, size, and the window
    /// colours when they are a fixed look or a custom theme's own) as
    /// theme `name`, and give the pane that theme.
    fn save_theme_file(&mut self, name: &str) -> Result<String, String> {
        use crate::theme::WindowSpec;
        use crate::ui_colours::WindowColours;
        let name = crate::theme::check_name(name)?;
        let t = self.tabs.get(self.active).ok_or("no pane")?;
        let theme = self.theme_of(self.active);
        let s = &self.settings.settings;
        let font = self
            .pane_font(t)
            .unwrap_or_else(|| s.font_family().to_owned());
        let size = t.font_size.unwrap_or(s.font_size);
        let window = match s.window_colours {
            m if m.is_fixed() => Some(WindowSpec::Look(m)),
            WindowColours::Theme => self
                .themes
                .custom_named(&theme.name)
                .and_then(|c| c.window)
                .filter(|w| matches!(w, WindowSpec::Colours(..))),
            _ => None,
        };
        let text = crate::theme::write(&name, &theme, Some(&font), Some(size), window);
        let dir = self.paths.config_dir.join("themes");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        // A theme of this name in another file is replaced there.
        let path = self
            .theme_file_of(&name)
            .unwrap_or_else(|| dir.join(crate::theme::file_name(&name)));
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        self.themes = crate::theme::Library::load(&dir);
        self.themes_read = std::time::Instant::now();
        // A warning theme stays on the pane, so its warnings stay.
        let warning = matches!(
            crate::theme::Theme::builtin_named(&theme.name).map(crate::theme::Theme::group),
            Some(crate::theme::Group::Warning)
        );
        if !warning && let Some(t) = self.tabs.get_mut(self.active) {
            t.theme = Some(name.clone());
        }
        Ok(name)
    }

    /// The file holding custom theme `name`, if one does.
    fn theme_file_of(&self, name: &str) -> Option<std::path::PathBuf> {
        let dir = self.paths.config_dir.join("themes");
        std::fs::read_dir(&dir)
            .ok()?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case(crate::theme::EXTENSION))
            })
            .find(|p| {
                let stem = p
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                std::fs::read_to_string(p)
                    .ok()
                    .and_then(|text| crate::theme::parse_custom(&text, &stem).ok())
                    .is_some_and(|c| c.theme.name.eq_ignore_ascii_case(name.trim()))
            })
    }

    /// Tools › Theme manager.
    fn show_theme_manager(&mut self, ui: &mut egui::Ui) -> Option<crate::theme_ui::Pick> {
        use crate::theme_ui;
        self.reload_themes();
        let s = &self.settings.settings;
        let custom: Vec<(String, String)> = self
            .themes
            .custom
            .iter()
            .map(|c| {
                let mut details = Vec::new();
                if let Some(f) = &c.font {
                    details.push(f.clone());
                }
                if let Some(size) = c.size {
                    details.push(format!("{size} pt"));
                }
                (c.theme.name.to_string(), details.join(" "))
            })
            .collect();
        let rows = theme_ui::rows(&s.theme_rules, &custom, &theme_ui::Font::all());
        let defaults = theme_ui::Defaults {
            theme: self
                .themes
                .find(&s.theme)
                .map_or_else(|| s.theme.clone(), |t| t.name.into_owned()),
            font: s.font_family().to_owned(),
            size: s.font_size,
        };
        let themes = &self.themes;
        let active = &self.pane_fonts_active;
        let family = s.font_family().to_owned();
        self.theme_page.show(
            ui,
            &rows,
            &defaults,
            themes.problems.len(),
            &|name| themes.find(name),
            &|font| {
                if font.eq_ignore_ascii_case(&family) {
                    Some(egui::FontFamily::Monospace)
                } else {
                    active.contains(font).then(|| fonts::pane_family(font))
                }
            },
        )
    }

    /// What the theme manager asked for.
    fn theme_pick(&mut self, pick: crate::theme_ui::Pick) {
        use crate::theme_ui::{ColourEdit, Pick, RuleDraft};
        match pick {
            Pick::Apply(row) => {
                if let Some(name) = row.theme() {
                    if self.themes.custom_named(name).is_some() {
                        self.use_custom_theme(name);
                    } else {
                        self.actions.push(Action::SetTheme(Some(name.to_owned())));
                    }
                } else if let Some(font) = row.font() {
                    if fonts::installed(font) {
                        self.actions.push(Action::SetFont(Some(font.to_owned())));
                    } else {
                        self.font_missing(font);
                    }
                }
            }
            Pick::SetDefault(row) => {
                if let Some(name) = row.theme() {
                    self.actions.push(Action::SetDefaultTheme(name.to_owned()));
                } else if let Some(font) = row.font() {
                    if fonts::installed(font) {
                        self.settings.settings.font_family = font.to_owned();
                        self.toast(format!("New tabs open in {font} now"));
                    } else {
                        self.font_missing(font);
                    }
                }
            }
            Pick::UseInRule(row) => self.theme_rule = Some(RuleDraft::for_row(&row)),
            Pick::EditColours(row) => {
                if let Some(theme) = row.theme().and_then(|n| self.themes.find(n)) {
                    let own = row.group == crate::theme_ui::Group::Custom;
                    self.colour_edit = Some(ColourEdit::new(theme, own));
                }
            }
            Pick::OpenFolder => self.actions.push(Action::OpenThemesFolder),
        }
    }

    /// A font that is not here: its download page opens (FeroSSH's
    /// fonts), or the toast says it comes with Windows.
    fn font_missing(&mut self, font: &str) {
        match fonts::page(font) {
            Some(url) => match feroshell_platform::open_url(url) {
                Ok(()) => self.toast(format!("{font} is not installed: its download page opened")),
                Err(e) => self.toast(format!("{font} is not installed; its page: {url} ({e})")),
            },
            None => self.toast(format!(
                "{font} is not installed here (it comes with Windows)"
            )),
        }
    }

    /// The theme manager's dialogs: Use in a rule… and Edit colours….
    fn theme_dialogs(&mut self, ctx: &egui::Context) {
        use crate::theme_ui::{self, EditDone};
        let targets: Vec<theme_ui::Target> = if self.theme_rule.is_some() {
            self.theme_targets()
        } else {
            Vec::new()
        };
        if let Some(d) = &mut self.theme_rule {
            let themes: Vec<String> = crate::theme::Theme::builtin()
                .iter()
                .map(|t| t.name.to_string())
                .chain(self.themes.custom.iter().map(|c| c.theme.name.to_string()))
                .collect();
            if let Some(done) = theme_ui::rule_dialog(ctx, d, &targets, &themes) {
                self.theme_rule = None;
                if let Some(rule) = done {
                    let n = theme_ui::covered(&rule, &targets).len();
                    let what = [rule.theme.clone(), rule.font.clone().unwrap_or_default()]
                        .into_iter()
                        .filter(|w| !w.is_empty())
                        .collect::<Vec<_>>()
                        .join(" and ");
                    let what = if what.is_empty() {
                        "The tint".to_owned()
                    } else {
                        what
                    };
                    self.settings.settings.theme_rules.push(rule);
                    self.toast(format!(
                        "{what} for {n} saved connection{} and the ones that match later",
                        if n == 1 { "" } else { "s" }
                    ));
                }
            }
        }
        if let Some(e) = &mut self.colour_edit {
            let themes = &self.themes;
            let done = theme_ui::colour_dialog(ctx, e, &|n| themes.custom_named(n).is_some());
            let from = e.original.name.to_string();
            match done {
                None => {}
                Some(EditDone::Cancel) => self.colour_edit = None,
                Some(EditDone::Save(theme)) => {
                    match self.write_custom_theme(&from, &from, &theme) {
                        Ok(()) => {
                            self.colour_edit = None;
                            self.toast(format!("{from}: the colours are saved"));
                        }
                        Err(err) => self.toast(format!("{from} not saved: {err}")),
                    }
                }
                Some(EditDone::SaveAs(name, theme)) => {
                    match crate::theme::check_name(&name).and_then(|name| {
                        self.write_custom_theme(&from, &name, &theme).map(|()| name)
                    }) {
                        Ok(name) => {
                            self.colour_edit = None;
                            self.theme_page.select(theme_ui::Group::Custom, &name);
                            self.toast(format!("Saved as {name}: Apply to this pane uses it"));
                        }
                        Err(err) => self.toast(format!("{name} not saved: {err}")),
                    }
                }
            }
        }
    }

    /// Write `theme`'s colours as custom theme `name`; what `from` (a
    /// custom theme) sets besides colours stays. A theme of that name in
    /// another file is replaced there.
    fn write_custom_theme(
        &mut self,
        from: &str,
        name: &str,
        theme: &crate::theme::Theme,
    ) -> Result<(), String> {
        let extra = self.themes.custom_named(from).cloned();
        let text = crate::theme::write(
            name,
            theme,
            extra.as_ref().and_then(|c| c.font.as_deref()),
            extra.as_ref().and_then(|c| c.size),
            extra.as_ref().and_then(|c| c.window),
        );
        let dir = self.paths.config_dir.join("themes");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = self
            .theme_file_of(name)
            .unwrap_or_else(|| dir.join(crate::theme::file_name(name)));
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        self.themes = crate::theme::Library::load(&dir);
        self.themes_read = std::time::Instant::now();
        Ok(())
    }

    /// Read the theme files again, at most every few seconds (the theme
    /// menu calls this when it opens, so a new or edited file shows up).
    fn reload_themes(&mut self) {
        if self.themes_read.elapsed() > Duration::from_secs(2) {
            self.themes = crate::theme::Library::load(&self.paths.config_dir.join("themes"));
            self.themes_read = std::time::Instant::now();
        }
    }

    fn new_terminal(
        &mut self,
        ctx: &egui::Context,
        profile: Profile,
        group: Option<u64>,
        start_dir: Option<String>,
    ) -> Tab {
        let session = self.start_session(ctx, profile.clone(), None, start_dir, None);
        let forced = session.limits().log_session;
        if !profile.kind.is_desktop()
            && (profile.log_session || forced || self.settings.settings.log_all_sessions)
            && !self.start_log(&session, &profile.name)
            && forced
        {
            // A security rule wants a log, and none could be opened:
            // nothing happens on the connection.
            session.disconnect();
            self.toast(format!(
                "{} was disconnected: a security rule wants its session logged, \
                 and the log could not be opened",
                profile.name
            ));
        }
        let desktop = profile.kind.is_desktop().then(|| {
            Box::new(desktop_tab::saved_desktop(
                &profile,
                &session,
                &self.paths.config_dir,
                &self.profiles.list,
            ))
        });
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        Tab {
            id,
            profile,
            session,
            view: TerminalView::default(),
            prompt: PromptState::default(),
            activity: false,
            notice: None,
            notified_at: None,
            attn: crate::attention::Attention::default(),
            tmux: TmuxTab::default(),
            generation: 0,
            retry: None,
            group: group.unwrap_or(id),
            no_broadcast: false,
            font_size: None,
            theme: None,
            font: None,
            playback: None,
            diff: None,
            desktop,
            find: None,
            name: None,
            connlog: TabLog::default(),
            hidden_from: None,
            no_wrap: false,
        }
    }

    fn open_tab(&mut self, ctx: &egui::Context, profile: Profile) {
        self.open_tab_in(ctx, profile, None);
    }

    /// Open `profile` in a new tab, its shell in `start_dir` if given.
    /// A file-transfer-only profile opens File transfer on its host, in
    /// the folder of the `sftp://` address it was named after, if any.
    fn open_tab_in(&mut self, ctx: &egui::Context, profile: Profile, start_dir: Option<String>) {
        let files_only = profile.kind == fero_core::config::Kind::Sftp;
        let tunnels = profile.kind == fero_core::config::Kind::Tunnels;
        let folder = files_only
            .then(|| crate::links::sftp_path(&profile.name))
            .flatten();
        let tab = self.new_terminal(ctx, profile, None, start_dir);
        let id = tab.id;
        self.layouts.insert(tab.group, Layout::single(tab.id));
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        if files_only {
            if let Some(f) = folder {
                self.files.open_at(id, f);
            }
            self.actions.push(Action::ShowFiles);
        }
        if tunnels {
            self.actions.push(Action::ShowForwards);
        }
    }

    /// Open `profile` next to the focused terminal of the active tab (a
    /// new tab if there is none).
    fn split(
        &mut self,
        ctx: &egui::Context,
        profile: Profile,
        dir: Dir,
        start_dir: Option<String>,
    ) {
        let Some(cur) = self.tabs.get(self.active) else {
            self.open_tab_in(ctx, profile, start_dir);
            return;
        };
        let (target, group) = (cur.id, cur.group);
        if self
            .layouts
            .get(&group)
            .is_some_and(|l| l.len() >= MAX_PANES)
        {
            self.toast(format!("A tab holds at most {MAX_PANES} panes"));
            return;
        }
        let (size, theme) = (cur.font_size, cur.theme.clone());
        let mut tab = self.new_terminal(ctx, profile, Some(group), start_dir);
        // A split starts at the size and theme of the pane it was split from.
        tab.font_size = size;
        tab.theme = theme;
        let id = tab.id;
        let Some(layout) = self.layouts.get_mut(&group) else {
            return;
        };
        if !layout.split(target, id, dir) {
            return;
        }
        layout.focused = id;
        // Keep a tab's panes together in the list.
        let at = self
            .tabs
            .iter()
            .rposition(|t| t.group == group)
            .map_or(self.tabs.len(), |i| i + 1);
        self.tabs.insert(at, tab);
        self.active = at;
    }

    /// The tabs other than `group`, as (group, title), in tab-bar order.
    fn other_tabs(&self, group: u64) -> Vec<(u64, String)> {
        let mut seen = HashSet::new();
        self.tabs
            .iter()
            .filter(|t| t.group != group && seen.insert(t.group))
            .map(|t| {
                let rep = self
                    .layouts
                    .get(&t.group)
                    .and_then(|l| self.tabs.iter().find(|x| x.id == l.focused))
                    .unwrap_or(t);
                let n = self.layouts.get(&t.group).map_or(1, Layout::len);
                let title = if n > 1 {
                    format!("{} +{}", rep.title(), n - 1)
                } else {
                    rep.title()
                };
                (t.group, title)
            })
            .collect()
    }

    /// Give the keyboard to terminal `id`.
    fn focus(&mut self, id: u64) {
        if let Some(i) = self.tab_index(id) {
            self.active = i;
        }
    }

    /// The window colours now: from Settings › Window colours and the
    /// focused pane's theme.
    fn window_colours(&self, ctx: &egui::Context) -> crate::ui_colours::UiColours {
        let theme = self.theme_of(self.active);
        let mode = self.settings.settings.window_colours;
        // A custom theme's own window colours show while the window
        // follows the terminal theme (as in FeroSSH).
        if mode == crate::ui_colours::WindowColours::Theme
            && let Some(crate::theme::WindowSpec::Colours(bg, text, accent)) =
                self.themes.custom_named(&theme.name).and_then(|c| c.window)
        {
            return crate::ui_colours::custom(bg, text, accent);
        }
        let system_dark = ctx.system_theme() == Some(egui::Theme::Dark);
        crate::ui_colours::resolve(mode, &theme, system_dark)
    }

    /// What the server status bar shows for the focused terminal, keeping
    /// one sampling channel open: on that terminal's connection, opened
    /// when the focus moves to it, closed when it moves away.
    fn status_shown(&mut self, ctx: &egui::Context) -> crate::stats::Shown {
        let want = self.tabs.get(self.active).and_then(|t| {
            (!t.local() && matches!(t.session.status(), Status::Connected(_)))
                .then(|| ((t.id, t.generation), t.profile.host.clone(), t.profile.kind))
        });
        let Some((key, host, kind)) = want else {
            self.status_feed = None;
            return crate::stats::Shown::NoServer;
        };
        // An account for files only runs no commands (`internal-sftp`
        // takes any for itself): nothing is sampled.
        // Nor on a serial console or Telnet: no commands run beside the
        // terminal there.
        if kind != fero_core::config::Kind::Terminal {
            self.status_feed = None;
            return crate::stats::Shown::Unavailable { host };
        }
        if self.status_feed.as_ref().is_none_or(|f| f.key != key)
            && let Some(t) = self.tabs.get(self.active)
        {
            let opening = t
                .session
                .open_exec(crate::stats::command(crate::stats::INTERVAL));
            self.status_feed = Some(crate::stats::Feed::start(
                self.runtime.handle(),
                ctx,
                key,
                host,
                opening,
            ));
        }
        self.status_feed
            .as_ref()
            .map_or(crate::stats::Shown::NoServer, crate::stats::Feed::shown)
    }

    /// Put a connection first in File › Recent connections, under the name
    /// it is found by again: its own (a saved connection, a
    /// `~/.ssh/config` host) when that leads back to the same place, else
    /// its `user@host:port`.
    fn note_recent(&mut self, p: &Profile) {
        let dest = p.destination();
        let by_name = !p.name.trim().is_empty()
            && resolve_destination(
                &p.name,
                &self.profiles,
                &self.ssh_config,
                &self.default_user,
            )
            .destination()
                == dest;
        let label = if by_name { p.name.clone() } else { dest };
        self.settings.settings.note_recent(&label);
    }

    /// The tab strip's and rail's colours.
    fn palette(&self) -> crate::ui_colours::Palette {
        self.ui_colours.map_or_else(
            || crate::ui_colours::resolve(Default::default(), &Default::default(), false).strip,
            |c| c.strip,
        )
    }

    /// Paint egui with the window colours, when they changed.
    fn apply_window_colours(&mut self, ctx: &egui::Context) {
        let c = self.window_colours(ctx);
        if self.ui_colours != Some(c) {
            ctx.set_visuals(crate::ui_colours::visuals(&c));
            self.ui_colours = Some(c);
        }
    }

    /// Where workspaces are kept.
    fn workspaces_dir(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("workspaces")
    }

    /// Where the layout is kept for Reopen the last layout at start (not
    /// among the workspaces, so it is not listed).
    fn last_layout_path(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("last-layout.workspace")
    }

    /// What a workspace calls `t`'s connection: a saved session's or an
    /// `~/.ssh/config` host's name, else `user@host:port`.
    fn connection_name(&self, t: &Tab) -> String {
        let p = &t.profile;
        if self.profiles.list.get(&p.id).is_some() || self.ssh_config.get(&p.id).is_some() {
            p.name.clone()
        } else {
            p.destination()
        }
    }

    /// The tabs and split panes as a workspace (played-back recordings
    /// and hidden panes left out), or `None` when nothing is left.
    fn capture_workspace(&self) -> Option<crate::workspace::Workspace> {
        use crate::splits::Shape;
        use crate::workspace::{Layout as WsLayout, Open, PaneSpec, TabSpec, Workspace};
        fn convert(app: &App, s: &Shape) -> Option<WsLayout> {
            match s {
                Shape::Pane(id) => {
                    let t = app.tabs.iter().find(|t| t.id == *id)?;
                    if t.local() {
                        return None;
                    }
                    let mut p = PaneSpec::new(Open::Connection(app.connection_name(t)));
                    p.dir = t.session.cwd(None).map(|c| c.path);
                    p.name.clone_from(&t.name);
                    p.theme.clone_from(&t.theme);
                    p.font.clone_from(&t.font);
                    p.font_size = t.font_size;
                    p.tmux = t.session.tmux_session().map(|m| m.session).or_else(|| {
                        let n = t.profile.tmux_session.trim();
                        (!n.is_empty()).then(|| n.to_owned())
                    });
                    Some(WsLayout::Pane(p))
                }
                Shape::Split {
                    dir,
                    ratio,
                    first,
                    second,
                } => match (convert(app, first), convert(app, second)) {
                    (Some(a), Some(b)) => Some(WsLayout::Split {
                        down: *dir == Dir::Down,
                        ratio: *ratio,
                        first: Box::new(a),
                        second: Box::new(b),
                    }),
                    (one, other) => one.or(other),
                },
            }
        }
        let active_group = self.tabs.get(self.active).map(|t| t.group);
        let mut ws = Workspace::default();
        for g in self.tab_groups() {
            let layout = match self.layouts.get(&g) {
                Some(l) => l.clone(),
                None => Layout::single(self.group_of(g).first().copied()?),
            };
            let Some(root) = convert(self, &layout.shape()) else {
                continue;
            };
            // The focused pane, counted as the workspace lists them.
            let ids: Vec<u64> = layout
                .ids()
                .into_iter()
                .filter(|id| self.tabs.iter().any(|t| t.id == *id && !t.local()))
                .collect();
            let focus = ids.iter().position(|id| *id == layout.focused).unwrap_or(0);
            if Some(g) == active_group {
                ws.active = ws.tabs.len();
            }
            ws.tabs.push(TabSpec { root, focus });
        }
        (!ws.tabs.is_empty()).then_some(ws)
    }

    /// Open `ws` as new tabs after the ones open now. Panes that open the
    /// connect prompt or a local shell (FeroSSH's) are left out, and so
    /// are scripts and commands: FeroShell has neither yet.
    fn open_workspace(&mut self, ctx: &egui::Context, ws: &crate::workspace::Workspace) {
        use crate::splits::Shape;
        use crate::workspace::{Layout as WsLayout, Open};
        struct Build {
            group: Option<u64>,
            ids: Vec<u64>,
            skipped: usize,
        }
        fn build(app: &mut App, ctx: &egui::Context, l: &WsLayout, b: &mut Build) -> Option<Shape> {
            match l {
                WsLayout::Pane(spec) => {
                    let Open::Connection(c) = &spec.open else {
                        b.skipped += 1;
                        b.ids.push(0);
                        return None;
                    };
                    let mut profile =
                        resolve_destination(c, &app.profiles, &app.ssh_config, &app.default_user);
                    if let Some(t) = &spec.tmux
                        && profile.tmux_session.trim().is_empty()
                    {
                        profile.tmux_session.clone_from(t);
                    }
                    let mut tab = app.new_terminal(ctx, profile, b.group, spec.dir.clone());
                    b.group.get_or_insert(tab.group);
                    tab.name.clone_from(&spec.name);
                    tab.theme = spec.theme.clone().filter(|t| app.themes.find(t).is_some());
                    tab.font_size = spec.font_size.map(|s| s.clamp(6.0, 72.0));
                    tab.font = spec.font.clone().filter(|f| fonts::installed(f));
                    let id = tab.id;
                    b.ids.push(id);
                    app.tabs.push(tab);
                    Some(Shape::Pane(id))
                }
                WsLayout::Split {
                    down,
                    ratio,
                    first,
                    second,
                } => match (build(app, ctx, first, b), build(app, ctx, second, b)) {
                    (Some(a), Some(c)) => Some(Shape::Split {
                        dir: if *down { Dir::Down } else { Dir::Right },
                        ratio: *ratio,
                        first: Box::new(a),
                        second: Box::new(c),
                    }),
                    (one, other) => one.or(other),
                },
            }
        }
        let mut skipped = 0;
        let unrun = crate::workspace::commands(ws).len();
        let mut shown = None;
        for (n, tab) in ws.tabs.iter().enumerate() {
            let mut b = Build {
                group: None,
                ids: Vec::new(),
                skipped: 0,
            };
            let shape = build(self, ctx, &tab.root, &mut b);
            skipped += b.skipped;
            let (Some(shape), Some(group)) = (shape, b.group) else {
                continue;
            };
            let focused = b
                .ids
                .get(tab.focus)
                .copied()
                .filter(|id| *id != 0)
                .unwrap_or_default();
            let layout = Layout::from_shape(&shape, focused);
            if n == ws.active || shown.is_none() {
                shown = Some(layout.focused);
            }
            self.layouts.insert(group, layout);
        }
        if let Some(id) = shown {
            self.focus(id);
        }
        let mut notes = Vec::new();
        if skipped > 0 {
            notes.push(format!(
                "{skipped} pane(s) without a connection (a local shell or the connect prompt) were left out"
            ));
        }
        if unrun > 0 {
            notes.push(format!(
                "its {unrun} script(s) and command(s) were not run: FeroShell does not run them yet"
            ));
        }
        if !notes.is_empty() {
            self.toast(notes.join("; "));
        }
    }

    /// The tabs in the tab bar, in order (by group).
    fn tab_groups(&self) -> Vec<u64> {
        let mut order = Vec::new();
        for t in &self.tabs {
            if !order.contains(&t.group) {
                order.push(t.group);
            }
        }
        order
    }

    /// Move the active tab `d` places along the tab bar (its panes stay
    /// together).
    fn move_tab_by(&mut self, d: isize) {
        let Some(active) = self.tabs.get(self.active).map(|t| (t.id, t.group)) else {
            return;
        };
        let order = self.tab_groups();
        let Some(i) = order.iter().position(|g| *g == active.1) else {
            return;
        };
        let Some(j) = i.checked_add_signed(d).filter(|j| *j < order.len()) else {
            return;
        };
        self.move_group_to(order[i], j);
        self.focus(active.0);
    }

    /// Put tab `group` at place `to` in the tab bar (its panes stay
    /// together); the active terminal stays active.
    fn move_group_to(&mut self, group: u64, to: usize) {
        let mut order = self.tab_groups();
        let Some(i) = order.iter().position(|g| *g == group) else {
            return;
        };
        let to = to.min(order.len() - 1);
        if i == to {
            return;
        }
        let active = self.tabs.get(self.active).map(|t| t.id);
        order.remove(i);
        order.insert(to, group);
        let mut tabs = std::mem::take(&mut self.tabs);
        for g in order {
            let (mine, rest): (Vec<Tab>, Vec<Tab>) = tabs.into_iter().partition(|t| t.group == g);
            self.tabs.extend(mine);
            tabs = rest;
        }
        self.tabs.extend(tabs);
        if let Some(i) = active.and_then(|id| self.tab_index(id)) {
            self.active = i;
        }
    }

    /// Show tab `group` (its focused pane).
    fn show_group(&mut self, group: u64) {
        let id = self
            .layouts
            .get(&group)
            .map(|l| l.focused)
            .or_else(|| self.tabs.iter().find(|t| t.group == group).map(|t| t.id));
        if let Some(id) = id {
            self.focus(id);
        }
    }

    /// While a tab is dragged from the strip (FeroSSH's behaviour): along
    /// the strip it moves to where the pointer is; below the strip the
    /// window shows the tab it was on before (or a neighbour, or another
    /// tab the pointer went over in the strip on the way), and dropping
    /// it on a pane joins it there, on the side nearest the pointer.
    /// Dropped elsewhere, or Escape: back to the dragged tab.
    fn strip_drag_frame(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.strip_drag else { return };
        let (pos, down, escape) = ctx.input(|i| {
            (
                i.pointer.latest_pos(),
                i.pointer.primary_down(),
                i.key_pressed(Key::Escape),
            )
        });
        if escape {
            self.strip_drag = None;
            self.show_group(d.group);
            return;
        }
        if let Some(pos) = pos {
            let in_strip = pos.y < self.tab_bar_rect.bottom();
            let over = self
                .tab_rects
                .iter()
                .find(|(g, r)| *g != d.group && r.contains(pos))
                .map(|(g, r)| (*g, *r));
            if in_strip {
                if d.out {
                    // Back over the strip: another tab shows that tab to
                    // drop into; elsewhere it goes back to moving along.
                    if let Some((g, _)) = over {
                        if d.home != Some(g) {
                            d.home = Some(g);
                            self.show_group(g);
                        }
                    } else {
                        d.out = false;
                        self.show_group(d.group);
                    }
                } else if let Some((g, r)) = over {
                    let order = self.tab_groups();
                    let i = order.iter().position(|x| *x == d.group);
                    let j = order.iter().position(|x| *x == g);
                    if let (Some(i), Some(j)) = (i, j) {
                        // Past the other tab's middle, so tabs of
                        // different widths do not swap back and forth.
                        let past = if j > i {
                            pos.x > r.center().x
                        } else {
                            pos.x < r.center().x
                        };
                        if past {
                            self.move_group_to(d.group, j);
                        }
                    }
                }
            } else if !d.out
                && let Some(home) = d.home
            {
                d.out = true;
                self.show_group(home);
            }
        }
        // Where it would join.
        let target = pos.filter(|_| d.out).and_then(|p| {
            let (id, rect) = self.pane_rects.iter().find(|(_, r)| r.contains(p))?;
            let group = self.tabs.iter().find(|t| t.id == *id)?.group;
            (group != d.group).then(|| {
                let side = drop_side(*rect, p).unwrap_or(if p.x < rect.center().x {
                    Side::Left
                } else {
                    Side::Right
                });
                (*id, side, drop_preview(*rect, Some(side)))
            })
        });
        ctx.set_cursor_icon(match (d.out, target.is_some()) {
            (false, _) => egui::CursorIcon::Grabbing,
            (true, true) => egui::CursorIcon::Grabbing,
            (true, false) => egui::CursorIcon::NoDrop,
        });
        if let (Some((_, _, rect)), Some(p)) = (target, pos) {
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("strip-drop"),
            ));
            let accent = ctx.global_style().visuals.selection.stroke.color;
            painter.rect_filled(rect, 4.0, accent.gamma_multiply(0.25));
            painter.rect_stroke(
                rect,
                4.0,
                egui::Stroke::new(2.0, accent),
                egui::StrokeKind::Inside,
            );
            painter.text(
                p + Vec2::new(14.0, 14.0),
                egui::Align2::LEFT_TOP,
                "Join the tab here",
                FontId::proportional(13.0),
                ctx.global_style().visuals.text_color(),
            );
        }
        if down {
            self.strip_drag = Some(d);
            ctx.request_repaint();
            return;
        }
        self.strip_drag = None;
        match target {
            Some((id, side, _)) => {
                let drop = Drop::Beside(id, side);
                self.actions.push(match d.single {
                    Some(t) => Action::MovePane(t, drop),
                    None => Action::MoveTab(d.group, drop),
                });
            }
            None if d.out => self.show_group(d.group),
            None => {}
        }
    }

    /// Terminal `id`, shown or hidden.
    fn any_tab(&self, id: u64) -> Option<&Tab> {
        self.tabs.iter().chain(&self.hidden).find(|t| t.id == id)
    }

    fn any_tab_mut(&mut self, id: u64) -> Option<&mut Tab> {
        self.tabs
            .iter_mut()
            .chain(&mut self.hidden)
            .find(|t| t.id == id)
    }

    /// Bring the connection log up to date with every terminal; with
    /// `closing`, FeroShell ends that terminal's connection now, saying
    /// why.
    fn connlog_track(&mut self, closing: Option<(u64, &str)>) {
        let profiles = &self.profiles.list;
        let hosts = &self.ssh_config;
        let mut new = Vec::new();
        for tab in self
            .tabs
            .iter_mut()
            .chain(self.hidden.iter_mut())
            .filter(|t| t.session.tmux_link().is_none())
        {
            match closing {
                Some((id, why)) if id == tab.id => {
                    new.extend(connlog_events(profiles, hosts, tab, Some(why)))
                }
                Some(_) => {}
                None => new.extend(connlog_events(profiles, hosts, tab, None)),
            }
        }
        for e in &new {
            self.connlog.add(e);
        }
    }

    /// Do what the Connection log tool asked.
    fn connlog_pick(&mut self, pick: crate::connlog_ui::Pick) {
        use crate::connlog_ui::Pick;
        let status = match pick {
            Pick::Connect(e) => {
                let profile = self
                    .profiles
                    .list
                    .get(&e.target)
                    .cloned()
                    .or_else(|| self.ssh_config.get(&e.target).map(|h| h.profile.clone()))
                    .or_else(|| self.ssh_config.resolve(&e.name).map(|h| h.profile));
                match profile {
                    Some(p) => {
                        self.actions.push(Action::Connect(p));
                        None
                    }
                    None => Some(format!(
                        "\u{201c}{}\u{201d} is no longer a saved session or a host in ~/.ssh/config.",
                        e.name
                    )),
                }
            }
            Pick::Reload => {
                self.connlog.reload();
                None
            }
            Pick::SaveCsv(rows) => {
                let refs: Vec<&crate::connlog::Entry> = rows.iter().collect();
                let stamp = jiff::ZonedDateTime::now()
                    .strftime("%Y%m%d-%H%M%S")
                    .to_string();
                let path = self
                    .settings
                    .settings
                    .download_dir()
                    .join(format!("feroshell-connections-{stamp}.csv"));
                Some(
                    match feroshell_platform::write_file_atomic(
                        &path,
                        crate::connlog::csv(&refs).as_bytes(),
                    ) {
                        Ok(()) => format!("Saved {} as {}.", rows.len(), path.display()),
                        Err(e) => format!("Not saved: {}: {e}", path.display()),
                    },
                )
            }
            Pick::Delete(rows) => Some(match self.connlog.remove(&rows) {
                Ok(n) => format!("Deleted {n} {}.", if n == 1 { "entry" } else { "entries" }),
                Err(e) => format!("Not deleted: {}: {e}", self.connlog.path().display()),
            }),
        };
        self.connlog_page.status = status;
    }

    /// Take terminal `id` out of the tab list and its tab's layout (the
    /// tab goes with its last pane), keeping the active tab sensible.
    fn detach(&mut self, id: u64) -> Option<Tab> {
        let i = self.tab_index(id)?;
        let was_active = i == self.active;
        let tab = self.tabs.remove(i);
        let next = match self.layouts.get_mut(&tab.group) {
            Some(l) if l.contains(id) && l.len() > 1 => {
                l.remove(id);
                Some(l.focused)
            }
            _ => {
                self.layouts.remove(&tab.group);
                None
            }
        };
        if was_active && let Some(n) = next.and_then(|n| self.tab_index(n)) {
            self.active = n;
        } else if self.active >= self.tabs.len() {
            self.active = self.tabs.len().saturating_sub(1);
        } else if i < self.active {
            self.active -= 1;
        }
        Some(tab)
    }

    /// Show terminal `id`. A hidden one goes back where it was: in its
    /// split, beside the panes it was beside, on the same side and with
    /// the same share; if those panes are gone, beside the focused pane
    /// of its tab; if its tab is gone (or full), in a tab of its own at
    /// the tab's old place in the tab bar.
    fn show_terminal(&mut self, id: u64) {
        if let Some(i) = self.hidden.iter().position(|t| t.id == id) {
            let mut tab = self.hidden.remove(i);
            let from = tab.hidden_from.take();
            let group = tab.group;
            match self.layouts.get_mut(&group) {
                Some(l) if l.len() < MAX_PANES => {
                    let back = from
                        .as_ref()
                        .and_then(|f| f.spot.as_ref())
                        .is_some_and(|spot| l.put_back(id, spot));
                    if !back {
                        let target = l.focused;
                        l.insert(target, &Layout::single(id), Side::Right);
                    }
                    self.tabs.push(tab);
                    self.relocate(id, group);
                }
                gone_or_full => {
                    // Its own tab again (the same one, when it was alone).
                    let group = if gone_or_full.is_none() {
                        group
                    } else {
                        let g = self.next_tab_id;
                        self.next_tab_id += 1;
                        g
                    };
                    tab.group = group;
                    self.layouts.insert(group, Layout::single(id));
                    let order = self.tab_groups();
                    let at = from
                        .and_then(|f| order.get(f.tab_at).copied())
                        .and_then(|g| self.tabs.iter().position(|t| t.group == g))
                        .unwrap_or(self.tabs.len());
                    self.tabs.insert(at, tab);
                    if self.active >= at && !self.tabs.is_empty() && at < self.tabs.len() - 1 {
                        self.active += 1;
                    }
                }
            }
        }
        self.focus(id);
    }

    /// The rows of the session manager.
    fn session_rows(&self) -> Vec<crate::sessions::Row> {
        use crate::sessions::{Health, Place, Row};
        let mut order: Vec<u64> = Vec::new();
        for t in &self.tabs {
            if !order.contains(&t.group) {
                order.push(t.group);
            }
        }
        let active = self.tabs.get(self.active).map(|t| t.id);
        let now = Instant::now();
        let row = |t: &Tab, place: Place| {
            let (state, health) = if t.diff.is_some() {
                ("Changes".to_owned(), Health::Off)
            } else if let Some(d) = &t.desktop {
                if d.running() {
                    ("Connected".to_owned(), Health::Up)
                } else {
                    ("Desktop".to_owned(), Health::Off)
                }
            } else if t.local() {
                ("Recording".to_owned(), Health::Off)
            } else if t.retry.is_some() {
                ("Reconnecting".to_owned(), Health::Busy)
            } else {
                match t.session.status() {
                    Status::Connecting => ("Connecting".to_owned(), Health::Busy),
                    Status::Authenticating => ("Logging in".to_owned(), Health::Busy),
                    Status::Connected(_) => ("Connected".to_owned(), Health::Up),
                    Status::Closed(_) => ("Ended".to_owned(), Health::Off),
                    Status::Failed(_) => ("Failed".to_owned(), Health::Down),
                    Status::Lost(_) => ("Dropped".to_owned(), Health::Down),
                }
            };
            let mut notes = Vec::new();
            if let Status::Connected(s) = t.session.status()
                && s.contains("shared connection")
            {
                notes.push("shared connection".to_owned());
            }
            let fwd = t.session.forwards().len();
            if fwd > 0 {
                notes.push(format!("{fwd} forward(s)"));
            }
            if t.session.log_path().is_some() {
                notes.push("logging".to_owned());
            }
            if t.session.file_path(LogSlot::Recording).is_some() {
                notes.push("recording".to_owned());
            }
            if let Some(v) = t.session.tmux() {
                notes.push(format!("tmux \"{}\"", v.session));
            }
            if t.no_broadcast {
                notes.push("no broadcast".to_owned());
            }
            Row {
                id: t.id,
                title: t.title(),
                named: t.name.is_some(),
                kind: if t.diff.is_some() {
                    "changes"
                } else if t.desktop.is_some() {
                    "desktop"
                } else if t.local() {
                    "recording"
                } else if t.session.tmux().is_some() {
                    "tmux"
                } else {
                    "SSH"
                },
                destination: if let Some(d) = &t.desktop {
                    d.label.clone()
                } else if t.local() {
                    "played back".to_owned()
                } else {
                    t.profile.destination()
                },
                place,
                state,
                health,
                notes,
                active: Some(t.id) == active,
                agent: t.session.tmux_agent().map(|name| {
                    let (status, since) =
                        crate::attention::status(t.attn.wants_you, t.attn.watch.state(now), now);
                    crate::sessions::Agent {
                        name,
                        status,
                        since,
                        last: crate::coding_agents::last_line(&t.session.screen_lines()),
                        branch: t.session.tmux_worktree().map(|(_, w)| w.branch),
                    }
                }),
            }
        };
        let mut rows = Vec::new();
        for (n, g) in order.iter().enumerate() {
            let panes = self.layouts.get(g).map_or(1, Layout::len);
            let ids = self
                .layouts
                .get(g)
                .map_or_else(|| self.group_of(*g), Layout::ids);
            for id in ids {
                if let Some(t) = self.tabs.iter().find(|t| t.id == id) {
                    rows.push(row(t, Place::Tab { n: n + 1, panes }));
                }
            }
        }
        rows.extend(self.hidden.iter().map(|t| row(t, Place::Hidden)));
        rows
    }

    /// Put tab `id` after the last pane of `group` in the list (panes of
    /// a tab stay together).
    fn relocate(&mut self, id: u64, group: u64) {
        let Some(i) = self.tab_index(id) else { return };
        let mut tab = self.tabs.remove(i);
        tab.group = group;
        let at = self
            .tabs
            .iter()
            .rposition(|t| t.group == group)
            .map_or(self.tabs.len(), |p| p + 1);
        self.tabs.insert(at, tab);
    }

    /// Move pane `id` (see [`Drop`]). It keeps its connection.
    fn move_pane(&mut self, id: u64, drop: Drop) {
        let Some(i) = self.tab_index(id) else { return };
        let from = self.tabs[i].group;
        let alone = self.layouts.get(&from).is_none_or(|l| l.len() <= 1);
        let (to, target, side) = match drop {
            Drop::Swap(other) => {
                let Some(o) = self.tab_index(other) else {
                    return;
                };
                let other_group = self.tabs[o].group;
                if other_group == from {
                    if let Some(l) = self.layouts.get_mut(&from) {
                        l.swap(id, other);
                    }
                } else {
                    if let Some(l) = self.layouts.get_mut(&from) {
                        l.replace(id, other);
                    }
                    if let Some(l) = self.layouts.get_mut(&other_group) {
                        l.replace(other, id);
                    }
                    self.relocate(id, other_group);
                    self.relocate(other, from);
                }
                self.focus(id);
                return;
            }
            Drop::NewTab => {
                if alone {
                    return;
                }
                if let Some(l) = self.layouts.get_mut(&from) {
                    l.remove(id);
                }
                // A fresh group id (ids and groups share the counter).
                let group = self.next_tab_id;
                self.next_tab_id += 1;
                self.layouts.insert(group, Layout::single(id));
                self.relocate(id, group);
                if let Some(t) = self.tab_index(id) {
                    // Last in the list: the new tab is the last one.
                    let tab = self.tabs.remove(t);
                    self.tabs.push(tab);
                }
                self.focus(id);
                return;
            }
            Drop::IntoTab(group) => {
                let Some(l) = self.layouts.get(&group) else {
                    return;
                };
                (group, l.focused, Side::Right)
            }
            Drop::Beside(target, side) => {
                let Some(t) = self.tab_index(target) else {
                    return;
                };
                (self.tabs[t].group, target, side)
            }
        };
        if target == id || (to == from && alone) {
            return;
        }
        if to != from && self.layouts.get(&to).is_some_and(|l| l.len() >= MAX_PANES) {
            self.toast(format!("A tab holds at most {MAX_PANES} panes"));
            return;
        }
        if alone {
            self.layouts.remove(&from);
        } else if let Some(l) = self.layouts.get_mut(&from) {
            l.remove(id);
        }
        if let Some(l) = self.layouts.get_mut(&to) {
            l.insert(target, &Layout::single(id), side);
        }
        self.relocate(id, to);
        self.focus(id);
    }

    /// Move all panes of the tab `group` next to a pane of another tab.
    fn move_tab(&mut self, group: u64, drop: Drop) {
        let (to, target, side) = match drop {
            Drop::IntoTab(to) => match self.layouts.get(&to) {
                Some(l) => (to, l.focused, Side::Right),
                None => return,
            },
            Drop::Beside(target, side) => match self.tab_index(target) {
                Some(t) => (self.tabs[t].group, target, side),
                None => return,
            },
            Drop::Swap(_) | Drop::NewTab => return,
        };
        if to == group {
            return;
        }
        let (Some(from), Some(into)) = (self.layouts.get(&group), self.layouts.get(&to)) else {
            return;
        };
        if from.len() + into.len() > MAX_PANES {
            self.toast(format!("A tab holds at most {MAX_PANES} panes"));
            return;
        }
        let Some(moved) = self.layouts.remove(&group) else {
            return;
        };
        if let Some(l) = self.layouts.get_mut(&to) {
            l.insert(target, &moved, side);
        }
        for id in moved.ids() {
            self.relocate(id, to);
        }
        self.focus(moved.focused);
    }

    /// Ctrl+Shift+drag in a pane picks the pane up (as in FeroSSH); the
    /// press itself already keeps the terminal from selecting.
    fn pane_drag_start(&mut self, ctx: &egui::Context) {
        if self.pane_drag.is_some() {
            return;
        }
        let (mods, down, origin, dragging) = ctx.input(|i| {
            (
                i.modifiers,
                i.pointer.primary_down(),
                i.pointer.press_origin(),
                i.pointer.is_decidedly_dragging(),
            )
        });
        if !down {
            self.pane_press = None;
            return;
        }
        if self.pane_press.is_none() {
            if !(mods.command && mods.shift && !mods.alt) {
                return;
            }
            self.pane_press = origin.and_then(|o| {
                self.pane_rects
                    .iter()
                    .find(|(_, r)| r.contains(o))
                    .map(|(id, _)| *id)
            });
        }
        if let Some(id) = self.pane_press
            && dragging
        {
            self.pane_drag = Some(DragSrc::Pane(id));
            self.drag_hover = None;
        }
    }

    /// A pane drag (or the press that may start one) has the pointer.
    fn pane_drag_busy(&self) -> bool {
        self.pane_drag.is_some() || self.pane_press.is_some()
    }

    /// What dropping the dragged pane or tab at `pos` would do, and the
    /// area to highlight for it.
    fn drop_target(&self, src: DragSrc, pos: egui::Pos2) -> Option<(Drop, Rect)> {
        let DragSrc::Pane(src_id) = src;
        let src_group = self.tabs.iter().find(|t| t.id == src_id)?.group;
        let src_panes = self.layouts.get(&src_group).map_or(1, Layout::len);
        if let Some((g, rect)) = self.tab_rects.iter().find(|(_, r)| r.contains(pos)) {
            return (*g != src_group).then_some((Drop::IntoTab(*g), *rect));
        }
        if self.tab_bar_rect.contains(pos) {
            return (src_panes > 1).then_some((Drop::NewTab, self.tab_bar_rect));
        }
        let (target, rect) = self.pane_rects.iter().find(|(_, r)| r.contains(pos))?;
        let side = drop_side(*rect, pos);
        (src_id != *target).then(|| {
            (
                side.map_or(Drop::Swap(*target), |s| Drop::Beside(*target, s)),
                drop_preview(*rect, side),
            )
        })
    }

    /// While a pane or tab is dragged: show where it would go; on
    /// release, move it. Escape cancels.
    fn pane_drag_frame(&mut self, ctx: &egui::Context) {
        let Some(src) = self.pane_drag else { return };
        let (pos, down, escape) = ctx.input(|i| {
            (
                i.pointer.latest_pos(),
                i.pointer.primary_down(),
                i.key_pressed(Key::Escape),
            )
        });
        if escape {
            self.pane_drag = None;
            self.drag_hover = None;
            return;
        }
        let target = pos.and_then(|p| self.drop_target(src, p));
        // Resting over another tab shows it, so the pane can be dropped
        // beside one of that tab's panes.
        let now = ctx.input(|i| i.time);
        match target {
            Some((Drop::IntoTab(g), _)) => match self.drag_hover {
                Some((h, since)) if h == g => {
                    if now - since > TAB_HOVER_SHOW {
                        if let Some(id) = self.layouts.get(&g).map(|l| l.focused) {
                            self.actions.push(Action::Focus(id));
                        }
                        self.drag_hover = Some((g, f64::INFINITY));
                    }
                }
                _ => self.drag_hover = Some((g, now)),
            },
            _ => self.drag_hover = None,
        }
        ctx.set_cursor_icon(if target.is_some() {
            egui::CursorIcon::Grabbing
        } else {
            egui::CursorIcon::NoDrop
        });
        if let Some((drop, rect)) = target {
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("pane-drop"),
            ));
            let accent = ctx
                .style_of(egui::Theme::Dark)
                .visuals
                .selection
                .stroke
                .color;
            painter.rect_filled(rect, 4.0, accent.gamma_multiply(0.25));
            painter.rect_stroke(
                rect,
                4.0,
                egui::Stroke::new(2.0, accent),
                egui::StrokeKind::Inside,
            );
            let what = match drop {
                Drop::Beside(..) => "Move here",
                Drop::Swap(_) => "Swap places",
                Drop::IntoTab(_) => "Move into this tab",
                Drop::NewTab => "Move to a new tab",
            };
            if let Some(p) = pos {
                painter.text(
                    p + Vec2::new(14.0, 14.0),
                    egui::Align2::LEFT_TOP,
                    what,
                    FontId::proportional(13.0),
                    Color32::WHITE,
                );
            }
        }
        if !down {
            self.pane_drag = None;
            self.pane_press = None;
            self.drag_hover = None;
            if let Some((drop, _)) = target {
                let DragSrc::Pane(id) = src;
                self.actions.push(Action::MovePane(id, drop));
            }
        } else {
            ctx.request_repaint();
        }
    }

    /// The panes of the tab that `id` belongs to.
    fn group_of(&self, id: u64) -> Vec<u64> {
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
            return Vec::new();
        };
        self.layouts
            .get(&t.group)
            .map_or_else(|| vec![id], Layout::ids)
    }

    /// Whether the active terminal shares its tab with others.
    fn active_is_split(&self) -> bool {
        self.tabs
            .get(self.active)
            .and_then(|t| self.layouts.get(&t.group))
            .is_some_and(|l| l.len() > 1)
    }

    /// The terminals that receive the active terminal's input besides
    /// it, for the current broadcast scope.
    fn broadcast_targets(&self) -> Vec<Box<dyn TermIo>> {
        let Some(active) = self.tabs.get(self.active) else {
            return Vec::new();
        };
        self.tabs
            .iter()
            .filter(|t| t.id != active.id && !t.no_broadcast)
            .filter(|t| match self.broadcast {
                Scope::Off => false,
                Scope::Tab => t.group == active.group,
                Scope::All => true,
            })
            .filter_map(|t| -> Option<Box<dyn TermIo>> {
                match t.tmux_focus() {
                    Some((_, p)) => Some(Box::new(t.session.tmux_pane(p)?)),
                    None if t.session.tmux().is_none() => Some(Box::new(t.session.shell_io())),
                    None => None,
                }
            })
            .collect()
    }

    fn tab_index(&self, id: u64) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == id)
    }

    /// Session › Coding agents options at work on agent tabs: start the
    /// logs of `to_log`, forward the web servers of `to_forward`, ask
    /// `to_ask`'s questions; and offer to open forwarded web servers once
    /// they listen here.
    fn agent_options(
        &mut self,
        to_log: Vec<u64>,
        to_forward: Vec<(u64, crate::coding_agents::LocalUrl)>,
        to_ask: Vec<(u64, String, crate::coding_agents::Question)>,
    ) {
        for id in to_log {
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            if self.tabs[i].session.file_path(LogSlot::Log).is_some() {
                continue;
            }
            let name = self.tabs[i].title();
            let msg = match self.open_sink(&name, self.log_kind()) {
                Ok((sink, msg)) => {
                    self.tabs[i].session.set_log(Some(sink));
                    format!("Coding agent: {msg}")
                }
                Err(msg) => msg,
            };
            self.toast(msg);
        }
        for (id, u) in to_forward {
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            self.tabs[i]
                .session
                .forward_command(crate::forwards::FwdCmd::Add(
                    fero_core::forward::Forward::Local {
                        bind_address: "127.0.0.1".to_owned(),
                        bind_port: 0,
                        host: u.host.clone(),
                        port: u.port,
                    },
                ));
        }
        // Forwards that listen now are opened (or offered, for an agent's),
        // and a web server a terminal printed is offered: one popup at a
        // time.
        let mut notes = Vec::new();
        let now = Instant::now();
        for t in &mut self.tabs {
            if !t
                .attn
                .web
                .iter()
                .any(|w| matches!(w.state, crate::attention::WebState::Forwarding { .. }))
            {
                continue;
            }
            let title = t.title();
            let forwards = t.session.forwards();
            for w in &mut t.attn.web {
                let crate::attention::WebState::Forwarding {
                    bind_port,
                    since,
                    open_now,
                } = w.state
                else {
                    continue;
                };
                let u = &w.url;
                let state = forwards.iter().find_map(|f| match &f.forward {
                    fero_core::forward::Forward::Local {
                        bind_port: b,
                        host,
                        port,
                        ..
                    } if *b == bind_port && *host == u.host && *port == u.port => {
                        Some(f.state.clone())
                    }
                    _ => None,
                });
                match state {
                    Some(crate::forwards::FwdState::Listening(on)) => {
                        let here = on.split(", ").next().unwrap_or(&on).to_owned();
                        let scheme = if u.https { "https" } else { "http" };
                        let url = format!("{scheme}://{here}/");
                        if open_now {
                            self.actions.push(Action::FollowLink(url));
                        } else if self.modal.is_none() {
                            self.modal =
                                Some(Modal::OpenAgentWebServer(title.clone(), u.port, url));
                        } else {
                            continue;
                        }
                        w.state = crate::attention::WebState::Done;
                    }
                    Some(crate::forwards::FwdState::Failed(why)) => {
                        w.state = crate::attention::WebState::Done;
                        notes.push(format!("Port {} was not forwarded: {why}", u.port));
                    }
                    _ if now.duration_since(since) >= WEB_FORWARD_WAIT => {
                        w.state = crate::attention::WebState::Done;
                        notes.push(format!(
                            "The forward of port {} did not start listening here, so the \
                             browser was not opened. Tools › Port forwards shows it.",
                            u.port
                        ));
                    }
                    _ => {}
                }
            }
        }
        if self.modal.is_none()
            && let Some((id, who, u)) = self.tabs.iter().find_map(|t| {
                let w = t
                    .attn
                    .web
                    .iter()
                    .find(|w| w.state == crate::attention::WebState::Ask)?;
                let who = if t.profile.user.is_empty() {
                    t.profile.name.clone()
                } else {
                    format!("{}@{}", t.profile.user, t.profile.name)
                };
                Some((t.id, who, w.url.clone()))
            })
        {
            self.modal = Some(Modal::OfferWebServer(id, who, u));
        }
        let failed = notes;
        for f in failed {
            self.toast(f);
        }
        for (id, agent, q) in to_ask {
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            let host = self.tabs[i].profile.name.clone();
            let _ = feroshell_platform::notify(
                &format!("{agent} on {host} asks"),
                &format!("{}\nAnswer yes or no in FeroShell.", q.text),
            );
            if self.modal.is_none() {
                self.modal = Some(Modal::AnswerAgent(id, agent, host, q));
            } else {
                self.questions.push((id, agent, host, q));
            }
        }
        if self.modal.is_none()
            && let Some((id, agent, host, q)) = self.questions.pop()
        {
            self.modal = Some(Modal::AnswerAgent(id, agent, host, q));
        }
    }

    /// Settings › Offer to forward web servers was answered for tab `id`'s
    /// web server `u`: forwarded from the same port here when it is free
    /// (any other otherwise), to open once it listens; or left alone.
    fn web_server_answer(&mut self, id: u64, u: &crate::coding_agents::LocalUrl, yes: bool) {
        let Some(i) = self.tab_index(id) else { return };
        let tab = &mut self.tabs[i];
        let Some(w) = tab.attn.web.iter_mut().find(|w| w.url.port == u.port) else {
            return;
        };
        if !yes {
            w.state = crate::attention::WebState::Done;
            return;
        }
        let bind_port = if std::net::TcpListener::bind(("127.0.0.1", u.port)).is_ok() {
            u.port
        } else {
            0
        };
        w.state = crate::attention::WebState::Forwarding {
            bind_port,
            since: Instant::now(),
            open_now: true,
        };
        tab.session.forward_command(crate::forwards::FwdCmd::Add(
            fero_core::forward::Forward::Local {
                bind_address: "127.0.0.1".to_owned(),
                bind_port,
                host: u.host.clone(),
                port: u.port,
            },
        ));
    }

    /// Answers agent tab `id`'s question `asked`, if it still shows it.
    fn answer_agent(&mut self, id: u64, asked: &crate::coding_agents::Question, yes: bool) {
        let Some(i) = self.tab_index(id) else { return };
        let now = crate::coding_agents::question(&self.tabs[i].session.terminal().screen_lines());
        if now.as_ref() != Some(asked) {
            self.toast(format!(
                "The agent no longer asks \"{}\", so nothing was typed.",
                asked.text
            ));
            return;
        }
        let keys = if yes { &asked.yes } else { &asked.no };
        self.tabs[i].session.send(keys.clone());
        self.tabs[i].attn.wants_you = None;
    }

    /// Starts an agent from tab `id` as `how` says, first asking when the
    /// tab is connected to Production and that is to be asked about.
    fn start_agent_asking(&mut self, how: AgentStart, id: u64, command: String, asked: bool) {
        if !asked
            && self.settings.settings.agent_confirm_production
            && let Some(i) = self.tab_index(id)
        {
            let theme = self.theme_of(i);
            let p = &self.tabs[i].profile;
            if is_production(&theme.name, &crate::security::tags_of(p)) {
                let host = if p.name.is_empty() {
                    p.host.clone()
                } else {
                    p.name.clone()
                };
                self.modal = Some(Modal::ConfirmAgentOnProduction(how, id, command, host));
                return;
            }
        }
        match how {
            AgentStart::Tmux => self.start_agent(id, &command),
            AgentStart::NewWorktree => self.worktree_add(id, &command),
            AgentStart::ExistingWorktree => self.worktree_list(id, &command),
        }
    }

    /// Where the active terminal is connected, for the scripts that apply
    /// there.
    fn script_place(&self) -> Option<feroshell_script::steps::Place> {
        let t = self.tabs.get(self.active)?;
        if t.local() {
            return None;
        }
        self.script_vars(t, false).place(&t.profile.group)
    }

    /// The `${…}` values in terminal `t`; the clipboard is read only when
    /// `clipboard`.
    fn script_vars(&self, t: &Tab, clipboard: bool) -> crate::script_run::Vars {
        let p = &t.profile;
        crate::script_run::Vars {
            session: p.name.clone(),
            host: p.host.clone(),
            user: p.user.clone(),
            port: p.port,
            clipboard: if clipboard {
                arboard::Clipboard::new()
                    .and_then(|mut c| c.get_text())
                    .unwrap_or_default()
            } else {
                String::new()
            },
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        }
    }

    /// Why terminal `t` cannot take a script, if it cannot.
    fn script_refusal(t: &Tab) -> Option<&'static str> {
        if t.local() {
            Some("a recording being played back takes no input")
        } else if !matches!(t.session.status(), Status::Connected(_)) {
            Some("it is not connected")
        } else {
            None
        }
    }

    /// Ctrl+Shift+F1 … F12: the script with that hotkey, for the active
    /// terminal. A key no script has goes on to the terminal.
    fn script_hotkeys(&mut self, ctx: &egui::Context) {
        const KEYS: [egui::Key; 12] = [
            egui::Key::F1,
            egui::Key::F2,
            egui::Key::F3,
            egui::Key::F4,
            egui::Key::F5,
            egui::Key::F6,
            egui::Key::F7,
            egui::Key::F8,
            egui::Key::F9,
            egui::Key::F10,
            egui::Key::F11,
            egui::Key::F12,
        ];
        if self.tabs.get(self.active).is_none() {
            return;
        }
        let mods = egui::Modifiers::CTRL | egui::Modifiers::SHIFT;
        let dir = self.paths.scripts();
        for (n, key) in (1u8..).zip(KEYS) {
            if !ctx.input(|i| i.key_pressed(key) && i.modifiers.matches_exact(mods)) {
                continue;
            }
            if !self.scripts_page.has_hotkey(&dir, n) {
                continue;
            }
            ctx.input_mut(|i| i.consume_key(mods, key));
            let place = self.script_place();
            match self.scripts_page.hotkey(&dir, n, place.as_ref()) {
                Some(crate::scripts_ui::Pick::Run { snippet, values }) => {
                    self.run_script(&snippet, &values);
                }
                Some(crate::scripts_ui::Pick::RunOnHosts { snippet, values }) => {
                    self.pick_run_hosts(snippet, values);
                }
                // Its arguments are asked in the Scripts page.
                None if self.scripts_page.asking() => {
                    self.side_pane_open = true;
                    self.side_pane.page = Page::Scripts;
                }
                None => self.toast(format!(
                    "No script with {} is for this host",
                    feroshell_script::steps::hotkey_name(n)
                )),
            }
        }
    }

    /// Runs `snippet` with argument `values` in the active terminal and
    /// the ones broadcast input reaches.
    fn run_script(&mut self, snippet: &feroshell_script::Snippet, values: &[(u8, String)]) {
        let Some(active) = self.tabs.get(self.active) else {
            self.scripts_page.status = Some("Open a terminal to run a script in".into());
            return;
        };
        let mut ids = vec![active.id];
        if self.broadcast != Scope::Off {
            ids.extend(
                self.tabs
                    .iter()
                    .filter(|t| t.id != active.id && !t.no_broadcast)
                    .filter(|t| self.broadcast == Scope::All || t.group == active.group)
                    .map(|t| t.id),
            );
        }
        let clipboard = feroshell_script::steps::uses_var(&snippet.lines, "clipboard");
        let mut runs = Vec::new();
        for id in ids {
            let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
                continue;
            };
            let vars = self.script_vars(t, clipboard);
            runs.push((id, crate::script_run::steps_of(snippet, values, &vars)));
        }
        if runs.len() > 1
            && runs
                .iter()
                .any(|(_, s)| s.iter().any(feroshell_script::Step::moves))
        {
            self.scripts_page.status = Some(format!(
                "{} moves to another pane or tab (@pane, @tab), so it runs in one terminal \
                 only, not in {} at once",
                snippet.name,
                runs.len()
            ));
            return;
        }
        let mut problems = Vec::new();
        for (id, steps) in runs {
            if let Err(why) = self.run_steps(&snippet.name, steps, id) {
                problems.push(why);
            }
        }
        self.scripts_page.status = Some(if problems.is_empty() {
            format!("Running {}", snippet.name)
        } else {
            problems.join("; ")
        });
    }

    /// Run on hosts…: the picker of the saved sessions to run `snippet`
    /// on, with argument `values`. Those the script is kept to are picked.
    fn pick_run_hosts(&mut self, snippet: feroshell_script::Snippet, values: Vec<(u8, String)>) {
        if self.run_picker.is_some() || self.run_report.as_ref().is_some_and(|r| !r.over()) {
            self.toast("A script run on hosts is still going: stop it or let it finish first");
            return;
        }
        let hosts: Vec<crate::batch::PickHost> = self
            .profiles
            .list
            .profiles
            .iter()
            .filter(|p| p.kind == fero_core::config::Kind::Terminal && !p.host.is_empty())
            .map(|p| {
                let place = feroshell_script::steps::Place {
                    session: p.name.clone(),
                    host: p.host.clone(),
                    folder: (!p.group.is_empty()).then(|| p.group.clone()),
                };
                crate::batch::PickHost {
                    profile: p.id.clone(),
                    name: if p.name.is_empty() {
                        p.host.clone()
                    } else {
                        p.name.clone()
                    },
                    folder: p.group.clone(),
                    detail: if p.user.is_empty() {
                        p.host.clone()
                    } else {
                        format!("{}@{}", p.user, p.host)
                    },
                    picked: !snippet.everywhere() && snippet.applies(Some(&place)),
                }
            })
            .collect();
        if hosts.is_empty() {
            self.toast("No saved sessions to run it on: save the hosts as sessions first");
            return;
        }
        let parallel = self.settings.settings.run_parallel;
        self.run_picker = Some(crate::batch::Picker::new(snippet, values, hosts, parallel));
    }

    /// The picker of Run on hosts…, while open.
    fn run_picker_ui(&mut self, ctx: &egui::Context) {
        let Some(p) = self.run_picker.as_mut() else {
            return;
        };
        let mut open = true;
        let mut start = false;
        let mut cancel = false;
        egui::Window::new(format!("Run {} on hosts", p.snippet.name))
            .id(egui::Id::unique("run-on-hosts"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size([440.0, 460.0])
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new(
                        "Each host connects in a terminal no tab shows; the report says how \
                         each went and what @capture steps kept.",
                    )
                    .weak(),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut p.filter)
                        .hint_text("Filter")
                        .desired_width(f32::INFINITY),
                );
                let folders = p.folders();
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - 110.0).max(80.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if folders.is_empty() {
                            ui.label(egui::RichText::new("No session matches.").weak());
                        }
                        for (folder, members) in &folders {
                            if !folder.is_empty() || folders.len() > 1 {
                                let all = members.iter().all(|&i| p.hosts[i].picked);
                                let mut tick = all;
                                let title = if folder.is_empty() {
                                    "No folder"
                                } else {
                                    folder.as_str()
                                };
                                if ui
                                    .checkbox(&mut tick, egui::RichText::new(title).strong())
                                    .clicked()
                                {
                                    p.toggle_all(members);
                                }
                            }
                            for &i in members {
                                let h = &mut p.hosts[i];
                                ui.horizontal(|ui| {
                                    ui.add_space(16.0);
                                    if ui.checkbox(&mut h.picked, &h.name).changed() {
                                        p.error = None;
                                    }
                                    ui.label(egui::RichText::new(&h.detail).weak());
                                });
                            }
                        }
                    });
                ui.separator();
                egui::Grid::new("run-on-hosts-grid")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("At once");
                        ui.add(egui::TextEdit::singleline(&mut p.parallel).desired_width(40.0));
                        ui.end_row();
                        ui.label("Password");
                        ui.add(
                            egui::TextEdit::singleline(&mut *p.password.0)
                                .password(true)
                                .hint_text("for hosts that ask; kept for this run only")
                                .desired_width(240.0),
                        );
                        ui.end_row();
                    });
                if let Some(e) = &p.error {
                    ui.colored_label(ui.visuals().warn_fg_color, e);
                }
                ui.horizontal(|ui| {
                    let n = p.picked();
                    start = ui
                        .add_enabled(
                            n > 0,
                            egui::Button::new(format!(
                                "Run on {n} host{}",
                                if n == 1 { "" } else { "s" }
                            )),
                        )
                        .clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        if !open || cancel {
            self.run_picker = None;
            return;
        }
        if !start {
            return;
        }
        let Some((ids, parallel)) = p.start() else {
            return;
        };
        let Some(p) = self.run_picker.take() else {
            return;
        };
        let password = (!p.password.0.is_empty()).then(|| p.password.clone());
        let run = crate::batch::Run {
            snippet: p.snippet,
            args: p.args,
            parallel,
            password,
        };
        if run.snippet.lines.iter().any(|l| {
            let l = l.trim_start();
            l.starts_with("@pane") || l.starts_with("@tab")
        }) {
            self.toast(format!(
                "{} moves to another pane or tab (@pane, @tab), so it cannot run on hosts \
                 without tabs",
                run.snippet.name
            ));
            return;
        }
        self.settings.settings.run_parallel = parallel;
        let production: Vec<String> = ids
            .iter()
            .filter_map(|id| self.profiles.list.get(id))
            .filter(|p| is_production(&self.profile_theme_name(p), &crate::security::tags_of(p)))
            .map(|p| {
                if p.name.is_empty() {
                    p.host.clone()
                } else {
                    p.name.clone()
                }
            })
            .collect();
        if !production.is_empty() {
            self.run_pending = Some((ids, run));
            self.modal = Some(Modal::ConfirmRunOnProduction(production));
            return;
        }
        self.start_run(ctx, &ids, run);
    }

    /// The name of the theme saved session `p` gets, without a tab.
    fn profile_theme_name(&self, p: &Profile) -> String {
        let s = &self.settings.settings;
        s.session_themes
            .get(&self.session_key(p))
            .cloned()
            .or_else(|| {
                s.theme_rules
                    .iter()
                    .filter(|r| r.matches(&p.name, &p.host, &crate::security::tags_of(p)))
                    .find(|r| !r.theme.is_empty())
                    .map(|r| r.theme.clone())
            })
            .unwrap_or_else(|| s.theme.clone())
    }

    /// Starts `run` on saved sessions `ids`: its report opens and the
    /// first hosts connect.
    fn start_run(&mut self, ctx: &egui::Context, ids: &[String], run: crate::batch::Run) {
        let rows = ids
            .iter()
            .filter_map(|id| self.profiles.list.get(id))
            .map(|p| {
                let label = if p.name.is_empty() { &p.host } else { &p.name };
                crate::batch::ReportRow::new(&p.id, label)
            })
            .collect();
        // The terminals of an earlier run that are still hidden go.
        self.close_run_terminals();
        let name = run.snippet.name.clone();
        self.run_report = Some(crate::batch::Report::new(&name, rows, run));
        self.pump_run(ctx);
    }

    /// Starts the queued hosts of the run there is room for, each in a
    /// terminal no tab shows.
    fn pump_run(&mut self, ctx: &egui::Context) {
        let starts: Vec<(usize, String)> = match self.run_report.as_mut() {
            Some(r) => r
                .starting(Instant::now())
                .into_iter()
                .filter_map(|i| r.rows.get(i).map(|row| (i, row.profile.clone())))
                .collect(),
            None => return,
        };
        for (i, id) in starts {
            let Some(profile) = self.profiles.list.get(&id).cloned() else {
                if let Some(row) = self.run_report.as_mut().and_then(|r| r.rows.get_mut(i)) {
                    row.state =
                        crate::batch::RowState::Failed("the session is no longer saved".into());
                }
                continue;
            };
            let tab = self.new_terminal(ctx, profile, None, None);
            if let Some(row) = self.run_report.as_mut().and_then(|r| r.rows.get_mut(i)) {
                row.tab = Some(tab.id);
            }
            self.hidden.push(tab);
        }
        ctx.request_repaint();
    }

    /// Follows the run's hosts: logged in, they get the script; a login
    /// that asks for anything or ends fails its row; slow ones time out.
    fn tick_run(&mut self, ctx: &egui::Context) {
        let Some(report) = self.run_report.as_ref() else {
            return;
        };
        if report.over() {
            return;
        }
        let now = Instant::now();
        let mut begin = Vec::new();
        let mut fail = Vec::new();
        let mut answer = Vec::new();
        let password = report.run.password.clone();
        for row in &report.rows {
            let Some(id) = row.tab else { continue };
            let Some(t) = self.any_tab(id) else {
                if !row.state.over() && row.state != crate::batch::RowState::Queued {
                    fail.push((id, "its terminal was closed".to_owned()));
                }
                continue;
            };
            match row.state {
                crate::batch::RowState::Connecting => {}
                crate::batch::RowState::Running => {
                    // The connection ended before the script did.
                    if !matches!(t.session.status(), Status::Connected(_)) {
                        fail.push((
                            id,
                            "the connection closed before the script finished".into(),
                        ));
                    }
                    continue;
                }
                _ => continue,
            }
            match t.session.status() {
                Status::Connected(_) => begin.push(id),
                Status::Failed(f) => fail.push((id, f.summary())),
                Status::Closed(why) | Status::Lost(why) => fail.push((
                    id,
                    if why.is_empty() {
                        "the connection closed".to_owned()
                    } else {
                        why
                    },
                )),
                Status::Connecting | Status::Authenticating => {
                    if let Some((pid, prompt)) = t.session.prompt() {
                        match prompt {
                            Prompt::Password { .. }
                                if password.is_some() && !row.password_given =>
                            {
                                answer.push((id, pid));
                            }
                            p => fail.push((id, format!("asked for {}", prompt_what(&p)))),
                        }
                    }
                }
            }
        }
        for (id, pid) in answer {
            if let (Some(t), Some(pw)) = (self.any_tab(id), password.as_ref()) {
                t.session.answer(
                    pid,
                    Answer::Secret {
                        value: pw.0.clone(),
                        remember: false,
                    },
                );
            }
            if let Some(row) = self.run_report.as_mut().and_then(|r| r.row_mut(id)) {
                row.password_given = true;
            }
        }
        let mut changed = !fail.is_empty();
        for (id, why) in fail {
            self.stop_run_script(id);
            if let Some(row) = self.run_report.as_mut().and_then(|r| r.row_mut(id))
                && !row.state.over()
            {
                row.state = crate::batch::RowState::Failed(why);
            }
        }
        for id in begin {
            changed = true;
            self.begin_run_script(id);
        }
        let timed_out = self
            .run_report
            .as_mut()
            .map(|r| r.timed_out(now))
            .unwrap_or_default();
        for id in timed_out {
            changed = true;
            self.stop_run_script(id);
        }
        if changed {
            self.pump_run(ctx);
        }
        // Soon again while hosts log in; at the latest by the next timeout.
        let next = self
            .run_report
            .as_ref()
            .and_then(crate::batch::Report::deadline)
            .map_or(Duration::from_millis(200), |d| {
                d.saturating_duration_since(now)
                    .min(Duration::from_millis(200))
            });
        ctx.request_repaint_after(next);
    }

    /// A run's host logged in: the script starts there, its arguments and
    /// that host's variables filled in.
    fn begin_run_script(&mut self, id: u64) {
        let Some((name, snippet, args)) = self
            .run_report
            .as_ref()
            .map(|r| (r.name.clone(), r.run.snippet.clone(), r.run.args.clone()))
        else {
            return;
        };
        let Some(t) = self.any_tab(id) else { return };
        let clipboard = feroshell_script::steps::uses_var(&snippet.lines, "clipboard");
        let vars = self.script_vars(t, clipboard);
        let steps = crate::script_run::steps_of(&snippet, &args, &vars);
        if let Some(row) = self.run_report.as_mut().and_then(|r| r.row_mut(id)) {
            row.state = crate::batch::RowState::Running;
        }
        let state = match self.run_steps(&name, steps, id) {
            Err(why) => Some(crate::batch::RowState::Failed(why)),
            // Typed at once: nothing to wait for.
            Ok(()) if !self.script_runs.iter().any(|r| r.tab == id) => {
                Some(crate::batch::RowState::Done)
            }
            Ok(()) => None,
        };
        if let Some(state) = state
            && let Some(row) = self.run_report.as_mut().and_then(|r| r.row_mut(id))
            && row.state == crate::batch::RowState::Running
        {
            row.state = state;
        }
    }

    /// Stops the script running in terminal `id`, if one does.
    fn stop_run_script(&mut self, id: u64) {
        if let Some(k) = self.script_runs.iter().position(|r| r.tab == id) {
            self.script_runs.remove(k);
            if let Some(t) = self.any_tab(id) {
                t.session.set_tap(false);
            }
        }
    }

    /// Closes the run's terminals that are still hidden (the ones shown
    /// in a tab stay).
    fn close_run_terminals(&mut self) {
        let Some(r) = self.run_report.as_ref() else {
            return;
        };
        let ids: Vec<u64> = r
            .rows
            .iter()
            .filter_map(|row| row.tab)
            .filter(|id| self.hidden.iter().any(|t| t.id == *id))
            .collect();
        for id in ids {
            self.stop_run_script(id);
            self.actions.push(Action::ForceCloseTab(id));
        }
    }

    /// The report of the run on hosts, while open.
    fn run_report_ui(&mut self, ctx: &egui::Context) {
        let Some(r) = self.run_report.as_mut() else {
            return;
        };
        #[derive(PartialEq)]
        enum Do {
            Show(u64),
            Copy,
            Csv,
            Retry,
            Stop,
            Close,
        }
        let mut todo = None;
        let mut open = true;
        let over = r.over();
        egui::Window::new(format!("Script run: {}", r.name))
            .id(egui::Id::unique("script-run-report"))
            .open(&mut open)
            .collapsible(true)
            .resizable(true)
            .default_size([520.0, 320.0])
            .show(ctx, |ui| {
                let (done, bad) = r.counts();
                let n = r.rows.len();
                ui.label(if over {
                    format!("Over: {done} of {n} done, {bad} failed or stopped.")
                } else {
                    format!(
                        "{done} of {n} done, {bad} failed, {} running, {} queued.",
                        r.active(),
                        n - done - bad - r.active()
                    )
                });
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - 40.0).max(80.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        egui::Grid::new("script-run-rows")
                            .num_columns(3)
                            .striped(true)
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new("Host").strong());
                                ui.label(egui::RichText::new("Status").strong());
                                ui.label(egui::RichText::new("Captured").strong());
                                ui.end_row();
                                for (i, row) in r.rows.iter().enumerate() {
                                    let sel = r.selected == Some(i);
                                    let resp = ui.selectable_label(sel, &row.label);
                                    if resp.clicked() {
                                        r.selected = Some(i);
                                    }
                                    if resp.double_clicked()
                                        && let Some(id) = row.tab
                                    {
                                        todo = Some(Do::Show(id));
                                    }
                                    let colour = match row.state {
                                        crate::batch::RowState::Done => ui.visuals().text_color(),
                                        crate::batch::RowState::Failed(_)
                                        | crate::batch::RowState::Stopped => {
                                            ui.visuals().warn_fg_color
                                        }
                                        _ => ui.visuals().weak_text_color(),
                                    };
                                    ui.colored_label(colour, row.state.label());
                                    ui.label(row.values.join(", "));
                                    ui.end_row();
                                }
                            });
                    });
                ui.horizontal(|ui| {
                    let shown = r
                        .selected
                        .and_then(|i| r.rows.get(i))
                        .and_then(|row| row.tab);
                    if ui
                        .add_enabled(shown.is_some(), egui::Button::new("Show"))
                        .on_hover_text("Its terminal in a tab, to see or answer it")
                        .clicked()
                        && let Some(id) = shown
                    {
                        todo = Some(Do::Show(id));
                    }
                    if ui
                        .button("Copy")
                        .on_hover_text("As a table, for a spreadsheet")
                        .clicked()
                    {
                        todo = Some(Do::Copy);
                    }
                    if ui.button("Save CSV").clicked() {
                        todo = Some(Do::Csv);
                    }
                    if ui
                        .add_enabled(over && bad > 0, egui::Button::new("Retry failed"))
                        .clicked()
                    {
                        todo = Some(Do::Retry);
                    }
                    if over {
                        if ui.button("Close").clicked() {
                            todo = Some(Do::Close);
                        }
                    } else if ui.button("Stop run").clicked() {
                        todo = Some(Do::Stop);
                    }
                });
            });
        if !open {
            todo = Some(if over { Do::Close } else { Do::Stop });
        }
        match todo {
            None => {}
            Some(Do::Show(id)) => self.actions.push(Action::Show(id)),
            Some(Do::Copy) => {
                let text = r.table();
                ctx.copy_text(text);
                self.toast("Copied the report as a table");
            }
            Some(Do::Csv) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let (_, _, stamp) = crate::scripts_ui::time_vars(now);
                let dir = self.settings.settings.download_dir();
                let path = dir.join(r.csv_name(&stamp));
                let text = r.csv();
                match std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, text)) {
                    Ok(()) => self.toast(format!("Saved the report as {}", path.display())),
                    Err(e) => self.toast(format!("Cannot save {}: {e}", path.display())),
                }
            }
            Some(Do::Retry) => {
                let old = r.retry();
                for id in old {
                    self.stop_run_script(id);
                    if self.hidden.iter().any(|t| t.id == id) {
                        self.actions.push(Action::ForceCloseTab(id));
                    }
                }
                self.pump_run(ctx);
            }
            Some(Do::Stop) => {
                for id in r.cancel() {
                    self.stop_run_script(id);
                }
            }
            Some(Do::Close) => {
                self.close_run_terminals();
                self.run_report = None;
            }
        }
    }

    /// Edit › Record keystrokes as script: starts recording the active
    /// terminal's typing, or stops and opens the recording as a new
    /// script to name and check.
    fn toggle_key_recording(&mut self) {
        if let Some(r) = self.key_recording.take() {
            if let Some(t) = self.any_tab(r.tab) {
                t.session
                    .show_local("\r\n\x1b[0;90m[Recording stopped]\x1b[0m\r\n");
            }
            if !self.scripts_page.new_recorded(r.finish()) {
                self.toast("Nothing was typed while recording");
            }
            return;
        }
        let Some(t) = self.tabs.get(self.active) else {
            self.toast("Open a terminal to record its typing first");
            return;
        };
        if let Some(why) = Self::script_refusal(t) {
            self.toast(format!("Cannot record keystrokes here: {why}"));
            return;
        }
        if t.session.tmux().is_some() || t.tmux_focus().is_some() {
            self.toast("Recording keystrokes works in a shell, not in tmux control mode");
            return;
        }
        t.session.show_local(
            "\r\n\x1b[0;90m[Recording keystrokes as a script. Edit \u{203a} Stop recording \
             keystrokes ends it.]\x1b[0m\r\n",
        );
        self.key_recording = Some(crate::keyrec::KeyRecording::new(t.id));
    }

    /// Once a frame: the output of the terminals a recording or the
    /// auto-responses read (a running script reads its own), and the
    /// auto-responses that fire.
    fn tick_output(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        // A recording whose terminal closed ends as if stopped.
        if let Some(r) = &self.key_recording
            && self.any_tab(r.tab).is_none()
        {
            self.toggle_key_recording();
        }
        let dir = self.paths.scripts();
        // The folder is read once; the page reads it again when shown.
        let auto =
            self.settings.settings.auto_responses && self.scripts_page.has_auto_responses(&dir);
        let rec_tab = self.key_recording.as_ref().map(|r| r.tab);
        let mut fired: Vec<(u64, Vec<feroshell_script::Snippet>, bool)> = Vec::new();
        let ids: Vec<u64> = self.tabs.iter().map(|t| t.id).collect();
        self.watches.retain(|id, _| ids.contains(id));
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        for id in ids {
            let scripted = self.script_runs.iter().any(|r| r.tab == id);
            let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
                continue;
            };
            let shell = !t.local()
                && matches!(t.session.status(), Status::Connected(_))
                && t.session.tmux().is_none()
                && t.session.tmux_link().is_none();
            let recorded = rec_tab == Some(id);
            let watched = auto && shell && !scripted;
            if scripted {
                // The script takes the output (and owns the answers).
                self.watches.remove(&id);
                continue;
            }
            if !(watched || recorded && shell) {
                self.watches.remove(&id);
                if t.session.tapped() {
                    t.session.set_tap(false);
                }
                continue;
            }
            if !t.session.tapped() {
                t.session.set_tap(true);
                continue;
            }
            let output = t.session.take_tap();
            if let Some(r) = self.key_recording.as_mut().filter(|_| recorded) {
                r.output(&output);
            }
            if !watched {
                self.watches.remove(&id);
                continue;
            }
            let keys = t.session.keys_typed();
            let vars = self.script_vars(t, false);
            let place = vars.place(&t.profile.group);
            let autos: Vec<feroshell_script::Snippet> = self
                .scripts_page
                .auto_responses(&dir, place.as_ref())
                .into_iter()
                .cloned()
                .collect();
            let (watch, typed) = self
                .watches
                .entry(id)
                .or_insert_with(|| (Default::default(), keys));
            if *typed != keys {
                *typed = keys;
                watch.resume();
            }
            if output.is_empty() {
                continue;
            }
            let whens: Vec<(usize, &str)> = autos
                .iter()
                .enumerate()
                .map(|(i, s)| (i, s.when.as_str()))
                .collect();
            let mut answers = Vec::new();
            let mut paused = false;
            for fire in watch.feed(&output, &whens, millis) {
                match fire {
                    feroshell_script::trigger::Fire::Snippet(i) => {
                        if let Some(s) = autos.get(i) {
                            answers.push(s.clone());
                        }
                    }
                    feroshell_script::trigger::Fire::Paused => paused = true,
                }
            }
            if !answers.is_empty() || paused {
                fired.push((id, answers, paused));
            }
        }
        for (id, answers, paused) in fired {
            let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
                continue;
            };
            for s in answers {
                // No clipboard and no arguments: the host decides when
                // this types, never what.
                let vars = self.script_vars(t, false);
                let steps = crate::script_run::steps_of(&s, &[], &vars);
                if let Some(bytes) = feroshell_script::steps::steps_bytes(&steps)
                    && !bytes.is_empty()
                {
                    t.session.send(bytes);
                }
            }
            if paused {
                t.session.show_local(
                    "\r\n\x1b[0;90m[Auto-responses paused: the host asked too often. They \
                     start again when you type.]\x1b[0m\r\n",
                );
            }
        }
        if let Some(r) = self.key_recording.as_mut() {
            r.tick(now);
            if let Some(d) = r.deadline() {
                ctx.request_repaint_after(d.saturating_duration_since(now));
            }
        }
    }

    /// Types `steps` into terminal `id`: at once when none waits, else
    /// as a run fed the host's output.
    fn run_steps(
        &mut self,
        name: &str,
        steps: Vec<feroshell_script::Step>,
        id: u64,
    ) -> Result<(), String> {
        let Some(t) = self.any_tab(id) else {
            return Err(format!("{name}: the terminal is gone"));
        };
        let label = t.title();
        if let Some(why) = Self::script_refusal(t) {
            return Err(format!("{name} cannot run in {label}: {why}"));
        }
        if self.script_runs.iter().any(|r| r.tab == id) {
            return Err(format!("Another script runs in {label}"));
        }
        let (now, after) = crate::script_run::split_at_move(steps);
        let capture = now
            .iter()
            .any(|s| matches!(s, feroshell_script::Step::Capture(_)));
        if !capture && let Some(bytes) = feroshell_script::steps::steps_bytes(&now) {
            if !bytes.is_empty() {
                match t.tmux_focus() {
                    Some((_, p)) => {
                        if let Some(io) = t.session.tmux_pane(p) {
                            io.send(bytes);
                        }
                    }
                    None => t.session.send(bytes),
                }
            }
            if !after.is_empty() {
                self.script_move(id, name, after);
            }
            return Ok(());
        }
        if t.session.tmux().is_some() {
            return Err(format!(
                "{name} waits for the host, which a script does only in a shell, not in tmux \
                 control mode"
            ));
        }
        t.session.set_tap(true);
        let mut run = crate::script_run::Run {
            tab: id,
            name: name.to_owned(),
            runner: feroshell_script::runner::Runner::named(&format!("the script {name}"), now),
            keys: t.session.keys_typed(),
            after,
            captured: Vec::new(),
        };
        let actions = run.runner.start(Instant::now());
        self.script_runs.push(run);
        self.script_actions(id, actions);
        Ok(())
    }

    /// The part of script `name` after the part that ran in terminal
    /// `from`: `rest` starts with an `@pane` or `@tab` step, which makes
    /// the terminal it names the active one; the steps after it run there.
    fn script_move(&mut self, from: u64, name: &str, mut rest: Vec<feroshell_script::Step>) {
        use feroshell_script::Step;
        if rest.is_empty() {
            return;
        }
        let step = rest.remove(0);
        let Some(i) = self.tab_index(from) else {
            return;
        };
        let group = self.tabs[i].group;
        let (to, missing) = match &step {
            Step::Pane(d) if d == "last" => (
                self.focus_trail
                    .1
                    .filter(|&p| p != from && self.tab_index(p).is_some()),
                "there is no last terminal to go back to".to_owned(),
            ),
            Step::Pane(d) => {
                let toward = match d.as_str() {
                    "left" => Toward::Left,
                    "right" => Toward::Right,
                    "up" => Toward::Up,
                    _ => Toward::Down,
                };
                (
                    self.layouts
                        .get(&group)
                        .and_then(|l| l.neighbour_of(from, toward)),
                    format!("there is no pane {d} of this one"),
                )
            }
            Step::Tab(w) => {
                let groups = self.tab_groups();
                let n = groups.len();
                let at = groups.iter().position(|&g| g == group);
                let to = at
                    .map(|at| {
                        if w == "next" {
                            (at + 1) % n
                        } else {
                            (at + n - 1) % n
                        }
                    })
                    .filter(|&j| Some(j) != at)
                    .and_then(|j| groups.get(j))
                    .and_then(|g| {
                        self.layouts
                            .get(g)
                            .map(|l| l.focused)
                            .or_else(|| self.tabs.iter().find(|t| t.group == *g).map(|t| t.id))
                    });
                (to, "there is no other tab".to_owned())
            }
            _ => return,
        };
        let Some(to) = to.and_then(|to| self.tab_index(to).map(|j| (to, j))) else {
            self.tabs[i].session.show_local(&format!(
                "\x1b[0;31m[the script {name} stopped: {missing}]\x1b[0m\r\n"
            ));
            return;
        };
        self.active = to.1;
        if let Err(why) = self.run_steps(name, rest, to.0) {
            self.scripts_page.status = Some(why);
        }
    }

    /// What a run asks for, done in terminal `id`.
    fn script_actions(&mut self, id: u64, actions: Vec<feroshell_script::runner::Action>) {
        use feroshell_script::runner::Action as A;
        for action in actions {
            let Some(t) = self.any_tab(id) else {
                return;
            };
            match action {
                A::Send(bytes) => t.session.send(bytes.to_vec()),
                A::Show(text) => t.session.show_local(&text),
                A::Fetch(_) => {
                    // Passwords and named secrets are typed by login
                    // scripts (they need the session's secrets).
                    let more = self
                        .script_runs
                        .iter_mut()
                        .find(|r| r.tab == id)
                        .map(|r| {
                            r.runner.secret_failed(
                                "a script from the library cannot type passwords or secrets",
                            )
                        })
                        .unwrap_or_default();
                    self.script_actions(id, more);
                }
                A::Save(..) => {}
                A::Captured(value) => {
                    if let Some(row) = self.run_report.as_mut().and_then(|r| r.row_mut(id)) {
                        row.values.push(value.clone());
                    }
                    if let Some(r) = self.script_runs.iter_mut().find(|r| r.tab == id) {
                        r.captured.push(value);
                    }
                }
                A::Done => {
                    t.session.set_tap(false);
                    let Some(k) = self.script_runs.iter().position(|r| r.tab == id) else {
                        continue;
                    };
                    let run = self.script_runs.remove(k);
                    if let Some(row) = self.run_report.as_mut().and_then(|r| r.row_mut(id))
                        && row.state == crate::batch::RowState::Running
                    {
                        use feroshell_script::runner::Outcome;
                        row.state = match run.runner.outcome() {
                            Some(Outcome::Failed(why)) => {
                                crate::batch::RowState::Failed(why.clone())
                            }
                            Some(Outcome::Stopped) => crate::batch::RowState::Stopped,
                            _ => crate::batch::RowState::Done,
                        };
                        continue;
                    }
                    self.scripts_page.status = Some(run.ended());
                    if run.finished() && !run.after.is_empty() {
                        let rest = crate::script_run::carry(&run.runner, run.after);
                        self.script_move(id, &run.name, rest);
                    }
                }
            }
        }
    }

    /// Feeds the running scripts the host's output and their time; a key
    /// the user types in a terminal stops the script there. Draws the
    /// script editor.
    fn tick_scripts(&mut self, ctx: &egui::Context) {
        let active = self.tabs.get(self.active).map(|t| t.id);
        if active != self.focus_trail.0 {
            self.focus_trail = (active, self.focus_trail.0);
        }
        self.scripts_page.windows(ctx, &self.paths.scripts());
        self.run_picker_ui(ctx);
        self.tick_run(ctx);
        self.run_report_ui(ctx);
        self.tick_output(ctx);
        if self.script_runs.is_empty() {
            return;
        }
        let now = Instant::now();
        let ids: Vec<u64> = self.script_runs.iter().map(|r| r.tab).collect();
        for id in ids {
            let Some(k) = self.script_runs.iter().position(|r| r.tab == id) else {
                continue;
            };
            let Some(t) = self.any_tab(id) else {
                // The terminal closed.
                self.script_runs.remove(k);
                continue;
            };
            let (keys, output, gone) = (
                t.session.keys_typed(),
                t.session.take_tap(),
                t.session.status().is_finished(),
            );
            if let Some(r) = self.key_recording.as_mut().filter(|r| r.tab == id) {
                r.output(&output);
            }
            let run = &mut self.script_runs[k];
            let mut actions = Vec::new();
            if keys != run.keys || gone {
                actions = run.runner.cancel();
            } else {
                if !output.is_empty() {
                    actions.extend(run.runner.feed(&output, now));
                }
                actions.extend(run.runner.tick(now));
            }
            self.script_actions(id, actions);
        }
        // Wake for the next deadline, and soon for output.
        let next = self
            .script_runs
            .iter()
            .filter_map(|r| r.runner.deadline())
            .min()
            .map_or(Duration::from_millis(100), |d| {
                d.saturating_duration_since(now)
                    .min(Duration::from_millis(100))
            });
        ctx.request_repaint_after(next);
    }

    /// App-level keyboard shortcuts. They are consumed, so the terminal
    /// never sees them.
    fn shortcuts(&mut self, ctx: &egui::Context) {
        // Copy, paste and select all belong to a text field that has the
        // keyboard (the find bar).
        let field = ctx.text_edit_focused();
        let full_screen_key = self.settings.settings.full_screen_key;
        let pressed = self.keymap.take_pressed(ctx, self.active_is_split(), |c| {
            !(field && matches!(c, Command::Copy | Command::Paste | Command::SelectAll))
                && (full_screen_key || c != Command::FullScreen)
        });
        for c in pressed {
            if let Some(a) = self.command_action(c) {
                self.actions.push(a);
            }
        }
        if !field {
            self.script_hotkeys(ctx);
        }
    }

    /// What `cmd` does now, or `None` when it does not apply (no tab, not
    /// a split …). Shortcuts, menus and the palette all go through here.
    fn command_action(&self, cmd: Command) -> Option<Action> {
        let tab = self.active_tab();
        let id = tab.map(|t| t.id);
        let split = self.active_is_split();
        Some(match cmd {
            Command::QuickConnect => Action::QuickConnect,
            Command::OpenLocalShell => Action::OpenLocalShell,
            Command::NewProfile => Action::NewProfile,
            Command::Reconnect => Action::Reconnect(id?),
            Command::Disconnect => Action::Disconnect(id?),
            Command::StopAtMatch => Action::StopAtMatch(id?),
            Command::FollowOutput => {
                tab?;
                Action::FollowOutput
            }
            Command::SaveSelectionScript => Action::SaveSelectionScript,
            Command::RightClickPaste => Action::ToggleRightClickPaste,
            Command::FontLigatures => Action::ToggleLigatures,
            Command::ClearScrollback => {
                tab?;
                Action::ClearScrollback
            }
            Command::AutoReconnect => Action::ToggleAutoReconnect,
            Command::RenameTerminal => Action::Rename(id?),
            Command::HideTerminal => Action::Hide(id?),
            Command::Sessions => Action::ShowSessions,
            Command::Close => {
                let t = tab?;
                // In a tmux window: the focused tmux pane; in a split tab:
                // the focused pane; otherwise the tab.
                match t.tmux_focus() {
                    Some((_, p)) => Action::ShowModal(Modal::ConfirmKillPane(t.id, p)),
                    None if split => Action::ClosePane(t.id),
                    None => Action::CloseTab(t.id),
                }
            }
            Command::ToggleLog => Action::ToggleLog(id?),
            Command::ToggleRecording => Action::ToggleRecording(id?),
            Command::SaveOutput => Action::SaveOutput(id?),
            Command::SaveAllOutput => {
                tab?;
                Action::SaveAllOutput
            }
            Command::ShowLogs => Action::ShowLogs,
            Command::OpenLogFolder => Action::OpenLogFolder,
            Command::DuplicateTab => {
                tab?;
                Action::DuplicateTab
            }
            Command::SplitRight => {
                tab?;
                Action::Split(Split::Right)
            }
            Command::SplitDown => {
                tab?;
                Action::Split(Split::Down)
            }
            Command::Broadcast => Action::Broadcast(if self.broadcast == Scope::Off {
                Scope::Tab
            } else {
                Scope::Off
            }),
            Command::BroadcastOff => Action::Broadcast(Scope::Off),
            Command::BroadcastTab => Action::Broadcast(Scope::Tab),
            Command::BroadcastAll => Action::Broadcast(Scope::All),
            Command::Quit => Action::Quit,
            Command::Copy => {
                tab?;
                Action::Copy
            }
            Command::Paste => {
                tab?;
                Action::Paste
            }
            Command::SelectAll => {
                tab?;
                Action::SelectAll
            }
            Command::SelectOutput => {
                tab?;
                Action::Shell(ShellCmd::SelectOutput)
            }
            Command::CopyLastOutput => {
                tab?;
                Action::Shell(ShellCmd::CopyLastOutput)
            }
            Command::PreviousPrompt => {
                tab?;
                Action::Shell(ShellCmd::Jump(true))
            }
            Command::NextPrompt => {
                tab?;
                Action::Shell(ShellCmd::Jump(false))
            }
            Command::Find => {
                tab?;
                Action::Find
            }
            Command::FindNext => {
                tab?.find.as_ref()?;
                Action::FindStep(true)
            }
            Command::FindPrevious => {
                tab?.find.as_ref()?;
                Action::FindStep(false)
            }
            Command::Palette => Action::Palette,
            Command::KeyBindings => Action::KeyBindings,
            Command::ToggleSidePane => Action::ToggleSidePane,
            Command::FullScreen => Action::ToggleFullScreen,
            Command::ToggleMenuBar => Action::ToggleMenuBar,
            Command::TestPattern => Action::TestPattern,
            Command::ShowSessions => Action::ShowPage(Page::Sessions),
            Command::ShowFiles => {
                tab?;
                Action::ShowFiles
            }
            Command::UploadFiles => {
                let t = tab?;
                if t.local() || !t.profile.kind.is_ssh() {
                    return None;
                }
                Action::UploadFiles
            }
            Command::GrowLeft | Command::GrowRight | Command::GrowUp | Command::GrowDown => {
                if !split {
                    return None;
                }
                Action::GrowPane(match cmd {
                    Command::GrowLeft => Toward::Left,
                    Command::GrowRight => Toward::Right,
                    Command::GrowUp => Toward::Up,
                    _ => Toward::Down,
                })
            }
            Command::ShowForwards => {
                tab?;
                Action::ShowForwards
            }
            Command::ShowSettings => Action::ShowPage(Page::Settings),
            Command::ShowKnownHosts => Action::ShowPage(Page::KnownHosts),
            Command::ShowScripts => Action::ShowPage(Page::Scripts),
            Command::ShowConnectionLog => Action::ShowPage(Page::ConnectionLog),
            Command::ShowThemes => Action::ShowPage(Page::Themes),
            Command::ShowThemeRules => Action::ShowPage(Page::ThemeRules),
            Command::ShowSecurityRules => Action::ShowPage(Page::SecurityRules),
            Command::ZoomIn => Action::Zoom(1.0),
            Command::ZoomOut => Action::Zoom(-1.0),
            Command::ZoomReset => Action::ZoomReset,
            Command::ZoomForAll => {
                tab?.font_size?;
                Action::ZoomForAll
            }
            Command::NextTab | Command::PreviousTab => {
                if self.tabs.len() < 2 {
                    return None;
                }
                Action::NextTab(if cmd == Command::NextTab { 1 } else { -1 })
            }
            Command::FocusLeft | Command::FocusRight | Command::FocusUp | Command::FocusDown => {
                if !split {
                    return None;
                }
                Action::FocusMove(match cmd {
                    Command::FocusLeft => Toward::Left,
                    Command::FocusRight => Toward::Right,
                    Command::FocusUp => Toward::Up,
                    _ => Toward::Down,
                })
            }
            Command::ShowShortcuts => Action::ShowModal(Modal::Shortcuts),
            Command::About => Action::ShowModal(Modal::About),
            Command::CloseTab => Action::CloseTab(id?),
            Command::MoveTabLeft | Command::MoveTabRight => {
                if self.tab_groups().len() < 2 {
                    return None;
                }
                Action::MoveTabBy(if cmd == Command::MoveTabLeft { -1 } else { 1 })
            }
            Command::JoinTab => {
                tab?;
                Action::JoinTab
            }
            Command::SaveWorkspace => {
                tab?;
                Action::SaveWorkspace
            }
            Command::WorkspacesFolder => Action::OpenWorkspacesFolder,
            Command::SaveTheme => {
                tab?;
                Action::SaveTheme
            }
            Command::MovePaneToTab => {
                if !split {
                    return None;
                }
                Action::MovePane(id?, Drop::NewTab)
            }
            Command::ShowLastHidden => Action::Show(self.hidden.last()?.id),
            Command::WordWrap => Action::ToggleWrap(id?),
            Command::ShareTmux => Action::ShareTmux(id?),
            Command::JoinTmux => Action::JoinTmux(id?),
            Command::StopSharing => Action::StopSharing(id?),
            Command::OpenDownloadFolder => Action::OpenDownloadFolder,
        })
    }

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        // Every shortcut shown comes from the key table.
        let keymap = self.keymap.clone();
        let k = |c: Command| keymap.menu_label(c);
        let has_tab = !self.tabs.is_empty();
        let mut chosen_scope = None;
        let mut log_click = false;
        let mut wrap_click = false;
        let mut wraps = self.active_tab().is_none_or(|t| !t.no_wrap);
        let wrap_label = match keymap.menu_label(Command::WordWrap) {
            Some(key) => format!("Word wrap in this pane    {key}"),
            None => "Word wrap in this pane".to_owned(),
        };
        let mut rec_click = false;
        let split = self.active_is_split();
        let own_size = self
            .tabs
            .get(self.active)
            .is_some_and(|t| t.font_size.is_some());
        let in_tmux = self.tabs.get(self.active).is_some_and(|t| t.tmux.active);
        // SSH, not a serial console or Telnet: file transfer and forwards.
        let ssh_tab = self
            .active_tab()
            .is_some_and(|t| !t.local() && t.profile.kind.is_ssh());
        // A terminal connection, which can run the copy command.
        let runs_commands = self
            .active_tab()
            .is_some_and(|t| !t.local() && t.profile.kind == fero_core::config::Kind::Terminal);
        let logging = self
            .active_tab()
            .is_some_and(|t| t.session.log_path().is_some());
        let recording = self
            .active_tab()
            .is_some_and(|t| t.session.file_path(LogSlot::Recording).is_some());
        // For View › Font (this pane).
        let font_now = self.active_tab().map(|t| {
            (
                t.font.clone(),
                self.pane_font(t)
                    .unwrap_or_else(|| self.settings.settings.font_family().to_owned()),
            )
        });
        // For View › Theme.
        let current_theme = has_tab.then(|| self.theme_of(self.active).name.into_owned());
        let picked = self
            .tabs
            .get(self.active)
            .is_some_and(|t| t.theme.is_some());
        let custom: Vec<CustomRow> = self
            .themes
            .custom
            .iter()
            .map(|c| CustomRow {
                name: c.theme.name.to_string(),
                detail: match (&c.font, c.size) {
                    (Some(f), Some(s)) => format!("{f} {s}"),
                    (Some(f), None) => f.clone(),
                    (None, Some(s)) => format!("{s} pt"),
                    (None, None) => String::new(),
                },
                warnings: c.warnings.clone(),
            })
            .collect();
        let problems = self.themes.problems.clone();
        let mut theme_menu_open = false;
        let mut preview = None;
        let mut theme_action = None;
        // The settings the menus tick (as FeroSSH's Settings menu), copied
        // out and written back after, since the menus borrow `self`.
        let st = &self.settings.settings;
        let recording_keys = self.key_recording.is_some();
        let mut ticks = MenuTicks {
            copy_on_select: st.copy_on_select,
            auto_responses: st.auto_responses,
            font_ligatures: st.font_ligatures,
            suggest: st.command_suggestions,
            right_click_paste: st.right_click_paste,
            full_screen_key: st.full_screen_key,
            auto_reconnect: st.auto_reconnect,
            tools_rail: st.tools_rail,
            tools_pinned: st.tools_pinned,
            tab_strip: st.tab_bar == crate::settings::TabBar::Always,
            status_bar: st.status_bar,
            notifications: st.desktop_notifications,
            bell: st.bell_notifies,
            web_offer: st.offer_web_servers,
            timestamps: st.log_timestamps,
            highlight: st.highlight,
            share: st.share_connections,
            zmodem: st.zmodem,
            tmux_keys: st.tmux_keybindings,
            reopen_layout: st.reopen_last_layout,
            window_colours: st.window_colours,
        };
        let workspaces = crate::workspace::list(&self.workspaces_dir());
        let recent = self.settings.settings.recent.clone();
        let tab_count = self.tab_groups().len();
        // Actions the menus add themselves (not through `act`).
        let mut pushed: Vec<Action> = Vec::new();
        let mut act =
            |ui: &mut egui::Ui, label: &str, shortcut: Option<String>, enabled: bool, a: Action| {
                let mut b = egui::Button::new(label);
                if let Some(s) = shortcut {
                    b = b.shortcut_text(s);
                }
                if ui.add_enabled(enabled, b).clicked() {
                    self.actions.push(a);
                    ui.close();
                }
            };
        // A login blocked by a changed host key.
        let key_changed = self.tabs.get(self.active).is_some_and(|t| {
            matches!(
                t.session.status(),
                Status::Failed(Failure::HostKeyChanged { .. })
            )
        });
        // Connected (or reconnecting): something to disconnect.
        let can_disconnect = self
            .tabs
            .get(self.active)
            .is_some_and(|t| t.retry.is_some() || !t.session.status().is_finished());
        egui::MenuBar::new().ui(ui, |ui| {
            let active = self.tabs.get(self.active).map(|t| t.id);
            let id = active.unwrap_or(0);
            ui.menu_button("File", |ui| {
                act(
                    ui,
                    "Connect to…",
                    k(Command::QuickConnect),
                    true,
                    Action::QuickConnect,
                );
                act(
                    ui,
                    "Open local shell",
                    k(Command::OpenLocalShell),
                    true,
                    Action::OpenLocalShell,
                );
                act(
                    ui,
                    "New saved session…",
                    k(Command::NewProfile),
                    true,
                    Action::NewProfile,
                );
                act(
                    ui,
                    "Reconnect",
                    k(Command::Reconnect),
                    has_tab,
                    Action::Reconnect(id),
                );
                act(
                    ui,
                    "Disconnect",
                    k(Command::Disconnect),
                    can_disconnect,
                    Action::Disconnect(id),
                );
                ui.checkbox(&mut ticks.auto_reconnect, "Reconnect automatically")
                    .on_hover_text(
                        "Log in again by itself when a connection drops (for saved \
                         sessions that allow it).",
                    );
                // FeroSSH's: the last eight, numbered, newest first.
                ui.menu_button("Recent connections", |ui| {
                    if recent.is_empty() {
                        ui.add_enabled(false, egui::Button::new("(none yet)"));
                    }
                    for (n, dest) in recent.iter().enumerate() {
                        if ui.button(format!("{} {dest}", n + 1)).clicked() {
                            pushed.push(Action::ConnectRecent(dest.clone()));
                            ui.close();
                        }
                    }
                    ui.separator();
                    if ui
                        .add_enabled(!recent.is_empty(), egui::Button::new("Clear this list"))
                        .clicked()
                    {
                        pushed.push(Action::ClearRecent);
                        ui.close();
                    }
                });
                ui.separator();
                act(
                    ui,
                    "Upload files…",
                    k(Command::UploadFiles),
                    ssh_tab,
                    Action::UploadFiles,
                );
                act(
                    ui,
                    "Open download folder",
                    k(Command::OpenDownloadFolder),
                    true,
                    Action::OpenDownloadFolder,
                );
                ui.separator();
                act(ui, "Export sessions…", None, true, Action::ExportSessions);
                act(
                    ui,
                    "Import encrypted sessions…",
                    None,
                    true,
                    Action::ImportSessions,
                );
                ui.separator();
                act(ui, "Exit", k(Command::Quit), true, Action::Quit);
            });
            ui.menu_button("Edit", |ui| {
                act(ui, "Copy", k(Command::Copy), has_tab, Action::Copy);
                act(ui, "Paste", k(Command::Paste), has_tab, Action::Paste);
                act(
                    ui,
                    "Find in scrollback",
                    k(Command::Find),
                    has_tab,
                    Action::Find,
                );
                act(
                    ui,
                    "Stop following at a match…",
                    k(Command::StopAtMatch),
                    has_tab,
                    Action::StopAtMatch(id),
                );
                act(
                    ui,
                    "Follow new output",
                    k(Command::FollowOutput),
                    has_tab,
                    Action::FollowOutput,
                );
                act(
                    ui,
                    "Clear scrollback",
                    k(Command::ClearScrollback),
                    has_tab,
                    Action::ClearScrollback,
                );
                ui.separator();
                act(
                    ui,
                    "Previous command",
                    k(Command::PreviousPrompt),
                    has_tab,
                    Action::Shell(ShellCmd::Jump(true)),
                );
                act(
                    ui,
                    "Next command",
                    k(Command::NextPrompt),
                    has_tab,
                    Action::Shell(ShellCmd::Jump(false)),
                );
                act(
                    ui,
                    "Select command output",
                    k(Command::SelectOutput),
                    has_tab,
                    Action::Shell(ShellCmd::SelectOutput),
                );
                act(
                    ui,
                    "Copy last command's output",
                    k(Command::CopyLastOutput),
                    has_tab,
                    Action::Shell(ShellCmd::CopyLastOutput),
                );
                ui.separator();
                act(
                    ui,
                    "Select all",
                    k(Command::SelectAll),
                    has_tab,
                    Action::SelectAll,
                );
                act(
                    ui,
                    "Save selection as script…",
                    k(Command::SaveSelectionScript),
                    has_tab,
                    Action::SaveSelectionScript,
                );
                act(
                    ui,
                    if recording_keys {
                        "Stop recording keystrokes"
                    } else {
                        "Record keystrokes as script"
                    },
                    None,
                    has_tab || recording_keys,
                    Action::RecordKeystrokes,
                );
                ui.checkbox(&mut ticks.auto_responses, "Auto-responses from scripts")
                    .on_hover_text(
                        "Scripts with an Answers text are typed by themselves when the host \
                         prints it, such as a space at --More--",
                    );
                ui.checkbox(&mut ticks.copy_on_select, "Copy on select");
                ui.checkbox(&mut ticks.right_click_paste, "Right-click pastes")
                    .on_hover_text("As in PuTTY; Shift+right click brings up the menu");
                ui.separator();
                ui.checkbox(&mut ticks.suggest, "Suggest commands as you type")
                    .on_hover_text(
                        "Earlier commands on this host show greyed after the cursor: \
                         Right arrow or End takes one, Ctrl+Right its next word, \
                         Ctrl+Up and Ctrl+Down show others, Shift+Delete forgets it. \
                         Commands are kept per host, encrypted, on this computer.",
                    );
                ui.menu_button("Clear command history", |ui| {
                    act(
                        ui,
                        "This host's",
                        None,
                        has_tab,
                        Action::ClearHistory(false),
                    );
                    act(ui, "Every host's…", None, true, Action::ClearHistory(true));
                });
            });
            ui.menu_button("Settings", |ui| {
                ui.checkbox(&mut ticks.tools_rail, "Tools rail");
                ui.checkbox(&mut ticks.tools_pinned, "Keep tools open");
                ui.checkbox(&mut ticks.tab_strip, "Tab strip")
                    .on_hover_text("Off: shown only with two or more tabs");
                ui.checkbox(&mut ticks.status_bar, "Server status bar")
                    .on_hover_text(
                        "CPU, memory, disk and network of the focused terminal's server",
                    );
                ui.checkbox(&mut ticks.notifications, "Desktop notifications");
                ui.checkbox(&mut ticks.bell, "Notify on the bell too");
                ui.checkbox(&mut ticks.web_offer, "Offer to forward web servers")
                    .on_hover_text(
                        "A terminal that prints the address of a web server on its server \
                         (http://0.0.0.0:8080/) asks whether to forward that port to this PC \
                         and open it in the browser",
                    );
                ui.separator();
                act(
                    ui,
                    "Larger text",
                    k(Command::ZoomIn),
                    true,
                    Action::Zoom(1.0),
                );
                act(
                    ui,
                    "Smaller text",
                    k(Command::ZoomOut),
                    true,
                    Action::Zoom(-1.0),
                );
                act(
                    ui,
                    "Reset text size",
                    k(Command::ZoomReset),
                    true,
                    Action::ZoomReset,
                );
                act(
                    ui,
                    "Use this text size everywhere",
                    k(Command::ZoomForAll),
                    own_size,
                    Action::ZoomForAll,
                );
                ui.add_enabled_ui(has_tab, |ui| {
                    ui.menu_button("Font (this pane)", |ui| {
                        if let Some((own, now)) = &font_now {
                            font_menu(
                                ui,
                                own.as_deref(),
                                now,
                                self.settings.settings.font_family(),
                                &mut pushed,
                            );
                        }
                    });
                });
                ui.checkbox(&mut ticks.font_ligatures, "Font ligatures")
                    .on_hover_text(
                        "Joins programming ligatures (->, !=, ===) in fonts that have them, \
                         such as Cascadia Code, Fira Code and JetBrains Mono, in every \
                         terminal pane. Each character keeps its cell; the cursor, a \
                         selection and colour changes break a ligature into its characters.",
                    );
                ui.add_enabled_ui(has_tab, |ui| {
                    ui.menu_button("Theme (this pane)", |ui| {
                        theme_menu_open = true;
                        theme_menu(
                            ui,
                            current_theme.as_deref(),
                            picked,
                            &mut preview,
                            &mut theme_action,
                        );
                    });
                });
                ui.add_enabled_ui(has_tab, |ui| {
                    ui.menu_button("Custom themes (font and colours)", |ui| {
                        theme_menu_open = true;
                        custom_theme_menu(
                            ui,
                            current_theme.as_deref(),
                            &custom,
                            &problems,
                            &mut preview,
                            &mut theme_action,
                        );
                    });
                });
                ui.menu_button("Window colours (menus, tools)", |ui| {
                    for mode in crate::ui_colours::WindowColours::ALL {
                        if mode.starts_group() {
                            ui.separator();
                        }
                        let on = ticks.window_colours == mode;
                        if ui.add(egui::Button::selectable(on, mode.label())).clicked() {
                            ticks.window_colours = mode;
                            ui.close();
                        }
                    }
                });
                ui.separator();
                act(
                    ui,
                    "Show test pattern",
                    k(Command::TestPattern),
                    true,
                    Action::TestPattern,
                );
                act(
                    ui,
                    "Hide menu bar",
                    k(Command::ToggleMenuBar),
                    true,
                    Action::ToggleMenuBar,
                );
                // ✓ while on, as in FeroSSH.
                let mut full = egui::Button::new("Full screen").selected(self.fullscreen);
                if let Some(s) = k(Command::FullScreen) {
                    full = full.shortcut_text(s);
                }
                if ui
                    .add(full)
                    .on_hover_text(
                        "The window covers the whole screen, without its title bar and \
                         menu bar (Alt shows the menu bar)",
                    )
                    .clicked()
                {
                    pushed.push(Action::ToggleFullScreen);
                    ui.close();
                }
                let fs_key = self
                    .keymap
                    .menu_label(Command::FullScreen)
                    .unwrap_or_else(|| "F11".to_owned());
                ui.checkbox(
                    &mut ticks.full_screen_key,
                    format!("{fs_key} switches full screen"),
                )
                .on_hover_text(format!(
                    "Off, {fs_key} goes to the terminal, for programs that use it; Full screen \
                     stays in this menu and the command palette"
                ));
                ui.separator();
                act(
                    ui,
                    "Key bindings…",
                    k(Command::KeyBindings),
                    true,
                    Action::KeyBindings,
                );
                ui.menu_button("Open links", |ui| {
                    let why = crate::url_handlers::unsupported();
                    for (n, scheme) in crate::url_handlers::SCHEMES.iter().enumerate() {
                        let mut on = self.open_links[n];
                        let r = ui
                            .add_enabled(
                                why.is_none(),
                                egui::Checkbox::new(
                                    &mut on,
                                    format!("Open {scheme}:// links with FeroShell"),
                                ),
                            )
                            .on_disabled_hover_text(why.unwrap_or_default());
                        if r.changed() {
                            pushed.push(Action::OpenLinks(n, on));
                        }
                    }
                    // Said under the items: a tooltip would cover the next one.
                    ui.separator();
                    ui.set_max_width(300.0);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(
                                "Links in a browser, a wiki or an inventory then open in \
                                 FeroShell. For your account only; turning it off takes it out \
                                 again.",
                            )
                            .small()
                            .weak(),
                        )
                        .wrap(),
                    );
                });
                act(ui, "Master password…", None, true, Action::MasterPassword);
                act(
                    ui,
                    "All settings…",
                    k(Command::ShowSettings),
                    true,
                    Action::ShowPage(Page::Settings),
                );
            });
            ui.menu_button("Tools", |ui| {
                act(
                    ui,
                    "Connection manager",
                    k(Command::ShowSessions),
                    true,
                    Action::ShowPage(Page::Sessions),
                );
                act(
                    ui,
                    &if self.hidden.is_empty() {
                        "Session manager".to_owned()
                    } else {
                        format!("Session manager ({} hidden)", self.hidden.len())
                    },
                    k(Command::Sessions),
                    true,
                    Action::ShowSessions,
                );
                act(
                    ui,
                    "File transfer",
                    k(Command::ShowFiles),
                    ssh_tab,
                    Action::ShowFiles,
                );
                act(
                    ui,
                    "Port forwards",
                    k(Command::ShowForwards),
                    ssh_tab,
                    Action::ShowForwards,
                );
                act(
                    ui,
                    "Scripts",
                    k(Command::ShowScripts),
                    true,
                    Action::ShowPage(Page::Scripts),
                );
                act(
                    ui,
                    "Known hosts",
                    k(Command::ShowKnownHosts),
                    true,
                    Action::ShowPage(Page::KnownHosts),
                );
                act(
                    ui,
                    "Connection log",
                    k(Command::ShowConnectionLog),
                    true,
                    Action::ShowPage(Page::ConnectionLog),
                );
                act(
                    ui,
                    "Logs and recordings",
                    k(Command::ShowLogs),
                    true,
                    Action::ShowLogs,
                );
                act(
                    ui,
                    "Open scripts folder",
                    None,
                    true,
                    Action::OpenScriptsFolder,
                );
                act(
                    ui,
                    "Security rules",
                    k(Command::ShowSecurityRules),
                    true,
                    Action::ShowPage(Page::SecurityRules),
                );
                act(
                    ui,
                    "Theme manager",
                    k(Command::ShowThemes),
                    true,
                    Action::ShowPage(Page::Themes),
                );
                act(
                    ui,
                    "Theme rules",
                    k(Command::ShowThemeRules),
                    true,
                    Action::ShowPage(Page::ThemeRules),
                );
                act(ui, "New key file…", None, true, Action::NewKeyFile);
                act(ui, "New security key…", None, true, Action::NewSecurityKey);
                ui.separator();
                act(
                    ui,
                    "Command palette",
                    k(Command::Palette),
                    true,
                    Action::Palette,
                );
                act(
                    ui,
                    if self.side_pane_open {
                        "Hide the tools"
                    } else {
                        "Show the tools"
                    },
                    k(Command::ToggleSidePane),
                    true,
                    Action::ToggleSidePane,
                );
            });
            ui.menu_button("Window", |ui| {
                let tabs = tab_count;
                act(
                    ui,
                    "New tab",
                    k(Command::DuplicateTab),
                    has_tab,
                    Action::DuplicateTab,
                );
                act(
                    ui,
                    "Rename session…",
                    k(Command::RenameTerminal),
                    has_tab,
                    Action::Rename(id),
                );
                act(
                    ui,
                    "Next tab",
                    k(Command::NextTab),
                    tabs > 1,
                    Action::NextTab(1),
                );
                act(
                    ui,
                    "Previous tab",
                    k(Command::PreviousTab),
                    tabs > 1,
                    Action::NextTab(-1),
                );
                act(
                    ui,
                    "Move tab left",
                    k(Command::MoveTabLeft),
                    tabs > 1,
                    Action::MoveTabBy(-1),
                );
                act(
                    ui,
                    "Move tab right",
                    k(Command::MoveTabRight),
                    tabs > 1,
                    Action::MoveTabBy(1),
                );
                ui.separator();
                act(
                    ui,
                    "Split right",
                    k(Command::SplitRight),
                    has_tab,
                    Action::Split(Split::Right),
                );
                act(
                    ui,
                    "Split down",
                    k(Command::SplitDown),
                    has_tab,
                    Action::Split(Split::Down),
                );
                act(
                    ui,
                    "Move pane to its own tab",
                    k(Command::MovePaneToTab),
                    split && !in_tmux,
                    Action::MovePane(id, Drop::NewTab),
                );
                act(
                    ui,
                    "Hide pane (keeps running)",
                    k(Command::HideTerminal),
                    has_tab,
                    Action::Hide(id),
                );
                act(
                    ui,
                    "Show last hidden pane",
                    k(Command::ShowLastHidden),
                    !self.hidden.is_empty(),
                    Action::Show(self.hidden.last().map_or(0, |t| t.id)),
                );
                if ui
                    .add_enabled(
                        has_tab,
                        egui::Checkbox::new(&mut wraps, wrap_label.as_str()),
                    )
                    .on_hover_text(
                        "Off: a line longer than the pane stays one row (up to 512 characters) \
                         and a scroll bar along the bottom scrolls across; so do Shift+wheel \
                         and a sideways wheel. Full-screen programs still wrap.",
                    )
                    .clicked()
                {
                    wrap_click = true;
                    ui.close();
                }
                act(
                    ui,
                    "Join tab into the tab before it",
                    k(Command::JoinTab),
                    tabs > 1,
                    Action::JoinTab,
                );
                ui.separator();
                let current = self.broadcast;
                for (scope, label, shortcut) in [
                    (
                        Scope::Tab,
                        "Broadcast input to this tab's panes",
                        k(Command::Broadcast).or_else(|| k(Command::BroadcastTab)),
                    ),
                    (
                        Scope::All,
                        "Broadcast input to all tabs",
                        k(Command::BroadcastAll),
                    ),
                ] {
                    let on = current == scope;
                    let mut b = egui::Button::selectable(on, label);
                    if let Some(s) = shortcut {
                        b = b.shortcut_text(s);
                    }
                    if ui.add(b).clicked() {
                        chosen_scope = Some(if on { Scope::Off } else { scope });
                        ui.close();
                    }
                }
                let receives = self.tabs.get(self.active).is_some_and(|t| !t.no_broadcast);
                let mut b = egui::Button::selectable(!receives, "Leave this pane out of broadcast");
                b = b.shortcut_text("");
                if ui
                    .add_enabled(has_tab && current != Scope::Off, b)
                    .clicked()
                {
                    pushed.push(Action::ToggleReceive(id));
                    ui.close();
                }
                ui.separator();
                ui.menu_button("Workspaces", |ui| {
                    act(
                        ui,
                        "Save layout as workspace…",
                        k(Command::SaveWorkspace),
                        has_tab,
                        Action::SaveWorkspace,
                    );
                    act(
                        ui,
                        "Open workspaces folder",
                        k(Command::WorkspacesFolder),
                        true,
                        Action::OpenWorkspacesFolder,
                    );
                    ui.separator();
                    ui.checkbox(&mut ticks.reopen_layout, "Reopen the last layout at start");
                    if !workspaces.is_empty() {
                        ui.separator();
                    }
                    for name in &workspaces {
                        if ui.button(name).clicked() {
                            pushed.push(Action::OpenWorkspace(name.clone()));
                            ui.close();
                        }
                    }
                });
                ui.separator();
                for (cmd, label, toward) in [
                    (Command::FocusLeft, "Focus pane left", Toward::Left),
                    (Command::FocusRight, "Focus pane right", Toward::Right),
                    (Command::FocusUp, "Focus pane up", Toward::Up),
                    (Command::FocusDown, "Focus pane down", Toward::Down),
                ] {
                    act(ui, label, k(cmd), split, Action::FocusMove(toward));
                }
                ui.menu_button("Grow pane", |ui| {
                    for (cmd, label, toward) in [
                        (Command::GrowLeft, "Move the border left", Toward::Left),
                        (Command::GrowRight, "Move the border right", Toward::Right),
                        (Command::GrowUp, "Move the border up", Toward::Up),
                        (Command::GrowDown, "Move the border down", Toward::Down),
                    ] {
                        act(ui, label, k(cmd), split, Action::GrowPane(toward));
                    }
                });
                ui.separator();
                act(
                    ui,
                    "Close pane",
                    k(Command::Close),
                    has_tab,
                    if split {
                        Action::ClosePane(id)
                    } else {
                        Action::CloseTab(id)
                    },
                );
                act(
                    ui,
                    "Close tab",
                    k(Command::CloseTab),
                    has_tab,
                    Action::CloseTab(id),
                );
            });
            ui.menu_button("Session", |ui| {
                act(
                    ui,
                    "Replace host key…",
                    None,
                    key_changed,
                    Action::ReplaceHostKey(id),
                );
                ui.separator();
                ui.menu_button("Logs and recordings", |ui| {
                    let mut b = egui::Button::selectable(logging, "Log to file");
                    if let Some(s) = k(Command::ToggleLog) {
                        b = b.shortcut_text(s);
                    }
                    if ui.add_enabled(has_tab, b).clicked() {
                        pushed.push(Action::ToggleLog(id));
                        ui.close();
                    }
                    ui.checkbox(&mut ticks.timestamps, "Timestamp each log line");
                    ui.separator();
                    act(
                        ui,
                        "Save this pane's output to a log",
                        k(Command::SaveOutput),
                        has_tab,
                        Action::SaveOutput(id),
                    );
                    act(
                        ui,
                        "Save output of all panes to logs",
                        k(Command::SaveAllOutput),
                        has_tab,
                        Action::SaveAllOutput,
                    );
                    let mut b = egui::Button::selectable(recording, "Record this pane (asciicast)");
                    if let Some(s) = k(Command::ToggleRecording) {
                        b = b.shortcut_text(s);
                    }
                    if ui.add_enabled(has_tab, b).clicked() {
                        pushed.push(Action::ToggleRecording(id));
                        ui.close();
                    }
                    ui.separator();
                    act(ui, "Play a recording…", None, true, Action::ShowLogs);
                    act(
                        ui,
                        "Open log folder",
                        k(Command::OpenLogFolder),
                        true,
                        Action::OpenLogFolder,
                    );
                    act(ui, "Check a log for changes…", None, true, Action::ShowLogs);
                });
                // Session › Remote desktop: through the active pane's SSH
                // connection.
                let ssh_tab = self.tabs.get(self.active).is_some_and(|t| {
                    !t.local() && matches!(t.session.status(), Status::Connected(_))
                });
                ui.menu_button("Remote desktop", |ui| {
                    act(
                        ui,
                        "Open RDP desktop…",
                        None,
                        ssh_tab,
                        Action::AskDesktop(crate::desktop::Protocol::Rdp),
                    );
                    act(
                        ui,
                        "Open VNC desktop…",
                        None,
                        ssh_tab,
                        Action::AskDesktop(crate::desktop::Protocol::Vnc),
                    );
                    ui.separator();
                    act(
                        ui,
                        "Run remote app…",
                        None,
                        ssh_tab,
                        Action::AskDesktop(crate::desktop::Protocol::Stream),
                    );
                });
                // A shell tab (not a recording, file transfer only, serial
                // console or Telnet): attached to tmux or not.
                let tmux_tab = self
                    .tabs
                    .get(self.active)
                    .filter(|t| {
                        !t.local() && t.profile.kind == fero_core::config::Kind::Terminal
                    })
                    .map(|t| {
                        (
                            t.id,
                            t.tmux.active || t.session.tmux_link().is_some(),
                            t.tmux_focus(),
                            t.session.tmux_link(),
                            t.session.tmux_joined(),
                        )
                    });
                if let Some((tid, _, _, _, joined)) = tmux_tab {
                    let commands =
                        crate::coding_agents::commands(&self.settings.settings.agent_commands);
                    let agent_worktree = self
                        .tabs
                        .iter()
                        .find(|t| t.id == tid)
                        .and_then(|t| t.session.tmux_worktree());
                    let notify = self.settings.settings.desktop_notifications;
                    let mut watched = self
                        .tabs
                        .iter()
                        .find(|t| t.id == tid)
                        .is_some_and(|t| t.attn.asked);
                    if ui
                        .add_enabled(
                            notify,
                            egui::Checkbox::new(&mut watched, "Notify when this pane goes quiet"),
                        )
                        .on_hover_text(
                            "When its output stops for 5 seconds after at least 8 seconds of \
                             output, you are told. For coding agents (always watched) and long \
                             jobs that send no notification of their own.",
                        )
                        .on_disabled_hover_text("Settings › Desktop notifications is off")
                        .clicked()
                    {
                        pushed.push(Action::ToggleQuietWatch(tid));
                        ui.close();
                    }
                    let mut uploads = self.settings.settings.paste_uploads;
                    let mut agent_flags = self.settings.settings.clone();
                    ui.menu_button("Coding agents", |ui| {
                        act(
                            ui,
                            "Agent dashboard (who waits for you)",
                            None,
                            true,
                            Action::AgentDashboard,
                        );
                        act(
                            ui,
                            "Show what changed here (side-by-side git diff)",
                            None,
                            ssh_tab,
                            Action::ShowChanges(tid),
                        );
                        ui.separator();
                        if ui
                            .checkbox(&mut uploads, "Paste and drop files: upload and type the path")
                            .on_hover_text(
                                "Pasting an image or files copied in a file manager, or dropping \
                                 files on a pane, uploads them to ~/.cache/ferossh/paste/ on the \
                                 pane's host and types their paths at the cursor, for coding agents. \
                                 Off: drops upload to the shell's folder and pasting an image does \
                                 nothing.",
                            )
                            .clicked()
                        {
                            pushed.push(Action::TogglePasteUploads);
                            ui.close();
                        }
                        for o in [
                            AgentOption::ConfirmProduction,
                            AgentOption::WebServers,
                            AgentOption::Log,
                            AgentOption::AnswerFromNotification,
                            AgentOption::KittyKeyboard,
                        ] {
                            let (label, hover) = o.label();
                            let mut on = *o.flag(&mut agent_flags);
                            if ui.checkbox(&mut on, label).on_hover_text(hover).clicked() {
                                pushed.push(Action::ToggleAgentOption(o));
                                ui.close();
                            }
                        }
                        ui.menu_button("Shift+Enter types a new line", |ui| {
                            use crate::input::ShiftEnter as S;
                            for (v, label, hover) in [
                                (S::Enter, "Off (Shift+Enter is Enter)", "As xterm"),
                                (
                                    S::EscEnter,
                                    "As Alt+Enter (ESC CR)",
                                    "Claude Code, Codex and others read it as a new line; it \
                                     passes through tmux",
                                ),
                                (
                                    S::CsiU,
                                    "As the kitty protocol (CSI 13;2u)",
                                    "For programs that read it without turning the protocol on",
                                ),
                            ] {
                                if ui
                                    .radio(agent_flags.shift_enter == v, label)
                                    .on_hover_text(hover)
                                    .clicked()
                                {
                                    pushed.push(Action::SetShiftEnter(v));
                                    ui.close();
                                }
                            }
                        })
                        .response
                        .on_hover_text(
                            "While the program has not turned on the kitty keyboard protocol \
                             (with it, Shift+Enter is always its own key)",
                        );
                        ui.separator();
                        for c in &commands {
                            act(
                                ui,
                                &format!("Start {c} in tmux"),
                                None,
                                joined.is_none(),
                                Action::StartAgent(tid, c.clone()),
                            );
                        }
                        ui.separator();
                        for c in &commands {
                            act(
                                ui,
                                &format!("Start {c} in a new git worktree"),
                                None,
                                joined.is_none(),
                                Action::StartAgentWorktree(tid, c.clone()),
                            );
                        }
                        for c in &commands {
                            act(
                                ui,
                                &format!("Start {c} in an existing worktree…"),
                                None,
                                joined.is_none(),
                                Action::ListWorktrees(tid, c.clone()),
                            );
                        }
                        let remove = ui
                            .add_enabled(
                                agent_worktree.is_some(),
                                egui::Button::new("Remove this agent's worktree…"),
                            )
                            .on_hover_text(
                                "git worktree remove (which keeps one with changes not \
                                 committed), then the agent's window closes; its branch is \
                                 deleted only if merged",
                            )
                            .on_disabled_hover_text(
                                "For the pane of an agent started in a git worktree",
                            );
                        if remove.clicked()
                            && let Some((window, w)) = agent_worktree.clone()
                        {
                            pushed.push(Action::ShowModal(Modal::ConfirmRemoveWorktree(
                                tid, w, window,
                            )));
                            ui.close();
                        }
                    });
                }
                if let Some((tid, attached, focus, link, joined)) = tmux_tab {
                    ui.menu_button("tmux", |ui| {
                        act(ui, "Attach tmux", None, !attached, Action::AttachTmux(tid));
                        act(
                            ui,
                            "Switch tmux session…",
                            None,
                            attached,
                            Action::TmuxSessions(tid),
                        );
                        act(
                            ui,
                            "Detach tmux",
                            None,
                            attached,
                            Action::Tmux(tid, TmuxCmd::Detach),
                        );
                        act(
                            ui,
                            "Detach other clients…",
                            None,
                            attached && joined.is_none(),
                            Action::ShowModal(Modal::ConfirmDetachOthers(tid)),
                        );
                        ui.separator();
                        act(
                            ui,
                            "Share this session…",
                            None,
                            joined.is_none(),
                            Action::ShareTmux(tid),
                        );
                        act(
                            ui,
                            "Join a shared session…",
                            None,
                            true,
                            Action::JoinTmux(tid),
                        );
                        act(
                            ui,
                            "Stop sharing",
                            None,
                            attached && joined.is_none(),
                            Action::StopSharing(tid),
                        );
                        ui.separator();
                        act(
                            ui,
                            "New window",
                            None,
                            attached,
                            Action::Tmux(tid, TmuxCmd::NewWindow),
                        );
                        act(
                            ui,
                            "Split right",
                            k(Command::SplitRight),
                            focus.is_some() || link.is_some(),
                            Action::Split(Split::Right),
                        );
                        act(
                            ui,
                            "Split down",
                            k(Command::SplitDown),
                            focus.is_some() || link.is_some(),
                            Action::Split(Split::Down),
                        );
                        if let Some(w) = link {
                            act(
                                ui,
                                "Close window…",
                                k(Command::Close),
                                true,
                                Action::ShowModal(Modal::ConfirmKillWindow(tid, w)),
                            );
                        }
                        if let Some((w, p)) = focus {
                            act(
                                ui,
                                "Close pane…",
                                k(Command::Close),
                                true,
                                Action::ShowModal(Modal::ConfirmKillPane(tid, p)),
                            );
                            act(
                                ui,
                                "Close window…",
                                None,
                                true,
                                Action::ShowModal(Modal::ConfirmKillWindow(tid, w)),
                            );
                        }
                        ui.separator();
                        ui.checkbox(&mut ticks.tmux_keys, "Use tmux keybindings")
                            .on_hover_text(
                                "In a pane of a tmux session, your tmux prefix (Ctrl+B unless \
                                 your tmux config says otherwise) then c, %, \", n, p, an \
                                 arrow and the other window and pane keys work the tabs and \
                                 panes. The prefix then ? lists them.",
                            );
                        ui.separator();
                        act(
                            ui,
                            "Show control-mode panel",
                            None,
                            attached && link.is_none(),
                            Action::TmuxShow(tid, None),
                        );
                    });
                }
                act(
                    ui,
                    "Copy public key to server…",
                    None,
                    runs_commands,
                    Action::CopyKey(id),
                );
                ui.separator();
                ui.checkbox(&mut ticks.highlight, "Highlight keywords");
                ui.checkbox(&mut ticks.share, "New tabs and panes share the connection");
                ui.checkbox(&mut ticks.zmodem, "ZMODEM transfers (rz, sz)")
                    .on_hover_text(
                        "Offer to receive or send files when the server runs sz or rz. \
                     Every transfer is asked about.",
                    );
            });
            ui.menu_button("Help", |ui| {
                act(
                    ui,
                    "Keyboard shortcuts",
                    k(Command::ShowShortcuts),
                    true,
                    Action::ShowModal(Modal::Shortcuts),
                );
                ui.separator();
                let can = crate::update_check::available();
                let no_key = "This build of FeroShell has no update key, so it cannot check";
                if ui
                    .add_enabled(
                        can && self.update_check.is_none(),
                        egui::Button::new("Check for updates…"),
                    )
                    .on_hover_text(
                        "Asks GitHub whether a newer release exists, checks the answer's \
                         signature, and offers to open its page",
                    )
                    .on_disabled_hover_text(if can { "Checking…" } else { no_key })
                    .clicked()
                {
                    pushed.push(Action::CheckUpdates(false));
                    ui.close();
                }
                let mut weekly = self.settings.settings.update_check_weekly;
                if ui
                    .add_enabled(
                        can,
                        egui::Checkbox::new(&mut weekly, "Check for updates weekly"),
                    )
                    .on_hover_text("The same once a week, quietly unless there is a new release")
                    .on_disabled_hover_text(no_key)
                    .clicked()
                {
                    pushed.push(Action::ToggleWeeklyUpdateCheck);
                    ui.close();
                }
                ui.separator();
                act(
                    ui,
                    "About FeroShell",
                    k(Command::About),
                    true,
                    Action::ShowModal(Modal::About),
                );
            });
            if let Some(t) = self.tabs.get(self.active) {
                let (text, color) = match t.session.status() {
                    Status::Connected(algs) => {
                        if t.local() {
                            (algs, None)
                        } else {
                            (format!("{} · {algs}", t.profile.destination()), None)
                        }
                    }
                    Status::Connecting | Status::Authenticating => {
                        let doing = if matches!(t.session.status(), Status::Connecting) {
                            "connecting…"
                        } else {
                            "authenticating…"
                        };
                        let text = match t.session.hop() {
                            Some(h) => format!(
                                "jump host {} of {} ({}): {doing}",
                                h.index, h.count, h.name
                            ),
                            None => doing.into(),
                        };
                        (text, None)
                    }
                    Status::Closed(m) => (m, None),
                    Status::Lost(m) => (m, Some(LOST)),
                    Status::Failed(f) if t.retry.is_some() => (f.summary(), Some(LOST)),
                    Status::Failed(f) => (f.summary(), Some(Color32::from_rgb(0xe0, 0x60, 0x50))),
                };
                let text = match &t.retry {
                    Some(r) => format!("{text} · {}", retry_text(r)),
                    None => text,
                };
                let log = t.session.log_path();
                let rec = t.session.file_path(LogSlot::Recording);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut rt = RichText::new(text).small();
                    rt = match color {
                        Some(c) => rt.color(c),
                        None => rt.weak(),
                    };
                    ui.label(rt);
                    if let Some(path) = rec {
                        let r = ui
                            .add(
                                egui::Label::new(
                                    RichText::new("● REC")
                                        .small()
                                        .color(crate::ui_colours::on(ui, REC)),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_text(format!(
                                "Recording to {}\nClick to stop",
                                path.display()
                            ));
                        if r.clicked() {
                            rec_click = true;
                        }
                    }
                    if let Some(path) = log {
                        let r = ui
                            .add(
                                egui::Label::new(
                                    RichText::new("● LOG")
                                        .small()
                                        .color(crate::ui_colours::on(ui, REC)),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_text(format!("Logging to {}\nClick to stop", path.display()));
                        if r.clicked() {
                            log_click = true;
                        }
                    }
                });
            }
        });
        if let Some(s) = chosen_scope {
            self.actions.push(Action::Broadcast(s));
        }
        self.actions.append(&mut pushed);
        let st = &mut self.settings.settings;
        st.copy_on_select = ticks.copy_on_select;
        st.auto_responses = ticks.auto_responses;
        st.font_ligatures = ticks.font_ligatures;
        st.command_suggestions = ticks.suggest;
        st.right_click_paste = ticks.right_click_paste;
        st.full_screen_key = ticks.full_screen_key;
        st.auto_reconnect = ticks.auto_reconnect;
        st.tools_rail = ticks.tools_rail;
        st.tools_pinned = ticks.tools_pinned;
        st.tab_bar = if ticks.tab_strip {
            crate::settings::TabBar::Always
        } else {
            crate::settings::TabBar::Auto
        };
        st.desktop_notifications = ticks.notifications;
        st.status_bar = ticks.status_bar;
        st.bell_notifies = ticks.bell;
        st.offer_web_servers = ticks.web_offer;
        st.log_timestamps = ticks.timestamps;
        st.highlight = ticks.highlight;
        st.share_connections = ticks.share;
        st.zmodem = ticks.zmodem;
        st.tmux_keybindings = ticks.tmux_keys;
        self.zmodem
            .store(ticks.zmodem, std::sync::atomic::Ordering::Relaxed);
        st.reopen_last_layout = ticks.reopen_layout;
        st.window_colours = ticks.window_colours;
        if wrap_click && let Some(t) = self.active_tab() {
            self.actions.push(Action::ToggleWrap(t.id));
        }
        if log_click && let Some(t) = self.active_tab() {
            self.actions.push(Action::ToggleLog(t.id));
        }
        if rec_click && let Some(t) = self.active_tab() {
            self.actions.push(Action::ToggleRecording(t.id));
        }
        if let Some(a) = theme_action {
            self.actions.push(a);
        }
        self.theme_preview = preview;
        if theme_menu_open {
            self.reload_themes();
        }
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let palette = self.palette();
        let (text_c, dim_c) = (
            crate::ui_colours::c32(palette.text),
            crate::ui_colours::c32(palette.dim),
        );
        let active_group = self.tabs.get(self.active).map(|t| t.group);
        let mut shown = HashSet::new();
        let all_tabs = self.other_tabs(u64::MAX);
        let tab_order = self.tab_groups();
        self.tab_bar_rect = ui.max_rect();
        self.tab_rects.clear();
        // Tabs share the row: each gets an equal part (at most
        // TAB_MAX_WIDTH), long titles are cut short. The row only wraps
        // when even TAB_FIT_WIDTH each does not fit.
        let groups = self
            .tabs
            .iter()
            .map(|t| t.group)
            .collect::<HashSet<_>>()
            .len();
        let spacing = 0.0;
        #[allow(clippy::cast_precision_loss)]
        let share =
            (ui.available_width() - TAB_HEIGHT - 2.0 * spacing) / groups.max(1) as f32 - spacing;
        let tab_width = share.clamp(TAB_FIT_WIDTH, TAB_MAX_WIDTH);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(spacing, spacing);
            for t in &self.tabs {
                // One entry per tab: its focused pane stands for it.
                if !shown.insert(t.group) {
                    continue;
                }
                let layout = self.layouts.get(&t.group);
                let panes = layout.map_or(1, Layout::len);
                let members = layout.map_or_else(|| vec![t.id], Layout::ids);
                let rep_id = layout.map_or(t.id, |l| l.focused);
                let t = self.tabs.iter().find(|x| x.id == rep_id).unwrap_or(t);
                let activity = self.tabs.iter().any(|x| x.group == t.group && x.activity);
                let notice = self
                    .tabs
                    .iter()
                    .filter(|x| x.group == t.group)
                    .find_map(|x| x.notice.clone());
                // Any terminal of the tab being logged.
                let logged = self
                    .tabs
                    .iter()
                    .any(|x| x.group == t.group && x.session.log_path().is_some());
                let recorded = self.tabs.iter().any(|x| {
                    x.group == t.group && x.session.file_path(LogSlot::Recording).is_some()
                });
                let dot = match t.session.status() {
                    Status::Connected(_) => Color32::from_rgb(0x50, 0xc0, 0x70),
                    Status::Connecting | Status::Authenticating => {
                        Color32::from_rgb(0xe0, 0xb0, 0x40)
                    }
                    Status::Closed(_) => Color32::GRAY,
                    Status::Lost(_) => LOST,
                    Status::Failed(_) if t.retry.is_some() => LOST,
                    Status::Failed(_) => Color32::from_rgb(0xe0, 0x60, 0x50),
                };
                let selected = active_group == Some(t.group);
                let main_shown = selected && (!t.tmux.active || t.tmux.window.is_none());
                let entry = tab_frame(&palette, main_shown).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    // The frame's margins and outline are outside this.
                    let inner = tab_width - 26.0;
                    ui.set_min_width(inner.min(TAB_MIN_WIDTH));
                    ui.set_max_width(inner);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("●").color(dot));
                        if logged {
                            ui.label(
                                RichText::new("LOG")
                                    .small()
                                    .color(crate::ui_colours::on(ui, REC)),
                            );
                        }
                        if recorded {
                            ui.label(
                                RichText::new("REC")
                                    .small()
                                    .color(crate::ui_colours::on(ui, REC)),
                            );
                        }
                        if let Some(n) = &notice
                            && !selected
                        {
                            ui.label(RichText::new("⚑").color(crate::ui_colours::on(
                                ui,
                                Color32::from_rgb(0xe0, 0xa0, 0x40),
                            )))
                            .on_hover_text(n);
                        }
                        let mut title = RichText::new(if t.tmux.active {
                            format!("{} · tmux", t.title())
                        } else if panes > 1 {
                            format!("{} +{}", t.title(), panes - 1)
                        } else {
                            t.title()
                        });
                        if main_shown {
                            title = title.strong().color(text_c);
                        } else if activity && !selected {
                            title = title.color(crate::ui_colours::c32(crate::ui_colours::mark(
                                palette.strip,
                                palette.text,
                            )));
                        } else {
                            title = title.color(dim_c);
                        }
                        // Leave room for the close button after it.
                        let room = (ui.available_width() - 26.0).max(20.0);
                        let r = ui
                            .scope(|ui| {
                                ui.set_max_width(room);
                                ui.add(
                                    egui::Label::new(title)
                                        .truncate()
                                        .selectable(false)
                                        .sense(egui::Sense::click_and_drag()),
                                )
                            })
                            .inner;
                        if r.clicked() {
                            self.actions.push(Action::Focus(t.id));
                        }
                        if r.middle_clicked() {
                            self.actions.push(Action::CloseTab(t.id));
                        }
                        if r.drag_started() {
                            // The tab shown below the strip while it is
                            // dragged out: the one shown before, else a
                            // neighbour (FeroSSH's choice).
                            let order = &tab_order;
                            let i = order.iter().position(|g| *g == t.group);
                            let home = if active_group != Some(t.group) {
                                active_group
                            } else {
                                i.and_then(|i| {
                                    i.checked_sub(1)
                                        .and_then(|j| order.get(j))
                                        .or_else(|| order.get(i + 1))
                                        .copied()
                                })
                            };
                            self.strip_drag = Some(StripDrag {
                                group: t.group,
                                single: (panes == 1).then_some(t.id),
                                out: false,
                                home,
                            });
                            self.actions.push(Action::Focus(t.id));
                        }
                        let hover: Vec<String> = members
                            .iter()
                            .filter_map(|id| self.tabs.iter().find(|x| x.id == *id))
                            .map(|x| x.profile.destination())
                            .collect();
                        let (id, group) = (t.id, t.group);
                        r.on_hover_text(format!(
                            "{}\nDrag along the tabs to move it, or down onto a pane of another tab to join it there",
                            hover.join("\n")
                        ))
                        .context_menu(|ui| {
                            let others: Vec<_> =
                                all_tabs.iter().filter(|(g, _)| *g != group).collect();
                            ui.add_enabled_ui(!others.is_empty(), |ui| {
                                ui.menu_button("Move into tab", |ui| {
                                    for (g, title) in others {
                                        if ui.button(title).clicked() {
                                            let drop = Drop::IntoTab(*g);
                                            self.actions.push(if panes == 1 {
                                                Action::MovePane(id, drop)
                                            } else {
                                                Action::MoveTab(group, drop)
                                            });
                                            ui.close();
                                        }
                                    }
                                });
                            });
                            if panes > 1 && ui.button("Split into separate tabs").clicked() {
                                self.actions.push(Action::Unsplit(group));
                                ui.close();
                            }
                            ui.separator();
                            if ui.button("Rename…").clicked() {
                                self.actions.push(Action::Rename(id));
                                ui.close();
                            }
                            if ui.button("Hide").clicked() {
                                for p in members.clone() {
                                    self.actions.push(Action::Hide(p));
                                }
                                ui.close();
                            }
                            ui.separator();
                            if ui.button("Close tab").clicked() {
                                self.actions.push(Action::CloseTab(id));
                                ui.close();
                            }
                        });
                        if ui
                            .add(egui::Button::new(RichText::new("×").color(dim_c)).frame(false))
                            .on_hover_text("Close tab")
                            .clicked()
                        {
                            self.actions.push(Action::CloseTab(t.id));
                        }
                    });
                });
                self.tab_rects.push((t.group, entry.response.rect));
                if let Some(view) = t.session.tmux().filter(|_| panes == 1) {
                    for w in &view.windows {
                        let shown = selected && t.tmux.window == Some(w.id);
                        tab_frame(&palette, shown).show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.horizontal(|ui| {
                                let mut label = RichText::new(format!("{}: {}", w.index, w.name));
                                label = if shown {
                                    label.strong().color(text_c)
                                } else {
                                    label.color(dim_c)
                                };
                                let r = ui
                                    .add(egui::Label::new(label).sense(egui::Sense::click()))
                                    .on_hover_text(format!("tmux window in \"{}\"", view.session));
                                if r.clicked() {
                                    self.actions.push(Action::TmuxShow(t.id, Some(w.id)));
                                }
                                if ui
                                    .small_button("×")
                                    .on_hover_text("Close tmux window")
                                    .clicked()
                                {
                                    self.actions
                                        .push(Action::ShowModal(Modal::ConfirmKillWindow(
                                            t.id, w.id,
                                        )));
                                }
                            });
                        });
                    }
                    if ui
                        .small_button("+")
                        .on_hover_text("New tmux window")
                        .clicked()
                    {
                        self.actions.push(Action::Tmux(t.id, TmuxCmd::NewWindow));
                    }
                    ui.separator();
                }
            }
            if ui
                .add(
                    egui::Button::new(RichText::new("+").size(16.0).color(dim_c))
                        .min_size(Vec2::new(TAB_HEIGHT, TAB_HEIGHT - 4.0))
                        .frame(false),
                )
                .on_hover_text("Connect to…")
                .clicked()
            {
                self.actions.push(Action::QuickConnect);
            }
            if !self.hidden.is_empty()
                && ui
                    .add(
                        egui::Button::new(
                            RichText::new(format!("{} hidden", self.hidden.len())).weak(),
                        )
                        .frame(false)
                        .min_size(Vec2::new(0.0, TAB_HEIGHT - 4.0)),
                    )
                    .on_hover_text("Terminals hidden from view, still running: show them here")
                    .clicked()
            {
                self.actions.push(Action::ShowSessions);
            }
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.2);
            ui.heading(RichText::new("FeroShell").size(28.0));
            ui.weak("Secure connections. Forged in Rust.");
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let w = 3.0 * 130.0;
                ui.add_space(((ui.available_width() - w) / 2.0).max(0.0));
                if ui.button("Connect to…").clicked() {
                    self.actions.push(Action::QuickConnect);
                }
                if ui.button("New saved session…").clicked() {
                    self.actions.push(Action::NewProfile);
                }
                if ui.button("Session manager").clicked() {
                    self.side_pane.page = crate::sidepane::Page::Sessions;
                    if !self.side_pane_open {
                        self.actions.push(Action::ToggleSidePane);
                    }
                }
            });
            if !self.profiles.list.profiles.is_empty() {
                ui.add_space(16.0);
                ui.weak("Saved sessions");
                for p in self.profiles.list.profiles.iter().take(10) {
                    if ui.button(&p.name).on_hover_text(p.destination()).clicked() {
                        self.actions.push(Action::Connect(p.clone()));
                    }
                }
            }
        });
    }

    fn terminal_area(&mut self, ui: &mut egui::Ui, keyboard: bool) {
        let Some(active) = self.tabs.get(self.active) else {
            self.pane_rects.clear();
            self.welcome(ui);
            return;
        };
        let active_id = active.id;
        let group = active.group;
        let layout = self
            .layouts
            .get(&active.group)
            .cloned()
            .unwrap_or_else(|| Layout::single(active_id));
        // A pane zoomed with tmux's `z` fills the tab while it has the
        // keyboard.
        let zoom = self
            .zoomed
            .get(&group)
            .copied()
            .filter(|z| *z == active_id && layout.contains(*z));
        if zoom.is_none() {
            self.zoomed.remove(&group);
        }
        let layout = zoom.map_or(layout, Layout::single);
        let split = layout.len() > 1;
        let mut area = ui.available_rect_before_wrap();
        let targets = self.broadcast_targets();
        if self.broadcast != Scope::Off {
            area.min.y += self.broadcast_banner(ui, area, targets.len());
        }
        let gap = if split { DIVIDER_GAP } else { 0.0 };
        self.pane_drag_start(ui.ctx());
        if split {
            self.drag_dividers(ui, group, area, gap);
        } else {
            crate::view::set_pointer_claimed(ui.ctx(), self.pane_drag_busy());
        }
        // As dragged this frame.
        let layout = match zoom {
            Some(_) => layout,
            None => self.layouts.get(&group).cloned().unwrap_or(layout),
        };
        let mut clicked = None;
        self.pane_rects = layout.rects(area, gap);
        // What the panes' context menus offer to move them into.
        self.pane_menu_targets = self.other_tabs(group);
        let mut outlines = Vec::new();
        for (id, rect) in layout.rects(area, gap) {
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            let focused = id == active_id;
            let receives = !focused
                && !self.tabs[i].no_broadcast
                && self.broadcast != Scope::Off
                && self.tabs[i].connected();
            // No title strips (as in FeroSSH): the focused pane of a split
            // and the broadcast receivers get an outline instead, and the
            // pane's commands are in its context menu.
            if split {
                self.tabs[i].view.menu = self.pane_menu(i, focused, receives);
                if focused {
                    outlines.push((rect, ui.visuals().selection.stroke.color));
                } else if receives {
                    outlines.push((rect, BROADCAST));
                }
            } else {
                let mut menu = vec![
                    MenuItem::Button("Rename session…".into(), PANE_RENAME),
                    MenuItem::Button("Hide".into(), PANE_HIDE),
                    MenuItem::Check("Word wrap".into(), !self.tabs[i].no_wrap, PANE_WRAP),
                ];
                let window = self.window_menu();
                if !window.is_empty() {
                    menu.push(MenuItem::Separator);
                    menu.extend(window);
                }
                self.tabs[i].view.menu = menu;
            }
            let fan: &[Box<dyn TermIo>] = if focused { &targets } else { &[] };
            // In a split every pane keeps a margin for the outline, so the
            // line never covers text and the panes don't shift on focus.
            let body = if split { rect.shrink(PANE_INSET) } else { rect };
            if split {
                // The margin in the terminal's own background.
                let bg = self.theme_of(i).background;
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_rgb(bg.0, bg.1, bg.2));
            }
            if self.pane_view(ui, i, body, keyboard && focused, split, fan) {
                clicked = Some(id);
            }
        }
        // A peek at a tool ends with a click in a terminal.
        if clicked.is_some() && !self.settings.settings.tools_pinned {
            self.side_pane_open = false;
        }
        if let Some(id) = clicked {
            self.actions.push(Action::Focus(id));
        }
        if split {
            self.draw_dividers(ui, group, area, gap);
        }
        // A thin line around the focused (or receiving) pane: on a shared
        // edge it is drawn over the divider itself, so there is never a
        // second line next to it; at the outer edges it is the pane's
        // first pixel, clear of the text by the pane's margin.
        for (rect, color) in outlines {
            ui.painter().rect_stroke(
                rect.expand(gap).intersect(area),
                0.0,
                egui::Stroke::new(1.0, color),
                egui::StrokeKind::Inside,
            );
        }
    }

    /// The banner shown while input is broadcast; returns its height.
    fn broadcast_banner(&mut self, ui: &mut egui::Ui, area: Rect, others: usize) -> f32 {
        let h = 26.0;
        let rect = Rect::from_min_size(area.min, Vec2::new(area.width(), h));
        ui.painter()
            .rect_filled(rect, 0.0, BROADCAST.gamma_multiply(0.35));
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink2(Vec2::new(8.0, 2.0)))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        let what = match self.broadcast {
            Scope::All => "all tabs",
            _ => "this tab",
        };
        child.label(
            RichText::new(format!(
                "Broadcasting input to {others} other terminal{} ({what})",
                if others == 1 { "" } else { "s" }
            ))
            .strong()
            .color(Color32::WHITE),
        );
        if child.small_button("Stop").clicked() {
            self.actions.push(Action::Broadcast(Scope::Off));
        }
        h
    }

    /// The context menu entries of a pane in a split tab (what its title
    /// strip used to offer). Codes are read back by [`Self::pane_menu_pick`].
    fn pane_menu(&self, i: usize, focused: bool, receives: bool) -> Vec<MenuItem> {
        let t = &self.tabs[i];
        let mut items = vec![
            MenuItem::Button("Move pane to its own tab".into(), PANE_NEW_TAB),
            MenuItem::Sub(
                "Move to tab".into(),
                self.pane_menu_targets
                    .iter()
                    .enumerate()
                    .map(|(n, (_, title))| {
                        (title.clone(), PANE_INTO_TAB + u32::try_from(n).unwrap_or(0))
                    })
                    .collect(),
            ),
            MenuItem::Separator,
            MenuItem::Button("Larger text".into(), PANE_LARGER),
            MenuItem::Button("Smaller text".into(), PANE_SMALLER),
            MenuItem::Check("Word wrap".into(), !t.no_wrap, PANE_WRAP),
        ];
        if let Some(size) = t.font_size {
            items.push(MenuItem::Button(
                format!("Reset text size (now {size:.0} pt)"),
                PANE_DEFAULT_FONT,
            ));
        }
        if self.broadcast != Scope::Off && !focused {
            items.push(MenuItem::Check(
                "Receive broadcast input".into(),
                receives || !t.no_broadcast,
                PANE_RECEIVE,
            ));
        }
        items.push(MenuItem::Separator);
        items.push(MenuItem::Button("Rename session…".into(), PANE_RENAME));
        items.push(MenuItem::Button("Hide pane".into(), PANE_HIDE));
        items.push(MenuItem::Button("Close pane".into(), PANE_CLOSE));
        let window = self.window_menu();
        if !window.is_empty() {
            items.push(MenuItem::Separator);
            items.extend(window);
        }
        items
    }

    /// The way back from a hidden menu bar or full screen, in every
    /// terminal's context menu.
    fn window_menu(&self) -> Vec<MenuItem> {
        let mut items = Vec::new();
        if !self.settings.settings.show_menu_bar {
            items.push(MenuItem::Button("Show menu bar".into(), VIEW_MENU_BAR));
        }
        if self.fullscreen {
            items.push(MenuItem::Button(
                "Leave full screen".into(),
                VIEW_FULL_SCREEN,
            ));
        }
        items
    }

    /// Act on an entry of [`Self::pane_menu`]. (Takes the fields, not
    /// `self`: it runs while a tab is borrowed.)
    fn pane_menu_pick(actions: &mut Vec<Action>, targets: &[(u64, String)], id: u64, code: u32) {
        match code {
            PANE_NEW_TAB => actions.push(Action::MovePane(id, Drop::NewTab)),
            PANE_LARGER | PANE_SMALLER | PANE_DEFAULT_FONT => {
                // Zoom acts on the focused pane: this one.
                actions.push(Action::Focus(id));
                actions.push(match code {
                    PANE_LARGER => Action::Zoom(1.0),
                    PANE_SMALLER => Action::Zoom(-1.0),
                    _ => Action::ZoomReset,
                });
            }
            PANE_RECEIVE => actions.push(Action::ToggleReceive(id)),
            PANE_CLOSE => actions.push(Action::ClosePane(id)),
            PANE_RENAME => actions.push(Action::Rename(id)),
            PANE_HIDE => actions.push(Action::Hide(id)),
            PANE_WRAP => actions.push(Action::ToggleWrap(id)),
            VIEW_MENU_BAR => actions.push(Action::ToggleMenuBar),
            VIEW_FULL_SCREEN => actions.push(Action::ToggleFullScreen),
            n if n >= PANE_INTO_TAB => {
                let k = (n - PANE_INTO_TAB) as usize;
                if let Some((g, _)) = targets.get(k) {
                    actions.push(Action::MovePane(id, Drop::IntoTab(*g)));
                }
            }
            _ => {}
        }
    }

    /// Divider dragging, handled from the raw pointer before the panes
    /// are drawn: the grab zone reaches a few points into the panes on
    /// both sides, and a press there must not start a text selection.
    fn drag_dividers(&mut self, ui: &egui::Ui, group: u64, area: Rect, gap: f32) {
        let Some(layout) = self.layouts.get(&group) else {
            return;
        };
        let zones: Vec<(Divider, Rect)> = layout
            .dividers(area, gap)
            .into_iter()
            .map(|d| (d, grab_zone(&d)))
            .collect();
        let (hover, pressed, origin, down, latest) = ui.ctx().input(|i| {
            (
                i.pointer.hover_pos(),
                i.pointer.primary_pressed(),
                i.pointer.press_origin(),
                i.pointer.primary_down(),
                i.pointer.latest_pos(),
            )
        });
        let over = |p: Option<egui::Pos2>| {
            p.and_then(|p| zones.iter().find(|(_, z)| z.contains(p)).map(|(d, _)| *d))
        };
        if pressed
            && self.dragging.is_none()
            && let Some(d) = over(origin)
        {
            self.dragging = Some((group, d));
        }
        if !down && !pressed {
            self.dragging = None;
        }
        let dragging = self.dragging.filter(|(g, _)| *g == group).map(|(_, d)| d);
        if let (Some(d), Some(pos)) = (dragging, latest)
            && let Some(l) = self.layouts.get_mut(&group)
        {
            l.drag(&d, pos);
        }
        if let Some(d) = dragging.or_else(|| over(hover)) {
            ui.ctx().set_cursor_icon(match d.dir {
                Dir::Right => egui::CursorIcon::ResizeHorizontal,
                Dir::Down => egui::CursorIcon::ResizeVertical,
            });
        }
        // The terminals leave the pointer alone while a divider has it.
        crate::view::set_pointer_claimed(ui.ctx(), dragging.is_some() || self.pane_drag_busy());
    }

    /// Draw the dividers of a split tab (highlighted under the pointer
    /// or while dragged).
    fn draw_dividers(&self, ui: &egui::Ui, group: u64, area: Rect, gap: f32) {
        let Some(layout) = self.layouts.get(&group) else {
            return;
        };
        let hover = ui.ctx().input(|i| i.pointer.hover_pos());
        let dragged = self
            .dragging
            .filter(|(g, _)| *g == group)
            .map(|(_, d)| d.split);
        for d in layout.dividers(area, gap) {
            let hot = dragged == Some(d.split)
                || (dragged.is_none() && hover.is_some_and(|p| grab_zone(&d).contains(p)));
            let color = if hot {
                ui.visuals().selection.stroke.color
            } else {
                ui.visuals().widgets.noninteractive.bg_stroke.color
            };
            ui.painter().rect_filled(d.rect, 0.0, color);
        }
    }

    /// Draw one terminal (and its overlays) into `area`. Returns whether
    /// it was clicked.
    fn pane_view(
        &mut self,
        ui: &mut egui::Ui,
        index: usize,
        area: Rect,
        keyboard: bool,
        split: bool,
        broadcast_to: &[Box<dyn TermIo>],
    ) -> bool {
        let font = self.font_of(index);
        let theme = self.theme_of(index);
        let habits = crate::view::Habits {
            copy_on_select: self.settings.settings.copy_on_select,
            right_click_paste: self.settings.settings.right_click_paste,
            paste_files: self.settings.settings.paste_uploads,
            ligatures: self.settings.settings.font_ligatures,
            shift_enter: self.settings.settings.shift_enter,
            kitty_keyboard: self.settings.settings.kitty_keyboard,
        };
        let histories = self
            .settings
            .settings
            .command_suggestions
            .then(|| self.histories.clone());
        let close_label = if split { "Close pane" } else { "Close tab" };
        let Some(tab) = self.tabs.get_mut(index) else {
            return false;
        };
        tab.view.suggest = histories.map(|h| (h, history_key(&tab.profile)));
        if keyboard {
            tab.activity = false;
            tab.notice = None;
        }
        tab.tmux.theme.clone_from(&theme);
        tab.view.theme = theme;
        // Word wrap as set for this pane (its tmux panes too).
        // The kitty keyboard protocol as set now (Coding agents menu).
        {
            let mut t = tab.session.terminal();
            t.set_wrap(!tab.no_wrap);
            t.set_kitty_keyboard(habits.kitty_keyboard);
        }
        tab.tmux.no_wrap = tab.no_wrap;
        let status = tab.session.status();
        let tmux = tab.session.tmux();
        // The find bar over this terminal, and its matches on screen. A
        // bar about to take the keyboard keeps the terminal from taking it
        // back this frame.
        let keyboard = keyboard && !tab.find.as_ref().is_some_and(|b| b.focus || b.had_focus);
        let mut close_find = false;
        if let Some(bar) = &mut tab.find {
            let mut term = tab.session.terminal();
            let regex = &mut self.settings.settings.find_regex;
            if bar.show(ui.ctx(), tab.id, area, &mut term, regex).is_some() {
                close_find = true;
            }
            bar.finder.follow_output(&term);
            tab.view.marks = bar.finder.visible(&term);
            tab.view.current_mark = bar.finder.current;
        }
        if close_find || (tab.find.is_none() && !tab.view.marks.is_empty()) {
            // The terminal gets the keyboard back at once (egui would keep
            // the field focused for another frame and drop the next key).
            let field = egui::Id::unique(("find-text", tab.id));
            ui.ctx().memory_mut(|m| m.surrender_focus(field));
            tab.find = None;
            tab.view.marks.clear();
            tab.view.current_mark = None;
            ui.ctx().request_repaint();
        }
        // A tmux window shown as a pane that tmux has split (another client
        // did): its panes in tmux's layout, sized as one window.
        let split_window = tab.session.tmux_split_window();
        if split_window.is_none() && tab.tmux.size.is_some() {
            // Split no more: the pane sizes its window again.
            tab.tmux.size = None;
            tab.session.forget_size();
        }
        let desktop = tab.desktop.as_mut().filter(|d| d.running());
        let out = if let Some(d) = desktop {
            d.show(ui, area, keyboard)
        } else {
            match (&tmux, split_window) {
                (_, Some(w)) => tab.tmux.show_window(
                    ui,
                    area,
                    &tab.session,
                    &w,
                    &font,
                    keyboard && !status.is_finished(),
                    habits,
                    broadcast_to,
                    true,
                ),
                (Some(view), None) => {
                    let window = tab
                        .tmux
                        .window
                        .and_then(|id| view.windows.iter().find(|w| w.id == id));
                    match window {
                        Some(w) => tab.tmux.show_window(
                            ui,
                            area,
                            &tab.session,
                            w,
                            &font,
                            keyboard,
                            habits,
                            broadcast_to,
                            false,
                        ),
                        None => {
                            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(area));
                            match crate::tmux_ui::panel(&mut child, view) {
                                Some(PanelAction::Show(w)) => {
                                    self.actions.push(Action::TmuxShow(tab.id, Some(w)));
                                }
                                Some(PanelAction::NewWindow) => {
                                    self.actions.push(Action::Tmux(tab.id, TmuxCmd::NewWindow));
                                }
                                Some(PanelAction::Detach) => {
                                    self.actions.push(Action::Tmux(tab.id, TmuxCmd::Detach));
                                }
                                None => {}
                            }
                            crate::view::ViewOutput::default()
                        }
                    }
                }
                (None, None) => {
                    let typed = std::cell::RefCell::new(Vec::new());
                    let recorded = crate::keyrec::Typing {
                        inner: &tab.session,
                        typed: &typed,
                    };
                    let recording = self.key_recording.as_ref().is_some_and(|r| r.tab == tab.id);
                    let out = tab.view.show(
                        ui,
                        area,
                        &Fanout {
                            primary: if recording {
                                &recorded as &dyn TermIo
                            } else {
                                &tab.session
                            },
                            others: broadcast_to,
                            shift_enter: habits.shift_enter,
                        },
                        &font,
                        keyboard && !status.is_finished(),
                        habits,
                    );
                    if let Some(r) = self.key_recording.as_mut().filter(|_| recording) {
                        let now = Instant::now();
                        for b in typed.into_inner() {
                            r.input(&b, now);
                        }
                    }
                    out
                }
            }
        };
        let clicked = out.clicked;
        if let Some(code) = out.menu {
            let id = tab.id;
            Self::pane_menu_pick(&mut self.actions, &self.pane_menu_targets, id, code);
        }
        if let Some(link) = out.open_link {
            self.actions.push(Action::OpenLink(link));
        }
        if !out.paste_files.is_empty() {
            let items = out
                .paste_files
                .into_iter()
                .map(crate::paste_upload::Item::File)
                .collect();
            self.actions.push(Action::PasteUpload(tab.id, items));
        }
        if let Some(image) = out.paste_image {
            let [w, h] = image.size;
            let rgba: Vec<u8> = image
                .pixels
                .iter()
                .flat_map(|c| c.to_srgba_unmultiplied())
                .collect();
            match u32::try_from(w)
                .ok()
                .zip(u32::try_from(h).ok())
                .ok_or_else(|| "The clipboard image is too large to paste.".to_owned())
                .and_then(|(w, h)| crate::paste_upload::encode_png(w, h, &rgba))
            {
                Ok(png) => self.actions.push(Action::PasteUpload(
                    tab.id,
                    vec![crate::paste_upload::Item::Bytes(
                        crate::paste_upload::image_name_now(),
                        png,
                    )],
                )),
                Err(e) => self.toasts.push(Toast {
                    text: e,
                    until: Instant::now() + Duration::from_secs(6),
                }),
            }
        }
        if out.zoom != 0.0 {
            self.actions.push(Action::ZoomTerminal(tab.id, out.zoom));
        }
        if let Some(text) = out.copy {
            ui.ctx().copy_text(text);
        }
        if let Some(r) = &tab.retry {
            // Reconnecting by itself: a bar instead of the failure panel.
            let last = match &status {
                Status::Lost(m) => Some(m.clone()),
                Status::Failed(f) => Some(f.summary()),
                _ => None,
            };
            if let Some(last) = last {
                let id = tab.id;
                let text = retry_text(r);
                egui::Area::new(egui::Id::unique(("retry", id)))
                    .order(egui::Order::Foreground)
                    .pivot(egui::Align2::CENTER_BOTTOM)
                    .fixed_pos(area.center_bottom() - Vec2::new(0.0, 16.0))
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new(last).color(crate::ui_colours::on(ui, LOST)),
                                );
                                ui.label(format!("· {text}"));
                                if ui.button("Reconnect now").clicked() {
                                    self.actions.push(Action::RetryNow(id));
                                }
                                if ui.button("Stop").clicked() {
                                    self.actions.push(Action::StopRetry(id));
                                }
                                if ui.button(close_label).clicked() {
                                    self.actions.push(Action::ForceCloseTab(id));
                                }
                            });
                        });
                    });
                return clicked;
            }
        }
        match status {
            Status::Lost(msg) => {
                let id = tab.id;
                egui::Area::new(egui::Id::unique(("lost", id)))
                    .order(egui::Order::Foreground)
                    .pivot(egui::Align2::CENTER_BOTTOM)
                    .fixed_pos(area.center_bottom() - Vec2::new(0.0, 16.0))
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(msg).color(crate::ui_colours::on(ui, LOST)));
                                if ui.button("Reconnect").clicked() {
                                    self.actions.push(Action::Reconnect(id));
                                }
                                if ui.button(close_label).clicked() {
                                    self.actions.push(Action::ForceCloseTab(id));
                                }
                            });
                        });
                    });
            }
            Status::Failed(f) => {
                let choice = egui::Area::new(egui::Id::unique(("failed", tab.id)))
                    .order(egui::Order::Foreground)
                    .pivot(egui::Align2::CENTER_CENTER)
                    .fixed_pos(area.center())
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| dialogs::failure_panel(ui, &f))
                    })
                    .inner
                    .inner;
                match choice {
                    Some(FailedChoice::Reconnect) => self.actions.push(Action::Reconnect(tab.id)),
                    Some(FailedChoice::Close) => self.actions.push(Action::ForceCloseTab(tab.id)),
                    Some(FailedChoice::ReplaceKey) => {
                        self.actions.push(Action::ReplaceHostKey(tab.id));
                    }
                    None => {}
                }
            }
            Status::Closed(msg) => {
                let id = tab.id;
                egui::Area::new(egui::Id::unique(("closed", id)))
                    .order(egui::Order::Foreground)
                    .pivot(egui::Align2::CENTER_BOTTOM)
                    .fixed_pos(area.center_bottom() - Vec2::new(0.0, 16.0))
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(format!("Disconnected: {msg}"));
                                if ui.button("Reconnect").clicked() {
                                    self.actions.push(Action::Reconnect(id));
                                }
                                if ui.button(close_label).clicked() {
                                    self.actions.push(Action::ForceCloseTab(id));
                                }
                            });
                        });
                    });
            }
            Status::Connecting | Status::Authenticating if tab.session.prompt().is_none() => {
                let hop = tab.session.hop();
                let text = match (&hop, matches!(status, Status::Connecting)) {
                    (None, true) => format!("Connecting to {}…", tab.profile.destination()),
                    (None, false) => "Authenticating…".into(),
                    (Some(h), true) => format!(
                        "Connecting to jump host {} ({} of {})…",
                        h.destination, h.index, h.count
                    ),
                    (Some(h), false) => format!("Authenticating with jump host {}…", h.name),
                };
                egui::Area::new(egui::Id::unique(("connecting", tab.id)))
                    .order(egui::Order::Foreground)
                    .pivot(egui::Align2::CENTER_CENTER)
                    .fixed_pos(area.center())
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(text);
                            });
                        });
                    });
            }
            _ => {}
        }
        clicked
    }

    /// Collect per-tab events: notices, clipboard writes, bells, and the
    /// open prompt of the active tab.
    /// Start, advance or end the automatic reconnects.
    fn retries(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let auto = self.settings.settings.auto_reconnect;
        let mut fire = Vec::new();
        let mut toasts = Vec::new();
        for tab in &mut self.tabs {
            let status = tab.session.status();
            if tab.retry.is_none()
                && auto
                && tab.profile.auto_reconnect
                && matches!(status, Status::Lost(_))
            {
                tab.retry = Some(Retry::new(now));
            }
            let Some(r) = &mut tab.retry else { continue };
            let seen = match &status {
                Status::Connected(_) => Seen::Connected,
                Status::Connecting | Status::Authenticating => Seen::Busy,
                Status::Lost(_) | Status::Failed(Failure::Unreachable(_)) => Seen::Down,
                Status::Failed(_) | Status::Closed(_) => Seen::Stop,
            };
            match r.step(seen, tab.generation, now) {
                Step::Wait => {
                    let left = r.wait_left(now);
                    // Repaint for the countdown and the next attempt.
                    ctx.request_repaint_after(
                        left.clamp(Duration::from_millis(100), Duration::from_secs(1)),
                    );
                }
                Step::Fire => fire.push(tab.id),
                Step::Done => {
                    let n = r.attempts();
                    tab.retry = None;
                    toasts.push(format!(
                        "{}: reconnected{}",
                        tab.profile.name,
                        if n > 1 {
                            format!(" after {n} attempts")
                        } else {
                            String::new()
                        }
                    ));
                }
                Step::GiveUp => {
                    tab.retry = None;
                }
            }
        }
        for id in fire {
            self.actions.push(Action::Reconnect(id));
        }
        for t in toasts {
            self.toast(t);
        }
    }

    fn tab_events(&mut self, ctx: &egui::Context) {
        // The active terminal is its tab's focused pane.
        if let Some(t) = self.tabs.get(self.active)
            && let Some(l) = self.layouts.get_mut(&t.group)
        {
            l.focused = t.id;
        }
        self.sync_tmux_panes(ctx);
        self.retries(ctx);
        self.tick_scripts(ctx);
        self.connlog_track(None);
        let keychain_name = self.keychain_name();
        let mut toasts = Vec::new();
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let (desktop, bell_desktop) = (
            self.settings.settings.desktop_notifications,
            self.settings.settings.bell_notifies,
        );
        let mut attention = false;
        // The tab's group (all its panes) is in view when it is active.
        let shown_group = self.tabs.get(self.active).map(|t| t.group);
        let now = Instant::now();
        // Typing answers what a pane printed: its stretch of work is over.
        let typing = ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Text(_)
                        | egui::Event::Paste(_)
                        | egui::Event::Key { pressed: true, .. }
                )
            })
        });
        let mut working = false;
        // Session › Coding agents options at work on agent tabs.
        let st = &self.settings.settings;
        let (agent_log, agent_web, agent_answer, offer_web) = (
            st.agent_log,
            st.agent_web_servers,
            st.agent_answer_from_notification && desktop,
            st.offer_web_servers,
        );
        let mut to_log = Vec::new();
        let mut to_forward = Vec::new();
        let mut to_ask = Vec::new();
        let mut web_rescan = false;
        for (i, tab) in self.tabs.iter_mut().enumerate() {
            let in_view = focused && Some(tab.group) == shown_group;
            if in_view {
                tab.attn.wants_you = None;
            }
            let agent = tab.session.tmux_agent();
            // Web servers it printed: an agent's are forwarded at once
            // (Forward web servers they start), any other terminal's are
            // offered in a popup (Offer to forward web servers).
            let agent_scan = agent.is_some() && agent_web;
            let offer_scan = offer_web
                && tab.profile.kind == fero_core::config::Kind::Terminal
                && matches!(tab.session.status(), Status::Connected(_));
            if agent_scan || offer_scan {
                let last = tab.session.last_output();
                let new = last.is_some() && last != tab.attn.web_seen;
                let due = tab
                    .attn
                    .web_scanned
                    .is_none_or(|t| now.duration_since(t) >= WEB_SCAN_EVERY);
                web_rescan |= new && !due;
                if new && due {
                    tab.attn.web_seen = last;
                    tab.attn.web_scanned = Some(now);
                    let lines = tab.session.terminal().screen_lines();
                    let urls = crate::coding_agents::local_urls(&lines.join("\n"));
                    let mut forwards = None;
                    for u in urls {
                        if tab.attn.web.len() >= crate::coding_agents::MAX_WEB_SERVERS
                            || tab.attn.web.iter().any(|w| w.url.port == u.port)
                        {
                            continue;
                        }
                        // One forwarded already (by hand, or for another
                        // pane of this connection) is not offered again.
                        let forwards = forwards.get_or_insert_with(|| tab.session.forwards());
                        let known = forwards.iter().any(|f| {
                            matches!(&f.forward, fero_core::forward::Forward::Local { host, port, .. }
                                if *port == u.port && (host == &u.host || host == "localhost" || host == "127.0.0.1"))
                        });
                        let state = if known {
                            crate::attention::WebState::Done
                        } else if agent_scan {
                            to_forward.push((tab.id, u.clone()));
                            crate::attention::WebState::Forwarding {
                                bind_port: 0,
                                since: now,
                                open_now: false,
                            }
                        } else {
                            crate::attention::WebState::Ask
                        };
                        tab.attn
                            .web
                            .push(crate::attention::WebServer { url: u, state });
                    }
                }
            }
            if let Some(name) = &agent {
                if agent_log && !tab.attn.logged {
                    tab.attn.logged = true;
                    to_log.push(tab.id);
                }
                // A question it shows when it went out of view, read once
                // per change of its output.
                let last = tab.session.last_output();
                if agent_answer && !in_view && last != tab.attn.question_seen {
                    tab.attn.question_seen = last;
                    let lines = tab.session.terminal().screen_lines();
                    let q = crate::coding_agents::question(&lines);
                    if q.is_some() && q != tab.attn.question {
                        tab.attn.question.clone_from(&q);
                        if let Some(q) = q {
                            to_ask.push((tab.id, name.clone(), q));
                        }
                    }
                }
            }
            if agent.is_some() || tab.attn.asked {
                if typing && in_view && i == self.active {
                    tab.attn.watch.typed();
                }
                if let Some(t) = tab.session.last_output()
                    && tab.attn.seen != Some(t)
                {
                    tab.attn.seen = Some(t);
                    tab.attn.watch.output(t);
                }
                if let Some(worked) = tab.attn.watch.tick(now)
                    && !in_view
                {
                    let what = agent.as_deref().unwrap_or("Its output");
                    let text = format!(
                        "{what} went quiet after {} of work",
                        crate::attention::spoken(worked)
                    );
                    toasts.push(format!("{}: {text}", tab.title()));
                    if Some(tab.group) != shown_group {
                        tab.activity = true;
                        tab.notice = Some(text.clone());
                    }
                    if !focused {
                        attention = true;
                    }
                    if desktop && notify_allowed(&mut tab.notified_at) {
                        let _ = feroshell_platform::notify(&tab.title(), &text);
                    }
                }
                working |= matches!(
                    tab.attn.watch.state(now),
                    crate::attention::State::Working(_)
                );
            }
            for n in tab.session.take_notes() {
                if agent.is_some() && !in_view {
                    tab.attn.wants_you.get_or_insert(now);
                }
                let text = match &n.title {
                    Some(t) if !n.body.is_empty() => format!("{t}: {}", n.body),
                    Some(t) => t.clone(),
                    None => n.body.clone(),
                };
                toasts.push(format!("{}: {text}", tab.profile.name));
                if in_view {
                    continue;
                }
                if Some(tab.group) != shown_group {
                    tab.activity = true;
                    tab.notice = Some(text);
                }
                if !focused {
                    attention = true;
                }
                if desktop && notify_allowed(&mut tab.notified_at) {
                    let title = n.title.as_deref().map_or_else(
                        || tab.profile.name.clone(),
                        |t| format!("{t} · {}", tab.profile.name),
                    );
                    let _ = feroshell_platform::notify(&title, &n.body);
                }
            }
            tab.tmux.sync(tab.session.tmux().as_ref());
            for n in tab.session.take_notices() {
                toasts.push(format!("{}: {n}", tab.profile.name));
            }
            if let Some(text) = tab.session.take_clipboard() {
                ctx.copy_text(text);
                toasts.push(format!("{} wrote to the clipboard", tab.profile.name));
            }
            if tab.session.take_bell() {
                if agent.is_some() && !in_view {
                    tab.attn.wants_you.get_or_insert(now);
                }
                if i != self.active {
                    tab.activity = true;
                }
                if !in_view && !focused {
                    attention = true;
                }
                if bell_desktop && !in_view && notify_allowed(&mut tab.notified_at) {
                    let _ = feroshell_platform::notify(&tab.profile.name, "Bell");
                }
            }
        }
        let had_modal = self.modal.is_some();
        self.agent_options(to_log, to_forward, to_ask);
        // A popup it opened shows at once; web servers still to read,
        // ask about or wait on are looked at again shortly.
        if !had_modal && self.modal.is_some() {
            ctx.request_repaint();
        }
        if web_rescan
            || self.tabs.iter().any(|t| {
                t.attn
                    .web
                    .iter()
                    .any(|w| w.state != crate::attention::WebState::Done)
            })
        {
            ctx.request_repaint_after(WEB_SCAN_EVERY);
        }
        // A stretch of work is told when it goes quiet: frames come to look.
        if working {
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
        if attention {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        for t in toasts {
            self.toast(t);
        }
        // Only ZMODEM's question uses these.
        let extra = dialogs::PromptContext {
            download_dir: self.settings.settings.download_dir(),
            local_selection: self.files.local_selection(),
        };
        // Prompts of background tabs wait until the tab is shown.
        if let Some(tab) = self.tabs.get_mut(self.active)
            && let Some((id, prompt)) = tab.session.prompt()
        {
            // Prompts for a jump host say so: its host key, password or
            // passphrase is not the target's.
            let title = match tab.session.hop() {
                Some(h) => format!(
                    "{} · jump host {} of {}: {}",
                    tab.title(),
                    h.index,
                    h.count,
                    h.destination
                ),
                None => tab.title(),
            };
            if let Some(answer) = dialogs::prompt(
                ctx,
                &title,
                id,
                &prompt,
                &mut tab.prompt,
                keychain_name,
                &extra,
            ) {
                tab.session.answer(id, answer);
            }
        }
        // Mark background tabs that are waiting for the user.
        for (i, tab) in self.tabs.iter_mut().enumerate() {
            if i != self.active && tab.session.prompt().is_some() {
                tab.activity = true;
            }
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        self.sharing_dialogs(ctx);
        self.stop_bar(ctx);
        // Not in the first frame either (see the start-up actions).
        if ctx.cumulative_frame_nr() > 0
            && let Some(ws) = self.pending_workspace.take()
        {
            self.open_workspace(ctx, &ws);
        }
        self.theme_dialogs(ctx);
        self.replace_key_dialog(ctx);
        if let Some(name) = &mut self.save_theme {
            let exists = !name.trim().is_empty() && self.themes.custom_named(name.trim()).is_some();
            let problem = (!name.trim().is_empty())
                .then(|| crate::theme::check_name(name).err())
                .flatten();
            let mut done = None;
            let modal = egui::Modal::new(egui::Id::unique("save-theme")).show(ctx, |ui| {
                ui.set_width(380.0);
                ui.heading("Save this look as a theme");
                ui.weak(
                    "The focused pane's colours, font and text size, and the window \
                     colours when they are a grey or a tinted look. Settings › Custom \
                     themes lists it.",
                );
                let r = ui.add(
                    egui::TextEdit::singleline(name)
                        .hint_text("Name")
                        .desired_width(f32::INFINITY),
                );
                if !r.has_focus() && name.is_empty() {
                    r.request_focus();
                }
                if let Some(p) = &problem {
                    ui.colored_label(crate::ui_colours::on(ui, LOST), format!("Not usable: {p}."));
                } else if exists {
                    ui.colored_label(
                        crate::ui_colours::on(ui, LOST),
                        "A theme with this name is there: saving replaces it.",
                    );
                }
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok = !name.trim().is_empty() && problem.is_none();
                    let label = if exists { "Replace" } else { "Save" };
                    if ui.add_enabled(ok, egui::Button::new(label)).clicked() || (ok && enter) {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            if modal.should_close() && done.is_none() {
                done = Some(false);
            }
            match done {
                Some(true) => {
                    let name = name.trim().to_owned();
                    self.save_theme = None;
                    match self.save_theme_file(&name) {
                        Ok(n) => self.toast(format!(
                            "Saved the theme {n}. Settings › Custom themes gives it to any pane."
                        )),
                        Err(e) => self.toast(format!("The theme was not saved: {e}")),
                    }
                }
                Some(false) => self.save_theme = None,
                None => {}
            }
        }
        if let Some((name, exists)) = &mut self.save_workspace {
            let dir = self.paths.config_dir.join("workspaces");
            let mut done = None;
            let modal = egui::Modal::new(egui::Id::unique("save-workspace")).show(ctx, |ui| {
                ui.set_width(380.0);
                ui.heading("Save layout as workspace");
                ui.weak(
                    "The tabs and split panes, with each pane's connection, folder, name, \
                     theme and text size. No passwords.",
                );
                let r = ui.add(
                    egui::TextEdit::singleline(name)
                        .hint_text("Name")
                        .desired_width(f32::INFINITY),
                );
                if !r.has_focus() && name.is_empty() {
                    r.request_focus();
                }
                *exists = crate::workspace::listed(&dir, name.trim()).is_some();
                if *exists {
                    ui.colored_label(
                        crate::ui_colours::on(ui, LOST),
                        "A workspace with this name is there: saving replaces it.",
                    );
                }
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok = !name.trim().is_empty();
                    let label = if *exists { "Replace" } else { "Save" };
                    if ui.add_enabled(ok, egui::Button::new(label)).clicked() || (ok && enter) {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            if modal.should_close() && done.is_none() {
                done = Some(false);
            }
            match done {
                Some(true) => {
                    let name = name.trim().to_owned();
                    self.save_workspace = None;
                    let result = self
                        .capture_workspace()
                        .ok_or_else(|| "nothing to save".to_owned())
                        .and_then(|ws| {
                            if !crate::workspace::fits(&ws) {
                                return Err(format!(
                                    "a workspace holds at most {} tabs and {} panes",
                                    crate::workspace::MAX_TABS,
                                    crate::workspace::MAX_PANES
                                ));
                            }
                            let counts = (ws.tabs.len(), ws.pane_count());
                            let path = crate::workspace::existing(&dir, &name)
                                .ok_or_else(|| format!("{name} cannot be a file name"))?;
                            crate::workspace::write(&path, &ws)
                                .map_err(|e| e.to_string())
                                .map(|()| counts)
                        });
                    match result {
                        Ok((tabs, panes)) => self.toast(format!(
                            "Saved the workspace {name}: {tabs} tab{} with {panes} pane{}. \
                             Window › Workspaces opens it again.",
                            if tabs == 1 { "" } else { "s" },
                            if panes == 1 { "" } else { "s" },
                        )),
                        Err(e) => self.toast(format!("The workspace was not saved: {e}")),
                    }
                }
                Some(false) => self.save_workspace = None,
                None => {}
            }
        }
        if let Some(d) = &mut self.new_security_key
            && matches!(d.show(ctx), crate::newkey::Outcome::Close)
        {
            self.new_security_key = None;
        }
        if let Some(d) = &mut self.export_dialog
            && matches!(d.show(ctx), crate::portable::Outcome::Close)
        {
            self.export_dialog = None;
        }
        if let Some(d) = &mut self.vault_dialog {
            match d.show(ctx) {
                crate::vault_ui::Outcome::Open => {}
                crate::vault_ui::Outcome::Close => self.vault_dialog = None,
                crate::vault_ui::Outcome::Finished(done) => {
                    let r = self.vault_done(done);
                    if let Some(d) = &mut self.vault_dialog {
                        d.report(r);
                    }
                }
            }
        }
        if let Some(d) = &mut self.import_dialog {
            match d.show(ctx, &self.profiles.list, &self.paths.config_dir) {
                crate::portable::Outcome::Open => {}
                crate::portable::Outcome::Close => self.import_dialog = None,
                crate::portable::Outcome::Import(bundle, with_settings) => {
                    let r = self.import_bundle(&bundle, with_settings);
                    if let Some(d) = &mut self.import_dialog {
                        d.finished(r);
                    }
                }
            }
        }
        if let Some(d) = &mut self.new_key_file
            && matches!(d.show(ctx), crate::keyfile::Outcome::Close)
        {
            if let Some(p) = d.made() {
                self.made_key = Some(p);
            }
            self.new_key_file = None;
        }
        if let Some(d) = &mut self.copy_key
            && matches!(d.show(ctx), crate::keyfile::Outcome::Close)
        {
            self.copy_key = None;
        }
        if let Some(ed) = &mut self.key_editor {
            match ed.show(ctx, &mut self.keymap) {
                Some(EditorOutcome::Changed) => {
                    self.settings.settings.key_bindings = self.keymap.overrides();
                }
                Some(EditorOutcome::Close) => self.key_editor = None,
                None => {}
            }
        }
        if let Some(ed) = &mut self.editor {
            match ed.show(ctx, &self.profiles.list) {
                Some(EditorResult::Save { profile, connect }) => {
                    self.editor = None;
                    if let Err(e) = self.profiles.upsert((*profile).clone()) {
                        self.toast(e);
                    }
                    if connect {
                        self.actions.push(Action::Connect(*profile));
                    }
                }
                Some(EditorResult::ForgetPassphrase(path)) => {
                    self.actions.push(Action::ForgetPassphrase(path));
                }
                Some(EditorResult::Cancel) => self.editor = None,
                None => {}
            }
        }
        if let Some(q) = &mut self.quick {
            match q.show(ctx, &self.default_user) {
                Some(QuickResult::Connect { profile, save }) => {
                    self.quick = None;
                    if save && let Err(e) = self.profiles.upsert((*profile).clone()) {
                        self.toast(e);
                    }
                    self.actions.push(Action::Connect(*profile));
                }
                Some(QuickResult::Cancel) => self.quick = None,
                None => {}
            }
        }
        let Some(modal) = &self.modal else { return };
        let done = match modal {
            Modal::About => dialogs::info(ctx, "about", |ui| {
                ui.heading("FeroShell");
                ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
                ui.weak("Secure connections. Forged in Rust.");
                ui.add_space(6.0);
                ui.label(format!("fero-core {}", fero_core::VERSION));
                if self.paths.portable {
                    ui.label(format!(
                        "Portable: everything is kept in {}.",
                        self.paths.config_dir.display()
                    ));
                }
                ui.label("Licensed under the Apache License 2.0.");
                ui.hyperlink("https://github.com/jkobierczynski/FeroShell");
            }),
            Modal::TmuxKeys(text) => dialogs::info(ctx, "tmux-keys", |ui| {
                let mut lines = text.split('\n');
                ui.heading(lines.next().unwrap_or_default());
                egui::Grid::new("tmux-keys").striped(true).show(ui, |ui| {
                    for line in lines.by_ref() {
                        if line.is_empty() {
                            break;
                        }
                        let (k, what) = line.split_once('\t').unwrap_or((line, ""));
                        ui.monospace(k);
                        ui.label(what);
                        ui.end_row();
                    }
                });
                for line in lines.filter(|l| !l.is_empty()) {
                    ui.add_space(4.0);
                    ui.label(line);
                }
            }),
            Modal::Shortcuts => dialogs::info(ctx, "shortcuts", |ui| {
                ui.heading("Keyboard shortcuts");
                let height = (ctx.content_rect().height() - 160.0).max(200.0);
                egui::ScrollArea::vertical()
                    .max_height(height)
                    .show(ui, |ui| {
                        egui::Grid::new("keys").striped(true).show(ui, |ui| {
                            for (k, what) in dialogs::shortcut_list(&self.keymap) {
                                ui.monospace(k);
                                ui.label(what);
                                ui.end_row();
                            }
                        });
                    });
                ui.weak("Settings › Key bindings… changes them.");
            }),
            Modal::ConfirmQuit => {
                let n = self
                    .tabs
                    .iter()
                    .chain(&self.hidden)
                    .filter(|t| t.connected())
                    .count();
                match dialogs::confirm(
                    ctx,
                    "quit",
                    "Quit FeroShell?",
                    &match self.files.running() {
                        0 => format!("{n} session(s) are still connected."),
                        r => format!(
                            "{n} session(s) are still connected and {r} file transfer(s) are \
                             running. Unfinished downloads can be resumed later."
                        ),
                    },
                    "Quit",
                ) {
                    Some(true) => {
                        self.actions.push(Action::ForceQuit);
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmCloseTab(id) => {
                let id = *id;
                let connected = self
                    .group_of(id)
                    .iter()
                    .filter(|p| {
                        self.tab_index(**p)
                            .is_some_and(|i| self.tabs[i].connected())
                    })
                    .count();
                let text = if connected > 1 {
                    format!("{connected} of its sessions are still connected.")
                } else {
                    "The session is still connected.".to_owned()
                };
                match dialogs::confirm(ctx, "close-tab", "Close this tab?", &text, "Close") {
                    Some(true) => {
                        self.actions.push(Action::ForceCloseGroup(id));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmClosePane(id) => {
                let id = *id;
                let window = self
                    .any_tab(id)
                    .is_some_and(|t| t.session.tmux_link().is_some());
                let body = if window {
                    "Its tmux window is closed and the programs running in it are ended. \
                     To keep them running, detach instead (Session › tmux)."
                } else {
                    "Its session is still connected."
                };
                match dialogs::confirm(ctx, "close-pane", "Close this pane?", body, "Close") {
                    Some(true) => {
                        self.actions.push(Action::ForceCloseTab(id));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmKillPane(tab, pane) => {
                let (tab, pane) = (*tab, *pane);
                match dialogs::confirm(
                    ctx,
                    "kill-pane",
                    "Close this pane?",
                    "The tmux pane is closed and the program running in it is ended.",
                    "Close pane",
                ) {
                    Some(true) => {
                        self.actions
                            .push(Action::Tmux(tab, TmuxCmd::KillPane(pane)));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmLink(link) => {
                let link = link.clone();
                let what = match crate::links::classify(&link.url) {
                    Ok(crate::links::Target::Web(_)) => "Open this page in the browser?",
                    Ok(crate::links::Target::Ssh(_)) => "Connect to this host in a new tab?",
                    Ok(crate::links::Target::Sftp(_)) => "Open this host's files in a new tab?",
                    Err(_) => "Open this link?",
                };
                match dialogs::confirm(
                    ctx,
                    "link",
                    what,
                    &format!(
                        "The link reads \"{}\" but leads to:\n\n{}",
                        crate::dialogs::shorten(&link.text, 80),
                        crate::dialogs::shorten(&link.url, 300)
                    ),
                    "Open",
                ) {
                    Some(true) => {
                        self.actions.push(Action::FollowLink(link.url));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::UpdateAvailable(update) => {
                let url = update.url.clone();
                let released = if update.released.is_empty() {
                    String::new()
                } else {
                    format!(", released {}", update.released)
                };
                match dialogs::confirm(
                    ctx,
                    "update",
                    &format!("FeroShell {} is available", update.version),
                    &format!(
                        "You have {}. FeroShell {}{released} is on GitHub; its page has the \
                         downloads and what changed. FeroShell does not download or install \
                         anything itself.",
                        env!("CARGO_PKG_VERSION"),
                        update.version
                    ),
                    "Open its page",
                ) {
                    Some(true) => {
                        if let Err(e) = feroshell_platform::open_url(&url) {
                            self.toast(format!("Could not open the browser: {e}"));
                        }
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmClearHistory => {
                match dialogs::confirm(
                    ctx,
                    "clear-history",
                    "Clear every host's command history?",
                    "The commands kept for suggestions are forgotten for every host, \
                     in every FeroShell window.",
                    "Clear",
                ) {
                    Some(true) => {
                        self.actions.push(Action::ClearAllHistory);
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::PickWorktree(tab, command, list) => {
                let (tab, command, list) = (*tab, command.clone(), list.clone());
                self.pick_worktree(ctx, tab, &command, &list)
            }
            Modal::OpenAgentWebServer(title, port, url) => {
                let url = url.clone();
                match dialogs::confirm(
                    ctx,
                    "agent-web-server",
                    "Open the agent's web server?",
                    &format!(
                        "{title} started a web server on port {port} of its server. It is \
                         forwarded through the connection to {url} (Tools › Port forwards \
                         lists it)."
                    ),
                    "Open in the browser",
                ) {
                    Some(true) => {
                        self.actions.push(Action::FollowLink(url));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::OfferWebServer(id, who, u) => {
                let (id, u) = (*id, u.clone());
                match dialogs::confirm(
                    ctx,
                    "offer-web-server",
                    "Forward the web server?",
                    &format!(
                        "{} is listening on {who}. Forward it through the connection to \
                         this PC and open it in the browser? (Tools › Port forwards \
                         lists the forward.)",
                        u.shown
                    ),
                    "Forward and open",
                ) {
                    Some(yes) => {
                        self.web_server_answer(id, &u, yes);
                        true
                    }
                    None => false,
                }
            }
            Modal::AnswerAgent(id, agent, host, q) => {
                #[derive(Clone, Copy)]
                enum Pick {
                    Answer(bool),
                    Show,
                    Later,
                }
                let (id, q) = (*id, q.clone());
                let mut pick = None;
                let modal =
                    egui::Modal::new(egui::Id::unique(("answer-agent", id))).show(ctx, |ui| {
                        ui.set_width(420.0);
                        ui.heading(format!("{agent} on {host} asks"));
                        ui.label(&q.text);
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            for (label, p) in [
                                ("Yes", Pick::Answer(true)),
                                ("No", Pick::Answer(false)),
                                ("Show the agent", Pick::Show),
                                ("Later", Pick::Later),
                            ] {
                                if ui.button(label).clicked() {
                                    pick = Some(p);
                                }
                            }
                        });
                    });
                if pick.is_none() && modal.should_close() {
                    pick = Some(Pick::Later);
                }
                match pick {
                    Some(Pick::Answer(yes)) => {
                        self.answer_agent(id, &q, yes);
                        true
                    }
                    Some(Pick::Show) => {
                        self.focus(id);
                        true
                    }
                    Some(Pick::Later) => true,
                    None => false,
                }
            }
            Modal::ConfirmAgentOnProduction(how, tab, command, host) => {
                let (how, tab, command) = (*how, *tab, command.clone());
                match dialogs::confirm(
                    ctx,
                    "agent-on-production",
                    "Start a coding agent on Production?",
                    &format!(
                        "{host} has the Production theme or tag. A coding agent runs \
                         commands and changes files there on its own (Session › Coding \
                         agents › Ask before starting on Production)."
                    ),
                    "Start",
                ) {
                    Some(true) => {
                        self.actions
                            .push(Action::StartAgentConfirmed(how, tab, command));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmRunOnProduction(hosts) => {
                let list = hosts.join(", ");
                let name = self
                    .run_pending
                    .as_ref()
                    .map(|(_, r)| r.snippet.name.clone())
                    .unwrap_or_default();
                match dialogs::confirm(
                    ctx,
                    "run-on-production",
                    "Run on Production?",
                    &format!(
                        "{list} {} the Production theme or tag. {name} will be typed there \
                         without anyone watching.",
                        if hosts.len() == 1 { "has" } else { "have" }
                    ),
                    "Run",
                ) {
                    Some(true) => {
                        if let Some((ids, run)) = self.run_pending.take() {
                            self.start_run(ctx, &ids, run);
                        }
                        true
                    }
                    Some(false) => {
                        self.run_pending = None;
                        true
                    }
                    None => false,
                }
            }
            Modal::ConfirmRemoveWorktree(tab, w, window) => {
                let (tab, w, window) = (*tab, w.clone(), *window);
                match dialogs::confirm(
                    ctx,
                    "remove-worktree",
                    "Remove this agent's worktree?",
                    &format!(
                        "git removes the worktree {} unless it has changes not committed (then \
                         nothing happens). Files git ignores (build output, node_modules, a \
                         local .env) are deleted with the folder. The agent's window then \
                         closes. Branch {} is deleted only if it is merged; otherwise it stays \
                         with the agent's commits.",
                        w.path, w.branch
                    ),
                    "Remove",
                ) {
                    Some(true) => {
                        self.actions.push(Action::RemoveWorktree(tab, w, window));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmDetachOthers(tab) => {
                let tab = *tab;
                match dialogs::confirm(
                    ctx,
                    "detach-others",
                    "Detach the other clients?",
                    "Everyone else attached to this tmux session (another FeroShell, a \
                     terminal) is detached; the session keeps running. tmux then sizes its \
                     windows to this tab again.",
                    "Detach others",
                ) {
                    Some(true) => {
                        self.actions.push(Action::Tmux(tab, TmuxCmd::DetachOthers));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::TmuxSessions(tab) => {
                let tab = *tab;
                let view = self
                    .tab_index(tab)
                    .and_then(|i| self.tabs[i].session.tmux_any());
                match view {
                    None => true,
                    Some(view) => {
                        let mut done = false;
                        let mut open = true;
                        egui::Window::new("Switch tmux session")
                            .collapsible(false)
                            .resizable(false)
                            .open(&mut open)
                            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                            .show(ctx, |ui| {
                                match &view.sessions {
                                    None => {
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            ui.label("Asking tmux…");
                                        });
                                    }
                                    Some(names) => {
                                        egui::ScrollArea::vertical().max_height(320.0).show(
                                            ui,
                                            |ui| {
                                                for n in names {
                                                    let here = *n == view.session;
                                                    let label = if here {
                                                        format!("{n}  (this tab)")
                                                    } else {
                                                        n.clone()
                                                    };
                                                    let b = ui.add_enabled(
                                                        !here,
                                                        egui::Button::new(label)
                                                            .min_size(egui::vec2(260.0, 0.0)),
                                                    );
                                                    if b.clicked() {
                                                        self.actions.push(Action::Tmux(
                                                            tab,
                                                            TmuxCmd::SwitchSession(n.clone()),
                                                        ));
                                                        done = true;
                                                    }
                                                }
                                            },
                                        );
                                    }
                                }
                                ui.separator();
                                ui.horizontal(|ui| {
                                    if ui.button("New session").clicked() {
                                        self.actions.push(Action::Tmux(tab, TmuxCmd::NewSession));
                                        done = true;
                                    }
                                    if ui.button("Cancel").clicked()
                                        || ui.input(|i| i.key_pressed(egui::Key::Escape))
                                    {
                                        done = true;
                                    }
                                });
                            });
                        done || !open
                    }
                }
            }
            Modal::ConfirmKillWindow(tab, window) => {
                let (tab, window) = (*tab, *window);
                match dialogs::confirm(
                    ctx,
                    "kill-window",
                    "Close this tmux window?",
                    "The window and all its panes are closed; the programs running in them \
                     are ended. To keep them running, detach instead (Session › tmux).",
                    "Close window",
                ) {
                    Some(true) => {
                        self.actions
                            .push(Action::Tmux(tab, TmuxCmd::KillWindow(window)));
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
            Modal::ConfirmDelete(id) => {
                let id = id.clone();
                let name = self
                    .profiles
                    .list
                    .get(&id)
                    .map_or_else(String::new, |p| p.name.clone());
                match dialogs::confirm(
                    ctx,
                    "delete",
                    "Delete saved session?",
                    &format!("\"{name}\" will be removed. Open tabs stay open."),
                    "Delete",
                ) {
                    Some(true) => {
                        if let Err(e) = self.profiles.remove(&id) {
                            self.toast(e);
                        }
                        true
                    }
                    Some(false) => true,
                    None => false,
                }
            }
        };
        if done {
            self.modal = None;
        }
    }

    fn forget_passphrase(&mut self, path: &str) {
        let full = feroshell_platform::expand_home(path);
        let info = std::fs::read_to_string(&full)
            .map_err(|e| e.to_string())
            .and_then(|t| {
                let t = zeroize::Zeroizing::new(t);
                fero_core::ssh::inspect_private_key(&t).map_err(|e| e.to_string())
            });
        let fingerprint = match info {
            Ok(i) => i.fingerprint,
            Err(e) => {
                self.toast(format!("cannot read {path}: {e}"));
                return;
            }
        };
        let Some(fingerprint) = fingerprint else {
            self.toast("this key format has no visible fingerprint; nothing is saved for it");
            return;
        };
        // Rare, user-initiated: a short block of the UI (D-Bus round trip or
        // keychain prompt) is acceptable here.
        match self
            .keychain
            .delete(&SecretId::KeyPassphrase { fingerprint })
        {
            Ok(()) => self.toast("saved passphrase removed (if there was one)"),
            Err(e) => self.toast(format!("keychain: {e}")),
        }
    }

    fn apply_actions(&mut self, ctx: &egui::Context) {
        let actions = std::mem::take(&mut self.actions);
        for a in actions {
            match a {
                Action::QuickConnect => self.quick = Some(QuickConnect::default()),
                Action::OpenLocalShell => {
                    // From a local shell, in the folder it reported last.
                    let cwd = self
                        .tabs
                        .get(self.active)
                        .filter(|t| t.profile.kind == fero_core::config::Kind::Local)
                        .and_then(|t| t.session.cwd(None))
                        .map(|c| c.path);
                    self.open_tab_in(ctx, local_shell_profile(None), cwd);
                }
                Action::NewProfile => {
                    let p = Profile::new("", "", self.default_user.clone());
                    self.editor = Some(self.editor_for(p, true));
                }
                Action::EditProfile(id) => {
                    if let Some(p) = self.profiles.list.get(&id) {
                        self.editor = Some(self.editor_for(p.clone(), false));
                    }
                }
                Action::DuplicateProfile(id) => {
                    if let Some(p) = self.profiles.list.get(&id) {
                        let mut copy = p.clone();
                        copy.id = Profile::new_id();
                        copy.name = format!("{} (copy)", p.name);
                        self.editor = Some(self.editor_for(copy, true));
                    }
                }
                Action::DeleteProfile(id) => self.modal = Some(Modal::ConfirmDelete(id)),
                Action::ConnectRecent(dest) => {
                    let p = resolve_destination(
                        &dest,
                        &self.profiles,
                        &self.ssh_config,
                        &self.default_user,
                    );
                    self.actions.push(Action::Connect(p));
                }
                Action::ClearRecent => self.settings.settings.recent.clear(),
                Action::Connect(p) => {
                    self.note_recent(&p);
                    self.open_tab(ctx, p);
                    if !self.settings.settings.tools_pinned {
                        self.side_pane_open = false;
                    }
                }
                Action::CloseTab(id) => {
                    let connected = self
                        .group_of(id)
                        .iter()
                        .any(|p| self.tab_index(*p).is_some_and(|i| self.tabs[i].connected()));
                    if connected && self.settings.settings.confirm_close {
                        self.modal = Some(Modal::ConfirmCloseTab(id));
                    } else {
                        self.actions.push(Action::ForceCloseGroup(id));
                        // Applied on the next frame.
                        ctx.request_repaint();
                    }
                }
                Action::ClosePane(id) => {
                    let connected = self.tab_index(id).is_some_and(|i| self.tabs[i].connected());
                    if connected && self.settings.settings.confirm_close {
                        self.modal = Some(Modal::ConfirmClosePane(id));
                    } else {
                        self.actions.push(Action::ForceCloseTab(id));
                        ctx.request_repaint();
                    }
                }
                Action::ForceCloseGroup(id) => {
                    for p in self.group_of(id) {
                        self.actions.push(Action::ForceCloseTab(p));
                    }
                    ctx.request_repaint();
                }
                Action::ForceCloseTab(id) => {
                    // A tmux window's pane: tmux closes its window, and the
                    // pane goes when tmux says so (`sync_tmux_panes`).
                    if let Some(t) = self.any_tab(id)
                        && let Some(w) = t.session.tmux_link()
                        && !t.session.status().is_finished()
                    {
                        // Someone else's session: closing only hides it here.
                        if t.session.tmux_joined().is_some() {
                            self.actions.push(Action::Hide(id));
                        } else {
                            t.session.tmux_command(TmuxCmd::KillWindow(w));
                        }
                        continue;
                    }
                    self.connlog_track(Some((id, "Closed in FeroShell")));
                    self.files.forget_tab(id);
                    if self.detach(id).is_none() {
                        self.hidden.retain(|t| t.id != id);
                    }
                }
                Action::CheckUpdates(quiet) => self.check_updates(quiet),
                Action::ToggleWeeklyUpdateCheck => {
                    let st = &mut self.settings.settings;
                    st.update_check_weekly = !st.update_check_weekly;
                    let on = st.update_check_weekly;
                    self.toast(if on {
                        "FeroShell looks for a new release once a week (it says so only when there is one)"
                    } else {
                        "No more weekly update checks"
                    });
                }
                Action::AgentDashboard => {
                    self.session_mgr.show_agents();
                    self.side_pane.page = Page::Live;
                    self.side_pane_open = true;
                }
                Action::TogglePasteUploads => {
                    let st = &mut self.settings.settings;
                    st.paste_uploads = !st.paste_uploads;
                    let on = st.paste_uploads;
                    self.toast(if on {
                        "Pasted images and files, and files dropped on a pane, go to ~/.cache/ferossh/paste on the host; their paths are typed"
                    } else {
                        "Pasting an image does nothing; files dropped on a pane go to the shell's folder"
                    });
                }
                Action::ToggleAgentOption(o) => {
                    let flag = o.flag(&mut self.settings.settings);
                    *flag = !*flag;
                    let on = *flag;
                    let (label, _) = o.label();
                    self.toast(format!("{label}: {}", if on { "on" } else { "off" }));
                }
                Action::SetShiftEnter(v) => self.settings.settings.shift_enter = v,
                Action::PasteUpload(id, items) => self.paste_upload(id, items),
                Action::ToggleQuietWatch(id) => {
                    if let Some(t) = self.any_tab_mut(id) {
                        t.attn.asked = !t.attn.asked;
                        t.attn.watch = crate::attention::Watch::default();
                        let on = t.attn.asked;
                        self.toast(if on {
                            "This pane is watched: you are told when its output stops after a while of work"
                        } else {
                            "This pane is not watched any more"
                        });
                    }
                }
                Action::Rename(id) => {
                    if let Some(t) = self.any_tab(id) {
                        let now = t.name.clone().unwrap_or_else(|| t.title());
                        self.session_mgr.rename(id, &now);
                        self.side_pane.page = Page::Live;
                        self.side_pane_open = true;
                    }
                }
                Action::SetName(id, name) => {
                    if let Some(t) = self.any_tab_mut(id) {
                        // A tmux window: the name goes to tmux (as in
                        // FeroSSH), so other clients see it and a name given
                        // there later shows here too. Not in someone else's
                        // session.
                        match t.session.tmux_link() {
                            Some(w) if t.session.tmux_joined().is_none() => {
                                t.session.tmux_command(TmuxCmd::RenameWindow(
                                    w,
                                    name.unwrap_or_default(),
                                ));
                                t.name = None;
                            }
                            _ => t.name = name,
                        }
                    }
                }
                Action::Hide(id) => {
                    let from = self.tab_index(id).map(|i| {
                        let group = self.tabs[i].group;
                        HiddenFrom {
                            spot: self.layouts.get(&group).and_then(|l| l.spot(id)),
                            tab_at: self
                                .tab_groups()
                                .iter()
                                .position(|g| *g == group)
                                .unwrap_or(usize::MAX),
                        }
                    });
                    if let Some(mut tab) = self.detach(id) {
                        tab.hidden_from = from;
                        self.hidden.push(tab);
                        if self.hidden.len() == 1 {
                            self.toast(
                                "Hidden, still running: the session manager (or the \
                                 \"hidden\" button in the tab bar) shows it again",
                            );
                        }
                    }
                }
                Action::Show(id) => self.show_terminal(id),
                Action::ShowSessions => {
                    // Opening it: on the terminal in use.
                    if !(self.side_pane_open && self.side_pane.page == Page::Live) {
                        let active = self.tabs.get(self.active).map(|t| t.id);
                        self.session_mgr.select(active);
                    }
                    self.side_pane.page = Page::Live;
                    self.side_pane_open = true;
                }
                Action::ConnectSplit(p) => {
                    self.note_recent(&p);
                    self.split(ctx, p, Dir::Right, None);
                }
                Action::ConnectGroup(list) => {
                    let mut group = None;
                    let mut ids = Vec::new();
                    for p in list.into_iter().take(MAX_PANES) {
                        self.note_recent(&p);
                        let t = self.new_terminal(ctx, p, group, None);
                        group = Some(t.group);
                        ids.push(t.id);
                        self.tabs.push(t);
                    }
                    if let (Some(g), Some(l)) = (group, Layout::grid(&ids)) {
                        self.layouts.insert(g, l);
                        self.active = self.tabs.len() - ids.len();
                    }
                }
                Action::Focus(id) => {
                    if let Some(i) = self.tab_index(id) {
                        self.active = i;
                    }
                }
                Action::FocusMove(toward) => {
                    if let Some(t) = self.tabs.get(self.active)
                        && let Some(next) =
                            self.layouts.get(&t.group).and_then(|l| l.neighbour(toward))
                        && let Some(i) = self.tab_index(next)
                    {
                        self.active = i;
                    }
                }
                Action::Broadcast(scope) => self.broadcast = scope,
                Action::MovePane(id, drop) => self.move_pane(id, drop),
                Action::MoveTab(group, drop) => self.move_tab(group, drop),
                Action::Unsplit(group) => {
                    let ids = self
                        .layouts
                        .get(&group)
                        .map(Layout::ids)
                        .unwrap_or_default();
                    for id in ids.iter().skip(1) {
                        self.move_pane(*id, Drop::NewTab);
                    }
                    if let Some(first) = ids.first() {
                        self.focus(*first);
                    }
                }
                Action::ToggleWrap(id) => {
                    if let Some(i) = self.tab_index(id) {
                        self.tabs[i].no_wrap = !self.tabs[i].no_wrap;
                    }
                }
                Action::ToggleReceive(id) => {
                    if let Some(i) = self.tab_index(id) {
                        self.tabs[i].no_broadcast = !self.tabs[i].no_broadcast;
                    }
                }
                Action::ReplaceHostKey(id) => {
                    let changed =
                        self.tab_index(id)
                            .and_then(|i| match self.tabs[i].session.status() {
                                Status::Failed(Failure::HostKeyChanged {
                                    host,
                                    presented,
                                    expected,
                                    known_hosts,
                                    ..
                                }) => Some(ReplaceKey {
                                    tab: id,
                                    host,
                                    presented,
                                    expected,
                                    known_hosts,
                                    sure: false,
                                }),
                                _ => None,
                            });
                    match changed {
                        Some(r) => self.replace_key = Some(r),
                        None => self.toast(
                            "Replace host key… is for a tab whose login was blocked because \
                             the server's host key changed",
                        ),
                    }
                }
                Action::Reconnect(id)
                    if self
                        .tab_index(id)
                        .is_some_and(|i| self.tabs[i].playback.is_some()) =>
                {
                    self.toast("Home starts a recording over");
                }
                Action::Reconnect(id)
                    if self.tab_index(id).is_some_and(|i| {
                        self.tabs[i].desktop.is_some() && !self.tabs[i].profile.kind.is_desktop()
                    }) =>
                {
                    self.toast("Open it again with Session › Remote desktop");
                }
                Action::Reconnect(id) => {
                    self.connlog_track(Some((id, "Reconnected in FeroShell")));
                    self.files.park_tab(id);
                    if let Some(i) = self.tab_index(id) {
                        let mut profile = self.tabs[i].profile.clone();
                        // A host from ~/.ssh/config: as the file says now.
                        if is_from_config(&profile)
                            && let Some(h) = self.ssh_config.resolve(&profile.name)
                        {
                            profile = h.profile;
                            self.tabs[i].profile = profile.clone();
                        }
                        let trust = self.trust_next.take_if(|(t, _)| *t == id).map(|(_, k)| k);
                        let session = self.start_session(
                            ctx,
                            profile.clone(),
                            Some(&self.tabs[i].session),
                            None,
                            trust,
                        );
                        let desktop = profile.kind.is_desktop().then(|| {
                            Box::new(desktop_tab::saved_desktop(
                                &profile,
                                &session,
                                &self.paths.config_dir,
                                &self.profiles.list,
                            ))
                        });
                        let tab = &mut self.tabs[i];
                        tab.session = session;
                        if desktop.is_some() {
                            tab.desktop = desktop;
                        }
                        tab.generation += 1;
                        tab.view.clear_selection();
                        tab.prompt = PromptState::default();
                        tab.tmux = TmuxTab::default();
                    }
                }
                Action::Disconnect(id) => {
                    if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
                        if t.retry.take().is_some() {
                            self.toast("Stopped reconnecting");
                        } else if t.session.status().is_finished() {
                            self.toast("Not connected");
                        } else {
                            t.session.disconnect();
                        }
                    }
                }
                Action::StopAtMatch(id) => self.ask_stop_at(id),
                Action::RecordKeystrokes => self.toggle_key_recording(),
                Action::SaveSelectionScript => {
                    let text = self
                        .tabs
                        .get_mut(self.active)
                        .and_then(|t| match t.tmux_focus() {
                            Some((_, p)) => t
                                .session
                                .tmux_pane(p)
                                .and_then(|io| t.tmux.view_mut(p).selected_text(&io)),
                            None => t.view.selected_text(&t.session),
                        });
                    if !text.is_some_and(|t| self.scripts_page.new_from(&t)) {
                        self.toast(
                            "Select the text for the script in a terminal first, then use \
                             Edit › Save selection as script",
                        );
                    }
                }
                Action::ToggleLigatures => {
                    let st = &mut self.settings.settings;
                    st.font_ligatures = !st.font_ligatures;
                    let on = st.font_ligatures;
                    self.toast(if on {
                        "Font ligatures on (in fonts that have them)"
                    } else {
                        "Font ligatures off: each character on its own"
                    });
                }
                Action::ToggleRightClickPaste => {
                    let st = &mut self.settings.settings;
                    st.right_click_paste = !st.right_click_paste;
                    let on = st.right_click_paste;
                    self.toast(if on {
                        "A right click pastes (Shift+right click: the menu)"
                    } else {
                        "A right click brings up the menu"
                    });
                }
                Action::FollowOutput => {
                    if let Some(t) = self.tabs.get(self.active) {
                        let pane = t.tmux_focus().map(|(_, p)| p);
                        match pane.and_then(|p| t.session.tmux_pane(p)) {
                            Some(io) => crate::view::TermIo::terminal(&io).scroll_to_bottom(),
                            None => t.session.terminal().scroll_to_bottom(),
                        }
                    }
                }
                Action::ClearHistory(true) => {
                    self.modal = Some(Modal::ConfirmClearHistory);
                }
                Action::ClearHistory(false) => {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        self.histories.clear(&history_key(&t.profile));
                        t.view.typing.reset();
                    }
                }
                Action::ClearAllHistory => {
                    self.histories.clear_all();
                    for t in &mut self.tabs {
                        t.view.typing.reset();
                    }
                }
                Action::ClearScrollback => {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        let pane = t.tmux_focus().map(|(_, p)| p);
                        t.session.clear_scrollback(pane);
                        match pane {
                            Some(p) => t.tmux.view_mut(p).clear_selection(),
                            None => t.view.clear_selection(),
                        }
                    }
                }
                Action::ToggleAutoReconnect => {
                    let s = &mut self.settings.settings;
                    s.auto_reconnect = !s.auto_reconnect;
                }
                Action::RetryNow(id) => {
                    if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id)
                        && let Some(r) = &mut t.retry
                    {
                        r.now(Instant::now());
                    }
                }
                Action::StopRetry(id) => {
                    if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
                        t.retry = None;
                    }
                }
                Action::Copy => {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        let text = match t.tmux_focus() {
                            Some((_, p)) => t
                                .session
                                .tmux_pane(p)
                                .and_then(|io| t.tmux.view_mut(p).selected_text(&io)),
                            None => t.view.selected_text(&t.session),
                        };
                        if let Some(text) = text {
                            ctx.copy_text(text);
                        }
                    }
                }
                Action::Paste => {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        match t.tmux_focus() {
                            Some((_, p)) => t.tmux.view_mut(p).request_paste(ctx),
                            None => t.view.request_paste(ctx),
                        }
                    }
                }
                Action::DuplicateTab => {
                    if let Some(t) = self.tabs.get(self.active) {
                        if t.local() {
                            self.toast(
                                "A recording being played or a diff tab cannot be duplicated",
                            );
                        } else if t.session.tmux_link().is_some()
                            && t.session.tmux_joined().is_none()
                        {
                            // A tab in a tmux session: a new tmux window in a
                            // tab of its own, so it is in the session (and comes
                            // back on attaching), on the same channel.
                            let id = t.id;
                            self.new_tmux_window_tab(id);
                        } else if t.tmux.active && t.session.tmux_joined().is_none() {
                            // tmux's own layout: a new window is a new tab there.
                            t.session.tmux_command(TmuxCmd::NewWindow);
                        } else {
                            let profile = t.profile.clone();
                            let pane = t.tmux_focus().map(|(_, p)| p);
                            let cwd = t.session.cwd(pane).map(|c| c.path);
                            self.open_tab_in(ctx, profile, cwd);
                        }
                    }
                }
                Action::Shell(cmd) => {
                    let Some(t) = self.tabs.get_mut(self.active) else {
                        continue;
                    };
                    let pane = t.tmux_focus().map(|(_, p)| p);
                    let io = pane.and_then(|p| t.session.tmux_pane(p));
                    let (view, io): (&mut TerminalView, &dyn TermIo) = match (pane, &io) {
                        (Some(p), Some(io)) => (t.tmux.view_mut(p), io),
                        _ => (&mut t.view, &t.session),
                    };
                    let done = match cmd {
                        ShellCmd::Jump(up) => view.jump_command(io, up),
                        ShellCmd::SelectOutput => view.select_output(io),
                        ShellCmd::CopyLastOutput => match view.last_output(io) {
                            Some(text) => {
                                ctx.copy_text(text);
                                true
                            }
                            None => false,
                        },
                    };
                    if !done {
                        let any = !crate::shell::prompts(&io.terminal()).is_empty();
                        self.toast(if !any {
                            "The shell does not mark its prompts: see Shell integration in the guide"
                        } else if matches!(cmd, ShellCmd::CopyLastOutput) {
                            "The last command printed nothing"
                        } else if matches!(cmd, ShellCmd::SelectOutput) {
                            "That command printed nothing"
                        } else {
                            "No command to go to"
                        });
                    }
                }
                Action::SelectAll => {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        match t.tmux_focus() {
                            Some((_, p)) => {
                                if let Some(io) = t.session.tmux_pane(p) {
                                    t.tmux.view_mut(p).select_all(&io);
                                }
                            }
                            None => t.view.select_all(&t.session),
                        }
                    }
                }
                Action::TmuxShow(id, window) => {
                    if let Some(i) = self.tab_index(id) {
                        self.active = i;
                        let tab = &mut self.tabs[i];
                        tab.tmux.window = window;
                        if let Some(w) = window {
                            tab.session.tmux_command(TmuxCmd::SelectWindow(w));
                        }
                    }
                }
                Action::StartAgent(id, command) => {
                    self.start_agent_asking(AgentStart::Tmux, id, command, false);
                }
                Action::StartAgentWorktree(id, command) => {
                    self.start_agent_asking(AgentStart::NewWorktree, id, command, false);
                }
                Action::ListWorktrees(id, command) => {
                    self.start_agent_asking(AgentStart::ExistingWorktree, id, command, false);
                }
                Action::StartAgentConfirmed(how, id, command) => {
                    self.start_agent_asking(how, id, command, true);
                }
                Action::RemoveWorktree(id, w, window) => self.worktree_remove(id, w, window),
                Action::ShowChanges(id) => self.show_changes(ctx, id),
                Action::AskDesktop(p) => self.ask_desktop(p),
                Action::AttachTmux(id) => {
                    if let Some(i) = self.tab_index(id) {
                        let t = &self.tabs[i];
                        if let Err(why) = t.session.attach_tmux(&t.profile) {
                            self.toast(why);
                        }
                    }
                }
                Action::ShareTmux(id) => self.ask_share(id),
                Action::JoinTmux(id) => self.ask_join(id),
                Action::StopSharing(id) => self.stop_sharing(id),
                Action::TmuxSessions(id) => {
                    if let Some(i) = self.tab_index(id) {
                        self.tabs[i].session.tmux_command(TmuxCmd::ListSessions);
                        self.modal = Some(Modal::TmuxSessions(id));
                    }
                }
                Action::Tmux(id, c) => {
                    if let Some(i) = self.tab_index(id) {
                        self.tabs[i].session.tmux_command(c);
                    }
                }
                Action::Split(dir) => {
                    if let Some(t) = self.tabs.get(self.active) {
                        if t.local() {
                            self.toast("A recording being played or a diff tab cannot be split");
                        } else if t.session.tmux_link().is_some() {
                            // A tmux window shown as a pane: tmux opens a
                            // window, which goes beside it.
                            let id = t.id;
                            let d = match dir {
                                Split::Right => Dir::Right,
                                Split::Down => Dir::Down,
                            };
                            self.split_tmux_window(id, Some(d));
                        } else if let Some((_, p)) = t.tmux_focus() {
                            t.session.tmux_command(TmuxCmd::Split(p, dir));
                        } else {
                            // The same session again, beside or below, in
                            // the folder the shell is in.
                            let profile = t.profile.clone();
                            let cwd = t.session.cwd(None).map(|c| c.path);
                            let d = match dir {
                                Split::Right => Dir::Right,
                                Split::Down => Dir::Down,
                            };
                            self.split(ctx, profile, d, cwd);
                        }
                    }
                }
                Action::ToggleSidePane => self.side_pane_open = !self.side_pane_open,
                Action::ToggleFullScreen => {
                    let full = ctx.input(|i| i.viewport().fullscreen.unwrap_or(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!full));
                }
                Action::ToggleMenuBar => {
                    let s = &mut self.settings.settings;
                    s.show_menu_bar = !s.show_menu_bar;
                    if !s.show_menu_bar {
                        let k = self
                            .keymap
                            .label(Command::ToggleMenuBar)
                            .map_or_else(String::new, |k| format!("{k} or "));
                        self.toast(format!(
                            "Menu bar hidden: {k}the terminal's right-click menu shows it again"
                        ));
                    }
                }
                Action::TestPattern => {
                    let rec = crate::testpattern::recording();
                    self.play_recording(ctx, rec, "Test pattern", None);
                }
                Action::ShowFiles => {
                    self.side_pane_open = true;
                    self.side_pane.page = Page::Files;
                }
                Action::UploadFiles => {
                    if let Some(id) = self.tabs.get(self.active).map(|t| t.id) {
                        self.side_pane_open = true;
                        self.side_pane.page = Page::Files;
                        self.files.ask_upload(ctx, id);
                    }
                }
                Action::GrowPane(toward) => {
                    if let Some(t) = self.tabs.get(self.active)
                        && let Some(l) = self.layouts.get_mut(&t.group)
                    {
                        l.nudge(t.id, toward, GROW_STEP);
                    }
                }
                Action::ToggleLog(id) => self.toggle_file(id, LogSlot::Log),
                Action::ToggleRecording(id) => self.toggle_file(id, LogSlot::Recording),
                Action::SaveOutput(id) => {
                    if let Some(i) = self.tab_index(id) {
                        let msg = match self.save_output(i) {
                            Ok(p) => format!("Output saved: {}", p.display()),
                            Err(e) => e,
                        };
                        self.toast(msg);
                    }
                }
                Action::SaveAllOutput => {
                    let (mut saved, mut failed) = (0, Vec::new());
                    for i in 0..self.tabs.len() {
                        if self.tabs[i].local() {
                            continue;
                        }
                        match self.save_output(i) {
                            Ok(_) => saved += 1,
                            Err(e) => failed.push(e),
                        }
                    }
                    let mut msg = format!(
                        "Output of {saved} terminal{} saved in {}",
                        if saved == 1 { "" } else { "s" },
                        self.log_dir().display()
                    );
                    if let Some(e) = failed.first() {
                        msg.push_str(&format!("; {e}"));
                    }
                    self.toast(msg);
                }
                Action::Play(path) => self.play(ctx, &path),
                Action::NewSecurityKey => {
                    self.new_security_key = Some(crate::newkey::NewSecurityKey::new());
                }
                Action::NewKeyFile => self.new_key_file = Some(crate::keyfile::NewKeyFile::new()),
                Action::ExportSessions => {
                    self.export_dialog = Some(crate::portable::ExportDialog::new(
                        &self.profiles.list,
                        &self.paths.config_dir,
                        &self.settings.settings,
                    ));
                }
                Action::ImportSessions => {
                    self.import_dialog = Some(crate::portable::ImportDialog::new());
                }
                Action::MasterPassword => self.open_vault_dialog(),
                Action::CopyKey(id) => {
                    if let Some(t) = self.tab_index(id).and_then(|i| self.tabs.get(i)) {
                        let p = &t.profile;
                        let target = if p.user.is_empty() {
                            p.host.clone()
                        } else {
                            format!("{}@{}", p.user, p.host)
                        };
                        self.copy_key = Some(crate::keyfile::CopyKey::new(
                            target,
                            t.session.exec_opener(),
                            self.runtime.handle().clone(),
                            self.made_key.clone(),
                        ));
                    }
                }
                Action::ShowLogs => {
                    self.side_pane_open = true;
                    self.side_pane.page = Page::Logs;
                }
                Action::ShowPage(page) => {
                    self.side_pane_open = true;
                    self.side_pane.page = page;
                }
                Action::Find => self.open_find(),
                Action::FindStep(older) => {
                    if let Some(t) = self.tabs.get_mut(self.active)
                        && let Some(bar) = &mut t.find
                    {
                        bar.step(&mut t.session.terminal(), older);
                    }
                }
                Action::Palette => {
                    // A tool of the side pane, as in FeroSSH; after a run
                    // the pane goes back to what it showed.
                    if !(self.side_pane_open && self.side_pane.page == Page::Palette) {
                        self.palette_return = Some((self.side_pane.page, self.side_pane_open));
                    }
                    self.palette = Some(PaletteState::new(self.palette_entries()));
                    self.side_pane.page = Page::Palette;
                    self.side_pane_open = true;
                }
                Action::KeyBindings => self.key_editor = Some(KeyEditor::default()),
                Action::OpenWorkspace(name) => {
                    let dir = self.workspaces_dir();
                    match crate::workspace::existing(&dir, &name)
                        .ok_or_else(|| format!("No workspace called {name}"))
                        .and_then(|p| crate::workspace::read(&p))
                    {
                        Ok(ws) => self.open_workspace(ctx, &ws),
                        Err(e) => self.toast(e),
                    }
                }
                Action::SaveWorkspace => {
                    if self.capture_workspace().is_some() {
                        self.save_workspace = Some((String::new(), false));
                    } else {
                        self.toast("Nothing to save: no tab is connected to a host");
                    }
                }
                Action::OpenWorkspacesFolder => {
                    let dir = self.workspaces_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = feroshell_platform::open_in_file_manager(&dir) {
                        self.toast(format!("Cannot open {}: {e}", dir.display()));
                    }
                }
                Action::OpenDownloadFolder => {
                    let dir = self.settings.settings.download_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = feroshell_platform::open_in_file_manager(&dir) {
                        self.toast(format!("Cannot open {}: {e}", dir.display()));
                    }
                }
                Action::MoveTabBy(d) => self.move_tab_by(d),
                Action::JoinTab => {
                    let groups = self.tab_groups();
                    let group = self.tabs.get(self.active).map(|t| t.group);
                    // Into the tab before it; the first tab joins the
                    // next one (as in FeroSSH).
                    let into = groups
                        .iter()
                        .position(|g| Some(*g) == group)
                        .and_then(|i| {
                            if i > 0 {
                                groups.get(i - 1)
                            } else {
                                groups.get(1)
                            }
                        })
                        .copied();
                    match (group, into) {
                        (Some(g), Some(into)) => {
                            self.actions.push(Action::MoveTab(g, Drop::IntoTab(into)));
                            ctx.request_repaint();
                        }
                        _ => self.toast("There is no other tab to join"),
                    }
                }
                Action::OpenLogFolder => {
                    let s = &self.settings.settings;
                    let dir = s.log_dir().unwrap_or_else(|| self.paths.log_dir.clone());
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = feroshell_platform::open_in_file_manager(&dir) {
                        self.toast(format!("Cannot open {}: {e}", dir.display()));
                    }
                }
                Action::ShowForwards => {
                    self.side_pane_open = true;
                    self.side_pane.page = Page::Forwards;
                }
                Action::NextTab(d) => {
                    // tmux windows count as tabs.
                    // One entry per tab (its focused pane).
                    let entries: Vec<(usize, Option<WindowId>)> = self
                        .tabs
                        .iter()
                        .enumerate()
                        .filter(|(_, t)| {
                            self.layouts.get(&t.group).is_none_or(|l| l.focused == t.id)
                        })
                        .flat_map(|(i, t)| match t.session.tmux() {
                            Some(v)
                                if !v.windows.is_empty()
                                    && self.layouts.get(&t.group).is_none_or(|l| l.len() == 1) =>
                            {
                                v.windows.iter().map(|w| (i, Some(w.id))).collect()
                            }
                            _ => vec![(i, None)],
                        })
                        .collect();
                    let current = self.tabs.get(self.active).map(|t| {
                        (
                            self.active,
                            if t.tmux.active { t.tmux.window } else { None },
                        )
                    });
                    if !entries.is_empty() {
                        let pos = current
                            .and_then(|c| entries.iter().position(|e| *e == c))
                            .or_else(|| entries.iter().position(|e| e.0 == self.active))
                            .unwrap_or(0);
                        let n = entries.len().cast_signed();
                        let (i, w) = entries[(pos.cast_signed() + d).rem_euclid(n).cast_unsigned()];
                        self.active = i;
                        if let Some(w) = w {
                            let tab = &mut self.tabs[i];
                            tab.tmux.window = Some(w);
                            tab.session.tmux_command(TmuxCmd::SelectWindow(w));
                        }
                    }
                }
                Action::Zoom(d) => {
                    // The focused terminal only; without one, the default.
                    let default = self.settings.settings.font_size;
                    let clamp = |v: f32| v.clamp(*FONT_SIZE_RANGE.start(), *FONT_SIZE_RANGE.end());
                    match self.tabs.get_mut(self.active) {
                        Some(t) => {
                            let size = clamp(t.font_size.unwrap_or(default) + d);
                            t.font_size = (size != default).then_some(size);
                        }
                        None => self.settings.settings.font_size = clamp(default + d),
                    }
                }
                Action::ZoomReset => match self.tabs.get_mut(self.active) {
                    Some(t) => t.font_size = None,
                    None => {
                        self.settings.settings.font_size =
                            crate::settings::Settings::default().font_size;
                    }
                },
                Action::ZoomTerminal(id, d) => {
                    let default = self.settings.settings.font_size;
                    if let Some(i) = self.tab_index(id) {
                        let t = &mut self.tabs[i];
                        let size = (t.font_size.unwrap_or(default) + d)
                            .clamp(*FONT_SIZE_RANGE.start(), *FONT_SIZE_RANGE.end());
                        t.font_size = (size != default).then_some(size);
                    }
                }
                Action::OpenLink(link) => {
                    // A program's link (OSC 8) whose text is not the very
                    // address it opens is shown and confirmed first.
                    let plain = !link.explicit
                        || link.text.trim_end_matches('/') == link.url.trim_end_matches('/');
                    match crate::links::classify(&link.url) {
                        Err(e) => self.toast(format!("Link not opened: {e}")),
                        Ok(_) if !plain => self.modal = Some(Modal::ConfirmLink(link)),
                        Ok(_) => self.actions.push(Action::FollowLink(link.url)),
                    }
                }
                Action::FollowLink(url) => self.follow_link(ctx, &url),
                Action::SetTheme(name) => {
                    // The focused pane only; the other panes keep theirs.
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        t.theme = name;
                    }
                }
                Action::SaveSessionTheme => {
                    if let Some(i) = self.tabs.get(self.active).map(|_| self.active) {
                        let name = self.theme_of(i).name.into_owned();
                        let key = self.session_key(&self.tabs[i].profile);
                        let what = self.tabs[i].profile.name.clone();
                        let font = self.pane_font(&self.tabs[i]);
                        let st = &mut self.settings.settings;
                        st.session_themes.insert(key.clone(), name.clone());
                        let with = match font {
                            Some(f) => {
                                let with = format!("{name} and {f}");
                                st.session_fonts.insert(key, f);
                                with
                            }
                            None => {
                                st.session_fonts.remove(&key);
                                name
                            }
                        };
                        self.toast(format!("{what} opens in {with} from now on"));
                    }
                }
                Action::SetFont(name) => {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        t.font = name;
                    }
                }
                Action::UseCustomTheme(name) => self.use_custom_theme(&name),
                Action::SaveTheme => {
                    if self.tabs.get(self.active).is_some() {
                        self.save_theme = Some(String::new());
                    }
                }
                Action::SetDefaultTheme(name) => {
                    self.toast(format!("{name} is now the default theme"));
                    self.settings.settings.theme = name;
                }
                Action::OpenScriptsFolder => {
                    let dir = self.paths.scripts();
                    if let Err(e) = std::fs::create_dir_all(&dir)
                        .and_then(|()| feroshell_platform::open_in_file_manager(&dir))
                    {
                        self.toast(format!("Could not open {}: {e}", dir.display()));
                    }
                }
                Action::OpenLinks(n, on) => {
                    let Some(scheme) = crate::url_handlers::SCHEMES.get(n) else {
                        continue;
                    };
                    match crate::url_handlers::set(scheme, on) {
                        Ok(()) if on => {
                            self.toast(format!("{scheme}:// links open in FeroShell now"));
                        }
                        Ok(()) => self.toast(format!("{scheme}:// links no longer open here")),
                        Err(e) => self.toast(format!("Could not change {scheme}:// links: {e}")),
                    }
                    self.open_links[n] = crate::url_handlers::is_on(scheme);
                }
                Action::OpenThemesFolder => {
                    let dir = self.paths.config_dir.join("themes");
                    let made = std::fs::create_dir_all(&dir).and_then(|()| {
                        let example = dir.join("example.theme.txt");
                        if example.exists() {
                            Ok(())
                        } else {
                            std::fs::write(example, crate::theme::EXAMPLE)
                        }
                    });
                    if let Err(e) =
                        made.and_then(|()| feroshell_platform::open_in_file_manager(&dir))
                    {
                        self.toast(format!("Could not open {}: {e}", dir.display()));
                    }
                }
                Action::ZoomForAll => {
                    // This terminal's size becomes everyone's default.
                    if let Some(size) = self.tabs.get(self.active).and_then(|t| t.font_size) {
                        self.settings.settings.font_size = size;
                    }
                    for t in &mut self.tabs {
                        t.font_size = None;
                    }
                }
                Action::ShowModal(
                    Modal::ConfirmKillPane(tab, _) | Modal::ConfirmKillWindow(tab, _),
                ) if self
                    .tab_index(tab)
                    .is_some_and(|i| self.tabs[i].session.tmux_joined().is_some()) =>
                {
                    self.toast(
                        "This tmux session is someone else's: you joined it, so its windows and \
                         panes are theirs to close. Hide them here, or Detach tmux to leave.",
                    );
                }
                Action::ShowModal(m) => self.modal = Some(m),
                Action::Quit => {
                    if (self.settings.settings.confirm_close
                        && self.tabs.iter().any(Tab::connected))
                        || self.files.running() > 0
                    {
                        self.modal = Some(Modal::ConfirmQuit);
                    } else {
                        self.actions.push(Action::ForceQuit);
                        ctx.request_repaint();
                    }
                }
                Action::ForceQuit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Action::ForgetPassphrase(path) => self.forget_passphrase(&path),
            }
        }
    }

    /// Files dropped on the window are uploaded to the active tab's current
    /// remote folder (the files pane opens to show the progress).
    fn drag_and_drop(&mut self, ctx: &egui::Context) {
        let (hovering, dropped) = ctx.input(|i| {
            (
                !i.raw.hovered_files.is_empty(),
                i.raw
                    .dropped_files
                    .iter()
                    .map(|f| f.path().to_path_buf())
                    .collect::<Vec<_>>(),
            )
        });
        let tab = self
            .tabs
            .get(self.active)
            .filter(|t| matches!(t.session.status(), Status::Connected(_)))
            .map(|t| t.id);
        if hovering {
            let text = match tab {
                Some(id) => format!(
                    "Drop to upload to {}",
                    self.files.cwd(id).unwrap_or("the home folder")
                ),
                None => "Connect a session to upload files".into(),
            };
            egui::Area::new(egui::Id::unique("drop-hint"))
                .order(egui::Order::Tooltip)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .inner_margin(16.0)
                        .show(ui, |ui| ui.heading(text));
                });
        }
        // The File transfer's Local selection over a terminal pane: show
        // where it would go.
        if self.files.dragging_local()
            && let Some(p) = ctx.pointer_latest_pos()
            && let Some(&(id, rect)) = self.pane_rects.iter().find(|(_, r)| r.contains(p))
            && let Some(t) = self.tabs.iter().find(|t| t.id == id)
        {
            let text = if matches!(t.session.status(), Status::Connected(_)) {
                let cwd = t
                    .session
                    .cwd(t.tmux_focus().map(|(_, p)| p))
                    .map(|c| c.path);
                format!("Upload to {}", cwd.as_deref().unwrap_or("the home folder"))
            } else {
                "Not connected".to_owned()
            };
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("pane-drop"),
            ));
            let accent = ctx.global_style().visuals.selection.stroke.color;
            painter.rect_stroke(
                rect.shrink(2.0),
                3.0,
                egui::Stroke::new(2.0, accent),
                egui::StrokeKind::Inside,
            );
            painter.text(
                rect.center_top() + egui::vec2(0.0, 18.0),
                egui::Align2::CENTER_CENTER,
                text,
                egui::FontId::proportional(15.0),
                accent,
            );
        }
        // The File transfer's Local selection let go on a terminal pane:
        // upload it to that shell's folder (FeroSSH does the same).
        if let Some((pos, paths)) = self.files.take_outside_drop() {
            self.drop_on_pane(pos, paths);
        }
        if dropped.is_empty() {
            return;
        }
        // Paste and drop files: to the paste folder of the pane under the
        // pointer, its paths typed there.
        if self.settings.settings.paste_uploads {
            let under = ctx
                .pointer_latest_pos()
                .and_then(|p| self.pane_rects.iter().find(|(_, r)| r.contains(p)))
                .map(|(id, _)| *id)
                .or(tab);
            match under {
                Some(id) => {
                    let items = dropped
                        .into_iter()
                        .map(crate::paste_upload::Item::File)
                        .collect();
                    self.paste_upload(id, items);
                }
                None => self.toast("Connect a session first, then drop files on it."),
            }
            return;
        }
        match tab {
            Some(id) => {
                self.files.upload_paths(id, dropped);
                self.side_pane_open = true;
                self.side_pane.page = Page::Files;
            }
            None => self.toast("Connect a session first, then drop files to upload them."),
        }
    }

    /// Local files let go at `pos`: on a connected terminal pane they go
    /// to its shell's folder (as it last reported it; its home folder when
    /// not known).
    fn drop_on_pane(&mut self, pos: egui::Pos2, paths: Vec<std::path::PathBuf>) {
        let Some(&(id, _)) = self.pane_rects.iter().find(|(_, r)| r.contains(pos)) else {
            return;
        };
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
            return;
        };
        if !matches!(t.session.status(), Status::Connected(_)) {
            self.toast("That pane is not connected: nothing was uploaded.");
            return;
        }
        if self.settings.settings.paste_uploads {
            let items = paths
                .into_iter()
                .map(crate::paste_upload::Item::File)
                .collect();
            self.paste_upload(id, items);
            return;
        }
        let cwd = t
            .session
            .cwd(t.tmux_focus().map(|(_, p)| p))
            .map(|c| c.path);
        // The pane's tab drives the transfer, so it becomes the active one.
        self.focus(id);
        match cwd {
            Some(dir) => self.files.upload_to(id, paths, dir),
            None => {
                self.toast(
                    "The shell has not said which folder it is in: uploading to the home folder.",
                );
                self.files.upload_to(id, paths, ".".into());
            }
        }
        self.side_pane_open = true;
        self.side_pane.page = Page::Files;
    }

    /// Start an update check off the UI thread; `quiet` (the weekly one)
    /// says nothing unless there is a new release.
    fn check_updates(&mut self, quiet: bool) {
        if self.update_check.is_some() || !crate::update_check::available() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::update_check::check());
        });
        self.update_check = Some((quiet, rx));
        if !quiet {
            self.toast("Checking for updates…");
        }
    }

    /// The weekly check when it is due, and what a check found.
    fn update_check_tick(&mut self, ctx: &egui::Context) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let st = &self.settings.settings;
        if self.update_check.is_none()
            && st.update_check_weekly
            && ctx.cumulative_frame_nr() > 0
            && feroshell_update::due(Some(st.last_update_check).filter(|t| *t > 0), now)
        {
            self.check_updates(true);
        }
        let Some((quiet, rx)) = &self.update_check else {
            return;
        };
        let quiet = *quiet;
        let outcome = match rx.try_recv() {
            Ok(o) => o,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(250));
                return;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                crate::update_check::Outcome::Failed("the check stopped".into())
            }
        };
        self.update_check = None;
        self.settings.settings.last_update_check = now;
        match outcome {
            crate::update_check::Outcome::Newer(u) => {
                self.modal = Some(Modal::UpdateAvailable(u));
            }
            crate::update_check::Outcome::Current(u) if !quiet => self.toast(format!(
                "FeroShell {} is up to date (the latest release is {})",
                env!("CARGO_PKG_VERSION"),
                u.version
            )),
            crate::update_check::Outcome::Failed(e) if !quiet => {
                self.toast(format!("Update check: {e}"));
            }
            _ => {}
        }
    }

    /// Paste and drop files: upload `items` to the paste folder on
    /// terminal `id`'s host; their paths are typed there once all are up
    /// ([`App::paste_jobs_done`]).
    fn paste_upload(&mut self, id: u64, items: Vec<crate::paste_upload::Item>) {
        let Some(t) = self.any_tab(id) else {
            return;
        };
        if t.local() || !t.profile.kind.is_ssh() {
            self.toast("Only panes logged in over SSH can take files: nothing was uploaded.");
            return;
        }
        if !matches!(t.session.status(), Status::Connected(_)) {
            self.toast("That pane is not connected: nothing was uploaded.");
            return;
        }
        if items.is_empty() {
            return;
        }
        let pane = t.tmux_focus().map(|(_, p)| p);
        let host = t.profile.destination();
        let sftp = t.session.open_sftp();
        let (tx, done) = tokio::sync::oneshot::channel();
        let n = items.len();
        self.runtime.spawn(async move {
            let outcome = match sftp.await {
                Ok(Ok(sftp)) => crate::paste_upload::upload(sftp, items).await,
                Ok(Err(e)) => crate::paste_upload::Done {
                    paths: Vec::new(),
                    problems: vec![format!("no file transfer channel ({e})")],
                },
                Err(_) => crate::paste_upload::Done {
                    paths: Vec::new(),
                    problems: vec!["the session ended".into()],
                },
            };
            let _ = tx.send(outcome);
        });
        self.toast(format!(
            "Uploading {n} {} to ~/{} on {host}…",
            if n == 1 { "file" } else { "files" },
            crate::paste_upload::FOLDER
        ));
        self.paste_jobs.push(PasteJob {
            tab: id,
            pane,
            host,
            done,
        });
    }

    /// Paste and drop files: type the paths of finished uploads, as one
    /// bracketed paste, and say what failed.
    fn paste_jobs_done(&mut self, ctx: &egui::Context) {
        if self.paste_jobs.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(200));
        let mut finished = Vec::new();
        self.paste_jobs.retain_mut(|j| match j.done.try_recv() {
            Ok(d) => {
                finished.push((j.tab, j.pane, j.host.clone(), d));
                false
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => true,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => false,
        });
        for (id, pane, host, done) in finished {
            for p in &done.problems {
                self.toast(format!("Not uploaded to {host}: {p}"));
            }
            if done.paths.is_empty() {
                continue;
            }
            let text = crate::paste_upload::typed(&done.paths);
            let Some(t) = self.any_tab(id) else {
                continue;
            };
            match pane.and_then(|p| t.session.tmux_pane(p)) {
                Some(io) => {
                    let mode = *io.terminal().term().mode();
                    io.send(crate::input::encode_paste(&text, mode));
                }
                None => {
                    let mode = *t.session.terminal().term().mode();
                    t.session.send(crate::input::encode_paste(&text, mode));
                }
            }
        }
    }

    fn housekeeping(&mut self, ctx: &egui::Context) {
        self.update_check_tick(ctx);
        self.paste_jobs_done(ctx);
        self.diff_tabs_tick(ctx);
        self.desktop_tabs_tick(ctx);
        self.desktop_dialog(ctx);
        self.worktree_jobs_done(ctx);
        // ~/.ssh/config edited elsewhere: list the hosts again.
        self.ssh_config.refresh();
        if self.side_pane_open && self.side_pane.page == Page::Sessions {
            ctx.request_repaint_after(Duration::from_secs(3));
        }
        // Window close button: confirm while sessions are connected.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting {
            if (self.settings.settings.confirm_close && self.tabs.iter().any(Tab::connected))
                || self.files.running() > 0
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.modal = Some(Modal::ConfirmQuit);
            } else {
                self.quitting = true;
            }
        }
        // Font family or ligatures changed in the settings.
        let family = self.settings.settings.font_family().to_owned();
        let ligatures = self.settings.settings.font_ligatures;
        if family != self.font_family || ligatures != self.font_ligatures {
            self.font_family = family;
            self.font_ligatures = ligatures;
            if let Err(e) = fonts::install(
                ctx,
                &self.font_family,
                &self.pane_fonts,
                self.font_ligatures,
            ) {
                self.toast(e);
            }
        }
        // Window title.
        let title = match self.active_tab() {
            Some(t) => format!("{} — FeroShell", t.title()),
            None => "FeroShell".into(),
        };
        if title != self.window_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.window_title = title;
        }
        // Remember the window size and side pane, saved at most every 2 s.
        if let Some(r) = ctx.input(|i| i.viewport().inner_rect) {
            self.settings.settings.window_size = [r.width().round(), r.height().round()];
        }
        if self.last_save.elapsed() > Duration::from_secs(2) {
            self.last_save = Instant::now();
            if let Err(e) = self.settings.save_if_changed() {
                self.toast(e);
            }
        }
        // Toasts.
        let now = Instant::now();
        self.toasts.retain(|t| t.until > now);
        if !self.toasts.is_empty() {
            egui::Area::new(egui::Id::unique("toasts"))
                .order(egui::Order::Tooltip)
                .anchor(egui::Align2::RIGHT_BOTTOM, [-12.0, -12.0])
                .show(ctx, |ui| {
                    for t in &self.toasts {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.set_max_width(360.0);
                            ui.label(&t.text);
                        });
                    }
                });
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.update_pane_fonts(&ctx);
        // Keyword rules changed in the settings: use them from now on.
        let s = &self.settings.settings;
        if self
            .highlight_applied
            .as_ref()
            .is_none_or(|(on, rules)| *on != s.highlight || *rules != s.highlight_rules)
        {
            crate::highlight::set(crate::highlight::Highlighter::new(
                &s.highlight_rules,
                s.highlight,
            ));
            self.highlight_applied = Some((s.highlight, s.highlight_rules.clone()));
        }
        // eframe shows the window after its first frame. Terminals opened
        // in that frame left the window without any input on X11 (mouse
        // and keyboard), so what the command line asked for waits a frame.
        self.apply_window_colours(&ctx);
        if !self.startup_actions.is_empty() && ctx.cumulative_frame_nr() > 0 {
            self.actions.append(&mut self.startup_actions);
        }
        let modal_open = self.editor.is_some()
            || self.quick.is_some()
            || self.modal.is_some()
            || self.key_editor.is_some()
            || self.sharing.open()
            || self
                .active_tab()
                .is_some_and(|t| t.session.prompt().is_some());
        if !modal_open {
            // Before the shortcuts: the key after the tmux prefix is tmux's.
            self.tmux_keys(&ctx);
            self.shortcuts(&ctx);
        }
        // The terminal gets the keyboard unless a text field or dialog has
        // it, checked both before the panels are drawn (a field that loses
        // the focus to Enter this frame must not pass that Enter on to the
        // shell) and after (a field clicked this frame keeps its focus).
        let field_had_focus = ctx.text_edit_focused();
        self.fullscreen = ctx.input(|i| i.viewport().fullscreen.unwrap_or(false));
        if self.settings.settings.show_menu_bar {
            let bar = self
                .ui_colours
                .map_or(Color32::GRAY, |c| crate::ui_colours::c32(c.bar));
            egui::Panel::top("menu")
                .frame(egui::Frame::side_top_panel(ui.style()).fill(bar))
                .show(ui, |ui| self.menu_bar(ui));
        }
        self.drag_and_drop(&ctx);
        self.files.tick(self.runtime.handle(), &ctx);
        // The Remote selection dragged out of the window: the system's
        // drag (Windows: until it is let go; macOS: it runs on).
        if let Some(out) = self.files.take_drag_out() {
            use raw_window_handle::HasWindowHandle;
            let r = match frame.window_handle() {
                Ok(h) => feroshell_dragout::drag(h.as_raw(), out.items, out.fetch),
                Err(e) => Err(format!("Could not drag the files out: {e}")),
            };
            self.files.drag_out_ended(r);
        }
        // A log that could not be written (disk full, folder gone) stops.
        let failed: Vec<(usize, (LogSlot, String))> = self
            .tabs
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.session.log_error().map(|e| (i, e)))
            .collect();
        for (i, (which, e)) in failed {
            let path = self.tabs[i].session.set_file(which, None);
            let path = path.map(|p| p.display().to_string()).unwrap_or_default();
            if which == LogSlot::Log && self.tabs[i].session.limits().log_session {
                // A session a rule keeps logged does not go on unlogged.
                self.tabs[i].session.disconnect();
                self.toast(format!(
                    "Disconnected: a security rule keeps this session logged, and {path} \
                     cannot be written: {e}"
                ));
            } else {
                self.toast(format!("Logging stopped, cannot write {path}: {e}"));
            }
        }
        if self.settings.settings.tools_rail {
            let keys = [
                (Page::Sessions, Command::ShowSessions),
                (Page::Live, Command::Sessions),
                (Page::Files, Command::ShowFiles),
                (Page::Forwards, Command::ShowForwards),
                (Page::Scripts, Command::ShowScripts),
                (Page::KnownHosts, Command::ShowKnownHosts),
                (Page::ConnectionLog, Command::ShowConnectionLog),
                (Page::SecurityRules, Command::ShowSecurityRules),
                (Page::Themes, Command::ShowThemes),
                (Page::ThemeRules, Command::ShowThemeRules),
                (Page::Palette, Command::Palette),
            ]
            .into_iter()
            .filter_map(|(p, c)| self.keymap.menu_label(c).map(|k| (p, k)))
            .collect();
            let look = crate::rail::Look {
                open: self.side_pane_open.then_some(self.side_pane.page),
                pinned: self.settings.settings.tools_pinned,
                keys,
            };
            let clicked = egui::Panel::left("rail")
                .resizable(false)
                .exact_size(crate::rail::WIDTH)
                // No inner margin: the rail lays its buttons out across its
                // whole width, centred (the panel's default margin pushed
                // them to the right).
                .frame(
                    egui::Frame::side_top_panel(ui.style())
                        .inner_margin(0)
                        .fill(crate::ui_colours::c32(self.palette().strip)),
                )
                .show(ui, |ui| crate::rail::show(ui, &look))
                .inner;
            match clicked {
                Some(crate::rail::RailItem::Tool(page)) => {
                    if self.side_pane_open && self.side_pane.page == page {
                        self.side_pane_open = false;
                    } else if page == Page::Palette {
                        self.actions.push(Action::Palette);
                    } else {
                        self.side_pane.page = page;
                        self.side_pane_open = true;
                    }
                }
                Some(crate::rail::RailItem::Pin) => {
                    let s = &mut self.settings.settings;
                    s.tools_pinned = !s.tools_pinned;
                }
                None => {}
            }
        }
        let mut file_toasts = Vec::new();
        let mut connlog_pick = None;
        let mut script_pick = None;
        let mut theme_pick = None;
        let mut rules_change = None;
        let mut theme_rules_change = None;
        if self.side_pane_open {
            let paths = self.paths.clone();
            let log_folder = self.log_dir();
            let custom_themes: Vec<String> = self
                .themes
                .custom
                .iter()
                .map(|t| t.theme.name.to_string())
                .collect();
            let files = FileInfo {
                config_dir: &paths.config_dir,
                known_hosts: &paths.known_hosts,
                ssh_config: &paths.ssh_config,
                keychain: self.keychain_name(),
                log_dir: &paths.log_dir,
                log_folder: &log_folder,
                custom_themes: &custom_themes,
            };
            let session_rows = if self.side_pane.page == Page::Live {
                self.session_rows()
            } else {
                Vec::new()
            };
            let tool_count = match self.side_pane.page {
                Page::Live => Some(session_rows.len()),
                Page::Palette => self
                    .palette
                    .as_ref()
                    .map(|p| p.count(&self.settings.settings.palette_recent)),
                Page::Forwards => self
                    .tabs
                    .get(self.active)
                    .map(|t| t.session.forwards().len()),
                Page::ConnectionLog => Some(self.connlog.log().len()),
                _ => None,
            };
            // The connection log is a wide list (FeroSSH's columns): a
            // pane of its own, most of the window wide, so the other tools
            // keep their width.
            let wide = self.side_pane.page == Page::ConnectionLog;
            let (panel_id, width) = if self.side_pane.page == Page::KnownHosts {
                // A wide list too (FeroSSH's columns).
                (
                    "side-known-hosts",
                    crate::known_hosts_ui::width().min(ui.available_width() * 0.8),
                )
            } else if self.side_pane.page == Page::ThemeRules {
                (
                    "side-theme-rules",
                    crate::theme_rules_ui::width().min(ui.available_width() * 0.8),
                )
            } else if self.side_pane.page == Page::SecurityRules {
                // A wide list too (FeroSSH's columns).
                (
                    "side-security-rules",
                    crate::security_ui::width().min(ui.available_width() * 0.8),
                )
            } else if wide {
                let table: f32 = crate::connlog::Column::ALL.iter().map(|c| c.width()).sum();
                (
                    "side-connlog",
                    (table + 30.0).min(ui.available_width() * 0.8),
                )
            } else if self.side_pane.page == Page::Files {
                // Two file lists with their columns need more room than
                // the other tools (FeroSSH's pane is about as wide).
                (
                    "side-files",
                    self.settings
                        .settings
                        .side_pane_width
                        .max(560.0)
                        .min(ui.available_width() * 0.7),
                )
            } else {
                ("side", self.settings.settings.side_pane_width)
            };
            let r = egui::Panel::left(panel_id)
                .resizable(true)
                .default_size(width)
                .size_range(160.0..=2400.0)
                .show(ui, |ui| {
                    let action = self.side_pane.show(
                        ui,
                        &self.profiles.list,
                        self.ssh_config.hosts(),
                        &mut self.settings.settings,
                        &files,
                        tool_count,
                    );
                    if self.side_pane.page == Page::Live
                        && let Some(pick) = self.session_mgr.show(ui, &session_rows)
                    {
                        use crate::sessions::Pick;
                        match pick {
                            Pick::Show(id) => self.actions.push(Action::Show(id)),
                            Pick::Name(id, name) => self.actions.push(Action::SetName(id, name)),
                            Pick::Hide(id) => self.actions.push(Action::Hide(id)),
                            Pick::Close(id) => {
                                // A hidden one comes back first, so it is
                                // clear what is being closed (and the usual
                                // question is asked).
                                self.actions.push(Action::Show(id));
                                self.actions.push(Action::ClosePane(id));
                            }
                        }
                    }
                    if self.side_pane.page == Page::Palette {
                        if self.palette.is_none() {
                            self.palette = Some(PaletteState::new(self.palette_entries()));
                        }
                        let recent = self.settings.settings.palette_recent.clone();
                        if let Some(p) = &mut self.palette
                            && let Some(done) = p.show_in(ui, &recent)
                        {
                            self.palette = None;
                            let (page, open) = self
                                .palette_return
                                .take()
                                .unwrap_or((Page::Sessions, false));
                            self.side_pane.page = page;
                            self.side_pane_open = open;
                            if let Some(target) = done {
                                self.run_target(&target);
                            }
                        }
                    }
                    if self.side_pane.page == Page::Files {
                        let tab = self.tabs.get(self.active).map(|t| ActiveTab {
                            id: t.id,
                            session: &t.session,
                            name: &t.profile.name,
                            cwd: t
                                .session
                                .cwd(t.tmux_focus().map(|(_, p)| p))
                                .map(|c| c.path),
                        });
                        // Drawn in a child of the room there is, which is then
                        // taken whole: the pane's width is the user's (dragged),
                        // never what the lists ask for. Otherwise a widget a
                        // point too wide makes the resizable pane grow a little
                        // every time something changes.
                        let room = ui.available_rect_before_wrap();
                        let mut child = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(room)
                                .layout(egui::Layout::top_down(egui::Align::Min)),
                        );
                        child.set_clip_rect(room.intersect(ui.clip_rect()));
                        file_toasts = self
                            .files
                            .show(
                                &mut child,
                                self.runtime.handle(),
                                tab,
                                &mut self.settings.settings,
                            )
                            .toasts;
                        ui.allocate_rect(room, egui::Sense::hover());
                    }
                    if self.side_pane.page == Page::ConnectionLog {
                        connlog_pick = self.connlog_page.show(ui, &self.connlog);
                    }
                    if self.side_pane.page == Page::Themes {
                        theme_pick = self.show_theme_manager(ui);
                    }
                    if self.side_pane.page == Page::SecurityRules {
                        rules_change = self.show_security_rules(ui);
                    }
                    if self.side_pane.page == Page::ThemeRules {
                        theme_rules_change = self.show_theme_rules(ui);
                    }
                    if self.side_pane.page == Page::Scripts {
                        let place = self.script_place();
                        script_pick = self.scripts_page.show(ui, &paths.scripts(), place.as_ref());
                    }
                    if self.side_pane.page == Page::KnownHosts
                        && let Some(crate::known_hosts_ui::Pick::Copy(text)) =
                            self.known_hosts_page.show(ui, &paths.known_hosts)
                    {
                        ui.ctx().copy_text(text);
                    }
                    if self.side_pane.page == Page::Forwards {
                        let tab = self.tabs.get(self.active);
                        let info = tab.map(|t| ForwardsTab {
                            name: &t.profile.name,
                            connected: matches!(t.session.status(), Status::Connected(_)),
                            forwards: t.session.forwards(),
                        });
                        for c in self.forwards.show(ui, info) {
                            if let Some(t) = tab {
                                t.session.forward_command(c);
                            }
                        }
                    }
                    action
                });
            if panel_id == "side" {
                self.settings.settings.side_pane_width = r.response.rect.width().round();
            }
            if let Some(c) = theme_rules_change.take() {
                let crate::theme_rules_ui::Change { rules, note } = c;
                self.settings.settings.theme_rules = rules;
                self.toast(note);
            }
            if let Some(c) = rules_change.take() {
                let crate::security_ui::Change { rules, note } = c;
                self.settings.settings.security_rules = rules;
                self.toast(note);
            }
            if let Some(p) = connlog_pick.take() {
                self.connlog_pick(p);
            }
            if let Some(p) = theme_pick.take() {
                self.theme_pick(p);
            }
            match script_pick.take() {
                Some(crate::scripts_ui::Pick::Run { snippet, values }) => {
                    self.run_script(&snippet, &values);
                }
                Some(crate::scripts_ui::Pick::RunOnHosts { snippet, values }) => {
                    self.pick_run_hosts(snippet, values);
                }
                None => {}
            }
            match r.inner {
                Some(PaneAction::Connect(id)) => {
                    if let Some(p) = self.profiles.list.get(&id) {
                        self.actions.push(Action::Connect(p.clone()));
                    }
                }
                Some(PaneAction::Edit(id)) => self.actions.push(Action::EditProfile(id)),
                Some(PaneAction::Duplicate(id)) => self.actions.push(Action::DuplicateProfile(id)),
                Some(PaneAction::Delete(id)) => self.actions.push(Action::DeleteProfile(id)),
                Some(PaneAction::New) => self.actions.push(Action::NewProfile),
                Some(PaneAction::OpenLogFolder) => self.actions.push(Action::OpenLogFolder),
                Some(PaneAction::Play(p)) => self.actions.push(Action::Play(p)),
                Some(PaneAction::ConnectConfig(id)) => {
                    if let Some(h) = self.ssh_config.get(&id) {
                        self.actions.push(Action::Connect(h.profile.clone()));
                    }
                }
                Some(PaneAction::ConnectSplit(id)) => {
                    if let Some(p) = self.profiles.list.get(&id) {
                        self.actions.push(Action::ConnectSplit(p.clone()));
                    }
                }
                Some(PaneAction::ConnectConfigSplit(id)) => {
                    if let Some(h) = self.ssh_config.get(&id) {
                        self.actions.push(Action::ConnectSplit(h.profile.clone()));
                    }
                }
                Some(PaneAction::ConnectGroup(ids)) => {
                    let list = ids
                        .iter()
                        .filter_map(|id| self.profiles.list.get(id).cloned())
                        .collect();
                    self.actions.push(Action::ConnectGroup(list));
                }
                Some(PaneAction::SaveConfigCopy(id)) => {
                    if let Some(why) = self.ssh_config.unsaveable(&id) {
                        self.toast(why);
                    } else if let Some(h) = self.ssh_config.get(&id) {
                        let mut copy = h.profile.clone();
                        copy.id = Profile::new_id();
                        // Jump hosts from the config are not saved
                        // sessions; keep the route as typed hosts.
                        copy.jump = copy
                            .jump
                            .iter()
                            .filter_map(|j| match j {
                                fero_core::config::JumpHost::Profile(id) => id
                                    .strip_prefix(fero_core::ssh_config::ID_PREFIX)
                                    .and_then(|d| self.ssh_config.resolve(d))
                                    .map(|hop| {
                                        fero_core::config::JumpHost::Destination(
                                            hop.profile.destination(),
                                        )
                                    }),
                                other => Some(other.clone()),
                            })
                            .collect();
                        self.editor = Some(self.editor_for(copy, true));
                    }
                }
                None => {}
            }
        }
        for t in file_toasts {
            self.toast(t);
        }
        // The tab row belongs to the terminals: after the rail and the side
        // pane, so it starts at their right edge, above the terminals only.
        let show_tabs = match self.settings.settings.tab_bar {
            TabBar::Always => true,
            TabBar::Auto => {
                self.tabs.len() > 1
                    || self.tabs.iter().any(|t| t.tmux.active)
                    || !self.hidden.is_empty()
            }
        };
        if show_tabs {
            let strip = crate::ui_colours::c32(self.palette().strip);
            egui::Panel::top("tabs")
                .frame(egui::Frame::NONE.fill(strip))
                .show(ui, |ui| self.tab_bar(ui));
        }
        if self.settings.settings.status_bar {
            let shown = self.status_shown(&ctx);
            let palette = self.palette();
            let font = 12.5;
            egui::Panel::bottom("status")
                .exact_size(crate::stats::height(font))
                .resizable(false)
                .frame(egui::Frame::NONE.fill(crate::ui_colours::c32(palette.strip)))
                .show(ui, |ui| crate::stats::draw(ui, &shown, &palette, font));
        } else {
            self.status_feed = None;
        }
        // A file list that has the keyboard keeps it from the terminal.
        if !(self.side_pane_open && self.side_pane.page == Page::Files) {
            self.files.release_keyboard();
        }
        let keyboard = !modal_open
            && !field_had_focus
            && !ctx.text_edit_focused()
            && !self.files.wants_keyboard();
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| self.terminal_area(ui, keyboard));
        self.tab_events(&ctx);
        self.dialogs(&ctx);
        self.pane_drag_frame(&ctx);
        self.strip_drag_frame(&ctx);
        self.apply_actions(&ctx);
        self.housekeeping(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let ids: Vec<u64> = self.tabs.iter().chain(&self.hidden).map(|t| t.id).collect();
        for id in ids {
            self.connlog_track(Some((id, "FeroShell was closed")));
        }
        if self.settings.settings.reopen_last_layout {
            let path = self.last_layout_path();
            match self.capture_workspace() {
                Some(ws) => {
                    if let Err(e) = crate::workspace::write(&path, &ws) {
                        eprintln!("FeroShell: the layout was not kept: {e}");
                    }
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        if let Err(e) = self.settings.save_if_changed() {
            eprintln!("{e}");
        }
        // Logs and recordings end with their last seal and index entry
        // before the process does.
        for t in self.tabs.iter().chain(&self.hidden) {
            for which in [LogSlot::Log, LogSlot::Recording] {
                t.session.set_file(which, None);
            }
        }
        // Portable: leave no sandbox profile registered on this PC.
        #[cfg(windows)]
        if self.paths.portable {
            let _ = feroshell_appcontainer::remove_profile();
        }
    }
}

/// Resolve a command-line destination: the name of a saved session, or
/// `[user@]host[:port]` through `~/.ssh/config` (as `ssh` would).
#[must_use]
pub fn resolve_destination(
    arg: &str,
    profiles: &ProfileStore,
    ssh_config: &SshConfig,
    default_user: &str,
) -> Profile {
    if let Some(p) = profiles.list.profiles.iter().find(|p| p.name == arg) {
        return p.clone();
    }
    if arg
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("sftp://"))
        && let Ok(p) = sftp_profile(arg, profiles, ssh_config, default_user)
    {
        return p;
    }
    if arg
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("ssh://"))
        && let Ok(crate::links::Target::Ssh(d)) = crate::links::classify(arg)
    {
        return resolve_destination(&d.text(), profiles, ssh_config, default_user);
    }
    if let Some(h) = ssh_config.resolve(arg) {
        return h.profile;
    }
    let mut p = Profile::parse_destination(arg, default_user);
    p.name = p.destination();
    p.auth = AuthPreference::Agent;
    p
}

/// A local shell (`--local [command]`, File › Open local shell): the login
/// shell, or `command` run by it.
#[must_use]
pub fn local_shell_profile(command: Option<&str>) -> Profile {
    let command = command.map(str::trim).filter(|c| !c.is_empty());
    let mut p = Profile::new("Local shell", command.unwrap_or_default(), "");
    p.kind = fero_core::config::Kind::Local;
    if let Some(c) = command {
        p.name = format!("Local: {c}");
    }
    p
}

/// `feroshell -N`: an SSH connection made tunnels only (a desktop, serial
/// or Telnet one stays as it is: it has no SSH forwards).
pub fn tunnels_only_profile(p: &mut Profile) {
    use fero_core::config::Kind;
    if matches!(p.kind, Kind::Terminal | Kind::Sftp) {
        p.kind = Kind::Tunnels;
        if !p.name.ends_with(" (tunnels)") {
            p.name.push_str(" (tunnels)");
        }
    }
}

/// An `sftp://[user@]host[:port][/folder]` address as a file-transfer-only
/// profile: the host found as `ssh user@host` would (a saved session of
/// that name, `~/.ssh/config`), named after the address, so that the
/// folder in it is where File transfer opens and Recent connections opens
/// it the same way again.
///
/// # Errors
/// Not an `sftp://` address, or a malformed one.
pub fn sftp_profile(
    url: &str,
    profiles: &ProfileStore,
    ssh_config: &SshConfig,
    default_user: &str,
) -> Result<Profile, String> {
    let url = url.trim();
    let crate::links::Target::Sftp(d) = crate::links::classify(url)? else {
        return Err("not an sftp:// address".into());
    };
    let mut p = resolve_destination(&d.text(), profiles, ssh_config, default_user);
    p.kind = fero_core::config::Kind::Sftp;
    p.name = url.to_owned();
    Ok(p)
}

/// Seconds between two desktop notifications for one tab: more are only
/// marked in the app.
const NOTIFY_GAP: Duration = Duration::from_secs(3);

/// Whether a tab may raise a desktop notification now (then noted).
fn notify_allowed(last: &mut Option<Instant>) -> bool {
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < NOTIFY_GAP) {
        return false;
    }
    *last = Some(now);
    true
}

/// View › Font (this pane): FeroSSH's fonts, the ones not installed
/// greyed (Windows' own) or reading "(download)" (opens its page).
fn font_menu(
    ui: &mut egui::Ui,
    own: Option<&str>,
    now: &str,
    default: &str,
    pushed: &mut Vec<Action>,
) {
    fn pick(ui: &mut egui::Ui, on: bool, label: String, action: Action, pushed: &mut Vec<Action>) {
        if ui.add(egui::Button::selectable(on, label)).clicked() {
            pushed.push(action);
            ui.close();
        }
    }
    pick(
        ui,
        own.is_none(),
        format!("The session's or default font ({default})"),
        Action::SetFont(None),
        pushed,
    );
    ui.separator();
    for (i, family) in fonts::CHOICES.iter().enumerate() {
        if i == fonts::WINDOWS_FONTS {
            ui.separator();
        }
        if fonts::installed(family) {
            let on = now.eq_ignore_ascii_case(family);
            pick(
                ui,
                on,
                (*family).to_owned(),
                Action::SetFont(Some((*family).to_owned())),
                pushed,
            );
        } else if let Some(url) = fonts::page(family) {
            let r = ui
                .button(format!("{family} (download)"))
                .on_hover_text(format!(
                    "Not installed: opens {url}. Install it, then restart FeroShell."
                ));
            if r.clicked() {
                pushed.push(Action::FollowLink(url.to_owned()));
                ui.close();
            }
        } else {
            ui.add_enabled(false, egui::Button::new(*family))
                .on_disabled_hover_text("Comes with Windows; not installed here");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn production_is_theme_or_tag() {
        use super::is_production;
        let t = |t: &str| vec![t.to_owned()];
        assert!(is_production("Production", &[]));
        assert!(is_production("Default", &t("eu/production")));
        assert!(is_production("Default", &t("PRODUCTION")));
        assert!(is_production(
            "Default",
            &["web".into(), "production".into()]
        ));
        assert!(!is_production("Default", &t("preproduction")));
        assert!(!is_production("Staging", &t("web")));
    }

    use std::sync::Arc;

    use fero_core::config::Kind;
    use fero_core::traits::MemoryStorage;

    use super::*;

    /// A store and an ssh_config of `ssh_config`, in a folder of the test's
    /// own: tests run at the same time and must not share the file.
    fn setup(test: &str, ssh_config: &str) -> (ProfileStore, SshConfig) {
        let dir = std::env::temp_dir().join(format!("feroshell-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        std::fs::write(&path, ssh_config).unwrap();
        let (store, _) = ProfileStore::load(Arc::new(MemoryStorage::new()));
        let hosts = SshConfig::load(path, &dir, "me");
        (store, hosts)
    }

    #[test]
    fn an_sftp_address_is_a_file_transfer_only_profile_named_after_it() {
        let (store, hosts) = setup(
            "sftp-address",
            "Host box\n    HostName 10.0.0.9\n    Port 2222\n    User up\n",
        );
        let p = sftp_profile("sftp://box/~/drop", &store, &hosts, "me").unwrap();
        assert_eq!(p.kind, Kind::Sftp);
        assert_eq!(p.name, "sftp://box/~/drop");
        // As `ssh box` would: through ~/.ssh/config.
        assert_eq!(
            (p.host.as_str(), p.port, p.user.as_str()),
            ("10.0.0.9", 2222, "up")
        );
        // The folder File transfer opens comes from the name.
        assert_eq!(crate::links::sftp_path(&p.name).as_deref(), Some("drop"));

        let p = sftp_profile("SFTP://ann@files.example.org:2200", &store, &hosts, "me").unwrap();
        assert_eq!(
            (p.host.as_str(), p.port, p.user.as_str()),
            ("files.example.org", 2200, "ann")
        );
        assert_eq!(p.kind, Kind::Sftp);
        assert_eq!(crate::links::sftp_path(&p.name), None);
    }

    #[test]
    fn only_sftp_addresses_make_file_transfer_only_profiles() {
        let (store, hosts) = setup("sftp-only", "");
        assert!(sftp_profile("ssh://box", &store, &hosts, "me").is_err());
        assert!(sftp_profile("sftp://", &store, &hosts, "me").is_err());
        // The command line takes both.
        let p = resolve_destination("sftp://box/tmp", &store, &hosts, "me");
        assert_eq!((p.kind, p.host.as_str()), (Kind::Sftp, "box"));
        let p = resolve_destination("me@box", &store, &hosts, "me");
        assert_eq!(p.kind, Kind::Terminal);
    }

    #[test]
    fn dash_n_makes_ssh_connections_tunnels_only() {
        let mut p = Profile::new("web", "web.example", "me");
        tunnels_only_profile(&mut p);
        assert_eq!((p.kind, p.name.as_str()), (Kind::Tunnels, "web (tunnels)"));
        tunnels_only_profile(&mut p);
        assert_eq!(p.name, "web (tunnels)");
        let l = local_shell_profile(Some("  htop "));
        assert_eq!(
            (l.kind, l.host.as_str(), l.name.as_str()),
            (Kind::Local, "htop", "Local: htop")
        );
        assert_eq!(l.validate(), Ok(()));
        let l = local_shell_profile(Some(""));
        assert_eq!((l.host.as_str(), l.name.as_str()), ("", "Local shell"));
        let mut d = Profile::new("desk", "desk.example", "me");
        d.kind = Kind::Rdp;
        tunnels_only_profile(&mut d);
        assert_eq!(d.kind, Kind::Rdp);
    }
}
