// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The FeroShell window: menu bar, optional tab bar and side pane, one
//! terminal per tab, and the dialogs.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, FontId, Key, KeyboardShortcut, Modifiers, Rect, RichText, Vec2};
use fero_core::config::{AuthPreference, Profile};
use fero_core::term::TerminalSettings;
use fero_core::traits::{SecretId, Secrets};
use feroshell_platform::{Keychain, Paths};

use crate::broadcast::{Fanout, Scope};
use crate::dialogs::{
    self, Editor, EditorResult, FailedChoice, PromptState, QuickConnect, QuickResult,
};
use crate::files::{ActiveTab, Files};
use crate::fonts;
use crate::forwards::{ForwardsPage, ForwardsTab};
use crate::profiles::ProfileStore;
use crate::reconnect::{Retry, Seen, Step};
use crate::session::{Failure, SessionConfig, SessionHandle, Status, TmuxCmd};
use crate::settings::{FONT_SIZE_RANGE, SettingsFile, TabBar};
use crate::sidepane::{FileInfo, Page, PaneAction, SidePane};
use crate::splits::{Dir, Divider, Layout, MAX_PANES, Toward};
use crate::ssh_hosts::{SshConfig, is_from_config};
use crate::tmux_ui::{PanelAction, TmuxTab};
use crate::view::TermIo;
use crate::view::{TerminalView, app_mods};
use fero_core::tmux::{PaneId, Split, WindowId};

/// Everything the app needs from `main`.
pub struct Startup {
    /// Where files live.
    pub paths: Paths,
    /// Loaded settings (plus a warning to show, if any).
    pub settings: (SettingsFile, Option<String>),
    /// Loaded profiles (plus a warning).
    pub profiles: (ProfileStore, Option<String>),
    /// `~/.ssh/config`.
    pub ssh_config: SshConfig,
    /// Connect to this at start (from the command line).
    pub connect: Option<Profile>,
}

struct Tab {
    id: u64,
    profile: Profile,
    session: SessionHandle,
    view: TerminalView,
    prompt: PromptState,
    activity: bool,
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
}

impl Tab {
    fn title(&self) -> String {
        let t = self
            .session
            .title()
            .unwrap_or_else(|| self.profile.name.clone());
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
}

/// Amber: a dropped connection, maybe coming back.
const LOST: Color32 = Color32::from_rgb(0xe0, 0xa0, 0x40);

/// Red: input goes to more than one terminal.
const BROADCAST: Color32 = Color32::from_rgb(0xd0, 0x40, 0x40);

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
enum Action {
    QuickConnect,
    NewProfile,
    EditProfile(String),
    DuplicateProfile(String),
    DeleteProfile(String),
    Connect(Profile),
    CloseTab(u64),
    ForceCloseTab(u64),
    Reconnect(u64),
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
    /// Where typed input goes.
    Broadcast(Scope),
    /// Leave a terminal out of broadcasts, or take it back.
    ToggleReceive(u64),
    /// Show the active tab's port forwards in the side pane.
    ShowForwards,
}

struct Toast {
    text: String,
    until: Instant,
}

/// The application.
pub struct App {
    runtime: tokio::runtime::Runtime,
    paths: Paths,
    keychain: Arc<dyn Secrets>,
    settings: SettingsFile,
    profiles: ProfileStore,
    tabs: Vec<Tab>,
    active: usize,
    next_tab_id: u64,
    side_pane: SidePane,
    side_pane_open: bool,
    editor: Option<Editor>,
    quick: Option<QuickConnect>,
    modal: Option<Modal>,
    toasts: Vec<Toast>,
    font_family: String,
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
}

impl App {
    /// Create the app (called by eframe once the window exists).
    ///
    /// # Panics
    /// If the tokio runtime cannot be created.
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>, startup: Startup) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("feroshell-ssh")
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (settings, settings_warning) = startup.settings;
        let (profiles, profiles_warning) = startup.profiles;
        let font_family = settings.settings.font_family().to_owned();
        if let Err(e) = fonts::install(&cc.egui_ctx, &font_family) {
            eprintln!("{e}");
        }
        let mut app = Self {
            runtime,
            paths: startup.paths,
            keychain: Arc::new(Keychain::new()),
            side_pane_open: settings.settings.side_pane_open,
            settings,
            profiles,
            tabs: Vec::new(),
            active: 0,
            next_tab_id: 1,
            side_pane: SidePane::default(),
            editor: None,
            quick: None,
            modal: None,
            toasts: Vec::new(),
            font_family,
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
        };
        for w in [settings_warning, profiles_warning].into_iter().flatten() {
            app.toast(w);
        }
        if let Some(p) = startup.connect {
            app.actions.push(Action::Connect(p));
        }
        app
    }

    fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast {
            text: text.into(),
            until: Instant::now() + Duration::from_secs(6),
        });
    }

    fn font(&self) -> FontId {
        FontId::monospace(self.settings.settings.font_size)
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
        SessionConfig {
            jumps,
            profile,
            known_hosts: self.paths.known_hosts.clone(),
            terminal: TerminalSettings::default()
                .with_scrollback_lines(s.scrollback_lines)
                .with_clipboard_write(s.allow_clipboard_write)
                .with_title_change(s.allow_title_change),
            offer_keychain: s.offer_keychain,
            reattach_tmux: None,
            extra_forwards: Vec::new(),
            mark_reconnect: false,
        }
    }

    fn start_session(
        &self,
        ctx: &egui::Context,
        profile: Profile,
        reuse: Option<&SessionHandle>,
    ) -> SessionHandle {
        let wake_ctx = ctx.clone();
        let (cols, rows) = reuse.map_or((80, 24), SessionHandle::size);
        let mut config = self.session_config(profile);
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

    fn new_terminal(&mut self, ctx: &egui::Context, profile: Profile, group: Option<u64>) -> Tab {
        let session = self.start_session(ctx, profile.clone(), None);
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        Tab {
            id,
            profile,
            session,
            view: TerminalView::default(),
            prompt: PromptState::default(),
            activity: false,
            tmux: TmuxTab::default(),
            generation: 0,
            retry: None,
            group: group.unwrap_or(id),
            no_broadcast: false,
        }
    }

    fn open_tab(&mut self, ctx: &egui::Context, profile: Profile) {
        let tab = self.new_terminal(ctx, profile, None);
        self.layouts.insert(tab.group, Layout::single(tab.id));
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    /// Open `profile` next to the focused terminal of the active tab (a
    /// new tab if there is none).
    fn split(&mut self, ctx: &egui::Context, profile: Profile, dir: Dir) {
        let Some(cur) = self.tabs.get(self.active) else {
            self.open_tab(ctx, profile);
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
        let tab = self.new_terminal(ctx, profile, Some(group));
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

    /// App-level keyboard shortcuts. They are consumed, so the terminal
    /// never sees them.
    fn shortcuts(&mut self, ctx: &egui::Context) {
        let m = app_mods();
        let take = |mods: Modifiers, key: Key| {
            ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(mods, key)))
        };
        let map = [
            (Key::T, 0),
            (Key::N, 1),
            (Key::W, 2),
            (Key::C, 3),
            (Key::V, 4),
            (Key::A, 5),
            (Key::B, 6),
            (Key::F, 11),
            (Key::P, 14),
            (Key::E, 12),
            (Key::O, 13),
            (Key::R, 7),
            (Key::Plus, 8),
            (Key::Equals, 8),
            (Key::Minus, 9),
            (Key::Num0, 10),
        ];
        for (key, what) in map {
            if take(m, key) {
                self.actions.push(match what {
                    0 => Action::QuickConnect,
                    1 => Action::NewProfile,
                    2 => match self.active_tab() {
                        // In a tmux window: close the focused tmux pane;
                        // in a split tab: the focused pane.
                        Some(t) => match t.tmux_focus() {
                            Some((_, p)) => Action::ShowModal(Modal::ConfirmKillPane(t.id, p)),
                            None if self.active_is_split() => Action::ClosePane(t.id),
                            None => Action::CloseTab(t.id),
                        },
                        None => continue,
                    },
                    3 => Action::Copy,
                    4 => Action::Paste,
                    5 => Action::SelectAll,
                    6 => Action::ToggleSidePane,
                    7 => match self.active_tab() {
                        Some(t) => Action::Reconnect(t.id),
                        None => continue,
                    },
                    8 => Action::Zoom(1.0),
                    9 => Action::Zoom(-1.0),
                    11 => Action::ShowFiles,
                    14 => Action::ShowForwards,
                    12 => Action::Split(Split::Right),
                    13 => Action::Split(Split::Down),
                    _ => Action::ZoomReset,
                });
            }
        }
        if take(m, Key::I) {
            self.actions
                .push(Action::Broadcast(if self.broadcast == Scope::Off {
                    Scope::Tab
                } else {
                    Scope::Off
                }));
        }
        // Between the panes of a split tab (otherwise the keys are the
        // shell's): Ctrl+Shift+arrows, Cmd+Option+arrows on macOS.
        if self.active_is_split() {
            let pane_mods = if cfg!(target_os = "macos") {
                Modifiers::MAC_CMD | Modifiers::ALT
            } else {
                Modifiers::CTRL | Modifiers::SHIFT
            };
            for (key, toward) in [
                (Key::ArrowLeft, Toward::Left),
                (Key::ArrowRight, Toward::Right),
                (Key::ArrowUp, Toward::Up),
                (Key::ArrowDown, Toward::Down),
            ] {
                if take(pane_mods, key) {
                    self.actions.push(Action::FocusMove(toward));
                }
            }
        }
        if take(Modifiers::CTRL | Modifiers::SHIFT, Key::Tab) {
            self.actions.push(Action::NextTab(-1));
        } else if take(Modifiers::CTRL, Key::Tab) {
            self.actions.push(Action::NextTab(1));
        }
    }

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        let mac = cfg!(target_os = "macos");
        let key = |k: &str| {
            if mac {
                format!("⌘{k}")
            } else {
                format!("Ctrl+Shift+{k}")
            }
        };
        let has_tab = !self.tabs.is_empty();
        let mut chosen_scope = None;
        let split = self.active_is_split();
        let in_tmux = self.tabs.get(self.active).is_some_and(|t| t.tmux.active);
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
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Session", |ui| {
                act(
                    ui,
                    "Quick connect…",
                    Some(key("T")),
                    true,
                    Action::QuickConnect,
                );
                act(
                    ui,
                    "New saved session…",
                    Some(key("N")),
                    true,
                    Action::NewProfile,
                );
                ui.separator();
                let active = self.tabs.get(self.active).map(|t| t.id);
                act(
                    ui,
                    "Reconnect",
                    Some(key("R")),
                    has_tab,
                    Action::Reconnect(active.unwrap_or(0)),
                );
                act(
                    ui,
                    "Close tab",
                    (!split).then(|| key("W")),
                    has_tab,
                    Action::CloseTab(active.unwrap_or(0)),
                );
                if !in_tmux {
                    ui.separator();
                    act(
                        ui,
                        "Split right",
                        Some(key("E")),
                        has_tab,
                        Action::Split(Split::Right),
                    );
                    act(
                        ui,
                        "Split below",
                        Some(key("O")),
                        has_tab,
                        Action::Split(Split::Down),
                    );
                    act(
                        ui,
                        "Close pane",
                        Some(key("W")),
                        split,
                        Action::ClosePane(active.unwrap_or(0)),
                    );
                }
                ui.separator();
                let current = self.broadcast;
                ui.menu_button("Broadcast input", |ui| {
                    for (scope, shortcut) in [
                        (Scope::Off, None),
                        (Scope::Tab, Some(key("I"))),
                        (Scope::All, None),
                    ] {
                        let mut b = egui::Button::selectable(current == scope, scope.label());
                        if let Some(s) = shortcut {
                            b = b.shortcut_text(s);
                        }
                        if ui.add(b).clicked() {
                            chosen_scope = Some(scope);
                            ui.close();
                        }
                    }
                });
                let tmux_tab = self
                    .tabs
                    .get(self.active)
                    .filter(|t| t.tmux.active)
                    .map(|t| (t.id, t.tmux_focus()));
                if let Some((id, focus)) = tmux_tab {
                    ui.separator();
                    ui.menu_button("tmux", |ui| {
                        act(
                            ui,
                            "New window",
                            None,
                            true,
                            Action::Tmux(id, TmuxCmd::NewWindow),
                        );
                        act(
                            ui,
                            "Split right",
                            Some(key("E")),
                            focus.is_some(),
                            Action::Split(Split::Right),
                        );
                        act(
                            ui,
                            "Split below",
                            Some(key("O")),
                            focus.is_some(),
                            Action::Split(Split::Down),
                        );
                        if let Some((w, p)) = focus {
                            act(
                                ui,
                                "Close pane…",
                                Some(key("W")),
                                true,
                                Action::ShowModal(Modal::ConfirmKillPane(id, p)),
                            );
                            act(
                                ui,
                                "Close window…",
                                None,
                                true,
                                Action::ShowModal(Modal::ConfirmKillWindow(id, w)),
                            );
                        }
                        ui.separator();
                        act(
                            ui,
                            "Show control-mode panel",
                            None,
                            true,
                            Action::TmuxShow(id, None),
                        );
                        act(ui, "Detach", None, true, Action::Tmux(id, TmuxCmd::Detach));
                    });
                }
                ui.separator();
                act(
                    ui,
                    "Quit",
                    if mac { Some("⌘Q".into()) } else { None },
                    true,
                    Action::Quit,
                );
            });
            ui.menu_button("Edit", |ui| {
                act(ui, "Copy", Some(key("C")), has_tab, Action::Copy);
                act(ui, "Paste", Some(key("V")), has_tab, Action::Paste);
                act(ui, "Select all", Some(key("A")), has_tab, Action::SelectAll);
            });
            ui.menu_button("View", |ui| {
                act(
                    ui,
                    if self.side_pane_open {
                        "Hide side pane"
                    } else {
                        "Show side pane"
                    },
                    Some(key("B")),
                    true,
                    Action::ToggleSidePane,
                );
                act(
                    ui,
                    "Files (SFTP)",
                    Some(key("F")),
                    has_tab,
                    Action::ShowFiles,
                );
                act(
                    ui,
                    "Port forwards",
                    Some(key("P")),
                    has_tab,
                    Action::ShowForwards,
                );
                ui.separator();
                act(ui, "Larger font", Some(key("+")), true, Action::Zoom(1.0));
                act(ui, "Smaller font", Some(key("-")), true, Action::Zoom(-1.0));
                act(
                    ui,
                    "Default font size",
                    Some(key("0")),
                    true,
                    Action::ZoomReset,
                );
                ui.separator();
                act(
                    ui,
                    "Next tab",
                    Some("Ctrl+Tab".into()),
                    self.tabs.len() > 1,
                    Action::NextTab(1),
                );
                act(
                    ui,
                    "Previous tab",
                    Some("Ctrl+Shift+Tab".into()),
                    self.tabs.len() > 1,
                    Action::NextTab(-1),
                );
            });
            ui.menu_button("Help", |ui| {
                act(
                    ui,
                    "Keyboard shortcuts",
                    None,
                    true,
                    Action::ShowModal(Modal::Shortcuts),
                );
                act(
                    ui,
                    "About FeroShell",
                    None,
                    true,
                    Action::ShowModal(Modal::About),
                );
            });
            if let Some(t) = self.tabs.get(self.active) {
                let (text, color) = match t.session.status() {
                    Status::Connected(algs) => {
                        (format!("{} · {algs}", t.profile.destination()), None)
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
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut rt = RichText::new(text).small();
                    rt = match color {
                        Some(c) => rt.color(c),
                        None => rt.weak(),
                    };
                    ui.label(rt);
                });
            }
        });
        if let Some(s) = chosen_scope {
            self.actions.push(Action::Broadcast(s));
        }
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let active_group = self.tabs.get(self.active).map(|t| t.group);
        let mut shown = HashSet::new();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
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
                egui::Frame::NONE
                    .fill(if main_shown {
                        ui.visuals().selection.bg_fill.gamma_multiply(0.5)
                    } else {
                        ui.visuals().faint_bg_color
                    })
                    .inner_margin(egui::Margin::symmetric(6, 2))
                    .corner_radius(4)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("●").color(dot).small());
                            let mut title = RichText::new(if t.tmux.active {
                                format!("{} · tmux", t.title())
                            } else if panes > 1 {
                                format!("{} +{}", t.title(), panes - 1)
                            } else {
                                t.title()
                            });
                            if activity && !selected {
                                title = title.color(Color32::from_rgb(0xe0, 0xa0, 0x40));
                            }
                            let r = ui.add(egui::Label::new(title).sense(egui::Sense::click()));
                            if r.clicked() {
                                self.actions.push(Action::Focus(t.id));
                            }
                            if r.middle_clicked() {
                                self.actions.push(Action::CloseTab(t.id));
                            }
                            let hover: Vec<String> = members
                                .iter()
                                .filter_map(|id| self.tabs.iter().find(|x| x.id == *id))
                                .map(|x| x.profile.destination())
                                .collect();
                            r.on_hover_text(hover.join("\n"));
                            if ui.small_button("×").on_hover_text("Close tab").clicked() {
                                self.actions.push(Action::CloseTab(t.id));
                            }
                        });
                    });
                if let Some(view) = t.session.tmux().filter(|_| panes == 1) {
                    for w in &view.windows {
                        let shown = selected && t.tmux.window == Some(w.id);
                        egui::Frame::NONE
                            .fill(if shown {
                                ui.visuals().selection.bg_fill.gamma_multiply(0.5)
                            } else {
                                ui.visuals().faint_bg_color
                            })
                            .inner_margin(egui::Margin::symmetric(6, 2))
                            .corner_radius(4)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let label = RichText::new(format!("{}: {}", w.index, w.name));
                                    let r = ui
                                        .add(egui::Label::new(label).sense(egui::Sense::click()))
                                        .on_hover_text(format!(
                                            "tmux window in \"{}\"",
                                            view.session
                                        ));
                                    if r.clicked() {
                                        self.actions.push(Action::TmuxShow(t.id, Some(w.id)));
                                    }
                                    if ui
                                        .small_button("×")
                                        .on_hover_text("Close tmux window")
                                        .clicked()
                                    {
                                        self.actions.push(Action::ShowModal(
                                            Modal::ConfirmKillWindow(t.id, w.id),
                                        ));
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
                .small_button("+")
                .on_hover_text("Quick connect")
                .clicked()
            {
                self.actions.push(Action::QuickConnect);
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
                if ui.button("Quick connect…").clicked() {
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
        let split = layout.len() > 1;
        let mut area = ui.available_rect_before_wrap();
        let targets = self.broadcast_targets();
        if self.broadcast != Scope::Off {
            area.min.y += self.broadcast_banner(ui, area, targets.len());
        }
        let gap = if split { 4.0 } else { 0.0 };
        let header = if split { 20.0 } else { 0.0 };
        let mut clicked = None;
        for (id, rect) in layout.rects(area, gap) {
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            let focused = id == active_id;
            let receives = !focused
                && !self.tabs[i].no_broadcast
                && self.broadcast != Scope::Off
                && self.tabs[i].connected();
            if split {
                let head = Rect::from_min_size(rect.min, Vec2::new(rect.width(), header));
                self.pane_header(ui, i, head, focused, receives);
            }
            let body = Rect::from_min_max(rect.min + Vec2::new(0.0, header), rect.max);
            let fan: &[Box<dyn TermIo>] = if focused { &targets } else { &[] };
            if self.pane_view(ui, i, body, keyboard && focused, split, fan) && !focused {
                clicked = Some(id);
            }
            if split && (focused || receives) {
                let color = if focused {
                    ui.visuals().selection.stroke.color
                } else {
                    BROADCAST
                };
                ui.painter().rect_stroke(
                    rect,
                    0.0,
                    egui::Stroke::new(1.5, color),
                    egui::StrokeKind::Inside,
                );
            }
        }
        if let Some(id) = clicked {
            self.actions.push(Action::Focus(id));
        }
        if split {
            self.dividers(ui, group, &layout, area, gap);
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

    /// The title strip of a pane in a split tab.
    fn pane_header(
        &mut self,
        ui: &mut egui::Ui,
        i: usize,
        rect: Rect,
        focused: bool,
        receives: bool,
    ) {
        let t = &self.tabs[i];
        let id = t.id;
        let bg = if focused {
            ui.visuals().selection.bg_fill.gamma_multiply(0.5)
        } else {
            ui.visuals().faint_bg_color
        };
        ui.painter().rect_filled(rect, 0.0, bg);
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink2(Vec2::new(6.0, 1.0)))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        let dot = match t.session.status() {
            Status::Connected(_) => Color32::from_rgb(0x50, 0xc0, 0x70),
            Status::Connecting | Status::Authenticating => Color32::from_rgb(0xe0, 0xb0, 0x40),
            Status::Closed(_) => Color32::GRAY,
            Status::Lost(_) => LOST,
            Status::Failed(_) if t.retry.is_some() => LOST,
            Status::Failed(_) => Color32::from_rgb(0xe0, 0x60, 0x50),
        };
        child.label(RichText::new("●").color(dot).small());
        let r = child.add(
            egui::Label::new(RichText::new(t.title()).small())
                .truncate()
                .sense(egui::Sense::click()),
        );
        if r.clicked() {
            self.actions.push(Action::Focus(id));
        }
        r.on_hover_text(t.profile.destination());
        let no_broadcast = t.no_broadcast;
        child.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("×").on_hover_text("Close pane").clicked() {
                self.actions.push(Action::ClosePane(id));
            }
            if self.broadcast != Scope::Off && !focused {
                let (label, tip) = if no_broadcast {
                    (
                        "left out",
                        "Not receiving broadcast input: click to include",
                    )
                } else if receives {
                    ("receiving", "Receives broadcast input: click to leave out")
                } else {
                    ("", "")
                };
                if !label.is_empty() {
                    let mut text = RichText::new(label).small();
                    if receives {
                        text = text.color(BROADCAST);
                    }
                    if ui.small_button(text).on_hover_text(tip).clicked() {
                        self.actions.push(Action::ToggleReceive(id));
                    }
                }
            }
        });
    }

    /// Draw and drag the dividers of a split tab.
    fn dividers(&mut self, ui: &mut egui::Ui, group: u64, layout: &Layout, area: Rect, gap: f32) {
        for (n, d) in layout.dividers(area, gap).into_iter().enumerate() {
            let id = egui::Id::unique(("divider", group, n));
            let grab = d.rect.expand(2.0);
            let r = ui.interact(grab, id, egui::Sense::drag());
            let icon = match d.dir {
                Dir::Right => egui::CursorIcon::ResizeHorizontal,
                Dir::Down => egui::CursorIcon::ResizeVertical,
            };
            if r.hovered() || r.dragged() {
                ui.ctx().set_cursor_icon(icon);
            }
            let color = if r.hovered() || r.dragged() {
                ui.visuals().widgets.hovered.bg_stroke.color
            } else {
                ui.visuals().widgets.noninteractive.bg_stroke.color
            };
            ui.painter().rect_filled(d.rect, 0.0, color);
            if r.drag_started() {
                self.dragging = Some((group, d));
            }
            if r.dragged()
                && let Some((g, start)) = self.dragging
                && g == group
                && let Some(pos) = r.interact_pointer_pos()
                && let Some(l) = self.layouts.get_mut(&group)
            {
                l.drag(&start, pos);
            }
            if r.drag_stopped() {
                self.dragging = None;
            }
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
        let font = self.font();
        let copy_on_select = self.settings.settings.copy_on_select;
        let close_label = if split { "Close pane" } else { "Close tab" };
        let Some(tab) = self.tabs.get_mut(index) else {
            return false;
        };
        if keyboard {
            tab.activity = false;
        }
        let status = tab.session.status();
        let tmux = tab.session.tmux();
        let out = match &tmux {
            Some(view) => {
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
                        copy_on_select,
                        broadcast_to,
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
            None => tab.view.show(
                ui,
                area,
                &Fanout {
                    primary: &tab.session,
                    others: broadcast_to,
                },
                &font,
                keyboard && !status.is_finished(),
                copy_on_select,
            ),
        };
        let clicked = out.clicked;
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
                                ui.label(RichText::new(last).color(LOST));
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
                                ui.label(RichText::new(msg).color(LOST));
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
        let mut fire = Vec::new();
        let mut toasts = Vec::new();
        for tab in &mut self.tabs {
            let status = tab.session.status();
            if tab.retry.is_none()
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
        self.retries(ctx);
        let keychain_name = Keychain::backend_name();
        let mut toasts = Vec::new();
        for (i, tab) in self.tabs.iter_mut().enumerate() {
            tab.tmux.sync(tab.session.tmux().as_ref());
            for n in tab.session.take_notices() {
                toasts.push(format!("{}: {n}", tab.profile.name));
            }
            if let Some(text) = tab.session.take_clipboard() {
                ctx.copy_text(text);
                toasts.push(format!("{} wrote to the clipboard", tab.profile.name));
            }
            if tab.session.take_bell() && i != self.active {
                tab.activity = true;
            }
        }
        for t in toasts {
            self.toast(t);
        }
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
            if let Some(answer) =
                dialogs::prompt(ctx, &title, id, &prompt, &mut tab.prompt, keychain_name)
            {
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
                ui.label("Licensed under the Apache License 2.0.");
                ui.hyperlink("https://github.com/jkobierczynski/FeroShell");
            }),
            Modal::Shortcuts => dialogs::info(ctx, "shortcuts", |ui| {
                ui.heading("Keyboard shortcuts");
                egui::Grid::new("keys").striped(true).show(ui, |ui| {
                    for (k, what) in dialogs::shortcut_list() {
                        ui.monospace(k);
                        ui.label(what);
                        ui.end_row();
                    }
                });
            }),
            Modal::ConfirmQuit => {
                let n = self.tabs.iter().filter(|t| t.connected()).count();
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
                match dialogs::confirm(
                    ctx,
                    "close-pane",
                    "Close this pane?",
                    "Its session is still connected.",
                    "Close",
                ) {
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
                Action::NewProfile => {
                    let p = Profile::new("", "", self.default_user.clone());
                    self.editor = Some(Editor::new(p, true));
                }
                Action::EditProfile(id) => {
                    if let Some(p) = self.profiles.list.get(&id) {
                        self.editor = Some(Editor::new(p.clone(), false));
                    }
                }
                Action::DuplicateProfile(id) => {
                    if let Some(p) = self.profiles.list.get(&id) {
                        let mut copy = p.clone();
                        copy.id = Profile::new_id();
                        copy.name = format!("{} (copy)", p.name);
                        self.editor = Some(Editor::new(copy, true));
                    }
                }
                Action::DeleteProfile(id) => self.modal = Some(Modal::ConfirmDelete(id)),
                Action::Connect(p) => self.open_tab(ctx, p),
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
                    self.files.forget_tab(id);
                    if let Some(i) = self.tab_index(id) {
                        let was_active = i == self.active;
                        let tab = self.tabs.remove(i);
                        // Out of its tab's layout; the tab goes with its
                        // last pane.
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
                    }
                }
                Action::ConnectSplit(p) => {
                    self.split(ctx, p, Dir::Right);
                }
                Action::ConnectGroup(list) => {
                    let mut group = None;
                    let mut ids = Vec::new();
                    for p in list.into_iter().take(MAX_PANES) {
                        let t = self.new_terminal(ctx, p, group);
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
                Action::ToggleReceive(id) => {
                    if let Some(i) = self.tab_index(id) {
                        self.tabs[i].no_broadcast = !self.tabs[i].no_broadcast;
                    }
                }
                Action::Reconnect(id) => {
                    self.files.forget_tab(id);
                    if let Some(i) = self.tab_index(id) {
                        let mut profile = self.tabs[i].profile.clone();
                        // A host from ~/.ssh/config: as the file says now.
                        if is_from_config(&profile)
                            && let Some(h) = self.ssh_config.resolve(&profile.name)
                        {
                            profile = h.profile;
                            self.tabs[i].profile = profile.clone();
                        }
                        let session = self.start_session(ctx, profile, Some(&self.tabs[i].session));
                        let tab = &mut self.tabs[i];
                        tab.session = session;
                        tab.generation += 1;
                        tab.view.clear_selection();
                        tab.prompt = PromptState::default();
                        tab.tmux = TmuxTab::default();
                    }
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
                Action::Tmux(id, c) => {
                    if let Some(i) = self.tab_index(id) {
                        self.tabs[i].session.tmux_command(c);
                    }
                }
                Action::Split(dir) => {
                    if let Some(t) = self.tabs.get(self.active) {
                        if let Some((_, p)) = t.tmux_focus() {
                            t.session.tmux_command(TmuxCmd::Split(p, dir));
                        } else {
                            // The same session again, beside or below.
                            let profile = t.profile.clone();
                            let d = match dir {
                                Split::Right => Dir::Right,
                                Split::Down => Dir::Down,
                            };
                            self.split(ctx, profile, d);
                        }
                    }
                }
                Action::ToggleSidePane => self.side_pane_open = !self.side_pane_open,
                Action::ShowFiles => {
                    self.side_pane_open = true;
                    self.side_pane.page = Page::Files;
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
                    let s = &mut self.settings.settings;
                    s.font_size =
                        (s.font_size + d).clamp(*FONT_SIZE_RANGE.start(), *FONT_SIZE_RANGE.end());
                }
                Action::ZoomReset => {
                    self.settings.settings.font_size =
                        crate::settings::Settings::default().font_size;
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
        if dropped.is_empty() {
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

    fn housekeeping(&mut self, ctx: &egui::Context) {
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
        // Font family changed in the settings.
        let family = self.settings.settings.font_family().to_owned();
        if family != self.font_family {
            self.font_family = family;
            if let Err(e) = fonts::install(ctx, &self.font_family) {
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
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let modal_open = self.editor.is_some()
            || self.quick.is_some()
            || self.modal.is_some()
            || self
                .active_tab()
                .is_some_and(|t| t.session.prompt().is_some());
        if !modal_open {
            self.shortcuts(&ctx);
        }
        // The terminal gets the keyboard unless a text field or dialog has
        // it, checked both before the panels are drawn (a field that loses
        // the focus to Enter this frame must not pass that Enter on to the
        // shell) and after (a field clicked this frame keeps its focus).
        let field_had_focus = ctx.text_edit_focused();
        egui::Panel::top("menu").show(ui, |ui| self.menu_bar(ui));
        let show_tabs = match self.settings.settings.tab_bar {
            TabBar::Always => true,
            TabBar::Auto => self.tabs.len() > 1 || self.tabs.iter().any(|t| t.tmux.active),
        };
        if show_tabs {
            egui::Panel::top("tabs").show(ui, |ui| self.tab_bar(ui));
        }
        self.drag_and_drop(&ctx);
        let mut file_toasts = Vec::new();
        if self.side_pane_open {
            let paths = self.paths.clone();
            let files = FileInfo {
                config_dir: &paths.config_dir,
                known_hosts: &paths.known_hosts,
                ssh_config: &paths.ssh_config,
                keychain: Keychain::backend_name(),
            };
            let r = egui::Panel::left("side")
                .resizable(true)
                .default_size(self.settings.settings.side_pane_width)
                .size_range(160.0..=800.0)
                .show(ui, |ui| {
                    let action = self.side_pane.show(
                        ui,
                        &self.profiles.list,
                        self.ssh_config.hosts(),
                        &mut self.settings.settings,
                        &files,
                    );
                    if self.side_pane.page == Page::Files {
                        let tab = self.tabs.get(self.active).map(|t| ActiveTab {
                            id: t.id,
                            session: &t.session,
                            name: &t.profile.name,
                        });
                        let dir = self.settings.settings.download_dir();
                        file_toasts = self.files.show(ui, self.runtime.handle(), tab, &dir).toasts;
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
            self.settings.settings.side_pane_width = r.response.rect.width().round();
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
                Some(PaneAction::QuickConnect) => self.actions.push(Action::QuickConnect),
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
                    if let Some(h) = self.ssh_config.get(&id) {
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
                        self.editor = Some(Editor::new(copy, true));
                    }
                }
                None => {}
            }
        }
        for t in file_toasts {
            self.toast(t);
        }
        let keyboard = !modal_open && !field_had_focus && !ctx.text_edit_focused();
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| self.terminal_area(ui, keyboard));
        self.tab_events(&ctx);
        self.dialogs(&ctx);
        self.apply_actions(&ctx);
        self.housekeeping(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Err(e) = self.settings.save_if_changed() {
            eprintln!("{e}");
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
    if let Some(h) = ssh_config.resolve(arg) {
        return h.profile;
    }
    let mut p = Profile::parse_destination(arg, default_user);
    p.name = p.destination();
    p.auth = AuthPreference::Agent;
    p
}
