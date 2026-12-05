// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Application settings, stored as TOML in the config directory.
//!
//! Unknown keys are ignored and missing keys take their defaults, so the file
//! can be edited by hand and survives upgrades.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// When the tab bar is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TabBar {
    /// Only with two or more tabs (minimal chrome).
    #[default]
    Auto,
    /// Always.
    Always,
}

/// User settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Settings {
    /// Monospace font family (a system font). Empty: the platform default.
    pub font_family: String,
    /// Font size in points.
    pub font_size: f32,
    /// Lines of scrollback per terminal.
    pub scrollback_lines: usize,
    /// Copy the selection to the clipboard as soon as the mouse is released.
    pub copy_on_select: bool,
    /// Edit › Suggest commands as you type: earlier commands on the host
    /// (and a few common ones) show greyed after the cursor while typing;
    /// Enter keeps echoed command lines in an encrypted per-host history.
    /// Off unless turned on.
    pub command_suggestions: bool,
    /// Edit › Right-click pastes, as in PuTTY.
    pub right_click_paste: bool,
    /// Settings › Font ligatures: join programming ligatures (`->`, `!=`,
    /// `===`) in fonts that have them, in every terminal pane. Off, each
    /// character is drawn on its own, as FeroSSH does by default.
    pub font_ligatures: bool,
    /// Settings › F11 switches full screen. Off, the key goes to the
    /// terminal (for programs that use it); Full screen stays in the menu
    /// and the command palette.
    pub full_screen_key: bool,
    /// File › Reconnect automatically: log in again by itself when a
    /// connection drops (for profiles that allow it, the default).
    pub auto_reconnect: bool,
    /// Let servers set the tab and window title (sanitised).
    pub allow_title_change: bool,
    /// A desktop notification when a program asks for one (OSC 9, OSC 777)
    /// and its tab is not in view.
    pub desktop_notifications: bool,
    /// The bell raises a desktop notification too.
    pub bell_notifies: bool,
    /// Let servers write to the clipboard (OSC 52). Off by default: a server
    /// could plant a command for you to paste.
    pub allow_clipboard_write: bool,
    /// Ask before closing a tab or quitting while connected.
    pub confirm_close: bool,
    /// Offer to remember key passphrases in the OS keychain.
    pub offer_keychain: bool,
    /// Tab bar visibility.
    pub tab_bar: TabBar,
    /// Show the menu bar (View › Hide menu bar, Ctrl+Shift+M).
    pub show_menu_bar: bool,
    /// Keep the tabs and panes at exit and open them again at start
    /// (Window › Workspaces › Reopen the last layout at start).
    pub reopen_last_layout: bool,
    /// The menu bar, tab strip, tools and dialogs (Settings › Window
    /// colours); FeroSSH's looks.
    pub window_colours: crate::ui_colours::WindowColours,
    /// New terminals on a host already connected open another channel on
    /// that connection (no second login).
    pub share_connections: bool,
    /// OpenSSH's escape character for `~.`, `~C`, `~#` and `~?`: one
    /// character, `^` and a letter, or `none`.
    pub escape_char: String,
    /// Side pane open at startup.
    pub side_pane_open: bool,
    /// Side pane width in points.
    pub side_pane_width: f32,
    /// Initial window size in points.
    pub window_size: [f32; 2],
    /// Where downloads go. Empty: the system downloads folder. File
    /// transfer's Local list keeps it (FeroSSH's `DownloadFolder`).
    pub download_dir: String,
    /// File transfer: sorting, layout, Sync browsing and bookmarks.
    pub transfer: Transfer,
    /// Show the tools rail along the window's left edge.
    pub tools_rail: bool,
    /// Tools stay open; off: a click in a terminal closes them again.
    pub tools_pinned: bool,
    /// The server status bar under the terminals (FeroSSH's; off by
    /// default, as there).
    pub status_bar: bool,
    /// Log every session from the start, not only those that ask for it.
    pub log_all_sessions: bool,
    /// Where logs go. Empty: the platform's log folder.
    pub log_dir: String,
    /// Plain text or the raw output.
    pub log_format: crate::logging::LogFormat,
    /// Start each line of a text log with the time.
    pub log_timestamps: bool,
    /// Offer ZMODEM transfers (`rz`/`sz`) in terminals. Off by default:
    /// any output could start one, and every one is asked about.
    pub zmodem: bool,
    /// In panes of a tmux session, the tmux prefix then a window or pane
    /// key (`c`, `%`, `n`, an arrow …) works FeroShell's tabs and panes
    /// (Session › tmux › Use tmux keybindings). Off by default.
    pub tmux_keybindings: bool,
    /// Keys changed in the key bindings editor (only those that differ
    /// from the defaults).
    pub key_bindings: crate::keys::KeyOverrides,
    /// The last picks in the command palette, newest first.
    pub palette_recent: Vec<String>,
    /// File › Recent connections, newest first, at most [`MAX_RECENT`]:
    /// a saved connection's or `~/.ssh/config` host's name, or a typed
    /// `[user@]host[:port]` (as FeroSSH keeps them).
    pub recent: Vec<String>,
    /// Help › Check for updates weekly (FeroSSH's `UpdateCheck weekly`).
    pub update_check_weekly: bool,
    /// When an update check last ran (seconds since 1970; 0: never).
    pub last_update_check: u64,
    /// Session › Coding agents › Start … in tmux: the agent commands
    /// offered (FeroSSH's `AgentCommand` lines); empty: `claude`, `codex`
    /// and `aider`.
    pub agent_commands: Vec<String>,
    /// Session › Coding agents › Paste and drop files: upload and type the
    /// path (FeroSSH's `UploadAndTypePath`): a pasted image or files, or
    /// files dropped on a pane, go to `~/.cache/ferossh/paste/` on the
    /// pane's host and their paths are typed.
    pub paste_uploads: bool,
    /// Session › Coding agents › Shift+Enter types a new line (FeroSSH's
    /// `ShiftEnter`): what Shift+Enter sends while the program has not
    /// turned on the kitty keyboard protocol.
    pub shift_enter: crate::input::ShiftEnter,
    /// Session › Coding agents › Kitty keyboard protocol (FeroSSH's
    /// `KittyKeyboard`): programs may turn it on, so Shift+Enter, Ctrl+I
    /// and Escape reach them as their own keys. Off by default.
    pub kitty_keyboard: bool,
    /// Session › Coding agents › Ask before starting on Production: an
    /// agent started on a connection with the Production theme or a
    /// `production` tag is asked about first.
    pub agent_confirm_production: bool,
    /// Tools › Scripts › Run on hosts…: hosts connecting at once.
    pub run_parallel: usize,
    /// Edit › Auto-responses from scripts: scripts with an `Answers`
    /// (`When`) text are typed by themselves when the host prints it.
    pub auto_responses: bool,
    /// Session › Coding agents › Forward web servers they start: an
    /// address on the server's own machine (`http://localhost:5173`)
    /// printed in an agent's pane is forwarded through the connection and
    /// offered to open here (FeroSSH's port previews).
    pub agent_web_servers: bool,
    /// Settings › Offer to forward web servers (FeroSSH's port previews,
    /// asked in a popup): an address on the server's own machine
    /// (`http://0.0.0.0:8080/`) printed in any terminal is offered to be
    /// forwarded through the connection and opened in the browser here.
    pub offer_web_servers: bool,
    /// Session › Coding agents › Log agent panes: an agent's pane is
    /// logged (as Session › Log this session) from when it starts.
    pub agent_log: bool,
    /// Session › Coding agents › Answer from the notification: an agent
    /// waiting for an answer shows a notification with Yes and No (on
    /// desktops that offer buttons in notifications).
    pub agent_answer_from_notification: bool,
    /// The find bar's regular expression option.
    pub find_regex: bool,
    /// The colour theme of terminals with no other theme.
    pub theme: String,
    /// Themes by host or tag; the first match wins.
    pub theme_rules: Vec<crate::theme::ThemeRule>,
    /// Security rules: limits by tag, folder or host pattern. Each one
    /// that matches adds its limits; none takes one away.
    pub security_rules: Vec<crate::security::SecurityRule>,
    /// Colour keywords (errors, warnings, IP addresses, own rules).
    pub highlight: bool,
    /// The keyword rules; earlier ones win where matches overlap.
    pub highlight_rules: Vec<crate::highlight::HighlightRule>,
    /// Themes saved for one session: saved sessions by their id, other
    /// hosts by name.
    pub session_themes: std::collections::BTreeMap<String, String>,
    /// Fonts saved for one session (View › Font (this pane), then Save
    /// font and theme for this host), keyed as `session_themes`.
    pub session_fonts: std::collections::BTreeMap<String, String>,
}

/// File transfer's own settings (FeroSSH's `TransferSort`,
/// `TransferLayout` and `Bookmark`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Transfer {
    /// How the Local list is sorted.
    pub local_sort: crate::filelist::Sort,
    /// How the Remote list is sorted.
    pub remote_sort: crate::filelist::Sort,
    /// One list above the other (the default, as FeroSSH's narrow pane),
    /// not side by side.
    pub stacked: bool,
    /// Remote first.
    pub swapped: bool,
    /// The first list's share of the room, in percent.
    pub share: f32,
    /// Sync browsing: opening a folder in one list opens the folder of
    /// the same name in the other.
    pub sync: bool,
    /// Bookmarks, in the order made.
    pub bookmarks: Vec<Bookmark>,
    /// Compare SHA-256 sums on both ends after each transfer (FeroSSH's
    /// `VerifyTransfers`); a resumed transfer is checked regardless.
    pub verify: bool,
}

impl Default for Transfer {
    fn default() -> Self {
        Self {
            local_sort: crate::filelist::Sort::default(),
            remote_sort: crate::filelist::Sort::default(),
            stacked: true,
            swapped: false,
            share: 50.0,
            sync: false,
            bookmarks: Vec::new(),
            verify: false,
        }
    }
}

/// A File transfer bookmark: a Local folder and a Remote folder (one at
/// least) under a name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bookmark {
    pub name: String,
    /// Empty: none.
    pub local: String,
    /// Empty: none.
    pub remote: String,
    /// The connection it is for; empty: every connection.
    pub host: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            font_family: String::new(),
            font_size: 14.0,
            scrollback_lines: 10_000,
            copy_on_select: false,
            command_suggestions: false,
            right_click_paste: false,
            font_ligatures: false,
            full_screen_key: true,
            auto_reconnect: true,
            allow_title_change: true,
            desktop_notifications: true,
            bell_notifies: false,
            allow_clipboard_write: false,
            confirm_close: true,
            offer_keychain: true,
            tab_bar: TabBar::Auto,
            show_menu_bar: true,
            reopen_last_layout: false,
            window_colours: crate::ui_colours::WindowColours::default(),
            share_connections: true,
            side_pane_open: false,
            side_pane_width: 320.0,
            window_size: [1000.0, 640.0],
            download_dir: String::new(),
            transfer: Transfer::default(),
            escape_char: "~".into(),
            tools_rail: true,
            tools_pinned: true,
            status_bar: false,
            log_all_sessions: false,
            log_dir: String::new(),
            log_format: crate::logging::LogFormat::Text,
            log_timestamps: false,
            zmodem: false,
            tmux_keybindings: false,
            key_bindings: crate::keys::KeyOverrides::new(),
            palette_recent: Vec::new(),
            recent: Vec::new(),
            update_check_weekly: false,
            last_update_check: 0,
            agent_commands: Vec::new(),
            paste_uploads: false,
            shift_enter: crate::input::ShiftEnter::Enter,
            kitty_keyboard: false,
            agent_confirm_production: true,
            run_parallel: crate::batch::DEFAULT_PARALLEL,
            auto_responses: true,
            agent_web_servers: false,
            offer_web_servers: true,
            agent_log: false,
            agent_answer_from_notification: false,
            find_regex: false,
            theme: crate::theme::DEFAULT.into(),
            theme_rules: crate::theme::ThemeRule::defaults(),
            security_rules: Vec::new(),
            highlight: true,
            highlight_rules: crate::highlight::HighlightRule::defaults(),
            session_themes: std::collections::BTreeMap::new(),
            session_fonts: std::collections::BTreeMap::new(),
        }
    }
}

/// Font size limits.
pub const FONT_SIZE_RANGE: std::ops::RangeInclusive<f32> = 6.0..=48.0;
/// Scrollback limits.
pub const SCROLLBACK_RANGE: std::ops::RangeInclusive<usize> = 0..=200_000;

/// The platform's usual monospace font.
#[must_use]
pub fn default_font_family() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(windows) {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    }
}

impl Settings {
    /// The download folder to use.
    #[must_use]
    pub fn download_dir(&self) -> std::path::PathBuf {
        let d = self.download_dir.trim();
        if d.is_empty() {
            feroshell_platform::downloads_dir().unwrap_or_else(|| ".".into())
        } else {
            feroshell_platform::expand_home(d)
        }
    }

    /// The log folder chosen in the settings (`None`: the default).
    #[must_use]
    pub fn log_dir(&self) -> Option<std::path::PathBuf> {
        let d = self.log_dir.trim();
        (!d.is_empty()).then(|| feroshell_platform::expand_home(d))
    }

    /// The font family to use.
    #[must_use]
    pub fn font_family(&self) -> &str {
        if self.font_family.trim().is_empty() {
            default_font_family()
        } else {
            self.font_family.trim()
        }
    }

    /// Puts `destination` first in the recent connections (once, newest
    /// first), keeping at most [`MAX_RECENT`]. FeroSSH's `note_recent`.
    pub fn note_recent(&mut self, destination: &str) {
        let destination = destination.trim();
        if !recent_ok(destination) {
            return;
        }
        // Exact: a user name may differ only in case.
        self.recent.retain(|r| r != destination);
        self.recent.insert(0, destination.to_owned());
        self.recent.truncate(MAX_RECENT);
    }

    /// Clamp values a hand-edited file could get wrong.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        let d = Self::default();
        let mut recent = Vec::new();
        for r in std::mem::take(&mut self.recent) {
            let r = r.trim().to_owned();
            if recent_ok(&r) && !recent.contains(&r) && recent.len() < MAX_RECENT {
                recent.push(r);
            }
        }
        self.recent = recent;
        if !self.font_size.is_finite() {
            self.font_size = d.font_size;
        }
        self.font_size = self
            .font_size
            .clamp(*FONT_SIZE_RANGE.start(), *FONT_SIZE_RANGE.end());
        self.scrollback_lines = self.scrollback_lines.min(*SCROLLBACK_RANGE.end());
        if !self.side_pane_width.is_finite() {
            self.side_pane_width = d.side_pane_width;
        }
        self.side_pane_width = self.side_pane_width.clamp(160.0, 800.0);
        for (v, def) in self.window_size.iter_mut().zip(d.window_size) {
            if !v.is_finite() {
                *v = def;
            }
            *v = v.clamp(300.0, 10_000.0);
        }
        self
    }
}

/// How many recent connections File › Recent connections keeps (FeroSSH's
/// number).
pub const MAX_RECENT: usize = 8;

/// A recent connection worth keeping: not empty, one line, not absurdly
/// long (it is shown in a menu).
fn recent_ok(destination: &str) -> bool {
    !destination.is_empty()
        && destination.len() <= 255
        && !destination.chars().any(char::is_control)
}

/// Settings plus the file they live in.
#[derive(Debug)]
pub struct SettingsFile {
    path: Option<PathBuf>,
    /// Plain file or master password vault; `path` is unused when set.
    persist: Option<std::sync::Arc<crate::vault::Persist>>,
    /// The settings.
    pub settings: Settings,
    saved: Settings,
}

impl SettingsFile {
    /// Load from `path` (defaults if missing). A file that does not parse is
    /// kept as `settings.toml.bad` and defaults are used, with a message.
    #[must_use]
    pub fn load(path: Option<PathBuf>) -> (Self, Option<String>) {
        let mut warning = None;
        let settings = match path.as_deref().map(feroshell_platform::read_file) {
            Some(Ok(Some(data))) => match std::str::from_utf8(&data)
                .map_err(|e| e.to_string())
                .and_then(|t| toml::from_str::<Settings>(t).map_err(|e| e.to_string()))
            {
                Ok(s) => s.sanitized(),
                Err(e) => {
                    let p = path.as_deref().unwrap_or(Path::new(""));
                    let _ = std::fs::rename(p, p.with_extension("toml.bad"));
                    warning = Some(format!(
                        "{} could not be read ({e}); using defaults. The old file was kept as settings.toml.bad.",
                        p.display()
                    ));
                    Settings::default()
                }
            },
            Some(Err(e)) => {
                warning = Some(format!("cannot read settings: {e}"));
                Settings::default()
            }
            Some(Ok(None)) | None => Settings::default(),
        };
        (
            Self {
                path,
                persist: None,
                saved: settings.clone(),
                settings,
            },
            warning,
        )
    }

    /// Load through `persist`: the plain file, or the vault's copy.
    #[must_use]
    pub fn load_persisted(
        persist: std::sync::Arc<crate::vault::Persist>,
    ) -> (Self, Option<String>) {
        let mut warning = None;
        let settings = match persist.read_settings() {
            Ok(Some(t)) => match toml::from_str::<Settings>(&t) {
                Ok(s) => s.sanitized(),
                Err(e) => {
                    warning = Some(match persist.put_aside_bad_settings() {
                        Some(p) => format!(
                            "The settings could not be read ({e}); using defaults. The old \
                             file was kept as {}.",
                            p.display()
                        ),
                        None => format!("The settings could not be read ({e}); using defaults."),
                    });
                    Settings::default()
                }
            },
            Ok(None) => Settings::default(),
            Err(e) => {
                warning = Some(format!("cannot read settings: {e}"));
                Settings::default()
            }
        };
        (
            Self {
                path: None,
                persist: Some(persist),
                saved: settings.clone(),
                settings,
            },
            warning,
        )
    }

    /// Write the settings now, changed or not (before the vault takes
    /// them, say).
    ///
    /// # Errors
    /// A message if writing failed.
    pub fn save_now(&mut self) -> Result<(), String> {
        self.saved = self.settings.clone();
        self.write()
    }

    /// Write the file if the settings changed since the last save.
    ///
    /// # Errors
    /// A message if writing failed.
    pub fn save_if_changed(&mut self) -> Result<(), String> {
        if self.settings == self.saved {
            return Ok(());
        }
        self.saved = self.settings.clone();
        self.write()
    }

    fn write(&mut self) -> Result<(), String> {
        let text = toml::to_string_pretty(&self.settings).map_err(|e| e.to_string())?;
        let text = format!("# FeroShell settings. Missing keys use their defaults.\n\n{text}");
        if let Some(p) = &self.persist {
            return p
                .write_settings(&text)
                .map_err(|e| format!("cannot save the settings: {e}"));
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        feroshell_platform::write_file_atomic(path, text.as_bytes())
            .map_err(|e| format!("cannot save {}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_connections() {
        let mut s = Settings::default();
        for i in 0..10 {
            s.note_recent(&format!("host{i}"));
        }
        s.note_recent(" host5 ");
        assert_eq!(s.recent.len(), MAX_RECENT);
        assert_eq!(s.recent[0], "host5");
        assert_eq!(s.recent[1], "host9");
        assert_eq!(s.recent.iter().filter(|r| *r == "host5").count(), 1);
        s.note_recent("  ");
        s.note_recent("evil\nline");
        assert_eq!(s.recent[0], "host5");
        // Case can matter in a user name.
        s.note_recent("Admin@h");
        s.note_recent("admin@h");
        assert_eq!(&s.recent[..2], ["admin@h", "Admin@h"]);
        // A hand-edited file is cleaned up.
        let back: Settings = toml::from_str(
            "recent = [\" a \", \"a\", \"\", \"b\\u0007\", \"c\", \"d\", \"e\", \"f\", \"g\", \"h\", \"i\"]",
        )
        .unwrap();
        let back = back.sanitized();
        assert_eq!(back.recent, ["a", "c", "d", "e", "f", "g", "h", "i"]);
        // And kept as written.
        let text = toml::to_string(&s).unwrap();
        let again: Settings = toml::from_str(&text).unwrap();
        assert_eq!(again.recent, s.recent);
    }

    #[test]
    fn defaults_are_secure() {
        let s = Settings::default();
        assert!(!s.allow_clipboard_write);
        assert!(s.confirm_close);
        assert_eq!(s.tab_bar, TabBar::Auto);
        assert!(!s.side_pane_open);
    }

    #[test]
    fn partial_and_bad_values() {
        let s: Settings = toml::from_str("font_size = 1000.0\nunknown = 1\n").unwrap();
        let s = s.sanitized();
        assert_eq!(s.font_size, 48.0);
        assert_eq!(s.scrollback_lines, 10_000);
        assert_eq!(s.font_family(), default_font_family());
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("feroshell-settings-{}", std::process::id()));
        let path = dir.join("settings.toml");
        let (mut f, w) = SettingsFile::load(Some(path.clone()));
        assert!(w.is_none());
        f.save_if_changed().unwrap();
        assert!(!path.exists(), "unchanged settings are not written");
        f.settings.font_size = 16.0;
        f.settings.tab_bar = TabBar::Always;
        f.save_if_changed().unwrap();
        let (g, _) = SettingsFile::load(Some(path.clone()));
        assert_eq!(g.settings, f.settings);

        std::fs::write(&path, "font_size = [").unwrap();
        let (h, w) = SettingsFile::load(Some(path.clone()));
        assert!(w.unwrap().contains("could not be read"));
        assert_eq!(h.settings, Settings::default());
        assert!(dir.join("settings.toml.bad").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
