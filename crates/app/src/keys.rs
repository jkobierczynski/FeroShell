// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Keyboard shortcuts: one table of commands with their default keys.
//!
//! Menus, the command palette, the help list and the key bindings editor
//! all read the keys from [`Keymap`], and the app dispatches through it,
//! so a shortcut shows the same everywhere and changing it in the editor
//! changes it everywhere. The settings keep only the commands whose keys
//! differ from the defaults.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use eframe::egui::{self, Key};

/// Something the user can give a shortcut to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Command {
    QuickConnect,
    NewProfile,
    Reconnect,
    RenameTerminal,
    HideTerminal,
    Sessions,
    Close,
    ToggleLog,
    ToggleRecording,
    SaveOutput,
    SaveAllOutput,
    ShowLogs,
    OpenLogFolder,
    DuplicateTab,
    SplitRight,
    SplitDown,
    Broadcast,
    BroadcastOff,
    BroadcastTab,
    BroadcastAll,
    Quit,
    Copy,
    Paste,
    SelectAll,
    SelectOutput,
    CopyLastOutput,
    Find,
    FindNext,
    FindPrevious,
    Palette,
    KeyBindings,
    ToggleSidePane,
    FullScreen,
    ToggleMenuBar,
    TestPattern,
    ShowSessions,
    ShowFiles,
    ShowForwards,
    ShowSettings,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ZoomForAll,
    NextTab,
    PreviousTab,
    FocusLeft,
    FocusRight,
    FocusUp,
    FocusDown,
    PreviousPrompt,
    NextPrompt,
    ShowShortcuts,
    About,
}

/// A command's place in the table.
pub struct CommandInfo {
    /// Stable name, used in the settings file.
    pub id: &'static str,
    /// What it does, as the palette and the editor show it.
    pub title: &'static str,
    /// The menu it lives in.
    pub menu: &'static str,
}

impl Command {
    /// Every command, in menu order.
    pub const ALL: &'static [Command] = &[
        Command::QuickConnect,
        Command::NewProfile,
        Command::Reconnect,
        Command::RenameTerminal,
        Command::HideTerminal,
        Command::Sessions,
        Command::Close,
        Command::ToggleLog,
        Command::ToggleRecording,
        Command::SaveOutput,
        Command::SaveAllOutput,
        Command::ShowLogs,
        Command::OpenLogFolder,
        Command::DuplicateTab,
        Command::SplitRight,
        Command::SplitDown,
        Command::Broadcast,
        Command::BroadcastOff,
        Command::BroadcastTab,
        Command::BroadcastAll,
        Command::Quit,
        Command::Copy,
        Command::Paste,
        Command::SelectAll,
        Command::SelectOutput,
        Command::CopyLastOutput,
        Command::Find,
        Command::FindNext,
        Command::FindPrevious,
        Command::Palette,
        Command::KeyBindings,
        Command::ToggleSidePane,
        Command::FullScreen,
        Command::ToggleMenuBar,
        Command::TestPattern,
        Command::ShowSessions,
        Command::ShowFiles,
        Command::ShowForwards,
        Command::ShowSettings,
        Command::ZoomIn,
        Command::ZoomOut,
        Command::ZoomReset,
        Command::ZoomForAll,
        Command::NextTab,
        Command::PreviousTab,
        Command::FocusLeft,
        Command::FocusRight,
        Command::FocusUp,
        Command::FocusDown,
        Command::PreviousPrompt,
        Command::NextPrompt,
        Command::ShowShortcuts,
        Command::About,
    ];

    /// Its name, title and menu.
    #[must_use]
    pub fn info(self) -> CommandInfo {
        let (id, title, menu) = match self {
            Command::QuickConnect => ("quick-connect", "Quick connect…", "Session"),
            Command::NewProfile => ("new-session", "New saved session…", "Session"),
            Command::Reconnect => ("reconnect", "Reconnect", "Session"),
            Command::RenameTerminal => ("rename", "Rename terminal…", "Session"),
            Command::HideTerminal => ("hide", "Hide terminal", "Session"),
            Command::Sessions => ("sessions", "Session manager", "Session"),
            Command::Close => ("close", "Close pane or tab", "Session"),
            Command::ToggleLog => ("toggle-log", "Start or stop logging", "Session"),
            Command::ToggleRecording => (
                "toggle-recording",
                "Record this terminal, or stop",
                "Session",
            ),
            Command::SaveOutput => (
                "save-output",
                "Save this terminal's output to a log",
                "Session",
            ),
            Command::SaveAllOutput => (
                "save-all-output",
                "Save output of all terminals to logs",
                "Session",
            ),
            Command::ShowLogs => ("show-logs", "Logs and recordings", "Session"),
            Command::OpenLogFolder => ("open-log-folder", "Open log folder", "Session"),
            Command::DuplicateTab => ("duplicate-tab", "Duplicate tab", "Session"),
            Command::SplitRight => ("split-right", "Split right", "Session"),
            Command::SplitDown => ("split-down", "Split below", "Session"),
            Command::Broadcast => (
                "broadcast",
                "Broadcast input to this tab, or stop",
                "Session",
            ),
            Command::BroadcastOff => ("broadcast-off", "Broadcast input: off", "Session"),
            Command::BroadcastTab => (
                "broadcast-tab",
                "Broadcast input: terminals in this tab",
                "Session",
            ),
            Command::BroadcastAll => (
                "broadcast-all",
                "Broadcast input: all terminals in all tabs",
                "Session",
            ),
            Command::Quit => ("quit", "Quit", "Session"),
            Command::Copy => ("copy", "Copy", "Edit"),
            Command::Paste => ("paste", "Paste", "Edit"),
            Command::SelectAll => ("select-all", "Select all", "Edit"),
            Command::SelectOutput => ("select-output", "Select command output", "Edit"),
            Command::CopyLastOutput => ("copy-last-output", "Copy last command's output", "Edit"),
            Command::Find => ("find", "Find in scrollback", "Edit"),
            Command::FindNext => ("find-next", "Find older match", "Edit"),
            Command::FindPrevious => ("find-previous", "Find newer match", "Edit"),
            Command::Palette => ("command-palette", "Command palette", "Edit"),
            Command::KeyBindings => ("key-bindings", "Key bindings…", "Edit"),
            Command::ToggleSidePane => ("side-pane", "Show or hide the side pane", "View"),
            Command::FullScreen => ("full-screen", "Full screen", "View"),
            Command::ToggleMenuBar => ("menu-bar", "Show or hide the menu bar", "View"),
            Command::TestPattern => ("test-pattern", "Test pattern", "Help"),
            Command::ShowSessions => ("show-sessions", "Sessions", "View"),
            Command::ShowFiles => ("show-files", "Files (SFTP)", "View"),
            Command::ShowForwards => ("show-forwards", "Port forwards", "View"),
            Command::ShowSettings => ("show-settings", "Settings", "View"),
            Command::ZoomIn => ("zoom-in", "Larger font (this terminal)", "View"),
            Command::ZoomOut => ("zoom-out", "Smaller font (this terminal)", "View"),
            Command::ZoomReset => ("zoom-reset", "Default font size (this terminal)", "View"),
            Command::ZoomForAll => ("zoom-for-all", "Use this font size everywhere", "View"),
            Command::NextTab => ("next-tab", "Next tab", "View"),
            Command::PreviousTab => ("previous-tab", "Previous tab", "View"),
            Command::FocusLeft => ("focus-left", "Pane to the left (split tabs)", "View"),
            Command::FocusRight => ("focus-right", "Pane to the right (split tabs)", "View"),
            Command::FocusUp => ("focus-up", "Pane above (split tabs)", "View"),
            Command::FocusDown => ("focus-down", "Pane below (split tabs)", "View"),
            Command::PreviousPrompt => ("previous-command", "Previous command", "View"),
            Command::NextPrompt => ("next-command", "Next command", "View"),
            Command::ShowShortcuts => ("shortcuts", "Keyboard shortcuts", "Help"),
            Command::About => ("about", "About FeroShell", "Help"),
        };
        CommandInfo { id, title, menu }
    }

    /// The command with this stable name.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Command> {
        Command::ALL.iter().copied().find(|c| c.info().id == id)
    }

    /// Its keys out of the box. `mac` picks the macOS keys (⌘ where the
    /// others use Ctrl+Shift).
    #[must_use]
    pub fn defaults(self, mac: bool) -> Vec<Chord> {
        let app = |k: Key| Chord::app(k, mac);
        match self {
            Command::QuickConnect => vec![app(Key::T)],
            Command::NewProfile => vec![app(Key::N)],
            Command::Reconnect => vec![app(Key::R)],
            // No default: F2 belongs to programs (mc, htop).
            Command::RenameTerminal => vec![],
            // ⌘H and ⌘S are taken on macOS: with ⇧ there.
            Command::HideTerminal | Command::Sessions => {
                let key = if self == Command::HideTerminal {
                    Key::H
                } else {
                    Key::S
                };
                vec![if mac {
                    Chord::new(
                        Mods {
                            cmd: true,
                            shift: true,
                            ..Mods::NONE
                        },
                        key,
                    )
                } else {
                    app(key)
                }]
            }
            Command::Close => vec![app(Key::W)],
            Command::ToggleLog => vec![app(Key::L)],
            Command::DuplicateTab => vec![app(Key::D)],
            Command::SplitRight => vec![app(Key::E)],
            Command::SplitDown => vec![app(Key::O)],
            Command::Broadcast => vec![app(Key::I)],
            Command::Quit if mac => vec![app(Key::Q)],
            Command::Copy => vec![app(Key::C)],
            Command::Paste => vec![app(Key::V)],
            Command::SelectAll => vec![app(Key::A)],
            Command::Find => vec![app(Key::F)],
            Command::Palette => vec![app(Key::K)],
            Command::KeyBindings => vec![app(Key::J)],
            Command::ToggleSidePane => vec![app(Key::B)],
            // F11; ⌃⌘F on macOS, its own full-screen key.
            Command::FullScreen if mac => vec![Chord::new(
                Mods {
                    ctrl: true,
                    cmd: true,
                    ..Mods::NONE
                },
                Key::F,
            )],
            Command::FullScreen => vec![Chord::new(Mods::NONE, Key::F11)],
            // ⌘M minimizes on macOS: ⇧⌘M there.
            Command::ToggleMenuBar if mac => vec![Chord::new(
                Mods {
                    cmd: true,
                    shift: true,
                    ..Mods::NONE
                },
                Key::M,
            )],
            Command::ToggleMenuBar => vec![app(Key::M)],
            Command::TestPattern => vec![],
            Command::ShowFiles => vec![app(Key::U)],
            Command::ShowForwards => vec![app(Key::P)],
            Command::ZoomIn => vec![app(Key::Plus), app(Key::Equals)],
            Command::ZoomOut => vec![app(Key::Minus)],
            Command::ZoomReset => vec![app(Key::Num0)],
            Command::NextTab => vec![Chord::new(Mods::CTRL, Key::Tab)],
            Command::PreviousTab => vec![Chord::new(Mods::CTRL_SHIFT, Key::Tab)],
            Command::FocusLeft => vec![Chord::pane(Key::ArrowLeft, mac)],
            Command::FocusRight => vec![Chord::pane(Key::ArrowRight, mac)],
            Command::FocusUp => vec![Chord::pane(Key::ArrowUp, mac)],
            Command::FocusDown => vec![Chord::pane(Key::ArrowDown, mac)],
            Command::PreviousPrompt => vec![app(Key::PageUp)],
            Command::NextPrompt => vec![app(Key::PageDown)],
            _ => Vec::new(),
        }
    }

    /// Commands whose keys only count in some states (the rest of the
    /// time they belong to the terminal).
    #[must_use]
    pub fn only_in_splits(self) -> bool {
        matches!(
            self,
            Command::FocusLeft | Command::FocusRight | Command::FocusUp | Command::FocusDown
        )
    }
}

/// Modifier keys of a shortcut, as pressed (Cmd is the macOS ⌘ key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
#[allow(clippy::struct_excessive_bools)]
pub struct Mods {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub cmd: bool,
}

impl Mods {
    pub const NONE: Mods = Mods {
        ctrl: false,
        alt: false,
        shift: false,
        cmd: false,
    };
    pub const CTRL: Mods = Mods {
        ctrl: true,
        ..Mods::NONE
    };
    pub const CTRL_SHIFT: Mods = Mods {
        ctrl: true,
        shift: true,
        ..Mods::NONE
    };
    pub const CMD: Mods = Mods {
        cmd: true,
        ..Mods::NONE
    };

    /// From what egui reports.
    #[must_use]
    pub fn from_egui(m: egui::Modifiers) -> Self {
        Self {
            ctrl: m.ctrl,
            alt: m.alt,
            shift: m.shift,
            cmd: m.mac_cmd,
        }
    }

    fn is_empty(self) -> bool {
        self == Mods::NONE
    }
}

/// A key with its modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chord {
    pub mods: Mods,
    pub key: Key,
}

impl Chord {
    #[must_use]
    pub fn new(mods: Mods, key: Key) -> Self {
        Self { mods, key }
    }

    /// The application keys: Ctrl+Shift+key, ⌘key on macOS.
    #[must_use]
    pub fn app(key: Key, mac: bool) -> Self {
        Self::new(if mac { Mods::CMD } else { Mods::CTRL_SHIFT }, key)
    }

    /// Moving between panes: Ctrl+Shift+arrow, ⌘⌥arrow on macOS.
    #[must_use]
    pub fn pane(key: Key, mac: bool) -> Self {
        let mods = if mac {
            Mods {
                cmd: true,
                alt: true,
                ..Mods::NONE
            }
        } else {
            Mods::CTRL_SHIFT
        };
        Self::new(mods, key)
    }

    /// How menus and lists show it: `Ctrl+Shift+F`, `⌘⇧F` on macOS.
    #[must_use]
    pub fn label(self, mac: bool) -> String {
        let key = key_label(self.key);
        if mac {
            let mut s = String::new();
            if self.mods.ctrl {
                s.push('⌃');
            }
            if self.mods.alt {
                s.push('⌥');
            }
            if self.mods.shift {
                s.push('⇧');
            }
            if self.mods.cmd {
                s.push('⌘');
            }
            s + &key
        } else {
            let mut parts = Vec::new();
            if self.mods.ctrl {
                parts.push("Ctrl");
            }
            if self.mods.alt {
                parts.push("Alt");
            }
            if self.mods.shift {
                parts.push("Shift");
            }
            if self.mods.cmd {
                parts.push("Super");
            }
            parts.push(&key);
            parts.join("+")
        }
    }

    /// Whether a terminal program would get this key otherwise, so taking
    /// it needs a yes first: Ctrl+key and Alt+key, the keys shells, editors
    /// and tmux use (Ctrl+C, Ctrl+R, Alt+B …).
    #[must_use]
    pub fn used_by_terminal_programs(self) -> bool {
        let m = self.mods;
        !m.cmd && ((m.ctrl && !m.shift) || (m.alt && !m.ctrl))
    }

    /// Whether this would stop plain typing (a key without Ctrl, Alt or
    /// ⌘, other than the function keys). These are refused.
    #[must_use]
    pub fn stops_typing(self) -> bool {
        let m = self.mods;
        !(m.ctrl || m.alt || m.cmd) && !is_function_key(self.key)
    }
}

/// The settings file form: `Ctrl+Shift+F` (`Cmd` for ⌘), whatever the
/// system, so a file can move between machines.
impl fmt::Display for Chord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<&str> = Vec::new();
        if self.mods.ctrl {
            parts.push("Ctrl");
        }
        if self.mods.alt {
            parts.push("Alt");
        }
        if self.mods.shift {
            parts.push("Shift");
        }
        if self.mods.cmd {
            parts.push("Cmd");
        }
        parts.push(self.key.name());
        f.write_str(&parts.join("+"))
    }
}

impl std::str::FromStr for Chord {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut mods = Mods::NONE;
        // The key is the last part; `Ctrl+Shift++` names the Plus key.
        let (head, key) = match s.strip_suffix("++") {
            Some(h) => (h, "+"),
            None => s.rsplit_once('+').unwrap_or(("", s)),
        };
        for part in head.split('+').filter(|p| !p.is_empty()) {
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => mods.ctrl = true,
                "alt" | "option" | "opt" => mods.alt = true,
                "shift" => mods.shift = true,
                "cmd" | "command" | "super" | "meta" => mods.cmd = true,
                other => return Err(format!("unknown modifier {other:?} in {s:?}")),
            }
        }
        let key = Key::from_name(key)
            .or_else(|| Key::from_name(&key.to_ascii_uppercase()))
            .ok_or_else(|| format!("unknown key {key:?} in {s:?}"))?;
        Ok(Chord { mods, key })
    }
}

fn is_function_key(k: Key) -> bool {
    use Key::{F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12};
    matches!(
        k,
        F1 | F2 | F3 | F4 | F5 | F6 | F7 | F8 | F9 | F10 | F11 | F12
    )
}

fn key_label(k: Key) -> String {
    match k {
        // Words, as "Ctrl+Shift++" is hard to read.
        Key::Plus => "Plus".into(),
        Key::Equals => "=".into(),
        Key::Minus => "Minus".into(),
        Key::ArrowLeft => "←".into(),
        Key::ArrowRight => "→".into(),
        Key::ArrowUp => "↑".into(),
        Key::ArrowDown => "↓".into(),
        Key::Num0 => "0".into(),
        Key::Num1 => "1".into(),
        Key::Num2 => "2".into(),
        Key::Num3 => "3".into(),
        Key::Num4 => "4".into(),
        Key::Num5 => "5".into(),
        Key::Num6 => "6".into(),
        Key::Num7 => "7".into(),
        Key::Num8 => "8".into(),
        Key::Num9 => "9".into(),
        other => other.name().to_owned(),
    }
}

/// The keys in use: the defaults with the user's changes on top.
#[derive(Debug, Clone)]
pub struct Keymap {
    mac: bool,
    keys: HashMap<Command, Vec<Chord>>,
}

/// What the settings keep: command id → its keys, only where they differ
/// from the defaults (an empty list: no keys).
pub type KeyOverrides = BTreeMap<String, Vec<String>>;

impl Keymap {
    #[must_use]
    pub fn defaults_for(mac: bool) -> Self {
        Self {
            mac,
            keys: Command::ALL.iter().map(|c| (*c, c.defaults(mac))).collect(),
        }
    }

    /// The defaults with `overrides` applied. Unknown commands and keys
    /// are skipped and listed in the second value.
    #[must_use]
    pub fn with_overrides(overrides: &KeyOverrides) -> (Self, Vec<String>) {
        Self::with_overrides_for(cfg!(target_os = "macos"), overrides)
    }

    #[must_use]
    pub fn with_overrides_for(mac: bool, overrides: &KeyOverrides) -> (Self, Vec<String>) {
        let mut map = Self::defaults_for(mac);
        let mut problems = Vec::new();
        for (id, chords) in overrides {
            let Some(cmd) = Command::from_id(id) else {
                problems.push(format!("unknown command {id:?}"));
                continue;
            };
            let mut list = Vec::new();
            for c in chords {
                match c.parse::<Chord>() {
                    Ok(ch) if !list.contains(&ch) => list.push(ch),
                    Ok(_) => {}
                    Err(e) => problems.push(e),
                }
            }
            map.keys.insert(cmd, list);
        }
        (map, problems)
    }

    /// What to keep in the settings: the commands that differ.
    #[must_use]
    pub fn overrides(&self) -> KeyOverrides {
        Command::ALL
            .iter()
            .filter(|c| self.chords(**c) != c.defaults(self.mac).as_slice())
            .map(|c| {
                (
                    c.info().id.to_owned(),
                    self.chords(*c).iter().map(ToString::to_string).collect(),
                )
            })
            .collect()
    }

    /// Whether this is the macOS keymap.
    #[must_use]
    pub fn mac(&self) -> bool {
        self.mac
    }

    /// The keys of `cmd`.
    #[must_use]
    pub fn chords(&self, cmd: Command) -> &[Chord] {
        self.keys.get(&cmd).map_or(&[], Vec::as_slice)
    }

    /// The keys of `cmd` as menus show them (the same text as the palette
    /// and the editor), or `None` without a key.
    #[must_use]
    pub fn label(&self, cmd: Command) -> Option<String> {
        let all = self.labels(cmd);
        (!all.is_empty()).then_some(all)
    }

    /// All keys of `cmd`, joined, as lists show them.
    #[must_use]
    pub fn labels(&self, cmd: Command) -> String {
        self.chords(cmd)
            .iter()
            .map(|c| c.label(self.mac))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The command `chord` belongs to, if any.
    #[must_use]
    pub fn command_for(&self, chord: Chord) -> Option<Command> {
        Command::ALL
            .iter()
            .copied()
            .find(|c| self.chords(*c).contains(&chord))
    }

    /// Give `chord` to `cmd` (taking it from any other command); returns
    /// the command it was taken from.
    pub fn add(&mut self, cmd: Command, chord: Chord) -> Option<Command> {
        let from = self.command_for(chord).filter(|c| *c != cmd);
        if let Some(other) = from
            && let Some(list) = self.keys.get_mut(&other)
        {
            list.retain(|c| *c != chord);
        }
        let list = self.keys.entry(cmd).or_default();
        if !list.contains(&chord) {
            list.push(chord);
        }
        from
    }

    /// Take `chord` away from `cmd`.
    pub fn remove(&mut self, cmd: Command, chord: Chord) {
        if let Some(list) = self.keys.get_mut(&cmd) {
            list.retain(|c| *c != chord);
        }
    }

    /// Put `cmd` back to its default keys (taking them from others).
    pub fn reset(&mut self, cmd: Command) {
        self.keys.insert(cmd, Vec::new());
        for chord in cmd.defaults(self.mac) {
            self.add(cmd, chord);
        }
    }

    /// The commands whose keys were pressed in this frame, in order.
    /// Their key events are taken out, so the terminal does not see them.
    /// `in_split`: the pane keys count (otherwise the arrows go to the
    /// terminal). Commands `wanted` turns down keep their key event.
    pub fn take_pressed(
        &self,
        ctx: &egui::Context,
        in_split: bool,
        wanted: impl Fn(Command) -> bool,
    ) -> Vec<Command> {
        let mut out = Vec::new();
        ctx.input_mut(|i| {
            i.events.retain(|e| {
                let egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } = e
                else {
                    return true;
                };
                let chord = Chord::new(Mods::from_egui(*modifiers), *key);
                if chord.mods.is_empty() && !is_function_key(*key) {
                    return true;
                }
                match self.command_for(chord) {
                    Some(c) if c.only_in_splits() && !in_split => true,
                    Some(c) if !wanted(c) => true,
                    Some(c) => {
                        out.push(c);
                        false
                    }
                    None => true,
                }
            });
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_has_a_unique_id_and_round_trips() {
        let mut ids: Vec<&str> = Command::ALL.iter().map(|c| c.info().id).collect();
        let n = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate ids");
        for c in Command::ALL {
            assert_eq!(Command::from_id(c.info().id), Some(*c));
        }
    }

    #[test]
    fn defaults_do_not_clash() {
        for mac in [false, true] {
            let mut seen = HashMap::new();
            for c in Command::ALL {
                for chord in c.defaults(mac) {
                    if let Some(other) = seen.insert(chord, *c) {
                        panic!("{chord} on both {other:?} and {c:?} (mac {mac})");
                    }
                    assert!(!chord.stops_typing(), "{chord} stops typing");
                }
            }
        }
    }

    #[test]
    fn chords_print_and_parse() {
        let c = Chord::app(Key::F, false);
        assert_eq!(c.to_string(), "Ctrl+Shift+F");
        assert_eq!(c.label(false), "Ctrl+Shift+F");
        assert_eq!("Ctrl+Shift+F".parse::<Chord>().unwrap(), c);
        assert_eq!("ctrl+shift+f".parse::<Chord>().unwrap(), c);
        let m = Chord::app(Key::K, true);
        assert_eq!(m.to_string(), "Cmd+K");
        assert_eq!(m.label(true), "⌘K");
        let plus = Chord::app(Key::Plus, false);
        assert_eq!(plus.to_string().parse::<Chord>().unwrap(), plus);
        assert_eq!("Ctrl+Shift++".parse::<Chord>().unwrap(), plus);
        assert_eq!(
            "Alt+ArrowLeft".parse::<Chord>().unwrap().label(false),
            "Alt+←"
        );
        assert!("Hyper+F".parse::<Chord>().is_err());
        assert!("Ctrl+Nonsense".parse::<Chord>().is_err());
    }

    #[test]
    fn which_keys_are_risky() {
        let ctrl_c = Chord::new(Mods::CTRL, Key::C);
        assert!(ctrl_c.used_by_terminal_programs());
        let alt_b = Chord::new(
            Mods {
                alt: true,
                ..Mods::NONE
            },
            Key::B,
        );
        assert!(alt_b.used_by_terminal_programs());
        assert!(!Chord::app(Key::F, false).used_by_terminal_programs());
        assert!(!Chord::app(Key::F, true).used_by_terminal_programs());
        assert!(Chord::new(Mods::NONE, Key::A).stops_typing());
        let shift_a = Chord::new(
            Mods {
                shift: true,
                ..Mods::NONE
            },
            Key::A,
        );
        assert!(shift_a.stops_typing());
        assert!(!Chord::new(Mods::NONE, Key::F5).stops_typing());
    }

    #[test]
    fn overrides_round_trip_and_move_keys() {
        let mut map = Keymap::defaults_for(false);
        assert!(map.overrides().is_empty());
        // Give Ctrl+Shift+F to the palette: it leaves Find.
        let taken = map.add(Command::Palette, Chord::app(Key::F, false));
        assert_eq!(taken, Some(Command::Find));
        assert!(map.chords(Command::Find).is_empty());
        let saved = map.overrides();
        assert_eq!(saved["find"], Vec::<String>::new());
        assert_eq!(saved["command-palette"], ["Ctrl+Shift+K", "Ctrl+Shift+F"]);
        let (back, problems) = Keymap::with_overrides_for(false, &saved);
        assert!(problems.is_empty());
        assert_eq!(
            back.label(Command::Palette).unwrap(),
            "Ctrl+Shift+K, Ctrl+Shift+F"
        );
        assert_eq!(back.label(Command::Find), None);
        assert_eq!(
            back.command_for(Chord::app(Key::F, false)),
            Some(Command::Palette)
        );
        // Reset brings Find's key back.
        let mut back = back;
        back.reset(Command::Find);
        assert_eq!(
            back.command_for(Chord::app(Key::F, false)),
            Some(Command::Find)
        );
        // Broken entries are reported, not fatal.
        let mut bad = KeyOverrides::new();
        bad.insert("no-such".into(), vec![]);
        bad.insert("find".into(), vec!["Ctrl+Bogus".into()]);
        let (_, problems) = Keymap::with_overrides_for(false, &bad);
        assert_eq!(problems.len(), 2);
    }
}
