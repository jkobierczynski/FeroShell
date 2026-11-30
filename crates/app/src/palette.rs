// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The command palette (Ctrl+Shift+K): one search box over every menu
//! action, saved session and `~/.ssh/config` host.
//!
//! Matching is fuzzy: the letters typed must appear in order, not next to
//! each other (`splr` finds *Split right*), and a match scores higher for
//! letters at the start of words and in a row. The last picks come first.

use eframe::egui;

use crate::keys::{Chord, Command, Keymap, Mods};

/// How many recent picks are kept.
pub const RECENT: usize = 20;

/// What an entry does when picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Run a command.
    Command(Command),
    /// Connect a saved session (by id).
    Session(String),
    /// Connect a host from `~/.ssh/config` (by profile id).
    Host(String),
    /// Open a workspace (by name).
    Workspace(String),
}

impl Target {
    /// The key the recent list keeps.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Target::Command(c) => format!("cmd:{}", c.info().id),
            Target::Session(id) => format!("session:{id}"),
            Target::Host(id) => format!("host:{id}"),
            Target::Workspace(name) => format!("workspace:{name}"),
        }
    }
}

/// A line of the palette.
#[derive(Debug, Clone)]
pub struct Entry {
    pub target: Target,
    /// What it is called.
    pub title: String,
    /// Where it lives or what it reaches, shown dimmed (also searched).
    pub detail: String,
    /// The shortcut, if any (also searched).
    pub keys: String,
}

impl Entry {
    /// The table's middle column: a command's shortcut, else what it
    /// reaches (a connection's destination).
    #[must_use]
    pub fn shortcut_or_details(&self) -> &str {
        match self.target {
            Target::Command(_) => &self.keys,
            _ => &self.detail,
        }
    }

    /// Where it comes from: a command's menu, the connection manager,
    /// `~/.ssh/config`, the workspaces.
    #[must_use]
    pub fn from(&self) -> &str {
        match self.target {
            Target::Command(_) => &self.detail,
            Target::Session(_) => "Connections",
            Target::Host(_) => "~/.ssh/config",
            Target::Workspace(_) => "Workspaces",
        }
    }
}

/// Score `needle` against `hay`: `None` if the letters are not all there
/// in order; higher is better.
#[must_use]
pub fn fuzzy(needle: &str, hay: &str) -> Option<i32> {
    let needle: Vec<char> = needle
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    if needle.is_empty() {
        return Some(0);
    }
    let hay: Vec<char> = hay.chars().collect();
    let lower: Vec<char> = hay.iter().flat_map(|c| c.to_lowercase()).collect();
    // Lowercasing can change the length (rare); fall back to plain ASCII
    // folding then.
    let lower = if lower.len() == hay.len() {
        lower
    } else {
        hay.iter().map(char::to_ascii_lowercase).collect()
    };
    let mut score = 0;
    let mut at = 0;
    let mut last: Option<usize> = None;
    for n in needle {
        let i = (at..lower.len()).find(|&i| lower[i] == n)?;
        let word_start = i == 0 || !hay[i - 1].is_alphanumeric();
        score += 1;
        if word_start {
            score += 6;
        }
        if last.is_some_and(|l| l + 1 == i) {
            score += 10;
        }
        if i == 0 {
            score += 3;
        }
        last = Some(i);
        at = i + 1;
    }
    // Shorter texts win a tie.
    Some(score * 4 - i32::try_from(hay.len() / 8).unwrap_or(0))
}

/// The entries matching `query`, best first. Recent picks come first when
/// the query is empty, and get a boost otherwise.
#[must_use]
pub fn rank<'a>(entries: &'a [Entry], query: &str, recent: &[String]) -> Vec<&'a Entry> {
    let recency = |e: &Entry| recent.iter().position(|r| *r == e.target.key());
    let mut scored: Vec<(i32, usize, &Entry)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let best = [
                fuzzy(query, &e.title),
                fuzzy(query, &e.detail).map(|s| s / 2),
                fuzzy(query, &e.keys).map(|s| s / 2),
            ]
            .into_iter()
            .flatten()
            .max()?;
            let boost = recency(e).map_or(0, |r| 40 - i32::try_from(r).unwrap_or(40).min(40));
            Some((best + boost, i, e))
        })
        .collect();
    if query.trim().is_empty() {
        // Recent first in their order, then everything in table order.
        scored.sort_by_key(|(_, i, e)| (recency(e).unwrap_or(usize::MAX), *i));
    } else {
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    }
    scored.into_iter().map(|(_, _, e)| e).collect()
}

/// Put `key` at the front of the recent list.
pub fn remember(recent: &mut Vec<String>, key: String) {
    recent.retain(|r| *r != key);
    recent.insert(0, key);
    recent.truncate(RECENT);
}

/// The palette while it is open.
#[derive(Debug)]
pub struct PaletteState {
    pub query: String,
    pub entries: Vec<Entry>,
    selected: usize,
    focus: bool,
}

impl PaletteState {
    /// How many entries the search keeps.
    #[must_use]
    pub fn count(&self, recent: &[String]) -> usize {
        rank(&self.entries, &self.query, recent).len()
    }

    /// Draw it as a tool of the side pane, as FeroSSH's: the search line,
    /// the entries as a table (Name · Shortcut or details · From), and Run
    /// and Close along the bottom. `Some(Some(target))`: run that;
    /// `Some(None)`: closed.
    pub fn show_in(&mut self, ui: &mut egui::Ui, recent: &[String]) -> Option<Option<Target>> {
        use crate::toolpane::{self, Column};
        const COLUMNS: [Column; 3] = [
            Column::grows("Name", 230.0),
            Column::grows("Shortcut or details", 140.0),
            Column::fixed("From", 90.0),
        ];
        let mut result = None;
        let r = ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .id(egui::Id::unique("palette-query"))
                .hint_text("Type an action, connection or workspace")
                .desired_width(f32::INFINITY),
        );
        if self.focus {
            r.request_focus();
            self.focus = false;
        }
        if r.changed() {
            self.selected = 0;
        }
        let shown = rank(&self.entries, &self.query, recent);
        let mut moved = false;
        if r.has_focus() {
            let (up, down, page_up, page_down, enter, escape) = ui.input_mut(|i| {
                (
                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                    i.consume_key(egui::Modifiers::NONE, egui::Key::PageUp),
                    i.consume_key(egui::Modifiers::NONE, egui::Key::PageDown),
                    i.key_pressed(egui::Key::Enter),
                    i.key_pressed(egui::Key::Escape),
                )
            });
            let last = shown.len().saturating_sub(1);
            if down {
                self.selected = (self.selected + 1).min(last);
            }
            if page_down {
                self.selected = (self.selected + 10).min(last);
            }
            if up {
                self.selected = self.selected.saturating_sub(1);
            }
            if page_up {
                self.selected = self.selected.saturating_sub(10);
            }
            moved = up || down || page_up || page_down;
            // Escape clears the search, then closes.
            if escape {
                if self.query.is_empty() {
                    result = Some(None);
                } else {
                    self.query.clear();
                    self.focus = true;
                }
            } else if enter {
                if let Some(e) = shown.get(self.selected) {
                    result = Some(Some(e.target.clone()));
                } else {
                    self.focus = true;
                }
            }
        } else if r.lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter))
            && let Some(e) = shown.get(self.selected)
        {
            result = Some(Some(e.target.clone()));
        }
        self.selected = self.selected.min(shown.len().saturating_sub(1));
        ui.add_space(4.0);
        let picked = toolpane::list(ui, |ui| {
            let x = toolpane::header(ui, &COLUMNS);
            let mut out = None;
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, e) in shown.iter().enumerate() {
                        let selected = i == self.selected;
                        let cells = vec![
                            egui::RichText::new(&e.title),
                            egui::RichText::new(e.shortcut_or_details()).weak(),
                            egui::RichText::new(e.from()).weak(),
                        ];
                        #[allow(clippy::cast_possible_truncation)]
                        let resp = toolpane::row(ui, i as u64, &x, cells, selected);
                        if selected && moved {
                            resp.scroll_to_me(None);
                        }
                        if resp.clicked() {
                            self.selected = i;
                            self.focus = true;
                        }
                        if resp.double_clicked() {
                            out = Some(Some(e.target.clone()));
                        }
                    }
                    if shown.is_empty() {
                        ui.add_space(6.0);
                        ui.weak("  Nothing matches");
                    }
                    toolpane::rest(ui, &x);
                });
            out
        });
        let chosen = shown.get(self.selected).map(|e| e.target.clone());
        toolpane::buttons(ui, |ui| {
            if ui
                .add_enabled(chosen.is_some(), egui::Button::new("Run"))
                .clicked()
            {
                result = Some(chosen.clone());
            }
            if ui.button("Close").clicked() {
                result = Some(None);
            }
        });
        picked.or(result)
    }

    #[must_use]
    pub fn new(entries: Vec<Entry>) -> Self {
        Self {
            query: String::new(),
            entries,
            selected: 0,
            focus: true,
        }
    }
}

/// What the key bindings editor is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    /// The next key pressed goes to this command.
    Key(Command),
    /// A yes to give a key terminal programs use (or one taken from
    /// another command) to this command.
    Confirm(Command, Chord),
}

/// The key bindings editor.
#[derive(Debug, Default)]
pub struct KeyEditor {
    filter: String,
    waiting: Option<Waiting>,
    message: Option<String>,
    /// The action selected in the table.
    selected: Option<Command>,
}

/// What the editor changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorOutcome {
    /// The keymap changed (save it).
    Changed,
    Close,
}

impl KeyEditor {
    /// Draw it, changing `keymap` as the user asks.
    pub fn show(&mut self, ctx: &egui::Context, keymap: &mut Keymap) -> Option<EditorOutcome> {
        let mut outcome = None;
        // A key being captured: take it before anything else sees it.
        if let Some(Waiting::Key(cmd)) = self.waiting {
            let pressed = ctx.input_mut(|i| {
                let mut got = None;
                i.events.retain(|e| match e {
                    egui::Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                        ..
                    } if got.is_none() => {
                        got = Some(Chord::new(Mods::from_egui(*modifiers), *key));
                        false
                    }
                    _ => true,
                });
                got
            });
            if let Some(chord) = pressed {
                if chord.key == egui::Key::Escape && chord.mods == Mods::NONE {
                    self.waiting = None;
                    self.message = None;
                } else if chord.stops_typing() {
                    self.message = Some(format!(
                        "{} would stop you typing it in the terminal. Use Ctrl, Alt or {} with it, or a function key.",
                        chord.label(keymap.mac()),
                        if keymap.mac() { "⌘" } else { "Ctrl+Shift" }
                    ));
                } else {
                    let taken = keymap.command_for(chord).filter(|c| *c != cmd);
                    if chord.used_by_terminal_programs() || taken.is_some() {
                        self.waiting = Some(Waiting::Confirm(cmd, chord));
                        let mut why = Vec::new();
                        if chord.used_by_terminal_programs() {
                            why.push(format!(
                                "programs in the terminal use {} (shells, editors, tmux); FeroShell would take it from them",
                                chord.label(keymap.mac())
                            ));
                        }
                        if let Some(t) = taken {
                            why.push(format!(
                                "it is the key of \u{201c}{}\u{201d} now and moves here",
                                t.info().title
                            ));
                        }
                        self.message = Some(format!(
                            "Give {} to \u{201c}{}\u{201d}? {}.",
                            chord.label(keymap.mac()),
                            cmd.info().title,
                            why.join("; ")
                        ));
                    } else {
                        keymap.add(cmd, chord);
                        self.waiting = None;
                        self.message = None;
                        outcome = Some(EditorOutcome::Changed);
                    }
                }
            }
        }
        let modal = egui::Modal::new(egui::Id::unique("key-bindings")).show(ctx, |ui| {
            ui.set_width(700.0);
            ui.heading("Key bindings");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Search actions and keys")
                    .desired_width(f32::INFINITY),
            );
            if let Some(m) = &self.message {
                ui.label(egui::RichText::new(m).color(crate::ui_colours::on(ui, egui::Color32::from_rgb(0xe0, 0xa0, 0x40))));
            }
            if let Some(Waiting::Confirm(cmd, chord)) = self.waiting {
                ui.horizontal(|ui| {
                    if ui.button("Yes, use it").clicked() {
                        keymap.add(cmd, chord);
                        self.waiting = None;
                        self.message = None;
                        outcome = Some(EditorOutcome::Changed);
                    }
                    if ui.button("No").clicked() {
                        self.waiting = None;
                        self.message = None;
                    }
                });
            }
            ui.add_space(4.0);
            let needle = self.filter.to_lowercase();
            let shown: Vec<Command> = Command::ALL
                .iter()
                .copied()
                .filter(|c| {
                    needle.is_empty()
                        || c.info().title.to_lowercase().contains(&needle)
                        || keymap.labels(*c).to_lowercase().contains(&needle)
                        || c.info().menu.to_lowercase().contains(&needle)
                })
                .collect();
            if self.selected.is_none_or(|c| !shown.contains(&c)) {
                self.selected = shown.first().copied();
            }
            // FeroSSH's table: Action · Shortcut · Menu · Default.
            {
                use crate::toolpane::{self, Column};
                const COLUMNS: [Column; 4] = [
                    Column::grows("Action", 220.0),
                    Column::grows("Shortcut", 170.0),
                    Column::fixed("Menu", 80.0),
                    Column::grows("Default", 150.0),
                ];
                let x = toolpane::header(ui, &COLUMNS);
                egui::ScrollArea::vertical()
                    .max_height(380.0)
                    .min_scrolled_height(380.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (n, cmd) in shown.iter().enumerate() {
                            let info = cmd.info();
                            let now = keymap.labels(*cmd);
                            let default: Vec<String> = cmd
                                .defaults(keymap.mac())
                                .iter()
                                .map(|c| c.label(keymap.mac()))
                                .collect();
                            let changed =
                                keymap.chords(*cmd) != cmd.defaults(keymap.mac()).as_slice();
                            let mut shortcut = if self.waiting == Some(Waiting::Key(*cmd)) {
                                egui::RichText::new("Press a key… (Esc: cancel)").italics()
                            } else {
                                egui::RichText::new(now)
                            };
                            if changed {
                                shortcut = shortcut.strong();
                            }
                            let cells = vec![
                                egui::RichText::new(info.title),
                                shortcut,
                                egui::RichText::new(info.menu).weak(),
                                egui::RichText::new(default.join(", ")).weak(),
                            ];
                            #[allow(clippy::cast_possible_truncation)]
                            let r = toolpane::row(ui, n as u64, &x, cells, self.selected == Some(*cmd));
                            if r.clicked() {
                                self.selected = Some(*cmd);
                            }
                            if r.double_clicked() {
                                self.waiting = Some(Waiting::Key(*cmd));
                                self.message = None;
                            }
                        }
                        toolpane::rest(ui, &x);
                    });
            }
            ui.separator();
            let sel = self.selected;
            ui.horizontal(|ui| {
                ui.add_enabled_ui(sel.is_some(), |ui| {
                    if ui
                        .button("Add key…")
                        .on_hover_text("Press the new key next (double-click a row does the same)")
                        .clicked()
                        && let Some(c) = sel
                    {
                        self.waiting = Some(Waiting::Key(c));
                        self.message = None;
                    }
                    let keys: Vec<_> = sel.map(|c| keymap.chords(c).to_vec()).unwrap_or_default();
                    ui.add_enabled_ui(!keys.is_empty(), |ui| {
                        ui.menu_button("Remove key", |ui| {
                            for chord in keys {
                                if ui.button(chord.label(keymap.mac())).clicked()
                                    && let Some(c) = sel
                                {
                                    keymap.remove(c, chord);
                                    outcome = Some(EditorOutcome::Changed);
                                    ui.close();
                                }
                            }
                        });
                    });
                    let changed = sel.is_some_and(|c| {
                        keymap.chords(c) != c.defaults(keymap.mac()).as_slice()
                    });
                    if ui
                        .add_enabled(changed, egui::Button::new("Default"))
                        .clicked()
                        && let Some(c) = sel
                    {
                        keymap.reset(c);
                        outcome = Some(EditorOutcome::Changed);
                    }
                });
                if ui.button("Reset all").clicked() {
                    for c in Command::ALL {
                        keymap.reset(*c);
                    }
                    outcome = Some(EditorOutcome::Changed);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        outcome = Some(EditorOutcome::Close);
                    }
                });
            });
            ui.weak("Keys show the same in the menus, the command palette and here. Changes are saved at once.");
        });
        if modal.should_close() && self.waiting.is_none() && outcome.is_none() {
            outcome = Some(EditorOutcome::Close);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(c: Command, keys: &str) -> Entry {
        Entry {
            target: Target::Command(c),
            title: c.info().title.to_owned(),
            detail: c.info().menu.to_owned(),
            keys: keys.to_owned(),
        }
    }

    fn entries() -> Vec<Entry> {
        vec![
            cmd(Command::SplitRight, "Alt+Shift+="),
            cmd(Command::SplitDown, "Alt+Shift+-"),
            cmd(Command::Find, "Ctrl+Shift+F"),
            cmd(Command::ShowForwards, "Ctrl+Shift+P"),
            Entry {
                target: Target::Session("id1".into()),
                title: "core-switch".into(),
                detail: "admin@10.0.0.1".into(),
                keys: String::new(),
            },
            Entry {
                target: Target::Host("ssh-config:web".into()),
                title: "web".into(),
                detail: "~/.ssh/config · deploy@web.example.com".into(),
                keys: String::new(),
            },
        ]
    }

    fn titles(v: &[&Entry]) -> Vec<String> {
        v.iter().map(|e| e.title.clone()).collect()
    }

    #[test]
    fn letters_in_order_not_together() {
        assert!(fuzzy("splr", "Split right").is_some());
        assert!(fuzzy("rlps", "Split right").is_none());
        assert!(fuzzy("", "anything").is_some());
        // Word starts and runs score higher.
        assert!(fuzzy("sr", "Split right") > fuzzy("sr", "Shows dreams"));
        assert!(fuzzy("find", "Find in scrollback") > fuzzy("find", "Fold in dancing"));
    }

    #[test]
    fn ranking() {
        let e = entries();
        assert_eq!(titles(&rank(&e, "splr", &[]))[0], "Split right");
        assert_eq!(titles(&rank(&e, "spld", &[]))[0], "Split down");
        assert_eq!(titles(&rank(&e, "core", &[]))[0], "core-switch");
        // The detail and the keys are searched too.
        assert_eq!(titles(&rank(&e, "10.0.0", &[]))[0], "core-switch");
        assert_eq!(titles(&rank(&e, "deploy", &[]))[0], "web");
        assert_eq!(titles(&rank(&e, "ctrl+shift+p", &[]))[0], "Port forwards");
        assert!(rank(&e, "zzz", &[]).is_empty());
    }

    #[test]
    fn recent_picks_come_first() {
        let e = entries();
        let mut recent = Vec::new();
        remember(&mut recent, Target::Session("id1".into()).key());
        remember(&mut recent, Target::Command(Command::Find).key());
        let all = titles(&rank(&e, "", &recent));
        assert_eq!(all[..2], ["Find in scrollback", "core-switch"]);
        assert_eq!(all.len(), e.len());
        // "s" matches many; the recent session is boosted to the top.
        let s = titles(&rank(&e, "c", &recent));
        assert_eq!(s[0], "core-switch");
        // The list stays short and without repeats.
        for i in 0..30 {
            remember(&mut recent, format!("cmd:x{i}"));
        }
        remember(&mut recent, "cmd:x29".into());
        assert_eq!(recent.len(), RECENT);
        assert_eq!(recent.iter().filter(|r| *r == "cmd:x29").count(), 1);
    }
}
