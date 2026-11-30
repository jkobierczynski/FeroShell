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
    #[must_use]
    pub fn new(entries: Vec<Entry>) -> Self {
        Self {
            query: String::new(),
            entries,
            selected: 0,
            focus: true,
        }
    }

    /// Draw it. `Some(Some(target))`: picked; `Some(None)`: closed.
    pub fn show(&mut self, ctx: &egui::Context, recent: &[String]) -> Option<Option<Target>> {
        let mut result = None;
        let modal = egui::Modal::new(egui::Id::unique("command-palette")).show(ctx, |ui| {
            ui.set_width(520.0);
            // A fixed size, so the box does not jump as the list shrinks.
            ui.set_min_height(420.0);
            let field = egui::TextEdit::singleline(&mut self.query)
                .id(egui::Id::unique("palette-query"))
                .hint_text("Type an action, a session or a host")
                .desired_width(f32::INFINITY);
            let r = ui.add(field);
            if self.focus {
                r.request_focus();
                self.focus = false;
            }
            if r.changed() {
                self.selected = 0;
            }
            let shown = rank(&self.entries, &self.query, recent);
            let (up, down, enter, escape) = ui.input_mut(|i| {
                (
                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                    i.key_pressed(egui::Key::Enter),
                    i.key_pressed(egui::Key::Escape),
                )
            });
            if down && self.selected + 1 < shown.len() {
                self.selected += 1;
            }
            if up {
                self.selected = self.selected.saturating_sub(1);
            }
            self.selected = self.selected.min(shown.len().saturating_sub(1));
            if escape {
                result = Some(None);
            } else if enter {
                result = Some(shown.get(self.selected).map(|e| e.target.clone()));
                if result == Some(None) {
                    // Nothing matches: keep it open.
                    result = None;
                    self.focus = true;
                }
            }
            if !self.query.trim().is_empty() || !recent.is_empty() {
                ui.add_space(4.0);
            }
            egui::ScrollArea::vertical()
                .max_height(360.0)
                .show(ui, |ui| {
                    if shown.is_empty() {
                        ui.weak("Nothing matches");
                    }
                    for (i, e) in shown.iter().enumerate() {
                        let selected = i == self.selected;
                        let resp = ui
                            .horizontal(|ui| {
                                let mut title = egui::RichText::new(&e.title);
                                if selected {
                                    title = title.strong();
                                }
                                let label = ui.add(
                                    egui::Button::selectable(selected, title)
                                        .shortcut_text(e.keys.as_str()),
                                );
                                ui.weak(&e.detail);
                                label
                            })
                            .inner;
                        if selected && (down || up) {
                            resp.scroll_to_me(None);
                        }
                        if resp.clicked() {
                            result = Some(Some(e.target.clone()));
                        }
                    }
                });
            ui.add_space(4.0);
            ui.weak("↑↓ choose · Enter run · Esc close · letters in any order of words: splr finds Split right");
        });
        if modal.should_close() && result.is_none() {
            result = Some(None);
        }
        result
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
            ui.set_width(640.0);
            ui.heading("Key bindings");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Filter by action or key")
                        .desired_width(260.0),
                );
                if ui.button("Reset all").clicked() {
                    for c in Command::ALL {
                        keymap.reset(*c);
                    }
                    outcome = Some(EditorOutcome::Changed);
                }
            });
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
            ui.separator();
            let needle = self.filter.to_lowercase();
            egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                egui::Grid::new("keys-grid").num_columns(3).striped(true).show(ui, |ui| {
                    let mut menu = "";
                    for cmd in Command::ALL {
                        let info = cmd.info();
                        let labels = keymap.labels(*cmd);
                        if !needle.is_empty()
                            && !info.title.to_lowercase().contains(&needle)
                            && !labels.to_lowercase().contains(&needle)
                        {
                            continue;
                        }
                        if info.menu != menu {
                            menu = info.menu;
                            ui.label(egui::RichText::new(menu).strong());
                            ui.end_row();
                        }
                        ui.label(info.title);
                        ui.horizontal(|ui| {
                            for chord in keymap.chords(*cmd).to_vec() {
                                let b = ui
                                    .small_button(format!("{}  ×", chord.label(keymap.mac())))
                                    .on_hover_text("Click to remove this key");
                                if b.clicked() {
                                    keymap.remove(*cmd, chord);
                                    outcome = Some(EditorOutcome::Changed);
                                }
                            }
                            if self.waiting == Some(Waiting::Key(*cmd)) {
                                ui.label(egui::RichText::new("Press a key… (Esc: cancel)").italics());
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.small_button("Add key").clicked() {
                                self.waiting = Some(Waiting::Key(*cmd));
                                self.message = None;
                            }
                            if keymap.chords(*cmd) != cmd.defaults(keymap.mac()).as_slice()
                                && ui.small_button("Default").clicked()
                            {
                                keymap.reset(*cmd);
                                outcome = Some(EditorOutcome::Changed);
                            }
                        });
                        ui.end_row();
                    }
                });
            });
            ui.separator();
            ui.weak("Keys are shown the same in the menus, the command palette and here. Changes are saved at once.");
            if ui.button("Close").clicked() {
                outcome = Some(EditorOutcome::Close);
            }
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
