// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The session manager, a tool of the side pane (as in FeroSSH): every
//! terminal open right now, shown or hidden, with its tab and state. A
//! search line filters the list; Enter or a double-click shows a session;
//! Rename edits its name in place, in the list itself. The saved hosts are
//! the connection manager's (the first tool).
//!
//! The app builds the [`Row`]s on each draw, so the list is always the
//! live state; the manager keeps only the filter, the selection and the
//! name being edited.

use eframe::egui::{self, Color32, RichText};

/// The longest name a terminal may be given, in characters.
pub const MAX_NAME: usize = 64;

/// A name as typed, made fit to show: control characters dropped, spaces
/// trimmed, at most [`MAX_NAME`] characters. `None` when nothing is left,
/// which clears the name.
#[must_use]
pub fn clean_name(text: &str) -> Option<String> {
    let name: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Where a terminal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In the tab bar: tab `n` (from 1), `panes` panes in it.
    Tab { n: usize, panes: usize },
    /// Hidden (Session › Hide terminal).
    Hidden,
}

/// How the connection is doing, for the colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Up,
    Busy,
    Down,
    Off,
}

/// One terminal in the list.
#[derive(Debug, Clone)]
pub struct Row {
    pub id: u64,
    pub title: String,
    /// The user named it.
    pub named: bool,
    pub destination: String,
    /// What it runs over: SSH, tmux, a recording.
    pub kind: &'static str,
    pub place: Place,
    pub state: String,
    pub health: Health,
    /// Notes: shared connection, forwards, logging, tmux…
    pub notes: Vec<String>,
    /// The terminal with the keyboard.
    pub active: bool,
}

impl Row {
    fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        q.is_empty()
            || [&self.title, &self.destination, &self.state]
                .iter()
                .any(|s| s.to_lowercase().contains(&q))
            || self.notes.iter().any(|n| n.to_lowercase().contains(&q))
    }
}

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// Show it (and, if hidden, bring it back).
    Show(u64),
    /// Name it (`None`: back to the title the server or profile gives).
    Name(u64, Option<String>),
    Hide(u64),
    Close(u64),
}

/// The manager's own state.
#[derive(Debug, Default)]
pub struct Manager {
    filter: String,
    selected: Option<u64>,
    /// The terminal being renamed, the name as typed, and whether editing
    /// has just begun (then the field takes the keyboard, all selected).
    editing: Option<(u64, String, bool)>,
}

impl Manager {
    /// Select terminal `id` and edit its name in place.
    pub fn rename(&mut self, id: u64, now: &str) {
        self.selected = Some(id);
        self.editing = Some((id, now.to_owned(), true));
    }

    /// Select terminal `id` (the active one, when the tool opens).
    pub fn select(&mut self, id: Option<u64>) {
        if id.is_some() {
            self.selected = id;
        }
    }

    /// Draw the tool. Returns what was asked for, if anything.
    pub fn show(&mut self, ui: &mut egui::Ui, rows: &[Row]) -> Option<Pick> {
        let mut pick = None;
        let search = ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text("Search sessions")
                .desired_width(f32::INFINITY),
        );
        let shown: Vec<&Row> = rows.iter().filter(|r| r.matches(&self.filter)).collect();
        if self
            .selected
            .is_none_or(|s| !shown.iter().any(|r| r.id == s))
        {
            self.selected = shown
                .iter()
                .find(|r| r.active)
                .or(shown.first())
                .map(|r| r.id);
        }
        // Keys in the search line: arrows move, Enter shows, F2 renames,
        // Escape clears the search.
        if search.has_focus() && self.editing.is_none() {
            let (up, down, enter, f2, esc) = ui.input(|i| {
                (
                    i.key_pressed(egui::Key::ArrowUp),
                    i.key_pressed(egui::Key::ArrowDown),
                    i.key_pressed(egui::Key::Enter),
                    i.key_pressed(egui::Key::F2),
                    i.key_pressed(egui::Key::Escape),
                )
            });
            let at = shown.iter().position(|r| Some(r.id) == self.selected);
            if up && let Some(a) = at {
                self.selected = shown.get(a.saturating_sub(1)).map(|r| r.id);
            }
            if down && let Some(a) = at {
                self.selected = shown.get((a + 1).min(shown.len() - 1)).map(|r| r.id);
            }
            if f2 && let Some(r) = shown.iter().find(|r| Some(r.id) == self.selected) {
                self.rename(r.id, &r.title);
            }
            if esc {
                self.filter.clear();
            }
            if enter && let Some(id) = self.selected {
                pick = Some(Pick::Show(id));
            }
        }
        ui.add_space(4.0);
        let buttons_height = ui.spacing().interact_size.y + 12.0;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .max_height((ui.available_height() - buttons_height).max(60.0))
            .show(ui, |ui| {
                if rows.is_empty() {
                    ui.weak("No sessions are open.");
                } else if shown.is_empty() {
                    ui.weak("No session matches.");
                }
                for r in &shown {
                    if let Some(p) = self.row(ui, r) {
                        pick = Some(p);
                    }
                }
            });
        ui.separator();
        let sel = self
            .selected
            .and_then(|s| shown.iter().find(|r| r.id == s).copied());
        ui.horizontal(|ui| {
            ui.add_enabled_ui(sel.is_some(), |ui| {
                if ui.button("Show").clicked()
                    && let Some(r) = sel
                {
                    pick = Some(Pick::Show(r.id));
                }
                if ui.button("Rename").clicked()
                    && let Some(r) = sel
                {
                    self.rename(r.id, &r.title);
                }
                let can_hide = sel.is_some_and(|r| r.place != Place::Hidden);
                if ui
                    .add_enabled(can_hide, egui::Button::new("Hide"))
                    .on_hover_text("Keep it running out of sight")
                    .clicked()
                    && let Some(r) = sel
                {
                    pick = Some(Pick::Hide(r.id));
                }
                if ui.button("Close").clicked()
                    && let Some(r) = sel
                {
                    pick = Some(Pick::Close(r.id));
                }
            });
        });
        pick
    }

    /// One session: its name (or the field renaming it) and kind, then its
    /// tab, state and notes.
    fn row(&mut self, ui: &mut egui::Ui, r: &Row) -> Option<Pick> {
        let mut pick = None;
        let selected = self.selected == Some(r.id);
        let frame = egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(6, 4))
            .corner_radius(4.0)
            .fill(if selected {
                ui.visuals().selection.bg_fill.gamma_multiply(0.5)
            } else {
                Color32::TRANSPARENT
            });
        let inner = frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if let Some((id, name, first)) = &mut self.editing
                    && *id == r.id
                {
                    let out = egui::TextEdit::singleline(name)
                        .desired_width(ui.available_width() - 40.0)
                        .show(ui);
                    let field = &out.response;
                    if std::mem::take(first) {
                        field.request_focus();
                        let mut state = out.state.clone();
                        state
                            .cursor
                            .set_char_range(Some(egui::text::CCursorRange::two(
                                egui::text::CCursor::new(0),
                                egui::text::CCursor::new(name.chars().count()),
                            )));
                        state.store(ui.ctx(), field.id);
                    }
                    let (enter, esc) = ui.input(|i| {
                        (
                            i.key_pressed(egui::Key::Enter),
                            i.key_pressed(egui::Key::Escape),
                        )
                    });
                    if enter || (field.lost_focus() && !esc) {
                        pick = Some(Pick::Name(r.id, clean_name(name)));
                        self.editing = None;
                    } else if esc {
                        self.editing = None;
                    }
                } else {
                    let mut title = RichText::new(&r.title);
                    if r.active {
                        title = title.strong();
                    }
                    if r.named {
                        title = title.italics();
                    }
                    ui.add(egui::Label::new(title).truncate());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.weak(r.kind);
                });
            });
            let colour = match r.health {
                Health::Up => Color32::from_rgb(0x50, 0xc0, 0x70),
                Health::Busy => Color32::from_rgb(0xe0, 0xa0, 0x40),
                Health::Down => Color32::from_rgb(0xe0, 0x50, 0x50),
                Health::Off => ui.visuals().weak_text_color(),
            };
            let place = match r.place {
                Place::Tab { n, panes: 1 } => format!("tab {n}"),
                Place::Tab { n, panes } => format!("tab {n}, {panes} panes"),
                Place::Hidden => "hidden".to_owned(),
            };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.weak(format!("{place} · "));
                ui.label(RichText::new(&r.state).color(crate::ui_colours::on(ui, colour)));
                for n in &r.notes {
                    ui.weak(format!(" · {n}"));
                }
            });
            if r.destination != r.title {
                ui.add(egui::Label::new(RichText::new(&r.destination).weak()).truncate());
            }
        });
        let resp = ui.interact(
            inner.response.rect,
            ui.scope_id().with(("session-row", r.id)),
            egui::Sense::click(),
        );
        if resp.clicked() {
            self.selected = Some(r.id);
        }
        if resp.double_clicked() {
            pick = Some(Pick::Show(r.id));
        }
        resp.context_menu(|ui| {
            self.selected = Some(r.id);
            if ui.button("Show").clicked() {
                pick = Some(Pick::Show(r.id));
                ui.close();
            }
            if ui.button("Rename").clicked() {
                self.rename(r.id, &r.title);
                ui.close();
            }
            if r.place != Place::Hidden && ui.button("Hide").clicked() {
                pick = Some(Pick::Hide(r.id));
                ui.close();
            }
            ui.separator();
            if ui.button("Close").clicked() {
                pick = Some(Pick::Close(r.id));
                ui.close();
            }
        });
        pick
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  prod db \n"), Some("prod db".into()));
        assert_eq!(clean_name("a\u{1b}[31mb"), Some("a[31mb".into()));
        assert_eq!(clean_name("   "), None);
        assert_eq!(
            clean_name(&"x".repeat(100)).map(|n| n.len()),
            Some(MAX_NAME)
        );
    }

    #[test]
    fn search_looks_at_name_destination_state_and_notes() {
        let r = Row {
            id: 1,
            title: "prod db".into(),
            named: true,
            destination: "alice@db1:22".into(),
            kind: "SSH",
            place: Place::Hidden,
            state: "Connected".into(),
            health: Health::Up,
            notes: vec!["logging".into()],
            active: false,
        };
        for q in ["", "PROD", "db1", "connected", "logg"] {
            assert!(r.matches(q), "{q}");
        }
        assert!(!r.matches("web"));
    }
}
