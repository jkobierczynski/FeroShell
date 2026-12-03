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
//!
//! The search `is:agent` makes it FeroSSH's agent dashboard: only coding
//! agents' panes, with what each is doing (working, needs you, quiet,
//! idle), for how long and the last line it showed, those waiting for you
//! first (Session › Coding agents › Agent dashboard).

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

/// The search that shows only coding agents (the agent dashboard).
pub const AGENTS: &str = "is:agent";

/// A coding agent's pane, for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// The agent (`claude`).
    pub name: String,
    /// "working", "needs you", "quiet" or "idle".
    pub status: &'static str,
    /// For how long.
    pub since: Option<std::time::Duration>,
    /// What it last showed ([`crate::coding_agents::last_line`]).
    pub last: Option<String>,
    /// The branch of the git worktree it works in, if it has one.
    pub branch: Option<String>,
}

impl Agent {
    /// "needs you 3 min", "idle".
    fn said(&self) -> String {
        match self.since {
            Some(d) => format!("{} {}", self.status, crate::attention::spoken(d)),
            None => self.status.to_owned(),
        }
    }

    /// How long it has waited for the user, for the order.
    fn waiting(&self) -> Option<std::time::Duration> {
        (self.status == "needs you").then_some(self.since.unwrap_or_default())
    }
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
    /// It runs a coding agent.
    pub agent: Option<Agent>,
}

/// The search without `is:agent`, and whether it was there.
fn agents_only(query: &str) -> (bool, String) {
    let q = query.trim().to_lowercase();
    match q.strip_prefix(AGENTS) {
        Some(rest) if rest.is_empty() || rest.starts_with(' ') => (true, rest.trim().to_owned()),
        _ => (false, q),
    }
}

impl Row {
    fn matches(&self, query: &str) -> bool {
        let (agents, q) = agents_only(query);
        if agents && self.agent.is_none() {
            return false;
        }
        let agent = self.agent.as_ref().map(|a| {
            [
                a.name.clone(),
                a.status.to_owned(),
                a.last.clone().unwrap_or_default(),
                a.branch.clone().unwrap_or_default(),
            ]
        });
        q.is_empty()
            || [&self.title, &self.destination, &self.state]
                .iter()
                .any(|s| s.to_lowercase().contains(&q))
            || self.notes.iter().any(|n| n.to_lowercase().contains(&q))
            || agent
                .iter()
                .flatten()
                .any(|s| s.to_lowercase().contains(&q))
    }
}

/// The rows the search shows: the agent dashboard puts the agents that
/// wait for you first, the one waiting longest on top.
fn shown<'a>(rows: &'a [Row], query: &str) -> Vec<&'a Row> {
    let mut shown: Vec<&Row> = rows.iter().filter(|r| r.matches(query)).collect();
    if agents_only(query).0 {
        shown.sort_by_key(|r| {
            std::cmp::Reverse(r.agent.as_ref().and_then(Agent::waiting).map(|w| (true, w)))
        });
    }
    shown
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

    /// Session › Coding agents › Agent dashboard: only the agents.
    pub fn show_agents(&mut self) {
        self.filter = format!("{AGENTS} ");
    }

    /// Select terminal `id` (the active one, when the tool opens).
    pub fn select(&mut self, id: Option<u64>) {
        if id.is_some() {
            self.selected = id;
        }
    }

    /// Draw the tool, as FeroSSH's: the search line, the sessions as a
    /// table (Session · Kind · Tab · State · Details), and Show, Rename,
    /// Hide and Close… along the bottom. Returns what was asked for.
    pub fn show(&mut self, ui: &mut egui::Ui, rows: &[Row]) -> Option<Pick> {
        use crate::toolpane::{self, Column};
        const COLUMNS: [Column; 5] = [
            Column::grows("Session", 150.0),
            Column::fixed("Kind", 46.0),
            Column::fixed("Tab", 50.0),
            Column::fixed("State", 84.0),
            Column::grows("Details", 120.0),
        ];
        let mut pick = None;
        let search = toolpane::search(ui, &mut self.filter, "Search sessions");
        let shown = shown(rows, &self.filter);
        let dashboard = agents_only(&self.filter).0;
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
        let sel = self
            .selected
            .and_then(|s| shown.iter().find(|r| r.id == s).copied());
        let listed = toolpane::list(ui, |ui| {
            let x = toolpane::header(ui, &COLUMNS);
            let mut out = None;
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for r in &shown {
                        if let Some(p) = self.row(ui, &x, r, dashboard) {
                            out = Some(p);
                        }
                    }
                    if rows.is_empty() || shown.is_empty() {
                        ui.add_space(6.0);
                        ui.weak(if rows.is_empty() {
                            "  No sessions are open."
                        } else if dashboard {
                            "  No coding agent is running here. Start one with Session › Coding agents."
                        } else {
                            "  No session matches."
                        });
                    }
                    toolpane::rest(ui, &x);
                });
            out
        });
        toolpane::buttons(ui, |ui| {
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
                if ui.button("Close…").clicked()
                    && let Some(r) = sel
                {
                    pick = Some(Pick::Close(r.id));
                }
            });
        });
        listed.or(pick)
    }

    /// One session as a table row; while it is being renamed, its name is
    /// an edit field over the Session column.
    fn row(&mut self, ui: &mut egui::Ui, x: &[f32], r: &Row, dashboard: bool) -> Option<Pick> {
        let mut pick = None;
        let selected = self.selected == Some(r.id);
        let colour = match r.health {
            Health::Up => Color32::from_rgb(0x50, 0xc0, 0x70),
            Health::Busy => Color32::from_rgb(0xe0, 0xa0, 0x40),
            Health::Down => Color32::from_rgb(0xe0, 0x50, 0x50),
            Health::Off => ui.visuals().weak_text_color(),
        };
        let tab = match r.place {
            Place::Tab { n, .. } => n.to_string(),
            Place::Hidden => "hidden".to_owned(),
        };
        let mut details = r.notes.clone();
        if let Place::Tab { panes, .. } = r.place
            && panes > 1
        {
            details.insert(0, format!("{panes} panes"));
        }
        if r.destination != r.title {
            details.insert(0, r.destination.clone());
        }
        // The dashboard: what the agent is doing and its last line.
        let agent = r.agent.as_ref().filter(|_| dashboard);
        let (state, colour) = match agent {
            Some(a) => (
                a.said(),
                match a.status {
                    "needs you" => Color32::from_rgb(0xe0, 0x80, 0x30),
                    "working" => Color32::from_rgb(0x50, 0xc0, 0x70),
                    _ => ui.visuals().weak_text_color(),
                },
            ),
            None => (r.state.clone(), colour),
        };
        if let Some(a) = agent {
            details = vec![r.destination.clone()];
            if let Some(l) = &a.last {
                details.insert(0, l.clone());
            }
            if let Some(b) = &a.branch {
                details.insert(0, format!("branch {b}"));
            }
        }
        let mut title = RichText::new(&r.title);
        if r.active {
            title = title.strong();
        }
        if r.named {
            title = title.italics();
        }
        let editing = self.editing.as_ref().is_some_and(|(id, ..)| *id == r.id);
        let cells = vec![
            if editing { RichText::new("") } else { title },
            RichText::new(r.agent.as_ref().map_or(r.kind, |a| a.name.as_str())),
            RichText::new(tab),
            RichText::new(&state).color(crate::ui_colours::on(ui, colour)),
            RichText::new(details.join(" · ")),
        ];
        let resp = crate::toolpane::row(ui, r.id, x, cells, selected);
        if editing && let Some((_, name, first)) = &mut self.editing {
            let cell = egui::Rect::from_min_max(
                egui::pos2(x[0] + 1.0, resp.rect.top()),
                egui::pos2(x[1] - 1.0, resp.rect.bottom()),
            );
            let out = ui
                .scope_builder(egui::UiBuilder::new().max_rect(cell), |ui| {
                    egui::TextEdit::singleline(name)
                        .desired_width(cell.width())
                        .margin(egui::Margin::symmetric(4, 1))
                        .show(ui)
                })
                .inner;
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
        }
        let hover = match agent.and_then(|a| a.last.as_ref()) {
            Some(l) => format!("{}\n{state}\n{l}", r.destination),
            None => format!("{}\n{state}", r.destination),
        };
        let resp = resp.on_hover_text(hover);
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
            if ui.button("Close…").clicked() {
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
            agent: None,
        };
        for q in ["", "PROD", "db1", "connected", "logg"] {
            assert!(r.matches(q), "{q}");
        }
        assert!(!r.matches("web"));
        assert!(!r.matches("is:agent"));
    }

    #[test]
    fn the_dashboard_shows_agents_those_waiting_longest_first() {
        use std::time::Duration;
        let row = |id: u64, agent: Option<(&'static str, u64)>| Row {
            id,
            title: format!("t{id}"),
            named: false,
            destination: "u@web1:22".into(),
            kind: "SSH",
            place: Place::Tab { n: 1, panes: 1 },
            state: "Connected".into(),
            health: Health::Up,
            notes: Vec::new(),
            active: false,
            agent: agent.map(|(status, s)| Agent {
                name: "claude".into(),
                status,
                since: Some(Duration::from_secs(s)),
                last: Some(format!("said {id}")),
                branch: (id == 5).then(|| "claude-2".to_owned()),
            }),
        };
        let rows = vec![
            row(1, None),
            row(2, Some(("working", 50))),
            row(3, Some(("needs you", 10))),
            row(4, Some(("needs you", 90))),
            row(5, Some(("quiet", 5))),
        ];
        let ids = |q: &str| shown(&rows, q).iter().map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(ids("is:agent"), [4, 3, 2, 5]);
        assert_eq!(ids("IS:AGENT  "), [4, 3, 2, 5]);
        assert_eq!(ids("is:agent said 5"), [5]);
        assert_eq!(ids("is:agent claude-2"), [5]);
        assert_eq!(ids("is:agent web1"), [4, 3, 2, 5]);
        assert_eq!(ids("is:agents"), Vec::<u64>::new());
        assert_eq!(ids(""), [1, 2, 3, 4, 5]);
        assert_eq!(ids("claude"), [2, 3, 4, 5]);
        assert_eq!(rows[3].agent.as_ref().unwrap().said(), "needs you 1 min");
    }
}
