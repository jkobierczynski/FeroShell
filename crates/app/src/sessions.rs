// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session › Open sessions: every terminal, shown or hidden, with its
//! state and what runs in it, and the way to each.

use eframe::egui::{self, Color32, RichText};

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
    /// The user named it (Rename terminal).
    pub named: bool,
    pub destination: String,
    pub place: Place,
    pub state: String,
    pub health: Health,
    /// Notes: shared connection, forwards, logging, tmux…
    pub notes: Vec<String>,
    /// The terminal with the keyboard.
    pub active: bool,
}

/// What was picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// Show it (and, if hidden, bring it back).
    Go(u64),
    Rename(u64),
    Hide(u64),
    Close(u64),
}

/// Draw the window while `open`. Returns what was picked, if anything.
pub fn show(ctx: &egui::Context, open: &mut bool, rows: &[Row]) -> Option<Pick> {
    let mut pick = None;
    egui::Window::new("Open sessions")
        .open(open)
        .collapsible(false)
        .resizable(true)
        .default_width(720.0)
        .show(ctx, |ui| {
            // Cells keep their text on one line; the window scrolls.
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            if rows.is_empty() {
                ui.weak("No terminals are open.");
                return;
            }
            let hidden = rows.iter().filter(|r| r.place == Place::Hidden).count();
            ui.weak(format!(
                "{} terminal(s){}. Double-click one to go to it.",
                rows.len(),
                if hidden > 0 {
                    format!(", {hidden} hidden")
                } else {
                    String::new()
                }
            ));
            ui.add_space(4.0);
            egui::ScrollArea::both()
                .max_height((ctx.content_rect().height() - 200.0).max(160.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    egui::Grid::new("sessions")
                        .striped(true)
                        .num_columns(5)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            for h in ["Terminal", "Where", "State", "", ""] {
                                ui.strong(h);
                            }
                            ui.end_row();
                            for r in rows {
                                row(ui, r, &mut pick);
                                ui.end_row();
                            }
                        });
                });
        });
    pick
}

fn row(ui: &mut egui::Ui, r: &Row, pick: &mut Option<Pick>) {
    let mut title = RichText::new(&r.title);
    if r.active {
        title = title.strong();
    }
    if r.named {
        title = title.italics();
    }
    let place = match r.place {
        Place::Tab { n, panes: 1 } => format!("tab {n}"),
        Place::Tab { n, panes } => format!("tab {n} (split, {panes} panes)"),
        Place::Hidden => "hidden".to_owned(),
    };
    let resp = ui
        .vertical(|ui| {
            let l = ui.add(egui::Label::new(title).sense(egui::Sense::click()));
            if r.destination != r.title {
                ui.weak(&r.destination);
            }
            l
        })
        .inner;
    if resp.double_clicked() {
        *pick = Some(Pick::Go(r.id));
    }
    resp.on_hover_text(if r.named {
        "Named by you (Rename to change it)"
    } else {
        "Double-click to go to it"
    });
    ui.label(place);
    let colour = match r.health {
        Health::Up => Color32::from_rgb(0x50, 0xc0, 0x70),
        Health::Busy => Color32::from_rgb(0xe0, 0xa0, 0x40),
        Health::Down => Color32::from_rgb(0xe0, 0x50, 0x50),
        Health::Off => ui.visuals().weak_text_color(),
    };
    ui.vertical(|ui| {
        ui.label(RichText::new(&r.state).color(colour));
        if !r.notes.is_empty() {
            ui.weak(r.notes.join(" · "));
        }
    });
    ui.horizontal(|ui| {
        let go = if r.place == Place::Hidden {
            "Show"
        } else {
            "Go to"
        };
        if ui.button(go).clicked() {
            *pick = Some(Pick::Go(r.id));
        }
        if ui.button("Rename…").clicked() {
            *pick = Some(Pick::Rename(r.id));
        }
        if r.place != Place::Hidden
            && ui
                .button("Hide")
                .on_hover_text("Keep it running out of sight")
                .clicked()
        {
            *pick = Some(Pick::Hide(r.id));
        }
    });
    if ui.button("Close").clicked() {
        *pick = Some(Pick::Close(r.id));
    }
}
