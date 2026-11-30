// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The Connection log tool, as in FeroSSH: a list with one row per thing
//! that happened to a connection (Time, Event, Connection, Address, Type,
//! Via, Host key, Details), newest first, sorted by a click on any
//! column's heading, searched by words, and saved as CSV. A double click
//! (or Connect) opens the row's connection again.

use eframe::egui::{self, Color32, FontId, Rect, Sense, Stroke, pos2, vec2};

use crate::connlog::{self, Column, Entry, Store};

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// Open this entry's connection again.
    Connect(Entry),
    /// Save these entries (as shown) as CSV.
    SaveCsv(Vec<Entry>),
    /// Read the file again.
    Reload,
    /// Delete these entries (confirmed).
    Delete(Vec<Entry>),
}

/// The page's state.
#[derive(Debug)]
pub struct Page {
    query: String,
    selected: Option<Entry>,
    sort: Column,
    descending: bool,
    /// Asked whether to delete the entries shown.
    confirm_delete: bool,
    /// What Save CSV or Delete did, until the next click.
    pub status: Option<String>,
}

impl Default for Page {
    fn default() -> Self {
        Page {
            query: String::new(),
            selected: None,
            sort: Column::Time,
            descending: true,
            confirm_delete: false,
            status: None,
        }
    }
}

/// Space between a cell's text and its edges.
const PAD: f32 = 6.0;

/// Height of a row.
const ROW: f32 = 22.0;

/// `text` in one line of `width`, cut with "…" when longer.
fn cell(ui: &egui::Ui, text: &str, width: f32, colour: Color32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(
        text.to_owned(),
        FontId::proportional(13.0),
        colour,
    );
    job.wrap = egui::text::TextWrapping {
        max_width: (width - 2.0 * PAD).max(1.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.fonts_mut(|f| f.layout_job(job))
}

impl Page {
    /// Draw the page; what the user asked for, if anything.
    pub fn show(&mut self, ui: &mut egui::Ui, store: &Store) -> Option<Pick> {
        let mut pick = None;
        ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Search: words, a host, failed, -lost, \"two words\"")
                .desired_width(f32::INFINITY),
        );
        if let Some(e) = &store.error {
            ui.colored_label(
                crate::ui_colours::on(ui, Color32::from_rgb(0xe0, 0x60, 0x50)),
                format!("The connection log cannot be used: {e}"),
            );
        }
        let all = store.log().entries();
        let mut shown = connlog::filter(all, &self.query, connlog::local_time);
        connlog::sort(&mut shown, self.sort, self.descending);
        let selected = self.selected.clone().filter(|s| shown.contains(&s));

        // The list takes what the summary and buttons below leave.
        let below = ROW * if self.confirm_delete { 3.8 } else { 2.6 };
        let list_h = (ui.available_height() - below).max(ROW * 3.0);
        let width: f32 = Column::ALL.iter().map(|c| c.width()).sum();
        ui.allocate_ui(vec2(ui.available_width(), list_h), |ui| {
            ui.set_min_height(list_h);
            egui::ScrollArea::horizontal()
                .id_salt("connlog-h")
                .auto_shrink(false)
                .show(ui, |ui| {
                    self.header(ui, width);
                    egui::ScrollArea::vertical()
                        .id_salt("connlog-v")
                        .auto_shrink(false)
                        .show_rows(ui, ROW, shown.len(), |ui, range| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for i in range {
                                if let Some(e) = shown.get(i)
                                    && let Some(p) = self.row(ui, e, i, width)
                                {
                                    pick = Some(p);
                                }
                            }
                        });
                });
        });

        let line = self.status.clone().unwrap_or_else(|| {
            if all.is_empty() {
                "No connections yet: each connection, how it ended and why, is listed here."
                    .to_owned()
            } else {
                connlog::summary(&shown, all.len())
            }
        });
        ui.weak(line);
        if self.confirm_delete {
            ui.horizontal_wrapped(|ui| {
                let n = shown.len();
                ui.label(if n == 1 {
                    "Delete the entry shown? This cannot be undone.".to_owned()
                } else {
                    format!("Delete the {n} entries shown? This cannot be undone.")
                });
                if ui.button("Delete").clicked() {
                    pick = Some(Pick::Delete(shown.iter().map(|e| (*e).clone()).collect()));
                    self.confirm_delete = false;
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_delete = false;
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(selected.is_some(), egui::Button::new("Connect"))
                .on_hover_text("Open the selected row's connection again (or double-click it)")
                .clicked()
                && let Some(s) = &selected
            {
                pick = Some(Pick::Connect(s.clone()));
            }
            if ui
                .add_enabled(!shown.is_empty(), egui::Button::new("Save CSV"))
                .on_hover_text("Save the rows shown as a CSV file in the download folder")
                .clicked()
            {
                pick = Some(Pick::SaveCsv(shown.iter().map(|e| (*e).clone()).collect()));
            }
            if ui
                .button("Reload")
                .on_hover_text("Read the log again")
                .clicked()
            {
                pick = Some(Pick::Reload);
            }
            if ui
                .add_enabled(!shown.is_empty(), egui::Button::new("Delete…"))
                .on_hover_text("Delete the rows shown (search first to choose them)")
                .clicked()
            {
                self.confirm_delete = true;
                self.status = None;
            }
        });
        pick
    }

    /// The column headings; a click sorts by that column (again: the
    /// other way round).
    fn header(&mut self, ui: &mut egui::Ui, width: f32) {
        let (rect, _) = ui.allocate_exact_size(vec2(width, ROW), Sense::hover());
        let visuals = ui.visuals().clone();
        ui.painter().rect_filled(rect, 0.0, visuals.faint_bg_color);
        let text = visuals.strong_text_color();
        let line = Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color);
        let mut x = rect.min.x;
        for c in Column::ALL {
            let r = Rect::from_min_size(pos2(x, rect.min.y), vec2(c.width(), ROW));
            let resp = ui
                .interact(
                    r,
                    ui.scope_id().with(("connlog-col", c.title())),
                    Sense::click(),
                )
                .on_hover_text("Sort by this column (again: the other way round)");
            if resp.hovered() {
                ui.painter()
                    .rect_filled(r, 0.0, visuals.widgets.hovered.weak_bg_fill);
            }
            let title = if c == self.sort {
                format!("{} {}", c.title(), if self.descending { "▼" } else { "▲" })
            } else {
                c.title().to_owned()
            };
            let g = cell(ui, &title, c.width(), text);
            ui.painter().galley(
                pos2(r.min.x + PAD, r.center().y - g.size().y / 2.0),
                g,
                text,
            );
            ui.painter().vline(r.max.x - 0.5, r.y_range(), line);
            if resp.clicked() {
                if self.sort == c {
                    self.descending = !self.descending;
                } else {
                    self.sort = c;
                    // Times newest first; words A to Z.
                    self.descending = c == Column::Time;
                }
            }
            x += c.width();
        }
    }

    /// Row `i`: its cells, selectable.
    fn row(&mut self, ui: &mut egui::Ui, e: &Entry, i: usize, width: f32) -> Option<Pick> {
        let (rect, resp) = ui.allocate_exact_size(vec2(width, ROW), Sense::click());
        let visuals = ui.visuals().clone();
        let selected = self.selected.as_ref() == Some(e);
        if selected {
            ui.painter()
                .rect_filled(rect, 0.0, visuals.selection.bg_fill);
        } else if resp.hovered() {
            ui.painter()
                .rect_filled(rect, 0.0, visuals.widgets.hovered.weak_bg_fill);
        } else if i % 2 == 1 {
            ui.painter().rect_filled(rect, 0.0, visuals.faint_bg_color);
        }
        let colour = if selected {
            visuals.selection.stroke.color
        } else {
            visuals.text_color()
        };
        let mut x = rect.min.x;
        for c in Column::ALL {
            let text = connlog::text(e, c, connlog::local_time);
            let g = cell(ui, &text, c.width(), colour);
            ui.painter()
                .galley(pos2(x + PAD, rect.center().y - g.size().y / 2.0), g, colour);
            x += c.width();
        }
        // The whole host key and details, which a column may cut.
        let mut tip = Vec::new();
        if !e.host_key.is_empty() {
            tip.push(format!("Host key: {}", e.host_key));
        }
        if !e.details.is_empty() {
            tip.push(e.details.clone());
        }
        let resp = if tip.is_empty() {
            resp
        } else {
            resp.on_hover_text(tip.join("\n"))
        };
        if resp.clicked() {
            self.selected = Some(e.clone());
            self.status = None;
        }
        resp.double_clicked().then(|| Pick::Connect(e.clone()))
    }
}
