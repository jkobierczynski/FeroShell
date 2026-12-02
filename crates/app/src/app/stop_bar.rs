// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Edit › Stop following at a match: a bar at the bottom of the window for
//! a regular expression. When a line of new output matches, the focused
//! terminal stops following there (the line on the middle row, the match
//! selected) while the output goes on below; going back to the bottom
//! follows again, until the next match. An empty pattern stops watching.

use eframe::egui;
use fero_core::tmux::PaneId;

use super::App;

/// The bar, while open.
pub(super) struct StopBar {
    tab: u64,
    /// The tmux pane it is for (`None`: the tab's own terminal).
    pane: Option<PaneId>,
    text: String,
    error: Option<String>,
    focused: bool,
}

impl App {
    /// Open the bar for the focused terminal of tab `id`, with its pattern.
    pub(super) fn ask_stop_at(&mut self, id: u64) {
        let Some(i) = self.tab_index(id) else { return };
        let t = &self.tabs[i];
        let pane = t.tmux_focus().map(|(_, p)| p);
        self.stop_bar = Some(StopBar {
            tab: id,
            pane,
            text: t.session.stop_pattern(pane).unwrap_or_default(),
            error: None,
            focused: false,
        });
    }

    /// The bar, if open.
    pub(super) fn stop_bar(&mut self, ctx: &egui::Context) {
        let Some(bar) = &mut self.stop_bar else {
            return;
        };
        let mut done = None;
        egui::Area::new(egui::Id::unique("stop-at-match"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, -12.0))
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Stop following at a match:");
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut bar.text)
                                .hint_text("regular expression; empty stops watching")
                                .desired_width(320.0),
                        );
                        if !std::mem::replace(&mut bar.focused, true) {
                            r.request_focus();
                        }
                        if r.changed() {
                            bar.error = None;
                        }
                        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button("Set").clicked() || enter {
                            done = Some(true);
                        }
                        if ui.button("Close").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            done = Some(false);
                        }
                    });
                    if let Some(e) = &bar.error {
                        ui.colored_label(ui.visuals().error_fg_color, e);
                    }
                });
            });
        match done {
            Some(true) => {
                let text = bar.text.trim().to_owned();
                let stop = if text.is_empty() {
                    Ok(None)
                } else {
                    crate::highlight::Highlighter::stop_at(&text)
                        .map(|h| Some(std::sync::Arc::new(h)))
                };
                match stop {
                    Ok(stop) => {
                        let (tab, pane) = (bar.tab, bar.pane);
                        self.stop_bar = None;
                        if let Some(i) = self.tab_index(tab) {
                            let on = stop.is_some();
                            self.tabs[i].session.set_stop_at(pane, stop);
                            self.toast(if on {
                                "Watching new output: following stops at the next match"
                            } else {
                                "No longer stopping at a match"
                            });
                        }
                    }
                    Err(e) => bar.error = Some(e),
                }
            }
            Some(false) => self.stop_bar = None,
            None => {}
        }
    }
}
