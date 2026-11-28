// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The optional side pane: the session manager and the settings.

use eframe::egui::{self, RichText};
use fero_core::config::{AuthPreference, JumpHost, ProfileList};

use crate::settings::{FONT_SIZE_RANGE, SCROLLBACK_RANGE, Settings, TabBar, default_font_family};

/// Which page the side pane shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Page {
    /// Saved sessions.
    #[default]
    Sessions,
    /// SFTP browser of the active tab (drawn by the app).
    Files,
    /// Port forwards of the active tab (drawn by the app).
    Forwards,
    /// Settings.
    Settings,
}

/// Something the user asked for in the side pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaneAction {
    /// Connect the profile with this id.
    Connect(String),
    /// Edit it.
    Edit(String),
    /// Copy it.
    Duplicate(String),
    /// Delete it (after confirmation).
    Delete(String),
    /// New profile.
    New,
    /// Quick connect.
    QuickConnect,
}

/// Side pane state.
#[derive(Debug, Default)]
pub struct SidePane {
    /// Current page.
    pub page: Page,
    filter: String,
    selected: Option<String>,
}

/// Paths shown in the settings page.
pub struct FileInfo<'a> {
    /// Config directory.
    pub config_dir: &'a std::path::Path,
    /// `known_hosts`.
    pub known_hosts: &'a std::path::Path,
    /// Name of the keychain backend.
    pub keychain: &'a str,
}

impl SidePane {
    /// Draw the pane contents.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        profiles: &ProfileList,
        settings: &mut Settings,
        files: &FileInfo<'_>,
    ) -> Option<PaneAction> {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.page, Page::Sessions, "Sessions");
            ui.selectable_value(&mut self.page, Page::Files, "Files");
            ui.selectable_value(&mut self.page, Page::Forwards, "Forwards");
            ui.selectable_value(&mut self.page, Page::Settings, "Settings");
        });
        ui.separator();
        match self.page {
            Page::Sessions => self.sessions(ui, profiles),
            Page::Files | Page::Forwards => None,
            Page::Settings => {
                egui::ScrollArea::vertical().show(ui, |ui| settings_page(ui, settings, files));
                None
            }
        }
    }

    fn sessions(&mut self, ui: &mut egui::Ui, profiles: &ProfileList) -> Option<PaneAction> {
        let mut action = None;
        ui.horizontal(|ui| {
            if ui
                .button("New…")
                .on_hover_text("Add a saved session")
                .clicked()
            {
                action = Some(PaneAction::New);
            }
            if ui.button("Quick connect…").clicked() {
                action = Some(PaneAction::QuickConnect);
            }
        });
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text("Filter")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(4.0);
        if profiles.profiles.is_empty() {
            ui.weak("No saved sessions yet. Use New… to add one.");
            return action;
        }
        let filter = self.filter.trim().to_lowercase();
        let matches = |p: &fero_core::config::Profile| {
            filter.is_empty()
                || p.name.to_lowercase().contains(&filter)
                || p.host.to_lowercase().contains(&filter)
                || p.user.to_lowercase().contains(&filter)
                || p.group.to_lowercase().contains(&filter)
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            for group in profiles.groups() {
                let members: Vec<_> = profiles
                    .profiles
                    .iter()
                    .filter(|p| p.group == group && matches(p))
                    .collect();
                if members.is_empty() {
                    continue;
                }
                let mut row = |ui: &mut egui::Ui, p: &fero_core::config::Profile| {
                    let selected = self.selected.as_deref() == Some(p.id.as_str());
                    let auth = match &p.auth {
                        AuthPreference::KeyFile { .. } => "key",
                        AuthPreference::Password => "password",
                        AuthPreference::KeyboardInteractive => "kbd-interactive",
                        _ => "agent",
                    };
                    let r = ui
                        .selectable_label(selected, &p.name)
                        .on_hover_text(format!(
                            "{} ({auth})\nDouble-click to connect",
                            p.destination()
                        ));
                    if r.clicked() {
                        self.selected = Some(p.id.clone());
                    }
                    if r.double_clicked() {
                        action = Some(PaneAction::Connect(p.id.clone()));
                    }
                    r.context_menu(|ui| {
                        let mut item = |label: &str, a: PaneAction| {
                            if ui.button(label).clicked() {
                                action = Some(a);
                                ui.close();
                            }
                        };
                        item("Connect", PaneAction::Connect(p.id.clone()));
                        item("Edit…", PaneAction::Edit(p.id.clone()));
                        item("Duplicate", PaneAction::Duplicate(p.id.clone()));
                        item("Delete…", PaneAction::Delete(p.id.clone()));
                    });
                    // Jump hosts by name, so a route is visible at a glance.
                    let via: Vec<String> = p
                        .jump
                        .iter()
                        .map(|h| match h {
                            JumpHost::Profile(id) => profiles
                                .get(id)
                                .map_or_else(|| "?".into(), |j| j.name.clone()),
                            JumpHost::Destination(d) => d.clone(),
                            _ => "?".into(),
                        })
                        .collect();
                    let mut sub = if p.name == p.destination() {
                        String::new()
                    } else {
                        p.destination()
                    };
                    if !via.is_empty() {
                        if !sub.is_empty() {
                            sub.push(' ');
                        }
                        sub.push_str(&format!("via {}", via.join(", ")));
                    }
                    if !p.forwards.is_empty() {
                        if !sub.is_empty() {
                            sub.push_str(" · ");
                        }
                        let n = p.forwards.len();
                        sub.push_str(&format!("{n} forward{}", if n == 1 { "" } else { "s" }));
                    }
                    if !sub.is_empty() {
                        ui.weak(RichText::new(sub).small());
                    }
                };
                if group.is_empty() {
                    for p in members {
                        row(ui, p);
                    }
                } else {
                    egui::CollapsingHeader::new(group)
                        .default_open(true)
                        .show(ui, |ui| {
                            for p in members {
                                row(ui, p);
                            }
                        });
                }
            }
        });
        if let Some(id) = self.selected.clone()
            && profiles.get(&id).is_some()
        {
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Connect").clicked() {
                    action = Some(PaneAction::Connect(id.clone()));
                }
                if ui.button("Edit…").clicked() {
                    action = Some(PaneAction::Edit(id.clone()));
                }
                if ui.button("Delete…").clicked() {
                    action = Some(PaneAction::Delete(id));
                }
            });
        }
        action
    }
}

fn settings_page(ui: &mut egui::Ui, s: &mut Settings, files: &FileInfo<'_>) {
    ui.heading("Terminal");
    ui.label("Font");
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut s.font_family)
                .hint_text(default_font_family())
                .desired_width(150.0),
        );
        if ui.button("Default").clicked() {
            s.font_family.clear();
        }
    });
    ui.add(
        egui::Slider::new(&mut s.font_size, FONT_SIZE_RANGE)
            .text("size")
            .step_by(0.5),
    );
    ui.horizontal(|ui| {
        ui.label("Scrollback");
        ui.add(
            egui::DragValue::new(&mut s.scrollback_lines)
                .range(SCROLLBACK_RANGE)
                .speed(100),
        );
        ui.label("lines");
    });
    ui.weak("Font changes apply at once; scrollback applies to new tabs.");
    ui.checkbox(&mut s.copy_on_select, "Copy selected text automatically");
    ui.checkbox(&mut s.allow_title_change, "Let servers set the tab title");
    ui.checkbox(
        &mut s.allow_clipboard_write,
        "Let servers write to the clipboard (OSC 52)",
    );
    if s.allow_clipboard_write {
        ui.weak("Any server you connect to can then replace what you paste next.");
    }

    ui.add_space(8.0);
    ui.heading("Window");
    egui::ComboBox::from_label("Tab bar")
        .selected_text(match s.tab_bar {
            TabBar::Auto => "With two or more tabs",
            TabBar::Always => "Always",
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(&mut s.tab_bar, TabBar::Auto, "With two or more tabs");
            ui.selectable_value(&mut s.tab_bar, TabBar::Always, "Always");
        });
    ui.checkbox(&mut s.side_pane_open, "Open the side pane at start");
    ui.checkbox(&mut s.confirm_close, "Ask before closing connected tabs");

    ui.add_space(8.0);
    ui.heading("Files");
    ui.label("Download folder");
    ui.horizontal(|ui| {
        let hint = s.download_dir().display().to_string();
        ui.add(
            egui::TextEdit::singleline(&mut s.download_dir)
                .hint_text(hint)
                .desired_width(180.0),
        );
        if ui.button("Default").clicked() {
            s.download_dir.clear();
        }
    });

    ui.add_space(8.0);
    ui.heading("Security");
    ui.checkbox(
        &mut s.offer_keychain,
        format!("Offer to remember key passphrases in {}", files.keychain),
    );
    ui.weak("Passwords are never stored. Host keys are always checked strictly.");

    ui.add_space(8.0);
    ui.heading("Files");
    let path = |ui: &mut egui::Ui, label: &str, p: &std::path::Path| {
        ui.label(label);
        ui.add(
            egui::Label::new(RichText::new(p.display().to_string()).monospace().small())
                .selectable(true),
        );
    };
    path(ui, "Settings and sessions", files.config_dir);
    path(ui, "Known hosts (shared with OpenSSH)", files.known_hosts);
}
