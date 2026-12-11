// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The optional side pane: the session manager and the settings.

use eframe::egui::{self, Color32, RichText};
use fero_core::config::{AuthPreference, JumpHost, Profile, ProfileList};
use fero_core::ssh_config::SshConfigHost;

use crate::logging::LogFormat;
use crate::settings::{FONT_SIZE_RANGE, SCROLLBACK_RANGE, Settings, TabBar, default_font_family};
use crate::splits::MAX_PANES;

/// Which page the side pane shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Page {
    /// Saved sessions: the connection manager.
    #[default]
    Sessions,
    /// The terminals open now: the session manager (drawn by the app).
    Live,
    /// SFTP browser of the active tab (drawn by the app).
    Files,
    /// Port forwards of the active tab (drawn by the app).
    Forwards,
    /// Settings.
    Settings,
    /// The connection log: every connection, how and why it ended
    /// (drawn by the app).
    ConnectionLog,
    /// Known hosts: the host keys trusted (drawn by the app).
    KnownHosts,
    /// Security rules: limits for connections by host, tag or folder
    /// (drawn by the app).
    SecurityRules,
    /// Scripts: the script library (drawn by the app).
    Scripts,
    /// Logs and recordings in the log folder.
    Logs,
    /// The command palette (drawn by the app).
    Palette,
    /// The theme manager: themes and fonts (drawn by the app).
    Themes,
    /// Theme rules: a look for connections by tag or host (drawn by the
    /// app).
    ThemeRules,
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
    /// Connect a host from `~/.ssh/config` (by profile id).
    ConnectConfig(String),
    /// Copy a host from `~/.ssh/config` into a new saved session.
    SaveConfigCopy(String),
    /// Connect the profile with this id in a split of the current tab.
    ConnectSplit(String),
    /// Connect a host from `~/.ssh/config` in a split.
    ConnectConfigSplit(String),
    /// Connect all these profiles in one new tab, split.
    ConnectGroup(Vec<String>),
    /// Show the log folder in the file manager.
    OpenLogFolder,
    /// Play this recording in a new tab.
    Play(std::path::PathBuf),
}

/// Side pane state.
#[derive(Debug, Default)]
pub struct SidePane {
    /// Current page.
    pub page: Page,
    filter: String,
    selected: Option<String>,
    logs: LogsPage,
}

/// The Logs page's state.
#[derive(Default)]
struct LogsPage {
    files: Vec<crate::logging::LogFile>,
    listed: Option<std::time::Instant>,
    dir: std::path::PathBuf,
    filter: String,
    /// The result of the last check, per file.
    verdicts: std::collections::HashMap<std::path::PathBuf, (bool, String)>,
}

impl std::fmt::Debug for LogsPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogsPage").finish_non_exhaustive()
    }
}

/// Paths shown in the settings page.
pub struct FileInfo<'a> {
    /// Config directory.
    pub config_dir: &'a std::path::Path,
    /// `known_hosts`.
    pub known_hosts: &'a std::path::Path,
    /// `~/.ssh/config` (read only).
    pub ssh_config: &'a std::path::Path,
    /// Name of the keychain backend.
    pub keychain: &'a str,
    /// The default log folder.
    pub log_dir: &'a std::path::Path,
    /// The log folder in use (the settings' or the default).
    pub log_folder: &'a std::path::Path,
    /// The names of the user's theme files' themes.
    pub custom_themes: &'a [String],
}

impl SidePane {
    /// Draw the pane contents.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        profiles: &ProfileList,
        ssh_hosts: &[SshConfigHost],
        settings: &mut Settings,
        files: &FileInfo<'_>,
        count: Option<usize>,
    ) -> Option<PaneAction> {
        if settings.tools_rail {
            // The rail picks the page; the pane says which it is, with how
            // many there are at the right (FeroSSH's headings).
            let count = match self.page {
                Page::Sessions => Some(profiles.profiles.len() + ssh_hosts.len()),
                Page::Logs => Some(self.logs.files.len()),
                _ => count,
            };
            crate::toolpane::heading(
                ui,
                match self.page {
                    Page::Sessions => "Connections",
                    Page::Live => "Sessions",
                    Page::Files => "File transfer",
                    Page::Forwards => "Port forwards",
                    Page::Settings => "Settings",
                    Page::ConnectionLog => "Connection log",
                    Page::KnownHosts => "Known hosts",
                    Page::SecurityRules => "Security rules",
                    Page::Scripts => "Scripts",
                    Page::Logs => "Logs and recordings",
                    Page::Palette => "Command palette",
                    Page::Themes => "Theme manager",
                    Page::ThemeRules => "Theme rules",
                },
                count,
            );
        } else {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.page, Page::Sessions, "Connections");
                ui.selectable_value(&mut self.page, Page::Live, "Sessions");
                ui.selectable_value(&mut self.page, Page::Files, "Files");
                ui.selectable_value(&mut self.page, Page::Forwards, "Forwards");
                ui.selectable_value(&mut self.page, Page::Settings, "Settings");
                ui.selectable_value(&mut self.page, Page::KnownHosts, "Known hosts");
                ui.selectable_value(&mut self.page, Page::Scripts, "Scripts");
                ui.selectable_value(&mut self.page, Page::ConnectionLog, "Connection log");
                ui.selectable_value(&mut self.page, Page::Logs, "Logs");
                ui.selectable_value(&mut self.page, Page::SecurityRules, "Security rules");
                ui.selectable_value(&mut self.page, Page::Themes, "Themes");
                ui.selectable_value(&mut self.page, Page::ThemeRules, "Theme rules");
            });
            ui.separator();
        }
        match self.page {
            Page::Sessions => self.sessions(ui, profiles, ssh_hosts),
            Page::Live
            | Page::Files
            | Page::Forwards
            | Page::KnownHosts
            | Page::SecurityRules
            | Page::Scripts
            | Page::ConnectionLog
            | Page::Themes
            | Page::ThemeRules
            | Page::Palette => None,
            Page::Logs => self.logs_page(ui, files.log_folder),
            Page::Settings => {
                egui::ScrollArea::vertical()
                    .show(ui, |ui| settings_page(ui, settings, files))
                    .inner
            }
        }
    }

    /// The log folder's logs and recordings, newest first: check one
    /// against its seals, play a recording.
    fn logs_page(&mut self, ui: &mut egui::Ui, dir: &std::path::Path) -> Option<PaneAction> {
        let mut action = None;
        let p = &mut self.logs;
        let stale = p
            .listed
            .is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(2));
        if stale || p.dir != dir {
            p.files = crate::logging::recent(dir, 500);
            p.listed = Some(std::time::Instant::now());
            p.dir = dir.to_owned();
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut p.filter)
                    .hint_text("Filter")
                    .desired_width(140.0),
            );
            if ui.button("Open folder").clicked() {
                action = Some(PaneAction::OpenLogFolder);
            }
        });
        ui.weak(dir.display().to_string());
        if p.files.is_empty() {
            ui.weak("No logs yet. Session › Logs and recordings › Log to file starts one.");
            return action;
        }
        let needle = p.filter.to_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for f in &p.files {
                let name = f
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !needle.is_empty() && !name.to_lowercase().contains(&needle) {
                    continue;
                }
                ui.add(egui::Label::new(RichText::new(&name).monospace().small()).truncate());
                ui.horizontal(|ui| {
                    ui.weak(size_text(f.size));
                    if ui
                        .small_button("Check")
                        .on_hover_text("Compare the file with its seals and the log index")
                        .clicked()
                    {
                        let v = crate::seal::verify(&f.path);
                        let ok = matches!(
                            v,
                            crate::seal::Verdict::Intact { .. }
                                | crate::seal::Verdict::AddedTo {
                                    finished: false,
                                    ..
                                }
                        );
                        p.verdicts.insert(f.path.clone(), (ok, v.describe()));
                    }
                    if name.ends_with(".cast") && ui.small_button("Play").clicked() {
                        action = Some(PaneAction::Play(f.path.clone()));
                    }
                });
                if let Some((ok, text)) = p.verdicts.get(&f.path) {
                    let colour = if *ok {
                        Color32::from_rgb(0x50, 0xc0, 0x70)
                    } else {
                        Color32::from_rgb(0xe0, 0x60, 0x50)
                    };
                    ui.label(
                        RichText::new(text)
                            .small()
                            .color(crate::ui_colours::on(ui, colour)),
                    );
                }
                ui.add_space(4.0);
            }
        });
        action
    }

    /// The hosts of `~/.ssh/config`, by folder. Read only: connect, or
    /// copy into a saved session.
    fn config_hosts(
        &mut self,
        ui: &mut egui::Ui,
        hosts: &[&SshConfigHost],
        action: &mut Option<PaneAction>,
    ) {
        let mut folders: Vec<&str> = Vec::new();
        for h in hosts {
            if !folders.contains(&h.profile.group.as_str()) {
                folders.push(&h.profile.group);
            }
        }
        // Hosts without a folder first, as in the file.
        folders.sort_by_key(|f| !f.is_empty());
        for folder in folders {
            let members = hosts.iter().filter(|h| h.profile.group == folder);
            let mut show = |ui: &mut egui::Ui| {
                for h in members.clone() {
                    self.config_row(ui, h, action);
                }
            };
            if folder.is_empty() {
                show(ui);
            } else {
                egui::CollapsingHeader::new(folder)
                    .id_salt(("ssh-config-folder", folder))
                    .default_open(true)
                    .show(ui, show);
            }
        }
    }

    fn config_row(
        &mut self,
        ui: &mut egui::Ui,
        h: &SshConfigHost,
        action: &mut Option<PaneAction>,
    ) {
        let p = &h.profile;
        let selected = self.selected.as_deref() == Some(p.id.as_str());
        let mut hover = format!(
            "{} (from ~/.ssh/config)\nDouble-click to connect",
            p.destination()
        );
        if !p.proxy_command.is_empty() {
            hover.push_str(&format!(
                "\n\nThrough the ProxyCommand: {}\n(asked once before it first runs)",
                crate::proxycmd::line(&p.proxy_command)
            ));
        } else if let Some(why) = &h.blocked {
            hover.push_str(&format!("\n\nCannot connect: {why}"));
        }
        if !h.ignored.is_empty() {
            hover.push_str(&format!(
                "\n\nNot used by FeroShell: {}",
                h.ignored.join(", ")
            ));
        }
        let r = ui.selectable_label(selected, &p.name).on_hover_text(hover);
        if r.clicked() {
            self.selected = Some(p.id.clone());
        }
        if r.double_clicked() {
            *action = Some(PaneAction::ConnectConfig(p.id.clone()));
        }
        r.context_menu(|ui| {
            if ui.button("Connect").clicked() {
                *action = Some(PaneAction::ConnectConfig(p.id.clone()));
                ui.close();
            }
            if ui.button("Connect in split").clicked() {
                *action = Some(PaneAction::ConnectConfigSplit(p.id.clone()));
                ui.close();
            }
            if ui.button("Save as session…").clicked() {
                *action = Some(PaneAction::SaveConfigCopy(p.id.clone()));
                ui.close();
            }
        });
        let mut sub = if p.name == p.host && p.port == 22 {
            String::new()
        } else {
            p.destination()
        };
        let via: Vec<&str> = p
            .jump
            .iter()
            .filter_map(|j| match j {
                JumpHost::Profile(id) => id.strip_prefix(fero_core::ssh_config::ID_PREFIX),
                _ => None,
            })
            .collect();
        if !via.is_empty() {
            if !sub.is_empty() {
                sub.push(' ');
            }
            sub.push_str(&format!("via {}", via.join(", ")));
        }
        if let Some(proxy) = &p.proxy {
            if !sub.is_empty() {
                sub.push(' ');
            }
            sub.push_str(&format!("via {} proxy", proxy.kind.label()));
        }
        if !p.forwards.is_empty() {
            if !sub.is_empty() {
                sub.push_str(" · ");
            }
            let n = p.forwards.len();
            sub.push_str(&format!("{n} forward{}", if n == 1 { "" } else { "s" }));
        }
        if !p.proxy_command.is_empty() {
            if !sub.is_empty() {
                sub.push(' ');
            }
            sub.push_str("via ProxyCommand");
        }
        if !p.tags.is_empty() {
            if !sub.is_empty() {
                sub.push_str(" · ");
            }
            sub.push_str(&crate::tags::shown(&p.tags));
        }
        if h.blocked.is_some() && p.proxy_command.is_empty() {
            ui.colored_label(
                crate::ui_colours::on(ui, egui::Color32::from_rgb(0xe0, 0x60, 0x50)),
                RichText::new("ProxyCommand: needs a shell, not supported").small(),
            );
        } else if !sub.is_empty() {
            ui.weak(RichText::new(sub).small());
        }
    }

    fn sessions(
        &mut self,
        ui: &mut egui::Ui,
        profiles: &ProfileList,
        ssh_hosts: &[SshConfigHost],
    ) -> Option<PaneAction> {
        let mut action = None;
        crate::toolpane::search(ui, &mut self.filter, "Search connections (#tag for a tag)");
        ui.add_space(4.0);
        let filter = self.filter.trim().to_lowercase();
        let matches = |p: &Profile| connection_matches(p, &filter);
        let mut open_group = None;
        crate::toolpane::list(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if profiles.profiles.is_empty() {
                        ui.weak("No saved connections yet. New… adds one.");
                    }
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
                                item("Connect in split", PaneAction::ConnectSplit(p.id.clone()));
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
                            if let Some(proxy) = &p.proxy {
                                if !sub.is_empty() {
                                    sub.push(' ');
                                }
                                sub.push_str(&format!("via {} proxy", proxy.kind.label()));
                            }
                            if !p.forwards.is_empty() {
                                if !sub.is_empty() {
                                    sub.push_str(" · ");
                                }
                                let n = p.forwards.len();
                                sub.push_str(&format!(
                                    "{n} forward{}",
                                    if n == 1 { "" } else { "s" }
                                ));
                            }
                            if !p.tags.is_empty() {
                                if !sub.is_empty() {
                                    sub.push_str(" · ");
                                }
                                sub.push_str(&crate::tags::shown(&p.tags));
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
                            let ids: Vec<String> = members.iter().map(|p| p.id.clone()).collect();
                            let r = egui::CollapsingHeader::new(group).default_open(true).show(
                                ui,
                                |ui| {
                                    for p in members {
                                        row(ui, p);
                                    }
                                },
                            );
                            r.header_response
                                .on_hover_text("Right-click to open all in one tab")
                                .context_menu(|ui| {
                                    let label = if ids.len() > MAX_PANES {
                                        format!("Open the first {MAX_PANES} in one tab")
                                    } else {
                                        format!("Open all {} in one tab", ids.len())
                                    };
                                    if ui.button(label).clicked() {
                                        open_group = Some(ids.clone());
                                        ui.close();
                                    }
                                });
                        }
                    }
                    let listed: Vec<&SshConfigHost> =
                        ssh_hosts.iter().filter(|h| matches(&h.profile)).collect();
                    if !listed.is_empty() {
                        ui.add_space(6.0);
                        egui::CollapsingHeader::new("~/.ssh/config")
                            .default_open(true)
                            .show(ui, |ui| {
                                self.config_hosts(ui, &listed, &mut action);
                            });
                    }
                });
        });
        if let Some(ids) = open_group {
            action = Some(PaneAction::ConnectGroup(ids));
        }
        // Along the bottom, as FeroSSH's: Connect and New, then what the
        // selected connection allows.
        let saved = self
            .selected
            .clone()
            .filter(|id| profiles.get(id).is_some());
        let config = self
            .selected
            .clone()
            .filter(|id| ssh_hosts.iter().any(|h| h.profile.id == *id));
        crate::toolpane::buttons(ui, |ui| {
            let connect = saved
                .clone()
                .map(PaneAction::Connect)
                .or_else(|| config.clone().map(PaneAction::ConnectConfig));
            if ui
                .add_enabled(connect.is_some(), egui::Button::new("Connect"))
                .clicked()
            {
                action = connect;
            }
            if ui
                .button("New…")
                .on_hover_text("Add a saved connection")
                .clicked()
            {
                action = Some(PaneAction::New);
            }
            if let Some(id) = config {
                if ui
                    .button("Save as session…")
                    .on_hover_text(
                        "Copy into a saved session you can edit; ~/.ssh/config is not changed",
                    )
                    .clicked()
                {
                    action = Some(PaneAction::SaveConfigCopy(id));
                }
            } else {
                if ui
                    .add_enabled(saved.is_some(), egui::Button::new("Edit…"))
                    .clicked()
                {
                    action = saved.clone().map(PaneAction::Edit);
                }
                if ui
                    .add_enabled(saved.is_some(), egui::Button::new("Delete…"))
                    .clicked()
                {
                    action = saved.map(PaneAction::Delete);
                }
            }
        });
        action
    }
}

/// Pick a theme name: the built-in ones by group, then the user's.
fn theme_combo(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    custom: &[String],
    none: Option<&str>,
) {
    use crate::theme::{Group, Theme};
    let shown = if value.is_empty() {
        none.unwrap_or_default().to_owned()
    } else {
        value.clone()
    };
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .height(400.0)
        .show_ui(ui, |ui| {
            if let Some(none) = none {
                ui.selectable_value(value, String::new(), none);
            }
            for g in [Group::Dark, Group::Light, Group::Warning, Group::Classic] {
                ui.label(egui::RichText::new(g.label()).weak().small());
                for t in Theme::builtin().iter().filter(|t| t.group() == g) {
                    ui.selectable_value(value, t.name.to_string(), t.name.as_ref());
                }
            }
            if !custom.is_empty() {
                ui.label(egui::RichText::new("Your themes").weak().small());
                for n in custom {
                    ui.selectable_value(value, n.clone(), n);
                }
            }
        });
}

/// A space-separated list in one text field. The text is kept as typed
/// (a trailing space included) while it still reads as the list.
fn list_field(ui: &mut egui::Ui, id: egui::Id, list: &mut Vec<String>) {
    let split = |t: &str| t.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let mut text = ui
        .data(|d| d.get_temp::<String>(id))
        .filter(|t| split(t) == *list)
        .unwrap_or_else(|| list.join(" "));
    if ui
        .add(egui::TextEdit::singleline(&mut text).desired_width(150.0))
        .changed()
    {
        *list = split(&text);
    }
    ui.data_mut(|d| d.insert_temp(id, text));
}

/// Settings › Theme: the default and the rules by host or tag.
fn theme_settings(ui: &mut egui::Ui, s: &mut Settings, custom: &[String]) {
    use crate::theme::{ThemeRule, Tint};
    ui.horizontal(|ui| {
        ui.label("Theme");
        theme_combo(ui, "default-theme", &mut s.theme, custom, None);
    });
    ui.collapsing("Themes by host or tag", |ui| {
        ui.weak(
            "The first rule that matches a session and sets a theme, font or tint \
             gives it that. Hosts are \
             patterns like *.prod.example.com, !sandbox (space-separated); a tag is \
             a saved session's group or an ssh_config host's folder.",
        );
        let mut remove = None;
        let mut swap = None;
        let n = s.theme_rules.len();
        for (i, r) in s.theme_rules.iter_mut().enumerate() {
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Hosts");
                list_field(ui, egui::Id::unique(("rule-hosts", i)), &mut r.hosts);
            });
            ui.horizontal(|ui| {
                ui.label("Tags  ");
                list_field(ui, egui::Id::unique(("rule-tags", i)), &mut r.tags);
            });
            ui.horizontal(|ui| {
                theme_combo(
                    ui,
                    ("rule-theme", i),
                    &mut r.theme,
                    custom,
                    Some("(keep theme)"),
                );
                egui::ComboBox::from_id_salt(("rule-tint", i))
                    .selected_text(match r.tint {
                        Tint::None => "no tint",
                        Tint::Red => "red tint",
                        Tint::Amber => "amber tint",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut r.tint, Tint::None, "no tint");
                        ui.selectable_value(&mut r.tint, Tint::Red, "red tint");
                        ui.selectable_value(&mut r.tint, Tint::Amber, "amber tint");
                    });
                egui::ComboBox::from_id_salt(("rule-font", i))
                    .selected_text(r.font.as_deref().unwrap_or("(keep font)"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut r.font, None, "(keep font)");
                        for family in crate::fonts::CHOICES {
                            if crate::fonts::installed(family) {
                                ui.selectable_value(&mut r.font, Some(family.to_owned()), family);
                            }
                        }
                    });
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(i > 0, egui::Button::new("▲").small())
                    .clicked()
                {
                    swap = Some(i - 1);
                }
                if ui
                    .add_enabled(i + 1 < n, egui::Button::new("▼").small())
                    .clicked()
                {
                    swap = Some(i);
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = swap {
            s.theme_rules.swap(i, i + 1);
        }
        if let Some(i) = remove {
            s.theme_rules.remove(i);
        }
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Add rule").clicked() {
                s.theme_rules.push(ThemeRule::default());
            }
            if ui.button("Default rules").clicked() {
                s.theme_rules = ThemeRule::defaults();
            }
        });
    });
}

fn highlight_settings(ui: &mut egui::Ui, s: &mut Settings) {
    use crate::highlight::{HighlightRule, IP, check, parse_colour};
    ui.checkbox(
        &mut s.highlight,
        "Colour keywords (errors, warnings, IP addresses)",
    );
    ui.collapsing("Keyword rules", |ui| {
        ui.weak(
            "Plain text matches whole words; tick regex for a regular expression. \
             @ip stands for IP addresses. Stop: the view stops following new output \
             at a line that matches (Shift+End or scrolling to the bottom follows again).",
        );
        let mut remove = None;
        let mut swap = None;
        let n = s.highlight_rules.len();
        for (i, r) in s.highlight_rules.iter_mut().enumerate() {
            ui.separator();
            ui.horizontal(|ui| {
                ui.checkbox(&mut r.enabled, "");
                ui.add(
                    egui::TextEdit::singleline(&mut r.name)
                        .hint_text("name")
                        .desired_width(90.0),
                );
                let mut rgb = parse_colour(&r.colour).map_or([224, 176, 64], |c| [c.0, c.1, c.2]);
                if ui.color_edit_button_srgb(&mut rgb).changed() {
                    r.colour = format!("#{:02x}{:02x}{:02x}", rgb[0], rgb[1], rgb[2]);
                }
            });
            ui.add(
                egui::TextEdit::singleline(&mut r.pattern)
                    .font(egui::TextStyle::Monospace)
                    .hint_text(format!("text, regex or {IP}"))
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                ui.checkbox(&mut r.regex, "regex");
                ui.checkbox(&mut r.case_sensitive, "Aa");
                ui.checkbox(&mut r.background, "background");
                ui.checkbox(&mut r.stop, "stop");
            });
            if let Err(e) = check(r) {
                ui.colored_label(
                    crate::ui_colours::on(ui, egui::Color32::from_rgb(0xe0, 0x60, 0x50)),
                    e,
                );
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(i > 0, egui::Button::new("▲").small())
                    .clicked()
                {
                    swap = Some(i - 1);
                }
                if ui
                    .add_enabled(i + 1 < n, egui::Button::new("▼").small())
                    .clicked()
                {
                    swap = Some(i);
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = swap {
            s.highlight_rules.swap(i, i + 1);
        }
        if let Some(i) = remove {
            s.highlight_rules.remove(i);
        }
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Add rule").clicked() {
                s.highlight_rules.push(HighlightRule {
                    name: "New rule".into(),
                    ..HighlightRule::default()
                });
            }
            if ui.button("Default rules").clicked() {
                s.highlight_rules = HighlightRule::defaults();
            }
        });
    });
}

fn settings_page(ui: &mut egui::Ui, s: &mut Settings, files: &FileInfo<'_>) -> Option<PaneAction> {
    let mut action = None;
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
    theme_settings(ui, s, files.custom_themes);
    highlight_settings(ui, s);
    ui.checkbox(&mut s.copy_on_select, "Copy selected text automatically");
    ui.checkbox(
        &mut s.right_click_paste,
        "A right click pastes (Shift+right click: the menu)",
    );
    ui.checkbox(&mut s.allow_title_change, "Let servers set the tab title");
    ui.checkbox(
        &mut s.share_connections,
        "New tabs and splits on a connected host share its connection",
    )
    .on_hover_text(
        "No second login, one-time code or key touch: another channel on the same \
         connection. Applies to terminals opened from now on.",
    );
    ui.horizontal(|ui| {
        ui.label("Escape character");
        ui.add(
            egui::TextEdit::singleline(&mut s.escape_char)
                .hint_text("~")
                .desired_width(48.0),
        )
        .on_hover_text(
            "As OpenSSH's: typed first on a line, then . ends the connection, C opens a \
             command line for forwards, # lists them, ? lists them all. One character, \
             ^ and a letter (^] is Ctrl+]), or none. Applies to terminals opened from now on.",
        );
    });
    if let Err(e) = crate::escape::parse_escape_char(&s.escape_char) {
        ui.weak(format!("Not used: {e}; ~ is used instead."));
    }
    ui.checkbox(
        &mut s.desktop_notifications,
        "Desktop notifications from programs (OSC 9, OSC 777)",
    )
    .on_hover_text("Shown when the tab is not in view; the tab is marked either way");
    ui.checkbox(
        &mut s.bell_notifies,
        "The bell raises a desktop notification too",
    );
    if (s.desktop_notifications || s.bell_notifies)
        && ui.small_button("Test notification").clicked()
        && let Err(e) = feroshell_platform::notify("FeroShell", "Notifications work.")
    {
        ui.ctx().data_mut(|d| {
            d.insert_temp(
                egui::Id::unique("notify-error"),
                format!("Could not notify: {e}"),
            );
        });
    }
    if let Some(e) = ui
        .ctx()
        .data(|d| d.get_temp::<String>(egui::Id::unique("notify-error")))
    {
        ui.weak(e);
    }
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
    ui.checkbox(&mut s.tools_rail, "Tools rail along the left edge");
    ui.checkbox(&mut s.tools_pinned, "Keep tools open")
        .on_hover_text("Off: a click in a terminal closes the side pane again");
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
    ui.heading("Logging");
    ui.label("Log folder");
    ui.horizontal(|ui| {
        let hint = files.log_dir.display().to_string();
        ui.add(
            egui::TextEdit::singleline(&mut s.log_dir)
                .hint_text(hint)
                .desired_width(180.0),
        );
        if ui.button("Default").clicked() {
            s.log_dir.clear();
        }
    });
    ui.horizontal(|ui| {
        ui.label("Format");
        ui.selectable_value(&mut s.log_format, LogFormat::Text, "Text")
            .on_hover_text("Readable text, without colours or escape sequences");
        ui.selectable_value(&mut s.log_format, LogFormat::Raw, "Raw")
            .on_hover_text("Every byte as received; `cat` it in a terminal to see it with colours");
    });
    ui.add_enabled(
        s.log_format == LogFormat::Text,
        egui::Checkbox::new(&mut s.log_timestamps, "Time at the start of each line"),
    );
    ui.checkbox(&mut s.log_all_sessions, "Log every session")
        .on_hover_text("Otherwise only sessions with \"Log this session\" on, and terminals you start logging by hand");
    ui.weak("Logs hold everything the terminal shows, including secrets printed on screen. What you type at a password prompt is not echoed, so it is not in the log.");
    if ui.button("Open log folder").clicked() {
        action = Some(PaneAction::OpenLogFolder);
    }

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
    path(ui, "OpenSSH config (read only)", files.ssh_config);
    action
}

fn size_text(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else {
        format!("{:.1} MB", b / 1024.0 / 1024.0)
    }
}

/// Whether connection `p` passes the search `filter` (lower case): every
/// word in its name, host, user, group or tags; `#tag` needs that tag.
fn connection_matches(p: &Profile, filter: &str) -> bool {
    filter.split_whitespace().all(|w| {
        if w.starts_with('#') {
            return crate::tags::search_hit(&p.tags, w);
        }
        [&p.name, &p.host, &p.user, &p.group]
            .iter()
            .any(|f| f.to_lowercase().contains(w))
            || crate::tags::search_hit(&p.tags, w)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_search_finds_connections_by_tag() {
        let mut p = Profile::new("web", "web.example", "me");
        p.tags = vec!["Production".into(), "eu".into()];
        assert!(connection_matches(&p, ""));
        assert!(connection_matches(&p, "#production"));
        assert!(connection_matches(&p, "web #eu"));
        assert!(connection_matches(&p, "prod"));
        assert!(!connection_matches(&p, "#prod"));
        assert!(!connection_matches(&p, "web #lab"));
    }
}
