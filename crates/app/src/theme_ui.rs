// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › Theme manager, as FeroSSH's (`theme_view.rs`, `theme_panel.rs`,
//! `colour_edit.rs`): the themes by kind (dark, light, warning, classic,
//! the user's own) and the terminal fonts, each with the theme rules that
//! use it; fonts that are not installed are grey. A strip under the list
//! previews the picked theme or font. Apply to this pane (Enter, a double
//! click) gives it to the focused pane; Set as default makes new tabs open
//! with it; Use in a rule… gives it to connections by tag or host; Edit
//! colours… changes a theme's colours (a built-in one into a new theme
//! file).
//!
//! The rows, the search and the colour editor's model are pure and tested;
//! [`Page::show`] draws them.

use std::collections::BTreeSet;

use eframe::egui::{self, Color32, RichText, Sense, Stroke, Vec2, pos2};

use crate::render::Rgb;
use crate::theme::{Theme, ThemeRule};
use crate::toolpane;

/// Which group a row is in, in the order shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    Dark,
    Light,
    Warning,
    Classic,
    /// The themes folder's.
    Custom,
    Fonts,
}

impl Group {
    pub const ALL: [Group; 6] = [
        Group::Dark,
        Group::Light,
        Group::Warning,
        Group::Classic,
        Group::Custom,
        Group::Fonts,
    ];

    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Group::Dark => "Dark themes",
            Group::Light => "Light themes",
            Group::Warning => "Warning themes",
            Group::Classic => "Classic themes",
            Group::Custom => "Your themes",
            Group::Fonts => "Fonts",
        }
    }

    /// A group of themes (not fonts).
    #[must_use]
    pub fn is_themes(self) -> bool {
        self != Group::Fonts
    }

    fn of(g: crate::theme::Group) -> Group {
        match g {
            crate::theme::Group::Dark => Group::Dark,
            crate::theme::Group::Light => Group::Light,
            crate::theme::Group::Warning => Group::Warning,
            crate::theme::Group::Classic => Group::Classic,
        }
    }
}

/// One of the terminal fonts offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Font {
    pub family: String,
    pub installed: bool,
    /// Comes with Windows (else a free download).
    pub windows: bool,
}

impl Font {
    /// FeroShell's font list (FeroSSH's eighteen), as installed here.
    #[must_use]
    pub fn all() -> Vec<Font> {
        crate::fonts::CHOICES
            .iter()
            .enumerate()
            .map(|(i, f)| Font {
                family: (*f).to_owned(),
                installed: crate::fonts::installed(f),
                windows: i < crate::fonts::WINDOWS_FONTS,
            })
            .collect()
    }
}

/// One row: a theme or a font.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub group: Group,
    /// Its place in its own list.
    pub index: usize,
    pub name: String,
    /// Not shown (the group says what it is) but searched: a custom
    /// theme's font, whether a font is installed.
    pub details: String,
    /// The theme rules that pick it, as their matches (`tags lab`).
    pub in_rules: Vec<String>,
    /// Shown grey: a font that is not installed.
    pub dim: bool,
}

impl Row {
    /// The theme this row is, if it is one.
    #[must_use]
    pub fn theme(&self) -> Option<&str> {
        self.group.is_themes().then_some(self.name.as_str())
    }

    /// The font this row is, if it is one.
    #[must_use]
    pub fn font(&self) -> Option<&str> {
        (self.group == Group::Fonts).then_some(self.name.as_str())
    }

    /// What the row is, to find it again when the list is made anew.
    #[must_use]
    pub fn key(&self) -> (Group, String) {
        (self.group, self.name.clone())
    }
}

fn same(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// The rows: the built-in themes by kind, the custom ones (name and what
/// they set besides colours) and `fonts`, each with the rules in `rules`
/// that pick it.
#[must_use]
pub fn rows(rules: &[ThemeRule], custom: &[(String, String)], fonts: &[Font]) -> Vec<Row> {
    let in_rules = |uses: &dyn Fn(&ThemeRule) -> bool| {
        rules
            .iter()
            .filter(|r| uses(r))
            .map(ThemeRule::describe_match)
            .filter(|m| !m.is_empty())
            .collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    for (index, t) in Theme::builtin().iter().enumerate() {
        out.push(Row {
            group: Group::of(t.group()),
            index,
            name: t.name.to_string(),
            details: String::new(),
            in_rules: in_rules(&|r| same(&r.theme, &t.name)),
            dim: false,
        });
    }
    for (index, (name, details)) in custom.iter().enumerate() {
        out.push(Row {
            group: Group::Custom,
            index,
            name: name.clone(),
            details: details.clone(),
            in_rules: in_rules(&|r| same(&r.theme, name)),
            dim: false,
        });
    }
    for (index, f) in fonts.iter().enumerate() {
        let details = match (f.installed, f.windows) {
            (true, true) => "installed, comes with Windows",
            (true, false) => "installed",
            (false, true) => "not installed, comes with Windows",
            (false, false) => "not installed, free download",
        };
        out.push(Row {
            group: Group::Fonts,
            index,
            name: f.family.clone(),
            details: details.to_owned(),
            in_rules: in_rules(&|r| r.font.as_deref().is_some_and(|x| same(x, &f.family))),
            dim: !f.installed,
        });
    }
    out
}

/// The rows a search keeps: every word in a row's name, details or rules
/// (any case); `-word` leaves rows with it out; the word `unused` keeps
/// the rows no rule uses. They stay in their groups, in their order.
#[must_use]
pub fn filter<'a>(rows: &'a [Row], query: &str) -> Vec<&'a Row> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut kept: Vec<&Row> = rows
        .iter()
        .filter(|r| {
            let hay = [r.name.as_str(), r.details.as_str(), &r.in_rules.join(" ")]
                .join(" ")
                .to_lowercase();
            words.iter().all(|w| match w.strip_prefix('-') {
                Some(not) if !not.is_empty() => !hay.contains(not),
                _ if w == "unused" => r.in_rules.is_empty(),
                _ => hay.contains(w.as_str()),
            })
        })
        .collect();
    kept.sort_by_key(|r| (r.group, r.index));
    kept
}

/// What new tabs open with, for the line under the list and the preview.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Defaults {
    pub theme: String,
    pub font: String,
    pub size: f32,
}

/// The line under the list.
#[must_use]
pub fn summary(shown: &[&Row], d: &Defaults, problems: usize) -> String {
    let themes = shown.iter().filter(|r| r.group.is_themes()).count();
    let fonts = shown.iter().filter(|r| r.group == Group::Fonts).count();
    let mut text = format!(
        "New tabs: {}, {} {} pt. {themes} themes, {fonts} fonts shown. Use in a rule… gives \
         one to connections by tag or host.",
        d.theme, d.font, d.size
    );
    match problems {
        0 => {}
        1 => text.push_str(" 1 theme file cannot be read: Settings › Custom themes says why."),
        n => text.push_str(&format!(
            " {n} theme files cannot be read: Settings › Custom themes says why."
        )),
    }
    text
}

/// What the user asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    /// Give the focused pane this theme or font.
    Apply(Row),
    /// New tabs open with this theme or font.
    SetDefault(Row),
    /// Make a rule that gives this theme or font to connections.
    UseInRule(Row),
    /// Change this theme's colours.
    EditColours(Row),
    OpenFolder,
}

/// The theme manager's state.
#[derive(Default)]
pub struct Page {
    query: String,
    selected: Option<(Group, String)>,
    folded: BTreeSet<Group>,
    focus_search: bool,
    last_frame: Option<u64>,
    /// Scroll the picked row into view (after keys or a new pick).
    reveal: bool,
}

impl Page {
    /// The font the picked row is, to have it loaded for the preview.
    #[must_use]
    pub fn picked_font(&self) -> Option<&str> {
        self.selected
            .as_ref()
            .filter(|(g, _)| *g == Group::Fonts)
            .map(|(_, n)| n.as_str())
    }

    /// Pick the row of theme or font `name` (after saving a new theme).
    pub fn select(&mut self, group: Group, name: &str) {
        self.selected = Some((group, name.to_owned()));
        self.folded.remove(&group);
        self.reveal = true;
    }

    /// Draws the tool. `theme_of` gives a theme's colours by name,
    /// `font_of` the egui family to preview a font in (none: not loaded).
    #[allow(clippy::too_many_lines)]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        all: &[Row],
        defaults: &Defaults,
        problems: usize,
        theme_of: &dyn Fn(&str) -> Option<Theme>,
        font_of: &dyn Fn(&str) -> Option<egui::FontFamily>,
    ) -> Option<Pick> {
        let frame = ui.ctx().cumulative_frame_nr();
        if self.last_frame.is_none_or(|f| f + 1 < frame) {
            self.focus_search = true;
            self.reveal = true;
        }
        self.last_frame = Some(frame);
        let mut pick = None;
        let r = toolpane::search(
            ui,
            &mut self.query,
            "Search: a theme, font or rule; -word leaves it out; unused: used by no rule",
        );
        if std::mem::take(&mut self.focus_search) {
            r.request_focus();
        }
        let search_focused = r.has_focus();
        let shown = filter(all, &self.query);
        // The pick stays when the search keeps it, else the first row.
        if !shown
            .iter()
            .any(|r| self.selected.as_ref() == Some(&r.key()))
        {
            self.selected = shown.first().map(|r| r.key());
        }
        // Keys: in the search line or with nothing focused.
        let free = search_focused || ui.ctx().memory(|m| m.focused().is_none());
        if free {
            let visible: Vec<&Row> = shown
                .iter()
                .copied()
                .filter(|r| !self.folded.contains(&r.group))
                .collect();
            let at = visible
                .iter()
                .position(|r| self.selected.as_ref() == Some(&r.key()));
            let (down, up, enter) = ui.input(|i| {
                (
                    i.key_pressed(egui::Key::ArrowDown),
                    i.key_pressed(egui::Key::ArrowUp),
                    i.key_pressed(egui::Key::Enter),
                )
            });
            let to = match (at, down, up) {
                (Some(i), true, _) => Some((i + 1).min(visible.len().saturating_sub(1))),
                (Some(i), _, true) => Some(i.saturating_sub(1)),
                (None, true, _) => Some(0),
                _ => None,
            };
            if let Some(row) = to.and_then(|i| visible.get(i)) {
                self.selected = Some(row.key());
                self.reveal = true;
            }
            if enter
                && let Some(row) = visible
                    .iter()
                    .find(|r| self.selected.as_ref() == Some(&r.key()))
            {
                pick = Some(Pick::Apply((*row).clone()));
            }
        }
        let picked: Option<&Row> = shown
            .iter()
            .copied()
            .find(|r| self.selected.as_ref() == Some(&r.key()));
        let cols = [
            toolpane::Column::grows("Name", 240.0),
            toolpane::Column::grows("Rules", 360.0),
        ];
        // Room under the list: the preview strip and the summary line.
        let under = PREVIEW_HEIGHT + 34.0;
        let bar = ui.spacing().interact_size.y + 14.0;
        let room = (ui.available_height() - bar - under).max(80.0);
        ui.allocate_ui(Vec2::new(ui.available_width(), room), |ui| {
            ui.set_min_height(room);
            let x = toolpane::header(ui, &cols);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for g in Group::ALL {
                        let in_group: Vec<&Row> =
                            shown.iter().copied().filter(|r| r.group == g).collect();
                        if in_group.is_empty() {
                            continue;
                        }
                        let folded = self.folded.contains(&g);
                        if group_header(ui, g, in_group.len(), folded).clicked() {
                            if folded {
                                self.folded.remove(&g);
                            } else {
                                self.folded.insert(g);
                            }
                        }
                        if folded {
                            continue;
                        }
                        for (i, row) in in_group.iter().enumerate() {
                            let on = self.selected.as_ref() == Some(&row.key());
                            let mut name = RichText::new(&row.name);
                            if row.dim {
                                name = name.weak();
                            }
                            let id = (g as u64) << 32 | i as u64;
                            let r = toolpane::row(
                                ui,
                                id,
                                &x,
                                vec![name, RichText::new(row.in_rules.join("; "))],
                                on,
                            );
                            let r = if row.dim {
                                r.on_hover_text(match crate::fonts::page(&row.name) {
                                    Some(_) => {
                                        "Not installed: Apply to this pane opens its \
                                                download page"
                                    }
                                    None => "Not installed here (comes with Windows)",
                                })
                            } else if !row.details.is_empty() {
                                r.on_hover_text(&row.details)
                            } else {
                                r
                            };
                            if on && std::mem::take(&mut self.reveal) {
                                r.scroll_to_me(None);
                            }
                            if r.clicked() || r.secondary_clicked() {
                                self.selected = Some(row.key());
                            }
                            if r.double_clicked() {
                                pick = Some(Pick::Apply((*row).clone()));
                            }
                            r.context_menu(|ui| {
                                if let Some(p) = menu(ui, row) {
                                    pick = Some(p);
                                }
                            });
                        }
                    }
                    toolpane::rest(ui, &x);
                });
        });
        preview(
            ui,
            picked
                .and_then(Row::theme)
                .and_then(theme_of)
                .or_else(|| theme_of(&defaults.theme)),
            picked
                .and_then(Row::font)
                .and_then(font_of)
                .unwrap_or(egui::FontFamily::Monospace),
            defaults.size,
        );
        ui.add(egui::Label::new(RichText::new(summary(&shown, defaults, problems)).weak()).wrap());
        toolpane::buttons(ui, |ui| {
            let any = picked.is_some();
            let theme = picked.is_some_and(|r| r.theme().is_some());
            let button = |ui: &mut egui::Ui, on: bool, label: &str, tip: &str| {
                ui.add_enabled(on, egui::Button::new(label))
                    .on_hover_text(tip)
                    .clicked()
            };
            if button(
                ui,
                any,
                "Apply to this pane",
                "The focused pane gets it (Enter, a double click)",
            ) && let Some(r) = picked
            {
                pick = Some(Pick::Apply(r.clone()));
            }
            if button(ui, any, "Set as default", "New tabs open with it")
                && let Some(r) = picked
            {
                pick = Some(Pick::SetDefault(r.clone()));
            }
            if button(
                ui,
                any,
                "Use in a rule…",
                "Give it to connections by tag or host name",
            ) && let Some(r) = picked
            {
                pick = Some(Pick::UseInRule(r.clone()));
            }
            if button(
                ui,
                theme,
                "Edit colours…",
                "Change its colours (a built-in theme's go into a new theme)",
            ) && let Some(r) = picked
            {
                pick = Some(Pick::EditColours(r.clone()));
            }
            if ui
                .button("Open themes folder")
                .on_hover_text("Your own .theme files, FeroSSH's format")
                .clicked()
            {
                pick = Some(Pick::OpenFolder);
            }
        });
        pick
    }
}

/// The right-click menu of a row: the same commands as the buttons.
fn menu(ui: &mut egui::Ui, row: &Row) -> Option<Pick> {
    let mut pick = None;
    if ui.button("Apply to this pane").clicked() {
        pick = Some(Pick::Apply(row.clone()));
    }
    if ui.button("Set as default").clicked() {
        pick = Some(Pick::SetDefault(row.clone()));
    }
    if ui.button("Use in a rule…").clicked() {
        pick = Some(Pick::UseInRule(row.clone()));
    }
    if row.theme().is_some() && ui.button("Edit colours…").clicked() {
        pick = Some(Pick::EditColours(row.clone()));
    }
    if pick.is_some() {
        ui.close();
    }
    pick
}

/// A group's heading in the list: a fold mark, its title and count, and
/// a line to the right (FeroSSH's list groups).
fn group_header(ui: &mut egui::Ui, g: Group, count: usize, folded: bool) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), toolpane::ROW_HEIGHT),
        Sense::click(),
    );
    let v = ui.visuals();
    let text = format!("{} {}", if folded { "▸" } else { "▾" }, g.title());
    let p = ui.painter();
    let font = egui::TextStyle::Body.resolve(ui.style());
    let title = p.layout_no_wrap(text, font.clone(), v.text_color());
    let left = rect.left() + 5.0;
    let mid = rect.center().y;
    let w = title.size().x;
    p.galley(
        pos2(left, mid - title.size().y / 2.0),
        title,
        v.text_color(),
    );
    let n = p.layout_no_wrap(count.to_string(), font, v.weak_text_color());
    let nx = left + w + 6.0;
    let nw = n.size().x;
    p.galley(pos2(nx, mid - n.size().y / 2.0), n, v.weak_text_color());
    p.hline(
        (nx + nw + 8.0)..=rect.right() - 4.0,
        mid,
        Stroke::new(1.0, v.widgets.noninteractive.bg_stroke.color),
    );
    r.on_hover_text(if folded {
        "Show this group"
    } else {
        "Fold this group away"
    })
}

/// The height of the preview strip.
pub const PREVIEW_HEIGHT: f32 = 64.0;

fn c32(c: Rgb) -> Color32 {
    Color32::from_rgb(c.0, c.1, c.2)
}

/// The preview strip: a prompt and an `ls` in `theme` (none: grey) and
/// `family` at `size` points, and the eight normal colours at the right
/// (FeroSSH's preview).
pub fn preview(ui: &mut egui::Ui, theme: Option<Theme>, family: egui::FontFamily, size: f32) {
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), PREVIEW_HEIGHT),
        Sense::hover(),
    );
    let theme = theme.unwrap_or_default();
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    p.rect_filled(rect, 0.0, c32(theme.background));
    let ansi = |i: usize| theme.ansi.get(i).copied().unwrap_or(theme.foreground);
    let fg = theme.foreground;
    let lines: [&[(&str, Rgb)]; 2] = [
        &[
            ("user@host", ansi(2)),
            (":", fg),
            ("~", ansi(4)),
            ("$ ", fg),
            ("ls", fg),
        ],
        &[
            ("docs  ", ansi(4)),
            ("notes.txt  ", fg),
            ("run.sh  ", ansi(2)),
            ("error.log", ansi(1)),
        ],
    ];
    let pad = 8.0;
    // The size as the terminal draws it (points to egui points: 4/3).
    let px = (size.clamp(6.0, 24.0)) * 4.0 / 3.0;
    let font = egui::FontId::new(px, family);
    let line = (rect.height() - 2.0 * pad) / 2.0;
    for (n, parts) in lines.iter().enumerate() {
        let mut job = egui::text::LayoutJob::default();
        for (text, c) in *parts {
            job.append(text, 0.0, egui::TextFormat::simple(font.clone(), c32(*c)));
        }
        let galley = ui.fonts_mut(|f| f.layout_job(job));
        #[allow(clippy::cast_precision_loss)]
        let top = rect.top() + pad + n as f32 * line + (line - galley.size().y) / 2.0;
        p.galley(pos2(rect.left() + pad, top), galley, c32(fg));
    }
    let swatch = 12.0;
    for i in 0..8usize {
        #[allow(clippy::cast_precision_loss)]
        let right = rect.right() - pad - (7 - i) as f32 * (swatch + 3.0);
        let r = egui::Rect::from_min_max(
            pos2(right - swatch, rect.bottom() - pad - swatch),
            pos2(right, rect.bottom() - pad),
        );
        p.rect_filled(r, 0.0, c32(ansi(i)));
    }
}

/// What the rule form is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Purpose {
    /// Theme manager › Use in a rule…: a rule added after the others.
    #[default]
    UseIn,
    /// Tools › Theme rules › New rule….
    New,
    /// Tools › Theme rules › Edit… of the rule at this place.
    Edit(usize),
}

/// Use in a rule…, New rule… and Edit…: what the form holds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleDraft {
    pub purpose: Purpose,
    /// Whether the form has been drawn: the Enter that opened it does not
    /// also save it.
    pub drawn: bool,
    /// The theme it gives (empty: keeps the theme).
    pub theme: String,
    /// The font it gives.
    pub font: Option<String>,
    /// Tags, space-separated.
    pub tags: String,
    /// Host name patterns, space-separated.
    pub hosts: String,
    pub tint: crate::theme::Tint,
}

impl RuleDraft {
    /// A form for `row`'s theme or font.
    #[must_use]
    pub fn for_row(row: &Row) -> Self {
        Self {
            theme: row.theme().unwrap_or_default().to_owned(),
            font: row.font().map(str::to_owned),
            ..Self::default()
        }
    }

    /// A form for rule `index`, `rule`.
    #[must_use]
    pub fn edit(index: usize, rule: &ThemeRule) -> Self {
        Self {
            purpose: Purpose::Edit(index),
            drawn: false,
            theme: rule.theme.clone(),
            font: rule.font.clone(),
            tags: rule.tags.join(" "),
            hosts: rule.hosts.join(" "),
            tint: rule.tint,
        }
    }

    /// A form for a new rule.
    #[must_use]
    pub fn new_rule() -> Self {
        Self {
            purpose: Purpose::New,
            ..Self::default()
        }
    }

    /// The rule the form makes, or why it makes none.
    ///
    /// # Errors
    /// Nothing to match, or nothing to set.
    pub fn rule(&self) -> Result<ThemeRule, String> {
        let words = |t: &str| t.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        let rule = ThemeRule {
            hosts: words(&self.hosts),
            tags: words(&self.tags),
            theme: self.theme.trim().to_owned(),
            tint: self.tint,
            font: self.font.clone().filter(|f| !f.trim().is_empty()),
        };
        if rule.hosts.is_empty() && rule.tags.is_empty() {
            return Err(
                "Name the connections the rule is for: a tag or a host name pattern.".into(),
            );
        }
        if rule.theme.is_empty() && rule.font.is_none() && rule.tint == crate::theme::Tint::None {
            return Err("Set a theme, a font or a tint.".into());
        }
        Ok(rule)
    }
}

/// A saved session or ssh_config host, as rules see it: name, host name
/// and tags (its own and its group; see [`crate::security::tags_of`]).
pub type Target = (String, String, Vec<String>);

/// The sessions `rule` gives its look to, by name, sorted.
#[must_use]
pub fn covered(rule: &ThemeRule, targets: &[Target]) -> Vec<String> {
    let mut names: Vec<String> = targets
        .iter()
        .filter(|(n, h, t)| rule.matches(n, h, t))
        .map(|(n, _, _)| n.clone())
        .collect();
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup();
    names
}

/// The names in a short list: three, then how many more.
#[must_use]
pub fn name_list(names: &[String]) -> String {
    match names.len() {
        0 => "none of the saved connections yet".into(),
        n if n <= 3 => names.join(", "),
        n => format!(
            "{} and {} more",
            names.get(..3).unwrap_or_default().join(", "),
            n - 3
        ),
    }
}

/// Use in a rule…: the form, in a modal. `Some(Some(rule))` adds it,
/// `Some(None)` is Cancel.
pub fn rule_dialog(
    ctx: &egui::Context,
    d: &mut RuleDraft,
    targets: &[Target],
    themes: &[String],
) -> Option<Option<ThemeRule>> {
    use crate::theme::Tint;
    let mut done = None;
    let modal = egui::Modal::new(egui::Id::unique("theme-rule")).show(ctx, |ui| {
        ui.set_width(440.0);
        ui.heading(match d.purpose {
            Purpose::UseIn => "Use in a rule".to_owned(),
            Purpose::New => "New theme rule".to_owned(),
            Purpose::Edit(i) => format!("Theme rule {}", i + 1),
        });
        ui.weak(
            "Connections with one of these tags (their own tags and their group; any \
             case, * as a wildcard) or a host name matching a pattern \
             (*.prod.example.com, !sandbox) open with this look.",
        );
        ui.add_space(6.0);
        egui::Grid::new("theme-rule-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Tags");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut d.tags)
                        .hint_text("lab production …")
                        .desired_width(300.0),
                );
                if d.tags.is_empty() && d.hosts.is_empty() && !r.has_focus() {
                    r.request_focus();
                }
                ui.end_row();
                ui.label("Host names");
                ui.add(
                    egui::TextEdit::singleline(&mut d.hosts)
                        .hint_text("*.example.com !sandbox")
                        .desired_width(300.0),
                );
                ui.end_row();
                ui.label("Theme");
                egui::ComboBox::from_id_salt("theme-rule-theme")
                    .width(300.0)
                    .selected_text(if d.theme.is_empty() {
                        "(keep the theme)"
                    } else {
                        d.theme.as_str()
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut d.theme, String::new(), "(keep the theme)");
                        for t in themes {
                            ui.selectable_value(&mut d.theme, t.clone(), t);
                        }
                    });
                ui.end_row();
                ui.label("Font");
                egui::ComboBox::from_id_salt("theme-rule-font")
                    .width(300.0)
                    .selected_text(d.font.as_deref().unwrap_or("(keep the font)"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut d.font, None, "(keep the font)");
                        for f in crate::fonts::CHOICES {
                            if crate::fonts::installed(f) {
                                ui.selectable_value(&mut d.font, Some(f.to_owned()), f);
                            }
                        }
                    });
                ui.end_row();
                ui.label("Tint");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut d.tint, Tint::None, "none");
                    ui.radio_value(&mut d.tint, Tint::Red, "red");
                    ui.radio_value(&mut d.tint, Tint::Amber, "amber");
                });
                ui.end_row();
            });
        ui.add_space(6.0);
        let rule = d.rule();
        match &rule {
            Ok(r) => {
                let names = covered(r, targets);
                ui.label(format!("It covers {}.", name_list(&names)));
            }
            Err(e) => {
                ui.weak(e);
            }
        }
        ui.weak(match d.purpose {
            Purpose::Edit(_) => {
                "The first rule that sets a theme, font or tint wins; Move up \
                                 and Move down order them."
            }
            _ => "It goes after your other rules; Tools › Theme rules orders them.",
        });
        let enter = d.drawn && ui.input(|i| i.key_pressed(egui::Key::Enter));
        d.drawn = true;
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let ok = rule.is_ok();
            let label = if matches!(d.purpose, Purpose::Edit(_)) {
                "Save"
            } else {
                "Add rule"
            };
            if ui.add_enabled(ok, egui::Button::new(label)).clicked() || (ok && enter) {
                done = Some(rule.clone().ok());
            }
            if ui.button("Cancel").clicked() {
                done = Some(None);
            }
        });
    });
    if modal.should_close() && done.is_none() {
        done = Some(None);
    }
    done
}

/// Edit colours…: the theme being changed.
#[derive(Debug, Clone)]
pub struct ColourEdit {
    pub original: Theme,
    pub now: Theme,
    /// Each colour as typed.
    hex: Vec<String>,
    /// One of the user's own themes: Save writes its file.
    pub own: bool,
    /// Save as…: the name typed.
    save_as: Option<String>,
}

/// What the colour editor ends with.
#[derive(Debug, Clone, PartialEq)]
pub enum EditDone {
    /// Write the user's theme back with these colours.
    Save(Theme),
    /// Write these colours as a new theme of this name.
    SaveAs(String, Theme),
    Cancel,
}

impl ColourEdit {
    #[must_use]
    pub fn new(theme: Theme, own: bool) -> Self {
        let hex = (0..colours::SLOTS)
            .map(|i| {
                colours::get(&theme, i)
                    .map(colours::hex)
                    .unwrap_or_default()
            })
            .collect();
        Self {
            original: theme.clone(),
            now: theme,
            hex,
            own,
            save_as: None,
        }
    }
}

/// Edit colours… (FeroSSH's dialog): a preview, then each colour as a
/// label, a swatch (a click opens a picker) and its `#RRGGBB`, the plain
/// colours beside the bright ones. `exists` says whether a custom theme
/// has a name already.
#[allow(clippy::too_many_lines)]
pub fn colour_dialog(
    ctx: &egui::Context,
    e: &mut ColourEdit,
    exists: &dyn Fn(&str) -> bool,
) -> Option<EditDone> {
    let mut done = None;
    let mut open = true;
    let screen = ctx.content_rect();
    egui::Window::new(format!("Edit colours: {}", e.original.name))
        .id(egui::Id::unique("edit-colours"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .pivot(egui::Align2::CENTER_CENTER)
        .default_pos(screen.center())
        .show(ctx, |ui| {
            ui.set_width(700.0);
            ui.label(if e.own {
                "Click a colour to pick another, or type it as #RRGGBB. Save changes \
                 this theme; Save as makes a new theme with your colours."
            } else {
                "Click a colour to pick another, or type it as #RRGGBB. A built-in theme \
                 stays as it is: Save as makes a new theme with your colours."
            });
            ui.add_space(8.0);
            colour_preview(ui, &e.now);
            ui.add_space(10.0);
            // Two columns: each plain colour beside its bright one.
            let rows: Vec<[usize; 2]> = [[0, 1], [2, 3]]
                .into_iter()
                .chain((0..8).map(|i| [4 + i, 12 + i]))
                .collect();
            // Fixed widths, so both columns line up (FeroSSH's dialog).
            for pair in rows {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    for (col, slot) in pair.into_iter().enumerate() {
                        if col == 1 {
                            ui.add_space(24.0);
                        }
                        colour_slot(ui, e, slot);
                    }
                });
                ui.add_space(4.0);
            }
            ui.add_space(8.0);
            let changed = colours::changed(&e.original, &e.now);
            ui.label(match changed.len() {
                0 => "No colour changed yet.".to_owned(),
                1 => format!("Changed: {}.", changed.join(", ")),
                n => format!("{n} colours changed: {}.", changed.join(", ")),
            });
            if let Some(name) = &mut e.save_as {
                ui.add_space(8.0);
                let problem = (!name.trim().is_empty())
                    .then(|| crate::theme::check_name(name).err())
                    .flatten();
                ui.horizontal(|ui| {
                    ui.label("Save as");
                    let r = ui.add(egui::TextEdit::singleline(name).desired_width(300.0));
                    if !r.has_focus() && name.is_empty() {
                        r.request_focus();
                    }
                });
                if let Some(p) = &problem {
                    ui.weak(format!("Not usable: {p}."));
                } else if exists(name.trim()) {
                    ui.weak("A theme with this name is there: saving replaces it.");
                }
            }
            ui.add_space(10.0);
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            let button = |ui: &mut egui::Ui, on: bool, label: &str| {
                ui.add_enabled(
                    on,
                    egui::Button::new(label).min_size(Vec2::new(124.0, 32.0)),
                )
                .clicked()
            };
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(name) = e.save_as.clone() {
                    if button(ui, true, "Back") {
                        e.save_as = None;
                    }
                    let ok = !name.trim().is_empty() && crate::theme::check_name(&name).is_ok();
                    let label = if exists(name.trim()) {
                        "Replace"
                    } else {
                        "Save"
                    };
                    if button(ui, ok, label) || (ok && enter) {
                        done = Some(EditDone::SaveAs(name.trim().to_owned(), e.now.clone()));
                    }
                } else {
                    if button(ui, true, "Cancel") {
                        done = Some(EditDone::Cancel);
                    }
                    if button(ui, true, "Save as…") {
                        e.save_as = Some(colours::suggested_name(&e.original.name));
                    }
                    // A built-in theme cannot be changed: Save is grey.
                    if button(ui, e.own && !changed.is_empty(), "Save") {
                        done = Some(EditDone::Save(e.now.clone()));
                    }
                }
            });
        });
    if !open || (done.is_none() && ctx.input(|i| i.key_pressed(egui::Key::Escape))) {
        done = Some(EditDone::Cancel);
    }
    done
}

/// One colour of the editor: its label, a swatch and its `#RRGGBB`.
fn colour_slot(ui: &mut egui::Ui, e: &mut ColourEdit, slot: usize) {
    let Some(c) = colours::get(&e.now, slot) else {
        return;
    };
    ui.allocate_ui_with_layout(
        Vec2::new(132.0, 24.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(132.0);
            ui.label(colours::NAMES.get(slot).copied().unwrap_or_default());
        },
    );
    let mut rgb = [c.0, c.1, c.2];
    let swatch = ui.spacing().interact_size;
    let r = ui.scope(|ui| {
        ui.spacing_mut().interact_size = Vec2::new(52.0, swatch.y.max(24.0));
        ui.color_edit_button_srgb(&mut rgb)
    });
    if r.inner.changed() {
        let c = Rgb(rgb[0], rgb[1], rgb[2]);
        colours::set(&mut e.now, slot, c);
        if let Some(h) = e.hex.get_mut(slot) {
            *h = colours::hex(c);
        }
    }
    if let Some(h) = e.hex.get_mut(slot) {
        let r = ui.add_sized(
            Vec2::new(104.0, 26.0),
            egui::TextEdit::singleline(h)
                .font(egui::TextStyle::Monospace)
                .align(egui::Align2::LEFT_CENTER),
        );
        if r.changed()
            && let Some(c) = colours::parse(h)
        {
            colours::set(&mut e.now, slot, c);
        }
        if r.lost_focus() {
            // Back to the colour it has.
            *h = colours::hex(colours::get(&e.now, slot).unwrap_or(c));
        }
    }
}

/// The colour editor's preview (FeroSSH's): a prompt with `ls --color`
/// and the cursor, then the eight colour names in the plain and in the
/// bright colours.
fn colour_preview(ui: &mut egui::Ui, theme: &Theme) {
    let font = egui::FontId::monospace(14.0);
    let line = ui.fonts_mut(|f| f.row_height(&font)) + 3.0;
    let pad = 10.0;
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 3.0 * line + 2.0 * pad + 8.0),
        Sense::hover(),
    );
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    p.rect_filled(rect, 0.0, c32(theme.background));
    let ansi = |i: usize| theme.ansi.get(i).copied().unwrap_or(theme.foreground);
    let fg = theme.foreground;
    const NAMES: [&str; 8] = [
        "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
    ];
    let mut lines: Vec<Vec<(String, Rgb, Option<Rgb>)>> = vec![vec![
        ("user@host".into(), ansi(2), None),
        (":".into(), fg, None),
        ("~/src".into(), ansi(4), None),
        ("$ ls --color ".into(), fg, None),
        ("x".into(), theme.cursor_text, Some(theme.cursor)),
    ]];
    for bright in [0, 8] {
        lines.push(
            NAMES
                .iter()
                .enumerate()
                .map(|(i, n)| (format!("{n} "), ansi(bright + i), None))
                .collect(),
        );
    }
    for (n, parts) in lines.into_iter().enumerate() {
        let mut job = egui::text::LayoutJob::default();
        for (text, c, bg) in parts {
            let mut f = egui::TextFormat::simple(font.clone(), c32(c));
            if let Some(bg) = bg {
                f.background = c32(bg);
            }
            job.append(&text, 0.0, f);
        }
        let galley = ui.fonts_mut(|f| f.layout_job(job));
        #[allow(clippy::cast_precision_loss)]
        let top = rect.top() + pad + n as f32 * line;
        p.galley(pos2(rect.left() + pad, top), galley, c32(fg));
    }
}

/// The colour editor's model (FeroSSH's `colour_edit.rs`): the colours a
/// theme has, in the order the editor lists them.
pub mod colours {
    use crate::render::Rgb;
    use crate::theme::Theme;

    /// How many colours the editor lists: four, then the 16 ANSI ones.
    pub const SLOTS: usize = 20;

    /// Each colour's label, in the editor's order.
    pub const NAMES: [&str; SLOTS] = [
        "Foreground",
        "Background",
        "Cursor",
        "Cursor text",
        "Black",
        "Red",
        "Green",
        "Yellow",
        "Blue",
        "Magenta",
        "Cyan",
        "White",
        "Bright black",
        "Bright red",
        "Bright green",
        "Bright yellow",
        "Bright blue",
        "Bright magenta",
        "Bright cyan",
        "Bright white",
    ];

    /// Colour `slot` of `theme` (see [`NAMES`]).
    #[must_use]
    pub fn get(theme: &Theme, slot: usize) -> Option<Rgb> {
        match slot {
            0 => Some(theme.foreground),
            1 => Some(theme.background),
            2 => Some(theme.cursor),
            3 => Some(theme.cursor_text),
            n => theme.ansi.get(n.checked_sub(4)?).copied(),
        }
    }

    /// Sets colour `slot` of `theme`; false for no such slot.
    pub fn set(theme: &mut Theme, slot: usize, c: Rgb) -> bool {
        let at = match slot {
            0 => &mut theme.foreground,
            1 => &mut theme.background,
            2 => &mut theme.cursor,
            3 => &mut theme.cursor_text,
            n => match n.checked_sub(4).and_then(|i| theme.ansi.get_mut(i)) {
                Some(c) => c,
                None => return false,
            },
        };
        *at = c;
        true
    }

    /// `c` as theme files write it: `#RRGGBB`.
    #[must_use]
    pub fn hex(c: Rgb) -> String {
        format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2)
    }

    /// A colour typed as `#RRGGBB` or `RRGGBB`: only the full six digits
    /// count, so a half-typed one is no colour yet.
    #[must_use]
    pub fn parse(text: &str) -> Option<Rgb> {
        let t = text.trim();
        let t = t.strip_prefix('#').unwrap_or(t);
        if t.len() != 6 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(t, 16).ok().map(Rgb::hex)
    }

    /// The name Save as suggests for an edited `name`: "My <name>" for a
    /// built-in theme (whose name a theme file may not take).
    #[must_use]
    pub fn suggested_name(name: &str) -> String {
        if Theme::builtin_named(name).is_some() {
            format!("My {name}")
        } else {
            name.to_owned()
        }
    }

    /// The colours that changed from `was` to `now`, by label.
    #[must_use]
    pub fn changed(was: &Theme, now: &Theme) -> Vec<&'static str> {
        NAMES
            .iter()
            .enumerate()
            .filter(|(i, _)| get(was, *i) != get(now, *i))
            .map(|(_, n)| *n)
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn rule(theme: &str, tags: &[&str], font: Option<&str>) -> ThemeRule {
        ThemeRule {
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            theme: theme.into(),
            font: font.map(str::to_owned),
            ..ThemeRule::default()
        }
    }

    fn sample() -> Vec<Row> {
        let rules = [
            rule("Dracula", &["lab"], Some("Hack")),
            rule("", &[], Some("Consolas")),
            rule("production", &["production", "prod"], None),
        ];
        let fonts = [
            Font {
                family: "Consolas".into(),
                installed: true,
                windows: true,
            },
            Font {
                family: "Hack".into(),
                installed: false,
                windows: false,
            },
        ];
        rows(
            &rules,
            &[("Sandstorm".into(), "Noto Sans Mono 18".into())],
            &fonts,
        )
    }

    #[test]
    fn themes_by_kind_then_your_themes_then_fonts_with_their_rules() {
        let rows = sample();
        let n = Theme::builtin().len();
        assert_eq!(rows.len(), n + 1 + 2);
        let prod = rows.iter().find(|r| r.name == "Production").unwrap();
        assert_eq!(prod.group, Group::Warning);
        assert_eq!(prod.in_rules, ["tags production prod"], "any case");
        let dracula = rows.iter().find(|r| r.name == "Dracula").unwrap();
        assert_eq!(dracula.group, Group::Dark);
        assert_eq!(dracula.in_rules, ["tags lab"]);
        assert_eq!(dracula.theme(), Some("Dracula"));
        assert_eq!(dracula.font(), None);
        let sand = rows.iter().find(|r| r.name == "Sandstorm").unwrap();
        assert_eq!(sand.group, Group::Custom);
        let hack = rows.iter().find(|r| r.name == "Hack").unwrap();
        assert!(hack.dim);
        assert_eq!(hack.in_rules, ["tags lab"]);
        assert_eq!(hack.font(), Some("Hack"));
        let consolas = rows.iter().find(|r| r.name == "Consolas").unwrap();
        assert!(
            consolas.in_rules.is_empty(),
            "a rule that matches nothing is not listed"
        );
        assert!(!consolas.dim);
        assert!(
            rows.iter()
                .any(|r| r.group == Group::Classic && r.name == "PuTTY")
        );
        assert!(
            rows.iter()
                .any(|r| r.group == Group::Light && r.name == "Solarized Light")
        );
    }

    #[test]
    fn search_keeps_groups_and_order() {
        let rows = sample();
        let found = filter(&rows, "dracula");
        assert_eq!(found.len(), 1);
        let lab = filter(&rows, "lab");
        let names: Vec<&str> = lab.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Dracula", "Hack"], "theme before font");
        assert!(
            filter(&rows, "unused")
                .iter()
                .all(|r| r.in_rules.is_empty())
        );
        assert!(
            filter(&rows, "unused")
                .iter()
                .any(|r| r.name == "Sandstorm")
        );
        assert!(
            filter(&rows, "-installed")
                .iter()
                .all(|r| r.group != Group::Fonts)
        );
        assert_eq!(filter(&rows, "noto").len(), 1, "a custom theme's font");
        let all = filter(&rows, "");
        let mut sorted = all.clone();
        sorted.sort_by_key(|r| (r.group, r.index));
        assert_eq!(all, sorted);
    }

    #[test]
    fn the_summary_says_what_new_tabs_get() {
        let rows = sample();
        let shown = filter(&rows, "");
        let d = Defaults {
            theme: "GitHub Dark".into(),
            font: "Cascadia Mono".into(),
            size: 11.0,
        };
        let s = summary(&shown, &d, 0);
        assert!(
            s.starts_with(&format!(
                "New tabs: GitHub Dark, Cascadia Mono 11 pt. {} themes, 2 fonts shown.",
                Theme::builtin().len() + 1
            )),
            "{s}"
        );
        assert!(summary(&shown, &d, 2).contains("2 theme files cannot be read"));
    }

    #[test]
    fn a_rule_describes_its_match() {
        let mut r = rule("Nord", &["a", " ", "b"], None);
        assert_eq!(r.describe_match(), "tags a b");
        r.hosts = vec!["*.example.com".into()];
        assert_eq!(r.describe_match(), "tags a b; hosts *.example.com");
    }

    #[test]
    fn use_in_a_rule_needs_a_match_and_a_look() {
        let row = sample().into_iter().find(|r| r.name == "Hack").unwrap();
        let mut d = RuleDraft::for_row(&row);
        assert_eq!(d.font.as_deref(), Some("Hack"));
        assert!(d.theme.is_empty());
        assert!(d.rule().unwrap_err().starts_with("Name the connections"));
        d.tags = " lab  db ".into();
        let r = d.rule().unwrap();
        assert_eq!(r.tags, ["lab", "db"]);
        assert_eq!(r.font.as_deref(), Some("Hack"));
        d.font = None;
        assert_eq!(d.rule().unwrap_err(), "Set a theme, a font or a tint.");
        let targets: Vec<Target> = vec![
            ("pi".into(), "pi.lan".into(), vec!["Lab".into()]),
            ("web".into(), "web.example.com".into(), Vec::new()),
            ("db1".into(), "db1".into(), vec!["eu".into(), "db".into()]),
        ];
        let rule = ThemeRule {
            tags: vec!["lab".into(), "db".into()],
            theme: "Nord".into(),
            ..ThemeRule::default()
        };
        assert_eq!(covered(&rule, &targets), ["db1", "pi"]);
        let hosts = ThemeRule {
            hosts: vec!["*.example.com".into()],
            theme: "Nord".into(),
            ..ThemeRule::default()
        };
        assert_eq!(covered(&hosts, &targets), ["web"]);
        let names: Vec<String> = (1..=5).map(|i| format!("h{i}")).collect();
        assert_eq!(name_list(&names), "h1, h2, h3 and 2 more");
        assert_eq!(name_list(&[]), "none of the saved connections yet");
    }

    #[test]
    fn every_colour_slot_reads_and_writes_its_own() {
        use colours::*;
        let mut t = Theme::builtin_named("Dracula").unwrap().clone();
        for (slot, name) in NAMES.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let c = Rgb(slot as u8, 1, 2);
            assert!(set(&mut t, slot, c));
            assert_eq!(get(&t, slot), Some(c), "{name}");
        }
        assert_eq!(t.cursor_text, Rgb(3, 1, 2));
        assert_eq!(t.ansi[0], Rgb(4, 1, 2));
        assert_eq!(t.ansi[15], Rgb(19, 1, 2));
        assert!(!set(&mut t, SLOTS, Rgb(9, 9, 9)));
        assert_eq!(parse(" 88c0d0 "), Some(Rgb::hex(0x88C0D0)));
        assert_eq!(parse("#fa0"), None, "half typed is no colour yet");
        assert_eq!(parse("#GG0000"), None);
        assert_eq!(hex(Rgb(1, 0xAB, 0xFF)), "#01ABFF");
        assert_eq!(suggested_name("Nord"), "My Nord");
        assert!(crate::theme::check_name(&suggested_name("Nord")).is_ok());
        assert_eq!(suggested_name("Sandstorm"), "Sandstorm");
        let was = Theme::builtin_named("Nord").unwrap().clone();
        let mut now = was.clone();
        assert!(changed(&was, &now).is_empty());
        set(&mut now, 1, Rgb(0, 0, 0));
        set(&mut now, 13, Rgb(1, 2, 3));
        assert_eq!(changed(&was, &now), ["Background", "Bright red"]);
    }
}
