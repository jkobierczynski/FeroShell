// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › Theme manager, as FeroSSH's: the looks in foldable groups (the
//! built-in themes by kind, your own from the themes folder, and the
//! eighteen terminal fonts, greyed when not installed), with the theme
//! rules that use each. A strip under the list previews the picked theme
//! in the default font, or the picked font in the default theme; the line
//! below says what new tabs open with.
//!
//! Apply to this pane (Enter or a double click), Set as default, Use in a
//! rule…, Edit colours… (`colour_editor.rs`) and Open themes folder act on
//! the picked row; the app carries them out.

use std::collections::HashSet;

use eframe::egui::{self, Color32, FontId, Rect, Sense, Stroke, pos2, vec2};

use crate::render::Rgb;
use crate::theme::{Group as Kind, Library, Theme, ThemeRule};

/// A group of rows, in the order shown.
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

    #[must_use]
    pub fn is_themes(self) -> bool {
        self != Group::Fonts
    }
}

/// One row: a theme or a font.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub group: Group,
    /// Its place in its own list.
    pub index: usize,
    pub name: String,
    /// The theme rules that pick it, as their matches (`tags lab`).
    pub rules: Vec<String>,
    /// Not searched by name but by word: "installed", "download".
    pub details: String,
    /// Greyed: a font that is not installed.
    pub dim: bool,
}

/// What a rule matches, as the Rules column says it: `hosts *.prod tags
/// production prod`.
#[must_use]
pub fn rule_text(r: &ThemeRule) -> String {
    let words = |v: &[String]| {
        v.iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut parts = Vec::new();
    let hosts = words(&r.hosts);
    if !hosts.is_empty() {
        parts.push(format!("hosts {hosts}"));
    }
    let tags = words(&r.tags);
    if !tags.is_empty() {
        parts.push(format!("tags {tags}"));
    }
    if parts.is_empty() {
        "(matches nothing yet)".to_owned()
    } else {
        parts.join(" ")
    }
}

/// Every row: the built-in themes, `custom` (the themes folder's names),
/// and the fonts (`installed` says which the system has).
#[must_use]
pub fn rows(rules: &[ThemeRule], custom: &[String], installed: &dyn Fn(&str) -> bool) -> Vec<Row> {
    let used_by = |name: &str| {
        rules
            .iter()
            .filter(|r| r.theme.trim().eq_ignore_ascii_case(name))
            .map(rule_text)
            .collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    for (index, t) in Theme::builtin().iter().enumerate() {
        let group = match t.group() {
            Kind::Dark => Group::Dark,
            Kind::Light => Group::Light,
            Kind::Warning => Group::Warning,
            Kind::Classic => Group::Classic,
        };
        out.push(Row {
            group,
            index,
            name: t.name.to_string(),
            rules: used_by(&t.name),
            details: String::new(),
            dim: false,
        });
    }
    for (index, name) in custom.iter().enumerate() {
        out.push(Row {
            group: Group::Custom,
            index,
            name: name.clone(),
            rules: used_by(name),
            details: String::new(),
            dim: false,
        });
    }
    for (index, family) in crate::fonts::CHOICES.iter().enumerate() {
        let on = installed(family);
        let windows = index < crate::fonts::WINDOWS_FONTS;
        out.push(Row {
            group: Group::Fonts,
            index,
            name: (*family).to_owned(),
            // FeroShell's rules give no font.
            rules: Vec::new(),
            details: match (on, windows) {
                (true, true) => "installed, comes with Windows",
                (true, false) => "installed",
                (false, true) => "not installed",
                (false, false) => "not installed, free download",
            }
            .to_owned(),
            dim: !on,
        });
    }
    out
}

/// The rows a search keeps: every word in a row's name, details or rules
/// (any case); `-word` leaves rows with it out; `unused` keeps the rows
/// no rule uses (FeroSSH's search).
#[must_use]
pub fn filter<'a>(rows: &'a [Row], query: &str) -> Vec<&'a Row> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    rows.iter()
        .filter(|r| {
            let hay = format!("{} {} {}", r.name, r.details, r.rules.join(" ")).to_lowercase();
            words.iter().all(|w| match w.strip_prefix('-') {
                Some(not) if !not.is_empty() => !hay.contains(not),
                _ if w == "unused" => r.rules.is_empty(),
                _ => hay.contains(w.as_str()),
            })
        })
        .collect()
}

/// Which column the list is sorted by (within the groups).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Name,
    Rules,
}

/// Sorts `rows` within their groups: by `by` (the other way round when
/// `descending`), or by their own order.
fn sort(rows: &mut [&Row], by: Option<Column>, descending: bool) {
    rows.sort_by(|a, b| {
        let o = match by {
            None => a.index.cmp(&b.index),
            Some(Column::Name) => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            Some(Column::Rules) => a.rules.len().cmp(&b.rules.len()),
        };
        let o = if descending { o.reverse() } else { o };
        a.group.cmp(&b.group).then(o).then(a.index.cmp(&b.index))
    });
}

/// What the user asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    /// Put the theme or font on the focused pane.
    Apply(Row),
    /// New tabs open with it.
    SetDefault(Row),
    /// A new theme rule with this theme.
    UseInRule(Row),
    /// The colour editor for this theme.
    EditColours(String),
    OpenFolder,
}

/// What the page shows besides its own state.
pub struct View<'a> {
    pub rows: &'a [Row],
    pub themes: &'a Library,
    /// What new tabs open with.
    pub default_theme: &'a str,
    pub default_font: &'a str,
    pub default_size: f32,
    /// The egui family a font previews in, once loaded.
    pub font_family: &'a dyn Fn(&str) -> Option<egui::FontFamily>,
}

/// The page's state.
#[derive(Debug, Default)]
pub struct Page {
    query: String,
    selected: Option<(Group, String)>,
    collapsed: HashSet<Group>,
    sort: Option<Column>,
    descending: bool,
}

const ROW: f32 = 19.0;
const PAD: f32 = 6.0;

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

fn c32(c: Rgb) -> Color32 {
    Color32::from_rgb(c.0, c.1, c.2)
}

impl Page {
    /// The font the picked row is, to be loaded for the preview.
    #[must_use]
    pub fn preview_font(&self) -> Option<&str> {
        self.selected
            .as_ref()
            .filter(|(g, _)| *g == Group::Fonts)
            .map(|(_, n)| n.as_str())
    }

    /// Draw the page; what the user asked for, if anything.
    pub fn show(&mut self, ui: &mut egui::Ui, view: &View<'_>) -> Option<Pick> {
        let mut pick = None;
        let search = ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text(
                    "Search: a theme, font or tag; -word leaves it out; unused: used by none",
                )
                .desired_width(f32::INFINITY),
        );
        let mut shown = filter(view.rows, &self.query);
        sort(&mut shown, self.sort, self.descending);
        let selected: Option<Row> = self
            .selected
            .as_ref()
            .and_then(|(g, n)| shown.iter().find(|r| r.group == *g && &r.name == n))
            .map(|r| (*r).clone());
        if search.lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter))
            && let Some(r) = &selected
        {
            pick = Some(Pick::Apply(r.clone()));
        }

        // The buttons, the line and the preview from the bottom up; the
        // list takes the rest.
        let is_theme = selected.as_ref().is_some_and(|r| r.group.is_themes());
        let is_font = selected.as_ref().is_some_and(|r| r.group == Group::Fonts);
        let dim = selected.as_ref().is_some_and(|r| r.dim);
        let themes = shown.iter().filter(|r| r.group.is_themes()).count();
        let fonts = shown.len() - themes;
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            // One row of buttons, or two where the pane is narrow (the
            // lower row drawn first: this is bottom up).
            let all = [0, 1, 2, 3, 4];
            let rows: Vec<&[usize]> = if ui.available_width() < 600.0 {
                vec![&all[3..], &all[..3]]
            } else {
                vec![&all[..]]
            };
            for row in rows {
                ui.horizontal(|ui| {
                    for i in row {
                        let (label, on, tip) = match i {
                            0 => (
                                if dim {
                                    "Download…"
                                } else {
                                    "Apply to this pane"
                                },
                                selected.is_some(),
                                "Put it on the focused pane (Enter or a double click)",
                            ),
                            1 => (
                                "Set as default",
                                selected.is_some() && !dim,
                                "New tabs open with it from now on",
                            ),
                            2 => (
                                "Use in a rule…",
                                is_theme,
                                if is_font {
                                    "Theme rules give a theme (and a tint): a font is set per \
                                     pane or as the default"
                                } else {
                                    "A new rule in Settings › Themes by host or tag, with this \
                                     theme"
                                },
                            ),
                            3 => (
                                "Edit colours…",
                                is_theme,
                                "Its colours, each with a swatch and #RRGGBB",
                            ),
                            _ => ("Open themes folder", true, "Your own theme files"),
                        };
                        let r = ui
                            .add_enabled(on, egui::Button::new(label))
                            .on_hover_text(tip);
                        let r = if on { r } else { r.on_disabled_hover_text(tip) };
                        if r.clicked() {
                            pick = match (i, &selected) {
                                (4, _) => Some(Pick::OpenFolder),
                                (0, Some(r)) => Some(Pick::Apply(r.clone())),
                                (1, Some(r)) => Some(Pick::SetDefault(r.clone())),
                                (2, Some(r)) => Some(Pick::UseInRule(r.clone())),
                                (3, Some(r)) => Some(Pick::EditColours(r.name.clone())),
                                _ => pick.take(),
                            };
                        }
                    }
                });
            }
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!(
                        "New tabs: {}, {} {} pt. {themes} themes, {fonts} fonts shown. Use in \
                         a rule… gives a theme to connections by tag or host.",
                        view.default_theme, view.default_font, view.default_size
                    ))
                    .small()
                    .weak(),
                )
                .wrap(),
            );
            preview(ui, selected.as_ref(), view);
            ui.add_space(4.0);
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                let width = ui.available_width();
                let name_w = (width * 0.42).max(140.0);
                ui.spacing_mut().item_spacing.y = 0.0;
                self.header(ui, width, name_w);
                egui::ScrollArea::vertical()
                    .id_salt("theme-manager")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for g in Group::ALL {
                            let in_group: Vec<&&Row> =
                                shown.iter().filter(|r| r.group == g).collect();
                            if in_group.is_empty() {
                                continue;
                            }
                            self.group_header(ui, g, in_group.len(), width);
                            if self.collapsed.contains(&g) {
                                continue;
                            }
                            for (i, r) in in_group.into_iter().enumerate() {
                                if let Some(p) = self.row(ui, r, i, width, name_w) {
                                    pick = Some(p);
                                }
                            }
                        }
                    });
            });
        });
        pick
    }

    fn header(&mut self, ui: &mut egui::Ui, width: f32, name_w: f32) {
        let (rect, _) = ui.allocate_exact_size(vec2(width, ROW), Sense::hover());
        let visuals = ui.visuals().clone();
        ui.painter().rect_filled(rect, 0.0, visuals.faint_bg_color);
        let line = Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color);
        let text = visuals.strong_text_color();
        for (c, x0, w) in [
            (Column::Name, rect.min.x, name_w),
            (Column::Rules, rect.min.x + name_w, width - name_w),
        ] {
            let r = Rect::from_min_size(pos2(x0, rect.min.y), vec2(w, ROW));
            let resp = ui
                .interact(
                    r,
                    ui.scope_id().with(("tm-col", c == Column::Name)),
                    Sense::click(),
                )
                .on_hover_text("Sort by this column within the groups (again: the other way)");
            if resp.hovered() {
                ui.painter()
                    .rect_filled(r, 0.0, visuals.widgets.hovered.weak_bg_fill);
            }
            let title = match c {
                Column::Name => "Name",
                Column::Rules => "Rules",
            };
            let title = if self.sort == Some(c) {
                format!("{title} {}", if self.descending { "▼" } else { "▲" })
            } else {
                title.to_owned()
            };
            let g = cell(ui, &title, w, text);
            ui.painter().galley(
                pos2(r.min.x + PAD, r.center().y - g.size().y / 2.0),
                g,
                text,
            );
            ui.painter().vline(r.max.x - 0.5, r.y_range(), line);
            if resp.clicked() {
                match self.sort {
                    Some(s) if s == c && !self.descending => self.descending = true,
                    Some(s) if s == c => {
                        self.sort = None;
                        self.descending = false;
                    }
                    _ => {
                        self.sort = Some(c);
                        self.descending = false;
                    }
                }
            }
        }
    }

    fn group_header(&mut self, ui: &mut egui::Ui, g: Group, n: usize, width: f32) {
        let (rect, resp) = ui.allocate_exact_size(vec2(width, ROW + 2.0), Sense::click());
        let visuals = ui.visuals().clone();
        let open = !self.collapsed.contains(&g);
        let text = visuals.text_color();
        let dim = visuals.weak_text_color();
        let arrow = if open { "▾" } else { "▸" };
        let painter = ui.painter();
        let a = painter.layout_no_wrap(
            format!("{arrow} {}", g.title()),
            FontId::proportional(13.0),
            text,
        );
        let x = rect.min.x + PAD;
        let y = rect.center().y - a.size().y / 2.0;
        let after = x + a.size().x + 5.0;
        painter.galley(pos2(x, y), a, text);
        let count = painter.layout_no_wrap(n.to_string(), FontId::proportional(12.0), dim);
        let end = after + count.size().x + 6.0;
        painter.galley(
            pos2(after, rect.center().y - count.size().y / 2.0),
            count,
            dim,
        );
        painter.hline(
            end..=rect.max.x - PAD,
            rect.center().y,
            Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color),
        );
        if resp.clicked() && !self.collapsed.insert(g) {
            self.collapsed.remove(&g);
        }
    }

    fn row(
        &mut self,
        ui: &mut egui::Ui,
        r: &Row,
        i: usize,
        width: f32,
        name_w: f32,
    ) -> Option<Pick> {
        let (rect, resp) = ui.allocate_exact_size(vec2(width, ROW), Sense::click());
        let visuals = ui.visuals().clone();
        let on = self.selected.as_ref() == Some(&(r.group, r.name.clone()));
        if on {
            ui.painter()
                .rect_filled(rect, 0.0, visuals.selection.bg_fill);
        } else if resp.hovered() {
            ui.painter()
                .rect_filled(rect, 0.0, visuals.widgets.hovered.weak_bg_fill);
        } else if i % 2 == 1 {
            ui.painter().rect_filled(rect, 0.0, visuals.faint_bg_color);
        }
        let colour = if on {
            visuals.selection.stroke.color
        } else if r.dim {
            visuals.weak_text_color()
        } else {
            visuals.text_color()
        };
        let g = cell(ui, &r.name, name_w, colour);
        ui.painter().galley(
            pos2(rect.min.x + PAD, rect.center().y - g.size().y / 2.0),
            g,
            colour,
        );
        let line = Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color);
        ui.painter()
            .vline(rect.min.x + name_w - 0.5, rect.y_range(), line);
        let g = cell(ui, &r.rules.join("; "), width - name_w, colour);
        ui.painter().galley(
            pos2(
                rect.min.x + name_w + PAD,
                rect.center().y - g.size().y / 2.0,
            ),
            g,
            colour,
        );
        let resp = if r.details.is_empty() {
            resp
        } else {
            resp.on_hover_text(&r.details)
        };
        if resp.clicked() || resp.double_clicked() {
            self.selected = Some((r.group, r.name.clone()));
        }
        resp.double_clicked().then(|| Pick::Apply(r.clone()))
    }
}

/// The strip under the list: a prompt and an `ls` in the picked theme
/// (or the default one, for a font), in the picked font (or the default
/// one), with the theme's eight colours at the right.
fn preview(ui: &mut egui::Ui, row: Option<&Row>, view: &View<'_>) {
    let theme_name = row
        .filter(|r| r.group.is_themes())
        .map_or(view.default_theme, |r| r.name.as_str());
    let theme = view.themes.find(theme_name).unwrap_or_default();
    let family = row
        .filter(|r| r.group == Group::Fonts)
        .and_then(|r| (view.font_family)(&r.name))
        .unwrap_or(egui::FontFamily::Monospace);
    let font = FontId::new(14.0, family);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 50.0), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 0.0, c32(theme.background));
    let mut job = egui::text::LayoutJob::default();
    let mut add = |text: &str, c: Rgb| {
        job.append(text, 0.0, egui::TextFormat::simple(font.clone(), c32(c)));
    };
    add("user@host", theme.ansi[10]);
    add(":", theme.foreground);
    add("~", theme.ansi[12]);
    add("$ ls\n", theme.foreground);
    add("docs", theme.ansi[12]);
    add("  notes.txt  ", theme.foreground);
    add("run.sh", theme.ansi[10]);
    add("  ", theme.foreground);
    add("error.log", theme.ansi[9]);
    let g = ui.fonts_mut(|f| f.layout_job(job));
    p.galley(
        pos2(rect.min.x + 8.0, rect.min.y + 4.0),
        g,
        c32(theme.foreground),
    );
    let s = 9.0;
    for (i, c) in theme.ansi[..8].iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let x = rect.max.x - 8.0 - (8 - i) as f32 * (s + 2.0);
        p.rect_filled(
            Rect::from_min_size(pos2(x, rect.max.y - s - 6.0), vec2(s, s)),
            0.0,
            c32(*c),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Row> {
        let rules = [
            ThemeRule {
                tags: vec!["production".into(), "prod".into()],
                theme: "Production".into(),
                ..ThemeRule::default()
            },
            ThemeRule {
                hosts: vec!["*.lab".into()],
                theme: "mine".into(),
                ..ThemeRule::default()
            },
        ];
        rows(&rules, &["Mine".to_owned()], &|f| f == "DejaVu Sans Mono")
    }

    #[test]
    fn rows_list_every_look_with_the_rules_using_it() {
        let r = sample();
        assert_eq!(
            r.len(),
            Theme::builtin().len() + 1 + crate::fonts::CHOICES.len()
        );
        let prod = r.iter().find(|r| r.name == "Production").unwrap();
        assert_eq!(
            (prod.group, prod.rules.clone()),
            (Group::Warning, vec!["tags production prod".to_owned()])
        );
        let mine = r.iter().find(|r| r.name == "Mine").unwrap();
        assert_eq!(
            (mine.group, mine.rules.clone()),
            (Group::Custom, vec!["hosts *.lab".to_owned()])
        );
        let dejavu = r.iter().find(|r| r.name == "DejaVu Sans Mono").unwrap();
        assert!(!dejavu.dim);
        assert!(r.iter().find(|r| r.name == "Consolas").unwrap().dim);
    }

    #[test]
    fn search_takes_words_minus_words_and_unused() {
        let r = sample();
        let names = |q: &str| {
            filter(&r, q)
                .iter()
                .map(|r| r.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names("prod"), ["Production"]);
        assert!(names("download").contains(&"Fira Code".to_owned()));
        assert!(!names("download").contains(&"DejaVu Sans Mono".to_owned()));
        assert!(!names("unused").contains(&"Production".to_owned()));
        assert!(!names("mono -installed").contains(&"DejaVu Sans Mono".to_owned()));
    }

    #[test]
    fn sorting_stays_within_the_groups() {
        let r = sample();
        let mut shown = filter(&r, "");
        sort(&mut shown, Some(Column::Name), true);
        let groups: Vec<Group> = shown.iter().map(|r| r.group).collect();
        let mut sorted = groups.clone();
        sorted.sort();
        assert_eq!(groups, sorted);
        let fonts: Vec<&str> = shown
            .iter()
            .filter(|r| r.group == Group::Fonts)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(fonts.first(), Some(&"Victor Mono"));
    }

    #[test]
    fn a_rule_says_what_it_matches() {
        assert_eq!(
            rule_text(&ThemeRule {
                hosts: vec!["*.prod".into(), " ".into()],
                tags: vec!["prod".into()],
                ..ThemeRule::default()
            }),
            "hosts *.prod tags prod"
        );
        assert_eq!(rule_text(&ThemeRule::default()), "(matches nothing yet)");
    }
}
