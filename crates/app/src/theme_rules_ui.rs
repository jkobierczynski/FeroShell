// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › Theme rules, as FeroSSH's: the rules in the order they are
//! tried, each with what it matches, the look it gives and the saved
//! connections it covers, so a rule that covers nothing, or that earlier
//! rules hide, stands out. New rule…, Edit…, Move up, Move down and
//! Delete… change the rules in the settings.

use eframe::egui::{self, RichText, Sense};

use crate::security_ui::clean;
use crate::theme::{ThemeRule, Tint};
use crate::theme_ui::{RuleDraft, Target, name_list, rule_dialog};
use crate::toolpane;

/// One rule, as listed.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// Where it sits in the settings' list (the order they are tried).
    pub index: usize,
    pub rule: ThemeRule,
    /// The connections it matches, by name, sorted.
    pub used_by: Vec<String>,
    /// Those it gives something to: for the others, earlier rules already
    /// set everything it sets.
    pub decides: Vec<String>,
}

impl Row {
    /// Whether it matches connections but earlier rules decide all of them.
    #[must_use]
    pub fn hidden(&self) -> bool {
        !self.used_by.is_empty() && self.decides.is_empty()
    }
}

/// A column of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Number,
    Matches,
    Look,
    Connections,
}

impl Column {
    pub const ALL: [Column; 4] = [
        Column::Number,
        Column::Matches,
        Column::Look,
        Column::Connections,
    ];

    fn tool(self) -> toolpane::Column {
        match self {
            Column::Number => toolpane::Column::fixed("#", 36.0),
            Column::Matches => toolpane::Column::grows("Matches", 260.0),
            Column::Look => toolpane::Column::grows("Look", 280.0),
            Column::Connections => toolpane::Column::grows("Connections", 320.0),
        }
    }
}

/// The width of the list's pane.
#[must_use]
pub fn width() -> f32 {
    36.0 + 260.0 + 280.0 + 320.0 + 30.0
}

/// What `rule` sets: the theme, the tint and the font.
fn sets(rule: &ThemeRule) -> [bool; 3] {
    [
        !rule.theme.trim().is_empty(),
        rule.tint != Tint::None,
        rule.font.as_deref().is_some_and(|f| !f.trim().is_empty()),
    ]
}

/// The rows for `rules`, each with the connections of `all` it matches
/// and those it decides something for (the first matching rule that sets
/// a theme, tint or font gives it).
#[must_use]
pub fn rows(rules: &[ThemeRule], all: &[Target]) -> Vec<Row> {
    let mut out: Vec<Row> = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| Row {
            index,
            rule: rule.clone(),
            used_by: Vec::new(),
            decides: Vec::new(),
        })
        .collect();
    for (name, host, tags) in all {
        let mut taken = [false; 3];
        for row in &mut out {
            if !row.rule.matches(name, host, tags) {
                continue;
            }
            row.used_by.push(name.clone());
            let gives = sets(&row.rule);
            if gives.iter().zip(taken).any(|(g, t)| *g && !t) {
                row.decides.push(name.clone());
            }
            for (t, g) in taken.iter_mut().zip(gives) {
                *t |= g;
            }
        }
    }
    for row in &mut out {
        for list in [&mut row.used_by, &mut row.decides] {
            list.sort_by_key(|n| n.to_lowercase());
            list.dedup();
        }
    }
    out
}

/// A rule's look in words: `theme Production, red tint, font Hack`.
#[must_use]
pub fn look_text(rule: &ThemeRule) -> String {
    let mut parts = Vec::new();
    if !rule.theme.trim().is_empty() {
        parts.push(format!("theme {}", rule.theme.trim()));
    }
    match rule.tint {
        Tint::Red => parts.push("red tint".to_owned()),
        Tint::Amber => parts.push("amber tint".to_owned()),
        Tint::None => {}
    }
    if let Some(f) = rule.font.as_deref().filter(|f| !f.trim().is_empty()) {
        parts.push(format!("font {}", f.trim()));
    }
    if parts.is_empty() {
        "nothing".to_owned()
    } else {
        parts.join(", ")
    }
}

/// Cell `column` of `row`.
#[must_use]
pub fn text(row: &Row, column: Column) -> String {
    let raw = match column {
        Column::Number => (row.index + 1).to_string(),
        Column::Matches => match row.rule.describe_match() {
            m if m.is_empty() => "nothing".to_owned(),
            m => m,
        },
        Column::Look => look_text(&row.rule),
        Column::Connections => {
            let list = match row.used_by.len() {
                0 => "none".to_owned(),
                n if n <= 3 => row.used_by.join(", "),
                n => format!(
                    "{n}: {}, …",
                    row.used_by.get(..3).unwrap_or_default().join(", ")
                ),
            };
            if row.hidden() {
                format!("{list} (earlier rules decide)")
            } else {
                list
            }
        }
    };
    clean(&raw)
}

/// The rows a search keeps: every word in what a row matches, its look
/// or connections (any case); `-word` leaves rows with it out; `nothing`
/// keeps the rules that cover no connection, `hidden` those earlier
/// rules hide.
#[must_use]
pub fn filter<'a>(rows: &'a [Row], query: &str) -> Vec<&'a Row> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    rows.iter()
        .filter(|r| {
            let hay = [
                r.rule.describe_match(),
                look_text(&r.rule),
                r.used_by.join(" "),
            ]
            .join(" ")
            .to_lowercase();
            words.iter().all(|w| match w.strip_prefix('-') {
                Some(not) if !not.is_empty() => !hay.contains(not),
                _ if w == "nothing" => r.used_by.is_empty(),
                _ if w == "hidden" => r.hidden(),
                _ => hay.contains(w.as_str()),
            })
        })
        .collect()
}

/// Sorts `rows` by `column`; the rule's place breaks ties.
pub fn sort(rows: &mut [&Row], column: Column, descending: bool) {
    rows.sort_by(|a, b| {
        let by = match column {
            Column::Number => a.index.cmp(&b.index),
            Column::Connections => a.used_by.len().cmp(&b.used_by.len()),
            c => text(a, c).to_lowercase().cmp(&text(b, c).to_lowercase()),
        };
        let by = if descending { by.reverse() } else { by };
        by.then(a.index.cmp(&b.index))
    });
}

/// The line under the list.
#[must_use]
pub fn summary(shown: &[&Row], total: usize) -> String {
    let mut text = match (shown.len(), total) {
        (_, 0) => "No theme rules yet. New rule… adds one.".to_owned(),
        (1, 1) => "1 rule.".to_owned(),
        (n, t) if n == t => format!("{n} rules."),
        (n, t) => format!("{n} of {t} rules."),
    };
    let unused = shown.iter().filter(|r| r.used_by.is_empty()).count();
    if unused > 0 {
        text.push_str(&format!(
            " {unused} cover{} no saved connection yet.",
            if unused == 1 { "s" } else { "" }
        ));
    }
    let hidden = shown.iter().filter(|r| r.hidden()).count();
    if hidden > 0 {
        text.push_str(&format!(
            " {hidden} {} nothing: earlier rules decide for every connection {} {}.",
            if hidden == 1 { "changes" } else { "change" },
            if hidden == 1 { "it" } else { "they" },
            if hidden == 1 { "matches" } else { "match" },
        ));
    }
    text
}

/// The hover of the line under the list.
pub const HOW: &str = "Rules are tried in order: the first that matches a connection and sets \
                       a theme gives its theme, and the same for the tint and the font. A \
                       connection's tags and its group count as tags. A theme picked for one \
                       connection (View › Theme) goes before the rules.";

/// The question before deleting `row`.
#[must_use]
pub fn delete_question(row: &Row) -> String {
    let mut text = format!(
        "Delete rule {} ({}: {})?",
        row.index + 1,
        clean(&text(row, Column::Matches)),
        clean(&look_text(&row.rule))
    );
    if !row.decides.is_empty() {
        let names: Vec<String> = row.decides.iter().map(|n| clean(n)).collect();
        text.push_str(&format!(
            " {} then open{} with what the next rule or the default gives.",
            name_list(&names),
            if names.len() == 1 { "s" } else { "" }
        ));
    }
    text
}

/// The rules as they are to be saved, with what to tell about it.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub rules: Vec<ThemeRule>,
    pub note: String,
}

/// `rules` with rule `i` moved one place up (`up`) or down; none when it
/// cannot move.
#[must_use]
pub fn moved(rules: &[ThemeRule], i: usize, up: bool) -> Option<Vec<ThemeRule>> {
    let j = if up { i.checked_sub(1)? } else { i + 1 };
    if j >= rules.len() || i >= rules.len() {
        return None;
    }
    let mut list = rules.to_vec();
    list.swap(i, j);
    Some(list)
}

/// The page's state.
#[derive(Debug, Default)]
pub struct Page {
    query: String,
    /// The picked rule, by its place.
    selected: Option<usize>,
    sort: Option<(Column, bool)>,
    draft: Option<RuleDraft>,
    /// Delete…: the rule and the question.
    delete: Option<(usize, String)>,
    focus_search: bool,
    last_frame: Option<u64>,
}

impl Page {
    /// Draws the tool for `rules`; `all` are the saved connections and
    /// `themes` the theme names the form offers.
    #[allow(clippy::too_many_lines)]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        rules: &[ThemeRule],
        all: &[Target],
        themes: &[String],
    ) -> Option<Change> {
        let frame = ui.ctx().cumulative_frame_nr();
        if self.last_frame.is_none_or(|f| f + 1 < frame) {
            self.focus_search = true;
        }
        self.last_frame = Some(frame);
        let mut change = None;
        let rows = rows(rules, all);
        let r = toolpane::search(
            ui,
            &mut self.query,
            "Search: tags, hosts, themes, connections; -word leaves out; nothing; hidden",
        );
        if std::mem::take(&mut self.focus_search) {
            r.request_focus();
        }
        let search_focused = r.has_focus();
        let mut shown = filter(&rows, &self.query);
        if let Some((c, down)) = self.sort {
            sort(&mut shown, c, down);
        }
        if !shown.iter().any(|r| Some(r.index) == self.selected) {
            self.selected = shown.first().map(|r| r.index);
        }
        let idle = self.draft.is_none() && self.delete.is_none();
        let free = idle && (search_focused || ui.ctx().memory(|m| m.focused().is_none()));
        let mut edit = None;
        let mut ask_delete = None;
        let mut move_by: Option<(usize, bool)> = None;
        if free {
            let at = shown.iter().position(|r| Some(r.index) == self.selected);
            // Taken here, so the form Enter opens does not see it too.
            let (alt_up, alt_down, down, up, enter, del) = ui.input_mut(|i| {
                use egui::{Key, Modifiers};
                (
                    i.consume_key(Modifiers::ALT, Key::ArrowUp),
                    i.consume_key(Modifiers::ALT, Key::ArrowDown),
                    i.consume_key(Modifiers::NONE, Key::ArrowDown),
                    i.consume_key(Modifiers::NONE, Key::ArrowUp),
                    i.consume_key(Modifiers::NONE, Key::Enter),
                    i.key_pressed(Key::Delete),
                )
            });
            if alt_up || alt_down {
                // Alt+Up and Alt+Down move the picked rule.
                if let Some(i) = self.selected {
                    move_by = Some((i, alt_up));
                }
            } else {
                let to = match (at, down, up) {
                    (Some(i), true, _) => Some((i + 1).min(shown.len().saturating_sub(1))),
                    (Some(i), _, true) => Some(i.saturating_sub(1)),
                    (None, true, _) => Some(0),
                    _ => None,
                };
                if let Some(row) = to.and_then(|i| shown.get(i)) {
                    self.selected = Some(row.index);
                }
            }
            if enter {
                edit = self.selected;
            }
            // Delete in the search line edits the search.
            if del && !search_focused {
                ask_delete = self.selected;
            }
        }
        let cols: Vec<toolpane::Column> = Column::ALL.iter().map(|c| c.tool()).collect();
        toolpane::list(ui, |ui| {
            let top = ui.cursor().top();
            let x = toolpane::header(ui, &cols);
            // A click on a column title sorts by it; again, the other way.
            for (i, c) in Column::ALL.iter().enumerate() {
                let (Some(&a), Some(&b)) = (x.get(i), x.get(i + 1)) else {
                    continue;
                };
                let rect = egui::Rect::from_min_max(
                    egui::pos2(a, top),
                    egui::pos2(b, top + toolpane::ROW_HEIGHT),
                );
                let hit = ui
                    .interact(
                        rect,
                        ui.scope_id().with(("theme-rules-sort", i)),
                        Sense::click(),
                    )
                    .on_hover_text(
                        "Sort by this column (again: the other way; # is the order tried)",
                    );
                if hit.clicked() {
                    self.sort = match self.sort {
                        Some((s, down)) if s == *c => Some((*c, !down)),
                        _ => Some((*c, false)),
                    };
                }
            }
            let line = ui.text_style_height(&egui::TextStyle::Body);
            let rows_height = (ui.available_height() - 2.0 * line - 8.0).max(line);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(rows_height)
                .show(ui, |ui| {
                    for row in &shown {
                        let on = Some(row.index) == self.selected;
                        let cells = Column::ALL
                            .iter()
                            .map(|c| {
                                let t = RichText::new(text(row, *c));
                                match c {
                                    Column::Connections if row.hidden() => {
                                        t.color(crate::ui_colours::on(ui, crate::dialogs::WARN))
                                    }
                                    Column::Connections if row.used_by.is_empty() => t.weak(),
                                    _ => t,
                                }
                            })
                            .collect();
                        let r = toolpane::row(ui, row.index as u64, &x, cells, on);
                        let r = if row.used_by.len() > 3 || row.hidden() {
                            let mut hover = clean(&row.used_by.join(", "));
                            if row.hidden() {
                                hover.push_str(
                                    "\nEarlier rules already set everything this rule sets for \
                                     these; move it up to let it decide.",
                                );
                            }
                            r.on_hover_text(hover)
                        } else {
                            r
                        };
                        if r.clicked() || r.secondary_clicked() {
                            self.selected = Some(row.index);
                        }
                        if r.double_clicked() {
                            edit = Some(row.index);
                        }
                        r.context_menu(|ui| {
                            if ui.button("Edit…").clicked() {
                                edit = Some(row.index);
                                ui.close();
                            }
                            if ui
                                .add_enabled(row.index > 0, egui::Button::new("Move up"))
                                .clicked()
                            {
                                move_by = Some((row.index, true));
                                ui.close();
                            }
                            if ui
                                .add_enabled(
                                    row.index + 1 < rules.len(),
                                    egui::Button::new("Move down"),
                                )
                                .clicked()
                            {
                                move_by = Some((row.index, false));
                                ui.close();
                            }
                            if ui.button("Delete…").clicked() {
                                ask_delete = Some(row.index);
                                ui.close();
                            }
                        });
                    }
                    toolpane::rest(ui, &x);
                });
            ui.add(egui::Label::new(RichText::new(summary(&shown, rows.len())).weak()).wrap())
                .on_hover_text(HOW);
        });
        let picked = self.selected.filter(|i| *i < rules.len());
        toolpane::buttons(ui, |ui| {
            if ui
                .button("New rule…")
                .on_hover_text("A theme, tint or font for connections by tag or host pattern")
                .clicked()
            {
                self.draft = Some(RuleDraft::new_rule());
            }
            if ui
                .add_enabled(picked.is_some(), egui::Button::new("Edit…"))
                .on_hover_text("Change the picked rule (Enter, a double click)")
                .clicked()
            {
                edit = self.selected;
            }
            if ui
                .add_enabled(picked.is_some_and(|i| i > 0), egui::Button::new("Move up"))
                .on_hover_text("Try it before the rule above (Alt+Up)")
                .clicked()
            {
                move_by = picked.map(|i| (i, true));
            }
            if ui
                .add_enabled(
                    picked.is_some_and(|i| i + 1 < rules.len()),
                    egui::Button::new("Move down"),
                )
                .on_hover_text("Try it after the rule below (Alt+Down)")
                .clicked()
            {
                move_by = picked.map(|i| (i, false));
            }
            if ui
                .add_enabled(picked.is_some(), egui::Button::new("Delete…"))
                .on_hover_text("Delete the picked rule, after asking (Del)")
                .clicked()
            {
                ask_delete = self.selected;
            }
        });
        if let Some((i, up)) = move_by
            && let Some(list) = moved(rules, i, up)
        {
            let to = if up { i - 1 } else { i + 1 };
            self.selected = Some(to);
            change = Some(Change {
                rules: list,
                note: format!("Theme rule {} is now rule {}", i + 1, to + 1),
            });
        }
        if let Some(i) = edit
            && let Some(rule) = rules.get(i)
        {
            self.draft = Some(RuleDraft::edit(i, rule));
        }
        if let Some(i) = ask_delete
            && let Some(r) = rows.iter().find(|r| r.index == i)
        {
            self.delete = Some((i, delete_question(r)));
        }
        if let Some(d) = &mut self.draft
            && let Some(done) = rule_dialog(ui.ctx(), d, all, themes)
        {
            let purpose = d.purpose;
            self.draft = None;
            if let Some(rule) = done {
                let mut list = rules.to_vec();
                let place = match purpose {
                    crate::theme_ui::Purpose::Edit(i) if i < list.len() => {
                        list[i] = rule;
                        i
                    }
                    _ => {
                        list.push(rule);
                        list.len() - 1
                    }
                };
                self.selected = Some(place);
                let row = rows_of(&list, all, place);
                let n = row.as_ref().map_or(0, |r| r.decides.len());
                let mut note = format!(
                    "Theme rule {} saved: it gives its look to {n} saved connection{}",
                    place + 1,
                    if n == 1 { "" } else { "s" }
                );
                if row.as_ref().is_some_and(Row::hidden) {
                    note.push_str("; earlier rules decide for all it matches, so move it up");
                }
                change = Some(Change { rules: list, note });
            }
        }
        if let Some((i, question)) = &self.delete {
            let mut answer = None;
            let modal =
                egui::Modal::new(egui::Id::unique("theme-rule-delete")).show(ui.ctx(), |ui| {
                    ui.set_width(crate::dialogs::DIALOG_WIDTH);
                    ui.heading("Delete theme rule");
                    ui.label(question);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Delete").clicked() {
                            answer = Some(true);
                        }
                        if ui.button("Cancel").clicked() {
                            answer = Some(false);
                        }
                    });
                });
            if modal.should_close() {
                answer = Some(false);
            }
            if let Some(yes) = answer {
                let i = *i;
                self.delete = None;
                if yes && i < rules.len() {
                    let mut list = rules.to_vec();
                    list.remove(i);
                    change = Some(Change {
                        rules: list,
                        note: format!("Theme rule {} deleted", i + 1),
                    });
                }
            }
        }
        change
    }
}

/// The row of rule `i` in `rules`.
fn rows_of(rules: &[ThemeRule], all: &[Target], i: usize) -> Option<Row> {
    rows(rules, all).into_iter().nth(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str, tags: &[&str]) -> Target {
        (
            name.into(),
            format!("{name}.example"),
            tags.iter().map(|t| (*t).to_owned()).collect(),
        )
    }

    fn sample() -> (Vec<ThemeRule>, Vec<Target>) {
        let prod = ThemeRule {
            tags: vec!["prod*".into()],
            theme: "Production".into(),
            ..ThemeRule::default()
        };
        let red = ThemeRule {
            tags: vec!["eu".into()],
            tint: Tint::Red,
            ..ThemeRule::default()
        };
        // Matches only what the first rule already themes.
        let shadow = ThemeRule {
            tags: vec!["production".into()],
            theme: "Nord".into(),
            ..ThemeRule::default()
        };
        let none = ThemeRule {
            hosts: vec!["*.nowhere".into()],
            theme: "Nord".into(),
            ..ThemeRule::default()
        };
        let all = vec![
            target("web", &["production", "eu"]),
            target("db", &["Production"]),
            target("pi", &["lab"]),
        ];
        (vec![prod, red, shadow, none], all)
    }

    #[test]
    fn rows_say_what_each_rule_decides() {
        let (rules, all) = sample();
        let r = rows(&rules, &all);
        assert_eq!(r[0].used_by, ["db", "web"]);
        assert_eq!(r[0].decides, ["db", "web"]);
        // The tint is the rule's own, even though the theme is taken.
        assert_eq!(r[1].decides, ["web"]);
        assert_eq!(r[2].used_by, ["db", "web"]);
        assert!(r[2].hidden());
        assert!(r[3].used_by.is_empty() && !r[3].hidden());
        assert_eq!(text(&r[0], Column::Look), "theme Production");
        assert_eq!(text(&r[1], Column::Look), "red tint");
        assert_eq!(
            text(&r[2], Column::Connections),
            "db, web (earlier rules decide)"
        );
        assert_eq!(text(&r[3], Column::Connections), "none");
    }

    #[test]
    fn search_sort_and_summary() {
        let (rules, all) = sample();
        let r = rows(&rules, &all);
        assert_eq!(filter(&r, "nothing").len(), 1);
        assert_eq!(filter(&r, "hidden").len(), 1);
        assert_eq!(filter(&r, "-nord").len(), 2);
        assert_eq!(filter(&r, "TINT").len(), 1);
        let mut shown = filter(&r, "");
        sort(&mut shown, Column::Number, true);
        assert_eq!(shown[0].index, 3);
        let s = summary(&shown, 4);
        assert!(
            s.starts_with("4 rules. 1 covers no saved connection yet."),
            "{s}"
        );
        assert!(s.contains("1 changes nothing"), "{s}");
        assert!(summary(&[], 0).starts_with("No theme rules yet"));
    }

    #[test]
    fn moving_and_deleting() {
        let (rules, all) = sample();
        assert!(moved(&rules, 0, true).is_none());
        assert!(moved(&rules, 3, false).is_none());
        let up = moved(&rules, 2, true).unwrap();
        assert_eq!(up[1].theme, "Nord");
        // Moved above the tint rule it still comes after Production.
        assert!(rows(&up, &all)[1].hidden());
        let top = moved(&up, 1, true).unwrap();
        assert_eq!(rows(&top, &all)[0].decides, ["db", "web"]);
        let q = delete_question(&rows(&rules, &all)[0]);
        assert!(
            q.starts_with("Delete rule 1 (tags prod*: theme Production)?"),
            "{q}"
        );
        assert!(q.contains("db, web then open with"), "{q}");
    }

    #[test]
    fn the_form_edits_a_rule_in_place() {
        let (rules, _) = sample();
        let d = RuleDraft::edit(1, &rules[1]);
        assert_eq!(d.purpose, crate::theme_ui::Purpose::Edit(1));
        assert_eq!(d.rule().unwrap(), rules[1]);
        assert!(RuleDraft::new_rule().rule().is_err());
    }
}
