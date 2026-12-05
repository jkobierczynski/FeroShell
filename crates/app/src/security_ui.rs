// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › Security rules, as FeroSSH's: one row per rule, with what it
//! matches, its limits and the saved connections it covers, so a rule
//! that covers nothing (or far too much) stands out. New rule…, Edit…
//! and Delete… change the rules in the settings.

use eframe::egui::{self, RichText, Sense};

use crate::security::{Known, LIMITS, Policy, SecurityRule, words, words_text};
use crate::toolpane;

/// One rule, as listed.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// Where it sits in the settings' list of rules.
    pub index: usize,
    pub rule: SecurityRule,
    /// The connections it covers, by name, sorted.
    pub used_by: Vec<String>,
}

/// A column of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Number,
    Matches,
    Limits,
    Connections,
}

impl Column {
    pub const ALL: [Column; 4] = [
        Column::Number,
        Column::Matches,
        Column::Limits,
        Column::Connections,
    ];

    fn tool(self) -> toolpane::Column {
        match self {
            Column::Number => toolpane::Column::fixed("#", 36.0),
            Column::Matches => toolpane::Column::grows("Matches", 260.0),
            Column::Limits => toolpane::Column::grows("Limits", 330.0),
            Column::Connections => toolpane::Column::grows("Connections", 320.0),
        }
    }
}

/// The width of the list's pane.
#[must_use]
pub fn width() -> f32 {
    36.0 + 260.0 + 330.0 + 320.0 + 30.0
}

/// The rows for `rules`, each with the connections of `all` it covers.
#[must_use]
pub fn rows(rules: &[SecurityRule], all: &[Known]) -> Vec<Row> {
    rules
        .iter()
        .enumerate()
        .map(|(index, rule)| Row {
            index,
            rule: rule.clone(),
            used_by: covered(rule, all),
        })
        .collect()
}

/// The connections of `all` that `rule` covers, by name, sorted.
#[must_use]
pub fn covered(rule: &SecurityRule, all: &[Known]) -> Vec<String> {
    let mut names: Vec<String> = all
        .iter()
        .filter(|k| rule.matches(&k.subject()))
        .map(|k| k.name.clone())
        .collect();
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup();
    names
}

/// `text` without control and direction characters.
#[must_use]
pub fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(400)
        .collect()
}

/// A rule's limits in words, with a warning for the keys this FeroShell
/// does not understand (kept, but not applied).
#[must_use]
pub fn limits_text(rule: &SecurityRule) -> String {
    let mut parts: Vec<String> = rule
        .limits
        .describe()
        .into_iter()
        .map(str::to_owned)
        .collect();
    if !rule.unknown.is_empty() {
        parts.push(format!("⚠ {}", rule.describe_unknown()));
    }
    parts.join(", ")
}

/// Cell `column` of `row`.
#[must_use]
pub fn text(row: &Row, column: Column) -> String {
    let raw = match column {
        Column::Number => (row.index + 1).to_string(),
        Column::Matches => row.rule.describe_match(),
        Column::Limits => limits_text(&row.rule),
        Column::Connections => match row.used_by.len() {
            0 => "none".to_owned(),
            n if n <= 3 => row.used_by.join(", "),
            n => format!(
                "{n}: {}, …",
                row.used_by.get(..3).unwrap_or_default().join(", ")
            ),
        },
    };
    clean(&raw)
}

/// The rows a search keeps: every word in what a row matches, its
/// limits or connections (any case); `-word` leaves rows with it out;
/// the word `nothing` keeps the rules that cover no connection.
#[must_use]
pub fn filter<'a>(rows: &'a [Row], query: &str) -> Vec<&'a Row> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    rows.iter()
        .filter(|r| {
            let hay = [
                r.rule.describe_match(),
                limits_text(&r.rule),
                r.used_by.join(" "),
            ]
            .join(" ")
            .to_lowercase();
            words.iter().all(|w| match w.strip_prefix('-') {
                Some(not) if !not.is_empty() => !hay.contains(not),
                _ if w == "nothing" => r.used_by.is_empty(),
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
    let unused = shown.iter().filter(|r| r.used_by.is_empty()).count();
    let mut text = match (shown.len(), total) {
        (_, 0) => "No security rules yet. New rule… adds one.".to_owned(),
        (1, 1) => "1 rule.".to_owned(),
        (n, t) if n == t => format!("{n} rules."),
        (n, t) => format!("{n} of {t} rules."),
    };
    if unused > 0 {
        text.push_str(&format!(
            " {unused} cover{} no saved connection yet.",
            if unused == 1 { "s" } else { "" }
        ));
    }
    let inert = shown.iter().filter(|r| r.rule.is_inert()).count();
    if inert > 0 {
        text.push_str(&format!(
            " {inert} {} nothing to match or no limit, so {} nothing.",
            if inert == 1 { "rule has" } else { "rules have" },
            if inert == 1 { "it does" } else { "they do" },
        ));
    }
    let odd = shown.iter().filter(|r| !r.rule.unknown.is_empty()).count();
    if odd > 0 {
        text.push_str(&format!(
            " {odd} with settings not understood (⚠): kept, not applied."
        ));
    }
    text
}

/// The hover of the line under the list.
pub const HOW: &str = "A rule only tightens: every rule that matches a connection adds its \
                       limits, and none takes one away. A saved connection's group is its tag \
                       and its folder. Changes apply to connections opened from now on.";

/// The question before deleting `row`.
#[must_use]
pub fn delete_question(row: &Row) -> String {
    let what = clean(&row.rule.describe_match());
    let limits = clean(&row.rule.limits.describe().join(", "));
    let mut text = format!("Delete rule {} ({what}: {limits})?", row.index + 1);
    if !row.used_by.is_empty() {
        let names: Vec<String> = row.used_by.iter().map(|n| clean(n)).collect();
        text.push_str(&format!(
            " {} lose{} these limits, unless another rule sets them.",
            crate::theme_ui::name_list(&names),
            if names.len() == 1 { "s" } else { "" }
        ));
    }
    text
}

/// New rule… and Edit…: what the form holds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Draft {
    /// The rule it changes (none: a new rule).
    pub index: Option<usize>,
    pub hosts: String,
    pub tags: String,
    pub folders: String,
    pub limits: [bool; 6],
    /// Kept as they were: what this FeroShell does not understand.
    pub unknown: Vec<(String, toml::Value)>,
    focus: bool,
}

impl Draft {
    /// A form for rule `index`, `rule`.
    #[must_use]
    pub fn edit(index: usize, rule: &SecurityRule) -> Self {
        Self {
            index: Some(index),
            hosts: words_text(&rule.hosts),
            tags: words_text(&rule.tags),
            folders: words_text(&rule.folders),
            limits: rule.limits.flags(),
            unknown: rule.unknown.clone(),
            focus: true,
        }
    }

    /// A form for a new rule.
    #[must_use]
    pub fn new_rule() -> Self {
        Self {
            focus: true,
            ..Self::default()
        }
    }

    /// The rule the form makes, or why it makes none.
    ///
    /// # Errors
    /// Nothing to match, or nothing to limit.
    pub fn rule(&self) -> Result<SecurityRule, String> {
        let rule = SecurityRule {
            hosts: words(&self.hosts),
            tags: words(&self.tags),
            folders: words(&self.folders),
            limits: Policy::from_flags(&self.limits),
            unknown: self.unknown.clone(),
        };
        if rule.hosts.is_empty() && rule.tags.is_empty() && rule.folders.is_empty() {
            return Err("Name the connections: a host pattern, a tag or a folder.".into());
        }
        if rule.limits.is_empty() && rule.unknown.is_empty() {
            return Err("Tick at least one limit.".into());
        }
        Ok(rule)
    }
}

/// The rules as they are to be saved, with what to tell about it.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub rules: Vec<SecurityRule>,
    pub note: String,
}

/// The page's state.
#[derive(Debug, Default)]
pub struct Page {
    query: String,
    /// The picked rule, by its place.
    selected: Option<usize>,
    sort: Option<(Column, bool)>,
    draft: Option<Draft>,
    /// Delete…: the rule and the question.
    delete: Option<(usize, String)>,
    focus_search: bool,
    last_frame: Option<u64>,
}

impl Page {
    /// Draws the tool for `rules`, `all` being the saved connections.
    #[allow(clippy::too_many_lines)]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        rules: &[SecurityRule],
        all: &[Known],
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
            "Search: tags, folders, hosts, limits, connections; -word leaves out; nothing: covers none",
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
        if free {
            let at = shown.iter().position(|r| Some(r.index) == self.selected);
            let (down, up, enter, del) = ui.input(|i| {
                (
                    i.key_pressed(egui::Key::ArrowDown),
                    i.key_pressed(egui::Key::ArrowUp),
                    i.key_pressed(egui::Key::Enter),
                    i.key_pressed(egui::Key::Delete),
                )
            });
            let to = match (at, down, up) {
                (Some(i), true, _) => Some((i + 1).min(shown.len().saturating_sub(1))),
                (Some(i), _, true) => Some(i.saturating_sub(1)),
                (None, true, _) => Some(0),
                _ => None,
            };
            if let Some(row) = to.and_then(|i| shown.get(i)) {
                self.selected = Some(row.index);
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
                    .interact(rect, ui.scope_id().with(("rules-sort", i)), Sense::click())
                    .on_hover_text("Sort by this column (again: the other way)");
                if hit.clicked() {
                    self.sort = match self.sort {
                        Some((s, down)) if s == *c => Some((*c, !down)),
                        _ => Some((*c, false)),
                    };
                }
            }
            // Room under the rows for the summary (two lines at most).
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
                                    Column::Limits if !row.rule.unknown.is_empty() => {
                                        t.color(crate::ui_colours::on(ui, crate::dialogs::WARN))
                                    }
                                    Column::Connections if row.used_by.is_empty() => t.weak(),
                                    _ => t,
                                }
                            })
                            .collect();
                        let r = toolpane::row(ui, row.index as u64, &x, cells, on);
                        let r = if row.used_by.len() > 3 {
                            r.on_hover_text(clean(&row.used_by.join(", ")))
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
        let picked = self
            .selected
            .and_then(|i| rows.iter().find(|r| r.index == i));
        toolpane::buttons(ui, |ui| {
            if ui
                .button("New rule…")
                .on_hover_text("Limits for connections by host pattern, tag or folder")
                .clicked()
            {
                self.draft = Some(Draft::new_rule());
            }
            if ui
                .add_enabled(picked.is_some(), egui::Button::new("Edit…"))
                .on_hover_text("Change the picked rule (Enter, a double click)")
                .clicked()
            {
                edit = self.selected;
            }
            if ui
                .add_enabled(picked.is_some(), egui::Button::new("Delete…"))
                .on_hover_text("Delete the picked rule, after asking (Del)")
                .clicked()
            {
                ask_delete = self.selected;
            }
        });
        if let Some(i) = edit
            && let Some(r) = rows.iter().find(|r| r.index == i)
        {
            self.draft = Some(Draft::edit(i, &r.rule));
        }
        if let Some(i) = ask_delete
            && let Some(r) = rows.iter().find(|r| r.index == i)
        {
            self.delete = Some((i, delete_question(r)));
        }
        if let Some(d) = &mut self.draft
            && let Some(done) = rule_dialog(ui.ctx(), d, all)
        {
            let index = d.index;
            self.draft = None;
            if let Some(rule) = done {
                let mut list = rules.to_vec();
                let n = covered(&rule, all).len();
                let mut note = format!(
                    "Security rule saved: {n} saved connection{} and the ones that match \
                     later get its limits from their next connection",
                    if n == 1 { "" } else { "s" }
                );
                // An edit that drops a limit says which, so loosening is
                // never silent.
                if let Some(before) = index.and_then(|i| rules.get(i)) {
                    let lost = before.limits.lost_in(&rule.limits).describe();
                    if !lost.is_empty() {
                        note.push_str(&format!(
                            "; it no longer sets: {} (unless another rule does)",
                            lost.join(", ")
                        ));
                    }
                }
                match index.filter(|i| *i < list.len()) {
                    Some(i) => list[i] = rule,
                    None => {
                        list.push(rule);
                        self.selected = Some(list.len() - 1);
                    }
                }
                change = Some(Change { rules: list, note });
            }
        }
        if let Some((i, question)) = &self.delete {
            let mut answer = None;
            let modal =
                egui::Modal::new(egui::Id::unique("security-rule-delete")).show(ui.ctx(), |ui| {
                    ui.set_width(crate::dialogs::DIALOG_WIDTH);
                    ui.heading("Delete security rule");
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
                        note: format!("Security rule {} deleted", i + 1),
                    });
                }
            }
        }
        change
    }
}

/// New rule… and Edit…: the form, in a modal. `Some(Some(rule))` saves
/// it, `Some(None)` is Cancel.
pub fn rule_dialog(
    ctx: &egui::Context,
    d: &mut Draft,
    all: &[Known],
) -> Option<Option<SecurityRule>> {
    let mut done = None;
    let modal = egui::Modal::new(egui::Id::unique("security-rule")).show(ctx, |ui| {
        ui.set_width(480.0);
        ui.heading(match d.index {
            Some(i) => format!("Security rule {}", i + 1),
            None => "New security rule".to_owned(),
        });
        ui.weak(
            "Connections matching a host pattern, with a tag, or in a folder get these \
             limits, whatever their own settings say. Separate words with spaces; put \
             quotes around one with spaces in it.",
        );
        ui.add_space(6.0);
        egui::Grid::new("security-rule-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Hosts");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut d.hosts)
                        .hint_text("*.bank.example !sandbox.bank.example")
                        .desired_width(320.0),
                );
                if std::mem::take(&mut d.focus) {
                    r.request_focus();
                }
                ui.end_row();
                ui.label("Tags");
                ui.add(
                    egui::TextEdit::singleline(&mut d.tags)
                        .hint_text("production prod*")
                        .desired_width(320.0),
                );
                ui.end_row();
                ui.label("Folders");
                ui.add(
                    egui::TextEdit::singleline(&mut d.folders)
                        .hint_text("Customers \"Big one\"")
                        .desired_width(320.0),
                );
                ui.end_row();
            });
        ui.weak(
            "A saved connection's group is its tag and its folder; a folder covers the \
             folders inside it (Customers covers Customers/Acme).",
        );
        ui.add_space(6.0);
        ui.label(RichText::new("Limits").strong());
        for (on, (label, _, _)) in d.limits.iter_mut().zip(LIMITS) {
            ui.checkbox(on, label);
        }
        if !d.unknown.is_empty() {
            ui.colored_label(
                crate::ui_colours::on(ui, crate::dialogs::WARN),
                format!(
                    "⚠ Kept as they are, but not applied: {}",
                    clean(
                        &d.unknown
                            .iter()
                            .map(|(k, v)| format!("{k} = {v}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    )
                ),
            );
        }
        ui.add_space(6.0);
        let made = d.rule();
        match &made {
            Ok(rule) => {
                let names: Vec<String> = covered(rule, all).iter().map(|n| clean(n)).collect();
                ui.weak(format!(
                    "Covers {} now.",
                    crate::theme_ui::name_list(&names)
                ));
            }
            Err(e) => {
                ui.weak(e);
            }
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(made.is_ok(), egui::Button::new("Save"))
                .clicked()
                && let Ok(rule) = &made
            {
                done = Some(Some(rule.clone()));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn known(name: &str, group: &str) -> Known {
        Known {
            name: name.into(),
            host: format!("{name}.example"),
            tags: if group.is_empty() {
                vec![]
            } else {
                vec![group.into()]
            },
            folder: (!group.is_empty()).then(|| group.into()),
        }
    }

    fn sample() -> (Vec<SecurityRule>, Vec<Known>) {
        let mut prod = SecurityRule::default();
        prod.tags.push("prod*".into());
        prod.limits.keys_only = true;
        let mut lab = SecurityRule::default();
        lab.folders.push("Lab".into());
        lab.limits.log_session = true;
        let mut none = SecurityRule::default();
        none.hosts.push("*.nowhere".into());
        none.limits.no_clipboard = true;
        let all = vec![
            known("web", "production"),
            known("db", "Production/EU"),
            known("pi", "Lab/Home"),
            known("laptop", ""),
        ];
        (vec![prod, lab, none], all)
    }

    #[test]
    fn rows_list_the_connections_each_rule_covers() {
        let (rules, all) = sample();
        let r = rows(&rules, &all);
        assert_eq!(r[0].used_by, ["db", "web"]);
        assert_eq!(r[1].used_by, ["pi"]);
        assert!(r[2].used_by.is_empty());
        assert_eq!(text(&r[0], Column::Matches), "tags prod*");
        assert_eq!(text(&r[0], Column::Limits), "keys only");
        assert_eq!(text(&r[2], Column::Connections), "none");
        assert_eq!(text(&r[0], Column::Number), "1");
    }

    #[test]
    fn search_and_sort() {
        let (rules, all) = sample();
        let r = rows(&rules, &all);
        assert_eq!(filter(&r, "nothing").len(), 1);
        assert_eq!(filter(&r, "-keys").len(), 2);
        assert_eq!(filter(&r, "PI").len(), 1);
        let mut shown = filter(&r, "");
        sort(&mut shown, Column::Connections, true);
        assert_eq!(shown[0].index, 0);
        assert_eq!(shown[2].index, 2);
        let s = summary(&shown, 3);
        assert!(
            s.starts_with("3 rules. 1 covers no saved connection yet."),
            "{s}"
        );
        assert!(summary(&[], 0).starts_with("No security rules yet"));
        let mut empty = rules.clone();
        empty[2].hosts.clear();
        let r = rows(&empty, &all);
        let s = summary(&r.iter().collect::<Vec<_>>(), 3);
        assert!(s.contains("1 rule has nothing to match or no limit"), "{s}");
    }

    #[test]
    fn the_delete_question_names_who_loses_the_limits() {
        let (rules, all) = sample();
        let r = rows(&rules, &all);
        let q = delete_question(&r[0]);
        assert!(
            q.starts_with("Delete rule 1 (tags prod*: keys only)?"),
            "{q}"
        );
        assert!(q.contains("db, web lose these limits"), "{q}");
    }

    #[test]
    fn the_form_needs_a_match_and_a_limit_and_keeps_the_rest() {
        let mut d = Draft::new_rule();
        assert!(d.rule().is_err());
        d.folders = r#""Big one" Lab"#.into();
        assert!(d.rule().unwrap_err().contains("limit"));
        d.limits[4] = true;
        let rule = d.rule().unwrap();
        assert_eq!(rule.folders, ["Big one", "Lab"]);
        assert!(rule.limits.confirm_connect);
        let mut odd = rule.clone();
        odd.unknown
            .push(("x11".into(), toml::Value::Boolean(false)));
        let e = Draft::edit(2, &odd);
        assert_eq!(e.index, Some(2));
        assert_eq!(e.folders, r#""Big one" Lab"#);
        assert_eq!(e.rule().unwrap(), odd);
    }
}
