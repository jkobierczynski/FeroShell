// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › Scripts, as in FeroSSH's snippets: the scripts folder listed
//! by category, the ones for the active session's host first; searched by
//! words; new, edited and deleted in a small editor that checks the
//! lines; and run in the active terminal, after asking for the arguments
//! (`$1`…`$9`) a script uses. Ctrl+Shift+F`n` runs the script given that
//! hotkey (see [`Page::hotkey`]).
//!
//! The app does the running (`App::run_script`): this page only says
//! what to run, with which argument values.

use std::path::Path;

use eframe::egui::{self, RichText};
use feroshell_script::steps::{self, Arg, Place};
use feroshell_script::{Snippet, library, store};

/// The most lines a script made from a selection takes (as a recorded one).
const MAX_LINES: usize = feroshell_script::record::MAX_LINES;

/// Selected text as script lines: control characters dropped, tabs as
/// spaces, trailing spaces and empty lines at the ends trimmed.
fn paste_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            l.chars()
                .map(|c| if c == '\t' { ' ' } else { c })
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect();
    while lines.first().is_some_and(String::is_empty) {
        lines.remove(0);
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines
}

/// What the page asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// Run `snippet` in the active terminal with these argument values
    /// (by number; a missing one is empty).
    Run {
        snippet: Snippet,
        values: Vec<(u8, String)>,
    },
    /// Run `snippet` on hosts still to pick (Run on hosts…), with these
    /// argument values.
    RunOnHosts {
        snippet: Snippet,
        values: Vec<(u8, String)>,
    },
}

/// The editor of one script.
#[derive(Debug, Clone)]
struct Edit {
    /// The script as it was (its file, its auto-response), or a new one.
    snippet: Snippet,
    name: String,
    category: String,
    text: String,
    hosts: String,
    folders: String,
    hotkey: Option<u8>,
    /// The auto-response text: typed by itself when the host prints it.
    when: String,
    problem: Option<String>,
    /// A hint above the buttons (a script made from a selection).
    note: Option<String>,
    /// Give the name field the keyboard next frame.
    focus_name: bool,
    id: egui::Id,
}

/// The arguments asked before a run.
#[derive(Debug, Clone)]
struct Ask {
    snippet: Snippet,
    args: Vec<(Arg, String)>,
    id: egui::Id,
    /// The box to focus next frame.
    focus: Option<usize>,
    /// Run on hosts still to pick, not in the active terminal.
    on_hosts: bool,
}

#[derive(Debug, Default)]
pub struct Page {
    snippets: Vec<Snippet>,
    /// Files that could not be read.
    problems: Vec<String>,
    loaded: bool,
    filter: String,
    /// Show the scripts for other hosts too.
    all: bool,
    selected: Option<usize>,
    edit: Option<Edit>,
    ask: Option<Ask>,
    /// The script Delete asks about.
    confirm: Option<usize>,
    /// What the last action did.
    pub status: Option<String>,
    /// How the built-in example scripts stand against the folder.
    library: Option<library::Status>,
    /// Whether to ask to add the missing examples.
    library_ask: bool,
    /// "Not now" was chosen: not asked again until FeroShell restarts.
    library_later: bool,
    /// The "Built-in…" choices are open.
    library_menu: bool,
    /// The frame the page was last drawn in: a gap means it was hidden
    /// and is shown again, so the folder is read afresh.
    last_frame: Option<u64>,
}

/// A category folder in the list: its sub-folders, then its scripts
/// (indices into the loaded scripts), each in the order first shown.
#[derive(Default)]
struct Folder {
    folders: Vec<(String, Folder)>,
    scripts: Vec<usize>,
}

/// Draws the script list as collapsible category folders.
struct List<'a> {
    snippets: &'a [Snippet],
    selected: &'a mut Option<usize>,
    run: &'a mut Option<usize>,
    run_on: &'a mut Option<usize>,
    edit: &'a mut Option<usize>,
    force_open: bool,
}

impl List<'_> {
    fn folder(&mut self, ui: &mut egui::Ui, f: &Folder, path: &str) {
        for (name, sub) in &f.folders {
            let path = format!("{path}/{name}");
            let count = sub.count();
            // The built-in library is big: closed until opened; the
            // user's own categories start open. egui remembers the choice.
            let mut header =
                egui::CollapsingHeader::new(RichText::new(format!("{name}  ({count})")).strong())
                    .id_salt(("script-folder", &path))
                    .default_open(!path.starts_with(&format!("/{}", library::FOLDER)));
            if self.force_open {
                header = header.open(Some(true));
            }
            header.show(ui, |ui| self.folder(ui, sub, &path));
        }
        for &i in &f.scripts {
            self.script(ui, i);
        }
    }

    fn script(&mut self, ui: &mut egui::Ui, i: usize) {
        let Some(s) = self.snippets.get(i) else {
            return;
        };
        let name = s.name.clone();
        // A row as in FeroSSH: the name, then the script's first line.
        let row_h = ui.spacing().interact_size.y;
        let (rect, r) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), row_h),
            egui::Sense::click(),
        );
        let selected = *self.selected == Some(i);
        let visuals = ui.style().interact_selectable(&r, selected);
        if selected || r.hovered() {
            ui.painter().rect_filled(rect, 2.0, visuals.weak_bg_fill);
        }
        let split = rect.left() + (rect.width() * 0.45).clamp(80.0, 220.0);
        let pad = ui.spacing().button_padding.x;
        let font = egui::TextStyle::Button.resolve(ui.style());
        let name_rect = egui::Rect::from_min_max(rect.min, egui::pos2(split - pad, rect.max.y));
        ui.painter().with_clip_rect(name_rect).text(
            egui::pos2(rect.left() + pad, rect.center().y),
            egui::Align2::LEFT_CENTER,
            name,
            font,
            visuals.text_color(),
        );
        // The hotkey at the right end; the first line stops before it.
        let mut right = rect.right();
        if let Some(n) = s.hotkey {
            let key = ui.painter().text(
                egui::pos2(rect.right() - pad, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                steps::hotkey_name(n),
                egui::TextStyle::Small.resolve(ui.style()),
                ui.visuals().weak_text_color(),
            );
            right = key.left() - pad;
        }
        if !s.when.is_empty() {
            let when = ui.painter().text(
                egui::pos2(right - pad, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                format!("«{}»", s.when),
                egui::TextStyle::Small.resolve(ui.style()),
                ui.visuals().weak_text_color(),
            );
            right = when.left() - pad;
        }
        let first = first_line(&s.lines);
        if !first.is_empty() && right > split {
            let line_rect = egui::Rect::from_min_max(
                egui::pos2(split, rect.min.y),
                egui::pos2(right, rect.max.y),
            );
            ui.painter().with_clip_rect(line_rect).text(
                egui::pos2(split, rect.center().y),
                egui::Align2::LEFT_CENTER,
                first,
                egui::TextStyle::Monospace.resolve(ui.style()),
                ui.visuals().weak_text_color(),
            );
        }
        let r = r.on_hover_text(s.lines.join("\n"));
        if r.clicked() {
            *self.selected = Some(i);
        }
        if r.double_clicked() {
            *self.run = Some(i);
        }
        r.context_menu(|ui| {
            if ui.button("Run").clicked() {
                *self.run = Some(i);
                ui.close();
            }
            if ui.button("Run on hosts…").clicked() {
                *self.run_on = Some(i);
                ui.close();
            }
            if ui.button("Edit…").clicked() {
                *self.edit = Some(i);
                ui.close();
            }
        });
    }
}

/// The first line of a script with something on it, trimmed: what the
/// list shows beside the name.
fn first_line(lines: &[String]) -> &str {
    lines
        .iter()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .unwrap_or("")
}

impl Folder {
    fn count(&self) -> usize {
        self.scripts.len() + self.folders.iter().map(|(_, f)| f.count()).sum::<usize>()
    }
}

/// How many of the selected script's lines show under the list.
const PREVIEW_LINES: usize = 6;

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Host patterns as typed: separated by spaces or commas.
#[must_use]
pub fn split_hosts(text: &str) -> Vec<String> {
    text.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Folder names as typed: separated by commas (a name may hold spaces).
#[must_use]
pub fn split_folders(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `${date}`, `${time}` and `${stamp}` for `time` (seconds since 1970) in
/// local time: `2026-12-01`, `14:05:09`, `20261201-140509` (FeroSSH's).
#[must_use]
pub fn time_vars(time: u64) -> (String, String, String) {
    let Ok(t) = jiff::Timestamp::from_second(i64::try_from(time).unwrap_or(i64::MAX)) else {
        return (String::new(), String::new(), time.to_string());
    };
    let z = t.to_zoned_datetime(jiff::tz::TimeZone::system());
    (
        z.strftime("%Y-%m-%d").to_string(),
        z.strftime("%H:%M:%S").to_string(),
        z.strftime("%Y%m%d-%H%M%S").to_string(),
    )
}

/// The value of argument `n`: what was typed, else its default.
#[must_use]
pub fn arg_value(snippet: &Snippet, values: &[(u8, String)], n: u8) -> String {
    match values.iter().find(|(m, _)| *m == n) {
        Some((_, v)) if !v.is_empty() => v.clone(),
        _ => steps::args(&snippet.lines)
            .into_iter()
            .find(|a| a.number == n)
            .map(|a| a.default)
            .unwrap_or_default(),
    }
}

impl Page {
    /// Reads the folder again.
    /// The question about the built-in example scripts: asked by itself
    /// when some are missing (until declined), or opened from the
    /// "Built-in…" button.
    fn library_ui(&mut self, ui: &mut egui::Ui, dir: &Path) {
        let Some(st) = self.library else {
            return;
        };
        if self.library_ask && !self.library_menu {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(format!(
                    "{} example script{} from FeroShell's built-in library {} not in your \
                     scripts folder. Add them (under {})? Your own scripts are left alone.",
                    st.missing,
                    plural(st.missing),
                    if st.missing == 1 { "is" } else { "are" },
                    library::FOLDER
                ));
                ui.horizontal(|ui| {
                    if ui.button("Add them").clicked() {
                        self.write_library(dir, false);
                    }
                    if ui.button("Not now").clicked() {
                        self.library_ask = false;
                        self.library_later = true;
                    }
                    if ui
                        .button("Don't ask again")
                        .on_hover_text("Asked again only if a newer FeroShell brings more")
                        .clicked()
                    {
                        self.library_ask = false;
                        if let Err(e) = library::decline(dir, st.missing) {
                            self.status = Some(format!("Could not remember that: {e}"));
                        }
                    }
                });
            });
        }
        if self.library_menu {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(format!(
                    "The built-in library has {} script{}: {} in your folder, {} missing.",
                    st.total(),
                    plural(st.total()),
                    st.present,
                    st.missing
                ));
                ui.horizontal(|ui| {
                    if st.missing > 0
                        && ui
                            .button(format!("Add the {} missing", st.missing))
                            .clicked()
                    {
                        self.write_library(dir, false);
                    }
                    if st.present > 0
                        && ui
                            .button("Overwrite all")
                            .on_hover_text(
                                "Also puts back the built-in version of the ones you have \
                                 changed; your changes to them are lost",
                            )
                            .clicked()
                    {
                        self.write_library(dir, true);
                    }
                    if ui.button("Close").clicked() {
                        self.library_menu = false;
                    }
                });
            });
        }
    }

    /// Writes the built-in examples, then reads the folder again.
    fn write_library(&mut self, dir: &Path, overwrite: bool) {
        let status = match library::write(dir, overwrite) {
            Ok(w) if w.kept > 0 => format!(
                "Added {} example script{}; left your {} alone",
                w.written,
                plural(w.written),
                w.kept
            ),
            Ok(w) => format!("Wrote {} example script{}", w.written, plural(w.written)),
            Err(e) => format!("Could not write the example scripts: {e}"),
        };
        self.library_menu = false;
        self.reload(dir);
        self.library_ask = false;
        self.status = Some(status);
    }

    pub fn reload(&mut self, dir: &Path) {
        let (snippets, problems) = store::load(dir);
        self.snippets = snippets;
        self.problems = problems;
        let st = library::status(dir);
        self.library_ask = !self.library_later && library::should_ask(dir, st);
        self.library = Some(st);
        self.loaded = true;
        self.selected = None;
        self.confirm = None;
    }

    /// The script with hotkey Ctrl+Shift+F`n` for a pane at `place`, as a
    /// run (the arguments are asked first when it has any: `None` then).
    pub fn hotkey(&mut self, dir: &Path, n: u8, place: Option<&Place>) -> Option<Pick> {
        if !self.loaded {
            self.reload(dir);
        }
        let s = self
            .snippets
            .iter()
            .find(|s| s.hotkey == Some(n) && s.applies(place))?
            .clone();
        self.run(s, false)
    }

    /// Whether the arguments of a script are being asked.
    #[must_use]
    pub fn asking(&self) -> bool {
        self.ask.is_some()
    }

    /// Whether some script has hotkey Ctrl+Shift+F`n` (read on demand).
    pub fn has_hotkey(&mut self, dir: &Path, n: u8) -> bool {
        if !self.loaded {
            self.reload(dir);
        }
        self.snippets.iter().any(|s| s.hotkey == Some(n))
    }

    /// Runs `snippet` at once, or asks its arguments first.
    fn run(&mut self, snippet: Snippet, on_hosts: bool) -> Option<Pick> {
        let args = steps::args(&snippet.lines);
        if args.is_empty() {
            let values = Vec::new();
            return Some(if on_hosts {
                Pick::RunOnHosts { snippet, values }
            } else {
                Pick::Run { snippet, values }
            });
        }
        self.ask = Some(Ask {
            args: args.into_iter().map(|a| (a, String::new())).collect(),
            snippet,
            id: egui::Id::unique(("script-args", std::time::Instant::now())),
            focus: Some(0),
            on_hosts,
        });
        None
    }

    /// Whether some script is an auto-response (read on demand).
    pub fn has_auto_responses(&mut self, dir: &Path) -> bool {
        if !self.loaded {
            self.reload(dir);
        }
        self.snippets
            .iter()
            .any(|s| !s.when.is_empty() && s.auto_problem().is_none())
    }

    /// The auto-responses that may fire in a pane at `place`: their
    /// `When` texts and scripts (read on demand). Ones that cannot be an
    /// auto-response are left out.
    pub fn auto_responses(&mut self, dir: &Path, place: Option<&Place>) -> Vec<&Snippet> {
        if !self.loaded {
            self.reload(dir);
        }
        self.snippets
            .iter()
            .filter(|s| !s.when.is_empty() && s.auto_problem().is_none() && s.applies(place))
            .collect()
    }

    /// Edit › Record keystrokes as script, stopped: the editor of a new
    /// script with what was typed. False when nothing was.
    pub fn new_recorded(&mut self, rec: feroshell_script::record::Recording) -> bool {
        if rec.lines.is_empty() {
            return false;
        }
        let mut note = String::from("Recorded. Check the lines, name the script, then Save.");
        if rec.hidden > 0 {
            note.push_str(" Lines the host did not echo (passwords) became @password.");
        }
        if rec.skipped {
            note.push_str(" Arrow keys, function keys and Alt combinations were left out.");
        }
        if rec.lines.len() >= MAX_LINES {
            note.push_str(&format!(" Only the first {MAX_LINES} lines were kept."));
        }
        self.open_editor(Snippet {
            lines: rec.lines,
            ..Snippet::default()
        });
        if let Some(e) = &mut self.edit {
            e.focus_name = true;
            e.note = Some(note);
        }
        true
    }

    /// Edit › Save selection as script: the editor of a new script with
    /// `text` as its lines. False when it has no lines.
    pub fn new_from(&mut self, text: &str) -> bool {
        let mut lines = paste_lines(text);
        if lines.is_empty() {
            return false;
        }
        let cut = lines.len() > MAX_LINES;
        lines.truncate(MAX_LINES);
        self.open_editor(Snippet {
            lines,
            ..Snippet::default()
        });
        if let Some(e) = &mut self.edit {
            e.focus_name = true;
            e.note = Some(if cut {
                format!("Only the first {MAX_LINES} lines were taken. Name the script, then Save.")
            } else {
                "Name the script, then Save.".to_owned()
            });
        }
        true
    }

    fn open_editor(&mut self, snippet: Snippet) {
        self.edit = Some(Edit {
            name: snippet.name.clone(),
            category: snippet.category.clone(),
            text: snippet.lines.join("\n"),
            hosts: snippet.hosts.join(" "),
            folders: snippet.folders.join(", "),
            hotkey: snippet.hotkey,
            when: snippet.when.clone(),
            problem: None,
            note: None,
            focus_name: false,
            id: egui::Id::unique(("script-editor", std::time::Instant::now())),
            snippet,
        });
    }

    /// The list, in the side pane.
    pub fn show(&mut self, ui: &mut egui::Ui, dir: &Path, place: Option<&Place>) -> Option<Pick> {
        let frame = ui.ctx().cumulative_frame_nr();
        if self.last_frame.is_none_or(|f| f + 1 < frame) {
            self.loaded = false;
        }
        self.last_frame = Some(frame);
        if !self.loaded {
            self.reload(dir);
        }
        if self.ask.is_some() {
            return self.ask_ui(ui);
        }
        let mut pick = None;
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Search scripts")
                    .desired_width(ui.available_width() - 70.0),
            );
            if ui.button("New").on_hover_text("A new script").clicked() {
                self.open_editor(Snippet::default());
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.all, "Other hosts' scripts too");
            if ui
                .small_button("⟳")
                .on_hover_text("Read the folder again")
                .clicked()
            {
                self.reload(dir);
            }
            if ui
                .small_button("Built-in…")
                .on_hover_text("Add or restore the example scripts that ship with FeroShell")
                .clicked()
            {
                self.library_menu = !self.library_menu;
            }
        });
        self.library_ui(ui, dir);
        if let Some(s) = &self.status {
            ui.label(RichText::new(s).weak());
        }
        for p in &self.problems {
            ui.colored_label(ui.visuals().warn_fg_color, p);
        }
        ui.separator();
        let shown: Vec<usize> = (0..self.snippets.len())
            .filter(|&i| {
                let s = &self.snippets[i];
                s.matches(&self.filter) && (self.all || s.applies(place))
            })
            .collect();
        if shown.is_empty() {
            ui.label(
                RichText::new(if self.snippets.is_empty() {
                    "No scripts yet. New writes one; each line is typed with Enter, \
                 an @ line is a step (@expect, @pause, …)."
                } else {
                    "No script matches."
                })
                .weak(),
            );
        }
        let mut run = None;
        let mut run_on = None;
        let mut edit = None;
        let sel = self.selected.filter(|i| shown.contains(i));
        let preview: Vec<&str> = sel
            .and_then(|i| self.snippets.get(i))
            .map(|s| {
                s.lines
                    .iter()
                    .map(String::as_str)
                    .take(PREVIEW_LINES)
                    .collect()
            })
            .unwrap_or_default();
        let more = sel
            .and_then(|i| self.snippets.get(i))
            .map_or(0, |s| s.lines.len().saturating_sub(PREVIEW_LINES));
        let mono_h = ui.text_style_height(&egui::TextStyle::Monospace);
        let preview_h = if sel.is_some() {
            (preview.len() + usize::from(more > 0)) as f32 * (mono_h + 2.0) + 16.0
        } else {
            0.0
        };
        egui::ScrollArea::vertical()
            .max_height((ui.available_height() - 40.0 - preview_h).max(60.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let mut tree = Folder::default();
                for &i in &shown {
                    let cat = self.snippets[i].category.as_str();
                    let cat = if cat.is_empty() { "Uncategorized" } else { cat };
                    let mut f = &mut tree;
                    for part in cat.split('/').filter(|p| !p.is_empty()) {
                        let k = match f.folders.iter().position(|(n, _)| n == part) {
                            Some(k) => k,
                            None => {
                                f.folders.push((part.to_owned(), Folder::default()));
                                f.folders.len() - 1
                            }
                        };
                        f = &mut f.folders[k].1;
                    }
                    f.scripts.push(i);
                }
                let mut list = List {
                    snippets: &self.snippets,
                    selected: &mut self.selected,
                    run: &mut run,
                    run_on: &mut run_on,
                    edit: &mut edit,
                    // While searching every folder with a match is open.
                    force_open: !self.filter.trim().is_empty(),
                };
                list.folder(ui, &tree, "");
            });
        ui.separator();
        // The selected script's first lines, as FeroSSH shows them.
        if sel.is_some() {
            for line in &preview {
                ui.add(egui::Label::new(RichText::new(*line).monospace()).truncate());
            }
            if more > 0 {
                ui.label(RichText::new(format!("… {more} more line{}", plural(more))).weak());
            }
            ui.add_space(6.0);
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(sel.is_some(), egui::Button::new("Run"))
                .clicked()
            {
                run = sel;
            }
            if ui
                .add_enabled(sel.is_some(), egui::Button::new("Run on hosts…"))
                .on_hover_text(
                    "Run it on saved sessions you pick, a few at a time, without tabs, \
                     with a report of how each went",
                )
                .clicked()
            {
                run_on = sel;
            }
            if ui
                .add_enabled(sel.is_some(), egui::Button::new("Edit…"))
                .clicked()
            {
                edit = sel;
            }
            if ui
                .add_enabled(sel.is_some(), egui::Button::new("Delete"))
                .clicked()
            {
                self.confirm = sel;
            }
        });
        if let Some(i) = self.confirm {
            let name = self
                .snippets
                .get(i)
                .map(|s| s.name.clone())
                .unwrap_or_default();
            ui.horizontal(|ui| {
                ui.label(format!("Delete {name}?"));
                if ui.button("Delete").clicked() {
                    if let Some(s) = self.snippets.get(i).cloned() {
                        match store::remove(dir, &s) {
                            Ok(()) => self.status = Some(format!("Deleted {name}")),
                            Err(e) => self.status = Some(format!("Cannot delete {name}: {e}")),
                        }
                    }
                    self.reload(dir);
                }
                if ui.button("Keep").clicked() {
                    self.confirm = None;
                }
            });
        }
        if let Some(i) = edit
            && let Some(s) = self.snippets.get(i).cloned()
        {
            self.open_editor(s);
        }
        if let Some(i) = run
            && let Some(s) = self.snippets.get(i).cloned()
        {
            pick = self.run(s, false);
        }
        if let Some(i) = run_on
            && let Some(s) = self.snippets.get(i).cloned()
        {
            pick = self.run(s, true);
        }
        pick
    }

    /// The editor, wherever the page is: drawn every frame.
    pub fn windows(&mut self, ctx: &egui::Context, dir: &Path) {
        self.editor(ctx, dir);
    }

    fn editor(&mut self, ctx: &egui::Context, dir: &Path) {
        let Some(e) = self.edit.as_mut() else {
            return;
        };
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        egui::Window::new(if e.snippet.file.is_some() {
            "Edit script"
        } else {
            "New script"
        })
        .id(e.id)
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(520.0)
        .show(ctx, |ui| {
            egui::Grid::new(e.id.with("grid"))
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label("Name");
                    let r = ui.text_edit_singleline(&mut e.name);
                    if std::mem::take(&mut e.focus_name) {
                        r.request_focus();
                    }
                    // Enter in the name saves, as in FeroSSH.
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        save = true;
                    }
                    ui.end_row();
                    ui.label("Category");
                    ui.add(egui::TextEdit::singleline(&mut e.category).hint_text("Network/Cisco"));
                    ui.end_row();
                    ui.label("Hotkey");
                    egui::ComboBox::from_id_salt(e.id.with("hotkey"))
                        .selected_text(
                            e.hotkey
                                .map_or_else(|| "None".to_owned(), steps::hotkey_name),
                        )
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut e.hotkey, None, "None");
                            for n in 1..=12 {
                                ui.selectable_value(&mut e.hotkey, Some(n), steps::hotkey_name(n));
                            }
                        });
                    ui.end_row();
                    ui.label("Answers");
                    ui.add(
                        egui::TextEdit::singleline(&mut e.when)
                            .hint_text("nothing (or a prompt such as --More--)"),
                    )
                    .on_hover_text(
                        "An auto-response: when the host prints this text, the script is typed \
                         by itself (Edit › Auto-responses from scripts). It may type lines and \
                         keys only.",
                    );
                    ui.end_row();
                    ui.label("Only for hosts");
                    ui.add(
                        egui::TextEdit::singleline(&mut e.hosts)
                            .hint_text("every host (or patterns: web-* *.lan)"),
                    );
                    ui.end_row();
                    ui.label("Only in folders");
                    ui.add(
                        egui::TextEdit::singleline(&mut e.folders)
                            .hint_text("any folder (or names, comma separated)"),
                    );
                    ui.end_row();
                });
            ui.label(
                RichText::new(
                    "Each line is typed with Enter. $1…$9 are asked when it runs ($1:default \
                     gives a default); ${host}, ${user}, ${port}, ${session}, ${date}, ${time}, \
                     ${stamp} are filled in. An @ line is a step: @expect text, @pause 2, \
                     @send text, @key ctrl-c, …",
                )
                .weak()
                .small(),
            );
            ui.add(
                egui::TextEdit::multiline(&mut e.text)
                    .code_editor()
                    .desired_rows(10)
                    .desired_width(f32::INFINITY),
            );
            if let Some(p) = &e.problem {
                ui.colored_label(ui.visuals().error_fg_color, p);
            } else if let Some(n) = &e.note {
                ui.weak(n);
            }
            ui.horizontal(|ui| {
                save |= ui.button("Save").clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        if cancel || !open {
            self.edit = None;
            return;
        }
        if !save {
            return;
        }
        let lines: Vec<String> = e.text.lines().map(str::to_owned).collect();
        if e.name.trim().is_empty() {
            e.problem = Some("A script needs a name.".into());
            return;
        }
        if let Err((i, why)) = steps::check_lines(&lines) {
            e.problem = Some(format!("Line {}: {why}", i + 1));
            return;
        }
        let mut s = e.snippet.clone();
        s.name = e.name.trim().to_owned();
        s.category = e.category.clone();
        s.lines = lines;
        s.hosts = split_hosts(&e.hosts);
        s.folders = split_folders(&e.folders);
        s.hotkey = e.hotkey;
        s.when = e.when.trim().to_owned();
        if let Some(why) = s.auto_problem() {
            e.problem = Some(why);
            return;
        }
        let result = if s.file.is_some() {
            store::save(dir, &mut s)
        } else {
            store::add(dir, &mut s)
        };
        match result {
            Ok(()) => {
                self.status = Some(format!("Saved {}", s.name));
                self.edit = None;
                self.reload(dir);
                self.selected = self.snippets.iter().position(|x| x.file == s.file);
            }
            Err(why) => e.problem = Some(why),
        }
    }

    /// The arguments of the script about to run, in the pane in place of
    /// the list, as FeroSSH's: a box per argument, what will be typed,
    /// Run and Cancel. Enter goes to the next box and runs from the last;
    /// Ctrl+Enter or Shift+Enter runs from any; Escape cancels.
    fn ask_ui(&mut self, ui: &mut egui::Ui) -> Option<Pick> {
        let a = self.ask.as_mut()?;
        let mut run = false;
        let mut cancel = false;
        ui.heading(format!("Run {}", a.snippet.name));
        ui.label(
            RichText::new(
                "Enter goes to the next box and runs the script from the last; \
                 Shift+Enter runs it at once. Escape cancels.",
            )
            .weak(),
        );
        ui.add_space(4.0);
        let count = a.args.len();
        let mut next = None;
        egui::Grid::new(a.id.with("grid"))
            .num_columns(2)
            .show(ui, |ui| {
                for (k, (arg, value)) in a.args.iter_mut().enumerate() {
                    ui.label(format!("${}", arg.number));
                    let r = ui.add(
                        egui::TextEdit::singleline(value)
                            .id(a.id.with(k))
                            .hint_text(arg.default.as_str())
                            .desired_width(ui.available_width().max(120.0)),
                    );
                    if a.focus == Some(k) {
                        r.request_focus();
                    }
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let quick = ui.input(|i| i.modifiers.ctrl || i.modifiers.shift);
                        if quick || k + 1 == count {
                            run = true;
                        } else {
                            next = Some(k + 1);
                        }
                    }
                    ui.end_row();
                }
            });
        a.focus = next;
        // What will be typed, with the boxes filled in.
        ui.add_space(6.0);
        ui.label(RichText::new("Typed:").weak());
        let values: Vec<(u8, String)> = a
            .args
            .iter()
            .map(|(arg, v)| (arg.number, v.clone()))
            .collect();
        let snippet = &a.snippet;
        let filled = steps::fill(
            &snippet.lines,
            |n| arg_value(snippet, &values, n),
            |name| format!("${{{name}}}"),
        );
        egui::ScrollArea::vertical()
            .id_salt(a.id.with("typed"))
            .max_height((ui.available_height() - 50.0).max(60.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for line in &filled {
                    ui.add(egui::Label::new(format!("› {line}")).truncate());
                }
            });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            run |= ui.button("Run").clicked();
            cancel = ui.button("Cancel").clicked();
        });
        if cancel || ui_escape(ui.ctx()) {
            self.ask = None;
            return None;
        }
        if !run {
            return None;
        }
        let a = self.ask.take()?;
        let values = a.args.into_iter().map(|(arg, v)| (arg.number, v)).collect();
        let snippet = a.snippet;
        Some(if a.on_hosts {
            Pick::RunOnHosts { snippet, values }
        } else {
            Pick::Run { snippet, values }
        })
    }
}

fn ui_escape(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.key_pressed(egui::Key::Escape))
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_selection_becomes_script_lines() {
        let text = "\n  \nshow ip int brief \t\n\tterminal length 0\x07\n\n";
        assert_eq!(
            paste_lines(text),
            ["show ip int brief", " terminal length 0"]
        );
        let mut page = Page::default();
        assert!(!page.new_from(" \n\n"));
        assert!(page.edit.is_none());
        let many: String = (0..60).map(|i| format!("echo {i}\n")).collect();
        assert!(page.new_from(&many));
        let e = page.edit.as_ref().unwrap();
        assert_eq!(e.text.lines().count(), MAX_LINES);
        assert!(e.snippet.file.is_none() && e.name.is_empty());
        assert!(e.note.as_deref().unwrap().contains("first 50"));
    }

    #[test]
    fn first_line_skips_blank_lines_and_trims() {
        let l = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            super::first_line(&l(&["", "  ", "  git fetch $1  ", "x"])),
            "git fetch $1"
        );
        assert_eq!(super::first_line(&l(&[])), "");
    }
    use super::*;

    #[test]
    fn hosts_and_folders_split() {
        assert_eq!(
            split_hosts(" web-*, db1  *.lan "),
            ["web-*", "db1", "*.lan"]
        );
        assert_eq!(
            split_folders("Prod servers, Lab ,"),
            ["Prod servers", "Lab"]
        );
        assert!(split_hosts("").is_empty());
    }

    #[test]
    fn arguments_fall_back_to_their_default() {
        let s = Snippet {
            lines: vec!["ping -c ${1:3} $2".into()],
            ..Snippet::default()
        };
        let typed = vec![(1, String::new()), (2, "example.org".into())];
        assert_eq!(arg_value(&s, &typed, 2), "example.org");
        assert_eq!(arg_value(&s, &typed, 1), steps::args(&s.lines)[0].default);
        assert_eq!(arg_value(&s, &typed, 7), "");
    }

    #[test]
    fn time_vars_have_feressh_shapes() {
        let (d, t, s) = time_vars(1_764_597_909);
        assert_eq!(d.len(), 10);
        assert_eq!(t.len(), 8);
        assert_eq!(s.len(), 15);
        assert_eq!(&s[8..9], "-");
        assert_eq!(s[..8], d.replace('-', ""));
    }
}
