// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Find in scrollback: the search behind the find bar (Ctrl+Shift+F).
//!
//! Uses the regex search of `alacritty_terminal` (lazy DFAs with size
//! limits, so no pattern can hang the window). Plain text is escaped into
//! a pattern; with the regex option the text is the pattern. Either way
//! the search ignores case unless the text has a capital letter.
//!
//! Matches are ranges of grid points: line 0 is the top of the live
//! screen and the scrollback has negative lines.

use eframe::egui;
use fero_core::term::Terminal;
use fero_core::term::alacritty_terminal::grid::Dimensions;
use fero_core::term::alacritty_terminal::index::{Column, Direction, Line, Point, Side};
use fero_core::term::alacritty_terminal::term::search::{Match, RegexIter, RegexSearch};

/// At most this many matches are counted ("1000+ matches").
pub const MAX_COUNT: usize = 1000;

/// A match, inclusive, in grid points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub start: (i32, usize),
    pub end: (i32, usize),
}

impl Hit {
    fn from_match(m: &Match) -> Self {
        Self {
            start: (m.start().line.0, m.start().column.0),
            end: (m.end().line.0, m.end().column.0),
        }
    }

    /// Whether the cell at `line`, `col` is part of it.
    #[must_use]
    pub fn contains(&self, line: i32, col: usize) -> bool {
        (line, col) >= self.start && (line, col) <= self.end
    }

    fn start_point(&self) -> Point {
        Point::new(Line(self.start.0), Column(self.start.1))
    }

    fn end_point(&self) -> Point {
        Point::new(Line(self.end.0), Column(self.end.1))
    }
}

/// `text` as a pattern that matches it literally.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A search being typed in the find bar.
pub struct Finder {
    query: String,
    regex: bool,
    search: Option<RegexSearch>,
    /// Why the pattern is not valid.
    pub error: Option<String>,
    /// The match the view is on.
    pub current: Option<Hit>,
    /// The scrollback length when `current` was found, to follow it as
    /// new output pushes lines up.
    history_then: usize,
}

impl std::fmt::Debug for Finder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Finder")
            .field("query", &self.query)
            .field("regex", &self.regex)
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

impl Finder {
    /// A search for `query` (a regular expression if `regex`).
    #[must_use]
    pub fn new(query: &str, regex: bool) -> Self {
        let mut f = Self {
            query: String::new(),
            regex,
            search: None,
            error: None,
            current: None,
            history_then: 0,
        };
        f.set(query, regex);
        f
    }

    /// Change the text or the regex option; true if it changed (the
    /// current match is dropped then).
    pub fn set(&mut self, query: &str, regex: bool) -> bool {
        if query == self.query && regex == self.regex && (self.search.is_some() || query.is_empty())
        {
            return false;
        }
        self.query = query.to_owned();
        self.regex = regex;
        self.current = None;
        self.error = None;
        self.search = None;
        if query.is_empty() {
            return true;
        }
        let pattern = if regex {
            query.to_owned()
        } else {
            escape(query)
        };
        match RegexSearch::new(&pattern) {
            Ok(s) => self.search = Some(s),
            Err(e) => self.error = Some(pattern_error(&pattern).unwrap_or_else(|| e.to_string())),
        }
        true
    }

    /// There is something to search for.
    #[must_use]
    pub fn active(&self) -> bool {
        self.search.is_some()
    }

    /// Keep `current` on the same text when new output moved the lines.
    pub fn follow_output(&mut self, terminal: &Terminal) {
        let history = terminal.history_size();
        if let Some(h) = &mut self.current {
            let moved = i32::try_from(history.saturating_sub(self.history_then)).unwrap_or(0);
            h.start.0 -= moved;
            h.end.0 -= moved;
            let top = -i32::try_from(history).unwrap_or(i32::MAX);
            if h.start.0 < top {
                self.current = None;
            }
        }
        self.history_then = history;
    }

    /// Go to the next match: `older` searches up (back in time), else
    /// down. From the current match, or from the bottom of the screen
    /// (for older) or the top of the scrollback (for newer). Wraps
    /// around. Returns the match, scrolled into view.
    pub fn step(&mut self, terminal: &mut Terminal, older: bool) -> Option<Hit> {
        self.follow_output(terminal);
        let search = self.search.as_mut()?;
        let term = terminal.term();
        let grid = term.grid();
        let last_line = Line(i32::try_from(grid.screen_lines()).unwrap_or(1) - 1);
        let last_col = Column(grid.columns().saturating_sub(1));
        let top = Line(-i32::try_from(grid.history_size()).unwrap_or(0));
        let (origin, dir) = match (self.current, older) {
            (Some(h), true) => (step_back(term, h.start_point()), Direction::Left),
            (Some(h), false) => (step_on(term, h.end_point()), Direction::Right),
            (None, true) => (Point::new(last_line, last_col), Direction::Left),
            (None, false) => (Point::new(top, Column(0)), Direction::Right),
        };
        let side = if older { Side::Right } else { Side::Left };
        let found = term.search_next(search, origin, dir, side, None)?;
        let hit = Hit::from_match(&found);
        self.current = Some(hit);
        self.history_then = grid.history_size();
        scroll_to(terminal, hit.start.0);
        Some(hit)
    }

    /// The matches on the visible screen, for highlighting.
    pub fn visible(&mut self, terminal: &Terminal) -> Vec<Hit> {
        let Some(search) = self.search.as_mut() else {
            return Vec::new();
        };
        let term = terminal.term();
        let grid = term.grid();
        let offset = i32::try_from(grid.display_offset()).unwrap_or(0);
        let rows = i32::try_from(grid.screen_lines()).unwrap_or(0);
        let start = Point::new(Line(-offset), Column(0));
        let end = Point::new(
            Line(rows - 1 - offset),
            Column(grid.columns().saturating_sub(1)),
        );
        RegexIter::new(start, end, Direction::Right, term, search)
            .take(500)
            .map(|m| Hit::from_match(&m))
            .collect()
    }

    /// How many matches there are in all (up to [`MAX_COUNT`]), and which
    /// of them, counted from the newest, is current.
    pub fn count(&mut self, terminal: &Terminal) -> (usize, Option<usize>) {
        let current = self.current;
        let Some(search) = self.search.as_mut() else {
            return (0, None);
        };
        let term = terminal.term();
        let grid = term.grid();
        let rows = i32::try_from(grid.screen_lines()).unwrap_or(0);
        let start = Point::new(Line(rows - 1), Column(grid.columns().saturating_sub(1)));
        let end = Point::new(
            Line(-i32::try_from(grid.history_size()).unwrap_or(0)),
            Column(0),
        );
        let mut n = 0;
        let mut at = None;
        for m in RegexIter::new(start, end, Direction::Left, term, search).take(MAX_COUNT) {
            if current == Some(Hit::from_match(&m)) {
                at = Some(n);
            }
            n += 1;
        }
        (n, at)
    }
}

/// The find bar of a terminal.
#[derive(Debug)]
pub struct FindBar {
    /// What is typed.
    pub text: String,
    pub finder: Finder,
    /// Put the keyboard in the field next frame.
    pub focus: bool,
    /// The field had the keyboard last frame. egui drops a field's focus
    /// on Escape before the frame starts, so without this the terminal
    /// would get that Escape too.
    pub had_focus: bool,
    /// The last count and when it was made (counting walks the whole
    /// scrollback, so it is redone at most a few times a second).
    counted: Option<(std::time::Instant, usize, Option<usize>)>,
}

/// What the user did in the find bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarAction {
    Close,
}

impl FindBar {
    /// A find bar starting with `text`.
    #[must_use]
    pub fn new(text: &str, regex: bool) -> Self {
        Self {
            text: text.to_owned(),
            finder: Finder::new(text, regex),
            focus: true,
            had_focus: false,
            counted: None,
        }
    }

    /// Step to the next match (older) or the one before (newer).
    pub fn step(&mut self, terminal: &mut Terminal, older: bool) {
        self.finder.step(terminal, older);
        self.counted = None;
    }

    /// Draw the bar at the top right of `area` (the terminal) and handle
    /// its keys: Enter finds an older match, Shift+Enter a newer one,
    /// Escape closes. `regex` is the option (kept in the settings).
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        id: u64,
        area: egui::Rect,
        terminal: &mut Terminal,
        regex: &mut bool,
    ) -> Option<BarAction> {
        let mut action = None;
        let width = 380.0_f32.min(area.width() - 16.0).max(200.0);
        let pos = egui::pos2(area.right() - width - 12.0, area.top() + 6.0);
        egui::Area::new(egui::Id::unique(("find-bar", id)))
            .fixed_pos(pos)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_width(width);
                    ui.horizontal(|ui| {
                        let field = egui::TextEdit::singleline(&mut self.text)
                            .id(egui::Id::unique(("find-text", id)))
                            .hint_text("Find in scrollback")
                            .desired_width(width - 190.0);
                        let r = ui.add(field);
                        if self.focus {
                            r.request_focus();
                            self.focus = false;
                        }
                        self.had_focus = r.has_focus();
                        let (enter, shift, escape) = ui.input(|i| {
                            (
                                i.key_pressed(egui::Key::Enter),
                                i.modifiers.shift,
                                i.key_pressed(egui::Key::Escape),
                            )
                        });
                        let rx = ui
                            .selectable_label(*regex, ".*")
                            .on_hover_text("Regular expression");
                        if rx.clicked() {
                            *regex = !*regex;
                            self.focus = true;
                        }
                        // Typing jumps to the newest match.
                        if self.finder.set(&self.text, *regex) {
                            self.counted = None;
                            if self.finder.active() {
                                self.finder.step(terminal, true);
                            }
                        }
                        if r.lost_focus() && escape {
                            action = Some(BarAction::Close);
                        } else if r.lost_focus() && enter {
                            self.step(terminal, !shift);
                            self.focus = true;
                        }
                        if ui
                            .small_button("↑")
                            .on_hover_text("Older match (Enter)")
                            .clicked()
                        {
                            self.step(terminal, true);
                        }
                        if ui
                            .small_button("↓")
                            .on_hover_text("Newer match (Shift+Enter)")
                            .clicked()
                        {
                            self.step(terminal, false);
                        }
                        if ui.small_button("×").on_hover_text("Close (Esc)").clicked() {
                            action = Some(BarAction::Close);
                        }
                    });
                    self.status(ui, terminal);
                });
            });
        action
    }

    fn status(&mut self, ui: &mut egui::Ui, terminal: &Terminal) {
        if let Some(e) = &self.finder.error {
            ui.label(
                egui::RichText::new(format!("Not a valid pattern: {e}"))
                    .small()
                    .color(crate::ui_colours::on(
                        ui,
                        egui::Color32::from_rgb(0xe0, 0x60, 0x50),
                    )),
            );
            return;
        }
        if !self.finder.active() {
            ui.label(
                egui::RichText::new(
                    "Enter: older match · Shift+Enter: newer · Esc: close · capitals match case",
                )
                .small()
                .weak(),
            );
            return;
        }
        self.finder.follow_output(terminal);
        let stale = self
            .counted
            .is_none_or(|(at, _, _)| at.elapsed() > std::time::Duration::from_millis(300));
        if stale {
            let (n, at) = self.finder.count(terminal);
            self.counted = Some((std::time::Instant::now(), n, at));
        }
        let (_, n, at) = self.counted.unwrap_or((std::time::Instant::now(), 0, None));
        let more = if n >= MAX_COUNT { "+" } else { "" };
        let text = match (n, at) {
            (0, _) => "No matches".to_owned(),
            (n, Some(i)) => format!("{} of {n}{more} (1 is the newest)", i + 1),
            (1, None) => "1 match".to_owned(),
            (n, None) => format!("{n}{more} matches"),
        };
        ui.label(egui::RichText::new(text).small().weak());
    }
}

/// What is wrong with `pattern`, in the parser's words ("unclosed
/// group"); `None` if it parses (then it was too big for the search).
fn pattern_error(pattern: &str) -> Option<String> {
    let e = regex_syntax::Parser::new().parse(pattern).err()?;
    // The message has a drawing of the pattern; keep the line saying why.
    let msg = e.to_string();
    Some(
        msg.lines()
            .find_map(|l| l.trim().strip_prefix("error: "))
            .unwrap_or("not a valid pattern")
            .to_owned(),
    )
}

fn step_back<T>(term: &fero_core::term::alacritty_terminal::Term<T>, p: Point) -> Point {
    use fero_core::term::alacritty_terminal::index::Boundary;
    p.sub(term, Boundary::None, 1)
}

fn step_on<T>(term: &fero_core::term::alacritty_terminal::Term<T>, p: Point) -> Point {
    use fero_core::term::alacritty_terminal::index::Boundary;
    p.add(term, Boundary::None, 1)
}

/// Scroll the view so grid line `line` is visible, a few lines from the
/// top when it was out of view.
fn scroll_to(terminal: &mut Terminal, line: i32) {
    let (offset, rows) = {
        let grid = terminal.term().grid();
        (
            i32::try_from(grid.display_offset()).unwrap_or(0),
            i32::try_from(grid.screen_lines()).unwrap_or(1),
        )
    };
    let top = -offset;
    let bottom = rows - 1 - offset;
    if line < top || line > bottom {
        // Put it a third of the way down the screen.
        let want_top = line - rows / 3;
        let want_offset = (-want_top).max(0);
        terminal.scroll(want_offset - offset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fero_core::term::TerminalSettings;

    fn term_with(lines: usize) -> Terminal {
        let mut t = Terminal::new(
            40,
            5,
            TerminalSettings::default().with_scrollback_lines(1000),
        );
        for i in 0..lines {
            t.advance(
                format!(
                    "line {i} {}\r\n",
                    if i % 10 == 3 { "ERROR here" } else { "ok" }
                )
                .as_bytes(),
            );
        }
        t
    }

    #[test]
    fn plain_text_is_literal_and_ignores_case_until_a_capital() {
        assert_eq!(escape("a.b*c"), "a\\.b\\*c");
        let mut t = term_with(30);
        let mut f = Finder::new("error", false);
        assert!(f.active());
        assert_eq!(f.count(&t), (3, None));
        let mut f = Finder::new("Error", false);
        assert_eq!(f.count(&t).0, 0, "a capital makes it case-sensitive");
        let mut f = Finder::new("l.ne", false);
        assert_eq!(f.count(&t).0, 0, "a dot is a dot");
        let mut f = Finder::new("l.ne 2[0-9]", true);
        assert_eq!(f.count(&t).0, 10);
        let _ = f.step(&mut t, true);
    }

    #[test]
    fn stepping_goes_back_in_time_and_wraps() {
        let mut t = term_with(30);
        let mut f = Finder::new("ERROR", false);
        let lines: Vec<i32> = (0..4)
            .filter_map(|_| f.step(&mut t, true))
            .map(|h| h.start.0)
            .collect();
        // Newest first, then older; the fourth wraps to the newest again.
        assert!(lines[0] > lines[1] && lines[1] > lines[2], "{lines:?}");
        assert_eq!(lines[3], lines[0]);
        assert_eq!(f.count(&t), (3, Some(0)));
        // Newer from the newest wraps to the oldest, then comes forward.
        assert_eq!(f.step(&mut t, false).unwrap().start.0, lines[2]);
        assert_eq!(f.step(&mut t, false).unwrap().start.0, lines[1]);
    }

    #[test]
    fn the_view_scrolls_to_an_old_match() {
        let mut t = term_with(60);
        let mut f = Finder::new("line 3 ", false);
        let hit = f.step(&mut t, true).unwrap();
        let offset = i32::try_from(t.term().grid().display_offset()).unwrap();
        assert!(offset > 0, "scrolled back");
        assert!(
            hit.start.0 >= -offset && hit.start.0 < 5 - offset,
            "in view"
        );
        let vis = f.visible(&t);
        assert!(vis.contains(&hit), "{vis:?} {hit:?}");
    }

    #[test]
    fn new_output_keeps_the_current_match_on_its_text() {
        let mut t = term_with(30);
        let mut f = Finder::new("line 13 ", false);
        let before = f.step(&mut t, true).unwrap();
        t.advance(b"more\r\nand more\r\n");
        f.follow_output(&t);
        let after = f.current.unwrap();
        assert_eq!(after.start.0, before.start.0 - 2);
        assert_eq!(f.count(&t), (1, Some(0)));
    }

    #[test]
    fn bad_patterns_say_why() {
        let f = Finder::new("(unclosed", true);
        assert!(!f.active());
        assert_eq!(f.error.as_deref(), Some("unclosed group"));
        // The same text without the regex option is fine.
        assert!(Finder::new("(unclosed", false).active());
        assert!(!Finder::new("", false).active());
    }
}
