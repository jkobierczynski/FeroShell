// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A styled snapshot of the visible screen, ready to draw.
//!
//! Cells are grouped into runs of equal style. Wide characters get a run of
//! their own, so a renderer can place every run at `col * cell_width` and
//! stay on the grid even if the font's glyph widths are not exact.

use fero_core::term::Terminal;
use fero_core::term::alacritty_terminal::index::{Column, Line};
pub use fero_core::term::alacritty_terminal::term::TermMode;
use fero_core::term::alacritty_terminal::term::cell::{Flags, Hyperlink};
use fero_core::term::alacritty_terminal::term::color::Colors;
use fero_core::term::alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor};

use crate::find::Hit;
use crate::selection::{GridPoint, Selection};
use crate::theme::Theme;

/// A colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    fn dim(self) -> Self {
        let f = |c: u8| u8::try_from(u16::from(c) * 2 / 3).unwrap_or(c);
        Rgb(f(self.0), f(self.1), f(self.2))
    }
}

fn named(n: NamedColor, theme: &Theme) -> Rgb {
    let i = n as usize;
    if i < 16 {
        return theme.ansi[i];
    }
    match n {
        NamedColor::Background => theme.background,
        NamedColor::Cursor => theme.cursor,
        NamedColor::BrightForeground => theme.ansi[15],
        NamedColor::DimForeground => theme.foreground.dim(),
        NamedColor::Foreground => theme.foreground,
        dim => theme.ansi[(dim as usize).saturating_sub(NamedColor::DimBlack as usize) % 8].dim(),
    }
}

/// A cell colour in `theme`; colours the server set (OSC 4, 10, 11) win.
fn resolve(c: Color, colors: &Colors, theme: &Theme) -> Rgb {
    let to = |o: Option<fero_core::term::alacritty_terminal::vte::ansi::Rgb>| {
        o.map(|r| Rgb(r.r, r.g, r.b))
    };
    match c {
        Color::Spec(r) => Rgb(r.r, r.g, r.b),
        Color::Indexed(i) => to(colors[usize::from(i)]).unwrap_or_else(|| theme.indexed(i)),
        Color::Named(n) => to(colors[n]).unwrap_or_else(|| named(n, theme)),
    }
}

/// Text style of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Style {
    /// Foreground.
    pub fg: Rgb,
    /// Background.
    pub bg: Rgb,
    /// Bold.
    pub bold: bool,
    /// Italic.
    pub italic: bool,
    /// Any kind of underline.
    pub underline: bool,
    /// Strike-through.
    pub strike: bool,
}

/// Cells with the same style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// First column.
    pub col: usize,
    /// Width in cells.
    pub cols: usize,
    /// Text (one char per cell, plus combining characters).
    pub text: String,
    /// Where each cell's text starts in `text` (bytes), so that cells can
    /// be shaped one by one (no ligatures between them).
    pub starts: Vec<usize>,
    /// Style.
    pub style: Style,
    /// A single wide (two-cell) character.
    pub wide: bool,
}

/// Cursor shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    /// Filled block.
    Block,
    /// Outline (unfocused window).
    Hollow,
    /// Vertical bar.
    Beam,
    /// Underline.
    Underline,
}

/// The cursor, in viewport coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    /// Row.
    pub row: usize,
    /// Column.
    pub col: usize,
    /// Width in cells (2 on a wide character).
    pub cols: usize,
    /// Shape.
    pub kind: CursorKind,
    /// The character under it, drawn in the cursor text colour on a
    /// block cursor.
    pub text: String,
    /// That character is bold.
    pub bold: bool,
}

/// The visible screen.
#[derive(Debug, Clone)]
pub struct Frame {
    /// Columns.
    pub cols: usize,
    /// Rows.
    pub rows: usize,
    /// One list of runs per row.
    pub lines: Vec<Vec<Run>>,
    /// Cursor, if visible.
    pub cursor: Option<Cursor>,
    /// How far the view is scrolled back.
    pub display_offset: usize,
    /// Lines of scrollback available.
    pub history: usize,
    /// Terminal modes (bracketed paste, application cursor, alternate screen…).
    pub mode: TermMode,
    /// Background colour of the terminal (may be changed by the server).
    pub background: Rgb,
    /// The cursor's colour, and of the text under a block cursor.
    pub cursor_color: Rgb,
    pub cursor_text: Rgb,
    /// The links on screen.
    pub links: Vec<Link>,
    /// How many columns the view is scrolled right (word wrap off): the
    /// grid column of the view's first column. Runs, links and the cursor
    /// are in view columns.
    pub hscroll: usize,
    /// How wide the lines in view are (more than `cols` only with word
    /// wrap off), for the horizontal scroll bar.
    pub line_width: usize,
    /// Long lines wrap (the terminal's word wrap is on).
    pub wraps: bool,
    /// Prompts on screen (shell integration): row and prompt number.
    pub prompts: Vec<(usize, u64)>,
}

/// A link on screen: an OSC 8 hyperlink or a URL in the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub row: usize,
    /// First column, and the column after the last.
    pub start: usize,
    pub end: usize,
    /// Where it leads.
    pub url: String,
    /// Set by the program (OSC 8): the text shown may differ from `url`.
    pub explicit: bool,
    /// The text shown for it.
    pub text: String,
}

impl Link {
    /// Whether the cell at `row`, `col` is part of it.
    #[must_use]
    pub fn contains(&self, row: usize, col: usize) -> bool {
        row == self.row && (self.start..self.end).contains(&col)
    }
}

/// Find matches to highlight: all of them, and the current one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Marks<'a> {
    pub hits: &'a [Hit],
    pub current: Option<Hit>,
}

/// The highlight of a find match (black on amber), and of the current
/// one (black on orange).
const MATCH_BG: Rgb = Rgb(0xd8, 0xb4, 0x4a);
const CURRENT_BG: Rgb = Rgb(0xff, 0x7a, 0x1a);
const MATCH_FG: Rgb = Rgb(0, 0, 0);

/// Text on a highlighted background.
const HIGHLIGHT_ON_BG: Rgb = Rgb(0x10, 0x10, 0x10);

/// The keyword highlights of the rows on screen: per row, `(first column,
/// column after, colour, on the background)`.
fn highlight_rows(
    terminal: &Terminal,
    offset: usize,
    rows: usize,
    cols: usize,
) -> Vec<Vec<(usize, usize, Rgb, bool)>> {
    let h = crate::highlight::current();
    let mut out = vec![Vec::new(); rows];
    if !h.enabled {
        return out;
    }
    let grid = terminal.term().grid();
    for (row, spans) in out.iter_mut().enumerate() {
        let Ok(line) = i32::try_from(row) else { break };
        let line = line - i32::try_from(offset).unwrap_or(0);
        let cells = &grid[Line(line)];
        // The row's text, and the column each byte of it is in.
        let mut text = String::with_capacity(cols);
        let mut col_of: Vec<usize> = Vec::with_capacity(cols);
        for c in 0..cols {
            let cell = &cells[Column(c)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            let ch = if cell.c == '\0' { ' ' } else { cell.c };
            text.push(ch);
            col_of.extend(std::iter::repeat_n(c, ch.len_utf8()));
        }
        if text.trim().is_empty() {
            continue;
        }
        col_of.push(cols);
        for s in h.spans(&text) {
            let end = col_of
                .get(s.end)
                .copied()
                .unwrap_or(cols)
                .max(col_of[s.start] + 1);
            spans.push((col_of[s.start], end, s.colour, s.background));
        }
    }
    out
}

/// Take a snapshot. `focused` selects a filled or hollow block cursor.
#[must_use]
pub fn snapshot(
    terminal: &Terminal,
    selection: Option<&Selection>,
    focused: bool,
    marks: Marks<'_>,
    theme: &Theme,
) -> Frame {
    let term = terminal.term();
    let content = term.renderable_content();
    let colors = content.colors;
    let offset = content.display_offset;
    let rows = terminal.rows();
    let cols = terminal.cols();
    // Word wrap off: the grid is wider than the view, which shows the
    // columns from `hscroll` on.
    let hscroll = terminal.hscroll();
    let grid_cols = terminal.grid_columns();
    let mut lines: Vec<Vec<Run>> = vec![Vec::new(); rows];
    // Per row: the characters with their columns (to find URLs in), and
    // the cells with an OSC 8 hyperlink.
    let mut chars: Vec<Vec<(usize, char)>> = vec![Vec::new(); rows];
    let mut hyper: Vec<Vec<(usize, Hyperlink)>> = vec![Vec::new(); rows];
    // Shell integration: the first row of each prompt on screen.
    let mut prompts: Vec<(usize, u64)> = Vec::new();
    // Keyword highlighting: per row, the columns to colour.
    let highlight = highlight_rows(terminal, offset, rows, grid_cols);

    for indexed in content.display_iter {
        let cell = indexed.cell;
        let point = indexed.point;
        let Ok(row) = usize::try_from(point.line.0 + i32::try_from(offset).unwrap_or(0)) else {
            continue;
        };
        if row >= rows {
            continue;
        }
        if cell
            .flags
            .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
        {
            continue;
        }
        // `col` is the grid's column (selections, matches); `vcol` the
        // view's.
        let col = point.column.0;
        let Some(vcol) = col.checked_sub(hscroll).filter(|c| *c < cols) else {
            continue;
        };
        chars[row].push((vcol, if cell.c == '\0' { ' ' } else { cell.c }));
        if let Some(h) = cell.hyperlink() {
            if crate::shell::is_mark(h.uri()) {
                if let Some(id) = crate::shell::mark_id(h.uri())
                    && prompts.last().is_none_or(|(_, last)| *last != id)
                {
                    prompts.push((row, id));
                }
            } else {
                hyper[row].push((vcol, h));
            }
        }
        let flags = cell.flags;
        let mut fg_color = cell.fg;
        if flags.contains(Flags::DIM)
            && let Color::Named(n) = fg_color
            && (n as usize) < 8
        {
            fg_color = Color::Named(n.to_dim());
        }
        let mut fg = resolve(fg_color, colors, theme);
        if flags.contains(Flags::DIM) && !matches!(fg_color, Color::Named(_)) {
            fg = fg.dim();
        }
        let mut bg = resolve(cell.bg, colors, theme);
        if flags.contains(Flags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        if flags.contains(Flags::HIDDEN) {
            fg = bg;
        }
        let selected = selection.is_some_and(|s| {
            s.contains(GridPoint {
                line: point.line.0,
                col,
            })
        });
        if selected {
            std::mem::swap(&mut fg, &mut bg);
        } else if marks.current.is_some_and(|h| h.contains(point.line.0, col)) {
            (fg, bg) = (MATCH_FG, CURRENT_BG);
        } else if marks.hits.iter().any(|h| h.contains(point.line.0, col)) {
            (fg, bg) = (MATCH_FG, MATCH_BG);
        } else if let Some(&(_, _, colour, background)) = highlight[row]
            .iter()
            .find(|(a, b, _, _)| (*a..*b).contains(&col))
        {
            if background {
                (fg, bg) = (HIGHLIGHT_ON_BG, colour);
            } else {
                fg = colour;
            }
        }
        let style = Style {
            fg,
            bg,
            bold: flags.contains(Flags::BOLD),
            italic: flags.contains(Flags::ITALIC),
            underline: flags.intersects(Flags::ALL_UNDERLINES),
            strike: flags.contains(Flags::STRIKEOUT),
        };
        let wide = flags.contains(Flags::WIDE_CHAR);
        let width = if wide { 2 } else { 1 };
        let line = &mut lines[row];
        let mut text = String::new();
        text.push(if cell.c == '\0' { ' ' } else { cell.c });
        if let Some(z) = cell.zerowidth() {
            text.extend(z.iter());
        }
        match line.last_mut() {
            Some(last)
                if !wide && !last.wide && last.style == style && last.col + last.cols == vcol =>
            {
                last.cols += 1;
                last.starts.push(last.text.len());
                last.text.push_str(&text);
            }
            _ => line.push(Run {
                col: vcol,
                cols: width,
                text,
                starts: vec![0],
                style,
                wide,
            }),
        }
    }

    let cursor = (!matches!(content.cursor.shape, CursorShape::Hidden))
        .then(|| {
            let p = content.cursor.point;
            let row = usize::try_from(p.line.0 + i32::try_from(offset).ok()?).ok()?;
            if row >= rows {
                return None;
            }
            let under = &term.grid()[p];
            let wide = under.flags.contains(Flags::WIDE_CHAR);
            let kind = match content.cursor.shape {
                _ if !focused => CursorKind::Hollow,
                CursorShape::Beam => CursorKind::Beam,
                CursorShape::Underline => CursorKind::Underline,
                CursorShape::HollowBlock => CursorKind::Hollow,
                _ => CursorKind::Block,
            };
            let col = p.column.0.checked_sub(hscroll).filter(|c| *c < cols)?;
            Some(Cursor {
                row,
                col,
                cols: if wide { 2 } else { 1 },
                kind,
                text: if under.c == '\0' {
                    String::new()
                } else {
                    under.c.to_string()
                },
                bold: under.flags.contains(Flags::BOLD),
            })
        })
        .flatten();

    let links = find_links(&chars, &hyper);
    Frame {
        cols,
        rows,
        lines,
        links,
        prompts,
        cursor,
        display_offset: offset,
        history: terminal.history_size(),
        mode: content.mode,
        background: resolve(Color::Named(NamedColor::Background), colors, theme),
        cursor_color: resolve(Color::Named(NamedColor::Cursor), colors, theme),
        cursor_text: theme.cursor_text,
        hscroll,
        line_width: terminal.line_width(),
        wraps: terminal.wraps(),
    }
}

/// The links of each row: OSC 8 hyperlinks (a run of cells with the same
/// link), then URLs in the text that do not overlap one.
fn find_links(chars: &[Vec<(usize, char)>], hyper: &[Vec<(usize, Hyperlink)>]) -> Vec<Link> {
    let mut links = Vec::new();
    for (row, cells) in hyper.iter().enumerate() {
        let mut current: Option<(Link, &Hyperlink)> = None;
        for (col, h) in cells {
            match &mut current {
                Some((l, prev)) if *prev == h && l.end + 1 >= *col => l.end = col + 1,
                _ => {
                    if let Some((l, _)) = current.take() {
                        links.push(l);
                    }
                    current = Some((
                        Link {
                            row,
                            start: *col,
                            end: col + 1,
                            url: h.uri().to_owned(),
                            explicit: true,
                            text: String::new(),
                        },
                        h,
                    ));
                }
            }
        }
        if let Some((l, _)) = current {
            links.push(l);
        }
    }
    for l in &mut links {
        l.text = chars[l.row]
            .iter()
            .filter(|(c, _)| (l.start..l.end).contains(c))
            .map(|(_, ch)| *ch)
            .collect::<String>()
            .trim()
            .to_owned();
    }
    for (row, cells) in chars.iter().enumerate() {
        for (start, end, url) in crate::links::find_urls(cells) {
            let overlaps = links
                .iter()
                .any(|l| l.row == row && l.start < end && start < l.end);
            if !overlaps {
                links.push(Link {
                    row,
                    start,
                    end,
                    text: url.clone(),
                    url,
                    explicit: false,
                });
            }
        }
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;
    use fero_core::term::TerminalSettings;

    #[test]
    fn groups_runs_and_resolves_colours() {
        let mut t = Terminal::new(20, 2, TerminalSettings::default());
        t.advance(b"ab\x1b[31mcd\x1b[38;2;1;2;3me\x1b[0m");
        let f = snapshot(&t, None, true, Marks::default(), &Theme::default());
        let runs = &f.lines[0];
        assert_eq!(runs[0].text, "ab");
        assert_eq!(runs[0].style.fg, Theme::default().foreground);
        assert_eq!(runs[1].text, "cd");
        assert_eq!(runs[1].style.fg, Theme::default().ansi[1]);
        assert_eq!(runs[2].text, "e");
        assert_eq!(runs[2].style.fg, Rgb(1, 2, 3));
        assert_eq!(f.cursor.unwrap().col, 5);
    }

    #[test]
    fn word_wrap_off_shows_the_columns_scrolled_to() {
        let mut t = Terminal::new(10, 3, TerminalSettings::default());
        t.set_wrap(false);
        t.advance(b"0123456789abcdefghij https://example.com/x");
        let f = snapshot(&t, None, true, Marks::default(), &Theme::default());
        assert_eq!((f.cols, f.hscroll, f.wraps), (10, 0, false));
        assert_eq!(f.line_width, 42);
        assert_eq!(f.lines[0][0].text, "0123456789");
        assert!(f.lines[0].iter().all(|r| r.col + r.cols <= 10));
        // The cursor is past the view's right edge: not drawn.
        assert!(f.cursor.is_none());
        t.set_hscroll(10);
        let f = snapshot(&t, None, true, Marks::default(), &Theme::default());
        assert_eq!(f.hscroll, 10);
        assert_eq!(f.lines[0][0].col, 0);
        assert_eq!(f.lines[0][0].text, "abcdefghij");
        t.set_hscroll(100);
        let f = snapshot(&t, None, true, Marks::default(), &Theme::default());
        assert_eq!(f.hscroll, 32);
        let text: String = f.lines[0].iter().map(|r| r.text.as_str()).collect();
        assert_eq!(text, "mple.com/x");
        // Typing brings the cursor (column 42) into view.
        t.reveal_cursor();
        let f = snapshot(&t, None, true, Marks::default(), &Theme::default());
        assert_eq!(f.cursor.unwrap().col, 9);
    }

    #[test]
    fn wide_chars_get_own_run() {
        let mut t = Terminal::new(10, 1, TerminalSettings::default());
        t.advance("a界b".as_bytes());
        let runs = &snapshot(&t, None, true, Marks::default(), &Theme::default()).lines[0];
        assert_eq!(runs[0].text, "a");
        assert_eq!(
            (runs[1].col, runs[1].cols, runs[1].text.as_str()),
            (1, 2, "界")
        );
        assert_eq!((runs[2].col, runs[2].text.trim_end()), (3, "b"));
    }

    #[test]
    fn finds_hyperlinks_and_urls() {
        let mut t = Terminal::new(60, 2, TerminalSettings::default());
        t.advance(b"\x1b]8;;https://real.example/x\x1b\\click\x1b]8;;\x1b\\ or https://a.b/c.\r\n");
        let f = snapshot(&t, None, true, Marks::default(), &Theme::default());
        assert_eq!(
            f.links,
            [
                Link {
                    row: 0,
                    start: 0,
                    end: 5,
                    url: "https://real.example/x".into(),
                    explicit: true,
                    text: "click".into()
                },
                Link {
                    row: 0,
                    start: 9,
                    end: 22,
                    url: "https://a.b/c".into(),
                    explicit: false,
                    text: "https://a.b/c".into()
                }
            ]
        );
        assert!(f.links[0].contains(0, 4) && !f.links[0].contains(0, 5));
    }

    #[test]
    fn another_theme_draws_the_same_screen_in_its_colours() {
        let mut t = Terminal::new(20, 2, TerminalSettings::default());
        t.advance(b"a\x1b[31mb\x1b[0m");
        let light = Theme::builtin_named("Solarized Light").unwrap();
        let f = snapshot(&t, None, true, Marks::default(), light);
        assert_eq!(f.background, light.background);
        assert_eq!(f.lines[0][0].style.fg, light.foreground);
        assert_eq!(f.lines[0][1].style.fg, light.ansi[1]);
        assert_eq!(f.cursor_color, light.cursor);
        // A colour the server set for itself wins over the theme's.
        t.advance(b"\x1b]11;rgb:01/02/03\x07");
        let f = snapshot(&t, None, true, Marks::default(), light);
        assert_eq!(f.background, Rgb(1, 2, 3));
    }
}
