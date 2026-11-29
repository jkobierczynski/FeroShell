// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A styled snapshot of the visible screen, ready to draw.
//!
//! Cells are grouped into runs of equal style. Wide characters get a run of
//! their own, so a renderer can place every run at `col * cell_width` and
//! stay on the grid even if the font's glyph widths are not exact.

use fero_core::term::Terminal;
pub use fero_core::term::alacritty_terminal::term::TermMode;
use fero_core::term::alacritty_terminal::term::cell::Flags;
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
    let mut lines: Vec<Vec<Run>> = vec![Vec::new(); rows];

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
        let col = point.column.0;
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
                if !wide && !last.wide && last.style == style && last.col + last.cols == col =>
            {
                last.cols += 1;
                last.text.push_str(&text);
            }
            _ => line.push(Run {
                col,
                cols: width,
                text,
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
            Some(Cursor {
                row,
                col: p.column.0,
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

    Frame {
        cols,
        rows,
        lines,
        cursor,
        display_offset: offset,
        history: terminal.history_size(),
        mode: content.mode,
        background: resolve(Color::Named(NamedColor::Background), colors, theme),
        cursor_color: resolve(Color::Named(NamedColor::Cursor), colors, theme),
        cursor_text: theme.cursor_text,
    }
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
