// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Mouse selection (simple, linear) and copying the selected text.

use fero_core::term::Terminal;
use fero_core::term::alacritty_terminal::grid::Dimensions;
use fero_core::term::alacritty_terminal::index::{Column, Line};
use fero_core::term::alacritty_terminal::term::cell::Flags;

/// A cell in grid coordinates: line 0 is the top of the live screen,
/// negative lines are scrollback. Stable while the view scrolls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GridPoint {
    /// Line.
    pub line: i32,
    /// Column.
    pub col: usize,
}

impl GridPoint {
    /// The cell at viewport `row`/`col` when the view is scrolled back by
    /// `display_offset` lines.
    #[must_use]
    pub fn from_viewport(row: usize, col: usize, display_offset: usize) -> Self {
        let row = i32::try_from(row).unwrap_or(i32::MAX);
        let off = i32::try_from(display_offset).unwrap_or(i32::MAX);
        Self {
            line: row - off,
            col,
        }
    }
}

/// A selection from `anchor` (where the drag started) to `head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    /// Start of the drag.
    pub anchor: GridPoint,
    /// Current end of the drag.
    pub head: GridPoint,
}

impl Selection {
    /// An empty selection at `p`.
    #[must_use]
    pub fn new(p: GridPoint) -> Self {
        Self { anchor: p, head: p }
    }

    /// Ordered (start, end), both inclusive.
    #[must_use]
    pub fn range(&self) -> (GridPoint, GridPoint) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    /// `true` if nothing was dragged yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchor == self.head
    }

    /// Whether the cell is selected.
    #[must_use]
    pub fn contains(&self, p: GridPoint) -> bool {
        let (s, e) = self.range();
        !self.is_empty() && s <= p && p <= e
    }

    /// The selected text. Trailing blanks are removed from each line, and
    /// lines that were wrapped by the terminal are joined.
    #[must_use]
    pub fn text(&self, terminal: &Terminal) -> String {
        let grid = terminal.term().grid();
        let cols = grid.columns();
        let top = -i32::try_from(grid.history_size()).unwrap_or(0);
        let bottom = i32::try_from(grid.screen_lines()).unwrap_or(1) - 1;
        let (s, e) = self.range();
        let mut out = String::new();
        for line in s.line.max(top)..=e.line.min(bottom) {
            let row = &grid[Line(line)];
            let from = if line == s.line { s.col } else { 0 };
            let to = if line == e.line {
                e.col.min(cols - 1)
            } else {
                cols - 1
            };
            let mut text = String::new();
            for col in from..=to {
                let cell = &row[Column(col)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                text.push(cell.c);
                if let Some(z) = cell.zerowidth() {
                    text.extend(z.iter());
                }
            }
            let wrapped = to == cols - 1 && row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
            if wrapped {
                out.push_str(&text);
            } else {
                out.push_str(text.trim_end());
                if line != e.line {
                    out.push('\n');
                }
            }
        }
        out
    }
}

/// Characters that end a word for double-click selection (besides blanks).
const WORD_DELIMITERS: &str = "\"'`()[]{}<>|;,";

fn cell_char(terminal: &Terminal, p: GridPoint) -> char {
    let grid = terminal.term().grid();
    if p.col >= grid.columns() {
        return ' ';
    }
    grid[Line(p.line)][Column(p.col)].c
}

fn is_word(c: char) -> bool {
    !c.is_whitespace() && c != '\0' && !WORD_DELIMITERS.contains(c)
}

impl Selection {
    /// The word around `p` (double-click). A blank cell selects just itself.
    #[must_use]
    pub fn word_at(terminal: &Terminal, p: GridPoint) -> Self {
        let cols = terminal.term().grid().columns();
        if !is_word(cell_char(terminal, p)) {
            return Self { anchor: p, head: p };
        }
        let (mut a, mut b) = (p, p);
        while a.col > 0
            && is_word(cell_char(
                terminal,
                GridPoint {
                    col: a.col - 1,
                    ..a
                },
            ))
        {
            a.col -= 1;
        }
        while b.col + 1 < cols
            && is_word(cell_char(
                terminal,
                GridPoint {
                    col: b.col + 1,
                    ..b
                },
            ))
        {
            b.col += 1;
        }
        Self { anchor: a, head: b }
    }

    /// The whole line `p` is on (triple-click).
    #[must_use]
    pub fn line_at(terminal: &Terminal, p: GridPoint) -> Self {
        let cols = terminal.term().grid().columns();
        Self {
            anchor: GridPoint {
                line: p.line,
                col: 0,
            },
            head: GridPoint {
                line: p.line,
                col: cols.saturating_sub(1),
            },
        }
    }

    /// Everything: scrollback and screen.
    #[must_use]
    pub fn all(terminal: &Terminal) -> Self {
        let grid = terminal.term().grid();
        Self {
            anchor: GridPoint {
                line: -i32::try_from(grid.history_size()).unwrap_or(0),
                col: 0,
            },
            head: GridPoint {
                line: i32::try_from(grid.screen_lines()).unwrap_or(1) - 1,
                col: grid.columns().saturating_sub(1),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fero_core::term::TerminalSettings;

    #[test]
    fn copies_across_lines() {
        let mut t = Terminal::new(10, 3, TerminalSettings::default());
        t.advance(b"hello\r\nworld");
        let mut s = Selection::new(GridPoint { line: 0, col: 1 });
        s.head = GridPoint { line: 1, col: 2 };
        assert_eq!(s.text(&t), "ello\nwor");
    }

    #[test]
    fn joins_wrapped_lines() {
        let mut t = Terminal::new(4, 3, TerminalSettings::default());
        t.advance(b"abcdef");
        let mut s = Selection::new(GridPoint { line: 0, col: 0 });
        s.head = GridPoint { line: 1, col: 3 };
        assert_eq!(s.text(&t), "abcdef");
    }

    #[test]
    fn viewport_mapping() {
        assert_eq!(
            GridPoint::from_viewport(2, 5, 10),
            GridPoint { line: -8, col: 5 }
        );
    }

    #[test]
    fn word_and_line_selection() {
        let mut t = Terminal::new(30, 3, TerminalSettings::default());
        t.advance(b"ls -l /etc/hosts (x)");
        let at = |col| GridPoint { line: 0, col };
        assert_eq!(Selection::word_at(&t, at(8)).text(&t), "/etc/hosts");
        assert_eq!(Selection::word_at(&t, at(0)).text(&t), "ls");
        assert_eq!(Selection::word_at(&t, at(18)).text(&t), "x");
        assert!(Selection::word_at(&t, at(2)).is_empty());
        assert_eq!(
            Selection::line_at(&t, at(5)).text(&t),
            "ls -l /etc/hosts (x)"
        );
        assert_eq!(Selection::all(&t).text(&t), "ls -l /etc/hosts (x)\n\n");
    }
}
