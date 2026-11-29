// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Shell integration (OSC 133): where each prompt starts, and how each
//! command ended.
//!
//! A shell that marks its prompt (`OSC 133 ; A`), the end of the prompt
//! (`B`), the start of a command's output (`C`) and its end with an exit
//! code (`D ; code`) lets FeroShell jump between commands, select one
//! command's output and mark failed commands.
//!
//! The marks have to stay with their lines as the screen scrolls and
//! scrollback is dropped, so they are kept in the grid itself: at `A` the
//! [`Scanner`] has the terminal open an OSC 8 hyperlink with a private
//! address (`feroshell-prompt:<key>:<id>`), closed again at `B` or `C`. The
//! prompt's cells carry it, and move and disappear with them. `<key>` is
//! random per process and never leaves it, so output from a server cannot
//! forge a mark; such links are never shown or opened as links.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};

use fero_core::term::Terminal;
use fero_core::term::alacritty_terminal::grid::Dimensions;
use fero_core::term::alacritty_terminal::index::{Column, Line};

use crate::selection::{GridPoint, Selection};

/// The address prefix of a prompt mark.
pub const SCHEME: &str = "feroshell-prompt:";

/// This process's secret part of the mark addresses.
static KEY: LazyLock<String> = LazyLock::new(|| {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    format!("{:016x}", h.finish())
});

/// Prompt numbers, unique in the process (all terminals).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// How many exit codes are kept (the oldest are forgotten).
const KEEP_EXITS: usize = 20_000;

/// Exit codes of finished commands, by the number of their prompt.
/// Exit codes by prompt number, and the numbers oldest first.
type Exits = (HashMap<u64, i32>, VecDeque<u64>);

static EXITS: LazyLock<Mutex<Exits>> =
    LazyLock::new(|| Mutex::new((HashMap::new(), VecDeque::new())));

fn record_exit(id: u64, code: i32) {
    let mut e = EXITS.lock().unwrap_or_else(PoisonError::into_inner);
    if e.0.insert(id, code).is_none() {
        e.1.push_back(id);
        if e.1.len() > KEEP_EXITS
            && let Some(old) = e.1.pop_front()
        {
            e.0.remove(&old);
        }
    }
}

/// How the command typed at prompt `id` ended, when the shell said so.
#[must_use]
pub fn exit_code(id: u64) -> Option<i32> {
    EXITS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .0
        .get(&id)
        .copied()
}

/// The prompt number in a mark's address, if it is one of ours.
#[must_use]
pub fn mark_id(uri: &str) -> Option<u64> {
    let rest = uri.strip_prefix(SCHEME)?;
    let (key, id) = rest.split_once(':')?;
    (key == KEY.as_str()).then_some(())?;
    id.parse().ok()
}

/// Whether a hyperlink address is a prompt mark (ours or a forgery):
/// never shown or opened as a link.
#[must_use]
pub fn is_mark(uri: &str) -> bool {
    uri.starts_with(SCHEME)
}

/// What to feed the terminal: the server's bytes, with marks put in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// `bytes[range]` as received.
    Bytes(std::ops::Range<usize>),
    /// Bytes of FeroShell's own, at this point of the stream.
    Insert(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum State {
    #[default]
    Ground,
    Esc,
    /// In an OSC (after `ESC ]`).
    Osc,
    /// `ESC` inside an OSC (`ESC \` ends it).
    OscEsc,
}

/// The longest OSC body kept to look at (an OSC 133 is a few bytes).
const MAX_BODY: usize = 32;

/// Finds OSC 133 marks in one terminal's output, across reads.
#[derive(Debug, Default)]
pub struct Scanner {
    state: State,
    body: Vec<u8>,
    /// The prompt being shown or last shown.
    current: Option<u64>,
    /// A prompt mark is open (between `A` and `B`/`C`).
    open: bool,
}

impl Scanner {
    /// Split `bytes` into what to feed the terminal.
    pub fn scan(&mut self, bytes: &[u8]) -> Vec<Piece> {
        let mut pieces = Vec::new();
        let mut from = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let ended = match (self.state, b) {
                (State::Ground, 0x1b) => {
                    self.state = State::Esc;
                    false
                }
                (State::Ground, _) => false,
                (State::Esc, b']') => {
                    self.state = State::Osc;
                    self.body.clear();
                    false
                }
                (State::Esc, 0x1b) => false,
                (State::Esc, _) => {
                    self.state = State::Ground;
                    false
                }
                (State::Osc, 0x07) => {
                    self.state = State::Ground;
                    true
                }
                (State::Osc, 0x1b) => {
                    self.state = State::OscEsc;
                    false
                }
                // CAN and SUB cancel the sequence.
                (State::Osc, 0x18 | 0x1a) => {
                    self.state = State::Ground;
                    false
                }
                (State::Osc, b) => {
                    if self.body.len() < MAX_BODY {
                        self.body.push(b);
                    }
                    false
                }
                (State::OscEsc, b'\\') => {
                    self.state = State::Ground;
                    true
                }
                (State::OscEsc, b']') => {
                    // ESC ] again: a new OSC.
                    self.state = State::Osc;
                    self.body.clear();
                    false
                }
                (State::OscEsc, _) => {
                    self.state = State::Ground;
                    false
                }
            };
            if !ended {
                continue;
            }
            if let Some(insert) = self.mark() {
                pieces.push(Piece::Bytes(from..i + 1));
                pieces.push(Piece::Insert(insert));
                from = i + 1;
            }
        }
        if from < bytes.len() {
            pieces.push(Piece::Bytes(from..bytes.len()));
        }
        pieces
    }

    /// Act on the OSC just ended; what to put in after it.
    fn mark(&mut self) -> Option<Vec<u8>> {
        let body = self.body.strip_prefix(b"133;")?;
        let (kind, params) = match body.split_first() {
            Some((k, rest)) => (*k, rest.strip_prefix(b";").unwrap_or_default()),
            None => return None,
        };
        let close = b"\x1b]8;;\x1b\\".to_vec();
        match kind {
            b'A' => {
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                self.current = Some(id);
                self.open = true;
                Some(format!("\x1b]8;;{SCHEME}{}:{id}\x1b\\", KEY.as_str()).into_bytes())
            }
            b'B' | b'C' if self.open => {
                self.open = false;
                Some(close)
            }
            b'D' => {
                // `D;code` (no code: unknown). Only for a command started
                // at a prompt we marked.
                let code = std::str::from_utf8(params)
                    .ok()
                    .and_then(|p| p.split(';').next())
                    .and_then(|c| c.trim().parse::<i32>().ok());
                if let (Some(id), Some(code)) = (self.current, code) {
                    record_exit(id, code);
                }
                if self.open {
                    self.open = false;
                    return Some(close);
                }
                None
            }
            _ => None,
        }
    }
}

/// Feed `bytes` to `terminal`, putting in the scanner's marks.
pub fn feed(terminal: &mut Terminal, scanner: &mut Scanner, bytes: &[u8]) {
    for piece in scanner.scan(bytes) {
        match piece {
            Piece::Bytes(r) => terminal.advance(&bytes[r]),
            Piece::Insert(b) => terminal.advance(&b),
        }
    }
}

/// One prompt in the terminal: its number and the lines it covers (a
/// prompt can take more than one line; the command is typed on the last).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prompt {
    pub id: u64,
    pub first: i32,
    pub last: i32,
}

/// The id of the prompt mark on `line`, if any.
fn line_mark(terminal: &Terminal, line: i32) -> Option<u64> {
    let grid = terminal.term().grid();
    let row = &grid[Line(line)];
    (0..grid.columns()).find_map(|c| row[Column(c)].hyperlink().and_then(|h| mark_id(h.uri())))
}

/// All prompts in scrollback and on screen, top to bottom.
#[must_use]
pub fn prompts(terminal: &Terminal) -> Vec<Prompt> {
    let grid = terminal.term().grid();
    let top = -i32::try_from(grid.history_size()).unwrap_or(0);
    let bottom = i32::try_from(grid.screen_lines()).unwrap_or(1) - 1;
    let mut out: Vec<Prompt> = Vec::new();
    for line in top..=bottom {
        if let Some(id) = line_mark(terminal, line) {
            match out.last_mut() {
                Some(p) if p.id == id => p.last = line,
                _ => out.push(Prompt {
                    id,
                    first: line,
                    last: line,
                }),
            }
        }
    }
    out
}

/// The prompt to jump to from the view's top line `from`: the nearest one
/// above (`up`) or below it. `None` below the last one: back to the live
/// screen.
#[must_use]
pub fn jump(prompts: &[Prompt], from: i32, up: bool) -> Option<Prompt> {
    if up {
        prompts.iter().rev().find(|p| p.first < from).copied()
    } else {
        prompts.iter().find(|p| p.first > from).copied()
    }
}

/// The output of the command typed at prompt `index` of `prompts`: from
/// the line after the command to the line before the next prompt (or the
/// cursor's line for the last one). `None` when it printed nothing.
#[must_use]
pub fn output(terminal: &Terminal, prompts: &[Prompt], index: usize) -> Option<Selection> {
    let p = prompts.get(index)?;
    let start = p.last + 1;
    let end = match prompts.get(index + 1) {
        Some(next) => next.first - 1,
        None => i32::try_from(terminal.cursor().0).unwrap_or(0) - 1,
    };
    // Trailing empty lines are not part of it.
    let blank = |line: i32| {
        let grid = terminal.term().grid();
        let row = &grid[Line(line)];
        (0..grid.columns()).all(|c| {
            let ch = row[Column(c)].c;
            ch == ' ' || ch == '\0'
        })
    };
    let mut end = end;
    while end >= start && blank(end) {
        end -= 1;
    }
    if end < start {
        return None;
    }
    let cols = terminal.term().grid().columns();
    Some(Selection {
        anchor: GridPoint {
            line: start,
            col: 0,
        },
        head: GridPoint {
            line: end,
            col: cols.saturating_sub(1),
        },
    })
}

/// The last command that has finished: the one before the newest prompt.
#[must_use]
pub fn last_finished(prompts: &[Prompt]) -> Option<usize> {
    prompts.len().checked_sub(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fero_core::term::TerminalSettings;

    /// A shell session with OSC 133 marks: two commands, the second fails.
    fn session(t: &mut Terminal, s: &mut Scanner) {
        let a = |t: &mut Terminal, s: &mut Scanner, b: &[u8]| feed(t, s, b);
        a(t, s, b"\x1b]133;A\x07$ \x1b]133;B\x07");
        a(
            t,
            s,
            b"echo hi\r\n\x1b]133;C\x07hi\r\nthere\r\n\x1b]133;D;0\x07",
        );
        // Split across reads, ended by ST.
        a(t, s, b"\x1b]13");
        a(
            t,
            s,
            b"3;A\x1b\\$ \x1b]133;B\x1b\\false\r\n\x1b]133;C\x07\x1b]133;D;1\x07",
        );
        a(t, s, b"\x1b]133;A\x07$ \x1b]133;B\x07");
    }

    #[test]
    fn marks_prompts_and_exit_codes() {
        let mut t = Terminal::new(40, 10, TerminalSettings::default());
        let mut s = Scanner::default();
        session(&mut t, &mut s);
        let p = prompts(&t);
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].first, p[1].first, p[2].first), (0, 3, 4));
        assert_eq!(exit_code(p[0].id), Some(0));
        assert_eq!(exit_code(p[1].id), Some(1));
        assert_eq!(exit_code(p[2].id), None);
        // The typed command is not part of the mark.
        let grid = t.term().grid();
        assert!(grid[Line(0)][Column(0)].hyperlink().is_some());
        assert!(grid[Line(0)][Column(2)].hyperlink().is_none());
    }

    #[test]
    fn selects_one_commands_output() {
        let mut t = Terminal::new(40, 10, TerminalSettings::default());
        let mut s = Scanner::default();
        session(&mut t, &mut s);
        let p = prompts(&t);
        let sel = output(&t, &p, 0).unwrap();
        assert_eq!(sel.text(&t), "hi\nthere");
        assert!(output(&t, &p, 1).is_none(), "false printed nothing");
        assert_eq!(last_finished(&p), Some(1));
        assert_eq!(jump(&p, 4, true).map(|p| p.first), Some(3));
        assert_eq!(jump(&p, 0, false).map(|p| p.first), Some(3));
        assert_eq!(jump(&p, 4, false), None);
    }

    #[test]
    fn a_server_cannot_forge_a_mark() {
        let mut t = Terminal::new(40, 4, TerminalSettings::default());
        let mut s = Scanner::default();
        feed(
            &mut t,
            &mut s,
            b"\x1b]8;;feroshell-prompt:0000000000000000:1\x1b\\fake\x1b]8;;\x1b\\",
        );
        assert!(prompts(&t).is_empty());
        assert!(is_mark("feroshell-prompt:x:1"));
        assert_eq!(mark_id("feroshell-prompt:0000000000000000:1"), None);
    }

    #[test]
    fn other_sequences_pass_untouched() {
        let mut s = Scanner::default();
        let input = b"a\x1b[31mb\x1b]0;title\x07c\x1b]133;X\x07d";
        assert_eq!(s.scan(input), [Piece::Bytes(0..input.len())]);
        // B without an open mark adds nothing.
        assert_eq!(s.scan(b"\x1b]133;B\x07"), [Piece::Bytes(0..8)]);
    }
}
