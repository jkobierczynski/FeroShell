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
    /// In a CSI (after `ESC [`), up to its final byte.
    Csi,
}

/// The longest line of output looked at for stop rules (bytes).
const MAX_LINE: usize = 4096;

/// A line of output a stop rule matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopHit {
    /// Its number, counting the lines of output ([`Scanner::lines`]).
    pub line: u64,
    /// The rule's name.
    pub rule: String,
}

/// The longest OSC body kept to look at (an OSC 133 is a few bytes, an
/// OSC 7 a path). A longer one is not acted on.
const MAX_BODY: usize = 4096;

/// Finds OSC 133 marks in one terminal's output, across reads.
#[derive(Debug, Default)]
pub struct Scanner {
    state: State,
    body: Vec<u8>,
    /// The prompt being shown or last shown.
    current: Option<u64>,
    /// A prompt mark is open (between `A` and `B`/`C`).
    open: bool,
    /// The OSC body was longer than [`MAX_BODY`].
    overflow: bool,
    /// The shell's working directory, from its last OSC 7.
    cwd: Option<Cwd>,
    /// The host named in the first OSC 7: the one connected to. Reports
    /// from another host (an `ssh` typed into the shell) are not taken.
    host: Option<String>,
    /// The folder last read from a `user@host:dir$` prompt, for shells
    /// that do not report it (OSC 7 wins when there is one).
    prompt: Option<Cwd>,
    /// The host in the first such prompt (as `host` for OSC 7).
    prompt_host: Option<String>,
    /// Notifications (OSC 9, OSC 777) not yet taken.
    notes: Vec<Note>,
    /// The text of the line being output, escapes left out.
    line: Vec<u8>,
    /// A carriage return came: the next text starts the line again.
    cr: bool,
    /// Lines of output so far.
    lines: u64,
    /// The first line a stop rule matched, not yet taken.
    stop: Option<StopHit>,
    /// Edit › Stop following at a match for this terminal, if set.
    pub own_stop: Option<std::sync::Arc<crate::highlight::Highlighter>>,
}

/// The folder in a `user@host:dir$ ` prompt (bash's default on Debian and
/// Ubuntu) at the start of `line` (after an optional `(venv) ` and the
/// like), with whatever is typed after it. `~` is the home folder: the
/// path is then relative to it (`.` for the home folder itself).
#[must_use]
pub fn prompt_cwd(line: &str) -> Option<Cwd> {
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    // The prompt starts the line, or follows one `(…) ` prefix.
    let start = match line.strip_prefix('(') {
        Some(rest) => line.len() - rest.len() + rest.find(") ")? + 2,
        None => 0,
    };
    let rest = &line[start..];
    let at = rest.find('@')?;
    let user = &rest[..at];
    if user.is_empty() || !user.chars().all(word) {
        return None;
    }
    let rest = &rest[at + 1..];
    let colon = rest.find(':')?;
    let host = &rest[..colon];
    if host.is_empty() || !host.chars().all(word) {
        return None;
    }
    let rest = &rest[colon + 1..];
    if !(rest.starts_with('~') || rest.starts_with('/')) {
        return None;
    }
    let end = ["$ ", "# "]
        .iter()
        .filter_map(|m| rest.find(m))
        .min()
        .or_else(|| {
            let t = rest.trim_end();
            (t.ends_with('$') || t.ends_with('#')).then(|| t.len() - 1)
        })?;
    let dir = &rest[..end];
    if dir.chars().any(char::is_control) || dir.split('/').any(|p| p == "..") {
        return None;
    }
    let path = match dir.strip_prefix('~') {
        Some("" | "/") => ".".to_owned(),
        Some(sub) if sub.starts_with('/') => sub[1..].trim_end_matches('/').to_owned(),
        // `~user`: another user's home, not known here.
        Some(_) => return None,
        None if dir.len() > 1 => dir.trim_end_matches('/').to_owned(),
        None => dir.to_owned(),
    };
    Some(Cwd {
        host: host.to_owned(),
        path,
    })
}

/// A notification a program asked for (OSC 9 or OSC 777).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// Its title (OSC 777 only).
    pub title: Option<String>,
    pub body: String,
}

/// Notifications kept until taken; more are dropped.
const MAX_NOTES: usize = 8;

/// A notification in an OSC body: `9;text` (iTerm2, not ConEmu's
/// `9;<n>;…` commands) or `777;notify;title;body` (urxvt).
#[must_use]
pub fn parse_note(body: &str) -> Option<Note> {
    let clean = |t: &str| feroshell_platform::notification_text(t, 300);
    if let Some(text) = body.strip_prefix("9;") {
        let first = text.split(';').next().unwrap_or_default();
        if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let body = clean(text);
        return (!body.is_empty()).then_some(Note { title: None, body });
    }
    let rest = body.strip_prefix("777;notify;")?;
    let (title, text) = rest.split_once(';').unwrap_or((rest, ""));
    let (title, body) = (clean(title), clean(text));
    if title.is_empty() && body.is_empty() {
        return None;
    }
    Some(Note {
        title: (!title.is_empty()).then_some(title),
        body,
    })
}

/// A working directory a shell reported (OSC 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cwd {
    /// The host name in the report (empty if none): the shell may be on
    /// another machine than the one connected to (ssh from the shell).
    pub host: String,
    /// The absolute path.
    pub path: String,
}

/// The working directory in an OSC 7 body (after `7;`):
/// `file://host/path` (or kitty's `kitty-shell-cwd://`), percent-encoded.
#[must_use]
pub fn parse_cwd(url: &str) -> Option<Cwd> {
    let rest = url
        .strip_prefix("file://")
        .or_else(|| url.strip_prefix("kitty-shell-cwd://"))?;
    let slash = rest.find('/')?;
    let (host, path) = rest.split_at(slash);
    let path = crate::links::percent_decode(path)?;
    if path.chars().any(char::is_control) || path.split('/').any(|p| p == "..") {
        return None;
    }
    let path = if path.len() > 1 {
        path.trim_end_matches('/').to_owned()
    } else {
        path
    };
    Some(Cwd {
        host: host.to_owned(),
        path,
    })
}

/// A shell command that starts the login shell in `dir`, for a new
/// terminal on the same host; the shell's home if `dir` is gone. `None` for
/// a path that cannot be quoted for every shell (a backslash or quote).
#[must_use]
pub fn start_in(dir: &str) -> Option<String> {
    if dir.is_empty() || dir.contains(['\\', '\'']) || dir.chars().any(char::is_control) {
        return None;
    }
    // Relative to the home folder, where the command starts (`./`: never
    // an option).
    if dir == "." {
        return Some("exec \"$SHELL\" -l".to_owned());
    }
    let dir = if dir.starts_with('/') {
        dir.to_owned()
    } else {
        format!("./{dir}")
    };
    // Plain words, single quotes and `"$SHELL"` read the same in sh, bash,
    // zsh and fish.
    Some(format!("cd '{dir}' 2>/dev/null; exec \"$SHELL\" -l"))
}

impl Scanner {
    /// Lines of output so far.
    #[must_use]
    pub fn lines(&self) -> u64 {
        self.lines
    }

    /// The first line a stop rule matched since the last call.
    pub fn take_stop(&mut self) -> Option<StopHit> {
        self.stop.take()
    }

    /// The notifications asked for since the last call.
    pub fn take_notes(&mut self) -> Vec<Note> {
        std::mem::take(&mut self.notes)
    }

    /// The shell's working directory: as it reported it (OSC 7), or else
    /// as last read from its prompt ([`Scanner::see_line`]).
    #[must_use]
    pub fn cwd(&self) -> Option<&Cwd> {
        self.cwd.as_ref().or(self.prompt.as_ref())
    }

    /// Look at the line the cursor is on for a `user@host:dir$` prompt,
    /// when the shell does not report its folder.
    pub fn see_line(&mut self, line: &str) {
        if self.cwd.is_some() {
            return;
        }
        if let Some(c) = prompt_cwd(line) {
            let host = self.prompt_host.get_or_insert_with(|| c.host.clone());
            if *host == c.host {
                self.prompt = Some(c);
            }
        }
    }

    /// Split `bytes` into what to feed the terminal.
    pub fn scan(&mut self, bytes: &[u8]) -> Vec<Piece> {
        let mut pieces = Vec::new();
        let mut from = 0;
        let rules = crate::highlight::current();
        let stops = rules.has_stop() || self.own_stop.is_some();
        for (i, &b) in bytes.iter().enumerate() {
            let ended = match (self.state, b) {
                (State::Ground, 0x1b) => {
                    self.state = State::Esc;
                    false
                }
                (State::Ground, b'\n') => {
                    if stops && self.stop.is_none() {
                        let text = String::from_utf8_lossy(&self.line);
                        let own = self.own_stop.as_ref().and_then(|o| o.stop_match(&text));
                        if let Some(rule) = own.or_else(|| rules.stop_match(&text)) {
                            self.stop = Some(StopHit {
                                line: self.lines,
                                rule: rule.to_owned(),
                            });
                        }
                    }
                    self.lines += 1;
                    self.line.clear();
                    self.cr = false;
                    false
                }
                (State::Ground, b'\r') => {
                    self.cr = true;
                    false
                }
                (State::Ground, b) if b >= 0x20 && b != 0x7f => {
                    if self.cr {
                        self.line.clear();
                        self.cr = false;
                    }
                    if self.line.len() < MAX_LINE {
                        self.line.push(b);
                    }
                    false
                }
                (State::Ground, _) => false,
                (State::Esc, b'[') => {
                    self.state = State::Csi;
                    false
                }
                (State::Csi, 0x1b) => {
                    self.state = State::Esc;
                    false
                }
                (State::Csi, 0x40..=0x7e | 0x18 | 0x1a) => {
                    self.state = State::Ground;
                    false
                }
                (State::Csi, _) => false,
                (State::Esc, b']') => {
                    self.state = State::Osc;
                    self.body.clear();
                    self.overflow = false;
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
                    } else {
                        self.overflow = true;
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
                    self.overflow = false;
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
        if self.overflow {
            return None;
        }
        if self.body.starts_with(b"9;") || self.body.starts_with(b"777;") {
            if let Some(n) = std::str::from_utf8(&self.body).ok().and_then(parse_note)
                && self.notes.len() < MAX_NOTES
            {
                self.notes.push(n);
            }
            return None;
        }
        if let Some(url) = self.body.strip_prefix(b"7;") {
            if let Some(cwd) = std::str::from_utf8(url).ok().and_then(parse_cwd) {
                let host = self.host.get_or_insert_with(|| cwd.host.clone());
                if cwd.host.is_empty() || host.is_empty() || *host == cwd.host {
                    self.cwd = Some(cwd);
                }
            }
            return None;
        }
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
    fn reads_the_working_directory() {
        let mut s = Scanner::default();
        s.scan(b"\x1b]7;file://web1/home/me/my%20dir/\x07");
        assert_eq!(
            s.cwd(),
            Some(&Cwd {
                host: "web1".into(),
                path: "/home/me/my dir".into()
            })
        );
        // Split across reads, ST, no host.
        s.scan(b"\x1b]7;file:///tm");
        s.scan(b"p\x1b\\");
        assert_eq!(s.cwd().map(|c| c.path.as_str()), Some("/tmp"));
        // Not taken: another scheme, a relative path, `..`, control bytes.
        for bad in [
            &b"\x1b]7;http://x/etc\x07"[..],
            b"\x1b]7;file://x\x07",
            b"\x1b]7;file://x/a/../b\x07",
            b"\x1b]7;file://x/a%0ab\x07",
        ] {
            s.scan(bad);
            assert_eq!(s.cwd().map(|c| c.path.as_str()), Some("/tmp"));
        }
        assert_eq!(parse_cwd("file:///").map(|c| c.path), Some("/".into()));
        // Another host (ssh typed into the shell) is not followed.
        let mut s = Scanner::default();
        s.scan(b"\x1b]7;file://web1/srv\x07\x1b]7;file://db2/var\x07");
        assert_eq!(s.cwd().map(|c| c.path.as_str()), Some("/srv"));
    }

    #[test]
    fn reads_the_folder_from_the_prompt() {
        let p = |l: &str| prompt_cwd(l).map(|c| c.path);
        assert_eq!(p("user@Debian:~$ "), Some(".".into()));
        assert_eq!(
            p("user@Debian:~/Documents$ ls -l"),
            Some("Documents".into())
        );
        assert_eq!(p("root@web-1:/var/log# tail x"), Some("/var/log".into()));
        assert_eq!(p("(venv) me@h:/srv/my app$"), Some("/srv/my app".into()));
        assert_eq!(p("me@h:/$ "), Some("/".into()));
        for bad in [
            "$ ls",
            "hello user@host:~$",
            "me@h:~other$ ",
            "me@h:relative$ ",
            "me@h:/a/../b$ ",
            "me@:~$ ",
            "mail me@h: soon",
        ] {
            assert_eq!(p(bad), None, "{bad}");
        }
        // OSC 7 wins; another host's prompt (ssh typed into the shell) is
        // not taken.
        let mut s = Scanner::default();
        s.see_line("me@web1:~/a$ ");
        s.see_line("me@db2:/var$ ");
        assert_eq!(s.cwd().map(|c| c.path.as_str()), Some("a"));
        s.see_line("me@web1:/tmp$ make");
        assert_eq!(s.cwd().map(|c| c.path.as_str()), Some("/tmp"));
        s.scan(b"\x1b]7;file://web1/srv\x07");
        s.see_line("me@web1:/etc$ ");
        assert_eq!(s.cwd().map(|c| c.path.as_str()), Some("/srv"));
    }

    #[test]
    fn reads_notifications() {
        let mut s = Scanner::default();
        s.scan(b"\x1b]9;Build done\x07\x1b]777;notify;make;all ");
        s.scan(b"targets built\x1b\\\x1b]9;4;1;50\x07\x1b]9;\x07");
        assert_eq!(
            s.take_notes(),
            [
                Note {
                    title: None,
                    body: "Build done".into()
                },
                Note {
                    title: Some("make".into()),
                    body: "all targets built".into()
                }
            ]
        );
        assert!(s.take_notes().is_empty());
        // A flood is cut off.
        for _ in 0..20 {
            s.scan(b"\x1b]9;x\x07");
        }
        assert_eq!(s.take_notes().len(), MAX_NOTES);
        assert_eq!(
            parse_note("777;notify;t\u{1b}x;b").map(|n| n.title),
            Some(Some("t x".into()))
        );
    }

    #[test]
    fn finds_stop_lines_in_coloured_output() {
        crate::highlight::set(crate::highlight::Highlighter::new(
            &[crate::highlight::HighlightRule {
                name: "Boom".into(),
                pattern: "boom".into(),
                stop: true,
                ..crate::highlight::HighlightRule::default()
            }],
            true,
        ));
        let mut s = Scanner::default();
        // Escapes are not text; CRLF ends a line; a CR alone starts it again.
        s.scan(b"one\r\ntwo \x1b[1;31mbo");
        assert_eq!(s.take_stop(), None, "not before the line ends");
        s.scan(b"om\x1b[0m!\r\nthree\rboom over\rplain\nboom\n");
        assert_eq!(
            s.take_stop(),
            Some(StopHit {
                line: 1,
                rule: "Boom".into()
            })
        );
        assert_eq!(s.lines(), 4);
        // The third line was overwritten by "plain"; line 3 matched while
        // line 1 was not taken yet, so the next hit is line 5.
        s.scan(b"x\nboom\n");
        assert_eq!(s.take_stop().map(|h| h.line), Some(5));
        crate::highlight::set(crate::highlight::Highlighter::default());
    }

    #[test]
    fn start_command_quotes_safely() {
        assert_eq!(
            start_in("/srv/my app").as_deref(),
            Some("cd '/srv/my app' 2>/dev/null; exec \"$SHELL\" -l")
        );
        assert_eq!(start_in("/a'b"), None);
        assert_eq!(start_in("/a\\b"), None);
        assert_eq!(
            start_in("Documents").as_deref(),
            Some("cd './Documents' 2>/dev/null; exec \"$SHELL\" -l")
        );
        assert_eq!(start_in(".").as_deref(), Some("exec \"$SHELL\" -l"));
        assert_eq!(start_in(""), None);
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
