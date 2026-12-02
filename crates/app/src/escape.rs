// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! OpenSSH's escape sequences in an SSH terminal (ported from FeroSSH):
//! the escape character (`~` unless Settings say otherwise) typed first on
//! a line, then a command character. `~.` ends the connection, `~C` opens
//! a small command line for adding and cancelling forwards, `~#` lists
//! them, `~?` lists the sequences and `~~` types one `~`.
//!
//! Only keys the user types are read here, never a paste or a broadcast,
//! and the sequence is taken before the key goes to the host. Whether a key
//! comes "first on a line" follows everything that went to the host, typed
//! or not ([`Escapes::sent`]), as in ssh, which reads all of its input.
//!
//! The session carries out what [`Escapes::key`] returns; nothing here
//! touches a terminal or a connection, so it is tested on any host.

use fero_core::forward::{Forward, ForwardKind};

/// The longest `~C` command line.
const MAX_COMMAND: usize = 256;

/// A key typed in the pane, as far as escapes care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Typed {
    /// A character (control characters included: Ctrl+C is `\x03`).
    Char(char),
    /// Enter.
    Enter,
    /// Backspace.
    Backspace,
    /// The Escape key.
    Escape,
    /// Any other key: an arrow, a function key, a Ctrl key with no
    /// character.
    Other,
}

/// What an escape sequence asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escape {
    /// `~.`: end the connection.
    Disconnect,
    /// `~?`: list the escape sequences.
    Help,
    /// `~#`: list the forwards and their open connections.
    Forwards,
    /// `~C`: the command line opened.
    CommandLine,
    /// `~R`, `~B`, `~V`, `~v`, `~&` and `~^Z`: OpenSSH's, which FeroShell
    /// does not do (a new key exchange, a BREAK, the log level, sending
    /// ssh to the background); the character is kept to say so.
    Unsupported(char),
}

impl Typed {
    /// A non-text key and its encoding.
    #[must_use]
    pub fn of_key(key: crate::input::Key, encoded: &[u8]) -> Self {
        use crate::input::Key;
        match (key, encoded) {
            (Key::Enter, _) => Typed::Enter,
            (Key::Backspace, _) => Typed::Backspace,
            (Key::Escape, _) => Typed::Escape,
            // Ctrl+letter: its control character.
            (Key::Char(_), [b]) => Typed::Char(char::from(*b)),
            _ => Typed::Other,
        }
    }
}

/// What to do with a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Not part of an escape: the key goes to the host as usual.
    Pass,
    /// Taken: nothing goes to the host, nothing shows.
    Taken,
    /// The escape character was not followed by a command: it goes to
    /// the host, then the key as usual.
    EscapeThenPass,
    /// `~~`: the escape character goes to the host on its own; the key
    /// is taken.
    SendEscape,
    /// The key is taken; carry out this escape.
    Run(Escape),
    /// The command line shows this (an echoed character, a rub-out).
    Echo(String),
    /// The command line ended: run this text. Empty when it was left
    /// with Escape or Enter on an empty line.
    Command(String),
}

/// One pane's escape state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escapes {
    /// The last thing sent to the host ended a line (or nothing was sent
    /// yet).
    line_start: bool,
    /// The escape character was typed first on a line and is held back.
    pending: bool,
    /// The `~C` command line being typed.
    command: Option<String>,
}

impl Default for Escapes {
    fn default() -> Self {
        Self {
            line_start: true,
            pending: false,
            command: None,
        }
    }
}

impl Escapes {
    /// Drops a held escape character and an open `~C` line, keeping
    /// whether the next key is first on a line.
    pub fn cancel(&mut self) {
        self.pending = false;
        self.command = None;
    }

    /// The `~C` command line is open: typing goes to it.
    pub fn in_command(&self) -> bool {
        self.command.is_some()
    }

    /// The escape character is held back, waiting for the next key.
    #[cfg(test)]
    pub fn pending(&self) -> bool {
        self.pending
    }

    /// Bytes went to the host: the next key is first on a line when they
    /// ended one.
    pub fn sent(&mut self, bytes: &[u8]) {
        if let Some(&last) = bytes.last() {
            self.line_start = matches!(last, b'\r' | b'\n');
        }
    }

    /// Lets go of a held escape character because something other than a
    /// typed key goes to the host (a paste, a script): `true` when the
    /// caller is to send the escape character first, as ssh would.
    pub fn take_pending(&mut self) -> bool {
        std::mem::take(&mut self.pending)
    }

    /// A key typed in the pane, with `escape` the escape character
    /// (`None`: escapes are off).
    pub fn key(&mut self, escape: Option<u8>, typed: Typed) -> Outcome {
        if let Some(line) = &mut self.command {
            return match typed {
                Typed::Char(c) if !c.is_control() => {
                    // One character past the limit is kept, so the line
                    // is refused as too long rather than run cut short.
                    if line.len() > MAX_COMMAND {
                        return Outcome::Taken;
                    }
                    line.push(c);
                    Outcome::Echo(c.to_string())
                }
                Typed::Backspace | Typed::Char('\x08' | '\x7f') => {
                    if line.pop().is_some() {
                        Outcome::Echo("\x08 \x08".into())
                    } else {
                        Outcome::Taken
                    }
                }
                Typed::Enter | Typed::Char('\r' | '\n') => {
                    let line = std::mem::take(line);
                    self.command = None;
                    Outcome::Command(line)
                }
                // Escape and Ctrl+C leave it, as ssh's Ctrl+C does.
                Typed::Escape | Typed::Char('\x03') => {
                    self.command = None;
                    Outcome::Command(String::new())
                }
                _ => Outcome::Taken,
            };
        }
        let Some(escape) = escape else {
            self.pending = false;
            return Outcome::Pass;
        };
        if std::mem::take(&mut self.pending) {
            let Typed::Char(c) = typed else {
                return Outcome::EscapeThenPass;
            };
            if c == char::from(escape) {
                self.line_start = false;
                return Outcome::SendEscape;
            }
            return Outcome::Run(match c {
                '.' => Escape::Disconnect,
                '?' => Escape::Help,
                '#' => Escape::Forwards,
                'C' => {
                    self.command = Some(String::new());
                    Escape::CommandLine
                }
                'R' | 'B' | 'V' | 'v' | '&' | '\x1a' => Escape::Unsupported(c),
                _ => return Outcome::EscapeThenPass,
            });
        }
        if self.line_start && typed == Typed::Char(char::from(escape)) {
            self.pending = true;
            return Outcome::Taken;
        }
        Outcome::Pass
    }
}

/// The escape character as it is written: `~`, or `^]` for a control one.
#[must_use]
pub fn shown(escape: u8) -> String {
    if escape < 0x20 {
        format!("^{}", char::from(escape + 0x40))
    } else {
        char::from(escape).to_string()
    }
}

/// The escape character from a setting, as OpenSSH's `EscapeChar` reads
/// it: one character, `^` and a letter (or `@[\\]^_`) for a control one,
/// or `none` to turn escapes off. `Err` for anything else.
///
/// # Errors
/// When `text` is none of those.
pub fn parse_escape_char(text: &str) -> Result<Option<u8>, String> {
    let t = text.trim();
    if t.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let b = t.as_bytes();
    match b {
        [c] if c.is_ascii_graphic() => Ok(Some(*c)),
        [b'^', c] if (b'@'..=b'_').contains(&c.to_ascii_uppercase()) => {
            Ok(Some(c.to_ascii_uppercase() - 0x40))
        }
        _ => Err(format!(
            "the escape character must be one character, ^ and a letter, or none (not {t})"
        )),
    }
}

/// `~?`'s list, for the escape character written `e` (`~`, `^]`).
#[must_use]
pub fn help(e: &str) -> String {
    let rows = [
        (".", "end the connection"),
        ("B", "send a break (serial consoles and Telnet)"),
        (
            "C",
            "open a command line (-L, -R, -D to add a forward, -KL, -KR, -KD to cancel one)",
        ),
        ("#", "list the forwards and their open connections"),
        ("?", "this list"),
        ("~", "type the escape character itself (type it twice)"),
    ];
    let mut out = String::from("\r\nSupported escape sequences:\r\n");
    for (key, what) in rows {
        let key = if key == "~" {
            format!("{e}{e}")
        } else {
            format!("{e}{key}")
        };
        out.push_str(&format!(" {key:<4} - {what}\r\n"));
    }
    out.push_str(
        "(Escapes are only recognised right after a new line. Settings › Terminal › \
         Escape character changes the character; none turns them off.)\r\n",
    );
    out
}

/// A forward to cancel: `-KL`, `-KR` or `-KD` with `[bind_address:]port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cancel {
    /// Which kind.
    pub kind: ForwardKind,
    /// The listen address, when given.
    pub bind: Option<String>,
    /// The listen port.
    pub port: u16,
}

impl Cancel {
    /// Whether it names `f`.
    #[must_use]
    pub fn matches(&self, f: &Forward) -> bool {
        let (addr, port) = f.listen();
        f.kind() == self.kind
            && port == self.port
            && self.bind.as_deref().is_none_or(|b| {
                b.trim_matches(['[', ']'])
                    .eq_ignore_ascii_case(addr.trim_matches(['[', ']']))
            })
    }
}

/// What a `~C` command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandLine {
    /// Nothing typed.
    Nothing,
    /// `?` or `help`.
    Help,
    /// `-L`, `-R` or `-D`: add this forward.
    Add(Forward),
    /// `-KL`, `-KR` or `-KD`: cancel the forward it names.
    Cancel(Cancel),
    /// Something else; the text says what is wrong.
    Bad(String),
}

fn kind_of(letter: char) -> Option<ForwardKind> {
    match letter {
        'L' => Some(ForwardKind::Local),
        'R' => Some(ForwardKind::Remote),
        'D' => Some(ForwardKind::Dynamic),
        _ => None,
    }
}

/// Reads a `~C` command line.
#[must_use]
pub fn parse_command(line: &str) -> CommandLine {
    if line.len() > MAX_COMMAND {
        return CommandLine::Bad(format!(
            "The command is longer than {MAX_COMMAND} characters."
        ));
    }
    let line = line.trim();
    if line.is_empty() {
        return CommandLine::Nothing;
    }
    if line == "?" || line.eq_ignore_ascii_case("help") || line == "-h" {
        return CommandLine::Help;
    }
    let bad = || {
        CommandLine::Bad("Commands start with -L, -R, -D, -KL, -KR or -KD (? lists them).".into())
    };
    let Some(rest) = line.strip_prefix('-') else {
        return bad();
    };
    let mut chars = rest.chars();
    let (cancel, letter) = match chars.next() {
        Some('K') => (true, chars.next()),
        c => (false, c),
    };
    let Some(kind) = letter.and_then(kind_of) else {
        return bad();
    };
    let spec = chars.as_str().trim();
    if cancel {
        let (bind, port) = match spec.rsplit_once(':') {
            Some((b, p)) => (Some(b.to_owned()), p),
            None => (None, spec),
        };
        return match port.parse::<u16>() {
            Ok(port) if port != 0 || kind == ForwardKind::Remote => {
                CommandLine::Cancel(Cancel { kind, bind, port })
            }
            _ => CommandLine::Bad(format!("Not a port to cancel: {spec}")),
        };
    }
    match Forward::parse(kind, spec) {
        Ok(f) => CommandLine::Add(f),
        Err(e) => CommandLine::Bad(format!(
            "Not a forward: {spec} ({e}; ? lists the commands)."
        )),
    }
}

/// The `~C` command line's own help.
pub const COMMAND_HELP: &str = "\r\nCommands:\r\n\
    \x20     -L[bind_address:]port:host:hostport    add a local forward\r\n\
    \x20     -R[bind_address:]port:host:hostport    add a remote forward\r\n\
    \x20     -D[bind_address:]port                  add a dynamic (SOCKS) forward\r\n\
    \x20     -KL[bind_address:]port                 cancel a local forward\r\n\
    \x20     -KR[bind_address:]port                 cancel a remote forward\r\n\
    \x20     -KD[bind_address:]port                 cancel a dynamic forward\r\n";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    const TILDE: Option<u8> = Some(b'~');

    fn typed(e: &mut Escapes, text: &str) -> Vec<Outcome> {
        text.chars()
            .map(|c| match c {
                '\r' => e.key(TILDE, Typed::Enter),
                c => e.key(TILDE, Typed::Char(c)),
            })
            .collect()
    }

    #[test]
    fn tilde_dot_first_on_a_line_disconnects() {
        let mut e = Escapes::default();
        assert_eq!(
            typed(&mut e, "~."),
            [Outcome::Taken, Outcome::Run(Escape::Disconnect)]
        );
    }

    #[test]
    fn cancel_keeps_the_line_position() {
        let mut e = Escapes::default();
        e.sent(b"echo ");
        e.cancel();
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Pass);
        e.sent(b"\r");
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Taken);
        e.cancel();
        assert!(!e.pending());
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Taken);
    }

    #[test]
    fn only_after_a_new_line() {
        let mut e = Escapes::default();
        assert_eq!(e.key(TILDE, Typed::Char('l')), Outcome::Pass);
        e.sent(b"l");
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Pass);
        e.sent(b"~");
        assert_eq!(e.key(TILDE, Typed::Char('.')), Outcome::Pass);
        e.sent(b".\r");
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Taken);
        assert!(e.pending());
        assert_eq!(e.key(TILDE, Typed::Char('?')), Outcome::Run(Escape::Help));
        // Still first on the line: another escape follows without Enter.
        assert_eq!(
            typed(&mut e, "~#"),
            [Outcome::Taken, Outcome::Run(Escape::Forwards)]
        );
        // A pasted line counts too, as ssh reads all its input.
        e.sent(b"echo hi\n");
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Taken);
    }

    #[test]
    fn double_escape_types_one() {
        let mut e = Escapes::default();
        assert_eq!(typed(&mut e, "~~"), [Outcome::Taken, Outcome::SendEscape]);
        // The line no longer starts here.
        assert_eq!(e.key(TILDE, Typed::Char('~')), Outcome::Pass);
    }

    #[test]
    fn unknown_command_sends_both() {
        let mut e = Escapes::default();
        assert_eq!(
            typed(&mut e, "~x"),
            [Outcome::Taken, Outcome::EscapeThenPass]
        );
        e.sent(b"~x");
        assert!(!e.pending());
        let mut e = Escapes::default();
        e.key(TILDE, Typed::Char('~'));
        assert_eq!(e.key(TILDE, Typed::Other), Outcome::EscapeThenPass);
        let mut e = Escapes::default();
        e.key(TILDE, Typed::Char('~'));
        assert_eq!(e.key(TILDE, Typed::Enter), Outcome::EscapeThenPass);
    }

    #[test]
    fn paste_lets_go_of_a_held_escape() {
        let mut e = Escapes::default();
        e.key(TILDE, Typed::Char('~'));
        assert!(e.take_pending());
        assert!(!e.take_pending());
    }

    #[test]
    fn other_escape_characters_and_none() {
        let mut e = Escapes::default();
        assert_eq!(e.key(Some(0x1d), Typed::Char('~')), Outcome::Pass);
        let mut e = Escapes::default();
        assert_eq!(e.key(Some(0x1d), Typed::Char('\x1d')), Outcome::Taken);
        assert_eq!(
            e.key(Some(0x1d), Typed::Char('.')),
            Outcome::Run(Escape::Disconnect)
        );
        let mut e = Escapes::default();
        assert_eq!(e.key(None, Typed::Char('~')), Outcome::Pass);
        assert_eq!(e.key(None, Typed::Char('.')), Outcome::Pass);
    }

    #[test]
    fn command_line_edits_and_runs() {
        let mut e = Escapes::default();
        assert_eq!(
            typed(&mut e, "~C"),
            [Outcome::Taken, Outcome::Run(Escape::CommandLine)]
        );
        assert!(e.in_command());
        assert_eq!(e.key(TILDE, Typed::Char('-')), Outcome::Echo("-".into()));
        typed(&mut e, "L8080:db:5433");
        assert_eq!(
            e.key(TILDE, Typed::Backspace),
            Outcome::Echo("\x08 \x08".into())
        );
        typed(&mut e, "2");
        assert_eq!(
            e.key(TILDE, Typed::Enter),
            Outcome::Command("-L8080:db:5432".into())
        );
        assert!(!e.in_command());
        // Escape leaves it with nothing to run.
        typed(&mut e, "~C-KL");
        assert_eq!(e.key(TILDE, Typed::Escape), Outcome::Command(String::new()));
        // An empty line rubs out nothing.
        typed(&mut e, "~C");
        assert_eq!(e.key(TILDE, Typed::Backspace), Outcome::Taken);
        assert_eq!(e.key(TILDE, Typed::Other), Outcome::Taken);
        let long = "x".repeat(MAX_COMMAND + 10);
        let echoed = typed(&mut e, &long)
            .into_iter()
            .filter(|o| matches!(o, Outcome::Echo(_)))
            .count();
        assert_eq!(echoed, MAX_COMMAND + 1);
        let Outcome::Command(line) = e.key(TILDE, Typed::Enter) else {
            unreachable!("Enter runs the line");
        };
        assert!(matches!(parse_command(&line), CommandLine::Bad(_)));
        // A command that fits exactly still runs.
        let fits = format!("-L 8080:db:5432{}", " ".repeat(MAX_COMMAND - 15));
        assert_eq!(fits.len(), MAX_COMMAND);
        assert!(matches!(parse_command(&fits), CommandLine::Add(_)));
    }

    #[test]
    fn parses_command_lines() {
        assert_eq!(parse_command("  "), CommandLine::Nothing);
        assert_eq!(parse_command("?"), CommandLine::Help);
        assert!(matches!(
            parse_command("-L 8080:db:5432"),
            CommandLine::Add(f) if f.listen().1 == 8080 && f.kind() == ForwardKind::Local
        ));
        assert!(matches!(
            parse_command("-D1080"),
            CommandLine::Add(f) if f.kind() == ForwardKind::Dynamic
        ));
        let CommandLine::Cancel(c) = parse_command("-KR 9000") else {
            unreachable!("a cancel");
        };
        assert_eq!((c.kind, c.port, c.bind), (ForwardKind::Remote, 9000, None));
        let f = Forward::parse(ForwardKind::Local, "127.0.0.1:8080:db:5432").unwrap();
        let named = |t| match parse_command(t) {
            CommandLine::Cancel(c) => c.matches(&f),
            _ => false,
        };
        assert!(named("-KL8080"));
        assert!(named("-KL 127.0.0.1:8080"));
        assert!(!named("-KL 0.0.0.0:8080"));
        assert!(!named("-KR8080"));
        assert!(!named("-KL8081"));
        assert!(matches!(parse_command("-KX 1"), CommandLine::Bad(_)));
        assert!(matches!(parse_command("-KL x"), CommandLine::Bad(_)));
        assert!(matches!(
            parse_command("L 8080:db:5432"),
            CommandLine::Bad(_)
        ));
        assert!(matches!(parse_command("-L nonsense"), CommandLine::Bad(_)));
    }

    #[test]
    fn escape_characters_are_read_as_openssh_does() {
        assert_eq!(parse_escape_char("~"), Ok(Some(b'~')));
        assert_eq!(parse_escape_char("^]"), Ok(Some(0x1d)));
        assert_eq!(parse_escape_char("^a"), Ok(Some(1)));
        assert_eq!(parse_escape_char(" none "), Ok(None));
        assert!(parse_escape_char("").is_err());
        assert!(parse_escape_char("ab").is_err());
        assert!(parse_escape_char("^1").is_err());
        assert_eq!(shown(0x1d), "^]");
        assert_eq!(shown(b'~'), "~");
    }

    #[test]
    fn unsupported_ones_say_so() {
        let mut e = Escapes::default();
        assert_eq!(
            typed(&mut e, "~R"),
            [Outcome::Taken, Outcome::Run(Escape::Unsupported('R'))]
        );
    }

    #[test]
    fn help_names_the_escape_character() {
        let h = help("%");
        assert!(h.contains(" %.   - end the connection"));
        assert!(h.contains(" %%   - type"));
    }
}
