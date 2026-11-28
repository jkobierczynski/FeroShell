// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Keyboard and paste encoding (xterm conventions).
//!
//! Each toolkit maps its own key events to [`Key`] + [`Mods`]; the bytes sent
//! to the server are produced here, so both prototypes behave identically.

use fero_core::term::alacritty_terminal::term::TermMode;

/// Modifier state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Mods {
    /// Shift.
    pub shift: bool,
    /// Ctrl.
    pub ctrl: bool,
    /// Alt / Option.
    pub alt: bool,
}

impl Mods {
    /// xterm modifier parameter (1 = none).
    fn param(self) -> u8 {
        1 + u8::from(self.shift) + 2 * u8::from(self.alt) + 4 * u8::from(self.ctrl)
    }
}

/// Keys that are not plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Key {
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    /// F1 to F12.
    F(u8),
    /// A character pressed together with Ctrl and/or Alt (plain typing goes
    /// through [`encode_text`] instead).
    Char(char),
}

/// Bytes for a non-text key, or `None` if it should be ignored.
#[must_use]
pub fn encode_key(key: Key, mods: Mods, mode: TermMode) -> Option<Vec<u8>> {
    let app_cursor = mode.contains(TermMode::APP_CURSOR);
    let m = mods.param();
    let csi = |final_byte: char| -> Vec<u8> {
        if m == 1 {
            if app_cursor {
                format!("\x1bO{final_byte}").into_bytes()
            } else {
                format!("\x1b[{final_byte}").into_bytes()
            }
        } else {
            format!("\x1b[1;{m}{final_byte}").into_bytes()
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if m == 1 {
            format!("\x1b[{n}~").into_bytes()
        } else {
            format!("\x1b[{n};{m}~").into_bytes()
        }
    };
    let alt_prefix = |mut v: Vec<u8>| {
        if mods.alt {
            v.insert(0, 0x1b);
        }
        v
    };
    Some(match key {
        Key::Enter => alt_prefix(vec![b'\r']),
        Key::Backspace => alt_prefix(vec![if mods.ctrl { 0x08 } else { 0x7f }]),
        Key::Tab if mods.shift => b"\x1b[Z".to_vec(),
        Key::Tab => alt_prefix(vec![b'\t']),
        Key::Escape => alt_prefix(vec![0x1b]),
        Key::Up => csi('A'),
        Key::Down => csi('B'),
        Key::Right => csi('C'),
        Key::Left => csi('D'),
        Key::Home => csi('H'),
        Key::End => csi('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F(n @ 1..=4) => {
            let c = char::from(b'P' + (n - 1));
            if m == 1 {
                format!("\x1bO{c}").into_bytes()
            } else {
                format!("\x1b[1;{m}{c}").into_bytes()
            }
        }
        Key::F(n @ 5..=12) => tilde([15, 17, 18, 19, 20, 21, 23, 24][usize::from(n - 5)]),
        Key::F(_) => return None,
        Key::Char(c) => {
            let mut out = if mods.ctrl {
                vec![ctrl_byte(c)?]
            } else {
                let mut buf = [0; 4];
                c.encode_utf8(&mut buf).as_bytes().to_vec()
            };
            if mods.alt {
                out.insert(0, 0x1b);
            }
            out
        }
    })
}

/// Control byte for Ctrl+`c`.
fn ctrl_byte(c: char) -> Option<u8> {
    let c = c.to_ascii_lowercase();
    Some(match c {
        'a'..='z' => c as u8 - b'a' + 1,
        '@' | ' ' | '2' => 0,
        '[' | '3' => 0x1b,
        '\\' | '4' => 0x1c,
        ']' | '5' => 0x1d,
        '^' | '6' => 0x1e,
        '_' | '-' | '7' => 0x1f,
        '?' | '8' => 0x7f,
        _ => return None,
    })
}

/// Bytes for typed text (no Ctrl). Alt sends an ESC prefix.
#[must_use]
pub fn encode_text(text: &str, alt: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 1);
    if alt {
        out.push(0x1b);
    }
    out.extend_from_slice(text.as_bytes());
    out
}

/// Bytes for pasted text. Line endings become `\r`; with bracketed paste on,
/// the text is wrapped and any embedded ESC is removed so the paste cannot
/// end the bracket early.
#[must_use]
pub fn encode_paste(text: &str, mode: TermMode) -> Vec<u8> {
    let text = text.replace("\r\n", "\r").replace('\n', "\r");
    if mode.contains(TermMode::BRACKETED_PASTE) {
        let clean: String = text.chars().filter(|&c| c != '\x1b').collect();
        let mut out = b"\x1b[200~".to_vec();
        out.extend_from_slice(clean.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        out
    } else {
        text.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Mods = Mods {
        shift: false,
        ctrl: false,
        alt: false,
    };
    const CTRL: Mods = Mods {
        shift: false,
        ctrl: true,
        alt: false,
    };

    #[test]
    fn arrows_follow_cursor_key_mode() {
        assert_eq!(
            encode_key(Key::Up, NONE, TermMode::empty()).unwrap(),
            b"\x1b[A"
        );
        assert_eq!(
            encode_key(Key::Up, NONE, TermMode::APP_CURSOR).unwrap(),
            b"\x1bOA"
        );
        assert_eq!(
            encode_key(Key::Left, CTRL, TermMode::empty()).unwrap(),
            b"\x1b[1;5D"
        );
    }

    #[test]
    fn ctrl_letters() {
        assert_eq!(
            encode_key(Key::Char('c'), CTRL, TermMode::empty()).unwrap(),
            [3]
        );
        assert_eq!(
            encode_key(Key::Char('B'), CTRL, TermMode::empty()).unwrap(),
            [2]
        );
        assert_eq!(
            encode_key(Key::Char('['), CTRL, TermMode::empty()).unwrap(),
            [0x1b]
        );
    }

    #[test]
    fn function_keys() {
        assert_eq!(
            encode_key(Key::F(1), NONE, TermMode::empty()).unwrap(),
            b"\x1bOP"
        );
        assert_eq!(
            encode_key(Key::F(10), NONE, TermMode::empty()).unwrap(),
            b"\x1b[21~"
        );
    }

    #[test]
    fn bracketed_paste_strips_escape() {
        let p = encode_paste("a\x1b[201~b\nc", TermMode::BRACKETED_PASTE);
        assert_eq!(p, b"\x1b[200~a[201~b\rc\x1b[201~");
        assert_eq!(encode_paste("x\r\ny", TermMode::empty()), b"x\ry");
    }
}
