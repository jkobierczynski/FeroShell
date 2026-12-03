// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Keyboard, paste and mouse encoding (xterm conventions).
//!
//! The UI maps its own key and pointer events to [`Key`] / [`MouseButton`]
//! plus [`Mods`]; the bytes sent to the server are produced here.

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

/// What Shift+Enter sends while the program has not turned on the kitty
/// keyboard protocol (with it, Shift+Enter is always `ESC [13;2u`).
/// FeroSSH's `ShiftEnter` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShiftEnter {
    /// The same as Enter, as xterm does.
    #[default]
    Enter,
    /// `ESC CR`, as Alt+Enter: coding agents (Claude Code, Codex and
    /// others) read it as a new line in their input box, and it passes
    /// through tmux.
    EscEnter,
    /// `ESC [13;2u`, the kitty keyboard protocol's Shift+Enter.
    CsiU,
}

/// `CSI code u`, or `CSI code ; m u` with modifiers `m` (the kitty
/// keyboard protocol's form).
fn csi_u(code: u32, m: u8) -> Vec<u8> {
    if m > 1 {
        format!("\x1b[{code};{m}u").into_bytes()
    } else {
        format!("\x1b[{code}u").into_bytes()
    }
}

/// Bytes for a non-text key, or `None` if it should be ignored. Shift+Enter
/// sends what [`ShiftEnter`] says unless the program turned on the kitty
/// keyboard protocol.
#[must_use]
pub fn encode_key(
    key: Key,
    mods: Mods,
    mode: TermMode,
    shift_enter: ShiftEnter,
) -> Option<Vec<u8>> {
    let m = mods.param();
    if mode.contains(TermMode::DISAMBIGUATE_ESC_CODES) {
        // The kitty keyboard protocol, level 1 (what fero-core reports as
        // on): Escape always; Enter, Tab and Backspace with a modifier,
        // and Ctrl or Alt with a character, as CSI u; the other keys as
        // xterm sends them.
        match key {
            Key::Escape => return Some(csi_u(27, m)),
            Key::Enter if m > 1 => return Some(csi_u(13, m)),
            Key::Tab if m > 1 => return Some(csi_u(9, m)),
            Key::Backspace if m > 1 => return Some(csi_u(127, m)),
            Key::Char(c) if mods.ctrl || mods.alt => {
                return Some(csi_u(u32::from(c.to_ascii_lowercase()), m));
            }
            // F3 as CSI 13 ~: CSI 1 ; m R reads as a cursor position report.
            Key::F(3) => {
                return Some(if m == 1 {
                    b"\x1b[13~".to_vec()
                } else {
                    format!("\x1b[13;{m}~").into_bytes()
                });
            }
            _ => {}
        }
    } else if key == Key::Enter
        && mods
            == (Mods {
                shift: true,
                ..Mods::default()
            })
    {
        match shift_enter {
            ShiftEnter::Enter => {}
            ShiftEnter::EscEnter => return Some(b"\x1b\r".to_vec()),
            ShiftEnter::CsiU => return Some(csi_u(13, m)),
        }
    }
    let app_cursor = mode.contains(TermMode::APP_CURSOR);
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

/// A mouse button or wheel direction, for mouse reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    /// Motion with no button held (any-event tracking only).
    None,
}

/// What happened to the button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum MouseAction {
    Press,
    Release,
    /// The pointer moved to another cell.
    Motion,
}

/// `true` if the application asked for any kind of mouse reporting.
#[must_use]
pub fn mouse_reporting(mode: TermMode) -> bool {
    mode.intersects(TermMode::MOUSE_MODE)
}

/// Bytes reporting a mouse event at the 0-based cell `col`/`row`, or `None`
/// if the current mode does not want this event.
#[must_use]
pub fn encode_mouse(
    button: MouseButton,
    action: MouseAction,
    col: usize,
    row: usize,
    mods: Mods,
    mode: TermMode,
) -> Option<Vec<u8>> {
    if !mouse_reporting(mode) {
        return None;
    }
    if action == MouseAction::Motion {
        let wanted = if button == MouseButton::None {
            mode.contains(TermMode::MOUSE_MOTION)
        } else {
            mode.intersects(TermMode::MOUSE_MOTION | TermMode::MOUSE_DRAG)
        };
        if !wanted {
            return None;
        }
    }
    let sgr = mode.contains(TermMode::SGR_MOUSE);
    let base: u8 = match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::None => 3,
        MouseButton::WheelUp => 64,
        MouseButton::WheelDown => 65,
    };
    if matches!(button, MouseButton::WheelUp | MouseButton::WheelDown)
        && action != MouseAction::Press
    {
        return None;
    }
    // Without SGR, a release is reported as button 3 (which one is unknown).
    let mut code = if action == MouseAction::Release && !sgr {
        3
    } else {
        base
    };
    if action == MouseAction::Motion {
        code += 32;
    }
    code += 4 * u8::from(mods.shift) + 8 * u8::from(mods.alt) + 16 * u8::from(mods.ctrl);
    if sgr {
        let end = if action == MouseAction::Release {
            'm'
        } else {
            'M'
        };
        Some(format!("\x1b[<{code};{};{}{end}", col + 1, row + 1).into_bytes())
    } else {
        // X10/normal encoding: one byte per value, offset by 32; positions
        // beyond 223 cannot be reported.
        let c = u8::try_from(col + 1 + 32).ok()?;
        let r = u8::try_from(row + 1 + 32).ok()?;
        Some(vec![0x1b, b'[', b'M', code + 32, c, r])
    }
}

/// The tmux name of a key whose encoding depends on the terminal type
/// (arrows, Home/End, Page Up/Down, Insert/Delete, F-keys, Shift+Tab), with
/// its modifiers; `None` for keys that are the same everywhere (Enter,
/// Backspace, Escape, Ctrl/Alt + character), which are sent as bytes.
#[must_use]
pub fn tmux_key_name(key: Key, mods: Mods) -> Option<String> {
    let base = match key {
        Key::Up => "Up".to_owned(),
        Key::Down => "Down".to_owned(),
        Key::Left => "Left".to_owned(),
        Key::Right => "Right".to_owned(),
        Key::Home => "Home".to_owned(),
        Key::End => "End".to_owned(),
        Key::PageUp => "PPage".to_owned(),
        Key::PageDown => "NPage".to_owned(),
        Key::Insert => "IC".to_owned(),
        Key::Delete => "DC".to_owned(),
        Key::F(n @ 1..=12) => format!("F{n}"),
        Key::Tab if mods.shift && !mods.ctrl && !mods.alt => return Some("BTab".into()),
        _ => return None,
    };
    let mut name = String::new();
    if mods.ctrl {
        name.push_str("C-");
    }
    if mods.alt {
        name.push_str("M-");
    }
    if mods.shift {
        name.push_str("S-");
    }
    name.push_str(&base);
    Some(name)
}

#[cfg(test)]
mod tests {

    #[test]
    fn tmux_names() {
        let none = Mods::default();
        let ctrl_shift = Mods {
            shift: true,
            ctrl: true,
            alt: false,
        };
        assert_eq!(tmux_key_name(Key::Home, none).as_deref(), Some("Home"));
        assert_eq!(
            tmux_key_name(Key::Up, ctrl_shift).as_deref(),
            Some("C-S-Up")
        );
        assert_eq!(tmux_key_name(Key::PageDown, none).as_deref(), Some("NPage"));
        assert_eq!(tmux_key_name(Key::F(5), none).as_deref(), Some("F5"));
        let shift = Mods {
            shift: true,
            ..Mods::default()
        };
        assert_eq!(tmux_key_name(Key::Tab, shift).as_deref(), Some("BTab"));
        assert_eq!(tmux_key_name(Key::Tab, none), None);
        assert_eq!(tmux_key_name(Key::Enter, none), None);
        assert_eq!(tmux_key_name(Key::Char('a'), ctrl_shift), None);
    }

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
            encode_key(Key::Up, NONE, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            b"\x1b[A"
        );
        assert_eq!(
            encode_key(Key::Up, NONE, TermMode::APP_CURSOR, ShiftEnter::Enter).unwrap(),
            b"\x1bOA"
        );
        assert_eq!(
            encode_key(Key::Left, CTRL, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            b"\x1b[1;5D"
        );
    }

    #[test]
    fn ctrl_letters() {
        assert_eq!(
            encode_key(Key::Char('c'), CTRL, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            [3]
        );
        assert_eq!(
            encode_key(Key::Char('B'), CTRL, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            [2]
        );
        assert_eq!(
            encode_key(Key::Char('['), CTRL, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            [0x1b]
        );
    }

    #[test]
    fn function_keys() {
        assert_eq!(
            encode_key(Key::F(1), NONE, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            b"\x1bOP"
        );
        assert_eq!(
            encode_key(Key::F(10), NONE, TermMode::empty(), ShiftEnter::Enter).unwrap(),
            b"\x1b[21~"
        );
    }

    #[test]
    fn bracketed_paste_strips_escape() {
        let p = encode_paste("a\x1b[201~b\nc", TermMode::BRACKETED_PASTE);
        assert_eq!(p, b"\x1b[200~a[201~b\rc\x1b[201~");
        assert_eq!(encode_paste("x\r\ny", TermMode::empty()), b"x\ry");
    }

    #[test]
    fn mouse_reporting_modes() {
        let none = TermMode::empty();
        let m = Mods::default();
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Press, 0, 0, m, none),
            None
        );
        let click = TermMode::MOUSE_REPORT_CLICK;
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Press, 4, 2, m, click).unwrap(),
            b"\x1b[M\x20\x25\x23"
        );
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Release, 4, 2, m, click).unwrap(),
            b"\x1b[M\x23\x25\x23"
        );
        // Motion only with drag/motion tracking.
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Motion, 1, 1, m, click),
            None
        );
        let sgr = TermMode::MOUSE_DRAG | TermMode::SGR_MOUSE;
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Motion, 9, 4, m, sgr).unwrap(),
            b"\x1b[<32;10;5M"
        );
        assert_eq!(
            encode_mouse(MouseButton::None, MouseAction::Motion, 9, 4, m, sgr),
            None
        );
        assert_eq!(
            encode_mouse(MouseButton::Right, MouseAction::Release, 0, 0, m, sgr).unwrap(),
            b"\x1b[<2;1;1m"
        );
        let ctrl = Mods {
            ctrl: true,
            ..Mods::default()
        };
        assert_eq!(
            encode_mouse(MouseButton::WheelUp, MouseAction::Press, 0, 0, ctrl, sgr).unwrap(),
            b"\x1b[<80;1;1M"
        );
        // Out of range for the old encoding.
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Press, 300, 0, m, click),
            None
        );
    }

    #[test]
    fn shift_enter_choices() {
        let shift = Mods {
            shift: true,
            ..Mods::default()
        };
        let m = TermMode::empty();
        assert_eq!(
            encode_key(Key::Enter, shift, m, ShiftEnter::Enter).unwrap(),
            b"\r"
        );
        assert_eq!(
            encode_key(Key::Enter, shift, m, ShiftEnter::EscEnter).unwrap(),
            b"\x1b\r"
        );
        assert_eq!(
            encode_key(Key::Enter, shift, m, ShiftEnter::CsiU).unwrap(),
            b"\x1b[13;2u"
        );
        // Plain Enter is never changed.
        let plain = Mods::default();
        assert_eq!(
            encode_key(Key::Enter, plain, m, ShiftEnter::EscEnter).unwrap(),
            b"\r"
        );
    }

    #[test]
    fn kitty_level_one_keys() {
        let k = TermMode::DISAMBIGUATE_ESC_CODES;
        let none = Mods::default();
        let shift = Mods {
            shift: true,
            ..Mods::default()
        };
        let ctrl = Mods {
            ctrl: true,
            ..Mods::default()
        };
        let e = |key, mods| encode_key(key, mods, k, ShiftEnter::Enter).unwrap();
        assert_eq!(e(Key::Escape, none), b"\x1b[27u");
        assert_eq!(e(Key::Enter, none), b"\r");
        assert_eq!(e(Key::Enter, shift), b"\x1b[13;2u");
        assert_eq!(e(Key::Tab, shift), b"\x1b[9;2u");
        assert_eq!(e(Key::Char('i'), ctrl), b"\x1b[105;5u");
        assert_eq!(e(Key::Up, none), b"\x1b[A");
        assert_eq!(e(Key::F(3), none), b"\x1b[13~");
        // The setting does not apply while the protocol is on.
        assert_eq!(
            encode_key(Key::Enter, shift, k, ShiftEnter::EscEnter).unwrap(),
            b"\x1b[13;2u"
        );
    }
}
