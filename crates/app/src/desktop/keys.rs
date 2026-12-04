// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! egui's keys as the PC keys the viewer takes: a Windows virtual-key
//! code, a set-1 scan code and the extended flag.
//!
//! egui names a key by where it sits on a US keyboard (its physical key),
//! which is what a scan code is: an RDP server types it with its own
//! layout. VNC goes by character for keys that type one, so for those the
//! code matters less. Modifiers are not keys in egui; [`MODIFIERS`] gives
//! the left-hand ones, which the window presses and lets go as egui's
//! modifier state changes.

use eframe::egui::Key;

/// A key for the viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcKey {
    pub vk: u16,
    pub scan: u16,
    pub extended: bool,
}

const fn k(vk: u16, scan: u16) -> PcKey {
    PcKey {
        vk,
        scan,
        extended: false,
    }
}

const fn ext(vk: u16, scan: u16) -> PcKey {
    PcKey {
        vk,
        scan,
        extended: true,
    }
}

/// Shift, Ctrl, Alt and the Windows key (Cmd on a Mac), left-hand.
pub const SHIFT: PcKey = k(0xa0, 0x2a);
pub const CTRL: PcKey = k(0xa2, 0x1d);
pub const ALT: PcKey = k(0xa4, 0x38);
pub const WIN: PcKey = ext(0x5b, 0x5b);
pub const MODIFIERS: [PcKey; 4] = [SHIFT, CTRL, ALT, WIN];

/// The PC key at egui key `key`'s place; `None` for keys a PC keyboard
/// does not have.
#[must_use]
pub fn pc_key(key: Key) -> Option<PcKey> {
    const QWERTY: &str = "QWERTYUIOP";
    const ASDF: &str = "ASDFGHJKL";
    const ZXCV: &str = "ZXCVBNM";
    let name = key.name();
    if name.len() == 1 {
        let c = name.chars().next()?;
        if c.is_ascii_uppercase() {
            let vk = u16::from(c as u8);
            for (row, first) in [(QWERTY, 0x10), (ASDF, 0x1e), (ZXCV, 0x2c)] {
                if let Some(i) = row.find(c) {
                    return Some(k(vk, first + u16::try_from(i).ok()?));
                }
            }
        }
    }
    Some(match key {
        Key::Escape => k(0x1b, 0x01),
        Key::Num1 => k(0x31, 0x02),
        Key::Num2 => k(0x32, 0x03),
        Key::Num3 => k(0x33, 0x04),
        Key::Num4 => k(0x34, 0x05),
        Key::Num5 => k(0x35, 0x06),
        Key::Num6 => k(0x36, 0x07),
        Key::Num7 => k(0x37, 0x08),
        Key::Num8 => k(0x38, 0x09),
        Key::Num9 => k(0x39, 0x0a),
        Key::Num0 => k(0x30, 0x0b),
        Key::Minus => k(0xbd, 0x0c),
        Key::Equals => k(0xbb, 0x0d),
        Key::Backspace => k(0x08, 0x0e),
        Key::Tab => k(0x09, 0x0f),
        Key::OpenBracket => k(0xdb, 0x1a),
        Key::CloseBracket => k(0xdd, 0x1b),
        Key::Enter => k(0x0d, 0x1c),
        Key::Semicolon => k(0xba, 0x27),
        Key::Quote => k(0xde, 0x28),
        Key::Backtick => k(0xc0, 0x29),
        Key::Backslash => k(0xdc, 0x2b),
        Key::Comma => k(0xbc, 0x33),
        Key::Period => k(0xbe, 0x34),
        Key::Slash => k(0xbf, 0x35),
        Key::Space => k(0x20, 0x39),
        Key::F1 => k(0x70, 0x3b),
        Key::F2 => k(0x71, 0x3c),
        Key::F3 => k(0x72, 0x3d),
        Key::F4 => k(0x73, 0x3e),
        Key::F5 => k(0x74, 0x3f),
        Key::F6 => k(0x75, 0x40),
        Key::F7 => k(0x76, 0x41),
        Key::F8 => k(0x77, 0x42),
        Key::F9 => k(0x78, 0x43),
        Key::F10 => k(0x79, 0x44),
        Key::F11 => k(0x7a, 0x57),
        Key::F12 => k(0x7b, 0x58),
        Key::Home => ext(0x24, 0x47),
        Key::ArrowUp => ext(0x26, 0x48),
        Key::PageUp => ext(0x21, 0x49),
        Key::ArrowLeft => ext(0x25, 0x4b),
        Key::ArrowRight => ext(0x27, 0x4d),
        Key::End => ext(0x23, 0x4f),
        Key::ArrowDown => ext(0x28, 0x50),
        Key::PageDown => ext(0x22, 0x51),
        Key::Insert => ext(0x2d, 0x52),
        Key::Delete => ext(0x2e, 0x53),
        _ => return None,
    })
}

/// The control character Ctrl with letter key `key` types (Ctrl+C is
/// 0x03), for VNC, which sends it as the letter with Ctrl held.
#[must_use]
pub fn ctrl_char(key: Key) -> Option<char> {
    let name = key.name();
    let c = name.chars().next().filter(|_| name.len() == 1)?;
    c.is_ascii_uppercase()
        .then(|| char::from(c as u8 - b'A' + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_digits_and_arrows() {
        assert_eq!(pc_key(Key::A), Some(k(0x41, 0x1e)));
        assert_eq!(pc_key(Key::Q), Some(k(0x51, 0x10)));
        assert_eq!(pc_key(Key::M), Some(k(0x4d, 0x32)));
        assert_eq!(pc_key(Key::Num0), Some(k(0x30, 0x0b)));
        assert_eq!(pc_key(Key::ArrowLeft), Some(ext(0x25, 0x4b)));
        assert_eq!(pc_key(Key::Colon), None);
        assert_eq!(ctrl_char(Key::C), Some('\u{3}'));
        assert_eq!(ctrl_char(Key::Enter), None);
    }

    #[test]
    fn every_letter_has_its_own_scan_code() {
        let mut seen = std::collections::HashSet::new();
        for c in 'A'..='Z' {
            let key = Key::from_name(&c.to_string()).unwrap();
            assert!(seen.insert(pc_key(key).unwrap().scan), "{c}");
        }
    }
}
