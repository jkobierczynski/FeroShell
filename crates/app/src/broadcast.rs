// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Typing into several terminals at once.
//!
//! The focused terminal is drawn and typed into as usual; [`Fanout`]
//! repeats its keyboard input (text, keys, pastes) to the other
//! terminals. Special keys are encoded again for each terminal's own
//! mode, so arrow keys work in a shell next to a full-screen program.
//! Mouse reports stay with the focused terminal.

use std::sync::MutexGuard;

use fero_core::term::Terminal;

use crate::input::{Key, Mods, encode_key};
use crate::view::TermIo;

/// Where typed input goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    /// Only the focused terminal.
    #[default]
    Off,
    /// Every terminal in the active tab.
    Tab,
    /// Every terminal in every tab.
    All,
}

/// The focused terminal plus the others that receive its input.
pub struct Fanout<'a> {
    /// Drawn, resized and typed into.
    pub primary: &'a dyn TermIo,
    /// Also typed into.
    pub others: &'a [Box<dyn TermIo>],
    /// What Shift+Enter sends to the others (each in its own mode).
    pub shift_enter: crate::input::ShiftEnter,
}

impl TermIo for Fanout<'_> {
    fn terminal(&self) -> MutexGuard<'_, Terminal> {
        self.primary.terminal()
    }

    fn send(&self, bytes: Vec<u8>) {
        for o in self.others {
            o.send(bytes.clone());
        }
        self.primary.send(bytes);
    }

    /// Only the focused terminal reads escape sequences; the others get the
    /// key as typed.
    fn typed(&self, typed: crate::escape::Typed, bytes: Vec<u8>) {
        for o in self.others {
            o.send(bytes.clone());
        }
        self.primary.typed(typed, bytes);
    }

    fn resize(&self, cols: u16, rows: u16, pixel_width: u32, pixel_height: u32) {
        self.primary.resize(cols, rows, pixel_width, pixel_height);
    }

    fn send_key(&self, key: Key, mods: Mods, encoded: Vec<u8>) {
        for o in self.others {
            let mode = *o.terminal().term().mode();
            if let Some(b) = encode_key(key, mods, mode, self.shift_enter) {
                o.send_key(key, mods, b);
            }
        }
        self.primary.send_key(key, mods, encoded);
    }

    fn send_mouse(&self, bytes: Vec<u8>) {
        self.primary.send_mouse(bytes);
    }

    fn take_stop(&self) -> Option<(crate::shell::StopHit, u64)> {
        self.primary.take_stop()
    }

    fn stop_at(&self) -> Option<std::sync::Arc<crate::highlight::Highlighter>> {
        self.primary.stop_at()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use fero_core::term::TerminalSettings;

    use super::*;

    struct Probe {
        terminal: Mutex<Terminal>,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl Probe {
        fn new(app_cursor: bool) -> Self {
            let mut t = Terminal::new(20, 5, TerminalSettings::default());
            if app_cursor {
                // DECCKM: application cursor keys, as vim or less set.
                t.advance(b"\x1b[?1h");
            }
            Self {
                terminal: Mutex::new(t),
                sent: Mutex::new(Vec::new()),
            }
        }
        fn sent(&self) -> Vec<Vec<u8>> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl TermIo for Probe {
        fn terminal(&self) -> MutexGuard<'_, Terminal> {
            self.terminal.lock().unwrap()
        }
        fn send(&self, bytes: Vec<u8>) {
            self.sent.lock().unwrap().push(bytes);
        }
        fn resize(&self, _: u16, _: u16, _: u32, _: u32) {}
    }

    // A probe that is shared between the fanout and the test.
    struct Shared(std::sync::Arc<Probe>);
    impl TermIo for Shared {
        fn terminal(&self) -> MutexGuard<'_, Terminal> {
            self.0.terminal()
        }
        fn send(&self, bytes: Vec<u8>) {
            self.0.send(bytes);
        }
        fn resize(&self, _: u16, _: u16, _: u32, _: u32) {}
    }

    #[test]
    fn text_and_keys_reach_all_mouse_only_the_focused() {
        let primary = Probe::new(false);
        let other = std::sync::Arc::new(Probe::new(true));
        let others: Vec<Box<dyn TermIo>> = vec![Box::new(Shared(other.clone()))];
        let f = Fanout {
            primary: &primary,
            others: &others,
            shift_enter: crate::input::ShiftEnter::Enter,
        };
        f.send(b"ls\r".to_vec());
        let up = encode_key(
            Key::Up,
            Mods::default(),
            *primary.terminal().term().mode(),
            crate::input::ShiftEnter::Enter,
        )
        .unwrap();
        f.send_key(Key::Up, Mods::default(), up);
        f.send_mouse(b"\x1b[<0;1;1M".to_vec());
        assert_eq!(
            primary.sent(),
            [
                b"ls\r".to_vec(),
                b"\x1b[A".to_vec(),
                b"\x1b[<0;1;1M".to_vec()
            ]
        );
        // Encoded for its own mode: application cursor keys.
        assert_eq!(other.sent(), [b"ls\r".to_vec(), b"\x1bOA".to_vec()]);
    }
}
