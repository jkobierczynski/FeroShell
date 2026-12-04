// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Edit › Record keystrokes as script: what the user types into one
//! terminal becomes the lines of a new script (see
//! [`feroshell_script::record`]).
//!
//! The view hands its keyboard input over through [`Typing`], a
//! [`TermIo`] around the terminal; the host's output arrives once a frame.
//! A line is checked against its echo when Enter is fed, so Enter (and
//! what follows it) waits [`ECHO_WAIT`] for the echo first: a command
//! typed or pasted in one go is not taken for a password.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

use feroshell_script::record::{Recorder, Recording};

use crate::input::{Key, Mods};
use crate::view::TermIo;

/// How long Enter waits for the line's echo before it is fed.
pub const ECHO_WAIT: Duration = Duration::from_millis(300);

/// What happened, in order, while some input is held.
#[derive(Debug)]
enum Ev {
    /// Typed, to be fed at this time.
    In(Instant, Vec<u8>),
    /// Printed.
    Out(Vec<u8>),
}

/// A recording of one terminal's typing.
#[derive(Debug)]
pub struct KeyRecording {
    /// The terminal it records.
    pub tab: u64,
    rec: Recorder,
    /// From the first held Enter on: what was typed and printed, in order.
    held: VecDeque<Ev>,
}

fn is_enter(b: u8) -> bool {
    matches!(b, b'\r' | b'\n')
}

impl KeyRecording {
    #[must_use]
    pub fn new(tab: u64) -> Self {
        Self {
            tab,
            rec: Recorder::default(),
            held: VecDeque::new(),
        }
    }

    fn typed_now(&mut self, bytes: &[u8], due: Instant) {
        if bytes.is_empty() {
            return;
        }
        if self.held.is_empty() {
            self.rec.input(bytes);
        } else {
            let due = match self.held.iter().rev().find_map(|e| match e {
                Ev::In(t, _) => Some(*t),
                Ev::Out(_) => None,
            }) {
                Some(t) => t.max(due),
                None => due,
            };
            self.held.push_back(Ev::In(due, bytes.to_vec()));
        }
    }

    /// What the user typed at `now` (one key, or a paste). Text before an
    /// Enter goes on at once; the Enter and what follows wait for the
    /// line's echo.
    pub fn input(&mut self, bytes: &[u8], now: Instant) {
        // A paste is its text (its markers would be cut apart below).
        let bytes = match bytes.strip_prefix(b"\x1b[200~") {
            Some(inner) => inner.strip_suffix(b"\x1b[201~").unwrap_or(inner),
            None => bytes,
        };
        match bytes.iter().position(|&b| is_enter(b)) {
            None => self.typed_now(bytes, now),
            Some(at) => {
                let (before, rest) = bytes.split_at(at);
                self.typed_now(before, now);
                self.held.push_back(Ev::In(now + ECHO_WAIT, rest.to_vec()));
            }
        }
    }

    /// What the host printed.
    pub fn output(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.held.is_empty() {
            self.rec.output(bytes);
        } else {
            self.held.push_back(Ev::Out(bytes.to_vec()));
        }
    }

    /// Feeds what waited long enough by `now`: before an Enter, the
    /// output that came after it (its echo) up to the next typing.
    pub fn tick(&mut self, now: Instant) {
        loop {
            match self.held.front() {
                Some(Ev::Out(_)) => {
                    if let Some(Ev::Out(b)) = self.held.pop_front() {
                        self.rec.output(&b);
                    }
                }
                Some(Ev::In(t, _)) if *t <= now => {
                    let Some(Ev::In(_, typed)) = self.held.pop_front() else {
                        break;
                    };
                    while matches!(self.held.front(), Some(Ev::Out(_))) {
                        if let Some(Ev::Out(b)) = self.held.pop_front() {
                            self.rec.output(&b);
                        }
                    }
                    self.rec.input(&typed);
                }
                _ => break,
            }
        }
    }

    /// When held input is next due, if any is.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.held.iter().find_map(|e| match e {
            Ev::In(t, _) => Some(*t),
            Ev::Out(_) => None,
        })
    }

    /// The recording, with everything typed fed.
    #[must_use]
    pub fn finish(mut self) -> Recording {
        // Far enough ahead that all of it is due.
        let later = Instant::now() + ECHO_WAIT * 100;
        self.tick(later);
        self.rec.finish()
    }
}

/// A terminal whose keyboard input (keys, text, pastes; not mouse
/// reports) is also kept in `typed` for a recording.
pub struct Typing<'a> {
    pub inner: &'a dyn TermIo,
    pub typed: &'a RefCell<Vec<Vec<u8>>>,
}

impl Typing<'_> {
    fn keep(&self, bytes: &[u8]) {
        self.typed.borrow_mut().push(bytes.to_vec());
    }
}

impl TermIo for Typing<'_> {
    fn terminal(&self) -> MutexGuard<'_, fero_core::term::Terminal> {
        self.inner.terminal()
    }

    fn send(&self, bytes: Vec<u8>) {
        self.keep(&bytes);
        self.inner.send(bytes);
    }

    fn typed(&self, typed: crate::escape::Typed, bytes: Vec<u8>) {
        self.keep(&bytes);
        self.inner.typed(typed, bytes);
    }

    fn resize(&self, cols: u16, rows: u16, pixel_width: u32, pixel_height: u32) {
        self.inner.resize(cols, rows, pixel_width, pixel_height);
    }

    fn send_key(&self, key: Key, mods: Mods, encoded: Vec<u8>) {
        self.keep(&encoded);
        self.inner.send_key(key, mods, encoded);
    }

    fn send_mouse(&self, bytes: Vec<u8>) {
        self.inner.send_mouse(bytes);
    }

    fn take_stop(&self) -> Option<(crate::shell::StopHit, u64)> {
        self.inner.take_stop()
    }

    fn stop_at(&self) -> Option<std::sync::Arc<crate::highlight::Highlighter>> {
        self.inner.stop_at()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_line_typed_in_one_go_waits_for_its_echo() {
        let t0 = Instant::now();
        let mut r = KeyRecording::new(1);
        r.output(b"$ ");
        // Pasted with Enter in one frame; the echo comes a frame later.
        r.input(b"uname -a\r", t0);
        r.tick(t0);
        r.output(b"uname -a\r\nLinux\r\n$ ");
        r.tick(t0 + ECHO_WAIT);
        let rec = r.finish();
        assert_eq!(rec.lines, vec!["uname -a".to_owned()]);
        assert_eq!(rec.hidden, 0);
    }

    #[test]
    fn a_pasted_line_waits_for_its_echo() {
        let t0 = Instant::now();
        let mut r = KeyRecording::new(1);
        r.input(b"\x1b[200~show clock\r\x1b[201~", t0);
        r.output(b"show clock\r\n12:00\r\nsw1#");
        r.tick(t0 + ECHO_WAIT);
        assert_eq!(r.finish().lines, vec!["show clock".to_owned()]);
    }

    #[test]
    fn an_unechoed_line_still_becomes_a_password_step() {
        let t0 = Instant::now();
        let mut r = KeyRecording::new(1);
        r.output(b"Password: ");
        for c in "hunter2".bytes() {
            r.input(&[c], t0);
        }
        r.input(b"\r", t0);
        r.tick(t0 + ECHO_WAIT);
        r.output(b"\r\n$ ");
        let rec = r.finish();
        assert_eq!(rec.lines, vec!["@password".to_owned()]);
        assert_eq!(rec.hidden, 1);
    }

    #[test]
    fn keys_after_a_held_enter_keep_their_order() {
        let t0 = Instant::now();
        let mut r = KeyRecording::new(1);
        r.input(b"ls\r", t0);
        r.output(b"ls\r\nfile\r\n$ ");
        r.input(b"pw", t0);
        r.input(b"d\r", t0);
        assert!(r.deadline().is_some());
        r.output(b"pwd\r\n/\r\n$ ");
        r.tick(t0 + ECHO_WAIT);
        assert!(r.deadline().is_none());
        let rec = r.finish();
        assert_eq!(rec.lines, vec!["ls".to_owned(), "pwd".to_owned()]);
    }
}
