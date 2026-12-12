// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A local shell on a pseudo-terminal (phase 27c): `openpty` and the
//! user's login shell on Linux and macOS, a pseudo console (ConPTY) and
//! `%COMSPEC%` on Windows.
//!
//! Nothing comes from the network, so this runs in the window's process,
//! not in a sandboxed worker. Output arrives through a callback on a
//! reader thread, as the serial port's does; input goes through a writer
//! thread so a slow child never blocks the window.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as imp;
#[cfg(windows)]
use windows as imp;

/// What the shell sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Terminal output.
    Data(Vec<u8>),
    /// The program ended: how, in words ("exit code 0", "killed by
    /// signal 9").
    Exited(String),
}

/// What to start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spawn {
    /// A command line, run by the shell (`sh -c` on Unix, as typed on
    /// Windows); `None` for the login shell.
    pub command: Option<String>,
    /// The folder to start in, if it exists; else the home folder.
    pub dir: Option<String>,
    /// The size in cells.
    pub cols: u16,
    /// The size in cells.
    pub rows: u16,
    /// Extra environment variables (the terminal type is always set).
    pub env: Vec<(String, String)>,
}

/// A running program on a pseudo-terminal. Dropping it ends the program
/// (hangup on Unix, closing the console on Windows).
pub struct Pty(imp::Pty);

impl std::fmt::Debug for Pty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pty").finish_non_exhaustive()
    }
}

impl Pty {
    /// Starts `spawn`. `on_output` runs on a reader thread; returning
    /// `false` stops the reading.
    ///
    /// # Errors
    /// No pseudo-terminal, or the program could not start.
    pub fn spawn(
        spawn: &Spawn,
        on_output: impl Fn(Output) -> bool + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        imp::Pty::spawn(spawn, std::sync::Arc::new(on_output)).map(Self)
    }

    /// Queues bytes for the program's input.
    pub fn write(&self, bytes: Vec<u8>) {
        self.0.write(bytes);
    }

    /// Tells the program the terminal's new size.
    pub fn resize(&self, cols: u16, rows: u16) {
        self.0.resize(cols, rows);
    }

    /// What runs, for the status line: the shell's name or the command.
    #[must_use]
    pub fn program(&self) -> &str {
        self.0.program()
    }
}

/// The callback, shared by the threads.
type Sink = std::sync::Arc<dyn Fn(Output) -> bool + Send + Sync>;

/// The terminal type the program sees (FeroShell's terminal is xterm
/// compatible, with 24-bit colour).
const ENV: [(&str, &str); 3] = [
    ("TERM", "xterm-256color"),
    ("COLORTERM", "truecolor"),
    ("TERM_PROGRAM", "FeroShell"),
];
