// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A real program on a real pseudo-terminal.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use feroshell_pty::{Output, Pty, Spawn};

fn start(spawn: &Spawn) -> (Pty, Receiver<Output>) {
    let (tx, rx) = channel();
    let pty = Pty::spawn(spawn, move |o| tx.send(o).is_ok()).unwrap();
    (pty, rx)
}

/// Output until `want` shows (or the program ends), within 10 s.
fn until(rx: &Receiver<Output>, want: &str) -> (String, Option<String>) {
    let end = Instant::now() + Duration::from_secs(10);
    let mut text = String::new();
    while Instant::now() < end {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Output::Data(d)) => {
                text.push_str(&String::from_utf8_lossy(&d));
                if text.contains(want) {
                    return (text, None);
                }
            }
            Ok(Output::Exited(how)) => return (text, Some(how)),
            Err(_) => {}
        }
    }
    panic!("no {want:?} in {text:?}");
}

#[cfg(unix)]
#[test]
fn a_command_sees_a_terminal_of_its_size() {
    let (_pty, rx) = start(&Spawn {
        command: Some("stty size; echo TERM=$TERM; tty -s && echo TTY".into()),
        cols: 91,
        rows: 33,
        dir: Some("/".into()),
        ..Spawn::default()
    });
    let (text, _) = until(&rx, "TTY");
    assert!(text.contains("33 91"), "{text:?}");
    assert!(text.contains("TERM=xterm-256color"), "{text:?}");
    let (_, how) = until(&rx, "\u{0}never");
    assert_eq!(how.as_deref(), Some("exit code 0"));
}

#[cfg(unix)]
#[test]
fn input_resize_and_hangup() {
    let (pty, rx) = start(&Spawn {
        command: Some("cd; pwd; read x; echo got:$x; stty size; sleep 30".into()),
        cols: 80,
        rows: 24,
        env: vec![("FS_TEST".into(), "1".into())],
        ..Spawn::default()
    });
    let home = std::env::var("HOME").unwrap();
    until(&rx, &home);
    pty.resize(100, 40);
    pty.write(b"hello\r".to_vec());
    let (text, _) = until(&rx, "40 100");
    assert!(text.contains("got:hello"), "{text:?}");
    // Closing the tab hangs the shell up.
    drop(pty);
    let (_, how) = until(&rx, "\u{0}never");
    assert_eq!(how.as_deref(), Some("killed by signal 1"));
}

#[cfg(unix)]
#[test]
fn the_login_shell() {
    let (pty, rx) = start(&Spawn {
        cols: 80,
        rows: 24,
        ..Spawn::default()
    });
    assert!(!pty.program().is_empty());
    pty.write(b"echo $((6*7))x; exit 3\r".to_vec());
    until(&rx, "42x");
    let (_, how) = until(&rx, "\u{0}never");
    assert_eq!(how.as_deref(), Some("exit code 3"));
}

#[cfg(windows)]
#[test]
fn cmd_runs_on_a_pseudo_console() {
    let (pty, rx) = start(&Spawn {
        cols: 80,
        rows: 24,
        ..Spawn::default()
    });
    // Enter is a bare CR, as a terminal sends it; an LF would reach cmd
    // as Ctrl+J.
    pty.write(b"echo %TERM%x\r".to_vec());
    until(&rx, "xterm-256colorx");
    pty.write(b"exit 3\r".to_vec());
    let (_, how) = until(&rx, "\u{0}never");
    assert_eq!(how.as_deref(), Some("exit code 3"));
}
