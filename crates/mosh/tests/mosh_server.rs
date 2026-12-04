// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The client against a real `mosh-server` on this machine, over UDP on
//! the loopback: type a command, see its output, exit the shell, see the
//! session end. Skipped when `mosh-server` is not installed, unless
//! `FEROSHELL_REQUIRE_MOSH=1`.

use std::net::UdpSocket;
use std::process::Command;
use std::time::{Duration, Instant};

use feroshell_mosh::{Client, Event, MAX_DATAGRAM, parse_connect};

#[test]
fn against_mosh_server() {
    let required = std::env::var("FEROSHELL_REQUIRE_MOSH").is_ok_and(|v| v == "1");
    let out = match Command::new("mosh-server")
        .args([
            "new",
            "-i",
            "127.0.0.1",
            "-c",
            "256",
            "-l",
            "LANG=C.UTF-8",
            "--",
            "/bin/sh",
        ])
        .env("PS1", "$ ")
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            assert!(!required, "mosh-server: {e}");
            eprintln!("skipped: no mosh-server ({e})");
            return;
        }
    };
    let connect = parse_connect(&out.stdout).unwrap_or_else(|| {
        panic!(
            "no MOSH CONNECT in {:?} / {:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(("127.0.0.1", connect.port)).unwrap();
    let start = Instant::now();
    let ms = || u64::try_from(start.elapsed().as_millis()).unwrap();
    let mut c = Client::new(&connect.key, 80, 24, 42);
    let mut screen = Vec::new();
    let mut typed = false;
    let mut exited = false;
    let mut closed = false;
    let mut buf = vec![0u8; MAX_DATAGRAM];
    while ms() < 20_000 {
        let now = ms();
        for d in c.tick(now) {
            sock.send(&d).unwrap();
        }
        let wait = c.wakeup(now).saturating_sub(now).clamp(1, 50);
        sock.set_read_timeout(Some(Duration::from_millis(wait)))
            .unwrap();
        if let Ok(n) = sock.recv(&mut buf) {
            for e in c.receive(ms(), &buf[..n]) {
                match e {
                    Event::Output(b) => screen.extend_from_slice(&b),
                    Event::Closed => closed = true,
                    Event::VersionMismatch(v) => panic!("version {v}"),
                }
            }
        }
        let text = String::from_utf8_lossy(&screen).into_owned();
        if !typed && c.last_heard().is_some() && ms() > 500 {
            c.keys(ms(), b"echo fero$((6*7))shell\r");
            typed = true;
        }
        if typed && !exited && text.contains("fero42shell") {
            c.keys(ms(), b"exit\r");
            exited = true;
        }
        if closed && c.finished(ms()) {
            // Flush the last acknowledgement.
            for d in c.tick(ms()) {
                sock.send(&d).unwrap();
            }
            break;
        }
    }
    let text = String::from_utf8_lossy(&screen);
    assert!(text.contains("fero42shell"), "output: {text:?}");
    assert!(closed, "session did not end; srtt {}", c.srtt());
    eprintln!(
        "srtt {:.1} ms, {} bytes of screen updates",
        c.srtt(),
        screen.len()
    );
}
