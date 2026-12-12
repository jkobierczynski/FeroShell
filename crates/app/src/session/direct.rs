// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Terminals that are not SSH: a serial console and a Telnet connection
//! (Phase 20), and a shell on this computer (phase 27c). Same tab, terminal, logging and escapes as an SSH shell;
//! no worker, since neither needs the SSH protocol (the worker's sandbox
//! has no device access, and Telnet is a socket and a small,
//! fuzzed option parser in `feroshell-telnet`).
//!
//! Neither offers jump hosts, forwards, SFTP or tmux control mode: those
//! are SSH's. `~B` sends a break on both.

use std::sync::Mutex;
use std::time::Duration;

use feroshell_serial::{Output, SerialPort};
use feroshell_telnet::Telnet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::{Cmd, Failure, Shared, Status, Terminal, feed_terminal, lock};

/// How long a Telnet connection may take to open.
const TELNET_CONNECT: Duration = Duration::from_secs(15);

/// A serial console until the tab closes or the port goes away.
pub(super) async fn serial(
    profile: &fero_core::config::Profile,
    terminal: &Mutex<Terminal>,
    shared: &std::sync::Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
) -> Result<String, Failure> {
    let port_name = profile.host.trim().to_owned();
    shared.set_status(Status::Connecting);
    let (tx, mut rx) = mpsc::unbounded_channel::<Output>();
    let wake = shared.wake.clone();
    let port = SerialPort::open(&port_name, &profile.serial, move |o| {
        let ok = tx.send(o).is_ok();
        wake();
        ok
    })
    .map_err(Failure::Other)?;
    shared.set_status(Status::Connected(format!(
        "serial {port_name} · {} {} · flow control {}",
        profile.serial.speed,
        profile.serial.framing(),
        profile.serial.flow.label()
    )));
    note(
        shared,
        &format!("serial port {port_name}, {}", profile.serial),
    );
    loop {
        tokio::select! {
            o = rx.recv() => match o {
                Some(Output::Data(d)) => {
                    let replies = feed_terminal(terminal, shared, &d, None);
                    port.write(replies);
                    (shared.wake)();
                }
                Some(Output::Closed(why)) => {
                    return Err(Failure::Dropped(format!("{port_name}: {why}")));
                }
                None => return Err(Failure::Dropped(format!("{port_name} stopped"))),
            },
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => port.write(b),
                Some(Cmd::Break) => port.send_break(),
                Some(Cmd::Disconnect) => return Ok("closed with the escape sequence".into()),
                Some(Cmd::HangUp) => return Ok("closed with File › Disconnect".into()),
                None => return Ok("the port was closed".into()),
                // A serial line has no window size; the rest are SSH's.
                Some(c) => refuse(c),
            },
        }
    }
}

/// A shell on this computer (phase 27c) until it exits or the tab closes.
/// `start_dir` is where a split of another local shell starts.
pub(super) async fn local(
    profile: &fero_core::config::Profile,
    terminal: &Mutex<Terminal>,
    shared: &std::sync::Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    start_dir: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<String, Failure> {
    let (cols, rows) = {
        let t = lock(terminal);
        (
            u16::try_from(t.cols()).unwrap_or(cols),
            u16::try_from(t.rows()).unwrap_or(rows),
        )
    };
    let command = Some(profile.host.trim().to_owned()).filter(|c| !c.is_empty());
    let (tx, mut rx) = mpsc::unbounded_channel::<feroshell_pty::Output>();
    let wake = shared.wake.clone();
    let pty = feroshell_pty::Pty::spawn(
        &feroshell_pty::Spawn {
            command,
            dir: start_dir,
            cols,
            rows,
            env: Vec::new(),
        },
        move |o| {
            let ok = tx.send(o).is_ok();
            wake();
            ok
        },
    )
    .map_err(|e| Failure::Other(format!("could not start the local shell: {e}")))?;
    shared.set_status(Status::Connected(format!("local · {}", pty.program())));
    note(shared, &format!("local shell: {}", pty.program()));
    loop {
        tokio::select! {
            o = rx.recv() => match o {
                Some(feroshell_pty::Output::Data(d)) => {
                    let replies = feed_terminal(terminal, shared, &d, None);
                    if !replies.is_empty() {
                        pty.write(replies);
                    }
                    (shared.wake)();
                }
                Some(feroshell_pty::Output::Exited(how)) => {
                    // Output still on its way comes first.
                    while let Ok(feroshell_pty::Output::Data(d)) = rx.try_recv() {
                        feed_terminal(terminal, shared, &d, None);
                    }
                    return Ok(format!("the shell exited ({how})"));
                }
                None => return Ok("the shell ended".into()),
            },
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => pty.write(b),
                Some(Cmd::Resize(c, r, _, _)) => pty.resize(c, r),
                Some(Cmd::Disconnect) => return Ok("closed with the escape sequence".into()),
                Some(Cmd::HangUp) => return Ok("closed with File › Disconnect".into()),
                None => return Ok("the tab was closed".into()),
                Some(c) => refuse(c),
            },
        }
    }
}

/// A Telnet terminal until either side closes it.
pub(super) async fn telnet(
    profile: &fero_core::config::Profile,
    terminal: &Mutex<Terminal>,
    shared: &std::sync::Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    cols: u16,
    rows: u16,
) -> Result<String, Failure> {
    let host = profile.host.trim();
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", profile.port)
    } else {
        format!("{host}:{}", profile.port)
    };
    shared.set_status(Status::Connecting);
    let stream =
        match tokio::time::timeout(TELNET_CONNECT, tokio::net::TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(Failure::Unreachable(format!("{addr}: {e}"))),
            Err(_) => {
                return Err(Failure::Unreachable(format!(
                    "{addr}: no answer in {} seconds",
                    TELNET_CONNECT.as_secs()
                )));
            }
        };
    let _ = stream.set_nodelay(true);
    let (mut read, mut write) = stream.into_split();
    let (cols, rows) = {
        let t = lock(terminal);
        (
            u16::try_from(t.cols()).unwrap_or(cols),
            u16::try_from(t.rows()).unwrap_or(rows),
        )
    };
    let mut proto = Telnet::new(cols, rows);
    let start = proto.start();
    write
        .write_all(&start)
        .await
        .map_err(|e| dropped(&addr, e))?;
    shared.set_status(Status::Connected(format!(
        "telnet {addr} · ⚠ not encrypted: anything typed, passwords too, can be read on the way"
    )));
    shared.notice(format!(
        "Telnet is not encrypted: what you type into {addr}, passwords too, crosses the network \
         readable. Use SSH where the device has it."
    ));
    note(shared, &format!("telnet {addr} (not encrypted)"));
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            n = read.read(&mut buf) => {
                let n = n.map_err(|e| dropped(&addr, e))?;
                if n == 0 {
                    return Ok("the server closed the connection".into());
                }
                let fed = proto.feed(buf.get(..n).unwrap_or_default());
                let mut back = fed.reply;
                if !fed.data.is_empty() {
                    let replies = feed_terminal(terminal, shared, &fed.data, None);
                    back.extend(proto.escape(&replies));
                }
                if !back.is_empty() {
                    write.write_all(&back).await.map_err(|e| dropped(&addr, e))?;
                }
                (shared.wake)();
            }
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => {
                    let out = proto.encode(&b);
                    write.write_all(&out).await.map_err(|e| dropped(&addr, e))?;
                }
                Some(Cmd::Resize(c, r, _, _)) => {
                    let out = proto.resize(c, r);
                    if !out.is_empty() {
                        write.write_all(&out).await.map_err(|e| dropped(&addr, e))?;
                    }
                }
                Some(Cmd::Break) => {
                    write
                        .write_all(&feroshell_telnet::BREAK)
                        .await
                        .map_err(|e| dropped(&addr, e))?;
                }
                Some(Cmd::HangUp) => {
                    let _ = write.shutdown().await;
                    return Ok("closed with File › Disconnect".into());
                }
                Some(Cmd::Disconnect) => {
                    let _ = write.shutdown().await;
                    return Ok("closed with the escape sequence".into());
                }
                None => {
                    let _ = write.shutdown().await;
                    return Ok("the connection was closed".into());
                }
                Some(c) => refuse(c),
            },
        }
    }
}

fn dropped(addr: &str, e: std::io::Error) -> Failure {
    Failure::Dropped(format!("{addr}: {e}"))
}

/// A line in the session log, if one is kept.
fn note(shared: &Shared, text: &str) {
    if let Some(log) = lock(&shared.log).log.as_mut() {
        log.note(text);
    }
}

/// SSH-only requests answered with "not here", so nobody waits.
pub(super) fn refuse(c: Cmd) {
    match c {
        Cmd::OpenSftp(reply) => {
            let _ = reply.send(Err("not an SSH connection: no SFTP".into()));
        }
        Cmd::Exec(_, reply) => {
            let _ = reply.send(Err("not an SSH connection".into()));
        }
        Cmd::Tunnel(_, _, reply) => {
            let _ = reply.send(Err("not an SSH connection: no tunnels".into()));
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    use fero_core::config::Profile;
    use fero_core::term::TerminalSettings;
    use fero_core::traits::NoSecrets;

    use super::super::{SessionConfig, SessionHandle, SessionLog, Status};

    fn config(profile: Profile) -> SessionConfig {
        SessionConfig {
            jumps: Ok(Vec::new()),
            profile,
            known_hosts: std::path::PathBuf::from("/nonexistent/known_hosts"),
            terminal: TerminalSettings::default(),
            offer_keychain: false,
            reattach_tmux: None,
            extra_forwards: Vec::new(),
            mark_reconnect: false,
            start_dir: None,
            share: true,
            proxy_approvals: crate::proxycmd::Approvals::memory(),
            password_approvals: crate::proxycmd::Approvals::memory(),
            escape: Some(b'~'),
            log: SessionLog::default(),
            zmodem: Arc::new(AtomicBool::new(false)),
            security: crate::security::SessionLimits::default(),
            trust_host_key: None,
        }
    }

    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let end = Instant::now() + std::time::Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// A Telnet server that asks for the window size and echo, sends a
    /// prompt, and hands back what it got.
    #[test]
    fn telnet_end_to_end() {
        use std::io::{Read, Write};
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // IAC DO NAWS, IAC WILL ECHO, then a prompt.
            s.write_all(&[255, 253, 31, 255, 251, 1]).unwrap();
            s.write_all(b"Router login: ").unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 256];
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            while !got.windows(6).any(|w| w == b"admin\r") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "closed early: {got:?}");
                got.extend_from_slice(&buf[..n]);
            }
            got
        });
        let profile = Profile::telnet("router", "127.0.0.1", port);
        let h = SessionHandle::start(
            rt.handle(),
            config(profile),
            Arc::new(NoSecrets),
            None,
            100,
            30,
            || {},
        );
        wait_for("the prompt", || {
            h.terminal().screen_text().contains("Router login:")
        });
        assert!(matches!(h.status(), Status::Connected(s) if s.contains("not encrypted")));
        h.send(b"admin\r".to_vec());
        let got = server.join().unwrap();
        // WILL NAWS, DO ECHO and the window size went out before the typing.
        let naws = [255, 250, 31, 0, 100, 0, 30, 255, 240];
        assert!(got.windows(naws.len()).any(|w| w == naws), "{got:?}");
        assert!(got.windows(3).any(|w| w == [255, 253, 1]), "{got:?}");
        wait_for("the end", || {
            matches!(h.status(), Status::Closed(_) | Status::Lost(_))
        });
    }

    #[test]
    fn telnet_refused_is_unreachable() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        // A port nothing listens on: bound and dropped.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let h = SessionHandle::start(
            rt.handle(),
            config(Profile::telnet("x", "127.0.0.1", port)),
            Arc::new(NoSecrets),
            None,
            80,
            24,
            || {},
        );
        wait_for("the failure", || matches!(h.status(), Status::Failed(_)));
    }

    /// A serial console on a pseudo-terminal: what the "device" prints
    /// shows, what is typed reaches it, `~B` does not end the session and
    /// `~.` does.
    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn serial_end_to_end() {
        use std::io::{Read, Write};
        use std::os::fd::FromRawFd;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut master, mut slave) = (0, 0);
        // SAFETY: two out-parameters; no name, termios or size.
        let r = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(r, 0);
        // SAFETY: just opened, owned here.
        let mut master = unsafe { std::fs::File::from_raw_fd(master) };
        let path = std::fs::read_link(format!("/proc/self/fd/{slave}")).unwrap();
        let profile = Profile::serial(
            "board",
            path.to_str().unwrap(),
            fero_core::serial::LineSettings::parse("115200").unwrap(),
        );
        let h = SessionHandle::start(
            rt.handle(),
            config(profile),
            Arc::new(NoSecrets),
            None,
            80,
            24,
            || {},
        );
        wait_for("the port", || matches!(h.status(), Status::Connected(_)));
        // SAFETY: our own descriptor; the session has its own.
        unsafe { libc::close(slave) };
        master.write_all(b"U-Boot 2024.01\r\n=> ").unwrap();
        wait_for("the output", || {
            h.terminal().screen_text().contains("U-Boot 2024.01")
        });
        h.send(b"help\r".to_vec());
        let mut got = [0u8; 5];
        master.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"help\r");
        // Escapes only count at the start of a line, which this is.
        use crate::escape::Typed;
        for c in ['~', 'B'] {
            h.typed(Typed::Char(c), c.to_string().into_bytes());
        }
        assert!(matches!(h.status(), Status::Connected(_)));
        for c in ['~', '.'] {
            h.typed(Typed::Char(c), c.to_string().into_bytes());
        }
        wait_for("the close", || matches!(h.status(), Status::Closed(_)));
    }
}
