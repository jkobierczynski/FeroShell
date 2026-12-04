// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A Mosh terminal: SSH logs in and starts `mosh-server`, which prints the
//! UDP port and session key; the SSH connection is then let go and the
//! terminal runs over encrypted UDP (`feroshell-mosh`) that survives
//! sleep, roaming and a changed address. The server sends screen updates
//! as terminal output, which feeds the tab's terminal like a shell's.
//!
//! Only the terminal: no SFTP, forwards, agent or tmux control mode (Mosh
//! has none of them). The UDP socket is this process's, like Telnet's; the
//! protocol code it drives is I/O-free and fuzzed.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fero_core::config::Profile;
use fero_core::ssh::ChannelEvent;
use feroshell_mosh::{Client, Event, MAX_DATAGRAM};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::{Cmd, Failure, Session, SessionConfig, Shared, Status, Terminal, feed_terminal, lock};

/// How long `mosh-server` may take to start.
const BOOTSTRAP: Duration = Duration::from_secs(20);
/// How long the server may stay silent at the start before UDP is taken
/// to be blocked.
const FIRST_CONTACT: Duration = Duration::from_secs(15);
/// After this long without a word, the status says so.
const QUIET: Duration = Duration::from_secs(3);
/// After this long without a word, send from a new local port (as mosh
/// does): a NAT that forgot the old mapping makes a new one.
const PORT_HOP: Duration = Duration::from_secs(10);
/// How long ending the session may wait for the server's acknowledgement.
const GOODBYE: Duration = Duration::from_secs(3);

/// What the server's start printed.
struct Started {
    connect: feroshell_mosh::Connect,
    /// The host's own address, as SSH saw it.
    host_ip: Option<IpAddr>,
    /// The detached server's process id, to stop it if UDP never works.
    pid: Option<u32>,
}

/// The Mosh session until the shell exits or the tab closes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    cfg: &SessionConfig,
    jumps: &[Profile],
    terminal: &Mutex<Terminal>,
    shared: &Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
    session: Arc<Session>,
    lease: Option<crate::connections::Lease>,
    cols: u16,
    rows: u16,
) -> Result<String, Failure> {
    let p = &cfg.profile;
    let started = start_server(&session, p).await?;
    let addr = choose_address(p, jumps, started.host_ip, started.connect.port).await?;
    let (cols, rows) = {
        let t = lock(terminal);
        (
            u16::try_from(t.cols()).unwrap_or(cols),
            u16::try_from(t.rows()).unwrap_or(rows),
        )
    };
    let mut seed = [0u8; 8];
    let _ = getrandom::fill(&mut seed);
    let mut client = Client::new(&started.connect.key, cols, rows, u64::from_le_bytes(seed));
    let mut sock = bind(addr).await?;
    let epoch = Instant::now();
    let ms = || u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
    let summary = format!("mosh {addr} · AES-128-OCB over UDP · started over SSH");
    shared.set_status(Status::Connecting);
    note(shared, &format!("mosh {addr} (started over SSH)"));

    // Kept until the first answer: if UDP never gets through, the server
    // is stopped over it rather than left waiting.
    let mut ssh = Some((session, lease));
    let mut hopped = Instant::now();
    let mut shown_quiet = false;
    let mut ending: Option<(&'static str, Instant)> = None;
    let mut closed = false;
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut tick = tokio::time::interval(Duration::from_millis(1000));
    loop {
        let now = ms();
        for d in client.tick(now) {
            // A send that fails (no network right now) is like a lost
            // packet: the protocol sends again.
            let _ = sock.send(&d).await;
        }
        if let Some((why, since)) = ending
            && (client.finished(ms()) || since.elapsed() > GOODBYE)
        {
            return Ok(why.into());
        }
        if closed && client.finished(ms()) {
            return Ok("the shell exited".into());
        }
        let wait = client.wakeup(now).saturating_sub(now).clamp(1, 1000);
        tokio::select! {
            r = sock.recv(&mut buf) => {
                let Ok(n) = r else { continue };
                let events = client.receive(ms(), buf.get(..n).unwrap_or_default());
                if client.last_heard().is_some() && ssh.is_some() {
                    // In touch over UDP: SSH is no longer needed.
                    ssh = None;
                    shared.set_status(Status::Connected(summary.clone()));
                }
                if shown_quiet {
                    shown_quiet = false;
                    shared.set_status(Status::Connected(summary.clone()));
                }
                for e in events {
                    match e {
                        Event::Output(bytes) => {
                            // The server's own terminal answers queries:
                            // what this one would reply goes nowhere.
                            let _ = feed_terminal(terminal, shared, &bytes, None);
                        }
                        Event::Closed => closed = true,
                        Event::VersionMismatch(v) => {
                            return Err(Failure::Other(format!(
                                "the mosh server speaks protocol version {v}, not 2"
                            )));
                        }
                    }
                }
                (shared.wake)();
            }
            c = cmd.recv() => match c {
                Some(Cmd::Input(b)) => client.keys(ms(), &b),
                Some(Cmd::Resize(c, r, _, _)) => client.resize(ms(), c, r),
                Some(Cmd::Disconnect) => {
                    client.shutdown(ms());
                    ending.get_or_insert(("closed with the escape sequence", Instant::now()));
                }
                Some(Cmd::HangUp) => {
                    client.shutdown(ms());
                    ending.get_or_insert(("closed with File › Disconnect", Instant::now()));
                }
                None => {
                    client.shutdown(ms());
                    ending.get_or_insert(("the tab was closed", Instant::now()));
                }
                Some(c) => refuse(c),
            },
            _ = tokio::time::sleep(Duration::from_millis(wait)) => {}
            _ = tick.tick() => {
                let silent = client
                    .last_heard()
                    .map_or_else(|| epoch.elapsed(), |t| Duration::from_millis(ms().saturating_sub(t)));
                if client.last_heard().is_none() && silent > FIRST_CONTACT {
                    if let (Some((session, _)), Some(pid)) = (ssh.take(), started.pid) {
                        stop_server(&session, pid).await;
                    }
                    return Err(Failure::Unreachable(format!(
                        "no answer from mosh-server at {addr} over UDP in {} seconds: a firewall \
                         may block UDP port {} (Mosh uses 60000-61000)",
                        FIRST_CONTACT.as_secs(),
                        addr.port()
                    )));
                }
                if client.last_heard().is_some() && silent > QUIET {
                    shown_quiet = true;
                    shared.set_status(Status::Connected(format!(
                        "{summary} · ⚠ no contact for {} s (still trying)",
                        silent.as_secs()
                    )));
                    (shared.wake)();
                }
                if silent > PORT_HOP && hopped.elapsed() > PORT_HOP {
                    hopped = Instant::now();
                    if let Ok(s) = bind(addr).await {
                        sock = s;
                    }
                }
            }
        }
    }
}

/// Runs `mosh-server new` over SSH and reads what it prints.
async fn start_server(session: &Session, p: &Profile) -> Result<Started, Failure> {
    let command = feroshell_mosh::server_command(p.mosh_server_program(), "LANG=C.UTF-8");
    let channel = session
        .open_exec(&command, None)
        .await
        .map_err(|e| Failure::Other(format!("starting mosh-server: {e}")))?;
    let (mut reader, _writer) = channel.split();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut status = None;
    let read = async {
        while let Some(e) = reader.next_event().await {
            match e {
                ChannelEvent::Data(d) => out.extend_from_slice(&d),
                ChannelEvent::ExtendedData { data, .. } => err.extend_from_slice(&data),
                ChannelEvent::ExitStatus(s) => status = Some(s),
                _ => {}
            }
            if out.len() + err.len() > 64 * 1024 {
                break;
            }
            if feroshell_mosh::parse_connect(&out).is_some() && status.is_some() {
                break;
            }
        }
    };
    if tokio::time::timeout(BOOTSTRAP, read).await.is_err()
        && feroshell_mosh::parse_connect(&out).is_none()
    {
        return Err(Failure::Other(format!(
            "mosh-server did not start in {} seconds",
            BOOTSTRAP.as_secs()
        )));
    }
    let Some(connect) = feroshell_mosh::parse_connect(&out) else {
        let said = String::from_utf8_lossy(&err);
        let said = said.trim();
        return Err(Failure::Other(match status {
            Some(127) => format!(
                "{} was not found on the host: install mosh there, or set its path in the \
                 profile",
                p.mosh_server_program()
            ),
            _ if said.is_empty() => "mosh-server did not say which port to use".into(),
            _ => format!("mosh-server: {}", last_lines(said, 3)),
        }));
    };
    Ok(Started {
        connect,
        host_ip: feroshell_mosh::parse_ssh_connection(&out),
        pid: parse_pid(&err),
    })
}

/// `[mosh-server detached, pid = 1234]`.
fn parse_pid(stderr: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(stderr);
    let rest = text.split("detached, pid = ").nth(1)?;
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn last_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join(" · ")
}

/// Stops a server that was never reached, so it does not wait for ever.
async fn stop_server(session: &Session, pid: u32) {
    if let Ok(c) = session.open_exec(&format!("kill {pid}"), None).await {
        let (mut r, _w) = c.split();
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while r.next_event().await.is_some() {}
        })
        .await;
    }
}

/// Where to send: the profile's host as resolved here, preferring the
/// address the server is bound to; through jump hosts or a proxy (where
/// the name may mean nothing here), the address SSH reached.
async fn choose_address(
    p: &Profile,
    jumps: &[Profile],
    host_ip: Option<IpAddr>,
    port: u16,
) -> Result<SocketAddr, Failure> {
    let host = p.host.trim().trim_start_matches('[').trim_end_matches(']');
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map(Iterator::collect)
        .unwrap_or_default();
    let via = !jumps.is_empty() || p.proxy.is_some() || !p.proxy_command.is_empty();
    pick_address(&resolved, host_ip, port, via)
        .ok_or_else(|| Failure::Unreachable(format!("{host}: no address to send Mosh's UDP to")))
}

fn pick_address(
    resolved: &[SocketAddr],
    host_ip: Option<IpAddr>,
    port: u16,
    via: bool,
) -> Option<SocketAddr> {
    let own = host_ip.map(|ip| SocketAddr::new(ip, port));
    if via {
        return own.or_else(|| resolved.first().copied());
    }
    if let Some(o) = own.filter(|o| resolved.contains(o)) {
        return Some(o);
    }
    resolved.first().copied().or(own)
}

async fn bind(addr: SocketAddr) -> Result<UdpSocket, Failure> {
    let local: SocketAddr = if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(local)
        .await
        .map_err(|e| Failure::Other(format!("UDP socket: {e}")))?;
    s.connect(addr)
        .await
        .map_err(|e| Failure::Unreachable(format!("{addr}: {e}")))?;
    Ok(s)
}

fn note(shared: &Shared, text: &str) {
    if let Some(log) = lock(&shared.log).log.as_mut() {
        log.note(text);
    }
}

/// What only SSH sessions do, answered with "not here".
fn refuse(c: Cmd) {
    match c {
        Cmd::OpenSftp(reply) => {
            let _ = reply.send(Err("Mosh has no SFTP: use an SSH profile for files".into()));
        }
        Cmd::Exec(_, reply) => {
            let _ = reply.send(Err("not an SSH connection".into()));
        }
        Cmd::Tunnel(_, _, reply) => {
            let _ = reply.send(Err(
                "Mosh has no tunnels: use an SSH profile for a remote desktop".into(),
            ));
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pid_and_lines() {
        let err =
            b"\nmosh-server (mosh 1.4.0) [build mosh 1.4.0]\n[mosh-server detached, pid = 4242]\n";
        assert_eq!(parse_pid(err), Some(4242));
        assert_eq!(parse_pid(b"nothing"), None);
        assert_eq!(last_lines("a\n\nb\nc\nd\n", 2), "c · d");
    }

    #[test]
    fn address_choice() {
        let a: SocketAddr = "192.0.2.1:60001".parse().unwrap();
        let b: SocketAddr = "198.51.100.7:60001".parse().unwrap();
        let ip_b = Some(b.ip());
        assert_eq!(pick_address(&[a, b], ip_b, 60001, false), Some(b));
        assert_eq!(
            pick_address(&[a], ip_b, 60001, false),
            Some(a),
            "NAT: the name wins"
        );
        assert_eq!(
            pick_address(&[a], ip_b, 60001, true),
            Some(b),
            "jump hosts: SSH's view"
        );
        assert_eq!(pick_address(&[], None, 60001, false), None);
        assert_eq!(pick_address(&[], ip_b, 60001, false), Some(b));
    }
}
