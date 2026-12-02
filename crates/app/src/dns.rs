// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The window's side of SSHFP lookups (`VerifyHostKeyDNS`): it sends the
//! query to this computer's DNS servers and hands the raw answer to the
//! worker, which reads it in its sandbox (`fero_core::sshfp`). The window
//! checks only that the answer came back from the server asked over the
//! socket it was asked on, and carries the query's id.
//!
//! The servers are the `nameserver` lines of `/etc/resolv.conf` (Linux and
//! macOS), or `FEROSHELL_DNS_SERVERS` (addresses separated by commas,
//! `host:port` allowed) when set. Windows is not supported yet: there the
//! lookup fails with a message saying so, and the user is asked as without
//! DNS.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// How long one server gets to answer.
const SERVER_TIMEOUT: Duration = Duration::from_secs(2);
/// Servers tried at most.
const MAX_SERVERS: usize = 3;
/// Largest answer read (UDP, and over TCP).
const MAX_ANSWER: usize = 64 * 1024;

/// Ask this computer's DNS servers for `host`'s SSHFP records: the id of
/// the query and the raw answer.
///
/// # Errors
/// Why there is no answer, as a sentence part.
pub async fn sshfp(host: &str) -> Result<(u16, Vec<u8>), String> {
    let servers = system_servers()?;
    lookup(host, &servers).await
}

/// Ask `servers` in turn (each for a couple of seconds, at most three).
///
/// # Errors
/// Why there is no answer.
pub async fn lookup(host: &str, servers: &[SocketAddr]) -> Result<(u16, Vec<u8>), String> {
    let Some(name) = fero_core::sshfp::wire_name(host) else {
        return Err(format!("{host} is not a DNS name"));
    };
    if servers.is_empty() {
        return Err("no DNS server is set up on this computer".into());
    }
    let mut why = Vec::new();
    for &server in servers.iter().take(MAX_SERVERS) {
        let id = random_id();
        let q = fero_core::sshfp::query(id, &name);
        match tokio::time::timeout(SERVER_TIMEOUT, ask(server, &q, id)).await {
            Ok(Ok(answer)) => return Ok((id, answer)),
            Ok(Err(e)) => why.push(format!("{server}: {e}")),
            Err(_) => why.push(format!("{server}: no answer")),
        }
    }
    Err(why.join("; "))
}

fn random_id() -> u16 {
    let mut b = [0u8; 2];
    // A fixed id only makes a forged answer easier to guess; it still has
    // to come from the server asked.
    let _ = getrandom::fill(&mut b);
    u16::from_be_bytes(b)
}

/// Over UDP; again over TCP when the answer was truncated.
async fn ask(server: SocketAddr, q: &[u8], id: u16) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    // Connected: answers from anywhere else are dropped by the system.
    sock.connect(server).await.map_err(|e| e.to_string())?;
    sock.send(q).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; MAX_ANSWER];
    let answer = loop {
        let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        let got = buf.get(..n).unwrap_or_default();
        // Another id: a stale or forged answer; keep waiting.
        if got.get(..2) == Some(&id.to_be_bytes()[..]) {
            break got.to_vec();
        }
    };
    let truncated = answer.get(2).is_some_and(|f| f & 0x02 != 0);
    if !truncated {
        return Ok(answer);
    }
    let mut tcp = TcpStream::connect(server)
        .await
        .map_err(|e| e.to_string())?;
    let len = u16::try_from(q.len()).map_err(|_| "query too long".to_owned())?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(q);
    tcp.write_all(&framed).await.map_err(|e| e.to_string())?;
    let n = usize::from(tcp.read_u16().await.map_err(|e| e.to_string())?);
    let mut answer = vec![0u8; n];
    tcp.read_exact(&mut answer)
        .await
        .map_err(|e| e.to_string())?;
    if answer.get(..2) != Some(&id.to_be_bytes()[..]) {
        return Err("an answer to another query".into());
    }
    Ok(answer)
}

/// `FEROSHELL_DNS_SERVERS`, or the system's servers.
fn system_servers() -> Result<Vec<SocketAddr>, String> {
    if let Ok(list) = std::env::var("FEROSHELL_DNS_SERVERS") {
        return Ok(parse_list(&list));
    }
    if cfg!(windows) {
        return Err("looking host keys up in DNS is not supported on Windows yet".into());
    }
    let text = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| format!("cannot read /etc/resolv.conf: {e}"))?;
    Ok(resolv_conf(&text))
}

fn parse_list(list: &str) -> Vec<SocketAddr> {
    list.split(',')
        .filter_map(|a| {
            let a = a.trim();
            a.parse::<SocketAddr>()
                .ok()
                .or_else(|| a.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
        })
        .collect()
}

/// The `nameserver` addresses of a `resolv.conf`, without duplicates.
fn resolv_conf(text: &str) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        // A link-local IPv6 address may carry a zone (`fe80::1%eth0`),
        // which this does not handle: such a server is skipped.
        if let Some(ip) = words.next().and_then(|w| w.parse::<IpAddr>().ok()) {
            let a = SocketAddr::new(ip, 53);
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn reads_resolv_conf() {
        let s = resolv_conf(
            "# comment\nnameserver 127.0.0.53\nsearch x\nnameserver ::1\nnameserver 127.0.0.53\n\
             nameserver fe80::1%eth0\nnameserver bogus\n",
        );
        assert_eq!(
            s,
            vec![
                "127.0.0.53:53".parse::<SocketAddr>().unwrap(),
                "[::1]:53".parse().unwrap()
            ]
        );
        assert_eq!(
            parse_list("127.0.0.1:5353, ::1 ,x"),
            vec![
                "127.0.0.1:5353".parse::<SocketAddr>().unwrap(),
                "[::1]:53".parse().unwrap()
            ]
        );
    }

    /// A UDP socket and a TCP listener on the same loopback port. Windows
    /// keeps some port ranges for itself (binding there fails with
    /// WSAEACCES), so a port that is free for one may be refused for the
    /// other: try a few.
    async fn udp_and_tcp_on_one_port() -> (UdpSocket, tokio::net::TcpListener, SocketAddr) {
        for _ in 0..50 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            if let Ok(tcp) = tokio::net::TcpListener::bind(addr).await {
                return (udp, tcp, addr);
            }
        }
        panic!("no loopback port free for both UDP and TCP");
    }

    /// A server that answers with the query's header flipped to an answer
    /// (TC set on UDP the first time, so the client asks again over TCP).
    #[tokio::test]
    async fn asks_over_udp_then_tcp_when_truncated() {
        let (udp, tcp, addr) = udp_and_tcp_on_one_port().await;
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let mut a = buf[..n].to_vec();
            a[2] |= 0x82; // QR, TC
            // First a stray answer with another id, which is ignored.
            let mut stray = a.clone();
            stray[0] ^= 0xFF;
            udp.send_to(&stray, from).await.unwrap();
            udp.send_to(&a, from).await.unwrap();
        });
        tokio::spawn(async move {
            let (mut s, _) = tcp.accept().await.unwrap();
            let n = usize::from(s.read_u16().await.unwrap());
            let mut q = vec![0u8; n];
            s.read_exact(&mut q).await.unwrap();
            q[2] |= 0x80;
            q.push(0xAB);
            s.write_all(&u16::try_from(q.len()).unwrap().to_be_bytes())
                .await
                .unwrap();
            s.write_all(&q).await.unwrap();
        });
        let (id, answer) = lookup("host.example", &[addr]).await.unwrap();
        assert_eq!(answer[..2], id.to_be_bytes());
        // The TCP answer, not the truncated one.
        assert_eq!(answer.last(), Some(&0xAB));
        assert!(lookup("10.0.0.1", &[addr]).await.is_err());
        assert!(lookup("host.example", &[]).await.is_err());
    }
}
