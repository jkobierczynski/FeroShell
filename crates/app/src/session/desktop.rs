// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The connection under a saved remote desktop (an RDP or VNC profile,
//! phase 24c): what the desktop tab's tunnel goes through.
//!
//! Without jump hosts the desktop is reached directly, a TCP connection
//! from this computer. With them, SSH logs in through the chain to the
//! last jump host (host keys and logins asked for in the tab, as for any
//! SSH session), and the desktop is reached by a direct-tcpip channel of
//! that connection. The desktop itself is the tab's business
//! ([`crate::desktop`]); this only carries it, and hands what is typed
//! into the tab (the desktop's prompts) to the tab.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use super::{Cmd, Failure, SessionConfig, Shared, Status, lock, login};
use crate::remote::Remote as Session;
use fero_core::traits::Secrets;

/// How long a direct connection to a desktop may take to open.
const CONNECT: Duration = Duration::from_secs(15);

/// Bytes a direct connection's pipe holds each way.
const PIPE: usize = 64 * 1024;

/// Carries a desktop until the tab closes, is disconnected, or the SSH
/// connection under it ends.
pub(super) async fn run(
    cfg: &SessionConfig,
    jumps: &[fero_core::config::Profile],
    secrets: &Arc<dyn Secrets>,
    shared: &Arc<Shared>,
    mut cmd: mpsc::UnboundedReceiver<Cmd>,
) -> Result<String, Failure> {
    let via = match jumps.split_last() {
        None => None,
        Some((last, before)) => {
            let mut hop = cfg.clone();
            hop.profile = last.clone();
            let session = login(&hop, before, secrets, shared).await?;
            Some((session, last.name.clone()))
        }
    };
    let summary = match &via {
        Some((_, name)) => format!("desktop through {name} (SSH)"),
        None if cfg.profile.kind == fero_core::config::Kind::Vnc => {
            "desktop, direct · ⚠ VNC is not encrypted".to_owned()
        }
        None => "desktop, direct".to_owned(),
    };
    shared.set_status(Status::Connected(summary));
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Some((s, name)) = &via
                    && let Some(end) = s.end_reason()
                {
                    return Err(Failure::Dropped(format!(
                        "the SSH connection to {name} ended: {}",
                        super::end_text(&end)
                    )));
                }
            }
            c = cmd.recv() => match c {
                Some(c @ Cmd::Input(_)) => {
                    if let Some(tx) = lock(&shared.desktop_keys).as_ref() {
                        let _ = tx.send(c);
                    }
                    (shared.wake)();
                }
                Some(Cmd::Tunnel(host, port, reply)) => {
                    let r = match &via {
                        Some((s, _)) => tunnel(s, &host, port).await,
                        None => direct(&host, port).await,
                    };
                    let _ = reply.send(r);
                    (shared.wake)();
                }
                Some(Cmd::HangUp) => return Ok("closed with File › Disconnect".into()),
                Some(Cmd::Disconnect) => return Ok("closed".into()),
                None => return Ok("the tab was closed".into()),
                Some(c) => super::direct::refuse(c),
            },
        }
    }
}

/// A direct-tcpip channel to `host:port` on `session`.
async fn tunnel(
    session: &Session,
    host: &str,
    port: u16,
) -> Result<tokio::io::DuplexStream, String> {
    session
        .open_tunnel_from(host, port, "127.0.0.1", 0)
        .await
        .map_err(|e| e.to_string())
}

/// A TCP connection to `host:port` from this computer, as a pipe.
async fn direct(host: &str, port: u16) -> Result<tokio::io::DuplexStream, String> {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut stream =
        match tokio::time::timeout(CONNECT, tokio::net::TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(format!("{addr}: {e}")),
            Err(_) => {
                return Err(format!(
                    "{addr}: no answer in {} seconds",
                    CONNECT.as_secs()
                ));
            }
        };
    let _ = stream.set_nodelay(true);
    let (ours, mut theirs) = tokio::io::duplex(PIPE);
    tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut theirs).await;
    });
    Ok(ours)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_direct_pipe_carries_both_ways() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(b"RFB 003.008\n").await.unwrap();
            buf
        });
        let mut pipe = super::direct("127.0.0.1", port).await.unwrap();
        pipe.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 12];
        pipe.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"RFB 003.008\n");
        assert_eq!(&server.await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn a_closed_port_says_where() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let e = super::direct("127.0.0.1", port).await.unwrap_err();
        assert!(e.starts_with(&format!("127.0.0.1:{port}:")), "{e}");
    }
}
