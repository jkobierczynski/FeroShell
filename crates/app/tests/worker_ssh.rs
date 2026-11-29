// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A whole SSH connection through the real, sandboxed worker binary, with
//! this test playing the window: it hands over the transport (a TCP
//! connection to a throw-away unprivileged `sshd`), accepts the host key,
//! serves the agent (a real `ssh-agent`), then runs a command and opens a
//! tunnel. So the parts that run inside the sandbox (key exchange, ring,
//! threads, timers, the pipe) are exercised on every CI system that has a
//! sandbox, including macOS where nobody can click through the GUI.
//!
//! Unix only (it needs `ssh-agent` on a Unix socket). Skipped when no
//! `sshd` is found, unless `FEROSHELL_REQUIRE_SSHD=1` (as in CI).

#![cfg(unix)]

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use feroshell_ipc::mux::{Inbound, Mux, StreamEvent};
use feroshell_ipc::{AuthResult, Connect, Message, Reply, Sandbox, Side};
use tokio::sync::mpsc;

const WAIT: Duration = Duration::from_secs(30);

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sshd() -> Option<PathBuf> {
    let found = std::env::var_os("FEROSHELL_TEST_SSHD")
        .map(PathBuf::from)
        .or_else(|| {
            ["/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
        });
    if found.is_none() {
        assert!(
            std::env::var("FEROSHELL_REQUIRE_SSHD").as_deref() != Ok("1"),
            "FEROSHELL_REQUIRE_SSHD=1 but no sshd found"
        );
        eprintln!("skipping: no sshd");
    }
    found
}

fn tool(sshd: &Path, name: &str) -> PathBuf {
    let dir = sshd.parent().unwrap();
    [
        dir.to_path_buf(),
        dir.with_file_name("bin"),
        PathBuf::from("/usr/bin"),
    ]
    .into_iter()
    .map(|d| d.join(name))
    .find(|p| p.exists())
    .unwrap_or_else(|| PathBuf::from(name))
}

fn run(cmd: &mut Command) {
    let out = cmd
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{cmd:?}: {out:?}");
}

/// Start sshd on a free port; returns it, its port and its log.
fn start_sshd(sshd: &Path, d: &Path) -> (Kill, u16, PathBuf) {
    for _ in 0..5 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = d.join("sshd_config");
        std::fs::write(
            &config,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\n\
                 AuthorizedKeysFile {d}/user.pub\nPidFile {d}/sshd.pid\nStrictModes no\n\
                 UsePAM no\nPubkeyAuthentication yes\nPasswordAuthentication no\n\
                 KbdInteractiveAuthentication no\nAllowTcpForwarding yes\nLogLevel VERBOSE\n",
                d = d.display()
            ),
        )
        .unwrap();
        let log = d.join("sshd.log");
        let mut child = Kill(
            Command::new(sshd)
                .args(["-D", "-e", "-f"])
                .arg(&config)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if child.0.try_wait().unwrap().is_some() {
                break;
            }
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            if text.contains(&format!("Server listening on 127.0.0.1 port {port}"))
                && TcpStream::connect(("127.0.0.1", port)).is_ok()
            {
                return (child, port, log);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    panic!("sshd did not start");
}

async fn next(inbound: &mut mpsc::UnboundedReceiver<Inbound>) -> Inbound {
    tokio::time::timeout(WAIT, inbound.recv())
        .await
        .expect("the worker answers")
        .expect("the worker is still there")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_connection_through_the_sandboxed_worker() {
    let Some(sshd) = sshd() else { return };
    let d = Dir(std::env::temp_dir().join(format!("feroshell-worker-ssh-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).unwrap();
    for (name, kind) in [("host", "ed25519"), ("user", "ed25519")] {
        run(Command::new(tool(&sshd, "ssh-keygen"))
            .args(["-q", "-t", kind, "-N", "", "-C", name, "-f"])
            .arg(d.0.join(name)));
    }
    let (_sshd, port, log) = start_sshd(&sshd, &d.0);
    let log = || std::fs::read_to_string(&log).unwrap_or_default();

    // A real agent holding the user key, which the "window" serves.
    let sock = d.0.join("agent.sock");
    let _agent = Kill(
        Command::new(tool(&sshd, "ssh-agent"))
            .arg("-D")
            .arg("-a")
            .arg(&sock)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "ssh-agent did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    run(Command::new(tool(&sshd, "ssh-add"))
        .env("SSH_AUTH_SOCK", &sock)
        .arg(d.0.join("user")));

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let (mux, mut inbound) = Mux::start(Side::Window, stdout, stdin);
    let ready = next(&mut inbound).await.msg;
    let expected = if cfg!(any(target_os = "linux", target_os = "macos")) {
        matches!(
            ready,
            Message::Ready {
                sandbox: Sandbox::On { .. }
            }
        )
    } else {
        matches!(ready, Message::Ready { .. })
    };
    assert!(expected, "{ready:?}");

    // Connect: the worker asks for the transport, then about the host key.
    let user = std::env::var("USER").expect("USER");
    let connect = Connect {
        host: "127.0.0.1".into(),
        port,
        user,
        allow_rsa_sha2: false,
        keepalive_secs: 30,
        keepalive_max: 3,
        timeout_secs: 20,
        known_hosts: Vec::new(),
    };
    let m = mux.clone();
    let mut connected =
        tokio::spawn(async move { m.request(|req| Message::Connect { req, connect }).await });
    let mut key_asked = false;
    let connected = loop {
        tokio::select! {
            r = &mut connected => break r.unwrap().unwrap(),
            Inbound { msg, stream } = next(&mut inbound) => match msg {
                Message::OpenTransport { req, port: p, .. } => {
                    assert_eq!(p, port);
                    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                    mux.reply(req, Reply::Done).unwrap();
                    let mut io = stream.unwrap().into_io();
                    tokio::spawn(async move {
                        let _ = tokio::io::copy_bidirectional(&mut io, &mut tcp).await;
                    });
                }
                Message::HostKeyUnknown { req, fingerprint, .. } => {
                    assert!(fingerprint.starts_with("SHA256:"), "{fingerprint}");
                    key_asked = true;
                    mux.reply(req, Reply::Accept(true)).unwrap();
                }
                Message::KnownHostsWrite { .. } => {}
                other => panic!("unexpected {other:?}"),
            },
        }
    };
    assert!(key_asked, "no host key question");
    let Reply::Connected(n) = connected else {
        panic!("connect: {connected:?}\n{}", log())
    };
    assert!(!n.kex.is_empty() && !n.cipher.is_empty(), "{n:?}");

    // Log in with the agent; the worker reaches it through the window.
    let m = mux.clone();
    let mut auth = tokio::spawn(async move { m.request(|req| Message::AuthAgent { req }).await });
    let auth = loop {
        tokio::select! {
            r = &mut auth => break r.unwrap().unwrap(),
            Inbound { msg, stream } = next(&mut inbound) => match msg {
                Message::OpenAgent { .. } => {
                    let mut agent = tokio::net::UnixStream::connect(&sock).await.unwrap();
                    let mut io = stream.unwrap().into_io();
                    tokio::spawn(async move {
                        let _ = tokio::io::copy_bidirectional(&mut io, &mut agent).await;
                    });
                }
                Message::KnownHostsWrite { .. } => {}
                other => panic!("unexpected {other:?}"),
            },
        }
    };
    assert_eq!(auth, Reply::Auth(AuthResult::Success), "{}", log());

    // A command, its output and exit status.
    let mut shell = mux.open_stream();
    let chan = shell.id();
    let r = mux
        .request(|req| Message::OpenShell {
            req,
            chan,
            command: Some("echo sandboxed-$((6*7))".into()),
            pty: None,
        })
        .await
        .unwrap();
    assert_eq!(r, Reply::Done);
    let (mut out, mut status) = (Vec::new(), None);
    while let Some(ev) = tokio::time::timeout(WAIT, shell.next()).await.unwrap() {
        match ev {
            StreamEvent::Data(d) => out.extend(d),
            StreamEvent::Exit(s) => status = Some(s),
            StreamEvent::Eof | StreamEvent::Ext(..) => {}
        }
        if status.is_some() && out.ends_with(b"\n") {
            break;
        }
    }
    assert_eq!(String::from_utf8_lossy(&out).trim(), "sandboxed-42");
    assert_eq!(status, Some(0));

    // A tunnel from the server to its own SSH port: its banner comes back.
    let mut tunnel = mux.open_stream();
    let chan = tunnel.id();
    let r = mux
        .request(|req| Message::OpenTunnel {
            req,
            chan,
            host: "127.0.0.1".into(),
            port,
            originator: "127.0.0.1".into(),
            originator_port: 0,
        })
        .await
        .unwrap();
    assert_eq!(r, Reply::Done, "{}", log());
    let Some(StreamEvent::Data(banner)) = tokio::time::timeout(WAIT, tunnel.next()).await.unwrap()
    else {
        panic!("no data through the tunnel")
    };
    assert!(banner.starts_with(b"SSH-2.0-"), "{banner:?}");

    drop((shell, tunnel));
    mux.close();
    drop((mux, inbound));
    let status = tokio::time::timeout(WAIT, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "{status:?}");
}
