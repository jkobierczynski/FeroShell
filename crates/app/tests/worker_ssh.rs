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
//! On Windows the worker runs in its AppContainer, started as FeroShell
//! starts it, and the test stops after asking which logins the server
//! takes (the agent part needs `ssh-agent` on a Unix socket). Skipped when
//! no `sshd` is found, unless `FEROSHELL_REQUIRE_SSHD=1` (as in CI).

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use feroshell_ipc::mux::StreamEvent;
use feroshell_ipc::mux::{Inbound, Mux};
use feroshell_ipc::{AuthMethod, AuthResult, Connect, Message, Reply, Sandbox, Side, VerifyDns};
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

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    }
}

/// A path as sshd_config wants it.
fn cfg_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn sshd() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &[r"C:\Windows\System32\OpenSSH\sshd.exe"]
    } else {
        &["/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"]
    };
    let found = std::env::var_os("FEROSHELL_TEST_SSHD")
        .map(PathBuf::from)
        .or_else(|| candidates.iter().map(PathBuf::from).find(|p| p.exists()));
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
    .map(|d| d.join(exe(name)))
    .find(|p| p.exists())
    .unwrap_or_else(|| PathBuf::from(exe(name)))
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
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nHostKey {d}/host2\n\
                 AuthorizedKeysFile {d}/user.pub\nPidFile {d}/sshd.pid\nStrictModes no\n\
                 {pam}PubkeyAuthentication yes\nPasswordAuthentication no\n\
                 KbdInteractiveAuthentication no\nAllowTcpForwarding yes\nLogLevel VERBOSE\n\
                 {x11}",
                d = cfg_path(d),
                pam = if cfg!(windows) { "" } else { "UsePAM no\n" },
                x11 = xauth().map_or(String::new(), |x| {
                    format!("X11Forwarding yes\nXAuthLocation {}\n", x.display())
                }),
            ),
        )
        .unwrap();
        let log = d.join("sshd.log");
        let mut child = Kill(
            Command::new(sshd)
                .args(["-D", "-e", "-f"])
                .arg(cfg_path(&config))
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
    for (name, kind) in [("host", "ed25519"), ("host2", "ecdsa"), ("user", "ed25519")] {
        run(Command::new(tool(&sshd, "ssh-keygen"))
            .args(["-q", "-t", kind, "-N", "", "-C", name, "-f"])
            .arg(d.0.join(name)));
    }
    let (_sshd, port, log) = start_sshd(&sshd, &d.0);
    let log = || std::fs::read_to_string(&log).unwrap_or_default();

    #[cfg(unix)]
    let (sock, _agent) = agent(&sshd, &d.0);

    #[cfg(unix)]
    let (mut child, stdout, stdin) = {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        (child, stdout, stdin)
    };
    #[cfg(windows)]
    let (child, stdout, stdin) = {
        let c =
            feroshell_appcontainer::spawn(Path::new(env!("CARGO_BIN_EXE_feroshell-worker")), &[])
                .await
                .unwrap();
        (c.process, c.stdout, c.stdin)
    };
    let (mux, mut inbound) = Mux::start(Side::Window, stdout, stdin);
    let ready = next(&mut inbound).await.msg;
    assert!(
        matches!(
            ready,
            Message::Ready {
                sandbox: Sandbox::On { .. }
            }
        ),
        "{ready:?}"
    );

    // Connect: the worker asks for the transport, then about the host key.
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .expect("USER or USERNAME");
    let connect = Connect {
        host: "127.0.0.1".into(),
        port,
        user,
        allow_rsa_sha2: false,
        legacy: false,
        keepalive_secs: 30,
        keepalive_max: 3,
        timeout_secs: 20,
        known_hosts: Vec::new(),
        update_host_keys: true,
        verify_dns: VerifyDns::No,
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

    // Which logins the server takes: public key only.
    let r = mux.request(|req| Message::AuthNone { req }).await.unwrap();
    let Reply::Auth(AuthResult::Failure { remaining, .. }) = &r else {
        panic!("auth none: {r:?}\n{}", log())
    };
    assert!(remaining.contains(&AuthMethod::PublicKey), "{remaining:?}");

    #[cfg(unix)]
    agent_shell_tunnel(&mux, &mut inbound, &sock, port, &log).await;

    #[cfg(unix)]
    if xauth().is_some() {
        x11_channel(&mux, &mut inbound).await;
    } else {
        eprintln!("no xauth on this machine: the X11 step is skipped");
    }

    mux.close();
    drop((mux, inbound));
    #[cfg(unix)]
    let status = tokio::time::timeout(WAIT, child.wait())
        .await
        .unwrap()
        .unwrap()
        .code();
    #[cfg(windows)]
    let status = tokio::time::timeout(WAIT, child.wait())
        .await
        .unwrap()
        .ok()
        .and_then(|c| i32::try_from(c).ok());
    assert_eq!(status, Some(0));
}

/// A real agent holding the user key, which the "window" serves.
#[cfg(unix)]
fn agent(sshd: &Path, d: &Path) -> (PathBuf, Kill) {
    let sock = d.join("agent.sock");
    let agent = Kill(
        Command::new(tool(sshd, "ssh-agent"))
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
    run(Command::new(tool(sshd, "ssh-add"))
        .env("SSH_AUTH_SOCK", &sock)
        .arg(d.join("user")));
    (sock, agent)
}

/// The rest, on Unix: agent login, a command, a tunnel.
#[cfg(unix)]
async fn agent_shell_tunnel(
    mux: &Mux,
    inbound: &mut mpsc::UnboundedReceiver<Inbound>,
    sock: &Path,
    port: u16,
    log: &dyn Fn() -> String,
) {
    // Log in with the agent; the worker reaches it through the window.
    let m = mux.clone();
    let mut auth = tokio::spawn(async move { m.request(|req| Message::AuthAgent { req }).await });
    let auth = loop {
        tokio::select! {
            r = &mut auth => break r.unwrap().unwrap(),
            Inbound { msg, stream } = next(inbound) => match msg {
                Message::OpenAgent { .. } => {
                    let mut agent = tokio::net::UnixStream::connect(sock).await.unwrap();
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

    // After the login the server lists its host keys: the ECDSA one, which
    // known_hosts lacks, is proposed (proven), and nothing is removed.
    let update = loop {
        match next(inbound).await.msg {
            Message::HostKeysUpdate { added, removed } => break (added, removed),
            Message::KnownHostsWrite { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(update.0.len(), 1, "{update:?}");
    assert!(
        update.0[0].starts_with("ecdsa-sha2-nistp256 "),
        "{update:?}"
    );
    assert!(update.1.is_empty(), "{update:?}");

    // A command, its output and exit status.
    let mut shell = mux.open_stream();
    let chan = shell.id();
    let r = mux
        .request(|req| Message::OpenShell {
            req,
            chan,
            command: Some("echo sandboxed-$((6*7))".into()),
            pty: None,
            agent: false,
            x11: None,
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

    // Agent forwarding: the server's agent channel reaches the window
    // unread, as a stream of its own; the window answers it.
    let mut shell = mux.open_stream();
    let chan = shell.id();
    let m = mux.clone();
    let mut open = tokio::spawn(async move {
        m.request(|req| Message::OpenShell {
            req,
            chan,
            command: Some("ssh-add -l; echo rc=$?".into()),
            pty: None,
            agent: true,
            x11: None,
        })
        .await
    });
    let mut opened = false;
    let mut answered = false;
    let mut out = Vec::new();
    while !(answered && opened && String::from_utf8_lossy(&out).contains("rc=")) {
        tokio::select! {
            r = &mut open, if !opened => {
                assert_eq!(r.unwrap().unwrap(), Reply::Done);
                opened = true;
            }
            Inbound { msg, stream } = next(inbound) => {
                let Message::AgentChannel { .. } = msg else { panic!("unexpected {msg:?}") };
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let mut io = stream.unwrap().into_io();
                let mut len = [0u8; 4];
                io.read_exact(&mut len).await.unwrap();
                let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
                io.read_exact(&mut req).await.unwrap();
                assert_eq!(req, [11], "a request for identities");
                io.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]).await.unwrap();
                io.flush().await.unwrap();
                answered = true;
            }
            ev = tokio::time::timeout(WAIT, shell.next()), if opened => {
                if let Some(StreamEvent::Data(d)) = ev.unwrap() {
                    out.extend(d);
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("no identities") && text.contains("rc=1"),
        "{text}"
    );

    socks_remote_forward(mux, inbound, port, log).await;
}

/// `-R port`: the server listens, the worker reads each connection's SOCKS
/// request and the window gets it with its target.
#[cfg(unix)]
async fn socks_remote_forward(
    mux: &Mux,
    inbound: &mut mpsc::UnboundedReceiver<Inbound>,
    port: u16,
    log: &dyn Fn() -> String,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let r = mux
        .request(|req| Message::RemoteForward {
            req,
            fwd: 7,
            address: "127.0.0.1".into(),
            port: 0,
            socks: true,
        })
        .await
        .unwrap();
    let Reply::Port(listen) = r else {
        panic!("remote forward: {r:?}\n{}", log())
    };
    assert_ne!(listen, 0);

    // A SOCKS5 client on the server side, asking for the server's SSH port.
    let client = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", listen))
            .await
            .unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut hello = [0u8; 2];
        s.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 0]);
        let mut connect = vec![5, 1, 0, 3, 9];
        connect.extend(b"127.0.0.1");
        connect.extend(port.to_be_bytes());
        s.write_all(&connect).await.unwrap();
        let mut head = [0u8; 10];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(head[..2], [5, 0], "SOCKS reply {head:?}");
        let mut banner = [0u8; 8];
        s.read_exact(&mut banner).await.unwrap();
        banner
    });

    // The window: the connection arrives with its target, which it reaches.
    let Inbound { msg, stream } = next(inbound).await;
    let Message::Incoming { fwd, target, .. } = msg else {
        panic!("unexpected {msg:?}")
    };
    assert_eq!(fwd, 7);
    assert_eq!(target, Some(("127.0.0.1".into(), port)));
    let mut io = stream.unwrap().into_io();
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    io.write_u8(1).await.unwrap();
    tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut io, &mut tcp).await;
    });
    let banner = tokio::time::timeout(WAIT, client).await.unwrap().unwrap();
    assert_eq!(&banner, b"SSH-2.0-");

    let r = mux
        .request(|req| Message::CancelRemoteForward { req, fwd: 7 })
        .await
        .unwrap();
    assert_eq!(r, Reply::Done, "{}", log());
}

/// `xauth`, which sshd needs for X11 forwarding.
fn xauth() -> Option<PathBuf> {
    ["/usr/bin/xauth", "/opt/X11/bin/xauth", "/usr/X11/bin/xauth"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

/// X11 forwarding: the server gets our cookie for its DISPLAY, and an X
/// client there reaches the window as an X11 channel with that cookie (the
/// window would swap in the real one; here the test reads the setup).
#[cfg(unix)]
async fn x11_channel(mux: &Mux, inbound: &mut mpsc::UnboundedReceiver<Inbound>) {
    use tokio::io::AsyncReadExt as _;
    let cookie = [b'A'; 16];
    let mut shell = mux.open_stream();
    let chan = shell.id();
    // A tiny X client in bash: connect to the display sshd made and send a
    // connection setup with the cookie (little-endian, X11.0).
    let command = r#"xauth list "$DISPLAY"; bash -c 'n=${DISPLAY#*:}; n=${n%.*}; exec 3<>/dev/tcp/127.0.0.1/$((6000+n)); printf "l\000\013\000\000\000\022\000\020\000\000\000MIT-MAGIC-COOKIE-1\000\000AAAAAAAAAAAAAAAA" >&3; sleep 2'; echo x11-done"#
        .to_owned();
    let m = mux.clone();
    let mut open = tokio::spawn(async move {
        m.request(|req| Message::OpenShell {
            req,
            chan,
            command: Some(command),
            pty: None,
            agent: false,
            x11: Some(feroshell_ipc::X11Auth {
                cookie: cookie.to_vec(),
                screen: 0,
            }),
        })
        .await
    });
    let (mut opened, mut setup, mut out) = (false, None, Vec::new());
    while !(opened && setup.is_some() && String::from_utf8_lossy(&out).contains("x11-done")) {
        tokio::select! {
            r = &mut open, if !opened => {
                assert_eq!(r.unwrap().unwrap(), Reply::Done);
                opened = true;
            }
            Inbound { msg, stream } = next(inbound) => {
                let Message::X11Channel { .. } = msg else { panic!("unexpected {msg:?}") };
                let mut io = stream.expect("the X11 channel's stream").into_io();
                let mut buf = vec![0u8; 48];
                tokio::time::timeout(WAIT, io.read_exact(&mut buf)).await.unwrap().unwrap();
                setup = Some(buf);
            }
            ev = tokio::time::timeout(WAIT, shell.next()), if opened => {
                match ev.unwrap() {
                    Some(StreamEvent::Data(d) | StreamEvent::Ext(_, d)) => out.extend(d),
                    Some(_) => {}
                    None => break,
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&out);
    // The server's xauth holds our cookie for the display it made.
    assert!(text.contains(&"41".repeat(16)), "{text}");
    let setup = setup.expect("an X11 channel");
    assert_eq!(&setup[..12], b"l\0\x0b\0\0\0\x12\0\x10\0\0\0");
    assert_eq!(&setup[12..30], b"MIT-MAGIC-COOKIE-1");
    assert_eq!(&setup[32..], &cookie);
}
