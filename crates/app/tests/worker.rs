// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The real worker binary, driven over its pipe: it starts, asks the
//! window for its transport (and only that), reports a refused connection
//! in the right form, and exits when the window goes.

use std::process::Stdio;
use std::time::Duration;

use feroshell_ipc::mux::Mux;
use feroshell_ipc::{Connect, ErrorInfo, IoKind, Message, Reply, Sandbox, Side};

/// A worker started as FeroShell starts it: on Windows in its
/// AppContainer (it confines itself elsewhere).
enum Worker {
    #[cfg(not(windows))]
    Plain(tokio::process::Child),
    #[cfg(windows)]
    Contained(feroshell_appcontainer::Process),
}

impl Worker {
    async fn wait(&mut self) -> i64 {
        match self {
            #[cfg(not(windows))]
            Worker::Plain(c) => i64::from(c.wait().await.unwrap().code().unwrap_or(-1)),
            #[cfg(windows)]
            Worker::Contained(p) => i64::from(p.wait().await.unwrap()),
        }
    }
}

type Reader = Box<dyn tokio::io::AsyncRead + Unpin + Send>;
type Writer = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

async fn worker() -> (Worker, Reader, Writer) {
    #[cfg(windows)]
    {
        let c = feroshell_appcontainer::spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_feroshell-worker")),
            &[],
        )
        .await
        .expect("start the worker in its AppContainer");
        (
            Worker::Contained(c.process),
            Box::new(c.stdout),
            Box::new(c.stdin),
        )
    }
    #[cfg(not(windows))]
    {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start the worker");
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        (Worker::Plain(child), Box::new(stdout), Box::new(stdin))
    }
}

#[tokio::test]
async fn the_worker_asks_for_its_transport_and_reports_failure() {
    let (mut child, stdout, stdin) = worker().await;
    let (mux, mut inbound) = Mux::start(Side::Window, stdout, stdin);
    let first = tokio::time::timeout(Duration::from_secs(20), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            first.msg,
            Message::Ready {
                sandbox: Sandbox::On { .. }
            }
        ),
        "{:?}",
        first.msg
    );

    let connect = Connect {
        host: "example.invalid".into(),
        port: 22,
        user: "me".into(),
        allow_rsa_sha2: false,
        keepalive_secs: 30,
        keepalive_max: 3,
        timeout_secs: 10,
        known_hosts: Vec::new(),
    };
    let m = mux.clone();
    let reply =
        tokio::spawn(async move { m.request(|req| Message::Connect { req, connect }).await });

    // The worker cannot reach the network itself: it asks for the transport.
    let ask = tokio::time::timeout(Duration::from_secs(20), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let Message::OpenTransport {
        req, host, port, ..
    } = ask.msg
    else {
        panic!("expected OpenTransport, got {:?}", ask.msg);
    };
    assert_eq!((host.as_str(), port), ("example.invalid", 22));
    assert!(ask.stream.is_some());
    mux.reply(
        req,
        Reply::Error(ErrorInfo::Transient {
            io_kind: IoKind::ConnectionRefused,
            message: "connection refused".into(),
        }),
    )
    .unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(20), reply)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            reply,
            Reply::Error(ErrorInfo::Transient {
                io_kind: IoKind::ConnectionRefused,
                ..
            })
        ),
        "{reply:?}"
    );

    // Closing the pipe ends the worker.
    mux.close();
    drop(mux);
    drop(inbound);
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("the worker exits when the window goes");
    assert_eq!(status, 0);
}

#[tokio::test]
async fn the_worker_refuses_messages_it_may_not_get() {
    use tokio::io::AsyncWriteExt;
    let (mut child, _stdout, mut stdin) = worker().await;
    // `Ready` is the worker's own message: the window may not send it.
    let frame = Message::Ready {
        sandbox: Sandbox::Off,
    }
    .encode()
    .unwrap();
    stdin.write_all(&frame).await.unwrap();
    stdin.flush().await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("the worker stops on a protocol error");
    assert_eq!(status, 0);
}

/// `feroshell --check-sandbox` passes: it starts a worker as for a
/// connection (on Windows in its AppContainer) with something real to
/// reach, and every probe must be refused and every need met.
#[test]
fn the_sandbox_check_passes() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_feroshell"))
        .arg("--check-sandbox")
        .env("FEROSHELL_WORKER", env!("CARGO_BIN_EXE_feroshell-worker"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    println!("{text}");
    let expected = if cfg!(target_os = "linux") {
        "sandbox: on (seccomp"
    } else if cfg!(target_os = "macos") {
        "sandbox: on (macOS sandbox"
    } else {
        "sandbox: on (AppContainer"
    };
    assert!(text.contains(expected), "{text}");
    assert!(text.contains("All checks passed."), "{text}");
    assert!(out.status.success(), "{text}");
}

/// On Windows the worker cannot confine itself: started any other way
/// than in its AppContainer, it says so and serves nothing (and the window
/// would refuse it).
#[cfg(windows)]
#[tokio::test]
async fn an_unconfined_windows_worker_refuses() {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let (_mux, mut inbound) = Mux::start(Side::Window, stdout, stdin);
    let first = tokio::time::timeout(Duration::from_secs(20), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            first.msg,
            Message::Ready {
                sandbox: Sandbox::Failed { .. }
            }
        ),
        "{:?}",
        first.msg
    );
}

/// With `--no-sandbox` the worker says so (and still works).
#[tokio::test]
async fn no_sandbox_is_reported() {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
        .arg("--no-sandbox")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let (_mux, mut inbound) = Mux::start(Side::Window, stdout, stdin);
    let first = tokio::time::timeout(Duration::from_secs(20), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first.msg,
        Message::Ready {
            sandbox: Sandbox::Off
        }
    );
}

/// TEMPORARY (phase 13d diagnosis): which mitigation flags let the
/// worker start in its AppContainer on this Windows.
#[cfg(windows)]
#[tokio::test]
async fn diagnose_windows_mitigations() {
    use tokio::io::AsyncReadExt;
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_feroshell-worker"));
    let mut report = String::new();
    let bits = [12u32, 16, 20, 24, 28, 32, 36, 44, 48, 52, 56, 60];
    let mut sets: Vec<(String, u64)> = vec![("none".into(), 0)];
    for b in bits {
        sets.push((format!("bit {b}"), 1u64 << b));
    }
    sets.push(("all".into(), bits.iter().fold(0, |a, b| a | (1u64 << b))));
    for (name, m) in sets {
        let r = feroshell_appcontainer::spawn_with(exe, &["--check-sandbox"], m).await;
        match r {
            Err(e) => report.push_str(&format!("{name}: spawn error {e}\n")),
            Ok(mut c) => {
                drop(c.stdin);
                let mut out = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(20), c.stdout.read_to_end(&mut out))
                        .await;
                let code = tokio::time::timeout(Duration::from_secs(20), c.process.wait()).await;
                c.process.kill();
                let text = String::from_utf8_lossy(&out);
                let first: Vec<&str> = text.lines().take(12).collect();
                report.push_str(&format!("{name}: exit {code:?} | {}\n", first.join(" | ")));
            }
        }
    }
    panic!("DIAGNOSIS\n{report}");
}
