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

/// TEMPORARY (phase 13d diagnosis): which part of the sandbox stops the
/// worker from starting on this Windows.
#[cfg(windows)]
#[tokio::test]
async fn diagnose_windows_sandbox() {
    use feroshell_appcontainer::Diag;
    use tokio::io::AsyncReadExt;
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_feroshell-worker"));
    let all = Diag::default();
    let none = Diag {
        mitigations: 0,
        app_container: false,
        job: false,
        ui_limits: false,
        child_policy: false,
        system_dir: false,
    };
    let sets = [
        ("nothing", none),
        ("job only", Diag { job: true, ..none }),
        (
            "job + ui",
            Diag {
                job: true,
                ui_limits: true,
                ..none
            },
        ),
        (
            "child policy only",
            Diag {
                child_policy: true,
                ..none
            },
        ),
        (
            "appcontainer only",
            Diag {
                app_container: true,
                ..none
            },
        ),
        (
            "appcontainer + system dir",
            Diag {
                app_container: true,
                system_dir: true,
                ..none
            },
        ),
        (
            "all but appcontainer",
            Diag {
                app_container: false,
                ..all
            },
        ),
        (
            "all but ui limits",
            Diag {
                ui_limits: false,
                ..all
            },
        ),
        (
            "all + system dir",
            Diag {
                system_dir: true,
                ..all
            },
        ),
        ("all", all),
    ];
    let mut sets: Vec<(String, Diag)> = sets.iter().map(|(n, d)| ((*n).to_owned(), *d)).collect();
    for b in [12u32, 16, 20, 24, 28, 32, 36, 44, 48, 52, 56, 60] {
        sets.push((
            format!("all, mitigation bit {b} only"),
            Diag {
                mitigations: 1u64 << b,
                ..all
            },
        ));
    }
    let mut report = String::new();
    for (name, d) in sets {
        match feroshell_appcontainer::spawn_with(exe, &["--check-sandbox"], d).await {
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
                let lines: Vec<&str> = text.lines().take(12).collect();
                report.push_str(&format!("{name}: exit {code:?} | {}\n", lines.join(" | ")));
            }
        }
    }
    // The worker's imports, to see what loads at start.
    report.push_str(&imports(exe));
    panic!("DIAGNOSIS\n{report}");
}

/// The DLL names in the import table of a PE file (diagnosis only).
#[cfg(windows)]
fn imports(exe: &std::path::Path) -> String {
    let b = std::fs::read(exe).unwrap();
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let pe = u32_at(0x3c);
    let sections = u16_at(pe + 6);
    let opt = pe + 24;
    let opt_size = u16_at(pe + 20);
    let import_rva = u32_at(opt + 120);
    let sec = opt + opt_size;
    let to_off = |rva: usize| {
        (0..sections).find_map(|i| {
            let s = sec + i * 40;
            let (va, size, raw) = (
                u32_at(s + 12),
                u32_at(s + 8).max(u32_at(s + 16)),
                u32_at(s + 20),
            );
            (rva >= va && rva < va + size).then(|| rva - va + raw)
        })
    };
    let mut names = Vec::new();
    if let Some(mut d) = to_off(import_rva) {
        while u32_at(d + 12) != 0 {
            if let Some(n) = to_off(u32_at(d + 12)) {
                let end = b[n..].iter().position(|&c| c == 0).unwrap_or(0);
                names.push(String::from_utf8_lossy(&b[n..n + end]).into_owned());
            }
            d += 20;
        }
    }
    format!("imports: {}\n", names.join(", "))
}
