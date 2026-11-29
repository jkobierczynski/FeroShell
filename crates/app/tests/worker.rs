// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The real worker binary, driven over its pipe: it starts, asks the
//! window for its transport (and only that), reports a refused connection
//! in the right form, and exits when the window goes.

use std::process::Stdio;
use std::time::Duration;

use feroshell_ipc::mux::Mux;
use feroshell_ipc::{Connect, ErrorInfo, IoKind, Message, Reply, Sandbox, Side};

fn worker() -> tokio::process::Child {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("start the worker")
}

#[tokio::test]
async fn the_worker_asks_for_its_transport_and_reports_failure() {
    let mut child = worker();
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (mux, mut inbound) = Mux::start(Side::Window, stdout, stdin);
    let first = tokio::time::timeout(Duration::from_secs(20), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            first.msg,
            Message::Ready {
                sandbox: Sandbox::On { .. } | Sandbox::Unsupported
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
        .expect("the worker exits when the window goes")
        .unwrap();
    assert!(status.success(), "{status:?}");
}

#[tokio::test]
async fn the_worker_refuses_messages_it_may_not_get() {
    use tokio::io::AsyncWriteExt;
    let mut child = worker();
    let mut stdin = child.stdin.take().unwrap();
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
        .expect("the worker stops on a protocol error")
        .unwrap();
    assert!(status.success(), "{status:?}");
}

/// `--check-sandbox` passes here (Linux CI runs it with and without
/// Landlock, macOS with its sandbox; Windows says there is none yet).
#[test]
fn the_sandbox_check_passes() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_feroshell-worker"))
        .arg("--check-sandbox")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    println!("{text}");
    assert!(out.status.success(), "{text}");
    if cfg!(target_os = "linux") {
        assert!(text.contains("sandbox: on (seccomp"), "{text}");
    }
    if cfg!(target_os = "macos") {
        assert!(text.contains("sandbox: on (macOS sandbox"), "{text}");
    }
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        assert!(text.contains("All checks passed."), "{text}");
    }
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
