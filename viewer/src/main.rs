// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! `feroshell-viewer`: the desktop viewer process. FeroShell starts it for
//! a VNC or RDP tab and talks to it over standard input and output (see
//! `feroshell_viewer_proto::pipe`). It is confined like the SSH worker
//! before it reads anything: no files, no network, no other processes.

use std::process::ExitCode;

use feroshell_sandbox as sandbox;

fn main() -> ExitCode {
    let mut no_sandbox = false;
    let mut check_sandbox = false;
    let mut targets = sandbox::Targets::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-sandbox" => no_sandbox = true,
            "--check-sandbox" => check_sandbox = true,
            "--probe-dir" => targets.dir = args.next().map(Into::into),
            "--probe-port" => targets.port = args.next().and_then(|p| p.parse().ok()),
            "--probe-udp" => targets.udp = args.next().and_then(|p| p.parse().ok()),
            "--version" => {
                println!("feroshell-viewer {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            a => {
                eprintln!("feroshell-viewer: unknown option {a} (it is started by FeroShell)");
                return ExitCode::from(2);
            }
        }
    }
    if check_sandbox {
        // The probes' "start a thread" and "timers" checks use a runtime,
        // as the worker's do.
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("feroshell-viewer: {e}");
                return ExitCode::FAILURE;
            }
        };
        return sandbox::check(&rt, targets, "desktop viewer");
    }
    match sandbox::apply(no_sandbox) {
        sandbox::Sandbox::Failed { reason } => {
            // Refuse to decode anything a server sent outside the sandbox.
            let mut out = std::io::stdout().lock();
            let _ = feroshell_viewer::viewer::send(
                &mut out,
                &feroshell_viewer::pipe::FromViewer::Failed(format!(
                    "The desktop viewer could not confine itself: {reason}. \
                     Start FeroShell with --no-sandbox to connect anyway."
                )),
            );
            return ExitCode::FAILURE;
        }
        sandbox::Sandbox::On { .. } | sandbox::Sandbox::Off | sandbox::Sandbox::Unsupported => {}
    }
    match feroshell_viewer::viewer::run(std::io::stdin(), std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("feroshell-viewer: {e}");
            ExitCode::FAILURE
        }
    }
}
