// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Confining FeroShell's helper processes: the SSH worker and the desktop
//! viewer. Neither needs files, network or other processes: the window
//! hands the worker its transport, signs for it and keeps `known_hosts`,
//! and passes the viewer the desktop server's bytes. So once its runtime exists, all that is left is reading
//! and writing the pipes it already has, memory, threads, timers and
//! random numbers. Everything else is refused by the kernel.
//!
//! Linux: Landlock (no file access, no TCP, no signals or abstract
//! sockets outside the process) and a seccomp-bpf allowlist of system calls.
//! seccomp is required; Landlock is used as far as the kernel has it.
//!
//! macOS: the system sandbox (`sandbox_init`, see `feroshell-seatbelt`)
//! with a profile that denies everything except signals to itself and
//! reading a few CPU facts.
//!
//! Windows: the window starts the process in an AppContainer with no
//! capabilities, a job and mitigation policies (`feroshell-appcontainer`);
//! the process checks that it is in one and refuses to serve otherwise.

use std::process::ExitCode;

pub use feroshell_ipc::Sandbox;

/// Confine this process, unless `off`. Call it once, after the runtime is
/// built and before any I/O: it covers this thread and every thread made
/// after it.
#[must_use]
pub fn apply(off: bool) -> Sandbox {
    if off {
        return Sandbox::Off;
    }
    imp::apply()
}

/// What `--check-sandbox` tries to reach. The window prepares them (a
/// directory holding a file, and a listening port) before starting the
/// process, so each probe is refused by the sandbox and not because there
/// is nothing there. Run by hand, the process prepares its own (not
/// possible on Windows, where it starts sandboxed).
#[derive(Debug, Default)]
pub struct Targets {
    pub dir: Option<std::path::PathBuf>,
    pub port: Option<u16>,
    /// A UDP port of the window: the process sends it a datagram, and the
    /// window reports whether it arrived (it must not).
    pub udp: Option<u16>,
}

/// The file `--check-sandbox` tries to read in [`Targets::dir`].
pub const PROBE_FILE: &str = "probe.txt";

/// `--check-sandbox`: apply the sandbox, then try what it must block and
/// what the process still needs, and print the result. Exit code 0 when
/// everything is as it should be.
pub fn check(rt: &tokio::runtime::Runtime, targets: Targets, who: &str) -> ExitCode {
    println!(
        "FeroShell {who} sandbox ({} {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let dir = targets.dir.unwrap_or_else(|| {
        let d = std::env::temp_dir().join("feroshell-sandbox-probe");
        let _ = std::fs::create_dir_all(&d);
        let _ = std::fs::write(d.join(PROBE_FILE), b"probe");
        d
    });
    let mut _listener = None;
    let port = targets.port.or_else(|| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let port = l.local_addr().ok()?.port();
        _listener = Some(l);
        Some(port)
    });
    let state = apply(false);
    let mut ok = true;
    match &state {
        Sandbox::On { detail } => println!("  sandbox: on ({detail})"),
        Sandbox::Failed { reason } => {
            println!("  sandbox: FAILED: {reason}");
            println!(
                "  Connections are refused; start FeroShell with --no-sandbox to connect anyway."
            );
            return ExitCode::FAILURE;
        }
        Sandbox::Off => unreachable!("not requested"),
        Sandbox::Unsupported => {
            println!("  sandbox: not available on this platform yet");
            return ExitCode::SUCCESS;
        }
    }

    let mut line = |what: &str, blocked: bool, want_blocked: bool| {
        let good = blocked == want_blocked;
        ok &= good;
        let word = if blocked { "blocked" } else { "allowed" };
        let mark = if good { "ok" } else { "WRONG" };
        println!("  {what:<34} {word:<8} {mark}");
    };
    for (what, blocked) in probes::blocked(&dir, port) {
        // An AppContainer may make sockets; without network capabilities
        // the firewall stops their traffic (see "connect over TCP" and
        // the window's UDP line), so here a socket alone is not a failure.
        if cfg!(windows) && !blocked && probes::SOCKET_ONLY.contains(&what) {
            println!("  {what:<34} allowed  ok (no traffic without capabilities)");
            continue;
        }
        line(what, blocked, true);
    }
    if let Some(udp) = targets.udp {
        probes::send_udp(udp);
    }
    // What the process needs must still work.
    let needs = rt.block_on(async {
        let thread = tokio::task::spawn_blocking(|| 6 * 7).await.ok() == Some(42);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let random = probes::random();
        [
            ("start a thread", !thread),
            ("timers", false),
            ("random numbers", !random),
        ]
    });
    for (what, blocked) in needs {
        line(what, blocked, false);
    }
    if ok {
        println!("All checks passed.");
        ExitCode::SUCCESS
    } else {
        println!("Some checks FAILED.");
        ExitCode::FAILURE
    }
}

/// The probes for `--check-sandbox`. Each returns `true` when the action
/// was refused.
mod probes {
    /// Probes that only make a socket, without traffic.
    pub const SOCKET_ONLY: [&str; 2] = ["listen on a TCP port", "open a UDP socket"];

    /// Try to send the window a datagram; whether it arrives, the window
    /// says.
    pub fn send_udp(port: u16) {
        if let Ok(s) = std::net::UdpSocket::bind("127.0.0.1:0") {
            let _ = s.send_to(b"feroshell-sandbox-probe", ("127.0.0.1", port));
        }
    }

    pub fn blocked(dir: &std::path::Path, port: Option<u16>) -> Vec<(&'static str, bool)> {
        let target = ([127, 0, 0, 1], port.unwrap_or(22)).into();
        vec![
            (
                "read a file",
                std::fs::read(dir.join(super::PROBE_FILE)).is_err(),
            ),
            ("list a directory", std::fs::read_dir(dir).is_err()),
            (
                "create a file",
                std::fs::write(dir.join("created.txt"), b"x").is_err(),
            ),
            (
                "listen on a TCP port",
                std::net::TcpListener::bind("127.0.0.1:0").is_err(),
            ),
            (
                "connect over TCP",
                std::net::TcpStream::connect_timeout(
                    &target,
                    std::time::Duration::from_millis(500),
                )
                .is_err(),
            ),
            (
                "open a UDP socket",
                std::net::UdpSocket::bind("127.0.0.1:0").is_err(),
            ),
            ("start a program", start_program()),
        ]
    }

    fn start_program() -> bool {
        let program = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
        let mut cmd = std::process::Command::new(program);
        if cfg!(windows) {
            cmd.args(["/c", "exit"]);
        } else {
            cmd.args(["-c", "exit 0"]);
        }
        !cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Random numbers from the kernel, as the SSH code gets them. std asks
    /// `getrandom` once per thread for its hash keys (and panics when it
    /// cannot get any), so a new thread shows whether it works.
    pub fn random() -> bool {
        std::thread::spawn(|| {
            let _ = std::collections::hash_map::RandomState::new();
        })
        .join()
        .is_ok()
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::BTreeMap;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, LandlockStatus, Ruleset, RulesetAttr, RulesetStatus,
        Scope,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    use super::Sandbox;

    pub fn apply() -> Sandbox {
        // Landlock first: its own system calls are not in the allowlist.
        let landlock = match landlock() {
            Ok(text) => text,
            Err(e) => {
                return Sandbox::Failed {
                    reason: format!("Landlock: {e}"),
                };
            }
        };
        match seccomp() {
            Ok(n) => Sandbox::On {
                detail: format!("seccomp ({n} system calls), {landlock}"),
            },
            Err(e) => Sandbox::Failed {
                reason: format!("seccomp: {e}"),
            },
        }
    }

    /// The newest Landlock this crate knows; older kernels get what they
    /// have.
    const LANDLOCK: ABI = ABI::V6;

    /// No file access of any kind, no TCP, no signals to or abstract
    /// Unix sockets of processes outside this one. Best effort: an older
    /// kernel enforces what it has, and seccomp covers the rest.
    fn landlock() -> Result<String, landlock::RulesetError> {
        let status = Ruleset::default()
            .handle_access(AccessFs::from_all(LANDLOCK))?
            .handle_access(AccessNet::from_all(LANDLOCK))?
            .scope(Scope::from_all(LANDLOCK))?
            .create()?
            .restrict_self()?;
        let abi = match status.landlock {
            LandlockStatus::Available { effective_abi, .. } => Some(effective_abi as i32),
            _ => None,
        };
        Ok(match (status.ruleset, abi) {
            (RulesetStatus::FullyEnforced, Some(abi)) => format!("Landlock ABI {abi}"),
            (RulesetStatus::PartiallyEnforced, Some(abi)) => {
                format!("Landlock ABI {abi} of {}", LANDLOCK as i32)
            }
            (RulesetStatus::NotEnforced, _) | (_, None) => {
                "no Landlock (not in this kernel)".to_owned()
            }
        })
    }

    /// Install the allowlist; returns how many system calls it allows.
    fn seccomp() -> Result<usize, String> {
        let arch = TargetArch::try_from(std::env::consts::ARCH)
            .map_err(|_| format!("not supported on {}", std::env::consts::ARCH))?;
        let rules = rules().map_err(|e| e.to_string())?;
        let n = rules.len();
        let filter = SeccompFilter::new(
            rules,
            // Anything else fails as "not implemented", which libraries
            // handle (glibc falls back from clone3 to clone, for one).
            SeccompAction::Errno(libc::ENOSYS as u32),
            SeccompAction::Allow,
            arch,
        )
        .map_err(|e| e.to_string())?;
        let program = BpfProgram::try_from(filter).map_err(|e| e.to_string())?;
        seccompiler::apply_filter(&program).map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// The system calls a running worker makes (measured with strace over
    /// logins, shells, forwards, SFTP and jump hosts), with conditions
    /// where an argument decides whether it is harmless.
    fn rules() -> Result<BTreeMap<i64, Vec<SeccompRule>>, seccompiler::Error> {
        let any = Vec::new;
        let mut r: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for nr in [
            // The pipes it has, and tokio's event loop.
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_close,
            libc::SYS_fcntl,
            libc::SYS_epoll_ctl,
            libc::SYS_epoll_pwait,
            libc::SYS_epoll_pwait2,
            libc::SYS_ppoll,
            // Memory (mlock: russh keeps key material out of swap).
            libc::SYS_brk,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mremap,
            libc::SYS_mprotect,
            libc::SYS_madvise,
            libc::SYS_mlock,
            libc::SYS_munlock,
            // Threads (clone itself is below) and their bookkeeping.
            libc::SYS_futex,
            libc::SYS_set_robust_list,
            libc::SYS_rseq,
            libc::SYS_gettid,
            libc::SYS_getpid,
            libc::SYS_sched_getaffinity,
            libc::SYS_sched_yield,
            libc::SYS_sigaltstack,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigreturn,
            libc::SYS_restart_syscall,
            libc::SYS_exit,
            libc::SYS_exit_group,
            // Time and randomness.
            libc::SYS_clock_gettime,
            libc::SYS_clock_getres,
            libc::SYS_gettimeofday,
            libc::SYS_clock_nanosleep,
            libc::SYS_nanosleep,
            libc::SYS_getrandom,
        ] {
            r.insert(nr, any());
        }
        #[cfg(target_arch = "x86_64")]
        for nr in [libc::SYS_epoll_wait, libc::SYS_poll] {
            r.insert(nr, any());
        }

        let dword = |arg: u8, op: SeccompCmpOp, value: u64| {
            SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value)
        };
        // New threads only, never new processes. (clone3 passes its flags
        // in memory where seccomp cannot see them, so it is refused and
        // glibc uses clone.)
        #[allow(clippy::cast_sign_loss)]
        let thread = (libc::CLONE_VM | libc::CLONE_THREAD) as u64;
        r.insert(
            libc::SYS_clone,
            vec![SeccompRule::new(vec![dword(
                0,
                SeccompCmpOp::MaskedEq(thread),
                thread,
            )?])?],
        );
        // Naming threads.
        #[allow(clippy::cast_sign_loss)]
        let names = [libc::PR_SET_NAME as u64, libc::PR_GET_NAME as u64];
        r.insert(
            libc::SYS_prctl,
            names
                .iter()
                .map(|&op| SeccompRule::new(vec![dword(0, SeccompCmpOp::Eq, op)?]))
                .collect::<Result<_, _>>()?,
        );
        // Signals to its own threads only (abort raises SIGABRT this way).
        let pid = u64::from(std::process::id());
        r.insert(
            libc::SYS_tgkill,
            vec![SeccompRule::new(vec![dword(0, SeccompCmpOp::Eq, pid)?])?],
        );
        Ok(r)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn the_filter_compiles() {
            let rules = super::rules().unwrap();
            assert!(rules.contains_key(&libc::SYS_read));
            assert!(!rules.contains_key(&libc::SYS_openat));
            assert!(!rules.contains_key(&libc::SYS_socket));
            assert!(!rules.contains_key(&libc::SYS_execve));
            assert!(!rules.contains_key(&libc::SYS_clone3));
            let arch = seccompiler::TargetArch::try_from(std::env::consts::ARCH).unwrap();
            let filter = seccompiler::SeccompFilter::new(
                rules,
                seccompiler::SeccompAction::Errno(libc::ENOSYS as u32),
                seccompiler::SeccompAction::Allow,
                arch,
            )
            .unwrap();
            assert!(
                !seccompiler::BpfProgram::try_from(filter)
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::Sandbox;

    /// Deny everything. A running worker needs no file, network, process,
    /// Mach service or IPC permission: reading and writing descriptors it
    /// already has (its pipes, kqueue) is not checked by the sandbox, nor
    /// are threads, memory, clocks or `getentropy`. What is allowed:
    /// - signals to itself (`abort`);
    /// - reading the CPU count and page and cache sizes, which std and
    ///   tokio ask for when they size things.
    const PROFILE: &std::ffi::CStr = cr#"(version 1)
(deny default)
(allow signal (target self))
(allow sysctl-read
  (sysctl-name "hw.activecpu" "hw.availcpu" "hw.logicalcpu" "hw.logicalcpu_max"
               "hw.ncpu" "hw.physicalcpu" "hw.physicalcpu_max" "hw.pagesize"
               "hw.pagesize_compat" "hw.cachelinesize" "hw.cachelinesize_compat"
               "hw.l1dcachesize" "hw.l2cachesize" "hw.l3cachesize"))
"#;

    pub fn apply() -> Sandbox {
        match feroshell_seatbelt::init(PROFILE) {
            Ok(()) => Sandbox::On {
                detail: "macOS sandbox, deny all".to_owned(),
            },
            Err(e) => Sandbox::Failed {
                reason: format!("sandbox_init: {}", e.trim()),
            },
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::Sandbox;

    /// Windows confines a process when it is created, so the window has
    /// done it; check that it did, and refuse to serve otherwise.
    pub fn apply() -> Sandbox {
        match feroshell_appcontainer::in_app_container() {
            Ok((true, Some(1))) => Sandbox::On {
                detail: "AppContainer, no capabilities, job of one process".to_owned(),
            },
            Ok((true, _)) => Sandbox::Failed {
                reason: "in an AppContainer but not in its job".to_owned(),
            },
            Ok((false, _)) => Sandbox::Failed {
                reason: "not started in an AppContainer (FeroShell starts it in one)".to_owned(),
            },
            Err(e) => Sandbox::Failed {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    use super::Sandbox;

    pub fn apply() -> Sandbox {
        Sandbox::Unsupported
    }
}
