// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! `openpty`, a new session with the pseudo-terminal as its controlling
//! terminal, and the user's login shell.

// openpty, ioctl, setsid and killpg are libc calls on descriptors and a
// process this module created and owns.
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Sender, channel};

use crate::{ENV, Output, Sink, Spawn};

pub struct Pty {
    master: File,
    input: Option<Sender<Vec<u8>>>,
    pid: libc::pid_t,
    program: String,
}

fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// The user's login shell: `$SHELL`, else the password database, else
/// `/bin/sh`.
fn login_shell() -> String {
    if let Ok(s) = std::env::var("SHELL")
        && s.starts_with('/')
    {
        return s;
    }
    // SAFETY: getpwuid returns a pointer into static storage or null;
    // the shell string is copied out at once, on this thread.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_shell.is_null() {
            let s = CStr::from_ptr((*pw).pw_shell)
                .to_string_lossy()
                .into_owned();
            if s.starts_with('/') {
                return s;
            }
        }
    }
    "/bin/sh".to_owned()
}

impl Pty {
    pub fn spawn(spawn: &Spawn, sink: Sink) -> std::io::Result<Self> {
        let (mut master, mut slave) = (-1, -1);
        let mut ws = winsize(spawn.cols, spawn.rows);
        // SAFETY: out-pointers to locals; null name and termios (the
        // defaults); a winsize that outlives the call.
        let r = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut ws,
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: openpty gave us these two new descriptors.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // The shell must not inherit the master side.
        // SAFETY: a descriptor we own.
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

        let shell = login_shell();
        let mut cmd = Command::new(&shell);
        let program = match &spawn.command {
            Some(c) => {
                cmd.arg("-c").arg(c);
                c.clone()
            }
            None => {
                // A leading dash makes it a login shell, as a terminal
                // window's shell is.
                let name = shell.rsplit('/').next().unwrap_or("sh").to_owned();
                cmd.arg0(format!("-{name}"));
                name
            }
        };
        let home = std::env::var("HOME").ok();
        if let Some(d) = spawn
            .dir
            .as_deref()
            .filter(|d| std::path::Path::new(d).is_dir())
            .or(home.as_deref())
        {
            cmd.current_dir(d);
        }
        for (k, v) in ENV {
            cmd.env(k, v);
        }
        for (k, v) in &spawn.env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: only async-signal-safe calls between fork and exec:
        // a new session, then the terminal on stdin as its controlling
        // terminal.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                #[allow(clippy::useless_conversion)] // the request type differs per platform
                if libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        // The pid fits: it came from fork.
        let pid = libc::pid_t::try_from(child.id()).unwrap_or(-1);

        let master = File::from(master);
        let mut reader = master.try_clone()?;
        let mut writer = master.try_clone()?;
        std::thread::Builder::new()
            .name("pty-read".into())
            .spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        // EIO once the last program on the terminal is gone.
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if !sink(Output::Data(buf.get(..n).unwrap_or_default().to_vec())) {
                                break;
                            }
                        }
                    }
                }
                let how = match child.wait() {
                    Ok(s) => match (s.code(), s.signal()) {
                        (Some(c), _) => format!("exit code {c}"),
                        (None, Some(sig)) => format!("killed by signal {sig}"),
                        _ => "ended".to_owned(),
                    },
                    Err(e) => e.to_string(),
                };
                sink(Output::Exited(how));
            })?;
        let (tx, rx) = channel::<Vec<u8>>();
        std::thread::Builder::new()
            .name("pty-write".into())
            .spawn(move || {
                while let Ok(b) = rx.recv() {
                    if writer.write_all(&b).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            master,
            input: Some(tx),
            pid,
            program,
        })
    }

    pub fn write(&self, bytes: Vec<u8>) {
        if let Some(tx) = &self.input {
            let _ = tx.send(bytes);
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let ws = winsize(cols, rows);
        // SAFETY: our master descriptor and a winsize that outlives the
        // call. A failure leaves the old size.
        #[allow(clippy::useless_conversion)]
        unsafe {
            libc::ioctl(
                self.master.as_raw_fd(),
                libc::TIOCSWINSZ.into(),
                &raw const ws,
            );
        }
    }

    pub fn program(&self) -> &str {
        &self.program
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        self.input = None;
        // A closed terminal window: hang up the shell's session, as the
        // kernel does when the last master closes (the reader thread
        // still holds one).
        if self.pid > 0 {
            // SAFETY: the process group of the session our child leads.
            unsafe { libc::killpg(self.pid, libc::SIGHUP) };
        }
    }
}
