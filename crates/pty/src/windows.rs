// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A pseudo console (ConPTY) and `%COMSPEC%`, from FeroSSH's local shell
//! (Apache-2.0, same author).
//!
//! Three threads per shell: one reads the console's output, one writes
//! input to it, and one waits for the process to exit.

// ConPTY, pipes and process creation are Win32 calls; each unsafe block is
// a direct call with handles this module created and owns.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::{ENV, Output, Sink, Spawn};

/// A handle that may move to another thread. Each one is used by exactly
/// one owner, which closes it.
struct OwnedHandle(HANDLE);

// SAFETY: a kernel handle is just a number valid process-wide; ownership
// moves with the value and only the owner uses or closes it.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: we own the handle and close it once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub struct Pty {
    console: HPCON,
    input: Option<Sender<Vec<u8>>>,
    program: String,
}

fn coord(cols: u16, rows: u16) -> COORD {
    let clamp = |v: u16| i16::try_from(v.max(1)).unwrap_or(i16::MAX);
    COORD {
        X: clamp(cols),
        Y: clamp(rows),
    }
}

/// `%COMSPEC%` (quoted if it has spaces), else `cmd.exe`.
fn default_command() -> String {
    match std::env::var("COMSPEC") {
        Ok(c) if c.contains(' ') && !c.starts_with('"') => format!("\"{c}\""),
        Ok(c) => c,
        Err(_) => "cmd.exe".to_owned(),
    }
}

fn io(e: windows::core::Error) -> std::io::Error {
    std::io::Error::other(e.message())
}

impl Pty {
    pub fn spawn(spawn: &Spawn, sink: Sink) -> std::io::Result<Self> {
        let command = spawn.command.clone().unwrap_or_else(default_command);
        let (mut in_read, mut in_write) = (HANDLE::default(), HANDLE::default());
        let (mut out_read, mut out_write) = (HANDLE::default(), HANDLE::default());
        // SAFETY: out-pointers to locals; each handle is wrapped right away.
        unsafe { CreatePipe(&mut in_read, &mut in_write, None, 0) }.map_err(io)?;
        let (in_read, in_write) = (OwnedHandle(in_read), OwnedHandle(in_write));
        // SAFETY: as above.
        unsafe { CreatePipe(&mut out_read, &mut out_write, None, 0) }.map_err(io)?;
        let (out_read, out_write) = (OwnedHandle(out_read), OwnedHandle(out_write));
        // SAFETY: valid pipe handles; the console duplicates them, so ours
        // close when they are dropped.
        let console = unsafe {
            CreatePseudoConsole(coord(spawn.cols, spawn.rows), in_read.0, out_write.0, 0)
        }
        .map_err(io)?;
        drop((in_read, out_write));
        let process = match start_process(&command, spawn, console) {
            Ok(p) => p,
            Err(e) => {
                // SAFETY: the console we just created.
                unsafe { ClosePseudoConsole(console) };
                return Err(e);
            }
        };
        let (in_tx, in_rx) = channel::<Vec<u8>>();
        let s = sink.clone();
        thread::Builder::new()
            .name("pty-read".into())
            .spawn(move || reader(out_read, &s))?;
        thread::Builder::new()
            .name("pty-write".into())
            .spawn(move || writer(in_write, &in_rx))?;
        thread::Builder::new()
            .name("pty-wait".into())
            .spawn(move || waiter(process, &sink))?;
        let program = command
            .trim_matches('"')
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("cmd.exe")
            .to_owned();
        Ok(Self {
            console,
            input: Some(in_tx),
            program,
        })
    }

    pub fn write(&self, bytes: Vec<u8>) {
        if let Some(tx) = &self.input {
            let _ = tx.send(bytes);
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        // SAFETY: our live console. A failure leaves the old size.
        unsafe {
            let _ = ResizePseudoConsole(self.console, coord(cols, rows));
        }
    }

    pub fn program(&self) -> &str {
        &self.program
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        // Stop the writer, then close the console, which ends the child.
        // The reader keeps draining meanwhile, so the close cannot block
        // on a full pipe, and stops once the pipe breaks.
        self.input = None;
        // SAFETY: our console, closed once.
        unsafe { ClosePseudoConsole(self.console) };
    }
}

/// The environment block: this process's, plus the terminal type and
/// `spawn.env`, as `KEY=value\0…\0\0` in UTF-16.
fn environment(spawn: &Spawn) -> Vec<u16> {
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    let extra = ENV
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .chain(spawn.env.iter().cloned());
    for (k, v) in extra {
        vars.retain(|(x, _)| !x.eq_ignore_ascii_case(&k));
        vars.push((k, v));
    }
    vars.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block = Vec::new();
    for (k, v) in vars {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn start_process(command: &str, spawn: &Spawn, console: HPCON) -> std::io::Result<OwnedHandle> {
    let mut size = 0usize;
    // SAFETY: the first call only reports the size the list needs and is
    // expected to fail.
    let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
    let mut list_buf = vec![0u8; size];
    let list = LPPROC_THREAD_ATTRIBUTE_LIST(list_buf.as_mut_ptr().cast());
    // SAFETY: `list_buf` has the size the call asked for and outlives the
    // list, which is deleted below.
    unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }.map_err(io)?;
    let result = (|| {
        // SAFETY: the attribute value is the console handle itself, passed
        // by value as ConPTY expects; `list` is initialised.
        unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                Some(console.0 as *const c_void),
                std::mem::size_of::<HPCON>(),
                None,
                None,
            )
        }
        .map_err(io)?;
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(0);
        // No inherited standard handles: the child's console is the
        // pseudo console.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.lpAttributeList = list;
        let mut cmdline: Vec<u16> = command.encode_utf16().chain([0]).collect();
        let env = environment(spawn);
        let dir = spawn
            .dir
            .as_deref()
            .filter(|d| std::path::Path::new(d).is_dir())
            .map(str::to_owned)
            .or_else(|| std::env::var("USERPROFILE").ok())
            .map(HSTRING::from);
        let cwd = dir.as_ref().map_or(PCWSTR::null(), |h| PCWSTR(h.as_ptr()));
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: a valid, NUL-terminated mutable command line (Windows
        // finds the program on the PATH, after the system folders); the
        // environment block, startup info and attribute list live until
        // the call returns.
        unsafe {
            CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(cmdline.as_mut_ptr())),
                None,
                None,
                false,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                Some(env.as_ptr().cast()),
                cwd,
                &raw const si.StartupInfo,
                &raw mut pi,
            )
        }
        .map_err(io)?;
        drop(OwnedHandle(pi.hThread));
        Ok(OwnedHandle(pi.hProcess))
    })();
    // SAFETY: the list initialised above, deleted once.
    unsafe { DeleteProcThreadAttributeList(list) };
    result
}

fn reader(pipe: OwnedHandle, sink: &Sink) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut read = 0u32;
        // SAFETY: our pipe and a buffer of the length we pass.
        let ok = unsafe { ReadFile(pipe.0, Some(&mut buf), Some(&raw mut read), None) };
        if ok.is_err() || read == 0 {
            break;
        }
        let n = usize::try_from(read).unwrap_or(0);
        if !sink(Output::Data(buf.get(..n).unwrap_or_default().to_vec())) {
            break;
        }
    }
}

fn writer(pipe: OwnedHandle, rx: &Receiver<Vec<u8>>) {
    while let Ok(bytes) = rx.recv() {
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            let mut written = 0u32;
            // SAFETY: our pipe and a valid slice.
            let ok = unsafe { WriteFile(pipe.0, Some(rest), Some(&raw mut written), None) };
            if ok.is_err() || written == 0 {
                return;
            }
            rest = rest
                .get(usize::try_from(written).unwrap_or(0)..)
                .unwrap_or_default();
        }
    }
}

fn waiter(process: OwnedHandle, sink: &Sink) {
    // SAFETY: our process handle.
    if unsafe { WaitForSingleObject(process.0, INFINITE) } != WAIT_OBJECT_0 {
        return;
    }
    let mut code = 0u32;
    // SAFETY: our process handle and an out-pointer to a local.
    let _ = unsafe { GetExitCodeProcess(process.0, &raw mut code) };
    sink(Output::Exited(format!("exit code {code}")));
}
