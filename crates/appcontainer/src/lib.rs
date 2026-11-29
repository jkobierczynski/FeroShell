// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Starting the SSH worker in a Windows sandbox, and asking from inside
//! whether it is in one.
//!
//! Windows sandboxes a process at creation (unlike Linux and macOS, where
//! the worker confines itself), so the window starts the worker with:
//! - an **AppContainer** of its own (`FeroShell.SSHWorker`) and **no
//!   capabilities**: no network, no access to the user's files, registry
//!   or other processes; only what is open to all app packages, such as
//!   reading system DLLs;
//! - **no child processes** (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`);
//! - **process mitigation policies**: no win32k system calls, no dynamic
//!   code, no extension point DLLs, no remote, low-integrity or
//!   non-Microsoft DLLs, no non-system fonts, strict handle checks, and
//!   the ASLR, DEP and heap hardening options;
//! - a **job object**: killed when the window closes the job (or exits),
//!   one process only, a memory cap, and no access to the desktop,
//!   clipboard, global atoms or other processes' window handles;
//! - only its two pipe handles inherited (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
//!
//! The pipes are named pipes created by the window, each the only
//! instance and refusing remote clients; the worker gets the client ends
//! already open, so it never opens anything itself.
//!
//! This crate is FFI to the Win32 API through `windows-sys`, so most of it
//! is `unsafe`, each block with its reason. On other systems it is empty.

#[cfg(windows)]
mod imp;

#[cfg(windows)]
pub use imp::{
    Contained, Diag, Process, attach_parent_console, in_app_container, spawn, spawn_with,
};
