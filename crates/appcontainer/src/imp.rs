// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The Win32 calls. Every `unsafe` block passes pointers to locals that
//! outlive the call (or null where the API allows it), checks the result,
//! and hands anything Windows allocated to an owner that frees it once.

#![allow(unsafe_code)]

use std::ffi::{OsStr, c_void};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, GetTokenInformation, NO_INHERITANCE,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, TOKEN_QUERY,
    TokenIsAppContainer,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

/// The AppContainer every worker runs in.
const CONTAINER: &str = "FeroShell.SSHWorker";

/// The most memory a worker may use.
const MEMORY_LIMIT: usize = 1 << 30;

/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` (winbase.h).
const CHILD_PROCESS_RESTRICTED: u32 = 1;

/// `PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON` (winnt.h); each policy
/// takes four bits.
const MITIGATIONS: u64 = (1 << 12) // heap terminate on corruption
    | (1 << 16) // bottom-up ASLR
    | (1 << 20) // high-entropy ASLR
    | (1 << 24) // strict handle checks
    | (1 << 28) // no win32k system calls
    | (1 << 32) // no extension point DLLs
    | (1 << 36) // no dynamic code
    | (1 << 44) // only Microsoft-signed DLLs
    | (1 << 48) // only system fonts
    | (1 << 52) // no DLLs from remote shares
    | (1 << 56) // no low-integrity DLLs
    | (1 << 60); // DLLs from System32 first

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn os_error(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn win32_error(what: &str, code: u32) -> io::Error {
    let e = io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX));
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Takes ownership of a handle a Win32 call returned.
fn own(h: HANDLE, what: &str) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(os_error(what));
    }
    // SAFETY: `h` is a valid handle just returned to us, owned by nobody
    // else; the OwnedHandle closes it exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// A SID from `DeriveAppContainerSidFromAppContainerName`, freed on drop.
struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by DeriveAppContainerSidFromAppContainerName,
        // whose documentation says to free it with FreeSid; freed once.
        unsafe { FreeSid(self.0) };
    }
}

/// Memory from `LocalAlloc` (security descriptors, ACLs), freed on drop.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: returned by a Win32 call documented to allocate
            // with LocalAlloc; freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
#[allow(clippy::cast_possible_wrap)]
const ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

/// The container's SID. Windows only starts a process in an AppContainer
/// that is registered (a profile: a folder under
/// `%LOCALAPPDATA%\Packages` and a registry key), so register it the first
/// time; afterwards it already exists.
fn container_sid() -> io::Result<Sid> {
    let name = wide(OsStr::new(CONTAINER));
    let display = wide(OsStr::new("FeroShell SSH worker"));
    let mut sid: PSID = null_mut();
    // SAFETY: the strings are NUL-terminated; no capabilities (null, 0);
    // `sid` receives one pointer.
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            display.as_ptr(),
            null(),
            0,
            &raw mut sid,
        )
    };
    if hr >= 0 && !sid.is_null() {
        return Ok(Sid(sid));
    }
    if hr != ALREADY_EXISTS {
        #[allow(clippy::cast_sign_loss)]
        return Err(io::Error::other(format!(
            "could not register the AppContainer (HRESULT 0x{:08x})",
            hr as u32
        )));
    }
    // SAFETY: `name` is NUL-terminated; `sid` receives one pointer.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid) };
    if hr < 0 || sid.is_null() {
        #[allow(clippy::cast_sign_loss)]
        return Err(io::Error::other(format!(
            "no AppContainer SID (HRESULT 0x{:08x})",
            hr as u32
        )));
    }
    Ok(Sid(sid))
}

/// Let the container read and run the worker program. A program in
/// Program Files is open to all app packages already (and its ACL cannot
/// be changed without admin rights, so a failure here is not fatal); one
/// unpacked in the user's folders is not.
fn grant_exe(exe: &Path, sid: &Sid) -> io::Result<()> {
    let path = wide(exe.as_os_str());
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `path` is NUL-terminated; the out-pointers are valid; owner,
    // group and SACL are not asked for, so their pointers may be null.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(win32_error("reading the worker's permissions", rc));
    }
    // `dacl` points into `sd`, which lives until the end of this function.
    let _sd = Local(sd);
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.0.cast(),
        },
    };
    let mut new: *mut ACL = null_mut();
    // SAFETY: one valid entry whose SID outlives the call; `dacl` is the
    // file's current DACL (or null); `new` receives a LocalAlloc'd ACL.
    let rc = unsafe { SetEntriesInAclW(1, &raw const access, dacl, &raw mut new) };
    if rc != 0 {
        return Err(win32_error("building the worker's permissions", rc));
    }
    let _new = Local(new.cast());
    // SAFETY: `path` is NUL-terminated and `new` a valid ACL; only the
    // DACL is set, so owner, group and SACL may be null.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new,
            null(),
        )
    };
    if rc != 0 {
        return Err(win32_error("setting the worker's permissions", rc));
    }
    Ok(())
}

static PIPES: AtomicU32 = AtomicU32::new(0);

fn pipe_name() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!(
        r"\\.\pipe\feroshell-worker-{}-{}-{nanos:08x}",
        std::process::id(),
        PIPES.fetch_add(1, Ordering::Relaxed)
    )
}

/// One direction: our end (async) and the worker's end (an inheritable
/// handle). `to_worker`: we write, it reads.
fn pipe(to_worker: bool) -> io::Result<(NamedPipeServer, OwnedHandle)> {
    let name = pipe_name();
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .max_instances(1)
        .access_outbound(to_worker)
        .access_inbound(!to_worker)
        .create(&name)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let access = if to_worker {
        GENERIC_READ
    } else {
        GENERIC_WRITE | FILE_READ_ATTRIBUTES
    };
    let path = wide(OsStr::new(&name));
    // SAFETY: `path` is NUL-terminated and `attrs` valid for the call; no
    // template file.
    let h = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            0,
            &raw const attrs,
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    Ok((server, own(h, "opening the worker's pipe")?))
}

/// Our standard error as an inheritable handle, if we have one.
fn inheritable_stderr() -> Option<OwnedHandle> {
    // SAFETY: no arguments beyond a constant; returns a handle we do not
    // own (or null / invalid).
    let h = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut dup: HANDLE = null_mut();
    // SAFETY: duplicating a handle of our own process into our process;
    // `dup` receives the new handle.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h,
            GetCurrentProcess(),
            &raw mut dup,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return None;
    }
    own(dup, "stderr").ok()
}

/// A process attribute list, deleted on drop (before its buffer).
struct Attributes {
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _buf: Vec<u64>,
}

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: asking for the size only (null list), as documented; it
        // fails with ERROR_INSUFFICIENT_BUFFER and sets `size`.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut size) };
        let mut buf = vec![0u64; size.div_ceil(8).max(1)];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
        // SAFETY: `buf` is at least `size` bytes, 8-aligned, and lives as
        // long as `list` (both in Self).
        if unsafe { InitializeProcThreadAttributeList(list, count, 0, &raw mut size) } == 0 {
            return Err(os_error("process attributes"));
        }
        Ok(Self { list, _buf: buf })
    }

    /// # Safety
    /// `value` must point to `size` bytes that stay valid and unchanged
    /// until the process is created.
    unsafe fn set(&self, attribute: u32, value: *const c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list is initialised; the caller keeps `value` alive.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute as usize,
                value,
                size,
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            return Err(os_error("process attribute"));
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`; deleted once, before `_buf` frees.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// A worker started in its sandbox, with our ends of its pipes.
#[derive(Debug)]
pub struct Contained {
    /// We write the worker's standard input.
    pub stdin: NamedPipeServer,
    /// We read the worker's standard output.
    pub stdout: NamedPipeServer,
    pub process: Process,
}

/// The sandboxed worker process and its job. Dropping it closes the job,
/// which kills the worker.
#[derive(Debug)]
pub struct Process {
    process: OwnedHandle,
    job: OwnedHandle,
    id: u32,
}

impl Process {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// End the worker now.
    pub fn kill(&self) {
        // SAFETY: a valid job handle we own.
        unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
    }

    /// Wait for the worker to exit; its exit code.
    ///
    /// # Errors
    /// The handle could not be waited on.
    pub async fn wait(&self) -> io::Result<u32> {
        let h = self.process.try_clone()?;
        tokio::task::spawn_blocking(move || {
            // SAFETY: a valid process handle we own (a duplicate).
            if unsafe { WaitForSingleObject(h.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
                return Err(os_error("waiting for the worker"));
            }
            let mut code = 0u32;
            // SAFETY: as above; `code` receives the exit code.
            if unsafe { GetExitCodeProcess(h.as_raw_handle(), &raw mut code) } == 0 {
                return Err(os_error("the worker's exit code"));
            }
            Ok(code)
        })
        .await
        .map_err(io::Error::other)?
    }
}

/// Start `exe` with `args` (plain options, no quoting needed) in the
/// sandbox described in the crate documentation. Must run inside a tokio
/// runtime (the pipes are registered with it).
///
/// # Errors
/// Any step failing; nothing is left running then.
pub async fn spawn(exe: &Path, args: &[&str]) -> io::Result<Contained> {
    spawn_with(exe, args, Diag::default()).await
}

/// Parts of the sandbox to leave out (diagnosis only).
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Diag {
    pub mitigations: u64,
    pub app_container: bool,
    pub job: bool,
    pub ui_limits: bool,
    pub child_policy: bool,
    pub system_dir: bool,
}

impl Default for Diag {
    fn default() -> Self {
        Self {
            mitigations: MITIGATIONS,
            app_container: true,
            job: true,
            ui_limits: true,
            child_policy: true,
            system_dir: false,
        }
    }
}

/// [`spawn`] with parts left out (diagnosis only).
#[doc(hidden)]
pub async fn spawn_with(exe: &Path, args: &[&str], diag: Diag) -> io::Result<Contained> {
    // One worker start at a time: its pipe ends are inheritable until it
    // has them, and must not end up in another worker.
    static SPAWNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = SPAWNING.lock().await;
    let (stdin, child_in) = pipe(true)?;
    let (stdout, child_out) = pipe(false)?;
    // The worker's ends are open, so these return at once; a pipe must be
    // connected before it can be used.
    stdin.connect().await?;
    stdout.connect().await?;
    // No raw pointers may live across an await (the future must be Send),
    // so the rest happens in one synchronous step.
    let process = create(exe, args, diag, child_in, child_out)?;
    Ok(Contained {
        stdin,
        stdout,
        process,
    })
}

fn create(
    exe: &Path,
    args: &[&str],
    diag: Diag,
    child_in: OwnedHandle,
    child_out: OwnedHandle,
) -> io::Result<Process> {
    let sid = container_sid()?;
    static GRANTED: OnceLock<()> = OnceLock::new();
    if GRANTED.get().is_none() {
        // Not fatal: the program may already be open to app packages.
        let _ = grant_exe(exe, &sid);
        let _ = GRANTED.set(());
    }
    let child_err = inheritable_stderr();

    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut handles: Vec<HANDLE> = vec![child_in.as_raw_handle(), child_out.as_raw_handle()];
    if let Some(e) = &child_err {
        handles.push(e.as_raw_handle());
    }
    let child_policy: u32 = CHILD_PROCESS_RESTRICTED;
    let mitigations: u64 = diag.mitigations;
    let attrs = Attributes::new(4)?;
    // SAFETY: each value is a local declared above `attrs`'s use in
    // CreateProcessW below and not changed until then; sizes match.
    unsafe {
        if diag.app_container {
            attrs.set(
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&raw const caps).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
            )?;
        }
        attrs.set(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            handles.len() * size_of::<HANDLE>(),
        )?;
        if diag.child_policy {
            attrs.set(
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (&raw const child_policy).cast(),
                size_of::<u32>(),
            )?;
        }
        if mitigations != 0 {
            attrs.set(
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                (&raw const mitigations).cast(),
                size_of::<u64>(),
            )?;
        }
    }

    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    info.StartupInfo.hStdInput = child_in.as_raw_handle();
    info.StartupInfo.hStdOutput = child_out.as_raw_handle();
    info.StartupInfo.hStdError = child_err
        .as_ref()
        .map_or(null_mut(), AsRawHandle::as_raw_handle);
    info.lpAttributeList = attrs.list;

    let program = wide(exe.as_os_str());
    let system = wide(OsStr::new(r"C:\Windows\System32"));
    let dir = if diag.system_dir {
        system.as_ptr()
    } else {
        null()
    };
    let mut line = format!("\"{}\"", exe.display());
    for a in args {
        line.push(' ');
        line.push_str(a);
    }
    let mut line = wide(OsStr::new(&line));
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: `program` and `line` are NUL-terminated (`line` mutable, as
    // CreateProcessW requires); `info` is a valid STARTUPINFOEXW with an
    // initialised attribute list whose values are alive; inherited
    // handles are limited to `handles` by the list; environment and
    // directory are inherited (null); `pi` receives the result.
    let ok = unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            // Detached: no console, so Windows starts no console host for
            // it, which the no-child-processes policy would refuse (the
            // worker then dies in DLL initialisation, 0xC0000142).
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
            null(),
            dir,
            (&raw const info).cast(),
            &raw mut pi,
        )
    };
    if ok == 0 {
        return Err(os_error(&format!(
            "starting {} in its AppContainer",
            exe.display()
        )));
    }
    let process = own(pi.hProcess, "the worker process")?;
    let thread = own(pi.hThread, "the worker thread")?;
    drop((child_in, child_out, child_err, attrs));

    if !diag.job {
        // SAFETY: a valid thread handle of the suspended process.
        unsafe { ResumeThread(thread.as_raw_handle()) };
        // SAFETY: no security attributes and no name.
        let job = own(unsafe { CreateJobObjectW(null(), null()) }, "job object")?;
        return Ok(Process {
            process,
            job,
            id: pi.dwProcessId,
        });
    }
    let job = match job_for(&process, diag.ui_limits) {
        Ok(job) => job,
        Err(e) => {
            // SAFETY: a valid process handle we own; it never ran.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return Err(e);
        }
    };
    // SAFETY: a valid thread handle of the suspended process.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let e = os_error("starting the worker");
        // SAFETY: as above.
        unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        return Err(e);
    }
    Ok(Process {
        process,
        job,
        id: pi.dwProcessId,
    })
}

/// A job for the (still suspended) worker: killed with the job, one
/// process, a memory cap, no desktop, clipboard or global atoms.
fn job_for(process: &OwnedHandle, ui_limits: bool) -> io::Result<OwnedHandle> {
    // SAFETY: no security attributes and no name, both allowed to be null.
    let job = own(unsafe { CreateJobObjectW(null(), null()) }, "job object")?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.JobMemoryLimit = MEMORY_LIMIT;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    // SAFETY: a valid job handle; each structure is a local of the stated
    // size matching its information class.
    unsafe {
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        ) == 0
        {
            return Err(os_error("job limits"));
        }
        if ui_limits
            && SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                u32::try_from(size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>()).unwrap_or(0),
            ) == 0
        {
            return Err(os_error("job UI limits"));
        }
        if AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) == 0 {
            return Err(os_error("putting the worker in its job"));
        }
    }
    Ok(job)
}

/// From inside: whether this process runs in an AppContainer, and the
/// process limit of its job (if it is in one with such a limit).
///
/// # Errors
/// The process token could not be read.
pub fn in_app_container() -> io::Result<(bool, Option<u32>)> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo-handle of this process; `token` receives a handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(os_error("reading the process token"));
    }
    let token = own(token, "process token")?;
    let mut is = 0u32;
    let mut len = 0u32;
    // SAFETY: a valid token handle; `is` is the 4-byte DWORD this class
    // returns.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIsAppContainer,
            (&raw mut is).cast(),
            4,
            &raw mut len,
        )
    } == 0
    {
        return Err(os_error("reading the process token"));
    }
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: a null job handle means this process's own job; `limits` is
    // the structure for this class, of the stated size.
    let job = unsafe {
        QueryInformationJobObject(
            null_mut(),
            JobObjectExtendedLimitInformation,
            (&raw mut limits).cast(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
            null_mut(),
        )
    } != 0;
    let processes = (job
        && limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0)
        .then_some(limits.BasicLimitInformation.ActiveProcessLimit);
    Ok((is != 0, processes))
}

/// For `--check-sandbox` from the (windowless) release build: write to the
/// console of the terminal it was started from, if any.
#[must_use]
pub fn attach_parent_console() -> bool {
    // SAFETY: no pointers; fails harmlessly without a parent console.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}

/// The window awaits these on a multi-threaded runtime, so they must be
/// `Send` (checked when this crate is built, not first in the window).
#[allow(dead_code)]
fn _futures_are_send(exe: &'static Path, p: &'static Process) {
    fn send<T: Send>(_: T) {}
    send(spawn(exe, &[]));
    send(p.wait());
}
