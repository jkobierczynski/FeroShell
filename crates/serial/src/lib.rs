// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A serial console on a port of this computer: `COM3` on Windows,
//! `/dev/ttyUSB0` or `/dev/cu.usbserial-1` elsewhere.
//!
//! The window opens the port itself: the sandboxed SSH worker has no
//! access to devices, and a serial line carries no network traffic to
//! isolate. One thread reads and one writes, so neither waits for the
//! other; a break runs on its own short-lived thread. What the port sends
//! goes to the `output` callback given to [`SerialPort::open`].
//!
//! On Linux and macOS only terminal devices are opened (anything else,
//! `/dev/sda` say, is refused before a byte is written) and the port is
//! locked against other programs that lock it (`flock`, as minicom and
//! screen do). Windows opens COM ports exclusively by itself.
//!
//! The Windows side is ported from FeroSSH.

use std::fmt;

use fero_core::serial::{Flow, LineSettings, Parity, StopBits};

/// What the port sent.
#[derive(Debug)]
pub enum Output {
    /// Bytes from the line.
    Data(Vec<u8>),
    /// The port stopped working (an adapter unplugged): why.
    Closed(String),
}

/// How long a break holds the line low.
pub const BREAK_MS: u64 = 300;

/// Bytes read at a time.
const READ_CHUNK: usize = 16 * 1024;

/// A read waits this long for a first byte before looking again whether
/// the port was closed.
const READ_WAIT_MS: u32 = 500;

/// An open serial port. Closing it (dropping) stops both threads.
pub struct SerialPort {
    inner: imp::Port,
}

impl fmt::Debug for SerialPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SerialPort").finish_non_exhaustive()
    }
}

impl SerialPort {
    /// Opens `port` with `line` and starts reading: every chunk (and, at
    /// the end, why the port stopped) goes to `output`, from the reader
    /// thread; when it returns `false` reading stops. The error says why
    /// the port could not be opened, in words for the user.
    ///
    /// # Errors
    /// No such port, in use, not a serial port, or the line settings are
    /// not possible on it.
    pub fn open(
        port: &str,
        line: &LineSettings,
        output: impl FnMut(Output) -> bool + Send + 'static,
    ) -> Result<Self, String> {
        imp::Port::open(port.trim(), line, output).map(|inner| Self { inner })
    }

    /// Queues bytes for the line.
    pub fn write(&self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            self.inner.write(bytes);
        }
    }

    /// Holds the line in the break state for [`BREAK_MS`]: what a router
    /// or switch takes as "enter ROM monitor", or Linux as SysRq.
    pub fn send_break(&self) {
        self.inner.send_break();
    }
}

/// The serial ports this computer has now, for a form to offer: COM ports
/// on Windows; USB and on-board serial devices (by stable name where
/// there is one) on Linux; `/dev/cu.*` on macOS. Any other port can be
/// typed.
#[must_use]
pub fn list() -> Vec<String> {
    imp::list()
}

#[cfg(unix)]
mod imp {
    #![allow(unsafe_code)]
    // termios, poll, read and write on the descriptor this module opened
    // and owns; each unsafe block says what it relies on.

    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::thread;
    #[cfg(target_os = "linux")]
    use std::time::Duration;

    use super::{BREAK_MS, LineSettings, Output, READ_CHUNK, READ_WAIT_MS};

    pub(super) struct Port {
        fd: Arc<OwnedFd>,
        stop: Arc<AtomicBool>,
        input: Option<Sender<Vec<u8>>>,
    }

    impl Port {
        pub(super) fn open(
            port: &str,
            line: &LineSettings,
            output: impl FnMut(Output) -> bool + Send + 'static,
        ) -> Result<Self, String> {
            if !fero_core::serial::valid_port(port) || !port.starts_with("/dev/") {
                return Err(format!(
                    "{port} is not a serial port here: give its device, such as /dev/ttyUSB0."
                ));
            }
            let flags = super::termios_flags(line).map_err(|e| format!("{port}: {e}"))?;
            let path = CString::new(port).map_err(|_| format!("{port} is not a device path"))?;
            // SAFETY: a NUL-terminated path; the descriptor is owned right
            // after. O_NONBLOCK so a line without carrier does not hang the
            // open; O_NOCTTY so the port never becomes our terminal.
            let raw = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                let e = std::io::Error::last_os_error();
                return Err(match e.raw_os_error() {
                    Some(libc::ENOENT) => {
                        format!("There is no {port} on this computer (is the adapter plugged in?).")
                    }
                    Some(libc::EACCES | libc::EPERM) => format!(
                        "No permission to open {port}. On Linux, add yourself to the group \
                         that owns it (often dialout or uucp) and log in again."
                    ),
                    Some(libc::EBUSY) => format!("{port} is in use by another program."),
                    _ => format!("Could not open {port}: {e}"),
                });
            }
            // SAFETY: `raw` was just opened and is owned by nobody else.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            configure(fd.as_raw_fd(), line, flags).map_err(|e| format!("{port}: {e}"))?;
            let fd = Arc::new(fd);
            let stop = Arc::new(AtomicBool::new(false));
            let (tx, rx) = channel();
            spawn_reader(fd.clone(), stop.clone(), output);
            spawn_writer(fd.clone(), stop.clone(), rx);
            Ok(Self {
                fd,
                stop,
                input: Some(tx),
            })
        }

        pub(super) fn write(&self, bytes: Vec<u8>) {
            if let Some(tx) = &self.input {
                let _ = tx.send(bytes);
            }
        }

        pub(super) fn send_break(&self) {
            let fd = self.fd.clone();
            thread::spawn(move || {
                // SAFETY: the descriptor stays open while `fd` is held.
                // Linux's ioctls hold the line for the time asked; the
                // portable tcsendbreak's length varies by system.
                #[cfg(target_os = "linux")]
                unsafe {
                    if libc::ioctl(fd.as_raw_fd(), libc::TIOCSBRK) == 0 {
                        thread::sleep(Duration::from_millis(BREAK_MS));
                        libc::ioctl(fd.as_raw_fd(), libc::TIOCCBRK);
                    }
                }
                // SAFETY: as above.
                #[cfg(not(target_os = "linux"))]
                unsafe {
                    let _ = BREAK_MS;
                    libc::tcsendbreak(fd.as_raw_fd(), 0);
                }
            });
        }
    }

    impl Drop for Port {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            // The writer ends when its channel closes, the reader within
            // READ_WAIT_MS; the descriptor closes with the last of them.
            self.input = None;
        }
    }

    fn configure(fd: RawFd, line: &LineSettings, f: super::TermiosFlags) -> Result<(), String> {
        // SAFETY: plain call on our descriptor; a lock other programs that
        // use the port also take.
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("in use by another program".into());
        }
        // SAFETY: a zeroed termios is a valid value to fill in.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: our descriptor and a termios to write into. Fails with
        // ENOTTY for anything that is not a terminal: nothing was written
        // to it.
        if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
            return Err("not a serial port (not a terminal device)".into());
        }
        // SAFETY: plain call on a termios we own.
        unsafe { libc::cfmakeraw(&mut t) };
        t.c_cflag &= !(libc::CSIZE | libc::PARENB | libc::PARODD | libc::CSTOPB | libc::CRTSCTS);
        #[cfg(target_os = "linux")]
        {
            t.c_cflag &= !libc::CMSPAR;
        }
        t.c_cflag |= f.cflag | libc::CLOCAL | libc::CREAD;
        t.c_iflag &= !(libc::IXON | libc::IXOFF | libc::IXANY | libc::INPCK);
        t.c_iflag |= f.iflag;
        t.c_cc[libc::VMIN] = 0;
        t.c_cc[libc::VTIME] = 0;
        let speed = speed_constant(line.speed)
            .ok_or_else(|| format!("{} bit/s is not a speed this system offers", line.speed))?;
        // SAFETY: plain calls on a termios we own.
        let (i, o) = unsafe {
            (
                libc::cfsetispeed(&mut t, speed),
                libc::cfsetospeed(&mut t, speed),
            )
        };
        if i != 0 || o != 0 {
            return Err(format!("{} bit/s is not possible", line.speed));
        }
        // SAFETY: our descriptor and a filled-in termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) } != 0 {
            return Err(format!(
                "refused {} {}: {}",
                line.speed,
                line.framing(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: plain calls on our descriptor; drop what an earlier user
        // left, and keep others from opening it (Linux).
        unsafe {
            libc::tcflush(fd, libc::TCIOFLUSH);
            #[cfg(target_os = "linux")]
            libc::ioctl(fd, libc::TIOCEXCL);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn speed_constant(speed: u32) -> Option<libc::speed_t> {
        use libc::*;
        Some(match speed {
            50 => B50,
            75 => B75,
            110 => B110,
            134 => B134,
            150 => B150,
            200 => B200,
            300 => B300,
            600 => B600,
            1200 => B1200,
            1800 => B1800,
            2400 => B2400,
            4800 => B4800,
            9600 => B9600,
            19_200 => B19200,
            38_400 => B38400,
            57_600 => B57600,
            115_200 => B115200,
            230_400 => B230400,
            460_800 => B460800,
            500_000 => B500000,
            576_000 => B576000,
            921_600 => B921600,
            1_000_000 => B1000000,
            1_152_000 => B1152000,
            1_500_000 => B1500000,
            2_000_000 => B2000000,
            2_500_000 => B2500000,
            3_000_000 => B3000000,
            3_500_000 => B3500000,
            4_000_000 => B4000000,
            _ => return None,
        })
    }

    /// The BSDs and macOS take the speed in bits per second.
    #[cfg(not(target_os = "linux"))]
    fn speed_constant(speed: u32) -> Option<libc::speed_t> {
        Some(libc::speed_t::from(speed))
    }

    /// Waits up to `ms` for `events` on `fd`; whether it is ready.
    fn wait(fd: RawFd, events: libc::c_short, ms: u32) -> std::io::Result<bool> {
        let mut p = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let ms = libc::c_int::try_from(ms).unwrap_or(libc::c_int::MAX);
        // SAFETY: one pollfd that lives through the call.
        match unsafe { libc::poll(&mut p, 1, ms) } {
            n if n < 0 => {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
            0 => Ok(false),
            _ if p.revents & (libc::POLLERR | libc::POLLNVAL) != 0 => {
                Err(std::io::Error::other("the port reported an error"))
            }
            _ => Ok(true),
        }
    }

    fn spawn_reader(
        fd: Arc<OwnedFd>,
        stop: Arc<AtomicBool>,
        mut output: impl FnMut(Output) -> bool + Send + 'static,
    ) {
        thread::spawn(move || {
            let raw = fd.as_raw_fd();
            let mut buf = vec![0u8; READ_CHUNK];
            while !stop.load(Ordering::Acquire) {
                match wait(raw, libc::POLLIN, READ_WAIT_MS) {
                    Ok(false) => continue,
                    Ok(true) => {}
                    Err(e) => {
                        output(Output::Closed(e.to_string()));
                        return;
                    }
                }
                // SAFETY: `buf` is valid for its whole length.
                let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
                match n {
                    n if n > 0 => {
                        let n = usize::try_from(n).unwrap_or(0);
                        let data = buf.get(..n).unwrap_or_default().to_vec();
                        if !output(Output::Data(data)) {
                            return;
                        }
                    }
                    // Readable with nothing to read: the device is gone
                    // (a USB adapter pulled out).
                    0 => {
                        output(Output::Closed("the port went away".into()));
                        return;
                    }
                    _ => {
                        let e = std::io::Error::last_os_error();
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) {
                            continue;
                        }
                        if !stop.load(Ordering::Acquire) {
                            output(Output::Closed(e.to_string()));
                        }
                        return;
                    }
                }
            }
        });
    }

    fn spawn_writer(fd: Arc<OwnedFd>, stop: Arc<AtomicBool>, input: Receiver<Vec<u8>>) {
        thread::spawn(move || {
            let raw = fd.as_raw_fd();
            while let Ok(bytes) = input.recv() {
                let mut rest = bytes.as_slice();
                while !rest.is_empty() && !stop.load(Ordering::Acquire) {
                    // SAFETY: `rest` is valid for its whole length.
                    let n = unsafe { libc::write(raw, rest.as_ptr().cast(), rest.len()) };
                    if n > 0 {
                        rest = rest
                            .get(usize::try_from(n).unwrap_or(0)..)
                            .unwrap_or_default();
                        continue;
                    }
                    let e = std::io::Error::last_os_error();
                    match e.kind() {
                        // Flow control holds the line: wait until it may
                        // send again.
                        std::io::ErrorKind::WouldBlock => {
                            if wait(raw, libc::POLLOUT, READ_WAIT_MS).is_err() {
                                return;
                            }
                        }
                        std::io::ErrorKind::Interrupted => {}
                        // A failed write shows as the reader's error.
                        _ => return,
                    }
                }
            }
        });
    }

    pub(super) fn list() -> Vec<String> {
        let mut out = Vec::new();
        #[cfg(target_os = "linux")]
        {
            // Stable names first: the same adapter keeps its name whatever
            // order it was plugged in.
            let mut by_id: Vec<String> = std::fs::read_dir("/dev/serial/by-id")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path().to_string_lossy().into_owned())
                .collect();
            by_id.sort();
            out.extend(by_id);
            let mut devs: Vec<String> = std::fs::read_dir("/dev")
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| {
                    ["ttyUSB", "ttyACM", "ttyAMA", "rfcomm"]
                        .iter()
                        .any(|p| n.starts_with(p))
                })
                .map(|n| format!("/dev/{n}"))
                .collect();
            devs.sort();
            out.extend(devs);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut devs: Vec<String> = std::fs::read_dir("/dev")
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with("cu.") && n != "cu.Bluetooth-Incoming-Port")
                .map(|n| format!("/dev/{n}"))
                .collect();
            devs.sort();
            out.extend(devs);
        }
        out
    }
}

/// The termios bits for line settings (Unix), worked out apart from the
/// port so they can be tested.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TermiosFlags {
    cflag: libc::tcflag_t,
    iflag: libc::tcflag_t,
}

#[cfg(unix)]
fn termios_flags(line: &LineSettings) -> Result<TermiosFlags, String> {
    let mut cflag = match line.data_bits {
        5 => libc::CS5,
        6 => libc::CS6,
        7 => libc::CS7,
        _ => libc::CS8,
    };
    let mut iflag = 0;
    match line.parity {
        Parity::None => {}
        Parity::Even => cflag |= libc::PARENB,
        Parity::Odd => cflag |= libc::PARENB | libc::PARODD,
        #[cfg(target_os = "linux")]
        Parity::Mark => cflag |= libc::PARENB | libc::PARODD | libc::CMSPAR,
        #[cfg(target_os = "linux")]
        Parity::Space => cflag |= libc::PARENB | libc::CMSPAR,
        #[cfg(not(target_os = "linux"))]
        Parity::Mark | Parity::Space => {
            return Err("mark and space parity are only possible on Linux and Windows".into());
        }
    }
    if line.parity != Parity::None {
        iflag |= libc::INPCK;
    }
    // 1.5 stop bits exist only for 5 data bits on Windows; here they are 2.
    if line.stop_bits != StopBits::One {
        cflag |= libc::CSTOPB;
    }
    match line.flow {
        Flow::None => {}
        Flow::XonXoff => iflag |= libc::IXON | libc::IXOFF,
        Flow::RtsCts => cflag |= libc::CRTSCTS,
        Flow::DsrDtr => {
            return Err("DSR/DTR flow control is only possible on Windows; use RTS/CTS".into());
        }
    }
    Ok(TermiosFlags { cflag, iflag })
}

/// DCB flags (the `_bitfield` word) for these line settings, as PuTTY
/// sets them: binary mode, parity checking when there is parity, DTR and
/// RTS raised unless they do handshaking, XON/XOFF in both directions for
/// software flow control.
#[cfg_attr(not(windows), allow(dead_code))]
fn dcb_flags(line: &LineSettings) -> u32 {
    const BINARY: u32 = 1;
    const PARITY: u32 = 1 << 1;
    const OUTX_CTS: u32 = 1 << 2;
    const OUTX_DSR: u32 = 1 << 3;
    const DTR_SHIFT: u32 = 4;
    const TX_CONTINUE_ON_XOFF: u32 = 1 << 7;
    const OUTX: u32 = 1 << 8;
    const INX: u32 = 1 << 9;
    const RTS_SHIFT: u32 = 12;
    const CONTROL_ENABLE: u32 = 1;
    const CONTROL_HANDSHAKE: u32 = 2;
    let mut flags = BINARY | TX_CONTINUE_ON_XOFF;
    if line.parity != Parity::None {
        flags |= PARITY;
    }
    let (dtr, rts) = match line.flow {
        Flow::None => (CONTROL_ENABLE, CONTROL_ENABLE),
        Flow::XonXoff => {
            flags |= OUTX | INX;
            (CONTROL_ENABLE, CONTROL_ENABLE)
        }
        Flow::RtsCts => {
            flags |= OUTX_CTS;
            (CONTROL_ENABLE, CONTROL_HANDSHAKE)
        }
        Flow::DsrDtr => {
            flags |= OUTX_DSR;
            (CONTROL_HANDSHAKE, CONTROL_ENABLE)
        }
    };
    flags | dtr << DTR_SHIFT | rts << RTS_SHIFT
}

/// The DCB's `Parity` and `StopBits` bytes.
#[cfg_attr(not(windows), allow(dead_code))]
fn dcb_framing(line: &LineSettings) -> (u8, u8) {
    let parity = match line.parity {
        Parity::None => 0,
        Parity::Odd => 1,
        Parity::Even => 2,
        Parity::Mark => 3,
        Parity::Space => 4,
    };
    let stop = match line.stop_bits {
        StopBits::One => 0,
        StopBits::OneAndHalf => 1,
        StopBits::Two => 2,
    };
    (parity, stop)
}

#[cfg(windows)]
mod imp {
    #![allow(unsafe_code)]
    // CreateFile, the comm state calls and overlapped I/O are Win32 calls;
    // each unsafe block is a direct call on the handle this module opened
    // and owns, with buffers and OVERLAPPED structures that outlive the
    // I/O.

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::thread;
    use std::time::Duration;

    use windows::Win32::Devices::Communication::{
        COMMTIMEOUTS, ClearCommBreak, DCB, DCB_PARITY, DCB_STOP_BITS, GetCommState, PURGE_RXCLEAR,
        PURGE_TXCLEAR, PurgeComm, SetCommBreak, SetCommState, SetCommTimeouts, SetupComm,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
        ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, HANDLE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, QueryDosDeviceW,
        ReadFile, WriteFile,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Threading::CreateEventW;
    use windows::core::{HSTRING, PCWSTR};

    use super::{BREAK_MS, LineSettings, Output, READ_CHUNK, READ_WAIT_MS, dcb_flags, dcb_framing};

    /// A handle shared by the threads of one port; closed when the last
    /// one lets go.
    struct Shared(HANDLE);
    // SAFETY: a kernel handle is valid process-wide; overlapped reads,
    // writes and comm calls on one handle may come from several threads.
    unsafe impl Send for Shared {}
    // SAFETY: as above; the handle is never changed after it is opened.
    unsafe impl Sync for Shared {}

    impl Drop for Shared {
        fn drop(&mut self) {
            // SAFETY: the last owner closes the handle once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// An event for one thread's OVERLAPPED, closed with it.
    struct Event(HANDLE);

    impl Event {
        fn new() -> windows::core::Result<Self> {
            // SAFETY: a new unnamed manual-reset event.
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map(Self)
        }
    }

    impl Drop for Event {
        fn drop(&mut self) {
            // SAFETY: we own the event.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    pub(super) struct Port {
        handle: Arc<Shared>,
        stop: Arc<AtomicBool>,
        input: Option<Sender<Vec<u8>>>,
    }

    impl Port {
        pub(super) fn open(
            port: &str,
            line: &LineSettings,
            output: impl FnMut(Output) -> bool + Send + 'static,
        ) -> Result<Self, String> {
            let Some(port) = fero_core::serial::com_port(port) else {
                return Err(format!("{port} is not a COM port (COM1 to COM256)."));
            };
            // SAFETY: a valid path; the handle is wrapped right away.
            let opened = unsafe {
                CreateFileW(
                    &HSTRING::from(format!(r"\\.\{port}")),
                    (GENERIC_READ | GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
            };
            let handle = match opened {
                Ok(h) => Arc::new(Shared(h)),
                Err(e)
                    if e.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                        || e.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
                {
                    return Err(format!(
                        "There is no {port} on this PC. Device Manager lists the COM ports \
                         under Ports (COM & LPT); a USB adapter shows there once plugged in."
                    ));
                }
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    return Err(format!(
                        "{port} is in use by another program (or another FeroShell tab)."
                    ));
                }
                Err(e) => return Err(format!("Could not open {port}: {}", e.message())),
            };
            configure(handle.0, line).map_err(|e| {
                format!(
                    "{port} refused {} {} ({}): {}",
                    line.speed,
                    line.framing(),
                    line.flow.label(),
                    e.message()
                )
            })?;
            let stop = Arc::new(AtomicBool::new(false));
            let (in_tx, in_rx) = channel::<Vec<u8>>();
            spawn_reader(handle.clone(), stop.clone(), output);
            spawn_writer(handle.clone(), in_rx);
            Ok(Self {
                handle,
                stop,
                input: Some(in_tx),
            })
        }

        pub(super) fn write(&self, bytes: Vec<u8>) {
            if let Some(tx) = &self.input {
                let _ = tx.send(bytes);
            }
        }

        pub(super) fn send_break(&self) {
            let handle = self.handle.clone();
            thread::spawn(move || {
                // SAFETY: the shared handle stays open while we hold it.
                if unsafe { SetCommBreak(handle.0) }.is_ok() {
                    thread::sleep(Duration::from_millis(BREAK_MS));
                    // SAFETY: as above.
                    let _ = unsafe { ClearCommBreak(handle.0) };
                }
            });
        }
    }

    impl Drop for Port {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            // The writer ends when its channel closes.
            self.input = None;
            // SAFETY: cancels this handle's pending reads and writes, from
            // every thread; they then see `stop` or the closed channel.
            let _ = unsafe { CancelIoEx(self.handle.0, None) };
        }
    }

    fn configure(h: HANDLE, line: &LineSettings) -> windows::core::Result<()> {
        // SAFETY: valid handle; the queue sizes are only advice.
        let _ = unsafe { SetupComm(h, 64 * 1024, 64 * 1024) };
        let mut dcb = DCB {
            DCBlength: u32::try_from(std::mem::size_of::<DCB>()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        // SAFETY: valid handle and a DCB with its length set.
        unsafe { GetCommState(h, &mut dcb)? };
        let (parity, stop) = dcb_framing(line);
        dcb.BaudRate = line.speed;
        dcb.ByteSize = line.data_bits;
        dcb.Parity = DCB_PARITY(parity);
        dcb.StopBits = DCB_STOP_BITS(stop);
        dcb._bitfield = dcb_flags(line);
        dcb.XonChar = 0x11;
        dcb.XoffChar = 0x13;
        dcb.XonLim = 2048;
        dcb.XoffLim = 512;
        // SAFETY: as above.
        unsafe { SetCommState(h, &dcb)? };
        // A read returns as soon as bytes are there, or after READ_WAIT_MS
        // with none; writes wait as long as flow control holds them.
        let timeouts = COMMTIMEOUTS {
            ReadIntervalTimeout: u32::MAX,
            ReadTotalTimeoutMultiplier: u32::MAX,
            ReadTotalTimeoutConstant: READ_WAIT_MS,
            WriteTotalTimeoutMultiplier: 0,
            WriteTotalTimeoutConstant: 0,
        };
        // SAFETY: as above.
        unsafe { SetCommTimeouts(h, &timeouts)? };
        // SAFETY: as above; drops what an earlier user left in the queues.
        let _ = unsafe { PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR) };
        Ok(())
    }

    /// One overlapped read or write, waited for; the bytes moved.
    fn overlapped(
        h: HANDLE,
        event: &Event,
        start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
    ) -> windows::core::Result<u32> {
        let mut ov = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };
        match start(&mut ov) {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {}
            Err(e) => return Err(e),
        }
        let mut n = 0u32;
        // SAFETY: `ov` stays in place until the I/O it started is done,
        // which this waits for.
        unsafe { GetOverlappedResult(h, &ov, &mut n, true)? };
        Ok(n)
    }

    fn spawn_reader(
        handle: Arc<Shared>,
        stop: Arc<AtomicBool>,
        mut output: impl FnMut(Output) -> bool + Send + 'static,
    ) {
        thread::spawn(move || {
            let event = match Event::new() {
                Ok(e) => e,
                Err(e) => {
                    output(Output::Closed(e.message()));
                    return;
                }
            };
            let mut buf = vec![0u8; READ_CHUNK];
            while !stop.load(Ordering::Acquire) {
                // SAFETY: `buf` outlives the read, which `overlapped` waits
                // for.
                let read = overlapped(handle.0, &event, |ov| unsafe {
                    ReadFile(handle.0, Some(&mut buf), None, Some(ov))
                });
                match read {
                    Ok(0) => {}
                    Ok(n) => {
                        let n = usize::try_from(n).unwrap_or(0);
                        let data = buf.get(..n).unwrap_or_default().to_vec();
                        if !output(Output::Data(data)) {
                            return;
                        }
                    }
                    Err(_) if stop.load(Ordering::Acquire) => return,
                    Err(e) => {
                        output(Output::Closed(e.message()));
                        return;
                    }
                }
            }
        });
    }

    fn spawn_writer(handle: Arc<Shared>, input: Receiver<Vec<u8>>) {
        thread::spawn(move || {
            let Ok(event) = Event::new() else {
                return;
            };
            while let Ok(bytes) = input.recv() {
                let mut rest = bytes.as_slice();
                while !rest.is_empty() {
                    // SAFETY: `bytes` outlives the write, which
                    // `overlapped` waits for.
                    let wrote = overlapped(handle.0, &event, |ov| unsafe {
                        WriteFile(handle.0, Some(rest), None, Some(ov))
                    });
                    match wrote {
                        Ok(n) if n > 0 => {
                            rest = rest
                                .get(usize::try_from(n).unwrap_or(0)..)
                                .unwrap_or_default();
                        }
                        // A failed write shows as the reader's error.
                        _ => break,
                    }
                }
            }
        });
    }

    pub(super) fn list() -> Vec<String> {
        let mut buf = vec![0u16; 1024];
        (1..=256)
            .map(|n| format!("COM{n}"))
            .filter(|name| {
                // SAFETY: a valid name and a buffer that lives through the
                // call; only whether the device exists is used.
                let n = unsafe { QueryDosDeviceW(&HSTRING::from(name.as_str()), Some(&mut buf)) };
                n != 0
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dcb_flags_follow_the_flow_control() {
        let mut line = LineSettings::default();
        // Binary, continue on XOFF, DTR and RTS enabled.
        assert_eq!(dcb_flags(&line), 0x1 | 0x80 | 0x10 | 0x1000);
        line.flow = Flow::RtsCts;
        assert_eq!(dcb_flags(&line), 0x1 | 0x80 | 0x4 | 0x10 | 0x2000);
        line.flow = Flow::DsrDtr;
        assert_eq!(dcb_flags(&line), 0x1 | 0x80 | 0x8 | 0x20 | 0x1000);
        line.flow = Flow::XonXoff;
        line.parity = Parity::Even;
        assert_eq!(
            dcb_flags(&line),
            0x1 | 0x2 | 0x80 | 0x100 | 0x200 | 0x10 | 0x1000
        );
    }

    #[test]
    fn dcb_framing_bytes() {
        let mut line = LineSettings::default();
        assert_eq!(dcb_framing(&line), (0, 0));
        assert!(line.set_framing("7O2"));
        assert_eq!(dcb_framing(&line), (1, 2));
        assert!(line.set_framing("8S1.5"));
        assert_eq!(dcb_framing(&line), (4, 1));
    }

    #[cfg(unix)]
    #[test]
    fn termios_bits() {
        let f = termios_flags(&LineSettings::default()).unwrap();
        assert_eq!(
            f,
            TermiosFlags {
                cflag: libc::CS8,
                iflag: 0
            }
        );
        let f = termios_flags(&LineSettings::parse("7E2,rtscts").unwrap()).unwrap();
        assert_eq!(
            f.cflag,
            libc::CS7 | libc::PARENB | libc::CSTOPB | libc::CRTSCTS
        );
        assert_eq!(f.iflag, libc::INPCK);
        let f = termios_flags(&LineSettings::parse("8O1,xonxoff").unwrap()).unwrap();
        assert_eq!(f.cflag, libc::CS8 | libc::PARENB | libc::PARODD);
        assert_eq!(f.iflag, libc::INPCK | libc::IXON | libc::IXOFF);
        assert!(termios_flags(&LineSettings::parse("dsrdtr").unwrap()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_what_is_not_a_serial_port() {
        let e = SerialPort::open("/dev/null", &LineSettings::default(), |_| true).unwrap_err();
        assert!(e.contains("not a serial port"), "{e}");
        let e = SerialPort::open("/dev/ttyNOPE9", &LineSettings::default(), |_| true).unwrap_err();
        assert!(e.contains("There is no"), "{e}");
        let e = SerialPort::open("/etc/passwd", &LineSettings::default(), |_| true).unwrap_err();
        assert!(e.contains("not a serial port"), "{e}");
    }

    /// A pseudo-terminal stands in for a serial port: what is written to
    /// one end comes out of the other, both ways, and break does not fail.
    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn talks_through_a_pty() {
        use std::io::{Read, Write};
        use std::os::fd::FromRawFd;
        let (mut master, mut slave) = (0, 0);
        // SAFETY: two out-parameters; no name, termios or size.
        let r = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(r, 0);
        // SAFETY: just opened, owned here.
        let mut master = unsafe { std::fs::File::from_raw_fd(master) };
        let path = std::fs::read_link(format!("/proc/self/fd/{slave}")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let port = SerialPort::open(
            path.to_str().unwrap(),
            &LineSettings::parse("115200").unwrap(),
            move |o| tx.send(o).is_ok(),
        )
        .unwrap();
        // SAFETY: our own descriptor; the port has its own.
        unsafe { libc::close(slave) };
        port.write(b"hello\r".to_vec());
        let mut got = [0u8; 6];
        master.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello\r");
        master.write_all(b"login: ").unwrap();
        let mut seen = Vec::new();
        while seen.len() < 7 {
            match rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap() {
                Output::Data(d) => seen.extend(d),
                Output::Closed(e) => panic!("{e}"),
            }
        }
        assert_eq!(seen, b"login: ");
        port.send_break();
        // A second open of the same port is refused while this one holds it.
        let e = SerialPort::open(path.to_str().unwrap(), &LineSettings::default(), |_| true)
            .unwrap_err();
        assert!(e.contains("in use") || e.contains("busy"), "{e}");
    }
}
