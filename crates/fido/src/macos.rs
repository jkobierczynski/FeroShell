// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! USB security keys on macOS, through IOKit's HID manager.
//!
//! Finds HID devices of the FIDO usage page (`0xF1D0`) on USB, opens them,
//! and moves 64-byte CTAPHID reports: out with `IOHIDDeviceSetReport`, in
//! through an input report callback that runs while [`Transport::read`]
//! spins the current thread's run loop in a mode of its own. This is how
//! libfido2's `hid_osx.c` does it.

// FFI to IOKit and CoreFoundation: the calls, the callbacks IOKit makes,
// and sending the handle between threads. Each `unsafe` block says why it
// is sound.
#![allow(unsafe_code)]

use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::{CStr, c_char, c_void};
use std::io::{Error as IoError, ErrorKind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use core_foundation_sys::base::{
    CFAllocatorRef, CFGetTypeID, CFIndex, CFRelease, CFRetain, CFTypeRef, kCFAllocatorDefault,
};
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::number::{CFNumberGetTypeID, CFNumberGetValue, kCFNumberSInt32Type};
use core_foundation_sys::runloop::{CFRunLoopGetCurrent, CFRunLoopRef, CFRunLoopRunInMode};
use core_foundation_sys::set::{CFSetGetCount, CFSetGetValues, CFSetRef};
use core_foundation_sys::string::{
    CFStringCreateWithCString, CFStringGetCString, CFStringGetTypeID, CFStringRef,
    kCFStringEncodingUTF8,
};

use crate::ctaphid::{REPORT, Transport};
use crate::{Device, Error, Result};

type IOHIDManagerRef = *mut c_void;
type IOHIDDeviceRef = *mut c_void;
type IOReturn = i32;
type IOHIDReportCallback = unsafe extern "C" fn(
    context: *mut c_void,
    result: IOReturn,
    sender: *mut c_void,
    report_type: u32,
    report_id: u32,
    report: *mut u8,
    length: CFIndex,
);
type IOHIDCallback =
    unsafe extern "C" fn(context: *mut c_void, result: IOReturn, sender: *mut c_void);

const K_IO_RETURN_SUCCESS: IOReturn = 0;
const K_IOHID_OPTIONS_TYPE_NONE: u32 = 0;
const K_IOHID_OPTIONS_TYPE_SEIZE_DEVICE: u32 = 1;
const K_IOHID_REPORT_TYPE_INPUT: u32 = 0;
const K_IOHID_REPORT_TYPE_OUTPUT: u32 = 1;
const FIDO_USAGE_PAGE: i32 = 0xF1D0;
const FIDO_USAGE_CTAPHID: i32 = 0x01;

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOHIDManagerCreate(allocator: CFAllocatorRef, options: u32) -> IOHIDManagerRef;
    fn IOHIDManagerSetDeviceMatching(manager: IOHIDManagerRef, matching: CFDictionaryRef);
    fn IOHIDManagerCopyDevices(manager: IOHIDManagerRef) -> CFSetRef;
    fn IOHIDDeviceGetProperty(device: IOHIDDeviceRef, key: CFStringRef) -> CFTypeRef;
    fn IOHIDDeviceOpen(device: IOHIDDeviceRef, options: u32) -> IOReturn;
    fn IOHIDDeviceClose(device: IOHIDDeviceRef, options: u32) -> IOReturn;
    fn IOHIDDeviceSetReport(
        device: IOHIDDeviceRef,
        report_type: u32,
        report_id: CFIndex,
        report: *const u8,
        length: CFIndex,
    ) -> IOReturn;
    fn IOHIDDeviceRegisterInputReportCallback(
        device: IOHIDDeviceRef,
        report: *mut u8,
        length: CFIndex,
        callback: Option<IOHIDReportCallback>,
        context: *mut c_void,
    );
    fn IOHIDDeviceRegisterRemovalCallback(
        device: IOHIDDeviceRef,
        callback: Option<IOHIDCallback>,
        context: *mut c_void,
    );
    fn IOHIDDeviceScheduleWithRunLoop(
        device: IOHIDDeviceRef,
        run_loop: CFRunLoopRef,
        mode: CFStringRef,
    );
    fn IOHIDDeviceUnscheduleFromRunLoop(
        device: IOHIDDeviceRef,
        run_loop: CFRunLoopRef,
        mode: CFStringRef,
    );
}

/// A CoreFoundation object we own one reference to.
struct Owned(CFTypeRef);

impl Owned {
    /// # Safety
    /// `p` is null or a CF object whose reference the caller hands over.
    unsafe fn new(p: CFTypeRef) -> Option<Self> {
        (!p.is_null()).then_some(Self(p))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: we hold one reference (see `new`), released once.
        unsafe { CFRelease(self.0) };
    }
}

/// A CFString of `s`.
fn cf_string(s: &CStr) -> Result<Owned> {
    // SAFETY: `s` is NUL-terminated; the Create rule hands us the reference.
    unsafe {
        Owned::new(
            CFStringCreateWithCString(kCFAllocatorDefault, s.as_ptr(), kCFStringEncodingUTF8)
                .cast(),
        )
    }
    .ok_or(Error::Protocol("CoreFoundation could not make a string"))
}

/// A number property of `dev`.
///
/// # Safety
/// `dev` is a live IOHIDDevice.
unsafe fn int_property(dev: IOHIDDeviceRef, key: &CStr) -> Option<i32> {
    let key = cf_string(key).ok()?;
    // SAFETY: `dev` is live (caller) and `key` a CFString; the Get rule:
    // the result is not ours and lives as long as the device.
    let v = unsafe { IOHIDDeviceGetProperty(dev, key.0.cast()) };
    // SAFETY: `v` is a CF object (checked non-null), so its type can be read.
    if v.is_null() || unsafe { CFGetTypeID(v) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out = 0i32;
    // SAFETY: `v` is a CFNumber; `out` has room for a 32-bit integer.
    unsafe { CFNumberGetValue(v.cast(), kCFNumberSInt32Type, (&raw mut out).cast()) }.then_some(out)
}

/// A string property of `dev`.
///
/// # Safety
/// `dev` is a live IOHIDDevice.
unsafe fn string_property(dev: IOHIDDeviceRef, key: &CStr) -> Option<String> {
    let key = cf_string(key).ok()?;
    // SAFETY: as in `int_property`.
    let v = unsafe { IOHIDDeviceGetProperty(dev, key.0.cast()) };
    // SAFETY: as in `int_property`.
    if v.is_null() || unsafe { CFGetTypeID(v) != CFStringGetTypeID() } {
        return None;
    }
    let mut buf = [0 as c_char; 256];
    // SAFETY: `v` is a CFString; `buf` has the length we pass, and on
    // success holds a NUL-terminated string.
    let ok = unsafe {
        CFStringGetCString(
            v.cast(),
            buf.as_mut_ptr(),
            buf.len() as CFIndex,
            kCFStringEncodingUTF8,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: CFStringGetCString succeeded, so `buf` is NUL-terminated.
    Some(
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// What the input report callback fills.
struct Shared {
    reports: Mutex<VecDeque<[u8; REPORT]>>,
    removed: AtomicBool,
}

unsafe extern "C" fn on_report(
    context: *mut c_void,
    result: IOReturn,
    _sender: *mut c_void,
    report_type: u32,
    report_id: u32,
    report: *mut u8,
    length: CFIndex,
) {
    if result != K_IO_RETURN_SUCCESS
        || report_type != K_IOHID_REPORT_TYPE_INPUT
        || report_id != 0
        || length != REPORT as CFIndex
        || report.is_null()
    {
        return;
    }
    // SAFETY: `context` is the `Shared` registered in `Hid::open`, which
    // outlives the registration (it is undone in `Drop` before `Shared`
    // goes).
    let shared = unsafe { &*context.cast::<Shared>() };
    let mut r = [0u8; REPORT];
    // SAFETY: IOKit passes `length` (== REPORT) readable bytes at `report`.
    r.copy_from_slice(unsafe { std::slice::from_raw_parts(report, REPORT) });
    if let Ok(mut q) = shared.reports.lock() {
        // A key never sends many; drop the oldest if something floods.
        if q.len() >= 64 {
            q.pop_front();
        }
        q.push_back(r);
    }
}

unsafe extern "C" fn on_removal(context: *mut c_void, _result: IOReturn, _sender: *mut c_void) {
    // SAFETY: as in `on_report`.
    let shared = unsafe { &*context.cast::<Shared>() };
    shared.removed.store(true, Ordering::SeqCst);
}

/// One open security key.
pub struct Hid {
    device: IOHIDDeviceRef,
    /// The run loop mode reads run in (unique to this handle).
    mode: Owned,
    shared: Box<Shared>,
    /// Where IOKit writes each report before calling back; only IOKit
    /// touches it, and only while `read` runs the run loop.
    buffer: Box<UnsafeCell<[u8; REPORT]>>,
}

// SAFETY: IOHIDDevice and CFString are thread-safe CoreFoundation objects.
// The device is only scheduled on a run loop during `read`, on the calling
// thread, and unscheduled before `read` returns, so moving the handle to
// another thread between calls leaves nothing behind on the old one.
unsafe impl Send for Hid {}

impl Hid {
    /// # Safety
    /// `device` is a live IOHIDDevice.
    unsafe fn open(device: IOHIDDeviceRef) -> std::io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let mode = std::ffi::CString::new(format!(
            "feroshell-fido-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
        .map_err(|_| IoError::other("bad run loop mode"))?;
        let mode = cf_string(&mode).map_err(|e| IoError::other(e.to_string()))?;
        // SAFETY: `device` is live (caller). Seizing keeps other programs
        // from reading our answers meanwhile, as libfido2 does.
        let r = unsafe { IOHIDDeviceOpen(device, K_IOHID_OPTIONS_TYPE_SEIZE_DEVICE) };
        if r != K_IO_RETURN_SUCCESS {
            return Err(IoError::new(
                ErrorKind::PermissionDenied,
                format!(
                    "macOS would not open the security key (IOReturn {:#x})",
                    r.cast_unsigned()
                ),
            ));
        }
        // SAFETY: `device` is live; we keep our own reference until Drop.
        unsafe { CFRetain(device.cast_const()) };
        let shared = Box::new(Shared {
            reports: Mutex::new(VecDeque::new()),
            removed: AtomicBool::new(false),
        });
        let buffer = Box::new(UnsafeCell::new([0u8; REPORT]));
        let context = (&raw const *shared).cast_mut().cast::<c_void>();
        // SAFETY: `buffer` and `context` point into boxes that do not move
        // and live until Drop has unregistered both callbacks.
        unsafe {
            IOHIDDeviceRegisterInputReportCallback(
                device,
                buffer.get().cast(),
                REPORT as CFIndex,
                Some(on_report),
                context,
            );
            IOHIDDeviceRegisterRemovalCallback(device, Some(on_removal), context);
        }
        Ok(Self {
            device,
            mode,
            shared,
            buffer,
        })
    }

    fn pop(&self) -> Option<[u8; REPORT]> {
        self.shared.reports.lock().ok()?.pop_front()
    }

    fn gone(&self) -> std::io::Result<()> {
        if self.shared.removed.load(Ordering::SeqCst) {
            Err(IoError::new(
                ErrorKind::UnexpectedEof,
                "the security key was removed",
            ))
        } else {
            Ok(())
        }
    }
}

impl Drop for Hid {
    fn drop(&mut self) {
        // SAFETY: the device is live (we hold a reference). Unregistering
        // first means IOKit never calls back into `shared` after this.
        unsafe {
            IOHIDDeviceRegisterInputReportCallback(
                self.device,
                self.buffer.get().cast(),
                REPORT as CFIndex,
                None,
                std::ptr::null_mut(),
            );
            IOHIDDeviceRegisterRemovalCallback(self.device, None, std::ptr::null_mut());
            IOHIDDeviceClose(self.device, K_IOHID_OPTIONS_TYPE_SEIZE_DEVICE);
            CFRelease(self.device.cast_const());
        }
    }
}

impl Transport for Hid {
    fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()> {
        self.gone()?;
        // SAFETY: the device is live and open; `report` has REPORT bytes.
        let r = unsafe {
            IOHIDDeviceSetReport(
                self.device,
                K_IOHID_REPORT_TYPE_OUTPUT,
                0,
                report.as_ptr(),
                REPORT as CFIndex,
            )
        };
        if r == K_IO_RETURN_SUCCESS {
            Ok(())
        } else {
            self.gone()?;
            Err(IoError::other(format!(
                "writing to the security key failed (IOReturn {:#x})",
                r.cast_unsigned()
            )))
        }
    }

    fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
        if let Some(r) = self.pop() {
            return Ok(Some(r));
        }
        let deadline = Instant::now() + timeout;
        // SAFETY: returns this thread's run loop (never null).
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: the device is live; scheduled on this thread's run loop
        // in our own mode, and unscheduled below before returning.
        unsafe { IOHIDDeviceScheduleWithRunLoop(self.device, run_loop, self.mode.0.cast()) };
        let mut out = None;
        loop {
            if let Some(r) = self.pop() {
                out = Some(r);
                break;
            }
            if self.shared.removed.load(Ordering::SeqCst) {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            // SAFETY: runs this thread's run loop in our mode, handling at
            // most one source (the callbacks above), for at most `left`.
            unsafe { CFRunLoopRunInMode(self.mode.0.cast(), left.as_secs_f64(), 1) };
        }
        // SAFETY: undoes the schedule above, on the same thread and mode.
        unsafe { IOHIDDeviceUnscheduleFromRunLoop(self.device, run_loop, self.mode.0.cast()) };
        if out.is_none() {
            self.gone()?;
        }
        Ok(out)
    }
}

/// The USB security keys plugged in, opened.
///
/// # Errors
/// [`Error::NoDevice`] if there are none; the first error if none could be
/// opened.
pub fn devices() -> Result<Vec<Device>> {
    // SAFETY: the Create rule hands us the manager's reference.
    let manager = unsafe {
        Owned::new(IOHIDManagerCreate(kCFAllocatorDefault, K_IOHID_OPTIONS_TYPE_NONE).cast_const())
    }
    .ok_or(Error::Protocol("macOS could not make a HID manager"))?;
    // SAFETY: a null matching dictionary matches every HID device.
    unsafe { IOHIDManagerSetDeviceMatching(manager.0.cast_mut(), std::ptr::null()) };
    // SAFETY: the Copy rule hands us the set's reference (null: no devices).
    let Some(set) = (unsafe { Owned::new(IOHIDManagerCopyDevices(manager.0.cast_mut()).cast()) })
    else {
        return Err(Error::NoDevice);
    };
    // SAFETY: `set` is a CFSet.
    let n = usize::try_from(unsafe { CFSetGetCount(set.0.cast()) }).unwrap_or(0);
    let mut refs: Vec<*const c_void> = vec![std::ptr::null(); n];
    // SAFETY: `refs` has room for the set's `n` values; they are the set's
    // (not ours) and live while `set` does.
    unsafe { CFSetGetValues(set.0.cast(), refs.as_mut_ptr()) };
    let mut out = Vec::new();
    let mut first_error = None;
    for d in refs {
        let dev = d.cast_mut();
        // SAFETY: `dev` is a live device held by `set`.
        let fido = unsafe {
            int_property(dev, c"PrimaryUsagePage") == Some(FIDO_USAGE_PAGE)
                && int_property(dev, c"PrimaryUsage") == Some(FIDO_USAGE_CTAPHID)
                && string_property(dev, c"Transport").is_some_and(|t| t.eq_ignore_ascii_case("usb"))
                && int_property(dev, c"MaxInputReportSize") == Some(REPORT as i32)
                && int_property(dev, c"MaxOutputReportSize") == Some(REPORT as i32)
        };
        if !fido {
            continue;
        }
        // SAFETY: as above.
        let name = unsafe { string_property(dev, c"Product") }
            .map(|n| crate::printable(&n))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "Security key".into());
        // SAFETY: as above; `Hid` takes its own reference.
        match unsafe { Hid::open(dev) }
            .map_err(Error::Io)
            .and_then(|h| Device::open(Box::new(h), name))
        {
            Ok(d) => out.push(d),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    drop(set);
    drop(manager);
    if out.is_empty() {
        return Err(first_error.unwrap_or(Error::NoDevice));
    }
    Ok(out)
}
