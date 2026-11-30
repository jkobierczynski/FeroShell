// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Files dragged out of FeroShell's window, to the desktop, a file manager
//! or any program that takes dropped files.
//!
//! The files are on the server, and nothing is fetched before the drop
//! lands somewhere that takes them:
//!
//! - **Windows** (OLE, as FeroSSH): the drag offers empty stand-ins in a
//!   fresh folder under `%TEMP%\FeroShell-drag`. They give Explorer the
//!   names and icons. When the button is let go over a place that takes
//!   them, the stand-ins go, [`Fetch`] downloads the real files in their
//!   place (Escape cancels), and only then is the drop let through, so the
//!   target copies finished files. The window does not redraw while that
//!   waits. Folders are kept a day and swept by a later drag.
//! - **macOS**: file promises (`NSFilePromiseProvider`). The target (the
//!   Finder, say) chooses where the files go and shows the progress;
//!   [`Fetch`] writes each file there on a background queue.
//! - **Elsewhere** (Linux): winit gives no way to start a drag of its
//!   window's: [`drag`] says [`Outcome::Unsupported`].
//!
//! Also here: opening a file in a text editor for File transfer's "Edit
//! locally" ([`open_in_editor`]), which needs the same Windows shell calls.
//!
//! All `unsafe` code for this is here, each block with its reason.

mod editor;

pub use editor::open_in_editor;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// One thing dragged: the name it gets on this computer (already made
/// safe by the caller) and whether it is a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub dir: bool,
}

/// Gets the dragged things from the server.
pub trait Fetch: Send + Sync {
    /// Downloads `items[i]` to exactly `to` for each `(i, to)`, blocking
    /// until they are all there. `to` does not exist yet. Stops with an
    /// error soon after `cancel` is set.
    ///
    /// # Errors
    /// Why a download failed (shown to the user).
    fn fetch(&self, jobs: &[(usize, PathBuf)], cancel: &Arc<AtomicBool>) -> Result<(), String>;
}

/// How a drag ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Windows: downloaded and dropped (`left_out`: names Windows cannot
    /// hold next to the others).
    Dropped { files: usize, left_out: usize },
    /// Let go where nothing takes files, or cancelled.
    Cancelled,
    /// macOS: the drag runs on; files are fetched as the target asks.
    Started,
    /// No drag out on this system.
    Unsupported,
}

/// How long a drag's folder (Windows) is kept for the target to read.
pub const KEEP: Duration = Duration::from_secs(24 * 3600);

/// Starts dragging `items` from the window `window` with the mouse button
/// held. On Windows this returns when the drag is over; on macOS at once.
///
/// # Errors
/// Why the drag could not start or the drop failed.
#[allow(clippy::needless_pass_by_value)]
pub fn drag(
    window: raw_window_handle::RawWindowHandle,
    items: Vec<Item>,
    fetch: Arc<dyn Fetch>,
) -> Result<Outcome, String> {
    if items.is_empty() {
        return Ok(Outcome::Cancelled);
    }
    #[cfg(windows)]
    {
        win::drag(window, &items, fetch)
    }
    #[cfg(target_os = "macos")]
    {
        mac::drag(window, items, fetch)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (window, fetch);
        Ok(Outcome::Unsupported)
    }
}

/// Whether [`drag`] can work here.
#[must_use]
pub const fn supported() -> bool {
    cfg!(any(windows, target_os = "macos"))
}

/// A fresh folder under `base` for one drag; folders there older than
/// `keep` are removed first (a target may read a drop's files for a while).
///
/// # Errors
/// The folder could not be made.
pub fn fresh_folder(base: &Path, keep: Duration) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(base)?;
    if let Ok(dir) = std::fs::read_dir(base) {
        for e in dir.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > keep);
            if old && e.file_type().is_ok_and(|t| t.is_dir()) {
                // Never follows links: remove_dir_all removes a link itself.
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for n in 0..1000u32 {
        let p = base.join(format!("{stamp}-{}-{n}", std::process::id()));
        match std::fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free folder name"))
}

/// The stand-ins a drag offers (Windows).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StandIns {
    /// `(index in items, path)`, one per item that got one.
    pub made: Vec<(usize, PathBuf)>,
    /// Items left out: a name another item already has here (names that
    /// differ only in case, on a case-blind disk) or an unusable name.
    pub left_out: usize,
}

/// An empty file or folder in `folder` for each item.
///
/// # Errors
/// One could not be made for another reason than its name.
pub fn stand_ins(folder: &Path, items: &[Item]) -> std::io::Result<StandIns> {
    let mut out = StandIns::default();
    for (i, item) in items.iter().enumerate() {
        let usable = !item.name.is_empty()
            && item.name != "."
            && item.name != ".."
            && !item.name.contains(['/', '\\']);
        if !usable {
            out.left_out += 1;
            continue;
        }
        let path = folder.join(&item.name);
        let made = if item.dir {
            std::fs::create_dir(&path)
        } else {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map(drop)
        };
        match made {
            Ok(()) => out.made.push((i, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => out.left_out += 1,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Removes the stand-ins so the downloads find nothing in their way. Only
/// what is still empty: one with content is an error and stays.
///
/// # Errors
/// The first stand-in that could not be removed.
pub fn remove_stand_ins(paths: &[PathBuf]) -> std::io::Result<()> {
    let mut first = Ok(());
    for p in paths {
        let done = match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => std::fs::remove_dir(p),
            Ok(m) if m.is_file() && m.len() == 0 => std::fs::remove_file(p),
            Ok(_) => Err(std::io::Error::other("it is no longer empty")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        if first.is_ok() {
            first =
                done.map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", p.display())));
        }
    }
    first
}

/// A drag that came to nothing: its empty stand-ins and then its folder,
/// if that leaves it empty.
pub fn discard(folder: &Path, paths: &[PathBuf]) {
    let _ = remove_stand_ins(paths);
    let _ = std::fs::remove_dir(folder);
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use raw_window_handle::RawWindowHandle;
    use windows::Win32::Foundation::{
        DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, HWND, S_OK,
    };
    use windows::Win32::System::Com::{CoTaskMemFree, IDataObject};
    use windows::Win32::System::Ole::{
        DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE, IDropSource, IDropSource_Impl, OleInitialize,
    };
    use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_ESCAPE};
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::{
        BHID_DataObject, SHCreateShellItemArrayFromIDLists, SHDoDragDrop, SHParseDisplayName,
    };
    use windows::Win32::UI::WindowsAndMessaging::{IDC_WAIT, LoadCursorW, SetCursor};
    use windows::core::{BOOL, HRESULT, HSTRING, implement};

    use super::{Fetch, Item, Outcome};

    type OnDrop = Box<dyn FnOnce(bool) -> bool>;

    #[implement(IDropSource)]
    struct Source {
        on_drop: RefCell<Option<OnDrop>>,
        /// What the place under the mouse said it would do.
        effect: Cell<DROPEFFECT>,
    }

    impl IDropSource_Impl for Source_Impl {
        fn QueryContinueDrag(&self, escape: BOOL, keys: MODIFIERKEYS_FLAGS) -> HRESULT {
            if escape.as_bool() {
                return DRAGDROP_S_CANCEL;
            }
            if keys.0 & MK_LBUTTON.0 != 0 {
                return S_OK;
            }
            // Copy offered (perhaps with scrolling), not just scrolling.
            let taken = self.effect.get().0 & DROPEFFECT_COPY.0 != 0;
            let on_drop = self.on_drop.borrow_mut().take();
            if on_drop.is_some_and(|f| f(taken)) {
                DRAGDROP_S_DROP
            } else {
                DRAGDROP_S_CANCEL
            }
        }

        fn GiveFeedback(&self, effect: DROPEFFECT) -> HRESULT {
            self.effect.set(effect);
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    thread_local! {
        static OLE: Cell<bool> = const { Cell::new(false) };
    }

    /// OLE on the UI thread, for good: a target may still use the drag's
    /// data after the drag returns.
    fn ole() -> windows::core::Result<()> {
        if OLE.get() {
            return Ok(());
        }
        // SAFETY: on the UI thread, once; never undone.
        unsafe { OleInitialize(None)? };
        OLE.set(true);
        Ok(())
    }

    /// The shell's own data object for `paths` (all in one folder), as
    /// Explorer makes for its files: names, item list and drag image.
    fn data_object(paths: &[PathBuf]) -> windows::core::Result<IDataObject> {
        let mut pidls: Vec<*const ITEMIDLIST> = Vec::with_capacity(paths.len());
        let made = (|| -> windows::core::Result<IDataObject> {
            for p in paths {
                let mut pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                // SAFETY: the path string lives through the call; the item
                // ID list it returns is freed below.
                unsafe {
                    SHParseDisplayName(&HSTRING::from(p.as_os_str()), None, &mut pidl, 0, None)?;
                }
                pidls.push(pidl);
            }
            // SAFETY: valid item ID lists, which the array copies.
            let items = unsafe { SHCreateShellItemArrayFromIDLists(&pidls)? };
            // SAFETY: a plain call on the array.
            unsafe { items.BindToHandler(None, &BHID_DataObject) }
        })();
        for pidl in pidls {
            // SAFETY: each came from SHParseDisplayName, freed once.
            unsafe { CoTaskMemFree(Some(pidl.cast())) };
        }
        made
    }

    /// Sets `cancel` when Escape is pressed (anywhere: the drop's target
    /// may have the keyboard) until `done`.
    fn watch_escape(cancel: Arc<AtomicBool>, done: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            // SAFETY: a plain query; the first one also clears the
            // "pressed since" bit, so an old press does not count.
            let held = unsafe { GetAsyncKeyState(i32::from(VK_ESCAPE.0)) } < 0;
            let mut held = held;
            while !done.load(Ordering::Relaxed) {
                // SAFETY: a plain query.
                let down = unsafe { GetAsyncKeyState(i32::from(VK_ESCAPE.0)) } < 0;
                if down && !held {
                    cancel.store(true, Ordering::Relaxed);
                    return;
                }
                held = down && held;
                std::thread::sleep(Duration::from_millis(40));
            }
        })
    }

    pub fn drag(
        window: RawWindowHandle,
        items: &[Item],
        fetch: Arc<dyn Fetch>,
    ) -> Result<Outcome, String> {
        let RawWindowHandle::Win32(h) = window else {
            return Err("not a Windows window".into());
        };
        let hwnd = HWND(h.hwnd.get() as *mut core::ffi::c_void);
        let folder = super::fresh_folder(&std::env::temp_dir().join("FeroShell-drag"), super::KEEP)
            .map_err(|e| format!("Could not make a folder to drag from: {e}"))?;
        let stand = match super::stand_ins(&folder, items) {
            Ok(s) if !s.made.is_empty() => s,
            Ok(s) => {
                let paths: Vec<PathBuf> = s.made.into_iter().map(|(_, p)| p).collect();
                super::discard(&folder, &paths);
                return Err("Windows cannot hold files with these names.".into());
            }
            Err(e) => {
                let made: Vec<PathBuf> = std::fs::read_dir(&folder)
                    .map(|d| d.flatten().map(|e| e.path()).collect())
                    .unwrap_or_default();
                super::discard(&folder, &made);
                return Err(format!("{}: {e}", folder.display()));
            }
        };
        let paths: Vec<PathBuf> = stand.made.iter().map(|(_, p)| p.clone()).collect();
        // Why the drop did not go through, when it was let go somewhere.
        let problem: Rc<RefCell<Option<String>>> = Rc::default();
        let dropped = Rc::new(Cell::new(false));
        let on_drop: OnDrop = {
            let (jobs, paths, problem, dropped) = (
                stand.made.clone(),
                paths.clone(),
                problem.clone(),
                dropped.clone(),
            );
            Box::new(move |taken| {
                if !taken {
                    return false;
                }
                if let Err(e) = super::remove_stand_ins(&paths) {
                    *problem.borrow_mut() =
                        Some(format!("Could not make room for the download: {e}"));
                    return false;
                }
                // SAFETY: a plain cursor change, on the UI thread.
                unsafe {
                    if let Ok(c) = LoadCursorW(None, IDC_WAIT) {
                        SetCursor(Some(c));
                    }
                }
                let cancel = Arc::new(AtomicBool::new(false));
                let done = Arc::new(AtomicBool::new(false));
                let watcher = watch_escape(cancel.clone(), done.clone());
                let r = fetch.fetch(&jobs, &cancel);
                done.store(true, Ordering::Relaxed);
                let _ = watcher.join();
                match r {
                    Ok(()) if paths.iter().all(|p| p.exists()) => {
                        dropped.set(true);
                        true
                    }
                    Ok(()) => {
                        *problem.borrow_mut() =
                            Some("A file for the drop went missing: drag the files again.".into());
                        false
                    }
                    Err(_) if cancel.load(Ordering::Relaxed) => false,
                    Err(e) => {
                        *problem.borrow_mut() = Some(e);
                        false
                    }
                }
            })
        };
        let started = (|| -> windows::core::Result<()> {
            ole()?;
            let data = data_object(&paths)?;
            let source: IDropSource = Source {
                on_drop: RefCell::new(Some(on_drop)),
                effect: Cell::new(DROPEFFECT_NONE),
            }
            .into();
            // SAFETY: COM objects that live through the call, on the
            // thread OLE is up on. Files are only ever copied: a "move"
            // would let a target delete what it was given.
            unsafe { SHDoDragDrop(Some(hwnd), &data, &source, DROPEFFECT_COPY) }.map(drop)
        })();
        if dropped.get() {
            // The target may read the files for a while: the folder stays
            // until a later drag sweeps it.
            return Ok(Outcome::Dropped {
                files: paths.len(),
                left_out: stand.left_out,
            });
        }
        // Never remove_dir_all: a stand-in written to by another program
        // keeps what it holds.
        super::discard(&folder, &paths);
        if let Err(e) = started {
            return Err(format!("Could not drag the files out: {}", e.message()));
        }
        match problem.take() {
            Some(e) => Err(e),
            None => Ok(Outcome::Cancelled),
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod mac {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use objc2::rc::Retained;
    use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
    use objc2::{
        AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    };
    use objc2_app_kit::{
        NSApplication, NSDragOperation, NSDraggingContext, NSDraggingItem, NSDraggingSession,
        NSDraggingSource, NSFilePromiseProvider, NSFilePromiseProviderDelegate, NSView,
        NSWorkspace,
    };
    use objc2_foundation::{
        NSArray, NSError, NSNumber, NSOperationQueue, NSPoint, NSRect, NSSize, NSString, NSURL,
        ns_string,
    };
    use raw_window_handle::RawWindowHandle;

    use super::{Fetch, Item, Outcome};

    struct Ivars {
        items: Vec<Item>,
        fetch: Arc<dyn Fetch>,
    }

    define_class!(
        // SAFETY: NSObject has no subclassing requirements; `Source` does
        // not implement Drop.
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "FeroShellDragSource"]
        struct Source;

        unsafe impl NSObjectProtocol for Source {}

        unsafe impl NSDraggingSource for Source {
            #[unsafe(method(draggingSession:sourceOperationMaskForDraggingContext:))]
            fn operation_mask(
                &self,
                _session: &NSDraggingSession,
                _context: NSDraggingContext,
            ) -> NSDragOperation {
                // Only ever a copy: a "move" would let the target think it
                // may delete what it was given.
                NSDragOperation::Copy
            }
        }
    );

    define_class!(
        // SAFETY: NSObject has no subclassing requirements; `Promises` does
        // not implement Drop. Its ivars are Send + Sync: promises are
        // written on a background queue.
        #[unsafe(super(NSObject))]
        #[name = "FeroShellDragPromises"]
        #[ivars = Ivars]
        struct Promises;

        unsafe impl NSObjectProtocol for Promises {}

        unsafe impl NSFilePromiseProviderDelegate for Promises {
            #[unsafe(method_id(filePromiseProvider:fileNameForType:))]
            fn file_name(
                &self,
                provider: &NSFilePromiseProvider,
                _file_type: &NSString,
            ) -> Retained<NSString> {
                let name = index_of(provider)
                    .and_then(|i| self.ivars().items.get(i))
                    .map_or("file", |it| it.name.as_str());
                NSString::from_str(name)
            }

            #[unsafe(method(filePromiseProvider:writePromiseToURL:completionHandler:))]
            fn write(
                &self,
                provider: &NSFilePromiseProvider,
                url: &NSURL,
                done: &block2::DynBlock<dyn Fn(*mut NSError)>,
            ) {
                let target = url.path().map(|p| PathBuf::from(p.to_string()));
                let result = match (index_of(provider), target) {
                    (Some(i), Some(to)) => {
                        let cancel = Arc::new(AtomicBool::new(false));
                        self.ivars().fetch.fetch(&[(i, to)], &cancel)
                    }
                    _ => Err("The drop's target gave no place for the file.".into()),
                };
                match result {
                    Ok(()) => done.call((std::ptr::null_mut(),)),
                    Err(_) => {
                        // The app shows why; the target only needs to know.
                        let e = NSError::new(1, ns_string!("FeroShell"));
                        done.call((Retained::as_ptr(&e).cast_mut(),));
                    }
                }
            }

            #[unsafe(method_id(operationQueueForFilePromiseProvider:))]
            fn queue(&self, _provider: &NSFilePromiseProvider) -> Retained<NSOperationQueue> {
                // Off the main thread: the downloads block while they run.
                NSOperationQueue::new()
            }
        }
    );

    impl Source {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            let this = Self::alloc(mtm).set_ivars(());
            // SAFETY: NSObject's init on a fresh object.
            unsafe { msg_send![super(this), init] }
        }
    }

    impl Promises {
        fn new(items: Vec<Item>, fetch: Arc<dyn Fetch>) -> Retained<Self> {
            let this = Self::alloc().set_ivars(Ivars { items, fetch });
            // SAFETY: NSObject's init on a fresh object.
            unsafe { msg_send![super(this), init] }
        }
    }

    /// Which item a promise is for (kept in its userInfo).
    fn index_of(provider: &NSFilePromiseProvider) -> Option<usize> {
        let info = provider.userInfo()?;
        let n = info.downcast_ref::<NSNumber>()?;
        usize::try_from(n.as_isize()).ok()
    }

    thread_local! {
        /// A provider holds its delegate weakly, and a target may write a
        /// promise after the drag ends: the last few drags' sources live
        /// on here.
        static KEPT: RefCell<Vec<(Retained<Source>, Retained<Promises>)>> =
            const { RefCell::new(Vec::new()) };
    }

    #[allow(deprecated, clippy::cast_precision_loss)]
    pub fn drag(
        window: RawWindowHandle,
        items: Vec<Item>,
        fetch: Arc<dyn Fetch>,
    ) -> Result<Outcome, String> {
        let RawWindowHandle::AppKit(h) = window else {
            return Err("not a macOS window".into());
        };
        let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
        // SAFETY: winit's handle points at the window's content view,
        // which lives as long as the window (this call is within a frame
        // of it).
        let view: &NSView = unsafe { h.ns_view.cast::<NSView>().as_ref() };
        let event = NSApplication::sharedApplication(mtm)
            .currentEvent()
            .ok_or("No mouse event to start the drag from: drag the files again.")?;
        let at = view.convertPoint_fromView(event.locationInWindow(), None);
        let source = Source::new(mtm);
        let promises = Promises::new(items.clone(), fetch);
        let workspace = NSWorkspace::sharedWorkspace();
        let mut dragged: Vec<Retained<NSDraggingItem>> = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let kind = if item.dir {
                ns_string!("public.folder")
            } else {
                ns_string!("public.data")
            };
            let provider = NSFilePromiseProvider::initWithFileType_delegate(
                NSFilePromiseProvider::alloc(),
                kind,
                ProtocolObject::from_ref(&*promises),
            );
            let index = NSNumber::new_usize(i);
            // SAFETY: an NSNumber, as `index_of` reads it back.
            unsafe { provider.setUserInfo(Some(&index)) };
            let it = NSDraggingItem::initWithPasteboardWriter(
                NSDraggingItem::alloc(),
                ProtocolObject::from_ref(&*provider),
            );
            let icon = workspace.iconForFileType(kind);
            let step = 6.0 * i.min(5) as f64;
            let frame = NSRect::new(
                NSPoint::new(at.x - 16.0 + step, at.y - 16.0 - step),
                NSSize::new(32.0, 32.0),
            );
            // SAFETY: an NSImage, which a dragging item's contents may be.
            unsafe { it.setDraggingFrame_contents(frame, Some(&icon)) };
            dragged.push(it);
        }
        let array = NSArray::from_retained_slice(&dragged);
        let _session = view.beginDraggingSessionWithItems_event_source(
            &array,
            &event,
            ProtocolObject::from_ref(&*source),
        );
        KEPT.with_borrow_mut(|k| {
            k.push((source, promises));
            if k.len() > 8 {
                k.remove(0);
            }
        });
        Ok(Outcome::Started)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("feroshell-dragout-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn item(name: &str, dir: bool) -> Item {
        Item {
            name: name.into(),
            dir,
        }
    }

    #[test]
    fn stand_ins_are_empty_and_named_as_given() {
        let d = Dir::new("names");
        let items = [
            item("report.pdf", false),
            item("logs", true),
            item("report.pdf", false),
            item("..", true),
            item("a/b", false),
        ];
        let s = stand_ins(&d.0, &items).unwrap();
        assert_eq!(s.made.len(), 2);
        assert_eq!(s.made[0], (0, d.0.join("report.pdf")));
        assert_eq!(s.made[1], (1, d.0.join("logs")));
        assert!(s.made[1].1.is_dir());
        assert_eq!(std::fs::metadata(&s.made[0].1).unwrap().len(), 0);
        assert_eq!(s.left_out, 3);
    }

    #[test]
    fn only_empty_stand_ins_are_removed() {
        let d = Dir::new("remove");
        let s = stand_ins(&d.0, &[item("a", false), item("b", false), item("c", true)]).unwrap();
        let paths: Vec<PathBuf> = s.made.iter().map(|(_, p)| p.clone()).collect();
        std::fs::write(&paths[1], b"data").unwrap();
        std::fs::write(paths[2].join("x"), b"x").unwrap();
        assert!(remove_stand_ins(&paths).is_err());
        assert!(!paths[0].exists());
        assert_eq!(std::fs::read(&paths[1]).unwrap(), b"data");
        assert!(paths[2].join("x").exists());
    }

    #[test]
    fn discarding_keeps_what_has_content() {
        let d = Dir::new("discard");
        let folder = d.0.join("drag");
        std::fs::create_dir(&folder).unwrap();
        let s = stand_ins(&folder, &[item("a", false), item("b", false)]).unwrap();
        let paths: Vec<PathBuf> = s.made.iter().map(|(_, p)| p.clone()).collect();
        std::fs::write(&paths[1], b"data").unwrap();
        discard(&folder, &paths);
        assert!(folder.exists());
        std::fs::write(&paths[1], b"").unwrap();
        discard(&folder, &paths);
        assert!(!folder.exists());
    }

    #[test]
    fn fresh_folders_are_new_and_old_ones_go() {
        let d = Dir::new("fresh");
        let a = fresh_folder(&d.0, KEEP).unwrap();
        let b = fresh_folder(&d.0, KEEP).unwrap();
        assert_ne!(a, b);
        assert!(a.is_dir() && b.is_dir());
        // With no time kept, the next drag sweeps both (once the clock
        // has moved past their times).
        std::thread::sleep(Duration::from_millis(50));
        let c = fresh_folder(&d.0, Duration::ZERO).unwrap();
        // (c may take a's freed name.)
        assert!(!b.exists() && c.is_dir());
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 1);
    }

    #[test]
    fn nothing_to_drag_is_no_drag() {
        struct No;
        impl Fetch for No {
            fn fetch(&self, _: &[(usize, PathBuf)], _: &Arc<AtomicBool>) -> Result<(), String> {
                Err("no".into())
            }
        }
        let h = raw_window_handle::RawWindowHandle::Web(raw_window_handle::WebWindowHandle::new(1));
        assert_eq!(drag(h, Vec::new(), Arc::new(No)), Ok(Outcome::Cancelled));
        if !supported() {
            assert_eq!(
                drag(h, vec![item("a", false)], Arc::new(No)),
                Ok(Outcome::Unsupported)
            );
        }
    }
}
