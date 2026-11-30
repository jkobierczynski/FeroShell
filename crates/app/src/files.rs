// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The SFTP browser in the side pane, and the transfer list.
//!
//! Each tab gets its own browser on its own SSH connection (a second channel,
//! no new login). Remote operations run on the app's tokio runtime; their
//! results come back over channels polled every frame.
//!
//! Downloads go to `<name>.feroshell-part` first and are renamed when
//! complete, so a half-finished file is never mistaken for a whole one; a
//! failed or cancelled download resumes where the part file ends. Uploads
//! resume from the remote file's current size. Remote file names are
//! untrusted: they are shown sanitised and turned into a safe local name with
//! [`fero_core::sanitize::local_file_name`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Rect, RichText, pos2, vec2};
use fero_core::sftp::{EntryKind, join, parent};
use tokio::io::AsyncSeekExt;
use tokio::sync::oneshot;

use crate::filelist::{Item, Kind, List, Selection};
use crate::remote::{DirEntry, RemoteSftp as Sftp};
use crate::session::{SessionHandle, SftpResult};

const PART_SUFFIX: &str = ".feroshell-part";
const WARN: Color32 = Color32::from_rgb(0xe0, 0x60, 0x50);

/// A result that will arrive from the runtime.
struct Pending<T>(Receiver<T>);

impl<T> Pending<T> {
    /// `Some` once, when the result is there.
    fn poll(&self) -> Option<T> {
        self.0.try_recv().ok()
    }
}

fn spawn<T: Send + 'static>(
    rt: &tokio::runtime::Handle,
    ctx: &egui::Context,
    fut: impl std::future::Future<Output = T> + Send + 'static,
) -> Pending<T> {
    let (tx, rx) = channel();
    let ctx = ctx.clone();
    rt.spawn(async move {
        let _ = tx.send(fut.await);
        ctx.request_repaint();
    });
    Pending(rx)
}

/// Focus a text field the first time it is shown, and report Enter.
/// Calling `request_focus` every frame would swallow the focus loss that
/// Enter causes, so the field could never be submitted.
fn inline_field(
    ui: &mut egui::Ui,
    field: &str,
    value: &mut String,
    hint: &str,
    width: f32,
) -> bool {
    let r = ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint.to_owned())
            .desired_width(width),
    );
    let key = focus_key(field);
    let first = ui.data_mut(|d| {
        let first = d.get_temp::<bool>(key).is_none();
        d.insert_temp(key, true);
        first
    });
    if first {
        r.request_focus();
    }
    (r.lost_focus() || r.has_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

fn focus_key(field: &str) -> egui::Id {
    egui::Id::unique(("files-inline-focus", field))
}

/// Forget [`inline_field`]'s first-show marker, so `field` takes the focus
/// again when it opens.
fn reset_inline_field(ctx: &egui::Context, field: &str) {
    ctx.data_mut(|d| d.remove::<bool>(focus_key(field)));
}

/// `12.3 MB`.
#[must_use]
pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    #[allow(clippy::cast_precision_loss)]
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < UNITS.len() {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// `2026-11-28 10:22` (UTC) from seconds since the Unix epoch.
#[must_use]
pub fn format_time(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// `secs` (since 1970) as local `YYYY-MM-DD HH:MM`.
#[must_use]
pub fn format_local_time(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(
            || format_time(secs),
            |t| {
                t.to_zoned_datetime(jiff::tz::TimeZone::system())
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            },
        )
}

/// `name (1).ext`, `name (2).ext`… for the first free local name.
#[must_use]
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() && !part_path(&first).exists() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists() && !part_path(p).exists())
        .unwrap_or(first)
}

fn part_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(PART_SUFFIX);
    PathBuf::from(s)
}

/// The download of a remote file into `dir`, under a safe, unused local
/// name.
fn download_job(cwd: &str, entry: &DirEntry, dir: &Path) -> Result<Job, String> {
    let name = fero_core::sanitize::local_file_name(&entry.name)
        .ok_or_else(|| format!("\"{}\" has no usable local file name", entry.display_name))?;
    Ok(Job {
        direction: Direction::Download,
        remote: join(cwd, &entry.name),
        local: unique_path(dir, &name),
        total: entry.size,
        resume: false,
    })
}

/// One transfer to start.
struct Job {
    direction: Direction,
    remote: String,
    local: PathBuf,
    total: Option<u64>,
    resume: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TState {
    Running,
    Done,
    Failed(String),
    Cancelled,
}

struct Transfer {
    id: u64,
    tab: u64,
    direction: Direction,
    remote: String,
    /// The final local path (downloads write to its part file first).
    local: PathBuf,
    label: String,
    total: Option<u64>,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    state: Arc<Mutex<TState>>,
    started: Instant,
    /// Where this run started (resume offset), for the rate.
    base: Arc<AtomicU64>,
    finished: Option<Duration>,
}

impl Transfer {
    fn state(&self) -> TState {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Run one transfer. With `resume`, a download continues at the end of its
/// part file and an upload at the remote file's current size. Downloads
/// write to the part file and rename it when complete.
#[allow(clippy::too_many_arguments)]
async fn run_transfer(
    sftp: Arc<Sftp>,
    direction: Direction,
    remote: String,
    local: PathBuf,
    resume: bool,
    base: Arc<AtomicU64>,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    ctx: egui::Context,
) -> Result<(), String> {
    let offset = if resume {
        match direction {
            Direction::Download => tokio::fs::metadata(part_path(&local))
                .await
                .map_or(0, |m| m.len()),
            Direction::Upload => sftp
                .stat(&remote)
                .await
                .ok()
                .and_then(|e| e.size)
                .unwrap_or(0),
        }
    } else {
        0
    };
    base.store(offset, Ordering::Relaxed);
    done.store(offset, Ordering::Relaxed);
    let mut last_wake = Instant::now();
    let mut progress = move |n: u64| {
        done.store(offset + n, Ordering::Relaxed);
        if last_wake.elapsed() > Duration::from_millis(100) {
            last_wake = Instant::now();
            ctx.request_repaint();
        }
        !cancel.load(Ordering::Relaxed)
    };
    match direction {
        Direction::Download => {
            let part = part_path(&local);
            if let Some(dir) = part.parent() {
                tokio::fs::create_dir_all(dir)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(offset > 0)
                .write(true)
                .truncate(offset == 0)
                .open(&part)
                .await
                .map_err(|e| format!("cannot write {}: {e}", part.display()))?;
            sftp.download(&remote, offset, &mut file, &mut progress)
                .await
                .map_err(|e| e.to_string())?;
            drop(file);
            // Don't replace a file that appeared meanwhile.
            let target = if local.exists() {
                let dir = local.parent().unwrap_or(Path::new("."));
                let name = local.file_name().unwrap_or_default().to_string_lossy();
                unique_path(dir, &name)
            } else {
                local
            };
            tokio::fs::rename(&part, &target)
                .await
                .map_err(|e| format!("cannot rename to {}: {e}", target.display()))
        }
        Direction::Upload => {
            let mut file = tokio::fs::File::open(&local)
                .await
                .map_err(|e| format!("cannot read {}: {e}", local.display()))?;
            if offset > 0 {
                file.seek(std::io::SeekFrom::Start(offset))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            sftp.upload(&mut file, &remote, offset, &mut progress)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }
}

enum Conn {
    None,
    Opening(oneshot::Receiver<SftpResult>),
    Ready(Arc<Sftp>),
    Failed(String),
}

type Listing = Result<(String, Vec<DirEntry>), String>;

/// Something waiting for the user's confirmation.
enum Confirm {
    Delete(DirEntry),
    Replace(Vec<(PathBuf, String)>),
}

struct Browser {
    conn: Conn,
    cwd: String,
    path_edit: String,
    entries: Vec<DirEntry>,
    loading: Option<Pending<Listing>>,
    op: Option<Pending<Result<(), String>>>,
    /// Uploads checked for name clashes: (local path, remote path, exists).
    upload_check: Option<Pending<Vec<(PathBuf, String, bool)>>>,
    error: Option<String>,
    /// The listing as rows.
    items: Vec<Item>,
    sel: Selection,
    /// Sync browsing: what to do when the listing under way arrives.
    then: Option<Then>,
    new_folder: Option<String>,
    /// Local path typed into "Upload…".
    upload_path: Option<String>,
    rename: Option<(String, String)>,
    confirm: Option<Confirm>,
    /// Dropped files waiting for the connection.
    queued_uploads: Vec<PathBuf>,
    /// Go where the terminal's shell is (`cd` in the shell, OSC 7).
    follow: bool,
    /// The shell folder last followed.
    followed: Option<String>,
    /// The folder to show first, instead of the home folder.
    start: Option<String>,
}

impl Browser {
    fn new() -> Self {
        Self {
            conn: Conn::None,
            cwd: ".".into(),
            path_edit: String::new(),
            entries: Vec::new(),
            loading: None,
            op: None,
            upload_check: None,
            error: None,
            items: Vec::new(),
            sel: Selection::default(),
            then: None,
            new_folder: None,
            upload_path: None,
            rename: None,
            confirm: None,
            queued_uploads: Vec::new(),
            follow: true,
            followed: None,
            start: None,
        }
    }

    fn sftp(&self) -> Option<Arc<Sftp>> {
        match &self.conn {
            Conn::Ready(s) => Some(s.clone()),
            _ => None,
        }
    }

    fn list(&mut self, rt: &tokio::runtime::Handle, ctx: &egui::Context, path: String) {
        self.then = None;
        let Some(sftp) = self.sftp() else { return };
        self.loading = Some(spawn(rt, ctx, async move {
            let abs = sftp.canonicalize(&path).await.map_err(|e| e.to_string())?;
            let entries = sftp.list(&abs).await.map_err(|e| e.to_string())?;
            Ok((abs, entries))
        }));
    }

    /// Open `path`, then (Sync browsing) the Local list's folder; if the
    /// server's folder will not open, neither list moves.
    fn list_then(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        path: String,
        local: PathBuf,
    ) {
        let back = self.cwd.clone();
        self.list(rt, ctx, path);
        self.then = Some(Then { local, back });
    }

    /// The New folder, Upload by path and Rename boxes, when open.
    fn inline_boxes(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
    ) {
        if let Some(name) = &mut self.new_folder {
            let mut done = None;
            ui.horizontal(|ui| {
                ui.label("New folder on the server:");
                let enter = inline_field(ui, "mkdir", name, "folder name", 140.0);
                if ui.button("Create").clicked() || enter {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) if !name.trim().is_empty() && !name.contains('/') => {
                    let path = join(&self.cwd, name.trim());
                    self.new_folder = None;
                    self.run_op(rt, ctx, move |s| {
                        Box::pin(async move { s.mkdir(&path).await })
                    });
                }
                Some(true) => {
                    self.error = Some("a folder name must not be empty or contain /".into())
                }
                Some(false) => self.new_folder = None,
                None => {}
            }
        }
        if let Some(path) = &mut self.upload_path {
            let mut done = None;
            ui.horizontal(|ui| {
                ui.label("Upload:");
                let enter = inline_field(ui, "upload", path, "local file path", 180.0);
                if ui.button("Upload").clicked() || enter {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) => {
                    let p = feroshell_platform::expand_home(path.trim());
                    if p.is_file() {
                        self.queued_uploads.push(p);
                        self.upload_path = None;
                    } else {
                        self.error = Some(format!("{} is not a file", p.display()));
                    }
                }
                Some(false) => self.upload_path = None,
                None => {}
            }
        }
        if let Some((old, new)) = &mut self.rename {
            let mut done = None;
            ui.horizontal(|ui| {
                ui.label("Rename on the server:");
                let enter = inline_field(ui, "rename", new, "", 160.0);
                if ui.button("Rename").clicked() || enter {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) if !new.trim().is_empty() && !new.contains('/') => {
                    let from = join(&self.cwd, old);
                    let to = join(&self.cwd, new.trim());
                    self.rename = None;
                    self.run_op(rt, ctx, move |s| {
                        Box::pin(async move { s.rename(&from, &to).await })
                    });
                }
                Some(true) => self.error = Some("a name must not be empty or contain /".into()),
                Some(false) => self.rename = None,
                None => {}
            }
        }
    }

    /// The selected entries, in the listing's order.
    fn selected(&self) -> Vec<DirEntry> {
        self.entries
            .iter()
            .filter(|e| self.sel.names.contains(&e.name))
            .cloned()
            .collect()
    }

    fn run_op(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        f: impl FnOnce(
            Arc<Sftp>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::remote::Result<()>> + Send>,
        >,
    ) {
        let Some(sftp) = self.sftp() else { return };
        let fut = f(sftp);
        self.op = Some(spawn(rt, ctx, async move {
            fut.await.map_err(|e| e.to_string())
        }));
    }
}

/// Sync browsing: once the server's folder is open, open this Local one
/// too (or go back to `back` when it will not).
struct Then {
    local: PathBuf,
    back: String,
}

/// A server entry as a list row.
fn item_of(e: &DirEntry) -> Item {
    Item {
        name: e.name.clone(),
        display: e.display_name.clone(),
        kind: match e.kind {
            EntryKind::Dir => Kind::Dir,
            EntryKind::Symlink => Kind::Link,
            _ => Kind::File,
        },
        // Where a server link leads is not known until opened: try.
        target_dir: e.kind == EntryKind::Symlink,
        size: e.size,
        modified: e.modified,
        mode: e.permissions.map(|p| p & 0o7777),
    }
}

/// A list's title where it has no path bar.
fn pane_heading(ui: &mut egui::Ui, title: &str) {
    ui.label(title);
}

/// The Local list: one for all tabs, in the download folder.
#[derive(Default)]
struct Local {
    dir: PathBuf,
    path_edit: String,
    listing: crate::localfs::Listing,
    sel: Selection,
    error: Option<String>,
    /// Opened at least once.
    ready: bool,
}

/// Which list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Local,
    Remote,
}

/// What the user asked for, done after drawing.
enum Act {
    Open(Side, String),
    Send(Side),
    Up(Side),
    Refresh(Side),
    Home(Side),
    GoLocal(PathBuf),
    GoRemote(String),
    Bookmark(usize),
    DeleteBookmark(usize),
    Sort(Side, crate::filelist::Sort),
    CopyPath(Side, String),
    Rename(String),
    Delete(String),
    NewFolder,
    UploadPath,
    Escape,
}

/// A bookmark being named (new, or renamed when `index` is set).
struct BookmarkEdit {
    name: String,
    only_host: bool,
    index: Option<usize>,
}

/// What the files page wants from the app.
#[derive(Debug, Default)]
pub struct FilesOutput {
    /// Messages for the user.
    pub toasts: Vec<String>,
}

/// All browsers (one per tab) and all transfers.
#[derive(Default)]
pub struct Files {
    browsers: HashMap<u64, Browser>,
    local: Local,
    /// The filter box over both lists.
    filter: String,
    /// The list that has the keyboard.
    focus: Option<Side>,
    /// What Sync browsing or a bookmark said, until the next action.
    note: Option<String>,
    bookmark_edit: Option<BookmarkEdit>,
    /// Downloads started: read the Local list again when they finish.
    local_refresh_pending: bool,
    /// Folders to open first, by tab (`sftp://` links), until its browser
    /// connects.
    starts: HashMap<u64, String>,
    transfers: Vec<Transfer>,
    next_id: u64,
}

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files")
            .field("browsers", &self.browsers.len())
            .field("transfers", &self.transfers.len())
            .finish()
    }
}

/// The tab the files page works on.
pub struct ActiveTab<'a> {
    /// Tab id.
    pub id: u64,
    /// Its session.
    pub session: &'a SessionHandle,
    /// Name for transfer labels.
    pub name: &'a str,
    /// The folder the tab's shell is in, if it reports it (OSC 7).
    pub cwd: Option<String>,
}

impl Files {
    /// Forget a tab's browser (closed or reconnected). Running transfers keep
    /// their own connection and finish or fail on their own.
    pub fn forget_tab(&mut self, tab: u64) {
        self.browsers.remove(&tab);
    }

    /// Show `path` in a tab's browser (an `sftp://` link's folder), and stop
    /// following the shell there.
    pub fn open_at(&mut self, tab: u64, path: String) {
        self.starts.insert(tab, path);
    }

    /// A file list has the keyboard: keys must not go to the terminal.
    #[must_use]
    pub fn wants_keyboard(&self) -> bool {
        self.focus.is_some()
    }

    /// Give the keyboard back to the terminal.
    pub fn release_keyboard(&mut self) {
        self.focus = None;
    }

    /// Open `dir` in the Local list; `remember`: it becomes the download
    /// folder (FeroSSH's `DownloadFolder`).
    fn local_open(
        &mut self,
        dir: PathBuf,
        remember: Option<&mut crate::settings::Settings>,
    ) -> Result<(), String> {
        let listing = crate::localfs::list(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let l = &mut self.local;
        l.path_edit = dir.display().to_string();
        if let Some(s) = remember {
            s.download_dir = l.path_edit.clone();
        }
        l.dir = dir;
        l.listing = listing;
        l.sel.clear();
        l.error = None;
        Ok(())
    }

    /// Number of running transfers.
    #[must_use]
    pub fn running(&self) -> usize {
        self.transfers
            .iter()
            .filter(|t| t.state() == TState::Running)
            .count()
    }

    /// The remote directory shown for `tab`, if known.
    #[must_use]
    pub fn cwd(&self, tab: u64) -> Option<&str> {
        self.browsers
            .get(&tab)
            .filter(|b| matches!(b.conn, Conn::Ready(_)))
            .map(|b| b.cwd.as_str())
    }

    /// Upload local files (dropped onto the window) into the tab's current
    /// remote directory. Folders are skipped.
    pub fn upload_paths(&mut self, tab: u64, paths: Vec<PathBuf>) {
        let b = self.browsers.entry(tab).or_insert_with(Browser::new);
        b.queued_uploads.extend(paths);
    }

    fn start(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        sftp: Arc<Sftp>,
        tab: (u64, &str),
        job: Job,
    ) {
        let Job {
            direction,
            remote,
            local,
            total,
            resume,
        } = job;
        let done = Arc::new(AtomicU64::new(0));
        let base = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(TState::Running));
        let name = match direction {
            Direction::Download => local.file_name().map(|n| n.to_string_lossy().into_owned()),
            Direction::Upload => remote.rsplit('/').next().map(str::to_owned),
        }
        .unwrap_or_default();
        let (d, c, s, bs) = (done.clone(), cancel.clone(), state.clone(), base.clone());
        let (r, l, ctx2) = (remote.clone(), local.clone(), ctx.clone());
        rt.spawn(async move {
            let result = run_transfer(
                sftp,
                direction,
                r,
                l,
                resume,
                bs,
                d,
                c.clone(),
                ctx2.clone(),
            )
            .await;
            let new = match result {
                Ok(()) => TState::Done,
                Err(_) if c.load(Ordering::Relaxed) => TState::Cancelled,
                Err(e) => TState::Failed(e),
            };
            *s.lock().unwrap_or_else(PoisonError::into_inner) = new;
            ctx2.request_repaint();
        });
        self.next_id += 1;
        self.transfers.push(Transfer {
            id: self.next_id,
            tab: tab.0,
            direction,
            remote,
            local,
            label: format!("{name} ({})", tab.1),
            total,
            done,
            cancel,
            state,
            started: Instant::now(),
            base,
            finished: None,
        });
    }

    fn resume(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        id: u64,
        name: &str,
    ) -> Result<(), String> {
        let i = self
            .transfers
            .iter()
            .position(|t| t.id == id)
            .ok_or("transfer not found")?;
        let t = &self.transfers[i];
        let sftp = self
            .browsers
            .get(&t.tab)
            .and_then(Browser::sftp)
            .ok_or("reconnect the tab and open its files first")?;
        let (tab, direction, remote, local, total) = (
            t.tab,
            t.direction,
            t.remote.clone(),
            t.local.clone(),
            t.total,
        );
        self.transfers.remove(i);
        self.start(
            rt,
            ctx,
            sftp,
            (tab, name),
            Job {
                direction,
                remote,
                local,
                total,
                resume: true,
            },
        );
        Ok(())
    }

    /// Poll the browser's background work. Returns `true` if it changed.
    fn poll_browser(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: &ActiveTab<'_>,
        out: &mut FilesOutput,
        remember: Option<&mut crate::settings::Settings>,
    ) {
        let starts = &mut self.starts;
        let b = self.browsers.entry(tab.id).or_insert_with(|| {
            let mut b = Browser::new();
            if let Some(p) = starts.remove(&tab.id) {
                b.follow = false;
                b.start = Some(p);
            }
            b
        });
        if matches!(b.conn, Conn::None) {
            b.conn = Conn::Opening(tab.session.open_sftp());
        }
        if let Conn::Opening(rx) = &mut b.conn {
            match rx.try_recv() {
                Ok(Ok(sftp)) => {
                    b.conn = Conn::Ready(sftp);
                    let start = b
                        .start
                        .take()
                        .or_else(|| b.follow.then(|| tab.cwd.clone()).flatten());
                    b.followed.clone_from(&tab.cwd);
                    b.list(rt, ctx, start.unwrap_or_else(|| ".".into()));
                }
                Ok(Err(e)) => b.conn = Conn::Failed(e),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => {
                    b.conn = Conn::Failed("the session ended".into());
                }
            }
        }
        // The shell went to another folder: go there too.
        if b.follow
            && b.loading.is_none()
            && matches!(b.conn, Conn::Ready(_))
            && tab.cwd.is_some()
            && tab.cwd != b.followed
        {
            b.followed.clone_from(&tab.cwd);
            if let Some(cwd) = tab.cwd.clone() {
                b.list(rt, ctx, cwd);
            }
        }
        let mut sync_local = None;
        if let Some(r) = b.loading.as_ref().and_then(Pending::poll) {
            b.loading = None;
            let then = b.then.take();
            match r {
                Ok((cwd, entries)) => {
                    b.path_edit.clone_from(&cwd);
                    b.cwd = cwd;
                    b.items = entries.iter().map(item_of).collect();
                    b.entries = entries;
                    b.error = None;
                    b.sel.clear();
                    sync_local = then;
                }
                Err(e) if then.is_some() => {
                    self.note = Some(format!(
                        "Sync browsing: the server's folder will not open ({e}), so neither list moved."
                    ));
                }
                Err(e) => b.error = Some(e),
            }
        }
        if let Some(t) = sync_local
            && let Err(e) = self.local_open(t.local, remember)
        {
            self.note = Some(format!("Sync browsing: {e}, so the Remote list went back."));
            if let Some(b) = self.browsers.get_mut(&tab.id) {
                b.list(rt, ctx, t.back);
            }
        }
        let b = self.browsers.get_mut(&tab.id).expect("created above");
        if let Some(r) = b.op.as_ref().and_then(Pending::poll) {
            b.op = None;
            if let Err(e) = r {
                b.error = Some(e);
            }
            let cwd = b.cwd.clone();
            b.list(rt, ctx, cwd);
        }
        // Dropped files: check for clashes, then upload or ask.
        if let Some(sftp) = b.sftp()
            && !b.queued_uploads.is_empty()
            && b.upload_check.is_none()
            && b.loading.is_none()
        {
            let mut items = Vec::new();
            for p in std::mem::take(&mut b.queued_uploads) {
                if p.is_dir() {
                    out.toasts.push(format!(
                        "{}: uploading folders is not supported yet",
                        p.display()
                    ));
                    continue;
                }
                let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                    continue;
                };
                items.push((p, join(&b.cwd, &name)));
            }
            if !items.is_empty() {
                b.upload_check = Some(spawn(rt, ctx, async move {
                    let mut out = Vec::new();
                    for (local, remote) in items {
                        let exists = sftp.stat(&remote).await.is_ok();
                        out.push((local, remote, exists));
                    }
                    out
                }));
            }
        }
        let mut uploads = Vec::new();
        if let Some(checked) = b.upload_check.as_ref().and_then(Pending::poll) {
            b.upload_check = None;
            let (clash, free): (Vec<_>, Vec<_>) = checked.into_iter().partition(|c| c.2);
            if !clash.is_empty() {
                b.confirm = Some(Confirm::Replace(
                    clash.into_iter().map(|(l, r, _)| (l, r)).collect(),
                ));
            }
            if let Some(sftp) = b.sftp() {
                uploads.extend(free.into_iter().map(|(l, r, _)| (sftp.clone(), l, r)));
            }
        }
        for (sftp, local, remote) in uploads {
            let total = std::fs::metadata(&local).ok().map(|m| m.len());
            self.start(
                rt,
                ctx,
                sftp,
                (tab.id, tab.name),
                Job {
                    direction: Direction::Upload,
                    remote,
                    local,
                    total,
                    resume: false,
                },
            );
        }
        // Refresh the listing when an upload into the shown folder finished.
        let mut refresh = false;
        for t in &mut self.transfers {
            if t.finished.is_none() && t.state() != TState::Running {
                t.finished = Some(t.started.elapsed());
                if t.direction == Direction::Upload && t.tab == tab.id {
                    refresh = true;
                }
                if t.direction == Direction::Download && t.state() == TState::Done {
                    self.local_refresh_pending = true;
                }
                if let TState::Failed(e) = t.state() {
                    out.toasts.push(format!("{}: {e}", t.label));
                }
            }
        }
        if refresh && let Some(b) = self.browsers.get_mut(&tab.id) {
            let cwd = b.cwd.clone();
            b.list(rt, ctx, cwd);
        }
        if self.local_refresh_pending && self.running() == 0 {
            self.local_refresh_pending = false;
            if let Ok(l) = crate::localfs::list(&self.local.dir) {
                let names: Vec<String> = l.items.iter().map(|i| i.name.clone()).collect();
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                self.local.sel.keep_only(&names);
                self.local.listing = l;
            }
        }
    }

    /// Draw File transfer for the active tab: the Local list over the
    /// Remote one (or side by side), the arrow buttons between them, and
    /// the queue under them.
    #[allow(clippy::too_many_lines)]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Handle,
        tab: Option<ActiveTab<'_>>,
        settings: &mut crate::settings::Settings,
    ) -> FilesOutput {
        let mut out = FilesOutput::default();
        let ctx = ui.ctx().clone();
        // A press anywhere outside the pane gives the keyboard back.
        let pane = ui.max_rect();
        if ui.input(|i| {
            i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !pane.contains(p))
        }) {
            self.focus = None;
        }
        if !self.local.ready {
            self.local.ready = true;
            let d = settings.download_dir();
            if let Err(e) = self.local_open(d.clone(), None) {
                self.local.dir = d;
                self.local.path_edit = self.local.dir.display().to_string();
                self.local.error = Some(e);
            }
        }
        // The server side: its browser, when the tab is connected.
        let connected = tab
            .as_ref()
            .is_some_and(|t| matches!(t.session.status(), crate::session::Status::Connected(_)));
        if let Some(t) = &tab
            && !connected
        {
            self.forget_tab(t.id);
        }
        if let Some(t) = tab.as_ref().filter(|_| connected) {
            self.poll_browser(rt, &ctx, t, &mut out, Some(settings));
        }
        let host = tab.as_ref().map(|t| t.name.to_owned()).unwrap_or_default();
        let mut acts: Vec<Act> = Vec::new();

        // Title row: bookmarks, Sync, layout, Follow terminal.
        ui.horizontal_wrapped(|ui| {
            if !host.is_empty() {
                ui.weak(&host);
            }
            let t = &mut settings.transfer;
            ui.menu_button("★ Bookmarks", |ui| {
                let mut shown = 0;
                for (i, b) in t.bookmarks.iter().enumerate() {
                    if !b.host.is_empty() && b.host != host {
                        continue;
                    }
                    shown += 1;
                    let mut tip = Vec::new();
                    if !b.local.is_empty() {
                        tip.push(format!("Local: {}", b.local));
                    }
                    if !b.remote.is_empty() {
                        tip.push(format!("Remote: {}", b.remote));
                    }
                    if !b.host.is_empty() {
                        tip.push(format!("Only for {}", b.host));
                    }
                    ui.menu_button(&b.name, |ui| {
                        if ui.button("Open").clicked() {
                            acts.push(Act::Bookmark(i));
                            ui.close();
                        }
                        if ui.button("Rename…").clicked() {
                            reset_inline_field(ui.ctx(), "bookmark");
                            self.bookmark_edit = Some(BookmarkEdit {
                                name: b.name.clone(),
                                only_host: !b.host.is_empty(),
                                index: Some(i),
                            });
                            ui.close();
                        }
                        if ui.button("Delete").clicked() {
                            self.bookmark_edit = None;
                            acts.push(Act::DeleteBookmark(i));
                            ui.close();
                        }
                    })
                    .response
                    .on_hover_text(tip.join("\n"));
                }
                if shown == 0 {
                    ui.weak("No bookmarks yet.");
                }
                ui.separator();
                if ui.button("Add bookmark here…").clicked() {
                    reset_inline_field(ui.ctx(), "bookmark");
                    self.bookmark_edit = Some(BookmarkEdit {
                        name: String::new(),
                        only_host: connected,
                        index: None,
                    });
                    ui.close();
                }
            });
            if ui
                .selectable_label(t.sync, "⇆ Sync")
                .on_hover_text(
                    "Sync browsing: opening a folder in one list opens the folder of the same name in the other, and going up goes up in both",
                )
                .clicked()
            {
                t.sync = !t.sync;
                self.note = None;
            }
            ui.menu_button("Layout", |ui| {
                ui.radio_value(&mut t.stacked, true, "One above the other");
                ui.radio_value(&mut t.stacked, false, "Side by side");
                ui.checkbox(&mut t.swapped, "Remote first");
                if ui.button("Share evenly").clicked() {
                    t.share = 50.0;
                    ui.close();
                }
            });
            if let Some(b) = tab.as_ref().and_then(|t| self.browsers.get_mut(&t.id)) {
                let shell_cwd = tab.as_ref().and_then(|t| t.cwd.clone());
                let follow = ui
                    .selectable_label(b.follow, "Follow terminal")
                    .on_hover_text(if shell_cwd.is_some() {
                        "Show the folder the shell is in after each cd"
                    } else {
                        "Needs a shell that reports its folder (OSC 7), see the guide"
                    });
                if follow.clicked() {
                    b.follow = !b.follow;
                    if b.follow {
                        b.followed = None;
                    }
                }
            }
        });
        // Filter, over both lists.
        ui.horizontal(|ui| {
            let f = ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Filter by name (both lists): part of a name, or *.log")
                    .desired_width(ui.available_width() - 80.0),
            );
            if f.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.filter.clear();
            }
            if ui
                .button("↻ Refresh")
                .on_hover_text("Read both lists again (F5)")
                .clicked()
            {
                acts.push(Act::Refresh(Side::Local));
                acts.push(Act::Refresh(Side::Remote));
            }
        });
        self.bookmark_box(ui, settings, &host, connected, tab.as_ref().map(|t| t.id));
        if let Some(b) = tab.as_ref().and_then(|t| self.browsers.get_mut(&t.id)) {
            b.inline_boxes(ui, rt, &ctx);
        }

        // The lists and the gap between them.
        let t = settings.transfer.clone();
        let queue_h = if self.transfers.is_empty() {
            0.0
        } else {
            (ui.available_height() * 0.22).clamp(70.0, 200.0)
        };
        let note_h = 22.0;
        let full = ui.available_rect_before_wrap();
        let lists = Rect::from_min_max(
            full.min,
            pos2(
                full.max.x,
                (full.max.y - queue_h - note_h).max(full.min.y + 120.0),
            ),
        );
        ui.allocate_rect(lists, egui::Sense::hover());
        let gap = 30.0;
        let share = (t.share / 100.0).clamp(0.15, 0.85);
        let (a, g, b) = if t.stacked {
            let h = (lists.height() - gap) * share;
            (
                Rect::from_min_size(lists.min, vec2(lists.width(), h)),
                Rect::from_min_size(lists.min + vec2(0.0, h), vec2(lists.width(), gap)),
                Rect::from_min_max(lists.min + vec2(0.0, h + gap), lists.max),
            )
        } else {
            let w = (lists.width() - gap) * share;
            (
                Rect::from_min_size(lists.min, vec2(w, lists.height())),
                Rect::from_min_size(lists.min + vec2(w, 0.0), vec2(gap, lists.height())),
                Rect::from_min_max(lists.min + vec2(w + gap, 0.0), lists.max),
            )
        };
        let (local_r, remote_r) = if t.swapped { (b, a) } else { (a, b) };
        {
            let ui = &mut ui.new_child(egui::UiBuilder::new().max_rect(local_r));
            self.local_pane(ui, &t, &mut acts);
        }
        {
            let ui = &mut ui.new_child(egui::UiBuilder::new().max_rect(remote_r));
            match (&tab, connected) {
                (None, _) => {
                    pane_heading(ui, "Remote");
                    ui.weak("Connect a session to see its files.");
                }
                (Some(_), false) => {
                    pane_heading(ui, "Remote");
                    ui.weak("This tab is not connected.");
                }
                (Some(tb), true) => self.remote_pane(ui, tb.id, &t, &mut acts),
            }
        }
        // The gap: the arrow buttons, and a handle to share the room.
        let drag = ui.interact(g, egui::Id::unique("files-gap"), egui::Sense::drag());
        if drag.hovered() || drag.dragged() {
            ctx.set_cursor_icon(if t.stacked {
                egui::CursorIcon::ResizeVertical
            } else {
                egui::CursorIcon::ResizeHorizontal
            });
        }
        if drag.dragged() {
            let d = drag.drag_delta();
            let (moved, room) = if t.stacked {
                (d.y, lists.height() - gap)
            } else {
                (d.x, lists.width() - gap)
            };
            let s = &mut settings.transfer.share;
            *s = (*s + moved / room.max(1.0) * 100.0).clamp(15.0, 85.0);
        }
        // Arrows point the way the files go.
        let local_first = !t.swapped;
        let (to_second, to_first) = if t.stacked {
            ("↓", "↑")
        } else {
            ("→", "←")
        };
        let (up_arrow, down_arrow) = if local_first {
            (to_second, to_first)
        } else {
            (to_first, to_second)
        };
        let buttons = if t.stacked {
            Rect::from_center_size(g.center(), vec2(80.0, gap - 6.0))
        } else {
            Rect::from_center_size(g.center(), vec2(gap - 4.0, 64.0))
        };
        {
            let ui = &mut ui.new_child(egui::UiBuilder::new().max_rect(buttons));
            let mut draw = |ui: &mut egui::Ui| {
                if ui
                    .add_enabled(connected, egui::Button::new(up_arrow))
                    .on_hover_text("Upload the Local selection to the Remote folder (Ctrl+Enter)")
                    .clicked()
                {
                    acts.push(Act::Send(Side::Local));
                }
                if ui
                    .add_enabled(connected, egui::Button::new(down_arrow))
                    .on_hover_text("Download the Remote selection to the Local folder (Ctrl+Enter)")
                    .clicked()
                {
                    acts.push(Act::Send(Side::Remote));
                }
            };
            if t.stacked {
                ui.horizontal_centered(&mut draw);
            } else {
                ui.vertical_centered(&mut draw);
            }
        }
        // The line under the lists.
        ui.horizontal(|ui| {
            let line = self
                .note
                .clone()
                .or_else(|| self.local.error.clone().map(|e| format!("Local: {e}")))
                .or_else(|| {
                    tab.as_ref()
                        .and_then(|t| self.browsers.get(&t.id))
                        .and_then(|b| b.error.clone())
                        .map(|e| format!("Remote: {e}"))
                });
            if let Some(line) = line {
                ui.colored_label(crate::ui_colours::on(ui, WARN), line);
            } else {
                let picked = self.local.sel.names.len()
                    + tab
                        .as_ref()
                        .and_then(|t| self.browsers.get(&t.id))
                        .map_or(0, |b| b.sel.names.len());
                ui.weak(if picked == 0 {
                    "Enter or a double click opens a folder or sends a file across.".to_owned()
                } else {
                    format!(
                        "{picked} selected. Ctrl+Enter or the arrows send the selection across."
                    )
                });
            }
        });

        let tab_id = tab.as_ref().map(|t| t.id);
        let name = tab.as_ref().map_or("", |t| t.name);
        for act in acts {
            self.act(act, rt, &ctx, tab_id, name, settings, &host, &mut out);
        }
        // Confirmations and transfers that wait for them.
        if let Some(id) = tab_id {
            self.confirmations(rt, &ctx, id, name);
        }
        ui.separator();
        self.transfers_ui(ui, rt, &ctx, name, &mut out);
        out
    }

    /// The name box for a new or renamed bookmark.
    fn bookmark_box(
        &mut self,
        ui: &mut egui::Ui,
        settings: &mut crate::settings::Settings,
        host: &str,
        connected: bool,
        tab: Option<u64>,
    ) {
        let Some(edit) = &mut self.bookmark_edit else {
            return;
        };
        let mut done = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(if edit.index.is_some() {
                "Rename bookmark:"
            } else {
                "Bookmark name:"
            });
            let enter = inline_field(ui, "bookmark", &mut edit.name, "name", 140.0);
            if !host.is_empty() {
                ui.checkbox(&mut edit.only_host, "Only for this host");
            }
            if ui.button("Save").clicked() || enter {
                done = Some(true);
            }
            if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                done = Some(false);
            }
        });
        match done {
            Some(true) if edit.name.trim().is_empty() => {
                self.note = Some("A bookmark needs a name.".into());
            }
            Some(true) => {
                let name = fero_core::sanitize::single_line(edit.name.trim());
                let host = if edit.only_host {
                    host.to_owned()
                } else {
                    String::new()
                };
                let bookmarks = &mut settings.transfer.bookmarks;
                if let Some(i) = edit.index {
                    if let Some(b) = bookmarks.get_mut(i) {
                        b.name = name;
                        b.host = host;
                    }
                } else {
                    let remote = tab
                        .filter(|_| connected)
                        .and_then(|id| self.browsers.get(&id))
                        .filter(|b| matches!(b.conn, Conn::Ready(_)))
                        .map(|b| b.cwd.clone())
                        .unwrap_or_default();
                    bookmarks.push(crate::settings::Bookmark {
                        name,
                        local: self.local.dir.display().to_string(),
                        remote,
                        host,
                    });
                }
                self.bookmark_edit = None;
                self.note = None;
            }
            Some(false) => self.bookmark_edit = None,
            None => {}
        }
    }

    /// The Local list with its path bar.
    fn local_pane(
        &mut self,
        ui: &mut egui::Ui,
        t: &crate::settings::Transfer,
        acts: &mut Vec<Act>,
    ) {
        ui.horizontal(|ui| {
            ui.label("Local");
            if ui
                .small_button("↑")
                .on_hover_text("The folder above (Backspace)")
                .clicked()
            {
                acts.push(Act::Up(Side::Local));
            }
            if ui
                .small_button("⌂")
                .on_hover_text("Your home folder")
                .clicked()
            {
                acts.push(Act::Home(Side::Local));
            }
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.local.path_edit)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let p = crate::localfs::typed(&self.local.dir, &self.local.path_edit);
                acts.push(Act::GoLocal(p));
            }
        });
        let rows = crate::filelist::view(&self.local.listing.items, &self.filter, t.local_sort);
        let mut sort = t.local_sort;
        let local_dir = self.local.dir.clone();
        let mut menu = |ui: &mut egui::Ui, item: Option<&Item>| {
            if let Some(item) = item {
                let label = if item.is_dir_like() { "Open" } else { "Upload" };
                if ui.button(label).clicked() {
                    acts.push(Act::Open(Side::Local, item.name.clone()));
                    ui.close();
                }
                if ui.button("Upload the selection").clicked() {
                    acts.push(Act::Send(Side::Local));
                    ui.close();
                }
                if ui.button("Copy path").clicked() {
                    acts.push(Act::CopyPath(Side::Local, item.name.clone()));
                    ui.close();
                }
                ui.separator();
            }
            if ui.button("Refresh (F5)").clicked() {
                acts.push(Act::Refresh(Side::Local));
                ui.close();
            }
            if ui.button("Home folder").clicked() {
                acts.push(Act::Home(Side::Local));
                ui.close();
            }
        };
        let events = List {
            id: egui::Id::unique("files-local"),
            items: &self.local.listing.items,
            rows: &rows,
            sort: &mut sort,
            selection: &mut self.local.sel,
            focused: self.focus == Some(Side::Local),
            rights: false,
            empty: if self.filter.trim().is_empty() {
                "This folder is empty."
            } else {
                "Nothing here matches the filter."
            },
            up_row: local_dir.parent().is_some(),
        }
        .show(ui, &mut menu);
        if sort != t.local_sort {
            acts.push(Act::Sort(Side::Local, sort));
        }
        self.list_events(Side::Local, events, acts);
    }

    /// The Remote list with its path bar (the tab is connected).
    fn remote_pane(
        &mut self,
        ui: &mut egui::Ui,
        tab: u64,
        t: &crate::settings::Transfer,
        acts: &mut Vec<Act>,
    ) {
        let filter = self.filter.clone();
        let focused = self.focus == Some(Side::Remote);
        let Some(b) = self.browsers.get_mut(&tab) else {
            return;
        };
        match &b.conn {
            Conn::None | Conn::Opening(_) => {
                pane_heading(ui, "Remote");
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Opening SFTP…");
                });
                return;
            }
            Conn::Failed(e) => {
                pane_heading(ui, "Remote");
                ui.colored_label(
                    crate::ui_colours::on(ui, WARN),
                    format!("SFTP is not available: {e}"),
                );
                if ui.button("Try again").clicked() {
                    b.conn = Conn::None;
                }
                return;
            }
            Conn::Ready(_) => {}
        }
        ui.horizontal(|ui| {
            ui.label("Remote");
            if ui
                .small_button("↑")
                .on_hover_text("The folder above (Backspace)")
                .clicked()
            {
                acts.push(Act::Up(Side::Remote));
            }
            if ui
                .small_button("⌂")
                .on_hover_text("Your home folder on the server")
                .clicked()
            {
                acts.push(Act::Home(Side::Remote));
            }
            if b.loading.is_some() || b.op.is_some() || b.upload_check.is_some() {
                ui.spinner();
            }
            let r = ui.add(
                egui::TextEdit::singleline(&mut b.path_edit)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                acts.push(Act::GoRemote(b.path_edit.trim().to_owned()));
            }
        });
        let rows = crate::filelist::view(&b.items, &filter, t.remote_sort);
        let mut sort = t.remote_sort;
        let mut menu = |ui: &mut egui::Ui, item: Option<&Item>| {
            if let Some(item) = item {
                let label = if item.is_dir_like() {
                    "Open"
                } else {
                    "Download"
                };
                if ui.button(label).clicked() {
                    acts.push(Act::Open(Side::Remote, item.name.clone()));
                    ui.close();
                }
                if ui.button("Download the selection").clicked() {
                    acts.push(Act::Send(Side::Remote));
                    ui.close();
                }
                if ui.button("Rename… (F2)").clicked() {
                    acts.push(Act::Rename(item.name.clone()));
                    ui.close();
                }
                if ui.button("Copy path").clicked() {
                    acts.push(Act::CopyPath(Side::Remote, item.name.clone()));
                    ui.close();
                }
                if ui.button("Delete… (Del)").clicked() {
                    acts.push(Act::Delete(item.name.clone()));
                    ui.close();
                }
                ui.separator();
            }
            if ui.button("New folder…").clicked() {
                acts.push(Act::NewFolder);
                ui.close();
            }
            if ui.button("Upload a file by path…").clicked() {
                acts.push(Act::UploadPath);
                ui.close();
            }
            if ui.button("Refresh (F5)").clicked() {
                acts.push(Act::Refresh(Side::Remote));
                ui.close();
            }
            if ui.button("Home folder").clicked() {
                acts.push(Act::Home(Side::Remote));
                ui.close();
            }
        };
        let events = List {
            id: egui::Id::unique("files-remote"),
            items: &b.items,
            rows: &rows,
            sort: &mut sort,
            selection: &mut b.sel,
            focused,
            rights: true,
            empty: if filter.trim().is_empty() {
                "This folder is empty."
            } else {
                "Nothing here matches the filter."
            },
            up_row: b.cwd != "/",
        }
        .show(ui, &mut menu);
        if sort != t.remote_sort {
            acts.push(Act::Sort(Side::Remote, sort));
        }
        self.list_events(Side::Remote, events, acts);
    }

    /// A list's events as acts.
    fn list_events(
        &mut self,
        side: Side,
        events: Vec<crate::filelist::Event>,
        acts: &mut Vec<Act>,
    ) {
        use crate::filelist::Event;
        for e in events {
            match e {
                Event::Focused => {
                    self.focus = Some(side);
                    self.note = None;
                }
                Event::Open(n) => acts.push(Act::Open(side, n)),
                Event::Send => acts.push(Act::Send(side)),
                Event::Up => acts.push(Act::Up(side)),
                Event::Refresh => acts.push(Act::Refresh(side)),
                Event::Escape => acts.push(Act::Escape),
                Event::Delete if side == Side::Remote => {
                    if let Some(n) = self.cursor_name(side) {
                        acts.push(Act::Delete(n));
                    }
                }
                Event::Rename if side == Side::Remote => {
                    if let Some(n) = self.cursor_name(side) {
                        acts.push(Act::Rename(n));
                    }
                }
                Event::Delete | Event::Rename => {
                    self.note = Some(
                        "Deleting and renaming local files: use your file manager for now.".into(),
                    );
                }
            }
        }
    }

    /// The selected row the keyboard is on, else the only one selected.
    fn cursor_name(&self, side: Side) -> Option<String> {
        let sel = match side {
            Side::Local => &self.local.sel,
            Side::Remote => {
                &self
                    .browsers
                    .values()
                    .find(|b| !b.sel.names.is_empty())?
                    .sel
            }
        };
        sel.cursor()
            .filter(|c| sel.names.contains(*c))
            .map(str::to_owned)
            .or_else(|| {
                (sel.names.len() == 1)
                    .then(|| sel.names.iter().next().cloned())
                    .flatten()
            })
    }

    /// Do what was asked.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn act(
        &mut self,
        act: Act,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: Option<u64>,
        tab_name: &str,
        settings: &mut crate::settings::Settings,
        host: &str,
        out: &mut FilesOutput,
    ) {
        let sync = settings.transfer.sync;
        if !matches!(act, Act::Sort(..) | Act::Escape) {
            self.note = None;
        }
        let remote_ready = tab
            .and_then(|id| self.browsers.get(&id))
            .is_some_and(|b| matches!(b.conn, Conn::Ready(_)));
        match act {
            Act::Sort(Side::Local, s) => settings.transfer.local_sort = s,
            Act::Sort(Side::Remote, s) => settings.transfer.remote_sort = s,
            Act::Escape => {
                if self.filter.is_empty() {
                    self.focus = None;
                } else {
                    self.filter.clear();
                }
            }
            Act::Open(Side::Local, name) => {
                let Some(item) = self
                    .local
                    .listing
                    .items
                    .iter()
                    .find(|i| i.name == name)
                    .cloned()
                else {
                    return;
                };
                let path = self.local.listing.path(&self.local.dir, &name);
                if !item.is_dir_like() {
                    if let Some(id) = tab.filter(|_| remote_ready) {
                        self.upload_paths(id, vec![path]);
                    } else {
                        self.note = Some("Connect a session to upload to it.".into());
                    }
                } else if sync && remote_ready {
                    let id = tab.expect("remote is ready");
                    let b = self.browsers.get_mut(&id).expect("ready");
                    if b.items.iter().any(|i| i.name == name && i.is_dir_like()) {
                        let r = join(&b.cwd, &name);
                        b.list_then(rt, ctx, r, path);
                    } else {
                        self.note = Some(format!(
                            "Sync browsing: the server has no folder \u{201c}{}\u{201d} here, so neither list moved.",
                            item.display
                        ));
                    }
                } else if let Err(e) = self.local_open(path, Some(settings)) {
                    self.local.error = Some(e);
                }
            }
            Act::Open(Side::Remote, name) => {
                let Some(id) = tab else { return };
                let local_dir = self.local.dir.clone();
                let local_match = self
                    .local
                    .listing
                    .items
                    .iter()
                    .find(|i| i.name == name && i.is_dir_like())
                    .map(|i| self.local.listing.path(&local_dir, &i.name));
                let Some(b) = self.browsers.get_mut(&id) else {
                    return;
                };
                let Some(item) = b.items.iter().find(|i| i.name == name).cloned() else {
                    return;
                };
                let path = join(&b.cwd, &name);
                if !item.is_dir_like() {
                    let entries: Vec<DirEntry> = b
                        .entries
                        .iter()
                        .filter(|e| e.name == name)
                        .cloned()
                        .collect();
                    self.download(rt, ctx, id, tab_name, &entries, out);
                } else if sync {
                    match local_match {
                        Some(local) => b.list_then(rt, ctx, path, local),
                        None => {
                            self.note = Some(format!(
                                "Sync browsing: the Local folder has no folder \u{201c}{}\u{201d}, so neither list moved.",
                                item.display
                            ));
                        }
                    }
                } else {
                    b.list(rt, ctx, path);
                }
            }
            Act::Send(Side::Local) => {
                let Some(id) = tab.filter(|_| remote_ready) else {
                    self.note = Some("Connect a session to upload to it.".into());
                    return;
                };
                let mut paths = Vec::new();
                for item in &self.local.listing.items {
                    if !self.local.sel.names.contains(&item.name) {
                        continue;
                    }
                    if item.is_dir_like() {
                        out.toasts.push(format!(
                            "{}: sending whole folders is not supported yet",
                            item.display
                        ));
                    } else {
                        paths.push(self.local.listing.path(&self.local.dir, &item.name));
                    }
                }
                if paths.is_empty() {
                    self.note = Some("Select files in the Local list to upload them.".into());
                } else {
                    self.upload_paths(id, paths);
                }
            }
            Act::Send(Side::Remote) => {
                let Some(id) = tab.filter(|_| remote_ready) else {
                    return;
                };
                let entries = self
                    .browsers
                    .get(&id)
                    .map(Browser::selected)
                    .unwrap_or_default();
                if entries.is_empty() {
                    self.note = Some("Select files in the Remote list to download them.".into());
                } else {
                    self.download(rt, ctx, id, tab_name, &entries, out);
                }
            }
            Act::Up(Side::Local) => {
                let up = crate::localfs::parent(&self.local.dir);
                if sync && remote_ready {
                    let b = self.browsers.get_mut(&tab.expect("ready")).expect("ready");
                    let r = parent(&b.cwd);
                    b.list_then(rt, ctx, r, up);
                } else if let Err(e) = self.local_open(up, Some(settings)) {
                    self.local.error = Some(e);
                }
            }
            Act::Up(Side::Remote) => {
                let up = crate::localfs::parent(&self.local.dir);
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    let r = parent(&b.cwd);
                    if sync {
                        b.list_then(rt, ctx, r, up);
                    } else {
                        b.list(rt, ctx, r);
                    }
                }
            }
            Act::Refresh(Side::Local) => {
                if let Err(e) = self.local_open(self.local.dir.clone(), None) {
                    self.local.error = Some(e);
                }
            }
            Act::Refresh(Side::Remote) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    let p = b.cwd.clone();
                    b.list(rt, ctx, p);
                }
            }
            Act::Home(Side::Local) => {
                if let Some(h) = feroshell_platform::home_dir()
                    && let Err(e) = self.local_open(h, Some(settings))
                {
                    self.local.error = Some(e);
                }
            }
            Act::Home(Side::Remote) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    b.list(rt, ctx, ".".into());
                }
            }
            Act::GoLocal(p) => {
                if let Err(e) = self.local_open(p, Some(settings)) {
                    self.local.error = Some(e);
                }
            }
            Act::GoRemote(p) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    b.list(rt, ctx, p);
                }
            }
            Act::Bookmark(i) => {
                let Some(bm) = settings.transfer.bookmarks.get(i).cloned() else {
                    return;
                };
                if !bm.local.is_empty()
                    && let Err(e) =
                        self.local_open(feroshell_platform::expand_home(&bm.local), Some(settings))
                {
                    self.local.error = Some(e);
                }
                if !bm.remote.is_empty() {
                    match tab
                        .and_then(|id| self.browsers.get_mut(&id))
                        .filter(|_| remote_ready)
                    {
                        Some(b) => {
                            b.follow = false;
                            b.list(rt, ctx, bm.remote.clone());
                        }
                        None => {
                            self.note = Some(format!(
                                "Connect {} to open the bookmark's Remote folder.",
                                if bm.host.is_empty() {
                                    "a session"
                                } else {
                                    bm.host.as_str()
                                }
                            ));
                        }
                    }
                }
                let _ = host;
            }
            Act::DeleteBookmark(i) => {
                if i < settings.transfer.bookmarks.len() {
                    settings.transfer.bookmarks.remove(i);
                }
            }
            Act::CopyPath(Side::Local, name) => {
                let p = self.local.listing.path(&self.local.dir, &name);
                ctx.copy_text(p.display().to_string());
            }
            Act::CopyPath(Side::Remote, name) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get(&id)) {
                    ctx.copy_text(join(&b.cwd, &name));
                }
            }
            Act::Rename(name) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    reset_inline_field(ctx, "rename");
                    b.rename = Some((name.clone(), name));
                }
            }
            Act::Delete(name) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id))
                    && let Some(e) = b.entries.iter().find(|e| e.name == name).cloned()
                {
                    b.confirm = Some(Confirm::Delete(e));
                }
            }
            Act::NewFolder => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    reset_inline_field(ctx, "mkdir");
                    b.new_folder = Some(String::new());
                }
            }
            Act::UploadPath => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    reset_inline_field(ctx, "upload");
                    b.upload_path = Some(String::new());
                }
            }
        }
    }

    /// Download server entries (files) to the Local list's folder.
    fn download(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: u64,
        tab_name: &str,
        entries: &[DirEntry],
        out: &mut FilesOutput,
    ) {
        let Some(b) = self.browsers.get(&tab) else {
            return;
        };
        let (Some(sftp), cwd) = (b.sftp(), b.cwd.clone()) else {
            return;
        };
        let dir = self.local.dir.clone();
        let mut started = 0;
        for e in entries {
            if e.is_dir() {
                out.toasts.push(format!(
                    "{}: sending whole folders is not supported yet",
                    e.display_name
                ));
                continue;
            }
            match download_job(&cwd, e, &dir) {
                Ok(job) => {
                    self.start(rt, ctx, sftp.clone(), (tab, tab_name), job);
                    started += 1;
                }
                Err(msg) => out.toasts.push(msg),
            }
        }
        if started > 0 {
            self.local_refresh_pending = true;
        }
    }

    /// Delete and Replace questions, and what follows a yes.
    fn confirmations(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: u64,
        name: &str,
    ) {
        let Some(b) = self.browsers.get_mut(&tab) else {
            return;
        };
        let mut replace_now: Vec<(PathBuf, String)> = Vec::new();
        if let Some(c) = &b.confirm {
            let (title, text, yes) = match c {
                Confirm::Delete(e) => (
                    "Delete on the server?",
                    format!(
                        "{} \"{}\" will be deleted on the server. This cannot be undone.{}",
                        if e.is_dir() { "The folder" } else { "The file" },
                        e.display_name,
                        if e.is_dir() {
                            " Only empty folders can be deleted."
                        } else {
                            ""
                        }
                    ),
                    "Delete",
                ),
                Confirm::Replace(items) => (
                    "Replace files on the server?",
                    format!(
                        "{} file(s) already exist in {}: {}",
                        items.len(),
                        b.cwd,
                        items
                            .iter()
                            .filter_map(|(l, _)| l
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    "Replace",
                ),
            };
            if let Some(answer) = crate::dialogs::confirm(ctx, "files-confirm", title, &text, yes) {
                let c = b.confirm.take();
                if answer {
                    match c {
                        Some(Confirm::Delete(e)) => {
                            let path = join(&b.cwd, &e.name);
                            let dir = e.is_dir();
                            b.run_op(rt, ctx, move |s| {
                                Box::pin(async move {
                                    if dir {
                                        s.remove_dir(&path).await
                                    } else {
                                        s.remove_file(&path).await
                                    }
                                })
                            });
                        }
                        Some(Confirm::Replace(items)) => replace_now = items,
                        None => {}
                    }
                }
            }
        }
        let Some(sftp) = b.sftp() else { return };
        for (local, remote) in replace_now {
            let total = std::fs::metadata(&local).ok().map(|m| m.len());
            self.start(
                rt,
                ctx,
                sftp.clone(),
                (tab, name),
                Job {
                    direction: Direction::Upload,
                    remote,
                    local,
                    total,
                    resume: false,
                },
            );
        }
    }

    fn transfers_ui(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab_name: &str,
        out: &mut FilesOutput,
    ) {
        if self.transfers.is_empty() {
            return;
        }
        let mut remove = None;
        let mut resume = None;
        ui.horizontal(|ui| {
            ui.strong("Transfers");
            if ui.small_button("Clear finished").clicked() {
                self.transfers.retain(|t| t.state() == TState::Running);
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("transfers")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for t in self.transfers.iter().rev() {
                    let state = t.state();
                    let done = t.done.load(Ordering::Relaxed);
                    let arrow = match t.direction {
                        Direction::Download => "⬇",
                        Direction::Upload => "⬆",
                    };
                    ui.label(format!("{arrow} {}", t.label))
                        .on_hover_text(format!("{}\n{}", t.remote, t.local.display()));
                    #[allow(clippy::cast_precision_loss)]
                    let frac = t
                        .total
                        .filter(|&n| n > 0)
                        .map_or(0.0, |n| done as f32 / n as f32);
                    let elapsed = t
                        .finished
                        .unwrap_or_else(|| t.started.elapsed())
                        .as_secs_f64()
                        .max(0.001);
                    #[allow(
                        clippy::cast_precision_loss,
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss
                    )]
                    let rate = ((done.saturating_sub(t.base.load(Ordering::Relaxed))) as f64
                        / elapsed) as u64;
                    let size = match t.total {
                        Some(n) => format!("{} / {}", human_size(done), human_size(n)),
                        None => human_size(done),
                    };
                    let text = match &state {
                        TState::Running => format!("{size} · {}/s", human_size(rate)),
                        TState::Done => format!("done · {size}"),
                        TState::Failed(e) => format!("failed: {e}"),
                        TState::Cancelled => format!("cancelled · {size}"),
                    };
                    ui.add(
                        egui::ProgressBar::new(if state == TState::Done { 1.0 } else { frac })
                            .text(RichText::new(text).small()),
                    );
                    ui.horizontal(|ui| match state {
                        TState::Running => {
                            if ui.small_button("Cancel").clicked() {
                                t.cancel.store(true, Ordering::Relaxed);
                            }
                        }
                        TState::Failed(_) | TState::Cancelled => {
                            if ui.small_button("Resume").clicked() {
                                resume = Some(t.id);
                            }
                            if ui.small_button("Remove").clicked() {
                                remove = Some(t.id);
                            }
                        }
                        TState::Done => {
                            if ui.small_button("Remove").clicked() {
                                remove = Some(t.id);
                            }
                            if t.direction == Direction::Download
                                && ui.small_button("Copy path").clicked()
                            {
                                ui.ctx().copy_text(t.local.display().to_string());
                            }
                        }
                    });
                    ui.add_space(4.0);
                }
            });
        if let Some(id) = remove {
            self.transfers.retain(|t| t.id != id);
        }
        if let Some(id) = resume
            && let Err(e) = self.resume(rt, ctx, id, tab_name)
        {
            out.toasts.push(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_times_modes() {
        assert_eq!(human_size(999), "999 B");
        assert_eq!(human_size(1_500), "1.5 KB");
        assert_eq!(human_size(12_345_678), "12.3 MB");
        assert_eq!(format_time(0), "1970-01-01 00:00");
        assert_eq!(format_time(1_795_900_000), "2026-11-28 21:06");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00");
    }

    #[test]
    fn unique_local_names() {
        let dir = std::env::temp_dir().join(format!("feroshell-unique-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(unique_path(&dir, "a.txt"), dir.join("a.txt"));
        std::fs::write(dir.join("a.txt"), b"").unwrap();
        assert_eq!(unique_path(&dir, "a.txt"), dir.join("a (1).txt"));
        std::fs::write(dir.join("a (1).txt.feroshell-part"), b"").unwrap();
        assert_eq!(unique_path(&dir, "a.txt"), dir.join("a (2).txt"));
        std::fs::write(dir.join("noext"), b"").unwrap();
        assert_eq!(unique_path(&dir, "noext"), dir.join("noext (1)"));
        std::fs::write(dir.join(".bashrc"), b"").unwrap();
        assert_eq!(unique_path(&dir, ".bashrc"), dir.join(".bashrc (1)"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
