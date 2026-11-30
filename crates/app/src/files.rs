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

use eframe::egui::{self, Color32, RichText};
use fero_core::sftp::{EntryKind, join, parent};
use tokio::io::AsyncSeekExt;
use tokio::sync::oneshot;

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

/// `drwxr-xr-x` from Unix mode bits.
#[must_use]
pub fn format_mode(mode: u32, kind: EntryKind) -> String {
    let t = match kind {
        EntryKind::Dir => 'd',
        EntryKind::Symlink => 'l',
        EntryKind::File => '-',
        _ => '?',
    };
    let mut s = String::from(t);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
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
    selected: Option<String>,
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
            selected: None,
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
        let Some(sftp) = self.sftp() else { return };
        self.loading = Some(spawn(rt, ctx, async move {
            let abs = sftp.canonicalize(&path).await.map_err(|e| e.to_string())?;
            let entries = sftp.list(&abs).await.map_err(|e| e.to_string())?;
            Ok((abs, entries))
        }));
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
        if let Some(r) = b.loading.as_ref().and_then(Pending::poll) {
            b.loading = None;
            match r {
                Ok((cwd, entries)) => {
                    b.path_edit.clone_from(&cwd);
                    b.cwd = cwd;
                    b.entries = entries;
                    b.error = None;
                    b.selected = None;
                }
                Err(e) => b.error = Some(e),
            }
        }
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
                if let TState::Failed(e) = t.state() {
                    out.toasts.push(format!("{}: {e}", t.label));
                }
            }
        }
        if refresh && let Some(b) = self.browsers.get_mut(&tab.id) {
            let cwd = b.cwd.clone();
            b.list(rt, ctx, cwd);
        }
    }

    /// Draw the files page for the active tab (or a hint without one).
    #[allow(clippy::too_many_lines)]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Handle,
        tab: Option<ActiveTab<'_>>,
        download_dir: &Path,
    ) -> FilesOutput {
        let mut out = FilesOutput::default();
        let ctx = ui.ctx().clone();
        let Some(tab) = tab else {
            ui.weak("Connect a session to browse its files.");
            self.transfers_ui(ui, rt, &ctx, "", &mut out);
            return out;
        };
        if !matches!(tab.session.status(), crate::session::Status::Connected(_)) {
            ui.weak("This tab is not connected.");
            self.forget_tab(tab.id);
            self.transfers_ui(ui, rt, &ctx, tab.name, &mut out);
            return out;
        }
        self.poll_browser(rt, &ctx, &tab, &mut out);
        let mut start_download: Option<DirEntry> = None;
        let b = self.browsers.get_mut(&tab.id).expect("created in poll");
        match &b.conn {
            Conn::None | Conn::Opening(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Opening SFTP…");
                });
            }
            Conn::Failed(e) => {
                ui.colored_label(
                    crate::ui_colours::on(ui, WARN),
                    format!("SFTP is not available: {e}"),
                );
                if ui.button("Try again").clicked() {
                    b.conn = Conn::None;
                }
            }
            Conn::Ready(_) => {
                // Path bar.
                ui.horizontal(|ui| {
                    if ui
                        .small_button("⬆")
                        .on_hover_text("Parent folder")
                        .clicked()
                    {
                        let p = parent(&b.cwd);
                        b.list(rt, &ctx, p);
                    }
                    if ui.small_button("⌂").on_hover_text("Home folder").clicked() {
                        b.list(rt, &ctx, ".".into());
                    }
                    if ui.small_button("⟳").on_hover_text("Refresh").clicked() {
                        let p = b.cwd.clone();
                        b.list(rt, &ctx, p);
                    }
                    if ui.small_button("+").on_hover_text("New folder").clicked() {
                        reset_inline_field(&ctx, "mkdir");
                        b.new_folder = Some(String::new());
                    }
                    if ui
                        .small_button("Upload…")
                        .on_hover_text("Upload a local file here (or drop files on the window)")
                        .clicked()
                    {
                        reset_inline_field(&ctx, "upload");
                        b.upload_path = Some(String::new());
                    }
                    let follow = ui
                        .selectable_label(b.follow, "Follow")
                        .on_hover_text(if tab.cwd.is_some() {
                            "Follow the terminal: show the folder the shell is in after each cd"
                        } else {
                            "Follow the terminal: needs a shell that reports its folder (OSC 7), see the guide"
                        });
                    if follow.clicked() {
                        b.follow = !b.follow;
                        if b.follow {
                            // Go to the shell's folder now.
                            b.followed = None;
                        }
                    }
                    if b.loading.is_some() || b.op.is_some() || b.upload_check.is_some() {
                        ui.spinner();
                    }
                });
                let r = ui.add(
                    egui::TextEdit::singleline(&mut b.path_edit)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let p = b.path_edit.trim().to_owned();
                    b.list(rt, &ctx, p);
                }
                if let Some(e) = &b.error {
                    ui.colored_label(crate::ui_colours::on(ui, WARN), e);
                }
                if let Some(name) = &mut b.new_folder {
                    let mut done = None;
                    ui.horizontal(|ui| {
                        let enter = inline_field(ui, "mkdir", name, "folder name", 140.0);
                        if ui.button("Create").clicked() || enter {
                            done = Some(true);
                        }
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            done = Some(false);
                        }
                    });
                    match done {
                        Some(true) if !name.trim().is_empty() && !name.contains('/') => {
                            let path = join(&b.cwd, name.trim());
                            b.new_folder = None;
                            b.run_op(rt, &ctx, move |s| {
                                Box::pin(async move { s.mkdir(&path).await })
                            });
                        }
                        Some(true) => {
                            b.error = Some("a folder name must not be empty or contain /".into())
                        }
                        Some(false) => b.new_folder = None,
                        None => {}
                    }
                }
                if let Some(path) = &mut b.upload_path {
                    let mut done = None;
                    ui.horizontal(|ui| {
                        let enter = inline_field(ui, "upload", path, "local file path", 150.0);
                        if ui.button("Upload").clicked() || enter {
                            done = Some(true);
                        }
                        if ui.button("Cancel").clicked() {
                            done = Some(false);
                        }
                    });
                    match done {
                        Some(true) => {
                            let p = feroshell_platform::expand_home(path.trim());
                            if p.is_file() {
                                b.queued_uploads.push(p);
                                b.upload_path = None;
                            } else {
                                b.error = Some(format!("{} is not a file", p.display()));
                            }
                        }
                        Some(false) => b.upload_path = None,
                        None => {}
                    }
                }
                if let Some((old, new)) = &mut b.rename {
                    let mut done = None;
                    ui.horizontal(|ui| {
                        let enter = inline_field(ui, "rename", new, "", 140.0);
                        if ui.button("Rename").clicked() || enter {
                            done = Some(true);
                        }
                        if ui.button("Cancel").clicked() {
                            done = Some(false);
                        }
                    });
                    match done {
                        Some(true) if !new.trim().is_empty() && !new.contains('/') => {
                            let from = join(&b.cwd, old);
                            let to = join(&b.cwd, new.trim());
                            b.rename = None;
                            b.run_op(rt, &ctx, move |s| {
                                Box::pin(async move { s.rename(&from, &to).await })
                            });
                        }
                        Some(true) => {
                            b.error = Some("a name must not be empty or contain /".into())
                        }
                        Some(false) => b.rename = None,
                        None => {}
                    }
                }
                ui.separator();
                // Listing.
                let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
                let list_h = (ui.available_height() * 0.62).max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt(("files", tab.id))
                    .max_height(list_h)
                    .auto_shrink([false, false])
                    .show_rows(ui, row_h, b.entries.len() + 1, |ui, range| {
                        for i in range {
                            if i == 0 {
                                if ui
                                    .selectable_label(false, "../")
                                    .on_hover_text("Parent folder")
                                    .double_clicked()
                                {
                                    let p = parent(&b.cwd);
                                    b.list(rt, &ctx, p);
                                }
                                continue;
                            }
                            let e = b.entries[i - 1].clone();
                            // `ls -F` markers: they render in every font,
                            // unlike emoji.
                            let marker = match e.kind {
                                EntryKind::Dir => "/",
                                EntryKind::Symlink => "@",
                                _ => "",
                            };
                            let selected = b.selected.as_deref() == Some(e.name.as_str());
                            let size = if e.is_dir() {
                                String::new()
                            } else {
                                e.size.map(human_size).unwrap_or_default()
                            };
                            let r = ui
                                .horizontal(|ui| {
                                    let r = ui.selectable_label(
                                        selected,
                                        format!("{}{marker}", e.display_name),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.weak(RichText::new(size).small());
                                        },
                                    );
                                    r
                                })
                                .inner;
                            let mut tip = e.display_name.clone();
                            if let Some(m) = e.modified {
                                tip.push_str(&format!("\nmodified {} UTC", format_time(m)));
                            }
                            if let Some(p) = e.permissions {
                                tip.push_str(&format!("\n{}", format_mode(p, e.kind)));
                            }
                            let r = r.on_hover_text(tip);
                            if r.clicked() {
                                b.selected = Some(e.name.clone());
                            }
                            if r.double_clicked() {
                                if matches!(e.kind, EntryKind::Dir | EntryKind::Symlink) {
                                    let p = join(&b.cwd, &e.name);
                                    b.list(rt, &ctx, p);
                                } else {
                                    start_download = Some(e.clone());
                                }
                            }
                            r.context_menu(|ui| {
                                if e.is_dir() {
                                    if ui.button("Open").clicked() {
                                        let p = join(&b.cwd, &e.name);
                                        b.list(rt, &ctx, p);
                                        ui.close();
                                    }
                                } else if ui.button("Download").clicked() {
                                    start_download = Some(e.clone());
                                    ui.close();
                                }
                                if ui.button("Rename…").clicked() {
                                    reset_inline_field(ui.ctx(), "rename");
                                    b.rename = Some((e.name.clone(), e.name.clone()));
                                    ui.close();
                                }
                                if ui.button("Copy path").clicked() {
                                    ui.ctx().copy_text(join(&b.cwd, &e.name));
                                    ui.close();
                                }
                                ui.separator();
                                if ui.button("Delete…").clicked() {
                                    b.confirm = Some(Confirm::Delete(e.clone()));
                                    ui.close();
                                }
                            });
                        }
                    });
                ui.weak(RichText::new(format!(
                    "Double-click a file to download it to {}. Drop files on the window to upload here.",
                    download_dir.display()
                )).small());
            }
        }
        // Confirmations.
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
            if let Some(answer) = crate::dialogs::confirm(&ctx, "files-confirm", title, &text, yes)
            {
                let c = b.confirm.take();
                if answer {
                    match c {
                        Some(Confirm::Delete(e)) => {
                            let path = join(&b.cwd, &e.name);
                            let dir = e.is_dir();
                            b.run_op(rt, &ctx, move |s| {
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
        let cwd = b.cwd.clone();
        let sftp = b.sftp();
        if let Some(sftp) = sftp {
            if let Some(e) = start_download {
                match download_job(&cwd, &e, download_dir) {
                    Ok(job) => self.start(rt, &ctx, sftp.clone(), (tab.id, tab.name), job),
                    Err(msg) => out.toasts.push(msg),
                }
            }
            for (local, remote) in replace_now {
                let total = std::fs::metadata(&local).ok().map(|m| m.len());
                self.start(
                    rt,
                    &ctx,
                    sftp.clone(),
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
        }
        ui.separator();
        self.transfers_ui(ui, rt, &ctx, tab.name, &mut out);
        out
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
        assert_eq!(format_mode(0o40755, EntryKind::Dir), "drwxr-xr-x");
        assert_eq!(format_mode(0o100640, EntryKind::File), "-rw-r-----");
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
