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
use crate::session::{ExecOpener, SessionHandle, SftpResult};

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

/// The Remote selection dragged out of the window, ready for the system
/// drag.
pub struct DragOut {
    pub items: Vec<feroshell_dragout::Item>,
    pub fetch: Arc<dyn feroshell_dragout::Fetch>,
}

/// Downloads what is dragged out, when and where the drop's target says.
struct RemoteFetch {
    rt: tokio::runtime::Handle,
    ctx: egui::Context,
    sftp: Arc<Sftp>,
    cwd: String,
    /// In the order of the drag's items.
    entries: Vec<DirEntry>,
    reports: Arc<Mutex<Vec<(bool, String)>>>,
}

impl RemoteFetch {
    fn report(&self, problem: bool, m: String) {
        self.reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((problem, m));
        self.ctx.request_repaint();
    }
}

impl feroshell_dragout::Fetch for RemoteFetch {
    fn fetch(&self, jobs: &[(usize, PathBuf)], cancel: &Arc<AtomicBool>) -> Result<(), String> {
        let mut work: Vec<(DirEntry, PathBuf)> = Vec::new();
        for (i, to) in jobs {
            let e = self.entries.get(*i).ok_or("nothing to download")?;
            work.push((e.clone(), to.clone()));
        }
        let (sftp, cwd, ctx, cancel) = (
            self.sftp.clone(),
            self.cwd.clone(),
            self.ctx.clone(),
            cancel.clone(),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        // On the runtime: this thread (the window's, on Windows) only waits.
        self.rt.spawn(async move {
            let r = async {
                let mut files = 0usize;
                for (e, to) in work {
                    let dir = to
                        .parent()
                        .ok_or("no folder to download into")?
                        .to_path_buf();
                    let plan = crate::fileops::plan_download(&sftp, &cwd, vec![e], &dir).await;
                    if let Some(n) = plan.notes.first() {
                        return Err(n.clone());
                    }
                    // The target may have chosen another name than the
                    // one the drag offered (macOS): the top item is renamed.
                    let top = plan
                        .files
                        .first()
                        .and_then(|f| f.local.strip_prefix(&dir).ok())
                        .and_then(|rel| rel.components().next())
                        .map(|c| dir.join(c));
                    for f in plan.files {
                        if cancel.load(Ordering::Relaxed) {
                            return Err("Cancelled.".to_owned());
                        }
                        run_transfer(
                            sftp.clone(),
                            Direction::Download,
                            f.remote,
                            f.local,
                            false,
                            false,
                            Arc::new(AtomicU64::new(0)),
                            Arc::new(AtomicU64::new(0)),
                            cancel.clone(),
                            ctx.clone(),
                            Arc::new(Mutex::new(TState::Running)),
                            Check {
                                exec: None,
                                always: false,
                            },
                        )
                        .await?;
                        files += 1;
                    }
                    match top {
                        Some(top) if top != to => tokio::fs::rename(&top, &to)
                            .await
                            .map_err(|err| format!("{}: {err}", to.display()))?,
                        // An empty folder: nothing walked, so make it.
                        None if !to.exists() => tokio::fs::create_dir(&to)
                            .await
                            .map_err(|err| format!("{}: {err}", to.display()))?,
                        _ => {}
                    }
                }
                Ok::<usize, String>(files)
            }
            .await;
            let _ = tx.send(r);
        });
        match rx.recv() {
            Ok(Ok(n)) => {
                self.report(false, format!("Downloaded {n} file(s) for the drop."));
                Ok(())
            }
            Ok(Err(e)) => {
                let e = format!("Drag out: {e}");
                self.report(true, e.clone());
                Err(e)
            }
            Err(_) => Err("The download for the drop stopped.".into()),
        }
    }
}

/// The transfer for a walked file; `choice` for one that is there already.
fn job_of(f: crate::fileops::Planned, choice: Option<crate::fileops::Choice>) -> Job {
    use crate::fileops::Choice;
    let crate::fileops::Planned {
        upload,
        mut remote,
        mut local,
        total,
        alt_remote,
        ..
    } = f;
    let mut overwrite = false;
    match choice {
        Some(Choice::Overwrite) => overwrite = true,
        Some(Choice::KeepBoth) if upload => {
            if let Some(alt) = alt_remote {
                remote = alt;
            }
        }
        Some(Choice::KeepBoth) => {
            let dir = local.parent().map(Path::to_path_buf).unwrap_or_default();
            let name = local
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            local = unique_path(&dir, &name);
        }
        Some(Choice::Skip) | None => {}
    }
    Job {
        direction: if upload {
            Direction::Upload
        } else {
            Direction::Download
        },
        remote,
        local,
        total,
        resume: false,
        overwrite,
    }
}

/// One transfer to start.
struct Job {
    direction: Direction,
    remote: String,
    local: PathBuf,
    total: Option<u64>,
    resume: bool,
    /// Downloads: replace a local file of that name (the user said
    /// Overwrite). Uploads always replace (truncate) what they write to.
    overwrite: bool,
}

/// At most this many transfers run at once; the others wait.
const MAX_RUNNING: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TState {
    /// Waiting for a free slot.
    Queued,
    Running,
    /// Comparing SHA-256 sums on both ends.
    Verifying,
    /// Stopped where it was, to carry on later. `lost`: by a dropped
    /// connection; it carries on when the tab's files connect again.
    Paused {
        lost: bool,
    },
    /// With what the check said, if one ran.
    Done(Option<String>),
    Failed(String),
    Cancelled,
}

impl TState {
    /// Will not move again by itself.
    fn finished(&self) -> bool {
        matches!(self, Self::Done(_) | Self::Failed(_) | Self::Cancelled)
    }
}

/// What the user does to a transfer in the queue (FeroSSH's `JobOp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobOp {
    Pause,
    Resume,
    Cancel,
    Retry,
}

/// What a transfer checks when its bytes are across.
#[derive(Clone)]
struct Check {
    /// Opens the exec channel the server's `sha256sum` runs on.
    exec: Option<ExecOpener>,
    /// Compare sums after every file (the Verify setting). A resumed
    /// transfer is compared regardless.
    always: bool,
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
    sftp: Arc<Sftp>,
    exec: Option<ExecOpener>,
    /// The next start carries on from what is there (it ran before).
    resume: bool,
    overwrite: bool,
    /// Compare SHA-256 sums after it (the setting when it was queued).
    verify: bool,
    /// Set with `cancel` to pause: the run stops but stays resumable.
    pause: Arc<AtomicBool>,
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
    overwrite: bool,
    base: Arc<AtomicU64>,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    ctx: egui::Context,
    state: Arc<Mutex<TState>>,
    check: Check,
) -> Result<Option<String>, String> {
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
    let resumed = offset > 0;
    let read_back = ReadBack {
        sftp: sftp.clone(),
        base: base.clone(),
        done: done.clone(),
        cancel: cancel.clone(),
    };
    let wake = ctx.clone();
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
            let note = match compare(&check, resumed, &remote, &part, &state, &wake, &read_back)
                .await
            {
                Compared::Same(note) => note,
                Compared::Differ => {
                    let _ = tokio::fs::remove_file(&part).await;
                    return Err(
                        "the SHA-256 sums differ: the partial file was deleted, download it again"
                            .into(),
                    );
                }
                Compared::Unknown(why) => {
                    return Err(format!(
                        "the resumed file could not be checked ({why}); the partial file {} is kept: delete it to start over",
                        part.display()
                    ));
                }
            };
            // Don't replace a file that appeared meanwhile, unless asked to.
            let target = if local.exists() && !overwrite {
                let dir = local.parent().unwrap_or(Path::new("."));
                let name = local.file_name().unwrap_or_default().to_string_lossy();
                unique_path(dir, &name)
            } else {
                local
            };
            tokio::fs::rename(&part, &target)
                .await
                .map_err(|e| format!("cannot rename to {}: {e}", target.display()))?;
            Ok(note)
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
                .map_err(|e| e.to_string())?;
            drop(file);
            match compare(&check, resumed, &remote, &local, &state, &wake, &read_back).await {
                Compared::Same(note) => Ok(note),
                Compared::Differ => Err("the SHA-256 sums differ: upload it again".into()),
                Compared::Unknown(why) => {
                    Err(format!("the resumed upload could not be checked ({why})"))
                }
            }
        }
    }
}

/// Where Edit locally keeps its copies when set: portable FeroShell keeps
/// them in its own folder, not on the PC it runs on.
pub static EDIT_BASE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// A fresh folder for one Edit locally, readable by this user only; edit
/// folders older than a week are removed. In [`EDIT_BASE`] when set; else
/// under the temp folder on Windows and macOS (each user has their own);
/// elsewhere `/tmp` is shared, so under `$XDG_CACHE_HOME/feroshell/edit`
/// (`~/.cache/...`).
fn edit_folder() -> std::io::Result<PathBuf> {
    let base = if let Some(base) = EDIT_BASE.get() {
        base.clone()
    } else if cfg!(any(windows, target_os = "macos")) {
        std::env::temp_dir().join("FeroShell-edit")
    } else {
        std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .ok_or_else(|| std::io::Error::other("no home folder"))?
            .join("feroshell")
            .join("edit")
    };
    std::fs::create_dir_all(&base)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))?;
    }
    let dir = feroshell_dragout::fresh_folder(&base, crate::edit_local::KEEP)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// How a transfer's sums compared.
enum Compared {
    /// Alike, or not compared (with why, when the server cannot say).
    Same(Option<String>),
    Differ,
    /// A resumed transfer the server cannot give a sum for.
    Unknown(String),
}

/// Compare the SHA-256 of `remote` and `local` when asked to or when the
/// transfer was resumed.
/// What reading a server's file back to hash it needs: its connection, and
/// the transfer's progress bar and Cancel.
struct ReadBack {
    sftp: Arc<Sftp>,
    base: Arc<AtomicU64>,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
}

async fn compare(
    check: &Check,
    resumed: bool,
    remote: &str,
    local: &Path,
    state: &Mutex<TState>,
    ctx: &egui::Context,
    read_back: &ReadBack,
) -> Compared {
    if !check.always && !resumed {
        return Compared::Same(None);
    }
    *state.lock().unwrap_or_else(PoisonError::into_inner) = TState::Verifying;
    ctx.request_repaint();
    let size = tokio::fs::metadata(local).await.map_or(0, |m| m.len());
    let mut theirs = match &check.exec {
        Some(exec) => crate::checksum::remote(exec, remote, size).await,
        None => Err("no connection to run sha256sum on".into()),
    };
    let mut note = "SHA-256 checked";
    // A resumed transfer must be checked: with no sha256sum (an SFTP-only
    // account runs no commands), read the server's file back and hash it.
    // The progress bar shows the reading, from 0 again.
    if resumed && theirs.is_err() {
        read_back.base.store(0, Ordering::Relaxed);
        read_back.done.store(0, Ordering::Relaxed);
        let (done, cancel, wake) = (
            read_back.done.clone(),
            read_back.cancel.clone(),
            ctx.clone(),
        );
        let mut keep_going = move |n: u64| {
            done.store(n, Ordering::Relaxed);
            wake.request_repaint();
            !cancel.load(Ordering::Relaxed)
        };
        theirs = crate::checksum::remote_by_reading(&read_back.sftp, remote, &mut keep_going).await;
        read_back.done.store(size, Ordering::Relaxed);
        note = "SHA-256 checked (read back over SFTP)";
    }
    let ours = crate::checksum::local(local).await;
    match (theirs, ours) {
        (Ok(a), Ok(b)) if a == b => Compared::Same(Some(note.into())),
        (Ok(_), Ok(_)) => Compared::Differ,
        (Err(why), _) | (_, Err(why)) if resumed => Compared::Unknown(why),
        (Err(why), _) | (_, Err(why)) => Compared::Same(Some(format!("not checked: {why}"))),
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
    /// Delete these on the server (folders with what they hold).
    Delete(Vec<DirEntry>),
}

/// A walked send on its way: (uploads?, the plan).
type PlanResult = (bool, crate::fileops::Plan);

struct Browser {
    conn: Conn,
    cwd: String,
    path_edit: String,
    entries: Vec<DirEntry>,
    loading: Option<Pending<Listing>>,
    /// A server operation; `Ok(Some(note))` says what it did.
    op: Option<Pending<Result<Option<String>, String>>>,
    /// Sends being walked (folders listed, clashes found).
    plans: Vec<Pending<PlanResult>>,
    /// Files that are there already, waiting for Overwrite, Skip or Keep
    /// both.
    questions: std::collections::VecDeque<crate::fileops::Planned>,
    /// "For all" is ticked.
    for_all: bool,
    /// Files skipped in this round of questions.
    skipped: usize,
    /// The answer given for all the questions left.
    answer_all: Option<crate::fileops::Choice>,
    /// Permissions being typed for these entries.
    chmod: Option<(Vec<DirEntry>, String)>,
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
    /// Files to upload, and the server folder they go to (`None`: the
    /// folder shown when they are walked).
    queued_uploads: Vec<(Option<String>, PathBuf)>,
    /// Go where the terminal's shell is (`cd` in the shell, OSC 7).
    follow: bool,
    /// The shell folder last followed.
    followed: Option<String>,
    /// The folder to show first, instead of the home folder.
    start: Option<String>,
    /// Opens exec channels on the tab's connection (SHA-256 checks).
    exec: Option<ExecOpener>,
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
            plans: Vec::new(),
            questions: std::collections::VecDeque::new(),
            for_all: false,
            skipped: 0,
            answer_all: None,
            chmod: None,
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
            exec: None,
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
                    if p.exists() {
                        self.queued_uploads.push((None, p));
                        self.upload_path = None;
                    } else {
                        self.error = Some(format!("{} is not there", p.display()));
                    }
                }
                Some(false) => self.upload_path = None,
                None => {}
            }
        }
        if let Some((picked, text)) = &mut self.chmod {
            let mut done = None;
            ui.horizontal_wrapped(|ui| {
                ui.label(if picked.len() == 1 {
                    format!("Permissions of {}:", picked[0].display_name)
                } else {
                    format!("Permissions of {} entries:", picked.len())
                });
                let enter = inline_field(ui, "chmod", text, "755, rwxr-xr-x or u+x", 120.0);
                if ui.button("Set").clicked() || enter {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) => {
                    // Work out every entry's new mode before sending any.
                    let mut changes = Vec::new();
                    let mut bad = None;
                    for e in picked.iter() {
                        let old = e.permissions.unwrap_or(0);
                        match crate::fileops::parse_mode(text, old, e.is_dir()) {
                            Ok(m) => changes.push((join(&self.cwd, &e.name), m)),
                            Err(err) => {
                                bad = Some(err);
                                break;
                            }
                        }
                    }
                    if let Some(err) = bad {
                        self.error = Some(err);
                    } else {
                        self.chmod = None;
                        self.error = None;
                        self.run_work(rt, ctx, move |s| async move {
                            let n = changes.len();
                            for (path, mode) in changes {
                                s.set_permissions(&path, mode)
                                    .await
                                    .map_err(|e| format!("{path}: {e}"))?;
                            }
                            Ok(Some(format!("Set the permissions of {n} entries.")))
                        });
                    }
                }
                Some(false) => self.chmod = None,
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
            fut.await.map(|()| None).map_err(|e| e.to_string())
        }));
    }

    /// Run longer server work that says what it did.
    fn run_work<F>(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        f: impl FnOnce(Arc<Sftp>) -> F,
    ) where
        F: std::future::Future<Output = Result<Option<String>, String>> + Send + 'static,
    {
        let Some(sftp) = self.sftp() else { return };
        self.op = Some(spawn(rt, ctx, f(sftp)));
    }

    /// Walk a send in the background.
    #[allow(clippy::too_many_arguments)]
    fn plan(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        upload: bool,
        paths: Vec<PathBuf>,
        entries: Vec<DirEntry>,
        local_dir: PathBuf,
        remote_dir: String,
    ) {
        let Some(sftp) = self.sftp() else { return };
        let cwd = self.cwd.clone();
        self.plans.push(spawn(rt, ctx, async move {
            let plan = if upload {
                crate::fileops::plan_upload(&sftp, &remote_dir, paths).await
            } else {
                crate::fileops::plan_download(&sftp, &cwd, entries, &local_dir).await
            };
            (upload, plan)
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
    /// A local entry being renamed: (old name, new name).
    rename: Option<(String, String)>,
    /// A local folder being named.
    new_folder: Option<String>,
}

impl Local {
    /// The Rename and New folder boxes for the Local list. Returns a note.
    fn inline_boxes(&mut self, ui: &mut egui::Ui) -> Option<Result<String, String>> {
        let mut out = None;
        if let Some(name) = &mut self.new_folder {
            let mut done = None;
            ui.horizontal(|ui| {
                ui.label("New local folder:");
                let enter = inline_field(ui, "local-mkdir", name, "folder name", 140.0);
                if ui.button("Create").clicked() || enter {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) => {
                    out = Some(crate::fileops::local_name_ok(name).and_then(|n| {
                        std::fs::create_dir(self.dir.join(n))
                            .map(|()| format!("Made the folder {n}."))
                            .map_err(|e| format!("{n}: {e}"))
                    }));
                    if matches!(out, Some(Ok(_))) {
                        self.new_folder = None;
                    }
                }
                Some(false) => self.new_folder = None,
                None => {}
            }
        }
        if let Some((old, new)) = &mut self.rename {
            let mut done = None;
            ui.horizontal(|ui| {
                ui.label("Rename here:");
                let enter = inline_field(ui, "local-rename", new, "", 160.0);
                if ui.button("Rename").clicked() || enter {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) => {
                    let from = self.listing.path(&self.dir, old);
                    out = Some(crate::fileops::local_name_ok(new).and_then(|n| {
                        let to = self.dir.join(n);
                        if to.exists() {
                            return Err(format!("{n} is there already."));
                        }
                        std::fs::rename(&from, &to)
                            .map(|()| format!("Renamed to {n}."))
                            .map_err(|e| format!("{n}: {e}"))
                    }));
                    if matches!(out, Some(Ok(_))) {
                        self.rename = None;
                    }
                }
                Some(false) => self.rename = None,
                None => {}
            }
        }
        out
    }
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
    /// Permissions for the Remote selection (or this entry).
    Permissions(String),
    /// Open this server file in a local editor; each save goes back.
    EditLocally(String),
    LocalRename(String),
    LocalNewFolder,
    /// The other list's selection was dropped on this list: into this
    /// folder row (`..`: the one above) or the list's folder.
    DropOn(Side, Option<String>),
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
    /// What was done (deleted, renamed, skipped), until the next action.
    info: Option<String>,
    bookmark_edit: Option<BookmarkEdit>,
    /// Downloads started: read the Local list again when they finish.
    local_refresh_pending: bool,
    /// Folders to open first, by tab (`sftp://` links), until its browser
    /// connects.
    starts: HashMap<u64, String>,
    /// The selection of this list is being dragged.
    drag: Option<Side>,
    /// The Local selection was let go outside the pane: (where, paths),
    /// for the app (a terminal pane takes it).
    outside_drop: Option<(egui::Pos2, Vec<PathBuf>)>,
    /// The Remote selection dragged out of the window: for the app, which
    /// has the window handle the system drag needs.
    drag_out: Option<DragOut>,
    /// What drags out reported (from other threads): (problem, message).
    drag_reports: Arc<Mutex<Vec<(bool, String)>>>,
    transfers: Vec<Transfer>,
    next_id: u64,
    /// Compare SHA-256 sums after each transfer (the setting).
    verify: bool,
    /// The transfer picked in the queue.
    queue_sel: Option<u64>,
    /// The queue has the keyboard (Delete cancels the picked transfer).
    queue_focus: bool,
    /// Server files open in a local editor ("Edit locally").
    edits: crate::edit_local::Edits,
    /// When the edits were last looked at.
    edits_at: Option<Instant>,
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
    /// The files and folders selected in the Local list.
    pub fn local_selection(&self) -> Vec<PathBuf> {
        self.local
            .listing
            .items
            .iter()
            .filter(|i| self.local.sel.names.contains(&i.name))
            .map(|i| self.local.listing.path(&self.local.dir, &i.name))
            .collect()
    }

    /// Forget a tab's browser (closed or reconnected). Running transfers keep
    /// their own connection and finish or fail on their own.
    pub fn forget_tab(&mut self, tab: u64) {
        self.browsers.remove(&tab);
        self.starts.remove(&tab);
    }

    /// A tab's connection is gone (dropped, or logging in again): its
    /// browser opens anew once it is back, in the folder it was in unless
    /// it follows the shell (whose new start says where it is).
    pub fn park_tab(&mut self, tab: u64) {
        // An attempt that never listed anything keeps the folder it was
        // to open (retries can come one after another).
        if let Some(b) = self.browsers.remove(&tab)
            && !b.follow
            && let Some(dir) = Some(b.cwd).filter(|c| !c.is_empty()).or(b.start)
        {
            self.starts.insert(tab, dir);
        }
    }

    /// File › Upload files…: open the tab's Upload box, empty and focused.
    pub fn ask_upload(&mut self, ctx: &egui::Context, tab: u64) {
        reset_inline_field(ctx, "upload");
        self.browsers
            .entry(tab)
            .or_insert_with(Browser::new)
            .upload_path = Some(String::new());
    }

    /// Show `path` in a tab's browser (an `sftp://` link's folder), and stop
    /// following the shell there.
    pub fn open_at(&mut self, tab: u64, path: String) {
        self.starts.insert(tab, path);
    }

    /// A file list has the keyboard: keys must not go to the terminal.
    #[must_use]
    pub fn wants_keyboard(&self) -> bool {
        self.focus.is_some() || self.queue_focus
    }

    /// Give the keyboard back to the terminal.
    pub fn release_keyboard(&mut self) {
        self.focus = None;
        self.queue_focus = false;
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
            .filter(|t| {
                matches!(
                    t.state(),
                    TState::Running | TState::Queued | TState::Verifying
                )
            })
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
        b.queued_uploads
            .extend(paths.into_iter().map(|p| (None, p)));
    }

    /// Upload `paths` into the server folder `dir` of `tab`.
    pub fn upload_to(&mut self, tab: u64, paths: Vec<PathBuf>, dir: String) {
        let b = self.browsers.entry(tab).or_insert_with(Browser::new);
        b.queued_uploads
            .extend(paths.into_iter().map(|p| (Some(dir.clone()), p)));
    }

    /// The Remote selection was dragged out of the window this frame.
    pub fn take_drag_out(&mut self) -> Option<DragOut> {
        self.drag_out.take()
    }

    /// How a drag out ended (from the app).
    pub fn drag_out_ended(&mut self, r: Result<feroshell_dragout::Outcome, String>) {
        use feroshell_dragout::Outcome;
        match r {
            Ok(Outcome::Dropped { files, left_out }) => {
                let mut m = format!("Dragged out {files} item(s).");
                if left_out > 0 {
                    m.push_str(&format!(
                        " {left_out} left out: Windows cannot hold their names next to the others."
                    ));
                }
                self.info = Some(m);
            }
            Ok(Outcome::Started | Outcome::Cancelled) => {}
            Ok(Outcome::Unsupported) => {
                self.note = Some(
                    "Dragging files out of FeroShell does not work on this system: drop them on the Local list.".into(),
                );
            }
            Err(e) => self.note = Some(e),
        }
    }

    /// The Local selection let go outside the pane this frame: where, and
    /// the paths.
    pub fn take_outside_drop(&mut self) -> Option<(egui::Pos2, Vec<PathBuf>)> {
        self.outside_drop.take()
    }

    /// The Local selection is being dragged (a terminal pane can take it).
    #[must_use]
    pub fn dragging_local(&self) -> bool {
        self.drag == Some(Side::Local)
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
            overwrite,
        } = job;
        let name = match direction {
            Direction::Download => local.file_name().map(|n| n.to_string_lossy().into_owned()),
            Direction::Upload => remote.rsplit('/').next().map(str::to_owned),
        }
        .unwrap_or_default();
        self.next_id += 1;
        self.transfers.push(Transfer {
            id: self.next_id,
            tab: tab.0,
            direction,
            remote,
            local,
            label: format!("{name} ({})", tab.1),
            total,
            done: Arc::new(AtomicU64::new(0)),
            cancel: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(TState::Queued)),
            started: Instant::now(),
            base: Arc::new(AtomicU64::new(0)),
            finished: None,
            exec: self.browsers.get(&tab.0).and_then(|b| b.exec.clone()),
            sftp,
            resume,
            overwrite,
            verify: self.verify,
            pause: Arc::new(AtomicBool::new(false)),
        });
        self.pump(rt, ctx);
    }

    /// Keep the queue moving: start waiting transfers, and carry on with
    /// those a dropped connection paused once their tab is back; and look
    /// after the files edited locally. Every frame, File transfer shown or
    /// not.
    pub fn tick(&mut self, rt: &tokio::runtime::Handle, ctx: &egui::Context) {
        if !self.edits.is_empty() {
            self.tick_edits(rt, ctx);
        }
        if !self.transfers.is_empty() {
            self.pump(rt, ctx);
        }
    }

    /// Edit locally: download server file `name` (in the tab's Remote
    /// folder) into a folder of its own, to open in an editor once it is
    /// in and to put back on each save.
    fn edit_locally(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: (u64, &str),
        name: &str,
    ) {
        let Some(b) = self.browsers.get(&tab.0) else {
            return;
        };
        let Some(entry) = b
            .entries
            .iter()
            .find(|e| e.name == name && !e.is_dir())
            .cloned()
        else {
            return;
        };
        let Some(sftp) = b.sftp() else { return };
        let remote = join(&b.cwd, &entry.name);
        let folder = match edit_folder() {
            Ok(f) => f,
            Err(e) => {
                self.note = Some(format!("Could not make a folder to edit in: {e}"));
                return;
            }
        };
        let file =
            fero_core::sanitize::local_file_name(&entry.name).unwrap_or_else(|| "file".to_owned());
        let local = folder.join(file);
        self.start(
            rt,
            ctx,
            sftp,
            tab,
            Job {
                direction: Direction::Download,
                remote: remote.clone(),
                local: local.clone(),
                total: entry.size,
                resume: false,
                overwrite: true,
            },
        );
        self.edits
            .start(tab, &remote, local, &entry.display_name, self.next_id);
        self.edits_at = Some(Instant::now());
        ctx.request_repaint_after(crate::edit_local::TICK);
    }

    /// Move the local edits on, once a [`TICK`](crate::edit_local::TICK).
    fn tick_edits(&mut self, rt: &tokio::runtime::Handle, ctx: &egui::Context) {
        use crate::edit_local::{Action, Job as EditJob, Stamp, TICK};
        ctx.request_repaint_after(TICK);
        if self.edits_at.is_some_and(|t| t.elapsed() < TICK) {
            return;
        }
        self.edits_at = Some(Instant::now());
        let browsers = &self.browsers;
        self.edits.retain(|tab| browsers.contains_key(&tab));
        let transfers = &self.transfers;
        let actions = self.edits.tick(
            |id| {
                transfers
                    .iter()
                    .find(|t| t.id == id)
                    .map(|t| match t.state() {
                        TState::Done(_) => EditJob::Done,
                        TState::Failed(_) | TState::Cancelled => EditJob::Failed,
                        _ => EditJob::Pending,
                    })
            },
            Stamp::of,
        );
        for action in actions {
            match action {
                Action::Open(path) => {
                    if let Err(e) = feroshell_dragout::open_in_editor(&path) {
                        self.note = Some(format!(
                            "Could not open an editor ({e}). The file is {}; its saves still go back to the server.",
                            path.display()
                        ));
                    }
                }
                Action::PutBack {
                    tab,
                    host,
                    local,
                    remote,
                } => {
                    let Some(sftp) = self.browsers.get(&tab).and_then(Browser::sftp) else {
                        self.note = Some(format!(
                            "Not saved to the server: the connection is closed. Save {} again once it is back.",
                            local.display()
                        ));
                        continue;
                    };
                    let Some(stamp) = Stamp::of(&local) else {
                        continue;
                    };
                    self.start(
                        rt,
                        ctx,
                        sftp,
                        (tab, &host),
                        Job {
                            direction: Direction::Upload,
                            remote,
                            local: local.clone(),
                            total: Some(stamp.len),
                            resume: false,
                            overwrite: true,
                        },
                    );
                    self.edits.sending(&local, self.next_id, stamp);
                }
                Action::Notice(text) => {
                    self.note = None;
                    self.info = Some(text);
                }
                Action::Problem(text) => {
                    self.info = None;
                    self.note = Some(text);
                }
            }
        }
    }

    /// Pause, resume, cancel or retry the transfer `id`.
    fn job_op(&mut self, rt: &tokio::runtime::Handle, ctx: &egui::Context, id: u64, op: JobOp) {
        let browsers = &self.browsers;
        let Some(t) = self.transfers.iter_mut().find(|t| t.id == id) else {
            return;
        };
        let state = t.state();
        let set = |s: TState| *t.state.lock().unwrap_or_else(PoisonError::into_inner) = s;
        match (op, &state) {
            (JobOp::Pause, TState::Running | TState::Verifying) => {
                t.pause.store(true, Ordering::Relaxed);
                t.cancel.store(true, Ordering::Relaxed);
            }
            (JobOp::Pause, TState::Queued) => set(TState::Paused { lost: false }),
            (JobOp::Cancel, TState::Running | TState::Verifying) => {
                t.cancel.store(true, Ordering::Relaxed);
            }
            (JobOp::Cancel, TState::Queued | TState::Paused { .. }) => set(TState::Cancelled),
            (JobOp::Resume, TState::Paused { .. })
            | (JobOp::Retry, TState::Failed(_) | TState::Cancelled) => {
                // On the tab's connection as it is now (it may have been
                // made again since).
                if let Some(b) = browsers.get(&t.tab) {
                    if let Some(sftp) = b.sftp() {
                        t.sftp = sftp;
                    }
                    if b.exec.is_some() {
                        t.exec.clone_from(&b.exec);
                    }
                }
                t.finished = None;
                set(TState::Queued);
            }
            _ => return,
        }
        self.pump(rt, ctx);
    }

    /// Start waiting transfers while fewer than [`MAX_RUNNING`] run.
    fn pump(&mut self, rt: &tokio::runtime::Handle, ctx: &egui::Context) {
        // Paused by a dropped connection: on again once the tab's files
        // have a new one.
        for t in &mut self.transfers {
            if t.state() == (TState::Paused { lost: true })
                && let Some(b) = self.browsers.get(&t.tab)
                && let Some(sftp) = b.sftp()
                && !Arc::ptr_eq(&sftp, &t.sftp)
            {
                t.sftp = sftp;
                if b.exec.is_some() {
                    t.exec.clone_from(&b.exec);
                }
                t.finished = None;
                *t.state.lock().unwrap_or_else(PoisonError::into_inner) = TState::Queued;
            }
        }
        let mut running = self
            .transfers
            .iter()
            .filter(|t| matches!(t.state(), TState::Running | TState::Verifying))
            .count();
        for t in &mut self.transfers {
            if running >= MAX_RUNNING {
                break;
            }
            if t.state() != TState::Queued {
                continue;
            }
            running += 1;
            *t.state.lock().unwrap_or_else(PoisonError::into_inner) = TState::Running;
            t.started = Instant::now();
            t.cancel.store(false, Ordering::Relaxed);
            t.pause.store(false, Ordering::Relaxed);
            let (resume, overwrite) = (t.resume, t.overwrite);
            // Any later start carries on from here.
            t.resume = true;
            let check = Check {
                exec: t.exec.clone(),
                always: t.verify,
            };
            let (sftp, d, c, p, s, bs) = (
                t.sftp.clone(),
                t.done.clone(),
                t.cancel.clone(),
                t.pause.clone(),
                t.state.clone(),
                t.base.clone(),
            );
            let (direction, r, l, ctx2) =
                (t.direction, t.remote.clone(), t.local.clone(), ctx.clone());
            rt.spawn(async move {
                let result = run_transfer(
                    sftp.clone(),
                    direction,
                    r,
                    l,
                    resume,
                    overwrite,
                    bs,
                    d,
                    c.clone(),
                    ctx2.clone(),
                    s.clone(),
                    check,
                )
                .await;
                let new = match result {
                    Ok(note) => TState::Done(note),
                    Err(_) if p.load(Ordering::Relaxed) => TState::Paused { lost: false },
                    Err(_) if c.load(Ordering::Relaxed) => TState::Cancelled,
                    Err(e) => {
                        // The connection went: wait for it, not fail.
                        let alive =
                            tokio::time::timeout(Duration::from_secs(5), sftp.canonicalize("."))
                                .await
                                .is_ok_and(|r| r.is_ok());
                        if alive {
                            TState::Failed(e)
                        } else {
                            TState::Paused { lost: true }
                        }
                    }
                };
                *s.lock().unwrap_or_else(PoisonError::into_inner) = new;
                ctx2.request_repaint();
            });
        }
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
            b.exec = Some(tab.session.exec_opener());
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
            match r {
                Err(e) => b.error = Some(e),
                Ok(Some(note)) => self.info = Some(note),
                Ok(None) => {}
            }
            let cwd = b.cwd.clone();
            b.list(rt, ctx, cwd);
        }
        // Files to upload (dropped, typed, picked): walk them first.
        if b.sftp().is_some() && !b.queued_uploads.is_empty() && b.loading.is_none() {
            // One walk per target folder, in the order asked.
            let mut batches: Vec<(Option<String>, Vec<PathBuf>)> = Vec::new();
            for (dir, p) in std::mem::take(&mut b.queued_uploads) {
                match batches.last_mut() {
                    Some((d, ps)) if *d == dir => ps.push(p),
                    _ => batches.push((dir, vec![p])),
                }
            }
            for (dir, paths) in batches {
                let dir = dir.unwrap_or_else(|| b.cwd.clone());
                b.plan(rt, ctx, true, paths, Vec::new(), PathBuf::new(), dir);
            }
        }
        // Walked sends: start what is free, ask about what is there.
        let mut ready = Vec::new();
        b.plans.retain(|p| match p.poll() {
            Some(r) => {
                ready.push(r);
                false
            }
            None => true,
        });
        let mut jobs = Vec::new();
        let mut walked_upload = false;
        let mut walked_download = false;
        for (upload, plan) in ready {
            if upload {
                walked_upload = true;
            } else {
                walked_download = true;
            }
            if !plan.notes.is_empty() {
                self.note = Some(plan.notes.join(" "));
            }
            if plan.files.is_empty() && plan.notes.is_empty() {
                self.note = Some("Nothing to send: the folders are empty.".into());
            }
            for f in plan.files {
                if f.exists {
                    b.questions.push_back(f);
                } else {
                    jobs.push(f);
                }
            }
        }
        if walked_upload {
            let cwd = b.cwd.clone();
            b.list(rt, ctx, cwd);
        }
        if walked_download {
            self.local_refresh_pending = true;
        }
        if let Some(sftp) = b.sftp() {
            for f in jobs {
                self.start(rt, ctx, sftp.clone(), (tab.id, tab.name), job_of(f, None));
            }
        }
        // Refresh the listing when an upload into the shown folder finished.
        let mut refresh = false;
        for t in &mut self.transfers {
            if t.finished.is_none() && t.state().finished() {
                t.finished = Some(t.started.elapsed());
                if t.direction == Direction::Upload && t.tab == tab.id {
                    refresh = true;
                }
                if t.direction == Direction::Download && matches!(t.state(), TState::Done(_)) {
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
        self.verify = settings.transfer.verify;
        // A press anywhere outside the pane gives the keyboard back.
        let pane = ui.max_rect();
        if ui.input(|i| {
            i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !pane.contains(p))
        }) {
            self.focus = None;
            self.queue_focus = false;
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
            self.park_tab(t.id);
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
        match self.local.inline_boxes(ui) {
            Some(Ok(note)) => {
                self.info = Some(note);
                acts.push(Act::Refresh(Side::Local));
            }
            Some(Err(e)) => self.note = Some(e),
            None => {}
        }
        if let Some(b) = tab.as_ref().and_then(|t| self.browsers.get_mut(&t.id)) {
            b.inline_boxes(ui, rt, &ctx);
        }
        // Above the lists, so it is in sight however tall they are.
        if let Some(t) = &tab {
            let (id, name) = (t.id, t.name);
            self.question_ui(ui, rt, &ctx, id, name);
        }

        // The lists and the gap between them.
        let t = settings.transfer.clone();
        // The queue: its heading line, and room for up to six rows.
        let row_h = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        #[allow(clippy::cast_precision_loss)]
        let queue_h = if self.transfers.is_empty() {
            row_h + 10.0
        } else {
            row_h * (2 + self.transfers.len().min(6)) as f32 + 14.0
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
            } else if let Some(info) = &self.info {
                ui.label(info);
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
        for act in acts {
            self.act(act, rt, &ctx, tab_id, settings, &host);
        }
        // Confirmations and transfers that wait for them.
        if let Some(id) = tab_id {
            self.confirmations(rt, &ctx, id);
        }
        ui.separator();
        self.transfers_ui(ui, rt, &ctx, settings);
        self.drag_frame(rt, &ctx, pane, tab_id);
        out
    }

    /// While the selection is dragged: a label at the pointer; Escape
    /// cancels; let go outside the pane, the Local selection is offered to
    /// the app (a terminal pane uploads it to its shell's folder).
    fn drag_frame(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        pane: Rect,
        tab: Option<u64>,
    ) {
        for (problem, m) in std::mem::take(
            &mut *self
                .drag_reports
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        ) {
            if problem {
                self.note = Some(m);
            } else {
                self.info = Some(m);
            }
        }
        let Some(from) = self.drag else { return };
        let (pos, released, escape) = ctx.input(|i| {
            (
                i.pointer.latest_pos(),
                i.pointer.primary_released() || !i.pointer.primary_down(),
                i.key_pressed(egui::Key::Escape),
            )
        });
        if escape {
            self.drag = None;
            return;
        }
        let names: Vec<String> = match from {
            Side::Local => self
                .local
                .listing
                .items
                .iter()
                .filter(|i| self.local.sel.names.contains(&i.name))
                .map(|i| i.display.clone())
                .collect(),
            Side::Remote => tab
                .and_then(|id| self.browsers.get(&id))
                .map(|b| b.selected().into_iter().map(|e| e.display_name).collect())
                .unwrap_or_default(),
        };
        // The Remote selection taken out of the window, button still held:
        // the system drag takes over (Windows, macOS).
        let out_of_window = pos.is_none_or(|p| !ctx.content_rect().contains(p));
        if from == Side::Remote
            && !released
            && out_of_window
            && feroshell_dragout::supported()
            && let Some(id) = tab
            && let Some(b) = self.browsers.get(&id)
            && let Some(sftp) = b.sftp()
        {
            self.drag = None;
            let entries = b.selected();
            let mut items = Vec::new();
            let mut kept = Vec::new();
            for e in entries {
                if let Some(name) = fero_core::sanitize::local_file_name(&e.name) {
                    items.push(feroshell_dragout::Item {
                        name,
                        dir: e.kind == EntryKind::Dir,
                    });
                    kept.push(e);
                }
            }
            if !items.is_empty() {
                self.drag_out = Some(DragOut {
                    items,
                    fetch: Arc::new(RemoteFetch {
                        rt: rt.clone(),
                        ctx: ctx.clone(),
                        sftp,
                        cwd: b.cwd.clone(),
                        entries: kept,
                        reports: self.drag_reports.clone(),
                    }),
                });
            }
            return;
        }
        if released {
            self.drag = None;
            if let Some(p) = pos.filter(|p| !pane.contains(*p)) {
                match from {
                    Side::Local => {
                        let paths: Vec<PathBuf> = self
                            .local
                            .listing
                            .items
                            .iter()
                            .filter(|i| self.local.sel.names.contains(&i.name))
                            .map(|i| self.local.listing.path(&self.local.dir, &i.name))
                            .collect();
                        if !paths.is_empty() {
                            self.outside_drop = Some((p, paths));
                        }
                    }
                    Side::Remote => {
                        if !feroshell_dragout::supported() {
                            self.note = Some(
                                "Dragging files out of FeroShell does not work on Linux: drop them on the Local list.".into(),
                            );
                        }
                    }
                }
            }
            return;
        }
        if names.is_empty() {
            return;
        }
        let Some(p) = pos else { return };
        let first = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        let label = if names.len() > 3 {
            format!("{first} and {} more", names.len() - 3)
        } else {
            first
        };
        let (arrow, hint) = match from {
            Side::Local => (
                "\u{2b06}",
                "Drop on the Remote list, a folder in it, or a terminal",
            ),
            Side::Remote => ("\u{2b07}", "Drop on the Local list or a folder in it"),
        };
        egui::Area::new(egui::Id::unique("files-drag"))
            .order(egui::Order::Tooltip)
            .fixed_pos(p + egui::vec2(14.0, 14.0))
            .interactable(false)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.label(format!("{arrow} {label}"));
                    ui.weak(hint);
                });
            });
        ctx.request_repaint();
    }

    /// The other list's selection dropped on `side`'s list.
    fn drop_on(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: Option<u64>,
        side: Side,
        target: Option<String>,
    ) {
        let Some(id) = tab else {
            self.note = Some("Connect a session to move files to and from it.".into());
            return;
        };
        match side {
            // Local selection onto the Remote list.
            Side::Remote => {
                let paths: Vec<PathBuf> = self
                    .local
                    .listing
                    .items
                    .iter()
                    .filter(|i| self.local.sel.names.contains(&i.name))
                    .map(|i| self.local.listing.path(&self.local.dir, &i.name))
                    .collect();
                let Some(b) = self.browsers.get(&id) else {
                    return;
                };
                let dir = match target.as_deref() {
                    None => b.cwd.clone(),
                    Some("..") => parent(&b.cwd),
                    Some(n) => join(&b.cwd, n),
                };
                if !paths.is_empty() {
                    self.upload_to(id, paths, dir);
                }
            }
            // Remote selection onto the Local list.
            Side::Local => {
                let dir = match target.as_deref() {
                    None => self.local.dir.clone(),
                    Some("..") => crate::localfs::parent(&self.local.dir),
                    Some(n) => self.local.listing.path(&self.local.dir, n),
                };
                let entries = self
                    .browsers
                    .get(&id)
                    .map(Browser::selected)
                    .unwrap_or_default();
                if !entries.is_empty() {
                    self.download_into(rt, ctx, id, &entries, dir);
                }
            }
        }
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
                if ui.button("Rename… (F2)").clicked() {
                    acts.push(Act::LocalRename(item.name.clone()));
                    ui.close();
                }
                if ui.button("Copy path").clicked() {
                    acts.push(Act::CopyPath(Side::Local, item.name.clone()));
                    ui.close();
                }
                ui.separator();
            }
            if ui.button("New folder…").clicked() {
                acts.push(Act::LocalNewFolder);
                ui.close();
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
            drop_target: self.drag == Some(Side::Remote),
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
        let drop_target = self.drag == Some(Side::Local);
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
            if b.loading.is_some() || b.op.is_some() || !b.plans.is_empty() {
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
                if !item.is_dir_like()
                    && ui
                        .button("Edit locally")
                        .on_hover_text(
                            "Open it in your text editor; each time you save, it goes back to the server.",
                        )
                        .clicked()
                {
                    acts.push(Act::EditLocally(item.name.clone()));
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
                if ui.button("Permissions…").clicked() {
                    acts.push(Act::Permissions(item.name.clone()));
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
            if ui.button("Upload by path…").clicked() {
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
            drop_target,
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
                Event::DragStart => {
                    self.drag = Some(side);
                    self.focus = Some(side);
                }
                Event::Dropped(target) => {
                    if self.drag.is_some_and(|d| d != side) {
                        acts.push(Act::DropOn(side, target));
                    }
                    self.drag = None;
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
                Event::Rename => {
                    if let Some(n) = self.cursor_name(side) {
                        acts.push(Act::LocalRename(n));
                    }
                }
                Event::Delete => {
                    self.note = Some(
                        "Local files are not deleted from here: use your file manager.".into(),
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
        settings: &mut crate::settings::Settings,
        host: &str,
    ) {
        let sync = settings.transfer.sync;
        if !matches!(act, Act::Sort(..) | Act::Escape) {
            self.note = None;
        }
        // What was just done stays through the refresh that shows it.
        if !matches!(act, Act::Sort(..) | Act::Escape | Act::Refresh(_)) {
            self.info = None;
        }
        // A box to type in takes the keyboard from the lists (they would
        // take it back every frame, and Enter would send a file across).
        if matches!(
            act,
            Act::Rename(_)
                | Act::NewFolder
                | Act::UploadPath
                | Act::Permissions(_)
                | Act::LocalRename(_)
                | Act::LocalNewFolder
        ) {
            self.focus = None;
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
                    self.download(rt, ctx, id, &entries);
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
            Act::EditLocally(name) => {
                let Some(id) = tab.filter(|_| remote_ready) else {
                    return;
                };
                self.edit_locally(rt, ctx, (id, host), &name);
            }
            Act::Send(Side::Local) => {
                let Some(id) = tab.filter(|_| remote_ready) else {
                    self.note = Some("Connect a session to upload to it.".into());
                    return;
                };
                let paths: Vec<PathBuf> = self
                    .local
                    .listing
                    .items
                    .iter()
                    .filter(|i| self.local.sel.names.contains(&i.name))
                    .map(|i| self.local.listing.path(&self.local.dir, &i.name))
                    .collect();
                if paths.is_empty() {
                    self.note =
                        Some("Select files or folders in the Local list to upload them.".into());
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
                    self.note =
                        Some("Select files or folders in the Remote list to download them.".into());
                } else {
                    self.download(rt, ctx, id, &entries);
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
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    // The selection, when the entry is part of it.
                    let picked = if b.sel.names.contains(&name) {
                        b.selected()
                    } else {
                        b.entries
                            .iter()
                            .filter(|e| e.name == name)
                            .cloned()
                            .collect()
                    };
                    if !picked.is_empty() {
                        b.confirm = Some(Confirm::Delete(picked));
                    }
                }
            }
            Act::Permissions(name) => {
                if let Some(b) = tab.and_then(|id| self.browsers.get_mut(&id)) {
                    let picked = if b.sel.names.contains(&name) {
                        b.selected()
                    } else {
                        b.entries
                            .iter()
                            .filter(|e| e.name == name)
                            .cloned()
                            .collect()
                    };
                    if let Some(first) = picked.first() {
                        let text = first
                            .permissions
                            .map(crate::fileops::mode_text)
                            .unwrap_or_default();
                        reset_inline_field(ctx, "chmod");
                        b.chmod = Some((picked, text));
                    }
                }
            }
            Act::LocalRename(name) => {
                reset_inline_field(ctx, "local-rename");
                self.local.rename = Some((name.clone(), name));
            }
            Act::DropOn(side, target) => {
                self.drop_on(rt, ctx, tab.filter(|_| remote_ready), side, target);
            }
            Act::LocalNewFolder => {
                reset_inline_field(ctx, "local-mkdir");
                self.local.new_folder = Some(String::new());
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

    /// Download server entries (files and folders) to the Local list's
    /// folder: walked first, then sent.
    fn download(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: u64,
        entries: &[DirEntry],
    ) {
        let dir = self.local.dir.clone();
        self.download_into(rt, ctx, tab, entries, dir);
    }

    /// Download server entries into the local folder `dir`.
    fn download_into(
        &mut self,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: u64,
        entries: &[DirEntry],
        dir: PathBuf,
    ) {
        if let Some(b) = self.browsers.get_mut(&tab) {
            b.plan(
                rt,
                ctx,
                false,
                Vec::new(),
                entries.to_vec(),
                dir,
                String::new(),
            );
        }
    }

    /// The Delete question, and what follows a yes.
    fn confirmations(&mut self, rt: &tokio::runtime::Handle, ctx: &egui::Context, tab: u64) {
        let Some(b) = self.browsers.get_mut(&tab) else {
            return;
        };
        let Some(Confirm::Delete(picked)) = &b.confirm else {
            return;
        };
        let folders = picked.iter().filter(|e| e.is_dir()).count();
        let mut names: Vec<String> = picked
            .iter()
            .take(8)
            .map(|e| {
                if e.is_dir() {
                    format!("{}/", e.display_name)
                } else {
                    e.display_name.clone()
                }
            })
            .collect();
        if picked.len() > 8 {
            names.push(format!("and {} more", picked.len() - 8));
        }
        let text = format!(
            "{} in {} will be deleted on the server{}. This cannot be undone.\n\n{}",
            if picked.len() == 1 {
                "This entry".to_owned()
            } else {
                format!("These {} entries", picked.len())
            },
            b.cwd,
            if folders > 0 {
                ", folders with everything in them"
            } else {
                ""
            },
            names.join("\n")
        );
        if let Some(answer) = crate::dialogs::confirm(
            ctx,
            "files-confirm",
            "Delete on the server?",
            &text,
            "Delete",
        ) {
            let Some(Confirm::Delete(picked)) = b.confirm.take() else {
                return;
            };
            if answer {
                let cwd = b.cwd.clone();
                let targets: Vec<(String, bool)> = picked
                    .iter()
                    .map(|e| (join(&cwd, &e.name), e.is_dir()))
                    .collect();
                b.sel.clear();
                b.run_work(rt, ctx, move |s| async move {
                    crate::fileops::delete_remote(&s, targets)
                        .await
                        .map(|n| Some(format!("Deleted {n} entries on the server.")))
                });
            }
        }
    }

    /// The question about a file that is there already: Overwrite, Skip
    /// or Keep both, for this one or for all that are left.
    fn question_ui(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        tab: u64,
        tab_name: &str,
    ) {
        use crate::fileops::Choice;
        let Some(b) = self.browsers.get_mut(&tab) else {
            return;
        };
        let mut answered: Vec<(crate::fileops::Planned, Choice)> = Vec::new();
        if let Some(all) = b.answer_all {
            answered.extend(b.questions.drain(..).map(|f| (f, all)));
            b.answer_all = None;
        } else if let Some(f) = b.questions.front() {
            let mut choice = None;
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(format!(
                    "\u{201c}{}\u{201d} is already {}.",
                    f.shown,
                    if f.upload {
                        "on the server"
                    } else {
                        "in the Local folder"
                    }
                ));
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Overwrite").clicked() {
                        choice = Some(Choice::Overwrite);
                    }
                    if ui.button("Skip").clicked() {
                        choice = Some(Choice::Skip);
                    }
                    let keep = ui.add_enabled(
                        !f.upload || f.alt_remote.is_some(),
                        egui::Button::new("Keep both"),
                    );
                    if keep
                        .on_hover_text(
                            "Send it under a free name, such as \u{201c}a (1).txt\u{201d}",
                        )
                        .clicked()
                    {
                        choice = Some(Choice::KeepBoth);
                    }
                    let more = b.questions.len() - 1;
                    if more > 0 {
                        ui.checkbox(&mut b.for_all, format!("For all ({more} more)"));
                    }
                });
            });
            if let Some(c) = choice {
                if let Some(f) = b.questions.pop_front() {
                    answered.push((f, c));
                }
                if b.for_all {
                    b.answer_all = Some(c);
                }
            }
            if b.questions.is_empty() {
                b.for_all = false;
            }
        }
        let Some(sftp) = b.sftp() else { return };
        let mut skipped = 0;
        for (f, c) in answered {
            if c == Choice::Skip {
                skipped += 1;
                continue;
            }
            // Keep both for an upload with no free name: skip it.
            if c == Choice::KeepBoth && f.upload && f.alt_remote.is_none() {
                skipped += 1;
                continue;
            }
            self.start(rt, ctx, sftp.clone(), (tab, tab_name), job_of(f, Some(c)));
        }
        if let Some(b) = self.browsers.get_mut(&tab) {
            b.skipped += skipped;
            if b.questions.is_empty() && b.answer_all.is_none() && b.skipped > 0 {
                self.info = Some(format!(
                    "Skipped {} file(s) that were there already.",
                    b.skipped
                ));
                b.skipped = 0;
            }
        }
        if self
            .browsers
            .get(&tab)
            .is_some_and(|b| b.answer_all.is_some())
        {
            ctx.request_repaint();
        }
    }

    /// The queue under the lists, as FeroSSH's: one row per transfer
    /// (Transfer, Direction, Progress, Status); right-click a row to pause,
    /// resume, cancel (Delete too) or retry it, or to clear the finished.
    #[allow(clippy::too_many_lines)]
    fn transfers_ui(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Handle,
        ctx: &egui::Context,
        settings: &mut crate::settings::Settings,
    ) {
        if self.focus.is_some() {
            self.queue_focus = false;
        }
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.strong("Transfers");
            ui.checkbox(&mut settings.transfer.verify, "Verify (SHA-256)")
                .on_hover_text(
                    "Compare SHA-256 sums on both ends after each file (the server needs sha256sum and xargs). A resumed transfer is always checked.",
                );
            if !self.transfers.is_empty() && ui.small_button("Clear finished").clicked() {
                clear = true;
            }
        });
        self.verify = settings.transfer.verify;
        if self.transfers.is_empty() {
            return;
        }
        let mut op: Option<(u64, JobOp)> = None;
        let mut remove = None;
        let sel = self.queue_sel;
        let mut picked = None;
        let row_h = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        // The name gets what the other columns leave, a third at least.
        let name_w = (ui.available_width() - 440.0).max(ui.available_width() / 3.0);
        egui::ScrollArea::vertical()
            .id_salt("transfers")
            .auto_shrink([false, true])
            .max_height(row_h * 6.0)
            .show(ui, |ui| {
                egui::Grid::new("transfers-grid")
                    .num_columns(4)
                    .striped(true)
                    .spacing([12.0, 2.0])
                    .show(ui, |ui| {
                        for h in ["Transfer", "Direction", "Progress", "Status"] {
                            ui.label(RichText::new(h).small().strong());
                        }
                        ui.end_row();
                        for t in self.transfers.iter().rev() {
                            let state = t.state();
                            let done = t.done.load(Ordering::Relaxed);
                            let name = ui
                                .scope(|ui| {
                                    ui.set_width(name_w);
                                    ui.add(
                                        egui::Button::selectable(
                                            sel == Some(t.id),
                                            t.label.as_str(),
                                        )
                                        .truncate(),
                                    )
                                })
                                .inner
                                .on_hover_text(format!("{}\n{}", t.remote, t.local.display()));
                            let dir = ui.add(
                                egui::Label::new(match t.direction {
                                    Direction::Download => "⬇ Download",
                                    Direction::Upload => "⬆ Upload",
                                })
                                .sense(egui::Sense::click()),
                            );
                            #[allow(clippy::cast_precision_loss)]
                            let frac = if matches!(state, TState::Done(_)) {
                                1.0
                            } else {
                                t.total
                                    .filter(|&n| n > 0)
                                    .map_or(0.0, |n| done as f32 / n as f32)
                            };
                            let bar = ui.add(
                                egui::ProgressBar::new(frac)
                                    .desired_width(110.0)
                                    .show_percentage(),
                            );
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
                            let rate = ((done.saturating_sub(t.base.load(Ordering::Relaxed)))
                                as f64
                                / elapsed) as u64;
                            let size = match t.total {
                                Some(n) => format!("{} / {}", human_size(done), human_size(n)),
                                None => human_size(done),
                            };
                            let (text, bad) = match &state {
                                TState::Queued => ("Waiting".to_owned(), false),
                                TState::Running => {
                                    (format!("{size} · {}/s", human_size(rate)), false)
                                }
                                TState::Verifying => ("Checking SHA-256…".to_owned(), false),
                                TState::Paused { lost: false } => {
                                    (format!("Paused · {size}"), false)
                                }
                                TState::Paused { lost: true } => {
                                    ("Paused: the connection went".to_owned(), true)
                                }
                                TState::Done(None) => {
                                    (format!("Done · {}", human_size(done)), false)
                                }
                                TState::Done(Some(n)) => (
                                    format!("Done · {} · {n}", human_size(done)),
                                    n.starts_with("not"),
                                ),
                                TState::Failed(e) => (format!("Failed: {e}"), true),
                                TState::Cancelled => (format!("Cancelled · {size}"), false),
                            };
                            let mut status = RichText::new(&text);
                            if bad {
                                status = status.color(ui.visuals().warn_fg_color);
                            }
                            // A cut text shows whole on hover by itself.
                            let status = ui.add(
                                egui::Label::new(status)
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            );
                            ui.end_row();
                            let row = name.union(dir).union(bar).union(status);
                            if row.clicked() || row.secondary_clicked() {
                                picked = Some(t.id);
                            }
                            row.context_menu(|ui| {
                                picked = Some(t.id);
                                let running = matches!(
                                    state,
                                    TState::Queued | TState::Running | TState::Verifying
                                );
                                let paused = matches!(state, TState::Paused { .. });
                                let items = [
                                    (JobOp::Pause, "Pause", running),
                                    (JobOp::Resume, "Resume", paused),
                                    (JobOp::Cancel, "Cancel\tDel", !state.finished()),
                                    (
                                        JobOp::Retry,
                                        "Retry",
                                        matches!(state, TState::Failed(_) | TState::Cancelled),
                                    ),
                                ];
                                for (o, label, on) in items {
                                    if ui.add_enabled(on, egui::Button::new(label)).clicked() {
                                        op = Some((t.id, o));
                                        ui.close();
                                    }
                                }
                                ui.separator();
                                if t.direction == Direction::Download
                                    && matches!(state, TState::Done(_))
                                    && ui.button("Copy path").clicked()
                                {
                                    ui.ctx().copy_text(t.local.display().to_string());
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(state.finished(), egui::Button::new("Remove"))
                                    .clicked()
                                {
                                    remove = Some(t.id);
                                    ui.close();
                                }
                                if ui.button("Clear finished").clicked() {
                                    clear = true;
                                    ui.close();
                                }
                            });
                        }
                    });
            });
        if let Some(id) = picked {
            self.queue_sel = Some(id);
            self.queue_focus = true;
            self.focus = None;
        }
        if self.queue_focus {
            let (del, esc) = ui.input(|i| {
                (
                    i.key_pressed(egui::Key::Delete),
                    i.key_pressed(egui::Key::Escape),
                )
            });
            if del && let Some(id) = self.queue_sel {
                op = Some((id, JobOp::Cancel));
            }
            if esc {
                self.queue_focus = false;
            }
        }
        if let Some((id, o)) = op {
            self.job_op(rt, ctx, id, o);
        }
        if let Some(id) = remove {
            self.transfers.retain(|t| t.id != id);
        }
        if clear {
            self.transfers.retain(|t| !t.state().finished());
        }
        if self
            .queue_sel
            .is_some_and(|id| !self.transfers.iter().any(|t| t.id == id))
        {
            self.queue_sel = None;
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
