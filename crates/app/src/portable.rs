// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! File › Import and export: the saved sessions, the custom themes and the
//! workspaces (and, when asked, the settings) as one file encrypted with a
//! passphrase ([`feroshell_sealed`]: Argon2id and ChaCha20-Poly1305), to
//! move them to another computer or keep a backup.
//!
//! Inside the seal the bundle is TOML. No secret is in it: FeroShell keeps
//! no login password, and key passphrases stay in the keychain. The
//! allowed `ProxyCommand` and password command lines are not in it either,
//! so a command from an imported session still asks before it first runs.
//!
//! An import adds the sessions it does not have (by id) and replaces the
//! ones it does, after showing what changes; the other sessions stay.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use eframe::egui::{self, RichText};
use fero_core::config::{Profile, ProfileList};
use feroshell_sealed::Key;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::settings::Settings;

/// The extension proposed for an export.
pub const EXTENSION: &str = "feroshell";
/// The bundle format written; a newer one is refused.
const VERSION: u32 = 1;
/// Shorter than this a passphrase is refused.
const MIN_PASSPHRASE: usize = 10;
/// The most one theme or workspace file may hold.
const MAX_ITEM: u64 = 256 * 1024;
/// The most themes, and workspaces, an export takes or an import accepts.
const MAX_ITEMS: usize = 500;
/// The most sessions an import accepts.
const MAX_SESSIONS: usize = 10_000;
/// Larger files are not read: more than a sealed bundle can be.
const MAX_FILE: u64 = (feroshell_sealed::MAX_CONTENT as u64) / 3 * 4 + 4096;

/// What an encrypted export holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    /// Format version.
    pub version: u32,
    /// The saved sessions.
    #[serde(default)]
    pub sessions: ProfileList,
    /// Custom theme files: file name to text.
    #[serde(default)]
    pub themes: BTreeMap<String, String>,
    /// Workspace files: file name to text.
    #[serde(default)]
    pub workspaces: BTreeMap<String, String>,
    /// The settings, when the export took them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
}

/// The theme and workspace folders under the configuration folder.
fn themes_dir(config: &Path) -> PathBuf {
    config.join("themes")
}

fn workspaces_dir(config: &Path) -> PathBuf {
    config.join("workspaces")
}

/// What an export of `sessions` and the files under `config` holds, and
/// the files left out (name, why).
#[must_use]
pub fn gather(sessions: &ProfileList, config: &Path) -> (Bundle, Vec<(String, String)>) {
    let mut skipped = Vec::new();
    let themes = read_folder(&themes_dir(config), crate::theme::EXTENSION, &mut skipped);
    let workspaces = read_folder(
        &workspaces_dir(config),
        crate::workspace::EXTENSION,
        &mut skipped,
    );
    (
        Bundle {
            version: VERSION,
            sessions: sessions.clone(),
            themes,
            workspaces,
            settings: None,
        },
        skipped,
    )
}

/// The `*.<ext>` files in `dir` that can travel, by file name.
fn read_folder(
    dir: &Path,
    ext: &str,
    skipped: &mut Vec<(String, String)>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut files: Vec<_> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| has_extension(n, ext))
        .collect();
    files.sort();
    for name in files {
        if !plain_file_name(&name, ext) {
            skipped.push((name, "its name cannot be used on every system".into()));
            continue;
        }
        if out.len() >= MAX_ITEMS {
            skipped.push((name, format!("more than {MAX_ITEMS} files")));
            continue;
        }
        let path = dir.join(&name);
        let text = match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_ITEM => Err("it is too large".to_owned()),
            Ok(_) => std::fs::read_to_string(&path).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match text.and_then(|t| match file_problem(&name, &t, ext) {
            Some(why) => Err(format!("it cannot be read ({why})")),
            None => Ok(t),
        }) {
            Ok(t) => {
                out.insert(name, t);
            }
            Err(e) => skipped.push((name, e)),
        }
    }
    out
}

fn has_extension(name: &str, ext: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(stem, x)| !stem.is_empty() && x.eq_ignore_ascii_case(ext))
}

/// Whether `name` is a plain file name with extension `ext` that is safe
/// to write into a folder: no folder part, no hidden or reserved name.
fn plain_file_name(name: &str, ext: &str) -> bool {
    const RESERVED: [&str; 4] = ["con", "prn", "aux", "nul"];
    let Some((stem, _)) = name.rsplit_once('.') else {
        return false;
    };
    let lower = stem.to_ascii_lowercase();
    has_extension(name, ext)
        && name.chars().count() <= 120
        && !name.starts_with('.')
        && !name.ends_with(' ')
        && !name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        && !RESERVED.contains(&lower.as_str())
        && !(lower.len() == 4
            && (lower.starts_with("com") || lower.starts_with("lpt"))
            && lower.ends_with(|c: char| c.is_ascii_digit()))
}

/// `bundle` sealed under `key`.
///
/// # Errors
/// A message when it cannot be encoded or sealed.
pub fn seal(bundle: &Bundle, key: &Key) -> Result<String, String> {
    let text = Zeroizing::new(
        toml::to_string_pretty(bundle)
            .map_err(|e| format!("The export could not be made ({e})."))?,
    );
    key.seal(text.as_bytes())
}

/// The bundle in sealed `text`.
///
/// # Errors
/// A wrong passphrase, a changed or foreign file, or a newer format.
pub fn open(text: &str, passphrase: &str) -> Result<Bundle, String> {
    let (content, _key) = feroshell_sealed::open(passphrase, text).map_err(|e| e.to_string())?;
    let text =
        std::str::from_utf8(&content).map_err(|_| "The decrypted file is not text.".to_owned())?;
    // The version first, so a newer format says so instead of failing
    // on a field it does not know.
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    let v: Version =
        toml::from_str(text).map_err(|e| format!("The decrypted file cannot be read ({e})."))?;
    if v.version > VERSION {
        return Err("This export was made by a newer FeroShell.".into());
    }
    toml::from_str(text).map_err(|e| format!("The decrypted file cannot be read ({e})."))
}

/// What an import would change.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Sessions that are new here, by name.
    pub add: Vec<String>,
    /// Sessions here that the file replaces, by name.
    pub replace: Vec<String>,
    /// Sessions the same as here.
    pub same: usize,
    /// Sessions not taken: name and why.
    pub refused: Vec<(String, String)>,
    /// Sessions in the file that run a command of their own
    /// (`ProxyCommand` or password command), by name.
    pub commands: Vec<String>,
    /// Theme files new here, and replaced.
    pub themes_add: Vec<String>,
    /// Theme files replaced.
    pub themes_replace: Vec<String>,
    /// Workspace files new here.
    pub workspaces_add: Vec<String>,
    /// Workspace files replaced.
    pub workspaces_replace: Vec<String>,
    /// Theme and workspace files not taken: name and why.
    pub files_refused: Vec<(String, String)>,
    /// Whether the file has settings.
    pub has_settings: bool,
}

impl Plan {
    /// Whether the import would change nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.add.is_empty()
            && self.replace.is_empty()
            && self.themes_add.is_empty()
            && self.themes_replace.is_empty()
            && self.workspaces_add.is_empty()
            && self.workspaces_replace.is_empty()
            && !self.has_settings
    }
}

/// Why `p` from an import cannot be taken.
fn session_problem(p: &Profile) -> Option<String> {
    if p.id.trim().is_empty() || p.id.len() > 200 {
        return Some("it has no usable id".into());
    }
    p.validate().err().map(|e| e.to_string())
}

/// Why a theme or workspace file from an import cannot be taken.
fn file_problem(name: &str, text: &str, ext: &str) -> Option<String> {
    if !plain_file_name(name, ext) {
        return Some("its name cannot be used as a file name".into());
    }
    if text.len() as u64 > MAX_ITEM {
        return Some("it is too large".into());
    }
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let checked = if ext == crate::theme::EXTENSION {
        crate::theme::parse(text, stem).map(|_| ())
    } else {
        crate::workspace::parse(text).map(|_| ())
    };
    checked.err()
}

/// What importing `bundle` into `current` and `config` would do.
#[must_use]
pub fn plan(bundle: &Bundle, current: &ProfileList, config: &Path) -> Plan {
    let mut plan = Plan {
        has_settings: bundle.settings.is_some(),
        ..Plan::default()
    };
    let mut seen = std::collections::HashSet::new();
    for (n, p) in bundle.sessions.profiles.iter().enumerate() {
        let name = fero_core::sanitize::single_line(&p.name);
        if n >= MAX_SESSIONS {
            plan.refused
                .push((name, format!("more than {MAX_SESSIONS} sessions")));
            continue;
        }
        if let Some(why) = session_problem(p) {
            plan.refused.push((name, why));
            continue;
        }
        if !seen.insert(p.id.clone()) {
            plan.refused
                .push((name, "another session in the file has its id".into()));
            continue;
        }
        if !p.proxy_command.is_empty() || !p.password_command.trim().is_empty() {
            plan.commands.push(name.clone());
        }
        match current.profiles.iter().find(|c| c.id == p.id) {
            None => plan.add.push(name),
            Some(c) if c == p => plan.same += 1,
            Some(_) => plan.replace.push(name),
        }
    }
    for (files, ext, dir, add, replace) in [
        (
            &bundle.themes,
            crate::theme::EXTENSION,
            themes_dir(config),
            &mut plan.themes_add,
            &mut plan.themes_replace,
        ),
        (
            &bundle.workspaces,
            crate::workspace::EXTENSION,
            workspaces_dir(config),
            &mut plan.workspaces_add,
            &mut plan.workspaces_replace,
        ),
    ] {
        for (n, (name, text)) in files.iter().enumerate() {
            let shown = fero_core::sanitize::single_line(name);
            if n >= MAX_ITEMS {
                plan.files_refused
                    .push((shown, format!("more than {MAX_ITEMS} files")));
                continue;
            }
            if let Some(why) = file_problem(name, text, ext) {
                plan.files_refused.push((shown, why));
                continue;
            }
            match std::fs::read_to_string(dir.join(name)) {
                Ok(old) if old == *text => {}
                Ok(_) => replace.push(shown),
                Err(_) => add.push(shown),
            }
        }
    }
    plan
}

/// Takes `bundle` into `current` and the files under `config` as
/// [`plan`] describes: the sessions to save, and a summary. Settings are
/// the caller's (`with_settings`).
///
/// # Errors
/// A message when a theme or workspace file could not be written; the
/// sessions are then not changed.
pub fn apply(bundle: &Bundle, current: &mut ProfileList, config: &Path) -> Result<String, String> {
    let plan = plan(bundle, current, config);
    for (files, ext, dir) in [
        (&bundle.themes, crate::theme::EXTENSION, themes_dir(config)),
        (
            &bundle.workspaces,
            crate::workspace::EXTENSION,
            workspaces_dir(config),
        ),
    ] {
        for (name, text) in files.iter().take(MAX_ITEMS) {
            if file_problem(name, text, ext).is_some() {
                continue;
            }
            std::fs::create_dir_all(&dir)
                .and_then(|()| write_replacing(&dir.join(name), text.as_bytes()))
                .map_err(|e| format!("{name} could not be written: {e}"))?;
        }
    }
    let mut seen = std::collections::HashSet::new();
    for p in bundle.sessions.profiles.iter().take(MAX_SESSIONS) {
        if session_problem(p).is_none() && seen.insert(p.id.clone()) {
            current.upsert(p.clone());
        }
    }
    Ok(summary(&plan))
}

/// One line on what an import did.
fn summary(plan: &Plan) -> String {
    let mut parts = Vec::new();
    let count =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    if !plan.add.is_empty() {
        parts.push(format!(
            "{} added",
            count(plan.add.len(), "session", "sessions")
        ));
    }
    if !plan.replace.is_empty() {
        parts.push(format!(
            "{} replaced",
            count(plan.replace.len(), "session", "sessions")
        ));
    }
    let themes = plan.themes_add.len() + plan.themes_replace.len();
    if themes > 0 {
        parts.push(count(themes, "theme", "themes"));
    }
    let workspaces = plan.workspaces_add.len() + plan.workspaces_replace.len();
    if workspaces > 0 {
        parts.push(count(workspaces, "workspace", "workspaces"));
    }
    if parts.is_empty() {
        "Imported: nothing was new.".into()
    } else {
        format!("Imported: {}.", parts.join(", "))
    }
}

/// Writes `data` to `path` through a temporary file beside it, readable
/// by this user only, replacing what is there.
pub(crate) fn write_replacing(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.part"));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let written = o.open(&tmp).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_all()
    });
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// `~/feroshell-sessions.feroshell`, or the next free name.
fn free_export_path() -> PathBuf {
    let home = feroshell_platform::home_dir().unwrap_or_default();
    (1..1000)
        .map(|n| {
            home.join(if n == 1 {
                format!("feroshell-sessions.{EXTENSION}")
            } else {
                format!("feroshell-sessions-{n}.{EXTENSION}")
            })
        })
        .find(|p| !p.exists())
        .unwrap_or_else(|| home.join(format!("feroshell-sessions.{EXTENSION}")))
}

// ---------------------------------------------------------------- dialogs

/// What a dialog wants from the app this frame.
pub enum Outcome {
    Open,
    Close,
    /// Import this bundle, with its settings when `true`.
    Import(Box<Bundle>, bool),
}

fn warn(ui: &egui::Ui) -> egui::Color32 {
    crate::ui_colours::on(ui, crate::dialogs::WARN)
}

pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// File › Import and export › Export sessions.
pub struct ExportDialog {
    bundle: Bundle,
    skipped: Vec<(String, String)>,
    settings: Settings,
    with_settings: bool,
    path: String,
    passphrase: Zeroizing<String>,
    repeat: Zeroizing<String>,
    /// The passphrase field had its focus.
    focused: bool,
    job: Option<mpsc::Receiver<Result<String, String>>>,
    done: Option<Result<String, String>>,
}

impl ExportDialog {
    #[must_use]
    pub fn new(sessions: &ProfileList, config: &Path, settings: &Settings) -> Self {
        let (bundle, skipped) = gather(sessions, config);
        Self {
            bundle,
            skipped,
            settings: settings.clone(),
            with_settings: false,
            path: free_export_path().display().to_string(),
            passphrase: Zeroizing::new(String::new()),
            repeat: Zeroizing::new(String::new()),
            focused: false,
            job: None,
            done: None,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(r) => {
                    self.done = Some(r);
                    self.job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.done = Some(Err("The export stopped unexpectedly.".into()));
                    self.job = None;
                }
            }
        }
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("export-sessions")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("Export sessions");
            if self.job.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Encrypting…");
                });
                return;
            }
            match &self.done {
                Some(Ok(text)) => {
                    ui.label(text);
                    ui.add_space(8.0);
                    close = ui.button("Close").clicked();
                }
                Some(Err(e)) => {
                    ui.colored_label(warn(ui), e);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Back").clicked() {
                            self.done = None;
                        }
                        close = ui.button("Close").clicked();
                    });
                }
                None => close = self.form(ui),
            }
        });
        if close || (self.job.is_none() && modal.should_close()) {
            Outcome::Close
        } else {
            Outcome::Open
        }
    }

    fn form(&mut self, ui: &mut egui::Ui) -> bool {
        let b = &self.bundle;
        ui.label(format!(
            "Writes {}, {} and {} to one file encrypted with a passphrase, to take them to \
             another computer or keep a backup. No password is in it.",
            count(b.sessions.profiles.len(), "saved session", "saved sessions"),
            count(b.themes.len(), "custom theme", "custom themes"),
            count(b.workspaces.len(), "workspace", "workspaces"),
        ));
        for (name, why) in &self.skipped {
            ui.colored_label(
                warn(ui),
                format!(
                    "{} is left out: {why}.",
                    fero_core::sanitize::single_line(name)
                ),
            );
        }
        ui.checkbox(&mut self.with_settings, "Include my settings");
        ui.add_space(6.0);
        ui.label("File");
        ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(f32::INFINITY));
        ui.label("Passphrase");
        crate::dialogs::secret_field(ui, &mut self.passphrase, &mut self.focused);
        ui.label("Passphrase again");
        let mut focused = true;
        let r = crate::dialogs::secret_field(ui, &mut self.repeat, &mut focused);
        let path = feroshell_platform::expand_home(self.path.trim());
        let problem = export_problem(&self.path, &path, &self.passphrase, &self.repeat);
        if let Some(p) = &problem {
            // Not before anything is typed.
            if self.passphrase.is_empty() && self.repeat.is_empty() && !self.path.trim().is_empty()
            {
                ui.weak(p);
            } else {
                ui.colored_label(warn(ui), p);
            }
        } else {
            ui.weak("Without the passphrase the file cannot be opened: keep it somewhere safe.");
        }
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        let mut close = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(problem.is_none(), egui::Button::new("Export"))
                .clicked()
                || (enter && problem.is_none())
            {
                let mut bundle = self.bundle.clone();
                if self.with_settings {
                    bundle.settings = Some(self.settings.clone());
                }
                let passphrase = std::mem::take(&mut self.passphrase);
                self.repeat = Zeroizing::new(String::new());
                let (tx, rx) = mpsc::channel();
                let ctx = ui.ctx().clone();
                std::thread::spawn(move || {
                    let r = export(&bundle, &passphrase, &path, Key::new);
                    let _ = tx.send(r);
                    ctx.request_repaint();
                });
                self.job = Some(rx);
            }
            close = ui.button("Cancel").clicked();
        });
        close
    }
}

/// Seals `bundle` with a key `make` derives from `passphrase` and writes
/// it to `path`, which must not exist.
fn export(
    bundle: &Bundle,
    passphrase: &str,
    path: &Path,
    make: fn(&str) -> Result<Key, String>,
) -> Result<String, String> {
    let key = make(passphrase)?;
    let text = seal(bundle, &key)?;
    if path.exists() {
        return Err(format!("{} is there already.", path.display()));
    }
    write_replacing(path, text.as_bytes())
        .map_err(|e| format!("{} could not be written: {e}", path.display()))?;
    Ok(format!(
        "Exported {} to {}.{}",
        count(bundle.sessions.profiles.len(), "session", "sessions"),
        path.display(),
        if bundle.settings.is_some() {
            " Your settings are in it too."
        } else {
            ""
        }
    ))
}

/// Why the export cannot be made as filled in.
fn export_problem(typed: &str, path: &Path, pass: &str, repeat: &str) -> Option<String> {
    if typed.trim().is_empty() {
        Some("Name the file.".into())
    } else if path.exists() {
        Some(format!(
            "{} is there already; choose another name.",
            path.display()
        ))
    } else if path
        .parent()
        .is_some_and(|d| !d.as_os_str().is_empty() && !d.is_dir())
    {
        Some("That folder is not there.".into())
    } else if pass.chars().count() < MIN_PASSPHRASE {
        Some(format!(
            "Use a passphrase of at least {MIN_PASSPHRASE} characters."
        ))
    } else if pass != repeat {
        Some("The passphrases differ.".into())
    } else {
        None
    }
}

enum Stage {
    Ask,
    Opening(mpsc::Receiver<Result<Bundle, String>>),
    Review {
        bundle: Box<Bundle>,
        plan: Box<Plan>,
        with_settings: bool,
    },
    Done(Result<String, String>),
}

/// File › Import and export › Import encrypted sessions.
pub struct ImportDialog {
    path: String,
    passphrase: Zeroizing<String>,
    /// The file field had its focus.
    path_focused: bool,
    /// The passphrase field had its focus.
    focused: bool,
    problem: Option<String>,
    stage: Stage,
}

impl ImportDialog {
    #[must_use]
    pub fn new() -> Self {
        Self {
            path: String::new(),
            passphrase: Zeroizing::new(String::new()),
            path_focused: false,
            focused: true,
            problem: None,
            stage: Stage::Ask,
        }
    }

    /// The import ended: shows how.
    pub fn finished(&mut self, result: Result<String, String>) {
        self.stage = Stage::Done(result);
    }

    pub fn show(&mut self, ctx: &egui::Context, current: &ProfileList, config: &Path) -> Outcome {
        if let Stage::Opening(rx) = &self.stage {
            match rx.try_recv() {
                Ok(Ok(bundle)) => {
                    let plan = Box::new(plan(&bundle, current, config));
                    self.stage = Stage::Review {
                        bundle: Box::new(bundle),
                        plan,
                        with_settings: false,
                    };
                }
                Ok(Err(e)) => {
                    self.problem = Some(e);
                    self.stage = Stage::Ask;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.problem = Some("Opening the file stopped unexpectedly.".into());
                    self.stage = Stage::Ask;
                }
            }
        }
        let mut out = Outcome::Open;
        let busy = matches!(self.stage, Stage::Opening(_));
        let modal = egui::Modal::new(egui::Id::unique("import-sessions")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("Import encrypted sessions");
            match &mut self.stage {
                Stage::Ask => {
                    if self.ask(ui) {
                        out = Outcome::Close;
                    }
                }
                Stage::Opening(_) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Decrypting…");
                    });
                }
                Stage::Review {
                    bundle,
                    plan,
                    with_settings,
                } => {
                    review(ui, plan, with_settings);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !plan.is_empty()
                                    && (!plan.is_empty_but_settings() || *with_settings),
                                egui::Button::new("Import"),
                            )
                            .clicked()
                        {
                            out = Outcome::Import(bundle.clone(), *with_settings);
                        }
                        if ui.button("Cancel").clicked() {
                            out = Outcome::Close;
                        }
                    });
                }
                Stage::Done(r) => {
                    match r {
                        Ok(t) => ui.label(t.as_str()),
                        Err(e) => ui.colored_label(warn(ui), e.as_str()),
                    };
                    ui.add_space(8.0);
                    if ui.button("Close").clicked() {
                        out = Outcome::Close;
                    }
                }
            }
        });
        if !busy && matches!(out, Outcome::Open) && modal.should_close() {
            out = Outcome::Close;
        }
        out
    }

    fn ask(&mut self, ui: &mut egui::Ui) -> bool {
        ui.label(
            "Opens a file made with Export sessions, here or on another computer, and shows \
             what it would add and replace before anything changes.",
        );
        ui.add_space(6.0);
        ui.label("File");
        let path = ui.add(
            egui::TextEdit::singleline(&mut self.path)
                .hint_text(format!("~/feroshell-sessions.{EXTENSION}"))
                .desired_width(f32::INFINITY),
        );
        if !self.path_focused {
            path.request_focus();
            self.path_focused = true;
        }
        ui.label("Passphrase");
        let r = crate::dialogs::secret_field(ui, &mut self.passphrase, &mut self.focused);
        if let Some(p) = &self.problem {
            ui.colored_label(warn(ui), p);
        }
        let ready = !self.path.trim().is_empty() && !self.passphrase.is_empty();
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        let mut close = false;
        ui.horizontal(|ui| {
            if ui.add_enabled(ready, egui::Button::new("Open")).clicked() || (enter && ready) {
                let path = feroshell_platform::expand_home(self.path.trim());
                let passphrase = std::mem::take(&mut self.passphrase);
                self.problem = None;
                let (tx, rx) = mpsc::channel();
                let ctx = ui.ctx().clone();
                std::thread::spawn(move || {
                    let _ = tx.send(read_and_open(&path, &passphrase));
                    ctx.request_repaint();
                });
                self.stage = Stage::Opening(rx);
                self.focused = false;
            }
            close = ui.button("Cancel").clicked();
        });
        close
    }
}

impl Default for ImportDialog {
    fn default() -> Self {
        Self::new()
    }
}

impl Plan {
    /// Whether only the settings would change.
    fn is_empty_but_settings(&self) -> bool {
        Plan {
            has_settings: false,
            ..self.clone()
        }
        .is_empty()
    }
}

/// The bundle in the file at `path`.
fn read_and_open(path: &Path, passphrase: &str) -> Result<Bundle, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(format!("{} is not an export.", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| format!("{} is not an export.", path.display()))?;
    open(&text, passphrase)
}

/// The review of an opened file.
fn review(ui: &mut egui::Ui, plan: &Plan, with_settings: &mut bool) {
    let list = |names: &[String]| {
        let mut s = names.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        if names.len() > 6 {
            s.push_str(&format!(" and {} more", names.len() - 6));
        }
        s
    };
    if plan.is_empty_but_settings() && !plan.has_settings {
        ui.label("Everything in this file is here already.");
    }
    if !plan.add.is_empty() {
        ui.label(format!(
            "Adds {}: {}",
            count(plan.add.len(), "session", "sessions"),
            list(&plan.add)
        ));
    }
    if !plan.replace.is_empty() {
        ui.label(
            RichText::new(format!(
                "Replaces {} you have: {}",
                count(plan.replace.len(), "session", "sessions"),
                list(&plan.replace)
            ))
            .strong(),
        );
    }
    if plan.same > 0 {
        ui.weak(format!(
            "{} the same as here.",
            count(plan.same, "session is", "sessions are")
        ));
    }
    for (one, many, add, replace) in [
        ("theme", "themes", &plan.themes_add, &plan.themes_replace),
        (
            "workspace",
            "workspaces",
            &plan.workspaces_add,
            &plan.workspaces_replace,
        ),
    ] {
        if !add.is_empty() {
            ui.label(format!(
                "Adds {}: {}",
                count(add.len(), one, many),
                list(add)
            ));
        }
        if !replace.is_empty() {
            ui.label(format!(
                "Replaces {} you have: {}",
                count(replace.len(), one, many),
                list(replace)
            ));
        }
    }
    for (name, why) in plan.refused.iter().chain(&plan.files_refused).take(8) {
        ui.colored_label(warn(ui), format!("Not taken: {name} ({why})."));
    }
    if !plan.commands.is_empty() {
        ui.weak(format!(
            "{} run a command of their own ({}); FeroShell asks before each first runs.",
            count(plan.commands.len(), "session", "sessions"),
            list(&plan.commands)
        ));
    }
    if plan.has_settings {
        ui.checkbox(with_settings, "Also replace my settings with the file's");
    }
    ui.weak("Your other sessions, themes and workspaces stay.");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use feroshell_sealed::Kdf;

    fn quick(pass: &str) -> Result<Key, String> {
        Key::with_kdf(pass, Kdf::LOWEST)
    }

    fn dir(test: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("feroshell-portable-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sessions(list: &[Profile]) -> ProfileList {
        let mut l = ProfileList::new();
        for p in list {
            l.upsert(p.clone());
        }
        l
    }

    const THEME: &str = "name Sand\nbackground #f4ecd8\nforeground #3b3228\n";

    #[test]
    fn export_then_import_on_another_computer() {
        let from = dir("from");
        std::fs::create_dir_all(from.join("themes")).unwrap();
        std::fs::write(from.join("themes/sand.theme"), THEME).unwrap();
        std::fs::write(from.join("themes/notes.txt"), "not a theme").unwrap();
        std::fs::write(from.join("themes/broken.theme"), "Background red\n").unwrap();
        let mut web = Profile::new("web", "web.example.org", "jurgen");
        web.password_command = "bw get password %n".into();
        let db = Profile::new("db", "db.example.org", "jurgen");
        let (mut bundle, skipped) = gather(&sessions(&[web.clone(), db.clone()]), &from);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].0, "broken.theme");
        assert_eq!(bundle.themes.keys().collect::<Vec<_>>(), ["sand.theme"]);
        bundle.settings = Some(Settings::default());
        let file = from.join("out.feroshell");
        let said = export(&bundle, "a long passphrase", &file, quick).unwrap();
        assert!(
            said.contains("2 sessions") && said.contains("settings"),
            "{said}"
        );
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with("FeroShell encrypted file v1\n"));
        assert!(!text.contains("web.example.org"));
        // Not over an existing file.
        assert!(export(&bundle, "a long passphrase", &file, quick).is_err());

        let to = dir("to");
        assert!(
            read_and_open(&file, "wrong passphrase")
                .unwrap_err()
                .contains("Wrong passphrase")
        );
        let opened = read_and_open(&file, "a long passphrase").unwrap();
        assert_eq!(opened, bundle);
        // The other computer has db (changed) and a session of its own.
        let mut db_there = db.clone();
        db_there.port = 2222;
        let own = Profile::new("own", "own.example.org", "me");
        let mut here = sessions(&[db_there, own.clone()]);
        let p = plan(&opened, &here, &to);
        assert_eq!(p.add, ["web"]);
        assert_eq!(p.replace, ["db"]);
        assert_eq!(p.commands, ["web"]);
        assert_eq!(p.themes_add, ["sand.theme"]);
        assert!(p.has_settings && p.refused.is_empty());
        let said = apply(&opened, &mut here, &to).unwrap();
        assert_eq!(
            said,
            "Imported: 1 session added, 1 session replaced, 1 theme."
        );
        assert_eq!(here.profiles.len(), 3);
        assert!(here.profiles.contains(&own) && here.profiles.contains(&db));
        assert_eq!(
            std::fs::read_to_string(to.join("themes/sand.theme")).unwrap(),
            THEME
        );
        // Again: nothing new.
        let p = plan(&opened, &here, &to);
        assert!(p.add.is_empty() && p.replace.is_empty() && p.themes_add.is_empty());
        assert_eq!(p.same, 2);
        // The allowed command lines did not travel.
        assert!(!crate::proxycmd::approved(
            &crate::passwordcmd::approvals_path(&to),
            &web.password_command
        ));
        let _ = std::fs::remove_dir_all(from);
        let _ = std::fs::remove_dir_all(to);
    }

    #[test]
    fn hostile_contents_are_not_taken() {
        let to = dir("hostile");
        let mut bad = Profile::new("bad", "", "x");
        bad.id = "b".into();
        let good = Profile::new("good", "h.example", "x");
        let mut twin = Profile::new("twin", "t.example", "x");
        twin.id.clone_from(&good.id);
        let mut bundle = gather(&sessions(&[]), &to).0;
        bundle.sessions.profiles = vec![bad, good.clone(), twin];
        for name in [
            "../evil.theme",
            "..\\evil.theme",
            ".hidden.theme",
            "con.theme",
            "C:evil.theme",
            "evil.txt",
        ] {
            bundle.themes.insert(name.into(), THEME.into());
        }
        bundle
            .workspaces
            .insert("w.workspace".into(), "not a workspace".into());
        let mut here = ProfileList::new();
        let p = plan(&bundle, &here, &to);
        assert_eq!(p.add, ["good"]);
        assert_eq!(p.refused.len(), 2);
        assert!(p.themes_add.is_empty() && p.workspaces_add.is_empty());
        assert_eq!(p.files_refused.len(), 7);
        apply(&bundle, &mut here, &to).unwrap();
        assert_eq!(here.profiles, [good]);
        assert!(!to.join("themes").exists() && !to.join("workspaces").exists());
        assert!(!to.parent().unwrap().join("evil.theme").exists());
        let _ = std::fs::remove_dir_all(to);
    }

    #[test]
    fn newer_and_foreign_files_are_refused() {
        let key = quick("passphrase!!").unwrap();
        let mut b = gather(&ProfileList::new(), Path::new("/nonexistent")).0;
        b.version = 2;
        let text = seal(&b, &key).unwrap();
        assert!(
            open(&text, "passphrase!!")
                .unwrap_err()
                .contains("newer FeroShell")
        );
        let text = key.seal(b"not toml [").unwrap();
        assert!(
            open(&text, "passphrase!!")
                .unwrap_err()
                .contains("cannot be read")
        );
        assert!(
            open("Host web\n", "x")
                .unwrap_err()
                .contains("not a FeroShell")
        );
    }

    #[test]
    fn export_form_checks() {
        let d = dir("form");
        let free = d.join("x.feroshell");
        assert!(export_problem("", &free, "", "").is_some());
        assert!(
            export_problem("x", &free, "short", "short")
                .unwrap()
                .contains("at least")
        );
        assert!(
            export_problem("x", &free, "long enough!", "long enough?")
                .unwrap()
                .contains("differ")
        );
        assert!(export_problem("x", &free, "long enough!", "long enough!").is_none());
        assert!(export_problem("x", &d.join("no/x"), "long enough!", "long enough!").is_some());
        std::fs::write(&free, "").unwrap();
        assert!(
            export_problem("x", &free, "long enough!", "long enough!")
                .unwrap()
                .contains("there already")
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn file_names() {
        assert!(plain_file_name("Sand Dune.theme", "theme"));
        assert!(plain_file_name("prod.WORKSPACE", "workspace"));
        for bad in [
            "a/b.theme",
            ".theme",
            "x.theme ",
            "lpt1.theme",
            "a\u{7}.theme",
            "x.themes",
        ] {
            assert!(!plain_file_name(bad, "theme"), "{bad}");
        }
    }
}
