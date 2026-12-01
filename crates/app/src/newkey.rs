// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › New security key: makes an OpenSSH security key on a FIDO2
//! key, as `ssh-keygen -t ed25519-sk` (or `ecdsa-sk`) does, and writes
//! the key file and its `.pub`. The file holds no secret, only the
//! credential id; the private key stays on the security key. The work
//! runs on a thread of its own; the touch and PIN are asked here.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};

use eframe::egui::{self, RichText};
use feroshell_fido::ssh::{Enrollment, KeyType};
use zeroize::Zeroizing;

/// The dialog, from opening to the result.
pub struct NewSecurityKey {
    kind: KeyType,
    path: String,
    comment: String,
    touch_required: bool,
    verify_required: bool,
    /// `None` until Make is clicked.
    run: Option<Run>,
    pin: Zeroizing<String>,
    focus: bool,
}

struct Run {
    shared: Arc<Shared>,
    result: mpsc::Receiver<Result<String, String>>,
    outcome: Option<Result<String, String>>,
}

#[derive(Default)]
struct Shared {
    touch: AtomicBool,
    cancel: AtomicBool,
    /// The PIN question open: (retries, last one wrong), and where the
    /// answer goes.
    pin: Mutex<Option<PinQuestion>>,
    ctx: Mutex<Option<egui::Context>>,
}

struct PinQuestion {
    retries: Option<u32>,
    wrong: bool,
    reply: mpsc::Sender<Option<Zeroizing<String>>>,
}

impl Shared {
    fn repaint(&self) {
        if let Some(c) = lock(&self.ctx).as_ref() {
            c.request_repaint();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl feroshell_fido::Prompts for Shared {
    fn touch(&self) {
        self.touch.store(true, Ordering::Relaxed);
        self.repaint();
    }

    fn pin(&self, retries: Option<u32>, wrong: bool) -> Option<Zeroizing<String>> {
        let (tx, rx) = mpsc::channel();
        *lock(&self.pin) = Some(PinQuestion {
            retries,
            wrong,
            reply: tx,
        });
        self.repaint();
        rx.recv().ok().flatten()
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// What the dialog wants from the app this frame.
pub enum Outcome {
    /// Keep showing it.
    Open,
    /// Closed (cancelled, or done and the result read).
    Close,
}

impl NewSecurityKey {
    /// A dialog proposing `~/.ssh/id_ed25519_sk`, or the next free name.
    #[must_use]
    pub fn new() -> Self {
        let mut s = Self {
            kind: KeyType::Ed25519,
            path: String::new(),
            comment: default_comment(),
            touch_required: true,
            verify_required: false,
            run: None,
            pin: Zeroizing::new(String::new()),
            focus: false,
        };
        s.path = free_path(s.kind).display().to_string();
        s
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        let (mut close, mut back) = (false, false);
        let modal = egui::Modal::new(egui::Id::unique("new-security-key")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("New security key");
            match &mut self.run {
                None => close = self.form(ui, ctx),
                Some(run) => {
                    if run.outcome.is_none()
                        && let Ok(r) = run.result.try_recv()
                    {
                        run.outcome = Some(r);
                    }
                    match progress(ui, run, &mut self.pin, &mut self.focus) {
                        Step::Stay => {}
                        Step::Close => close = true,
                        Step::Back => back = true,
                    }
                }
            }
        });
        if back {
            self.run = None;
        }
        // Escape or a click outside cancels while it works, closes after.
        if modal.should_close() {
            if let Some(run) = &self.run
                && run.outcome.is_none()
            {
                run.shared.cancel.store(true, Ordering::Relaxed);
                if let Some(q) = lock(&run.shared.pin).take() {
                    let _ = q.reply.send(None);
                }
            }
            close = true;
        }
        if close { Outcome::Close } else { Outcome::Open }
    }

    /// The questions before making the key; true to close.
    fn form(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) -> bool {
        ui.label(
            "Makes an SSH key on a FIDO2 security key, as ssh-keygen -t ed25519-sk does. \
             The file holds no secret: the key stays on the device, and every login needs it.",
        );
        ui.add_space(6.0);
        let before = self.kind;
        ui.horizontal(|ui| {
            ui.label("Kind of key");
            ui.radio_value(&mut self.kind, KeyType::Ed25519, "Ed25519");
            ui.radio_value(&mut self.kind, KeyType::EcdsaP256, "ECDSA P-256");
        });
        ui.weak("Older security keys make ECDSA keys only.");
        if self.kind != before {
            // Follow the kind if the name was the proposed one.
            if self.path == free_path(before).display().to_string() {
                self.path = free_path(self.kind).display().to_string();
            }
        }
        ui.label("File");
        ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(f32::INFINITY));
        ui.label("Comment");
        ui.add(egui::TextEdit::singleline(&mut self.comment).desired_width(f32::INFINITY));
        ui.checkbox(&mut self.touch_required, "Touch the key for every login");
        ui.checkbox(
            &mut self.verify_required,
            "Ask for the key's PIN for every login",
        )
        .on_hover_text("The security key needs a PIN set (with its maker's tool)");
        let path = feroshell_platform::expand_home(self.path.trim());
        let problem = if self.path.trim().is_empty() {
            Some("Name the file.".to_owned())
        } else if path.exists() {
            Some(format!(
                "{} is there already; choose another name.",
                path.display()
            ))
        } else if Path::new(&format!("{}.pub", path.display())).exists() {
            Some(format!("{}.pub is there already.", path.display()))
        } else {
            None
        };
        if let Some(p) = &problem {
            ui.colored_label(crate::ui_colours::on(ui, crate::dialogs::WARN), p);
        }
        ui.add_space(8.0);
        let mut close = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(problem.is_none(), egui::Button::new("Make the key"))
                .clicked()
            {
                self.start(ctx, path);
            }
            if ui.button("Cancel").clicked() {
                close = true;
            }
        });
        close
    }

    fn start(&mut self, ctx: &egui::Context, path: PathBuf) {
        let shared = Arc::new(Shared::default());
        *lock(&shared.ctx) = Some(ctx.clone());
        let (tx, rx) = mpsc::channel();
        let mut e = Enrollment::new(self.kind);
        e.comment = self.comment.trim().to_owned();
        e.touch_required = self.touch_required;
        e.verify_required = self.verify_required;
        let s = shared.clone();
        std::thread::spawn(move || {
            let r = make(&e, &path, &s);
            let _ = tx.send(r);
            s.repaint();
        });
        self.run = Some(Run {
            shared,
            result: rx,
            outcome: None,
        });
    }
}

impl Default for NewSecurityKey {
    fn default() -> Self {
        Self::new()
    }
}

/// What the user chose under the progress or result.
enum Step {
    Stay,
    Close,
    /// Back to the questions, to try again.
    Back,
}

/// While it works, and the result.
fn progress(
    ui: &mut egui::Ui,
    run: &mut Run,
    pin: &mut Zeroizing<String>,
    focus: &mut bool,
) -> Step {
    let mut close = Step::Stay;
    match &run.outcome {
        Some(Ok(text)) => {
            ui.label(text);
            ui.add_space(8.0);
            if ui.button("Close").clicked() {
                close = Step::Close;
            }
        }
        Some(Err(e)) => {
            ui.colored_label(crate::ui_colours::on(ui, crate::dialogs::WARN), e);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Try again").clicked() {
                    close = Step::Back;
                }
                if ui.button("Close").clicked() {
                    close = Step::Close;
                }
            });
        }
        None => {
            let mut answered = None;
            if let Some(q) = lock(&run.shared.pin).as_ref() {
                ui.label("Enter the PIN of the security key.");
                if q.wrong {
                    ui.colored_label(
                        crate::ui_colours::on(ui, crate::dialogs::WARN),
                        "Wrong PIN. Try again.",
                    );
                }
                if let Some(n @ 1..=3) = q.retries {
                    ui.colored_label(
                        crate::ui_colours::on(ui, crate::dialogs::WARN),
                        format!(
                            "{n} {} left before the security key blocks its PIN.",
                            if n == 1 { "try" } else { "tries" }
                        ),
                    );
                }
                let r = crate::dialogs::secret_field(ui, pin, focus);
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!pin.is_empty(), egui::Button::new("Continue"))
                        .clicked()
                        || (enter && !pin.is_empty())
                    {
                        answered = Some(Some(std::mem::take(pin)));
                    }
                    if ui.button("Cancel").clicked() {
                        answered = Some(None);
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(if run.shared.touch.load(Ordering::Relaxed) {
                        RichText::new("Touch your security key.").strong()
                    } else {
                        RichText::new("Looking for the security key…")
                    });
                });
                ui.add_space(8.0);
                if ui.button("Cancel").clicked() {
                    run.shared.cancel.store(true, Ordering::Relaxed);
                }
            }
            if let Some(a) = answered
                && let Some(q) = lock(&run.shared.pin).take()
            {
                *focus = false;
                let _ = q.reply.send(a);
            }
        }
    }
    close
}

/// Make the key and write its files; the text to show.
fn make(e: &Enrollment, path: &Path, prompts: &Shared) -> Result<String, String> {
    let made = if crate::fido_devices::through_windows() {
        // Windows asks for the PIN and touch itself.
        crate::fido_devices::windows_enroll(e)
    } else {
        let mut devices = crate::fido_devices::devices().map_err(|e| sentence(&e.to_string()))?;
        if devices.len() > 1 {
            return Err(
                "More than one security key is plugged in; leave only the one to use.".into(),
            );
        }
        let mut dev = devices
            .pop()
            .ok_or_else(|| sentence(&feroshell_fido::Error::NoDevice.to_string()))?;
        feroshell_fido::ssh::enroll(&mut dev, e, prompts)
    };
    let key = made.map_err(|e| match e {
        feroshell_fido::Error::Cancelled => "Cancelled; no key was made.".to_owned(),
        e => format!("No key was made: {e}"),
    })?;
    write_files(&key, path).map_err(|e| format!("The key was made but not saved: {e}"))?;
    Ok(format!(
        "Made {} ({}).\n\nPut {}.pub in ~/.ssh/authorized_keys on the servers, and choose {} as the \
         key file in a connection. Keep a copy of the file: without it the security key cannot log \
         in with this key.",
        path.display(),
        key.public_key().fingerprint(Default::default()),
        path.display(),
        path.display(),
    ))
}

/// The private key file (owner only) and the `.pub` beside it; neither
/// replaces a file.
pub fn write_files(key: &ssh_key_types::PrivateKey, path: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    let private = key
        .to_openssh(ssh_key_types::LineEnding::LF)
        .map_err(std::io::Error::other)?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    let mut f = crate::logging::create_new(path)?;
    f.write_all(private.as_bytes())?;
    f.sync_all()?;
    let mut p = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pub_path)?;
    p.write_all(format!("{public}\n").as_bytes())?;
    Ok(())
}

mod ssh_key_types {
    pub use russh::keys::ssh_key::{LineEnding, PrivateKey};
}

/// `text` with a capital and a full stop.
fn sentence(text: &str) -> String {
    let mut c = text.chars();
    let mut s: String = c
        .next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

pub fn default_comment() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
        })
        .unwrap_or_default();
    match (user.is_empty(), host.is_empty()) {
        (false, false) => format!("{user}@{host}"),
        (false, true) => user,
        _ => String::new(),
    }
}

/// `~/.ssh/id_ed25519_sk` (or `id_ecdsa_sk`), with `_2`, `_3` if taken.
fn free_path(kind: KeyType) -> PathBuf {
    free_path_named(match kind {
        KeyType::Ed25519 => "id_ed25519_sk",
        KeyType::EcdsaP256 => "id_ecdsa_sk",
    })
}

/// `~/.ssh/<base>`, with `_2`, `_3` if it or its `.pub` is taken.
pub fn free_path_named(base: &str) -> PathBuf {
    let dir = feroshell_platform::home_dir()
        .unwrap_or_default()
        .join(".ssh");
    (1..100)
        .map(|n| {
            if n == 1 {
                dir.join(base)
            } else {
                dir.join(format!("{base}_{n}"))
            }
        })
        .find(|p| !p.exists() && !Path::new(&format!("{}.pub", p.display())).exists())
        .unwrap_or_else(|| dir.join(base))
}

#[cfg(test)]
mod tests {
    use super::*;
    use feroshell_fido::soft::{Config, SoftKey};

    #[test]
    fn files_are_written_once_and_private() {
        let d = std::env::temp_dir().join(format!("feroshell-newkey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let soft = SoftKey::new(Config::default());
        let mut dev = feroshell_fido::Device::open(soft.transport(), "soft".into()).unwrap();
        let key = feroshell_fido::ssh::enroll(
            &mut dev,
            &Enrollment::new(KeyType::EcdsaP256),
            &feroshell_fido::NoPrompts,
        )
        .unwrap();
        let path = d.join("sub").join("id_ecdsa_sk");
        write_files(&key, &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let back = fero_core::ssh::decode_private_key(&Zeroizing::new(text), None).unwrap();
        assert_eq!(back.public_key(), key.public_key());
        let public = std::fs::read_to_string(d.join("sub").join("id_ecdsa_sk.pub")).unwrap();
        assert!(
            public.starts_with("sk-ecdsa-sha2-nistp256@openssh.com "),
            "{public}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Never over an existing file.
        assert!(write_files(&key, &path).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
