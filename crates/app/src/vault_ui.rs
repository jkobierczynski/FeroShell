// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The master password screens: the lock screen at start and the
//! Settings › Master password… dialog that sets, changes or removes it.

use std::sync::{Arc, mpsc};

use eframe::egui;
use feroshell_platform::Paths;
use zeroize::Zeroizing;

use crate::vault::{MIN_LEN, Persist, UnlockError};

fn warn(ui: &egui::Ui) -> egui::Color32 {
    ui.visuals().warn_fg_color
}

/// A slow job (key derivation) on its own thread.
struct Job<T>(mpsc::Receiver<T>);

impl<T: Send + 'static> Job<T> {
    fn start(ctx: &egui::Context, f: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
        Job(rx)
    }

    /// The result once there, `Err` if the thread died.
    fn poll(&self, ctx: &egui::Context) -> Option<Result<T, ()>> {
        match self.0.try_recv() {
            Ok(r) => Some(Ok(r)),
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
                None
            }
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(())),
        }
    }
}

/// What a new master password lacks, if anything.
#[must_use]
pub fn new_password_problem(password: &str, repeat: &str) -> Option<String> {
    if password.chars().count() < MIN_LEN {
        Some(format!(
            "The master password needs at least {MIN_LEN} characters."
        ))
    } else if password != repeat {
        Some("The two passwords differ.".into())
    } else {
        None
    }
}

/// The screen shown instead of FeroShell until the vault is opened.
pub struct LockScreen {
    paths: Paths,
    password: Zeroizing<String>,
    focused: bool,
    problem: Option<String>,
    job: Option<Job<Result<Arc<Persist>, UnlockError>>>,
}

impl LockScreen {
    #[must_use]
    pub fn new(paths: Paths) -> Self {
        LockScreen {
            paths,
            password: Zeroizing::new(String::new()),
            focused: false,
            problem: None,
            job: None,
        }
    }

    /// Draws the screen; gives the opened vault once the password was
    /// right.
    pub fn show(&mut self, ui: &mut egui::Ui) -> Option<Arc<Persist>> {
        let ctx = ui.ctx().clone();
        if let Some(job) = &self.job
            && let Some(r) = job.poll(&ctx)
        {
            self.job = None;
            match r {
                Ok(Ok(p)) => return Some(p),
                Ok(Err(e)) => {
                    self.problem = Some(e.to_string());
                    self.focused = false;
                }
                Err(()) => self.problem = Some("Opening the vault stopped unexpectedly.".into()),
            }
        }
        egui::CentralPanel::default().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() / 2.0 - 110.0).max(20.0));
                ui.set_max_width(crate::dialogs::DIALOG_WIDTH);
                ui.heading("FeroShell is locked");
                ui.add_space(6.0);
                ui.label(
                    "The saved sessions, settings and connection log are encrypted with a \
                     master password.",
                );
                ui.add_space(10.0);
                if self.job.is_some() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Opening…");
                    });
                    return;
                }
                ui.label("Master password");
                let r = crate::dialogs::secret_field(ui, &mut self.password, &mut self.focused);
                if let Some(p) = &self.problem {
                    ui.colored_label(warn(ui), p);
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok = !self.password.is_empty();
                    if ui.add_enabled(ok, egui::Button::new("Unlock")).clicked() || (enter && ok) {
                        let password = std::mem::take(&mut self.password);
                        let paths = self.paths.clone();
                        self.problem = None;
                        self.job =
                            Some(Job::start(&ctx, move || Persist::unlock(paths, &password)));
                    }
                    if ui.button("Quit").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.add_space(8.0);
                ui.weak(format!(
                    "Forgot it? Without the master password the vault cannot be opened. To \
                     start over, move {} away.",
                    crate::vault::vault_path(&self.paths).display()
                ));
            });
        });
        None
    }
}

/// What the dialog does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Set,
    Change,
    Remove,
}

/// What a finished dialog job did.
pub enum Done {
    /// The vault was made; the remembered passphrases it took (to forget
    /// from the keychain) and what was left behind.
    Set {
        taken: Vec<fero_core::traits::SecretId>,
        left: Vec<String>,
    },
    /// The master password was changed.
    Changed,
    /// The vault was removed; its passphrases go back to the keychain.
    Removed(Vec<(String, Zeroizing<String>)>),
}

/// What the app should do after a frame of the dialog.
pub enum Outcome {
    Open,
    Close,
    /// A job finished: act on it (the dialog stays open to say so).
    Finished(Done),
}

/// Settings › Master password…
pub struct VaultDialog {
    persist: Arc<Persist>,
    mode: Mode,
    current: Zeroizing<String>,
    password: Zeroizing<String>,
    repeat: Zeroizing<String>,
    focused: bool,
    /// Passphrases to take into the vault, gathered when the dialog opened.
    passphrases: Option<Vec<(fero_core::traits::SecretId, Zeroizing<String>)>>,
    job: Option<Job<Result<Done, UnlockError>>>,
    done: Option<Result<String, String>>,
}

impl VaultDialog {
    /// The dialog; `passphrases` are the remembered key passphrases the
    /// vault would take in (only used when setting one).
    #[must_use]
    pub fn new(
        persist: Arc<Persist>,
        passphrases: Vec<(fero_core::traits::SecretId, Zeroizing<String>)>,
    ) -> Self {
        let mode = if persist.is_vault() {
            Mode::Change
        } else {
            Mode::Set
        };
        VaultDialog {
            persist,
            mode,
            current: Zeroizing::new(String::new()),
            password: Zeroizing::new(String::new()),
            repeat: Zeroizing::new(String::new()),
            focused: false,
            passphrases: Some(passphrases),
            job: None,
            done: None,
        }
    }

    /// Says how a finished job went (after the app acted on it).
    pub fn report(&mut self, r: Result<String, String>) {
        self.done = Some(r);
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        let mut out = Outcome::Open;
        if let Some(job) = &self.job
            && let Some(r) = job.poll(ctx)
        {
            self.job = None;
            match r {
                Ok(Ok(done)) => out = Outcome::Finished(done),
                Ok(Err(e)) => {
                    self.done = Some(Err(e.to_string()));
                }
                Err(()) => self.done = Some(Err("The job stopped unexpectedly.".into())),
            }
        }
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("master-password")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("Master password");
            if self.job.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Working…");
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
                            self.focused = false;
                        }
                        close = ui.button("Close").clicked();
                    });
                }
                None => close = self.form(ui),
            }
        });
        if close || (self.job.is_none() && modal.should_close()) {
            return Outcome::Close;
        }
        out
    }

    fn form(&mut self, ui: &mut egui::Ui) -> bool {
        let is_vault = self.persist.is_vault();
        if is_vault {
            ui.label(format!(
                "A master password is set: the saved sessions, settings, remembered key \
                 passphrases and connection log are kept encrypted in {}.",
                self.persist.vault_path().display()
            ));
            ui.horizontal(|ui| {
                let before = self.mode;
                ui.selectable_value(&mut self.mode, Mode::Change, "Change it");
                ui.selectable_value(&mut self.mode, Mode::Remove, "Remove it");
                if before != self.mode {
                    self.focused = false;
                }
            });
        } else {
            let n = self.passphrases.as_ref().map_or(0, Vec::len);
            ui.label(
                "With a master password, the saved sessions, settings and connection log are \
                 kept encrypted, and FeroShell asks for it each time it starts.",
            );
            if n > 0 {
                ui.label(format!(
                    "{} remembered in the keychain move into it too.",
                    crate::portable::count(n, "key passphrase", "key passphrases")
                ));
            }
            ui.weak(
                "Workspaces, themes, session logs and recordings stay as they are. \
                 Without the master password nothing in the vault can be recovered.",
            );
        }
        ui.add_space(6.0);
        // The first field shown takes the focus once.
        let mut first = std::mem::replace(&mut self.focused, true);
        let mut last = None;
        if is_vault {
            ui.label("Current master password");
            last = Some(crate::dialogs::secret_field(
                ui,
                &mut self.current,
                &mut first,
            ));
        }
        let new = self.mode != Mode::Remove;
        if new {
            ui.label(if is_vault {
                "New master password"
            } else {
                "Master password"
            });
            crate::dialogs::secret_field(ui, &mut self.password, &mut first);
            ui.label("Again");
            last = Some(crate::dialogs::secret_field(
                ui,
                &mut self.repeat,
                &mut true,
            ));
        }
        let problem = if is_vault && self.current.is_empty() {
            Some("Type the current master password.".to_owned())
        } else if new {
            new_password_problem(&self.password, &self.repeat)
        } else {
            None
        };
        if let Some(p) = &problem {
            if self.password.is_empty() && self.repeat.is_empty() && self.current.is_empty() {
                ui.weak(p);
            } else {
                ui.colored_label(warn(ui), p);
            }
        }
        let enter =
            last.is_some_and(|r| r.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let label = match (is_vault, self.mode) {
            (false, _) => "Set master password",
            (true, Mode::Remove) => "Remove master password",
            (true, _) => "Change master password",
        };
        ui.add_space(8.0);
        let mut close = false;
        ui.horizontal(|ui| {
            let ok = problem.is_none();
            if ui.add_enabled(ok, egui::Button::new(label)).clicked() || (enter && ok) {
                self.start(ui.ctx());
            }
            close = ui.button("Cancel").clicked();
        });
        close
    }

    fn start(&mut self, ctx: &egui::Context) {
        let persist = self.persist.clone();
        let current = std::mem::take(&mut self.current);
        let password = std::mem::take(&mut self.password);
        self.repeat = Zeroizing::new(String::new());
        self.focused = false;
        self.job = Some(match (persist.is_vault(), self.mode) {
            (false, _) => {
                let passphrases = self.passphrases.take().unwrap_or_default();
                Job::start(ctx, move || {
                    let taken = passphrases.iter().map(|(id, _)| id.clone()).collect();
                    let moved = passphrases
                        .into_iter()
                        .map(|(id, p)| (id.account(), p))
                        .collect();
                    persist
                        .set(&password, moved)
                        .map(|left| Done::Set { taken, left })
                        .map_err(UnlockError::Other)
                })
            }
            (true, Mode::Remove) => Job::start(ctx, move || {
                persist.remove_vault(&current).map(Done::Removed)
            }),
            (true, _) => Job::start(ctx, move || {
                persist.change(&current, &password).map(|()| Done::Changed)
            }),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_password_rules() {
        assert!(new_password_problem("short", "short").is_some());
        assert!(new_password_problem("not-the-password-x", "not-the-password-y").is_some());
        assert!(new_password_problem("not-the-password-x", "not-the-password-x").is_none());
        // Characters, not bytes.
        assert!(new_password_problem("ééééé", "ééééé").is_some());
    }
}
