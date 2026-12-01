// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Key files without a security key: Tools › "New key file…" makes an
//! Ed25519 key as `ssh-keygen -t ed25519` does, and Session › "Copy public
//! key to server…" adds a `.pub` to the server's `authorized_keys`, as
//! `ssh-copy-id` does, over the tab's own connection.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use eframe::egui::{self, RichText};
use zeroize::Zeroizing;

use crate::copy_id::Outcome as CopyOutcome;
use crate::session::ExecOpener;

/// What a dialog wants from the app this frame.
pub enum Outcome {
    Open,
    Close,
}

fn warn(ui: &egui::Ui) -> egui::Color32 {
    crate::ui_colours::on(ui, crate::dialogs::WARN)
}

/// Shorter than this a passphrase is refused.
const MIN_PASSPHRASE: usize = 8;

/// Tools › New key file.
pub struct NewKeyFile {
    path: String,
    comment: String,
    passphrase: Zeroizing<String>,
    repeat: Zeroizing<String>,
    focus: bool,
    done: Option<Result<String, String>>,
    /// The key made, once made.
    made: Option<PathBuf>,
}

impl NewKeyFile {
    /// Proposes `~/.ssh/id_ed25519`, or the next free name.
    #[must_use]
    pub fn new() -> Self {
        Self {
            path: crate::newkey::free_path_named("id_ed25519")
                .display()
                .to_string(),
            comment: crate::newkey::default_comment(),
            passphrase: Zeroizing::new(String::new()),
            repeat: Zeroizing::new(String::new()),
            focus: false,
            done: None,
            made: None,
        }
    }

    /// The `.pub` of the key made in this dialog.
    #[must_use]
    pub fn made(&self) -> Option<PathBuf> {
        self.made.as_deref().map(pub_path)
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("new-key-file")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("New key file");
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
        if close || modal.should_close() {
            Outcome::Close
        } else {
            Outcome::Open
        }
    }

    fn form(&mut self, ui: &mut egui::Ui) -> bool {
        ui.label(
            "Makes an Ed25519 SSH key, as ssh-keygen -t ed25519 does: the private key in the \
             file, the public key in the .pub beside it.",
        );
        ui.add_space(6.0);
        ui.label("File");
        ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(f32::INFINITY));
        ui.label("Comment");
        ui.add(egui::TextEdit::singleline(&mut self.comment).desired_width(f32::INFINITY));
        ui.label("Passphrase (empty: none)");
        crate::dialogs::secret_field(ui, &mut self.passphrase, &mut self.focus);
        ui.label("Passphrase again");
        let mut no_focus = true; // only the first field takes the focus
        let r = crate::dialogs::secret_field(ui, &mut self.repeat, &mut no_focus);
        let path = feroshell_platform::expand_home(self.path.trim());
        let problem = form_problem(&self.path, &path, &self.passphrase, &self.repeat);
        if let Some(p) = &problem {
            ui.colored_label(warn(ui), p);
        } else if self.passphrase.is_empty() {
            ui.weak("Without a passphrase anyone who gets the file can log in with it.");
        }
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        let mut close = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(problem.is_none(), egui::Button::new("Make the key"))
                .clicked()
                || (enter && problem.is_none())
            {
                let made = make(&path, &self.comment, &self.passphrase);
                if made.is_ok() {
                    self.made = Some(path.clone());
                }
                self.done = Some(made);
                self.passphrase = Zeroizing::new(String::new());
                self.repeat = Zeroizing::new(String::new());
            }
            close = ui.button("Cancel").clicked();
        });
        close
    }
}

impl Default for NewKeyFile {
    fn default() -> Self {
        Self::new()
    }
}

/// Why the key cannot be made as filled in.
fn form_problem(typed: &str, path: &Path, pass: &str, repeat: &str) -> Option<String> {
    if typed.trim().is_empty() {
        Some("Name the file.".into())
    } else if path.exists() {
        Some(format!(
            "{} is there already; choose another name.",
            path.display()
        ))
    } else if pub_path(path).exists() {
        Some(format!("{} is there already.", pub_path(path).display()))
    } else if pass != repeat {
        Some("The passphrases differ.".into())
    } else if !pass.is_empty() && pass.chars().count() < MIN_PASSPHRASE {
        Some(format!(
            "Use at least {MIN_PASSPHRASE} characters, or none."
        ))
    } else {
        None
    }
}

fn pub_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.pub", path.display()))
}

/// Make the key and write both files (neither replaces one); the text to
/// show.
fn make(path: &Path, comment: &str, passphrase: &str) -> Result<String, String> {
    let key = crate::keygen::ed25519(comment.trim(), passphrase)
        .map_err(|e| format!("No key was made: {e}"))?;
    write(path, &key).map_err(|e| format!("The key was not saved: {e}"))?;
    Ok(format!(
        "Made {}{}.\n\nChoose it as the key file in a connection, and put {} on the servers \
         (Session › Copy public key to server).",
        path.display(),
        if passphrase.is_empty() {
            ""
        } else {
            ", with a passphrase"
        },
        pub_path(path).display(),
    ))
}

fn write(path: &Path, key: &crate::keygen::KeyPair) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = crate::logging::create_new(path)?;
    f.write_all(key.private.as_bytes())?;
    f.sync_all()?;
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(pub_path(path))
        .and_then(|mut p| p.write_all(format!("{}\n", key.public.trim_end()).as_bytes()));
    if written.is_err() {
        // Not half a key.
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Session › Copy public key to server.
pub struct CopyKey {
    /// Where the tab is connected, for the dialog's text.
    target: String,
    exec: ExecOpener,
    runtime: tokio::runtime::Handle,
    path: String,
    running: Option<mpsc::Receiver<CopyOutcome>>,
    done: Option<Result<String, String>>,
}

impl CopyKey {
    /// For the tab connected to `target`, proposing `recent` (the key made
    /// last) or else the first `.pub` in `~/.ssh` of the usual names.
    #[must_use]
    pub fn new(
        target: String,
        exec: ExecOpener,
        runtime: tokio::runtime::Handle,
        recent: Option<PathBuf>,
    ) -> Self {
        let dir = feroshell_platform::home_dir()
            .unwrap_or_default()
            .join(".ssh");
        let found = [
            "id_ed25519.pub",
            "id_ed25519_sk.pub",
            "id_ecdsa.pub",
            "id_ecdsa_sk.pub",
            "id_rsa.pub",
        ]
        .iter()
        .map(|n| dir.join(n))
        .find(|p| p.is_file())
        .map(|p| p.display().to_string())
        .unwrap_or_default();
        // The key just made comes first.
        let path = recent
            .filter(|p| p.is_file())
            .map_or(found, |p| p.display().to_string());
        Self {
            target,
            exec,
            runtime,
            path,
            running: None,
            done: None,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        if let Some(rx) = &self.running
            && let Ok(o) = rx.try_recv()
        {
            self.running = None;
            self.done = Some(match o {
                CopyOutcome::Added => Ok(format!(
                    "Added to ~/.ssh/authorized_keys on {}.",
                    self.target
                )),
                CopyOutcome::Present => Ok(format!(
                    "{} has this key already; nothing changed.",
                    self.target
                )),
                CopyOutcome::Failed(e) => Err(format!("Not copied: {e}.")),
            });
        }
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("copy-public-key")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("Copy public key to server");
            if self.running.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Adding the key on {}…", self.target));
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
                None => close = self.form(ui, ctx),
            }
        });
        // Closing while it runs leaves it to finish on its own.
        if close || modal.should_close() {
            Outcome::Close
        } else {
            Outcome::Open
        }
    }

    fn form(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) -> bool {
        ui.label(format!(
            "Adds a public key to ~/.ssh/authorized_keys on {}, as ssh-copy-id does, so it \
             can log in with the key. A key that is there already is not added twice; \
             nothing else in the file changes.",
            self.target
        ));
        ui.add_space(6.0);
        ui.label("Public key file (.pub)");
        ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(f32::INFINITY));
        let line = read_public(&self.path);
        match &line {
            Ok(l) => {
                ui.label(RichText::new(shorten(l)).monospace().weak());
            }
            Err(e) => {
                ui.colored_label(warn(ui), e);
            }
        }
        ui.add_space(8.0);
        let mut close = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(line.is_ok(), egui::Button::new("Copy"))
                .clicked()
                && let Ok(l) = &line
            {
                let (tx, rx) = mpsc::channel();
                let (exec, l, ctx) = (self.exec.clone(), l.clone(), ctx.clone());
                self.runtime.spawn(async move {
                    let _ = tx.send(crate::copy_id::copy(&exec, &l).await);
                    ctx.request_repaint();
                });
                self.running = Some(rx);
            }
            close = ui.button("Cancel").clicked();
        });
        close
    }
}

/// The public key line in the file at `typed`: never a private key.
fn read_public(typed: &str) -> Result<String, String> {
    if typed.trim().is_empty() {
        return Err("Name the .pub file.".into());
    }
    let path = feroshell_platform::expand_home(typed.trim());
    let meta = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > 64 * 1024 {
        return Err("That is too big for a public key.".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    crate::keygen::public_line(&text)
        .map_err(|_| "This is not a public key (the .pub file beside a key).".to_owned())
}

/// The type, the start and end of the key, and the comment.
fn shorten(line: &str) -> String {
    let mut f = line.split_whitespace();
    let (t, k) = (f.next().unwrap_or_default(), f.next().unwrap_or_default());
    let rest: Vec<&str> = f.collect();
    let k = if k.chars().count() > 24 {
        let c: Vec<char> = k.chars().collect();
        format!(
            "{}…{}",
            c[..12].iter().collect::<String>(),
            c[c.len() - 12..].iter().collect::<String>()
        )
    } else {
        k.to_owned()
    };
    format!("{t} {k} {}", rest.join(" ")).trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(test: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("feroshell-keyfile-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn writes_both_files_and_never_replaces() {
        let d = dir("write");
        let path = d.join("id_ed25519");
        let text = make(&path, "me@here", "").unwrap();
        assert!(text.contains("Made"));
        let public = std::fs::read_to_string(pub_path(&path)).unwrap();
        assert!(public.starts_with("ssh-ed25519 ") && public.trim_end().ends_with("me@here"));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("OPENSSH PRIVATE KEY")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        let before = std::fs::read(&path).unwrap();
        assert!(make(&path, "", "").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_taken_pub_name_leaves_no_private_file() {
        let d = dir("pub");
        let path = d.join("k");
        std::fs::write(pub_path(&path), "mine\n").unwrap();
        assert!(make(&path, "", "").is_err());
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(pub_path(&path)).unwrap(), "mine\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn form_checks() {
        let d = dir("form");
        let p = d.join("k");
        assert!(form_problem("", &p, "", "").is_some());
        assert!(form_problem("k", &p, "", "").is_none());
        assert!(
            form_problem("k", &p, "longenough", "longenougH")
                .unwrap()
                .contains("differ")
        );
        assert!(
            form_problem("k", &p, "short", "short")
                .unwrap()
                .contains("at least")
        );
        assert!(form_problem("k", &p, "longenough", "longenough").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn reads_only_public_keys() {
        let d = dir("read");
        let key = crate::keygen::ed25519("c", "").unwrap();
        std::fs::write(d.join("k.pub"), &key.public).unwrap();
        std::fs::write(d.join("k"), key.private.as_bytes()).unwrap();
        assert!(read_public(d.join("k.pub").to_str().unwrap()).is_ok());
        assert!(read_public(d.join("k").to_str().unwrap()).is_err());
        assert!(read_public("").is_err());
        let s = shorten(&read_public(d.join("k.pub").to_str().unwrap()).unwrap());
        assert!(
            s.starts_with("ssh-ed25519 ") && s.contains('…') && s.ends_with(" c"),
            "{s}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
