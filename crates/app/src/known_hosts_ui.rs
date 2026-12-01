// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tools › Known hosts, as in FeroSSH: every line of the known_hosts file
//! FeroShell checks host keys against (shared with OpenSSH), with its kind
//! (host key, `@cert-authority`, `@revoked`, unreadable), key type and
//! SHA-256 fingerprint; searched by words or by a host name; and the lines
//! picked removed, after a confirmation (two for a `@revoked` line, since
//! removing it trusts a key again).
//!
//! A hashed name (`|1|salt|hash`, what `HashKnownHosts yes` and FeroShell
//! itself write) cannot be shown: a search for a host (`host`,
//! `host:port` or `[host]:port`) finds the hashed lines a connection to it
//! would use, and names them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText};
use fero_core::hostkeys::{self, KnownHostsStore, LineKind, Listing};
use fero_core::ssh::PublicKey;

/// One entry, as the list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// 1-based line in the file.
    pub line: usize,
    /// The host patterns; "(hashed)", or the host searched for when the
    /// hashed line is for it.
    pub hosts: String,
    pub kind: &'static str,
    /// `ED25519`, `RSA 3072`, …, else the type the line names.
    pub key: String,
    /// `SHA256:…`; empty for a key that does not decode.
    pub fingerprint: String,
    pub comment: String,
    /// The line as it is in the file.
    pub text: String,
}

fn kind_label(kind: LineKind) -> &'static str {
    match kind {
        LineKind::HostKey => "Host key",
        LineKind::CertAuthority => "CA",
        LineKind::Revoked => "Revoked",
        LineKind::Unreadable => "Unreadable",
    }
}

/// A key's type as FeroSSH's list shows it, with the size of an RSA key.
fn key_label(key: &PublicKey) -> String {
    use russh::keys::ssh_key::public::KeyData;
    match key.key_data() {
        KeyData::Ed25519(_) => "ED25519".into(),
        KeyData::SkEd25519(_) => "ED25519-SK".into(),
        KeyData::Ecdsa(e) => format!("ECDSA {}", e.curve().as_str().trim_start_matches("nistp")),
        KeyData::SkEcdsaSha2NistP256(_) => "ECDSA-SK".into(),
        KeyData::Rsa(r) => r
            .n()
            .as_positive_bytes()
            .map_or_else(|| "RSA".into(), |n| format!("RSA {}", n.len() * 8)),
        other => other.algorithm().as_str().to_owned(),
    }
}

/// The host a search names, as known_hosts stores it: `host`,
/// `host:port` or `[host]:port`. `None` when the text cannot be a host
/// name (spaces, empty), so a search for a key type or fingerprint does
/// not hash every line for nothing.
#[must_use]
pub fn search_host(query: &str) -> Option<(String, u16)> {
    let q = query.trim();
    if q.is_empty() || q.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = q.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok().filter(|&p| p != 0)?,
            None if tail.is_empty() => 22,
            None => return None,
        };
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    // One colon: a port. More: an IPv6 address without one.
    match q.split_once(':') {
        Some((host, port)) if !port.contains(':') => {
            Some((host.to_owned(), port.parse().ok().filter(|&p| p != 0)?))
        }
        _ => Some((q.to_owned(), 22)),
    }
}

/// A search that names a host rather than a word: a dot, a colon or a
/// bracket (`web.example`, `10.0.0.1`, `web:2222`, `[::1]`).
fn looks_like_host(query: &str) -> bool {
    query.contains(['.', ':', '['])
}

/// The file's lines and the search.
#[derive(Debug, Default)]
pub struct View {
    path: PathBuf,
    entries: Vec<Listing>,
    /// Why the file could not be read.
    error: Option<String>,
    query: String,
}

impl View {
    /// Reads the file at `path` again; one that does not exist lists
    /// nothing.
    pub fn reload(&mut self, path: &Path) {
        self.path = path.to_owned();
        self.error = None;
        self.entries = match std::fs::read(path) {
            Ok(data) => hostkeys::list(&data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                self.error = Some(format!("{}: {e}", path.display()));
                Vec::new()
            }
        };
    }

    #[must_use]
    pub fn total(&self) -> usize {
        self.entries.len()
    }

    /// The entries the search shows: every word of it found in the hosts,
    /// kind, key, fingerprint or comment, or the whole search a host the
    /// line is for (which is how hashed names are found).
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        let host = search_host(&self.query);
        let words: Vec<String> = self
            .query
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        self.entries
            .iter()
            .filter_map(|e| {
                // Hashed lines can only be found this way; pattern lines
                // also by their text, so a word that merely could be a
                // host name ("ed25519") does not list every `*` line.
                let try_host = e.hosts.is_none() || looks_like_host(&self.query);
                let for_host =
                    try_host && host.as_ref().is_some_and(|(h, p)| e.matches_host(h, *p));
                let shown = row(e, if for_host { host.as_ref() } else { None });
                let hay = format!(
                    "{} {} {} {} {} {}",
                    shown.hosts,
                    shown.kind,
                    shown.key,
                    e.key_type,
                    shown.fingerprint,
                    shown.comment
                )
                .to_lowercase();
                (for_host || words.iter().all(|w| hay.contains(w.as_str()))).then_some(shown)
            })
            .collect()
    }

    fn entry(&self, line: usize) -> Option<&Listing> {
        self.entries.iter().find(|e| e.line == line)
    }

    /// What removing these lines asks the user to confirm.
    #[must_use]
    pub fn confirm_text(&self, lines: &[usize]) -> Option<String> {
        let picked: Vec<&Listing> = lines.iter().filter_map(|&l| self.entry(l)).collect();
        let first = picked.first()?;
        // As the list shows it: a hashed line named by the host searched.
        let r = self
            .rows()
            .into_iter()
            .find(|r| r.line == first.line)
            .unwrap_or_else(|| row(first, None));
        Some(match (picked.len(), first.kind) {
            (1, LineKind::HostKey) => format!(
                "Remove the {} host key of {}?\n\n{}\n{}, line {}\n\nOnly this line goes. If no \
                 other line holds a key for {}, the next connection asks about its key again, \
                 as for a host never seen before.",
                r.key,
                r.hosts,
                r.fingerprint,
                self.path.display(),
                r.line,
                if first.hosts.is_some() {
                    "these hosts"
                } else {
                    "this host"
                },
            ),
            (1, LineKind::CertAuthority) => format!(
                "Remove the certificate authority for {}?\n\n{} {}\n\nHost certificates it \
                 signed are no longer accepted for these hosts, unless another \
                 @cert-authority line still trusts it.",
                r.hosts, r.key, r.fingerprint
            ),
            (1, LineKind::Revoked) => format!(
                "Remove the @revoked line for {}?\n\n{} {}\n\nUnless another @revoked line \
                 lists it too, this key will no longer be refused: a host offering it is \
                 checked like any other key again.",
                r.hosts, r.key, r.fingerprint
            ),
            (1, LineKind::Unreadable) => format!(
                "Remove line {} of {}?\n\nFeroShell and OpenSSH skip this line, as they \
                 cannot read it.",
                first.line,
                self.path.display()
            ),
            (n, _) => format!(
                "Remove these {n} known_hosts entries?\n\nFrom: {}\n\nOnly these lines go; \
                 other lines for the same hosts stay.",
                self.path.display()
            ),
        })
    }

    /// Whether the lines hold a `@revoked` one, which takes a second
    /// confirmation: removing it trusts a key again.
    #[must_use]
    pub fn removes_revoked(&self, lines: &[usize]) -> bool {
        lines
            .iter()
            .filter_map(|&l| self.entry(l))
            .any(|e| e.kind == LineKind::Revoked)
    }

    /// Removes the lines from the file and reads it again. Lines that
    /// changed since they were listed are never removed.
    pub fn remove(&mut self, lines: &[usize]) -> Result<usize, String> {
        let picked: Vec<(usize, String)> = lines
            .iter()
            .filter_map(|&l| self.entry(l))
            .map(|e| (e.line, e.text.clone()))
            .collect();
        let store = KnownHostsStore::new(Arc::new(feroshell_platform::FileStorage::new(
            self.path.clone(),
        )));
        let result = store.remove_lines(&picked).map_err(|e| e.to_string());
        let path = self.path.clone();
        self.reload(&path);
        result
    }

    /// The whole line, for Copy line.
    #[must_use]
    pub fn line_text(&self, line: usize) -> Option<String> {
        self.entry(line).map(|e| e.text.clone())
    }
}

fn row(e: &Listing, typed: Option<&(String, u16)>) -> Row {
    let hosts = match (&e.hosts, typed) {
        (Some(h), _) => h.clone(),
        (None, Some((h, p))) => format!("{} (hashed)", hostkeys::host_name(h, *p)),
        (None, None) => "(hashed)".to_owned(),
    };
    Row {
        line: e.line,
        hosts,
        kind: kind_label(e.kind),
        key: e.key.as_ref().map_or_else(|| e.key_type.clone(), key_label),
        fingerprint: e
            .key
            .as_ref()
            .map(hostkeys::fingerprint)
            .unwrap_or_default(),
        comment: e.comment.clone(),
        text: e.text.clone(),
    }
}

/// What the page asked the app for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// Put this text on the clipboard.
    Copy(String),
}

/// A removal waiting for its confirmation(s).
#[derive(Debug)]
struct Confirm {
    lines: Vec<usize>,
    text: String,
    /// The `@revoked` line's second question is next.
    again: bool,
}

/// The page's state.
#[derive(Debug, Default)]
pub struct Page {
    pub view: View,
    /// Whether the file was read since the page was opened.
    loaded: bool,
    selected: BTreeSet<usize>,
    /// The last row clicked, for Shift+click.
    anchor: Option<usize>,
    confirm: Option<Confirm>,
    /// What Remove did, until the next action.
    pub status: Option<String>,
    focus_search: bool,
    /// The frame the page was last drawn in: a gap means it was hidden
    /// and is shown again, so the file is read afresh.
    last_frame: Option<u64>,
}

const COLUMNS: [(&str, f32); 6] = [
    ("Host", 170.0),
    ("Kind", 70.0),
    ("Key", 90.0),
    ("Fingerprint", 390.0),
    ("Comment", 120.0),
    ("Line", 44.0),
];

/// The width the list wants.
#[must_use]
pub fn width() -> f32 {
    COLUMNS.iter().map(|c| c.1).sum::<f32>() + 30.0
}

impl Page {
    pub fn show(&mut self, ui: &mut egui::Ui, path: &Path) -> Option<Pick> {
        let frame = ui.ctx().cumulative_frame_nr();
        if self.last_frame.is_none_or(|f| f + 1 < frame) || self.view.path != path {
            self.loaded = false;
            self.focus_search = true;
        }
        self.last_frame = Some(frame);
        if !self.loaded {
            self.reload(path);
        }
        let mut pick = None;
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.view.query)
                    .hint_text("Search: words, or a host (host:port finds hashed lines)")
                    .desired_width((ui.available_width() - 190.0).max(120.0)),
            );
            if std::mem::take(&mut self.focus_search) {
                r.request_focus();
            }
            if ui.button("Reload").clicked() {
                self.reload(path);
            }
            let any = !self.selected.is_empty();
            if ui.add_enabled(any, egui::Button::new("Remove…")).clicked() {
                self.ask_remove();
            }
        });
        let rows = self.view.rows();
        // Rows the search hides are not removed.
        let shown: BTreeSet<usize> = rows.iter().map(|r| r.line).collect();
        self.selected.retain(|l| shown.contains(l));
        ui.horizontal(|ui| {
            ui.weak(path.display().to_string());
            if rows.len() != self.view.total() {
                ui.weak(format!("· {} of {} shown", rows.len(), self.view.total()));
            }
        });
        if let Some(e) = &self.view.error {
            ui.colored_label(warn(ui), e);
        }
        if let Some(s) = &self.status {
            ui.label(s);
        }
        ui.separator();
        self.table(ui, &rows, &mut pick);
        if rows.is_empty() {
            ui.weak(if self.view.total() == 0 {
                "No known hosts yet: a host's key is added when you accept it."
            } else {
                "Nothing matches the search."
            });
        }
        let del = ui.input(|i| i.key_pressed(egui::Key::Delete))
            && ui.ctx().memory(|m| m.focused().is_none())
            && self.confirm.is_none();
        if del && !self.selected.is_empty() {
            self.ask_remove();
        }
        self.confirm_dialog(ui.ctx());
        pick
    }

    fn reload(&mut self, path: &Path) {
        self.view.reload(path);
        self.loaded = true;
        self.selected.clear();
        self.anchor = None;
    }

    fn ask_remove(&mut self) {
        let lines: Vec<usize> = self.selected.iter().copied().collect();
        if let Some(text) = self.view.confirm_text(&lines) {
            self.status = None;
            self.confirm = Some(Confirm {
                lines,
                text,
                again: false,
            });
        }
    }

    fn table(&mut self, ui: &mut egui::Ui, rows: &[Row], pick: &mut Option<Pick>) {
        egui::ScrollArea::horizontal().show(ui, |ui| {
            ui.horizontal(|ui| {
                for (name, w) in COLUMNS {
                    cell(
                        ui,
                        w,
                        egui::Label::new(RichText::new(name).strong()).truncate(),
                    );
                }
            });
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show_rows(ui, 20.0, rows.len(), |ui, range| {
                    for r in &rows[range] {
                        self.row_ui(ui, r, rows, pick);
                    }
                });
        });
    }

    fn row_ui(&mut self, ui: &mut egui::Ui, r: &Row, rows: &[Row], pick: &mut Option<Pick>) {
        let selected = self.selected.contains(&r.line);
        let colour = match r.kind {
            "Revoked" | "Unreadable" => Some(warn(ui)),
            _ => None,
        };
        let cells = [
            r.hosts.as_str(),
            r.kind,
            r.key.as_str(),
            r.fingerprint.as_str(),
            r.comment.as_str(),
            &r.line.to_string(),
        ];
        let resp = ui
            .horizontal(|ui| {
                for ((_, w), text) in COLUMNS.iter().zip(cells) {
                    let mut t = RichText::new(text);
                    if let Some(c) = colour {
                        t = t.color(c);
                    }
                    cell(ui, *w, egui::Label::new(t).truncate().selectable(false));
                }
            })
            .response;
        let resp = ui.interact(
            resp.rect,
            ui.scope_id().with(("kh-row", r.line)),
            egui::Sense::click(),
        );
        if selected {
            ui.painter().rect_filled(
                resp.rect,
                2.0,
                ui.visuals().selection.bg_fill.gamma_multiply(0.45),
            );
        } else if resp.hovered() {
            ui.painter().rect_filled(
                resp.rect,
                2.0,
                ui.visuals()
                    .widgets
                    .hovered
                    .weak_bg_fill
                    .gamma_multiply(0.5),
            );
        }
        if resp.clicked() || (resp.secondary_clicked() && !selected) {
            let m = ui.input(|i| i.modifiers);
            if m.shift && resp.clicked() {
                if let Some(a) = self.anchor {
                    let (i, j) = (
                        rows.iter().position(|x| x.line == a),
                        rows.iter().position(|x| x.line == r.line),
                    );
                    if let (Some(i), Some(j)) = (i, j) {
                        let (i, j) = (i.min(j), i.max(j));
                        self.selected.extend(rows[i..=j].iter().map(|x| x.line));
                    }
                }
            } else if m.command && resp.clicked() {
                if !self.selected.remove(&r.line) {
                    self.selected.insert(r.line);
                }
                self.anchor = Some(r.line);
            } else {
                self.selected.clear();
                self.selected.insert(r.line);
                self.anchor = Some(r.line);
            }
        }
        resp.context_menu(|ui| {
            if ui
                .add_enabled(
                    !r.fingerprint.is_empty(),
                    egui::Button::new("Copy fingerprint"),
                )
                .clicked()
            {
                *pick = Some(Pick::Copy(r.fingerprint.clone()));
                ui.close();
            }
            if ui.button("Copy line").clicked() {
                *pick = self.view.line_text(r.line).map(Pick::Copy);
                ui.close();
            }
            ui.separator();
            if ui.button("Remove…").clicked() {
                self.ask_remove();
                ui.close();
            }
        });
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &mut self.confirm else {
            return;
        };
        let mut answer = None;
        let modal = egui::Modal::new(egui::Id::unique("known-hosts-remove")).show(ctx, |ui| {
            ui.set_width(crate::dialogs::DIALOG_WIDTH);
            ui.heading("Remove from known hosts");
            if c.again {
                ui.colored_label(
                    warn(ui),
                    "A @revoked line is among them. Removing it trusts that key again. \
                     Remove anyway?",
                );
            } else {
                ui.label(&c.text);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Remove").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        if modal.should_close() {
            answer = Some(false);
        }
        match answer {
            Some(true) if !c.again && self.view.removes_revoked(&c.lines) => c.again = true,
            Some(true) => {
                let lines = std::mem::take(&mut c.lines);
                self.confirm = None;
                self.status = Some(match self.view.remove(&lines) {
                    Ok(n) => format!("Removed {n} {}.", if n == 1 { "line" } else { "lines" }),
                    Err(e) => format!("Nothing was removed: {e}."),
                });
                self.selected.clear();
            }
            Some(false) => self.confirm = None,
            None => {}
        }
    }
}

/// A left-aligned cell `w` wide.
fn cell(ui: &mut egui::Ui, w: f32, label: egui::Label) {
    ui.allocate_ui_with_layout(
        egui::vec2(w, 18.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(w);
            ui.add(label);
        },
    );
}

fn warn(ui: &egui::Ui) -> Color32 {
    crate::ui_colours::on(ui, crate::dialogs::WARN)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KA: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAuH1Ylu6K96R40HMv0swGT1kHvvAvKlsI3jcV6AbxLA";
    const KB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILD9CB+QQtrtJGxuJaZJjWP21wnWGjzGRxrLaBL1cDMV";

    fn file(test: &str, text: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("feroshell-kh-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("known_hosts");
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn search_host_reads_ports_and_brackets() {
        assert_eq!(search_host("web"), Some(("web".into(), 22)));
        assert_eq!(search_host("web:2222"), Some(("web".into(), 2222)));
        assert_eq!(search_host("[web]:2222"), Some(("web".into(), 2222)));
        assert_eq!(search_host("[::1]"), Some(("::1".into(), 22)));
        assert_eq!(search_host("::1"), Some(("::1".into(), 22)));
        assert_eq!(search_host("web:0"), None);
        assert_eq!(search_host("two words"), None);
        assert_eq!(search_host(" "), None);
    }

    #[test]
    fn lists_searches_and_finds_hashed_hosts() {
        let key = PublicKey::from_openssh(KB).unwrap();
        let hashed = hostkeys::format_entry("secret.example", 2222, &key, true).unwrap();
        let p = file(
            "list",
            &format!("web.example,10.0.0.1 {KA} note\n@revoked * {KB}\n{hashed}\nbad line\n"),
        );
        let mut v = View::default();
        v.reload(&p);
        assert_eq!(v.total(), 4);
        let all = v.rows();
        assert_eq!(all[0].hosts, "web.example,10.0.0.1");
        assert_eq!(all[0].key, "ED25519");
        assert!(all[0].fingerprint.starts_with("SHA256:"));
        assert_eq!(all[1].kind, "Revoked");
        assert_eq!(all[2].hosts, "(hashed)");
        assert_eq!(all[3].kind, "Unreadable");
        v.query = "note".into();
        assert_eq!(v.rows().len(), 1);
        v.query = "revoked".into();
        assert_eq!(v.rows()[0].line, 2);
        v.query = "secret.example:2222".into();
        let r = v.rows();
        assert_eq!(r.len(), 2, "{r:?}"); // the hashed line, and `@revoked *`
        assert!(
            v.confirm_text(&[3])
                .unwrap()
                .contains("host key of [secret.example]:2222 (hashed)?")
        );
        assert!(
            r.iter()
                .any(|x| x.hosts == "[secret.example]:2222 (hashed)")
        );
        v.query = "secret.example".into();
        assert!(r.iter().all(|x| x.line != 1));
        assert!(
            !v.rows().iter().any(|x| x.line == 3),
            "port 22 is another host"
        );
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn removes_picked_lines_and_refuses_stale_ones() {
        let p = file("rm", &format!("# mine\na {KA}\n@revoked * {KB}\nb {KA}\n"));
        let mut v = View::default();
        v.reload(&p);
        assert!(
            v.confirm_text(&[2])
                .unwrap()
                .starts_with("Remove the ED25519 host key of a?")
        );
        assert!(v.removes_revoked(&[2, 3]) && !v.removes_revoked(&[2]));
        assert!(v.confirm_text(&[2, 4]).unwrap().contains("these 2"));
        // Someone else edits the file meanwhile.
        std::fs::write(&p, format!("# mine\nz {KA}\n@revoked * {KB}\nb {KA}\n")).unwrap();
        assert!(v.remove(&[2]).is_err());
        assert_eq!(v.rows()[0].hosts, "z", "listed again");
        assert_eq!(v.remove(&[2, 4]), Ok(2));
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            format!("# mine\n@revoked * {KB}\n")
        );
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn a_missing_file_lists_nothing() {
        let mut v = View::default();
        v.reload(Path::new("/nonexistent/feroshell/known_hosts"));
        assert_eq!(v.total(), 0);
        assert!(v.error.is_none());
    }
}
