// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session › tmux › Share this session, Join a shared session and Stop
//! sharing (as in FeroSSH): another account on the same host watches, or
//! joins to type along, a tmux session. See
//! [`fero_core::tmux::share`] for the shared server and its checks.

use std::collections::VecDeque;

use eframe::egui;
use fero_core::tmux::share;

use super::{Action, App};
use crate::session::TmuxCmd;

/// The Share this session dialog.
pub(super) struct ShareForm {
    tab: u64,
    session: String,
    accounts: String,
    can_type: bool,
    /// tmux's version when known: whether read-only can be kept.
    version: Option<String>,
    error: Option<String>,
    /// The keyboard went to a field (once, when it opened).
    focused: bool,
}

/// The Join a shared session dialog.
pub(super) struct JoinForm {
    tab: u64,
    owner: String,
    session: String,
    can_type: bool,
    error: Option<String>,
    focused: bool,
}

impl Sharing {
    /// Whether a sharing dialog or message is up (the terminal and the
    /// shortcuts then leave the keyboard alone).
    pub(super) fn open(&self) -> bool {
        self.share.is_some() || self.join.is_some() || !self.tells.is_empty()
    }
}

/// The sharing dialogs and the messages to read.
#[derive(Default)]
pub(super) struct Sharing {
    share: Option<ShareForm>,
    join: Option<JoinForm>,
    /// Messages from the sessions to show one at a time.
    tells: VecDeque<String>,
}

/// What to tell for a share with this account only: nothing changes on
/// the server.
fn same_account_text(session: &str, socket: Option<&str>, me: Option<&str>) -> String {
    let session = share::session_name(session);
    match socket.and_then(share::share_owner) {
        Some(owner) if me.is_none_or(|m| m == owner) => format!(
            "Anyone who logs in to this host as you ({owner}) can already reach your tmux, so \
             nothing changed on the server. Session {session} runs on your shared server: they \
             join it with Session › tmux › Join a shared session, shared by account {owner}, or \
             tmux -S {} attach -E -r -t {session}.",
            socket.unwrap_or_default()
        ),
        _ => format!(
            "Anyone who logs in to this host as you can already reach your tmux, so nothing \
             changed on the server. They join with Session › tmux › Join a shared session \
             (account left empty) and session {session}, or tmux attach -E -r -t {session}."
        ),
    }
}

impl App {
    /// Session › tmux › Share this session: the dialog.
    pub(super) fn ask_share(&mut self, tab: u64) {
        let Some(i) = self.tab_index(tab) else { return };
        let view = self.tabs[i].session.tmux_any();
        self.sharing.share = Some(ShareForm {
            tab,
            session: view
                .as_ref()
                .map(|v| v.session.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "main".to_owned()),
            accounts: String::new(),
            can_type: false,
            version: view.and_then(|v| v.version),
            error: None,
            focused: false,
        });
    }

    /// Session › tmux › Join a shared session: the dialog.
    pub(super) fn ask_join(&mut self, tab: u64) {
        self.sharing.join = Some(JoinForm {
            tab,
            owner: String::new(),
            session: String::new(),
            can_type: false,
            error: None,
            focused: false,
        });
    }

    /// Collect the sessions' messages to read.
    pub(super) fn collect_tells(&mut self) {
        for t in &self.tabs {
            for text in t.session.take_tells() {
                self.sharing
                    .tells
                    .push_back(format!("{}: {text}", t.profile.name));
            }
        }
    }

    /// The sharing dialogs, and the next message to read.
    pub(super) fn sharing_dialogs(&mut self, ctx: &egui::Context) {
        self.collect_tells();
        if let Some(form) = &mut self.sharing.share {
            match share_dialog(ctx, form) {
                Some(true) => {
                    let form = self.sharing.share.take();
                    if let Some(form) = form {
                        self.share(form);
                    }
                }
                Some(false) => self.sharing.share = None,
                None => {}
            }
        } else if let Some(form) = &mut self.sharing.join {
            match join_dialog(ctx, form) {
                Some(true) => {
                    let form = self.sharing.join.take();
                    if let Some(form) = form {
                        self.join(form);
                    }
                }
                Some(false) => self.sharing.join = None,
                None => {}
            }
        } else if let Some(text) = self.sharing.tells.front() {
            let text = text.clone();
            if crate::dialogs::info(ctx, "tmux-sharing", |ui| {
                ui.heading("tmux sharing");
                ui.add(egui::Label::new(text).wrap());
            }) {
                self.sharing.tells.pop_front();
            }
        }
    }

    fn share(&mut self, mut form: ShareForm) {
        let accounts = match share::account_names(&form.accounts) {
            Ok(a) => a,
            Err(bad) => {
                form.error = Some(format!("{bad} is not an account name"));
                self.sharing.share = Some(form);
                return;
            }
        };
        let Some(i) = self.tab_index(form.tab) else {
            return;
        };
        let session = &self.tabs[i].session;
        if accounts.is_empty() {
            let socket = session.tmux_session().map(|t| t.socket);
            let me =
                (!self.tabs[i].profile.user.is_empty()).then(|| self.tabs[i].profile.user.clone());
            self.sharing.tells.push_back(same_account_text(
                &form.session,
                socket.as_deref(),
                me.as_deref(),
            ));
            return;
        }
        if let Err(why) = session.share_tmux(&form.session, accounts, form.can_type) {
            form.error = Some(why.to_owned());
            self.sharing.share = Some(form);
        }
    }

    fn join(&mut self, mut form: JoinForm) {
        let owner = form.owner.trim();
        let owner = if owner.is_empty() {
            None
        } else if let Some(o) = share::account_name(owner) {
            Some(o)
        } else {
            form.error = Some(format!("{owner} is not an account name"));
            self.sharing.join = Some(form);
            return;
        };
        let session = Some(form.session.trim()).filter(|s| !s.is_empty());
        let Some(i) = self.tab_index(form.tab) else {
            return;
        };
        if let Err(why) = self.tabs[i]
            .session
            .join_tmux(owner.as_deref(), session, form.can_type)
        {
            form.error = Some(why.to_owned());
            self.sharing.join = Some(form);
        }
    }

    /// Session › tmux › Stop sharing.
    pub(super) fn stop_sharing(&mut self, tab: u64) {
        self.actions.push(Action::Tmux(tab, TmuxCmd::StopSharing));
    }
}

/// A text field with its label, the full width.
fn field(ui: &mut egui::Ui, label: &str, text: &mut String, hint: &str) -> egui::Response {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    )
}

/// The Share this session dialog: `Some(true)` to share, `Some(false)`
/// when cancelled.
fn share_dialog(ctx: &egui::Context, form: &mut ShareForm) -> Option<bool> {
    let mut done = None;
    let modal = egui::Modal::new(egui::Id::unique("share-tmux")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.heading("Share this session");
        ui.add(
            egui::Label::new(
                "Another account on this host watches your tmux session live, or joins it to \
                 type along. Leave Accounts empty to share with your own account (anyone who \
                 logs in as you), which changes nothing on the server.",
            )
            .wrap(),
        );
        ui.add_space(6.0);
        let r = field(ui, "Session", &mut form.session, "main");
        if r.changed() {
            form.error = None;
        }
        // Enter in a field goes ahead (not on the tick box, which it ticks).
        let mut entered = r.lost_focus();
        let r = field(
            ui,
            "Accounts (separated by spaces or commas)",
            &mut form.accounts,
            "empty: your own account",
        );
        if !std::mem::replace(&mut form.focused, true) {
            r.request_focus();
        }
        if r.changed() {
            form.error = None;
        }
        entered |= r.lost_focus();
        ui.checkbox(&mut form.can_type, "Let them type")
            .on_hover_text("They can then run commands as you: share only with someone you trust with your account.");
        let read_only_kept = form
            .version
            .as_deref()
            .is_some_and(|v| {
                v.starts_with(|c: char| c.is_ascii_digit())
                    && fero_core::tmux::at_least(v, share::READ_ONLY_VERSION.0, share::READ_ONLY_VERSION.1)
            });
        if !form.accounts.trim().is_empty() && !form.can_type && !read_only_kept {
            ui.add(
                egui::Label::new(egui::RichText::new(format!(
                    "Before tmux {}.{}, another account cannot be kept read-only (through \
                     control mode it can still type and run commands as you), so FeroShell \
                     shares with other accounts only with Let them type{}.",
                    share::READ_ONLY_VERSION.0,
                    share::READ_ONLY_VERSION.1,
                    form.version
                        .as_deref()
                        .map(|v| format!("; this host has tmux {v}"))
                        .unwrap_or_default()
                )).weak())
                .wrap(),
            );
        }
        if !form.accounts.trim().is_empty() {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "The session runs on a tmux server of its own, at \
                         /tmp/ferossh-share-YOU/default; a session already running on your \
                         private tmux cannot move there, so a new one of that name starts. \
                         Needs tmux 3.3 or later.",
                    )
                    .weak(),
                )
                .wrap(),
            );
        }
        if let Some(e) = &form.error {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        let enter = entered && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Share").clicked() || enter {
                done = Some(true);
            }
            if ui.button("Cancel").clicked() {
                done = Some(false);
            }
        });
    });
    if modal.should_close() && done.is_none() {
        done = Some(false);
    }
    done
}

/// The Join a shared session dialog: `Some(true)` to join, `Some(false)`
/// when cancelled.
fn join_dialog(ctx: &egui::Context, form: &mut JoinForm) -> Option<bool> {
    let mut done = None;
    let modal = egui::Modal::new(egui::Id::unique("join-tmux")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.heading("Join a shared session");
        let r = field(
            ui,
            "Shared by account",
            &mut form.owner,
            "empty: your own account",
        );
        if !std::mem::replace(&mut form.focused, true) {
            r.request_focus();
        }
        if r.changed() {
            form.error = None;
        }
        let mut entered = r.lost_focus();
        entered |= field(
            ui,
            "Session",
            &mut form.session,
            "empty: the most recent one",
        )
        .lost_focus();
        ui.checkbox(&mut form.can_type, "Type into it too")
            .on_hover_text("Only when the owner let you type. Otherwise you watch read-only.");
        ui.add(
            egui::Label::new(
                egui::RichText::new(
                    "FeroShell never changes the owner's window sizes, layout or splits; \
                     closing a pane of the session only hides it here. Before connecting it \
                     checks that /tmp/ferossh-share-OWNER belongs to that account.",
                )
                .weak(),
            )
            .wrap(),
        );
        if let Some(e) = &form.error {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        let enter = entered && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Join").clicked() || enter {
                done = Some(true);
            }
            if ui.button("Cancel").clicked() {
                done = Some(false);
            }
        });
    });
    if modal.should_close() && done.is_none() {
        done = Some(false);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_account_says_how_to_join() {
        let t = same_account_text("pair", Some("/tmp/tmux-1000/default"), Some("alice"));
        assert!(t.contains("tmux attach -E -r -t pair."), "{t}");
        let t = same_account_text(
            "pair",
            Some("/tmp/ferossh-share-alice/default"),
            Some("alice"),
        );
        assert!(
            t.contains("tmux -S /tmp/ferossh-share-alice/default attach -E -r -t pair."),
            "{t}"
        );
        // Someone else's shared server (joined): not ours to point at.
        let t = same_account_text(
            "pair",
            Some("/tmp/ferossh-share-bob/default"),
            Some("alice"),
        );
        assert!(t.contains("tmux attach -E -r -t pair."), "{t}");
        assert!(same_account_text("a;b", None, None).contains("session a_b"));
    }
}
