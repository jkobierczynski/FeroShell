// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Modal dialogs: the session's questions (host key, passphrase, password,
//! keyboard-interactive), the changed-host-key warning, quick connect, the
//! profile editor, and small confirmations.
//!
//! Every string that came from a server is already sanitised by fero-core
//! (keyboard-interactive text, titles); host names come from the profile.

use eframe::egui::{self, Color32, Key, RichText};
use fero_core::config::{AuthPreference, JumpHost, MAX_JUMPS, Profile, ProfileList};
use fero_core::proxy::ProxyServer;
use zeroize::Zeroizing;

use crate::forwards::{AddForward, exposure_warning};
use crate::session::{Answer, Failure, Prompt, jump_note};
use feroshell_ipc::DnsVerdict;

pub(crate) const WARN: Color32 = Color32::from_rgb(0xe0, 0x60, 0x50);
pub(crate) const DIALOG_WIDTH: f32 = 460.0;

/// Text field contents of the open prompt. Reset when the prompt changes.
#[derive(Debug, Default)]
pub struct PromptState {
    id: u64,
    secret: Zeroizing<String>,
    remember: bool,
    responses: Vec<Zeroizing<String>>,
    focus_requested: bool,
    /// The files for a ZMODEM `rz`, one path per line; `None` until filled
    /// from the Local list's selection.
    paths: Option<String>,
}

/// What some questions offer besides the prompt itself.
#[derive(Debug, Default)]
pub struct PromptContext {
    /// Where downloads go.
    pub download_dir: std::path::PathBuf,
    /// The files selected in the Files pane's Local list.
    pub local_selection: Vec<std::path::PathBuf>,
}

impl PromptState {
    fn reset(&mut self, id: u64, fields: usize) {
        if self.id != id {
            *self = Self {
                id,
                responses: (0..fields).map(|_| Zeroizing::new(String::new())).collect(),
                ..Self::default()
            };
        }
    }
}

fn enter_pressed(ui: &egui::Ui) -> bool {
    ui.input(|i| i.key_pressed(Key::Enter))
}

fn buttons(ui: &mut egui::Ui, ok: &str, ok_enabled: bool) -> (bool, bool) {
    let mut res = (false, false);
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        res.0 = ui.add_enabled(ok_enabled, egui::Button::new(ok)).clicked();
        res.1 = ui.button("Cancel").clicked();
    });
    res
}

pub(crate) fn secret_field(
    ui: &mut egui::Ui,
    value: &mut String,
    focus: &mut bool,
) -> egui::Response {
    let r = ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .desired_width(f32::INFINITY),
    );
    if !*focus {
        r.request_focus();
        *focus = true;
    }
    r
}

/// Show the session's open question. Returns the answer once the user
/// decided.
#[allow(clippy::too_many_lines)]
pub fn prompt(
    ctx: &egui::Context,
    tab_title: &str,
    id: u64,
    prompt: &Prompt,
    state: &mut PromptState,
    keychain_name: &str,
    extra: &PromptContext,
) -> Option<Answer> {
    let fields = match prompt {
        Prompt::KeyboardInteractive(r) => r.prompts.len(),
        _ => 0,
    };
    state.reset(id, fields);
    let mut answer = None;
    let modal = egui::Modal::new(egui::Id::unique(("prompt", id))).show(ctx, |ui| {
        ui.set_width(DIALOG_WIDTH);
        ui.weak(tab_title);
        match prompt {
            Prompt::HostKey(k, dns) => {
                ui.heading("Unknown host key");
                ui.add_space(4.0);
                let target = if k.port == 22 {
                    k.host.clone()
                } else {
                    format!("{} (port {})", k.host, k.port)
                };
                ui.label(format!(
                    "FeroShell has no record of {target}. Check that this fingerprint \
                     matches the one you expect before you trust it:"
                ));
                ui.add_space(4.0);
                ui.label(&k.algorithm);
                ui.add(egui::Label::new(RichText::new(&k.fingerprint).monospace().strong()).selectable(true));
                ui.add_space(4.0);
                match dns {
                    DnsVerdict::NotChecked => {}
                    DnsVerdict::Match { validated: true } => {
                        ui.label("DNS lists this key (SSHFP records, validated with DNSSEC).");
                    }
                    DnsVerdict::Match { validated: false } => {
                        ui.label(
                            "DNS lists this key, but the answer was not validated with DNSSEC, \
                             so it could have been forged.",
                        );
                    }
                    DnsVerdict::Mismatch { validated } => {
                        ui.colored_label(
                            crate::ui_colours::on(ui, WARN),
                            if *validated {
                                "⚠ DNS lists a different key for this host (validated with \
                                 DNSSEC). Someone may be impersonating it."
                            } else {
                                "⚠ DNS lists a different key for this host (not validated with \
                                 DNSSEC). Someone may be impersonating it, or the records are out \
                                 of date."
                            },
                        );
                    }
                    DnsVerdict::NotListed => {
                        ui.weak("DNS has no SSHFP record for this kind of key.");
                    }
                    DnsVerdict::Failed(why) => {
                        ui.weak(format!("The DNS lookup failed: {why}"));
                    }
                }
                ui.add_space(4.0);
                ui.weak("If you accept, the key is saved in known_hosts and checked on every connection.");
                // No Enter shortcut: accepting must be a deliberate click.
                let (ok, cancel) = buttons(ui, "Accept and save", true);
                if ok {
                    answer = Some(Answer::HostKey(true));
                } else if cancel {
                    answer = Some(Answer::HostKey(false));
                }
            }
            Prompt::Passphrase {
                key_path,
                fingerprint,
                retry,
                can_remember,
            } => {
                ui.heading("Key passphrase");
                ui.label(format!("The key {key_path} is protected by a passphrase."));
                if let Some(fp) = fingerprint {
                    ui.add(egui::Label::new(RichText::new(fp).monospace().weak()).selectable(true));
                }
                if *retry {
                    ui.colored_label(crate::ui_colours::on(ui, WARN), "That passphrase did not work. Try again.");
                }
                let r = secret_field(ui, &mut state.secret, &mut state.focus_requested);
                if *can_remember {
                    ui.checkbox(&mut state.remember, format!("Remember in {keychain_name}"));
                }
                let (ok, cancel) = buttons(ui, "Unlock", !state.secret.is_empty());
                if ok || (r.lost_focus() && enter_pressed(ui) && !state.secret.is_empty()) {
                    answer = Some(Answer::Secret {
                        value: std::mem::take(&mut state.secret),
                        remember: state.remember && *can_remember,
                    });
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::Password { destination, retry } => {
                ui.heading("Password");
                ui.label(format!("Password for {destination}"));
                if *retry {
                    ui.colored_label(crate::ui_colours::on(ui, WARN), "Permission denied. Try again.");
                }
                let r = secret_field(ui, &mut state.secret, &mut state.focus_requested);
                ui.weak("Passwords are never saved.");
                let (ok, cancel) = buttons(ui, "Log in", true);
                if ok || (r.lost_focus() && enter_pressed(ui)) {
                    answer = Some(Answer::Secret {
                        value: std::mem::take(&mut state.secret),
                        remember: false,
                    });
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::ProxyCommand { line, kept } => {
                ui.heading("Run a ProxyCommand?");
                ui.add_space(4.0);
                ui.label("The SSH config says to reach this host through a program (ProxyCommand):");
                ui.add_space(4.0);
                // No bidi controls: they could show one program while
                // another runs.
                ui.add(
                    egui::Label::new(
                        RichText::new(fero_core::sanitize::single_line(line))
                            .monospace()
                            .strong(),
                    )
                    .selectable(true),
                );
                ui.add_space(4.0);
                ui.label(
                    "FeroShell runs it with your rights, outside the sandbox, without a shell \
                     or a window, and sends the connection through its input and output. Only \
                     allow a program you know.",
                );
                let ok_label = remembered_label(ui, *kept, "approved-proxy-commands.txt");
                // No Enter shortcut: allowing must be a deliberate click.
                let (ok, cancel) = buttons(ui, ok_label, true);
                if ok {
                    answer = Some(Answer::Allow(true));
                } else if cancel {
                    answer = Some(Answer::Allow(false));
                }
            }
            Prompt::PasswordCommand {
                line,
                destination,
                kept,
            } => {
                ui.heading("Run a password command?");
                ui.add_space(4.0);
                ui.label(format!(
                    "The session {} gets its password from this command:",
                    fero_core::sanitize::single_line(destination)
                ));
                ui.add_space(4.0);
                // No bidi controls: they could show one program while
                // another runs.
                ui.add(
                    egui::Label::new(
                        RichText::new(fero_core::sanitize::single_line(line))
                            .monospace()
                            .strong(),
                    )
                    .selectable(true),
                );
                ui.add_space(4.0);
                ui.label(
                    "FeroShell runs it with your rights, without a shell or a window, and logs \
                     in with the first line it prints. Only allow a program you know: a saved \
                     session or an imported one could name any program.",
                );
                let ok_label = remembered_label(ui, *kept, "approved-password-commands.txt");
                // No Enter shortcut: allowing must be a deliberate click.
                let (ok, cancel) = buttons(ui, ok_label, true);
                if ok {
                    answer = Some(Answer::Allow(true));
                } else if cancel {
                    answer = Some(Answer::Allow(false));
                }
            }
            Prompt::AgentSign(q) => {
                ui.heading("Agent forwarding: sign?");
                ui.add_space(4.0);
                ui.label(crate::agent_fwd::question_text(q));
                ui.add_space(4.0);
                ui.label(
                    "Only allow this if you just started something there that needs your key. \
                     A server you do not trust can use a forwarded agent to log in elsewhere \
                     as you.",
                );
                ui.add_space(8.0);
                // No Enter shortcut: signing must be a deliberate click.
                ui.horizontal(|ui| {
                    if ui.button("Sign once").clicked() {
                        answer = Some(Answer::Sign(crate::agent_fwd::Decision::Allow));
                    }
                    if ui.button("Refuse").clicked() {
                        answer = Some(Answer::Sign(crate::agent_fwd::Decision::Refuse));
                    }
                    if ui
                        .button("Refuse all from this connection")
                        .on_hover_text("Until it is closed; reconnecting asks again")
                        .clicked()
                    {
                        answer = Some(Answer::Sign(crate::agent_fwd::Decision::RefuseAll));
                    }
                });
            }
            Prompt::SecurityKeyPin { key, retries, retry } => {
                ui.heading("Security key PIN");
                ui.label(format!("Enter the PIN of the security key for {key}."));
                if *retry {
                    ui.colored_label(crate::ui_colours::on(ui, WARN), "Wrong PIN. Try again.");
                }
                match retries {
                    Some(n @ 1..=3) => {
                        ui.colored_label(
                            crate::ui_colours::on(ui, WARN),
                            format!(
                                "{n} {} left before the security key blocks its PIN.",
                                if *n == 1 { "try" } else { "tries" }
                            ),
                        );
                    }
                    Some(n) => {
                        ui.weak(format!("{n} tries left."));
                    }
                    None => {}
                }
                let r = secret_field(ui, &mut state.secret, &mut state.focus_requested);
                ui.weak("PINs are never saved.");
                let (ok, cancel) = buttons(ui, "Continue", !state.secret.is_empty());
                if ok || (r.lost_focus() && enter_pressed(ui) && !state.secret.is_empty()) {
                    answer = Some(Answer::Secret {
                        value: std::mem::take(&mut state.secret),
                        remember: false,
                    });
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::SecurityKeyTouch { key, enrolling } => {
                ui.heading("Touch your security key");
                ui.add_space(4.0);
                ui.label(if *enrolling {
                    "Touch the security key to make the new key.".to_owned()
                } else {
                    format!("Touch the security key to log in with {key}.")
                });
                ui.weak("Its light blinks while it waits.");
                ui.add_space(8.0);
                if ui.button("Cancel").clicked() {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::ProxyPassword { proxy, retry } => {
                ui.heading("Proxy password");
                ui.label(format!("Password for the proxy {proxy}"));
                if *retry {
                    ui.colored_label(
                        crate::ui_colours::on(ui, WARN),
                        "The proxy refused it. Try again.",
                    );
                }
                let r = secret_field(ui, &mut state.secret, &mut state.focus_requested);
                ui.weak("Kept in memory until FeroShell closes; never saved.");
                let (ok, cancel) = buttons(ui, "Connect", true);
                if ok || (r.lost_focus() && enter_pressed(ui)) {
                    answer = Some(Answer::Secret {
                        value: std::mem::take(&mut state.secret),
                        remember: false,
                    });
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::KeyboardInteractive(req) => {
                ui.heading(if req.name.is_empty() {
                    "Authentication"
                } else {
                    req.name.as_str()
                });
                if !req.instructions.is_empty() {
                    ui.label(&req.instructions);
                }
                let mut submit = false;
                for (i, (p, value)) in req.prompts.iter().zip(&mut state.responses).enumerate() {
                    ui.label(&p.prompt);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut **value)
                            .password(!p.echo)
                            .desired_width(f32::INFINITY),
                    );
                    if i == 0 && !state.focus_requested {
                        r.request_focus();
                        state.focus_requested = true;
                    }
                    if r.lost_focus() && enter_pressed(ui) && i + 1 == req.prompts.len() {
                        submit = true;
                    }
                }
                let (ok, cancel) = buttons(ui, "Continue", true);
                if ok || submit {
                    answer = Some(Answer::Responses(std::mem::take(&mut state.responses)));
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::Zmodem(crate::zmodem::Ask::Receive) => {
                ui.heading("Receive files (ZMODEM)?");
                ui.add_space(4.0);
                ui.label("The server started sending files with sz.");
                ui.label(format!("They go into {}.", extra.download_dir.display()));
                ui.weak(
                    "Existing files are never replaced: a file of the same name arrives as \
                     \"name (2)\". Ctrl+C in the terminal stops the transfer.",
                );
                // No Enter shortcut: receiving must be a deliberate click.
                let (ok, cancel) = buttons(ui, "Receive", true);
                if ok {
                    answer = Some(Answer::ZmodemReceive(extra.download_dir.clone()));
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::Zmodem(crate::zmodem::Ask::Send) => {
                ui.heading("Send files (ZMODEM)?");
                ui.add_space(4.0);
                ui.label("The server's rz waits for files. Send these, one path per line:");
                let paths = state.paths.get_or_insert_with(|| {
                    extra
                        .local_selection
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                });
                ui.add(
                    egui::TextEdit::multiline(paths)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
                ui.weak(
                    "Filled from the files selected in the Files pane's Local list. \
                     Folders are not sent.",
                );
                let picked: Vec<std::path::PathBuf> = paths
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(std::path::PathBuf::from)
                    .collect();
                let (ok, cancel) = buttons(ui, "Send", !picked.is_empty());
                if ok {
                    answer = Some(Answer::ZmodemSend(picked));
                } else if cancel {
                    answer = Some(Answer::Cancel);
                }
            }
            Prompt::ConfirmConnect(question) => {
                ui.heading("Connect?");
                ui.add_space(4.0);
                ui.label(question);
                // No Enter shortcut: connecting must be a deliberate click.
                let (ok, cancel) = buttons(ui, "Connect", true);
                if ok {
                    answer = Some(Answer::Allow(true));
                } else if cancel {
                    answer = Some(Answer::Allow(false));
                }
            }
        }
    });
    if answer.is_none() && modal.should_close() {
        answer = Some(match prompt {
            Prompt::HostKey(..) => Answer::HostKey(false),
            _ => Answer::Cancel,
        });
    }
    if answer.is_some() {
        state.id = 0;
    }
    answer
}

/// What the user chose on a failed session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedChoice {
    /// Try again.
    Reconnect,
    /// Close the tab.
    Close,
    /// Session › Replace host key… (a changed host key only).
    ReplaceKey,
}

/// The panel shown in place of a terminal that ended badly. Changed and
/// revoked host keys get a full warning without any way to connect anyway.
pub fn failure_panel(ui: &mut egui::Ui, failure: &Failure) -> Option<FailedChoice> {
    let mut choice = None;
    egui::Frame::group(ui.style())
        .inner_margin(16.0)
        .show(ui, |ui| {
            ui.set_max_width(560.0);
            match failure {
                Failure::HostKeyChanged {
                    host,
                    presented,
                    expected,
                    known_hosts,
                    jump_host,
                } => {
                    let note = jump_note(jump_host.as_deref());
                    ui.heading(
                        RichText::new("WARNING: the host key has changed")
                            .color(crate::ui_colours::on(ui, WARN)),
                    );
                    ui.add_space(4.0);
                    ui.label(format!(
                        "The server {host}{note} presented a different key than the one recorded. \
                         Someone could be intercepting the connection (a man-in-the-middle \
                         attack), or the server was reinstalled. The connection was blocked."
                    ));
                    ui.add_space(4.0);
                    ui.label("Presented now:");
                    ui.add(egui::Label::new(RichText::new(presented).monospace()).selectable(true));
                    ui.label("On record:");
                    for e in expected {
                        ui.add(egui::Label::new(RichText::new(e).monospace()).selectable(true));
                    }
                    ui.add_space(8.0);
                    ui.label(
                        "Only if you have confirmed the new key with the server's administrator: \
                         Replace host key… (also in the Session menu) forgets the old key and \
                         logs in with this one, or remove the old entry yourself:",
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "ssh-keygen -R '{host}' -f '{}'",
                                known_hosts.display()
                            ))
                            .monospace(),
                        )
                        .selectable(true),
                    );
                }
                Failure::HostKeyRevoked {
                    host,
                    fingerprint,
                    jump_host,
                } => {
                    let note = jump_note(jump_host.as_deref());
                    ui.heading(
                        RichText::new("The host key is revoked")
                            .color(crate::ui_colours::on(ui, WARN)),
                    );
                    ui.label(format!(
                        "The key {fingerprint} presented by {host}{note} is marked @revoked in \
                         known_hosts. The connection was blocked."
                    ));
                }
                Failure::Other(msg) | Failure::Unreachable(msg) | Failure::Dropped(msg) => {
                    ui.heading("Connection failed");
                    ui.add(egui::Label::new(msg).wrap().selectable(true));
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Reconnect").clicked() {
                    choice = Some(FailedChoice::Reconnect);
                }
                if ui.button("Close tab").clicked() {
                    choice = Some(FailedChoice::Close);
                }
                if matches!(failure, Failure::HostKeyChanged { .. })
                    && ui.button("Replace host key…").clicked()
                {
                    choice = Some(FailedChoice::ReplaceKey);
                }
            });
        });
    choice
}

fn wide<'a>(s: &'a mut String, hint: &str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(s)
        .hint_text(hint.to_owned())
        .desired_width(f32::INFINITY)
}

/// Authentication choices in editors, in display order.
const AUTH_KINDS: [&str; 4] = ["SSH agent", "Key file", "Password", "Keyboard-interactive"];

fn auth_index(a: &AuthPreference) -> usize {
    match a {
        AuthPreference::KeyFile { .. } => 1,
        AuthPreference::Password => 2,
        AuthPreference::KeyboardInteractive => 3,
        _ => 0,
    }
}

fn auth_from(index: usize, key_path: &str) -> AuthPreference {
    match index {
        1 => AuthPreference::KeyFile {
            path: key_path.trim().to_owned(),
        },
        2 => AuthPreference::Password,
        3 => AuthPreference::KeyboardInteractive,
        _ => AuthPreference::Agent,
    }
}

fn auth_editor(ui: &mut egui::Ui, kind: &mut usize, key_path: &mut String) {
    egui::ComboBox::from_id_salt("auth-kind")
        .selected_text(AUTH_KINDS[*kind])
        .show_ui(ui, |ui| {
            for (i, name) in AUTH_KINDS.iter().enumerate() {
                ui.selectable_value(kind, i, *name);
            }
        });
    ui.end_row();
    if *kind == 1 {
        ui.label("Key file");
        ui.add(
            egui::TextEdit::singleline(key_path)
                .hint_text("~/.ssh/id_ed25519")
                .desired_width(f32::INFINITY),
        );
        ui.end_row();
    }
}

/// The "Password from" row: a password manager's command line, with
/// ready-made commands to start from ([`crate::passwordcmd`]).
fn password_command_editor(ui: &mut egui::Ui, line: &mut String) {
    ui.label("Password from");
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(line)
                .hint_text("the prompt, or a password manager's command")
                .font(egui::TextStyle::Monospace)
                .desired_width(ui.available_width() - 90.0),
        )
        .on_hover_text(
            "Logs in with the first line this command prints. %n is the session's name, \
             %h the host, %u the user, %p the port. No shell; FeroShell asks before it \
             first runs a command.",
        );
        egui::ComboBox::from_id_salt("password-template")
            .selected_text("Template")
            .width(80.0)
            .show_ui(ui, |ui| {
                for t in crate::passwordcmd::TEMPLATES {
                    if ui.selectable_label(false, t.name).clicked() {
                        *line = t.command.to_owned();
                    }
                }
                if ui.selectable_label(false, "Ask (no command)").clicked() {
                    line.clear();
                }
            });
    });
    ui.end_row();
}

/// State of the profile editor.
#[derive(Debug, Clone)]
pub struct Editor {
    /// The profile being edited (the id stays the same on save).
    pub profile: Profile,
    port: String,
    keepalive: String,
    auth_kind: usize,
    key_path: String,
    error: Option<String>,
    /// A new profile (not yet in the list).
    pub is_new: bool,
    /// Jump host being added: a saved session's id, or a destination.
    jump_pick: Option<String>,
    jump_destination: String,
    /// The proxy URL as typed.
    proxy: String,
    /// Port forward being added.
    add_forward: AddForward,
    /// A serial profile's speed as typed.
    speed: String,
    /// The serial ports found, listed when the port menu first opens.
    ports: Option<Vec<String>>,
    /// The tags as typed.
    tags: String,
    /// The tags the other connections use, offered while typing.
    pub known_tags: Vec<String>,
    /// Whether the suggestions are up: while the tags are typed, and
    /// through the click on one (which takes the focus first).
    tags_offered: bool,
}

/// What the editor wants done.
#[derive(Debug)]
pub enum EditorResult {
    /// Save (and maybe connect).
    Save {
        /// The edited profile (boxed: clippy's large_enum_variant).
        profile: Box<Profile>,
        /// Connect right away.
        connect: bool,
    },
    /// Forget the saved passphrase of this key path.
    ForgetPassphrase(String),
    /// Closed without saving.
    Cancel,
}

impl Editor {
    /// Edit `profile`.
    #[must_use]
    pub fn new(profile: Profile, is_new: bool) -> Self {
        let key_path = match &profile.auth {
            AuthPreference::KeyFile { path } => path.clone(),
            _ => String::new(),
        };
        let tags = crate::tags::text(&profile.tags);
        Self {
            tags,
            proxy: profile
                .proxy
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            port: profile.port.to_string(),
            speed: profile.serial.speed.to_string(),
            keepalive: profile.keepalive_secs.to_string(),
            auth_kind: auth_index(&profile.auth),
            key_path,
            error: None,
            profile,
            is_new,
            jump_pick: None,
            jump_destination: String::new(),
            add_forward: AddForward::default(),
            ports: None,
            known_tags: Vec::new(),
            tags_offered: false,
        }
    }

    fn collect(&mut self) -> Result<Profile, String> {
        let mut p = self.profile.clone();
        if p.kind == fero_core::config::Kind::Local {
            p.host = p.host.trim().to_owned();
            p.group = p.group.trim().to_owned();
            p.tags = crate::tags::parse(&self.tags)?;
            if p.name.trim().is_empty() {
                p.name = p.destination();
            }
            p.validate().map_err(|e| e.to_string())?;
            return Ok(p);
        }
        if p.kind == fero_core::config::Kind::Serial {
            p.serial.speed = self
                .speed
                .trim()
                .parse()
                .ok()
                .filter(|s| (50..=fero_core::serial::MAX_SPEED).contains(s))
                .ok_or_else(|| {
                    "the speed must be a number of bits per second, such as 9600 or 115200"
                        .to_owned()
                })?;
            p.host = p.host.trim().to_owned();
            p.group = p.group.trim().to_owned();
            p.tags = crate::tags::parse(&self.tags)?;
            if p.name.trim().is_empty() {
                p.name = p.host.clone();
            }
            p.validate().map_err(|e| e.to_string())?;
            return Ok(p);
        }
        p.port = self
            .port
            .trim()
            .parse()
            .map_err(|_| "the port must be a number between 1 and 65535".to_owned())?;
        p.keepalive_secs = self
            .keepalive
            .trim()
            .parse()
            .map_err(|_| "the keepalive must be a number of seconds (0 = off)".to_owned())?;
        p.auth = auth_from(self.auth_kind, &self.key_path);
        p.host = p.host.trim().to_owned();
        p.user = p.user.trim().to_owned();
        p.group = p.group.trim().to_owned();
        p.tags = crate::tags::parse(&self.tags)?;
        p.tmux_session = p.tmux_session.trim().to_owned();
        p.mosh_server = p.mosh_server.trim().to_owned();
        p.proxy = match self.proxy.trim() {
            "" => None,
            text => Some(ProxyServer::parse(text).ok_or_else(|| {
                "the proxy must be socks5://[user@]host[:port] or http://[user@]host[:port], \
                 without a password"
                    .to_owned()
            })?),
        };
        if p.name.trim().is_empty() {
            p.name = if matches!(
                p.kind,
                fero_core::config::Kind::Telnet | fero_core::config::Kind::Vnc
            ) {
                p.host.clone()
            } else {
                p.destination()
            };
        }
        p.validate().map_err(|e| e.to_string())?;
        Ok(p)
    }

    /// The jump host list, with controls to reorder, remove and add.
    fn jump_editor(&mut self, ui: &mut egui::Ui, list: &ProfileList) {
        ui.label("Jump hosts");
        let mut remove = None;
        let mut up = None;
        for (i, hop) in self.profile.jump.iter().enumerate() {
            ui.horizontal(|ui| {
                let text = match hop {
                    JumpHost::Profile(id) => list.get(id).map_or_else(
                        || "(deleted saved session)".to_owned(),
                        |p| format!("{} ({})", p.name, p.destination()),
                    ),
                    JumpHost::Destination(d) => d.clone(),
                    _ => "(unknown)".to_owned(),
                };
                ui.label(format!("{}. {text}", i + 1));
                if i > 0 && ui.small_button("Up").clicked() {
                    up = Some(i);
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = up {
            self.profile.jump.swap(i - 1, i);
        }
        if let Some(i) = remove {
            self.profile.jump.remove(i);
        }
        if self.profile.jump.len() >= MAX_JUMPS {
            return;
        }
        ui.horizontal(|ui| {
            let others: Vec<&Profile> = list
                .profiles
                .iter()
                .filter(|p| p.id != self.profile.id)
                .collect();
            let selected = self
                .jump_pick
                .as_deref()
                .and_then(|id| list.get(id))
                .map_or("saved session…".to_owned(), |p| p.name.clone());
            egui::ComboBox::from_id_salt("jump-pick")
                .selected_text(selected)
                .width(200.0)
                .show_ui(ui, |ui| {
                    for p in others {
                        ui.selectable_value(&mut self.jump_pick, Some(p.id.clone()), &p.name);
                    }
                });
            if ui
                .add_enabled(self.jump_pick.is_some(), egui::Button::new("Add"))
                .clicked()
                && let Some(id) = self.jump_pick.take()
            {
                self.profile.jump.push(JumpHost::Profile(id));
            }
        });
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.jump_destination)
                    .hint_text("or user@host:port")
                    .desired_width(200.0),
            );
            let d = self.jump_destination.trim().to_owned();
            if ui
                .add_enabled(!d.is_empty(), egui::Button::new("Add"))
                .clicked()
            {
                self.profile.jump.push(JumpHost::Destination(d));
                self.jump_destination.clear();
            }
        });
        ui.weak(
            "Connect through these hosts, in order (SSH ProxyJump). The connection to this \
             session stays end-to-end encrypted. Each jump host's host key is checked and it \
             asks for its own login; a host typed here uses the SSH agent, or asks for a password.",
        );
    }

    /// The SOCKS 5 or HTTP proxy, as a URL.
    fn proxy_editor(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Proxy");
            ui.add(
                egui::TextEdit::singleline(&mut self.proxy)
                    .hint_text("none, or socks5://user@proxy:1080")
                    .desired_width(260.0),
            );
        });
        ui.weak(
            "Reach the host through a SOCKS 5 or HTTP proxy: socks5://[user@]host[:port] \
             (port 1080 if left out) or http://[user@]host[:port] (8080). With a user name, \
             the proxy's password is asked for once and kept in memory until FeroShell \
             closes, never saved. The proxy only sees encrypted SSH. Not together with jump \
             hosts: give the first jump host the proxy instead.",
        );
    }

    /// The port forward list, with controls to remove and add.
    fn forward_editor(&mut self, ui: &mut egui::Ui) {
        ui.label("Port forwards");
        let mut remove = None;
        for (i, f) in self.profile.forwards.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(f.to_string()).monospace());
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
            if let Some(w) = exposure_warning(f) {
                ui.colored_label(crate::ui_colours::on(ui, WARN), w);
            }
        }
        if let Some(i) = remove {
            self.profile.forwards.remove(i);
        }
        if let Some(f) = self.add_forward.show(ui, "editor") {
            if self.profile.forwards.contains(&f) {
                self.add_forward.error = Some("already in the list".into());
            } else {
                self.profile.forwards.push(f);
                self.add_forward.clear();
            }
        }
        ui.weak(
            "Started on connect, through this session's connection (and its jump hosts). \
             Local and SOCKS forwards listen on 127.0.0.1 unless you give an address; \
             remote ones on the server's localhost.",
        );
    }

    /// Show the editor. `list` holds the saved sessions (for jump hosts).
    pub fn show(&mut self, ctx: &egui::Context, list: &ProfileList) -> Option<EditorResult> {
        let mut result = None;
        let modal = egui::Modal::new(egui::Id::unique("profile-editor")).show(ctx, |ui| {
            ui.set_width(DIALOG_WIDTH);
            ui.heading(if self.is_new { "New session" } else { "Edit session" });
            ui.add_space(4.0);
            // Scrolls when Advanced (jump hosts) is taller than the window.
            let max = (ctx.content_rect().height() - 160.0).max(160.0);
            egui::ScrollArea::vertical().max_height(max).show(ui, |ui| {
                egui::Grid::new("profile-grid")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Name");
                        ui.add(wide(&mut self.profile.name, "defaults to user@host"));
                        ui.end_row();
                        ui.label("Group");
                        ui.add(wide(&mut self.profile.group, "optional folder"));
                        ui.end_row();
                        ui.label("Tags").on_hover_text(
                            "Words for finding this connection (#web in the search) and for \
                             the theme and security rules, which also see the group as a tag",
                        );
                        ui.vertical(|ui| {
                            let r = ui.add(wide(&mut self.tags, "production web eu"));
                            let clicking = ui.input(|i| {
                                i.pointer.any_down() || i.pointer.any_released()
                            });
                            self.tags_offered = r.has_focus() || (self.tags_offered && clicking);
                            let offer =
                                crate::tags::suggest(&self.tags, &self.known_tags, 6);
                            if self.tags_offered && !offer.is_empty() {
                                ui.horizontal_wrapped(|ui| {
                                    for t in offer {
                                        // Clicking a suggestion completes the word.
                                        if ui.small_button(format!("#{t}")).clicked() {
                                            self.tags = crate::tags::complete(&self.tags, t);
                                            r.request_focus();
                                        }
                                    }
                                });
                            }
                            if let Err(e) = crate::tags::parse(&self.tags) {
                                ui.colored_label(crate::ui_colours::on(ui, WARN), e);
                            }
                        });
                        ui.end_row();
                        // The explanation is on the label: a tooltip on the
                        // combo box closes its list as soon as it shows.
                        ui.label("Type").on_hover_text(
                            "Mosh: logs in with SSH, then the terminal runs over UDP and \
                                     survives sleep, roaming and changing networks; needs \
                                     mosh-server on the host. \
                                     SFTP file transfer only: logs in without asking for a shell, \
                                     for accounts that can only move files (ForceCommand \
                                     internal-sftp, chrooted upload users). File transfer opens \
                                     on the host. SSH tunnels only: logs in and runs the \
                                     forwards below, with no shell (ssh -N); Port forwards shows \
                                     them. Local shell: a terminal on this computer, your login \
                                     shell or a program you name. Serial console: a terminal on a COM port or \
                                     /dev/tty device of this computer. Telnet: for old network \
                                     gear and console servers; not encrypted. Remote desktop \
                                     (RDP) and VNC desktop: the desktop in a tab, directly or \
                                     through the jump hosts' SSH connection.",
                        );
                        {
                            use fero_core::config::Kind;
                            egui::ComboBox::from_id_salt("profile-kind")
                                .selected_text(kind_label(self.profile.kind))
                                .show_ui(ui, |ui| {
                                    let before = self.profile.kind;
                                    for k in [
                                        Kind::Terminal,
                                        Kind::Local,
                                        Kind::Mosh,
                                        Kind::Sftp,
                                        Kind::Tunnels,
                                        Kind::Rdp,
                                        Kind::Vnc,
                                        Kind::Serial,
                                        Kind::Telnet,
                                    ] {
                                        ui.selectable_value(&mut self.profile.kind, k, kind_label(k));
                                    }
                                    // The usual port follows the type, unless
                                    // another port was typed.
                                    let after = self.profile.kind;
                                    if before != after
                                        && !matches!(after, Kind::Serial | Kind::Local)
                                        && self.port.trim() == before.default_port().to_string()
                                    {
                                        self.port = after.default_port().to_string();
                                    }
                                })
;
                        }
                        ui.end_row();
                        if self.profile.kind == fero_core::config::Kind::Serial {
                            self.serial_rows(ui);
                            return;
                        }
                        if self.profile.kind == fero_core::config::Kind::Local {
                            ui.label("Program").on_hover_text(
                                "A command line the shell runs (wsl -d Ubuntu, htop, python3); \
                                 empty for your login shell",
                            );
                            ui.add(wide(&mut self.profile.host, "empty: your login shell"));
                            ui.end_row();
                            return;
                        }
                        ui.label("Host");
                        ui.add(wide(&mut self.profile.host, "server.example.org"));
                        ui.end_row();
                        ui.label("Port");
                        ui.add(egui::TextEdit::singleline(&mut self.port).desired_width(80.0));
                        ui.end_row();
                        if self.profile.kind == fero_core::config::Kind::Telnet
                            || self.profile.kind == fero_core::config::Kind::Vnc
                        {
                            return;
                        }
                        if self.profile.kind == fero_core::config::Kind::Rdp {
                            ui.label("User");
                            ui.add(wide(&mut self.profile.user, "asked for when empty"));
                            ui.end_row();
                            return;
                        }
                        ui.label("User");
                        ui.add(wide(&mut self.profile.user, ""));
                        ui.end_row();
                        ui.label("Authentication");
                        auth_editor(ui, &mut self.auth_kind, &mut self.key_path);
                        if matches!(self.auth_kind, 2 | 3) || !self.profile.password_command.is_empty() {
                            password_command_editor(ui, &mut self.profile.password_command);
                        }
                    });
                if self.profile.kind.is_desktop() {
                    self.desktop_options(ui, list);
                    return;
                }
                if !self.profile.kind.logs_in_with_ssh() {
                    self.direct_options(ui);
                    return;
                }
                let mosh = self.profile.kind == fero_core::config::Kind::Mosh;
                if mosh {
                    ui.horizontal(|ui| {
                        ui.label("Mosh server");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.profile.mosh_server)
                                .hint_text("mosh-server")
                                .desired_width(220.0),
                        );
                    });
                    ui.weak(
                        "SSH logs in and starts mosh-server; the terminal then runs over UDP \
                         (ports 60000-61000 on the host must be reachable). No SFTP, forwards \
                         or agent over Mosh.",
                    );
                }
                ui.weak("If this method fails and the server offers them, FeroShell asks for a one-time code or password next.");
                ui.collapsing("Advanced", |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Keepalive (seconds, 0 = off)");
                        ui.add(egui::TextEdit::singleline(&mut self.keepalive).desired_width(60.0));
                    });
                    ui.checkbox(
                        &mut self.profile.auto_reconnect,
                        "Reconnect automatically when the connection drops",
                    );
                    ui.weak("Not when the shell exits or the server ends the session. Drops are noticed through the keepalive.");
                    let terminal = self.profile.kind == fero_core::config::Kind::Terminal;
                    if terminal || mosh {
                        ui.checkbox(&mut self.profile.log_session, "Log this session")
                            .on_hover_text("Write the terminal's output to a file from the moment it connects (Settings › Logging says where and how)");
                    }
                    ui.checkbox(
                        &mut self.profile.allow_rsa_sha2,
                        "Allow RSA keys (rsa-sha2-256/512)",
                    );
                    ui.weak("Only for older servers that have no Ed25519 or ECDSA key. ssh-rsa with SHA-1 is never used.");
                    ui.checkbox(
                        &mut self.profile.legacy_algorithms,
                        "Allow older algorithms (ECDH over NIST curves, DH groups, AES-CTR)",
                    )
                    .on_hover_text(
                        "For switches and appliances with nothing newer. Offered after the \
                         modern ones; the status bar says when they are used. Never SHA-1, CBC \
                         or DSA.",
                    );
                    if terminal {
                    ui.checkbox(
                        &mut self.profile.forward_x11,
                        "Forward X11 (X programs there show on this display)",
                    )
                    .on_hover_text(
                        "Like ssh -Y: X programs started on this host open windows here, and can \
                         see and type into other windows of this display. Needs a local X server \
                         (DISPLAY) and X11Forwarding on the server.",
                    );
                    }
                    ui.checkbox(
                        &mut self.profile.update_host_keys,
                        "Update known_hosts with the server's host keys",
                    )
                    .on_hover_text(
                        "Like UpdateHostKeys: after the login the server lists its host keys. New \
                         ones are saved once the server proves it holds them, and saved keys it \
                         no longer has are removed. Only for hosts saved on lines of their own.",
                    );
                    ui.horizontal(|ui| {
                        use fero_core::config::VerifyHostKeyDns as V;
                        ui.label("Check new host keys in DNS (SSHFP)");
                        egui::ComboBox::from_id_salt("verify_dns")
                            .selected_text(match self.profile.verify_host_key_dns {
                                V::Ask => "show",
                                V::Yes => "trust if DNSSEC",
                                _ => "no",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.profile.verify_host_key_dns, V::No, "no");
                                ui.selectable_value(&mut self.profile.verify_host_key_dns, V::Ask, "show");
                                ui.selectable_value(
                                    &mut self.profile.verify_host_key_dns,
                                    V::Yes,
                                    "trust if DNSSEC",
                                );
                            })
                            .response
                            .on_hover_text(
                                "Like VerifyHostKeyDNS. Show: what DNS says appears when you are \
                                 asked about an unknown key. Trust if DNSSEC: a key DNS lists, in \
                                 an answer your DNS server validated with DNSSEC, is accepted \
                                 without asking. Only use that with a validating resolver you \
                                 trust on a network path you trust.",
                            );
                    });
                    if terminal {
                    ui.checkbox(
                        &mut self.profile.forward_agent,
                        "Forward the SSH agent (asks before every signature)",
                    )
                    .on_hover_text(
                        "Programs on this host may use the keys in your agent (ssh-add) to log in \
                         elsewhere or sign git commits. FeroShell asks you each time, and never \
                         forwards key files.",
                    );
                    ui.horizontal(|ui| {
                        ui.label("tmux session");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.profile.tmux_session)
                                .hint_text("none")
                                .desired_width(140.0),
                        );
                    });
                    ui.weak("Attach to this tmux session (created if needed) on connect: its windows become tabs and its panes splits, and a reconnect reattaches. Needs tmux 3.0 or later on the server.");
                    }
                    ui.separator();
                    self.jump_editor(ui, list);
                    ui.separator();
                    self.proxy_editor(ui);
                    if !mosh {
                        ui.separator();
                        self.forward_editor(ui);
                    }
                    if self.auth_kind == 1
                        && !self.key_path.trim().is_empty()
                        && ui.button("Forget saved passphrase").clicked()
                    {
                        result = Some(EditorResult::ForgetPassphrase(self.key_path.trim().to_owned()));
                    }
                });
            });
            if let Some(e) = &self.error {
                ui.colored_label(crate::ui_colours::on(ui, WARN), e);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let save = ui.button("Save").clicked();
                let connect = ui.button("Save and connect").clicked();
                if save || connect {
                    // Check the route as it will be saved (loops, missing hops).
                    let checked = self.collect().and_then(|profile| {
                        let mut l = list.clone();
                        l.upsert(profile.clone());
                        l.jump_chain(&profile).map_err(|e| e.to_string())?;
                        Ok(profile)
                    });
                    match checked {
                        Ok(profile) => {
                            result = Some(EditorResult::Save {
                                profile: Box::new(profile),
                                connect,
                            });
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                if ui.button("Cancel").clicked() {
                    result = Some(EditorResult::Cancel);
                }
            });
        });
        if result.is_none() && modal.should_close() {
            result = Some(EditorResult::Cancel);
        }
        result
    }
}

/// Quick connect: `user@host[:port]`.
#[derive(Debug, Default)]
pub struct QuickConnect {
    destination: String,
    auth_kind: usize,
    key_path: String,
    save: bool,
    error: Option<String>,
    focused: bool,
}

/// What quick connect produced.
#[derive(Debug)]
pub enum QuickResult {
    /// Connect to this (and save it if `save`).
    Connect {
        /// The parsed destination.
        profile: Box<Profile>,
        /// Also add it to the saved sessions.
        save: bool,
    },
    /// Closed.
    Cancel,
}

impl QuickConnect {
    /// Show the dialog. `default_user` fills in a missing `user@`.
    pub fn show(&mut self, ctx: &egui::Context, default_user: &str) -> Option<QuickResult> {
        let mut result = None;
        let modal = egui::Modal::new(egui::Id::unique("quick-connect")).show(ctx, |ui| {
            ui.set_width(DIALOG_WIDTH);
            ui.heading("Connect to");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.destination)
                    .hint_text(format!("{default_user}@host:port, or sftp://host/folder"))
                    .desired_width(f32::INFINITY),
            );
            if !self.focused {
                r.request_focus();
                self.focused = true;
            }
            egui::Grid::new("quick-grid").num_columns(2).show(ui, |ui| {
                ui.label("Authentication");
                auth_editor(ui, &mut self.auth_kind, &mut self.key_path);
            });
            ui.checkbox(&mut self.save, "Add to saved sessions");
            if let Some(e) = &self.error {
                ui.colored_label(crate::ui_colours::on(ui, WARN), e);
            }
            let (ok, cancel) = buttons(ui, "Connect", !self.destination.trim().is_empty());
            if ok || (r.lost_focus() && enter_pressed(ui) && !self.destination.trim().is_empty()) {
                let text = self.destination.trim();
                // `sftp://user@host[:port][/folder]`: file transfer only,
                // named after the address (File transfer opens its folder).
                let sftp = text
                    .get(..7)
                    .is_some_and(|s| s.eq_ignore_ascii_case("sftp://"));
                let parsed = if sftp {
                    match crate::links::classify(text) {
                        Ok(crate::links::Target::Sftp(d)) => {
                            let mut p = Profile::parse_destination(&d.text(), default_user);
                            p.kind = fero_core::config::Kind::Sftp;
                            p.name = text.to_owned();
                            Ok(p)
                        }
                        Ok(_) => Err("not an sftp:// address".to_owned()),
                        Err(e) => Err(format!("not a valid sftp:// address: {e}")),
                    }
                } else {
                    let mut p = Profile::parse_destination(text, default_user);
                    p.name = p.destination();
                    Ok(p)
                };
                let checked = parsed.and_then(|mut p| {
                    p.auth = auth_from(self.auth_kind, &self.key_path);
                    p.validate().map(|()| p).map_err(|e| e.to_string())
                });
                match checked {
                    Ok(p) => {
                        result = Some(QuickResult::Connect {
                            profile: Box::new(p),
                            save: self.save,
                        });
                    }
                    Err(e) => self.error = Some(e),
                }
            } else if cancel {
                result = Some(QuickResult::Cancel);
            }
        });
        if result.is_none() && modal.should_close() {
            result = Some(QuickResult::Cancel);
        }
        result
    }
}

/// The editor's name for a connection's type.
fn kind_label(kind: fero_core::config::Kind) -> &'static str {
    match kind {
        fero_core::config::Kind::Sftp => "SFTP file transfer only",
        fero_core::config::Kind::Tunnels => "SSH tunnels only",
        fero_core::config::Kind::Local => "Local shell (this computer)",
        fero_core::config::Kind::Serial => "Serial console",
        fero_core::config::Kind::Telnet => "Telnet (not encrypted)",
        fero_core::config::Kind::Mosh => "Mosh terminal (SSH, then UDP)",
        fero_core::config::Kind::Rdp => "Remote desktop (RDP)",
        fero_core::config::Kind::Vnc => "VNC desktop",
        _ => "SSH terminal",
    }
}

impl Editor {
    /// A serial profile's rows: the port and the line.
    fn serial_rows(&mut self, ui: &mut egui::Ui) {
        use fero_core::serial::{FRAMINGS, Flow, SPEEDS};
        ui.label("Serial port");
        ui.horizontal(|ui| {
            let hint = if cfg!(windows) {
                "COM3"
            } else {
                "/dev/ttyUSB0"
            };
            ui.add(
                egui::TextEdit::singleline(&mut self.profile.host)
                    .hint_text(hint)
                    .desired_width(220.0),
            );
            let menu = egui::ComboBox::from_id_salt("serial-ports")
                .selected_text("found…")
                .show_ui(ui, |ui| {
                    let ports = self.ports.get_or_insert_with(feroshell_serial::list);
                    if ports.is_empty() {
                        ui.weak("no serial ports found");
                    }
                    for p in ports.clone() {
                        if ui.selectable_label(self.profile.host == p, &p).clicked() {
                            self.profile.host = p;
                        }
                    }
                });
            if menu.response.clicked() {
                // Plugged in since the last look.
                self.ports = None;
            }
        });
        ui.end_row();
        ui.label("Speed (bit/s)");
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.speed).desired_width(80.0));
            egui::ComboBox::from_id_salt("serial-speed")
                .selected_text("common…")
                .show_ui(ui, |ui| {
                    for s in SPEEDS {
                        let s = s.to_string();
                        if ui.selectable_label(self.speed.trim() == s, &s).clicked() {
                            self.speed = s;
                        }
                    }
                });
        });
        ui.end_row();
        ui.label("Data, parity, stop");
        let framing = self.profile.serial.framing();
        egui::ComboBox::from_id_salt("serial-framing")
            .selected_text(&framing)
            .show_ui(ui, |ui| {
                for f in FRAMINGS {
                    if ui.selectable_label(framing == f, f).clicked() {
                        self.profile.serial.set_framing(f);
                    }
                }
            });
        ui.end_row();
        ui.label("Flow control");
        egui::ComboBox::from_id_salt("serial-flow")
            .selected_text(self.profile.serial.flow.label())
            .show_ui(ui, |ui| {
                for f in Flow::ALL {
                    ui.selectable_value(&mut self.profile.serial.flow, f, f.label());
                }
            });
        ui.end_row();
    }

    /// The options of a remote desktop: the jump hosts it goes through.
    fn desktop_options(&mut self, ui: &mut egui::Ui, list: &ProfileList) {
        let vnc = self.profile.kind == fero_core::config::Kind::Vnc;
        if self.profile.jump.is_empty() {
            ui.weak(
                "Host and port as this computer reaches them. Or add a jump host below: the \
                 desktop is then reached through its SSH connection (host and port as the \
                 last jump host reaches them; localhost is that host itself), and nothing \
                 crosses the network unencrypted.",
            );
            if vnc {
                ui.colored_label(
                    crate::ui_colours::on(ui, WARN),
                    "VNC is not encrypted: without a jump host, the picture and what you type \
                     can be read on the network.",
                );
            }
        } else {
            ui.weak(
                "Host and port as the last jump host reaches them (localhost: that host \
                 itself). The desktop's traffic goes through the SSH connection.",
            );
        }
        ui.weak(if vnc {
            "The VNC password is asked for in the tab when the server wants one."
        } else {
            "The password is asked for in the tab. The server's certificate is remembered \
             the first time; a different one later is refused."
        });
        ui.collapsing("Jump hosts", |ui| self.jump_editor(ui, list));
    }

    /// The options of a serial console or Telnet.
    fn direct_options(&mut self, ui: &mut egui::Ui) {
        if self.profile.kind == fero_core::config::Kind::Telnet {
            ui.colored_label(
                crate::ui_colours::on(ui, WARN),
                "Telnet is not encrypted: what you type, passwords too, can be read on the \
                 network. Use SSH where the device has it.",
            );
            ui.checkbox(
                &mut self.profile.auto_reconnect,
                "Reconnect automatically when the connection drops",
            );
        } else if self.profile.kind == fero_core::config::Kind::Local {
            ui.weak(
                "Runs on this computer as you, not in a sandbox: there is no connection. \
                 No ~ escapes here.",
            );
        } else {
            ui.weak(
                "Most switches, routers and boards use 9600 or 115200, 8N1, no flow control. \
                 ~B sends a break (on Telnet too).",
            );
        }
        ui.checkbox(&mut self.profile.log_session, "Log this session")
            .on_hover_text("Write the terminal's output to a file from the moment it connects (Settings › Logging says where and how)");
    }
}

/// A yes/no question. Returns `Some(true)` for the confirm button.
pub fn confirm(ctx: &egui::Context, id: &str, title: &str, text: &str, yes: &str) -> Option<bool> {
    let mut result = None;
    let modal = egui::Modal::new(egui::Id::unique(("confirm", id))).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.heading(title);
        ui.label(text);
        let (ok, cancel) = buttons(ui, yes, true);
        if ok {
            result = Some(true);
        } else if cancel {
            result = Some(false);
        }
    });
    if result.is_none() && modal.should_close() {
        result = Some(false);
    }
    result
}

/// Keyboard shortcuts, for the help dialog: (keys, action). The commands
/// come from the key table (as the menus and the palette show them), then
/// the keys that are not commands.
#[must_use]
pub fn shortcut_list(keymap: &crate::keys::Keymap) -> Vec<(String, String)> {
    let mac = keymap.mac();
    let mut out: Vec<(String, String)> = crate::keys::Command::ALL
        .iter()
        .filter(|c| !keymap.chords(**c).is_empty())
        .map(|c| (keymap.labels(*c), c.info().title.to_owned()))
        .collect();
    let fixed = [
        (
            if mac { "⌘+wheel" } else { "Ctrl+wheel" },
            "Font size of the terminal under the pointer",
        ),
        ("Shift+PageUp / PageDown", "Scroll back / forward"),
        (
            "Enter / Shift+Enter / Esc",
            "In the find bar: older match / newer match / close",
        ),
        (
            "Shift+drag, Shift+right-click",
            "Select or open the menu while an app uses the mouse",
        ),
    ];
    out.extend(
        fixed
            .iter()
            .map(|(k, w)| ((*k).to_owned(), (*w).to_owned())),
    );
    out
}

/// Show something until the user closes it.
pub fn info(ctx: &egui::Context, id: &str, content: impl FnOnce(&mut egui::Ui)) -> bool {
    let mut close = false;
    let modal = egui::Modal::new(egui::Id::unique(("info", id))).show(ctx, |ui| {
        ui.set_width(DIALOG_WIDTH);
        content(ui);
        ui.add_space(8.0);
        close = ui.button("Close").clicked();
    });
    close || modal.should_close()
}

/// `text` cut to `max` characters, with an ellipsis when cut.
#[must_use]
pub fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut s: String = text.chars().take(max.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

/// Says where an allowed command line is remembered; the allow button.
fn remembered_label(ui: &mut egui::Ui, kept: bool, file: &str) -> &'static str {
    if kept {
        ui.weak(format!("Allowed lines are remembered in {file}."));
        "Run it now and from now on"
    } else {
        ui.weak("Portable FeroShell remembers this only until it quits.");
        "Run it"
    }
}
