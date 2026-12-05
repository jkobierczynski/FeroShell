// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session › Remote desktop (phase 24b, FeroSSH's): a VNC or RDP desktop
//! in a tab of its own, reached through a tunnel on the SSH connection of
//! the pane it was opened from.
//!
//! Until the picture is up the tab is a text tab: what the viewer has to
//! say, and the user name and password prompts, which take what is typed
//! there (the password is not echoed). Once it is up the picture takes
//! the pane, scaled to fit, with the keyboard, the mouse and the
//! clipboard (Ctrl+V gives the desktop this PC's clipboard and pastes it;
//! what is copied there lands on this PC's clipboard).

use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::Zeroizing;

use super::{App, Tab};
use crate::desktop::keys::{self, PcKey};
use crate::desktop::{self, Desktop, Protocol, Session, Tunnel, Update};
use crate::session::{SessionHandle, Status, TextKeys};

/// How long a pane's size has to stay put before the desktop is asked
/// for it, so a dragged divider does not resize it at every step.
const RESIZE_AFTER: Duration = Duration::from_millis(400);

/// A remote desktop tab.
pub(super) struct DesktopTab {
    /// What is typed while it is a text tab (the prompts).
    keys: TextKeys,
    /// The session, once its tunnel and viewer are up.
    desktop: Option<Desktop>,
    /// Starting: the tunnel and the viewer, on a thread of its own.
    starting: Option<mpsc::Receiver<Result<Desktop, String>>>,
    /// The picture as a texture, and its size.
    texture: Option<(egui::TextureHandle, [usize; 2])>,
    /// Modifiers the desktop has down.
    held: [bool; 4],
    /// The pane had the keyboard last frame.
    had_keyboard: bool,
    /// A pane size waiting to settle before the desktop gets it.
    size: Option<((u16, u16), Instant)>,
    /// What the tab says it is (`RDP on host:port via jump`).
    pub(super) label: String,
    /// A saved desktop waiting for the connection under it: what to
    /// start once it is up.
    pending: Option<Pending>,
    /// A remote app: the end of its agent's error output, said when it
    /// ends.
    stderr: Option<Arc<Mutex<Vec<u8>>>>,
}

/// A saved desktop's start, held until its connection is up.
struct Pending {
    start: Session,
    host: String,
    port: u16,
}

impl std::fmt::Debug for DesktopTab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopTab")
            .field("label", &self.label)
            .field("desktop", &self.desktop)
            .field("pending", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

/// Session › Remote desktop › Open …: the dialog's fields.
#[derive(Debug)]
pub(super) struct DesktopAsk {
    /// The pane whose connection the tunnel goes through.
    from: u64,
    protocol: Protocol,
    host: String,
    port: String,
    user: String,
    /// A remote app: the command line to run on the host.
    program: String,
}

impl DesktopTab {
    /// Whether the picture is up (the pane shows it, not the text).
    pub(super) fn running(&self) -> bool {
        self.desktop.as_ref().is_some_and(Desktop::running)
    }

    /// Presses or lets go of the modifiers so the desktop has those of
    /// `m` down.
    fn sync_modifiers(&mut self, m: egui::Modifiers) {
        let Some(d) = self.desktop.as_mut() else {
            return;
        };
        let want = [m.shift, m.ctrl, m.alt, m.mac_cmd];
        for ((key, held), want) in keys::MODIFIERS.iter().zip(&mut self.held).zip(want) {
            if *held != want {
                *held = want;
                d.key(key.vk, key.extended, key.scan, want);
            }
        }
    }

    /// A key pressed and let go, typed as its character too where the
    /// desktop wants that (VNC).
    fn tap(&mut self, key: PcKey, c: Option<char>) {
        let Some(d) = self.desktop.as_mut() else {
            return;
        };
        let took = d.key(key.vk, key.extended, key.scan, true);
        if !took && let Some(c) = c {
            d.char(c);
        }
        d.key(key.vk, key.extended, key.scan, false);
    }

    /// Draws the picture in `area` and gives the desktop this frame's
    /// keys and mouse; `keyboard`: the pane has the keyboard.
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        area: egui::Rect,
        keyboard: bool,
    ) -> crate::view::ViewOutput {
        let ctx = ui.ctx().clone();
        let mut out = crate::view::ViewOutput::default();
        let response = ui.allocate_rect(area, egui::Sense::click_and_drag());
        if response.clicked() || response.drag_started() {
            response.request_focus();
            out.clicked = true;
        }
        let keyboard = keyboard || response.has_focus();
        if keyboard {
            response.request_focus();
            // Tab, the arrows and Escape go to the desktop, not to egui's
            // focus moves.
            ctx.memory_mut(|m| {
                m.set_focus_lock_filter(
                    response.id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
        }
        // The pane's size in pixels, which a server that can takes.
        let ppp = ctx.pixels_per_point();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let px = (
            (area.width() * ppp).round().clamp(64.0, 8192.0) as u16,
            (area.height() * ppp).round().clamp(64.0, 8192.0) as u16,
        );
        if self.size.map(|(s, _)| s) != Some(px) {
            self.size = Some((px, Instant::now()));
        }
        self.paint(ui, area);
        let rect = (area.left(), area.top(), area.right(), area.bottom());
        if self.had_keyboard && !keyboard {
            if let Some(d) = self.desktop.as_mut() {
                d.focus_lost();
            }
            self.held = [false; 4];
        }
        self.had_keyboard = keyboard;
        let (events, mods) = ctx.input(|i| (i.events.clone(), i.modifiers));
        let hover = |p: egui::Pos2| area.contains(p);
        let rdp = self
            .desktop
            .as_ref()
            .is_some_and(|d| d.protocol() == Protocol::Rdp);
        for ev in events {
            match ev {
                egui::Event::PointerMoved(p) if hover(p) => {
                    if let Some(d) = self.desktop.as_mut() {
                        d.mouse(rect, p.x, p.y, None);
                    }
                }
                egui::Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } if hover(pos) || !pressed => {
                    let bit = match button {
                        egui::PointerButton::Primary => 1,
                        egui::PointerButton::Middle => 2,
                        egui::PointerButton::Secondary => 4,
                        _ => continue,
                    };
                    if let Some(d) = self.desktop.as_mut() {
                        d.mouse(rect, pos.x, pos.y, Some((bit, pressed)));
                    }
                }
                egui::Event::MouseWheel { delta, unit, .. } => {
                    let Some(p) = ctx.input(|i| i.pointer.hover_pos()).filter(|p| hover(*p)) else {
                        continue;
                    };
                    let lines = match unit {
                        egui::MouseWheelUnit::Point => delta.y / 40.0,
                        egui::MouseWheelUnit::Line => delta.y,
                        egui::MouseWheelUnit::Page => delta.y * 3.0,
                    };
                    #[allow(clippy::cast_possible_truncation)]
                    let notches = lines.round().clamp(-10.0, 10.0) as i32;
                    if let Some(d) = self.desktop.as_mut() {
                        d.wheel(rect, p.x, p.y, notches);
                    }
                }
                _ if !keyboard => {}
                egui::Event::Key {
                    key,
                    physical_key,
                    pressed,
                    modifiers,
                    ..
                } => {
                    self.sync_modifiers(modifiers);
                    let place = physical_key.unwrap_or(key);
                    let Some(pc) = keys::pc_key(place) else {
                        continue;
                    };
                    let Some(d) = self.desktop.as_mut() else {
                        continue;
                    };
                    let took = d.key(pc.vk, pc.extended, pc.scan, pressed);
                    // VNC: Ctrl or Alt with a letter types no text in
                    // egui; the letter goes as a character with the
                    // modifier held.
                    if pressed && !took && !rdp && modifiers.ctrl != modifiers.alt {
                        let c = if modifiers.ctrl {
                            keys::ctrl_char(place)
                        } else {
                            let name = place.name();
                            let c = name.chars().next().filter(|_| name.len() == 1);
                            c.map(|c| {
                                if modifiers.shift {
                                    c
                                } else {
                                    c.to_ascii_lowercase()
                                }
                            })
                        };
                        if let Some(c) = c {
                            d.char(c);
                        }
                    }
                }
                egui::Event::Text(t) | egui::Event::Ime(egui::ImeEvent::Commit(t))
                    if !rdp && mods.ctrl == mods.alt =>
                {
                    if let Some(d) = self.desktop.as_mut() {
                        for c in t.chars() {
                            d.char(c);
                        }
                    }
                }
                // egui turns these shortcuts into clipboard events: they
                // go to the desktop as the keys they were.
                egui::Event::Copy => self.tap(
                    keys::pc_key(egui::Key::C).unwrap_or(keys::CTRL),
                    Some('\u{3}'),
                ),
                egui::Event::Cut => self.tap(
                    keys::pc_key(egui::Key::X).unwrap_or(keys::CTRL),
                    Some('\u{18}'),
                ),
                egui::Event::Paste(text) => {
                    if let Some(d) = self.desktop.as_mut() {
                        d.offer_clipboard(&text);
                    }
                    if mods.shift && !mods.ctrl {
                        // Shift+Insert.
                        if let Some(ins) = keys::pc_key(egui::Key::Insert) {
                            self.tap(ins, None);
                        }
                    } else {
                        self.tap(
                            keys::pc_key(egui::Key::V).unwrap_or(keys::CTRL),
                            Some('\u{16}'),
                        );
                    }
                }
                _ => {}
            }
        }
        if keyboard {
            // A modifier alone makes no key event in egui.
            self.sync_modifiers(mods);
        }
        out
    }

    /// The picture, scaled to fit `area` on black.
    fn paint(&mut self, ui: &egui::Ui, area: egui::Rect) {
        let painter = ui.painter_at(area);
        painter.rect_filled(area, 0.0, egui::Color32::BLACK);
        let Some(d) = self.desktop.as_mut() else {
            return;
        };
        let Some(image) = d.image() else {
            return;
        };
        let (w, h) = (image.width as usize, image.height as usize);
        let full = self.texture.as_ref().is_none_or(|(_, s)| *s != [w, h]);
        let rgb = |p: &u32| {
            let [_, r, g, b] = p.to_be_bytes();
            egui::Color32::from_rgb(r, g, b)
        };
        if full {
            let pixels = image.pixels.iter().map(rgb).collect();
            let img = egui::ColorImage::new([w, h], pixels);
            match &mut self.texture {
                Some((tex, size)) => {
                    tex.set(img, egui::TextureOptions::LINEAR);
                    *size = [w, h];
                }
                None => {
                    let tex =
                        ui.ctx()
                            .load_texture("remote-desktop", img, egui::TextureOptions::LINEAR);
                    self.texture = Some((tex, [w, h]));
                }
            }
        } else if let (Some((l, t, r, b)), Some((tex, _))) = (image.dirty, &mut self.texture) {
            let (l, t, r, b) = (
                l as usize,
                t as usize,
                (r as usize).min(w),
                (b as usize).min(h),
            );
            if r > l && b > t {
                let mut part = Vec::with_capacity((r - l) * (b - t));
                for y in t..b {
                    if let Some(row) = image.pixels.get(y * w + l..y * w + r) {
                        part.extend(row.iter().map(rgb));
                    }
                }
                if part.len() == (r - l) * (b - t) {
                    tex.set_partial(
                        [l, t],
                        egui::ColorImage::new([r - l, b - t], part),
                        egui::TextureOptions::LINEAR,
                    );
                }
            }
        }
        d.drawn();
        if let Some((tex, _)) = &self.texture {
            #[allow(clippy::cast_possible_truncation)]
            let (l, t, r, b) = desktop::fit(
                (area.left(), area.top(), area.right(), area.bottom()),
                w as u32,
                h as u32,
            );
            painter.image(
                tex.id(),
                egui::Rect::from_min_max(egui::pos2(l, t), egui::pos2(r, b)),
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
        }
    }
}

/// Text into a desktop tab's terminal, after what is there.
fn say(session: &SessionHandle, text: &str) {
    let mut term = session.terminal();
    term.advance(text.replace('\n', "\r\n").as_bytes());
    term.scroll_to_bottom();
}

/// Opens the tunnel to `host:port` on `session` and starts the viewer
/// on it, on a thread of its own; the desktop, or why not, comes back.
fn start_desktop(
    ctx: &egui::Context,
    runtime: &tokio::runtime::Runtime,
    session: &SessionHandle,
    start: Session,
    host: &str,
    port: u16,
) -> std::io::Result<mpsc::Receiver<Result<Desktop, String>>> {
    let tunnel = session.open_tunnel(host, port);
    let rt = runtime.handle().clone();
    let notify = ctx.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("desktop-start".into())
        .spawn(move || {
            let r = (|| {
                let stream = rt
                    .block_on(tunnel)
                    .map_err(|_| "the connection closed".to_owned())?
                    .map_err(|e| format!("could not reach it: {e}"))?;
                let tunnel = Tunnel::from_async(stream, &rt);
                let close = std::sync::Arc::clone(&tunnel.close);
                let viewer = desktop::start_viewer(&rt).map_err(|e| {
                    close();
                    e.to_string()
                })?;
                let wake = notify.clone();
                Desktop::start(tunnel, start, viewer, move || wake.request_repaint())
                    .map_err(|e| e.to_string())
            })();
            let _ = tx.send(r);
            notify.request_repaint();
        })?;
    Ok(rx)
}

/// Opens an exec channel for FeroStream's agent on `session` and starts
/// the viewer on it, as [`start_desktop`] does for a desktop.
fn start_app(
    ctx: &egui::Context,
    runtime: &tokio::runtime::Runtime,
    session: &SessionHandle,
    start: Session,
    command: String,
    stderr: &Arc<Mutex<Vec<u8>>>,
) -> std::io::Result<mpsc::Receiver<Result<Desktop, String>>> {
    let channel = session.open_exec(command);
    let rt = runtime.handle().clone();
    let notify = ctx.clone();
    let stderr = Arc::clone(stderr);
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("app-start".into())
        .spawn(move || {
            let r = (|| {
                let channel = rt
                    .block_on(channel)
                    .map_err(|_| "the connection closed".to_owned())?
                    .map_err(|e| format!("could not run the agent: {e}"))?;
                let tunnel = Tunnel::from_channel(channel, &rt, stderr);
                let close = Arc::clone(&tunnel.close);
                let viewer = desktop::start_viewer(&rt).map_err(|e| {
                    close();
                    e.to_string()
                })?;
                let wake = notify.clone();
                Desktop::start(tunnel, start, viewer, move || wake.request_repaint())
                    .map_err(|e| e.to_string())
            })();
            let _ = tx.send(r);
            notify.request_repaint();
        })?;
    Ok(rx)
}

/// A remote app's command line as words: split at spaces, `"..."` and
/// `'...'` keeping spaces in a word. `None` when empty, unbalanced, or
/// beyond what FeroStream takes.
fn split_program(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for c in line.chars() {
        match (quote, c) {
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if started {
        words.push(word);
    }
    let fits = !words.is_empty()
        && words.len() <= feroshell_viewer_proto::pipe::MAX_ARGS
        && words.iter().all(|w| !w.contains('\0'));
    fits.then_some(words)
}

/// The desktop part of a saved RDP or VNC profile's tab, `session`
/// being the connection under it: started once that is up.
pub(super) fn saved_desktop(
    profile: &fero_core::config::Profile,
    session: &SessionHandle,
    config_dir: &std::path::Path,
    list: &fero_core::config::ProfileList,
) -> DesktopTab {
    use fero_core::config::{JumpHost, Kind};
    let protocol = if profile.kind == Kind::Rdp {
        Protocol::Rdp
    } else {
        Protocol::Vnc
    };
    let host = profile.host.trim().to_owned();
    let port = profile.port;
    let via = profile.jump.last().map(|j| match j {
        JumpHost::Destination(d) => d.clone(),
        JumpHost::Profile(id) => list.get(id).map_or_else(|| id.clone(), |p| p.name.clone()),
        _ => "a jump host".to_owned(),
    });
    let kind = if protocol == Protocol::Rdp {
        "RDP"
    } else {
        "VNC"
    };
    let label = match &via {
        Some(v) => format!("{kind} on {host}:{port} via {v}"),
        None => format!("{kind} on {host}:{port}"),
    };
    say(
        session,
        &format!("\x1b[0;90mOpening the remote desktop: {label}…\x1b[0m\n"),
    );
    let pins = (protocol == Protocol::Rdp).then(|| desktop::PinStore {
        path: config_dir.join("rdp_pins"),
        key: desktop::pin_key(via.as_deref().unwrap_or("direct"), 0, &host, port),
    });
    let start = Session {
        protocol,
        width: 1280,
        height: 800,
        layout: 0x409,
        user: profile.user.trim().to_owned(),
        password: None,
        fixed: false,
        // A security rule may keep the host off this clipboard.
        clipboard: (true, !session.limits().no_clipboard),
        pins,
        program: Vec::new(),
        agents: Vec::new(),
    };
    DesktopTab {
        keys: session.desktop_keys(),
        desktop: None,
        starting: None,
        texture: None,
        held: [false; 4],
        had_keyboard: false,
        size: None,
        label,
        pending: Some(Pending { start, host, port }),
        stderr: None,
    }
}

impl App {
    /// Session › Remote desktop › Open …: asks where the desktop is, as
    /// the SSH server of the active pane reaches it.
    pub(super) fn ask_desktop(&mut self, protocol: Protocol) {
        let Some(t) = self.tabs.get(self.active) else {
            return;
        };
        if t.local() || !matches!(t.session.status(), Status::Connected(_)) {
            self.toast("Open a remote desktop from a pane connected over SSH");
            return;
        }
        self.desktop_ask = Some(DesktopAsk {
            from: t.id,
            protocol,
            host: "localhost".into(),
            port: match protocol {
                Protocol::Rdp => "3389",
                Protocol::Vnc | Protocol::Stream => "5900",
            }
            .into(),
            user: t.profile.user.clone(),
            program: "xterm".into(),
        });
    }

    /// The Open remote desktop dialog, while it is up.
    pub(super) fn desktop_dialog(&mut self, ctx: &egui::Context) {
        let Some(ask) = &mut self.desktop_ask else {
            return;
        };
        let mut done = None;
        let modal = egui::Modal::new(egui::Id::unique("open-desktop")).show(ctx, |ui| {
            ui.set_width(400.0);
            let app = ask.protocol == Protocol::Stream;
            ui.heading(if app {
                "Run remote app"
            } else {
                "Open remote desktop"
            });
            ui.weak(if app {
                "A program on this pane's SSH server, on a private X display there \
                 (FeroStream): its windows show in a tab here. The agent is copied \
                 to ~/.local/bin on the host when it is not there."
            } else {
                "Through this pane's SSH connection: the desktop server as the SSH \
                 server reaches it. Nothing listens on this PC."
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut ask.protocol, Protocol::Rdp, "RDP");
                ui.selectable_value(&mut ask.protocol, Protocol::Vnc, "VNC");
                ui.selectable_value(&mut ask.protocol, Protocol::Stream, "App");
            });
            egui::Grid::new("open-desktop-grid")
                .num_columns(2)
                .show(ui, |ui| {
                    if ask.protocol == Protocol::Stream {
                        ui.label("Program");
                        ui.add(egui::TextEdit::singleline(&mut ask.program).desired_width(260.0));
                        ui.end_row();
                        return;
                    }
                    ui.label("Host");
                    ui.add(egui::TextEdit::singleline(&mut ask.host).desired_width(260.0));
                    ui.end_row();
                    ui.label("Port");
                    ui.add(egui::TextEdit::singleline(&mut ask.port).desired_width(80.0));
                    ui.end_row();
                    if ask.protocol == Protocol::Rdp {
                        ui.label("User");
                        ui.add(egui::TextEdit::singleline(&mut ask.user).desired_width(260.0));
                        ui.end_row();
                    }
                });
            let port = ask.port.trim().parse::<u16>().ok().filter(|p| *p > 0);
            let ok = if ask.protocol == Protocol::Stream {
                split_program(&ask.program).is_some()
            } else {
                port.is_some() && !ask.host.trim().is_empty()
            };
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new("Open")).clicked() || (ok && enter) {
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
        match done {
            Some(true) => {
                if let Some(ask) = self.desktop_ask.take() {
                    if ask.protocol == Protocol::Stream {
                        if let Some(argv) = split_program(&ask.program) {
                            self.open_app(ctx, ask.from, argv);
                        }
                        return;
                    }
                    let port = ask.port.trim().parse().unwrap_or(0);
                    self.open_desktop(
                        ctx,
                        ask.from,
                        ask.protocol,
                        ask.host.trim(),
                        port,
                        &ask.user,
                    );
                }
            }
            Some(false) => self.desktop_ask = None,
            None => {}
        }
    }

    /// Opens a desktop tab for `host:port` (as pane `from`'s SSH server
    /// reaches it).
    fn open_desktop(
        &mut self,
        ctx: &egui::Context,
        from: u64,
        protocol: Protocol,
        host: &str,
        port: u16,
        user: &str,
    ) {
        let Some(i) = self.tab_index(from) else {
            return;
        };
        let t = &self.tabs[i];
        let via = t.profile.destination();
        let kind = match protocol {
            Protocol::Rdp => "RDP",
            Protocol::Vnc => "VNC",
            Protocol::Stream => "App",
        };
        let label = format!("{kind} on {host}:{port} via {via}");
        let title = if matches!(host, "localhost" | "127.0.0.1" | "::1") {
            format!("{kind} {}", t.profile.host)
        } else {
            format!("{kind} {host}")
        };
        let wake = ctx.clone();
        let (session, keys) = SessionHandle::text(
            &title,
            &label,
            fero_core::term::TerminalSettings::default(),
            80,
            24,
            move || wake.request_repaint(),
        );
        say(
            &session,
            &format!("\x1b[0;90mOpening the remote desktop: {label}…\x1b[0m\n"),
        );
        let pins = (protocol == Protocol::Rdp).then(|| desktop::PinStore {
            path: self.paths.config_dir.join("rdp_pins"),
            key: desktop::pin_key(&t.profile.host, t.profile.port, host, port),
        });
        let start = Session {
            protocol,
            width: 1280,
            height: 800,
            layout: 0x409,
            user: user.to_owned(),
            password: None,
            fixed: false,
            clipboard: (true, !t.session.limits().no_clipboard),
            pins,
            program: Vec::new(),
            agents: Vec::new(),
        };
        let rx = match start_desktop(ctx, &self.runtime, &t.session, start, host, port) {
            Ok(rx) => rx,
            Err(e) => {
                self.toast(format!("Could not open the remote desktop: {e}"));
                return;
            }
        };
        self.push_desktop_tab(i, session, keys, title, label, rx, None);
    }

    /// Adds a desktop tab next to pane `i`'s, its connection's settings
    /// kept, and shows it.
    #[allow(clippy::too_many_arguments)]
    fn push_desktop_tab(
        &mut self,
        i: usize,
        session: SessionHandle,
        keys: TextKeys,
        title: String,
        label: String,
        rx: mpsc::Receiver<Result<Desktop, String>>,
        stderr: Option<Arc<Mutex<Vec<u8>>>>,
    ) {
        let t = &self.tabs[i];
        let mut profile = t.profile.clone();
        profile.auto_reconnect = false;
        let (font_size, theme, font) = (t.font_size, t.theme.clone(), t.font.clone());
        let new_id = self.next_tab_id;
        self.next_tab_id += 1;
        let tab = Tab {
            id: new_id,
            profile,
            session,
            view: crate::view::TerminalView::default(),
            prompt: crate::dialogs::PromptState::default(),
            activity: false,
            notice: None,
            notified_at: None,
            attn: crate::attention::Attention::default(),
            tmux: super::TmuxTab::default(),
            generation: 0,
            retry: None,
            group: new_id,
            no_broadcast: true,
            font_size,
            theme,
            font,
            playback: None,
            diff: None,
            desktop: Some(Box::new(DesktopTab {
                keys,
                desktop: None,
                starting: Some(rx),
                texture: None,
                held: [false; 4],
                had_keyboard: false,
                size: None,
                label,
                pending: None,
                stderr,
            })),
            find: None,
            name: Some(title),
            connlog: super::TabLog::default(),
            hidden_from: None,
            no_wrap: false,
        };
        self.layouts
            .insert(tab.group, super::Layout::single(tab.id));
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    /// Runs `argv` as a remote app on pane `from`'s SSH server.
    fn open_app(&mut self, ctx: &egui::Context, from: u64, argv: Vec<String>) {
        let Some(i) = self.tab_index(from) else {
            return;
        };
        let t = &self.tabs[i];
        let via = t.profile.destination();
        let shown = argv.join(" ");
        let label = format!("App {shown} on {via}");
        let name = argv
            .first()
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or("app")
            .to_owned();
        let title = format!("{name} {}", t.profile.host);
        let wake = ctx.clone();
        let (session, keys) = SessionHandle::text(
            &title,
            &label,
            fero_core::term::TerminalSettings::default(),
            80,
            24,
            move || wake.request_repaint(),
        );
        say(
            &session,
            &format!("\x1b[0;90mStarting the remote app: {label}…\x1b[0m\n"),
        );
        let agents = desktop::agent_files();
        if agents.is_empty() {
            say(
                &session,
                "\x1b[0;90mNo FeroStream agent next to FeroShell: the host's own \
                 ferostream-agent is used.\x1b[0m\n",
            );
        }
        let command = desktop::agent_command(&agents);
        let start = Session {
            protocol: Protocol::Stream,
            width: 1280,
            height: 800,
            layout: 0x409,
            user: String::new(),
            password: None,
            fixed: false,
            clipboard: (true, !t.session.limits().no_clipboard),
            pins: None,
            program: argv,
            agents,
        };
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let rx = match start_app(ctx, &self.runtime, &t.session, start, command, &stderr) {
            Ok(rx) => rx,
            Err(e) => {
                self.toast(format!("Could not start the remote app: {e}"));
                return;
            }
        };
        self.push_desktop_tab(i, session, keys, title, label, rx, Some(stderr));
    }

    /// Each frame: desktops that finished starting, what they have to
    /// say, the prompts' typing and settled pane sizes.
    pub(super) fn desktop_tabs_tick(&mut self, ctx: &egui::Context) {
        let mut toasts = Vec::new();
        for t in &mut self.tabs {
            let Some(dt) = t.desktop.as_mut() else {
                continue;
            };
            // A saved desktop: its connection is up, start it.
            if matches!(t.session.status(), Status::Connected(_))
                && let Some(p) = dt.pending.take()
            {
                match start_desktop(ctx, &self.runtime, &t.session, p.start, &p.host, p.port) {
                    Ok(rx) => dt.starting = Some(rx),
                    Err(e) => toasts.push(format!("Could not open the remote desktop: {e}")),
                }
            }
            if let Some(rx) = &dt.starting {
                match rx.try_recv() {
                    Ok(Ok(d)) => {
                        dt.starting = None;
                        dt.desktop = Some(d);
                    }
                    Ok(Err(why)) => {
                        dt.starting = None;
                        say(
                            &t.session,
                            &format!("\x1b[0;31mThe remote desktop did not open: {why}\x1b[0m\n"),
                        );
                        t.session.set_text_status("Not open");
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => dt.starting = None,
                }
            }
            let typed = dt.keys.take();
            let Some(d) = dt.desktop.as_mut() else {
                continue;
            };
            // The prompts: what is typed in the text tab.
            for bytes in typed {
                let text = String::from_utf8_lossy(&bytes);
                for c in text.chars() {
                    let c = if c == '\u{7f}' { '\u{8}' } else { c };
                    if let Some(echo) = d.char(c) {
                        say(&t.session, &echo);
                    }
                }
                // What was typed is gone from the bytes too.
                drop(Zeroizing::new(bytes));
            }
            if let Some((size, at)) = dt.size
                && at.elapsed() >= RESIZE_AFTER
            {
                dt.size = None;
                d.resize(size.0, size.1);
            } else if dt.size.is_some() {
                ctx.request_repaint_after(RESIZE_AFTER);
            }
            for u in d.poll() {
                match u {
                    Update::Redraw => ctx.request_repaint(),
                    Update::Title(n) if !n.is_empty() => t.name = Some(n),
                    Update::Title(_) => {}
                    Update::Bell => t.activity = true,
                    Update::Ask(p) => say(&t.session, &p),
                    Update::Ended(why) => {
                        let errors = dt.stderr.as_ref().map(|e| {
                            String::from_utf8_lossy(
                                &e.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                            )
                            .trim()
                            .to_owned()
                        });
                        if let Some(e) = errors.filter(|e| !e.is_empty()) {
                            say(&t.session, &format!("\n\x1b[0;90m{e}\x1b[0m"));
                        }
                        say(&t.session, &format!("\n\x1b[0;31m{why}\x1b[0m\n"));
                        t.session.set_text_status("Ended");
                        dt.texture = None;
                    }
                    Update::Clipboard(text) => ctx.copy_text(text),
                    Update::Note(n) => {
                        say(&t.session, &format!("\x1b[0;33m{n}\x1b[0m\n"));
                        toasts.push(n);
                    }
                }
            }
            if d.running() {
                t.session.set_text_status(&dt.label);
            }
        }
        for n in toasts {
            self.toast(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::split_program;

    #[test]
    fn a_program_line_splits_into_words() {
        let s = |l: &str| split_program(l);
        assert_eq!(s("xterm -e top").unwrap(), ["xterm", "-e", "top"]);
        assert_eq!(
            s("  gimp  'a b.png' \"\"").unwrap(),
            ["gimp", "a b.png", ""]
        );
        assert_eq!(s("a\"b c\"d").unwrap(), ["ab cd"]);
        assert_eq!(s("   "), None);
        assert_eq!(s("xterm 'oops"), None);
    }
}
