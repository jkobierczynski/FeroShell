// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Phase 2 UI spike: one SSH terminal drawn with egui (eframe + glow).
//!
//! Everything that is not drawing or input lives in `feroshell-spike-common`,
//! shared with the (removed) gpui prototype.

use std::time::Instant;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, Event, FontId, Key as EKey, Modifiers, Pos2, Rect, Sense,
    Stroke, StrokeKind, Vec2, text::LayoutJob, text::TextFormat,
};
use feroshell_spike_common::input::{Key, Mods, encode_key, encode_paste, encode_text};
use feroshell_spike_common::render::{CURSOR, CursorKind, Frame, Rgb, TermMode, snapshot};
use feroshell_spike_common::selection::{GridPoint, Selection};
use feroshell_spike_common::{Config, SessionHandle, Status};

fn color(c: Rgb) -> Color32 {
    Color32::from_rgb(c.0, c.1, c.2)
}

struct App {
    config: Config,
    session: Option<SessionHandle>,
    font: FontId,
    selection: Option<Selection>,
    dragging: bool,
    title: String,
    scroll_acc: f32,
    frames: u64,
    started: Instant,
    stats: Option<Stats>,
}

/// `FEROSHELL_STATS=1`: print frames per second and bytes received, once a
/// second, to stderr (used for the heavy-output comparison).
struct Stats {
    since: Instant,
    frames: u64,
    bytes: u64,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, config: Config) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        install_font(&cc.egui_ctx, &config.font_family);
        let font = FontId::monospace(config.font_size);
        Self {
            config,
            session: None,
            font,
            selection: None,
            dragging: false,
            title: String::new(),
            scroll_acc: 0.0,
            frames: 0,
            started: Instant::now(),
            stats: std::env::var_os("FEROSHELL_STATS").map(|_| Stats {
                since: Instant::now(),
                frames: 0,
                bytes: 0,
            }),
        }
    }

    fn tick_stats(&mut self, ctx: &egui::Context) {
        let Some(st) = &mut self.stats else { return };
        st.frames += 1;
        let elapsed = st.since.elapsed().as_secs_f64();
        if elapsed >= 1.0 {
            let bytes = self
                .session
                .as_ref()
                .map_or(0, SessionHandle::bytes_received);
            #[allow(clippy::cast_precision_loss)]
            let (fps, mbps) = (
                st.frames as f64 / elapsed,
                (bytes - st.bytes) as f64 / elapsed / 1e6,
            );
            eprintln!("stats: fps={fps:.1} in={mbps:.2}MB/s total={bytes}");
            *st = Stats {
                since: Instant::now(),
                frames: 0,
                bytes,
            };
        }
        // Keep sampling while idle, so quiet seconds are reported too.
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }

    /// Cell size in points. The width is the font's exact advance (runs are
    /// laid out by egui, so a rounded width would drift along a line); the
    /// height is snapped to whole physical pixels.
    fn cell_size(&self, ctx: &egui::Context) -> Vec2 {
        let ppp = ctx.pixels_per_point();
        let (w, h) = ctx.fonts_mut(|f| (f.glyph_width(&self.font, 'M'), f.row_height(&self.font)));
        Vec2::new(w, (h * ppp).ceil() / ppp)
    }

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Session", |ui| {
                if ui.button("Copy selection").clicked() {
                    self.copy_selection(ui.ctx());
                    ui.close();
                }
                if ui.button("Quit").clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button("View", |ui| {
                if ui.button("Larger font").clicked() {
                    self.font.size += 1.0;
                }
                if ui.button("Smaller font").clicked() {
                    self.font.size = (self.font.size - 1.0).max(6.0);
                }
            });
            if let Some(s) = &self.session {
                let status = match s.status() {
                    Status::Connected(algs) => {
                        format!("{}@{} · {algs}", self.config.user, self.config.host)
                    }
                    Status::Connecting => "connecting…".into(),
                    Status::Authenticating => "authenticating…".into(),
                    Status::HostKey(_) => "verify host key".into(),
                    Status::Closed(m) | Status::Failed(m) => m,
                };
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.weak(status);
                });
            }
        });
    }

    fn copy_selection(&self, ctx: &egui::Context) {
        if let (Some(s), Some(sel)) = (&self.session, &self.selection) {
            let text = sel.text(&s.terminal());
            if !text.is_empty() {
                ctx.copy_text(text);
            }
        }
    }

    fn host_key_dialog(ctx: &egui::Context, session: &SessionHandle) {
        let Status::HostKey(key) = session.status() else {
            return;
        };
        egui::Modal::new(egui::Id::unique("hostkey")).show(ctx, |ui| {
            ui.set_max_width(520.0);
            ui.heading("Unknown host key");
            ui.label(format!(
                "The authenticity of host '{}' (port {}) can't be established.",
                key.host, key.port
            ));
            ui.label(format!("{} key fingerprint:", key.algorithm));
            ui.monospace(&key.fingerprint);
            ui.label("Only accept if this matches the fingerprint you expect.");
            ui.horizontal(|ui| {
                if ui.button("Accept and remember").clicked() {
                    session.answer_host_key(true);
                }
                if ui.button("Reject").clicked() {
                    session.answer_host_key(false);
                }
            });
        });
    }

    fn handle_input(&mut self, ctx: &egui::Context, frame: &Frame, area: Rect, cell: Vec2) {
        let Some(session) = &self.session else { return };
        let mode = frame.mode;
        let (events, mods) = ctx.input(|i| (i.events.clone(), i.modifiers));
        let mut out = Vec::new();
        let mut copy = false;
        for ev in events {
            match ev {
                Event::Text(t) => {
                    // Ctrl or Alt combinations are handled as keys; Ctrl+Alt
                    // is AltGr on Windows and produces real text.
                    if mods.ctrl == mods.alt && !mods.mac_cmd {
                        out.extend(encode_text(&t, false));
                    }
                }
                Event::Ime(egui::ImeEvent::Commit(t)) => out.extend(encode_text(&t, false)),
                Event::Paste(t) => out.extend(encode_paste(&t, mode)),
                Event::Copy => {
                    if cfg!(target_os = "macos") {
                        copy = true;
                    } else {
                        // Ctrl+C: egui turns it into Copy; the shell wants ^C.
                        out.push(0x03);
                    }
                }
                Event::Cut if !cfg!(target_os = "macos") => out.push(0x18),
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if modifiers.ctrl && modifiers.shift && key == EKey::C {
                        copy = true;
                        continue;
                    }
                    if let Some(k) = map_key(key, modifiers) {
                        let m = Mods {
                            shift: modifiers.shift,
                            ctrl: modifiers.ctrl,
                            alt: modifiers.alt,
                        };
                        if let Some(b) = encode_key(k, m, mode) {
                            out.extend(b);
                        }
                    } else if modifiers.shift && key == EKey::PageUp {
                        session
                            .terminal()
                            .scroll(i32::try_from(frame.rows).unwrap_or(1));
                    } else if modifiers.shift && key == EKey::PageDown {
                        session
                            .terminal()
                            .scroll(-i32::try_from(frame.rows).unwrap_or(1));
                    }
                }
                Event::MouseWheel { unit, delta, .. } => {
                    #[allow(clippy::cast_precision_loss)]
                    let lines = match unit {
                        egui::MouseWheelUnit::Line => delta.y,
                        egui::MouseWheelUnit::Page => delta.y * frame.rows as f32,
                        egui::MouseWheelUnit::Point => delta.y / cell.y,
                    };
                    self.scroll_acc += lines;
                }
                _ => {}
            }
        }
        if copy {
            self.copy_selection(ctx);
        }
        let whole = self.scroll_acc.trunc();
        if whole != 0.0 {
            self.scroll_acc -= whole;
            #[allow(clippy::cast_possible_truncation)]
            let n = whole as i32;
            if mode.contains(TermMode::ALT_SCREEN) {
                // Alternate scroll: the wheel moves through less/vim/htop.
                let k = if n > 0 { Key::Up } else { Key::Down };
                for _ in 0..n.unsigned_abs() * 3 {
                    out.extend(encode_key(k, Mods::default(), mode).unwrap_or_default());
                }
            } else {
                session.terminal().scroll(n * 3);
            }
        }
        if !out.is_empty() {
            self.selection = None;
            session.send(out);
        }

        // Mouse selection, from the raw pointer events: a fast drag can
        // press, move and release within one frame.
        let to_grid = |pos: Pos2| {
            let rel = pos - area.min;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let (col, row) = (
                ((rel.x / cell.x).max(0.0) as usize).min(frame.cols.saturating_sub(1)),
                ((rel.y / cell.y).max(0.0) as usize).min(frame.rows.saturating_sub(1)),
            );
            GridPoint::from_viewport(row, col, frame.display_offset)
        };
        for ev in ctx.input(|i| i.events.clone()) {
            match ev {
                Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    ..
                } => {
                    if pressed && area.contains(pos) {
                        self.selection = Some(Selection::new(to_grid(pos)));
                        self.dragging = true;
                    } else if !pressed && self.dragging {
                        if let Some(s) = &mut self.selection {
                            s.head = to_grid(pos);
                        }
                        self.dragging = false;
                    }
                }
                Event::PointerMoved(pos) if self.dragging => {
                    if let Some(s) = &mut self.selection {
                        s.head = to_grid(pos);
                    }
                }
                _ => {}
            }
        }
    }

    fn paint(&self, painter: &egui::Painter, frame: &Frame, area: Rect, cell: Vec2) {
        painter.rect_filled(area, CornerRadius::ZERO, color(frame.background));
        let ppp = painter.ctx().pixels_per_point();
        for (row, runs) in frame.lines.iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let y = area.min.y + row as f32 * cell.y;
            for run in runs {
                #[allow(clippy::cast_precision_loss)]
                let x = area.min.x + run.col as f32 * cell.x;
                #[allow(clippy::cast_precision_loss)]
                let w = run.cols as f32 * cell.x;
                if run.style.bg != frame.background {
                    painter.rect_filled(
                        Rect::from_min_size(Pos2::new(x, y), Vec2::new(w, cell.y)),
                        CornerRadius::ZERO,
                        color(run.style.bg),
                    );
                }
                if run.text.trim().is_empty() && !run.style.underline && !run.style.strike {
                    continue;
                }
                let fg = color(run.style.fg);
                let line = |on: bool| {
                    if on {
                        Stroke::new(1.0, fg)
                    } else {
                        Stroke::NONE
                    }
                };
                let mut job = LayoutJob::default();
                job.append(
                    &run.text,
                    0.0,
                    TextFormat {
                        font_id: self.font.clone(),
                        color: fg,
                        italics: run.style.italic,
                        underline: line(run.style.underline),
                        strikethrough: line(run.style.strike),
                        ..Default::default()
                    },
                );
                let galley = painter.layout_job(job);
                let pos = Pos2::new(x, y);
                if run.style.bold {
                    // egui has no bold variant of the built-in monospace
                    // font: draw twice, one physical pixel apart.
                    painter.galley(pos + Vec2::new(1.0 / ppp, 0.0), galley.clone(), fg);
                }
                painter.galley(pos, galley, fg);
            }
        }
        if let Some(c) = frame.cursor {
            #[allow(clippy::cast_precision_loss)]
            let r = Rect::from_min_size(
                Pos2::new(
                    area.min.x + c.col as f32 * cell.x,
                    area.min.y + c.row as f32 * cell.y,
                ),
                Vec2::new(c.cols as f32 * cell.x, cell.y),
            );
            let cc = color(CURSOR);
            match c.kind {
                CursorKind::Block => {
                    painter.rect_filled(r, CornerRadius::ZERO, cc.gamma_multiply(0.7));
                }
                CursorKind::Hollow => {
                    painter.rect_stroke(
                        r,
                        CornerRadius::ZERO,
                        Stroke::new(1.0, cc),
                        StrokeKind::Inside,
                    );
                }
                CursorKind::Beam => {
                    painter.rect_filled(
                        Rect::from_min_size(r.min, Vec2::new(2.0, r.height())),
                        CornerRadius::ZERO,
                        cc,
                    );
                }
                CursorKind::Underline => {
                    painter.rect_filled(
                        Rect::from_min_max(Pos2::new(r.min.x, r.max.y - 2.0), r.max),
                        CornerRadius::ZERO,
                        cc,
                    );
                }
            }
        }
        if frame.display_offset > 0 {
            painter.text(
                area.right_top() + Vec2::new(-8.0, 4.0),
                Align2::RIGHT_TOP,
                format!("scrollback {}/{}", frame.display_offset, frame.history),
                FontId::proportional(12.0),
                Color32::from_gray(160),
            );
        }
    }
}

/// Use the system font `family` as the first monospace font. egui has no
/// font discovery of its own; `fontique` (already used by eframe's
/// `system_fonts` feature) finds the file. Missing glyphs still fall back to
/// other system fonts.
fn install_font(ctx: &egui::Context, family: &str) {
    let mut collection = fontique::Collection::new(fontique::CollectionOptions {
        shared: false,
        system_fonts: true,
    });
    let Some(info) = collection.family_by_name(family) else {
        eprintln!("font {family:?} not found; using egui's built-in monospace font");
        return;
    };
    let Some(font) = info.default_font() else {
        return;
    };
    let Some(blob) = font.load(None) else {
        return;
    };
    let mut data = egui::FontData::from_owned(blob.data().to_vec());
    data.index = font.index();
    let mut defs = egui::FontDefinitions::default();
    defs.font_data
        .insert("terminal".into(), std::sync::Arc::new(data));
    defs.families
        .entry(egui::FontFamily::Monospace)
        .or_default()
        .insert(0, "terminal".into());
    ctx.set_fonts(defs);
}

/// Map an egui key to a terminal key. Plain printable keys return `None`:
/// they arrive as `Event::Text`. With Ctrl or Alt (but not both: AltGr)
/// they become `Key::Char`.
fn map_key(key: EKey, m: Modifiers) -> Option<Key> {
    let k = match key {
        EKey::Enter => Key::Enter,
        EKey::Backspace => Key::Backspace,
        EKey::Tab => Key::Tab,
        EKey::Escape => Key::Escape,
        EKey::ArrowUp => Key::Up,
        EKey::ArrowDown => Key::Down,
        EKey::ArrowLeft => Key::Left,
        EKey::ArrowRight => Key::Right,
        EKey::Home => Key::Home,
        EKey::End => Key::End,
        // Shift+PageUp/Down scroll the local scrollback.
        EKey::PageUp | EKey::PageDown if m.shift => return None,
        EKey::PageUp => Key::PageUp,
        EKey::PageDown => Key::PageDown,
        EKey::Insert => Key::Insert,
        EKey::Delete => Key::Delete,
        EKey::F1 => Key::F(1),
        EKey::F2 => Key::F(2),
        EKey::F3 => Key::F(3),
        EKey::F4 => Key::F(4),
        EKey::F5 => Key::F(5),
        EKey::F6 => Key::F(6),
        EKey::F7 => Key::F(7),
        EKey::F8 => Key::F(8),
        EKey::F9 => Key::F(9),
        EKey::F10 => Key::F(10),
        EKey::F11 => Key::F(11),
        EKey::F12 => Key::F(12),
        EKey::Space if m.ctrl != m.alt => Key::Char(' '),
        k if m.ctrl != m.alt && !m.mac_cmd => {
            let name = k.symbol_or_name();
            let mut chars = name.chars();
            let c = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            Key::Char(c.to_ascii_lowercase())
        }
        _ => return None,
    };
    Some(k)
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.frames += 1;
        self.tick_stats(&ctx);
        egui::Panel::top("menu").show(ui, |ui| self.menu_bar(ui));
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                let area = ui.available_rect_before_wrap();
                let _ = ui.allocate_rect(area, Sense::click_and_drag());
                let cell = self.cell_size(&ctx);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let (cols, rows) = (
                    (area.width() / cell.x).floor().max(2.0) as u16,
                    (area.height() / cell.y).floor().max(1.0) as u16,
                );
                if self.session.is_none() {
                    let wake_ctx = ctx.clone();
                    self.session =
                        Some(SessionHandle::start(&self.config, cols, rows, move || {
                            wake_ctx.request_repaint();
                        }));
                }
                let Some(session) = &self.session else { return };
                let ppp = ctx.pixels_per_point();
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                session.resize(
                    cols,
                    rows,
                    (f32::from(cols) * cell.x * ppp) as u32,
                    (f32::from(rows) * cell.y * ppp) as u32,
                );
                let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
                let frame = snapshot(&session.terminal(), self.selection.as_ref(), focused);
                self.paint(ui.painter(), &frame, area, cell);
                if let Some(c) = frame.cursor {
                    #[allow(clippy::cast_precision_loss)]
                    let r = Rect::from_min_size(
                        area.min + Vec2::new(c.col as f32 * cell.x, c.row as f32 * cell.y),
                        cell,
                    );
                    ctx.output_mut(|o| {
                        o.ime = Some(egui::output::IMEOutput {
                            purpose: egui::IMEPurpose::Terminal,
                            rect: area,
                            cursor_rect: r,
                            should_interrupt_composition: false,
                        });
                    });
                }
                if !matches!(session.status(), Status::HostKey(_)) {
                    self.handle_input(&ctx, &frame, area, cell);
                }
            });
        if let Some(session) = &self.session {
            Self::host_key_dialog(&ctx, session);
            let title = session.title().unwrap_or_else(|| {
                format!(
                    "{}@{} — FeroShell (egui)",
                    self.config.user, self.config.host
                )
            });
            if title != self.title {
                ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
                self.title = title;
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if std::env::var_os("FEROSHELL_STATS").is_some() {
            let secs = self.started.elapsed().as_secs_f64();
            let bytes = self
                .session
                .as_ref()
                .map_or(0, SessionHandle::bytes_received);
            #[allow(clippy::cast_precision_loss)]
            let fps = self.frames as f64 / secs;
            println!(
                "stats: frames={} seconds={secs:.1} fps={fps:.1} bytes_in={bytes}",
                self.frames
            );
        }
    }
}

fn main() -> eframe::Result {
    let config = Config::from_args();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FeroShell (egui)")
            .with_app_id("feroshell-egui")
            .with_inner_size([config.window.0, config.window.1]),
        ..Default::default()
    };
    eframe::run_native(
        "FeroShell (egui)",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, config)) as Box<dyn eframe::App>)),
    )
}
