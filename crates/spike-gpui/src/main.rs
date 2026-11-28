// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Phase 2 UI spike: one SSH terminal drawn with gpui (Zed's UI framework).
//!
//! Everything that is not drawing or input lives in `feroshell-spike-common`,
//! shared with the egui prototype.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use feroshell_spike_common::input::{Key, Mods, encode_key, encode_paste, encode_text};
use feroshell_spike_common::render::{CURSOR, CursorKind, Frame, Rgb, TermMode, snapshot};
use feroshell_spike_common::selection::{GridPoint, Selection};
use feroshell_spike_common::{Config, SessionHandle, Status};
use gpui::{
    App, Application, BorderStyle, Bounds, ClipboardItem, Context, FocusHandle, Font, FontStyle,
    FontWeight, Hsla, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    Pixels, ScrollDelta, ScrollWheelEvent, SharedString, StrikethroughStyle, TextRun,
    TitlebarOptions, UnderlineStyle, Window, WindowBounds, WindowOptions, canvas, div, fill, font,
    outline, point, prelude::*, px, rgb, size,
};
use tokio::sync::Notify;

const MENU_HEIGHT: f32 = 26.0;

fn hsla(c: Rgb) -> Hsla {
    rgb(c.hex()).into()
}

/// `FEROSHELL_STATS=1`: frames per second and bytes received, once a second.
struct Stats {
    since: Instant,
    frames: u64,
    bytes: u64,
}

struct TerminalView {
    config: Config,
    session: Option<Arc<SessionHandle>>,
    focus: FocusHandle,
    font: Font,
    font_size: Pixels,
    selection: Option<Selection>,
    dragging: bool,
    scroll_acc: f32,
    /// Where the terminal grid was painted, and the cell size; written by
    /// the canvas, read by the mouse handlers.
    grid: Rc<Cell<(Bounds<Pixels>, gpui::Size<Pixels>)>>,
    /// The last frame's display offset and size, for mouse mapping.
    last: Rc<Cell<(usize, usize, usize)>>,
    stats: Option<Stats>,
}

impl TerminalView {
    fn new(config: Config, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus);
        let view = Self {
            font: font(config.font_family.clone()),
            font_size: px(config.font_size),
            config,
            session: None,
            focus,
            selection: None,
            dragging: false,
            scroll_acc: 0.0,
            grid: Rc::new(Cell::new((Bounds::default(), size(px(8.0), px(16.0))))),
            last: Rc::new(Cell::new((0, 1, 1))),
            stats: std::env::var_os("FEROSHELL_STATS").map(|_| Stats {
                since: Instant::now(),
                frames: 0,
                bytes: 0,
            }),
        };
        if view.stats.is_some() {
            // Sample once a second even when nothing changes.
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(500))
                        .await;
                    if this.update(cx, |_, cx| cx.notify()).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        view
    }

    fn cell_size(&self, window: &Window) -> gpui::Size<Pixels> {
        let ts = window.text_system();
        let id = ts.resolve_font(&self.font);
        let w = ts
            .advance(id, self.font_size, 'm')
            .map_or(self.font_size * 0.6, |s| s.width);
        let scale = window.scale_factor();
        let h = (f32::from(self.font_size) * 1.25 * scale).ceil() / scale;
        size(w, px(h))
    }

    fn start(&mut self, cols: u16, rows: u16, cx: &mut Context<Self>) {
        let notify = Arc::new(Notify::new());
        let n = notify.clone();
        let handle = SessionHandle::start(&self.config, cols, rows, move || n.notify_one());
        self.session = Some(Arc::new(handle));
        cx.spawn(async move |this, cx| {
            loop {
                notify.notified().await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn tick_stats(&mut self) {
        let bytes = self.session.as_ref().map_or(0, |s| s.bytes_received());
        let Some(st) = &mut self.stats else { return };
        st.frames += 1;
        let elapsed = st.since.elapsed().as_secs_f64();
        if elapsed >= 1.0 {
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
    }

    fn mode(&self) -> TermMode {
        self.session
            .as_ref()
            .map_or(TermMode::empty(), |s| *s.terminal().term().mode())
    }

    fn copy(&self, cx: &mut Context<Self>) {
        if let (Some(s), Some(sel)) = (&self.session, &self.selection) {
            let text = sel.text(&s.terminal());
            if !text.is_empty() {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
            }
        }
    }

    fn paste(&mut self, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else {
            return;
        };
        let bytes = encode_paste(&text, self.mode());
        if let Some(s) = &self.session {
            s.send(bytes);
        }
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        if matches!(session.status(), Status::HostKey(_)) {
            return;
        }
        let ks = &ev.keystroke;
        let m = ks.modifiers;
        let key = ks.key.as_str();
        // Copy / paste: Cmd+C/V on macOS, Ctrl+Shift+C/V elsewhere.
        let clip = if cfg!(target_os = "macos") {
            m.platform
        } else {
            m.control && m.shift
        };
        if clip && key == "c" {
            self.copy(cx);
            cx.stop_propagation();
            return;
        }
        if clip && key == "v" {
            self.paste(cx);
            cx.stop_propagation();
            return;
        }
        if m.platform {
            return;
        }
        let rows = i32::try_from(self.last.get().2).unwrap_or(1);
        if m.shift && (key == "pageup" || key == "pagedown") {
            session
                .terminal()
                .scroll(if key == "pageup" { rows } else { -rows });
            cx.notify();
            return;
        }
        let mods = Mods {
            shift: m.shift,
            ctrl: m.control,
            alt: m.alt,
        };
        let mode = self.mode();
        let named = match key {
            "enter" => Some(Key::Enter),
            "backspace" => Some(Key::Backspace),
            "tab" => Some(Key::Tab),
            "escape" => Some(Key::Escape),
            "up" => Some(Key::Up),
            "down" => Some(Key::Down),
            "left" => Some(Key::Left),
            "right" => Some(Key::Right),
            "home" => Some(Key::Home),
            "end" => Some(Key::End),
            "pageup" => Some(Key::PageUp),
            "pagedown" => Some(Key::PageDown),
            "insert" => Some(Key::Insert),
            "delete" => Some(Key::Delete),
            f if f.len() > 1 && f.starts_with('f') => f[1..].parse().ok().map(Key::F),
            _ => None,
        };
        let bytes = if let Some(k) = named {
            encode_key(k, mods, mode)
        } else if m.control != m.alt {
            // Ctrl+x or Alt+x (Ctrl+Alt is AltGr: real text, below).
            let c = if key == "space" {
                Some(' ')
            } else {
                let mut it = key.chars();
                it.next().filter(|_| it.next().is_none())
            };
            c.and_then(|c| encode_key(Key::Char(c), mods, mode))
        } else {
            ks.key_char.as_deref().map(|t| encode_text(t, false))
        };
        if let Some(b) = bytes {
            self.selection = None;
            session.send(b);
            cx.stop_propagation();
        }
    }

    fn grid_point(&self, pos: gpui::Point<Pixels>) -> GridPoint {
        let (bounds, cell) = self.grid.get();
        let (offset, cols, rows) = self.last.get();
        let rel = pos - bounds.origin;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let col = ((rel.x / cell.width).max(0.0) as usize).min(cols.saturating_sub(1));
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let row = ((rel.y / cell.height).max(0.0) as usize).min(rows.saturating_sub(1));
        GridPoint::from_viewport(row, col, offset)
    }

    fn on_mouse_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus);
        if self.grid.get().0.contains(&ev.position) {
            self.selection = Some(Selection::new(self.grid_point(ev.position)));
            self.dragging = true;
            cx.notify();
        }
    }

    fn on_mouse_move(&mut self, ev: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.dragging && ev.pressed_button == Some(MouseButton::Left) {
            let p = self.grid_point(ev.position);
            if let Some(s) = &mut self.selection {
                s.head = p;
            }
            cx.notify();
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.dragging = false;
    }

    fn on_scroll(&mut self, ev: &ScrollWheelEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        let cell = self.grid.get().1;
        self.scroll_acc += match ev.delta {
            ScrollDelta::Lines(p) => p.y,
            ScrollDelta::Pixels(p) => p.y / cell.height,
        };
        let whole = self.scroll_acc.trunc();
        if whole == 0.0 {
            return;
        }
        self.scroll_acc -= whole;
        #[allow(clippy::cast_possible_truncation)]
        let n = whole as i32;
        let mode = self.mode();
        if mode.contains(TermMode::ALT_SCREEN) {
            // Alternate scroll: the wheel moves through less/vim/htop.
            let k = if n > 0 { Key::Up } else { Key::Down };
            let mut out = Vec::new();
            for _ in 0..n.unsigned_abs() * 3 {
                out.extend(encode_key(k, Mods::default(), mode).unwrap_or_default());
            }
            session.send(out);
        } else {
            session.terminal().scroll(n * 3);
        }
        cx.notify();
    }

    fn menu_item(
        &self,
        id: &'static str,
        label: &'static str,
        cx: &mut Context<Self>,
        action: fn(&mut Self, &mut Context<Self>),
    ) -> impl IntoElement {
        div()
            .id(id)
            .px_2()
            .rounded_sm()
            .hover(|s| s.bg(rgb(0x3a3d44)))
            .child(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                action(this, cx);
                cx.notify();
            }))
    }

    fn host_key_dialog(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let session = self.session.clone()?;
        let Status::HostKey(key) = session.status() else {
            return None;
        };
        let button = |id: &'static str, label: &'static str, accept: bool| {
            let s = session.clone();
            div()
                .id(id)
                .px_3()
                .py_1()
                .rounded_md()
                .bg(rgb(0x3a3d44))
                .hover(|st| st.bg(rgb(0x4a4e57)))
                .child(label)
                .on_click(move |_, _, _| s.answer_host_key(accept))
        };
        let _ = cx;
        Some(
            div()
                .absolute()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::hsla(0.0, 0.0, 0.0, 0.5))
                .child(
                    div()
                        .w(px(520.0))
                        .p_4()
                        .gap_2()
                        .flex()
                        .flex_col()
                        .rounded_lg()
                        .bg(rgb(0x26282d))
                        .border_1()
                        .border_color(rgb(0x44474f))
                        .text_color(rgb(0xd4d4d4))
                        .text_sm()
                        .child(div().text_lg().child("Unknown host key"))
                        .child(format!(
                            "The authenticity of host '{}' (port {}) can't be established.",
                            key.host, key.port
                        ))
                        .child(format!("{} key fingerprint:", key.algorithm))
                        .child(
                            div()
                                .font_family(self.config.font_family.clone())
                                .child(key.fingerprint.clone()),
                        )
                        .child("Only accept if this matches the fingerprint you expect.")
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(button("accept", "Accept and remember", true))
                                .child(button("reject", "Reject", false)),
                        ),
                ),
        )
    }
}

/// Paint one frame of the terminal into `bounds`.
fn paint_frame(
    frame: &Frame,
    bounds: Bounds<Pixels>,
    cell: gpui::Size<Pixels>,
    base: &Font,
    font_size: Pixels,
    window: &mut Window,
    cx: &mut App,
) {
    window.paint_quad(fill(bounds, hsla(frame.background)));
    for (row, runs) in frame.lines.iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let y = bounds.origin.y + cell.height * row as f32;
        for run in runs {
            #[allow(clippy::cast_precision_loss)]
            let x = bounds.origin.x + cell.width * run.col as f32;
            #[allow(clippy::cast_precision_loss)]
            let w = cell.width * run.cols as f32;
            if run.style.bg != frame.background {
                window.paint_quad(fill(
                    Bounds::new(point(x, y), size(w, cell.height)),
                    hsla(run.style.bg),
                ));
            }
            if run.text.trim().is_empty() && !run.style.underline && !run.style.strike {
                continue;
            }
            let color = hsla(run.style.fg);
            let mut f = base.clone();
            if run.style.bold {
                f.weight = FontWeight::BOLD;
            }
            if run.style.italic {
                f.style = FontStyle::Italic;
            }
            let text_run = TextRun {
                len: run.text.len(),
                font: f,
                color,
                background_color: None,
                underline: run.style.underline.then_some(UnderlineStyle {
                    thickness: px(1.0),
                    color: Some(color),
                    wavy: false,
                }),
                strikethrough: run.style.strike.then_some(StrikethroughStyle {
                    thickness: px(1.0),
                    color: Some(color),
                }),
            };
            // force_width puts every glyph on the cell grid, like Zed's
            // terminal does.
            let width = if run.wide { w } else { cell.width };
            let line = window.text_system().shape_line(
                SharedString::from(run.text.clone()),
                font_size,
                &[text_run],
                Some(width),
            );
            let _ = line.paint(point(x, y), cell.height, window, cx);
        }
    }
    if frame.display_offset > 0 {
        let label = format!("scrollback {}/{}", frame.display_offset, frame.history);
        let run = TextRun {
            len: label.len(),
            font: base.clone(),
            color: rgb(0xa0a0a0).into(),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let line =
            window
                .text_system()
                .shape_line(SharedString::from(label), px(12.0), &[run], None);
        let x = bounds.origin.x + bounds.size.width - line.width - px(8.0);
        let _ = line.paint(point(x, bounds.origin.y + px(4.0)), px(16.0), window, cx);
    }
    if let Some(c) = frame.cursor {
        #[allow(clippy::cast_precision_loss)]
        let r = Bounds::new(
            point(
                bounds.origin.x + cell.width * c.col as f32,
                bounds.origin.y + cell.height * c.row as f32,
            ),
            size(cell.width * c.cols as f32, cell.height),
        );
        let cc = hsla(CURSOR);
        match c.kind {
            CursorKind::Block => window.paint_quad(fill(r, cc.opacity(0.7))),
            CursorKind::Hollow => window.paint_quad(outline(r, cc, BorderStyle::Solid)),
            CursorKind::Beam => {
                window.paint_quad(fill(
                    Bounds::new(r.origin, size(px(2.0), r.size.height)),
                    cc,
                ));
            }
            CursorKind::Underline => window.paint_quad(fill(
                Bounds::new(
                    point(r.origin.x, r.origin.y + r.size.height - px(2.0)),
                    size(r.size.width, px(2.0)),
                ),
                cc,
            )),
        }
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.tick_stats();
        let cell = self.cell_size(window);
        if self.session.is_none() {
            // Initial guess from the window size; corrected on first paint.
            let vp = window.viewport_size();
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let (cols, rows) = (
                (vp.width / cell.width).floor().max(2.0) as u16,
                ((vp.height - px(MENU_HEIGHT)) / cell.height)
                    .floor()
                    .max(1.0) as u16,
            );
            self.start(cols, rows, cx);
        }
        let session = self.session.clone();
        let title = session.as_ref().and_then(|s| s.title()).unwrap_or_else(|| {
            format!(
                "{}@{} — FeroShell (gpui)",
                self.config.user, self.config.host
            )
        });
        window.set_window_title(&title);
        let status = session
            .as_ref()
            .map_or(String::new(), |s| match s.status() {
                Status::Connected(algs) => {
                    format!("{}@{} · {algs}", self.config.user, self.config.host)
                }
                Status::Connecting => "connecting…".into(),
                Status::Authenticating => "authenticating…".into(),
                Status::HostKey(_) => "verify host key".into(),
                Status::Closed(m) | Status::Failed(m) => m,
            });

        let selection = self.selection;
        let focused = self.focus.is_focused(window);
        let base = self.font.clone();
        let font_size = self.font_size;
        let grid = self.grid.clone();
        let last = self.last.clone();
        let terminal = canvas(
            |_, _, _| {},
            move |bounds, (), window, cx| {
                let Some(s) = session else { return };
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let (cols, rows) = (
                    (bounds.size.width / cell.width).floor().max(2.0) as u16,
                    (bounds.size.height / cell.height).floor().max(1.0) as u16,
                );
                let scale = window.scale_factor();
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                s.resize(
                    cols,
                    rows,
                    (f32::from(cell.width) * f32::from(cols) * scale) as u32,
                    (f32::from(cell.height) * f32::from(rows) * scale) as u32,
                );
                grid.set((bounds, cell));
                let frame = snapshot(&s.terminal(), selection.as_ref(), focused);
                last.set((frame.display_offset, frame.cols, frame.rows));
                paint_frame(&frame, bounds, cell, &base, font_size, window, cx);
            },
        )
        .size_full();

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(hsla(feroshell_spike_common::render::BACKGROUND))
            .text_color(rgb(0xd4d4d4))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_scroll_wheel(cx.listener(Self::on_scroll))
            .child(
                // Menu bar. gpui has no menu or dropdown widget (Zed builds
                // its own); these are plain clickable labels.
                div()
                    .h(px(MENU_HEIGHT))
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap_1()
                    .px_1()
                    .text_sm()
                    .bg(rgb(0x202226))
                    .child(self.menu_item("copy", "Copy", cx, |this, cx| this.copy(cx)))
                    .child(self.menu_item("paste", "Paste", cx, |this, cx| this.paste(cx)))
                    .child(self.menu_item("larger", "A+", cx, |this, _| {
                        this.font_size += px(1.0);
                    }))
                    .child(self.menu_item("smaller", "A−", cx, |this, _| {
                        this.font_size = (this.font_size - px(1.0)).max(px(6.0));
                    }))
                    .child(div().flex_1())
                    .child(div().text_color(rgb(0x8a8d94)).pr_2().child(status)),
            )
            .child(div().flex_1().relative().child(terminal))
            .children(self.host_key_dialog(cx))
    }
}

fn main() {
    let config = Config::from_args();
    Application::new().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(config.window.0), px(config.window.1)), cx);
        let cfg = config.clone();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("FeroShell (gpui)".into()),
                    ..Default::default()
                }),
                app_id: Some("feroshell-gpui".into()),
                ..Default::default()
            },
            move |window, cx| cx.new(|cx| TerminalView::new(cfg, window, cx)),
        )
        .expect("open window");
        cx.on_window_closed(|cx| cx.quit()).detach();
        cx.activate(true);
    });
}
