// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Drawing one terminal and turning keyboard and mouse events into bytes
//! for the session.

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, Color32, CornerRadius, Event, FontId, Key as EKey, Modifiers, Pos2, Rect, Sense,
    Stroke, StrokeKind, Vec2, text::LayoutJob, text::TextFormat,
};

use crate::input::{
    Key, Mods, MouseAction, MouseButton, encode_key, encode_mouse, encode_paste, encode_text,
    mouse_reporting,
};
use crate::render::{CursorKind, Frame, Rgb, TermMode, snapshot};
use crate::selection::{GridPoint, Selection};

/// The mark beside a failed command.
const FAILED: Color32 = Color32::from_rgb(0xe0, 0x50, 0x50);
/// Seconds a prompt jumped to stays outlined.
const JUMP_FLASH: f32 = 1.2;

fn color(c: Rgb) -> Color32 {
    Color32::from_rgb(c.0, c.1, c.2)
}

/// A terminal the view draws and types into: an SSH shell or a tmux pane.
pub trait TermIo {
    /// The terminal screen. Hold the lock only while drawing.
    fn terminal(&self) -> std::sync::MutexGuard<'_, fero_core::term::Terminal>;
    /// Send keyboard input or a paste.
    fn send(&self, bytes: Vec<u8>);
    /// A character the user typed, encoded as `bytes` (read for ssh's
    /// escape sequences by a shell; a paste goes through [`send`]).
    ///
    /// [`send`]: TermIo::send
    fn typed(&self, _typed: crate::escape::Typed, bytes: Vec<u8>) {
        self.send(bytes);
    }
    /// The view's size in cells and pixels changed.
    fn resize(&self, cols: u16, rows: u16, pixel_width: u32, pixel_height: u32);
    /// A non-text key, with its encoding for this terminal. A tmux pane
    /// sends special keys by name instead, so tmux encodes them for the
    /// program in the pane.
    fn send_key(&self, _key: Key, _mods: Mods, encoded: Vec<u8>) {
        self.send(encoded);
    }
    /// Mouse reports (never broadcast).
    fn send_mouse(&self, bytes: Vec<u8>) {
        self.send(bytes);
    }
    /// A line of output a stop rule matched since the last call, and the
    /// number of output lines now.
    fn take_stop(&self) -> Option<(crate::shell::StopHit, u64)> {
        None
    }
}

/// Typed text, character by character (for escape sequences), after what
/// `pending` holds so the order stays.
fn type_text(session: &dyn TermIo, pending: &mut Vec<u8>, text: &str) {
    if !pending.is_empty() {
        session.send(std::mem::take(pending));
    }
    for c in text.chars() {
        session.typed(
            crate::escape::Typed::Char(c),
            encode_text(c.encode_utf8(&mut [0; 4]), false),
        );
    }
}

/// A typed control character (Ctrl+C and the like).
fn type_byte(session: &dyn TermIo, pending: &mut Vec<u8>, b: u8) {
    if !pending.is_empty() {
        session.send(std::mem::take(pending));
    }
    session.typed(crate::escape::Typed::Char(char::from(b)), vec![b]);
}

/// What the view asks the app to do after a frame.
#[derive(Debug, Default)]
pub struct ViewOutput {
    /// Put this text on the clipboard.
    pub copy: Option<String>,
    /// The user clicked into the view (it takes the keyboard).
    pub clicked: bool,
    /// Ctrl+wheel (Cmd+wheel on macOS) over the view: change this
    /// terminal's font size by this many points.
    pub zoom: f32,
    /// An entry of [`TerminalView::menu`] chosen in the context menu.
    pub menu: Option<u32>,
    /// A link to open: Ctrl+click (Cmd+click on macOS) or the context menu.
    pub open_link: Option<crate::render::Link>,
}

/// An extra entry for a terminal's context menu, set by the window before
/// drawing (the pane's own commands: move, font size, close).
#[derive(Debug, Clone, PartialEq)]
pub enum MenuItem {
    /// A button; its code comes back in [`ViewOutput::menu`].
    Button(String, u32),
    /// A checkbox showing `on`; clicking it returns its code.
    Check(String, bool, u32),
    /// A submenu of buttons.
    Sub(String, Vec<(String, u32)>),
    Separator,
}

/// Per-tab view state: selection, scrolling and mouse tracking.
#[derive(Debug, Default)]
pub struct TerminalView {
    /// Following stopped at a line a stop rule matched: the rule's name.
    stopped: Option<String>,
    selection: Option<Selection>,
    dragging: bool,
    scroll_acc: f32,
    /// Ctrl+wheel not yet worth a whole point.
    zoom_acc: f32,
    /// Button held while the application tracks the mouse.
    reported_button: Option<MouseButton>,
    last_cell: Option<(usize, usize)>,
    /// Ctrl+Shift+V was pressed; the next `Event::Paste` is a real paste.
    paste_requested: bool,
    clicks: Option<(Instant, GridPoint, u8)>,
    /// Find matches on screen, set by the find bar before drawing.
    pub marks: Vec<crate::find::Hit>,
    /// Extra context menu entries after the standard ones.
    pub menu: Vec<MenuItem>,
    /// The colours to draw with, set by the window before drawing.
    pub theme: crate::theme::Theme,
    /// The link under the pointer when the context menu opened.
    menu_link: Option<crate::render::Link>,
    /// The prompt last jumped to, and when (it is marked for a moment and
    /// is the command *Select command output* takes).
    jumped: Option<(u64, Instant)>,
    /// The find bar's current match.
    pub current_mark: Option<crate::find::Hit>,
}

/// Cell size in points. The width is the font's exact advance (runs are laid
/// out by egui, so a rounded width would drift along a line); the height is
/// snapped to whole physical pixels.
#[must_use]
pub fn cell_size(ctx: &egui::Context, font: &FontId) -> Vec2 {
    let ppp = ctx.pixels_per_point();
    let (w, h) = ctx.fonts_mut(|f| (f.glyph_width(font, 'M'), f.row_height(font)));
    Vec2::new(w, (h * ppp).ceil() / ppp)
}

/// Grid size that fits `area`.
#[must_use]
pub fn grid_size(area: Rect, cell: Vec2) -> (u16, u16) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (
        (area.width() / cell.x).floor().clamp(2.0, 1000.0) as u16,
        (area.height() / cell.y).floor().clamp(1.0, 1000.0) as u16,
    )
}

fn claim_id() -> egui::Id {
    egui::Id::unique("feroshell-pointer-claimed")
}

/// While set (for this frame), terminal views ignore pointer presses and
/// drags: something else, such as a split divider, has the pointer.
pub fn set_pointer_claimed(ctx: &egui::Context, claimed: bool) {
    ctx.data_mut(|d| d.insert_temp(claim_id(), claimed));
}

fn pointer_claimed(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(claim_id()).unwrap_or(false))
}

impl TerminalView {
    /// Forget the selection (for example after a reconnect).
    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    /// Request a clipboard paste into this terminal (menu, Ctrl+Shift+V).
    pub fn request_paste(&mut self, ctx: &egui::Context) {
        self.paste_requested = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
    }

    /// The selected text, if any.
    #[must_use]
    pub fn selected_text(&self, session: &dyn TermIo) -> Option<String> {
        let sel = self.selection.as_ref()?;
        let text = sel.text(&session.terminal());
        (!text.is_empty()).then_some(text)
    }

    /// Scroll to the previous or next command's prompt (shell integration).
    /// Returns `false` when the shell marks no prompts.
    pub fn jump_command(&mut self, session: &dyn TermIo, up: bool) -> bool {
        let mut t = session.terminal();
        let prompts = crate::shell::prompts(&t);
        if prompts.is_empty() {
            return false;
        }
        let offset = i32::try_from(t.term().grid().display_offset()).unwrap_or(0);
        // From the prompt last jumped to if it is still at the top, so
        // repeated jumps move on even when the view cannot scroll further.
        let from = self
            .jumped
            .and_then(|(id, _)| prompts.iter().find(|p| p.id == id))
            .map_or(-offset, |p| p.first);
        match crate::shell::jump(&prompts, from, up) {
            Some(p) => {
                // The prompt at the top of the view (as far as scrollback
                // allows), or the live screen when it is on it.
                let history = i32::try_from(t.history_size()).unwrap_or(0);
                let target = (-p.first).clamp(0, history);
                t.scroll(target - offset);
                self.jumped = Some((p.id, Instant::now()));
            }
            None => {
                t.scroll_to_bottom();
                self.jumped = None;
            }
        }
        true
    }

    /// Select the output of the command last jumped to, or else of the
    /// last finished one. `false` if there is none.
    pub fn select_output(&mut self, session: &dyn TermIo) -> bool {
        let t = session.terminal();
        let prompts = crate::shell::prompts(&t);
        let index = self
            .jumped
            .and_then(|(id, _)| prompts.iter().position(|p| p.id == id))
            .or_else(|| crate::shell::last_finished(&prompts));
        let sel = index.and_then(|i| crate::shell::output(&t, &prompts, i));
        drop(t);
        match sel {
            Some(s) => {
                self.selection = Some(s);
                true
            }
            None => false,
        }
    }

    /// The text of the last finished command's output.
    #[must_use]
    pub fn last_output(&self, session: &dyn TermIo) -> Option<String> {
        let t = session.terminal();
        let prompts = crate::shell::prompts(&t);
        let i = crate::shell::last_finished(&prompts)?;
        crate::shell::output(&t, &prompts, i).map(|s| s.text(&t))
    }

    /// Select everything (scrollback and screen).
    pub fn select_all(&mut self, session: &dyn TermIo) {
        self.selection = Some(Selection::all(&session.terminal()));
    }

    /// Draw the terminal into `area` and resize the session to fit. With
    /// `keyboard` set (no dialog or text field wants the keys) the terminal
    /// takes the keyboard focus and handles key input.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        area: Rect,
        session: &dyn TermIo,
        font: &FontId,
        keyboard: bool,
        copy_on_select: bool,
    ) -> ViewOutput {
        let ctx = ui.ctx().clone();
        let mut out = ViewOutput::default();
        let response = ui.allocate_rect(area, Sense::click_and_drag());
        // The terminal is a focusable widget that keeps Tab, the arrows and
        // Escape: otherwise egui would use them to move focus between
        // buttons. It takes the focus back unless a text field or dialog
        // has it (`keyboard` is false then), or when clicked.
        let claimed = pointer_claimed(&ctx);
        if !claimed && (response.clicked() || response.drag_started()) {
            response.request_focus();
            out.clicked = true;
        }
        let keyboard = keyboard || response.has_focus();
        if keyboard {
            response.request_focus();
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
        let cell = cell_size(&ctx, font);
        let (cols, rows) = grid_size(area, cell);
        let ppp = ctx.pixels_per_point();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        session.resize(
            cols,
            rows,
            (f32::from(cols) * cell.x * ppp) as u32,
            (f32::from(rows) * cell.y * ppp) as u32,
        );
        let focused = keyboard && ctx.input(|i| i.viewport().focused.unwrap_or(true));
        self.follow_stop(session);
        let marks = crate::render::Marks {
            hits: &self.marks,
            current: self.current_mark,
        };
        let frame = snapshot(
            &session.terminal(),
            self.selection.as_ref(),
            focused,
            marks,
            &self.theme,
        );
        paint(ui.painter(), &frame, area, cell, font);
        let hovered_link = self.link_hover(ui, &response, &frame, area, cell);
        self.paint_prompts(ui, &response, &frame, area, cell);
        if self.stopped_notice(ui, area) {
            session.terminal().scroll_to_bottom();
            self.stopped = None;
        }

        if keyboard {
            if let Some(c) = &frame.cursor {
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
            self.keyboard(&ctx, session, &frame, &mut out);
        }
        if claimed {
            self.dragging = false;
        } else {
            self.pointer(&ctx, session, &frame, area, cell, copy_on_select, &mut out);
        }
        if response.secondary_clicked() {
            self.menu_link.clone_from(&hovered_link);
        }
        self.context_menu(&response, session, &mut out);
        if hovered_link.is_some() && ctx.input(|i| i.modifiers.command) {
            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
        } else if response.hovered() {
            ctx.set_cursor_icon(egui::CursorIcon::Text);
        }
        out
    }

    /// A stop rule matched new output: stop following at that line (a
    /// third from the top of the view) while output goes on. Following
    /// again (scrolled to the bottom) ends it.
    fn follow_stop(&mut self, session: &dyn TermIo) {
        let hit = session.take_stop();
        let mut t = session.terminal();
        let offset = t.term().grid().display_offset();
        if offset == 0 {
            self.stopped = None;
        }
        let Some((hit, now)) = hit else { return };
        if offset != 0 || self.stopped.is_some() {
            // Already looking back: leave the view where it is.
            return;
        }
        let history = i32::try_from(t.history_size()).unwrap_or(0);
        let rows = i32::try_from(t.rows()).unwrap_or(1);
        let cursor = i32::try_from(t.cursor().0).unwrap_or(0);
        let back = i32::try_from(now.saturating_sub(hit.line)).unwrap_or(i32::MAX);
        // Counted in output lines; long lines wrap, so look near the guess.
        let guess = cursor.saturating_sub(back);
        let rules = crate::highlight::current();
        let text = |line: i32| {
            Selection {
                anchor: GridPoint { line, col: 0 },
                head: GridPoint {
                    line,
                    col: t.cols().saturating_sub(1),
                },
            }
            .text(&t)
        };
        let line = (0..8)
            .flat_map(|d| [guess - d, guess + d])
            .filter(|l| (-history..rows).contains(l))
            .find(|&l| rules.stop_match(&text(l)).is_some())
            .unwrap_or(guess);
        if history == 0 || line < -history {
            // Nothing to scroll back to, or already gone from the scrollback.
            return;
        }
        let offset = (rows / 3 - line).clamp(1, history);
        t.scroll(offset);
        self.stopped = Some(hit.rule);
    }

    /// The "stopped at a match" notice over the top right of the view;
    /// `true` when clicked (follow again).
    fn stopped_notice(&self, ui: &egui::Ui, area: Rect) -> bool {
        let Some(rule) = &self.stopped else {
            return false;
        };
        let text = format!("Stopped at a match ({rule}): click or Shift+End to follow");
        let font = FontId::proportional(12.0);
        let galley = ui.painter().layout_no_wrap(text, font, Color32::BLACK);
        let size = galley.size() + Vec2::new(16.0, 8.0);
        let rect = Rect::from_min_size(
            Pos2::new(area.max.x - size.x - 12.0, area.min.y + 6.0),
            size,
        );
        let response = ui.interact(rect, ui.scope_id().with("stopped-notice"), Sense::click());
        let fill = if response.hovered() {
            Color32::from_rgb(0xf0, 0xc0, 0x50)
        } else {
            Color32::from_rgb(0xe0, 0xb0, 0x40)
        };
        ui.painter().rect_filled(rect, CornerRadius::same(4), fill);
        ui.painter()
            .galley(rect.min + Vec2::new(8.0, 4.0), galley, Color32::BLACK);
        response.clicked()
    }

    /// Shell integration on screen: a red bar beside the prompt of a
    /// command that failed (its exit code on hover), and the prompt just
    /// jumped to outlined for a moment.
    fn paint_prompts(
        &self,
        ui: &egui::Ui,
        response: &egui::Response,
        frame: &Frame,
        area: Rect,
        cell: Vec2,
    ) {
        let painter = ui.painter();
        let hover = response.hover_pos();
        for &(row, id) in &frame.prompts {
            #[allow(clippy::cast_precision_loss)]
            let y = area.min.y + row as f32 * cell.y;
            if let Some(code) = crate::shell::exit_code(id).filter(|c| *c != 0) {
                let bar = Rect::from_min_size(Pos2::new(area.min.x, y), Vec2::new(3.0, cell.y));
                painter.rect_filled(bar, CornerRadius::ZERO, FAILED);
                if hover.is_some_and(|p| p.y >= y && p.y < y + cell.y && p.x < area.min.x + cell.x)
                {
                    response.clone().on_hover_text_at_pointer(format!(
                        "This command failed (exit code {code})"
                    ));
                }
            }
            if let Some((jid, at)) = self.jumped
                && jid == id
            {
                let t = at.elapsed().as_secs_f32();
                if t < JUMP_FLASH {
                    #[allow(clippy::cast_precision_loss)]
                    let line = Rect::from_min_size(
                        Pos2::new(area.min.x, y),
                        Vec2::new(frame.cols as f32 * cell.x, cell.y),
                    );
                    let accent = ui.visuals().selection.stroke.color;
                    painter.rect_stroke(
                        line,
                        CornerRadius::ZERO,
                        Stroke::new(1.5, accent.gamma_multiply(1.0 - t / JUMP_FLASH)),
                        StrokeKind::Inside,
                    );
                    ui.ctx().request_repaint();
                }
            }
        }
    }

    /// The link under the pointer: underlined, with its real target in a
    /// tooltip (an OSC 8 link's text need not say where it goes).
    fn link_hover(
        &self,
        ui: &egui::Ui,
        response: &egui::Response,
        frame: &Frame,
        area: Rect,
        cell: Vec2,
    ) -> Option<crate::render::Link> {
        let pos = response.hover_pos()?;
        let link = link_at(frame, area, cell, pos)?.clone();
        #[allow(clippy::cast_precision_loss)]
        let y = area.min.y + (link.row + 1) as f32 * cell.y - 1.0;
        #[allow(clippy::cast_precision_loss)]
        let (x0, x1) = (
            area.min.x + link.start as f32 * cell.x,
            area.min.x + link.end as f32 * cell.x,
        );
        let fg = color(self.theme.foreground);
        ui.painter().hline(x0..=x1, y, Stroke::new(1.0, fg));
        let key = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };
        let what = match crate::links::classify(&link.url) {
            Ok(crate::links::Target::Web(_)) => format!("{key}+click to open in the browser"),
            Ok(crate::links::Target::Ssh(_)) => format!("{key}+click to connect in a new tab"),
            Ok(crate::links::Target::Sftp(_)) => {
                format!("{key}+click to open its files in a new tab")
            }
            Err(e) => format!("Not opened: {e}"),
        };
        let url = link.url.clone();
        response.clone().on_hover_ui_at_pointer(|ui| {
            ui.label(egui::RichText::new(url).monospace());
            ui.weak(what);
        });
        Some(link)
    }

    fn keyboard(
        &mut self,
        ctx: &egui::Context,
        session: &dyn TermIo,
        frame: &Frame,
        out: &mut ViewOutput,
    ) {
        let mode = frame.mode;
        let (events, mods) = ctx.input(|i| (i.events.clone(), i.modifiers));
        let mut bytes = Vec::new();
        let mac = cfg!(target_os = "macos");
        for ev in events {
            match ev {
                Event::Text(t) => {
                    // Ctrl or Alt combinations are handled as keys; Ctrl+Alt
                    // is AltGr on Windows and produces real text.
                    if mods.ctrl == mods.alt && !mods.mac_cmd {
                        type_text(session, &mut bytes, &t);
                    }
                }
                Event::Ime(egui::ImeEvent::Commit(t)) => type_text(session, &mut bytes, &t),
                Event::Paste(t) => {
                    // egui turns plain Ctrl+V into Paste; the shell wants ^V
                    // (literal next). Ctrl+Shift+V, Shift+Insert and the
                    // menu are real pastes.
                    if !mac && !self.paste_requested && mods.ctrl && !mods.shift {
                        type_byte(session, &mut bytes, 0x16);
                    } else {
                        bytes.extend(encode_paste(&t, mode));
                    }
                    self.paste_requested = false;
                }
                Event::Copy => {
                    if mac {
                        out.copy = self.selected_text(session);
                    } else {
                        // Ctrl+C: egui turns it into Copy; the shell wants ^C.
                        type_byte(session, &mut bytes, 0x03);
                    }
                }
                Event::Cut if !mac => type_byte(session, &mut bytes, 0x18),
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if modifiers.shift && key == EKey::PageUp {
                        session
                            .terminal()
                            .scroll(i32::try_from(frame.rows).unwrap_or(1));
                    } else if modifiers.shift && key == EKey::PageDown {
                        session
                            .terminal()
                            .scroll(-i32::try_from(frame.rows).unwrap_or(1));
                    } else if modifiers.shift
                        && key == EKey::Home
                        && !mode.contains(TermMode::ALT_SCREEN)
                    {
                        session.terminal().scroll(i32::MAX / 2);
                    } else if modifiers.shift
                        && key == EKey::End
                        && !mode.contains(TermMode::ALT_SCREEN)
                    {
                        session.terminal().scroll_to_bottom();
                    } else if let Some(k) = map_key(key, modifiers) {
                        let m = Mods {
                            shift: modifiers.shift,
                            ctrl: modifiers.ctrl,
                            alt: modifiers.alt,
                        };
                        if let Some(b) = encode_key(k, m, mode) {
                            // Keep the order: text so far, then the key.
                            if !bytes.is_empty() {
                                session.send(std::mem::take(&mut bytes));
                            }
                            self.selection = None;
                            session.send_key(k, m, b);
                        }
                    }
                }
                _ => {}
            }
        }
        if !bytes.is_empty() {
            self.selection = None;
            session.send(bytes);
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn pointer(
        &mut self,
        ctx: &egui::Context,
        session: &dyn TermIo,
        frame: &Frame,
        area: Rect,
        cell: Vec2,
        copy_on_select: bool,
        out: &mut ViewOutput,
    ) {
        let mode = frame.mode;
        let to_cell = |pos: Pos2| {
            let rel = pos - area.min;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            (
                ((rel.x / cell.x).max(0.0) as usize).min(frame.cols.saturating_sub(1)),
                ((rel.y / cell.y).max(0.0) as usize).min(frame.rows.saturating_sub(1)),
            )
        };
        let to_grid = |pos: Pos2| {
            let (col, row) = to_cell(pos);
            GridPoint::from_viewport(row, col, frame.display_offset)
        };
        let (events, mods, hovered) = ctx.input(|i| {
            (
                i.events.clone(),
                i.modifiers,
                i.pointer.hover_pos().is_some_and(|p| area.contains(p)),
            )
        });
        let m = Mods {
            shift: false,
            ctrl: mods.ctrl,
            alt: mods.alt,
        };
        // Shift bypasses mouse reporting, so text can still be selected.
        let report = mouse_reporting(mode) && !mods.shift && frame.display_offset == 0;
        let mut bytes = Vec::new();
        for ev in events {
            match ev {
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } => {
                    // Ctrl+click (Cmd+click) on a link opens it, before the
                    // application or a selection gets the click.
                    if button == egui::PointerButton::Primary
                        && mods.command
                        && area.contains(pos)
                        && let Some(l) = link_at(frame, area, cell, pos)
                    {
                        if pressed {
                            out.open_link = Some(l.clone());
                        }
                        continue;
                    }
                    let b = match button {
                        egui::PointerButton::Primary => MouseButton::Left,
                        egui::PointerButton::Middle => MouseButton::Middle,
                        egui::PointerButton::Secondary => MouseButton::Right,
                        _ => continue,
                    };
                    if report && (area.contains(pos) || self.reported_button.is_some()) {
                        let (col, row) = to_cell(pos);
                        let action = if pressed {
                            self.reported_button = Some(b);
                            MouseAction::Press
                        } else {
                            self.reported_button = None;
                            MouseAction::Release
                        };
                        bytes
                            .extend(encode_mouse(b, action, col, row, m, mode).unwrap_or_default());
                        self.last_cell = Some((col, row));
                        continue;
                    }
                    if b != MouseButton::Left {
                        continue;
                    }
                    if pressed && area.contains(pos) {
                        let p = to_grid(pos);
                        let count = match self.clicks {
                            Some((t, q, n))
                                if q == p && t.elapsed() < Duration::from_millis(400) =>
                            {
                                n % 3 + 1
                            }
                            _ => 1,
                        };
                        self.clicks = Some((Instant::now(), p, count));
                        let term = session.terminal();
                        self.selection = Some(match count {
                            2 => Selection::word_at(&term, p),
                            3 => Selection::line_at(&term, p),
                            _ => Selection::new(p),
                        });
                        drop(term);
                        self.dragging = count == 1;
                        if count > 1 && copy_on_select {
                            out.copy = self.selected_text(session);
                        }
                    } else if !pressed && self.dragging {
                        if let Some(s) = &mut self.selection {
                            s.head = to_grid(pos);
                        }
                        self.dragging = false;
                        if copy_on_select {
                            out.copy = self.selected_text(session);
                        }
                    }
                }
                Event::PointerMoved(pos) => {
                    if report && (area.contains(pos) || self.reported_button.is_some()) {
                        let cellpos = to_cell(pos);
                        if self.last_cell != Some(cellpos) {
                            self.last_cell = Some(cellpos);
                            let b = self.reported_button.unwrap_or(MouseButton::None);
                            bytes.extend(
                                encode_mouse(b, MouseAction::Motion, cellpos.0, cellpos.1, m, mode)
                                    .unwrap_or_default(),
                            );
                        }
                    } else if self.dragging
                        && let Some(s) = &mut self.selection
                    {
                        s.head = to_grid(pos);
                    }
                }
                // Ctrl+wheel (Cmd+wheel on macOS) zooms instead of scrolling.
                Event::MouseWheel {
                    unit,
                    delta,
                    modifiers,
                    ..
                } if hovered && (modifiers.ctrl || modifiers.mac_cmd) => {
                    let notches = match unit {
                        egui::MouseWheelUnit::Line => delta.y,
                        egui::MouseWheelUnit::Page => delta.y * 3.0,
                        // Touchpads: about 50 points per step.
                        egui::MouseWheelUnit::Point => delta.y / 50.0,
                    };
                    self.zoom_acc += notches;
                }
                Event::MouseWheel { unit, delta, .. } if hovered => {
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
        // At most one point per frame: some X servers deliver a wheel
        // notch twice (core and XInput2 events), which would make every
        // notch two points.
        if self.zoom_acc.abs() >= 1.0 {
            out.zoom = self.zoom_acc.signum();
            self.zoom_acc = 0.0;
        }
        let whole = self.scroll_acc.trunc();
        if whole != 0.0 {
            self.scroll_acc -= whole;
            #[allow(clippy::cast_possible_truncation)]
            let n = whole as i32;
            let pos = ctx.input(|i| i.pointer.hover_pos()).unwrap_or(area.min);
            let (col, row) = to_cell(pos);
            if report {
                let b = if n > 0 {
                    MouseButton::WheelUp
                } else {
                    MouseButton::WheelDown
                };
                for _ in 0..n.unsigned_abs() {
                    bytes.extend(
                        encode_mouse(b, MouseAction::Press, col, row, m, mode).unwrap_or_default(),
                    );
                }
            } else if mode.contains(TermMode::ALT_SCREEN) {
                // Alternate scroll: the wheel moves through less/vim/htop.
                let k = if n > 0 { Key::Up } else { Key::Down };
                for _ in 0..n.unsigned_abs() * 3 {
                    bytes.extend(encode_key(k, Mods::default(), mode).unwrap_or_default());
                }
            } else {
                session.terminal().scroll(n * 3);
            }
        }
        if !bytes.is_empty() {
            session.send_mouse(bytes);
        }
    }

    fn context_menu(
        &mut self,
        response: &egui::Response,
        session: &dyn TermIo,
        out: &mut ViewOutput,
    ) {
        // With mouse reporting on, the right button belongs to the
        // application unless Shift is held.
        let reporting = mouse_reporting(session.terminal().term().mode().to_owned())
            && !response.ctx.input(|i| i.modifiers.shift);
        if reporting {
            return;
        }
        response.context_menu(|ui| {
            if let Some(l) = self.menu_link.clone() {
                let open_ok = crate::links::classify(&l.url).is_ok();
                if ui
                    .add_enabled(open_ok, egui::Button::new("Open link"))
                    .clicked()
                {
                    out.open_link = Some(l.clone());
                    ui.close();
                }
                if ui.button("Copy link").clicked() {
                    out.copy = Some(l.url.clone());
                    ui.close();
                }
                ui.separator();
            }
            let has_selection = self.selection.as_ref().is_some_and(|s| !s.is_empty());
            if ui
                .add_enabled(has_selection, egui::Button::new("Copy"))
                .clicked()
            {
                out.copy = self.selected_text(session);
                ui.close();
            }
            if ui.button("Paste").clicked() {
                self.request_paste(ui.ctx());
                ui.close();
            }
            ui.separator();
            if ui.button("Select all").clicked() {
                self.select_all(session);
                ui.close();
            }
            if !self.menu.is_empty() {
                ui.separator();
            }
            for item in &self.menu {
                match item {
                    MenuItem::Button(label, code) => {
                        if ui.button(label).clicked() {
                            out.menu = Some(*code);
                            ui.close();
                        }
                    }
                    MenuItem::Check(label, on, code) => {
                        let mut on = *on;
                        if ui.checkbox(&mut on, label).clicked() {
                            out.menu = Some(*code);
                            ui.close();
                        }
                    }
                    MenuItem::Sub(label, entries) => {
                        ui.add_enabled_ui(!entries.is_empty(), |ui| {
                            ui.menu_button(label, |ui| {
                                for (label, code) in entries {
                                    if ui.button(label).clicked() {
                                        out.menu = Some(*code);
                                        ui.close();
                                    }
                                }
                            });
                        });
                    }
                    MenuItem::Separator => {
                        ui.separator();
                    }
                }
            }
        });
    }
}

/// The link at `pos`, if any.
fn link_at(frame: &Frame, area: Rect, cell: Vec2, pos: Pos2) -> Option<&crate::render::Link> {
    let rel = pos - area.min;
    if rel.x < 0.0 || rel.y < 0.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (col, row) = ((rel.x / cell.x) as usize, (rel.y / cell.y) as usize);
    frame.links.iter().find(|l| l.contains(row, col))
}

/// The rectangle of `cols` cells from (`col`, `row`), its edges on whole
/// physical pixels. With a cell height like 15.6 px the edges fall between
/// pixels, and egui's anti-aliasing then leaves a faint seam of the
/// background between two filled rows (dark lines across mc's panels).
/// Each edge is rounded from the cell boundary alone, so neighbours share
/// it exactly.
#[allow(clippy::cast_precision_loss)]
fn cell_rect(area: Rect, cell: Vec2, ppp: f32, col: usize, row: usize, cols: usize) -> Rect {
    let snap = |v: f32| (v * ppp).round() / ppp;
    let x = |c: usize| snap(area.min.x + c as f32 * cell.x);
    let y = |r: usize| snap(area.min.y + r as f32 * cell.y);
    Rect::from_min_max(
        Pos2::new(x(col), y(row)),
        Pos2::new(x(col + cols), y(row + 1)),
    )
}

fn paint(painter: &egui::Painter, frame: &Frame, area: Rect, cell: Vec2, font: &FontId) {
    painter.rect_filled(area, CornerRadius::ZERO, color(frame.background));
    let ppp = painter.ctx().pixels_per_point();
    for (row, runs) in frame.lines.iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let y = area.min.y + row as f32 * cell.y;
        for run in runs {
            #[allow(clippy::cast_precision_loss)]
            let x = area.min.x + run.col as f32 * cell.x;
            if run.style.bg != frame.background {
                painter.rect_filled(
                    cell_rect(area, cell, ppp, run.col, row, run.cols),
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
                    font_id: font.clone(),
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
                // No bold face API in egui: draw twice, one pixel apart.
                painter.galley(pos + Vec2::new(1.0 / ppp, 0.0), galley.clone(), fg);
            }
            painter.galley(pos, galley, fg);
        }
    }
    if let Some(c) = &frame.cursor {
        let r = cell_rect(area, cell, ppp, c.col, c.row, c.cols);
        let cc = color(frame.cursor_color);
        match c.kind {
            CursorKind::Block => {
                painter.rect_filled(r, CornerRadius::ZERO, cc);
                if !c.text.trim().is_empty() {
                    let fg = color(frame.cursor_text);
                    let galley = painter.layout_no_wrap(c.text.clone(), font.clone(), fg);
                    if c.bold {
                        painter.galley(r.min + Vec2::new(1.0 / ppp, 0.0), galley.clone(), fg);
                    }
                    painter.galley(r.min, galley, fg);
                }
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

/// Map an egui key to a terminal key. Plain printable keys return `None`:
/// they arrive as `Event::Text`. With Ctrl or Alt (but not both: AltGr) they
/// become `Key::Char`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_rects_sit_on_whole_pixels_and_touch() {
        let area = Rect::from_min_size(Pos2::new(10.3, 20.7), Vec2::new(500.0, 400.0));
        let cell = Vec2::new(8.4, 15.6);
        for ppp in [1.0_f32, 1.25, 2.0] {
            for row in 0..20 {
                let a = cell_rect(area, cell, ppp, 3, row, 5);
                let b = cell_rect(area, cell, ppp, 3, row + 1, 5);
                let c = cell_rect(area, cell, ppp, 8, row, 2);
                assert_eq!(a.max.y, b.min.y, "rows touch");
                assert_eq!(a.max.x, c.min.x, "columns touch");
                for v in [a.min.x, a.min.y, a.max.x, a.max.y] {
                    assert!(((v * ppp) - (v * ppp).round()).abs() < 1e-3, "{v} at {ppp}");
                }
            }
        }
    }
}
