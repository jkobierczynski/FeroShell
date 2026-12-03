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
    /// Edit › Stop following at a match: this terminal's own pattern.
    fn stop_at(&self) -> Option<std::sync::Arc<crate::highlight::Highlighter>> {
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
    /// Files on the clipboard to upload and type the paths of
    /// ([`Habits::paste_files`]).
    pub paste_files: Vec<std::path::PathBuf>,
    /// An image on the clipboard to upload and type the path of.
    pub paste_image: Option<std::sync::Arc<egui::ColorImage>>,
}

/// The PuTTY habits of Edit (Copy on select, Right-click pastes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Habits {
    /// Copy a selection as soon as it is made.
    pub copy_on_select: bool,
    /// A right click pastes; Shift+right click (or a right click on a
    /// link) still brings up the menu.
    pub right_click_paste: bool,
    /// Session › Coding agents › Paste and drop files: a paste of files or
    /// an image comes back in [`ViewOutput`] to be uploaded.
    pub paste_files: bool,
    /// Settings › Font ligatures: cells are shaped together, so a font's
    /// ligatures join them.
    pub ligatures: bool,
    /// Session › Coding agents › Shift+Enter types a new line.
    pub shift_enter: crate::input::ShiftEnter,
    /// Session › Coding agents › Kitty keyboard protocol.
    pub kitty_keyboard: bool,
}

/// The files copied in a file manager, if the clipboard holds any.
fn clipboard_files() -> Option<Vec<std::path::PathBuf>> {
    arboard::Clipboard::new()
        .ok()?
        .get()
        .file_list()
        .ok()
        .filter(|f| !f.is_empty())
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
    /// The match stopped at: its row in the view (which holds still while
    /// output goes on, so its grid line moves) and columns, and the
    /// selection last made of it.
    stop_sel: Option<(i32, usize, usize, Option<Selection>)>,
    selection: Option<Selection>,
    dragging: bool,
    scroll_acc: f32,
    /// Ctrl+wheel not yet worth a whole point.
    zoom_acc: f32,
    /// Button held while the application tracks the mouse.
    reported_button: Option<MouseButton>,
    last_cell: Option<(usize, usize)>,
    /// [`Habits::paste_files`], as of the last draw.
    paste_files: bool,
    /// [`Habits::shift_enter`], as of the last draw.
    shift_enter: crate::input::ShiftEnter,
    /// Files a paste asked for found on the clipboard, for [`ViewOutput`].
    pending_files: Vec<std::path::PathBuf>,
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
    /// The match last scrolled across to (word wrap off).
    revealed_mark: Option<crate::find::Hit>,
    /// Shift+wheel or a sideways wheel not yet worth a whole column.
    hscroll_acc: f32,
    /// A scroll bar's thumb being dragged: which, and where in the thumb
    /// it was grabbed (points from its start).
    bar_drag: Option<(Bar, f32)>,
    /// Gliding through the scrollback to a place right-clicked on the
    /// scroll bar.
    glide: Option<Glide>,
    /// Edit › Suggest commands as you type: the histories and this
    /// terminal's host, set by the window before drawing (`None`: off).
    pub suggest: Option<(crate::history_store::Histories, String)>,
    /// The line being typed, followed on the screen.
    pub typing: crate::suggest::Tracker,
    /// The suggestion showing after the cursor.
    ghost: Option<Ghost>,
}

/// A suggestion showing greyed after the cursor.
#[derive(Debug, Clone)]
struct Ghost {
    /// The whole command.
    line: String,
    /// What is not typed yet.
    rest: String,
    /// How many choices there are (Ctrl+Up and Ctrl+Down go through them).
    count: usize,
}

/// A glide through the scrollback: from one view offset (lines back from
/// the bottom) to another, along an S-curve.
#[derive(Debug, Clone, Copy)]
struct Glide {
    from: f32,
    to: f32,
    since: Instant,
}

/// How long a glide takes, in seconds.
const GLIDE_SECS: f32 = 2.5;
/// How near the right edge, in points, the pointer shows the scroll bar.
const NEAR_EDGE: f32 = 24.0;

/// An S-curve from 0 to 1 over `t` in 0..=1: slow, fast, slow (a
/// logistic curve, stretched to start at 0 and end at 1).
fn sigmoid(t: f32) -> f32 {
    const K: f32 = 10.0;
    let f = |x: f32| 1.0 / (1.0 + (-K * (x - 0.5)).exp());
    ((f(t) - f(0.0)) / (f(1.0) - f(0.0))).clamp(0.0, 1.0)
}

/// Scroll terminal `t` so the view is `offset` lines back from the bottom.
fn scroll_to(t: &mut fero_core::term::Terminal, frame: &Frame, offset: usize) {
    let now = t.term().grid().display_offset();
    let offset = offset.min(frame.history);
    let d = i32::try_from(offset).unwrap_or(0) - i32::try_from(now).unwrap_or(0);
    if d != 0 {
        t.scroll(d);
    }
}

/// A terminal's scroll bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bar {
    /// Through the scrollback, on the right.
    Vertical,
    /// Across long lines (word wrap off), along the bottom.
    Horizontal,
}

/// How thick a scroll bar is, and its thumb's least length, in points.
const BAR: f32 = 8.0;
const THUMB_MIN: f32 = 24.0;

/// A thumb `len` long at `pos` (both shares of the track, 0..=1) on
/// `track`, along `bar`'s direction.
fn thumb_rect(track: Rect, bar: Bar, len: f32, pos: f32) -> Rect {
    match bar {
        Bar::Vertical => {
            let h = (track.height() * len).max(THUMB_MIN).min(track.height());
            let y = track.min.y + (track.height() - h) * pos;
            Rect::from_min_size(Pos2::new(track.min.x, y), Vec2::new(track.width(), h))
        }
        Bar::Horizontal => {
            let w = (track.width() * len).max(THUMB_MIN).min(track.width());
            let x = track.min.x + (track.width() - w) * pos;
            Rect::from_min_size(Pos2::new(x, track.min.y), Vec2::new(w, track.height()))
        }
    }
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
        // Files copied in a file manager have no text for egui to paste.
        if self.paste_files
            && let Some(files) = clipboard_files()
        {
            self.pending_files = files;
            ctx.request_repaint();
            return;
        }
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
        habits: Habits,
    ) -> ViewOutput {
        let copy_on_select = habits.copy_on_select;
        let ctx = ui.ctx().clone();
        let mut out = ViewOutput::default();
        self.paste_files = habits.paste_files;
        self.shift_enter = habits.shift_enter;
        out.paste_files = std::mem::take(&mut self.pending_files);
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
        paint(ui.painter(), &frame, area, cell, font, habits.ligatures);
        self.ghost = self.find_ghost(session, &frame, focused);
        if let (Some(g), Some(c)) = (&self.ghost, &frame.cursor) {
            paint_ghost(
                ui.painter(),
                &frame,
                c,
                &g.rest,
                area,
                cell,
                font,
                &self.theme,
            );
        }
        // The find bar moved to a match out of view across: show it.
        if self.current_mark != self.revealed_mark {
            self.revealed_mark = self.current_mark;
            if let Some(h) = self.current_mark
                && !frame.wraps
            {
                session.terminal().reveal_column(h.start.1);
            }
        }
        let on_bar = self.scroll_bars(ui, response.id, session, &frame, area);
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
        } else if on_bar {
            // The scroll bar has the pointer: no selection, no clicks for
            // the program; the wheel still scrolls.
            self.pointer(&ctx, session, &frame, area, cell, copy_on_select, &mut out);
            self.dragging = false;
        } else {
            self.pointer(&ctx, session, &frame, area, cell, copy_on_select, &mut out);
        }
        if response.secondary_clicked() {
            self.menu_link.clone_from(&hovered_link);
        }
        // Edit › Right-click pastes: the right button pastes, unless the
        // program has the mouse, Shift is held or it is on a link (then the
        // menu, as without it).
        let paste_click = habits.right_click_paste
            && response.secondary_clicked()
            && !on_bar
            && hovered_link.is_none()
            && !ctx.input(|i| i.modifiers.shift)
            && !mouse_reporting(session.terminal().term().mode().to_owned());
        if paste_click {
            self.request_paste(&ctx);
        } else {
            self.context_menu(&response, session, &mut out);
        }
        if hovered_link.is_some() && ctx.input(|i| i.modifiers.command) {
            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
        } else if response.hovered() {
            ctx.set_cursor_icon(egui::CursorIcon::Text);
        }
        out
    }

    /// The suggestion for the line typed now, if one shows: suggestions
    /// on, the terminal focused, at the bottom of the main screen, and the
    /// cursor at the end of a line typed at a prompt. Keeps a command an
    /// earlier Enter ran, once it is answered.
    fn find_ghost(&mut self, session: &dyn TermIo, frame: &Frame, focused: bool) -> Option<Ghost> {
        let Some((histories, key)) = &self.suggest else {
            self.typing.reset();
            return None;
        };
        let t = session.terminal();
        if let Some(line) = self.typing.poll(&t) {
            histories.record(key, &line);
        }
        if !focused
            || frame.display_offset != 0
            || frame.hscroll != 0
            || frame.cursor.is_none()
            || frame.mode.contains(TermMode::ALT_SCREEN)
            || self.stopped.is_some()
        {
            return None;
        }
        let typed = self.typing.line(&t)?.before;
        drop(t);
        let choices = histories.choices(key, &typed);
        if choices.is_empty() {
            return None;
        }
        let line = choices.get(self.typing.choice % choices.len())?.clone();
        let rest = line.get(typed.len()..)?.to_owned();
        Some(Ghost {
            line,
            rest,
            count: choices.len(),
        })
    }

    /// Follows bytes typed (before they go to the host), keeping a command
    /// an earlier Enter ran.
    fn track(&mut self, session: &dyn TermIo, bytes: &[u8]) {
        if let Some((histories, key)) = &self.suggest {
            // What shows was for the line before this key.
            self.ghost = None;
            if let Some(line) = self.typing.typed(&session.terminal(), bytes) {
                histories.record(key, &line);
            }
        }
    }

    /// A suggestion key: Right arrow or End takes the rest of the
    /// suggestion showing, Ctrl+Right its next word, Ctrl+Up and Ctrl+Down
    /// show another, Shift+Delete forgets it. `false` when it is not one
    /// (or nothing shows): the key goes to the terminal.
    fn ghost_key(
        &mut self,
        session: &dyn TermIo,
        pending: &mut Vec<u8>,
        key: EKey,
        m: Modifiers,
    ) -> bool {
        let Some(g) = self.ghost.clone() else {
            return false;
        };
        let plain = !m.ctrl && !m.alt && !m.shift && !m.mac_cmd;
        let ctrl = m.ctrl && !m.alt && !m.shift;
        match key {
            EKey::ArrowRight | EKey::End if plain => {
                self.type_ghost(session, pending, &g.rest);
            }
            EKey::ArrowRight if ctrl => {
                self.type_ghost(session, pending, crate::suggest::next_word(&g.rest));
            }
            EKey::ArrowUp | EKey::ArrowDown if ctrl && g.count > 1 => {
                let n = g.count;
                self.typing.choice = if key == EKey::ArrowDown {
                    (self.typing.choice + 1) % n
                } else {
                    (self.typing.choice + n - 1) % n
                };
            }
            EKey::Delete if m.shift && !m.ctrl && !m.alt => {
                if let Some((histories, k)) = &self.suggest {
                    histories.remove(k, &g.line);
                }
                self.ghost = None;
            }
            _ => return false,
        }
        true
    }

    /// Types `text` of a suggestion, as if typed (broadcast too).
    fn type_ghost(&mut self, session: &dyn TermIo, pending: &mut Vec<u8>, text: &str) {
        if text.is_empty() {
            return;
        }
        self.track(session, text.as_bytes());
        type_text(session, pending, text);
    }

    /// A stop rule matched new output: stop following at that line (a
    /// third from the top of the view) while output goes on. Following
    /// again (scrolled to the bottom) ends it.
    fn follow_stop(&mut self, session: &dyn TermIo) {
        let hit = session.take_stop();
        let own = session.stop_at();
        let mut t = session.terminal();
        let offset = t.term().grid().display_offset();
        if offset == 0 {
            self.stopped = None;
            self.stop_sel = None;
        }
        // Keep the match selected as the lines move under the still view,
        // unless the user selected something else.
        if let Some((row, first, end, made)) = &mut self.stop_sel {
            let line = *row - i32::try_from(offset).unwrap_or(0);
            if self.selection == *made {
                let sel = Selection {
                    anchor: GridPoint { line, col: *first },
                    head: GridPoint { line, col: *end },
                };
                self.selection = Some(sel);
                *made = Some(sel);
            } else {
                self.stop_sel = None;
            }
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
                    col: t.grid_columns().saturating_sub(1),
                },
            }
            .text(&t)
        };
        // Where on the line it matched (characters), to select it.
        let span = |l: i32| {
            let text = text(l);
            let at = own
                .as_ref()
                .and_then(|o| o.stop_span(&text))
                .or_else(|| rules.stop_span(&text))?;
            let col = |b: usize| text.get(..b).map_or(0, |s| s.chars().count());
            Some((col(at.0), col(at.1)))
        };
        // Counted lines and grid lines drift apart (a screen cleared
        // into the scrollback, wrapped lines): look near the guess first,
        // up to two screens away.
        let found = (0..rows * 2 + 8)
            .flat_map(|d| [guess - d, guess + d])
            .filter(|l| (-history..rows).contains(l))
            .find_map(|l| span(l).map(|s| (l, Some(s))));
        let (line, cols) = found.unwrap_or((guess, None));
        if history == 0 || line < -history {
            // Nothing to scroll back to, or already gone from the scrollback.
            return;
        }
        // The line on the middle row, where the eye finds it first.
        let offset = ((rows - 1) / 2 - line).clamp(1, history);
        t.scroll(offset);
        if let Some((first, end)) = cols.filter(|(a, b)| b > a) {
            let sel = Selection {
                anchor: GridPoint { line, col: first },
                head: GridPoint { line, col: end - 1 },
            };
            self.selection = Some(sel);
            self.stop_sel = Some((line + offset, first, end - 1, Some(sel)));
        }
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
        // Typing brings the cursor back into view (word wrap off,
        // scrolled across).
        if events
            .iter()
            .any(|e| matches!(e, Event::Text(_) | Event::Key { pressed: true, .. }))
        {
            self.glide = None;
        }
        if frame.hscroll > 0
            && events.iter().any(|e| {
                matches!(
                    e,
                    Event::Text(_) | Event::Paste(_) | Event::Key { pressed: true, .. }
                )
            })
        {
            session.terminal().reveal_cursor();
        }
        for ev in events {
            match ev {
                Event::Text(t) => {
                    // Ctrl or Alt combinations are handled as keys; Ctrl+Alt
                    // is AltGr on Windows and produces real text.
                    if mods.ctrl == mods.alt && !mods.mac_cmd {
                        self.track(session, t.as_bytes());
                        type_text(session, &mut bytes, &t);
                    }
                }
                Event::Ime(egui::ImeEvent::Commit(t)) => {
                    self.track(session, t.as_bytes());
                    type_text(session, &mut bytes, &t);
                }
                Event::PasteImage(image) if self.paste_files => {
                    out.paste_image = Some(image);
                    self.paste_requested = false;
                }
                Event::Paste(t) => {
                    // egui turns plain Ctrl+V into Paste; the shell wants ^V
                    // (literal next). Ctrl+Shift+V, Shift+Insert and the
                    // menu are real pastes.
                    if !mac && !self.paste_requested && mods.ctrl && !mods.shift {
                        self.track(session, &[0x16]);
                        type_byte(session, &mut bytes, 0x16);
                    } else if self.paste_files
                        && let Some(files) = clipboard_files()
                    {
                        // A file manager's copy with the paths as text too.
                        out.paste_files = files;
                    } else {
                        // Followed as typed text (without the brackets).
                        let text = t.replace("\r\n", "\r").replace('\n', "\r");
                        self.track(session, text.as_bytes());
                        bytes.extend(encode_paste(&t, mode));
                    }
                    self.paste_requested = false;
                }
                Event::Copy => {
                    if mac {
                        out.copy = self.selected_text(session);
                    } else {
                        // Ctrl+C: egui turns it into Copy; the shell wants ^C.
                        self.track(session, &[0x03]);
                        type_byte(session, &mut bytes, 0x03);
                    }
                }
                Event::Cut if !mac => {
                    self.track(session, &[0x18]);
                    type_byte(session, &mut bytes, 0x18);
                }
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if self.ghost_key(session, &mut bytes, key, modifiers) {
                        self.selection = None;
                    } else if modifiers.shift && key == EKey::PageUp {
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
                        if let Some(b) = encode_key(k, m, mode, self.shift_enter) {
                            // Keep the order: text so far, then the key.
                            if !bytes.is_empty() {
                                session.send(std::mem::take(&mut bytes));
                            }
                            self.selection = None;
                            self.track(session, &b);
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
        // Selections are in the grid's columns (word wrap off: scrolled
        // across by `hscroll`).
        let to_grid = |pos: Pos2| {
            let (col, row) = to_cell(pos);
            GridPoint::from_viewport(row, col + frame.hscroll, frame.display_offset)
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
                // Word wrap off: Shift+wheel or a sideways wheel scrolls
                // across the long lines.
                Event::MouseWheel {
                    unit,
                    delta,
                    modifiers,
                    ..
                } if hovered
                    && frame.line_width > frame.cols
                    && (delta.x != 0.0 || modifiers.shift) =>
                {
                    let d = if delta.x == 0.0 { delta.y } else { delta.x };
                    self.hscroll_acc -= match unit {
                        egui::MouseWheelUnit::Line => d * 3.0,
                        egui::MouseWheelUnit::Page => d * 20.0,
                        egui::MouseWheelUnit::Point => d / cell.x,
                    };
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
        let across = self.hscroll_acc.trunc();
        if across != 0.0 {
            self.hscroll_acc -= across;
            #[allow(clippy::cast_possible_truncation)]
            session.terminal().scroll_columns(across as i32);
        }
        let whole = self.scroll_acc.trunc();
        if whole != 0.0 {
            self.glide = None;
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
                    bytes.extend(
                        encode_key(k, Mods::default(), mode, self.shift_enter).unwrap_or_default(),
                    );
                }
            } else {
                session.terminal().scroll(n * 3);
            }
        }
        if !bytes.is_empty() {
            session.send_mouse(bytes);
        }
    }

    /// The see-through scroll bars. The one on the right moves through the
    /// scrollback: it shows while the view is scrolled back, or while the
    /// pointer is near the right edge (and there is scrollback, on the
    /// main screen). The one along the bottom scrolls across long lines
    /// (word wrap off, a line in view wider than the pane). Brighter under
    /// the pointer. Dragging a thumb or clicking the track moves at once;
    /// a right click on the right one's track glides there. Whether the
    /// pointer is on (or dragging) one, so the terminal leaves the click
    /// alone.
    #[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
    fn scroll_bars(
        &mut self,
        ui: &mut egui::Ui,
        id: egui::Id,
        session: &dyn TermIo,
        frame: &Frame,
        area: Rect,
    ) -> bool {
        let pointer = ui.ctx().input(|i| i.pointer.interact_pos());
        let near_right = pointer.is_some_and(|p| area.contains(p) && p.x >= area.max.x - NEAR_EDGE);
        let history = frame.history > 0 && !frame.mode.contains(TermMode::ALT_SCREEN);
        let vertical = history
            && (frame.display_offset > 0
                || near_right
                || self.glide.is_some()
                || self.bar_drag.is_some_and(|(b, _)| b == Bar::Vertical));
        if !history {
            self.glide = None;
        }
        let horizontal = frame.line_width > frame.cols;
        if !vertical && !horizontal {
            self.bar_drag = None;
            return false;
        }
        let mut on_bar = false;
        let mut bars = Vec::new();
        if vertical {
            let bottom = if horizontal { BAR } else { 0.0 };
            let track = Rect::from_min_max(
                Pos2::new(area.max.x - BAR, area.min.y),
                Pos2::new(area.max.x, area.max.y - bottom),
            );
            let total = (frame.history + frame.rows) as f32;
            let top = (frame.history - frame.display_offset.min(frame.history)) as f32;
            bars.push((
                Bar::Vertical,
                track,
                frame.rows as f32 / total,
                top / frame.history.max(1) as f32,
            ));
        }
        if horizontal {
            let right = if vertical { BAR } else { 0.0 };
            let track = Rect::from_min_max(
                Pos2::new(area.min.x, area.max.y - BAR),
                Pos2::new(area.max.x - right, area.max.y),
            );
            let room = (frame.line_width - frame.cols) as f32;
            bars.push((
                Bar::Horizontal,
                track,
                frame.cols as f32 / frame.line_width as f32,
                (frame.hscroll as f32 / room).min(1.0),
            ));
        }
        for (bar, track, len, pos) in bars {
            let thumb = thumb_rect(track, bar, len, pos);
            let r = ui.interact(
                track,
                id.with(("bar", bar == Bar::Vertical)),
                Sense::click_and_drag(),
            );
            let along = |p: Pos2| match bar {
                Bar::Vertical => p.y - track.min.y,
                Bar::Horizontal => p.x - track.min.x,
            };
            let (track_len, thumb_len, thumb_at) = match bar {
                Bar::Vertical => (track.height(), thumb.height(), thumb.min.y - track.min.y),
                Bar::Horizontal => (track.width(), thumb.width(), thumb.min.x - track.min.x),
            };
            // Where the thumb's start goes for a pointer at `p` held `grab`
            // into it, as a share of the track.
            let share_at = |p: Pos2, grab: f32| {
                ((along(p) - grab) / (track_len - thumb_len).max(1.0)).clamp(0.0, 1.0)
            };
            if r.drag_started() || r.clicked() {
                let p = pointer.map_or(0.0, along);
                // On the thumb: drag it from where it was taken; on the
                // track: the thumb's middle jumps there.
                let grab = if (thumb_at..thumb_at + thumb_len).contains(&p) {
                    p - thumb_at
                } else {
                    thumb_len / 2.0
                };
                self.bar_drag = Some((bar, grab));
                self.glide = None;
            }
            if bar == Bar::Vertical
                && r.secondary_clicked()
                && let Some(p) = pointer
            {
                // Right click: glide so the thumb's middle comes there.
                let share = share_at(p, thumb_len / 2.0);
                let to = frame.history as f32 * (1.0 - share);
                self.glide = Some(Glide {
                    from: frame.display_offset as f32,
                    to,
                    since: Instant::now(),
                });
                self.bar_drag = None;
            }
            let dragging = self.bar_drag.is_some_and(|(b, _)| b == bar);
            if dragging && let Some(p) = pointer {
                let grab = self.bar_drag.map_or(0.0, |(_, g)| g);
                let share = share_at(p, grab);
                let mut t = session.terminal();
                match bar {
                    Bar::Vertical => {
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let top = (share * frame.history as f32).round() as usize;
                        scroll_to(&mut t, frame, frame.history - top.min(frame.history));
                    }
                    Bar::Horizontal => {
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let col = (share * (frame.line_width - frame.cols) as f32).round() as usize;
                        t.set_hscroll(col);
                    }
                }
                ui.ctx().request_repaint();
            }
            if dragging && !r.dragged() && !r.drag_started() && !r.clicked() {
                self.bar_drag = None;
            }
            let hot = dragging || r.hovered();
            on_bar |= hot || r.is_pointer_button_down_on();
            let alpha = if hot { 150 } else { 60 };
            let bg = frame.background;
            // Light on dark themes, dark on light ones.
            let light = u16::from(bg.0) + u16::from(bg.1) + u16::from(bg.2) < 384;
            let shade = if light { 220 } else { 40 };
            let painter = ui.painter();
            if hot {
                painter.rect_filled(
                    track,
                    CornerRadius::same(4),
                    Color32::from_rgba_unmultiplied(shade, shade, shade, 25),
                );
            }
            painter.rect_filled(
                thumb.shrink(1.0),
                CornerRadius::same(3),
                Color32::from_rgba_unmultiplied(shade, shade, shade, alpha),
            );
        }
        // A glide under way: the next step.
        if let Some(g) = self.glide {
            let t = g.since.elapsed().as_secs_f32() / GLIDE_SECS;
            let at = g.from + (g.to - g.from) * sigmoid(t.min(1.0));
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            scroll_to(&mut session.terminal(), frame, at.round().max(0.0) as usize);
            if t >= 1.0 {
                self.glide = None;
            } else {
                ui.ctx().request_repaint();
            }
        }
        on_bar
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

/// A suggestion greyed after the cursor, as far as the row goes: the
/// first character on the cursor (in the cursor's text colour on a block).
#[allow(clippy::too_many_arguments)]
fn paint_ghost(
    painter: &egui::Painter,
    frame: &Frame,
    cursor: &crate::render::Cursor,
    rest: &str,
    area: Rect,
    cell: Vec2,
    font: &FontId,
    theme: &crate::theme::Theme,
) {
    let (fg, bg) = (theme.foreground, frame.background);
    let mix = |a: u8, b: u8| u8::try_from((u16::from(a) + u16::from(b)) / 2).unwrap_or(a);
    let grey = color(Rgb(mix(fg.0, bg.0), mix(fg.1, bg.1), mix(fg.2, bg.2)));
    let mut col = cursor.col;
    for (i, ch) in rest.chars().enumerate() {
        if ch.is_control() {
            break;
        }
        let on_block = i == 0 && matches!(cursor.kind, CursorKind::Block);
        let c = if on_block {
            color(frame.cursor_text)
        } else {
            grey
        };
        let galley = painter.layout_no_wrap(ch.to_string(), font.clone(), c);
        let w = if galley.size().x > cell.x * 1.5 { 2 } else { 1 };
        if col + w > frame.cols {
            break;
        }
        #[allow(clippy::cast_precision_loss)]
        let pos = Pos2::new(
            area.min.x + col as f32 * cell.x,
            area.min.y + cursor.row as f32 * cell.y,
        );
        if !on_block {
            // Over whatever the screen shows there (nothing, at the end
            // of a typed line).
            let ppp = painter.ctx().pixels_per_point();
            painter.rect_filled(
                cell_rect(area, cell, ppp, col, cursor.row, w),
                CornerRadius::ZERO,
                color(bg),
            );
        }
        painter.galley(pos, galley, c);
        col += w;
    }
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

/// The layout of `run`. egui shapes text with the font's features on;
/// without Settings › Font ligatures the terminal fonts are loaded with
/// their ligature features taken out ([`crate::fonts::install`]), so a run
/// is simply laid out whole. With ligatures the cursor's cell is shaped
/// apart: a ligature never runs under the cursor (as in FeroSSH; colour
/// changes and the selection already end a run).
fn shaped(
    run: &crate::render::Run,
    ligatures: bool,
    cursor: Option<usize>,
    format: TextFormat,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    if !ligatures {
        job.append(&run.text, 0.0, format);
        return job;
    }
    for part in pieces(run, cursor) {
        let start = job.text.len();
        job.text.push_str(&run.text[part]);
        // Sections of their own: `append` would merge equal formats.
        job.sections.push(egui::text::LayoutSection {
            leading_space: 0.0,
            byte_range: egui::text::ByteIndex(start)..egui::text::ByteIndex(job.text.len()),
            format: format.clone(),
        });
    }
    job
}

/// The parts of `run` (byte ranges of its text) shaped apart with
/// ligatures on: the whole run, but the cursor's cell on its own.
fn pieces(run: &crate::render::Run, cursor: Option<usize>) -> Vec<std::ops::Range<usize>> {
    let end = run.text.len();
    let mut cuts = vec![0, end];
    if let Some(i) = cursor
        .and_then(|c| c.checked_sub(run.col))
        .filter(|i| *i < run.starts.len())
    {
        cuts.push(run.starts[i]);
        cuts.push(run.starts.get(i + 1).copied().unwrap_or(end));
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts.windows(2).map(|w| w[0]..w[1]).collect()
}

fn paint(
    painter: &egui::Painter,
    frame: &Frame,
    area: Rect,
    cell: Vec2,
    font: &FontId,
    ligatures: bool,
) {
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
            let format = TextFormat {
                font_id: font.clone(),
                color: fg,
                italics: run.style.italic,
                underline: line(run.style.underline),
                strikethrough: line(run.style.strike),
                ..Default::default()
            };
            let cursor = frame
                .cursor
                .as_ref()
                .filter(|c| c.row == row)
                .map(|c| c.col);
            let job = shaped(run, ligatures, cursor, format);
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

    fn run(col: usize, cells: &[&str]) -> crate::render::Run {
        let mut text = String::new();
        let mut starts = Vec::new();
        for c in cells {
            starts.push(text.len());
            text.push_str(c);
        }
        crate::render::Run {
            col,
            cols: cells.len(),
            text,
            starts,
            style: crate::render::Style {
                fg: crate::render::Rgb(0, 0, 0),
                bg: crate::render::Rgb(0, 0, 0),
                bold: false,
                italic: false,
                underline: false,
                strike: false,
            },
            wide: false,
        }
    }

    #[test]
    fn with_ligatures_only_the_cursor_cell_is_shaped_apart() {
        // "a->b" at column 10; "e\u{301}" is a cell with a combining mark.
        let r = run(10, &["a", "-", ">", "e\u{301}", "b"]);
        let parts = |cursor| {
            pieces(&r, cursor)
                .into_iter()
                .map(|p| r.text[p].to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(parts(None), ["a->e\u{301}b"]);
        assert_eq!(parts(Some(12)), ["a-", ">", "e\u{301}b"]);
        assert_eq!(parts(Some(13)), ["a->", "e\u{301}", "b"]);
        assert_eq!(parts(Some(10)), ["a", "->e\u{301}b"]);
        assert_eq!(parts(Some(14)), ["a->e\u{301}", "b"]);
        // Elsewhere on the row: the run whole.
        assert_eq!(parts(Some(9)), ["a->e\u{301}b"]);
        assert_eq!(parts(Some(15)), ["a->e\u{301}b"]);
    }

    #[test]
    fn sections_are_kept_apart_and_only_with_ligatures() {
        let r = run(0, &["-", ">", "x"]);
        let format = TextFormat::default();
        let on = shaped(&r, true, Some(1), format.clone());
        assert_eq!(on.text, "->x");
        assert_eq!(on.sections.len(), 3);
        let off = shaped(&r, false, Some(1), format);
        assert_eq!(off.sections.len(), 1);
    }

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

    #[test]
    fn glides_slow_fast_slow() {
        assert!(sigmoid(0.0).abs() < 1e-6);
        assert!((sigmoid(1.0) - 1.0).abs() < 1e-6);
        assert!((sigmoid(0.5) - 0.5).abs() < 1e-6);
        // Slow at both ends, fast in the middle.
        let step = |a: f32, b: f32| sigmoid(b) - sigmoid(a);
        assert!(step(0.0, 0.1) < 0.03);
        assert!(step(0.45, 0.55) > 0.2);
        assert!(step(0.9, 1.0) < 0.03);
        let mut last = 0.0;
        for i in 1..=100 {
            #[allow(clippy::cast_precision_loss)]
            let v = sigmoid(i as f32 / 100.0);
            assert!(v >= last);
            last = v;
        }
    }

    #[test]
    fn thumbs_stay_on_their_track() {
        let track = Rect::from_min_size(Pos2::new(0.0, 0.0), Vec2::new(8.0, 200.0));
        let t = thumb_rect(track, Bar::Vertical, 0.01, 1.0);
        assert!(
            (t.height() - THUMB_MIN).abs() < 1e-3,
            "never thinner than the least"
        );
        assert!((t.max.y - 200.0).abs() < 1e-3);
        let t = thumb_rect(track, Bar::Vertical, 0.5, 0.0);
        assert_eq!((t.min.y, t.height()), (0.0, 100.0));
    }
}
