// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! tmux control mode in a tab: tmux windows are shown as tabs, panes as
//! splits laid out exactly as tmux lays them out (one terminal per pane,
//! with a one-cell border between neighbours).
//!
//! tmux is the authority: the UI asks (select a window or pane, split,
//! resize the client) and follows what tmux reports. A click gives the
//! clicked pane the keyboard at once; tmux confirms a moment later.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, FontId, Pos2, Rect, RichText, Stroke, Vec2};
use fero_core::tmux::{Layout, LayoutKind, PaneId, WindowId};

use crate::session::{SessionHandle, TmuxCmd, TmuxView, TmuxWindow};
use crate::view::{TerminalView, ViewOutput, cell_size, grid_size};

const BORDER: Color32 = Color32::from_rgb(0x55, 0x58, 0x60);
const BORDER_ACTIVE: Color32 = Color32::from_rgb(0x50, 0xc0, 0x70);

/// A new client size is sent once it has been stable this long, so
/// dragging the window edge does not make tmux redraw (and FeroShell
/// re-capture) every pane on every frame.
const RESIZE_SETTLE: Duration = Duration::from_millis(150);

/// How long a clicked pane keeps the keyboard while tmux has not yet
/// confirmed the change.
const FOCUS_GRACE: Duration = Duration::from_millis(1500);

/// Per-tab tmux state of the UI.
#[derive(Debug, Default)]
pub struct TmuxTab {
    /// The window shown; `None` shows the control-mode panel.
    pub window: Option<WindowId>,
    views: HashMap<PaneId, TerminalView>,
    /// Client size sent to tmux (or, for a split window shown as a
    /// pane, the window's size).
    pub size: Option<(u16, u16)>,
    /// A different size seen, and since when.
    pending_size: Option<((u16, u16), Instant)>,
    /// tmux's active window when last seen, to follow changes.
    last_active: Option<WindowId>,
    pending_focus: Option<(PaneId, Instant)>,
    /// In control mode (last frame).
    pub active: bool,
    /// The colours its panes draw with.
    pub theme: crate::theme::Theme,
    /// Word wrap is off in its panes.
    pub no_wrap: bool,
}

impl TmuxTab {
    /// Follow tmux's state; call once per frame per tab.
    pub fn sync(&mut self, view: Option<&TmuxView>) {
        let Some(view) = view else {
            if self.active {
                *self = Self::default();
            }
            return;
        };
        if !self.active {
            self.active = true;
            self.window = view.active_window;
        }
        if view.active_window != self.last_active {
            self.last_active = view.active_window;
            if view.active_window.is_some() {
                self.window = view.active_window;
            }
        }
        if let Some(w) = self.window
            && !view.windows.iter().any(|x| x.id == w)
        {
            self.window = view.active_window.or(view.windows.first().map(|w| w.id));
        }
        if self.window.is_none() && self.last_active.is_none() {
            self.window = view.windows.first().map(|w| w.id);
        }
        // Forget views of panes that are gone.
        let live: Vec<PaneId> = view
            .windows
            .iter()
            .filter_map(|w| w.layout.as_ref())
            .flat_map(Layout::panes)
            .collect();
        self.views.retain(|p, _| live.contains(p));
    }

    /// The pane with the keyboard in `window`.
    #[must_use]
    pub fn focused(&self, window: &TmuxWindow) -> Option<PaneId> {
        let panes = window
            .layout
            .as_ref()
            .map(Layout::panes)
            .unwrap_or_default();
        if let Some((p, at)) = self.pending_focus
            && at.elapsed() < FOCUS_GRACE
            && panes.contains(&p)
            && window.active_pane != Some(p)
        {
            return Some(p);
        }
        window
            .active_pane
            .filter(|p| panes.contains(p))
            .or(panes.first().copied())
    }

    /// Give `pane` the keyboard now, as a click does; tmux is asked too
    /// ([`TmuxCmd::SelectPane`]) and confirms a moment later.
    pub fn focus_pane(&mut self, session: &SessionHandle, pane: PaneId) {
        self.pending_focus = Some((pane, Instant::now()));
        session.tmux_command(TmuxCmd::SelectPane(pane));
    }

    /// The view of `pane` (for copy, paste and select all).
    pub fn view_mut(&mut self, pane: PaneId) -> &mut TerminalView {
        self.views.entry(pane).or_default()
    }

    /// Draw the shown window into `area`.
    #[allow(clippy::too_many_arguments)]
    pub fn show_window(
        &mut self,
        ui: &mut egui::Ui,
        area: Rect,
        session: &SessionHandle,
        window: &TmuxWindow,
        font: &FontId,
        keyboard: bool,
        habits: crate::view::Habits,
        broadcast_to: &[Box<dyn crate::view::TermIo>],
        own_size: bool,
    ) -> ViewOutput {
        let mut out = ViewOutput::default();
        let ctx = ui.ctx().clone();
        let cell = cell_size(&ctx, font);
        let size = grid_size(area, cell);
        if self.size == Some(size) {
            self.pending_size = None;
        } else {
            let since = match self.pending_size {
                Some((s, t)) if s == size => t,
                _ => {
                    let now = Instant::now();
                    self.pending_size = Some((size, now));
                    now
                }
            };
            if self.size.is_none() || since.elapsed() >= RESIZE_SETTLE {
                self.size = Some(size);
                self.pending_size = None;
                // A window shown as a native pane is sized on its own;
                // the gateway's windows take the client's size.
                session.tmux_command(if own_size {
                    TmuxCmd::ResizeWindow(window.id, size.0, size.1)
                } else {
                    TmuxCmd::Resize(size.0, size.1)
                });
            } else {
                ctx.request_repaint_after(RESIZE_SETTLE);
            }
        }
        let Some(layout) = &window.layout else {
            return out;
        };
        ui.painter().rect_filled(area, 0.0, {
            // The theme's background, so the cells left over below and
            // right of tmux's panes and the gaps between them match.
            let bg = self.theme.background;
            Color32::from_rgb(bg.0, bg.1, bg.2)
        });
        let focused = self.focused(window);
        let pane_rect = |l: &Layout| {
            Rect::from_min_size(
                area.min + Vec2::new(f32::from(l.x) * cell.x, f32::from(l.y) * cell.y),
                Vec2::new(f32::from(l.cols) * cell.x, f32::from(l.rows) * cell.y),
            )
            .intersect(area)
        };
        for p in layout.panes() {
            let Some(l) = layout.find(p) else { continue };
            let rect = pane_rect(l);
            if rect.width() < 1.0 || rect.height() < 1.0 {
                continue;
            }
            let Some(io) = session.tmux_pane(p) else {
                continue;
            };
            {
                let mut t = crate::view::TermIo::terminal(&io);
                t.set_wrap(!self.no_wrap);
                t.set_kitty_keyboard(habits.kitty_keyboard);
            }
            let view = self.views.entry(p).or_default();
            view.theme.clone_from(&self.theme);
            let fanout = crate::broadcast::Fanout {
                primary: &io,
                others: if focused == Some(p) {
                    broadcast_to
                } else {
                    &[]
                },
                shift_enter: habits.shift_enter,
            };
            let o = view.show(
                ui,
                rect,
                &fanout,
                font,
                keyboard && focused == Some(p),
                habits,
            );
            out.clicked |= o.clicked;
            if o.clicked && focused != Some(p) {
                self.pending_focus = Some((p, Instant::now()));
                session.tmux_command(TmuxCmd::SelectPane(p));
            }
            out.zoom += o.zoom;
            if o.copy.is_some() {
                out.copy = o.copy;
            }
            if o.open_link.is_some() {
                out.open_link = o.open_link;
            }
        }
        // Borders in the one-cell gaps between panes.
        let painter = ui.painter();
        draw_borders(painter, layout, area.min, cell, focused);
        out
    }
}

/// Draw the separators of a split, recursively. The separator after a
/// child runs through the middle of the gap cell; it is highlighted next
/// to the focused pane.
fn draw_borders(
    painter: &egui::Painter,
    l: &Layout,
    origin: Pos2,
    cell: Vec2,
    focused: Option<PaneId>,
) {
    let (children, columns) = match &l.kind {
        LayoutKind::Pane(_) => return,
        LayoutKind::Columns(c) => (c, true),
        LayoutKind::Rows(c) => (c, false),
    };
    let touches = |c: &Layout| focused.is_some_and(|p| c.find(p).is_some());
    for (i, c) in children.iter().enumerate() {
        draw_borders(painter, c, origin, cell, focused);
        let Some(next) = children.get(i + 1) else {
            continue;
        };
        let color = if touches(c) || touches(next) {
            BORDER_ACTIVE
        } else {
            BORDER
        };
        let stroke = Stroke::new(1.0, color);
        if columns {
            let x = origin.x + (f32::from(c.x + c.cols) + 0.5) * cell.x;
            let y0 = origin.y + f32::from(l.y) * cell.y;
            let y1 = origin.y + f32::from(l.y + l.rows) * cell.y;
            painter.line_segment([Pos2::new(x, y0), Pos2::new(x, y1)], stroke);
        } else {
            let y = origin.y + (f32::from(c.y + c.rows) + 0.5) * cell.y;
            let x0 = origin.x + f32::from(l.x) * cell.x;
            let x1 = origin.x + f32::from(l.x + l.cols) * cell.x;
            painter.line_segment([Pos2::new(x0, y), Pos2::new(x1, y)], stroke);
        }
    }
}

/// What the control-mode panel asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelAction {
    /// Show this window.
    Show(WindowId),
    /// Open a new window.
    NewWindow,
    /// Detach (the tmux session keeps running).
    Detach,
}

/// The panel shown for a tab in control mode when no window is selected.
pub fn panel(ui: &mut egui::Ui, view: &TmuxView) -> Option<PanelAction> {
    let mut action = None;
    ui.vertical_centered(|ui| {
        ui.add_space(ui.available_height() * 0.15);
        ui.heading("tmux control mode");
        ui.label(format!(
            "Attached to tmux session \"{}\" with {} window(s). Its windows are the tabs \
             next to this one; panes are shown as splits.",
            view.session,
            view.windows.len()
        ));
        ui.weak("Typing here is not possible: this connection now carries tmux's commands.");
        ui.add_space(12.0);
        for w in &view.windows {
            let label = format!("{}: {}", w.index, w.name);
            if ui.link(label).clicked() {
                action = Some(PanelAction::Show(w.id));
            }
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.add_space((ui.available_width() - 260.0).max(0.0) / 2.0);
            if ui.button("New window").clicked() {
                action = Some(PanelAction::NewWindow);
            }
            if ui
                .button("Detach")
                .on_hover_text("Leave control mode; the tmux session keeps running")
                .clicked()
            {
                action = Some(PanelAction::Detach);
            }
        });
        ui.add_space(8.0);
        ui.weak(RichText::new(
            "Splits: Alt+Shift+= (right), Alt+Shift+- (down). tmux's own key bindings work too.",
        ).small());
    });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(active: Option<u32>, windows: &[(u32, &str)]) -> TmuxView {
        TmuxView {
            session: "s".into(),
            sessions: None,
            windows: windows
                .iter()
                .map(|(id, layout)| TmuxWindow {
                    id: WindowId(*id),
                    index: *id,
                    name: format!("w{id}"),
                    named: false,
                    agent: None,
                    worktree: None,
                    layout: Layout::parse(layout),
                    active_pane: Layout::parse(layout).and_then(|l| l.panes().first().copied()),
                })
                .collect(),
            active_window: active.map(WindowId),
            version: None,
            ..TmuxView::default()
        }
    }

    #[test]
    fn native_from_tmux_3_3() {
        let mut v = view(None, &[]);
        assert!(!v.native(), "unknown version");
        for (ver, native) in [
            ("3.2a", false),
            ("3.3", true),
            ("3.4", true),
            ("next-3.5", true),
        ] {
            v.version = Some(ver.into());
            assert_eq!(v.native(), native, "{ver}");
        }
    }

    #[test]
    fn follows_tmux_active_window_and_closed_windows() {
        let mut t = TmuxTab::default();
        t.sync(Some(&view(
            Some(0),
            &[(0, "80x24,0,0,0"), (1, "80x24,0,0,1")],
        )));
        assert_eq!(t.window, Some(WindowId(0)));
        // The user looks at window 1 (tmux not yet confirmed).
        t.window = Some(WindowId(1));
        t.sync(Some(&view(
            Some(0),
            &[(0, "80x24,0,0,0"), (1, "80x24,0,0,1")],
        )));
        assert_eq!(t.window, Some(WindowId(1)));
        // tmux switches (new window, or another client): follow.
        t.sync(Some(&view(
            Some(2),
            &[(0, "80x24,0,0,0"), (1, "80x24,0,0,1"), (2, "80x24,0,0,2")],
        )));
        assert_eq!(t.window, Some(WindowId(2)));
        // The shown window closes: fall back to the active one.
        t.sync(Some(&view(Some(0), &[(0, "80x24,0,0,0")])));
        assert_eq!(t.window, Some(WindowId(0)));
        t.sync(None);
        assert!(!t.active && t.window.is_none());
    }

    #[test]
    fn clicked_pane_keeps_focus_until_confirmed() {
        let v = view(Some(0), &[(0, "80x24,0,0{40x24,0,0,0,39x24,41,0,1}")]);
        let mut t = TmuxTab::default();
        t.sync(Some(&v));
        let w = &v.windows[0];
        assert_eq!(t.focused(w), Some(PaneId(0)));
        t.pending_focus = Some((PaneId(1), Instant::now()));
        assert_eq!(t.focused(w), Some(PaneId(1)));
        t.pending_focus = Some((
            PaneId(1),
            Instant::now().checked_sub(FOCUS_GRACE * 2).unwrap(),
        ));
        assert_eq!(t.focused(w), Some(PaneId(0)));
    }
}
