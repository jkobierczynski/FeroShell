// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session › tmux › Use tmux keybindings: in a pane of a tmux session the
//! tmux prefix (read from the server, Ctrl+B unless the tmux config says
//! otherwise) and then a window or pane key work FeroShell's tabs and
//! panes, which are tmux windows (and, in tmux layout, tmux panes). See
//! [`crate::tmux_keys`] for the keys.
//!
//! The keys are taken out of egui's input before the shortcuts and the
//! terminal see them, so neither the prefix nor the key after it reaches
//! the program in the pane (except the prefix typed twice, which sends
//! it, as tmux does).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Event, Key as EKey};
use fero_core::tmux::{Layout as TmuxLayout, LayoutKind, PaneId};

use super::{Action, App, Drop, Modal};
use crate::session::TmuxCmd;
use crate::splits::Toward;
use crate::tmux_keys::{self as keys, Key, Keys, Prefix};
use fero_core::tmux::Split;

/// How much of a split one resize key moves the border.
const NUDGE: f32 = 0.02;

/// The keybindings' state between frames.
#[derive(Debug, Default)]
pub(super) struct KeyState {
    /// The prefix was pressed in this terminal (tab id): the next key is
    /// a window or pane key.
    prefix: Option<u64>,
    /// A repeatable key was done in this terminal: more of them work
    /// without the prefix until then.
    repeat: Option<(u64, Instant)>,
    /// The terminal with the keyboard last frame, and its tab.
    seen: Option<(u64, u64)>,
    /// The tab that had the keyboard before the current one (prefix `l`).
    last_tab: Option<u64>,
    /// Per tab, the pane that had the keyboard before (prefix `;`).
    last_pane: HashMap<u64, u64>,
}

/// One key typed, as the keybindings see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Typed {
    /// A key the keybindings can act on.
    Key(Key),
    /// A key press whose text comes as the next event (a plain letter or
    /// sign): it belongs to the prefix's key.
    TextFollows,
    /// Any other key (Enter, F5 …): after the prefix it does nothing.
    Other,
}

impl App {
    /// Each frame, before the shortcuts and the terminals: the tmux
    /// keybindings take the keys that are theirs.
    pub(super) fn tmux_keys(&mut self, ctx: &egui::Context) {
        self.track_focus();
        let target = self.tmux_key_target();
        let Some((id, keys)) = target.filter(|_| !ctx.text_edit_focused()) else {
            self.tmux_key_state.prefix = None;
            self.tmux_key_state.repeat = None;
            return;
        };
        if self.tmux_key_state.prefix.is_some_and(|p| p != id) {
            self.tmux_key_state.prefix = None;
        }
        let repeat_for = Duration::from_millis(keys.repeat_ms);
        let (events, mods) = ctx.input(|i| (i.events.clone(), i.modifiers));
        let mut keep = vec![true; events.len()];
        let mut todo = Vec::new();
        for (n, ev) in events.iter().enumerate() {
            let typed = typed(ev, mods);
            let Some(typed) = typed else { continue };
            let state = &mut self.tmux_key_state;
            if state.prefix.is_some() {
                keep[n] = false;
                match typed {
                    Typed::TextFollows => {}
                    Typed::Other => state.prefix = None,
                    Typed::Key(k) => {
                        state.prefix = None;
                        let action = keys::action(&keys, k);
                        if keys::repeatable(action) {
                            state.repeat = Some((id, Instant::now() + repeat_for));
                        }
                        todo.push(action);
                    }
                }
                continue;
            }
            let Typed::Key(k) = typed else {
                if !matches!(typed, Typed::TextFollows) {
                    state.repeat = None;
                }
                continue;
            };
            if let Key::Char(ch, alt) = k
                && keys.is_prefix(Prefix { ch, alt })
            {
                keep[n] = false;
                state.prefix = Some(id);
                state.repeat = None;
                continue;
            }
            // Within the repeat time, the repeatable keys work alone.
            if let Some((rid, until)) = state.repeat {
                let action = keys::action(&keys, k);
                if rid == id && Instant::now() < until && keys::repeatable(action) {
                    keep[n] = false;
                    state.repeat = Some((id, Instant::now() + repeat_for));
                    todo.push(action);
                    continue;
                }
                state.repeat = None;
            }
        }
        if keep.iter().any(|k| !k) {
            let mut it = keep.into_iter();
            ctx.input_mut(|i| i.events.retain(|_| it.next().unwrap_or(true)));
        }
        if self.tmux_key_state.prefix.is_some() || self.tmux_key_state.repeat.is_some() {
            ctx.request_repaint_after(repeat_for);
        }
        for action in todo {
            self.tmux_key_action(id, &keys, action);
        }
    }

    /// Note which tab and pane had the keyboard before (prefix `l`, `;`).
    fn track_focus(&mut self) {
        let now = self.tabs.get(self.active).map(|t| (t.id, t.group));
        let state = &mut self.tmux_key_state;
        if now != state.seen {
            if let (Some((old_id, old_group)), Some((_, group))) = (state.seen, now) {
                if old_group == group {
                    state.last_pane.insert(group, old_id);
                } else {
                    state.last_tab = Some(old_group);
                }
            }
            state.seen = now;
        }
    }

    /// The terminal with the keyboard, when the keybindings apply to it
    /// (a pane of a tmux session), and its session's keys.
    fn tmux_key_target(&self) -> Option<(u64, Keys)> {
        if !self.settings.settings.tmux_keybindings {
            return None;
        }
        let t = self.tabs.get(self.active)?;
        if t.session.tmux_link().is_none() && !t.tmux.active {
            return None;
        }
        let keys = t
            .session
            .tmux_any()
            .and_then(|v| v.keys)
            .and_then(|k| Keys::parse(&k))
            .unwrap_or_default();
        Some((t.id, keys))
    }

    /// The prefix's name for the help, as tmux writes it.
    fn tmux_prefix_name(keys: &Keys) -> String {
        keys.prefixes
            .first()
            .map_or_else(|| "the prefix".to_owned(), |p| keys::name(*p))
    }

    #[allow(clippy::too_many_lines)]
    fn tmux_key_action(&mut self, id: u64, keys_now: &Keys, action: keys::Action) {
        use keys::Action as A;
        let Some(i) = self.tab_index(id) else { return };
        let link = self.tabs[i].session.tmux_link();
        // tmux layout (older tmux): the shown window and its focused pane.
        let old = self.tabs[i].tmux_focus();
        match action {
            A::Nothing => {}
            A::SendPrefix(p) => {
                let bytes = p.bytes();
                let t = &self.tabs[i];
                match old {
                    Some((_, pane)) => {
                        if let Some(io) = t.session.tmux_pane(pane) {
                            crate::view::TermIo::send(&io, bytes);
                        }
                    }
                    None => t.session.send(bytes),
                }
            }
            A::NewTab => {
                if link.is_some() {
                    self.new_tmux_window_tab(id);
                } else {
                    self.actions.push(Action::Tmux(id, TmuxCmd::NewWindow));
                }
            }
            A::SplitRight => self.actions.push(Action::Split(Split::Right)),
            A::SplitDown => self.actions.push(Action::Split(Split::Down)),
            A::NextTab => self.actions.push(Action::NextTab(1)),
            A::PrevTab => self.actions.push(Action::NextTab(-1)),
            A::LastTab => {
                let target = self
                    .tmux_key_state
                    .last_tab
                    .and_then(|g| self.layouts.get(&g).map(|l| l.focused));
                if let Some(t) = target {
                    self.focus(t);
                }
            }
            A::Tab(n) => {
                if link.is_some() {
                    // The tabs of this tmux session, in tab bar order.
                    let session = &self.tabs[i].session;
                    let tabs: Vec<u64> = self
                        .tab_groups()
                        .into_iter()
                        .filter_map(|g| {
                            let focused = self.layouts.get(&g).map(|l| l.focused)?;
                            let t = self.tabs.iter().find(|t| t.id == focused)?;
                            (t.session.tmux_link().is_some() && t.session.same_connection(session))
                                .then_some(focused)
                        })
                        .collect();
                    if let Some(t) = tabs.get(n) {
                        self.focus(*t);
                    }
                } else if let Some(v) = self.tabs[i].session.tmux() {
                    let mut windows: Vec<_> = v.windows.iter().map(|w| (w.index, w.id)).collect();
                    windows.sort_unstable();
                    if let Some((_, w)) = windows.get(n) {
                        let tab = &mut self.tabs[i];
                        tab.tmux.window = Some(*w);
                        tab.session.tmux_command(TmuxCmd::SelectWindow(*w));
                    }
                }
            }
            A::NextPane | A::LastPane | A::Focus(_) => {
                if let Some((w, pane)) = old {
                    // tmux's panes first; from a split window shown as a
                    // pane, on to the native panes beside it.
                    if self.tmux_layout_focus(i, w, pane, action) || link.is_none() {
                        return;
                    }
                }
                let group = self.tabs[i].group;
                let Some(layout) = self.layouts.get(&group) else {
                    return;
                };
                let next = match action {
                    A::NextPane => {
                        let ids = layout.ids();
                        let at = ids.iter().position(|p| *p == id).unwrap_or(0);
                        ids.get((at + 1) % ids.len().max(1)).copied()
                    }
                    A::LastPane => self
                        .tmux_key_state
                        .last_pane
                        .get(&group)
                        .copied()
                        .filter(|p| layout.contains(*p)),
                    A::Focus(toward) => layout.neighbour_of(id, toward),
                    _ => None,
                };
                if let Some(next) = next.filter(|n| *n != id) {
                    self.focus(next);
                }
            }
            A::Resize(toward) => {
                if old.is_none() {
                    let group = self.tabs[i].group;
                    if let Some(l) = self.layouts.get_mut(&group) {
                        l.nudge(id, toward, NUDGE);
                    }
                }
            }
            A::ClosePane => match (old, link) {
                // A pane of tmux's own layout (also in a split window).
                (Some((_, p)), _) => self
                    .actions
                    .push(Action::ShowModal(Modal::ConfirmKillPane(id, p))),
                (None, Some(w)) => self
                    .actions
                    .push(Action::ShowModal(Modal::ConfirmKillWindow(id, w))),
                (None, None) => {}
            },
            A::CloseTab => match old {
                Some((w, _)) => self
                    .actions
                    .push(Action::ShowModal(Modal::ConfirmKillWindow(id, w))),
                None => self
                    .actions
                    .push(Action::ShowModal(Modal::ConfirmCloseTab(id))),
            },
            A::BreakPane => {
                if link.is_some() && self.active_is_split() {
                    self.actions.push(Action::MovePane(id, Drop::NewTab));
                }
            }
            A::Zoom => {
                let group = self.tabs[i].group;
                if self.zoomed.get(&group) == Some(&id) {
                    self.zoomed.remove(&group);
                } else if link.is_some() && self.active_is_split() {
                    self.zoomed.insert(group, id);
                }
            }
            A::Detach => self.actions.push(Action::Tmux(id, TmuxCmd::Detach)),
            A::ChooseSession => self.actions.push(Action::TmuxSessions(id)),
            A::ScrollBack | A::ScrollForward => {
                let back = action == A::ScrollBack;
                let t = &self.tabs[i];
                let scroll = |term: &mut fero_core::term::Terminal| {
                    let page = i32::try_from(term.rows()).unwrap_or(1).max(1);
                    term.scroll(if back { page } else { -page });
                };
                match old {
                    Some((_, p)) => {
                        if let Some(io) = t.session.tmux_pane(p) {
                            scroll(&mut crate::view::TermIo::terminal(&io));
                        }
                    }
                    None => scroll(&mut t.session.terminal()),
                }
            }
            A::Palette => self.actions.push(Action::Palette),
            A::Find => self.actions.push(Action::Find),
            A::Help => {
                let text = keys::help(&Self::tmux_prefix_name(keys_now), keys_now.repeat_ms);
                self.actions.push(Action::ShowModal(Modal::TmuxKeys(text)));
            }
        }
    }

    /// `o`, `;` and arrows in tmux layout: the panes are tmux's, in the
    /// window `w` shown in tab `i`. Whether the keyboard moved.
    fn tmux_layout_focus(
        &mut self,
        i: usize,
        w: fero_core::tmux::WindowId,
        pane: PaneId,
        action: keys::Action,
    ) -> bool {
        let Some(layout) = self.tabs[i]
            .session
            .tmux_any()
            .and_then(|v| v.window(w).and_then(|w| w.layout.clone()))
        else {
            return false;
        };
        let next = match action {
            keys::Action::NextPane => {
                let panes = layout.panes();
                let at = panes.iter().position(|p| *p == pane).unwrap_or(0);
                panes.get((at + 1) % panes.len().max(1)).copied()
            }
            keys::Action::Focus(toward) => tmux_neighbour(&layout, pane, toward),
            _ => None,
        };
        let Some(next) = next.filter(|n| *n != pane) else {
            return false;
        };
        let t = &mut self.tabs[i];
        t.tmux.focus_pane(&t.session, next);
        true
    }
}

/// What event `ev` is to the keybindings; `None` for events that are not
/// typing (the pointer, key releases).
fn typed(ev: &Event, mods: egui::Modifiers) -> Option<Typed> {
    let mac = cfg!(target_os = "macos");
    match ev {
        Event::Text(t) => {
            // As the terminal: with Ctrl or Alt the key event counts.
            if mods.ctrl != mods.alt || mods.mac_cmd {
                return None;
            }
            let mut chars = t.chars();
            let c = chars.next()?;
            Some(if chars.next().is_none() {
                Typed::Key(Key::Char(c, false))
            } else {
                Typed::Other
            })
        }
        // egui turns Ctrl+C and Ctrl+X into these (not on macOS).
        Event::Copy if !mac => Some(Typed::Key(Key::Char('\x03', false))),
        Event::Cut if !mac => Some(Typed::Key(Key::Char('\x18', false))),
        Event::Key {
            key,
            pressed: true,
            modifiers: m,
            ..
        } if !lone_modifier(*key) => Some(key_typed(*key, *m)),
        _ => None,
    }
}

/// Shift, Ctrl, Alt and the like pressed on their own (egui reports them
/// as keys too): they are not typing.
fn lone_modifier(key: EKey) -> bool {
    matches!(
        key,
        EKey::ShiftLeft
            | EKey::ShiftRight
            | EKey::ControlLeft
            | EKey::ControlRight
            | EKey::AltLeft
            | EKey::AltRight
            | EKey::SuperLeft
            | EKey::SuperRight
            | EKey::CapsLock
            | EKey::NumLock
            | EKey::ScrollLock
    )
}

fn key_typed(key: EKey, m: egui::Modifiers) -> Typed {
    let arrow = |dir| {
        Typed::Key(Key::Arrow {
            dir,
            ctrl: m.ctrl,
            alt: m.alt,
        })
    };
    match key {
        EKey::ArrowLeft => arrow(Toward::Left),
        EKey::ArrowRight => arrow(Toward::Right),
        EKey::ArrowUp => arrow(Toward::Up),
        EKey::ArrowDown => arrow(Toward::Down),
        EKey::PageUp => Typed::Key(Key::PageUp),
        EKey::PageDown => Typed::Key(Key::PageDown),
        EKey::Escape => Typed::Key(Key::Escape),
        EKey::Space if m.ctrl && !m.alt => Typed::Key(Key::Char('\0', false)),
        k => {
            if m.mac_cmd || (cfg!(target_os = "macos") && m.command) {
                return Typed::Other;
            }
            let name = k.symbol_or_name();
            let mut chars = name.chars();
            let single = match (chars.next(), chars.next()) {
                (Some(c), None) => Some(c),
                _ => None,
            };
            if m.ctrl && !m.alt {
                // Ctrl+B: its control character (no text event comes).
                return match single.and_then(control) {
                    Some(cc) => Typed::Key(Key::Char(cc, false)),
                    None => Typed::Other,
                };
            }
            if m.alt && !m.ctrl {
                return match single {
                    Some(c) => Typed::Key(Key::Char(c.to_ascii_lowercase(), true)),
                    None => Typed::Other,
                };
            }
            if types_no_text(k) {
                Typed::Other
            } else {
                // A letter or sign (Shift+' is `"`, whatever egui names
                // the key): the text event says which.
                Typed::TextFollows
            }
        }
    }
}

/// Keys that type no text (Enter, Tab, F5 …).
fn types_no_text(k: EKey) -> bool {
    let name = k.name();
    matches!(
        k,
        EKey::Enter
            | EKey::Tab
            | EKey::Backspace
            | EKey::Insert
            | EKey::Delete
            | EKey::Home
            | EKey::End
    ) || (name.len() > 1 && name.starts_with('F') && name[1..].bytes().all(|b| b.is_ascii_digit()))
}

/// The control character Ctrl+`c` types (as [`Prefix::parse`] reads one).
fn control(c: char) -> Option<char> {
    Prefix::parse(&format!("C-{}", c.to_ascii_lowercase())).map(|p| p.ch)
}

/// The pane beside `from` in tmux's layout, toward `toward`: the nearest
/// that overlaps it on the other axis.
fn tmux_neighbour(layout: &TmuxLayout, from: PaneId, toward: Toward) -> Option<PaneId> {
    fn leaves(l: &TmuxLayout, out: &mut Vec<(PaneId, i32, i32, i32, i32)>) {
        match &l.kind {
            LayoutKind::Pane(p) => out.push((
                *p,
                i32::from(l.x),
                i32::from(l.y),
                i32::from(l.x) + i32::from(l.cols),
                i32::from(l.y) + i32::from(l.rows),
            )),
            LayoutKind::Columns(c) | LayoutKind::Rows(c) => {
                for l in c {
                    leaves(l, out);
                }
            }
        }
    }
    let mut all = Vec::new();
    leaves(layout, &mut all);
    let &(_, fx0, fy0, fx1, fy1) = all.iter().find(|l| l.0 == from)?;
    let overlap = |a0: i32, a1: i32, b0: i32, b1: i32| a0 < b1 && b0 < a1;
    all.iter()
        .filter(|l| l.0 != from)
        .filter_map(|&(p, x0, y0, x1, y1)| {
            let (gap, lined_up) = match toward {
                Toward::Left => (fx0 - x1, overlap(y0, y1, fy0, fy1)),
                Toward::Right => (x0 - fx1, overlap(y0, y1, fy0, fy1)),
                Toward::Up => (fy0 - y1, overlap(x0, x1, fx0, fx1)),
                Toward::Down => (y0 - fy1, overlap(x0, x1, fx0, fx1)),
            };
            (lined_up && gap >= 0).then_some((gap, p))
        })
        .min()
        .map(|(_, p)| p)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn none() -> egui::Modifiers {
        egui::Modifiers::NONE
    }

    #[test]
    fn ctrl_letters_are_control_characters() {
        let ctrl = egui::Modifiers::CTRL;
        assert_eq!(
            key_typed(EKey::B, ctrl),
            Typed::Key(Key::Char('\x02', false))
        );
        assert_eq!(
            key_typed(EKey::Space, ctrl),
            Typed::Key(Key::Char('\0', false))
        );
        assert_eq!(
            key_typed(EKey::A, egui::Modifiers::ALT),
            Typed::Key(Key::Char('a', true))
        );
        let shift = Event::Key {
            key: EKey::ShiftLeft,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: none(),
        };
        assert_eq!(typed(&shift, none()), None);
        // A plain letter: its text follows.
        assert_eq!(key_typed(EKey::C, none()), Typed::TextFollows);
        assert_eq!(key_typed(EKey::Enter, none()), Typed::Other);
        assert_eq!(key_typed(EKey::F5, none()), Typed::Other);
        let shift = egui::Modifiers::SHIFT;
        assert_eq!(key_typed(EKey::Quote, shift), Typed::TextFollows);
        assert_eq!(key_typed(EKey::Num5, shift), Typed::TextFollows);
        assert_eq!(
            key_typed(EKey::ArrowLeft, ctrl),
            Typed::Key(Key::Arrow {
                dir: Toward::Left,
                ctrl: true,
                alt: false
            })
        );
        assert_eq!(
            typed(&Event::Text("%".into()), none()),
            Some(Typed::Key(Key::Char('%', false)))
        );
        // Text with Ctrl held is the key event's business.
        assert_eq!(typed(&Event::Text("b".into()), egui::Modifiers::CTRL), None);
        assert!(Keys::default().is_prefix(Prefix {
            ch: control('b').unwrap(),
            alt: false
        }));
    }

    #[test]
    fn neighbours_in_tmux_layout() {
        // Left half %0; right half %1 above %2.
        let l =
            TmuxLayout::parse("b25d,80x24,0,0{40x24,0,0,0,39x24,41,0[39x12,41,0,1,39x11,41,13,2]}")
                .unwrap();
        assert_eq!(
            tmux_neighbour(&l, PaneId(0), Toward::Right),
            Some(PaneId(1))
        );
        assert_eq!(tmux_neighbour(&l, PaneId(2), Toward::Left), Some(PaneId(0)));
        assert_eq!(tmux_neighbour(&l, PaneId(1), Toward::Down), Some(PaneId(2)));
        assert_eq!(tmux_neighbour(&l, PaneId(2), Toward::Up), Some(PaneId(1)));
        assert_eq!(tmux_neighbour(&l, PaneId(0), Toward::Left), None);
        assert_eq!(tmux_neighbour(&l, PaneId(9), Toward::Left), None);
    }
}
