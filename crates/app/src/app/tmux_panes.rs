// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! tmux windows as native panes (FeroShell layout, as FeroSSH).
//!
//! With tmux 3.3 or later every tmux window holds one pane and is shown as
//! a native FeroShell pane: borders drag, Alt+arrow moves between panes,
//! panes drag to other places or tabs, and each has its own theme and
//! font, as any split. Each window is sized on its own
//! (`refresh-client -C @w:WxH`), so no room is lost to tmux's separators.
//!
//! The tab that ran `tmux -CC` (the gateway) carries tmux's commands; it
//! is kept out of the tab bar while its windows are shown and comes back
//! where they were when control mode ends. A split asks tmux for a new
//! window and puts it beside the pane split; closing a pane closes its
//! window. Older tmux keeps the gateway's own window view.
//!
//! The tabs, splits and each window's look are kept in the tmux session,
//! in the option `@ferossh-layout`, in FeroSSH's own format
//! ([`fero_core::tmux::saved`]): attaching again, from this or another
//! computer and from FeroSSH or FeroShell, brings them back. When another
//! client changes the layout, it is followed. A session FeroSSH keeps in
//! its tmux layout mode (`@ferossh-mode tmux`) keeps the window view.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use super::{App, Tab, TabLog};
use crate::session::{SessionHandle, TmuxCmd};
use crate::splits::{Dir, Layout, MAX_PANES, Shape};
use crate::tmux_ui::TmuxTab;
use crate::view::TerminalView;
use eframe::egui;
use fero_core::tmux::WindowId;
use fero_core::tmux::saved::{self, Saved};

/// How long windows that appear are held back while a split waits for
/// its window, so that window is put beside the pane rather than in a
/// tab of its own.
const SPLIT_WAIT: Duration = Duration::from_secs(3);
/// How long after attaching the saved layout is put back as the
/// windows' panes come.
const RESTORE_WAIT: Duration = Duration::from_secs(5);
/// How long a window another client opened may wait for that client's
/// layout before this one writes its own again (as FeroSSH).
const FOREIGN_WAIT: Duration = Duration::from_secs(3);
/// Least time between two writes of the layout (a border being dragged).
const WRITE_EVERY: Duration = Duration::from_millis(500);

/// Keeping one gateway's layout in its tmux session.
#[derive(Debug, Default)]
pub(super) struct SyncState {
    /// The text last written (or taken over from another client).
    written: Option<String>,
    /// When it was written.
    written_at: Option<Instant>,
    /// The session's layout as last seen.
    seen: Option<String>,
    /// Until when the saved layout is being put back.
    restore_until: Option<Instant>,
    /// Windows another client opened, since when.
    foreign: HashMap<WindowId, Instant>,
}

/// A split asked of tmux: the window it opens goes beside `target`, or
/// (no `dir`) into a new tab of its own that takes the keyboard (prefix
/// `c`, asked from `target`).
#[derive(Debug, Clone, Copy)]
pub(super) struct PendingSplit {
    pub target: u64,
    pub dir: Option<Dir>,
    pub since: Instant,
}

/// Where a window that tmux opened goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// Beside this pane.
    Beside(u64, Dir),
    /// In a tab of its own.
    NewTab,
    /// In a tab of its own, asked for here: it takes the keyboard.
    OwnTab,
}

impl App {
    /// Each frame, before the tabs are looked at: hide gateways whose
    /// tmux shows windows, show their windows as panes, put split windows
    /// in place, drop panes whose window closed, and bring a gateway back
    /// when control mode ends.
    pub(super) fn sync_tmux_panes(&mut self, ctx: &egui::Context) {
        // Gateways that came into control mode.
        let ready: Vec<u64> = self
            .tabs
            .iter()
            .filter(|t| {
                t.session.tmux().is_some_and(|v| {
                    v.options_read && v.native() && v.windows.iter().any(|w| w.layout.is_some())
                })
            })
            .map(|t| t.id)
            .collect();
        for id in ready {
            self.hide_gateway(id);
        }
        let gateways: Vec<u64> = self.tmux_gateways.iter().map(|g| g.id).collect();
        for g in gateways {
            self.sync_gateway(g);
            self.sync_layout(g, ctx);
        }
        // Panes whose window is gone (closed here, by tmux or another client).
        let closed: Vec<u64> = self
            .tabs
            .iter()
            .chain(&self.hidden)
            .filter(|t| t.session.tmux_link().is_some() && t.session.status().is_finished())
            .map(|t| t.id)
            .collect();
        for id in closed {
            self.files.forget_tab(id);
            if self.detach(id).is_none() {
                self.hidden.retain(|t| t.id != id);
            }
        }
        self.tmux_splits
            .retain(|_, s| s.since.elapsed() < SPLIT_WAIT * 4);
    }

    /// A pane showing a window of the gateway's tmux session, in `group`
    /// (else a tab of its own), looking as `look`.
    fn window_tab(&mut self, look: &Look, handle: SessionHandle, group: Option<u64>) -> Tab {
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        Tab {
            id,
            profile: look.profile.clone(),
            session: handle,
            view: TerminalView::default(),
            prompt: super::PromptState::default(),
            activity: false,
            notice: None,
            notified_at: None,
            attn: crate::attention::Attention::default(),
            tmux: TmuxTab::default(),
            generation: 0,
            retry: None,
            group: group.unwrap_or(id),
            no_broadcast: look.no_broadcast,
            font_size: look.font_size,
            theme: look.theme.clone(),
            font: look.font.clone(),
            playback: None,
            diff: None,
            desktop: None,
            find: None,
            name: None,
            // Logged as the gateway's connection, not again.
            hidden_from: None,
            no_wrap: false,
            connlog: TabLog {
                generation: 0,
                up_since: None,
                ended: true,
            },
        }
    }

    /// Put `gateway`'s windows in its place: the first takes the gateway's
    /// spot in its tab, the others get tabs of their own after it.
    fn hide_gateway(&mut self, gateway: u64) {
        let Some(i) = self.tab_index(gateway) else {
            return;
        };
        let Some(view) = self.tabs[i].session.tmux() else {
            return;
        };
        // Only windows whose pane tmux has shown can be panes yet.
        let handles: Vec<(WindowId, SessionHandle)> = view
            .windows
            .iter()
            .filter_map(|w| Some((w.id, self.tabs[i].session.tmux_window(w.id)?)))
            .collect();
        if handles.is_empty() {
            return;
        }
        let was_active = self.active == i;
        let group = self.tabs[i].group;
        let mut handles = handles.into_iter();
        let (_, first) = handles.next().expect("checked above");
        let look = Look::of(&self.tabs[i]);
        let first_tab = self.window_tab(&look, first, Some(group));
        let first_id = first_tab.id;
        let mut gw = std::mem::replace(&mut self.tabs[i], first_tab);
        if let Some(l) = self.layouts.get_mut(&group) {
            l.replace(gateway, first_id);
            if l.focused == gateway {
                l.focused = first_id;
            }
        }
        let mut active_id = first_id;
        let mut at = i + 1;
        for (w, h) in handles {
            let tab = self.window_tab(&look, h, None);
            if view.active_window == Some(w) {
                active_id = tab.id;
            }
            self.layouts.insert(tab.group, Layout::single(tab.id));
            // Its own tab, after the gateway's tab.
            while self.tabs.get(at).is_some_and(|t| t.group == group) {
                at += 1;
            }
            self.tabs.insert(at, tab);
            at += 1;
        }
        gw.view = TerminalView::default();
        // A session new to FeroSSH's layout modes gets this one.
        if view.mode.is_none() {
            gw.session.tmux_command(TmuxCmd::SetOption(
                saved::MODE_OPTION.to_owned(),
                "ferossh".to_owned(),
            ));
        }
        self.tmux_gateways.push(gw);
        if was_active && let Some(j) = self.tab_index(active_id) {
            self.active = j;
        }
        // Put the saved layout back, as the windows come.
        let mut sync = SyncState {
            seen: view.saved_layout.clone(),
            ..SyncState::default()
        };
        if let Some(s) = view.saved_layout.as_deref().and_then(Saved::parse) {
            sync.restore_until = Some(Instant::now() + RESTORE_WAIT);
            self.tmux_sync.insert(gateway, sync);
            self.arrange(gateway, &s);
        } else {
            self.tmux_sync.insert(gateway, sync);
        }
    }

    /// One gateway: windows that appeared or were asked for, or control
    /// mode that ended.
    fn sync_gateway(&mut self, gateway: u64) {
        let Some(g) = self.tmux_gateways.iter().position(|t| t.id == gateway) else {
            return;
        };
        let view = self.tmux_gateways[g]
            .session
            .tmux()
            .filter(crate::session::TmuxView::native);
        let Some(view) = view else {
            self.restore_gateway(gateway);
            return;
        };
        // A pane whose tmux pane left its window (another client split
        // the window, then closed the first pane): show what is left.
        let gw = &self.tmux_gateways[g].session;
        let mut relink = Vec::new();
        for (i, t) in self.tabs.iter().enumerate() {
            let (Some(w), Some(p)) = (t.session.tmux_link(), t.session.tmux_pane_link()) else {
                continue;
            };
            if !t.session.same_connection(gw) {
                continue;
            }
            let gone = view
                .window(w)
                .and_then(|w| w.layout.as_ref())
                .is_some_and(|l| l.find(p).is_none());
            if gone && let Some(h) = gw.tmux_window(w) {
                relink.push((i, h));
            }
        }
        for (i, h) in relink {
            self.tabs[i].session = h;
        }
        // Splits' windows.
        for (token, window) in self.tmux_gateways[g].session.take_tmux_created() {
            let place = match self.tmux_splits.remove(&token) {
                Some(PendingSplit { dir: None, .. }) => Place::OwnTab,
                Some(s) if self.tab_index(s.target).is_some() => {
                    s.dir.map_or(Place::OwnTab, |d| Place::Beside(s.target, d))
                }
                _ => Place::NewTab,
            };
            self.tmux_places.insert((gateway, window), place);
        }
        let shown: Vec<WindowId> = self
            .tabs
            .iter()
            .chain(&self.hidden)
            .filter(|t| t.session.same_connection(&self.tmux_gateways[g].session))
            .filter_map(|t| t.session.tmux_link())
            .collect();
        let waiting = self.tmux_splits.values().any(|s| {
            s.since.elapsed() < SPLIT_WAIT
                && self.tab_index(s.target).is_some_and(|i| {
                    self.tabs[i]
                        .session
                        .same_connection(&self.tmux_gateways[g].session)
                })
        });
        for w in &view.windows {
            if shown.contains(&w.id) {
                continue;
            }
            let place = match self.tmux_places.get(&(gateway, w.id)) {
                Some(p) => *p,
                // Perhaps the window a split waits for: not yet.
                None if waiting => continue,
                None => Place::NewTab,
            };
            let Some(handle) = self.tmux_gateways[g].session.tmux_window(w.id) else {
                continue;
            };
            self.tmux_places.remove(&(gateway, w.id));
            // Not this client's split: perhaps another client's window,
            // whose place that client's layout brings.
            if matches!(place, Place::NewTab)
                && let Some(s) = self.tmux_sync.get_mut(&gateway)
                && s.restore_until.is_none()
            {
                s.foreign.insert(w.id, Instant::now());
            }
            let shell = Look::of(&self.tmux_gateways[g]);
            match place {
                Place::Beside(target, dir) => {
                    let Some(ti) = self.tab_index(target) else {
                        self.window_in_new_tab(&shell, handle);
                        continue;
                    };
                    let group = self.tabs[ti].group;
                    let full = self
                        .layouts
                        .get(&group)
                        .is_none_or(|l| l.len() >= super::MAX_PANES);
                    if full {
                        self.window_in_new_tab(&shell, handle);
                        continue;
                    }
                    // A split starts with the look of the pane split.
                    let mut tab = self.window_tab(&shell, handle, Some(group));
                    tab.font_size = self.tabs[ti].font_size;
                    tab.theme.clone_from(&self.tabs[ti].theme);
                    tab.font.clone_from(&self.tabs[ti].font);
                    let id = tab.id;
                    if let Some(l) = self.layouts.get_mut(&group)
                        && l.split(target, id, dir)
                    {
                        l.focused = id;
                        let at = self
                            .tabs
                            .iter()
                            .rposition(|t| t.group == group)
                            .map_or(self.tabs.len(), |i| i + 1);
                        let focus_moves = self.active == ti;
                        self.tabs.insert(at, tab);
                        if focus_moves || self.active >= at {
                            if focus_moves {
                                self.active = at;
                            } else {
                                self.active += 1;
                            }
                        }
                    }
                }
                Place::NewTab => self.window_in_new_tab(&shell, handle),
                Place::OwnTab => {
                    self.window_in_new_tab(&shell, handle);
                    self.active = self.tabs.len() - 1;
                }
            }
        }
    }

    fn window_in_new_tab(&mut self, shell: &Look, handle: SessionHandle) {
        let tab = self.window_tab(shell, handle, None);
        self.layouts.insert(tab.group, Layout::single(tab.id));
        self.tabs.push(tab);
    }

    /// Control mode ended: the gateway comes back where its first window
    /// was (or in a tab of its own), and its windows' panes go.
    fn restore_gateway(&mut self, gateway: u64) {
        let Some(g) = self.tmux_gateways.iter().position(|t| t.id == gateway) else {
            return;
        };
        let mut gw = self.tmux_gateways.remove(g);
        self.tmux_places.retain(|(k, _), _| *k != gateway);
        self.tmux_sync.remove(&gateway);
        let linked: Vec<u64> = self
            .tabs
            .iter()
            .filter(|t| t.session.tmux_link().is_some() && t.session.same_connection(&gw.session))
            .map(|t| t.id)
            .collect();
        let was_active = self
            .tabs
            .get(self.active)
            .is_some_and(|t| linked.contains(&t.id));
        match linked.first().and_then(|f| self.tab_index(*f)) {
            Some(i) => {
                let old = self.tabs[i].id;
                gw.group = self.tabs[i].group;
                if let Some(l) = self.layouts.get_mut(&gw.group) {
                    l.replace(old, gw.id);
                    if l.focused == old {
                        l.focused = gw.id;
                    }
                }
                self.tabs[i] = gw;
            }
            None => {
                let group = self.next_tab_id;
                self.next_tab_id += 1;
                gw.group = group;
                self.layouts.insert(group, Layout::single(gw.id));
                self.tabs.push(gw);
            }
        }
        for id in linked.iter().skip(1) {
            self.files.forget_tab(*id);
            let _ = self.detach(*id);
        }
        self.hidden
            .retain(|t| !(t.session.tmux_link().is_some() && t.session.status().is_finished()));
        if was_active && let Some(i) = self.tab_index(gateway) {
            self.active = i;
        }
    }

    /// Split the tmux window pane `target`: tmux opens a window (in the
    /// folder its shell is in), which goes beside it.
    pub(super) fn split_tmux_window(&mut self, target: u64, dir: Option<Dir>) {
        let Some(i) = self.tab_index(target) else {
            return;
        };
        let t = &self.tabs[i];
        let token = self.next_tab_id;
        self.next_tab_id += 1;
        // tmux knows the folder; the prompt's guess is home-relative ("."
        // or "src" for ~/src), which tmux takes as relative to somewhere
        // else, so only `~` itself or an absolute path of it is passed on.
        let guess = t.session.cwd(None).and_then(|c| match c.path.as_str() {
            "." => Some("~".to_owned()),
            p if p.starts_with('/') => Some(c.path),
            _ => None,
        });
        let cmd = match t.session.tmux_pane_link() {
            Some(pane) => TmuxCmd::NewWindowBeside(token, pane, guess),
            None => TmuxCmd::NewWindowFor(token, guess),
        };
        t.session.tmux_command(cmd);
        self.tmux_splits.insert(
            token,
            PendingSplit {
                target,
                dir,
                since: Instant::now(),
            },
        );
    }

    /// A new tmux window in a tab of its own, asked from the tmux window
    /// pane `from`; it takes the keyboard when it comes.
    pub(super) fn new_tmux_window_tab(&mut self, from: u64) {
        self.split_tmux_window(from, None);
    }
    /// Session › Coding agents › Start … in tmux, from tab `from`: in a
    /// tmux window of its own, in a new tab that takes the keyboard. Into
    /// the tmux session this pane shows, else one another tab shows on
    /// the same host, else session `agents`, which the shell attaches
    /// ([`crate::coding_agents`]).
    pub(super) fn start_agent(&mut self, from: u64, command: &str) {
        self.start_agent_in(from, command, None);
    }

    /// [`App::start_agent`], in `worktree`'s folder and marked with it
    /// when given.
    pub(super) fn start_agent_in(
        &mut self,
        from: u64,
        command: &str,
        worktree: Option<crate::worktree::Worktree>,
    ) {
        let Some(i) = self.tab_index(from) else {
            return;
        };
        let t = &self.tabs[i];
        let name = fero_core::tmux::agent_name(command);
        // The folder the prompt shows, when tmux cannot say (see
        // `split_tmux_window`): `~` or an absolute path.
        let guess = t.session.cwd(None).and_then(|c| match c.path.as_str() {
            "." => Some("~".to_owned()),
            p if p.starts_with('/') => Some(c.path),
            _ => None,
        });
        // tmux shows in this pane (a window pane, or a gateway's own view).
        let here = t.session.tmux_link().is_some() || t.session.tmux().is_some();
        let gateway = if here {
            None
        } else {
            let host = t.profile.destination();
            self.tmux_gateways
                .iter()
                .position(|g| g.profile.destination() == host && g.session.tmux_joined().is_none())
        };
        if !here && gateway.is_none() {
            match t.session.start_agent_here(command, worktree.as_ref()) {
                Ok(()) => self.toast(format!(
                    "Starting {name} in tmux session \"{}\"",
                    crate::coding_agents::SESSION
                )),
                Err(why) => self.toast(why),
            }
            return;
        }
        if here && t.session.tmux_joined().is_some() {
            self.toast("Not in someone else's shared tmux session");
            return;
        }
        let pane = if here {
            t.session
                .tmux_pane_link()
                .or(t.tmux_focus().map(|(_, p)| p))
        } else {
            None
        };
        let token = self.next_tab_id;
        let session = match gateway {
            Some(g) => &self.tmux_gateways[g].session,
            None => &t.session,
        };
        session.tmux_command(match worktree {
            Some(w) => TmuxCmd::StartAgentInWorktree(token, w, command.to_owned()),
            None => TmuxCmd::StartAgent(token, pane, guess, command.to_owned()),
        });
        self.next_tab_id += 1;
        self.tmux_splits.insert(
            token,
            PendingSplit {
                target: from,
                dir: None,
                since: Instant::now(),
            },
        );
        self.toast(format!("Starting {name} in tmux"));
    }
}

impl App {
    /// The tabs showing `gateway`'s windows: (tab id, window), shown ones
    /// in tab order, then hidden ones.
    fn linked(&self, gateway: u64) -> (Links, Links) {
        let Some(gw) = self.tmux_gateways.iter().find(|t| t.id == gateway) else {
            return (Vec::new(), Vec::new());
        };
        let of = |tabs: &[Tab]| -> Vec<(u64, WindowId)> {
            tabs.iter()
                .filter(|t| t.session.same_connection(&gw.session))
                .filter_map(|t| Some((t.id, t.session.tmux_link()?)))
                .collect()
        };
        (of(&self.tabs), of(&self.hidden))
    }

    /// `gateway`'s layout as it shows now, in FeroSSH's format.
    fn layout_saved(&self, gateway: u64) -> Saved {
        let (shown, hidden) = self.linked(gateway);
        let window_of: HashMap<u64, WindowId> = shown.iter().chain(&hidden).copied().collect();
        let mut saved = Saved::default();
        let active_group = self.tabs.get(self.active).map(|t| t.group);
        let mut groups: Vec<u64> = Vec::new();
        for (id, _) in &shown {
            if let Some(i) = self.tab_index(*id)
                && !groups.contains(&self.tabs[i].group)
            {
                groups.push(self.tabs[i].group);
            }
        }
        for group in groups {
            let Some(l) = self.layouts.get(&group) else {
                continue;
            };
            let Some(root) = node_of(&l.shape(), &window_of) else {
                continue;
            };
            if active_group == Some(group) {
                saved.active = saved.tabs.len();
            }
            let windows = root.windows();
            let focus = window_of
                .get(&l.focused)
                .copied()
                .filter(|w| windows.contains(w))
                .or_else(|| windows.first().copied())
                .unwrap_or(WindowId(0));
            saved.tabs.push(saved::Tab { root, focus });
        }
        for (_, w) in &hidden {
            if !saved.hidden.contains(w) {
                saved.hidden.push(*w);
            }
        }
        for (id, w) in shown.iter().chain(&hidden) {
            let Some(t) = self.any_tab(*id) else {
                continue;
            };
            saved.looks.entry(*w).or_insert_with(|| saved::Look {
                // FeroSSH's font names: a font not installed here is kept
                // (drawn in the default font) for FeroSSH.
                font: t.font.clone(),
                size: t.font_size,
                theme: t.theme.clone(),
                name: t.name.clone(),
            });
        }
        saved
    }

    /// Lay `gateway`'s windows out in tabs as `saved` has them: the
    /// windows it has that show here, the others where they are.
    fn arrange(&mut self, gateway: u64, saved: &Saved) {
        let (shown, hidden) = self.linked(gateway);
        let id_of: HashMap<WindowId, u64> = shown
            .iter()
            .chain(&hidden)
            .map(|(id, w)| (*w, *id))
            .collect();
        let mut used: BTreeSet<WindowId> = BTreeSet::new();
        let wanted: Vec<(saved::Node, WindowId)> = saved
            .tabs
            .iter()
            .filter_map(|t| {
                let mut n = 0;
                let root = t.root.clone().retain(&mut |w| {
                    let keep = id_of.contains_key(&w) && n < MAX_PANES && used.insert(w);
                    n += usize::from(keep);
                    keep
                })?;
                Some((root, t.focus))
            })
            .collect();
        let hide: Vec<WindowId> = saved
            .hidden
            .iter()
            .copied()
            .filter(|w| id_of.contains_key(w) && used.insert(*w))
            .collect();
        // The looks first: they apply wherever the windows go.
        for (w, look) in &saved.looks {
            let Some(id) = id_of.get(w) else {
                continue;
            };
            if let Some(t) = self.any_tab_mut(*id) {
                t.font.clone_from(&look.font);
                t.font_size = look.size;
                t.theme.clone_from(&look.theme);
                t.name.clone_from(&look.name);
            }
        }
        if wanted.is_empty() {
            return;
        }
        // Already so?
        let now = self.layout_saved(gateway);
        let now_tabs: Vec<saved::Node> = now
            .tabs
            .iter()
            .filter_map(|t| t.root.clone().retain(&mut |w| used.contains(&w)))
            .collect();
        let now_hidden: BTreeSet<WindowId> = now
            .hidden
            .iter()
            .filter(|w| used.contains(w))
            .copied()
            .collect();
        if now_tabs == wanted.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>()
            && now_hidden == hide.iter().copied().collect()
        {
            return;
        }
        let active_id = self.tabs.get(self.active).map(|t| t.id);
        let moving: BTreeSet<u64> = used.iter().filter_map(|w| id_of.get(w)).copied().collect();
        // Where the first of them is, among the tabs that stay.
        let pos = shown
            .iter()
            .find(|(id, _)| moving.contains(id))
            .and_then(|(id, _)| self.tab_index(*id))
            .map(|i| {
                self.tabs[..i]
                    .iter()
                    .filter(|t| !moving.contains(&t.id))
                    .count()
            });
        let mut taken: HashMap<u64, Tab> = HashMap::new();
        for id in &moving {
            if let Some(t) = self.detach(*id) {
                taken.insert(*id, t);
            } else if let Some(i) = self.hidden.iter().position(|t| t.id == *id) {
                taken.insert(*id, self.hidden.remove(i));
            }
        }
        let mut at = pos.unwrap_or(self.tabs.len()).min(self.tabs.len());
        let mut focus_of_active = None;
        for (i, (root, focus)) in wanted.iter().enumerate() {
            let ids: Vec<u64> = root
                .windows()
                .iter()
                .filter_map(|w| id_of.get(w))
                .copied()
                .collect();
            let Some(&group) = ids.first() else {
                continue;
            };
            let focus_id = id_of.get(focus).copied().unwrap_or(group);
            let layout = Layout::from_shape(&shape_of(root, &id_of), focus_id);
            if i == saved.active {
                focus_of_active = Some(layout.focused);
            }
            for id in ids {
                if let Some(mut t) = taken.remove(&id) {
                    t.group = group;
                    self.tabs.insert(at, t);
                    at += 1;
                }
            }
            self.layouts.insert(group, layout);
        }
        for w in &hide {
            if let Some(mut t) = id_of.get(w).and_then(|id| taken.remove(id)) {
                t.group = t.id;
                self.hidden.push(t);
            }
        }
        // Anything left (not expected) gets a tab of its own.
        for (_, mut t) in taken {
            t.group = t.id;
            self.layouts.insert(t.id, Layout::single(t.id));
            self.tabs.push(t);
        }
        let target = match active_id {
            Some(a) if moving.contains(&a) => focus_of_active.or(Some(a)),
            other => other,
        };
        if let Some(i) = target.and_then(|id| self.tab_index(id)) {
            self.active = i;
        } else {
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
        }
    }

    /// Keep `gateway`'s layout and its tmux session's saved one the same:
    /// put it back after attaching, follow another client's, write ours.
    fn sync_layout(&mut self, gateway: u64, ctx: &egui::Context) {
        let Some(view) = self
            .tmux_gateways
            .iter()
            .find(|t| t.id == gateway)
            .and_then(|t| t.session.tmux())
        else {
            return;
        };
        let Some(mut sync) = self.tmux_sync.remove(&gateway) else {
            return;
        };
        let now = Instant::now();
        // Another client wrote the layout: follow it.
        if view.saved_layout != sync.seen {
            sync.seen.clone_from(&view.saved_layout);
            if view.saved_layout != sync.written
                && let Some(s) = view.saved_layout.as_deref().and_then(Saved::parse)
            {
                for w in s.tabs.iter().flat_map(|t| t.root.windows()) {
                    sync.foreign.remove(&w);
                }
                self.tmux_sync.insert(gateway, sync);
                self.arrange(gateway, &s);
                let Some(mut back) = self.tmux_sync.remove(&gateway) else {
                    return;
                };
                // What this client writes changed only by following.
                back.written = Some(self.layout_saved(gateway).to_text());
                back.written_at = Some(now);
                sync = back;
            }
        }
        // Putting the saved layout back while the windows come.
        if let Some(until) = sync.restore_until {
            let saved = sync.seen.as_deref().and_then(Saved::parse);
            let (shown, hidden) = self.linked(gateway);
            let have: BTreeSet<WindowId> = shown.iter().chain(&hidden).map(|(_, w)| *w).collect();
            let all_here = saved.as_ref().is_none_or(|s| {
                s.tabs
                    .iter()
                    .flat_map(|t| t.root.windows())
                    .chain(s.hidden.iter().copied())
                    .filter(|w| view.window(*w).is_some())
                    .all(|w| have.contains(&w))
            });
            if let Some(s) = &saved {
                self.tmux_sync.insert(gateway, sync);
                self.arrange(gateway, s);
                let Some(back) = self.tmux_sync.remove(&gateway) else {
                    return;
                };
                sync = back;
            }
            if all_here || now >= until {
                sync.restore_until = None;
                sync.foreign.clear();
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
                self.tmux_sync.insert(gateway, sync);
                return;
            }
        }
        // Another client's new window shows here as a tab of its own until
        // that client's layout comes: writing now would undo it.
        sync.foreign
            .retain(|_, since| since.elapsed() < FOREIGN_WAIT);
        let text = self.layout_saved(gateway).to_text();
        if sync.foreign.is_empty() && sync.written.as_ref() != Some(&text) {
            if sync.written_at.is_none_or(|t| t.elapsed() >= WRITE_EVERY) {
                if let Some(gw) = self.tmux_gateways.iter().find(|t| t.id == gateway) {
                    gw.session
                        .tmux_command(TmuxCmd::SetOption(saved::OPTION.to_owned(), text.clone()));
                }
                sync.written = Some(text);
                sync.written_at = Some(now);
            } else {
                // Not too often; the last change is written in a moment.
                ctx.request_repaint_after(WRITE_EVERY);
            }
        } else if !sync.foreign.is_empty() {
            ctx.request_repaint_after(FOREIGN_WAIT);
        }
        self.tmux_sync.insert(gateway, sync);
    }
}

/// Tabs and the tmux windows they show.
type Links = Vec<(u64, WindowId)>;

/// A tab's split tree as saved: its tmux windows only (`None` if none).
fn node_of(shape: &Shape, window_of: &HashMap<u64, WindowId>) -> Option<saved::Node> {
    match shape {
        Shape::Pane(id) => window_of.get(id).map(|w| saved::Node::Window(*w)),
        Shape::Split {
            dir,
            ratio,
            first,
            second,
        } => match (node_of(first, window_of), node_of(second, window_of)) {
            (Some(a), Some(b)) => Some(saved::Node::Split {
                row: *dir == Dir::Right,
                ratio: ratio_of(*ratio),
                first: Box::new(a),
                second: Box::new(b),
            }),
            (Some(only), None) | (None, Some(only)) => Some(only),
            (None, None) => None,
        },
    }
}

/// A share as saved: thousandths, 100 to 900.
fn ratio_of(r: f32) -> u16 {
    let r = if r.is_finite() {
        r.clamp(0.1, 0.9)
    } else {
        0.5
    };
    // In range, so the cast cannot truncate or wrap.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let t = (r * 1000.0).round() as u16;
    t
}

/// A saved tree as a split tree of these tabs' ids.
fn shape_of(node: &saved::Node, id_of: &HashMap<WindowId, u64>) -> Shape {
    match node {
        saved::Node::Window(w) => Shape::Pane(id_of.get(w).copied().unwrap_or_default()),
        saved::Node::Split {
            row,
            ratio,
            first,
            second,
        } => Shape::Split {
            dir: if *row { Dir::Right } else { Dir::Down },
            ratio: f32::from(*ratio) / 1000.0,
            first: Box::new(shape_of(first, id_of)),
            second: Box::new(shape_of(second, id_of)),
        },
    }
}

/// What a window's pane takes from its gateway.
struct Look {
    profile: fero_core::config::Profile,
    no_broadcast: bool,
    font_size: Option<f32>,
    theme: Option<String>,
    font: Option<String>,
}

impl Look {
    fn of(t: &Tab) -> Self {
        Self {
            profile: t.profile.clone(),
            no_broadcast: t.no_broadcast,
            font_size: t.font_size,
            theme: t.theme.clone(),
            font: t.font.clone(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp)]
mod tests {
    use super::*;

    #[test]
    fn a_split_tree_round_trips_through_the_saved_format() {
        let ids: HashMap<u64, WindowId> = [(10, WindowId(1)), (11, WindowId(2)), (12, WindowId(3))]
            .into_iter()
            .collect();
        let back: HashMap<WindowId, u64> = ids.iter().map(|(i, w)| (*w, *i)).collect();
        let shape = Shape::Split {
            dir: Dir::Right,
            ratio: 0.6,
            first: Box::new(Shape::Pane(10)),
            second: Box::new(Shape::Split {
                dir: Dir::Down,
                ratio: 0.5,
                first: Box::new(Shape::Pane(11)),
                second: Box::new(Shape::Pane(12)),
            }),
        };
        let node = node_of(&shape, &ids).unwrap();
        let s = Saved {
            tabs: vec![saved::Tab {
                root: node.clone(),
                focus: WindowId(2),
            }],
            ..Saved::default()
        };
        // FeroSSH's own text for it.
        assert_eq!(s.to_text(), "ferossh1 active=0 tab=r600(@1,c500(@2,@3))/@2");
        assert_eq!(Saved::parse(&s.to_text()).unwrap(), s);
        assert_eq!(shape_of(&node, &back), shape);
    }

    #[test]
    fn panes_that_are_not_tmux_windows_are_left_out() {
        let ids: HashMap<u64, WindowId> = [(10, WindowId(1))].into_iter().collect();
        let shape = Shape::Split {
            dir: Dir::Down,
            ratio: 0.3,
            first: Box::new(Shape::Pane(10)),
            second: Box::new(Shape::Pane(99)),
        };
        assert_eq!(
            node_of(&shape, &ids),
            Some(saved::Node::Window(WindowId(1)))
        );
        assert_eq!(node_of(&Shape::Pane(99), &ids), None);
    }

    #[test]
    fn shares_are_kept_in_range() {
        assert_eq!(ratio_of(0.5), 500);
        assert_eq!(ratio_of(0.0), 100);
        assert_eq!(ratio_of(1.0), 900);
        assert_eq!(ratio_of(f32::NAN), 500);
    }
}
