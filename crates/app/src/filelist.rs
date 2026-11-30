// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A file list as in FeroSSH's File transfer: Name, Size, Modified (and
//! Rights on the server) columns, sorted by a click on a heading with
//! folders always first, filtered by text or a `*.log` pattern, with
//! Explorer's selection (Ctrl and Shift clicks, Ctrl+A, the arrow keys).
//!
//! The same list shows the Local folder and the Remote one; what a row is
//! (a local path or a server path) is the caller's business.

use std::collections::BTreeSet;

use eframe::egui::{
    self, Color32, FontId, Key, Modifiers, Pos2, Rect, Sense, Stroke, StrokeKind, pos2, vec2,
};
use serde::{Deserialize, Serialize};

/// What a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A folder.
    Dir,
    /// A file (or anything that is not a folder or link).
    File,
    /// A symbolic link; [`Item::target_dir`] says whether it leads to a
    /// folder, when known.
    Link,
}

/// One row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The name as the file system has it (to build paths), as text.
    pub name: String,
    /// The name made safe to show.
    pub display: String,
    pub kind: Kind,
    /// A link that leads to a folder (`true` also when unknown on the
    /// server: opening it tries).
    pub target_dir: bool,
    pub size: Option<u64>,
    /// Seconds since 1970.
    pub modified: Option<u64>,
    /// Unix mode bits, where known.
    pub mode: Option<u32>,
}

impl Item {
    /// Opens as a folder (a folder, or a link to one).
    #[must_use]
    pub fn is_dir_like(&self) -> bool {
        self.kind == Kind::Dir || (self.kind == Kind::Link && self.target_dir)
    }
}

/// A column one can sort on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SortKey {
    #[default]
    Name,
    Size,
    Modified,
}

impl SortKey {
    /// The first order for this column: names A to Z, sizes largest
    /// first, dates newest first (as FeroSSH).
    #[must_use]
    pub fn default_descending(self) -> bool {
        self != SortKey::Name
    }
}

/// How a list is sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sort {
    pub key: SortKey,
    pub descending: bool,
}

impl Sort {
    /// A click on `key`'s heading: that column in its first order, or
    /// the other way round when it is the column already.
    pub fn click(&mut self, key: SortKey) {
        if self.key == key {
            self.descending = !self.descending;
        } else {
            self.key = key;
            self.descending = key.default_descending();
        }
    }
}

/// `pattern` with `*` (any text) and `?` (one character) matches all of
/// `text`; letters in any case.
#[must_use]
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    // The classic two-pointer match with one backtrack point.
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        if i < p.len() && (p[i] == '?' || p[i] == t[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

/// The filter box keeps `name`: it contains the text (any case), or
/// matches it as a pattern when it has `*` or `?`. Empty keeps all.
#[must_use]
pub fn keeps(filter: &str, name: &str) -> bool {
    let f = filter.trim();
    if f.is_empty() {
        true
    } else if f.contains(['*', '?']) {
        glob(f, name)
    } else {
        name.to_lowercase().contains(&f.to_lowercase())
    }
}

/// The rows to show, as indexes into `items`: filtered, folders first,
/// then sorted.
#[must_use]
pub fn view(items: &[Item], filter: &str, sort: Sort) -> Vec<usize> {
    let mut rows: Vec<usize> = (0..items.len())
        .filter(|&i| keeps(filter, &items[i].display))
        .collect();
    let by_name = |a: &Item, b: &Item| {
        a.display
            .to_lowercase()
            .cmp(&b.display.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    };
    rows.sort_by(|&a, &b| {
        let (a, b) = (&items[a], &items[b]);
        let order = match sort.key {
            SortKey::Name => by_name(a, b),
            SortKey::Size => a.size.unwrap_or(0).cmp(&b.size.unwrap_or(0)),
            SortKey::Modified => a.modified.unwrap_or(0).cmp(&b.modified.unwrap_or(0)),
        };
        let order = if sort.descending {
            order.reverse()
        } else {
            order
        };
        // Folders stay above files whatever the order; ties by name.
        b.is_dir_like()
            .cmp(&a.is_dir_like())
            .then(order)
            .then_with(|| by_name(a, b))
    });
    rows
}

/// A list's selection, by name, and where Shift clicks count from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub names: BTreeSet<String>,
    anchor: Option<String>,
    /// The row the arrow keys move from.
    cursor: Option<String>,
}

impl Selection {
    /// Nothing selected.
    pub fn clear(&mut self) {
        self.names.clear();
        self.anchor = None;
        self.cursor = None;
    }

    /// Only `name`.
    pub fn only(&mut self, name: &str) {
        self.names.clear();
        self.names.insert(name.to_owned());
        self.anchor = Some(name.to_owned());
        self.cursor = Some(name.to_owned());
    }

    /// A click on `name`, with `shown` the names in their order: alone,
    /// Ctrl adds or takes away, Shift selects from the last click to here.
    pub fn click(&mut self, shown: &[&str], name: &str, mods: Modifiers) {
        if mods.shift
            && let Some(a) = self.anchor.clone()
            && let (Some(i), Some(j)) = (
                shown.iter().position(|n| *n == a),
                shown.iter().position(|n| *n == name),
            )
        {
            if !mods.command {
                self.names.clear();
            }
            let (lo, hi) = (i.min(j), i.max(j));
            self.names
                .extend(shown[lo..=hi].iter().map(|n| (*n).to_owned()));
            self.cursor = Some(name.to_owned());
        } else if mods.command {
            if !self.names.remove(name) {
                self.names.insert(name.to_owned());
            }
            self.anchor = Some(name.to_owned());
            self.cursor = Some(name.to_owned());
        } else {
            self.only(name);
        }
    }

    /// Everything shown.
    pub fn all(&mut self, shown: &[&str]) {
        self.names = shown.iter().map(|n| (*n).to_owned()).collect();
    }

    /// Up or Down (`step` -1 or 1) from the cursor; Shift extends.
    pub fn step(&mut self, shown: &[&str], step: isize, shift: bool) {
        if shown.is_empty() {
            return;
        }
        let at = self
            .cursor
            .as_deref()
            .and_then(|c| shown.iter().position(|n| *n == c));
        let next = match at {
            None if step > 0 => 0,
            None => shown.len() - 1,
            Some(i) => i.saturating_add_signed(step).min(shown.len() - 1),
        };
        let name = shown[next];
        if shift {
            let anchor = self.anchor.clone().unwrap_or_else(|| name.to_owned());
            self.click(
                shown,
                name,
                Modifiers {
                    shift: true,
                    ..Modifiers::NONE
                },
            );
            self.anchor = Some(anchor);
        } else {
            self.only(name);
        }
    }

    /// Forget names no longer listed.
    pub fn keep_only(&mut self, listed: &[&str]) {
        self.names.retain(|n| listed.contains(&n.as_str()));
        for slot in [&mut self.anchor, &mut self.cursor] {
            if slot.as_deref().is_some_and(|n| !listed.contains(&n)) {
                *slot = None;
            }
        }
    }

    /// The row the keyboard is on.
    #[must_use]
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }
}

/// What happened in a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Enter or a double click: open the folder, or send the file across.
    Open(String),
    /// Ctrl+Enter: send the selection across.
    Send,
    /// Backspace: the parent folder.
    Up,
    /// F5.
    Refresh,
    /// Del.
    Delete,
    /// F2.
    Rename,
    /// Escape.
    Escape,
    /// The list took the keyboard (a click in it).
    Focused,
    /// A drag of the selection started here (the row dragged is in it).
    DragStart,
    /// What is dragged from the other list was let go here: into the
    /// folder row it was over (`..` for the folder above), or into the
    /// list's own folder.
    Dropped(Option<String>),
}

/// Column widths in points; Name takes the rest.
const SIZE_W: f32 = 80.0;
const DATE_W: f32 = 128.0;
const RIGHTS_W: f32 = 92.0;
const ROW: f32 = 20.0;
const PAD: f32 = 5.0;

/// Draw a small folder or file shape at `r`.
fn icon(p: &egui::Painter, r: Rect, item: &Item, colour: Color32) {
    let c = r.center();
    if item.is_dir_like() {
        let body = Rect::from_center_size(c + vec2(0.0, 1.0), vec2(13.0, 9.0));
        let tab = Rect::from_min_size(body.min - vec2(0.0, 2.5), vec2(6.0, 3.0));
        let folder = Color32::from_rgb(0xd8, 0xb0, 0x4c);
        p.rect_filled(tab, 1.0, folder);
        p.rect_filled(body, 1.5, folder);
    } else {
        let body = Rect::from_center_size(c, vec2(10.0, 13.0));
        let s = Stroke::new(1.2, colour);
        let fold = 3.5;
        let pts = vec![
            body.left_top(),
            pos2(body.right() - fold, body.top()),
            pos2(body.right(), body.top() + fold),
            body.right_bottom(),
            body.left_bottom(),
            body.left_top(),
        ];
        p.add(egui::Shape::line(pts, s));
    }
    if item.kind == Kind::Link {
        // A little arrow in the corner, as in Explorer.
        let a = Rect::from_min_size(pos2(r.left() + 1.0, r.bottom() - 7.0), vec2(6.0, 6.0));
        p.rect_filled(a, 1.0, Color32::from_gray(0xf0));
        let s = Stroke::new(1.2, Color32::from_rgb(0x20, 0x60, 0xc0));
        p.line_segment(
            [
                a.left_bottom() + vec2(1.0, -1.0),
                a.right_top() + vec2(-1.0, 1.0),
            ],
            s,
        );
        p.line_segment(
            [
                a.right_top() + vec2(-3.5, 1.0),
                a.right_top() + vec2(-1.0, 1.0),
            ],
            s,
        );
        p.line_segment(
            [
                a.right_top() + vec2(-1.0, 1.0),
                a.right_top() + vec2(-1.0, 3.5),
            ],
            s,
        );
    }
}

/// `text` cut to `width` with "…".
fn galley(ui: &egui::Ui, text: &str, width: f32, colour: Color32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(
        text.to_owned(),
        FontId::proportional(13.0),
        colour,
    );
    job.wrap = egui::text::TextWrapping {
        max_width: width.max(1.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.fonts_mut(|f| f.layout_job(job))
}

fn text_at(ui: &egui::Ui, at: Pos2, text: &str, width: f32, colour: Color32, right: bool) {
    let g = galley(ui, text, width, colour);
    let x = if right {
        at.x + width - g.size().x
    } else {
        at.x
    };
    ui.painter()
        .galley(pos2(x, at.y - g.size().y / 2.0), g, colour);
}

/// Everything a list needs to draw.
pub struct List<'a> {
    /// Unique per list.
    pub id: egui::Id,
    pub items: &'a [Item],
    /// From [`view`].
    pub rows: &'a [usize],
    pub sort: &'a mut Sort,
    pub selection: &'a mut Selection,
    /// The list has the keyboard.
    pub focused: bool,
    /// Show the Rights column (the server's list).
    pub rights: bool,
    /// What the list says when there is nothing to show.
    pub empty: &'a str,
    /// A `..` row at the top for the parent folder (not at the top).
    pub up_row: bool,
    /// Something is dragged from elsewhere that this list can take.
    pub drop_target: bool,
}

impl List<'_> {
    /// Draw the list in the space `ui` has; `menu` fills the right-click
    /// menu (the row clicked is selected first). Returns what happened.
    pub fn show(
        self,
        ui: &mut egui::Ui,
        menu: &mut dyn FnMut(&mut egui::Ui, Option<&Item>),
    ) -> Vec<Event> {
        let List {
            id,
            items,
            rows,
            sort,
            selection,
            focused,
            rights,
            empty,
            up_row,
            drop_target,
        } = self;
        let pointer = ui.ctx().pointer_latest_pos();
        let released = ui.input(|i| i.pointer.primary_released());
        // The folder row a drop would go into.
        let mut drop_row: Option<String> = None;
        let mut events = Vec::new();
        let shown: Vec<&str> = rows.iter().map(|&i| items[i].name.as_str()).collect();
        let visuals = ui.visuals().clone();
        let width = ui.available_width().max(200.0);
        let fixed = SIZE_W + DATE_W + if rights { RIGHTS_W } else { 0.0 };
        let name_w = (width - fixed).max(60.0);

        // The whole list is one widget that can take the keyboard.
        let outer = Rect::from_min_size(ui.cursor().min, vec2(width, ui.available_height()));
        let body = ui.interact(outer, id.with("body"), Sense::click());
        if focused {
            ui.memory_mut(|m| {
                m.request_focus(body.id);
                m.set_focus_lock_filter(
                    body.id,
                    egui::EventFilter {
                        tab: false,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
            ui.painter().rect_stroke(
                outer.shrink(0.5),
                2.0,
                Stroke::new(1.0, visuals.selection.stroke.color.gamma_multiply(0.6)),
                StrokeKind::Inside,
            );
        }
        // Enter and Space "click" a focused widget too: only a real click
        // on the empty part of the list clears the selection.
        if body.clicked() && ui.input(|i| i.pointer.any_click()) {
            selection.clear();
            events.push(Event::Focused);
        }

        // Headings.
        let (head, _) = ui.allocate_exact_size(vec2(width, ROW), Sense::hover());
        ui.painter().rect_filled(head, 0.0, visuals.faint_bg_color);
        let cols: Vec<(&str, Option<SortKey>, f32, bool)> = {
            let mut c = vec![
                ("Name", Some(SortKey::Name), name_w, false),
                ("Size", Some(SortKey::Size), SIZE_W, true),
                ("Modified", Some(SortKey::Modified), DATE_W, false),
            ];
            if rights {
                c.push(("Rights", None, RIGHTS_W, false));
            }
            c
        };
        let mut x = head.min.x;
        for (title, key, w, right) in &cols {
            let r = Rect::from_min_size(pos2(x, head.min.y), vec2(*w, ROW));
            if let Some(key) = key {
                let resp = ui
                    .interact(r, id.with(("col", *title)), Sense::click())
                    .on_hover_text("Sort by this column (again: the other way round)");
                if resp.hovered() {
                    ui.painter()
                        .rect_filled(r, 0.0, visuals.widgets.hovered.weak_bg_fill);
                }
                if resp.clicked() {
                    sort.click(*key);
                }
            }
            let label = match key {
                Some(k) if *k == sort.key => {
                    format!("{title} {}", if sort.descending { "▼" } else { "▲" })
                }
                _ => (*title).to_owned(),
            };
            text_at(
                ui,
                pos2(r.min.x + PAD, r.center().y),
                &label,
                w - 2.0 * PAD,
                visuals.strong_text_color(),
                *right,
            );
            ui.painter().vline(
                r.max.x - 0.5,
                r.y_range(),
                Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color),
            );
            x += w;
        }

        // Keys, while the list has the keyboard.
        if focused && ui.memory(|m| m.has_focus(body.id)) {
            ui.input(|i| {
                let ctrl = i.modifiers.command;
                if i.key_pressed(Key::ArrowDown) {
                    selection.step(&shown, 1, i.modifiers.shift);
                }
                if i.key_pressed(Key::ArrowUp) {
                    selection.step(&shown, -1, i.modifiers.shift);
                }
                if i.key_pressed(Key::Home) {
                    selection.step(&shown, -(shown.len() as isize), i.modifiers.shift);
                }
                if i.key_pressed(Key::End) {
                    selection.step(&shown, shown.len() as isize, i.modifiers.shift);
                }
                if ctrl && i.key_pressed(Key::A) {
                    selection.all(&shown);
                }
                if i.key_pressed(Key::Enter) {
                    if ctrl {
                        events.push(Event::Send);
                    } else if let Some(c) = selection.cursor() {
                        events.push(Event::Open(c.to_owned()));
                    }
                }
                if i.key_pressed(Key::Backspace) {
                    events.push(Event::Up);
                }
                if i.key_pressed(Key::F5) {
                    events.push(Event::Refresh);
                }
                if i.key_pressed(Key::Delete) {
                    events.push(Event::Delete);
                }
                if i.key_pressed(Key::F2) {
                    events.push(Event::Rename);
                }
                if i.key_pressed(Key::Escape) {
                    events.push(Event::Escape);
                }
            });
        }

        if rows.is_empty() && !up_row {
            ui.add_space(6.0);
            ui.weak(empty);
        }
        let extra = usize::from(up_row);
        let cursor = selection.cursor().map(str::to_owned);
        egui::ScrollArea::vertical()
            .id_salt(id.with("rows"))
            .auto_shrink(false)
            .show_rows(ui, ROW, rows.len() + extra, |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                // The scroll bar takes room: rows as wide as the list
                // would push the pane wider every frame.
                let width = width.min(ui.available_width());
                for n in range {
                    if up_row && n == 0 {
                        let (r, resp) = ui.allocate_exact_size(vec2(width, ROW), Sense::click());
                        let over = drop_target
                            && pointer.is_some_and(|p| r.contains(p) && ui.clip_rect().contains(p));
                        if over {
                            drop_row = Some("..".into());
                            ui.painter().rect_filled(r, 0.0, visuals.selection.bg_fill);
                        } else if resp.hovered() {
                            ui.painter()
                                .rect_filled(r, 0.0, visuals.widgets.hovered.weak_bg_fill);
                        }
                        let up = Item {
                            name: "..".into(),
                            display: "..".into(),
                            kind: Kind::Dir,
                            target_dir: false,
                            size: None,
                            modified: None,
                            mode: None,
                        };
                        let ir = Rect::from_min_size(r.min + vec2(PAD, 2.0), vec2(16.0, ROW - 4.0));
                        icon(ui.painter(), ir, &up, visuals.weak_text_color());
                        text_at(
                            ui,
                            pos2(r.min.x + 2.0 * PAD + 20.0, r.center().y),
                            "..",
                            40.0,
                            visuals.text_color(),
                            false,
                        );
                        let resp = resp.on_hover_text("The folder above (Backspace)");
                        if resp.clicked() {
                            events.push(Event::Focused);
                        }
                        if resp.double_clicked() {
                            events.push(Event::Up);
                        }
                        continue;
                    }
                    let n = n - extra;
                    let item = &items[rows[n]];
                    let (r, resp) =
                        ui.allocate_exact_size(vec2(width, ROW), Sense::click_and_drag());
                    if focused && cursor.as_deref() == Some(item.name.as_str()) {
                        ui.scroll_to_rect(r, None);
                    }
                    let over = drop_target
                        && item.is_dir_like()
                        && pointer.is_some_and(|p| r.contains(p) && ui.clip_rect().contains(p));
                    if over {
                        drop_row = Some(item.name.clone());
                    }
                    let selected = selection.names.contains(&item.name);
                    if over {
                        ui.painter().rect_filled(r, 0.0, visuals.selection.bg_fill);
                        ui.painter().rect_stroke(
                            r.shrink(0.5),
                            0.0,
                            visuals.selection.stroke,
                            StrokeKind::Inside,
                        );
                    } else if selected {
                        ui.painter().rect_filled(r, 0.0, visuals.selection.bg_fill);
                    } else if resp.hovered() {
                        ui.painter()
                            .rect_filled(r, 0.0, visuals.widgets.hovered.weak_bg_fill);
                    } else if n % 2 == 1 {
                        ui.painter().rect_filled(r, 0.0, visuals.faint_bg_color);
                    }
                    let colour = if selected {
                        visuals.selection.stroke.color
                    } else {
                        visuals.text_color()
                    };
                    let ir = Rect::from_min_size(r.min + vec2(PAD, 2.0), vec2(16.0, ROW - 4.0));
                    icon(ui.painter(), ir, item, visuals.weak_text_color());
                    let y = r.center().y;
                    let mut x = r.min.x;
                    text_at(
                        ui,
                        pos2(x + 2.0 * PAD + 20.0, y),
                        &item.display,
                        name_w - 2.0 * PAD - 20.0,
                        colour,
                        false,
                    );
                    x += name_w;
                    let size = if item.kind == Kind::Dir {
                        String::new()
                    } else {
                        item.size.map(crate::files::human_size).unwrap_or_default()
                    };
                    text_at(
                        ui,
                        pos2(x + PAD, y),
                        &size,
                        SIZE_W - 2.0 * PAD,
                        colour,
                        true,
                    );
                    x += SIZE_W;
                    let date = item
                        .modified
                        .map(crate::files::format_local_time)
                        .unwrap_or_default();
                    text_at(
                        ui,
                        pos2(x + PAD, y),
                        &date,
                        DATE_W - 2.0 * PAD,
                        colour,
                        false,
                    );
                    x += DATE_W;
                    if rights {
                        let m = item
                            .mode
                            .map_or_else(String::new, |m| mode_text(m, item.kind));
                        let g =
                            ui.fonts_mut(|f| f.layout_no_wrap(m, FontId::monospace(12.0), colour));
                        ui.painter()
                            .galley(pos2(x + PAD, y - g.size().y / 2.0), g, colour);
                    }
                    if resp.clicked() {
                        let mods = ui.input(|i| i.modifiers);
                        selection.click(&shown, &item.name, mods);
                        events.push(Event::Focused);
                    }
                    if resp.double_clicked() {
                        selection.only(&item.name);
                        events.push(Event::Open(item.name.clone()));
                    }
                    if resp.drag_started() {
                        // Dragging a row outside the selection drags it alone.
                        if !selected {
                            selection.only(&item.name);
                        }
                        events.push(Event::DragStart);
                    }
                    if resp.secondary_clicked() && !selected {
                        selection.only(&item.name);
                        events.push(Event::Focused);
                    }
                    resp.context_menu(|ui| menu(ui, Some(item)));
                }
            });
        body.context_menu(|ui| menu(ui, None));
        if drop_target && pointer.is_some_and(|p| outer.contains(p)) {
            if drop_row.is_none() {
                ui.painter().rect_stroke(
                    outer.shrink(1.0),
                    2.0,
                    Stroke::new(2.0, visuals.selection.stroke.color),
                    StrokeKind::Inside,
                );
            }
            if released {
                events.push(Event::Dropped(drop_row));
            }
        }
        events
    }
}

/// `ls -l`'s rights column.
#[must_use]
pub fn mode_text(mode: u32, kind: Kind) -> String {
    let t = match kind {
        Kind::Dir => 'd',
        Kind::Link => 'l',
        Kind::File => '-',
    };
    let mut s = String::from(t);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str, kind: Kind, size: u64, modified: u64) -> Item {
        Item {
            name: name.into(),
            display: name.into(),
            kind,
            target_dir: false,
            size: Some(size),
            modified: Some(modified),
            mode: None,
        }
    }

    #[test]
    fn globs_and_filters() {
        assert!(glob("*.log", "Syslog.LOG"));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a?c", "abbc"));
        assert!(glob("*a*b*", "xxaxxbxx"));
        assert!(!glob("*.log", "log.txt"));
        assert!(glob("*", ""));
        assert!(keeps("", "x"));
        assert!(keeps("READ", "readme.md"));
        assert!(!keeps("readme", "notes.md"));
        assert!(keeps("*.md", "readme.md"));
    }

    #[test]
    fn folders_first_then_sorted() {
        let items = [
            item("b.txt", Kind::File, 10, 3),
            item("Docs", Kind::Dir, 0, 1),
            item("a.txt", Kind::File, 30, 1),
            item("c.log", Kind::File, 20, 2),
            item("apps", Kind::Dir, 0, 2),
        ];
        let names = |s: Sort, f: &str| -> Vec<&str> {
            view(&items, f, s)
                .into_iter()
                .map(|i| items[i].name.as_str())
                .collect()
        };
        let mut s = Sort::default();
        assert_eq!(names(s, ""), ["apps", "Docs", "a.txt", "b.txt", "c.log"]);
        s.click(SortKey::Size);
        assert!(s.descending, "sizes start largest first");
        assert_eq!(names(s, ""), ["apps", "Docs", "a.txt", "c.log", "b.txt"]);
        s.click(SortKey::Modified);
        assert_eq!(names(s, ""), ["apps", "Docs", "b.txt", "c.log", "a.txt"]);
        s.click(SortKey::Modified);
        assert_eq!(names(s, "*.txt"), ["a.txt", "b.txt"]);
        s.click(SortKey::Name);
        s.click(SortKey::Name);
        assert_eq!(names(s, ""), ["Docs", "apps", "c.log", "b.txt", "a.txt"]);
    }

    #[test]
    fn explorer_selection() {
        let shown = ["a", "b", "c", "d", "e"];
        let mut s = Selection::default();
        let none = Modifiers::NONE;
        let shift = Modifiers {
            shift: true,
            ..none
        };
        let ctrl = Modifiers {
            command: true,
            ctrl: true,
            ..none
        };
        s.click(&shown, "b", none);
        s.click(&shown, "d", shift);
        assert_eq!(s.names.iter().collect::<Vec<_>>(), ["b", "c", "d"]);
        s.click(&shown, "c", ctrl);
        assert_eq!(s.names.iter().collect::<Vec<_>>(), ["b", "d"]);
        s.click(&shown, "a", none);
        assert_eq!(s.names.len(), 1);
        s.step(&shown, 1, true);
        s.step(&shown, 1, true);
        assert_eq!(s.names.iter().collect::<Vec<_>>(), ["a", "b", "c"]);
        s.step(&shown, 1, false);
        assert_eq!(s.names.iter().collect::<Vec<_>>(), ["d"]);
        s.step(&shown, 9, false);
        assert_eq!(s.cursor(), Some("e"));
        s.all(&shown);
        assert_eq!(s.names.len(), 5);
        s.keep_only(&["a", "e"]);
        assert_eq!(s.names.iter().collect::<Vec<_>>(), ["a", "e"]);
    }

    #[test]
    fn rights() {
        assert_eq!(mode_text(0o755, Kind::Dir), "drwxr-xr-x");
        assert_eq!(mode_text(0o640, Kind::File), "-rw-r-----");
        assert_eq!(mode_text(0o777, Kind::Link), "lrwxrwxrwx");
    }
}
