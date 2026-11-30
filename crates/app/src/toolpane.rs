// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The parts every tool of the side pane is made of, as FeroSSH's tools
//! pane has them: a heading with a count at the right, a search line,
//! a list as a table (column titles over single-line rows, lines between
//! the columns, the selected row filled), and the action buttons along
//! the bottom.

use eframe::egui::{self, Rect, RichText, Sense, Stroke, Vec2, pos2};

/// Height of a table row (and of the column titles).
pub const ROW_HEIGHT: f32 = 20.0;

/// The tool's heading, with `count` (when there is one) at the right in
/// the secondary text colour, and a line under it.
pub fn heading(ui: &mut egui::Ui, title: &str, count: Option<usize>) {
    ui.horizontal(|ui| {
        ui.heading(title);
        if let Some(n) = count.filter(|n| *n > 0) {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(n.to_string()).size(16.0).weak());
            });
        }
    });
    ui.separator();
}

/// A search line across the tool, with `cue` shown while it is empty.
pub fn search(ui: &mut egui::Ui, text: &mut String, cue: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(cue)
            .desired_width(f32::INFINITY),
    )
}

/// A column: its title, its width, and whether it takes a share of the
/// room left (names, details) or keeps its width (kind, state).
#[derive(Clone, Copy, Debug)]
pub struct Column {
    pub title: &'static str,
    /// Width in points: kept by a fixed column, a proportion for one
    /// that grows.
    pub width: f32,
    pub grows: bool,
}

impl Column {
    #[must_use]
    pub const fn fixed(title: &'static str, width: f32) -> Self {
        Self {
            title,
            width,
            grows: false,
        }
    }

    #[must_use]
    pub const fn grows(title: &'static str, width: f32) -> Self {
        Self {
            title,
            width,
            grows: true,
        }
    }
}

/// The x positions where each column starts, for a table `width` wide,
/// plus its right edge. Fixed columns keep their width (all scaled down
/// when even they do not fit); the growing ones share the rest in
/// proportion, at least 40 points each.
#[must_use]
pub fn edges(cols: &[Column], left: f32, width: f32) -> Vec<f32> {
    let fixed: f32 = cols.iter().filter(|c| !c.grows).map(|c| c.width).sum();
    let growing: f32 = cols.iter().filter(|c| c.grows).map(|c| c.width).sum();
    let n_grow = cols.iter().filter(|c| c.grows).count();
    #[allow(clippy::cast_precision_loss)]
    let least = 40.0 * n_grow as f32;
    let room = (width - fixed).max(least);
    let shrink = if fixed > 0.0 {
        ((width - least) / fixed).clamp(0.1, 1.0)
    } else {
        1.0
    };
    let mut x = left;
    let mut out = Vec::with_capacity(cols.len() + 1);
    for c in cols {
        out.push(x);
        x += if c.grows {
            room * c.width / growing.max(1.0)
        } else {
            c.width * shrink
        };
    }
    out.push(left + width);
    out
}

/// The column titles, on a lightly shaded row. Returns the column edges
/// the rows use.
pub fn header(ui: &mut egui::Ui, cols: &[Column]) -> Vec<f32> {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::hover());
    let x = edges(cols, rect.left(), rect.width());
    let v = ui.visuals();
    let p = ui.painter();
    p.rect_filled(rect, 0.0, v.faint_bg_color);
    let line = Stroke::new(1.0, v.widgets.noninteractive.bg_stroke.color);
    for (i, c) in cols.iter().enumerate() {
        let cell = Rect::from_min_max(pos2(x[i], rect.top()), pos2(x[i + 1], rect.bottom()));
        cell_text(ui, cell, RichText::new(c.title).color(v.text_color()));
        if i > 0 {
            p.vline(x[i], rect.y_range(), line);
        }
    }
    x
}

/// One row of cells at the column edges `x` (from [`header`]); filled
/// when `selected`. Returns its response (click, double-click, context
/// menu); `id` keeps it apart from the other rows.
pub fn row(
    ui: &mut egui::Ui,
    id: u64,
    x: &[f32],
    cells: Vec<RichText>,
    selected: bool,
) -> egui::Response {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::hover());
    let r = ui.interact(rect, ui.scope_id().with(("tool-row", id)), Sense::click());
    let v = ui.visuals().clone();
    let p = ui.painter();
    if selected {
        p.rect_filled(rect, 0.0, v.selection.bg_fill);
    } else if r.hovered() {
        p.rect_filled(
            rect,
            0.0,
            v.widgets.hovered.weak_bg_fill.gamma_multiply(0.5),
        );
    }
    let line = Stroke::new(1.0, v.widgets.noninteractive.bg_stroke.color);
    for (i, text) in cells.into_iter().enumerate() {
        let (Some(&a), Some(&b)) = (x.get(i), x.get(i + 1)) else {
            break;
        };
        let cell = Rect::from_min_max(pos2(a, rect.top()), pos2(b, rect.bottom()));
        cell_text(ui, cell, text);
        if i > 0 {
            p.vline(a, rect.y_range(), line);
        }
    }
    r
}

/// The lines between the columns, from `top` down to the bottom of what
/// is left of the list (so they run on below the last row, as FeroSSH's).
pub fn rest(ui: &mut egui::Ui, x: &[f32]) {
    let height = ui.available_height().max(0.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let line = Stroke::new(1.0, ui.visuals().widgets.noninteractive.bg_stroke.color);
    for &at in x.iter().skip(1).take(x.len().saturating_sub(2)) {
        ui.painter().vline(at, rect.y_range(), line);
    }
}

/// `text` in `cell`, one line, cut with `…` where it does not fit.
fn cell_text(ui: &egui::Ui, cell: Rect, text: RichText) {
    let inner = cell.shrink2(Vec2::new(5.0, 0.0));
    let mut job = egui::text::LayoutJob::default();
    let style = ui.style();
    text.append_to(
        &mut job,
        style,
        egui::FontSelection::Default,
        egui::Align::Center,
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(inner.width().max(1.0));
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    let at = pos2(inner.left(), inner.center().y - galley.size().y / 2.0);
    ui.painter()
        .with_clip_rect(cell)
        .galley(at, galley, ui.visuals().text_color());
}

/// The list's part of the tool: what is left above the button bar
/// ([`buttons`]).
pub fn list<R>(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let bar = ui.spacing().interact_size.y + 14.0;
    let room = (ui.available_height() - bar).max(60.0);
    ui.allocate_ui(Vec2::new(ui.available_width(), room), |ui| {
        ui.set_min_height(room);
        body(ui)
    })
    .inner
}

/// The action buttons along the bottom of the tool, under a line.
pub fn buttons<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.separator();
    ui.horizontal(add).inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_fill_the_width_in_proportion() {
        let cols = [
            Column::grows("a", 100.0),
            Column::fixed("b", 50.0),
            Column::grows("c", 100.0),
        ];
        // The fixed one keeps 50; the others share 350 equally.
        let x = edges(&cols, 10.0, 400.0);
        assert_eq!(x, vec![10.0, 185.0, 235.0, 410.0]);
        // Narrow: the growing ones keep 40 each, the fixed one gives way.
        let x = edges(&cols, 0.0, 100.0);
        assert!((x[1] - x[0] - 40.0).abs() < 1e-3, "{x:?}");
        assert!((x[2] - x[1] - 20.0).abs() < 1e-3, "{x:?}");
    }
}
