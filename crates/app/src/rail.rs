// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The tools rail: a narrow strip along the window's left edge with an
//! icon for each tool of the side pane, as in FeroSSH. A click opens that
//! tool; a click on the open tool's icon closes it again. The pin at the
//! bottom keeps tools open, or lets a click in a terminal close them
//! again (a peek).
//!
//! The icons are drawn with the painter, not taken from a font, so they
//! look the same on every system.

use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2, pos2, vec2};

use crate::sidepane::Page;

/// Width of the rail, in points.
pub const WIDTH: f32 = 40.0;

/// A button on the rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailItem {
    /// A side pane page.
    Tool(Page),
    /// Keep tools open, or let them close again after use.
    Pin,
}

/// The tools, top to bottom; the command palette sits at the bottom, above
/// the pin (FeroSSH's order). Settings is a menu, as in FeroSSH.
const TOP: [Page; 11] = [
    Page::Sessions,
    Page::Live,
    Page::Files,
    Page::Forwards,
    Page::Scripts,
    Page::KnownHosts,
    Page::ConnectionLog,
    Page::Logs,
    Page::SecurityRules,
    Page::Themes,
    Page::ThemeRules,
];

impl RailItem {
    /// The tooltip, without the shortcut.
    #[must_use]
    pub fn name(self, pinned: bool) -> &'static str {
        match self {
            RailItem::Tool(Page::Sessions) => "Connection manager",
            RailItem::Tool(Page::Live) => "Session manager",
            RailItem::Tool(Page::Files) => "File transfer",
            RailItem::Tool(Page::Forwards) => "Port forwards",
            RailItem::Tool(Page::Settings) => "Settings",
            RailItem::Tool(Page::Palette) => "Command palette",
            RailItem::Tool(Page::ConnectionLog) => "Connection log",
            RailItem::Tool(Page::KnownHosts) => "Known hosts",
            RailItem::Tool(Page::SecurityRules) => "Security rules",
            RailItem::Tool(Page::Scripts) => "Scripts",
            RailItem::Tool(Page::Logs) => "Logs and recordings",
            RailItem::Tool(Page::Themes) => "Theme manager",
            RailItem::Tool(Page::ThemeRules) => "Theme rules",
            RailItem::Pin if pinned => "Tools stay open (click: a click in a terminal closes them)",
            RailItem::Pin => "Tools close after use (click: keep them open)",
        }
    }
}

/// What the rail shows.
#[derive(Debug, Clone)]
pub struct Look {
    /// The open tool (highlighted).
    pub open: Option<Page>,
    /// Tools stay open.
    pub pinned: bool,
    /// Each tool's shortcut as the key bindings have it now.
    pub keys: Vec<(Page, String)>,
}

fn shortcut(item: RailItem, look: &Look) -> Option<&str> {
    let RailItem::Tool(page) = item else {
        return None;
    };
    look.keys
        .iter()
        .find(|(p, _)| *p == page)
        .map(|(_, k)| k.as_str())
}

/// The buttons and where they go in a rail of `height` starting at
/// `top`: the tools from the top, the palette and the pin from the bottom.
#[must_use]
pub fn layout(top: Pos2, height: f32) -> Vec<(RailItem, Rect)> {
    let pad = 4.0;
    let size = WIDTH - 2.0 * pad;
    let step = size + pad;
    let mut out: Vec<(RailItem, Rect)> = TOP
        .iter()
        .enumerate()
        .map(|(i, p)| {
            #[allow(clippy::cast_precision_loss)]
            let y = top.y + pad + i as f32 * step;
            (
                RailItem::Tool(*p),
                Rect::from_min_size(pos2(top.x + pad, y), Vec2::splat(size)),
            )
        })
        .collect();
    let last_top = out.last().map_or(top.y, |(_, r)| r.max.y);
    for (n, item) in [RailItem::Pin, RailItem::Tool(Page::Palette)]
        .into_iter()
        .enumerate()
    {
        #[allow(clippy::cast_precision_loss)]
        let y = top.y + height - pad - size - n as f32 * step;
        // A window too short for both groups: the tools win.
        if y >= last_top + pad {
            out.push((
                item,
                Rect::from_min_size(pos2(top.x + pad, y), Vec2::splat(size)),
            ));
        }
    }
    out
}

/// Draw the rail into `ui` (a narrow panel); returns the button clicked.
pub fn show(ui: &mut egui::Ui, look: &Look) -> Option<RailItem> {
    let area = ui.max_rect();
    let visuals = ui.visuals().clone();
    let text = visuals.text_color();
    let accent = visuals.selection.stroke.color;
    let mut clicked = None;
    for (item, rect) in layout(area.min, area.height()) {
        let id = egui::Id::unique(("rail", format!("{item:?}")));
        let r = ui.interact(rect, id, Sense::click());
        let open = matches!(item, RailItem::Tool(p) if look.open == Some(p));
        let on = open || (item == RailItem::Pin && look.pinned);
        let painter = ui.painter();
        if open {
            // In the window colour, as the selected tab: joined to the pane.
            painter.rect_filled(rect, 4.0, visuals.panel_fill);
            // The accent bar on the outer side of the open tool.
            let inset = rect.height() / 4.0;
            painter.rect_filled(
                Rect::from_min_max(
                    pos2(area.min.x, rect.min.y + inset),
                    pos2(area.min.x + 3.0, rect.max.y - inset),
                ),
                1.0,
                accent,
            );
        } else if r.is_pointer_button_down_on() {
            painter.rect_filled(rect, 4.0, text.gamma_multiply(0.16));
        } else if r.hovered() {
            painter.rect_filled(rect, 4.0, text.gamma_multiply(0.08));
        }
        let colour = if on { text } else { text.gamma_multiply(0.6) };
        icon(painter, rect.shrink(8.0), item, colour, look.pinned);
        let tip = match shortcut(item, look) {
            Some(k) => format!("{} ({k})", item.name(look.pinned)),
            None => item.name(look.pinned).to_owned(),
        };
        if r.on_hover_text(tip).clicked() {
            clicked = Some(item);
        }
    }
    clicked
}

/// Paint `item`'s icon in `r`.
fn icon(p: &egui::Painter, r: Rect, item: RailItem, c: Color32, pinned: bool) {
    let s = Stroke::new(1.6, c);
    let (w, h) = (r.width(), r.height());
    let at = |x: f32, y: f32| pos2(r.min.x + x * w, r.min.y + y * h);
    match item {
        // A stack of three servers, each with a light.
        RailItem::Tool(Page::Sessions) => {
            for i in 0..3 {
                #[allow(clippy::cast_precision_loss)]
                let y = i as f32 * 0.36;
                let unit = Rect::from_min_max(at(0.0, y), at(1.0, y + 0.28));
                p.rect_stroke(unit, 2.0, s, egui::StrokeKind::Middle);
                p.circle_filled(at(0.8, y + 0.14), 1.4, c);
            }
        }
        // A terminal window: a title bar, a prompt and a cursor (FeroSSH's
        // CommandPrompt).
        RailItem::Tool(Page::Live) => {
            let win = Rect::from_min_max(at(0.0, 0.08), at(1.0, 0.92));
            p.rect_stroke(win, 2.0, s, egui::StrokeKind::Middle);
            p.line_segment([at(0.0, 0.28), at(1.0, 0.28)], s);
            p.line_segment([at(0.18, 0.45), at(0.36, 0.6)], s);
            p.line_segment([at(0.36, 0.6), at(0.18, 0.75)], s);
            p.line_segment([at(0.45, 0.76), at(0.75, 0.76)], s);
        }
        // A folder.
        RailItem::Tool(Page::Files) => {
            let pts = vec![
                at(0.0, 0.15),
                at(0.38, 0.15),
                at(0.5, 0.3),
                at(1.0, 0.3),
                at(1.0, 0.9),
                at(0.0, 0.9),
            ];
            p.add(egui::Shape::closed_line(pts, s));
            p.line_segment([at(0.0, 0.42), at(1.0, 0.42)], s);
        }
        // Two arrows, one each way.
        RailItem::Tool(Page::Forwards) => {
            p.line_segment([at(0.0, 0.32), at(1.0, 0.32)], s);
            p.line_segment([at(1.0, 0.32), at(0.75, 0.12)], s);
            p.line_segment([at(1.0, 0.32), at(0.75, 0.52)], s);
            p.line_segment([at(1.0, 0.72), at(0.0, 0.72)], s);
            p.line_segment([at(0.0, 0.72), at(0.25, 0.52)], s);
            p.line_segment([at(0.0, 0.72), at(0.25, 0.92)], s);
        }
        // A page of lines with a record dot.
        RailItem::Tool(Page::Logs) => {
            p.rect_stroke(
                Rect::from_min_max(at(0.1, 0.0), at(0.8, 1.0)),
                2.0,
                s,
                egui::StrokeKind::Middle,
            );
            for y in [0.25, 0.45, 0.65] {
                p.line_segment([at(0.25, y), at(0.65, y)], s);
            }
            p.circle_filled(
                at(0.85, 0.85),
                w * 0.16,
                Color32::from_rgb(0xe0, 0x50, 0x50),
            );
        }
        // A fingerprint (FeroSSH's icon for known hosts): nested arcs.
        RailItem::Tool(Page::KnownHosts) => {
            let c = at(0.5, 0.62);
            for (i, radius) in [0.12_f32, 0.27, 0.42].into_iter().enumerate() {
                let rad = radius * w;
                // The inner arcs open further at the bottom.
                #[allow(clippy::cast_precision_loss)]
                let gap = 0.9 - i as f32 * 0.25;
                let pts: Vec<Pos2> = (0..=16)
                    .map(|k| {
                        #[allow(clippy::cast_precision_loss)]
                        let t = std::f32::consts::PI * (0.5 + gap / 2.0)
                            + (2.0 * std::f32::consts::PI - std::f32::consts::PI * gap) * k as f32
                                / 16.0;
                        c + egui::vec2(t.cos(), t.sin()) * rad
                    })
                    .collect();
                p.add(egui::Shape::line(pts, s));
            }
        }
        // A padlock (FeroSSH's Lock glyph for the security rules): a
        // shackle over a body with a keyhole.
        RailItem::Tool(Page::SecurityRules) => {
            let pts: Vec<Pos2> = (0..=12)
                .map(|k| {
                    #[allow(clippy::cast_precision_loss)]
                    let t = std::f32::consts::PI * (1.0 + k as f32 / 12.0);
                    at(0.5, 0.35) + egui::vec2(t.cos(), t.sin()) * w * 0.25
                })
                .collect();
            p.add(egui::Shape::line(pts, s));
            p.line_segment([at(0.25, 0.35), at(0.25, 0.48)], s);
            p.line_segment([at(0.75, 0.35), at(0.75, 0.48)], s);
            p.rect_stroke(
                egui::Rect::from_min_max(at(0.1, 0.48), at(0.9, 1.0)),
                w * 0.06,
                s,
                egui::StrokeKind::Middle,
            );
            p.circle_filled(at(0.5, 0.7), w * 0.07, s.color);
        }
        // Code: `</>`, FeroSSH's icon for its scripts.
        RailItem::Tool(Page::Scripts) => {
            p.add(egui::Shape::line(
                vec![at(0.3, 0.2), at(0.0, 0.5), at(0.3, 0.8)],
                s,
            ));
            p.add(egui::Shape::line(
                vec![at(0.7, 0.2), at(1.0, 0.5), at(0.7, 0.8)],
                s,
            ));
            p.line_segment([at(0.58, 0.1), at(0.42, 0.9)], s);
        }
        // A bulleted list (FeroSSH's icon for the connection log).
        RailItem::Tool(Page::ConnectionLog) => {
            for y in [0.15, 0.5, 0.85] {
                p.circle_filled(at(0.08, y), w * 0.07, s.color);
                p.line_segment([at(0.3, y), at(1.0, y)], s);
            }
        }
        // A painter's palette (FeroSSH's Color glyph): a round board with
        // a thumb hole and four dots of paint.
        // Rules: three lines, each after a swatch.
        RailItem::Tool(Page::ThemeRules) => {
            for (k, y) in [0.22, 0.5, 0.78].into_iter().enumerate() {
                #[allow(clippy::cast_precision_loss)]
                let filled = k != 1;
                let sw = egui::Rect::from_center_size(at(0.18, y), egui::vec2(w * 0.2, w * 0.2));
                if filled {
                    p.rect_filled(sw, w * 0.03, s.color);
                } else {
                    p.rect_stroke(sw, w * 0.03, s, egui::StrokeKind::Middle);
                }
                p.line_segment([at(0.4, y), at(0.95, y)], s);
            }
        }
        RailItem::Tool(Page::Themes) => {
            let centre = at(0.5, 0.5);
            let radius = w.min(h) * 0.48;
            p.circle_stroke(centre, radius, s);
            p.circle_filled(at(0.68, 0.72), w * 0.09, s.color);
            for (x, y) in [(0.3, 0.38), (0.5, 0.24), (0.72, 0.36), (0.3, 0.64)] {
                p.circle_filled(at(x, y), w * 0.075, s.color);
            }
        }
        // A gear: a ring with eight teeth.
        RailItem::Tool(Page::Settings) => {
            let centre = r.center();
            let radius = w.min(h) * 0.3;
            p.circle_stroke(centre, radius, s);
            p.circle_stroke(centre, radius * 0.35, s);
            for i in 0..8 {
                #[allow(clippy::cast_precision_loss)]
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                let d = vec2(a.cos(), a.sin());
                p.line_segment(
                    [centre + d * radius, centre + d * (radius + w * 0.17)],
                    Stroke::new(2.6, c),
                );
            }
        }
        // A magnifying glass (FeroSSH's Search glyph).
        RailItem::Tool(Page::Palette) => {
            let centre = at(0.42, 0.42);
            p.circle_stroke(centre, w * 0.3, s);
            p.line_segment([at(0.64, 0.64), at(0.95, 0.95)], Stroke::new(2.2, c));
        }
        // A pushpin, filled when pinned.
        RailItem::Pin => {
            let head = Rect::from_min_max(at(0.3, 0.0), at(0.7, 0.45));
            if pinned {
                p.rect_filled(head, 2.0, c);
            } else {
                p.rect_stroke(head, 2.0, s, egui::StrokeKind::Middle);
            }
            p.line_segment([at(0.15, 0.5), at(0.85, 0.5)], s);
            p.line_segment([at(0.5, 0.5), at(0.5, 1.0)], s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_from_the_top_palette_and_pin_from_the_bottom() {
        let l = layout(Pos2::ZERO, 600.0);
        let items: Vec<RailItem> = l.iter().map(|(i, _)| *i).collect();
        assert_eq!(
            items,
            [
                RailItem::Tool(Page::Sessions),
                RailItem::Tool(Page::Live),
                RailItem::Tool(Page::Files),
                RailItem::Tool(Page::Forwards),
                RailItem::Tool(Page::Scripts),
                RailItem::Tool(Page::KnownHosts),
                RailItem::Tool(Page::ConnectionLog),
                RailItem::Tool(Page::Logs),
                RailItem::Tool(Page::SecurityRules),
                RailItem::Tool(Page::Themes),
                RailItem::Tool(Page::ThemeRules),
                RailItem::Pin,
                RailItem::Tool(Page::Palette),
            ]
        );
        assert_eq!(l[0].1.min, pos2(4.0, 4.0));
        assert_eq!(l[11].1.max.y, 596.0, "the pin is lowest");
        assert!(l[12].1.max.y < l[11].1.min.y);
    }

    #[test]
    fn a_short_window_keeps_the_tools() {
        let l = layout(Pos2::ZERO, 200.0);
        assert_eq!(l.len(), TOP.len(), "no room for the palette and the pin");
    }
}
