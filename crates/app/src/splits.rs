// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The split layout of a tab: a tree of terminals (each its own
//! connection) side by side or above each other.

use eframe::egui::{Pos2, Rect, Vec2, pos2};

/// Most terminals in one tab.
pub const MAX_PANES: usize = 16;

/// Smallest share of a split either side keeps.
const MIN_RATIO: f32 = 0.1;

/// Which way a split divides its area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Side by side (a vertical divider).
    Right,
    /// Above each other (a horizontal divider).
    Down,
}

/// A direction to move the focus in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toward {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Leaf(u64),
    Split {
        dir: Dir,
        /// The first child's share, `MIN_RATIO..=1 - MIN_RATIO`.
        ratio: f32,
        first: Box<Node>,
        second: Box<Node>,
    },
}

/// A divider between two parts, for dragging.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Divider {
    /// Where it is drawn and grabbed.
    pub rect: Rect,
    /// The split it belongs to, in walking order.
    pub split: usize,
    /// The split's direction.
    pub dir: Dir,
    /// The area the split divides.
    pub area: Rect,
}

/// The layout of one tab.
#[derive(Debug, Clone, PartialEq)]
pub struct Layout {
    root: Node,
    /// The terminal that has (or last had) the keyboard.
    pub focused: u64,
}

impl Layout {
    /// One terminal.
    #[must_use]
    pub fn single(id: u64) -> Self {
        Self {
            root: Node::Leaf(id),
            focused: id,
        }
    }

    /// `ids` in a grid of about equal panes, filled column by column
    /// (2: side by side; 4: two by two; 5: three columns).
    #[must_use]
    pub fn grid(ids: &[u64]) -> Option<Self> {
        fn chain(items: &[Node], dir: Dir) -> Node {
            match items {
                [one] => one.clone(),
                [first, rest @ ..] => Node::Split {
                    dir,
                    #[allow(clippy::cast_precision_loss)]
                    ratio: 1.0 / items.len() as f32,
                    first: Box::new(first.clone()),
                    second: Box::new(chain(rest, dir)),
                },
                [] => unreachable!("never empty"),
            }
        }
        let first = *ids.first()?;
        let ids = &ids[..ids.len().min(MAX_PANES)];
        let mut cols = 1;
        while cols * cols < ids.len() {
            cols += 1;
        }
        let per_col = ids.len().div_ceil(cols);
        let columns: Vec<Node> = ids
            .chunks(per_col)
            .map(|c| {
                chain(
                    &c.iter().map(|id| Node::Leaf(*id)).collect::<Vec<_>>(),
                    Dir::Down,
                )
            })
            .collect();
        Some(Self {
            root: chain(&columns, Dir::Right),
            focused: first,
        })
    }

    /// Split `target` in two, `new` to its right or below it. False if
    /// `target` is not in the layout or the tab is full.
    pub fn split(&mut self, target: u64, new: u64, dir: Dir) -> bool {
        if self.len() >= MAX_PANES || self.contains(new) {
            return false;
        }
        fn go(n: &mut Node, target: u64, new: u64, dir: Dir) -> bool {
            match n {
                Node::Leaf(id) if *id == target => {
                    *n = Node::Split {
                        dir,
                        ratio: 0.5,
                        first: Box::new(Node::Leaf(target)),
                        second: Box::new(Node::Leaf(new)),
                    };
                    true
                }
                Node::Leaf(_) => false,
                Node::Split { first, second, .. } => {
                    go(first, target, new, dir) || go(second, target, new, dir)
                }
            }
        }
        go(&mut self.root, target, new, dir)
    }

    /// Take `id` out; its sibling gets the space. Returns false when `id`
    /// was the last terminal (the layout is then empty and should go).
    pub fn remove(&mut self, id: u64) -> bool {
        fn go(n: &mut Node, id: u64) -> bool {
            let Node::Split { first, second, .. } = n else {
                return false;
            };
            if **first == Node::Leaf(id) {
                *n = (**second).clone();
                return true;
            }
            if **second == Node::Leaf(id) {
                *n = (**first).clone();
                return true;
            }
            go(first, id) || go(second, id)
        }
        if self.root == Node::Leaf(id) {
            return false;
        }
        go(&mut self.root, id);
        if self.focused == id {
            self.focused = self.ids()[0];
        }
        true
    }

    /// The terminals, left to right and top to bottom.
    #[must_use]
    pub fn ids(&self) -> Vec<u64> {
        fn go(n: &Node, out: &mut Vec<u64>) {
            match n {
                Node::Leaf(id) => out.push(*id),
                Node::Split { first, second, .. } => {
                    go(first, out);
                    go(second, out);
                }
            }
        }
        let mut out = Vec::new();
        go(&self.root, &mut out);
        out
    }

    /// Number of terminals.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids().len()
    }

    /// Whether `id` is one of the terminals.
    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        self.ids().contains(&id)
    }

    /// Where each terminal goes in `area`, with `gap` points between
    /// parts.
    #[must_use]
    pub fn rects(&self, area: Rect, gap: f32) -> Vec<(u64, Rect)> {
        let mut out = Vec::new();
        self.walk(area, gap, &mut |_| {}, &mut |id, r| out.push((id, r)));
        out
    }

    /// The dividers, for drawing and dragging.
    #[must_use]
    pub fn dividers(&self, area: Rect, gap: f32) -> Vec<Divider> {
        let mut out = Vec::new();
        self.walk(area, gap, &mut |d| out.push(d), &mut |_, _| {});
        out
    }

    /// Move `divider` to `pos`.
    pub fn drag(&mut self, divider: &Divider, pos: Pos2) {
        let a = divider.area;
        let ratio = match divider.dir {
            Dir::Right => (pos.x - a.min.x) / a.width().max(1.0),
            Dir::Down => (pos.y - a.min.y) / a.height().max(1.0),
        };
        let mut i = 0;
        set_ratio(&mut self.root, divider.split, ratio, &mut i);
    }

    /// The terminal next to the focused one in direction `toward`, by
    /// geometry: the nearest whose area overlaps on the other axis.
    #[must_use]
    pub fn neighbour(&self, toward: Toward) -> Option<u64> {
        let area = Rect::from_min_size(Pos2::ZERO, Vec2::splat(1000.0));
        let rects = self.rects(area, 0.0);
        let from = rects.iter().find(|(id, _)| *id == self.focused)?.1;
        let overlap = |a: (f32, f32), b: (f32, f32)| a.0 < b.1 - 0.5 && b.0 < a.1 - 0.5;
        rects
            .iter()
            .filter(|(id, _)| *id != self.focused)
            .filter_map(|(id, r)| {
                let (ahead, lined_up) = match toward {
                    Toward::Left => (
                        from.min.x - r.max.x,
                        overlap((r.min.y, r.max.y), (from.min.y, from.max.y)),
                    ),
                    Toward::Right => (
                        r.min.x - from.max.x,
                        overlap((r.min.y, r.max.y), (from.min.y, from.max.y)),
                    ),
                    Toward::Up => (
                        from.min.y - r.max.y,
                        overlap((r.min.x, r.max.x), (from.min.x, from.max.x)),
                    ),
                    Toward::Down => (
                        r.min.y - from.max.y,
                        overlap((r.min.x, r.max.x), (from.min.x, from.max.x)),
                    ),
                };
                (lined_up && ahead >= -0.5).then_some((ahead, *id))
            })
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, id)| id)
    }

    fn walk(
        &self,
        area: Rect,
        gap: f32,
        on_divider: &mut dyn FnMut(Divider),
        on_leaf: &mut dyn FnMut(u64, Rect),
    ) {
        let mut i = 0;
        walk(&self.root, area, gap, &mut i, on_divider, on_leaf);
    }
}

fn walk(
    n: &Node,
    area: Rect,
    gap: f32,
    index: &mut usize,
    on_divider: &mut dyn FnMut(Divider),
    on_leaf: &mut dyn FnMut(u64, Rect),
) {
    match n {
        Node::Leaf(id) => on_leaf(*id, area),
        Node::Split {
            dir,
            ratio,
            first,
            second,
        } => {
            let me = *index;
            *index += 1;
            let (a, d, b) = match dir {
                Dir::Right => {
                    let x = (area.min.x + area.width() * ratio).round();
                    (
                        Rect::from_min_max(area.min, pos2(x - gap / 2.0, area.max.y)),
                        Rect::from_min_max(
                            pos2(x - gap / 2.0, area.min.y),
                            pos2(x + gap / 2.0, area.max.y),
                        ),
                        Rect::from_min_max(pos2(x + gap / 2.0, area.min.y), area.max),
                    )
                }
                Dir::Down => {
                    let y = (area.min.y + area.height() * ratio).round();
                    (
                        Rect::from_min_max(area.min, pos2(area.max.x, y - gap / 2.0)),
                        Rect::from_min_max(
                            pos2(area.min.x, y - gap / 2.0),
                            pos2(area.max.x, y + gap / 2.0),
                        ),
                        Rect::from_min_max(pos2(area.min.x, y + gap / 2.0), area.max),
                    )
                }
            };
            on_divider(Divider {
                rect: d,
                split: me,
                dir: *dir,
                area,
            });
            walk(first, a, gap, index, on_divider, on_leaf);
            walk(second, b, gap, index, on_divider, on_leaf);
        }
    }
}

fn set_ratio(n: &mut Node, target: usize, value: f32, index: &mut usize) -> bool {
    let Node::Split {
        ratio,
        first,
        second,
        ..
    } = n
    else {
        return false;
    };
    if *index == target {
        *ratio = value.clamp(MIN_RATIO, 1.0 - MIN_RATIO);
        return true;
    }
    *index += 1;
    set_ratio(first, target, value, index) || set_ratio(second, target, value, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area() -> Rect {
        Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 600.0))
    }

    #[test]
    fn split_and_remove() {
        let mut l = Layout::single(1);
        assert!(l.split(1, 2, Dir::Right));
        assert!(l.split(2, 3, Dir::Down));
        assert_eq!(l.ids(), [1, 2, 3]);
        assert!(!l.split(9, 4, Dir::Right), "unknown target");
        assert!(!l.split(1, 3, Dir::Right), "already there");
        let r = l.rects(area(), 4.0);
        assert_eq!(
            r[0],
            (1, Rect::from_min_max(pos2(0.0, 0.0), pos2(398.0, 600.0)))
        );
        assert_eq!(
            r[1],
            (2, Rect::from_min_max(pos2(402.0, 0.0), pos2(800.0, 298.0)))
        );
        assert_eq!(
            r[2],
            (
                3,
                Rect::from_min_max(pos2(402.0, 302.0), pos2(800.0, 600.0))
            )
        );
        // The sibling takes the space; the focus moves off a removed one.
        l.focused = 2;
        assert!(l.remove(2));
        assert_eq!(l.ids(), [1, 3]);
        assert_eq!(l.focused, 1);
        assert_eq!(l.rects(area(), 4.0)[1].1.min, pos2(402.0, 0.0));
        assert!(l.remove(3));
        assert!(!l.remove(1), "the last one empties the layout");
    }

    #[test]
    fn grids() {
        let l = Layout::grid(&[1, 2]).unwrap();
        assert_eq!(l.rects(area(), 0.0)[1].1.min, pos2(400.0, 0.0));
        let l = Layout::grid(&[1, 2, 3, 4]).unwrap();
        let r = l.rects(area(), 0.0);
        assert_eq!(l.ids(), [1, 2, 3, 4]);
        assert_eq!(r[1].1.min, pos2(0.0, 300.0));
        assert_eq!(r[2].1.min, pos2(400.0, 0.0));
        // Five: three columns of 2, 2, 1; equal widths.
        let l = Layout::grid(&[1, 2, 3, 4, 5]).unwrap();
        let r = l.rects(area(), 0.0);
        assert_eq!(r[2].1.min.x, 267.0);
        assert_eq!(r[4].1.min.x, 534.0);
        assert_eq!(r[4].1.height(), 600.0);
        assert!(Layout::grid(&[]).is_none());
        let many: Vec<u64> = (0..40).collect();
        assert_eq!(Layout::grid(&many).unwrap().len(), MAX_PANES);
    }

    #[test]
    fn at_most_max_panes() {
        let mut l = Layout::single(0);
        for i in 1..MAX_PANES as u64 {
            assert!(l.split(i - 1, i, Dir::Down));
        }
        assert!(!l.split(0, 99, Dir::Right));
        assert_eq!(l.len(), MAX_PANES);
    }

    #[test]
    fn dragging_a_divider() {
        let mut l = Layout::single(1);
        l.split(1, 2, Dir::Right);
        l.split(2, 3, Dir::Down);
        let d = l.dividers(area(), 4.0);
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].dir, d[1].dir), (Dir::Right, Dir::Down));
        l.drag(&d[0], pos2(200.0, 10.0));
        assert_eq!(l.rects(area(), 0.0)[0].1.max.x, 200.0);
        // Clamped: a part never vanishes.
        l.drag(&d[0], pos2(-50.0, 10.0));
        assert_eq!(l.rects(area(), 0.0)[0].1.max.x, 80.0);
        let d = l.dividers(area(), 4.0);
        l.drag(&d[1], pos2(500.0, 450.0));
        assert_eq!(l.rects(area(), 0.0)[1].1.max.y, 450.0);
    }

    #[test]
    fn moving_the_focus() {
        // 1 | 2
        //   | -
        //   | 3
        let mut l = Layout::single(1);
        l.split(1, 2, Dir::Right);
        l.split(2, 3, Dir::Down);
        assert_eq!(l.neighbour(Toward::Right), Some(2));
        assert_eq!(l.neighbour(Toward::Left), None);
        l.focused = 3;
        assert_eq!(l.neighbour(Toward::Up), Some(2));
        assert_eq!(l.neighbour(Toward::Left), Some(1));
        assert_eq!(l.neighbour(Toward::Down), None);
        l.focused = 2;
        assert_eq!(l.neighbour(Toward::Down), Some(3));
        // A grid of three: 1 and 2 stacked, 3 beside them.
        let mut l = Layout::grid(&[1, 2, 3]).unwrap();
        l.focused = 2;
        assert_eq!(l.neighbour(Toward::Up), Some(1));
        assert_eq!(l.neighbour(Toward::Right), Some(3));
    }
}
