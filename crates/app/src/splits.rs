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

/// A side of a pane, to put another one at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
    Top,
    Bottom,
}

/// What dropping a dragged pane on `rect` at `pos` does: near an edge
/// (the outer 30 %), put it on that side; in the middle, swap.
#[must_use]
pub fn drop_side(rect: Rect, pos: Pos2) -> Option<Side> {
    let fx = (pos.x - rect.min.x) / rect.width().max(1.0);
    let fy = (pos.y - rect.min.y) / rect.height().max(1.0);
    let edges = [
        (fx, Side::Left),
        (1.0 - fx, Side::Right),
        (fy, Side::Top),
        (1.0 - fy, Side::Bottom),
    ];
    let (d, side) = edges
        .into_iter()
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .unwrap_or((1.0, Side::Left));
    (d < 0.3).then_some(side)
}

/// The part of `rect` a pane dropped on `side` gets (all of it: swap).
#[must_use]
pub fn drop_preview(rect: Rect, side: Option<Side>) -> Rect {
    let (w, h) = (rect.width() / 2.0, rect.height() / 2.0);
    match side {
        None => rect,
        Some(Side::Left) => Rect::from_min_size(rect.min, Vec2::new(w, rect.height())),
        Some(Side::Right) => Rect::from_min_max(pos2(rect.min.x + w, rect.min.y), rect.max),
        Some(Side::Top) => Rect::from_min_size(rect.min, Vec2::new(rect.width(), h)),
        Some(Side::Bottom) => Rect::from_min_max(pos2(rect.min.x, rect.min.y + h), rect.max),
    }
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

/// A tab's split tree with its panes' ids, for saving (workspaces).
#[derive(Debug, Clone, PartialEq)]
pub enum Shape {
    Pane(u64),
    Split {
        dir: Dir,
        /// The first half's share.
        ratio: f32,
        first: Box<Shape>,
        second: Box<Shape>,
    },
}

/// Where a pane was in its tab's layout ([`Layout::spot`]), to put it back
/// there ([`Layout::put_back`]): beside the panes it shared a split with,
/// on the same side, with the same share.
#[derive(Debug, Clone, PartialEq)]
pub struct Spot {
    dir: Dir,
    /// The pane was the split's first part (left or top).
    first: bool,
    ratio: f32,
    /// The panes in the split's other part.
    beside: Vec<u64>,
    /// The tab's other panes then.
    others: Vec<u64>,
}

/// The layout of one tab.
#[derive(Debug, Clone, PartialEq)]
pub struct Layout {
    root: Node,
    /// The terminal that has (or last had) the keyboard.
    pub focused: u64,
}

impl Layout {
    /// The split tree.
    #[must_use]
    pub fn shape(&self) -> Shape {
        fn of(n: &Node) -> Shape {
            match n {
                Node::Leaf(id) => Shape::Pane(*id),
                Node::Split {
                    dir,
                    ratio,
                    first,
                    second,
                } => Shape::Split {
                    dir: *dir,
                    ratio: *ratio,
                    first: Box::new(of(first)),
                    second: Box::new(of(second)),
                },
            }
        }
        of(&self.root)
    }

    /// A layout of `shape`, `focused` having the keyboard (the first pane
    /// when it is not in it). Ratios are kept within bounds.
    #[must_use]
    pub fn from_shape(shape: &Shape, focused: u64) -> Self {
        fn node(s: &Shape) -> Node {
            match s {
                Shape::Pane(id) => Node::Leaf(*id),
                Shape::Split {
                    dir,
                    ratio,
                    first,
                    second,
                } => Node::Split {
                    dir: *dir,
                    ratio: if ratio.is_finite() {
                        ratio.clamp(MIN_RATIO, 1.0 - MIN_RATIO)
                    } else {
                        0.5
                    },
                    first: Box::new(node(first)),
                    second: Box::new(node(second)),
                },
            }
        }
        let mut l = Self {
            root: node(shape),
            focused,
        };
        if !l.contains(focused) {
            l.focused = l.ids()[0];
        }
        l
    }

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

    /// Put all of `other` next to `target`, on `side`: one pane, or a
    /// whole tab's layout. False if `target` is not here, the result
    /// would hold more than [`MAX_PANES`], or a pane is in both.
    pub fn insert(&mut self, target: u64, other: &Layout, side: Side) -> bool {
        let theirs = other.ids();
        if self.len() + theirs.len() > MAX_PANES || theirs.iter().any(|id| self.contains(*id)) {
            return false;
        }
        fn go(n: &mut Node, target: u64, other: &Node, side: Side) -> bool {
            match n {
                Node::Leaf(id) if *id == target => {
                    let here = Box::new(Node::Leaf(target));
                    let new = Box::new(other.clone());
                    let (dir, first, second) = match side {
                        Side::Left => (Dir::Right, new, here),
                        Side::Right => (Dir::Right, here, new),
                        Side::Top => (Dir::Down, new, here),
                        Side::Bottom => (Dir::Down, here, new),
                    };
                    *n = Node::Split {
                        dir,
                        ratio: 0.5,
                        first,
                        second,
                    };
                    true
                }
                Node::Leaf(_) => false,
                Node::Split { first, second, .. } => {
                    go(first, target, other, side) || go(second, target, other, side)
                }
            }
        }
        go(&mut self.root, target, &other.root, side)
    }

    /// Put `new` where `old` is (same size and place).
    pub fn replace(&mut self, old: u64, new: u64) -> bool {
        fn go(n: &mut Node, old: u64, new: u64) -> bool {
            match n {
                Node::Leaf(id) if *id == old => {
                    *id = new;
                    true
                }
                Node::Leaf(_) => false,
                Node::Split { first, second, .. } => go(first, old, new) || go(second, old, new),
            }
        }
        let done = go(&mut self.root, old, new);
        if done && self.focused == old {
            self.focused = new;
        }
        done
    }

    /// Exchange the places of `a` and `b`.
    pub fn swap(&mut self, a: u64, b: u64) -> bool {
        const TEMP: u64 = u64::MAX;
        if a == b || !self.contains(a) || !self.contains(b) {
            return false;
        }
        let focused = self.focused;
        self.replace(a, TEMP);
        self.replace(b, a);
        self.replace(TEMP, b);
        self.focused = focused;
        true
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

    /// Where terminal `id` is: `None` when it is the only one.
    #[must_use]
    pub fn spot(&self, id: u64) -> Option<Spot> {
        fn find(n: &Node, id: u64, all: &[u64]) -> Option<Spot> {
            let Node::Split {
                dir,
                ratio,
                first,
                second,
            } = n
            else {
                return None;
            };
            let spot = |first_part: bool, other: &Node| {
                let beside = leaves(other);
                Spot {
                    dir: *dir,
                    first: first_part,
                    ratio: *ratio,
                    others: all
                        .iter()
                        .copied()
                        .filter(|i| *i != id && !beside.contains(i))
                        .collect(),
                    beside,
                }
            };
            match (&**first, &**second) {
                (Node::Leaf(l), other) if *l == id => Some(spot(true, other)),
                (other, Node::Leaf(l)) if *l == id => Some(spot(false, other)),
                _ => find(first, id, all).or_else(|| find(second, id, all)),
            }
        }
        find(&self.root, id, &leaves(&self.root))
    }

    /// Put terminal `id` back where `spot` says: beside the largest part
    /// that holds the panes it was beside (those still here) and none of
    /// the tab's other panes of then, on its old side with its old share.
    /// Whether it went in (not when none of those panes are left, or `id`
    /// is already here).
    pub fn put_back(&mut self, id: u64, spot: &Spot) -> bool {
        fn wrap(n: &mut Node, ids: &[u64], id: u64, spot: &Spot) {
            let clean = !leaves(n).iter().any(|l| spot.others.contains(l));
            if !clean && let Node::Split { first, second, .. } = n {
                let (a, b) = (leaves(first), leaves(second));
                if ids.iter().all(|i| a.contains(i)) {
                    return wrap(first, ids, id, spot);
                }
                if ids.iter().all(|i| b.contains(i)) {
                    return wrap(second, ids, id, spot);
                }
            }
            let old = std::mem::replace(n, Node::Leaf(id));
            let (first, second) = if spot.first {
                (Node::Leaf(id), old)
            } else {
                (old, Node::Leaf(id))
            };
            *n = Node::Split {
                dir: spot.dir,
                ratio: spot.ratio.clamp(MIN_RATIO, 1.0 - MIN_RATIO),
                first: Box::new(first),
                second: Box::new(second),
            };
        }
        if self.contains(id) {
            return false;
        }
        let here = leaves(&self.root);
        let ids: Vec<u64> = spot
            .beside
            .iter()
            .copied()
            .filter(|i| here.contains(i))
            .collect();
        if ids.is_empty() {
            return false;
        }
        wrap(&mut self.root, &ids, id, spot);
        true
    }

    /// Move the border nearest to terminal `id` across `toward` (tmux's
    /// `resize-pane -L` and the like): the innermost split around it in
    /// that axis gives its first part `step` (a share) less (left, up) or
    /// more (right, down). Whether there was such a border.
    pub fn nudge(&mut self, id: u64, toward: Toward, step: f32) -> bool {
        fn find(n: &mut Node, id: u64, axis: Dir, delta: f32) -> Option<bool> {
            match n {
                Node::Leaf(l) => (*l == id).then_some(false),
                Node::Split {
                    dir,
                    ratio,
                    first,
                    second,
                } => {
                    let done = match find(first, id, axis, delta) {
                        Some(d) => d,
                        None => find(second, id, axis, delta)?,
                    };
                    if !done && *dir == axis {
                        *ratio = (*ratio + delta).clamp(MIN_RATIO, 1.0 - MIN_RATIO);
                        return Some(true);
                    }
                    Some(done)
                }
            }
        }
        let (axis, delta) = match toward {
            Toward::Left => (Dir::Right, -step),
            Toward::Right => (Dir::Right, step),
            Toward::Up => (Dir::Down, -step),
            Toward::Down => (Dir::Down, step),
        };
        find(&mut self.root, id, axis, delta) == Some(true)
    }

    /// The terminal next to the focused one in direction `toward`, by
    /// geometry: the nearest whose area overlaps on the other axis.
    #[must_use]
    pub fn neighbour(&self, toward: Toward) -> Option<u64> {
        self.neighbour_of(self.focused, toward)
    }

    /// The terminal next to terminal `of` in direction `toward`.
    #[must_use]
    pub fn neighbour_of(&self, of: u64, toward: Toward) -> Option<u64> {
        let area = Rect::from_min_size(Pos2::ZERO, Vec2::splat(1000.0));
        let rects = self.rects(area, 0.0);
        let from = rects.iter().find(|(id, _)| *id == of)?.1;
        let overlap = |a: (f32, f32), b: (f32, f32)| a.0 < b.1 - 0.5 && b.0 < a.1 - 0.5;
        rects
            .iter()
            .filter(|(id, _)| *id != of)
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

/// The terminals in part `n`, in order.
fn leaves(n: &Node) -> Vec<u64> {
    match n {
        Node::Leaf(id) => vec![*id],
        Node::Split { first, second, .. } => {
            let mut v = leaves(first);
            v.extend(leaves(second));
            v
        }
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

    #[test]
    fn shape_round_trips() {
        let mut l = Layout::single(1);
        assert!(l.split(1, 2, Dir::Right));
        assert!(l.split(2, 3, Dir::Down));
        l.focused = 3;
        let back = Layout::from_shape(&l.shape(), 3);
        assert_eq!(back, l);
        assert_eq!(Layout::from_shape(&l.shape(), 99).focused, 1);
    }

    fn area() -> Rect {
        Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 600.0))
    }

    #[test]
    #[allow(clippy::float_cmp)]
    fn nudging_moves_the_nearest_border() {
        let mut l = Layout::single(1);
        assert!(l.split(1, 2, Dir::Right));
        assert!(l.split(2, 3, Dir::Down));
        let ratio = |l: &Layout| match l.shape() {
            Shape::Split { ratio, second, .. } => (
                ratio,
                match *second {
                    Shape::Split { ratio, .. } => ratio,
                    Shape::Pane(_) => 0.0,
                },
            ),
            Shape::Pane(_) => (0.0, 0.0),
        };
        assert_eq!(ratio(&l), (0.5, 0.5));
        // Pane 3 (bottom right): left moves the outer border, up the inner.
        assert!(l.nudge(3, Toward::Left, 0.1));
        assert!((ratio(&l).0 - 0.4).abs() < 1e-6);
        assert!(l.nudge(3, Toward::Up, 0.1));
        assert!((ratio(&l).1 - 0.4).abs() < 1e-6);
        // Pane 1 has no border above or below.
        assert!(!l.nudge(1, Toward::Down, 0.1));
        // Never past the smallest share.
        for _ in 0..20 {
            l.nudge(1, Toward::Left, 0.1);
        }
        assert!((ratio(&l).0 - MIN_RATIO).abs() < 1e-6);
        assert!(!l.nudge(9, Toward::Left, 0.1));
    }

    #[test]
    fn a_hidden_pane_goes_back_where_it_was() {
        // 1 | (2 over 3), the left part at 0.3.
        let mut l = Layout::single(1);
        assert!(l.split(1, 2, Dir::Right));
        assert!(l.split(2, 3, Dir::Down));
        l.nudge(1, Toward::Left, 0.2);
        let before = l.shape();
        // The left pane: beside 2 and 3, first, 0.3.
        let spot = l.spot(1).unwrap();
        assert!(l.remove(1));
        assert!(l.put_back(1, &spot));
        assert_eq!(l.shape(), before);
        // The bottom one: below 2.
        let spot = l.spot(3).unwrap();
        assert!(l.remove(3));
        assert!(!l.put_back(1, &spot), "already there");
        assert!(l.put_back(3, &spot));
        assert_eq!(l.shape(), before);
        // Its neighbour went meanwhile: beside what holds the rest.
        let spot = l.spot(3).unwrap();
        assert!(l.remove(3));
        assert!(l.remove(2));
        assert!(!l.put_back(3, &spot));
        let spot = l.spot(1);
        assert_eq!(spot, None);
        // A neighbour split meanwhile: beside the whole part.
        let mut l = Layout::single(1);
        assert!(l.split(1, 2, Dir::Right));
        let spot = l.spot(2).unwrap();
        assert!(l.remove(2));
        assert!(l.split(1, 4, Dir::Down));
        assert!(l.put_back(2, &spot));
        let rects = l.rects(
            Rect::from_min_size(Pos2::ZERO, Vec2::new(100.0, 100.0)),
            0.0,
        );
        let r2 = rects.iter().find(|(id, _)| *id == 2).unwrap().1;
        assert!(
            (r2.min.x - 50.0).abs() < 0.5 && (r2.height() - 100.0).abs() < 0.5,
            "{r2:?}"
        );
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
    fn moving_panes_around() {
        // 1 | 2  ->  drop 2 below 1  ->  1 over 2
        let mut l = Layout::single(1);
        l.split(1, 2, Dir::Right);
        assert!(l.remove(2));
        assert!(l.insert(1, &Layout::single(2), Side::Bottom));
        let r = l.rects(area(), 0.0);
        assert_eq!(
            r[1],
            (2, Rect::from_min_max(pos2(0.0, 300.0), pos2(800.0, 600.0)))
        );
        // On the left: it comes first.
        assert!(l.insert(2, &Layout::single(3), Side::Left));
        assert_eq!(l.ids(), [1, 3, 2]);
        // Swap keeps sizes and the focus.
        l.focused = 3;
        assert!(l.swap(1, 2));
        assert_eq!(l.ids(), [2, 3, 1]);
        assert_eq!(l.focused, 3);
        assert!(!l.swap(1, 1));
        // A whole tab's layout next to a pane.
        let other = Layout::grid(&[7, 8]).unwrap();
        assert!(l.insert(2, &other, Side::Right));
        assert_eq!(l.ids(), [2, 7, 8, 3, 1]);
        assert!(!l.insert(2, &other, Side::Right), "already here");
        assert!(l.replace(8, 9));
        assert!(l.contains(9) && !l.contains(8));
    }

    #[test]
    fn drop_zones() {
        let r = area();
        assert_eq!(drop_side(r, pos2(20.0, 300.0)), Some(Side::Left));
        assert_eq!(drop_side(r, pos2(780.0, 300.0)), Some(Side::Right));
        assert_eq!(drop_side(r, pos2(400.0, 30.0)), Some(Side::Top));
        assert_eq!(drop_side(r, pos2(400.0, 590.0)), Some(Side::Bottom));
        assert_eq!(drop_side(r, pos2(400.0, 300.0)), None);
        assert_eq!(drop_preview(r, Some(Side::Right)).min, pos2(400.0, 0.0));
        assert_eq!(drop_preview(r, None), r);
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
