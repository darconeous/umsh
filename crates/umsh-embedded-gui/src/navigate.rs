//! Moving focus over the built nodes: next and previous in build order,
//! toward a direction by the screen's structure, and to what a finger
//! touches.
//!
//! The rules are Buoyant's, ported from its view tree to the engine's flat
//! one, so the communicator's screens move focus as they did. The nodes are
//! given in build order (preorder): each one's subtree is the nodes after
//! it up to its `end`.
//!
//! - **Next and Previous** go to the next or previous focusable node in
//!   build order within the innermost scope holding the focused node, the
//!   focused node's own included. Past the scope's end, [`Boundary::Wrap`]
//!   goes around to its other end and [`Boundary::Stop`] stays. With no
//!   scope, the screen stops.
//! - **Up, Down, Left, Right** climb from the focused node to the nearest
//!   ancestor running along the move's axis that has a child past the
//!   focused one, that way, holding a focusable node, and enter it. Within
//!   what is entered, a node along the axis, or a stack, tries its children
//!   from the near end; a node across the axis tries them nearest first, by
//!   the distance of their centers from the focused node's along that
//!   node's axis, ties to the earlier. A scope stops the climb. These moves
//!   never wrap.
//! - **A modal** layer, the last one built, confines focus to itself, and
//!   Next and Previous wrap within it whatever scope it was given.
//!
//! Where the port differs from Buoyant:
//!
//! - A directional move that finds nothing stays put. Buoyant then
//!   re-acquires focus backward along the path the failed move left, which
//!   can land on another node at the edge: Down from the first of two
//!   buttons in the last row of a scope goes to the second.
//! - Buoyant's scroll view rewrites Up and Down to Next and Previous only
//!   for its own stepping (scrolling before focus moves, and past the last
//!   focusable node); its content still takes the move structurally. So
//!   does this port: a scroll view moves focus as a node along its axis,
//!   and [`Tree::scrolls`] does not change where focus goes.
//! - A focusable node is entered before anything inside it, as build order
//!   puts it. Buoyant's scroll view tries its content before itself; the
//!   engine marks one focusable only while nothing in it is.
//! - A move from no focused node goes to the first focusable node (Next,
//!   Down, Right) or the last (Previous, Up, Left); with a modal layer
//!   built, a move from a node outside it goes to its first, as Buoyant's
//!   popover acquires focus forward.
//! - A touch goes to the frontmost touchable node holding it, later in
//!   build order being in front, where Buoyant asks each container in its
//!   own order. Buoyant's covers, which hide small targets behind a view a
//!   touch landed on, are not kept: a direct hit always wins, and only when
//!   there is none are grown targets asked.

use alloc::vec::Vec;

use crate::Boundary;
use crate::geometry::{Axis, Point, Rect};
use crate::input::Move;

/// What focus moving needs to know of one node.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tree {
    /// One past its last descendant.
    pub end: u32,
    /// Where it is on the screen, as drawn.
    pub rect: Rect,
    /// The axis its children run along: a row's or a column's, a scroll
    /// view's, a list's. `None` for a stack, a button, a floating layer.
    pub axis: Option<Axis>,
    /// Takes focus.
    pub focusable: bool,
    /// Takes a touch: a button (a pointer one too), a field, a focusable
    /// node.
    pub touchable: bool,
    /// Its scope, where it has one: focus moving off its edge stops or
    /// wraps.
    pub scope: Option<Boundary>,
    /// A scroll view. Focus moves through it as through any node along its
    /// axis; Up and Down scroll it before focus moves, which is the scroll
    /// view's to do.
    pub scrolls: bool,
    /// A modal floating layer: focus is kept within the topmost one.
    pub modal: bool,
    /// In a floating layer touches pass through: no touch reaches it.
    pub passes: bool,
}

/// Where focus goes, or why it does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Moved {
    /// To this node.
    To(u32),
    /// It stays: it reached the edge of a scope that stops it, or nothing
    /// lies that way.
    Stopped,
}

/// Where focus goes from `from` (none focused: `None`) by `to`, within
/// the topmost modal layer if one is built.
pub(crate) fn step(nodes: &[Tree], from: Option<u32>, to: Move) -> Moved {
    let (lo, hi) = confinement(nodes);
    let modal = modal(nodes);
    let from = from.filter(|&f| f < count(nodes));
    let found = match from {
        Some(f) if (lo..hi).contains(&f) => match to {
            Move::Next | Move::Previous => return sequential(nodes, f, to == Move::Next, modal),
            _ => return toward(nodes, f, to, modal),
        },
        // Outside the modal layer: into it, from its start.
        Some(_) => first_focusable(nodes, lo, hi),
        None => match to {
            Move::Next | Move::Down | Move::Right => first_focusable(nodes, lo, hi),
            Move::Previous | Move::Up | Move::Left => last_focusable(nodes, lo, hi),
        },
    };
    found.map_or(Moved::Stopped, Moved::To)
}

/// The first node that takes focus in `node`'s subtree, `node` itself
/// included, within the topmost modal layer if one is built.
pub(crate) fn first_in(nodes: &[Tree], node: u32) -> Option<u32> {
    if node >= count(nodes) {
        return None;
    }
    let (lo, hi) = confinement(nodes);
    first_focusable(nodes, node.max(lo), end(nodes, node).min(hi))
}

/// The topmost modal layer, if one is built: the last built, as later
/// layers float over earlier ones.
pub(crate) fn modal(nodes: &[Tree]) -> Option<u32> {
    (0..count(nodes)).rev().find(|&i| node(nodes, i).modal)
}

/// What a finger at `at` touches: the frontmost touchable node holding it,
/// or else, with a `target` least size, the nearest whose rectangle grown
/// to it holds it (Buoyant's minimum touch target). With a modal layer
/// built, only nodes in it; nothing, outside it.
pub(crate) fn at(nodes: &[Tree], at: Point, target: Option<u32>) -> Option<u32> {
    // Outside a modal layer nothing is hit directly, but a target of its
    // grown to the least size can still be near enough, as in Buoyant's
    // popover, which is asked about every touch.
    let outside = modal(nodes).is_some_and(|m| !node(nodes, m).rect.contains(at));
    let (lo, hi) = confinement(nodes);
    let targets = || {
        (lo..hi).filter(|&i| {
            let n = node(nodes, i);
            n.touchable && !n.rect.is_empty()
        })
    };
    if !outside && let Some(hit) = targets().rev().find(|&i| node(nodes, i).rect.contains(at)) {
        return Some(hit);
    }
    let minimum = target?;
    let mut nearest: Option<(u64, u32)> = None;
    for i in targets() {
        if let Some(distance) = near(node(nodes, i).rect, at, minimum)
            && nearest.is_none_or(|(best, _)| distance < best)
        {
            nearest = Some((distance, i));
        }
    }
    nearest.map(|(_, i)| i)
}

// --- Next and Previous ---

/// The next (`forward`) or previous focusable node from `from`, within its
/// innermost scope.
fn sequential(nodes: &[Tree], from: u32, forward: bool, modal: Option<u32>) -> Moved {
    let (start, stop, boundary) = scope_of(nodes, from, modal);
    let found = if forward {
        first_focusable(nodes, from + 1, stop)
    } else {
        last_focusable(nodes, start, from)
    };
    let found = found.or_else(|| match boundary {
        Boundary::Wrap if forward => first_focusable(nodes, start, stop),
        Boundary::Wrap => last_focusable(nodes, start, stop),
        _ => None,
    });
    found.map_or(Moved::Stopped, Moved::To)
}

/// The innermost scope holding `node`, `node`'s own included: its range of
/// nodes and how it bounds a move. The modal layer wraps whatever it was
/// told; with neither, the screen stops.
fn scope_of(nodes: &[Tree], node: u32, modal: Option<u32>) -> (u32, u32, Boundary) {
    for a in self_and_ancestors(nodes, node) {
        if Some(a) == modal {
            return (a, end(nodes, a), Boundary::Wrap);
        }
        if let Some(boundary) = self::node(nodes, a).scope {
            return (a, end(nodes, a), boundary);
        }
    }
    (0, count(nodes), Boundary::Stop)
}

// --- Toward a direction ---

/// Up, Down, Left, or Right from `from`, by the screen's structure.
fn toward(nodes: &[Tree], from: u32, to: Move, modal: Option<u32>) -> Moved {
    let (axis, forward) = match to {
        Move::Up => (Axis::Y, false),
        Move::Down => (Axis::Y, true),
        Move::Left => (Axis::X, false),
        Move::Right => (Axis::X, true),
        Move::Next | Move::Previous => return sequential(nodes, from, to == Move::Next, modal),
    };
    let origin = node(nodes, from).rect;
    let mut children = Vec::new();
    let mut child = from;
    for a in self_and_ancestors(nodes, from) {
        if a != from && node(nodes, a).axis == Some(axis) {
            children_of(nodes, a, &mut children);
            let at = children.iter().position(|&c| c == child).unwrap_or(0);
            let siblings: Vec<u32> = if forward {
                children[at + 1..].to_vec()
            } else {
                children[..at].iter().rev().copied().collect()
            };
            for sibling in siblings {
                if let Some(found) = enter(nodes, sibling, axis, forward, origin) {
                    return Moved::To(found);
                }
            }
        }
        if Some(a) == modal || node(nodes, a).scope.is_some() {
            break;
        }
        child = a;
    }
    Moved::Stopped
}

/// The node focus lands on entering `node` by a move along `axis`
/// (`forward`: Down or Right) from a node at `from`.
fn enter(nodes: &[Tree], node: u32, axis: Axis, forward: bool, from: Rect) -> Option<u32> {
    // Depth first, each node's children pushed in reverse of the order they
    // are tried, so the first tried is taken next.
    let mut pending = Vec::from([node]);
    let mut children = Vec::new();
    while let Some(next) = pending.pop() {
        let n = self::node(nodes, next);
        if n.focusable {
            return Some(next);
        }
        children_of(nodes, next, &mut children);
        match n.axis {
            Some(along) if along != axis => {
                let target = center_along(from, along);
                let order: Vec<u32> = nearest_first(
                    children.len(),
                    |i| center_along(self::node(nodes, children[i]).rect, along),
                    target,
                )
                .map(|i| children[i])
                .collect();
                pending.extend(order.into_iter().rev());
            }
            // Along the move, or layers: from the near end.
            _ if forward => pending.extend(children.iter().rev()),
            _ => pending.extend(children.iter()),
        }
    }
    None
}

/// The center of `rect` along `axis`.
fn center_along(rect: Rect, axis: Axis) -> i32 {
    let half = i32::try_from(rect.size.along(axis) / 2).unwrap_or(i32::MAX);
    match axis {
        Axis::X => rect.origin.x.saturating_add(half),
        Axis::Y => rect.origin.y.saturating_add(half),
    }
}

/// The indices `0..len` by the distance of `center(i)` from `target`,
/// nearest first, ties to the lower index: walked outward from the
/// nearest, as children laid out in order along an axis are nearer the
/// nearer they lie to it. Buoyant's `nearest_first`.
fn nearest_first(
    len: usize,
    center: impl Fn(usize) -> i32,
    target: i32,
) -> impl Iterator<Item = usize> {
    let distance = move |index: usize| center(index).abs_diff(target);
    let nearest = (0..len).min_by_key(|&index| distance(index));
    let mut before = nearest;
    let mut after = nearest.map(|nearest| nearest + 1);
    let mut first = nearest;
    core::iter::from_fn(move || {
        if let Some(index) = first.take() {
            return Some(index);
        }
        let below = before.and_then(|index| index.checked_sub(1));
        let above = after.filter(|&index| index < len);
        let take_below = match (below, above) {
            (Some(below), Some(above)) => distance(below) <= distance(above),
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return None,
        };
        if take_below {
            before = below;
            below
        } else {
            after = above.map(|index| index + 1);
            above
        }
    })
}

// --- Touch ---

/// The squared distance from `point` to `rect`, where `rect` grown
/// symmetrically to at least `minimum` square holds `point`. Growing by an
/// odd amount puts the extra pixel right and below.
fn near(rect: Rect, point: Point, minimum: u32) -> Option<u64> {
    let grow_x = minimum.saturating_sub(rect.size.width);
    let grow_y = minimum.saturating_sub(rect.size.height);
    let half = |grow: u32| i32::try_from(grow / 2).unwrap_or(i32::MAX);
    let grown = Rect::new(
        Point::new(
            rect.origin.x.saturating_sub(half(grow_x)),
            rect.origin.y.saturating_sub(half(grow_y)),
        ),
        crate::geometry::Size::new(
            rect.size.width.saturating_add(grow_x),
            rect.size.height.saturating_add(grow_y),
        ),
    );
    if !grown.contains(point) {
        return None;
    }
    let gap = |low: i32, high: i32, at: i32| {
        let (low, high, at) = (i64::from(low), i64::from(high), i64::from(at));
        (low - at).max(at - (high - 1)).max(0).unsigned_abs()
    };
    let dx = gap(rect.origin.x, rect.right(), point.x);
    let dy = gap(rect.origin.y, rect.bottom(), point.y);
    Some(dx * dx + dy * dy)
}

// --- The tree ---

/// How many nodes there are, as node indices count them.
fn count(nodes: &[Tree]) -> u32 {
    u32::try_from(nodes.len()).unwrap_or(u32::MAX)
}

fn node(nodes: &[Tree], index: u32) -> &Tree {
    &nodes[index as usize]
}

/// One past `index`'s last descendant, kept within the nodes and past
/// `index` itself whatever its `end` says.
fn end(nodes: &[Tree], index: u32) -> u32 {
    node(nodes, index).end.clamp(index + 1, count(nodes))
}

/// The nodes focus may go to: the topmost modal layer's subtree, or all.
fn confinement(nodes: &[Tree]) -> (u32, u32) {
    match modal(nodes) {
        Some(m) => (m, end(nodes, m)),
        None => (0, count(nodes)),
    }
}

/// `index`, then its parent, and so on up to the root.
fn self_and_ancestors(nodes: &[Tree], index: u32) -> impl Iterator<Item = u32> + '_ {
    // Of the nodes before it, those whose subtree reaches past it hold it,
    // the nearest innermost.
    core::iter::once(index).chain((0..index).rev().filter(move |&a| end(nodes, a) > index))
}

/// Fills `out` with `parent`'s children, in build order.
fn children_of(nodes: &[Tree], parent: u32, out: &mut Vec<u32>) {
    out.clear();
    let stop = end(nodes, parent);
    let mut child = parent + 1;
    while child < stop {
        out.push(child);
        child = end(nodes, child);
    }
}

fn first_focusable(nodes: &[Tree], from: u32, to: u32) -> Option<u32> {
    (from..to.min(count(nodes))).find(|&i| node(nodes, i).focusable)
}

fn last_focusable(nodes: &[Tree], from: u32, to: u32) -> Option<u32> {
    (from..to.min(count(nodes)))
        .rev()
        .find(|&i| node(nodes, i).focusable)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::geometry::Size;

    /// A node of a tree described by hand: what it is, where, and its
    /// children.
    #[derive(Clone)]
    struct N {
        rect: Rect,
        axis: Option<Axis>,
        focusable: bool,
        touchable: bool,
        scope: Option<Boundary>,
        scrolls: bool,
        modal: bool,
        children: Vec<N>,
    }

    fn r(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect::new(Point::new(x, y), Size::new(w, h))
    }

    fn base(rect: Rect, axis: Option<Axis>, children: Vec<N>) -> N {
        N {
            rect,
            axis,
            focusable: false,
            touchable: false,
            scope: None,
            scrolls: false,
            modal: false,
            children,
        }
    }

    /// A focusable, touchable button.
    fn b(rect: Rect) -> N {
        N {
            focusable: true,
            touchable: true,
            ..base(rect, None, Vec::new())
        }
    }

    /// Something that takes nothing.
    fn blank(rect: Rect) -> N {
        base(rect, None, Vec::new())
    }

    fn row(rect: Rect, children: Vec<N>) -> N {
        base(rect, Some(Axis::X), children)
    }

    fn col(rect: Rect, children: Vec<N>) -> N {
        base(rect, Some(Axis::Y), children)
    }

    fn stack(rect: Rect, children: Vec<N>) -> N {
        base(rect, None, children)
    }

    impl N {
        fn scope(mut self, boundary: Boundary) -> Self {
            self.scope = Some(boundary);
            self
        }

        fn modal(mut self) -> Self {
            self.modal = true;
            self
        }

        fn scrolls(mut self) -> Self {
            self.scrolls = true;
            self
        }
    }

    /// The tree in build order.
    fn flat(root: &N) -> Vec<Tree> {
        fn add(n: &N, out: &mut Vec<Tree>) {
            let at = out.len();
            out.push(Tree {
                end: 0,
                rect: n.rect,
                axis: n.axis,
                focusable: n.focusable,
                touchable: n.touchable,
                scope: n.scope,
                scrolls: n.scrolls,
                modal: n.modal,
                passes: false,
            });
            for child in &n.children {
                add(child, out);
            }
            out[at].end = out.len() as u32;
        }
        let mut out = Vec::new();
        add(root, &mut out);
        out
    }

    /// The column of rows the directional tests share, 100 wide:
    ///
    /// ```text
    /// 0 column
    /// 1   row  [2 a 0..50] [3 b 50..100]            y 0..20
    /// 4   row  [5 c 0..30] [6 d 30..60] [7 e 60..100]   y 20..40
    /// 8   row  [9 f 0..100]                         y 40..60
    /// ```
    fn grid() -> Vec<Tree> {
        flat(&col(
            r(0, 0, 100, 60),
            vec![
                row(
                    r(0, 0, 100, 20),
                    vec![b(r(0, 0, 50, 20)), b(r(50, 0, 50, 20))],
                ),
                row(
                    r(0, 20, 100, 20),
                    vec![
                        b(r(0, 20, 30, 20)),
                        b(r(30, 20, 30, 20)),
                        b(r(60, 20, 40, 20)),
                    ],
                ),
                row(r(0, 40, 100, 20), vec![b(r(0, 40, 100, 20))]),
            ],
        ))
    }

    fn walk(nodes: &[Tree], from: u32, to: Move, n: usize) -> Vec<u32> {
        let mut at = from;
        let mut out = Vec::new();
        for _ in 0..n {
            match step(nodes, Some(at), to) {
                Moved::To(next) => {
                    at = next;
                    out.push(next);
                }
                Moved::Stopped => break,
            }
        }
        out
    }

    // --- Next and Previous ---

    #[test]
    fn next_and_previous_follow_build_order() {
        let nodes = grid();
        assert_eq!(walk(&nodes, 2, Move::Next, 10), [3, 5, 6, 7, 9]);
        assert_eq!(walk(&nodes, 9, Move::Previous, 10), [7, 6, 5, 3, 2]);
    }

    #[test]
    fn no_scope_stops_at_the_screen_edge() {
        let nodes = grid();
        assert_eq!(step(&nodes, Some(9), Move::Next), Moved::Stopped);
        assert_eq!(step(&nodes, Some(2), Move::Previous), Moved::Stopped);
    }

    #[test]
    fn from_nothing_takes_an_end() {
        let nodes = grid();
        assert_eq!(step(&nodes, None, Move::Next), Moved::To(2));
        assert_eq!(step(&nodes, None, Move::Previous), Moved::To(9));
        assert_eq!(step(&nodes, None, Move::Down), Moved::To(2));
        assert_eq!(step(&nodes, None, Move::Up), Moved::To(9));
        // A stale index is nothing focused.
        assert_eq!(step(&nodes, Some(99), Move::Next), Moved::To(2));
        let empty = flat(&col(r(0, 0, 10, 10), vec![blank(r(0, 0, 10, 10))]));
        assert_eq!(step(&empty, None, Move::Next), Moved::Stopped);
        assert_eq!(step(&[], None, Move::Previous), Moved::Stopped);
    }

    #[test]
    fn wrap_scope_wraps_and_stop_scope_stops() {
        let wrap = flat(
            &col(
                r(0, 0, 10, 30),
                vec![b(r(0, 0, 10, 10)), b(r(0, 10, 10, 10))],
            )
            .scope(Boundary::Wrap),
        );
        assert_eq!(step(&wrap, Some(2), Move::Next), Moved::To(1));
        assert_eq!(step(&wrap, Some(1), Move::Previous), Moved::To(2));

        let stop = flat(
            &col(
                r(0, 0, 10, 30),
                vec![b(r(0, 0, 10, 10)), b(r(0, 10, 10, 10))],
            )
            .scope(Boundary::Stop),
        );
        assert_eq!(step(&stop, Some(2), Move::Next), Moved::Stopped);
        assert_eq!(step(&stop, Some(1), Move::Previous), Moved::Stopped);
    }

    #[test]
    fn a_lone_node_in_a_wrap_scope_wraps_to_itself() {
        let nodes = flat(&col(r(0, 0, 10, 10), vec![b(r(0, 0, 10, 10))]).scope(Boundary::Wrap));
        assert_eq!(step(&nodes, Some(1), Move::Next), Moved::To(1));
    }

    #[test]
    fn the_innermost_scope_decides() {
        // 0 col (Wrap)
        // 1   b
        // 2   col (Stop)
        // 3     b
        // 4     b
        // 5   col (Wrap)
        // 6     b
        // 7     b
        // 8   b
        let nodes = flat(
            &col(
                r(0, 0, 10, 80),
                vec![
                    b(r(0, 0, 10, 10)),
                    col(
                        r(0, 10, 10, 20),
                        vec![b(r(0, 10, 10, 10)), b(r(0, 20, 10, 10))],
                    )
                    .scope(Boundary::Stop),
                    col(
                        r(0, 30, 10, 20),
                        vec![b(r(0, 30, 10, 10)), b(r(0, 40, 10, 10))],
                    )
                    .scope(Boundary::Wrap),
                    b(r(0, 50, 10, 10)),
                ],
            )
            .scope(Boundary::Wrap),
        );
        // Into an inner scope from outside it: it is only build order.
        assert_eq!(step(&nodes, Some(1), Move::Next), Moved::To(3));
        assert_eq!(step(&nodes, Some(3), Move::Next), Moved::To(4));
        assert_eq!(step(&nodes, Some(4), Move::Next), Moved::Stopped);
        assert_eq!(step(&nodes, Some(3), Move::Previous), Moved::Stopped);
        assert_eq!(step(&nodes, Some(7), Move::Next), Moved::To(6));
        assert_eq!(step(&nodes, Some(6), Move::Previous), Moved::To(7));
        // The outer scope wraps.
        assert_eq!(step(&nodes, Some(8), Move::Next), Moved::To(1));
        assert_eq!(step(&nodes, Some(1), Move::Previous), Moved::To(8));
    }

    #[test]
    fn a_scope_on_the_focused_node_itself_holds_it() {
        let leaf = b(r(0, 0, 10, 10)).scope(Boundary::Stop);
        let nodes = flat(&col(r(0, 0, 10, 20), vec![leaf, b(r(0, 10, 10, 10))]));
        assert_eq!(step(&nodes, Some(1), Move::Next), Moved::Stopped);
        assert_eq!(step(&nodes, Some(1), Move::Down), Moved::Stopped);
        assert_eq!(step(&nodes, Some(2), Move::Up), Moved::To(1));
    }

    // --- Modal ---

    /// A screen of two buttons with a modal layer of two over them, and a
    /// non-modal layer before it.
    ///
    /// ```text
    /// 0 stack (Stop)
    /// 1   col
    /// 2     b  0,0 100x20
    /// 3     b  0,20 100x20
    /// 4   col (modal, Stop)  10,10 80x40
    /// 5     b  10,10 80x20
    /// 6     b  10,30 80x20
    /// ```
    fn with_modal() -> Vec<Tree> {
        flat(
            &stack(
                r(0, 0, 100, 100),
                vec![
                    col(
                        r(0, 0, 100, 40),
                        vec![b(r(0, 0, 100, 20)), b(r(0, 20, 100, 20))],
                    ),
                    col(
                        r(10, 10, 80, 40),
                        vec![b(r(10, 10, 80, 20)), b(r(10, 30, 80, 20))],
                    )
                    .scope(Boundary::Stop)
                    .modal(),
                ],
            )
            .scope(Boundary::Stop),
        )
    }

    #[test]
    fn the_topmost_modal_is_the_last_built() {
        assert_eq!(modal(&grid()), None);
        assert_eq!(modal(&with_modal()), Some(4));
        let two = flat(&stack(
            r(0, 0, 100, 100),
            vec![
                col(r(0, 0, 50, 50), vec![b(r(0, 0, 50, 50))]).modal(),
                col(r(50, 50, 50, 50), vec![b(r(50, 50, 50, 50))]).modal(),
            ],
        ));
        assert_eq!(modal(&two), Some(3));
        assert_eq!(step(&two, Some(2), Move::Next), Moved::To(4));
        assert_eq!(step(&two, Some(4), Move::Next), Moved::To(4));
    }

    #[test]
    fn a_modal_confines_and_always_wraps() {
        let nodes = with_modal();
        assert_eq!(step(&nodes, Some(5), Move::Next), Moved::To(6));
        // Its own Stop is not read: it wraps.
        assert_eq!(step(&nodes, Some(6), Move::Next), Moved::To(5));
        assert_eq!(step(&nodes, Some(5), Move::Previous), Moved::To(6));
        // From behind it, or from nothing, into it.
        assert_eq!(step(&nodes, Some(3), Move::Next), Moved::To(5));
        assert_eq!(step(&nodes, Some(2), Move::Previous), Moved::To(5));
        assert_eq!(step(&nodes, Some(2), Move::Up), Moved::To(5));
        assert_eq!(step(&nodes, None, Move::Next), Moved::To(5));
        assert_eq!(step(&nodes, None, Move::Previous), Moved::To(6));
        // Directional moves stop at its edge.
        assert_eq!(step(&nodes, Some(6), Move::Down), Moved::Stopped);
        assert_eq!(step(&nodes, Some(5), Move::Down), Moved::To(6));
    }

    #[test]
    fn a_scope_inside_a_modal_comes_first() {
        let nodes = flat(&stack(
            r(0, 0, 100, 100),
            vec![
                b(r(0, 0, 10, 10)),
                col(
                    r(0, 0, 100, 100),
                    vec![
                        col(
                            r(0, 0, 10, 20),
                            vec![b(r(0, 0, 10, 10)), b(r(0, 10, 10, 10))],
                        )
                        .scope(Boundary::Stop),
                        b(r(0, 20, 10, 10)),
                    ],
                )
                .modal(),
            ],
        ));
        assert_eq!(step(&nodes, Some(5), Move::Next), Moved::Stopped);
        assert_eq!(step(&nodes, Some(6), Move::Next), Moved::To(4));
    }

    #[test]
    fn a_modal_with_nothing_focusable_takes_nothing() {
        let nodes = flat(&stack(
            r(0, 0, 100, 100),
            vec![
                b(r(0, 0, 10, 10)),
                col(r(0, 0, 50, 50), vec![blank(r(0, 0, 50, 50))]).modal(),
            ],
        ));
        assert_eq!(step(&nodes, Some(1), Move::Next), Moved::Stopped);
        assert_eq!(first_in(&nodes, 0), None);
    }

    #[test]
    fn first_in_a_subtree() {
        let nodes = grid();
        assert_eq!(first_in(&nodes, 0), Some(2));
        assert_eq!(first_in(&nodes, 4), Some(5));
        assert_eq!(first_in(&nodes, 7), Some(7));
        assert_eq!(first_in(&nodes, 99), None);
        let nodes = with_modal();
        assert_eq!(first_in(&nodes, 0), Some(5));
        assert_eq!(first_in(&nodes, 1), None);
        assert_eq!(first_in(&nodes, 4), Some(5));
        assert_eq!(first_in(&nodes, 6), Some(6));
    }

    // --- Toward ---

    #[test]
    fn left_and_right_move_within_a_row() {
        let nodes = grid();
        assert_eq!(walk(&nodes, 5, Move::Right, 10), [6, 7]);
        assert_eq!(walk(&nodes, 7, Move::Left, 10), [6, 5]);
        // Off a row's end: no wrapping, and the column runs the other way.
        assert_eq!(step(&nodes, Some(3), Move::Right), Moved::Stopped);
        assert_eq!(step(&nodes, Some(9), Move::Left), Moved::Stopped);
    }

    #[test]
    fn up_and_down_land_on_the_nearest_center() {
        let nodes = grid();
        // a's center x 25: c (15) is 10 off, d (45) 20.
        assert_eq!(step(&nodes, Some(2), Move::Down), Moved::To(5));
        // b's center x 75: e (80) is 5 off.
        assert_eq!(step(&nodes, Some(3), Move::Down), Moved::To(7));
        // d's center x 45: a (25) is 20 off, b (75) 30.
        assert_eq!(step(&nodes, Some(6), Move::Up), Moved::To(2));
        assert_eq!(step(&nodes, Some(7), Move::Up), Moved::To(3));
        assert_eq!(step(&nodes, Some(6), Move::Down), Moved::To(9));
        assert_eq!(step(&nodes, Some(9), Move::Up), Moved::To(6));
        assert_eq!(step(&nodes, Some(9), Move::Down), Moved::Stopped);
        assert_eq!(step(&nodes, Some(2), Move::Up), Moved::Stopped);
    }

    #[test]
    fn ties_go_to_the_lower_index() {
        // A center at 50 between two buttons centered at 25 and 75.
        let nodes = flat(&col(
            r(0, 0, 100, 40),
            vec![
                row(r(0, 0, 100, 20), vec![b(r(25, 0, 50, 20))]),
                row(
                    r(0, 20, 100, 20),
                    vec![b(r(0, 20, 50, 20)), b(r(50, 20, 50, 20))],
                ),
            ],
        ));
        assert_eq!(step(&nodes, Some(2), Move::Down), Moved::To(4));
    }

    #[test]
    fn nearest_first_matches_buoyant() {
        let centers = [0, 10, 20, 30, 40];
        let order: Vec<usize> = nearest_first(centers.len(), |i| centers[i], 22).collect();
        assert_eq!(order, [2, 3, 1, 4, 0]);
        let order: Vec<usize> = nearest_first(4, |i| [0, 10, 20, 30][i], 15).collect();
        assert_eq!(order, [1, 2, 0, 3]);
        assert_eq!(nearest_first(0, |_| 0, 5).count(), 0);
    }

    #[test]
    fn entering_across_skips_children_with_nothing_focusable() {
        // The nearest child below holds nothing; the next nearest does.
        let nodes = flat(&col(
            r(0, 0, 100, 40),
            vec![
                row(r(0, 0, 100, 20), vec![b(r(0, 0, 30, 20))]),
                row(
                    r(0, 20, 100, 20),
                    vec![
                        blank(r(0, 20, 30, 20)),
                        b(r(30, 20, 30, 20)),
                        b(r(60, 20, 40, 20)),
                    ],
                ),
            ],
        ));
        assert_eq!(step(&nodes, Some(2), Move::Down), Moved::To(5));
    }

    #[test]
    fn a_move_climbs_past_nodes_across_it_and_skips_empty_siblings() {
        // 0 col
        // 1   row  [2 b] [3 b]
        // 4   blank
        // 5   col  [6 row [7 b]]
        let nodes = flat(&col(
            r(0, 0, 100, 60),
            vec![
                row(
                    r(0, 0, 100, 20),
                    vec![b(r(0, 0, 50, 20)), b(r(50, 0, 50, 20))],
                ),
                blank(r(0, 20, 100, 20)),
                col(
                    r(0, 40, 100, 20),
                    vec![row(r(0, 40, 100, 20), vec![b(r(0, 40, 100, 20))])],
                ),
            ],
        ));
        assert_eq!(step(&nodes, Some(3), Move::Down), Moved::To(7));
        // Back up, 7's center is 25 from each: the earlier.
        assert_eq!(step(&nodes, Some(7), Move::Up), Moved::To(2));
    }

    #[test]
    fn entering_along_starts_at_the_near_end() {
        // 0 row
        // 1   b
        // 2   row [3 b] [4 b]
        // 5   b
        let nodes = flat(&row(
            r(0, 0, 100, 10),
            vec![
                b(r(0, 0, 10, 10)),
                row(
                    r(10, 0, 20, 10),
                    vec![b(r(10, 0, 10, 10)), b(r(20, 0, 10, 10))],
                ),
                b(r(30, 0, 10, 10)),
            ],
        ));
        assert_eq!(step(&nodes, Some(1), Move::Right), Moved::To(3));
        assert_eq!(step(&nodes, Some(5), Move::Left), Moved::To(4));
    }

    #[test]
    fn entering_a_stack_tries_its_layers_from_the_near_end() {
        // 0 col
        // 1   b
        // 2   stack [3 b] [4 b]
        // 5   b
        let nodes = flat(&col(
            r(0, 0, 10, 30),
            vec![
                b(r(0, 0, 10, 10)),
                stack(
                    r(0, 10, 10, 10),
                    vec![b(r(0, 10, 10, 10)), b(r(0, 10, 10, 10))],
                ),
                b(r(0, 20, 10, 10)),
            ],
        ));
        assert_eq!(step(&nodes, Some(1), Move::Down), Moved::To(3));
        assert_eq!(step(&nodes, Some(5), Move::Up), Moved::To(4));
        // A stack has no axis: a move inside it climbs past it.
        assert_eq!(step(&nodes, Some(3), Move::Down), Moved::To(5));
        assert_eq!(step(&nodes, Some(3), Move::Right), Moved::Stopped);
    }

    #[test]
    fn a_scope_stops_the_climb() {
        // 0 col
        // 1   col (Wrap) [2 b] [3 b]
        // 4   b
        let nodes = flat(&col(
            r(0, 0, 10, 30),
            vec![
                col(
                    r(0, 0, 10, 20),
                    vec![b(r(0, 0, 10, 10)), b(r(0, 10, 10, 10))],
                )
                .scope(Boundary::Wrap),
                b(r(0, 20, 10, 10)),
            ],
        ));
        assert_eq!(step(&nodes, Some(2), Move::Down), Moved::To(3));
        // Never wraps, even in a wrapping scope, and never leaves it.
        assert_eq!(step(&nodes, Some(3), Move::Down), Moved::Stopped);
        assert_eq!(step(&nodes, Some(2), Move::Up), Moved::Stopped);
        // Into the scope from outside is allowed.
        assert_eq!(step(&nodes, Some(4), Move::Up), Moved::To(3));
    }

    #[test]
    fn a_scroll_view_moves_focus_as_a_column() {
        // 0 col
        // 1   b              header
        // 2   col (scrolls)
        // 3     row [4 b] [5 b]
        // 6     row [7 b]
        let nodes = flat(&col(
            r(0, 0, 100, 60),
            vec![
                b(r(0, 0, 100, 20)),
                col(
                    r(0, 20, 100, 40),
                    vec![
                        row(
                            r(0, 20, 100, 20),
                            vec![b(r(0, 20, 50, 20)), b(r(50, 20, 50, 20))],
                        ),
                        row(r(0, 40, 100, 20), vec![b(r(0, 40, 100, 20))]),
                    ],
                )
                .scrolls(),
            ],
        ));
        // Down from the first of a row's two buttons takes the next row,
        // not the second button: Buoyant's content moves structurally.
        assert_eq!(step(&nodes, Some(4), Move::Down), Moved::To(7));
        assert_eq!(step(&nodes, Some(4), Move::Next), Moved::To(5));
        assert_eq!(step(&nodes, Some(5), Move::Up), Moved::To(1));
        assert_eq!(step(&nodes, Some(1), Move::Down), Moved::To(4));
        assert_eq!(step(&nodes, Some(7), Move::Down), Moved::Stopped);
    }

    #[test]
    fn content_scrolled_off_screen_is_measured_where_drawn() {
        // A row scrolled so its first button is left of the screen: the
        // center from below is still compared where each is drawn.
        let nodes = flat(&col(
            r(0, 0, 100, 40),
            vec![
                row(
                    r(-60, 0, 160, 20),
                    vec![b(r(-60, 0, 80, 20)), b(r(20, 0, 80, 20))],
                ),
                row(r(0, 20, 100, 20), vec![b(r(0, 20, 30, 20))]),
            ],
        ));
        // From x 15: -20 is 35 off, 60 is 45 off.
        assert_eq!(step(&nodes, Some(5), Move::Up), Moved::To(2));
    }

    // --- Touch ---

    #[test]
    fn a_touch_takes_the_frontmost() {
        // 0 stack
        // 1   b  0,0 50x50
        // 2   stack 0,0 50x50 (not touchable) [3 b 10,10 10x10]
        // 4   b  40,40 20x20  over 1
        let nodes = flat(&stack(
            r(0, 0, 100, 100),
            vec![
                b(r(0, 0, 50, 50)),
                stack(r(0, 0, 50, 50), vec![b(r(10, 10, 10, 10))]),
                b(r(40, 40, 20, 20)),
            ],
        ));
        assert_eq!(at(&nodes, Point::new(5, 5), None), Some(1));
        assert_eq!(at(&nodes, Point::new(15, 15), None), Some(3));
        assert_eq!(at(&nodes, Point::new(45, 45), None), Some(4));
        assert_eq!(at(&nodes, Point::new(55, 55), None), Some(4));
        assert_eq!(at(&nodes, Point::new(80, 80), None), None);
        // A descendant is over its ancestor.
        let mut outer = b(r(0, 0, 50, 50));
        outer.children = vec![b(r(0, 0, 10, 10))];
        let nodes = flat(&stack(r(0, 0, 100, 100), vec![outer]));
        assert_eq!(at(&nodes, Point::new(5, 5), None), Some(2));
        assert_eq!(at(&nodes, Point::new(20, 20), None), Some(1));
    }

    #[test]
    fn a_touch_near_a_small_target_takes_the_nearest() {
        // Two 10x10 targets, at 10 and 39; a minimum of 40 grows each by
        // 15 on each side.
        let nodes = flat(&row(
            r(0, 0, 100, 10),
            vec![
                b(r(10, 0, 10, 10)),
                blank(r(20, 0, 19, 10)),
                b(r(39, 0, 10, 10)),
            ],
        ));
        // Nothing without a minimum.
        assert_eq!(at(&nodes, Point::new(25, 5), None), None);
        // 6 from the first, 14 from the second.
        assert_eq!(at(&nodes, Point::new(25, 5), Some(40)), Some(1));
        // Past the first's grown area.
        assert_eq!(at(&nodes, Point::new(36, 5), Some(40)), Some(3));
        // Equally near, 10 from each: the earlier.
        assert_eq!(at(&nodes, Point::new(29, 5), Some(40)), Some(1));
        // Outside every grown target.
        assert_eq!(at(&nodes, Point::new(70, 5), Some(40)), None);
        // A direct hit wins over a nearer grown one.
        assert_eq!(at(&nodes, Point::new(45, 5), Some(40)), Some(3));
    }

    #[test]
    fn touch_target_geometry_matches_buoyant() {
        let rect = r(10, 10, 10, 10);
        // Grown by 11: 5 before, 6 after.
        assert_eq!(near(rect, Point::new(5, 15), 21), Some(25));
        assert_eq!(near(rect, Point::new(4, 15), 21), None);
        assert_eq!(near(rect, Point::new(25, 15), 21), Some(36));
        assert_eq!(near(rect, Point::new(26, 15), 21), None);
        // Squared distance to the nearest pixel of the real rect.
        assert_eq!(near(rect, Point::new(23, 22), 30), Some(16 + 9));
        assert_eq!(near(rect, Point::new(15, 15), 30), Some(0));
        // Already at least as large: not grown.
        assert_eq!(near(rect, Point::new(9, 15), 10), None);
    }

    #[test]
    fn a_modal_takes_every_touch() {
        let nodes = with_modal();
        assert_eq!(at(&nodes, Point::new(50, 15), None), Some(5));
        assert_eq!(at(&nodes, Point::new(50, 35), None), Some(6));
        // Behind it, outside its rectangle: nothing.
        assert_eq!(at(&nodes, Point::new(5, 5), None), None);
        assert_eq!(at(&nodes, Point::new(5, 5), Some(40)), None);
        // Just outside it, but near enough a target in it grown to the
        // least size: that target, as Buoyant's popover asks.
        assert_eq!(at(&nodes, Point::new(50, 8), None), None);
        assert_eq!(at(&nodes, Point::new(50, 8), Some(40)), Some(5));
        // In it but on nothing in it.
        let nodes = flat(&stack(
            r(0, 0, 100, 100),
            vec![
                b(r(0, 0, 100, 100)),
                col(r(10, 10, 80, 80), vec![b(r(10, 10, 80, 10))]).modal(),
            ],
        ));
        assert_eq!(at(&nodes, Point::new(50, 50), None), None);
        assert_eq!(at(&nodes, Point::new(50, 25), Some(40)), Some(3));
    }

    #[test]
    fn malformed_ends_do_not_hang_or_panic() {
        let mut nodes = grid();
        nodes[1].end = 0;
        nodes[4].end = 1000;
        let _ = step(&nodes, Some(2), Move::Down);
        let _ = step(&nodes, Some(5), Move::Up);
        let _ = step(&nodes, Some(9), Move::Next);
        let _ = first_in(&nodes, 4);
        let _ = at(&nodes, Point::new(1, 1), Some(30));
    }
}
