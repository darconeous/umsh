//! Laying a frame out: linear passes over the nodes in build order.
//!
//! 1. Widths each node could take, children before parents.
//! 2. Widths each node takes, parents before children.
//! 3. Text wrapped to those widths. Text that wrapped is as wide as its
//!    widest line, so where any did, widths are shared out again from
//!    those, and text whose width changed is wrapped again.
//! 4. Heights each node could take, then takes, the same two ways.
//! 5. Places, parents before children ([`place`], run again each frame a
//!    scroll or offset moves without a new build).
//!
//! Room along a row or column is shared out as Buoyant's stacks share it,
//! so the screens keep their layouts: children in priority groups (spacers
//! last), least flexible first, each offered an even share of what is left
//! and the first the remainder too.

use alloc::vec::Vec;

use embedded_graphics::pixelcolor::Rgb565;

use crate::field;
use crate::geometry::{Align, Alignment, Axis, Point, Rect, Size};
use crate::kept::{self, Entry, Kept, Known};
use crate::list::{self, Model};
use crate::node::{Content, Ink, NONE, Node, Shape};
use crate::sort;
use crate::style::Sizing;
use crate::text::Font;
use crate::textlay::{self, Line, Measure, Wrapped};
use crate::ui::Extent;

/// What layout found for one node.
#[derive(Clone, Copy)]
pub(crate) struct Laid {
    /// How it sizes itself per axis, as laid out: what it was given, or
    /// `Grow` where what it holds grows.
    sizing: [Sizing; 2],
    /// The least and natural size of its border box, per axis.
    min: [u32; 2],
    nat: [u32; 2],
    /// Its border box's size.
    pub size: [u32; 2],
    /// Its border box's origin, relative to its parent's, before scrolling
    /// and offsets.
    pub rel: [i32; 2],
    /// Its text's lines: a range of [`Layout::lines`].
    pub lines: (u32, u32),
    /// The width its text was wrapped to, once it was.
    wrapped_to: Option<u32>,
    pub wrapped: Wrapped,
    pub field: field::Laid,
    /// The font and color its text and masks take, inherited.
    pub font: (&'static dyn Font, u32),
    pub color: Rgb565,
    /// A scroll's content length along its axis.
    pub content: u32,
}

impl Laid {
    fn new(font: (&'static dyn Font, u32)) -> Self {
        Self {
            sizing: [Sizing::default(); 2],
            min: [0; 2],
            nat: [0; 2],
            size: [0; 2],
            rel: [0; 2],
            lines: (0, 0),
            wrapped_to: None,
            wrapped: Wrapped::default(),
            field: field::Laid::default(),
            font,
            color: DEFAULT_COLOR,
            content: 0,
        }
    }
}

/// A frame laid out.
#[derive(Default)]
pub(crate) struct Layout {
    pub laid: Vec<Laid>,
    pub lines: Vec<Line>,
}

/// The color of text and masks no node sets one for.
pub(crate) const DEFAULT_COLOR: Rgb565 = Rgb565::new(31, 63, 31);

fn ax(axis: Axis) -> usize {
    axis as usize
}

fn other(axis: Axis) -> Axis {
    match axis {
        Axis::X => Axis::Y,
        Axis::Y => Axis::X,
    }
}

/// The children of `node`, in order.
pub(crate) fn children(nodes: &[Node], node: u32) -> impl Iterator<Item = u32> + '_ {
    let end = nodes[node as usize].end;
    let mut next = node + 1;
    core::iter::from_fn(move || {
        if next >= end {
            return None;
        }
        let child = next;
        next = nodes[child as usize].end;
        Some(child)
    })
}

/// Its children that take room in it: all but floating layers.
fn in_flow(nodes: &[Node], node: u32) -> impl Iterator<Item = u32> + '_ {
    children(nodes, node).filter(|&c| !nodes[c as usize].is_floating())
}

/// The axis a node's children run along for sharing room, if they do.
fn runs(node: &Node) -> Option<Axis> {
    match node.content {
        Content::Linear { axis, .. } => Some(axis),
        Content::Row { .. } | Content::Floating { .. } | Content::List { .. } => Some(Axis::Y),
        Content::Scroll { options, .. } => Some(if options.across { Axis::X } else { Axis::Y }),
        _ => None,
    }
}

fn gap(node: &Node) -> u32 {
    match node.content {
        Content::Linear { gap, .. } | Content::Floating { gap, .. } => gap,
        _ => 0,
    }
}

/// Whether it is a stack: its first child sizes it, and the rest lie over.
fn stacks(node: &Node) -> bool {
    matches!(
        node.content,
        Content::Root | Content::Stack { .. } | Content::Button { .. }
    )
}

fn margins(node: &Node, axis: Axis) -> u32 {
    match axis {
        Axis::X => node.margin.left.saturating_add(node.margin.right),
        Axis::Y => node.margin.top.saturating_add(node.margin.bottom),
    }
}

fn padding(node: &Node, axis: Axis) -> u32 {
    match axis {
        Axis::X => node.padding.left.saturating_add(node.padding.right),
        Axis::Y => node.padding.top.saturating_add(node.padding.bottom),
    }
}

fn is_spacer(node: &Node) -> bool {
    matches!(node.content, Content::Shape(Shape::Spacer))
}

fn sizing(out: &Layout, node: u32, axis: Axis) -> Sizing {
    out.laid[node as usize].sizing[ax(axis)]
}

/// How each node sizes itself, children before parents.
///
/// A spacer grows along its parent's axis and is nothing across it. A node
/// that fits what it holds grows, within its bounds, where what it holds
/// grows, as Buoyant's stacks take the room their greedy children do: a
/// stack where its first child grows, a row or column where any child
/// does. A scroll's or list's content never makes it grow along its axis.
fn effective(nodes: &[Node], out: &mut Layout) {
    for i in (0..nodes.len()).rev() {
        let node = &nodes[i];
        let index = i as u32;
        for axis in [Axis::X, Axis::Y] {
            let given = node.sizing[ax(axis)];
            let s = if is_spacer(node) {
                let along = nodes
                    .get(node.parent as usize)
                    .and_then(runs)
                    .is_some_and(|a| a == axis);
                if along {
                    Sizing::GROW
                } else {
                    Sizing::Fixed(0)
                }
            } else if let Sizing::Fit { min, max } = given {
                let grows = |c: u32| matches!(sizing(out, c, axis), Sizing::Grow { .. });
                let held = if stacks(node) {
                    in_flow(nodes, index).next().is_some_and(grows)
                } else if node.is_container()
                    && !(runs(node) == Some(axis)
                        && matches!(node.content, Content::Scroll { .. } | Content::List { .. }))
                {
                    in_flow(nodes, index).any(grows)
                } else {
                    false
                };
                if held {
                    Sizing::Grow { min, max }
                } else {
                    given
                }
            } else {
                given
            };
            out.laid[i].sizing[ax(axis)] = s;
        }
    }
}

/// The size a node takes along `axis` when offered `offer` for its border
/// box.
fn resolve(sizing: Sizing, laid: &Laid, axis: Axis, offer: u32) -> u32 {
    let (min, nat) = (laid.min[ax(axis)], laid.nat[ax(axis)]);
    match sizing {
        Sizing::Fixed(n) => n,
        Sizing::Fit { max, .. } => nat.min(offer).max(min).min(max),
        Sizing::Grow { min: lo, max } => offer.clamp(lo.min(max), max),
    }
}

/// How much a node can give or take along `axis`: Buoyant's flexibility,
/// which orders who is offered room first.
fn flexibility(sizing: Sizing, laid: &Laid, axis: Axis) -> u32 {
    match sizing {
        Sizing::Fixed(_) => 0,
        Sizing::Fit { .. } => laid.nat[ax(axis)] - laid.min[ax(axis)].min(laid.nat[ax(axis)]),
        Sizing::Grow { min, max } => {
            if max == u32::MAX {
                u32::MAX
            } else {
                max.saturating_sub(min)
            }
        }
    }
}

/// Lays the frame out on a screen of `screen`'s size, keeping what lists
/// and scrolls learn in `kept`. Text no node sets a font for is in `font`.
pub(crate) fn layout(
    nodes: &[Node],
    out: &mut Layout,
    kept: &mut Kept,
    screen: Size,
    font: (&'static dyn Font, u32),
) {
    out.laid.clear();
    out.laid.resize(nodes.len(), Laid::new(font));
    out.lines.clear();
    if nodes.is_empty() {
        return;
    }
    inherit(nodes, out, font);
    effective(nodes, out);
    intrinsic(nodes, out, kept, Axis::X);
    assign(nodes, out, screen, Axis::X);
    wrap(nodes, out, kept);
    if narrow(nodes, out) {
        assign(nodes, out, screen, Axis::X);
        wrap(nodes, out, kept);
    }
    intrinsic(nodes, out, kept, Axis::Y);
    assign(nodes, out, screen, Axis::Y);
    arrange(nodes, out, kept);
}

/// Fonts and colors, from parents to children; the root's parent is
/// `font` in [`DEFAULT_COLOR`].
fn inherit(nodes: &[Node], out: &mut Layout, font: (&'static dyn Font, u32)) {
    for (i, node) in nodes.iter().enumerate() {
        let (font, color) = match out.laid.get(node.parent as usize) {
            Some(parent) => (parent.font, parent.color),
            None => (font, DEFAULT_COLOR),
        };
        let laid = &mut out.laid[i];
        laid.font = node.font.unwrap_or(font);
        laid.color = node.color.unwrap_or(color);
    }
}

/// How large each node could be along `axis`, children before parents.
fn intrinsic(nodes: &[Node], out: &mut Layout, kept: &mut Kept, axis: Axis) {
    for i in (0..nodes.len()).rev() {
        let node = &nodes[i];
        let index = i as u32;
        let (min, nat) = match node.content {
            Content::Text {
                text,
                lines,
                anywhere,
                no_shrink,
                ..
            } => {
                let laid = &out.laid[i];
                match axis {
                    Axis::X => {
                        let (font, size) = laid.font;
                        // SAFETY: the frame's text lives until it is rebuilt.
                        let text = unsafe { text.get() };
                        let Measure { natural, min } =
                            textlay::measure(text, font, size, lines, anywhere);
                        (if no_shrink { natural } else { min }, natural)
                    }
                    Axis::Y => (laid.wrapped.height, laid.wrapped.height),
                }
            }
            Content::Field(f) => match axis {
                Axis::X => {
                    let (font, size) = out.laid[i].font;
                    // SAFETY: as above.
                    let text = unsafe { f.text.get() };
                    let setting = field_setting(&f, font, size, 0);
                    (0, field::natural_width(text, setting))
                }
                Axis::Y => {
                    let h = out.laid[i].field.height;
                    (h, h)
                }
            },
            Content::Mask(mask, ink) => {
                let s = image_extent(mask.size(), ink, axis);
                (s, s)
            }
            Content::Bitmap(bitmap, ink) => {
                let s = image_extent(bitmap.size(), ink, axis);
                (s, s)
            }
            Content::Shape(_) | Content::Canvas { .. } => (0, 0),
            Content::List {
                extent, gap, len, ..
            } if axis == Axis::Y => {
                let total = list_total(nodes, out, kept, index, extent, gap, len);
                (total, total)
            }
            _ => held(nodes, out, index, axis),
        };
        bound(nodes, out, index, axis, min, nat);
    }
}

/// An image's size along `axis`: across, with `ink`, only the columns
/// that count.
fn image_extent(size: Size, ink: Option<Ink>, axis: Axis) -> u32 {
    match (axis, ink) {
        (Axis::X, Some(ink)) => u32::from(ink.width),
        _ => size.along(axis),
    }
}

/// The least and natural size of what the container at `index` holds
/// along `axis`, from its children's.
fn held(nodes: &[Node], out: &Layout, index: u32, axis: Axis) -> (u32, u32) {
    let node = &nodes[index as usize];
    if stacks(node) {
        return in_flow(nodes, index).next().map_or((0, 0), |c| {
            let child = &nodes[c as usize];
            let m = margins(child, axis);
            let laid = &out.laid[c as usize];
            (
                laid.min[ax(axis)].saturating_add(m),
                laid.nat[ax(axis)].saturating_add(m),
            )
        });
    }
    let along = runs(node) == Some(axis);
    let (mut min, mut nat, mut count) = (0u32, 0u32, 0u32);
    for c in in_flow(nodes, index) {
        let child = &nodes[c as usize];
        let m = margins(child, axis);
        let laid = &out.laid[c as usize];
        let (cmin, cnat) = (
            laid.min[ax(axis)].saturating_add(m),
            laid.nat[ax(axis)].saturating_add(m),
        );
        if along {
            min = min.saturating_add(cmin);
            nat = nat.saturating_add(cnat);
        } else {
            min = min.max(cmin);
            nat = nat.max(cnat);
        }
        count += 1;
    }
    if along && count > 1 {
        let gaps = gap(node).saturating_mul(count - 1);
        min = min.saturating_add(gaps);
        nat = nat.saturating_add(gaps);
    }
    // A scroll can be shorter than what it holds.
    if along && matches!(node.content, Content::Scroll { .. }) {
        min = 0;
    }
    (min, nat)
}

/// Sets the least and natural size of the node at `index` along `axis`
/// from those of its content: its padding added, within its bounds.
fn bound(nodes: &[Node], out: &mut Layout, index: u32, axis: Axis, min: u32, nat: u32) {
    let pad = padding(&nodes[index as usize], axis);
    let (min, nat) = (min.saturating_add(pad), nat.saturating_add(pad));
    let (min, nat) = match sizing(out, index, axis) {
        Sizing::Fixed(n) => (n, n),
        Sizing::Fit { min: lo, max: hi } | Sizing::Grow { min: lo, max: hi } => {
            let lo = lo.min(hi);
            (min.clamp(lo, hi), nat.clamp(lo, hi))
        }
    };
    let laid = &mut out.laid[index as usize];
    laid.min[ax(axis)] = min;
    laid.nat[ax(axis)] = nat.max(min);
}

/// Text that wrapped is as wide as its widest line, as Buoyant's is: its
/// natural width becomes that, and so does the natural width of what it
/// is in, children before parents. Returns whether any changed, for the
/// widths to be shared out again.
fn narrow(nodes: &[Node], out: &mut Layout) -> bool {
    let mut narrowed = alloc::vec![false; nodes.len()];
    for i in (0..nodes.len()).rev() {
        let node = &nodes[i];
        let index = i as u32;
        let was = (out.laid[i].min[0], out.laid[i].nat[0]);
        match node.content {
            Content::Text { .. } => {
                let laid = &out.laid[i];
                if laid.wrapped.truncated {
                    continue;
                }
                // Its least width stays what its longest word needs.
                let min = laid.min[0].saturating_sub(padding(node, Axis::X));
                bound(nodes, out, index, Axis::X, min, laid.wrapped.width);
            }
            _ if node.is_container() && in_flow(nodes, index).any(|c| narrowed[c as usize]) => {
                let (min, nat) = held(nodes, out, index, Axis::X);
                bound(nodes, out, index, Axis::X, min, nat);
            }
            _ => continue,
        }
        let laid = &mut out.laid[i];
        if laid.nat[0] < was.1 {
            narrowed[i] = true;
        } else {
            // Never wider than it was.
            (laid.min[0], laid.nat[0]) = was;
        }
    }
    narrowed.contains(&true)
}

/// The length of a list's rows along its axis: built rows as laid out,
/// the rest as remembered or estimated.
fn list_total(
    nodes: &[Node],
    out: &Layout,
    kept: &mut Kept,
    index: u32,
    extent: Extent,
    gap: u32,
    len: u32,
) -> u32 {
    let estimate = match extent {
        Extent::Fixed(h) => h,
        Extent::Natural { estimate, .. } => estimate,
    };
    let known = built_heights(nodes, out, kept, index, extent);
    let model = Model {
        len,
        estimate,
        gap,
        known: &known,
    };
    u32::try_from(model.total().max(0)).unwrap_or(u32::MAX)
}

/// The heights a list knows: those it remembers, overridden by its rows
/// built this frame, less those it forgets for them. Rows are laid out
/// where these put them, so that forgetting a height moves rows and the
/// anchor alike, in the same layout, and the scroll moving as far keeps
/// the rows the next build chooses where this one chose them.
fn built_heights(
    nodes: &[Node],
    out: &Layout,
    kept: &mut Kept,
    index: u32,
    extent: Extent,
) -> Vec<Known> {
    let Extent::Natural { remember, .. } = extent else {
        return Vec::new();
    };
    let node = &nodes[index as usize];
    let mut known: Vec<Known> = kept
        .list(node.place)
        .map(|l| l.known.clone())
        .unwrap_or_default();
    let laid: Vec<Known> = children(nodes, index)
        .filter_map(|row| match nodes[row as usize].content {
            Content::Row { index, key } => Some(Known {
                key: key.0,
                index,
                height: out.laid[row as usize].nat[1],
            }),
            _ => None,
        })
        .collect();
    let run = match node.content {
        Content::List { run, .. } => run,
        _ => (0, 0),
    };
    list::remember(&mut known, &laid, remember, run);
    known
}

/// How large each node is along `axis`, parents before children.
fn assign(nodes: &[Node], out: &mut Layout, screen: Size, axis: Axis) {
    out.laid[0].size[ax(axis)] = screen.along(axis);
    for i in 0..nodes.len() {
        let node = &nodes[i];
        let index = i as u32;
        // A floating layer is sized against the whole screen.
        if node.is_floating() {
            let offer = screen.along(axis).saturating_sub(margins(node, axis));
            let s = resolve(sizing(out, index, axis), &out.laid[i], axis, offer);
            out.laid[i].size[ax(axis)] = s;
        }
        if !node.is_container() {
            continue;
        }
        let size = out.laid[i].size[ax(axis)];
        let inner = size.saturating_sub(padding(node, axis));
        if stacks(node) {
            for (n, c) in in_flow(nodes, index).enumerate() {
                let child = &nodes[c as usize];
                // Overlays lie within the stack's edge, its padding included.
                let room = if n == 0 { inner } else { size };
                let offer = room.saturating_sub(margins(child, axis));
                let s = resolve(sizing(out, c, axis), &out.laid[c as usize], axis, offer);
                out.laid[c as usize].size[ax(axis)] = s;
            }
        } else if runs(node) == Some(axis) {
            match node.content {
                // A scroll's content and a list's rows take what they need.
                Content::Scroll { .. } | Content::List { .. } => {
                    for c in in_flow(nodes, index) {
                        let laid = &out.laid[c as usize];
                        let s = match sizing(out, c, axis) {
                            Sizing::Fixed(n) => n,
                            _ => laid.nat[ax(axis)],
                        };
                        out.laid[c as usize].size[ax(axis)] = s;
                    }
                }
                _ => share(nodes, out, index, inner, axis),
            }
        } else {
            for c in in_flow(nodes, index) {
                let child = &nodes[c as usize];
                let offer = inner.saturating_sub(margins(child, axis));
                let s = resolve(sizing(out, c, axis), &out.laid[c as usize], axis, offer);
                out.laid[c as usize].size[ax(axis)] = s;
            }
        }
    }
}

/// Shares `inner` along `axis` among a row's or column's children, as
/// Buoyant's stacks do.
fn share(nodes: &[Node], out: &mut Layout, index: u32, inner: u32, axis: Axis) {
    let node = &nodes[index as usize];
    let count = in_flow(nodes, index).count() as u32;
    if count == 0 {
        return;
    }
    let mut remaining = inner.saturating_sub(gap(node).saturating_mul(count - 1));
    // Spacers are offered room after everything else.
    for spacers in [false, true] {
        let mut group: Vec<u64> = in_flow(nodes, index)
            .filter(|&c| is_spacer(&nodes[c as usize]) == spacers)
            .map(|c| {
                let flex = flexibility(sizing(out, c, axis), &out.laid[c as usize], axis);
                sort::pair(flex, c)
            })
            .collect();
        // Children come in build order, so equal flexibility keeps it.
        sort::sort(&mut group);
        let mut left = group.len() as u32;
        for c in group.into_iter().map(|key| sort::unpair(key).1) {
            let child = &nodes[c as usize];
            let offer = remaining / left + remaining % left;
            let m = margins(child, axis);
            let s = resolve(
                sizing(out, c, axis),
                &out.laid[c as usize],
                axis,
                offer.saturating_sub(m),
            );
            out.laid[c as usize].size[ax(axis)] = s;
            remaining = remaining.saturating_sub(s.saturating_add(m));
            left -= 1;
        }
    }
}

/// The setting a field is laid out and keyed with.
pub(crate) fn field_setting<'a>(
    f: &crate::node::Field,
    font: &'a dyn Font,
    size: u32,
    width: u32,
) -> field::Setting<'a> {
    field::Setting {
        font,
        size,
        width,
        max_lines: f.max_lines,
        submits: f.submit.is_some(),
        caret: u32::from(f.caret_width),
        align: f.align,
    }
}

/// Text and fields, wrapped to the widths they were given, where they
/// were not wrapped to those already.
fn wrap(nodes: &[Node], out: &mut Layout, kept: &mut Kept) {
    for (i, node) in nodes.iter().enumerate() {
        let laid = out.laid[i];
        let (font, size) = laid.font;
        let width = laid.size[0].saturating_sub(padding(node, Axis::X));
        if laid.wrapped_to == Some(width) {
            continue;
        }
        out.laid[i].wrapped_to = Some(width);
        match node.content {
            Content::Text {
                text,
                lines,
                anywhere,
                ..
            } => {
                let start = out.lines.len() as u32;
                // SAFETY: the frame's text lives until it is rebuilt.
                let text = unsafe { text.get() };
                let wrapped =
                    textlay::wrap(text, font, size, width, lines, anywhere, &mut out.lines);
                let laid = &mut out.laid[i];
                laid.wrapped = wrapped;
                laid.lines = (start, out.lines.len() as u32);
            }
            Content::Field(f) => {
                // Its caret and first line shown are kept under its key;
                // layout scrolls them to keep the caret in view.
                let mut state = kept.field(node.id).copied().unwrap_or_default();
                let start = out.lines.len() as u32;
                // SAFETY: as above.
                let text = unsafe { f.text.get() };
                let laid_field = field::layout(
                    text,
                    f.cursor,
                    &mut state,
                    field_setting(&f, font, size, width),
                    &mut out.lines,
                );
                let laid = &mut out.laid[i];
                laid.field = laid_field;
                laid.lines = (start, out.lines.len() as u32);
                kept.set(kept::Kind::Field, node.id, Entry::Field(state));
            }
            _ => {}
        }
    }
}

/// Where each child lies in its parent, and what scrolls and lists learn.
fn arrange(nodes: &[Node], out: &mut Layout, kept: &mut Kept) {
    for i in 0..nodes.len() {
        let node = &nodes[i];
        let index = i as u32;
        if !node.is_container() {
            continue;
        }
        let size = out.laid[i].size;
        let pad = [node.padding.left as i32, node.padding.top as i32];
        let inner = [
            size[0].saturating_sub(padding(node, Axis::X)),
            size[1].saturating_sub(padding(node, Axis::Y)),
        ];
        match node.content {
            Content::Root | Content::Stack { .. } | Content::Button { .. } => {
                let align = match node.content {
                    Content::Stack { align, .. } | Content::Button { align, .. } => align,
                    _ => None,
                };
                for (n, c) in in_flow(nodes, index).enumerate() {
                    let (origin, room) = if n == 0 { (pad, inner) } else { ([0, 0], size) };
                    let child = &nodes[c as usize];
                    let a = child.align.or(align).unwrap_or(Alignment::CENTER);
                    let rel = place_in(child, &out.laid[c as usize], origin, room, a);
                    out.laid[c as usize].rel = rel;
                }
            }
            Content::List {
                extent, gap, len, ..
            } => {
                let estimate = match extent {
                    Extent::Fixed(h) => h,
                    Extent::Natural { estimate, .. } => estimate,
                };
                let known = built_heights(nodes, out, kept, index, extent);
                let model = Model {
                    len,
                    estimate,
                    gap,
                    known: &known,
                };
                for c in children(nodes, index) {
                    if let Content::Row { index: row, .. } = nodes[c as usize].content {
                        let y = pad[1] + i32::try_from(model.offset_of(row)).unwrap_or(i32::MAX);
                        out.laid[c as usize].rel = [pad[0], y];
                    }
                }
                remember_list(nodes, out, kept, index, extent, &model);
            }
            _ => {
                let Some(axis) = runs(node) else { continue };
                let cross_axis = other(axis);
                // Rows, columns and floating layers center their children
                // across, as Buoyant's stacks do; a scroll's start at its
                // edge.
                let cross = match node.content {
                    Content::Linear { cross, .. } | Content::Floating { cross, .. } => {
                        cross.unwrap_or(Align::Center)
                    }
                    _ => Align::Start,
                };
                let g = gap(node) as i32;
                let mut cursor = pad[ax(axis)];
                for c in in_flow(nodes, index) {
                    let child = &nodes[c as usize];
                    let laid = out.laid[c as usize];
                    let (m_start, m_end, c_start, c_end) = match axis {
                        Axis::X => (
                            child.margin.left,
                            child.margin.right,
                            child.margin.top,
                            child.margin.bottom,
                        ),
                        Axis::Y => (
                            child.margin.top,
                            child.margin.bottom,
                            child.margin.left,
                            child.margin.right,
                        ),
                    };
                    let mut rel = [0i32; 2];
                    rel[ax(axis)] = cursor + m_start as i32;
                    let outer_cross = laid.size[ax(cross_axis)] + c_start + c_end;
                    let a = child
                        .align
                        .map(|a| match cross_axis {
                            Axis::X => a.x,
                            Axis::Y => a.y,
                        })
                        .unwrap_or(cross);
                    rel[ax(cross_axis)] = pad[ax(cross_axis)]
                        + aligned(inner[ax(cross_axis)], outer_cross, a)
                        + c_start as i32;
                    out.laid[c as usize].rel = rel;
                    cursor += (laid.size[ax(axis)] + m_start + m_end) as i32 + g;
                }
                if let Content::Scroll { .. } = node.content {
                    let content = (cursor - g - pad[ax(axis)]).max(0) as u32;
                    out.laid[i].content = content;
                }
            }
        }
    }
    // Floating layers lie on the whole screen.
    let screen = out.laid[0].size;
    for (i, node) in nodes.iter().enumerate() {
        if node.is_floating() {
            let a = node.align.unwrap_or(Alignment::CENTER);
            out.laid[i].rel = place_in(node, &out.laid[i], [0, 0], screen, a);
        }
    }
    // Where each list's first row lies, now that everything around it is
    // placed.
    for (i, node) in nodes.iter().enumerate() {
        if let Content::List { .. } = node.content
            && let Some(list) = kept.list(node.place)
        {
            list.top = list_top(nodes, out, i as u32);
        }
    }
}

/// Where the first row of the list at `index` lies in the content of the
/// scroll it is in, past that scroll's padding, as the scroll's offset
/// counts; or on the screen, where it is in no scroll. The same scroll as
/// [`Engine::list_scroll`](crate::engine::Engine) finds.
fn list_top(nodes: &[Node], out: &Layout, index: u32) -> i32 {
    let mut top = nodes[index as usize].padding.top as i32;
    let mut n = index;
    loop {
        let node = &nodes[n as usize];
        top += out.laid[n as usize].rel[1];
        let Some(parent) = nodes
            .get(node.parent as usize)
            .filter(|_| !node.is_floating())
        else {
            return top;
        };
        if let Content::Scroll { .. } = parent.content {
            return top - parent.padding.top as i32;
        }
        n = node.parent;
    }
}

/// Keeps what a list laid out by `model` learned this frame: its rows'
/// heights, its width and gap, and how far its anchor moved.
fn remember_list(
    nodes: &[Node],
    out: &Layout,
    kept: &mut Kept,
    index: u32,
    extent: Extent,
    model: &Model,
) {
    let node = &nodes[index as usize];
    let width = out.laid[index as usize].size[0];
    let laid: Vec<Known> = children(nodes, index)
        .filter_map(|c| match nodes[c as usize].content {
            Content::Row { index, key } => Some(Known {
                key: key.0,
                index,
                height: out.laid[c as usize].size[1],
            }),
            _ => None,
        })
        .collect();
    let mut entry = kept.list(node.place).cloned().unwrap_or_default();
    if entry.width != width {
        entry.known.clear();
    }
    entry.width = width;
    entry.gap = model.gap;
    entry.len = model.len;
    entry.drift = 0;
    if let Extent::Natural { remember, .. } = extent {
        // The anchor row, found again by its key where it is built, lies
        // where the heights measured since put it.
        entry.anchor = entry.anchor.and_then(|anchor| {
            let index = laid
                .iter()
                .find(|row| row.key == anchor.key.0)
                .map_or(anchor.index, |row| row.index);
            if index >= model.len {
                return None;
            }
            let mut at = model.offset_of(index);
            if anchor.bottom {
                at += i64::from(model.height(index));
            }
            entry.drift = at - anchor.at;
            Some(kept::Anchor {
                index,
                at,
                ..anchor
            })
        });
        let run = match node.content {
            Content::List { run, .. } => run,
            _ => (0, model.len),
        };
        list::remember(&mut entry.known, &laid, remember, run);
    }
    kept.set(kept::Kind::List, node.place, Entry::List(entry));
}

/// Where a child's border box lies in `room` at `origin`, aligned by `a`,
/// inside its margins.
fn place_in(child: &Node, laid: &Laid, origin: [i32; 2], room: [u32; 2], a: Alignment) -> [i32; 2] {
    let outer = [
        laid.size[0] + margins(child, Axis::X),
        laid.size[1] + margins(child, Axis::Y),
    ];
    [
        origin[0] + aligned(room[0], outer[0], a.x) + child.margin.left as i32,
        origin[1] + aligned(room[1], outer[1], a.y) + child.margin.top as i32,
    ]
}

/// Where something `content` long sits in `room` by `align`: Buoyant's
/// alignment, halving toward zero.
fn aligned(room: u32, content: u32, align: Align) -> i32 {
    let free = i64::from(room) - i64::from(content);
    let off = match align {
        Align::Start => 0,
        Align::Center => free / 2,
        Align::End => free,
    };
    off as i32
}

/// Places every node on the screen: its parent's place, plus where it lies
/// in its parent, less its scroll's offset, plus its own offset. `scrolled`
/// gives each scroll's offset along its axis, by its place. `moved` is set
/// to how far scrolls and offsets moved each node from where layout put
/// it: what animation leaves out, so scrolling never animates.
pub(crate) fn place(
    nodes: &mut [Node],
    out: &Layout,
    scrolled: &dyn Fn(u32) -> i32,
    moved: &mut Vec<Point>,
) {
    moved.clear();
    moved.resize(nodes.len(), Point::ZERO);
    for i in 0..nodes.len() {
        let laid = &out.laid[i];
        let parent = nodes[i].parent;
        let mut origin = Point::new(laid.rel[0], laid.rel[1]);
        let mut shift = Point::ZERO;
        if parent != NONE && !nodes[i].is_floating() {
            let p = &nodes[parent as usize];
            origin = origin + p.rect.origin;
            shift = moved[parent as usize];
            if let Content::Scroll { options, short, .. } = p.content {
                let by = scrolled(p.place);
                let plaid = &out.laid[parent as usize];
                let axis = if options.across { Axis::X } else { Axis::Y };
                let view = plaid.size[ax(axis)].saturating_sub(padding(p, axis));
                // Content shorter than the view sits where `short` says.
                let fit = aligned(view, plaid.content, short).max(0);
                let delta = match axis {
                    Axis::X => Point::new(fit - by, 0),
                    Axis::Y => Point::new(0, fit - by),
                };
                origin = origin + delta;
                shift = shift + delta;
            }
        }
        let node = &mut nodes[i];
        moved[i] = shift + node.offset;
        node.rect = Rect::new(origin + node.offset, Size::new(laid.size[0], laid.size[1]));
    }
}

impl Layout {
    /// A scroll's longest reach past its view.
    pub(crate) fn scroll_max(&self, nodes: &[Node], index: u32) -> i32 {
        let node = &nodes[index as usize];
        let Content::Scroll { options, .. } = node.content else {
            return 0;
        };
        let axis = if options.across { Axis::X } else { Axis::Y };
        let laid = &self.laid[index as usize];
        let view = laid.size[ax(axis)].saturating_sub(padding(node, axis));
        (i64::from(laid.content) - i64::from(view)).max(0) as i32
    }

    /// A scroll's view length along its axis.
    pub(crate) fn scroll_view(&self, nodes: &[Node], index: u32) -> u32 {
        let node = &nodes[index as usize];
        let Content::Scroll { options, .. } = node.content else {
            return 0;
        };
        let axis = if options.across { Axis::X } else { Axis::Y };
        self.laid[index as usize].size[ax(axis)].saturating_sub(padding(node, axis))
    }
}
