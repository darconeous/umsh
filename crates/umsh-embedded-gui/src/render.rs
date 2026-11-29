//! Painting: what each node draws and where, what changed since the last
//! paint, and painting only that.
//!
//! Every node that draws anything is one item: its identity, the rectangle
//! it can touch (clipped), and a hash of everything that decides its
//! pixels. An item whose rectangle or hash changed, or that came or went,
//! damages its old and new rectangles; damage is merged into a few
//! rectangles, and each is cleared and painted again, every item that
//! touches it in paint order.
//!
//! Where a scroll only moved, its pixels are moved first, and what it
//! holds is compared as they moved it: what moved with them is painted
//! only where it came into view or changed.

use alloc::vec::Vec;

use embedded_graphics::pixelcolor::Rgb565;

use crate::field;
use crate::geometry::{Insets, Point, Rect, Size};
use crate::layout::{Laid, Layout, field_setting};
use crate::node::{Content, Flags, Ink, NONE, Node, Shape};
use crate::paint::{Framebuffer, Painter};
use crate::sort;
use crate::style::Corners;
use crate::textlay::{self, Line};

/// The most rectangles damage is merged into.
const MOST_DAMAGE: usize = 8;

/// How a node is drawn this frame: where, in what colors, how clipped. Its
/// laid-out pose, or where an animation has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Drawn {
    pub rect: Rect,
    pub fill: Option<Rgb565>,
    pub border: Option<Rgb565>,
    pub color: Rgb565,
    /// Its own opacity times its ancestors'.
    pub opacity: u8,
    /// What it may draw within.
    pub clip: Rect,
}

/// One node's drawing, as the last paint left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub node: u32,
    pub id: u32,
    pub bounds: Rect,
    /// Where its rectangle is drawn. Apart from `hash`, which holds the
    /// rest, so that pixels moved whole are known to be its own.
    pub at: Point,
    /// Where it paints one color and nothing else, as a fill alone does:
    /// empty if nowhere. Moved or not, it is the same there.
    pub solid: Rect,
    pub hash: u64,
    /// Its pixels moved are what it would draw where they go: not a
    /// canvas, which may draw by where it lies on the screen.
    pub movable: bool,
}

/// Pixels moved whole as a scroll moves them: what `view` holds goes `by`
/// further within it. What the move leaves of `view` keeps what it held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shift {
    pub view: Rect,
    pub by: Point,
}

impl Shift {
    /// What the move fills of `view`: where pixels moved within it land.
    pub(crate) fn kept(&self) -> Option<Rect> {
        self.view.intersection(&self.view.offset(self.by))
    }
}

/// The nodes in paint order: the screen's, then each floating layer's in
/// turn, each subtree whole.
pub(crate) fn order(nodes: &[Node], out: &mut Vec<u32>) {
    out.clear();
    let mut layers = Vec::new();
    let mut i = 0u32;
    while (i as usize) < nodes.len() {
        let node = &nodes[i as usize];
        if node.is_floating() && i != 0 {
            layers.push(i);
            i = node.end;
            continue;
        }
        out.push(i);
        i += 1;
    }
    // A floating layer's own floating layers follow it.
    let mut next = 0;
    while next < layers.len() {
        let layer = layers[next];
        next += 1;
        let end = nodes[layer as usize].end;
        let mut i = layer;
        while i < end {
            let node = &nodes[i as usize];
            if node.is_floating() && i != layer {
                layers.push(i);
                i = node.end;
                continue;
            }
            out.push(i);
            i += 1;
        }
    }
}

/// Clips and opacities, from parents to children: a scroll and a node that
/// clips keep their descendants within their rectangles; a floating layer
/// starts again from the screen.
pub(crate) fn clips(nodes: &[Node], drawn: &mut [Drawn], screen: Rect) {
    for i in 0..nodes.len() {
        let node = &nodes[i];
        let (clip, opacity) = if node.parent == NONE || node.is_floating() {
            (screen, 255)
        } else {
            let p = node.parent as usize;
            let parent = &nodes[p];
            let mut clip = drawn[p].clip;
            if parent.flags.has(Flags::CLIP) || matches!(parent.content, Content::Scroll { .. }) {
                clip = clip.intersection(&drawn[p].rect).unwrap_or_default();
            }
            (clip, drawn[p].opacity)
        };
        let d = &mut drawn[i];
        d.clip = clip;
        d.opacity = (u32::from(opacity) * u32::from(d.opacity) / 255) as u8;
    }
}

/// The clips of the nodes `from..end`, from their parents', as
/// [`clips`] sets them, opacities left as they are: what a scroll holds,
/// once it moved. A floating layer within, and what it holds, keep theirs.
pub(crate) fn clip_within(nodes: &[Node], drawn: &mut [Drawn], from: u32, end: u32) {
    let mut i = from;
    while i < end {
        let node = &nodes[i as usize];
        if node.is_floating() {
            i = node.end;
            continue;
        }
        let p = node.parent as usize;
        let parent = &nodes[p];
        let mut clip = drawn[p].clip;
        if parent.flags.has(Flags::CLIP) || matches!(parent.content, Content::Scroll { .. }) {
            clip = clip.intersection(&drawn[p].rect).unwrap_or_default();
        }
        drawn[i as usize].clip = clip;
        i += 1;
    }
}

/// Whether a node draws anything of its own.
fn draws(node: &Node, drawn: &Drawn) -> bool {
    if drawn.opacity == 0 {
        return false;
    }
    let look = drawn.fill.is_some()
        || drawn.border.is_some()
        || node.look.outline.is_some()
        || node.look.shadow.is_some();
    look || matches!(
        node.content,
        Content::Text { .. }
            | Content::Mask(..)
            | Content::Bitmap(..)
            | Content::Canvas { .. }
            | Content::Field(_)
            | Content::Shape(Shape::Circle)
    )
}

/// The rectangle a node's drawing can touch: its own, its outline's, its
/// shadow's, and its content's where that spills out of it (text taller or
/// wider than its node, glyphs that overhang, an image larger than its
/// node).
fn reach(node: &Node, laid: &Laid, lines: &[Line], rect: Rect) -> Rect {
    let mut bounds = rect;
    if let Some((width, gap, _)) = node.look.outline {
        bounds = bounds.outset(Insets::all(width + gap));
    }
    if let Some(shadow) = node.look.shadow {
        bounds = bounds.union(&rect.offset(shadow.offset));
    }
    let content = rect.inset(node.padding);
    let (font, size) = laid.font;
    let mine = &lines[laid.lines.0 as usize..laid.lines.1 as usize];
    let spill = match node.content {
        Content::Text { text, align, .. } => {
            // SAFETY: the frame's text lives until it is rebuilt.
            let text = unsafe { text.get() };
            textlay::extent(
                text,
                mine,
                laid.wrapped.truncated,
                font,
                size,
                content,
                align,
            )
        }
        Content::Mask(mask, ink) => {
            Some(Rect::new(image_at(content, mask.size(), ink), mask.size()))
        }
        Content::Bitmap(bitmap, ink) => Some(Rect::new(
            image_at(content, bitmap.size(), ink),
            bitmap.size(),
        )),
        Content::Field(f) => {
            // SAFETY: as above.
            let text = unsafe { f.text.get() };
            match f.placeholder {
                Some((placeholder, _)) if text.is_empty() && laid.field.caret.is_none() => {
                    // SAFETY: as above.
                    let placeholder = unsafe { placeholder.get() };
                    let (line, area) = placeholder_line(placeholder, &f, content, &laid.field);
                    textlay::extent(
                        placeholder,
                        &[line],
                        false,
                        font,
                        size,
                        area,
                        crate::TextAlign::Left,
                    )
                }
                _ => {
                    let widest = mine.iter().map(|l| l.width).max().unwrap_or(0);
                    // Aligned, the lines lie anywhere across the field.
                    let across = match f.align {
                        crate::TextAlign::Left => widest,
                        _ => widest.max(content.size.width),
                    };
                    let lines = Rect::new(content.origin, Size::new(across, laid.field.height));
                    Some(lines.outset(font.overhang(size)))
                }
            }
        }
        _ => None,
    };
    spill.map_or(bounds, |spill| bounds.union(&spill))
}

/// A field's placeholder as it is drawn: one line from the left of its
/// text area, less its inset, whose width it is not placed by.
fn placeholder_line(
    placeholder: &str,
    f: &crate::node::Field,
    content: Rect,
    laid: &field::Laid,
) -> (Line, Rect) {
    let line = Line {
        start: 0,
        end: placeholder.len() as u32,
        width: 0,
    };
    let inset = u32::from(f.placeholder_inset);
    let area = Rect::new(
        Point::new(
            content.origin.x.saturating_add_unsigned(inset),
            content.origin.y,
        ),
        Size::new(content.size.width.saturating_sub(inset), laid.height),
    );
    (line, area)
}

/// FNV-1a, 64 bits wide, over what decides a node's pixels, taken a
/// 32-bit word at a time: on a 32-bit core each step is three multiplies,
/// and a frame hashes every node.
struct Hasher(u64);

impl Hasher {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn bytes(&mut self, bytes: &[u8]) {
        let words = bytes.chunks_exact(4);
        let rest = words.remainder();
        for word in words {
            self.u32(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        }
        // Byte by byte: a copy of the rest into a word is a call to memcpy.
        let last = rest
            .iter()
            .rev()
            .fold(0, |word, &byte| word << 8 | u32::from(byte));
        // The length tells "a" from "a\0".
        self.u32(last ^ (rest.len() as u32) << 30);
    }

    fn u32(&mut self, v: u32) {
        self.0 ^= u64::from(v);
        self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
    }

    fn i32(&mut self, v: i32) {
        self.u32(v as u32);
    }

    fn ink(&mut self, ink: Option<Ink>) {
        self.u32(ink.map_or(u32::MAX, |i| u32::from(i.left) << 16 | u32::from(i.width)));
    }

    fn rect(&mut self, r: Rect) {
        self.i32(r.origin.x);
        self.i32(r.origin.y);
        self.u32(r.size.width);
        self.u32(r.size.height);
    }

    fn color(&mut self, c: Option<Rgb565>) {
        self.u32(c.map_or(u32::MAX, crate::engine::raw));
    }

    /// Where lines of text break, and how wide each is.
    fn lines(&mut self, lines: &[Line]) {
        for line in lines {
            self.u32(line.start);
            self.u32(line.end);
            self.u32(line.width);
        }
    }
}

impl core::hash::Hasher for Hasher {
    fn write(&mut self, bytes: &[u8]) {
        self.bytes(bytes);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// The items a frame paints, in paint order. `invalidated` is how many
/// times the app invalidated the canvas of an identity.
pub(crate) fn items(
    nodes: &[Node],
    layout: &Layout,
    drawn: &[Drawn],
    order: &[u32],
    invalidated: &dyn Fn(u32) -> u32,
    out: &mut Vec<Item>,
) {
    out.clear();
    for &i in order {
        let node = &nodes[i as usize];
        let d = &drawn[i as usize];
        if !draws(node, d) {
            continue;
        }
        let laid = &layout.laid[i as usize];
        let Some(bounds) = reach(node, laid, &layout.lines, d.rect).intersection(&d.clip) else {
            continue;
        };
        // The bounds and where it lies are compared apart.
        let mut h = Hasher::new();
        h.u32(d.rect.size.width);
        h.u32(d.rect.size.height);
        h.color(d.fill);
        h.color(d.border);
        h.color(Some(d.color));
        h.u32(u32::from(d.opacity));
        let c = node.look.corners;
        h.u32(u32::from(c.top_left) | u32::from(c.top_right) << 16);
        h.u32(u32::from(c.bottom_right) | u32::from(c.bottom_left) << 16);
        if let Some((w, _)) = node.look.border {
            h.u32(w);
        }
        if let Some((w, g, color)) = node.look.outline {
            h.u32(w);
            h.u32(g);
            h.color(Some(color));
        }
        if let Some(shadow) = node.look.shadow {
            h.i32(shadow.offset.x);
            h.i32(shadow.offset.y);
            h.color(Some(shadow.color));
        }
        let (font, size) = laid.font;
        // Its address and its vtable: fonts of no size may share an address.
        core::hash::Hash::hash(&core::ptr::from_ref(font), &mut h);
        h.u32(size);
        core::hash::Hash::hash(&node.padding, &mut h);
        let mine = &layout.lines[laid.lines.0 as usize..laid.lines.1 as usize];
        match node.content {
            Content::Text {
                text, lines, align, ..
            } => {
                // SAFETY: the frame's text lives until it is rebuilt.
                h.bytes(unsafe { text.get() }.as_bytes());
                h.u32(u32::from(lines.unwrap_or(0)));
                h.u32(align as u32);
                h.u32(u32::from(laid.wrapped.truncated));
                h.lines(mine);
            }
            Content::Mask(mask, ink) => {
                h.bytes(&(core::ptr::from_ref(mask) as usize).to_le_bytes());
                h.ink(ink);
            }
            Content::Bitmap(bitmap, ink) => {
                h.bytes(&(core::ptr::from_ref(bitmap) as usize).to_le_bytes());
                h.ink(ink);
            }
            Content::Canvas { revision, .. } => {
                h.u32(revision);
                h.u32(invalidated(node.id));
            }
            Content::Field(f) => {
                // SAFETY: as above.
                h.bytes(unsafe { f.text.get() }.as_bytes());
                h.u32(f.cursor as u32);
                h.lines(mine);
                h.color(f.caret);
                h.u32(u32::from(f.caret_width) | (f.align as u32) << 8);
                if let Some(caret) = laid.field.caret {
                    h.rect(caret);
                }
                if let Some((first, shown, total)) = laid.field.scrolled {
                    h.u32(u32::from(first) | u32::from(shown) << 16);
                    h.u32(u32::from(total));
                }
                if let Some((text, color)) = f.placeholder {
                    // SAFETY: as above.
                    h.bytes(unsafe { text.get() }.as_bytes());
                    h.color(Some(color));
                    h.u32(u32::from(f.placeholder_inset));
                }
                if let Some((track, thumb)) = f.scroll_bar {
                    h.color(Some(track));
                    h.color(Some(thumb));
                }
            }
            Content::Shape(shape) => h.u32(shape as u32),
            _ => {}
        }
        out.push(Item {
            node: i,
            id: node.id,
            bounds,
            at: d.rect.origin,
            solid: solid(node, d),
            hash: h.0,
            movable: !matches!(node.content, Content::Canvas { .. }),
        });
    }
}

/// Where `node` paints its fill's color alone: the rows of its fill clear
/// of its corners, within its clip, if a fill is all it draws.
fn solid(node: &Node, d: &Drawn) -> Rect {
    let only_fill = d.fill.is_some()
        && (node.look.border.is_none() || d.border.is_none())
        && node.look.outline.is_none()
        && node.look.shadow.is_none()
        && !matches!(
            node.content,
            Content::Text { .. }
                | Content::Mask(..)
                | Content::Bitmap(..)
                | Content::Canvas { .. }
                | Content::Field(_)
                | Content::Shape(Shape::Circle)
        );
    if !only_fill {
        return Rect::default();
    }
    let c = node.look.corners;
    let r = d.rect;
    let rows = Rect::from_edges(
        r.origin.x,
        r.origin.y + i32::from(c.top_left.max(c.top_right)),
        r.right(),
        r.bottom() - i32::from(c.bottom_left.max(c.bottom_right)),
    );
    rows.intersection(&d.clip).unwrap_or_default()
}

/// Whether `outer` holds all of `inner`.
fn holds(outer: Rect, inner: Rect) -> bool {
    outer.intersection(&inner) == Some(inner)
}

/// What is left of `r` outside `hole`, in at most four rectangles,
/// appended to `out`.
fn subtract(r: Rect, hole: Rect, out: &mut Vec<Rect>) {
    let Some(cut) = r.intersection(&hole) else {
        if !r.is_empty() {
            out.push(r);
        }
        return;
    };
    let (x0, y0, x1, y1) = (r.origin.x, r.origin.y, r.right(), r.bottom());
    let (cx0, cy0, cx1, cy1) = (cut.origin.x, cut.origin.y, cut.right(), cut.bottom());
    let pieces = [
        Rect::from_edges(x0, y0, x1, cy0),
        Rect::from_edges(x0, cy1, x1, y1),
        Rect::from_edges(x0, cy0, cx0, cy1),
        Rect::from_edges(cx1, cy0, x1, cy1),
    ];
    out.extend(pieces.into_iter().filter(|p| !p.is_empty()));
}

/// What changed between `old` and `new`: rectangles to paint again,
/// merged to at most a few.
pub(crate) fn damage(old: &[Item], new: &[Item], out: &mut Vec<Rect>) {
    out.clear();
    changes(old, new, out);
    merge(out);
}

/// Room for [`damage_shifted`] to work in, kept from frame to frame rather
/// than allocated each one.
#[derive(Default)]
pub(crate) struct ShiftRoom {
    moved: Vec<Item>,
    shown: Vec<Item>,
    pieces: Vec<Rect>,
}

/// What changed between `old` and `new`, as [`damage`] works it out, where
/// `shifts` moved pixels within their views since `old` was painted: each
/// view's pixels hold `old` moved by its shift, everything else `old` as
/// it was.
///
/// `changed` is where moving the pixels changed them: within each view,
/// what `old` drew there, before and after the move, but what is the same
/// anywhere in it.
pub(crate) fn damage_shifted(
    old: &[Item],
    new: &[Item],
    shifts: &[Shift],
    room: &mut ShiftRoom,
    out: &mut Vec<Rect>,
    changed: &mut Vec<Rect>,
) {
    let ShiftRoom {
        moved,
        shown,
        pieces,
    } = room;
    out.clear();
    changed.clear();
    // Outside what the moves filled, nothing moved: what changed, as it
    // is. That holds what each left behind it, which it did not touch.
    changes(old, new, out);
    for shift in shifts {
        let Some(kept) = shift.kept() else {
            continue;
        };
        pieces.clear();
        for r in out.drain(..) {
            subtract(r, kept, pieces);
        }
        core::mem::swap(out, pieces);
    }
    for shift in shifts {
        let Some(kept) = shift.kept() else {
            continue;
        };
        // Within what it filled: `old` as the moved pixels hold it, each
        // item moved with them but one that is the same anywhere in the
        // view, against `new`, both cut to what it filled.
        moved.clear();
        for item in old {
            let carried = !holds(item.solid, shift.view);
            if carried {
                changed.extend(item.bounds.intersection(&kept));
                changed.extend(item.bounds.offset(shift.by).intersection(&kept));
            }
            let (bounds, at) = if carried {
                (item.bounds.offset(shift.by), item.at + shift.by)
            } else {
                (item.bounds, item.at)
            };
            let Some(bounds) = bounds.intersection(&kept) else {
                continue;
            };
            // What a canvas moved shows is not known: painted again.
            if carried && !item.movable {
                out.push(bounds);
                continue;
            }
            moved.push(Item {
                bounds,
                at,
                ..*item
            });
        }
        shown.clear();
        shown.extend(new.iter().filter_map(|item| {
            let bounds = item.bounds.intersection(&kept)?;
            Some(Item { bounds, ..*item })
        }));
        changes(moved, shown, out);
    }
    merge(out);
}

/// What changed between `old` and `new`, unmerged, after what `out`
/// holds.
fn changes(old: &[Item], new: &[Item], out: &mut Vec<Rect>) {
    let differ = |o: &Item, n: &Item| o.bounds != n.bounds || o.hash != n.hash || o.at != n.at;
    // The same items in the same order, the usual case: pairs by place.
    if old.len() == new.len() && old.iter().zip(new).all(|(o, n)| o.id == n.id) {
        for (o, n) in old.iter().zip(new) {
            if differ(o, n) {
                out.push(o.bounds);
                out.push(n.bounds);
            }
        }
        return;
    }
    // Each list's indices, by identity, then by place.
    let by_id = |items: &[Item]| {
        let mut sorted: Vec<u64> = (0..items.len() as u32)
            .map(|i| sort::pair(items[i as usize].id, i))
            .collect();
        sort::sort(&mut sorted);
        sorted
            .into_iter()
            .map(|key| sort::unpair(key).1)
            .collect::<Vec<u32>>()
    };
    let (a, b) = (by_id(old), by_id(new));
    // The items in both, as (old index, new index).
    let mut both: Vec<(u32, u32)> = Vec::new();
    let (mut x, mut y) = (0, 0);
    while x < a.len() || y < b.len() {
        let o = a.get(x).map(|&i| &old[i as usize]);
        let n = b.get(y).map(|&i| &new[i as usize]);
        match (o, n) {
            (Some(o), Some(n)) if o.id == n.id => {
                if differ(o, n) {
                    out.push(o.bounds);
                    out.push(n.bounds);
                }
                both.push((a[x], b[y]));
                x += 1;
                y += 1;
            }
            (Some(o), Some(n)) if o.id < n.id => {
                out.push(o.bounds);
                x += 1;
            }
            (Some(o), None) => {
                out.push(o.bounds);
                x += 1;
            }
            (_, Some(n)) => {
                out.push(n.bounds);
                y += 1;
            }
            (None, None) => break,
        }
    }
    reordered(old, new, &mut both, out);
}

/// Where two items in both lists swapped places in paint order and overlap,
/// what each covers of the other, before and after. `both` holds their
/// indices in each, (old, new).
fn reordered(old: &[Item], new: &[Item], both: &mut Vec<(u32, u32)>, out: &mut Vec<Rect>) {
    // In new paint order. New indices are unique, so they place themselves.
    let mut old_of = alloc::vec![u32::MAX; new.len()];
    for &(o, n) in both.iter() {
        old_of[n as usize] = o;
    }
    both.clear();
    both.extend((0..new.len() as u32).filter_map(|n| {
        let o = old_of[n as usize];
        (o != u32::MAX).then_some((o, n))
    }));
    // Painted in the order they were: nothing to compare, the usual case.
    if both.windows(2).all(|w| w[0].0 < w[1].0) {
        return;
    }
    for (j, &(oj, nj)) in both.iter().enumerate() {
        for &(oi, ni) in &both[..j] {
            if oi < oj {
                continue;
            }
            // `i` was over `j`, and is now under it.
            let pairs = [
                (old[oi as usize].bounds, old[oj as usize].bounds),
                (new[ni as usize].bounds, new[nj as usize].bounds),
            ];
            for (p, q) in pairs {
                if let Some(overlap) = p.intersection(&q) {
                    out.push(overlap);
                }
            }
        }
    }
}

/// Merges rectangles that overlap, then the pair whose union adds least,
/// until at most [`MOST_DAMAGE`] are left, none overlapping.
///
/// So many that pairing them would cost more than painting their bounds
/// (a scroll moving every row) become their bounds at once.
pub(crate) fn merge(rects: &mut Vec<Rect>) {
    /// Beyond this many, the pairing's cost grows faster than a frame.
    const MOST_TO_PAIR: usize = 64;
    rects.retain(|r| !r.is_empty());
    if rects.len() > MOST_TO_PAIR {
        let bounds = rects.iter().skip(1).fold(rects[0], |b, r| b.union(r));
        rects.clear();
        rects.push(bounds);
        return;
    }
    let area = |r: &Rect| u64::from(r.size.width) * u64::from(r.size.height);
    loop {
        // Any two that overlap become one.
        let overlapping = (0..rects.len()).find_map(|i| {
            (i + 1..rects.len())
                .find(|&j| rects[i].intersection(&rects[j]).is_some())
                .map(|j| (i, j))
        });
        // Else, while too many, the two whose union adds least.
        let pair = overlapping.or_else(|| {
            (rects.len() > MOST_DAMAGE).then(|| {
                let mut best = (u64::MAX, 0, 1);
                for i in 0..rects.len() {
                    for j in i + 1..rects.len() {
                        let union = area(&rects[i].union(&rects[j]));
                        let cost = union - area(&rects[i]) - area(&rects[j]);
                        if cost < best.0 {
                            best = (cost, i, j);
                        }
                    }
                }
                (best.1, best.2)
            })
        });
        let Some((i, j)) = pair else {
            return;
        };
        rects[i] = rects[i].union(&rects[j]);
        rects.swap_remove(j);
    }
}

/// Pixels kept of a layer that closed, as a paint blends them in.
#[derive(Clone, Copy)]
pub(crate) struct Fading<'a> {
    /// Rows top to bottom, over `rect`.
    pub pixels: &'a [u8],
    pub rect: Rect,
    /// How much of them shows.
    pub alpha: u8,
    /// The item they lie beneath, or the number of items, over them all.
    pub at: usize,
}

/// Paints `items` within `damage` into `frame`, over `background`; with
/// none, over what `frame` holds. A `ghost` is blended in beneath the item
/// it names.
#[allow(clippy::too_many_arguments)]
pub(crate) fn paint(
    nodes: &[Node],
    layout: &Layout,
    drawn: &[Drawn],
    items: &[Item],
    damage: &[Rect],
    background: Option<Rgb565>,
    ghost: Option<Fading<'_>>,
    state: *const (),
    frame: &mut Framebuffer<'_>,
) {
    let mut painter = frame.painter();
    for &area in damage {
        let mut p = painter.clip_to(area);
        let clip = p.clip();
        // Under an item that fills the area's width, only what it leaves
        // open shows: the least of any, the last item among equals.
        let open_area = |open: &Open| -> u32 {
            open.iter()
                .flatten()
                .map(|part| part.size.width * part.size.height)
                .sum()
        };
        let mut cover: Option<(usize, Open)> = None;
        for (k, item) in items.iter().enumerate().rev() {
            let i = item.node as usize;
            let Some(open) = covers(&nodes[i], &drawn[i], clip) else {
                continue;
            };
            if cover.is_none_or(|(_, best)| open_area(&open) < open_area(&best)) {
                cover = Some((k, open));
            }
        }
        let (from, open) = cover.unwrap_or((0, [Some(clip), None, None, None, None, None]));
        // Beneath the cover, the ghost shows only where it leaves open.
        let under = ghost.filter(|g| g.at < from);
        for part in open.into_iter().flatten() {
            let mut p = p.clip_to(part);
            if let Some(background) = background {
                p.fill(part, Corners::NONE, background);
            }
            layers(
                nodes, layout, drawn, items, 0, from, under, part, state, &mut p,
            );
        }
        let over = ghost.filter(|g| g.at >= from);
        let end = items.len();
        layers(
            nodes, layout, drawn, items, from, end, over, clip, state, &mut p,
        );
    }
}

/// Paints `items[from..end]` within `area`, in order, with `ghost`, which
/// lies among them, blended in beneath the item it names.
#[allow(clippy::too_many_arguments)]
fn layers(
    nodes: &[Node],
    layout: &Layout,
    drawn: &[Drawn],
    items: &[Item],
    from: usize,
    end: usize,
    ghost: Option<Fading<'_>>,
    area: Rect,
    state: *const (),
    p: &mut Painter<'_>,
) {
    let at = ghost.map_or(end, |g| g.at);
    layer(nodes, layout, drawn, &items[from..at], area, state, p);
    if let Some(g) = ghost {
        p.blend_rows(g.rect, g.pixels, g.alpha);
    }
    layer(nodes, layout, drawn, &items[at..end], area, state, p);
}

/// Paints `items` within `area`, in order.
fn layer(
    nodes: &[Node],
    layout: &Layout,
    drawn: &[Drawn],
    items: &[Item],
    area: Rect,
    state: *const (),
    p: &mut Painter<'_>,
) {
    for item in items {
        if item.bounds.intersection(&area).is_none() {
            continue;
        }
        let i = item.node as usize;
        let d = &drawn[i];
        let Some(clip) = d.clip.intersection(&area) else {
            continue;
        };
        let mut p = p.clip_to(clip);
        let mut p = p.with_opacity(d.opacity);
        node(&nodes[i], &layout.laid[i], &layout.lines, d, state, &mut p);
    }
}

/// Where `node`'s own fill leaves `area` open, if it paints the rest of it
/// opaquely: see [`fills`].
fn covers(node: &Node, d: &Drawn, area: Rect) -> Option<Open> {
    if d.fill.is_none()
        || d.opacity != u8::MAX
        || matches!(node.content, Content::Shape(Shape::Circle))
        || d.clip.intersection(&area) != Some(area)
    {
        return None;
    }
    fills(d.rect, node.look.corners, area)
}

/// If a fill of `rect`, its corners rounded by `corners`, spans `area`'s
/// width, the parts of `area` it may leave open: the rows above and below
/// `rect`, and the rectangles that hold its corners. Every other pixel of
/// `area` is filled.
fn fills(rect: Rect, corners: Corners, area: Rect) -> Option<Open> {
    if rect.origin.x > area.origin.x
        || rect.right() < area.right()
        || rect.intersection(&area).is_none()
    {
        return None;
    }
    let Corners {
        top_left,
        top_right,
        bottom_right,
        bottom_left,
    } = corners;
    let part = |left: i32, top: i32, right: i32, bottom: i32| {
        area.intersection(&Rect::from_edges(left, top, right, bottom))
    };
    let (x0, y0, x1, y1) = (rect.origin.x, rect.origin.y, rect.right(), rect.bottom());
    let (left, right) = (
        x0 + i32::from(top_left.max(bottom_left)),
        x1 - i32::from(top_right.max(bottom_right)),
    );
    let (top, bottom) = (
        y0 + i32::from(top_left.max(top_right)),
        y1 - i32::from(bottom_left.max(bottom_right)),
    );
    let (ax0, ax1) = (area.origin.x, area.right());
    Some([
        part(ax0, area.origin.y, ax1, y0),
        part(ax0, y1, ax1, area.bottom()),
        part(ax0, y0, left, top),
        part(right, y0, ax1, top),
        part(ax0, bottom, left, y1),
        part(right, bottom, ax1, y1),
    ])
}

/// What a fill leaves open of an area: see [`fills`].
type Open = [Option<Rect>; 6];

/// Paints one node.
fn node(
    node: &Node,
    laid: &crate::layout::Laid,
    lines: &[Line],
    d: &Drawn,
    state: *const (),
    p: &mut Painter<'_>,
) {
    let rect = d.rect;
    let corners = node.look.corners;
    let circle = matches!(node.content, Content::Shape(Shape::Circle));
    if let Some(shadow) = node.look.shadow {
        let r = rect.offset(shadow.offset);
        if circle {
            p.fill_circle(r, shadow.color);
        } else {
            p.fill(r, corners, shadow.color);
        }
    }
    if let Some(fill) = d.fill {
        if circle {
            p.fill_circle(rect, fill);
        } else {
            p.fill(rect, corners, fill);
        }
    }
    let content = rect.inset(node.padding);
    match node.content {
        Content::Text {
            text,
            lines: _,
            align,
            ..
        } => {
            let (font, size) = laid.font;
            // SAFETY: the frame's text lives until it is rebuilt.
            let text = unsafe { text.get() };
            let mine = &lines[laid.lines.0 as usize..laid.lines.1 as usize];
            textlay::draw(
                text,
                mine,
                laid.wrapped.truncated,
                font,
                size,
                d.color,
                content,
                align,
                p,
            );
        }
        Content::Mask(mask, ink) => {
            let at = image_at(content, mask.size(), ink);
            p.mask(mask, at, d.color);
        }
        Content::Bitmap(bitmap, ink) => {
            let at = image_at(content, bitmap.size(), ink);
            p.bitmap(bitmap, at);
        }
        Content::Canvas { draw, .. } => {
            // Within its own rectangle, which is all its damage covers.
            let mut p = p.clip_to(rect);
            if !p.clip().is_empty() {
                // SAFETY: `state` is the state the frame was built for, and
                // the frame's arena is alive.
                unsafe { draw.call(state, &mut p, rect) };
            }
        }
        Content::Field(f) => {
            let (font, size) = laid.font;
            // SAFETY: as above.
            let text = unsafe { f.text.get() };
            let editing = laid.field.caret.is_some();
            match f.placeholder {
                Some((placeholder, color)) if text.is_empty() && !editing => {
                    // SAFETY: as above.
                    let placeholder = unsafe { placeholder.get() };
                    let (line, area) = placeholder_line(placeholder, &f, content, &laid.field);
                    textlay::draw(
                        placeholder,
                        &[line],
                        false,
                        font,
                        size,
                        color,
                        area,
                        crate::TextAlign::Left,
                        p,
                    );
                }
                _ => {
                    let mine = &lines[laid.lines.0 as usize..laid.lines.1 as usize];
                    let setting = field_setting(&f, font, size, content.size.width);
                    let bar = f
                        .scroll_bar
                        .unwrap_or((d.border.unwrap_or(d.color), d.color));
                    field::draw(
                        text,
                        mine,
                        &laid.field,
                        setting,
                        d.color,
                        f.caret.unwrap_or(d.color),
                        bar,
                        content,
                        p,
                    );
                }
            }
        }
        _ => {}
    }
    if let (Some((width, _)), Some(color)) = (node.look.border, d.border) {
        if circle {
            p.stroke_circle(rect, width, color);
        } else {
            p.stroke(rect, corners, width, color);
        }
    }
    if let Some((width, gap, color)) = node.look.outline {
        let out = width + gap;
        let r = rect.outset(Insets::all(out));
        let grow = |c: u16| c.saturating_add(u16::try_from(out).unwrap_or(u16::MAX));
        let corners = Corners {
            top_left: grow(corners.top_left),
            top_right: grow(corners.top_right),
            bottom_right: grow(corners.bottom_right),
            bottom_left: grow(corners.bottom_left),
        };
        p.stroke(r, corners, width, color);
    }
}

/// Where an image `size` large is drawn in `rect`: centered, or, with
/// `ink`, its counted columns centered across and the rest spilling.
fn image_at(rect: Rect, size: Size, ink: Option<Ink>) -> Point {
    let at = centered(rect, size);
    match ink {
        Some(Ink { left, width }) => {
            let dx = (i64::from(rect.size.width) - i64::from(width)) / 2;
            Point::new(rect.origin.x + dx as i32 - i32::from(left), at.y)
        }
        None => at,
    }
}

/// Where something `size` big sits centered in `rect`, halving toward zero.
fn centered(rect: Rect, size: Size) -> Point {
    let dx = (i64::from(rect.size.width) - i64::from(size.width)) / 2;
    let dy = (i64::from(rect.size.height) - i64::from(size.height)) / 2;
    Point::new(rect.origin.x + dx as i32, rect.origin.y + dy as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect::new(Point::new(x, y), Size::new(w, h))
    }

    fn item(id: u32, bounds: Rect, hash: u64) -> Item {
        Item {
            node: 0,
            id,
            bounds,
            at: bounds.origin,
            solid: Rect::default(),
            hash,
            movable: true,
        }
    }

    /// Every pixel `fills` does not leave open, a rounded fill paints in
    /// its own color, so what is under it may go unpainted. Checked over
    /// single pixels, single rows, single columns, and the whole rectangle.
    #[test]
    fn fills_leaves_open_only_unpainted_pixels() {
        use embedded_graphics::pixelcolor::raw::RawU16;
        const SIDE: u32 = 24;
        let color = Rgb565::from(RawU16::new(0xf81f));
        let radii = [0, 1, 2, 5, 8, 13, 30];
        for (w, h) in [(20, 20), (20, 7), (6, 18), (1, 1), (3, 9)] {
            let rect = r(2, 2, w, h);
            for &a in &radii {
                for &b in &radii {
                    for corners in [
                        Corners::all(u32::from(a)),
                        Corners {
                            top_left: a,
                            top_right: b,
                            bottom_right: a,
                            bottom_left: b,
                        },
                        Corners {
                            top_left: a,
                            top_right: a,
                            bottom_right: b,
                            bottom_left: b,
                        },
                    ] {
                        let mut bytes = [0u8; (SIDE * SIDE * 2) as usize];
                        let mut frame = Framebuffer::new(&mut bytes, SIDE, SIDE).unwrap();
                        frame.painter().fill(rect, corners, color);
                        let pixels = (0..SIDE as i32)
                            .flat_map(|y| (0..SIDE as i32).map(move |x| r(x, y, 1, 1)));
                        let rows = (0..SIDE as i32).map(|y| r(rect.origin.x, y, w, 1));
                        let columns = (0..SIDE as i32).map(|x| r(x, rect.origin.y, 1, h));
                        // Bands around the fill, taller than it or not.
                        let bands = (rect.origin.y - 2..=rect.origin.y + 2).flat_map(|y| {
                            (1..=SIDE - y as u32).map(move |tall| r(rect.origin.x, y, w, tall))
                        });
                        let inner = (0..SIDE as i32).map(|y| r(rect.origin.x + 4, y, 2, 6));
                        let areas = pixels
                            .chain(rows)
                            .chain(columns)
                            .chain(bands)
                            .chain(inner)
                            .chain([rect]);
                        for area in areas {
                            let Some(open) = fills(rect, corners, area) else {
                                continue;
                            };
                            for y in area.origin.y..area.bottom() {
                                for x in area.origin.x..area.right() {
                                    let at = Point::new(x, y);
                                    if open.iter().flatten().any(|part| part.contains(at)) {
                                        continue;
                                    }
                                    let i = (y as usize * SIDE as usize + x as usize) * 2;
                                    assert_eq!(
                                        [bytes[i], bytes[i + 1]],
                                        0xf81fu16.to_be_bytes(),
                                        "{rect:?} {corners:?} {area:?} at {x},{y}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn unchanged_items_do_no_damage() {
        let a = [item(1, r(0, 0, 10, 10), 5), item(2, r(0, 20, 10, 10), 6)];
        let mut out = Vec::new();
        damage(&a, &a, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn changed_moved_and_gone_items() {
        let old = [item(1, r(0, 0, 10, 10), 5), item(2, r(0, 20, 10, 10), 6)];
        let new = [item(1, r(0, 0, 10, 10), 9), item(3, r(50, 50, 5, 5), 1)];
        let mut out = Vec::new();
        damage(&old, &new, &mut out);
        out.sort_by_key(|r| (r.origin.y, r.origin.x));
        assert_eq!(out, [r(0, 0, 10, 10), r(0, 20, 10, 10), r(50, 50, 5, 5)]);
    }

    #[test]
    fn merges_to_a_few() {
        let mut rects: Vec<Rect> = (0..20).map(|i| r(0, i * 20, 10, 10)).collect();
        merge(&mut rects);
        assert!(rects.len() <= MOST_DAMAGE);
        let total = rects.iter().fold(Rect::default(), |a, b| a.union(b));
        assert_eq!(total, r(0, 0, 10, 390));
        for (i, a) in rects.iter().enumerate() {
            for b in &rects[i + 1..] {
                assert!(a.intersection(b).is_none(), "{a:?} overlaps {b:?}");
            }
        }
    }

    #[test]
    fn very_many_become_their_bounds() {
        let mut rects: Vec<Rect> = (0..200).map(|i| r(i, i * 2, 3, 1)).collect();
        merge(&mut rects);
        assert_eq!(rects, [r(0, 0, 202, 399)]);
    }
}
