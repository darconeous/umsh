//! An avatar as the engine draws it, from its [`AvatarStyle`]: the tinted
//! outline with the lettering centered over it, set as `ui/avatar.rs` sets
//! it for Buoyant ([`AvatarStyle::letters`]).

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Mask, Node, Ui};

use crate::avatar::{AvatarStyle, Letters, Outline, PeerShape};

/// The outlines, as the engine's masks over the bytes of
/// [`crate::avatar`]'s.
mod shape {
    use umsh_embedded_gui::Mask;

    include!(concat!(env!("OUT_DIR"), "/shape_masks.rs"));
}

/// `style`, `size` pixels across. A triangle or hexagon is wider than that
/// and spills evenly over both sides; only `size` counts in layout. A size
/// with no outline drawn for it shows the lettering alone, as Buoyant's
/// does.
pub(crate) fn view<'a, S>(
    ui: &'a mut Ui<S>,
    style: &AvatarStyle,
    size: u32,
) -> Node<'a, S, kind::Stack> {
    let letters = style.letters(size);
    let mask = mask(style.outline, size);
    // Buoyant centers the lines on each other, then them on the outline,
    // then that on the avatar, halving toward zero at each step; a line is
    // moved across by what that adds to centering it on the avatar at once.
    let widths = letters.lines.map(|line| advance(&letters, line));
    let lines = widths[0].max(widths[1]);
    let whole = mask.map_or(0, |mask| mask.size().width).max(lines);
    ui.stack(|ui| {
        if let Some(mask) = mask {
            let width = mask.size().width;
            ui.mask(mask)
                .color(style.fill)
                .ink((width - size) / 2, size);
        }
        for ((line, down), width) in letters.lines.into_iter().zip(letters.down).zip(widths) {
            if !line.is_empty() {
                let across =
                    centered(size, whole) + centered(whole, lines) + centered(lines, width)
                        - centered(size, width);
                ui.text(line)
                    .font(letters.face, letters.size)
                    .color(style.text)
                    .offset(Point::new(across, down));
            }
        }
    })
    .size(size, size)
}

/// How wide `line` is set as `letters` are.
fn advance(letters: &Letters<'_>, line: &str) -> u32 {
    umsh_grapheme::clusters(line)
        .map(|cluster| umsh_embedded_gui::Font::advance(letters.face, cluster, letters.size))
        .sum()
}

/// Where something `content` wide starts, centered in `room`: halved
/// toward zero, as Buoyant and the engine both center.
fn centered(room: u32, content: u32) -> i32 {
    ((i64::from(room) - i64::from(content)) / 2) as i32
}

/// The mask for `outline` at `size` pixels, or `None` when that size was
/// not rasterized: [`Outline::mask`]'s, for the engine.
#[must_use]
pub(crate) fn mask(outline: Outline, size: u32) -> Option<&'static Mask> {
    use shape::*;
    Some(match (outline, size) {
        (Outline::Peer(PeerShape::Circle), 26) => &CIRCLE_26,
        (Outline::Peer(PeerShape::Circle), 28) => &CIRCLE_28,
        (Outline::Peer(PeerShape::Circle), 30) => &CIRCLE_30,
        (Outline::Peer(PeerShape::Circle), 34) => &CIRCLE_34,
        (Outline::Peer(PeerShape::Circle), 44) => &CIRCLE_44,
        (Outline::Peer(PeerShape::Triangle), 26) => &TRIANGLE_26,
        (Outline::Peer(PeerShape::Triangle), 28) => &TRIANGLE_28,
        (Outline::Peer(PeerShape::Triangle), 30) => &TRIANGLE_30,
        (Outline::Peer(PeerShape::Triangle), 34) => &TRIANGLE_34,
        (Outline::Peer(PeerShape::Triangle), 44) => &TRIANGLE_44,
        (Outline::Peer(PeerShape::Hexagon), 26) => &HEXAGON_26,
        (Outline::Peer(PeerShape::Hexagon), 28) => &HEXAGON_28,
        (Outline::Peer(PeerShape::Hexagon), 30) => &HEXAGON_30,
        (Outline::Peer(PeerShape::Hexagon), 34) => &HEXAGON_34,
        (Outline::Peer(PeerShape::Hexagon), 44) => &HEXAGON_44,
        (Outline::Channel, 26) => &SQUARE_26,
        (Outline::Channel, 28) => &SQUARE_28,
        (Outline::Channel, 30) => &SQUARE_30,
        (Outline::Channel, 34) => &SQUARE_34,
        (Outline::Channel, 44) => &SQUARE_44,
        _ => return None,
    })
}

#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::cell::RefCell;

    use super::*;
    use crate::board::Board;
    use crate::model::State;
    use crate::view::compare;

    std::thread_local! {
        /// The avatar drawn, its size, and its top left corner.
        static CASE: RefCell<(AvatarStyle, u32, u32, u32)> =
            RefCell::new((AvatarStyle::repeater_hint("Ab"), 26, 0, 0));
    }

    fn ours_root(_: &State, ui: &mut crate::view::Ui) {
        let (style, size, x, y) = CASE.with(|case| case.borrow().clone());
        view(ui, &style, size)
            .margin_left(x)
            .margin_top(y)
            .align(umsh_embedded_gui::prelude::Alignment::TOP_LEFT);
    }

    /// The outline is drawn in its fill.
    #[test]
    fn an_avatar_is_drawn() {
        let board = &Board::PAGER;
        let style = AvatarStyle::channel(None, "Trail Crew", [203, 24, 112]);
        let fill = embedded_graphics::pixelcolor::raw::RawU16::from(style.fill);
        let fill = embedded_graphics::pixelcolor::raw::RawData::into_inner(fill);
        CASE.with(|case| *case.borrow_mut() = (style, 34, 10, 40));
        let ours = compare::engine(compare::state(board, |_| {}), Some(ours_root));
        let w = board.metrics.width as usize;
        assert_eq!(ours[(40 + 17) * w + 10 + 3], fill);
    }
}
