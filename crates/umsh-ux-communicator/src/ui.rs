//! The conversation, the one screen Buoyant still draws, as Buoyant views
//! over [`State`].
//!
//! Views own what they draw: Buoyant keeps the previous frame's render tree
//! to animate from, so nothing in it may borrow the state that changed.

use crate::typeface::Typeface;
use buoyant::animation::Animation;
use buoyant::match_view;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use crate::model::State;
use crate::nav::Screen;
use crate::theme;

mod avatar;
mod conversation;
mod typing;

pub use crate::view::level_steps;
pub use typing::{picker_geometry, picker_spot};

/// Buoyant's avatar, to test the engine's against.
#[cfg(test)]
pub(crate) use avatar::view as avatar_view;
/// Where a glance lies, and the picker's parts, which the engine draws:
/// shared with [`picker_spot`], which finds what a touch is on.
pub(crate) use typing::{
    CARD_TOP, GLANCE_HEIGHT, GRID_INSET, PICKER_INSET, TABS_GAP, card_top, cell, cell_width,
    glance_top, grid_width, over_conversation, picker_height, rows_height, tabs_height,
};

/// How the character picker fades in and out.
pub(crate) const PICKER_MOTION: Animation =
    Animation::ease_out(core::time::Duration::from_millis(200));

/// How a menu or confirmation card fades in and out, as Buoyant's popover
/// did.
pub(crate) const POPOVER_MOTION: Animation =
    Animation::ease_out(core::time::Duration::from_millis(300));

/// The body of the screen `state` shows while unlocked, below the room it
/// leaves for the strip. The engine draws the strip, the lock screen in
/// the body's place, and whatever lies over the screen ([`crate::dual`]).
///
/// The body is inset by the strip's room rather than stacked below it: a
/// stack lays each child out several times to learn how flexible it is,
/// and on the device layout is the larger part of a frame.
#[must_use]
pub fn root_view(state: &State) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    match_view!(state.screen(), {
        Screen::Conversation { chat, .. } => conversation::view(state, *chat),
        // Every other screen is the engine's.
        _ => EmptyView,
    })
    .padding(Edges::Top, m.strip)
    .flex_infinite_width(HorizontalAlignment::Leading)
    .flex_infinite_height(VerticalAlignment::Top)
    .background_color(theme::BACKGROUND, Rectangle)
}

/// One line of text, cut short with an ellipsis when it does not fit, and
/// owned so the view borrows nothing.
fn label<const N: usize>(
    s: &str,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
) -> impl View<Rgb565, State> + use<N> {
    let mut owned: heapless::String<N> = heapless::String::new();
    _ = owned.push_str(umsh_grapheme::cut(s, N));
    line(owned, face, size, color)
}

/// One line of `text`, which the view holds as it is given: shared text
/// is shown without being copied.
fn line<T: AsRef<str> + Clone, C>(
    text: T,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
) -> impl View<Rgb565, C> + use<T, C> {
    Text::new(text, face)
        .with_font_size(size)
        .with_line_limit(1)
        .foreground_color(color)
}

/// How wide `text` is set in `face` at `size`, in pixels.
fn advance(text: &str, face: &'static Typeface, size: u32) -> u32 {
    let glyphs = face.face(size);
    text.chars()
        .map(|c| glyphs.glyph(c).map_or(0, |g| u32::from(g.advance)))
        .sum()
}
