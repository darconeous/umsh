//! A list row's focused look and its measures, which Nearby and Share
//! contact share. The Peers list itself is the engine's.

use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use crate::theme;

pub(super) const ROW: u32 = 44;
pub(super) const AVATAR: u32 = 34;
/// From the list's leading edge to the text.
pub(super) const TEXT_X: u32 = 51;

/// A row's focused look, under its content: filled, with the accent at its
/// leading edge, as the Chats list's rows are. `width` is the list's.
pub(super) fn focused_row<C, V: View<Rgb565, C>>(
    content: V,
    focused: bool,
    width: u32,
) -> impl View<Rgb565, C> + use<C, V> {
    content
        .hint_background_color(if focused {
            theme::FOCUS
        } else {
            theme::BACKGROUND
        })
        .background(
            Alignment::Center,
            focused.then(|| Rectangle.foreground_color(theme::FOCUS)),
        )
        .overlay(
            Alignment::Leading,
            focused.then(|| {
                Rectangle
                    .foreground_color(theme::ACCENT)
                    .frame_sized(4, ROW)
            }),
        )
        .overlay(
            Alignment::BottomTrailing,
            (!focused).then(|| {
                Rectangle
                    .foreground_color(theme::LINE)
                    .frame_sized(width - TEXT_X, 1)
            }),
        )
}
