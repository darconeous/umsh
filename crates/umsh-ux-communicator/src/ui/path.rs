//! The pieces of a path between this device and a saved peer that the
//! route editor draws: this device, the peer, and the rail joining them,
//! and the signal bars.

use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;
use heapless::String;

use super::details::{AVATAR, INSET, NAME_X};
use super::line;
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::{font, icon, theme};

/// A node's row: an action row with its margins.
pub(super) const NODE: u32 = 36;
/// The rail, down the middle of the avatars.
const RAIL: u32 = 2;
const RAIL_X: u32 = INSET + AVATAR / 2 - RAIL / 2;
/// The dashes of the rail where a route may flood.
const DASH: u32 = 3;

/// This device's row. Built each time it is drawn, as every row is.
pub(super) fn you_look(m: &&'static Metrics) -> impl View<Rgb565, ()> + use<> {
    node_row(
        Image::new(&icon::HANDHELD_26)
            .as_template()
            .foreground_color(theme::TEXT_SECONDARY),
        line("You", &font::REGULAR, m.body, theme::TEXT_SECONDARY),
        false,
        true,
    )
}

/// The peer's row. Built each time it is drawn, as every row is.
pub(super) fn end_look(
    (avatar, name, dim, flooding, m): &(AvatarStyle, String<32>, bool, bool, &'static Metrics),
) -> impl View<Rgb565, ()> + use<> {
    let color = if *dim {
        theme::TEXT_TERTIARY
    } else {
        theme::TEXT
    };
    node_row_on(
        super::avatar::view(avatar, AVATAR),
        line(name.clone(), &font::REGULAR, m.body, color),
        halves(NODE, Half::flood(*flooding), Half::Off),
    )
}

/// A row for a node no press goes to: `mark` on the rail, `text` after it,
/// and the rail on toward the rows `above` and `below`.
fn node_row<C, M: View<Rgb565, C>, T: View<Rgb565, C>>(
    mark: M,
    text: T,
    above: bool,
    below: bool,
) -> impl View<Rgb565, C> + use<C, M, T> {
    node_row_on(mark, text, rail(NODE, above, below))
}

/// A row as [`node_row`] draws it, on `rail`.
fn node_row_on<C, M: View<Rgb565, C>, T: View<Rgb565, C>, R: View<Rgb565, C>>(
    mark: M,
    text: T,
    rail: R,
) -> impl View<Rgb565, C> + use<C, M, T, R> {
    text.padding(Edges::Leading, NAME_X)
        .flex_infinite_width(HorizontalAlignment::Leading)
        .frame()
        .with_height(NODE)
        .overlay(
            Alignment::Leading,
            mark.frame()
                .with_width(AVATAR)
                .padding(Edges::Leading, INSET),
        )
        .background(Alignment::Leading, rail)
}

/// The rail through a row `height` tall: from its top when it joins a row
/// `above`, to its bottom when it joins one `below`.
pub(super) fn rail<C>(height: u32, above: bool, below: bool) -> impl View<Rgb565, C> + use<C> {
    let half = |on: bool| {
        Rectangle
            .foreground_color(if on { theme::RAIL } else { theme::BACKGROUND })
            .frame_sized(RAIL, height / 2)
    };
    VStack::new((half(above), half(below)))
        .with_spacing(0)
        .padding(Edges::Leading, RAIL_X)
}

/// Half of a row's rail.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Half {
    Off,
    On,
    /// Where a route may flood.
    Dashed,
}

impl Half {
    /// Dashed while a route may flood there, else on.
    pub(super) fn flood(flooding: bool) -> Self {
        if flooding { Self::Dashed } else { Self::On }
    }
}

/// The rail through a row `height` tall, its halves `above` and `below`
/// its middle as they say.
pub(super) fn halves<C>(height: u32, above: Half, below: Half) -> impl View<Rgb565, C> + use<C> {
    let half = |half: Half| {
        let dash = || {
            Rectangle
                .foreground_color(theme::RAIL)
                .frame_sized(RAIL, DASH)
        };
        VStack::new((
            (half != Half::Dashed).then(|| {
                Rectangle
                    .foreground_color(if half == Half::On {
                        theme::RAIL
                    } else {
                        theme::BACKGROUND
                    })
                    .frame_sized(RAIL, height / 2)
            }),
            (half == Half::Dashed).then(|| {
                VStack::new((dash(), dash(), dash()))
                    .with_spacing(DASH)
                    .frame()
                    .with_height(height / 2)
            }),
        ))
        .with_spacing(0)
    };
    VStack::new((half(above), half(below)))
        .with_spacing(0)
        .padding(Edges::Leading, RAIL_X)
}

/// The signal bars: each one's width, the space between them, and the
/// shortest one's height and how much taller each next one is.
const BAR: u32 = 3;
const BAR_GAP: u32 = 2;
const BAR_BASE: u32 = 4;
const BAR_STEP: u32 = 3;

/// `lit` of four bars, rising, the lit ones in `color`.
pub(super) fn bars<C>(lit: u8, color: Rgb565) -> impl View<Rgb565, C> + use<C> {
    let bar = move |i: u8| {
        RoundedRectangle::new(1)
            .foreground_color(if i < lit { color } else { theme::TEXT_TERTIARY })
            .frame_sized(BAR, BAR_BASE + u32::from(i) * BAR_STEP)
    };
    HStack::new((bar(0), bar(1), bar(2), bar(3)))
        .with_spacing(BAR_GAP)
        .with_alignment(VerticalAlignment::Bottom)
}
