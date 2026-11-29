//! What goes over a message: when the conversation picked up again after a
//! lull, and who sent it, over the first of a run of a member's messages.
//! And what goes with it besides its bubble: what stands in its place when
//! it is not there, or the line about it and the dots of its parts.

use umsh_embedded_gui::prelude::*;

use super::super::{Ui, line};
use super::SIDE;
use super::bubble::{BUBBLE_PAD_Y, body_line, tail_corners};
use crate::board::Metrics;
use crate::message_text::{Caption, Stamp, StandIn, clock_text, day_label};
use crate::model::Parts;
use crate::{font, theme};

/// A line about the messages: a day separator, a message's delivery, the
/// dots of its parts, or what stands in its place.
pub(super) const STATUS_LINE: u32 = 21;
/// How far the message after a separator stands below it.
const GAP_SEPARATOR: u32 = 6;
pub(super) const SENDER_LINE: u32 = 18;
/// The width of the bubble that holds a message's place while it comes
/// again, and of a missing one's.
pub(super) const COMING_WIDTH: u32 = 62;
/// The most parts a message shows dots for.
const PART_DOTS: u8 = 16;

/// A message's head: the day and time over it, centered, when it follows a
/// lull; its sender's name, set in from its side as its bubble is.
#[inline(never)]
pub(super) fn head(
    ui: &mut Ui,
    m: &'static Metrics,
    stamp: Option<&Stamp>,
    sender: Option<&str>,
    lead: u32,
) {
    if let Some(stamp) = stamp {
        separator(ui, m, stamp);
    }
    if let Some(name) = sender {
        line(ui, name, &font::BOLD, m.small, theme::TEXT_SECONDARY)
            .height(SENDER_LINE)
            .margin_left(lead + 4)
            .align(Alignment::LEFT);
    }
}

/// When the conversation picked up again: the day, then the time.
#[inline(never)]
fn separator(ui: &mut Ui, m: &'static Metrics, stamp: &Stamp) {
    ui.row(|ui| {
        ui.text(day_label(stamp))
            .font(&font::BOLD, m.small)
            .color(theme::TEXT_TERTIARY);
        ui.text(clock_text(stamp))
            .font(&font::REGULAR, m.small)
            .color(theme::TEXT_TERTIARY);
    })
    .gap(4)
    .height(STATUS_LINE)
    .margin_bottom(GAP_SEPARATOR)
    .align(Alignment::CENTER);
}

/// What goes with a message besides its bubble.
pub(super) enum Notes {
    /// It is not there, and this stands in its place.
    StandIn(StandIn),
    /// The line about it, and the dots of its parts while it arrives in
    /// parts.
    Below {
        caption: Option<Caption>,
        parts: Option<Parts>,
    },
}

/// A message's notes, set `lead` in from its side's edge of the screen as
/// its bubble is. The column holding them keeps each to the message's side.
#[inline(never)]
pub(super) fn notes(ui: &mut Ui, m: &'static Metrics, notes: &Notes, outbound: bool, lead: u32) {
    match notes {
        Notes::StandIn(StandIn::Coming) => coming(ui, m, outbound, lead),
        Notes::StandIn(StandIn::Gone(said)) => gone(ui, m, said, lead),
        Notes::Below { caption, parts } => {
            if let Some(caption) = caption {
                caption_line(ui, m, caption, lead);
            }
            if let Some(parts) = parts {
                part_dots(ui, *parts, lead);
            }
        }
    }
}

/// A message on its way again: dots in an empty bubble. Not focusable.
#[inline(never)]
fn coming(ui: &mut Ui, m: &'static Metrics, outbound: bool, lead: u32) {
    ui.stack(|ui| {
        ui.row(|ui| {
            for color in [theme::TEXT_SECONDARY, theme::TEXT_TERTIARY, theme::GAP_DOT] {
                ui.circle().fill(color).size(8, 8);
            }
        })
        .gap(6);
    })
    .size(COMING_WIDTH, body_line(m) + 2 * BUBBLE_PAD_Y)
    .fill(if outbound {
        theme::OUTBOUND
    } else {
        theme::INBOUND
    })
    .radius(tail_corners(outbound))
    .margin_left(lead)
    .margin_right(SIDE);
}

/// A message no longer there: a line saying so.
#[inline(never)]
fn gone(ui: &mut Ui, m: &'static Metrics, said: &'static str, lead: u32) {
    line(ui, said, &font::REGULAR, m.secondary, theme::TEXT_TERTIARY)
        .height(STATUS_LINE)
        .pad_x(4)
        .margin_left(lead)
        .margin_right(SIDE);
}

/// The line under a message: that it was changed or came late, and how its
/// delivery went.
#[inline(never)]
fn caption_line(ui: &mut Ui, m: &'static Metrics, caption: &Caption, lead: u32) {
    line(ui, caption.text(), &font::SEMIBOLD, m.small, caption.color)
        .height(STATUS_LINE)
        .margin_left(lead + 4)
        .margin_right(SIDE);
}

/// A dot for each part of a message arriving in parts: filled once it
/// came, hollow while it is awaited, amber when it will not come.
#[inline(never)]
fn part_dots(ui: &mut Ui, parts: Parts, lead: u32) {
    ui.row(|ui| {
        for i in 0..parts.count.min(PART_DOTS) {
            let bit = 1u16 << i;
            if parts.lost & bit != 0 {
                hollow_dot(ui, theme::AMBER);
            } else if parts.received & bit != 0 {
                ui.circle().fill(theme::TEXT_SECONDARY).size(9, 9);
            } else {
                hollow_dot(ui, theme::TEXT_TERTIARY);
            }
        }
    })
    .gap(4)
    .height(STATUS_LINE)
    .margin_left(lead + 2);
}

/// A part's dot, hollow: a ring a pixel smaller than a filled one, in its
/// place.
fn hollow_dot(ui: &mut Ui, color: Rgb565) {
    ui.circle().border(2, color).size(8, 8).margin_right(1);
}
