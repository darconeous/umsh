//! What goes over a message: when the conversation picked up again after a
//! lull, and who sent it, over the first of a run of a member's messages.

use umsh_embedded_gui::prelude::*;

use super::super::{Ui, line};
use crate::board::Metrics;
use crate::message_text::{Stamp, clock_text, day_label};
use crate::{font, theme};

/// A line about the messages: a day separator.
pub(super) const STATUS_LINE: u32 = 21;
/// How far the message after a separator stands below it.
const GAP_SEPARATOR: u32 = 6;
const SENDER_LINE: u32 = 18;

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
