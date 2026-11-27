//! A message in its bubble, and the message a reply quotes in it.

use umsh_embedded_gui::Sizing;
use umsh_embedded_gui::prelude::*;

use super::super::{Node, Ui, line};
use crate::board::Metrics;
use crate::model::{Direction, Message, Presence, Quote, State};
use crate::{font, theme};

const BUBBLE_PAD_X: u32 = 11;
const BUBBLE_PAD_Y: u32 = 4;
const BUBBLE_RADIUS: u32 = 14;
/// The corner on the sender's side, at the bottom.
const TAIL_RADIUS: u16 = 5;
/// The ring around a bubble whose actions are open: its gap and its line.
pub(super) const RING_GAP: u32 = 4;
const RING_LINE: u32 = 2;

/// The widest a bubble is: three quarters of the screen, and no wider than
/// reads well.
const fn bubble_max(m: &Metrics) -> u32 {
    let share = m.width * 3 / 4;
    if share < 330 { share } else { 330 }
}

/// A line of a bubble's text: 1.2 em.
pub(super) const fn body_line(m: &Metrics) -> u32 {
    m.body * 6 / 5
}

/// A message in its bubble, ringed while its actions are open or it is
/// focused. Mine are in the color that says who can read them: green in an
/// `open` channel, violet when sent under forward secrecy. Its text wraps
/// to fit; a short bubble keeps to its side.
#[inline(never)]
pub(super) fn bubble<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    message: &Message,
    acting_on: bool,
    open: bool,
) -> Node<'a, kind::Button> {
    let id = message.id;
    let outbound = message.direction == Direction::Outbound;
    let missing = message.presence == Presence::Missing;
    let mut corners = Corners::all(BUBBLE_RADIUS);
    let (fill, color) = if outbound {
        corners.bottom_right = TAIL_RADIUS;
        let fill = if open {
            theme::OUTBOUND_OPEN
        } else if message.forward_secret {
            theme::OUTBOUND_SECRET
        } else {
            theme::OUTBOUND
        };
        (fill, Rgb565::new(31, 63, 31))
    } else {
        corners.bottom_left = TAIL_RADIUS;
        (theme::INBOUND, theme::TEXT)
    };
    ui.button(key, |ui, bubble| {
        ui.column(|ui| {
            if let Some(reply) = &message.reply {
                quoted(ui, m, reply, outbound, message.forward_secret);
            }
            ui.text(message.text.as_str());
        })
        .font(&font::REGULAR, m.body)
        .color(color)
        .align_children(Align::Start)
        .pad_x(BUBBLE_PAD_X)
        .pad_y(BUBBLE_PAD_Y)
        .fill(fill)
        .radius(corners)
        .when(acting_on || bubble.focused, |look| {
            look.outline(RING_LINE, RING_GAP, theme::ACCENT)
        });
    })
    .width(Sizing::FIT.at_most(bubble_max(m)))
    // Pressing a message opens its actions, and pressing a missing one asks
    // for it. A tap only selects it.
    .hold_to_press()
    .on_press(move |s: &mut State| {
        if missing {
            s.ask_for_missing(id);
        } else {
            s.open_actions(id);
        }
    })
}

/// The message a bubble answers, over its text.
#[inline(never)]
fn quoted(ui: &mut Ui, m: &'static Metrics, quote: &Quote, outbound: bool, secret: bool) {
    let (bar, name, text) = match (outbound, secret) {
        (true, true) => (
            theme::QUOTE_BAR_SECRET,
            theme::QUOTE_NAME_SECRET,
            theme::QUOTE_TEXT_SECRET,
        ),
        (true, false) => (
            theme::QUOTE_BAR_MINE,
            theme::QUOTE_NAME_MINE,
            theme::QUOTE_TEXT_MINE,
        ),
        (false, _) => (theme::ACCENT, theme::ACCENT, theme::TEXT_SECONDARY),
    };
    ui.row(|ui| {
        ui.rect().fill(bar).radius(2).width(3).fill_height();
        ui.column(|ui| {
            let who = quote.name.as_ref().map_or("You", |n| n.as_str());
            line(ui, who, &font::BOLD, m.small, name);
            line(ui, quote.text.as_str(), &font::REGULAR, m.secondary, text);
        })
        .align_children(Align::Start);
    })
    .gap(7)
    .pad_bottom(3);
}
