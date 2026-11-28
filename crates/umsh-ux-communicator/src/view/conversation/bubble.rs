//! A message in its bubble: the button that holds it, the ring around it,
//! and what it shows, its text under the quote of what it answers, or the
//! card of what it links to.

use umsh_embedded_gui::prelude::*;

use super::super::{Ui, avatar, icon, line};
use super::SIDE;
use crate::board::Metrics;
use crate::model::{self, Direction, Message, Presence, Quote, State};
use crate::{font, theme};

const BUBBLE_PAD_X: u32 = 11;
pub(super) const BUBBLE_PAD_Y: u32 = 4;
const BUBBLE_RADIUS: u32 = 14;
/// The corner on the sender's side, at the bottom.
const TAIL_RADIUS: u16 = 5;
/// The ring around a bubble that is focused or whose actions are open: its
/// gap and its line.
pub(super) const RING_GAP: u32 = 4;
const RING_LINE: u32 = 2;
/// From the screen's edge to a channel's received bubbles, past their
/// senders' avatars.
pub(super) const IN_X: u32 = 42;
/// A reply's quote, at the top of its bubble.
const QUOTED: u32 = 38;
/// A card, and its avatar.
const CARD_WIDTH: u32 = 300;
const CARD_HEIGHT: u32 = 64;
const CARD_AVATAR: u32 = 44;
/// The text of my bubbles.
const WHITE: Rgb565 = Rgb565::new(31, 63, 31);

/// The widest a bubble is: three quarters of the screen, and no wider than
/// reads well.
const fn bubble_max(m: &Metrics) -> u32 {
    let share = m.width * 3 / 4;
    if share < 330 { share } else { 330 }
}

/// The widest a status message is: across the screen, clear of the
/// avatars.
const fn status_max(m: &Metrics) -> u32 {
    m.width - IN_X - SIDE
}

/// A line of a bubble's text: 1.2 em.
pub(super) const fn body_line(m: &Metrics) -> u32 {
    m.body * 6 / 5
}

/// What a bubble draws, apart from what it says: its colors follow from
/// whose it is and who can read it.
#[derive(Clone, Copy)]
struct Look {
    outbound: bool,
    /// In a channel anyone can read, where mine are green.
    open: bool,
    /// Mine, sent under a session with forward secrecy.
    forward_secret: bool,
}

impl Look {
    /// The bubble's fill, and its text's color.
    fn colors(self) -> (Rgb565, Rgb565) {
        if !self.outbound {
            (theme::INBOUND, theme::TEXT)
        } else if self.open {
            (theme::OUTBOUND_OPEN, WHITE)
        } else if self.forward_secret {
            (theme::OUTBOUND_SECRET, WHITE)
        } else {
            (theme::OUTBOUND, WHITE)
        }
    }

    /// Round, but for the bottom corner on the sender's side.
    fn corners(self) -> Corners {
        let mut corners = Corners::all(BUBBLE_RADIUS);
        if self.outbound {
            corners.bottom_right = TAIL_RADIUS;
        } else {
            corners.bottom_left = TAIL_RADIUS;
        }
        corners
    }
}

/// A message in its bubble, set `lead` in from its side's edge of the
/// screen, ringed while it is focused or its actions are open (`acting_on`).
/// Mine are in the color that says who can read them: green in an `open`
/// channel, violet when sent under forward secrecy. Its text wraps to fit;
/// a short bubble keeps to its side.
///
/// The button holds the ring's room around the bubble whether or not it is
/// ringed, so nothing moves as it comes and goes; focus keeps the ring in
/// view out to the middle of its line. What it holds is built in one order always, so each keeps its
/// identity whatever the others do: the bubble, the ring, and the chips of
/// its reactions, over the ring as they are over the bubble.
#[inline(never)]
pub(super) fn bubble(
    ui: &mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    message: &Message,
    acting_on: bool,
    open: bool,
    lead: u32,
) {
    let id = message.id;
    let outbound = message.direction == Direction::Outbound;
    let missing = message.presence == Presence::Missing;
    let widest = if message.status.is_some() {
        status_max(m)
    } else {
        bubble_max(m)
    };
    let look = Look {
        outbound,
        open,
        forward_secret: message.forward_secret,
    };
    // Focus reveals the bubble out to the middle of its ring's line, and
    // the ring's room in full at the corner its chips hang from.
    let mut focus_inset = Insets::all(RING_LINE / 2);
    if !message.reactions.is_empty() {
        focus_inset.top = 0;
        if outbound {
            focus_inset.left = 0;
        } else {
            focus_inset.right = 0;
        }
    }
    ui.button(key, |ui, button| {
        body(ui, m, message, look);
        ring(ui, acting_on || button.focused);
        // The chips of its reactions hang from the ring's corner on the
        // side away from the sender's.
        ui.stack(|_| {}).align(if outbound {
            Alignment::TOP_LEFT
        } else {
            Alignment::TOP_RIGHT
        });
    })
    .padding(Insets::all(RING_GAP))
    .focus_inset(focus_inset)
    .width(Sizing::FIT.at_most(widest + 2 * RING_GAP))
    .margin_left(lead - RING_GAP)
    .margin_right(SIDE - RING_GAP)
    // Pressing a message opens its actions, and pressing a missing one asks
    // for it. A tap only selects it.
    .hold_to_press()
    .on_press(move |s: &mut State| {
        if missing {
            s.ask_for_missing(id);
        } else {
            s.open_actions(id);
        }
    });
}

/// What a bubble shows: its card where its text is only a link, else its
/// text under the quote of what it answers.
#[inline(never)]
fn body(ui: &mut Ui, m: &'static Metrics, message: &Message, look: Look) {
    match &message.card {
        Some(card) => link_card(ui, m, card, look),
        None => text_body(ui, m, message, look),
    }
}

/// A message's text in its bubble, under the quote of what it answers.
#[inline(never)]
fn text_body(ui: &mut Ui, m: &'static Metrics, message: &Message, look: Look) {
    let (fill, color) = look.colors();
    ui.column(|ui| {
        if let Some(reply) = &message.reply {
            quoted(ui, m, reply, look);
        }
        ui.text(message.text.as_str())
            .font(&font::REGULAR, m.body)
            .color(color);
    })
    .align_children(Align::Start)
    .pad_x(BUBBLE_PAD_X)
    .pad_y(BUBBLE_PAD_Y)
    .fill(fill)
    .radius(look.corners());
}

/// The ring around a bubble, as far out as the room the button keeps for
/// it, its corners as round all around: drawn only while `ringed`.
#[inline(never)]
fn ring(ui: &mut Ui, ringed: bool) {
    ui.rect()
        .fill_width()
        .fill_height()
        .radius(BUBBLE_RADIUS + RING_GAP)
        .when(ringed, |ring| ring.border(RING_LINE, theme::ACCENT));
}

/// Whom and what a reply answers, behind a bar, as the quote over the
/// composer shows a draft's; in my bubbles, in tints of the bubble's color.
/// Whom is left out where the message it answers is unknown.
#[inline(never)]
fn quoted(ui: &mut Ui, m: &'static Metrics, quote: &Quote, look: Look) {
    let (bar, name, text) = match (look.outbound, look.forward_secret) {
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
    let who = match &quote.name {
        Some(who) => Some(who.as_str()),
        None => (!quote.unknown).then_some("You"),
    };
    ui.row(|ui| {
        ui.rect().fill(bar).radius(1).size(3, QUOTED - 6);
        ui.column(|ui| {
            if let Some(who) = who {
                line(ui, who, &font::BOLD, m.small, name);
            }
            line(ui, quote.text.as_str(), &font::REGULAR, m.small, text);
        })
        .align_children(Align::Start);
    })
    .gap(7)
    .height(QUOTED);
}

/// The channel an invitation is to, or the node a contact introduces, in a
/// card a press takes: a link inside text could not be focused. Its text is
/// only that link, so the card is all the bubble shows.
#[inline(never)]
fn link_card(ui: &mut Ui, m: &'static Metrics, card: &model::Card, look: Look) {
    let (fill, color) = look.colors();
    let (name, style, kind) = match card {
        model::Card::Channel(invite) => (invite.title(), invite.avatar(), "Channel invite"),
        model::Card::Contact(contact) => (
            crate::avatar::Title::Shared(contact.name.clone()),
            contact.avatar.clone(),
            "Contact",
        ),
    };
    ui.row(|ui| {
        avatar(ui, &style, CARD_AVATAR);
        ui.column(|ui| {
            line(ui, name.as_ref(), &font::BOLD, m.body, color);
            line(ui, kind, &font::REGULAR, m.secondary, theme::TEXT_SECONDARY);
        })
        .align_children(Align::Start);
        ui.spacer();
        ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
    })
    .gap(10)
    .pad_left(10)
    .pad_right(12)
    .width(CARD_WIDTH.min(bubble_max(m) - 2 * BUBBLE_PAD_X))
    .height(CARD_HEIGHT)
    .fill(fill)
    .radius(look.corners());
}
