//! A message in its bubble: the button that holds it, the ring around it,
//! and what it shows, its text under the quote of what it answers, or the
//! card of what it links to.

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Painter, Rect, Size};
use umsh_text::gaps::Piece;

use super::super::{Ui, avatar, icon, line};
use super::SIDE;
use super::chips::chips;
use super::head::COMING_WIDTH;
use super::torn::{Edge, Labels, edge, torn_body, widest_line, widest_piece};
use crate::board::Metrics;
use crate::message_text::{CHIP, CHIP_HALO, CHIP_RISE, StatusLine, advance};
use crate::model::{self, Direction, Gaps, Message, Presence, Quote, State};
use crate::text::SharedText;
use crate::{font, theme};

pub(super) const BUBBLE_PAD_X: u32 = 11;
pub(super) const BUBBLE_PAD_Y: u32 = 4;
const BUBBLE_RADIUS: u32 = 14;
/// The corner on the sender's side, at the bottom.
const TAIL_RADIUS: u16 = 5;
/// The ring around a bubble that is focused or whose actions are open: its
/// gap and its line.
pub(super) const RING_GAP: u32 = 4;
const RING_LINE: u32 = 2;
/// From the screen's edge to a group's received bubbles, past their
/// senders' avatars.
pub(super) const IN_X: u32 = 42;
/// A reply's quote, at the top of its bubble.
const QUOTED: u32 = 38;
const QUOTE_BAR: u32 = 3;
const QUOTE_GAP: u32 = 7;
/// A card, and its avatar.
const CARD_WIDTH: u32 = 300;
const CARD_HEIGHT: u32 = 64;
const CARD_AVATAR: u32 = 44;
/// The text of my bubbles.
const WHITE: Rgb565 = Rgb565::new(31, 63, 31);

/// The widest a bubble is: three quarters of the screen, and no wider than
/// reads well.
pub(super) const fn bubble_max(m: &Metrics) -> u32 {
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
pub(super) struct Look {
    outbound: bool,
    /// In a group anyone can read, where mine are green.
    open: bool,
    /// Mine, sent under a session with forward secrecy.
    forward_secret: bool,
    /// The device's limits cover what its card offers: a padlock stands
    /// in for the chevron.
    card_limited: bool,
}

impl Look {
    /// The bubble's fill, and its text's color.
    pub(super) fn colors(self) -> (Rgb565, Rgb565) {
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

    pub(super) fn corners(self) -> Corners {
        tail_corners(self.outbound)
    }
}

/// A bubble's corners: round, but for the bottom corner on the sender's
/// side, which is mine when `outbound`.
pub(super) fn tail_corners(outbound: bool) -> Corners {
    let mut corners = Corners::all(BUBBLE_RADIUS);
    if outbound {
        corners.bottom_right = TAIL_RADIUS;
    } else {
        corners.bottom_left = TAIL_RADIUS;
    }
    corners
}

/// How a bubble is marked apart from focus.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mark {
    None,
    /// Its actions are open: ringed, as focus rings it.
    Acting,
    /// It is being edited: dotted around.
    Editing,
}

/// Where a bubble is shown, as it colors it and what its card offers.
#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub state: &'a State,
    /// In a group anyone can read, where mine are green.
    pub open: bool,
    /// The device's limits cover what the bubble's card offers: a padlock
    /// stands in for its chevron.
    pub card_limited: bool,
}

/// A message in its bubble, set `lead` in from its side's edge of the
/// screen, ringed while it is focused or its actions are open, and dotted
/// around while it is being edited, as `mark` says.
/// Mine are in the color that says who can read them: green in an `open`
/// group, violet when sent under forward secrecy. Its text wraps to fit;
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
    key: FocusKey,
    message: &Message,
    mark: Mark,
    context: Context<'_>,
    lead: u32,
) {
    let Context { state, open, .. } = context;
    let m = state.metrics();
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
        card_limited: context.card_limited,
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
        body(ui, message, look, context);
        // Focus rings the bubble being edited as it rings any other.
        if mark == Mark::Editing && !button.focused {
            dotted_ring(ui);
        } else {
            ring(ui, mark == Mark::Acting || button.focused);
        }
        // The chips of its reactions hang from the ring's corner on the
        // side away from the sender's.
        chips(ui, m, &message.reactions, outbound, open);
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

/// What a bubble shows: an empty one where the message is missing; a status
/// message's line, which has no bubble; its card where its text is only a
/// link; else its text under the quote of what it answers, torn where a
/// part of it is missing.
#[inline(never)]
fn body(ui: &mut Ui, message: &Message, look: Look, context: Context<'_>) {
    let m = context.state.metrics();
    let labels = |parts| Labels::new(context.state, message.id, parts);
    let parts = message.parts.unwrap_or_default();
    if message.presence == Presence::Missing {
        missing_body(ui, m, look.outbound);
    } else if let Some(name) = &message.status {
        status_body(ui, name, message, look.outbound, &parts.gaps, labels(parts));
    } else if let Some(card) = &message.card {
        link_card(ui, m, card, look);
    } else if !parts.gaps.is_empty() {
        torn_body(ui, message, look, &parts.gaps, labels(parts));
    } else {
        text_body(ui, m, message, look);
    }
}

/// A missing message waiting to be asked for: a glyph in an empty bubble.
#[inline(never)]
fn missing_body(ui: &mut Ui, m: &'static Metrics, outbound: bool) {
    ui.stack(|ui| {
        ui.mask(&icon::DOWN).color(theme::TEXT_SECONDARY);
    })
    .size(COMING_WIDTH, body_line(m) + 2 * BUBBLE_PAD_Y)
    .fill(if outbound {
        theme::OUTBOUND
    } else {
        theme::INBOUND
    })
    .radius(tail_corners(outbound));
}

/// A status message, on its sender's side with no bubble: the name in bold
/// and the words that fit beside it, then the rest wrapped below them. Torn
/// at its `gaps`, it has a jagged line there, over the label.
#[inline(never)]
fn status_body(
    ui: &mut Ui,
    name: &SharedText,
    message: &Message,
    outbound: bool,
    gaps: &Gaps,
    labels: Labels<'_>,
) {
    let m = labels.state.metrics();
    let mut pieces = gaps.pieces(message.text.as_str());
    let mut after = pieces.clone();
    let text = match after.next() {
        Some(Piece::Text(text)) => {
            pieces = after;
            text
        }
        _ => "",
    };
    let status = StatusLine::new(m, name, text, status_max(m));
    let first = usize::from(status.first);
    let rest = text
        .get(first..)
        .unwrap_or_default()
        .trim_start_matches([' ', '\n']);
    let space = advance(" ", &font::REGULAR, m.body);
    // What the tears span.
    let width = if gaps.is_empty() {
        0
    } else {
        let beside = advance(text[..first].trim_end(), &font::REGULAR, m.body);
        (advance(name, &font::BOLD, m.body) + space + beside)
            .max(widest_line(m, rest, status_max(m)))
            .max(widest_piece(m, pieces.clone(), status_max(m)))
            .max(labels.width())
            .min(status_max(m))
    };
    let said = |ui: &mut Ui, text: &str| {
        if !text.is_empty() {
            ui.text(text)
                .font(&font::REGULAR, m.body)
                .color(theme::TEXT_SECONDARY)
                .text_align(if outbound {
                    TextAlign::Right
                } else {
                    TextAlign::Left
                });
        }
    };
    ui.column(|ui| {
        ui.row(|ui| {
            line(
                ui,
                name.as_str(),
                &font::BOLD,
                m.body,
                theme::TEXT_SECONDARY,
            );
            if first != 0 {
                line(
                    ui,
                    text.get(..first).unwrap_or_default(),
                    &font::REGULAR,
                    m.body,
                    theme::TEXT_SECONDARY,
                );
            }
        })
        .gap(space);
        said(ui, rest);
        let mut gap = 0;
        for piece in pieces {
            match piece {
                Piece::Text(text) => said(ui, text),
                Piece::Gap { unavailable } => {
                    edge(ui, m, Edge::Line, theme::TEXT_TERTIARY, width);
                    labels.row(ui, gap, unavailable, width);
                    gap += 1;
                }
            }
        }
    })
    .align_children(if outbound { Align::End } else { Align::Start })
    // Chips lap over a bubble's corner; status text has none to spare.
    .when(!message.reactions.is_empty(), |status| {
        status.pad_top(CHIP / 2 + CHIP_HALO + 2 - CHIP_RISE)
    });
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

/// The dots around a bubble being edited, where its ring would be: their
/// diameter, and how far apart their centers are along it.
const DOT: u32 = 3;
const DOT_PERIOD: f32 = 6.0;

/// The ring of dots around a bubble being edited, in the edit field's
/// ring color, as far out as the room the button keeps for a ring.
#[inline(never)]
fn dotted_ring(ui: &mut Ui) {
    ui.canvas(0, |_, painter, rect| {
        dots(
            painter,
            rect,
            BUBBLE_RADIUS + RING_GAP,
            theme::QUOTE_BAR_MINE,
        );
    })
    .fill_width()
    .fill_height();
}

/// Dots, evenly spaced about [`DOT_PERIOD`] apart, around the inside of
/// `rect`, its corners rounded by `radius`.
fn dots(painter: &mut Painter<'_>, rect: Rect, radius: u32, color: Rgb565) {
    use core::f32::consts::FRAC_PI_2;
    // The dots' centers run half a dot in from the edge.
    let inset = DOT as f32 / 2.0;
    let (x0, y0) = (rect.origin.x as f32 + inset, rect.origin.y as f32 + inset);
    let (w, h) = (
        rect.size.width as f32 - DOT as f32,
        rect.size.height as f32 - DOT as f32,
    );
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let r = (radius as f32 - inset).clamp(0.0, w.min(h) / 2.0);
    let (across, down, arc) = (w - 2.0 * r, h - 2.0 * r, FRAC_PI_2 * r);
    let perimeter = 2.0 * (across + down) + 4.0 * arc;
    let count = libm::roundf(perimeter / DOT_PERIOD).max(4.0);
    let step = perimeter / count;
    // From the top edge's left end, clockwise: an edge, then a corner.
    let corners = [
        (x0 + w - r, y0 + r),
        (x0 + w - r, y0 + h - r),
        (x0 + r, y0 + h - r),
        (x0 + r, y0 + r),
    ];
    let starts = [
        (x0 + r, y0),
        (x0 + w, y0 + r),
        (x0 + w - r, y0 + h),
        (x0, y0 + h - r),
    ];
    let directions = [(1.0, 0.0), (0.0, 1.0), (-1.0, 0.0), (0.0, -1.0)];
    for i in 0..count as u32 {
        let mut along = i as f32 * step;
        let mut at = None;
        for side in 0..4 {
            let edge = if side % 2 == 0 { across } else { down };
            if along <= edge {
                let ((sx, sy), (dx, dy)) = (starts[side], directions[side]);
                at = Some((sx + dx * along, sy + dy * along));
                break;
            }
            along -= edge;
            if along <= arc {
                // Each corner turns a quarter on from the one before,
                // starting from straight up.
                let angle = (side as f32 - 1.0) * FRAC_PI_2 + along / r.max(f32::EPSILON);
                let (cx, cy) = corners[side];
                at = Some((cx + r * libm::cosf(angle), cy + r * libm::sinf(angle)));
                break;
            }
            along -= arc;
        }
        let Some((x, y)) = at else {
            continue;
        };
        let half = DOT as f32 / 2.0;
        painter.fill_circle(
            Rect::new(
                Point::new(libm::roundf(x - half) as i32, libm::roundf(y - half) as i32),
                Size::new(DOT, DOT),
            ),
            color,
        );
    }
}

/// The colors of a bubble of mine: its fill and its text's. Green in an
/// `open` group, violet under forward secrecy.
pub(super) fn mine_colors(open: bool, forward_secret: bool) -> (Rgb565, Rgb565) {
    Look {
        outbound: true,
        open,
        forward_secret,
        card_limited: false,
    }
    .colors()
}

/// Whom and what a reply answers, behind a bar, as the quote over the
/// composer shows a draft's; in my bubbles, in tints of the bubble's color.
/// Whom is left out where the message it answers is unknown.
#[inline(never)]
pub(super) fn quoted(ui: &mut Ui, m: &'static Metrics, quote: &Quote, look: Look) {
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
    let who = quoted_name(quote);
    ui.row(|ui| {
        ui.rect().fill(bar).radius(1).size(QUOTE_BAR, QUOTED - 6);
        ui.column(|ui| {
            if let Some(who) = who {
                line(ui, who, &font::BOLD, m.small, name);
            }
            line(ui, quote.text.as_str(), &font::REGULAR, m.small, text);
        })
        .align_children(Align::Start);
    })
    .gap(QUOTE_GAP)
    .height(QUOTED);
}

/// Who wrote the message a reply answers, where that is known.
fn quoted_name(quote: &Quote) -> Option<&str> {
    match &quote.name {
        Some(who) => Some(who.as_str()),
        None => (!quote.unknown).then_some("You"),
    }
}

/// How wide [`quoted`] is, with nothing cut short.
pub(super) fn quote_width(m: &Metrics, quote: &Quote) -> u32 {
    let name = quoted_name(quote).map_or(0, |who| advance(who, &font::BOLD, m.small));
    let text = advance(quote.text.as_str(), &font::REGULAR, m.small);
    QUOTE_BAR + QUOTE_GAP + name.max(text)
}

/// The group an invitation is to, or the node a contact introduces, in a
/// card a press takes: a link inside text could not be focused. Its text is
/// only that link, so the card is all the bubble shows.
#[inline(never)]
fn link_card(ui: &mut Ui, m: &'static Metrics, card: &model::Card, look: Look) {
    let (fill, color) = look.colors();
    let (name, style, kind) = match card {
        model::Card::Group(invite) => (invite.title(), invite.avatar(), "Group invite"),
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
        if look.card_limited {
            ui.mask(&icon::LOCK_SMALL).color(theme::TEXT_SECONDARY);
        } else {
            ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
        }
    })
    .gap(10)
    .pad_left(10)
    .pad_right(12)
    .width(CARD_WIDTH.min(bubble_max(m) - 2 * BUBBLE_PAD_X))
    .height(CARD_HEIGHT)
    .fill(fill)
    .radius(look.corners());
}
