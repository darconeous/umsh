//! What a conversation says, apart from how it draws it: what opens over
//! it, when a lull ended, what the line under a message reads, what stands
//! in for a message that is not there, where a status message's first line
//! breaks, and where a message's reactions go.

use embedded_graphics::pixelcolor::Rgb565;
use heapless::{String, Vec};
use umsh_embedded_gui::FocusState;

use crate::board::Metrics;
use crate::clock::{Local, MONTHS, WEEKDAYS, civil};
use crate::model::{
    self, ChatId, Delivery, Direction, Message, MessageId, Presence, REACTIONS, Reacted, Reaction,
    Rule, State,
};
use crate::nav::{Certified, Screen, Unsent, keys};
use crate::text::SharedText;
use crate::typeface::Typeface;
use crate::{font, theme};

/// Whether the conversation is being read. A message's actions are part of
/// reading it, and focus on its way goes by where it is going: closing the
/// actions must not open the composer for the frame before focus lands.
pub(crate) fn reading(actions: Option<MessageId>, focus: &FocusState) -> bool {
    actions.is_some()
        || focus
            .pending()
            .or(focus.current())
            .is_some_and(keys::is_message)
}

/// An action in the actions menu, which can name a group.
pub(crate) type MenuText = String<40>;

/// What opens over the conversation.
#[derive(Clone)]
pub(crate) enum Over {
    /// A message's actions: my reaction, whether a member sent it, and what
    /// its card offers.
    Actions {
        mine: Option<Reaction>,
        member: bool,
        card: Option<CardItem>,
        /// The device's limits cover what the card offers.
        card_limited: bool,
        /// The message is mine, and what can still be done to it.
        outbound: bool,
        revisable: model::Revisable,
        /// Its missing parts can be asked for.
        repairable: bool,
    },
    /// An unconfirmed or undelivered message's actions, and what can still
    /// be done to it.
    Unconfirmed(model::Revisable),
    /// How to send again a message that was to go under forward secrecy.
    Resend,
    /// Deleting a message of mine, asking to be confirmed.
    ConfirmDelete,
    /// Leaving an edit that changed the words, asking what becomes of it.
    LeaveEdit,
    /// The warning before the first transmission on `EMERGENCY`, and
    /// whether agreeing to it sends something composed.
    CertifyEmergency { sends: bool },
    /// The route learned while the peer's was held by hand, offered in its
    /// place.
    Learned(model::LearnedRoute),
}

/// A card's own item, first in its message's actions menu.
#[derive(Clone)]
pub(crate) enum CardItem {
    /// Join the group it invites to.
    Join(MenuText),
    /// Show the node it introduces.
    Show(MenuText),
}

/// What opens over the conversation with `chat`: the actions of the
/// message they are open on, else what a message not sent asks. The menu
/// offers my reaction as the one already chosen, and a member's message
/// offers its sender.
pub(crate) fn over(state: &State, chat: ChatId) -> Option<Over> {
    let Screen::Conversation {
        actions, unsent, ..
    } = state.screen()
    else {
        return None;
    };
    // Each opens only where the other is not (nav), so one popover serves.
    debug_assert!(
        actions.is_none() || unsent.is_none(),
        "actions and a card open together"
    );
    let find = |id: Option<MessageId>| id.and_then(|id| state.open_message(id));
    find(*actions)
        .map(|m| {
            let revisable = match m.direction {
                Direction::Outbound => state.node.revisable(chat, m.id),
                Direction::Inbound => model::Revisable::default(),
            };
            if m.delivery.failed() && !m.deleted {
                return Over::Unconfirmed(revisable);
            }
            let item = |verb: &str, name: &SharedText| {
                let mut text = MenuText::new();
                _ = core::fmt::write(&mut text, format_args!("{verb} {}", name.as_str()));
                text
            };
            let card = match &m.card {
                Some(model::Card::Group(invite)) => {
                    Some(CardItem::Join(item("Join", &invite.name)))
                }
                Some(model::Card::Contact(contact)) => {
                    Some(CardItem::Show(item("Show", &contact.name)))
                }
                None => None,
            };
            let card_limited = match card {
                Some(CardItem::Join(_)) => state.limited(model::LimitsLevel::Settings),
                Some(CardItem::Show(_)) => state.limited(model::LimitsLevel::Supervised),
                None => false,
            };
            Over::Actions {
                mine: m.my_reaction(),
                member: m.sender.is_some(),
                card,
                card_limited,
                outbound: m.direction == Direction::Outbound,
                revisable,
                repairable: m.direction == Direction::Inbound
                    && m.parts.is_some()
                    && state.node.repairable(chat, m.id),
            }
        })
        .or_else(|| {
            unsent.and_then(|unsent| match unsent {
                Unsent::Resend(_) => Some(Over::Resend),
                Unsent::ConfirmDelete(_) => Some(Over::ConfirmDelete),
                Unsent::LeaveEdit => Some(Over::LeaveEdit),
                Unsent::CertifyEmergency { then } => Some(Over::CertifyEmergency {
                    sends: matches!(
                        then,
                        Certified::Draft | Certified::Contact(_) | Certified::Edit(_)
                    ),
                }),
                Unsent::Learned => state
                    .node
                    .chat_peer(chat)
                    .and_then(|peer| state.node.learned_route(peer))
                    .map(Over::Learned),
            })
        })
}

/// What `EMERGENCY` is for, and what sending there gives away.
pub(crate) const EMERGENCY_USE: &str = "EMERGENCY is only for reporting or responding to \
    genuine emergencies involving potential loss of life or significant imminent property \
    damage.";
pub(crate) const EMERGENCY_PUBLIC: &str =
    "This group is not encrypted and your identity will be made public.";

/// When the conversation picked up again after a lull: the local day and
/// time of the message after it.
#[derive(Clone, Copy)]
pub(crate) struct Times {
    /// Now, in Unix seconds, when the clock is known.
    pub now: Option<u32>,
    pub zone: Rule,
    pub hour24: bool,
}

/// How long a lull runs before the conversation says when it picked up
/// again: an hour, as on iOS.
pub(crate) const LULL: u32 = 60 * 60;

/// The day and the time over a message sent or received at `time`, when a
/// lull went before it since the message `before` it that has a time, or
/// when no message before it has one.
pub(crate) fn separator(time: u32, before: Option<u32>, times: Times) -> Option<Stamp> {
    if before.is_some_and(|before| time.saturating_sub(before) < LULL) {
        return None;
    }
    // Each in the offset the zone kept then: a message from before a
    // change of daylight time keeps the time it was sent at.
    let local = |time: u32| Local::at(time, times.zone.offset_at(i64::from(time)));
    Some(Stamp {
        at: local(time),
        today: times.now.map(|now| local(now).day),
        hour24: times.hour24,
    })
}

/// When a lull ended, in local time, and today when the clock is known.
#[derive(Clone, Copy)]
pub(crate) struct Stamp {
    pub at: Local,
    pub today: Option<i32>,
    pub hour24: bool,
}

/// A stamp's day: Today, Yesterday, a weekday within the week, or a date.
pub(crate) fn day_label(stamp: &Stamp) -> String<16> {
    let mut label = String::new();
    let day = stamp.at.day;
    match stamp.today.map(|today| today - day) {
        Some(0) => _ = label.push_str("Today"),
        Some(1) => _ = label.push_str("Yesterday"),
        // Inside the last week a weekday places a message better than a
        // date does.
        Some(2..=6) => _ = label.push_str(WEEKDAYS[(day + 4).rem_euclid(7) as usize]),
        _ => {
            let (year, month, date) = civil(i64::from(day));
            _ = core::fmt::write(
                &mut label,
                format_args!("{} {date}", MONTHS[month as usize - 1]),
            );
            if stamp
                .today
                .map(|today| civil(i64::from(today)))
                .is_none_or(|(this_year, ..)| this_year != year)
            {
                _ = core::fmt::write(&mut label, format_args!(", {year}"));
            }
        }
    }
    label
}

/// A stamp's time of day, in 12 or 24 hours as the device shows them.
pub(crate) fn clock_text(stamp: &Stamp) -> String<8> {
    stamp.at.time(stamp.hour24)
}

/// Whether a sent message says how its delivery went. One that is settled
/// says so only as the newest sent, since every row would repeat it: a
/// delivered one, or a group's once sent, as nobody acknowledges those.
/// One still under way, left unconfirmed, or carried only by a flood,
/// which says the route may be failing, always says.
pub(crate) fn delivery_shows(delivery: Delivery, newest: bool, group: bool) -> bool {
    let settled = match delivery {
        Delivery::Delivered => true,
        Delivery::Sent => group,
        Delivery::Sending
        | Delivery::Flooded
        | Delivery::Confirming
        | Delivery::Unconfirmed
        | Delivery::Undelivered => false,
    };
    newest || !settled
}

/// What the line under a message says: that it was changed or came late,
/// and, when asked, how its delivery went. Held as what it says rather than
/// as its text, so that a row holding it stays small.
#[derive(Clone)]
pub(crate) struct Caption {
    pub edited: bool,
    pub status: Option<Status>,
    pub color: Rgb565,
}

/// How a message's delivery or arrival reads.
#[derive(Clone)]
pub(crate) enum Status {
    Said(&'static str),
    /// Sent, by the repeaters overheard carrying it.
    Via(model::Via),
}

/// The line under `message`, its delivery said where `delivery`.
pub(crate) fn caption(message: &Message, delivery: bool) -> Option<Caption> {
    let mut color = theme::TEXT_TERTIARY;
    let status = match message.direction {
        // One line, on the narrowest screen.
        Direction::Inbound if message.unknown_original => {
            Some(Status::Said("Received as an edit of an unknown message"))
        }
        Direction::Inbound if message.late => Some(Status::Said("Received late")),
        Direction::Outbound if delivery => Some(match message.delivery {
            Delivery::Sending => Status::Said("Sending"),
            Delivery::Sent => match &message.via {
                Some(via) => Status::Via(via.clone()),
                None => Status::Said("Sent"),
            },
            Delivery::Confirming => Status::Said("Confirming delivery"),
            Delivery::Delivered => Status::Said("Delivered"),
            Delivery::Flooded => Status::Said("Delivered \u{B7} flooded"),
            Delivery::Unconfirmed => {
                color = theme::AMBER;
                Status::Said("Unconfirmed")
            }
            Delivery::Undelivered => {
                color = theme::AMBER;
                Status::Said("Not delivered")
            }
        }),
        _ => None,
    };
    (message.edited || status.is_some()).then_some(Caption {
        edited: message.edited,
        status,
        color,
    })
}

impl Caption {
    /// What the line says.
    pub(crate) fn text(&self) -> String<80> {
        let mut text = String::new();
        if self.edited {
            _ = text.push_str("Edited");
        }
        if let Some(status) = &self.status {
            if !text.is_empty() {
                _ = text.push_str(" \u{B7} ");
            }
            match status {
                Status::Said(said) => _ = text.push_str(said),
                Status::Via(via) => repeat_caption(&mut text, via.lead.as_deref(), via.count),
            }
        }
        text
    }
}

/// The most of a repeater's name a caption shows, in grapheme clusters
/// and in octets, so the count after it stays in view.
pub(crate) const LEAD_MAX: usize = 16;
const LEAD_BYTES: usize = 40;

/// Writes how a caption names the `count` repeaters overheard carrying a
/// message, `lead` the first of them named, as the phone's caption does.
/// Repeats that named no repeater may be one repeater's several, so with
/// none named they are counted as repeats, not repeaters.
pub(crate) fn repeat_caption<W: core::fmt::Write>(out: &mut W, lead: Option<&str>, count: u8) {
    _ = match (lead, count) {
        (_, 0) => out.write_str("Sent"),
        (None, 1) => out.write_str("Heard a repeat"),
        (None, count) => write!(out, "Heard {count} repeats"),
        (Some(lead), count) => {
            _ = out.write_str("Sent via ");
            let mut shown = 0;
            for (n, cluster) in umsh_grapheme::clusters(lead).enumerate() {
                if n == LEAD_MAX || shown + cluster.len() > LEAD_BYTES {
                    _ = out.write_char('\u{2026}');
                    break;
                }
                _ = out.write_str(cluster);
                shown += cluster.len();
            }
            match count - 1 {
                0 => Ok(()),
                1 => out.write_str(" and 1 other"),
                others => write!(out, " and {others} others"),
            }
        }
    };
}

/// What stands in the place of a message that is not there: the dots of
/// one on its way again, or a line saying it is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StandIn {
    Coming,
    Gone(&'static str),
}

/// What stands in the place of `message`, if it is not there. A run of
/// messages on their way again is one row.
pub(crate) fn stand_in(message: &Message) -> Option<StandIn> {
    if message.presence == Presence::PendingRepair {
        Some(StandIn::Coming)
    } else if message.presence == Presence::Unavailable {
        Some(StandIn::Gone("Message unavailable"))
    } else if message.deleted && message.direction == Direction::Outbound {
        Some(StandIn::Gone("You deleted a message"))
    } else if message.deleted {
        Some(StandIn::Gone("Message deleted"))
    } else {
        None
    }
}

/// A reaction chip's diameter, the background ring that sets it off, and how
/// far apart chips overlap.
pub(crate) const CHIP: u32 = 28;
pub(crate) const CHIP_HALO: u32 = 2;
pub(crate) const CHIP_STEP: i32 = 21;
/// How far a chip's center sits above the bubble's top edge.
pub(crate) const CHIP_RISE: u32 = 6;

/// Room above a bubble for its chips, and for a count when there is one.
pub(crate) fn chip_reserve(reactions: &[Reacted]) -> u32 {
    if reactions.is_empty() {
        return 0;
    }
    let counted = reactions.iter().any(|r| r.count > 1);
    CHIP_RISE + CHIP / 2 + CHIP_HALO + if counted { 6 } else { 0 }
}

/// A message's reactions in the order their chips are placed from the
/// bubble's corner: mine first, then the rest as they came.
pub(crate) fn chip_order(reactions: &[Reacted]) -> Vec<Reacted, REACTIONS> {
    let mut order = Vec::new();
    for r in reactions.iter().filter(|r| r.mine) {
        _ = order.push(*r);
    }
    for r in reactions.iter().filter(|r| !r.mine) {
        _ = order.push(*r);
    }
    order
}

/// How wide `text` is set in `face` at `size`, in pixels.
pub(crate) fn advance(text: &str, face: &'static Typeface, size: u32) -> u32 {
    let glyphs = face.face(size);
    text.chars()
        .map(|c| glyphs.glyph(c).map_or(0, |g| u32::from(g.advance)))
        .sum()
}

/// A status message: its sender's name in bold, running straight on into
/// its text.
///
/// One piece of text keeps to one weight, so the name and the words that
/// fit beside it are set side by side, and the rest wraps below them.
#[derive(Clone, Copy)]
pub(crate) struct StatusLine {
    /// Where the words beside the name end, in the message's text.
    pub first: u16,
}

impl StatusLine {
    /// `name` running on into `text`, set at most `width` wide.
    pub(crate) fn new(m: &Metrics, name: &SharedText, text: &str, width: u32) -> Self {
        let gap = advance(" ", &font::REGULAR, m.body);
        let taken = advance(name, &font::BOLD, m.body) + gap;
        let room = width.saturating_sub(taken);
        Self {
            first: first_line_end(text, room, |word| advance(word, &font::REGULAR, m.body)) as u16,
        }
    }
}

/// Where the first line of `text` ends when it is set `room` wide and
/// broken between words, each `width` wide. A word that does not fit goes
/// to the next line whole.
pub(crate) fn first_line_end(text: &str, room: u32, width: impl Fn(&str) -> u32) -> usize {
    let line = text.split('\n').next().unwrap_or_default();
    let mut end = 0;
    let mut used = 0;
    for word in line.split_inclusive(' ') {
        // The space a line ends on takes no room.
        used += width(word.trim_end_matches(' '));
        if used > room {
            return end;
        }
        used += width(&word[word.trim_end_matches(' ').len()..]);
        end += word.len();
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word beside a status message's name stays whole, and the line ends
    /// where the text does.
    #[test]
    fn a_status_lines_first_line_breaks_between_words() {
        let width = |word: &str| word.len() as u32;
        assert_eq!(first_line_end("one two three", 7, width), 8);
        assert_eq!(first_line_end("one two three", 8, width), 8);
        assert_eq!(first_line_end("one two three", 2, width), 0);
        assert_eq!(first_line_end("one two", 100, width), 7);
        assert_eq!(first_line_end("one\ntwo", 100, width), 3);
        assert_eq!(first_line_end("", 100, width), 0);
    }

    const TIMES: Times = Times {
        now: None,
        zone: Rule::UTC,
        hour24: true,
    };

    fn said(lead: Option<&str>, count: u8) -> String<80> {
        let mut text = String::new();
        repeat_caption(&mut text, lead, count);
        text
    }

    /// Focus on its way to a message is reading already, and on its way to
    /// the composer is not.
    #[test]
    fn reading_goes_by_where_focus_is_going() {
        let to = FocusState::requesting;
        assert!(reading(None, &to(keys::message(1))));
        assert!(!reading(None, &to(keys::COMPOSER)));
        assert!(reading(Some(1), &to(keys::COMPOSER)));
        assert!(!reading(None, &FocusState::new()));
    }

    /// A message sent takes "Delivered" from the one before it at once, so
    /// nothing above it jumps when the newer one is later confirmed, while
    /// anything not settled stays on every row.
    #[test]
    fn only_a_settled_delivery_leaves_older_messages() {
        assert!(delivery_shows(Delivery::Delivered, true, false));
        assert!(!delivery_shows(Delivery::Delivered, false, false));
        for delivery in [
            Delivery::Sending,
            Delivery::Sent,
            Delivery::Confirming,
            Delivery::Flooded,
            Delivery::Unconfirmed,
            Delivery::Undelivered,
        ] {
            assert!(delivery_shows(delivery, false, false));
        }
        // Nobody acknowledges a group's message, so sent is as far as it
        // goes.
        assert!(delivery_shows(Delivery::Sent, true, true));
        assert!(!delivery_shows(Delivery::Sent, false, true));
        assert!(delivery_shows(Delivery::Sending, false, true));
    }

    /// A caption names the first repeater heard, as the phone's does, and
    /// cuts a long name short so the count stays in view.
    #[test]
    fn a_caption_names_the_repeaters_heard() {
        assert_eq!(said(None, 0), "Sent");
        assert_eq!(said(None, 1), "Heard a repeat");
        assert_eq!(said(None, 3), "Heard 3 repeats");
        assert_eq!(said(Some("Tallac"), 1), "Sent via Tallac");
        assert_eq!(said(Some("Tallac"), 2), "Sent via Tallac and 1 other");
        assert_eq!(said(Some("Tallac"), 4), "Sent via Tallac and 3 others");
        assert_eq!(
            said(Some("Tallac Ridge Fire Lookout"), 3),
            "Sent via Tallac Ridge Fir\u{2026} and 2 others"
        );
        // Wide clusters are cut by their octets.
        let peaks = said(Some("🏔️🏔️🏔️🏔️🏔️🏔️🏔️🏔️🏔️🏔️"), 2);
        assert!(peaks.ends_with("\u{2026} and 1 other"), "{peaks}");
    }

    /// The first message with a time, the whole history's or the first
    /// after a lull, says when it came.
    #[test]
    fn a_stamp_goes_over_the_first_message_and_after_a_lull() {
        let at = 1_800_000_000;
        assert!(separator(at, None, TIMES).is_some());
        assert!(separator(at, Some(at - LULL), TIMES).is_some());
        assert!(separator(at, Some(at - LULL + 1), TIMES).is_none());
    }
}
