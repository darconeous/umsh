//! The history: the messages, oldest first, and each message's row.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Extent, ScrollOptions};

use super::super::{Ui, avatar};
use super::SIDE;
use super::bubble::{BUBBLE_PAD_Y, Context, IN_X, Mark, RING_GAP, body_line, bubble};
use super::head::{Notes, SENDER_LINE, head};
use crate::board::Metrics;
use crate::message_text::{
    Stamp, Times, caption, chip_reserve, delivery_shows, separator, stand_in,
};
use crate::model::{ChatId, ChatKind, Direction, Message, MessageId, Neighbor, Node, State};
use crate::nav::keys;

/// How long rows take to make way for one that changed height: easing out.
const ROW_MOTION: Animation = Animation::ease_out(Duration::from_millis(400));
/// Between messages from the same side, and where the side changes.
const GAP_SAME: u32 = 3;
const GAP_CHANGE: u32 = 8;
const MEMBER_AVATAR: u32 = 30;
const MEMBER_AVATAR_X: u32 = 5;
const FOCUS_MARGIN: u32 = 12;
const SCROLL_STEP: u32 = 24;
/// How many heights of messages no longer built the history remembers.
const REMEMBERED: u16 = 16;

/// What every row of the history reads beyond its own message.
#[derive(Clone, Copy)]
struct Row {
    m: &'static Metrics,
    node: &'static dyn Node,
    chat: ChatId,
    /// The newest message sent, the one a settled delivery shows under.
    latest: Option<MessageId>,
    /// The message whose actions are open.
    acting_on: Option<MessageId>,
    /// The message of mine being edited.
    editing: Option<MessageId>,
    /// In a group, where a member's run has their name and avatar.
    group: bool,
    /// In a group anyone can read, where mine are green.
    open: bool,
    /// The device's limits cover joining an invitation's group, and
    /// opening a contact.
    limited: (bool, bool),
    times: Times,
}

/// The messages, oldest first, ending at the composer. History shorter than
/// the space sits on the composer. The message whose actions are open stays
/// marked while focus is in them, and the message being edited while it
/// is. A message sent brings the newest into view, however far back the
/// history was read.
#[inline(never)]
pub(super) fn history(
    state: &State,
    ui: &mut Ui,
    chat: ChatId,
    acting_on: Option<MessageId>,
    editing: Option<MessageId>,
    open: bool,
) {
    let m = state.metrics();
    let node = state.node;
    let sent = state.conversation(chat).map_or(0, |c| c.sent);
    let row = Row {
        m,
        node,
        chat,
        latest: node.latest_sent(chat),
        acting_on,
        editing,
        group: matches!(
            state.chat(chat).map(|s| s.kind),
            Some(ChatKind::Group { .. })
        ),
        open,
        limited: (
            state.limited(crate::model::LimitsLevel::Settings),
            state.limited(crate::model::LimitsLevel::Supervised),
        ),
        times: Times {
            now: state.wall_time,
            zone: state.clock.zone,
            hour24: state.hour24(),
        },
    };
    let options = ScrollOptions {
        pin_to_end: Some(sent),
        ..ScrollOptions::default()
    };
    ui.scroll_with(options, |ui| {
        ui.list(
            node.rows(chat),
            Extent::Natural {
                estimate: GAP_SAME + body_line(m) + 2 * BUBBLE_PAD_Y,
                remember: REMEMBERED,
            },
            // A row gone since the count was read is under a key no message
            // has, and builds nothing.
            |i| keys::message(node.row_id(chat, i).unwrap_or(MessageId::MAX)),
            |ui, i, key| {
                if let Some(message) = node.row_message(chat, i) {
                    item(ui, &row, &message, i, key);
                }
            },
        )
        .row_motion(ROW_MOTION);
    })
    .short_content(Align::End)
    .focus_margin(FOCUS_MARGIN)
    .step(SCROLL_STEP)
    .fill_height();
}

/// Where a message stands among its neighbors, and what that gives it.
struct Run {
    /// When the conversation picked up again, over it, after a lull.
    separator: Option<Stamp>,
    /// Room above it: less where it goes on from the message before.
    gap: u32,
    /// The message before it is from the same sender, on the same side,
    /// with no separator between.
    follows_same: bool,
    /// The message after it is not.
    ends_run: bool,
    /// A group member's: their avatar stands beside its run.
    beside_avatar: bool,
    /// From its side's edge of the screen to its bubble.
    lead: u32,
}

/// Where the message in row `i` stands. A status message names its sender
/// and has no bubble: it joins no run.
fn run(row: &Row, i: usize, message: &Message) -> Run {
    let status = message.status.is_some();
    let same = |n: &Neighbor| {
        !status && !n.status && n.direction == message.direction && n.sender == message.sender
    };
    let separator = message
        .time
        .and_then(|time| separator(time, row.node.time_before(row.chat, i), row.times));
    let follows_same = separator.is_none()
        && i.checked_sub(1)
            .and_then(|p| row.node.neighbor(row.chat, p))
            .is_some_and(|p| same(&p));
    let ends_run = row
        .node
        .neighbor(row.chat, i + 1)
        .is_none_or(|next| !same(&next));
    // A group's received bubbles stand clear of their senders' avatars.
    let beside_avatar = row.group && message.direction == Direction::Inbound;
    Run {
        separator,
        gap: if i == 0 || follows_same {
            GAP_SAME
        } else {
            GAP_CHANGE
        },
        follows_same,
        ends_run,
        beside_avatar,
        lead: if beside_avatar { IN_X } else { SIDE },
    }
}

/// A message, the row `i` of the history, with its delivery below it when
/// it shows. In a group, each run of messages from one member has the
/// member's name over its first and their avatar beside its last.
#[inline(never)]
fn item(ui: &mut Ui, row: &Row, message: &Message, i: usize, key: FocusKey) {
    let m = row.m;
    let run = run(row, i, message);
    let status = message.status.is_some();
    let outbound = message.direction == Direction::Outbound;
    let side = if outbound { Align::End } else { Align::Start };
    // What stands in the place of a message not there has no bubble. A
    // missing message waiting to be asked for has one of its own.
    let stand_in = stand_in(message);
    let shown = stand_in.is_none();
    let notes = match stand_in {
        Some(stand_in) => Some(Notes::StandIn(stand_in)),
        None => {
            // A deleted one has nothing left to deliver.
            let delivery = !message.deleted
                && delivery_shows(message.delivery, Some(message.id) == row.latest, row.group);
            let caption = caption(message, delivery);
            let parts = message.parts;
            (caption.is_some() || parts.is_some()).then_some(Notes::Below { caption, parts })
        }
    };
    let sender = message
        .sender
        .as_ref()
        .filter(|_| !run.follows_same && !status);
    let avatar_of = message
        .sender
        .as_ref()
        .filter(|_| run.beside_avatar && run.ends_run && !status);
    // Room over the bubble for its chips, less what a sender's name above
    // it leaves them. As it opens and closes, what the row shows eases
    // with the rows around it.
    let reserve = chip_reserve(&message.reactions).saturating_sub(if sender.is_some() {
        SENDER_LINE
    } else {
        0
    });
    ui.stack(|ui| {
        ui.column(|ui| {
            if run.separator.is_some() || sender.is_some() {
                head(
                    ui,
                    m,
                    run.separator.as_ref(),
                    sender.map(|s| s.name.as_str()),
                    run.lead,
                );
            }
            if shown {
                bubble(
                    ui,
                    m,
                    key,
                    message,
                    if row.editing == Some(message.id) {
                        Mark::Editing
                    } else if row.acting_on == Some(message.id) {
                        Mark::Acting
                    } else {
                        Mark::None
                    },
                    Context {
                        open: row.open,
                        card_limited: match message.card {
                            Some(crate::model::Card::Group(_)) => row.limited.0,
                            Some(crate::model::Card::Contact(_)) => row.limited.1,
                            None => false,
                        },
                    },
                    run.lead,
                );
            }
            if let Some(notes) = &notes {
                super::head::notes(ui, m, notes, outbound, run.lead);
            }
        })
        .align_children(side)
        .fill_width();
        // Over the stack, taking no room: received messages have no
        // delivery line, so the bottom is the bubble's.
        if let Some(sender) = avatar_of {
            avatar::view(ui, &sender.avatar, MEMBER_AVATAR)
                .align(Alignment::BOTTOM_LEFT)
                .margin_left(MEMBER_AVATAR_X)
                .margin_bottom(RING_GAP);
        }
    })
    .fill_width()
    .pad_top(run.gap + reserve)
    .row_inset(reserve);
}
