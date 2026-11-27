//! The history: the messages, oldest first, and each message's row.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Extent, ScrollOptions};

use super::super::{Ui, avatar, line};
use super::SIDE;
use super::bubble::{RING_GAP, body_line, bubble};
use crate::board::Metrics;
use crate::model::{ChatId, ChatKind, Direction, Message, MessageId, State};
use crate::nav::keys;
use crate::{font, theme};

/// How long rows take to make way for one that changed height.
const ROW_MOTION: Animation = Animation::ease_in_out(Duration::from_millis(400));
const BUBBLE_PAD_Y: u32 = 4;
/// Between messages from the same side, and where the side changes.
const GAP_SAME: u32 = 3;
const GAP_CHANGE: u32 = 8;
const SENDER_LINE: u32 = 18;
/// From the screen's edge to a channel's received bubbles, past their
/// senders' avatars.
const IN_X: u32 = 42;
const MEMBER_AVATAR: u32 = 30;
const MEMBER_AVATAR_X: u32 = 5;
const FOCUS_MARGIN: u32 = 12;
const SCROLL_STEP: u32 = 24;
/// How many heights of messages no longer built the history remembers.
const REMEMBERED: u16 = 16;

/// The messages, oldest first, ending at the composer. History shorter than
/// the space sits on the composer. A message sent brings the newest into
/// view, however far back the history was read.
#[inline(never)]
pub(super) fn history(
    state: &State,
    ui: &mut Ui,
    chat: ChatId,
    acting_on: Option<MessageId>,
    open: bool,
) {
    let m = state.metrics();
    let node = state.node;
    let sent = state.conversation(chat).map_or(0, |c| c.sent);
    let channel = matches!(
        state.chat(chat).map(|s| s.kind),
        Some(ChatKind::Channel { .. })
    );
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
            // has.
            |i| keys::message(node.row_id(chat, i).unwrap_or(MessageId::MAX)),
            |ui, i, key| {
                if let Some(message) = node.row_message(chat, i) {
                    let follows_same = i
                        .checked_sub(1)
                        .and_then(|p| node.neighbor(chat, p))
                        .is_some_and(|p| {
                            !p.status
                                && p.direction == message.direction
                                && p.sender == message.sender
                        });
                    let ends_run = node.neighbor(chat, i + 1).is_none_or(|next| {
                        next.status
                            || next.direction != message.direction
                            || next.sender != message.sender
                    });
                    item(
                        ui,
                        m,
                        key,
                        &message,
                        Run {
                            follows_same,
                            ends_run,
                            channel,
                        },
                        acting_on == Some(message.id),
                        open,
                    );
                }
            },
        )
        .animation(ROW_MOTION);
    })
    .short_content(Align::End)
    .focus_margin(FOCUS_MARGIN)
    .step(SCROLL_STEP)
    .fill_height();
}

/// Where a message stands among its neighbors.
#[derive(Clone, Copy)]
struct Run {
    /// The message before it is from the same sender, on the same side.
    follows_same: bool,
    /// The message after it is not.
    ends_run: bool,
    /// In a channel, where a member's run has their name and avatar.
    channel: bool,
}

/// A message, with its sender's name over the first of a run of a member's
/// messages and their avatar beside its last.
#[inline(never)]
fn item(
    ui: &mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    message: &Message,
    run: Run,
    acting_on: bool,
    open: bool,
) {
    let outbound = message.direction == Direction::Outbound;
    let side = if outbound { Align::End } else { Align::Start };
    // A channel's received bubbles stand clear of their senders' avatars.
    let beside_avatar = run.channel && !outbound;
    let lead = if beside_avatar { IN_X } else { SIDE };
    let sender = message.sender.as_ref().filter(|_| !run.follows_same);
    ui.stack(|ui| {
        ui.column(|ui| {
            if let Some(sender) = sender {
                line(
                    ui,
                    sender.name.as_str(),
                    &font::BOLD,
                    m.small,
                    theme::TEXT_SECONDARY,
                )
                .height(SENDER_LINE)
                .margin_left(lead + 4);
            }
            bubble(ui, m, key, message, acting_on, open)
                .margin_left(lead)
                .margin_right(SIDE);
        })
        .align_children(side)
        .fill_width();
        if let Some(sender) = message
            .sender
            .as_ref()
            .filter(|_| beside_avatar && run.ends_run)
        {
            ui.column(|ui| avatar(ui, &sender.avatar, MEMBER_AVATAR))
                .margin_left(MEMBER_AVATAR_X)
                .margin_bottom(RING_GAP)
                .align(Alignment::BOTTOM_LEFT);
        }
    })
    .fill_width()
    .pad_top(if run.follows_same {
        GAP_SAME
    } else {
        GAP_CHANGE
    });
}
