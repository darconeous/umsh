//! `ui/conversation.rs`: the header, the history ending at the newest
//! message, the composer, which folds to one line while you read, and a
//! message's actions.
//!
//! What this leaves out, it leaves out for length, not because the API
//! cannot say it: day separators, reaction chips, status messages, stand-ins
//! for missing messages, link cards, and the cards for resending, deleting,
//! the `EMERGENCY` warning, and a learned route. Each is more of the same
//! nodes.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Extent, ScrollOptions, Sizing};

use super::setting::{card, choice};
use super::{Ui, avatar, icon, line};
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::{
    ChannelAccess, ChatId, ChatKind, Direction, Message, MessageId, Presence, Quote, Reaction,
    State, hops_text,
};
use crate::nav::{Screen, keys};
use crate::{font, theme};

/// A header's title from the screen's edge, where no arrow stands before it.
const LEADING: u32 = 10;
/// The back arrow from the screen's edge.
const ARROW_INSET: u32 = 4;
/// Between the back arrow and what follows it.
const ARROW_GAP: u32 = 6;
const AVATAR: u32 = 26;
/// How long rows take to make way for one that changed height.
const ROW_MOTION: Animation = Animation::ease_in_out(Duration::from_millis(400));
/// The composer's band, and its field inside it.
const COMPOSER_INSET: u32 = 3;
const FIELD_RADIUS: u32 = 14;
/// The composer folded while reading.
const BAR: u32 = 24;
/// From the screen's edges to the bubbles.
const SIDE: u32 = 8;
const BUBBLE_PAD_X: u32 = 11;
const BUBBLE_PAD_Y: u32 = 4;
const BUBBLE_RADIUS: u32 = 14;
/// The corner on the sender's side, at the bottom.
const TAIL_RADIUS: u16 = 5;
/// The ring around a bubble whose actions are open: its gap and its line.
const RING_GAP: u32 = 4;
const RING_LINE: u32 = 2;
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
/// The quote above the composer while the draft is a reply.
const QUOTE: u32 = 42;
/// The actions menu: its palette's row, a pad, the room between pads, its
/// inset, and its width, which the palette's seven pads set.
const PALETTE: u32 = 44;
const PAD: u32 = 34;
const PAD_GAP: u32 = 3;
const PALETTE_INSET: u32 = 8;
const MENU_WIDTH: u32 = 2 * PALETTE_INSET + 7 * PAD + 6 * PAD_GAP;
const ITEM: u32 = 32;
const ITEM_INSET: u32 = 5;
/// Where a header's Back arrow is keyed: `nav::keys` would gain it.
const BACK: FocusKey = FocusKey(0x7E00_0000);

/// The widest a bubble is: three quarters of the screen, and no wider than
/// reads well.
const fn bubble_max(m: &Metrics) -> u32 {
    let share = m.width * 3 / 4;
    if share < 330 { share } else { 330 }
}

/// A line of a bubble's text: 1.2 em.
const fn body_line(m: &Metrics) -> u32 {
    m.body * 6 / 5
}

/// The conversation with `chat`.
pub(super) fn view(state: &State, ui: &mut Ui, chat: ChatId) {
    let m = state.metrics();
    let summary = state.chat(chat);
    let (actions, reply) = match state.screen() {
        Screen::Conversation { actions, reply, .. } => (*actions, *reply),
        _ => (None, None),
    };
    let focus = state.screen().focus();
    // A message's actions are part of reading it, and focus on its way goes
    // by where it is going.
    let reading = actions.is_some()
        || focus
            .pending()
            .or(focus.current())
            .is_some_and(keys::is_message);
    let kind = summary.map(|s| s.kind);
    let open = kind.is_some_and(ChatKind::is_open);
    // Editing, the composer takes the color of what it will send.
    let tone = if open {
        (theme::ACTIVE_FIELD_OPEN, theme::ACCENT_OPEN)
    } else if summary.is_some_and(|s| s.composes_secret()) {
        (theme::ACTIVE_FIELD_SECRET, theme::ACCENT_SECRET)
    } else {
        (theme::ACTIVE_FIELD, theme::ACCENT)
    };
    let name = summary.map_or("", |s| s.name.as_str());
    let has_composer = summary.is_some();
    ui.column(|ui| {
        let title = summary.map(|s| s.title());
        header(
            ui,
            m,
            title.as_ref().map_or("", AsRef::as_ref),
            summary.map(|s| &s.avatar),
            kind,
        );
        history(state, ui, chat, actions, open);
        if let Some(wait) = state.airtime_wait {
            line(
                ui,
                format_args!(
                    "Airtime limit \u{B7} Send in {}:{:02}",
                    wait / 60,
                    wait % 60
                ),
                &font::BOLD,
                m.small,
                theme::AMBER,
            )
            .margin_right(SIDE)
            .align(Alignment::RIGHT);
        }
        if let Some(message) = reply.and_then(|id| state.open_message(id)) {
            quote(ui, m, &message, name);
        }
        if let Some(summary) = summary {
            if reading {
                folded_bar(ui, m, summary.draft.text(), name);
            } else {
                // Edited, it takes `tone`'s fill; focused or edited, its ring.
                let field = ui.interaction(keys::COMPOSER);
                let (fill, line_width) = if field.active {
                    (tone.0, 2)
                } else {
                    (theme::FIELD, 1)
                };
                let ring = if field.active || field.focused {
                    tone.1
                } else {
                    theme::MENU_LINE
                };
                ui.text_field(keys::COMPOSER, &summary.draft, move |s| s.draft_mut(chat))
                    .font(&font::REGULAR, m.body)
                    .color(theme::TEXT)
                    .max_lines(3)
                    .placeholder(format_args!("Message {name}"), theme::TEXT_TERTIARY)
                    .caret(tone.1)
                    .pad_x(12)
                    .pad_y(2)
                    .fill(fill)
                    .radius(FIELD_RADIUS)
                    .border(line_width, ring)
                    .margin_x(SIDE)
                    .margin_y(COMPOSER_INSET)
                    .fill_width()
                    .on_submit(move |s| s.send(chat))
                    .on_active(State::field_active);
            }
        }
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    // A reply is dropped first, keeping its text; then Back.
    .on_back(|s| {
        if !s.drop_reply() {
            s.back();
        }
    })
    // Typing while reading goes to the composer.
    .on_key(move |s, key| match key {
        Key::Character(_) | Key::Enter if has_composer => {
            s.focus().request(keys::COMPOSER);
            KeyResponse::Redirect
        }
        _ => KeyResponse::Ignored,
    });
    if let Some(message) = actions.and_then(|id| state.open_message(id)) {
        actions_menu(ui, m, message.my_reaction(), message.sender.is_some());
    }
}

/// Back, the peer or channel, and how far away a peer is or that it is a
/// channel; or a screen's title alone.
pub(super) fn header(
    ui: &mut Ui,
    m: &'static Metrics,
    name: &str,
    avatar: Option<&AvatarStyle>,
    kind: Option<ChatKind>,
) {
    // A channel sent in the clear says so, in red.
    let clear = matches!(
        kind,
        Some(ChatKind::Channel {
            access: ChannelAccess::Clear
        })
    );
    let color = if clear { theme::RED } else { theme::TEXT };
    titled(ui, m, name, color, avatar, |ui| match kind {
        Some(ChatKind::Peer { hops, manual }) => {
            let hops = hops.map(hops_text);
            match (manual, hops) {
                (true, Some(hops)) => about(ui, m, format_args!("Manual \u{B7} {}", hops.as_str())),
                (true, None) => about(ui, m, "Manual"),
                (false, Some(hops)) => about(ui, m, hops.as_str()),
                (false, None) => {}
            }
        }
        Some(ChatKind::Channel {
            access: ChannelAccess::Clear,
        }) => about(ui, m, "Not encrypted"),
        Some(ChatKind::Channel { .. }) => about(ui, m, "Channel"),
        None => {}
    });
}

/// What a header says after the name.
fn about(ui: &mut Ui, m: &Metrics, text: impl core::fmt::Display) {
    line(ui, text, &font::MEDIUM, m.small, theme::TEXT_TERTIARY);
}

/// Back, an avatar when there is one, `name` in `color`, and what `about`
/// adds after it.
pub(super) fn titled(
    ui: &mut Ui,
    m: &'static Metrics,
    name: &str,
    color: Rgb565,
    avatar: Option<&AvatarStyle>,
    about: impl FnOnce(&mut Ui),
) {
    ui.stack(|ui| {
        ui.row(|ui| {
            back(ui, m);
            if let Some(style) = avatar {
                super::avatar(ui, style, AVATAR);
            }
            // An emoji's name, a channel's title, keeps its room; what
            // follows gives way.
            line(ui, name, &font::BOLD, m.body, color).no_shrink();
            about(ui);
            ui.spacer();
        })
        .gap(ARROW_GAP)
        .align_children(Align::Center)
        .pad_left(if m.back { 0 } else { LEADING })
        .fill_width()
        .height(m.header);
        super::rule(ui, 0);
    })
    .fill_width();
}

/// The way back, for touch alone, where the board has touch: the keys have
/// Back. Its place is the header's height; a finger near it takes it.
fn back(ui: &mut Ui, m: &'static Metrics) {
    if !m.back {
        return;
    }
    ui.button(BACK, |ui, back| {
        ui.mask(&icon::BACK)
            .color(if back.pressed {
                theme::TEXT
            } else {
                theme::TEXT_TERTIARY
            })
            .align(Alignment::LEFT);
    })
    .pad_left(ARROW_INSET)
    .height(m.header)
    .role(Role::Pointer)
    .on_press(State::back);
}

/// The messages, oldest first, ending at the composer. History shorter than
/// the space sits on the composer. A message sent brings the newest into
/// view, however far back the history was read.
fn history(state: &State, ui: &mut Ui, chat: ChatId, acting_on: Option<MessageId>, open: bool) {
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

/// A message in its bubble, ringed while its actions are open or it is
/// focused. Mine are in the color that says who can read them: green in an
/// `open` channel, violet when sent under forward secrecy. Its text wraps
/// to fit; a short bubble keeps to its side.
fn bubble<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    message: &Message,
    acting_on: bool,
    open: bool,
) -> super::Node<'a, kind::Button> {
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
    .on_press(move |s| {
        if missing {
            s.ask_for_missing(id);
        } else {
            s.open_actions(id);
        }
    })
}

/// The message a bubble answers, over its text.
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

/// The composer folded to one dim line: the draft, or where one would go.
/// Focusable, so turning past the newest message reaches the composer.
fn folded_bar(ui: &mut Ui, m: &'static Metrics, draft: &str, name: &str) {
    ui.button(keys::COMPOSER, |ui, _| {
        ui.row(|ui| {
            ui.mask(&icon::PENCIL).color(theme::TEXT_TERTIARY);
            if draft.is_empty() {
                line(
                    ui,
                    format_args!("Message {name}"),
                    &font::REGULAR,
                    m.small,
                    theme::TEXT_TERTIARY,
                );
            } else {
                line(ui, draft, &font::REGULAR, m.small, theme::TEXT_SECONDARY);
            }
        })
        .gap(4)
        .pad_left(8)
        .fill_width()
        .height(BAR)
        .align_children(Align::Center)
        .fill(theme::CHROME);
        super::rule(ui, 0).align(Alignment::TOP);
    })
    .fill_width();
}

/// Who and what the draft replies to.
fn quote(ui: &mut Ui, m: &'static Metrics, message: &Message, chat_name: &str) {
    let whom = match (message.direction, &message.sender) {
        (Direction::Outbound, _) => "yourself",
        (Direction::Inbound, Some(sender)) => sender.name.as_str(),
        (Direction::Inbound, None) => chat_name,
    };
    ui.row(|ui| {
        ui.rect().fill(theme::ACCENT).radius(2).size(3, QUOTE - 6);
        ui.column(|ui| {
            line(
                ui,
                format_args!("Replying to {whom}"),
                &font::BOLD,
                m.small,
                theme::ACCENT,
            );
            line(
                ui,
                message.text.as_str(),
                &font::REGULAR,
                m.secondary,
                theme::TEXT_SECONDARY,
            );
        })
        .align_children(Align::Start);
    })
    .gap(9)
    .pad_left(12)
    .pad_right(SIDE)
    .align_children(Align::Center)
    .fill_width()
    .height(QUOTE);
}

/// What pressing a message gives: reactions first, then Reply, View member
/// where a member sent it, and Details. At the top of the screen beside the
/// history; Backspace closes it, and typing closes it and goes to the
/// composer.
fn actions_menu(ui: &mut Ui, m: &'static Metrics, mine: Option<Reaction>, member: bool) {
    ui.floating(|ui| {
        ui.row(|ui| {
            for reaction in Reaction::ALL {
                pad(ui, keys::reaction(reaction), mine == Some(reaction), |ui| {
                    face(ui, reaction, m.body);
                })
                .on_press(move |s| s.react_from_actions(reaction));
            }
            // Any other reaction of mine shows on More.
            let other = mine.filter(|r| !Reaction::ALL.contains(r));
            pad(
                ui,
                keys::MORE_REACTIONS,
                other.is_some(),
                |ui| match other {
                    Some(reaction) => face(ui, reaction, m.body),
                    None => _ = ui.mask(&icon::ADD).color(theme::TEXT_SECONDARY),
                },
            )
            .on_press(State::more_reactions_from_actions);
        })
        .gap(PAD_GAP)
        .pad_left(PALETTE_INSET)
        .height(PALETTE)
        .align_children(Align::Center)
        .fill_width();
        ui.rect().fill(theme::MENU_LINE).height(1).fill_width();
        menu_item(ui, m, "Reply", keys::REPLY, theme::TEXT)
            .margin_y(2)
            .on_press(State::reply_from_actions);
        if member {
            menu_item(ui, m, "View member", keys::VIEW_MEMBER, theme::TEXT)
                .on_press(State::view_member_from_actions);
        }
        menu_item(ui, m, "Details", keys::DETAILS, theme::TEXT)
            .on_press(State::details_from_actions);
    })
    .width(MENU_WIDTH)
    .pad_bottom(6)
    .margin_top(m.strip + m.header + 6)
    .margin_right(SIDE)
    .align(Alignment::TOP_RIGHT)
    .fill(theme::MENU)
    .radius(12)
    .border(1, theme::MENU_LINE)
    .shadow(Shadow {
        offset: Point::new(1, 3),
        color: Rgb565::new(0, 0, 0),
    })
    .modal()
    .on_back(State::close_actions)
    .on_key(|s, key| match key {
        Key::Character(_) | Key::Enter => {
            s.close_actions();
            s.focus().request(keys::COMPOSER);
            KeyResponse::Redirect
        }
        _ => KeyResponse::Ignored,
    });
}

/// A reaction as its emoji, set beside text `size` pixels to the em.
fn face(ui: &mut Ui, reaction: Reaction, size: u32) {
    ui.text(reaction.face()).font(&font::REGULAR, size).lines(1);
}

/// One of the palette's pads, ringed while focused and faintly while it is
/// mine.
fn pad<'a>(
    ui: &'a mut Ui,
    key: FocusKey,
    chosen: bool,
    face: impl FnOnce(&mut Ui),
) -> super::Node<'a, kind::Button> {
    ui.button(key, |ui, pad| {
        ui.stack(|ui| {
            ui.column(face).align(Alignment::CENTER);
        })
        .size(PAD, PAD)
        .fill(theme::REACTION_PAD)
        .radius(PAD / 2)
        .when(pad.focused, |pad| pad.border(2, theme::ACCENT))
        .when(!pad.focused && chosen, |pad| {
            pad.border(2, theme::TEXT_TERTIARY)
        });
    })
}

/// One of the menu's actions.
fn menu_item<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    text: &str,
    key: FocusKey,
    color: Rgb565,
) -> super::Node<'a, kind::Button> {
    ui.button(key, |ui, item| {
        let face = if item.focused {
            &font::BOLD
        } else {
            &font::REGULAR
        };
        line(ui, text, face, m.body, color)
            .pad_left(11)
            .fill_width()
            .height(ITEM - 2)
            .radius(7)
            .when(item.focused, |look| {
                look.fill(theme::FOCUS).border(2, theme::ACCENT)
            });
    })
    .fill_width()
    .pad_x(ITEM_INSET)
    .pad_bottom(2)
}

/// Clearing the conversation, asked to be confirmed: Cancel is focused.
fn clear_card(ui: &mut Ui, m: &'static Metrics, messages: usize) {
    card(ui, m, 300, Align::Center, State::cancel_ask, |ui| {
        let noun = if messages == 1 { "message" } else { "messages" };
        choice(
            ui,
            m,
            format_args!("Clear {messages} {noun}"),
            keys::CLEAR_CONFIRM,
            theme::RED,
            None,
        )
        .on_press(State::clear_messages);
        choice(ui, m, "Cancel", keys::CLEAR_CANCEL, theme::TEXT, None).on_press(State::cancel_ask);
    });
}
