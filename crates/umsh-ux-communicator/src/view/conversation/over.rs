//! What opens over the conversation: a message's actions, an unconfirmed
//! message's, and the cards that ask before sending again, deleting,
//! sending on `EMERGENCY`, or switching to a learned route.
//!
//! Every kind opens in the one floating place, built last: switching from one
//! kind to another (Delete's menu item to its card) changes what it holds at
//! once, and only opening and closing fade. Each kind's Backspace, or a touch
//! outside it, is its own cancel; nav never opens a menu and a card together.

use umsh_embedded_gui::prelude::*;

use super::super::reaction::face;
use super::super::setting::{card, choice};
use super::super::{Node, Ui, icon, line};
use super::SIDE;
use crate::board::Metrics;
use crate::message_text::{CardItem, EMERGENCY_PUBLIC, EMERGENCY_USE, Over};
use crate::model::{self, LearnedRoute, Reaction, State};
use crate::nav::keys;
use crate::view::POPOVER_MOTION;
use crate::{font, theme};

/// The actions menu: its palette's row, a pad, the room between pads, its
/// inset, and its width, which the palette's seven pads set.
const PALETTE: u32 = 44;
const PAD: u32 = 34;
const PAD_GAP: u32 = 3;
const PALETTE_INSET: u32 = 8;
const MENU_WIDTH: u32 = 2 * PALETTE_INSET + 7 * PAD + 6 * PAD_GAP;
/// A menu item, and its focused look inside it.
const ITEM: u32 = 32;
const ITEM_INSET: u32 = 5;
/// The cards' widths.
const RESEND_WIDTH: u32 = 360;
const LEAVE_EDIT_WIDTH: u32 = 260;
const LEARNED_WIDTH: u32 = 400;
/// The `EMERGENCY` warning's corners, and its margin from the screen's
/// sides.
const WARNING_RADIUS: u16 = 12;
const WARNING_MARGIN: u32 = 8;

/// What opens over the conversation, built last so that it lies over it.
#[inline(never)]
pub(super) fn view(ui: &mut Ui, m: &'static Metrics, over: &Over) {
    match over {
        Over::Actions {
            mine,
            member,
            card,
            card_limited,
            outbound,
            revisable,
            repairable,
        } => {
            let item = Items {
                card: card.as_ref(),
                card_limited: *card_limited,
                outbound: *outbound,
                revisable: *revisable,
                repairable: *repairable,
            };
            actions_menu(ui, m, *mine, *member, item);
        }
        Over::Unconfirmed(revisable) => unconfirmed_menu(ui, m, *revisable),
        Over::Resend => resend_card(ui, m),
        Over::ConfirmDelete => delete_card(ui, m),
        Over::LeaveEdit => leave_edit_card(ui, m),
        Over::CertifyEmergency { sends } => emergency_card(ui, m, *sends),
        Over::Learned(learned) => learned_card(ui, m, learned),
    }
}

/// What a message's actions menu offers besides its reactions.
struct Items<'a> {
    card: Option<&'a CardItem>,
    /// The device's limits cover what the card offers.
    card_limited: bool,
    /// The message is mine, and opens its menu on the other side.
    outbound: bool,
    revisable: model::Revisable,
    repairable: bool,
}

/// What pressing a message gives: reactions first, then what its card
/// offers, Reply, Ask for missing parts while they can be, Edit while my
/// message can be, View member where a member sent it, Details, and Delete
/// on my message. The menu for mine opens on the other side, clear of it.
#[inline(never)]
fn actions_menu(
    ui: &mut Ui,
    m: &'static Metrics,
    mine: Option<Reaction>,
    member: bool,
    Items {
        card,
        card_limited,
        outbound,
        revisable,
        repairable,
    }: Items<'_>,
) {
    let items = 2
        + u32::from(card.is_some())
        + u32::from(repairable)
        + u32::from(revisable.edit)
        + u32::from(member)
        + u32::from(revisable.delete);
    let (top, item) = menu_layout(m, PALETTE + 1 + 2, items);
    menu_frame(ui, outbound, top, |ui| {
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
        // A card is for what it offers, first.
        match card {
            Some(CardItem::Join(text)) => {
                menu_item_limited(ui, m, text, keys::JOIN, theme::TEXT, item, card_limited)
                    .margin_top(2)
                    .on_press(State::join_from_actions);
            }
            Some(CardItem::Show(text)) => {
                menu_item_limited(
                    ui,
                    m,
                    text,
                    keys::VIEW_CONTACT,
                    theme::TEXT,
                    item,
                    card_limited,
                )
                .margin_top(2)
                .on_press(State::view_contact_from_actions);
            }
            None => {}
        }
        menu_item(ui, m, "Reply", keys::REPLY, theme::TEXT, item)
            .margin_top(if card.is_some() { 0 } else { 2 })
            .on_press(State::reply_from_actions);
        if repairable {
            menu_item(
                ui,
                m,
                "Ask for missing parts",
                keys::ASK_PARTS,
                theme::TEXT,
                item,
            )
            .on_press(State::ask_parts_from_actions);
        }
        if revisable.edit {
            menu_item(ui, m, "Edit", keys::EDIT_MESSAGE, theme::TEXT, item)
                .on_press(State::edit_from_actions);
        }
        if member {
            menu_item(ui, m, "View member", keys::VIEW_MEMBER, theme::TEXT, item)
                .on_press(State::view_member_from_actions);
        }
        menu_item(ui, m, "Details", keys::DETAILS, theme::TEXT, item)
            .on_press(State::details_from_actions);
        if revisable.delete {
            menu_item(ui, m, "Delete", keys::DELETE_MESSAGE, theme::RED, item)
                .on_press(State::ask_delete_message);
        }
    });
}

/// What pressing an unconfirmed or undelivered message of mine gives:
/// Retry, Edit while it can be, Details, and Delete.
#[inline(never)]
fn unconfirmed_menu(ui: &mut Ui, m: &'static Metrics, revisable: model::Revisable) {
    let items = 2 + u32::from(revisable.edit) + u32::from(revisable.delete);
    let (top, item) = menu_layout(m, 6, items);
    menu_frame(ui, true, top, |ui| {
        menu_item(ui, m, "Retry", keys::RETRY, theme::TEXT, item)
            .margin_top(6)
            .on_press(State::retry_from_actions);
        if revisable.edit {
            menu_item(ui, m, "Edit", keys::EDIT_MESSAGE, theme::TEXT, item)
                .on_press(State::edit_from_actions);
        }
        menu_item(ui, m, "Details", keys::DETAILS, theme::TEXT, item)
            .on_press(State::details_from_actions);
        if revisable.delete {
            menu_item(ui, m, "Delete", keys::DELETE_MESSAGE, theme::RED, item)
                .on_press(State::ask_delete_message);
        }
    });
}

/// The foot of a message's menu, and the shortest its items get.
const FOOT: u32 = 6;
const ITEM_LEAST: u32 = 26;

/// Where a message's menu of `items` items under `fixed` more starts, and
/// how tall its items are: below the header; else, too tall for that, over
/// it; and its items shorter if even that is too little.
fn menu_layout(m: &Metrics, fixed: u32, items: u32) -> (u32, u32) {
    let below_header = m.strip + m.header + 6;
    if below_header + fixed + items * ITEM + FOOT <= m.height {
        return (below_header, ITEM);
    }
    let top = m.strip + 2;
    let room = m.height.saturating_sub(top + fixed + FOOT);
    (top, (room / items.max(1)).clamp(ITEM_LEAST, ITEM))
}

/// A message's menu around `content`, from `top`, beside the history,
/// fading in and out: on the right, or for a message of mine, which stands
/// on the right, on the left. Backspace closes it, and typing closes it and
/// goes to the composer.
#[inline(never)]
fn menu_frame(ui: &mut Ui, mine: bool, top: u32, content: impl FnOnce(&mut Ui)) {
    let frame = ui
        .floating(content)
        .width(MENU_WIDTH)
        .pad_bottom(FOOT)
        .margin_top(top);
    let frame = if mine {
        frame.margin_left(SIDE).align(Alignment::TOP_LEFT)
    } else {
        frame.margin_right(SIDE).align(Alignment::TOP_RIGHT)
    };
    frame
        .fill(theme::MENU)
        .radius(12)
        .border(1, theme::MENU_LINE)
        .shadow(Shadow {
            offset: Point::new(1, 3),
            color: Rgb565::new(0, 0, 0),
        })
        .modal()
        .fade(POPOVER_MOTION)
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

/// One of the palette's pads, ringed while focused and faintly while it is
/// mine.
fn pad<'a>(
    ui: &'a mut Ui,
    key: FocusKey,
    chosen: bool,
    face: impl FnOnce(&mut Ui),
) -> Node<'a, kind::Button> {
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

/// One of the menu's actions, in `color`, `height` tall.
#[inline(never)]
fn menu_item<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    text: &str,
    key: FocusKey,
    color: Rgb565,
    height: u32,
) -> Node<'a, kind::Button> {
    menu_item_limited(ui, m, text, key, color, height, false)
}

/// A [`menu_item`] with a padlock at its end while `limited`: the device's
/// limits cover it, and pressing it asks for the PIN first.
fn menu_item_limited<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    text: &str,
    key: FocusKey,
    color: Rgb565,
    height: u32,
    limited: bool,
) -> Node<'a, kind::Button> {
    ui.button(key, |ui, item| {
        let face = if item.focused {
            &font::BOLD
        } else {
            &font::REGULAR
        };
        if !limited {
            line(ui, text, face, m.body, color)
                .pad_left(11)
                .fill_width()
                .height(height - 2)
                .radius(7)
                .when(item.focused, |look| {
                    look.fill(theme::FOCUS).border(2, theme::ACCENT)
                });
            return;
        }
        ui.row(|ui| {
            line(ui, text, face, m.body, color);
            ui.spacer();
            ui.mask(&icon::LOCK_SMALL).color(theme::TEXT_SECONDARY);
        })
        .align_children(Align::Center)
        .pad_left(11)
        .pad_right(11)
        .fill_width()
        .height(height - 2)
        .radius(7)
        .when(item.focused, |look| {
            look.fill(theme::FOCUS).border(2, theme::ACCENT)
        });
    })
    .fill_width()
    .pad_x(ITEM_INSET)
    .pad_bottom(2)
}

/// How to send again a message that was to go under forward secrecy.
#[inline(never)]
fn resend_card(ui: &mut Ui, m: &'static Metrics) {
    card(
        ui,
        m,
        RESEND_WIDTH,
        Align::Center,
        State::cancel_resend,
        |ui| {
            choice(ui, m, "Try again", keys::RESEND, theme::TEXT, None).on_press(State::resend);
            choice(
                ui,
                m,
                "Send without PFS",
                keys::RESEND_WITHOUT_SECRECY,
                theme::TEXT,
                None,
            )
            .on_press(State::resend_without_secrecy);
            choice(ui, m, "Cancel", keys::RESEND_CANCEL, theme::TEXT, None)
                .on_press(State::cancel_resend);
        },
    );
}

/// Deleting a message of mine, or emptying the one being edited, asking to
/// be confirmed, Cancel focused. Cancel goes back to what asked.
#[inline(never)]
fn delete_card(ui: &mut Ui, m: &'static Metrics) {
    card(
        ui,
        m,
        RESEND_WIDTH,
        Align::Center,
        State::cancel_resend,
        |ui| {
            choice(
                ui,
                m,
                "Delete for everyone",
                keys::DELETE_MESSAGE_CONFIRM,
                theme::RED,
                None,
            )
            .on_press(State::delete_message);
            choice(
                ui,
                m,
                "Cancel",
                keys::DELETE_MESSAGE_CANCEL,
                theme::TEXT,
                None,
            )
            .on_press(State::cancel_resend);
        },
    );
}

/// Leaving an edit that changed the words: send it, discard it, or keep
/// editing, which is focused and what Backspace does.
#[inline(never)]
fn leave_edit_card(ui: &mut Ui, m: &'static Metrics) {
    card(
        ui,
        m,
        LEAVE_EDIT_WIDTH,
        Align::Center,
        State::keep_editing,
        |ui| {
            choice(ui, m, "Send edit", keys::EDIT_SEND, theme::TEXT, None)
                .on_press(State::send_edit_on_leaving);
            choice(ui, m, "Discard edit", keys::EDIT_DISCARD, theme::RED, None)
                .on_press(State::discard_edit);
            choice(ui, m, "Keep editing", keys::EDIT_KEEP, theme::TEXT, None)
                .on_press(State::keep_editing);
        },
    );
}

/// The learned route, offered in place of the one held by hand, Use
/// focused. Backspace keeps the manual route.
#[inline(never)]
fn learned_card(ui: &mut Ui, m: &'static Metrics, learned: &LearnedRoute) {
    card(
        ui,
        m,
        LEARNED_WIDTH,
        Align::Center,
        State::keep_manual_route,
        |ui| {
            ui.column(|ui| {
                line(
                    ui,
                    "Switch to the learned route?",
                    &font::BOLD,
                    m.body,
                    theme::TEXT,
                );
                line(
                    ui,
                    Learned(learned),
                    &font::REGULAR,
                    m.secondary,
                    theme::TEXT_SECONDARY,
                );
            })
            .gap(4)
            .align_children(Align::Start)
            .fill_width()
            .pad_x(16)
            .pad_top(8)
            .pad_bottom(6);
            choice(
                ui,
                m,
                "Use learned route",
                keys::LEARNED_USE,
                theme::TEXT,
                None,
            )
            .on_press(State::use_learned_route);
            choice(
                ui,
                m,
                "Keep manual route",
                keys::LEARNED_KEEP,
                theme::TEXT,
                None,
            )
            .on_press(State::keep_manual_route);
        },
    );
}

/// What the learned route is: its hops, and the repeater it goes through
/// first where it names one.
struct Learned<'a>(&'a LearnedRoute);

impl core::fmt::Display for Learned<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Learned: {}", model::hops_text(self.0.hops))?;
        match &self.0.via {
            Some(via) => write!(f, ", via {}", via.as_str()),
            None => Ok(()),
        }
    }
}

/// The warning before the first message sent on `EMERGENCY` since the
/// device started, in red so that it reads as no ordinary confirmation.
/// Cancel is focused, so that pressing twice in one place sends nothing.
/// Backspace, Cancel, or a touch outside it turns it down.
#[inline(never)]
fn emergency_card(ui: &mut Ui, m: &'static Metrics, sends: bool) {
    ui.floating(|ui| {
        ui.stack(|ui| {
            warning(ui, m, sends);
            // Its edge, over the bands' own corners.
            ui.rect()
                .fill_width()
                .fill_height()
                .radius(u32::from(WARNING_RADIUS))
                .border(2, theme::EMERGENCY);
        })
        .fill_width();
    })
    .width(m.width.saturating_sub(2 * WARNING_MARGIN))
    .align(Alignment::CENTER)
    // Over the middle of the room below the strip, as the cards.
    .margin_top(m.strip)
    .modal()
    .fade(POPOVER_MOTION)
    .on_back(State::decline_emergency);
}

/// The warning's bands: what it is, what `EMERGENCY` is for, and the
/// choice, Certify saying whether it `sends`.
#[inline(never)]
fn warning(ui: &mut Ui, m: &'static Metrics, sends: bool) {
    let top = Corners {
        top_left: WARNING_RADIUS,
        top_right: WARNING_RADIUS,
        ..Corners::NONE
    };
    let bottom = Corners {
        bottom_left: WARNING_RADIUS,
        bottom_right: WARNING_RADIUS,
        ..Corners::NONE
    };
    ui.column(|ui| {
        line(ui, "Emergencies Only", &font::BOLD, m.body, theme::TEXT)
            .fill_width()
            .pad_x(12)
            .pad_y(3)
            .fill(theme::EMERGENCY)
            .radius(top);
        ui.column(|ui| {
            for paragraph in [EMERGENCY_USE, EMERGENCY_PUBLIC] {
                ui.text_static(paragraph)
                    .font(&font::REGULAR, m.secondary)
                    .color(theme::TEXT)
                    .fill_width();
            }
        })
        .gap(4)
        .align_children(Align::Start)
        .fill_width()
        .pad_x(12)
        .pad_y(5)
        .fill(theme::EMERGENCY_FIELD);
        // Certify's words are the longer, and take what Cancel leaves.
        ui.row(|ui| {
            choice(ui, m, "Cancel", keys::EMERGENCY_CANCEL, theme::TEXT, None)
                .width(m.width / 3)
                .on_press(|s: &mut State| _ = s.decline_emergency());
            let certify = if sends { "Certify and Send" } else { "Certify" };
            choice(
                ui,
                m,
                certify,
                keys::EMERGENCY_CERTIFY,
                theme::EMERGENCY,
                None,
            )
            .on_press(State::certify_emergency);
        })
        .fill_width()
        .pad_top(3)
        .fill(theme::MENU)
        .radius(bottom);
    })
    .fill_width();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board::Board;

    /// The tallest message menu, a card's item, Reply, Edit, Details and
    /// Delete under the palette, fits on every board.
    #[test]
    fn the_tallest_menu_fits() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let fixed = PALETTE + 1 + 2;
            let (top, item) = menu_layout(m, fixed, 5);
            assert!(top + fixed + 5 * item + FOOT <= m.height, "{top} {item}");
            assert!(item >= ITEM_LEAST);
        }
    }
}
