//! What opens over the conversation: a message's actions, an unconfirmed
//! message's, and the cards that ask before sending again, deleting,
//! sending on `EMERGENCY`, or switching to a learned route.
//!
//! Every kind opens in the one floating place, built last: switching from
//! one kind to another (Delete's menu item to its card) changes what it
//! holds at once, and only opening and closing fade, as Buoyant's single
//! popover did. Each kind's Backspace, or a touch outside it, is its own
//! cancel; nav never opens a menu and a card together.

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
const LEARNED_WIDTH: u32 = 400;
/// The `EMERGENCY` warning's corners, and its margin from the screen's
/// sides.
const WARNING_RADIUS: u16 = 12;
const WARNING_MARGIN: u32 = 8;

/// What opens over the conversation, built last so that it lies over it.
#[inline(never)]
pub(super) fn view(ui: &mut Ui, m: &'static Metrics, over: &Over) {
    match over {
        Over::Actions { mine, member, card } => {
            actions_menu(ui, m, *mine, *member, card.as_ref());
        }
        Over::Unconfirmed => unconfirmed_menu(ui, m),
        Over::Resend => resend_card(ui, m),
        Over::ConfirmDelete => delete_card(ui, m),
        Over::CertifyEmergency { sends } => emergency_card(ui, m, *sends),
        Over::Learned(learned) => learned_card(ui, m, learned),
    }
}

/// What pressing a message gives: reactions first, then what its card
/// offers, Reply, View member where a member sent it, and Details.
#[inline(never)]
fn actions_menu(
    ui: &mut Ui,
    m: &'static Metrics,
    mine: Option<Reaction>,
    member: bool,
    card: Option<&CardItem>,
) {
    menu_frame(ui, m, |ui| {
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
                menu_item(ui, m, text, keys::JOIN, theme::TEXT)
                    .margin_top(2)
                    .on_press(State::join_from_actions);
            }
            Some(CardItem::Show(text)) => {
                menu_item(ui, m, text, keys::VIEW_CONTACT, theme::TEXT)
                    .margin_top(2)
                    .on_press(State::view_contact_from_actions);
            }
            None => {}
        }
        menu_item(ui, m, "Reply", keys::REPLY, theme::TEXT)
            .margin_top(if card.is_some() { 0 } else { 2 })
            .on_press(State::reply_from_actions);
        if member {
            menu_item(ui, m, "View member", keys::VIEW_MEMBER, theme::TEXT)
                .on_press(State::view_member_from_actions);
        }
        menu_item(ui, m, "Details", keys::DETAILS, theme::TEXT)
            .on_press(State::details_from_actions);
    });
}

/// What pressing an unconfirmed or undelivered message gives: Retry,
/// Details, and Delete.
#[inline(never)]
fn unconfirmed_menu(ui: &mut Ui, m: &'static Metrics) {
    menu_frame(ui, m, |ui| {
        menu_item(ui, m, "Retry", keys::RETRY, theme::TEXT)
            .margin_top(6)
            .on_press(State::retry_from_actions);
        menu_item(ui, m, "Details", keys::DETAILS, theme::TEXT)
            .on_press(State::details_from_actions);
        menu_item(ui, m, "Delete", keys::DELETE_MESSAGE, theme::RED)
            .on_press(State::ask_delete_message);
    });
}

/// A message's menu around `content`, at the top of the screen beside the
/// history, fading in and out. Backspace closes it, and typing closes it
/// and goes to the composer.
#[inline(never)]
fn menu_frame(ui: &mut Ui, m: &'static Metrics, content: impl FnOnce(&mut Ui)) {
    ui.floating(content)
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

/// One of the menu's actions, in `color`.
#[inline(never)]
fn menu_item<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    text: &str,
    key: FocusKey,
    color: Rgb565,
) -> Node<'a, kind::Button> {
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
                "Send without forward secrecy",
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

/// Deleting an unconfirmed message, asking to be confirmed, Cancel
/// focused.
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
