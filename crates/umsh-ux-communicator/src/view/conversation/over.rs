//! What opens over the conversation: a message's actions.

use umsh_embedded_gui::prelude::*;

use super::super::reaction::face;
use super::super::{Node, Ui, icon, line};
use super::SIDE;
use crate::board::Metrics;
use crate::message_text::{CardItem, Over};
use crate::model::{Reaction, State};
use crate::nav::keys;
use crate::{font, theme};

/// The actions menu: its palette's row, a pad, the room between pads, its
/// inset, and its width, which the palette's seven pads set.
const PALETTE: u32 = 44;
const PAD: u32 = 34;
const PAD_GAP: u32 = 3;
const PALETTE_INSET: u32 = 8;
const MENU_WIDTH: u32 = 2 * PALETTE_INSET + 7 * PAD + 6 * PAD_GAP;
const ITEM: u32 = 32;
const ITEM_INSET: u32 = 5;

/// What opens over the conversation, built last so that it lies over it.
#[inline(never)]
pub(super) fn view(ui: &mut Ui, m: &'static Metrics, over: &Over) {
    match over {
        Over::Actions { mine, member, card } => {
            actions_menu(ui, m, *mine, *member, card.as_ref());
        }
        Over::Unconfirmed
        | Over::Resend
        | Over::ConfirmDelete
        | Over::CertifyEmergency { .. }
        | Over::Learned(_) => {}
    }
}

/// What pressing a message gives: reactions first, then what its card
/// offers, Reply, View member where a member sent it, and Details. At the
/// top of the screen beside the history; Backspace closes it, and typing
/// closes it and goes to the composer.
#[inline(never)]
fn actions_menu(
    ui: &mut Ui,
    m: &'static Metrics,
    mine: Option<Reaction>,
    member: bool,
    card: Option<&CardItem>,
) {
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
            .margin_bottom(2)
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

/// One of the menu's actions.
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
