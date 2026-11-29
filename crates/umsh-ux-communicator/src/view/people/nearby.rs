//! Add peer's Nearby: the devices that have Add peer open too, each by its
//! model and its color for this visit and nothing of whose it is, then
//! Enter an address and Show my code. The header shows this device's own
//! color. A device that asks to exchange opens a card over the list.
//! Backspace goes back.

use umsh_embedded_gui::prelude::*;

use super::{glyph, nearness};
use crate::board::Metrics;
use crate::model::{Exchange, NearbyDevice, State};
use crate::nav::keys;
use crate::peer_text::model_name;
use crate::view::header::header;
use crate::view::rows::{AVATAR, ROW, RowLook, TEXT_X, list_row};
use crate::view::setting::{End, Row, card, choice, shell};
use crate::view::{Ui, line, list};
use crate::{font, theme};

/// The header's glyph of this device.
const SMALL: u32 = 26;
/// The section label's height, and how far it and the You mark sit in.
const LABEL: u32 = 26;
const INSET: u32 = 12;
/// The card asking to exchange.
const CARD_WIDTH: u32 = 330;
const CARD_HEAD: u32 = 56;

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let devices = &state.meet.devices;
    shell(ui, |ui| {
        ui.stack(|ui| {
            header(ui, m, "Add peer", None, None, State::back);
            if let Some(color) = state.meet.own_color {
                you(ui, m, color);
            }
        })
        .fill_width();
        ui.text_static("Nearby")
            .font(&font::BOLD, m.small)
            .color(theme::TEXT_SECONDARY)
            .lines(1)
            .pad_left(INSET)
            .fill_width()
            .height(LABEL);
        list(ui, |ui| {
            ui.list(
                devices.len(),
                Extent::Fixed(ROW),
                |i| keys::nearby(devices[i].id),
                |ui, i, key| row(ui, m, key, devices[i]),
            );
            Row::new("Enter an address", keys::ENTER_ADDRESS)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_enter_address);
            Row::new("Show my code", keys::SHOW_MY_CODE)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::show_my_code);
        })
        .fill_height();
    })
    .on_back(State::back);
    if let Exchange::Asked(device) = state.meet.exchange {
        asked_card(ui, m, device);
    }
}

/// This device's color for this visit, beside You, at the header's end.
fn you(ui: &mut Ui, m: &'static Metrics, color: u32) {
    ui.row(|ui| {
        line(
            ui,
            "You",
            &font::SEMIBOLD,
            m.secondary,
            theme::TEXT_TERTIARY,
        );
        glyph(ui, color, SMALL);
    })
    .gap(6)
    .align_children(Align::Center)
    .margin_right(INSET)
    .align(Alignment::RIGHT);
}

/// A device's row: its glyph, its model, and how near it seems.
#[inline(never)]
fn row(ui: &mut Ui, m: &'static Metrics, key: FocusKey, device: NearbyDevice) {
    let id = device.id;
    list_row(ui, key, RowLook::default(), |ui, row| {
        let face = if row.focused {
            &font::BOLD
        } else {
            &font::SEMIBOLD
        };
        ui.row(|ui| {
            line(ui, model_name(device.model), face, m.body, theme::TEXT);
            ui.spacer();
            if let Some(near) = device.nearness {
                nearness(ui, near);
            }
        })
        .gap(8)
        .align_children(Align::Center)
        .pad_left(TEXT_X)
        .pad_right(10)
        .fill_width()
        .height(ROW);
        ui.stack(|ui| glyph(ui, device.color, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
    .on_press(move |s| s.ask_to_exchange(id));
}

/// The card a device asking to exchange opens: its model and color, and
/// the answers. Backspace, and a touch outside it, answer as Not now does.
#[inline(never)]
fn asked_card(ui: &mut Ui, m: &'static Metrics, device: NearbyDevice) {
    let not_now = |s: &mut State| s.answer_exchange(false);
    card(ui, m, CARD_WIDTH, Align::Center, not_now, |ui| {
        ui.row(|ui| {
            glyph(ui, device.color, AVATAR);
            ui.column(|ui| {
                line(
                    ui,
                    model_name(device.model),
                    &font::BOLD,
                    m.body,
                    theme::TEXT,
                );
                line(
                    ui,
                    "Exchange contacts?",
                    &font::REGULAR,
                    m.secondary,
                    theme::TEXT_SECONDARY,
                );
            })
            .align_children(Align::Start);
            ui.spacer();
        })
        .gap(10)
        .align_children(Align::Center)
        .pad_x(INSET)
        .fill_width()
        .height(CARD_HEAD);
        choice(ui, m, "Exchange", keys::EXCHANGE_ACCEPT, theme::TEXT, None)
            .on_press(|s| s.answer_exchange(true));
        choice(ui, m, "Not now", keys::EXCHANGE_DECLINE, theme::TEXT, None).on_press(not_now);
    });
}
