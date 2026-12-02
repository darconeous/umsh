//! Add peer's screens (the radar, the code an exchange compares in its
//! place, Enter address), a saved peer's Share contact, and Join; and the
//! pieces they share: a device before anything is exchanged, and how near
//! it seems.

use umsh_embedded_gui::Mask;
use umsh_embedded_gui::prelude::*;

use crate::avatar::{Outline, PeerShape};
use crate::model::State;
use crate::models::{self, Form};
use crate::nav::Screen;
use crate::theme;
use crate::view::{Ui, avatar, icon};

mod enter_address;
mod exchange;
mod join;
mod radar;
mod share_contact;

/// The body of the people screen `state` shows: each builder draws nothing
/// where what it shows is gone.
#[inline(never)]
pub(crate) fn body(state: &State, ui: &mut Ui) {
    match state.screen() {
        Screen::Nearby { .. } => radar::view(state, ui),
        Screen::Exchange { .. } => exchange::view(state, ui),
        Screen::EnterAddress { text, .. } => enter_address::view(state, ui, text),
        Screen::ShareContact { peer, .. } => share_contact::view(state, ui, *peer),
        Screen::Join { invite, name, .. } => join::view(state, ui, invite, name),
        _ => {}
    }
}

/// A device before anything is exchanged: its color for this visit, and
/// the outline of its kind of hardware (`model`'s), never an avatar.
/// `size` is the radar's and a row's (34) or a header's (26).
pub(super) fn glyph(ui: &mut Ui, color: u32, size: u32, model: u16) {
    ui.stack(|ui| {
        if let Some(mask) = disc_mask(size) {
            ui.mask(mask).color(theme::session(color));
        }
        ui.mask(outline(size, models::form(model)))
            .color(theme::BACKGROUND);
    })
    .align_children(Alignment::CENTER)
    .size(size, size);
}

/// A disc `size` across, as the glyphs' are drawn.
pub(super) fn disc_mask(size: u32) -> Option<&'static Mask> {
    avatar::mask(Outline::Peer(PeerShape::Circle), size)
}

/// The outline of a device of `form`, for a glyph `size` across.
pub(super) fn outline(size: u32, form: Form) -> &'static Mask {
    match (form, size >= 34) {
        (Form::Handheld, true) => &icon::HANDHELD_34,
        (Form::Handheld, false) => &icon::HANDHELD_26,
        (Form::Phone, true) => &icon::PHONE_34,
        (Form::Phone, false) => &icon::PHONE_26,
    }
}

/// A device named in a line of text, by its color alone: a disc `size`
/// across.
pub(super) fn inline_disc(ui: &mut Ui, color: u32, size: u32) {
    ui.circle().fill(theme::session(color)).size(size, size);
}

/// How near a device seems: the arcs lit from the inside out, `near` of
/// three.
pub(super) fn nearness(ui: &mut Ui, near: u8) {
    let arc = |shown: u8| {
        if near >= shown {
            theme::ACCENT
        } else {
            theme::NEAR_UNLIT
        }
    };
    ui.stack(|ui| {
        ui.mask(&icon::NEAR_DOT).color(theme::ACCENT);
        ui.mask(&icon::NEAR_1).color(arc(1));
        ui.mask(&icon::NEAR_2).color(arc(2));
        ui.mask(&icon::NEAR_3).color(arc(3));
    })
    .align_children(Alignment::CENTER);
}
