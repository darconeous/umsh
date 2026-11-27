//! Add peer's screens (Nearby, an exchange in its place, Enter an
//! address), a saved peer's Share contact, and Join; and the pieces they share: a
//! device before anything is exchanged, and how near it seems.

use umsh_embedded_gui::prelude::*;

use crate::avatar::{Outline, PeerShape};
use crate::model::State;
use crate::nav::Screen;
use crate::theme;
use crate::view::{Ui, avatar, icon};

mod enter_address;
mod exchange;
mod join;
mod nearby;
mod share_contact;

/// The body of the people screen `state` shows: each builder draws nothing
/// where what it shows is gone.
#[inline(never)]
pub(crate) fn body(state: &State, ui: &mut Ui) {
    match state.screen() {
        Screen::Nearby { .. } => nearby::view(state, ui),
        Screen::Exchange { .. } => exchange::view(state, ui),
        Screen::EnterAddress { text, .. } => enter_address::view(state, ui, text),
        Screen::ShareContact { peer, .. } => share_contact::view(state, ui, *peer),
        Screen::Join { invite, name, .. } => join::view(state, ui, invite, name),
        _ => {}
    }
}

/// A device before anything is exchanged: its color for this visit, and
/// the outline of a handheld, never an avatar. `size` is a row's avatar
/// (34) or a header's (26).
pub(super) fn glyph(ui: &mut Ui, color: u32, size: u32) {
    let outline = if size == crate::view::rows::AVATAR {
        &icon::HANDHELD_34
    } else {
        &icon::HANDHELD_26
    };
    ui.stack(|ui| {
        if let Some(mask) = avatar::mask(Outline::Peer(PeerShape::Circle), size) {
            ui.mask(mask).color(theme::session(color));
        }
        ui.mask(outline).color(theme::BACKGROUND);
    })
    .align_children(Alignment::CENTER)
    .size(size, size);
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
