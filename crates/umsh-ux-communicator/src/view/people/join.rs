//! A channel an invitation offers, before it is joined: what it is, who
//! can read it, the name it will have here, which pressing edits in place,
//! and Join channel. Nothing is joined or sent until Join channel.
//! Backspace, and the header's arrow, go back.

use umsh_embedded_gui::prelude::*;

use crate::model::{Invite, State};
use crate::nav::{JoinName, keys};
use crate::view::Ui;
use crate::view::form::{self, detail_head, edited_name};
use crate::view::header::header;
use crate::view::setting::{ROW, shell};
use crate::{font, theme};

/// Join channel's outline from the screen's edges, and its corners.
const BUTTON_MARGIN: u32 = 4;
const RADIUS: u32 = 8;

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, invite: &Invite, name: &JoinName) {
    let m = state.metrics();
    let (kind, warning) = if invite.access.is_open() {
        ("Public channel", "Anyone who knows the name can read it.")
    } else {
        (
            "Private channel",
            "Anyone with this invite can read and post.",
        )
    };
    shell(ui, |ui| {
        header(ui, m, "Join channel", None, None, State::back);
        detail_head(ui, m, &invite.avatar(), invite.title().as_ref(), kind, None);
        form::warning(ui, m, warning);
        edited_name(
            ui,
            m,
            "Name",
            keys::JOIN_NAME,
            name,
            State::join_name_mut,
            State::field_active,
            ROW,
        );
        ui.button(keys::JOIN_CHANNEL, |ui, button| {
            ui.stack(|ui| {
                ui.text_static("Join channel")
                    .font(&font::BOLD, m.body)
                    .color(theme::ACCENT)
                    .lines(1);
            })
            .align_children(Alignment::CENTER)
            .fill_width()
            .height(ROW - 2)
            .radius(RADIUS)
            .when(button.focused, |look| {
                look.fill(theme::FOCUS).border(2, theme::ACCENT)
            });
        })
        .fill_width()
        .pad_x(BUTTON_MARGIN)
        .pad_y(1)
        .on_press(State::join);
    })
    .on_back(State::back);
}
