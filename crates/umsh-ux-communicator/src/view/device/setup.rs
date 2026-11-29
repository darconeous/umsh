//! First run's own pages: what to call this node, and that it is set up.
//! Its radio profile and time zone are the pages Device has.

use crate::model::State;
use crate::nav::{NameText, keys};
use crate::view::Ui;
use crate::view::form::{detail_head, field, label, note};
use crate::view::setting::{End, Row, shell};
use crate::{font, theme};

const TOP: u32 = 6;
const LABEL: u32 = 22;
const CARET: u32 = 3;
const NOTE: u32 = 26;

/// The welcome, and what to call this node. Nothing comes before it, so
/// Backspace only ever edits the name.
#[inline(never)]
pub(super) fn name(state: &State, ui: &mut Ui, text: &NameText) {
    let m = state.metrics();
    let address = state.node.address();
    let start = address.get(..4).unwrap_or("");
    shell(ui, |ui| {
        detail_head(
            ui,
            m,
            &state.node.avatar(),
            "Welcome to UMSH",
            format_args!("This device is {start}"),
            None,
        );
        label(ui, m, "What to call you").height(LABEL);
        field(ui, m, keys::NAME_FIELD, text, State::name_text_mut)
            .caret_width(CARET)
            .on_submit(State::continue_setup)
            .on_active(State::field_active);
        note(ui, m, "Nearby nodes see this name.")
            .font(&font::MEDIUM, m.small)
            .color(theme::TEXT_TERTIARY)
            .height(NOTE);
        Row::new("Continue", keys::CONTINUE)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::continue_setup);
    })
    .pad_top(TOP);
}

/// Set up: Add peers next. Backspace goes to the Chats list instead.
#[inline(never)]
pub(super) fn done(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    shell(ui, |ui| {
        detail_head(
            ui,
            m,
            &state.node.avatar(),
            "You're all set",
            state.status.device_name.as_str(),
            None,
        );
        note(ui, m, "Next, add peers to talk to.")
            .font(&font::MEDIUM, m.small)
            .color(theme::TEXT_TERTIARY)
            .height(NOTE);
        Row::new("Add peers", keys::CONTINUE)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::add_peers_after_setup);
    })
    .pad_top(TOP)
    .on_back(State::leave_setup);
}
