//! Add channel: one field takes a channel's name or a `umsh:gk:`
//! invitation, and the line under it says which as it is typed. Join
//! unlocks once it names a channel.

use heapless::String;

use crate::model::{ChannelEntry, State};
use crate::nav::{ChannelText, keys};
use crate::view::Ui;
use crate::view::form::{field, label, note, submit};
use crate::view::setting::End;
use crate::view::setting::page;
use crate::{font, theme};

/// The label over the field, and the line under it.
const LABEL: u32 = 24;
const NOTE: u32 = 30;
const CARET: u32 = 3;

#[inline(never)]
pub(super) fn add_channel(state: &State, ui: &mut Ui, text: &ChannelText) {
    let m = state.metrics();
    let entry = state.channel_entry();
    let joinable = matches!(entry, ChannelEntry::Named | ChannelEntry::Private);
    let (said, color) = said(entry);
    page(ui, m, "Add channel", State::back, |ui| {
        label(ui, m, "Channel name or invitation").height(LABEL);
        field(ui, m, keys::CHANNEL_FIELD, text, State::channel_text_mut)
            .font(&font::MONO, m.body)
            .max_lines(3)
            .caret_width(CARET)
            // Enter joins once the text names a channel.
            .on_submit(State::add_channel)
            .on_active(State::field_active);
        note(ui, m, said.as_str())
            .font(&font::SEMIBOLD, m.small)
            .color(color)
            .lines(1)
            .height(NOTE);
        submit(
            ui,
            m,
            "Join",
            keys::JOIN_ENTRY,
            joinable,
            State::add_channel,
            End::Nothing,
        );
    });
}

/// What the text names, and what it still lacks, in the color it is said
/// in.
fn said(entry: ChannelEntry) -> (String<40>, umsh_embedded_gui::Rgb565) {
    let mut text: String<40> = String::new();
    let color = match entry {
        ChannelEntry::Empty => theme::TEXT_SECONDARY,
        ChannelEntry::Invalid => {
            _ = text.push_str("Not a channel");
            theme::AMBER
        }
        ChannelEntry::Named => {
            _ = text.push_str("Named channel");
            theme::TEXT_SECONDARY
        }
        ChannelEntry::Partial { missing } => {
            let unit = if missing == 1 {
                "character"
            } else {
                "characters"
            };
            _ = core::fmt::write(
                &mut text,
                format_args!("Private channel \u{B7} {missing} {unit} short"),
            );
            theme::AMBER
        }
        ChannelEntry::Private => {
            _ = text.push_str("Private channel");
            theme::TEXT_SECONDARY
        }
    };
    (text, color)
}
