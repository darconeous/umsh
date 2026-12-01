//! Add group: one field takes a group's name or a `umsh:gk:`
//! invitation, and the line under it says which as it is typed. Join
//! unlocks once it names a group.

use heapless::String;

use crate::model::{GroupEntry, State};
use crate::nav::{GroupText, keys};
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
pub(super) fn add_group(state: &State, ui: &mut Ui, text: &GroupText) {
    let m = state.metrics();
    let entry = state.group_entry();
    let joinable = matches!(entry, GroupEntry::Public | GroupEntry::Private);
    let (said, color) = said(entry);
    page(ui, m, "Add group", State::back, |ui| {
        label(ui, m, "Group name or invitation").height(LABEL);
        field(ui, m, keys::GROUP_FIELD, text, State::group_text_mut)
            .font(&font::MONO, m.body)
            .max_lines(3)
            .caret_width(CARET)
            // Enter joins once the text names a group.
            .on_submit(State::add_group)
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
            State::add_group,
            End::Nothing,
        );
    });
}

/// What the text names, and what it still lacks, in the color it is said
/// in.
fn said(entry: GroupEntry) -> (String<40>, umsh_embedded_gui::Rgb565) {
    let mut text: String<40> = String::new();
    let color = match entry {
        GroupEntry::Empty => theme::TEXT_SECONDARY,
        GroupEntry::Invalid => {
            _ = text.push_str("Not a group");
            theme::AMBER
        }
        GroupEntry::Public => {
            _ = text.push_str("Public group");
            theme::TEXT_SECONDARY
        }
        GroupEntry::Partial { missing } => {
            let unit = if missing == 1 {
                "character"
            } else {
                "characters"
            };
            _ = core::fmt::write(
                &mut text,
                format_args!("Private group \u{B7} {missing} {unit} short"),
            );
            theme::AMBER
        }
        GroupEntry::Private => {
            _ = text.push_str("Private group");
            theme::TEXT_SECONDARY
        }
    };
    (text, color)
}
