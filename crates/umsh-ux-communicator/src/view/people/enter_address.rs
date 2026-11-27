//! Enter an address: one field takes a 44-character address or a
//! `umsh:n:` invitation. The address wraps at half its length so its
//! groups line up; the avatar appears from the first characters, and
//! Message unlocks when the address is whole. Backspace goes back.

use heapless::String;
use umsh_embedded_gui::Font;
use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{PeerEntry, State};
use crate::nav::{PeerText, keys};
use crate::view::form::{field, label, submit};
use crate::view::setting::{End, page};
use crate::view::{Ui, avatar, line};
use crate::{font, theme};

/// The label above the field.
const LABEL: u32 = 24;
/// How many characters a line of the field holds: half an address.
const COLUMN: u32 = 22;
const CARET: u32 = 3;
/// The field's text from the screen's edges, and from the field's.
const FIELD_INSET: u32 = 8;
const FIELD_PAD: u32 = 12;
/// The line under the field, its avatar, and its text from the edge.
const ENTRY: u32 = 44;
const AVATAR: u32 = 34;
const ENTRY_LEADING: u32 = 11;

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, text: &PeerText) {
    let m = state.metrics();
    let entry = state.peer_entry();
    let complete = matches!(entry, PeerEntry::Complete { .. });
    page(ui, m, "Enter an address", State::back, |ui| {
        label(ui, m, "Address or invitation").height(LABEL);
        field(ui, m, keys::PEER_FIELD, text, State::peer_text_mut)
            .font(&font::MONO, m.body)
            .max_lines(3)
            .caret_width(CARET)
            // Half an address to a line, so its groups line up.
            .pad_right(wrap_pad(m))
            // Enter messages the peer once the address is whole.
            .on_submit(State::message_entry)
            .on_active(State::field_active);
        entry_line(ui, m, &entry);
        submit(
            ui,
            m,
            "Message",
            keys::MESSAGE_PEER,
            complete,
            State::message_entry,
            End::Chevron,
        );
    });
}

/// The field's room past its text, so that a line of it holds [`COLUMN`]
/// characters of its monospaced face, and the caret after them.
fn wrap_pad(m: &Metrics) -> u32 {
    let advance = Font::advance(&font::MONO, "0", m.body);
    let text = COLUMN * advance + CARET;
    m.width
        .saturating_sub(2 * FIELD_INSET + FIELD_PAD + text)
        .max(FIELD_PAD)
}

/// Who the address belongs to as far as it goes, and what it still lacks.
fn entry_line(ui: &mut Ui, m: &'static Metrics, entry: &PeerEntry) {
    let (style, hint, note): (_, &str, Option<String<24>>) = match entry {
        PeerEntry::Empty => (None, "", None),
        PeerEntry::Invalid => (
            None,
            "",
            Some(String::try_from("Not an address").unwrap_or_default()),
        ),
        PeerEntry::Partial {
            avatar,
            hint,
            missing,
        } => {
            let mut note: String<24> = String::new();
            let unit = if *missing == 1 {
                "character"
            } else {
                "characters"
            };
            _ = core::fmt::write(&mut note, format_args!("{missing} more {unit}"));
            (avatar.as_ref(), hint.as_str(), Some(note))
        }
        PeerEntry::Complete { avatar, hint, .. } => (Some(avatar), hint.as_str(), None),
    };
    // The line centered down the band as a whole, as Buoyant rounds it.
    ui.stack(|ui| {
        ui.row(|ui| {
            if let Some(style) = style {
                avatar(ui, style, AVATAR);
            }
            ui.column(|ui| {
                if !hint.is_empty() {
                    line(ui, hint, &font::MONO_BOLD, m.body, theme::TEXT);
                }
                if let Some(note) = &note {
                    line(ui, note.as_str(), &font::SEMIBOLD, m.small, theme::AMBER);
                }
            })
            .align_children(Align::Start);
        })
        .gap(10)
        .align_children(Align::Center);
    })
    .align_children(Alignment::LEFT)
    .pad_left(ENTRY_LEADING)
    .fill_width()
    .height(ENTRY);
}
