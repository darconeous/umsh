//! The member who sent a group message: a group message only claims its
//! sender. It carries only a hint of them, so until their identity is known
//! the page offers to ask the group for it; once it is, it offers to message
//! them, to open their own page, and to save them as a peer. Clear messages
//! asks to confirm. Backspace, and the header's arrow, go back.

use core::fmt::Write;

use heapless::String;

use crate::model::{Member, State};
use crate::nav::{Ask, keys};
use crate::view::Ui;
use crate::view::form::{self, address, detail_head};
use crate::view::setting::{End, Readout, Removal, Row, Value, page, removal_card};
use crate::{font, theme};

/// The address's lines, and its inset from the screen's edges.
const ADDRESS: u32 = 22;
const INSET: u32 = 10;

/// `member`, heard in the group named `group`, or the peer of a direct
/// chat where there is none. `requested` says their identity has been asked
/// for; `confirm`, that Clear messages is asking to be confirmed.
#[inline(never)]
pub(super) fn view(
    state: &State,
    ui: &mut Ui,
    member: &Member,
    requested: bool,
    confirm: Option<Ask>,
    group: Option<&str>,
) {
    let m = state.metrics();
    let messages = state.shown_messages();
    let known = member.address.is_some();
    let mut heard: String<48> = String::new();
    _ = match (group, member.heard.is_empty()) {
        (Some(group), _) => write!(heard, "Heard in {group} \u{B7} {}", member.heard),
        (None, false) => write!(heard, "Heard {} ago", member.heard),
        (None, true) => Ok(()),
    };
    let title = if group.is_some() { "Member" } else { "Peer" };
    page(ui, m, title, State::back, |ui| {
        detail_head(
            ui,
            m,
            &member.sender.avatar,
            &member.sender.name,
            &heard,
            None,
        );
        if let Some(text) = &member.address {
            address(
                ui,
                text,
                &font::REGULAR,
                m.small,
                theme::TEXT_SECONDARY,
                m.width - 2 * INSET,
                ADDRESS,
            )
            .pad_left(INSET)
            .fill_width();
        }
        // A group message only claims its sender.
        if group.is_some() {
            form::warning(ui, m, "Anyone in the group could have sent this.");
        }
        // Only saved peers are reached, but the one just met may be saved.
        let reach = state.can_reach_member(member);
        if !known && reach {
            Row::new("Request identity", keys::REQUEST_IDENTITY)
                .end(if requested {
                    End::Value(Value::Text("Requested"))
                } else {
                    End::Nothing
                })
                .show(ui, m)
                .on_press(State::request_identity);
        }
        if known && reach {
            Row::new("Message", keys::MESSAGE_MEMBER)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::message_member);
        }
        // Elsewhere this page stands in for one that could not be had.
        if known && group.is_some() {
            Row::new("Open peer", keys::MEMBER_OPEN_PEER)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_member_peer);
        }
        if known && !member.saved && state.may_save(member) {
            Row::new("Save peer", keys::SAVE_PEER)
                .show(ui, m)
                .on_press(State::save_member);
        }
        if known && member.forwards {
            Row::new("Neighbors", keys::MEMBER_NEIGHBORS)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_neighbors);
        }
        if known && messages > 0 {
            Row::new("Clear messages", keys::CLEAR_MESSAGES)
                .danger()
                .show(ui, m)
                .on_press(State::ask_clear_messages);
        }
        // Once known, the address under the head shows the hint.
        if !known {
            Readout::new("Hint")
                .value(Value::Shown(&member.hint))
                .show(ui, m);
            Readout::new("Address")
                .value("Not yet known")
                .muted()
                .show(ui, m);
        }
    });
    // A member's page clears; it removes nothing else.
    if confirm.is_some() {
        removal_card(ui, m, Removal::Clear { messages }, State::cancel_ask);
    }
}
