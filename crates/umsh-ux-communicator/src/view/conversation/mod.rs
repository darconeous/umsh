//! The conversation: the header, the history ending at the newest
//! message, the composer, which folds to one line while you read, and what
//! opens over them.
//!
//! One file for each part: [`history`] and its rows, what goes over a
//! message ([`head`]), a message's [`bubble`], the [`composer`], and what
//! opens [`over`] the conversation.

use umsh_embedded_gui::prelude::*;

use super::header::{about, header, titled};
use super::setting::choice;
use super::{Ui, line};
use crate::board::Metrics;
use crate::message_text;
use crate::model::{ChatId, ChatKind, Direction, Message, State};
use crate::nav::{Screen, keys};
use crate::{font, theme};
use head::STATUS_LINE;

mod bubble;
mod chips;
mod composer;
mod head;
mod history;
mod over;
mod torn;

/// From the screen's edges to the bubbles.
const SIDE: u32 = 8;
/// The quote above the composer while the draft is a reply.
const QUOTE: u32 = 42;

/// The conversation with `chat`.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, chat: ChatId) {
    let m = state.metrics();
    let summary = state.chat(chat);
    let (actions, reply, edit) = match state.screen() {
        Screen::Conversation {
            actions,
            reply,
            edit,
            ..
        } => (*actions, *reply, edit.as_ref()),
        _ => (None, None, None),
    };
    let reading = message_text::reading(actions, state.screen().focus());
    let kind = summary.map(|s| s.kind);
    let open = kind.is_some_and(ChatKind::is_open);
    // Editing, the composer takes the color of what it will send.
    let tone = if open {
        (theme::ACTIVE_FIELD_OPEN, theme::ACCENT_OPEN)
    } else if summary.is_some_and(|s| s.composes_secret()) {
        (theme::ACTIVE_FIELD_SECRET, theme::ACCENT_SECRET)
    } else {
        (theme::ACTIVE_FIELD, theme::ACCENT)
    };
    let name = summary.map_or("", |s| s.name.as_str());
    let has_composer = summary.is_some();
    ui.column(|ui| {
        let title = summary.map(|s| s.title());
        let title = title.as_ref().map_or("", AsRef::as_ref);
        if edit.is_some() {
            titled(ui, m, "Editing", theme::TEXT, None, State::back, |ui| {
                about(ui, m, title);
            });
        } else {
            header(ui, m, title, summary.map(|s| &s.avatar), kind, State::back);
        }
        let editing = edit.map(|edit| edit.message);
        history::history(state, ui, chat, actions, editing, open);
        if let Some(wait) = state.airtime_wait {
            airtime_line(ui, m, wait);
        }
        if let Some(message) = reply.and_then(|id| state.open_message(id)) {
            quote(ui, m, &message, name);
        }
        if summary.is_some_and(|s| s.request) {
            request_bar(ui, m);
        }
        if let Some(summary) = summary {
            match edit {
                Some(edit) if reading => {
                    composer::folded_bar(ui, m, edit.text.text(), name);
                }
                // Drawn as the bubble it will become: an edit goes under
                // what the composer sends under now.
                Some(edit) => {
                    let secret = summary.composes_secret();
                    composer::edit_field(ui, m, chat, &edit.text, open, secret);
                }
                None if reading => composer::folded_bar(ui, m, summary.draft.text(), name),
                None => composer::field(ui, m, chat, &summary.draft, tone, name),
            }
        }
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    // A reply is dropped first, keeping its text; then an edit ends; then
    // Back.
    .on_back(|s| {
        if !s.drop_reply() {
            s.back();
        }
    })
    // Typing while reading goes to the composer.
    .on_key(move |s, key| match key {
        Key::Character(_) | Key::Enter if has_composer => {
            s.focus().request(keys::COMPOSER);
            KeyResponse::Redirect
        }
        _ => KeyResponse::Ignored,
    });
    if let Some(over) = message_text::over(state, chat) {
        over::view(ui, m, &over);
    }
}

/// A request's Save and Delete, over the composer.
#[inline(never)]
fn request_bar(ui: &mut Ui, m: &'static Metrics) {
    ui.row(|ui| {
        choice(ui, m, "Save", keys::REQUEST_SAVE, theme::ACCENT, None)
            .on_press(State::save_request);
        choice(ui, m, "Delete", keys::REQUEST_DELETE, theme::RED, None)
            .on_press(State::decline_request);
    })
    .fill_width()
    .pad_y(2);
}

/// When sending returns, while airtime is spent.
#[inline(never)]
fn airtime_line(ui: &mut Ui, m: &'static Metrics, wait: u16) {
    line(
        ui,
        format_args!(
            "Airtime limit \u{B7} Send in {}:{:02}",
            wait / 60,
            wait % 60
        ),
        &font::BOLD,
        m.small,
        theme::AMBER,
    )
    .margin_right(SIDE)
    .height(STATUS_LINE)
    .align(Alignment::RIGHT);
}

/// Who and what the draft replies to.
#[inline(never)]
fn quote(ui: &mut Ui, m: &'static Metrics, message: &Message, chat_name: &str) {
    let whom = match (message.direction, &message.sender) {
        (Direction::Outbound, _) => "yourself",
        (Direction::Inbound, Some(sender)) => sender.name.as_str(),
        (Direction::Inbound, None) => chat_name,
    };
    ui.row(|ui| {
        ui.rect().fill(theme::ACCENT).radius(2).size(3, QUOTE - 6);
        ui.column(|ui| {
            line(
                ui,
                format_args!("Replying to {whom}"),
                &font::BOLD,
                m.small,
                theme::ACCENT,
            );
            line(
                ui,
                message.text.as_str(),
                &font::REGULAR,
                m.secondary,
                theme::TEXT_SECONDARY,
            );
        })
        .align_children(Align::Start);
    })
    .gap(9)
    .pad_left(12)
    .pad_right(SIDE)
    .align_children(Align::Center)
    .fill_width()
    .height(QUOTE);
}
