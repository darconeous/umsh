//! `ui/conversation.rs`: the header, the history ending at the newest
//! message, the composer, which folds to one line while you read, and what
//! opens over them.
//!
//! What this leaves out, it leaves out for length, not because the API
//! cannot say it: reaction chips, status messages, stand-ins for missing
//! messages, a message's delivery, and the cards for resending, deleting,
//! the `EMERGENCY` warning, and a learned route. Each is more of the same
//! nodes.
//!
//! One file for each part: [`history`] and its rows, what goes over a
//! message ([`head`]), a message's [`bubble`], the [`composer`], and what
//! opens [`over`] the conversation.

use umsh_embedded_gui::prelude::*;

use super::header::header;
use super::{Ui, line};
use crate::board::Metrics;
use crate::message_text;
use crate::model::{ChatId, ChatKind, Direction, Message, State};
use crate::nav::{Screen, keys};
use crate::{font, theme};

mod bubble;
mod composer;
mod head;
mod history;
mod over;

/// From the screen's edges to the bubbles.
const SIDE: u32 = 8;
/// The quote above the composer while the draft is a reply.
const QUOTE: u32 = 42;

/// The conversation with `chat`.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, chat: ChatId) {
    let m = state.metrics();
    let summary = state.chat(chat);
    let (actions, reply) = match state.screen() {
        Screen::Conversation { actions, reply, .. } => (*actions, *reply),
        _ => (None, None),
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
        header(
            ui,
            m,
            title.as_ref().map_or("", AsRef::as_ref),
            summary.map(|s| &s.avatar),
            kind,
            State::back,
        );
        history::history(state, ui, chat, actions, open);
        if let Some(wait) = state.airtime_wait {
            airtime_line(ui, m, wait);
        }
        if let Some(message) = reply.and_then(|id| state.open_message(id)) {
            quote(ui, m, &message, name);
        }
        if let Some(summary) = summary {
            if reading {
                composer::folded_bar(ui, m, summary.draft.text(), name);
            } else {
                composer::field(ui, m, chat, &summary.draft, tone, name);
            }
        }
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    // A reply is dropped first, keeping its text; then Back.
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
