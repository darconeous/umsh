//! Device › Channels: Add channel, then the joined channels in list order.
//! Pressing one shows it; Backspace goes back.
//!
//! Also the rows the Chats, Peers, and Channels lists share (`add_row` and
//! `focused_row` in `ui/peers.rs`).

use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{ChannelAccess, ChannelChats, ChatId, ChatKind, State};
use crate::nav::keys;
use crate::view::header::header;
use crate::view::{Node, Ui, avatar, icon, line, list, rule};
use crate::{font, theme};

const ROW: u32 = 44;
const AVATAR: u32 = 34;
/// From the list's leading edge to the text.
const TEXT_X: u32 = 51;

pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let mut chats = ChannelChats::new();
    state.node.channel_chats(&mut chats);
    ui.column(|ui| {
        header(ui, m, "Channels", None, None, State::back);
        list(ui, |ui| {
            add_row(ui, m, "Add channel", keys::ADD_CHANNEL).on_press(State::open_add_channel);
            ui.list(
                chats.len(),
                Extent::Fixed(ROW),
                |i| keys::chat(chats[i]),
                |ui, i, key| row(state, ui, m, key, chats[i]),
            );
        })
        .fill_height();
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(State::back);
}

/// A channel's row: its avatar, its title, and how it is sent. Nothing
/// where the channel is gone since the list was read.
fn row(state: &State, ui: &mut Ui, m: &'static Metrics, key: FocusKey, chat: ChatId) {
    let Some(channel) = state.node.chat(chat) else {
        return;
    };
    let ChatKind::Channel { access } = channel.kind else {
        return;
    };
    let about = match access {
        ChannelAccess::Private => "Private",
        ChannelAccess::Named => "Named",
        ChannelAccess::Clear => "Not encrypted",
    };
    let title = channel.title();
    list_row(ui, key, |ui, _| {
        ui.row(|ui| {
            line(ui, title.as_ref(), &font::SEMIBOLD, m.body, theme::TEXT);
            ui.spacer();
            line(ui, about, &font::REGULAR, m.secondary, theme::TEXT_TERTIARY);
        })
        .gap(8)
        .align_children(Align::Center)
        .pad_left(TEXT_X)
        .pad_right(10)
        .fill_width()
        .fill_height();
        ui.stack(|ui| avatar(ui, &channel.avatar, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
    .on_press(move |s| s.open_channel(chat));
}

/// The row heading a list that adds to it.
pub(super) fn add_row<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    name: &str,
    key: FocusKey,
) -> Node<'a, kind::Button> {
    list_row(ui, key, |ui, _| {
        line(ui, name, &font::SEMIBOLD, m.body, theme::ACCENT)
            .pad_left(TEXT_X)
            .fill_width()
            .height(ROW);
        ui.mask(&icon::ADD)
            .color(theme::ACCENT)
            .width(TEXT_X)
            .align(Alignment::LEFT);
    })
}

/// A list's row under `key`: what `content` adds, filled and marked with
/// the accent at its left edge while focused, and over a rule from its
/// text to its right edge while not.
pub(super) fn list_row(
    ui: &mut Ui,
    key: FocusKey,
    content: impl FnOnce(&mut Ui, Interaction),
) -> Node<'_, kind::Button> {
    let row = ui
        .button(key, |ui, row| {
            content(ui, row);
            if row.focused {
                ui.rect()
                    .fill(theme::ACCENT)
                    .width(4)
                    .fill_height()
                    .align(Alignment::LEFT);
            } else {
                rule(ui, TEXT_X);
            }
        })
        .fill_width();
    let focused = row.interaction().focused;
    row.when(focused, |row| row.fill(theme::FOCUS))
}
