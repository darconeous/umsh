//! Device › Channels: Add channel, then the joined channels in list order.
//! Pressing one shows it; Backspace goes back.

use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{ChannelAccess, ChannelChats, ChatId, ChatKind, State};
use crate::nav::keys;
use crate::view::header::header;
use crate::view::rows::{ROW, add_row, item_row};
use crate::view::{Ui, list};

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
    item_row(ui, m, key, &channel.avatar, title.as_ref(), about)
        .on_press(move |s| s.open_channel(chat));
}
