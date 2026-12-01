//! Device › Groups: Add group, then the joined groups in list order.
//! Pressing one shows it; Backspace goes back.

use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{ChatId, ChatKind, GroupAccess, GroupChats, State};
use crate::nav::keys;
use crate::view::header::header;
use crate::view::rows::{ROW, add_row, item_row};
use crate::view::{Ui, list};

pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let mut chats = GroupChats::new();
    state.node.group_chats(&mut chats);
    ui.column(|ui| {
        header(ui, m, "Groups", None, None, State::back);
        list(ui, |ui| {
            add_row(ui, m, "Add group", keys::ADD_GROUP).on_press(State::open_add_group);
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

/// A group's row: its avatar, its title, and how it is sent. Nothing
/// where the group is gone since the list was read.
fn row(state: &State, ui: &mut Ui, m: &'static Metrics, key: FocusKey, chat: ChatId) {
    let Some(group) = state.node.chat(chat) else {
        return;
    };
    let ChatKind::Group { access } = group.kind else {
        return;
    };
    let about = match access {
        GroupAccess::Private => "Private",
        GroupAccess::Public => "Public",
        GroupAccess::Clear => "Not encrypted",
    };
    let title = group.title();
    item_row(ui, m, key, &group.avatar, title.as_ref(), about)
        .on_press(move |s| s.open_group(chat));
}
