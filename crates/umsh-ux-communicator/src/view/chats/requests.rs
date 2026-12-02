//! The requests: direct chats strangers started, newest first, as the
//! Chats list shows its own. Pressing one opens it; Backspace goes back.

use umsh_embedded_gui::prelude::*;

use crate::model::State;
use crate::nav::keys;
use crate::view::Ui;
use crate::view::header::header;
use crate::view::rows::ROW;
use crate::view::setting::titled_page;

#[inline(never)]
pub(crate) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let node = state.node;
    let head = |ui: &mut Ui| header(ui, m, "Requests", None, None, State::back);
    titled_page(ui, head, State::back, ROW, |ui| {
        ui.list(
            node.request_count(),
            Extent::Fixed(ROW),
            |i| keys::chat(node.request_at(i).unwrap_or_default()),
            |ui, i, key| {
                let Some(chat) = node.request_at(i).and_then(|id| node.chat(id)) else {
                    return;
                };
                let id = chat.id;
                super::recent::row(state, ui, m, key, &chat, false)
                    .on_press(move |s| s.open_chat(id));
            },
        );
    });
}
