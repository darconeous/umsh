//! A saved peer's Share contact: the chats their contact can be sent to, in
//! list order, under a line naming whom, which stays put as they scroll.
//! Pressing one sends it there and opens it; Backspace goes back.

use umsh_embedded_gui::prelude::*;

use crate::model::{ChatKind, PeerId, State};
use crate::nav::keys;
use crate::view::header::header;
use crate::view::rows::{ROW, item_row};
use crate::view::setting::titled_page;
use crate::view::{Ui, line};
use crate::{font, theme};

/// How far the line naming whom is sent sits in from the left, and its
/// room above and below.
const INSET: u32 = 12;
const WHOM_PAD: u32 = 4;

/// Nothing where the peer is gone since the screen opened.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, peer: PeerId) {
    let Some(summary) = state.peer(peer) else {
        return;
    };
    let m = state.metrics();
    let node = state.node;
    let head = |ui: &mut Ui| {
        header(ui, m, "Share contact", None, None, State::back);
        line(
            ui,
            format_args!("Send {} to", summary.name),
            &font::MEDIUM,
            m.small,
            theme::TEXT_TERTIARY,
        )
        .pad_left(INSET)
        .pad_y(WHOM_PAD)
        .fill_width();
    };
    titled_page(ui, head, State::back, ROW, |ui| {
        // While only saved peers are reached, chats with others are not
        // offered.
        ui.list(
            state.shown_chat_count(),
            Extent::Fixed(ROW),
            |i| keys::chat(state.shown_chat_at(i).unwrap_or_default()),
            |ui, i, key| {
                let Some(chat) = state.shown_chat_at(i).and_then(|id| node.chat(id)) else {
                    return;
                };
                let about = match chat.kind {
                    ChatKind::Group { .. } => "Group chat",
                    ChatKind::Peer { .. } => "Direct chat",
                };
                let id = chat.id;
                item_row(ui, m, key, &chat.avatar, chat.title().as_ref(), about)
                    .on_press(move |s| s.send_contact(id));
            },
        );
    });
}
