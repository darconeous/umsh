//! The pages about one peer or channel: a saved peer's and a joined
//! channel's; and the card each asks before it removes something.

use crate::board::Metrics;
use crate::model::State;
use crate::nav::{Ask, Screen};
use crate::view::Ui;
use crate::view::setting::{Removal, removal_card};

mod channel;
mod peer;

/// The body of the detail page `state` shows: each builder draws nothing
/// where what it shows is gone.
#[inline(never)]
pub(crate) fn body(state: &State, ui: &mut Ui) {
    match state.screen() {
        Screen::Peer {
            peer,
            detail,
            alias,
            confirm,
            requested,
            ..
        } => peer::view(state, ui, *peer, detail, alias, *confirm, *requested),
        Screen::Channel {
            chat,
            name,
            confirm,
            ..
        } => channel::view(state, ui, *chat, name, *confirm),
        _ => {}
    }
}

/// What a page asks, as `asked` says: before `remove`, or before clearing
/// its `messages`. Cancel, Backspace, and a touch outside keep them, back
/// on the row that asked.
fn removal(ui: &mut Ui, m: &'static Metrics, asked: Ask, remove: Removal<'_>, messages: usize) {
    let removal = match asked {
        Ask::Remove => remove,
        Ask::Clear => Removal::Clear { messages },
    };
    removal_card(ui, m, removal, State::cancel_ask);
}
