//! The pages about one node, group, or message: a saved peer's and its
//! PFS session's, a joined group's, a group member's, and a message's
//! details; and the card each asks before it removes something.

use crate::board::Metrics;
use crate::model::{ChatKind, ChatSummary, State};
use crate::nav::{Ask, MemberFrom, Screen};
use crate::view::Ui;
use crate::view::setting::{Removal, removal_card};

mod details;
mod group;
mod member;
mod peer;
mod pfs;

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
        Screen::Group {
            chat,
            name,
            confirm,
            ..
        } => group::view(state, ui, *chat, name, *confirm),
        Screen::Pfs { peer, .. } => pfs::view(state, ui, *peer),
        Screen::Member {
            from,
            member,
            requested,
            confirm,
            ..
        } => {
            // The group they were heard in, where a message of theirs
            // opened the page.
            let group = match from {
                MemberFrom::Message(_) => Some(open_chat(state).map_or("", |s| s.name.as_str())),
                MemberFrom::Chat(_) | MemberFrom::Known => None,
            };
            member::view(state, ui, member, *requested, *confirm, group);
        }
        Screen::Details {
            message, details, ..
        } => {
            let direct = open_chat(state).is_some_and(|s| matches!(s.kind, ChatKind::Peer { .. }));
            let time = details
                .time
                .map(|time| state.local(time).time(state.hour24()));
            details::view(state, ui, details, state.inbound(*message), direct, time);
        }
        _ => {}
    }
}

/// The chat the conversation under the page is of.
fn open_chat(state: &State) -> Option<&ChatSummary> {
    state.conversation.as_ref().and_then(|c| state.chat(c.chat))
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
