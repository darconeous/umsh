//! A joined group: what it is, then one focusable list of its actions
//! and settings that the wheel scrolls through, the head scrolling with
//! it. Its name is edited in place; Leave is last and asks to confirm.
//! Backspace, and the arrow, go back, keeping a name being typed.

use super::removal;
use crate::model::{ChatId, ChatKind, GroupAccess, State};
use crate::nav::{Ask, JoinName, keys};
use crate::settings_text::group_kind;
use crate::view::form::{detail_head, edited_name};
use crate::view::setting::{End, ROW, Removal, Row, shell};
use crate::view::{Ui, list};

/// Nothing where the group is gone since the screen opened.
#[inline(never)]
pub(super) fn view(
    state: &State,
    ui: &mut Ui,
    chat: ChatId,
    name: &JoinName,
    confirm: Option<Ask>,
) {
    let Some(summary) = state.chat(chat) else {
        return;
    };
    let m = state.metrics();
    let about = match summary.kind {
        ChatKind::Group { access } => group_kind(access),
        ChatKind::Peer { .. } => "",
    };
    // Only `EMERGENCY` has test messages.
    let tests = matches!(
        summary.kind,
        ChatKind::Group {
            access: GroupAccess::Clear
        }
    )
    .then(|| state.test_message_alerts());
    let messages = state.node.message_count(chat);
    let back = |s: &mut State| {
        s.back_from_group();
    };
    shell(ui, |ui| {
        list(ui, |ui| {
            // Beside its badge, by what the badge leaves out.
            detail_head(
                ui,
                m,
                &summary.avatar,
                summary.title().as_ref(),
                about,
                Some(back),
            );
            Row::new("Message", keys::GROUP_MESSAGE)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::message_group);
            Row::new("View QR code", keys::GROUP_CODE)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_group_code);
            edited_name(
                ui,
                m,
                "Name",
                keys::GROUP_NAME,
                name,
                State::group_name_mut,
                State::group_name_active,
                ROW,
            );
            Row::new("Notifications", keys::GROUP_NOTIFICATIONS)
                .end(End::Switch(!summary.muted))
                .show(ui, m)
                .on_press(State::toggle_group_notifications);
            if let Some(on) = tests {
                Row::new("Test Messages", keys::GROUP_TEST_MESSAGES)
                    .end(End::Switch(on))
                    .show(ui, m)
                    .on_press(State::toggle_test_messages);
            }
            if messages > 0 {
                Row::new("Clear messages", keys::CLEAR_MESSAGES)
                    .danger()
                    .show(ui, m)
                    .on_press(State::ask_clear_messages);
            }
            Row::new("Leave", keys::GROUP_LEAVE)
                .danger()
                .show(ui, m)
                .on_press(State::ask_leave);
        })
        .step(ROW)
        .fill_height();
    })
    .on_back(back);
    if let Some(asked) = confirm {
        let leave = Removal::Named {
            label: "Leave",
            name: &summary.name,
            confirm: keys::LEAVE_CONFIRM,
            cancel: keys::LEAVE_CANCEL,
            act: State::leave_group,
        };
        removal(ui, m, asked, leave, messages);
    }
}
