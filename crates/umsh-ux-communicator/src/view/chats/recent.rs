//! The Chats list: Requests at its head while there are any, then two
//! lines per chat, newest first, the last row cut by the screen's edge when
//! the list goes on; and a chat's menu, and Delete's confirmation, over it.

use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{ChatKind, ChatSummary, LimitsLevel, Section, State, age};
use crate::nav::{ChatMenu, keys};
use crate::view::rows::{AVATAR, Lit, ROW, RowLook, TEXT_X, list_row};
use crate::view::setting::{card_beside, choice, choice_limited};
use crate::view::{Ui, avatar, icon, line, list};
use crate::{font, theme};

/// The lines' heights: a line of each one's type, which together fill a row.
const NAME_LINE: u32 = 24;
const PREVIEW_LINE: u32 = ROW - NAME_LINE;
/// The unread dot.
const DOT: u32 = 10;
/// A chat's menu, and Delete's confirmation.
const MENU_WIDTH: u32 = 220;

/// The list, each chat's age counted to the wall clock, its row lit while
/// `menu` is open for it. Backspace and the arrow toward the rail move to
/// the rail; a letter starts Find with it.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, menu: Option<ChatMenu>) {
    let m = state.metrics();
    let node = state.node;
    let held = menu.map(ChatMenu::chat);
    // While only saved peers are reached, chats with others are not shown.
    let requests = state.shown_request_count();
    // Requests, while there are any, head the list.
    let head = usize::from(requests > 0);
    list(ui, |ui| {
        ui.list(
            head + state.shown_chat_count(),
            Extent::Fixed(ROW),
            |i| match i.checked_sub(head) {
                None => keys::REQUESTS,
                Some(i) => keys::chat(state.shown_chat_at(i).unwrap_or_default()),
            },
            |ui, i, key| match i.checked_sub(head) {
                None => requests_row(ui, m, requests),
                Some(i) => {
                    if let Some(chat) = state.shown_chat_at(i).and_then(|id| node.chat(id)) {
                        let id = chat.id;
                        row(state, ui, m, key, &chat, held == Some(id))
                            .on_press(super::in_section(Section::Chats, move |s| {
                                s.open_chat(id);
                            }))
                            .on_touch_hold(super::in_section(Section::Chats, move |s| {
                                s.open_chat_menu(id);
                            }));
                    }
                }
            },
        );
    })
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_key(|s, key| match key {
        // Back, or the arrow toward the rail.
        Key::Backspace | Key::LeftArrow => {
            s.focus_rail();
            KeyResponse::Handled
        }
        // Find's field, focused as it opens, takes the key.
        Key::Character(c) if !c.is_whitespace() => {
            s.start_find();
            KeyResponse::Redirect
        }
        _ => KeyResponse::Ignored,
    });
}

/// The row heading the list while there are `count` requests, which opens
/// them.
#[inline(never)]
fn requests_row(ui: &mut Ui, m: &'static Metrics, count: usize) {
    list_row(ui, keys::REQUESTS, RowLook::default(), |ui, _| {
        ui.row(|ui| {
            line(ui, "Requests", &font::SEMIBOLD, m.body, theme::TEXT);
            ui.spacer();
            line(
                ui,
                count,
                &font::SEMIBOLD,
                m.secondary,
                theme::TEXT_TERTIARY,
            )
            .no_shrink();
        })
        .align_children(Align::Center)
        .pad_left(TEXT_X)
        .pad_right(10)
        .fill_width()
        .height(ROW);
        ui.mask(&icon::PEERS)
            .color(theme::TEXT_TERTIARY)
            .width(TEXT_X)
            .align(Alignment::LEFT);
    })
    .on_press(super::in_section(Section::Chats, State::open_requests));
}

/// A chat's row: its avatar, then its name over its last message, lit while
/// `held` by its menu. What pressing it does is the caller's.
#[inline(never)]
pub(super) fn row<'u>(
    state: &State,
    ui: &'u mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    chat: &ChatSummary,
    held: bool,
) -> crate::view::Node<'u, kind::Button> {
    let look = RowLook {
        lit: Lit::Held(held),
        ..RowLook::default()
    };
    list_row(ui, key, look, |ui, _| {
        // A chat with nothing in it has its name alone, in the middle.
        let previewed = !chat.preview.is_empty() || !chat.draft.is_empty();
        ui.column(|ui| {
            band(ui, if previewed { NAME_LINE } else { ROW }, |ui| {
                name_line(state, ui, m, chat);
            });
            if previewed {
                band(ui, PREVIEW_LINE, |ui| {
                    preview_line(ui, m, chat);
                });
            }
        })
        .pad_left(TEXT_X)
        .fill_width()
        .height(ROW);
        ui.stack(|ui| avatar(ui, &chat.avatar, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
}

/// A band of a row `height` tall, with `line` down its middle as a whole:
/// each piece of a line is centered on the line, and the line in the band,
/// as nested stacks round them.
pub(super) fn band(ui: &mut Ui, height: u32, line: impl FnOnce(&mut Ui)) {
    ui.stack(line)
        .align_children(Alignment::LEFT)
        .fill_width()
        .height(height);
}

/// The chat's name, then its age at the trailing edge.
fn name_line<'u>(
    state: &State,
    ui: &'u mut Ui,
    m: &'static Metrics,
    chat: &ChatSummary,
) -> crate::view::Node<'u, kind::Linear> {
    let (face, age_color) = if chat.unread {
        (&font::BOLD, theme::ACCENT)
    } else {
        (&font::SEMIBOLD, theme::TEXT_TERTIARY)
    };
    let title = chat.title();
    let color = if title.as_ref() == "EMERGENCY" {
        theme::RED
    } else {
        theme::TEXT
    };
    ui.row(|ui| {
        line(ui, title.as_ref(), face, m.body, color);
        ui.spacer();
        if chat.muted {
            ui.mask(&icon::BELL_SLASH).color(theme::TEXT_TERTIARY);
        }
        line(
            ui,
            age(chat.last_activity, state.wall_time).as_str(),
            &font::SEMIBOLD,
            m.small,
            age_color,
        )
        .no_shrink();
    })
    .gap(4)
    .align_children(Align::Center)
    .pad_right(10)
    .fill_width()
}

/// The last message, or the draft, with the unread dot at the trailing
/// edge.
fn preview_line<'u>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    chat: &ChatSummary,
) -> crate::view::Node<'u, kind::Linear> {
    let color = if chat.unread {
        theme::TEXT_SECONDARY
    } else {
        theme::TEXT_TERTIARY
    };
    ui.row(|ui| {
        if chat.draft.is_empty() {
            line(
                ui,
                chat.preview.as_str(),
                &font::REGULAR,
                m.secondary,
                color,
            );
        } else {
            line(ui, "Draft", &font::BOLD, m.secondary, theme::AMBER).no_shrink();
            line(ui, chat.draft.text(), &font::REGULAR, m.secondary, color);
        }
        ui.spacer();
        if chat.unread {
            ui.circle().fill(theme::ACCENT).size(DOT, DOT);
        }
    })
    .gap(6)
    .align_children(Align::Center)
    .pad_right(9)
    .fill_width()
}

/// A chat's menu, or Delete's confirmation, Cancel focused, beside the
/// rail: a group's has Leave in Delete's place. Backspace, and a touch
/// outside it, close either back to the chat's row.
#[inline(never)]
pub(super) fn menu(state: &State, ui: &mut Ui, menu: ChatMenu) {
    let m = state.metrics();
    let group = state
        .node
        .chat(menu.chat())
        .is_some_and(|c| matches!(c.kind, ChatKind::Group { .. }));
    let side = match menu {
        ChatMenu::Open(_) => Align::End,
        ChatMenu::ConfirmDelete(_) => Align::Center,
    };
    card_beside(
        ui,
        m,
        MENU_WIDTH,
        side,
        m.rail,
        State::close_chat_menu,
        |ui| match menu {
            ChatMenu::Open(_) => {
                let show = if group { "Show group" } else { "Show peer" };
                choice(ui, m, show, keys::CHAT_SHOW, theme::TEXT, None).on_press(State::show_chat);
                let delete = if group { "Leave" } else { "Delete" };
                // Leaving a group changes the device's own.
                let limited = group && state.limited(LimitsLevel::Settings);
                choice_limited(ui, m, delete, keys::CHAT_DELETE, theme::RED, None, limited)
                    .on_press(State::ask_delete_chat);
            }
            ChatMenu::ConfirmDelete(_) => {
                let delete = if group { "Leave group" } else { "Delete chat" };
                choice(ui, m, delete, keys::DELETE_CONFIRM, theme::RED, None)
                    .on_press(State::delete_chat);
                choice(ui, m, "Cancel", keys::DELETE_CANCEL, theme::TEXT, None)
                    .on_press(State::close_chat_menu);
            }
        },
    );
}
