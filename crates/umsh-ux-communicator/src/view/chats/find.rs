//! Find: letters typed on the Chats list filter it, at once. Chats that
//! match come first, then peers, saved or heard nearby, each name lit where
//! it matches. Enter opens the top result, which is tinted while the field
//! has focus; turning moves into the results once the edit ends. Backspace
//! on an empty field ends the edit, and again closes Find; where the board
//! has touch, an arrow before the field closes it too.

use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{Found, FoundKind, Section, State, word_match};
use crate::nav::{FindText, keys};
use crate::view::form::pill_field;
use crate::view::header::arrow;
use crate::view::rows::{Lit, RowLook, list_row};
use crate::view::{Ui, avatar, line, list};
use crate::{font, theme};

/// The field, a pill inset from the list's edges, where no arrow stands
/// before it; and from the arrow, where one does.
const FIELD_INSET: u32 = 6;
const ARROW_GAP: u32 = 6;
const FIELD_PAD_Y: u32 = 3;
/// A group's label, and a result under it.
const GROUP: u32 = 20;
const GROUP_INSET: u32 = 10;
const ROW: u32 = 34;
const AVATAR: u32 = 28;
/// From the list's leading edge to the name.
const TEXT_X: u32 = 45;

/// Find, in the Chats list's place, while `text` is typed into it.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, text: &FindText) {
    let m = state.metrics();
    let (found, count) = state.found();
    // Enter's target while the field has focus: tinted, with no focus bar.
    let tint = ui.interaction(keys::FIND_FIELD).focused;
    ui.column(|ui| {
        ui.row(|ui| {
            arrow(ui, m, State::end_find);
            // Inset down from the head's edges, which the arrow's height
            // sets where there is one.
            ui.stack(|ui| {
                pill_field(
                    ui,
                    m,
                    keys::FIND_FIELD,
                    text,
                    State::find_text_mut,
                    format_args!("{count} found"),
                    |field| {
                        _ = field
                            .on_submit(State::open_top_found)
                            .on_active(|s, active| {
                                // A touch can start an edit with Find
                                // only previewed.
                                if active {
                                    s.enter_list(Section::Chats);
                                }
                                s.field_active(active);
                            });
                    },
                );
            })
            .pad_y(FIELD_PAD_Y)
            .fill_width();
        })
        .gap(if m.back { ARROW_GAP } else { 0 })
        .align_children(Align::Center)
        .pad_left(if m.back { 0 } else { FIELD_INSET })
        .pad_right(FIELD_INSET)
        .fill_width();
        list(ui, |ui| {
            let query = text.text().trim();
            for (i, item) in found.iter().enumerate() {
                let group = match (&item.kind, i.checked_sub(1).map(|p| &found[p].kind)) {
                    (FoundKind::Chat(_), None) => Some("Conversations"),
                    (FoundKind::Chat(_), Some(_)) => None,
                    (_, None | Some(FoundKind::Chat(_))) => Some("Peers"),
                    _ => None,
                };
                result(ui, m, i, item, query, group, tint && i == 0);
            }
        })
        .fill_height();
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(State::end_find)
    .on_key(|s, key| match key {
        Key::LeftArrow => {
            s.focus_rail();
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
}

/// A result, under its group's label when it is the group's first: its
/// title lit where `query` matches it.
#[inline(never)]
fn result(
    ui: &mut Ui,
    m: &'static Metrics,
    index: usize,
    found: &Found,
    query: &str,
    group: Option<&'static str>,
    tint: bool,
) {
    if let Some(group) = group {
        line(ui, group, &font::BOLD, m.small, theme::TEXT_SECONDARY)
            .pad_left(GROUP_INSET)
            .fill_width()
            .height(GROUP);
    }
    // The title around where the query matches it. A chat found by a name
    // its row leaves out is not lit.
    let title = found.title.as_ref();
    let (at, end) =
        word_match(title, query).map_or((0, 0), |at| (at, (at + query.len()).min(title.len())));
    let (before, rest) = title.split_at(at);
    let (matched, after) = rest.split_at(end - at);
    let look = RowLook {
        lit: Lit::Tint(tint),
        column: TEXT_X,
        rule: false,
    };
    list_row(ui, keys::found(index), look, |ui, _| {
        ui.stack(|ui| {
            ui.row(|ui| {
                line(ui, before, &font::SEMIBOLD, m.body, theme::TEXT);
                line(ui, matched, &font::EXTRABOLD, m.body, theme::ACCENT);
                line(ui, after, &font::SEMIBOLD, m.body, theme::TEXT);
                if !found.distance.is_empty() {
                    line(
                        ui,
                        found.distance.as_str(),
                        &font::REGULAR,
                        m.secondary,
                        theme::TEXT_TERTIARY,
                    )
                    .pad_left(10);
                }
                ui.spacer();
                line(
                    ui,
                    found.age.as_str(),
                    &font::SEMIBOLD,
                    m.small,
                    theme::TEXT_TERTIARY,
                )
                .no_shrink();
            })
            .align_children(Align::Center)
            .pad_right(10)
            .fill_width();
        })
        .align_children(Alignment::LEFT)
        .pad_left(TEXT_X)
        .fill_width()
        .height(ROW);
        ui.stack(|ui| avatar(ui, &found.avatar, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
    .on_press(super::in_section(Section::Chats, move |s| {
        s.open_found(index)
    }));
}
