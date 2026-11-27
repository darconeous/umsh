//! The pieces of a page that takes text: a field and its label, a note
//! under it, a row that submits it, and the head of a page about one
//! node. Each applies the shared look and returns its node, so that the
//! caller chains what varies (a height, a face, a color) with the
//! engine's own setters.

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{EditBuffer, EditText};

use super::setting::{ROW, Row};
use super::{Node, Ui, line};
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::State;
use crate::{font, theme};

/// A field from the screen's edges.
const INSET: u32 = 8;
/// A field's text from its edges, across and down.
const FIELD_PAD_X: u32 = 12;
const FIELD_PAD_Y: u32 = 5;
const FIELD_RADIUS: u32 = 12;
/// A label's or note's text from the screen's edge.
const LEADING: u32 = 10;
/// A submit row's text, while it cannot be pressed, from the screen's edge.
const SUBMIT_LEADING: u32 = 12;
/// The head of a page about one node: its height, and its avatar's size
/// and place.
const HEAD: u32 = 62;
const AVATAR: u32 = 44;
const AVATAR_X: u32 = 10;
const HEAD_GAP: u32 = 10;

/// A field under `key` showing `buffer`, which `edit` reaches in the state:
/// one line of regular text at body size, inset from the screen's edges,
/// filled and ringed as it is focused or edited, with the caret in the
/// accent.
pub(crate) fn field<'u, T, F>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    buffer: &EditBuffer<T>,
    edit: F,
) -> Node<'u, kind::Field>
where
    T: EditText + 'static,
    F: Fn(&mut State) -> Option<&mut EditBuffer<T>> + Copy + 'static,
{
    let look = ui.interaction(key);
    let (fill, ring, stroke) = if look.active {
        (theme::ACTIVE_FIELD, theme::ACCENT, 2)
    } else if look.focused {
        (theme::FIELD, theme::ACCENT, 1)
    } else {
        (theme::FIELD, theme::MENU_LINE, 1)
    };
    ui.text_field(key, buffer, edit)
        .font(&font::REGULAR, m.body)
        .color(theme::TEXT)
        .caret(theme::ACCENT)
        .pad_x(FIELD_PAD_X)
        .pad_y(FIELD_PAD_Y)
        .fill(fill)
        .radius(FIELD_RADIUS)
        .border(stroke, ring)
        .fill_width()
        .margin_x(INSET)
}

/// A [`field`] with `unit` at its end, which the caller finishes with
/// `finish`: what the field submits, and that it tells the keyboard.
#[allow(clippy::too_many_arguments)]
pub(crate) fn unit_field<T, F>(
    ui: &mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    buffer: &EditBuffer<T>,
    edit: F,
    unit: &'static str,
    finish: impl FnOnce(Node<'_, kind::Field>),
) where
    T: EditText + 'static,
    F: Fn(&mut State) -> Option<&mut EditBuffer<T>> + Copy + 'static,
{
    ui.stack(|ui| {
        finish(field(ui, m, key, buffer, edit));
        ui.text_static(unit)
            .font(&font::MEDIUM, m.secondary)
            .color(theme::TEXT_TERTIARY)
            .lines(1)
            .align(Alignment::RIGHT)
            .margin_right(INSET + FIELD_PAD_X);
    })
    .fill_width();
}

/// A label over a field: bold, small, in the secondary color. Callers set
/// its height.
pub(crate) fn label<'u>(ui: &'u mut Ui, m: &Metrics, text: &'static str) -> Node<'u, kind::Text> {
    ui.text_static(text)
        .font(&font::BOLD, m.small)
        .color(theme::TEXT_SECONDARY)
        .lines(1)
        .pad_left(LEADING)
        .fill_width()
}

/// A note under a field, saying what it is for or what it lacks: small, in
/// the secondary color, wrapped. Callers set its height, and its face or
/// color where they differ.
pub(crate) fn note<'u>(
    ui: &'u mut Ui,
    m: &Metrics,
    text: impl core::fmt::Display,
) -> Node<'u, kind::Text> {
    ui.text(text)
        .font(&font::REGULAR, m.small)
        .color(theme::TEXT_SECONDARY)
        .pad_left(LEADING)
        .fill_width()
}

/// What submits a form, saying `text`: a row that does `act` while `ready`,
/// else the same words, dimmed, that take no focus.
pub(crate) fn submit<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    text: &'static str,
    key: FocusKey,
    ready: bool,
    act: impl Fn(&mut State) -> R + Copy + 'static,
) {
    if ready {
        Row::new(text, key).show(ui, m).on_press(act);
    } else {
        ui.text_static(text)
            .font(&font::REGULAR, m.body)
            .color(theme::TEXT_TERTIARY)
            .lines(1)
            .pad_left(SUBMIT_LEADING)
            .fill_width()
            .height(ROW);
    }
}

/// The head of a page about one node: its avatar, `name`, and `about` it
/// under that.
pub(crate) fn detail_head(
    ui: &mut Ui,
    m: &Metrics,
    avatar: &AvatarStyle,
    name: impl core::fmt::Display,
    about: impl core::fmt::Display,
) {
    ui.row(|ui| {
        super::avatar(ui, avatar, AVATAR);
        ui.column(|ui| {
            line(ui, name, &font::BOLD, m.body, theme::TEXT);
            line(ui, about, &font::MEDIUM, m.small, theme::TEXT_TERTIARY);
        })
        .align_children(Align::Start);
        ui.spacer();
    })
    .gap(HEAD_GAP)
    .align_children(Align::Center)
    .pad_left(AVATAR_X)
    .fill_width()
    .height(HEAD);
}
