//! The pieces of a page that takes text: a field and its label, a note
//! under it, a row that submits it, and the head of a page about one
//! node. Each applies the shared look and returns its node, so that the
//! caller chains what varies (a height, a face, a color) with the
//! engine's own setters.

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{EditBuffer, EditText, Font};

use super::header::arrow;
use super::setting::End;
use super::setting::{ROW, Row};
use super::{Node, Ui, icon, line};
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::State;
use crate::settings_text::address_lines;
use crate::typeface::Typeface;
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
/// A row's focus outline from the screen's edge, its content from the
/// outline's either end, and its corners.
const ROW_MARGIN: u32 = 4;
const ROW_INSET: u32 = 8;
const END_INSET: u32 = 10;
const ROW_RADIUS: u32 = 8;
/// Between a row's name and its value.
const NAME_GAP: u32 = 8;
/// The caret of a name edited in place.
const NAME_CARET: u32 = 3;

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
/// with `end` at its end, else the same words, dimmed, that take no focus.
pub(crate) fn submit<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    text: &'static str,
    key: FocusKey,
    ready: bool,
    act: impl Fn(&mut State) -> R + Copy + 'static,
    end: End<'_>,
) {
    if ready {
        Row::new(text, key).end(end).show(ui, m).on_press(act);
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

/// A row called `name` whose value, a name in `buffer`, is edited where it
/// stands, at the row's end: `edit` reaches the text, and `active` hears
/// the edit begin and end. Enter, or a press, ends it. All of the row
/// takes a touch. It is `height` tall, margins in: [`ROW`] on most pages.
#[allow(clippy::too_many_arguments)]
pub(crate) fn edited_name<T, F>(
    ui: &mut Ui,
    m: &'static Metrics,
    name: &'static str,
    key: FocusKey,
    buffer: &EditBuffer<T>,
    edit: F,
    active: impl Fn(&mut State, bool) + Copy + 'static,
    height: u32,
) where
    T: EditText + 'static,
    F: Fn(&mut State) -> Option<&mut EditBuffer<T>> + Copy + 'static,
{
    let look = ui.interaction(key);
    let focused = look.focused || look.active;
    let face = if focused { &font::BOLD } else { &font::REGULAR };
    // The value starts past the name and the gap after it. While edited
    // its caret ends at the row's end; at rest the text does, into the
    // room the field keeps for the caret.
    let named = ROW_INSET + advance(face, name, m.body) + NAME_GAP;
    let end = if look.active {
        END_INSET
    } else {
        END_INSET - NAME_CARET
    };
    let line = Font::line(&font::REGULAR, m.secondary).height();
    ui.stack(|ui| {
        ui.stack(|ui| {
            ui.text_static(name)
                .font(face, m.body)
                .color(theme::TEXT)
                .lines(1)
                .align(Alignment::LEFT)
                .pad_left(ROW_INSET);
        })
        .fill_width()
        .height(height - 2)
        .radius(ROW_RADIUS)
        .when(focused, |look| {
            look.fill(theme::FOCUS).border(2, theme::ACCENT)
        });
        ui.text_field(key, buffer, edit)
            .font(&font::REGULAR, m.secondary)
            .color(if look.active {
                theme::TEXT
            } else {
                theme::TEXT_SECONDARY
            })
            .caret(theme::ACCENT)
            .caret_width(NAME_CARET)
            .text_align(TextAlign::Right)
            .fill_width()
            .height(height - 2)
            // Over the row's look, which the row's margin insets.
            .margin_x(ROW_MARGIN)
            .margin_y(1)
            .pad_left(named)
            .pad_right(end)
            .pad_top((height - 2).saturating_sub(line) / 2)
            // Enter ends the edit.
            .on_submit(|_| {})
            .on_active(active);
    })
    .fill_width()
    .pad_x(ROW_MARGIN)
    .pad_y(1);
}

/// `address` in the fewest lines of equal length that each fit in
/// `width`, set in `face` at `size` in `color`, each line `height` tall.
pub(crate) fn address<'u>(
    ui: &'u mut Ui,
    address: &str,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
    width: u32,
    height: u32,
) -> Node<'u, kind::Linear> {
    let parts = address_lines(address, width, face, size);
    ui.column(|ui| {
        for part in parts {
            line(ui, part, face, size, color)
                .fill_width()
                .height(height);
        }
    })
    .align_children(Align::Start)
}

/// How wide `text` is set in `face` at `size`.
fn advance(face: &'static Typeface, text: &str, size: u32) -> u32 {
    text.char_indices()
        .map(|(i, c)| Font::advance(face, &text[i..i + c.len_utf8()], size))
        .sum()
}

/// The head of a page about one node: its avatar, `name`, and `about` it
/// under that. Where the board has touch, `back` puts the way back before
/// the avatar, which then starts at the edge.
pub(crate) fn detail_head(
    ui: &mut Ui,
    m: &'static Metrics,
    avatar: &AvatarStyle,
    name: impl core::fmt::Display,
    about: impl core::fmt::Display,
    back: Option<fn(&mut State)>,
) {
    let back = back.filter(|_| m.back);
    ui.row(|ui| {
        if let Some(back) = back {
            arrow(ui, m, back);
        }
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
    .pad_left(if back.is_some() { 0 } else { AVATAR_X })
    .fill_width()
    .height(HEAD);
}

/// A warning's row, and its icon from the screen's edge.
const WARNING: u32 = 28;
const WARNING_INSET: u32 = AVATAR_X - 1;
const WARNING_GAP: u32 = 6;

/// A warning under a [`detail_head`], in amber after the warning sign: who
/// can read a channel an invitation offers, or that a member is not
/// verified.
pub(crate) fn warning(ui: &mut Ui, m: &Metrics, text: &'static str) {
    ui.row(|ui| {
        ui.mask(&icon::WARNING).color(theme::AMBER);
        ui.text_static(text)
            .font(&font::MEDIUM, m.secondary)
            .color(theme::AMBER)
            .lines(1);
    })
    .gap(WARNING_GAP)
    .align_children(Align::Center)
    .pad_left(WARNING_INSET)
    .fill_width()
    .height(WARNING);
}

/// A search pill's height and corners, its text from its edges across and
/// down, the gap between its icon and its text, and its caret.
const PILL: u32 = 28;
const PILL_RADIUS: u32 = 14;
const PILL_LEADING: u32 = 6;
const PILL_TRAILING: u32 = 12;
const PILL_GAP: u32 = 6;
const PILL_CARET: u32 = 3;

/// A search field under `key` showing `buffer`, which `edit` reaches in
/// the state: a pill with a magnifier before what is typed and `trail` (how
/// many it finds) after it, filled and ringed as it is focused or edited.
/// The caller finishes the field with `finish`: what it submits, and that
/// it tells the keyboard. It fills the width it is given.
pub(crate) fn pill_field<T, F>(
    ui: &mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    buffer: &EditBuffer<T>,
    edit: F,
    trail: impl core::fmt::Display,
    finish: impl FnOnce(Node<'_, kind::Field>),
) where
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
    let mut said: heapless::String<16> = heapless::String::new();
    _ = core::fmt::write(&mut said, format_args!("{trail}"));
    let search = icon::SEARCH.size().width;
    let trailing = advance(&font::MEDIUM, &said, m.small);
    // The magnifier, what is typed and the count are centered on one line,
    // and that line down the pill, each rounded as Buoyant's stacks round.
    let typed = Font::line(&font::REGULAR, m.body).height();
    let content = typed
        .max(icon::SEARCH.size().height)
        .max(Font::line(&font::MEDIUM, m.small).height());
    let top = PILL.saturating_sub(content) / 2;
    ui.stack(|ui| {
        finish(
            ui.text_field(key, buffer, edit)
                .font(&font::REGULAR, m.body)
                .color(theme::TEXT)
                .caret(theme::ACCENT)
                .caret_width(PILL_CARET)
                .max_lines(1)
                .pad_left(PILL_LEADING + search + PILL_GAP)
                .pad_right(PILL_GAP + trailing + PILL_TRAILING)
                .pad_top(top + (content - typed) / 2)
                .fill(fill)
                .radius(PILL_RADIUS)
                .border(stroke, ring)
                .fill_width()
                .height(PILL),
        );
        ui.row(|ui| {
            ui.mask(&icon::SEARCH).color(theme::TEXT_SECONDARY);
            ui.spacer();
            line(
                ui,
                said.as_str(),
                &font::MEDIUM,
                m.small,
                theme::TEXT_TERTIARY,
            );
        })
        .align_children(Align::Center)
        .pad_left(PILL_LEADING)
        .pad_right(PILL_TRAILING)
        .fill_width()
        .height(content)
        .align(Alignment::TOP)
        .margin_top(top);
    })
    .fill_width();
}
