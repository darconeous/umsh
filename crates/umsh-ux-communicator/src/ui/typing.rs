//! What the keyboard brings to the screen: its settings, the fields that
//! take a number, and where the character picker and the glances that
//! show a setting a key changed lie, which the engine draws.

use buoyant::event::{Key, KeyResponse};
use buoyant::focus::BoundaryBehavior;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;
use heapless::String;

use super::conversation::header;
use super::enter_address::field_look;
use super::setting::{End, readout, row};
use super::{label, line};
use crate::board::{Board, Metrics};
use crate::keyboard::Field;
use crate::model::{KeyboardFirmware, KeyboardSettings, State};
use crate::nav::{FrequencyText, PowerText, keys};
use crate::picker::{COLUMNS, Geometry, Picker, ROWS, Spot};
use crate::{font, theme};

const ROW: u32 = 36;
/// The label above a field, and the field's inset.
const LABEL: u32 = 24;
const INSET: u32 = 8;
const fn power_width(m: &Metrics) -> u32 {
    m.width - 2 * INSET - 24
}

/// The picker: its inset from the screen's edges, and its grid's inset in
/// it.
pub(crate) const PICKER_INSET: u32 = 6;
pub(crate) const GRID_INSET: u32 = 12;
/// Above the tabs, in the picker.
pub(crate) const CARD_TOP: u32 = 4;

/// A row of the picker: a character at body size with room around it, or,
/// on a touchscreen, room for a finger.
pub(crate) const fn cell(m: &Metrics) -> u32 {
    let room = 2 * m.body + 1;
    match m.touch_target {
        Some(finger) if finger * 3 / 4 > room => finger * 3 / 4,
        _ => room,
    }
}

/// The row of tabs, or of the name typed, above the cells.
pub(crate) const fn tabs_height(m: &Metrics) -> u32 {
    (2 * m.body + 1) * 5 / 8
}

/// Between the tabs and the cells.
pub(crate) const TABS_GAP: u32 = 4;

/// Where the picker lies over a conversation: under its header, and over
/// all but the composer's band, one line tall, below.
const HEADER: u32 = 34;
const fn composer(m: &Metrics) -> u32 {
    m.body + 14
}

/// The picker's height: from under a conversation's header to the
/// composer, the last row cut by its edge to show there is more.
pub(crate) const fn picker_height(m: &Metrics) -> u32 {
    m.height - (m.strip + HEADER + 4) - composer(m) - 4
}

/// The height of the rows in view.
pub(crate) const fn rows_height(m: &Metrics) -> u32 {
    picker_height(m) - CARD_TOP - tabs_height(m) - TABS_GAP
}

/// The width the picker's tabs and cells have.
pub(crate) const fn grid_width(m: &Metrics) -> u32 {
    m.width - 2 * PICKER_INSET - 2 * GRID_INSET
}

/// How the picker's grid is laid out on a board.
#[must_use]
pub const fn picker_geometry(m: &Metrics) -> Geometry {
    Geometry {
        columns: (grid_width(m) / cell(m)) as u16,
        row: cell(m) as u16,
        height: rows_height(m) as u16,
    }
}

/// A cell's width: a row's width shared evenly.
pub(crate) const fn cell_width(m: &Metrics) -> u32 {
    grid_width(m) / picker_geometry(m).columns as u32
}

const _: () = {
    let boards = [&Board::PAGER, &Board::TDECK];
    let mut i = 0;
    while i < boards.len() {
        let m = &boards[i].metrics;
        assert!(picker_geometry(m).columns as usize <= COLUMNS);
        // Scrolled, a row more: one cut at the top, and one at the bottom.
        assert!((rows_height(m).div_ceil(cell(m)) as usize) < ROWS);
        i += 1;
    }
};

/// Where the picker's card starts down the screen: over a conversation,
/// under its header, so the composer below stays in view; over any other
/// field, at the bottom of the screen.
pub(crate) const fn card_top(m: &Metrics, over_conversation: bool) -> u32 {
    if over_conversation {
        m.strip + HEADER + 4
    } else {
        m.height - PICKER_INSET - picker_height(m)
    }
}

/// Whether `picker` lies over a conversation: it reacts to a message, or
/// types into the composer.
pub(crate) fn over_conversation(state: &State, picker: &Picker) -> bool {
    picker.reacting().is_some() || state.keyboard.field() == Some(Field::Prose)
}

/// What is at `x`, `y` on the screen, as the open picker sees it. The
/// tabs reach from the picker's top to the rows, and the cells at either
/// end out to its sides, so a finger near them still finds them.
#[must_use]
pub fn picker_spot(state: &State, x: i32, y: i32) -> Spot {
    let m = state.metrics();
    let Some(picker) = state.picker.as_ref() else {
        return Spot::Outside;
    };
    let top = card_top(m, over_conversation(state, picker)) as i32;
    let left = PICKER_INSET as i32;
    if x < left || x >= (m.width - PICKER_INSET) as i32 {
        return Spot::Outside;
    }
    if y < top || y >= top + picker_height(m) as i32 {
        return Spot::Outside;
    }
    let across = (x - left - GRID_INSET as i32).clamp(0, grid_width(m) as i32 - 1) as u32;
    let rows_top = top + (CARD_TOP + tabs_height(m) + TABS_GAP) as i32;
    if y >= rows_top {
        let column = (across / cell_width(m)) as u16;
        return Spot::Grid {
            column: column.min(picker_geometry(m).columns - 1),
            y: (y - rows_top) as u16,
        };
    }
    if !picker.filter().is_empty() {
        return Spot::Card;
    }
    let tabs = picker.tabs(state.recents.picks()).len().max(1) as u32;
    let width = grid_width(m) / tabs;
    Spot::Tab((across / width).min(tabs - 1) as u8)
}

/// A glance's height, and its top on the screen: a little below the
/// middle.
pub(crate) const GLANCE_HEIGHT: u32 = 56;
pub(crate) const fn glance_top(m: &Metrics) -> u32 {
    (m.height - GLANCE_HEIGHT) / 2 + 8
}

/// The keyboard's settings, and its firmware where its controller has
/// said.
pub fn settings(
    m: &'static Metrics,
    settings: &KeyboardSettings,
    firmware: Option<KeyboardFirmware>,
) -> impl View<Rgb565, State> + use<> {
    let firmware = firmware.map(|firmware| {
        let mut text = String::<16>::new();
        _ = match firmware {
            KeyboardFirmware::Stock => core::fmt::write(&mut text, format_args!("Stock")),
            KeyboardFirmware::Umsh { major, minor } => {
                core::fmt::write(&mut text, format_args!("UMSH {major}.{minor}"))
            }
        };
        text
    });
    VStack::new((
        header(m, "Keyboard", None, None),
        row(
            m,
            "Capitalize sentences",
            keys::CAPITALIZE,
            State::toggle_capitalize,
            End::Switch(settings.capitalize),
            false,
            ROW,
        ),
        row(
            m,
            "Period on double space",
            keys::PERIOD,
            State::toggle_period,
            End::Switch(settings.period),
            false,
            ROW,
        ),
        row(
            m,
            "Keyboard light",
            keys::KEYBOARD_LIGHT,
            State::toggle_keyboard_light,
            End::Switch(settings.light),
            false,
            ROW,
        ),
        firmware.map(|firmware| readout(m, "Firmware", &firmware, ROW)),
    ))
    .with_spacing(0)
    .flex_infinite_height(VerticalAlignment::Top)
    .bound_focus(BoundaryBehavior::Stop)
    .on_key(back)
}

/// The radio's transmit power, typed in dBm. Enter sets it.
pub fn transmit_power(m: &'static Metrics, text: &PowerText) -> impl View<Rgb565, State> + use<> {
    VStack::new((
        header(m, "LoRa", None, None),
        label::<16>(
            "Transmit power",
            &font::BOLD,
            m.small,
            theme::TEXT_SECONDARY,
        )
        .padding(Edges::Leading, 10)
        .flex_infinite_width(HorizontalAlignment::Leading)
        .frame()
        .with_height(LABEL),
        TextField::new(text, &font::REGULAR, State::power_text_mut)
            .with_font_size(m.body)
            .on_submit(State::submit_transmit_power)
            .on_active(State::field_active)
            .with_label(|status, area| field_look(status, area, power_width(m)))
            .focus_key(keys::POWER_FIELD)
            .overlay(
                Alignment::Trailing,
                line("dBm", &font::MEDIUM, m.secondary, theme::TEXT_TERTIARY)
                    .padding(Edges::Trailing, 12),
            )
            .padding(Edges::Horizontal, INSET),
    ))
    .with_spacing(0)
    .flex_infinite_height(VerticalAlignment::Top)
    .bound_focus(BoundaryBehavior::Stop)
    .on_key(back)
}

/// The radio's center frequency, typed in kHz. Enter sets it.
pub fn frequency(m: &'static Metrics, text: &FrequencyText) -> impl View<Rgb565, State> + use<> {
    VStack::new((
        header(m, "LoRa", None, None),
        label::<16>("Frequency", &font::BOLD, m.small, theme::TEXT_SECONDARY)
            .padding(Edges::Leading, 10)
            .flex_infinite_width(HorizontalAlignment::Leading)
            .frame()
            .with_height(LABEL),
        TextField::new(text, &font::REGULAR, State::frequency_text_mut)
            .with_font_size(m.body)
            .on_submit(State::submit_frequency)
            .on_active(State::field_active)
            .with_label(|status, area| field_look(status, area, power_width(m)))
            .focus_key(keys::FREQUENCY_FIELD)
            .overlay(
                Alignment::Trailing,
                line("kHz", &font::MEDIUM, m.secondary, theme::TEXT_TERTIARY)
                    .padding(Edges::Trailing, 12),
            )
            .padding(Edges::Horizontal, INSET),
    ))
    .with_spacing(0)
    .flex_infinite_height(VerticalAlignment::Top)
    .bound_focus(BoundaryBehavior::Stop)
    .on_key(back)
}

fn back(key: Key, s: &mut State) -> KeyResponse {
    match key {
        Key::Backspace => {
            s.back();
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    }
}
