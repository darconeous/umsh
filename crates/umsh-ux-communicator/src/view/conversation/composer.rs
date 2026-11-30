//! The composer: folded to one dim line while the history is read, else
//! the field the draft is written in, or, while a message of mine is
//! edited, the bubble it will become.

use umsh_embedded_gui::prelude::*;

use super::super::{Ui, icon, line, rule};
use super::SIDE;
use super::bubble::{mine_colors, tail_corners};
use crate::board::Metrics;
use crate::model::{ChatId, Draft, State};
use crate::nav::keys;
use crate::{font, theme};

/// The composer's band, and its field inside it.
const COMPOSER_INSET: u32 = 3;
const FIELD_RADIUS: u32 = 14;
/// The composer folded while reading.
const BAR: u32 = 24;

/// The composer folded to one dim line: the draft, or where one would go.
/// Focusable, so turning past the newest message reaches the composer.
#[inline(never)]
pub(super) fn folded_bar(ui: &mut Ui, m: &'static Metrics, draft: &str, name: &str) {
    ui.button(keys::COMPOSER, |ui, _| {
        ui.row(|ui| {
            ui.mask(&icon::PENCIL).color(theme::TEXT_TERTIARY);
            if draft.is_empty() {
                line(
                    ui,
                    format_args!("Message {name}"),
                    &font::REGULAR,
                    m.small,
                    theme::TEXT_TERTIARY,
                );
            } else {
                line(ui, draft, &font::REGULAR, m.small, theme::TEXT_SECONDARY);
            }
        })
        .gap(4)
        .align_children(Align::Center)
        .margin_left(8)
        .fill_width()
        // Centered as a whole, not each piece alone.
        .align(Alignment::LEFT);
        rule(ui, 0).align(Alignment::TOP);
    })
    .fill_width()
    .height(BAR)
    .fill(theme::CHROME);
}

/// The field the draft is written in. Edited, it takes `tone`'s fill;
/// focused or edited, its ring.
#[inline(never)]
pub(super) fn field(
    ui: &mut Ui,
    m: &'static Metrics,
    chat: ChatId,
    draft: &Draft,
    tone: (Rgb565, Rgb565),
    name: &str,
) {
    let field = ui.interaction(keys::COMPOSER);
    let (fill, line_width) = if field.active {
        (tone.0, 2)
    } else {
        (theme::FIELD, 1)
    };
    let ring = if field.active || field.focused {
        tone.1
    } else {
        theme::MENU_LINE
    };
    ui.text_field(keys::COMPOSER, draft, move |s: &mut State| {
        s.draft_mut(chat)
    })
    .font(&font::REGULAR, m.body)
    .color(theme::TEXT)
    .max_lines(3)
    .placeholder(format_args!("Message {name}"), theme::TEXT_TERTIARY)
    .placeholder_inset(4)
    .caret(tone.1)
    .scroll_bar(theme::MENU_LINE, theme::TEXT_SECONDARY)
    .pad_x(12)
    .pad_y(2)
    .fill(fill)
    .radius(FIELD_RADIUS)
    .border(line_width, ring)
    .margin_x(SIDE)
    .margin_y(COMPOSER_INSET)
    .fill_width()
    .on_submit(move |s| s.send(chat))
    .on_active(State::field_active);
}

/// The field a message of mine is edited in, drawn as the bubble it will
/// become: its color, its tail's corner, white words. Edited, it is ringed
/// in the color of the dots around the message; focused, faintly; under a
/// card, not at all. Enter sends the edit.
#[inline(never)]
pub(super) fn edit_field(
    ui: &mut Ui,
    m: &'static Metrics,
    chat: ChatId,
    text: &Draft,
    open: bool,
    forward_secret: bool,
) {
    let field = ui.interaction(keys::COMPOSER);
    let (fill, words) = mine_colors(open, forward_secret);
    // Line and gap, which together keep inside the composer's band.
    let (line_width, gap) = if field.active {
        (2, 1)
    } else if field.focused {
        (1, 2)
    } else {
        (0, 0)
    };
    ui.text_field(keys::COMPOSER, text, move |s: &mut State| {
        s.composer_mut(chat)
    })
    .font(&font::REGULAR, m.body)
    .color(words)
    .max_lines(3)
    .caret(words)
    .scroll_bar(fill, words)
    .pad_x(12)
    .pad_y(2)
    .fill(fill)
    .radius(tail_corners(true))
    .when(line_width > 0, |look| {
        look.outline(line_width, gap, theme::QUOTE_BAR_MINE)
    })
    .margin_x(SIDE)
    .margin_y(COMPOSER_INSET)
    .fill_width()
    .on_submit(State::send_edit)
    .on_active(State::field_active);
}
