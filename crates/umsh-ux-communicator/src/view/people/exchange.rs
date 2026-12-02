//! The code an exchange compares, in Add peer's place: both devices by
//! their colors, the code both holders compare, Same and Different, and
//! once Same is pressed, waiting for the other holder. Backspace backs
//! out, back to the radar.

use umsh_embedded_gui::prelude::*;

use super::{glyph, inline_disc};
use crate::board::Metrics;
use crate::model::{Exchange, State};
use crate::nav::keys;
use crate::peer_text::model_name;
use crate::view::header::bar;
use crate::view::setting::shell;
use crate::view::{Node, Ui, icon, line};
use crate::{font, theme};

/// The header's glyphs.
const GLYPH: u32 = 26;
/// The two buttons side by side: each at most this wide, this tall, and
/// this far apart.
const BUTTON: u32 = 180;
const BUTTON_HEIGHT: u32 = 36;
const BUTTON_GAP: u32 = 16;
const RADIUS: u32 = 10;
/// The waiting dots.
const DOT: u32 = 5;
/// The body's room under its buttons.
const BOTTOM: u32 = 10;

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let code = match state.meet.exchange {
        Exchange::Comparing { with, code, sent } => Some((with, code, sent)),
        _ => None,
    };
    shell(ui, |ui| {
        // Both devices, by their colors.
        bar(ui, m, State::leave_comparison, |ui| {
            ui.row(|ui| {
                if let Some(own) = state.meet.own_color {
                    glyph(ui, own, GLYPH, state.board.model);
                }
                line(ui, "You", &font::BOLD, m.body, theme::TEXT).no_shrink();
                ui.mask(&icon::SWAP_16).color(theme::TEXT_TERTIARY);
                if let Some((with, ..)) = code {
                    glyph(ui, with.color, GLYPH, with.model);
                    line(ui, model_name(with.model), &font::BOLD, m.body, theme::TEXT);
                }
            })
            .gap(6)
            .align_children(Align::Center);
        });
        match code {
            Some((with, code, sent)) => compare(ui, m, code, sent, with.color),
            // Between the code and the radar.
            None => ui.column(|_| {}).fill_width(),
        }
        .fill_height()
        .when(!matches!(code, Some((_, _, false))), |body| {
            body.focusable(keys::READING)
        });
    })
    .on_back(State::leave_comparison);
}

/// The code, the question, and Same and Different, or once Same is
/// pressed, that the other device is awaited.
fn compare<'u>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    code: u32,
    sent: bool,
    with: u32,
) -> Node<'u, kind::Linear> {
    ui.column(|ui| {
        ui.spacer();
        ui.text(format_args!("{:03} {:03}", code / 1000, code % 1000))
            .font(&font::CODE, code_size(m))
            .color(theme::TEXT)
            .lines(1);
        line(
            ui,
            "Same code on their screen?",
            &font::MEDIUM,
            m.secondary,
            theme::TEXT_SECONDARY,
        );
        ui.spacer();
        if sent {
            // The line centered in the buttons' height as a whole.
            ui.stack(|ui| {
                ui.row(|ui| {
                    ui.mask(&icon::CHECK).color(theme::GREEN);
                    line(ui, "Same", &font::BOLD, m.body, theme::GREEN);
                    ui.rect().width(BUTTON_GAP);
                    waiting(ui, m, with);
                })
                .gap(4)
                .align_children(Align::Center);
            })
            .height(BUTTON_HEIGHT);
        } else {
            pair(
                ui,
                m,
                ("Same", keys::SAME, |s| s.confirm_code(true)),
                ("Different", keys::DIFFERENT, |s| s.confirm_code(false)),
            );
        }
    })
    .gap(4)
    .pad_bottom(BOTTOM)
}

/// Waiting for the other device, by its color, with the dots of
/// something under way.
fn waiting(ui: &mut Ui, m: &'static Metrics, with: u32) {
    ui.row(|ui| {
        line(
            ui,
            "Waiting for",
            &font::MEDIUM,
            m.body,
            theme::TEXT_SECONDARY,
        );
        inline_disc(ui, with, m.body);
        ui.row(|ui| {
            for color in [
                theme::TEXT_SECONDARY,
                theme::TEXT_SECONDARY,
                theme::NEAR_UNLIT,
            ] {
                ui.circle().fill(color).size(DOT, DOT);
            }
        })
        .gap(4)
        .align_children(Align::Center);
    })
    .gap(8)
    .align_children(Align::Center);
}

/// A button of a [`pair`]: what it says, its key, and what it does.
type Half = (&'static str, FocusKey, fn(&mut State));

/// Two choices side by side; turning moves between them.
fn pair(ui: &mut Ui, m: &'static Metrics, first: Half, second: Half) {
    let width = BUTTON.min((m.width - 3 * BUTTON_GAP) / 2);
    ui.row(|ui| {
        half(ui, m, first, width);
        half(ui, m, second, width);
    })
    .gap(BUTTON_GAP)
    .align_children(Align::Center);
}

/// One of a [`pair`]: filled and ringed in the accent while focused, and
/// outlined while not, so that it never looks disabled.
fn half(ui: &mut Ui, m: &'static Metrics, (text, key, act): Half, width: u32) {
    let focused = ui.interaction(key).focused;
    let (fill, ring, stroke, color, face) = if focused {
        (theme::FOCUS, theme::ACCENT, 2, theme::ACCENT, &font::BOLD)
    } else {
        (
            theme::FIELD,
            theme::MENU_LINE,
            1,
            theme::TEXT_SECONDARY,
            &font::MEDIUM,
        )
    };
    ui.button(key, |ui, _| {
        ui.text_static(text)
            .font(face, m.body)
            .color(color)
            .lines(1);
    })
    .size(width, BUTTON_HEIGHT)
    .fill(fill)
    .radius(RADIUS)
    .border(stroke, ring)
    .on_press(act);
}

/// The code's size: the T-Deck's, or the Pager's on its finer panel.
const fn code_size(m: &Metrics) -> u32 {
    if m.title >= 26 { 42 } else { 32 }
}
