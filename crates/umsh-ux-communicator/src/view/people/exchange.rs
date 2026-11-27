//! A contact exchange with a device from Nearby, in Nearby's place: the
//! code both holders compare, Same and Different, waiting for the other
//! holder, and how it ended. Backspace backs out.

use umsh_embedded_gui::prelude::*;

use super::glyph;
use crate::board::Metrics;
use crate::model::{Exchange, ExchangeEnd, State};
use crate::nav::keys;
use crate::peer_text::model_name;
use crate::view::header::bar;
use crate::view::setting::shell;
use crate::view::{Node, Ui, icon, line};
use crate::{font, theme};

/// The header's glyph of the other device.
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

/// What the exchange shows under its header.
#[derive(Clone, Copy)]
enum Body {
    Waiting,
    Code { code: u32, sent: bool },
    Ended(&'static str),
    Nothing,
}

impl Body {
    /// Whether anything in it takes focus: else the body holds it, so that
    /// Backspace reaches the screen.
    fn takes_focus(self) -> bool {
        matches!(self, Self::Code { sent: false, .. } | Self::Ended(_))
    }
}

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let with = state.meet.with;
    let name = with.map_or("", |device| model_name(device.model));
    let body = match &state.meet.exchange {
        Exchange::Asking(_) | Exchange::Accepted(_) => Body::Waiting,
        Exchange::Comparing { code, sent, .. } => Body::Code {
            code: *code,
            sent: *sent,
        },
        Exchange::Ended(ExchangeEnd::Different) => Body::Ended("Codes differ. Nothing saved."),
        Exchange::Ended(_) => Body::Ended("Not exchanged. Nothing saved."),
        Exchange::Closed
        | Exchange::Opening
        | Exchange::Idle
        | Exchange::Asked(_)
        | Exchange::Exchanged(_) => Body::Nothing,
    };
    shell(ui, |ui| {
        // The other device, by its color and model, exchanging.
        bar(ui, m, State::back, |ui| {
            if let Some(device) = with {
                glyph(ui, device.color, GLYPH);
                line(ui, name, &font::BOLD, m.body, theme::TEXT).no_shrink();
            }
            line(
                ui,
                "Exchanging",
                &font::MEDIUM,
                m.small,
                theme::TEXT_TERTIARY,
            );
        });
        match body {
            // Centered as a whole, as Buoyant rounds it.
            Body::Waiting => ui.column(|ui| {
                ui.stack(|ui| waiting(ui, m, name))
                    .fill_width()
                    .fill_height();
            }),
            Body::Code { code, sent } => compare(ui, m, code, sent, name),
            Body::Ended(text) => ended(ui, m, text),
            Body::Nothing => ui.column(|_| {}),
        }
        // The code and the end are as wide as their widest line, and
        // centered as a whole, as Buoyant rounds them.
        .when(matches!(body, Body::Waiting | Body::Nothing), |body| {
            body.fill_width()
        })
        .fill_height()
        .when(!body.takes_focus(), |body| body.focusable(keys::READING));
    })
    .on_back(State::back);
}

/// The code, the question, and Same and Different, or once Same is
/// pressed, that the other holder is awaited.
fn compare<'u>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    code: u32,
    sent: bool,
    name: &str,
) -> Node<'u, kind::Linear> {
    ui.column(|ui| {
        ui.spacer();
        ui.text(format_args!("{:03} {:03}", code / 1000, code % 1000))
            .font(&font::CODE, code_size(m))
            .color(theme::TEXT)
            .lines(1);
        line(
            ui,
            "Same code on the other screen?",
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
                    waiting(ui, m, name);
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

/// Waiting for the other device, with the dots of something under way.
fn waiting(ui: &mut Ui, m: &'static Metrics, name: &str) {
    ui.row(|ui| {
        line(
            ui,
            format_args!("Waiting for {name}"),
            &font::MEDIUM,
            m.body,
            theme::TEXT_SECONDARY,
        );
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
    .gap(10)
    .align_children(Align::Center);
}

/// How an exchange ended without contacts crossing, with Try again and
/// Done.
fn ended<'u>(ui: &'u mut Ui, m: &'static Metrics, text: &'static str) -> Node<'u, kind::Linear> {
    ui.column(|ui| {
        ui.spacer();
        ui.mask(&icon::WARNING_LARGE).color(theme::RED);
        line(ui, text, &font::SEMIBOLD, m.body, theme::TEXT);
        ui.spacer();
        pair(
            ui,
            m,
            ("Try again", keys::TRY_AGAIN, State::try_again),
            ("Done", keys::DONE, |s| _ = s.back()),
        );
    })
    .gap(6)
    .pad_bottom(BOTTOM)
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
