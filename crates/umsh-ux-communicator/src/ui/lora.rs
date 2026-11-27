//! LoRa: the radio's profile, and each parameter a profile sets, which can
//! also be set one at a time, transmit power among them. Settings no profile has read as Custom.
//! Changes apply at once; Backspace goes back.

use buoyant::event::{Key, KeyResponse};
use buoyant::focus::BoundaryBehavior;
use buoyant::view::LazyForEach;
use buoyant::view::lazy_foreach::Extent;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;
use heapless::String;

use super::conversation::header;
use super::setting::{End, marked_row, row};
use crate::model::{LoraChoice, RadioSettings, State};
use crate::nav::keys;
use crate::settings_text::lora::{
    bandwidth_name, coding_rate_name, frequency_name, limit_name, spreading_factor_name,
};

const ROW: u32 = 36;
/// The most values a LoRa setting has.
const CHOICE_ROWS: usize = 10;

/// The LoRa settings, as `settings` has them.
pub fn view(state: &State, settings: &RadioSettings) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    let limit = settings.transmit_limit.map(limit_name);
    let mut power: String<16> = String::new();
    _ = core::fmt::write(&mut power, format_args!("{} dBm", settings.transmit_power));
    VStack::new((
        header(m, "LoRa", None, None),
        super::list(
            VStack::new((
                row(
                    m,
                    "Profile",
                    keys::PROFILE,
                    State::open_profiles,
                    End::value_chevron(state.profile_name(settings)),
                    false,
                    ROW,
                ),
                row(
                    m,
                    "Frequency",
                    keys::FREQUENCY,
                    State::open_frequency,
                    End::value_chevron(&frequency_name(settings.frequency_khz)),
                    false,
                    ROW,
                ),
                row(
                    m,
                    "Bandwidth",
                    keys::BANDWIDTH,
                    |s: &mut State| s.open_lora_choice(LoraChoice::Bandwidth),
                    End::value_chevron(&bandwidth_name(settings.bandwidth_hz)),
                    false,
                    ROW,
                ),
                row(
                    m,
                    "Spreading factor",
                    keys::SPREADING_FACTOR,
                    |s: &mut State| s.open_lora_choice(LoraChoice::SpreadingFactor),
                    End::value_chevron(&spreading_factor_name(settings.spreading_factor)),
                    false,
                    ROW,
                ),
                row(
                    m,
                    "Coding rate",
                    keys::CODING_RATE,
                    |s: &mut State| s.open_lora_choice(LoraChoice::CodingRate),
                    End::value_chevron(&coding_rate_name(settings.coding_rate)),
                    false,
                    ROW,
                ),
                row(
                    m,
                    "Transmit power",
                    keys::TRANSMIT_POWER,
                    State::open_transmit_power,
                    End::value_chevron(&power),
                    false,
                    ROW,
                ),
                limit.map(|limit| {
                    row(
                        m,
                        "Transmit limit",
                        keys::TRANSMIT_LIMIT,
                        |s: &mut State| s.open_lora_choice(LoraChoice::TransmitLimit),
                        End::value_chevron(&limit),
                        false,
                        ROW,
                    )
                }),
            ))
            .with_spacing(0),
        )
        .with_scroll_step(ROW),
    ))
    .with_spacing(0)
    .bound_focus(BoundaryBehavior::Stop)
    .on_key(back)
}

/// The values `choice` can be set to, the radio's own checked. Pressing one
/// sets it.
pub fn choices(state: &State, choice: LoraChoice) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    let current = choice.position(&state.node.radio());
    VStack::new((
        header(m, choice.title(), None, None),
        super::list(
            LazyForEach::<CHOICE_ROWS>::new_vertical(
                choice.count(),
                Extent::Fixed(ROW),
                move |index| {
                    marked_row(
                        m,
                        choice.name(index).unwrap_or_default(),
                        keys::lora_choice(index),
                        move |s: &mut State| s.choose_lora(choice, index),
                        End::Nothing,
                        false,
                        ROW,
                        Some(current == Some(index)),
                    )
                },
            )
            .keyed(keys::lora_choice),
        )
        .with_scroll_step(ROW),
    ))
    .with_spacing(0)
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
