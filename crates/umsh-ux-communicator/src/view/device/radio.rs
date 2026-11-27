//! Radio and the pages it opens: LoRa, each LoRa setting's choices, the
//! radio profiles, which first run shows as well, and the settings typed
//! in: the frequency and the transmit power.

use crate::model::{LoraChoice, RadioSettings, State};
use crate::nav::{FrequencyText, PowerText, keys};
use crate::settings_text::lora::{
    bandwidth_name, coding_rate_name, frequency_name, limit_name, spreading_factor_name,
};
use crate::settings_text::statistics::airtime_text;
use crate::view::Ui;
use crate::view::form::{label, unit_field};
use crate::view::setting::{End, Row, Value, choices, page, readout};

/// Whether the radio is on, its LoRa settings by the profile they are,
/// whether it forwards, and the airtime it has spent, as `settings` has
/// them.
#[inline(never)]
pub(super) fn radio(state: &State, ui: &mut Ui, settings: &RadioSettings) {
    let m = state.metrics();
    let profile = state.profile_name(settings);
    let airtime = airtime_text(settings.airtime);
    page(ui, m, "Radio", State::back, |ui| {
        Row::new("Radio", keys::RADIO_ENABLED)
            .end(End::Switch(settings.enabled))
            .show(ui, m)
            .on_press(State::toggle_radio);
        Row::new("LoRa", keys::LORA)
            .end(End::ValueChevron(Value::Text(profile)))
            .show(ui, m)
            .on_press(State::open_lora);
        Row::new("Forwarding", keys::FORWARDING)
            .end(End::Value(Value::Text(settings.forwarding.name())))
            .show(ui, m)
            .on_press(State::step_forwarding);
        readout(ui, m, "Airtime", Value::of(&airtime));
    });
}

/// The LoRa settings, as `settings` has them: the profile, and each
/// parameter a profile sets, which can also be set one at a time.
#[inline(never)]
pub(super) fn lora(state: &State, ui: &mut Ui, settings: &RadioSettings) {
    let m = state.metrics();
    let profile = state.profile_name(settings);
    let frequency = frequency_name(settings.frequency_khz);
    let bandwidth = bandwidth_name(settings.bandwidth_hz);
    let spreading_factor = spreading_factor_name(settings.spreading_factor);
    let coding_rate = coding_rate_name(settings.coding_rate);
    let mut power: heapless::String<16> = heapless::String::new();
    _ = core::fmt::write(&mut power, format_args!("{} dBm", settings.transmit_power));
    let limit = settings.transmit_limit.map(limit_name);
    let shown = |text| End::ValueChevron(Value::Shown(text));
    page(ui, m, "LoRa", State::back, |ui| {
        Row::new("Profile", keys::PROFILE)
            .end(End::ValueChevron(Value::Text(profile)))
            .show(ui, m)
            .on_press(State::open_profiles);
        Row::new("Frequency", keys::FREQUENCY)
            .end(shown(&frequency))
            .show(ui, m)
            .on_press(State::open_frequency);
        Row::new("Bandwidth", keys::BANDWIDTH)
            .end(shown(&bandwidth))
            .show(ui, m)
            .on_press(|s| s.open_lora_choice(LoraChoice::Bandwidth));
        Row::new("Spreading factor", keys::SPREADING_FACTOR)
            .end(shown(&spreading_factor))
            .show(ui, m)
            .on_press(|s| s.open_lora_choice(LoraChoice::SpreadingFactor));
        Row::new("Coding rate", keys::CODING_RATE)
            .end(shown(&coding_rate))
            .show(ui, m)
            .on_press(|s| s.open_lora_choice(LoraChoice::CodingRate));
        Row::new("Transmit power", keys::TRANSMIT_POWER)
            .end(shown(&power))
            .show(ui, m)
            .on_press(State::open_transmit_power);
        if let Some(limit) = &limit {
            Row::new("Transmit limit", keys::TRANSMIT_LIMIT)
                .end(shown(limit))
                .show(ui, m)
                .on_press(|s| s.open_lora_choice(LoraChoice::TransmitLimit));
        }
    });
}

/// The values `choice` can be set to, the radio's own checked. Pressing one
/// sets it.
#[inline(never)]
pub(super) fn lora_choice(state: &State, ui: &mut Ui, choice: LoraChoice) {
    let m = state.metrics();
    let current = choice.position(&state.node.radio());
    page(ui, m, choice.title(), State::back, |ui| {
        choices(ui, choice.count(), keys::lora_choice, |ui, i, key| {
            Row::new(choice.name(i).unwrap_or_default(), key)
                .checked(current == Some(i))
                .show(ui, m)
                .on_press(move |s| s.choose_lora(choice, i));
        });
    });
}

/// The radio profiles the radio can be set to, under `title`, one to a
/// row. Pressing one sets it.
#[inline(never)]
pub(super) fn profiles(state: &State, ui: &mut Ui, title: &'static str) {
    let m = state.metrics();
    let node = state.node;
    page(ui, m, title, State::back, |ui| {
        choices(ui, node.profile_count(), keys::profile, |ui, i, key| {
            Row::new(node.profile(i).unwrap_or_default(), key)
                .show(ui, m)
                .on_press(move |s| s.choose_profile(i));
        });
    });
}

/// The label over a typed setting.
const LABEL: u32 = 24;

/// The radio's center frequency, typed in kHz. Enter sets it.
#[inline(never)]
pub(super) fn frequency(state: &State, ui: &mut Ui, text: &FrequencyText) {
    let m = state.metrics();
    page(ui, m, "LoRa", State::back, |ui| {
        label(ui, m, "Frequency").height(LABEL);
        unit_field(
            ui,
            m,
            keys::FREQUENCY_FIELD,
            text,
            State::frequency_text_mut,
            "kHz",
            |field| {
                field
                    .on_submit(State::submit_frequency)
                    .on_active(State::field_active);
            },
        );
    });
}

/// The radio's transmit power, typed in dBm. Enter sets it.
#[inline(never)]
pub(super) fn transmit_power(state: &State, ui: &mut Ui, text: &PowerText) {
    let m = state.metrics();
    page(ui, m, "LoRa", State::back, |ui| {
        label(ui, m, "Transmit power").height(LABEL);
        unit_field(
            ui,
            m,
            keys::POWER_FIELD,
            text,
            State::power_text_mut,
            "dBm",
            |field| {
                field
                    .on_submit(State::submit_transmit_power)
                    .on_active(State::field_active);
            },
        );
    });
}
