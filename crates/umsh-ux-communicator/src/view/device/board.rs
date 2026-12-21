//! The pages about the board: its links, Bluetooth and GNSS; its battery;
//! its counters; its sounds; its keyboard; and its trackball.

use heapless::String;
use umsh_embedded_gui::prelude::Align;

use crate::board::KeyboardKind;
use crate::model::{
    Fix, GaugeProfile, GaugeSetup, KeyboardFirmware, KeyboardSettings, LimitsLevel,
    REPEAT_DELAY_CHOICES, REPEAT_INTERVAL_CHOICES, State, volume_level,
};
use crate::nav::keys;
use crate::settings_text::keyboard::{
    REPEAT_DELAY_NAMES, REPEAT_RATE_NAMES, repeat_delay_name, repeat_rate_name,
};
use crate::settings_text::links::{GnssTexts, phone};
use crate::settings_text::{battery, statistics};
use crate::theme;
use crate::view::Ui;
use crate::view::setting::{
    End, Level, Row, Value, card, card_title, choice, choices, page, readout,
};

/// Clear pairings' and Set up gauge's confirmations.
const CONFIRM_WIDTH: u32 = 220;
/// The battery's confirmations, which say what they ask under a title.
const TITLED_WIDTH: u32 = 270;

/// Bluetooth's switch; while it is on, whether a phone is connected, how
/// many are paired, and pairing; and, while `confirm`, Clear pairings
/// asked again over it.
#[inline(never)]
pub(super) fn bluetooth(state: &State, ui: &mut Ui, confirm: bool) {
    let m = state.metrics();
    let on = state.node.bluetooth_enabled().unwrap_or(false);
    let reading = state.links.bluetooth;
    let mut paired: String<8> = String::new();
    if let Some(count) = reading.paired {
        _ = core::fmt::write(&mut paired, format_args!("{count}"));
    }
    let mut pin: String<8> = String::new();
    if let Some(code) = reading.pin.filter(|_| reading.pairing) {
        _ = core::fmt::write(&mut pin, format_args!("{code:06}"));
    }
    let shows_pairing = reading.paired.is_some();
    page(ui, m, "Bluetooth", State::back, |ui| {
        Row::new("Bluetooth", keys::BLUETOOTH_ENABLED)
            .end(End::Switch(on))
            .show(ui, m)
            .on_press(State::toggle_bluetooth);
        if !on {
            return;
        }
        readout(ui, m, "Phone", Some(Value::Text(phone(reading))));
        if shows_pairing {
            readout(ui, m, "Paired phones", Value::of(&paired));
            Row::new("Pairing mode", keys::PAIRING)
                .end(End::Switch(reading.pairing))
                .show(ui, m)
                .on_press(State::toggle_pairing);
        }
        if !pin.is_empty() {
            readout(ui, m, "PIN", Value::of(&pin));
        }
        if shows_pairing {
            Row::new("Clear pairings", keys::CLEAR_PAIRINGS)
                .danger()
                .show(ui, m)
                .on_press(State::ask_clear_pairings);
        }
    });
    if confirm {
        // Cancel is focused, as nav asks.
        card(
            ui,
            m,
            CONFIRM_WIDTH,
            Align::Center,
            State::cancel_clear_pairings,
            |ui| {
                choice(
                    ui,
                    m,
                    "Clear pairings",
                    keys::CLEAR_PAIRINGS_CONFIRM,
                    theme::RED,
                    None,
                )
                .on_press(State::clear_pairings);
                choice(
                    ui,
                    m,
                    "Cancel",
                    keys::CLEAR_PAIRINGS_CANCEL,
                    theme::TEXT,
                    None,
                )
                .on_press(State::cancel_clear_pairings);
            },
        );
    }
}

/// The GNSS receiver's switch and, once known, its name; while it is on,
/// its fix, where it is, and the satellites it uses.
#[inline(never)]
pub(super) fn gnss(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let on = state.node.gnss_enabled().unwrap_or(false);
    let reading = state.links.gnss;
    let texts = GnssTexts::of(&reading);
    page(ui, m, "GNSS", State::back, |ui| {
        Row::new("GNSS", keys::GNSS_ENABLED)
            .end(End::Switch(on))
            .show(ui, m)
            .on_press(State::toggle_gnss);
        if let Some(receiver) = reading.receiver {
            readout(
                ui,
                m,
                "Receiver",
                (!receiver.is_empty()).then_some(Value::Text(receiver)),
            );
        }
        if !on {
            return;
        }
        let fix = match reading.fix {
            Fix::None => "Searching",
            Fix::TwoD => "2D",
            Fix::ThreeD => "3D",
        };
        readout(ui, m, "Fix", Some(Value::Text(fix)));
        if let Some(position) = &texts.position {
            readout(ui, m, "Position", Value::of(position));
        }
        if let Some(altitude) = &texts.altitude {
            readout(ui, m, "Altitude", Value::of(altitude));
        }
        readout(ui, m, "Satellites", Value::of(&texts.satellites));
    });
}

/// The battery's charge, what external power is doing, the cell's voltage,
/// and what a fuel gauge adds: each row the board reads a value for. Over
/// them, the rows that open pages: Set up gauge while the board offers it,
/// Charge limit, and Advanced; and, while `confirm`, Set up gauge's
/// choices over the page.
#[inline(never)]
pub(super) fn battery(state: &State, ui: &mut Ui, confirm: bool) {
    let m = state.metrics();
    let reading = state.battery;
    let setup = state.gauge_setup;
    let control = state.battery_control;
    let locked = state.limited(LimitsLevel::Settings);
    let phase = state.spinner_phase();
    let (places, count) = battery::shown(&reading, control.mode);
    page(ui, m, "Battery", State::back, |ui| {
        if setup != GaugeSetup::None {
            // Under way, it cannot be pressed.
            let end = match battery::gauge_setup_text(setup) {
                Some(text) if setup == GaugeSetup::Working => End::Value(Value::Text(text)),
                Some(text) => End::ValueChevron(Value::Text(text)),
                None => End::Chevron,
            };
            Row::new("Set up gauge", keys::GAUGE_SETUP)
                .end(end)
                .show(ui, m)
                .on_press(State::ask_gauge_setup);
        }
        if let Some(text) = battery::charge_limit_text(&control) {
            // Being written, it cannot be pressed.
            let end = if control.mode_busy {
                End::Working {
                    value: Some(Value::Text(text)),
                    phase,
                }
            } else {
                End::ValueChevron(Value::Text(text))
            };
            Row::new("Charge limit", keys::CHARGE_LIMIT)
                .end(end)
                .limited(locked && !control.mode_busy)
                .show(ui, m)
                .on_press(State::open_charge_limit);
        }
        if control.profile != GaugeProfile::Absent {
            Row::new("Advanced", keys::BATTERY_ADVANCED)
                .end(End::Chevron)
                .limited(locked)
                .show(ui, m)
                .on_press(State::open_battery_advanced);
        }
        for &place in &places[..count] {
            let place = usize::from(place);
            let text = battery::text(&reading, place);
            readout(ui, m, battery::NAMES[place], Value::of(&text));
        }
    });
    let GaugeSetup::Offered { keeps_learning, .. } = setup else {
        return;
    };
    if confirm {
        // Cancel is focused, as nav asks.
        card(
            ui,
            m,
            CONFIRM_WIDTH,
            Align::Center,
            State::cancel_gauge_setup,
            |ui| {
                choice(
                    ui,
                    m,
                    "Set up for 1500 mAh",
                    keys::GAUGE_SETUP_CONFIRM,
                    theme::TEXT,
                    None,
                )
                .on_press(State::set_up_gauge);
                if keeps_learning {
                    choice(
                        ui,
                        m,
                        "Also reset capacity",
                        keys::GAUGE_SETUP_RESET,
                        theme::RED,
                        None,
                    )
                    .on_press(State::set_up_gauge_anew);
                }
                choice(ui, m, "Cancel", keys::GAUGE_SETUP_CANCEL, theme::TEXT, None)
                    .on_press(State::cancel_gauge_setup);
            },
        );
    }
}

/// Charge limit's modes, the one in force checked. Pressing one asks for
/// it.
#[inline(never)]
pub(super) fn charge_limit(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let control = state.battery_control;
    let current = control.mode.filter(|_| !control.mode_failed);
    page(ui, m, "Charge limit", State::back, |ui| {
        choices(
            ui,
            battery::CHARGE_MODES.len(),
            |i| keys::charge_mode(battery::CHARGE_MODES[i]),
            |ui, i, key| {
                let mode = battery::CHARGE_MODES[i];
                Row::new(battery::charge_mode_name(mode), key)
                    .checked(current == Some(mode))
                    .show(ui, m)
                    .on_press(move |s| s.choose_charge_mode(mode));
            },
        );
    });
}

/// The gauge's battery profile, checked while in use, and then Reset
/// capacity; while `confirm`, Reset capacity asked again over them.
#[inline(never)]
pub(super) fn battery_advanced(state: &State, ui: &mut Ui, confirm: bool) {
    let m = state.metrics();
    let control = state.battery_control;
    let in_use = control.profile == GaugeProfile::InUse;
    let phase = state.spinner_phase();
    page(ui, m, "Advanced", State::back, |ui| {
        Row::new(battery::PROFILE_NAME, keys::GAUGE_PROFILE)
            .checked(in_use)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::open_gauge_profile);
        if in_use {
            let end = if control.profile_busy {
                End::Working { value: None, phase }
            } else if control.reset_failed {
                End::Value(Value::Text("Failed"))
            } else {
                End::Nothing
            };
            Row::new("Reset capacity", keys::RESET_CAPACITY)
                .danger()
                .end(end)
                .show(ui, m)
                .on_press(State::ask_reset_capacity);
        }
    });
    if confirm {
        // Cancel is focused, as nav asks.
        card(
            ui,
            m,
            TITLED_WIDTH,
            Align::Center,
            State::cancel_reset_capacity,
            |ui| {
                card_title(ui, m, "Cycle count resets too");
                choice(
                    ui,
                    m,
                    "Reset capacity",
                    keys::RESET_CAPACITY_CONFIRM,
                    theme::RED,
                    None,
                )
                .on_press(State::reset_capacity);
                choice(
                    ui,
                    m,
                    "Cancel",
                    keys::RESET_CAPACITY_CANCEL,
                    theme::TEXT,
                    None,
                )
                .on_press(State::cancel_reset_capacity);
            },
        );
    }
}

/// The battery profile: Apply, where the gauge can be read, then what the
/// profile sets; while `confirm`, applying it over the gauge's custom
/// settings asked again over them.
#[inline(never)]
pub(super) fn gauge_profile(state: &State, ui: &mut Ui, confirm: bool) {
    let m = state.metrics();
    let control = state.battery_control;
    let phase = state.spinner_phase();
    page(ui, m, battery::PROFILE_NAME, State::back, |ui| {
        if control.profile != GaugeProfile::Unreadable {
            let end = if control.profile == GaugeProfile::InUse {
                End::Value(Value::Text("In use"))
            } else if control.profile_busy {
                End::Working { value: None, phase }
            } else if control.apply_failed {
                End::Value(Value::Text("Failed"))
            } else {
                End::Nothing
            };
            Row::new("Apply", keys::PROFILE_APPLY)
                .end(end)
                .show(ui, m)
                .on_press(State::press_profile_apply);
        }
        for (name, value) in battery::PROFILE_READOUTS {
            readout(ui, m, name, Some(Value::Text(value)));
        }
    });
    if confirm {
        // Cancel is focused, as nav asks.
        card(
            ui,
            m,
            TITLED_WIDTH,
            Align::Center,
            State::cancel_profile_apply,
            |ui| {
                card_title(ui, m, "Gauge has custom settings");
                choice(
                    ui,
                    m,
                    "Apply",
                    keys::PROFILE_APPLY_CONFIRM,
                    theme::TEXT,
                    None,
                )
                .on_press(State::confirm_profile_apply);
                choice(
                    ui,
                    m,
                    "Cancel",
                    keys::PROFILE_APPLY_CANCEL,
                    theme::TEXT,
                    None,
                )
                .on_press(State::cancel_profile_apply);
            },
        );
    }
}

/// How long the device has run, the airtime it has spent, and the traffic
/// it has counted, each where the device keeps it: read again every few
/// seconds while shown.
#[inline(never)]
pub(super) fn statistics(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let shown = statistics::readouts(&state.node.statistics(), state.node.radio().airtime);
    page(ui, m, "Statistics", State::back, |ui| {
        for (place, value) in &shown {
            readout(ui, m, statistics::NAMES[*place], Value::of(value));
        }
    });
}

/// Whether the device plays sounds, and how loud, which pressing Volume
/// lets turning change until it is pressed again.
#[inline(never)]
pub(super) fn sounds(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let on = state.node.sound_enabled().unwrap_or(false);
    let volume = Level {
        level: volume_level(state.node.sound_volume()),
        active: state.adjusting_volume(),
        step: State::step_volume,
        set: State::set_volume_level,
        done: State::play_volume,
    };
    page(ui, m, "Sounds", State::back, |ui| {
        Row::new("Sounds", keys::SOUNDS_ENABLED)
            .end(End::Switch(on))
            .show(ui, m)
            .on_press(State::toggle_sound);
        Row::new("Volume", keys::VOLUME)
            .end(End::Level(volume))
            .show(ui, m)
            .on_press(State::press_volume);
    });
}
/// The keyboard's aids, as `settings` has them, and its firmware where its
/// controller has said.
#[inline(never)]
pub(super) fn keyboard(state: &State, ui: &mut Ui, settings: &KeyboardSettings) {
    let m = state.metrics();
    let mut firmware: String<16> = String::new();
    match state.keyboard_firmware {
        None => {}
        Some(KeyboardFirmware::Stock) => _ = firmware.push_str("Stock"),
        Some(KeyboardFirmware::Umsh { major, minor }) => {
            _ = core::fmt::write(&mut firmware, format_args!("UMSH {major}.{minor}"));
        }
    }
    page(ui, m, "Keyboard", State::back, |ui| {
        Row::new("Capitalize sentences", keys::CAPITALIZE)
            .end(End::Switch(settings.capitalize))
            .show(ui, m)
            .on_press(State::toggle_capitalize);
        Row::new("Period on double space", keys::PERIOD)
            .end(End::Switch(settings.period))
            .show(ui, m)
            .on_press(State::toggle_period);
        // A keyboard with a controller of its own repeats only once that
        // controller has said its firmware does.
        let repeats = match state.board.controls.keyboard {
            KeyboardKind::Legends => true,
            KeyboardKind::Characters => state
                .keyboard_firmware
                .is_some_and(KeyboardFirmware::repeats),
        };
        if let Some(repeat) = settings.repeat.filter(|_| repeats) {
            let delay = repeat_delay_name(repeat.delay);
            Row::new("Repeat delay", keys::REPEAT_DELAY)
                .end(End::ValueChevron(Value::Shown(&delay)))
                .show(ui, m)
                .on_press(State::open_repeat_delay);
            if repeat.delay != 0 {
                let rate = repeat_rate_name(repeat.interval);
                Row::new("Repeat rate", keys::REPEAT_RATE)
                    .end(End::ValueChevron(Value::Shown(&rate)))
                    .show(ui, m)
                    .on_press(State::open_repeat_rate);
            }
        }
        Row::new("Keyboard light", keys::KEYBOARD_LIGHT)
            .end(End::Switch(settings.light))
            .show(ui, m)
            .on_press(State::toggle_keyboard_light);
        if state.keyboard_firmware.is_some() {
            readout(ui, m, "Firmware", Value::of(&firmware));
        }
    });
}

/// Repeat delay's choices, the one in force checked. Pressing one sets it.
#[inline(never)]
pub(super) fn repeat_delay(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let current = state.node.keyboard().repeat.map(|r| r.delay);
    page(ui, m, "Repeat delay", State::back, |ui| {
        choices(
            ui,
            REPEAT_DELAY_CHOICES.len(),
            keys::repeat_choice,
            |ui, i, key| {
                let delay = REPEAT_DELAY_CHOICES[i];
                Row::new(REPEAT_DELAY_NAMES[i], key)
                    .checked(current == Some(delay))
                    .show(ui, m)
                    .on_press(move |s| s.choose_repeat_delay(delay));
            },
        );
    });
}

/// Repeat rate's choices, the one in force checked. Pressing one sets it.
#[inline(never)]
pub(super) fn repeat_rate(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let current = state.node.keyboard().repeat.map(|r| r.interval);
    page(ui, m, "Repeat rate", State::back, |ui| {
        choices(
            ui,
            REPEAT_INTERVAL_CHOICES.len(),
            keys::repeat_choice,
            |ui, i, key| {
                let interval = REPEAT_INTERVAL_CHOICES[i];
                Row::new(REPEAT_RATE_NAMES[i], key)
                    .checked(current == Some(interval))
                    .show(ui, m)
                    .on_press(move |s| s.choose_repeat_rate(interval));
            },
        );
    });
}

/// Whether rolling the trackball up and down, and left and right, acts.
#[cfg(feature = "directional")]
#[inline(never)]
pub(super) fn trackball(state: &State, ui: &mut Ui) {
    use crate::model::Directions;

    let m = state.metrics();
    let directions = state.node.directions();
    page(ui, m, "Trackball", State::back, |ui| {
        Row::new("Up and Down", keys::TRACKBALL_VERTICAL)
            .end(End::Switch(directions.contains(Directions::VERTICAL)))
            .show(ui, m)
            .on_press(State::toggle_trackball_vertical);
        Row::new("Left and Right", keys::TRACKBALL_HORIZONTAL)
            .end(End::Switch(directions.contains(Directions::HORIZONTAL)))
            .show(ui, m)
            .on_press(State::toggle_trackball_horizontal);
    });
}

/// Nothing: a build without a trackball has no row that opens it.
#[cfg(not(feature = "directional"))]
pub(super) fn trackball(_state: &State, _ui: &mut Ui) {}
