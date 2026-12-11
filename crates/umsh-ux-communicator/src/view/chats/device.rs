//! Device: the settings' categories, each with what it is set to, beside
//! the rail, and what Shut down, Factory reset and Restart ask.

use umsh_embedded_gui::prelude::*;

use crate::model::{
    BatteryReading, Bluetooth, GroupChats, LimitsLevel, Section, State, WifiStatus,
};
use crate::nav::{DeviceConfirm, keys};
use crate::theme;
use crate::view::setting::{End, ROW, Row, Value, card_beside, choice};
use crate::view::{Ui, list};

/// Shut down's, Factory reset's and Restart's confirmations.
const CONFIRM_WIDTH: u32 = 220;

/// The categories. Backspace and the arrow toward the rail move to the
/// rail.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let mut groups = GroupChats::new();
    state.node.group_chats(&mut groups);
    let mut joined: heapless::String<24> = heapless::String::new();
    _ = core::fmt::write(&mut joined, format_args!("{} joined", groups.len()));
    let battery = state
        .battery
        .percent
        .map(crate::settings_text::battery::percent_text)
        .unwrap_or_default();
    let ssid = match state.wifi.enabled {
        Some(true) if state.wifi.status == WifiStatus::Connected => {
            crate::wifi_settings::ssid_text(&state.wifi.current)
        }
        _ => heapless::String::new(),
    };
    let profile = state.profile_name(&state.node.radio());
    let clock = crate::settings_text::clock_summary(state);
    // What the limits cover wears a padlock, and asks for the PIN.
    let locked = state.limited(LimitsLevel::Settings);
    let row = |ui: &mut Ui,
               name: &'static str,
               key,
               act: fn(&mut State),
               value: End<'_>,
               limited: bool| {
        Row::new(name, key)
            .end(value)
            .limited(limited)
            .show(ui, m)
            .on_press(super::in_section(Section::Device, act));
    };
    let category = |ui: &mut Ui, name: &'static str, key, act: fn(&mut State), value: End<'_>| {
        row(ui, name, key, act, value, false);
    };
    let covered = |ui: &mut Ui, name: &'static str, key, act: fn(&mut State), value: End<'_>| {
        row(ui, name, key, act, value, locked);
    };
    list(ui, |ui| {
        let name = &state.status.device_name;
        covered(
            ui,
            "Identity",
            keys::IDENTITY,
            State::open_identity,
            valued(Value::of(name)),
        );
        covered(
            ui,
            "Groups",
            keys::GROUPS,
            State::open_groups,
            End::ValueChevron(Value::Shown(&joined)),
        );
        covered(
            ui,
            "Radio",
            keys::RADIO,
            State::open_radio,
            valued((!profile.is_empty()).then_some(Value::Text(profile))),
        );
        category(
            ui,
            "Display",
            keys::DISPLAY,
            State::open_display,
            End::Chevron,
        );
        category(
            ui,
            "Keyboard",
            keys::KEYBOARD,
            State::open_keyboard,
            End::Chevron,
        );
        category(
            ui,
            "Clock",
            keys::CLOCK,
            State::open_clock,
            valued((!clock.is_empty()).then_some(Value::Text(clock))),
        );
        if state.node.sound_enabled().is_some() {
            category(ui, "Sounds", keys::SOUNDS, State::open_sounds, End::Chevron);
        }
        if cfg!(feature = "directional") {
            category(
                ui,
                "Trackball",
                keys::TRACKBALL,
                State::open_trackball,
                End::Chevron,
            );
        }
        if state.node.bluetooth_enabled().is_some() {
            let connected = state.status.bluetooth == Some(Bluetooth::Connected);
            covered(
                ui,
                "Bluetooth",
                keys::BLUETOOTH,
                State::open_bluetooth,
                valued(connected.then_some(Value::Text("Connected"))),
            );
        }
        if state.wifi.enabled.is_some() {
            covered(
                ui,
                "Wi-Fi",
                keys::WIFI,
                State::open_wifi,
                valued(Value::of(&ssid)),
            );
        }
        if state.node.gnss_enabled().is_some() {
            covered(ui, "GNSS", keys::GNSS, State::open_gnss, End::Chevron);
        }
        if state.battery != BatteryReading::default() {
            category(
                ui,
                "Battery",
                keys::BATTERY,
                State::open_battery,
                valued(Value::of(&battery)),
            );
        }
        #[cfg(feature = "limits")]
        if let Some(limits) = state.limits() {
            let level = crate::limits::level_name(limits.level);
            covered(
                ui,
                "Limits",
                keys::LIMITS,
                State::open_limits,
                End::ValueChevron(Value::Text(level)),
            );
        }
        category(
            ui,
            "Statistics",
            keys::STATISTICS,
            State::open_statistics,
            End::Chevron,
        );
        category(ui, "About", keys::ABOUT, State::open_about, End::Chevron);
        category(
            ui,
            "Shut down",
            keys::SHUT_DOWN,
            State::ask_shut_down,
            End::Nothing,
        );
        if state.node.can_factory_reset() {
            covered(
                ui,
                "Factory reset",
                keys::FACTORY_RESET,
                State::ask_factory_reset,
                End::Nothing,
            );
        }
        if state.node.can_restart() {
            category(
                ui,
                "Restart",
                keys::RESTART,
                State::ask_restart,
                End::Nothing,
            );
        }
    })
    .step(ROW)
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_key(|s, key| match key {
        // Back, or the arrow toward the rail.
        Key::Backspace | Key::LeftArrow => {
            s.focus_rail();
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
}

/// A value and a chevron, or a chevron alone where there is no value.
fn valued(value: Option<Value<'_>>) -> End<'_> {
    value.map_or(End::Chevron, End::ValueChevron)
}

/// What `confirm` asks: two choices, the one that acts and Cancel, which
/// is focused. Factory reset's second asking puts Cancel where the first
/// put Factory reset. Backspace, and a touch outside it, cancel it.
#[inline(never)]
pub(super) fn confirmation(state: &State, ui: &mut Ui, confirm: DeviceConfirm) {
    let m = state.metrics();
    let cancel = |ui: &mut Ui, key, act: fn(&mut State)| {
        choice(ui, m, "Cancel", key, theme::TEXT, None).on_press(act);
    };
    let dismiss: fn(&mut State) = match confirm {
        DeviceConfirm::ShutDown => State::cancel_shut_down,
        DeviceConfirm::FactoryReset | DeviceConfirm::Erase => State::cancel_factory_reset,
        DeviceConfirm::Restart => State::cancel_restart,
    };
    card_beside(
        ui,
        m,
        CONFIRM_WIDTH,
        Align::Center,
        m.rail,
        dismiss,
        |ui| match confirm {
            DeviceConfirm::ShutDown => {
                choice(
                    ui,
                    m,
                    "Shut down",
                    keys::SHUT_DOWN_CONFIRM,
                    theme::TEXT,
                    None,
                )
                .on_press(State::shut_down);
                cancel(ui, keys::SHUT_DOWN_CANCEL, dismiss);
            }
            DeviceConfirm::FactoryReset => {
                choice(
                    ui,
                    m,
                    "Factory reset",
                    keys::FACTORY_RESET_CONFIRM,
                    theme::RED,
                    None,
                )
                .on_press(State::confirm_factory_reset);
                cancel(ui, keys::FACTORY_RESET_CANCEL, dismiss);
            }
            DeviceConfirm::Erase => {
                cancel(ui, keys::ERASE_CANCEL, dismiss);
                choice(
                    ui,
                    m,
                    "Erase everything",
                    keys::ERASE_CONFIRM,
                    theme::RED,
                    None,
                )
                .on_press(State::factory_reset);
            }
            DeviceConfirm::Restart => {
                choice(ui, m, "Restart", keys::RESTART_CONFIRM, theme::TEXT, None)
                    .on_press(State::restart);
                cancel(ui, keys::RESTART_CANCEL, dismiss);
            }
        },
    );
}
