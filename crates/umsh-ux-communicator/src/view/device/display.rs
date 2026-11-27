//! Display: the screen's brightness, which pressing lets turning change
//! until it is pressed again, Auto-Lock, with its choices, and the gamma
//! chart.

use crate::display_settings::{AUTO_LOCK_NAMES, auto_lock_name};
use crate::model::{AUTO_LOCK_CHOICES, State, brightness_level};
use crate::nav::keys;
use crate::view::Ui;
use crate::view::setting::{End, Level, Row, Value, choices, page};

/// Brightness, Auto-Lock, and Gamma.
#[inline(never)]
pub(super) fn display(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let brightness = Level {
        level: brightness_level(state.node.brightness()),
        active: state.adjusting_brightness(),
        step: |s, steps| _ = s.step_brightness(steps),
        set: State::set_brightness_level,
        done: |_| {},
    };
    let auto_lock = auto_lock_name(state.node.auto_lock());
    let auto_lock = Value::Shown(&auto_lock);
    page(ui, m, "Display", State::back, |ui| {
        Row::new("Brightness", keys::BRIGHTNESS)
            .end(End::Level(brightness))
            .show(ui, m)
            .on_press(State::press_brightness);
        Row::new("Auto-Lock", keys::AUTO_LOCK)
            .end(End::ValueChevron(auto_lock))
            .show(ui, m)
            .on_press(State::open_auto_lock);
        Row::new("Gamma", keys::GAMMA)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::open_gamma);
    });
}

/// Auto-Lock's choices, the one in force checked. Pressing one sets it.
#[inline(never)]
pub(super) fn auto_lock(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let current = state.node.auto_lock();
    page(ui, m, "Auto-Lock", State::back, |ui| {
        choices(
            ui,
            AUTO_LOCK_CHOICES.len(),
            keys::auto_lock_choice,
            |ui, i, key| {
                let seconds = AUTO_LOCK_CHOICES[i];
                Row::new(AUTO_LOCK_NAMES[i], key)
                    .checked(current == seconds)
                    .show(ui, m)
                    .on_press(move |s| s.choose_auto_lock(seconds));
            },
        );
    });
}
