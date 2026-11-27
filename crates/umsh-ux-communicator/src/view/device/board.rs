//! The pages about the board: Sounds and Trackball so far.

use crate::model::{State, volume_level};
use crate::nav::keys;
use crate::view::Ui;
use crate::view::setting::{End, Level, Row, page};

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
