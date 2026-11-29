//! Display: the screen's brightness, which pressing lets turning change
//! until it is pressed again, Auto-Lock, with its choices, and the gamma
//! chart.

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Painter, Rect, Size};

use crate::display_settings::{AUTO_LOCK_NAMES, GammaTest, auto_lock_name, gray};
use crate::model::{AUTO_LOCK_CHOICES, State, brightness_level};
use crate::nav::{DevicePage, Screen, keys};
use crate::view::Ui;
use crate::view::header::header;
use crate::view::setting::{End, Level, Row, Value, choices, page};
use crate::{font, theme};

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

/// Around the gamma chart's field, and between it and its caption.
const MARGIN: u32 = 6;

/// The gamma test: a field of alternating black and lit rows with a gray
/// square in its middle, and what the square's level is in gamma. Pressing
/// it goes on to the next field; turning moves the square's level.
#[inline(never)]
pub(super) fn gamma(state: &State, ui: &mut Ui, test: GammaTest) {
    let m = state.metrics();
    let height = m.below_strip() - m.header - m.body - 3 * MARGIN;
    ui.column(|ui| {
        header(ui, m, "Gamma", None, None, State::back);
        ui.button(keys::GAMMA_CHART, |ui, _| {
            ui.column(|ui| {
                // Drawn from the test the screen holds as it is painted;
                // the test as built says when to paint it again.
                ui.canvas(test.revision(), chart)
                    .size(m.width - 2 * MARGIN, height);
                ui.text(test.caption())
                    .font(&font::REGULAR, m.body)
                    .color(theme::TEXT)
                    .lines(1);
            })
            .gap(MARGIN)
            .align_children(Align::Center)
            .fill_width()
            .padding(Insets::all(MARGIN));
        })
        .fill_width()
        .on_press(State::next_gamma_field);
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(State::back);
}

/// The gamma chart into `rect`: the field's rows, alternately black and
/// lit, and the square.
fn chart(state: &State, p: &mut Painter<'_>, rect: Rect) {
    let Screen::Device {
        page: DevicePage::Gamma { test },
        ..
    } = state.screen()
    else {
        return;
    };
    let (width, height) = (rect.size.width, rect.size.height);
    p.fill(rect, Corners::NONE, Rgb565::new(0, 0, 0));
    let lit = gray(test.rows);
    for y in (0..height).step_by(2) {
        let row = Rect::new(rect.origin + Point::new(0, y as i32), Size::new(width, 1));
        p.fill(row, Corners::NONE, lit);
    }
    let square = Size::new(width / 3, height / 2);
    let at = Point::new(
        ((width - square.width) / 2) as i32,
        ((height - square.height) / 2) as i32,
    );
    p.fill(
        Rect::new(rect.origin + at, square),
        Corners::NONE,
        test.color(),
    );
}
