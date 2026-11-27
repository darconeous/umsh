//! `ui/setting.rs` and `ui/display.rs`: the pieces of a settings list, and
//! the Display page built from them.

use core::fmt::Display;
use core::time::Duration;

use umsh_embedded_gui::prelude::*;

use super::conversation::header;
use super::{Node, Ui, icon, line, list, rule};
use crate::board::Metrics;
use crate::model::{AUTO_LOCK_CHOICES, LEVELS, State, brightness_level};
use crate::nav::keys;
use crate::{font, theme};

const INSET: u32 = 12;
/// Between a row's focus outline and the list's edge.
const ROW_MARGIN: u32 = 4;
/// Between the end of a row's content and its focus outline.
const END_INSET: u32 = 10;
const RADIUS: u32 = 8;
/// A settings screen's rows.
const ROW: u32 = 36;
/// A level's steps.
const STEP_WIDTH: u32 = 7;
const STEP_HEIGHT: u32 = 12;
const STEP_GAP: u32 = 2;
/// The switch, and its knob's inset.
const SWITCH_WIDTH: u32 = 40;
const SWITCH_HEIGHT: u32 = 22;
const KNOB_INSET: u32 = 3;
/// How a switch moves from one side to the other.
const SWITCH_MOTION: Animation = Animation::ease_in_out(Duration::from_millis(180));
/// A choice in a card, and the room its check mark takes.
const CHOICE: u32 = 34;
/// A card's least margin from the screen's edges.
const CARD_MARGIN: u32 = 10;
const CHECK: u32 = 26;

/// What a row shows at its end.
#[derive(Clone, Copy)]
pub(super) enum End<'a> {
    Nothing,
    /// It goes to another screen, or opens choices.
    Chevron,
    Value(&'a str),
    /// A value, and that pressing changes it.
    ValueChevron(&'a str),
    Switch(bool),
    /// A level from 1 to [`LEVELS`], lit in the accent while `active`. The
    /// arrows take it down and up by `step`; a finger sliding across the
    /// steps sets it with `set`, and then `done` once it lifts.
    Level {
        level: u8,
        active: bool,
        step: fn(&mut State, i8),
        slide: Option<Slide>,
    },
}

/// A row `height` tall: an action, or a readout that takes focus so the
/// wheel can pass through it. `danger` sets its name in red. What pressing
/// it does is the caller's: `row(..).on_press(State::open_gamma)`.
pub(super) fn row<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    name: &str,
    key: FocusKey,
    end: End<'_>,
    danger: bool,
    height: u32,
) -> Node<'a, kind::Button> {
    marked_row(ui, m, name, key, end, danger, height, None)
}

/// A row as [`row`] draws it, with a column before its name for a check
/// mark: `Some(true)` checks it, `Some(false)` leaves the room empty, and
/// `None` leaves no room.
#[allow(clippy::too_many_arguments)]
pub(super) fn marked_row<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    name: &str,
    key: FocusKey,
    end: End<'_>,
    danger: bool,
    height: u32,
    checked: Option<bool>,
) -> Node<'a, kind::Button> {
    let switch = match end {
        End::Switch(on) => Some(on),
        _ => None,
    };
    let step = match end {
        End::Level { step, .. } => Some(step),
        _ => None,
    };
    ui.button(key, |ui, row| {
        let face = if row.focused {
            &font::BOLD
        } else {
            &font::REGULAR
        };
        // The content hugs its tallest piece and is centered in the row as
        // a whole, as Buoyant's frame centers its stack: centering each
        // piece in the row apart rounds differently.
        ui.stack(|ui| {
            ui.row(|ui| {
                match checked {
                    Some(true) => _ = ui.mask(&icon::CHECK).color(theme::ACCENT).width(CHECK - 8),
                    // Unchecked, the name keeps the check mark's room, and the
                    // gap after it.
                    Some(false) => _ = ui.rect().width(CHECK - 8),
                    None => {}
                }
                line(
                    ui,
                    name,
                    face,
                    m.body,
                    if danger { theme::RED } else { theme::TEXT },
                );
                ui.spacer();
                match end {
                    End::Nothing | End::Switch(_) => {}
                    End::Chevron => chevron(ui),
                    End::Value(value) => value_text(ui, m, value),
                    End::ValueChevron(value) => {
                        value_text(ui, m, value);
                        chevron(ui);
                    }
                    End::Level {
                        level,
                        active,
                        slide,
                        ..
                    } => level_steps(ui, level, active, slide),
                }
                if let Some(on) = switch {
                    switch_look(ui, on);
                }
            })
            .gap(8)
            .align_children(Align::Center)
            .fill_width();
        })
        .align_children(Alignment::CENTER)
        .pad_left(INSET - ROW_MARGIN)
        .pad_right(END_INSET)
        .height(height - 2)
        .fill_width()
        .radius(RADIUS)
        .when(row.focused, |look| {
            look.fill(theme::FOCUS).border(2, theme::ACCENT)
        });
        if !row.focused {
            rule(ui, INSET);
        }
    })
    .fill_width()
    .pad_x(ROW_MARGIN)
    .pad_y(1)
    // A switch takes the arrow toward its other side as a press; a level
    // takes them both, down and up.
    .on_key(move |s, key| match (key, switch, step) {
        (Key::LeftArrow, Some(true), _) | (Key::RightArrow, Some(false), _) => KeyResponse::Press,
        (Key::LeftArrow, _, Some(step)) => {
            step(s, -1);
            KeyResponse::Handled
        }
        (Key::RightArrow, _, Some(step)) => {
            step(s, 1);
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    })
}

fn chevron(ui: &mut Ui) {
    ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
}

fn value_text(ui: &mut Ui, m: &Metrics, value: &str) {
    line(
        ui,
        value,
        &font::REGULAR,
        m.secondary,
        theme::TEXT_SECONDARY,
    );
}

/// A row that only reads out `value`, `height` tall. It takes no focus:
/// turning passes it by, and the list scrolls to show it.
pub(super) fn readout(ui: &mut Ui, m: &'static Metrics, name: &str, value: &str, height: u32) {
    ui.stack(|ui| {
        ui.row(|ui| {
            line(ui, name, &font::REGULAR, m.body, theme::TEXT);
            ui.spacer();
            value_text(ui, m, value);
        })
        .gap(8)
        .align_children(Align::Center)
        .pad_left(INSET - ROW_MARGIN)
        .pad_right(END_INSET)
        .height(height - 2)
        .fill_width();
        rule(ui, INSET);
    })
    .fill_width()
    .pad_x(ROW_MARGIN)
    .pad_y(1);
}

/// A level's steps, lit up to `level`: in the accent while `active`. A
/// finger sliding across them sets the level, where `slide` says how.
/// A finger sliding across a level's steps: the level it is over, taken
/// if `true`, and what is done once it lifts.
type Slide = (fn(&mut State, u8) -> bool, fn(&mut State));

fn level_steps(ui: &mut Ui, level: u8, active: bool, slide: Option<Slide>) {
    let lit = if active { theme::ACCENT } else { theme::TEXT };
    let steps = ui
        .row(|ui| {
            for i in 0..LEVELS {
                ui.rect()
                    .fill(if i < level { lit } else { theme::LEVEL_OFF })
                    .radius(2)
                    .size(STEP_WIDTH, STEP_HEIGHT);
            }
        })
        .gap(STEP_GAP);
    if let Some((set, done)) = slide {
        steps.on_drag(DragAxes::X, move |s, drag| match drag.phase {
            Phase::Ended | Phase::Canceled => done(s),
            Phase::Began | Phase::Moved => {
                let pitch = (STEP_WIDTH + STEP_GAP) as i32;
                let level = (drag.at.x + pitch / 2) / pitch;
                _ = set(s, level.clamp(0, i32::from(LEVELS)) as u8);
            }
        });
    }
}

/// An on/off setting: where the knob sits and the fill say which. Changed,
/// the knob slides across as the fill changes color.
fn switch_look(ui: &mut Ui, on: bool) {
    let (track, knob, side) = if on {
        (theme::ACCENT, Rgb565::new(31, 63, 31), Alignment::RIGHT)
    } else {
        (theme::SWITCH_OFF, theme::KNOB_OFF, Alignment::LEFT)
    };
    let diameter = SWITCH_HEIGHT - 2 * KNOB_INSET;
    ui.stack(|ui| {
        ui.circle()
            .fill(knob)
            .size(diameter, diameter)
            .margin_x(KNOB_INSET)
            .align(side);
    })
    .size(SWITCH_WIDTH, SWITCH_HEIGHT)
    .radius(SWITCH_HEIGHT / 2)
    .fill(track)
    .animation(SWITCH_MOTION);
}

/// A screen under Device: its header, and `rows` in a list. Backspace goes
/// back. Where nothing in it takes focus, the list takes it, as
/// [`keys::READING`], and turning scrolls it.
pub(super) fn page(ui: &mut Ui, m: &'static Metrics, title: &str, rows: impl FnOnce(&mut Ui)) {
    ui.column(|ui| {
        header(ui, m, title, None, None);
        list(ui, rows)
            .step(ROW)
            .focus_self(keys::READING)
            .fill_height();
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(State::back);
}

/// Choices in a card `width` wide, or as wide as the screen leaves, over
/// the middle of the screen at `side`. Backspace, or a touch outside it,
/// does `cancel`.
pub(super) fn card(
    ui: &mut Ui,
    m: &'static Metrics,
    width: u32,
    side: Align,
    cancel: fn(&mut State),
    choices: impl FnOnce(&mut Ui),
) {
    ui.floating(choices)
        .width(width.min(m.width - 2 * CARD_MARGIN))
        .align(Alignment::new(side, Align::Center))
        .margin_x(CARD_MARGIN)
        // Over the middle of the room below the strip, as Buoyant's.
        .margin_top(m.strip)
        .pad_y(5)
        .fill(theme::MENU)
        .radius(12)
        .border(1, theme::MENU_LINE)
        .shadow(Shadow {
            offset: Point::new(1, 3),
            color: Rgb565::new(0, 0, 0),
        })
        .modal()
        .on_back(cancel);
}

/// One of a card's choices, saying `text`. `checked` marks the current one
/// of choices that show which is current; `None` leaves no room for the
/// mark.
pub(super) fn choice<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    text: impl Display,
    key: FocusKey,
    color: Rgb565,
    checked: Option<bool>,
) -> Node<'a, kind::Button> {
    ui.button(key, |ui, choice| {
        let face = if choice.focused {
            &font::BOLD
        } else {
            &font::REGULAR
        };
        ui.row(|ui| {
            // Unchecked, the column takes no room, as in Buoyant.
            if checked == Some(true) {
                ui.stack(|ui| {
                    ui.mask(&icon::CHECK).color(theme::ACCENT);
                })
                .width(CHECK)
                .align_children(Alignment::CENTER);
            }
            ui.text(text).font(face, m.body).color(color).lines(1);
        })
        .align_children(Align::Center)
        // The check mark's column brings its own margin.
        .pad_left(if checked.is_some() { 6 } else { 11 })
        .fill_width()
        .height(CHOICE - 2)
        .radius(7)
        .when(choice.focused, |look| {
            look.fill(theme::FOCUS).border(2, theme::ACCENT)
        });
    })
    .fill_width()
    .pad_x(5)
    .pad_bottom(2)
}

/// Display: Brightness, which pressing lets turning change until it is
/// pressed again, Auto-Lock, and Gamma.
pub(super) fn display(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let auto_lock = auto_lock_name(state.node.auto_lock());
    page(ui, m, "Display", |ui| {
        row(
            ui,
            m,
            "Brightness",
            keys::BRIGHTNESS,
            End::Level {
                level: brightness_level(state.node.brightness()),
                active: state.adjusting_brightness(),
                step: |s, steps| _ = s.step_brightness(steps),
                slide: Some((State::set_brightness_level, |_| {})),
            },
            false,
            ROW,
        )
        .on_press(State::press_brightness)
        // While it is being changed, turning steps it rather than moving
        // focus: the row owns its turns.
        .on_turn(|s, turn| match (s.adjusting_brightness(), turn) {
            (true, Move::Next | Move::Down) => {
                s.step_brightness(1);
                KeyResponse::Handled
            }
            (true, Move::Previous | Move::Up) => {
                s.step_brightness(-1);
                KeyResponse::Handled
            }
            _ => KeyResponse::Ignored,
        });
        row(
            ui,
            m,
            "Auto-Lock",
            keys::AUTO_LOCK,
            End::ValueChevron(&auto_lock),
            false,
            ROW,
        )
        .on_press(State::open_auto_lock);
        row(ui, m, "Gamma", keys::GAMMA, End::Chevron, false, ROW).on_press(State::open_gamma);
    });
}

/// What Auto-Lock's choices are called, in the order they are listed.
const NAMES: [&str; AUTO_LOCK_CHOICES.len()] =
    ["Never", "30 seconds", "1 minute", "2 minutes", "5 minutes"];

/// Auto-Lock's choices, the one in force checked. Pressing one sets it.
pub(super) fn auto_lock(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let current = state.node.auto_lock();
    page(ui, m, "Auto-Lock", |ui| {
        for (i, (&seconds, name)) in AUTO_LOCK_CHOICES.iter().zip(NAMES).enumerate() {
            marked_row(
                ui,
                m,
                name,
                keys::auto_lock_choice(i),
                End::Nothing,
                false,
                ROW,
                Some(current == seconds),
            )
            .on_press(move |s| s.choose_auto_lock(seconds));
        }
    });
}

/// What Auto-Lock at `seconds` is called: as its choice is, or in whole
/// minutes or seconds when it is none of them.
fn auto_lock_name(seconds: u16) -> heapless::String<16> {
    let mut name = heapless::String::new();
    if let Some(index) = AUTO_LOCK_CHOICES.iter().position(|&c| c == seconds) {
        _ = name.push_str(NAMES[index]);
    } else if seconds.is_multiple_of(60) {
        _ = core::fmt::write(&mut name, format_args!("{} minutes", seconds / 60));
    } else {
        _ = core::fmt::write(&mut name, format_args!("{seconds} seconds"));
    }
    name
}
