//! The pieces of a settings page: rows that act or read out, what they show
//! at their end (a value, a chevron, a switch, a level), the page they sit
//! in, and the card a row's choices open in.
//!
//! A row is data ([`Row`], [`End`], [`Value`], [`Level`]), `Copy` and
//! borrowing only from the state, finished by [`Row::show`]: a page is a
//! run of rows, and could as well be a table of them.

use core::fmt::{self, Display};
use core::time::Duration;

use umsh_embedded_gui::prelude::*;

use super::header::header;
use super::{Node, Ui, icon, list, rule};
use crate::board::Metrics;
use crate::model::{LEVELS, State};
use crate::nav::keys;
use crate::typeface::Typeface;
use crate::{font, theme};

const INSET: u32 = 12;
/// Between a row's focus outline and the list's edge.
const ROW_MARGIN: u32 = 4;
/// Between the end of a row's content and its focus outline.
const END_INSET: u32 = 10;
const RADIUS: u32 = 8;
/// A settings page's rows.
pub(crate) const ROW: u32 = 36;
/// A level's steps.
const STEP_WIDTH: u32 = 7;
const STEP_HEIGHT: u32 = 12;
const STEP_GAP: u32 = 2;
/// How far either side of a level's steps a finger takes them: to the
/// row's edge.
const STEP_REACH: u32 = ROW_MARGIN + END_INSET;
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

/// Text a row shows: kept where it lies when it lives forever, else
/// formatted into the frame.
#[derive(Clone, Copy)]
pub(crate) enum Label<'a> {
    Static(&'static str),
    /// Formatted from the state: a value, or Phase 5's "Remove {name}".
    Shown(&'a dyn Display),
}

impl From<&'static str> for Label<'_> {
    fn from(text: &'static str) -> Self {
        Self::Static(text)
    }
}

impl<'a> Label<'a> {
    /// The label as one line, cut short with an ellipsis where it does not
    /// fit.
    fn line<'u>(
        self,
        ui: &'u mut Ui,
        face: &'static Typeface,
        size: u32,
        color: Rgb565,
    ) -> Node<'u, kind::Text> {
        match self {
            Self::Static(text) => ui.text_static(text),
            Self::Shown(text) => ui.text(text),
        }
        .font(face, size)
        .color(color)
        .lines(1)
    }
}

/// What a row reads out at its end, owning what it says or borrowing it
/// from the state.
#[derive(Clone, Copy)]
pub(crate) enum Value<'a> {
    Text(&'static str),
    /// Formatted from the state: an SSID, a profile's name.
    Shown(&'a dyn Display),
}

impl Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Shown(shown) => shown.fmt(f),
        }
    }
}

impl<'a> Value<'a> {
    /// `text`, or none where it is empty: a reading not known yet.
    pub(crate) fn of<const N: usize>(text: &'a heapless::String<N>) -> Option<Self> {
        (!text.is_empty()).then_some(Self::Shown(text))
    }

    fn show(self, ui: &mut Ui, m: &Metrics) {
        let label = match self {
            Self::Text(text) => Label::Static(text),
            Self::Shown(shown) => Label::Shown(shown),
        };
        label.line(ui, &font::REGULAR, m.secondary, theme::TEXT_SECONDARY);
    }
}

/// What a row shows at its end.
#[derive(Clone, Copy)]
pub(crate) enum End<'a> {
    Nothing,
    /// It goes to another screen, or opens choices.
    Chevron,
    Value(Value<'a>),
    /// A value, and that pressing changes it.
    ValueChevron(Value<'a>),
    Switch(bool),
    Level(Level),
}

/// A level from 1 to [`LEVELS`], and how the row's arrows and a finger
/// change it.
#[derive(Clone, Copy)]
pub(crate) struct Level {
    pub level: u8,
    /// Lit in the accent while it is being changed.
    pub active: bool,
    /// The arrows: down and up a step.
    pub step: fn(&mut State, i8),
    /// A finger on the steps sets the level under it; says whether that
    /// changed it.
    pub set: fn(&mut State, u8) -> bool,
    /// A touch that changed it ended: the volume chimes once.
    pub done: fn(&mut State),
}

impl Level {
    /// A finger on the steps, which lie [`STEP_REACH`] in from either end
    /// of the area taking it: sets the level under it as it slides and
    /// where it lifts, a tap included, and follows a change through once
    /// it ends. Says whether it changed anything.
    fn touched(self, s: &mut State, drag: &Drag) -> bool {
        let set = |s: &mut State| (self.set)(s, level_at(drag.at.x));
        match drag.phase {
            Phase::Began => false,
            Phase::Moved => set(s),
            Phase::Ended => {
                let changed = set(s);
                self.end(s, changed || drag.changed)
            }
            Phase::Canceled => self.end(s, drag.changed),
        }
    }

    fn end(self, s: &mut State, changed: bool) -> bool {
        if changed {
            (self.done)(s);
        }
        changed
    }
}

/// The level whose step, or the gap after it, lies under `x`, in an area
/// that reaches [`STEP_REACH`] past the steps either side: clamped to the
/// nearest past either end.
fn level_at(x: i32) -> u8 {
    let along = x - STEP_REACH as i32;
    if along < 0 {
        return 1;
    }
    (along as u32 / (STEP_WIDTH + STEP_GAP) + 1).min(u32::from(LEVELS)) as u8
}

/// Where a level row's steps lie across: the middle of each, from the
/// first, in a row whose right edge is at `right`.
pub fn level_steps(right: i32) -> [i32; LEVELS as usize] {
    let (step, gap) = (STEP_WIDTH as i32, STEP_GAP as i32);
    let first = right - STEP_REACH as i32 - i32::from(LEVELS) * (step + gap) + gap;
    core::array::from_fn(|i| first + i as i32 * (step + gap) + step / 2)
}

/// One row of a settings page: a value, finished by [`show`](Self::show).
#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    name: Label<'a>,
    key: FocusKey,
    end: End<'a>,
    danger: bool,
    checked: Option<bool>,
}

impl<'a> Row<'a> {
    /// A row called `name`, focused under `key`, with nothing at its end.
    pub(crate) fn new(name: impl Into<Label<'a>>, key: FocusKey) -> Self {
        Self {
            name: name.into(),
            key,
            end: End::Nothing,
            danger: false,
            checked: None,
        }
    }

    /// What it shows at its end.
    pub(crate) fn end(self, end: End<'a>) -> Self {
        Self { end, ..self }
    }

    /// Its name in red: it destroys something.
    pub(crate) fn danger(self) -> Self {
        Self {
            danger: true,
            ..self
        }
    }

    /// A column before its name for a check mark, checked when `on`.
    pub(crate) fn checked(self, on: bool) -> Self {
        Self {
            checked: Some(on),
            ..self
        }
    }

    /// The row, which takes focus. What pressing it does is the caller's:
    /// `row.show(ui, m).on_press(State::open_gamma)`. A switch takes the
    /// arrow toward its other side as a press; a level takes both arrows
    /// as steps, and a finger on its steps.
    // Kept out of line, as Buoyant's row: inlined into a page, a row's
    // calls have broken the esp toolchain's Xtensa back end.
    #[inline(never)]
    pub(crate) fn show<'u>(self, ui: &'u mut Ui, m: &'static Metrics) -> Node<'u, kind::Button> {
        let Self {
            name,
            key,
            end,
            danger,
            checked,
        } = self;
        // What the keys reach, which outlives what the row borrows.
        let switch = match end {
            End::Switch(on) => Some(on),
            _ => None,
        };
        let step = match end {
            End::Level(level) => Some(level.step),
            _ => None,
        };
        framed(
            ui,
            key,
            ROW,
            |ui, focused| {
                let face = if focused { &font::BOLD } else { &font::REGULAR };
                ui.row(|ui| {
                    match checked {
                        Some(true) => {
                            _ = ui.mask(&icon::CHECK).color(theme::ACCENT).width(CHECK - 8);
                        }
                        // Unchecked, the name keeps the check mark's room,
                        // and the gap after it.
                        Some(false) => _ = ui.rect().width(CHECK - 8),
                        None => {}
                    }
                    let color = if danger { theme::RED } else { theme::TEXT };
                    name.line(ui, face, m.body, color);
                    ui.spacer();
                    match end {
                        End::Nothing | End::Switch(_) => {}
                        End::Chevron => chevron(ui),
                        End::Value(value) => value.show(ui, m),
                        End::ValueChevron(value) => {
                            value.show(ui, m);
                            chevron(ui);
                        }
                        End::Level(level) => steps(ui, level.level, level.active),
                    }
                    if let Some(on) = switch {
                        switch_look(ui, on);
                    }
                })
                .gap(8)
                .align_children(Align::Center)
                .fill_width();
            },
            |ui| {
                if let End::Level(level) = end {
                    // Where a finger takes the steps: all of the row's
                    // height, and out to its edge.
                    ui.rect()
                        .width(steps_width() + 2 * STEP_REACH)
                        .fill_height()
                        .align(Alignment::RIGHT)
                        .on_drag(DragAxes::X.with_taps(), move |s, drag| {
                            level.touched(s, drag)
                        });
                }
            },
        )
        .on_key(move |s, key| match (key, switch, step) {
            (Key::LeftArrow, Some(true), _) | (Key::RightArrow, Some(false), _) => {
                KeyResponse::Press
            }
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
}

/// The frame of a row that takes focus, under `key`, `height` tall: filled
/// and ringed while focused, ruled under while not. `content` fills it,
/// told whether the row is focused, and is centered in it as a whole, as
/// Buoyant's frame centers its stack (centering each piece apart rounds
/// differently); `over` adds what lies over the frame. What pressing it
/// does is the caller's.
pub(crate) fn framed<'u>(
    ui: &'u mut Ui,
    key: FocusKey,
    height: u32,
    content: impl FnOnce(&mut Ui, bool),
    over: impl FnOnce(&mut Ui),
) -> Node<'u, kind::Button> {
    ui.button(key, |ui, row| {
        ui.stack(|ui| content(ui, row.focused))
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
        over(ui);
    })
    .fill_width()
    .pad_x(ROW_MARGIN)
    .pad_y(1)
}

/// That a row goes on to another screen.
pub(crate) fn chevron(ui: &mut Ui) {
    ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
}

const fn steps_width() -> u32 {
    STEP_WIDTH * LEVELS as u32 + STEP_GAP * (LEVELS as u32 - 1)
}

/// A level's steps, lit up to `level`: in the accent while `active`.
fn steps(ui: &mut Ui, level: u8, active: bool) {
    let lit = if active { theme::ACCENT } else { theme::TEXT };
    ui.row(|ui| {
        for i in 0..LEVELS {
            ui.rect()
                .fill(if i < level { lit } else { theme::LEVEL_OFF })
                .radius(2)
                .size(STEP_WIDTH, STEP_HEIGHT);
        }
    })
    .gap(STEP_GAP);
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

/// A row that only reads out `value`, if there is one. It takes no focus:
/// turning passes it by, and the list scrolls to show it.
pub(crate) fn readout(
    ui: &mut Ui,
    m: &'static Metrics,
    name: &'static str,
    value: Option<Value<'_>>,
) {
    ui.stack(|ui| {
        ui.row(|ui| {
            Label::Static(name).line(ui, &font::REGULAR, m.body, theme::TEXT);
            ui.spacer();
            if let Some(value) = value {
                value.show(ui, m);
            }
        })
        .gap(8)
        .align_children(Align::Center)
        .pad_left(INSET - ROW_MARGIN)
        .pad_right(END_INSET)
        .height(ROW - 2)
        .fill_width();
        rule(ui, INSET);
    })
    .fill_width()
    .pad_x(ROW_MARGIN)
    .pad_y(1);
}

/// A page under Device: its header, and `rows` in a list. Backspace, and
/// the header's arrow, do `back`. Where nothing in it takes focus, the list
/// takes it, as [`keys::READING`], and turning scrolls it.
pub(crate) fn page<'u, R>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    title: &'static str,
    back: impl Fn(&mut State) -> R + Copy + 'static,
    rows: impl FnOnce(&mut Ui),
) -> Node<'u, kind::Linear> {
    titled_page(ui, |ui| header(ui, m, title, None, None, back), back, rows)
}

/// A [`page`] under a header `head` builds: one that says more than a
/// title.
pub(crate) fn titled_page<'u, R>(
    ui: &'u mut Ui,
    head: impl FnOnce(&mut Ui),
    back: impl Fn(&mut State) -> R + Copy + 'static,
    rows: impl FnOnce(&mut Ui),
) -> Node<'u, kind::Linear> {
    ui.column(|ui| {
        head(ui);
        list(ui, rows)
            .step(ROW)
            .focus_self(keys::READING)
            .fill_height();
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(back)
}

/// A page with no header and no scroll: `content` down from the top of
/// the body, focus kept in it. Backspace goes on to the page's parents
/// unless the caller chains its own [`on_back`](Node::on_back).
pub(crate) fn shell(ui: &mut Ui, content: impl FnOnce(&mut Ui)) -> Node<'_, kind::Linear> {
    ui.column(content)
        .fill_width()
        .fill_height()
        .focus_scope(Boundary::Stop)
}

/// A page's choices: `len` rows a [`ROW`] tall, the `i`th keyed `key(i)`
/// and built by `row`, built only where they show.
pub(crate) fn choices(
    ui: &mut Ui,
    len: usize,
    key: impl Fn(usize) -> FocusKey,
    row: impl FnMut(&mut Ui, usize, FocusKey),
) -> Node<'_, kind::List> {
    ui.list(len, Extent::Fixed(ROW), key, row)
}

/// Choices in a card `width` wide, or as wide as the screen leaves, over
/// the middle of the room below the strip at `side`. It keeps focus while
/// open; Backspace, or a touch outside it, does `cancel`. Built last in its
/// page, so that it lies over it.
pub(crate) fn card<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    width: u32,
    side: Align,
    cancel: impl Fn(&mut State) -> R + Copy + 'static,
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

/// One of a card's choices, saying `text` in `color`. `checked` marks the
/// current one of choices that show which is current, each keeping the
/// mark's column; `None` leaves no room for it. What pressing it does is
/// the caller's.
pub(crate) fn choice<'u, 'a>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    text: impl Into<Label<'a>>,
    key: FocusKey,
    color: Rgb565,
    checked: Option<bool>,
) -> Node<'u, kind::Button> {
    let text = text.into();
    ui.button(key, |ui, choice| {
        let face = if choice.focused {
            &font::BOLD
        } else {
            &font::REGULAR
        };
        ui.row(|ui| {
            if let Some(on) = checked {
                ui.stack(|ui| {
                    if on {
                        ui.mask(&icon::CHECK).color(theme::ACCENT);
                    }
                })
                .width(CHECK)
                .align_children(Alignment::CENTER);
            }
            text.line(ui, face, m.body, color);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A finger anywhere in the reach before the steps takes the first; on
    /// a step or the gap after it, that step's level; past the last, the
    /// last.
    #[test]
    fn a_finger_takes_the_level_under_it() {
        let reach = STEP_REACH as i32;
        assert_eq!(level_at(-20), 1);
        assert_eq!(level_at(0), 1);
        assert_eq!(level_at(reach), 1);
        assert_eq!(level_at(reach + 8), 1);
        assert_eq!(level_at(reach + 9), 2);
        assert_eq!(level_at(reach + 9 * 9), 10);
        assert_eq!(level_at(reach + 500), 10);
    }

    /// The middle of each step, as `level_steps` places it, is that step's
    /// level, measured from the area's right edge as the row's.
    #[test]
    fn the_steps_lie_where_a_finger_takes_them() {
        let area = (steps_width() + 2 * STEP_REACH) as i32;
        let right = 300;
        let left = right - area;
        for (i, x) in level_steps(right).into_iter().enumerate() {
            assert_eq!(usize::from(level_at(x - left)), i + 1, "step {i} at {x}");
        }
    }
}
