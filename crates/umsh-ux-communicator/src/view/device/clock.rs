//! Device › Clock: its settings, the date and time set by hand, and the
//! time zones, which first run shows too. Backspace goes back; on the time
//! zones, it first takes back a letter typed.

use core::fmt::Write as _;

use heapless::String;
use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::clock_settings::{DateParts, Part, ZoneFind, matching};
use crate::model::{ClockSource, State, age};
use crate::nav::keys;
use crate::view::header::header;
use crate::view::setting::{End, ROW, Row, Value, choices, page, readout, shell, titled_page};
use crate::view::{Ui, icon, line};
use crate::zones::{self, ZONES};
use crate::{font, theme};

/// The parts of the date and time: their height, and the room each takes,
/// in the Pager's pixels at its title size of 26.
const PART: u32 = 40;
const PART_GAP: u32 = 6;
const GROUP_GAP: u32 = 26;
const PART_TOP: u32 = 30;
const PART_RADIUS: u32 = 9;
/// A part's arrows, as the icons are drawn, and their gap to its value.
const ARROW: u32 = 12;
const ARROW_GAP: u32 = 2;
/// The colon between the hour and the minute, about as wide as drawn.
const COLON: u32 = 8;
/// The least room left at the screen's edges.
const INSET: u32 = 8;
/// Above the zone the date and time are in.
const ZONE_TOP: u32 = 22;
/// The letters the time zones are narrowed by: their line, and inset.
const FIND: u32 = 24;
const FIND_INSET: u32 = 12;

/// The settings: whether the receiver sets the clock, the date and time,
/// the zone, how hours are written, and what last set it.
#[inline(never)]
pub(super) fn main(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let clock = state.clock;
    let hour24 = clock.hour24;
    let mut now: String<32> = String::new();
    match state.wall_time.map(|time| state.local(time)) {
        Some(local) => {
            _ = write!(now, "{}, {}", local.short_date(), local.time(hour24));
        }
        None => _ = now.push_str("Not set"),
    }
    let automatic = clock.automatic == Some(true);
    let source = state.node.clock_source().map(|(source, at)| {
        let mut text: String<32> = String::new();
        let from = match source {
            ClockSource::Manual => "Manual",
            ClockSource::Gnss => "GNSS",
            ClockSource::Rtc => "Real-time clock",
        };
        let ago = age(
            Some((at / 1000) as u32),
            Some((state.uptime.max(at) / 1000) as u32),
        );
        if ago.as_str() == "now" {
            _ = write!(text, "{from}, just now");
        } else {
            _ = write!(text, "{from}, {ago} ago");
        }
        text
    });
    let zone = zones::name(&clock.zone);
    let locked = state.limited(crate::model::LimitsLevel::Settings);
    page(ui, m, "Clock", State::back, |ui| {
        if let Some(on) = clock.automatic {
            Row::new("Set automatically", keys::CLOCK_AUTOMATIC)
                .end(End::Switch(on))
                .limited(locked)
                .show(ui, m)
                .on_press(State::toggle_clock_automatic);
        }
        let time = Value::Shown(&now);
        Row::new("Date and time", keys::CLOCK_TIME)
            .end(if automatic {
                End::Value(time)
            } else {
                End::ValueChevron(time)
            })
            .limited(locked && !automatic)
            .show(ui, m)
            .on_press(State::open_set_time);
        Row::new("Time zone", keys::CLOCK_ZONE)
            .end(End::ValueChevron(Value::Shown(&zone)))
            .limited(locked)
            .show(ui, m)
            .on_press(State::open_zones);
        Row::new("24-hour time", keys::CLOCK_24H)
            .end(End::Switch(hour24))
            .show(ui, m)
            .on_press(State::toggle_hour24);
        if let Some(source) = &source {
            readout(ui, m, "Last set from", Value::of(source));
        }
    });
}

/// The date and time, set a part at a time, in the zone named under them.
/// Digits type the focused part.
#[inline(never)]
pub(super) fn set_time(state: &State, ui: &mut Ui, parts: &DateParts, editing: bool) {
    let m = state.metrics();
    let hour24 = state.clock.hour24;
    let hour = if hour24 {
        parts.hour
    } else {
        match parts.hour % 12 {
            0 => 12,
            hour => hour,
        }
    };
    let text = |value: core::fmt::Arguments| {
        let mut s: String<6> = String::new();
        _ = s.write_fmt(value);
        s
    };
    let month = text(format_args!(
        "{}",
        crate::clock::MONTHS[usize::from(parts.month) - 1]
    ));
    let day = text(format_args!("{}", parts.day));
    let year = text(format_args!("{}", parts.year));
    let hour = if hour24 {
        text(format_args!("{hour:02}"))
    } else {
        text(format_args!("{hour}"))
    };
    let minute = text(format_args!("{:02}", parts.minute));
    let half = if parts.hour < 12 { "AM" } else { "PM" };
    let offset = state
        .clock
        .zone
        .offset_at(state.clock.zone.to_utc(parts.local_seconds()));
    let mut zone: String<40> = String::new();
    _ = write!(
        zone,
        "{}, {}",
        zones::name(&state.clock.zone),
        zones::offset_text(offset)
    );
    let scaled = |width: u32| width * m.title / 26;
    let part = |ui: &mut Ui, p: Part, value: &str, width: u32| {
        part_button(ui, m, p, value, scaled(width), editing);
    };
    let date = |ui: &mut Ui, at: Alignment| {
        ui.row(|ui| {
            part(ui, Part::Month, &month, 66);
            part(ui, Part::Day, &day, 50);
            part(ui, Part::Year, &year, 78);
        })
        .gap(PART_GAP)
        .align_children(Align::Center)
        .align(at);
    };
    let time = |ui: &mut Ui, at: Alignment| {
        ui.row(|ui| {
            part(ui, Part::Hour, &hour, 50);
            line(ui, ":", &font::BOLD, m.title, theme::TEXT_SECONDARY);
            part(ui, Part::Minute, &minute, 50);
            if !hour24 {
                part(ui, Part::Half, half, 58);
            }
        })
        .gap(PART_GAP)
        .align_children(Align::Center)
        .align(at);
    };
    // The time beside the date where both fit across, and under it where
    // they do not.
    let across = scaled(66 + 50 + 78 + 50 + 50 + if hour24 { 0 } else { 58 })
        + PART_GAP * if hour24 { 6 } else { 7 }
        + COLON
        + GROUP_GAP;
    let beside = across <= m.width - 2 * INSET;
    shell(ui, |ui| {
        header(ui, m, "Date and time", None, None, State::back);
        if beside {
            ui.column(|ui| {
                ui.row(|ui| {
                    date(ui, Alignment::CENTER);
                    time(ui, Alignment::CENTER);
                })
                .gap(GROUP_GAP)
                .align_children(Align::Center);
            })
            .align_children(Align::Center)
            .fill_width()
            .pad_top(PART_TOP);
        } else {
            // Under the date, the time shares the band between them for
            // its arrows: only the part being changed shows any. The room
            // above gives way where the screen is short of it.
            ui.rect().height(Sizing::Grow {
                min: 0,
                max: PART_TOP,
            });
            let part = ARROW + ARROW_GAP + PART * m.title / 26 + ARROW_GAP + ARROW;
            ui.stack(|ui| {
                date(ui, Alignment::TOP);
                time(ui, Alignment::BOTTOM);
            })
            .height(2 * part - ARROW)
            .fill_width();
        }
        // The room over the zone is what gives way where the screen is
        // short of it: Set keeps its place at the foot.
        ui.rect().height(Sizing::Grow {
            min: 0,
            max: ZONE_TOP,
        });
        ui.stack(|ui| {
            line(
                ui,
                &zone,
                &font::REGULAR,
                m.secondary,
                theme::TEXT_SECONDARY,
            );
        })
        .align_children(Alignment::CENTER)
        .fill_width();
        ui.spacer();
        Row::new("Set", keys::SET_TIME)
            .show(ui, m)
            .on_press(State::submit_set_time);
    })
    .on_back(State::back)
    .on_key(|s, key| match key {
        Key::Character(c) if c.is_ascii_digit() => {
            s.type_time_digit(c as u8 - b'0');
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
}

/// One part, saying `value`: framed, outlined while focused, and with the
/// way to turn over and under it while turning changes it.
#[inline(never)]
fn part_button(
    ui: &mut Ui,
    m: &'static Metrics,
    part: Part,
    value: &str,
    width: u32,
    editing: bool,
) {
    ui.button(keys::time_part(part), |ui, button| {
        let focused = button.focused;
        let editing = editing && focused;
        // Only the part being changed shows its arrows; the rest keep
        // their room, which the time shares with the date when under it.
        let arrow = |ui: &mut Ui, mask| {
            if editing {
                _ = ui.mask(mask).color(theme::ACCENT);
            } else {
                _ = ui.rect().size(ARROW, ARROW);
            }
        };
        ui.column(|ui| {
            arrow(ui, &icon::UP);
            ui.stack(|ui| {
                line(ui, value, &font::BOLD, m.title, theme::TEXT);
            })
            .align_children(Alignment::CENTER)
            .size(width, PART * m.title / 26)
            .radius(PART_RADIUS)
            .fill(if focused { theme::FOCUS } else { theme::PANEL })
            .when(focused, |look| look.border(2, theme::ACCENT))
            .when(!focused, |look| look.border(1, theme::LINE));
            arrow(ui, &icon::DOWN);
        })
        .gap(ARROW_GAP)
        .align_children(Align::Center);
    })
    .on_press(move |s| s.press_part(part));
}

/// The time zones under `title`, narrowed by the letters typed, the one set
/// checked. Pressing one sets it. Letters narrow them; Backspace takes a
/// letter back, then goes back.
#[inline(never)]
pub(super) fn zones(state: &State, ui: &mut Ui, find: &ZoneFind, title: &'static str) {
    let m = state.metrics();
    let shown = matching(find);
    let current = zones::find(&state.clock.zone);
    let now = state.wall_time.map_or(0, i64::from);
    let back = |s: &mut State| s.unfind_zone() || s.back();
    titled_page(
        ui,
        |ui| {
            header(ui, m, title, None, None, back);
            if !find.is_empty() {
                line(ui, find.as_str(), &font::BOLD, m.secondary, theme::ACCENT)
                    .pad_left(FIND_INSET)
                    .fill_width()
                    .height(FIND);
            }
        },
        back,
        ROW,
        |ui| {
            choices(
                ui,
                shown.len(),
                |i| keys::zone(usize::from(shown[i])),
                |ui, i, key| {
                    let index = usize::from(shown[i]);
                    let zone = &ZONES[index];
                    let offset = if zone.named_by_offset() {
                        String::<12>::new()
                    } else {
                        zones::offset_text(zone.read().offset_at(now))
                    };
                    Row::new(zone.name, key)
                        .end(Value::of(&offset).map_or(End::Nothing, End::Value))
                        .checked(current == Some(index))
                        .show(ui, m)
                        .on_press(move |s| s.choose_zone(index));
                },
            );
        },
    )
    .on_key(|s, key| match key {
        Key::Character(c) if c.is_alphabetic() || c == ' ' => {
            s.find_zone(c);
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
}
