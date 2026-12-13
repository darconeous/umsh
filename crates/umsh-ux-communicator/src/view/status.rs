//! The status strip, as the engine builds it over every screen: the
//! device name, the time, and the few indicators worth a permanent place.

use heapless::{String, Vec};
use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Font as _, Mask};

use super::{Ui, icon};
use crate::board::Metrics;
use crate::icon::{Ink, ink};
use crate::keyboard::Latch;
use crate::model::{Bluetooth, Ending, Gnss, Overlay, State, StatusStrip, Wifi};
use crate::{font, theme};

/// Between the strip's edges and what it shows.
const PADDING: u32 = 8;
/// Between the name, the time, and the indicators.
const GAP: u32 = 3;
/// Between neighboring indicators' ink: icons are packed by what they
/// draw, not by their square masks.
const SPACING: u32 = 3;
/// Further room on each side of the open padlock, which stands apart from
/// the indicators beside it.
const APART: u32 = 3;
/// The most the strip shows at once: the open padlock, both keyboard
/// modifiers, the bell, Wi-Fi, Bluetooth, the companion mark, GNSS, the
/// bolt, and the battery.
const CAPACITY: usize = 10;
/// The longest device name shown, in graphemes.
const NAME: usize = 24;

/// The battery's outline, its stroke included.
const BATTERY_WIDTH: u32 = 1 + FILL_GAP + FILL_WIDTH + FILL_GAP + 1;
const BATTERY_HEIGHT: u32 = 1 + FILL_GAP + FILL_HEIGHT + FILL_GAP + 1;
/// The terminal, standing off the outline's right by a column.
const TERMINAL_WIDTH: u32 = 2;
const FILL_WIDTH: u32 = 19;
const FILL_HEIGHT: u32 = 6;
/// Between the fill and the outline's inside.
const FILL_GAP: u32 = 2;
/// From the outline's edge to the fill.
const FILL_INSET: u32 = 1 + FILL_GAP;

/// One indicator.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Indicator {
    /// With further room on each side.
    Icon(&'static Mask, Ink, Rgb565, u32),
    /// Filled to its charge, in percent; amber while the charge is `low`.
    Battery { percent: u8, low: bool },
}

impl Indicator {
    /// How wide it is in the row: an icon's ink, or the battery with its
    /// terminal.
    fn width(&self) -> u32 {
        match self {
            Self::Icon(_, ink, _, room) => ink.width + 2 * room,
            Self::Battery { .. } => BATTERY_WIDTH + 1 + TERMINAL_WIDTH,
        }
    }
}

/// The indicators, left to right.
type Row = Vec<Indicator, CAPACITY>;

/// An icon and the columns it inks.
type Glyph = (&'static Mask, Ink);

/// The icon `NAME`, with its ink.
macro_rules! glyph {
    ($name:ident) => {
        (&icon::$name, ink::$name)
    };
}

/// The strip across the top of the screen, for `state`: on first run, the
/// battery alone, there being no name or time yet to show; locked, without
/// the time, which the lock screen shows larger. Nothing where the screen
/// shows only that the battery is empty.
pub(crate) fn view(state: &State, ui: &mut Ui) {
    if matches!(
        state.overlay(),
        Some(Overlay::Ending(Ending::BatteryEmpty { .. }))
    ) {
        return;
    }
    let (setup, time) = shown(state);
    strip(
        ui,
        state.metrics(),
        &state.status,
        setup,
        state.keyboard.latches(),
        time,
    );
}

/// Whether the strip is set up's, and the time it shows, if any.
fn shown(state: &State) -> (bool, Option<String<8>>) {
    if state.lock.locked {
        (false, None)
    } else {
        (
            state.in_setup(),
            state
                .wall_time
                .map(|time| state.local(time).time(state.hour24())),
        )
    }
}

/// The strip: the name at the left, the indicators at the right, and the
/// time centered, where it ends short of the indicators.
fn strip(
    ui: &mut Ui,
    m: &'static Metrics,
    s: &StatusStrip,
    setup: bool,
    latches: (Latch, Latch),
    time: Option<String<8>>,
) {
    let shown = !setup;
    let row = indicators(s, shown, latches);
    let time = time.filter(|time| shown && clears(m, time, &row));
    ui.stack(|ui| {
        ui.row(|ui| {
            if shown {
                ui.text(umsh_grapheme::cut(&s.device_name, NAME))
                    .font(&font::SEMIBOLD, m.small)
                    .color(theme::TEXT_SECONDARY)
                    .lines(1);
            }
            ui.spacer();
            ui.row(|ui| {
                for indicator in &row {
                    match *indicator {
                        Indicator::Icon(mask, ink, color, room) => {
                            ui.mask(mask)
                                .color(color)
                                .ink(ink.left, ink.width)
                                .margin_x(room);
                        }
                        Indicator::Battery { percent, low } => battery(ui, percent, low),
                    }
                }
            })
            .gap(SPACING);
        })
        // As tall as its tallest, and centered down the strip: the icons
        // are centered on the row, not on the strip.
        .fill_width()
        .pad_x(PADDING)
        .gap(GAP);
        if let Some(time) = time {
            ui.text(time.as_str())
                .font(&font::BOLD, m.small)
                .color(theme::TEXT)
                .lines(1);
        }
    })
    .fill_width()
    .height(m.strip)
    .fill(theme::CHROME)
    .align(Alignment::TOP);
}

/// What the strip shows at its right, left to right: the open padlock
/// first, then Shift's and Alt's states, in the keyboard's order; the
/// battery only where its charge is known.
fn indicators(s: &StatusStrip, shown: bool, (shift, alt): (Latch, Latch)) -> Row {
    let mut row = Row::new();
    // The capacity is every indicator there is.
    //
    // The device's limits, unlocked until it locks: first, and apart.
    if shown && s.limits_open {
        let (mask, ink) = glyph!(PADLOCK_STRIP);
        _ = row.push(Indicator::Icon(mask, ink, theme::GREEN, APART));
    }
    let mut icon = |(mask, ink): Glyph, color| _ = row.push(Indicator::Icon(mask, ink, color, 0));
    if let Some(glyph) = latched(alt, glyph!(ALT_ONCE), glyph!(ALT_LOCK)) {
        icon(glyph, theme::ALT);
    }
    if let Some(glyph) = latched(shift, glyph!(SHIFT_ONCE), glyph!(SHIFT_LOCK)) {
        icon(glyph, theme::TEXT);
    }
    if shown {
        if s.silent {
            icon(glyph!(BELL_SLASH), theme::TEXT_SECONDARY);
        }
        if let Some(wifi) = s.wifi {
            let glyph = match wifi {
                Wifi::Disconnected => glyph!(WIFI_LOST),
                Wifi::Joining => glyph!(WIFI_JOINING),
                Wifi::Connected => glyph!(WIFI),
            };
            icon(glyph, theme::TEXT_SECONDARY);
        }
        // The rune, flanked while a phone is connected, and in the accent
        // color while a pairing window is open.
        if let Some(bluetooth) = s.bluetooth {
            let (glyph, color) = match bluetooth {
                Bluetooth::Waiting => (glyph!(BLUETOOTH), theme::TEXT_SECONDARY),
                Bluetooth::Connected => (glyph!(BLUETOOTH_LINKED), theme::TEXT_SECONDARY),
                Bluetooth::Pairing => (glyph!(BLUETOOTH), theme::ACCENT),
            };
            icon(glyph, color);
        }
        if s.companion {
            icon(glyph!(COMPANION), theme::GREEN);
        }
        if let Some(gnss) = s.gnss {
            let glyph = match gnss {
                Gnss::Searching => glyph!(GNSS_SEARCHING),
                Gnss::Fixed => glyph!(GNSS),
            };
            icon(glyph, theme::TEXT_SECONDARY);
        }
    }
    if s.charging {
        icon(glyph!(BOLT), theme::TEXT_SECONDARY);
    }
    // Only a charge that can be told: charging without one shows the bolt
    // alone.
    if let Some(percent) = s.battery_percent {
        _ = row.push(Indicator::Battery {
            percent,
            low: s.battery_low,
        });
    }
    row
}

/// How wide `row` is.
fn width(row: &Row) -> u32 {
    row.iter().map(Indicator::width).sum::<u32>() + SPACING * (row.len() as u32).saturating_sub(1)
}

/// Whether `time`, centered on the strip, ends short of where `row`
/// begins.
fn clears(m: &Metrics, time: &str, row: &Row) -> bool {
    let reach = (m.width + advance(time, m.small)) / 2 + GAP;
    reach + width(row) + PADDING <= m.width
}

/// How wide `text` is set in the strip's bold face at `size`.
fn advance(text: &str, size: u32) -> u32 {
    let mut buffer = [0; 4];
    text.chars()
        .map(|c| font::BOLD.advance(c.encode_utf8(&mut buffer), size))
        .sum()
}

/// A modifier's icon: armed for one key, or locked.
fn latched(latch: Latch, once: Glyph, locked: Glyph) -> Option<Glyph> {
    match latch {
        Latch::Off => None,
        Latch::Once => Some(once),
        Latch::Locked => Some(locked),
    }
}

/// A battery outline filled to `percent`, and its terminal, amber while
/// the charge is `low`. The fill keeps [`FILL_GAP`] from the outline's
/// inside on every side; the terminal stands level with it.
fn battery(ui: &mut Ui, percent: u8, low: bool) {
    let outline = if low {
        theme::AMBER
    } else {
        theme::TEXT_SECONDARY
    };
    ui.stack(|ui| {
        ui.rect()
            .size(BATTERY_WIDTH, BATTERY_HEIGHT)
            .radius(3)
            .border(1, outline);
        let width = fill(percent, FILL_WIDTH);
        if width > 0 {
            ui.rect()
                .size(width, FILL_HEIGHT)
                .fill(theme::TEXT)
                .margin_left(FILL_INSET)
                .margin_top(FILL_INSET);
        }
        ui.rect()
            .size(TERMINAL_WIDTH, FILL_HEIGHT)
            .fill(outline)
            .margin_left(BATTERY_WIDTH + 1)
            .margin_top(FILL_INSET);
    })
    .size(BATTERY_WIDTH + 1 + TERMINAL_WIDTH, BATTERY_HEIGHT)
    .align_children(Alignment::TOP_LEFT);
}

/// How many of `width` columns a charge of `percent` fills, to the
/// nearest.
const fn fill(percent: u8, width: u32) -> u32 {
    let percent = if percent > 100 { 100 } else { percent as u32 };
    (width * percent + 50) / 100
}

/// The strip as drawn, and what it chooses to show.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::vec;
    use std::vec::Vec;

    use core::time::Duration;

    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
    use umsh_embedded_gui::{Framebuffer, Gui};

    use super::*;
    use crate::board::Board;
    use crate::fixture::{self, Store};

    /// The fixture's state on `board`, changed by `set`.
    fn state(board: &'static Board, set: fn(&mut State)) -> State {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        let mut state = fixture::state(store, board);
        set(&mut state);
        state
    }

    /// The strip's rows as the engine paints them, over a body it does not
    /// own.
    fn ours(mut state: State) -> Vec<u16> {
        let config = super::super::config(state.board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        gui.settle(&mut state, Duration::ZERO);
        let mut bytes = vec![0u8; (w * h * 2) as usize];
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
        bytes[..(w * state.metrics().strip * 2) as usize]
            .chunks(2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .collect()
    }

    /// A strip with everything on, and both modifiers latched: the time
    /// gives way to it on the T-Deck.
    fn crowded(state: &mut State) {
        state.status = StatusStrip {
            device_name: state.status.device_name.clone(),
            silent: true,
            wifi: Some(Wifi::Joining),
            bluetooth: Some(Bluetooth::Pairing),
            companion: true,
            gnss: Some(Gnss::Searching),
            charging: true,
            battery_percent: Some(20),
            limits_open: true,
            ..StatusStrip::default()
        };
        state.keyboard.report(Latch::Once, Latch::Locked);
    }

    /// The strip is drawn, not left as background, and the time shows on
    /// it.
    #[test]
    fn the_strip_is_drawn() {
        let chrome = RawU16::from(theme::CHROME).into_inner();
        let text = RawU16::from(theme::TEXT).into_inner();
        for board in [&Board::PAGER, &Board::TDECK] {
            let strip = ours(state(board, |_| {}));
            assert!(strip.contains(&chrome));
            let m = &board.metrics;
            let middle = (m.width / 2 - 8..m.width / 2 + 8).collect::<Vec<_>>();
            assert!(
                strip
                    .iter()
                    .enumerate()
                    .any(|(i, &p)| p == text && middle.contains(&(i as u32 % m.width))),
                "no time at the strip's middle"
            );
        }
    }

    /// Where the screen shows only the empty battery, the strip is not
    /// drawn over it.
    #[test]
    fn no_strip_over_the_empty_battery() {
        let background = RawU16::from(theme::BACKGROUND).into_inner();
        for board in [&Board::PAGER, &Board::TDECK] {
            let strip = ours(state(board, |state| state.battery_empty(true)));
            assert!(strip.iter().all(|&p| p == background));
        }
    }

    #[test]
    fn the_time_gives_way_to_a_row_that_would_reach_it() {
        let mut state = state(&Board::TDECK, crowded);
        let row = indicators(&state.status, true, state.keyboard.latches());
        assert!(!clears(&Board::TDECK.metrics, "14:32", &row));
        assert!(clears(&Board::PAGER.metrics, "14:32", &row));
        state.status = StatusStrip {
            battery_percent: Some(80),
            ..StatusStrip::default()
        };
        let row = indicators(&state.status, true, (Latch::Off, Latch::Off));
        assert!(clears(&Board::TDECK.metrics, "14:32", &row));
    }

    /// Everything on at once fills the strip and no more.
    #[test]
    fn the_strip_holds_every_indicator() {
        let state = state(&Board::TDECK, crowded);
        let row = indicators(&state.status, true, state.keyboard.latches());
        assert_eq!(row.len(), CAPACITY);
    }

    /// The open padlock comes first, with room of its own.
    #[test]
    fn the_open_padlock_stands_apart() {
        let state = state(&Board::PAGER, crowded);
        let row = indicators(&state.status, true, state.keyboard.latches());
        assert!(matches!(row[0], Indicator::Icon(_, _, theme::GREEN, APART)));
    }

    /// On first run the strip shows the modifiers, the bolt, and the
    /// battery: nothing that needs setting up first.
    #[test]
    fn first_run_shows_only_the_battery_and_modifiers() {
        let state = state(&Board::TDECK, crowded);
        let row = indicators(&state.status, false, (Latch::Once, Latch::Off));
        assert_eq!(row.len(), 3);
        assert!(matches!(row[0], Indicator::Icon(..)));
        assert!(matches!(row[2], Indicator::Battery { percent: 20, .. }));
    }

    /// The engine's measure of the time is the face's own advance, so the
    /// time gives way where it always did.
    #[test]
    fn the_time_is_measured_by_the_faces_advance() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let size = board.metrics.small;
            let glyphs = font::BOLD.face(size);
            for text in ["14:32", "0:05", "12:59 PM", "11:00 AM"] {
                let theirs: u32 = text
                    .chars()
                    .map(|c| glyphs.glyph(c).map_or(0, |g| u32::from(g.advance)))
                    .sum();
                assert_eq!(advance(text, size), theirs, "{text}");
            }
        }
    }

    #[test]
    fn the_fill_follows_the_charge() {
        assert_eq!(fill(0, FILL_WIDTH), 0);
        assert_eq!(fill(2, FILL_WIDTH), 0);
        assert_eq!(fill(3, FILL_WIDTH), 1);
        assert_eq!(fill(50, FILL_WIDTH), 10);
        assert_eq!(fill(100, FILL_WIDTH), FILL_WIDTH);
        assert_eq!(fill(255, FILL_WIDTH), FILL_WIDTH);
    }
}
