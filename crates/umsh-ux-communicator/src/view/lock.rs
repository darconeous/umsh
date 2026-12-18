//! The lock screen, as the engine builds it: the time and date, the unread
//! chats, what arrived since locking, and the bar that fills as the wheel
//! turns toward unlocking.
//!
//! It takes no focus: [`crate::input`] hands it the wheel. The engine
//! binds the screen's focus while it shows, and so settles it to nothing;
//! unlocking asks again for what was focused.

use umsh_embedded_gui::prelude::*;

use super::{Ui, avatar, icon};
use crate::board::{Metrics, Unlock};
use crate::clock::Local;
use crate::lock::UNLOCK_STEPS;
use crate::model::{State, age};
use crate::typeface::Typeface;
use crate::{font, theme};

/// The time's size beside the cards, smaller there with AM or PM after it,
/// and alone in the middle.
const TIME: u32 = 56;
const TIME_HALVES: u32 = 46;
const TIME_ALONE: u32 = 72;
/// The column of cards: from the screen's top, from the bar, and each
/// card.
const CARDS_Y: u32 = 30;
const CARDS_GAP: u32 = 9;
const CARDS_HEIGHT: u32 = 160;
const CARD_WIDTH: u32 = 254;
const CARD_HEIGHT: u32 = 52;
const CARD_GAP: u32 = 6;
const CARD_AVATAR: u32 = 26;
/// The most cards listed: the last is cut by the column's edge, so the
/// list plainly goes on.
const SHOWN: usize = 4;
/// The time and the rest beside the cards, from the screen's left.
const COLUMN_X: u32 = 14;
const COLUMN_Y: u32 = 34;
/// The unlock bar, right of everything, from the screen's right edge; and
/// the hint under it all.
const BAR_INSET: u32 = 21;
const BAR_WIDTH: u32 = 6;
const HINT_HEIGHT: u32 = 24;
/// How the bar's fill follows the wheel.
const FILL_MOTION: Animation = Animation::ease_in_out(core::time::Duration::from_millis(120));

/// Beside the cards, the time and the rest need this much at the least;
/// with less, the cards go under them.
const TIME_COLUMN: u32 = 180;

const fn bar_x(m: &Metrics) -> u32 {
    m.width - BAR_INSET
}

/// Where the cards end: before the bar, where there is one, and otherwise
/// as far from the edge as the time is from the other.
const fn cards_right(m: &Metrics, bar: bool) -> u32 {
    if bar {
        bar_x(m) - CARDS_GAP
    } else {
        m.width - COLUMN_X
    }
}

/// Whether the cards fit beside the time.
const fn cards_beside(m: &Metrics, bar: bool) -> bool {
    cards_right(m, bar) >= TIME_COLUMN + CARD_WIDTH
}

const fn cards_x(m: &Metrics, bar: bool) -> u32 {
    cards_right(m, bar) - CARD_WIDTH
}

const fn hint_y(m: &Metrics) -> u32 {
    m.height - HINT_HEIGHT
}

/// How far a line of `font` at `size` reaches below its baseline.
fn below_baseline(font: &Typeface, size: u32) -> u32 {
    let face = font.face(size);
    (i32::from(face.line_gap) - i32::from(face.descent)).max(0) as u32
}

/// The bar's fill, found again from frame to frame as it grows, however
/// what is beside it changes.
const BAR: FocusKey = FocusKey(0x7F00_0100);
/// The longest message shown on a card, in graphemes: more than a line
/// holds, so the line is cut.
const TEXT: usize = 64;

/// The lock screen, below the strip and beside it: laid out beside the
/// cards, under them, or alone in the middle with nothing arrived.
pub(crate) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let now = state.wall_time.map(|time| state.local(time));
    let h24 = state.hour24();
    let unread = state.unread_chats();
    // The bar counts the wheel's steps, where turning is part of unlocking.
    let steps = matches!(state.board.controls.unlock, Unlock::TurnThenPress);
    let cards = state
        .arrived
        .iter()
        .filter(|arrived| state.chat(arrived.chat).is_some())
        .count()
        .min(SHOWN);
    ui.stack(|ui| {
        if cards == 0 {
            let charge = state
                .status
                .battery_percent
                .filter(|_| state.status.charging);
            alone(ui, m, steps, now, h24, unread, charge);
        } else if cards_beside(m, steps) {
            beside_cards(state, ui, steps, now, h24, unread);
        } else {
            under_cards(state, ui, steps, now, h24, unread);
        }
        if steps {
            bar(ui, m, state.lock.steps, state.lock.ready());
        }
        hint(ui, m, steps, state.unlock_ready());
    })
    .fill_width()
    .fill_height()
    .align_children(Alignment::TOP_LEFT);
}

/// The time, the date, and the unread chats in a column beside the cards.
fn beside_cards(
    state: &State,
    ui: &mut Ui,
    bar: bool,
    now: Option<Local>,
    h24: bool,
    unread: usize,
) {
    let m = state.metrics();
    ui.column(|ui| {
        when(ui, m, now, h24, if h24 { TIME } else { TIME_HALVES });
        if let Some(badge) = unread_badge(ui, m, unread) {
            badge.margin_top(10);
        }
    })
    .align_children(Align::Start)
    .margin_left(COLUMN_X)
    .margin_top(COLUMN_Y);
    ui.stack(|ui| list(state, ui, CARD_WIDTH))
        .size(CARD_WIDTH, CARDS_HEIGHT)
        .clip()
        .margin_left(cards_x(m, bar))
        .margin_top(CARDS_Y);
}

/// The time, the date, and the unread chats over the cards, where the
/// cards do not fit beside them.
fn under_cards(
    state: &State,
    ui: &mut Ui,
    bar: bool,
    now: Option<Local>,
    h24: bool,
    unread: usize,
) {
    let m = state.metrics();
    let width = cards_right(m, bar) - COLUMN_X;
    ui.column(|ui| {
        ui.row(|ui| {
            when(ui, m, now, h24, TIME);
            ui.spacer();
            let _ = unread_badge(ui, m, unread);
        })
        .fill_width();
        ui.stack(|ui| list(state, ui, width))
            .fill_width()
            .fill_height()
            .clip();
    })
    .gap(CARD_GAP)
    .align_children(Align::Start)
    .size(width, hint_y(m) - m.strip - CARD_GAP)
    .margin_left(COLUMN_X)
    .margin_top(m.strip + CARD_GAP);
}

/// The cards, `width` wide, from the top: the last is cut by the edge of
/// what holds them, so the list plainly goes on.
fn list(state: &State, ui: &mut Ui, width: u32) {
    ui.column(|ui| {
        for arrived in state
            .arrived
            .iter()
            .filter_map(|arrived| Some((arrived, state.chat(arrived.chat)?)))
            .take(SHOWN)
            .map(|(arrived, chat)| (chat, arrived.at, arrived.request, arrived.text.as_str()))
        {
            card(state, ui, width, arrived);
        }
    })
    .gap(CARD_GAP)
    .align_children(Align::Start)
    .align(Alignment::TOP);
}

/// The time and date in the middle, with nothing arrived to list.
fn alone(
    ui: &mut Ui,
    m: &'static Metrics,
    bar: bool,
    now: Option<Local>,
    h24: bool,
    unread: usize,
    charge: Option<u8>,
) {
    ui.stack(|ui| {
        ui.column(|ui| {
            when(ui, m, now, h24, TIME_ALONE);
            if let Some(charge) = charge {
                ui.row(|ui| {
                    ui.mask(&icon::BOLT).color(theme::GREEN);
                    ui.text(format_args!("{charge}%"))
                        .font(&font::BOLD, m.secondary)
                        .color(theme::GREEN)
                        .lines(1);
                })
                .gap(4);
            }
            let _ = unread_badge(ui, m, unread);
        })
        .gap(10);
    })
    .size(
        if bar { bar_x(m) - BAR_WIDTH } else { m.width },
        hint_y(m) - m.strip,
    )
    .margin_top(m.strip);
}

/// The time and date while the clock is known; nothing otherwise. The
/// half of the day, on a 12-hour clock, stands on the digits' baseline.
fn when(ui: &mut Ui, m: &'static Metrics, now: Option<Local>, h24: bool, size: u32) {
    let Some(local) = now else {
        return;
    };
    let (face, half) = local.face(h24);
    ui.column(|ui| {
        ui.row(|ui| {
            ui.text(face.as_str())
                .font(&font::CLOCK, size)
                .color(theme::TEXT)
                .lines(1);
            if let Some(half) = half {
                // The boxes' bottoms differ by how far each face's line
                // reaches below its baseline.
                ui.text(half)
                    .font(&font::BOLD, m.body)
                    .color(theme::TEXT)
                    .lines(1)
                    .margin_bottom(
                        below_baseline(&font::CLOCK, size)
                            .saturating_sub(below_baseline(&font::BOLD, m.body)),
                    );
            }
        })
        .gap(6)
        .align_children(Align::End);
        ui.text(local.long_date().as_str())
            .font(&font::REGULAR, m.secondary)
            .color(theme::TEXT_SECONDARY)
            .lines(1);
    })
    .gap(4);
}

/// The chats with unread messages, counted on a badge beside the Chats
/// glyph. Nothing while there are none.
fn unread_badge<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    unread: usize,
) -> Option<super::Node<'a, kind::Linear>> {
    (unread > 0).then(|| {
        ui.row(|ui| {
            ui.mask(&icon::CHATS).color(theme::TEXT_SECONDARY);
            ui.stack(|ui| {
                ui.text(format_args!("{unread}"))
                    .font(&font::BOLD, m.small)
                    .color(Rgb565::new(31, 63, 31))
                    .lines(1);
            })
            .pad_x(7)
            .height(22)
            .fill(theme::RED)
            .radius(11);
        })
        .gap(4)
    })
}

/// One chat that heard something: its avatar, name, age, and the newest
/// message on one line, on a card `width` wide.
fn card(
    state: &State,
    ui: &mut Ui,
    width: u32,
    (chat, at, request, text): (&crate::model::ChatSummary, u64, bool, &str),
) {
    // A request is listed as requests, saying nothing of who wrote or what.
    let named = chat.title();
    let (title, text) = if request {
        ("Message requests", "")
    } else {
        (named.as_ref(), text)
    };
    let m = state.metrics();
    let uptime = (state.uptime / 1000) as u32;
    ui.stack(|ui| {
        ui.row(|ui| {
            avatar::view(ui, &chat.avatar, CARD_AVATAR);
            ui.column(|ui| {
                ui.row(|ui| {
                    ui.text(title)
                        .font(&font::BOLD, m.secondary)
                        .color(theme::TEXT)
                        .lines(1);
                    ui.spacer();
                    ui.text(age(Some((at / 1000) as u32), Some(uptime)).as_str())
                        .font(&font::SEMIBOLD, m.small)
                        .color(theme::TEXT_TERTIARY)
                        .lines(1)
                        .no_shrink();
                })
                .gap(8)
                .fill_width();
                ui.text(umsh_grapheme::cut(text, TEXT))
                    .font(&font::REGULAR, m.small)
                    .color(theme::TEXT_SECONDARY)
                    .lines(1);
            })
            .gap(2)
            .align_children(Align::Start)
            .fill_width();
        })
        .gap(8)
        .fill_width()
        .pad_left(8)
        .pad_right(10);
    })
    .size(width, CARD_HEIGHT)
    .fill(theme::PANEL)
    .radius(10)
    .border(1, theme::LINE);
}

/// The bar along the right edge, filled as far as the wheel has turned
/// toward unlocking, green once a press unlocks, and the way to turn under
/// it. The fill is always there, if empty, so that it grows from nothing.
fn bar(ui: &mut Ui, m: &'static Metrics, steps: u8, ready: bool) {
    let color = if ready { theme::GREEN } else { theme::ACCENT };
    let filled = CARDS_HEIGHT * u32::from(steps) / u32::from(UNLOCK_STEPS);
    let arrow = if steps > 0 {
        color
    } else {
        theme::TEXT_TERTIARY
    };
    let radius = BAR_WIDTH / 2;
    ui.column(|ui| {
        ui.stack(|ui| {
            ui.rect()
                .fill_width()
                .fill_height()
                .radius(radius)
                .fill(theme::LINE);
            ui.rect()
                .fill_width()
                .height(filled)
                .radius(radius)
                .fill(color);
        })
        .key(BAR)
        .size(BAR_WIDTH, CARDS_HEIGHT)
        .align_children(Alignment::TOP)
        .animation(FILL_MOTION)
        .geometry_group();
        ui.mask(&icon::DOWN).color(arrow);
    })
    .gap(2)
    .margin_left(bar_x(m) - 3)
    .margin_top(CARDS_Y);
}

/// How to unlock, along the bottom, or that a press now does. Where there
/// are no steps to turn, a press always does, and says so plainly.
fn hint(ui: &mut Ui, m: &'static Metrics, steps: bool, ready: bool) {
    let (image, text, face, color) = if !steps {
        (
            &icon::PADLOCK,
            "Press to unlock",
            &font::MEDIUM,
            theme::TEXT_TERTIARY,
        )
    } else if ready {
        (
            &icon::PADLOCK_OPEN,
            "Press to unlock",
            &font::BOLD,
            theme::GREEN,
        )
    } else {
        (
            &icon::PADLOCK,
            "Scroll down and press to unlock",
            &font::MEDIUM,
            theme::TEXT_TERTIARY,
        )
    };
    ui.stack(|ui| {
        ui.row(|ui| {
            ui.mask(image).color(color);
            ui.text(text).font(face, m.small).color(color).lines(1);
        })
        .gap(4);
    })
    .size(m.width, HINT_HEIGHT)
    .margin_top(hint_y(m));
}

/// The lock screen as drawn on each board, in each of its layouts.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};

    use super::*;
    use crate::board::Board;
    use crate::model::Arrived;
    use crate::text::SharedText;
    use crate::view::compare;

    /// `n` chats heard from since locking, the newest first, a few seconds
    /// apart; the first message runs long.
    fn arrivals(state: &mut State, n: usize) {
        let texts = [
            "Snow starts about 200 m above the hut, and the trail past the saddle is icy",
            "On my way",
            "Anyone near the ridge?",
            "ok",
            "Back at camp",
        ];
        for i in (0..n).rev() {
            let chat = state.chats[i % state.chats.len()].id;
            let text = SharedText::new(&std::alloc::System, texts[i % texts.len()]).unwrap();
            let at = 1000 * (i as u64 + 1);
            _ = state.arrived.push(Arrived {
                chat,
                text,
                request: false,
                at,
            });
        }
        state.uptime = 400_000;
    }

    fn one(state: &mut State) {
        arrivals(state, 1);
    }

    fn many(state: &mut State) {
        arrivals(state, 5);
    }

    fn twelve_hour(state: &mut State) {
        state.clock.hour24 = false;
    }

    fn no_time(state: &mut State) {
        state.set_wall_time(None);
    }

    fn charging(state: &mut State) {
        state.status.charging = true;
        state.status.battery_percent = Some(64);
    }

    fn turned(state: &mut State) {
        state.turn_to_unlock(3, 0);
    }

    fn ready(state: &mut State) {
        state.turn_to_unlock(i8::try_from(UNLOCK_STEPS).unwrap(), 0);
    }

    /// A case: its name, and how the locked state differs.
    type Case = (&'static str, fn(&mut State));

    /// The cases.
    const CASES: &[Case] = &[
        ("alone", |_| {}),
        ("alone-12h", twelve_hour),
        ("alone-no-time", no_time),
        ("alone-charging", charging),
        ("one", one),
        ("many", many),
        ("many-12h", |s| {
            many(s);
            twelve_hour(s);
        }),
        ("many-no-time", |s| {
            many(s);
            no_time(s);
        }),
        ("turned", |s| {
            one(s);
            turned(s);
        }),
        ("ready", ready),
    ];

    /// Every layout fits what the engine sets aside, and shows the hint
    /// along the bottom: green once the wheel has turned far enough.
    #[test]
    fn every_layout_is_built_whole() {
        use core::time::Duration;
        use std::vec;
        use umsh_embedded_gui::{Framebuffer, Gui};

        let hints = [theme::TEXT_TERTIARY, theme::GREEN]
            .map(|color| RawU16::from(color).into_inner().to_be_bytes());
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let (w, h) = (m.width, m.height);
            for &(name, set) in CASES {
                let mut state = compare::state(board, |s| {
                    s.lock();
                    set(s);
                });
                let mut gui = Gui::new(crate::view::config(board));
                gui.settle(&mut state, Duration::ZERO);
                let mut frame = vec![0u8; (w * h * 2) as usize];
                let _ = gui.paint(&state, &mut Framebuffer::new(&mut frame, w, h).unwrap());
                assert_eq!(gui.stats().dropped, 0, "{name}: {:?}", gui.stats());
                let rows = (hint_y(m) * w * 2) as usize;
                assert!(
                    frame[rows..]
                        .chunks(2)
                        .any(|p| hints.contains(&[p[0], p[1]])),
                    "{name}: no hint"
                );
            }
        }
    }

    /// How wide `text` is in `font` at `size`.
    fn width(text: &str, font: &Typeface, size: u32) -> u32 {
        let face = font.face(size);
        text.chars()
            .filter_map(|c| face.glyph(c).or(face.fallback.as_ref()))
            .map(|glyph| u32::from(glyph.advance))
            .sum()
    }

    #[test]
    fn the_widest_time_fits_beside_the_cards() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let bar = board.controls.unlock == Unlock::TurnThenPress;
            // Where the cards go under the time, there is nothing to clear.
            if !cards_beside(m, bar) {
                continue;
            }
            let half = width("PM", &font::BOLD, m.body).max(width("AM", &font::BOLD, m.body));
            let widest = (0..24 * 60)
                .flat_map(|minute| [true, false].map(|h24| (minute, h24)))
                .map(|(minute, h24)| {
                    let (face, am_pm) = Local { day: 0, minute }.face(h24);
                    let size = if h24 { TIME } else { TIME_HALVES };
                    width(&face, &font::CLOCK, size) + am_pm.map_or(0, |_| 6 + half)
                })
                .max()
                .unwrap();
            // Clear of the cards by a little.
            let cards = cards_x(m, bar);
            assert!(
                COLUMN_X + widest + 6 <= cards,
                "{widest} wide, {} room",
                cards - COLUMN_X
            );
        }
    }

    /// Turned toward unlocking, the bar's fill grows from where it was,
    /// rather than appearing at once; each frame painted by damage is what
    /// a whole paint leaves.
    #[test]
    fn the_bar_grows_as_the_wheel_turns() {
        use core::time::Duration;
        use std::vec;
        use umsh_embedded_gui::{Framebuffer, Gui};

        let board = &Board::PAGER;
        let m = &board.metrics;
        let (w, h) = (m.width, m.height);
        let mut state = compare::state(board, |s| {
            s.lock();
            one(s);
        });
        let mut gui = Gui::new(crate::view::config(board));
        let mut partial = vec![0u8; (w * h * 2) as usize];
        let mut full = partial.clone();
        let mut paint = |gui: &mut Gui<State>, state: &mut State, ms: u64| {
            gui.settle(state, Duration::from_millis(ms));
            let _ = gui.paint(state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
            gui.damage_all();
            let _ = gui.paint(state, &mut Framebuffer::new(&mut full, w, h).unwrap());
            assert!(partial == full, "{ms} ms: painted by damage, it differs");
            // How far down the bar is filled, in its middle column: the
            // pixels nearer the fill than the track, its smoothed ends
            // being blends of the two.
            let x = bar_x(m) + BAR_WIDTH / 2;
            let channels = |pixel: u16| [pixel >> 11, (pixel >> 5) & 0x3f, pixel & 0x1f];
            let off = |a: u16, b: u16| -> u16 {
                let (a, b) = (channels(a), channels(b));
                (0..3).map(|c| a[c].abs_diff(b[c])).sum()
            };
            let accent = RawU16::from(theme::ACCENT).into_inner();
            let track = RawU16::from(theme::LINE).into_inner();
            (CARDS_Y..CARDS_Y + CARDS_HEIGHT)
                .filter(|&y| {
                    let i = ((y * w + x) * 2) as usize;
                    let pixel = u16::from_be_bytes([partial[i], partial[i + 1]]);
                    off(pixel, accent) < off(pixel, track)
                })
                .count() as u32
        };
        assert_eq!(paint(&mut gui, &mut state, 0), 0);
        state.turn_to_unlock(3, 0);
        gui.state_changed();
        let filled = CARDS_HEIGHT * 3 / u32::from(UNLOCK_STEPS);
        let first = paint(&mut gui, &mut state, 16);
        assert!(gui.next_frame().is_some(), "the fill did not move");
        let middle = paint(&mut gui, &mut state, 60);
        assert!(
            first < middle && middle < filled,
            "{first}, {middle} of {filled}"
        );
        assert_eq!(paint(&mut gui, &mut state, 400), filled);
    }

    /// The time, the cards, and the bar are drawn.
    #[test]
    fn the_lock_screen_is_drawn() {
        let pixel = |color| RawU16::from(color).into_inner();
        for board in [&Board::PAGER, &Board::TDECK] {
            let ours = compare::engine(
                compare::state(board, |s| {
                    s.lock();
                    many(s);
                }),
                None,
            );
            assert!(ours.contains(&pixel(theme::PANEL)));
            assert!(ours.contains(&pixel(theme::TEXT)));
            let bar = board.controls.unlock == Unlock::TurnThenPress;
            if bar {
                let m = &board.metrics;
                let at = (CARDS_Y + 80) * m.width + bar_x(m) + 2;
                assert_eq!(ours[at as usize], pixel(theme::LINE));
            }
        }
    }
}
