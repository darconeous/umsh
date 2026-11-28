//! What lies over the screen, as the engine builds it: a glance at a
//! setting a key changed, a banner on the header, the character picker
//! ([`super::picker`]), and what the screen says as the board turns off.
//! Each is a floating layer in one slot, the topmost of what could be there
//! ([`State::overlay`]), that touches pass through.

use umsh_embedded_gui::prelude::*;

use super::{Node, Ui, avatar, icon, picker};
use crate::board::Metrics;
use crate::model::{ChatSummary, Ending, Glance, LEVELS, Notice, Overlay, State};
use crate::view::{GLANCE_HEIGHT, glance_top};
use crate::{font, theme};

/// The one slot's key, whatever it holds. A change between the picker,
/// which fades, and another overlay cross-fades: the old one fades out
/// beneath the new one, which fades in if it is the picker and shows at
/// once if not. A change between two others cuts.
const SLOT: FocusKey = FocusKey(0x7F00_0000);

/// What lies over the screen: built last, over everything else. With
/// nothing there, the picker just closed, while it fades out; any other
/// overlay cuts that fade short, taking its place at once.
pub(crate) fn view(state: &State, ui: &mut Ui) {
    match state.overlay() {
        Some(Overlay::Glance(glance)) => self::glance(ui, state.metrics(), glance),
        Some(Overlay::Banner(notice)) => banner(state, ui, notice),
        Some(Overlay::Picker) => {
            if let Some(open) = &state.picker {
                picker::view(state, ui, open, false);
            }
        }
        Some(Overlay::Ending(Ending::ShuttingDown)) => shutting_down(ui, state.metrics()),
        Some(Overlay::Ending(Ending::BatteryEmpty { lit })) => empty_battery(ui, lit),
        None => {
            if let Some((closing, _)) = &state.picker_closing {
                picker::view(state, ui, closing, true);
            }
        }
    }
}

/// A layer in the slot, holding `content`, that touches pass through.
pub(super) fn layer(ui: &mut Ui, content: impl FnOnce(&mut Ui)) -> Node<'_, kind::Floating> {
    ui.floating(content).key(SLOT).pass_through()
}

/// A card's shadow, `down` below it and a pixel right.
pub(super) const fn shadow(down: i32) -> Shadow {
    Shadow {
        offset: Point::new(1, down),
        color: Rgb565::new(0, 0, 0),
    }
}

// --- Glance ---

/// The glance's corners.
const GLANCE_RADIUS: u32 = 14;
/// The keyboard light's card, which holds its icon alone.
const KEYBOARD_WIDTH: u32 = 96;

/// A setting a key changed, shown briefly with no words, a little below
/// the middle of the screen.
fn glance(ui: &mut Ui, m: &'static Metrics, glance: Glance) {
    match glance {
        Glance::Brightness { level, .. } => layer(ui, |ui| {
            ui.stack(|ui| {
                ui.row(|ui| {
                    ui.mask(&icon::SUN).color(theme::TEXT);
                    level_bar(ui, level);
                })
                .gap(14);
            })
            .pad_x(18)
            .fill_height();
        }),
        Glance::KeyboardLight { on, .. } => layer(ui, |ui| {
            ui.stack(|ui| {
                let mask = if on {
                    &icon::KEYBOARD_LIT
                } else {
                    &icon::KEYBOARD_UNLIT
                };
                ui.mask(mask).color(theme::TEXT);
            })
            .fill_width()
            .fill_height();
        })
        .width(KEYBOARD_WIDTH),
    }
    .height(GLANCE_HEIGHT)
    .margin_top(glance_top(m))
    .align(Alignment::TOP)
    .fill(theme::GLANCE)
    .radius(GLANCE_RADIUS)
    .border(1, theme::GLANCE_LINE)
    .shadow(shadow(3));
}

/// The brightness's steps, lit up to `level`.
fn level_bar(ui: &mut Ui, level: u8) {
    ui.row(|ui| {
        for step in 0..LEVELS {
            let color = if step < level {
                theme::TEXT
            } else {
                theme::LEVEL_OFF
            };
            ui.rect().size(14, 12).radius(3).fill(color);
        }
    })
    .gap(4);
}

// --- Banner ---

/// A message's banner.
const BANNER_WIDTH: u32 = 330;
/// The battery's banner, and Wi-Fi's, which have less to say.
const NARROW_WIDTH: u32 = 250;
const BANNER_HEIGHT: u32 = 32;
/// The least margin from the screen's edges.
const BANNER_MARGIN: u32 = 8;
const BANNER_RADIUS: u32 = 11;
/// The size the header draws avatars at.
const AVATAR: u32 = 26;
/// The longest preview shown, in graphemes.
const PREVIEW: usize = 64;

/// A card lying on the header and narrower than it, so the screen under it
/// still shows at both ends: what `notice` says.
fn banner(state: &State, ui: &mut Ui, notice: Notice) {
    let m = state.metrics();
    match notice {
        Notice::Message(chat) => {
            if let Some(summary) = state.chat(chat) {
                card(ui, m, BANNER_WIDTH, |ui| message(ui, m, summary));
            }
        }
        Notice::BatteryLow { percent } => card(ui, m, NARROW_WIDTH, |ui| battery(ui, m, percent)),
        Notice::WifiFull => card(ui, m, NARROW_WIDTH, |ui| wifi_full(ui, m)),
    }
}

/// The chat as the list shows it: its avatar, name, and last message.
fn message(ui: &mut Ui, m: &'static Metrics, summary: &ChatSummary) {
    avatar::view(ui, &summary.avatar, AVATAR);
    ui.row(|ui| {
        ui.text(summary.title().as_ref())
            .font(&font::BOLD, m.secondary)
            .color(theme::TEXT)
            .lines(1)
            .no_shrink();
        ui.text(umsh_grapheme::cut(&summary.preview, PREVIEW))
            .font(&font::REGULAR, m.secondary)
            .color(theme::TEXT_SECONDARY)
            .lines(1);
        ui.spacer();
    })
    .gap(8)
    .fill_width();
}

/// The battery is low, at `percent`.
fn battery(ui: &mut Ui, m: &'static Metrics, percent: u8) {
    ui.mask(&icon::BATTERY_LOW).color(theme::AMBER);
    ui.text("Battery low")
        .font(&font::BOLD, m.secondary)
        .color(theme::AMBER)
        .lines(1)
        .no_shrink();
    ui.text(format_args!("{percent}%"))
        .font(&font::REGULAR, m.secondary)
        .color(theme::TEXT_SECONDARY)
        .lines(1);
    ui.spacer();
}

/// A network could not be saved.
fn wifi_full(ui: &mut Ui, m: &'static Metrics) {
    ui.text("Saved networks are full")
        .font(&font::BOLD, m.secondary)
        .color(theme::AMBER)
        .lines(1)
        .no_shrink();
    ui.spacer();
}

/// `content`, a row, on the banner's card `width` wide, centered on the
/// header.
fn card(ui: &mut Ui, m: &'static Metrics, width: u32, content: impl FnOnce(&mut Ui)) {
    layer(ui, |ui| {
        ui.stack(|ui| {
            ui.row(content)
                .gap(6)
                .fill_width()
                .pad_left(4)
                .pad_right(10);
        })
        .fill_width()
        .fill_height();
    })
    .width(width.min(m.width - 2 * BANNER_MARGIN))
    .height(BANNER_HEIGHT)
    .margin_top(m.strip + 1)
    .align(Alignment::TOP)
    .fill(theme::BANNER)
    .radius(BANNER_RADIUS)
    .border(1, theme::BANNER_LINE)
    .shadow(shadow(2));
}

// --- Ending ---

/// The card that says the board is shutting down.
const SHUTTING_DOWN_WIDTH: u32 = 220;
/// Its corners.
const SHUTTING_DOWN_RADIUS: u32 = 12;

/// A card in the middle of the screen, over the strip and the screen as
/// they were, as the board turns off as asked.
fn shutting_down(ui: &mut Ui, m: &'static Metrics) {
    layer(ui, |ui| {
        // In a column of its own, centered on the card, so that each line
        // is centered as nested stacks round it.
        ui.column(|ui| {
            ui.mask(&icon::POWER).color(theme::TEXT_SECONDARY);
            ui.text("Shutting down")
                .font(&font::SEMIBOLD, m.body)
                .color(theme::TEXT)
                .lines(1);
        })
        .gap(10);
    })
    .width(SHUTTING_DOWN_WIDTH)
    .pad_y(20)
    .align(Alignment::CENTER)
    .fill(theme::MENU)
    .radius(SHUTTING_DOWN_RADIUS)
    .border(1, theme::MENU_LINE)
    .shadow(shadow(3));
}

/// The empty battery, alone on the whole screen, `lit` or not as it
/// blinks: no words, and nothing under it shows.
fn empty_battery(ui: &mut Ui, lit: bool) {
    layer(ui, |ui| {
        ui.stack(|ui| {
            if lit {
                ui.mask(&icon::BATTERY_EMPTY).color(theme::RED);
            }
        })
        .fill_width()
        .fill_height();
    })
    .fill_width()
    .fill_height()
    .fill(theme::BACKGROUND);
}

/// The overlays as drawn, on each board.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};

    use super::*;
    use crate::board::Board;
    use crate::view::compare;

    fn brightness(state: &mut State) {
        state.glance = Some(Glance::Brightness {
            level: 4,
            until: u64::MAX,
        });
    }

    fn notice(state: &mut State, notice: Notice) {
        state.banner = Some(crate::model::Banner {
            notice,
            until: u64::MAX,
        });
    }

    fn battery_low(state: &mut State) {
        notice(state, Notice::BatteryLow { percent: 9 });
    }

    /// Each card is drawn in its fill.
    #[test]
    fn the_cards_are_drawn() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let ours = compare::engine(compare::state(board, brightness), None);
            let glance = RawU16::from(theme::GLANCE).into_inner();
            let at = (glance_top(m) + 3) * m.width + m.width / 2;
            assert_eq!(ours[at as usize], glance);
            let ours = compare::engine(compare::state(board, battery_low), None);
            let banner = RawU16::from(theme::BANNER).into_inner();
            let at = (m.strip + 3) * m.width + m.width / 2;
            assert_eq!(ours[at as usize], banner);
            let ours = compare::engine(compare::state(board, State::shutting_down), None);
            let menu = RawU16::from(theme::MENU).into_inner();
            let at = (m.height / 2) * m.width + m.width / 2 - 100;
            assert_eq!(ours[at as usize], menu);
            let ours = compare::engine(compare::state(board, |s| s.battery_empty(true)), None);
            let red = RawU16::from(theme::RED).into_inner();
            assert!(ours.contains(&red));
            // Nothing of the strip shows.
            let chrome = RawU16::from(theme::CHROME).into_inner();
            assert!(!ours[..(m.strip * m.width) as usize].contains(&chrome));
        }
    }
}
