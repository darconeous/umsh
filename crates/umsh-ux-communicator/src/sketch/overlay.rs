//! What lies over the screen, as the engine builds it: a glance at a
//! setting a key changed, and a banner on the header. Each is a floating
//! layer in one slot, the topmost of what could be there
//! ([`State::overlay`]), that touches pass through. They draw what
//! `ui/typing.rs`'s glance and `ui/banner.rs` draw for Buoyant, which keeps
//! drawing them without the `gui` feature.

use umsh_embedded_gui::prelude::*;

use super::{Node, Ui, avatar, icon};
use crate::board::Metrics;
use crate::model::{ChatSummary, Glance, LEVELS, Notice, Overlay, State};
use crate::ui::{GLANCE_HEIGHT, glance_top};
use crate::{font, theme};

/// The one slot's key, whatever it holds: a change from one overlay to
/// another cuts, as Buoyant's slot does, rather than fading the new one in.
const SLOT: FocusKey = FocusKey(0x7F00_0000);

/// Whether the engine draws `overlay`, rather than Buoyant.
pub(crate) const fn ported(overlay: Overlay) -> bool {
    matches!(overlay, Overlay::Glance(_) | Overlay::Banner(_))
}

/// What lies over the screen, where the engine draws it: built last, over
/// everything else.
pub(crate) fn view(state: &State, ui: &mut Ui) {
    match state.overlay() {
        Some(Overlay::Glance(glance)) => self::glance(ui, state.metrics(), glance),
        Some(Overlay::Banner(notice)) => banner(state, ui, notice),
        _ => {}
    }
}

/// A layer in the slot, holding `content`, that touches pass through.
fn layer(ui: &mut Ui, content: impl FnOnce(&mut Ui)) -> Node<'_, kind::Floating> {
    ui.floating(content).key(SLOT).pass_through()
}

/// A card's shadow, `down` below it and a pixel right.
const fn shadow(down: i32) -> Shadow {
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

/// The engine's glances and banners against Buoyant's, pixel for pixel, on
/// each board, below the strip.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use buoyant::view::prelude::{VerticalAlignment, View, ViewModifier as _};
    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};

    use super::*;
    use crate::board::Board;
    use crate::shell::{Interface, Shell};
    use crate::sketch::compare::{self, Differs};

    /// The overlay alone, as Buoyant drew it in the root's slot.
    fn theirs_view(state: &State) -> impl View<Rgb565, State> + use<> {
        let m = state.metrics();
        buoyant::match_view!(state.overlay(), {
            Some(Overlay::Glance(glance)) => crate::ui::glance_view(m, glance)
                .flex_infinite_height(VerticalAlignment::Top),
            Some(Overlay::Banner(notice)) => crate::ui::banner_view(state, notice),
            _ => buoyant::view::EmptyView,
        })
    }

    /// The screen below the strip as Buoyant and as the engine draw it,
    /// with the overlay `set` puts there, and the pixels that differ.
    fn compare(board: &'static Board, name: &str, set: fn(&mut State)) -> Vec<Differs> {
        let theirs = compare::buoyant(board, |target| {
            let state = compare::state(board, set);
            let mut app = Shell::new(state, board.metrics.size().into(), theirs_view);
            app.finalize_view();
            app.render(target);
        });
        let ours = compare::engine(compare::state(board, set), None);
        let m = &board.metrics;
        compare::differ(board, name, &theirs, &ours, m.strip..m.height)
    }

    fn brightness(state: &mut State) {
        state.glance = Some(Glance::Brightness {
            level: 4,
            until: u64::MAX,
        });
    }

    fn full(state: &mut State) {
        state.glance = Some(Glance::Brightness {
            level: LEVELS,
            until: u64::MAX,
        });
    }

    fn light_on(state: &mut State) {
        state.glance = Some(Glance::KeyboardLight {
            on: true,
            until: u64::MAX,
        });
    }

    fn light_off(state: &mut State) {
        state.glance = Some(Glance::KeyboardLight {
            on: false,
            until: u64::MAX,
        });
    }

    fn notice(state: &mut State, notice: Notice) {
        state.banner = Some(crate::model::Banner {
            notice,
            until: u64::MAX,
        });
    }

    /// A message in the first chat, a peer's, whose preview runs long.
    fn peer_message(state: &mut State) {
        let chat = state.chats[0].id;
        notice(state, Notice::Message(chat));
    }

    /// A message in the second, a channel's.
    fn channel_message(state: &mut State) {
        let chat = state.chats[1].id;
        notice(state, Notice::Message(chat));
    }

    fn battery_low(state: &mut State) {
        notice(state, Notice::BatteryLow { percent: 9 });
    }

    fn wifi_full(state: &mut State) {
        notice(state, Notice::WifiFull);
    }

    /// The glance's icon is blended into the card it lies on, where Buoyant
    /// blended its faint edges into the screen's background behind the
    /// card, the only hint it was given: those pixels differ, a little, and
    /// nothing else does. The card, its edge and shadow, and the level's
    /// steps are the same pixels.
    #[test]
    fn glances_draw_what_buoyants_did() {
        for board in [&Board::PAGER, &Board::TDECK] {
            for (name, set, icon) in [
                ("brightness", brightness as fn(&mut State), &icon::SUN),
                ("full", full, &icon::SUN),
                ("light-on", light_on, &icon::KEYBOARD_LIT),
                ("light-off", light_off, &icon::KEYBOARD_UNLIT),
            ] {
                let diffs = compare(board, name, set);
                let size = icon.size();
                let (left, right) = span(diffs.iter().map(|d| d.x));
                let (top, bottom) = span(diffs.iter().map(|d| d.y));
                assert!(
                    right - left < size.width
                        && bottom - top < size.height
                        && diffs.iter().all(|d| d.most <= 8),
                    "{name}: {} differ beyond the icon's edges: {diffs:?}",
                    diffs.len()
                );
            }
        }
    }

    /// The least and most of `values`, or nothing's span where there are
    /// none.
    fn span(values: impl Iterator<Item = u32>) -> (u32, u32) {
        values.fold((u32::MAX, 0), |(lo, hi), v| (lo.min(v), hi.max(v)))
    }

    /// The same pixels as Buoyant's, but where two glyphs' faint edges
    /// overlap: the engine lays the second over the first, where Buoyant
    /// blended it into the card's color, the hint it was given, and drew
    /// over the first. On the T-Deck, a pixel each: between `r` and `a` of
    /// "Trail", and one in "Battery low".
    #[test]
    fn banners_draw_what_buoyants_did() {
        for board in [&Board::PAGER, &Board::TDECK] {
            for (name, set) in [
                ("peer-message", peer_message as fn(&mut State)),
                ("channel-message", channel_message),
                ("battery-low", battery_low),
                ("wifi-full", wifi_full),
            ] {
                let diffs = compare(board, name, set);
                assert!(
                    diffs.len() <= 2 && diffs.iter().all(|d| d.most <= 4),
                    "{name}: {} differ: {diffs:?}",
                    diffs.len()
                );
            }
        }
    }

    /// The comparison is of something: each card is drawn in its fill.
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
        }
    }
}
