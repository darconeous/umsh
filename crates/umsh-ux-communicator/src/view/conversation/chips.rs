//! A message's reactions, as round chips over its bubble's outer top corner,
//! like a hand of cards: mine frontmost at the corner, with one dot trail
//! falling outside the bubble.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;

use super::super::Ui;
use super::super::reaction::face;
use super::bubble::RING_GAP;
use crate::board::Metrics;
use crate::message_text::{CHIP, CHIP_HALO, CHIP_RISE, CHIP_STEP, chip_order};
use crate::model::Reacted;
use crate::{font, theme};

/// How the chips fade in, on a message's first reaction and whenever it
/// gains or loses a kind.
const CHIP_FADE: Animation = Animation::linear(Duration::from_millis(400));
/// The count on a chip shared by several people.
const BADGE: u32 = 18;
/// The most chips drawn.
const SHOWN: usize = 6;

/// The chips of a bubble's `reactions`, hung from the corner of the ring
/// around it: the top left of mine (`outbound`), the top right of theirs.
/// Mine takes the color a bubble of mine sent the same way would, green in
/// an `open` channel. Offsets here are from that corner.
///
/// Always built, empty where there are none, so the first reaction fades
/// in. The chips fade in again only when the number of kinds changes, not
/// when a count does. With more kinds than chips, mine stays at the corner
/// and the innermost others are left out.
#[inline(never)]
pub(super) fn chips(
    ui: &mut Ui,
    m: &'static Metrics,
    reactions: &[Reacted],
    outbound: bool,
    open: bool,
) {
    let corner = if outbound {
        Alignment::TOP_LEFT
    } else {
        Alignment::TOP_RIGHT
    };
    ui.stack(|ui| {
        if !reactions.is_empty() {
            hand(ui, m, reactions, outbound, open);
        }
    })
    .size(0, 0)
    .align(corner)
    .align_children(corner)
    .fade_on_change(reactions.len() as u32, CHIP_FADE);
}

/// Where a chip, badge or dot is drawn, from the corner: `beyond` is how far
/// its outer edge reaches past the bubble's side, `above` how far its top is
/// over the bubble's top (negative above).
#[derive(Clone, Copy)]
struct Place {
    out: i32,
}

impl Place {
    fn at(self, beyond: i32, above: i32) -> Point {
        let ring = RING_GAP as i32;
        Point::new(self.out * (beyond - ring), ring + above)
    }
}

/// The chips themselves, back to front: the dot trail, then the innermost
/// chip first and mine at the corner last, each with its count.
#[inline(never)]
fn hand(ui: &mut Ui, m: &'static Metrics, reactions: &[Reacted], outbound: bool, open: bool) {
    let mine_fill = if reactions.iter().any(|r| r.mine && r.forward_secret) {
        theme::OUTBOUND_SECRET
    } else if open {
        theme::OUTBOUND_OPEN
    } else {
        theme::OUTBOUND
    };
    let fill = |r: &Reacted| {
        if r.mine {
            mine_fill
        } else {
            theme::CHIP_THEIRS
        }
    };
    // Toward the outside of the bubble: left on a sent message.
    let place = Place {
        out: if outbound { -1 } else { 1 },
    };
    let order = chip_order(reactions);
    let front = order.first().map_or(theme::CHIP_THEIRS, fill);
    let rise = CHIP_RISE as i32;
    for (distance, radius, color) in [
        (15, 6, theme::BACKGROUND),
        (15, 4, front),
        (21, 4, theme::BACKGROUND),
        (21, 2, front),
    ] {
        ui.circle()
            .fill(color)
            .size(2 * radius as u32, 2 * radius as u32)
            .offset(place.at(distance + radius, distance - rise - radius));
    }
    let halo = (CHIP + 2 * CHIP_HALO) as i32;
    for (at, r) in order.iter().enumerate().take(SHOWN).rev() {
        let inward = CHIP_STEP * at as i32;
        let fill = fill(r);
        ui.stack(|ui| {
            ui.circle()
                .fill(theme::BACKGROUND)
                .size(halo as u32, halo as u32);
            ui.circle().fill(fill).size(CHIP, CHIP);
            face(ui, r.reaction, m.small);
        })
        .offset(place.at(halo / 2 - inward, -rise - halo / 2));
        if r.count > 1 {
            badge(
                ui,
                m,
                r.count,
                place.at(
                    BADGE as i32 / 2 + 11 - inward,
                    -rise - 11 - BADGE as i32 / 2,
                ),
            );
        }
    }
}

/// How many share a chip, in a disc over its outer top.
#[inline(never)]
fn badge(ui: &mut Ui, m: &'static Metrics, count: u8, at: Point) {
    ui.stack(|ui| {
        ui.circle().fill(theme::BACKGROUND).size(BADGE, BADGE);
        ui.text(count)
            .font(&font::BOLD, m.small)
            .color(theme::TEXT)
            .lines(1);
    })
    .offset(at);
}
