//! Both ways a ping crossed, as the Ping screen lists them: the way out
//! down a rail on the left and the way back up one on the right, joining
//! this device to the peer through every row. Each stop is a row: one both
//! ways crossed sits between the rails, any other beside its own. Each gap
//! between two stops is a row too, holding the hops that the stop below it
//! (on the way out) or above it (on the way back) heard, each a numbered
//! triangle pointing the way it was sent, its reading beside it.

use heapless::Vec;
use umsh_embedded_gui::Mask;
use umsh_embedded_gui::prelude::*;

use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::{
    Leg, LostStretch, MAX_PING_ROWS, PeerSummary, PingHop, PingRow, PingWays, State, Stop, Way,
};
use crate::nav::keys;
use crate::peer_text::{bar_color, dbm_text, lit, snr_text};
use crate::view::rows::{BARS_WIDTH, bars};
use crate::view::{Ui, avatar, icon, line, spinner};
use crate::{font, theme};

/// The rails' middles, from the list's edges, and how wide they are.
const RAIL_X: u32 = 16;
const RAIL: u32 = 2;
/// The dot where a way crosses a stop.
const DOT: u32 = 8;
/// A dotted rail's dots, and the step from one to the next.
const DASH: u32 = 2;
const DASH_STEP: u32 = 7;
/// A stop's row, its avatar, and the room inside its focus ring either
/// side of what it holds.
const STOP: u32 = 32;
const AVATAR: u32 = 26;
const RING_PAD: u32 = 7;
const RADIUS: u32 = 8;
/// Between a stop's avatar, name, and what ends it.
const GAP: u32 = 7;
/// Where a stop's tie to a rail starts, from the list's edge, and how long
/// that of a stop beside its rail is.
const TIE_X: u32 = RAIL_X + 6;
const TIE: u32 = 6;
/// Where a stop beside its rail starts, from the list's edge.
const BESIDE_X: u32 = TIE_X + TIE + 1;
/// A gap nothing is in; one of a way not known yet, and one of a way out
/// not reported.
const EMPTY: u32 = 8;
const WAITING: u32 = 36;
const UNREPORTED: u32 = 30;
/// The question mark on a way out not reported.
const QUESTION: u32 = 18;
/// A lost stretch's count, from the list's edge.
const LOST_X: u32 = RAIL_X + 14;
/// A reading from the edge of its triangle, and its bars from its text.
const READING_GAP: u32 = 8;
const BARS_GAP: u32 = 4;
/// The most rows the ways take in the Ping screen's list: each stop, and
/// each gap between two.
pub(super) const ROWS: usize = 2 * MAX_PING_ROWS - 1;

/// The rows when no answer laid out any: this device and the peer.
const BARE: [PingRow; 2] = [
    PingRow {
        stop: Stop::You,
        out: true,
        back: true,
    },
    PingRow {
        stop: Stop::Peer,
        out: true,
        back: true,
    },
];

/// Both ways a ping to `peer` crossed: as `ways` lays them out where an
/// answer came, else this device and the peer alone, the ways between them
/// dotted and dimmed. The repeaters whose hints are `identifying` were
/// asked who they are, and spin at `phase`.
pub(super) struct Ways<'a> {
    pub ways: Option<&'a PingWays>,
    pub peer: &'a PeerSummary,
    pub identifying: &'a [[u8; 2]],
    pub phase: u8,
}

/// One row of [`Ways`] in the screen's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WayRow {
    /// The stop at this row.
    Stop(u8),
    /// The gap just above that row.
    Gap(u8),
}

impl WayRow {
    pub(super) fn key(self) -> FocusKey {
        match self {
            Self::Stop(row) => keys::ping_stop(usize::from(row)),
            Self::Gap(gap) => keys::ping_gap(usize::from(gap)),
        }
    }
}

/// How a stretch of a rail is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    Solid(Rgb565),
    /// Dotted: nothing says what that stretch crossed.
    Dotted(Rgb565),
}

/// Which rail, or which side of the rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Left,
    Center,
    Right,
}

impl Side {
    /// Where on a row a node sits from `inset` in, on this side.
    fn alignment(self) -> Alignment {
        match self {
            Self::Left => Alignment::LEFT,
            Self::Center => Alignment::CENTER,
            Self::Right => Alignment::RIGHT,
        }
    }
}

/// `node` placed `inset` from the edge of the side it sits on.
fn beside<'u, K>(
    node: crate::view::Node<'u, K>,
    side: Side,
    inset: u32,
) -> crate::view::Node<'u, K> {
    match side {
        Side::Left => node.margin_left(inset),
        Side::Right => node.margin_right(inset),
        Side::Center => node.margin_x(inset),
    }
    .align(side.alignment())
}

impl Ways<'_> {
    /// The layout an answer brought, where it holds the two ends.
    fn layout(&self) -> Option<&PingWays> {
        self.ways.filter(|ways| ways.rows.len() >= 2)
    }

    /// Whether an answer laid the ways out. One that did not says nothing
    /// of either.
    fn answered(&self) -> bool {
        self.layout().is_some()
    }

    fn rows(&self) -> &[PingRow] {
        self.layout().map_or(&BARE[..], |ways| ways.rows.as_slice())
    }

    fn row(&self, row: usize) -> Option<PingRow> {
        self.rows().get(row).copied()
    }

    /// Whether the peer said how the ping went out. Before an answer,
    /// nothing says it did not.
    fn out_reported(&self) -> bool {
        self.layout().is_none_or(|ways| ways.out_reported)
    }

    /// The list's rows: each stop, the gap above it before it.
    pub(super) fn list(&self) -> Vec<WayRow, ROWS> {
        let mut rows = Vec::new();
        for row in 0..self.rows().len() {
            if row > 0 {
                _ = rows.push(WayRow::Gap(row as u8));
            }
            _ = rows.push(WayRow::Stop(row as u8));
        }
        rows
    }

    /// The hops drawn in gap `gap`.
    fn hops(&self, gap: usize) -> impl Iterator<Item = &PingHop> {
        self.layout()
            .map_or(&[][..], |ways| ways.hops.as_slice())
            .iter()
            .filter(move |hop| usize::from(hop.gap()) == gap)
    }

    /// The stretch `way` lost, and the gap its count sits in: just before
    /// the first stop that way names.
    fn lost(&self, way: Way) -> Option<(LostStretch, usize)> {
        let ways = self.layout()?;
        let lost = match way {
            Way::Out => ways.out_lost,
            Way::Back => ways.back_lost,
        }?;
        let gap = match way {
            Way::Out => lost.to_row,
            Way::Back => lost.from_row.saturating_add(1),
        };
        (lost.to_row > lost.from_row).then_some((lost, usize::from(gap)))
    }

    /// The color nothing-said stretches are dotted in.
    fn unsaid(&self) -> Rgb565 {
        if self.answered() {
            theme::TEXT_TERTIARY
        } else {
            theme::WAY_UNSAID
        }
    }

    /// Whether nothing says what `way` crossed anywhere.
    fn unknown(&self, way: Way) -> bool {
        !self.answered() || (way == Way::Out && !self.out_reported())
    }

    /// How `way`'s rail is drawn through gap `gap`.
    fn look(&self, way: Way, gap: usize) -> Look {
        let lost = self.lost(way).is_some_and(|(lost, _)| {
            gap > usize::from(lost.from_row) && gap <= usize::from(lost.to_row)
        });
        if self.unknown(way) || lost {
            Look::Dotted(self.unsaid())
        } else {
            Look::Solid(way_color(way))
        }
    }

    /// How tall gap `gap` is: as what sits in it.
    fn gap_height(&self, m: &Metrics, gap: usize) -> u32 {
        let (_, _, tri) = hop_masks(m);
        let mut height = EMPTY;
        for hop in self.hops(gap) {
            let room = match hop.leg {
                Leg::Unknown => tri + 6,
                _ => m.small + m.rail_label + 10,
            };
            height = height.max(room);
        }
        if [Way::Out, Way::Back].into_iter().any(|way| {
            self.lost(way)
                .is_some_and(|(lost, at)| at == gap && lost.unnamed.is_some())
        }) {
            height = height.max(m.small + 12);
        }
        if gap == 1 {
            if !self.answered() {
                height = height.max(WAITING);
            } else if !self.out_reported() {
                height = height.max(UNREPORTED);
            }
        }
        height
    }
}

fn way_color(way: Way) -> Rgb565 {
    match way {
        Way::Out => theme::ACCENT,
        Way::Back => theme::WAY_BACK,
    }
}

/// A hop's triangles at the board's size, down and up, and how wide.
fn hop_masks(m: &Metrics) -> (&'static Mask, &'static Mask, u32) {
    if m.width >= 480 {
        (&icon::HOP_DOWN_24, &icon::HOP_UP_24, 24)
    } else {
        (&icon::HOP_DOWN_20, &icon::HOP_UP_20, 20)
    }
}

/// The row `row` of `ways`, whose layout is `state`'s.
#[inline(never)]
pub(super) fn row(ui: &mut Ui, m: &'static Metrics, state: &State, ways: &Ways<'_>, row: WayRow) {
    match row {
        WayRow::Stop(at) => stop(ui, m, state, ways, usize::from(at)),
        WayRow::Gap(gap) => gap_row(ui, m, ways, usize::from(gap)),
    }
}

/// `way`'s rail through `height` of a row from `top`, as `look` says.
fn rail(ui: &mut Ui, side: Side, look: Look, top: u32, height: u32) {
    let inset = RAIL_X - RAIL / 2;
    match look {
        Look::Solid(color) => {
            let node = ui.rect().fill(color).size(RAIL, height).margin_top(top);
            beside(node, side, inset).align(top_of(side));
        }
        Look::Dotted(color) => {
            let mut y = top.next_multiple_of(DASH_STEP);
            while y + DASH <= top + height {
                let node = ui.rect().fill(color).size(RAIL, DASH).margin_top(y);
                beside(node, side, inset).align(top_of(side));
                y += DASH_STEP;
            }
        }
    }
}

fn top_of(side: Side) -> Alignment {
    match side {
        Side::Left => Alignment::TOP_LEFT,
        Side::Center => Alignment::TOP,
        Side::Right => Alignment::TOP_RIGHT,
    }
}

/// Both rails through stop `row`, and a dot where each way crosses it.
fn rails(ui: &mut Ui, ways: &Ways<'_>, row: usize, stop: PingRow) {
    let last = ways.rows().len().saturating_sub(1);
    let half = STOP / 2;
    for (way, side, crossed) in [
        (Way::Out, Side::Left, stop.out),
        (Way::Back, Side::Right, stop.back),
    ] {
        if row > 0 {
            rail(ui, side, ways.look(way, row), 0, half);
        }
        if row < last {
            rail(ui, side, ways.look(way, row + 1), half, STOP - half);
        }
        if crossed {
            let color = if ways.unknown(way) {
                ways.unsaid()
            } else {
                way_color(way)
            };
            let node = ui.circle().fill(color).size(DOT, DOT);
            beside(node, side, RAIL_X - DOT / 2);
        }
    }
}

/// The stop at `row`: this device, a repeater, or the peer, tied to the
/// rails of the ways that crossed it. A repeater takes focus where a press
/// can do something: open the node it is, or ask who it is.
#[inline(never)]
fn stop(ui: &mut Ui, m: &'static Metrics, state: &State, ways: &Ways<'_>, row: usize) {
    let Some(stop) = ways.row(row) else {
        return;
    };
    let ends = !matches!(stop.stop, Stop::Repeater(_));
    let side = match (stop.out, stop.back) {
        _ if ends => Side::Center,
        (true, true) => Side::Center,
        (true, false) => Side::Left,
        _ => Side::Right,
    };
    let ties = (stop.out && ways.out_reported(), stop.back);
    match stop.stop {
        Stop::Repeater(hint) => repeater(ui, m, state, ways, row, stop, hint, side, ties),
        end => {
            ui.stack(|ui| {
                rails(ui, ways, row, stop);
                tie(ui, side, ties, !ways.answered());
                end_block(ui, m, ways, end == Stop::You, side);
            })
            .fill_width()
            .height(STOP);
        }
    }
}

/// The lines tying a stop on `side` to the rails `(left, right)` says,
/// fainter where they are `dim`. One between the rails is tied across to
/// its middle; what the stop covers of the lines does not show.
fn tie(ui: &mut Ui, side: Side, (left, right): (bool, bool), dim: bool) {
    let color = if dim { theme::WAY_TIE_DIM } else { theme::LINE };
    match side {
        Side::Center => {
            ui.row(|ui| {
                for tied in [left, right] {
                    ui.rect()
                        .height(1)
                        .fill_width()
                        .when(tied, |look| look.fill(color));
                }
            })
            .pad_x(TIE_X)
            .fill_width();
        }
        Side::Left | Side::Right => {
            let tied = if side == Side::Left { left } else { right };
            if tied {
                let node = ui.rect().fill(color).size(TIE, 1);
                beside(node, side, TIE_X);
            }
        }
    }
}

/// This device's stop or the peer's: what stands for them, and their name.
fn end_block(ui: &mut Ui, m: &'static Metrics, ways: &Ways<'_>, you: bool, side: Side) {
    let dim = !ways.answered();
    let node = ui
        .stack(|ui| {
            ui.row(|ui| {
                if you {
                    let color = if dim {
                        theme::TEXT_TERTIARY
                    } else {
                        theme::TEXT_SECONDARY
                    };
                    ui.mask(&icon::HANDHELD_26).color(color);
                    line(ui, "You", &font::REGULAR, m.body, color);
                } else {
                    let color = if dim {
                        theme::TEXT_TERTIARY
                    } else {
                        theme::TEXT
                    };
                    ui.stack(|ui| avatar(ui, &ways.peer.avatar, AVATAR))
                        .when(dim, |look| look.opacity(102));
                    line(ui, ways.peer.name.as_str(), &font::REGULAR, m.body, color);
                }
            })
            .gap(GAP)
            .align_children(Align::Center);
        })
        .pad_x(RING_PAD)
        .height(STOP - 2)
        .fill(theme::BACKGROUND);
    beside(node, side, BESIDE_X);
}

/// The repeater at `row` that forwards under `hint`, named as the node
/// says it most plausibly is.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn repeater(
    ui: &mut Ui,
    m: &'static Metrics,
    state: &State,
    ways: &Ways<'_>,
    row: usize,
    stop: PingRow,
    hint: [u8; 2],
    side: Side,
    ties: (bool, bool),
) {
    let named = state.node.repeater(hint);
    let known = named.as_ref().is_some_and(|named| named.address.is_some());
    // An unknown repeater can be asked about only by way of those before
    // it, where a way names them.
    let askable = !known && ways.layout().is_some_and(|ways| ways.before(row).is_some());
    let waiting = ways.identifying.contains(&hint);
    let phase = ways.phase;
    let draw = |ui: &mut Ui, focused: bool| {
        rails(ui, ways, row, stop);
        tie(ui, side, ties, !ways.answered());
        let face = if focused {
            &font::SEMIBOLD
        } else {
            &font::REGULAR
        };
        let node = ui
            .stack(|ui| {
                ui.row(|ui| {
                    match &named {
                        Some(named) => {
                            avatar(ui, &named.avatar, AVATAR);
                            line(ui, &*named.name, face, m.body, theme::TEXT);
                        }
                        None => {
                            avatar(ui, &AvatarStyle::repeater_hint(""), AVATAR);
                            line(ui, "Repeater", face, m.body, theme::TEXT_SECONDARY);
                        }
                    }
                    match (known, askable, waiting) {
                        (true, _, _) => {
                            ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
                        }
                        (false, true, false) => {
                            ui.mask(&icon::SEARCH).color(theme::ACCENT);
                        }
                        (false, true, true) => spinner(ui, phase),
                        (false, false, _) => {}
                    }
                })
                .gap(GAP)
                .align_children(Align::Center);
            })
            .pad_x(RING_PAD)
            .height(STOP - 2)
            .radius(RADIUS)
            .fill(theme::BACKGROUND)
            .when(focused, |look| {
                look.fill(theme::FOCUS).border(2, theme::ACCENT)
            });
        beside(node, side, BESIDE_X);
    };
    if known || askable {
        ui.button(keys::ping_stop(row), |ui, standing| {
            draw(ui, standing.focused)
        })
        .fill_width()
        .height(STOP)
        .on_press(move |s: &mut State| s.open_ping_stop(row));
    } else {
        ui.stack(|ui| draw(ui, false)).fill_width().height(STOP);
    }
}

/// Gap `gap`: both rails through it, and the hops in it with how each was
/// heard; a lost stretch's count, and the way out's question mark where it
/// was not reported.
#[inline(never)]
fn gap_row(ui: &mut Ui, m: &'static Metrics, ways: &Ways<'_>, gap: usize) {
    let height = ways.gap_height(m, gap);
    ui.stack(|ui| {
        rail(ui, Side::Left, ways.look(Way::Out, gap), 0, height);
        rail(ui, Side::Right, ways.look(Way::Back, gap), 0, height);
        if gap == 1 && ways.answered() && !ways.out_reported() {
            question(ui);
        }
        for way in [Way::Out, Way::Back] {
            if let Some((lost, at)) = ways.lost(way)
                && at == gap
                && let Some(unnamed) = lost.unnamed
            {
                let side = if way == Way::Out {
                    Side::Left
                } else {
                    Side::Right
                };
                let node = line(
                    ui,
                    format_args!("{unnamed} unnamed"),
                    &font::MEDIUM,
                    m.small,
                    theme::TEXT_TERTIARY,
                );
                beside(node, side, LOST_X);
            }
        }
        for hop in ways.hops(gap) {
            hop_mark(ui, m, hop);
        }
    })
    .fill_width()
    .height(height);
}

/// The way out's question mark, on its rail where nothing says it.
fn question(ui: &mut Ui) {
    ui.stack(|ui| {
        ui.circle().fill(theme::BACKGROUND).size(QUESTION, QUESTION);
        ui.mask(&icon::UNREPORTED).color(theme::TEXT_TERTIARY);
    })
    .size(QUESTION, QUESTION)
    .margin_left(RAIL_X - QUESTION / 2)
    .align(Alignment::LEFT);
}

/// A hop: its triangle on its way's rail, pointing the way it was sent and
/// numbered from its sender where that is known, and beside it how it was
/// heard.
fn hop_mark(ui: &mut Ui, m: &'static Metrics, hop: &PingHop) {
    let (down, up, tri) = hop_masks(m);
    let (side, mask, number_at) = match hop.way {
        Way::Out => (Side::Left, down, Alignment::TOP),
        Way::Back => (Side::Right, up, Alignment::BOTTOM),
    };
    let node = ui
        .stack(|ui| {
            ui.mask(mask).color(way_color(hop.way));
            if let Some(number) = hop.number {
                ui.stack(|ui| {
                    ui.text(number)
                        .font(&font::BOLD, m.rail_label)
                        .color(theme::BACKGROUND);
                })
                .width(tri)
                .height(tri * 2 / 3)
                .align(number_at);
            }
        })
        .size(tri, tri);
    beside(node, side, RAIL_X - tri / 2);
    reading(ui, m, hop.leg, side, RAIL_X + tri / 2 + READING_GAP);
}

/// How a hop was heard, `inset` from the edge of `side`: its bars and
/// strength over its signal-to-noise ratio, or that a bridge carried it.
/// Nothing where nobody said.
fn reading(ui: &mut Ui, m: &'static Metrics, leg: Leg, side: Side, inset: u32) {
    match leg {
        Leg::Heard(signal) => {
            let lit = lit(signal);
            let node = ui
                .column(|ui| {
                    ui.row(|ui| {
                        let strength = |ui: &mut Ui| {
                            line(
                                ui,
                                dbm_text(signal).as_str(),
                                &font::SEMIBOLD,
                                m.small,
                                theme::TEXT,
                            );
                        };
                        if side == Side::Left {
                            bars(ui, lit, bar_color(lit));
                            strength(ui);
                        } else {
                            strength(ui);
                            bars(ui, lit, bar_color(lit));
                        }
                    })
                    .gap(BARS_GAP)
                    .align_children(Align::Center);
                    let snr = line(
                        ui,
                        snr_text(signal).as_str(),
                        &font::MEDIUM,
                        m.rail_label,
                        theme::TEXT_TERTIARY,
                    );
                    if side == Side::Left {
                        snr.margin_left(BARS_WIDTH + BARS_GAP);
                    } else {
                        snr.margin_right(BARS_WIDTH + BARS_GAP);
                    }
                })
                .align_children(if side == Side::Left {
                    Align::Start
                } else {
                    Align::End
                });
            beside(node, side, inset);
        }
        Leg::Bridge => {
            let node = line(ui, "Bridged", &font::MEDIUM, m.small, theme::TEXT_TERTIARY);
            beside(node, side, inset);
        }
        Leg::Unknown => {}
    }
}
