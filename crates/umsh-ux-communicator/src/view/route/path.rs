//! A path between this device and a saved peer, as the Route screen
//! lists it: this device first, then each repeater, a row the wheel
//! stops on, then the peer, with a rail joining them. Between two rows,
//! how that hop was heard, where that is known; a hop not heard takes no
//! room. Each is one row of the screen's list ([`PathRow`]), built only
//! where it shows. The route editor and Details borrow its pieces: the
//! ends, the rail, and a repeater's row.

use heapless::Vec;
use umsh_embedded_gui::prelude::*;

use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::{Leg, MAX_PATH, PeerSummary, Repeater, State};
use crate::nav::keys;
use crate::peer_text::{bar_color, lit, signal_text};
use crate::view::rows::bars;
use crate::view::setting::{Frame, framed};
use crate::view::{Node, Ui, avatar, icon, line, spinner};
use crate::{font, theme};

/// A node's row: an action row with its margins.
pub(super) const NODE: u32 = 36;
/// A row's text, and its avatar, from the list's edge.
pub(super) const INSET: u32 = 12;
pub(super) const AVATAR: u32 = 26;
pub(super) const NAME_X: u32 = INSET + AVATAR + 10;
/// A hop that was heard, between two rows.
const HEARD: u32 = 22;
/// Between a repeater's avatar, name, and what ends its row.
const GAP: u32 = 8;
/// The rail, down the middle of the avatars.
const RAIL: u32 = 2;
const RAIL_X: u32 = INSET + AVATAR / 2 - RAIL / 2;
/// The hollow dots in the place of repeaters nobody named.
const DOT: u32 = 6;
/// The dashes of the rail where a route may flood, and the gaps between.
const DASH: u32 = 3;

/// The most rows a path takes: this device, a hop, each repeater, the
/// unnamed ones and the hop past them, and the peer.
pub(super) const ROWS: usize = MAX_PATH + 5;

/// How each hop of a path was heard, where that is known: the hop at
/// `i` joins row `i` to the next.
pub(super) type Heard = Vec<Option<Leg>, { MAX_PATH + 2 }>;

/// A path to the peer `peer`: through `repeaters`, the nearest first, then
/// `unnamed` more nobody named, `None` when how many is not known; how its
/// hops were `heard`. The repeaters whose hints are `identifying` were
/// asked who they are, and spin at `phase`. A `dim` path is one not known
/// yet.
pub(super) struct Path<'a> {
    pub peer: &'a PeerSummary,
    pub repeaters: &'a [Repeater],
    pub unnamed: Option<u8>,
    pub heard: Heard,
    pub identifying: Vec<[u8; 2], MAX_PATH>,
    pub phase: u8,
    pub dim: bool,
}

/// One row of a [`Path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PathRow {
    You,
    /// The hop from this device, where it was heard.
    FirstHop,
    /// The repeater at this place, and the hop after it.
    Stop(u8),
    /// The repeaters nobody named.
    Unnamed,
    /// The hop past them, where it was heard.
    LastHop,
    End,
}

impl PathRow {
    pub(super) fn key(self) -> FocusKey {
        match self {
            Self::You => keys::PATH_YOU,
            Self::FirstHop => keys::PATH_FIRST_HOP,
            Self::Stop(i) => keys::path(usize::from(i)),
            Self::Unnamed => keys::PATH_UNNAMED,
            Self::LastHop => keys::PATH_LAST_HOP,
            Self::End => keys::PATH_END,
        }
    }
}

impl Path<'_> {
    /// How the hop at `index` was heard, if that is known.
    fn heard(&self, index: usize) -> Option<Leg> {
        self.heard.get(index).copied().flatten()
    }

    /// Its rows, in order. A hop takes room only where it was heard: on a
    /// row of its own, or in the row of the repeater before it.
    pub(super) fn rows(&self) -> Vec<PathRow, ROWS> {
        let mut rows = Vec::new();
        _ = rows.push(PathRow::You);
        if self.heard(0).is_some() {
            _ = rows.push(PathRow::FirstHop);
        }
        for i in 0..self.repeaters.len() {
            _ = rows.push(PathRow::Stop(i as u8));
        }
        if self.unnamed != Some(0) {
            _ = rows.push(PathRow::Unnamed);
            if self.heard(self.repeaters.len() + 1).is_some() {
                _ = rows.push(PathRow::LastHop);
            }
        }
        _ = rows.push(PathRow::End);
        rows
    }
}

/// The row `row` of `path`.
#[inline(never)]
pub(super) fn row(ui: &mut Ui, m: &'static Metrics, path: &Path<'_>, row: PathRow) {
    match row {
        PathRow::You => you(ui, m),
        PathRow::FirstHop => hop_row(ui, m, path.heard(0)),
        PathRow::Stop(i) => stop(ui, m, path, usize::from(i)),
        PathRow::Unnamed => nobody(ui, m, path.unnamed),
        PathRow::LastHop => hop_row(ui, m, path.heard(path.repeaters.len() + 1)),
        PathRow::End => {
            let color = if path.dim {
                theme::TEXT_TERTIARY
            } else {
                theme::TEXT
            };
            let name = path.peer.name.as_str();
            end(ui, m, &path.peer.avatar, name, color, Half::On);
        }
    }
}

/// This device's row, where a path starts.
pub(super) fn you(ui: &mut Ui, m: &'static Metrics) {
    node_row(
        ui,
        (Half::Off, Half::On),
        |ui| _ = ui.mask(&icon::HANDHELD_26).color(theme::TEXT_SECONDARY),
        |ui| line(ui, "You", &font::REGULAR, m.body, theme::TEXT_SECONDARY),
    );
}

/// The peer's row, where a path ends: their avatar, and `name` in `color`,
/// the rail reaching it from above as `above` says.
pub(super) fn end(
    ui: &mut Ui,
    m: &'static Metrics,
    style: &AvatarStyle,
    name: &str,
    color: Rgb565,
    above: Half,
) {
    node_row(
        ui,
        (above, Half::Off),
        |ui| avatar(ui, style, AVATAR),
        |ui| line(ui, name, &font::REGULAR, m.body, color),
    );
}

/// A row for a node no press goes to: what `mark` adds in the avatar's
/// column, what `text` adds past it, and the rail through it, its halves
/// above and below its middle as `rail` says.
fn node_row(
    ui: &mut Ui,
    rail: (Half, Half),
    mark: impl FnOnce(&mut Ui),
    text: impl FnOnce(&mut Ui) -> Node<'_, kind::Text>,
) {
    ui.stack(|ui| {
        self::rail(ui, NODE, rail);
        ui.stack(mark)
            .width(AVATAR)
            .fill_height()
            .align_children(Alignment::CENTER)
            .margin_left(INSET)
            .align(Alignment::LEFT);
        text(ui)
            .pad_left(NAME_X)
            .fill_width()
            .align(Alignment::LEFT);
    })
    .fill_width()
    .height(NODE);
}

/// Half of a row's rail, above or below its middle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Half {
    Off,
    On,
    /// Dashed, where a route may flood.
    Dashed,
}

impl Half {
    /// Dashed while a route may flood there, else on.
    pub(super) fn flood(flooding: bool) -> Self {
        if flooding { Self::Dashed } else { Self::On }
    }
}

/// The rail through a row `height` tall, its halves above and below its
/// middle as `halves` says.
pub(super) fn rail(ui: &mut Ui, height: u32, (above, below): (Half, Half)) {
    let half = height / 2;
    for (part, top) in [(above, 0), (below, half)] {
        match part {
            Half::Off => {}
            Half::On => {
                ui.rect()
                    .fill(theme::RAIL)
                    .size(RAIL, half)
                    .margin_left(RAIL_X)
                    .margin_top(top)
                    .align(Alignment::TOP_LEFT);
            }
            // Three dashes centered in the half as a whole.
            Half::Dashed => {
                let first = top + half.saturating_sub(5 * DASH) / 2;
                for at in 0..3 {
                    ui.rect()
                        .fill(theme::RAIL)
                        .size(RAIL, DASH)
                        .margin_left(RAIL_X)
                        .margin_top(first + 2 * DASH * at)
                        .align(Alignment::TOP_LEFT);
                }
            }
        }
    }
}

/// The repeaters nobody named, `count` of them when known, in one row.
fn nobody(ui: &mut Ui, m: &'static Metrics, count: Option<u8>) {
    node_row(
        ui,
        (Half::Off, Half::Off),
        |ui| {
            ui.column(|ui| {
                for _ in 0..3 {
                    ui.circle().border(1, theme::TEXT_TERTIARY).size(DOT, DOT);
                }
            })
            .gap(2);
        },
        |ui| match count {
            Some(count) => line(
                ui,
                format_args!("{count} unnamed"),
                &font::REGULAR,
                m.body,
                theme::TEXT_TERTIARY,
            ),
            None => line(
                ui,
                "? unnamed",
                &font::REGULAR,
                m.body,
                theme::TEXT_TERTIARY,
            ),
        },
    );
}

/// The repeater at `index` on `path`, keyed [`keys::path`]: a press opens
/// the node it most plausibly is, or asks who it is when none is known.
/// The hop after it comes with it.
fn stop(ui: &mut Ui, m: &'static Metrics, path: &Path<'_>, index: usize) {
    let Some(repeater) = path.repeaters.get(index) else {
        return;
    };
    let waiting = path.identifying.contains(&repeater.hint);
    ui.column(|ui| {
        ui.stack(|ui| {
            rail(ui, NODE, (Half::On, Half::On));
            repeater_row(ui, m, keys::path(index), repeater, waiting, path.phase)
                .on_press(move |s: &mut State| s.open_repeater(index));
        })
        .fill_width()
        .height(NODE);
        hop_row(ui, m, path.heard(index + 1));
    })
    .fill_width();
}

/// A repeater's row, under `key`: its avatar and name, and at its end where
/// a press goes: the node it most plausibly is, or asking who it is, which
/// spins at `phase` while `waiting` on the answer. What pressing it does
/// is the caller's. A path's stops and the repeaters Details lists are
/// these.
pub(crate) fn repeater_row<'u>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    repeater: &Repeater,
    waiting: bool,
    phase: u8,
) -> Node<'u, kind::Button> {
    let known = repeater.address.is_some();
    framed(
        ui,
        key,
        Frame::new(NODE),
        |ui, focused| {
            let face = if focused {
                &font::SEMIBOLD
            } else {
                &font::REGULAR
            };
            // The name's line, centered as a whole, and the avatar centered
            // on it: each centered in the row apart rounds
            // otherwise.
            ui.stack(|ui| {
                ui.row(|ui| {
                    line(ui, &*repeater.name, face, m.body, theme::TEXT);
                    ui.spacer();
                    match (known, waiting) {
                        (true, _) => {
                            ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
                        }
                        (false, false) => {
                            ui.mask(&icon::SEARCH).color(theme::ACCENT);
                        }
                        (false, true) => spinner(ui, phase),
                    }
                })
                .gap(GAP)
                .align_children(Align::Center)
                .pad_left(NAME_X - INSET)
                .fill_width();
                ui.stack(|ui| avatar(ui, &repeater.avatar, AVATAR))
                    .align(Alignment::LEFT);
            })
            .fill_width();
        },
        |_| {},
    )
}

/// A hop between two rows, where it was `heard`: the rail, and beside it
/// how. One not heard takes no room.
fn hop_row(ui: &mut Ui, m: &'static Metrics, heard: Option<Leg>) {
    let Some(leg) = heard else {
        return;
    };
    ui.stack(|ui| {
        ui.rect()
            .fill(theme::RAIL)
            .size(RAIL, HEARD)
            .margin_left(RAIL_X)
            .align(Alignment::LEFT);
        reading(ui, m, leg);
    })
    .fill_width()
    .height(HEARD);
}

/// How a hop was heard: bars and the reading, or that a bridge carried it.
fn reading(ui: &mut Ui, m: &'static Metrics, leg: Leg) {
    ui.row(|ui| match leg {
        Leg::Heard(signal) => {
            let lit = lit(signal);
            bars(ui, lit, bar_color(lit));
            line(
                ui,
                signal_text(signal).as_str(),
                &font::REGULAR,
                m.small,
                theme::TEXT_TERTIARY,
            );
        }
        Leg::Bridge => {
            line(ui, "Bridge", &font::REGULAR, m.small, theme::TEXT_TERTIARY);
        }
        Leg::Unknown => {}
    })
    .gap(6)
    .align_children(Align::Center)
    .pad_left(NAME_X)
    .fill_width()
    .align(Alignment::LEFT);
}
