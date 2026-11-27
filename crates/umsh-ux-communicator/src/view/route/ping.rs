//! Pings to a saved peer: how the latest went, Ping again once it has, the
//! path its answer took, and the pings before it. Backspace goes back.

use heapless::{String, Vec};
use umsh_embedded_gui::prelude::*;

use super::ROW;
use super::path::{self, Heard, Path, PathRow};
use crate::board::Metrics;
use crate::model::{Leg, PeerId, PingView, State, age, hops_text};
use crate::nav::{MAX_EARLIER, PingSummary, keys};
use crate::view::header::{about, titled};
use crate::view::setting::{Row, titled_page};
use crate::view::{Node, Ui, icon, line, rule, spinner};
use crate::{font, theme};

/// The line saying how the latest ping went.
const LATEST: u32 = 44;
/// The disc behind its mark.
const MARK: u32 = 22;
/// The caption over the earlier pings.
const CAPTION: u32 = 30;
/// The rows' text from the list's edges.
const INSET: u32 = 12;
const TRAILING: u32 = 14;

/// One row of the Ping screen.
#[derive(Clone, Copy)]
enum Entry {
    Latest,
    Again,
    Path(PathRow),
    /// The caption over the earlier pings.
    Earlier,
    /// The earlier ping at this place, the latest first.
    Before(u8),
}

impl Entry {
    fn key(self) -> FocusKey {
        match self {
            Self::Latest => keys::PING_LATEST,
            Self::Again => keys::PING_AGAIN,
            Self::Path(row) => row.key(),
            Self::Earlier => keys::PING_EARLIER,
            Self::Before(i) => keys::ping_earlier(usize::from(i)),
        }
    }
}

/// The latest, Ping again, the path's rows, the caption, and the earlier
/// pings.
const ENTRIES: usize = 3 + path::ROWS + MAX_EARLIER;

/// Pings to the saved peer `id`: the latest as the node says it went, and
/// the `earlier` ones. Nothing where the peer is gone.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, id: PeerId, earlier: &[PingSummary]) {
    let Some(peer) = state.peer(id) else {
        return;
    };
    let m = state.metrics();
    let latest = state.node.ping_view(id);
    let latest = latest.as_ref();
    let reply = match latest {
        Some(PingView::Reply(reply)) => Some(reply),
        _ => None,
    };
    let settled = matches!(latest, Some(PingView::Reply(_) | PingView::NoReply));
    // Each hop of the answer's path as it was heard, where anyone said, up
    // to the last repeater named: past it, nobody did.
    let heard: Heard = reply
        .into_iter()
        .flat_map(|reply| reply.legs.iter().take(reply.repeaters.len() + 1))
        .map(|&leg| (leg != Leg::Unknown).then_some(leg))
        .collect();
    let phase = state.spinner_phase();
    let path = Path {
        peer: &peer,
        repeaters: reply.map_or(&[][..], |r| r.repeaters.as_slice()),
        unnamed: reply.map_or(Some(0), |r| r.unnamed),
        heard,
        identifying: state.identifying(),
        phase,
        dim: reply.is_none(),
    };
    let mut entries: Vec<Entry, ENTRIES> = Vec::new();
    _ = entries.push(Entry::Latest);
    if settled {
        _ = entries.push(Entry::Again);
    }
    entries.extend(path.rows().into_iter().map(Entry::Path));
    if !earlier.is_empty() {
        _ = entries.push(Entry::Earlier);
    }
    for i in 0..earlier.len() {
        _ = entries.push(Entry::Before(i as u8));
    }
    let elapsed = state.ping_elapsed();
    let head = |ui: &mut Ui| {
        titled(ui, m, "Ping", theme::TEXT, None, State::back, |ui| {
            about(ui, m, peer.name.as_str());
        });
    };
    titled_page(ui, head, State::back, ROW, |ui| {
        ui.list(
            entries.len(),
            Extent::Natural {
                estimate: ROW,
                remember: ENTRIES as u16,
            },
            |i| entries[i].key(),
            |ui, i, key| match entries[i] {
                Entry::Latest => latest_row(ui, m, latest, elapsed, phase),
                Entry::Again => {
                    Row::new("Ping again", key)
                        .height(ROW)
                        .show(ui, m)
                        .on_press(State::ping_again);
                }
                Entry::Path(row) => path::row(ui, m, &path, row),
                Entry::Earlier => {
                    ui.stack(|ui| {
                        line(ui, "Earlier", &font::BOLD, m.small, theme::TEXT_SECONDARY)
                            .align(Alignment::BOTTOM_LEFT);
                    })
                    .pad_left(INSET)
                    .fill_width()
                    .height(CAPTION);
                }
                Entry::Before(i) => {
                    if let Some(&ping) = earlier.get(usize::from(i)) {
                        earlier_row(ui, m, ping, state.since(ping.at) / 1000);
                    }
                }
            },
        );
    });
}

/// How the latest ping went: the time counting up beside a spinner while
/// it waits, the round trip and how far the answer came, or that none did.
#[inline(never)]
fn latest_row(
    ui: &mut Ui,
    m: &'static Metrics,
    latest: Option<&PingView>,
    elapsed: Option<u64>,
    phase: u8,
) {
    // The line, centered as a whole, as Buoyant's: each piece centered in
    // the row apart rounds otherwise.
    ui.stack(|ui| {
        line_of(ui, |ui| {
            let (big, color, hops) = match latest {
                Some(PingView::Reply(reply)) => {
                    ui.stack(|ui| {
                        ui.circle().fill(theme::GREEN).size(MARK, MARK);
                        ui.mask(&icon::CHECK).color(theme::BACKGROUND);
                    })
                    .align_children(Alignment::CENTER)
                    .size(MARK, MARK);
                    (
                        seconds(u64::from(reply.round_trip_ms).div_ceil(100)),
                        theme::TEXT,
                        reply.hops.map(hops_text),
                    )
                }
                Some(PingView::NoReply) => {
                    ui.mask(&icon::WARNING).color(theme::AMBER);
                    (
                        String::try_from("No reply").unwrap_or_default(),
                        theme::AMBER,
                        None,
                    )
                }
                Some(PingView::Waiting) | None => {
                    spinner(ui, phase);
                    (
                        seconds(elapsed.unwrap_or_default() / 100),
                        theme::TEXT_SECONDARY,
                        None,
                    )
                }
            };
            line(ui, big.as_str(), &font::BOLD, m.title, color);
            ui.spacer();
            if let Some(hops) = hops {
                line(
                    ui,
                    hops.as_str(),
                    &font::REGULAR,
                    m.secondary,
                    theme::TEXT_SECONDARY,
                );
            }
        })
        .gap(10);
    })
    .fill_width()
    .height(LATEST);
}

/// A row's line across, its pieces centered on it: as tall as the
/// tallest, which the row around it centers.
fn line_of(ui: &mut Ui, pieces: impl FnOnce(&mut Ui)) -> Node<'_, kind::Linear> {
    ui.row(pieces)
        .align_children(Align::Center)
        .pad_left(INSET)
        .pad_right(TRAILING)
        .fill_width()
}

/// A ping before the latest, settled `ago` seconds since: its round trip
/// and how far its answer came, or that none did.
#[inline(never)]
fn earlier_row(ui: &mut Ui, m: &'static Metrics, ping: PingSummary, ago: u64) {
    let mut what: String<24> = String::new();
    let color = match ping.round_trip_ms {
        Some(ms) => {
            _ = what.push_str(&seconds(u64::from(ms).div_ceil(100)));
            if let Some(hops) = ping.hops {
                _ = what.push_str(" \u{B7} ");
                _ = what.push_str(&hops_text(hops));
            }
            theme::TEXT
        }
        None => {
            _ = what.push_str("No reply");
            theme::AMBER
        }
    };
    let ago = age(Some(0), Some(u32::try_from(ago).unwrap_or(u32::MAX)));
    ui.stack(|ui| {
        line_of(ui, |ui| {
            line(ui, what.as_str(), &font::REGULAR, m.body, color);
            ui.spacer();
            line(ui, ago, &font::REGULAR, m.secondary, theme::TEXT_TERTIARY);
        })
        .gap(8);
        rule(ui, INSET);
    })
    .fill_width()
    .height(ROW);
}

/// `tenths` of a second, such as `1.4 s`.
fn seconds(tenths: u64) -> String<12> {
    let mut text = String::new();
    _ = core::fmt::write(&mut text, format_args!("{}.{} s", tenths / 10, tenths % 10));
    text
}
