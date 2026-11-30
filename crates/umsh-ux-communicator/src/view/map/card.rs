//! The card along the map's bottom: the overview (how many, how recent,
//! and the device's fix), the node the wheel is on, or where the
//! crosshair is in movement mode.

use heapless::String;
use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::map::{self, World};
use crate::model::{Fix, Gnss, PlaceSource, Placed, State, hops_text};
use crate::nav::MapView;
use crate::nav::places::CARD;
use crate::settings_text::links::position;
use crate::view::rows::bars;
use crate::view::{Ui, avatar, icon, line};
use crate::{font, theme};

/// The avatar on a node's card.
const AVATAR: u32 = 30;
const INSET: u32 = 12;

/// The card for `map`, on the node drawn as focused there, if any.
#[inline(never)]
pub(super) fn view(
    state: &State,
    ui: &mut Ui,
    m: &'static Metrics,
    map: &MapView,
    focus: Option<usize>,
) {
    ui.stack(|ui| {
        match focus.and_then(|i| state.node.placed(i)) {
            Some(placed) => node(state, ui, m, &placed),
            None if map.moving => moving(state, ui, m, map),
            None => overview(state, ui, m, map),
        }
        ui.rect()
            .fill(theme::MENU_LINE)
            .height(1)
            .fill_width()
            .align(Alignment::TOP);
    })
    .fill_width()
    .height(CARD)
    .fill(theme::PANEL);
}

/// Two lines at the card's leading edge, and what stands at its trailing
/// edge.
fn lines(ui: &mut Ui, leading: impl FnOnce(&mut Ui), trailing: impl FnOnce(&mut Ui)) {
    ui.row(|ui| {
        leading(ui);
        ui.spacer();
        trailing(ui);
    })
    .gap(10)
    .align_children(Align::Center)
    .pad_x(INSET)
    .fill_width()
    .fill_height();
}

/// How many nodes are shown and how recent, and the device's fix.
fn overview(state: &State, ui: &mut Ui, m: &'static Metrics, map: &MapView) {
    let count = state.node.placed_count();
    let noun = if count == 1 { "node" } else { "nodes" };
    lines(
        ui,
        |ui| {
            ui.column(|ui| {
                // Nothing placed is said here, never over the map.
                if count == 0 {
                    line(ui, "No locations", &font::BOLD, m.body, theme::TEXT);
                } else {
                    line(
                        ui,
                        format_args!("{count} {noun}"),
                        &font::BOLD,
                        m.body,
                        theme::TEXT,
                    );
                }
                let saved = if map.saved_only {
                    " \u{B7} Saved only"
                } else {
                    ""
                };
                line(
                    ui,
                    format_args!("{}{saved}", map.recency.label()),
                    &font::MEDIUM,
                    m.small,
                    theme::TEXT_TERTIARY,
                );
            })
            .align_children(Align::Start);
        },
        |ui| {
            let (glyph, color, said) = match state.status.gnss {
                Some(Gnss::Fixed) => (
                    Some(&icon::GNSS),
                    theme::GREEN,
                    match state.links.gnss.fix {
                        Fix::ThreeD => "3D fix",
                        _ => "2D fix",
                    },
                ),
                Some(Gnss::Searching) => {
                    (Some(&icon::GNSS_SEARCHING), theme::TEXT_SECONDARY, "No fix")
                }
                None => (None, theme::TEXT_TERTIARY, "GNSS off"),
            };
            ui.row(|ui| {
                if let Some(glyph) = glyph {
                    ui.mask(glyph).color(color);
                }
                line(
                    ui,
                    said,
                    &font::SEMIBOLD,
                    m.secondary,
                    theme::TEXT_SECONDARY,
                );
            })
            .gap(6)
            .align_children(Align::Center);
        },
    );
}

/// The node: who, how it is reached or who reported it, when it was
/// heard, and how far and which way from the device.
fn node(state: &State, ui: &mut Ui, m: &'static Metrics, placed: &Placed) {
    let fix = state.own_fix();
    lines(
        ui,
        |ui| {
            avatar(ui, &placed.avatar, AVATAR);
            ui.column(|ui| {
                line(ui, placed.name.as_str(), &font::BOLD, m.body, theme::TEXT);
                ui.row(|ui| {
                    if let Some(lit) = placed.bars {
                        bars(ui, lit, theme::GREEN);
                    }
                    line(
                        ui,
                        about(placed),
                        &font::MEDIUM,
                        m.small,
                        theme::TEXT_TERTIARY,
                    );
                })
                .gap(6)
                .align_children(Align::Center);
            })
            .align_children(Align::Start)
            .pad_left(10);
        },
        |ui| {
            if let Some(fix) = fix {
                let far = crate::model::meters_between(fix, placed.position);
                let shown = if placed.coarse() {
                    approximate(far)
                } else {
                    distance(far)
                };
                ui.column(|ui| {
                    line(ui, shown.as_str(), &font::BOLD, m.body, theme::TEXT);
                    line(
                        ui,
                        map::compass(fix, placed.position).label(),
                        &font::SEMIBOLD,
                        m.small,
                        theme::TEXT_SECONDARY,
                    );
                })
                .align_children(Align::End);
            }
        },
    );
}

/// Movement mode with nothing under the crosshair: where it is, and how
/// far from the device.
fn moving(state: &State, ui: &mut Ui, m: &'static Metrics, map: &MapView) {
    let at = map.frame.center;
    let there = degrees(at);
    let micro = |degrees: f32| (degrees * 1e6) as i32;
    let shown = position(micro(there.0), micro(there.1));
    lines(
        ui,
        move |ui| {
            ui.column(|ui| {
                line(ui, shown.as_str(), &font::BOLD, m.body, theme::TEXT);
                if let Some(fix) = state.own_fix() {
                    let far = crate::model::meters_between(fix, there);
                    line(
                        ui,
                        format_args!(
                            "{} {} of you",
                            distance(far),
                            map::compass(fix, there).label()
                        ),
                        &font::MEDIUM,
                        m.small,
                        theme::TEXT_TERTIARY,
                    );
                }
            })
            .align_children(Align::Start);
        },
        |_| {},
    );
}

/// A position on the map, as a latitude and longitude in degrees.
fn degrees(at: World) -> (f32, f32) {
    (at.latitude(), at.longitude())
}

/// How the node is reached, or who reported it; when it was heard; and,
/// for a rough position, how rough.
fn about(placed: &Placed) -> String<64> {
    let mut text: String<64> = String::new();
    match &placed.source {
        PlaceSource::Reported { by, .. } => {
            _ = core::fmt::write(&mut text, format_args!("Reported by {by}"));
        }
        PlaceSource::Own => {
            if let Some(hops) = placed.hops {
                _ = text.push_str(&hops_text(hops));
            }
        }
    }
    if !placed.heard.is_empty() {
        if !text.is_empty() {
            _ = text.push_str(" \u{B7} ");
        }
        _ = text.push_str(&placed.heard);
    }
    if placed.coarse() {
        if !text.is_empty() {
            _ = text.push_str(" \u{B7} ");
        }
        _ = core::fmt::write(&mut text, format_args!("\u{B1}{}", span(placed.cell_m)));
    }
    text
}

/// A distance, as a listing says it: meters, then tenths of a kilometer,
/// then kilometers.
pub(crate) fn distance(m: u32) -> String<12> {
    let mut text = String::new();
    _ = match m {
        0..1_000 => core::fmt::write(&mut text, format_args!("{m} m")),
        1_000..10_000 => core::fmt::write(
            &mut text,
            format_args!("{}.{} km", m / 1000, m % 1000 / 100),
        ),
        _ => core::fmt::write(&mut text, format_args!("{} km", m / 1000)),
    };
    text
}

/// A distance to a rough position: to the nearest kilometer.
fn approximate(m: u32) -> String<12> {
    let mut text = String::new();
    _ = core::fmt::write(&mut text, format_args!("~{} km", (m + 500) / 1000));
    text
}

/// A cell's width: meters, or whole kilometers.
fn span(m: u32) -> String<12> {
    let mut text = String::new();
    _ = if m < 1000 {
        core::fmt::write(&mut text, format_args!("{m} m"))
    } else {
        core::fmt::write(&mut text, format_args!("{} km", m / 1000))
    };
    text
}
