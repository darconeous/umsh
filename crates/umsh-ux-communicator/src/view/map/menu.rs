//! What opens over the map: the focused node's menu, and the overview's
//! choice of how recent a position must be, with Saved only.

use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{PlaceId, Recency, State};
use crate::nav::places::CARD;
use crate::nav::{MapView, keys};
use crate::theme;
use crate::view::Ui;
use crate::view::setting::{End, Row, card, choice};

const WIDTH: u32 = 220;
/// The node's menu: narrower, so the node beside it shows.
const NODE_WIDTH: u32 = 150;

/// The focused node's menu, over the map on the side away from it, clear
/// of the card: Message, Show peer, and Ping for a saved peer; a node
/// known only by its hint has its listing.
#[inline(never)]
pub(super) fn node(state: &State, ui: &mut Ui, m: &'static Metrics, map: &MapView) {
    let Some(placed) = state.map_focused() else {
        return;
    };
    let saved = state.map_focused_peer().is_some();
    let side = if map.frame.offset(placed.world).0 > 0 {
        Align::Start
    } else {
        Align::End
    };
    card(
        ui,
        m,
        NODE_WIDTH,
        side,
        State::close_map_menu,
        |ui| match placed.id {
            PlaceId::Node(_) => {
                // Only saved peers are reached while the limits say so.
                if saved || !state.saved_only() {
                    choice(ui, m, "Message", keys::MAP_MESSAGE, theme::TEXT, None)
                        .on_press(State::map_message);
                }
                choice(ui, m, "Show peer", keys::MAP_SHOW, theme::TEXT, None)
                    .on_press(State::map_show);
                if saved {
                    choice(ui, m, "Ping", keys::MAP_PING, theme::TEXT, None)
                        .on_press(State::map_ping);
                }
            }
            PlaceId::Hint(..) => {
                choice(ui, m, "Show listing", keys::MAP_SHOW, theme::TEXT, None)
                    .on_press(State::map_show);
            }
        },
    )
    .margin_bottom(CARD);
}

/// How recent a position must be, the current choice checked, then Saved
/// only.
#[inline(never)]
pub(super) fn recency(ui: &mut Ui, m: &'static Metrics, map: &MapView) {
    let shown = map.recency;
    let saved_only = map.saved_only;
    card(ui, m, WIDTH, Align::End, State::close_map_menu, |ui| {
        for (i, recency) in [Recency::Hour, Recency::Day, Recency::Week, Recency::Any]
            .into_iter()
            .enumerate()
        {
            choice(
                ui,
                m,
                recency.label(),
                keys::map_recency(i),
                theme::TEXT,
                Some(recency == shown),
            )
            .on_press(move |s| s.choose_map_recency(recency));
        }
        Row::new("Saved only", keys::MAP_SAVED_ONLY)
            .end(End::Switch(saved_only))
            .show(ui, m)
            .on_press(State::toggle_map_saved_only);
    });
}
