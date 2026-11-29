//! The Peers list: Add peer, then two lines per saved peer, most recently
//! heard first. Backspace moves to the rail.

use umsh_embedded_gui::prelude::*;

use super::recent::band;
use crate::board::Metrics;
use crate::model::{PeerSummary, Section, State, hops_text};
use crate::nav::keys;
use crate::view::rows::{AVATAR, ROW, RowLook, TEXT_X, add_row, bars, list_row};
use crate::view::{Ui, avatar, line, list};
use crate::{font, theme};

/// The lines' heights: a line of each one's type, which together fill a row.
const NAME_LINE: u32 = 24;
const ROUTE_LINE: u32 = ROW - NAME_LINE;

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let node = state.node;
    list(ui, |ui| {
        add_row(ui, m, "Add peer", keys::ADD_PEER)
            .on_press(super::in_section(Section::Peers, State::open_add_peer));
        ui.list(
            node.peer_count(),
            Extent::Fixed(ROW),
            |i| keys::peer(node.peer_at(i).unwrap_or_default()),
            |ui, i, key| {
                if let Some(peer) = node.peer_at(i).and_then(|id| node.peer(id)) {
                    row(ui, m, key, &peer);
                }
            },
        );
    })
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_key(|s, key| match key {
        // Back, or the arrow toward the rail.
        Key::Backspace | Key::LeftArrow => {
            s.focus_rail();
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
}

/// A peer's row: their avatar, then their name over how far away they are.
/// A peer not known to be anywhere has their name alone, in the middle.
#[inline(never)]
fn row(ui: &mut Ui, m: &'static Metrics, key: FocusKey, peer: &PeerSummary) {
    let id = peer.id;
    list_row(ui, key, RowLook::default(), |ui, _| {
        ui.column(|ui| {
            let name = if peer.hops.is_some() { NAME_LINE } else { ROW };
            band(ui, name, |ui| {
                ui.row(|ui| {
                    line(ui, peer.name.as_str(), &font::SEMIBOLD, m.body, theme::TEXT);
                    ui.spacer();
                    line(
                        ui,
                        peer.heard.as_str(),
                        &font::SEMIBOLD,
                        m.small,
                        theme::TEXT_TERTIARY,
                    )
                    .no_shrink();
                })
                .gap(4)
                .align_children(Align::Center)
                .pad_right(10)
                .fill_width();
            });
            if let Some(hops) = peer.hops {
                band(ui, ROUTE_LINE, |ui| {
                    ui.row(|ui| {
                        if let Some(lit) = peer.signal.filter(|_| hops == 1) {
                            bars(ui, lit, theme::GREEN);
                        }
                        line(
                            ui,
                            hops_text(hops).as_str(),
                            &font::REGULAR,
                            m.secondary,
                            theme::TEXT_TERTIARY,
                        );
                    })
                    .gap(6)
                    .align_children(Align::Center);
                });
            }
        })
        .pad_left(TEXT_X)
        .fill_width()
        .height(ROW);
        ui.stack(|ui| avatar(ui, &peer.avatar, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
    .on_press(super::in_section(Section::Peers, move |s| s.open_peer(id)));
}
