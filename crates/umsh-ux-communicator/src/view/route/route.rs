//! The route the next message to a saved peer takes: this device, the
//! repeaters it names, and the peer, then when a send on it was last
//! acknowledged, Edit route, and Reset route. A route chosen by hand also
//! says how far it floods past its last repeater and how long it is held,
//! and Clear manual route takes Reset route's place. With none learned,
//! Ping, which is how one is. The wheel stops on each repeater, which a
//! press opens or asks who it is; Backspace goes back.

use heapless::Vec;
use umsh_embedded_gui::prelude::*;

use super::ROW;
use super::path::{self, Heard, Path, PathRow};
use crate::model::{Leg, PeerId, PeerRoute, RouteKind, State, flood_text, route_text};
use crate::nav::keys;
use crate::theme;
use crate::view::Ui;
use crate::view::header::{about, titled};
use crate::view::setting::{End, Readout, Row, Value, titled_page};

/// One row of the Route screen.
#[derive(Clone, Copy)]
enum Entry {
    Path(PathRow),
    /// How far a route held by hand floods past its last repeater.
    Floods,
    /// How long it is held for yet.
    Held,
    Confirmed,
    Edit,
    /// Reset route, or Clear manual route.
    Reset,
    Ping,
}

impl Entry {
    fn key(self) -> FocusKey {
        match self {
            Self::Path(row) => row.key(),
            Self::Floods => keys::ROUTE_FLOODS,
            Self::Held => keys::ROUTE_HELD,
            Self::Confirmed => keys::ROUTE_CONFIRMED,
            Self::Edit => keys::ROUTE_EDIT,
            Self::Reset => keys::ROUTE_RESET,
            Self::Ping => keys::ROUTE_PING,
        }
    }
}

/// The path's rows and the six after them.
const ENTRIES: usize = path::ROWS + 6;

/// The route to the saved peer `id`, as the node holds it: nothing where
/// the peer is gone.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, id: PeerId) {
    let Some(peer) = state.peer(id) else {
        return;
    };
    let m = state.metrics();
    let route = state.node.peer_route(id);
    let route = route.as_ref();
    let kind = route.map(|r| r.kind);
    let held = kind.is_some_and(|kind| kind != RouteKind::Unknown);
    let path = Path {
        peer: &peer,
        repeaters: match route {
            Some(route) if held => route.repeaters.as_slice(),
            _ => &[],
        },
        unnamed: Some(route.filter(|_| held).map_or(0, |r| r.unnamed)),
        heard: heard(route),
        identifying: state.identifying(),
        phase: state.spinner_phase(),
        dim: !held,
    };
    let confirmed = route.and_then(|r| r.confirmed.as_ref()).filter(|_| held);
    let manual = route.and_then(|r| r.manual.as_ref()).filter(|_| held);
    let mut entries: Vec<Entry, ENTRIES> = path.rows().into_iter().map(Entry::Path).collect();
    if manual.is_some() {
        _ = entries.push(Entry::Floods);
        _ = entries.push(Entry::Held);
    }
    if confirmed.is_some() {
        _ = entries.push(Entry::Confirmed);
    }
    _ = entries.push(Entry::Edit);
    if held {
        _ = entries.push(Entry::Reset);
    }
    if kind == Some(RouteKind::Unknown) {
        _ = entries.push(Entry::Ping);
    }
    let text = route.map(route_text).unwrap_or_default();
    let head = |ui: &mut Ui| {
        titled(ui, m, "Route", theme::TEXT, None, State::back, |ui| {
            if !text.is_empty() {
                about(ui, m, text.as_str());
            }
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
                Entry::Path(row) => path::row(ui, m, &path, row),
                Entry::Floods => {
                    // Past no repeater, the flood starts from this device.
                    let name = if kind == Some(RouteKind::Direct) {
                        "Flood"
                    } else {
                        "Then flood"
                    };
                    let hops = manual.map(|manual| flood_text(manual.flood_hops));
                    let value = hops.as_ref().map(|hops| Value::Shown(hops));
                    Readout::new(name).value(value).height(ROW).show(ui, m);
                }
                Entry::Held => {
                    let left = manual.map(|manual| Value::Shown(&manual.left));
                    Readout::new("Held").value(left).height(ROW).show(ui, m);
                }
                Entry::Confirmed => {
                    let value = confirmed.map(|confirmed| Value::Shown(confirmed));
                    Readout::new("Confirmed")
                        .value(value)
                        .height(ROW)
                        .show(ui, m);
                }
                Entry::Edit => {
                    Row::new("Edit route", key)
                        .end(End::Chevron)
                        .height(ROW)
                        .show(ui, m)
                        .on_press(State::edit_route);
                }
                Entry::Reset => {
                    let name = if manual.is_some() {
                        "Clear manual route"
                    } else {
                        "Reset route"
                    };
                    Row::new(name, key)
                        .danger()
                        .height(ROW)
                        .show(ui, m)
                        .on_press(State::reset_route);
                }
                Entry::Ping => {
                    Row::new("Ping", key)
                        .end(End::Chevron)
                        .height(ROW)
                        .show(ui, m)
                        .on_press(State::open_ping);
                }
            },
        );
    });
}

/// How the hops of `route`'s path were heard: only a direct route's one
/// hop, by this device, says.
fn heard(route: Option<&PeerRoute>) -> Heard {
    let mut heard = Heard::new();
    if let Some(route) = route.filter(|route| route.kind == RouteKind::Direct) {
        _ = heard.push(route.signal.map(Leg::Heard));
    }
    heard
}
