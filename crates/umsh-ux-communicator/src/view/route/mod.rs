//! A saved peer's Route and Ping screens: the path between this device
//! and the peer that Route lists, both ways a ping crossed that Ping
//! lists, and the sheet: the route editor, a repeater's Neighbors, and Add
//! hop.

use crate::model::State;
use crate::nav::Screen;
use crate::view::Ui;

// Details lists repeaters as a path's stops are drawn.
pub(super) mod path;
mod ping;
mod two_way;
// One file per screen, the Route screen's among them.
#[allow(clippy::module_inception)]
mod route;
mod sheet;

/// The rows of the Route and Ping screens, and the step the wheel scrolls
/// them by where nothing takes focus.
const ROW: u32 = 34;

/// The body of the route screen `state` shows: Route, its editor, Ping,
/// Neighbors, or Add hop. Each draws nothing where the peer is gone.
#[inline(never)]
pub(crate) fn body(state: &State, ui: &mut Ui) {
    match state.screen() {
        Screen::Route {
            peer, edit: None, ..
        } => route::view(state, ui, *peer),
        Screen::Ping { peer, earlier, .. } => ping::view(state, ui, *peer, earlier),
        Screen::Route { edit: Some(_), .. } | Screen::Neighbors { .. } => sheet::view(state, ui),
        _ => {}
    }
}
