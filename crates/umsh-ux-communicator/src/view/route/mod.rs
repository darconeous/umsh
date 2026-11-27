//! A saved peer's Route and Ping screens, and the path between this device
//! and the peer that both list.

use crate::model::State;
use crate::nav::Screen;
use crate::view::Ui;

mod path;
mod ping;
// One file per screen, the Route screen's among them.
#[allow(clippy::module_inception)]
mod route;

/// The rows of the Route and Ping screens, and the step the wheel scrolls
/// them by where nothing takes focus.
const ROW: u32 = 34;

/// The body of the route screen `state` shows: Route while it is not being
/// edited, or Ping. Each draws nothing where the peer is gone.
#[inline(never)]
pub(crate) fn body(state: &State, ui: &mut Ui) {
    match state.screen() {
        Screen::Route {
            peer, edit: None, ..
        } => route::view(state, ui, *peer),
        Screen::Ping { peer, earlier, .. } => ping::view(state, ui, *peer, earlier),
        _ => {}
    }
}
