//! First run: what to call this node, its radio profile, and its time
//! zone, then Add peer. The name may be left empty, and peers then see the
//! bare hint; the profile is needed before the radio sends.

use buoyant::match_view;
use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use crate::model::State;
use crate::nav::SetupPage;

pub fn view(state: &State, page: &SetupPage) -> impl View<Rgb565, State> + use<> {
    match_view!(page, {
        SetupPage::Zone { find } => super::clock::zone_list(state, find, "Time zone"),
        // The engine's: Name, Profile and Done.
        _ => EmptyView,
    })
}
