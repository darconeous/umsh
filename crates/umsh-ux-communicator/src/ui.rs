//! What a board and the tests reach of the screens' layout, and the empty
//! Buoyant view [`Shell`](crate::shell::Shell) still runs: every screen is
//! drawn by `umsh-embedded-gui` ([`crate::dual`]).

use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use crate::model::State;

pub use crate::view::{level_steps, picker_geometry, picker_spot};

/// What Buoyant draws: nothing, the engine owning every body. A
/// [`Shell`](crate::shell::Shell) still needs a view to run.
#[must_use]
pub fn root_view(_: &State) -> impl View<Rgb565, State> + use<> {
    EmptyView
}
