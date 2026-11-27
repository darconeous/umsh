//! Statistics: how long the device has run, the airtime it has spent, and
//! the traffic it has counted, each where the device keeps it. They are
//! read again every few seconds while shown.

use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use super::setting::{page, readout};
use crate::model::State;
use crate::settings_text::statistics::{NAMES, readouts};

const ROW: u32 = 36;

/// Indices `ForEach` can hold without borrowing the state.
static INDICES: [usize; NAMES.len()] = {
    let mut a = [0; NAMES.len()];
    let mut i = 0;
    while i < a.len() {
        a[i] = i;
        i += 1;
    }
    a
};

pub fn view(state: &State) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    let shown = readouts(&state.node.statistics(), state.node.radio().airtime);
    page(
        m,
        "Statistics",
        ForEach::<{ NAMES.len() }>::new_vertical(&INDICES[..shown.len()], move |&i| {
            let (place, value) = &shown[i];
            readout(m, NAMES[*place], value, ROW)
        }),
    )
}
