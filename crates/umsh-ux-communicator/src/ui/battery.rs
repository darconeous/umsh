//! Battery: its charge, what external power is doing, the cell's voltage,
//! and what a fuel gauge adds, each where the board reads it.

use buoyant::view::prelude::*;
use embedded_graphics::pixelcolor::Rgb565;

use super::setting::{page, readout};
use crate::model::State;
use crate::settings_text::battery::{NAMES, shown, text};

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
    // Only the reading and which rows it fills are held; each row's text
    // is written as the row is built.
    let reading = state.battery;
    let (places, count) = shown(&reading);
    page(
        m,
        "Battery",
        ForEach::<{ NAMES.len() }>::new_vertical(&INDICES[..count], move |&i| {
            let place = usize::from(places[i]);
            readout(m, NAMES[place], &text(&reading, place), ROW)
        }),
    )
}
