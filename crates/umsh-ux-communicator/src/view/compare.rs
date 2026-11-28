//! The fixture's screens as the engine paints them, for the view tests
//! that look at their pixels.

extern crate std;

use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use core::time::Duration;

use umsh_embedded_gui::{Framebuffer, Gui};

use super::Ui;
use crate::board::Board;
use crate::fixture::{self, Store};
use crate::model::State;

/// The fixture's state on `board`, changed by `set`.
pub(crate) fn state(board: &'static Board, set: impl FnOnce(&mut State)) -> State {
    let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
    let mut state = fixture::state(store, board);
    set(&mut state);
    state
}

/// The whole screen as the engine paints it for `state`, built by `build`
/// in place of the root where one is given.
pub(crate) fn engine(mut state: State, build: Option<fn(&State, &mut Ui)>) -> Vec<u16> {
    let mut config = super::config(state.board);
    if let Some(build) = build {
        config.build = build;
    }
    let (w, h) = (config.size.width, config.size.height);
    let mut gui = Gui::new(config);
    gui.settle(&mut state, Duration::ZERO);
    let mut bytes = vec![0u8; (w * h * 2) as usize];
    let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
    bytes
        .chunks(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .collect()
}
