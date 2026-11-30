//! The task that keeps a map's tiles loaded: it waits for a map to be
//! shown, reads the store's levels, loads what the map shows, and starts
//! over whenever that changes.
//!
//! It needs nothing of the executor but a waker, so a board's task and the
//! host simulator run the same loop.

use core::convert::Infallible;

use crate::cache::TileKey;
use crate::loader::{LoadOutcome, Loader};
use crate::shared::SharedTiles;
use crate::store::TileStore;

/// What the driver tells the interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// The store's levels were read: bit `z` set for level `z`.
    Zooms(u32),
    /// A tile was decoded and can be drawn.
    Tile(TileKey),
}

/// Loads `tiles` from `store` for as long as it runs. The store is read for
/// its levels when a map is first shown, and again on each later showing
/// while it holds none, so a card put in later is found; a store that says
/// it is gone holds none until then. `on_event` runs
/// after each read and each tile, with no borrow of the cache held.
pub async fn run<S: TileStore>(
    tiles: &SharedTiles,
    store: &mut S,
    loader: &mut Loader,
    mut on_event: impl FnMut(Event),
) -> Infallible {
    let mut was_shown = false;
    loop {
        let seen = tiles.changes();
        if tiles.shown().is_none() {
            was_shown = false;
            tiles.changed(seen).await;
            continue;
        }
        if !was_shown && tiles.zooms() == 0 {
            let zooms = store.zooms().await;
            tiles.set_zooms(Some(zooms));
            on_event(Event::Zooms(zooms));
        }
        was_shown = true;
        let outcome = loader
            .load(store, tiles.cache(), |key| on_event(Event::Tile(key)))
            .await;
        if store.take_gone() {
            // Nothing more is read until a map is shown again; what was
            // missing may be there then.
            tiles.set_zooms(None);
            tiles.cache().borrow_mut().remount();
            on_event(Event::Zooms(0));
            continue;
        }
        if outcome == LoadOutcome::Complete {
            tiles.changed(seen).await;
        }
    }
}
