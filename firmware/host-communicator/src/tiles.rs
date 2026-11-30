//! Map tiles from a folder laid out as a communicator's SD card, read by
//! the same loop a board's tile task runs, polled between frames.

use std::cell::Cell;
use std::convert::Infallible;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::{Duration, Instant};

use umsh_map_tiles::driver::{self, Event};
use umsh_map_tiles::{Cache, FsStore, Loader, SharedTiles};
use umsh_ux_communicator::map::PAPER;

/// Decoded tiles kept: as many as a board keeps.
const SLOTS: usize = 12;
/// Rows decoded between yields, as on a board.
const ROWS_PER_STEP: usize = 16;

/// Set when the loop asks to be polled again.
#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The tiles under `card/tiles`, and the loop that reads them.
pub struct Tiles {
    shared: &'static SharedTiles,
    run: Pin<Box<dyn Future<Output = Infallible>>>,
    woken: Arc<Woken>,
    arrived: Rc<Cell<bool>>,
}

impl Tiles {
    /// The tiles of the card folder `card`.
    pub fn new(card: &Path) -> Self {
        let shared: &'static SharedTiles = Box::leak(Box::new(SharedTiles::new(Cache::new(SLOTS))));
        let mut store = FsStore::new(card);
        let arrived = Rc::new(Cell::new(false));
        let run = {
            let arrived = arrived.clone();
            async move {
                let mut loader = Loader::new(PAPER, ROWS_PER_STEP);
                driver::run(shared, &mut store, &mut loader, |event| match event {
                    Event::Zooms(_) | Event::Tile(_) => arrived.set(true),
                })
                .await
            }
        };
        let woken = Arc::new(Woken::default());
        // Polled once to start.
        woken.0.store(true, Ordering::SeqCst);
        Self {
            shared,
            run: Box::pin(run),
            woken,
            arrived,
        }
    }

    /// What the interface reads tiles from and tells what the map shows.
    pub fn shared(&self) -> &'static SharedTiles {
        self.shared
    }

    /// Runs the loop until it waits for the map to change, or for at most
    /// `budget`. Returns whether a tile arrived, or the card's levels were
    /// read, so the map is painted again.
    pub fn pump(&mut self, budget: Option<Duration>) -> bool {
        let began = Instant::now();
        let waker = Waker::from(self.woken.clone());
        let mut cx = Context::from_waker(&waker);
        while self.woken.0.swap(false, Ordering::SeqCst) {
            // It never ends.
            let _ = self.run.as_mut().poll(&mut cx);
            if budget.is_some_and(|budget| began.elapsed() >= budget) {
                break;
            }
        }
        self.arrived.replace(false)
    }
}
