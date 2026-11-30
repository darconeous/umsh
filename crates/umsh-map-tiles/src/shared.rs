//! The tiles one map shows, shared between the interface, which paints them
//! and says what it shows, and the task that loads them.
//!
//! Both run on one executor: the cache sits in a `RefCell`, and neither side
//! holds a borrow across an await, so the interface reads a tile through a
//! short borrow between the loader's steps.

use core::cell::{Cell, RefCell};
use core::future::poll_fn;
use core::task::{Poll, Waker};

use crate::cache::{Cache, Wanted};

/// How many levels above the view a tile is enlarged from where the store
/// lacks the view's own level; past that, nothing is drawn.
pub const UPSCALE: u8 = 2;

/// The level a view at zoom `z` draws its tiles from, given the levels the
/// store holds (`zooms`, bit `z` set for level `z`): `z` itself, else the
/// nearest level up to [`UPSCALE`] above it.
pub fn ancestor(z: u8, zooms: u32) -> Option<u8> {
    (0..=UPSCALE.min(z))
        .map(|up| z - up)
        .find(|&at| at < 32 && zooms & (1 << at) != 0)
}

impl Wanted {
    /// The same view at level `z`, at or above its own: the tiles holding
    /// it there, and its center in that level's pixels.
    pub fn at_level(self, z: u8) -> Wanted {
        let up = u32::from(self.z.saturating_sub(z));
        Wanted {
            z: self.z.min(z),
            x0: self.x0 >> up,
            x1: self.x1 >> up,
            y0: self.y0 >> up,
            y1: self.y1 >> up,
            center_x: self.center_x >> up,
            center_y: self.center_y >> up,
            pan_x: self.pan_x,
            pan_y: self.pan_y,
            up: self.up.saturating_sub(up as u8),
        }
    }
}

/// A map's tiles: the decoded cache, what the map shows, and the levels the
/// store holds.
pub struct SharedTiles {
    cache: RefCell<Cache>,
    /// What the map shows, at the view's own zoom; `None` while no map is.
    view: Cell<Option<Wanted>>,
    /// The levels the store holds, once read.
    zooms: Cell<Option<u32>>,
    /// Counts changes to `view`, for [`SharedTiles::changed`].
    changes: Cell<u32>,
    waker: Cell<Option<Waker>>,
}

impl SharedTiles {
    /// Tiles decoded into `cache`, nothing shown, the store not yet read.
    pub fn new(cache: Cache) -> Self {
        SharedTiles {
            cache: RefCell::new(cache),
            view: Cell::new(None),
            zooms: Cell::new(None),
            changes: Cell::new(0),
            waker: Cell::new(None),
        }
    }

    /// The levels the store holds: 0 until it is read.
    pub fn zooms(&self) -> u32 {
        self.zooms.get().unwrap_or(0)
    }

    /// Runs `f` over decoded tile (`z`, `x`, `y`), RGB565 big-endian, when it
    /// is here.
    pub fn tile<R>(&self, z: u8, x: u32, y: u32, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let cache = self.cache.try_borrow().ok()?;
        cache.tile(z, x, y).map(f)
    }

    /// The map shows `view`, at its own zoom, or nothing. The cache is asked
    /// for the level it draws from, and the loader woken.
    pub fn show(&self, view: Option<Wanted>) {
        if self.view.get() == view {
            return;
        }
        self.view.set(view);
        self.remap();
        self.changes.set(self.changes.get().wrapping_add(1));
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// What the map shows, at its own zoom.
    pub fn shown(&self) -> Option<Wanted> {
        self.view.get()
    }

    /// The store's levels were read (`None`: it is gone). The cache is asked
    /// again for what is shown, from the levels there are.
    pub fn set_zooms(&self, zooms: Option<u32>) {
        self.zooms.set(zooms);
        self.remap();
    }

    /// The cache, for [`Loader::load`](crate::Loader::load).
    pub fn cache(&self) -> &RefCell<Cache> {
        &self.cache
    }

    /// Changes so far, for [`SharedTiles::changed`].
    pub fn changes(&self) -> u32 {
        self.changes.get()
    }

    /// Waits until what is shown changes from what it was at `seen`
    /// changes.
    pub async fn changed(&self, seen: u32) {
        poll_fn(|cx| {
            if self.changes.get() != seen {
                Poll::Ready(())
            } else {
                self.waker.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await;
    }

    fn remap(&self) {
        let wanted = self
            .view
            .get()
            .zip(self.zooms.get())
            .and_then(|(view, zooms)| ancestor(view.z, zooms).map(|z| view.at_level(z)));
        let mut cache = self.cache.borrow_mut();
        match wanted {
            Some(wanted) => cache.set_wanted(wanted),
            None => cache.clear_wanted(),
        }
    }
}
