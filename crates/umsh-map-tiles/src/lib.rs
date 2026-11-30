//! Map tiles for UMSH communicators.
//!
//! Tiles are standard 256×256 Web Mercator XYZ PNGs stored as
//! `/tiles/{z}/{x}/{y}.png`, the layout MeshCore uses. This crate holds the
//! board-independent half of drawing them:
//!
//! - [`png`]: a streaming PNG decoder into RGB565 (big-endian, as the
//!   framebuffer stores it) that consumes the file as it is read and can stop
//!   after a few rows, so a decode never starves the radio on a shared
//!   executor.
//! - [`store`]: the [`TileStore`] trait a filesystem implements, and
//!   [`FsStore`] over a host directory (feature `std`).
//! - [`cache`]: a fixed set of decoded tile slots plus a bounded set of tiles
//!   known to be missing.
//! - [`loader`]: walks the UI's wanted set in load order and fills the cache.
//! - [`shared`]: the cache, what the map shows, and the store's levels, as
//!   the interface and the loading task share them.
//! - [`driver`]: the loop that task runs.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod cache;
pub mod driver;
pub mod loader;
pub mod png;
pub mod shared;
pub mod store;

pub use cache::{Cache, SlotId, TileKey, Wanted};
pub use loader::{CacheAccess, LoadOutcome, Loader, load_order};
pub use png::{Decoder, Paper};
pub use shared::{SharedTiles, UPSCALE, ancestor};
#[cfg(feature = "std")]
pub use store::FsStore;
pub use store::{TileColumn, TileStore};

/// Edge length of a tile in pixels.
pub const TILE_SIZE: usize = 256;

/// Bytes in one decoded tile: 256 × 256 RGB565 pixels.
pub const TILE_BYTES: usize = TILE_SIZE * TILE_SIZE * 2;

/// The deepest zoom level a store reports.
pub const MAX_STORE_ZOOM: u8 = 31;

/// Why a tile is not drawn. Every cause is counted by the [`Loader`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Missing {
    /// No such file (or zoom or column directory).
    NotFound,
    /// The store failed to read.
    Io,
    /// Not a PNG at all (for example JPEG bytes in a `.png`).
    NotPng,
    /// 16 bits per sample.
    SixteenBit,
    /// Adam7 interlacing.
    Interlaced,
    /// Not 256×256.
    WrongSize,
    /// A malformed PNG: bad chunk, header, filter or compressed data.
    Corrupt,
    /// The file ended before the image did.
    Truncated,
}

impl Missing {
    /// Number of causes.
    pub const COUNT: usize = 8;

    /// Every cause, in [`Missing::index`] order.
    pub const ALL: [Missing; Self::COUNT] = [
        Missing::NotFound,
        Missing::Io,
        Missing::NotPng,
        Missing::SixteenBit,
        Missing::Interlaced,
        Missing::WrongSize,
        Missing::Corrupt,
        Missing::Truncated,
    ];

    /// Whether a tile missing for this cause stays missing until the store
    /// is mounted again. A read that failed may well work the next time.
    pub const fn lasting(self) -> bool {
        !matches!(self, Missing::Io)
    }

    /// A dense index for counting.
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Missing tiles counted by cause.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct MissingCounts([u32; Missing::COUNT]);

impl MissingCounts {
    /// Count one more tile missing for `cause`.
    pub fn record(&mut self, cause: Missing) {
        let n = &mut self.0[cause.index()];
        *n = n.saturating_add(1);
    }

    /// Tiles counted for `cause`.
    pub fn get(&self, cause: Missing) -> u32 {
        self.0[cause.index()]
    }

    /// Tiles counted for every cause.
    pub fn total(&self) -> u32 {
        self.0.iter().fold(0u32, |a, n| a.saturating_add(*n))
    }
}

/// A future that is pending once, so the executor runs other tasks.
pub(crate) struct YieldNow(bool);

pub(crate) fn yield_now() -> YieldNow {
    YieldNow(false)
}

impl core::future::Future for YieldNow {
    type Output = ();

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if self.0 {
            core::task::Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        }
    }
}
