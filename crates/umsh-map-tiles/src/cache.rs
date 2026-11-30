//! Decoded tiles, and the tiles known to be missing.

use alloc::vec;
use alloc::vec::Vec;

use crate::TILE_BYTES;

/// One tile's address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TileKey {
    pub z: u8,
    pub x: u32,
    pub y: u32,
}

/// The tiles the UI wants: one zoom level and a rectangle of tiles, already
/// mapped to the ancestor level when the store lacks the view's own.
///
/// Columns wrap around the antimeridian: `x0` is a column of the level, and
/// `x1` may run past its last into the columns from 0 again, each counted
/// once however far it runs. `center_x` is measured along the same
/// unwrapped columns.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wanted {
    pub z: u8,
    /// First and last tile column, inclusive, unwrapped.
    pub x0: u32,
    pub x1: u32,
    /// First and last tile row, inclusive.
    pub y0: u32,
    pub y1: u32,
    /// The view center in pixels at zoom `z` (tile index × 256 + offset).
    pub center_x: u64,
    pub center_y: u64,
    /// The pan direction, each axis −1, 0 or 1 (y grows southward).
    pub pan_x: i8,
    pub pan_y: i8,
    /// How many levels above `z` a tile missing at `z` may be drawn from.
    pub up: u8,
}

impl Wanted {
    /// Columns (and rows) at this level.
    pub fn side(&self) -> u64 {
        1 << self.z.min(crate::MAX_STORE_ZOOM)
    }

    /// How many distinct columns are visible: never more than there are.
    pub fn columns(&self) -> u64 {
        (u64::from(self.x1.saturating_sub(self.x0)) + 1).min(self.side())
    }

    /// Whether `key` is one of the visible tiles.
    pub fn contains(&self, key: TileKey) -> bool {
        key.z == self.z
            && self.column_offset(key.x, 0) < self.columns()
            && (self.y0..=self.y1).contains(&key.y)
    }

    /// Whether `key` is visible or in the one-tile ring around them.
    pub fn near(&self, key: TileKey) -> bool {
        key.z == self.z
            && self.column_offset(key.x, 1) < (self.columns() + 2).min(self.side())
            && (self.y0.saturating_sub(1)..=self.y1.saturating_add(1)).contains(&key.y)
    }

    /// Whether `key` is an ancestor, no more than `up` levels above, of a
    /// tile near the view that is among `missing`, with every level between
    /// missing too: the nearest there is, drawn in its place.
    pub fn stands_in(&self, key: TileKey, missing: &[TileKey]) -> bool {
        if key.z >= self.z || self.z - key.z > self.up {
            return false;
        }
        let up = self.z - key.z;
        let above = |m: TileKey, by: u8| TileKey {
            z: m.z - by,
            x: m.x >> by,
            y: m.y >> by,
        };
        missing.iter().any(|&m| {
            m.z == self.z
                && self.near(m)
                && above(m, up) == key
                && (1..up).all(|by| missing.contains(&above(m, by)))
        })
    }

    /// Whether `other` shows the same tiles, wherever in them its center
    /// is and whichever way it pans.
    pub fn same_tiles(&self, other: &Wanted) -> bool {
        (self.z, self.x0, self.x1, self.y0, self.y1)
            == (other.z, other.x0, other.x1, other.y0, other.y1)
    }

    /// How many columns east of `margin` columns west of `x0` column `x`
    /// is, around the level.
    fn column_offset(&self, x: u32, margin: u64) -> u64 {
        let side = self.side();
        (u64::from(x) + side + margin - u64::from(self.x0) % side) % side
    }
}

/// A slot being filled, from [`Cache::begin_fill`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotId(usize);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Empty,
    /// Being decoded into; never handed to the UI.
    Filling,
    Ready,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    key: TileKey,
    state: State,
    /// The wanted-set tick this tile was last wanted at.
    wanted_at: u32,
}

/// Tiles known to be missing on this mount: a ring, oldest out.
pub const NEGATIVE_CAPACITY: usize = 64;

/// Decoded tiles in a fixed set of slots, each [`TILE_BYTES`].
///
/// A slot in the current wanted set is never evicted; otherwise the slot
/// least recently wanted goes first.
pub struct Cache {
    data: Vec<u8>,
    slots: Vec<Slot>,
    wanted: Option<Wanted>,
    generation: u32,
    tick: u32,
    negative: [TileKey; NEGATIVE_CAPACITY],
    negative_len: usize,
    negative_next: usize,
}

const NO_KEY: TileKey = TileKey {
    z: u8::MAX,
    x: u32::MAX,
    y: u32::MAX,
};

impl Cache {
    /// A cache of `slots` tiles. The pixels are one zeroed allocation.
    pub fn new(slots: usize) -> Self {
        Cache {
            data: vec![0; slots * TILE_BYTES],
            slots: vec![
                Slot {
                    key: NO_KEY,
                    state: State::Empty,
                    wanted_at: 0,
                };
                slots
            ],
            wanted: None,
            generation: 0,
            tick: 0,
            negative: [NO_KEY; NEGATIVE_CAPACITY],
            negative_len: 0,
            negative_next: 0,
        }
    }

    /// Number of slots.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// A decoded tile, RGB565 big-endian, rows top to bottom. A tile still
    /// being decoded is not returned.
    pub fn tile(&self, z: u8, x: u32, y: u32) -> Option<&[u8]> {
        let key = TileKey { z, x, y };
        let i = self
            .slots
            .iter()
            .position(|s| s.state == State::Ready && s.key == key)?;
        Some(&self.data[i * TILE_BYTES..(i + 1) * TILE_BYTES])
    }

    /// Whether `key` is decoded or being decoded.
    pub fn has(&self, key: TileKey) -> bool {
        self.slots
            .iter()
            .any(|s| s.state != State::Empty && s.key == key)
    }

    /// Replace the wanted set. A change bumps [`Cache::generation`], which
    /// stops a load in progress at the next tile.
    ///
    /// A change of tiles starts a new round: what it shows and its ring are
    /// wanted now, and what the last round wanted besides may go. A move
    /// within the same tiles (its center, or which way it pans) only orders
    /// the load anew, so a pan never evicts the ring it already holds.
    pub fn set_wanted(&mut self, wanted: Wanted) {
        if self.wanted == Some(wanted) {
            return;
        }
        let same_tiles = self.wanted.is_some_and(|was| was.same_tiles(&wanted));
        self.wanted = Some(wanted);
        self.generation = self.generation.wrapping_add(1);
        if same_tiles {
            return;
        }
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let missing = &self.negative[..self.negative_len];
        for s in &mut self.slots {
            if s.state != State::Empty && (wanted.near(s.key) || wanted.stands_in(s.key, missing)) {
                s.wanted_at = tick;
            }
        }
    }

    /// Want nothing: no map is shown. Stops a load in progress at the next
    /// tile, as [`Cache::set_wanted`] does. Decoded tiles stay.
    pub fn clear_wanted(&mut self) {
        if self.wanted.take().is_some() {
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// The current wanted set.
    pub fn wanted(&self) -> Option<Wanted> {
        self.wanted
    }

    /// Changes whenever the wanted set does.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Claim a slot for `key` and mark it filling. An empty slot is taken
    /// first, then the least recently wanted decoded tile that is neither
    /// in the wanted set nor drawn in place of one missing from it. A tile
    /// of the ring takes none this round wants (so the ring never evicts
    /// itself); a visible tile, or one drawn in place of a visible tile
    /// missing, may take the ring's. `None` when no slot may go, or `key`
    /// is already here.
    pub fn begin_fill(&mut self, key: TileKey) -> Option<SlotId> {
        if self.has(key) {
            return None;
        }
        let i = match self.slots.iter().position(|s| s.state == State::Empty) {
            Some(i) => i,
            None => {
                let wanted = self.wanted;
                let tick = self.tick;
                let missing = &self.negative[..self.negative_len];
                let kept = |key: TileKey| {
                    wanted.is_some_and(|w| w.contains(key) || w.stands_in(key, missing))
                };
                let visible = kept(key);
                self.slots
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        s.state == State::Ready && (visible || s.wanted_at != tick) && !kept(s.key)
                    })
                    .max_by_key(|(_, s)| tick.wrapping_sub(s.wanted_at))
                    .map(|(i, _)| i)?
            }
        };
        self.slots[i] = Slot {
            key,
            state: State::Filling,
            wanted_at: self.tick,
        };
        Some(SlotId(i))
    }

    /// The pixels of a slot being filled.
    pub fn slot_mut(&mut self, id: SlotId) -> &mut [u8] {
        debug_assert_eq!(self.slots[id.0].state, State::Filling);
        &mut self.data[id.0 * TILE_BYTES..(id.0 + 1) * TILE_BYTES]
    }

    /// The slot's tile is complete: hand it to the UI.
    pub fn publish(&mut self, id: SlotId) {
        debug_assert_eq!(self.slots[id.0].state, State::Filling);
        self.slots[id.0].state = State::Ready;
    }

    /// The slot's tile failed: free it.
    pub fn abandon(&mut self, id: SlotId) {
        debug_assert_eq!(self.slots[id.0].state, State::Filling);
        self.slots[id.0] = Slot {
            key: NO_KEY,
            state: State::Empty,
            wanted_at: 0,
        };
    }

    /// Whether `key` is known to be missing on this mount.
    pub fn is_missing(&self, key: TileKey) -> bool {
        self.negative[..self.negative_len].contains(&key)
    }

    /// Remember that `key` is missing, dropping the oldest when full.
    pub fn mark_missing(&mut self, key: TileKey) {
        if self.is_missing(key) {
            return;
        }
        self.negative[self.negative_next] = key;
        self.negative_next = (self.negative_next + 1) % NEGATIVE_CAPACITY;
        self.negative_len = (self.negative_len + 1).min(NEGATIVE_CAPACITY);
    }

    /// Tiles remembered as missing.
    pub fn missing_len(&self) -> usize {
        self.negative_len
    }

    /// The store was mounted again: forget which tiles were missing. Decoded
    /// tiles stay.
    pub fn remount(&mut self) {
        self.negative_len = 0;
        self.negative_next = 0;
    }
}
