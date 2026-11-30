//! Filling the cache from a store, in the order the view needs tiles.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use embedded_io_async::Read;

use crate::cache::{Cache, SlotId, TileKey, Wanted};
use crate::png::{Decoder, Paper, Status};
use crate::store::{TileColumn, TileStore};
use crate::{Missing, MissingCounts, yield_now};

/// Bytes read from a tile file at a time: one card block.
pub const READ_BYTES: usize = 512;

/// The most tile columns or rows a wanted set covers; a larger rectangle is
/// cut to this many from its first column and row.
pub const MAX_SPAN: u32 = 16;

/// Short access to the cache. The loader never holds it across an await, so
/// the UI can read tiles while one is being decoded.
pub trait CacheAccess {
    fn with<R>(&self, f: impl FnOnce(&mut Cache) -> R) -> R;
}

impl CacheAccess for RefCell<Cache> {
    fn with<R>(&self, f: impl FnOnce(&mut Cache) -> R) -> R {
        f(&mut self.borrow_mut())
    }
}

/// How a [`Loader::load`] ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoadOutcome {
    /// Every wanted tile is decoded or known missing, or the ring stopped
    /// because no slot was free for it.
    Complete,
    /// The wanted set changed; load again.
    Interrupted,
}

#[derive(Clone, Copy)]
struct Scored {
    key: TileKey,
    visible: bool,
    /// Lower loads first.
    rank: (i8, u128),
}

/// Loads the cache's wanted set from a store, one tile at a time.
pub struct Loader {
    decoder: Decoder,
    paper: Paper,
    rows_per_step: usize,
    buf: Vec<u8>,
    order: Vec<(TileKey, bool)>,
    scored: Vec<Scored>,
    counts: MissingCounts,
}

impl Loader {
    /// A loader compositing transparency over `paper`, yielding to the
    /// executor after every `rows_per_step` decoded rows.
    pub fn new(paper: Paper, rows_per_step: usize) -> Self {
        Loader {
            decoder: Decoder::new(),
            paper,
            rows_per_step: rows_per_step.max(1),
            buf: vec![0; READ_BYTES],
            order: Vec::new(),
            scored: Vec::new(),
            counts: MissingCounts::default(),
        }
    }

    /// Missing tiles counted by cause, since this loader was made.
    pub fn counts(&self) -> MissingCounts {
        self.counts
    }

    /// Load the cache's current wanted set: the visible tiles nearest the
    /// center first, then the nearest ancestor the store has of each it
    /// lacks (no more than the set's `up` levels above), then the ring
    /// around them, toward the pan first, each stretch grouped by column.
    /// `on_tile` runs after each tile is published.
    pub async fn load<S: TileStore, C: CacheAccess>(
        &mut self,
        store: &mut S,
        cache: &C,
        mut on_tile: impl FnMut(TileKey),
    ) -> LoadOutcome {
        let (wanted, generation) = cache.with(|c| (c.wanted(), c.generation()));
        let Some(wanted) = wanted else {
            return LoadOutcome::Complete;
        };
        order_into(&wanted, &mut self.scored, &mut self.order);
        let order = core::mem::take(&mut self.order);
        let ring = order.iter().position(|&(_, visible)| !visible);
        let (shown, around) = order.split_at(ring.unwrap_or(order.len()));
        let mut outcome = self
            .load_order(store, cache, shown, generation, &mut on_tile)
            .await;
        if outcome == LoadOutcome::Complete {
            outcome = self
                .stand_ins(store, cache, &wanted, shown, generation, &mut on_tile)
                .await;
        }
        if outcome == LoadOutcome::Complete {
            outcome = self
                .load_order(store, cache, around, generation, &mut on_tile)
                .await;
        }
        self.order = order;
        outcome
    }

    /// Loads, for each of `shown` the store lacks, its nearest ancestor
    /// the store has, up to `wanted.up` levels above: a level at a time,
    /// each tried only where every level below it is lacking too.
    async fn stand_ins<S: TileStore, C: CacheAccess>(
        &mut self,
        store: &mut S,
        cache: &C,
        wanted: &Wanted,
        shown: &[(TileKey, bool)],
        generation: u32,
        on_tile: &mut impl FnMut(TileKey),
    ) -> LoadOutcome {
        let mut parents: Vec<(TileKey, bool)> = Vec::new();
        for up in 1..=wanted.up.min(wanted.z) {
            parents.clear();
            for &(key, _) in shown {
                // Stood in for already, or not lacking.
                let lacking = cache.with(|c| {
                    (0..up).all(|below| {
                        let at = ancestor_key(key, below);
                        c.is_missing(at)
                    })
                });
                if !lacking {
                    continue;
                }
                let parent = ancestor_key(key, up);
                if !parents.iter().any(|&(k, _)| k == parent) {
                    parents.push((parent, true));
                }
            }
            if parents.is_empty() {
                return LoadOutcome::Complete;
            }
            parents.sort_unstable_by_key(|&(k, _)| (k.x, k.y));
            let outcome = self
                .load_order(store, cache, &parents, generation, on_tile)
                .await;
            if outcome != LoadOutcome::Complete {
                return outcome;
            }
        }
        LoadOutcome::Complete
    }

    async fn load_order<S: TileStore, C: CacheAccess>(
        &mut self,
        store: &mut S,
        cache: &C,
        order: &[(TileKey, bool)],
        generation: u32,
        on_tile: &mut impl FnMut(TileKey),
    ) -> LoadOutcome {
        let needed = |key: TileKey| cache.with(|c| !c.has(key) && !c.is_missing(key));
        let mut i = 0;
        while i < order.len() {
            let x = order[i].0.x;
            let end = i + order[i..].iter().take_while(|(k, _)| k.x == x).count();
            let Some(first) = (i..end).find(|&j| needed(order[j].0)) else {
                i = end;
                continue;
            };
            if cache.with(|c| c.generation()) != generation {
                return LoadOutcome::Interrupted;
            }
            let mut column = match store.column(order[first].0.z, x).await {
                Ok(column) => column,
                Err(cause) => {
                    for &(key, _) in &order[first..end] {
                        if needed(key) {
                            self.counts.record(cause);
                            if cause.lasting() {
                                cache.with(|c| c.mark_missing(key));
                            }
                        }
                    }
                    i = end;
                    continue;
                }
            };
            for &(key, visible) in &order[first..end] {
                if cache.with(|c| c.generation()) != generation {
                    return LoadOutcome::Interrupted;
                }
                if !needed(key) {
                    continue;
                }
                // Opened before a slot is claimed: a tile the store lacks
                // evicts nothing.
                let mut file = match column.open(key.y).await {
                    Ok(file) => file,
                    Err(cause) => {
                        self.counts.record(cause);
                        if cause.lasting() {
                            cache.with(|c| c.mark_missing(key));
                        }
                        continue;
                    }
                };
                let Some(slot) = cache.with(|c| c.begin_fill(key)) else {
                    if visible {
                        continue;
                    }
                    // No slot for the ring without evicting this round's.
                    return LoadOutcome::Complete;
                };
                let result = fill(
                    &mut self.decoder,
                    &mut self.buf,
                    self.paper,
                    self.rows_per_step,
                    &mut file,
                    cache,
                    slot,
                )
                .await;
                match result {
                    Ok(()) => {
                        cache.with(|c| c.publish(slot));
                        on_tile(key);
                    }
                    Err(cause) => {
                        self.counts.record(cause);
                        cache.with(|c| {
                            c.abandon(slot);
                            if cause.lasting() {
                                c.mark_missing(key);
                            }
                        });
                    }
                }
            }
            i = end;
        }
        LoadOutcome::Complete
    }
}

/// The tile `up` levels above `key` that holds it.
fn ancestor_key(key: TileKey, up: u8) -> TileKey {
    TileKey {
        z: key.z - up,
        x: key.x >> up,
        y: key.y >> up,
    }
}

/// Decode one file into a filling slot, yielding every `rows` rows.
async fn fill<F: Read, C: CacheAccess>(
    decoder: &mut Decoder,
    buf: &mut [u8],
    paper: Paper,
    rows: usize,
    file: &mut F,
    cache: &C,
    slot: SlotId,
) -> Result<(), Missing> {
    decoder.start(paper);
    loop {
        let n = file.read(buf).await.map_err(|_| Missing::Io)?;
        if n == 0 {
            return decoder.finish();
        }
        let mut at = 0;
        while at < n {
            let input = &buf[at..n];
            let progress = cache.with(|c| decoder.feed(input, c.slot_mut(slot), rows))?;
            at += progress.consumed;
            match progress.status {
                Status::Done => return Ok(()),
                Status::Yield => yield_now().await,
                Status::NeedInput => {}
            }
        }
    }
}

/// The order [`Loader::load`] visits a wanted set's tiles in, each with
/// whether it is visible (`false` for the ring).
pub fn load_order(wanted: &Wanted) -> Vec<(TileKey, bool)> {
    let mut out = Vec::new();
    order_into(wanted, &mut Vec::new(), &mut out);
    out
}

fn order_into(w: &Wanted, scored: &mut Vec<Scored>, out: &mut Vec<(TileKey, bool)>) {
    scored.clear();
    out.clear();
    let side = w.side() as i64;
    // Columns are walked unwrapped, from `x0`, and named wrapped around the
    // level; none twice, however few the level has.
    let x0 = i64::from(w.x0);
    let x1 = x0 + w.columns().min(u64::from(MAX_SPAN)) as i64 - 1;
    let y1 = w.y1.min(w.y0.saturating_add(MAX_SPAN - 1));
    let cols = x1 - x0 + 1;
    let west = if cols < side { x0 - 1 } else { x0 };
    let east = if cols + 1 < side { x1 + 1 } else { x1 };
    let cx = w.center_x as i128;
    let cy = w.center_y as i128;
    for x in west..=east {
        for y in w.y0 as i64 - 1..=y1 as i64 + 1 {
            if !(0..side).contains(&y) {
                continue;
            }
            let visible = (x0..=x1).contains(&x) && (w.y0 as i64..=y1 as i64).contains(&y);
            let dx = (x as i128) * 256 + 128 - cx;
            let dy = (y as i128) * 256 + 128 - cy;
            let dist = (dx * dx + dy * dy) as u128;
            // Ring tiles on the side the view is panning toward first: −2 is
            // the corner ahead on both axes, 2 the corner behind.
            let beyond = |v: i64, lo: i64, hi: i64| (v > hi) as i8 - (v < lo) as i8;
            let toward =
                -(w.pan_x * beyond(x, x0, x1) + w.pan_y * beyond(y, w.y0.into(), y1.into()));
            scored.push(Scored {
                key: TileKey {
                    z: w.z,
                    x: x.rem_euclid(side) as u32,
                    y: y as u32,
                },
                visible,
                rank: (toward, dist),
            });
        }
    }
    // Visible before ring; then by rank, ties by position.
    scored.sort_unstable_by_key(|s| (!s.visible, s.rank, s.key.x, s.key.y));
    // Group by column within each stretch: each column follows its first
    // tile in the order.
    for stretch in [true, false] {
        let start = out.len();
        for i in 0..scored.len() {
            let s = scored[i];
            if s.visible != stretch || out[start..].iter().any(|(k, _)| k.x == s.key.x) {
                continue;
            }
            out.extend(
                scored[i..]
                    .iter()
                    .filter(|t| t.visible == stretch && t.key.x == s.key.x)
                    .map(|t| (t.key, t.visible)),
            );
        }
    }
}
