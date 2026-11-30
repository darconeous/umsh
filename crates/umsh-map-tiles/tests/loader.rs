mod common;

use std::cell::RefCell;
use std::collections::HashMap;

use common::*;
use umsh_map_tiles::{
    Cache, LoadOutcome, Loader, Missing, TileColumn, TileKey, TileStore, Wanted, load_order,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Open {
    Column(u32),
    File(u32, u32),
}

/// Tiles in memory, read back `piece` bytes at a time.
struct MemStore<'c> {
    files: HashMap<(u8, u32, u32), Vec<u8>>,
    log: Vec<Open>,
    piece: usize,
    /// When set, every read checks that the tile being read is not visible
    /// in the cache, which also proves the loader holds no borrow across an
    /// await.
    probe: Option<&'c RefCell<Cache>>,
}

struct MemColumn<'s, 'c> {
    store: &'s mut MemStore<'c>,
    z: u8,
    x: u32,
}

struct MemFile<'f> {
    data: &'f [u8],
    piece: usize,
    probe: Option<(&'f RefCell<Cache>, TileKey)>,
}

impl<'c> MemStore<'c> {
    fn new(piece: usize) -> Self {
        MemStore {
            files: HashMap::new(),
            log: Vec::new(),
            piece,
            probe: None,
        }
    }

    fn put(&mut self, z: u8, x: u32, y: u32, file: Vec<u8>) {
        self.files.insert((z, x, y), file);
    }
}

impl<'c> TileStore for MemStore<'c> {
    type Column<'a>
        = MemColumn<'a, 'c>
    where
        Self: 'a;

    async fn zooms(&mut self) -> u32 {
        self.files.keys().fold(0, |m, &(z, _, _)| m | 1 << z)
    }

    async fn column(&mut self, z: u8, x: u32) -> Result<MemColumn<'_, 'c>, Missing> {
        self.log.push(Open::Column(x));
        if self.files.keys().any(|&(fz, fx, _)| (fz, fx) == (z, x)) {
            Ok(MemColumn { store: self, z, x })
        } else {
            Err(Missing::NotFound)
        }
    }
}

impl<'s, 'c> TileColumn for MemColumn<'s, 'c> {
    type File<'a>
        = MemFile<'a>
    where
        Self: 'a;

    async fn open(&mut self, y: u32) -> Result<MemFile<'_>, Missing> {
        self.store.log.push(Open::File(self.x, y));
        let key = TileKey {
            z: self.z,
            x: self.x,
            y,
        };
        let data = self
            .store
            .files
            .get(&(self.z, self.x, y))
            .ok_or(Missing::NotFound)?;
        Ok(MemFile {
            data,
            piece: self.store.piece,
            probe: self.store.probe.map(|c| (c, key)),
        })
    }
}

impl embedded_io_async::ErrorType for MemFile<'_> {
    type Error = embedded_io_async::ErrorKind;
}

impl embedded_io_async::Read for MemFile<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if let Some((cache, k)) = self.probe {
            assert!(cache.borrow().tile(k.z, k.x, k.y).is_none());
        }
        let n = buf.len().min(self.piece).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fn view(x0: u32, x1: u32, y0: u32, y1: u32, pan_x: i8, pan_y: i8) -> Wanted {
    Wanted {
        z: 5,
        x0,
        x1,
        y0,
        y1,
        center_x: (x0 as u64 + x1 as u64 + 1) * 128,
        center_y: (y0 as u64 + y1 as u64 + 1) * 128,
        pan_x,
        pan_y,
        up: 0,
    }
}

/// Every tile of a 10×10 area at zoom 5 is the pal4 fixture.
fn full_store<'c>(piece: usize) -> MemStore<'c> {
    let mut store = MemStore::new(piece);
    for x in 0..10 {
        for y in 0..10 {
            store.put(5, x, y, fixture("pal4"));
        }
    }
    store
}

#[test]
fn visible_set_orders_nearest_first_then_ring_grouped_by_column() {
    // 3×2 visible, centered a little left of the middle of column 5.
    let mut w = view(4, 6, 2, 3, 1, 0);
    w.center_x = 5 * 256 + 60;
    w.center_y = 3 * 256 + 10;
    let order = load_order(&w);
    let visible: Vec<_> = order.iter().filter(|(_, v)| *v).map(|(k, _)| *k).collect();
    let ring: Vec<_> = order.iter().filter(|(_, v)| !*v).map(|(k, _)| *k).collect();
    assert_eq!(visible.len(), 6);
    assert_eq!(ring.len(), 5 * 4 - 6);
    assert!(order.iter().take(6).all(|(_, v)| *v), "visible first");
    // The tile under the center first, then the rest of its column.
    assert_eq!((visible[0].x, visible[0].y), (5, 3));
    assert_eq!((visible[1].x, visible[1].y), (5, 2));
    // Then the nearer neighboring column (west: the center is left of middle).
    assert_eq!(visible[2].x, 4);
    // Each column is contiguous within each stretch.
    for stretch in [&visible, &ring] {
        let mut seen = Vec::new();
        for (i, k) in stretch.iter().enumerate() {
            if i > 0 && stretch[i - 1].x != k.x {
                assert!(!seen.contains(&k.x), "column {} split", k.x);
            }
            seen.push(k.x);
        }
    }
    // Panning east: the east column of the ring comes first.
    assert!(ring.iter().take(4).all(|k| k.x == 7), "{ring:?}");
    assert!(ring.iter().all(|k| !w.contains(*k)));
}

#[test]
fn ring_is_clipped_to_the_world() {
    let w = Wanted {
        z: 0,
        x0: 0,
        x1: 0,
        y0: 0,
        y1: 0,
        center_x: 128,
        center_y: 128,
        pan_x: -1,
        pan_y: 0,
        up: 0,
    };
    assert_eq!(load_order(&w), vec![(TileKey { z: 0, x: 0, y: 0 }, true)]);
}

#[test]
fn loads_visible_then_ring_and_signals_each() {
    let cache = RefCell::new(Cache::new(20));
    let mut store = full_store(97);
    let w = view(4, 6, 2, 3, 0, 1);
    cache.borrow_mut().set_wanted(w);
    let mut loader = Loader::new(PAPER, 8);
    let mut loaded = Vec::new();
    let (outcome, pending) = block_on(loader.load(&mut store, &cache, |k| loaded.push(k)));
    assert_eq!(outcome, LoadOutcome::Complete);
    let order: Vec<_> = load_order(&w).into_iter().map(|(k, _)| k).collect();
    assert_eq!(loaded, order);
    // 20 tiles of 256 rows, 8 rows per step.
    assert!(pending >= 20 * 28, "{pending} yields");
    let want = decode(&fixture("pal4")).unwrap();
    for k in &order {
        assert!(cache.borrow().tile(k.z, k.x, k.y).unwrap() == want);
    }
    // Columns open once per column per stretch.
    let columns = store
        .log
        .iter()
        .filter(|o| matches!(o, Open::Column(_)))
        .count();
    assert_eq!(columns, 3 + 5);
    // A second load opens nothing.
    store.log.clear();
    block_on(loader.load(&mut store, &cache, |_| panic!("reloaded")));
    assert!(store.log.is_empty());
}

#[test]
fn filling_tiles_are_not_visible_while_loading() {
    let cache = RefCell::new(Cache::new(8));
    let mut store = full_store(33);
    store.probe = Some(&cache);
    cache.borrow_mut().set_wanted(view(1, 2, 1, 2, 0, 0));
    let mut loader = Loader::new(PAPER, 16);
    block_on(loader.load(&mut store, &cache, |k| {
        assert!(cache.borrow().tile(k.z, k.x, k.y).is_some());
    }));
}

#[test]
fn missing_tiles_are_counted_by_cause_and_remembered() {
    let cache = RefCell::new(Cache::new(16));
    let mut store = MemStore::new(512);
    // Visible 3×3 at columns 1–3, rows 1–3; column 2 has no directory.
    store.put(5, 1, 1, fixture("pal8"));
    store.put(5, 1, 2, fixture("jpeg"));
    store.put(5, 1, 3, fixture("rgb16"));
    store.put(5, 3, 1, fixture("interlaced"));
    store.put(5, 3, 2, fixture("size128"));
    let truncated = fixture("pal8");
    store.put(5, 3, 3, truncated[..truncated.len() / 2].to_vec());
    cache.borrow_mut().set_wanted(view(1, 3, 1, 3, 0, 0));
    let mut loader = Loader::new(PAPER, 64);
    let mut loaded = Vec::new();
    block_on(loader.load(&mut store, &cache, |k| loaded.push((k.x, k.y))));
    assert_eq!(loaded, vec![(1, 1)]);
    let counts = loader.counts();
    for (cause, n) in [
        (Missing::NotPng, 1),
        (Missing::SixteenBit, 1),
        (Missing::Interlaced, 1),
        (Missing::WrongSize, 1),
        (Missing::Truncated, 1),
        (Missing::Corrupt, 0),
        (Missing::Io, 0),
    ] {
        assert_eq!(counts.get(cause), n, "{cause:?}");
    }
    // Column 2 (3 visible), the ring's columns 0 and 4 (5 each), and the
    // ring's rows 0 and 4 in columns 1 to 3.
    assert_eq!(counts.get(Missing::NotFound), 3 + 10 + 6);
    let c = cache.borrow();
    assert!(c.is_missing(TileKey { z: 5, x: 2, y: 2 }));
    assert!(c.is_missing(TileKey { z: 5, x: 3, y: 3 }));
    drop(c);
    // Nothing is retried this mount; everything is after a remount.
    store.log.clear();
    block_on(loader.load(&mut store, &cache, |_| {}));
    assert!(store.log.is_empty(), "{:?}", store.log);
    cache.borrow_mut().remount();
    block_on(loader.load(&mut store, &cache, |_| {}));
    assert!(store.log.contains(&Open::File(3, 3)));
}

#[test]
fn ring_stops_when_no_slot_is_free() {
    let cache = RefCell::new(Cache::new(5));
    let mut store = full_store(512);
    cache.borrow_mut().set_wanted(view(2, 3, 2, 3, 0, 0));
    let mut loader = Loader::new(PAPER, 256);
    let mut loaded = 0;
    let (outcome, _) = block_on(loader.load(&mut store, &cache, |_| loaded += 1));
    assert_eq!(outcome, LoadOutcome::Complete);
    assert_eq!(loaded, 5);
}

#[test]
fn a_new_wanted_set_interrupts() {
    let cache = RefCell::new(Cache::new(12));
    let mut store = full_store(512);
    cache.borrow_mut().set_wanted(view(2, 4, 2, 3, 0, 0));
    let mut loader = Loader::new(PAPER, 256);
    let mut loaded = 0;
    let (outcome, _) = block_on(loader.load(&mut store, &cache, |_| {
        loaded += 1;
        cache.borrow_mut().set_wanted(view(6, 8, 6, 7, 0, 0));
    }));
    assert_eq!(outcome, LoadOutcome::Interrupted);
    assert_eq!(loaded, 1);
}

#[test]
fn fs_store_lists_zooms_and_reads_tiles() {
    use umsh_map_tiles::FsStore;
    let root = std::env::temp_dir().join(format!("umsh-map-tiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in [
        "tiles/3/2",
        "tiles/17",
        "tiles/32",
        "tiles/._4",
        "tiles/x5",
        "tiles/007",
    ] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("tiles/.DS_Store"), b"").unwrap();
    std::fs::write(root.join("tiles/9"), b"a file, not a level").unwrap();
    std::fs::write(root.join("tiles/3/2/1.png"), fixture("gray2")).unwrap();
    let mut store = FsStore::new(&root);
    let (zooms, _) = block_on(store.zooms());
    assert_eq!(zooms, 1 << 3 | 1 << 17);

    let cache = RefCell::new(Cache::new(1));
    cache.borrow_mut().set_wanted(Wanted {
        z: 3,
        x0: 2,
        x1: 2,
        y0: 1,
        y1: 1,
        center_x: 2 * 256 + 128,
        center_y: 256 + 128,
        pan_x: 0,
        pan_y: 0,
        up: 0,
    });
    let mut loader = Loader::new(PAPER, 32);
    block_on(loader.load(&mut store, &cache, |_| {}));
    assert!(cache.borrow().tile(3, 2, 1).unwrap() == decode(&fixture("gray2")).unwrap());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn columns_wrap_past_the_antimeridian() {
    // Zoom 3 has columns 0..=7: the view shows 7 and 0, its ring 6 and 1.
    let w = Wanted {
        z: 3,
        x0: 7,
        x1: 8,
        y0: 3,
        y1: 3,
        center_x: 8 * 256,
        center_y: 3 * 256 + 128,
        pan_x: 0,
        pan_y: 0,
        up: 0,
    };
    let order = load_order(&w);
    let visible: Vec<u32> = order.iter().filter(|(_, v)| *v).map(|(k, _)| k.x).collect();
    assert_eq!(visible.len(), 2);
    assert!(visible.contains(&7) && visible.contains(&0));
    let mut columns: Vec<u32> = order.iter().map(|(k, _)| k.x).collect();
    columns.sort_unstable();
    columns.dedup();
    assert_eq!(columns, [0, 1, 6, 7]);
    assert_eq!(order.len(), 4 * 3);
    // Around a level of four columns, the ring's two sides are one column.
    let w = Wanted {
        z: 2,
        x0: 3,
        x1: 4,
        y0: 1,
        y1: 1,
        center_y: 384,
        ..w
    };
    let mut columns: Vec<u32> = load_order(&w).iter().map(|(k, _)| k.x).collect();
    let all = columns.len();
    columns.sort_unstable();
    columns.dedup();
    assert_eq!(columns, [0, 1, 2, 3]);
    assert_eq!(all, 4 * 3);
}

#[test]
fn a_pan_within_the_same_tiles_decodes_nothing_again() {
    let cache = RefCell::new(Cache::new(12));
    let mut store = full_store(512);
    let mut loader = Loader::new(PAPER, 256);
    let mut w = view(2, 4, 2, 3, 0, 0);
    cache.borrow_mut().set_wanted(w);
    let mut loaded = 0;
    block_on(loader.load(&mut store, &cache, |_| loaded += 1));
    assert_eq!(loaded, 12);
    for step in 0..6 {
        w.center_x += 1;
        w.pan_x = 1;
        cache.borrow_mut().set_wanted(w);
        let mut again = 0;
        let (outcome, _) = block_on(loader.load(&mut store, &cache, |_| again += 1));
        assert_eq!(outcome, LoadOutcome::Complete);
        assert_eq!(again, 0, "pan {step}");
    }
}

/// A store holding level 5 only around column 4, and levels 4 and 3 whole.
fn patchy_store<'c>() -> MemStore<'c> {
    let mut store = MemStore::new(512);
    for y in 0..10 {
        store.put(5, 4, y, fixture("pal4"));
    }
    for x in 0..5 {
        for y in 0..5 {
            store.put(4, x, y, fixture("pal4"));
            store.put(3, x, y, fixture("pal4"));
        }
    }
    store
}

#[test]
fn a_tile_the_store_lacks_has_its_parent_loaded_in_its_place() {
    let cache = RefCell::new(Cache::new(20));
    let mut store = patchy_store();
    let w = Wanted {
        up: 2,
        ..view(4, 6, 2, 3, 0, 0)
    };
    cache.borrow_mut().set_wanted(w);
    let mut loader = Loader::new(PAPER, 8);
    let mut loaded = Vec::new();
    let (outcome, _) = block_on(loader.load(&mut store, &cache, |k| loaded.push(k)));
    assert_eq!(outcome, LoadOutcome::Complete);
    let c = cache.borrow();
    // Column 4 is here; 5 and 6 stand in from their parents at level 4,
    // (2, 1) for both rows, and never from level 3, which nothing needs.
    assert!(c.tile(5, 4, 2).is_some() && c.tile(5, 4, 3).is_some());
    assert!(c.is_missing(TileKey { z: 5, x: 5, y: 2 }));
    assert!(c.tile(4, 2, 1).is_some(), "{loaded:?}");
    assert!(c.tile(4, 3, 1).is_some(), "{loaded:?}");
    assert!(loaded.iter().all(|k| k.z != 3), "{loaded:?}");
    // The parent loaded for (5, 5, 2) is one tile, not one per child.
    assert_eq!(loaded.iter().filter(|k| k.z == 4).count(), 2, "{loaded:?}");
}

#[test]
fn no_stand_in_is_loaded_past_the_levels_allowed() {
    let cache = RefCell::new(Cache::new(20));
    let mut store = MemStore::new(512);
    store.put(3, 2, 0, fixture("pal4"));
    let w = Wanted {
        up: 1,
        ..view(8, 8, 2, 2, 0, 0)
    };
    cache.borrow_mut().set_wanted(w);
    let mut loader = Loader::new(PAPER, 8);
    let mut loaded = Vec::new();
    block_on(loader.load(&mut store, &cache, |k| loaded.push(k)));
    // Level 4 is tried and lacking; level 3 is two levels up, past `up`.
    assert!(cache.borrow().is_missing(TileKey { z: 4, x: 4, y: 1 }));
    assert!(loaded.is_empty(), "{loaded:?}");
}

#[test]
fn a_new_round_keeps_the_stand_ins_it_still_draws() {
    let cache = RefCell::new(Cache::new(20));
    let mut store = patchy_store();
    let w = Wanted {
        up: 2,
        ..view(4, 6, 2, 3, 0, 0)
    };
    cache.borrow_mut().set_wanted(w);
    let mut loader = Loader::new(PAPER, 8);
    block_on(loader.load(&mut store, &cache, |_| {}));
    // A row further south: a new round, still drawing the same parents.
    let next = Wanted {
        up: 2,
        ..view(4, 6, 3, 4, 0, 1)
    };
    assert!(cache.borrow().missing_len() > 0);
    cache.borrow_mut().set_wanted(next);
    let parent = TileKey { z: 4, x: 2, y: 1 };
    let near_missing = TileKey { z: 5, x: 5, y: 3 };
    assert!(cache.borrow().is_missing(near_missing));
    assert!(next.stands_in(parent, &[near_missing]));
    assert!(!next.stands_in(parent, &[]));
    assert!(!next.stands_in(TileKey { z: 2, x: 1, y: 0 }, &[near_missing]));
}

/// Levels 4 and 5 over the area tests view, but for the level-5 tiles
/// `lacking`.
fn store_lacking<'c>(lacking: &[(u32, u32)]) -> MemStore<'c> {
    let mut store = MemStore::new(512);
    for x in 0..12 {
        for y in 0..14 {
            if !lacking.contains(&(x, y)) {
                store.put(5, x, y, fixture("pal4"));
            }
            store.put(4, x / 2, y / 2, fixture("pal4"));
        }
    }
    store
}

#[test]
fn a_stand_in_already_here_is_kept_from_the_ring() {
    let cache = RefCell::new(Cache::new(12));
    let mut store = store_lacking(&[(4, 2)]);
    let mut loader = Loader::new(PAPER, 8);
    // Level 4 first: its tiles, the stand-in among them, are here.
    let mut wider = view(1, 3, 0, 1, 0, 0);
    wider.z = 4;
    cache.borrow_mut().set_wanted(wider);
    block_on(loader.load(&mut store, &cache, |_| {}));
    assert!(cache.borrow().tile(4, 2, 1).is_some());
    // Then level 5, where (4, 2) is lacking: the ring fills every slot it
    // may, never the one drawn in its place.
    cache.borrow_mut().set_wanted(Wanted {
        up: 2,
        ..view(4, 5, 2, 3, 0, 0)
    });
    let (outcome, _) = block_on(loader.load(&mut store, &cache, |_| {}));
    assert_eq!(outcome, LoadOutcome::Complete);
    let c = cache.borrow();
    assert!(c.is_missing(TileKey { z: 5, x: 4, y: 2 }));
    assert!(c.tile(4, 2, 1).is_some(), "the stand-in was evicted");
}

#[test]
fn a_stand_in_takes_a_slot_from_the_ring_when_the_cache_is_full() {
    let cache = RefCell::new(Cache::new(12));
    let column: Vec<_> = (0..14).map(|y| (7, y)).collect();
    let mut store = store_lacking(&column);
    let mut loader = Loader::new(PAPER, 8);
    cache.borrow_mut().set_wanted(view(5, 6, 10, 11, 0, 0));
    block_on(loader.load(&mut store, &cache, |_| {}));
    // A column wider: every tile here is near it, and column 7 is not on
    // the card at all.
    cache.borrow_mut().set_wanted(Wanted {
        up: 2,
        ..view(5, 7, 10, 11, 0, 0)
    });
    block_on(loader.load(&mut store, &cache, |_| {}));
    let c = cache.borrow();
    assert!(c.is_missing(TileKey { z: 5, x: 7, y: 10 }));
    assert!(c.tile(4, 3, 5).is_some(), "no slot for the stand-in");
    // Every visible tile there is stays.
    for x in 5..7 {
        for y in 10..12 {
            assert!(c.tile(5, x, y).is_some(), "({x}, {y})");
        }
    }
}
