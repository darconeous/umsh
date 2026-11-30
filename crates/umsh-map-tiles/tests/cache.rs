use umsh_map_tiles::cache::NEGATIVE_CAPACITY;
use umsh_map_tiles::{Cache, TileKey, Wanted};

fn key(x: u32, y: u32) -> TileKey {
    TileKey { z: 10, x, y }
}

/// Tiles (x0..=x1, y0..=y1) at zoom 10.
fn wanted(x0: u32, x1: u32, y0: u32, y1: u32) -> Wanted {
    Wanted {
        z: 10,
        x0,
        x1,
        y0,
        y1,
        center_x: (x0 as u64 + x1 as u64 + 1) * 128,
        center_y: (y0 as u64 + y1 as u64 + 1) * 128,
        pan_x: 0,
        pan_y: 0,
        up: 0,
    }
}

fn fill(cache: &mut Cache, k: TileKey) {
    let slot = cache.begin_fill(k).expect("a slot");
    cache.slot_mut(slot)[0] = k.x as u8;
    cache.publish(slot);
}

#[test]
fn filling_slot_is_never_returned() {
    let mut cache = Cache::new(2);
    let slot = cache.begin_fill(key(1, 1)).unwrap();
    cache.slot_mut(slot).fill(0xAB);
    assert!(cache.tile(10, 1, 1).is_none());
    assert!(cache.has(key(1, 1)));
    // A second fill of the same tile is refused.
    assert!(cache.begin_fill(key(1, 1)).is_none());
    cache.publish(slot);
    assert_eq!(cache.tile(10, 1, 1).unwrap()[5], 0xAB);
    assert!(cache.tile(10, 1, 2).is_none());
    assert!(cache.tile(11, 1, 1).is_none());
}

#[test]
fn abandoned_slot_is_free_again() {
    let mut cache = Cache::new(1);
    let slot = cache.begin_fill(key(1, 1)).unwrap();
    assert!(
        cache.begin_fill(key(2, 2)).is_none(),
        "a filling slot is never evicted"
    );
    cache.abandon(slot);
    assert!(!cache.has(key(1, 1)));
    assert!(cache.begin_fill(key(2, 2)).is_some());
}

#[test]
fn wanted_tiles_are_never_evicted() {
    let mut cache = Cache::new(4);
    cache.set_wanted(wanted(0, 1, 0, 1));
    for (x, y) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
        fill(&mut cache, key(x, y));
    }
    assert!(cache.begin_fill(key(5, 5)).is_none());
    for (x, y) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
        assert!(cache.tile(10, x, y).is_some());
    }
    // Move one column east: column 0 may go, column 1 stays.
    cache.set_wanted(wanted(1, 2, 0, 1));
    let a = cache.begin_fill(key(2, 0)).unwrap();
    cache.publish(a);
    let b = cache.begin_fill(key(2, 1)).unwrap();
    cache.publish(b);
    assert!(cache.tile(10, 0, 0).is_none() && cache.tile(10, 0, 1).is_none());
    for (x, y) in [(1, 0), (2, 0), (1, 1), (2, 1)] {
        assert!(cache.tile(10, x, y).is_some(), "({x}, {y})");
    }
    assert!(cache.begin_fill(key(9, 9)).is_none());
}

#[test]
fn least_recently_wanted_goes_first() {
    let mut cache = Cache::new(3);
    // Three apart: no tile is in another's ring.
    for x in [0, 3, 6] {
        cache.set_wanted(wanted(x, x, 0, 0));
        fill(&mut cache, key(x, 0));
    }
    // Want tile 0 again, then something else: tile 3 is now the oldest.
    cache.set_wanted(wanted(0, 0, 0, 0));
    cache.set_wanted(wanted(9, 9, 9, 9));
    fill(&mut cache, key(9, 9));
    assert!(cache.tile(10, 3, 0).is_none());
    assert!(cache.tile(10, 0, 0).is_some() && cache.tile(10, 6, 0).is_some());
}

#[test]
fn ring_never_evicts_this_rounds_ring() {
    let mut cache = Cache::new(3);
    cache.set_wanted(wanted(0, 0, 0, 0));
    fill(&mut cache, key(0, 0));
    fill(&mut cache, key(1, 0));
    fill(&mut cache, key(0, 1));
    // Full of the visible tile and this round's ring: no room.
    assert!(cache.begin_fill(key(1, 1)).is_none());
    // Moved within the same tiles, or panned: the same round.
    let mut moved = wanted(0, 0, 0, 0);
    moved.center_x += 1;
    moved.pan_x = 1;
    let g = cache.generation();
    cache.set_wanted(moved);
    assert_ne!(cache.generation(), g, "the load is ordered anew");
    assert!(cache.begin_fill(key(1, 1)).is_none());
    // Other tiles: last round's ring may go, but not what is still near.
    cache.set_wanted(wanted(5, 5, 5, 5));
    assert!(cache.begin_fill(key(6, 5)).is_some());
}

#[test]
fn a_new_round_keeps_the_old_tiles_still_in_its_ring() {
    let mut cache = Cache::new(3);
    cache.set_wanted(wanted(2, 2, 0, 0));
    fill(&mut cache, key(2, 0));
    fill(&mut cache, key(1, 0));
    fill(&mut cache, key(3, 0));
    // One column east: tile 2 is now in the ring, tile 1 beyond it.
    cache.set_wanted(wanted(3, 3, 0, 0));
    let slot = cache.begin_fill(key(4, 0)).expect("tile 1 may go");
    cache.publish(slot);
    assert!(cache.tile(10, 1, 0).is_none());
    assert!(cache.tile(10, 2, 0).is_some());
    // Nothing else may go for the ring.
    assert!(cache.begin_fill(key(4, 1)).is_none());
}

#[test]
fn a_visible_tile_may_take_the_rings_slot() {
    let mut cache = Cache::new(2);
    cache.set_wanted(wanted(0, 0, 0, 0));
    fill(&mut cache, key(0, 0));
    fill(&mut cache, key(1, 0));
    // Two visible now; the second takes the slot of the ring around them.
    cache.set_wanted(wanted(0, 0, 0, 1));
    assert!(cache.begin_fill(key(0, 1)).is_some());
    assert!(cache.tile(10, 1, 0).is_none());
}

#[test]
fn columns_wrap_around_the_antimeridian() {
    // Zoom 2 has columns 0..=3; from 3 east into 0.
    let w = Wanted {
        z: 2,
        x0: 3,
        x1: 4,
        y0: 1,
        y1: 1,
        center_x: 4 * 256,
        center_y: 384,
        pan_x: 0,
        pan_y: 0,
        up: 0,
    };
    let at = |x, y| TileKey { z: 2, x, y };
    assert_eq!(w.columns(), 2);
    assert!(w.contains(at(3, 1)) && w.contains(at(0, 1)));
    assert!(!w.contains(at(1, 1)) && !w.contains(at(2, 1)));
    assert!(w.near(at(2, 0)) && w.near(at(1, 2)));
    assert!(!w.near(at(1, 3)));
    // Wider than the level: every column once.
    let all = Wanted { x0: 1, x1: 9, ..w };
    assert_eq!(all.columns(), 4);
    assert!((0..4).all(|x| all.contains(at(x, 1))));
}

#[test]
fn unchanged_wanted_set_keeps_its_generation() {
    let mut cache = Cache::new(1);
    cache.set_wanted(wanted(0, 0, 0, 0));
    let g = cache.generation();
    cache.set_wanted(wanted(0, 0, 0, 0));
    assert_eq!(cache.generation(), g);
    cache.set_wanted(wanted(0, 1, 0, 0));
    assert_ne!(cache.generation(), g);
}

#[test]
fn negative_set_is_bounded_oldest_out() {
    let mut cache = Cache::new(1);
    for i in 0..100 {
        cache.mark_missing(key(i, 0));
        cache.mark_missing(key(i, 0));
    }
    assert_eq!(cache.missing_len(), NEGATIVE_CAPACITY);
    for i in 0..100 {
        assert_eq!(
            cache.is_missing(key(i, 0)),
            i >= 100 - NEGATIVE_CAPACITY as u32,
            "{i}"
        );
    }
    cache.remount();
    assert_eq!(cache.missing_len(), 0);
    assert!(!cache.is_missing(key(99, 0)));
}
