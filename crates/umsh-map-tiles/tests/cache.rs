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
    for x in 0..3 {
        cache.set_wanted(wanted(x, x, 0, 0));
        fill(&mut cache, key(x, 0));
    }
    // Want tile 0 again, then something else: tile 1 is now the oldest.
    cache.set_wanted(wanted(0, 0, 0, 0));
    cache.set_wanted(wanted(7, 7, 7, 7));
    fill(&mut cache, key(7, 7));
    assert!(cache.tile(10, 1, 0).is_none());
    assert!(cache.tile(10, 0, 0).is_some() && cache.tile(10, 2, 0).is_some());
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
    // Next round, last round's ring may go.
    let mut moved = wanted(0, 0, 0, 0);
    moved.center_x += 1;
    cache.set_wanted(moved);
    assert!(cache.begin_fill(key(1, 1)).is_some());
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
