mod common;

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use common::*;
use umsh_map_tiles::driver::{self, Event};
use umsh_map_tiles::{
    Cache, Loader, Missing, SharedTiles, TileColumn, TileKey, TileStore, Wanted, ancestor,
};

/// Tiles in memory, counting the times the levels are read.
struct Store {
    files: HashMap<(u8, u32, u32), Vec<u8>>,
    reads: Rc<RefCell<u32>>,
    /// Pulled: every read fails, and the store says so once.
    pulled: bool,
}

struct Column<'s> {
    store: &'s Store,
    z: u8,
    x: u32,
}

struct File<'f>(&'f [u8]);

impl TileStore for Store {
    type Column<'a> = Column<'a>;

    async fn zooms(&mut self) -> u32 {
        *self.reads.borrow_mut() += 1;
        self.files.keys().fold(0, |m, &(z, _, _)| m | 1 << z)
    }

    async fn column(&mut self, z: u8, x: u32) -> Result<Column<'_>, Missing> {
        if self.pulled {
            return Err(Missing::Io);
        }
        Ok(Column { store: self, z, x })
    }

    fn take_gone(&mut self) -> bool {
        core::mem::take(&mut self.pulled)
    }
}

impl TileColumn for Column<'_> {
    type File<'a>
        = File<'a>
    where
        Self: 'a;

    async fn open(&mut self, y: u32) -> Result<File<'_>, Missing> {
        self.store
            .files
            .get(&(self.z, self.x, y))
            .map(|f| File(f))
            .ok_or(Missing::NotFound)
    }
}

impl embedded_io_async::ErrorType for File<'_> {
    type Error = embedded_io_async::ErrorKind;
}

impl embedded_io_async::Read for File<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let n = buf.len().min(512).min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

/// Every tile of a 4×4 area at `z`.
fn store(levels: &[u8]) -> (Store, Rc<RefCell<u32>>) {
    let mut files = HashMap::new();
    for &z in levels {
        for x in 0..4 {
            for y in 0..4 {
                files.insert((z, x, y), fixture("pal4"));
            }
        }
    }
    let reads = Rc::new(RefCell::new(0));
    (
        Store {
            files,
            reads: reads.clone(),
            pulled: false,
        },
        reads,
    )
}

#[derive(Default)]
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Polls the driver until it waits on something other than itself, at most
/// `polls` times. Returns whether it is waiting for a change.
fn pump(
    run: &mut Pin<Box<dyn Future<Output = std::convert::Infallible> + '_>>,
    flag: &Arc<Flag>,
    polls: usize,
) -> bool {
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..polls {
        flag.0.store(false, Ordering::SeqCst);
        let Poll::Pending = run.as_mut().poll(&mut cx);
        if !flag.0.load(Ordering::SeqCst) {
            return true;
        }
    }
    false
}

/// A view of tiles 1..=2 by 1..=2 at `z`.
fn view(z: u8) -> Wanted {
    Wanted {
        z,
        x0: 1,
        x1: 2,
        y0: 1,
        y1: 2,
        center_x: 3 * 256,
        center_y: 3 * 256,
        pan_x: 0,
        pan_y: 0,
        up: 0,
    }
}

#[test]
fn ancestors_are_at_most_two_levels_up() {
    let zooms = 1 << 5 | 1 << 9;
    assert_eq!(ancestor(5, zooms), Some(5));
    assert_eq!(ancestor(6, zooms), Some(5));
    assert_eq!(ancestor(7, zooms), Some(5));
    assert_eq!(ancestor(8, zooms), None);
    assert_eq!(ancestor(10, zooms), Some(9));
    assert_eq!(ancestor(4, zooms), None);
    assert_eq!(ancestor(0, 1), Some(0));
    assert_eq!(ancestor(3, 0), None);
}

#[test]
fn a_view_maps_to_the_tiles_holding_it_above() {
    let v = Wanted {
        z: 7,
        x0: 5,
        x1: 7,
        y0: 9,
        y1: 10,
        center_x: 6 * 256 + 100,
        center_y: 10 * 256,
        pan_x: 1,
        pan_y: -1,
        up: 0,
    };
    let up = v.at_level(5);
    assert_eq!((up.z, up.x0, up.x1, up.y0, up.y1), (5, 1, 1, 2, 2));
    assert_eq!((up.center_x, up.center_y), ((6 * 256 + 100) / 4, 10 * 64));
    assert_eq!((up.pan_x, up.pan_y), (1, -1));
    assert_eq!(v.at_level(7), v);
}

#[test]
fn nothing_loads_until_a_map_is_shown() {
    let tiles = SharedTiles::new(Cache::new(8));
    let (mut store, reads) = store(&[3]);
    let mut loader = Loader::new(PAPER, 64);
    let events = RefCell::new(Vec::new());
    let flag = Arc::new(Flag::default());
    let mut run: Pin<Box<dyn Future<Output = _>>> =
        Box::pin(driver::run(&tiles, &mut store, &mut loader, |e| {
            events.borrow_mut().push(e)
        }));
    assert!(pump(&mut run, &flag, 100));
    assert_eq!(*reads.borrow(), 0);
    assert!(events.borrow().is_empty());

    // Showing the map wakes the driver, which reads the levels and loads
    // the view.
    tiles.show(Some(view(3)));
    assert!(flag.0.load(Ordering::SeqCst));
    assert!(pump(&mut run, &flag, 10_000));
    assert_eq!(*reads.borrow(), 1);
    let events = events.borrow();
    assert_eq!(events[0], Event::Zooms(1 << 3));
    let loaded: Vec<TileKey> = events[1..]
        .iter()
        .map(|e| match e {
            Event::Tile(k) => *k,
            other => panic!("{other:?}"),
        })
        .collect();
    // The four visible, then the ring the eight slots leave room for.
    assert_eq!(loaded.len(), 8);
    for x in 1..=2 {
        for y in 1..=2 {
            assert!(loaded[..4].contains(&TileKey { z: 3, x, y }));
            assert!(tiles.tile(3, x, y, |t| t.len()).is_some());
        }
    }
}

#[test]
fn a_level_the_store_lacks_loads_its_ancestor() {
    let tiles = SharedTiles::new(Cache::new(8));
    let (mut store, _) = store(&[2]);
    let mut loader = Loader::new(PAPER, 64);
    let events = RefCell::new(Vec::new());
    let flag = Arc::new(Flag::default());
    tiles.show(Some(view(4)));
    let mut run: Pin<Box<dyn Future<Output = _>>> =
        Box::pin(driver::run(&tiles, &mut store, &mut loader, |e| {
            events.borrow_mut().push(e)
        }));
    assert!(pump(&mut run, &flag, 10_000));
    // Tiles 1..=2 at zoom 4 are all within tile 0 at zoom 2.
    assert_eq!(tiles.cache().borrow().wanted().map(|w| w.z), Some(2));
    assert!(
        events
            .borrow()
            .contains(&Event::Tile(TileKey { z: 2, x: 0, y: 0 }))
    );
    assert!(tiles.tile(2, 0, 0, |_| ()).is_some());
    assert!(tiles.tile(4, 1, 1, |_| ()).is_none());
}

#[test]
fn leaving_the_map_stops_loading() {
    let tiles = SharedTiles::new(Cache::new(8));
    let (mut store, _) = store(&[3]);
    // A row at a time, so a tile takes many polls.
    let mut loader = Loader::new(PAPER, 1);
    let events = RefCell::new(Vec::new());
    let flag = Arc::new(Flag::default());
    tiles.show(Some(view(3)));
    let mut run: Pin<Box<dyn Future<Output = _>>> =
        Box::pin(driver::run(&tiles, &mut store, &mut loader, |e| {
            events.borrow_mut().push(e)
        }));
    // Partway into the first tile.
    assert!(!pump(&mut run, &flag, 20));
    tiles.show(None);
    assert!(tiles.cache().borrow().wanted().is_none());
    assert!(pump(&mut run, &flag, 10_000));
    // The tile being decoded is finished; nothing after it starts.
    assert!(
        events
            .borrow()
            .iter()
            .filter(|e| matches!(e, Event::Tile(_)))
            .count()
            <= 1
    );
}

#[test]
fn a_store_with_no_levels_is_read_again_on_the_next_showing() {
    let tiles = SharedTiles::new(Cache::new(8));
    let (mut store, reads) = store(&[]);
    let mut loader = Loader::new(PAPER, 64);
    let events = RefCell::new(Vec::new());
    let flag = Arc::new(Flag::default());
    tiles.show(Some(view(3)));
    let mut run: Pin<Box<dyn Future<Output = _>>> =
        Box::pin(driver::run(&tiles, &mut store, &mut loader, |e| {
            events.borrow_mut().push(e)
        }));
    assert!(pump(&mut run, &flag, 1_000));
    assert_eq!(*reads.borrow(), 1);
    assert!(tiles.cache().borrow().wanted().is_none());
    // A pan is the same showing: not read again.
    tiles.show(Some(Wanted {
        pan_x: 1,
        ..view(3)
    }));
    assert!(pump(&mut run, &flag, 1_000));
    assert_eq!(*reads.borrow(), 1);
    tiles.show(None);
    assert!(pump(&mut run, &flag, 1_000));
    tiles.show(Some(view(3)));
    assert!(pump(&mut run, &flag, 1_000));
    assert_eq!(*reads.borrow(), 2);
    assert_eq!(*events.borrow(), [Event::Zooms(0), Event::Zooms(0)]);
}

#[test]
fn a_store_with_levels_is_read_once() {
    let tiles = SharedTiles::new(Cache::new(8));
    let (mut store, reads) = store(&[3]);
    let mut loader = Loader::new(PAPER, 64);
    let flag = Arc::new(Flag::default());
    tiles.show(Some(view(3)));
    let mut run: Pin<Box<dyn Future<Output = _>>> =
        Box::pin(driver::run(&tiles, &mut store, &mut loader, |_| {}));
    assert!(pump(&mut run, &flag, 10_000));
    tiles.show(None);
    assert!(pump(&mut run, &flag, 1_000));
    tiles.show(Some(view(3)));
    assert!(pump(&mut run, &flag, 1_000));
    assert_eq!(*reads.borrow(), 1);
}

#[test]
fn showing_the_same_view_again_wakes_nothing() {
    let tiles = SharedTiles::new(Cache::new(2));
    tiles.show(Some(view(3)));
    let changes = tiles.changes();
    tiles.show(Some(view(3)));
    assert_eq!(tiles.changes(), changes);
    tiles.show(None);
    assert_ne!(tiles.changes(), changes);
}

#[test]
fn a_store_gone_is_read_again_when_a_map_is_next_shown() {
    let tiles = SharedTiles::new(Cache::new(8));
    let (mut store, reads) = store(&[3]);
    store.pulled = true;
    let mut loader = Loader::new(PAPER, 64);
    let events = RefCell::new(Vec::new());
    let flag = Arc::new(Flag::default());
    let tiles = &tiles;
    {
        let mut run: Pin<Box<dyn Future<Output = _>>> =
            Box::pin(driver::run(tiles, &mut store, &mut loader, |e| {
                events.borrow_mut().push(e)
            }));
        tiles.show(Some(view(3)));
        assert!(pump(&mut run, &flag, 10_000));
        // The levels were read, every tile failed, and the store said it was
        // gone: it holds no levels now, and nothing more is read while the
        // map stays.
        assert_eq!(*reads.borrow(), 1);
        assert_eq!(tiles.zooms(), 0);
        assert_eq!(events.borrow().last(), Some(&Event::Zooms(0)));
        assert!(!events.borrow().iter().any(|e| matches!(e, Event::Tile(_))));
        // A failed read is not remembered as a missing tile.
        let key = TileKey { z: 3, x: 1, y: 1 };
        assert!(!tiles.cache().borrow().is_missing(key));
        tiles.show(Some(view(3)));
        assert!(pump(&mut run, &flag, 10_000));
        assert_eq!(*reads.borrow(), 1);

        // The map closes and opens again: the levels are read again, and the
        // tiles load.
        tiles.show(None);
        assert!(pump(&mut run, &flag, 10_000));
        tiles.show(Some(view(3)));
        assert!(pump(&mut run, &flag, 10_000));
        assert_eq!(*reads.borrow(), 2);
        assert_eq!(tiles.zooms(), 1 << 3);
        assert!(events.borrow().iter().any(|e| matches!(e, Event::Tile(_))));
    }
}
