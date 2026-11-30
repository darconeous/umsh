//! The map's geometry: where a position falls on Web Mercator tiles, how a
//! set of positions is framed, and the scale bar and bearing beside them.
//!
//! A position is projected once, into [`World`] coordinates: the whole
//! Mercator square as 32 bits a side. Everything after that (pixels at a
//! zoom, tile indices, panning, zooming) is integer shifts, so drawing a
//! frame never touches floating point. The ESP32-S3 has no double-precision
//! unit, and single precision loses whole pixels at the deeper zooms.
//!
//! Tiles are the ordinary 256-pixel XYZ tiles MeshCore's layout holds:
//! `/tiles/{z}/{x}/{y}.png`, with y counted down from the north.

use umsh_map_tiles::Wanted;

/// The deepest zoom the map frames at.
pub const MAX_ZOOM: u8 = 17;
/// How many levels past the card's deepest zoom a tile is enlarged before
/// the grid stands in.
pub const UPSCALE_LEVELS: u8 = umsh_map_tiles::UPSCALE;
/// What a tile's transparent pixels are drawn over: the light land color of
/// the street maps tiles usually come in, so tiles stay light.
pub const PAPER: umsh_map_tiles::Paper = umsh_map_tiles::Paper {
    r: 0xF2,
    g: 0xEF,
    b: 0xE9,
};
/// A tile's side, in pixels.
pub const TILE: u32 = 256;
/// A cell at least this wide, in meters, is a coarse position: drawn
/// hollow, and left out of the overview's framing.
pub const COARSE_M: u32 = 5_000;
/// Markers closer than this, in pixels, merge into a count.
pub const CLUSTER_PX: i32 = 13;
/// The shortest scale bar, in pixels.
pub const BAR_MIN_PX: f32 = 40.0;

/// The latitude Web Mercator stops at, in degrees.
const MAX_LAT: f64 = 85.051_128_779_806_59;
const EQUATOR_M: f32 = 40_075_016.686;

/// A position on the Mercator square: `x` east from the antimeridian, `y`
/// south from the top edge, each as a fraction of the side in 32 bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct World {
    pub x: u32,
    pub y: u32,
}

impl World {
    /// Projects latitude and longitude in degrees. Latitude is clamped to
    /// where the projection ends.
    pub fn from_degrees(lat: f64, lon: f64) -> World {
        let lat = lat.clamp(-MAX_LAT, MAX_LAT).to_radians();
        let x = (lon + 180.0) / 360.0;
        let y =
            (1.0 - libm::log(libm::tan(lat) + 1.0 / libm::cos(lat)) / core::f64::consts::PI) / 2.0;
        World {
            x: unit(x),
            y: unit(y),
        }
    }

    /// Projects millionths of a degree, as a GNSS reading carries them.
    pub fn from_micro(lat: i32, lon: i32) -> World {
        World::from_degrees(f64::from(lat) / 1e6, f64::from(lon) / 1e6)
    }

    /// The latitude, in degrees: the inverse projection, for the scale bar.
    pub fn latitude(self) -> f32 {
        let n = core::f64::consts::PI * (1.0 - 2.0 * (f64::from(self.y) / SIDE));
        libm::atan(libm::sinh(n)).to_degrees() as f32
    }

    /// The longitude, in degrees.
    pub fn longitude(self) -> f32 {
        (f64::from(self.x) / SIDE * 360.0 - 180.0) as f32
    }

    /// The pixel at zoom `z`, where the whole square is `256 << z` pixels
    /// a side.
    pub fn pixel(self, z: u8) -> (u32, u32) {
        let s = 24 - u32::from(z.min(24));
        (self.x >> s, self.y >> s)
    }

    /// The tile at zoom `z` holding this position.
    pub fn tile(self, z: u8) -> (u32, u32) {
        if z == 0 {
            return (0, 0);
        }
        let s = 32 - u32::from(z.min(31));
        (self.x >> s, self.y >> s)
    }
}

const SIDE: f64 = 4_294_967_296.0;

fn unit(f: f64) -> u32 {
    (f.clamp(0.0, 1.0) * SIDE).min(SIDE - 1.0) as u32
}

/// Meters per pixel at zoom `z` and latitude `lat` (degrees).
pub fn meters_per_pixel(z: u8, lat: f32) -> f32 {
    EQUATOR_M * libm::cosf(lat.to_radians()) / (TILE as f32 * (1u32 << z.min(24)) as f32)
}

/// What a map shows: a zoom, and the position at the center of its area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub z: u8,
    pub center: World,
}

impl Frame {
    /// Frames `points` in an area `w` by `h` pixels, at the deepest zoom
    /// that holds them all, no deeper than `cap`. One point, or none, is
    /// framed at `cap`. The span is measured the short way round, so a set
    /// straddling the antimeridian frames as one.
    pub fn fit(points: impl Iterator<Item = World> + Clone, w: u32, h: u32, cap: u8) -> Frame {
        let Some(first) = points.clone().next() else {
            return Frame {
                z: cap,
                center: World::default(),
            };
        };
        // x: offsets from the first point, signed, so wrapping is the short
        // way; y never wraps.
        let (mut west, mut east) = (0i64, 0i64);
        let (mut north, mut south) = (first.y, first.y);
        for p in points {
            let dx = i64::from(p.x.wrapping_sub(first.x) as i32);
            west = west.min(dx);
            east = east.max(dx);
            north = north.min(p.y);
            south = south.max(p.y);
        }
        let center = World {
            x: first.x.wrapping_add(((west + east) / 2) as i32 as u32),
            y: ((u64::from(north) + u64::from(south)) / 2) as u32,
        };
        let (span_x, span_y) = ((east - west) as u64, u64::from(south - north));
        let mut z = cap.min(24);
        while z > 0 && ((span_x >> (24 - z)) > u64::from(w) || (span_y >> (24 - z)) > u64::from(h))
        {
            z -= 1;
        }
        Frame { z, center }
    }

    /// Where `p` falls, in pixels from the area's center.
    pub fn offset(self, p: World) -> (i32, i32) {
        let s = 24 - u32::from(self.z.min(24));
        let dx = (p.x.wrapping_sub(self.center.x) as i32) >> s;
        let dy = (i64::from(p.y) - i64::from(self.center.y)) >> s;
        (
            dx,
            dy.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        )
    }

    /// Moved by `dx`, `dy` pixels: east and south are positive.
    pub fn panned(self, dx: i32, dy: i32) -> Frame {
        let s = 24 - u32::from(self.z.min(24));
        let x = self.center.x.wrapping_add((dx as u32).wrapping_shl(s));
        let y = (i64::from(self.center.y) + (i64::from(dy) << s)).clamp(0, i64::from(u32::MAX));
        Frame {
            z: self.z,
            center: World { x, y: y as u32 },
        }
    }

    /// One level closer (`steps` > 0) or farther, about the center, kept
    /// within 0 and `MAX_ZOOM`.
    pub fn zoomed(self, steps: i8) -> Frame {
        let z = (i16::from(self.z) + i16::from(steps)).clamp(0, i16::from(MAX_ZOOM));
        Frame {
            z: z as u8,
            center: self.center,
        }
    }

    /// Meters per pixel at the center.
    pub fn meters_per_pixel(self) -> f32 {
        meters_per_pixel(self.z, self.center.latitude())
    }

    /// The tiles an area `w` by `h` pixels shows, centered on this frame.
    pub fn tiles(self, w: u32, h: u32) -> TileRange {
        let (cx, cy) = self.center.pixel(self.z);
        let size = (TILE as u64) << self.z.min(24);
        let left = i64::from(cx) - i64::from(w / 2);
        let top = (i64::from(cy) - i64::from(h / 2)).max(0);
        let bottom = (i64::from(cy) + i64::from(h - h / 2) - 1).min(size as i64 - 1);
        let right = left + i64::from(w) - 1;
        TileRange {
            z: self.z,
            x0: left.div_euclid(i64::from(TILE)),
            x1: right.div_euclid(i64::from(TILE)),
            y0: (top / i64::from(TILE)) as u32,
            y1: (bottom.max(top) / i64::from(TILE)) as u32,
        }
    }
}

/// The deepest zoom at which a cell `cell_m` meters wide still fits `px`
/// pixels at latitude `lat`: a coarse position is never framed closer than
/// its own size.
pub fn cell_cap(cell_m: u32, px: u32, lat: f32) -> u8 {
    let mut z = MAX_ZOOM;
    while z > 0 && cell_m as f32 / meters_per_pixel(z, lat) > px as f32 {
        z -= 1;
    }
    z
}

/// A block of tiles at one zoom, inclusive. Columns may run past either
/// edge of the square; [`TileRange::column`] wraps them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileRange {
    pub z: u8,
    pub x0: i64,
    pub x1: i64,
    pub y0: u32,
    pub y1: u32,
}

impl TileRange {
    /// A column index as the card names it, wrapped around the square.
    pub fn column(&self, x: i64) -> u32 {
        x.rem_euclid(1i64 << self.z.min(31)) as u32
    }

    pub fn count(&self) -> u32 {
        ((self.x1 - self.x0 + 1) as u32) * (self.y1 - self.y0 + 1)
    }
}

/// Where a tile's pixels come from: itself, or part of an ancestor the card
/// holds, enlarged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileSource {
    /// The tile to read.
    pub z: u8,
    pub x: u32,
    pub y: u32,
    /// Levels above the wanted tile: each pixel is drawn `1 << up` wide.
    pub up: u8,
    /// The top-left of the wanted tile's part, in the source's pixels.
    pub sub_x: u32,
    pub sub_y: u32,
}

/// The source of tile (`z`, `x`, `y`) given the zooms the card holds
/// (`zooms`, bit `z` set when it has that level): the tile itself, else the
/// nearest ancestor up to [`UPSCALE_LEVELS`] above, else none and the grid.
pub fn source(z: u8, x: u32, y: u32, zooms: u32) -> Option<TileSource> {
    sources(z, x, y, zooms).next()
}

/// Every source tile (`z`, `x`, `y`) may be drawn from, nearest first:
/// itself and its ancestors up to [`UPSCALE_LEVELS`] above, at the levels
/// the card holds. Where the card lacks a tile, its nearest ancestor it
/// has stands in.
pub fn sources(z: u8, x: u32, y: u32, zooms: u32) -> impl Iterator<Item = TileSource> {
    (0..=UPSCALE_LEVELS.min(z))
        .filter(move |&up| {
            let at = z - up;
            at < 32 && zooms & (1 << at) != 0
        })
        .map(move |up| {
            let part = TILE >> up;
            let mask = (1u32 << up) - 1;
            TileSource {
                z: z - up,
                x: x >> up,
                y: y >> up,
                up,
                sub_x: (x & mask) * part,
                sub_y: (y & mask) * part,
            }
        })
}

/// The tiles an area `w` by `h` pixels shows under `frame`, at the frame's
/// own zoom, for them to be read, with the way it is being panned (each
/// axis −1, 0 or 1, east and south positive). Columns past the antimeridian
/// wrap, as the painter draws them.
pub fn wanted(frame: Frame, w: u32, h: u32, pan: (i8, i8)) -> Wanted {
    let range = frame.tiles(w, h);
    let side = 1i64 << frame.z.min(31);
    // The first column, wrapped onto the square, and the center measured
    // along the same unwrapped columns.
    let x0 = range.x0.rem_euclid(side);
    let shift = x0 - range.x0;
    let span = (range.x1 - range.x0).min(side - 1);
    let (cx, cy) = frame.center.pixel(frame.z);
    Wanted {
        z: frame.z,
        x0: x0 as u32,
        x1: (x0 + span) as u32,
        y0: range.y0,
        y1: range.y1,
        center_x: (i64::from(cx) + shift * i64::from(TILE)) as u64,
        center_y: u64::from(cy),
        pan_x: pan.0.signum(),
        pan_y: pan.1.signum(),
        up: umsh_map_tiles::UPSCALE,
    }
}

/// The scale bar: the first of 1, 2 and 5 times a power of ten, in meters,
/// that is at least [`BAR_MIN_PX`] long, and its length in pixels.
pub fn scale_bar(meters_per_pixel: f32) -> (u32, u16) {
    let mut decade = 1u32;
    loop {
        for step in [1, 2, 5] {
            let m = step * decade;
            let px = m as f32 / meters_per_pixel;
            if px >= BAR_MIN_PX || decade >= 1_000_000 {
                return (m, px.min(f32::from(u16::MAX)) as u16);
            }
        }
        decade *= 10;
    }
}

/// The eight points of the compass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compass {
    N,
    NE,
    E,
    SE,
    S,
    SW,
    W,
    NW,
}

impl Compass {
    pub fn label(self) -> &'static str {
        match self {
            Compass::N => "N",
            Compass::NE => "NE",
            Compass::E => "E",
            Compass::SE => "SE",
            Compass::S => "S",
            Compass::SW => "SW",
            Compass::W => "W",
            Compass::NW => "NW",
        }
    }

    /// The direction, in degrees clockwise from north, it points.
    pub fn degrees(self) -> u16 {
        self as u16 * 45
    }
}

/// The bearing from `a` to `b`, latitude and longitude in degrees, to the
/// nearest of eight points.
pub fn compass(a: (f32, f32), b: (f32, f32)) -> Compass {
    let (la, lb) = (a.0.to_radians(), b.0.to_radians());
    let dl = (b.1 - a.1).to_radians();
    let y = libm::sinf(dl) * libm::cosf(lb);
    let x = libm::cosf(la) * libm::sinf(lb) - libm::sinf(la) * libm::cosf(lb) * libm::cosf(dl);
    let deg = libm::atan2f(y, x).to_degrees();
    let deg = if deg < 0.0 { deg + 360.0 } else { deg };
    const POINTS: [Compass; 8] = [
        Compass::N,
        Compass::NE,
        Compass::E,
        Compass::SE,
        Compass::S,
        Compass::SW,
        Compass::W,
        Compass::NW,
    ];
    POINTS[(((deg + 22.5) / 45.0) as usize) % 8]
}

/// A marker or a merged count of them, in drawing order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cluster {
    /// Where the first member sits, in pixels from the area's center.
    pub x: i32,
    pub y: i32,
    /// Index of the first member, in the order given.
    pub first: u8,
    pub count: u8,
}

/// Merges markers that would touch, first come first: each joins the first
/// earlier cluster within [`CLUSTER_PX`]. `skip` (the focused marker) never
/// merges and is left out. Markers past `out`'s capacity are dropped.
pub fn clusters<const N: usize>(
    points: impl Iterator<Item = (i32, i32)>,
    skip: Option<usize>,
    out: &mut heapless::Vec<Cluster, N>,
) {
    out.clear();
    'next: for (i, (x, y)) in points.enumerate() {
        if Some(i) == skip {
            continue;
        }
        for c in out.iter_mut() {
            let (dx, dy) = (c.x - x, c.y - y);
            if dx * dx + dy * dy < CLUSTER_PX * CLUSTER_PX {
                c.count = c.count.saturating_add(1);
                continue 'next;
            }
        }
        _ = out.push(Cluster {
            x,
            y,
            first: i.min(255) as u8,
            count: 1,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn near(a: f32, b: f32, eps: f32) -> bool {
        (a - b).abs() <= eps
    }

    #[test]
    fn projection_corners_and_center() {
        let c = World::from_degrees(0.0, 0.0);
        assert_eq!(
            c,
            World {
                x: 1 << 31,
                y: 1 << 31
            }
        );
        let nw = World::from_degrees(90.0, -180.0);
        assert_eq!((nw.x, nw.y), (0, 0));
        let se = World::from_degrees(-90.0, 180.0);
        assert_eq!((se.x, se.y), (u32::MAX, u32::MAX));
        assert!(near(
            World::from_degrees(45.5, -121.7).latitude(),
            45.5,
            1e-4
        ));
        assert!(near(
            World::from_degrees(45.5, -121.7).longitude(),
            -121.7,
            1e-4
        ));
    }

    #[test]
    fn tiles_match_the_xyz_scheme() {
        // Mount Rainier's summit, at zoom 15: tile 5301/11544 in every XYZ
        // tile server (y counted from the north).
        let p = World::from_degrees(46.8529, -121.7604);
        assert_eq!(p.tile(15), (5301, 11544));
        assert_eq!(p.tile(0), (0, 0));
        let (px, py) = p.pixel(15);
        assert_eq!((px >> 8, py >> 8), (5301, 11544));
    }

    #[test]
    fn deep_zoom_keeps_pixels() {
        // Two points 1 m apart east at 46.85° N are about 1.7 px apart at
        // zoom 17 and must not round together.
        let a = World::from_micro(46_852_450, -121_760_550);
        let b = World::from_micro(46_852_450, -121_760_537);
        let f = Frame { z: 17, center: a };
        assert_eq!(f.offset(a), (0, 0));
        assert!(f.offset(b).0 >= 1);
    }

    #[test]
    fn fit_picks_the_deepest_zoom_that_holds_everything() {
        let a = World::from_degrees(46.85, -121.76);
        let b = World::from_degrees(46.87, -121.70);
        let f = Frame::fit([a, b].into_iter(), 400, 140, MAX_ZOOM);
        let (ax, ay) = f.offset(a);
        let (bx, by) = f.offset(b);
        assert!((bx - ax).abs() <= 400 && (by - ay).abs() <= 140);
        let closer = f.zoomed(1);
        let (ax, ay) = closer.offset(a);
        let (bx, by) = closer.offset(b);
        assert!((bx - ax).abs() > 400 || (by - ay).abs() > 140);
    }

    #[test]
    fn fit_of_one_point_uses_the_cap() {
        let a = World::from_degrees(46.85, -121.76);
        assert_eq!(Frame::fit([a].into_iter(), 400, 140, 15).z, 15);
        assert_eq!(
            Frame::fit([a, a].into_iter(), 400, 140, MAX_ZOOM).z,
            MAX_ZOOM
        );
        assert_eq!(Frame::fit(core::iter::empty(), 400, 140, 9).z, 9);
    }

    #[test]
    fn fit_across_the_antimeridian_goes_the_short_way() {
        let a = World::from_degrees(-17.7, 179.9);
        let b = World::from_degrees(-17.8, -179.9);
        let f = Frame::fit([a, b].into_iter(), 400, 140, MAX_ZOOM);
        assert!(f.z >= 8, "z {}", f.z);
    }

    #[test]
    fn pan_and_zoom_are_exact() {
        let f = Frame {
            z: 12,
            center: World::from_degrees(46.85, -121.76),
        };
        let p = f.panned(40, -25);
        assert_eq!(p.offset(f.center), (-40, 25));
        assert_eq!(p.panned(-40, 25), f);
        assert_eq!(f.zoomed(9).z, MAX_ZOOM);
        assert_eq!(f.zoomed(-20).z, 0);
    }

    #[test]
    fn visible_tiles_span_three_columns_at_most_on_both_boards() {
        for (w, h) in [(480u32, 146u32), (320, 164)] {
            for shift in 0..256 {
                let f = Frame {
                    z: 13,
                    center: World::from_degrees(46.85, -121.76),
                }
                .panned(shift, shift / 2);
                let r = f.tiles(w, h);
                assert!(r.x1 - r.x0 < 3);
                assert!(r.y1 - r.y0 < 2);
            }
        }
    }

    #[test]
    fn tile_columns_wrap() {
        let f = Frame {
            z: 2,
            center: World::from_degrees(0.0, -179.0),
        };
        let r = f.tiles(480, 146);
        assert!(r.x0 < 0);
        assert_eq!(r.column(r.x0), 3);
    }

    #[test]
    fn source_prefers_the_tile_then_up_to_two_ancestors() {
        let all = (1 << 13) | (1 << 12);
        let s = source(13, 1310, 2860, all).unwrap();
        assert_eq!((s.z, s.x, s.y, s.up), (13, 1310, 2860, 0));
        let s = source(14, 2621, 5721, all).unwrap();
        assert_eq!((s.z, s.x, s.y, s.up), (13, 1310, 2860, 1));
        assert_eq!((s.sub_x, s.sub_y), (128, 128));
        let s = source(15, 5243, 11442, 1 << 13).unwrap();
        assert_eq!((s.z, s.up, s.sub_x, s.sub_y), (13, 2, 3 * 64, 2 * 64));
        assert_eq!(source(16, 0, 0, 1 << 13), None);
        assert_eq!(source(1, 0, 0, 0), None);
        assert_eq!(source(0, 0, 0, 1).map(|s| s.up), Some(0));
        // Every level the card holds, nearest first, for one it lacks.
        assert!(
            sources(15, 5243, 11442, 0b111 << 13)
                .map(|s| (s.z, s.x, s.y, s.up))
                .eq([
                    (15, 5243, 11442, 0),
                    (14, 2621, 5721, 1),
                    (13, 1310, 2860, 2)
                ])
        );
        assert_eq!(sources(15, 5243, 11442, 1 << 13).count(), 1);
    }

    #[test]
    fn the_tiles_wanted_cover_the_area_at_the_frames_zoom() {
        let f = Frame {
            z: 13,
            center: World::from_degrees(46.85245, -121.76055),
        };
        let w = wanted(f, 480, 146, (3, -1));
        let r = f.tiles(480, 146);
        assert_eq!(w.z, 13);
        assert_eq!((i64::from(w.x0), i64::from(w.x1)), (r.x0, r.x1));
        assert_eq!((w.y0, w.y1), (r.y0, r.y1));
        let (cx, cy) = f.center.pixel(13);
        assert_eq!((w.center_x, w.center_y), (u64::from(cx), u64::from(cy)));
        assert_eq!((w.pan_x, w.pan_y), (1, -1));
        // Past the antimeridian, the columns on both sides, as drawn.
        let f = Frame {
            z: 2,
            center: World::from_degrees(0.0, -179.0),
        };
        let w = wanted(f, 480, 146, (0, 0));
        let r = f.tiles(480, 146);
        assert_eq!((r.x0, r.x1), (-1, 0));
        assert_eq!((w.x0, w.x1), (3, 4));
        for tx in r.x0..=r.x1 {
            let key = umsh_map_tiles::TileKey {
                z: 2,
                x: r.column(tx),
                y: r.y0,
            };
            assert!(w.contains(key), "{tx}");
        }
        // The center is as far into the columns as the frame has it.
        let (cx, _) = f.center.pixel(2);
        assert_eq!(w.center_x, u64::from(cx) + 4 * 256);
        // A world narrower than the area: each column once.
        let f = Frame {
            z: 0,
            center: World::from_degrees(10.0, 0.0),
        };
        let w = wanted(f, 480, 222, (0, 0));
        assert_eq!((w.x0, w.y0, w.y1, w.columns()), (0, 0, 0, 1));
    }

    #[test]
    fn the_cache_is_asked_for_the_level_the_tiles_are_drawn_from() {
        use umsh_map_tiles::{Cache, SharedTiles};

        let f = Frame {
            z: 15,
            center: World::from_degrees(46.85245, -121.76055),
        };
        let view = wanted(f, 480, 146, (0, 0));
        let range = f.tiles(480, 146);
        for zooms in [
            1u32 << 15,
            1 << 14,
            1 << 13,
            1 << 12,
            (1 << 13) | (1 << 9),
            0,
        ] {
            let tiles = SharedTiles::new(Cache::new(2));
            tiles.show(Some(view));
            // Nothing is asked of the store before its levels are read.
            assert_eq!(tiles.cache().borrow().wanted(), None);
            tiles.set_zooms(Some(zooms));
            let asked = tiles.cache().borrow().wanted();
            // The level asked for is the one each visible tile is drawn from.
            let drawn = source(15, range.column(range.x0), range.y0, zooms);
            assert_eq!(asked.map(|w| w.z), drawn.map(|s| s.z), "{zooms:#x}");
            if let (Some(asked), Some(drawn)) = (asked, drawn) {
                assert_eq!((asked.x0, asked.y0), (drawn.x, drawn.y));
                let last = source(15, range.column(range.x1), range.y1, zooms).unwrap();
                assert_eq!((asked.x1, asked.y1), (last.x, last.y));
            }
            // Leaving the map asks for nothing.
            tiles.show(None);
            assert_eq!(tiles.cache().borrow().wanted(), None);
        }
    }

    #[test]
    fn scale_bar_steps_one_two_five() {
        for (z, lat) in [
            (0u8, 0.0f32),
            (MAX_ZOOM, 0.0),
            (MAX_ZOOM, 70.0),
            (8, 45.5),
            (13, 45.5),
        ] {
            let (m, px) = scale_bar(meters_per_pixel(z, lat));
            let lead = m / 10u32.pow(m.ilog10());
            assert!([1, 2, 5].contains(&lead), "{m}");
            assert!(
                px as f32 >= BAR_MIN_PX || m >= 1_000_000,
                "{z} {lat} {m} {px}"
            );
            assert!(px as f32 <= BAR_MIN_PX * 2.5 + 1.0, "{z} {lat} {m} {px}");
        }
    }

    #[test]
    fn cell_cap_never_frames_closer_than_the_cell() {
        let z = cell_cap(5_000, 300, 45.5);
        assert!(5_000.0 / meters_per_pixel(z, 45.5) <= 300.0);
        assert!(5_000.0 / meters_per_pixel(z + 1, 45.5) > 300.0);
        assert_eq!(cell_cap(3, 300, 45.5), MAX_ZOOM);
    }

    #[test]
    fn compass_points() {
        let o = (46.85, -121.76);
        assert_eq!(compass(o, (46.86, -121.76)), Compass::N);
        assert_eq!(compass(o, (46.86, -121.745)), Compass::NE);
        assert_eq!(compass(o, (46.85, -121.70)), Compass::E);
        assert_eq!(compass(o, (46.80, -121.76)), Compass::S);
        assert_eq!(compass(o, (46.84, -121.775)), Compass::SW);
        assert_eq!(Compass::W.degrees(), 270);
    }

    #[test]
    fn clusters_merge_first_come_and_skip_the_focus() {
        let pts = [(0, 0), (5, 5), (100, 0), (3, -4), (101, 2)];
        let mut out: heapless::Vec<Cluster, 8> = heapless::Vec::new();
        clusters(pts.into_iter(), None, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].first, out[0].count), (0, 3));
        assert_eq!((out[1].first, out[1].count), (2, 2));
        clusters(pts.into_iter(), Some(0), &mut out);
        assert_eq!((out[0].first, out[0].count), (1, 2));
        assert!(out.iter().all(|c| c.first != 0));
    }
}
