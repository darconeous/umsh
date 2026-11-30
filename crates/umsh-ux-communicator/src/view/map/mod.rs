//! The map: every placed node over the tiles, north up, the card along the
//! bottom saying what the wheel is on; and beside the rail, its overview.
//!
//! One canvas paints the tiles (or the grid where there are none), the
//! markers, and what lies between them and the device. What carries text
//! (the scale bar, north, cluster counts, the filter, the focused node's
//! avatar) is built over it, from the same frame.

use core::ops::Range;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Mask, Painter, Rect, Size};

use crate::avatar::{Outline, PeerShape};
use crate::board::Metrics;
use crate::map::{self, Frame, TILE, World};
use crate::model::{MAX_PLACED, PlaceSource, Placed, Recency, Section, State};
use crate::nav::places::map_area;
use crate::nav::{MapMenu, MapView, Screen, keys};
use crate::view::{Ui, icon, line};
use crate::{font, theme};

mod card;
mod menu;

pub(crate) use card::distance;

/// The markers, as the engine's masks.
mod marker {
    use umsh_embedded_gui::Mask;

    include!(concat!(env!("OUT_DIR"), "/marker_masks.rs"));
}

/// The grid that stands in for missing tiles: a line every this many
/// pixels of the map, so a pan still reads.
const GRID: i64 = 48;
/// A chip drawn over the map: Move, and on a board with touch, back and
/// zoom.
const CHIP: u32 = 30;
/// The focused node's avatar, and the ring round it.
const AVATAR: u32 = 26;
const RING: u32 = 34;
/// A rough position's marker, and a reported one's dashed ring.
const DASHES: [(i32, i32); 12] = [
    (10, 0),
    (9, 5),
    (5, 9),
    (0, 10),
    (-5, 9),
    (-9, 5),
    (-10, 0),
    (-9, -5),
    (-5, -9),
    (0, -10),
    (5, -9),
    (9, -5),
];

/// Marker outlines: dark on light tiles and on the grid alike.
const MARK_LINE: Rgb565 = theme::BACKGROUND;
const WHITE: Rgb565 = Rgb565::new(31, 63, 31);
/// A node the filter leaves out.
const DIMMED: Rgb565 = Rgb565::new(17, 36, 19);
/// The line from the device to the focused node, and the device's halo.
const REACH: Rgb565 = Rgb565::new(3, 25, 25);
const HALO: Rgb565 = Rgb565::new(4, 12, 9);

/// What the canvas paints, fixed as the screen is built so the canvas and
/// what is built over it agree.
#[derive(Clone, Copy, Debug)]
struct Look {
    frame: Frame,
    /// The node drawn as focused: the one the wheel is on, or in movement
    /// mode the one under the crosshair.
    focus: Option<usize>,
    /// The device, while it has a fix.
    dot: Option<World>,
    moving: bool,
    /// The nodes the filter leaves in, a bit each.
    matched: u64,
    /// Changes with the nodes placed.
    generation: u32,
}

impl Look {
    /// The map `map` shows, at its stop.
    fn of(state: &State, map: &MapView) -> Self {
        let focus = if map.moving {
            state.map_near(map)
        } else {
            map.place.as_ref().and_then(|id| state.place_index(id))
        };
        Self {
            frame: map.frame,
            focus,
            dot: state.own_world(),
            moving: map.moving,
            matched: state.map_matches(map),
            generation: state.node.placed_generation(),
        }
    }

    /// The overview beside the rail, an area `w` by `h`.
    fn preview(state: &State, w: u32, h: u32) -> Self {
        Self {
            frame: state.overview_frame(w, h),
            focus: None,
            dot: state.own_world(),
            moving: false,
            matched: u64::MAX,
            generation: state.node.placed_generation(),
        }
    }

    /// What the canvas is painted again for: anything here that moves a
    /// pixel of it.
    fn revision(&self) -> u32 {
        let dot = self.dot.map_or((i32::MIN, 0), |dot| self.frame.offset(dot));
        let words = [
            u32::from(self.frame.z),
            self.frame.center.x,
            self.frame.center.y,
            self.focus.map_or(u32::MAX, |f| f as u32),
            dot.0 as u32,
            dot.1 as u32,
            u32::from(self.moving),
            self.matched as u32,
            (self.matched >> 32) as u32,
            self.generation,
        ];
        words.iter().fold(0x811C_9DC5u32, |hash, word| {
            word.to_le_bytes()
                .iter()
                .fold(hash, |h, &b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
        })
    }
}

/// The map screen: the map, the card along its bottom, and what is open
/// over them.
#[inline(never)]
pub(crate) fn body(state: &State, ui: &mut Ui) {
    let Screen::Map { map, .. } = state.screen() else {
        return;
    };
    let m = state.metrics();
    let (w, h) = map_area(m);
    let look = Look::of(state, map);
    let count = state.node.placed_count();
    // Where nothing recent is placed, Show older takes focus from the map.
    let older = count == 0 && map.recency != Recency::Any;
    ui.column(|ui| {
        ui.stack(|ui| {
            // Keyed even where it takes no focus: arriving tiles repaint it
            // by this key.
            let canvas = ui
                .canvas(look.revision(), move |s, p, rect| paint(s, p, rect, look))
                .size(w, h)
                .key(keys::MAP);
            let canvas = if older {
                canvas
            } else {
                canvas
                    .focusable(keys::MAP)
                    .on_key(State::map_key)
                    .on_turn(State::map_turn)
            };
            #[cfg(feature = "touch")]
            let canvas = canvas.on_drag(DragAxes::Both.with_taps(), State::map_drag);
            _ = canvas;
            // A menu covers the bottom left; the bar would show through
            // beneath it.
            over(state, ui, m, look, w, h, map.menu.is_none());
            if let Some(index) = look.focus {
                focused(state, ui, look, index);
            }
            if let Some(filter) = &map.filter {
                filter_field(ui, m, filter.text());
            }
            if count == 0 {
                empty(ui, m, map.recency);
            } else {
                move_chip(ui, map);
            }
            if m.back {
                buttons(ui);
            }
        })
        .size(w, h)
        .clip();
        card::view(state, ui, m, map, look.focus);
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(State::back);
    match map.menu {
        Some(MapMenu::Node) => menu::node(state, ui, m, map),
        Some(MapMenu::Recency) => menu::recency(ui, m, map),
        None => {}
    }
}

/// The map's overview beside the rail. It never takes focus; a finger
/// opens the map.
#[inline(never)]
pub(crate) fn preview(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let (w, h) = (m.beside_rail(), m.below_strip());
    let look = Look::preview(state, w, h);
    ui.button(keys::MAP_PREVIEW, |ui, _| {
        ui.stack(|ui| {
            ui.canvas(look.revision(), move |s, p, rect| paint(s, p, rect, look))
                .size(w, h);
            over(state, ui, m, look, w, h, true);
        })
        .size(w, h)
        .clip();
    })
    .size(w, h)
    .role(Role::Pointer)
    .on_press(|s| s.enter_section(Section::Map));
}

/// What is built over the canvas on every map: the counts of merged
/// markers, north, and the scale bar when `bar`.
fn over(state: &State, ui: &mut Ui, m: &'static Metrics, look: Look, w: u32, h: u32, bar: bool) {
    let markers = state.markers(look.frame, look.focus, look.matched);
    for cluster in markers.clusters.iter().filter(|c| c.count > 1) {
        if on_screen((cluster.x, cluster.y), w, h) {
            ui.text(cluster.count)
                .font(&font::BOLD, m.rail_label)
                .color(theme::TEXT)
                .lines(1)
                .no_shrink()
                .align(Alignment::CENTER)
                .offset(Point::new(cluster.x, cluster.y));
        }
    }
    north(ui, m);
    if bar {
        scale_bar(ui, m, look.frame);
    }
}

/// Whether a point that far from the middle of an area `w` by `h` shows,
/// with room for a marker past the edge.
fn on_screen((x, y): (i32, i32), w: u32, h: u32) -> bool {
    x.unsigned_abs() < w / 2 + 16 && y.unsigned_abs() < h / 2 + 16
}

/// North, in a chip at the top right.
fn north(ui: &mut Ui, m: &Metrics) {
    ui.stack(|ui| {
        ui.rect()
            .fill(theme::BACKGROUND)
            .opacity(184)
            .radius(7)
            .size(22, 40);
        ui.column(|ui| {
            ui.mask(&icon::NORTH).color(theme::TEXT_SECONDARY);
            line(ui, "N", &font::BOLD, m.rail_label, theme::TEXT_SECONDARY);
        })
        .align_children(Align::Center);
    })
    .size(22, 40)
    .align(Alignment::TOP_RIGHT)
    .margin_top(4)
    .margin_right(7);
}

/// The scale bar, at the bottom left: a length of the frame at its
/// latitude, 1, 2 or 5 times a power of ten.
fn scale_bar(ui: &mut Ui, m: &Metrics, frame: Frame) {
    let (meters, px) = map::scale_bar(frame.meters_per_pixel());
    let px = u32::from(px);
    ui.row(|ui| {
        ui.stack(|ui| {
            ui.rect()
                .fill(theme::TEXT)
                .size(2, 6)
                .align(Alignment::BOTTOM_LEFT);
            ui.rect()
                .fill(theme::TEXT)
                .size(px, 2)
                .align(Alignment::BOTTOM_LEFT);
            ui.rect()
                .fill(theme::TEXT)
                .size(2, 6)
                .align(Alignment::BOTTOM_RIGHT);
        })
        .size(px, 6);
        if meters < 1000 {
            line(
                ui,
                format_args!("{meters} m"),
                &font::BOLD,
                m.rail_label,
                theme::TEXT_SECONDARY,
            );
        } else {
            line(
                ui,
                format_args!("{} km", meters / 1000),
                &font::BOLD,
                m.rail_label,
                theme::TEXT_SECONDARY,
            );
        }
    })
    .gap(6)
    .align_children(Align::Center)
    .pad_x(6)
    .pad_y(2)
    .fill(theme::BACKGROUND)
    .radius(5)
    .align(Alignment::BOTTOM_LEFT)
    .margin_left(7)
    .margin_bottom(6);
}

/// The focused node: its whole avatar, over the ring the canvas draws.
fn focused(state: &State, ui: &mut Ui, look: Look, index: usize) {
    let Some(placed) = state.node.placed(index) else {
        return;
    };
    let (x, y) = look.frame.offset(placed.world);
    crate::view::avatar::view(ui, &placed.avatar, AVATAR)
        .align(Alignment::CENTER)
        .offset(Point::new(x, y));
}

/// What is typed to narrow the map, with its caret, at the top left.
fn filter_field(ui: &mut Ui, m: &'static Metrics, text: &str) {
    ui.row(|ui| {
        ui.mask(&icon::SEARCH).color(theme::TEXT_TERTIARY);
        line(ui, text, &font::REGULAR, m.body, theme::TEXT);
        ui.rect().fill(theme::ACCENT).size(2, m.body);
    })
    .gap(4)
    .align_children(Align::Center)
    .pad_left(8)
    .pad_right(10)
    .height(30)
    .fill(theme::ACTIVE_FIELD)
    .radius(12)
    .border(2, theme::ACCENT)
    .align(Alignment::TOP_LEFT)
    .margin_top(8)
    .margin_left(if m.back { 44 } else { 8 });
}

/// Move, at the bottom right: ringed while the wheel is on it, filled in
/// movement mode. A finger presses it.
fn move_chip(ui: &mut Ui, map: &MapView) {
    let (fill, border, color) = if map.moving {
        (theme::ACCENT, None, WHITE)
    } else if map.on_move {
        (theme::FOCUS, Some(theme::ACCENT), theme::ACCENT)
    } else {
        (theme::BACKGROUND, None, theme::TEXT_SECONDARY)
    };
    chip(
        ui,
        keys::MAP_MOVE,
        &icon::MOVE,
        (fill, border, color),
        State::toggle_moving,
    )
    .align(Alignment::BOTTOM_RIGHT)
    .margin_right(5)
    .margin_bottom(7);
}

/// Back, and zooming in and out: for a finger alone, on a board with
/// touch.
fn buttons(ui: &mut Ui) {
    let idle = (theme::BACKGROUND, None, theme::TEXT_SECONDARY);
    chip(ui, keys::MAP_BACK, &icon::BACK, idle, State::map_back)
        .align(Alignment::TOP_LEFT)
        .margin_left(7)
        .margin_top(5);
    chip(ui, keys::MAP_ZOOM_IN, &icon::ZOOM_IN, idle, |s| {
        s.zoom_map(1)
    })
    .align(Alignment::TOP_RIGHT)
    .margin_right(5)
    .margin_top(49);
    chip(ui, keys::MAP_ZOOM_OUT, &icon::ZOOM_OUT, idle, |s| {
        s.zoom_map(-1)
    })
    .align(Alignment::TOP_RIGHT)
    .margin_right(5)
    .margin_top(85);
}

/// A rounded button drawn over the map, which only a finger presses:
/// filled, perhaps ringed, its glyph in a color.
fn chip<'u>(
    ui: &'u mut Ui,
    key: FocusKey,
    glyph: &'static Mask,
    (fill, border, color): (Rgb565, Option<Rgb565>, Rgb565),
    act: fn(&mut State),
) -> crate::view::Node<'u, kind::Button> {
    ui.button(key, |ui, _| {
        ui.rect()
            .fill(fill)
            .radius(8)
            .when(fill == theme::BACKGROUND, |r| r.opacity(204))
            .when(border.is_some(), |r| {
                r.border(2, border.unwrap_or(theme::ACCENT))
            })
            .size(CHIP, CHIP);
        ui.mask(glyph).color(color);
    })
    .size(CHIP, CHIP)
    .role(Role::Pointer)
    .on_press(act)
}

/// Nothing placed: said in a card over the map, with Show older where
/// older positions would show.
fn empty(ui: &mut Ui, m: &'static Metrics, recency: Recency) {
    let older = recency != Recency::Any;
    ui.column(|ui| {
        ui.mask(&icon::PIN).color(theme::TEXT_TERTIARY);
        line(
            ui,
            if older {
                "No recent locations"
            } else {
                "No locations"
            },
            &font::SEMIBOLD,
            m.body,
            theme::TEXT_SECONDARY,
        );
        if older {
            ui.button(keys::MAP_SHOW_OLDER, |ui, button| {
                line(ui, "Show older", &font::BOLD, m.body, theme::ACCENT)
                    .pad_x(24)
                    .pad_y(6)
                    .radius(10)
                    .when(button.focused, |look| {
                        look.fill(theme::FOCUS).border(2, theme::ACCENT)
                    });
            })
            .on_press(State::show_older_places);
        }
    })
    .gap(6)
    .align_children(Align::Center)
    .pad_x(20)
    .pad_y(10)
    .fill(theme::PANEL)
    .radius(14)
    .border(1, theme::MENU_LINE)
    .align(Alignment::CENTER);
}

/// Paints the map `look` frames into `rect`.
fn paint(state: &State, p: &mut Painter<'_>, rect: Rect, look: Look) {
    let w = rect.size.width;
    let h = rect.size.height;
    let middle = Point::new(
        rect.origin.x + (w / 2) as i32,
        rect.origin.y + (h / 2) as i32,
    );
    let at = |(x, y): (i32, i32)| Point::new(middle.x + x, middle.y + y);
    ground(state, p, rect, look.frame);
    let count = state.node.placed_count().min(MAX_PLACED);
    let focused = look.focus.and_then(|i| state.node.placed(i));
    // The way from the device to the focused node.
    if let (Some(dot), Some(node)) = (look.dot, &focused)
        && !look.moving
    {
        dotted(
            p,
            at(look.frame.offset(dot)),
            at(look.frame.offset(node.world)),
            rect,
        );
    }
    // Those the filter leaves out, as dots.
    for i in (0..count).filter(|&i| look.matched & (1 << i) == 0) {
        if let Some(node) = state.node.placed(i) {
            let point = look.frame.offset(node.world);
            if on_screen(point, w, h) {
                disc(p, at(point), 8, WHITE);
                disc(p, at(point), 6, DIMMED);
            }
        }
    }
    let markers = state.markers(look.frame, look.focus, look.matched);
    for cluster in &markers.clusters {
        let point = (cluster.x, cluster.y);
        if !on_screen(point, w, h) {
            continue;
        }
        if cluster.count > 1 {
            disc(p, at(point), 20, theme::TEXT_SECONDARY);
            disc(p, at(point), 17, theme::MENU);
        } else if let Some(node) = state
            .node
            .placed(usize::from(markers.index[usize::from(cluster.first)]))
        {
            marker(p, at(point), &node);
        }
    }
    if let Some(dot) = look.dot {
        let point = at(look.frame.offset(dot));
        disc(p, point, 22, HALO);
        disc(p, point, 15, WHITE);
        disc(p, point, 11, theme::ACCENT);
    }
    if let Some(node) = &focused {
        let point = at(look.frame.offset(node.world));
        if matches!(node.source, PlaceSource::Reported { .. }) {
            disc(p, point, 2 * 21 + 5, WHITE);
            dashes(p, point, 21);
        }
        disc(p, point, RING, theme::ACCENT);
        disc(p, point, RING - 4, theme::BACKGROUND);
    }
    if look.moving {
        crosshair(p, middle);
    }
}

/// The tiles the card holds under `frame`, enlarged from up to two levels
/// above where it lacks the level, and the grid where it holds none.
fn ground(state: &State, p: &mut Painter<'_>, rect: Rect, frame: Frame) {
    let w = rect.size.width;
    let h = rect.size.height;
    p.fill(rect, Corners::NONE, theme::BACKGROUND);
    let (cx, cy) = frame.center.pixel(frame.z);
    let left = i64::from(cx) - i64::from(w / 2);
    let top = i64::from(cy) - i64::from(h / 2);
    let first = |from: i64| from.div_euclid(GRID) * GRID + GRID;
    let mut x = first(left);
    while x < left + i64::from(w) {
        let line = Rect::new(
            Point::new(rect.origin.x + (x - left) as i32, rect.origin.y),
            Size::new(1, h),
        );
        p.fill(line, Corners::NONE, theme::FIELD);
        x += GRID;
    }
    let mut y = first(top);
    while y < top + i64::from(h) {
        let line = Rect::new(
            Point::new(rect.origin.x, rect.origin.y + (y - top) as i32),
            Size::new(w, 1),
        );
        p.fill(line, Corners::NONE, theme::FIELD);
        y += GRID;
    }
    let zooms = state.tiles.zooms();
    if zooms == 0 {
        return;
    }
    let range = frame.tiles(w, h);
    let tile = i64::from(TILE);
    for ty in range.y0..=range.y1 {
        for tx in range.x0..=range.x1 {
            let Some(source) = map::source(frame.z, range.column(tx), ty, zooms) else {
                continue;
            };
            let origin = Point::new(
                rect.origin.x + (tx * tile - left) as i32,
                rect.origin.y + (i64::from(ty) * tile - top) as i32,
            );
            let size = Size::new(TILE, TILE);
            state
                .tiles
                .with_tile(source.z, source.x, source.y, &mut |data| {
                    if source.up == 0 {
                        p.rgb565(data, size, origin);
                    } else {
                        let part = TILE >> source.up;
                        let from = Rect::new(
                            Point::new(source.sub_x as i32, source.sub_y as i32),
                            Size::new(part, part),
                        );
                        p.rgb565_scaled(data, size, from, 1 << source.up, origin);
                    }
                });
        }
    }
}

/// A disc `size` across, centered on `at`.
fn disc(p: &mut Painter<'_>, at: Point, size: u32, color: Rgb565) {
    let half = (size / 2) as i32;
    p.fill_circle(
        Rect::new(Point::new(at.x - half, at.y - half), Size::new(size, size)),
        color,
    );
}

/// `mask` centered on `at`.
fn centered(p: &mut Painter<'_>, mask: &Mask, at: Point, color: Rgb565) {
    let size = mask.size();
    let corner = Point::new(
        at.x - (size.width / 2) as i32,
        at.y - (size.height / 2) as i32,
    );
    p.mask(mask, corner, color);
}

/// A node's marker: its avatar's outline and color, without lettering;
/// hollow where it shared only a rough area, ringed with dashes where a
/// repeater's listing placed it.
fn marker(p: &mut Painter<'_>, at: Point, node: &Placed) {
    let shape = match node.avatar.outline {
        Outline::Peer(shape) => shape,
        Outline::Channel => PeerShape::Circle,
    };
    let (edge, filled, hollow) = match shape {
        PeerShape::Circle => (
            &marker::EDGE_CIRCLE,
            &marker::MARK_CIRCLE,
            &marker::HOLLOW_CIRCLE,
        ),
        PeerShape::Triangle => (
            &marker::EDGE_TRIANGLE,
            &marker::MARK_TRIANGLE,
            &marker::HOLLOW_TRIANGLE,
        ),
        PeerShape::Hexagon => (
            &marker::EDGE_HEXAGON,
            &marker::MARK_HEXAGON,
            &marker::HOLLOW_HEXAGON,
        ),
    };
    if matches!(node.source, PlaceSource::Reported { .. }) {
        disc(p, at, 21, WHITE);
        dashes(p, at, 10);
    }
    centered(p, edge, at, MARK_LINE);
    if node.coarse() {
        centered(p, filled, at, WHITE);
        centered(p, hollow, at, node.avatar.fill);
    } else {
        centered(p, filled, at, node.avatar.fill);
    }
}

/// A dashed ring `radius` from `at`.
fn dashes(p: &mut Painter<'_>, at: Point, radius: i32) {
    for (x, y) in DASHES {
        let dash = Point::new(at.x + x * radius / 10, at.y + y * radius / 10);
        disc(p, dash, 3, MARK_LINE);
    }
}

/// Dots from `from` to `to`, leaving the ends clear: only those within
/// `rect`, however far off it either end lies.
fn dotted(p: &mut Painter<'_>, from: Point, to: Point, rect: Rect) {
    let (dx, dy) = ((to.x - from.x) as f32, (to.y - from.y) as f32);
    let (steps, shown) = dot_steps(from, to, rect);
    for k in shown {
        let t = k as f32 / steps as f32;
        let dot = Point::new(from.x + (dx * t) as i32, from.y + (dy * t) as i32);
        disc(p, dot, 4, REACH);
    }
}

/// How many steps [`dotted`] takes from `from` to `to`, and which of them
/// fall within `rect`, a dot's width around it included, the two at either
/// end left clear.
fn dot_steps(from: Point, to: Point, rect: Rect) -> (i32, Range<i32>) {
    const STEP: f32 = 7.0;
    const DOT: i32 = 4;
    let (dx, dy) = ((to.x - from.x) as f32, (to.y - from.y) as f32);
    let steps = (libm::sqrtf(dx * dx + dy * dy) / STEP) as i32;
    let (left, top) = (rect.origin.x - DOT, rect.origin.y - DOT);
    let right = left + rect.size.width as i32 + 2 * DOT;
    let bottom = top + rect.size.height as i32 + 2 * DOT;
    // How far along the line it is within each pair of edges.
    let (mut t0, mut t1) = (0.0f32, 1.0f32);
    for (d, near, far) in [
        (dx, (left - from.x) as f32, (right - from.x) as f32),
        (dy, (top - from.y) as f32, (bottom - from.y) as f32),
    ] {
        if d == 0.0 {
            if near > 0.0 || far < 0.0 {
                return (steps, 0..0);
            }
        } else {
            let (a, b) = (near / d, far / d);
            t0 = t0.max(a.min(b));
            t1 = t1.min(a.max(b));
        }
    }
    let first = (libm::ceilf(t0 * steps as f32) as i32).max(2);
    let end = (libm::floorf(t1 * steps as f32) as i32 + 1).min(steps - 1);
    (steps, first..end.max(first))
}

/// The crosshair at the middle, in movement mode: dark on a light edge.
fn crosshair(p: &mut Painter<'_>, at: Point) {
    for (color, width) in [(WHITE, 5u32), (MARK_LINE, 2)] {
        let half = (width / 2) as i32;
        for (from, to) in [(-14, -5), (5, 14)] {
            let long = (to - from) as u32;
            p.fill(
                Rect::new(Point::new(at.x + from, at.y - half), Size::new(long, width)),
                Corners::NONE,
                color,
            );
            p.fill(
                Rect::new(Point::new(at.x - half, at.y + from), Size::new(width, long)),
                Corners::NONE,
                color,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use umsh_embedded_gui::{Point, Rect, Size};

    use super::dot_steps;

    fn canvas() -> Rect {
        Rect::new(Point::new(0, 30), Size::new(320, 156))
    }

    #[test]
    fn a_way_on_screen_is_dotted_whole_but_its_ends() {
        let (steps, shown) = dot_steps(Point::new(10, 40), Point::new(290, 40), canvas());
        assert_eq!(steps, 40);
        assert_eq!(shown, 2..39);
    }

    #[test]
    fn a_way_running_far_off_screen_is_dotted_only_where_it_shows() {
        let (steps, shown) = dot_steps(Point::new(160, 100), Point::new(16_000_000, 100), canvas());
        assert!(steps > 2_000_000);
        assert_eq!(shown.start, 2);
        assert!(shown.len() < 30, "{shown:?}");
        // Both ends off screen, and a way that never crosses it.
        let (_, shown) = dot_steps(
            Point::new(-9_000_000, -50),
            Point::new(9_000_000, 300),
            canvas(),
        );
        assert!(shown.len() < 60, "{shown:?}");
        let (_, shown) = dot_steps(
            Point::new(-9_000_000, -50),
            Point::new(9_000_000, -50),
            canvas(),
        );
        assert!(shown.is_empty());
    }
}
