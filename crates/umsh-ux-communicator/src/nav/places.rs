//! The map's screen: its stops (the overview, Move, then each node), how
//! it frames them, movement mode, its filters, and what pressing and
//! holding do.
//!
//! The frame is kept in the screen, not worked out as it is drawn: it
//! changes on opening, on a step, on a change of filter or of the nodes
//! placed, and by hand in movement mode, never because the device's own
//! fix moved.

use heapless::Vec;
#[cfg(feature = "touch")]
use umsh_embedded_gui::{Drag, Phase};
use umsh_embedded_gui::{FocusState, Key, KeyResponse, Move};
use umsh_map_tiles::Wanted;

use super::{Asked, FindText, Screen, keys};
use crate::board::Metrics;
use crate::map::{self, Cluster, Frame, MAX_ZOOM, World};
use crate::model::{
    Filters, Fix, Links, MAX_PLACED, PlaceId, PlaceSource, Placed, Recency, State, meters_between,
    word_match,
};

/// How tall the card along the map's bottom is.
pub const CARD: u32 = 54;
/// How far a step of WASD, or of the trackball while moving, pans, in
/// pixels.
const PAN: i32 = 40;
/// How near the crosshair, in pixels, a marker is taken to be under it.
pub(crate) const NEAR: i32 = 16;
/// How much more room framing leaves at the top while the filter's field
/// is open there.
const FIELD_ROOM: u32 = 24;
/// The zoom one point alone is framed at, where there is nothing else to
/// frame it with.
const ALONE: u8 = 15;
/// How far, in meters, the device's fix moves before the nodes placed are
/// put nearest first again.
const RESORT_M: u32 = 200;

/// What the nodes placed were last gathered for: from where, and as
/// recent and saved as which map asked.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct PlacesSort {
    anchor: Option<(f32, f32)>,
    recency: Recency,
    saved_only: bool,
    /// The card's shallowest level as the maps were last framed.
    floor: u8,
}

/// What is open over the map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapMenu {
    /// The focused node's menu, which holding the wheel opened.
    Node,
    /// How recent a position must be, and Saved only: the overview's.
    Recency,
}

/// The map's state on its screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapView {
    /// The node focused; `None` on the overview and on Move.
    pub place: Option<PlaceId>,
    /// Move is the stop focused.
    pub on_move: bool,
    /// Movement mode: the frame is panned and zoomed by hand.
    pub moving: bool,
    /// What the map shows.
    pub frame: Frame,
    /// Where the frame's center was as a finger began dragging it.
    pub pan_origin: Option<World>,
    /// The way it was last panned by hand, each axis −1, 0 or 1 (east and
    /// south positive), so tiles that way are read first; zero once it is
    /// framed or zoomed.
    pub pan: (i8, i8),
    /// What is typed to narrow the map by name, while typing does.
    pub filter: Option<FindText>,
    pub recency: Recency,
    pub saved_only: bool,
    pub menu: Option<MapMenu>,
}

impl MapView {
    fn new() -> Self {
        Self {
            place: None,
            on_move: false,
            moving: false,
            frame: Frame::default(),
            pan_origin: None,
            pan: (0, 0),
            filter: None,
            recency: Recency::default(),
            saved_only: false,
            menu: None,
        }
    }

    /// What the name filter looks for: empty while there is none.
    #[must_use]
    pub fn query(&self) -> &str {
        self.filter.as_ref().map_or("", |text| text.text().trim())
    }
}

/// Where the wheel is among the map's stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Overview,
    Move,
    /// The node at this place in what the node gathered.
    Node(usize),
}

/// The map's area on `m`: the screen's width, and the room below the
/// strip down to the card.
#[must_use]
pub const fn map_area(m: &Metrics) -> (u32, u32) {
    (m.width, m.below_strip() - CARD)
}

/// The room framing fits nodes into within an area `w` by `h`, clear of
/// what is drawn at its edges: a focused node's full avatar and the north
/// chip, and on a board with touch the buttons down its right edge.
const fn fit_area(m: &Metrics, w: u32, h: u32, focused: bool) -> (u32, u32) {
    let (x, y) = match (focused, m.back) {
        (false, false) => (34, 20),
        (true, false) => (62, 32),
        (false, true) => (42, 28),
        (true, true) => (56, 34),
    };
    (w.saturating_sub(2 * x), h.saturating_sub(2 * y))
}

/// Whether a node called `name` is among what `query` asks for.
pub(crate) fn name_matches(name: &str, query: &str) -> bool {
    query.is_empty() || word_match(name, query).is_some()
}

/// The markers drawn, merged where they would touch.
pub(crate) struct Markers {
    pub clusters: Vec<Cluster, MAX_PLACED>,
    /// Which node each point clustered is, by its place in what the node
    /// gathered: a cluster's `first` indexes this.
    pub index: Vec<u8, MAX_PLACED>,
}

impl State {
    /// The device's own position, a latitude and longitude in degrees,
    /// while it has a fix.
    #[must_use]
    pub fn own_fix(&self) -> Option<(f32, f32)> {
        let (lat, lon) = self.own_micro()?;
        Some((lat as f32 / 1e6, lon as f32 / 1e6))
    }

    /// Where the device is on the map, while it has a fix.
    #[must_use]
    pub fn own_world(&self) -> Option<World> {
        let (lat, lon) = self.own_micro()?;
        Some(World::from_micro(lat, lon))
    }

    fn own_micro(&self) -> Option<(i32, i32)> {
        let gnss = &self.links.gnss;
        if gnss.fix == Fix::None {
            return None;
        }
        gnss.position
    }

    /// The map shown, if it is.
    #[must_use]
    pub fn map_view(&self) -> Option<&MapView> {
        match self.screens.last() {
            Some(Screen::Map { map, .. }) => Some(map),
            _ => None,
        }
    }

    /// What the map on screen shows, for its tiles to be read: `None`
    /// unless a whole map is shown on a lit, unlocked panel. The overview
    /// beside the rail never asks; it draws what has been read.
    #[must_use]
    pub fn tile_view(&self) -> Option<Wanted> {
        if self.dark || self.lock.locked {
            return None;
        }
        let map = self.map_view()?;
        let (w, h) = map_area(self.metrics());
        Some(map::wanted(map.frame, w, h, map.pan))
    }

    fn map_mut(&mut self) -> Option<(&mut MapView, &mut FocusState)> {
        match self.screens.last_mut() {
            Some(Screen::Map { map, focus }) => Some((map, focus)),
            _ => None,
        }
    }

    /// Gathers the nodes placed, as recent as `recency` and saved where
    /// `saved_only`, nearest the fix first, else by name. The name filter
    /// is the map's, which draws what it leaves out as dots.
    fn sort_places(&mut self, recency: Recency, saved_only: bool) {
        let anchor = self.own_fix();
        let filters = Filters {
            recency,
            saved_only,
            name: "",
        };
        self.node.sort_placed(anchor, &filters);
        self.places_sort = PlacesSort {
            anchor,
            recency,
            saved_only,
            floor: self.places_sort.floor,
        };
    }

    /// How recent and saved the nodes placed are to be: as the topmost map
    /// asks, else as the rail's preview does.
    fn places_wanted(&self) -> (Recency, bool) {
        self.screens
            .iter()
            .rev()
            .find_map(|screen| match screen {
                Screen::Map { map, .. } => Some((map.recency, map.saved_only)),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Gathers the nodes placed again, as the map open (the topmost) asks,
    /// or the rail's preview, and keeps each map on what it showed,
    /// reframed unless it is being moved by hand.
    pub(crate) fn refresh_places(&mut self) {
        let (recency, saved_only) = self.places_wanted();
        self.sort_places(recency, saved_only);
        for at in 0..self.screens.len() {
            let Screen::Map { map, .. } = &self.screens[at] else {
                continue;
            };
            let gone = map
                .place
                .as_ref()
                .is_some_and(|id| self.place_index(id).is_none());
            let mut map = map.clone();
            if gone {
                map.place = None;
                if map.menu == Some(MapMenu::Node) {
                    map.menu = None;
                }
            }
            if !map.moving {
                map.frame = self.framed(&map);
            }
            if let Screen::Map { map: shown, focus } = &mut self.screens[at] {
                *shown = map;
                if shown.menu.is_none() {
                    focus.request(keys::MAP);
                }
            }
        }
    }

    /// Keeps the nodes placed gathered as what is shown asks: for the map
    /// now topmost, as one closes, reframing each map; and nearest the fix
    /// first, as it comes, goes, or moves, leaving the frames as they are.
    pub(crate) fn settle_places(&mut self) {
        let (recency, saved_only) = self.places_wanted();
        let last = self.places_sort;
        if (recency, saved_only) != (last.recency, last.saved_only) {
            self.refresh_places();
            return;
        }
        let moved = match (self.own_fix(), last.anchor) {
            (Some(now), Some(then)) => meters_between(now, then) > RESORT_M,
            (None, None) => false,
            _ => true,
        };
        if moved {
            self.sort_places(recency, saved_only);
        }
    }

    /// The links, as the board read them: the map follows the fix.
    pub fn set_links(&mut self, links: Links) {
        self.links = links;
        self.settle_places();
    }

    /// Where the node `id` is in what the node gathered.
    pub(crate) fn place_index(&self, id: &PlaceId) -> Option<usize> {
        (0..self.node.placed_count()).find(|&i| self.node.placed(i).is_some_and(|p| p.id == *id))
    }

    /// The stop the map is on.
    pub(crate) fn map_stop(&self, map: &MapView) -> Stop {
        match map.place.as_ref().and_then(|id| self.place_index(id)) {
            Some(index) => Stop::Node(index),
            None if map.on_move => Stop::Move,
            None => Stop::Overview,
        }
    }

    /// Whether the node at `index` is among what the map's filter asks for.
    fn place_matches(&self, map: &MapView, index: usize) -> bool {
        let query = map.query();
        query.is_empty()
            || self
                .node
                .placed(index)
                .is_some_and(|p| name_matches(&p.name, query))
    }

    /// The frame `map` is shown in: the overview frames every node placed
    /// with the device, coarse ones left out; a node is framed with the
    /// device, or without a fix with the node after it; a filter frames
    /// what it matches, coarse ones only when focused.
    /// None is wider than the card's shallowest level: where that is
    /// deeper than the fit, the frame keeps to what matters most.
    pub(crate) fn framed(&self, map: &MapView) -> Frame {
        let m = self.metrics();
        let (w, h) = map_area(m);
        let fix = self.own_world();
        let count = self.node.placed_count();
        let stop = self.map_stop(map);
        let focused = match stop {
            Stop::Node(index) => Some(index),
            _ => None,
        };
        let mut points: Vec<World, { MAX_PLACED + 1 }> = Vec::new();
        if !map.query().is_empty() {
            // Kept in view first: the node focused, else the first match.
            let mut first = None;
            for i in 0..count {
                if let Some(p) = self.node.placed(i)
                    && (!p.coarse() || focused == Some(i))
                    && name_matches(&p.name, map.query())
                {
                    if first.is_none() || focused == Some(i) {
                        first = Some(p.world);
                    }
                    _ = points.push(p.world);
                }
            }
            if !points.is_empty() {
                if let Some(fix) = fix {
                    _ = points.push(fix);
                }
                // Lowered, clear of the field typed into at the top.
                let (fw, fh) = fit_area(m, w, h, focused.is_some());
                let room = FIELD_ROOM.min(fh);
                let cap = focused
                    .and_then(|i| self.node.placed(i))
                    .map_or(MAX_ZOOM, |p| {
                        map::cell_cap(p.cell_m, fw.min(fh - room), p.position.0)
                    });
                let keep = first.unwrap_or(points[0]);
                return self
                    .fit_on_card(&points, fw, fh - room, cap, keep)
                    .panned(0, -(room as i32) / 2);
            }
        }
        if let Stop::Node(index) = stop
            && let Some(p) = self.node.placed(index)
        {
            _ = points.push(p.world);
            match fix {
                Some(fix) => _ = points.push(fix),
                None => {
                    // Without a fix, the node and the next, or the one
                    // before the last.
                    let other = if index + 1 < count {
                        index + 1
                    } else {
                        index.wrapping_sub(1)
                    };
                    if let Some(o) = self.node.placed(other).filter(|o| !o.coarse()) {
                        _ = points.push(o.world);
                    }
                }
            }
            let (fw, fh) = fit_area(m, w, h, true);
            let cap = map::cell_cap(p.cell_m, fw.min(fh), p.position.0);
            return self.fit_on_card(&points, fw, fh, cap, p.world);
        }
        self.overview_frame(w, h)
    }

    /// The overview of an area `w` by `h`: every node placed, coarse ones
    /// left out, with the device. The rail's preview is one.
    pub(crate) fn overview_frame(&self, w: u32, h: u32) -> Frame {
        let (fw, fh) = fit_area(self.metrics(), w, h, false);
        let fix = self.own_world();
        let mut points: Vec<World, { MAX_PLACED + 1 }> = Vec::new();
        for i in 0..self.node.placed_count() {
            if let Some(p) = self.node.placed(i).filter(|p| !p.coarse()) {
                _ = points.push(p.world);
            }
        }
        if let Some(fix) = fix {
            _ = points.push(fix);
        }
        let mut cap = MAX_ZOOM;
        if points.is_empty() {
            // Nothing placed but rough areas: those, as wide as the widest.
            for i in 0..self.node.placed_count() {
                if let Some(p) = self.node.placed(i) {
                    _ = points.push(p.world);
                    cap = cap.min(map::cell_cap(p.cell_m, fw.min(fh), p.position.0));
                }
            }
        }
        if points.is_empty()
            && let Some(p) = self.node.latest_place()
        {
            // Nothing placed: where a node was heard most recently.
            _ = points.push(p.world);
            if p.coarse() {
                cap = map::cell_cap(p.cell_m, fw.min(fh), p.position.0);
            }
        }
        // Kept in view first: the device, else the node nearest it or
        // first by name.
        let keep = fix.or_else(|| points.first().copied());
        match keep {
            Some(keep) => self.fit_on_card(&points, fw, fh, cap, keep),
            None => self.on_card(fit(&points, fw, fh, cap)),
        }
    }

    /// `points` framed in `w` by `h` no deeper than `cap`, and no wider
    /// than the card's shallowest level: where that is deeper than the
    /// fit, on `keep`, as the fit's middle may show none of them.
    fn fit_on_card(&self, points: &[World], w: u32, h: u32, cap: u8, keep: World) -> Frame {
        let frame = fit(points, w, h, cap);
        let floor = self.tile_floor();
        if frame.z >= floor {
            return frame;
        }
        Frame {
            z: floor,
            center: keep,
        }
    }

    /// The card's shallowest level, or 0 with none: no map is shown wider,
    /// where it has no tiles.
    #[must_use]
    pub fn tile_floor(&self) -> u8 {
        match self.tiles.zooms() {
            0 => 0,
            zooms => (zooms.trailing_zeros() as u8).min(MAX_ZOOM),
        }
    }

    /// `frame`, no wider than the card's shallowest level.
    fn on_card(&self, frame: Frame) -> Frame {
        Frame {
            z: frame.z.max(self.tile_floor()),
            ..frame
        }
    }

    /// Whether the card's levels changed since the maps were framed.
    #[must_use]
    pub fn tile_floor_moved(&self) -> bool {
        self.tile_floor() != self.places_sort.floor
    }

    /// Frames each map again for the card's levels: reframed, or where it
    /// is being moved by hand, no wider than the card holds.
    pub fn settle_tile_floor(&mut self) {
        self.places_sort.floor = self.tile_floor();
        for at in 0..self.screens.len() {
            let Screen::Map { map, .. } = &self.screens[at] else {
                continue;
            };
            let frame = match map.moving {
                true => self.on_card(map.frame),
                false => self.framed(map),
            };
            if let Screen::Map { map, .. } = &mut self.screens[at] {
                map.frame = frame;
            }
        }
    }

    /// The markers of the nodes placed as `frame` shows them, merged where
    /// they would touch: all but the node at `skip`, and those `matched`
    /// leaves out.
    pub(crate) fn markers(&self, frame: Frame, skip: Option<usize>, matched: u64) -> Markers {
        let mut points: Vec<(i32, i32), MAX_PLACED> = Vec::new();
        let mut index = Vec::new();
        for i in 0..self.node.placed_count().min(MAX_PLACED) {
            if Some(i) == skip || matched & (1 << i) == 0 {
                continue;
            }
            if let Some(p) = self.node.placed(i) {
                _ = points.push(frame.offset(p.world));
                _ = index.push(i as u8);
            }
        }
        let mut clusters = Vec::new();
        map::clusters(points.iter().copied(), None, &mut clusters);
        Markers { clusters, index }
    }

    /// Which nodes the map's filter leaves in, a bit for each place.
    pub(crate) fn map_matches(&self, map: &MapView) -> u64 {
        let query = map.query();
        (0..self.node.placed_count().min(MAX_PLACED))
            .filter(|&i| {
                query.is_empty()
                    || self
                        .node
                        .placed(i)
                        .is_some_and(|p| name_matches(&p.name, query))
            })
            .fold(0, |bits, i| bits | 1 << i)
    }

    /// The node under the crosshair, in movement mode: the nearest within
    /// [`NEAR`] of the middle.
    pub(crate) fn map_near(&self, map: &MapView) -> Option<usize> {
        (0..self.node.placed_count())
            .filter(|&i| self.place_matches(map, i))
            .filter_map(|i| {
                let (x, y) = map.frame.offset(self.node.placed(i)?.world);
                let d = i64::from(x).pow(2) + i64::from(y).pow(2);
                (d <= i64::from(NEAR * NEAR)).then_some((d, i))
            })
            .min()
            .map(|(_, i)| i)
    }

    /// Opens the map, on the overview, or on `place`. From a page the map
    /// opened, it goes back to that map rather than opening another.
    pub fn open_map(&mut self, place: Option<PlaceId>) {
        let len = self.screens.len();
        let beneath = len >= 2 && matches!(self.screens[len - 2], Screen::Map { .. });
        if beneath && matches!(self.screens.last(), Some(Screen::Peer { .. })) {
            self.back_from_peer();
        } else {
            if self.screens.is_full() {
                return;
            }
            _ = self.screens.push(Screen::Map {
                map: MapView::new(),
                focus: FocusState::requesting(keys::MAP),
            });
            self.sort_places(Recency::default(), false);
        }
        if let Some(place) = place {
            self.focus_place(&place);
        }
        self.reframe();
    }

    /// Opens the map on the saved peer whose page is shown.
    pub fn open_map_on_peer(&mut self) {
        let Some(Screen::Peer { detail, .. }) = self.screens.last() else {
            return;
        };
        let id = PlaceId::Node(detail.address.clone());
        self.open_map(Some(id));
    }

    /// Focuses `place` on the map shown, showing older positions if that
    /// is what it takes, and every name.
    fn focus_place(&mut self, place: &PlaceId) {
        if self.place_index(place).is_none()
            && let Some((map, _)) = self.map_mut()
            && map.recency != Recency::Any
        {
            map.recency = Recency::Any;
            let saved_only = map.saved_only;
            self.sort_places(Recency::Any, saved_only);
        }
        let Some((map, focus)) = self.map_mut() else {
            return;
        };
        map.place = Some(place.clone());
        map.filter = None;
        map.on_move = false;
        map.moving = false;
        map.menu = None;
        focus.request(keys::MAP);
    }

    /// Frames the map shown again, as its stop and filter ask.
    fn reframe(&mut self) {
        let Some(map) = self.map_view() else {
            return;
        };
        let frame = self.framed(map);
        if let Some((map, focus)) = self.map_mut() {
            map.frame = frame;
            map.pan = (0, 0);
            if map.menu.is_none() {
                focus.request(keys::MAP);
            }
        }
    }

    /// Moves to `stop`, out of movement mode, and frames it.
    fn go_to_stop(&mut self, stop: Stop) {
        let id = match stop {
            Stop::Node(index) => self.node.placed(index).map(|p| p.id),
            _ => None,
        };
        if let Some((map, _)) = self.map_mut() {
            map.on_move = stop == Stop::Move;
            map.place = id;
            map.moving = false;
        }
        self.reframe();
    }

    /// The wheel stepped forward or back through the stops: the overview,
    /// Move, then each node the filter leaves in, nearest first.
    fn step_map(&mut self, forward: bool) {
        let Some(map) = self.map_view() else {
            return;
        };
        let count = self.node.placed_count();
        let stop = self.map_stop(map);
        let next = |from: usize| (from..count).find(|&i| self.place_matches(map, i));
        let before = |to: usize| (0..to).rev().find(|&i| self.place_matches(map, i));
        let to = match (stop, forward) {
            (Stop::Overview, true) => Stop::Move,
            (Stop::Move, true) => next(0).map_or(Stop::Move, Stop::Node),
            (Stop::Node(i), true) => next(i + 1).map_or(stop, Stop::Node),
            (Stop::Overview | Stop::Move, false) => Stop::Overview,
            (Stop::Node(i), false) => before(i).map_or(Stop::Move, Stop::Node),
        };
        if to != stop {
            self.go_to_stop(to);
        }
    }

    /// A turn reached the map: a step, or in movement mode a level of
    /// zoom.
    pub(crate) fn map_turn(&mut self, to: Move) -> KeyResponse {
        let forward = matches!(to, Move::Next | Move::Down | Move::Right);
        match self.map_view() {
            Some(map) if map.moving => self.zoom_map(if forward { 1 } else { -1 }),
            Some(_) => self.step_map(forward),
            None => return KeyResponse::Ignored,
        }
        KeyResponse::Handled
    }

    /// A key reached the map. Outside movement mode the arrows step and
    /// letters filter; in it the arrows and WASD pan. Backspace leaves
    /// movement mode, then erases what was typed, then goes back.
    /// Whether a held key repeats on the map: it is shown, with nothing
    /// open over it.
    pub(crate) fn map_takes_repeats(&self) -> bool {
        self.map_view().is_some_and(|map| map.menu.is_none())
    }

    /// Whether a held Backspace erases the map's filter: it has text, and
    /// the map is not being moved. Past that, Backspace leaves the map.
    pub(crate) fn map_erases(&self) -> bool {
        self.map_view()
            .is_some_and(|map| map.menu.is_none() && !map.moving && map.filter.is_some())
    }

    pub(crate) fn map_key(&mut self, key: Key) -> KeyResponse {
        let Some(map) = self.map_view() else {
            return KeyResponse::Ignored;
        };
        let moving = map.moving;
        let pan = |key: Key| match key {
            Key::UpArrow => Some((0, -PAN)),
            Key::DownArrow => Some((0, PAN)),
            Key::LeftArrow => Some((-PAN, 0)),
            Key::RightArrow => Some((PAN, 0)),
            Key::Character(c) => match c.to_ascii_lowercase() {
                'w' => Some((0, -PAN)),
                's' => Some((0, PAN)),
                'a' => Some((-PAN, 0)),
                'd' => Some((PAN, 0)),
                _ => None,
            },
            _ => None,
        };
        match key {
            Key::Enter => self.press_map(),
            Key::Backspace if moving => self.leave_moving(),
            Key::Backspace if map.filter.is_some() => self.erase_map_filter(),
            Key::Backspace => return KeyResponse::Ignored,
            // Any other character is ignored while moving.
            _ if moving => {
                if let Some((dx, dy)) = pan(key)
                    && let Some((map, _)) = self.map_mut()
                {
                    map.frame = map.frame.panned(dx, dy);
                    map.pan = (dx.signum() as i8, dy.signum() as i8);
                }
            }
            Key::UpArrow | Key::LeftArrow => self.step_map(false),
            Key::DownArrow | Key::RightArrow => self.step_map(true),
            Key::Character(c) => self.type_map_filter(c),
            _ => return KeyResponse::Ignored,
        }
        KeyResponse::Handled
    }

    /// Types `c` into the map's filter, focusing the nearest match.
    fn type_map_filter(&mut self, c: char) {
        let Some((map, _)) = self.map_mut() else {
            return;
        };
        // A filter does not start with a space.
        if c.is_whitespace()
            && map
                .filter
                .as_ref()
                .is_none_or(|filter| filter.text().trim().is_empty())
        {
            return;
        }
        if map.filter.get_or_insert_with(FindText::new).insert(c) {
            self.map_filtered();
        }
    }

    /// Takes the last character off the map's filter; with nothing left,
    /// closes it.
    fn erase_map_filter(&mut self) {
        let Some((map, _)) = self.map_mut() else {
            return;
        };
        let Some(filter) = map.filter.as_mut() else {
            return;
        };
        if !filter.erase_back() || filter.text().trim().is_empty() {
            map.filter = None;
        }
        self.map_filtered();
    }

    /// The filter changed: focuses its nearest match and frames them all.
    fn map_filtered(&mut self) {
        let Some(map) = self.map_view() else {
            return;
        };
        let query = map.query();
        let first = (!query.is_empty())
            .then(|| (0..self.node.placed_count()).find(|&i| self.place_matches(map, i)))
            .flatten();
        match first {
            Some(index) => self.go_to_stop(Stop::Node(index)),
            None => self.reframe(),
        }
    }

    /// Pressed: the overview opens its menu, Move enters movement mode, a
    /// node opens; in movement mode, the node under the crosshair is
    /// focused.
    pub(crate) fn press_map(&mut self) {
        let Some(map) = self.map_view() else {
            return;
        };
        if map.moving {
            if let Some(index) = self.map_near(map) {
                self.go_to_stop(Stop::Node(index));
            }
            return;
        }
        match self.map_stop(map) {
            Stop::Overview => self.open_recency_menu(),
            Stop::Move => self.enter_moving(),
            Stop::Node(index) => self.press_place(index),
        }
    }

    /// Movement mode: the frame stays where it is until moved by hand.
    fn enter_moving(&mut self) {
        if let Some((map, _)) = self.map_mut() {
            map.moving = true;
            map.on_move = true;
            map.place = None;
            map.menu = None;
        }
    }

    /// Leaves movement mode, back on Move, framed as it was before.
    fn leave_moving(&mut self) {
        if let Some((map, _)) = self.map_mut() {
            map.pan_origin = None;
        }
        self.go_to_stop(Stop::Move);
    }

    /// Zooms the map `steps` levels in, entering movement mode.
    pub fn zoom_map(&mut self, steps: i8) {
        if self.map_view().is_some_and(|map| !map.moving) {
            self.enter_moving();
        }
        let floor = self.tile_floor();
        if let Some((map, _)) = self.map_mut() {
            let frame = map.frame.zoomed(steps);
            map.frame = Frame {
                z: frame.z.max(floor),
                ..frame
            };
            map.pan = (0, 0);
        }
    }

    /// Zooms the map shown `steps` levels about the screen point `x`, `y`,
    /// which stays where it is: two fingers pinching, in movement mode.
    /// No wider than the card's shallowest level, and nothing with a menu
    /// open over the map.
    #[cfg(feature = "touch")]
    pub fn pinch_map(&mut self, steps: i8, x: i16, y: i16) {
        if self.map_view().is_none_or(|map| map.menu.is_some()) {
            return;
        }
        let m = self.metrics();
        let (w, h) = map_area(m);
        // From the map's middle: it is drawn below the status strip.
        let px = i32::from(x) - (w / 2) as i32;
        let py = i32::from(y) - (m.strip + h / 2) as i32;
        let floor = self.tile_floor();
        if self.map_view().is_some_and(|map| !map.moving) {
            self.enter_moving();
        }
        if let Some((map, _)) = self.map_mut() {
            let was = map.frame.z;
            let z =
                (i16::from(was) + i16::from(steps)).clamp(i16::from(floor), i16::from(MAX_ZOOM));
            let s = z - i16::from(was);
            // The middle moves so the point is as far from it, `s` levels
            // on, as it was: `(2^s - 1)` times its offset, counted in the
            // deeper level's pixels, where that is a whole number.
            let deeper = |frame: Frame, k: i32| frame.panned(px * k, py * k).center;
            let center = if s >= 0 {
                let frame = Frame {
                    z: z as u8,
                    ..map.frame
                };
                deeper(frame, (1 << s) - 1)
            } else {
                deeper(map.frame, 1 - (1 << -s))
            };
            map.frame = Frame { z: z as u8, center };
            map.pan = (0, 0);
            map.pan_origin = None;
        }
    }

    /// The map's way back for a finger: out of movement mode, then off
    /// the map.
    pub fn map_back(&mut self) {
        if self.map_view().is_some_and(|map| map.moving) {
            self.leave_moving();
        } else {
            self.back();
        }
    }

    /// Move pressed by a finger: in or out of movement mode.
    pub fn toggle_moving(&mut self) {
        if self.map_view().is_some_and(|map| map.moving) {
            self.leave_moving();
        } else {
            self.enter_moving();
        }
    }

    /// Opens the node at `index`: its page, or the listing of the repeater
    /// that reported one known only by its hint.
    fn press_place(&mut self, index: usize) {
        if let Some(placed) = self.node.placed(index) {
            self.show_place(&placed);
        }
    }

    /// Shows `placed`: a saved peer's page, what is known of one heard, or
    /// the listing that holds a hint.
    fn show_place(&mut self, placed: &Placed) {
        match &placed.id {
            PlaceId::Node(address) => match self.node.saved_peer(address) {
                Some(peer) if self.peer(peer).is_some() => self.show_peer_from_map(peer),
                _ => {
                    if !self.screens.is_full()
                        && let Some(member) = self.node.known_member(address)
                    {
                        self.show_known(member);
                    }
                }
            },
            PlaceId::Hint(..) => self.open_listing_of(placed),
        }
    }

    /// Shows the saved peer `peer`: back to their page, where it is under
    /// the map, else on a page of its own over it.
    fn show_peer_from_map(&mut self, peer: crate::model::PeerId) {
        let len = self.screens.len();
        if len >= 2
            && matches!(self.screens[len - 2], Screen::Peer { peer: shown, .. } if shown == peer)
        {
            self.back();
        } else if !self.screens.is_full() {
            self.open_peer(peer);
        }
    }

    /// Opens the direct chat with `placed`, over the map, so that Back
    /// returns to it; in place of what is shown where a conversation is
    /// open already, or there is no room.
    fn message_place(&mut self, placed: &Placed) {
        let PlaceId::Node(address) = &placed.id else {
            return;
        };
        if self.saved_only() && self.node.saved_peer(address).is_none() {
            return;
        }
        let Some(summary) = self.node.direct_chat(address, &placed.name, &placed.avatar) else {
            return;
        };
        let chat = self.add_chat(summary);
        if self.screens.is_full()
            || self
                .screens
                .iter()
                .any(|s| matches!(s, Screen::Conversation { .. }))
        {
            self.go_to_chat(chat);
        } else {
            self.open_chat(chat);
        }
    }

    /// Shows the listing of the repeater that reported `placed`, at its
    /// entry: pressing it there asks who it is.
    fn open_listing_of(&mut self, placed: &Placed) {
        let (PlaceId::Hint(hint, _), PlaceSource::Reported { repeater, .. }) =
            (&placed.id, &placed.source)
        else {
            return;
        };
        if self.screens.is_full() {
            return;
        }
        let at = (0..crate::model::MAX_LISTED)
            .map_while(|i| self.node.listed(repeater, i))
            .position(|listed| listed.hint == [hint[0], hint[1]]);
        _ = self.screens.push(Screen::Neighbors {
            repeater: repeater.clone(),
            pick: None,
            asked: Asked::new(),
            focus: FocusState::requesting(at.map_or(keys::NEIGHBORS_REFRESH, keys::neighbor)),
        });
    }

    /// The focused node's menu, as holding the wheel opens it. Returns
    /// whether it opened.
    pub(crate) fn hold_map(&mut self) -> bool {
        let Some(map) = self.map_view() else {
            return false;
        };
        if map.moving || map.menu.is_some() {
            return false;
        }
        let Stop::Node(index) = self.map_stop(map) else {
            return false;
        };
        let first = match self.node.placed(index).map(|p| p.id) {
            // Message is not offered for a node not saved while only saved
            // peers are reached.
            Some(PlaceId::Node(address))
                if self.saved_only() && self.node.saved_peer(&address).is_none() =>
            {
                keys::MAP_SHOW
            }
            Some(PlaceId::Node(_)) => keys::MAP_MESSAGE,
            Some(PlaceId::Hint(..)) => keys::MAP_SHOW,
            None => return false,
        };
        if let Some((map, focus)) = self.map_mut() {
            map.menu = Some(MapMenu::Node);
            focus.request(first);
        }
        true
    }

    /// The node focused on the map, as its menu acts on it.
    #[must_use]
    pub fn map_focused(&self) -> Option<Placed> {
        let map = self.map_view()?;
        let index = map.place.as_ref().and_then(|id| self.place_index(id))?;
        self.node.placed(index)
    }

    /// The saved peer the node focused on the map is.
    #[must_use]
    pub fn map_focused_peer(&self) -> Option<crate::model::PeerId> {
        match self.map_focused()?.id {
            PlaceId::Node(address) => self
                .node
                .saved_peer(&address)
                .filter(|&peer| self.peer(peer).is_some()),
            PlaceId::Hint(..) => None,
        }
    }

    /// Closes what is open over the map, back on it.
    pub fn close_map_menu(&mut self) {
        if let Some((map, focus)) = self.map_mut() {
            map.menu = None;
            focus.request(keys::MAP);
        }
    }

    /// Message, from the focused node's menu.
    pub fn map_message(&mut self) {
        self.close_map_menu();
        if let Some(placed) = self.map_focused() {
            self.message_place(&placed);
        }
    }

    /// Show peer, from the focused node's menu.
    pub fn map_show(&mut self) {
        self.close_map_menu();
        if let Some(placed) = self.map_focused() {
            self.show_place(&placed);
        }
    }

    /// Ping, from the focused node's menu: a saved peer's.
    pub fn map_ping(&mut self) {
        self.close_map_menu();
        if let Some(peer) = self.map_focused_peer()
            && !self.screens.is_full()
        {
            self.node.ping(peer);
            self.show_ping(peer);
        }
    }

    /// The overview's menu: how recent, and Saved only.
    fn open_recency_menu(&mut self) {
        if let Some((map, focus)) = self.map_mut() {
            map.menu = Some(MapMenu::Recency);
            focus.request(keys::map_recency(map.recency as usize));
        }
    }

    /// Shows the nodes placed as recently as `recency`.
    pub fn choose_map_recency(&mut self, recency: Recency) {
        if let Some((map, _)) = self.map_mut() {
            map.recency = recency;
            map.menu = None;
        }
        self.refresh_places();
    }

    /// Saved only, switched.
    pub fn toggle_map_saved_only(&mut self) {
        if let Some((map, _)) = self.map_mut() {
            map.saved_only = !map.saved_only;
        }
        self.refresh_places();
        if let Some((_, focus)) = self.map_mut() {
            focus.request(keys::MAP_SAVED_ONLY);
        }
    }

    /// A finger on the map: a drag pans it, in movement mode; a tap
    /// focuses the marker under it, opens it if it was focused, or zooms
    /// into a cluster.
    #[cfg(feature = "touch")]
    pub(crate) fn map_drag(&mut self, drag: &Drag) -> bool {
        let Some(map) = self.map_view() else {
            return false;
        };
        let dragging = map.pan_origin.is_some();
        match drag.phase {
            Phase::Began => {
                let origin = map.frame.center;
                self.enter_moving();
                if let Some((map, _)) = self.map_mut() {
                    map.pan_origin = Some(origin);
                }
                true
            }
            Phase::Moved | Phase::Ended if dragging => {
                let moved = drag.moved();
                if let Some((map, _)) = self.map_mut()
                    && let Some(origin) = map.pan_origin
                {
                    let frame = Frame {
                        z: map.frame.z,
                        center: origin,
                    }
                    .panned(-moved.x, -moved.y);
                    // The way this move went, not the whole drag's.
                    let (dx, dy) = map.frame.offset(frame.center);
                    if (dx, dy) != (0, 0) {
                        map.pan = (dx.signum() as i8, dy.signum() as i8);
                    }
                    map.frame = frame;
                    if drag.phase == Phase::Ended {
                        map.pan_origin = None;
                    }
                }
                true
            }
            Phase::Ended => {
                let w = drag.size.width as i32;
                let h = drag.size.height as i32;
                self.tap_map(drag.at.x - w / 2, drag.at.y - h / 2);
                true
            }
            Phase::Moved => false,
            Phase::Canceled => {
                if let Some((map, _)) = self.map_mut() {
                    map.pan_origin = None;
                }
                drag.changed
            }
        }
    }

    /// A tap `x`, `y` from the map's middle: on the nearest marker within a
    /// finger's reach.
    #[cfg(feature = "touch")]
    fn tap_map(&mut self, x: i32, y: i32) {
        let Some(map) = self.map_view() else {
            return;
        };
        let reach = self.metrics().touch_target.unwrap_or(0) as i32 / 2;
        let focused = map.place.as_ref().and_then(|id| self.place_index(id));
        let near = |(px, py): (i32, i32)| {
            let d = i64::from(px - x).pow(2) + i64::from(py - y).pow(2);
            (d <= i64::from(reach * reach)).then_some(d)
        };
        // The focused node lies over the rest, so it comes first.
        if let Some(index) = focused
            && let Some(p) = self.node.placed(index)
            && near(map.frame.offset(p.world)).is_some()
        {
            self.press_place(index);
            return;
        }
        let markers = self.markers(map.frame, focused, self.map_matches(map));
        let Some(cluster) = markers
            .clusters
            .iter()
            .filter_map(|c| near((c.x, c.y)).map(|d| (d, *c)))
            .min_by_key(|&(d, _)| d)
            .map(|(_, c)| c)
        else {
            return;
        };
        let index = usize::from(markers.index[usize::from(cluster.first)]);
        if cluster.count > 1 {
            // One level closer, on the cluster.
            let frame = map.frame;
            let center = frame.panned(cluster.x, cluster.y).center;
            self.enter_moving();
            if let Some((map, _)) = self.map_mut() {
                map.frame = Frame { z: frame.z, center }.zoomed(1);
                map.pan = (0, 0);
            }
        } else {
            self.go_to_stop(Stop::Node(index));
        }
    }
}

/// `points` framed in `w` by `h`, no deeper than `cap`; one point alone at
/// [`ALONE`] at most, and none as the whole world.
fn fit(points: &[World], w: u32, h: u32, cap: u8) -> Frame {
    match points.len() {
        0 => Frame {
            z: 0,
            center: World {
                x: 1 << 31,
                y: 1 << 31,
            },
        },
        1 => Frame::fit(points.iter().copied(), w, h, cap.min(ALONE)),
        _ => Frame::fit(points.iter().copied(), w, h, cap),
    }
}
