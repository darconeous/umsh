//! Add peer's radar, apart from drawing it: where each device sits around
//! this one, the order focus walks them in, how the devices that ask hop
//! and the arc around the device asked turns, what picking a device does,
//! and when the radar gives way to rows.
//!
//! Devices sit in six places 60° apart, as iOS's free angles would crowd
//! a panel this size: each device keeps its place while it is listed and
//! takes the free place nearest the angle its id hashes to.

use heapless::Vec;
use umsh_embedded_gui::{FocusKey, Point, Rect};

use crate::board::Metrics;
use crate::input::Arrow;
use crate::model::{Exchange, ExchangeEnd, MAX_NEARBY, NearbyDevice, NearbyId};

/// Places on the radar, 60° apart.
pub const SLOTS: usize = 6;
/// Rows take over past this many devices.
pub const RADAR_CAPACITY: usize = SLOTS;
/// The radar comes back below this many.
pub const RADAR_RETURN: usize = 4;
/// Presses this soon after focus jumps to a device that asks, or after the
/// code opens, are ignored.
pub const PRESS_GUARD_MS: u64 = 400;
/// A Backspace this soon after one that declined, withdrew or backed out
/// does not leave Add peer.
pub const BACK_GUARD_MS: u64 = 600;
/// How long the notice of an ending shows.
pub const NOTICE_MS: u64 = 3000;
/// A burst of hops and the pause after it.
pub const HOP_PERIOD_MS: u64 = 3000;
/// A burst of hops, which another device's never overlaps while there is
/// room in the period for both.
pub const HOP_STAGGER_MS: u64 = 1000;
/// The hops: how far the disc lifts, and over how long it gets there.
pub const HOP: [(i32, u32); 6] = [(14, 170), (0, 170), (11, 160), (0, 160), (8, 140), (0, 200)];
/// Steps of the arc in a turn, one each spinner step.
pub const ARC_PHASES: u8 = 10;
/// A spinner step, shared with the interface's other spinners.
pub const ARC_STEP_MS: u64 = 125;
/// From the own color changing to the new one starting to grow in.
pub const GROW_START_MS: u64 = 30;
/// How long the new color takes to grow in.
pub const GROW_MS: u64 = 450;
/// How far a nudge moves a device in at most, per mille of the orbit.
const NUDGE_MIN: u16 = 940;
const NUDGE_MAX: u16 = 1000;
/// Between two labels side by side.
const LABEL_GAP: i32 = 4;

/// A device's place on the radar: its id, its color (which outlives an id
/// that changes when an ask arrives before the device's Hello), and its
/// slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placed {
    pub id: NearbyId,
    pub color: u32,
    pub slot: u8,
}

/// What Add peer keeps between builds, beside what the node reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeetView {
    /// Each device on the radar and its slot, for as long as it is listed.
    pub slots: Vec<Placed, SLOTS>,
    /// Rows instead of the radar.
    pub crowd: bool,
    /// The row of the crowd turned from last: where the rows stay
    /// scrolled while focus is on the other ways.
    pub crowd_row: u8,
    /// The holder turned since Add peer was shown: a device appearing no
    /// longer takes focus.
    pub turned: bool,
    /// The session color of each device that asks, and its hop's origin,
    /// in the order they started: each hops on its own phase. Keyed on the
    /// color, which outlives the device's row.
    pub askers: Vec<(u32, u64), MAX_NEARBY>,
    /// Presses, Enters and touches that start before this are ignored.
    pub guard_until: u64,
    /// A Backspace that would leave Add peer before this is ignored.
    pub back_guard_until: u64,
    /// The notice shown over the radar after an ending.
    pub notice: Option<MeetNotice>,
    /// The ending of our own ask last noticed, by its `seq`.
    pub ask_end_seen: Option<u32>,
    /// The session could not be set up: no notice, no reopening.
    pub broken: bool,
    /// The own color before it changed, and when it changed: the grow-in.
    pub grow: Option<(u32, u64)>,
}

impl MeetView {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            crowd: false,
            crowd_row: 0,
            turned: false,
            askers: Vec::new(),
            guard_until: 0,
            back_guard_until: 0,
            notice: None,
            ask_end_seen: None,
            broken: false,
            grow: None,
        }
    }
}

impl Default for MeetView {
    fn default() -> Self {
        Self::new()
    }
}

/// How our ask or an exchange ended, shown over the radar until `until`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeetNotice {
    pub end: ExchangeEnd,
    pub with: Option<NearbyDevice>,
    pub until: u64,
    /// An exchange ended, which spent the session: Add peer opens again
    /// once the notice goes. An ask's ending keeps the session.
    pub reopen: bool,
}

/// What a device listed on Add peer is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Listed,
    /// It asks to exchange.
    Asking,
    /// We asked it, or agreed to its ask.
    Awaited,
}

/// A device as Add peer lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub device: NearbyDevice,
    pub role: Role,
}

/// The angle in whole degrees a device prefers, clockwise from east, as
/// iOS hashes it.
#[must_use]
pub const fn preferred_angle(id: NearbyId) -> u16 {
    let mut x = id.wrapping_mul(0x9E37_79B1);
    x ^= x >> 15;
    x = x.wrapping_mul(0x85EB_CA77);
    x ^= x >> 13;
    ((x as u64 * 360) >> 32) as u16
}

/// A slot's angle in degrees, clockwise from east.
const fn slot_angle(slot: u8) -> u16 {
    slot as u16 * 60
}

/// The free slot nearest the angle `id` prefers, ties going clockwise.
#[must_use]
pub fn slot_for(id: NearbyId, taken: &[u8]) -> Option<u8> {
    let want = preferred_angle(id);
    (0..SLOTS as u8)
        .filter(|slot| !taken.contains(slot))
        .min_by_key(|&slot| {
            let at = slot_angle(slot);
            let ahead = (at + 360 - want) % 360;
            let behind = (want + 360 - at) % 360;
            // Clockwise first on a tie.
            (ahead.min(behind), u16::from(ahead > behind))
        })
}

/// Keeps the slots of the devices still listed in `entries` (id and color
/// pairs, in the order listed), drops the rest, and places the new ones.
/// A device listed under its own id after it asked before its Hello (as
/// [`NearbyId::MAX`]) keeps the slot the ask had.
pub fn place(slots: &mut Vec<Placed, SLOTS>, entries: &[(NearbyId, u32)]) {
    let listed = |p: &Placed| {
        entries
            .iter()
            .any(|&(id, color)| id == p.id && (id != NearbyId::MAX || color == p.color))
    };
    let mut handed: Vec<Placed, SLOTS> = Vec::new();
    slots.retain(|p| {
        let keep = listed(p);
        if !keep && p.id == NearbyId::MAX {
            let _ = handed.push(*p);
        }
        keep
    });
    for &(id, color) in entries {
        if slots.iter().any(|p| p.id == id) {
            continue;
        }
        let slot = if let Some(at) = handed.iter().position(|p| p.color == color) {
            Some(handed.swap_remove(at).slot)
        } else {
            let taken: Vec<u8, SLOTS> = slots.iter().map(|p| p.slot).collect();
            slot_for(id, &taken)
        };
        if let Some(slot) = slot {
            let _ = slots.push(Placed { id, color, slot });
        }
    }
}

/// Clockwise from the top, where a slot falls in walking order.
const fn walk(slot: u8) -> u16 {
    (slot_angle(slot) + 90) % 360
}

/// The devices on the radar in the order focus walks them: clockwise from
/// the top.
#[must_use]
pub fn order(slots: &[Placed]) -> Vec<Placed, SLOTS> {
    let mut sorted: Vec<Placed, SLOTS> = slots.iter().copied().collect();
    sorted.sort_unstable_by_key(|p| walk(p.slot));
    sorted
}

/// The next device clockwise after `slot`, which need not be occupied.
#[must_use]
pub fn next_clockwise(slots: &[Placed], slot: u8) -> Option<Placed> {
    let from = walk(slot);
    slots
        .iter()
        .filter(|p| p.slot != slot)
        .min_by_key(|p| (walk(p.slot) + 360 - from) % 360)
        .copied()
}

/// How far out a device sits, per mille of the orbit: nearness only
/// nudges it.
#[must_use]
pub const fn nudge(nearness: Option<u8>) -> u16 {
    match nearness {
        Some(3..) => NUDGE_MIN,
        Some(2) => 960,
        Some(1) => 980,
        Some(0) => NUDGE_MAX,
        None => 970,
    }
}

/// The radar laid out on a board, in the body's coordinates (below the
/// header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// The radar's column, from the body's left.
    pub radar_w: u32,
    /// The body's height.
    pub body_h: u32,
    /// The center: this device.
    pub center: Point,
    /// The outer ring drawn, and the orbit devices sit on.
    pub ring: u32,
    pub orbit: u32,
    /// A device's disc, its button, and the radius of the arc's dot centers.
    pub disc: u32,
    pub button: u32,
    pub arc: u32,
    /// The arc's width.
    pub arc_dot: u32,
    /// The label's line, which starts at its disc's bottom: its height and
    /// size.
    pub label_h: u32,
    pub label: u32,
    /// The right column.
    pub right_x: u32,
    pub right_w: u32,
    /// A row of the other ways, at the right column's foot, its label's
    /// size, and whether it ends in a chevron.
    pub way_row: u32,
    pub way_size: u32,
    pub way_chevron: bool,
    /// A crowd row, the column its disc sits in, the gap between its
    /// pieces, the room after its nearness, and its model's size.
    pub row: u32,
    pub disc_column: u32,
    pub row_gap: u32,
    pub row_end: u32,
    pub row_text: u32,
    /// The caption's size, and whether its lines are broken for a narrow
    /// column.
    pub caption: u32,
    pub narrow: bool,
}

/// Each slot's direction, per mille.
const DIRECTION: [(i32, i32); SLOTS] = [
    (1000, 0),
    (500, 866),
    (-500, 866),
    (-1000, 0),
    (-500, -866),
    (500, -866),
];

/// The layout on the board `m` describes: the one place the Pager's wide
/// panel and the T-Deck's narrower one part ways.
#[must_use]
pub const fn geometry(m: &Metrics) -> Geometry {
    let body_h = m.height - m.strip - m.header;
    if m.width == 480 {
        Geometry {
            radar_w: 248,
            body_h,
            center: Point::new(124, 83),
            ring: 80,
            orbit: 61,
            disc: 34,
            button: 46,
            arc: 27,
            arc_dot: 3,
            label_h: 16,
            label: m.rail_label,
            right_x: 252,
            right_w: 216,
            way_row: 36,
            way_size: m.body,
            way_chevron: true,
            row: 38,
            disc_column: 44,
            row_gap: 4,
            row_end: 6,
            row_text: m.secondary,
            caption: m.small,
            narrow: false,
        }
    } else {
        Geometry {
            radar_w: 176,
            body_h,
            center: Point::new(88, 92),
            ring: 76,
            orbit: 60,
            disc: 34,
            button: 46,
            arc: 27,
            arc_dot: 3,
            label_h: 14,
            label: 12,
            right_x: 180,
            right_w: 132,
            way_row: 34,
            way_size: m.small,
            way_chevron: false,
            row: 36,
            disc_column: 30,
            row_gap: 2,
            row_end: 0,
            row_text: m.small,
            caption: m.secondary,
            narrow: true,
        }
    }
}

/// `n / d` rounded to the nearest, halves away from zero.
const fn div_round(n: i32, d: i32) -> i32 {
    if n >= 0 {
        (n + d / 2) / d
    } else {
        -((-n + d / 2) / d)
    }
}

/// Where a device in `slot` sits, as near as `nearness` puts it.
#[must_use]
pub const fn position(g: &Geometry, slot: u8, nearness: Option<u8>) -> Point {
    at(g, slot, nudge(nearness))
}

const fn at(g: &Geometry, slot: u8, nudge: u16) -> Point {
    let (dx, dy) = DIRECTION[slot as usize];
    let r = g.orbit as i32 * nudge as i32;
    Point::new(
        g.center.x + div_round(r * dx, 1_000_000),
        g.center.y + div_round(r * dy, 1_000_000),
    )
}

/// The middle of the left edge of the other way's row at `index`: My code,
/// then Enter address, the two at the foot of the right column.
#[must_use]
pub const fn way(g: &Geometry, index: u8) -> Point {
    let row = g.way_row as i32;
    let top = g.body_h as i32 - (2 - index as i32) * row;
    Point::new(g.right_x as i32, top + row / 2)
}

/// The slot beside `slot` on the same line, whose label could meet its.
const fn partner(slot: u8) -> Option<u8> {
    match slot {
        0 => Some(3),
        1 => Some(2),
        2 => Some(1),
        3 => Some(0),
        4 => Some(5),
        5 => Some(4),
        _ => None,
    }
}

/// How wide the label under `slot` may be, with the slots in `occupied`
/// (a bit each) taken: within the radar's column, and clear of the label
/// beside it.
#[must_use]
pub const fn label_width(g: &Geometry, slot: u8, occupied: u8) -> u32 {
    let near = at(g, slot, NUDGE_MIN);
    let far = at(g, slot, NUDGE_MAX);
    let w = g.radar_w as i32;
    let mut half = near.x;
    if w - near.x < half {
        half = w - near.x;
    }
    if far.x < half {
        half = far.x;
    }
    if w - far.x < half {
        half = w - far.x;
    }
    let mut width = half * 2;
    if let Some(other) = partner(slot)
        && occupied & (1 << other) != 0
    {
        // Both drawn in as far as a nudge goes are nearest.
        let apart = (near.x - at(g, other, NUDGE_MIN).x).abs();
        if apart - LABEL_GAP < width {
            width = apart - LABEL_GAP;
        }
    }
    if width < 0 { 0 } else { width as u32 }
}

/// Where a device that asks is in its hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopStep {
    /// How far the disc lifts.
    pub lift: i32,
    /// How long it takes to get there.
    pub ms: u32,
    /// When the next step starts.
    pub until: u64,
}

/// The hop at `now`, of a device whose hops start at `since`: at rest
/// until then.
#[must_use]
pub fn hop(since: u64, now: u64) -> HopStep {
    if now < since {
        return HopStep {
            lift: 0,
            ms: 0,
            until: since,
        };
    }
    let into = now.saturating_sub(since) % HOP_PERIOD_MS;
    let period = now - into;
    let mut start = 0;
    let mut i = 0;
    while i < HOP.len() {
        let (lift, ms) = HOP[i];
        let end = start + u64::from(ms);
        if into < end {
            // A step that ends where the pause rests runs on into it.
            let until = if i + 1 == HOP.len() || (lift == 0 && i + 2 == HOP.len()) {
                HOP_PERIOD_MS
            } else {
                end
            };
            return HopStep {
                lift,
                ms,
                until: period + until,
            };
        }
        start = end;
        i += 1;
    }
    HopStep {
        lift: 0,
        ms: HOP[HOP.len() - 1].1,
        until: period + HOP_PERIOD_MS,
    }
}

/// When the hops of a device that starts to ask at `now` start, given
/// those of the devices already asking: at once, or else as soon as its
/// bursts overlap none of theirs. At once too when no time would do, as
/// with more askers than bursts fit in a period.
#[must_use]
pub fn hop_since(now: u64, others: &[u64]) -> u64 {
    let clear = |at: u64| {
        others.iter().all(|&since| {
            // How far `at` runs after `since`, around the period.
            let apart =
                (at % HOP_PERIOD_MS + HOP_PERIOD_MS - since % HOP_PERIOD_MS) % HOP_PERIOD_MS;
            (HOP_STAGGER_MS..=HOP_PERIOD_MS - HOP_STAGGER_MS).contains(&apart)
        })
    };
    // Each other's burst ending, next after `now`.
    let ends = others.iter().map(|&since| {
        let end = since + HOP_STAGGER_MS;
        if end >= now {
            end
        } else {
            now + (HOP_PERIOD_MS - (now - end) % HOP_PERIOD_MS) % HOP_PERIOD_MS
        }
    });
    core::iter::once(now)
        .chain(ends)
        .filter(|&at| clear(at))
        .min()
        .unwrap_or(now)
}

/// How far the disc of a device that asks, resting at `p`, may hop: to
/// the radar's top, or short of the text of a label above it, of those in
/// `labels`.
#[must_use]
pub fn hop_room(g: &Geometry, p: Point, labels: &[Rect]) -> i32 {
    let half = g.disc as i32 / 2;
    let top = p.y - half;
    labels
        .iter()
        .filter(|r| {
            let bottom = r.origin.y + r.size.height as i32;
            r.origin.x < p.x + half
                && p.x - half < r.origin.x + r.size.width as i32
                && bottom <= top
        })
        .map(|r| top - (r.origin.y + r.size.height as i32))
        .fold(top, i32::min)
        .max(0)
}

/// The arc's step at `now`.
#[must_use]
pub const fn arc_phase(now: u64) -> u8 {
    (now / ARC_STEP_MS % ARC_PHASES as u64) as u8
}

/// What picking a device does, as on iOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
    /// Accept the device if it asks us, else ask it: the node withdraws
    /// any ask of ours first.
    Ask(NearbyId),
    /// Withdraw our own ask.
    Withdraw,
    /// Nothing: the session is opening, or an exchange is under way or
    /// over.
    Ignore,
}

/// What picking `tapped` does while the exchange stands at `exchange`.
#[must_use]
pub fn gesture(tapped: NearbyId, exchange: &Exchange) -> Gesture {
    match exchange {
        Exchange::Idle => Gesture::Ask(tapped),
        Exchange::Asking(d) if d.id == tapped => Gesture::Withdraw,
        Exchange::Asking(_) => Gesture::Ask(tapped),
        Exchange::Closed
        | Exchange::Opening
        | Exchange::Accepted(_)
        | Exchange::Comparing { .. }
        | Exchange::Ended(_)
        | Exchange::Exchanged(_) => Gesture::Ignore,
    }
}

/// Whether `count` devices are shown as rows, given whether they were.
#[must_use]
pub const fn crowded(was: bool, count: usize) -> bool {
    count > RADAR_CAPACITY || (was && count >= RADAR_RETURN)
}

/// The candidate a roll toward `arrow` from `from` reaches: the nearest
/// within 60° of that way, a step across counting twice one along.
#[must_use]
pub fn toward(from: Point, arrow: Arrow, candidates: &[(FocusKey, Point)]) -> Option<FocusKey> {
    candidates
        .iter()
        .filter_map(|&(key, p)| {
            let (dx, dy) = (p.x - from.x, p.y - from.y);
            let (along, across) = match arrow {
                Arrow::Right => (dx, dy),
                Arrow::Left => (-dx, dy),
                Arrow::Down => (dy, dx),
                Arrow::Up => (-dy, dx),
            };
            let across = across.abs();
            // tan 60° ≈ 1.732
            (along > 0 && across * 1000 <= along * 1732).then_some((key, along + 2 * across))
        })
        .min_by_key(|&(_, score)| score)
        .map(|(key, _)| key)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec as StdVec;

    use umsh_embedded_gui::Font as _;

    use super::*;
    use crate::board::Board;
    use crate::font;
    use crate::model::Member;

    fn device(id: NearbyId) -> NearbyDevice {
        NearbyDevice {
            id,
            model: 0,
            color: 0x10_0000 + id,
            nearness: None,
            asks: false,
        }
    }

    #[test]
    fn preferred_angles_match_ios() {
        let angles: StdVec<u16> = (1..=8).map(preferred_angle).collect();
        assert_eq!(angles, [130, 299, 21, 67, 302, 20, 134, 323]);
    }

    fn placed(entries: &[(NearbyId, u32)]) -> Vec<Placed, SLOTS> {
        let mut slots = Vec::new();
        place(&mut slots, entries);
        slots
    }

    fn slot_of(slots: &[Placed], id: NearbyId) -> Option<u8> {
        slots.iter().find(|p| p.id == id).map(|p| p.slot)
    }

    #[test]
    fn slots_follow_preference_then_nearest_free() {
        let entries: StdVec<_> = (1..=7).map(|id| (id, id)).collect();
        let slots = placed(&entries);
        let angles: StdVec<_> = (1..=6)
            .map(|id| slot_angle(slot_of(&slots, id).unwrap()))
            .collect();
        assert_eq!(angles, [120, 300, 0, 60, 240, 180]);
        assert_eq!(slot_of(&slots, 7), None);
        assert_eq!(slot_for(7, &[0, 1, 2, 3, 4, 5]), None);
        // A tie goes clockwise: 30° is as near 0° as 60°.
        let tied = (1..u32::MAX).find(|&id| preferred_angle(id) == 30).unwrap();
        assert_eq!(slot_for(tied, &[]), Some(1));
    }

    #[test]
    fn slots_stay_while_listed() {
        let entries: StdVec<_> = (1..=6).map(|id| (id, id)).collect();
        let mut slots = placed(&entries);
        let before = slots.clone();
        let next: StdVec<_> = [1, 2, 4, 5, 6, 9].iter().map(|&id| (id, id)).collect();
        place(&mut slots, &next);
        for id in [1, 2, 4, 5, 6] {
            assert_eq!(slot_of(&slots, id), slot_of(&before, id), "id {id}");
        }
        assert_eq!(slot_of(&slots, 3), None);
        assert_eq!(slot_of(&slots, 9), slot_of(&before, 3));
    }

    #[test]
    fn a_device_listed_after_its_ask_keeps_the_asks_slot() {
        let mut slots = placed(&[(1, 1), (NearbyId::MAX, 0xABCDEF)]);
        let asked = slot_of(&slots, NearbyId::MAX).unwrap();
        place(&mut slots, &[(1, 1), (7, 0xABCDEF)]);
        assert_eq!(slot_of(&slots, 7), Some(asked));
        assert_eq!(slot_of(&slots, NearbyId::MAX), None);
        // Another device asking before its Hello is another device.
        let mut slots = placed(&[(NearbyId::MAX, 0xABCDEF)]);
        place(&mut slots, &[(NearbyId::MAX, 0x123456)]);
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].color, 0x123456);
    }

    #[test]
    fn order_runs_clockwise_from_the_top() {
        let slots: StdVec<_> = (0..6)
            .map(|slot| Placed {
                id: u32::from(slot),
                color: 0,
                slot,
            })
            .collect();
        let walked: StdVec<u8> = order(&slots).iter().map(|p| p.slot).collect();
        assert_eq!(walked, [5, 0, 1, 2, 3, 4]);
        assert_eq!(next_clockwise(&slots[..3], 0).map(|p| p.slot), Some(1));
        assert_eq!(next_clockwise(&slots[..3], 2).map(|p| p.slot), Some(0));
        assert_eq!(next_clockwise(&slots[..1], 0), None);
    }

    #[test]
    fn gesture_table_matches_ios() {
        let (it, other) = (device(1), 2);
        let compare = Exchange::Comparing {
            with: it,
            code: 1,
            sent: false,
        };
        let member = Member {
            sender: crate::model::Sender {
                name: heapless::String::new(),
                avatar: crate::avatar::AvatarStyle::repeater_hint("AB"),
            },
            hint: heapless::String::new(),
            address: None,
            heard: heapless::String::new(),
            saved: false,
            forwards: false,
        };
        let cases = [
            (Exchange::Idle, Gesture::Ask(1), Gesture::Ask(other)),
            (Exchange::Asking(it), Gesture::Withdraw, Gesture::Ask(other)),
            (Exchange::Accepted(it), Gesture::Ignore, Gesture::Ignore),
            (Exchange::Closed, Gesture::Ignore, Gesture::Ignore),
            (Exchange::Opening, Gesture::Ignore, Gesture::Ignore),
            (compare, Gesture::Ignore, Gesture::Ignore),
            (
                Exchange::Ended(ExchangeEnd::Busy),
                Gesture::Ignore,
                Gesture::Ignore,
            ),
            (
                Exchange::Exchanged(member),
                Gesture::Ignore,
                Gesture::Ignore,
            ),
        ];
        for (exchange, same, another) in cases {
            assert_eq!(gesture(1, &exchange), same, "{exchange:?}");
            assert_eq!(gesture(other, &exchange), another, "{exchange:?}");
        }
    }

    #[test]
    fn crowd_hysteresis() {
        let mut crowd = false;
        let mut seen = StdVec::new();
        for n in [6, 7, 5, 4, 3] {
            crowd = crowded(crowd, n);
            seen.push(crowd);
        }
        assert_eq!(seen, [false, true, true, true, false]);
    }

    #[test]
    fn hops_of_several_askers_never_overlap() {
        // Alone: at once.
        assert_eq!(hop_since(5_000, &[]), 5_000);
        // During another's burst: once it ends.
        assert_eq!(hop_since(5_000, &[4_600]), 5_600);
        // In another's pause, with a burst's room before it hops again.
        assert_eq!(hop_since(5_500, &[4_000]), 5_500);
        // Too close before another's next burst: after it.
        assert_eq!(hop_since(6_500, &[4_000]), 8_000);
        // Two at once, then a third: each in its own third of the period.
        let first = hop_since(5_000, &[]);
        let second = hop_since(5_000, &[first]);
        let third = hop_since(5_000, &[first, second]);
        assert_eq!((first, second, third), (5_000, 6_000, 7_000));
        // No room left: at once.
        assert_eq!(hop_since(5_000, &[first, second, third]), 5_000);
    }

    #[test]
    fn hop_keyframes() {
        let since = 10_000;
        let lifts: StdVec<_> = [0, 170, 340, 500, 660, 800]
            .iter()
            .map(|&t| hop(since, since + t))
            .collect();
        assert_eq!(
            lifts[0],
            HopStep {
                lift: 14,
                ms: 170,
                until: since + 170
            }
        );
        assert_eq!(
            lifts[1],
            HopStep {
                lift: 0,
                ms: 170,
                until: since + 340
            }
        );
        assert_eq!(
            lifts[2],
            HopStep {
                lift: 11,
                ms: 160,
                until: since + 500
            }
        );
        assert_eq!(
            lifts[3],
            HopStep {
                lift: 0,
                ms: 160,
                until: since + 660
            }
        );
        assert_eq!(
            lifts[4],
            HopStep {
                lift: 8,
                ms: 140,
                until: since + 800
            }
        );
        // The last fall runs on into the pause.
        assert_eq!(
            lifts[5],
            HopStep {
                lift: 0,
                ms: 200,
                until: since + 3000
            }
        );
        assert_eq!(hop(since, since + 2000).until, since + 3000);
        // Staggered: at rest until its hops start.
        assert_eq!(
            hop(since, since - 400),
            HopStep {
                lift: 0,
                ms: 0,
                until: since
            }
        );
        assert_eq!(
            hop(since, since + 3000),
            HopStep {
                lift: 14,
                ms: 170,
                until: since + 3170
            }
        );
    }

    #[test]
    fn a_hop_stops_short_of_the_label_above() {
        let g = geometry(&Board::PAGER.metrics);
        let p = position(&g, 0, None);
        let top = p.y - g.disc as i32 / 2;
        // Nothing above: as far as the radar's top.
        assert_eq!(hop_room(&g, p, &[]), top);
        // A label above, across the disc: to its foot.
        let above = Rect::new(
            Point::new(p.x - 40, top - 20),
            umsh_embedded_gui::Size::new(60, 16),
        );
        assert_eq!(hop_room(&g, p, &[above]), 4);
        // Beside it, or under it, it is no bar.
        let beside = Rect::new(above.origin + Point::new(80, 0), above.size);
        let under = Rect::new(Point::new(p.x - 30, top + 30), above.size);
        assert_eq!(hop_room(&g, p, &[beside, under]), top);
    }

    #[test]
    fn arc_turns_once_in_ten_steps() {
        assert_eq!(arc_phase(0), 0);
        assert_eq!(arc_phase(124), 0);
        assert_eq!(arc_phase(125), 1);
        assert_eq!(arc_phase(1250), 0);
    }

    #[test]
    fn toward_picks_the_nearest_in_the_cone() {
        let (a, b, c) = (FocusKey(1), FocusKey(2), FocusKey(3));
        let candidates = [
            (a, Point::new(50, 0)),
            (b, Point::new(30, 30)),
            (c, Point::new(-40, 5)),
        ];
        let from = Point::ZERO;
        // b is nearer along, but twice its step across makes a nearer.
        assert_eq!(toward(from, Arrow::Right, &candidates), Some(a));
        assert_eq!(toward(from, Arrow::Left, &candidates), Some(c));
        assert_eq!(toward(from, Arrow::Down, &candidates), Some(b));
        assert_eq!(toward(from, Arrow::Up, &candidates), None);
        // Out of the 60° cone: 10 along, 20 across.
        assert_eq!(toward(from, Arrow::Right, &[(a, Point::new(10, 20))]), None);
    }

    /// A box, left top right bottom, ends exclusive.
    #[derive(Clone, Copy, Debug)]
    struct Box4(i32, i32, i32, i32);

    impl Box4 {
        fn around(p: Point, r: i32) -> Self {
            Self(p.x - r, p.y - r, p.x + r, p.y + r)
        }
        fn meets(self, o: Self) -> bool {
            self.0 < o.2 && o.0 < self.2 && self.1 < o.3 && o.1 < self.3
        }
        fn within(self, w: i32, h: i32) -> bool {
            self.0 >= 0 && self.1 >= 0 && self.2 <= w && self.3 <= h
        }
        /// Whether a circle about `c` of radius `r` reaches into it.
        fn reached(self, c: Point, r: i32) -> bool {
            let nx = c.x.clamp(self.0, self.2);
            let ny = c.y.clamp(self.1, self.3);
            let (dx, dy) = (c.x - nx, c.y - ny);
            dx * dx + dy * dy < r * r
        }
    }

    fn circles_meet(a: Point, ra: i32, b: Point, rb: i32) -> bool {
        let (dx, dy) = (a.x - b.x, a.y - b.y);
        dx * dx + dy * dy < (ra + rb) * (ra + rb)
    }

    /// The label under a device at `p`, `width` wide.
    fn label(g: &Geometry, p: Point, width: u32) -> Box4 {
        let top = p.y + g.disc as i32 / 2;
        let w = width as i32;
        Box4(p.x - w / 2, top, p.x - w / 2 + w, top + g.label_h as i32)
    }

    fn check(g: &Geometry, occupied: u8, near: &[Option<u8>; SLOTS]) {
        let (w, h) = (g.radar_w as i32, g.body_h as i32);
        let disc = g.disc as i32 / 2;
        let button = g.button as i32 / 2;
        let arc = (g.arc + g.arc_dot / 2) as i32;
        let slots: StdVec<u8> = (0..SLOTS as u8)
            .filter(|s| occupied & (1 << s) != 0)
            .collect();
        let at = |s: u8| position(g, s, near[usize::from(s)]);
        let what = || std::format!("occupied {occupied:06b} near {near:?}");
        for &s in &slots {
            let p = at(s);
            let l = label(g, p, label_width(g, s, occupied));
            assert!(Box4::around(p, arc).within(w, h), "arc {s}: {}", what());
            assert!(l.within(w, h), "label {s} {l:?}: {}", what());
            assert!(
                !circles_meet(p, arc, g.center, disc),
                "arc {s} on You: {}",
                what()
            );
            assert!(!l.reached(g.center, disc), "label {s} on You: {}", what());
            for &o in &slots {
                if o == s {
                    continue;
                }
                let q = at(o);
                assert!(
                    !Box4::around(p, button).meets(Box4::around(q, button)),
                    "buttons {s} {o}: {}",
                    what()
                );
                assert!(!circles_meet(p, arc, q, disc), "arc {s} on {o}: {}", what());
                assert!(!l.reached(q, disc), "label {s} on disc {o}: {}", what());
                let lo = label(g, q, label_width(g, o, occupied));
                assert!(!l.meets(lo), "labels {s} {o}: {}", what());
            }
        }
    }

    #[test]
    fn radar_layout_invariants() {
        const NEAR: [Option<u8>; 5] = [None, Some(0), Some(1), Some(2), Some(3)];
        for board in [&Board::PAGER, &Board::TDECK] {
            let g = geometry(&board.metrics);
            assert_eq!(g.label_h, font::BOLD.line(g.label).height(), "label line");
            for occupied in 1u8..64 {
                let slots: StdVec<usize> =
                    (0..SLOTS).filter(|s| occupied & (1 << s) != 0).collect();
                let mut pick = [0usize; SLOTS];
                loop {
                    let mut near = [None; SLOTS];
                    for &s in &slots {
                        near[s] = NEAR[pick[s]];
                    }
                    check(&g, occupied, &near);
                    // The next combination of nearness over the occupied slots.
                    let mut i = 0;
                    while i < slots.len() {
                        pick[slots[i]] += 1;
                        if pick[slots[i]] < NEAR.len() {
                            break;
                        }
                        pick[slots[i]] = 0;
                        i += 1;
                    }
                    if i == slots.len() {
                        break;
                    }
                }
            }
        }
    }
}
