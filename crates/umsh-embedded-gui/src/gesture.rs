//! Telling taps, holds, and drags apart, and the motion of a scroll view.
//!
//! The recognizer knows nothing of nodes: when a finger goes down it is
//! given what lies under it, innermost first, and it reports what the
//! finger did to them. The motion follows Buoyant's scroll view (its glide,
//! velocity tracking, rubber band, and slops), and holds follow the
//! communicator (500 ms, a 6 px slop).

use core::time::Duration;

use buoyant::primitives::Point as GlidePoint;
use buoyant::render::Glide;

use crate::geometry::{Axis, Point};
use crate::input::{DragAxes, Drags, Phase, Touch};

/// How long a finger held still presses what it holds.
pub(crate) const HOLD: Duration = Duration::from_millis(500);

/// A finger that strays farther than this from where it went down, on
/// either axis, neither taps nor holds.
const TOUCH_SLOP: u32 = 6;

/// Movement along a scroll view's axis, from where the finger went down,
/// that makes the gesture a scroll.
const SCROLL_SLOP: u32 = 4;

/// Movement along a drag's axis that makes the gesture that drag.
const DRAG_SLOP: u32 = 8;

/// How long scrolled content takes to come to rest.
const GLIDE_TIME: Duration = Duration::from_millis(200);

/// Flung content slows by a factor of e over this time as it coasts.
const FLING_COAST: Duration = Duration::from_millis(325);

/// How fast a lifting finger moved is measured over this many milliseconds
/// before it lifted.
const FLING_WINDOW: u32 = 100;

/// A finger lifting slower than this, in pixels a second, does not fling.
const FLING_MIN_SPEED: f32 = 100.0;

/// The fastest a finger flings, in pixels a second, on each axis.
const FLING_MAX_SPEED: f32 = 4000.0;

/// How many of a finger's latest places are kept.
const TRACK_LENGTH: usize = 4;

/// Something under a finger as it goes down, that it may act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub node: u32,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A button: pressed by a tap, or by a hold (only a hold, when
    /// `hold_only`).
    Button { hold_only: bool },
    /// A text field or other focusable node: a tap focuses it.
    Focus,
    /// A node that takes drags, and taps if it says so.
    Drag(Drags),
    /// A scroll view along `axis`, and whether it is coasting (a touch on a
    /// coasting scroll stops it and goes no further).
    Scroll { axis: Axis, coasting: bool },
}

/// What a finger did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Event {
    /// The button under the finger is held down, or no longer is.
    Pressed { node: u32, down: bool },
    /// A tap on a button, field, or focusable node: focus it, and press a
    /// button that is not `hold_only` (a tap only focuses one that is).
    Tap { node: u32 },
    /// A finger held still on a button: press it (and focus it). Lifting
    /// it then does nothing.
    Hold { node: u32 },
    /// A drag of a node that takes it: `drag` is in screen coordinates;
    /// the engine moves it into the node's. `velocity` is zero but as it
    /// ends.
    Drag {
        node: u32,
        phase: Phase,
        start: Point,
        at: Point,
        velocity: Point,
    },
    /// A scroll view is dragged by `by`, the finger's movement along its
    /// axis, or caught (`by` zero).
    Scroll { node: u32, by: Point },
    /// The finger left a scroll view moving this fast, in pixels a second,
    /// or still (`None`). Every scroll that was sent [`Event::Scroll`] is
    /// sent this when the gesture is done with it.
    Release {
        node: u32,
        velocity: Option<[f32; 2]>,
    },
}

/// One finger's gesture, from going down to lifting.
#[derive(Debug, Default)]
pub(crate) struct Recognizer {
    /// The finger down, if any.
    gesture: Option<Gesture>,
}

/// A finger down.
#[derive(Debug)]
struct Gesture {
    id: u8,
    start: Point,
    last: Point,
    track: Track,
    under: Under,
    claim: Claim,
    /// The button shown pressed.
    pressed: Option<u32>,
    /// When the finger holding still presses the button it is on.
    hold: Option<Duration>,
    /// The scrolls, one per axis, moved before anything claimed the
    /// gesture.
    nudged: [Option<u32>; 2],
    /// The finger went beyond [`TOUCH_SLOP`].
    strayed: bool,
}

/// What a gesture turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Claim {
    Open,
    Scroll {
        node: u32,
        axis: Axis,
    },
    Drag {
        node: u32,
    },
    /// A hold fired, or the gesture was canceled: the rest of it does
    /// nothing.
    Done,
}

/// The candidates a gesture may go to, each the innermost of its sort,
/// with its place in the list where the order between sorts matters.
#[derive(Clone, Copy, Debug, Default)]
struct Under {
    scroll_x: Option<(usize, u32)>,
    scroll_y: Option<(usize, u32)>,
    drag_x: Option<(usize, u32)>,
    drag_y: Option<(usize, u32)>,
    button: Option<u32>,
    tap: Option<u32>,
    /// A drag that takes taps, inside whatever would otherwise be tapped:
    /// told of a finger that lifts unclaimed.
    tap_drag: Option<u32>,
}

impl Under {
    fn new(under: &[Candidate]) -> Self {
        let mut u = Self::default();
        let mut button = None;
        let mut tap = None;
        let mut tap_drag = None;
        for (i, c) in under.iter().enumerate() {
            let node = c.node;
            match c.kind {
                Kind::Scroll { axis, .. } => {
                    match axis {
                        Axis::X => u.scroll_x.get_or_insert((i, node)),
                        Axis::Y => u.scroll_y.get_or_insert((i, node)),
                    };
                }
                Kind::Drag(drags) => {
                    if matches!(drags.axes, DragAxes::X | DragAxes::Both) {
                        u.drag_x.get_or_insert((i, node));
                    }
                    if matches!(drags.axes, DragAxes::Y | DragAxes::Both) {
                        u.drag_y.get_or_insert((i, node));
                    }
                    if drags.taps {
                        tap_drag.get_or_insert((i, node));
                    }
                }
                Kind::Button { .. } => {
                    button.get_or_insert((i, node));
                    tap.get_or_insert((i, node));
                }
                Kind::Focus => {
                    tap.get_or_insert((i, node));
                }
            }
        }
        // A drag that takes taps keeps the finger from what encloses it.
        let outside = |of: Option<(usize, u32)>| match (of, tap_drag) {
            (Some((i, _)), Some((d, _))) => i > d,
            _ => false,
        };
        if outside(button) {
            button = None;
        }
        if tap_drag.is_some() && (tap.is_none() || outside(tap)) {
            tap = None;
            u.tap_drag = tap_drag.map(|(_, node)| node);
        }
        u.button = button.map(|(_, node)| node);
        u.tap = tap.map(|(_, node)| node);
        u
    }
}

impl Recognizer {
    /// A finger moved, at `now`. `under` is what lies under it as it goes
    /// down, innermost first; it is asked only for [`Phase::Began`]. Only
    /// the first finger down counts; others are ignored until it lifts.
    pub(crate) fn touch(
        &mut self,
        touch: Touch,
        now: Duration,
        under: &[Candidate],
        out: &mut dyn FnMut(Event),
    ) {
        if let Some(g) = &mut self.gesture {
            if g.id != touch.id {
                return;
            }
            match touch.phase {
                Phase::Began => g.abandon(out), // Its lift was lost.
                Phase::Moved => g.moved(touch.at, now, out),
                Phase::Ended => g.ended(touch.at, now, out),
                Phase::Canceled => g.abandon(out),
            }
        }
        self.gesture = match touch.phase {
            Phase::Began => Some(Gesture::begin(touch, now, under, out)),
            Phase::Moved => self.gesture.take(),
            Phase::Ended | Phase::Canceled => None,
        };
    }

    /// Time passed: a finger held long enough presses what it holds.
    pub(crate) fn tick(&mut self, now: Duration, out: &mut dyn FnMut(Event)) {
        let Some(g) = &mut self.gesture else {
            return;
        };
        if g.claim != Claim::Open || g.hold.is_none_or(|at| now < at) {
            return;
        }
        g.hold = None;
        if let Some(node) = g.under.button {
            out(Event::Hold { node });
            g.claim(Claim::Done, out);
        }
    }

    /// When [`tick`](Self::tick) next has something to do.
    pub(crate) fn deadline(&self) -> Option<Duration> {
        self.gesture
            .as_ref()
            .filter(|g| g.claim == Claim::Open)
            .and_then(|g| g.hold)
    }

    /// The node it is on went away: what it was doing ends, a drag
    /// canceled. The rest of the finger's gesture is ignored.
    pub(crate) fn cancel(&mut self, out: &mut dyn FnMut(Event)) {
        if let Some(g) = &mut self.gesture {
            g.abandon(out);
        }
    }
}

impl Gesture {
    fn begin(touch: Touch, now: Duration, under: &[Candidate], out: &mut dyn FnMut(Event)) -> Self {
        let mut g = Self {
            id: touch.id,
            start: touch.at,
            last: touch.at,
            track: Track::new(touch.at, now),
            under: Under::new(under),
            claim: Claim::Open,
            pressed: None,
            hold: None,
            nudged: [None; 2],
            strayed: false,
        };
        let caught = under.iter().find_map(|c| match c.kind {
            Kind::Scroll {
                axis,
                coasting: true,
            } => Some((c.node, axis)),
            _ => None,
        });
        if let Some((node, axis)) = caught {
            // Flung content stops where it is, and the finger drags it from
            // there: nothing else sees the touch.
            out(Event::Scroll {
                node,
                by: Point::ZERO,
            });
            g.claim = Claim::Scroll { node, axis };
        } else if let Some(node) = g.under.button {
            out(Event::Pressed { node, down: true });
            g.pressed = Some(node);
            g.hold = Some(now.saturating_add(HOLD));
        }
        g
    }

    fn moved(&mut self, at: Point, now: Duration, out: &mut dyn FnMut(Event)) {
        let delta = at - self.last;
        self.last = at;
        self.track.push(at, now);
        match self.claim {
            Claim::Done => {}
            Claim::Scroll { node, axis } => {
                scroll(node, axis, delta, out);
            }
            Claim::Drag { node } => out(self.drag(node, Phase::Moved, Point::ZERO)),
            Claim::Open => self.decide(delta, out),
        }
    }

    /// The finger moved by `delta` while nothing has claimed the gesture.
    fn decide(&mut self, delta: Point, out: &mut dyn FnMut(Event)) {
        self.stray(out);
        let total = self.last - self.start;
        let reached = |slop: u32, axis: Axis, c: Option<(usize, u32)>| {
            c.filter(|_| along(total, axis).unsigned_abs() >= slop)
        };
        let scroll_x = reached(SCROLL_SLOP, Axis::X, self.under.scroll_x);
        let scroll_y = reached(SCROLL_SLOP, Axis::Y, self.under.scroll_y);
        let scroll_x = scroll_x.map(|(i, node)| (i, (node, Axis::X)));
        let scroll_y = scroll_y.map(|(i, node)| (i, (node, Axis::Y)));
        if let Some((node, axis)) = innermost(scroll_x, scroll_y) {
            self.claim(Claim::Scroll { node, axis }, out);
            scroll(node, axis, delta, out);
            return;
        }
        let drag_x = reached(DRAG_SLOP, Axis::X, self.under.drag_x);
        let drag_y = reached(DRAG_SLOP, Axis::Y, self.under.drag_y);
        if let Some(node) = innermost(drag_x, drag_y) {
            self.claim(Claim::Drag { node }, out);
            out(Event::Drag {
                node,
                phase: Phase::Began,
                start: self.start,
                at: self.start,
                velocity: Point::ZERO,
            });
            out(self.drag(node, Phase::Moved, Point::ZERO));
            return;
        }
        self.nudge(delta, out);
    }

    /// Short of a claim, the finger already moves the innermost scroll of
    /// each axis along that axis.
    fn nudge(&mut self, delta: Point, out: &mut dyn FnMut(Event)) {
        let scrolls = [
            (self.under.scroll_x, Axis::X),
            (self.under.scroll_y, Axis::Y),
        ];
        for (nudged, (scroll_node, axis)) in self.nudged.iter_mut().zip(scrolls) {
            if let Some((_, node)) = scroll_node
                && scroll(node, axis, delta, out)
            {
                *nudged = Some(node);
            }
        }
    }

    fn ended(&mut self, at: Point, now: Duration, out: &mut dyn FnMut(Event)) {
        let delta = at - self.last;
        self.last = at;
        self.track.push(at, now);
        match self.claim {
            Claim::Done => {}
            Claim::Scroll { node, axis } => {
                scroll(node, axis, delta, out);
                let velocity = fling_velocity(&self.track, axis);
                out(Event::Release { node, velocity });
            }
            Claim::Drag { node } => {
                let velocity = self.track.velocity().map_or(Point::ZERO, |[x, y]| {
                    Point::new(round(clamp_speed(x)), round(clamp_speed(y)))
                });
                out(self.drag(node, Phase::Ended, velocity));
            }
            Claim::Open => {
                self.stray(out);
                self.nudge(delta, out);
                self.settle(out);
                if let Some(node) = self.under.tap_drag {
                    // Its own however far it strayed, short of a claim.
                    out(self.drag(node, Phase::Ended, Point::ZERO));
                } else if !self.strayed
                    && let Some(node) = self.under.tap
                {
                    out(Event::Tap { node });
                }
            }
        }
    }

    /// The gesture ends without effect.
    fn abandon(&mut self, out: &mut dyn FnMut(Event)) {
        match self.claim {
            Claim::Open | Claim::Done => self.settle(out),
            Claim::Scroll { node, .. } => out(Event::Release {
                node,
                velocity: None,
            }),
            Claim::Drag { node } => out(self.drag(node, Phase::Canceled, Point::ZERO)),
        }
        self.hold = None;
        self.claim = Claim::Done;
    }

    /// Past [`TOUCH_SLOP`], the finger neither taps nor holds.
    fn stray(&mut self, out: &mut dyn FnMut(Event)) {
        let total = self.last - self.start;
        if !self.strayed
            && (total.x.unsigned_abs() > TOUCH_SLOP || total.y.unsigned_abs() > TOUCH_SLOP)
        {
            self.strayed = true;
            self.hold = None;
            self.unpress(out);
        }
    }

    fn claim(&mut self, claim: Claim, out: &mut dyn FnMut(Event)) {
        self.hold = None;
        self.unpress(out);
        for node in self.nudged.iter_mut().filter_map(Option::take) {
            if !matches!(claim, Claim::Scroll { node: n, .. } if n == node) {
                out(Event::Release {
                    node,
                    velocity: None,
                });
            }
        }
        self.claim = claim;
    }

    /// Lets go of the press and of the scrolls nudged before any claim.
    fn settle(&mut self, out: &mut dyn FnMut(Event)) {
        self.unpress(out);
        for node in self.nudged.iter_mut().filter_map(Option::take) {
            out(Event::Release {
                node,
                velocity: None,
            });
        }
    }

    fn unpress(&mut self, out: &mut dyn FnMut(Event)) {
        if let Some(node) = self.pressed.take() {
            out(Event::Pressed { node, down: false });
        }
    }

    fn drag(&self, node: u32, phase: Phase, velocity: Point) -> Event {
        Event::Drag {
            node,
            phase,
            start: self.start,
            at: self.last,
            velocity,
        }
    }
}

/// Sends `delta`, along `axis` alone, to a scroll, if that is not nothing.
fn scroll(node: u32, axis: Axis, delta: Point, out: &mut dyn FnMut(Event)) -> bool {
    let by = mask(delta, axis);
    if by == Point::ZERO {
        return false;
    }
    out(Event::Scroll { node, by });
    true
}

fn mask(p: Point, axis: Axis) -> Point {
    match axis {
        Axis::X => Point::new(p.x, 0),
        Axis::Y => Point::new(0, p.y),
    }
}

fn along(p: Point, axis: Axis) -> i32 {
    match axis {
        Axis::X => p.x,
        Axis::Y => p.y,
    }
}

/// Of two candidates, the one nearer the start of the list.
fn innermost<T>(a: Option<(usize, T)>, b: Option<(usize, T)>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b.0 < a.0 { b.1 } else { a.1 }),
        (a, b) => a.or(b).map(|(_, t)| t),
    }
}

/// How fast a finger lifting from a scroll flings it, along its axis.
fn fling_velocity(track: &Track, axis: Axis) -> Option<[f32; 2]> {
    let [x, y] = track.velocity()?;
    let [x, y] = match axis {
        Axis::X => [x, 0.0],
        Axis::Y => [0.0, y],
    };
    if x * x + y * y < FLING_MIN_SPEED * FLING_MIN_SPEED {
        return None;
    }
    Some([clamp_speed(x), clamp_speed(y)])
}

fn clamp_speed(v: f32) -> f32 {
    v.clamp(-FLING_MAX_SPEED, FLING_MAX_SPEED)
}

/// Rounds half away from zero, saturating.
fn round(x: f32) -> i32 {
    if x < 0.0 {
        (x - 0.5) as i32
    } else {
        (x + 0.5) as i32
    }
}

/// A finger's latest places, and when it was at them, to tell how fast it
/// was moving as it lifted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Track {
    /// Oldest first.
    points: [Point; TRACK_LENGTH],
    /// In milliseconds, wrapping.
    times: [u32; TRACK_LENGTH],
    len: u8,
}

impl Track {
    fn new(point: Point, now: Duration) -> Self {
        let mut track = Self::default();
        track.push(point, now);
        track
    }

    fn push(&mut self, point: Point, now: Duration) {
        let mut len = usize::from(self.len);
        if len == TRACK_LENGTH {
            self.points.copy_within(1.., 0);
            self.times.copy_within(1.., 0);
            len -= 1;
        }
        self.points[len] = point;
        self.times[len] = millis(now);
        self.len = self.len.saturating_add(1).min(TRACK_LENGTH as u8);
    }

    /// How fast the finger moved over the last [`FLING_WINDOW`], in pixels a
    /// second: from the oldest sample within the window to the latest.
    /// Pixel distances and milliseconds here stay far below 2^24, where an
    /// `f32` holds them exactly.
    fn velocity(&self) -> Option<[f32; 2]> {
        let last = usize::from(self.len).checked_sub(1)?;
        let (to, end) = (self.points[last], self.times[last]);
        let first = (0..last).find(|&i| end.wrapping_sub(self.times[i]) <= FLING_WINDOW)?;
        let elapsed = end.wrapping_sub(self.times[first]);
        if elapsed == 0 {
            return None;
        }
        let moved = to - self.points[first];
        let per_second = 1000.0 / elapsed as f32;
        Some([moved.x as f32 * per_second, moved.y as f32 * per_second])
    }
}

/// Milliseconds, wrapping: only differences between them are taken.
const fn millis(now: Duration) -> u32 {
    now.as_millis() as u32
}

/// A scroll view's offset along one axis, and its motion: following a
/// finger (past the ends, by half), gliding to a place, coasting after a
/// fling. Offsets are how far the content is scrolled: 0 at its start,
/// `max` at its end.
///
/// A finger's movement and velocity are given as the screen measures them:
/// a finger moving down or right moves the content with it, toward its
/// start, so the offset falls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Motion {
    /// The content's position along y, Buoyant's way: the offset negated.
    glide: Glide,
    /// While a finger drags it, where the finger has taken the content's
    /// position, before overscroll is halved.
    held: Option<i32>,
}

impl Motion {
    /// At rest at `offset`.
    pub(crate) fn at_rest(offset: i32) -> Self {
        Self {
            glide: Glide::at_rest(position(offset.saturating_neg())),
            held: None,
        }
    }

    /// Where it is drawn at `now`, and whether it is still moving.
    pub(crate) fn at(&self, now: Duration) -> (i32, bool) {
        let (at, moving) = self.glide.at(now);
        (at.y.saturating_neg(), moving)
    }

    /// Where it will come to rest.
    pub(crate) fn destination(&self) -> i32 {
        self.glide.destination().y.saturating_neg()
    }

    /// Flung, and still on its way.
    pub(crate) fn is_coasting(&self, now: Duration) -> bool {
        self.glide.is_coasting(now)
    }

    /// Held by a finger.
    pub(crate) fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// Flung content's bounds moved (rows measured as they came into
    /// view): it coasts on to where its fling would take it, within
    /// `0..=max` as they are now, rather than stopping at the bound it set
    /// out with. Content not coasting at `now` is left as it is.
    pub(crate) fn follow_coast(&mut self, max: i32, now: Duration) {
        if !self.is_coasting(now) {
            return;
        }
        let Some(free) = self.glide.coast_rest() else {
            return;
        };
        let rest = free.y.clamp(-max.max(0), 0);
        self.glide.retarget_coast(position(rest), now, GLIDE_TIME);
    }

    /// The finger moved by `by`, with the content `max` past the view.
    /// Past either end, the content moves half as far as the finger.
    pub(crate) fn drag(&mut self, by: i32, max: i32, now: Duration) {
        let max = max.max(0);
        let held = self
            .held
            .unwrap_or_else(|| undragged(self.glide.at(now).0.y, max))
            .saturating_add(by);
        self.held = Some(held);
        self.glide = Glide::at_rest(position(dragged(held, max)));
    }

    /// The finger lifted, moving this fast: it coasts to a stop, or springs
    /// back within `0..=max`.
    pub(crate) fn release(&mut self, velocity: Option<f32>, max: i32, now: Duration) {
        let max = max.max(0);
        self.held = None;
        let from = self.glide.at(now).0.y;
        match velocity.filter(|v| v.is_finite() && *v != 0.0) {
            None => {
                let rest = from.clamp(-max, 0);
                self.glide.head_for(position(rest), now, GLIDE_TIME);
            }
            Some(v) => {
                let v = [0.0, clamp_speed(v)];
                let stop = Glide::coast_stop(position(from), v, FLING_COAST);
                let rest = position(stop.y.clamp(-max, 0));
                self.glide = Glide::fling(position(from), v, rest, now, FLING_COAST, GLIDE_TIME);
            }
        }
    }

    /// Glide to `offset` (clamped to `0..=max`), as scrolling to focus
    /// does.
    pub(crate) fn glide_to(&mut self, offset: i32, max: i32, now: Duration) {
        let max = max.max(0);
        self.held = None;
        let to = offset.clamp(0, max).saturating_neg();
        self.glide.head_for(position(to), now, GLIDE_TIME);
    }

    /// Stop where it is at `now`: a finger caught it.
    pub(crate) fn catch(&mut self, now: Duration) {
        self.held = None;
        self.glide = Glide::at_rest(self.glide.at(now).0);
    }

    /// The content above the view changed height by `by`: move so what is
    /// shown stays put.
    pub(crate) fn shift(&mut self, by: i32) {
        self.glide.shift(position(by.saturating_neg()));
        self.held = self.held.map(|held| held.saturating_sub(by));
    }
}

fn position(y: i32) -> GlidePoint {
    GlidePoint::new(0, y)
}

/// Where content a finger has taken to `position` (at most 0, at least
/// `-max` in bounds) is drawn: overscroll is halved.
fn dragged(position: i32, max: i32) -> i32 {
    if position > 0 {
        position / 2
    } else if position.saturating_neg() > max {
        position.midpoint(max) - max
    } else {
        position
    }
}

/// The inverse of [`dragged`]: where a finger takes content drawn at `at`.
fn undragged(at: i32, max: i32) -> i32 {
    if at > 0 {
        at.saturating_mul(2)
    } else if at.saturating_neg() > max {
        at.saturating_mul(2).saturating_add(max)
    } else {
        at
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    const fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    const fn p(x: i32, y: i32) -> Point {
        Point::new(x, y)
    }

    const BUTTON: Candidate = Candidate {
        node: 1,
        kind: Kind::Button { hold_only: false },
    };
    const VSCROLL: Candidate = Candidate {
        node: 2,
        kind: Kind::Scroll {
            axis: Axis::Y,
            coasting: false,
        },
    };
    const SWIPE: Candidate = Candidate {
        node: 3,
        kind: Kind::Drag(Drags {
            axes: DragAxes::X,
            taps: false,
        }),
    };
    /// A level's steps: drags across, and taps.
    const LEVEL: Candidate = Candidate {
        node: 4,
        kind: Kind::Drag(DragAxes::X.with_taps()),
    };

    fn coasting(node: u32) -> Candidate {
        Candidate {
            node,
            kind: Kind::Scroll {
                axis: Axis::Y,
                coasting: true,
            },
        }
    }

    /// A recognizer and the events it gave.
    #[derive(Default)]
    struct Run {
        r: Recognizer,
        events: Vec<Event>,
    }

    impl Run {
        fn touch(&mut self, phase: Phase, at: Point, t: u64, under: &[Candidate]) -> Vec<Event> {
            let mut events = Vec::new();
            self.r
                .touch(Touch::new(0, phase, at), ms(t), under, &mut |e| {
                    events.push(e)
                });
            self.events.extend_from_slice(&events);
            events
        }

        fn down(&mut self, at: Point, t: u64, under: &[Candidate]) -> Vec<Event> {
            self.touch(Phase::Began, at, t, under)
        }

        fn to(&mut self, at: Point, t: u64) -> Vec<Event> {
            self.touch(Phase::Moved, at, t, &[])
        }

        fn up(&mut self, at: Point, t: u64) -> Vec<Event> {
            self.touch(Phase::Ended, at, t, &[])
        }

        fn tick(&mut self, t: u64) -> Vec<Event> {
            let mut events = Vec::new();
            self.r.tick(ms(t), &mut |e| events.push(e));
            events
        }
    }

    fn pressed(node: u32, down: bool) -> Event {
        Event::Pressed { node, down }
    }

    fn scrolled(node: u32, x: i32, y: i32) -> Event {
        Event::Scroll { node, by: p(x, y) }
    }

    fn released(node: u32) -> Event {
        Event::Release {
            node,
            velocity: None,
        }
    }

    #[test]
    fn a_tap_presses_and_taps() {
        let mut run = Run::default();
        assert_eq!(run.down(p(10, 10), 0, &[BUTTON]), [pressed(1, true)]);
        assert_eq!(run.r.deadline(), Some(ms(500)));
        assert_eq!(
            run.up(p(10, 10), 100),
            [pressed(1, false), Event::Tap { node: 1 }]
        );
        assert_eq!(run.r.deadline(), None);
    }

    #[test]
    fn a_focusable_node_is_tapped_without_a_press_or_hold() {
        let focus = Candidate {
            node: 5,
            kind: Kind::Focus,
        };
        let mut run = Run::default();
        assert_eq!(run.down(p(0, 0), 0, &[focus]), []);
        assert_eq!(run.r.deadline(), None);
        assert_eq!(run.up(p(0, 0), 900), [Event::Tap { node: 5 }]);
    }

    #[test]
    fn a_hold_only_button_is_still_tapped_for_focus() {
        let held = Candidate {
            node: 7,
            kind: Kind::Button { hold_only: true },
        };
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[held]);
        assert_eq!(
            run.up(p(0, 0), 10),
            [pressed(7, false), Event::Tap { node: 7 }]
        );
    }

    #[test]
    fn the_innermost_button_and_tap_target_are_chosen() {
        let focus = Candidate {
            node: 9,
            kind: Kind::Focus,
        };
        let outer = Candidate {
            node: 8,
            kind: Kind::Button { hold_only: false },
        };
        let mut run = Run::default();
        assert_eq!(
            run.down(p(0, 0), 0, &[focus, outer, BUTTON]),
            [pressed(8, true)]
        );
        assert_eq!(
            run.up(p(0, 0), 10),
            [pressed(8, false), Event::Tap { node: 9 }]
        );
    }

    #[test]
    fn a_hold_fires_at_exactly_500_ms() {
        let mut run = Run::default();
        run.down(p(0, 0), 1000, &[BUTTON]);
        assert_eq!(run.r.deadline(), Some(ms(1500)));
        assert_eq!(run.tick(1499), []);
        assert_eq!(run.tick(1500), [Event::Hold { node: 1 }, pressed(1, false)]);
        assert_eq!(run.r.deadline(), None);
        assert_eq!(run.tick(2000), []);
        // Lifting, or moving first, then does nothing.
        assert_eq!(run.to(p(0, 40), 1600), []);
        assert_eq!(run.up(p(0, 40), 1700), []);
    }

    #[test]
    fn a_hold_releases_a_nudged_scroll() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON, VSCROLL]);
        assert_eq!(run.to(p(0, 2), 10), [scrolled(2, 0, 2)]);
        assert_eq!(
            run.tick(500),
            [Event::Hold { node: 1 }, pressed(1, false), released(2)]
        );
    }

    #[test]
    fn no_hold_without_a_button() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL]);
        assert_eq!(run.r.deadline(), None);
        assert_eq!(run.tick(10_000), []);
    }

    #[test]
    fn straying_six_pixels_keeps_the_hold_and_seven_cancels_it() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON]);
        assert_eq!(run.to(p(6, -6), 10), []);
        assert_eq!(run.r.deadline(), Some(ms(500)));
        assert_eq!(run.to(p(7, 0), 20), [pressed(1, false)]);
        assert_eq!(run.r.deadline(), None);
        assert_eq!(run.tick(600), []);
        // Coming back does not tap.
        assert_eq!(run.to(p(0, 0), 30), []);
        assert_eq!(run.up(p(0, 0), 40), []);
    }

    #[test]
    fn a_lift_within_the_slop_taps() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON]);
        assert_eq!(
            run.up(p(-6, 6), 40),
            [pressed(1, false), Event::Tap { node: 1 }]
        );
    }

    #[test]
    fn three_pixels_scroll_unclaimed_and_four_claim() {
        let mut run = Run::default();
        run.down(p(50, 50), 0, &[BUTTON, VSCROLL]);
        assert_eq!(run.to(p(50, 47), 10), [scrolled(2, 0, -3)]);
        assert_eq!(run.r.deadline(), Some(ms(500)));
        assert_eq!(
            run.to(p(50, 46), 20),
            [pressed(1, false), scrolled(2, 0, -1)]
        );
        assert_eq!(run.r.deadline(), None);
        assert_eq!(run.to(p(53, 30), 30), [scrolled(2, 0, -16)]);
        assert_eq!(run.tick(1000), []);
    }

    #[test]
    fn unclaimed_motion_is_masked_to_the_scroll_axis() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL]);
        assert_eq!(run.to(p(3, 0), 10), []);
        assert_eq!(run.to(p(5, 2), 20), [scrolled(2, 0, 2)]);
        // A tap that nudged the scroll lets it go.
        assert_eq!(run.up(p(5, 2), 30), [released(2)]);
    }

    #[test]
    fn a_tap_that_nudged_a_scroll_releases_it_before_tapping() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON, VSCROLL]);
        run.to(p(0, 2), 10);
        assert_eq!(
            run.up(p(0, 3), 20),
            [
                scrolled(2, 0, 1),
                pressed(1, false),
                released(2),
                Event::Tap { node: 1 }
            ]
        );
    }

    #[test]
    fn cross_axis_eight_pixels_claim_the_inner_drag() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON, SWIPE, VSCROLL]);
        assert_eq!(run.to(p(7, 0), 10), [pressed(1, false)]);
        let drag = |phase, at, velocity| Event::Drag {
            node: 3,
            phase,
            start: p(0, 0),
            at,
            velocity,
        };
        assert_eq!(
            run.to(p(8, 1), 20),
            [
                drag(Phase::Began, p(0, 0), Point::ZERO),
                drag(Phase::Moved, p(8, 1), Point::ZERO)
            ]
        );
        // The scroll is the drag's no longer.
        assert_eq!(
            run.to(p(20, 30), 30),
            [drag(Phase::Moved, p(20, 30), Point::ZERO)]
        );
        assert_eq!(
            run.up(p(30, 30), 40),
            [drag(Phase::Ended, p(30, 30), p(767, 1000))]
        );
    }

    #[test]
    fn a_drag_claim_releases_the_nudged_scroll() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[SWIPE, VSCROLL]);
        assert_eq!(run.to(p(2, 2), 10), [scrolled(2, 0, 2)]);
        let events = run.to(p(9, 3), 20);
        assert_eq!(events[0], released(2));
        assert!(matches!(
            events[1],
            Event::Drag {
                node: 3,
                phase: Phase::Began,
                ..
            }
        ));
    }

    #[test]
    fn a_pager_holding_a_list_keeps_every_pixel_before_its_claim() {
        let pager = Candidate {
            node: 4,
            kind: Kind::Scroll {
                axis: Axis::X,
                coasting: false,
            },
        };
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL, pager]);
        assert_eq!(run.to(p(1, 0), 10), [scrolled(4, 1, 0)]);
        assert_eq!(run.to(p(2, 1), 20), [scrolled(4, 1, 0), scrolled(2, 0, 1)]);
        assert_eq!(run.to(p(3, 1), 30), [scrolled(4, 1, 0)]);
        // The pager claims: the list lets go, the pager keeps what it had.
        assert_eq!(run.to(p(4, 1), 40), [released(2), scrolled(4, 1, 0)]);
        assert_eq!(run.to(p(5, 2), 50), [scrolled(4, 1, 0)]);
        assert!(matches!(
            run.up(p(5, 2), 60)[..],
            [Event::Release { node: 4, .. }]
        ));
    }

    #[test]
    fn both_nudged_scrolls_are_released_when_nothing_claims() {
        let pager = Candidate {
            node: 4,
            kind: Kind::Scroll {
                axis: Axis::X,
                coasting: false,
            },
        };
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL, pager]);
        assert_eq!(run.to(p(1, 1), 10), [scrolled(4, 1, 0), scrolled(2, 0, 1)]);
        assert_eq!(run.up(p(1, 1), 20), [released(4), released(2)]);
    }

    #[test]
    fn the_scroll_axis_claims_at_four_before_a_drag_on_it() {
        let pan = Candidate {
            node: 4,
            kind: Kind::Drag(DragAxes::Both.into()),
        };
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[pan, VSCROLL]);
        assert_eq!(run.to(p(0, 4), 10), [scrolled(2, 0, 4)]);
        assert_eq!(run.to(p(20, 5), 20), [scrolled(2, 0, 1)]);
    }

    #[test]
    fn the_innermost_scroll_on_the_axis_claims() {
        let inner = Candidate {
            node: 10,
            kind: Kind::Scroll {
                axis: Axis::X,
                coasting: false,
            },
        };
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[inner, VSCROLL]);
        assert_eq!(run.to(p(0, 4), 10), [scrolled(2, 0, 4)]);
        // Motion short of a claim goes to the innermost scroll, which lets
        // go when the outer claims.
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[inner, VSCROLL]);
        assert_eq!(run.to(p(1, 0), 5), [scrolled(10, 1, 0)]);
        assert_eq!(run.to(p(1, 4), 10), [released(10), scrolled(2, 0, 4)]);
        // Diagonally, the innermost of the two.
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[inner, VSCROLL]);
        assert_eq!(run.to(p(4, 4), 10), [scrolled(10, 4, 0)]);
    }

    #[test]
    fn a_coasting_scroll_is_caught_and_owns_the_gesture() {
        let mut run = Run::default();
        assert_eq!(
            run.down(p(0, 0), 0, &[BUTTON, coasting(2)]),
            [scrolled(2, 0, 0)]
        );
        assert_eq!(run.r.deadline(), None);
        assert_eq!(run.to(p(1, 1), 10), [scrolled(2, 0, 1)]);
        assert_eq!(run.tick(1000), []);
        assert_eq!(run.up(p(1, 1), 1000), [released(2)]);
    }

    #[test]
    fn the_innermost_coasting_scroll_is_caught() {
        let mut run = Run::default();
        assert_eq!(
            run.down(p(0, 0), 0, &[VSCROLL, coasting(6), coasting(7)]),
            [scrolled(6, 0, 0)]
        );
    }

    #[test]
    fn a_flick_flings_at_the_finger_speed() {
        let mut run = Run::default();
        run.down(p(0, 100), 0, &[VSCROLL]);
        run.to(p(3, 90), 10);
        run.to(p(6, 80), 20);
        run.to(p(9, 70), 30);
        let events = run.up(p(12, 60), 40);
        assert_eq!(events[0], scrolled(2, 0, -10));
        let Event::Release {
            node: 2,
            velocity: Some([x, y]),
        } = events[1]
        else {
            panic!("{events:?}");
        };
        assert!(x == 0.0 && (y + 1000.0).abs() < 0.01, "{y}");
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn only_the_last_100_ms_measure_a_fling() {
        let flick = |end: u64| {
            let mut run = Run::default();
            run.down(p(0, 100), 0, &[VSCROLL]);
            run.to(p(0, 90), 10);
            run.to(p(0, 80), 20);
            run.to(p(0, 70), 30);
            run.up(p(0, 60), end)
        };
        // 10 px over exactly the window is 100 px/s, just enough.
        assert_eq!(
            flick(130),
            [
                scrolled(2, 0, -10),
                Event::Release {
                    node: 2,
                    velocity: Some([0.0, -100.0])
                }
            ]
        );
        // A millisecond later, no sample is within the window.
        assert_eq!(flick(131), [scrolled(2, 0, -10), released(2)]);
    }

    #[test]
    fn a_slow_lift_does_not_fling() {
        let mut run = Run::default();
        run.down(p(0, 100), 0, &[VSCROLL]);
        run.to(p(0, 96), 100);
        // 2 px in 100 ms is 20 px/s.
        assert_eq!(run.up(p(0, 94), 200), [scrolled(2, 0, -2), released(2)]);
        // 90 px/s is short of 100 px/s.
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL]);
        run.to(p(0, 5), 50);
        assert_eq!(run.up(p(0, 9), 100), [scrolled(2, 0, 4), released(2)]);
    }

    #[test]
    fn a_fling_is_clamped_and_masked() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL]);
        run.to(p(500, 50), 5);
        assert_eq!(
            run.up(p(1000, 100), 10),
            [
                scrolled(2, 0, 50),
                Event::Release {
                    node: 2,
                    velocity: Some([0.0, 4000.0])
                }
            ]
        );
    }

    #[test]
    fn a_drag_ends_with_a_clamped_velocity() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[SWIPE]);
        run.to(p(8, 0), 1);
        let ended = run.up(p(-200, 0), 2);
        assert_eq!(
            ended,
            [Event::Drag {
                node: 3,
                phase: Phase::Ended,
                start: p(0, 0),
                at: p(-200, 0),
                velocity: p(-4000, 0),
            }]
        );
    }

    #[test]
    fn a_tap_on_a_drag_taking_taps_ends_it_and_presses_nothing() {
        let mut run = Run::default();
        assert_eq!(run.down(p(10, 10), 0, &[LEVEL, BUTTON, VSCROLL]), []);
        assert_eq!(run.r.deadline(), None, "a hold would press the button");
        assert_eq!(run.tick(1000), []);
        assert_eq!(
            run.up(p(12, 10), 1100),
            [Event::Drag {
                node: 4,
                phase: Phase::Ended,
                start: p(10, 10),
                at: p(12, 10),
                velocity: Point::ZERO,
            }]
        );
    }

    #[test]
    fn a_drag_taking_taps_still_ends_a_stray_short_of_its_slop() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[LEVEL, BUTTON, VSCROLL]);
        assert_eq!(run.to(p(7, 0), 10), []);
        assert!(matches!(
            run.up(p(7, 0), 20)[..],
            [Event::Drag {
                node: 4,
                phase: Phase::Ended,
                ..
            }]
        ));
    }

    #[test]
    fn a_drag_taking_taps_slides_as_any_drag() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[LEVEL, BUTTON, VSCROLL]);
        let phases: Vec<Phase> = [run.to(p(8, 0), 10), run.up(p(20, 0), 20)]
            .concat()
            .iter()
            .map(|e| match e {
                Event::Drag { phase, .. } => *phase,
                e => panic!("{e:?}"),
            })
            .collect();
        assert_eq!(phases, [Phase::Began, Phase::Moved, Phase::Ended]);
    }

    #[test]
    fn a_scroll_takes_a_finger_from_a_drag_taking_taps() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[LEVEL, BUTTON, VSCROLL]);
        assert_eq!(run.to(p(7, 0), 10), []);
        assert_eq!(run.to(p(7, 5), 20), [scrolled(2, 0, 5)]);
        assert_eq!(run.to(p(40, 5), 30), []);
        assert!(matches!(
            run.up(p(40, 5), 40)[..],
            [Event::Release { node: 2, .. }]
        ));
    }

    #[test]
    fn what_lies_inside_a_drag_taking_taps_is_tapped_as_ever() {
        let mut run = Run::default();
        assert_eq!(run.down(p(0, 0), 0, &[BUTTON, LEVEL]), [pressed(1, true)]);
        assert_eq!(
            run.up(p(0, 0), 10),
            [pressed(1, false), Event::Tap { node: 1 }]
        );
    }

    #[test]
    fn a_canceled_touch_undoes_what_it_did() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON]);
        assert_eq!(
            run.touch(Phase::Canceled, p(0, 0), 10, &[]),
            [pressed(1, false)]
        );
        assert_eq!(run.r.deadline(), None);

        let mut run = Run::default();
        run.down(p(0, 0), 0, &[SWIPE]);
        run.to(p(9, 0), 10);
        assert_eq!(
            run.touch(Phase::Canceled, p(9, 0), 20, &[]),
            [Event::Drag {
                node: 3,
                phase: Phase::Canceled,
                start: p(0, 0),
                at: p(9, 0),
                velocity: Point::ZERO,
            }]
        );

        let mut run = Run::default();
        run.down(p(0, 0), 0, &[VSCROLL]);
        run.to(p(0, 9), 10);
        assert_eq!(run.touch(Phase::Canceled, p(0, 9), 20, &[]), [released(2)]);
    }

    #[test]
    fn cancel_ignores_the_rest_of_the_finger() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON, VSCROLL]);
        let mut events = Vec::new();
        run.r.cancel(&mut |e| events.push(e));
        assert_eq!(events, [pressed(1, false)]);
        assert_eq!(run.to(p(0, 30), 10), []);
        assert_eq!(run.up(p(0, 30), 20), []);
        // The next finger counts.
        assert_eq!(run.down(p(0, 0), 30, &[BUTTON]), [pressed(1, true)]);
    }

    #[test]
    fn other_fingers_are_ignored() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON]);
        let mut events = Vec::new();
        let mut push = |e| events.push(e);
        run.r.touch(
            Touch::new(1, Phase::Began, p(5, 5)),
            ms(5),
            &[VSCROLL],
            &mut push,
        );
        run.r
            .touch(Touch::new(1, Phase::Moved, p(5, 50)), ms(6), &[], &mut push);
        run.r
            .touch(Touch::new(1, Phase::Ended, p(5, 50)), ms(7), &[], &mut push);
        assert_eq!(events, []);
        assert_eq!(
            run.up(p(0, 0), 10),
            [pressed(1, false), Event::Tap { node: 1 }]
        );
    }

    #[test]
    fn moves_and_lifts_without_a_finger_down_do_nothing() {
        let mut run = Run::default();
        assert_eq!(run.to(p(1, 1), 0), []);
        assert_eq!(run.up(p(1, 1), 0), []);
        assert_eq!(run.tick(1000), []);
    }

    #[test]
    fn the_same_finger_down_again_abandons_the_first() {
        let mut run = Run::default();
        run.down(p(0, 0), 0, &[BUTTON]);
        assert_eq!(
            run.down(p(0, 0), 10, &[BUTTON]),
            [pressed(1, false), pressed(1, true)]
        );
        assert_eq!(run.r.deadline(), Some(ms(510)));
    }

    #[test]
    fn track_keeps_four_samples() {
        let mut track = Track::new(p(0, 0), ms(0));
        for i in 1..10 {
            track.push(p(0, i * 10), ms(u64::try_from(i).unwrap() * 10));
        }
        assert_eq!(track.len, 4);
        assert_eq!(track.points[0], p(0, 60));
        let [x, y] = track.velocity().unwrap();
        assert!(x == 0.0 && (y - 1000.0).abs() < 0.01, "{y}");
        assert_eq!(Track::new(p(1, 1), ms(5)).velocity(), None);
    }

    // --- Motion ---

    #[test]
    fn at_rest_is_still() {
        let m = Motion::at_rest(30);
        assert_eq!(m.at(ms(0)), (30, false));
        assert_eq!(m.at(ms(99_999)), (30, false));
        assert_eq!(m.destination(), 30);
        assert!(!m.is_coasting(ms(0)));
    }

    #[test]
    fn dragging_within_bounds_follows_the_finger() {
        let mut m = Motion::at_rest(10);
        m.drag(-5, 100, ms(0));
        assert_eq!(m.at(ms(0)), (15, false));
        m.drag(3, 100, ms(1));
        assert_eq!(m.at(ms(1)), (12, false));
    }

    #[test]
    fn dragging_past_the_ends_moves_half_as_far() {
        let mut m = Motion::at_rest(0);
        m.drag(20, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, -10);
        m.drag(1, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, -10);
        m.drag(1, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, -11);
        let mut m = Motion::at_rest(100);
        m.drag(-20, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, 110);
        // Back within bounds, it follows one to one again.
        m.drag(30, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, 90);
    }

    #[test]
    fn the_rubber_band_inverts() {
        for max in [0, 1, 7, 100] {
            for at in -300..300 {
                assert_eq!(dragged(undragged(at, max), max), at, "{at} {max}");
            }
        }
        assert_eq!(dragged(21, 100), 10);
        assert_eq!(dragged(-121, 100), -110);
        assert_eq!(undragged(-110, 100), -120);
    }

    #[test]
    fn a_drag_starts_from_where_it_is_drawn() {
        let mut m = Motion::at_rest(0);
        m.glide_to(100, 100, ms(0));
        let (now, moving) = m.at(ms(50));
        assert!(moving && now > 0 && now < 100, "{now}");
        m.drag(-1, 100, ms(50));
        assert_eq!(m.at(ms(50)), (now + 1, false));
    }

    #[test]
    fn release_springs_back_within_three_settle_times() {
        let mut m = Motion::at_rest(0);
        m.drag(40, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, -20);
        m.release(None, 100, ms(1000));
        assert_eq!(m.destination(), 0);
        let mut last = -20;
        for t in 1000..1600 {
            let (at, _) = m.at(ms(t));
            assert!(at >= last && at <= 0, "{t}: {at}");
            last = at;
        }
        assert_eq!(m.at(ms(1600)), (0, false));
    }

    #[test]
    fn release_in_bounds_stays_put() {
        let mut m = Motion::at_rest(10);
        m.drag(-5, 100, ms(0));
        m.release(None, 100, ms(10));
        assert_eq!(m.at(ms(10)), (15, false));
        assert_eq!(m.destination(), 15);
    }

    #[test]
    fn a_fling_coasts_to_its_free_stop() {
        let mut m = Motion::at_rest(50);
        m.drag(0, 1000, ms(0));
        // A finger moving up flings the content on toward its end: 1000 px/s
        // coasts 325 px.
        m.release(Some(-1000.0), 1000, ms(0));
        assert_eq!(m.destination(), 375);
        assert!(m.is_coasting(ms(100)));
        let mut last = 50;
        for t in 0..4000 {
            let (at, _) = m.at(ms(t));
            assert!(at >= last && at <= 375, "{t}: {at}");
            last = at;
        }
        assert_eq!(m.at(ms(4000)), (375, false));
        assert!(!m.is_coasting(ms(4000)));
    }

    #[test]
    fn a_fling_stops_within_bounds() {
        let mut m = Motion::at_rest(50);
        m.release(Some(-1000.0), 200, ms(0));
        assert_eq!(m.destination(), 200);
        for t in 0..2000 {
            let (at, _) = m.at(ms(t));
            assert!((50..=210).contains(&at), "{t}: {at}");
        }
        assert_eq!(m.at(ms(2000)), (200, false));

        let mut m = Motion::at_rest(50);
        m.release(Some(4000.0), 200, ms(0));
        assert_eq!(m.destination(), 0);
        assert_eq!(m.at(ms(2000)), (0, false));
    }

    #[test]
    fn a_fling_from_overscroll_comes_back() {
        let mut m = Motion::at_rest(0);
        m.drag(40, 100, ms(0));
        m.release(Some(500.0), 100, ms(0));
        assert_eq!(m.destination(), 0);
        assert_eq!(m.at(ms(2000)), (0, false));
    }

    #[test]
    fn release_ignores_absurd_speeds() {
        let mut m = Motion::at_rest(10);
        m.release(Some(f32::NAN), 100, ms(0));
        assert_eq!(m.at(ms(0)), (10, false));
        m.release(Some(f32::INFINITY), 100, ms(0));
        assert_eq!(m.at(ms(0)), (10, false));
        m.release(Some(-1e9), 1_000_000, ms(0));
        // Clamped to 4000 px/s: 1300 px.
        assert_eq!(m.destination(), 1310);
    }

    #[test]
    fn glide_to_settles_a_short_step_in_one_glide_time() {
        let mut m = Motion::at_rest(0);
        m.glide_to(40, 100, ms(1000));
        assert_eq!(m.at(ms(1000)), (0, true));
        let (at, moving) = m.at(ms(1100));
        assert!(moving && at > 20 && at < 40, "{at}");
        assert_eq!(m.at(ms(1200)), (40, false));
        assert!(!m.is_coasting(ms(1100)));
    }

    #[test]
    fn glide_to_clamps() {
        let mut m = Motion::at_rest(50);
        m.glide_to(500, 100, ms(0));
        assert_eq!(m.destination(), 100);
        m.glide_to(-5, 100, ms(0));
        assert_eq!(m.destination(), 0);
        m.glide_to(30, -10, ms(0));
        assert_eq!(m.destination(), 0);
    }

    #[test]
    fn catch_stops_where_it_is() {
        let mut m = Motion::at_rest(0);
        m.release(Some(-2000.0), 10_000, ms(0));
        let (at, moving) = m.at(ms(100));
        assert!(moving && at > 0);
        m.catch(ms(100));
        assert_eq!(m.at(ms(100)), (at, false));
        assert_eq!(m.at(ms(5000)), (at, false));
        assert_eq!(m.destination(), at);
        // And a drag carries on from there.
        m.drag(-3, 10_000, ms(200));
        assert_eq!(m.at(ms(200)).0, at + 3);
    }

    #[test]
    fn shift_keeps_what_is_shown() {
        let mut m = Motion::at_rest(10);
        m.shift(5);
        assert_eq!(m.at(ms(0)), (15, false));
        assert_eq!(m.destination(), 15);

        let mut m = Motion::at_rest(0);
        m.glide_to(100, 200, ms(0));
        let before = m.at(ms(50)).0;
        m.shift(20);
        assert_eq!(m.at(ms(50)).0, before + 20);
        assert_eq!(m.destination(), 120);

        let mut m = Motion::at_rest(10);
        m.drag(-5, 100, ms(0));
        m.shift(20);
        m.drag(-1, 100, ms(0));
        assert_eq!(m.at(ms(0)).0, 36);
    }
}
