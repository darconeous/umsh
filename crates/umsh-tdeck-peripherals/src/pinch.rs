//! Two fingers on the panel, spreading or closing: zoom steps.
//!
//! A map zooms by whole levels, so a pinch counts levels too: one each
//! time the fingers' spread grows or shrinks by [`STEP`] from where the
//! last step left it, with a margin so a spread held near a threshold does
//! not step back and forth.

use crate::gt911::{Contact, Point};

/// The spread's growth that zooms in a level, as a ratio of distances.
pub const STEP: f32 = 1.6;
/// How far past a level's spread the fingers go before it steps, as a
/// ratio of [`STEP`]'s: a little more than halfway, either way.
const MARGIN: f32 = 0.6;
/// The narrowest spread a pinch measures: two fingers closer than this
/// would step at a twitch, so they count as this far apart.
pub const MIN_SPREAD: f32 = 32.0;
/// The most levels one pinch steps, either way.
const MAX_LEVEL: i8 = 8;

/// A pinch in progress.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pinch {
    /// The controller's IDs for its two fingers.
    ids: [u8; 2],
    /// The squared spread it started from.
    start: f32,
    /// Levels stepped so far, in positive.
    level: i8,
}

impl Pinch {
    /// A pinch starting with fingers `a` and `b`.
    #[must_use]
    pub fn new(a: Contact, b: Contact) -> Self {
        Pinch {
            ids: [a.id, b.id],
            start: spread(a.at, b.at).max(MIN_SPREAD * MIN_SPREAD),
            level: 0,
        }
    }

    /// Two fingers reported at `a` and `b`: the levels to zoom since the
    /// last call, in positive. `None` when they are not the two it began
    /// with: one of them lifted with a third finger down.
    pub fn update(&mut self, a: Contact, b: Contact) -> Option<i8> {
        if [a.id, b.id] != self.ids && [b.id, a.id] != self.ids {
            return None;
        }
        let now = spread(a.at, b.at).max(MIN_SPREAD * MIN_SPREAD);
        let step = STEP * STEP;
        let margin = powf(step, MARGIN);
        let was = self.level;
        while self.level < MAX_LEVEL && now >= self.start * powi(step, self.level) * margin {
            self.level += 1;
        }
        while self.level > -MAX_LEVEL && now <= self.start * powi(step, self.level) / margin {
            self.level -= 1;
        }
        Some(self.level - was)
    }

    /// Midway between `a` and `b`: where the pinch zooms about.
    #[must_use]
    pub const fn middle(a: Point, b: Point) -> Point {
        Point {
            x: (a.x + b.x) / 2,
            y: (a.y + b.y) / 2,
        }
    }
}

/// The squared distance between `a` and `b`.
fn spread(a: Point, b: Point) -> f32 {
    let dx = f32::from(a.x) - f32::from(b.x);
    let dy = f32::from(a.y) - f32::from(b.y);
    dx * dx + dy * dy
}

/// `base` to the whole power `n`.
fn powi(base: f32, n: i8) -> f32 {
    let mut out = 1.0;
    for _ in 0..n.unsigned_abs() {
        out *= base;
    }
    if n < 0 { 1.0 / out } else { out }
}

/// `base` to the power `e`, for `e` in (0, 1): `MARGIN` is fixed, so only
/// the one value is ever asked for, and it needs no floating-point library.
fn powf(base: f32, e: f32) -> f32 {
    debug_assert!((e - MARGIN).abs() < f32::EPSILON);
    // base^0.6 = (base^3)^(1/5): Newton's method on x^5 = base^3.
    let target = base * base * base;
    let mut x = base;
    for _ in 0..12 {
        let x4 = x * x * x * x;
        x -= (x4 * x - target) / (5.0 * x4);
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(x: u16, y: u16) -> Contact {
        c(0, x, y)
    }

    fn q(x: u16, y: u16) -> Contact {
        c(1, x, y)
    }

    fn c(id: u8, x: u16, y: u16) -> Contact {
        Contact {
            id,
            at: Point { x, y },
        }
    }

    #[test]
    fn the_margin_is_a_little_more_than_halfway() {
        let m = powf(STEP * STEP, MARGIN);
        // (1.6^2)^0.6 = 1.6^1.2
        assert!((m - 1.758_2).abs() < 0.001, "{m}");
    }

    #[test]
    fn spreading_by_a_step_and_a_bit_zooms_in_a_level() {
        let mut pinch = Pinch::new(p(100, 120), q(200, 120));
        // 1.25× is short of the margin: nothing.
        assert_eq!(pinch.update(p(88, 120), q(213, 120)), Some(0));
        // 1.4× (past 1.6^0.6 ≈ 1.33): one level.
        assert_eq!(pinch.update(p(80, 120), q(220, 120)), Some(1));
        // Held there, or eased back a little: no more, and none back.
        assert_eq!(pinch.update(p(80, 120), q(220, 120)), Some(0));
        assert_eq!(pinch.update(p(85, 120), q(215, 120)), Some(0));
        // Out to 3×: past 1.6 × 1.33 ≈ 2.1, short of 1.6² × 1.33 ≈ 3.4:
        // the second level only.
        assert_eq!(pinch.update(p(0, 120), q(300, 120)), Some(1));
    }

    #[test]
    fn closing_zooms_out_and_a_jump_steps_several_levels() {
        let mut pinch = Pinch::new(p(10, 120), q(310, 120));
        assert_eq!(pinch.update(p(110, 120), q(210, 120)), Some(-2));
        // Reported in either order.
        assert_eq!(pinch.update(q(310, 120), p(10, 120)), Some(2));
    }

    #[test]
    fn fingers_starting_close_together_are_measured_from_the_narrowest_spread() {
        let mut pinch = Pinch::new(p(150, 120), q(155, 120));
        // 5 px to 20 px is four times, but both under the narrowest spread:
        // nothing, either way.
        assert_eq!(pinch.update(p(140, 120), q(160, 120)), Some(0));
        assert_eq!(pinch.update(p(130, 120), q(180, 120)), Some(1));
    }

    #[test]
    fn another_pair_of_fingers_is_not_this_pinch() {
        let mut pinch = Pinch::new(p(100, 120), q(140, 120));
        // The first lifted with a third down: the third and the second are
        // reported, far apart, and step nothing.
        assert_eq!(pinch.update(q(140, 120), c(2, 300, 20)), None);
    }

    #[test]
    fn the_middle_is_between_the_fingers() {
        assert_eq!(
            Pinch::middle(Point { x: 10, y: 20 }, Point { x: 30, y: 60 }),
            Point { x: 20, y: 40 }
        );
    }
}
