//! Animation tracks: a node in an animated subtree moving from where it was
//! drawn to where it is laid out, and its colors and opacity with it. Where
//! its parent animates too, where it is is relative to its parent.
//!
//! The curves are Buoyant's (`Curve::factor`), and a track retargeted while
//! it runs keeps its end time, as Buoyant's `Animate` does.

use core::time::Duration;

use embedded_graphics::pixelcolor::{Rgb565, RgbColor};

use crate::geometry::{Point, Rect, Size};
use crate::node::Motion;

/// What of a node animates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pose {
    pub rect: Rect,
    pub fill: Option<Rgb565>,
    pub border: Option<Rgb565>,
    /// Its own text or mask color, where it has one.
    pub color: Option<Rgb565>,
    pub opacity: u8,
}

impl Pose {
    /// Between `from` and `to`, `amount` of the way (0 to 255). A color
    /// that appears or goes changes at once.
    pub(crate) fn between(from: &Self, to: &Self, amount: u8) -> Self {
        if amount == 255 {
            return *to;
        }
        let color = |a: Option<Rgb565>, b: Option<Rgb565>| match (a, b) {
            (Some(a), Some(b)) => Some(lerp_rgb565(a, b, amount)),
            (_, b) => b,
        };
        let lerp = |a: i32, b: i32| a + (b - a) * i32::from(amount) / 255;
        let lerp_u = |a: u32, b: u32| {
            // Lengths fit i32 on any screen.
            lerp(a as i32, b as i32).max(0) as u32
        };
        Self {
            rect: Rect::new(
                Point::new(
                    lerp(from.rect.origin.x, to.rect.origin.x),
                    lerp(from.rect.origin.y, to.rect.origin.y),
                ),
                Size::new(
                    lerp_u(from.rect.size.width, to.rect.size.width),
                    lerp_u(from.rect.size.height, to.rect.size.height),
                ),
            ),
            fill: color(from.fill, to.fill),
            border: color(from.border, to.border),
            color: color(from.color, to.color),
            opacity: lerp_u8(from.opacity, to.opacity, amount),
        }
    }
}

/// A node's motion toward its pose as laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Track {
    pub from: Pose,
    pub to: Pose,
    pub start: Duration,
    pub motion: Motion,
}

impl Track {
    /// Still, at `pose`.
    pub(crate) const fn at_rest(pose: Pose, now: Duration, motion: Motion) -> Self {
        Self {
            from: pose,
            to: pose,
            start: now,
            motion,
        }
    }

    fn end(&self) -> Duration {
        self.start + self.motion.duration
    }

    /// How far along it is at `now`, 0 to 255.
    fn amount(&self, now: Duration) -> u8 {
        if now >= self.end() || self.motion.duration.is_zero() {
            return 255;
        }
        let elapsed = now.saturating_sub(self.start);
        self.motion.curve.factor(elapsed, self.motion.duration)
    }

    /// Where it is drawn at `now`, and whether it still moves.
    pub(crate) fn at(&self, now: Duration) -> (Pose, bool) {
        if self.from == self.to {
            return (self.to, false);
        }
        let amount = self.amount(now);
        (Pose::between(&self.from, &self.to, amount), amount < 255)
    }

    /// Heads for `to` from where it is at `now`: while moving, by the time
    /// it had left; from rest within a parent that moves (`along`), by the
    /// time the parent has left; else over `motion`.
    pub(crate) fn retarget(
        &mut self,
        to: Pose,
        now: Duration,
        motion: Motion,
        along: Option<&Self>,
    ) {
        if to == self.to {
            return;
        }
        let (here, moving) = self.at(now);
        let left = |track: &Self| Motion {
            duration: track.end().saturating_sub(now),
            curve: track.motion.curve,
        };
        let motion = if moving {
            left(self)
        } else {
            along.filter(|t| t.at(now).1).map_or(motion, left)
        };
        *self = Self {
            from: here,
            to,
            start: now,
            motion,
        };
    }

    /// When it next needs a frame: `None` once it has arrived.
    pub(crate) fn deadline(&self, now: Duration) -> Option<Duration> {
        self.at(now).1.then_some(now)
    }
}

// `lerp_u8`, `lerp_rgb565` and `lerp_channel` are derived from Buoyant
// (https://github.com/riley-williams/buoyant), Copyright (c) 2024 Riley
// Williams and Buoyant contributors, MIT OR Apache-2.0; see
// LICENSE-BUOYANT.

/// Between `from` and `to`, `amount` of the way (0 to 255), rounded down.
fn lerp_u8(from: u8, to: u8, amount: u8) -> u8 {
    (((u16::from(amount) * u16::from(to)) + (u16::from(255 - amount) * u16::from(from))) / 255)
        as u8
}

/// Between `from` and `to`, `amount` of the way (0 to 255), each channel
/// on its own.
pub(crate) fn lerp_rgb565(from: Rgb565, to: Rgb565, amount: u8) -> Rgb565 {
    if amount == 255 {
        return to;
    }
    let t_fixed = i16::from(amount);

    let r = lerp_channel(from.r(), to.r(), t_fixed);
    let g = lerp_channel(from.g(), to.g(), t_fixed);
    let b = lerp_channel(from.b(), to.b(), t_fixed);
    Rgb565::new(r, g, b)
}

/// Interpolate between two colors, using an i16 between 0 and 256
#[inline]
#[allow(clippy::cast_sign_loss)]
fn lerp_channel(a: u8, b: u8, t: i16) -> u8 {
    (i16::from(a).saturating_add(
        ((i16::from(b).wrapping_sub(i16::from(a))).wrapping_mul(t) as u16 >> 8) as i16,
    )) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Curve;

    fn pose(x: i32) -> Pose {
        Pose {
            rect: Rect::new(Point::new(x, 0), Size::new(10, 10)),
            fill: None,
            border: None,
            color: None,
            opacity: 255,
        }
    }

    const LINEAR: Motion = Motion {
        duration: Duration::from_millis(100),
        curve: Curve::Linear,
    };

    #[test]
    fn moves_and_arrives() {
        let mut track = Track::at_rest(pose(0), Duration::ZERO, LINEAR);
        track.retarget(pose(100), Duration::ZERO, LINEAR, None);
        let (mid, moving) = track.at(Duration::from_millis(50));
        assert!(moving);
        assert_eq!(mid.rect.origin.x, 49);
        let (end, moving) = track.at(Duration::from_millis(100));
        assert!(!moving);
        assert_eq!(end, pose(100));
    }

    #[test]
    fn retarget_keeps_end_time() {
        let mut track = Track::at_rest(pose(0), Duration::ZERO, LINEAR);
        track.retarget(pose(100), Duration::ZERO, LINEAR, None);
        track.retarget(pose(200), Duration::from_millis(50), LINEAR, None);
        assert_eq!(track.end(), Duration::from_millis(100));
        assert_eq!(track.at(Duration::from_millis(100)).0, pose(200));
    }

    #[test]
    fn retarget_from_rest_keeps_a_moving_parents_end_time() {
        let mut parent = Track::at_rest(pose(0), Duration::ZERO, LINEAR);
        parent.retarget(pose(100), Duration::ZERO, LINEAR, None);
        let mut child = Track::at_rest(pose(0), Duration::from_millis(40), LINEAR);
        child.retarget(pose(30), Duration::from_millis(60), LINEAR, Some(&parent));
        assert_eq!(child.end(), parent.end());
        // A parent at rest leaves it its own time.
        let mut child = Track::at_rest(pose(0), Duration::from_millis(140), LINEAR);
        child.retarget(pose(30), Duration::from_millis(150), LINEAR, Some(&parent));
        assert_eq!(child.end(), Duration::from_millis(250));
    }
}
