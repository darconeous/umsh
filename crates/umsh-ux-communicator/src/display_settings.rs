//! Display settings apart from how they are drawn: what Auto-Lock's
//! choices are called, and the gamma test.
//!
//! The gamma test: a gray square on a field of alternating black and lit
//! rows. Seen from far enough away that its rows blur, the field is half
//! its lit rows' light; turned until the square disappears into it, the
//! square is too. The first field's rows are white. Pressing lights the
//! next field's rows at the square's level, so each field is half the one
//! before: 50%, 25%, and so on down to 0.8% of white, the square naming
//! the panel's gamma at each.

use embedded_graphics::pixelcolor::Rgb565;
use heapless::String;

use crate::model::AUTO_LOCK_CHOICES;

/// What Auto-Lock's choices are called, in the order they are listed.
pub(crate) const AUTO_LOCK_NAMES: [&str; AUTO_LOCK_CHOICES.len()] =
    ["Never", "30 seconds", "1 minute", "2 minutes", "5 minutes"];

/// What Auto-Lock at `seconds` is called: as its choice is, or in whole
/// minutes or seconds when it is none of them.
pub(crate) fn auto_lock_name(seconds: u16) -> String<16> {
    let mut name = String::new();
    if let Some(index) = AUTO_LOCK_CHOICES.iter().position(|&c| c == seconds) {
        _ = name.push_str(AUTO_LOCK_NAMES[index]);
    } else if seconds.is_multiple_of(60) {
        _ = core::fmt::write(&mut name, format_args!("{} minutes", seconds / 60));
    } else {
        _ = core::fmt::write(&mut name, format_args!("{seconds} seconds"));
    }
    name
}

/// Fields, each half the one before.
const FIELDS: u8 = 7;
/// The gamma a field's square starts at.
const START: f32 = 2.2;
/// The brightest a square can be, in six-bit levels.
const TOP: u8 = 63;
/// Which field is shown, its lit rows' level, and the square's.
///
/// Levels are six bits: green's level, red's and blue's the five-bit
/// level below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GammaTest {
    /// From 0, whose field is half of white.
    field: u8,
    /// The square matched on the field before; white on the first.
    pub(crate) rows: u8,
    level: u8,
}

impl GammaTest {
    /// The first field, its square at [`START`].
    #[must_use]
    pub fn new() -> Self {
        Self::on(0, TOP)
    }

    fn on(field: u8, rows: u8) -> Self {
        let level = libm::roundf(f32::from(TOP) * libm::powf(share(field), 1.0 / START));
        Self {
            field,
            rows,
            level: level as u8,
        }
    }

    /// The next field, its rows lit at the square's level and its square
    /// at [`START`]; after the last, the first again.
    #[must_use]
    pub fn next_field(self) -> Self {
        if self.field + 1 < FIELDS {
            Self::on(self.field + 1, self.level)
        } else {
            Self::new()
        }
    }

    /// The square `steps` levels lighter, or darker when negative.
    #[must_use]
    pub fn step(self, steps: i8) -> Self {
        let level = i16::from(self.level) + i16::from(steps);
        Self {
            level: level.clamp(1, i16::from(TOP) - 1) as u8,
            ..self
        }
    }

    /// All the test is, packed: a chart drawn from it changes when this
    /// does.
    pub(crate) fn revision(self) -> u32 {
        u32::from(self.field) << 16 | u32::from(self.rows) << 8 | u32::from(self.level)
    }

    pub(crate) fn color(self) -> Rgb565 {
        gray(self.level)
    }

    /// The gamma under which the square is the field's share of white.
    /// Red and blue, a step behind green half the time, count for what
    /// they add to the square's light.
    fn gamma(self) -> f32 {
        let five = self.level >> 1;
        let red = f32::from((five << 1) | (five >> 4)) / f32::from(TOP);
        let green = f32::from(self.level) / f32::from(TOP);
        let light = 0.2848 * red + 0.7152 * green;
        libm::logf(share(self.field)) / libm::logf(light)
    }

    /// The field's share of white and the square's gamma, as the caption
    /// reads.
    pub(crate) fn caption(self) -> String<16> {
        let mut text = String::new();
        let share = match self.field {
            0 => "50%",
            1 => "25%",
            2 => "12.5%",
            3 => "6.25%",
            4 => "3.1%",
            5 => "1.6%",
            _ => "0.8%",
        };
        _ = core::fmt::write(&mut text, format_args!("{share}  {:.2}", self.gamma()));
        text
    }
}

/// Field `field`'s share of white.
fn share(field: u8) -> f32 {
    libm::powf(0.5, f32::from(field) + 1.0)
}

/// Six-bit `level` as a gray.
pub(crate) fn gray(level: u8) -> Rgb565 {
    Rgb565::new(level >> 1, level, level >> 1)
}

impl Default for GammaTest {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{FIELDS, GammaTest, TOP, auto_lock_name};

    #[test]
    fn auto_lock_is_named_as_its_choice_or_in_whole_units() {
        assert_eq!(auto_lock_name(0), "Never");
        assert_eq!(auto_lock_name(60), "1 minute");
        assert_eq!(auto_lock_name(600), "10 minutes");
        assert_eq!(auto_lock_name(45), "45 seconds");
    }

    #[test]
    fn each_field_starts_near_two_point_two() {
        let mut test = GammaTest::new();
        for _ in 0..FIELDS {
            assert!(
                (test.gamma() - 2.2).abs() < 0.1,
                "{test:?}: {}",
                test.gamma()
            );
            test = test.next_field();
        }
        assert_eq!(test, GammaTest::new());
    }

    #[test]
    fn each_field_is_lit_by_the_square_matched_before() {
        let first = GammaTest::new();
        assert_eq!(first.rows, TOP);
        let matched = first.step(3);
        assert_eq!(matched.next_field().rows, matched.level);
    }

    #[test]
    fn lighter_squares_stand_for_steeper_gammas() {
        let test = GammaTest::new();
        assert!(test.step(1).gamma() > test.gamma());
        assert!(test.step(-1).gamma() < test.gamma());
    }

    #[test]
    fn a_square_stays_short_of_black_and_white() {
        assert_eq!(GammaTest::new().step(i8::MAX).level, 62);
        assert_eq!(GammaTest::new().step(i8::MIN).level, 1);
    }
}
