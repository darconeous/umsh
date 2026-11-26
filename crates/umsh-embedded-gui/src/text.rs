//! What the engine asks of a typeface.
//!
//! The engine breaks text into grapheme clusters, wraps it, and places it;
//! a [`Font`] measures and draws one cluster at a time. The app's typeface
//! implements it, emoji and all.

use embedded_graphics::pixelcolor::Rgb565;

use crate::geometry::{Insets, Point};
use crate::paint::Painter;

/// A typeface, at any size it has.
///
/// Sizes are what the screens ask for; a font that has only some draws the
/// nearest it has, and measures as it draws.
pub trait Font: Sync {
    /// A line's metrics at `size`.
    fn line(&self, size: u32) -> LineMetrics;

    /// How far `cluster` at `size` moves the next one along.
    fn advance(&self, cluster: &str, size: u32) -> u32;

    /// Draws `cluster` at `size` in `color`, the top left of its line at
    /// `at`.
    fn draw(&self, cluster: &str, size: u32, at: Point, color: Rgb565, painter: &mut Painter<'_>);

    /// How far any cluster at `size` may draw outside its cell: left of
    /// where it is drawn, right of its advance, above its line, and below
    /// it. Repainting what changed reaches this far around text; a font
    /// that draws further leaves stale pixels there.
    fn overhang(&self, size: u32) -> Insets {
        let _ = size;
        Insets::ZERO
    }
}

/// How tall a font's lines are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LineMetrics {
    /// From the top of the line to the baseline.
    pub ascent: u32,
    /// From the baseline to the bottom of the glyphs.
    pub descent: u32,
    /// Below the glyphs, before the next line.
    pub gap: u32,
}

impl LineMetrics {
    /// From one line's top to the next's.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.ascent + self.descent + self.gap
    }
}

/// Where each line of wrapped text sits across its node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TextAlign {
    #[default]
    Left,
    Center,
    Right,
}
