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

/// The grapheme clusters of `text`, in order.
///
/// Text is laid out, wrapped, truncated, and edited a cluster at a time, so
/// a sequence such as an emoji with a skin tone or a flag is never split.
/// These are extended grapheme clusters (UAX #29).
#[must_use]
pub(crate) fn clusters(text: &str) -> impl DoubleEndedIterator<Item = &str> + Clone {
    if text.is_ascii() {
        Clusters::Ascii(text)
    } else {
        Clusters::Unicode(unicode_segmentation::UnicodeSegmentation::graphemes(
            text, true,
        ))
    }
}

/// [`clusters`], ASCII text apart: there every byte is a cluster but a
/// carriage return before a line feed, which joins it (UAX #29 GB3), so the
/// tables need not be searched.
#[derive(Clone)]
enum Clusters<'a> {
    /// What is left of ASCII text.
    Ascii(&'a str),
    Unicode(unicode_segmentation::Graphemes<'a>),
}

impl<'a> Iterator for Clusters<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        match self {
            Self::Ascii(rest) => {
                let len = if rest.starts_with("\r\n") { 2 } else { 1 };
                let (cluster, after) = rest.split_at_checked(len)?;
                *rest = after;
                Some(cluster)
            }
            Self::Unicode(graphemes) => graphemes.next(),
        }
    }
}

impl<'a> DoubleEndedIterator for Clusters<'a> {
    fn next_back(&mut self) -> Option<&'a str> {
        match self {
            Self::Ascii(rest) => {
                let len = if rest.ends_with("\r\n") { 2 } else { 1 };
                let (before, cluster) = rest.split_at_checked(rest.len().checked_sub(len)?)?;
                *rest = before;
                Some(cluster)
            }
            Self::Unicode(graphemes) => graphemes.next_back(),
        }
    }
}

/// The clusters of `text` with their byte offsets, in order.
#[must_use]
pub(crate) fn cluster_indices(
    text: &str,
) -> impl DoubleEndedIterator<Item = (usize, &str)> + Clone {
    let start = text.as_ptr() as usize;
    clusters(text).map(move |cluster| (cluster.as_ptr() as usize - start, cluster))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use unicode_segmentation::UnicodeSegmentation as _;

    /// ASCII text splits as the full segmentation splits it, from either
    /// end and from both at once.
    #[test]
    fn ascii_clusters_match_graphemes() {
        let texts = [
            "",
            "a",
            "ab",
            "\r",
            "\n",
            "\r\n",
            "\n\r",
            "\r\r\n",
            "\r\n\r\n",
            "a\r\nb",
            "a\rb\nc",
            "line one\r\nline two\n",
            "  tab\tand\x07bell\x7f",
            "\r\n\n\r\r",
        ];
        for text in texts {
            let expected: Vec<&str> = text.graphemes(true).collect();
            assert_eq!(
                super::clusters(text).collect::<Vec<_>>(),
                expected,
                "{text:?}"
            );
            let mut backward: Vec<&str> = super::clusters(text).rev().collect();
            backward.reverse();
            assert_eq!(backward, expected, "{text:?} backward");
            for front in 0..=expected.len() {
                let mut both = super::clusters(text);
                let head: Vec<&str> = both.by_ref().take(front).collect();
                let mut tail: Vec<&str> = both.rev().collect();
                tail.reverse();
                assert_eq!([head, tail].concat(), expected, "{text:?} split at {front}");
            }
        }
    }
}
