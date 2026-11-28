//! What the line wraps and edit lines measure text with.

use crate::text::{Font, clusters};

/// How wide text is, as the line wraps and edit lines measure it: by
/// cluster.
pub(crate) trait Measure {
    /// The horizontal advance produced by a grapheme cluster.
    #[must_use]
    fn cluster_advance(&self, cluster: &str) -> u32;

    /// The width of `text` laid out on one line.
    #[must_use]
    fn str_width(&self, text: &str) -> u32 {
        clusters(text).map(|c| self.cluster_advance(c)).sum()
    }
}

/// A [`Font`] at one size.
pub(crate) struct Metrics<'f> {
    font: &'f dyn Font,
    size: u32,
}

impl<'f> Metrics<'f> {
    pub(crate) const fn new(font: &'f dyn Font, size: u32) -> Self {
        Self { font, size }
    }
}

impl Measure for Metrics<'_> {
    fn cluster_advance(&self, cluster: &str) -> u32 {
        self.font.advance(cluster, self.size)
    }
}

/// A font for the tests in which every character is 1 wide.
#[cfg(test)]
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CharacterBufferFont;

#[cfg(test)]
impl Measure for CharacterBufferFont {
    fn cluster_advance(&self, cluster: &str) -> u32 {
        cluster.chars().map(|_| 1).sum()
    }
}
