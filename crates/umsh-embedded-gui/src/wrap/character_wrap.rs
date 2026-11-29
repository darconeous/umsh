// Derived from Buoyant (https://github.com/riley-williams/buoyant),
// Copyright (c) 2024 Riley Williams and Buoyant contributors, MIT OR
// Apache-2.0; see LICENSE-BUOYANT.

use crate::measure::Measure;
use crate::text::cluster_indices;

use super::{ProposedDimension, WrappedLine};

/// Breaks lines at maximum width, ignoring word boundaries
///
/// Example:
///
/// "Build a bunch of buoyant boats"
///
/// Breaking at 7 characters wide will produce:
///
/// "Build a"
/// " bunch "
/// "of buoy"
/// "ant boa"
/// "ts"
#[derive(Debug, Clone)]
pub struct CharacterWrap<'a, F> {
    remaining: &'a str,
    available_width: ProposedDimension,
    font: &'a F,
}

impl<'a, F: Measure> CharacterWrap<'a, F> {
    /// The lines of `text` in `available_width`, measured by `font`.
    pub fn new(text: &'a str, available_width: impl Into<ProposedDimension>, font: &'a F) -> Self {
        Self {
            remaining: text,
            available_width: available_width.into(),
            font,
        }
    }

    /// A line of `content`, `width` wide.
    fn make_wrapped_line(&self, content: &'a str, width: u32) -> WrappedLine<'a> {
        WrappedLine { content, width }
    }
}

impl<'a, F: Measure + 'a> Iterator for CharacterWrap<'a, F> {
    type Item = WrappedLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Return as many clusters as fit within available width, always at least one (or exit)
        let mut remaining_iter = cluster_indices(self.remaining);
        let (mut split_pos, mut cluster) = remaining_iter.next()?;

        let mut width = self.font.cluster_advance(cluster);

        loop {
            // Newlines always break the line
            if is_newline(cluster) {
                let (line, rest) = self.remaining.split_at(split_pos);
                // Skip the newline itself
                self.remaining = &rest[cluster.len()..];

                return Some(self.make_wrapped_line(line, width));
            }

            if let Some((idx, next)) = remaining_iter.next() {
                let new_width = width + self.font.cluster_advance(next);
                cluster = next;
                split_pos = idx;
                if ProposedDimension::Exact(new_width) > self.available_width {
                    break;
                }
                width = new_width;
            } else {
                split_pos = self.remaining.len();
                break;
            }
        }

        // If the next cluster is a newline, consume it as well because we
        // are naturally breaking here. However if this is the last cluster,
        // We should still output one more empty line
        if is_newline(cluster) && split_pos + cluster.len() != self.remaining.len() {
            let (line, rest) = self.remaining.split_at(split_pos);
            // Skip the newline itself
            self.remaining = &rest[cluster.len()..];

            return Some(self.make_wrapped_line(line, width));
        }

        let (result, rest) = self.remaining.split_at(split_pos);
        self.remaining = rest;
        Some(self.make_wrapped_line(result, width))
    }
}

/// A line break: `\n`, or `\r\n` taken as one cluster.
pub(super) fn is_newline(cluster: &str) -> bool {
    cluster.ends_with('\n')
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::CharacterWrap;
    use crate::measure::{CharacterBufferFont, Measure};
    use crate::wrap::ProposedDimension;
    use std::vec;
    use std::vec::Vec;

    static FONT: CharacterBufferFont = CharacterBufferFont;

    #[test]
    fn single_word() {
        let metrics = &FONT;
        let wrap = CharacterWrap::new("hello", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<&str>>(),
            vec!["hello"]
        );
    }

    #[test]
    fn clusters_are_never_split() {
        // Each cluster is two characters wide in this font.
        let metrics = &FONT;
        let wrap = CharacterWrap::new("🇫🇷🇬🇧👍🏽", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<&str>>(),
            vec!["🇫🇷🇬🇧", "👍🏽"]
        );
    }

    #[test]
    fn breaks_anywhere_not_at_space() {
        let metrics = &FONT;
        // "hello world" is 11 chars -> width 11
        // @typos-ignore
        // available_width = 10 -> should break after 10 bytes: "hello worl", "d"
        let wrap = CharacterWrap::new("hello world", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<&str>>(),
            // @typos-ignore
            vec!["hello worl", "d"]
        );
    }

    #[test]
    fn partial_words_are_wrapped_2() {
        let metrics = &FONT;
        let wrap = CharacterWrap::new("hello world", 2, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["he", "ll", "o ", "wo", "rl", "d"]
        );
    }

    #[test]
    fn newlines_are_respected() {
        let metrics = &FONT;
        let wrap = CharacterWrap::new("hello\nworld", 3, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            // @typos-ignore
            vec!["hel", "lo", "wor", "ld"]
        );
    }

    #[test]
    fn compact_and_infinite_do_not_wrap_unless_newline() {
        let metrics = &FONT;
        let wrap = CharacterWrap::new("hello world", ProposedDimension::Compact, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello world"]
        );

        let wrap = CharacterWrap::new("hello\nworld", ProposedDimension::Compact, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "world"]
        );

        let wrap = CharacterWrap::new("hello world", ProposedDimension::Infinite, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello world"]
        );
    }

    // Optional: variable-width font test (keeps behavior when advance != 1)
    struct VariableWidthFont;

    impl Measure for VariableWidthFont {
        fn cluster_advance(&self, cluster: &str) -> u32 {
            cluster
                .chars()
                .map(|character| {
                    if character.is_whitespace() {
                        2
                    } else if character.is_ascii_digit() {
                        character.to_digit(10).unwrap_or(1)
                    } else {
                        1
                    }
                })
                .sum()
        }
    }

    #[test]
    fn variable_width_respected() {
        let metrics = &VariableWidthFont;
        // digits have widths equal to their value, spaces width 2.
        // -----
        // 1  22
        //   333
        //
        // 4444
        //
        // 55555
        //
        // 666666
        let wrap = CharacterWrap::new("1 2 3 4 5 6", 5, metrics);
        // We ensure it breaks according to the accumulated widths (exact expected values may differ
        // depending on how you count digits); test kept simple to show behavior composes with metric.
        let parts = wrap.map(|l| l.content).collect::<Vec<_>>();
        assert_eq!(parts, vec!["1 2", " 3", " ", "4", " ", "5", " ", "6"]);
    }

    #[test]
    fn zero_sized_offer() {
        // The behavior of newlines in zero-width offers should be the same as with 1-width offers
        let metrics = &FONT;
        let wrap_0 = CharacterWrap::new("he\nllo", 0, metrics);
        assert_eq!(
            wrap_0.map(|l| l.content).collect::<Vec<_>>(),
            vec!["h", "e", "l", "l", "o"]
        );
        let wrap_1 = CharacterWrap::new("he\nllo", 1, metrics);
        assert_eq!(
            wrap_1.map(|l| l.content).collect::<Vec<_>>(),
            vec!["h", "e", "l", "l", "o"]
        );
    }

    #[test]
    fn natural_breaks_consume_explicit_newlines() {
        // When breaking naturally before a newline, it should not produce an extra line,
        // except for a trailing newline
        let metrics = &FONT;
        let wrap = CharacterWrap::new("1\n\n3\n", 1, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["1", "", "3", ""]
        );
    }

    #[test]
    fn unicode_wraps_correctly() {
        let metrics = &FONT;
        let wrap = CharacterWrap::new("rº🦀_🦀 🦀\nyº ºº\t🦀", 4, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["rº🦀_", "🦀 🦀", "yº º", "º\t🦀"]
        );
    }
}
