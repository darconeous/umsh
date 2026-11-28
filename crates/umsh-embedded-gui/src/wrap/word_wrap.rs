// Derived from Buoyant (https://github.com/riley-williams/buoyant),
// Copyright (c) 2024 Riley Williams and Buoyant contributors, MIT OR
// Apache-2.0; see LICENSE-BUOYANT.

use crate::measure::Measure;
use crate::text::cluster_indices;

use super::{ProposedDimension, WrappedLine};

/// Text broken into lines at the last space that fits, and within a word
/// only where no space does.
#[derive(Debug, Clone)]
pub struct WordWrap<'a, F> {
    remaining: &'a str,
    overflow: &'a str,
    available_width: ProposedDimension,
    font: &'a F,
}

impl<'a, F: Measure> WordWrap<'a, F> {
    /// The lines of `text` in `available_width`, measured by `font`.
    pub fn new(text: &'a str, available_width: impl Into<ProposedDimension>, font: &'a F) -> Self {
        Self {
            remaining: text,
            overflow: "",
            available_width: available_width.into(),
            font,
        }
    }

    /// Calculate width for a line when we don't already have it from iteration.
    fn calculate_width(&self, text: &str) -> u32 {
        self.font.str_width(text)
    }

    /// A line of `content`, `width` wide.
    fn make_wrapped_line(&self, content: &'a str, width: u32) -> WrappedLine<'a> {
        WrappedLine { content, width }
    }

    /// Helper function to find force split position, returns `(split_pos, width_up_to_split)`
    fn find_split_pos(&self, text: &str) -> Option<(usize, u32)> {
        let mut width = 0;
        for (pos, cluster) in cluster_indices(text) {
            let char_width = self.font.cluster_advance(cluster);
            if ProposedDimension::Exact(width + char_width) > self.available_width {
                return Some((if pos > 0 { pos } else { cluster.len() }, width));
            }
            width += char_width;
        }
        None
    }
}

impl<'a, F: Measure + 'a> Iterator for WordWrap<'a, F> {
    type Item = WrappedLine<'a>;

    #[allow(clippy::too_many_lines)]
    fn next(&mut self) -> Option<Self::Item> {
        // Handle overflow first
        if !self.overflow.is_empty() {
            // Check if overflow needs to be split further
            if let Some((split_pos, width)) = self.find_split_pos(self.overflow) {
                let (result, rest) = self.overflow.split_at(split_pos);
                self.overflow = rest;
                return Some(self.make_wrapped_line(result, width));
            }
            let result = self.overflow;
            self.overflow = "";
            let width = self.calculate_width(result);
            return Some(self.make_wrapped_line(result, width));
        }

        // Return None if no more text
        if self.remaining.is_empty() {
            return None;
        }

        let mut width = 0;
        let mut last_space: Option<(usize, u32)> = None;

        // Single pass through the string to find split points
        for (pos, cluster) in cluster_indices(self.remaining) {
            // Check for newline first
            if super::character_wrap::is_newline(cluster) {
                let (line, rest) = self.remaining.split_at(pos);
                self.remaining = &rest[cluster.len()..];

                // Handle empty lines and spaces after newlines
                if line.is_empty() {
                    return Some(self.make_wrapped_line(line, 0));
                }

                // Check if the line before newline needs force-splitting
                if let Some((split_pos, width_before_split)) = self.find_split_pos(line) {
                    let (result, rest) = line.split_at(split_pos);
                    self.overflow = rest;
                    return Some(self.make_wrapped_line(result, width_before_split));
                }

                let line = line.trim_end();
                // Use width tracked up to the newline, then recalculate after trim
                let line_width = self.calculate_width(line);
                return Some(self.make_wrapped_line(line, line_width));
            }

            let char_width = self.font.cluster_advance(cluster);

            if cluster.chars().all(char::is_whitespace) {
                last_space = Some((pos, width));
            }

            width += char_width;

            // Check for force split
            if ProposedDimension::Exact(width) > self.available_width {
                if let Some((space_pos, _width_at_space)) = last_space {
                    // Split at last space
                    let (result, rest) = self.remaining.split_at(space_pos);
                    self.remaining = rest.trim_start();
                    let result = result.trim_end();
                    // Use width we tracked up to the space, then recalculate after trim
                    // (trim_end may remove characters so we need to recalculate)
                    let result_width = self.calculate_width(result);
                    return Some(self.make_wrapped_line(result, result_width));
                }
                // Force split the word
                let split_pos = if pos > 0 {
                    pos
                } else {
                    let Some(p) = cluster_indices(self.remaining).nth(1) else {
                        let last_char = self.remaining;
                        self.remaining = "";
                        let char_width = self.calculate_width(last_char);
                        return Some(self.make_wrapped_line(last_char, char_width));
                    };
                    p.0
                };
                let (result, rest) = self.remaining.split_at(split_pos);
                self.remaining = rest;
                // width - char_width is the width up to (but not including) the current char
                let result_width = width - char_width;
                return Some(self.make_wrapped_line(result, result_width));
            }
        }

        // Handle whitespace-only remaining text
        if self.remaining.chars().all(char::is_whitespace) {
            let mut end = self.remaining.len();
            let mut width = 0;
            for (pos, cluster) in cluster_indices(self.remaining) {
                let char_width = self.font.cluster_advance(cluster);
                if ProposedDimension::Exact(width + char_width) > self.available_width {
                    end = pos;
                    break;
                }
                width += char_width;
            }
            let result = &self.remaining[..end];
            self.remaining = "";
            return Some(self.make_wrapped_line(result, width));
        }

        // No wrap needed - return all remaining text
        let result = self.remaining.trim_end(); // FIXME: Is this right?
        self.remaining = "";
        // Use the width we've been tracking
        Some(self.make_wrapped_line(result, width))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use crate::measure::{CharacterBufferFont, Measure};
    use crate::wrap::ProposedDimension;
    use core::cell::RefCell;
    use std::vec;
    use std::vec::Vec;
    // a basic font for which all characters are 1 unit wide
    static FONT: CharacterBufferFont = CharacterBufferFont;

    #[test]
    fn empty_text() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<&str>>(),
            Vec::<&str>::new()
        );
    }

    #[ignore = "Not sure how much I care about this behavior"]
    #[test]
    fn only_whitespace_lines_are_retained_up_to_wrapping_width() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new(" ", 5, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec![" "]);
        let wrap = super::WordWrap::new("    ", 5, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["    "]);
        let wrap = super::WordWrap::new("     ", 5, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["     "]);
        let wrap = super::WordWrap::new("      ", 5, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["     "]);
        let wrap = super::WordWrap::new("       ", 5, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["     "]);
    }

    #[ignore = "Not sure how much I care about this behavior"]
    #[test]
    fn only_whitespace_lines_are_retained_up_to_wrapping_width_after_newline() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\n ", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", " "]
        );
        let wrap = super::WordWrap::new("hello\n    ", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "    "]
        );
        let wrap = super::WordWrap::new("hello\n     ", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "     "]
        );
        let wrap = super::WordWrap::new("hello\n      ", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "     "]
        );
        let wrap = super::WordWrap::new("hello\n       ", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "     "]
        );
    }

    #[test]
    fn single_word() {
        let metrics = &FONT;

        let wrap = super::WordWrap::new("hello", 10, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["hello"]);
    }

    #[test]
    fn multiple_words_fit() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", 11, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello world"]
        );
    }

    #[test]
    fn multiple_words_wrap() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "world"]
        );
    }

    #[test]
    fn leading_whitespace_is_retained() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("  hello", 10, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["  hello"]);
    }

    #[test]
    fn trailing_whitespace_is_dropped_even_when_it_fits() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello  ", 10, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["hello"]);
    }

    #[test]
    fn trailing_whitespace_is_dropped_instead_of_wrapped() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello  ", 6, metrics);
        assert_eq!(wrap.map(|l| l.content).collect::<Vec<_>>(), vec!["hello"]);
    }

    #[test]
    fn multiple_whitespace_is_dropped_when_wrapped() {
        let metrics = &FONT;
        (5..=12).for_each(|available_width| {
            let wrap = super::WordWrap::new("hello   world", available_width, metrics);
            assert_eq!(
                wrap.map(|l| l.content).collect::<Vec<_>>(),
                vec!["hello", "world"]
            );
        });
    }

    #[test]
    fn partial_words_are_wrapped_1() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", 1, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["h", "e", "l", "l", "o", "w", "o", "r", "l", "d"]
        );
    }

    #[test]
    fn partial_words_are_wrapped_2() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", 2, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            // @typos-ignore
            vec!["he", "ll", "o", "wo", "rl", "d"]
        );
    }

    #[test]
    fn partial_words_are_wrapped_3() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", 3, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            // @typos-ignore
            vec!["hel", "lo", "wor", "ld"]
        );
    }

    #[test]
    fn newlines_are_always_wrapped() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\nworld", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "world"]
        );
    }

    #[test]
    fn multiple_consecutive_newlines_produce_empty_lines() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\n\nworld", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "", "world"]
        );
    }

    #[test]
    fn spaces_after_newlines_are_retained() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello \n world", 10, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", " world"]
        );
    }

    #[test]
    fn newlines_on_wrap_boundary_do_not_produce_empty_lines() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\nworld", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "world"]
        );
    }

    #[test]
    fn newlines_wrap_after_forced_overflow() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\nworld", 4, metrics);
        // @typos-ignore
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            // @typos-ignore
            vec!["hell", "o", "worl", "d"]
        );
    }

    #[test]
    fn unicode_wraps_correctly() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("mº🦀º🦀 🦀ºº ºº 🦀", 4, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["mº🦀º", "🦀", "🦀ºº", "ºº 🦀"]
        );
    }

    /// Characters are 1 unit, whitespace is 2 units, and digits are the width of the digit value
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
    fn variable_width_wrapping() {
        let metrics = &VariableWidthFont;
        let wrap = super::WordWrap::new("1 2 3 4 5 6", 5, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["1 2", "3", "4", "5", "6"]
        );
    }

    #[test]
    fn compact_width_offer_never_wraps() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", ProposedDimension::Compact, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello world"]
        );
    }

    #[test]
    fn infinite_width_offer_never_wraps() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", ProposedDimension::Infinite, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello world"]
        );
    }

    #[test]
    fn compact_width_offer_only_wraps_explicit_newlines() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\nworld", ProposedDimension::Compact, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "world"]
        );
    }

    #[test]
    fn infinite_width_offer_only_wraps_explicit_newlines() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello\nworld", ProposedDimension::Infinite, metrics);
        assert_eq!(
            wrap.map(|l| l.content).collect::<Vec<_>>(),
            vec!["hello", "world"]
        );
    }

    #[test]
    fn width_is_calculated_correctly() {
        let metrics = &FONT;
        let wrap = super::WordWrap::new("hello world", 10, metrics);
        let lines: Vec<_> = wrap.collect();
        assert_eq!(lines[0].width, 5);
        assert_eq!(lines[1].width, 5);
    }

    #[test]
    fn width_is_calculated_with_variable_width() {
        let metrics = &VariableWidthFont;
        let wrap = super::WordWrap::new("1 2 3 4 5 6", 5, metrics);
        let lines: Vec<_> = wrap.collect();
        assert_eq!(lines[0].width, 5); // "1 2" = 1 + 2 + 2 = 5
        assert_eq!(lines[1].width, 3); // "3" = 3
        assert_eq!(lines[2].width, 4); // "4" = 4
        assert_eq!(lines[3].width, 5); // "5" = 5
        assert_eq!(lines[4].width, 6); // "6" = 6
    }

    struct TraceMetrics<'a, F> {
        advance_calls: &'a RefCell<u32>,
        inner: F,
    }

    impl<F: Measure> Measure for TraceMetrics<'_, F> {
        fn cluster_advance(&self, cluster: &str) -> u32 {
            *self.advance_calls.borrow_mut() += 1;
            self.inner.cluster_advance(cluster)
        }
    }

    #[test]
    fn advance_calls_in_iter() {
        let advance_calls = RefCell::new(0);

        let traced_font_metrics = TraceMetrics {
            advance_calls: &advance_calls,
            inner: FONT,
        };

        let wrap = super::WordWrap::new("aaaaa\nbbbbb\nccccc", 5, &traced_font_metrics);

        let _: Vec<_> = wrap.collect();
        let advance_calls = *advance_calls.borrow();
        // This value is arbitrary, will be > total chars (15)
        // Evaluate failures for changes in performance
        assert_eq!(advance_calls, 35);
    }
}
