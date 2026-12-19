//! Grapheme-cluster boundaries for UMSH text.
//!
//! An emoji can be several code points: 👍🏽 is a thumbs up and a skin tone,
//! 🇫🇷 is two regional indicators, and 👨‍👩‍👧 is five code points joined by
//! zero-width joiners. Text that is shortened to fit a byte limit, or that
//! gives up its first character for an avatar or a reaction, is cut between
//! extended grapheme clusters (UAX #29), so none of these is ever split.
//!
//! Message fragmentation is not shortening: it splits a body at byte
//! boundaries, and its reassembly restores the text.

#![no_std]

// Run the embedded implementation in this crate's tests alongside the
// upstream reference. The only cursor edits are in tools/checked-slices.patch.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
#[allow(dead_code, clippy::collapsible_if, clippy::manual_is_multiple_of)]
#[rustfmt::skip]
#[path = "upstream/grapheme.rs"]
mod grapheme;
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
mod tables;

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use grapheme::Graphemes;
#[cfg(not(any(test, all(target_arch = "arm", target_os = "none"))))]
use unicode_segmentation::{Graphemes, UnicodeSegmentation};

/// The extended grapheme clusters of `text`, in order.
pub fn clusters(text: &str) -> Clusters<'_> {
    #[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
    let iter = grapheme::new_graphemes(text, true);
    #[cfg(not(any(test, all(target_arch = "arm", target_os = "none"))))]
    let iter = text.graphemes(true);
    Clusters(iter)
}

/// The extended grapheme clusters of a text, from [`clusters`].
///
/// Each step goes through one out-of-line function, so the segmenter is
/// not inlined again into every loop that walks clusters.
#[derive(Clone)]
pub struct Clusters<'a>(Graphemes<'a>);

impl<'a> Iterator for Clusters<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        step(&mut self.0)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<'a> DoubleEndedIterator for Clusters<'a> {
    fn next_back(&mut self) -> Option<&'a str> {
        step_back(&mut self.0)
    }
}

#[inline(never)]
fn step<'a>(graphemes: &mut Graphemes<'a>) -> Option<&'a str> {
    graphemes.next()
}

#[inline(never)]
fn step_back<'a>(graphemes: &mut Graphemes<'a>) -> Option<&'a str> {
    graphemes.next_back()
}

/// The longest prefix of `text` that is at most `max` bytes long and ends
/// between clusters.
#[must_use]
pub fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = 0;
    for cluster in clusters(text) {
        let next = end + cluster.len();
        if next > max {
            break;
        }
        end = next;
    }
    text.get(..end).expect("UTF-8 boundary")
}

/// The length of the longest prefix of `bytes` that is at most `max` bytes
/// of UTF-8 and ends between clusters. Bytes that are not UTF-8 have none.
#[must_use]
pub fn cut_len(bytes: &[u8], max: usize) -> usize {
    core::str::from_utf8(bytes).map_or(0, |text| cut(text, max).len())
}

/// The first cluster of `text`, such as an avatar's initial or the emoji a
/// reaction is drawn from.
#[must_use]
pub fn first_cluster(text: &str) -> Option<&str> {
    clusters(text).next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_segmentation::UnicodeSegmentation;

    #[test]
    fn compact_clusters_match_the_reference_in_both_directions() {
        for text in [
            "",
            "abc\r\nxyz",
            "a\u{301}👨‍👩‍👧👍🏽🇧🇷🇫🇷🇨",
            "각가힣힤\u{1100}\u{1161}\u{11a8}",
            "\u{abff}가\u{d7a4}히\u{d7a3}",
            "क्‍ष क्‌ष ক্ষि",
            "中\u{e0100}文\u{10ffff}",
        ] {
            assert!(clusters(text).eq(text.graphemes(true)));
            assert!(clusters(text).rev().eq(text.graphemes(true).rev()));
        }
    }

    #[test]
    fn cut_keeps_clusters_whole() {
        // 👍🏽 is 8 bytes: U+1F44D and U+1F3FD.
        assert_eq!(cut("ab👍🏽", 9), "ab");
        assert_eq!(cut("ab👍🏽", 10), "ab👍🏽");
        assert_eq!(cut("ab👍🏽", 100), "ab👍🏽");
        // 🇫🇷 is two regional indicators, 4 bytes each.
        assert_eq!(cut("🇫🇷🇬🇧", 12), "🇫🇷");
        // A combining accent stays with its letter.
        assert_eq!(cut("ae\u{301}", 2), "a");
        assert_eq!(cut("", 4), "");
        assert_eq!(cut("abc", 0), "");
    }

    #[test]
    fn cut_len_refuses_what_is_not_utf8() {
        assert_eq!(cut_len("ab👍🏽".as_bytes(), 9), 2);
        assert_eq!(cut_len(&[0x61, 0xff], 2), 0);
    }

    #[test]
    fn first_cluster_is_whole() {
        assert_eq!(first_cluster("👨‍👩‍👧 family"), Some("👨‍👩‍👧"));
        assert_eq!(first_cluster("🔥 Crew"), Some("🔥"));
        assert_eq!(first_cluster(""), None);
    }
}
