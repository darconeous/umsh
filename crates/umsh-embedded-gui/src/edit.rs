//! Text being edited, kept in application data, and the lines a field
//! breaks it into: where the caret sits and where it moves.

use core::ops::Range;

use buoyant::font::{self, FontMetrics};

/// Where an [`EditBuffer`] keeps its text.
///
/// A field's views and both of its render trees each hold a clone of the
/// text they show. A [`heapless::String`] is copied each time; storage that
/// shares its text when cloned, such as a counted reference that copies on
/// write, keeps long text cheap to show.
pub trait EditText: AsRef<str> + Clone {
    /// Replaces the bytes in `range`, which lies on character boundaries,
    /// with `with`.
    ///
    /// Returns `false`, changing nothing, when the result does not fit.
    fn splice(&mut self, range: Range<usize>, with: &str) -> bool;
}

impl<const N: usize> EditText for heapless::String<N> {
    fn splice(&mut self, range: Range<usize>, with: &str) -> bool {
        if self.len() - range.len() + with.len() > N {
            return false;
        }
        let mut tail = Self::new();
        _ = tail.push_str(&self[range.end..]);
        self.truncate(range.start);
        _ = self.push_str(with);
        _ = self.push_str(&tail);
        true
    }
}

/// Text being edited, and the position of the cursor in it.
///
/// It lives in application data, so it outlives the field that edits it:
/// a draft is kept when its field goes away. Its text is kept in `T`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EditBuffer<T> {
    text: T,
    /// A byte index on a character boundary.
    cursor: usize,
}

impl<const N: usize> EditBuffer<heapless::String<N>> {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            text: heapless::String::new(),
            cursor: 0,
        }
    }
}

impl<T: EditText> EditBuffer<T> {
    /// A buffer holding `text`, with the cursor at its end.
    #[must_use]
    pub fn with_text(text: T) -> Self {
        let cursor = text.as_ref().len();
        Self { text, cursor }
    }

    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_ref()
    }

    /// The text as it is stored, to show without copying.
    #[must_use]
    pub fn storage(&self) -> &T {
        &self.text
    }

    /// The cursor, as a byte index into the text.
    #[must_use]
    pub fn cursor(&self) -> usize {
        self.clamped(self.cursor)
    }

    /// Whether there is no text.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text().is_empty()
    }

    /// Removes all of the text.
    pub fn clear(&mut self) {
        let len = self.text().len();
        _ = self.text.splice(0..len, "");
        self.cursor = 0;
    }

    /// Inserts `c` at the cursor and moves the cursor past it.
    ///
    /// Returns `false`, changing nothing, when the text is full.
    pub fn insert(&mut self, c: char) -> bool {
        self.insert_str(c.encode_utf8(&mut [0; 4]))
    }

    /// Inserts `text` at the cursor, whole, and moves the cursor past it.
    ///
    /// Returns `false`, changing nothing, when the text is full.
    pub fn insert_str(&mut self, text: &str) -> bool {
        let cursor = self.cursor();
        if !self.text.splice(cursor..cursor, text) {
            return false;
        }
        self.cursor = cursor + text.len();
        true
    }

    /// Removes the grapheme cluster before the cursor, such as an emoji
    /// with its skin tone, whole.
    ///
    /// Returns `false` when the cursor is at the start.
    pub fn erase_back(&mut self) -> bool {
        let cursor = self.cursor();
        let Some(cluster) = font::clusters(&self.text()[..cursor]).next_back() else {
            return false;
        };
        let start = cursor - cluster.len();
        if !self.text.splice(start..cursor, "") {
            return false;
        }
        self.cursor = start;
        true
    }

    /// Places the cursor at `index`, a byte index into the text, moved back
    /// to a cluster boundary and kept within the text.
    pub fn set_cursor(&mut self, index: usize) {
        self.cursor = self.clamped(index);
    }

    /// Moves the cursor back one cluster. Returns `false` at the start.
    pub fn move_back(&mut self) -> bool {
        let cursor = self.cursor();
        let Some(len) = font::clusters(&self.text()[..cursor])
            .next_back()
            .map(str::len)
        else {
            return false;
        };
        self.cursor = cursor - len;
        true
    }

    /// Moves the cursor forward one cluster. Returns `false` at the end.
    pub fn move_forward(&mut self) -> bool {
        let cursor = self.cursor();
        let Some(len) = font::clusters(&self.text()[cursor..]).next().map(str::len) else {
            return false;
        };
        self.cursor = cursor + len;
        true
    }

    /// Moves the cursor to the start of the next word, or the end.
    pub fn move_forward_word(&mut self) -> bool {
        let start = self.cursor();
        let rest = &self.text()[start..];
        let word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let next_word = rest[word_end..]
            .find(|c: char| !c.is_whitespace())
            .map_or(rest.len(), |i| word_end + i);
        self.cursor = start + next_word;
        next_word > 0
    }

    /// Moves the cursor to the start of this word or the one before it.
    pub fn move_back_word(&mut self) -> bool {
        let start = self.cursor();
        let before = self.text()[..start].trim_end();
        let word_start = before.rfind(char::is_whitespace).map_or(0, |i| {
            i + before[i..].chars().next().map_or(1, char::len_utf8)
        });
        self.cursor = word_start;
        word_start < start
    }

    /// The nearest cluster boundary at or before `index`.
    fn clamped(&self, index: usize) -> usize {
        let text = self.text();
        if index >= text.len() {
            return text.len();
        }
        font::cluster_indices(text)
            .map(|(start, _)| start)
            .take_while(|&start| start <= index)
            .last()
            .unwrap_or(0)
    }
}

impl<T: EditText + Default> From<&str> for EditBuffer<T> {
    /// A buffer holding as many of `text`'s clusters as fit, with the
    /// cursor at its end.
    fn from(text: &str) -> Self {
        let mut buffer = Self::default();
        for cluster in font::clusters(text) {
            if !buffer.insert_str(cluster) {
                break;
            }
        }
        buffer
    }
}

/// Breaks text into lines for editing.
///
/// Every byte belongs to a line: whitespace where a line breaks, and a
/// newline, end the line before the break. Text that ends at a break is
/// followed by an empty line, where a cursor at the end sits.
#[derive(Debug, Clone)]
pub(crate) struct EditLines<'t, M> {
    text: &'t str,
    width: u32,
    metrics: &'t M,
    start: usize,
    done: bool,
}

impl<'t, M: FontMetrics> EditLines<'t, M> {
    /// The lines of `text` wrapped at `width`.
    pub(crate) const fn new(text: &'t str, width: u32, metrics: &'t M) -> Self {
        Self {
            text,
            width,
            metrics,
            start: 0,
            done: false,
        }
    }
}

impl<M: FontMetrics> Iterator for EditLines<'_, M> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let start = self.start;
        if start == self.text.len() {
            self.done = true;
            return Some(start..start);
        }
        let mut x = 0;
        let mut seen_word = false;
        // Where the line may break: after the spaces that follow a word.
        let mut break_at = None;
        for (offset, cluster) in font::cluster_indices(&self.text[start..]) {
            let index = start + offset;
            if cluster.ends_with('\n') {
                self.start = index + cluster.len();
                return Some(start..self.start);
            }
            let advance = self.metrics.cluster_advance(cluster);
            if cluster.chars().all(char::is_whitespace) {
                // Spaces never force a break; they hang past the end.
                x += advance;
                if seen_word {
                    break_at = Some(index + cluster.len());
                }
                continue;
            }
            if x + advance > self.width && index > start {
                let end = break_at.unwrap_or(index);
                self.start = end;
                return Some(start..end);
            }
            seen_word = true;
            x += advance;
        }
        self.done = true;
        Some(start..self.text.len())
    }
}

/// The width of `text`, leaving out a newline.
pub(crate) fn advance_of(text: &str, metrics: &impl FontMetrics) -> u32 {
    font::clusters(text)
        .filter(|cluster| !cluster.ends_with('\n'))
        .map(|cluster| metrics.cluster_advance(cluster))
        .sum()
}

/// The width `text` wraps at in an area `width` wide: text longer than
/// `max_lines` leaves `scroll_bar_room` beside it for the scroll bar.
pub(crate) fn wrap_width(
    text: &str,
    width: u32,
    scroll_bar_room: u32,
    max_lines: u16,
    metrics: &impl FontMetrics,
) -> u32 {
    if scroll_bar_room > 0
        && EditLines::new(text, width, metrics)
            .nth(usize::from(max_lines))
            .is_some()
    {
        width.saturating_sub(scroll_bar_room)
    } else {
        width
    }
}

/// The line holding `cursor`, and how far into it the cursor is. A cursor at
/// a break begins the next line.
pub(crate) fn caret_of(
    text: &str,
    cursor: usize,
    wrap: u32,
    metrics: &impl FontMetrics,
) -> (usize, u32) {
    let mut last = (0, 0..0);
    for (index, line) in EditLines::new(text, wrap, metrics).enumerate() {
        if cursor < line.end {
            return (index, advance_of(&text[line.start..cursor], metrics));
        }
        last = (index, line);
    }
    let (index, line) = last;
    (
        index,
        advance_of(&text[line.start..cursor.max(line.start)], metrics),
    )
}

/// Where the cursor goes a line up or down from `cursor`, with text wrapped
/// at `wrap`.
///
/// It goes as near across the line as `goal`, or as the cursor already is
/// without one. Returns the new cursor and the goal kept for the next move,
/// or `None` from the first line up or the last line down.
pub(crate) fn line_move(
    text: &str,
    cursor: usize,
    wrap: u32,
    metrics: &impl FontMetrics,
    down: bool,
    goal: Option<u32>,
) -> Option<(usize, u32)> {
    let (line, x) = caret_of(text, cursor, wrap, metrics);
    let goal = goal.unwrap_or(x);
    let target = if down { line + 1 } else { line.checked_sub(1)? };
    let mut lines = EditLines::new(text, wrap, metrics).skip(target).peekable();
    let range = lines.next()?;
    let last = lines.peek().is_none();
    Some((column_at(text, range, last, goal, metrics), goal))
}

/// Where the cursor goes on `line` of text wrapped at `wrap`, as near across
/// it as `x`. A line past the last is the last.
pub(crate) fn offset_at(
    text: &str,
    wrap: u32,
    metrics: &impl FontMetrics,
    line: usize,
    x: u32,
) -> usize {
    let mut lines = EditLines::new(text, wrap, metrics).peekable();
    let mut index = 0;
    while let Some(range) = lines.next() {
        let last = lines.peek().is_none();
        if index == line || last {
            return column_at(text, range, last, x, metrics);
        }
        index += 1;
    }
    0
}

/// The cursor in the line at `range` nearest `x` across it. A cursor at a
/// break begins the next line, so only the `last` line holds its end.
fn column_at(
    text: &str,
    range: Range<usize>,
    last: bool,
    x: u32,
    metrics: &impl FontMetrics,
) -> usize {
    let mut best = (range.start, x);
    let mut across = 0;
    for (offset, cluster) in font::cluster_indices(&text[range.clone()]) {
        if cluster.ends_with('\n') {
            break;
        }
        across += metrics.cluster_advance(cluster);
        let index = range.start + offset + cluster.len();
        if index == range.end && !last {
            break;
        }
        let distance = across.abs_diff(x);
        if distance >= best.1 {
            break;
        }
        best = (index, distance);
    }
    best.0
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use buoyant::font::{CharacterBufferFont, Font};

    fn lines(text: &str, width: u32) -> heapless::Vec<Range<usize>, 16> {
        let metrics = CharacterBufferFont.metrics(&());
        EditLines::new(text, width, &metrics).collect()
    }

    #[test]
    fn empty_text_is_one_empty_line() {
        assert_eq!(lines("", 5), [0..0]);
    }

    #[test]
    fn spaces_at_a_break_end_the_line_before_it() {
        assert_eq!(lines("ab  cd", 3), [0..4, 4..6]);
        // Trailing spaces hang past the edge without a break.
        assert_eq!(lines("abc   ", 3), [0..6]);
    }

    #[test]
    fn text_ending_at_a_break_is_followed_by_an_empty_line() {
        assert_eq!(lines("ab\n", 5), [0..3, 3..3]);
        assert_eq!(lines("ab\ncd", 5), [0..3, 3..5]);
    }

    #[test]
    fn a_word_longer_than_a_line_is_broken_between_characters() {
        assert_eq!(lines("abcdefg", 3), [0..3, 3..6, 6..7]);
    }

    #[test]
    fn lines_break_on_character_boundaries() {
        assert_eq!(lines("héllo wörld", 5), [0..7, 7..13]);
    }

    #[test]
    fn a_full_buffer_refuses_input() {
        let mut buffer = EditBuffer::<heapless::String<4>>::from("abc");
        assert!(!buffer.insert('é'));
        assert!(buffer.insert('d'));
        assert!(!buffer.insert('e'));
        assert_eq!(buffer.text(), "abcd");
        assert_eq!(buffer.cursor(), 4);
    }

    #[test]
    fn editing_keeps_to_character_boundaries() {
        let mut buffer = EditBuffer::<heapless::String<16>>::from("aéb");
        assert!(buffer.move_back());
        assert!(buffer.move_back());
        assert_eq!(buffer.cursor(), 1);
        assert!(buffer.insert('ü'));
        assert_eq!(buffer.text(), "aüéb");
        assert!(buffer.move_forward());
        assert!(buffer.erase_back());
        assert_eq!(buffer.text(), "aüb");
        assert_eq!(buffer.cursor(), 3);
    }

    #[test]
    fn editing_keeps_emoji_whole() {
        // A thumbs up with a skin tone, and a flag: two code points each.
        let mut buffer = EditBuffer::<heapless::String<32>>::from("a👍🏽🇫🇷");
        assert!(buffer.move_back());
        assert_eq!(buffer.cursor(), "a👍🏽".len());
        assert!(buffer.erase_back());
        assert_eq!(buffer.text(), "a🇫🇷");
        assert_eq!(buffer.cursor(), 1);
        buffer.set_cursor(3);
        assert_eq!(buffer.cursor(), 1);
        assert!(buffer.move_forward());
        assert_eq!(buffer.cursor(), buffer.text().len());
    }

    #[test]
    fn a_cluster_that_does_not_fit_is_left_out() {
        let buffer = EditBuffer::<heapless::String<8>>::from("ab👍🏽");
        assert_eq!(buffer.text(), "ab");
    }

    #[test]
    fn words_are_stepped_over_by_their_starts() {
        let mut buffer = EditBuffer::<heapless::String<32>>::from("one  two three");
        assert!(buffer.move_back_word());
        assert_eq!(buffer.cursor(), 9);
        assert!(buffer.move_back_word());
        assert_eq!(buffer.cursor(), 5);
        assert!(buffer.move_back_word());
        assert_eq!(buffer.cursor(), 0);
        assert!(!buffer.move_back_word());
        assert!(buffer.move_forward_word());
        assert_eq!(buffer.cursor(), 5);
        assert!(buffer.move_forward_word());
        assert!(buffer.move_forward_word());
        assert_eq!(buffer.cursor(), 14);
        assert!(!buffer.move_forward_word());
    }
}
