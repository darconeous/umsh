//! Text: measuring, wrapping, and drawing, over a [`Font`].
//!
//! Wrapping is Buoyant's ([`crate::wrap`]'s `WordWrap` and `CharacterWrap`), so
//! text breaks where the Buoyant screens broke it: those are measured
//! through an adapter that implements Buoyant's `FontMetrics` over a
//! `(&dyn Font, size)`. Line widths are Buoyant's too, quirks included: a
//! last line's width counts the spaces trimmed from its end, and a line of
//! one cluster too wide for the room is 0 wide. The last line of text cut
//! short by a line limit ends in an ellipsis, by Buoyant's rule (see
//! `wrap` and `draw`).

use alloc::vec::Vec;

use buoyant::font::{FontMetrics, VMetrics, cluster_indices, clusters};
use buoyant::primitives::ProposedDimension;
use buoyant::primitives::geometry::Rectangle;
use embedded_graphics::pixelcolor::Rgb565;

use crate::geometry::{Insets, Point, Rect, Size};
use crate::paint::Painter;
use crate::text::{Font, LineMetrics, TextAlign};
use crate::wrap::{CharacterWrap, WordWrap, WrappedLine};

/// What ends a line cut short.
const ELLIPSIS: &str = "…";

/// How wide text can be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Measure {
    /// Its widest line, broken only at newlines.
    pub natural: u32,
    /// The least width it can be laid out in without spilling: its widest
    /// cluster where it wraps freely, and 0 where a line limit lets it be
    /// cut short.
    pub min: u32,
}

/// One line of wrapped text: a byte range of it, and its advance width.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Line {
    pub start: u32,
    pub end: u32,
    pub width: u32,
}

/// Text wrapped to a width.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Wrapped {
    /// The widest line; the whole width given where it was cut short.
    pub width: u32,
    /// The lines' height: their count times the font's line height, and
    /// one line at the least.
    pub height: u32,
    /// More text follows the last line, which ends in an ellipsis.
    pub truncated: bool,
}

/// How wide `text` can be, set in `font` at `size`.
///
/// `natural` is the widest of the first `lines` lines, broken only at
/// newlines: what Buoyant's text reports offered a compact width. `min`
/// is the widest cluster a line can hold alone (for word wrapping, the
/// widest that is not a space, as spaces are trimmed at a break). Buoyant
/// itself reports 0 offered no width at all, since it counts a line of one
/// cluster too wide for the room as 0 wide; the widest cluster is what the
/// text needs not to spill.
pub(crate) fn measure(
    text: &str,
    font: &dyn Font,
    size: u32,
    lines: Option<u16>,
    anywhere: bool,
) -> Measure {
    let metrics = Metrics::new(font, size);
    let natural = Wrapper::new(text, &metrics, ProposedDimension::Compact, anywhere)
        .take(line_limit(lines))
        .map(|line| line.width)
        .max()
        .unwrap_or(0);
    let min = if lines.is_some() {
        0
    } else {
        clusters(text)
            .filter(|cluster| {
                !is_newline(cluster) && (anywhere || !cluster.chars().all(char::is_whitespace))
            })
            .map(|cluster| font.advance(cluster, size))
            .max()
            .unwrap_or(0)
    };
    Measure { natural, min }
}

/// Wraps `text` to `width`, at word boundaries or, `anywhere`, between any
/// clusters, keeping at most `lines` lines (one, where `lines` is 0);
/// appends the lines to `out`.
///
/// Text with no lines (empty, or only a newline) is still one line high.
pub(crate) fn wrap(
    text: &str,
    font: &dyn Font,
    size: u32,
    width: u32,
    lines: Option<u16>,
    anywhere: bool,
    out: &mut Vec<Line>,
) -> Wrapped {
    let metrics = Metrics::new(font, size);
    let mut wrapper = Wrapper::new(text, &metrics, ProposedDimension::Exact(width), anywhere);
    let mut widest = 0;
    let mut count: u32 = 0;
    for wrapped in wrapper.by_ref().take(line_limit(lines)) {
        let line = line_of(text, &wrapped);
        widest = widest.max(line.width);
        count = count.saturating_add(1);
        out.push(line);
    }
    let truncated = lines.is_some() && wrapper.next().is_some();
    Wrapped {
        width: if truncated { width } else { widest },
        height: line_height(font.line(size)).saturating_mul(count.max(1)),
        truncated,
    }
}

/// Draws `lines` of `text` within `rect`: each line placed across it by
/// `align`, and the lines together centered down it. When `truncated`,
/// the last line is the longest run of the rest of the text that fits
/// with an ellipsis after it.
///
/// Lines that draw nothing within the painter's clip are not drawn.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw(
    text: &str,
    lines: &[Line],
    truncated: bool,
    font: &dyn Font,
    size: u32,
    color: Rgb565,
    rect: Rect,
    align: TextAlign,
    painter: &mut Painter<'_>,
) {
    let height = line_height(font.line(size));
    // Lines are skipped where none of what they draw is in the clip.
    let over = font.overhang(size);
    let clip = painter.clip().outset(Insets {
        left: 0,
        right: 0,
        top: over.bottom,
        bottom: over.top,
    });
    for (i, line_top) in tops(lines.len(), height, rect).enumerate() {
        if line_top >= clip.bottom() {
            break;
        }
        if line_top.saturating_add_unsigned(height) <= clip.origin.y {
            continue;
        }
        let set = set(text, lines, i, truncated, font, size, rect, align);
        let x = draw_run(
            set.run,
            font,
            size,
            Point::new(set.x, line_top),
            color,
            painter,
        );
        if set.ellipsis {
            font.draw(ELLIPSIS, size, Point::new(x, line_top), color, painter);
        }
    }
}

/// What [`draw`] paints, with what the font says its glyphs overhang:
/// `None` where it paints nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extent(
    text: &str,
    lines: &[Line],
    truncated: bool,
    font: &dyn Font,
    size: u32,
    rect: Rect,
    align: TextAlign,
) -> Option<Rect> {
    let height = line_height(font.line(size));
    let mut out: Option<Rect> = None;
    for (i, top) in tops(lines.len(), height, rect).enumerate() {
        let set = set(text, lines, i, truncated, font, size, rect, align);
        if set.width == 0 {
            continue;
        }
        let line = Rect::new(Point::new(set.x, top), Size::new(set.width, height));
        out = Some(out.map_or(line, |o| o.union(&line)));
    }
    out.map(|r| r.outset(font.overhang(size)))
}

/// The top of each of `count` lines `height` tall, the lines together
/// centered down `rect`.
fn tops(count: usize, height: u32, rect: Rect) -> impl Iterator<Item = i32> {
    let block = height.saturating_mul(u32::try_from(count).unwrap_or(u32::MAX));
    let first = rect
        .origin
        .y
        .saturating_add(offset(TextAlign::Center, rect.size.height, block));
    let step = i32::try_from(height).unwrap_or(i32::MAX);
    (0..count).scan(first, move |top, _| {
        let this = *top;
        *top = top.saturating_add(step);
        Some(this)
    })
}

/// One line as it is set across its rectangle.
struct Set<'t> {
    /// Where it starts.
    x: i32,
    /// The text it draws.
    run: &'t str,
    /// An ellipsis follows the run.
    ellipsis: bool,
    /// How wide what it draws is.
    width: u32,
}

/// Line `i` of `lines` set across `rect`, as [`draw`] draws it.
#[allow(clippy::too_many_arguments)]
fn set<'t>(
    text: &'t str,
    lines: &[Line],
    i: usize,
    truncated: bool,
    font: &dyn Font,
    size: u32,
    rect: Rect,
    align: TextAlign,
) -> Set<'t> {
    let line = lines[i];
    let start = line.start as usize;
    if truncated && i + 1 == lines.len() {
        let rest = text.get(start..).unwrap_or_default();
        let run = truncated_prefix(rest, rect.size.width, font, size);
        let width = advance_of(run, font, size).saturating_add(font.advance(ELLIPSIS, size));
        Set {
            x: rect
                .origin
                .x
                .saturating_add(offset(align, rect.size.width, width)),
            run,
            ellipsis: true,
            width,
        }
    } else {
        let run = text.get(start..line.end as usize).unwrap_or_default();
        // A line of one cluster too wide for the room is 0 wide, and placed
        // so: it draws as wide as it is.
        let width = if line.width == 0 {
            advance_of(run, font, size)
        } else {
            line.width
        };
        Set {
            x: rect
                .origin
                .x
                .saturating_add(offset(align, rect.size.width, line.width)),
            run,
            ellipsis: false,
            width,
        }
    }
}

/// Draws `text`'s clusters left to right from `at`; returns where the next
/// would go.
fn draw_run(
    text: &str,
    font: &dyn Font,
    size: u32,
    at: Point,
    color: Rgb565,
    painter: &mut Painter<'_>,
) -> i32 {
    let mut x = at.x;
    for cluster in clusters(text) {
        font.draw(cluster, size, Point::new(x, at.y), color, painter);
        x = x.saturating_add_unsigned(font.advance(cluster, size));
    }
    x
}

/// The longest run of `text`'s clusters that fits `width` with an ellipsis
/// after it, stopping at a line break, without trailing spaces.
fn truncated_prefix<'t>(text: &'t str, width: u32, font: &dyn Font, size: u32) -> &'t str {
    let budget = width.saturating_sub(font.advance(ELLIPSIS, size));
    let mut used: u32 = 0;
    let mut end = 0;
    for (i, cluster) in cluster_indices(text) {
        if cluster.starts_with(['\n', '\r']) {
            break;
        }
        used = used.saturating_add(font.advance(cluster, size));
        if used > budget {
            break;
        }
        end = i + cluster.len();
    }
    text[..end].trim_end()
}

/// Where content `content` wide starts in `room`, as Buoyant aligns it:
/// halves truncated toward zero.
fn offset(align: TextAlign, room: u32, content: u32) -> i32 {
    let spare = i64::from(room) - i64::from(content);
    let offset = match align {
        TextAlign::Left => 0,
        TextAlign::Center => spare / 2,
        TextAlign::Right => spare,
    };
    i32::try_from(offset).unwrap_or(if offset < 0 { i32::MIN } else { i32::MAX })
}

fn advance_of(text: &str, font: &dyn Font, size: u32) -> u32 {
    clusters(text).fold(0, |sum, cluster| {
        sum.saturating_add(font.advance(cluster, size))
    })
}

fn line_height(line: LineMetrics) -> u32 {
    line.ascent
        .saturating_add(line.descent)
        .saturating_add(line.gap)
}

/// At most this many lines are kept: all, or at least one under a limit.
fn line_limit(lines: Option<u16>) -> usize {
    lines.map_or(usize::MAX, |n| usize::from(n.max(1)))
}

/// A line break, as Buoyant's wrappers take one: `\n`, or `\r\n`.
fn is_newline(cluster: &str) -> bool {
    cluster.ends_with('\n')
}

/// `wrapped` as a byte range of `text`, which its content is a slice of.
fn line_of(text: &str, wrapped: &WrappedLine<'_>) -> Line {
    let start = (wrapped.content.as_ptr() as usize)
        .wrapping_sub(text.as_ptr() as usize)
        .min(text.len());
    let end = start.saturating_add(wrapped.content.len()).min(text.len());
    Line {
        start: u32::try_from(start).unwrap_or(u32::MAX),
        end: u32::try_from(end).unwrap_or(u32::MAX),
        width: wrapped.width,
    }
}

/// A `Font` at one size, as Buoyant's wrappers measure: by cluster, with no
/// rendered bounds.
struct Metrics<'f> {
    font: &'f dyn Font,
    size: u32,
    vertical: VMetrics,
}

impl<'f> Metrics<'f> {
    fn new(font: &'f dyn Font, size: u32) -> Self {
        let line = font.line(size);
        let signed = |n: u32| i32::try_from(n).unwrap_or(i32::MAX);
        Self {
            font,
            size,
            vertical: VMetrics {
                ascent: signed(line.ascent),
                descent: -signed(line.descent),
                line_spacing: signed(line.gap),
            },
        }
    }
}

impl FontMetrics for Metrics<'_> {
    fn rendered_size(&self, _character: char) -> Option<Rectangle> {
        None
    }

    fn vertical_metrics(&self) -> VMetrics {
        self.vertical
    }

    fn advance(&self, character: char) -> u32 {
        let mut buffer = [0; 4];
        self.font
            .advance(character.encode_utf8(&mut buffer), self.size)
    }

    fn cluster_advance(&self, cluster: &str) -> u32 {
        self.font.advance(cluster, self.size)
    }

    fn cluster_rendered_size(&self, _cluster: &str) -> Option<Rectangle> {
        None
    }
}

/// Buoyant's word or character wrapper, whichever the text asks for.
enum Wrapper<'a, 'f> {
    Word(WordWrap<'a, Metrics<'f>>),
    Character(CharacterWrap<'a, Metrics<'f>>),
}

impl<'a, 'f> Wrapper<'a, 'f> {
    fn new(
        text: &'a str,
        metrics: &'a Metrics<'f>,
        width: ProposedDimension,
        anywhere: bool,
    ) -> Self {
        if anywhere {
            Self::Character(CharacterWrap::new(text, width, metrics, false))
        } else {
            Self::Word(WordWrap::new(text, width, metrics, false))
        }
    }
}

impl<'a> Iterator for Wrapper<'a, '_> {
    type Item = WrappedLine<'a>;

    fn next(&mut self) -> Option<WrappedLine<'a>> {
        match self {
            Self::Word(lines) => lines.next(),
            Self::Character(lines) => lines.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::{String, ToString};
    use std::sync::Mutex;
    use std::vec;

    use super::*;
    use crate::geometry::Size;
    use crate::paint::Framebuffer;

    /// 'i' and ' ' 3 px, everything else 6; lines 10 + 3 + 1 = 14 high.
    /// Records what it draws.
    #[derive(Default)]
    struct Fake {
        drawn: Mutex<Vec<(String, Point)>>,
    }

    const LINE: u32 = 14;

    impl Fake {
        fn drawn(&self) -> Vec<(String, Point)> {
            core::mem::take(&mut *self.drawn.lock().unwrap())
        }
    }

    impl Font for Fake {
        fn line(&self, _size: u32) -> LineMetrics {
            LineMetrics {
                ascent: 10,
                descent: 3,
                gap: 1,
            }
        }

        fn advance(&self, cluster: &str, _size: u32) -> u32 {
            cluster
                .chars()
                .map(|c| match c {
                    'i' | ' ' => 3,
                    '\n' | '\r' => 0,
                    _ => 6,
                })
                .sum()
        }

        fn draw(
            &self,
            cluster: &str,
            _size: u32,
            at: Point,
            _color: Rgb565,
            _painter: &mut Painter<'_>,
        ) {
            self.drawn.lock().unwrap().push((cluster.to_string(), at));
        }
    }

    fn lines(text: &str, width: u32, limit: Option<u16>, anywhere: bool) -> (Vec<&str>, Wrapped) {
        let mut out = Vec::new();
        let wrapped = wrap(text, &Fake::default(), 12, width, limit, anywhere, &mut out);
        let strs = out
            .iter()
            .map(|l| &text[l.start as usize..l.end as usize])
            .collect();
        (strs, wrapped)
    }

    fn widths(text: &str, width: u32) -> Vec<u32> {
        let mut out = Vec::new();
        wrap(text, &Fake::default(), 12, width, None, false, &mut out);
        out.iter().map(|l| l.width).collect()
    }

    #[test]
    fn word_wrap_breaks_at_last_space() {
        let (l, w) = lines("hello world", 40, None, false);
        assert_eq!(l, ["hello", "world"]);
        assert_eq!(widths("hello world", 40), [30, 30]);
        assert_eq!(
            w,
            Wrapped {
                width: 30,
                height: 2 * LINE,
                truncated: false
            }
        );
        // Fits whole.
        let (l, w) = lines("hello world", 63, None, false);
        assert_eq!(l, ["hello world"]);
        assert_eq!(w.width, 63);
    }

    #[test]
    fn byte_ranges_point_into_text() {
        let mut out = Vec::new();
        wrap(
            "hello world",
            &Fake::default(),
            12,
            40,
            None,
            false,
            &mut out,
        );
        assert_eq!(
            out,
            [
                Line {
                    start: 0,
                    end: 5,
                    width: 30
                },
                Line {
                    start: 6,
                    end: 11,
                    width: 30
                }
            ]
        );
        // Appends after what is there.
        wrap("ab", &Fake::default(), 12, 40, None, false, &mut out);
        assert_eq!(out.len(), 3);
        assert_eq!(
            out[2],
            Line {
                start: 0,
                end: 2,
                width: 12
            }
        );
    }

    #[test]
    fn leading_spaces_kept_trailing_trimmed() {
        let (l, _) = lines("  ab", 100, None, false);
        assert_eq!(l, ["  ab"]);
        assert_eq!(widths("  ab", 100), [18]);
        // Buoyant trims the last line's spaces but counts them in its width.
        let (l, _) = lines("ab  ", 100, None, false);
        assert_eq!(l, ["ab"]);
        assert_eq!(widths("ab  ", 100), [18]);
        // Spaces at a break go: those before it trimmed, those after it
        // skipped.
        let (l, _) = lines("abc   def", 30, None, false);
        assert_eq!(l, ["abc", "def"]);
        assert_eq!(widths("abc   def", 30), [18, 18]);
    }

    #[test]
    fn long_word_splits_at_a_cluster() {
        let (l, _) = lines("abcdefgh", 20, None, false);
        assert_eq!(l, ["abc", "def", "gh"]);
        assert_eq!(widths("abcdefgh", 20), [18, 18, 12]);
        // A word after a space moves down whole before it splits.
        let (l, _) = lines("ab cdefghij", 20, None, false);
        assert_eq!(l, ["ab", "cde", "fgh", "ij"]);
        // A cluster wider than the room is a line alone. Buoyant counts it
        // 0 wide, but for the last cluster of the text.
        let (l, _) = lines("ab", 4, None, false);
        assert_eq!(l, ["a", "b"]);
        assert_eq!(widths("ab", 4), [0, 6]);
    }

    #[test]
    fn newlines_break() {
        assert_eq!(lines("ab\ncd", 100, None, false).0, ["ab", "cd"]);
        assert_eq!(lines("ab\n\ncd", 100, None, false).0, ["ab", "", "cd"]);
        assert_eq!(lines("ab\r\ncd", 100, None, false).0, ["ab", "cd"]);
        // A trailing newline adds no line.
        assert_eq!(lines("ab\n", 100, None, false).0, ["ab"]);
        // Buoyant's own case: four lines.
        let (l, w) = lines("1234\n12\n\n123\n", 100, None, false);
        assert_eq!(l, ["1234", "12", "", "123"]);
        assert_eq!(w.height, 4 * LINE);
        // Spaces before a newline are trimmed; a line before one too wide
        // still splits.
        assert_eq!(lines("ab  \ncd", 100, None, false).0, ["ab", "cd"]);
        assert_eq!(widths("ab  \ncd", 100), [12, 12]);
        assert_eq!(lines("abcd\ne", 20, None, false).0, ["abc", "d", "e"]);
    }

    #[test]
    fn empty_text_is_one_line_high() {
        let (l, w) = lines("", 100, None, false);
        assert!(l.is_empty());
        assert_eq!(
            w,
            Wrapped {
                width: 0,
                height: LINE,
                truncated: false
            }
        );
        let (l, w) = lines("", 100, Some(1), false);
        assert!(l.is_empty());
        assert!(!w.truncated);
        assert_eq!(w.height, LINE);
    }

    #[test]
    fn whitespace_only_text_keeps_what_fits() {
        assert_eq!(lines("   ", 100, None, false).0, ["   "]);
        assert_eq!(widths("   ", 100), [9]);
        // Too wide, it breaks at its last space, and trims to nothing.
        assert_eq!(lines("   ", 7, None, false).0, [""]);
        assert_eq!(widths("   ", 7), [0]);
    }

    #[test]
    fn character_wrap_packs_clusters() {
        let (l, _) = lines("ab cd", 18, None, true);
        assert_eq!(l, ["ab ", "cd"]);
        let mut out = Vec::new();
        wrap("ab cd", &Fake::default(), 12, 18, None, true, &mut out);
        assert_eq!(out[0].width, 15);
        // A newline at the break is swallowed, and a trailing one adds no
        // line.
        assert_eq!(lines("abc\nd", 18, None, true).0, ["abc", "d"]);
        assert_eq!(lines("ab\n", 100, None, true).0, ["ab"]);
    }

    #[test]
    fn line_limit_truncates() {
        let (l, w) = lines("hello world foo", 40, Some(1), false);
        assert_eq!(l, ["hello"]);
        assert_eq!(
            w,
            Wrapped {
                width: 40,
                height: LINE,
                truncated: true
            }
        );
        let (l, w) = lines("hello world foo", 40, Some(2), false);
        assert_eq!(l, ["hello", "world"]);
        assert!(w.truncated);
        assert_eq!(w.height, 2 * LINE);
        // Text that fits under its limit is not cut.
        let (l, w) = lines("hello world", 40, Some(2), false);
        assert_eq!(l, ["hello", "world"]);
        assert!(!w.truncated);
        assert_eq!(w.width, 30);
        // A limit of 0 keeps one line.
        let (l, w) = lines("hello world", 40, Some(0), false);
        assert_eq!(l, ["hello"]);
        assert!(w.truncated);
    }

    #[test]
    fn measure_natural_and_min() {
        let font = Fake::default();
        assert_eq!(
            measure("hello world", &font, 12, None, false),
            Measure {
                natural: 63,
                min: 6
            }
        );
        assert_eq!(measure("ab\nabcd", &font, 12, None, false).natural, 24);
        assert_eq!(measure("iii", &font, 12, None, false).min, 3);
        // A limit allows any width; natural counts only the lines kept.
        assert_eq!(
            measure("hello world", &font, 12, Some(1), false),
            Measure {
                natural: 63,
                min: 0
            }
        );
        assert_eq!(measure("ab\nabcd", &font, 12, Some(1), false).natural, 12);
        // Spaces count toward the least width only where they are kept.
        assert_eq!(measure("i i", &font, 12, None, false).min, 3);
        assert_eq!(measure("   ", &font, 12, None, false).min, 0);
        assert_eq!(measure("   ", &font, 12, None, true).min, 3);
        assert_eq!(measure("", &font, 12, None, false), Measure::default());
    }

    fn render(
        text: &str,
        width: u32,
        limit: Option<u16>,
        rect: Rect,
        align: TextAlign,
        clip: Option<Rect>,
    ) -> Vec<(String, Point)> {
        let font = Fake::default();
        let mut out = Vec::new();
        let wrapped = wrap(text, &font, 12, width, limit, false, &mut out);
        let mut pixels = vec![0; 2 * 200 * 200];
        let mut frame = Framebuffer::new(&mut pixels, 200, 200).unwrap();
        let mut painter = frame.painter();
        let mut painter =
            painter.clip_to(clip.unwrap_or(Rect::new(Point::ZERO, Size::new(200, 200))));
        draw(
            text,
            &out,
            wrapped.truncated,
            &font,
            12,
            Rgb565::new(0, 0, 0),
            rect,
            align,
            &mut painter,
        );
        font.drawn()
    }

    fn at(x: i32, y: i32) -> Point {
        Point::new(x, y)
    }

    fn rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect::new(Point::new(x, y), Size::new(w, h))
    }

    fn calls(list: &[(&str, Point)]) -> Vec<(String, Point)> {
        list.iter().map(|&(s, p)| (s.to_string(), p)).collect()
    }

    #[test]
    fn ellipsis_takes_the_longest_prefix_that_fits() {
        // Budget 40 - 6 = 34: "hello " is 33, then trimmed.
        let drawn = render(
            "hello world",
            40,
            Some(1),
            rect(0, 0, 40, LINE),
            TextAlign::Left,
            None,
        );
        assert_eq!(
            drawn,
            calls(&[
                ("h", at(0, 0)),
                ("e", at(6, 0)),
                ("l", at(12, 0)),
                ("l", at(18, 0)),
                ("o", at(24, 0)),
                ("…", at(30, 0)),
            ])
        );
        // Centered by prefix and ellipsis, 36 wide.
        let drawn = render(
            "hello world",
            40,
            Some(1),
            rect(0, 0, 40, LINE),
            TextAlign::Center,
            None,
        );
        assert_eq!(drawn[0], ("h".to_string(), at(2, 0)));
        // The last line refills from its start, cutting mid-word.
        let drawn = render(
            "ab cdefghij",
            50,
            Some(1),
            rect(0, 0, 50, LINE),
            TextAlign::Left,
            None,
        );
        let text: String = drawn.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(text, "ab cdef…");
        // It stops at a newline.
        let drawn = render(
            "ab\ncdef",
            100,
            Some(1),
            rect(0, 0, 100, LINE),
            TextAlign::Right,
            None,
        );
        assert_eq!(
            drawn,
            calls(&[("a", at(82, 0)), ("b", at(88, 0)), ("…", at(94, 0))])
        );
        // Only the last of several lines is cut.
        let drawn = render(
            "hello world foo bar",
            40,
            Some(2),
            rect(0, 0, 40, 2 * LINE),
            TextAlign::Left,
            None,
        );
        let text: String = drawn.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(text, "helloworld…");
        assert_eq!(drawn[5], ("w".to_string(), at(0, 14)));
    }

    #[test]
    fn ellipsis_alone_when_nothing_fits() {
        let drawn = render(
            "hello",
            8,
            Some(1),
            rect(0, 0, 8, LINE),
            TextAlign::Left,
            None,
        );
        assert_eq!(drawn, calls(&[("…", at(0, 0))]));
    }

    #[test]
    fn lines_centered_down_and_aligned_across() {
        // Block 28 in 40: 6 down.
        let drawn = render(
            "hello world",
            40,
            None,
            rect(5, 7, 100, 40),
            TextAlign::Right,
            None,
        );
        assert_eq!(drawn[0], ("h".to_string(), at(75, 13)));
        assert_eq!(drawn[5], ("w".to_string(), at(75, 27)));
        // Odd room: the spare pixel goes below. Center truncates.
        let drawn = render(
            "abc",
            100,
            None,
            rect(0, 0, 25, 29),
            TextAlign::Center,
            None,
        );
        assert_eq!(drawn[0], ("a".to_string(), at(3, 7)));
        // Too little room: halves truncate toward zero.
        let drawn = render(
            "abc",
            100,
            None,
            rect(0, 20, 15, 9),
            TextAlign::Center,
            None,
        );
        assert_eq!(drawn[0], ("a".to_string(), at(-1, 18)));
    }

    #[test]
    fn lines_outside_the_clip_are_skipped() {
        // Three lines at 0, 14, 28; the clip holds only the middle one.
        let drawn = render(
            "aaa bbb ccc",
            20,
            None,
            rect(0, 0, 20, 42),
            TextAlign::Left,
            Some(rect(0, 14, 200, 14)),
        );
        let text: String = drawn.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(text, "bbb");
        // A line partly in the clip is drawn.
        let drawn = render(
            "aaa bbb ccc",
            20,
            None,
            rect(0, 0, 20, 42),
            TextAlign::Left,
            Some(rect(0, 13, 200, 2)),
        );
        let text: String = drawn.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(text, "aaabbb");
    }

    #[test]
    fn clusters_drawn_whole() {
        // A flag is one cluster, measured and drawn as one.
        let text = "a\u{1F1FA}\u{1F1F8}b";
        let drawn = render(
            text,
            100,
            None,
            rect(0, 0, 100, LINE),
            TextAlign::Left,
            None,
        );
        assert_eq!(
            drawn,
            calls(&[
                ("a", at(0, 0)),
                ("\u{1F1FA}\u{1F1F8}", at(6, 0)),
                ("b", at(18, 0)),
            ])
        );
    }
}
