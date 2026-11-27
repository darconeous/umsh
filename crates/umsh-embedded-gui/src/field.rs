//! A text field: its keys, its lines and caret, and drawing it.
//!
//! The rules are Buoyant's `TextField` and `TextArea`
//! (`buoyant::view::text_field`), whose line helpers (`EditLines`,
//! `wrap_width`, `caret_of`, `line_move`, `offset_at`) are used as they
//! are, measured through a private `FontMetrics` adapter over a
//! `(&dyn Font, size)`.
//!
//! The functions are generic over the buffer's text; the engine calls them
//! through function pointers monomorphized where the field is built, so
//! nothing else in the engine is.

use alloc::vec::Vec;

use buoyant::font::{FontMetrics, VMetrics, clusters};
use buoyant::primitives::geometry::Rectangle;
use buoyant::view::text_field::{
    EditLines, advance_of, caret_of, line_move, offset_at, wrap_width,
};
use embedded_graphics::pixelcolor::Rgb565;

use crate::geometry::{Point, Rect, Size};
use crate::paint::Painter;
use crate::style::Corners;
use crate::text::{Font, TextAlign};
use crate::textlay::Line;
use crate::{EditBuffer, EditText, Key};

/// The most lines a field shows; longer text scrolls within it.
pub(crate) const MAX_LINES: u16 = 8;
/// The caret's width, unless the field sets its own.
pub(crate) const CARET: u32 = 2;
/// The widest caret a field may set.
pub(crate) const MAX_CARET: u32 = 16;
/// The scroll bar's width.
pub(crate) const SCROLL_BAR_WIDTH: u32 = 3;
/// Room beside the text for the scroll bar, once the text is longer than
/// the field: the bar and its gap.
pub(crate) const SCROLL_BAR_ROOM: u32 = SCROLL_BAR_WIDTH + 7;

/// What the engine keeps for a field between frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    /// Being edited.
    pub editing: bool,
    /// Where the caret heads across lines, for the cursor it belongs to.
    pub goal: Option<(usize, u32)>,
    /// The first line shown.
    pub first: u16,
}

/// What a key did to a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Keyed {
    /// Not taken: it goes on to the field's parents.
    Ignored,
    /// Taken; the text or the caret may have changed.
    Handled,
    /// Enter while editing, with a submit handler: the engine calls it.
    /// Editing has ended.
    Submit,
}

/// How a field is set, for its keys and layout.
#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub font: &'a dyn Font,
    pub size: u32,
    /// The width its text wraps in.
    pub width: u32,
    pub max_lines: u16,
    /// It has an `on_submit`.
    pub submits: bool,
    /// The caret's width.
    pub caret: u32,
    /// Where each line, with the caret's room after it, sits across.
    pub align: TextAlign,
}

impl Setting<'_> {
    fn metrics(&self) -> Metrics<'_> {
        Metrics {
            font: self.font,
            size: self.size,
        }
    }

    /// `max_lines`, kept to `1..=MAX_LINES`.
    fn max_lines(&self) -> u16 {
        self.max_lines.clamp(1, MAX_LINES)
    }

    fn line_height(&self) -> u32 {
        self.font.line(self.size).height()
    }

    /// The width `text` wraps at: the field's, less room for the scroll
    /// bar where the text is longer than the field.
    fn wrap(&self, text: &str) -> u32 {
        wrap_width(
            text,
            self.width,
            SCROLL_BAR_ROOM,
            self.max_lines(),
            &self.metrics(),
        )
    }

    /// How far right of the text area's left a line `width` wide starts,
    /// in a field whose text wraps at `wrap`: the line and the caret's
    /// room after it sit at the field's [`align`](Self::align).
    fn indent(&self, width: u32, wrap: u32) -> u32 {
        let room = wrap.saturating_sub(width.saturating_add(self.caret));
        match self.align {
            TextAlign::Left => 0,
            TextAlign::Center => room / 2,
            TextAlign::Right => room,
        }
    }

    /// The width the caret's line is aligned by while editing, where its
    /// drawn width is `shown` and the caret is `caret_x` across it: the
    /// wider, so that spaces typed at its end move the line over rather
    /// than the caret out of the field. A left-aligned line is placed by
    /// its start alone and keeps `shown`.
    fn caret_line_width(&self, shown: u32, caret_x: u32, wrap: u32) -> u32 {
        match self.align {
            TextAlign::Left => shown,
            _ => shown.max(caret_x.min(wrap.saturating_sub(self.caret))),
        }
    }
}

/// Buoyant's `FontMetrics` over a [`Font`] at one size, for its line
/// helpers. Only advances and line height are measured.
struct Metrics<'a> {
    font: &'a dyn Font,
    size: u32,
}

impl FontMetrics for Metrics<'_> {
    fn rendered_size(&self, _character: char) -> Option<Rectangle> {
        None
    }

    fn vertical_metrics(&self) -> VMetrics {
        let line = self.font.line(self.size);
        VMetrics {
            ascent: saturating_i32(line.ascent),
            descent: -saturating_i32(line.descent),
            line_spacing: saturating_i32(line.gap),
        }
    }

    fn advance(&self, character: char) -> u32 {
        let mut bytes = [0; 4];
        self.font
            .advance(character.encode_utf8(&mut bytes), self.size)
    }

    fn cluster_advance(&self, cluster: &str) -> u32 {
        self.font.advance(cluster, self.size)
    }
}

fn saturating_i32(n: u32) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

fn saturating_u16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// A key for a focused field. `buffer` is `None` where the app's lens gave
/// none. Starts editing on Enter, a character, or text while not editing
/// (a character or text is then inserted too); edits while editing.
pub(crate) fn key<T: EditText>(
    buffer: Option<&mut EditBuffer<T>>,
    state: &mut State,
    key: Key,
    setting: Setting<'_>,
) -> Keyed {
    if state.editing && matches!(key, Key::UpArrow | Key::DownArrow) {
        return move_line(buffer, state, key == Key::DownArrow, setting);
    }
    state.goal = None;
    if !state.editing {
        match key {
            Key::Character(_) | Key::Text(_) => state.editing = true,
            Key::Enter => {
                state.editing = true;
                return Keyed::Handled;
            }
            _ => return Keyed::Ignored,
        }
    }
    if key == Key::Enter {
        if !setting.submits {
            return Keyed::Ignored;
        }
        state.editing = false;
        return Keyed::Submit;
    }
    let Some(buffer) = buffer else {
        return Keyed::Ignored;
    };
    if key == Key::Backspace && buffer.is_empty() {
        state.editing = false;
        return Keyed::Handled;
    }
    match key {
        Key::Character(c) => _ = buffer.insert(c),
        Key::Text(text) => _ = buffer.insert_str(text),
        Key::Backspace => _ = buffer.erase_back(),
        Key::LeftArrow => _ = buffer.move_back(),
        Key::RightArrow => _ = buffer.move_forward(),
        Key::PreviousWord => _ = buffer.move_back_word(),
        Key::NextWord => _ = buffer.move_forward_word(),
        _ => return Keyed::Ignored,
    }
    Keyed::Handled
}

/// Moves the caret a line up or down, keeping to the goal across moves
/// while the cursor is where the last move left it. From the first line up
/// or the last line down, the key is not taken.
fn move_line<T: EditText>(
    buffer: Option<&mut EditBuffer<T>>,
    state: &mut State,
    down: bool,
    setting: Setting<'_>,
) -> Keyed {
    let Some(buffer) = buffer else {
        return Keyed::Ignored;
    };
    let text = buffer.text();
    let goal = state
        .goal
        .filter(|&(cursor, _)| cursor == buffer.cursor())
        .map(|(_, x)| x);
    let wrap = setting.wrap(text);
    let Some((cursor, x)) = line_move(text, buffer.cursor(), wrap, &setting.metrics(), down, goal)
    else {
        return Keyed::Ignored;
    };
    buffer.set_cursor(cursor);
    state.goal = Some((buffer.cursor(), x));
    Keyed::Handled
}

/// A tap at `at`, relative to the top left of the field's text area: the
/// caret goes there.
pub(crate) fn tap<T: EditText>(
    buffer: &mut EditBuffer<T>,
    state: &mut State,
    at: Point,
    setting: Setting<'_>,
) {
    let text = buffer.text();
    let down = at.y.max(0).unsigned_abs() / setting.line_height().max(1);
    let line = usize::from(state.first).saturating_add(down as usize);
    let wrap = setting.wrap(text);
    let metrics = setting.metrics();
    // Across from where the line starts, which is aligned in the field as
    // `layout` aligns it; a line past the last is the last, as `offset_at`
    // takes it.
    let indent = match setting.align {
        TextAlign::Left => 0,
        _ => EditLines::new(text, wrap, &metrics)
            .take(line.saturating_add(1))
            .enumerate()
            .last()
            .map_or(0, |(index, range)| {
                let mut width = advance_of(text[range].trim_end(), &metrics);
                if state.editing {
                    let (caret_line, caret_x) = caret_of(text, buffer.cursor(), wrap, &metrics);
                    if caret_line == index {
                        width = setting.caret_line_width(width, caret_x, wrap);
                    }
                }
                setting.indent(width, wrap)
            }),
    };
    let x =
        at.x.saturating_sub(saturating_i32(indent))
            .max(0)
            .unsigned_abs();
    let cursor = offset_at(text, wrap, &metrics, line, x);
    buffer.set_cursor(cursor);
    state.goal = None;
}

/// A field laid out: the lines it shows and where its caret is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Laid {
    /// Its text area's height: the lines it shows, at least one.
    pub height: u32,
    /// The caret, relative to the text area, while editing.
    pub caret: Option<Rect>,
    /// The lines shown, as `first..first + shown` of `total`, where not
    /// all are.
    pub scrolled: Option<(u16, u16, u16)>,
}

/// Lays out `text` with its caret at `cursor`, scrolling `state.first` to
/// keep the caret in view, and appends the lines shown to `out`: each a
/// byte range of `text`, with the width it is aligned by (what it draws,
/// or for the caret's line the caret too).
pub(crate) fn layout(
    text: &str,
    cursor: usize,
    state: &mut State,
    setting: Setting<'_>,
    out: &mut Vec<Line>,
) -> Laid {
    let metrics = setting.metrics();
    let line_height = setting.line_height();
    let cursor = floor_boundary(text, cursor);
    let wrap = setting.wrap(text);

    let line_count = EditLines::new(text, wrap, &metrics).count();
    let (caret_line, caret_x) = caret_of(text, cursor, wrap, &metrics);

    // Keep the caret's line in view.
    let visible = line_count.clamp(1, usize::from(setting.max_lines()));
    let mut first = usize::from(state.first).min(line_count.saturating_sub(visible));
    if caret_line < first {
        first = caret_line;
    } else if caret_line >= first + visible {
        first = caret_line + 1 - visible;
    }
    state.first = saturating_u16(first);

    let start = out.len();
    out.extend(
        EditLines::new(text, wrap, &metrics)
            .skip(first)
            .take(visible)
            .map(|range| Line {
                start: range.start as u32,
                end: range.end as u32,
                width: advance_of(text[range].trim_end(), &metrics),
            }),
    );

    let caret = state.editing.then(|| {
        // The caret's line is aligned by the caret too, and drawn by the
        // width it is aligned by.
        let shown = out.get_mut(start + (caret_line - first)).map_or(0, |line| {
            line.width = setting.caret_line_width(line.width, caret_x, wrap);
            line.width
        });
        let x = caret_x
            .min(wrap.saturating_sub(setting.caret))
            .saturating_add(setting.indent(shown, wrap));
        Rect::new(
            Point::new(
                saturating_i32(x),
                saturating_i32(((caret_line - first) as u32).saturating_mul(line_height)),
            ),
            Size::new(setting.caret, line_height),
        )
    });
    Laid {
        height: (visible as u32).saturating_mul(line_height),
        caret,
        scrolled: (line_count > visible).then(|| {
            (
                saturating_u16(first),
                saturating_u16(visible),
                saturating_u16(line_count),
            )
        }),
    }
}

/// `index` kept within `text`, moved back to a character boundary.
fn floor_boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// The width of the widest line of `text`, unwrapped, and the caret: what
/// a field that fits its text is wide.
pub(crate) fn natural_width(text: &str, setting: Setting<'_>) -> u32 {
    let metrics = setting.metrics();
    EditLines::new(text, u32::MAX, &metrics)
        .map(|line| advance_of(&text[line], &metrics))
        .max()
        .unwrap_or(0)
        .saturating_add(setting.caret)
}

/// Draws a laid-out field's text, caret, and scroll bar in `rect` (its
/// text area): the text in `color`, the caret in `caret`, and the bar's
/// track and thumb in `bar`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw(
    text: &str,
    lines: &[Line],
    laid: &Laid,
    setting: Setting<'_>,
    color: Rgb565,
    caret: Rgb565,
    bar: (Rgb565, Rgb565),
    rect: Rect,
    painter: &mut Painter<'_>,
) {
    // Its lines and glyphs may reach past its text area.
    if rect.is_empty() {
        return;
    }
    // Only an aligned field places its lines by the wrap width.
    let wrap = match setting.align {
        TextAlign::Left => 0,
        _ => setting.wrap(text),
    };
    for (cluster, at) in placed_clusters(text, lines, setting, wrap, rect.origin) {
        setting.font.draw(cluster, setting.size, at, color, painter);
    }
    if let Some(at) = laid.caret {
        painter.fill(at.offset(rect.origin), Corners::NONE, caret);
    }
    if let Some(scrolled) = laid.scrolled {
        let (track, thumb) = scroll_bar(rect, scrolled);
        painter.fill(track, Corners::all(1), bar.0);
        painter.fill(thumb, Corners::all(1), bar.1);
    }
}

/// Each cluster of `lines` drawn and where: lines stacked down from
/// `origin`, each placed across as the field aligns it in `wrap`, without
/// the spaces and newline that end them.
fn placed_clusters<'t>(
    text: &'t str,
    lines: &'t [Line],
    setting: Setting<'t>,
    wrap: u32,
    origin: Point,
) -> impl Iterator<Item = (&'t str, Point)> + 't {
    let line_height = saturating_i32(setting.line_height());
    lines.iter().enumerate().flat_map(move |(index, line)| {
        let shown = text
            .get(line.start as usize..line.end as usize)
            .unwrap_or("")
            .trim_end();
        let y = origin
            .y
            .saturating_add(saturating_i32(index as u32).saturating_mul(line_height));
        let mut x = origin
            .x
            .saturating_add(saturating_i32(setting.indent(line.width, wrap)));
        clusters(shown).map(move |cluster| {
            let at = Point::new(x, y);
            x = x.saturating_add(saturating_i32(setting.font.advance(cluster, setting.size)));
            (cluster, at)
        })
    })
}

/// The scroll bar's track and thumb, on the right edge of `rect`, for
/// lines `first..first + shown` of `total`.
fn scroll_bar(rect: Rect, (first, shown, total): (u16, u16, u16)) -> (Rect, Rect) {
    let height = u64::from(rect.size.height);
    let total = u64::from(total.max(1));
    let left = rect.right().saturating_sub_unsigned(SCROLL_BAR_WIDTH);
    let track = Rect::new(
        Point::new(left, rect.origin.y),
        Size::new(SCROLL_BAR_WIDTH, rect.size.height),
    );
    let length = (height * u64::from(shown) / total)
        .max(u64::from(SCROLL_BAR_WIDTH))
        .min(height);
    let top = (height * u64::from(first) / total).min(height - length);
    // Both are at most `rect.size.height`, so they fit.
    let (top, length) = (top as u32, length as u32);
    let thumb = Rect::new(
        Point::new(left, rect.origin.y.saturating_add_unsigned(top)),
        Size::new(SCROLL_BAR_WIDTH, length),
    );
    (track, thumb)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;
    use crate::text::LineMetrics;

    /// Every cluster 6 wide; lines 12 tall.
    struct Fixed;

    impl Font for Fixed {
        fn line(&self, _size: u32) -> LineMetrics {
            LineMetrics {
                ascent: 8,
                descent: 2,
                gap: 2,
            }
        }

        fn advance(&self, _cluster: &str, _size: u32) -> u32 {
            6
        }

        fn draw(&self, _: &str, _: u32, _: Point, _: Rgb565, _: &mut Painter<'_>) {}
    }

    #[derive(Clone, Debug, Default)]
    struct Text(String);

    impl AsRef<str> for Text {
        fn as_ref(&self) -> &str {
            &self.0
        }
    }

    impl EditText for Text {
        fn splice(&mut self, range: core::ops::Range<usize>, with: &str) -> bool {
            self.0.replace_range(range, with);
            true
        }
    }

    fn buffer(text: &str, cursor: usize) -> EditBuffer<Text> {
        let mut buffer = EditBuffer::with_text(Text(text.into()));
        buffer.set_cursor(cursor);
        buffer
    }

    fn setting(width: u32, max_lines: u16, submits: bool) -> Setting<'static> {
        Setting {
            font: &Fixed,
            size: 12,
            width,
            max_lines,
            submits,
            caret: CARET,
            align: TextAlign::Left,
        }
    }

    fn r(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect::new(Point::new(x, y), Size::new(w, h))
    }

    fn press(buffer: &mut EditBuffer<Text>, state: &mut State, k: Key) -> Keyed {
        key(Some(buffer), state, k, setting(200, 3, true))
    }

    #[test]
    fn keys_while_not_editing() {
        for k in [
            Key::UpArrow,
            Key::DownArrow,
            Key::LeftArrow,
            Key::RightArrow,
            Key::Backspace,
            Key::Delete,
            Key::Escape,
            Key::NextWord,
            Key::PreviousWord,
        ] {
            let mut b = buffer("ab", 1);
            let mut state = State::default();
            assert_eq!(press(&mut b, &mut state, k), Keyed::Ignored, "{k:?}");
            assert_eq!((state.editing, b.text(), b.cursor()), (false, "ab", 1));
        }

        // Enter only starts editing.
        let mut b = buffer("ab", 1);
        let mut state = State::default();
        assert_eq!(press(&mut b, &mut state, Key::Enter), Keyed::Handled);
        assert!(state.editing);
        assert_eq!(b.text(), "ab");

        // A character or text starts editing and goes in.
        let mut state = State::default();
        assert_eq!(
            press(&mut b, &mut state, Key::Character('x')),
            Keyed::Handled
        );
        assert!(state.editing);
        assert_eq!(b.text(), "axb");
        let mut state = State::default();
        assert_eq!(press(&mut b, &mut state, Key::Text("yz")), Keyed::Handled);
        assert!(state.editing);
        assert_eq!(b.text(), "axyzb");
    }

    #[test]
    fn keys_while_editing() {
        let editing = State {
            editing: true,
            ..State::default()
        };
        let cases: &[(Key, Keyed, &str, usize)] = &[
            (Key::Character('x'), Keyed::Handled, "ab xcd", 4),
            (Key::Text("🙂"), Keyed::Handled, "ab 🙂cd", 7),
            (Key::Backspace, Keyed::Handled, "abcd", 2),
            (Key::LeftArrow, Keyed::Handled, "ab cd", 2),
            (Key::RightArrow, Keyed::Handled, "ab cd", 4),
            (Key::PreviousWord, Keyed::Handled, "ab cd", 0),
            (Key::NextWord, Keyed::Handled, "ab cd", 5),
            (Key::Delete, Keyed::Ignored, "ab cd", 3),
            (Key::Escape, Keyed::Ignored, "ab cd", 3),
        ];
        for &(k, keyed, text, cursor) in cases {
            let mut b = buffer("ab cd", 3);
            let mut state = editing;
            state.goal = Some((3, 40));
            assert_eq!(press(&mut b, &mut state, k), keyed, "{k:?}");
            assert_eq!((b.text(), b.cursor()), (text, cursor), "{k:?}");
            assert!(state.editing, "{k:?}");
            assert_eq!(state.goal, None, "{k:?}");
        }
    }

    #[test]
    fn enter_while_editing() {
        let mut b = buffer("ab", 2);
        let mut state = State {
            editing: true,
            ..State::default()
        };
        assert_eq!(
            key(Some(&mut b), &mut state, Key::Enter, setting(200, 3, true)),
            Keyed::Submit
        );
        assert!(!state.editing);

        // Without a submit handler, Enter goes on and editing stays.
        let mut state = State {
            editing: true,
            ..State::default()
        };
        assert_eq!(
            key(Some(&mut b), &mut state, Key::Enter, setting(200, 3, false)),
            Keyed::Ignored
        );
        assert!(state.editing);
        assert_eq!(b.text(), "ab");
    }

    #[test]
    fn backspace_on_empty_ends_editing() {
        let mut b = buffer("", 0);
        let mut state = State {
            editing: true,
            ..State::default()
        };
        assert_eq!(press(&mut b, &mut state, Key::Backspace), Keyed::Handled);
        assert!(!state.editing);
    }

    #[test]
    fn no_buffer() {
        let s = setting(200, 3, true);
        let mut state = State {
            editing: true,
            ..State::default()
        };
        for k in [Key::Character('x'), Key::Backspace, Key::UpArrow] {
            assert_eq!(key::<Text>(None, &mut state, k, s), Keyed::Ignored);
            assert!(state.editing);
        }
        // Enter still submits: the handler runs without the buffer.
        assert_eq!(key::<Text>(None, &mut state, Key::Enter, s), Keyed::Submit);

        // A character starts editing even with nothing to type into.
        let mut state = State::default();
        assert_eq!(
            key::<Text>(None, &mut state, Key::Character('x'), s),
            Keyed::Ignored
        );
        assert!(state.editing);
    }

    #[test]
    fn line_moves_keep_the_goal() {
        // Lines "abcdef\n" 0..7, "ab\n" 7..10, "abcdef" 10..16.
        let text = "abcdef\nab\nabcdef";
        let mut b = buffer(text, 5);
        let mut state = State {
            editing: true,
            ..State::default()
        };
        assert_eq!(press(&mut b, &mut state, Key::DownArrow), Keyed::Handled);
        assert_eq!(b.cursor(), 9);
        assert_eq!(state.goal, Some((9, 30)));
        assert_eq!(press(&mut b, &mut state, Key::DownArrow), Keyed::Handled);
        assert_eq!(b.cursor(), 15);
        assert_eq!(state.goal, Some((15, 30)));

        // From the last line down is not taken, and changes nothing.
        assert_eq!(press(&mut b, &mut state, Key::DownArrow), Keyed::Ignored);
        assert_eq!((b.cursor(), state.goal), (15, Some((15, 30))));

        assert_eq!(press(&mut b, &mut state, Key::UpArrow), Keyed::Handled);
        assert_eq!(press(&mut b, &mut state, Key::UpArrow), Keyed::Handled);
        assert_eq!(b.cursor(), 5);
        assert_eq!(press(&mut b, &mut state, Key::UpArrow), Keyed::Ignored);
        assert_eq!(b.cursor(), 5);
    }

    #[test]
    fn line_moves_drop_a_stale_goal() {
        let text = "abcdef\nab\nabcdef";
        let mut b = buffer(text, 9);
        let mut state = State {
            editing: true,
            // A goal for another cursor is not kept.
            goal: Some((5, 30)),
            first: 0,
        };
        assert_eq!(press(&mut b, &mut state, Key::DownArrow), Keyed::Handled);
        assert_eq!(b.cursor(), 12);
        assert_eq!(state.goal, Some((12, 12)));

        // Another key resets the goal.
        let mut b = buffer(text, 9);
        let mut state = State {
            editing: true,
            goal: Some((9, 30)),
            first: 0,
        };
        assert_eq!(press(&mut b, &mut state, Key::RightArrow), Keyed::Handled);
        assert_eq!(state.goal, None);
    }

    #[test]
    fn scroll_bar_room_only_past_max_lines() {
        // 36 wide: fits in 40, not in the 30 left beside a scroll bar.
        let mut out = Vec::new();
        let mut state = State::default();
        let laid = layout(
            "aaaaaa\nb\nc",
            0,
            &mut state,
            setting(40, 3, false),
            &mut out,
        );
        assert_eq!(laid.scrolled, None);
        assert_eq!(laid.height, 36);
        assert_eq!(out.len(), 3);
        assert_eq!(
            out[0],
            Line {
                start: 0,
                end: 7,
                width: 36
            }
        );

        // Longer than two lines: wrapped at 30, the long line breaks.
        let s = setting(40, 2, false);
        assert_eq!(s.wrap("aaaaaa\nb\nc"), 30);
        assert_eq!(setting(40, 3, false).wrap("aaaaaa\nb\nc"), 40);
        out.clear();
        let mut state = State::default();
        let laid = layout("aaaaaa\nb\nc", 0, &mut state, s, &mut out);
        assert_eq!(laid.scrolled, Some((0, 2, 4)));
        assert_eq!(laid.height, 24);
        assert_eq!(
            out,
            vec![
                Line {
                    start: 0,
                    end: 5,
                    width: 30
                },
                Line {
                    start: 5,
                    end: 7,
                    width: 6
                },
            ]
        );
    }

    #[test]
    fn scrolls_to_the_caret() {
        let text = "1\n2\n3\n4\n5";
        let s = setting(100, 2, false);
        let mut out = Vec::new();

        let mut state = State::default();
        let laid = layout(text, text.len(), &mut state, s, &mut out);
        assert_eq!(state.first, 3);
        assert_eq!(laid.scrolled, Some((3, 2, 5)));
        assert_eq!(
            out,
            vec![
                Line {
                    start: 6,
                    end: 8,
                    width: 6
                },
                Line {
                    start: 8,
                    end: 9,
                    width: 6
                },
            ]
        );

        // Back up to the caret on the first line.
        out.clear();
        layout(text, 0, &mut state, s, &mut out);
        assert_eq!(state.first, 0);
        assert_eq!(out[0].start, 0);

        // A caret already in view does not scroll.
        state.first = 1;
        layout(text, 4, &mut state, s, &mut out);
        assert_eq!(state.first, 1);

        // A stored first line past the end comes back, then to the caret.
        state.first = 10;
        layout(text, 4, &mut state, s, &mut out);
        assert_eq!(state.first, 2);
        state.first = 10;
        layout(text, 2, &mut state, s, &mut out);
        assert_eq!(state.first, 1);
    }

    #[test]
    fn empty_text_is_one_line() {
        let mut out = Vec::new();
        let mut state = State {
            editing: true,
            ..State::default()
        };
        let laid = layout("", 0, &mut state, setting(100, 3, false), &mut out);
        assert_eq!(laid.height, 12);
        assert_eq!(laid.scrolled, None);
        assert_eq!(laid.caret, Some(r(0, 0, CARET, 12)));
        assert_eq!(out, vec![Line::default()]);
    }

    #[test]
    fn caret_rect() {
        let mut out = Vec::new();
        let mut state = State {
            editing: true,
            ..State::default()
        };
        let laid = layout("ab\ncd", 4, &mut state, setting(100, 3, false), &mut out);
        assert_eq!(laid.caret, Some(r(6, 12, CARET, 12)));

        // Kept inside the wrap width.
        let laid = layout("aaaaa", 5, &mut state, setting(30, 1, false), &mut out);
        assert_eq!(laid.caret, Some(r(28, 0, CARET, 12)));

        // Relative to the first line shown.
        let laid = layout("1\n2\n3", 5, &mut state, setting(100, 2, false), &mut out);
        assert_eq!(state.first, 1);
        assert_eq!(laid.caret, Some(r(6, 12, CARET, 12)));

        // None while not editing.
        state.editing = false;
        let laid = layout("ab", 1, &mut state, setting(100, 3, false), &mut out);
        assert_eq!(laid.caret, None);
    }

    #[test]
    fn layout_takes_any_cursor() {
        let mut out = Vec::new();
        let mut state = State {
            editing: true,
            ..State::default()
        };
        // Past the end, and inside a character.
        let laid = layout("aé", 99, &mut state, setting(100, 3, false), &mut out);
        assert_eq!(laid.caret, Some(r(12, 0, CARET, 12)));
        let laid = layout("aé", 2, &mut state, setting(100, 3, false), &mut out);
        assert_eq!(laid.caret, Some(r(6, 0, CARET, 12)));
        // Zero lines is one.
        let laid = layout("a\nb", 0, &mut state, setting(100, 0, false), &mut out);
        assert_eq!(laid.scrolled, Some((0, 1, 2)));
    }

    #[test]
    fn tap_places_the_caret() {
        let text = "abc\ndef\nghi";
        let s = setting(100, 2, false);
        let mut b = buffer(text, 0);
        let mut state = State {
            editing: true,
            goal: Some((0, 5)),
            first: 1,
        };
        // Line 1 + 14 / 12 = 2, nearest 13 across is after "gh".
        tap(&mut b, &mut state, Point::new(13, 14), s);
        assert_eq!(b.cursor(), 10);
        assert_eq!(state.goal, None);

        // Above or left of the area is its first line shown, its start.
        tap(&mut b, &mut state, Point::new(-5, -5), s);
        assert_eq!(b.cursor(), 4);

        // Below the last line is the last line; past its end is its end.
        tap(&mut b, &mut state, Point::new(500, 500), s);
        assert_eq!(b.cursor(), text.len());

        // A line ends before its newline.
        tap(&mut b, &mut state, Point::new(500, 0), s);
        assert_eq!(b.cursor(), 7);
    }

    #[test]
    fn natural_width_is_the_widest_line_and_caret() {
        let s = setting(0, 1, false);
        assert_eq!(natural_width("ab\nabcd", s), 24 + CARET);
        assert_eq!(natural_width("abcd\nab\n", s), 24 + CARET);
        assert_eq!(natural_width("", s), CARET);
        // Never wrapped.
        assert_eq!(natural_width("ab cd ef gh", s), 66 + CARET);
    }

    #[test]
    fn clusters_placed_line_by_line() {
        let text = "ab  \ncd";
        let lines = [
            Line {
                start: 0,
                end: 5,
                width: 12,
            },
            Line {
                start: 5,
                end: 7,
                width: 12,
            },
        ];
        let placed: Vec<_> = placed_clusters(
            text,
            &lines,
            setting(100, 2, false),
            100,
            Point::new(10, 20),
        )
        .collect();
        assert_eq!(
            placed,
            vec![
                ("a", Point::new(10, 20)),
                ("b", Point::new(16, 20)),
                ("c", Point::new(10, 32)),
                ("d", Point::new(16, 32)),
            ]
        );

        // A range outside the text draws nothing.
        let bad = [Line {
            start: 3,
            end: 99,
            width: 0,
        }];
        assert_eq!(
            placed_clusters(text, &bad, setting(100, 2, false), 100, Point::ZERO).count(),
            0
        );
    }

    /// A field's own caret width: the caret is that wide, kept inside the
    /// wrap width by it, and counted in the field's natural width.
    #[test]
    fn a_wider_caret() {
        let s = Setting {
            caret: 3,
            ..setting(30, 1, false)
        };
        let mut out = Vec::new();
        let mut state = State {
            editing: true,
            ..State::default()
        };
        let laid = layout("ab", 2, &mut state, s, &mut out);
        assert_eq!(laid.caret, Some(r(12, 0, 3, 12)));
        let laid = layout("aaaaa", 5, &mut state, s, &mut out);
        assert_eq!(laid.caret, Some(r(27, 0, 3, 12)));
        assert_eq!(natural_width("ab", s), 12 + 3);
    }

    /// Aligned right, a line and the caret's room after it end at the
    /// wrap width: the caret, the clusters and a tap all lie there.
    #[test]
    fn aligned_right() {
        let s = Setting {
            caret: 3,
            align: TextAlign::Right,
            ..setting(100, 1, false)
        };
        let mut out = Vec::new();
        let mut state = State {
            editing: true,
            ..State::default()
        };
        // "abc" is 18 wide: it starts at 100 - 18 - 3 = 79.
        let laid = layout("abc", 3, &mut state, s, &mut out);
        assert_eq!(laid.caret, Some(r(97, 0, 3, 12)));
        let laid = layout("abc", 1, &mut state, s, &mut out);
        assert_eq!(laid.caret, Some(r(85, 0, 3, 12)));
        let placed: Vec<_> =
            placed_clusters("abc", &out[out.len() - 1..], s, 100, Point::new(10, 0))
                .map(|(_, at)| at.x)
                .collect();
        assert_eq!(placed, vec![89, 95, 101]);

        // A tap is taken from where the line starts.
        let mut b = buffer("abc", 0);
        tap(&mut b, &mut state, Point::new(92, 4), s);
        assert_eq!(b.cursor(), 2);
        // Left of the text is its start; right of it, its end.
        tap(&mut b, &mut state, Point::new(10, 4), s);
        assert_eq!(b.cursor(), 0);
        tap(&mut b, &mut state, Point::new(99, 4), s);
        assert_eq!(b.cursor(), 3);

        // Centered, it starts halfway into the room.
        let centered = Setting {
            align: TextAlign::Center,
            ..s
        };
        let laid = layout("abc", 0, &mut state, centered, &mut out);
        assert_eq!(laid.caret, Some(r(39, 0, 3, 12)));
    }

    #[test]
    fn scroll_bar_geometry() {
        let area = r(10, 20, 100, 36);
        assert_eq!(
            scroll_bar(area, (3, 2, 5)),
            (r(107, 20, 3, 36), r(107, 41, 3, 14))
        );
        // A thumb is never shorter than the bar is wide.
        assert_eq!(
            scroll_bar(area, (0, 1, 100)),
            (r(107, 20, 3, 36), r(107, 20, 3, 3))
        );
        // Nor does it run past the track's end.
        assert_eq!(scroll_bar(area, (99, 1, 100)).1, r(107, 53, 3, 3));
        // A track shorter than a thumb holds what it can.
        assert_eq!(scroll_bar(r(0, 0, 10, 2), (1, 1, 2)).1, r(7, 0, 3, 2));
    }
}
