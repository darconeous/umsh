//! A message that came in part: torn where a part of it is missing, with a
//! label at the tear.

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Painter, Rect};
use umsh_text::gaps::{Piece, Pieces};

use super::super::{Ui, icon, line};
use super::bubble::{BUBBLE_PAD_X, BUBBLE_PAD_Y, Look, bubble_max, quote_width, quoted};
use crate::board::Metrics;
use crate::message_text::advance;
use crate::model::{Gaps, Message, MessageId, Parts, State};
use crate::nav::{ARRIVING_DOTS, keys};
use crate::{font, theme};

/// Between a torn edge and the label beside it.
const LABEL_GAP: u32 = 1;
const LABEL: &str = "Part missing";
/// The arrow before the label, and the gap after it.
const ARROW: u32 = 12 + 3;

/// What a message's gaps say of the parts missing there.
#[derive(Clone, Copy)]
pub(super) struct Labels<'a> {
    pub(super) state: &'a State,
    message: MessageId,
    coming: bool,
    askable: bool,
}

impl<'a> Labels<'a> {
    pub(super) fn new(state: &'a State, message: MessageId, parts: Parts) -> Self {
        Self {
            state,
            message,
            coming: parts.coming,
            askable: parts.askable,
        }
    }

    /// The widest any is.
    pub(super) fn width(&self) -> u32 {
        let label = advance(LABEL, &font::SEMIBOLD, self.state.metrics().small);
        label + if self.askable { ARROW } else { 0 }
    }

    /// The label of the message's `gap`th gap, across `width`: dots while
    /// its part is still to come, else that it is missing, in the accent
    /// where it can be asked for.
    #[inline(never)]
    pub(super) fn row(&self, ui: &mut Ui, gap: usize, unavailable: bool, width: u32) {
        let m = self.state.metrics();
        ui.stack(|ui| {
            if self.coming && !unavailable {
                self.dots(ui, gap);
                return;
            }
            let asks = self.askable && !unavailable;
            let color = if asks {
                theme::ACCENT
            } else {
                theme::TEXT_SECONDARY
            };
            ui.row(|ui| {
                if asks {
                    ui.mask(&icon::ARROW_DOWN).color(color);
                }
                line(ui, LABEL, &font::SEMIBOLD, m.small, color);
            })
            .gap(ARROW - 12);
        })
        .size(width, m.small + 4)
        .margin_y(LABEL_GAP);
    }

    /// Dots lit one after another, in a canvas, so that their steps paint
    /// it alone.
    fn dots(&self, ui: &mut Ui, gap: usize) {
        let key = keys::arriving(self.message, gap);
        // With no room for one more, it stays still.
        _ = self.state.arriving.borrow_mut().push(key);
        let dot = dot_size(self.state.metrics());
        ui.canvas(self.state.arriving_phase(), draw_dots)
            .key(key)
            .size(dot * (2 * u32::from(ARRIVING_DOTS) - 1), dot);
    }
}

/// A dot's diameter, and the gap between two.
const fn dot_size(m: &Metrics) -> u32 {
    (m.small + 4) / 4
}

fn draw_dots(state: &State, painter: &mut Painter<'_>, rect: Rect) {
    let dots = u32::from(ARRIVING_DOTS);
    let size = rect.size.height;
    for i in 0..dots {
        // The one before the lit one is fading.
        let color = match (state.arriving_phase() + dots - i) % dots {
            0 => theme::TEXT_SECONDARY,
            1 => theme::TEXT_TERTIARY,
            _ => theme::GAP_DOT,
        };
        let at = rect.origin + Point::new((2 * i * size) as i32, 0);
        painter.fill_circle(
            Rect::new(at, umsh_embedded_gui::Size::new(size, size)),
            color,
        );
    }
}

/// A message's text in its bubble, torn at its `gaps`: a stretch of the
/// bubble for each stretch of text, all as wide as the widest, with a label
/// between them. The quote of what it answers is on the first.
///
/// The width is found before laying out, for the teeth to span it.
#[inline(never)]
pub(super) fn torn_body(ui: &mut Ui, message: &Message, look: Look, gaps: &Gaps, labels: Labels) {
    let m = labels.state.metrics();
    let body = message.text.as_str();
    let (fill, color) = look.colors();
    let room = bubble_max(m) - 2 * BUBBLE_PAD_X;
    let quote = message
        .reply
        .as_ref()
        .map_or(0, |reply| quote_width(m, reply));
    let width = widest_piece(m, gaps.pieces(body), room)
        .max(labels.width())
        .max(quote.min(room))
        + 2 * BUBBLE_PAD_X;
    ui.column(|ui| {
        let mut pieces = gaps.pieces(body).peekable();
        let mut reply = message.reply.as_ref();
        let mut gap = 0;
        let mut torn = false;
        while let Some(piece) = pieces.next() {
            let text = match piece {
                Piece::Text(text) => text,
                Piece::Gap { unavailable } => {
                    labels.row(ui, gap, unavailable, width);
                    gap += 1;
                    torn = true;
                    continue;
                }
            };
            let tears = pieces.peek().is_some();
            let mut corners = look.corners();
            if torn {
                (corners.top_left, corners.top_right) = (0, 0);
                edge(ui, m, Edge::Top, fill, width);
            }
            if tears {
                (corners.bottom_left, corners.bottom_right) = (0, 0);
            }
            ui.column(|ui| {
                if let Some(reply) = reply.take() {
                    quoted(ui, m, reply, look);
                }
                ui.text(text).font(&font::REGULAR, m.body).color(color);
            })
            .align_children(Align::Start)
            .pad_x(BUBBLE_PAD_X)
            .pad_y(BUBBLE_PAD_Y)
            .width(width)
            .fill(fill)
            .radius(corners);
            if tears {
                edge(ui, m, Edge::Bottom, fill, width);
            }
        }
    });
}

/// How wide the widest line of `pieces` is, set `room` wide.
pub(super) fn widest_piece(m: &Metrics, pieces: Pieces<'_>, room: u32) -> u32 {
    pieces
        .map(|piece| match piece {
            Piece::Text(text) => widest_line(m, text, room),
            Piece::Gap { .. } => 0,
        })
        .max()
        .unwrap_or(0)
}

/// How wide the widest line of `text` is, set `room` wide and broken between
/// words. A word wider than that is broken, and fills a line.
pub(super) fn widest_line(m: &Metrics, text: &str, room: u32) -> u32 {
    let mut widest = 0;
    for line in text.split('\n') {
        let mut used = 0;
        for word in line.split_inclusive(' ') {
            let shown = word.trim_end_matches(' ');
            let width = advance(shown, &font::REGULAR, m.body);
            if used + width > room {
                used = 0;
            }
            widest = widest.max((used + width).min(room));
            used += width + advance(&word[shown.len()..], &font::REGULAR, m.body);
        }
    }
    widest
}

/// Where something is torn.
#[derive(Clone, Copy)]
pub(super) enum Edge {
    /// Along the top of what comes after the tear.
    Top,
    /// Along the bottom of what comes before it.
    Bottom,
    /// Drawn as a line, where there is no bubble to tear.
    Line,
}

/// A torn edge across `width`: a whole number of teeth, pointing down, so
/// that the edges on both sides of a tear match.
#[inline(never)]
pub(super) fn edge(ui: &mut Ui, m: &'static Metrics, edge: Edge, color: Rgb565, width: u32) {
    let height = match edge {
        Edge::Top | Edge::Bottom => m.tooth.height,
        Edge::Line => m.tooth.height + 2,
    };
    ui.canvas(edge as u32, move |state, painter, rect| {
        let m = state.metrics();
        // A few pixels of a row at a time.
        let mut row = [0; 32];
        for y in 0..rect.size.height {
            for x in (0..rect.size.width).step_by(row.len()) {
                let len = row.len().min((rect.size.width - x) as usize);
                for (i, cover) in (x..).zip(&mut row[..len]) {
                    *cover = edge.cover(tooth(m, i, rect.size.width), y);
                }
                let at = rect.origin + Point::new(x as i32, y as i32);
                painter.coverage_span(at, &row[..len], color);
            }
        }
    })
    .size(width, height);
}

/// How far down the edge is at the middle of column `x` of `width`, in
/// 255ths of a pixel.
fn tooth(m: &Metrics, x: u32, width: u32) -> i32 {
    let teeth = ((width + m.tooth.width / 2) / m.tooth.width).max(2);
    // Where in its tooth the column is, of 0 to twice the width.
    let along = (2 * x + 1) * teeth % (2 * width);
    let depth = width - along.abs_diff(width);
    (depth * m.tooth.height * 255 / width) as i32
}

impl Edge {
    /// How much of the pixel `y` down is drawn where the edge is `depth`
    /// down its teeth, in 255ths.
    fn cover(self, depth: i32, y: u32) -> u8 {
        let above = depth - y as i32 * 255;
        let cover = match self {
            Self::Bottom => above,
            Self::Top => 255 - above,
            // A pixel and a quarter up and down, from the line's middle to
            // the pixel's: the line starts half a pixel in.
            Self::Line => 320 - (above + 127).abs(),
        };
        cover.clamp(0, 255) as u8
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;
    use crate::board::Board;

    const BOARDS: [&Board; 2] = [&Board::PAGER, &Board::TDECK];

    /// The edges on both sides of a tear mate: what one draws the other
    /// leaves, at any width.
    #[test]
    fn torn_edges_match() {
        for m in BOARDS.map(|board| &board.metrics) {
            for width in 40..=bubble_max(m) {
                for x in 0..width {
                    let depth = tooth(m, x, width);
                    for y in 0..m.tooth.height {
                        let (above, below) =
                            (Edge::Bottom.cover(depth, y), Edge::Top.cover(depth, y));
                        assert_eq!(above, 255 - below, "{x},{y} of {width}");
                    }
                }
            }
        }
    }

    /// A tear is a whole number of teeth, the same from either side, and
    /// never fewer than two.
    #[test]
    fn a_tear_is_whole_teeth() {
        for m in BOARDS.map(|board| &board.metrics) {
            for width in 20..=bubble_max(m) {
                let depths: Vec<_> = (0..width).map(|x| tooth(m, x, width)).collect();
                let back: Vec<_> = depths.iter().rev().copied().collect();
                assert_eq!(depths, back, "{width}");
                let tips = (1..width as usize - 1)
                    .filter(|&x| depths[x - 1] < depths[x] && depths[x] >= depths[x + 1])
                    .count();
                let teeth = width as f32 / m.tooth.width as f32;
                assert!(
                    tips >= 2 && (tips as f32 - teeth).abs() < 2.0,
                    "{tips} in {width}"
                );
            }
        }
    }

    /// The widest line is found where the text breaks at the room it has.
    #[test]
    fn the_widest_line_is_measured_as_it_is_set() {
        let m = &Board::PAGER.metrics;
        let width = |text: &str| advance(text, &font::REGULAR, m.body);
        assert_eq!(widest_line(m, "one line", 300), width("one line"));
        assert_eq!(
            widest_line(m, "first\nand second", 300),
            width("and second")
        );
        let room = width("bring boots and");
        assert_eq!(widest_line(m, "bring boots and gloves", room), room);
        let room = room - 1;
        assert_eq!(
            widest_line(m, "bring boots and gloves", room),
            width("bring boots")
        );
        assert_eq!(widest_line(m, "unbrokenaddress", 30), 30);
        assert_eq!(widest_line(m, "", 30), 0);
    }
}
