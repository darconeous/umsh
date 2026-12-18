//! Drawing into the frame: a handful of primitives over a big-endian RGB565
//! buffer, all clipped.
//!
//! The engine paints nodes through these, and so do a [`Font`] and a
//! canvas node. Each works a span at a time; only a curve's edge goes a
//! pixel at a time.
//!
//! Circles and rounded corners are antialiased, their edge pixels blended
//! by how much of each they cover; straight edges are whole pixels. Of a
//! rounded rectangle, the pixels at least half covered are the ones
//! `embedded-graphics` 0.8 draws. Corners that share a row or a column are
//! not smoothed: a pixel is in or out by its rule.
//!
//! [`Font`]: crate::Font

use core::ops::Range;

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::IntoStorage;

use crate::geometry::{Point, Rect, Size};
use crate::image::{Bitmap, Mask};
use crate::style::Corners;

/// The frame the engine paints: big-endian RGB565, rows top to bottom, as
/// the panels take it.
#[derive(Debug)]
pub struct Framebuffer<'a> {
    pixels: &'a mut [u8],
    size: Size,
}

impl<'a> Framebuffer<'a> {
    /// The frame `width` by `height` in `pixels`, or `None` if `pixels` is
    /// not the length that size takes.
    #[must_use]
    pub fn new(pixels: &'a mut [u8], width: u32, height: u32) -> Option<Self> {
        let len = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(2))?;
        (pixels.len() == len).then_some(Self {
            pixels,
            size: Size::new(width, height),
        })
    }

    #[must_use]
    pub const fn size(&self) -> Size {
        self.size
    }

    /// The frame's bytes.
    #[must_use]
    pub fn pixels(&self) -> &[u8] {
        self.pixels
    }

    /// Copies the bytes of `rect`, which lies within the frame, into `out`,
    /// rows top to bottom, after what it holds.
    pub(crate) fn read(&self, rect: Rect, out: &mut alloc::vec::Vec<u8>) {
        let Some([l, t, r, b]) = meet(edges(rect), edges(Rect::new(Point::ZERO, self.size))) else {
            return;
        };
        let row_bytes = 2 * self.size.width as usize;
        for y in t..b {
            let start = index(y) * row_bytes + 2 * index(l);
            out.extend_from_slice(&self.pixels[start..start + 2 * index(r - l)]);
        }
    }

    /// A painter over all of the frame.
    #[must_use]
    pub fn painter(&mut self) -> Painter<'_> {
        Painter {
            clip: Rect::new(Point::ZERO, self.size),
            size: self.size,
            pixels: self.pixels,
            alpha: 255,
        }
    }
}

/// Draws into a [`Framebuffer`], within a clip rectangle.
///
/// Positions are the screen's. A painter given to a font or a canvas is
/// already clipped to what it may draw in.
#[derive(Debug)]
pub struct Painter<'a> {
    pixels: &'a mut [u8],
    size: Size,
    /// Always within the frame.
    clip: Rect,
    /// What every primitive's alpha is scaled by: 255 draws as given.
    alpha: u8,
}

impl Painter<'_> {
    /// What is drawn in: nothing outside it changes.
    #[must_use]
    pub const fn clip(&self) -> Rect {
        self.clip
    }

    /// A painter drawing into the same frame, limited to `rect` as well as
    /// this one's clip.
    #[must_use]
    pub fn clip_to(&mut self, rect: Rect) -> Painter<'_> {
        let clip =
            meet(edges(self.clip), edges(rect)).map_or_else(Rect::default, |[l, t, r, b]| {
                // Within the old clip, so within the frame: every edge fits.
                Rect::from_edges(l as i32, t as i32, r as i32, b as i32)
            });
        Painter {
            clip,
            size: self.size,
            pixels: self.pixels,
            alpha: self.alpha,
        }
    }

    /// A painter drawing into the same frame and clip, everything it draws
    /// faded by `opacity`, 0 (invisible) to 255 (as drawn), on top of this
    /// one's.
    #[must_use]
    pub(crate) fn with_opacity(&mut self, opacity: u8) -> Painter<'_> {
        Painter {
            clip: self.clip,
            size: self.size,
            pixels: self.pixels,
            alpha: scale(self.alpha, opacity),
        }
    }

    /// Fills `rect`, its corners rounded by `corners`.
    pub fn fill(&mut self, rect: Rect, corners: Corners, color: Rgb565) {
        let shape = RoundedRect::new(edges(rect), radii(corners));
        let pattern = pattern(color);
        for y in self.rows(shape.top, shape.bottom) {
            match shape.run(y) {
                Some(run) => self.paint_run(y, run, None, pattern),
                None => {
                    let (x0, x1) = shape.span(y);
                    self.paint_span(y, x0, x1, pattern);
                }
            }
        }
    }

    /// Strokes the inside edge of `rect`, `width` wide, its corners
    /// rounded by `corners`.
    ///
    /// A rectangle too narrow or too short to leave a hole is filled, as is
    /// any row the hole holds no pixel of. (`embedded-graphics` drops the
    /// stroke from such rows instead.)
    pub fn stroke(&mut self, rect: Rect, corners: Corners, width: u32, color: Rgb565) {
        if width == 0 {
            return;
        }
        let outer_edges = edges(rect);
        let outer = RoundedRect::new(outer_edges, radii(corners));
        let w = i64::from(width);
        let [left, top, right, bottom] = outer_edges;
        let inner = (right - left > 2 * w && bottom - top > 2 * w).then(|| {
            RoundedRect::new(
                [left + w, top + w, right - w, bottom - w],
                radii(corners).map(|r| r.saturating_sub(u64::from(width))),
            )
        });
        // Smoothed only if the hole is too.
        let smooth = inner.as_ref().is_none_or(|inner| inner.discs.is_some());
        let pattern = pattern(color);
        for y in self.rows(outer.top, outer.bottom) {
            let inner = inner
                .as_ref()
                .filter(|inner| (inner.top..inner.bottom).contains(&y));
            if let Some(run) = outer.run(y).filter(|_| smooth) {
                let hole = inner.and_then(|inner| inner.run(y));
                self.paint_run(y, run, hole, pattern);
                continue;
            }
            let (x0, x1) = outer.span(y);
            match inner.and_then(|inner| inner.held(y, x0, x1)) {
                Some((hole0, hole1)) => {
                    self.paint_span(y, x0, hole0, pattern);
                    self.paint_span(y, hole1, x1, pattern);
                }
                None => self.paint_span(y, x0, x1, pattern),
            }
        }
    }

    /// Fills the circle inside `rect`, its edge smoothed.
    pub fn fill_circle(&mut self, rect: Rect, color: Rgb565) {
        let (top, circle) = Disc::inscribed(rect);
        let pattern = pattern(color);
        for y in self.rows(top, top + circle.diameter) {
            if let Some(run) = circle.row(y) {
                self.paint_run(y, run, None, pattern);
            }
        }
    }

    /// Strokes the inside edge of the circle inside `rect`, `width` wide,
    /// both its edges smoothed. A stroke as wide as the radius is a fill.
    pub fn stroke_circle(&mut self, rect: Rect, width: u32, color: Rgb565) {
        if width == 0 {
            return;
        }
        let (top, circle) = Disc::inscribed(rect);
        // The hole shares the circle's center.
        let hole = circle.diameter - 2 * i64::from(width);
        if hole <= 0 {
            return self.fill_circle(rect, color);
        }
        let hole = circle.within(hole);
        let pattern = pattern(color);
        for y in self.rows(top, top + circle.diameter) {
            if let Some(run) = circle.row(y) {
                self.paint_run(y, run, hole.row(y), pattern);
            }
        }
    }

    /// Draws `mask` in `color`, its top left at `at`.
    pub fn mask(&mut self, mask: &Mask, at: Point, color: Rgb565) {
        let alpha = self.alpha;
        if alpha == 0 {
            return;
        }
        let Size { width, height } = mask.size();
        let stride = (width as usize).div_ceil(2);
        let (ax, ay) = (i64::from(at.x), i64::from(at.y));
        let pattern = pattern(color);
        for y in self.rows(ay, ay + i64::from(height)) {
            let start = index(y - ay) * stride;
            let Some(row) = mask.data().get(start..start + stride) else {
                return;
            };
            let Some((bytes, x)) = self.span_mut(y, ax, ax + i64::from(width)) else {
                continue;
            };
            // Two levels a byte, the left one high; the row holds at least
            // `width` of them, so it outlasts the span.
            let levels = row
                .iter()
                .flat_map(|&byte| [byte >> 4, byte & 0x0f])
                .skip(index(x - ax));
            for (level, pixel) in levels.zip(bytes.as_chunks_mut::<2>().0) {
                if level != 0 {
                    blend_into(pixel, pattern, scale(level * 17, alpha));
                }
            }
        }
    }

    /// Draws `bitmap`, its top left at `at`.
    pub fn bitmap(&mut self, bitmap: &Bitmap, at: Point) {
        self.pixels(bitmap.data(), bitmap.size(), at);
    }

    /// Draws `data`, `size` of big-endian RGB565, its top left at `at`: a
    /// [`bitmap`](Self::bitmap) whose pixels are not an asset's, such as a
    /// decoded map tile. Rows `data` stops short of are left as they are.
    pub fn rgb565(&mut self, data: &[u8], size: Size, at: Point) {
        self.pixels(data, size, at);
    }

    /// Draws `from`, a part of `data` (`size` of big-endian RGB565),
    /// enlarged `scale` times without smoothing, its top left at `at`: a
    /// tile from a shallower zoom standing in for a deeper one. The part of
    /// `from` outside `data` is not drawn; a `scale` of 0 draws nothing.
    pub fn rgb565_scaled(&mut self, data: &[u8], size: Size, from: Rect, scale: u32, at: Point) {
        let alpha = self.alpha;
        if alpha == 0 || scale == 0 {
            return;
        }
        let Some([l, t, r, b]) = meet(edges(from), edges(Rect::new(Point::ZERO, size))) else {
            return;
        };
        let k = i64::from(scale);
        // Where the part within `data` lands.
        let ax = i64::from(at.x) + (l - i64::from(from.origin.x)) * k;
        let ay = i64::from(at.y) + (t - i64::from(from.origin.y)) * k;
        let stride = 2 * size.width as usize;
        for y in self.rows(ay, ay + (b - t) * k) {
            let Some((bytes, x)) = self.span_mut(y, ax, ax + (r - l) * k) else {
                continue;
            };
            let row = index(t + (y - ay) / k) * stride;
            let skip = x - ax;
            let first = index(l + skip / k);
            let Some(source) = data.get(row + 2 * first..row + 2 * index(r)) else {
                return;
            };
            // The first source pixel may be partly clipped away.
            let mut left = index(k - skip % k);
            let mut from = source.as_chunks::<2>().0.iter();
            let mut pixel = from.next().unwrap_or(&[0, 0]);
            for out in bytes.as_chunks_mut::<2>().0 {
                if left == 0 {
                    // The span is within the part, so the row outlasts it.
                    pixel = from.next().unwrap_or(pixel);
                    left = index(k);
                }
                left -= 1;
                if alpha == 255 {
                    *out = *pixel;
                } else {
                    blend_into(out, *pixel, alpha);
                }
            }
        }
    }

    /// Blends `pixels`, the frame's bytes over `rect` as they were, over
    /// what the frame holds there now, by `alpha`: 0 leaves the frame, 255
    /// puts them back as they were.
    pub(crate) fn blend_rows(&mut self, rect: Rect, pixels: &[u8], alpha: u8) {
        self.with_opacity(alpha)
            .pixels(pixels, rect.size, rect.origin);
    }

    /// Draws `data`, `size` of big-endian RGB565, its top left at `at`.
    fn pixels(&mut self, data: &[u8], size: Size, at: Point) {
        let alpha = self.alpha;
        if alpha == 0 {
            return;
        }
        let Size { width, height } = size;
        let stride = 2 * width as usize;
        let (ax, ay) = (i64::from(at.x), i64::from(at.y));
        for y in self.rows(ay, ay + i64::from(height)) {
            let Some((bytes, x)) = self.span_mut(y, ax, ax + i64::from(width)) else {
                continue;
            };
            let start = index(y - ay) * stride + 2 * index(x - ax);
            let Some(source) = data.get(start..start + bytes.len()) else {
                return;
            };
            if alpha == 255 {
                bytes.copy_from_slice(source);
            } else {
                for (pixel, from) in bytes
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(source.as_chunks::<2>().0)
                {
                    blend_into(pixel, *from, alpha);
                }
            }
        }
    }

    /// Blends `color` into one row of pixels from `at` rightward, by each
    /// of `coverage`, 0 (none) to 255 (all): a glyph's row.
    pub fn coverage_span(&mut self, at: Point, coverage: &[u8], color: Rgb565) {
        let alpha = self.alpha;
        if alpha == 0 {
            return;
        }
        let ax = i64::from(at.x);
        let end = ax.saturating_add(i64::try_from(coverage.len()).unwrap_or(i64::MAX));
        let Some((bytes, x)) = self.span_mut(i64::from(at.y), ax, end) else {
            return;
        };
        let pattern = pattern(color);
        let coverage = coverage.get(index(x - ax)..).unwrap_or_default();
        for (pixel, &cover) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(coverage) {
            // Opaque, as text nearly always is, the coverage is the alpha.
            let cover = if alpha == 255 {
                cover
            } else {
                scale(cover, alpha)
            };
            match cover {
                0 => {}
                255 => *pixel = pattern,
                a => blend_into(pixel, pattern, a),
            }
        }
    }

    /// One row of a palette image from `at` rightward: each of `indices`
    /// names an entry of `palette`, a color and its alpha, 0 (none) to 255
    /// (all), blended in. An index past the palette draws nothing. A row of
    /// an emoji.
    pub fn palette_span(&mut self, at: Point, indices: &[u8], palette: &[(Rgb565, u8)]) {
        let alpha = self.alpha;
        if alpha == 0 {
            return;
        }
        let ax = i64::from(at.x);
        let end = ax.saturating_add(i64::try_from(indices.len()).unwrap_or(i64::MAX));
        let Some((bytes, x)) = self.span_mut(i64::from(at.y), ax, end) else {
            return;
        };
        let indices = indices.get(index(x - ax)..).unwrap_or_default();
        for (pixel, &i) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(indices) {
            if let Some(&(color, entry_alpha)) = palette.get(usize::from(i)) {
                blend_into(pixel, pattern(color), scale(entry_alpha, alpha));
            }
        }
    }

    /// Copies what `from` holds to `to`, overlapping or not: content moved
    /// whole, as a scroll moves it.
    ///
    /// Only what lies in the frame is read, and only the clip is written.
    /// Opacity does not apply: pixels are moved as they are.
    pub fn copy(&mut self, from: Rect, to: Point) {
        let frame = [
            0,
            0,
            i64::from(self.size.width),
            i64::from(self.size.height),
        ];
        let Some(source) = meet(edges(from), frame) else {
            return;
        };
        let dx = i64::from(to.x) - i64::from(from.origin.x);
        let dy = i64::from(to.y) - i64::from(from.origin.y);
        let [l, t, r, b] = source;
        let Some([l, t, r, b]) = meet([l + dx, t + dy, r + dx, b + dy], edges(self.clip)) else {
            return;
        };
        // Every row is in the frame on both sides now.
        let row_bytes = 2 * self.size.width as usize;
        let len = 2 * index(r - l);
        let copy_row = |pixels: &mut [u8], y: i64| {
            let to = index(y) * row_bytes + 2 * index(l);
            let from = index(y - dy) * row_bytes + 2 * index(l - dx);
            if dy == 0 {
                pixels.copy_within(from..from + len, to);
                return;
            }
            // Rows apart do not overlap: a copy, not a move. On the ESP32-S3
            // both are the ROM's, whose memcpy copies words and whose
            // memmove copies bytes.
            if from < to {
                let (source, rest) = pixels.split_at_mut(to);
                rest[..len].copy_from_slice(&source[from..from + len]);
            } else {
                let (rest, source) = pixels.split_at_mut(from);
                rest[to..to + len].copy_from_slice(&source[..len]);
            }
        };
        // Rows moving down are copied bottom first, so none is overwritten
        // before it is read; within a row, `copy_within` moves as memmove.
        if dy > 0 {
            (t..b).rev().for_each(|y| copy_row(self.pixels, y));
        } else {
            (t..b).for_each(|y| copy_row(self.pixels, y));
        }
    }

    /// The rows from `top` to one short of `bottom` that lie in the clip.
    fn rows(&self, top: i64, bottom: i64) -> Range<i64> {
        let [_, clip_top, _, clip_bottom] = edges(self.clip);
        top.max(clip_top)..bottom.min(clip_bottom)
    }

    /// The bytes of row `y` from `x0` to one short of `x1`, cut to the
    /// clip, and the column they start at; `None` where nothing is left.
    fn span_mut(&mut self, y: i64, x0: i64, x1: i64) -> Option<(&mut [u8], i64)> {
        let [left, top, right, bottom] = edges(self.clip);
        if y < top || y >= bottom {
            return None;
        }
        let (x0, x1) = (x0.max(left), x1.min(right));
        if x0 >= x1 {
            return None;
        }
        // The clip is within the frame, so the range is too.
        let row = index(y) * 2 * self.size.width as usize;
        let bytes = self
            .pixels
            .get_mut(row + 2 * index(x0)..row + 2 * index(x1))?;
        Some((bytes, x0))
    }

    /// One solid run of row `y`, faded by the painter's alpha.
    fn paint_span(&mut self, y: i64, x0: i64, x1: i64, pattern: [u8; 2]) {
        let alpha = self.alpha;
        if alpha == 0 {
            return;
        }
        let Some((bytes, _)) = self.span_mut(y, x0, x1) else {
            return;
        };
        if alpha == 255 {
            fill_pattern(bytes, pattern);
        } else {
            let blend = Blend::new(pattern, alpha);
            for pixel in bytes.as_chunks_mut::<2>().0 {
                *pixel = blend.over(*pixel);
            }
        }
    }

    /// Row `y` of a smoothed shape, solid between its edges but for
    /// `hole`, which lies within its solid run.
    fn paint_run(&mut self, y: i64, run: Run, hole: Option<Run>, pattern: [u8; 2]) {
        let [x0, solid0, solid1, x1] = run.ends;
        self.paint_edge(y, x0, solid0, pattern, run.left, false);
        match hole {
            Some(hole) => {
                let [h0, open0, open1, h1] = hole.ends.map(|x| x.clamp(solid0, solid1));
                self.paint_span(y, solid0, h0, pattern);
                self.paint_edge(y, h0, open0, pattern, hole.left, true);
                self.paint_edge(y, open1, h1, pattern, hole.right, true);
                self.paint_span(y, h1, solid1, pattern);
            }
            None => self.paint_span(y, solid0, solid1, pattern),
        }
        self.paint_edge(y, solid1, x1, pattern, run.right, false);
    }

    /// The pixels of row `y` from `x0` to one short of `x1` blended by how
    /// much of each `disc` covers, or leaves uncovered if `hole`, faded by
    /// the painter's alpha: a smoothed edge.
    fn paint_edge(
        &mut self,
        y: i64,
        x0: i64,
        x1: i64,
        pattern: [u8; 2],
        disc: Option<Disc>,
        hole: bool,
    ) {
        let alpha = self.alpha;
        let Some(disc) = disc.filter(|_| alpha > 0) else {
            return;
        };
        let Some((bytes, start)) = self.span_mut(y, x0, x1) else {
            return;
        };
        for (x, pixel) in (start..).zip(bytes.as_chunks_mut::<2>().0) {
            let cover = disc.cover(x, y);
            let cover = if hole { 255 - cover } else { cover };
            *pixel = blend_cover(*pixel, pattern, scale(cover, alpha));
        }
    }
}

/// `color` over `dst`, by `alpha`: 0 leaves `dst`, 255 is `color`, and
/// between, as [`Blend`] works it out.
#[must_use]
pub(crate) fn blend(dst: [u8; 2], color: Rgb565, alpha: u8) -> [u8; 2] {
    blend_raw(dst, pattern(color), alpha)
}

/// [`blend`], with the color as its frame bytes.
fn blend_raw(dst: [u8; 2], src: [u8; 2], alpha: u8) -> [u8; 2] {
    match alpha {
        0 => dst,
        255 => src,
        _ => Blend::new(src, alpha).over(dst),
    }
}

#[inline]
fn blend_into(pixel: &mut [u8; 2], src: [u8; 2], alpha: u8) {
    *pixel = blend_raw(*pixel, src, alpha);
}

/// `src` over `dst` by `alpha`, a smoothed edge's coverage: as
/// [`blend_raw`], each channel rounded to nearest. Rounded down, a pixel
/// nearly covered would fall a step short of the color.
fn blend_cover(dst: [u8; 2], src: [u8; 2], alpha: u8) -> [u8; 2] {
    match alpha {
        0 => dst,
        255 => src,
        _ => Blend::new(src, alpha).rounded().over(dst),
    }
}

/// One color at one alpha, to lay over many pixels.
///
/// Each channel moves from the pixel beneath toward the color by
/// `(color - beneath) * alpha / 256`, rounded down, as an animation's colors
/// are interpolated. That is `(beneath * (256 - alpha) + color * alpha) / 256`,
/// rounded down, which red and blue work out together in one 32-bit word, red
/// in its high half: neither half's sum reaches 2^13, so none carries over.
#[derive(Clone, Copy)]
struct Blend {
    /// Red and blue of the color, times alpha, as [`Blend::lanes`] places
    /// them; then green times alpha.
    red_blue: u32,
    green: u32,
    /// What is left of the pixel beneath: 256 less alpha.
    rest: u32,
}

impl Blend {
    #[inline]
    fn new(src: [u8; 2], alpha: u8) -> Self {
        let (red_blue, green) = Self::lanes(u16::from_be_bytes(src));
        let alpha = u32::from(alpha);
        Self {
            red_blue: red_blue * alpha,
            green: green * alpha,
            rest: 256 - alpha,
        }
    }

    /// The same, each channel rounded to nearest: half of 256 more in each
    /// lane, red's sum still under 2^13.
    #[inline]
    fn rounded(self) -> Self {
        Self {
            red_blue: self.red_blue + (0x80 << 16 | 0x80),
            green: self.green + 0x80,
            ..self
        }
    }

    /// Red at bit 16 and blue at bit 0 of one word, and green.
    #[inline]
    fn lanes(pixel: u16) -> (u32, u32) {
        let pixel = u32::from(pixel);
        (
            ((pixel & 0xf800) << 5) | (pixel & 0x1f),
            (pixel >> 5) & 0x3f,
        )
    }

    /// The color over `dst`.
    #[inline]
    fn over(&self, dst: [u8; 2]) -> [u8; 2] {
        let (red_blue, green) = Self::lanes(u16::from_be_bytes(dst));
        let red_blue = red_blue * self.rest + self.red_blue;
        let green = (green * self.rest + self.green) >> 8;
        let (red, blue) = (red_blue >> 24, (red_blue & 0xffff) >> 8);
        ((red << 11 | green << 5 | blue) as u16).to_be_bytes()
    }
}

/// A color as the frame holds it.
fn pattern(color: Rgb565) -> [u8; 2] {
    color.into_storage().to_be_bytes()
}

/// `a` scaled by `b`, both out of 255.
fn scale(a: u8, b: u8) -> u8 {
    // At most 255: the quotient of 255 * 255 by 255.
    (u16::from(a) * u16::from(b) / 255) as u8
}

/// Writes `pattern` over every pixel of `bytes`, which starts on a pixel.
///
/// Solid runs are most of what a frame paints, and the frame may be in
/// external RAM: the bulk goes as aligned 32-bit stores, two pixels each.
/// Not by doubling copies: an overlapping or not, `copy_within` is a
/// memmove, which on the ESP32-S3 is the ROM's, a byte at a time.
fn fill_pattern(bytes: &mut [u8], pattern: [u8; 2]) {
    // SAFETY: any four bytes are a valid `u32`.
    let (head, words, tail) = unsafe { bytes.align_to_mut::<u32>() };
    for (i, byte) in head.iter_mut().enumerate() {
        *byte = pattern[i % 2];
    }
    // The words start partway into a pixel when the head is odd, and so
    // does the tail, the words being whole pixels.
    let phase = head.len() % 2;
    let (first, second) = (pattern[phase], pattern[1 - phase]);
    words.fill(u32::from_ne_bytes([first, second, first, second]));
    for (i, byte) in tail.iter_mut().enumerate() {
        *byte = pattern[(phase + i) % 2];
    }
}

/// A non-negative coordinate or count as an index.
fn index(n: i64) -> usize {
    usize::try_from(n).unwrap_or(0)
}

/// A rectangle's left, top, right, and bottom edges, the last two one past
/// it, without overflow.
fn edges(rect: Rect) -> [i64; 4] {
    let left = i64::from(rect.origin.x);
    let top = i64::from(rect.origin.y);
    [
        left,
        top,
        left + i64::from(rect.size.width),
        top + i64::from(rect.size.height),
    ]
}

/// Where two sets of edges overlap, if anywhere.
fn meet(a: [i64; 4], b: [i64; 4]) -> Option<[i64; 4]> {
    let met = [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ];
    (met[0] < met[2] && met[1] < met[3]).then_some(met)
}

/// Corner radii, clockwise from the top left.
fn radii(corners: Corners) -> [u64; 4] {
    [
        corners.top_left,
        corners.top_right,
        corners.bottom_right,
        corners.bottom_left,
    ]
    .map(u64::from)
}

/// `embedded-graphics`' threshold for a circle `diameter` across: a pixel
/// whose doubled distance from the doubled center, squared, is under it is
/// inside.
const fn threshold(diameter: i64) -> i64 {
    if diameter <= 4 {
        diameter * diameter - diameter / 2
    } else {
        diameter * diameter
    }
}

/// The largest `a`, odd if `odd` and even if not, with `a * a < limit`.
fn half_extent(limit: i64, odd: bool) -> Option<i64> {
    if limit <= 0 {
        return None;
    }
    let mut a = (limit - 1).isqrt();
    if (a % 2 == 1) != odd {
        a -= 1;
    }
    (a >= 0).then_some(a)
}

/// A rectangle with square-radius corners, by `embedded-graphics`' rule.
///
/// Each corner is a quadrant of the circle twice its radius across. Uneven
/// radii can still overrun an edge after [`confine`], and corners can
/// overlap; rows are then resolved as `embedded-graphics` resolves them.
struct RoundedRect {
    left: i64,
    top: i64,
    right: i64,
    bottom: i64,
    /// Scaled by [`confine`]; clockwise from the top left.
    radii: [i64; 4],
    /// No two corners share a row or a column: each row is one run.
    apart: bool,
    /// With the corners apart, their circles, clockwise from the top left,
    /// to smooth them by.
    discs: Option<[Disc; 4]>,
}

impl RoundedRect {
    fn new([left, top, right, bottom]: [i64; 4], radii: [u64; 4]) -> Self {
        let width = (right - left).unsigned_abs();
        let height = (bottom - top).unsigned_abs();
        // Capped as circles are, so squared doubled distances fit.
        let radii =
            confine(radii, width, height).map(|r| r.min(u64::from(Disc::MAX_DIAMETER)) as i64);
        let [top_left, top_right, bottom_right, bottom_left] = radii;
        let (width, height) = (right - left, bottom - top);
        // Diagonal corners too: any top one with any bottom one.
        let apart = top_left.max(bottom_left) + top_right.max(bottom_right) <= width
            && top_left.max(top_right) + bottom_left.max(bottom_right) <= height;
        let discs = apart.then(|| {
            [0, 1, 2, 3].map(|corner| {
                let r = radii[corner];
                // Each in the square `2r` across in its corner.
                let x2 = if corner == 0 || corner == 3 {
                    2 * left + 2 * r - 1
                } else {
                    2 * right - 2 * r - 1
                };
                let y2 = if corner < 2 {
                    2 * top + 2 * r - 1
                } else {
                    2 * bottom - 2 * r - 1
                };
                Disc::new(x2, y2, 2 * r)
            })
        });
        Self {
            left,
            top,
            right,
            bottom,
            radii,
            apart,
            discs,
        }
    }

    /// Row `y`'s run with its corners smoothed, if the corners are apart.
    /// `y` lies in the rectangle.
    ///
    /// A corner's pixels are blended as its circle covers them, out to its
    /// inner column; the rest of the row is solid.
    fn run(&self, y: i64) -> Option<Run> {
        let discs = self.discs.as_ref()?;
        // The corner of a side whose rows hold `y`, if either's do: with
        // the corners apart, never both.
        let corner = |top: usize, bottom: usize| {
            if y < self.top + self.radii[top] {
                Some(top)
            } else if y >= self.bottom - self.radii[bottom] {
                Some(bottom)
            } else {
                None
            }
        };
        let mut ends = [self.left, self.left, self.right, self.right];
        let left = corner(0, 3).map(|c| {
            let inner = self.left + self.radii[c];
            let [x0, solid0] = discs[c]
                .run(y)
                .map_or([inner; 2], |[x0, solid0, ..]| [x0, solid0.min(inner)]);
            ends[0] = x0;
            ends[1] = solid0;
            discs[c]
        });
        let right = corner(1, 2).map(|c| {
            let inner = self.right - self.radii[c];
            let [solid1, x1] = discs[c]
                .run(y)
                .map_or([inner; 2], |[.., solid1, x1]| [solid1.max(inner), x1]);
            ends[2] = solid1;
            ends[3] = x1;
            discs[c]
        });
        Some(Run { ends, left, right })
    }

    /// [`extent`](Self::extent), the run of row `y` held within `x0..x1`:
    /// with the corners apart, simply the row's [`span`](Self::span).
    fn held(&self, y: i64, x0: i64, x1: i64) -> Option<(i64, i64)> {
        if !self.apart {
            return self.extent(y, x0, x1);
        }
        let (start, end) = self.span(y);
        let (start, end) = (start.max(x0), end.min(x1));
        (start < end).then_some((start, end))
    }

    /// The run of row `y` that the circle of the corner `corner` (0 to 3,
    /// clockwise from the top left) covers, unbounded by the rectangle, if
    /// `y` is one of that corner's rows.
    fn corner_run(&self, corner: usize, y: i64) -> Option<(i64, i64)> {
        let r = self.radii[corner];
        let row = if corner < 2 {
            y - self.top
        } else {
            self.bottom - 1 - y
        };
        if !(0..r).contains(&row) {
            return None;
        }
        let inset = corner_inset(r, row);
        Some(if corner == 0 || corner == 3 {
            (self.left + inset, self.left + 2 * r - inset)
        } else {
            (self.right - 2 * r + inset, self.right - inset)
        })
    }

    /// Row `y`'s run, from its first pixel to one past its last; empty
    /// where the corners cross. `y` lies in the rectangle.
    ///
    /// The top corner takes the rows the two corners of a side share. A
    /// side whose corner circle reaches no pixel of the row takes the
    /// rectangle's edge.
    fn span(&self, y: i64) -> (i64, i64) {
        let side = |top: usize, bottom: usize| {
            self.corner_run(top, y)
                .or_else(|| self.corner_run(bottom, y))
        };
        let x0 = side(0, 3)
            .map(|(start, _)| start)
            .filter(|&start| start < self.right)
            .unwrap_or(self.left);
        let x1 = side(1, 2)
            .map(|(_, end)| end)
            .filter(|&end| end > self.left)
            .unwrap_or(self.right);
        (x0, x1)
    }

    /// Whether the corner `corner` decides the pixel at `x` in row `y`.
    fn decides(&self, corner: usize, x: i64, y: i64) -> bool {
        let r = self.radii[corner];
        let in_rows = if corner < 2 {
            y < self.top + r
        } else {
            y >= self.bottom - r
        };
        let in_columns = if corner == 0 || corner == 3 {
            x < self.left + r
        } else {
            x >= self.right - r
        };
        in_rows && in_columns
    }

    /// The first and one past the last pixel of row `y` within `x0..x1`
    /// that the shape holds, if any. `y` lies in the rectangle.
    ///
    /// A pixel belongs to the first corner that claims it, in the order
    /// top left, top right, bottom left, bottom right, as in
    /// `embedded-graphics`; where corners overlap, the pixels held need
    /// not be one run.
    fn extent(&self, y: i64, x0: i64, x1: i64) -> Option<(i64, i64)> {
        const ORDER: [usize; 4] = [0, 1, 3, 2];
        let [top_left, top_right, bottom_right, bottom_left] = self.radii;
        let (lo, hi) = (x0.max(self.left), x1.min(self.right));
        if lo >= hi {
            return None;
        }
        // Which corner decides changes only at the corners' inner columns.
        let mut cuts = [
            lo,
            hi,
            self.left + top_left,
            self.right - top_right,
            self.left + bottom_left,
            self.right - bottom_right,
        ]
        .map(|x| x.clamp(lo, hi));
        cuts.sort_unstable();
        let mut found: Option<(i64, i64)> = None;
        for pair in cuts.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if a >= b {
                continue;
            }
            let held = match ORDER.iter().find(|&&c| self.decides(c, a, y)) {
                Some(&corner) => self
                    .corner_run(corner, y)
                    .map(|(s, e)| (s.max(a), e.min(b))),
                None => Some((a, b)),
            };
            if let Some((s, e)) = held.filter(|(s, e)| s < e) {
                found = Some(found.map_or((s, e), |(first, _)| (first, e)));
            }
        }
        found
    }
}

/// Scales every radius down by the most any edge's two radii overrun it,
/// as `embedded-graphics` does. The edge overrun most then fits; the others
/// need not.
fn confine(radii: [u64; 4], width: u64, height: u64) -> [u64; 4] {
    let [top_left, top_right, bottom_right, bottom_left] = radii;
    let mut overlap = 0;
    let mut edge = 0;
    let mut sum = 0;
    for (radii, length) in [
        (top_left + top_right, width),
        (top_right + bottom_right, height),
        (bottom_left + bottom_right, width),
        (top_left + bottom_left, height),
    ] {
        let over = radii.saturating_sub(length);
        if over > overlap {
            overlap = over;
            edge = length;
            sum = radii;
        }
    }
    if overlap > 0 && sum > 0 {
        radii.map(|r| r * edge / sum)
    } else {
        radii
    }
}

/// How many pixels of a row are outside a corner of `radius`, the row
/// `row` in from the corner's outer edge (`row < radius`).
///
/// The corner is a quadrant of the circle `2 * radius` across that sits in
/// it, by the circle rule.
fn corner_inset(r: i64, row: i64) -> i64 {
    let diameter = 2 * r;
    let dy = diameter - 1 - 2 * row;
    // The doubled center sits between pixels, so the doubled offsets are
    // odd; the quadrant always holds its innermost pixel.
    half_extent(threshold(diameter) - dy * dy, true).map_or(r, |dx| (diameter - 1 - dx) / 2)
}

/// One row of a smoothed shape: its first covered pixel, its first and
/// one past its last wholly covered one, and one past its last covered
/// one; and the circles whose edges cover the pixels between, left and
/// right, where the row meets a curve. With none wholly covered, the
/// middle two are where the left curve's pixels end.
#[derive(Clone, Copy)]
struct Run {
    ends: [i64; 4],
    left: Option<Disc>,
    right: Option<Disc>,
}

/// A circle by its doubled center and its diameter: a whole one, its
/// hole, or a rounded corner's. The doubled center is odd where the
/// diameter is even, the center then lying between pixels.
#[derive(Clone, Copy)]
struct Disc {
    center_x2: i64,
    center_y2: i64,
    diameter: i64,
    /// `255 << 32` over the band [`cover`](Self::cover) spreads across,
    /// rounded up: no pixel divides.
    unit: u64,
}

impl Disc {
    /// Diameters past this are drawn this size: well past any screen, and
    /// small enough that squared doubled distances fit an `i64`.
    const MAX_DIAMETER: u32 = 1 << 29;

    fn new(center_x2: i64, center_y2: i64, diameter: i64) -> Self {
        let band = 4 * diameter.unsigned_abs();
        Self {
            center_x2,
            center_y2,
            diameter,
            unit: if band == 0 {
                0
            } else {
                (255u64 << 32).div_ceil(band)
            },
        }
    }

    /// The circle inscribed in `rect`, centered in it, and its top row.
    fn inscribed(rect: Rect) -> (i64, Self) {
        let Size { width, height } = rect.size;
        let diameter = width.min(height).min(Self::MAX_DIAMETER);
        let left = i64::from(rect.origin.x) + i64::from((width - diameter) / 2);
        let top = i64::from(rect.origin.y) + i64::from((height - diameter) / 2);
        let diameter = i64::from(diameter);
        let center = |edge: i64| 2 * edge + diameter - 1;
        (top, Self::new(center(left), center(top), diameter))
    }

    /// The circle `diameter` across, of this one's parity, with this one's
    /// center: its hole.
    fn within(&self, diameter: i64) -> Self {
        Self::new(self.center_x2, self.center_y2, diameter)
    }

    /// Row `y`'s run, if the row has one, its curve this circle's both
    /// sides.
    fn row(&self, y: i64) -> Option<Run> {
        let disc = Some(*self);
        self.run(y).map(|ends| Run {
            ends,
            left: disc,
            right: disc,
        })
    }

    /// Row `y`'s run, if the row has one, as [`Run::ends`].
    fn run(&self, y: i64) -> Option<[i64; 4]> {
        let d = self.diameter;
        let dy = 2 * y - self.center_y2;
        let odd = self.center_x2 % 2 != 0;
        // By `cover`, covered where the squared doubled distance is under
        // `(d + 1)²`, and wholly from `(d - 1)²` in.
        let reach = half_extent((d + 1).pow(2) - dy * dy, odd)?;
        let solid = half_extent((d - 1).pow(2) - dy * dy + 1, odd);
        // `center_x2 ± dx` is even: the doubled pixel positions.
        let at = |dx: i64| (self.center_x2 + dx).div_euclid(2);
        // With none wholly covered, split at the center.
        let middle = (self.center_x2 + 1).div_euclid(2);
        let [solid0, solid1] = solid.map_or([middle; 2], |dx| [at(-dx), at(dx) + 1]);
        Some([at(-reach), solid0, solid1, at(reach) + 1])
    }

    /// How much of pixel `(x, y)` the circle covers, 0 to 255 rounded to
    /// nearest: `r + ½` less the pixel center's distance, within 0 and 1.
    /// The distance is taken across that band linearly in its square,
    /// `((r + ½)² - dist²) / 2r`, no root needed: exact at both ends, over
    /// by at most `1 / 8r` between.
    fn cover(&self, x: i64, y: i64) -> u8 {
        let d = self.diameter;
        let (dx, dy) = (2 * x - self.center_x2, 2 * y - self.center_y2);
        // Doubled: `4((r + ½)² - dist²)` over `4 * 2r`.
        let reach = ((d + 1).pow(2) - dx * dx - dy * dy).clamp(0, 4 * d);
        // `reach * unit` is under `255 * 2^32` and a band more; past 255
        // only for a band of 2^31 or more.
        ((reach.unsigned_abs() * self.unit + (1 << 31)) >> 32).min(255) as u8
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    /// The blend, channel by channel, as the engine first wrote it.
    fn blend_by_channel(dst: u16, src: u16, alpha: u8) -> u16 {
        let mut out = 0;
        for (shift, bits) in [(11, 0x1f), (5, 0x3f), (0, 0x1f)] {
            let beneath = i32::from((dst >> shift) & bits);
            let color = i32::from((src >> shift) & bits);
            let channel = beneath + (((color - beneath) * i32::from(alpha)) >> 8);
            out |= (channel as u16) << shift;
        }
        out
    }

    #[test]
    fn blend_matches_by_channel() {
        // Every channel value on both sides, for every alpha: a channel's
        // result depends only on its own two values, so red, green, and
        // blue are swept together.
        for alpha in 0..=255u8 {
            for beneath in 0..64u16 {
                for color in 0..64u16 {
                    let spread = |v: u16| (v & 0x1f) << 11 | v << 5 | (v & 0x1f);
                    let (dst, src) = (spread(beneath), spread(color));
                    let ours = u16::from_be_bytes(
                        Blend::new(src.to_be_bytes(), alpha).over(dst.to_be_bytes()),
                    );
                    assert_eq!(
                        ours,
                        blend_by_channel(dst, src, alpha),
                        "{alpha} {beneath} {color}"
                    );
                    // Mixed: red and blue apart.
                    let (dst, src) = (dst ^ (0xf81f & beneath.wrapping_mul(0x0801)), src ^ 0x001f);
                    let ours = u16::from_be_bytes(
                        Blend::new(src.to_be_bytes(), alpha).over(dst.to_be_bytes()),
                    );
                    assert_eq!(
                        ours,
                        blend_by_channel(dst, src, alpha),
                        "{alpha} {dst:x} {src:x}"
                    );
                }
            }
        }
    }

    #[test]
    fn held_matches_extent_with_corners_apart() {
        for width in 1..24i64 {
            for height in 1..24i64 {
                for radii in [
                    [0, 0, 0, 0],
                    [1, 2, 3, 4],
                    [3, 3, 3, 3],
                    [5, 0, 2, 7],
                    [8, 8, 0, 0],
                    [12, 2, 12, 2],
                    [13, 0, 1, 12],
                    [0, 6, 0, 1],
                ] {
                    let shape = RoundedRect::new([2, 3, 2 + width, 3 + height], radii);
                    if !shape.apart {
                        continue;
                    }
                    for y in 3..3 + height {
                        for (x0, x1) in [(0, 40), (2, 2 + width), (4, 9), (2 + width / 2, 40)] {
                            assert_eq!(
                                shape.held(y, x0, x1),
                                shape.extent(y, x0, x1),
                                "{width}x{height} {radii:?} row {y} in {x0}..{x1}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fill_pattern_fills_at_any_offset() {
        let pattern = [0xab, 0xcd];
        let mut buffer = [0u8; 80];
        for start in 0..8 {
            for pixels in 0..36 {
                buffer.fill(0);
                let end = start + 2 * pixels;
                fill_pattern(&mut buffer[start..end], pattern);
                for (i, &byte) in buffer.iter().enumerate() {
                    let expected = if (start..end).contains(&i) {
                        pattern[(i - start) % 2]
                    } else {
                        0
                    };
                    assert_eq!(byte, expected, "start {start} pixels {pixels} at {i}");
                }
            }
        }
    }

    use embedded_graphics::Drawable;
    use embedded_graphics::pixelcolor::{BinaryColor, RgbColor};
    use embedded_graphics::prelude::{
        DrawTarget, OriginDimensions, Pixel, Point as EgPoint, Primitive, Size as EgSize,
    };
    use embedded_graphics::primitives::{
        PrimitiveStyleBuilder, Rectangle, RoundedRectangle, StrokeAlignment,
    };

    use super::*;

    const BG: Rgb565 = Rgb565::new(0, 0, 0);
    const FG: Rgb565 = Rgb565::new(31, 63, 31);

    fn r(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect::new(Point::new(x, y), Size::new(w, h))
    }

    struct Frame {
        bytes: Vec<u8>,
        width: u32,
        height: u32,
    }

    impl Frame {
        fn new(width: u32, height: u32) -> Self {
            let mut bytes = vec![0; 2 * (width * height) as usize];
            fill_pattern(&mut bytes, pattern(BG));
            Self {
                bytes,
                width,
                height,
            }
        }

        fn draw(&mut self, paint: impl FnOnce(&mut Painter<'_>)) {
            let mut frame = Framebuffer::new(&mut self.bytes, self.width, self.height).unwrap();
            paint(&mut frame.painter());
        }

        fn at(&self, x: u32, y: u32) -> [u8; 2] {
            let i = 2 * (y * self.width + x) as usize;
            [self.bytes[i], self.bytes[i + 1]]
        }

        /// Rows of `#` where the pixel is `FG` and `.` elsewhere.
        fn art(&self) -> Vec<String> {
            (0..self.height)
                .map(|y| {
                    (0..self.width)
                        .map(|x| {
                            if self.at(x, y) == pattern(FG) {
                                '#'
                            } else {
                                '.'
                            }
                        })
                        .collect()
                })
                .collect()
        }
    }

    /// What `embedded-graphics` draws, for comparison.
    struct Grid {
        width: u32,
        height: u32,
        on: Vec<bool>,
    }

    impl Grid {
        fn new(width: u32, height: u32) -> Self {
            Self {
                width,
                height,
                on: vec![false; (width * height) as usize],
            }
        }

        fn art(&self) -> Vec<String> {
            self.on
                .chunks(self.width as usize)
                .map(|row| row.iter().map(|&on| if on { '#' } else { '.' }).collect())
                .collect()
        }
    }

    impl OriginDimensions for Grid {
        fn size(&self) -> EgSize {
            EgSize::new(self.width, self.height)
        }
    }

    impl DrawTarget for Grid {
        type Color = BinaryColor;
        type Error = core::convert::Infallible;

        fn draw_iter<I: IntoIterator<Item = Pixel<BinaryColor>>>(
            &mut self,
            pixels: I,
        ) -> Result<(), Self::Error> {
            for Pixel(p, c) in pixels {
                if p.x >= 0 && p.y >= 0 && (p.x as u32) < self.width && (p.y as u32) < self.height {
                    self.on[(p.y as u32 * self.width + p.x as u32) as usize] = c.is_on();
                }
            }
            Ok(())
        }
    }

    fn eg_rect(rect: Rect) -> Rectangle {
        Rectangle::new(
            EgPoint::new(rect.origin.x, rect.origin.y),
            EgSize::new(rect.size.width, rect.size.height),
        )
    }

    /// `embedded-graphics`' rounded rectangle, filled, or stroked inside
    /// the edge.
    fn eg_rounded(w: u32, h: u32, rect: Rect, radius: u32, stroke: u32) -> Vec<String> {
        let mut grid = Grid::new(w, h);
        let style = if stroke == 0 {
            PrimitiveStyleBuilder::new().fill_color(BinaryColor::On)
        } else {
            PrimitiveStyleBuilder::new()
                .stroke_color(BinaryColor::On)
                .stroke_width(stroke)
                .stroke_alignment(StrokeAlignment::Inside)
        }
        .build();
        RoundedRectangle::with_equal_corners(eg_rect(rect), EgSize::new(radius, radius))
            .into_styled(style)
            .draw(&mut grid)
            .unwrap();
        grid.art()
    }

    /// The `embedded-graphics` rule for a square-radius rounded rectangle,
    /// pixel by pixel, written out from its source.
    fn rule_rounded(w: u32, h: u32, rect: Rect, radius: u32) -> Vec<String> {
        let [left, top, right, bottom] = edges(rect);
        let rr = confine(
            [u64::from(radius); 4],
            (right - left) as u64,
            (bottom - top) as u64,
        )[0] as i64;
        let inside = |x: i64, y: i64| {
            if x < left || x >= right || y < top || y >= bottom {
                return false;
            }
            let near = |p: i64, lo: i64, hi: i64| {
                if p < lo + rr {
                    // Quadrant at the low edge: ellipse top left `lo`.
                    Some(2 * p - (2 * lo + 2 * rr - 1))
                } else if p >= hi - rr {
                    // Quadrant at the high edge: ellipse top left `hi - 2r`.
                    Some(2 * p - (2 * (hi - 2 * rr) + 2 * rr - 1))
                } else {
                    None
                }
            };
            match (near(x, left, right), near(y, top, bottom)) {
                (Some(dx), Some(dy)) => dx * dx + dy * dy < threshold(2 * rr),
                _ => true,
            }
        };
        (0..i64::from(h))
            .map(|y| {
                (0..i64::from(w))
                    .map(|x| if inside(x, y) { '#' } else { '.' })
                    .collect()
            })
            .collect()
    }

    fn ours(w: u32, h: u32, paint: impl FnOnce(&mut Painter<'_>)) -> Vec<String> {
        let mut frame = Frame::new(w, h);
        frame.draw(paint);
        frame.art()
    }

    /// As [`ours`], `#` where `FG` covers at least half the pixel: what
    /// `embedded-graphics` draws of a smoothed shape.
    fn half(w: u32, h: u32, paint: impl FnOnce(&mut Painter<'_>)) -> Vec<String> {
        let mut frame = Frame::new(w, h);
        frame.draw(paint);
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| {
                        if covered(&frame, x, y) >= 0.5 {
                            '#'
                        } else {
                            '.'
                        }
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn framebuffer_length() {
        let mut bytes = [0; 8];
        assert!(Framebuffer::new(&mut bytes, 2, 2).is_some());
        assert!(Framebuffer::new(&mut bytes, 3, 2).is_none());
        assert!(Framebuffer::new(&mut bytes, u32::MAX, u32::MAX).is_none());
    }

    #[test]
    fn fill_rect_clips_at_every_edge() {
        let art = ours(6, 5, |p| p.fill(r(-3, -3, 5, 5), Corners::NONE, FG));
        assert_eq!(art, ["##....", "##....", "......", "......", "......"]);
        let art = ours(6, 5, |p| p.fill(r(4, 3, 10, 10), Corners::NONE, FG));
        assert_eq!(art, ["......", "......", "......", "....##", "....##"]);
        let art = ours(6, 5, |p| {
            p.clip_to(r(1, 1, 3, 2))
                .fill(r(0, 0, 6, 5), Corners::NONE, FG);
        });
        assert_eq!(art, ["......", ".###..", ".###..", "......", "......"]);
        // Far off the frame, or at the ends of the coordinate range.
        let art = ours(4, 2, |p| {
            p.fill(r(i32::MAX, 0, u32::MAX, 2), Corners::all(9), FG);
            p.fill(r(i32::MIN, i32::MIN, u32::MAX, u32::MAX), Corners::NONE, FG);
        });
        assert_eq!(art, ["####", "####"]);
        let art = ours(4, 2, |p| p.fill(r(1, 0, 0, 2), Corners::NONE, FG));
        assert_eq!(art, ["....", "...."]);
    }

    #[test]
    fn clip_to_nests() {
        let art = ours(6, 3, |p| {
            let mut a = p.clip_to(r(1, 0, 4, 3));
            let mut b = a.clip_to(r(3, 1, 9, 9));
            assert_eq!(b.clip(), r(3, 1, 2, 2));
            b.fill(r(0, 0, 6, 3), Corners::NONE, FG);
            let c = b.clip_to(r(9, 9, 1, 1));
            assert!(c.clip().is_empty());
        });
        assert_eq!(art, ["......", "...##.", "...##."]);
    }

    #[test]
    fn rounded_radius_two_by_hand() {
        let art = half(6, 6, |p| p.fill(r(0, 0, 6, 6), Corners::all(2), FG));
        assert_eq!(
            art,
            [".####.", "######", "######", "######", "######", ".####."]
        );
    }

    #[test]
    fn rounded_fill_matches_embedded_graphics() {
        for radius in [1, 2, 3, 5, 8, 20] {
            for (w, h) in [(20, 20), (17, 11), (10, 30), (3, 3), (1, 7)] {
                let rect = r(2, 1, w, h);
                let (fw, fh) = (w + 4, h + 3);
                let filled = half(fw, fh, |p| p.fill(rect, Corners::all(radius), FG));
                assert_eq!(
                    filled,
                    eg_rounded(fw, fh, rect, radius, 0),
                    "radius {radius}, {w}x{h}"
                );
                assert_eq!(filled, rule_rounded(fw, fh, rect, radius), "rule {radius}");
            }
        }
    }

    #[test]
    fn rounded_corners_differ() {
        let corners = Corners {
            top_left: 5,
            top_right: 0,
            bottom_right: 8,
            bottom_left: 2,
        };
        let art = half(12, 12, |p| p.fill(r(0, 0, 12, 12), corners, FG));
        let mut grid = Grid::new(12, 12);
        RoundedRectangle::new(
            eg_rect(r(0, 0, 12, 12)),
            embedded_graphics::primitives::CornerRadiiBuilder::new()
                .top_left(EgSize::new(5, 5))
                .bottom_right(EgSize::new(8, 8))
                .bottom_left(EgSize::new(2, 2))
                .build(),
        )
        .into_styled(
            PrimitiveStyleBuilder::new()
                .fill_color(BinaryColor::On)
                .build(),
        )
        .draw(&mut grid)
        .unwrap();
        // Bottom right and top left overrun: both are scaled down.
        assert_eq!(art, grid.art());
    }

    /// `embedded-graphics`' rounded rectangle with radii clockwise from the
    /// top left, filled, or stroked inside the edge.
    fn eg_uneven(fw: u32, fh: u32, rect: Rect, radii: [u32; 4], stroke: u32) -> Vec<String> {
        let mut grid = Grid::new(fw, fh);
        let style = if stroke == 0 {
            PrimitiveStyleBuilder::new().fill_color(BinaryColor::On)
        } else {
            PrimitiveStyleBuilder::new()
                .stroke_color(BinaryColor::On)
                .stroke_width(stroke)
                .stroke_alignment(StrokeAlignment::Inside)
        }
        .build();
        let [tl, tr, br, bl] = radii.map(EgSize::new_equal);
        RoundedRectangle::new(
            eg_rect(rect),
            embedded_graphics::primitives::CornerRadiiBuilder::new()
                .top_left(tl)
                .top_right(tr)
                .bottom_right(br)
                .bottom_left(bl)
                .build(),
        )
        .into_styled(style)
        .draw(&mut grid)
        .unwrap();
        grid.art()
    }

    fn corners_of(radii: [u32; 4]) -> Corners {
        let [top_left, top_right, bottom_right, bottom_left] = radii.map(|r| r as u16);
        Corners {
            top_left,
            top_right,
            bottom_right,
            bottom_left,
        }
    }

    #[test]
    fn uneven_overrunning_radii_match_embedded_graphics() {
        // Corners past what confinement fixes: one overruns its own edge,
        // or two diagonal ones overlap.
        let (fill, stroke) = (
            half(6, 11, |p| {
                p.fill(r(2, 0, 2, 10), corners_of([13, 0, 1, 12]), FG);
            }),
            half(8, 7, |p| {
                p.stroke(r(0, -1, 6, 6), corners_of([12, 2, 12, 2]), 2, FG);
            }),
        );
        assert_eq!(fill, eg_uneven(6, 11, r(2, 0, 2, 10), [13, 0, 1, 12], 0));
        assert_eq!(fill[9], "..##..");
        assert_eq!(stroke, eg_uneven(8, 7, r(0, -1, 6, 6), [12, 2, 12, 2], 2));

        let radii = [0, 1, 2, 4, 7, 13];
        for (w, h) in [(2, 10), (6, 6), (9, 4), (5, 19), (12, 7)] {
            let rect = r(1, 1, w, h);
            let (fw, fh) = (w + 2, h + 2);
            for &a in &radii {
                for &b in &radii {
                    for set in [[a, 0, b, 0], [a, b, 0, 0], [a, b, a, b], [0, a, 1, b]] {
                        let corners = corners_of(set);
                        assert_eq!(
                            half(fw, fh, |p| p.fill(rect, corners, FG)),
                            eg_uneven(fw, fh, rect, set, 0),
                            "fill {set:?}, {w}x{h}"
                        );
                        for width in 1..=3 {
                            // One-axis-thin strokes differ on purpose.
                            if w <= 2 * width && h > 2 * width {
                                continue;
                            }
                            assert_eq!(
                                half(fw, fh, |p| p.stroke(rect, corners, width, FG)),
                                eg_uneven(fw, fh, rect, set, width),
                                "stroke {width} {set:?}, {w}x{h}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn stroke_too_narrow_for_a_hole_is_solid() {
        // Narrow but tall: `embedded-graphics` drops the stroke from the
        // middle rows; this fills them.
        let art = ours(5, 19, |p| {
            p.stroke(r(0, 0, 5, 19), corners_of([2, 0, 2, 13]), 4, FG);
        });
        let fill = ours(5, 19, |p| {
            p.fill(r(0, 0, 5, 19), corners_of([2, 0, 2, 13]), FG)
        });
        assert_eq!(art, fill);
        assert_eq!(art[9], "#####");
    }

    #[test]
    fn rounded_fill_clipped_matches_unclipped() {
        let full = half(16, 16, |p| p.fill(r(0, 0, 16, 16), Corners::all(5), FG));
        let clipped = half(16, 16, |p| {
            p.clip_to(r(3, 2, 7, 9))
                .fill(r(0, 0, 16, 16), Corners::all(5), FG);
        });
        for (y, (a, b)) in full.iter().zip(&clipped).enumerate() {
            for (x, (a, b)) in a.chars().zip(b.chars()).enumerate() {
                let inside = (3..10).contains(&x) && (2..11).contains(&y);
                assert_eq!(b, if inside { a } else { '.' }, "({x}, {y})");
            }
        }
    }

    #[test]
    fn stroke_width_one_and_two() {
        let art = ours(6, 5, |p| p.stroke(r(0, 0, 6, 5), Corners::NONE, 1, FG));
        assert_eq!(art, ["######", "#....#", "#....#", "#....#", "######"]);
        let art = ours(6, 6, |p| p.stroke(r(0, 0, 6, 6), Corners::NONE, 2, FG));
        assert_eq!(
            art,
            ["######", "######", "##..##", "##..##", "######", "######"]
        );
        // Too wide for a hole: filled.
        let art = ours(4, 4, |p| p.stroke(r(0, 0, 4, 4), Corners::NONE, 2, FG));
        assert_eq!(art, ["####"; 4]);
        let art = ours(4, 4, |p| p.stroke(r(0, 0, 4, 4), Corners::NONE, 0, FG));
        assert_eq!(art, ["...."; 4]);
    }

    #[test]
    fn rounded_stroke_matches_embedded_graphics_inside() {
        for radius in [0, 2, 5, 8] {
            for width in [1, 2, 3] {
                for (w, h) in [(20, 16), (9, 24), (6, 6)] {
                    let rect = r(1, 2, w, h);
                    let (fw, fh) = (w + 3, h + 4);
                    assert_eq!(
                        half(fw, fh, |p| p.stroke(rect, Corners::all(radius), width, FG)),
                        eg_rounded(fw, fh, rect, radius, width),
                        "radius {radius}, width {width}, {w}x{h}"
                    );
                }
            }
        }
    }

    #[test]
    fn circle_by_hand() {
        // One pixel: whole.
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.fill_circle(r(1, 1, 1, 1), FG));
        assert_eq!(frame.art(), ["...", ".#.", "..."]);
        // Two across: each pixel center a half pixel's diagonal in.
        let mut frame = Frame::new(2, 2);
        frame.draw(|p| p.fill_circle(r(0, 0, 2, 2), FG));
        for (x, y) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            assert_eq!(
                frame.at(x, y),
                blend_cover(pattern(BG), pattern(FG), 223),
                "({x}, {y})"
            );
        }
        // Three across: a solid cross, its corners two thirds in.
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.fill_circle(r(0, 0, 3, 3), FG));
        assert_eq!(frame.art(), [".#.", "###", ".#."]);
        for (x, y) in [(0, 0), (2, 0), (0, 2), (2, 2)] {
            assert_eq!(
                frame.at(x, y),
                blend_cover(pattern(BG), pattern(FG), 170),
                "({x}, {y})"
            );
        }
        // Nothing at all.
        let art = ours(3, 3, |p| {
            p.fill_circle(r(1, 1, 0, 0), FG);
            p.fill_circle(r(1, 1, 3, 0), FG);
            p.stroke_circle(r(1, 1, 0, 2), 1, FG);
        });
        assert_eq!(art, ["..."; 3]);
    }

    /// The fraction of pixel `(x, y)` that `FG` covers, over `BG`.
    fn covered(frame: &Frame, x: u32, y: u32) -> f64 {
        let green = (u16::from_be_bytes(frame.at(x, y)) >> 5) & 0x3f;
        f64::from(green) / 63.0
    }

    #[test]
    fn circles_are_round_and_smooth() {
        for d in 1..=41u32 {
            let at = Point::new(2, 3);
            let (w, h) = (d + 4, d + 5);
            let mut frame = Frame::new(w, h);
            frame.draw(|p| p.fill_circle(Rect::new(at, Size::new(d, d)), FG));
            let (left, top) = (at.x as u32, at.y as u32);
            let mut total = 0.0;
            for y in 0..h {
                for x in 0..w {
                    let inside = (left..left + d).contains(&x) && (top..top + d).contains(&y);
                    if !inside {
                        assert_eq!(frame.at(x, y), pattern(BG), "{d}: ({x}, {y}) outside");
                        continue;
                    }
                    let (mx, my) = (2 * left + d - 1 - x, 2 * top + d - 1 - y);
                    let pixel = frame.at(x, y);
                    assert_eq!(pixel, frame.at(mx, y), "{d}: ({x}, {y}) across");
                    assert_eq!(pixel, frame.at(x, my), "{d}: ({x}, {y}) down");
                    let (tx, ty) = (y - top + left, x - left + top);
                    assert_eq!(pixel, frame.at(tx, ty), "{d}: ({x}, {y}) diagonal");
                    // A pixel's center a pixel or more inside the edge:
                    // solid.
                    let (dx, dy) = (
                        2 * i64::from(x) - i64::from(2 * left + d - 1),
                        2 * i64::from(y) - i64::from(2 * top + d - 1),
                    );
                    if dx * dx + dy * dy <= i64::from(d).saturating_sub(2).pow(2) {
                        assert_eq!(pixel, pattern(FG), "{d}: ({x}, {y}) solid");
                    }
                    total += covered(&frame, x, y);
                }
            }
            let area = core::f64::consts::PI * f64::from(d) * f64::from(d) / 4.0;
            assert!(
                (total - area).abs() <= f64::from(d) * 0.5,
                "{d}: covers {total}, not {area}"
            );
        }
    }

    #[test]
    fn circle_is_centered_in_its_rect() {
        let square = ours(9, 4, |p| p.fill_circle(r(2, 0, 4, 4), FG));
        let wide = ours(9, 4, |p| p.fill_circle(r(0, 0, 9, 4), FG));
        assert_eq!(wide, square);
        let mut square = Frame::new(3, 8);
        square.draw(|p| p.fill_circle(r(0, 2, 3, 3), FG));
        let mut tall = Frame::new(3, 8);
        tall.draw(|p| p.fill_circle(r(0, 0, 3, 8), FG));
        assert_eq!(tall.bytes, square.bytes);
    }

    #[test]
    fn circle_stroke_leaves_a_smooth_hole() {
        for d in 1..=33u32 {
            for width in 1..=4u32 {
                let (n, rect) = (d + 2, r(1, 1, d, d));
                let mut fill = Frame::new(n, n);
                fill.draw(|p| p.fill_circle(rect, FG));
                let mut ring = Frame::new(n, n);
                ring.draw(|p| p.stroke_circle(rect, width, FG));
                let hole = i64::from(d) - 2 * i64::from(width);
                if hole <= 0 {
                    assert_eq!(ring.bytes, fill.bytes, "{d} by {width}: a fill");
                    continue;
                }
                let mut total = 0.0;
                for y in 0..n {
                    for x in 0..n {
                        let c = i64::from(d) + 1;
                        let (dx, dy) = (2 * i64::from(x) - c, 2 * i64::from(y) - c);
                        let far = dx * dx + dy * dy;
                        let (pixel, at) = (ring.at(x, y), (x, y));
                        if far <= (hole - 1).pow(2) {
                            assert_eq!(pixel, pattern(BG), "{d} by {width}: {at:?} in the hole");
                        } else if far >= (hole + 1).pow(2) {
                            // Clear of the hole's edge: as the fill.
                            assert_eq!(pixel, fill.at(x, y), "{d} by {width}: {at:?}");
                        } else {
                            let (a, b) = (covered(&ring, x, y), covered(&fill, x, y));
                            assert!(a <= b, "{d} by {width}: {at:?} {a} over {b}");
                        }
                        assert_eq!(pixel, ring.at(n - 1 - x, y), "{d} by {width}: {at:?}");
                        assert_eq!(pixel, ring.at(x, n - 1 - y), "{d} by {width}: {at:?}");
                        total += covered(&ring, x, y);
                    }
                }
                let quarter = core::f64::consts::PI / 4.0;
                let (d, hole) = (f64::from(d), hole as f64);
                let area = quarter * (d * d - hole * hole);
                assert!(
                    (total - area).abs() <= d,
                    "{d} by {width}: covers {total}, not {area}"
                );
            }
        }
        // Width zero: nothing.
        assert_eq!(
            ours(4, 4, |p| p.stroke_circle(r(0, 0, 4, 4), 0, FG)),
            ["...."; 4]
        );
    }

    #[test]
    fn circle_clipped_matches_unclipped() {
        let full = |paint: &dyn Fn(&mut Painter<'_>)| {
            let mut frame = Frame::new(20, 20);
            frame.draw(|p| paint(p));
            frame
        };
        type Paint = fn(&mut Painter<'_>);
        let shapes: [Paint; 2] = [
            |p| p.fill_circle(r(1, 2, 17, 17), FG),
            |p| p.stroke_circle(r(1, 2, 16, 16), 3, FG),
        ];
        for paint in shapes {
            let whole = full(&paint);
            for clip in [
                r(3, 4, 7, 9),
                r(0, 0, 9, 20),
                r(12, 15, 20, 20),
                r(5, 0, 1, 1),
            ] {
                let clipped = full(&|p: &mut Painter<'_>| paint(&mut p.clip_to(clip)));
                for y in 0..20 {
                    for x in 0..20 {
                        let inside = clip.contains(Point::new(x as i32, y as i32));
                        let want = if inside { whole.at(x, y) } else { pattern(BG) };
                        assert_eq!(clipped.at(x, y), want, "{clip:?} ({x}, {y})");
                    }
                }
            }
        }
        // Off the frame's top left: the window of the same circle drawn
        // whole.
        let whole = full(&|p| p.fill_circle(r(1, 2, 17, 17), FG));
        let mut part = Frame::new(10, 10);
        part.draw(|p| p.fill_circle(r(-5, -6, 17, 17), FG));
        for y in 0..10 {
            for x in 0..10 {
                assert_eq!(part.at(x, y), whole.at(x + 6, y + 8), "({x}, {y})");
            }
        }
    }

    #[test]
    fn circle_at_the_largest_diameter() {
        // Centered half a pixel off the frame's top left corner: all of
        // the frame is well inside.
        let big = 1 << 29;
        let art = ours(4, 4, |p| {
            p.fill_circle(r(-(1 << 28), -(1 << 28), big, big), FG);
        });
        assert_eq!(art, ["####"; 4]);
        // Past the cap, as large; stroked, its edge far off the frame.
        let capped = ours(4, 4, |p| {
            p.fill_circle(r(i32::MIN + 1, i32::MIN + 1, u32::MAX, u32::MAX), FG);
        });
        assert_eq!(capped, art);
        let art = ours(4, 4, |p| {
            p.stroke_circle(r(-(1 << 28), -(1 << 28), big, big), 9, FG);
        });
        assert_eq!(art, ["...."; 4]);
    }

    #[test]
    fn cover_matches_dividing() {
        for d in (1..=300).chain([1 << 20, 1 << 29, 1 << 30]) {
            let disc = Disc::new(d - 1, d - 1, d);
            let band = 4 * d;
            for (x, y) in (-1..=d.min(300)).flat_map(|x| [(x, 0), (x, d / 2), (x, x)]) {
                let (dx, dy) = (2 * x - (d - 1), 2 * y - (d - 1));
                let reach = ((d + 1).pow(2) - dx * dx - dy * dy).clamp(0, band);
                let want = (2 * 255 * reach + band) / (2 * band);
                assert_eq!(i64::from(disc.cover(x, y)), want, "{d} ({x}, {y})");
            }
        }
    }

    #[test]
    fn nearly_covered_edges_keep_their_color() {
        // A step apart in every channel, as the radar's rings are from
        // its fill.
        let (ground, ring) = (Rgb565::new(1, 5, 3), Rgb565::new(2, 6, 4));
        assert_eq!(
            blend_cover(pattern(ground), pattern(ring), 254),
            pattern(ring)
        );
        assert_eq!(
            blend_cover(pattern(ring), pattern(ground), 254),
            pattern(ground)
        );
        assert_eq!(
            blend_cover(pattern(ground), pattern(ring), 1),
            pattern(ground)
        );
        let mut frame = Frame::new(162, 162);
        frame.draw(|p| {
            p.fill(r(0, 0, 162, 162), Corners::NONE, ground);
            p.stroke_circle(r(1, 1, 160, 160), 1, ring);
        });
        for (x, y) in [(1, 80), (1, 81), (160, 80), (80, 1), (81, 160)] {
            assert_eq!(frame.at(x, y), pattern(ring), "({x}, {y})");
        }
    }

    #[test]
    fn rounded_corners_are_smooth() {
        let (w, h, radius) = (30u32, 12u32, 6u32);
        let mut frame = Frame::new(w + 2, h + 2);
        frame.draw(|p| p.fill(r(1, 1, w, h), Corners::all(radius), FG));
        let (rr, mut total, mut blended) = (radius, 0.0, 0);
        for y in 0..h + 2 {
            for x in 0..w + 2 {
                let pixel = frame.at(x, y);
                let (mx, my) = (w + 1 - x, h + 1 - y);
                assert_eq!(pixel, frame.at(mx, y), "({x}, {y}) across");
                assert_eq!(pixel, frame.at(x, my), "({x}, {y}) down");
                // Away from the corners, whole pixels.
                let corner = !(1 + rr..=w - rr).contains(&x) && !(1 + rr..=h - rr).contains(&y);
                let inside = (1..=w).contains(&x) && (1..=h).contains(&y);
                if !corner {
                    let want = if inside { FG } else { BG };
                    assert_eq!(pixel, pattern(want), "({x}, {y})");
                } else if pixel != pattern(FG) && pixel != pattern(BG) {
                    blended += 1;
                }
                total += covered(&frame, x, y);
            }
        }
        assert!(blended >= 4 * 4, "{blended} blended");
        let round = f64::from(rr);
        let area = f64::from(w * h) - (4.0 - core::f64::consts::PI) * round * round;
        assert!((total - area).abs() <= round, "covers {total}, not {area}");
        // A stroke's hole is smoothed too: its corners blend.
        let mut ring = Frame::new(w + 2, h + 2);
        ring.draw(|p| p.stroke(r(1, 1, w, h), Corners::all(radius), 2, FG));
        let hole_corner = ring.at(3 + 1, 3);
        assert!(hole_corner != pattern(FG) && hole_corner != pattern(BG));
    }

    #[test]
    fn circle_opacity_scales_its_edge() {
        for opacity in [0, 1, 128, 254] {
            let (_, circle) = Disc::inscribed(r(0, 0, 9, 9));
            let mut solid = Frame::new(9, 9);
            solid.draw(|p| p.fill_circle(r(0, 0, 9, 9), FG));
            let mut faded = Frame::new(9, 9);
            faded.draw(|p| p.with_opacity(opacity).fill_circle(r(0, 0, 9, 9), FG));
            for y in 0..9 {
                for x in 0..9 {
                    let cover = circle.cover(i64::from(x), i64::from(y));
                    assert_eq!(solid.at(x, y), blend_cover(pattern(BG), pattern(FG), cover));
                    // A whole pixel fades as a span does.
                    let want = if cover == 255 {
                        blend(pattern(BG), FG, opacity)
                    } else {
                        blend_cover(pattern(BG), pattern(FG), scale(cover, opacity))
                    };
                    assert_eq!(faded.at(x, y), want, "{opacity} ({x}, {y})");
                }
            }
        }
    }

    #[test]
    fn mask_nibbles_left_high() {
        static DATA: [u8; 4] = [0xF0, 0x0F, 0x0F, 0xF0];
        // Three wide: the low nibble of each row's second byte is unused.
        let mask = Mask::new(3, 2, &DATA);
        let mut frame = Frame::new(4, 3);
        frame.draw(|p| p.mask(&mask, Point::new(1, 1), FG));
        assert_eq!(frame.art(), ["....", ".#..", "..##"]);

        static LEVELS: [u8; 1] = [0x80];
        let mask = Mask::new(2, 1, &LEVELS);
        let mut frame = Frame::new(2, 1);
        frame.draw(|p| p.mask(&mask, Point::ZERO, FG));
        assert_eq!(frame.at(0, 0), blend(pattern(BG), FG, 8 * 17));
        assert_eq!(frame.at(1, 0), pattern(BG));
    }

    #[test]
    fn mask_clipped() {
        static DATA: [u8; 6] = [0xFF, 0xF0, 0xFF, 0xF0, 0xFF, 0xF0];
        let mask = Mask::new(3, 3, &DATA);
        let art = ours(3, 3, |p| p.mask(&mask, Point::new(-1, 1), FG));
        assert_eq!(art, ["...", "##.", "##."]);
        let art = ours(3, 3, |p| {
            p.clip_to(r(1, 0, 1, 3)).mask(&mask, Point::ZERO, FG);
        });
        assert_eq!(art, [".#.", ".#.", ".#."]);
    }

    #[test]
    fn bitmap_copies_and_clips() {
        static DATA: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        let bitmap = Bitmap::new(2, 2, &DATA);
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.bitmap(&bitmap, Point::new(1, 1)));
        assert_eq!(frame.at(1, 1), [0x12, 0x34]);
        assert_eq!(frame.at(2, 1), [0x56, 0x78]);
        assert_eq!(frame.at(1, 2), [0x9A, 0xBC]);
        assert_eq!(frame.at(2, 2), [0xDE, 0xF0]);
        assert_eq!(frame.at(0, 0), pattern(BG));

        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.bitmap(&bitmap, Point::new(-1, -1)));
        assert_eq!(frame.at(0, 0), [0xDE, 0xF0]);
        assert_eq!(frame.at(1, 0), pattern(BG));
        assert_eq!(frame.at(0, 1), pattern(BG));
    }

    #[test]
    fn rgb565_copies_and_clips() {
        let data: Vec<u8> = (0..8).collect();
        let size = Size::new(2, 2);
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.rgb565(&data, size, Point::new(2, 1)));
        assert_eq!(frame.at(2, 1), [0, 1]);
        assert_eq!(frame.at(2, 2), [4, 5]);
        assert_eq!(frame.at(1, 1), pattern(BG));

        let mut frame = Frame::new(3, 3);
        frame.draw(|p| {
            p.clip_to(r(0, 0, 3, 1))
                .rgb565(&data, size, Point::new(-1, 0));
        });
        assert_eq!(frame.at(0, 0), [2, 3]);
        assert_eq!(frame.at(1, 0), pattern(BG));
        assert_eq!(frame.at(0, 1), pattern(BG));

        // Short data: the rows it holds are drawn.
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.rgb565(&data[..4], size, Point::ZERO));
        assert_eq!(frame.at(1, 0), [2, 3]);
        assert_eq!(frame.at(0, 1), pattern(BG));
    }

    /// What pixel (x, y) of [`coordinates`] holds: never the background.
    fn c(x: u32, y: u32) -> [u8; 2] {
        [0x10 + x as u8, 0x20 + y as u8]
    }

    /// A 4 by 4 image whose pixel (x, y) holds `c(x, y)`.
    fn coordinates() -> Vec<u8> {
        (0..4)
            .flat_map(|y| (0..4).flat_map(move |x| c(x, y)))
            .collect()
    }

    #[test]
    fn rgb565_scaled_enlarges_a_part() {
        let data = coordinates();
        let size = Size::new(4, 4);
        let mut frame = Frame::new(6, 6);
        frame.draw(|p| p.rgb565_scaled(&data, size, r(1, 2, 2, 2), 2, Point::new(1, 1)));
        for y in 0..6u32 {
            for x in 0..6u32 {
                let expected = if (1..5).contains(&x) && (1..5).contains(&y) {
                    c(1 + (x - 1) / 2, 2 + (y - 1) / 2)
                } else {
                    pattern(BG)
                };
                assert_eq!(frame.at(x, y), expected, "({x}, {y})");
            }
        }

        let mut frame = Frame::new(8, 4);
        frame.draw(|p| p.rgb565_scaled(&data, size, r(0, 0, 2, 1), 4, Point::ZERO));
        for x in 0..8u32 {
            assert_eq!(frame.at(x, 3), c(x / 4, 0));
        }
    }

    #[test]
    fn rgb565_scaled_clips_mid_pixel() {
        let data = coordinates();
        let size = Size::new(4, 4);
        // Starting a pixel and a half left and up, at scale 4: the first
        // column shows two of the first source pixel's four.
        let mut frame = Frame::new(5, 5);
        frame.draw(|p| p.rgb565_scaled(&data, size, r(0, 0, 4, 4), 4, Point::new(-2, -3)));
        let expected = |x: u32, y: u32| c((x + 2) / 4, y.div_ceil(4));
        for y in 0..5 {
            for x in 0..5 {
                assert_eq!(frame.at(x, y), expected(x, y), "({x}, {y})");
            }
        }
        // Clipped on the right and below.
        let mut frame = Frame::new(5, 5);
        frame.draw(|p| {
            p.clip_to(r(1, 1, 3, 2))
                .rgb565_scaled(&data, size, r(2, 2, 2, 2), 2, Point::ZERO);
        });
        assert_eq!(frame.at(0, 0), pattern(BG));
        assert_eq!(frame.at(1, 1), c(2, 2));
        assert_eq!(frame.at(2, 1), c(3, 2));
        assert_eq!(frame.at(3, 1), c(3, 2));
        assert_eq!(frame.at(1, 2), c(2, 3));
        assert_eq!(frame.at(4, 1), pattern(BG));
        assert_eq!(frame.at(1, 3), pattern(BG));
    }

    #[test]
    fn rgb565_scaled_draws_only_the_part_within_the_data() {
        let data = coordinates();
        let size = Size::new(4, 4);
        // A part hanging off the image's top left: what lies outside it
        // stays, the rest lands where it would have.
        let mut frame = Frame::new(4, 4);
        frame.draw(|p| p.rgb565_scaled(&data, size, r(-1, -1, 2, 2), 2, Point::ZERO));
        assert_eq!(frame.at(0, 0), pattern(BG));
        assert_eq!(frame.at(1, 1), pattern(BG));
        assert_eq!(frame.at(2, 2), c(0, 0));
        assert_eq!(frame.at(3, 3), c(0, 0));
        assert_eq!(frame.at(2, 1), pattern(BG));
        // Nothing at scale 0, nor from a part wholly outside.
        let mut frame = Frame::new(4, 4);
        frame.draw(|p| p.rgb565_scaled(&data, size, r(0, 0, 2, 2), 0, Point::ZERO));
        frame.draw(|p| p.rgb565_scaled(&data, size, r(4, 0, 2, 2), 2, Point::ZERO));
        assert_eq!(frame.art(), ["....", "....", "....", "...."]);
    }

    #[test]
    fn blend_rows_matches_blend() {
        // What a ghost kept: 2 by 2, of the frame's bytes.
        let kept = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        let at = |x: u32, y: u32| {
            let i = 2 * (2 * y + x) as usize;
            [kept[i], kept[i + 1]]
        };
        // None of it leaves the frame.
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.blend_rows(r(1, 1, 2, 2), &kept, 0));
        for (x, y) in [(1, 1), (2, 1), (1, 2), (2, 2)] {
            assert_eq!(frame.at(x, y), pattern(BG));
        }
        // All of it puts it back.
        frame.draw(|p| p.blend_rows(r(1, 1, 2, 2), &kept, 255));
        assert_eq!(frame.at(1, 1), at(0, 0));
        assert_eq!(frame.at(2, 2), at(1, 1));
        assert_eq!(frame.at(0, 0), pattern(BG));
        // Part of it is each pixel blended.
        let mut frame = Frame::new(3, 3);
        frame.draw(|p| p.blend_rows(r(1, 1, 2, 2), &kept, 100));
        for (x, y) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            assert_eq!(
                frame.at(x + 1, y + 1),
                blend_raw(pattern(BG), at(x, y), 100)
            );
        }
        // Clipped at every edge, by the frame and by the painter's clip.
        for (origin, clip) in [
            (Point::new(-1, -1), r(0, 0, 3, 3)),
            (Point::new(2, 2), r(0, 0, 3, 3)),
            (Point::new(1, 1), r(2, 1, 1, 1)),
        ] {
            let mut frame = Frame::new(3, 3);
            frame.draw(|p| {
                p.clip_to(clip)
                    .blend_rows(Rect::new(origin, Size::new(2, 2)), &kept, 255);
            });
            for y in 0..3 {
                for x in 0..3 {
                    let (kx, ky) = (x as i32 - origin.x, y as i32 - origin.y);
                    let inside = (0..2).contains(&kx)
                        && (0..2).contains(&ky)
                        && clip.contains(Point::new(x as i32, y as i32));
                    let want = if inside {
                        at(kx as u32, ky as u32)
                    } else {
                        pattern(BG)
                    };
                    assert_eq!(frame.at(x, y), want, "{origin:?} {clip:?} at {x},{y}");
                }
            }
        }
    }

    #[test]
    fn framebuffer_reads_a_rectangle_back() {
        let mut bytes: Vec<u8> = (0..18).collect();
        let frame = Framebuffer::new(&mut bytes, 3, 3).unwrap();
        let mut out = vec![9];
        frame.read(r(1, 1, 2, 2), &mut out);
        assert_eq!(out, [9, 8, 9, 10, 11, 14, 15, 16, 17]);
    }

    #[test]
    fn coverage_span_levels() {
        let mut frame = Frame::new(5, 2);
        frame.draw(|p| p.coverage_span(Point::new(-1, 1), &[255, 0, 255, 128, 255, 255, 9], FG));
        assert_eq!(frame.at(0, 1), pattern(BG));
        assert_eq!(frame.at(1, 1), pattern(FG));
        assert_eq!(frame.at(2, 1), blend(pattern(BG), FG, 128));
        assert_eq!(frame.at(3, 1), pattern(FG));
        assert_eq!(frame.at(4, 1), pattern(FG));
        assert_eq!(frame.art()[0], ".....");
        // Off the frame's rows: nothing.
        frame.draw(|p| p.coverage_span(Point::new(0, 2), &[255; 5], FG));
        frame.draw(|p| p.coverage_span(Point::new(0, -1), &[255; 5], FG));
        assert_eq!(frame.art()[0], ".....");
    }

    #[test]
    fn palette_span_entries() {
        let red = Rgb565::RED;
        let palette = [(red, 255), (FG, 0), (FG, 128)];
        let mut frame = Frame::new(4, 1);
        frame.draw(|p| p.palette_span(Point::ZERO, &[0, 1, 2, 7], &palette));
        assert_eq!(frame.at(0, 0), pattern(red));
        assert_eq!(frame.at(1, 0), pattern(BG));
        assert_eq!(frame.at(2, 0), blend(pattern(BG), FG, 128));
        assert_eq!(frame.at(3, 0), pattern(BG));
    }

    #[test]
    fn blend_endpoints_and_midpoint() {
        let dst = pattern(Rgb565::new(0, 0, 31));
        let color = Rgb565::new(31, 63, 0);
        assert_eq!(blend(dst, color, 0), dst);
        assert_eq!(blend(dst, color, 255), pattern(color));
        // 31 * 128 / 256 = 15.5, 63 * 128 / 256 = 31.5, 31 - 31 * 128 / 256 = 15.5.
        assert_eq!(blend(dst, color, 128), pattern(Rgb565::new(15, 31, 15)));
        // Rounded down, both ways.
        let gray = pattern(Rgb565::new(10, 20, 10));
        assert_eq!(blend(gray, Rgb565::new(11, 21, 11), 254), gray);
        assert_eq!(
            blend(gray, Rgb565::new(9, 19, 9), 1),
            pattern(Rgb565::new(9, 19, 9))
        );
    }

    /// The same as the animation's color lerp, over every channel value
    /// and every alpha.
    #[test]
    fn blend_matches_lerp() {
        use crate::anim::lerp_rgb565;
        use embedded_graphics::pixelcolor::RgbColor;
        for alpha in 0..=255u8 {
            for from in 0..32u8 {
                for to in 0..32u8 {
                    let (f, t) = (
                        Rgb565::new(from, from * 2, 31 - from),
                        Rgb565::new(to, to * 2 + 1, 31 - to),
                    );
                    let theirs = lerp_rgb565(f, t, alpha);
                    assert_eq!(
                        blend(pattern(f), t, alpha),
                        pattern(theirs),
                        "{f:?} to {t:?} at {alpha}: {} {} {}",
                        theirs.r(),
                        theirs.g(),
                        theirs.b(),
                    );
                }
            }
        }
    }

    fn numbered(w: u32, h: u32) -> Frame {
        let mut frame = Frame::new(w, h);
        for (i, pixel) in frame.bytes.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            *pixel = (i as u16).to_be_bytes();
        }
        frame
    }

    fn value(frame: &Frame, x: u32, y: u32) -> u16 {
        u16::from_be_bytes(frame.at(x, y))
    }

    /// The pixel number at `(x, y)` before a copy of `from` to `to`.
    fn expect_copy(w: u32, h: u32, from: Rect, to: Point) {
        let before = numbered(w, h);
        let mut after = numbered(w, h);
        after.draw(|p| p.copy(from, to));
        for y in 0..h {
            for x in 0..w {
                let (sx, sy) = (
                    x as i32 - to.x + from.origin.x,
                    y as i32 - to.y + from.origin.y,
                );
                let in_dest = from.contains(Point::new(sx, sy));
                let expected = if in_dest {
                    value(&before, sx as u32, sy as u32)
                } else {
                    value(&before, x, y)
                };
                assert_eq!(
                    value(&after, x, y),
                    expected,
                    "({x}, {y}) {from:?} to {to:?}"
                );
            }
        }
    }

    #[test]
    fn copy_overlapping_every_way() {
        let from = r(1, 1, 5, 4);
        for to in [
            Point::new(1, 0),
            Point::new(1, 2),
            Point::new(0, 1),
            Point::new(2, 1),
            Point::new(3, 3),
            Point::new(0, 0),
            Point::new(1, 1),
        ] {
            expect_copy(8, 7, from, to);
        }
    }

    #[test]
    fn copy_clips_source_and_destination() {
        // The source past the frame's top left: only what is in it moves.
        let before = numbered(4, 4);
        let mut after = numbered(4, 4);
        after.draw(|p| p.copy(r(-1, -1, 3, 3), Point::new(1, 1)));
        assert_eq!(value(&after, 2, 2), value(&before, 0, 0));
        assert_eq!(value(&after, 3, 3), value(&before, 1, 1));
        assert_eq!(value(&after, 1, 1), value(&before, 1, 1));
        // The destination cut by the clip.
        let mut after = numbered(4, 4);
        after.draw(|p| p.clip_to(r(0, 0, 4, 1)).copy(r(0, 1, 4, 3), Point::ZERO));
        for x in 0..4 {
            assert_eq!(value(&after, x, 0), value(&before, x, 1));
            assert_eq!(value(&after, x, 1), value(&before, x, 1));
        }
        // Off the frame entirely.
        let mut after = numbered(4, 4);
        after.draw(|p| p.copy(r(0, 0, 4, 4), Point::new(i32::MAX, 0)));
        after.draw(|p| p.copy(r(i32::MAX, 0, u32::MAX, 4), Point::ZERO));
        assert_eq!(after.bytes, before.bytes);
    }

    #[test]
    fn opacity_scales_every_primitive() {
        let mut frame = Frame::new(4, 1);
        frame.draw(|p| {
            let mut half = p.with_opacity(128);
            half.fill(r(0, 0, 1, 1), Corners::NONE, FG);
            half.coverage_span(Point::new(1, 0), &[255], FG);
            let mut quarter = half.with_opacity(128);
            quarter.fill(r(2, 0, 1, 1), Corners::NONE, FG);
            p.with_opacity(0).fill(r(3, 0, 1, 1), Corners::NONE, FG);
        });
        assert_eq!(frame.at(0, 0), blend(pattern(BG), FG, 128));
        assert_eq!(frame.at(1, 0), blend(pattern(BG), FG, 128));
        assert_eq!(frame.at(2, 0), blend(pattern(BG), FG, 64));
        assert_eq!(frame.at(3, 0), pattern(BG));

        static DATA: [u8; 2] = [0xF8, 0x00];
        let bitmap = Bitmap::new(1, 1, &DATA);
        let mut frame = Frame::new(1, 1);
        frame.draw(|p| {
            p.with_opacity(255)
                .with_opacity(51)
                .bitmap(&bitmap, Point::ZERO)
        });
        assert_eq!(frame.at(0, 0), blend(pattern(BG), Rgb565::RED, 51));
        // Opacity survives a clip.
        let mut frame = Frame::new(1, 1);
        frame.draw(|p| {
            p.with_opacity(100)
                .clip_to(r(0, 0, 1, 1))
                .fill(r(0, 0, 1, 1), Corners::NONE, FG);
        });
        assert_eq!(frame.at(0, 0), blend(pattern(BG), FG, 100));

        // Mask, palette, stroke, and circle, at half.
        static LEVELS: [u8; 1] = [0xF8];
        let mask = Mask::new(2, 1, &LEVELS);
        let red = Rgb565::RED;
        let mut frame = Frame::new(6, 3);
        frame.draw(|p| {
            let mut half = p.with_opacity(128);
            half.mask(&mask, Point::ZERO, FG);
            half.palette_span(Point::new(2, 0), &[0, 1], &[(red, 255), (red, 128)]);
            half.stroke(r(0, 1, 2, 2), Corners::NONE, 1, FG);
            half.stroke_circle(r(2, 1, 2, 2), 1, FG);
            half.fill_circle(r(4, 1, 1, 1), FG);
        });
        assert_eq!(frame.at(0, 0), blend(pattern(BG), FG, 128));
        assert_eq!(frame.at(1, 0), blend(pattern(BG), FG, scale(8 * 17, 128)));
        assert_eq!(frame.at(2, 0), blend(pattern(BG), red, 128));
        assert_eq!(frame.at(3, 0), blend(pattern(BG), red, 64));
        for (x, y) in [(0, 1), (1, 2), (4, 1)] {
            assert_eq!(frame.at(x, y), blend(pattern(BG), FG, 128), "({x}, {y})");
        }
        // Two across, the stroke is a fill, its pixels each part covered.
        for (x, y) in [(2, 1), (3, 2)] {
            let half = blend(pattern(BG), FG, scale(223, 128));
            assert_eq!(frame.at(x, y), half, "({x}, {y})");
        }
    }

    #[test]
    fn faded_span_blends_like_blend() {
        let mut frame = numbered(40, 1);
        let before = numbered(40, 1);
        frame.draw(|p| {
            p.with_opacity(77)
                .fill(r(0, 0, 40, 1), Corners::NONE, Rgb565::new(20, 40, 9));
        });
        for x in 0..40 {
            assert_eq!(
                frame.at(x, 0),
                blend(before.at(x, 0), Rgb565::new(20, 40, 9), 77)
            );
        }
    }

    #[test]
    fn long_fill_rows_are_whole() {
        let mut frame = Frame::new(300, 2);
        frame.draw(|p| p.fill(r(3, 1, 290, 1), Corners::NONE, FG));
        let row = &frame.art()[1];
        assert_eq!(row.find('#'), Some(3));
        assert_eq!(row.rfind('#'), Some(292));
        assert_eq!(row.matches('#').count(), 290);
        assert!(!frame.art()[0].contains('#'));
    }
}
