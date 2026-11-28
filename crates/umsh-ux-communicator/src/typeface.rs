//! A typeface: text from M PLUS, and emoji from Twemoji beside it.
//!
//! Text is laid out a grapheme cluster at a time. A cluster that is one
//! character the face has is drawn from the face; any other is looked up
//! in the emoji set (`umsh-emoji`), at the size that suits the text, and
//! drawn as what it finds: the emoji's glyph, its parts side by side, a
//! flag's region code on a badge, or the placeholder. Clusters that are
//! not emoji at all are drawn from the face, a character at a time.
//!
//! Glyphs are inflated through the [`EmojiCache`] the device installs;
//! without one, every emoji is the placeholder.

use core::ops::Deref;
use core::sync::atomic::{AtomicPtr, Ordering};

use buoyant::font::prerendered::{Face, PrerenderedAttributes};
use buoyant::font::{Font, FontMetrics, FontRender, PrerenderedFont, VMetrics};
use buoyant::primitives::geometry::Rectangle;
use buoyant::primitives::{Interpolate, Pixel, Point, Size};
use buoyant::render_target::Surface;
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::pixelcolor::raw::RawU16;
use umsh_emoji::{Id, Shown, Store};

use crate::{font, theme};

include!(concat!(env!("OUT_DIR"), "/placeholder.rs"));

/// Emoji kept inflated: enough for a screen of them.
pub const EMOJI_SLOTS: usize = 48;

/// The glyph cache the interface draws emoji through.
pub type EmojiCache = umsh_emoji::Cache<EMOJI_SLOTS>;

/// The installed cache, taken out while it is drawn from: the pointer is
/// its lock, and lives here rather than in the cache, which may be kept
/// where atomics do not work.
static CACHE: AtomicPtr<EmojiCache> = AtomicPtr::new(core::ptr::null_mut());

/// Draws emoji through `cache` from now on. A device makes it once, where
/// it has room: it is about 45 KB.
pub fn install(cache: &'static mut EmojiCache) {
    CACHE.store(cache, Ordering::Release);
}

/// Runs `f` with the cache, unless there is none or it is in use.
fn with_cache<R>(f: impl FnOnce(&mut EmojiCache) -> R) -> Option<R> {
    let ptr = CACHE.swap(core::ptr::null_mut(), Ordering::Acquire);
    // SAFETY: the pointer came from a `&'static mut EmojiCache`, and was
    // taken out of `CACHE`, so nothing else holds it until it is put back.
    let cache = unsafe { ptr.as_mut() }?;
    let out = f(cache);
    CACHE.store(ptr, Ordering::Release);
    Some(out)
}

/// The fill behind a flag's region code.
const BADGE: Rgb565 = theme::PLACEHOLDER;

/// A typeface at one weight: text, with emoji where the text has none.
#[derive(Debug, PartialEq, Eq)]
pub struct Typeface {
    text: PrerenderedFont,
}

impl Typeface {
    #[must_use]
    pub const fn new(text: PrerenderedFont) -> Self {
        Self { text }
    }

    /// Whether `cluster` at `size` is drawn as an emoji rather than from the
    /// face: centered on its line, not set on the baseline.
    #[must_use]
    pub fn shows_emoji(&self, size: u32, cluster: &str) -> bool {
        emoji(self.text.face(size), cluster).is_some()
    }
}

impl Deref for Typeface {
    type Target = PrerenderedFont;

    fn deref(&self) -> &PrerenderedFont {
        &self.text
    }
}

/// What a cluster is drawn as in `face`: `None` for the face's own text.
fn emoji(face: &Face, cluster: &str) -> Option<Shown> {
    let mut chars = cluster.chars();
    if let (Some(c), None) = (chars.next(), chars.next())
        && (c.is_ascii() || face.has(c))
    {
        return None;
    }
    match umsh_emoji::shown(cluster) {
        Shown::Text => None,
        shown => Some(shown),
    }
}

/// Where emoji go beside text in a face.
struct Cell {
    store: &'static Store,
    /// The top of a glyph, below the top of the line.
    top: i32,
    /// From one emoji to the next.
    advance: u32,
    /// From the start of an emoji's advance to its glyph: half the gap
    /// between emoji, the other half after it, so that one alone centered
    /// by its advance is centered.
    lead: i32,
}

impl Cell {
    fn of(face: &Face) -> Self {
        let store = Store::beside_text(u32::from(face.size));
        // Centered on the line, so a line of emoji alone sits as evenly in
        // its bubble or row as a line of text does.
        let line = i32::from(face.ascent) - i32::from(face.descent) + i32::from(face.line_gap);
        let gap = (u32::from(store.size) / 10).max(1);
        Self {
            store,
            // Rounded down the line, as a view centering the line rounds up
            // it, so that the two halves cancel.
            top: (line - i32::from(store.size) + 1) / 2,
            advance: u32::from(store.size) + gap,
            lead: (gap / 2) as i32,
        }
    }

    /// The face a flag's region code is set in: bold in any typeface, so
    /// that the badges need no small sizes of the others.
    fn badge_face(&self) -> &'static Face {
        font::BOLD.face(u32::from(self.store.size) * 11 / 20)
    }

    /// A badge's width and height, holding `code` set in `face`.
    fn badge(&self, face: &Face, code: &str) -> (u32, u32) {
        let text: u32 = code
            .chars()
            .map(|c| face.glyph(c).map_or(0, |g| u32::from(g.advance)))
            .sum();
        let height = u32::from(self.store.size) * 4 / 5;
        (text + height / 2, height)
    }

    /// The width and height an emoji's pixels take, from its glyph's top
    /// left: its advance less the gap after the last.
    fn painted(&self, shown: Shown) -> (u32, u32) {
        let size = u32::from(self.store.size);
        (self.width(shown).saturating_sub(self.advance - size), size)
    }

    fn width(&self, shown: Shown) -> u32 {
        match shown {
            Shown::Glyph(_) | Shown::Placeholder => self.advance,
            Shown::Parts(_, count) => self.advance * u32::from(count),
            Shown::Flag(region) => {
                let (width, _) = self.badge(self.badge_face(), region.as_str());
                width + self.advance - u32::from(self.store.size)
            }
            Shown::Text | Shown::Nothing => 0,
        }
    }
}

impl Font for Typeface {
    type Attributes = PrerenderedAttributes;

    fn metrics(&self, attributes: &Self::Attributes) -> impl FontMetrics {
        Metrics {
            face: self.text.face(attributes.size),
        }
    }
}

struct Metrics {
    face: &'static Face,
}

impl FontMetrics for Metrics {
    fn rendered_size(&self, character: char) -> Option<Rectangle> {
        self.face.rendered_size(character)
    }

    fn vertical_metrics(&self) -> VMetrics {
        self.face.vertical_metrics()
    }

    fn advance(&self, character: char) -> u32 {
        self.face.advance(character)
    }

    fn cluster_advance(&self, cluster: &str) -> u32 {
        match emoji(self.face, cluster) {
            None => cluster.chars().map(|c| self.face.advance(c)).sum(),
            Some(shown) => Cell::of(self.face).width(shown),
        }
    }

    fn cluster_rendered_size(&self, cluster: &str) -> Option<Rectangle> {
        match emoji(self.face, cluster) {
            None => {
                let mut x = 0;
                let mut bounds: Option<Rectangle> = None;
                for c in cluster.chars() {
                    if let Some(mut glyph) = self.face.rendered_size(c) {
                        glyph.origin.x += x;
                        bounds = Some(bounds.map_or(glyph, |b| b.union(&glyph)));
                    }
                    x += self.face.advance(c) as i32;
                }
                bounds
            }
            Some(Shown::Nothing | Shown::Text) => None,
            Some(shown) => {
                let cell = Cell::of(self.face);
                let (width, height) = cell.painted(shown);
                Some(Rectangle::new(
                    Point::new(cell.lead, cell.top),
                    Size::new(width, height),
                ))
            }
        }
    }
}

impl FontRender<Rgb565> for Typeface {
    fn draw(
        &self,
        character: char,
        offset: Point,
        color: Rgb565,
        background_color: Option<Rgb565>,
        attributes: &Self::Attributes,
        surface: &mut impl Surface<Color = Rgb565>,
    ) {
        self.text.draw(
            character,
            offset,
            color,
            background_color,
            attributes,
            surface,
        );
    }

    fn draw_cluster(
        &self,
        cluster: &str,
        offset: Point,
        color: Rgb565,
        background_color: Option<Rgb565>,
        attributes: &Self::Attributes,
        surface: &mut impl Surface<Color = Rgb565>,
    ) {
        self.draw_cluster_faded(
            cluster,
            offset,
            color,
            background_color,
            u8::MAX,
            attributes,
            surface,
        );
    }

    fn draw_cluster_faded(
        &self,
        cluster: &str,
        offset: Point,
        color: Rgb565,
        background_color: Option<Rgb565>,
        fade: u8,
        attributes: &Self::Attributes,
        surface: &mut impl Surface<Color = Rgb565>,
    ) {
        let face = self.text.face(attributes.size);
        let Some(shown) = emoji(face, cluster) else {
            self.text.draw_cluster(
                cluster,
                offset,
                color,
                background_color,
                attributes,
                surface,
            );
            return;
        };
        let cell = Cell::of(face);
        let at = offset + Point::new(cell.lead, cell.top);
        match shown {
            Shown::Glyph(id) => glyph(cell.store, id, at, background_color, fade, surface),
            Shown::Parts(ids, count) => {
                for (i, &id) in ids[..usize::from(count)].iter().enumerate() {
                    let x = (cell.advance * i as u32) as i32;
                    glyph(
                        cell.store,
                        id,
                        at + Point::new(x, 0),
                        background_color,
                        fade,
                        surface,
                    );
                }
            }
            Shown::Flag(region) => {
                self.badge(&cell, region.as_str(), at, surface);
            }
            Shown::Placeholder => placeholder(cell.store, at, background_color, fade, surface),
            Shown::Text | Shown::Nothing => {}
        }
    }
}

impl Typeface {
    /// A flag's region code on a rounded badge, centered in the cell.
    fn badge(
        &self,
        cell: &Cell,
        code: &str,
        at: Point,
        surface: &mut impl Surface<Color = Rgb565>,
    ) {
        let face = cell.badge_face();
        let (width, height) = cell.badge(face, code);
        let top = at.y + (i32::from(cell.store.size) - height as i32) / 2;
        let radius = (height / 4) as i32;
        let (w, h) = (width as i32, height as i32);
        let inside = move |x: i32, y: i32| {
            let cx = x.clamp(radius, w - 1 - radius);
            let cy = y.clamp(radius, h - 1 - radius);
            (x - cx).pow(2) + (y - cy).pow(2) <= radius * radius
        };
        surface.draw_iter((0..h).flat_map(move |y| {
            (0..w).filter(move |&x| inside(x, y)).map(move |x| Pixel {
                point: Point::new(at.x + x, top + y),
                color: BADGE,
            })
        }));
        let attributes = PrerenderedAttributes {
            size: u32::from(face.size),
        };
        let line = i32::from(face.ascent) - i32::from(face.descent) + i32::from(face.line_gap);
        let mut x = at.x + (height / 4) as i32;
        let y = top + (h - line) / 2;
        for c in code.chars() {
            font::BOLD.draw(
                c,
                Point::new(x, y),
                theme::TEXT,
                Some(BADGE),
                &attributes,
                surface,
            );
            x += face.glyph(c).map_or(0, |g| i32::from(g.advance));
        }
    }
}

/// An RGB565 color and its alpha, as it is drawn: blended into the
/// background where there is one, and where there is not, drawn whole at
/// half coverage or more, as text is. `fade` is how far the layer drawing
/// it has faded in, as its alpha.
fn blend(rgb565: u16, alpha: u8, background: Option<Rgb565>, fade: u8) -> Option<Rgb565> {
    let color = Rgb565::from(RawU16::new(rgb565));
    let alpha = (u16::from(alpha) * u16::from(fade) / 255) as u8;
    match (alpha, background) {
        (0, _) => None,
        (255, _) => Some(color),
        (alpha, Some(background)) => Some(Rgb565::interpolate(background, color, alpha)),
        (alpha, None) => (alpha >= 128).then_some(color),
    }
}

/// Emoji `id` of `store`, its top left at `at`.
fn glyph(
    store: &Store,
    id: Id,
    at: Point,
    background: Option<Rgb565>,
    fade: u8,
    surface: &mut impl Surface<Color = Rgb565>,
) {
    let drawn = with_cache(|cache| {
        cache.glyph(store, id).map(|glyph| {
            // Each palette entry blended once, rather than once a pixel.
            let mut colors = [None; 32];
            for (color, (rgb565, alpha)) in colors.iter_mut().zip(glyph.palette()) {
                *color = blend(rgb565, alpha, background, fade);
            }
            let size = usize::from(glyph.size);
            surface.draw_iter(
                glyph
                    .indices()
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &index)| {
                        colors
                            .get(usize::from(index))
                            .copied()
                            .flatten()
                            .map(|color| Pixel {
                                point: at + Point::new((i % size) as i32, (i / size) as i32),
                                color,
                            })
                    }),
            );
        })
    })
    .flatten()
    .is_some();
    if !drawn {
        placeholder(store, at, background, fade, surface);
    }
}

/// The placeholder at `store`'s size, its top left at `at`.
fn placeholder(
    store: &Store,
    at: Point,
    background: Option<Rgb565>,
    fade: u8,
    surface: &mut impl Surface<Color = Rgb565>,
) {
    let Some((size, pixels)) = PLACEHOLDERS
        .iter()
        .min_by_key(|(size, _)| size.abs_diff(store.size))
    else {
        return;
    };
    let size = usize::from(*size);
    surface.draw_iter(
        pixels
            .iter()
            .enumerate()
            .filter_map(|(i, &(rgb565, alpha))| {
                blend(rgb565, alpha, background, fade).map(|color| Pixel {
                    point: at + Point::new((i % size) as i32, (i / size) as i32),
                    color,
                })
            }),
    );
}

/// The typeface as `umsh-embedded-gui` measures and draws it: the same
/// cells and faces as for Buoyant, painted a span at a time.
mod gui {
    use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

    use buoyant::font::prerendered::{Face, GlyphEntry};
    use embedded_graphics::pixelcolor::Rgb565;
    use embedded_graphics::pixelcolor::raw::RawU16;
    use umsh_embedded_gui::{Corners, Font, Insets, LineMetrics, Painter, Point, Rect, Size};
    use umsh_emoji::{Id, Shown, Store};

    use super::{BADGE, Cell, PLACEHOLDERS, Typeface, emoji, with_cache};
    use crate::theme;

    /// The most palette entries an emoji glyph has, and the widest run of
    /// the placeholder painted at once.
    const PALETTE: usize = 32;

    /// Indices naming each entry of a palette in turn: a run of the
    /// placeholder, which has a color a pixel, as a palette row.
    const IDENTITY: [u8; PALETTE] = {
        let mut indices = [0; PALETTE];
        let mut i = 0;
        while i < PALETTE {
            indices[i] = i as u8;
            i += 1;
        }
        indices
    };

    const CLEAR: (Rgb565, u8) = (Rgb565::new(0, 0, 0), 0);

    impl Font for Typeface {
        fn line(&self, size: u32) -> LineMetrics {
            let face = self.text.face(size);
            let length = |n: i32| u32::try_from(n).unwrap_or(0);
            LineMetrics {
                ascent: length(i32::from(face.ascent)),
                descent: length(-i32::from(face.descent)),
                gap: length(i32::from(face.line_gap)),
            }
        }

        fn overhang(&self, size: u32) -> Insets {
            overhang(self.text.face(size))
        }

        fn advance(&self, cluster: &str, size: u32) -> u32 {
            let face = self.text.face(size);
            match emoji(face, cluster) {
                None => text_advance(face, cluster),
                Some(shown) => Cell::of(face).width(shown),
            }
        }

        fn draw(
            &self,
            cluster: &str,
            size: u32,
            at: Point,
            color: Rgb565,
            painter: &mut Painter<'_>,
        ) {
            let face = self.text.face(size);
            let Some(shown) = emoji(face, cluster) else {
                text(face, cluster, at, color, painter);
                return;
            };
            let cell = Cell::of(face);
            let at = Point::new(
                at.x.saturating_add(cell.lead),
                at.y.saturating_add(cell.top),
            );
            // Nothing to decode for an emoji the clip leaves out.
            let (width, height) = cell.painted(shown);
            let area = Rect::new(at, Size::new(width, height));
            if area.intersection(&painter.clip()).is_none() {
                return;
            }
            match shown {
                Shown::Glyph(id) => glyph(cell.store, id, at, painter),
                Shown::Parts(ids, count) => {
                    let mut x = at.x;
                    for &id in ids.iter().take(usize::from(count)) {
                        glyph(cell.store, id, Point::new(x, at.y), painter);
                        x = x.saturating_add_unsigned(cell.advance);
                    }
                }
                Shown::Flag(region) => badge(&cell, region.as_str(), at, painter),
                Shown::Placeholder => placeholder(cell.store, at, painter),
                Shown::Text | Shown::Nothing => {}
            }
        }
    }

    /// Faces whose overhang is known: the face, and its overhang packed a
    /// byte a side with [`KNOWN`] set once it is stored.
    static OVERHANGS: [(AtomicPtr<Face>, AtomicU32); 64] =
        [const { (AtomicPtr::new(core::ptr::null_mut()), AtomicU32::new(0)) }; 64];

    const KNOWN: u32 = 1 << 31;

    /// How far `face`'s glyphs and emoji draw outside their cells, worked
    /// out once a face.
    fn overhang(face: &'static Face) -> Insets {
        let unpack = |v: u32| Insets {
            left: v & 0x7f,
            right: v >> 8 & 0x7f,
            top: v >> 16 & 0x7f,
            bottom: v >> 24 & 0x7f,
        };
        let ptr = core::ptr::from_ref(face).cast_mut();
        for (slot, value) in &OVERHANGS {
            let v = value.load(Ordering::Acquire);
            if slot.load(Ordering::Acquire) == ptr && v & KNOWN != 0 {
                return unpack(v);
            }
        }
        let worked = worked_overhang(face);
        let side = |n: u32| n.min(0x7f);
        let v = side(worked.left)
            | side(worked.right) << 8
            | side(worked.top) << 16
            | side(worked.bottom) << 24;
        // Kept in the first free slot; where there is none, worked out again.
        if let Some((_, value)) = OVERHANGS.iter().find(|(slot, _)| {
            slot.compare_exchange(
                core::ptr::null_mut(),
                ptr,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        }) {
            value.store(v | KNOWN, Ordering::Release);
        }
        unpack(v)
    }

    fn worked_overhang(face: &Face) -> Insets {
        let line = i32::from(face.ascent) - i32::from(face.descent) + i32::from(face.line_gap);
        let (mut left, mut right, mut top, mut bottom) = (0i32, 0i32, 0i32, 0i32);
        for glyph in face.glyphs.iter().chain(&face.fallback) {
            left = left.max(-i32::from(glyph.left));
            right = right
                .max(i32::from(glyph.left) + i32::from(glyph.width) - i32::from(glyph.advance));
            top = top.max(-i32::from(glyph.top));
            bottom = bottom.max(i32::from(glyph.top) + i32::from(glyph.height) - line);
        }
        let cell = Cell::of(face);
        top = top.max(-cell.top);
        bottom = bottom.max(cell.top + i32::from(cell.store.size) - line);
        let length = |n: i32| u32::try_from(n).unwrap_or(0);
        Insets {
            left: length(left),
            right: length(right),
            top: length(top),
            bottom: length(bottom),
        }
    }

    fn text_advance(face: &Face, text: &str) -> u32 {
        text.chars()
            .map(|c| face.glyph(c).map_or(0, |g| u32::from(g.advance)))
            .fold(0, u32::saturating_add)
    }

    /// `text` from `face` a character at a time, the top left of its line
    /// at `at`.
    fn text(face: &Face, text: &str, at: Point, color: Rgb565, painter: &mut Painter<'_>) {
        let clip = painter.clip();
        let mut x = at.x;
        for c in text.chars() {
            let Some(glyph) = face.glyph(c) else {
                continue;
            };
            let origin = Point::new(
                x.saturating_add(i32::from(glyph.left)),
                at.y.saturating_add(i32::from(glyph.top)),
            );
            let area = Rect::new(
                origin,
                Size::new(u32::from(glyph.width), u32::from(glyph.height)),
            );
            if area.intersection(&clip).is_some() {
                coverage(face, glyph, origin, color, painter);
            }
            x = x.saturating_add(i32::from(glyph.advance));
        }
    }

    /// One glyph's coverage, a row at a time, at `level * 17`. Its rows are
    /// coded one after another, so those above the clip are decoded and not
    /// painted, and decoding stops at the first below it.
    fn coverage(
        face: &Face,
        glyph: &GlyphEntry,
        origin: Point,
        color: Rgb565,
        painter: &mut Painter<'_>,
    ) {
        let width = usize::from(glyph.width);
        let clip = painter.clip();
        let mut levels = [0u8; 256];
        let row = &mut levels[..width];
        let mut rows = face.rows(glyph);
        let mut top = origin.y;
        while top < clip.bottom() && rows.next_row(row) {
            if top >= clip.origin.y && row.iter().any(|&level| level != 0) {
                for level in row.iter_mut() {
                    *level *= 17;
                }
                painter.coverage_span(Point::new(origin.x, top), row, color);
            }
            top = top.saturating_add(1);
        }
    }

    fn rgb565(raw: u16) -> Rgb565 {
        Rgb565::from(RawU16::new(raw))
    }

    /// Emoji `id` of `store`, its top left at `at`: the placeholder when it
    /// cannot be inflated.
    fn glyph(store: &Store, id: Id, at: Point, painter: &mut Painter<'_>) {
        let drawn = with_cache(|cache| {
            cache.glyph(store, id).map(|glyph| {
                let mut palette = [CLEAR; PALETTE];
                let mut entries = 0;
                for (entry, (raw, alpha)) in palette.iter_mut().zip(glyph.palette()) {
                    *entry = (rgb565(raw), alpha);
                    entries += 1;
                }
                let size = usize::from(glyph.size).max(1);
                let clip = painter.clip();
                let mut top = at.y;
                for row in glyph.indices().chunks_exact(size) {
                    if top >= clip.bottom() {
                        break;
                    }
                    if top >= clip.origin.y {
                        painter.palette_span(Point::new(at.x, top), row, &palette[..entries]);
                    }
                    top = top.saturating_add(1);
                }
            })
        })
        .flatten()
        .is_some();
        if !drawn {
            placeholder(store, at, painter);
        }
    }

    /// The placeholder at `store`'s size, its top left at `at`.
    fn placeholder(store: &Store, at: Point, painter: &mut Painter<'_>) {
        let Some((size, pixels)) = PLACEHOLDERS
            .iter()
            .min_by_key(|(size, _)| size.abs_diff(store.size))
        else {
            return;
        };
        let size = usize::from(*size).max(1);
        let mut palette = [CLEAR; PALETTE];
        let clip = painter.clip();
        let mut top = at.y;
        for row in pixels.chunks_exact(size) {
            if top >= clip.bottom() {
                break;
            }
            if top < clip.origin.y {
                top = top.saturating_add(1);
                continue;
            }
            let mut x = at.x;
            for run in row.chunks(PALETTE) {
                for (entry, &(raw, alpha)) in palette.iter_mut().zip(run) {
                    *entry = (rgb565(raw), alpha);
                }
                painter.palette_span(
                    Point::new(x, top),
                    &IDENTITY[..run.len()],
                    &palette[..run.len()],
                );
                x = x.saturating_add_unsigned(PALETTE as u32);
            }
            top = top.saturating_add(1);
        }
    }

    /// A flag's region code on a rounded badge, centered in the cell.
    fn badge(cell: &Cell, code: &str, at: Point, painter: &mut Painter<'_>) {
        let face = cell.badge_face();
        let (width, height) = cell.badge(face, code);
        let h = i32::try_from(height).unwrap_or(i32::MAX);
        let top = at.y.saturating_add((i32::from(cell.store.size) - h) / 2);
        painter.fill(
            Rect::new(Point::new(at.x, top), Size::new(width, height)),
            Corners::all(height / 4),
            BADGE,
        );
        let line = i32::from(face.ascent) - i32::from(face.descent) + i32::from(face.line_gap);
        let origin = Point::new(
            at.x.saturating_add(h / 4),
            top.saturating_add((h - line) / 2),
        );
        text(face, code, origin, theme::TEXT, painter);
    }

    #[cfg(test)]
    mod tests {
        extern crate std;

        use core::ops::Range;
        use std::vec::Vec;

        use embedded_graphics::pixelcolor::raw::RawData as _;
        use umsh_embedded_gui::Framebuffer;

        use super::*;
        use crate::font;

        const FACES: [&Typeface; 4] = [&font::REGULAR, &font::BOLD, &font::MONO, &font::CLOCK];
        const SIZES: [u32; 5] = [12, 14, 16, 20, 28];
        const FLAG: &str = "\u{1F1FD}\u{1F1FD}";
        /// A man and a laptop, drawn as two emoji.
        const PARTS: &str = "\u{1F468}\u{200D}\u{1F4BB}";

        /// The row decoder `coverage` paints from gives every glyph's levels
        /// exactly as Buoyant's pixel decoder does.
        #[test]
        fn rows_match_pixels() {
            for typeface in FACES {
                for face in typeface.faces {
                    for glyph in face.glyphs.iter().chain(face.fallback.as_ref()) {
                        let width = usize::from(glyph.width);
                        let mut expected = std::vec![0u8; width * usize::from(glyph.height)];
                        for (x, y, level) in face.pixels(glyph) {
                            expected[usize::from(y) * width + usize::from(x)] = level;
                        }
                        let mut decoded = Vec::with_capacity(expected.len());
                        let mut row = std::vec![0u8; width];
                        let mut rows = face.rows(glyph);
                        while rows.next_row(&mut row) {
                            decoded.extend_from_slice(&row);
                        }
                        assert_eq!(decoded, expected, "size {} glyph {glyph:?}", face.size);
                    }
                }
            }
        }

        /// Line heights by face (as in `FACES`) and size (as in `SIZES`).
        /// A line of text in that face and size is this tall.
        const LINES: [[u32; 5]; 4] = [
            [14, 17, 19, 24, 24],
            [14, 17, 19, 24, 31],
            [14, 17, 19, 24, 24],
            [55, 55, 55, 55, 55],
        ];

        #[test]
        fn line_heights() {
            for (face, lines) in FACES.into_iter().zip(LINES) {
                for (size, line) in SIZES.into_iter().zip(lines) {
                    assert_eq!(Font::line(face, size).height(), line, "size {size}");
                }
            }
        }

        /// The advance of each of `CLUSTERS`, by face (as in `FACES`) and
        /// size (as in `SIZES`). Every wrap and caret depends on these.
        const ADVANCES: [[[u32; 12]; 5]; 4] = [
            [
                [9, 3, 3, 7, 22, 11, 17, 21, 21, 34, 0, 15],
                [10, 4, 4, 8, 23, 12, 17, 21, 21, 34, 0, 15],
                [12, 4, 5, 9, 27, 14, 22, 27, 28, 44, 0, 18],
                [15, 6, 6, 11, 32, 18, 26, 29, 29, 52, 0, 21],
                [15, 6, 6, 11, 32, 18, 26, 29, 29, 52, 0, 21],
            ],
            [
                [9, 4, 3, 7, 22, 11, 17, 21, 21, 34, 0, 15],
                [10, 4, 4, 8, 23, 13, 17, 21, 21, 34, 0, 15],
                [12, 5, 4, 9, 27, 15, 22, 27, 28, 44, 0, 18],
                [15, 6, 5, 11, 32, 19, 26, 29, 29, 52, 0, 21],
                [19, 8, 7, 15, 44, 25, 26, 29, 29, 52, 0, 29],
            ],
            [
                [6, 6, 6, 6, 21, 6, 17, 21, 21, 34, 0, 15],
                [7, 7, 7, 7, 22, 7, 17, 21, 21, 34, 0, 15],
                [8, 8, 8, 8, 26, 8, 22, 27, 28, 44, 0, 18],
                [10, 10, 10, 10, 31, 10, 26, 29, 29, 52, 0, 21],
                [10, 10, 10, 10, 31, 10, 26, 29, 29, 52, 0, 21],
            ],
            [
                [41, 41, 41, 41, 82, 41, 26, 29, 29, 52, 0, 41],
                [41, 41, 41, 41, 82, 41, 26, 29, 29, 52, 0, 41],
                [41, 41, 41, 41, 82, 41, 26, 29, 29, 52, 0, 41],
                [41, 41, 41, 41, 82, 41, 26, 29, 29, 52, 0, 41],
                [41, 41, 41, 41, 82, 41, 26, 29, 29, 52, 0, 41],
            ],
        ];

        #[test]
        fn cluster_advances() {
            for (face, advances) in FACES.into_iter().zip(ADVANCES) {
                for (size, advances) in SIZES.into_iter().zip(advances) {
                    for (cluster, advance) in CLUSTERS.into_iter().zip(advances) {
                        assert_eq!(
                            Font::advance(face, cluster, size),
                            advance,
                            "{cluster:?} at {size}"
                        );
                    }
                }
            }
        }

        const CLUSTERS: [&str; 12] = [
            "H",
            "i",
            " ",
            "\u{e9}",
            "e\u{301}",
            "\u{2026}",
            "\u{1F600}",
            "\u{1F1FA}\u{1F1F8}",
            FLAG,
            "\u{1F600}\u{200D}\u{1F600}",
            "\u{FE0F}",
            "\u{E000}",
        ];

        const WIDTH: usize = 64;
        const HEIGHT: usize = 48;

        /// Draws `cluster` at (4, 4) in white on black, within `clip`;
        /// returns the frame's pixels, 2 bytes each.
        fn render(cluster: &str, size: u32, clip: Rect) -> Vec<u8> {
            let mut pixels = std::vec![0; 2 * WIDTH * HEIGHT];
            let mut frame = Framebuffer::new(&mut pixels, WIDTH as u32, HEIGHT as u32).unwrap();
            let mut whole = frame.painter();
            let mut painter = whole.clip_to(clip);
            Font::draw(
                &font::REGULAR,
                cluster,
                size,
                Point::new(4, 4),
                Rgb565::new(31, 63, 31),
                &mut painter,
            );
            pixels
        }

        fn whole() -> Rect {
            Rect::new(Point::ZERO, Size::new(WIDTH as u32, HEIGHT as u32))
        }

        /// Whether any pixel in columns `x` of rows `y` is not black.
        fn touched(pixels: &[u8], x: Range<usize>, y: Range<usize>) -> bool {
            y.flat_map(|row| x.clone().map(move |col| 2 * (row * WIDTH + col)))
                .any(|i| pixels[i] | pixels[i + 1] != 0)
        }

        fn at(origin: i32) -> usize {
            usize::try_from(4 + origin).unwrap()
        }

        #[test]
        fn text_paints_within_its_glyph() {
            let size = 16;
            let glyph = font::REGULAR.face(size).glyph('H').unwrap();
            let (left, top) = (at(glyph.left.into()), at(glyph.top.into()));
            let right = left + usize::from(glyph.width);
            let bottom = top + usize::from(glyph.height);
            let pixels = render("H", size, whole());
            assert!(touched(&pixels, left..right, top..bottom));
            assert!(!touched(&pixels, 0..WIDTH, 0..top));
            assert!(!touched(&pixels, 0..WIDTH, bottom..HEIGHT));
            assert!(!touched(&pixels, 0..left, 0..HEIGHT));
            assert!(!touched(&pixels, right..WIDTH, 0..HEIGHT));
            // Full coverage is the color itself.
            assert!(pixels.chunks_exact(2).any(|p| p == [0xFF, 0xFF]));
        }

        #[test]
        fn text_outside_the_clip_paints_nothing() {
            let clip = Rect::new(Point::new(40, 0), Size::new(24, 48));
            assert!(!touched(&render("H", 16, clip), 0..WIDTH, 0..HEIGHT));
            // Clipped to its lower part, only that part changes.
            let glyph = font::REGULAR.face(16).glyph('H').unwrap();
            let middle = at(glyph.top.into()) + usize::from(glyph.height) / 2;
            let clip = Rect::new(
                Point::new(0, i32::try_from(middle).unwrap()),
                Size::new(64, 48),
            );
            let pixels = render("H", 16, clip);
            assert!(!touched(&pixels, 0..WIDTH, 0..middle));
            assert!(touched(&pixels, 0..WIDTH, middle..HEIGHT));
        }

        #[test]
        fn emoji_without_a_cache_is_the_placeholder() {
            let size = 16;
            let cell = Cell::of(font::REGULAR.face(size));
            let side = usize::from(cell.store.size);
            let (left, top) = (at(cell.lead), at(cell.top));
            let pixels = render("\u{1F600}", size, whole());
            assert!(touched(&pixels, left..left + side, top..top + side));
            assert!(!touched(&pixels, left + side..WIDTH, 0..HEIGHT));
            assert!(!touched(&pixels, 0..WIDTH, top + side..HEIGHT));
        }

        #[test]
        fn emoji_outside_the_clip_paints_nothing() {
            let clip = Rect::new(Point::new(40, 0), Size::new(24, 48));
            assert!(!touched(
                &render("\u{1F600}", 16, clip),
                0..WIDTH,
                0..HEIGHT
            ));
            assert!(!touched(&render(FLAG, 16, clip), 0..WIDTH, 0..HEIGHT));
        }

        /// A cluster, where its painted box starts from the cluster's
        /// origin, and the box's size.
        type Painted = (&'static str, (i32, i32), (u32, u32));

        /// Emoji boxes at 16: one emoji, a flag's badge, and a sequence
        /// drawn as two emoji.
        const PAINTED: [Painted; 3] = [
            ("\u{1F600}", (1, 0), (20, 20)),
            (FLAG, (1, 0), (26, 20)),
            (PARTS, (1, 0), (42, 20)),
        ];

        #[test]
        fn painted_emoji_boxes() {
            let size = 16;
            let face = font::REGULAR.face(size);
            for (cluster, origin, painted) in PAINTED {
                let shown = emoji(face, cluster).unwrap();
                let cell = Cell::of(face);
                assert_eq!((cell.lead, cell.top), origin, "{cluster:?}");
                assert_eq!(cell.painted(shown), painted, "{cluster:?}");
            }
        }

        #[test]
        fn parts_are_drawn_side_by_side() {
            let size = 16;
            let face = font::REGULAR.face(size);
            assert!(matches!(emoji(face, PARTS), Some(Shown::Parts(_, 2))));
            let cell = Cell::of(face);
            let second = at(cell.lead) + usize::try_from(cell.advance).unwrap();
            let end = second + usize::from(cell.store.size);
            let pixels = render(PARTS, size, whole());
            assert!(touched(&pixels, second..end, 0..HEIGHT));
            assert!(!touched(&pixels, end..WIDTH, 0..HEIGHT));
        }

        #[test]
        fn flag_is_a_badge() {
            let size = 16;
            assert!(matches!(
                emoji(font::REGULAR.face(size), FLAG),
                Some(Shown::Flag(_))
            ));
            let width = Font::advance(&font::REGULAR, FLAG, size);
            let pixels = render(FLAG, size, whole());
            let fill = RawU16::from(BADGE).into_inner().to_be_bytes();
            assert!(pixels.chunks_exact(2).any(|p| p == fill));
            // The code is drawn on it.
            let text = RawU16::from(theme::TEXT).into_inner().to_be_bytes();
            assert!(pixels.chunks_exact(2).any(|p| p == text));
            let right = 4 + usize::try_from(width).unwrap();
            assert!(!touched(&pixels, right..WIDTH, 0..HEIGHT));
        }
    }
}
