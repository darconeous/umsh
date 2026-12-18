//! Add peer: the devices that have Add peer open too around this one on a
//! radar, each in its color for this visit and by its model alone, or
//! past six of them as rows; beside them what to do, and the other ways,
//! My code and Enter address. An ending shows as a notice over it.
//!
//! Where each device sits, and what picking one does, is
//! [`crate::radar`]'s; this only draws.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Mask, Painter, Rect, Size};

use super::{disc_mask, glyph, inline_disc, nearness, outline};
use crate::board::Metrics;
use crate::message_text::advance;
use crate::model::{ExchangeEnd, NearbyDevice, State};
use crate::nav::keys;
use crate::peer_text::model_name;
use crate::radar::{self, Entry, Geometry, MeetNotice, Role};
use crate::view::header::header;
use crate::view::setting::{Frame, chevron, framed, shell};
use crate::view::{Node, POPOVER_MOTION, Ui, icon, line, list, rule};
use crate::{font, theme};

/// The radar's fill, and its rings.
const RADAR_FILL_HEX: u32 = theme::blend(theme::ACCENT_HEX, theme::BACKGROUND_HEX, 15);
const RADAR_FILL: Rgb565 = theme::mix(theme::ACCENT_HEX, theme::BACKGROUND_HEX, 15);
const RING: Rgb565 = theme::mix(theme::ACCENT_HEX, theme::BACKGROUND_HEX, 41);
const INNER_RING: Rgb565 = theme::mix(theme::ACCENT_HEX, theme::BACKGROUND_HEX, 66);
/// The inner ring's diameter, per cent of the outer's.
const INNER_RING_PERCENT: u32 = 84;
/// The arc's track, under its lit part.
const ARC_TRACK: Rgb565 = theme::mix(theme::ACCENT_HEX, theme::BACKGROUND_HEX, 64);
/// How much of a turn the arc's lit part is.
const ARC_SPAN: f32 = 0.4;
/// The focus ring about a device's disc: its width, and the gap of the
/// radar's fill between it and the disc.
const FOCUS_RING: u32 = 2;
const FOCUS_GAP: u32 = 3;
/// Either side of a label's text, where the rings under it stop.
const CUT_GAP: u32 = 3;
/// The header's glyph of this device, and a crowd row's.
const SMALL: u32 = 26;
/// How far the You mark and the right column's text sit in.
const INSET: u32 = 12;
/// Above the caption.
const CAPTION_TOP: u32 = 10;
/// Between the words and discs of a caption's line.
const CAPTION_GAP: u32 = 4;
/// Between Other ways and its rows.
const WAYS_GAP: u32 = 2;
/// A row's icon and the text after it.
const WAY_GAP: u32 = 8;
/// A crowd row's corners, and its focus outline.
const ROW_RADIUS: u32 = 8;
const ROW_OUTLINE: u32 = 2;
/// A crowd row's glow, in steps from its edge in: how far in each starts,
/// and how much of the device's color it is, of 255.
const GLOW: [(u32, u8); 2] = [(0, 120), (2, 200)];
/// The scroll bar's width, and its thumb's least height.
const BAR: u32 = 3;
const THUMB_MIN: u32 = 12;
/// The notice: its height, widest, margin from the screen's edges,
/// corners, and the gap between its pieces.
const NOTICE_HEIGHT: u32 = 50;
const NOTICE_WIDTH: u32 = 320;
const NOTICE_MARGIN: u32 = 16;
const NOTICE_RADIUS: u32 = 14;
const NOTICE_GAP: u32 = 8;
/// How much of Add peer shows under the notice.
const DIMMED: u8 = 115;

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let g = radar::geometry(m);
    let view = &state.meet_view;
    let entries = state.meet_entries();
    shell(ui, |ui| {
        ui.stack(|ui| {
            header(ui, m, "Add peer", None, None, State::add_peer_back);
            if let Some(color) = state.meet.own_color {
                you(ui, m, color, state.board.model);
            }
        })
        .fill_width();
        ui.stack(|ui| {
            ui.row(|ui| {
                if view.crowd {
                    crowd(state, ui, &g, &entries);
                } else {
                    self::radar(state, ui, &g, &entries);
                }
                right_column(state, ui, &g, &entries);
            })
            .gap(g.right_x - g.radar_w)
            .align_children(Align::Start)
            .focus_scope(Boundary::Wrap)
            .on_turn(State::turn_add_peer)
            .no_animation()
            .fill_width()
            .fill_height();
        })
        // Dimmed under the notice, and lit again, as the notice fades.
        .opacity(if view.notice.is_some() { DIMMED } else { 255 })
        .animation(POPOVER_MOTION)
        .fill_width()
        .fill_height();
    })
    .on_back(State::add_peer_back);
    if let Some(n) = view.notice {
        notice(ui, m, n);
    }
}

/// This device's color for this visit, beside You, at the header's end.
fn you(ui: &mut Ui, m: &'static Metrics, color: u32, model: u16) {
    ui.row(|ui| {
        line(
            ui,
            "You",
            &font::SEMIBOLD,
            m.secondary,
            theme::TEXT_TERTIARY,
        );
        glyph(ui, color, SMALL, model);
    })
    .gap(6)
    .align_children(Align::Center)
    .margin_right(INSET)
    .align(Alignment::RIGHT);
}

// --- Radar ---

/// Where something `w` by `h` sits with its middle at `p`, in the radar's
/// stack.
fn place<K>(node: Node<'_, K>, p: Point, w: u32, h: u32) -> Node<'_, K> {
    let x = (p.x - (w / 2) as i32).max(0) as u32;
    let y = (p.y - (h / 2) as i32).max(0) as u32;
    node.size(w, h)
        .align(Alignment::TOP_LEFT)
        .margin_left(x)
        .margin_top(y)
}

/// The top left of something `size` across with its middle at `p`.
const fn corner(p: Point, size: u32) -> Point {
    Point::new(p.x - (size / 2) as i32, p.y - (size / 2) as i32)
}

/// The radar: this device in the middle, and around it each device listed.
#[inline(never)]
fn radar(state: &State, ui: &mut Ui, g: &Geometry, entries: &[Entry]) {
    let slots = &state.meet_view.slots;
    let placed: heapless::Vec<(Entry, u8, Point), { radar::SLOTS }> = radar::order(slots)
        .iter()
        .filter_map(|p| {
            let entry = *entries.iter().find(|e| e.device.id == p.id)?;
            Some((
                entry,
                p.slot,
                radar::position(g, p.slot, entry.device.nearness),
            ))
        })
        .collect();
    let occupied = placed
        .iter()
        .fold(0u8, |bits, &(_, slot, _)| bits | 1 << slot);
    // Each label's text, where the rings under it stop and a hop above it
    // ends.
    let mut labels = Holes::default();
    for &(entry, slot, p) in &placed {
        labels.push(label_box(g, entry, slot, occupied, p));
    }
    ui.stack(|ui| {
        let ring = 2 * g.ring;
        place(ui.circle(), g.center, ring, ring)
            .fill(RADAR_FILL)
            .border(1, RING);
        let inner = g.ring * INNER_RING_PERCENT / 100;
        let holes = labels.from(corner(g.center, inner));
        place(
            ui.canvas(holes.revision(), move |_, p, rect| {
                holes.around(p, rect, |p| p.stroke_circle(rect, 1, INNER_RING));
            }),
            g.center,
            inner,
            inner,
        );
        center(state, ui, g);
        for &(entry, slot, p) in &placed {
            if entry.role == Role::Awaited && !state.dark {
                let size = 2 * g.arc + g.arc_dot;
                // Its step, which never comes round again: a build at a
                // later step paints it, as its ticks between builds do.
                let step = (state.uptime / radar::ARC_STEP_MS) as u32;
                let mut own = Holes::default();
                own.push(label_box(g, entry, slot, occupied, p));
                let holes = own.from(corner(p, size));
                place(
                    ui.canvas(step, move |s, p, rect| draw_arc(s, p, rect, holes)),
                    p,
                    size,
                    size,
                )
                .key(keys::nearby_arc(entry.device.id));
            }
        }
        for &(entry, slot, p) in &placed {
            let room = radar::hop_room(g, p, labels.rects());
            device(
                state,
                ui,
                g,
                entry,
                p,
                label_box(g, entry, slot, occupied, p),
                room,
            );
        }
        // A label the notice's edge would cut through goes while it shows.
        let notice = state.meet_view.notice.map(|_| notice_band(g));
        for &(entry, slot, p) in &placed {
            let label = label_box(g, entry, slot, occupied, p);
            let (top, bottom) = (label.origin.y, label.origin.y + g.label_h as i32);
            if notice.is_some_and(|(above, below)| top < below && above < bottom) {
                continue;
            }
            let focused = ui.interaction(keys::nearby(entry.device.id)).focused;
            let width = radar::label_width(g, slot, occupied);
            let top = Point::new(p.x, p.y + (g.disc / 2 + g.label_h / 2) as i32);
            let (face, color) = if focused {
                (&font::BOLD, theme::TEXT)
            } else {
                (&font::MEDIUM, theme::TEXT_SECONDARY)
            };
            place(
                ui.stack(|ui| {
                    line(ui, model_name(entry.device.model), face, g.label, color);
                }),
                top,
                width,
                g.label_h,
            )
            .align_children(Alignment::CENTER);
        }
    })
    .size(g.radar_w, g.body_h);
}

/// The text of the label under a device at `p` in `slot`, in the radar's
/// coordinates, as wide as it is at its boldest, and `CUT_GAP` more either
/// side.
fn label_box(g: &Geometry, entry: Entry, slot: u8, occupied: u8, p: Point) -> Rect {
    let text = advance(model_name(entry.device.model), &font::BOLD, g.label)
        .min(radar::label_width(g, slot, occupied))
        + 2 * CUT_GAP;
    Rect::new(
        Point::new(p.x - (text / 2) as i32, p.y + (g.disc / 2) as i32),
        Size::new(text, g.label_h),
    )
}

/// This device, in its color for this visit; a new color grows in over
/// the old one.
fn center(state: &State, ui: &mut Ui, g: &Geometry) {
    let own = state.meet.own_color;
    let grow = state.meet_view.grow.filter(|_| own.is_some());
    let base = grow.map(|(old, _)| old).or(own);
    let d = g.disc;
    place(
        ui.stack(|ui| {
            disc(ui, base, d);
            if let (Some((_, at)), Some(new)) = (grow, own) {
                let size = if state.uptime < at + radar::GROW_START_MS {
                    2
                } else {
                    d
                };
                ui.circle()
                    .key(keys::YOU_GROW)
                    .fill(theme::session(new))
                    .size(size, size)
                    .animation(Animation::ease_out(Duration::from_millis(radar::GROW_MS)));
            }
            ui.mask(outline(d, crate::models::form(state.board.model)))
                .color(theme::BACKGROUND);
        }),
        g.center,
        d,
        d,
    )
    .align_children(Alignment::CENTER);
}

/// A disc `size` across in `color`, or unlit with none yet.
fn disc(ui: &mut Ui, color: Option<u32>, size: u32) {
    let fill = color.map_or(theme::NEAR_UNLIT, theme::session);
    match disc_mask(size) {
        Some(mask) => _ = ui.mask(mask).color(fill),
        None => _ = ui.circle().fill(fill).size(size, size),
    }
}

/// A device on the radar at `p`: the button pressing it picks it, its
/// focus ring, open where `label` is, and its disc, hopping while it asks
/// as high as `room` lets it.
#[inline(never)]
fn device(
    state: &State,
    ui: &mut Ui,
    g: &Geometry,
    entry: Entry,
    p: Point,
    label: Rect,
    room: i32,
) {
    let NearbyDevice {
        id, color, model, ..
    } = entry.device;
    let key = keys::nearby(id);
    let d = g.disc;
    place(
        ui.button(key, |ui, standing| {
            if standing.focused {
                let ring = d + 2 * (FOCUS_GAP + FOCUS_RING);
                let mut own = Holes::default();
                own.push(label);
                let holes = own.from(corner(p, ring));
                ui.canvas(label.size.width, move |_, p, rect| {
                    holes.around(p, rect, |p| p.stroke_circle(rect, FOCUS_RING, theme::TEXT));
                })
                .size(ring, ring);
            }
            if entry.role == Role::Asking {
                // Where it rests, under the hop: the target never moves.
                ui.circle()
                    .fill(theme::mix(color, RADAR_FILL_HEX, 56))
                    .border(1, theme::mix(color, RADAR_FILL_HEX, 230))
                    .size(d, d);
                let step = state
                    .meet_view
                    .askers
                    .iter()
                    .find(|&&(asker, _)| asker == color)
                    .filter(|_| !state.meet_view.crowd)
                    .map(|&(_, since)| radar::hop(since, state.uptime));
                let lift = step.map_or(0, |s| s.lift.min(room));
                let ms = Duration::from_millis(u64::from(step.map_or(0, |s| s.ms)));
                let curve = if lift > 0 {
                    Animation::ease_out(ms)
                } else {
                    Animation::ease_in(ms)
                };
                ui.stack(|ui| glyph(ui, color, d, model))
                    .key(keys::nearby_hop(id))
                    .offset(Point::new(0, -lift))
                    .animation(curve);
            } else {
                glyph(ui, color, d, model);
            }
        })
        .align_children(Alignment::CENTER)
        .on_press(move |s| s.pick_device(id)),
        p,
        g.button,
        g.button,
    );
}

/// The labels' text, where a ring drawn under them stops, in the
/// coordinates of whatever holds them.
#[derive(Clone, Copy, Default)]
struct Holes {
    rects: [Rect; radar::SLOTS],
    len: u8,
}

impl Holes {
    fn push(&mut self, rect: Rect) {
        if let Some(at) = self.rects.get_mut(usize::from(self.len)) {
            *at = rect;
            self.len += 1;
        }
    }

    fn rects(&self) -> &[Rect] {
        &self.rects[..usize::from(self.len)]
    }

    /// The same, seen from a canvas whose top left is at `origin`.
    fn from(mut self, origin: Point) -> Self {
        for rect in &mut self.rects[..usize::from(self.len)] {
            rect.origin = rect.origin - origin;
        }
        self
    }

    /// Whether one of them holds the pixel at `x`, `y`.
    fn hold(&self, x: i32, y: i32) -> bool {
        self.rects().iter().any(|r| {
            let (left, top) = (r.origin.x, r.origin.y);
            (left..left + r.size.width as i32).contains(&x)
                && (top..top + r.size.height as i32).contains(&y)
        })
    }

    /// A canvas's revision that changes with them.
    fn revision(&self) -> u32 {
        self.rects().iter().fold(0x811C_9DC5, |h: u32, r| {
            [
                r.origin.x as u32,
                r.origin.y as u32,
                r.size.width,
                r.size.height,
            ]
            .iter()
            .fold(h, |h, &v| (h ^ v).wrapping_mul(0x0100_0193))
        })
    }

    /// Paints, through `paint`, each part of `rect` that none of them
    /// covers, given them in `rect`'s own coordinates.
    fn around(&self, p: &mut Painter<'_>, rect: Rect, mut paint: impl FnMut(&mut Painter<'_>)) {
        let (x0, y0) = (rect.origin.x, rect.origin.y);
        let (right, bottom) = (x0 + rect.size.width as i32, y0 + rect.size.height as i32);
        let mut ys: heapless::Vec<i32, { 2 * radar::SLOTS + 2 }> = heapless::Vec::new();
        _ = ys.push(y0);
        _ = ys.push(bottom);
        for r in self.rects() {
            let top = (y0 + r.origin.y).clamp(y0, bottom);
            _ = ys.push(top);
            _ = ys.push((top + r.size.height as i32).clamp(y0, bottom));
        }
        ys.sort_unstable();
        for band in ys.windows(2) {
            let (top, end) = (band[0], band[1]);
            if top == end {
                continue;
            }
            let mut across: heapless::Vec<(i32, i32), { radar::SLOTS }> = self
                .rects()
                .iter()
                .filter(|r| y0 + r.origin.y <= top && end <= y0 + r.origin.y + r.size.height as i32)
                .map(|r| (x0 + r.origin.x, x0 + r.origin.x + r.size.width as i32))
                .collect();
            across.sort_unstable();
            let mut x = x0;
            for (from, to) in across.into_iter().chain([(right, right)]) {
                let from = from.min(right);
                if from > x {
                    let open = Rect::new(
                        Point::new(x, top),
                        Size::new((from - x) as u32, (end - top) as u32),
                    );
                    paint(&mut p.clip_to(open));
                }
                x = x.max(to);
            }
        }
    }
}

/// The arc turning about the device asked, in `rect`: a faint track, and
/// two fifths of it lit, a step further each spinner step, both stopping
/// at `holes`. Painted from the time it is painted at, so that a step
/// paints it alone. Both edges of each are smoothed as a circle's are.
fn draw_arc(state: &State, p: &mut Painter<'_>, rect: Rect, holes: Holes) {
    use core::f32::consts::{FRAC_PI_2, TAU};
    /// Columns blended at a time.
    const CHUNK: usize = 64;
    let g = radar::geometry(state.metrics());
    let (w, h) = (rect.size.width as i32, rect.size.height as i32);
    // Radii in half pixels, distances squared in half pixels, from the
    // middle of `rect`.
    let (r, wide) = (2 * g.arc as i32, g.arc_dot as i32);
    let phase = f32::from(radar::arc_phase(state.uptime)) / f32::from(radar::ARC_PHASES);
    let start = phase * TAU - FRAC_PI_2;
    let end = start + ARC_SPAN * TAU;
    let (from, to) = (
        (libm::cosf(start), libm::sinf(start)),
        (libm::cosf(end), libm::sinf(end)),
    );
    let clip = p.clip();
    let rows = (clip.origin.y - rect.origin.y).max(0)
        ..(clip.origin.y + clip.size.height as i32 - rect.origin.y).min(h);
    for y in rows {
        let dy = 2 * y + 1 - h;
        for x0 in (0..w).step_by(CHUNK) {
            let (mut track, mut lit) = ([0; CHUNK], [0; CHUNK]);
            let n = (w - x0).min(CHUNK as i32);
            for (i, x) in (x0..x0 + n).enumerate() {
                if holes.hold(x, y) {
                    continue;
                }
                let dx = 2 * x + 1 - w;
                let d = dx * dx + dy * dy;
                track[i] = band_cover(d, r - 1, r + 1);
                let (fx, fy) = (dx as f32, dy as f32);
                // Clockwise of the start, and short of the end.
                if from.0 * fy - from.1 * fx >= 0.0 && fx * to.1 - fy * to.0 >= 0.0 {
                    lit[i] = band_cover(d, r - wide, r + wide);
                }
            }
            let at = Point::new(rect.origin.x + x0, rect.origin.y + y);
            let n = n as usize;
            p.coverage_span(at, &track[..n], ARC_TRACK);
            p.coverage_span(at, &lit[..n], theme::ACCENT);
        }
    }
}

/// How much of a pixel its center's squared distance `d` from the center
/// covers of the band between the radii `inner` and `outer`, all in half
/// pixels: the disc within `outer`, less the one within `inner`, each by
/// the engine's rule for a circle's edge.
fn band_cover(d: i32, inner: i32, outer: i32) -> u8 {
    // `((r + ½)² - dist²) / 2r` within 0 and 1, of 255 rounded to
    // nearest, doubled.
    let disc = |radius: i32| {
        if radius <= 0 {
            return 0;
        }
        let band = 4 * radius;
        (((radius + 1).pow(2) - d).clamp(0, band) * 255 + band / 2) / band
    };
    (disc(outer) - disc(inner)).max(0) as u8
}

// --- Crowd ---

/// Past six devices, rows in place of the radar, with a bar where there
/// are more than show.
#[inline(never)]
fn crowd(state: &State, ui: &mut Ui, g: &Geometry, entries: &[Entry]) {
    let row = g.row;
    let count = entries.len();
    let focused = entries
        .iter()
        .position(|e| ui.interaction(keys::nearby(e.device.id)).focused);
    ui.stack(|ui| {
        list(ui, |ui| {
            ui.list(
                count,
                Extent::Fixed(row),
                |i| keys::nearby(entries[i].device.id),
                |ui, i, key| crowd_row(ui, g, key, entries[i]),
            );
        })
        .fill_width()
        .fill_height();
        // Away from the rows, they stay where they were turned from.
        let at = focused.unwrap_or(usize::from(state.meet_view.crowd_row));
        if let Some((top, height)) = thumb(g.body_h, row, count, at) {
            ui.rect()
                .fill(theme::LINE)
                .radius(1)
                .size(BAR, g.body_h)
                .align(Alignment::TOP_RIGHT);
            ui.rect()
                .fill(theme::TEXT_TERTIARY)
                .radius(1)
                .size(BAR, height)
                .margin_top(top)
                .align(Alignment::TOP_RIGHT);
        }
    })
    .size(g.radar_w, g.body_h);
}

/// Where the scroll bar's thumb is and how tall, over `count` rows `row`
/// tall in `height`, scrolled to the `at`th; none where they all show.
const fn thumb(height: u32, row: u32, count: usize, at: usize) -> Option<(u32, u32)> {
    let total = row * count as u32;
    if total <= height || count < 2 {
        return None;
    }
    let mut thumb = height * height / total;
    if thumb < THUMB_MIN {
        thumb = THUMB_MIN;
    }
    let at = if at >= count { count - 1 } else { at };
    Some(((height - thumb) * at as u32 / (count as u32 - 1), thumb))
}

/// A device's row in a crowd: its disc, glowing while it asks, its model,
/// and how near it seems.
#[inline(never)]
fn crowd_row(ui: &mut Ui, g: &Geometry, key: FocusKey, entry: Entry) {
    let NearbyDevice {
        id,
        color,
        model,
        nearness: near,
        ..
    } = entry.device;
    let asking = entry.role == Role::Asking;
    // Within the focus outline, which is drawn over it.
    let glow = g.row - 2 - 2 * ROW_OUTLINE;
    ui.button(key, |ui, row| {
        ui.stack(|ui| {
            ui.row(|ui| {
                ui.stack(|ui| {
                    if asking {
                        for (inset, alpha) in GLOW {
                            let size = glow - 2 * inset;
                            ui.circle()
                                .fill(theme::mix(color, theme::BACKGROUND_HEX, alpha))
                                .size(size, size);
                        }
                    }
                    glyph(ui, color, SMALL, model);
                })
                .align_children(Alignment::CENTER)
                .width(g.disc_column)
                .fill_height();
                let face = if row.focused {
                    &font::BOLD
                } else {
                    &font::MEDIUM
                };
                line(ui, model_name(model), face, g.row_text, theme::TEXT);
                ui.spacer();
                if let Some(near) = near {
                    nearness(ui, near);
                }
            })
            .gap(g.row_gap)
            .align_children(Align::Center)
            .pad_right(g.row_end)
            .fill_width()
            .fill_height();
        })
        .height(g.row - 2)
        .fill_width()
        .radius(ROW_RADIUS)
        .when(row.focused, |look| {
            look.fill(theme::FOCUS).border(ROW_OUTLINE, theme::ACCENT)
        })
        .when(asking && !row.focused, |look| {
            look.fill(theme::mix(color, theme::BACKGROUND_HEX, 56))
        });
        if !row.focused && !asking {
            rule(ui, INSET);
        }
    })
    .fill_width()
    .pad_left(4)
    .pad_right(BAR + 4)
    .pad_y(1)
    .on_press(move |s| s.pick_device(id));
}

// --- Beside ---

/// What to do, then the other ways at the column's foot.
#[inline(never)]
fn right_column(state: &State, ui: &mut Ui, g: &Geometry, entries: &[Entry]) {
    let m = state.metrics();
    let lines = caption(Say::of(state, entries), g.narrow);
    ui.column(|ui| {
        ui.column(|ui| {
            for parts in &lines {
                ui.row(|ui| {
                    for &part in parts {
                        match part {
                            Part::Text(text) => {
                                _ = line(ui, text, &font::REGULAR, g.caption, theme::TEXT_SECONDARY)
                            }
                            Part::Name(text) => {
                                _ = line(ui, text, &font::SEMIBOLD, g.caption, theme::TEXT);
                            }
                            Part::Disc(color) => inline_disc(ui, color, g.caption + 2),
                        }
                    }
                })
                .gap(CAPTION_GAP)
                .align_children(Align::Center);
            }
        })
        .align_children(Align::Start)
        .pad_left(INSET)
        .pad_top(CAPTION_TOP)
        .fill_width();
        ui.spacer();
        line(
            ui,
            "Other ways",
            &font::BOLD,
            m.rail_label,
            theme::TEXT_TERTIARY,
        )
        .pad_left(INSET)
        .margin_bottom(WAYS_GAP)
        .fill_width();
        way(
            ui,
            g,
            keys::SHOW_MY_CODE,
            &icon::QR_16,
            "My code",
            State::show_my_code,
        );
        // Only saved peers are reached while the limits say so.
        if !state.saved_only() {
            way(
                ui,
                g,
                keys::ENTER_ADDRESS,
                &icon::KEYS_16,
                "Enter address",
                State::open_enter_address,
            );
        }
    })
    .align_children(Align::Start)
    .width(g.right_w)
    .fill_height();
}

/// One of the other ways: its icon, what it is, and that it goes on.
fn way(
    ui: &mut Ui,
    g: &Geometry,
    key: FocusKey,
    mask: &'static Mask,
    text: &'static str,
    act: fn(&mut State),
) {
    framed(
        ui,
        key,
        Frame::new(g.way_row),
        |ui, focused| {
            ui.row(|ui| {
                ui.mask(mask).color(theme::ACCENT);
                let face = if focused { &font::BOLD } else { &font::REGULAR };
                ui.text_static(text)
                    .font(face, g.way_size)
                    .color(theme::TEXT)
                    .lines(1);
                if g.way_chevron {
                    ui.spacer();
                    chevron(ui);
                }
            })
            .gap(WAY_GAP)
            .align_children(Align::Center)
            .fill_width();
        },
        |_| {},
    )
    .on_press(act);
}

/// A piece of a caption's line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Text(&'static str),
    /// A screen's name, set apart.
    Name(&'static str),
    /// A device, by its color.
    Disc(u32),
}

/// A caption's lines, each of a few pieces.
type Lines = heapless::Vec<heapless::Vec<Part, 3>, 4>;

fn lines(of: &[&[Part]]) -> Lines {
    of.iter()
        .map(|line| line.iter().copied().collect())
        .collect()
}

/// What the caption is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Say {
    /// Nothing: a notice says it.
    Nothing,
    /// The session could not be set up.
    Broken,
    /// The device in this color asks.
    Pick(u32),
    /// Several devices ask: hopping on the radar, or glowing in a crowd.
    PickSeveral { crowd: bool },
    /// The device in this color was asked.
    Waiting(u32),
    /// Devices are listed, nothing under way.
    Choose,
    /// Nobody nearby yet.
    Empty,
}

impl Say {
    fn of(state: &State, entries: &[Entry]) -> Self {
        let view = &state.meet_view;
        let role = |role| entries.iter().find(|e| e.role == role);
        if view.notice.is_some() {
            Self::Nothing
        } else if view.broken {
            Self::Broken
        } else if let Some(asking) = role(Role::Asking) {
            let several = entries.iter().filter(|e| e.role == Role::Asking).count() > 1;
            if several {
                Self::PickSeveral { crowd: view.crowd }
            } else {
                Self::Pick(asking.device.color)
            }
        } else if let Some(awaited) = role(Role::Awaited) {
            Self::Waiting(awaited.device.color)
        } else if entries.is_empty() {
            Self::Empty
        } else {
            Self::Choose
        }
    }
}

/// What the caption says, in lines, broken shorter for a `narrow` column.
fn caption(say: Say, narrow: bool) -> Lines {
    use Part::{Disc, Name, Text};
    match (say, !narrow) {
        (Say::Nothing, _) => Lines::new(),
        (Say::Broken, true) => lines(&[&[Text("Can't start"), Name("Add peer.")]]),
        (Say::Broken, false) => lines(&[&[Text("Can't start")], &[Name("Add peer.")]]),
        (Say::Pick(color), true) => lines(&[&[Text("Pick"), Disc(color), Text("to exchange.")]]),
        (Say::Pick(color), false) => lines(&[
            &[Text("Pick"), Disc(color), Text("to")],
            &[Text("exchange.")],
        ]),
        (Say::PickSeveral { crowd: false }, true) => {
            lines(&[&[Text("Pick a hopping color")], &[Text("to exchange.")]])
        }
        (Say::PickSeveral { crowd: false }, false) => lines(&[
            &[Text("Pick a hopping")],
            &[Text("color to")],
            &[Text("exchange.")],
        ]),
        (Say::PickSeveral { crowd: true }, true) => {
            lines(&[&[Text("Pick a glowing color")], &[Text("to exchange.")]])
        }
        (Say::PickSeveral { crowd: true }, false) => lines(&[
            &[Text("Pick a glowing")],
            &[Text("color to")],
            &[Text("exchange.")],
        ]),
        (Say::Waiting(color), _) => lines(&[&[Text("Waiting for"), Disc(color)]]),
        (Say::Choose, _) => lines(&[&[Text("Pick the color on")], &[Text("their screen.")]]),
        (Say::Empty, true) => lines(&[
            &[Text("To add a nearby device,")],
            &[Text("open"), Name("Add peer"), Text("on")],
            &[Text("that device.")],
        ]),
        (Say::Empty, false) => lines(&[
            &[Text("To add a nearby")],
            &[Text("device, open")],
            &[Name("Add peer"), Text("on that")],
            &[Text("device.")],
        ]),
    }
}

// --- Notice ---

/// Where the notice's card runs, top to bottom, in the radar's
/// coordinates: across the middle of the body.
fn notice_band(g: &Geometry) -> (i32, i32) {
    let top = ((g.body_h - NOTICE_HEIGHT) / 2) as i32;
    (top, top + NOTICE_HEIGHT as i32)
}

/// How an exchange ended, over the radar, until it goes or a key lets go
/// of it.
fn notice(ui: &mut Ui, m: &'static Metrics, n: MeetNotice) {
    let g = radar::geometry(m);
    let size = g.caption;
    let width = NOTICE_WIDTH.min(m.width - 2 * NOTICE_MARGIN);
    let said = |ui: &mut Ui, text: &'static str| {
        _ = line(ui, text, &font::SEMIBOLD, size, theme::TEXT);
    };
    ui.floating(|ui| {
        ui.row(|ui| match (n.end, n.with) {
            (ExchangeEnd::NotNow, Some(d)) => {
                inline_disc(ui, d.color, size + 2);
                said(ui, "declined.");
            }
            (ExchangeEnd::Busy, Some(d)) => {
                inline_disc(ui, d.color, size + 2);
                said(ui, "was busy.");
            }
            (ExchangeEnd::Left, Some(d)) => {
                inline_disc(ui, d.color, size + 2);
                said(ui, "left.");
            }
            // Our ask ran out; the session goes on.
            (ExchangeEnd::TimedOut, Some(d)) if !n.reopen => {
                inline_disc(ui, d.color, size + 2);
                said(ui, "didn't answer.");
            }
            (ExchangeEnd::TimedOut, _) => said(ui, "Timed out. Nothing saved."),
            (ExchangeEnd::Different, _) => {
                ui.mask(&icon::WARNING).color(theme::RED);
                said(ui, "Codes differ. Nothing saved.");
            }
            _ => said(ui, "Not exchanged. Nothing saved."),
        })
        .gap(NOTICE_GAP)
        .align_children(Align::Center)
        .pad_x(NOTICE_MARGIN)
        .fill_height();
    })
    .size(width, NOTICE_HEIGHT)
    .margin_top(m.strip + m.header + notice_band(&g).0 as u32)
    .align(Alignment::TOP)
    .fill(theme::MENU)
    .radius(NOTICE_RADIUS)
    .border(1, theme::MENU_LINE)
    .fade(POPOVER_MOTION)
    .pass_through();
}

#[cfg(test)]
mod tests {
    extern crate std;

    use umsh_embedded_gui::Font as _;

    use super::*;
    use crate::board::Board;

    fn width(parts: &[Part], size: u32) -> u32 {
        let each: u32 = parts
            .iter()
            .map(|part| match *part {
                Part::Text(text) => advance(text, &font::REGULAR, size),
                Part::Name(text) => advance(text, &font::SEMIBOLD, size),
                Part::Disc(_) => size + 2,
            })
            .sum();
        each + CAPTION_GAP * (parts.len() as u32).saturating_sub(1)
    }

    /// Every caption's lines, and the other ways' rows, fit beside the
    /// radar on both boards, with nothing cut short.
    #[test]
    fn captions_and_ways_fit_their_column() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let g = radar::geometry(m);
            let room = g.right_w - INSET;
            let all = [
                Say::Broken,
                Say::Pick(0),
                Say::PickSeveral { crowd: false },
                Say::PickSeveral { crowd: true },
                Say::Waiting(0),
                Say::Choose,
                Say::Empty,
            ]
            .map(|say| caption(say, g.narrow));
            let line_h = font::REGULAR.line(g.caption).height();
            let label_h = font::BOLD.line(m.rail_label).height();
            for caption in &all {
                for parts in caption {
                    let w = width(parts, g.caption);
                    assert!(w <= room, "{}: {parts:?} is {w} of {room}", m.width);
                }
                // Over Other ways and its rows.
                let tall = CAPTION_TOP + line_h * caption.len() as u32;
                let below = label_h + WAYS_GAP + 2 * g.way_row;
                assert!(tall + below <= g.body_h, "{}: {caption:?}", m.width);
            }
            // A way's row: its outline's margins and insets, the icon, the
            // gap, the label at its boldest, and the chevron where shown.
            let inner = g.right_w - 4 * 2 - 8 - 10;
            for text in ["My code", "Enter address"] {
                let mut w = 16 + WAY_GAP + advance(text, &font::BOLD, g.way_size);
                if g.way_chevron {
                    // The spacer and the chevron, a gap before each.
                    w += 2 * WAY_GAP + 14;
                }
                assert!(w <= inner, "{}: {text} is {w} of {inner}", m.width);
            }
        }
    }

    /// Every model's name fits a crowd row at its boldest, beside its
    /// disc and how near it seems, on both boards.
    #[test]
    fn model_names_fit_a_crowd_row() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let g = radar::geometry(m);
            // The button's insets, the row's end, the disc's column, the
            // gaps between the four, and the nearness.
            let room = g.radar_w
                - 4
                - (BAR + 4)
                - g.row_end
                - g.disc_column
                - 3 * g.row_gap
                - icon::NEAR_3.size().width;
            for model in (0..=u16::MAX).filter_map(crate::models::name) {
                let w = advance(model, &font::BOLD, g.row_text);
                assert!(w <= room, "{}: {model} is {w} of {room}", m.width);
            }
        }
    }

    /// Each notice fits its card on both boards.
    #[test]
    fn notices_fit_their_card() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let size = radar::geometry(m).caption;
            let room = NOTICE_WIDTH.min(m.width - 2 * NOTICE_MARGIN) - 2 * NOTICE_MARGIN;
            for (lead, text) in [
                (size + 2, "declined."),
                (size + 2, "was busy."),
                (size + 2, "left."),
                (size + 2, "didn't answer."),
                (0, "Timed out. Nothing saved."),
                (18, "Codes differ. Nothing saved."),
                (0, "Not exchanged. Nothing saved."),
            ] {
                let gap = if lead > 0 { NOTICE_GAP } else { 0 };
                let w = lead + gap + advance(text, &font::SEMIBOLD, size);
                assert!(w <= room, "{}: {text} is {w} of {room}", m.width);
            }
        }
    }

    #[test]
    fn the_thumb_runs_the_bars_length() {
        assert_eq!(thumb(170, 38, 4, 0), None);
        let (top, height) = thumb(170, 38, 8, 0).unwrap();
        assert_eq!(top, 0);
        assert_eq!(height, 170 * 170 / (38 * 8));
        assert_eq!(thumb(170, 38, 8, 7).unwrap().0, 170 - height);
    }
}
