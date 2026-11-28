//! Lists: which rows to build, and where rows not built would lie.
//!
//! A list's rows lie one after another along its scroll. Rows built this
//! frame have their heights from layout; rows not built have the height
//! the list last measured for them, if it remembers one, or its estimate.
//! From those, every row has an offset, and the rows to build are the ones
//! the scroll shows and will show where a short glide comes to rest, a row
//! beyond each end, the focused row, and a row a focus request found.
//! After layout, the engine checks that the rows built cover what the
//! scroll now shows, and builds again if not.
//!
//! Where rows measure other than they were thought to, the rows after them
//! move. A list of natural heights keeps one row shown, its anchor, where
//! it was drawn, by moving its scroll as far as the anchor moved. Where a
//! row already drawn changes height, the rows it moved can ease there from
//! where they were drawn ([`Engine::slide_rows`]).

use alloc::vec::Vec;
use core::time::Duration;

use buoyant::focus::FocusKey;

use crate::anim::{Pose, Track};
use crate::engine::Engine;
use crate::geometry::{Point, Rect, Size};
use crate::kept::{self, Anchor, Edge, Entry, Kind, Known};
use crate::layout::children;
use crate::node::{Content, Motion, NONE};
use crate::sort;
use crate::ui::Extent;

/// Rows built beyond each end of what is shown, so a step of focus or a
/// small scroll finds them built.
const BEYOND: u32 = 1;
/// The most rows built in a frame, whatever is asked.
const MOST: u32 = 64;
/// The most rows kept built either side of the focused row, looking for
/// one that takes focus.
pub(crate) const MOST_REACH: u8 = 8;

/// The rows a list builds: a run, and a few more outside it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rows {
    pub first: u32,
    pub end: u32,
    /// The focused row and its neighbors, where they lie apart from the
    /// run: `(first, end)`.
    pub extra: Option<(u32, u32)>,
}

impl Rows {
    /// The rows in order.
    pub(crate) fn iter(self) -> impl Iterator<Item = u32> {
        let extra = |before: bool| {
            self.extra
                .filter(|&(first, _)| (first < self.first) == before)
                .map_or(0..0, |(first, end)| first..end)
        };
        extra(true).chain(self.first..self.end).chain(extra(false))
    }

    pub(crate) fn contains(self, index: u32) -> bool {
        (self.first..self.end).contains(&index)
            || self
                .extra
                .is_some_and(|(first, end)| (first..end).contains(&index))
    }

    /// Builds `index` and `reach` rows before and after it too (at least
    /// one each side): joined to the run where they meet it, so a step of
    /// focus from it finds the next row it can step to built.
    fn keep(&mut self, index: u32, len: u32, reach: (u8, u8)) {
        let first = index.saturating_sub(u32::from(reach.0.max(1)));
        let end = index.saturating_add(u32::from(reach.1.max(1)) + 1).min(len);
        if first <= self.end && end >= self.first {
            self.first = self.first.min(first);
            self.end = self.end.max(end);
        } else {
            self.extra = Some((first, end));
        }
    }
}

/// The heights of a list's rows: measured where known, estimated elsewhere.
pub(crate) struct Model<'a> {
    pub len: u32,
    pub estimate: u32,
    pub gap: u32,
    /// Known heights, sorted by index.
    pub known: &'a [Known],
}

impl Model<'_> {
    pub(crate) fn height(&self, index: u32) -> u32 {
        match self.known.binary_search_by_key(&index, |k| k.index) {
            Ok(i) => self.known[i].height,
            Err(_) => self.estimate,
        }
    }

    /// Where row `index` starts: one past the end of the rows before it
    /// and their gaps.
    pub(crate) fn offset_of(&self, index: u32) -> i64 {
        let pitch = i64::from(self.estimate) + i64::from(self.gap);
        let mut offset = i64::from(index) * pitch;
        for known in self.known.iter().take_while(|k| k.index < index) {
            offset += i64::from(known.height) - i64::from(self.estimate);
        }
        offset
    }

    /// The whole list's length.
    pub(crate) fn total(&self) -> i64 {
        if self.len == 0 {
            return 0;
        }
        self.offset_of(self.len) - i64::from(self.gap)
    }

    /// The row lying at `offset`, clamped to the rows there are.
    pub(crate) fn index_at(&self, offset: i64) -> u32 {
        if self.len == 0 || offset <= 0 {
            return 0;
        }
        let (mut lo, mut hi) = (0u32, self.len);
        // The last row whose start is at or before `offset`.
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if self.offset_of(mid) <= offset {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The rows lying within `view` of `from`, and [`BEYOND`] more at
    /// each end: at most [`MOST`] of them, as `(first, end)`.
    pub(crate) fn run(&self, from: i64, view: i64) -> (u32, u32) {
        let first = self.index_at(from).saturating_sub(BEYOND);
        let mut end = first;
        while end < self.len && end - first < MOST && self.offset_of(end) < from + view {
            end += 1;
        }
        (first, (end + BEYOND).min(self.len).min(first + MOST))
    }
}

/// What a list's scroll shows of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Window {
    /// Where the view starts, from the list's first row.
    pub from: i64,
    /// The view's length.
    pub view: i64,
    /// Its scroll is pinned to its end, and has not been there yet.
    pub to_end: bool,
}

impl Engine {
    /// The scroll the list at `list` lies in: the nearest one around it,
    /// short of a floating layer. `Err` where that scroll runs across.
    pub(crate) fn list_scroll(&self, list: u32) -> Result<Option<u32>, ()> {
        let mut n = list;
        while !self.nodes[n as usize].is_floating() {
            n = self.nodes[n as usize].parent;
            let Some(node) = self.nodes.get(n as usize) else {
                break;
            };
            if let Content::Scroll { options, .. } = node.content {
                return if options.across { Err(()) } else { Ok(Some(n)) };
            }
        }
        Ok(None)
    }

    /// What the list at `list` shows: from its scroll's offset at `now`
    /// and its view, and on to where a glide of a view or less comes to
    /// rest; or from the screen where it is in no scroll, and where its
    /// first row lay last frame. `None` where its scroll runs across.
    pub(crate) fn list_window(&mut self, list: u32, total: i64) -> Option<Window> {
        let scroll = self.list_scroll(list).ok()?;
        let place = self.nodes[list as usize].place;
        let top = self.kept.list(place).map_or(0, |l| i64::from(l.top));
        let now = self.frame.now;
        let Some(scroll) = scroll else {
            return Some(Window {
                from: -top,
                view: i64::from(self.screen_length),
                to_end: false,
            });
        };
        let pinned = match self.nodes[scroll as usize].content {
            Content::Scroll { options, .. } => options.pin_to_end,
            _ => None,
        };
        let scroll_place = self.nodes[scroll as usize].place;
        let kept = self.kept.scroll(scroll_place).copied();
        let heading = self
            .frame
            .headings
            .iter()
            .find(|&&(place, _)| place == scroll_place)
            .map(|&(_, to)| to);
        let window = match kept {
            Some(s) => {
                let at = i64::from(s.motion.at(now).0);
                // A glide of a view or less shows the rows it ends on too:
                // they are built with the rows shown now, not halfway
                // there. A fling, or a glide farther, would build all it
                // passes over at once. Focus just moved, the glide that
                // will reveal it.
                let coasting = heading.is_none() && s.motion.is_coasting(now);
                let to = i64::from(heading.unwrap_or_else(|| s.motion.destination()));
                let ahead = to - at;
                let view = i64::from(s.view);
                let ahead = if ahead.abs() <= view && !coasting {
                    ahead
                } else {
                    0
                };
                Window {
                    from: at.min(at + ahead) - top,
                    view: view + ahead.abs(),
                    to_end: pinned.is_some() && s.pinned != pinned,
                }
            }
            // Its scroll is not laid out yet: as much as the screen holds.
            None => Window {
                from: -top,
                view: i64::from(self.screen_length),
                to_end: pinned.is_some(),
            },
        };
        Some(if window.to_end {
            Window {
                from: (total - window.view).max(0),
                ..window
            }
        } else {
            window
        })
    }

    /// Chooses the rows the list at `index` builds this frame.
    pub(crate) fn choose_rows(
        &mut self,
        index: u32,
        len: u32,
        extent: Extent,
        key: &dyn Fn(u32) -> FocusKey,
    ) -> Rows {
        if index == NONE || len == 0 {
            return Rows::default();
        }
        let place = self.nodes[index as usize].place;
        let estimate = match extent {
            Extent::Fixed(height) => height,
            Extent::Natural { estimate, .. } => estimate,
        };

        // A focus request for a key no row built holds: find its row, once.
        let request = self.request.filter(|_| !self.request_scanned);
        let mut seek = None;
        if let Some(wanted) = request {
            seek = (0..len).find(|&i| key(i) == wanted);
            if seek.is_some() {
                self.request_found_in_list = true;
            }
        }

        // The heights are lent out while the engine is read, and put back:
        // no copy each frame.
        let (gap, focused, reach, known) = match self.kept.list(place) {
            Some(entry) => {
                // Rows may have come or gone since the heights were
                // measured: each goes with its row.
                if let Extent::Natural { remember, .. } = extent {
                    follow_keys(&mut entry.known, entry.len, len, remember, key);
                    entry.len = len;
                }
                (
                    entry.gap,
                    entry.focused,
                    entry.reach,
                    core::mem::take(&mut entry.known),
                )
            }
            None => (0, None, (1, 1), Vec::new()),
        };
        let model = Model {
            len,
            estimate,
            gap,
            known: if matches!(extent, Extent::Natural { .. }) {
                &known
            } else {
                &[]
            },
        };
        let window = self.list_window(index, model.total());
        let (first, end) = window.map_or((0, 0), |w| model.run(w.from, w.view));
        if let Some(entry) = self.kept.list(place) {
            entry.known = known;
        }
        if window.is_none() {
            debug_assert!(false, "a list runs down, and its scroll across");
            self.drop_one();
            return Rows::default();
        }
        let mut rows = Rows {
            first,
            end,
            extra: None,
        };
        // A row a request found is built where it lies: around it, if it is
        // far from the rest.
        if let Some(found) = seek
            && !rows.contains(found)
        {
            let span = (end - first).max(1);
            let first = found.saturating_sub(BEYOND);
            rows = Rows {
                first,
                end: (first + span).min(len),
                extra: None,
            };
        }
        // The focused row stays built while focus is on it, wherever rows
        // came or went around it.
        if let Some((near, wanted)) = focused
            && let Some(focused) = find(len, near, wanted, key)
        {
            rows.keep(focused, len, reach);
        }
        if let Content::List { run, .. } = &mut self.nodes[index as usize].content {
            *run = (rows.first, rows.end);
        }
        self.chosen.push((place, rows));
        rows
    }

    /// Keeps what each list of natural heights shows where it was drawn,
    /// as Buoyant's `LazyForEach` reports its drift to its scroll: the
    /// scroll moves as far as the list's anchor row moved in layout, and
    /// the anchor is chosen again from the rows now shown. One list moves a
    /// scroll: the first shown in it.
    pub(crate) fn anchor_lists(&mut self) {
        let now = self.frame.now;
        let mut moved: Vec<u32> = Vec::new();
        for i in 0..self.nodes.len() {
            // Read in place: copying every node to look at it would cost a
            // node's bytes each.
            let Content::List {
                extent: Extent::Natural { .. },
                len,
                ..
            } = self.nodes[i].content
            else {
                continue;
            };
            let (place, pad) = (self.nodes[i].place, self.nodes[i].padding.top);
            let Some(entry) = self.kept.list(place) else {
                continue;
            };
            let drift = core::mem::take(&mut entry.drift);
            let top = i64::from(entry.top);
            // The anchor the first layout since the rows' edges were taken
            // kept still, before one is chosen anew: a row that changed
            // height then stays at that edge, though a later build in the
            // settle may choose the other.
            let bottom = entry.anchor.is_some_and(|a| a.bottom);
            entry.by_bottom.get_or_insert(bottom);
            let Ok(Some(scroll)) = self.list_scroll(i as u32) else {
                continue;
            };
            let pinned = match self.nodes[scroll as usize].content {
                Content::Scroll { options, .. } => options.pin_to_end.is_some(),
                _ => false,
            };
            let view = i64::from(self.frame.layout.scroll_view(&self.nodes, scroll));
            // Content the view holds whole is placed by the scroll's short
            // alignment, which keeps its edge there still: moving the
            // offset too would carry it past its reach and back.
            let fits = self.frame.layout.scroll_max(&self.nodes, scroll) <= 0;
            let first = !moved.contains(&scroll);
            let Some(s) = self.kept.scroll(self.nodes[scroll as usize].place) else {
                continue;
            };
            let mut shifted = 0;
            if first && drift != 0 && !fits {
                // Its reach last frame moves with the content, so that a
                // scroll headed for its end is still found headed there.
                let drift = drift.clamp(i32::MIN.into(), i32::MAX.into()) as i32;
                s.motion.shift(drift);
                s.max = s.max.saturating_add(drift);
                moved.push(scroll);
                shifted = i64::from(drift);
            }
            let from = i64::from(s.motion.at(now).0) - top;
            let to = from + view;

            // The rows built, where they lie from the list's first row.
            let laid = &self.frame.layout.laid;
            let pad = i64::from(pad);
            let rows: Vec<(u32, FocusKey, i64, i64)> = children(&self.nodes, i as u32)
                .filter_map(|c| {
                    let Content::Row { index, key } = self.nodes[c as usize].content else {
                        return None;
                    };
                    let laid = &laid[c as usize];
                    let top = i64::from(laid.rel[1]) - pad;
                    Some((index, key, top, top + i64::from(laid.size[1])))
                })
                .collect();
            // Shown to its end, the last row's bottom; else the topmost row
            // shown.
            let end = rows
                .iter()
                .find(|&&(index, ..)| index + 1 == len)
                .filter(|&&(.., bottom)| bottom <= to && (pinned || from > 0))
                .map(|&(index, key, _, bottom)| Anchor {
                    key,
                    index,
                    bottom: true,
                    at: bottom,
                });
            let anchor = end.or_else(|| {
                rows.iter()
                    .filter(|&&(_, _, top, bottom)| top < to && bottom > from)
                    .min_by_key(|&&(index, ..)| index)
                    .map(|&(index, key, top, _)| Anchor {
                        key,
                        index,
                        bottom: false,
                        at: top,
                    })
            });
            if anchor.is_some() {
                moved.push(scroll);
            }
            if let Some(entry) = self.kept.list(place) {
                entry.anchor = anchor;
                entry.shifted += shifted;
            }
        }
    }

    /// Where a row drawn by the last settle that built changed height, in a
    /// list with [row motion](crate::Node::row_motion), sets each row drawn
    /// then and now easing from where it was drawn on the screen, its
    /// scroll's own motion (a glide, a fling, a finger) left out: only the
    /// anchoring that kept the anchor still counts. Called once the
    /// settle's builds are done, so a later build in it cannot cancel what
    /// an earlier one started.
    pub(crate) fn slide_rows(&mut self) {
        let now = self.frame.now;
        for i in 0..self.nodes.len() {
            let Content::List {
                row_motion: Some(motion),
                extent: Extent::Natural { .. },
                ..
            } = self.nodes[i].content
            else {
                continue;
            };
            let place = self.nodes[i].place;
            // Rows are taken where their scroll would show them at offset 0
            // were it at the top of the screen: its own offset added back,
            // and less its place, which anything it is in moves.
            let offset = match self.list_scroll(i as u32) {
                Ok(Some(scroll)) => {
                    let scroll = &self.nodes[scroll as usize];
                    let at = match self.kept.peek(Kind::Scroll, scroll.place) {
                        Some(Entry::Scroll(s)) => s.motion.at(now).0,
                        _ => 0,
                    };
                    at.saturating_sub(scroll.rect.origin.y)
                }
                _ => 0,
            };
            let edges: Vec<Edge> = children(&self.nodes, i as u32)
                .filter_map(|c| {
                    let row = &self.nodes[c as usize];
                    let Content::Row { key, .. } = row.content else {
                        return None;
                    };
                    // What the row holds may keep room at its top.
                    let inset = match self.nodes.get(c as usize + 1) {
                        Some(n) if n.parent == c => match n.content {
                            Content::Stack { row_inset, .. } => row_inset,
                            _ => 0,
                        },
                        _ => 0,
                    };
                    let top = row.rect.origin.y.saturating_add(offset);
                    let height = row.rect.size.height;
                    Some(Edge {
                        key: key.0,
                        top: top.saturating_add_unsigned(inset),
                        bottom: top.saturating_add_unsigned(height),
                        height,
                    })
                })
                .collect();
            let Some(entry) = self.kept.list(place) else {
                continue;
            };
            let was = core::mem::replace(&mut entry.edges, edges);
            let shifted = core::mem::take(&mut entry.shifted);
            let by_bottom = entry.by_bottom.take().unwrap_or(false);
            let paired = |entry: &kept::List| {
                entry
                    .edges
                    .iter()
                    .filter_map(|e| Some((*e, *was.iter().find(|w| w.key == e.key)?)))
                    .collect::<Vec<(Edge, Edge)>>()
            };
            let pairs = paired(entry);
            // Only a row drawn before that changed height moves the rest.
            if !pairs.iter().any(|(e, w)| e.height != w.height) {
                continue;
            }
            for (edge, was) in pairs {
                let (from, to) = if by_bottom {
                    (was.bottom, edge.bottom)
                } else {
                    (was.top, edge.top)
                };
                let moved = i64::from(from) - i64::from(to) + shifted;
                if moved == 0 {
                    continue;
                }
                let id = crate::node::mix(place, edge.key);
                let left = match self.kept.peek(Kind::Slide, id) {
                    Some(Entry::Track(track)) => track.at(now).0.rect.origin.y,
                    _ => 0,
                };
                let moved =
                    (moved.clamp(i32::MIN.into(), i32::MAX.into()) as i32).saturating_add(left);
                self.kept
                    .set(Kind::Slide, id, Entry::Track(slide(moved, now, motion)));
            }
        }
    }
}

/// A row `from` below where it lies (above, where negative), easing there
/// over `motion` from `now`.
pub(crate) fn slide(from: i32, now: Duration, motion: Motion) -> Track {
    let at = |y| Pose {
        rect: Rect::new(Point::new(0, y), Size::new(0, 0)),
        fill: None,
        border: None,
        color: None,
        opacity: 255,
    };
    let mut track = Track::at_rest(at(from), now, motion);
    track.retarget(at(0), now, motion, None);
    track
}

/// Where the row under `wanted` is, looking out from `near`.
fn find(len: u32, near: u32, wanted: FocusKey, key: &dyn Fn(u32) -> FocusKey) -> Option<u32> {
    let near = near.min(len.checked_sub(1)?);
    (0..len).find_map(|d| {
        let after = near.checked_add(d).filter(|&i| i < len);
        let before = near.checked_sub(d).filter(|_| d > 0);
        after.into_iter().chain(before).find(|&i| key(i) == wanted)
    })
}

/// Moves each remembered height to the row its key is under now, where
/// rows came or went since it was measured: the list had `was` rows and has
/// `len`. A height is first looked for where every index moved alike (rows
/// came or went at the front), then within `remember` rows of where it was,
/// and is dropped where neither holds its key. Each height costs `key` one
/// call where its row did not move, and at most two where all rows moved
/// alike.
fn follow_keys(
    known: &mut Vec<Known>,
    was: u32,
    len: u32,
    remember: u16,
    key: &dyn Fn(u32) -> FocusKey,
) {
    let holds = |index: u32, wanted: u32| index < len && key(index).0 == wanted;
    let shift = i64::from(len) - i64::from(was);
    let mut moved = false;
    known.retain_mut(|known| {
        if holds(known.index, known.key) {
            return true;
        }
        let shifted = u32::try_from(i64::from(known.index) + shift).ok();
        let near = || {
            (1..=u32::from(remember)).find_map(|d| {
                let after = known.index.checked_add(d);
                let before = known.index.checked_sub(d);
                after
                    .into_iter()
                    .chain(before)
                    .find(|&i| holds(i, known.key))
            })
        };
        match shifted
            .filter(|&i| shift != 0 && holds(i, known.key))
            .or_else(near)
        {
            Some(index) => {
                known.index = index;
                moved = true;
                true
            }
            None => false,
        }
    });
    if moved {
        known.sort_unstable_by_key(|k| k.index);
        known.dedup_by_key(|k| k.index);
    }
}

/// Remembers the heights of rows just laid out, and of at most `remember`
/// more laid out before, those nearest the `run` of rows shown kept
/// longest.
pub(crate) fn remember(known: &mut Vec<Known>, laid: &[Known], remember: u16, run: (u32, u32)) {
    for row in laid {
        match known.binary_search_by_key(&row.index, |k| k.index) {
            Ok(i) => known[i] = *row,
            Err(i) => known.insert(i, *row),
        }
    }
    let limit = usize::from(remember) + laid.len();
    if known.len() > limit {
        // Drop the farthest from the run first; the rows just laid out are
        // all kept.
        let distance = |index: u32| {
            if laid.iter().any(|k| k.index == index) {
                0
            } else if index < run.0 {
                run.0 - index
            } else {
                index.saturating_sub(run.1.saturating_sub(1))
            }
        };
        let mut by_distance: Vec<u64> = known
            .iter()
            .map(|k| sort::pair(distance(k.index), k.index))
            .collect();
        sort::sort(&mut by_distance);
        let keep: Vec<u32> = by_distance[..limit]
            .iter()
            .map(|&key| sort::unpair(key).1)
            .collect();
        known.retain(|k| keep.contains(&k.index));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_offsets() {
        let known = [
            Known {
                key: 0,
                index: 1,
                height: 30,
            },
            Known {
                key: 0,
                index: 3,
                height: 5,
            },
        ];
        let model = Model {
            len: 5,
            estimate: 10,
            gap: 2,
            known: &known,
        };
        assert_eq!(model.offset_of(0), 0);
        assert_eq!(model.offset_of(1), 12);
        assert_eq!(model.offset_of(2), 44);
        assert_eq!(model.offset_of(4), 44 + 12 + 7);
        assert_eq!(model.total(), 63 + 10);
        assert_eq!(model.index_at(43), 1);
        assert_eq!(model.index_at(44), 2);
        assert_eq!(model.index_at(1000), 4);
    }

    #[test]
    fn a_kept_row_brings_its_neighbors() {
        let run = Rows {
            first: 4,
            end: 7,
            extra: None,
        };
        let mut rows = run;
        rows.keep(20, 30, (1, 1));
        assert_eq!(rows.extra, Some((19, 22)));
        // Next to the run, it joins it.
        let mut rows = run;
        rows.keep(8, 30, (1, 1));
        assert_eq!((rows.first, rows.end, rows.extra), (4, 10, None));
        let mut rows = run;
        rows.keep(3, 30, (0, 0));
        assert_eq!((rows.first, rows.end, rows.extra), (2, 7, None));
        // Its neighbors stop at the list's ends.
        let mut rows = run;
        rows.keep(29, 30, (1, 1));
        assert_eq!(rows.extra, Some((28, 30)));
        // Rows that take no focus between it and the next that does are
        // kept too.
        let mut rows = run;
        rows.keep(20, 30, (1, 3));
        assert_eq!(rows.extra, Some((19, 24)));
    }

    #[test]
    fn a_run_covers_the_view_and_a_row_beyond() {
        let model = Model {
            len: 100,
            estimate: 20,
            gap: 4,
            known: &[],
        };
        // Rows start every 24: the view 30..130 holds rows 1..=5.
        assert_eq!(model.run(30, 100), (0, 7));
        // A view wholly before the list builds its first row.
        assert_eq!(model.run(-200, 100), (0, 1));
        let tiny = Model {
            len: 1000,
            estimate: 1,
            gap: 0,
            known: &[],
        };
        assert_eq!(tiny.run(500, 100), (499, 499 + MOST));
    }

    #[test]
    fn heights_near_the_run_outlast_those_near_the_focused_row() {
        let known = |index| Known {
            key: index,
            index,
            height: 40,
        };
        let mut list = kept::List {
            known: (0..10).chain(40..50).map(known).collect(),
            ..kept::List::default()
        };
        // The focused row 2 laid out apart from the run 44..47.
        let laid: Vec<Known> = [1, 2, 3, 44, 45, 46].into_iter().map(known).collect();
        // Six laid out and six more remembered.
        remember(&mut list.known, &laid, 6, (44, 47));
        let kept: Vec<u32> = list.known.iter().map(|k| k.index).collect();
        assert_eq!(kept, [1, 2, 3, 41, 42, 43, 44, 45, 46, 47, 48, 49]);
    }

    /// Sixteen heights remembered for rows `first..first + 16` of a list
    /// whose row `i` is keyed `ids[i]`, each as tall as its key.
    fn remembered(ids: &[u32], first: u32) -> Vec<Known> {
        (first..first + 16)
            .map(|index| Known {
                key: ids[index as usize],
                index,
                height: ids[index as usize],
            })
            .collect()
    }

    /// Every height is still its own row's, and sorted.
    fn each_with_its_row(known: &[Known], ids: &[u32]) {
        for k in known {
            assert_eq!(ids[k.index as usize], k.key, "{known:?}");
            assert_eq!(k.height, k.key, "{known:?}");
        }
        assert!(known.windows(2).all(|w| w[0].index < w[1].index));
    }

    fn key_of(ids: &[u32]) -> impl Fn(u32) -> FocusKey + '_ {
        |i| FocusKey(ids[i as usize])
    }

    /// T-C1: a row coming at the front takes no row's height.
    #[test]
    fn a_row_inserted_first_moves_every_height_with_its_row() {
        let ids: Vec<u32> = (100..150).collect();
        let mut known = remembered(&ids, 10);
        let mut now = ids.clone();
        now.insert(0, 999);
        follow_keys(&mut known, 50, 51, 16, &key_of(&now));
        assert_eq!(known.len(), 16);
        assert_eq!(known[0].index, 11);
        each_with_its_row(&known, &now);
    }

    /// T-C2: rows gone from the front take no row's height.
    #[test]
    fn rows_removed_from_the_front_move_every_height_with_its_row() {
        let ids: Vec<u32> = (100..150).collect();
        let mut known = remembered(&ids, 10);
        let now = &ids[5..];
        follow_keys(&mut known, 50, 45, 16, &key_of(now));
        assert_eq!(known.len(), 16);
        assert_eq!(known[0].index, 5);
        each_with_its_row(&known, now);
    }

    /// T-C3: a height whose row is gone goes with it; those before it stay
    /// and those after it move up.
    #[test]
    fn a_height_whose_row_is_gone_is_dropped() {
        let ids: Vec<u32> = (100..150).collect();
        let mut known = remembered(&ids, 10);
        let mut now = ids.clone();
        now.remove(15);
        follow_keys(&mut known, 50, 49, 16, &key_of(&now));
        assert_eq!(known.len(), 15);
        assert!(known.iter().all(|k| k.key != 115));
        each_with_its_row(&known, &now);
        // Moved among the rest, by more than the list's length changed by,
        // a height is found near where it was.
        let mut known = remembered(&ids, 10);
        let mut now = ids.clone();
        let row = now.remove(12);
        now.insert(20, row);
        follow_keys(&mut known, 50, 50, 16, &key_of(&now));
        assert_eq!(known.len(), 16);
        each_with_its_row(&known, &now);
    }

    /// T-C4: most of a long list trimmed from its front costs the key at
    /// most two calls a height.
    #[test]
    fn a_long_trim_looks_up_few_keys() {
        let ids: Vec<u32> = (1000..1500).collect();
        let mut known = remembered(&ids, 480);
        let now = &ids[450..];
        let calls = core::cell::Cell::new(0);
        let key = |i: u32| {
            calls.set(calls.get() + 1);
            FocusKey(now[i as usize])
        };
        follow_keys(&mut known, 500, 50, 16, &key);
        assert!(calls.get() <= 2 * 16, "{} calls", calls.get());
        assert_eq!(known.len(), 16);
        each_with_its_row(&known, now);
        // Nothing moved: one call a height.
        calls.set(0);
        follow_keys(&mut known, 50, 50, 16, &key);
        assert_eq!(calls.get(), 16);
    }

    #[test]
    fn rows_iterate_in_order() {
        let rows = Rows {
            first: 4,
            end: 7,
            extra: Some((1, 3)),
        };
        assert_eq!(rows.iter().collect::<Vec<_>>(), [1, 2, 4, 5, 6]);
        let rows = Rows {
            extra: Some((9, 12)),
            ..rows
        };
        assert_eq!(rows.iter().collect::<Vec<_>>(), [4, 5, 6, 9, 10, 11]);
    }
}
