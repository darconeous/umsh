//! Lists: which rows to build, and where rows not built would lie.
//!
//! A list's rows lie one after another along its scroll. Rows built this
//! frame have their heights from layout; rows not built have the height
//! the list last measured for them, if it remembers one, or its estimate.
//! From those, every row has an offset, and the rows to build are the ones
//! the scroll shows, a row beyond each end, the focused row, and a row a
//! focus request found. After layout, the engine checks that the rows built
//! cover what the scroll now shows, and builds again if not.
//!
//! Where rows measure other than they were thought to, the rows after them
//! move. A list of natural heights keeps one row shown, its anchor, where
//! it was drawn, by moving its scroll as far as the anchor moved.

use alloc::vec::Vec;

use buoyant::focus::FocusKey;

use crate::engine::Engine;
use crate::kept::{self, Anchor, Known};
use crate::layout::children;
use crate::node::{Content, NONE};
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
    /// and its view, or from the screen where it is in no scroll, and
    /// where its first row lay last frame. `None` where its scroll runs
    /// across.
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
        let kept = self.kept.scroll(self.nodes[scroll as usize].place).copied();
        let window = match kept {
            Some(s) => Window {
                from: i64::from(s.motion.at(now).0) - top,
                view: i64::from(s.view),
                to_end: pinned.is_some() && s.pinned != pinned,
            },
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
            Some(entry) => (
                entry.gap,
                entry.focused,
                entry.reach,
                core::mem::take(&mut entry.known),
            ),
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
            let node = self.nodes[i];
            let Content::List {
                extent: Extent::Natural { .. },
                len,
                ..
            } = node.content
            else {
                continue;
            };
            let Some(entry) = self.kept.list(node.place) else {
                continue;
            };
            let drift = core::mem::take(&mut entry.drift);
            let top = i64::from(entry.top);
            let Ok(Some(scroll)) = self.list_scroll(i as u32) else {
                continue;
            };
            let pinned = match self.nodes[scroll as usize].content {
                Content::Scroll { options, .. } => options.pin_to_end.is_some(),
                _ => false,
            };
            let view = i64::from(self.frame.layout.scroll_view(&self.nodes, scroll));
            let first = !moved.contains(&scroll);
            let Some(s) = self.kept.scroll(self.nodes[scroll as usize].place) else {
                continue;
            };
            if first && drift != 0 {
                s.motion
                    .shift(drift.clamp(i32::MIN.into(), i32::MAX.into()) as i32);
                moved.push(scroll);
            }
            let from = i64::from(s.motion.at(now).0) - top;
            let to = from + view;

            // The rows built, where they lie from the list's first row.
            let laid = &self.frame.layout.laid;
            let pad = i64::from(node.padding.top);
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
            if let Some(entry) = self.kept.list(node.place) {
                entry.anchor = anchor;
            }
        }
    }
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

/// Remembers the heights of rows just laid out, at most `remember` of
/// them, those nearest the `run` of rows shown kept longest.
pub(crate) fn remember(list: &mut kept::List, laid: &[Known], remember: u16, run: (u32, u32)) {
    for row in laid {
        match list.known.binary_search_by_key(&row.index, |k| k.index) {
            Ok(i) => list.known[i] = *row,
            Err(i) => list.known.insert(i, *row),
        }
    }
    let limit = usize::from(remember).max(laid.len());
    if list.known.len() > limit {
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
        let mut by_distance: Vec<u64> = list
            .known
            .iter()
            .map(|k| sort::pair(distance(k.index), k.index))
            .collect();
        sort::sort(&mut by_distance);
        let keep: Vec<u32> = by_distance[..limit]
            .iter()
            .map(|&key| sort::unpair(key).1)
            .collect();
        list.known.retain(|k| keep.contains(&k.index));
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
        remember(&mut list, &laid, 12, (44, 47));
        let kept: Vec<u32> = list.known.iter().map(|k| k.index).collect();
        assert_eq!(kept, [1, 2, 3, 41, 42, 43, 44, 45, 46, 47, 48, 49]);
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
