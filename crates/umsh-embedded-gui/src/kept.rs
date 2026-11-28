//! What the engine keeps from frame to frame, by the identity of the node
//! it belongs to: scroll offsets and their motion, a list's remembered
//! rows, a field's caret and scroll, animation tracks and fades, how often a
//! canvas was invalidated.
//!
//! Entries a frame that builds does not touch are dropped when it settles; a
//! change of screen drops them all. A faded layer's fade out, which no
//! build touches, is the frame's, not kept here.

use alloc::vec::Vec;

use buoyant::focus::FocusKey;

use crate::anim::Track;
use crate::field;
use crate::gesture::Motion;

/// What a scroll view keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Scroll {
    pub motion: Motion,
    /// How far its content reached past the view, last frame.
    pub max: i32,
    /// Its view's length along its axis, last frame.
    pub view: u32,
    /// The pin generation last seen, where it is pinned.
    pub pinned: Option<u32>,
    /// It follows focus; a finger scrolling it stops that until focus
    /// moves.
    pub follows_focus: bool,
}

/// A row of a list whose height is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Known {
    pub key: u32,
    pub index: u32,
    pub height: u32,
}

/// The row of a list of natural heights whose edge stays where it was
/// drawn while the rows around it are measured, as Buoyant's `LazyForEach`
/// keeps one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub key: FocusKey,
    pub index: u32,
    /// Its bottom edge is kept, not its top: the list is shown to its end.
    pub bottom: bool,
    /// Where that edge lay, from the list's first row.
    pub at: i64,
}

/// Where a row of a list with [row motion](crate::Node::row_motion) was
/// drawn, as the scroll it is in would show it at offset 0: so it holds
/// still however the scroll moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Edge {
    /// The row's key.
    pub key: u32,
    /// Its top, past the room it keeps there for what hangs over it.
    pub top: i32,
    pub bottom: i32,
    /// All of its height, the room at its top included.
    pub height: u32,
}

/// What a list keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct List {
    /// Where its first row lay in its scroll's content last frame, or on
    /// the screen where it is in no scroll.
    pub top: i32,
    /// Its width last frame: heights are forgotten when it changes.
    pub width: u32,
    /// The gap between its rows last frame.
    pub gap: u32,
    /// How many rows it had last frame: rows that come or go at its front
    /// move every remembered height's index by the difference.
    pub len: u32,
    /// The row focus was in last frame: its index, and its key, by which
    /// it is found again where rows came or went before it.
    pub focused: Option<(u32, FocusKey)>,
    /// How many rows before and after the focused one are kept built with
    /// it, each side as the last build found it: as far as the nearest
    /// that holds something focus can step to; where none built does,
    /// [`MOST_REACH`](crate::list::MOST_REACH) while rows lie beyond those
    /// built, or as far as was built where they reach the list's end. Zero
    /// reads as one.
    pub reach: (u8, u8),
    /// Heights of rows laid out, nearest the rows shown kept longest.
    pub known: Vec<Known>,
    pub anchor: Option<Anchor>,
    /// How far the anchor moved in the last layout, for its scroll to
    /// follow.
    pub drift: i64,
    /// The first layout since its edges were taken kept its anchor's bottom
    /// edge where it was (`true`), or its top.
    pub by_bottom: Option<bool>,
    /// With [row motion](crate::Node::row_motion): its rows as the last
    /// settle that built drew them, and how far its scroll was moved since
    /// to keep its anchor still.
    pub edges: Vec<Edge>,
    pub shifted: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    Scroll(Scroll),
    List(List),
    Field(field::State),
    Track(Track),
    /// A [fade on change](crate::Node::fade_on_change): the value last
    /// built, and the fade since it last changed.
    Faded {
        value: u32,
        track: Track,
    },
    /// How many times a canvas was invalidated, wrapping.
    Canvas(u32),
}

/// Which kind of entry, so a node's place and id never collide across
/// kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    Scroll,
    List,
    Field,
    Track,
    /// A floating layer's fade, or a stack's fade on change.
    Fade,
    Canvas,
    /// A list's row easing to where a row that changed height moved it.
    Slide,
}

#[derive(Clone, Debug)]
struct Slot {
    key: (Kind, u32),
    seen: bool,
    entry: Entry,
}

/// The table: sorted by kind and identity, searched by halves.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    slots: Vec<Slot>,
    limit: usize,
    /// Entries that could not be had, ever.
    pub dropped: u32,
}

impl Kept {
    pub(crate) fn new(limit: usize) -> Self {
        let mut kept = Self {
            slots: Vec::new(),
            limit,
            dropped: 0,
        };
        if kept.slots.try_reserve(limit).is_err() {
            kept.dropped += 1;
        }
        kept
    }

    fn find(&self, key: (Kind, u32)) -> Result<usize, usize> {
        self.slots.binary_search_by(|slot| slot.key.cmp(&key))
    }

    /// The entry under `key`, marked as seen this frame.
    pub(crate) fn get(&mut self, kind: Kind, id: u32) -> Option<&mut Entry> {
        let index = self.find((kind, id)).ok()?;
        let slot = &mut self.slots[index];
        slot.seen = true;
        Some(&mut slot.entry)
    }

    /// The entry under `key`, without marking it.
    pub(crate) fn peek(&self, kind: Kind, id: u32) -> Option<&Entry> {
        self.find((kind, id)).ok().map(|i| &self.slots[i].entry)
    }

    /// Sets the entry under `key`, marked as seen. `false` where there was
    /// no room for it.
    pub(crate) fn set(&mut self, kind: Kind, id: u32, entry: Entry) -> bool {
        match self.find((kind, id)) {
            Ok(index) => {
                let slot = &mut self.slots[index];
                slot.seen = true;
                slot.entry = entry;
                true
            }
            Err(index) => {
                if self.slots.len() == self.slots.capacity()
                    && self.slots.try_reserve(self.limit.max(8)).is_err()
                {
                    self.dropped += 1;
                    return false;
                }
                self.slots.insert(
                    index,
                    Slot {
                        key: (kind, id),
                        seen: true,
                        entry,
                    },
                );
                true
            }
        }
    }

    /// Removes the entry under `key`.
    pub(crate) fn remove(&mut self, kind: Kind, id: u32) {
        if let Ok(index) = self.find((kind, id)) {
            self.slots.remove(index);
        }
    }

    /// Starts marking afresh: what is touched from here to the next
    /// [`sweep`](Self::sweep) is kept.
    pub(crate) fn unmark(&mut self) {
        for slot in &mut self.slots {
            slot.seen = false;
        }
    }

    /// Drops what was not touched since the last sweep or unmarking, and
    /// starts marking again.
    pub(crate) fn sweep(&mut self) {
        self.slots
            .retain_mut(|slot| core::mem::take(&mut slot.seen));
    }

    /// Drops everything: a new screen.
    pub(crate) fn clear(&mut self) {
        self.slots.clear();
    }

    /// The scroll entry under `place`, if any.
    pub(crate) fn scroll(&mut self, place: u32) -> Option<&mut Scroll> {
        match self.get(Kind::Scroll, place)? {
            Entry::Scroll(scroll) => Some(scroll),
            _ => None,
        }
    }

    /// The list entry under `place`, if any.
    pub(crate) fn list(&mut self, place: u32) -> Option<&mut List> {
        match self.get(Kind::List, place)? {
            Entry::List(list) => Some(list),
            _ => None,
        }
    }

    /// The field entry under `id`, if any.
    pub(crate) fn field(&mut self, id: u32) -> Option<&mut field::State> {
        match self.get(Kind::Field, id)? {
            Entry::Field(state) => Some(state),
            _ => None,
        }
    }

    /// Every animation track, a fade on change's included, for advancing
    /// them.
    pub(crate) fn tracks(&self) -> impl Iterator<Item = (u32, &Track)> {
        self.slots.iter().filter_map(|slot| match &slot.entry {
            Entry::Track(track) | Entry::Faded { track, .. } => Some((slot.key.1, track)),
            _ => None,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_get_sweep() {
        let mut kept = Kept::new(8);
        assert!(kept.set(Kind::Field, 7, Entry::Field(field::State::default())));
        assert!(kept.set(Kind::Field, 3, Entry::Field(field::State::default())));
        assert!(kept.field(7).is_some());
        kept.sweep();
        // Both were marked by `set`; one is touched again.
        assert!(kept.field(3).is_some());
        kept.sweep();
        assert!(kept.peek(Kind::Field, 7).is_none());
        assert!(kept.peek(Kind::Field, 3).is_some());
    }
}
