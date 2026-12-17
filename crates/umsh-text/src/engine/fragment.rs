//! Outbound fragmentation planning and fixed-capacity reassembly.
//!
//! Reassembly storage is one global page pool shared by all conversations: a
//! fragment's bytes are stored in linked 80-byte pages, and a slot holds only
//! its key, presence bitmaps, per-fragment lengths/page heads, first-fragment
//! metadata, and deadlines. A conversation with no incomplete fragmented
//! message consumes no page storage.

use crate::engine::sequence::{MessageHandle, StreamKey};
use crate::gaps::{GAP_MARK, Gap, Gaps};
use crate::model::{FRAGMENT_BODY_MAX, FRAGMENT_COUNT_MAX, MessageType, Regarding};

pub const PAGE_SIZE: usize = 80;
const PAGE_NONE: u8 = 0xFF;

/// Message-level metadata retained from fragment zero (spec: options from the
/// first fragment apply to the entire reassembled message).
///
/// Only fields consulted on *later* receive calls are retained. Presentation
/// metadata (sender handle, colors) is not: the announcing Insert mutation is
/// always emitted during the call that delivered fragment zero, so it borrows
/// those directly from the validated content, at full fidelity.
#[derive(Clone, Copy, Debug, Default)]
pub struct FirstMeta {
    pub message_type_byte: u8,
    pub regarding: Option<Regarding>,
    pub editing: Option<u8>,
    /// See [`crate::validate::ContentMessage::unknown_regarding`].
    pub unknown_regarding: bool,
    /// See [`crate::validate::ContentMessage::unknown_editing`].
    pub unknown_editing: bool,
}

impl FirstMeta {
    pub fn message_type(&self) -> MessageType {
        MessageType::from_byte(self.message_type_byte)
    }
}

/// A reassembly a person asked to have completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manual {
    /// The fragments shown when they asked. The result never shows fewer.
    pub floor: u16,
    /// The message had been given up on, and is being reassembled again
    /// beside the body already shown, which changes only if this improves
    /// on it.
    pub refetch: bool,
    /// The length and hash of the text the shown body begins with, which a
    /// re-fetch from an earlier session must begin with too: otherwise the
    /// ID now names some other message.
    pub verify: Option<(u16, u32)>,
}

/// One in-progress reassembly.
#[derive(Clone, Debug)]
pub struct Slot {
    pub stream: StreamKey,
    pub epoch: u16,
    pub message_id: u8,
    pub count: u8,
    /// Bitmap of fragments whose bytes are stored.
    pub present: u16,
    /// Bitmap of fragments the sender reported unavailable.
    pub unavailable: u16,
    /// Missing fragments whose automatic repair budget was exhausted. This
    /// is separate from `unavailable`: the body remains pending until the
    /// reassembly TTL, but the scheduler must not reset and retry forever.
    pub repair_exhausted: u16,
    pub frag_len: [u8; FRAGMENT_COUNT_MAX as usize],
    frag_head: [u8; FRAGMENT_COUNT_MAX as usize],
    pub meta: FirstMeta,
    pub have_meta: bool,
    /// An Insert mutation has been emitted for this slot's handle.
    pub announced: bool,
    /// This reassembly reused a gap placeholder handle, so its announcing
    /// Insert should be flagged "received late".
    pub late: bool,
    /// A notify-eligible mutation (completion or notify deadline) has already
    /// been emitted for this reassembly, so it must not fire again.
    pub notified: bool,
    pub handle: MessageHandle,
    pub created_ms: u64,
    pub deadline_ms: u64,
    /// Next time repair scheduling may consider this slot.
    pub repair_at_ms: u64,
    /// When the newest fragment was stored; arrivals defer repair from here.
    pub last_fragment_ms: u64,
    /// A person asked for the missing fragments.
    pub manual: Option<Manual>,
    /// The stream's sender is not accepted (see [`crate::requests`]).
    pub unaccepted: bool,
}

impl Slot {
    pub fn is_complete(&self) -> bool {
        let all = (1u16 << self.count) - 1;
        self.present == all
    }

    /// Every fragment is either present or reported unavailable, so no
    /// further repair can improve this slot.
    pub fn is_settled(&self) -> bool {
        let all = (1u16 << self.count) - 1;
        (self.present | self.unavailable) == all
    }

    /// Take the sender's word that it has no `fragment` to give, or nothing
    /// of the message at all.
    pub fn disclaim(&mut self, fragment: Option<u8>) {
        let all = (1u16 << self.count) - 1;
        let disclaimed = fragment.map_or(all, |index| {
            1u16.checked_shl(u32::from(index)).unwrap_or_default()
        });
        self.unavailable |= disclaimed & all & !self.present;
    }

    pub fn missing(&self) -> impl Iterator<Item = u8> + '_ {
        (0..self.count).filter(|index| {
            let bit = 1u16 << index;
            self.present & bit == 0 && self.unavailable & bit == 0
        })
    }

    pub fn repairable_missing(&self) -> impl Iterator<Item = u8> + '_ {
        self.missing().filter(|index| {
            let bit = 1u16 << index;
            self.repair_exhausted & bit == 0
        })
    }

    /// A re-fetch of a message given up on.
    pub fn is_refetch(&self) -> bool {
        self.manual.is_some_and(|manual| manual.refetch)
    }

    fn fragment_len(&self, index: u8) -> usize {
        self.frag_len[index as usize] as usize
    }
}

/// Outcome of storing one received fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Stored; the slot may now be complete.
    Stored,
    /// The fragment was already present with identical bytes.
    Duplicate,
    /// The fragment was already present with different bytes; the original
    /// authenticated bytes were kept.
    Conflict,
    /// No page capacity; the caller should evict and retry or drop.
    NoSpace,
    /// The fragment body exceeds the wire maximum and was not stored.
    TooLarge,
}

/// Fixed-capacity reassembly pool.
pub struct ReassemblyPool<const SLOTS: usize, const PAGES: usize> {
    pages: [[u8; PAGE_SIZE]; PAGES],
    next_page: [u8; PAGES],
    free_head: u8,
    pub slots: [Option<Slot>; SLOTS],
}

impl<const SLOTS: usize, const PAGES: usize> ReassemblyPool<SLOTS, PAGES> {
    pub fn new() -> Self {
        assert!(PAGES < PAGE_NONE as usize, "page index must fit in u8");
        let mut next_page = [PAGE_NONE; PAGES];
        for (index, next) in next_page
            .iter_mut()
            .enumerate()
            .take(PAGES.saturating_sub(1))
        {
            *next = (index + 1) as u8;
        }
        Self {
            pages: [[0; PAGE_SIZE]; PAGES],
            next_page,
            free_head: if PAGES == 0 { PAGE_NONE } else { 0 },
            slots: [const { None }; SLOTS],
        }
    }

    /// Return to the state [`ReassemblyPool::new`] builds, in place.
    pub fn clear(&mut self) {
        for page in &mut self.pages {
            page.fill(0);
        }
        for (index, next) in self.next_page.iter_mut().enumerate() {
            *next = if index + 1 < PAGES {
                (index + 1) as u8
            } else {
                PAGE_NONE
            };
        }
        self.free_head = if PAGES == 0 { PAGE_NONE } else { 0 };
        self.slots.fill(None);
    }

    fn free_pages(&self) -> usize {
        let mut count = 0;
        let mut cursor = self.free_head;
        while cursor != PAGE_NONE {
            count += 1;
            cursor = self.next_page[cursor as usize];
        }
        count
    }

    fn alloc_chain(&mut self, len: usize) -> Option<u8> {
        let needed = len.div_ceil(PAGE_SIZE).max(1);
        if self.free_pages() < needed {
            return None;
        }
        let head = self.free_head;
        let mut cursor = head;
        for _ in 1..needed {
            cursor = self.next_page[cursor as usize];
        }
        self.free_head = self.next_page[cursor as usize];
        self.next_page[cursor as usize] = PAGE_NONE;
        Some(head)
    }

    fn free_chain(&mut self, head: u8) {
        if head == PAGE_NONE {
            return;
        }
        let mut cursor = head;
        while self.next_page[cursor as usize] != PAGE_NONE {
            cursor = self.next_page[cursor as usize];
        }
        self.next_page[cursor as usize] = self.free_head;
        self.free_head = head;
    }

    fn write_chain(&mut self, head: u8, bytes: &[u8]) {
        let mut cursor = head;
        for chunk in bytes.chunks(PAGE_SIZE) {
            self.pages[cursor as usize][..chunk.len()].copy_from_slice(chunk);
            cursor = self.next_page[cursor as usize];
        }
    }

    fn read_chain(&self, head: u8, len: usize, out: &mut [u8]) {
        let mut cursor = head;
        let mut offset = 0;
        while offset < len {
            let take = (len - offset).min(PAGE_SIZE);
            out[offset..offset + take].copy_from_slice(&self.pages[cursor as usize][..take]);
            offset += take;
            cursor = self.next_page[cursor as usize];
        }
    }

    /// Copy a stored fragment into `out` (which must hold
    /// [`FRAGMENT_BODY_MAX`] bytes), returning its length.
    pub fn read_fragment(&self, slot_index: usize, fragment: u8, out: &mut [u8]) -> usize {
        let slot = self.slots[slot_index].as_ref().expect("occupied slot");
        let len = slot.fragment_len(fragment);
        self.read_chain(slot.frag_head[fragment as usize], len, out);
        len
    }

    pub fn find_slot(&self, stream: &StreamKey, epoch: u16, message_id: u8) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.as_ref().is_some_and(|slot| {
                slot.stream == *stream && slot.epoch == epoch && slot.message_id == message_id
            })
        })
    }

    pub fn open_slot(&mut self, slot: Slot) -> Option<usize> {
        let index = self.slots.iter().position(Option::is_none)?;
        self.slots[index] = Some(slot);
        Some(index)
    }

    /// The slot to evict under pressure, other than `keep`: an unaccepted
    /// sender's first, then a re-fetch, as the message it fetches is
    /// already shown, and otherwise the oldest. `refetch_only` limits it to
    /// re-fetches, and `unaccepted_only` to unaccepted senders' slots.
    pub fn victim_slot(
        &self,
        keep: Option<usize>,
        refetch_only: bool,
        unaccepted_only: bool,
    ) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(*index) != keep)
            .filter_map(|(index, slot)| slot.as_ref().map(|slot| (index, slot)))
            .filter(|(_, slot)| !refetch_only || slot.is_refetch())
            .filter(|(_, slot)| !unaccepted_only || slot.unaccepted)
            .min_by_key(|(_, slot)| (!slot.unaccepted, !slot.is_refetch(), slot.created_ms))
            .map(|(index, _)| index)
    }

    /// Slots held for unaccepted senders.
    pub fn unaccepted_slots(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| slot.unaccepted)
            .count()
    }

    /// Whether a slot is free.
    pub fn has_free_slot(&self) -> bool {
        self.slots.iter().any(Option::is_none)
    }

    /// Release a slot and all its pages, returning it.
    pub fn close_slot(&mut self, index: usize) -> Option<Slot> {
        let slot = self.slots[index].take()?;
        for head in slot.frag_head {
            self.free_chain(head);
        }
        Some(slot)
    }

    /// Store one fragment's bytes into a slot.
    pub fn insert_fragment(&mut self, index: usize, fragment: u8, bytes: &[u8]) -> InsertOutcome {
        // The wire maximum is enforced at validation; this guard keeps the
        // pool's u8 lengths and fixed read buffers sound regardless.
        if bytes.len() > FRAGMENT_BODY_MAX {
            return InsertOutcome::TooLarge;
        }
        let slot = self.slots[index].as_ref().expect("occupied slot");
        let bit = 1u16 << fragment;
        if slot.present & bit != 0 {
            let mut existing = [0u8; FRAGMENT_BODY_MAX];
            let len = self.read_fragment(index, fragment, &mut existing);
            return if &existing[..len] == bytes {
                InsertOutcome::Duplicate
            } else {
                InsertOutcome::Conflict
            };
        }
        let Some(head) = self.alloc_chain(bytes.len()) else {
            return InsertOutcome::NoSpace;
        };
        self.write_chain(head, bytes);
        let slot = self.slots[index].as_mut().expect("occupied slot");
        slot.frag_head[fragment as usize] = head;
        slot.frag_len[fragment as usize] = bytes.len() as u8;
        slot.present |= bit;
        slot.unavailable &= !bit;
        InsertOutcome::Stored
    }
}

impl<const SLOTS: usize, const PAGES: usize> Default for ReassemblyPool<SLOTS, PAGES> {
    fn default() -> Self {
        Self::new()
    }
}

pub fn empty_slot(
    stream: StreamKey,
    epoch: u16,
    message_id: u8,
    count: u8,
    handle: MessageHandle,
    now_ms: u64,
) -> Slot {
    Slot {
        stream,
        epoch,
        message_id,
        count,
        present: 0,
        unavailable: 0,
        repair_exhausted: 0,
        frag_len: [0; FRAGMENT_COUNT_MAX as usize],
        frag_head: [PAGE_NONE; FRAGMENT_COUNT_MAX as usize],
        meta: FirstMeta::default(),
        have_meta: false,
        announced: false,
        late: false,
        notified: false,
        handle,
        created_ms: now_ms,
        deadline_ms: now_ms,
        repair_at_ms: now_ms,
        last_fragment_ms: now_ms,
        manual: None,
        unaccepted: false,
    }
}

/// Incremental UTF-8 writer that carries partial code points across fragment
/// boundaries and replaces invalid bytes with U+FFFD.
struct LossyWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
    carry: [u8; 4],
    carry_len: usize,
    truncated: bool,
    had_invalid: bool,
}

impl<'a> LossyWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            pos: 0,
            carry: [0; 4],
            carry_len: 0,
            truncated: false,
            had_invalid: false,
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        let space = self.out.len() - self.pos;
        if bytes.len() > space {
            // Truncate at a code-point boundary.
            let mut take = space;
            while take > 0 && bytes[take] & 0xC0 == 0x80 {
                take -= 1;
            }
            self.out[self.pos..self.pos + take].copy_from_slice(&bytes[..take]);
            self.pos += take;
            self.truncated = true;
            return;
        }
        self.out[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
    }

    fn emit_replacement(&mut self) {
        self.had_invalid = true;
        self.emit("\u{FFFD}".as_bytes());
    }

    /// Push raw bytes, validating incrementally.
    fn push(&mut self, mut bytes: &[u8]) {
        // Complete a carried partial code point first.
        while self.carry_len > 0 && !bytes.is_empty() {
            let needed = utf8_len(self.carry[0]).unwrap_or(1);
            let take = (needed - self.carry_len).min(bytes.len());
            self.carry[self.carry_len..self.carry_len + take].copy_from_slice(&bytes[..take]);
            self.carry_len += take;
            bytes = &bytes[take..];
            if self.carry_len == needed {
                let carried = self.carry;
                let carry_len = self.carry_len;
                self.carry_len = 0;
                match core::str::from_utf8(&carried[..carry_len]) {
                    Ok(_) => self.emit(&carried[..carry_len]),
                    Err(_) => {
                        // The lead byte's sequence is invalid; resynchronize
                        // after the lead byte.
                        self.emit_replacement();
                        let rest = carry_len - 1;
                        let resume: [u8; 4] = carried;
                        // Reprocess the bytes after the bad lead byte.
                        self.push_inner(&resume[1..1 + rest]);
                    }
                }
            }
        }
        self.push_inner(bytes);
    }

    fn push_inner(&mut self, mut bytes: &[u8]) {
        loop {
            match core::str::from_utf8(bytes) {
                Ok(text) => {
                    self.emit(text.as_bytes());
                    return;
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    self.emit(&bytes[..valid]);
                    match error.error_len() {
                        Some(bad) => {
                            self.emit_replacement();
                            bytes = &bytes[valid + bad..];
                        }
                        None => {
                            // Incomplete trailing sequence: carry it.
                            let tail = &bytes[valid..];
                            self.carry[..tail.len()].copy_from_slice(tail);
                            self.carry_len = tail.len();
                            return;
                        }
                    }
                }
            }
        }
    }

    /// End a run of contiguous fragments. When the run borders a gap, an
    /// incomplete trailing code point is discarded (the gap's mark covers it);
    /// at true end of message it is invalid input and becomes U+FFFD.
    fn end_run(&mut self, at_gap: bool) {
        if self.carry_len > 0 {
            if !at_gap {
                self.emit_replacement();
            }
            self.carry_len = 0;
        }
    }
}

fn utf8_len(lead: u8) -> Option<usize> {
    match lead {
        0x00..=0x7F => Some(1),
        0xC0..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

/// Result of rendering a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderResult {
    pub len: usize,
    pub complete: bool,
    pub had_invalid: bool,
    pub truncated: bool,
    /// Where the body is missing some of itself.
    pub gaps: Gaps,
}

/// Render a slot's fragments into `out` as UTF-8, with one [`GAP_MARK`] per
/// absent run, skipping code points damaged by missing byte boundaries.
pub fn render_slot<const SLOTS: usize, const PAGES: usize>(
    pool: &ReassemblyPool<SLOTS, PAGES>,
    slot_index: usize,
    out: &mut [u8],
) -> RenderResult {
    let slot = pool.slots[slot_index].as_ref().expect("occupied slot");
    let mut writer = LossyWriter::new(out);
    let mut index = 0u8;
    let mut after_gap = false;
    let mut gaps = Gaps::default();
    // The last gap, until text follows it: where it is, and whether all of
    // it is unavailable.
    let mut open: Option<Gap> = None;
    while index < slot.count {
        let bit = 1u16 << index;
        if slot.present & bit != 0 {
            let mut buffer = [0u8; FRAGMENT_BODY_MAX];
            let len = pool.read_fragment(slot_index, index, &mut buffer);
            let mut bytes = &buffer[..len];
            if after_gap {
                // Skip continuation bytes orphaned by the missing boundary.
                while let Some((first, rest)) = bytes.split_first() {
                    if first & 0xC0 == 0x80 {
                        bytes = rest;
                    } else {
                        break;
                    }
                }
                after_gap = false;
            }
            writer.push(bytes);
            index += 1;
            continue;
        }
        writer.end_run(true);
        let mut unavailable = true;
        while index < slot.count && slot.present & (1u16 << index) == 0 {
            unavailable &= slot.unavailable & (1u16 << index) != 0;
            index += 1;
        }
        after_gap = true;
        // Fragments with nothing to show between two gaps leave one.
        if let Some(gap) = &mut open
            && usize::from(gap.at) + GAP_MARK.len() == writer.pos
        {
            gap.unavailable &= unavailable;
            continue;
        }
        if let Some(gap) = open.take() {
            gaps.push(gap);
        }
        let at = writer.pos;
        writer.emit(GAP_MARK.as_bytes());
        if !writer.truncated {
            open = Some(Gap {
                at: at as u16,
                unavailable,
            });
        }
    }
    if let Some(gap) = open {
        gaps.push(gap);
    }
    writer.end_run(false);
    RenderResult {
        len: writer.pos,
        complete: slot.is_complete(),
        had_invalid: writer.had_invalid,
        truncated: writer.truncated,
        gaps,
    }
}

/// The body needs more than [`FRAGMENT_COUNT_MAX`] fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyTooLarge;

/// Plan for splitting an outbound body into fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentPlan {
    pub count: u8,
    body_len: usize,
    /// What the first fragment carries; the rest is shared evenly among
    /// the continuations.
    first_len: usize,
}

impl FragmentPlan {
    /// Plan fragmentation for a body. Returns `None` when the body fits in a
    /// single frame and `Some` plan otherwise. Errors when the body needs
    /// more than [`FRAGMENT_COUNT_MAX`] fragments.
    ///
    /// Each budget is the body one frame carries after its encoded options:
    /// `single_budget` unfragmented, `first_cap` as the first fragment, which
    /// carries the message's metadata, and `cont_cap` as a continuation. A
    /// fragment never carries more than [`FRAGMENT_BODY_MAX`] whatever the
    /// frame would hold.
    pub fn plan(
        body_len: usize,
        single_budget: usize,
        first_cap: usize,
        cont_cap: usize,
    ) -> Result<Option<Self>, BodyTooLarge> {
        if body_len <= single_budget.min(FRAGMENT_BODY_MAX) {
            return Ok(None);
        }
        let first_cap = first_cap.min(FRAGMENT_BODY_MAX);
        let cont_cap = cont_cap.min(FRAGMENT_BODY_MAX);
        // At least two: a body that misses a single frame only by its
        // options still goes as fragments.
        let count = (2..=FRAGMENT_COUNT_MAX)
            .find(|&count| first_cap + (count as usize - 1) * cont_cap >= body_len)
            .ok_or(BodyTooLarge)?;
        let continuations = count as usize - 1;
        // An even share, unless the continuations cannot carry what that
        // would leave them.
        let first_len = body_len
            .div_ceil(count as usize)
            .min(first_cap)
            .max(body_len.saturating_sub(continuations * cont_cap));
        Ok(Some(Self {
            count,
            body_len,
            first_len,
        }))
    }

    /// Byte range of fragment `index` within the body.
    pub fn range(&self, index: u8) -> core::ops::Range<usize> {
        if index == 0 {
            return 0..self.first_len;
        }
        let rest = self.body_len - self.first_len;
        let continuations = self.count as usize - 1;
        let at = |nth: usize| self.first_len + nth * rest / continuations;
        at(index as usize - 1)..at(index as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ConversationKey, SenderScope};
    use umsh_core::ShortGroupId;

    fn stream() -> StreamKey {
        StreamKey {
            conversation: ConversationKey::GroupChat {
                group: ShortGroupId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            },
            sender: SenderScope::ClaimedMember(umsh_core::NodeHint([9, 9, 9])),
        }
    }

    fn marks(result: &RenderResult) -> heapless::Vec<(u16, bool), 8> {
        result
            .gaps
            .iter()
            .map(|gap| (gap.at, gap.unavailable))
            .collect()
    }

    fn pool_with_slot(count: u8) -> (ReassemblyPool<4, 24>, usize) {
        let mut pool = ReassemblyPool::<4, 24>::new();
        let slot = empty_slot(stream(), 0, 7, count, MessageHandle(1), 0);
        let index = pool.open_slot(slot).unwrap();
        (pool, index)
    }

    #[test]
    fn duplicate_and_conflict_detection() {
        let (mut pool, index) = pool_with_slot(3);
        assert_eq!(
            pool.insert_fragment(index, 0, b"hello"),
            InsertOutcome::Stored
        );
        assert_eq!(
            pool.insert_fragment(index, 0, b"hello"),
            InsertOutcome::Duplicate
        );
        assert_eq!(
            pool.insert_fragment(index, 0, b"jello"),
            InsertOutcome::Conflict
        );
    }

    #[test]
    fn partial_render_marks_the_gap_and_skips_split_code_point() {
        let (mut pool, index) = pool_with_slot(3);
        // "héllo" split so the é (0xC3 0xA9) straddles the gap boundary.
        pool.insert_fragment(index, 0, b"ab h\xC3").unwrap_stored();
        pool.insert_fragment(index, 2, b"\xA9nd tail")
            .unwrap_stored();
        let mut out = [0u8; 128];
        let result = render_slot(&pool, index, &mut out);
        let text = core::str::from_utf8(&out[..result.len]).unwrap();
        assert_eq!(text, "ab h…nd tail");
        assert_eq!(marks(&result), [(4, false)]);
        assert!(!result.complete);
    }

    #[test]
    fn complete_render_heals_boundary_code_points() {
        let (mut pool, index) = pool_with_slot(2);
        pool.insert_fragment(index, 0, b"h\xC3").unwrap_stored();
        pool.insert_fragment(index, 1, b"\xA9!").unwrap_stored();
        let mut out = [0u8; 64];
        let result = render_slot(&pool, index, &mut out);
        assert!(result.complete);
        assert_eq!(core::str::from_utf8(&out[..result.len]).unwrap(), "hé!");
    }

    #[test]
    fn oversized_fragment_is_rejected_not_truncated() {
        let (mut pool, index) = pool_with_slot(2);
        let big = [b'x'; FRAGMENT_BODY_MAX + 40];
        assert_eq!(
            pool.insert_fragment(index, 0, &big),
            InsertOutcome::TooLarge
        );
        // Nothing was stored: no pages consumed, no presence bit set.
        assert_eq!(pool.free_pages(), 24);
        assert!(pool.slots[index].as_ref().unwrap().present == 0);
    }

    #[test]
    fn an_absent_run_is_one_gap_whatever_the_sender_disclaimed() {
        let (mut pool, index) = pool_with_slot(5);
        pool.insert_fragment(index, 0, b"a").unwrap_stored();
        pool.insert_fragment(index, 4, b"z").unwrap_stored();
        // Fragments 1..=3 are absent; only 2 is disclaimed.
        pool.slots[index].as_mut().unwrap().unavailable = 1 << 2;
        let mut out = [0u8; 128];
        let result = render_slot(&pool, index, &mut out);
        let text = core::str::from_utf8(&out[..result.len]).unwrap();
        assert_eq!(text, "a…z");
        assert_eq!(marks(&result), [(1, false)]);

        pool.slots[index].as_mut().unwrap().unavailable = 0b1110;
        let result = render_slot(&pool, index, &mut out);
        assert_eq!(marks(&result), [(1, true)]);
    }

    #[test]
    fn every_other_fragment_missing_fits_the_gaps() {
        let (mut pool, index) = pool_with_slot(FRAGMENT_COUNT_MAX);
        for fragment in (0..FRAGMENT_COUNT_MAX).step_by(2) {
            pool.insert_fragment(index, fragment, b"ab").unwrap_stored();
        }
        let mut out = [0u8; 128];
        let result = render_slot(&pool, index, &mut out);
        assert_eq!(result.gaps.len(), crate::gaps::GAPS_MAX);
    }

    #[test]
    fn a_fragment_with_nothing_to_show_leaves_one_gap() {
        let (mut pool, index) = pool_with_slot(4);
        pool.insert_fragment(index, 0, b"a").unwrap_stored();
        // Only the tail of a code point whose start is missing.
        pool.insert_fragment(index, 2, b"\xA9").unwrap_stored();
        let mut out = [0u8; 128];
        let result = render_slot(&pool, index, &mut out);
        assert_eq!(core::str::from_utf8(&out[..result.len]).unwrap(), "a…");
        assert_eq!(marks(&result), [(1, false)]);
    }

    #[test]
    fn pages_recycle_after_close() {
        let (mut pool, index) = pool_with_slot(2);
        let big = [b'x'; 160];
        pool.insert_fragment(index, 0, &big).unwrap_stored();
        pool.insert_fragment(index, 1, &big).unwrap_stored();
        let free_before = pool.free_pages();
        pool.close_slot(index);
        assert!(pool.free_pages() > free_before);
        assert_eq!(pool.free_pages(), 24);
    }

    trait UnwrapStored {
        fn unwrap_stored(self);
    }
    impl UnwrapStored for InsertOutcome {
        fn unwrap_stored(self) {
            assert_eq!(self, InsertOutcome::Stored);
        }
    }

    /// Every fragment of `plan` within its cap, together covering the body.
    fn assert_covers(plan: &FragmentPlan, body_len: usize, first_cap: usize, cont_cap: usize) {
        let mut covered = 0;
        for index in 0..plan.count {
            let range = plan.range(index);
            assert_eq!(range.start, covered);
            let cap = if index == 0 { first_cap } else { cont_cap };
            assert!(
                range.len() <= cap.min(FRAGMENT_BODY_MAX),
                "{index}: {range:?}"
            );
            covered = range.end;
        }
        assert_eq!(covered, body_len);
    }

    #[test]
    fn fragment_plan_ranges_cover_body() {
        let plan = FragmentPlan::plan(400, 200, 200, 200).unwrap().unwrap();
        assert_eq!(plan.count, 3);
        assert_covers(&plan, 400, 200, 200);
    }

    #[test]
    fn a_body_within_one_frame_is_not_fragmented() {
        assert_eq!(FragmentPlan::plan(120, 120, 110, 115), Ok(None));
        // Never more than a fragment's worth, whatever the frame holds.
        assert!(FragmentPlan::plan(200, 230, 225, 228).unwrap().is_some());
    }

    #[test]
    fn the_count_follows_the_budgets() {
        // A frame with room for 100 bytes after a first fragment's metadata
        // and 110 after a continuation's.
        for (body_len, count) in [(101, 2), (210, 2), (211, 3), (1_090, 10)] {
            let plan = FragmentPlan::plan(body_len, 100, 100, 110)
                .unwrap()
                .unwrap();
            assert_eq!(plan.count, count, "{body_len}");
            assert_covers(&plan, body_len, 100, 110);
        }
        assert_eq!(FragmentPlan::plan(1_091, 100, 100, 110), Err(BodyTooLarge));
    }

    /// Ranges stay even, but never at a continuation's expense when the
    /// first fragment has more room than the rest.
    #[test]
    fn ranges_are_balanced_within_each_cap() {
        let plan = FragmentPlan::plan(200, 150, 160, 50).unwrap().unwrap();
        assert_eq!(plan.count, 2);
        assert_eq!(plan.range(0), 0..150);
        assert_eq!(plan.range(1), 150..200);

        let plan = FragmentPlan::plan(301, 120, 120, 120).unwrap().unwrap();
        let lengths = [0, 1, 2].map(|index| plan.range(index).len());
        assert_eq!((plan.count, lengths), (3, [101, 100, 100]));

        // A small first fragment leaves the continuations the rest.
        let plan = FragmentPlan::plan(300, 40, 40, 140).unwrap().unwrap();
        assert_eq!(plan.count, 3);
        assert_covers(&plan, 300, 40, 140);
    }

    #[test]
    fn options_alone_past_the_frame_still_fragment() {
        let plan = FragmentPlan::plan(5, 0, 3, 3).unwrap().unwrap();
        assert_eq!(plan.count, 2);
        assert_covers(&plan, 5, 3, 3);
    }
}
