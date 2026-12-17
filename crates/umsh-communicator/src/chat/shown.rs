//! What the open chat's rows show, kept between the conversation's builds.
//!
//! The history is built again on every frame that moves it, and each build
//! reads each row it builds: its message, the neighbors on either side,
//! and the time before it. Made afresh, each of those copies the record
//! out of the store, its body onto the text heap, and spells out its
//! sender's address. Here each is made once and kept until anything it could show
//! may have changed: the store is written through [`Watched`], which counts
//! every write, and what the chats keep beside the store calls
//! [`Watched::changed`] as it changes. A count other than the one the rows
//! were kept at drops them all. What time alone changes,
//! [`Chats::lapse_offers`] watches for.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

use umsh_text::MessageType;
use umsh_ux_communicator::model::{self, Message, Neighbor, NodeEvent};

use super::{Chats, direction, presence};
use crate::ids::{ChatId, MessageId};
use crate::store::ChatStore;

/// How many rows are kept. A build reads the rows it shows and one more
/// each side, the rows it reaches past them for a row to step focus to
/// (about one each side in a conversation, where every message takes focus,
/// eight at most), the neighbor beyond each end, and the latest message
/// sent: at most some 20 beyond what the screen shows. A screen shows at
/// most a dozen or so of the smallest rows, so 48 covers a build with room
/// to spare, and turning a row brings in one row while the rest are still
/// kept. Rows only asked for their id, as the engine follows remembered
/// heights or seeks a focus request, are not kept: see
/// [`Chats::row_id`].
pub(super) const SHOWN_KEPT: usize = 48;

/// The store, counting the changes made through it.
///
/// Every call that can write the store takes it mutably, and so counts as
/// a change: what the open chat's rows show is never older than the store.
pub(super) struct Watched<S> {
    store: S,
    changes: u32,
}

impl<S> Watched<S> {
    pub(super) fn new(store: S) -> Self {
        Self { store, changes: 0 }
    }

    /// The store, for reading.
    pub(super) fn get(&self) -> &S {
        &self.store
    }

    /// Something a row shows changed outside the store.
    pub(super) fn changed(&mut self) {
        self.changes = self.changes.wrapping_add(1);
    }

    /// How many changes there have been.
    pub(super) fn changes(&self) -> u32 {
        self.changes
    }
}

impl<S> Deref for Watched<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.store
    }
}

impl<S> DerefMut for Watched<S> {
    fn deref_mut(&mut self) -> &mut S {
        self.changed();
        &mut self.store
    }
}

/// The rows of one chat, as last read.
pub(super) struct Shown {
    chat: Option<model::ChatId>,
    /// The store's changes when these were read.
    changes: u32,
    rows: Vec<Kept>,
    /// What each use is stamped with: the row used longest ago goes first.
    clock: u32,
    /// When the first of the rows to have missing parts that can be asked
    /// for no longer can, on the uptime clock, and whose they are.
    offer_ends: Option<(u64, MessageId)>,
    /// Whether the time was known when the messages were read: how long ago a
    /// message from before the start came is not, until then.
    timed: bool,
}

/// One message of the chat, by where it stands among the chat's.
struct Kept {
    at: usize,
    id: MessageId,
    used: u32,
    message: Option<Message>,
    neighbor: Option<Neighbor>,
    /// When the newest message before it that has a time came.
    before: Option<Option<u32>>,
}

impl Shown {
    /// Room for [`SHOWN_KEPT`] rows, taken now so that reading them never
    /// allocates.
    pub(super) fn new() -> Self {
        Self {
            chat: None,
            changes: 0,
            rows: Vec::with_capacity(SHOWN_KEPT),
            clock: 0,
            offer_ends: None,
            timed: false,
        }
    }

    fn find(&self, at: usize) -> Option<&Kept> {
        self.rows.iter().find(|kept| kept.at == at)
    }
}

impl<S: ChatStore> Chats<S> {
    /// The row standing at `at` among the messages of `chat`, kept from
    /// the store if it is not yet. `None` when the store has no message
    /// there.
    fn keep(&self, shown: &mut Shown, chat: model::ChatId, at: usize) -> Option<usize> {
        let changes = self.store.changes();
        if shown.chat != Some(chat) || shown.changes != changes {
            shown.rows.clear();
            shown.offer_ends = None;
            shown.chat = Some(chat);
            shown.changes = changes;
        }
        shown.clock = shown.clock.wrapping_add(1);
        let used = shown.clock;
        if let Some(index) = shown.rows.iter().position(|kept| kept.at == at) {
            shown.rows[index].used = used;
            return Some(index);
        }
        let kept = Kept {
            at,
            id: self.store.message_id_at(ChatId(chat), at)?,
            used,
            message: None,
            neighbor: None,
            before: None,
        };
        if shown.rows.len() < SHOWN_KEPT {
            shown.rows.push(kept);
            return Some(shown.rows.len() - 1);
        }
        let oldest = shown
            .rows
            .iter()
            .enumerate()
            .min_by_key(|(_, kept)| kept.used)
            .map_or(0, |(index, _)| index);
        shown.rows[oldest] = kept;
        Some(oldest)
    }

    /// The message standing at `at` among those of `chat`.
    fn id_at(&self, chat: model::ChatId, at: usize) -> Option<MessageId> {
        let mut shown = self.shown.borrow_mut();
        let index = self.keep(&mut shown, chat, at)?;
        Some(shown.rows[index].id)
    }

    /// The id of row `row` of `chat`: from a kept row if it is one, else
    /// from the store, without keeping it. The engine asks for the ids of
    /// rows it does not build, the remembered heights it follows every
    /// frame and every row as it seeks a focus request, and keeping those
    /// would push out the rows it does build.
    pub fn row_id(&self, chat: model::ChatId, row: usize) -> Option<model::MessageId> {
        let at = self.at_row(chat, row)?;
        let kept = {
            let shown = self.shown.borrow();
            (shown.chat == Some(chat) && shown.changes == self.store.changes())
                .then(|| shown.find(at).map(|kept| kept.id))
                .flatten()
        };
        Some(
            kept.or_else(|| self.store.message_id_at(ChatId(chat), at))?
                .0,
        )
    }

    pub fn latest_sent(&self, chat: model::ChatId) -> Option<model::MessageId> {
        let sent = self.rows_of(chat, |rows| rows.sent)?;
        Some(self.id_at(chat, sent)?.0)
    }

    pub fn row_message(
        &self,
        chat: model::ChatId,
        row: usize,
        now_ms: u64,
        time: Option<u32>,
    ) -> Option<Message> {
        let at = self.at_row(chat, row)?;
        let shown = &mut *self.shown.borrow_mut();
        if shown.timed != time.is_some() {
            shown.timed = time.is_some();
            for kept in &mut shown.rows {
                kept.message = None;
            }
            shown.offer_ends = None;
        }
        let index = self.keep(shown, chat, at)?;
        let kept = &mut shown.rows[index];
        if kept.message.is_none() {
            let record = self.store.message(kept.id).ok()??;
            if record.chat.0 != chat {
                return None;
            }
            let (message, offer) = self.row_of(&record, now_ms, time)?;
            kept.message = Some(message);
            if let Some(left) = offer {
                let ends = (now_ms + left, kept.id);
                shown.offer_ends = Some(shown.offer_ends.map_or(ends, |first| first.min(ends)));
            }
        }
        kept.message.clone()
    }

    /// Has the rows read again once the missing parts of one can no longer
    /// be asked for.
    pub(super) fn lapse_offers(&mut self, now_ms: u64, events: &mut dyn FnMut(NodeEvent)) {
        let shown = self.shown.get_mut();
        let ended = shown.offer_ends.take_if(|(ends, _)| *ends <= now_ms);
        if let (Some((_, message)), Some(chat)) = (ended, shown.chat) {
            self.store.changed();
            events(NodeEvent::MessageChanged {
                chat,
                message: message.0,
            });
        }
    }

    /// The message `message` of `chat` as its row last showed it, while
    /// nothing it shows has changed since.
    pub(super) fn shown_message(
        &self,
        chat: model::ChatId,
        message: model::MessageId,
    ) -> Option<Message> {
        let shown = self.shown.borrow();
        if shown.chat != Some(chat) || shown.changes != self.store.changes() {
            return None;
        }
        shown
            .rows
            .iter()
            .find(|kept| kept.id.0 == message)?
            .message
            .clone()
    }

    pub fn neighbor(&self, chat: model::ChatId, row: usize) -> Option<Neighbor> {
        let at = self.at_row(chat, row)?;
        let mut shown = self.shown.borrow_mut();
        let index = self.keep(&mut shown, chat, at)?;
        let kept = &mut shown.rows[index];
        if kept.neighbor.is_none() {
            let meta = self.store.message_meta(kept.id).ok()??;
            let conversation = self.conversation(chat)?;
            kept.neighbor = Some(Neighbor {
                direction: direction(meta.direction),
                sender: self.sender(
                    meta.direction,
                    meta.sender,
                    meta.sender_handle.as_deref(),
                    &conversation,
                ),
                presence: presence(meta.presence),
                time: meta.time,
                status: meta.message_type == MessageType::Status,
            });
        }
        kept.neighbor.clone()
    }

    pub fn time_before(&self, chat: model::ChatId, row: usize) -> Option<u32> {
        let at = self.at_row(chat, row)?;
        let mut shown = self.shown.borrow_mut();
        let Some(index) = self.keep(&mut shown, chat, at) else {
            return self.time_from(&shown, chat, at);
        };
        if let Some(before) = shown.rows[index].before {
            return before;
        }
        let before = self.time_from(&shown, chat, at);
        shown.rows[index].before = Some(before);
        before
    }

    /// When the newest message before the one at `at` in `chat` that has a
    /// time came: as far back as a kept row knows, then from the store.
    fn time_from(&self, shown: &Shown, chat: model::ChatId, at: usize) -> Option<u32> {
        for at in (0..at).rev() {
            let kept = shown.find(at);
            let time = match kept.and_then(|kept| kept.neighbor.as_ref()) {
                Some(neighbor) => neighbor.time,
                None => self.meta_at(chat, at).and_then(|meta| meta.time),
            };
            if time.is_some() {
                return time;
            }
            if let Some(before) = kept.and_then(|kept| kept.before) {
                return before;
            }
        }
        None
    }
}
