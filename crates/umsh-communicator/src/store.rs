//! The interface every back end implements.

use umsh_core::{NodeHint, PublicKey, RepeaterHint, ShortGroupId};
use umsh_text::ConversationKey;
use umsh_text::engine::{ArchiveKey, StreamCheckpoint};

use crate::batch::{Batch, Committed};
use crate::ids::{ChatId, MessageId, PeerId};
use crate::record::{
    ChatChange, ChatRecord, GroupChange, GroupRecord, MessageMeta, MessageRecord, PeerChange,
    PeerFilter, PeerRecord, ReactorRecord, StoreError, Usage, WireAlias,
};

/// A communicator's durable chat state.
///
/// Iterators are lazy and their items owned: taking a page, filtering, and
/// stopping early cost only what they read, and a flash back end decodes
/// each record as it is asked for. Items are results, because a read can
/// fail partway through. The store is always a type parameter, never a
/// trait object.
pub trait ChatStore {
    /// Writes `batch` in order—checkpoint, archive deletes, archives,
    /// transcript—and returns the IDs given to inserted messages.
    fn commit(&mut self, batch: &Batch<'_>) -> Result<Committed, StoreError>;

    /// The chat's messages, newest first, from just before `before`.
    fn messages(
        &self,
        chat: ChatId,
        before: Option<MessageId>,
    ) -> impl Iterator<Item = Result<MessageRecord, StoreError>> + '_;
    fn message(&self, id: MessageId) -> Result<Option<MessageRecord>, StoreError>;
    /// How many messages the chat holds.
    fn message_count(&self, chat: ChatId) -> usize;
    /// The chat's message at `index`, its oldest at 0.
    fn message_id_at(&self, chat: ChatId, index: usize) -> Option<MessageId>;
    /// What a message's neighbors in its transcript need of it, read
    /// without its body or its reactions.
    fn message_meta(&self, id: MessageId) -> Result<Option<MessageMeta>, StoreError>;
    fn body<'b>(&self, id: MessageId, out: &'b mut [u8]) -> Result<Option<&'b str>, StoreError>;
    /// Who reacted to the message, and how: the latest from each sender,
    /// in the order they came. Their counts are the record's `reactions`.
    fn reactors(&self, id: MessageId) -> impl Iterator<Item = ReactorRecord> + '_;
    fn resolve_wire(&self, alias: &WireAlias) -> Option<MessageId>;

    fn archive<'b>(
        &self,
        key: &ArchiveKey,
        out: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, StoreError>;
    fn checkpoint(&self, conversation: &ConversationKey) -> Option<StreamCheckpoint>;
    /// The most recently used checkpoints, oldest first, for `Engine::restore`.
    fn recent_checkpoints(&self, limit: usize) -> impl Iterator<Item = StreamCheckpoint> + '_;

    /// Chats, most recently active first.
    fn chats(&self) -> impl Iterator<Item = Result<ChatRecord, StoreError>> + '_;
    fn chat(&self, chat: ChatId) -> Option<ChatRecord>;
    /// How many chats the user has taken up: every chat but requests.
    fn chat_count(&self) -> usize;
    /// The chat the user has taken up that `index` places down
    /// [`ChatStore::chats`].
    fn chat_at(&self, index: usize) -> Option<ChatId>;
    /// How many requests there are: strangers' chats the user has not
    /// taken up (see [`ChatRecord::accepted`]).
    fn request_count(&self) -> usize;
    /// The request `index` places down [`ChatStore::chats`].
    fn request_at(&self, index: usize) -> Option<ChatId>;
    /// Whether `conversation` is the user's. A direct or group-direct one
    /// is when its peer is an accepted sender
    /// ([`ChatStore::accepts_sender`]); any other, when its chat is
    /// accepted or, with none, always.
    fn accepted(&self, conversation: &ConversationKey) -> bool;
    /// Moves whenever whom the store accepts may have changed: what
    /// [`ChatStore::accepted_senders`] lists. Not kept.
    fn acceptance(&self) -> u32;
    /// The long-term keys the user accepts: peers saved or given an alias,
    /// and the peer of each accepted direct, group-direct, or room chat.
    /// A key may be listed more than once.
    fn accepted_senders(&self) -> impl Iterator<Item = PublicKey> + '_;
    /// Whether the user accepts `key`: whether
    /// [`ChatStore::accepted_senders`] lists it.
    fn accepts_sender(&self, key: &PublicKey) -> bool {
        self.accepted_senders().any(|accepted| accepted == *key)
    }
    /// How many chats the user has taken up have unread messages.
    fn unread_chats(&self) -> usize;
    fn chat_for(&self, conversation: &ConversationKey) -> Option<ChatId>;
    fn draft<'b>(&self, chat: ChatId, out: &'b mut [u8]) -> Result<Option<&'b str>, StoreError>;
    fn update_chat(&mut self, chat: ChatId, change: ChatChange<'_>) -> Result<ChatId, StoreError>;
    /// The chats the latest [`commit`](ChatStore::commit) or
    /// [`update_chat`](ChatStore::update_chat) removed, messages and all,
    /// to keep within the store's quota of chats.
    fn evicted(&self) -> &[ChatId];

    /// The heard peers the latest [`update_peer`](ChatStore::update_peer)
    /// removed, to keep within the store's quota of heard peers.
    fn evicted_peers(&self) -> &[PeerId];

    fn peer(&self, key: &PublicKey) -> Result<Option<PeerRecord>, StoreError>;
    fn peers_with_hint(&self, hint: NodeHint) -> impl Iterator<Item = PublicKey> + '_;
    /// The peers whose hint starts with `hint`, the shorter one a repeater
    /// names itself by.
    fn peers_with_repeater_hint(&self, hint: RepeaterHint) -> impl Iterator<Item = PublicKey> + '_;
    fn peers(
        &self,
        filter: PeerFilter,
    ) -> impl Iterator<Item = Result<PeerRecord, StoreError>> + '_;
    fn update_peer(
        &mut self,
        key: &PublicKey,
        change: PeerChange<'_>,
    ) -> Result<PeerId, StoreError>;

    fn groups(&self) -> impl Iterator<Item = Result<GroupRecord, StoreError>> + '_;
    fn update_group(
        &mut self,
        short_id: &ShortGroupId,
        change: GroupChange<'_>,
    ) -> Result<(), StoreError>;

    /// The record the device keeps here of its own lists, beside the
    /// chats: what it persists outside its saved snapshot (spec §Lists
    /// Held by the Device's Store). Gone with everything else on
    /// [`ChatStore::erase`].
    fn device_lists<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError>;
    /// Keeps `record` as the device's lists, or forgets them with `None`.
    /// One longer than [`RECORD_MAX`](crate::RECORD_MAX) is refused.
    fn keep_device_lists(&mut self, record: Option<&[u8]>) -> Result<(), StoreError>;

    /// The record the interface keeps here of the characters it last
    /// picked to type. Gone with everything else on [`ChatStore::erase`].
    fn recent_picks<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError>;
    /// Keeps `record` as the recent picks, or forgets them with `None`.
    /// One longer than [`RECORD_MAX`](crate::RECORD_MAX) is refused.
    fn keep_recent_picks(&mut self, record: Option<&[u8]>) -> Result<(), StoreError>;

    /// The record the device node keeps here of its sessions with forward
    /// secrecy: their public keys alone, so that a session lost to a
    /// reboot is recognized when its peer goes on using it. Gone with
    /// everything else on [`ChatStore::erase`].
    fn forward_secrecy_records<'b>(
        &self,
        out: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, StoreError>;
    /// Keeps `record` as those records, or forgets them with `None`.
    fn keep_forward_secrecy_records(&mut self, record: Option<&[u8]>) -> Result<(), StoreError>;

    /// Settles what the last session left open, as a new one starts. What
    /// each outbound message still awaited has failed (see
    /// [`Delivery::interrupt`]): no word on its frames will be taken. Each
    /// slot held for a missing message is [`Presence::Unavailable`]: only
    /// the session that missed it could ask for it, or fill it.
    ///
    /// [`Delivery::interrupt`]: crate::Delivery::interrupt
    /// [`Presence::Unavailable`]: umsh_text::engine::Presence::Unavailable
    fn interrupt(&mut self) -> Result<(), StoreError>;

    fn usage(&self) -> Usage;
    /// Forget everything: a factory reset. Identifiers are still never
    /// reused.
    fn erase(&mut self) -> Result<(), StoreError>;
}
