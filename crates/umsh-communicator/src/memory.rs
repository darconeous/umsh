//! The store in memory, alone or over a durable layer.
//!
//! It keeps two parts. Its records—chats, messages, archives, checkpoints,
//! peers, groups, and the counters behind its identifiers—are what a
//! power cut leaves. Its index—chats by activity, each chat's messages,
//! wire aliases, peers by hint—is kept up to date as it goes and rebuilt
//! from the records when it is mounted again, so a power cut can be armed
//! and the store remounted to see what survived.
//!
//! Alone ([`Volatile`]), the records in memory are what survives, which
//! serves tests and anything before durable storage. Over a layer that
//! keeps them ([`Durable`]), the records in memory are a working copy:
//! each one changed is handed to the layer at the end of every step of a
//! commit, and mounting reads them all back from it.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use umsh_core::{NodeHint, PublicKey, RepeaterHint, ShortGroupId};
use umsh_text::chat::{self, Insert, Mutation};
use umsh_text::engine::{
    ArchiveKey, CompletionStatus, Direction, Presence, ResolvedRef, StreamCheckpoint,
};
use umsh_text::{ConversationKey, MessageType, SenderScope, WireRef};

use crate::batch::{Batch, Change, CommitStep, Committed, Subject};
use crate::durable::{Durable, MaybeKept, Volatile};
use crate::ids::{ChatId, MessageId, PeerId};
use crate::reaction::{REACTIONS, Reacted, Reaction, Reactions};
use crate::record::{
    self, BODY_MAX, ChatChange, ChatRecord, Delivery, GroupChange, GroupRecord, IDENTITY_MAX,
    LinkInfo, MessageFlags, MessageMeta, MessageRecord, PeerChange, PeerFilter, PeerRecord,
    ROUTE_MAX, ReactorRecord, StoreError, Usage, WireAlias,
};
use crate::store::ChatStore;
use crate::wire::{AliasCode, ArchiveCode, ConversationCode, SenderCode, archive_code};

mod codec;

pub(crate) use codec::KEY_MAX;
pub use codec::RECORD_MAX;

/// How much a store keeps before it evicts.
///
/// Requests—strangers' chats the user has not taken up—have their own
/// share, held back from the rest: keys cost nothing to mint, so however
/// many strangers write, the user's own chats keep all but that share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    /// Octets of messages and archived payloads kept before the oldest
    /// messages go, requests' included.
    pub bytes: usize,
    /// The newest messages of each chat that eviction never takes, however
    /// busy another chat is.
    pub keep_per_chat: usize,
    /// Heard peers kept besides the saved ones, most recently heard first.
    pub heard_peers: usize,
    /// Chats kept before one goes, messages and all, requests included:
    /// one with nothing in it first, the longest quiet first, a chat the
    /// user keeps (named, or its peer saved) only when no other is left,
    /// and never the one the user is opening.
    pub chats: usize,
    /// Requests kept, of [`Quota::chats`], before the longest quiet goes.
    pub requests: usize,
    /// The newest messages of each request kept; older ones go.
    pub keep_per_request: usize,
    /// Octets of requests' messages kept, of [`Quota::bytes`], before the
    /// oldest go.
    pub request_bytes: usize,
}

impl Quota {
    pub const DEFAULT: Self = Self {
        bytes: 300 * 1024,
        keep_per_chat: 50,
        heard_peers: 32,
        chats: 64,
        requests: 8,
        keep_per_request: 10,
        request_bytes: 8 * 1024,
    };
}

impl Default for Quota {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What a message costs against the quota besides its body: about what a
/// durable back end spends on its record and its index entries.
pub const RECORD_COST: usize = 96;

// ─── What survives power loss ────────────────────────────────────────────

#[derive(Clone, Debug)]
struct ChatEntry {
    record: ChatRecord,
    /// Orders chats by activity: the store's clock when it last had a
    /// message.
    activity: u64,
    draft: Option<String>,
}

#[derive(Clone, Debug)]
struct Reactor {
    who: SenderCode,
    mine: bool,
    /// Mine, and it went under a session with forward secrecy.
    forward_secret: bool,
    reaction: Reaction,
}

/// Bring `reactors`, oldest first, to at most `limit` entries. Senders are
/// cheap to mint and the record is not, so the oldest other sender's
/// reaction goes first; ours goes only when nothing else is left.
fn trim_reactors(reactors: &mut Vec<Reactor>, limit: usize) {
    while reactors.len() > limit {
        let oldest = reactors
            .iter()
            .position(|reactor| !reactor.mine)
            .unwrap_or(0);
        reactors.remove(oldest);
    }
}

/// Hold restored reactors to what the store itself keeps: each sender's
/// latest reaction, and no more than [`MAX_REACTORS`]. A record written
/// without those rules—by an older build, or damaged—still mounts, and
/// what is written back from it agrees with the cap the encoder relies on.
fn normalize_reactors(reactors: &mut Vec<Reactor>) {
    let mut index = reactors.len();
    while index > 0 {
        index -= 1;
        if reactors[index + 1..]
            .iter()
            .any(|later| later.who == reactors[index].who)
        {
            reactors.remove(index);
        }
    }
    trim_reactors(reactors, MAX_REACTORS);
}

#[derive(Clone, Debug)]
struct MessageEntry {
    /// The record, its reactions left to be counted on reading.
    record: MessageRecord,
    conversation: ConversationKey,
    body: String,
    /// The engine revision it was last changed at, so a mutation seen
    /// again is not applied twice.
    revision: u32,
    /// The latest reaction from each sender, in the order they came.
    reactors: Vec<Reactor>,
    /// The identifier the next message was to have as each sender last
    /// reacted or took a reaction back, which a slot held for an earlier
    /// one is below. The latest [`MAX_REACTORS`] senders, and not kept: a
    /// slot is filled only in the run that held it.
    reacted_at: Vec<(SenderCode, u32)>,
}

#[derive(Clone, Debug)]
struct PeerEntry {
    record: PeerRecord,
    /// The store's clock when it was last heard.
    heard: u64,
}

/// The kinds of identifier, as [`Disk::ids`] counts them.
const CHAT: usize = 0;
const MESSAGE: usize = 1;
const PEER: usize = 2;

/// How far ahead of what it has given out a durable store's kept
/// counters reach.
const ID_BLOCK: u32 = 64;
/// The most senders' reactions one message keeps: as many as a message's
/// details list. Few enough that a full-length message's record, with its
/// reactors, still fits the flash store's write buffer.
pub(crate) const MAX_REACTORS: usize = 8;
const _: () = assert!(MAX_REACTORS <= u8::MAX as usize);

#[derive(Clone, Debug, Default)]
struct Disk {
    /// The next chat, message, and peer identifiers.
    ids: [u32; 3],
    /// How far the kept counters reach: no identifier at or past these
    /// has been given out.
    reserved: [u32; 3],
    /// Orders everything the store does.
    clock: u64,
    /// Each conversation's outbound checkpoint, and when it was last used.
    checkpoints: BTreeMap<ConversationCode, (StreamCheckpoint, u64)>,
    archives: BTreeMap<ArchiveCode, Vec<u8>>,
    chats: BTreeMap<u32, ChatEntry>,
    messages: BTreeMap<u32, MessageEntry>,
    peers: BTreeMap<[u8; 32], PeerEntry>,
    groups: BTreeMap<[u8; 16], GroupRecord>,
    /// The record the device keeps here of its own lists.
    device_lists: Option<Vec<u8>>,
    /// The characters last picked, as the interface keeps them.
    recent_picks: Option<Vec<u8>>,
    /// The device node's sessions with forward secrecy, as it keeps them.
    forward_secrecy: Option<Vec<u8>>,
}

impl Disk {
    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// The next identifier of `kind`. The kept counters reach a block ahead
    /// of what has been given out, and move on before an identifier past
    /// them is: a store mounted after a power cut skips the rest of the
    /// block rather than give any of it out again.
    fn take_id(&mut self, kind: usize, dirty: &mut Dirty) -> u32 {
        let id = self.ids[kind];
        self.ids[kind] += 1;
        if self.ids[kind] > self.reserved[kind] {
            self.reserved[kind] = id + ID_BLOCK;
            dirty.mark(RecordKey::Counters);
        }
        id
    }
}

/// A record, by what names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RecordKey {
    Counters,
    Checkpoint(ConversationCode),
    Archive(ArchiveCode),
    Chat(u32),
    Message(u32),
    Peer([u8; 32]),
    Group([u8; 16]),
    DeviceLists,
    RecentPicks,
    ForwardSecrecy,
}

/// Records changed since they were last handed to the durable layer, in
/// the order they first changed.
#[derive(Debug, Default)]
struct Dirty {
    order: Vec<RecordKey>,
    seen: BTreeSet<RecordKey>,
}

impl Dirty {
    fn mark(&mut self, key: RecordKey) {
        if self.seen.insert(key) {
            self.order.push(key);
        }
    }

    fn take(&mut self) -> Vec<RecordKey> {
        self.seen.clear();
        core::mem::take(&mut self.order)
    }
}

// ─── What is rebuilt on mounting ─────────────────────────────────────────

#[derive(Debug, Default, PartialEq, Eq)]
struct Index {
    chat_for: BTreeMap<ConversationCode, u32>,
    by_activity: BTreeMap<u64, u32>,
    /// Each chat's messages, by ID, oldest first.
    chat_messages: BTreeMap<u32, Vec<u32>>,
    aliases: BTreeMap<AliasCode, BTreeSet<u32>>,
    hints: BTreeMap<[u8; 3], BTreeSet<[u8; 32]>>,
    /// Heard peers that are not saved, by when they were heard.
    heard: BTreeMap<u64, [u8; 32]>,
    /// Octets counted against the quota.
    bytes: usize,
}

impl Index {
    fn build(disk: &Disk) -> Self {
        let mut index = Self::default();
        for (&id, chat) in &disk.chats {
            index.add_chat(id, chat);
        }
        for (&id, message) in &disk.messages {
            index.add_message(id, message);
        }
        index.bytes += disk.archives.values().map(Vec::len).sum::<usize>();
        for (key, peer) in &disk.peers {
            index.add_peer(key, peer);
        }
        index
    }

    fn add_chat(&mut self, id: u32, chat: &ChatEntry) {
        self.chat_for.insert((&chat.record.conversation).into(), id);
        self.by_activity.insert(chat.activity, id);
        self.chat_messages.entry(id).or_default();
    }

    fn remove_chat(&mut self, id: u32, chat: &ChatEntry) {
        self.chat_for.remove(&(&chat.record.conversation).into());
        self.by_activity.remove(&chat.activity);
        self.chat_messages.remove(&id);
    }

    fn add_message(&mut self, id: u32, message: &MessageEntry) {
        let ids = self.chat_messages.entry(message.record.chat.0).or_default();
        if let Err(slot) = ids.binary_search(&id) {
            ids.insert(slot, id);
        }
        if let Some(alias) = alias_code(message) {
            self.aliases.entry(alias).or_default().insert(id);
        }
        self.bytes += cost(message);
    }

    fn remove_message(&mut self, id: u32, message: &MessageEntry) {
        if let Some(ids) = self.chat_messages.get_mut(&message.record.chat.0)
            && let Ok(slot) = ids.binary_search(&id)
        {
            ids.remove(slot);
        }
        if let Some(alias) = alias_code(message)
            && let Some(ids) = self.aliases.get_mut(&alias)
        {
            ids.remove(&id);
            if ids.is_empty() {
                self.aliases.remove(&alias);
            }
        }
        self.bytes -= cost(message);
    }

    fn add_peer(&mut self, key: &[u8; 32], peer: &PeerEntry) {
        self.hints.entry(hint_of(key)).or_default().insert(*key);
        if !peer.record.saved {
            self.heard.insert(peer.heard, *key);
        }
    }

    fn remove_peer(&mut self, key: &[u8; 32], peer: &PeerEntry) {
        let hint = hint_of(key);
        if let Some(keys) = self.hints.get_mut(&hint) {
            keys.remove(key);
            if keys.is_empty() {
                self.hints.remove(&hint);
            }
        }
        if !peer.record.saved {
            self.heard.remove(&peer.heard);
        }
    }
}

fn cost(message: &MessageEntry) -> usize {
    RECORD_COST + message.body.len()
}

fn alias_code(message: &MessageEntry) -> Option<AliasCode> {
    Some((
        (&message.conversation).into(),
        (&message.record.sender).into(),
        message.record.wire_id?,
    ))
}

fn hint_of(key: &[u8; 32]) -> [u8; 3] {
    [key[0], key[1], key[2]]
}

fn reactions(reactors: &[Reactor]) -> Reactions {
    let mut counted = Reactions::new();
    for reactor in reactors {
        if let Some(reacted) = counted
            .iter_mut()
            .find(|reacted| reacted.reaction == reactor.reaction)
        {
            reacted.count += 1;
            reacted.mine |= reactor.mine;
            reacted.forward_secret |= reactor.forward_secret;
        } else if counted.len() < REACTIONS {
            counted.push(Reacted {
                reaction: reactor.reaction,
                count: 1,
                mine: reactor.mine,
                forward_secret: reactor.forward_secret,
            });
        }
    }
    counted
}

// ─── The store ───────────────────────────────────────────────────────────

/// A [`ChatStore`] in memory, alone or over a durable layer.
pub struct MemoryStore<D: Durable = Volatile> {
    disk: Disk,
    index: Index,
    quota: Quota,
    durable: D,
    dirty: Dirty,
    /// Where records are encoded on their way to the durable layer.
    scratch: Vec<u8>,
    /// The chats the latest commit or chat change evicted.
    evicted: Vec<ChatId>,
    /// The heard peers the latest peer change evicted.
    evicted_peers: Vec<PeerId>,
    /// Power goes once a commit finishes this step.
    cut: Option<CommitStep>,
    /// Power is gone: nothing more is written until it is back.
    off: bool,
    /// Moves whenever whom the store accepts may have (see
    /// [`ChatStore::acceptance`]).
    acceptance: u32,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::with_quota(Quota::DEFAULT)
    }

    pub fn with_quota(quota: Quota) -> Self {
        Self::over(Volatile, quota)
    }
}

impl<D: Durable> MemoryStore<MaybeKept<D>> {
    /// [`MemoryStore::mount_or_clear`] over `durable`, or, when even
    /// clearing it fails, an empty store that keeps nothing, with the
    /// error that left it so. A device whose storage is gone still boots,
    /// and its chats last until power is lost.
    pub fn mount_or_volatile(durable: D, quota: Quota) -> (Self, Option<StoreError>) {
        match Self::mount_or_clear(MaybeKept::Kept(durable), quota) {
            Ok(store) => (store, None),
            Err(error) => (Self::over(MaybeKept::Volatile, quota), Some(error)),
        }
    }
}

impl<D: Durable> MemoryStore<D> {
    fn over(durable: D, quota: Quota) -> Self {
        Self {
            disk: Disk::default(),
            index: Index::default(),
            quota,
            durable,
            dirty: Dirty::default(),
            scratch: Vec::new(),
            evicted: Vec::new(),
            evicted_peers: Vec::new(),
            cut: None,
            off: false,
            acceptance: 0,
        }
    }

    /// The store `durable` keeps, read back. A record that does not decode
    /// is left out, and the rest are kept.
    pub fn mount(durable: D, quota: Quota) -> Result<Self, StoreError> {
        let mut store = Self::over(durable, quota);
        store.remount()?;
        Ok(store)
    }

    /// [`MemoryStore::mount`], or, when what `durable` keeps cannot be
    /// read at all, an empty store over it cleared: storage that held
    /// something else before the store was put there.
    ///
    /// A read that fails outright ([`StoreError::Io`]) is tried once more
    /// first, so a passing flash hiccup does not erase the history. One
    /// that fails again is cleared like any other unreadable store: a
    /// device with no chat history still works, and one whose store
    /// refuses to mount does not boot.
    pub fn mount_or_clear(durable: D, quota: Quota) -> Result<Self, StoreError> {
        let mut store = Self::over(durable, quota);
        let mounted = match store.remount() {
            Err(StoreError::Io) => store.remount(),
            mounted => mounted,
        };
        if mounted.is_err() {
            store.durable.clear()?;
            store.remount()?;
        }
        Ok(store)
    }

    /// The durable layer.
    pub fn durable(&self) -> &D {
        &self.durable
    }

    /// The durable layer, for a test to cut its power or restore it.
    pub fn durable_mut(&mut self) -> &mut D {
        &mut self.durable
    }

    /// Lose power once the next commit has finished `step`: nothing after
    /// it is written, and nothing more is until [`MemoryStore::power_on`].
    pub fn cut_power_after(&mut self, step: CommitStep) {
        self.cut = Some(step);
    }

    /// Mount again from what was written, as after a power cut or a
    /// reboot.
    pub fn power_on(&mut self) -> Result<(), StoreError> {
        self.off = false;
        self.cut = None;
        self.remount()
    }

    /// Read the records back from what keeps them, and rebuild the index.
    fn remount(&mut self) -> Result<(), StoreError> {
        self.dirty.take();
        self.evicted.clear();
        self.evicted_peers.clear();
        if D::KEEPS {
            let mut disk = Disk::default();
            self.durable
                .read(&mut |key, record| codec::restore(&mut disk, key, record))?;
            let orphans = codec::settle(&mut disk);
            self.disk = disk;
            // What no longer belongs anywhere goes at the next change.
            for orphan in orphans {
                self.dirty.mark(orphan);
            }
        }
        self.index = Index::build(&self.disk);
        self.acceptance_changed();
        Ok(())
    }

    /// Whom the store accepts may have changed.
    fn acceptance_changed(&mut self) {
        self.acceptance = self.acceptance.wrapping_add(1);
    }

    /// Hand the durable layer every record changed since it was last
    /// handed any, in the order they changed.
    fn flush(&mut self) -> Result<(), StoreError> {
        let keys = self.dirty.take();
        if !D::KEEPS || self.off {
            return Ok(());
        }
        let mut key_bytes = heapless::Vec::<u8, { codec::KEY_MAX }>::new();
        for key in keys {
            codec::key(&key, &mut key_bytes);
            self.scratch.clear();
            let kept = codec::record(&self.disk, &key, &mut self.scratch);
            self.durable
                .write(&key_bytes, kept.then_some(&self.scratch[..]))?;
        }
        Ok(())
    }

    /// Hand over what changed. When the layer refuses, what it kept is
    /// read back, so the store is as the layer has it and the change it
    /// was making is undone.
    fn settle(&mut self) -> Result<(), StoreError> {
        let flushed = self.flush();
        if flushed.is_err() {
            let _ = self.remount();
        }
        flushed
    }

    fn writable(&self) -> Result<(), StoreError> {
        if self.off {
            Err(StoreError::PoweredOff)
        } else {
            Ok(())
        }
    }

    /// `step` is done, and handed to the durable layer. Returns whether
    /// power went with it.
    fn reached(&mut self, step: CommitStep) -> Result<bool, StoreError> {
        self.settle()?;
        Ok(self.reached_cut(step))
    }

    fn reached_cut(&mut self, step: CommitStep) -> bool {
        if self.cut == Some(step) {
            self.cut = None;
            self.off = true;
        }
        self.off
    }

    /// The index agrees with one rebuilt from storage.
    fn check_index(&self) {
        #[cfg(test)]
        assert_eq!(
            self.index,
            Index::build(&self.disk),
            "the index drifted from what a remount builds"
        );
    }

    // ─── Archives ────────────────────────────────────────────────────

    fn delete_archives(&mut self, conversation: ConversationCode, message_id: u8) {
        self.delete_archives_in(conversation, message_id..=message_id);
    }

    /// Delete the resend material of `conversation`'s messages whose wire
    /// IDs are in `message_ids`.
    fn delete_archives_in(
        &mut self,
        conversation: ConversationCode,
        message_ids: core::ops::RangeInclusive<u8>,
    ) {
        let range =
            (conversation, *message_ids.start(), 0)..=(conversation, *message_ids.end(), u8::MAX);
        let keys: Vec<ArchiveCode> = self
            .disk
            .archives
            .range(range)
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(payload) = self.disk.archives.remove(&key) {
                self.index.bytes -= payload.len();
                self.dirty.mark(RecordKey::Archive(key));
            }
        }
    }

    fn put_archive(&mut self, key: ArchiveCode, payload: &[u8]) {
        self.dirty.mark(RecordKey::Archive(key));
        if let Some(old) = self.disk.archives.insert(key, payload.to_vec()) {
            self.index.bytes -= old.len();
        }
        self.index.bytes += payload.len();
    }

    // ─── Chats ───────────────────────────────────────────────────────

    /// The chat for `conversation`, made if there is none: accepted when
    /// `accepted`, or when it is not a stranger's (see
    /// [`MemoryStore::accepts`]).
    fn open_chat(
        &mut self,
        conversation: &ConversationKey,
        name: Option<&str>,
        accepted: bool,
    ) -> u32 {
        if let Some(&id) = self.index.chat_for.get(&conversation.into()) {
            if accepted {
                self.accept(id);
            }
            return id;
        }
        let accepted = accepted || self.accepts(conversation);
        let id = self.disk.take_id(CHAT, &mut self.dirty);
        self.dirty.mark(RecordKey::Chat(id));
        let activity = self.disk.tick();
        let chat = ChatEntry {
            record: ChatRecord {
                id: ChatId(id),
                conversation: *conversation,
                name: name.map(record::name),
                muted: false,
                unread: 0,
                last_activity: None,
                has_draft: false,
                accepted,
            },
            activity,
            draft: None,
        };
        self.index.add_chat(id, &chat);
        self.disk.chats.insert(id, chat);
        if accepted {
            self.acceptance_changed();
            if let Some(key) = sender(conversation) {
                self.accept_peer(&key.0);
            }
        }
        id
    }

    /// A message was kept in `chat` at `time`.
    fn touch_chat(&mut self, chat: u32, time: Option<u32>, unread: bool) {
        let activity = self.disk.tick();
        let Some(entry) = self.disk.chats.get_mut(&chat) else {
            return;
        };
        self.dirty.mark(RecordKey::Chat(chat));
        self.index.by_activity.remove(&entry.activity);
        entry.activity = activity;
        self.index.by_activity.insert(activity, chat);
        if time.is_some() {
            entry.record.last_activity = time;
        }
        if unread {
            entry.record.unread += 1;
        }
    }

    /// Remove a chat and its messages.
    fn remove_chat(&mut self, chat: u32) {
        self.clear_chat(chat);
        if let Some(entry) = self.disk.chats.remove(&chat) {
            self.dirty.mark(RecordKey::Chat(chat));
            self.index.remove_chat(chat, &entry);
            if entry.record.accepted {
                self.acceptance_changed();
            }
        }
    }

    /// Remove a chat's messages, keeping the chat, and all its resend
    /// material: what was sent to edit, react, or delete is kept under wire
    /// IDs of its own, which no message record holds.
    fn clear_chat(&mut self, chat: u32) {
        if let Some(entry) = self.disk.chats.get(&chat) {
            let conversation = ConversationCode::from(&entry.record.conversation);
            self.delete_archives_in(conversation, 0..=u8::MAX);
        }
        let messages: Vec<u32> = self
            .index
            .chat_messages
            .get(&chat)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        for id in messages {
            self.remove_message(id);
        }
    }

    /// Takes up `chat`, a request until now, and with it every other chat
    /// with its peer, whom the user now accepts.
    fn accept(&mut self, chat: u32) {
        let Some(conversation) = self.disk.chats.get(&chat).map(|c| c.record.conversation) else {
            return;
        };
        self.mark_accepted(chat);
        if let Some(key) = sender(&conversation) {
            self.accept_peer(&key.0);
        }
    }

    fn mark_accepted(&mut self, chat: u32) {
        if let Some(entry) = self.disk.chats.get_mut(&chat)
            && !entry.record.accepted
        {
            entry.record.accepted = true;
            self.dirty.mark(RecordKey::Chat(chat));
            self.acceptance_changed();
        }
    }

    /// Takes up every direct and group-direct chat with `key`, whom the
    /// user now accepts: no chat with an accepted sender is a request.
    fn accept_peer(&mut self, key: &[u8; 32]) {
        let chats: Vec<u32> =
            self.disk
                .chats
                .iter()
                .filter(|(_, chat)| !chat.record.accepted)
                .filter(|(_, chat)| match chat.record.conversation {
                    ConversationKey::Direct { peer }
                    | ConversationKey::GroupDirect { peer, .. } => peer.0 == *key,
                    _ => false,
                })
                .map(|(&id, _)| id)
                .collect();
        for chat in chats {
            self.mark_accepted(chat);
        }
    }

    /// Whether a chat for `conversation` made now is the user's from the
    /// start: anything but a direct or group-direct one with a sender the
    /// user does not accept (see [`ChatStore::accepts_sender`]).
    fn accepts(&self, conversation: &ConversationKey) -> bool {
        match conversation {
            ConversationKey::Direct { peer } | ConversationKey::GroupDirect { peer, .. } => {
                self.accepts_sender(peer)
            }
            ConversationKey::Room { .. } | ConversationKey::GroupChat { .. } => true,
        }
    }

    fn is_request(&self, chat: u32) -> bool {
        self.disk
            .chats
            .get(&chat)
            .is_some_and(|chat| !chat.record.accepted)
    }

    /// The chats, most recently active first, that are requests when
    /// `requests`, or else the user's.
    fn listed(&self, requests: bool) -> impl Iterator<Item = u32> + '_ {
        self.index
            .by_activity
            .values()
            .rev()
            .copied()
            .filter(move |&id| self.is_request(id) == requests)
    }

    /// Whether the user keeps whom `conversation` is with: a peer saved or
    /// given an alias, or a group, which is only ever one the user holds.
    fn kept_by_user(&self, conversation: &ConversationKey) -> bool {
        let peer = |key: &PublicKey| {
            self.disk
                .peers
                .get(&key.0)
                .is_some_and(|peer| peer.record.saved || peer.record.alias.is_some())
        };
        match conversation {
            ConversationKey::Direct { peer: key }
            | ConversationKey::GroupDirect { peer: key, .. }
            | ConversationKey::Room { room: key } => peer(key),
            ConversationKey::GroupChat { group } => self.disk.groups.contains_key(&group.0),
        }
    }

    /// How much `chat` is worth keeping, least first: a request, then a
    /// chat with nothing in it, then one with messages, then one the user
    /// keeps.
    ///
    /// The user keeps a chat they named, or one whose peer or group they
    /// keep. A chat with nothing in it is most often one the user has just
    /// opened, and costs only its record.
    fn worth(&self, id: u32, chat: &ChatEntry) -> u8 {
        if !chat.record.accepted {
            return 0;
        }
        if chat.record.name.is_some() || self.kept_by_user(&chat.record.conversation) {
            return 3;
        }
        let empty = self.index.chat_messages.get(&id).is_none_or(Vec::is_empty);
        if empty { 1 } else { 2 }
    }

    /// Remove `chat`, adding it to [`MemoryStore::evicted`].
    fn evict_chat(&mut self, chat: u32) {
        self.remove_chat(chat);
        self.evicted.push(ChatId(chat));
    }

    /// Bring the chats within the quota, the least worth keeping first
    /// (see [`MemoryStore::worth`]) and, among those worth the same, the
    /// longest quiet, but never `spare`: the chat the user is opening.
    /// Requests are held to their own share, and the user's chats to the
    /// rest: however many strangers write, they take none of the user's.
    /// Those that go are added to [`MemoryStore::evicted`].
    fn evict_chats(&mut self, spare: Option<u32>) {
        let requests = self.quota.requests.min(self.quota.chats);
        while self.listed(true).count() > requests {
            // Listed newest first, so the last is the quietest.
            let Some(victim) = self.listed(true).filter(|&id| Some(id) != spare).last() else {
                break;
            };
            self.evict_chat(victim);
        }
        let accepted = self.quota.chats - requests;
        while self.listed(false).count() > accepted {
            // Oldest first, so the first of the least worth is the quietest.
            let victim = self
                .index
                .by_activity
                .values()
                .filter(|&&id| Some(id) != spare)
                .filter_map(|&id| Some((id, self.worth(id, self.disk.chats.get(&id)?))))
                .filter(|&(_, worth)| worth > 0)
                .min_by_key(|&(_, worth)| worth);
            let Some((victim, _)) = victim else {
                break;
            };
            self.evict_chat(victim);
        }
    }

    // ─── Messages ────────────────────────────────────────────────────

    /// Change a kept message, keeping the index with it.
    fn update_message(&mut self, id: u32, change: impl FnOnce(&mut MessageEntry)) -> bool {
        let Some(mut message) = self.disk.messages.remove(&id) else {
            return false;
        };
        self.dirty.mark(RecordKey::Message(id));
        self.index.remove_message(id, &message);
        change(&mut message);
        self.index.add_message(id, &message);
        self.disk.messages.insert(id, message);
        true
    }

    /// Remove a message, and its resend material with it unless a newer
    /// message now holds its wire ID.
    fn remove_message(&mut self, id: u32) {
        let Some(message) = self.disk.messages.get(&id) else {
            return;
        };
        if message.record.direction == Direction::Outbound
            && let Some(alias) = alias_code(message)
            && self.index.aliases.get(&alias).and_then(BTreeSet::last) == Some(&id)
        {
            self.delete_archives(alias.0, alias.2);
        }
        if let Some(message) = self.disk.messages.remove(&id) {
            self.dirty.mark(RecordKey::Message(id));
            self.index.remove_message(id, &message);
        }
    }

    fn record(&self, id: u32) -> Option<MessageRecord> {
        let message = self.disk.messages.get(&id)?;
        let mut record = message.record.clone();
        record.reactions = reactions(&message.reactors);
        Some(record)
    }

    fn resolve(
        &self,
        batch: &Batch<'_>,
        committed: &Committed,
        handle: umsh_text::engine::sequence::MessageHandle,
    ) -> Option<u32> {
        committed
            .id_of(handle)
            .or_else(|| batch.resolve(handle))
            .map(|id| id.0)
            .filter(|id| self.disk.messages.contains_key(id))
    }

    /// The message `reference` names in `conversation`.
    ///
    /// A `regarding` that the engine leaves to us in our own stream may, in
    /// a one-to-one conversation, be from a sender that predates the
    /// two-octet form and named its own message: when we hold none with
    /// that ID, it means theirs. An edit or delete never does, as its
    /// original is always its own sender's. This goes when those senders do.
    fn resolve_ref(
        &self,
        batch: &Batch<'_>,
        committed: &Committed,
        reference: &ResolvedRef,
        conversation: &ConversationKey,
        regarding: bool,
    ) -> Option<u32> {
        match reference {
            ResolvedRef::Handle(handle) => self.resolve(batch, committed, *handle),
            ResolvedRef::Unresolved(WireRef::SenderScoped { sender, message_id }) => {
                let alias = WireAlias {
                    conversation: *conversation,
                    sender: *sender,
                    epoch: None,
                    wire_id: *message_id,
                };
                let peer = match conversation {
                    ConversationKey::Direct { peer }
                    | ConversationKey::GroupDirect { peer, .. }
                        if regarding && *sender == SenderScope::Local =>
                    {
                        Some(SenderScope::Peer(*peer))
                    }
                    _ => None,
                };
                self.resolve_wire(&alias)
                    .or_else(|| {
                        self.resolve_wire(&WireAlias {
                            sender: peer?,
                            ..alias
                        })
                    })
                    .map(|id| id.0)
            }
            // A room numbers its messages itself, whoever sent them.
            ResolvedRef::Unresolved(WireRef::RoomCanonical { message_id }) => {
                let conversation = ConversationCode::from(conversation);
                self.index
                    .aliases
                    .range(
                        (conversation, SenderCode::MIN, 0)
                            ..=(conversation, SenderCode::MAX, u8::MAX),
                    )
                    .filter(|((_, _, wire_id), _)| wire_id == message_id)
                    .filter_map(|(_, ids)| ids.last().copied())
                    .max()
            }
            ResolvedRef::Unknown => None,
        }
    }

    fn apply(&mut self, batch: &Batch<'_>) -> Committed {
        let mut committed = Committed::default();
        for change in batch.changes() {
            match change {
                Change::Message { mutation, link } => {
                    self.mutate(batch, &mut committed, mutation, link);
                }
                Change::Delivery {
                    handle,
                    fragment,
                    fragments,
                    state,
                    via_flood,
                } => {
                    if let Some(id) = self.resolve(batch, &committed, handle)
                        && let Some(message) = self.disk.messages.get_mut(&id)
                    {
                        self.dirty.mark(RecordKey::Message(id));
                        message.record.delivery.set(fragment, fragments, state);
                        if via_flood {
                            message.record.delivery.flood(fragment);
                        }
                        committed.touch_message(MessageId(id));
                    }
                }
                Change::Restart(id) => {
                    if let Some(message) = self.disk.messages.get_mut(&id.0) {
                        self.dirty.mark(RecordKey::Message(id.0));
                        message.revision = 0;
                    }
                }
                Change::Unavailable(id) => {
                    if let Some(message) = self.disk.messages.get_mut(&id.0)
                        && let CompletionStatus::Partial { gaps, .. } = &mut message.record.status
                    {
                        self.dirty.mark(RecordKey::Message(id.0));
                        *gaps = gaps.all_unavailable();
                        committed.touch_message(id);
                    }
                }
                Change::Secrecy {
                    message,
                    forward_secret,
                } => {
                    let id = match message {
                        Subject::Handle(handle) => self.resolve(batch, &committed, handle),
                        Subject::Kept(id) => Some(id.0),
                    };
                    if let Some(id) = id
                        && let Some(message) = self.disk.messages.get_mut(&id)
                        && message.record.flags.forward_secret != forward_secret
                    {
                        self.dirty.mark(RecordKey::Message(id));
                        message.record.flags.forward_secret = forward_secret;
                        committed.touch_message(MessageId(id));
                    }
                }
            }
        }
        committed
    }

    fn mutate(
        &mut self,
        batch: &Batch<'_>,
        committed: &mut Committed,
        mutation: &Mutation,
        link: Option<LinkInfo>,
    ) {
        let revision = mutation.revision;
        match mutation.change {
            chat::Change::Insert(Insert {
                conversation,
                sender,
                direction,
                message_type,
                wire_id,
                epoch,
                sender_key,
                ref sender_handle,
                regarding,
                bg_color,
                text_color,
                ref body,
                status,
                presence,
                late,
                notify,
                unknown_original,
                ..
            }) => {
                // A peer's key is its sender already; only a group
                // member's is kept apart.
                let sender_key =
                    sender_key.filter(|_| matches!(sender, SenderScope::ClaimedMember(_)));
                let sender_handle = sender_handle.as_deref();
                let regarding_id = regarding.and_then(|reference| {
                    self.resolve_ref(batch, committed, &reference, &conversation, true)
                });
                let unknown_regarding = message_type == MessageType::Basic
                    && regarding.is_some()
                    && regarding_id.is_none();
                let kept = self.resolve(batch, committed, mutation.handle);
                // A reaction folds into what it is about, and is never a
                // message: a slot held for it while it was missing goes.
                if message_type == MessageType::Status && regarding.is_some() {
                    let slot = kept
                        .and_then(|id| self.disk.messages.get(&id))
                        .map(|message| (message.record.id, message.record.chat, message.revision));
                    if slot.is_some_and(|(.., seen)| revision <= seen) {
                        return;
                    }
                    let place = slot.map_or(self.disk.ids[MESSAGE], |(id, ..)| id.0);
                    if let Some(target) = regarding_id {
                        let who = SenderCode::from(&sender);
                        // Any reaction supersedes the sender's earlier one
                        // (app-text-messages.md), including one this node
                        // cannot render: that sender then shows none.
                        let reaction = Reaction::from_body(body);
                        let mine = direction == Direction::Outbound;
                        let forward_secret = mine && batch.forward_secret(mutation.handle);
                        self.update_message(target, |message| {
                            // One that was missing is older than any that
                            // came while its slot was held.
                            if (message.reacted_at.iter())
                                .any(|(sender, at)| *sender == who && *at > place)
                            {
                                return;
                            }
                            message.reacted_at.retain(|(sender, _)| *sender != who);
                            if message.reacted_at.len() == MAX_REACTORS {
                                message.reacted_at.remove(0);
                            }
                            message.reacted_at.push((who, place));
                            message.reactors.retain(|reactor| reactor.who != who);
                            if let Some(reaction) = reaction {
                                trim_reactors(&mut message.reactors, MAX_REACTORS - 1);
                                message.reactors.push(Reactor {
                                    who,
                                    mine,
                                    forward_secret,
                                    reaction,
                                });
                            }
                        });
                        // Reacting takes the chat up.
                        if mine
                            && let Some(chat) =
                                self.disk.messages.get(&target).map(|m| m.record.chat.0)
                            && self.is_request(chat)
                        {
                            self.accept(chat);
                            committed.touch_chat(ChatId(chat));
                        }
                        committed.touch_message(MessageId(target));
                    }
                    // Last, so that power lost between the two leaves the
                    // slot rather than neither.
                    if let Some((id, chat, _)) = slot {
                        self.remove_message(id.0);
                        committed.touch_message(id);
                        committed.touch_chat(chat);
                    }
                    return;
                }

                // A slot already kept under this handle is filled in place.
                if let Some(id) = kept {
                    let mut noticed = false;
                    let mut shown = false;
                    self.update_message(id, |message| {
                        if revision <= message.revision {
                            return;
                        }
                        let record = &mut message.record;
                        noticed = notify && !record.flags.notify && direction == Direction::Inbound;
                        shown =
                            presence == Presence::Present && record.presence != Presence::Present;
                        message.revision = revision;
                        message.body = record::clip(body, BODY_MAX).into();
                        record.sender = sender;
                        record.sender_handle = sender_handle.map(record::name);
                        record.wire_id = wire_id;
                        record.epoch = epoch;
                        record.message_type = message_type;
                        record.regarding = regarding_id.map(MessageId);
                        record.body_len = message.body.len() as u16;
                        record.bg_color = bg_color;
                        record.text_color = text_color;
                        record.status = status;
                        record.presence = presence;
                        record.flags.late |= late;
                        record.flags.notify |= notify;
                        record.flags.unknown_regarding = unknown_regarding;
                        record.flags.unknown_original |= unknown_original;
                        record.link = link.or(record.link);
                        record.time = record.time.or(batch.time());
                        record.sender_key = sender_key.or(record.sender_key);
                    });
                    if let Some(chat) = self.disk.messages.get(&id).map(|m| m.record.chat.0)
                        && (noticed || shown)
                    {
                        self.touch_chat(chat, batch.time(), noticed);
                        committed.touch_chat(ChatId(chat));
                    }
                    committed.touch_message(MessageId(id));
                    return;
                }

                // Saying something takes the chat up.
                let chat = self.open_chat(&conversation, None, direction == Direction::Outbound);
                let id = self.disk.take_id(MESSAGE, &mut self.dirty);
                self.dirty.mark(RecordKey::Message(id));
                let body = record::clip(body, BODY_MAX);
                let message = MessageEntry {
                    record: MessageRecord {
                        id: MessageId(id),
                        chat: ChatId(chat),
                        direction,
                        sender,
                        sender_handle: sender_handle.map(record::name),
                        wire_id,
                        epoch,
                        message_type,
                        regarding: regarding_id.map(MessageId),
                        body_len: body.len() as u16,
                        bg_color,
                        text_color,
                        status,
                        presence,
                        flags: MessageFlags {
                            late,
                            notify,
                            unknown_regarding,
                            unknown_original,
                            ..MessageFlags::default()
                        },
                        delivery: Delivery::default(),
                        link,
                        time: batch.time(),
                        reactions: Reactions::new(),
                        sender_key,
                    },
                    conversation,
                    body: body.into(),
                    revision,
                    reactors: Vec::new(),
                    reacted_at: Vec::new(),
                };
                self.index.add_message(id, &message);
                self.disk.messages.insert(id, message);
                if presence == Presence::Present {
                    let noticed = notify && direction == Direction::Inbound;
                    self.touch_chat(chat, batch.time(), noticed);
                }
                committed.inserted.push((mutation.handle, MessageId(id)));
                committed.touch_message(MessageId(id));
                committed.touch_chat(ChatId(chat));
            }
            chat::Change::UpdateBody {
                ref body,
                status,
                late,
                notify,
            } => {
                let Some(id) = self.resolve(batch, committed, mutation.handle) else {
                    return;
                };
                let mut noticed = false;
                self.update_message(id, |message| {
                    if revision <= message.revision {
                        return;
                    }
                    let record = &mut message.record;
                    noticed =
                        notify && !record.flags.notify && record.direction == Direction::Inbound;
                    message.revision = revision;
                    message.body = record::clip(body, BODY_MAX).into();
                    record.body_len = message.body.len() as u16;
                    record.status = status;
                    record.flags.late |= late;
                    record.flags.notify |= notify;
                });
                if noticed && let Some(chat) = self.disk.messages.get(&id).map(|m| m.record.chat.0)
                {
                    self.touch_chat(chat, batch.time(), true);
                    committed.touch_chat(ChatId(chat));
                }
                committed.touch_message(MessageId(id));
            }
            chat::Change::Edit {
                conversation,
                sender,
                original,
                ref body,
            } => {
                let Some(id) = self.resolve_ref(batch, committed, &original, &conversation, false)
                else {
                    if sender != SenderScope::Local && !body.is_empty() {
                        self.keep_orphan_edit(
                            batch,
                            committed,
                            mutation,
                            link,
                            (conversation, sender, original),
                            body,
                        );
                    }
                    return;
                };
                let body = record::clip(body, BODY_MAX);
                let mine = sender == SenderScope::Local;
                // Words that change nothing are what a resend looks like:
                // no edit, unless it is my edit going again.
                let unchanged = self.disk.messages.get(&id).is_some_and(|message| {
                    message.body == body && message.record.status == CompletionStatus::Complete
                });
                if unchanged && !mine {
                    return;
                }
                let mut filled = None;
                self.update_message(id, |message| {
                    if !unchanged {
                        message.body = body.into();
                        message.record.body_len = message.body.len() as u16;
                        // An edit carries all of the message.
                        message.record.status = CompletionStatus::Complete;
                        message.record.flags.edited = true;
                        // Even of one that never came.
                        if message.record.presence != Presence::Present {
                            message.record.presence = Presence::Present;
                            message.record.flags.late = true;
                            message.record.flags.notify = true;
                            filled = Some(message.record.chat.0);
                        }
                    }
                    // How my message went is now how its edit goes.
                    if mine {
                        message.record.delivery = record::Delivery::default();
                    }
                });
                // Nobody has seen any of it before.
                if let Some(chat) = filled {
                    self.touch_chat(chat, batch.time(), true);
                    committed.touch_chat(ChatId(chat));
                }
                committed.touch_message(MessageId(id));
            }
            chat::Change::Delete {
                conversation,
                original,
            } => {
                let Some(id) = self.resolve_ref(batch, committed, &original, &conversation, false)
                else {
                    return;
                };
                let held = self.disk.messages.get(&id).and_then(|message| {
                    matches!(
                        message.record.presence,
                        Presence::GapPending | Presence::GapIdle
                    )
                    .then_some(message.record.chat)
                });
                if let Some(chat) = held {
                    // A slot held for a message that never came, and never
                    // will: nothing was shown, so nothing stays.
                    self.remove_message(id);
                    committed.touch_chat(chat);
                } else {
                    // The tombstone stays as long as its wire alias does.
                    self.update_message(id, |message| {
                        message.body.clear();
                        message.record.body_len = 0;
                        message.record.status = CompletionStatus::Complete;
                        // Deleted says more than lost.
                        message.record.presence = Presence::Present;
                        message.record.flags.deleted = true;
                        message.reactors.clear();
                    });
                }
                committed.touch_message(MessageId(id));
            }
            chat::Change::Placeholder { presence } => {
                let Some(id) = self.resolve(batch, committed, mutation.handle) else {
                    return;
                };
                self.update_message(id, |message| {
                    if revision <= message.revision {
                        return;
                    }
                    message.revision = revision;
                    if message.record.presence != Presence::Present {
                        message.record.presence = presence;
                    }
                });
                committed.touch_message(MessageId(id));
            }
        }
    }

    /// Keep an edit of a message this node does not hold as a message of
    /// its own, under its original's wire ID so that later references find
    /// it: the edit carries all of the message there is, and its sender saw
    /// it delivered.
    fn keep_orphan_edit(
        &mut self,
        batch: &Batch<'_>,
        committed: &mut Committed,
        mutation: &Mutation,
        link: Option<LinkInfo>,
        (conversation, sender, original): (ConversationKey, SenderScope, ResolvedRef),
        body: &str,
    ) {
        let wire_id = match original {
            ResolvedRef::Unresolved(WireRef::SenderScoped { message_id, .. }) => Some(message_id),
            _ => None,
        };
        let insert = Mutation {
            change: chat::Change::Insert(Insert {
                conversation,
                sender,
                sender_key: None,
                direction: Direction::Inbound,
                message_type: MessageType::Basic,
                wire_id,
                epoch: 0,
                client_token: None,
                sender_handle: None,
                regarding: None,
                bg_color: None,
                text_color: None,
                body: body.into(),
                status: CompletionStatus::Complete,
                presence: Presence::Present,
                late: false,
                notify: true,
                unknown_original: true,
            }),
            handle: mutation.handle,
            revision: mutation.revision,
        };
        self.mutate(batch, committed, &insert, link);
        // The engine knows this message by its wire ID, not the edit's
        // handle, so a reference to it must not go by that handle.
        committed
            .inserted
            .retain(|(handle, _)| *handle != mutation.handle);
    }

    /// How many messages `chat` holds.
    fn held(&self, chat: u32) -> usize {
        self.index.chat_messages.get(&chat).map_or(0, Vec::len)
    }

    /// The octets requests' messages count against the quota.
    fn request_bytes(&self) -> usize {
        self.listed(true)
            .filter_map(|chat| self.index.chat_messages.get(&chat))
            .flatten()
            .filter_map(|id| self.disk.messages.get(id))
            .map(cost)
            .sum()
    }

    /// Make room: requests are held to their own share of messages and
    /// octets, the oldest of their messages going first, and the longest
    /// quiet request whole once each holds only its newest. The user's
    /// chats are held to the rest, the oldest messages going first, across
    /// every chat, except each chat's newest.
    fn evict(&mut self) {
        let keep = self.quota.keep_per_request;
        let crowded: Vec<u32> = self
            .listed(true)
            .filter(|&chat| self.held(chat) > keep)
            .collect();
        for chat in crowded {
            while self.held(chat) > keep {
                let Some(oldest) = self
                    .index
                    .chat_messages
                    .get(&chat)
                    .and_then(|ids| ids.first())
                else {
                    break;
                };
                self.remove_message(*oldest);
            }
        }
        let mut requests = self.request_bytes();
        while requests > self.quota.request_bytes {
            let victim = self.disk.messages.iter().find_map(|(&id, message)| {
                let chat = message.record.chat.0;
                (self.is_request(chat) && self.held(chat) > 1).then_some(id)
            });
            match victim {
                Some(victim) => self.remove_message(victim),
                None => {
                    let Some(quietest) = self.listed(true).last() else {
                        break;
                    };
                    self.evict_chat(quietest);
                }
            }
            requests = self.request_bytes();
        }
        let bytes = self.quota.bytes.saturating_sub(self.quota.request_bytes);
        while self.index.bytes - requests > bytes {
            let keep = self.quota.keep_per_chat;
            let victim = self.disk.messages.iter().find_map(|(&id, message)| {
                let chat = message.record.chat.0;
                (!self.is_request(chat) && self.held(chat) > keep).then_some(id)
            });
            let Some(victim) = victim else {
                break;
            };
            self.remove_message(victim);
        }
    }

    // ─── Peers ───────────────────────────────────────────────────────

    /// Forget the heard peers beyond the quota, least recently heard first.
    fn forget_unheard(&mut self) {
        while self.index.heard.len() > self.quota.heard_peers {
            let Some((_, key)) = self.index.heard.pop_first() else {
                break;
            };
            if let Some(peer) = self.disk.peers.remove(&key) {
                self.dirty.mark(RecordKey::Peer(key));
                self.index.remove_peer(&key, &peer);
                self.evicted_peers.push(peer.record.id);
            }
        }
    }
}

/// The long-term key `conversation` is with: the peer of a direct,
/// group-direct, or room chat.
fn sender(conversation: &ConversationKey) -> Option<PublicKey> {
    match *conversation {
        ConversationKey::Direct { peer }
        | ConversationKey::GroupDirect { peer, .. }
        | ConversationKey::Room { room: peer } => Some(peer),
        ConversationKey::GroupChat { .. } => None,
    }
}

impl<D: Durable> ChatStore for MemoryStore<D> {
    fn commit(&mut self, batch: &Batch<'_>) -> Result<Committed, StoreError> {
        self.evicted.clear();
        self.writable()?;
        for checkpoint in batch.checkpoints() {
            let used = self.disk.tick();
            let code = (&checkpoint.conversation).into();
            self.dirty.mark(RecordKey::Checkpoint(code));
            self.disk.checkpoints.insert(code, (*checkpoint, used));
        }
        if self.reached(CommitStep::Checkpoint)? {
            return Err(StoreError::Io);
        }
        for (conversation, message_id) in batch.archive_deletes() {
            self.delete_archives(conversation.into(), *message_id);
        }
        if self.reached(CommitStep::ArchiveDeletes)? {
            return Err(StoreError::Io);
        }
        for (key, payload) in batch.archives() {
            self.put_archive(archive_code(key), payload);
        }
        if self.reached(CommitStep::Archives)? {
            return Err(StoreError::Io);
        }
        let mut committed = self.apply(batch);
        self.evict_chats(None);
        self.evict();
        let evicted = &self.evicted;
        committed.chats.retain(|chat| !evicted.contains(chat));
        self.check_index();
        // Power lost after the transcript loses nothing: the commit is
        // whole.
        self.reached(CommitStep::Transcript)?;
        Ok(committed)
    }

    fn messages(
        &self,
        chat: ChatId,
        before: Option<MessageId>,
    ) -> impl Iterator<Item = Result<MessageRecord, StoreError>> + '_ {
        self.index
            .chat_messages
            .get(&chat.0)
            .into_iter()
            .flat_map(move |ids| {
                let end =
                    before.map_or(ids.len(), |before| ids.partition_point(|&id| id < before.0));
                ids[..end].iter().rev()
            })
            .map(|&id| self.record(id).ok_or(StoreError::Corrupt))
    }

    fn message(&self, id: MessageId) -> Result<Option<MessageRecord>, StoreError> {
        Ok(self.record(id.0))
    }

    fn message_count(&self, chat: ChatId) -> usize {
        self.index.chat_messages.get(&chat.0).map_or(0, Vec::len)
    }

    fn message_id_at(&self, chat: ChatId, index: usize) -> Option<MessageId> {
        let ids = self.index.chat_messages.get(&chat.0)?;
        ids.get(index).copied().map(MessageId)
    }

    fn message_meta(&self, id: MessageId) -> Result<Option<MessageMeta>, StoreError> {
        let meta = self.disk.messages.get(&id.0).map(|message| {
            let record = &message.record;
            MessageMeta {
                chat: record.chat,
                direction: record.direction,
                message_type: record.message_type,
                sender: record.sender,
                sender_handle: record.sender_handle.clone(),
                presence: record.presence,
                flags: record.flags,
                delivery: record.delivery,
                time: record.time,
            }
        });
        Ok(meta)
    }

    fn body<'b>(&self, id: MessageId, out: &'b mut [u8]) -> Result<Option<&'b str>, StoreError> {
        let Some(message) = self.disk.messages.get(&id.0) else {
            return Ok(None);
        };
        copy_text(&message.body, out).map(Some)
    }

    fn reactors(&self, id: MessageId) -> impl Iterator<Item = ReactorRecord> + '_ {
        self.disk
            .messages
            .get(&id.0)
            .into_iter()
            .flat_map(|message| &message.reactors)
            .map(|reactor| ReactorRecord {
                sender: reactor.who.scope(),
                mine: reactor.mine,
                reaction: reactor.reaction,
            })
    }

    fn resolve_wire(&self, alias: &WireAlias) -> Option<MessageId> {
        let code: AliasCode = (
            (&alias.conversation).into(),
            (&alias.sender).into(),
            alias.wire_id,
        );
        self.index
            .aliases
            .get(&code)?
            .iter()
            .rev()
            .find(|id| {
                alias.epoch.is_none_or(|epoch| {
                    self.disk
                        .messages
                        .get(id)
                        .is_some_and(|message| message.record.epoch == epoch)
                })
            })
            .map(|&id| MessageId(id))
    }

    fn archive<'b>(
        &self,
        key: &ArchiveKey,
        out: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, StoreError> {
        let Some(payload) = self.disk.archives.get(&archive_code(key)) else {
            return Ok(None);
        };
        let out = out
            .get_mut(..payload.len())
            .ok_or(StoreError::BufferTooSmall)?;
        out.copy_from_slice(payload);
        Ok(Some(out))
    }

    fn checkpoint(&self, conversation: &ConversationKey) -> Option<StreamCheckpoint> {
        self.disk
            .checkpoints
            .get(&conversation.into())
            .map(|(checkpoint, _)| *checkpoint)
    }

    fn recent_checkpoints(&self, limit: usize) -> impl Iterator<Item = StreamCheckpoint> + '_ {
        let mut used: Vec<(u64, StreamCheckpoint)> = self
            .disk
            .checkpoints
            .values()
            .map(|(checkpoint, used)| (*used, *checkpoint))
            .collect();
        used.sort_unstable_by_key(|(used, _)| *used);
        let skip = used.len().saturating_sub(limit);
        used.into_iter()
            .skip(skip)
            .map(|(_, checkpoint)| checkpoint)
    }

    fn chats(&self) -> impl Iterator<Item = Result<ChatRecord, StoreError>> + '_ {
        self.index.by_activity.values().rev().map(|id| {
            self.disk
                .chats
                .get(id)
                .map(|chat| chat.record.clone())
                .ok_or(StoreError::Corrupt)
        })
    }

    fn chat(&self, chat: ChatId) -> Option<ChatRecord> {
        self.disk.chats.get(&chat.0).map(|chat| chat.record.clone())
    }

    fn chat_count(&self) -> usize {
        self.listed(false).count()
    }

    fn chat_at(&self, index: usize) -> Option<ChatId> {
        self.listed(false).nth(index).map(ChatId)
    }

    fn request_count(&self) -> usize {
        self.listed(true).count()
    }

    fn request_at(&self, index: usize) -> Option<ChatId> {
        self.listed(true).nth(index).map(ChatId)
    }

    fn accepted(&self, conversation: &ConversationKey) -> bool {
        match conversation {
            ConversationKey::Direct { peer } | ConversationKey::GroupDirect { peer, .. } => {
                self.accepts_sender(peer)
            }
            ConversationKey::Room { .. } | ConversationKey::GroupChat { .. } => {
                match self.index.chat_for.get(&conversation.into()) {
                    Some(&chat) => !self.is_request(chat),
                    None => true,
                }
            }
        }
    }

    fn acceptance(&self) -> u32 {
        self.acceptance
    }

    fn accepted_senders(&self) -> impl Iterator<Item = PublicKey> + '_ {
        let peers = self
            .disk
            .peers
            .values()
            .filter(|peer| peer.record.saved || peer.record.alias.is_some())
            .map(|peer| peer.record.key);
        let chats = self
            .disk
            .chats
            .values()
            .filter(|chat| chat.record.accepted)
            .filter_map(|chat| sender(&chat.record.conversation));
        peers.chain(chats)
    }

    fn unread_chats(&self) -> usize {
        let chats = self.disk.chats.values();
        chats
            .filter(|chat| chat.record.accepted && chat.record.unread > 0)
            .count()
    }

    fn chat_for(&self, conversation: &ConversationKey) -> Option<ChatId> {
        self.index
            .chat_for
            .get(&conversation.into())
            .map(|&id| ChatId(id))
    }

    fn draft<'b>(&self, chat: ChatId, out: &'b mut [u8]) -> Result<Option<&'b str>, StoreError> {
        let Some(draft) = self
            .disk
            .chats
            .get(&chat.0)
            .and_then(|chat| chat.draft.as_ref())
        else {
            return Ok(None);
        };
        copy_text(draft, out).map(Some)
    }

    fn update_chat(&mut self, chat: ChatId, change: ChatChange<'_>) -> Result<ChatId, StoreError> {
        self.evicted.clear();
        self.writable()?;
        if let ChatChange::Open { conversation, name } = change {
            let id = self.open_chat(&conversation, name, true);
            self.evict_chats(Some(id));
            self.evict();
            self.check_index();
            self.settle()?;
            return Ok(ChatId(id));
        }
        if !self.disk.chats.contains_key(&chat.0) {
            return Err(StoreError::NotFound);
        }
        if let ChatChange::Delete = change {
            self.remove_chat(chat.0);
            self.check_index();
            self.settle()?;
            return Ok(chat);
        }
        if let ChatChange::Accept | ChatChange::Rename(Some(_)) = change {
            self.accept(chat.0);
            self.evict_chats(Some(chat.0));
            self.evict();
        }
        if let ChatChange::Clear = change {
            self.clear_chat(chat.0);
        }
        let Some(entry) = self.disk.chats.get_mut(&chat.0) else {
            return Err(StoreError::NotFound);
        };
        // A change that leaves the record as it was writes nothing: opening
        // a chat already read must not cost a flash write.
        let changed = match change {
            ChatChange::Rename(name) => set(&mut entry.record.name, name.map(record::name)),
            ChatChange::Mute(muted) => set(&mut entry.record.muted, muted),
            ChatChange::Read | ChatChange::Clear => set(&mut entry.record.unread, 0),
            ChatChange::Draft(draft) => {
                let draft = draft
                    .filter(|draft| !draft.is_empty())
                    .map(|draft| record::clip(draft, BODY_MAX));
                let changed = entry.draft.as_deref() != draft;
                if changed {
                    entry.draft = draft.map(Into::into);
                    entry.record.has_draft = entry.draft.is_some();
                }
                changed
            }
            ChatChange::Accept => false,
            ChatChange::Open { .. } | ChatChange::Delete => unreachable!(),
        };
        if changed {
            self.dirty.mark(RecordKey::Chat(chat.0));
        }
        self.check_index();
        self.settle()?;
        Ok(chat)
    }

    fn evicted(&self) -> &[ChatId] {
        &self.evicted
    }

    fn evicted_peers(&self) -> &[PeerId] {
        &self.evicted_peers
    }

    fn peer(&self, key: &PublicKey) -> Result<Option<PeerRecord>, StoreError> {
        Ok(self.disk.peers.get(&key.0).map(|peer| peer.record.clone()))
    }

    fn peers_with_hint(&self, hint: NodeHint) -> impl Iterator<Item = PublicKey> + '_ {
        self.index
            .hints
            .get(&hint.0)
            .into_iter()
            .flatten()
            .map(|key| PublicKey(*key))
    }

    fn peers_with_repeater_hint(&self, hint: RepeaterHint) -> impl Iterator<Item = PublicKey> + '_ {
        let [a, b] = hint.0;
        self.index
            .hints
            .range([a, b, 0x00]..=[a, b, 0xFF])
            .flat_map(|(_, keys)| keys)
            .map(|key| PublicKey(*key))
    }

    fn peers(
        &self,
        filter: PeerFilter,
    ) -> impl Iterator<Item = Result<PeerRecord, StoreError>> + '_ {
        let keys: Vec<[u8; 32]> = match filter {
            PeerFilter::All => self.disk.peers.keys().copied().collect(),
            PeerFilter::Saved => self
                .disk
                .peers
                .iter()
                .filter(|(_, peer)| peer.record.saved)
                .map(|(key, _)| *key)
                .collect(),
            PeerFilter::Heard => self.index.heard.values().rev().copied().collect(),
        };
        keys.into_iter().map(|key| {
            self.disk
                .peers
                .get(&key)
                .map(|peer| peer.record.clone())
                .ok_or(StoreError::Corrupt)
        })
    }

    fn update_peer(
        &mut self,
        key: &PublicKey,
        change: PeerChange<'_>,
    ) -> Result<PeerId, StoreError> {
        self.evicted_peers.clear();
        self.writable()?;
        let existing = self.disk.peers.remove(&key.0);
        let was_kept = existing
            .as_ref()
            .is_some_and(|peer| peer.record.saved || peer.record.alias.is_some());
        if let Some(peer) = &existing {
            self.dirty.mark(RecordKey::Peer(key.0));
            self.index.remove_peer(&key.0, peer);
        }
        let mut peer = match (existing, change) {
            (Some(peer), PeerChange::Forget) => {
                if was_kept {
                    self.acceptance_changed();
                }
                self.check_index();
                self.settle()?;
                return Ok(peer.record.id);
            }
            (Some(peer), _) => peer,
            (None, PeerChange::Heard { .. } | PeerChange::Save { .. }) => {
                let id = PeerId(self.disk.take_id(PEER, &mut self.dirty));
                self.dirty.mark(RecordKey::Peer(key.0));
                PeerEntry {
                    record: PeerRecord {
                        id,
                        key: *key,
                        name: None,
                        identity: heapless::Vec::new(),
                        linked: false,
                        last_heard: None,
                        route: None,
                        forward_secrecy: false,
                        saved: false,
                        alias: None,
                    },
                    heard: 0,
                }
            }
            (None, _) => return Err(StoreError::NotFound),
        };
        match change {
            PeerChange::Heard {
                at,
                name,
                identity,
                linked,
                fill,
            } => {
                peer.heard = self.disk.tick();
                peer.record.last_heard = at.or(peer.record.last_heard);
                let identity = identity.filter(|identity| identity.len() <= IDENTITY_MAX);
                // Someone else's word never overrides the node's own.
                if (name.is_some() || identity.is_some()) && (linked || !peer.record.linked) {
                    // Its own word, even out of order, outranks anyone else's.
                    if fill && !(linked && !peer.record.linked) {
                        let blank = peer.record.name.is_none() && peer.record.identity.is_empty();
                        if peer.record.name.is_none() {
                            peer.record.name = name.map(record::name);
                        }
                        if let Some(identity) = identity
                            && peer.record.identity.is_empty()
                        {
                            peer.record.identity =
                                heapless::Vec::from_slice(identity).unwrap_or_default();
                        }
                        if blank {
                            peer.record.linked = linked;
                        }
                    } else {
                        peer.record.name = name.map(record::name);
                        if let Some(identity) = identity {
                            peer.record.identity =
                                heapless::Vec::from_slice(identity).unwrap_or_default();
                        }
                        peer.record.linked = linked;
                    }
                }
            }
            PeerChange::Route(route) => {
                peer.record.route = route.map(|hints| {
                    heapless::Vec::from_slice(&hints[..hints.len().min(ROUTE_MAX)])
                        .unwrap_or_default()
                });
            }
            PeerChange::Save { name } => {
                peer.record.saved = true;
                // Someone else's word, until it names itself.
                if let Some(name) = name
                    && !peer.record.linked
                {
                    peer.record.name = Some(record::name(name));
                }
            }
            PeerChange::Unsave => {
                peer.record.saved = false;
                peer.heard = self.disk.tick();
            }
            PeerChange::Alias(alias) => peer.record.alias = alias.map(record::name),
            PeerChange::ForwardSecrecy(preferred) => peer.record.forward_secrecy = preferred,
            PeerChange::Forget => unreachable!(),
        }
        let id = peer.record.id;
        let kept = peer.record.saved || peer.record.alias.is_some();
        if kept != was_kept {
            self.acceptance_changed();
        }
        self.index.add_peer(&key.0, &peer);
        self.disk.peers.insert(key.0, peer);
        // Saving or naming a peer takes up their chats, which stay the
        // user's if the peer is later let go.
        if kept {
            self.accept_peer(&key.0);
        }
        self.forget_unheard();
        self.check_index();
        self.settle()?;
        Ok(id)
    }

    fn groups(&self) -> impl Iterator<Item = Result<GroupRecord, StoreError>> + '_ {
        self.disk.groups.values().cloned().map(Ok)
    }

    fn update_group(
        &mut self,
        short_id: &ShortGroupId,
        change: GroupChange<'_>,
    ) -> Result<(), StoreError> {
        self.writable()?;
        self.dirty.mark(RecordKey::Group(short_id.0));
        match change {
            GroupChange::Add {
                name,
                access,
                builtin,
            } => {
                self.disk.groups.insert(
                    short_id.0,
                    GroupRecord {
                        short_group_id: *short_id,
                        name: record::name(name),
                        access,
                        builtin,
                    },
                );
            }
            GroupChange::Rename(name) => {
                self.disk
                    .groups
                    .get_mut(&short_id.0)
                    .ok_or(StoreError::NotFound)?
                    .name = record::name(name);
            }
            GroupChange::Remove => {
                self.disk
                    .groups
                    .remove(&short_id.0)
                    .ok_or(StoreError::NotFound)?;
            }
        }
        self.settle()
    }

    fn device_lists<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError> {
        let Some(lists) = &self.disk.device_lists else {
            return Ok(None);
        };
        let out = out
            .get_mut(..lists.len())
            .ok_or(StoreError::BufferTooSmall)?;
        out.copy_from_slice(lists);
        Ok(Some(out))
    }

    fn keep_device_lists(&mut self, record: Option<&[u8]>) -> Result<(), StoreError> {
        self.writable()?;
        fits(record)?;
        self.disk.device_lists = record.map(<[u8]>::to_vec);
        self.dirty.mark(RecordKey::DeviceLists);
        self.settle()
    }

    fn recent_picks<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError> {
        let Some(picks) = &self.disk.recent_picks else {
            return Ok(None);
        };
        let out = out
            .get_mut(..picks.len())
            .ok_or(StoreError::BufferTooSmall)?;
        out.copy_from_slice(picks);
        Ok(Some(out))
    }

    fn keep_recent_picks(&mut self, record: Option<&[u8]>) -> Result<(), StoreError> {
        self.writable()?;
        fits(record)?;
        self.disk.recent_picks = record.map(<[u8]>::to_vec);
        self.dirty.mark(RecordKey::RecentPicks);
        self.settle()
    }

    fn forward_secrecy_records<'b>(
        &self,
        out: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, StoreError> {
        let Some(records) = &self.disk.forward_secrecy else {
            return Ok(None);
        };
        let out = out
            .get_mut(..records.len())
            .ok_or(StoreError::BufferTooSmall)?;
        out.copy_from_slice(records);
        Ok(Some(out))
    }

    fn keep_forward_secrecy_records(&mut self, record: Option<&[u8]>) -> Result<(), StoreError> {
        self.writable()?;
        self.disk.forward_secrecy = record.map(<[u8]>::to_vec);
        self.dirty.mark(RecordKey::ForwardSecrecy);
        self.settle()
    }

    fn interrupt(&mut self) -> Result<(), StoreError> {
        self.writable()?;
        let Disk {
            chats, messages, ..
        } = &mut self.disk;
        for (&id, message) in messages.iter_mut() {
            let record = &mut message.record;
            let settled = match record.direction {
                Direction::Outbound => {
                    let multicast = chats.get(&record.chat.0).is_some_and(|chat| {
                        matches!(chat.record.conversation, ConversationKey::GroupChat { .. })
                    });
                    record.delivery.interrupt(multicast)
                }
                Direction::Inbound => {
                    let held = matches!(record.presence, Presence::GapPending | Presence::GapIdle);
                    if held {
                        record.presence = Presence::Unavailable;
                    }
                    held
                }
            };
            if settled {
                self.dirty.mark(RecordKey::Message(id));
            }
        }
        self.settle()
    }

    fn usage(&self) -> Usage {
        Usage {
            chats: self.disk.chats.len(),
            messages: self.disk.messages.len(),
            peers: self.disk.peers.len(),
            groups: self.disk.groups.len(),
            archives: self.disk.archives.len(),
            checkpoints: self.disk.checkpoints.len(),
            bytes: self.index.bytes,
            quota: self.quota.bytes,
        }
    }

    fn erase(&mut self) -> Result<(), StoreError> {
        self.writable()?;
        self.dirty.take();
        if let Err(error) = self.durable.clear() {
            let _ = self.remount();
            return Err(error);
        }
        self.disk = Disk {
            ids: self.disk.ids,
            clock: self.disk.clock,
            ..Disk::default()
        };
        self.index = Index::build(&self.disk);
        self.acceptance_changed();
        // The counters are kept again at once, so that no identifier given
        // out before is given out again.
        for kind in [CHAT, MESSAGE, PEER] {
            self.disk.reserved[kind] = self.disk.ids[kind] + ID_BLOCK;
        }
        self.dirty.mark(RecordKey::Counters);
        self.settle()
    }
}

/// Puts `value` in `slot`, and says whether that changed it.
fn set<T: PartialEq>(slot: &mut T, value: T) -> bool {
    let changed = *slot != value;
    if changed {
        *slot = value;
    }
    changed
}

/// Refuses a record kept for someone else that is longer than any the
/// store writes of its own, before it is handed to a layer sized for those.
fn fits(record: Option<&[u8]>) -> Result<(), StoreError> {
    match record {
        Some(record) if record.len() > RECORD_MAX => Err(StoreError::BufferTooSmall),
        _ => Ok(()),
    }
}

/// The key and record of the longest message the store can hold: every
/// field present at its longest, a full body, and as many reactors as are
/// kept, each a sender's key and a cluster as long as one can be.
#[cfg(test)]
pub(crate) fn longest_message() -> (Vec<u8>, Vec<u8>) {
    use umsh_text::gaps::{GAPS_MAX, Gaps};

    use crate::reaction::{CLUSTER_MAX, Cluster};
    use crate::record::NAME_MAX;

    let peer = PublicKey([0xEE; 32]);
    let conversation = ConversationKey::GroupDirect {
        group: ShortGroupId([0xDD; 16]),
        peer,
    };
    let body: String = core::iter::repeat_n('x', BODY_MAX).collect();
    // One grapheme cluster: a letter and its marks.
    let cluster: String = core::iter::once('e')
        .chain(core::iter::repeat_n('\u{301}', (CLUSTER_MAX - 1) / 2))
        .collect();
    assert_eq!(cluster.len(), CLUSTER_MAX);
    let reactors = (0..MAX_REACTORS as u8)
        .map(|n| Reactor {
            who: SenderCode::from(&SenderScope::Peer(PublicKey([n; 32]))),
            mine: false,
            forward_secret: false,
            reaction: Reaction::Other(Cluster::new(&cluster).unwrap()),
        })
        .collect();
    let message = MessageEntry {
        record: MessageRecord {
            id: MessageId(u32::MAX),
            chat: ChatId(u32::MAX),
            direction: Direction::Inbound,
            sender: SenderScope::Peer(peer),
            sender_handle: Some(record::name(&"h".repeat(NAME_MAX))),
            wire_id: Some(u8::MAX),
            epoch: u16::MAX,
            message_type: MessageType::Basic,
            regarding: Some(MessageId(u32::MAX)),
            body_len: body.len() as u16,
            bg_color: Some([0xFF; 3]),
            text_color: Some([0xFF; 3]),
            status: CompletionStatus::Partial {
                present: u16::MAX,
                count: u8::MAX,
                finalized: true,
                gaps: Gaps::from_packed(0..GAPS_MAX as u16).unwrap(),
            },
            presence: Presence::Present,
            flags: MessageFlags::default(),
            delivery: Delivery::default(),
            link: Some(LinkInfo {
                rssi_dbm: Some(-120),
                snr_centibels: Some(-200),
                hop_count: Some(u8::MAX),
                authenticated: true,
                forward_secret: true,
                sender_verified: true,
            }),
            time: Some(u32::MAX),
            reactions: Reactions::new(),
            sender_key: Some(PublicKey([0xFF; 32])),
        },
        conversation,
        body,
        revision: u32::MAX,
        reactors,
        reacted_at: Vec::new(),
    };
    let mut disk = Disk::default();
    disk.messages.insert(u32::MAX, message);
    let key = RecordKey::Message(u32::MAX);
    let mut key_bytes = heapless::Vec::new();
    codec::key(&key, &mut key_bytes);
    let mut out = Vec::new();
    assert!(codec::record(&disk, &key, &mut out));
    (key_bytes.to_vec(), out)
}

fn copy_text<'b>(text: &str, out: &'b mut [u8]) -> Result<&'b str, StoreError> {
    let out = out
        .get_mut(..text.len())
        .ok_or(StoreError::BufferTooSmall)?;
    out.copy_from_slice(text.as_bytes());
    core::str::from_utf8(out).map_err(|_| StoreError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{self, Harness};

    struct Memory;

    impl Harness for Memory {
        type Store = MemoryStore;

        fn fresh(&mut self) -> MemoryStore {
            MemoryStore::new()
        }

        fn cut_power_after(&mut self, store: &mut MemoryStore, step: CommitStep) {
            store.cut_power_after(step);
        }

        fn power_on(&mut self, store: &mut MemoryStore) {
            store.power_on().unwrap();
        }
    }

    use crate::conformance::{Rig, archived, direct, group, peers_reaction, record};

    /// A durable layer that keeps records in a map, so that every remount
    /// reads them back through their encoding.
    #[derive(Default)]
    struct Kept(BTreeMap<Vec<u8>, Vec<u8>>);

    impl Durable for Kept {
        const KEEPS: bool = true;

        fn write(&mut self, key: &[u8], record: Option<&[u8]>) -> Result<(), StoreError> {
            match record {
                Some(record) => self.0.insert(key.to_vec(), record.to_vec()),
                None => self.0.remove(key),
            };
            Ok(())
        }

        fn read(&mut self, each: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StoreError> {
            for (key, record) in &self.0 {
                each(key, record);
            }
            Ok(())
        }

        fn clear(&mut self) -> Result<(), StoreError> {
            self.0.clear();
            Ok(())
        }
    }

    struct Encoded;

    impl Harness for Encoded {
        type Store = MemoryStore<Kept>;

        fn fresh(&mut self) -> MemoryStore<Kept> {
            MemoryStore::mount(Kept::default(), Quota::DEFAULT).unwrap()
        }

        fn cut_power_after(&mut self, store: &mut MemoryStore<Kept>, step: CommitStep) {
            store.cut_power_after(step);
        }

        fn power_on(&mut self, store: &mut MemoryStore<Kept>) {
            store.power_on().unwrap();
        }
    }

    /// A reaction from the peer whose key is `n` repeated.
    fn reactor_from(n: u8) -> Reactor {
        Reactor {
            who: SenderCode::from(&SenderScope::Peer(PublicKey([n; 32]))),
            mine: false,
            forward_secret: false,
            reaction: Reaction::ALL[0],
        }
    }

    /// Mount a store whose one message's record lists a reaction from each
    /// sender in `senders`, in order—written as a build without the store's
    /// reactor rules might have written it. Returns it and the message.
    fn mounted_with_reactors(senders: &[u8]) -> (MemoryStore<Kept>, u32) {
        let mut store = Encoded.fresh();
        Rig::new().say(&mut store, direct(), "react to this");
        let id = *store.disk.messages.keys().next().unwrap();
        let key = RecordKey::Message(id);
        let mut encode = |reactors: Vec<Reactor>| {
            store.disk.messages.get_mut(&id).unwrap().reactors = reactors;
            let mut out = Vec::new();
            assert!(codec::record(&store.disk, &key, &mut out));
            out
        };
        // The bare record and a one-reactor record differ first at the
        // reactor count, and by one reactor's encoding after it.
        let bare = encode(Vec::new());
        let one = encode(alloc::vec![reactor_from(1)]);
        let count_at = bare.iter().zip(&one).position(|(a, b)| a != b).unwrap();
        let entry_len = one.len() - bare.len();
        let mut record = bare[..count_at].to_vec();
        record.push(u8::try_from(senders.len()).unwrap());
        for &n in senders {
            let one = encode(alloc::vec![reactor_from(n)]);
            record.extend_from_slice(&one[count_at + 1..count_at + 1 + entry_len]);
        }
        record.extend_from_slice(&bare[count_at + 1..]);

        let mut key_bytes = heapless::Vec::new();
        codec::key(&key, &mut key_bytes);
        let mut kept = store.durable.0.clone();
        kept.insert(key_bytes.to_vec(), record);
        (MemoryStore::mount(Kept(kept), Quota::DEFAULT).unwrap(), id)
    }

    /// A record holding more reactors than the store keeps mounts held to
    /// the cap, oldest dropped, and writes back without tripping the
    /// encoder's agreement check.
    #[test]
    fn a_restored_message_keeps_at_most_max_reactors() {
        let senders: Vec<u8> = (1..=MAX_REACTORS as u8 + 1).collect();
        let (store, id) = mounted_with_reactors(&senders);
        let reactors = &store.disk.messages[&id].reactors;
        assert_eq!(reactors.len(), MAX_REACTORS);
        assert!(reactors[0].who == reactor_from(2).who, "the oldest goes");
        assert!(reactors[MAX_REACTORS - 1].who == reactor_from(senders[MAX_REACTORS]).who);
        let mut out = Vec::new();
        assert!(codec::record(
            &store.disk,
            &RecordKey::Message(id),
            &mut out
        ));
    }

    /// A record listing one sender twice keeps only that sender's later
    /// reaction, as a live store would have.
    #[test]
    fn a_restored_message_keeps_one_reaction_per_sender() {
        let (store, id) = mounted_with_reactors(&[1, 2, 1]);
        let reactors = &store.disk.messages[&id].reactors;
        assert_eq!(reactors.len(), 2);
        assert!(reactors[0].who == reactor_from(2).who);
        assert!(reactors[1].who == reactor_from(1).who);
    }

    /// A [`Kept`] that loses power once it has made `left` more writes.
    struct Cut {
        kept: Kept,
        left: usize,
    }

    impl Durable for Cut {
        const KEEPS: bool = true;

        fn write(&mut self, key: &[u8], record: Option<&[u8]>) -> Result<(), StoreError> {
            let Some(left) = self.left.checked_sub(1) else {
                return Ok(());
            };
            self.left = left;
            self.kept.write(key, record)
        }

        fn read(&mut self, each: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StoreError> {
            self.kept.read(each)
        }

        fn clear(&mut self) -> Result<(), StoreError> {
            self.kept.clear()
        }
    }

    /// A reaction that was missing is kept, or is still missing, wherever
    /// power is lost as it is written.
    #[test]
    fn a_late_reaction_is_kept_or_still_missing_after_a_cut() {
        for writes in 0..4 {
            let cut = Cut {
                kept: Kept::default(),
                left: usize::MAX,
            };
            let mut store = MemoryStore::mount(cut, Quota::DEFAULT).unwrap();
            let mut rig = Rig::new();
            let (_, mine) = rig.say(&mut store, direct(), "lunch?");
            let wire = record(&store, mine).wire_id.unwrap();
            rig.hear_text(&mut store, direct(), "hm");
            let lost = rig.miss(peers_reaction(wire, Direction::Inbound));
            rig.hear_text(&mut store, direct(), "noon?");
            let held = store.disk.messages.len();

            store.durable_mut().left = writes;
            rig.hear_payload(&mut store, &lost);
            store.power_on().unwrap();
            assert!(
                !record(&store, mine).reactions.is_empty() || store.disk.messages.len() == held,
                "cut after {writes} writes"
            );
        }
    }

    /// A [`Kept`] that counts the writes handed to it.
    #[derive(Default)]
    struct Counted {
        kept: Kept,
        writes: usize,
    }

    impl Durable for Counted {
        const KEEPS: bool = true;

        fn write(&mut self, key: &[u8], record: Option<&[u8]>) -> Result<(), StoreError> {
            self.writes += 1;
            self.kept.write(key, record)
        }

        fn read(&mut self, each: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StoreError> {
            self.kept.read(each)
        }

        fn clear(&mut self) -> Result<(), StoreError> {
            self.kept.clear()
        }
    }

    /// A chat change that leaves the record as it was writes nothing; one
    /// that changes it writes the chat's record alone.
    #[test]
    fn chat_changes_that_change_nothing_write_nothing() {
        let mut store = MemoryStore::mount(Counted::default(), Quota::DEFAULT).unwrap();
        let mut rig = Rig::new();
        rig.hear_text(&mut store, direct(), "unread");
        let chat = store.chat_for(&direct()).unwrap();
        let writes = |store: &mut MemoryStore<Counted>, change| {
            let before = store.durable.writes;
            store.update_chat(chat, change).unwrap();
            store.durable.writes - before
        };

        assert_eq!(writes(&mut store, ChatChange::Read), 1, "it was unread");
        assert_eq!(writes(&mut store, ChatChange::Read), 0, "opened again");
        assert_eq!(writes(&mut store, ChatChange::Mute(false)), 0);
        assert_eq!(writes(&mut store, ChatChange::Mute(true)), 1);
        assert_eq!(writes(&mut store, ChatChange::Mute(true)), 0);
        assert_eq!(writes(&mut store, ChatChange::Rename(None)), 0);
        assert_eq!(writes(&mut store, ChatChange::Rename(Some("Sam"))), 1);
        assert_eq!(writes(&mut store, ChatChange::Rename(Some("Sam"))), 0);
        assert_eq!(writes(&mut store, ChatChange::Draft(None)), 0);
        assert_eq!(writes(&mut store, ChatChange::Draft(Some(""))), 0);
        assert_eq!(writes(&mut store, ChatChange::Draft(Some("soon"))), 1);
        assert_eq!(writes(&mut store, ChatChange::Draft(Some("soon"))), 0);
        let long = "d".repeat(BODY_MAX + 8);
        assert_eq!(writes(&mut store, ChatChange::Draft(Some(&long))), 1);
        assert_eq!(
            writes(&mut store, ChatChange::Draft(Some(&long))),
            0,
            "cut alike"
        );
        assert_eq!(writes(&mut store, ChatChange::Draft(Some(""))), 1);
        let conversation = direct();
        let open = ChatChange::Open {
            conversation,
            name: None,
        };
        assert_eq!(writes(&mut store, open), 0, "the chat was there");

        // Clearing removes the messages; a read chat's record stays put.
        let messages = store.index.chat_messages.get(&chat.0).map_or(0, Vec::len);
        assert_eq!(writes(&mut store, ChatChange::Clear), messages);

        let mounted =
            MemoryStore::mount(Kept(store.durable.kept.0.clone()), Quota::DEFAULT).unwrap();
        let chat = mounted.chats().next().unwrap().unwrap();
        assert_eq!((chat.unread, chat.muted, chat.has_draft), (0, true, false));
        assert_eq!(chat.name.as_deref(), Some("Sam"));
    }

    /// A node's own word, even one that may only fill in, replaces what
    /// someone else said of it; and never the reverse.
    #[test]
    fn its_own_word_fills_over_anyone_elses() {
        let mut store = Encoded.fresh();
        let peer = PublicKey([0x42; 32]);
        let heard = |identity: &'static [u8], linked: bool, fill: bool| PeerChange::Heard {
            at: None,
            name: None,
            identity: Some(identity),
            linked,
            fill,
        };
        store
            .update_peer(&peer, heard(&[2, 4], false, true))
            .unwrap();
        store
            .update_peer(&peer, heard(&[2, 4, 9], true, true))
            .unwrap();
        let kept = store.peer(&peer).unwrap().unwrap();
        assert_eq!((&kept.identity[..], kept.linked), (&[2, 4, 9][..], true));
        store
            .update_peer(&peer, heard(&[2, 4, 7], true, true))
            .unwrap();
        store
            .update_peer(&peer, heard(&[2, 5], false, false))
            .unwrap();
        let kept = store.peer(&peer).unwrap().unwrap();
        assert_eq!(&kept.identity[..], &[2, 4, 9]);
    }

    /// Every record reads back as it was written: a store mounted from
    /// what its layer keeps is the store that wrote it.
    #[test]
    fn records_read_back_whole() {
        let mut store = Encoded.fresh();
        let mut rig = Rig::new();
        for n in 0..5 {
            rig.say(&mut store, direct(), &alloc::format!("calm {n:03}"));
            rig.say(&mut store, group(), &alloc::format!("busy {n:03}"));
        }
        let peer = PublicKey([0x42; 32]);
        store
            .update_peer(
                &peer,
                PeerChange::Heard {
                    at: Some(1_800_000_000),
                    name: Some("Juniper"),
                    identity: Some(&[2, 4]),
                    linked: true,
                    fill: false,
                },
            )
            .unwrap();
        store
            .update_peer(
                &peer,
                PeerChange::Route(Some(&[umsh_core::RepeaterHint([1, 2])])),
            )
            .unwrap();
        let chat = store.chat_for(&direct()).unwrap();
        store
            .update_chat(chat, ChatChange::Draft(Some("half a thought")))
            .unwrap();
        store
            .update_group(
                &ShortGroupId([7; 16]),
                GroupChange::Add {
                    name: "Ridge",
                    access: crate::GroupAccess::Private,
                    builtin: None,
                },
            )
            .unwrap();

        let before = (
            store.disk.messages.clone(),
            store.disk.chats.len(),
            store.disk.archives.clone(),
            store.disk.checkpoints.clone(),
        );
        let mounted = MemoryStore::mount(Kept(store.durable.0.clone()), Quota::DEFAULT).unwrap();
        assert_eq!(mounted.disk.messages.len(), before.0.len());
        for (id, message) in &before.0 {
            let read = &mounted.disk.messages[id];
            assert_eq!(read.record, message.record);
            assert_eq!(read.body, message.body);
            assert_eq!(read.conversation, message.conversation);
            assert_eq!(read.revision, message.revision);
        }
        assert_eq!(mounted.disk.chats.len(), before.1);
        for (id, chat) in &store.disk.chats {
            assert_eq!(mounted.disk.chats[id].record, chat.record);
            assert_eq!(mounted.disk.chats[id].draft, chat.draft);
            assert_eq!(mounted.disk.chats[id].activity, chat.activity);
        }
        assert_eq!(mounted.disk.archives, before.2);
        assert_eq!(
            mounted
                .disk
                .checkpoints
                .values()
                .map(|(c, u)| (c.next_id, c.epoch, *u))
                .collect::<Vec<_>>(),
            before
                .3
                .values()
                .map(|(c, u)| (c.next_id, c.epoch, *u))
                .collect::<Vec<_>>()
        );
        assert_eq!(mounted.peer(&peer).unwrap(), store.peer(&peer).unwrap());
        assert_eq!(
            mounted.groups().collect::<Vec<_>>(),
            store.groups().collect::<Vec<_>>()
        );
        assert_eq!(mounted.index, store.index);
    }

    /// A message that came in part reads back with its gaps, and one kept
    /// before they were with none. Nothing more of either is on its way.
    #[test]
    fn a_partial_message_reads_back_with_its_gaps() {
        use umsh_text::gaps::Gaps;
        let mut store = Encoded.fresh();
        Rig::new().say(&mut store, direct(), "in part");
        let id = *store.disk.messages.keys().next().unwrap();
        let key = RecordKey::Message(id);
        let gaps = Gaps::from_packed([2, 0x8000 | 5]).unwrap();
        let mut encode = |status: CompletionStatus| {
            store.disk.messages.get_mut(&id).unwrap().record.status = status;
            let mut out = Vec::new();
            assert!(codec::record(&store.disk, &key, &mut out));
            out
        };
        let partial = |gaps, finalized| CompletionStatus::Partial {
            present: 0b101,
            count: 3,
            finalized,
            gaps,
        };
        let whole = encode(CompletionStatus::Complete);
        let kept = encode(partial(gaps, false));
        let at = whole.iter().zip(&kept).position(|(a, b)| a != b).unwrap();
        let old = [&whole[..at], &[1, 0, 0b101, 3, 0], &whole[at + 1..]].concat();

        let mut key_bytes = heapless::Vec::new();
        codec::key(&key, &mut key_bytes);
        for (bytes, gaps) in [(kept, gaps), (old, Gaps::default())] {
            let mut records = store.durable.0.clone();
            records.insert(key_bytes.to_vec(), bytes);
            let mounted = MemoryStore::mount(Kept(records), Quota::DEFAULT).unwrap();
            assert_eq!(
                mounted.disk.messages[&id].record.status,
                partial(gaps, true)
            );
        }
    }

    /// Identifiers given out before a power cut are not given out again,
    /// even when the records that held them were not kept.
    #[test]
    fn identifiers_outlive_power_cuts() {
        let mut store = Encoded.fresh();
        let (_, first) = Rig::new().say(&mut store, direct(), "one");
        // The message's record is lost, as if power went before it was
        // written; the counters were kept before it was given out.
        let mut kept = store.durable.0.clone();
        kept.retain(|key, _| key[0] != codec::MESSAGE_RECORD);
        let mut store = MemoryStore::mount(Kept(kept), Quota::DEFAULT).unwrap();
        let (_, next) = Rig::new().say(&mut store, group(), "two");
        assert!(next > first);
    }

    #[test]
    fn encoded_transcript() {
        conformance::transcript(&mut Encoded);
    }

    #[test]
    fn encoded_paging() {
        conformance::paging(&mut Encoded);
    }

    #[test]
    fn encoded_delivery() {
        conformance::delivery(&mut Encoded);
    }

    #[test]
    fn encoded_interruption() {
        conformance::interruption(&mut Encoded);
    }

    #[test]
    fn encoded_device_lists() {
        conformance::device_lists(&mut Encoded);
    }

    #[test]
    fn encoded_forward_secrecy_records() {
        conformance::forward_secrecy_records(&mut Encoded);
    }

    #[test]
    fn encoded_recent_picks() {
        conformance::recent_picks(&mut Encoded);
    }

    #[test]
    fn encoded_wire_aliases() {
        conformance::wire_aliases(&mut Encoded);
    }

    #[test]
    fn encoded_reactions() {
        conformance::reactions(&mut Encoded);
    }

    #[test]
    fn encoded_reactions_heard_late() {
        conformance::reactions_heard_late(&mut Encoded);
    }

    #[test]
    fn encoded_reactions_name_whose_message() {
        conformance::reactions_name_whose_message(&mut Encoded);
    }

    #[test]
    fn encoded_old_senders_reactions_to_their_own() {
        conformance::old_senders_reactions_to_their_own(&mut Encoded);
    }

    #[test]
    fn encoded_replies_to_unknown_messages() {
        conformance::replies_to_unknown_messages(&mut Encoded);
    }

    #[test]
    fn encoded_edits_of_unknown_messages() {
        conformance::edits_of_unknown_messages(&mut Encoded);
    }

    #[test]
    fn encoded_edits_and_deletes() {
        conformance::edits_and_deletes(&mut Encoded);
    }

    #[test]
    fn encoded_gaps() {
        conformance::gaps(&mut Encoded);
    }

    #[test]
    fn encoded_lost_messages() {
        conformance::lost_messages(&mut Encoded);
    }

    #[test]
    fn encoded_chats() {
        conformance::chats(&mut Encoded);
    }

    #[test]
    fn encoded_clear() {
        conformance::clear(&mut Encoded);
    }

    #[test]
    fn encoded_peers() {
        conformance::peers(&mut Encoded);
    }

    #[test]
    fn encoded_groups() {
        conformance::groups(&mut Encoded);
    }

    #[test]
    fn encoded_remount() {
        conformance::remount(&mut Encoded);
    }

    #[test]
    fn encoded_power_cuts() {
        conformance::power_cuts(&mut Encoded);
    }

    #[test]
    fn encoded_erase() {
        conformance::erase(&mut Encoded);
    }

    /// What one short message costs against the quota, its archive
    /// included.
    fn cost_of_one() -> usize {
        let mut store = MemoryStore::new();
        Rig::new().say(&mut store, group(), "busy 000");
        store.usage().bytes
    }

    #[test]
    fn eviction_takes_the_oldest_across_chats_but_each_keeps_its_newest() {
        let cost = cost_of_one();
        let mut store = MemoryStore::with_quota(Quota {
            bytes: 80 * cost,
            request_bytes: 0,
            ..Quota::DEFAULT
        });
        let mut rig = Rig::new();
        let quiet: Vec<MessageId> = (0..10)
            .map(|n| {
                rig.say(&mut store, direct(), &alloc::format!("calm {n:03}"))
                    .1
            })
            .collect();
        let mut first_wire = None;
        let busy: Vec<MessageId> = (0..200)
            .map(|n| {
                let id = rig
                    .say(&mut store, group(), &alloc::format!("busy {n:03}"))
                    .1;
                first_wire = first_wire.or(record(&store, id).wire_id);
                id
            })
            .collect();

        // The quiet chat is older than all of it, and loses nothing.
        for &id in &quiet {
            assert!(store.message(id).unwrap().is_some());
        }
        // The busy chat lost its oldest, and only as much as it had to.
        let usage = store.usage();
        assert!(usage.bytes <= usage.quota);
        let kept = store
            .messages(store.chat_for(&group()).unwrap(), None)
            .count();
        assert!((60..=70).contains(&kept), "{kept}");
        let oldest = busy[200 - kept];
        assert!(store.message(oldest).unwrap().is_some());
        assert!(store.message(busy[199 - kept]).unwrap().is_none());

        // What is left stands at positions from the oldest kept.
        let chat = store.chat_for(&group()).unwrap();
        assert_eq!(store.message_count(chat), kept);
        assert_eq!(store.message_id_at(chat, 0), Some(oldest));
        assert_eq!(store.message_id_at(chat, kept - 1), Some(busy[199]));

        // An evicted message's resend material went with it.
        assert_eq!(archived(&store, group(), first_wire.unwrap()), None);
        let newest_wire = record(&store, busy[199]).wire_id.unwrap();
        assert!(archived(&store, group(), newest_wire).is_some());
        assert!(store.checkpoint(&group()).is_some());
    }

    #[test]
    fn no_chat_is_cut_below_its_newest() {
        let cost = cost_of_one();
        let mut store = MemoryStore::with_quota(Quota {
            bytes: 10 * cost,
            ..Quota::DEFAULT
        });
        let mut rig = Rig::new();
        for n in 0..20 {
            rig.say(&mut store, direct(), &alloc::format!("calm {n:03}"));
        }
        for n in 0..120 {
            rig.say(&mut store, group(), &alloc::format!("busy {n:03}"));
        }
        let count = |conversation| {
            store
                .messages(store.chat_for(&conversation).unwrap(), None)
                .count()
        };
        // Over quota, and still each chat keeps its newest 50.
        assert_eq!(count(direct()), 20);
        assert_eq!(count(group()), 50);
        assert!(store.usage().bytes > store.usage().quota);
    }

    /// The longest message encodes to exactly [`RECORD_MAX`] and reads
    /// back whole; a chat and a peer at their longest encode shorter.
    #[test]
    fn the_longest_message_is_record_max() {
        use crate::record::NAME_MAX;
        let (key, record) = longest_message();
        assert_eq!(record.len(), RECORD_MAX);
        assert!(key.len() <= KEY_MAX);
        let mut disk = Disk::default();
        codec::restore(&mut disk, &key, &record);
        let (_, message) = disk.messages.first_key_value().unwrap();
        assert_eq!(message.reactors.len(), MAX_REACTORS);
        assert_eq!(message.body.len(), BODY_MAX);

        let mut store = Encoded.fresh();
        let named = store
            .update_chat(
                ChatId(0),
                ChatChange::Open {
                    conversation: ConversationKey::GroupDirect {
                        group: ShortGroupId([1; 16]),
                        peer: PublicKey([2; 32]),
                    },
                    name: Some(&"n".repeat(NAME_MAX)),
                },
            )
            .unwrap();
        let draft = "d".repeat(BODY_MAX);
        store
            .update_chat(named, ChatChange::Draft(Some(&draft)))
            .unwrap();
        let peer = PublicKey([3; 32]);
        store
            .update_peer(
                &peer,
                PeerChange::Heard {
                    at: Some(u32::MAX),
                    name: Some(&"p".repeat(NAME_MAX)),
                    identity: Some(&[0xAA; IDENTITY_MAX]),
                    linked: true,
                    fill: false,
                },
            )
            .unwrap();
        store
            .update_peer(
                &peer,
                PeerChange::Route(Some(&[RepeaterHint([4, 5]); ROUTE_MAX])),
            )
            .unwrap();
        store
            .update_peer(&peer, PeerChange::Alias(Some(&"a".repeat(NAME_MAX))))
            .unwrap();
        let longest = store.durable.0.values().map(Vec::len).max().unwrap();
        assert!(longest < RECORD_MAX, "{longest}");
    }

    /// A record kept for someone else longer than any the store writes is
    /// refused, and the one kept before stays.
    #[test]
    fn records_past_record_max_are_refused() {
        let mut store = Encoded.fresh();
        store.keep_device_lists(Some(&[1, 2, 3])).unwrap();
        let long = alloc::vec![0; RECORD_MAX + 1];
        assert_eq!(
            store.keep_device_lists(Some(&long)),
            Err(StoreError::BufferTooSmall)
        );
        assert_eq!(
            store.keep_recent_picks(Some(&long)),
            Err(StoreError::BufferTooSmall)
        );
        let mut out = [0; 8];
        assert_eq!(store.device_lists(&mut out).unwrap(), Some(&[1, 2, 3][..]));
        store.keep_device_lists(Some(&long[..RECORD_MAX])).unwrap();
    }

    /// The direct chat with the peer whose key is `n` repeated.
    fn with(n: u8) -> ConversationKey {
        ConversationKey::Direct {
            peer: PublicKey([n; 32]),
        }
    }

    /// One message in the direct chat with `n`: theirs, heard, or ours,
    /// sent. Returns what the store committed.
    fn said<S: ChatStore>(store: &mut S, n: u8, direction: Direction) -> Committed {
        static HANDLE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
        let handle = HANDLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let sender = match direction {
            Direction::Inbound => SenderScope::Peer(PublicKey([n; 32])),
            Direction::Outbound => SenderScope::Local,
        };
        let insert = Mutation {
            change: chat::Change::Insert(Insert {
                conversation: with(n),
                sender,
                sender_key: None,
                direction,
                message_type: MessageType::Basic,
                wire_id: Some(handle as u8),
                epoch: 0,
                client_token: None,
                sender_handle: None,
                regarding: None,
                bg_color: None,
                text_color: None,
                body: "hello".into(),
                status: CompletionStatus::Complete,
                presence: Presence::Present,
                late: false,
                notify: direction == Direction::Inbound,
                unknown_original: false,
            }),
            handle: umsh_text::engine::sequence::MessageHandle(handle),
            revision: 1,
        };
        let resolve = |_| None;
        let mut batch = Batch::new(Some(1_700_000_000), &resolve);
        batch.push_chat(&umsh_text::chat::ChatOutput::Mutation(insert), None);
        store.commit(&batch).unwrap()
    }

    fn heard<S: ChatStore>(store: &mut S, n: u8) -> Committed {
        said(store, n, Direction::Inbound)
    }

    fn chat_with<S: ChatStore>(store: &S, n: u8) -> Option<ChatId> {
        store.chat_for(&with(n))
    }

    /// A store keeping `chats` chats, one of them a request.
    fn keeping(chats: usize) -> MemoryStore<Kept> {
        MemoryStore::mount(
            Kept::default(),
            Quota {
                chats,
                requests: 1,
                ..Quota::DEFAULT
            },
        )
        .unwrap()
    }

    fn save<S: ChatStore>(store: &mut S, n: u8) {
        store
            .update_peer(&PublicKey([n; 32]), PeerChange::Save { name: None })
            .unwrap();
    }

    fn open<S: ChatStore>(store: &mut S, n: u8) -> ChatId {
        let open = ChatChange::Open {
            conversation: with(n),
            name: None,
        };
        store.update_chat(ChatId(0), open).unwrap()
    }

    fn requests<S: ChatStore>(store: &S) -> Vec<ChatId> {
        (0..store.request_count())
            .map(|i| store.request_at(i).unwrap())
            .collect()
    }

    fn listed<S: ChatStore>(store: &S) -> Vec<ChatId> {
        (0..store.chat_count())
            .map(|i| store.chat_at(i).unwrap())
            .collect()
    }

    /// A stranger's message opens a request; saying something there,
    /// saving or naming its peer, or opening it from here takes it up.
    #[test]
    fn strangers_open_requests_until_taken_up() {
        let mut store = keeping(8);
        heard(&mut store, 1);
        let request = chat_with(&store, 1).unwrap();
        assert!(store.chat(request).unwrap().request());
        assert_eq!(requests(&store), [request]);
        assert!(listed(&store).is_empty());
        // Unread, but not counted among the chats unread.
        assert_eq!(store.chat(request).unwrap().unread, 1);
        assert_eq!(store.unread_chats(), 0);
        assert!(!store.accepted(&with(1)));

        // Answered, it is a chat like any other.
        said(&mut store, 1, Direction::Outbound);
        assert!(!store.chat(request).unwrap().request());
        assert_eq!(listed(&store), [request]);
        assert_eq!(store.unread_chats(), 1);

        // Saving or naming the peer takes it up, and it stays taken up
        // when the peer is let go.
        heard(&mut store, 2);
        save(&mut store, 2);
        let saved = chat_with(&store, 2).unwrap();
        assert!(!store.chat(saved).unwrap().request());
        store
            .update_peer(&PublicKey([2; 32]), PeerChange::Unsave)
            .unwrap();
        assert!(!store.chat(saved).unwrap().request());
        heard(&mut store, 3);
        let named = chat_with(&store, 3).unwrap();
        store
            .update_chat(named, ChatChange::Rename(Some("Ridge")))
            .unwrap();
        assert!(!store.chat(named).unwrap().request());

        // So does Accept, and opening it from here.
        heard(&mut store, 4);
        let accepted = chat_with(&store, 4).unwrap();
        store.update_chat(accepted, ChatChange::Accept).unwrap();
        assert!(!store.chat(accepted).unwrap().request());
        heard(&mut store, 5);
        let opened = open(&mut store, 5);
        assert!(!store.chat(opened).unwrap().request());

        // A saved peer's first message is no request.
        save(&mut store, 6);
        heard(&mut store, 6);
        assert!(!store.chat(chat_with(&store, 6).unwrap()).unwrap().request());
        assert!(requests(&store).is_empty());

        // Deleted, the next message opens a request again.
        heard(&mut store, 7);
        let deleted = chat_with(&store, 7).unwrap();
        store.update_chat(deleted, ChatChange::Delete).unwrap();
        heard(&mut store, 7);
        assert_eq!(requests(&store), [chat_with(&store, 7).unwrap()]);
    }

    /// A chat opened here with nothing in it is the user's, not a request.
    #[test]
    fn an_empty_opened_chat_is_no_request() {
        let mut store = keeping(8);
        let opened = open(&mut store, 1);
        assert!(!store.chat(opened).unwrap().request());
        assert_eq!(listed(&store), [opened]);
        assert!(requests(&store).is_empty());
        assert!(store.accepted(&with(1)));
        heard(&mut store, 1);
        assert!(requests(&store).is_empty());
    }

    /// A sender is accepted by key: taking up a chat with them takes up
    /// their other chats, and one they open later is no request.
    #[test]
    fn taking_up_a_sender_takes_up_each_of_their_chats() {
        let mut store = keeping(8);
        heard(&mut store, 1);
        let direct = chat_with(&store, 1).unwrap();
        assert!(store.chat(direct).unwrap().request());
        assert!(!store.accepts_sender(&PublicKey([1; 32])));

        let group_direct = ConversationKey::GroupDirect {
            group: ShortGroupId([7; 16]),
            peer: PublicKey([1; 32]),
        };
        let open = ChatChange::Open {
            conversation: group_direct,
            name: None,
        };
        let opened = store.update_chat(ChatId(0), open).unwrap();
        assert!(!store.chat(opened).unwrap().request());
        assert!(!store.chat(direct).unwrap().request());
        assert!(requests(&store).is_empty());
        assert!(store.accepts_sender(&PublicKey([1; 32])));
        assert!(store.accepted(&with(1)));

        // Deleting one chat leaves them accepted while another is kept.
        store.update_chat(direct, ChatChange::Delete).unwrap();
        assert!(store.accepted(&with(1)));
        heard(&mut store, 1);
        assert!(requests(&store).is_empty());
    }

    /// Reacting to a request's message takes it up.
    #[test]
    fn reacting_takes_a_request_up() {
        let mut store = keeping(8);
        let committed = heard(&mut store, 1);
        let chat = chat_with(&store, 1).unwrap();
        let target = committed.messages[0];
        let wire_id = record(&store, target).wire_id.unwrap();
        let reaction = Mutation {
            change: chat::Change::Insert(Insert {
                conversation: with(1),
                sender: SenderScope::Local,
                sender_key: None,
                direction: Direction::Outbound,
                message_type: MessageType::Status,
                wire_id: Some(200),
                epoch: 0,
                client_token: None,
                sender_handle: None,
                regarding: Some(ResolvedRef::Unresolved(WireRef::SenderScoped {
                    sender: SenderScope::Peer(PublicKey([1; 32])),
                    message_id: wire_id,
                })),
                bg_color: None,
                text_color: None,
                body: "<3".into(),
                status: CompletionStatus::Complete,
                presence: Presence::Present,
                late: false,
                notify: false,
                unknown_original: false,
            }),
            handle: umsh_text::engine::sequence::MessageHandle(9_999),
            revision: 1,
        };
        let resolve = |_| None;
        let mut batch = Batch::new(None, &resolve);
        batch.push_chat(&umsh_text::chat::ChatOutput::Mutation(reaction), None);
        let committed = store.commit(&batch).unwrap();
        assert!(!store.chat(chat).unwrap().request());
        assert_eq!(committed.chats, [chat]);
    }

    /// A chat kept before requests were reads back as the user's.
    #[test]
    fn chats_kept_before_requests_load_accepted() {
        let mut store = MemoryStore::mount(Kept::default(), Quota::DEFAULT).unwrap();
        heard(&mut store, 1);
        let chat = chat_with(&store, 1).unwrap();
        assert!(store.chat(chat).unwrap().request());
        let mut key = heapless::Vec::<u8, { codec::KEY_MAX }>::new();
        codec::key(&RecordKey::Chat(chat.0), &mut key);
        let mut kept = store.durable.0.clone();
        let record = kept.get_mut(&key[..]).unwrap();
        // The flag that ends a chat record now.
        assert_eq!(record.pop(), Some(0));
        let mounted = MemoryStore::mount(Kept(kept), Quota::DEFAULT).unwrap();
        assert!(!mounted.chat(chat).unwrap().request());
        assert_eq!(listed(&mounted), [chat]);
    }

    /// Past their share, the user's chats go least worth first: one with
    /// nothing in it, then one with messages, then one the user keeps; and
    /// requests, held to theirs, the quietest first. Neither takes from the
    /// other.
    #[test]
    fn chats_past_the_quota_go_least_worth_first() {
        // Three of the user's chats, and one request.
        let mut store = keeping(4);
        said(&mut store, 2, Direction::Outbound);
        let answered = chat_with(&store, 2).unwrap();
        save(&mut store, 3);
        heard(&mut store, 3);
        heard(&mut store, 4);
        let named = chat_with(&store, 4).unwrap();
        store
            .update_chat(named, ChatChange::Rename(Some("Ridge")))
            .unwrap();
        assert!(store.evicted().is_empty());

        // The chat being opened never goes: the one with messages does.
        let opened = open(&mut store, 5);
        assert_eq!(store.evicted(), [answered]);

        // Requests take only their own share.
        heard(&mut store, 6);
        assert!(store.evicted().is_empty());
        let quietest = chat_with(&store, 6).unwrap();
        let committed = heard(&mut store, 1);
        assert_eq!(store.evicted(), [quietest]);
        assert!(!committed.chats.contains(&quietest));
        assert_eq!(requests(&store), [chat_with(&store, 1).unwrap()]);
        assert_eq!(listed(&store).len(), 3);

        // A chat this node starts: the empty one goes ahead of kept ones.
        said(&mut store, 7, Direction::Outbound);
        assert_eq!(store.evicted(), [opened]);
        for kept in [3, 4, 7, 1] {
            assert!(chat_with(&store, kept).is_some(), "{kept}");
        }

        // What was evicted stays gone once mounted again.
        let mounted = MemoryStore::mount(Kept(store.durable.0.clone()), store.quota).unwrap();
        assert_eq!(mounted.index, store.index);
        assert_eq!(mounted.usage(), store.usage());
    }

    /// However many strangers write, and however much, the user's chats
    /// lose nothing.
    #[test]
    fn a_request_flood_evicts_no_history() {
        let cost = RECORD_COST + "hello".len();
        let mut store = MemoryStore::mount(
            Kept::default(),
            Quota {
                bytes: 40 * cost,
                chats: 6,
                requests: 3,
                keep_per_request: 4,
                request_bytes: 8 * cost,
                ..Quota::DEFAULT
            },
        )
        .unwrap();
        for _ in 0..10 {
            said(&mut store, 1, Direction::Outbound);
            heard(&mut store, 1);
        }
        save(&mut store, 2);
        for _ in 0..10 {
            heard(&mut store, 2);
        }
        let mine = listed(&store);
        let held: Vec<usize> = mine.iter().map(|&c| store.message_count(c)).collect();
        assert_eq!(held, [10, 20]);

        for n in 10..60 {
            for _ in 0..6 {
                heard(&mut store, n);
            }
            // Each request keeps its newest few, and together no more
            // than their share.
            let requested: usize = requests(&store)
                .iter()
                .map(|&c| store.message_count(c))
                .sum();
            assert!(requested <= 8, "{requested}");
            assert!(store.message_count(chat_with(&store, n).unwrap()) <= 4);
            assert!(requests(&store).len() <= 3);
        }
        assert_eq!(requests(&store)[0], chat_with(&store, 59).unwrap());
        assert_eq!(listed(&store), mine);
        let now: Vec<usize> = mine.iter().map(|&c| store.message_count(c)).collect();
        assert_eq!(now, held);
        let usage = store.usage();
        assert!(usage.bytes <= usage.quota, "{usage:?}");
    }

    #[test]
    fn transcript() {
        conformance::transcript(&mut Memory);
    }

    #[test]
    fn paging() {
        conformance::paging(&mut Memory);
    }

    #[test]
    fn delivery() {
        conformance::delivery(&mut Memory);
    }

    #[test]
    fn interruption() {
        conformance::interruption(&mut Memory);
    }

    #[test]
    fn device_lists() {
        conformance::device_lists(&mut Memory);
    }

    #[test]
    fn recent_picks() {
        conformance::recent_picks(&mut Memory);
    }

    #[test]
    fn forward_secrecy_records() {
        conformance::forward_secrecy_records(&mut Memory);
    }

    #[test]
    fn wire_aliases() {
        conformance::wire_aliases(&mut Memory);
    }

    #[test]
    fn reactions() {
        conformance::reactions(&mut Memory);
    }

    #[test]
    fn reactions_heard_late() {
        conformance::reactions_heard_late(&mut Memory);
    }

    #[test]
    fn reactions_name_whose_message() {
        conformance::reactions_name_whose_message(&mut Memory);
    }

    #[test]
    fn old_senders_reactions_to_their_own() {
        conformance::old_senders_reactions_to_their_own(&mut Memory);
    }

    #[test]
    fn replies_to_unknown_messages() {
        conformance::replies_to_unknown_messages(&mut Memory);
    }

    #[test]
    fn edits_of_unknown_messages() {
        conformance::edits_of_unknown_messages(&mut Memory);
    }

    #[test]
    fn edits_and_deletes() {
        conformance::edits_and_deletes(&mut Memory);
    }

    #[test]
    fn gaps() {
        conformance::gaps(&mut Memory);
    }

    #[test]
    fn lost_messages() {
        conformance::lost_messages(&mut Memory);
    }

    #[test]
    fn chats() {
        conformance::chats(&mut Memory);
    }

    #[test]
    fn clear() {
        conformance::clear(&mut Memory);
    }

    #[test]
    fn peers() {
        conformance::peers(&mut Memory);
    }

    #[test]
    fn groups() {
        conformance::groups(&mut Memory);
    }

    #[test]
    fn buffers() {
        conformance::buffers(&mut Memory);
    }

    #[test]
    fn remount() {
        conformance::remount(&mut Memory);
    }

    #[test]
    fn power_cuts() {
        conformance::power_cuts(&mut Memory);
    }

    #[test]
    fn erase() {
        conformance::erase(&mut Memory);
    }
}
