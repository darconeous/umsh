//! The chat half of the communicator's node: the chat facade, fed the
//! frames the device node receives, over the store that keeps what they
//! say.
//!
//! A group is held while the device holds it (`PROP_DEV_GROUP_KEYS`).
//! The device reports only its groups' short group IDs: the keys of
//! `public` and `EMERGENCY` are known by name, a group joined here brings
//! its own, and the device node hands over the rest.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write as _;

/// Room for every record the device node keeps of its sessions with
/// forward secrecy, with some to spare.
const FORWARD_SECRECY_MAX: usize = 1024;

use umsh_core::{GroupKey, NodeHint, PublicKey, ShortGroupId, base58};
use umsh_text::chat::{Change, ChatFacade, ChatOutput, Seeds};
use umsh_text::engine::sequence::MessageHandle;
use umsh_text::engine::{
    self, ArchiveKey, ArchiveResult, ComposeIntent, ComposeRef, EngineConfig, MAX_FRAME,
    MissingOffer, PartialMessage, RegardingRef,
};
use umsh_text::node_adapter::{
    BudgetQuery, Departed, Departure, InboundText, Sent, TransmitPolicy, TransmitQueue,
    WELL_KNOWN_GROUP_MAX_FLOOD_HOPS, WellKnownGroups,
};
use umsh_text::validate::DirectAndGroupProfile;
use umsh_text::{ConversationKey, MessageType, SenderScope};
use umsh_ux_communicator::avatar::{self, AvatarStyle, PeerShape};
use umsh_ux_communicator::heapless::String;
use umsh_ux_communicator::model::{
    self, ChatKind, ChatSummary, Details, Member, Message, NodeEvent, Presence, Sender,
};
use umsh_ux_communicator::picker::RecentText;
use umsh_ux_communicator::text::{DraftText, SharedText, TextHeap};
use umsh_ux_communicator::{EditBuffer, EditText as _};

use crate::batch::{Batch, Committed, Subject};
use crate::ids::{ChatId, MessageId};
use crate::record::{
    self, BODY_MAX, BuiltinGroup, ChatChange, ChatRecord, GroupAccess, GroupChange, LinkInfo,
    MessageMeta, MessageRecord, PeerFilter, PeerRecord,
};
use crate::store::ChatStore;
use crate::task::Command;

mod groups;
mod neighbors;
mod peers;
mod places;
mod repeats;
mod routes;
mod shown;

pub(crate) use groups::Joined;
pub(crate) use peers::short_age;
pub(crate) use places::Gathered;

use peers::{Link, shape};
use shown::{Shown, Watched};

/// The most of a message a reply's quote keeps, in octets: more than one
/// line of a bubble shows.
const QUOTED_MAX: usize = 96;

/// How many outbound checkpoints seed the engine when the chats start.
const RESTORED_CHECKPOINTS: usize = 32;

/// How many times one input's outputs are settled. Answering a resend
/// request or failing a frame can produce more, which settle in turn.
const SETTLE_ROUNDS: usize = 4;

/// How many of the chats' frames the device node holds at once: half its
/// transmit queue, so a long message leaves room for what else it sends.
const TRANSMIT_WINDOW: usize = 4;

/// How far a message travels when nothing narrower applies: as far as
/// the protocol lets `public` go.
const FLOOD_HOPS: u8 = WELL_KNOWN_GROUP_MAX_FLOOD_HOPS;

/// How long after it was written a message of mine can be edited, as on
/// the phones: peers keep only a bounded window of recent wire IDs, and a
/// stream may have reset since.
const REVISE_WINDOW_MS: u64 = 4 * 60 * 60 * 1000;

/// How long a sender answers for a message it sent (UEP-0020): past this,
/// when a message came is no longer worth keeping.
const ANSWER_WINDOW_MS: u64 = 15 * 60 * 1000;

/// How many of a chat's newest messages are looked through for the
/// newest one from a sender.
const NEWEST_SCAN: usize = 64;

/// The least time between two requests calling for attention: keys cost
/// nothing to mint, so however many strangers write, no more than one
/// request in this long sounds.
pub const REQUEST_NOTIFY_GAP_MS: u64 = 10 * 60 * 1000;

/// A message that came in part, as the engine is asked about it.
struct Asked {
    conversation: ConversationKey,
    sender: SenderScope,
    sender_key: Option<PublicKey>,
    message_id: u8,
    epoch: u16,
    count: u8,
    present: u16,
    age_ms: u64,
    newest_id: Option<u8>,
    /// What it shows before anything is missing.
    lead: alloc::string::String,
}

impl Asked {
    fn message(&self) -> PartialMessage<'_> {
        PartialMessage {
            conversation: self.conversation,
            sender: self.sender,
            sender_key: self.sender_key,
            message_id: self.message_id,
            epoch: self.epoch,
            count: self.count,
            present: self.present,
            age_ms: self.age_ms,
            newest_id: self.newest_id,
            lead: &self.lead,
        }
    }
}

/// The fragments a message can have, each with its bit in [`Delivery`].
///
/// [`Delivery`]: crate::Delivery
const FRAGMENTS: u8 = 16;

/// A chat's transcript as rows, oldest first: a message each, except that
/// a run of messages on their way again is one row, the first of them.
#[derive(Debug)]
struct Rows {
    chat: model::ChatId,
    /// How many messages the chat held: a change in their number, as an
    /// insert or an eviction makes, makes the rows stale.
    count: usize,
    /// Where each row's message stands among the chat's, when a run
    /// folds; `None` when every message is a row.
    firsts: Option<Vec<usize>>,
    /// Where the newest message sent stands, as the store has it.
    sent: Option<usize>,
    /// The store's changes when `count` was last found to hold: until it
    /// changes again, the count cannot have.
    changes: u32,
}

impl Rows {
    fn len(&self) -> usize {
        self.firsts.as_ref().map_or(self.count, Vec::len)
    }

    /// Where the message of row `row` stands among the chat's.
    fn first(&self, row: usize) -> Option<usize> {
        match &self.firsts {
            Some(firsts) => firsts.get(row).copied(),
            None => (row < self.count).then_some(row),
        }
    }
}

/// The message the store keeps that word on `handle` is about, by the
/// handles of the messages kept and of the edits revising them.
fn kept_as(
    handles: &BTreeMap<MessageHandle, MessageId>,
    revisions: &BTreeMap<MessageHandle, MessageId>,
    handle: MessageHandle,
) -> Option<MessageId> {
    handles
        .get(&handle)
        .or_else(|| revisions.get(&handle))
        .copied()
}

/// Whether the peer's radio acknowledged every fragment of an outbound
/// message.
fn acknowledged(delivery: &record::Delivery) -> bool {
    delivery.delivered()
}

/// How an outbound message came out, once it has: delivered (`true`), or
/// unconfirmed or undelivered (`false`), as [`model::Delivery`] reads it.
fn outcome(delivery: &record::Delivery) -> Option<bool> {
    if delivery.failed != 0 {
        Some(false)
    } else {
        acknowledged(delivery).then_some(true)
    }
}

/// What the node needs of the board's cryptography, which it does not
/// carry itself.
#[derive(Clone, Copy)]
pub struct GroupCrypto {
    /// The keys of `public` and `EMERGENCY`.
    pub well_known: WellKnownGroups,
    /// A group's short group ID, as
    /// `umsh_crypto::CryptoEngine::derive_short_group_id` derives it.
    pub short_group_id: fn(&GroupKey) -> ShortGroupId,
    /// A public group's key, as
    /// `umsh_crypto::CryptoEngine::derive_public_group_key` derives it, or
    /// `None` for a name that names no group.
    pub public_group_key: fn(&str) -> Option<GroupKey>,
    /// Whether a signature by a key verifies, as
    /// `umsh_crypto::verify_ed25519_signature` checks it: the check a
    /// shared node's identity needs.
    pub verify: fn(&PublicKey, &[u8], &[u8; 64]) -> bool,
}

impl GroupCrypto {
    /// The group keys a communicator's device lists hold after a reset
    /// with none kept: `public` and `EMERGENCY` (`ulcp-device.md`, Lists
    /// Held by the Device's Store). The board hands them to the session as
    /// it holds the lists.
    pub fn starting_keys(&self) -> [[u8; 32]; 2] {
        [self.well_known.public.0, self.well_known.emergency.0]
    }

    /// The software crypto back end's derivations.
    #[cfg(feature = "software-crypto")]
    pub fn software() -> Self {
        fn engine() -> umsh_crypto::CryptoEngine<
            umsh_crypto::software::SoftwareAes,
            umsh_crypto::software::SoftwareSha256,
        > {
            umsh_crypto::CryptoEngine::new(
                umsh_crypto::software::SoftwareAes,
                umsh_crypto::software::SoftwareSha256,
            )
        }
        Self {
            well_known: WellKnownGroups::derive(),
            short_group_id: |key| engine().derive_short_group_id(key),
            public_group_key: |name| engine().derive_public_group_key(name).ok(),
            verify: umsh_crypto::verify_ed25519_signature,
        }
    }

    fn builtin(&self, key: &GroupKey) -> Option<BuiltinGroup> {
        if self.well_known.is_public(key) {
            Some(BuiltinGroup::Public)
        } else if self.well_known.is_emergency(key) {
            Some(BuiltinGroup::Emergency)
        } else {
            None
        }
    }
}

/// The chats: the facade, once the device identity is known, and the
/// store.
pub(crate) struct Chats<S> {
    store: Watched<S>,
    crypto: GroupCrypto,
    heap: TextHeap,
    facade: Option<ChatFacade<DirectAndGroupProfile>>,
    /// What the facade's engine runs as.
    seeds: Seeds,
    /// The store's IDs for the engine's handles, for the engine's
    /// lifetime.
    handles: BTreeMap<MessageHandle, MessageId>,
    /// The messages of mine that the edits composed in the engine's
    /// lifetime revise, by the edit's handle: word on an edit is word on
    /// the message it revises.
    revisions: BTreeMap<MessageHandle, MessageId>,
    /// The handles of messages of mine, and of edits, that a later edit
    /// replaced: word of how their frames went is no longer word of the
    /// message, whose delivery is its latest edit's.
    superseded: BTreeSet<MessageHandle>,
    /// When each message of mine sent since power-on was written, on the
    /// uptime clock, while it can still be edited: the clock its window
    /// is counted on when the wall clock is not known.
    written: BTreeMap<MessageId, u64>,
    /// When each message that came in part since power-on arrived, on the
    /// uptime clock, while its sender may still answer for its missing
    /// parts: the clock that is counted on when the wall clock is not
    /// known.
    received: BTreeMap<MessageId, u64>,
    /// Messages whose missing parts the user asked for, until the answers
    /// stop coming.
    asking: BTreeSet<MessageId>,
    /// Whether each message to a peer composed in the engine's lifetime
    /// that the store keeps no record of, a reaction or a deletion, goes
    /// under a session with forward secrecy: what its frames are held to.
    unkept_secrecy: BTreeMap<MessageHandle, bool>,
    /// The device's groups, by short group ID.
    held: Vec<ShortGroupId>,
    /// The frames the facade released, on their way to the device node.
    outbox: TransmitQueue,
    policy: TransmitPolicy,
    /// What one frame to each conversation carries, as the device node
    /// last measured it.
    budgets: Vec<(ConversationKey, usize)>,
    /// What each composed message is told apart by.
    token: u32,
    /// Messages sent again that have had no word since.
    retrying: BTreeSet<MessageId>,
    /// The repeaters heard carrying the messages sent most recently.
    heard: BTreeMap<MessageId, repeats::Heard>,
    /// How each node was last heard, which the store does not keep.
    links: BTreeMap<[u8; 32], Link>,
    /// The pings to each peer pinged lately.
    pings: BTreeMap<[u8; 32], routes::Ping>,
    /// The routes to the peers read lately, as the device node holds them.
    routes: BTreeMap<[u8; 32], routes::Route>,
    /// The peers whose route the device node is asked for.
    reading: BTreeSet<[u8; 32]>,
    /// How many changes to each peer's route the device node has yet to
    /// answer: a route read before them is stale.
    changing: routes::Changing,
    /// Sessions with forward secrecy, asked for or held, by peer.
    secrecy: BTreeMap<[u8; 32], peers::Session>,
    /// How the last session with forward secrecy with each peer, or the
    /// last attempt at one, ended, since the device started.
    secrecy_last: BTreeMap<[u8; 32], umsh_ux_communicator::model::SecrecyOutcome>,
    /// The session with forward secrecy last read for a peer's page, and
    /// when, on the board's clock.
    secrecy_read: Option<([u8; 32], crate::task::SecrecyRead, u64)>,
    /// What repeaters report hearing, by repeater.
    repeaters: BTreeMap<[u8; 32], neighbors::Repeater>,
    /// The nonce of the last Peer Repeaters Request.
    nonce: u16,
    /// The last time Discover nearby asked, until a restart.
    discovery: Option<peers::Discovery>,
    /// What the chats ask of the device node besides sending frames.
    commands: VecDeque<Command>,
    /// The saved peers, as last taken from the device.
    saved: Vec<[u8; 32]>,
    /// Room for one body, read before it goes onto the text heap.
    body: RefCell<Vec<u8>>,
    /// The rows of the chat last read by row, until the store changes
    /// what they are: a commit can change whether a message is on its way
    /// again, and how one sent fared.
    rows: RefCell<Option<Rows>>,
    /// What the open chat's rows show, kept between builds.
    shown: RefCell<Shown>,
    /// `EMERGENCY`'s conversation, the one with test messages.
    emergency: ConversationKey,
    /// Whether test messages on `EMERGENCY` call for attention, as the
    /// device last said: the node sets it before each use.
    pub(crate) test_message_alerts: bool,
    /// Whether the device identity refuses strangers, as the device last
    /// said: the node sets it before each use.
    pub(crate) refuse_strangers: bool,
    /// Whether only saved peers are accepted, whatever else the store
    /// accepts: limits that cover the peers. The node sets it before each
    /// use.
    pub(crate) saved_only: bool,
    /// [`Chats::saved_only`] as whom the chats accept was last told.
    told_saved_only: bool,
    /// Strangers' text frames dropped while refusing them.
    refused: u32,
    /// The store's [`ChatStore::acceptance`] when whom it accepts was last
    /// told to the engine and the device node.
    acceptance: Option<u32>,
    /// When a request last called for attention, on the uptime clock.
    request_noticed_ms: Option<u64>,
}

impl<S: ChatStore> Chats<S> {
    pub fn new(store: S, crypto: GroupCrypto, heap: TextHeap) -> Self {
        Self {
            store: Watched::new(store),
            crypto,
            heap,
            facade: None,
            seeds: Seeds {
                session_id: 0,
                jitter_seed: 0,
            },
            handles: BTreeMap::new(),
            revisions: BTreeMap::new(),
            superseded: BTreeSet::new(),
            written: BTreeMap::new(),
            received: BTreeMap::new(),
            asking: BTreeSet::new(),
            unkept_secrecy: BTreeMap::new(),
            held: Vec::new(),
            outbox: TransmitQueue::new(TRANSMIT_WINDOW),
            policy: TransmitPolicy {
                default_flood_hops: FLOOD_HOPS,
                well_known: crypto.well_known,
            },
            budgets: Vec::new(),
            token: 0,
            retrying: BTreeSet::new(),
            heard: BTreeMap::new(),
            links: BTreeMap::new(),
            pings: BTreeMap::new(),
            routes: BTreeMap::new(),
            reading: BTreeSet::new(),
            changing: routes::Changing::new(),
            secrecy: BTreeMap::new(),
            secrecy_last: BTreeMap::new(),
            secrecy_read: None,
            repeaters: BTreeMap::new(),
            nonce: 0,
            discovery: None,
            commands: VecDeque::new(),
            saved: Vec::new(),
            body: RefCell::new(vec![0; BODY_MAX]),
            emergency: ConversationKey::GroupChat {
                group: (crypto.short_group_id)(&crypto.well_known.emergency),
            },
            test_message_alerts: false,
            refuse_strangers: false,
            saved_only: false,
            told_saved_only: false,
            refused: 0,
            acceptance: None,
            request_noticed_ms: None,
            rows: RefCell::new(None),
            shown: RefCell::new(Shown::new()),
        }
    }

    pub fn started(&self) -> bool {
        self.facade.is_some()
    }

    pub fn store(&self) -> &S {
        self.store.get()
    }

    /// The store, to write: counted as a change to what the rows show.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Starts the chats as `local_key`, the device identity, carrying on
    /// each outbound stream from where the store left it. What the store
    /// shows on its way, out or in, went with the last session: the one has
    /// failed, and the other is lost.
    pub fn start(
        &mut self,
        local_key: PublicKey,
        seeds: Seeds,
        now_ms: u64,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        if self.facade.is_some() {
            return;
        }
        // Left unwritten, those messages read as sending until retried, or as
        // still to come.
        self.rows.replace(None);
        _ = self.store.interrupt();
        let mut facade = ChatFacade::new(
            DirectAndGroupProfile,
            local_key,
            EngineConfig::default(),
            seeds,
        );
        let checkpoints: Vec<_> = self
            .store
            .recent_checkpoints(RESTORED_CHECKPOINTS)
            .collect();
        facade.set_well_known(self.crypto.well_known);
        facade.restore(&checkpoints, now_ms);
        self.facade = Some(facade);
        self.seeds = seeds;
        let held = core::mem::take(&mut self.held);
        self.hold(held.into_iter(), events);
    }

    /// The device holds exactly `short_ids`.
    pub fn hold(
        &mut self,
        short_ids: impl Iterator<Item = ShortGroupId>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        self.held.clear();
        self.held.extend(short_ids);
        let Some(facade) = &mut self.facade else {
            return;
        };
        let gone: Vec<ShortGroupId> = facade
            .groups()
            .short_group_ids()
            .filter(|short_id| !self.held.contains(short_id))
            .collect();
        for short_id in &gone {
            facade.groups_mut().remove(short_id);
        }
        let well_known = self.crypto.well_known;
        for key in [well_known.public, well_known.emergency] {
            let short_id = (self.crypto.short_group_id)(&key);
            if self.held.contains(&short_id) {
                self.register(short_id, key, events);
            }
        }
    }

    /// Whether the device holds a group the chats have no key for: one
    /// joined elsewhere, whose key the device node has.
    pub fn misses_keys(&self) -> bool {
        self.facade.as_ref().is_some_and(|facade| {
            self.held
                .iter()
                .any(|short_id| !facade.groups().contains(short_id))
        })
    }

    /// Takes `key`, the key of a group the device node holds, for the
    /// group the device lists under its short group ID.
    pub fn learn_key(&mut self, key: GroupKey, events: &mut dyn FnMut(NodeEvent)) {
        let short_id = (self.crypto.short_group_id)(&key);
        if self.held.contains(&short_id) {
            self.register(short_id, key, events);
        }
    }

    /// The frames the device node is to measure: those to each group the
    /// chats hold, and to each chat's peer.
    pub fn budget_queries(&self) -> Vec<BudgetQuery> {
        let Some(facade) = &self.facade else {
            return Vec::new();
        };
        let mut conversations: Vec<ConversationKey> = facade
            .groups()
            .short_group_ids()
            .map(|group| ConversationKey::GroupChat { group })
            .collect();
        for record in self.store.chats().flatten() {
            if !conversations.contains(&record.conversation) {
                conversations.push(record.conversation);
            }
        }
        conversations
            .into_iter()
            .filter_map(|conversation| {
                BudgetQuery::new(facade.groups(), &self.policy, conversation)
            })
            .collect()
    }

    /// Takes what the device node measured one frame to `conversation` to
    /// carry; `None` when it could not, which forgets what it measured
    /// before. Each chat whose longest message changes with it is listed
    /// anew, so that its composer takes the new limit.
    pub fn learn_budget(
        &mut self,
        conversation: ConversationKey,
        budget: Option<usize>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let held = self
            .budgets
            .iter()
            .find_map(|(held, budget)| (*held == conversation).then_some(*budget));
        if held == budget {
            return;
        }
        // An unmeasured conversation takes the least measured, so one
        // measurement can change any chat's limit.
        let before: Vec<(model::ChatId, ConversationKey, Option<usize>)> = self
            .store
            .chats()
            .flatten()
            .map(|record| {
                let limit = self.body_limit(&record.conversation);
                (record.id.0, record.conversation, limit)
            })
            .collect();
        self.budgets.retain(|(held, _)| *held != conversation);
        if let Some(budget) = budget {
            self.budgets.push((conversation, budget));
        }
        for (chat, conversation, limit) in before {
            if self.body_limit(&conversation) != limit {
                events(NodeEvent::ChatChanged(chat));
            }
        }
    }

    /// What one frame to `conversation` carries: as last measured, or for
    /// one not measured, the least that any measured conversation carries.
    /// `None` before anything has been measured.
    fn budget(&self, conversation: &ConversationKey) -> Option<usize> {
        let measured =
            |(held, budget): &(ConversationKey, usize)| (held == conversation).then_some(*budget);
        self.budgets
            .iter()
            .find_map(measured)
            .or_else(|| self.budgets.iter().map(|(_, budget)| *budget).min())
    }

    /// The longest message `chat` takes.
    pub fn max_body_len(&self, chat: model::ChatId) -> Option<usize> {
        self.body_limit(&self.conversation(chat)?)
    }

    /// The longest message `conversation` takes; `None` before anything has
    /// been measured.
    fn body_limit(&self, conversation: &ConversationKey) -> Option<usize> {
        let facade = self.facade.as_ref()?;
        Some(facade.max_body_len(conversation, self.budget(conversation)?))
    }

    /// Holds the group `key` names in the facade, and keeps a chat for
    /// it.
    fn register(
        &mut self,
        short_id: ShortGroupId,
        key: GroupKey,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let Some(facade) = &mut self.facade else {
            return;
        };
        if facade.groups().contains(&short_id) {
            return;
        }
        facade.groups_mut().register(short_id, key, None, None);
        if !self
            .store
            .groups()
            .flatten()
            .any(|group| group.short_group_id == short_id)
        {
            let builtin = self.crypto.builtin(&key);
            let (name, access) = match builtin {
                Some(builtin @ BuiltinGroup::Public) => {
                    (record::name(builtin.name()), GroupAccess::Public)
                }
                Some(builtin @ BuiltinGroup::Emergency) => {
                    (record::name(builtin.name()), GroupAccess::Clear)
                }
                None => (groups::default_name(&key), GroupAccess::Private),
            };
            let change = GroupChange::Add {
                name: name.as_str(),
                access,
                builtin,
            };
            if self.store.update_group(&short_id, change).is_err() {
                return;
            }
        }
        let conversation = ConversationKey::GroupChat { group: short_id };
        if self.store.chat_for(&conversation).is_none() {
            let open = ChatChange::Open {
                conversation,
                name: None,
            };
            if let Ok(chat) = self.store.update_chat(ChatId(0), open) {
                self.announce_evicted(events);
                events(NodeEvent::ChatChanged(chat.0));
            }
        }
    }

    // ─── Input ───────────────────────────────────────────────────────

    /// Takes one received text frame, kept at `time`, the wall-clock
    /// seconds when known.
    pub fn receive(
        &mut self,
        inbound: InboundText,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        // The key that authenticated the frame is one the node holds.
        if let Some(key) = inbound.group_key() {
            let short_id = (self.crypto.short_group_id)(&key);
            self.register(short_id, key, events);
        }
        let Some(facade) = &mut self.facade else {
            return;
        };
        let Some(source) = inbound.source(facade.groups()) else {
            return;
        };
        // Refused, a stranger's text is not kept. What requested an
        // acknowledgment the device node judged before acknowledging it,
        // and is never dropped here; what requested none reaches here past
        // it, and is judged by the sender's key.
        if self.refuse_strangers
            && !inbound.rx.ack_requested
            && let ConversationKey::Direct { peer } | ConversationKey::GroupDirect { peer, .. } =
                source.envelope().conversation
            && !self.accepts_sender(&peer)
        {
            self.refused = self.refused.saturating_add(1);
            return;
        }
        // A stranger's request is not heard from: keys cost nothing to
        // mint, and what is kept of how each node was heard is bounded.
        if let Some(key) = source.full_key()
            && self.store.accepted(&source.envelope().conversation)
        {
            self.hear(&key, &inbound.rx, now_ms, events);
        }
        let Some(facade) = &mut self.facade else {
            return;
        };
        let at = inbound.received_at_ms.unwrap_or(now_ms);
        // A frame the engine cannot take is dropped; its diagnostic drains
        // with everything else.
        let _ = facade.receive(source, &inbound.payload, at);
        let link = LinkInfo {
            rssi_dbm: inbound.rx.rssi_dbm,
            snr_centibels: inbound.rx.snr_centibels,
            hop_count: inbound.rx.hop_count,
            authenticated: inbound.rx.source_authenticated,
            sender_verified: inbound.rx.sender_authenticated,
            forward_secret: inbound.rx.forward_secret,
        };
        self.settle(Some(link), now_ms, time, events);
    }

    /// Whether `key` is accepted: by the store, or while only saved peers
    /// are, as a saved peer.
    fn accepts_sender(&self, key: &PublicKey) -> bool {
        if self.saved_only {
            return self
                .store
                .peer(key)
                .ok()
                .flatten()
                .is_some_and(|peer| peer.saved);
        }
        self.store.accepts_sender(key)
    }

    /// Tells the engine and the device node whom the store accepts at the
    /// next [`Chats::sync_acceptance`], whether or not it changed.
    pub fn resync_acceptance(&mut self) {
        self.acceptance = None;
    }

    /// Strangers' text frames dropped while refusing them.
    pub fn refused(&self) -> u32 {
        self.refused
    }

    /// Tells the engine, and `publish`, whom the store accepts, if that
    /// may have changed since they were last told. Once the chats have
    /// started.
    pub fn sync_acceptance(
        &mut self,
        publish: Option<crate::node::PublishAccepted>,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let acceptance = self.store.acceptance();
        if self.acceptance == Some(acceptance) && self.told_saved_only == self.saved_only {
            return;
        }
        let Some(facade) = &mut self.facade else {
            return;
        };
        self.acceptance = Some(acceptance);
        self.told_saved_only = self.saved_only;
        let keys: BTreeSet<[u8; 32]> = if self.saved_only {
            self.store
                .peers(PeerFilter::Saved)
                .filter_map(Result::ok)
                .map(|peer| peer.key.0)
                .collect()
        } else {
            self.store.accepted_senders().map(|key| key.0).collect()
        };
        let keys: Vec<[u8; 32]> = keys.into_iter().collect();
        if let Some(publish) = publish {
            publish(&keys);
        }
        facade.set_accepted(keys.iter().map(|key| PublicKey(*key)).collect(), now_ms);
        self.settle(None, now_ms, time, events);
    }

    /// Advances the engine's timers: reassembly, notification, repair.
    pub fn tick(&mut self, now_ms: u64, time: Option<u32>, events: &mut dyn FnMut(NodeEvent)) {
        let Some(facade) = &mut self.facade else {
            return;
        };
        facade.tick(now_ms);
        self.settle(None, now_ms, time, events);
        self.lapse_links(now_ms, events);
        self.lapse_repeats(now_ms, events);
        self.lapse_holds(now_ms, events);
        self.lapse_listings(now_ms, events);
        self.lapse_offers(now_ms, events);
    }

    /// Asks again for `message` in `chat`, a message missing here or one
    /// that came in part, as the user chose to. Returns whether a request
    /// is on its way: a gap from before the device started is no longer
    /// held, and cannot be asked for.
    pub fn request_repair(
        &mut self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        let Ok(Some(record)) = self.store.message(MessageId(message)) else {
            return false;
        };
        if record.chat.0 != chat || record.direction != engine::Direction::Inbound {
            return false;
        }
        if record.presence == engine::Presence::Present {
            return self.request_parts(&record, now_ms, time, events);
        }
        let Some(handle) = self.handle_of(record.id) else {
            return false;
        };
        let Some(facade) = &mut self.facade else {
            return false;
        };
        let asked = facade
            .request_repair(facade.session_id(), handle, now_ms)
            .is_ok();
        self.settle(None, now_ms, time, events);
        asked
    }

    /// Notes when a message that came in part arrived, for how long its
    /// sender may answer for the rest.
    fn note_partial(&mut self, mutation: &umsh_text::chat::Mutation, now_ms: u64) {
        let Change::Insert(insert) = &mutation.change else {
            return;
        };
        if insert.direction != engine::Direction::Inbound
            || insert.presence != engine::Presence::Present
            || !matches!(insert.status, engine::CompletionStatus::Partial { .. })
        {
            return;
        }
        if let Some(&id) = self.handles.get(&mutation.handle) {
            self.received
                .retain(|_, &mut at| now_ms.saturating_sub(at) < ANSWER_WINDOW_MS);
            self.received.insert(id, now_ms);
        }
    }

    /// Whether the user may ask for the missing parts of `message` in
    /// `chat`, a message that came in part: its sender can be reached and
    /// may still answer for it, and the user is not asking already.
    pub fn repairable(
        &self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
    ) -> bool {
        let Ok(Some(record)) = self.store.message(MessageId(message)) else {
            return false;
        };
        record.chat.0 == chat && self.offer(&record, now_ms, time).is_some()
    }

    /// For how much longer the user may ask for the missing parts of
    /// `record`, when they may, in milliseconds.
    fn offer(&self, record: &MessageRecord, now_ms: u64, time: Option<u32>) -> Option<u64> {
        if self.asking.contains(&record.id) {
            return None;
        }
        let asked = self.partial(record, now_ms, time)?;
        let facade = self.facade.as_ref()?;
        let handle = self.handle_of(record.id);
        let offer = facade.missing_offer(
            &asked.message(),
            handle.map_or(0, |_| facade.session_id()),
            handle.unwrap_or(MessageHandle(0)),
            now_ms,
        );
        (offer == MissingOffer::Ask).then(|| ANSWER_WINDOW_MS.saturating_sub(asked.age_ms))
    }

    /// Asks the sender of `record`, a message that came in part, for every
    /// part missing here.
    fn request_parts(
        &mut self,
        record: &MessageRecord,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        let Some(asked) = self.partial(record, now_ms, time) else {
            return false;
        };
        let handle = self.handle_of(record.id);
        let Some(facade) = &mut self.facade else {
            return false;
        };
        let session = handle.map_or(0, |_| facade.session_id());
        let result = facade.request_missing(
            &asked.message(),
            session,
            handle.unwrap_or(MessageHandle(0)),
            now_ms,
        );
        let Ok(now) = result else {
            self.settle(None, now_ms, time, events);
            return false;
        };
        if handle != Some(now) {
            // A message from before the engine started goes by a handle of
            // this one's now, whose word on it the store must take.
            self.handles.insert(now, record.id);
            let resolve = |_| None;
            let mut batch = Batch::new(time, &resolve);
            batch.restart(record.id);
            if self.store.commit(&batch).is_err() {
                // What the new handle says would not be taken.
                self.handles.remove(&now);
                return false;
            }
        }
        self.asking.insert(record.id);
        self.rows.replace(None);
        self.store.changed();
        events(NodeEvent::MessageChanged {
            chat: record.chat.0,
            message: record.id.0,
        });
        self.settle(None, now_ms, time, events);
        true
    }

    /// `record` as the engine is asked about it: a message that came in
    /// part, while how long ago it came is known and some of what it is
    /// missing can still be had.
    fn partial(&self, record: &MessageRecord, now_ms: u64, time: Option<u32>) -> Option<Asked> {
        let engine::CompletionStatus::Partial {
            present,
            count,
            gaps,
            ..
        } = record.status
        else {
            return None;
        };
        if record.direction != engine::Direction::Inbound
            || record.presence != engine::Presence::Present
            || record.flags.deleted
            || gaps.is_settled()
        {
            return None;
        }
        let message_id = record.wire_id?;
        let age_ms = match (self.received.get(&record.id), record.time, time) {
            (Some(&at), _, _) => now_ms.saturating_sub(at),
            // A time ahead of the clock's is no measure of how long ago.
            (None, Some(then), Some(now)) => u64::from(now.checked_sub(then)?) * 1000,
            _ => return None,
        };
        let conversation = self.conversation(record.chat.0)?;
        let sender_key = match record.sender {
            SenderScope::Peer(key) => Some(key),
            SenderScope::ClaimedMember(hint) => {
                record.sender_key.or_else(|| self.only_peer_with(hint))
            }
            SenderScope::Local => return None,
        };
        // The newest of the sender's messages kept here, which says how
        // many the sender has sent since.
        let count_here = self.store.message_count(record.chat);
        let newest_id = (0..count_here)
            .rev()
            .take(NEWEST_SCAN)
            .filter_map(|index| self.store.message_id_at(record.chat, index))
            .filter_map(|id| self.store.message(id).ok().flatten())
            .find(|kept| {
                kept.direction == engine::Direction::Inbound
                    && kept.sender == record.sender
                    && kept.wire_id.is_some()
            })
            .and_then(|kept| kept.wire_id);
        let mut body = self.body.borrow_mut();
        let body = self
            .store
            .body(record.id, &mut body[..])
            .ok()
            .flatten()
            .unwrap_or_default();
        Some(Asked {
            conversation,
            sender: record.sender,
            sender_key,
            message_id,
            epoch: record.epoch,
            count,
            present,
            age_ms,
            newest_id,
            lead: alloc::string::String::from(gaps.lead(body)),
        })
    }

    /// Commits what the facade produced and answers what it asked. `link`
    /// describes the frame behind the first round's outputs.
    fn settle(
        &mut self,
        mut link: Option<LinkInfo>,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        for _ in 0..SETTLE_ROUNDS {
            let Some(facade) = &mut self.facade else {
                return;
            };
            let drain = facade.drain();
            if drain.is_empty() {
                return;
            }
            // Senders the engine resolved, and word on what was sent, can
            // change what a row shows.
            self.store.changed();
            self.outbox.enqueue(drain.outbound);
            self.commit(&drain.outputs, link.take(), now_ms, time, events);
            for output in &drain.outputs {
                match output {
                    ChatOutput::Mutation(mutation) => self.note_partial(mutation, now_ms),
                    ChatOutput::Event(engine::Event::MissingRequestFinished {
                        handle,
                        outcome,
                    }) => {
                        if let Some(id) = self.kept(*handle)
                            && self.asking.remove(&id)
                            && let Ok(Some(record)) = self.store.message(id)
                        {
                            if *outcome == engine::MissingOutcome::Unavailable {
                                let resolve = |_| None;
                                let mut batch = Batch::new(time, &resolve);
                                batch.unavailable(id);
                                // Not kept, they can be asked for again.
                                _ = self.store.commit(&batch);
                            }
                            self.rows.replace(None);
                            self.store.changed();
                            events(NodeEvent::MessageChanged {
                                chat: record.chat.0,
                                message: id.0,
                            });
                        }
                    }
                    ChatOutput::Lookup(lookup) => {
                        let mut payload = [0u8; MAX_FRAME];
                        let result = match self.store.archive(&lookup.key, &mut payload) {
                            Ok(Some(payload)) => ArchiveResult::Found { payload },
                            _ => ArchiveResult::Unknown,
                        };
                        // Nothing fits before anything has been measured:
                        // the material is answered as unavailable.
                        let budget = self.budget(&lookup.key.conversation).unwrap_or(0);
                        if let Some(facade) = &mut self.facade {
                            facade.archive_result_within(lookup.request_id, result, budget, now_ms);
                        }
                    }
                    ChatOutput::SenderResolved(_) => events(NodeEvent::IdentitiesLearned),
                    ChatOutput::Repeats(repeats) => self.heard_repeats(repeats, now_ms, events),
                    ChatOutput::Delivery(delivery) => {
                        self.heard_delivery(delivery, now_ms);
                        if delivery.state == umsh_text::engine::DeliveryState::Acked
                            && let Some(id) = self.kept(delivery.handle)
                        {
                            self.delivered_on_hold(id);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn commit(
        &mut self,
        outputs: &[ChatOutput],
        link: Option<LinkInfo>,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let quiet = self.quiet_requests(outputs, now_ms);
        let outputs = &*self.quiet_tests(&quiet);
        // How the messages whose delivery this reports stood before it, so
        // that one it brings to an outcome is announced as settled. One
        // being sent again has no outcome yet, whatever it last came to.
        let before: Vec<(MessageId, Option<bool>)> = outputs
            .iter()
            .filter_map(|output| match output {
                ChatOutput::Delivery(delivery) => self.kept(delivery.handle),
                _ => None,
            })
            .filter_map(|id| {
                let record = self.store.message(id).ok()??;
                let was = if self.retrying.contains(&id) {
                    None
                } else {
                    outcome(&record.delivery)
                };
                Some((id, was))
            })
            .collect();
        let committed = {
            let (handles, revisions) = (&self.handles, &self.revisions);
            let resolve = |handle| kept_as(handles, revisions, handle);
            let mut batch = Batch::new(time, &resolve);
            let mut kept = false;
            for output in outputs {
                // Word of frames an edit replaced is no word of the message.
                let replaced = match output {
                    ChatOutput::Delivery(delivery) => self.superseded.contains(&delivery.handle),
                    ChatOutput::Repeats(repeats) => self.superseded.contains(&repeats.handle),
                    _ => false,
                };
                if !replaced {
                    kept |= batch.push_chat(output, link);
                }
            }
            if !kept {
                return;
            }
            // A received message the store cannot keep is lost to the
            // transcript; there is nothing to take back.
            self.rows.replace(None);
            let Ok(committed) = self.store.commit(&batch) else {
                return;
            };
            committed
        };
        self.handles.extend(committed.inserted.iter().copied());
        for output in outputs {
            if let ChatOutput::Delivery(delivery) = output
                && let Some(id) = self.kept(delivery.handle)
            {
                self.retrying.remove(&id);
                self.store.changed();
            }
        }

        // What arrives in full, inbound and meant to be noticed, is
        // announced as an arrival; anything else that changed, as a change.
        let arrived: Vec<MessageId> = outputs
            .iter()
            .filter_map(|output| match output {
                ChatOutput::Mutation(mutation) => Some(mutation),
                _ => None,
            })
            .filter(|mutation| match &mutation.change {
                Change::Insert(insert) => {
                    insert.direction == engine::Direction::Inbound
                        && insert.presence == engine::Presence::Present
                        && insert.notify
                }
                Change::UpdateBody { notify, .. } => *notify,
                Change::Edit { .. } | Change::Delete { .. } | Change::Placeholder { .. } => false,
            })
            .filter_map(|mutation| self.handles.get(&mutation.handle).copied())
            .collect();
        let settled: Vec<MessageId> = before
            .into_iter()
            .filter(|&(id, was)| {
                let now = self
                    .store
                    .message(id)
                    .ok()
                    .flatten()
                    .and_then(|record| outcome(&record.delivery));
                now.is_some() && now != was
            })
            .map(|(id, _)| id)
            .collect();
        self.announce(&committed, &arrived, &settled, events);
    }

    /// `outputs`, with each test message on `EMERGENCY` no longer asking to
    /// be noticed, unless the operator asked to hear of them: it is kept
    /// and shown like any other, but never counted unread, and arrives
    /// only as a change.
    fn quiet_tests<'a>(&self, outputs: &'a [ChatOutput]) -> Cow<'a, [ChatOutput]> {
        if self.test_message_alerts || !outputs.iter().any(|output| self.noticed_test(output)) {
            return Cow::Borrowed(outputs);
        }
        let quiet = |output: &ChatOutput| {
            let mut output = output.clone();
            if self.noticed_test(&output)
                && let ChatOutput::Mutation(mutation) = &mut output
            {
                match &mut mutation.change {
                    Change::Insert(insert) => insert.notify = false,
                    Change::UpdateBody { notify, .. } => *notify = false,
                    Change::Edit { .. } | Change::Delete { .. } | Change::Placeholder { .. } => {}
                }
            }
            output
        };
        Cow::Owned(outputs.iter().map(quiet).collect())
    }

    /// `outputs`, with each request's message no longer asking to be
    /// noticed, except the one that opens a request when none has called
    /// for attention for [`REQUEST_NOTIFY_GAP_MS`]: later messages in a
    /// request never do. They are kept and shown like any other, and
    /// arrive only as changes.
    fn quiet_requests<'a>(
        &mut self,
        outputs: &'a [ChatOutput],
        now_ms: u64,
    ) -> Cow<'a, [ChatOutput]> {
        let arrivals: Vec<(usize, bool)> = outputs
            .iter()
            .enumerate()
            .filter_map(|(at, output)| Some((at, self.request_arrival(output)?)))
            .collect();
        let mut quiet = Vec::new();
        for (at, opens) in arrivals {
            let due = self
                .request_noticed_ms
                .is_none_or(|then| now_ms.saturating_sub(then) >= REQUEST_NOTIFY_GAP_MS);
            if opens && due {
                self.request_noticed_ms = Some(now_ms);
            } else {
                quiet.push(at);
            }
        }
        if quiet.is_empty() {
            return Cow::Borrowed(outputs);
        }
        let mut outputs = outputs.to_vec();
        for at in quiet {
            if let ChatOutput::Mutation(mutation) = &mut outputs[at] {
                match &mut mutation.change {
                    Change::Insert(insert) => insert.notify = false,
                    Change::UpdateBody { notify, .. } => *notify = false,
                    Change::Edit { .. } | Change::Delete { .. } | Change::Placeholder { .. } => {}
                }
            }
        }
        Cow::Owned(outputs)
    }

    /// Whether `output` asks for a request's message to be noticed, and if
    /// so whether it is the message that opens the request.
    fn request_arrival(&self, output: &ChatOutput) -> Option<bool> {
        let ChatOutput::Mutation(mutation) = output else {
            return None;
        };
        match &mutation.change {
            Change::Insert(insert)
                if insert.notify && insert.direction == engine::Direction::Inbound =>
            {
                let conversation = &insert.conversation;
                if self.store.accepted(conversation) {
                    return None;
                }
                let chat = self.store.chat_for(conversation);
                Some(chat.is_none_or(|chat| self.store.message_count(chat) == 0))
            }
            // A message completing: it opens the request when it is all
            // its chat holds.
            Change::UpdateBody { notify: true, .. } => {
                let id = *self.handles.get(&mutation.handle)?;
                let chat = self.store.message(id).ok()??.chat;
                let record = self.store.chat(chat)?;
                if !record.request() {
                    return None;
                }
                Some(
                    self.store.message_count(chat) == 1
                        && self.store.message_id_at(chat, 0) == Some(id),
                )
            }
            _ => None,
        }
    }

    /// Whether `output` asks for a test message on `EMERGENCY` to be
    /// noticed.
    fn noticed_test(&self, output: &ChatOutput) -> bool {
        let ChatOutput::Mutation(mutation) = output else {
            return false;
        };
        let (conversation, body) = match &mutation.change {
            Change::Insert(insert) if insert.notify => (Some(insert.conversation), &insert.body),
            // A message completing: its conversation is the one its
            // first fragment was kept in.
            Change::UpdateBody {
                notify: true, body, ..
            } => {
                let conversation = self
                    .handles
                    .get(&mutation.handle)
                    .and_then(|&id| self.store.message(id).ok().flatten())
                    .and_then(|record| self.conversation(record.chat.0));
                (conversation, body)
            }
            _ => return false,
        };
        conversation == Some(self.emergency)
            && umsh_text::text_message::is_test_body(body.as_bytes())
    }

    /// Tells the interface what a commit changed. The messages in
    /// `arrived` are announced as arrivals, and those in `settled` as
    /// having come out.
    fn announce(
        &self,
        committed: &Committed,
        arrived: &[MessageId],
        settled: &[MessageId],
        events: &mut dyn FnMut(NodeEvent),
    ) {
        for &id in &committed.messages {
            let Ok(Some(record)) = self.store.message(id) else {
                continue;
            };
            let (chat, message) = (record.chat.0, id.0);
            events(if arrived.contains(&id) {
                NodeEvent::Arrived { chat, message }
            } else if settled.contains(&id) {
                NodeEvent::Settled { chat, message }
            } else {
                NodeEvent::MessageChanged { chat, message }
            });
        }
        for chat in &committed.chats {
            events(NodeEvent::ChatChanged(chat.0));
        }
        self.announce_evicted(events);
    }

    /// Tells the interface of the chats the store last evicted to keep
    /// within its quota.
    fn announce_evicted(&self, events: &mut dyn FnMut(NodeEvent)) {
        for chat in self.store.evicted() {
            events(NodeEvent::ChatRemoved(chat.0));
        }
    }

    // ─── Sending ─────────────────────────────────────────────────────

    /// Carries `name` as the Sender Handle of our group messages.
    pub fn set_handle(&mut self, name: &str) {
        if let Some(facade) = &mut self.facade
            && facade.local_handle() != name
        {
            facade.set_local_handle(name);
            // Our status messages open with it.
            self.store.changed();
        }
    }

    /// Keeps `text`, in reply to `reply_to` if it is one, as the newest
    /// message of `chat`, and queues it to go. A reply whose original
    /// can no longer be named goes as a plain message. With
    /// `forward_secret`, as the composer showed it, it goes to the chat's
    /// peer under a session with forward secrecy or not at all; without,
    /// never under one.
    #[allow(
        clippy::too_many_arguments,
        reason = "public API; each is a separate input to one send"
    )]
    pub fn send(
        &mut self,
        chat: model::ChatId,
        text: &str,
        reply_to: Option<model::MessageId>,
        forward_secret: bool,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Message> {
        let conversation = self.conversation(chat)?;
        let intent = match reply_to.map(|id| self.regarding(id, &conversation)) {
            Some(Some(regarding)) => ComposeIntent::Reply {
                body: text,
                regarding,
                status: false,
            },
            Some(None) => ComposeIntent::Text {
                body: text,
                status: false,
            },
            None => ComposeIntent::typed(text),
        };
        let committed = self.compose(
            conversation,
            intent,
            None,
            forward_secret,
            now_ms,
            time,
            events,
        )?;
        let &(_, id) = committed.inserted.first()?;
        self.written
            .retain(|_, &mut written| now_ms.saturating_sub(written) <= REVISE_WINDOW_MS);
        self.written.insert(id, now_ms);
        _ = self
            .store
            .update_chat(ChatId(chat), ChatChange::Draft(None));
        let record = self.store.message(id).ok()??;
        self.message_of(&record, &conversation)
    }

    /// Keeps `reaction` as mine to `message` in `chat`, and sends it;
    /// `None` withdraws mine.
    pub fn react(
        &mut self,
        chat: model::ChatId,
        message: model::MessageId,
        reaction: Option<model::Reaction>,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let Some(conversation) = self.conversation(chat) else {
            return;
        };
        let Some(regarding) = self.regarding(message, &conversation) else {
            return;
        };
        let emote = reaction.and_then(emote);
        let body = emote.as_ref().map_or("", crate::Reaction::body);
        let intent = ComposeIntent::Reply {
            body,
            regarding,
            status: true,
        };
        let forward_secret = self.sends_secret(&conversation);
        _ = self.compose(
            conversation,
            intent,
            None,
            forward_secret,
            now_ms,
            time,
            events,
        );
    }

    /// What can still be done to my `message` in `chat`: an edit while it
    /// was written within [`REVISE_WINDOW_MS`], counted on the uptime clock
    /// for one sent since power-on and else on the wall clock, which
    /// `time` is when known; and a deletion as long as it stands.
    pub fn revisable(
        &self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
    ) -> model::Revisable {
        let Some(record) = self.revised(chat, message) else {
            return model::Revisable::default();
        };
        let recent = match (self.written.get(&record.id), record.time, time) {
            (Some(&written), _, _) => now_ms.saturating_sub(written) <= REVISE_WINDOW_MS,
            // A time ahead of the clock's is no measure of how long ago.
            (None, Some(then), Some(now)) => now
                .checked_sub(then)
                .is_some_and(|age| u64::from(age) * 1000 <= REVISE_WINDOW_MS),
            _ => false,
        };
        model::Revisable {
            edit: recent,
            delete: true,
        }
    }

    /// My message `message` in `chat`, while it stands and can be named to
    /// revise it.
    fn revised(&self, chat: model::ChatId, message: model::MessageId) -> Option<MessageRecord> {
        let record = self.store.message(MessageId(message)).ok()??;
        let stands = record.chat.0 == chat
            && record.direction == engine::Direction::Outbound
            && record.presence == engine::Presence::Present
            && !record.flags.deleted;
        (stands && self.original(&record).is_some()).then_some(record)
    }

    /// What an edit or deletion of `record` names it by: its handle while
    /// the engine knows it, else its coordinates on the wire.
    fn original(&self, record: &MessageRecord) -> Option<ComposeRef> {
        match (self.handle_of(record.id), record.wire_id) {
            (Some(handle), _) => Some(ComposeRef::Handle(handle)),
            (None, Some(message_id)) => Some(ComposeRef::Wire {
                message_id,
                epoch: record.epoch,
            }),
            (None, None) => None,
        }
    }

    /// Replaces the words of my `message` in `chat` with `text` for
    /// everyone, while it can still be edited, under a session with forward
    /// secrecy as `forward_secret` says, as [`Self::send`] does: its
    /// delivery starts over as the edit's, and it goes as the edit goes. Words that change nothing, or none at all, are no edit.
    /// Returns whether it was composed.
    #[allow(
        clippy::too_many_arguments,
        reason = "public API; each is a separate input to one edit"
    )]
    pub fn edit_message(
        &mut self,
        chat: model::ChatId,
        message: model::MessageId,
        text: &str,
        forward_secret: bool,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        if text.trim().is_empty() || !self.revisable(chat, message, now_ms, time).edit {
            return false;
        }
        let Some(conversation) = self.conversation(chat) else {
            return false;
        };
        let Some(record) = self.revised(chat, message) else {
            return false;
        };
        let unchanged = {
            let mut body = self.body.borrow_mut();
            self.store
                .body(record.id, &mut body[..])
                .ok()
                .flatten()
                .is_some_and(|body| body == text)
        };
        let Some(original) = self.original(&record).filter(|_| !unchanged) else {
            return false;
        };
        self.retrying.remove(&record.id);
        self.heard.remove(&record.id);
        self.store.changed();
        self.compose(
            conversation,
            ComposeIntent::Edit {
                original,
                body: text,
            },
            Some(record.id),
            forward_secret,
            now_ms,
            time,
            events,
        )
        .is_some()
    }

    /// Sends the edit `record` went last as again, as a new edit saying the
    /// same, under the secrecy the message goes under. Returns whether it
    /// was composed.
    fn edit_again(
        &mut self,
        record: &MessageRecord,
        conversation: ConversationKey,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        if record.flags.deleted || record.presence != engine::Presence::Present {
            return false;
        }
        let Some(original) = self.original(record) else {
            return false;
        };
        let body = {
            let mut body = self.body.borrow_mut();
            match self.store.body(record.id, &mut body[..]) {
                Ok(Some(body)) => alloc::string::String::from(body),
                _ => return false,
            }
        };
        self.heard.remove(&record.id);
        self.compose(
            conversation,
            ComposeIntent::Edit {
                original,
                body: &body,
            },
            Some(record.id),
            record.flags.forward_secret,
            now_ms,
            time,
            events,
        )
        .is_some()
    }

    /// Deletes my `message` in `chat` for everyone while it stands: its
    /// body goes, and the deletion is sent. Returns whether it was
    /// composed.
    pub fn delete_message(
        &mut self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        let Some(conversation) = self.conversation(chat) else {
            return false;
        };
        let Some(record) = self.revised(chat, message) else {
            return false;
        };
        let Some(original) = self.original(&record) else {
            return false;
        };
        self.retrying.remove(&record.id);
        self.written.remove(&record.id);
        self.store.changed();
        let forward_secret = self.sends_secret(&conversation);
        self.compose(
            conversation,
            ComposeIntent::Delete { original },
            None,
            forward_secret,
            now_ms,
            time,
            events,
        )
        .is_some()
    }

    /// Sends `message` in `chat`, which was to go under a session with
    /// forward secrecy and went unacknowledged, again without one, as the
    /// user chose to. Returns whether it is on its way.
    pub fn retry_without_secrecy(
        &mut self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        let Ok(Some(record)) = self.store.message(MessageId(message)) else {
            return false;
        };
        if record.chat.0 != chat || !record.flags.forward_secret {
            return false;
        }
        let resolve = |_| None;
        let mut batch = Batch::new(time, &resolve);
        batch.secrecy(Subject::Kept(record.id), false);
        self.rows.replace(None);
        let Ok(committed) = self.store.commit(&batch) else {
            return false;
        };
        self.announce(&committed, &[], &[], events);
        self.retry(chat, message, now_ms, time, events)
    }

    /// Sends again each fragment of `message` in `chat` that went
    /// unacknowledged, while its wire ID is still the message's in its
    /// stream, before a restart or since. Returns whether any is on its
    /// way.
    pub fn retry(
        &mut self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        let Some(conversation) = self.conversation(chat) else {
            return false;
        };
        let Ok(Some(record)) = self.store.message(MessageId(message)) else {
            return false;
        };
        let Some(message_id) = record.wire_id else {
            return false;
        };
        if record.chat.0 != chat || record.direction != engine::Direction::Outbound {
            return false;
        }
        // An edited message went last as its edit, which goes again.
        if record.flags.edited {
            return self.edit_again(&record, conversation, now_ms, time, events);
        }
        let known = self.handle_of(record.id);
        let Some(facade) = &mut self.facade else {
            return false;
        };
        // A message sent before a restart is taken back under its wire ID.
        let handle = match known {
            Some(handle) => handle,
            None => {
                let stored = self.store.checkpoint(&conversation);
                let Some(handle) = facade.adopt(
                    conversation,
                    message_id,
                    record.epoch,
                    stored.as_ref(),
                    now_ms,
                ) else {
                    return false;
                };
                self.handles.insert(handle, record.id);
                handle
            }
        };
        let mut payload = [0u8; MAX_FRAME];
        let mut queued = false;
        // An unfragmented message is archived whole; a fragmented one by
        // fragment, from the first.
        let whole = ArchiveKey {
            conversation,
            message_id,
            fragment: None,
        };
        let keys = core::iter::once(whole).chain((0..FRAGMENTS).map(|index| ArchiveKey {
            fragment: Some(index),
            ..whole
        }));
        for key in keys {
            let bit = 1u16 << key.fragment.unwrap_or(0);
            match self.store.archive(&key, &mut payload) {
                Ok(Some(frame)) if record.delivery.acked & bit == 0 => {
                    queued |= facade.retransmit(&key, handle, frame);
                }
                Ok(Some(_)) => {}
                _ if key.fragment.is_some() => break,
                _ => {}
            }
            if key.fragment.is_none() && queued {
                break;
            }
        }
        if queued {
            self.retrying.insert(record.id);
            self.store.changed();
            events(NodeEvent::MessageChanged { chat, message });
        }
        self.settle(None, now_ms, time, events);
        queued
    }

    /// Composes `intent` into `conversation`, keeps what it makes, and
    /// queues its frames: an edit of my message `revises`, whose word is
    /// then that message's. `None` when it cannot be composed or kept.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is a separate input to one compose"
    )]
    fn compose(
        &mut self,
        conversation: ConversationKey,
        intent: ComposeIntent<'_>,
        revises: Option<MessageId>,
        forward_secret: bool,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Committed> {
        // Nothing is composed before the device node has measured what a
        // frame carries; the draft stays a draft.
        let budget = self.budget(&conversation)?;
        let facade = self.facade.as_mut()?;
        self.token = self.token.wrapping_add(1);
        // The stored checkpoint carries the conversation's sequence on when
        // the engine no longer remembers it.
        let stored = self.store.checkpoint(&conversation);
        let composed = facade
            .compose_within(
                conversation,
                self.token,
                intent,
                stored.as_ref(),
                budget,
                now_ms,
            )
            .ok()?;
        let kept = {
            let (handles, revisions) = (&self.handles, &self.revisions);
            let resolve = |handle| kept_as(handles, revisions, handle);
            let mut batch = Batch::new(time, &resolve);
            batch.push_composed(&composed);
            // Kept with the message, so that it is never found without.
            if forward_secret && matches!(conversation, ConversationKey::Direct { .. }) {
                for mutation in &composed.mutations {
                    if matches!(mutation.change, Change::Insert(_)) {
                        batch.secrecy(Subject::Handle(mutation.handle), true);
                    }
                }
            }
            // My message goes as its latest edit does.
            if let Some(original) = revises
                && matches!(conversation, ConversationKey::Direct { .. })
            {
                batch.secrecy(Subject::Kept(original), forward_secret);
            }
            self.rows.replace(None);
            self.store.commit(&batch)
        };
        let Ok(committed) = kept else {
            self.reject(composed, now_ms, time, events);
            return None;
        };
        self.handles.extend(committed.inserted.iter().copied());
        if matches!(conversation, ConversationKey::Direct { .. }) {
            for mutation in &composed.mutations {
                if !self.handles.contains_key(&mutation.handle) {
                    self.unkept_secrecy.insert(mutation.handle, forward_secret);
                }
            }
        }
        if let Some(original) = revises {
            let before = self
                .handles
                .iter()
                .chain(self.revisions.iter())
                .filter(|&(_, &kept)| kept == original)
                .map(|(&handle, _)| handle);
            self.superseded.extend(before);
            for mutation in &composed.mutations {
                if matches!(mutation.change, Change::Edit { .. }) {
                    self.revisions.insert(mutation.handle, original);
                }
            }
        }
        if let Some(facade) = &mut self.facade
            && let Ok(outbound) = facade.commit(composed)
        {
            self.outbox.enqueue(outbound);
        }
        self.announce(&committed, &[], &[], events);
        Some(committed)
    }

    /// Gives up on a composed message the store could not keep. The engine
    /// is rebuilt from what the store holds, as a new session: everything
    /// on its way fails first, since no word of it will be taken.
    fn reject(
        &mut self,
        composed: umsh_text::chat::PendingBatch,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let Some(facade) = &mut self.facade else {
            return;
        };
        // Their receipts are not canceled: whatever still goes out, its
        // word is the old session's, and ignored.
        _ = self.outbox.fail_all(facade, now_ms);
        let checkpoints: Vec<_> = self
            .store
            .recent_checkpoints(RESTORED_CHECKPOINTS)
            .collect();
        self.seeds.session_id = self.seeds.session_id.wrapping_add(1).max(1);
        let Ok(drain) = facade.reject(composed, &checkpoints, self.seeds, now_ms) else {
            return;
        };
        self.commit(&drain.outputs, None, now_ms, time, events);
        self.handles.clear();
        self.revisions.clear();
        self.superseded.clear();
        self.asking.clear();
        self.unkept_secrecy.clear();
        self.retrying.clear();
        self.store.changed();
    }

    /// The next frame for the device node, or `None` while nothing may go.
    pub fn depart(
        &mut self,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Departure> {
        loop {
            let facade = self.facade.as_mut()?;
            match self.outbox.depart(facade.groups(), &self.policy)? {
                Ok(mut departure) => {
                    self.bind_secrecy(&mut departure);
                    return Some(departure);
                }
                Err(undeliverable) => {
                    undeliverable.fail(facade, now_ms);
                    self.settle(None, now_ms, time, events);
                }
            }
        }
    }

    /// Holds a frame to a peer to what was decided when its message was
    /// sent: under a session with forward secrecy, or never under one.
    fn bind_secrecy(&self, departure: &mut Departure) {
        if departure.peer().is_none() {
            return;
        }
        let Some(handle) = departure.message() else {
            return;
        };
        let decided = match self.handles.get(&handle) {
            Some(&id) => self
                .store
                .message(id)
                .ok()
                .flatten()
                .map(|record| record.flags.forward_secret),
            None => self.unkept_secrecy.get(&handle).copied(),
        };
        if let Some(decided) = decided {
            departure.require_forward_secrecy(decided);
        }
    }

    /// Takes how the device node took `departure`. Returns whether it has
    /// room for more.
    pub fn departed(
        &mut self,
        departure: Departure,
        sent: Sent,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        match self.outbox.departed(departure, sent, now_ms) {
            Departed::Sent => true,
            Departed::Failed(undeliverable) => {
                if let Some(facade) = &mut self.facade {
                    undeliverable.fail(facade, now_ms);
                }
                self.settle(None, now_ms, time, events);
                true
            }
            // Settled at the next service, by which time word of the
            // session it found missing has arrived.
            Departed::AwaitsSecrecy => true,
            Departed::Busy => false,
        }
    }

    /// Takes the word on the frames in flight: transmitted, acknowledged,
    /// or failed.
    pub fn service(&mut self, now_ms: u64, time: Option<u32>, events: &mut dyn FnMut(NodeEvent)) {
        let Some(facade) = &mut self.facade else {
            return;
        };
        // A frame that never resolves keeps its slot in the window; there
        // is nothing to do about one here.
        _ = self.outbox.service(facade, now_ms);
        self.settle_secrecy_waits();
        self.settle(None, now_ms, time, events);
    }

    /// The message the store keeps that word on `handle` is about: the
    /// message itself, or the one of mine an edit revises.
    fn kept(&self, handle: MessageHandle) -> Option<MessageId> {
        if self.superseded.contains(&handle) {
            return None;
        }
        kept_as(&self.handles, &self.revisions, handle)
    }

    /// The engine's handle for the message the store keeps as `id`.
    fn handle_of(&self, id: MessageId) -> Option<MessageHandle> {
        self.handles
            .iter()
            .find(|&(_, &kept)| kept == id)
            .map(|(&handle, _)| handle)
    }

    /// What a reply or reaction to `message` names it by: its handle while
    /// the engine knows it, else its coordinates on the wire.
    fn regarding(
        &self,
        message: model::MessageId,
        conversation: &ConversationKey,
    ) -> Option<RegardingRef> {
        let id = MessageId(message);
        if let Some(handle) = self.handle_of(id) {
            return Some(RegardingRef::Handle(handle));
        }
        let record = self.store.message(id).ok()??;
        if self.store.chat_for(conversation) != Some(record.chat) {
            return None;
        }
        let sender_hint = match record.sender {
            SenderScope::ClaimedMember(hint) => Some(hint),
            SenderScope::Peer(key) => Some(key.hint()),
            SenderScope::Local => None,
        };
        Some(RegardingRef::Wire {
            message_id: record.wire_id?,
            direction: record.direction,
            sender_hint,
            epoch: Some(record.epoch),
        })
    }

    // ─── Reads ───────────────────────────────────────────────────────

    pub fn chats(&self, chats: &mut model::Chats) {
        for record in self.store.chats().flatten() {
            if chats.is_full() {
                break;
            }
            if let Some(summary) = self.summary(&record) {
                _ = chats.push(summary);
            }
        }
    }

    pub fn chat(&self, chat: model::ChatId) -> Option<ChatSummary> {
        self.summary(&self.store.chat(ChatId(chat))?)
    }

    pub fn chat_count(&self) -> usize {
        self.store.chat_count()
    }

    pub fn chat_at(&self, index: usize) -> Option<model::ChatId> {
        self.store.chat_at(index).map(|chat| chat.0)
    }

    pub fn unread_chats(&self) -> usize {
        self.store.unread_chats()
    }

    pub fn request_count(&self) -> usize {
        self.store.request_count()
    }

    pub fn request_at(&self, index: usize) -> Option<model::ChatId> {
        self.store.request_at(index).map(|chat| chat.0)
    }

    /// Takes up the request `chat`: it is the user's like any other chat.
    pub fn accept_chat(&mut self, chat: model::ChatId, events: &mut dyn FnMut(NodeEvent)) {
        if self
            .store
            .update_chat(ChatId(chat), ChatChange::Accept)
            .is_ok()
        {
            events(NodeEvent::ChatChanged(chat));
            self.announce_evicted(events);
        }
    }

    /// Deletes the request `chat` and its messages. Its sender's next
    /// message starts a new one.
    pub fn decline_chat(&mut self, chat: model::ChatId, events: &mut dyn FnMut(NodeEvent)) {
        if !self
            .store
            .chat(ChatId(chat))
            .is_some_and(|kept| kept.request())
        {
            return;
        }
        if self
            .store
            .update_chat(ChatId(chat), ChatChange::Delete)
            .is_ok()
        {
            events(NodeEvent::ChatRemoved(chat));
        }
    }

    pub fn group_chats(&self, chats: &mut model::GroupChats) {
        let groups = self
            .store
            .chats()
            .flatten()
            .filter(|record| matches!(record.conversation, ConversationKey::GroupChat { .. }));
        for record in groups {
            if chats.push(record.id.0).is_err() {
                break;
            }
        }
    }

    pub fn message(
        &self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        time: Option<u32>,
    ) -> Option<Message> {
        if let Some(shown) = self.shown_message(chat, message) {
            return Some(shown);
        }
        let record = self.store.message(MessageId(message)).ok()??;
        if record.chat.0 != chat {
            return None;
        }
        Some(self.row_of(&record, now_ms, time)?.0)
    }

    pub fn rows(&self, chat: model::ChatId) -> usize {
        self.rows_of(chat, Rows::len)
    }

    /// Where the message of row `row` of `chat` stands among the chat's.
    fn at_row(&self, chat: model::ChatId, row: usize) -> Option<usize> {
        self.rows_of(chat, |rows| rows.first(row))
    }

    /// What `read` finds in the rows of `chat`, taken again when they may
    /// have changed.
    fn rows_of<T>(&self, chat: model::ChatId, read: impl FnOnce(&Rows) -> T) -> T {
        let changes = self.store.changes();
        let mut kept = self.rows.borrow_mut();
        let rows = match &mut *kept {
            Some(rows) if rows.chat == chat && rows.changes == changes => rows,
            Some(rows)
                if rows.chat == chat && rows.count == self.store.message_count(ChatId(chat)) =>
            {
                rows.changes = changes;
                rows
            }
            kept => {
                let count = self.store.message_count(ChatId(chat));
                kept.insert(self.take_rows(chat, count))
            }
        };
        read(rows)
    }

    fn take_rows(&self, chat: model::ChatId, count: usize) -> Rows {
        let mut rows = Rows {
            chat,
            count,
            firsts: None,
            sent: None,
            changes: self.store.changes(),
        };
        let mut pending = false;
        for at in 0..count {
            let meta = self.meta_at(chat, at);
            let follows = pending;
            pending = meta
                .as_ref()
                .is_some_and(|meta| meta.presence == engine::Presence::GapPending);
            match (&mut rows.firsts, pending && follows) {
                (None, true) => rows.firsts = Some((0..at).collect()),
                (Some(firsts), false) => firsts.push(at),
                _ => {}
            }
            if let Some(meta) = meta
                && meta.direction == engine::Direction::Outbound
            {
                rows.sent = Some(at);
            }
        }
        rows
    }

    /// What the message standing at `at` among those of `chat` shows its
    /// neighbors.
    fn meta_at(&self, chat: model::ChatId, at: usize) -> Option<MessageMeta> {
        let id = self.store.message_id_at(ChatId(chat), at)?;
        self.store.message_meta(id).ok()?
    }

    pub fn opened(&mut self, chat: model::ChatId) {
        _ = self.store.update_chat(ChatId(chat), ChatChange::Read);
    }

    /// Keeps `text` as the chat's draft; text that is only whitespace
    /// clears it.
    pub fn save_draft(&mut self, chat: model::ChatId, text: &str) {
        let draft = Some(text).filter(|text| !text.trim().is_empty());
        let unchanged = {
            let mut body = self.body.borrow_mut();
            let kept = self.store.draft(ChatId(chat), &mut body[..]).ok().flatten();
            kept == draft
        };
        if !unchanged {
            _ = self
                .store
                .update_chat(ChatId(chat), ChatChange::Draft(draft));
        }
    }

    /// The character picker's recent picks, as last kept.
    pub fn recent_picks(&self) -> RecentText {
        let mut body = self.body.borrow_mut();
        let kept = self.store.recent_picks(&mut body[..]).ok().flatten();
        kept.and_then(|kept| core::str::from_utf8(kept).ok())
            .and_then(|kept| RecentText::try_from(kept).ok())
            .unwrap_or_default()
    }

    /// Keeps `picks` as the character picker's recent picks.
    pub fn keep_recent_picks(&mut self, picks: &str) {
        let record = Some(picks.as_bytes()).filter(|p| !p.is_empty());
        _ = self.store.keep_recent_picks(record);
    }

    /// What the device node keeps here of its sessions with forward
    /// secrecy: empty when it keeps nothing, or what it kept cannot be
    /// read.
    pub fn forward_secrecy_records(&self) -> Vec<u8> {
        let mut out = vec![0; FORWARD_SECRECY_MAX];
        let kept = self
            .store
            .forward_secrecy_records(&mut out)
            .ok()
            .flatten()
            .map_or(0, <[u8]>::len);
        out.truncate(kept);
        out
    }

    /// Keeps `records` as the device node's sessions with forward secrecy.
    pub fn keep_forward_secrecy_records(&mut self, records: &[u8]) {
        let record = Some(records).filter(|r| !r.is_empty());
        _ = self.store.keep_forward_secrecy_records(record);
    }

    /// How `message` reached this device, or which repeaters carried mine,
    /// and who reacted to it: this node drawn as `mine`.
    pub fn details(
        &self,
        chat: model::ChatId,
        message: model::MessageId,
        mine: &AvatarStyle,
    ) -> Option<Details> {
        let record = self.store.message(MessageId(message)).ok()??;
        if record.chat.0 != chat {
            return None;
        }
        let mut details = Details {
            time: record.time,
            ..Details::default()
        };
        if let Some(link) = record.link {
            details.hops = link.hop_count;
            details.rssi = link.rssi_dbm;
            details.snr = link.snr_centibels;
            details.forward_secret = link.forward_secret;
            details.sender_verified = link.sender_verified;
        }
        // Mine went under forward secrecy if it went at all.
        if record.direction == engine::Direction::Outbound {
            details.forward_secret = record.flags.forward_secret;
        }
        let conversation = self.conversation(chat)?;
        let reactors: Vec<_> = self.store.reactors(MessageId(message)).collect();
        // The latest, as many as are shown.
        let skip = reactors.len().saturating_sub(model::MAX_REACTORS);
        for reactor in &reactors[skip..] {
            let shown = if reactor.mine {
                Some((None, mine.clone()))
            } else {
                self.reactor(reactor.sender, &conversation)
                    .and_then(|(name, avatar)| {
                        Some((Some(SharedText::new(self.heap, &name)?), avatar))
                    })
            };
            if let Some((name, avatar)) = shown {
                _ = details.reactors.push(model::Reactor {
                    name,
                    avatar,
                    reaction: reaction(reactor.reaction),
                });
            }
        }
        if record.direction == engine::Direction::Outbound {
            (details.repeaters, details.anonymous) = self.repeaters(record.id);
        }
        Some(details)
    }

    /// Who reacted to a message in `conversation`, as its details show
    /// them: the peer of a direct chat as the chat shows them; a group's
    /// member by the name they are known by, or else by their address.
    fn reactor(
        &self,
        sender: SenderScope,
        conversation: &ConversationKey,
    ) -> Option<(String<32>, AvatarStyle)> {
        let ConversationKey::GroupChat { group } = conversation else {
            let chat = self.store.chat_for(conversation)?;
            let record = self
                .store
                .chats()
                .flatten()
                .find(|record| record.id == chat)?;
            let (name, avatar, _) = self.face(&record)?;
            return Some((name, avatar));
        };
        let (hint, key) = match sender {
            SenderScope::Peer(key) => (key.hint(), Some(key)),
            SenderScope::ClaimedMember(hint) => (
                hint,
                self.facade
                    .as_ref()
                    .and_then(|facade| facade.member_key(group, &hint))
                    .or_else(|| self.only_peer_with(hint)),
            ),
            SenderScope::Local => return None,
        };
        let mut lettering = String::<8>::new();
        let shape = match key {
            Some(key) => {
                _ = lettering.push_str(address(&key.0).get(..4).unwrap_or_default());
                PeerShape::Circle
            }
            None => {
                _ = write!(lettering, "{hint}");
                PeerShape::Hexagon
            }
        };
        let named = key
            .and_then(|key| self.store.peer(&key).ok().flatten())
            .and_then(|kept| kept.shown_name().map(cut));
        let name = named.unwrap_or_else(|| cut(&unnamed_member(&lettering)));
        Some((name, AvatarStyle::peer(hint.0, &lettering, shape)))
    }

    pub fn member(
        &self,
        chat: model::ChatId,
        message: model::MessageId,
        now_ms: u64,
        wall: Option<u32>,
    ) -> Option<Member> {
        let record = self.store.message(MessageId(message)).ok()??;
        if record.chat.0 != chat {
            return None;
        }
        let conversation = self.conversation(chat)?;
        let (hint, key) = self.sender_key(record.sender, &conversation)?;
        let sender = self.record_sender(&record, &conversation)?;
        let mut hint_text = String::new();
        _ = write!(hint_text, "{hint}");
        let kept = key.and_then(|key| self.store.peer(&key).ok().flatten());
        Some(Member {
            sender,
            hint: hint_text,
            address: key.map(|key| address(&key.0)),
            heard: key
                .and_then(|key| self.heard_ago(&key, kept.as_ref(), now_ms, wall))
                .map(short_age)
                .unwrap_or_default(),
            saved: kept.as_ref().is_some_and(|kept| kept.saved),
            forwards: kept.as_ref().is_some_and(peers::forwards),
        })
    }

    /// The peer at the other end of the direct chat `chat`.
    pub fn chat_member(
        &self,
        chat: model::ChatId,
        now_ms: u64,
        wall: Option<u32>,
    ) -> Option<Member> {
        let record = self
            .store
            .chats()
            .flatten()
            .find(|record| record.id.0 == chat)?;
        let ConversationKey::Direct { peer } = record.conversation else {
            return None;
        };
        let (name, avatar, _) = self.face(&record)?;
        let mut member = self.member_of(&peer, now_ms, wall);
        // Called as their chat is.
        member.sender = Sender {
            name: cut(&name),
            avatar,
        };
        Some(member)
    }

    /// Deletes the direct chat `chat` and its messages. The store keeps
    /// where the conversation stood, so its peer's next message is told
    /// from what came before and starts a new chat.
    pub fn delete_chat(&mut self, chat: model::ChatId, events: &mut dyn FnMut(NodeEvent)) {
        if !matches!(
            self.conversation(chat),
            Some(ConversationKey::Direct { .. })
        ) {
            return;
        }
        if self
            .store
            .update_chat(ChatId(chat), ChatChange::Delete)
            .is_ok()
        {
            events(NodeEvent::ChatRemoved(chat));
        }
    }

    /// Removes the messages in `chat`, direct or group, keeping the chat
    /// and where its conversation stands.
    pub fn clear_chat(&mut self, chat: model::ChatId, events: &mut dyn FnMut(NodeEvent)) {
        if self
            .store
            .update_chat(ChatId(chat), ChatChange::Clear)
            .is_err()
        {
            return;
        }
        let store = &self.store;
        let kept = |id: &MessageId| matches!(store.message(*id), Ok(Some(_)));
        self.retrying.retain(kept);
        self.heard.retain(|id, _| kept(id));
        self.store.changed();
        self.rows.replace(None);
        events(NodeEvent::ChatChanged(chat));
    }

    /// The number of messages kept in `chat`.
    pub fn message_count(&self, chat: model::ChatId) -> usize {
        self.store.message_count(ChatId(chat))
    }

    /// Calls `chat` `name` here, or by its peer's or group's own name
    /// when `None`.
    pub fn rename_chat(
        &mut self,
        chat: model::ChatId,
        name: Option<&str>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        if self
            .store
            .update_chat(ChatId(chat), ChatChange::Rename(name))
            .is_ok()
        {
            events(NodeEvent::ChatChanged(chat));
        }
    }

    /// Keeps `chat`'s messages from interrupting while `muted`.
    pub fn set_muted(
        &mut self,
        chat: model::ChatId,
        muted: bool,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        if self
            .store
            .update_chat(ChatId(chat), ChatChange::Mute(muted))
            .is_ok()
        {
            events(NodeEvent::ChatChanged(chat));
        }
    }

    pub(super) fn conversation(&self, chat: model::ChatId) -> Option<ConversationKey> {
        self.store
            .chats()
            .flatten()
            .find(|record| record.id.0 == chat)
            .map(|record| record.conversation)
    }

    fn summary(&self, record: &ChatRecord) -> Option<ChatSummary> {
        let (name, avatar, kind) = self.face(record)?;
        let mut summary = ChatSummary::new(record.id.0, avatar, &name, self.heap);
        summary.kind = kind;
        summary.unread = record.unread > 0;
        summary.muted = record.muted;
        summary.last_activity = record.last_activity;
        summary.request = record.request();
        summary.forward_secret = self.sends_secret(&record.conversation);
        let last = self.store.messages(record.id, None).flatten().next();
        if let Some(last) = last.and_then(|last| self.message_of(&last, &record.conversation)) {
            summary.preview(&last);
        }
        if record.has_draft {
            let mut body = self.body.borrow_mut();
            if let Ok(Some(text)) = self.store.draft(record.id, &mut body[..]) {
                let mut draft = DraftText::new(self.heap);
                _ = draft.splice(0..0, text);
                summary.draft = EditBuffer::with_text(draft);
            }
        }
        if let Some(limit) = self.body_limit(&record.conversation) {
            summary.limit_draft(limit);
        }
        Some(summary)
    }

    /// How a chat is shown: its name, its avatar, and whom it is with.
    fn face(&self, record: &ChatRecord) -> Option<(String<32>, AvatarStyle, ChatKind)> {
        match record.conversation {
            ConversationKey::GroupChat { group } => {
                let kept = self
                    .store
                    .groups()
                    .flatten()
                    .find(|kept| kept.short_group_id == group)?;
                // A built-in group is shown by its own name, whatever was
                // kept for it.
                let name = record
                    .name
                    .as_deref()
                    .or(kept.builtin.map(BuiltinGroup::name))
                    .unwrap_or(kept.name.as_str());
                let builtin = kept.builtin.map(|builtin| match builtin {
                    BuiltinGroup::Public => avatar::BuiltinGroup::Public,
                    BuiltinGroup::Emergency => avatar::BuiltinGroup::Emergency,
                });
                let tint = [group.0[0], group.0[1], group.0[2]];
                let access = match kept.access {
                    GroupAccess::Public => model::GroupAccess::Public,
                    GroupAccess::Private => model::GroupAccess::Private,
                    GroupAccess::Clear => model::GroupAccess::Clear,
                };
                Some((
                    cut(name),
                    AvatarStyle::group(builtin, name, tint),
                    ChatKind::Group { access },
                ))
            }
            ConversationKey::Direct { peer } | ConversationKey::GroupDirect { peer, .. } => {
                let kept = self.store.peer(&peer).ok().flatten();
                let lettering = address(&peer.0);
                let lettering = lettering.get(..4).unwrap_or_default();
                // The name the chat was opened with only stands in for
                // one the node gives itself.
                let name = match kept
                    .as_ref()
                    .and_then(PeerRecord::shown_name)
                    .or(record.name.as_deref())
                {
                    Some(name) => cut(name),
                    None => cut(lettering),
                };
                let hint = peer.hint().0;
                // How far a route held by hand goes, while one is: told in
                // the direct chat, where the hold is chosen and its rival
                // offered.
                let held = matches!(record.conversation, ConversationKey::Direct { .. })
                    .then(|| self.held_hops(&peer))
                    .flatten();
                let hops = held.or_else(|| self.links.get(&peer.0).and_then(Link::hops));
                Some((
                    name,
                    AvatarStyle::peer(hint, lettering, shape(kept.as_ref())),
                    ChatKind::Peer {
                        hops,
                        manual: held.is_some(),
                    },
                ))
            }
            ConversationKey::Room { .. } => None,
        }
    }

    /// `record` as its row shows it, and for how much longer, in
    /// milliseconds, its missing parts can be asked for, when they can.
    fn row_of(
        &self,
        record: &MessageRecord,
        now_ms: u64,
        time: Option<u32>,
    ) -> Option<(Message, Option<u64>)> {
        let mut message = self.message_of(record, &self.conversation(record.chat.0)?)?;
        let mut offer = None;
        if let Some(parts) = &mut message.parts
            && !parts.coming
            && !parts.gaps.is_empty()
        {
            offer = self.offer(record, now_ms, time);
            parts.askable = offer.is_some();
        }
        Some((message, offer))
    }

    /// `record` as it is shown, apart from whether its missing parts can be
    /// asked for, which [`row_of`](Self::row_of) finds.
    fn message_of(
        &self,
        record: &MessageRecord,
        conversation: &ConversationKey,
    ) -> Option<Message> {
        let (text, card) = {
            let mut body = self.body.borrow_mut();
            let body = self.store.body(record.id, &mut body[..]).ok()??;
            let card = (record.message_type == MessageType::Basic && !record.flags.deleted)
                .then(|| self.card_in(body))
                .flatten();
            (SharedText::new(self.heap, body)?, card)
        };
        let status = (record.message_type == MessageType::Status && !record.flags.deleted)
            .then(|| self.status_name(record, conversation))
            .flatten();
        let direction = direction(record.direction);
        let group = matches!(conversation, ConversationKey::GroupChat { .. });
        let delivery = match direction {
            model::Direction::Inbound => model::Delivery::Delivered,
            model::Direction::Outbound => {
                let delivery = record.delivery;
                if self.retrying.contains(&record.id) {
                    model::Delivery::Sending
                } else if delivery.undelivered() {
                    model::Delivery::Undelivered
                } else if delivery.failed != 0 {
                    model::Delivery::Unconfirmed
                } else if acknowledged(&delivery) && delivery.flooded() {
                    model::Delivery::Flooded
                } else if acknowledged(&delivery) {
                    model::Delivery::Delivered
                } else if delivery.sent == 0 {
                    model::Delivery::Sending
                } else if !group && self.confirming(record.id) {
                    model::Delivery::Confirming
                } else {
                    model::Delivery::Sent
                }
            }
        };
        let reactions = record
            .reactions
            .iter()
            .take(model::REACTIONS)
            .map(|reacted| model::Reacted {
                reaction: reaction(reacted.reaction),
                count: u8::try_from(reacted.count).unwrap_or(u8::MAX),
                mine: reacted.mine,
                forward_secret: reacted.forward_secret,
            })
            .collect();
        let presence = presence(record.presence);
        Some(Message {
            id: record.id.0,
            direction,
            sender: self.record_sender(record, conversation),
            status,
            text,
            delivery,
            reactions,
            card,
            reply: self.reply(record, conversation),
            unknown_original: record.flags.unknown_original,
            time: record.time,
            presence,
            edited: record.flags.edited,
            deleted: record.flags.deleted,
            late: record.flags.late,
            forward_secret: record.flags.forward_secret,
            parts: match record.status {
                engine::CompletionStatus::Complete => None,
                engine::CompletionStatus::Partial {
                    finalized, gaps, ..
                } => Some(model::Parts {
                    gaps,
                    coming: !finalized || self.asking.contains(&record.id),
                    askable: false,
                }),
            },
            via: match direction {
                model::Direction::Outbound => self.via(record.id),
                model::Direction::Inbound => None,
            },
        })
    }

    /// The name a status message opens with: ours, the member's, or the
    /// peer's.
    fn status_name(
        &self,
        record: &MessageRecord,
        conversation: &ConversationKey,
    ) -> Option<SharedText> {
        let name = match record.direction {
            engine::Direction::Outbound => self
                .facade
                .as_ref()
                .map(|facade| cut::<24>(facade.local_handle()))
                .filter(|handle| !handle.is_empty())
                .unwrap_or_else(|| cut("You")),
            engine::Direction::Inbound => match self.record_sender(record, conversation) {
                Some(sender) => sender.name,
                None => {
                    let chat = self.store.chats().flatten();
                    let kept = chat.into_iter().find(|kept| kept.id == record.chat)?;
                    cut(&self.face(&kept)?.0)
                }
            },
        };
        SharedText::new(self.heap, &name)
    }

    /// What `record` shows of the message it replies to, if it is a reply:
    /// a reply whose original cannot be found says so.
    fn reply(
        &self,
        record: &MessageRecord,
        conversation: &ConversationKey,
    ) -> Option<model::Quote> {
        if record.message_type != MessageType::Basic {
            return None;
        }
        let quote = record
            .regarding
            .and_then(|regarding| self.quote(regarding, conversation));
        if quote.is_some() || (record.regarding.is_none() && !record.flags.unknown_regarding) {
            return quote;
        }
        Some(model::Quote {
            name: None,
            text: SharedText::new(self.heap, "Reply to an unknown message")?,
            unknown: true,
        })
    }

    /// What a reply quotes of `id`, in `conversation`: who sent it, and
    /// as much of what it says as one line shows.
    fn quote(&self, id: MessageId, conversation: &ConversationKey) -> Option<model::Quote> {
        let record = self.store.message(id).ok()??;
        let text = {
            let mut body = self.body.borrow_mut();
            let body = self.store.body(id, &mut body[..]).ok()??;
            SharedText::new(self.heap, record::clip(body, QUOTED_MAX))?
        };
        let name = match record.direction {
            engine::Direction::Outbound => None,
            engine::Direction::Inbound => {
                let name = match self.record_sender(&record, conversation) {
                    Some(sender) => cut::<32>(&sender.name),
                    None => {
                        let chat = self.store.chat_for(conversation)?;
                        let kept = self.store.chats().flatten().find(|kept| kept.id == chat)?;
                        self.face(&kept)?.0
                    }
                };
                Some(SharedText::new(self.heap, &name)?)
            }
        };
        Some(model::Quote {
            name,
            text,
            unknown: false,
        })
    }

    /// The hint an incoming group message names its sender by, and the
    /// key behind it when one is known.
    fn sender_key(
        &self,
        scope: SenderScope,
        conversation: &ConversationKey,
    ) -> Option<(NodeHint, Option<PublicKey>)> {
        let ConversationKey::GroupChat { group } = conversation else {
            return None;
        };
        match scope {
            SenderScope::ClaimedMember(hint) => Some((
                hint,
                self.facade
                    .as_ref()
                    .and_then(|facade| facade.member_key(group, &hint))
                    .or_else(|| self.only_peer_with(hint)),
            )),
            SenderScope::Peer(key) => Some((key.hint(), Some(key))),
            SenderScope::Local => None,
        }
    }

    /// Who sent an incoming group message, as the group shows them:
    /// by the name they gave, or else by their address.
    fn record_sender(
        &self,
        record: &MessageRecord,
        conversation: &ConversationKey,
    ) -> Option<Sender> {
        self.sender(
            record.direction,
            record.sender,
            record.sender_handle.as_deref(),
            conversation,
        )
    }

    /// Who sent a message `direction` from `scope`, giving themself
    /// `handle`, as `conversation` shows them.
    fn sender(
        &self,
        direction: engine::Direction,
        scope: SenderScope,
        handle: Option<&str>,
        conversation: &ConversationKey,
    ) -> Option<Sender> {
        if direction != engine::Direction::Inbound {
            return None;
        }
        let (hint, key) = self.sender_key(scope, conversation)?;
        let mut lettering = String::<8>::new();
        let shape = match key {
            Some(key) => {
                _ = lettering.push_str(address(&key.0).get(..4).unwrap_or_default());
                PeerShape::Circle
            }
            // Known by nothing but a hint.
            None => {
                _ = write!(lettering, "{hint}");
                PeerShape::Hexagon
            }
        };
        // What they are called here comes before what they call
        // themselves.
        let alias = key
            .and_then(|key| self.store.peer(&key).ok().flatten())
            .and_then(|kept| kept.alias);
        let mut name = String::new();
        match alias.as_deref().or(handle) {
            Some(handle) if !handle.trim().is_empty() => push_cut(&mut name, handle),
            _ => name = unnamed_member(&lettering),
        }
        Some(Sender {
            name,
            avatar: AvatarStyle::peer(hint.0, &lettering, shape),
        })
    }
}

fn direction(direction: engine::Direction) -> model::Direction {
    match direction {
        engine::Direction::Inbound => model::Direction::Inbound,
        engine::Direction::Outbound => model::Direction::Outbound,
    }
}

fn presence(presence: engine::Presence) -> Presence {
    match presence {
        engine::Presence::Present => Presence::Present,
        engine::Presence::GapPending => Presence::PendingRepair,
        engine::Presence::GapIdle => Presence::Missing,
        engine::Presence::Unavailable => Presence::Unavailable,
    }
}

/// What `reaction` goes on the air as: `None` for one the interface only
/// shows, which is never sent.
fn emote(reaction: model::Reaction) -> Option<crate::Reaction> {
    Some(match reaction {
        model::Reaction::Heart => crate::Reaction::Heart,
        model::Reaction::ThumbsUp => crate::Reaction::ThumbsUp,
        model::Reaction::ThumbsDown => crate::Reaction::ThumbsDown,
        model::Reaction::Laugh => crate::Reaction::Laugh,
        model::Reaction::Exclaim => crate::Reaction::Exclaim,
        model::Reaction::Question => crate::Reaction::Question,
        model::Reaction::Emoji(_) => return crate::Reaction::from_body(reaction.face()),
        model::Reaction::Infinity => return crate::Reaction::from_body("\u{267E}\u{FE0F}"),
        model::Reaction::Other => return None,
    })
}

fn reaction(reaction: crate::Reaction) -> model::Reaction {
    match reaction {
        crate::Reaction::Heart => model::Reaction::Heart,
        crate::Reaction::ThumbsUp => model::Reaction::ThumbsUp,
        crate::Reaction::ThumbsDown => model::Reaction::ThumbsDown,
        crate::Reaction::Laugh => model::Reaction::Laugh,
        crate::Reaction::Exclaim => model::Reaction::Exclaim,
        crate::Reaction::Question => model::Reaction::Question,
        crate::Reaction::Other(cluster) => model::Reaction::of(cluster.as_str()),
    }
}

/// What a member who gave no name is called.
fn unnamed_member(lettering: &str) -> String<24> {
    let mut name = String::new();
    _ = write!(name, "Member {lettering}");
    name
}

/// A key's address: its base58 encoding.
pub(crate) fn address(key: &[u8; 32]) -> String<44> {
    let mut address = String::new();
    for &digit in &base58::encode(key) {
        _ = address.push(char::from(digit));
    }
    address
}

fn cut<const N: usize>(text: &str) -> String<N> {
    let mut out = String::new();
    push_cut(&mut out, text);
    out
}

fn push_cut<const N: usize>(out: &mut String<N>, text: &str) {
    let room = N - out.len();
    _ = out.push_str(umsh_grapheme::cut(text, room));
}
