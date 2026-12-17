//! The suite every [`ChatStore`] back end passes.
//!
//! It drives the real text engine, and a second engine as the peer, so
//! every batch it commits is one the engine produced. A back end supplies
//! a [`Harness`]—how to make an empty store, arm a power cut, and mount
//! again—and runs [`run`], or each check on its own.
//!
//! The power-cut check cuts power after each step of the commit order and
//! holds what survives to the safety table on [`CommitStep`].

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use umsh_core::{NodeHint, PublicKey, RepeaterHint, ShortGroupId};
use umsh_text::engine::sequence::MessageHandle;
use umsh_text::engine::{
    ArchiveKey, CompletionStatus, ComposeIntent, ComposeRef, DeliveryState, Direction, Engine,
    EngineConfig, MessageMutation, MutationKind, Output, Presence, RegardingRef, StreamCheckpoint,
};
use umsh_text::gaps::Piece;
use umsh_text::validate::{DeliveryPath, DirectAndGroupProfile, Envelope};
use umsh_text::{ConversationKey, SenderScope};

use crate::batch::{Batch, CommitStep, Committed, Subject};
use crate::ids::{ChatId, MessageId, PeerId};
use crate::reaction::{Cluster, Reacted, Reaction};
use crate::record::{
    ChatChange, ChatRecord, GroupAccess, GroupChange, GroupRecord, LinkInfo, MessageMeta,
    MessageRecord, PeerChange, PeerFilter, PeerRecord, ReactorRecord, StoreError, Usage, WireAlias,
};
use crate::store::ChatStore;

/// How the suite reaches a back end.
pub trait Harness {
    type Store: ChatStore;

    /// A new, empty store.
    fn fresh(&mut self) -> Self::Store;

    /// Lose power once `store`'s next commit has finished `step`: nothing
    /// after it reaches storage.
    fn cut_power_after(&mut self, store: &mut Self::Store, step: CommitStep);

    /// Restore power and mount again from what reached storage.
    fn power_on(&mut self, store: &mut Self::Store);
}

/// Every check.
pub fn run<H: Harness>(harness: &mut H) {
    transcript(harness);
    paging(harness);
    positions(harness);
    delivery(harness);
    interruption(harness);
    wire_aliases(harness);
    reactions(harness);
    reactions_heard_late(harness);
    edits_and_deletes(harness);
    gaps(harness);
    lost_messages(harness);
    chats(harness);
    clear(harness);
    peers(harness);
    groups(harness);
    buffers(harness);
    remount(harness);
    power_cuts(harness);
    device_lists(harness);
    recent_picks(harness);
    forward_secrecy_records(harness);
    erase(harness);
}

// ─── The rig ─────────────────────────────────────────────────────────────

/// This node's key.
pub const LOCAL: PublicKey = PublicKey([0xA5; 32]);
/// The peer's key.
pub const PEER: PublicKey = PublicKey([0x3C; 32]);
/// A group both are on.
pub const GROUP: ShortGroupId = ShortGroupId([0x7E; 16]);

type TextEngine = Engine<DirectAndGroupProfile, 4, 24>;

pub(crate) fn direct() -> ConversationKey {
    ConversationKey::Direct { peer: PEER }
}

pub(crate) fn group() -> ConversationKey {
    ConversationKey::GroupChat { group: GROUP }
}

/// What one drain of this node's engine committed.
struct Drained {
    result: Result<Committed, StoreError>,
    /// The wire ID of the outbound message the batch inserted, if it did.
    wire: Option<u8>,
    transmissions: Vec<u32>,
}

/// This node's engine and a peer's, and the map from this node's engine
/// handles to the store's IDs that a session keeps.
pub(crate) struct Rig {
    engine: Box<TextEngine>,
    peer: Box<TextEngine>,
    handles: BTreeMap<MessageHandle, MessageId>,
    now_ms: u64,
    time: u32,
    token: u32,
}

impl Rig {
    pub(crate) fn new() -> Self {
        Self {
            engine: Box::new(Engine::new(
                DirectAndGroupProfile,
                LOCAL,
                EngineConfig::default(),
                7,
            )),
            peer: Box::new(Engine::new(
                DirectAndGroupProfile,
                PEER,
                EngineConfig::default(),
                9,
            )),
            handles: BTreeMap::new(),
            now_ms: 1_000,
            time: 1_700_000_000,
            token: 0,
        }
    }

    fn tick(&mut self) {
        self.now_ms += 1_000;
        self.time += 1;
        self.token += 1;
    }

    /// A reboot: a new engine, restored from the store's checkpoints, and
    /// a new engine lifetime's handles.
    fn reboot<S: ChatStore>(&mut self, store: &S) {
        *self.engine = Engine::new(DirectAndGroupProfile, LOCAL, EngineConfig::default(), 11);
        let checkpoints: Vec<StreamCheckpoint> = store.recent_checkpoints(32).collect();
        self.engine.restore(&checkpoints, self.now_ms);
        self.handles.clear();
    }

    /// Drain this node's engine into one batch and commit it.
    fn drain<S: ChatStore>(&mut self, store: &mut S, link: Option<LinkInfo>) -> Drained {
        self.drain_marking(store, link, None)
    }

    /// [`Self::drain`], taking that `secret` goes under a session with
    /// forward secrecy, as the chat layer marks one composed under it.
    fn drain_marking<S: ChatStore>(
        &mut self,
        store: &mut S,
        link: Option<LinkInfo>,
        secret: Option<MessageHandle>,
    ) -> Drained {
        let handles = &self.handles;
        let resolve = |handle: MessageHandle| handles.get(&handle).copied();
        let mut batch = Batch::new(Some(self.time), &resolve);
        let mut wire = None;
        let mut transmissions = Vec::new();
        while let Some(output) = self.engine.poll_output() {
            match &output {
                Output::Transmit(transmission) => transmissions.push(transmission.transmission_id),
                Output::StoreMessage(MessageMutation {
                    kind:
                        MutationKind::Insert {
                            direction: Direction::Outbound,
                            wire_id,
                            ..
                        },
                    ..
                }) => wire = wire.or(*wire_id),
                _ => {}
            }
            let engine = &self.engine;
            batch.push(&output, |body| engine.body(body), link);
        }
        if let Some(handle) = secret {
            batch.secrecy(Subject::Handle(handle), true);
        }
        let result = store.commit(&batch);
        drop(batch);
        if let Ok(committed) = &result {
            self.handles.extend(committed.inserted.iter().copied());
        }
        Drained {
            result,
            wire,
            transmissions,
        }
    }

    /// Compose on this node and commit it.
    fn send<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        intent: ComposeIntent<'_>,
    ) -> (MessageHandle, Drained) {
        self.tick();
        let handle = self
            .engine
            .compose(conversation, self.token, intent, self.now_ms)
            .expect("the engine composes it");
        (handle, self.drain(store, None))
    }

    /// Compose on this node under a session with forward secrecy, and
    /// commit it.
    fn send_secret<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        intent: ComposeIntent<'_>,
    ) -> (MessageHandle, Drained) {
        self.tick();
        let handle = self
            .engine
            .compose(conversation, self.token, intent, self.now_ms)
            .expect("the engine composes it");
        (handle, self.drain_marking(store, None, Some(handle)))
    }

    /// The committed transmissions went out and were acknowledged.
    fn acknowledge<S: ChatStore>(&mut self, store: &mut S, drained: &Drained) {
        for &id in &drained.transmissions {
            self.engine
                .transmit_update(id, DeliveryState::Acked, self.now_ms);
        }
        self.drain(store, None)
            .result
            .expect("the acknowledgments commit");
    }

    /// Say `text` in `conversation`, and return the message it became, or
    /// `None` if the store could not keep it or its acknowledgment.
    #[cfg(all(test, feature = "flash"))]
    pub(crate) fn try_say<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        text: &str,
    ) -> Option<MessageId> {
        let (handle, drained) = self.send(
            store,
            conversation,
            ComposeIntent::Text {
                body: text,
                status: false,
            },
        );
        let id = drained.result.as_ref().ok()?.id_of(handle)?;
        for &transmission in &drained.transmissions {
            self.engine
                .transmit_update(transmission, DeliveryState::Acked, self.now_ms);
        }
        self.drain(store, None).result.ok()?;
        Some(id)
    }

    /// Say `text` in `conversation`, and return the message it became.
    pub(crate) fn say<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        text: &str,
    ) -> (MessageHandle, MessageId) {
        let (handle, drained) = self.send(
            store,
            conversation,
            ComposeIntent::Text {
                body: text,
                status: false,
            },
        );
        let id = drained
            .result
            .as_ref()
            .expect("the message commits")
            .id_of(handle)
            .expect("it was inserted");
        self.acknowledge(store, &drained);
        (handle, id)
    }

    /// What the radio said of each frame [`hear`](Self::hear) delivers.
    const HEARD: LinkInfo = LinkInfo {
        rssi_dbm: Some(-91),
        snr_centibels: Some(55),
        hop_count: Some(1),
        authenticated: true,
        sender_verified: true,
        forward_secret: false,
    };

    /// The peer composes `intent` in `conversation` and this node hears
    /// it. Returns the peer's handle and what this node committed.
    fn hear<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        intent: ComposeIntent<'_>,
    ) -> (MessageHandle, Committed) {
        self.hear_parts(store, conversation, intent, |_| true)
    }

    /// [`hear`](Self::hear), with only the parts `heard` names arriving.
    fn hear_parts<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        intent: ComposeIntent<'_>,
        heard: impl Fn(usize) -> bool,
    ) -> (MessageHandle, Committed) {
        self.tick();
        let (theirs, envelope) = match conversation {
            ConversationKey::GroupChat { group } => (
                ConversationKey::GroupChat { group },
                Envelope {
                    path: DeliveryPath::Multicast,
                    conversation,
                    sender: SenderScope::ClaimedMember(NodeHint([PEER.0[0], PEER.0[1], PEER.0[2]])),
                },
            ),
            _ => (
                ConversationKey::Direct { peer: LOCAL },
                Envelope {
                    path: DeliveryPath::Unicast,
                    conversation,
                    sender: SenderScope::Peer(PEER),
                },
            ),
        };
        let handle = self
            .peer
            .compose(theirs, self.token, intent, self.now_ms)
            .expect("the peer composes it");
        let mut payloads = Vec::new();
        let mut sent = Vec::new();
        while let Some(output) = self.peer.poll_output() {
            if let Output::Transmit(transmission) = output {
                sent.push(transmission.transmission_id);
                payloads.push(transmission.payload.to_vec());
            }
        }
        for id in sent {
            self.peer
                .transmit_update(id, DeliveryState::Acked, self.now_ms);
        }
        while self.peer.poll_output().is_some() {}
        for (_, payload) in payloads.iter().enumerate().filter(|(i, _)| heard(*i)) {
            self.engine
                .receive(&envelope, Some(PEER), payload, self.now_ms)
                .expect("this node takes it");
        }
        let committed = self
            .drain(store, Some(Self::HEARD))
            .result
            .expect("what was heard commits");
        (handle, committed)
    }

    /// A single-frame message the peer sends in a direct chat that is not
    /// heard here. Returns its payload, to be heard later.
    pub(crate) fn miss(&mut self, intent: ComposeIntent<'_>) -> Vec<u8> {
        self.tick();
        self.peer
            .compose(
                ConversationKey::Direct { peer: LOCAL },
                self.token,
                intent,
                self.now_ms,
            )
            .expect("the peer composes it");
        let mut payloads = Vec::new();
        let mut sent = Vec::new();
        while let Some(output) = self.peer.poll_output() {
            if let Output::Transmit(transmission) = output {
                sent.push(transmission.transmission_id);
                payloads.push(transmission.payload.to_vec());
            }
        }
        for id in sent {
            self.peer
                .transmit_update(id, DeliveryState::Acked, self.now_ms);
        }
        while self.peer.poll_output().is_some() {}
        let [payload] = <[Vec<u8>; 1]>::try_from(payloads).expect("one frame");
        payload
    }

    /// A frame from the peer, as `payload` spells it, heard in a direct
    /// chat. Returns what this node committed.
    pub(crate) fn hear_payload<S: ChatStore>(
        &mut self,
        store: &mut S,
        payload: &[u8],
    ) -> Committed {
        self.tick();
        let envelope = Envelope {
            path: DeliveryPath::Unicast,
            conversation: direct(),
            sender: SenderScope::Peer(PEER),
        };
        self.engine
            .receive(&envelope, Some(PEER), payload, self.now_ms)
            .expect("this node takes it");
        self.drain(store, Some(Self::HEARD))
            .result
            .expect("what was heard commits")
    }

    pub(crate) fn hear_text<S: ChatStore>(
        &mut self,
        store: &mut S,
        conversation: ConversationKey,
        text: &str,
    ) -> (MessageHandle, MessageHandle, MessageId) {
        let (theirs, committed) = self.hear(
            store,
            conversation,
            ComposeIntent::Text {
                body: text,
                status: false,
            },
        );
        let (ours, id) = committed.inserted[0];
        (theirs, ours, id)
    }
}

// ─── Readers ─────────────────────────────────────────────────────────────

fn body<S: ChatStore>(store: &S, id: MessageId) -> String {
    let mut buf = [0u8; crate::record::BODY_MAX];
    store
        .body(id, &mut buf)
        .expect("the body reads")
        .expect("the message is kept")
        .into()
}

fn bodies<S: ChatStore>(store: &S, chat: ChatId) -> Vec<String> {
    store
        .messages(chat, None)
        .map(|record| body(store, record.expect("the record reads").id))
        .collect()
}

pub(crate) fn record<S: ChatStore>(store: &S, id: MessageId) -> MessageRecord {
    store
        .message(id)
        .expect("the record reads")
        .expect("the message is kept")
}

pub(crate) fn archived<S: ChatStore>(
    store: &S,
    conversation: ConversationKey,
    wire: u8,
) -> Option<Vec<u8>> {
    let mut buf = [0u8; umsh_text::engine::MAX_FRAME];
    let key = ArchiveKey {
        conversation,
        message_id: wire,
        fragment: None,
    };
    store
        .archive(&key, &mut buf)
        .expect("the archive reads")
        .map(<[u8]>::to_vec)
}

/// Everything a store shows, for comparing across a remount.
#[derive(Debug, PartialEq)]
struct Snapshot {
    chats: Vec<ChatRecord>,
    messages: Vec<(MessageRecord, String)>,
    drafts: Vec<Option<String>>,
    peers: Vec<PeerRecord>,
    heard: Vec<PeerRecord>,
    groups: Vec<GroupRecord>,
    checkpoints: Vec<StreamCheckpoint>,
    usage: Usage,
}

fn snapshot<S: ChatStore>(store: &S) -> Snapshot {
    let chats: Vec<ChatRecord> = store.chats().map(Result::unwrap).collect();
    let mut messages = Vec::new();
    let mut drafts = Vec::new();
    for chat in &chats {
        for record in store.messages(chat.id, None) {
            let record = record.unwrap();
            let text = body(store, record.id);
            messages.push((record, text));
        }
        let mut buf = [0u8; crate::record::BODY_MAX];
        drafts.push(store.draft(chat.id, &mut buf).unwrap().map(String::from));
    }
    Snapshot {
        chats,
        messages,
        drafts,
        peers: store.peers(PeerFilter::All).map(Result::unwrap).collect(),
        heard: store.peers(PeerFilter::Heard).map(Result::unwrap).collect(),
        groups: store.groups().map(Result::unwrap).collect(),
        checkpoints: store.recent_checkpoints(usize::MAX).collect(),
        usage: store.usage(),
    }
}

// ─── The checks ──────────────────────────────────────────────────────────

/// Messages go into their chat, newest first, as they were said and
/// heard.
pub fn transcript<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (_, one) = rig.say(&mut store, direct(), "one");
    let (_, _, two) = rig.hear_text(&mut store, direct(), "two");
    let (_, three) = rig.say(&mut store, direct(), "three");
    assert!(one < two && two < three, "identifiers count up");

    let chat = store.chat_for(&direct()).expect("the chat was made");
    assert_eq!(bodies(&store, chat), ["three", "two", "one"]);
    let heard = record(&store, two);
    assert_eq!(heard.chat, chat);
    assert_eq!(heard.direction, Direction::Inbound);
    assert_eq!(heard.sender, SenderScope::Peer(PEER));
    assert_eq!(heard.link, Some(Rig::HEARD), "what the radio said is kept");
    assert_eq!(heard.time, Some(rig.time - 1));
    assert_eq!(record(&store, one).direction, Direction::Outbound);

    let listed = store.chats().next().unwrap().unwrap();
    assert_eq!(listed.id, chat);
    assert_eq!(listed.unread, 1, "what was heard asked to be noticed");
    store.update_chat(chat, ChatChange::Read).unwrap();
    assert_eq!(store.chats().next().unwrap().unwrap().unread, 0);
}

/// A chat pages back from any message, lazily.
pub fn paging<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let ids: Vec<MessageId> = (0..10)
        .map(|n| rig.say(&mut store, direct(), &alloc::format!("m{n}")).1)
        .collect();
    let chat = store.chat_for(&direct()).unwrap();
    let page: Vec<MessageId> = store
        .messages(chat, Some(ids[6]))
        .take(3)
        .map(|record| record.unwrap().id)
        .collect();
    assert_eq!(page, [ids[5], ids[4], ids[3]]);
    assert_eq!(store.messages(chat, Some(ids[0])).count(), 0);
    assert_eq!(store.messages(ChatId(u32::MAX), None).count(), 0);
}

/// A chat's messages stand at positions, oldest first, as it pages them;
/// what a message's neighbors read of it is what its record says.
pub fn positions<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (handle, deleted) = rig.say(&mut store, direct(), "gone soon");
    for n in 0..4 {
        rig.say(&mut store, direct(), &alloc::format!("m{n}"));
        rig.hear_text(&mut store, direct(), &alloc::format!("r{n}"));
        rig.hear_text(&mut store, group(), &alloc::format!("g{n}"));
    }
    rig.send(
        &mut store,
        direct(),
        ComposeIntent::Delete {
            original: ComposeRef::Handle(handle),
        },
    );
    for conversation in [direct(), group()] {
        let chat = store.chat_for(&conversation).unwrap();
        let mut paged: Vec<MessageId> = store
            .messages(chat, None)
            .map(|record| record.unwrap().id)
            .collect();
        paged.reverse();
        assert_eq!(store.message_count(chat), paged.len());
        let placed: Vec<MessageId> = (0..store.message_count(chat))
            .map(|index| store.message_id_at(chat, index).unwrap())
            .collect();
        assert_eq!(placed, paged);
        assert_eq!(store.message_id_at(chat, paged.len()), None);
        for id in paged {
            let record = record(&store, id);
            let meta = store.message_meta(id).unwrap().unwrap();
            assert_eq!(
                meta,
                MessageMeta {
                    chat: record.chat,
                    direction: record.direction,
                    message_type: record.message_type,
                    sender: record.sender,
                    sender_handle: record.sender_handle,
                    presence: record.presence,
                    flags: record.flags,
                    delivery: record.delivery,
                    time: record.time,
                }
            );
        }
    }
    assert!(store.message_meta(deleted).unwrap().unwrap().flags.deleted);
    assert_eq!(store.message_count(ChatId(u32::MAX)), 0);
    assert_eq!(store.message_id_at(ChatId(u32::MAX), 0), None);
    assert_eq!(store.message_meta(MessageId(u32::MAX)).unwrap(), None);
}

/// Word on a transmission reaches its message.
pub fn delivery<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (handle, id) = rig.say(&mut store, direct(), "hello");
    assert_eq!(
        record(&store, id).delivery.state(None),
        Some(DeliveryState::Acked)
    );
    assert!(!record(&store, id).delivery.flooded());

    // An acknowledgment that answered the flood after a miss on the route
    // is kept as such.
    let resolve = |asked| (asked == handle).then_some(id);
    let mut batch = Batch::new(None, &resolve);
    batch.push_chat(
        &umsh_text::chat::ChatOutput::Delivery(umsh_text::chat::Delivery {
            handle,
            fragment: None,
            fragments: 1,
            state: DeliveryState::Acked,
            via_flood: true,
        }),
        None,
    );
    store.commit(&batch).unwrap();
    harness.power_on(&mut store);
    assert!(record(&store, id).delivery.flooded());

    // Whether it went under forward secrecy is kept, and kept again.
    let secrecy = |store: &mut H::Store, forward_secret| {
        let resolve = |_| None;
        let mut batch = Batch::new(None, &resolve);
        batch.secrecy(Subject::Kept(id), forward_secret);
        store.commit(&batch).unwrap()
    };
    assert!(!record(&store, id).flags.forward_secret);
    assert_eq!(secrecy(&mut store, true).messages, [id]);
    assert!(secrecy(&mut store, true).messages.is_empty(), "unchanged");
    harness.power_on(&mut store);
    assert!(record(&store, id).flags.forward_secret);
    secrecy(&mut store, false);
    assert!(!record(&store, id).flags.forward_secret);
}

/// A new session fails what the last one left awaited: a direct message
/// sent but unacknowledged, and, undelivered, messages never sent. A
/// group message once sent, and a direct one acknowledged, are settled.
/// What was missing from either kind of chat is lost.
pub fn interruption<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let mut lose = |store: &mut H::Store, conversation| {
        let text = |body| ComposeIntent::Text {
            body,
            status: false,
        };
        rig.hear(store, conversation, text("before"));
        rig.hear_parts(store, conversation, text("lost"), |_| false);
        let (_, after) = rig.hear(store, conversation, text("after"));
        let [(_, gap), (_, after)] = after.inserted[..] else {
            panic!("a slot for the one missing, and the one after it");
        };
        (gap, after)
    };
    let (pending, after) = lose(&mut store, direct());
    let (idle, _) = lose(&mut store, group());
    let presence = |store: &H::Store, id| record(store, id).presence;
    assert_eq!(presence(&store, pending), Presence::GapPending);
    assert_eq!(presence(&store, idle), Presence::GapIdle);

    let (_, delivered) = rig.say(&mut store, direct(), "delivered");
    let mut sent = |store: &mut H::Store, conversation, text| {
        let (handle, drained) = rig.send(
            store,
            conversation,
            ComposeIntent::Text {
                body: text,
                status: false,
            },
        );
        let id = drained.result.as_ref().unwrap().id_of(handle).unwrap();
        for &transmission in &drained.transmissions {
            rig.engine
                .transmit_update(transmission, DeliveryState::Sent, rig.now_ms);
        }
        rig.drain(store, None).result.unwrap();
        id
    };
    let awaiting = sent(&mut store, direct(), "awaiting");
    let broadcast = sent(&mut store, group(), "broadcast");
    let (handle, drained) = rig.send(
        &mut store,
        direct(),
        ComposeIntent::Text {
            body: "unsent",
            status: false,
        },
    );
    let unsent = drained.result.unwrap().id_of(handle).unwrap();

    store.interrupt().unwrap();
    harness.power_on(&mut store);
    let state = |id| record(&store, id).delivery.state(None);
    assert_eq!(state(delivered), Some(DeliveryState::Acked));
    assert_eq!(state(awaiting), Some(DeliveryState::Failed));
    assert_eq!(state(broadcast), Some(DeliveryState::Sent));
    assert_eq!(state(unsent), Some(DeliveryState::Undelivered));
    assert_eq!(presence(&store, pending), Presence::Unavailable);
    assert_eq!(presence(&store, idle), Presence::Unavailable);
    assert_eq!(presence(&store, after), Presence::Present);
}

/// An epoch distinguishes successive uses of the same wire ID. An
/// unqualified reference and the resend archive follow the newest use.
pub fn wire_aliases<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (_, first) = rig.say(&mut store, direct(), "first");
    let alias = record(&store, first).alias(direct()).unwrap();
    assert_eq!(store.resolve_wire(&alias), Some(first));
    assert_eq!(
        store.resolve_wire(&WireAlias {
            epoch: Some(alias.epoch.unwrap().wrapping_add(1)),
            ..alias
        }),
        None,
        "another epoch's message is another message"
    );

    // Around the 8-bit wire ID space and back to the first one's.
    let mut last = first;
    while record(&store, last).wire_id != Some(alias.wire_id) || last == first {
        last = rig.say(&mut store, direct(), "again").1;
    }
    let latest = record(&store, last).alias(direct()).unwrap();
    assert_eq!(latest.epoch, Some(alias.epoch.unwrap().wrapping_add(1)));
    assert_eq!(store.resolve_wire(&alias), Some(first));
    assert_eq!(store.resolve_wire(&latest), Some(last));
    assert_eq!(
        store.resolve_wire(&WireAlias {
            epoch: None,
            ..alias
        }),
        Some(last)
    );
    let payload = archived(&store, direct(), alias.wire_id).unwrap();
    assert!(
        payload.windows(5).any(|window| window == b"again"),
        "the archive holds what was sent last under the ID"
    );
}

/// Reactions fold into the message they are about: the latest from each
/// sender, counted on reading.
pub fn reactions<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (_, mine) = rig.say(&mut store, direct(), "lunch?");
    let wire = record(&store, mine).wire_id.unwrap();

    let about_mine = |body| ComposeIntent::Reply {
        body,
        regarding: RegardingRef::Wire {
            message_id: wire,
            direction: Direction::Inbound,
            sender_hint: None,
            epoch: None,
        },
        status: true,
    };
    rig.hear(&mut store, direct(), about_mine("<3"));
    let (_, heard_handle, heard) = rig.hear_text(&mut store, direct(), "sure");
    rig.send(
        &mut store,
        direct(),
        ComposeIntent::Reply {
            body: "+1",
            regarding: RegardingRef::Handle(heard_handle),
            status: true,
        },
    );

    let chat = store.chat_for(&direct()).unwrap();
    assert_eq!(
        store.messages(chat, None).count(),
        2,
        "reactions are not messages"
    );
    assert_eq!(
        record(&store, mine).reactions.as_slice(),
        [Reacted {
            reaction: Reaction::Heart,
            count: 1,
            mine: false,
            forward_secret: false
        }]
    );
    assert_eq!(
        record(&store, heard).reactions.as_slice(),
        [Reacted {
            reaction: Reaction::ThumbsUp,
            count: 1,
            mine: true,
            forward_secret: false
        }]
    );
    // Each is kept with who sent it.
    let theirs: Vec<ReactorRecord> = store.reactors(mine).collect();
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].reaction, Reaction::Heart);
    assert!(!theirs[0].mine);
    assert!(matches!(theirs[0].sender, SenderScope::Peer(_)));
    let ours: Vec<ReactorRecord> = store.reactors(heard).collect();
    assert_eq!(ours.len(), 1);
    assert_eq!(ours[0].reaction, Reaction::ThumbsUp);
    assert!(ours[0].mine);

    // Mine says whether it went under a session with forward secrecy,
    // across a restart, until a later one of mine replaces it.
    let my_reaction = |body| ComposeIntent::Reply {
        body,
        regarding: RegardingRef::Handle(heard_handle),
        status: true,
    };
    rig.send_secret(&mut store, direct(), my_reaction("<3"));
    harness.power_on(&mut store);
    assert_eq!(
        record(&store, heard).reactions.as_slice(),
        [Reacted {
            reaction: Reaction::Heart,
            count: 1,
            mine: true,
            forward_secret: true
        }]
    );
    rig.send(&mut store, direct(), my_reaction("+1"));
    assert!(!record(&store, heard).reactions[0].forward_secret);

    // The latest from a sender replaces their earlier one, and an empty
    // one withdraws it.
    rig.hear(&mut store, direct(), about_mine("lol"));
    assert_eq!(record(&store, mine).reactions[0].reaction, Reaction::Laugh);
    assert_eq!(store.reactors(mine).count(), 1);
    // Any other emoji is kept as itself.
    rig.hear(&mut store, direct(), about_mine("\u{1f525}"));
    harness.power_on(&mut store);
    assert_eq!(
        record(&store, mine).reactions[0].reaction,
        Reaction::Other(Cluster::new("\u{1f525}").unwrap())
    );
    // A word counts as its first letter.
    rig.hear(&mut store, direct(), about_mine("okay"));
    assert_eq!(
        record(&store, mine).reactions[0].reaction,
        Reaction::Other(Cluster::new("o").unwrap())
    );
    // A reaction this node cannot render, here a cluster too long to keep,
    // still supersedes the sender's earlier one.
    rig.hear(
        &mut store,
        direct(),
        about_mine(
            "\u{1f468}\u{1f3fb}\u{200d}\u{1f469}\u{1f3fb}\u{200d}\u{1f467}\u{1f3fb}\u{200d}\u{1f466}\u{1f3fb}",
        ),
    );
    assert!(record(&store, mine).reactions.is_empty());
    rig.hear(&mut store, direct(), about_mine(""));
    assert!(record(&store, mine).reactions.is_empty());
    assert_eq!(store.reactors(mine).count(), 0);
}

/// The peer's reaction about a message by wire ID, naming it as theirs or
/// mine as the peer sees it.
pub(crate) fn peers_reaction(wire: u8, direction: Direction) -> ComposeIntent<'static> {
    ComposeIntent::Reply {
        body: "<3",
        regarding: RegardingRef::Wire {
            message_id: wire,
            direction,
            sender_hint: None,
            epoch: None,
        },
        status: true,
    }
}

/// A reaction that was missing, and came once asked for again, folds in as
/// any other does, and the slot held for it goes. It is older than what
/// came while it was missing.
pub fn reactions_heard_late<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (_, mine) = rig.say(&mut store, direct(), "lunch?");
    let wire = record(&store, mine).wire_id.unwrap();
    let chat = store.chat_for(&direct()).unwrap();
    let about = |message_id, body| ComposeIntent::Reply {
        body,
        regarding: RegardingRef::Wire {
            message_id,
            direction: Direction::Inbound,
            sender_hint: None,
            epoch: None,
        },
        status: true,
    };
    let shown = |store: &H::Store| -> Vec<Reaction> {
        let reactions = record(store, mine).reactions;
        reactions.iter().map(|reacted| reacted.reaction).collect()
    };
    rig.hear_text(&mut store, direct(), "hm");

    let lost = rig.miss(about(wire, "<3"));
    rig.hear_text(&mut store, direct(), "noon?");
    let held = store.messages(chat, None).count();
    assert!(shown(&store).is_empty());
    let committed = rig.hear_payload(&mut store, &lost);
    assert_eq!(shown(&store), [Reaction::Heart]);
    assert_eq!(store.messages(chat, None).count(), held - 1);
    assert_eq!(committed.messages.len(), 2, "the slot gone and the target");

    // Missing while a later one came, it is already superseded.
    let lost = rig.miss(about(wire, "+1"));
    rig.hear(&mut store, direct(), about(wire, "lol"));
    rig.hear_payload(&mut store, &lost);
    assert_eq!(shown(&store), [Reaction::Laugh]);
    assert_eq!(store.messages(chat, None).count(), held - 1);

    // So is one taken back before it came.
    let lost = rig.miss(about(wire, "+1"));
    rig.hear(&mut store, direct(), about(wire, ""));
    rig.hear_payload(&mut store, &lost);
    assert!(shown(&store).is_empty());
    assert_eq!(store.messages(chat, None).count(), held - 1);

    // About a message not held, only its slot goes.
    let lost = rig.miss(about(wire.wrapping_add(100), "<3"));
    rig.hear_text(&mut store, direct(), "one, then");
    let with_slot = store.messages(chat, None).count();
    rig.hear_payload(&mut store, &lost);
    assert_eq!(store.messages(chat, None).count(), with_slot - 1);
    harness.power_on(&mut store);
    assert_eq!(store.messages(chat, None).count(), with_slot - 1);
}

/// Two parties number their messages apart, so an ID in a direct chat is
/// usually both of theirs: a reaction lands on the one whose it says it is.
pub fn reactions_name_whose_message<H: Harness>(harness: &mut H) {
    for reboot in [false, true] {
        let mut store = harness.fresh();
        let mut rig = Rig::new();
        let (_, question) = rig.say(&mut store, direct(), "lunch?");
        let wire = record(&store, question).wire_id.unwrap();
        if reboot {
            rig.reboot(&store);
        }
        let (_, _, answer) = rig.hear_text(&mut store, direct(), "sure");
        assert_eq!(record(&store, answer).wire_id, Some(wire));

        // To the peer, my question is inbound.
        rig.hear(
            &mut store,
            direct(),
            peers_reaction(wire, Direction::Inbound),
        );
        assert_eq!(record(&store, question).reactions.len(), 1, "{reboot}");
        assert!(record(&store, answer).reactions.is_empty(), "{reboot}");

        // Withdrawing it there leaves room to see the other.
        rig.hear(
            &mut store,
            direct(),
            ComposeIntent::Reply {
                body: "",
                regarding: RegardingRef::Wire {
                    message_id: wire,
                    direction: Direction::Inbound,
                    sender_hint: None,
                    epoch: None,
                },
                status: true,
            },
        );
        assert!(record(&store, question).reactions.is_empty(), "{reboot}");

        // And their own answer is outbound.
        rig.hear(
            &mut store,
            direct(),
            peers_reaction(wire, Direction::Outbound),
        );
        assert!(record(&store, question).reactions.is_empty(), "{reboot}");
        assert_eq!(record(&store, answer).reactions.len(), 1, "{reboot}");
    }
}

/// A sender that predates the two-octet form names its own messages in the
/// form that means mine, which it can only mean when I sent no such message.
pub fn old_senders_reactions_to_their_own<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    // Far enough for the ID to lie in what this node could have sent, but
    // did not, so the engine cannot rule it out and the store settles it.
    rig.say(&mut store, direct(), "hi");
    let mut said = None;
    for _ in 0..=200 {
        said = Some(rig.hear_text(&mut store, direct(), "more").2);
    }
    let said = said.unwrap();
    let wire = record(&store, said).wire_id.unwrap();
    assert_eq!(wire, 200);
    rig.hear(
        &mut store,
        direct(),
        peers_reaction(wire, Direction::Inbound),
    );
    assert_eq!(record(&store, said).reactions.len(), 1);
}

/// A reply that cannot be tied to an original says so, whether the form
/// could not be read or the original is not held.
pub fn replies_to_unknown_messages<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    // A reply in a form this node reads, to a message it never had.
    let (_, committed) = rig.hear(
        &mut store,
        direct(),
        ComposeIntent::Reply {
            body: "and?",
            regarding: RegardingRef::Wire {
                message_id: 90,
                direction: Direction::Inbound,
                sender_hint: None,
                epoch: None,
            },
            status: false,
        },
    );
    let unheld = committed.inserted[0].1;
    // Sequence 1, a three-octet Regarding, and a body.
    let committed = rig.hear_payload(
        &mut store,
        &[0x21, 0x01, 0x23, 0x05, 0x06, 0x08, 0xFF, b'h', b'i'],
    );
    let unread = committed.inserted[0].1;
    harness.power_on(&mut store);
    for id in [unread, unheld] {
        let record = record(&store, id);
        assert!(record.flags.unknown_regarding);
        assert_eq!(record.regarding, None);
    }
    assert_eq!(body(&store, unread), "hi");
    assert_eq!(body(&store, unheld), "and?");
}

/// An edit of a message this node never held is all there is of it: it
/// stands as that message, later edits reach it, and it says what it is.
pub fn edits_of_unknown_messages<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    // Sequence 4, Editing 3, and a body.
    let committed = rig.hear_payload(&mut store, &[0x21, 0x04, 0x31, 0x03, 0xFF, b'h', b'i']);
    assert!(committed.inserted.is_empty(), "known by its wire ID alone");
    let chat = store.chat_for(&direct()).unwrap();
    let orphan = store.messages(chat, None).next().unwrap().unwrap().id;
    assert_eq!(body(&store, orphan), "hi");
    harness.power_on(&mut store);
    assert!(record(&store, orphan).flags.unknown_original);
    assert_eq!(record(&store, orphan).wire_id, Some(3));

    // Sequence 5, Editing 3.
    rig.hear_payload(&mut store, &[0x21, 0x05, 0x31, 0x03, 0xFF, b'y', b'o']);
    assert_eq!(store.messages(chat, None).count(), 1);
    assert_eq!(body(&store, orphan), "yo");

    // An Editing that could not be read stands the same way.
    let committed = rig.hear_payload(
        &mut store,
        &[0x21, 0x06, 0x32, 0x03, 0x04, 0xFF, b'o', b'k'],
    );
    let id = committed.inserted[0].1;
    assert!(record(&store, id).flags.unknown_original);
    assert_eq!(body(&store, id), "ok");
    assert_eq!(store.messages(chat, None).count(), 2);
}

/// An edit changes its original in place, and its resend material with
/// it; a delete leaves a tombstone that still resolves, and nothing to
/// resend.
pub fn edits_and_deletes<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (handle, id) = rig.say(&mut store, direct(), "see you at 5");
    let wire = record(&store, id).wire_id.unwrap();
    let original = archived(&store, direct(), wire).unwrap();

    rig.send(
        &mut store,
        direct(),
        ComposeIntent::Edit {
            original: ComposeRef::Handle(handle),
            body: "see you at 6",
        },
    );
    assert_eq!(body(&store, id), "see you at 6");
    assert!(record(&store, id).flags.edited);
    let edited = archived(&store, direct(), wire).unwrap();
    assert_ne!(edited, original, "a resend serves the edited message");

    let chat = store.chat_for(&direct()).unwrap();
    rig.send(
        &mut store,
        direct(),
        ComposeIntent::Delete {
            original: ComposeRef::Handle(handle),
        },
    );
    let tombstone = record(&store, id);
    assert!(tombstone.flags.deleted);
    assert_eq!(tombstone.body_len, 0);
    assert_eq!(
        store.resolve_wire(&tombstone.alias(direct()).unwrap()),
        Some(id)
    );
    assert_eq!(archived(&store, direct(), wire), None);
    assert_eq!(store.messages(chat, None).count(), 1);

    // The peer edits what it said.
    let (theirs, _, heard) = rig.hear_text(&mut store, direct(), "on my way");
    rig.hear(
        &mut store,
        direct(),
        ComposeIntent::Edit {
            original: ComposeRef::Handle(theirs),
            body: "running late",
        },
    );
    assert_eq!(body(&store, heard), "running late");
    assert!(record(&store, heard).flags.edited);
}

/// A message that came in part keeps where its gaps are, and that its
/// sender no longer has what goes there. One edited or deleted is missing
/// nothing, and stays as it was made once its reassembly would have ended.
pub fn gaps<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let said = "The upper trail is washed out past the second crossing. ".repeat(8);
    let hear = |rig: &mut Rig, store: &mut H::Store| {
        let intent = ComposeIntent::Text {
            body: &said,
            status: false,
        };
        let (theirs, committed) = rig.hear_parts(store, direct(), intent, |part| part != 1);
        (theirs, committed.inserted[0].1)
    };
    let torn = |store: &H::Store, id| -> Vec<bool> {
        let CompletionStatus::Partial { gaps, .. } = record(store, id).status else {
            return Vec::new();
        };
        gaps.pieces(&body(store, id))
            .filter_map(|piece| match piece {
                Piece::Gap { unavailable } => Some(unavailable),
                Piece::Text(_) => None,
            })
            .collect()
    };

    // Past when what is still arriving is given up.
    let late = |rig: &mut Rig, store: &mut H::Store| {
        rig.now_ms += 2 * EngineConfig::default().reassembly_ttl_ms;
        rig.engine.tick(rig.now_ms);
        rig.drain(store, None).result.expect("it commits");
    };
    let finalized = |store: &H::Store, id| match record(store, id).status {
        CompletionStatus::Partial { finalized, .. } => finalized,
        CompletionStatus::Complete => true,
    };

    let (_, id) = hear(&mut rig, &mut store);
    assert!(!finalized(&store, id));
    late(&mut rig, &mut store);
    assert!(finalized(&store, id));
    assert_eq!(torn(&store, id), [false]);

    let (theirs, id) = hear(&mut rig, &mut store);
    assert_eq!(torn(&store, id), [false]);
    let resolve = |_| None;
    let mut batch = Batch::new(None, &resolve);
    batch.unavailable(id);
    store.commit(&batch).expect("it commits");
    assert_eq!(torn(&store, id), [true]);
    rig.hear(
        &mut store,
        direct(),
        ComposeIntent::Edit {
            original: ComposeRef::Handle(theirs),
            body: "the upper trail is out",
        },
    );
    late(&mut rig, &mut store);
    assert_eq!(body(&store, id), "the upper trail is out");
    assert_eq!(record(&store, id).status, CompletionStatus::Complete);

    let (theirs, id) = hear(&mut rig, &mut store);
    assert_eq!(torn(&store, id), [false]);
    rig.hear(
        &mut store,
        direct(),
        ComposeIntent::Delete {
            original: ComposeRef::Handle(theirs),
        },
    );
    late(&mut rig, &mut store);
    assert!(record(&store, id).flags.deleted);
    assert!(body(&store, id).is_empty());
    assert_eq!(record(&store, id).status, CompletionStatus::Complete);
}

/// The slot of a message that never came shows what its sender says of it
/// later, and goes for good with its chat.
pub fn lost_messages<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let text = |body| ComposeIntent::Text {
        body,
        status: false,
    };
    rig.hear(&mut store, direct(), text("before"));
    let (edited, _) = rig.hear_parts(&mut store, direct(), text("at 5"), |_| false);
    let (deleted, _) = rig.hear_parts(&mut store, direct(), text("never mind"), |_| false);
    let (_, after) = rig.hear(&mut store, direct(), text("after"));
    let [(_, first), (_, second), _] = after.inserted[..] else {
        panic!("two slots, and the message after them");
    };
    store.interrupt().unwrap();
    harness.power_on(&mut store);
    rig.reboot(&store);
    assert_eq!(record(&store, first).presence, Presence::Unavailable);
    let chat = store.chat_for(&direct()).unwrap();
    let unread = |store: &H::Store| store.chat(chat).unwrap().unread;
    let before = unread(&store);
    rig.hear(
        &mut store,
        direct(),
        ComposeIntent::Edit {
            original: ComposeRef::Handle(edited),
            body: "at 6",
        },
    );
    assert_eq!(record(&store, first).presence, Presence::Present);
    assert_eq!(body(&store, first), "at 6");
    assert_eq!(unread(&store), before + 1);
    rig.hear(
        &mut store,
        direct(),
        ComposeIntent::Delete {
            original: ComposeRef::Handle(deleted),
        },
    );
    // It stays, so that nothing late brings back what it said.
    let gone = record(&store, second);
    assert!(gone.flags.deleted);
    assert_eq!(gone.presence, Presence::Present);

    // The repair of one whose chat was cleared, or removed, goes on until
    // its requests run out, and brings nothing back.
    for change in [ChatChange::Clear, ChatChange::Delete] {
        rig.hear_parts(&mut store, direct(), text("lost"), |_| false);
        let (_, after) = rig.hear(&mut store, direct(), text("after"));
        let slot = after.inserted[0].1;
        assert_eq!(record(&store, slot).presence, Presence::GapPending);
        let chat = store.chat_for(&direct()).unwrap();
        store.update_chat(chat, change).unwrap();
        for _ in 0..60 {
            rig.tick();
            rig.engine.tick(rig.now_ms);
            rig.drain(&mut store, None).result.expect("it commits");
        }
        assert!(store.message(slot).unwrap().is_none());
        assert!(
            (store.chat_for(&direct())).is_none_or(|chat| store.message_count(chat) == 0),
            "nothing came"
        );
    }
}

/// Chats order by activity, keep drafts and names, and are made and
/// removed; a removed chat's checkpoint stays, and its identifier is not
/// given out again.
pub fn chats<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    rig.say(&mut store, direct(), "hi");
    rig.say(&mut store, group(), "hello, all");
    let direct_chat = store.chat_for(&direct()).unwrap();
    let group_chat = store.chat_for(&group()).unwrap();
    let order =
        |store: &H::Store| -> Vec<ChatId> { store.chats().map(|chat| chat.unwrap().id).collect() };
    assert_eq!(order(&store), [group_chat, direct_chat]);
    rig.hear_text(&mut store, direct(), "hey");
    assert_eq!(order(&store), [direct_chat, group_chat]);
    assert_eq!(store.chat_count(), 2);
    assert_eq!(store.chat_at(0), Some(direct_chat));
    assert_eq!(store.chat_at(1), Some(group_chat));
    assert_eq!(store.chat_at(2), None);
    assert_eq!(store.chat(group_chat).unwrap().id, group_chat);
    assert_eq!(store.unread_chats(), 1);
    rig.hear_text(&mut store, group(), "hey, you");
    assert_eq!(store.unread_chats(), 2);
    let heard = store.messages(group_chat, None).next().unwrap().unwrap();
    assert!(matches!(heard.sender, SenderScope::ClaimedMember(_)));

    store
        .update_chat(direct_chat, ChatChange::Draft(Some("about tomorrow")))
        .unwrap();
    store
        .update_chat(direct_chat, ChatChange::Mute(true))
        .unwrap();
    store
        .update_chat(direct_chat, ChatChange::Rename(Some("Sam")))
        .unwrap();
    let chat = store
        .chats()
        .map(Result::unwrap)
        .find(|chat| chat.id == direct_chat)
        .unwrap();
    assert!(chat.has_draft && chat.muted);
    assert_eq!(chat.name.as_deref(), Some("Sam"));
    let mut buf = [0u8; 64];
    assert_eq!(
        store.draft(direct_chat, &mut buf).unwrap(),
        Some("about tomorrow")
    );
    store
        .update_chat(direct_chat, ChatChange::Draft(None))
        .unwrap();
    assert_eq!(store.draft(direct_chat, &mut buf).unwrap(), None);

    // Opening a chat with nobody yet said anything makes it once.
    let other = ConversationKey::Direct {
        peer: PublicKey([0x77; 32]),
    };
    let opened = store
        .update_chat(
            ChatId(u32::MAX),
            ChatChange::Open {
                conversation: other,
                name: None,
            },
        )
        .unwrap();
    assert_eq!(store.chat_for(&other), Some(opened));
    assert_eq!(
        store.update_chat(
            ChatId(u32::MAX),
            ChatChange::Open {
                conversation: other,
                name: None
            }
        ),
        Ok(opened)
    );

    let checkpoint = store.checkpoint(&group()).unwrap();
    store.update_chat(group_chat, ChatChange::Delete).unwrap();
    assert_eq!(store.chat_for(&group()), None);
    assert_eq!(store.messages(group_chat, None).count(), 0);
    assert!((0..=u8::MAX).all(|wire| archived(&store, group(), wire).is_none()));
    assert_eq!(store.checkpoint(&group()), Some(checkpoint));
    assert_eq!(
        store.update_chat(group_chat, ChatChange::Read),
        Err(StoreError::NotFound)
    );
    rig.say(&mut store, group(), "back again");
    let again = store.chat_for(&group()).unwrap();
    assert!(
        again > opened,
        "a chat's identifier is never given out again"
    );
}

/// Clearing a chat removes its messages and their resend material, and
/// keeps the chat, its place, its draft, and its checkpoint.
pub fn clear<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (handle, said) = rig.say(&mut store, direct(), "see you at 5");
    // An edit is archived under a wire ID of its own.
    rig.send(
        &mut store,
        direct(),
        ComposeIntent::Edit {
            original: ComposeRef::Handle(handle),
            body: "see you at 6",
        },
    );
    rig.hear_text(&mut store, direct(), "on my way");
    rig.say(&mut store, group(), "hello, all");
    let direct_chat = store.chat_for(&direct()).unwrap();
    let group_chat = store.chat_for(&group()).unwrap();
    let wire = record(&store, said).wire_id.unwrap();
    assert!(archived(&store, direct(), wire).is_some());
    let archives = |store: &H::Store, conversation| {
        (0..=u8::MAX)
            .filter(|&wire| archived(store, conversation, wire).is_some())
            .count()
    };
    assert!(archives(&store, direct()) > 1);
    let group_archives = archives(&store, group());
    assert!(group_archives > 0);
    store
        .update_chat(direct_chat, ChatChange::Draft(Some("about tomorrow")))
        .unwrap();
    let order =
        |store: &H::Store| -> Vec<ChatId> { store.chats().map(|chat| chat.unwrap().id).collect() };
    let before = order(&store);
    let checkpoint = store.checkpoint(&direct()).unwrap();
    assert_eq!(store.unread_chats(), 1);

    assert_eq!(
        store.update_chat(direct_chat, ChatChange::Clear),
        Ok(direct_chat)
    );
    assert_eq!(store.message_count(direct_chat), 0);
    assert_eq!(store.messages(direct_chat, None).count(), 0);
    assert_eq!(store.message(said), Ok(None));
    assert_eq!(archives(&store, direct()), 0);
    assert_eq!(archives(&store, group()), group_archives);
    assert_eq!(store.chat_for(&direct()), Some(direct_chat));
    assert_eq!(order(&store), before);
    assert_eq!(store.unread_chats(), 0);
    assert_eq!(store.checkpoint(&direct()), Some(checkpoint));
    let mut buf = [0u8; 64];
    assert_eq!(
        store.draft(direct_chat, &mut buf).unwrap(),
        Some("about tomorrow")
    );
    assert_eq!(bodies(&store, group_chat), ["hello, all"]);

    let cleared = snapshot(&store);
    harness.power_on(&mut store);
    assert_eq!(snapshot(&store), cleared);

    rig.say(&mut store, direct(), "back again");
    assert_eq!(store.chat_for(&direct()), Some(direct_chat));
    assert_eq!(bodies(&store, direct_chat), ["back again"]);
}

/// Peers are heard, saved, routed, and forgotten; Find keeps the 32 most
/// recently heard unsaved ones.
pub fn peers<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let key = |n: u8| {
        let mut key = [n; 32];
        key[1] = 0xEE;
        PublicKey(key)
    };
    let heard = |at: u32| PeerChange::Heard {
        at: Some(at),
        name: Some("trail node"),
        identity: Some(&[1, 2, 3]),
        linked: true,
        fill: false,
    };

    let saved = store
        .update_peer(
            &key(1),
            PeerChange::Save {
                name: Some("Robin"),
            },
        )
        .unwrap();
    let first = store.update_peer(&key(2), heard(10)).unwrap();
    assert!(first > saved);
    let record = store.peer(&key(2)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("trail node"));
    assert_eq!(record.identity.as_slice(), [1, 2, 3]);
    assert_eq!(record.last_heard, Some(10));
    assert!(!record.saved);

    // The name a peer was saved by gives way to the one it gives itself,
    // and that to the next it gives, or to none.
    assert_eq!(
        store.peer(&key(1)).unwrap().unwrap().name.as_deref(),
        Some("Robin")
    );
    store.update_peer(&key(1), heard(11)).unwrap();
    let record = store.peer(&key(1)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("trail node"));
    assert_eq!(record.shown_name(), Some("trail node"));
    let renamed = |name| PeerChange::Heard {
        at: None,
        name,
        identity: Some(&[1, 2, 3]),
        linked: true,
        fill: false,
    };
    store
        .update_peer(&key(1), renamed(Some("ridge node")))
        .unwrap();
    assert_eq!(
        store.peer(&key(1)).unwrap().unwrap().name.as_deref(),
        Some("ridge node")
    );
    store.update_peer(&key(1), renamed(None)).unwrap();
    assert_eq!(store.peer(&key(1)).unwrap().unwrap().name, None);
    // An alias is shown over its name, and nothing it says replaces it.
    store
        .update_peer(&key(1), PeerChange::Alias(Some("Robin")))
        .unwrap();
    store.update_peer(&key(1), heard(12)).unwrap();
    let record = store.peer(&key(1)).unwrap().unwrap();
    assert_eq!(record.alias.as_deref(), Some("Robin"));
    assert_eq!(record.name.as_deref(), Some("trail node"));
    assert_eq!(record.shown_name(), Some("Robin"));
    store.update_peer(&key(1), PeerChange::Alias(None)).unwrap();
    assert_eq!(
        store.peer(&key(1)).unwrap().unwrap().shown_name(),
        Some("trail node")
    );
    // Saved again under another name, a peer that named itself keeps its
    // own.
    store
        .update_peer(
            &key(1),
            PeerChange::Save {
                name: Some("Robin"),
            },
        )
        .unwrap();
    assert_eq!(
        store.peer(&key(1)).unwrap().unwrap().name.as_deref(),
        Some("trail node")
    );
    let route = [RepeaterHint([9, 9]), RepeaterHint([8, 8])];
    store
        .update_peer(&key(1), PeerChange::Route(Some(&route)))
        .unwrap();
    store
        .update_peer(&key(1), PeerChange::ForwardSecrecy(true))
        .unwrap();
    let record = store.peer(&key(1)).unwrap().unwrap();
    assert_eq!(record.route.as_deref(), Some(&route[..]));
    assert!(record.forward_secrecy);
    assert_eq!(
        store
            .peers_with_hint(NodeHint([1, 0xEE, 1]))
            .collect::<Vec<_>>(),
        [key(1)]
    );
    assert_eq!(
        store
            .peers_with_repeater_hint(RepeaterHint([1, 0xEE]))
            .collect::<Vec<_>>(),
        [key(1)]
    );
    assert_eq!(
        store
            .peers_with_repeater_hint(RepeaterHint([0xEE, 1]))
            .count(),
        0
    );
    assert_eq!(
        store.update_peer(&key(99), PeerChange::Route(None)),
        Err(StoreError::NotFound)
    );

    // Someone else's word never replaces the node's own; its own replaces
    // someone else's.
    let said = |name| PeerChange::Heard {
        at: None,
        name: Some(name),
        identity: Some(&[2, 4]),
        linked: false,
        fill: false,
    };
    store.update_peer(&key(2), said("impostor")).unwrap();
    let record = store.peer(&key(2)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("trail node"));
    assert_eq!(record.identity.as_slice(), [1, 2, 3]);
    assert!(record.linked);
    store.update_peer(&key(3), said("Ash")).unwrap();
    let record = store.peer(&key(3)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("Ash"));
    assert!(!record.linked);
    store.update_peer(&key(3), heard(13)).unwrap();
    let record = store.peer(&key(3)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("trail node"));
    assert!(record.linked);
    store.update_peer(&key(3), PeerChange::Forget).unwrap();

    // A word that may be older than what is kept fills in what is missing
    // and replaces nothing; the node's current word replaces it.
    let filled = |name: Option<&'static str>, identity: Option<&'static [u8]>| PeerChange::Heard {
        at: None,
        name,
        identity,
        linked: true,
        fill: true,
    };
    store
        .update_peer(&key(4), filled(Some("Ash"), None))
        .unwrap();
    let record = store.peer(&key(4)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("Ash"));
    assert!(record.identity.is_empty());
    assert!(record.linked);
    store
        .update_peer(&key(4), filled(Some("old Ash"), Some(&[5, 6])))
        .unwrap();
    let record = store.peer(&key(4)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("Ash"));
    assert_eq!(record.identity.as_slice(), [5, 6]);
    store.update_peer(&key(4), heard(14)).unwrap();
    let record = store.peer(&key(4)).unwrap().unwrap();
    assert_eq!(record.name.as_deref(), Some("trail node"));
    assert_eq!(record.identity.as_slice(), [1, 2, 3]);
    store.update_peer(&key(4), PeerChange::Forget).unwrap();

    // Forgotten, then heard again: a new peer.
    store.update_peer(&key(2), PeerChange::Forget).unwrap();
    assert_eq!(store.peer(&key(2)).unwrap(), None);
    assert!(store.update_peer(&key(2), heard(12)).unwrap() > first);

    // Find keeps the newest 32 heard; the saved peer stays. Each one let
    // go is reported, by the update that let it go.
    let mut ids: Vec<(PeerId, PublicKey)> = [2u8, 3]
        .into_iter()
        .filter_map(|n| Some((store.peer(&key(n)).unwrap()?.id, key(n))))
        .collect();
    let mut evicted = Vec::new();
    for n in 10..50u8 {
        let id = store
            .update_peer(&key(n), heard(100 + u32::from(n)))
            .unwrap();
        ids.push((id, key(n)));
        evicted.extend_from_slice(store.evicted_peers());
    }
    assert!(!evicted.is_empty());
    for gone in &evicted {
        let (_, key) = ids
            .iter()
            .find(|(id, _)| id == gone)
            .expect("a peer it held");
        assert_eq!(store.peer(key).unwrap(), None);
    }
    let found: Vec<PublicKey> = store
        .peers(PeerFilter::Heard)
        .map(|peer| peer.unwrap().key)
        .collect();
    assert_eq!(found.len(), 32);
    assert_eq!(found[0], key(49), "most recently heard first");
    assert_eq!(*found.last().unwrap(), key(18));
    assert_eq!(store.peer(&key(17)).unwrap(), None);
    assert_eq!(store.peer(&key(2)).unwrap(), None);
    assert!(store.peer(&key(1)).unwrap().unwrap().saved);
    assert_eq!(store.peers(PeerFilter::Saved).count(), 1);
}

/// Groups are kept by short group ID, without their keys.
pub fn groups<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    store
        .update_group(
            &GROUP,
            GroupChange::Add {
                name: "hikers",
                access: GroupAccess::Private,
                builtin: None,
            },
        )
        .unwrap();
    store
        .update_group(&GROUP, GroupChange::Rename("ridge hikers"))
        .unwrap();
    let groups: Vec<GroupRecord> = store.groups().map(Result::unwrap).collect();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name.as_str(), "ridge hikers");
    assert_eq!(groups[0].access, GroupAccess::Private);
    store.update_group(&GROUP, GroupChange::Remove).unwrap();
    assert_eq!(store.groups().count(), 0);
    assert_eq!(
        store.update_group(&GROUP, GroupChange::Rename("gone")),
        Err(StoreError::NotFound)
    );
}

/// Bodies, drafts, and archives go into the caller's buffer, and a buffer
/// too short says so.
pub fn buffers<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (_, id) = rig.say(&mut store, direct(), "twelve bytes");
    let wire = record(&store, id).wire_id.unwrap();
    let chat = store.chat_for(&direct()).unwrap();
    store
        .update_chat(chat, ChatChange::Draft(Some("a draft")))
        .unwrap();
    let mut short = [0u8; 4];
    assert_eq!(store.body(id, &mut short), Err(StoreError::BufferTooSmall));
    assert_eq!(
        store.draft(chat, &mut short),
        Err(StoreError::BufferTooSmall)
    );
    let key = ArchiveKey {
        conversation: direct(),
        message_id: wire,
        fragment: None,
    };
    assert_eq!(
        store.archive(&key, &mut short),
        Err(StoreError::BufferTooSmall)
    );
    assert_eq!(record(&store, id).body_len, 12);
    assert_eq!(store.body(MessageId(u32::MAX), &mut short), Ok(None));
}

/// Mounting again shows exactly what was there.
pub fn remount<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (handle, _) = rig.say(&mut store, direct(), "one");
    rig.hear_text(&mut store, direct(), "two");
    rig.say(&mut store, group(), "three");
    rig.send(
        &mut store,
        direct(),
        ComposeIntent::Reply {
            body: "<3",
            regarding: RegardingRef::Handle(handle),
            status: true,
        },
    );
    let chat = store.chat_for(&direct()).unwrap();
    store
        .update_chat(chat, ChatChange::Draft(Some("four")))
        .unwrap();
    store
        .update_peer(&PEER, PeerChange::Save { name: Some("Sam") })
        .unwrap();
    store
        .update_peer(&PEER, PeerChange::Alias(Some("Sammy")))
        .unwrap();
    store
        .update_peer(
            &PublicKey([0x42; 32]),
            PeerChange::Heard {
                at: Some(5),
                name: Some("Juniper"),
                identity: Some(&[2, 4]),
                linked: true,
                fill: false,
            },
        )
        .unwrap();
    store
        .update_group(
            &GROUP,
            GroupChange::Add {
                name: "hikers",
                access: GroupAccess::Public,
                builtin: None,
            },
        )
        .unwrap();
    let before = snapshot(&store);
    harness.power_on(&mut store);
    assert_eq!(snapshot(&store), before);
}

/// Power cut after each step of the commit order leaves what the safety
/// table says, for a message and for an edit of one.
pub fn power_cuts<H: Harness>(harness: &mut H) {
    for step in CommitStep::ALL {
        lost_message(harness, step);
        lost_edit(harness, step);
    }
}

fn lost_message<H: Harness>(harness: &mut H, step: CommitStep) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    rig.say(&mut store, direct(), "before");
    harness.cut_power_after(&mut store, step);
    let (_, drained) = rig.send(
        &mut store,
        direct(),
        ComposeIntent::Text {
            body: "lost",
            status: false,
        },
    );
    let wire = drained.wire.expect("the message had a wire ID");
    assert_eq!(
        drained.result.is_ok(),
        step == CommitStep::Transcript,
        "{step:?}: only a commit that finished says so"
    );
    harness.power_on(&mut store);
    rig.reboot(&store);
    let before = snapshot(&store);
    harness.power_on(&mut store);
    assert_eq!(snapshot(&store), before, "{step:?}: mounting is repeatable");

    let chat = store.chat_for(&direct()).unwrap();
    let shown = bodies(&store, chat);
    let resend = archived(&store, direct(), wire);
    match step {
        // One wire ID goes unused, and a resend request for it finds
        // nothing.
        CommitStep::Checkpoint | CommitStep::ArchiveDeletes => {
            assert_eq!(shown, ["before"], "{step:?}");
            assert_eq!(resend, None, "{step:?}");
        }
        // Resend material for a message neither sent nor shown.
        CommitStep::Archives => {
            assert_eq!(shown, ["before"], "{step:?}");
            assert!(resend.is_some(), "{step:?}");
        }
        CommitStep::Transcript => {
            assert_eq!(shown, ["lost", "before"], "{step:?}");
            assert!(resend.is_some(), "{step:?}");
        }
    }
    // Either way, the next message does not reuse the ID.
    assert_eq!(
        store.checkpoint(&direct()).unwrap().next_id,
        wire.wrapping_add(1)
    );
    let (_, after) = rig.say(&mut store, direct(), "after");
    assert_ne!(record(&store, after).wire_id, Some(wire), "{step:?}");
}

fn lost_edit<H: Harness>(harness: &mut H, step: CommitStep) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (handle, id) = rig.say(&mut store, direct(), "at 5");
    let wire = record(&store, id).wire_id.unwrap();
    let original = archived(&store, direct(), wire).unwrap();
    harness.cut_power_after(&mut store, step);
    let (_, drained) = rig.send(
        &mut store,
        direct(),
        ComposeIntent::Edit {
            original: ComposeRef::Handle(handle),
            body: "at 6",
        },
    );
    assert_eq!(
        drained.result.is_ok(),
        step == CommitStep::Transcript,
        "{step:?}"
    );
    harness.power_on(&mut store);
    let resend = archived(&store, direct(), wire);
    let shown = body(&store, id);
    let edited = record(&store, id).flags.edited;
    match step {
        // Nothing of the edit reached storage that changes what is kept.
        CommitStep::Checkpoint => {
            assert_eq!((shown.as_str(), edited), ("at 5", false), "{step:?}");
            assert_eq!(resend.as_deref(), Some(&original[..]), "{step:?}");
        }
        // The original no longer resends: answered Unavailable, never
        // with what the edit superseded.
        CommitStep::ArchiveDeletes => {
            assert_eq!((shown.as_str(), edited), ("at 5", false), "{step:?}");
            assert_eq!(resend, None, "{step:?}");
        }
        // Resend material for an edit neither sent nor shown.
        CommitStep::Archives => {
            assert_eq!((shown.as_str(), edited), ("at 5", false), "{step:?}");
            assert!(
                resend.is_some_and(|payload| payload != original),
                "{step:?}"
            );
        }
        CommitStep::Transcript => {
            assert_eq!((shown.as_str(), edited), ("at 6", true), "{step:?}");
            assert!(
                resend.is_some_and(|payload| payload != original),
                "{step:?}"
            );
        }
    }
}

/// The device node's sessions with forward secrecy are kept beside the
/// chats until replaced or forgotten, and erasing forgets them.
pub fn forward_secrecy_records<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut out = [0u8; 64];
    assert_eq!(store.forward_secrecy_records(&mut out).unwrap(), None);
    store.keep_forward_secrecy_records(Some(b"keys")).unwrap();
    harness.power_on(&mut store);
    assert_eq!(
        store.forward_secrecy_records(&mut out).unwrap(),
        Some(&b"keys"[..])
    );
    assert_eq!(
        store.forward_secrecy_records(&mut [0u8; 2]),
        Err(StoreError::BufferTooSmall)
    );
    store.keep_forward_secrecy_records(None).unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.forward_secrecy_records(&mut out).unwrap(), None);
    store.keep_forward_secrecy_records(Some(b"more")).unwrap();
    store.erase().unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.forward_secrecy_records(&mut out).unwrap(), None);
}

/// The recent picks are kept beside the chats until replaced or forgotten,
/// and erasing forgets them.
pub fn recent_picks<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut out = [0u8; 64];
    assert_eq!(store.recent_picks(&mut out).unwrap(), None);
    store.keep_recent_picks(Some(b"a\nb")).unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.recent_picks(&mut out).unwrap(), Some(&b"a\nb"[..]));
    assert_eq!(
        store.recent_picks(&mut [0u8; 2]),
        Err(StoreError::BufferTooSmall)
    );
    store.keep_recent_picks(None).unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.recent_picks(&mut out).unwrap(), None);
    store.keep_recent_picks(Some(b"c")).unwrap();
    store.erase().unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.recent_picks(&mut out).unwrap(), None);
}

/// The device's lists are kept beside the chats until replaced or
/// forgotten, and erasing forgets them.
pub fn device_lists<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut out = [0u8; 64];
    assert_eq!(store.device_lists(&mut out).unwrap(), None);
    store.keep_device_lists(Some(&[1, 2, 3])).unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.device_lists(&mut out).unwrap(), Some(&[1, 2, 3][..]));
    assert_eq!(
        store.device_lists(&mut [0u8; 2]),
        Err(StoreError::BufferTooSmall)
    );
    store.keep_device_lists(None).unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.device_lists(&mut out).unwrap(), None);
    store.keep_device_lists(Some(&[4])).unwrap();
    store.erase().unwrap();
    harness.power_on(&mut store);
    assert_eq!(store.device_lists(&mut out).unwrap(), None);
}

/// Erasing forgets everything, and identifiers are still not given out
/// again.
pub fn erase<H: Harness>(harness: &mut H) {
    let mut store = harness.fresh();
    let mut rig = Rig::new();
    let (_, before) = rig.say(&mut store, direct(), "before");
    let chat = store.chat_for(&direct()).unwrap();
    store
        .update_peer(&PEER, PeerChange::Save { name: None })
        .unwrap();
    store.erase().unwrap();
    let usage = store.usage();
    assert_eq!(
        (
            usage.chats,
            usage.messages,
            usage.peers,
            usage.archives,
            usage.checkpoints
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(store.chats().count(), 0);
    assert_eq!(store.message(before).unwrap(), None);
    rig.reboot(&store);
    let (_, after) = rig.say(&mut store, direct(), "after");
    assert!(after > before);
    assert!(store.chat_for(&direct()).unwrap() > chat);
}
