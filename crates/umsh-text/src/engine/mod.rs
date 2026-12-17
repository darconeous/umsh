//! Deterministic sans-I/O text-message engine.
//!
//! The engine is a reducer: platform code feeds it commands (compose,
//! receive, transmit updates, archive results, ticks) and drains a bounded
//! queue of effects and events. It never calls a database, sleeps, or
//! transmits directly, so it can be tested without a radio, clock, executor,
//! or platform runtime, and runs identically on mobile and pager targets.
//!
//! ## Output contract
//!
//! Outputs carry stable IDs and may be re-emitted; platform storage must
//! apply message mutations idempotently (a mutation with a `revision` not
//! newer than the last applied for its handle is a no-op). Rendered bodies
//! live in an internal arena addressed by [`BodyRef`]; drain all outputs
//! after each command—the arena resets once the queue is empty.

pub mod fragment;
pub mod repair;
pub mod sequence;

use heapless::{Deque, FnvIndexMap};
use umsh_core::PublicKey;

use crate::ParseError;
use crate::codec;
use crate::gaps::Gaps;
use crate::model::{
    ConversationKey, FRAGMENT_BODY_MAX, FRAGMENT_COUNT_MAX, Fragment, MessageSequence, MessageType,
    REASSEMBLED_BODY_MAX, Regarding, SenderScope, TextMessage,
};
use crate::requests::{Standing, UNACCEPTED_SLOTS, UNACCEPTED_STREAMS};
use crate::validate::{self, Envelope, TextProfile, ValidateError, Validated};

use fragment::{FragmentPlan, InsertOutcome, Manual, ReassemblyPool, empty_slot};
use repair::{CoalesceRing, JitterSource, PendingLookup};
use sequence::{
    InboundStream, MessageHandle, OutboundStream, PendingRepair, RECENT_SENDS, SerialClass,
    StreamKey, classify,
};

/// Maximum encoded text payload the engine will hand to a transport.
pub const MAX_FRAME: usize = 240;

const ARENA_SIZE: usize = 4096;

/// Tuning knobs. Defaults suit a LoRa mesh; a pager may shrink the windows.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// Grace period before acting on an inferred gap, absorbing reordering.
    pub reorder_grace_ms: u64,
    /// Minimum quiet time after the newest stored fragment before repair of
    /// that reassembly may begin. Every fragment arrival defers repair by at
    /// least this much (and by twice the observed inter-fragment gap when
    /// that is larger), so an actively delivering message is never repaired
    /// mid-flight. Platforms should set this to several frame airtimes.
    pub fragment_grace_ms: u64,
    /// Maximum extra randomized delay for group repair requests.
    pub group_jitter_ms: u64,
    /// Largest forward gap repaired automatically (spec bound: 8).
    pub max_auto_repair_gap: u8,
    /// Minimum interval between resend requests on one stream.
    pub min_request_interval_ms: u64,
    /// Maximum resend requests transmitted per tick across all streams.
    pub max_requests_per_tick: u8,
    /// Maximum automatic request attempts per missing frame.
    pub max_repair_attempts: u8,
    /// How recently this node must have sent in a Group Chat to repair
    /// that group's gaps on its own (spec: 60 s). Past that, a gap waits
    /// for the user to ask for it.
    pub group_active_window_ms: u64,
    /// Automatic request attempts per missing frame in a Group Chat,
    /// where every member saw the same loss.
    pub max_group_repair_attempts: u8,
    /// How long after assigning an ID this node still answers resend
    /// requests for it (spec: 15 minutes).
    pub resend_window_ms: u64,
    /// Reassembly lifetime before a partial message is finalized.
    pub reassembly_ttl_ms: u64,
    /// Interval between repair attempts for the same frame.
    pub request_retry_ms: u64,
    /// Window in which duplicate resend requests are coalesced.
    pub coalesce_window_ms: u64,
    /// Latency after the first fragment of an incomplete message before the
    /// host is notified anyway (the sooner of this deadline and completion).
    pub fragment_notify_ms: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            reorder_grace_ms: 2_000,
            fragment_grace_ms: 8_000,
            group_jitter_ms: 4_000,
            max_auto_repair_gap: 8,
            min_request_interval_ms: 2_000,
            max_requests_per_tick: 4,
            max_repair_attempts: 4,
            group_active_window_ms: 60_000,
            max_group_repair_attempts: 2,
            resend_window_ms: 15 * 60_000,
            reassembly_ttl_ms: 90_000,
            request_retry_ms: 8_000,
            coalesce_window_ms: 10_000,
            fragment_notify_ms: 30_000,
        }
    }
}

/// Where a transmit effect should be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    /// Unicast to an authenticated peer.
    Peer(PublicKey),
    /// Multicast to a group.
    Group(umsh_core::ShortGroupId),
    /// Group-unicast to a peer over a group key.
    GroupPeer {
        group: umsh_core::ShortGroupId,
        peer: PublicKey,
    },
}

/// Archive key identifying resendable outbound material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveKey {
    pub conversation: ConversationKey,
    pub message_id: u8,
    pub fragment: Option<u8>,
}

/// A frame for the platform to transmit.
#[derive(Clone, Debug)]
pub struct Transmission {
    pub transmission_id: u32,
    pub destination: Destination,
    /// When present, the platform should archive this payload as resendable
    /// material under this key (control frames carry `None`).
    pub archive: Option<ArchiveKey>,
    /// The message of ours the frame carries, when it is one whose
    /// delivery is tracked: each time it is sent, not only the first.
    pub message: Option<MessageHandle>,
    /// Encoded text-message payload (without the payload-type byte).
    pub payload: heapless::Vec<u8, MAX_FRAME>,
}

/// Reference into the engine's render arena; resolve with [`Engine::body`].
/// Valid until the output queue has been fully drained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyRef {
    offset: u16,
    len: u16,
}

/// A protocol-level reference, resolved to a stable handle when unambiguous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedRef {
    Handle(MessageHandle),
    Unresolved(crate::model::WireRef),
    /// The message says it refers to another, in a form this receiver could
    /// not interpret.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Presence of a message's ordered transcript slot.
///
/// Orthogonal to [`CompletionStatus`]: a `Present` message may still be
/// `Partial` (fragments outstanding), and a `GapPending` placeholder carries
/// no body at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// A real message occupies the slot.
    Present,
    /// A gap was detected; the slot is reserved and a repair is outstanding.
    GapPending,
    /// A gap was detected; the slot is reserved, and the repair waits for
    /// the user to ask for it ([`Engine::request_repair`]).
    GapIdle,
    /// The gap could not be repaired (exhausted, expired, or disclaimed by
    /// the sender); the slot is a permanent loss marker.
    Unavailable,
}

/// Completeness of a message's body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionStatus {
    Complete,
    Partial {
        /// Bitmap of fragments present.
        present: u16,
        count: u8,
        /// No further repair will occur; the render is final.
        finalized: bool,
        /// Where the body is missing the rest of itself. Empty when the
        /// body had no room.
        gaps: Gaps,
    },
}

/// A slot as rendered into the arena.
struct Rendered {
    body: BodyRef,
    status: CompletionStatus,
}

/// An idempotent transcript mutation.
#[derive(Clone, Copy, Debug)]
pub struct MessageMutation {
    pub handle: MessageHandle,
    /// Monotonic across all mutations; apply only if newer than the last
    /// applied revision for this handle.
    pub revision: u32,
    pub kind: MutationKind,
}

#[derive(Clone, Copy, Debug)]
pub enum MutationKind {
    /// Create a transcript record.
    Insert {
        conversation: ConversationKey,
        sender: SenderScope,
        direction: Direction,
        message_type: MessageType,
        wire_id: Option<u8>,
        epoch: u16,
        /// Correlates an outbound record with the caller's compose call.
        client_token: Option<u32>,
        sender_handle: Option<BodyRef>,
        regarding: Option<ResolvedRef>,
        bg_color: Option<[u8; 3]>,
        text_color: Option<[u8; 3]>,
        body: BodyRef,
        status: CompletionStatus,
        /// Ordered-slot presence (real message, reserved gap, or lost gap).
        presence: Presence,
        /// This record fills a slot reserved earlier by a gap placeholder, so
        /// it arrived out of order and should be flagged "received late".
        late: bool,
        /// The user should be notified of this record (engine-owned
        /// eligibility: single-frame arrival, fragment completion, or the
        /// fragment notify deadline). Never set for placeholders or control.
        notify: bool,
        /// The message came as an edit of something this receiver could not
        /// identify, and stands as a message of its own.
        unknown_original: bool,
    },
    /// Replace the rendered body (reassembly progress or finalization).
    UpdateBody {
        body: BodyRef,
        status: CompletionStatus,
        /// See [`MutationKind::Insert::late`].
        late: bool,
        /// See [`MutationKind::Insert::notify`].
        notify: bool,
    },
    /// Apply an edit to the referenced original message.
    Edit {
        conversation: ConversationKey,
        /// Who sent the edit: who sent the original, should it not be held.
        sender: SenderScope,
        original: ResolvedRef,
        body: BodyRef,
    },
    /// Mark the referenced original message deleted (empty edit).
    Delete {
        conversation: ConversationKey,
        original: ResolvedRef,
    },
    /// Redraw the slot this handle holds for a missing message. It never
    /// makes a record: the user may have cleared the slot away since, or
    /// the store made room, and it then stays gone.
    Placeholder { presence: Presence },
}

/// What became of one of our frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryState {
    /// It went on the air, or a session setup it waits on did.
    Sent,
    /// The peer's radio acknowledged it.
    Acked,
    /// It went on the air and no acknowledgment came back: it may have
    /// arrived.
    Failed,
    /// It never went out where the peer could read it: it did not arrive.
    Undelivered,
}

/// Why [`Engine::request_repair`] sent nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairRefused {
    /// The engine holds no repair for that message: it arrived, was
    /// disclaimed, or the gap is from before the engine started.
    NotPending,
}

/// A message shown incomplete, as the platform stores it, whose missing
/// fragments a person asks for ([`Engine::request_missing`]).
#[derive(Clone, Copy, Debug)]
pub struct PartialMessage<'a> {
    pub conversation: ConversationKey,
    pub sender: SenderScope,
    /// The sender's full key, which a Group Chat's request is sent to.
    pub sender_key: Option<PublicKey>,
    pub message_id: u8,
    /// The epoch it was stored with: this session's, or a stale one.
    pub epoch: u16,
    pub count: u8,
    /// Bitmap of the fragments shown.
    pub present: u16,
    /// How long ago it arrived.
    pub age_ms: u64,
    /// The newest wire ID stored from the same sender in the conversation.
    pub newest_id: Option<u8>,
    /// The text shown before its first gap ([`Gaps::lead`]).
    pub lead: &'a str,
}

/// Why [`Engine::request_missing`] asked for nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingRefused {
    /// Every fragment is shown.
    Complete,
    /// Nothing is left that a request could bring: every fragment is shown
    /// or was reported unavailable, or the record is not a fragmented
    /// message this engine can reassemble.
    Settled,
    /// Two senders share the stream's hint, so a request could reach the
    /// wrong one.
    Collided,
    /// The sender's full key, which a group request is sent to, is unknown.
    Unaddressable,
    /// No reassembly can be spared for it now.
    Busy,
    /// The sender no longer keeps it: too long ago, or too many messages
    /// since.
    TooOld,
}

/// Whether a person may ask for a message's missing fragments now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingOffer {
    Ask,
    /// They already asked, and the answers are still coming.
    InProgress,
    Refused(MissingRefused),
}

/// How a request for a message's missing fragments ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingOutcome {
    /// Every fragment came.
    Complete,
    /// Some did, and the message shows more of itself.
    Improved,
    /// None did, and the message is as it was.
    NoImprovement,
    /// The sender reported it unavailable.
    Unavailable,
    /// Its reassembly gave way to another.
    Evicted,
    /// What came is not the message shown: its ID now names another.
    Differs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairOutcome {
    Repaired,
    Unavailable,
    Exhausted,
    Expired,
    Unaddressable,
}

/// Application-visible events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    DeliveryStateChanged {
        handle: MessageHandle,
        fragment: Option<u8>,
        /// How many fragments the message went in: 1 for one that went
        /// whole, and 0 for a frame sent again where that was not at hand.
        fragments: u8,
        state: DeliveryState,
    },
    RepairStarted {
        conversation: ConversationKey,
        sender: SenderScope,
        message_id: u8,
        fragment: Option<u8>,
    },
    RepairFinished {
        conversation: ConversationKey,
        sender: SenderScope,
        message_id: u8,
        outcome: RepairOutcome,
    },
    /// A request a person made for a message's missing fragments
    /// ([`Engine::request_missing`]) ended. Each request ends once.
    MissingRequestFinished {
        handle: MessageHandle,
        outcome: MissingOutcome,
    },
    /// The remote sender reported the named frame unavailable.
    MessageUnavailable {
        conversation: ConversationKey,
        sender: SenderScope,
        message_id: u8,
        fragment: Option<u8>,
    },
}

/// Non-fatal observations, surfaced for logging and counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    ParseFailed(ParseError),
    ValidateFailed(ValidateError),
    DuplicateMessage {
        message_id: u8,
    },
    DuplicateFragment {
        message_id: u8,
        fragment: u8,
    },
    /// Conflicting bytes for an already-filled fragment slot were discarded.
    FragmentConflict {
        message_id: u8,
        fragment: u8,
    },
    /// A fragment body above the wire maximum was dropped unstored.
    OversizedFragment {
        message_id: u8,
        fragment: u8,
    },
    /// A fragment count above the wire maximum was dropped unassembled.
    FragmentCountExceeded {
        message_id: u8,
        count: u8,
    },
    /// Fragments of one message disagreed about the fragment count.
    FragmentCountMismatch {
        message_id: u8,
    },
    /// Two known peer keys collide on one source hint; automatic repair is
    /// suppressed for the merged stream.
    HintCollision {
        conversation: ConversationKey,
    },
    /// A reassembly was evicted under memory pressure before completion.
    ReassemblyEvicted {
        message_id: u8,
    },
    /// A stream table was full and its least-recently-active entry evicted.
    StreamEvicted,
    /// An unaccepted sender's message was dropped: every stream it could
    /// have taken belongs to an accepted sender.
    UnacceptedStreamRefused,
    /// Presentation options were duplicated; first occurrences were kept.
    RepeatedPresentationOptions {
        mask: u16,
    },
    /// A continuation fragment carried ignored message-level metadata.
    IgnoredContinuationMetadata {
        message_id: u8,
    },
    /// Presentation options could not be decoded and were dropped; the
    /// message was kept.
    DroppedPresentationOptions {
        mask: u16,
    },
    /// A message was accounted for in its sender's sequence but not
    /// presented.
    NotDisplayed {
        reason: ValidateError,
    },
    /// The render arena or output queue overflowed; see `lost_outputs`.
    OutputOverflow,
    /// An archive result arrived for an unknown request.
    UnknownLookup {
        request_id: u32,
    },
    /// A completely reassembled body failed UTF-8 validation (the spec
    /// validates only after every fragment is present); invalid sequences
    /// were replaced with U+FFFD in the rendered text.
    ReassembledInvalidUtf8 {
        message_id: u8,
    },
    /// A resend request was ignored because an equivalent one was answered
    /// within the coalescing window.
    CoalescedResend {
        message_id: u8,
    },
    /// A resend request was ignored because this node did not assign that
    /// ID lately: it never sent it, sent it before the resend window, or
    /// sent it before it started.
    UnsentResend {
        message_id: u8,
    },
    /// A resend request arrived in a form the engine could not attribute.
    UnattributableResend,
}

/// One drained output: an effect for the platform or an application event.
#[derive(Clone, Debug)]
pub enum Output {
    Transmit(Transmission),
    /// Persist the outbound stream checkpoint *before* transmitting the
    /// frames queued after it.
    ///
    /// Failure contract: outputs are ordered, so the platform sees this
    /// before the [`Output::Transmit`]s it covers. If the write fails, the
    /// platform must drop (not send) those transmissions and resynchronize
    /// via [`Engine::restore`]; sending them anyway risks reusing a wire ID
    /// after the next power cycle without announcing a Sequence Reset.
    StoreCheckpoint {
        conversation: ConversationKey,
        next_id: u8,
        epoch: u16,
    },
    /// Look up resendable outbound material; answer with
    /// [`Engine::archive_result`].
    LookupOutbound {
        request_id: u32,
        conversation: ConversationKey,
        sequence: MessageSequence,
    },
    /// Store resendable material without transmitting it. Emitted when an
    /// edit re-issues the original message ID's archive with the edited
    /// body: a later resend request for that ID must serve the edited
    /// content, never the superseded original.
    StoreArchive {
        key: ArchiveKey,
        payload: heapless::Vec<u8, MAX_FRAME>,
    },
    /// Delete every archived fragment stored under this message ID (the
    /// unfragmented entry included). Precedes the first transmission of
    /// each newly allocated ID and any replacement [`Output::StoreArchive`]s.
    /// A deletion leaves no replacement for the original.
    DeleteArchive {
        conversation: ConversationKey,
        message_id: u8,
    },
    StoreMessage(MessageMutation),
    Event(Event),
    Diagnostic(Diagnostic),
}

/// Result of an outbound archive lookup.
#[derive(Clone, Copy, Debug)]
pub enum ArchiveResult<'a> {
    /// The exact stored payload originally handed to `Transmit`.
    Found {
        payload: &'a [u8],
    },
    Deleted,
    Evicted,
    Unknown,
}

/// Persisted outbound stream checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCheckpoint {
    pub conversation: ConversationKey,
    pub next_id: u8,
    /// Local generation of `next_id`, incremented when that ID wraps.
    pub epoch: u16,
}

/// What the caller wants to send.
#[derive(Clone, Copy, Debug)]
pub enum ComposeIntent<'a> {
    /// Plain text (`status` renders like IRC `/me`).
    Text { body: &'a str, status: bool },
    /// Reply to (`status: false`) or emote about (`status: true`) a message.
    ///
    /// An emote with an empty body withdraws the sender's earlier reaction.
    Reply {
        body: &'a str,
        regarding: RegardingRef,
        status: bool,
    },
    /// Replace a previously composed message's content.
    Edit { original: ComposeRef, body: &'a str },
    /// Delete a previously composed message (empty edit on the wire).
    Delete { original: ComposeRef },
}

impl<'a> ComposeIntent<'a> {
    /// A new message as a person typed it: `/me waves` is status text saying
    /// `waves`, and anything else goes as written. A reply is never read
    /// this way.
    pub fn typed(text: &'a str) -> Self {
        match text
            .strip_prefix("/me ")
            .filter(|body| !body.trim().is_empty())
        {
            Some(body) => Self::Text { body, status: true },
            None => Self::Text {
                body: text,
                status: false,
            },
        }
    }
}

/// Reference to a previously composed original for edits and deletes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeRef {
    /// A message composed by this engine instance.
    Handle(MessageHandle),
    /// A persisted original from an earlier process: the wire ID and epoch
    /// recorded when it was composed. The most recent assignment must
    /// belong to that epoch and lie within the allocated serial half-space.
    /// IDs just before rollover still belong to the preceding epoch.
    Wire { message_id: u8, epoch: u16 },
}

/// What a reply or emote is about.
///
/// Unlike [`ComposeRef`], which only ever names the local stream, a regarding
/// target is usually a message someone else sent, and usually one this
/// process did not witness arrive: reacting to a message read yesterday is
/// the ordinary case, not the exotic one. The wire form therefore carries the
/// direction and—for Group Chats, where the ID alone is meaningless—
/// the target sender's hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegardingRef {
    /// A message this engine instance inserted or composed.
    Handle(MessageHandle),
    /// A persisted message addressed by the coordinates recorded with it.
    ///
    /// `epoch` is checked against the stream when one is live, so a reference
    /// that predates a Sequence Reset is refused rather than mis-targeted.
    /// For an inbound target with no live stream the reference is sent
    /// best-effort: retention is the receiver's business, and the receiving
    /// platform matches unresolved references against its own stored rows.
    Wire {
        message_id: u8,
        direction: Direction,
        /// The target sender's hint. Required for inbound Group Chat
        /// targets, whose wire IDs are only meaningful per member.
        sender_hint: Option<umsh_core::NodeHint>,
        epoch: Option<u16>,
    },
}

/// The stream a regarding target lives on, as far as the wire is concerned.
fn regarding_sender(
    conversation: ConversationKey,
    direction: Direction,
    sender_hint: Option<umsh_core::NodeHint>,
) -> Option<SenderScope> {
    match direction {
        Direction::Outbound => Some(SenderScope::Local),
        Direction::Inbound => match conversation {
            ConversationKey::Direct { peer }
            | ConversationKey::GroupDirect { peer, .. }
            | ConversationKey::Room { room: peer } => Some(SenderScope::Peer(peer)),
            ConversationKey::GroupChat { .. } => sender_hint.map(SenderScope::ClaimedMember),
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeError {
    /// The referenced message's wire ID is no longer in the outbound window.
    UnknownOriginal,
    /// The referenced message could not be resolved to a wire reference.
    UnknownRegarding,
    /// The body needs more than 10 fragments of the frames it goes in.
    TooLarge,
    Encode(crate::EncodeError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveError {
    Parse(ParseError),
    Validate(ValidateError),
}

/// The deterministic text engine.
///
/// `SLOTS`/`PAGES` size the shared reassembly pool (a page is 80 bytes; a
/// full 160-byte fragment consumes two pages).
pub struct Engine<P: TextProfile, const SLOTS: usize = 4, const PAGES: usize = 24> {
    profile: P,
    config: EngineConfig,
    local_key: PublicKey,
    jitter: JitterSource,
    outbound: FnvIndexMap<ConversationKey, OutboundStream, 8>,
    /// Sequence continuity for conversations outside the active `outbound`
    /// map: restored checkpoints not yet composed to, and streams demoted by
    /// eviction. Reactivation resumes from here instead of resetting.
    cold_checkpoints: heapless::Vec<(ConversationKey, u8, u16), 24>,
    inbound: FnvIndexMap<StreamKey, InboundStream, 16>,
    pool: ReassemblyPool<SLOTS, PAGES>,
    outputs: Deque<Output, 32>,
    arena: [u8; ARENA_SIZE],
    arena_used: usize,
    next_handle: u32,
    next_transmission: u32,
    next_request: u32,
    revision: u32,
    /// A display name attached to our own group messages.
    ///
    /// A multicast reaches members who may hold no identity for us at all—
    /// the wire carries only a 3-byte hint—so a group message says who sent
    /// it or arrives anonymous. Unicast never needs it: the recipient
    /// authenticated us by key.
    local_handle: heapless::String<24>,
    lookups: heapless::Vec<PendingLookup, 8>,
    coalesce: CoalesceRing,
    in_flight: heapless::Vec<InFlightFrame, 16>,
    /// The platform has reported transport progress at least once, so
    /// `in_flight` reflects real frame lifecycles rather than merely
    /// emissions that were never confirmed either way.
    saw_transmit_report: bool,
    /// Re-fetches that ended lately, and when: answers still on their way
    /// are dropped rather than shown as a message of their own.
    ended_refetches: Deque<EndedRefetch, 8>,
    lost_outputs: u32,
    /// A change of standing has yet to restore the unaccepted senders'
    /// shares (see [`Engine::set_standing`]).
    restanding: bool,
}

/// The message and fragment a frame carries, for word of it to be
/// reported against.
#[derive(Clone, Copy, Debug)]
struct Track {
    handle: MessageHandle,
    fragment: Option<u8>,
    /// See [`Event::DeliveryStateChanged::fragments`].
    fragments: u8,
}

/// A tracked outbound frame between `Transmit` emission and its terminal
/// delivery report.
#[derive(Clone, Copy, Debug)]
struct InFlightFrame {
    transmission_id: u32,
    handle: MessageHandle,
    fragment: Option<u8>,
    /// See [`Event::DeliveryStateChanged::fragments`].
    fragments: u8,
    /// Archive coordinates, used to coalesce resend requests that arrive
    /// around this frame's own transmission.
    archive: Option<ArchiveKey>,
    /// Whether an acknowledgment will ever follow. Only a unicast to a
    /// peer earns one; a multicast is answered by nobody, so `Sent` is the
    /// last word its transport will ever say about it and the frame has to
    /// retire there or it retires never.
    expects_ack: bool,
}

impl<P: TextProfile, const SLOTS: usize, const PAGES: usize> Engine<P, SLOTS, PAGES> {
    /// `jitter_seed` drives group-repair desynchronization only; it is
    /// scheduling randomness, not security material.
    pub fn new(profile: P, local_key: PublicKey, config: EngineConfig, jitter_seed: u64) -> Self {
        Self {
            profile,
            config,
            local_key,
            jitter: JitterSource::new(jitter_seed),
            outbound: FnvIndexMap::new(),
            cold_checkpoints: heapless::Vec::new(),
            inbound: FnvIndexMap::new(),
            pool: ReassemblyPool::new(),
            outputs: Deque::new(),
            arena: [0; ARENA_SIZE],
            arena_used: 0,
            next_handle: 1,
            next_transmission: 1,
            next_request: 1,
            revision: 1,
            local_handle: heapless::String::new(),
            lookups: heapless::Vec::new(),
            coalesce: CoalesceRing::default(),
            in_flight: heapless::Vec::new(),
            saw_transmit_report: false,
            ended_refetches: Deque::new(),
            lost_outputs: 0,
            restanding: false,
        }
    }

    /// Return to the state [`Engine::new`] builds, in place: an engine is
    /// far too large to build on the stack and move.
    pub fn reset(
        &mut self,
        profile: P,
        local_key: PublicKey,
        config: EngineConfig,
        jitter_seed: u64,
    ) {
        // Named in full, so that a field added later cannot be missed.
        let Self {
            profile: profile_now,
            config: config_now,
            local_key: local_key_now,
            jitter,
            outbound,
            cold_checkpoints,
            inbound,
            pool,
            outputs,
            arena,
            arena_used,
            next_handle,
            next_transmission,
            next_request,
            revision,
            local_handle,
            lookups,
            coalesce,
            in_flight,
            saw_transmit_report,
            ended_refetches,
            lost_outputs,
            restanding,
        } = self;
        *profile_now = profile;
        *config_now = config;
        *local_key_now = local_key;
        *jitter = JitterSource::new(jitter_seed);
        outbound.clear();
        cold_checkpoints.clear();
        inbound.clear();
        pool.clear();
        outputs.clear();
        arena.fill(0);
        *arena_used = 0;
        *next_handle = 1;
        *next_transmission = 1;
        *next_request = 1;
        *revision = 1;
        local_handle.clear();
        lookups.clear();
        coalesce.clear();
        in_flight.clear();
        *saw_transmit_report = false;
        ended_refetches.clear();
        *lost_outputs = 0;
        *restanding = false;
    }

    /// Drain the next output. The render arena resets when this returns
    /// `None`, invalidating previously returned [`BodyRef`]s.
    pub fn poll_output(&mut self) -> Option<Output> {
        let output = self.outputs.pop_front();
        if output.is_none() {
            self.arena_used = 0;
        }
        output
    }

    /// Set the display name carried on our own group messages.
    ///
    /// Truncated to the wire limit on a character boundary. An empty name
    /// clears it, and group messages then go out unnamed—recipients see
    /// only the claimed hint.
    pub fn set_local_handle(&mut self, handle: &str) {
        self.local_handle.clear();
        for character in handle.chars() {
            if self.local_handle.push(character).is_err() {
                break;
            }
        }
    }

    /// Resolve a [`BodyRef`] to its UTF-8 text.
    pub fn body(&self, body: &BodyRef) -> &str {
        let start = body.offset as usize;
        let end = start + body.len as usize;
        core::str::from_utf8(&self.arena[start..end]).unwrap_or("")
    }

    /// Outputs dropped because the queue overflowed (platform drained too
    /// slowly). Nonzero values warrant a resync from persistent storage.
    pub fn lost_outputs(&self) -> u32 {
        self.lost_outputs
    }

    // ------------------------------------------------------------------
    // Commands
    // ------------------------------------------------------------------

    /// Seed outbound stream continuity from persisted checkpoints.
    /// Restored conversations resume their sequence at first use.
    ///
    /// Continuity is tracked in memory for 8 active plus 24 cold
    /// conversations. Pass checkpoints **oldest-first**: when more are
    /// supplied than the cold stash holds, the earliest entries are the
    /// ones displaced. A conversation without retained continuity (never
    /// restored, or displaced past the bound) starts a fresh epoch and
    /// announces a lazy Sequence Reset—safe by design, at the cost of
    /// receivers re-baselining that stream.
    pub fn restore(&mut self, checkpoints: &[StreamCheckpoint], _now_ms: u64) {
        for checkpoint in checkpoints {
            self.stash_checkpoint(
                checkpoint.conversation,
                checkpoint.next_id,
                checkpoint.epoch,
            );
        }
    }

    /// A stored checkpoint for a conversation about to be composed to. It
    /// seeds the conversation's continuity only when the engine holds none,
    /// in an active stream or the cold stash, so that a stream displaced
    /// past the bound resumes its stored sequence rather than announcing a
    /// Sequence Reset.
    pub fn recall(&mut self, checkpoint: &StreamCheckpoint) {
        let conversation = checkpoint.conversation;
        if self.outbound.contains_key(&conversation)
            || self
                .cold_checkpoints
                .iter()
                .any(|(key, _, _)| *key == conversation)
        {
            return;
        }
        self.stash_checkpoint(conversation, checkpoint.next_id, checkpoint.epoch);
    }

    /// The longest body a message composed into `conversation` within
    /// `budget` (see [`Engine::compose_within`]) may have, for a composer to
    /// bound its input by. It holds whatever the message replies to or
    /// edits, so a plain message may have a few bytes more.
    pub fn max_body_len(&self, conversation: &ConversationKey, budget: usize) -> usize {
        let (sender_handle, regarding) = match conversation {
            ConversationKey::GroupChat { .. } => (
                (!self.local_handle.is_empty()).then_some(self.local_handle.as_str()),
                Regarding::Multicast {
                    message_id: u8::MAX,
                    source_prefix: umsh_core::NodeHint([u8::MAX; 3]),
                },
            ),
            _ => (
                None,
                Regarding::Unicast {
                    message_id: u8::MAX,
                },
            ),
        };
        let widest = TextMessage {
            message_type: MessageType::Status,
            sender_handle,
            sequence: Some(MessageSequence::unfragmented(u8::MAX)),
            sequence_reset: true,
            regarding: Some(regarding),
            editing: Some(u8::MAX),
            ..TextMessage::basic("")
        };
        FrameRoom::of(&widest, budget).map_or(0, |room| room.max_body_len())
    }

    /// Compose and queue an outbound message, within the [`MAX_FRAME`]
    /// default budget (see [`Engine::compose_within`]).
    pub fn compose(
        &mut self,
        conversation: ConversationKey,
        client_token: u32,
        intent: ComposeIntent<'_>,
        now_ms: u64,
    ) -> Result<MessageHandle, ComposeError> {
        self.compose_within(conversation, client_token, intent, MAX_FRAME, now_ms)
    }

    /// Compose and queue an outbound message. Returns the stable handle of
    /// the affected transcript record.
    ///
    /// `budget` is the most encoded text payload one frame to the
    /// conversation carries, without its payload-type byte: what the
    /// transport's capacity for the destination leaves. Fragments are sized
    /// to it, and so is the archived replacement an edit leaves. It is held
    /// to [`MAX_FRAME`].
    pub fn compose_within(
        &mut self,
        conversation: ConversationKey,
        client_token: u32,
        intent: ComposeIntent<'_>,
        budget: usize,
        now_ms: u64,
    ) -> Result<MessageHandle, ComposeError> {
        let budget = budget.min(MAX_FRAME);
        let (body, status_type, regarding_target, edit_original) = match intent {
            ComposeIntent::Text { body, status } => (body, status, None, None),
            ComposeIntent::Reply {
                body,
                status,
                regarding,
            } => (body, status, Some(regarding), None),
            ComposeIntent::Edit { original, body } => (body, false, None, Some(original)),
            ComposeIntent::Delete { original } => ("", false, None, Some(original)),
        };
        if body.len() > REASSEMBLED_BODY_MAX {
            return Err(ComposeError::TooLarge);
        }

        // Wire references may target a stream restored from a checkpoint
        // that has not composed yet in this process; materialize it first so
        // its epoch is available for validation.
        self.ensure_outbound(conversation, now_ms);
        // Resolve references before allocating a wire ID.
        let (regarding, regarding_ref) = match regarding_target {
            None => (None, None),
            Some(target) => {
                let (wire, resolved) = self.resolve_regarding(conversation, target)?;
                (Some(wire), Some(resolved))
            }
        };
        let editing = match edit_original {
            None => None,
            Some(ComposeRef::Handle(handle)) => {
                let stream = self.outbound.get(&conversation).expect("just ensured");
                Some(
                    stream
                        .refs
                        .lookup_handle(handle)
                        .filter(|&id| stream.can_reference(id, None))
                        .ok_or(ComposeError::UnknownOriginal)?,
                )
            }
            Some(ComposeRef::Wire { message_id, epoch }) => {
                let stream = self.outbound.get(&conversation).expect("just ensured");
                if !stream.can_reference(message_id, Some(epoch)) {
                    return Err(ComposeError::UnknownOriginal);
                }
                Some(message_id)
            }
        };

        let stream = self.outbound.get(&conversation).expect("just ensured");
        let message_id = stream.next_id;
        let announce_reset = stream.announce_reset;
        // ID 255 belongs to the generation before the checkpoint wraps.
        let epoch = stream.epoch;
        let previous_edit = editing.and_then(|original| stream.latest_edit(original));

        let message_type = if status_type {
            MessageType::Status
        } else {
            MessageType::Basic
        };
        // Named only where the recipient may not know us. A unicast peer
        // authenticated us by key, so spending airtime on a name there would
        // repeat what the frame already proves.
        //
        // Copied out rather than borrowed: encoding needs `&mut self`.
        let handle_bytes: heapless::String<24> = match conversation {
            ConversationKey::GroupChat { .. } => self.local_handle.clone(),
            _ => heapless::String::new(),
        };
        let sender_handle = (!handle_bytes.is_empty()).then(|| handle_bytes.as_str());
        let template = TextMessage {
            message_type,
            sender_handle,
            sequence: Some(MessageSequence::unfragmented(message_id)),
            sequence_reset: announce_reset,
            regarding,
            editing,
            bg_color: None,
            text_color: None,
            group_resend: false,
            extensions: Default::default(),
            body: body.as_bytes(),
        };

        let handle = self.alloc_handle();
        self.encode_and_queue(conversation, handle, &template, message_id, budget, now_ms)?;

        // Record the mapping only for original messages; edit IDs must not
        // become reference targets. They do get remembered as aliases, so a
        // peer that references the edit still reaches the original.
        let stream = self.outbound.get_mut(&conversation).expect("present");
        match editing {
            None => stream.refs.record(message_id, handle),
            Some(original_id) => {
                stream.edit_refs.record(message_id, original_id);
            }
        }

        // Superseded content must never re-air. Retire the original ID's
        // archived material; for an edit, re-issue it under the same ID with
        // the edited body so a resend request serves current content (a
        // delete leaves it empty, answered as Message Unavailable). The
        // delete goes first so stale fragments of a differently fragmented
        // original can never be served alongside the replacement.
        if let Some(original_id) = editing {
            if let Some(edit_id) = previous_edit {
                self.retire_archive(conversation, edit_id);
            }
            self.retire_archive(conversation, original_id);
            if !body.is_empty() {
                self.archive_replacement(conversation, original_id, body.as_bytes(), budget);
            }
        }

        // Emit the transcript mutation.
        self.reclaim_arena(body.len());
        let body_ref = self
            .arena_store(body)
            .unwrap_or(BodyRef { offset: 0, len: 0 });
        // A wire-referenced original has no live handle in this process; the
        // platform resolves the exported reference against its own persisted
        // rows for the local sender's stream.
        let original_ref = edit_original.map(|original| match original {
            ComposeRef::Handle(handle) => ResolvedRef::Handle(handle),
            ComposeRef::Wire { message_id, .. } => {
                ResolvedRef::Unresolved(crate::model::WireRef::SenderScoped {
                    sender: SenderScope::Local,
                    message_id,
                })
            }
        });
        let kind = match (original_ref, body.is_empty()) {
            (Some(original), true) => MutationKind::Delete {
                conversation,
                original,
            },
            (Some(original), false) => MutationKind::Edit {
                conversation,
                sender: SenderScope::Local,
                original,
                body: body_ref,
            },
            (None, _) => MutationKind::Insert {
                conversation,
                sender: SenderScope::Local,
                direction: Direction::Outbound,
                message_type,
                wire_id: Some(message_id),
                epoch,
                client_token: Some(client_token),
                sender_handle: None,
                regarding: regarding_ref,
                bg_color: None,
                text_color: None,
                body: body_ref,
                status: CompletionStatus::Complete,
                presence: Presence::Present,
                late: false,
                notify: false,
                unknown_original: false,
            },
        };
        self.emit_mutation(handle, kind);
        Ok(handle)
    }

    /// Feed one MAC-validated received text payload (without the
    /// payload-type byte) through the engine.
    ///
    /// `sender_full_key` resolves a claimed multicast member to a full public
    /// key when the platform knows it; it is required for that sender's
    /// streams to be repairable.
    ///
    /// The sender is taken as accepted; see [`Engine::receive_with_standing`].
    pub fn receive(
        &mut self,
        envelope: &Envelope,
        sender_full_key: Option<PublicKey>,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(), ReceiveError> {
        self.receive_with_standing(
            envelope,
            sender_full_key,
            payload,
            Standing::Accepted,
            now_ms,
        )
    }

    /// [`Engine::receive`] from a sender of the given `standing` (see
    /// [`crate::requests`]). It is recorded on the conversation's stream,
    /// which [`Engine::set_standing`] also updates.
    pub fn receive_with_standing(
        &mut self,
        envelope: &Envelope,
        sender_full_key: Option<PublicKey>,
        payload: &[u8],
        standing: Standing,
        now_ms: u64,
    ) -> Result<(), ReceiveError> {
        let (message, info) = codec::parse_with_info(payload).map_err(|error| {
            self.push_output(Output::Diagnostic(Diagnostic::ParseFailed(error)));
            ReceiveError::Parse(error)
        })?;
        let (validated, notes) = validate::validate(&self.profile, envelope, &message, &info)
            .map_err(|error| {
                self.push_output(Output::Diagnostic(Diagnostic::ValidateFailed(error)));
                ReceiveError::Validate(error)
            })?;
        if notes.repeated_presentation_mask != 0 {
            self.push_output(Output::Diagnostic(
                Diagnostic::RepeatedPresentationOptions {
                    mask: notes.repeated_presentation_mask,
                },
            ));
        }
        if notes.dropped_presentation_mask != 0 {
            self.push_output(Output::Diagnostic(Diagnostic::DroppedPresentationOptions {
                mask: notes.dropped_presentation_mask,
            }));
        }

        match validated {
            Validated::Content(content) => {
                if notes.ignored_continuation_metadata
                    && let Some(sequence) = content.sequence
                {
                    self.push_output(Output::Diagnostic(
                        Diagnostic::IgnoredContinuationMetadata {
                            message_id: sequence.message_id,
                        },
                    ));
                }
                if let Some(reason) = content.undisplayable {
                    self.push_output(Output::Diagnostic(Diagnostic::NotDisplayed { reason }));
                }
                self.receive_content(envelope, sender_full_key, &content, standing, now_ms);
            }
            Validated::ResendRequest {
                sequence,
                group_resend,
            } => self.receive_resend_request(envelope, sequence, group_resend, now_ms),
            Validated::Unavailable { sequence } => {
                self.receive_unavailable(envelope, sequence, now_ms)
            }
        }
        Ok(())
    }

    /// Report transport progress for a previously emitted transmission.
    /// The message and fragment an in-flight transmission carries, until its
    /// terminal [`Self::transmit_update`].
    pub fn in_flight_frame(&self, transmission_id: u32) -> Option<(MessageHandle, Option<u8>)> {
        self.in_flight
            .iter()
            .find(|frame| frame.transmission_id == transmission_id)
            .map(|frame| (frame.handle, frame.fragment))
    }

    pub fn transmit_update(&mut self, transmission_id: u32, state: DeliveryState, now_ms: u64) {
        self.saw_transmit_report = true;
        let Some(position) = self
            .in_flight
            .iter()
            .position(|frame| frame.transmission_id == transmission_id)
        else {
            return;
        };
        let frame = self.in_flight[position];
        self.push_output(Output::Event(Event::DeliveryStateChanged {
            handle: frame.handle,
            fragment: frame.fragment,
            fragments: frame.fragments,
            state,
        }));
        // `Sent` is not terminal for a frame that is still waiting to be
        // acknowledged, but it is the whole story for one that never will
        // be. Holding a multicast here forever would make this node refuse
        // every resend request for it—the one thing a group member has no
        // other way to recover from.
        let terminal = match state {
            DeliveryState::Acked | DeliveryState::Failed | DeliveryState::Undelivered => true,
            DeliveryState::Sent => !frame.expects_ack,
        };
        if terminal {
            self.in_flight.remove(position);
        }
        let _ = now_ms;
    }

    /// The conversation an unanswered [`Output::LookupOutbound`] asked for
    /// material of: where the answer goes, and so what it is sized to.
    pub fn lookup_conversation(&self, request_id: u32) -> Option<ConversationKey> {
        self.lookups
            .iter()
            .find(|lookup| lookup.request_id == request_id)
            .map(|lookup| lookup.conversation)
    }

    /// Answer a previously emitted `LookupOutbound` effect, within the
    /// [`MAX_FRAME`] default budget (see [`Engine::archive_result_within`]).
    pub fn archive_result(&mut self, request_id: u32, result: ArchiveResult<'_>, now_ms: u64) {
        self.archive_result_within(request_id, result, MAX_FRAME, now_ms);
    }

    /// Answer a previously emitted `LookupOutbound` effect. `budget` is the
    /// most encoded text payload one frame to the requested material's
    /// destination carries now (see [`Engine::compose_within`]): stored
    /// material that no longer fits it is answered as unavailable.
    pub fn archive_result_within(
        &mut self,
        request_id: u32,
        result: ArchiveResult<'_>,
        budget: usize,
        now_ms: u64,
    ) {
        let Some(position) = self
            .lookups
            .iter()
            .position(|lookup| lookup.request_id == request_id)
        else {
            self.push_output(Output::Diagnostic(Diagnostic::UnknownLookup { request_id }));
            return;
        };
        let lookup = self.lookups.remove(position);
        let destination = destination_for(&lookup.conversation);

        match result {
            ArchiveResult::Found { payload } if payload.len() <= budget.min(MAX_FRAME) => {
                let mut frame = heapless::Vec::new();
                let _ = frame.extend_from_slice(payload);
                // A request for fragment zero that a 1-byte request fell back
                // to learns the message's fragment count from the frame.
                let fragment = if lookup.fallback_tried {
                    codec::parse(payload)
                        .ok()
                        .and_then(|message| message.sequence)
                        .and_then(|sequence| sequence.fragment)
                } else {
                    lookup.sequence.fragment
                };
                let track =
                    self.outbound_track(&lookup.conversation, lookup.sequence.message_id, fragment);
                self.queue_transmit(destination, None, frame, track);
            }
            ArchiveResult::Unknown if lookup.reply.fragment.is_none() && !lookup.fallback_tried => {
                // No whole message is stored under that ID: it may have been
                // fragmented, and a 1-byte request for one is answered with
                // fragment zero (UEP-0020 §resend-request).
                let request_id = self.next_request;
                self.next_request = self.next_request.wrapping_add(1);
                let sequence = MessageSequence {
                    message_id: lookup.reply.message_id,
                    fragment: Some(Fragment { index: 0, count: 2 }),
                };
                let _ = self.lookups.push(PendingLookup {
                    request_id,
                    sequence,
                    fallback_tried: true,
                    ..lookup
                });
                self.push_output(Output::LookupOutbound {
                    request_id,
                    conversation: lookup.conversation,
                    sequence,
                });
                return;
            }
            _ => {
                // Deleted, evicted, unknown, or oversized stored material:
                // answer Message Unavailable for the requested frame.
                let response = TextMessage {
                    message_type: MessageType::MessageUnavailable,
                    sequence: Some(lookup.reply),
                    ..TextMessage::basic("")
                };
                let mut buffer = [0u8; MAX_FRAME];
                if let Ok(len) = codec::encode(&response, &mut buffer) {
                    let mut frame = heapless::Vec::new();
                    let _ = frame.extend_from_slice(&buffer[..len]);
                    self.queue_transmit(destination, None, frame, None);
                }
            }
        }
        self.coalesce
            .record(lookup.conversation, &lookup.reply, now_ms);
    }

    /// Send one of our frames again, as the archive keeps it under `key`:
    /// a manual retry, where a resend request is a peer's. `handle` is the
    /// message it belongs to, which must still hold the key's wire ID in
    /// the outbound window: then the archived frame is that message's, and
    /// word of it settles what an earlier failure left open. Returns
    /// whether the frame was queued.
    pub fn retransmit(&mut self, key: &ArchiveKey, handle: MessageHandle, payload: &[u8]) -> bool {
        let holder = self
            .outbound
            .get(&key.conversation)
            .and_then(|stream| stream.refs.lookup(key.message_id));
        if holder != Some(handle) || payload.len() > MAX_FRAME {
            return false;
        }
        let mut frame = heapless::Vec::new();
        let _ = frame.extend_from_slice(payload);
        // Already archived, so not offered for archiving again.
        self.queue_transmit(
            destination_for(&key.conversation),
            None,
            frame,
            Some(Track {
                handle,
                fragment: key.fragment,
                fragments: if key.fragment.is_some() { 0 } else { 1 },
            }),
        );
        true
    }

    /// Take back one of our messages that an earlier engine sent, as the
    /// store keeps it: `message_id` in `epoch` of the conversation's
    /// outbound stream. It gets a handle again, so that
    /// [`Engine::retransmit`] can send it and word of it is reported.
    /// `None` when the stream has moved past it—another epoch, a Sequence
    /// Reset to come, or more messages since than the stream maps—or when
    /// some message already holds the ID.
    pub fn adopt(
        &mut self,
        conversation: ConversationKey,
        message_id: u8,
        epoch: u16,
        now_ms: u64,
    ) -> Option<MessageHandle> {
        let (next_id, current, continues) = match self.outbound.get(&conversation) {
            Some(stream) => (stream.next_id, stream.epoch, !stream.announce_reset),
            None => self
                .cold_checkpoints
                .iter()
                .find(|(key, _, _)| *key == conversation)
                .map(|&(_, next_id, epoch)| (next_id, epoch, true))?,
        };
        let behind = usize::from(next_id.wrapping_sub(message_id));
        if !continues
            || sequence::assigned_epoch(next_id, current, message_id) != epoch
            || !(1..=sequence::REF_WINDOW).contains(&behind)
        {
            return None;
        }
        self.ensure_outbound(conversation, now_ms);
        let held = self
            .outbound
            .get(&conversation)
            .is_none_or(|stream| stream.refs.lookup(message_id).is_some());
        if held {
            return None;
        }
        let handle = self.alloc_handle();
        let stream = self.outbound.get_mut(&conversation)?;
        stream.refs.record(message_id, handle);
        Some(handle)
    }

    /// What a re-sent frame is tracked against: the original outbound
    /// message's handle, so its acknowledgment reaches the original rather
    /// than a throwaway handle. Nothing once the message has aged out of
    /// the outbound window.
    fn outbound_track(
        &self,
        conversation: &ConversationKey,
        message_id: u8,
        fragment: Option<Fragment>,
    ) -> Option<Track> {
        self.outbound
            .get(conversation)
            .and_then(|stream| stream.refs.lookup(message_id))
            .map(|handle| Track {
                handle,
                fragment: fragment.map(|fragment| fragment.index),
                fragments: fragment.map_or(1, |fragment| fragment.count),
            })
    }

    /// Advance timers: reassembly expiry, notify deadlines, repair scheduling.
    pub fn tick(&mut self, now_ms: u64) {
        self.expire_slots(now_ms);
        self.notify_deadlines(now_ms);
        self.schedule_fragment_repairs(now_ms);
        self.transmit_due_repairs(now_ms);
    }

    /// Notify the host about a fragmented message that has stalled incomplete
    /// past the notify deadline (`first_fragment_ms + fragment_notify_ms`),
    /// emitting one partial-body update flagged for notification. Completion
    /// notifies earlier via `publish_slot`; the `notified` bit fires once.
    fn notify_deadlines(&mut self, now_ms: u64) {
        for index in 0..SLOTS {
            let due = self.pool.slots[index].as_ref().is_some_and(|slot| {
                slot.announced
                    && !slot.notified
                    && !slot.is_complete()
                    && now_ms >= slot.created_ms + self.config.fragment_notify_ms
            });
            if !due {
                continue;
            }
            // Not yet notified, so the next tick tries again.
            let Some(Rendered { body, status }) = self.try_render_to_arena(index, false) else {
                break;
            };
            let slot = self.pool.slots[index].as_mut().expect("occupied");
            slot.notified = true;
            let handle = slot.handle;
            self.emit_mutation(
                handle,
                MutationKind::UpdateBody {
                    body,
                    status,
                    late: false,
                    notify: true,
                },
            );
        }
    }

    // ------------------------------------------------------------------
    // Content path
    // ------------------------------------------------------------------

    fn receive_content(
        &mut self,
        envelope: &Envelope,
        sender_full_key: Option<PublicKey>,
        content: &validate::ContentMessage<'_>,
        standing: Standing,
        now_ms: u64,
    ) {
        let key = StreamKey {
            conversation: envelope.conversation,
            sender: envelope.sender,
        };
        if !self.ensure_inbound(key, standing, now_ms) {
            self.push_output(Output::Diagnostic(Diagnostic::UnacceptedStreamRefused));
            return;
        }
        let stream = self.inbound.get_mut(&key).expect("just ensured");
        stream.last_active_ms = now_ms;

        // Hint-collision containment.
        if let Some(full_key) = sender_full_key {
            match stream.sender_key {
                None => stream.sender_key = Some(full_key),
                Some(existing) if existing != full_key => {
                    if !stream.collided {
                        stream.collided = true;
                        let conversation = envelope.conversation;
                        self.push_output(Output::Diagnostic(Diagnostic::HintCollision {
                            conversation,
                        }));
                    }
                }
                Some(_) => {}
            }
        }

        // An answer to a re-fetch is a message the stream accounted for
        // long ago: it neither resets the stream nor moves its sequence.
        if let Some(sequence) = content.sequence
            && self.refetch_ended(&key, sequence.message_id, now_ms)
        {
            self.push_output(Output::Diagnostic(Diagnostic::DuplicateFragment {
                message_id: sequence.message_id,
                fragment: sequence.fragment.map_or(0, |fragment| fragment.index),
            }));
            return;
        }
        if let Some(sequence) = content.sequence
            && let Some(fragment) = sequence.fragment
            && self.refetch_slot(&key, sequence.message_id).is_some()
        {
            if let Some(stream) = self.inbound.get_mut(&key) {
                stream.cancel_pending(sequence.message_id, Some(fragment.index));
            }
            self.receive_fragment(
                envelope,
                content,
                key,
                sequence.message_id,
                fragment,
                now_ms,
            );
            return;
        }

        let sequence = content.sequence;
        if content.sequence_reset {
            let repeated_id = sequence.is_some_and(|sequence| {
                self.inbound
                    .get(&key)
                    .is_some_and(|stream| stream.seen.contains(sequence.message_id))
            });
            if !repeated_id {
                let stream = self.inbound.get_mut(&key).expect("present");
                // The arriving message itself establishes the new baseline
                // below. A retransmitted reset-bearing ID is still a
                // duplicate; applying its reset again would erase the very
                // state needed to suppress it.
                let orphans: heapless::Vec<(u8, MessageHandle), 8> = stream
                    .pending
                    .iter()
                    .filter_map(|pending| pending.handle.map(|h| (pending.message_id, h)))
                    .collect();
                stream.reset_epoch(None);
                self.drop_stream_slots(&key, now_ms);
                for (missing, handle) in orphans {
                    self.flip_placeholder_unavailable(key, missing, handle);
                }
            }
        }

        let Some(sequence) = sequence else {
            if content.undisplayable.is_some() {
                return;
            }
            // Unsequenced: display-only, unreferencable, no dedup possible.
            self.insert_content(
                envelope,
                content,
                None,
                CompletionStatus::Complete,
                false,
                true,
                None,
                now_ms,
            );
            return;
        };
        let id = sequence.message_id;

        // Sequence-window accounting (shared by fragments and whole
        // messages; fragment dedup happens against the slot bitmap).
        let stream = self.inbound.get_mut(&key).expect("present");
        let mut first_sighting = true;
        match stream.baseline {
            None => {
                stream.baseline = Some(id);
                stream.refs.retire(id);
                stream.seen.insert(id);
            }
            Some(baseline) => match classify(baseline, id) {
                SerialClass::Baseline => first_sighting = false,
                SerialClass::Older(_) => {
                    if stream.seen.contains(id) {
                        first_sighting = false;
                    } else {
                        stream.seen.insert(id);
                    }
                }
                SerialClass::Newer(delta) => {
                    let gap = delta - 1;
                    let collided = stream.collided;
                    let epoch = stream.epoch;
                    let unaccepted = stream.unaccepted;
                    // Before the gap's placeholders are recorded.
                    let outdated = stream.advance(baseline, delta);
                    stream.seen.insert(id);
                    for repair in outdated {
                        if let Some(handle) = repair.handle {
                            self.flip_placeholder_unavailable(key, repair.message_id, handle);
                        }
                    }
                    let can_repair = gap > 0
                        && gap <= self.config.max_auto_repair_gap
                        && !collided
                        && content.sequence.is_some();
                    if can_repair {
                        let group_chat =
                            matches!(envelope.conversation, ConversationKey::GroupChat { .. });
                        // A group gap is repaired on its own only by a member
                        // that spoke lately, and later the longer ago that
                        // was; anyone else holds it for the user. So is
                        // every gap of an unaccepted sender's.
                        let delay = if unaccepted {
                            None
                        } else if group_chat {
                            self.group_repair_delay(&envelope.conversation, now_ms)
                        } else {
                            Some(0)
                        };
                        let budget = self.repair_budget(&envelope.conversation);
                        let base_deadline = now_ms.saturating_add(self.config.reorder_grace_ms);
                        for step in 1..=gap {
                            // A placeholder is only shown for a gap the
                            // engine will go on to repair or retire; one
                            // with no repair entry would spin forever.
                            if self.inbound.get(&key).expect("present").pending.is_full() {
                                break;
                            }
                            let missing = baseline.wrapping_add(step);
                            let deadline = delay.map(|delay| {
                                let jitter = if group_chat {
                                    self.jitter.jitter_ms(self.config.group_jitter_ms)
                                } else {
                                    0
                                };
                                base_deadline + delay + jitter
                            });
                            let presence = if deadline.is_some() {
                                Presence::GapPending
                            } else {
                                Presence::GapIdle
                            };
                            // Reserve the ordered slot now, at the live edge:
                            // the backfilled frame fills this same handle in
                            // place instead of landing at the transcript
                            // bottom. Emitted *before* the triggering
                            // message's Insert so its rowid sorts above.
                            let placeholder =
                                self.emit_gap_placeholder(key, missing, epoch, presence);
                            let stream = self.inbound.get_mut(&key).expect("present");
                            let _ = stream.pending.push(PendingRepair {
                                message_id: missing,
                                fragment: None,
                                deadline_ms: deadline,
                                attempts: 0,
                                manual: false,
                                budget,
                                handle: Some(placeholder),
                            });
                        }
                    }
                }
                SerialClass::Ambiguous => {
                    // Re-baseline without backfill or epoch change; any
                    // outstanding gap placeholders can no longer be repaired.
                    let orphans: heapless::Vec<(u8, MessageHandle), 8> = stream
                        .pending
                        .iter()
                        .filter_map(|pending| pending.handle.map(|h| (pending.message_id, h)))
                        .collect();
                    stream.seen.clear();
                    stream.refs.clear();
                    stream.edit_refs.clear();
                    stream.pending.clear();
                    stream.baseline = Some(id);
                    stream.seen.insert(id);
                    for (missing, handle) in orphans {
                        self.flip_placeholder_unavailable(key, missing, handle);
                    }
                }
            },
        }

        // A fragmented ID may legitimately appear many times while its slot
        // is open, once per distinct fragment and again for repairs. After
        // completion, expiry, or eviction closes that slot, however, any
        // already-seen fragment is late duplicate traffic. Never let it open
        // a second slot and render the same logical message again.
        if let Some(fragment) = sequence.fragment {
            let epoch = self.inbound.get(&key).expect("present").epoch;
            if !first_sighting && self.pool.find_slot(&key, epoch, id).is_none() {
                self.push_output(Output::Diagnostic(Diagnostic::DuplicateFragment {
                    message_id: id,
                    fragment: fragment.index,
                }));
                return;
            }
        }

        // An arrival satisfies pending repair for its frame.
        let stream = self.inbound.get_mut(&key).expect("present");
        let fragment_index = sequence.fragment.map(|fragment| fragment.index);
        let was_repairing = stream
            .pending
            .iter()
            .any(|pending| pending.message_id == id && pending.attempts > 0);
        // It fills the slot held for it, which may have left the ring of
        // recent references since.
        let held = stream
            .pending
            .iter()
            .find(|pending| pending.message_id == id && pending.fragment.is_none())
            .and_then(|pending| pending.handle);
        if let Some(handle) = held
            && stream.refs.lookup(id).is_none()
        {
            stream.refs.record(id, handle);
        }
        stream.cancel_pending(id, fragment_index);
        if was_repairing && sequence.fragment.is_none() {
            self.push_output(Output::Event(Event::RepairFinished {
                conversation: key.conversation,
                sender: key.sender,
                message_id: id,
                outcome: RepairOutcome::Repaired,
            }));
        }

        if content.undisplayable.is_some() {
            self.retire_undisplayable(key, id, first_sighting);
            return;
        }

        match sequence.fragment {
            Some(fragment) => {
                self.receive_fragment(envelope, content, key, id, fragment, now_ms);
            }
            None => {
                if !first_sighting {
                    self.push_output(Output::Diagnostic(Diagnostic::DuplicateMessage {
                        message_id: id,
                    }));
                    return;
                }
                self.receive_single_frame(envelope, content, key, id, now_ms);
            }
        }
    }

    /// The leading frame of a message this receiver will not present has
    /// been accounted for. Nothing further about the message is wanted:
    /// drop any reassembly its continuations opened, stop repairing it, and
    /// remove the gap placeholder reserved for it. Continuations still to
    /// come find the ID seen with no open slot and drop as duplicates.
    fn retire_undisplayable(&mut self, key: StreamKey, id: u8, first_sighting: bool) {
        let Some(stream) = self.inbound.get_mut(&key) else {
            return;
        };
        let epoch = stream.epoch;
        // Only a slot still waiting for fragment zero is this message's; one
        // that already has its metadata belongs to a presentable copy.
        let slot = self.pool.find_slot(&key, epoch, id).filter(|index| {
            self.pool.slots[*index]
                .as_ref()
                .is_some_and(|s| !s.have_meta)
        });
        let placeholder = match slot {
            Some(slot_index) => {
                let slot = self.pool.close_slot(slot_index).expect("occupied");
                slot.late.then_some(slot.handle)
            }
            // A first sighting's registered handle is the gap placeholder
            // reserved for it, as in `receive_single_frame`.
            None if first_sighting => stream.refs.lookup(id),
            None => return,
        };
        if let Some(stream) = self.inbound.get_mut(&key) {
            stream.cancel_pending(id, None);
        }
        if let Some(handle) = placeholder {
            self.emit_mutation(
                handle,
                MutationKind::Delete {
                    conversation: key.conversation,
                    original: ResolvedRef::Handle(handle),
                },
            );
            if let Some(stream) = self.inbound.get_mut(&key) {
                stream.refs.retire(id);
            }
        }
    }

    fn receive_single_frame(
        &mut self,
        envelope: &Envelope,
        content: &validate::ContentMessage<'_>,
        key: StreamKey,
        id: u8,
        now_ms: u64,
    ) {
        // A handle already registered for this wire ID is a gap placeholder
        // reserved earlier at the live edge—this frame fills it in place.
        let placeholder = self
            .inbound
            .get(&key)
            .and_then(|stream| stream.refs.lookup(id));

        if let Some(mut original_id) = content.editing {
            if let Some(stream) = self.inbound.get_mut(&key) {
                // An edit may itself name an earlier edit; collapse the chain
                // so every later reference lands on the slot the transcript
                // actually holds, and remember this edit as an alias for it.
                original_id = stream.edit_refs.resolve(original_id);
                stream.edit_refs.record(id, original_id);
            }
            // The backfilled frame turned out to be an edit, not a standalone
            // bubble: retire the spinner and apply the edit to its target.
            if let Some(handle) = placeholder {
                self.emit_mutation(
                    handle,
                    MutationKind::Delete {
                        conversation: key.conversation,
                        original: ResolvedRef::Handle(handle),
                    },
                );
                if let Some(stream) = self.inbound.get_mut(&key) {
                    stream.refs.retire(id);
                }
            }
            // An edit whose *target* is a still-missing gap: the edit already
            // carries that slot's current content, so fill (or, for a delete,
            // remove) the placeholder instead of spinning until the repair of
            // superseded content exhausts.
            if self.fill_gap_with_edit(envelope, key, original_id, content.body, now_ms) {
                return;
            }
            // The edit supersedes the original outright, resolved or not. A
            // late copy of that original—a repeater can still be retrying
            // frames the sender abandoned—must render as a duplicate, not
            // as a second message beside the edited one.
            if let Some(stream) = self.inbound.get_mut(&key) {
                stream.seen.insert(original_id);
            }
            // Edits and deletes target the sender's own stream.
            let original = self
                .inbound
                .get(&key)
                .and_then(|stream| stream.refs.lookup(original_id))
                .map(ResolvedRef::Handle)
                .unwrap_or(ResolvedRef::Unresolved(
                    crate::model::WireRef::SenderScoped {
                        sender: envelope.sender,
                        message_id: original_id,
                    },
                ));
            let handle = self.alloc_handle();
            let kind = if content.body.is_empty() {
                MutationKind::Delete {
                    conversation: key.conversation,
                    original,
                }
            } else {
                // An edit that does not fit the arena is dropped, reported by
                // `arena_store`'s diagnostic, rather than replacing the
                // original with an empty body.
                let Some(body_ref) = self.arena_store_lossy_reclaiming(content.body) else {
                    return;
                };
                MutationKind::Edit {
                    conversation: key.conversation,
                    sender: envelope.sender,
                    original,
                    body: body_ref,
                }
            };
            self.supersede(key, original_id, now_ms);
            self.emit_mutation(handle, kind);
            return;
        }

        let late = placeholder.is_some();
        let handle = self.insert_content(
            envelope,
            content,
            Some(id),
            CompletionStatus::Complete,
            late,
            true,
            placeholder,
            now_ms,
        );
        if let Some(stream) = self.inbound.get_mut(&key) {
            stream.refs.record(id, handle);
        }
    }

    fn receive_fragment(
        &mut self,
        envelope: &Envelope,
        content: &validate::ContentMessage<'_>,
        key: StreamKey,
        id: u8,
        fragment: Fragment,
        now_ms: u64,
    ) {
        if fragment.count > FRAGMENT_COUNT_MAX {
            // Above the wire maximum: account for the ID, drop the assembly.
            self.push_output(Output::Diagnostic(Diagnostic::FragmentCountExceeded {
                message_id: id,
                count: fragment.count,
            }));
            return;
        }
        let epoch = self
            .inbound
            .get(&key)
            .map(|stream| stream.epoch)
            .unwrap_or(0);

        let slot_index = match self.pool.find_slot(&key, epoch, id) {
            Some(index) => {
                let slot = self.pool.slots[index].as_ref().expect("occupied");
                if slot.count != fragment.count {
                    self.push_output(Output::Diagnostic(Diagnostic::FragmentCountMismatch {
                        message_id: id,
                    }));
                    return;
                }
                index
            }
            None => {
                // A handle already registered for this wire ID is a gap
                // placeholder reserved earlier; reuse it so the reassembly
                // fills that ordered slot in place.
                let placeholder = self
                    .inbound
                    .get(&key)
                    .and_then(|stream| stream.refs.lookup(id));
                let handle = placeholder.unwrap_or_else(|| self.alloc_handle());
                let mut slot = empty_slot(key, epoch, id, fragment.count, handle, now_ms);
                slot.late = placeholder.is_some();
                slot.deadline_ms = now_ms + self.config.reassembly_ttl_ms;
                let group_chat = matches!(key.conversation, ConversationKey::GroupChat { .. });
                let jitter = if group_chat {
                    self.jitter.jitter_ms(self.config.group_jitter_ms)
                } else {
                    0
                };
                slot.repair_at_ms = now_ms + self.config.fragment_grace_ms + jitter;
                let unaccepted = self
                    .inbound
                    .get(&key)
                    .is_some_and(|stream| stream.unaccepted);
                slot.unaccepted = unaccepted;
                // Unaccepted senders share a capped part of the pool, and
                // make room only among themselves.
                if unaccepted
                    && self.pool.unaccepted_slots() >= UNACCEPTED_SLOTS
                    && let Some(oldest) = self.pool.victim_slot(None, false, true)
                {
                    self.finalize_slot(oldest, now_ms, RepairOutcome::Expired, true);
                }
                match self.pool.open_slot(slot.clone()) {
                    Some(index) => index,
                    None => {
                        // Evict an assembly to make room.
                        if let Some(oldest) = self.pool.victim_slot(None, false, unaccepted) {
                            self.finalize_slot(oldest, now_ms, RepairOutcome::Expired, true);
                        }
                        match self.pool.open_slot(slot) {
                            Some(index) => index,
                            None => {
                                self.push_output(Output::Diagnostic(
                                    Diagnostic::ReassemblyEvicted { message_id: id },
                                ));
                                return;
                            }
                        }
                    }
                }
            }
        };

        // Fragment zero carries the message-level metadata, which applies to
        // the entire reassembled message. Captured first-arrival-wins and
        // before storage, so even an oversized fragment zero contributes its
        // valid, authenticated options.
        if fragment.index == 0 {
            let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
            if !slot.have_meta {
                slot.meta = fragment::FirstMeta {
                    message_type_byte: content.message_type.to_byte(),
                    regarding: content.regarding,
                    editing: content.editing,
                    unknown_regarding: content.unknown_regarding,
                    unknown_editing: content.unknown_editing,
                };
                slot.have_meta = true;
            }
        }

        if content.body.len() > FRAGMENT_BODY_MAX {
            // Syntactically valid but beyond this receiver's storage (the
            // sender violated the wire maximum). Salvage the rest of the
            // message: mark just this fragment unavailable—a resend would
            // return the same oversized bytes—and let the assembly proceed
            // for every fragment we can hold.
            self.push_output(Output::Diagnostic(Diagnostic::OversizedFragment {
                message_id: id,
                fragment: fragment.index,
            }));
            let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
            slot.disclaim(Some(fragment.index));
            self.publish_slot(envelope, content, slot_index, now_ms);
            if self.pool.slots[slot_index]
                .as_ref()
                .is_some_and(|slot| slot.is_settled() && !slot.is_complete())
            {
                self.finalize_slot(slot_index, now_ms, RepairOutcome::Unavailable, false);
            }
            return;
        }

        // Store the fragment bytes.
        let mut outcome = self
            .pool
            .insert_fragment(slot_index, fragment.index, content.body);
        if outcome == InsertOutcome::NoSpace {
            // Free pages by evicting another slot, then retry. A re-fetch
            // takes room only from another re-fetch, and an unaccepted
            // sender's slot only from another unaccepted sender's.
            let (refetch, unaccepted) = self.pool.slots[slot_index]
                .as_ref()
                .map_or((false, false), |slot| (slot.is_refetch(), slot.unaccepted));
            let oldest = self.pool.victim_slot(Some(slot_index), refetch, unaccepted);
            if let Some(oldest) = oldest {
                self.finalize_slot(oldest, now_ms, RepairOutcome::Expired, true);
                outcome = self
                    .pool
                    .insert_fragment(slot_index, fragment.index, content.body);
            }
        }
        match outcome {
            InsertOutcome::Stored => {}
            InsertOutcome::Duplicate => {
                self.push_output(Output::Diagnostic(Diagnostic::DuplicateFragment {
                    message_id: id,
                    fragment: fragment.index,
                }));
                return;
            }
            InsertOutcome::Conflict => {
                self.push_output(Output::Diagnostic(Diagnostic::FragmentConflict {
                    message_id: id,
                    fragment: fragment.index,
                }));
                return;
            }
            InsertOutcome::NoSpace => {
                self.push_output(Output::Diagnostic(Diagnostic::ReassemblyEvicted {
                    message_id: id,
                }));
                return;
            }
            InsertOutcome::TooLarge => {
                // Validation already rejects oversized bodies; this arm keeps
                // the pool guard observable if that ever regresses.
                self.push_output(Output::Diagnostic(Diagnostic::OversizedFragment {
                    message_id: id,
                    fragment: fragment.index,
                }));
                return;
            }
        }

        // A stored fragment is proof the sender is still delivering: defer
        // repair by at least the configured grace, and by twice the observed
        // inter-fragment gap when the link is slower than that. Requesting a
        // resend of a frame the sender has merely not reached yet duplicates
        // it on air and delays the frames behind it—the repair timer must
        // only fire once arrivals actually stall.
        {
            let group_chat = matches!(key.conversation, ConversationKey::GroupChat { .. });
            let jitter = if group_chat {
                self.jitter.jitter_ms(self.config.group_jitter_ms)
            } else {
                0
            };
            let grace = self.config.fragment_grace_ms;
            let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
            let gap = now_ms.saturating_sub(slot.last_fragment_ms);
            slot.last_fragment_ms = now_ms;
            // A person's request asks for each fragment once, on its own
            // pace, whatever arrives meanwhile.
            if slot.manual.is_none() {
                let holdoff = grace.max(gap.saturating_mul(2));
                slot.repair_at_ms = slot.repair_at_ms.max(now_ms + holdoff + jitter);
            }
        }

        self.publish_slot(envelope, content, slot_index, now_ms);
        // A stored fragment can settle a slot that carries unavailable
        // marks; nothing further can improve it, so finalize now rather
        // than waiting for the reassembly TTL.
        if self.pool.slots[slot_index]
            .as_ref()
            .is_some_and(|slot| slot.is_settled() && !slot.is_complete())
        {
            self.finalize_slot(slot_index, now_ms, RepairOutcome::Unavailable, false);
        }
    }

    /// Emit the appropriate mutation for a slot's current state, completing
    /// it if every fragment is present.
    ///
    /// `content` is the fragment that triggered this call. The announcing
    /// Insert always runs during the call that delivered fragment zero
    /// (`have_meta` is set in that same call), so presentation metadata—
    /// sender handle and colors—is borrowed from `content` at full
    /// fidelity instead of being retained in the slot.
    fn publish_slot(
        &mut self,
        envelope: &Envelope,
        content: &validate::ContentMessage<'_>,
        slot_index: usize,
        now_ms: u64,
    ) {
        let slot = self.pool.slots[slot_index].as_ref().expect("occupied");
        if slot.is_refetch() {
            // Shown only once it can improve on what is shown already.
            if slot.is_complete() {
                self.end_refetch(slot_index, true, MissingOutcome::NoImprovement, now_ms);
            }
            return;
        }
        let key = slot.stream;
        let handle = slot.handle;
        let complete = slot.is_complete();
        let manual = slot.manual.is_some();
        let have_meta = slot.have_meta;
        let is_edit = slot.meta.editing.is_some();
        let announced = slot.announced;
        let late = slot.late;
        let notified = slot.notified;
        let id = slot.message_id;
        let present = slot.present;
        let count = slot.count;

        if !have_meta {
            // Until fragment zero arrives we cannot know how to present the
            // message (it may be an edit); keep accumulating silently.
            return;
        }

        if complete && is_edit {
            let mut original_id = self.pool.slots[slot_index]
                .as_ref()
                .expect("occupied")
                .meta
                .editing
                .expect("checked");
            if let Some(stream) = self.inbound.get_mut(&key) {
                original_id = stream.edit_refs.resolve(original_id);
                stream.edit_refs.record(id, original_id);
            }
            // As in the unfragmented path: the superseded original must not
            // render beside the edit if a copy of it straggles in late.
            if let Some(stream) = self.inbound.get_mut(&key) {
                stream.seen.insert(original_id);
            }
            let original = self
                .inbound
                .get(&key)
                .and_then(|stream| stream.refs.lookup(original_id))
                .map(ResolvedRef::Handle)
                .unwrap_or(ResolvedRef::Unresolved(
                    crate::model::WireRef::SenderScoped {
                        sender: key.sender,
                        message_id: original_id,
                    },
                ));
            // As with an unfragmented edit, one the arena cannot hold is
            // dropped, reported by `arena_store`'s diagnostic, rather than
            // read as empty, which would delete the original.
            let rendered = self.render_to_arena(slot_index, true);
            self.pool.close_slot(slot_index);
            let Some(Rendered { body: body_ref, .. }) = rendered else {
                return;
            };
            // A reassembly that reused a gap placeholder turned out to be an
            // edit, not a standalone bubble: retire the spinner row and apply
            // the edit under a fresh handle.
            if late {
                self.emit_mutation(
                    handle,
                    MutationKind::Delete {
                        conversation: key.conversation,
                        original: ResolvedRef::Handle(handle),
                    },
                );
                if let Some(stream) = self.inbound.get_mut(&key) {
                    stream.refs.retire(id);
                }
            }
            // An edit whose *target* is a still-missing gap fills that slot
            // with the edited content instead of dangling until the repair of
            // superseded content exhausts.
            {
                let mut scratch = [0u8; REASSEMBLED_BODY_MAX + 64];
                let len = (body_ref.len as usize).min(scratch.len());
                let start = body_ref.offset as usize;
                scratch[..len].copy_from_slice(&self.arena[start..start + len]);
                if self.fill_gap_with_edit(envelope, key, original_id, &scratch[..len], now_ms) {
                    return;
                }
            }
            let edit_handle = if late { self.alloc_handle() } else { handle };
            let kind = if body_ref.len == 0 {
                MutationKind::Delete {
                    conversation: key.conversation,
                    original,
                }
            } else {
                MutationKind::Edit {
                    conversation: key.conversation,
                    sender: key.sender,
                    original,
                    body: body_ref,
                }
            };
            self.supersede(key, original_id, now_ms);
            self.emit_mutation(edit_handle, kind);
            return;
        }
        if is_edit {
            // Fragmented edit still incomplete: not displayed until whole.
            return;
        }

        let rendered = if announced && !complete {
            // A progress update is skipped when the arena is short: the next
            // one or the final render carries what changed.
            self.try_render_to_arena(slot_index, false)
        } else {
            self.render_to_arena(slot_index, false)
        };
        // Notify exactly once, when the message becomes complete (the notify
        // deadline in `tick` covers messages that stall incomplete).
        let notify = complete && !notified && (rendered.is_some() || !announced);
        if notify && let Some(slot) = self.pool.slots[slot_index].as_mut() {
            slot.notified = true;
        }

        if !announced {
            // Out of room even once progress renders have given way, a
            // message not yet shown is shown empty rather than not at all.
            let Rendered { body, status } = rendered.unwrap_or(Rendered {
                body: BodyRef { offset: 0, len: 0 },
                status: if complete {
                    CompletionStatus::Complete
                } else {
                    CompletionStatus::Partial {
                        present,
                        count,
                        finalized: false,
                        gaps: Gaps::default(),
                    }
                },
            });
            let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
            slot.announced = true;
            let meta = slot.meta;
            let message_type = meta.message_type();
            let sender_handle = content
                .sender_handle
                .and_then(|text| self.arena_store(text));
            let regarding = meta
                .regarding
                .map(|r| self.resolved_from_wire(key.conversation, Some(key.sender), r))
                .or(meta.unknown_regarding.then_some(ResolvedRef::Unknown));
            self.emit_mutation(
                handle,
                MutationKind::Insert {
                    conversation: envelope.conversation,
                    sender: envelope.sender,
                    direction: Direction::Inbound,
                    message_type,
                    wire_id: Some(id),
                    epoch: self.inbound.get(&key).map(|s| s.epoch).unwrap_or(0),
                    client_token: None,
                    sender_handle,
                    regarding,
                    bg_color: content.bg_color,
                    text_color: content.text_color,
                    body,
                    status,
                    presence: Presence::Present,
                    late,
                    notify,
                    unknown_original: meta.unknown_editing,
                },
            );
            if let Some(stream) = self.inbound.get_mut(&key) {
                stream.refs.record(id, handle);
            }
        } else if let Some(Rendered { body, status }) = rendered {
            // One the arena cannot hold leaves the body already shown.
            self.emit_mutation(
                handle,
                MutationKind::UpdateBody {
                    body,
                    status,
                    late: false,
                    notify,
                },
            );
        }

        if complete {
            self.pool.close_slot(slot_index);
            if manual {
                self.push_output(Output::Event(Event::MissingRequestFinished {
                    handle,
                    outcome: MissingOutcome::Complete,
                }));
            }
            let was_repairing = self.inbound.get_mut(&key).is_some_and(|stream| {
                let repairing = stream
                    .pending
                    .iter()
                    .any(|pending| pending.message_id == id && pending.attempts > 0);
                stream.cancel_pending(id, None);
                repairing
            });
            if was_repairing {
                self.push_output(Output::Event(Event::RepairFinished {
                    conversation: key.conversation,
                    sender: key.sender,
                    message_id: id,
                    outcome: RepairOutcome::Repaired,
                }));
            }
        }
        let _ = now_ms;
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_content(
        &mut self,
        envelope: &Envelope,
        content: &validate::ContentMessage<'_>,
        wire_id: Option<u8>,
        status: CompletionStatus,
        late: bool,
        notify: bool,
        reuse: Option<MessageHandle>,
        now_ms: u64,
    ) -> MessageHandle {
        let handle = reuse.unwrap_or_else(|| self.alloc_handle());
        let body_ref = self
            .arena_store_lossy_reclaiming(content.body)
            .unwrap_or(BodyRef { offset: 0, len: 0 });
        let sender_handle = content
            .sender_handle
            .and_then(|handle_text| self.arena_store(handle_text));
        let regarding = content
            .regarding
            .map(|r| self.resolved_from_wire(envelope.conversation, Some(envelope.sender), r))
            .or(content.unknown_regarding.then_some(ResolvedRef::Unknown));
        let epoch = self
            .inbound
            .get(&StreamKey {
                conversation: envelope.conversation,
                sender: envelope.sender,
            })
            .map(|stream| stream.epoch)
            .unwrap_or(0);
        self.emit_mutation(
            handle,
            MutationKind::Insert {
                conversation: envelope.conversation,
                sender: envelope.sender,
                direction: Direction::Inbound,
                message_type: content.message_type,
                wire_id,
                epoch,
                client_token: None,
                sender_handle,
                regarding,
                bg_color: content.bg_color,
                text_color: content.text_color,
                body: body_ref,
                status,
                presence: Presence::Present,
                late,
                notify,
                unknown_original: content.unknown_editing,
            },
        );
        let _ = now_ms;
        handle
    }

    // ------------------------------------------------------------------
    // Resend service
    // ------------------------------------------------------------------

    fn receive_resend_request(
        &mut self,
        envelope: &Envelope,
        sequence: MessageSequence,
        group_resend: bool,
        now_ms: u64,
    ) {
        // The requester must be an individually attributable peer.
        let SenderScope::Peer(requester) = envelope.sender else {
            self.push_output(Output::Diagnostic(Diagnostic::UnattributableResend));
            return;
        };
        // Select the archive stream from the arrival path and flag.
        let conversation = if group_resend {
            match envelope.conversation {
                ConversationKey::GroupDirect { group, .. } => ConversationKey::GroupChat { group },
                _ => {
                    self.push_output(Output::Diagnostic(Diagnostic::UnattributableResend));
                    return;
                }
            }
        } else {
            envelope.conversation
        };

        // Only an ID this node assigned lately is answered, with its frame
        // or with Message Unavailable. Nobody can make a node transmit by
        // asking after messages it never sent, or sent long ago.
        let window = self.config.resend_window_ms;
        if !self
            .outbound
            .get(&conversation)
            .is_some_and(|stream| stream.sent_recently(sequence.message_id, now_ms, window))
        {
            self.push_output(Output::Diagnostic(Diagnostic::UnsentResend {
                message_id: sequence.message_id,
            }));
            return;
        }

        if self.coalesce.recently_answered(
            &conversation,
            &sequence,
            now_ms,
            self.config.coalesce_window_ms,
        ) {
            self.push_output(Output::Diagnostic(Diagnostic::CoalescedResend {
                message_id: sequence.message_id,
            }));
            return;
        }

        // The requested frame is still in flight on this node's own radio—
        // queued behind earlier frames or awaiting its delivery report. On a
        // slow serialized link the requester's patience can lapse before the
        // original arrives; answering now would duplicate the frame on air
        // and delay everything queued behind it. A genuinely lost frame
        // leaves `in_flight` with its failure report, after which requests
        // are served normally. Only meaningful on platforms that report
        // transport progress; without reports, emission tells us nothing
        // about whether the frame is still queued.
        let requested_fragment = sequence.fragment.map(|fragment| fragment.index);
        if self.saw_transmit_report
            && self.in_flight.iter().any(|frame| {
                frame.archive.is_some_and(|archive| {
                    archive.conversation == conversation
                        && archive.message_id == sequence.message_id
                        && archive.fragment == requested_fragment
                })
            })
        {
            self.push_output(Output::Diagnostic(Diagnostic::CoalescedResend {
                message_id: sequence.message_id,
            }));
            return;
        }

        // A lookup for the same frame is already outstanding: one response
        // will serve both requesters.
        if self
            .lookups
            .iter()
            .any(|lookup| lookup.conversation == conversation && lookup.reply == sequence)
        {
            self.push_output(Output::Diagnostic(Diagnostic::CoalescedResend {
                message_id: sequence.message_id,
            }));
            return;
        }

        let request_id = self.next_request;
        self.next_request = self.next_request.wrapping_add(1);
        if self.lookups.is_full() {
            self.lookups.remove(0);
        }
        let _ = self.lookups.push(PendingLookup {
            request_id,
            conversation,
            requester,
            sequence,
            reply: sequence,
            fallback_tried: false,
        });
        self.push_output(Output::LookupOutbound {
            request_id,
            conversation,
            sequence,
        });
    }

    fn receive_unavailable(&mut self, envelope: &Envelope, sequence: MessageSequence, now_ms: u64) {
        let key = StreamKey {
            conversation: envelope.conversation,
            sender: envelope.sender,
        };
        let id = sequence.message_id;
        let fragment = sequence.fragment.map(|fragment| fragment.index);

        // A fragment the sender cannot give is not asked for again, and the
        // re-fetch goes on for the rest. It ends once no more can come, or
        // once it can no longer gather all that is shown already.
        if let Some(slot_index) = self.refetch_slot(&key, id) {
            if let Some(stream) = self.inbound.get_mut(&key) {
                stream.cancel_pending(id, fragment);
            }
            let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
            slot.disclaim(fragment);
            let hopeless = slot
                .manual
                .is_some_and(|manual| manual.floor & slot.unavailable != 0);
            if slot.is_settled() || hopeless {
                self.end_refetch(slot_index, false, MissingOutcome::Unavailable, now_ms);
            }
            return;
        }

        // A whole-message gap placeholder (no reassembly slot) reserved for
        // this ID becomes a permanent loss marker below.
        let placeholder = self.inbound.get(&key).and_then(|stream| {
            stream
                .pending
                .iter()
                .find(|pending| pending.message_id == id && pending.fragment.is_none())
                .and_then(|pending| pending.handle)
        });

        if let Some(stream) = self.inbound.get_mut(&key) {
            stream.cancel_pending(id, fragment);
            // The position is accounted for; it no longer counts as a gap.
            stream.seen.insert(id);
            stream.last_active_ms = now_ms;
        }

        let epoch = self
            .inbound
            .get(&key)
            .map(|stream| stream.epoch)
            .unwrap_or(0);
        let slot = self.pool.find_slot(&key, epoch, id);
        if fragment.is_none()
            && slot.is_none()
            && let Some(handle) = placeholder
        {
            self.flip_placeholder_unavailable(key, id, handle);
        }
        if let Some(slot_index) = slot {
            match fragment {
                Some(index) => {
                    let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
                    // The index is checked against the count on the same
                    // report, which need not be this assembly's. A fragment
                    // the message does not have says nothing about it, and
                    // its bit would keep the slot from ever settling.
                    if index >= slot.count {
                        return;
                    }
                    slot.disclaim(fragment);
                    if slot.is_settled() {
                        self.finalize_slot(slot_index, now_ms, RepairOutcome::Unavailable, false);
                    } else if self.pool.slots[slot_index]
                        .as_ref()
                        .is_some_and(|slot| slot.announced)
                        && let Some(Rendered { body, status }) =
                            self.try_render_to_arena(slot_index, false)
                    {
                        // Out of room, the progress update is skipped: the
                        // partial body already shown stays, and the next
                        // update or the final render carries what changed.
                        let handle = self.pool.slots[slot_index]
                            .as_ref()
                            .expect("occupied")
                            .handle;
                        self.emit_mutation(
                            handle,
                            MutationKind::UpdateBody {
                                body,
                                status,
                                late: false,
                                notify: false,
                            },
                        );
                    }
                }
                None => {
                    let slot = self.pool.slots[slot_index].as_mut().expect("occupied");
                    slot.disclaim(None);
                    self.finalize_slot(slot_index, now_ms, RepairOutcome::Unavailable, false);
                }
            }
        }

        self.push_output(Output::Event(Event::MessageUnavailable {
            conversation: envelope.conversation,
            sender: envelope.sender,
            message_id: id,
            fragment,
        }));
    }

    // ------------------------------------------------------------------
    // Timers
    // ------------------------------------------------------------------

    fn expire_slots(&mut self, now_ms: u64) {
        for index in 0..SLOTS {
            let expired = self.pool.slots[index]
                .as_ref()
                .is_some_and(|slot| now_ms >= slot.deadline_ms);
            if expired {
                // Several slots can expire on one tick; each final render
                // needs arena room, and the rest wait for the next tick.
                if !self.arena_has_room_for_a_render() {
                    break;
                }
                self.finalize_slot(index, now_ms, RepairOutcome::Expired, true);
            }
        }
    }

    /// Queue repair entries for missing fragments of stalled assemblies.
    fn schedule_fragment_repairs(&mut self, now_ms: u64) {
        for index in 0..SLOTS {
            let Some(slot) = self.pool.slots[index].as_ref() else {
                continue;
            };
            if now_ms < slot.repair_at_ms || slot.is_settled() {
                continue;
            }
            let key = slot.stream;
            let id = slot.message_id;
            // What a person asked for goes now, once per fragment.
            let manual = slot.manual.is_some();
            // An unaccepted sender's missing fragments wait for the user.
            let deadline = match key.conversation {
                _ if slot.unaccepted && !manual => None,
                ConversationKey::GroupChat { .. } if !manual => self
                    .group_repair_delay(&key.conversation, now_ms)
                    .map(|delay| now_ms + delay),
                _ => Some(now_ms),
            };
            let budget = if manual {
                1
            } else {
                self.repair_budget(&key.conversation)
            };
            if let Some(stream) = self.inbound.get_mut(&key) {
                if stream.collided {
                    continue;
                }
                // A fragmented message advances through missing fragments
                // serially. Do not queue an entire missing bitmap at once:
                // one request receives its full retry budget before repair
                // moves to the next fragment.
                if stream
                    .pending
                    .iter()
                    .any(|pending| pending.message_id == id)
                {
                    continue;
                }
                let next = self.pool.slots[index]
                    .as_ref()
                    .and_then(|slot| slot.repairable_missing().next());
                if let Some(fragment) = next {
                    let queued = stream
                        .pending
                        .push(PendingRepair {
                            message_id: id,
                            fragment: Some(fragment),
                            deadline_ms: deadline,
                            attempts: 0,
                            manual,
                            budget,
                            handle: None,
                        })
                        .is_ok();
                    // A full queue leaves the slot to try again next tick.
                    if queued && let Some(slot) = self.pool.slots[index].as_mut() {
                        slot.repair_at_ms = if manual {
                            now_ms
                        } else {
                            now_ms + self.config.request_retry_ms
                        };
                    }
                }
            }
        }
    }

    fn transmit_due_repairs(&mut self, now_ms: u64) {
        let mut budget = self.config.max_requests_per_tick;
        let keys: heapless::Vec<StreamKey, 16> = self.inbound.keys().copied().collect();
        for key in keys {
            // Each stream has a few things to say at most. Those there is no
            // room for wait for the next tick.
            if budget == 0 || self.outputs.capacity() - self.outputs.len() < 4 {
                break;
            }
            let Some(stream) = self.inbound.get(&key) else {
                continue;
            };
            if stream.collided
                || now_ms.saturating_sub(stream.last_request_ms)
                    < self.config.min_request_interval_ms
            {
                continue;
            }
            let Some(position) = stream
                .pending
                .iter()
                .position(|pending| pending.deadline_ms.is_some_and(|due| now_ms >= due))
            else {
                continue;
            };
            let pending = stream.pending[position];
            let group_chat = matches!(key.conversation, ConversationKey::GroupChat { .. });

            // A repair whose requests went unanswered ends a retry interval
            // after the last one, so that its answer had time to come: a
            // group's goes back to waiting for the user, any other is lost.
            if !pending.manual && pending.attempts >= pending.budget {
                if group_chat {
                    self.idle_repair(key, position);
                } else {
                    self.exhaust_repair(key, position);
                }
                continue;
            }

            // Resolve the request destination.
            let destination = match key.conversation {
                ConversationKey::Direct { peer } => Destination::Peer(peer),
                ConversationKey::Room { room } => Destination::Peer(room),
                ConversationKey::GroupDirect { group, peer } => {
                    Destination::GroupPeer { group, peer }
                }
                ConversationKey::GroupChat { group } => match stream.sender_key {
                    Some(peer) => Destination::GroupPeer { group, peer },
                    None => {
                        // Unaddressable: give up on this frame, and on the
                        // rest of its message, as no request can be sent;
                        // expiry will finalize any partial render.
                        let stream = self.inbound.get_mut(&key).expect("present");
                        stream.pending.remove(position);
                        let epoch = stream.epoch;
                        if pending.fragment.is_some()
                            && let Some(slot_index) =
                                self.pool.find_slot(&key, epoch, pending.message_id)
                            && let Some(slot) = self.pool.slots[slot_index].as_mut()
                        {
                            slot.repair_exhausted = !0;
                        }
                        self.push_output(Output::Event(Event::RepairFinished {
                            conversation: key.conversation,
                            sender: key.sender,
                            message_id: pending.message_id,
                            outcome: RepairOutcome::Unaddressable,
                        }));
                        if pending.fragment.is_none()
                            && let Some(handle) = pending.handle
                        {
                            self.flip_placeholder_unavailable(key, pending.message_id, handle);
                        }
                        continue;
                    }
                },
            };
            // A fragment request needs the slot's fragment count.
            let sequence = match pending.fragment {
                None => MessageSequence::unfragmented(pending.message_id),
                Some(index) => {
                    let epoch = stream.epoch;
                    let count = self
                        .pool
                        .find_slot(&key, epoch, pending.message_id)
                        .and_then(|slot| self.pool.slots[slot].as_ref())
                        .map(|slot| slot.count);
                    let Some(count) = count else {
                        let stream = self.inbound.get_mut(&key).expect("present");
                        stream.pending.remove(position);
                        continue;
                    };
                    MessageSequence {
                        message_id: pending.message_id,
                        fragment: Some(Fragment { index, count }),
                    }
                }
            };

            let request = TextMessage {
                message_type: MessageType::ResendRequest,
                sequence: Some(sequence),
                group_resend: group_chat,
                ..TextMessage::basic("")
            };
            let mut buffer = [0u8; MAX_FRAME];
            let Ok(len) = codec::encode(&request, &mut buffer) else {
                continue;
            };
            let mut frame = heapless::Vec::new();
            let _ = frame.extend_from_slice(&buffer[..len]);
            self.queue_transmit(destination, None, frame, None);
            budget -= 1;

            if pending.attempts == 0 {
                self.push_output(Output::Event(Event::RepairStarted {
                    conversation: key.conversation,
                    sender: key.sender,
                    message_id: pending.message_id,
                    fragment: pending.fragment,
                }));
            }

            let retry_ms = self.config.request_retry_ms;
            if pending.manual {
                // Sent once; the slot waits a retry interval past the last
                // request for its answer before it ends.
                let stream = self.inbound.get_mut(&key).expect("present");
                stream.last_request_ms = now_ms;
                stream.pending.remove(position);
                let epoch = stream.epoch;
                if let Some(fragment) = pending.fragment
                    && let Some(slot_index) = self.pool.find_slot(&key, epoch, pending.message_id)
                    && let Some(slot) = self.pool.slots[slot_index].as_mut()
                {
                    slot.repair_exhausted |= 1u16 << fragment;
                    slot.deadline_ms = slot.deadline_ms.max(now_ms + 2 * retry_ms);
                }
                continue;
            }
            let retry_jitter = if group_chat {
                self.jitter.jitter_ms(self.config.group_jitter_ms)
            } else {
                0
            };
            let stream = self.inbound.get_mut(&key).expect("present");
            stream.last_request_ms = now_ms;
            let entry = &mut stream.pending[position];
            entry.attempts += 1;
            entry.deadline_ms = Some(now_ms + retry_ms + retry_jitter);
            // A fragment need not wait for the last answer: its reassembly
            // takes it whenever it comes, and the next one missing can be
            // asked for meanwhile.
            if !group_chat && entry.fragment.is_some() && entry.attempts >= entry.budget {
                self.exhaust_repair(key, position);
            }
        }
    }

    /// Give up on a repair whose requests went unanswered: ask no more for
    /// its fragment, or turn the slot held for its message into a permanent
    /// loss marker.
    fn exhaust_repair(&mut self, key: StreamKey, position: usize) {
        let Some(stream) = self.inbound.get_mut(&key) else {
            return;
        };
        let PendingRepair {
            message_id,
            fragment,
            handle,
            ..
        } = stream.pending.remove(position);
        if let Some(fragment) = fragment
            && let Some(slot_index) = self.pool.find_slot(&key, stream.epoch, message_id)
            && let Some(slot) = self.pool.slots[slot_index].as_mut()
        {
            slot.repair_exhausted |= 1u16 << fragment;
        }
        self.push_output(Output::Event(Event::RepairFinished {
            conversation: key.conversation,
            sender: key.sender,
            message_id,
            outcome: RepairOutcome::Exhausted,
        }));
        if fragment.is_none()
            && let Some(handle) = handle
        {
            self.flip_placeholder_unavailable(key, message_id, handle);
        }
    }

    /// Return a group repair to waiting for the user: its automatic
    /// requests, or the one the user asked for, went unanswered. The gap
    /// stays a placeholder the user can ask for again, rather than a loss.
    fn idle_repair(&mut self, key: StreamKey, position: usize) {
        let budget = self.config.max_group_repair_attempts;
        let Some(stream) = self.inbound.get_mut(&key) else {
            return;
        };
        let entry = &mut stream.pending[position];
        entry.deadline_ms = None;
        entry.attempts = 0;
        entry.budget = budget;
        let (message_id, fragment, placeholder) = (entry.message_id, entry.fragment, entry.handle);
        self.push_output(Output::Event(Event::RepairFinished {
            conversation: key.conversation,
            sender: key.sender,
            message_id,
            outcome: RepairOutcome::Exhausted,
        }));
        if fragment.is_none()
            && let Some(handle) = placeholder
        {
            self.set_placeholder(key, message_id, handle, Presence::GapIdle);
        }
    }

    /// The user asked for a missing message, or for the missing part of one.
    /// `handle` is the gap's placeholder or the partial message. The request
    /// goes out on a coming tick, paced like any other; a run of gaps asked
    /// for at once is sent one request at a time.
    pub fn request_repair(
        &mut self,
        handle: MessageHandle,
        now_ms: u64,
    ) -> Result<(), RepairRefused> {
        // A partial message still being reassembled has every missing
        // fragment asked for, as [`Engine::request_missing`] does.
        if let Some(slot_index) = self
            .pool
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.handle == handle))
        {
            let slot = self.pool.slots[slot_index].as_ref().expect("occupied");
            if slot.manual.is_some() {
                return Ok(());
            }
            if slot.is_settled() {
                return Err(RepairRefused::NotPending);
            }
            self.arm_manual(slot_index, now_ms);
            return Ok(());
        }
        // A placeholder names its stream and ID through its repair entry.
        let found = self.inbound.iter().find_map(|(key, stream)| {
            stream
                .pending
                .iter()
                .position(|pending| pending.handle == Some(handle))
                .map(|position| (*key, position))
        });
        let Some((key, position)) = found else {
            return Err(RepairRefused::NotPending);
        };
        let stream = self.inbound.get_mut(&key).expect("present");
        let entry = &mut stream.pending[position];
        if entry.deadline_ms.is_some() {
            // Already on its way.
            return Ok(());
        }
        entry.deadline_ms = Some(now_ms);
        entry.attempts = 0;
        entry.budget = 1;
        let (message_id, fragment, placeholder) = (entry.message_id, entry.fragment, entry.handle);
        if fragment.is_none()
            && let Some(handle) = placeholder
        {
            self.set_placeholder(key, message_id, handle, Presence::GapPending);
        }
        Ok(())
    }

    /// A person asked for the missing fragments of `partial`, a message
    /// shown incomplete. `handle` is the one it goes by in this session, if
    /// it has one. Every missing fragment is asked for, one request each on
    /// coming ticks, paced like any other repair and without the delay a
    /// group otherwise waits.
    ///
    /// A message still being reassembled is asked for where it stands. One
    /// given up on, or from an earlier session, is reassembled again: each
    /// of its fragments is asked for, since what is shown cannot be split
    /// back into them, and the body shown changes only if the result shows
    /// more of it. Returns the handle the message goes by from now on,
    /// which is a new one for a message of an earlier session. Each request
    /// ends with [`Event::MissingRequestFinished`].
    pub fn request_missing(
        &mut self,
        partial: &PartialMessage<'_>,
        handle: Option<MessageHandle>,
        now_ms: u64,
    ) -> Result<MessageHandle, MissingRefused> {
        let target = self.missing_target(partial, handle, now_ms)?;
        let key = StreamKey {
            conversation: partial.conversation,
            sender: partial.sender,
        };
        let slot_index = match target {
            MissingTarget::InProgress(handle) => return Ok(handle),
            MissingTarget::Open(slot_index) => {
                if let Some(stream) = self.inbound.get_mut(&key) {
                    stream.sender_key = stream.sender_key.or(partial.sender_key);
                    stream.last_active_ms = now_ms;
                }
                self.arm_manual(slot_index, now_ms);
                slot_index
            }
            MissingTarget::Refetch => {
                // A person asked for it: the stream keeps the standing it
                // has, or is taken as accepted until told otherwise.
                let standing = match self.inbound.get(&key) {
                    Some(stream) if stream.unaccepted => Standing::Unaccepted,
                    _ => Standing::Accepted,
                };
                if !self.ensure_inbound(key, standing, now_ms) {
                    return Err(MissingRefused::Busy);
                }
                let handle = handle.unwrap_or_else(|| self.alloc_handle());
                let stream = self.inbound.get_mut(&key).expect("just ensured");
                let unaccepted = stream.unaccepted;
                stream.sender_key = stream.sender_key.or(partial.sender_key);
                // Kept from eviction while its answers are awaited.
                stream.last_active_ms = now_ms;
                let epoch = stream.epoch;
                // Replies and reactions to it resolve to its wire ID.
                stream.refs.record(partial.message_id, handle);
                stream.seen.insert(partial.message_id);
                self.forget_refetch_ended(&key, partial.message_id);
                let mut slot = empty_slot(
                    key,
                    epoch,
                    partial.message_id,
                    partial.count,
                    handle,
                    now_ms,
                );
                slot.have_meta = true;
                slot.announced = true;
                slot.notified = true;
                slot.unaccepted = unaccepted;
                slot.deadline_ms = now_ms + 2 * self.config.request_retry_ms;
                // A stream's epoch and IDs start over when it is made
                // again, so nothing tells this is still the message asked
                // about but the text it begins with.
                slot.manual = Some(Manual {
                    floor: partial.present,
                    refetch: true,
                    verify: lead_to_verify(partial.lead),
                });
                self.pool.open_slot(slot).ok_or(MissingRefused::Busy)?
            }
        };
        Ok(self.pool.slots[slot_index]
            .as_ref()
            .expect("occupied")
            .handle)
    }

    /// Whether [`Engine::request_missing`] would ask for `partial`'s missing
    /// fragments now. Changes nothing.
    pub fn missing_offer(
        &self,
        partial: &PartialMessage<'_>,
        handle: Option<MessageHandle>,
        now_ms: u64,
    ) -> MissingOffer {
        match self.missing_target(partial, handle, now_ms) {
            Ok(MissingTarget::InProgress(_)) => MissingOffer::InProgress,
            Ok(_) => MissingOffer::Ask,
            Err(refused) => MissingOffer::Refused(refused),
        }
    }

    fn missing_target(
        &self,
        partial: &PartialMessage<'_>,
        handle: Option<MessageHandle>,
        _now_ms: u64,
    ) -> Result<MissingTarget, MissingRefused> {
        let count = partial.count;
        if !(2..=FRAGMENT_COUNT_MAX).contains(&count) {
            return Err(MissingRefused::Settled);
        }
        let all = (1u16 << count) - 1;
        // Nothing is shown of a message before its first fragment.
        if partial.present & !all != 0 || partial.present & 1 == 0 {
            return Err(MissingRefused::Settled);
        }
        if partial.present == all {
            return Err(MissingRefused::Complete);
        }
        // Every answer to a group's request reaches the whole group, so one
        // message is asked for there at a time.
        let group_chat = matches!(partial.conversation, ConversationKey::GroupChat { .. });
        let asking_here = |except: Option<MessageHandle>| {
            group_chat
                && self.pool.slots.iter().flatten().any(|slot| {
                    slot.manual.is_some()
                        && slot.stream.conversation == partial.conversation
                        && Some(slot.handle) != except
                })
        };
        // A reassembly under its handle is this one, still going.
        if let Some(handle) = handle
            && let Some(slot) = self
                .pool
                .slots
                .iter()
                .flatten()
                .find(|slot| slot.handle == handle)
        {
            if slot.manual.is_some() {
                return Ok(MissingTarget::InProgress(handle));
            }
            if slot.is_settled() {
                return Err(MissingRefused::Settled);
            }
            if asking_here(Some(handle)) {
                return Err(MissingRefused::Busy);
            }
            let index = self
                .pool
                .find_slot(&slot.stream, slot.epoch, slot.message_id)
                .expect("the slot is in the pool");
            return self
                .addressable(partial)
                .map(|()| MissingTarget::Open(index));
        }
        self.addressable(partial)?;
        let key = StreamKey {
            conversation: partial.conversation,
            sender: partial.sender,
        };
        // The sender answers only for an ID among the last it assigned, and
        // only for a while.
        let ahead = |newer: u8| match newer.wrapping_sub(partial.message_id) {
            delta if delta < 128 => usize::from(delta),
            _ => 0,
        };
        let baseline = self.inbound.get(&key).and_then(|stream| stream.baseline);
        let since = partial
            .newest_id
            .map_or(0, ahead)
            .max(baseline.map_or(0, ahead));
        if partial.age_ms >= self.config.resend_window_ms || since >= RECENT_SENDS {
            return Err(MissingRefused::TooOld);
        }
        // The sender's answer was another message under the same ID.
        if self.ended_refetches.iter().any(|ended| {
            ended.differs && ended.stream == key && ended.message_id == partial.message_id
        }) {
            return Err(MissingRefused::Settled);
        }
        if let Some(slot) = self
            .pool
            .slots
            .iter()
            .flatten()
            .find(|slot| slot.stream == key && slot.message_id == partial.message_id)
        {
            return if slot.is_refetch() {
                Ok(MissingTarget::InProgress(slot.handle))
            } else {
                Err(MissingRefused::Busy)
            };
        }
        if !self.pool.has_free_slot() || asking_here(None) {
            return Err(MissingRefused::Busy);
        }
        Ok(MissingTarget::Refetch)
    }

    /// Whether a request for `partial` can be sent at all.
    fn addressable(&self, partial: &PartialMessage<'_>) -> Result<(), MissingRefused> {
        let stream = self.inbound.get(&StreamKey {
            conversation: partial.conversation,
            sender: partial.sender,
        });
        if stream.is_some_and(|stream| stream.collided) {
            return Err(MissingRefused::Collided);
        }
        let group_chat = matches!(partial.conversation, ConversationKey::GroupChat { .. });
        if group_chat
            && partial
                .sender_key
                .or(stream.and_then(|stream| stream.sender_key))
                .is_none()
        {
            return Err(MissingRefused::Unaddressable);
        }
        Ok(())
    }

    /// Ask for every missing fragment of the slot still reassembling at
    /// `slot_index`, each once, starting now.
    fn arm_manual(&mut self, slot_index: usize, now_ms: u64) {
        let retry_ms = self.config.request_retry_ms;
        let Some(slot) = self.pool.slots[slot_index].as_mut() else {
            return;
        };
        slot.manual = Some(Manual {
            floor: slot.present,
            refetch: false,
            verify: None,
        });
        slot.repair_exhausted = 0;
        slot.repair_at_ms = now_ms;
        slot.deadline_ms = slot.deadline_ms.max(now_ms + 2 * retry_ms);
        let (key, id) = (slot.stream, slot.message_id);
        // Whatever repair was waiting, or under way, gives way to this.
        if let Some(stream) = self.inbound.get_mut(&key) {
            stream
                .pending
                .retain(|pending| pending.message_id != id || pending.fragment.is_none());
        }
    }

    /// The open re-fetch of `id` on `key`'s stream, if one is.
    fn refetch_slot(&self, key: &StreamKey, id: u8) -> Option<usize> {
        let epoch = self.inbound.get(key)?.epoch;
        self.pool.find_slot(key, epoch, id).filter(|index| {
            self.pool.slots[*index]
                .as_ref()
                .is_some_and(|slot| slot.is_refetch())
        })
    }

    /// End the re-fetch at `slot_index`, showing what it reassembled if
    /// that shows more of the message than is shown, and is the same
    /// message. `whole` says it is complete; `unimproved` is the outcome
    /// when nothing more is shown.
    fn end_refetch(
        &mut self,
        slot_index: usize,
        whole: bool,
        unimproved: MissingOutcome,
        now_ms: u64,
    ) -> MissingOutcome {
        let slot = self.pool.slots[slot_index].as_ref().expect("occupied");
        let manual = slot.manual.expect("a re-fetch");
        let (present, handle) = (slot.present, slot.handle);
        let improves = whole || (present & manual.floor == manual.floor && present != manual.floor);
        let mut outcome = unimproved;
        if improves && let Some(Rendered { body, status }) = self.render_to_arena(slot_index, true)
        {
            let start = usize::from(body.offset);
            let rendered = &self.arena[start..start + usize::from(body.len)];
            let agrees = manual.verify.is_none_or(|(len, hash)| {
                rendered
                    .get(..usize::from(len))
                    .is_some_and(|lead| fnv1a(lead) == hash)
            });
            if agrees {
                self.emit_mutation(
                    handle,
                    MutationKind::UpdateBody {
                        body,
                        status,
                        late: false,
                        notify: false,
                    },
                );
                outcome = if whole {
                    MissingOutcome::Complete
                } else {
                    MissingOutcome::Improved
                };
            } else {
                outcome = MissingOutcome::Differs;
            }
        }
        let slot = self.pool.close_slot(slot_index).expect("occupied");
        if let Some(stream) = self.inbound.get_mut(&slot.stream) {
            stream.cancel_pending(slot.message_id, None);
        }
        self.note_refetch_ended(
            slot.stream,
            slot.message_id,
            outcome == MissingOutcome::Differs,
            now_ms,
        );
        self.push_output(Output::Event(Event::MissingRequestFinished {
            handle,
            outcome,
        }));
        outcome
    }

    fn note_refetch_ended(
        &mut self,
        stream: StreamKey,
        message_id: u8,
        differs: bool,
        now_ms: u64,
    ) {
        self.forget_refetch_ended(&stream, message_id);
        if self.ended_refetches.is_full() {
            self.ended_refetches.pop_front();
        }
        let _ = self.ended_refetches.push_back(EndedRefetch {
            stream,
            message_id,
            differs,
            at_ms: now_ms,
        });
    }

    /// Take `id` on `key`'s stream off the re-fetches that ended: it is
    /// being asked for again.
    fn forget_refetch_ended(&mut self, key: &StreamKey, id: u8) {
        let mut kept = Deque::new();
        for ended in self.ended_refetches.iter() {
            if ended.stream != *key || ended.message_id != id {
                let _ = kept.push_back(*ended);
            }
        }
        self.ended_refetches = kept;
    }

    /// Whether `id` on `key`'s stream is a re-fetch that ended lately.
    fn refetch_ended(&self, key: &StreamKey, id: u8, now_ms: u64) -> bool {
        let window = self.config.resend_window_ms;
        self.ended_refetches.iter().any(|ended| {
            ended.stream == *key
                && ended.message_id == id
                && now_ms.saturating_sub(ended.at_ms) < window
        })
    }

    /// An edit or a delete replaced message `id` of `key`'s stream: end its
    /// reassembly, if one is open, without showing what it gathered.
    fn supersede(&mut self, key: StreamKey, id: u8, now_ms: u64) {
        let Some(slot) = self
            .inbound
            .get(&key)
            .and_then(|stream| self.pool.find_slot(&key, stream.epoch, id))
            .and_then(|slot_index| self.pool.close_slot(slot_index))
        else {
            return;
        };
        if let Some(stream) = self.inbound.get_mut(&key) {
            stream.cancel_pending(id, None);
        }
        if slot.is_refetch() {
            self.note_refetch_ended(key, id, false, now_ms);
        }
        if slot.manual.is_some() {
            self.push_output(Output::Event(Event::MissingRequestFinished {
                handle: slot.handle,
                outcome: MissingOutcome::NoImprovement,
            }));
        }
    }

    /// End every reassembly of `key`'s stream, whose sequence is no longer
    /// followed.
    fn drop_stream_slots(&mut self, key: &StreamKey, now_ms: u64) {
        for index in 0..SLOTS {
            let room = self.arena_has_room_for_a_render();
            let Some(slot) = self.pool.slots[index]
                .as_mut()
                .filter(|slot| slot.stream == *key)
            else {
                continue;
            };
            if slot.announced && !room {
                // Its final render waits for the next tick.
                slot.deadline_ms = now_ms;
            } else {
                self.finalize_slot(index, now_ms, RepairOutcome::Expired, true);
            }
        }
    }

    /// When a group repair may go out without the user: the time
    /// since this node last sent in the conversation, to be added to the
    /// usual grace, or `None` when that was too long ago (or never) and the
    /// gap waits for the user.
    fn group_repair_delay(&self, conversation: &ConversationKey, now_ms: u64) -> Option<u64> {
        let sent = self.outbound.get(conversation)?.last_sent_ms()?;
        let since = now_ms.saturating_sub(sent);
        (since <= self.config.group_active_window_ms).then_some(since)
    }

    /// Automatic request attempts for one missing frame of `conversation`.
    fn repair_budget(&self, conversation: &ConversationKey) -> u8 {
        match conversation {
            ConversationKey::GroupChat { .. } => self.config.max_group_repair_attempts,
            _ => self.config.max_repair_attempts,
        }
    }

    /// Finalize a slot: emit its final partial render (when displayable) and
    /// release its pages.
    fn finalize_slot(
        &mut self,
        slot_index: usize,
        now_ms: u64,
        outcome: RepairOutcome,
        evicted: bool,
    ) {
        let Some(slot) = self.pool.slots[slot_index].as_ref() else {
            return;
        };
        let key = slot.stream;
        let epoch = slot.epoch;
        let id = slot.message_id;
        let announced = slot.announced;
        let handle = slot.handle;
        let complete = slot.is_complete();
        let manual = slot.manual;
        // Expiry passes as eviction too; only a slot taken early was evicted.
        let evicted_early = evicted && now_ms < slot.deadline_ms;
        if manual.is_some_and(|manual| manual.refetch) {
            if evicted {
                self.push_output(Output::Diagnostic(Diagnostic::ReassemblyEvicted {
                    message_id: id,
                }));
            }
            if evicted_early {
                self.pool.close_slot(slot_index);
                if let Some(stream) = self.inbound.get_mut(&key) {
                    stream.cancel_pending(id, None);
                }
                self.note_refetch_ended(key, id, false, now_ms);
                self.push_output(Output::Event(Event::MissingRequestFinished {
                    handle,
                    outcome: MissingOutcome::Evicted,
                }));
            } else {
                let unimproved = match outcome {
                    RepairOutcome::Unavailable => MissingOutcome::Unavailable,
                    _ => MissingOutcome::NoImprovement,
                };
                self.end_refetch(slot_index, false, unimproved, now_ms);
            }
            return;
        }
        let present = slot.present;
        // The gap this reassembly took over, when it has shown nothing.
        let placeholder = (slot.late && !announced).then_some(handle);

        // Out of room even once progress renders have given way, the body
        // already shown stays rather than being replaced with an empty one.
        if announced
            && !complete
            && let Some(Rendered { body, status }) = self.render_to_arena(slot_index, true)
        {
            self.emit_mutation(
                handle,
                MutationKind::UpdateBody {
                    body,
                    status,
                    late: false,
                    notify: false,
                },
            );
        }
        self.pool.close_slot(slot_index);
        if evicted {
            self.push_output(Output::Diagnostic(Diagnostic::ReassemblyEvicted {
                message_id: id,
            }));
        }
        if let Some(stream) = self.inbound.get_mut(&key) {
            // After a Sequence Reset the ID names another message.
            if stream.epoch == epoch {
                stream.cancel_pending(id, None);
            }
            stream.last_active_ms = now_ms;
        }
        if let Some(placeholder) = placeholder {
            self.flip_placeholder_unavailable(key, id, placeholder);
        }
        self.push_output(Output::Event(Event::RepairFinished {
            conversation: key.conversation,
            sender: key.sender,
            message_id: id,
            outcome,
        }));
        if let Some(manual) = manual {
            let outcome = if present != manual.floor {
                MissingOutcome::Improved
            } else if evicted_early {
                MissingOutcome::Evicted
            } else if outcome == RepairOutcome::Unavailable {
                MissingOutcome::Unavailable
            } else {
                MissingOutcome::NoImprovement
            };
            self.push_output(Output::Event(Event::MissingRequestFinished {
                handle,
                outcome,
            }));
        }
    }

    // ------------------------------------------------------------------
    // Outbound encoding
    // ------------------------------------------------------------------

    /// Ignore replies to outstanding lookups of the retired content.
    fn retire_archive(&mut self, conversation: ConversationKey, message_id: u8) {
        self.lookups.retain(|lookup| {
            lookup.conversation != conversation || lookup.sequence.message_id != message_id
        });
        self.push_output(Output::DeleteArchive {
            conversation,
            message_id,
        });
    }

    /// Commit once the first frame fits, before releasing any fragments.
    fn commit_send(
        &mut self,
        conversation: ConversationKey,
        message_id: u8,
        editing: Option<u8>,
        now_ms: u64,
    ) {
        let stream = self.outbound.get_mut(&conversation).expect("present");
        debug_assert_eq!(message_id, stream.next_id);
        stream.allocate(now_ms, editing);
        let (next_id, epoch) = (stream.next_id, stream.epoch);

        // A pending lookup must not outlive the record of what it edited.
        let window = self.config.resend_window_ms;
        self.lookups.retain(|lookup| {
            lookup.conversation != conversation
                || stream.sent_recently(lookup.sequence.message_id, now_ms, window)
        });
        self.push_output(Output::StoreCheckpoint {
            conversation,
            next_id,
            epoch,
        });
        self.retire_archive(conversation, message_id);
    }

    fn encode_and_queue(
        &mut self,
        conversation: ConversationKey,
        handle: MessageHandle,
        template: &TextMessage<'_>,
        message_id: u8,
        budget: usize,
        now_ms: u64,
    ) -> Result<(), ComposeError> {
        let body = template.body;
        let destination = destination_for(&conversation);
        let mut buffer = [0u8; MAX_FRAME];
        let Some(plan) = FrameRoom::of(template, budget)
            .map_err(ComposeError::Encode)?
            .plan(body.len())
            .map_err(|_| ComposeError::TooLarge)?
        else {
            let len = codec::encode(template, &mut buffer).map_err(ComposeError::Encode)?;
            // The plan sizes bodies only: a message with none, such as a
            // delete, can still have options that outgrow the budget.
            if len > budget {
                return Err(ComposeError::TooLarge);
            }
            self.commit_send(conversation, message_id, template.editing, now_ms);
            let mut frame = heapless::Vec::new();
            let _ = frame.extend_from_slice(&buffer[..len]);
            self.queue_transmit(
                destination,
                Some(ArchiveKey {
                    conversation,
                    message_id,
                    fragment: None,
                }),
                frame,
                Some(Track {
                    handle,
                    fragment: None,
                    fragments: 1,
                }),
            );
            return Ok(());
        };

        for index in 0..plan.count {
            let range = plan.range(index);
            let mut message = if index == 0 {
                *template
            } else {
                // Continuation fragments carry only sequence metadata.
                let mut continuation = TextMessage::basic("");
                continuation.sequence = template.sequence;
                continuation
            };
            message.sequence = Some(MessageSequence {
                message_id,
                fragment: Some(Fragment {
                    index,
                    count: plan.count,
                }),
            });
            message.body = &body[range];
            let len = codec::encode(&message, &mut buffer).map_err(ComposeError::Encode)?;
            if len > budget {
                return Err(ComposeError::TooLarge);
            }
            if index == 0 {
                self.commit_send(conversation, message_id, template.editing, now_ms);
            }
            let mut frame = heapless::Vec::new();
            let _ = frame.extend_from_slice(&buffer[..len]);
            self.queue_transmit(
                destination,
                Some(ArchiveKey {
                    conversation,
                    message_id,
                    fragment: Some(index),
                }),
                frame,
                Some(Track {
                    handle,
                    fragment: Some(index),
                    fragments: plan.count,
                }),
            );
        }
        Ok(())
    }

    /// Re-encode `body` under the original message ID and emit it as
    /// archive-only material (never transmitted): the resend service will
    /// serve this in place of the superseded original. The replacement is a
    /// plain content frame—the option set the original carried is not
    /// retained by the engine, and a requester that missed the original only
    /// needs its current content at its sequence position. Best-effort: an
    /// encode failure leaves the ID's archive empty (the preceding
    /// [`Output::DeleteArchive`] already retired the original), which the
    /// resend service answers as Message Unavailable—never stale content.
    ///
    /// Its fragments are planned afresh against `budget`, the destination's
    /// as it stands now, rather than following the original's boundaries.
    fn archive_replacement(
        &mut self,
        conversation: ConversationKey,
        message_id: u8,
        body: &[u8],
        budget: usize,
    ) {
        let mut template = TextMessage::basic("");
        template.sequence = Some(MessageSequence::unfragmented(message_id));

        let mut buffer = [0u8; MAX_FRAME];
        let Ok(room) = FrameRoom::of(&template, budget) else {
            return;
        };
        let Ok(plan) = room.plan(body.len()) else {
            return;
        };

        let Some(plan) = plan else {
            let mut message = template;
            message.body = body;
            let Ok(len) = codec::encode(&message, &mut buffer) else {
                return;
            };
            let mut frame = heapless::Vec::new();
            let _ = frame.extend_from_slice(&buffer[..len]);
            self.push_output(Output::StoreArchive {
                key: ArchiveKey {
                    conversation,
                    message_id,
                    fragment: None,
                },
                payload: frame,
            });
            return;
        };

        for index in 0..plan.count {
            let range = plan.range(index);
            let mut message = TextMessage::basic("");
            message.sequence = Some(MessageSequence {
                message_id,
                fragment: Some(Fragment {
                    index,
                    count: plan.count,
                }),
            });
            message.body = &body[range];
            let Ok(len) = codec::encode(&message, &mut buffer) else {
                return;
            };
            let mut frame = heapless::Vec::new();
            let _ = frame.extend_from_slice(&buffer[..len]);
            self.push_output(Output::StoreArchive {
                key: ArchiveKey {
                    conversation,
                    message_id,
                    fragment: Some(index),
                },
                payload: frame,
            });
        }
    }

    fn queue_transmit(
        &mut self,
        destination: Destination,
        archive: Option<ArchiveKey>,
        payload: heapless::Vec<u8, MAX_FRAME>,
        track: Option<Track>,
    ) -> u32 {
        let transmission_id = self.next_transmission;
        self.next_transmission = self.next_transmission.wrapping_add(1);
        if let Some(track) = track {
            if self.in_flight.is_full() {
                self.in_flight.remove(0);
            }
            let _ = self.in_flight.push(InFlightFrame {
                transmission_id,
                handle: track.handle,
                fragment: track.fragment,
                fragments: track.fragments,
                archive,
                expects_ack: matches!(destination, Destination::Peer(_)),
            });
        }
        self.push_output(Output::Transmit(Transmission {
            transmission_id,
            destination,
            archive,
            message: track.map(|track| track.handle),
            payload,
        }));
        transmission_id
    }

    // ------------------------------------------------------------------
    // Reference resolution
    // ------------------------------------------------------------------

    /// Build the wire Regarding form for a locally known message handle.
    fn wire_reference_for(
        &self,
        conversation: ConversationKey,
        handle: MessageHandle,
    ) -> Option<Regarding> {
        let multicast = conversation.uses_multicast_references();
        if let Some(stream) = self.outbound.get(&conversation)
            && let Some(id) = stream.refs.lookup_handle(handle)
            && stream.can_reference(id, None)
        {
            return Some(if multicast {
                Regarding::Multicast {
                    message_id: id,
                    source_prefix: umsh_core::NodeHint([
                        self.local_key.0[0],
                        self.local_key.0[1],
                        self.local_key.0[2],
                    ]),
                }
            } else if conversation.is_one_to_one() {
                Regarding::Own { message_id: id }
            } else {
                Regarding::Unicast { message_id: id }
            });
        }
        for (key, stream) in self.inbound.iter() {
            if key.conversation != conversation {
                continue;
            }
            if let Some(id) = stream.refs.lookup_handle(handle) {
                return Some(if multicast {
                    let prefix = key.sender.hint()?;
                    Regarding::Multicast {
                        message_id: id,
                        source_prefix: prefix,
                    }
                } else {
                    Regarding::Unicast { message_id: id }
                });
            }
        }
        None
    }

    /// Resolve a compose-time regarding target into the wire form to send and
    /// the reference to export on the transcript mutation.
    fn resolve_regarding(
        &self,
        conversation: ConversationKey,
        target: RegardingRef,
    ) -> Result<(Regarding, ResolvedRef), ComposeError> {
        let (message_id, direction, sender_hint, epoch) = match target {
            RegardingRef::Handle(handle) => {
                let wire = self
                    .wire_reference_for(conversation, handle)
                    .ok_or(ComposeError::UnknownRegarding)?;
                return Ok((wire, ResolvedRef::Handle(handle)));
            }
            RegardingRef::Wire {
                message_id,
                direction,
                sender_hint,
                epoch,
            } => (message_id, direction, sender_hint, epoch),
        };

        let sender = regarding_sender(conversation, direction, sender_hint)
            .ok_or(ComposeError::UnknownRegarding)?;
        match direction {
            Direction::Outbound => {
                let stream = self
                    .outbound
                    .get(&conversation)
                    .ok_or(ComposeError::UnknownRegarding)?;
                if !stream.can_reference(message_id, epoch) {
                    return Err(ComposeError::UnknownRegarding);
                }
            }
            Direction::Inbound => {
                let live = self.inbound.get(&StreamKey {
                    conversation,
                    sender,
                });
                if let Some(stream) = live
                    && epoch.is_some_and(|epoch| stream.epoch != epoch)
                {
                    return Err(ComposeError::UnknownRegarding);
                }
            }
        }

        let wire = if conversation.uses_multicast_references() {
            let source_prefix = match direction {
                Direction::Outbound => umsh_core::NodeHint([
                    self.local_key.0[0],
                    self.local_key.0[1],
                    self.local_key.0[2],
                ]),
                Direction::Inbound => sender.hint().ok_or(ComposeError::UnknownRegarding)?,
            };
            Regarding::Multicast {
                message_id,
                source_prefix,
            }
        } else if direction == Direction::Outbound && conversation.is_one_to_one() {
            Regarding::Own { message_id }
        } else {
            Regarding::Unicast { message_id }
        };
        // No live handle backs a wire-addressed target; the platform matches
        // the exported reference against its own persisted rows.
        Ok((
            wire,
            ResolvedRef::Unresolved(crate::model::WireRef::SenderScoped { sender, message_id }),
        ))
    }

    /// Resolve a received wire reference to a stable handle where it can be.
    fn resolved_from_wire(
        &self,
        conversation: ConversationKey,
        sender: Option<SenderScope>,
        regarding: Regarding,
    ) -> ResolvedRef {
        match regarding {
            Regarding::Multicast {
                message_id,
                source_prefix,
            } => {
                let local_prefix = umsh_core::NodeHint([
                    self.local_key.0[0],
                    self.local_key.0[1],
                    self.local_key.0[2],
                ]);
                let ours = source_prefix == local_prefix;
                let own_id = if ours {
                    let stream = self.outbound.get(&conversation);
                    let own_id = stream.map_or(message_id, |s| s.edit_refs.resolve(message_id));
                    if let Some(handle) = stream.and_then(|s| s.refs.lookup(own_id)) {
                        return ResolvedRef::Handle(handle);
                    }
                    own_id
                } else {
                    message_id
                };
                let key = StreamKey {
                    conversation,
                    sender: SenderScope::ClaimedMember(source_prefix),
                };
                // A reference naming an edit stands for the message it
                // replaced; carry the collapsed ID into the fallback too, so
                // the platform matches the row it actually stored.
                let member = self.inbound.get(&key);
                let message_id = member
                    .map(|stream| stream.edit_refs.resolve(message_id))
                    .unwrap_or(message_id);
                if let Some(stream) = member
                    && !stream.collided
                    && let Some(handle) = stream.refs.lookup(message_id)
                {
                    return ResolvedRef::Handle(handle);
                }
                // Our own messages are kept as ours, whatever hint a member
                // names them by, long after the ring has forgotten them.
                ResolvedRef::Unresolved(crate::model::WireRef::SenderScoped {
                    sender: if ours {
                        SenderScope::Local
                    } else {
                        SenderScope::ClaimedMember(source_prefix)
                    },
                    message_id: if ours { own_id } else { message_id },
                })
            }
            Regarding::Own { message_id } => {
                let Some(sender) = sender else {
                    return ResolvedRef::Unknown;
                };
                let stream = self.inbound.get(&StreamKey {
                    conversation,
                    sender,
                });
                let message_id = stream.map_or(message_id, |s| s.edit_refs.resolve(message_id));
                match stream.and_then(|s| s.refs.lookup(message_id)) {
                    Some(handle) => ResolvedRef::Handle(handle),
                    None => ResolvedRef::Unresolved(crate::model::WireRef::SenderScoped {
                        sender,
                        message_id,
                    }),
                }
            }
            Regarding::Unicast { message_id } if conversation.is_one_to_one() => {
                self.resolved_addressed_to_us(conversation, sender, message_id)
            }
            Regarding::Unicast { message_id } => {
                // A room numbers its messages itself, but this node still
                // keeps its own and the room's streams apart.
                let inbound_key = sender.map(|sender| StreamKey {
                    conversation,
                    sender,
                });
                let inbound_stream = inbound_key.and_then(|key| self.inbound.get(&key));
                let outbound_stream = self.outbound.get(&conversation);
                // Either side may have edited the target; collapse through
                // whichever stream knows the ID as an edit of its own.
                let message_id = inbound_stream
                    .map(|stream| stream.edit_refs.resolve(message_id))
                    .filter(|resolved| *resolved != message_id)
                    .or_else(|| outbound_stream.map(|stream| stream.edit_refs.resolve(message_id)))
                    .unwrap_or(message_id);
                let inbound = inbound_stream.and_then(|stream| stream.refs.lookup(message_id));
                let outbound = outbound_stream.and_then(|stream| stream.refs.lookup(message_id));
                match (inbound, outbound) {
                    (Some(handle), None) | (None, Some(handle)) => ResolvedRef::Handle(handle),
                    _ => ResolvedRef::Unresolved(match sender {
                        Some(sender) => crate::model::WireRef::SenderScoped { sender, message_id },
                        None => crate::model::WireRef::RoomCanonical { message_id },
                    }),
                }
            }
        }
    }

    /// A one-octet reference in a one-to-one conversation: a message of ours.
    ///
    /// Senders that predate [`Regarding::Own`] also used this form for their
    /// own messages, so an ID we cannot have sent is looked for in theirs.
    /// The ring is too short to prove we did not send one we could have, so
    /// that stays the store's to settle; it holds both streams, and looks in
    /// ours first. This fallback goes when those senders do.
    fn resolved_addressed_to_us(
        &self,
        conversation: ConversationKey,
        sender: Option<SenderScope>,
        message_id: u8,
    ) -> ResolvedRef {
        let outbound = self.outbound.get(&conversation);
        let ours = outbound.map_or(message_id, |s| s.edit_refs.resolve(message_id));
        if let Some(handle) = outbound.and_then(|s| s.refs.lookup(ours)) {
            return ResolvedRef::Handle(handle);
        }
        if !self.may_have_sent(conversation, ours)
            && let Some(sender) = sender
        {
            let stream = self.inbound.get(&StreamKey {
                conversation,
                sender,
            });
            let theirs = stream.map_or(message_id, |s| s.edit_refs.resolve(message_id));
            return match stream.and_then(|s| s.refs.lookup(theirs)) {
                Some(handle) => ResolvedRef::Handle(handle),
                None => ResolvedRef::Unresolved(crate::model::WireRef::SenderScoped {
                    sender,
                    message_id: theirs,
                }),
            };
        }
        ResolvedRef::Unresolved(crate::model::WireRef::SenderScoped {
            sender: SenderScope::Local,
            message_id: ours,
        })
    }

    /// Whether `message_id` lies in what this node has allocated in
    /// `conversation`, as far as it can tell.
    fn may_have_sent(&self, conversation: ConversationKey, message_id: u8) -> bool {
        let next_id = match self.outbound.get(&conversation) {
            Some(stream) => stream.next_id,
            None => match self
                .cold_checkpoints
                .iter()
                .find(|(key, _, _)| *key == conversation)
            {
                Some(&(_, next_id, _)) => next_id,
                None => return false,
            },
        };
        let delta = next_id.wrapping_sub(message_id);
        delta != 0 && delta <= 128
    }

    // ------------------------------------------------------------------
    // Infrastructure
    // ------------------------------------------------------------------

    fn ensure_outbound(&mut self, conversation: ConversationKey, now_ms: u64) {
        if self.outbound.contains_key(&conversation) {
            return;
        }
        if self.outbound.len() == self.outbound.capacity()
            && let Some(oldest) = self
                .outbound
                .iter()
                .min_by_key(|(_, stream)| stream.last_active_ms)
                .map(|(key, _)| *key)
        {
            // Demote the evicted stream's continuity to the cold stash so
            // reactivation resumes its sequence instead of resetting.
            if let Some(stream) = self.outbound.remove(&oldest)
                && !stream.announce_reset
            {
                self.lookups.retain(|lookup| lookup.conversation != oldest);
                self.stash_checkpoint(oldest, stream.next_id, stream.epoch);
            }
            self.push_output(Output::Diagnostic(Diagnostic::StreamEvicted));
        }
        let cold = self
            .cold_checkpoints
            .iter()
            .position(|(key, _, _)| *key == conversation);
        let stream = match cold {
            Some(position) => {
                let (_, next_id, epoch) = self.cold_checkpoints.remove(position);
                OutboundStream {
                    next_id,
                    epoch,
                    announce_reset: false,
                    refs: Default::default(),
                    edit_refs: Default::default(),
                    last_active_ms: now_ms,
                    recent: heapless::Deque::new(),
                }
            }
            None => OutboundStream::fresh(now_ms),
        };
        let _ = self.outbound.insert(conversation, stream);
    }

    /// Record `(next_id, epoch)` continuity for an inactive conversation,
    /// displacing the oldest entry when the stash is full.
    fn stash_checkpoint(&mut self, conversation: ConversationKey, next_id: u8, epoch: u16) {
        self.cold_checkpoints
            .retain(|(key, _, _)| *key != conversation);
        if self.cold_checkpoints.is_full() {
            self.cold_checkpoints.remove(0);
        }
        let _ = self.cold_checkpoints.push((conversation, next_id, epoch));
    }

    /// Make sure `key` has an inbound stream of the given standing,
    /// evicting another to make room. Unaccepted senders hold at most
    /// [`UNACCEPTED_STREAMS`] streams and evict only among themselves, so
    /// `false` means an unaccepted sender found every stream accepted.
    fn ensure_inbound(&mut self, key: StreamKey, standing: Standing, now_ms: u64) -> bool {
        let unaccepted = !standing.is_accepted();
        if self.inbound.contains_key(&key) {
            self.restand(key, unaccepted, now_ms);
            return true;
        }
        if unaccepted && self.unaccepted_streams() >= UNACCEPTED_STREAMS {
            self.evict_stream(Some(key), true, now_ms);
        }
        if self.inbound.len() == self.inbound.capacity()
            && !self.evict_stream(None, unaccepted, now_ms)
        {
            return false;
        }
        let mut stream = InboundStream::new(now_ms);
        stream.unaccepted = unaccepted;
        let _ = self.inbound.insert(key, stream);
        true
    }

    fn unaccepted_streams(&self) -> usize {
        self.inbound
            .values()
            .filter(|stream| stream.unaccepted)
            .count()
    }

    /// Evict the least recently active stream, an unaccepted sender's
    /// first, other than `keep`; `unaccepted_only` limits it to those.
    /// Whether one was.
    fn evict_stream(
        &mut self,
        keep: Option<StreamKey>,
        unaccepted_only: bool,
        now_ms: u64,
    ) -> bool {
        let Some(oldest) = self
            .inbound
            .iter()
            .filter(|(key, _)| Some(**key) != keep)
            .filter(|(_, stream)| !unaccepted_only || stream.unaccepted)
            .min_by_key(|(_, stream)| (!stream.unaccepted, stream.last_active_ms))
            .map(|(key, _)| *key)
        else {
            return false;
        };
        self.drop_stream_slots(&oldest, now_ms);
        // Nothing will repair its gaps any more.
        let pending = (self.inbound.get_mut(&oldest))
            .map(|stream| core::mem::take(&mut stream.pending))
            .unwrap_or_default();
        for repair in pending {
            if let Some(handle) = repair.handle {
                self.flip_placeholder_unavailable(oldest, repair.message_id, handle);
            }
        }
        self.inbound.remove(&oldest);
        self.push_output(Output::Diagnostic(Diagnostic::StreamEvicted));
        true
    }

    /// Give up on one inbound stream: what is missing of it is lost, and
    /// what came in part stays as it is. For a host about to
    /// [`reset`](Self::reset), which would forget the repairs and leave
    /// their slots waiting. Returns `false` once there is none left; drain
    /// the outputs after each.
    pub fn abandon_stream(&mut self, now_ms: u64) -> bool {
        self.evict_stream(None, false, now_ms)
    }

    /// Update the standing of the senders' streams (see
    /// [`crate::requests`]). A stream that loses its standing stops
    /// repairing on its own—its gaps wait for the user—and the capped
    /// shares are restored by evicting the oldest unaccepted streams and
    /// reassemblies. One that gains it keeps any held gaps for the user.
    ///
    /// Returns whether that is all done. Many streams can have more to say
    /// than the output queue holds: on `false`, drain it and call again.
    #[must_use]
    pub fn set_standing(
        &mut self,
        classify: impl Fn(&ConversationKey) -> Standing,
        now_ms: u64,
    ) -> bool {
        let keys: heapless::Vec<StreamKey, 16> = self.inbound.keys().copied().collect();
        for key in keys {
            if !self.has_room_to_restand() {
                return false;
            }
            let unaccepted = !classify(&key.conversation).is_accepted();
            self.restanding |= self.give_standing(key, unaccepted);
        }
        // Only a change takes anything: what is over its share otherwise is
        // there because the user asked for it.
        while self.restanding {
            if !self.has_room_to_restand() {
                return false;
            }
            self.restanding = self.trim_unaccepted(None, now_ms);
        }
        true
    }

    /// Whether the output queue has room for one step of
    /// [`Self::set_standing`]: two outputs for each repair a stream holds,
    /// or, as one is evicted, one for each and three for each reassembly.
    fn has_room_to_restand(&self) -> bool {
        self.outputs.capacity() - self.outputs.len() >= 24
    }

    /// Give one stream, and its reassemblies, the standing `unaccepted`,
    /// and restore the capped shares.
    fn restand(&mut self, key: StreamKey, unaccepted: bool, now_ms: u64) {
        if self.give_standing(key, unaccepted) {
            while self.trim_unaccepted(Some(key), now_ms) {}
        }
    }

    /// Evict one stream other than `keep`, or one reassembly, of the
    /// unaccepted senders', if they hold more than their share. Returns
    /// whether it did.
    fn trim_unaccepted(&mut self, keep: Option<StreamKey>, now_ms: u64) -> bool {
        if self.unaccepted_streams() > UNACCEPTED_STREAMS && self.evict_stream(keep, true, now_ms) {
            return true;
        }
        if self.pool.unaccepted_slots() > UNACCEPTED_SLOTS
            && let Some(oldest) = self.pool.victim_slot(None, false, true)
        {
            self.finalize_slot(oldest, now_ms, RepairOutcome::Expired, true);
            return true;
        }
        false
    }

    /// Give one stream, and its reassemblies, the standing `unaccepted`.
    /// Returns whether it just became so.
    fn give_standing(&mut self, key: StreamKey, unaccepted: bool) -> bool {
        let Some(stream) = self.inbound.get_mut(&key) else {
            return false;
        };
        if stream.unaccepted == unaccepted {
            return false;
        }
        stream.unaccepted = unaccepted;
        for slot in self.pool.slots.iter_mut().flatten() {
            if slot.stream == key {
                slot.unaccepted = unaccepted;
            }
        }
        if !unaccepted {
            return false;
        }
        // Automatic repair stops; what a person asked for goes on.
        let mut held: heapless::Vec<(u8, Option<MessageHandle>, bool), 8> = heapless::Vec::new();
        let stream = self.inbound.get_mut(&key).expect("present");
        for entry in stream.pending.iter_mut() {
            if entry.manual || entry.deadline_ms.is_none() {
                continue;
            }
            let started = entry.attempts > 0;
            entry.deadline_ms = None;
            entry.attempts = 0;
            let _ = held.push((
                entry.message_id,
                entry.handle.filter(|_| entry.fragment.is_none()),
                started,
            ));
        }
        for (message_id, placeholder, started) in held {
            if started {
                self.push_output(Output::Event(Event::RepairFinished {
                    conversation: key.conversation,
                    sender: key.sender,
                    message_id,
                    outcome: RepairOutcome::Exhausted,
                }));
            }
            if let Some(handle) = placeholder {
                self.set_placeholder(key, message_id, handle, Presence::GapIdle);
            }
        }
        true
    }

    fn alloc_handle(&mut self) -> MessageHandle {
        let handle = MessageHandle(self.next_handle);
        self.next_handle = self.next_handle.wrapping_add(1);
        handle
    }

    /// Reserve an ordered transcript slot for a detected sequence gap: emit a
    /// `GapPending` placeholder (empty body, spinner on the host) and register
    /// its handle so the backfilled frame fills the same slot in place.
    fn emit_gap_placeholder(
        &mut self,
        key: StreamKey,
        id: u8,
        epoch: u16,
        presence: Presence,
    ) -> MessageHandle {
        let handle = self.alloc_handle();
        self.emit_mutation(
            handle,
            MutationKind::Insert {
                conversation: key.conversation,
                sender: key.sender,
                direction: Direction::Inbound,
                message_type: MessageType::Basic,
                wire_id: Some(id),
                epoch,
                client_token: None,
                sender_handle: None,
                regarding: None,
                bg_color: None,
                text_color: None,
                body: BodyRef { offset: 0, len: 0 },
                status: CompletionStatus::Complete,
                presence,
                late: false,
                notify: false,
                unknown_original: false,
            },
        );
        if let Some(stream) = self.inbound.get_mut(&key) {
            stream.refs.record(id, handle);
        }
        handle
    }

    /// An edit arrived whose target is a still-missing message with a
    /// reserved gap slot. The edit *is* that slot's current content: fill the
    /// placeholder with it (or remove the placeholder for a delete), cancel
    /// the pending repair, and account for the original ID so the superseded
    /// original—should it still arrive—is dropped as a duplicate instead
    /// of overwriting the newer content. Returns whether a slot was filled.
    fn fill_gap_with_edit(
        &mut self,
        envelope: &Envelope,
        key: StreamKey,
        original_id: u8,
        body: &[u8],
        now_ms: u64,
    ) -> bool {
        let Some(placeholder) = self.inbound.get(&key).and_then(|stream| {
            stream
                .pending
                .iter()
                .find(|pending| pending.message_id == original_id && pending.fragment.is_none())
                .and_then(|pending| pending.handle)
                .or_else(|| {
                    // Or a reassembly took the gap over, and has shown
                    // nothing in its place.
                    let index = self.pool.find_slot(&key, stream.epoch, original_id)?;
                    let slot = self.pool.slots[index].as_ref()?;
                    (slot.late && !slot.announced).then_some(slot.handle)
                })
        }) else {
            return false;
        };

        self.supersede(key, original_id, now_ms);
        if let Some(stream) = self.inbound.get_mut(&key) {
            stream.cancel_pending(original_id, None);
            stream.seen.insert(original_id);
        }
        self.push_output(Output::Event(Event::RepairFinished {
            conversation: key.conversation,
            sender: key.sender,
            message_id: original_id,
            outcome: RepairOutcome::Repaired,
        }));

        if body.is_empty() {
            // The missing message was deleted; its slot simply goes away.
            self.emit_mutation(
                placeholder,
                MutationKind::Delete {
                    conversation: key.conversation,
                    original: ResolvedRef::Handle(placeholder),
                },
            );
            return true;
        }

        let body_ref = self
            .arena_store_lossy_reclaiming(body)
            .unwrap_or(BodyRef { offset: 0, len: 0 });
        let epoch = self
            .inbound
            .get(&key)
            .map(|stream| stream.epoch)
            .unwrap_or(0);
        self.emit_mutation(
            placeholder,
            MutationKind::Insert {
                conversation: envelope.conversation,
                sender: envelope.sender,
                direction: Direction::Inbound,
                message_type: MessageType::Basic,
                wire_id: Some(original_id),
                epoch,
                client_token: None,
                sender_handle: None,
                regarding: None,
                bg_color: None,
                text_color: None,
                body: body_ref,
                status: CompletionStatus::Complete,
                presence: Presence::Present,
                late: true,
                notify: true,
                unknown_original: false,
            },
        );
        // The slot shows edited content; mark it as such.
        self.emit_mutation(
            placeholder,
            MutationKind::Edit {
                conversation: key.conversation,
                sender: key.sender,
                original: ResolvedRef::Handle(placeholder),
                body: body_ref,
            },
        );
        true
    }

    /// Flip a still-outstanding gap placeholder to `Unavailable`: the repair
    /// was exhausted, expired, disclaimed, or abandoned. The row stays in
    /// place as a visible loss marker rather than silently vanishing.
    fn flip_placeholder_unavailable(&mut self, key: StreamKey, id: u8, handle: MessageHandle) {
        self.set_placeholder(key, id, handle, Presence::Unavailable);
    }

    /// Redraw a gap placeholder with `presence`. Only `Unavailable` gives up
    /// the ID's mapping; a gap still waiting can still be filled.
    fn set_placeholder(
        &mut self,
        key: StreamKey,
        id: u8,
        handle: MessageHandle,
        presence: Presence,
    ) {
        self.emit_mutation(handle, MutationKind::Placeholder { presence });
        if presence == Presence::Unavailable
            && let Some(stream) = self.inbound.get_mut(&key)
        {
            stream.refs.retire(id);
        }
    }

    fn emit_mutation(&mut self, handle: MessageHandle, kind: MutationKind) {
        let revision = self.revision;
        self.revision = self.revision.wrapping_add(1);
        self.push_output(Output::StoreMessage(MessageMutation {
            handle,
            revision,
            kind,
        }));
    }

    fn push_output(&mut self, output: Output) {
        if self.outputs.push_back(output).is_err() {
            self.lost_outputs = self.lost_outputs.wrapping_add(1);
        }
    }

    fn arena_store(&mut self, text: &str) -> Option<BodyRef> {
        let bytes = text.as_bytes();
        if bytes.len() > u16::MAX as usize
            || self
                .arena_used
                .checked_add(bytes.len())
                .is_none_or(|end| end > ARENA_SIZE)
        {
            self.push_output(Output::Diagnostic(Diagnostic::OutputOverflow));
            return None;
        }
        let offset = self.arena_used;
        self.arena[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.arena_used += bytes.len();
        Some(BodyRef {
            offset: offset as u16,
            len: bytes.len() as u16,
        })
    }

    /// Store `bytes` as text, each invalid sequence replaced by U+FFFD: a
    /// sender that fumbled its encoding still said something.
    fn arena_store_lossy(&mut self, bytes: &[u8]) -> Option<BodyRef> {
        let offset = self.arena_used;
        let stored = bytes.utf8_chunks().try_for_each(|chunk| {
            self.arena_store(chunk.valid())?;
            if !chunk.invalid().is_empty() {
                self.arena_store("\u{FFFD}")?;
            }
            Some(())
        });
        if stored.is_none() {
            // Give back what the part that did fit took.
            self.arena_used = offset;
            return None;
        }
        Some(BodyRef {
            offset: offset as u16,
            len: (self.arena_used - offset) as u16,
        })
    }

    /// Whether the arena can take the largest body a slot renders to.
    ///
    /// Work that renders a slot waits for the next tick, when the arena
    /// starts empty again, rather than render into too little room and
    /// replace a body already shown with an empty one.
    fn arena_has_room_for_a_render(&self) -> bool {
        ARENA_SIZE - self.arena_used >= REASSEMBLED_BODY_MAX + 64
    }

    /// Make room for `needed` more bytes in the arena by dropping queued
    /// progress renders, oldest first. Returns whether there is room.
    ///
    /// A progress render shows part of a message that a later render of
    /// the same message carries forward, and a progress update is already
    /// skipped when the arena is short. So one can give way to a body that
    /// must be emitted, rather than that body being emitted empty.
    ///
    /// Moves the bodies after each dropped one, so it must run before the
    /// caller takes any [`BodyRef`] it has yet to queue.
    fn reclaim_arena(&mut self, needed: usize) -> bool {
        while ARENA_SIZE - self.arena_used < needed {
            let Some(index) = self.outputs.iter().position(|output| {
                matches!(
                    output,
                    Output::StoreMessage(MessageMutation {
                        kind: MutationKind::UpdateBody {
                            status: CompletionStatus::Partial {
                                finalized: false,
                                ..
                            },
                            late: false,
                            notify: false,
                            ..
                        },
                        ..
                    })
                )
            }) else {
                return false;
            };
            let mut dropped = None;
            for at in 0..self.outputs.len() {
                let output = self.outputs.pop_front().expect("within the length");
                if at == index {
                    dropped = Some(output);
                } else {
                    // Room was just made by the pop.
                    let _ = self.outputs.push_back(output);
                }
            }
            let Some(Output::StoreMessage(MessageMutation {
                kind: MutationKind::UpdateBody { body, .. },
                ..
            })) = dropped
            else {
                unreachable!("the position found a progress render");
            };
            self.arena_release(body);
        }
        true
    }

    /// Give back `freed`'s bytes, moving every body after it down to close
    /// the gap. A body still referenced by a queued output is kept.
    fn arena_release(&mut self, freed: BodyRef) {
        let start = usize::from(freed.offset);
        let len = usize::from(freed.len);
        let end = start + len;
        if len == 0
            || self.outputs.iter_mut().any(|output| {
                let mut shared = false;
                for_each_body(output, |body| shared |= *body == freed);
                shared
            })
        {
            return;
        }
        self.arena.copy_within(end..self.arena_used, start);
        self.arena_used -= len;
        for output in self.outputs.iter_mut() {
            for_each_body(output, |body| {
                if usize::from(body.offset) >= end {
                    body.offset -= freed.len;
                }
            });
        }
    }

    /// Store `bytes` lossily, as [`arena_store_lossy`](Self::arena_store_lossy)
    /// does, for a body that must be emitted: progress renders give way to
    /// it first.
    fn arena_store_lossy_reclaiming(&mut self, bytes: &[u8]) -> Option<BodyRef> {
        let needed = bytes
            .utf8_chunks()
            .map(|chunk| {
                let replacement = if chunk.invalid().is_empty() { 0 } else { 3 };
                chunk.valid().len() + replacement
            })
            .sum();
        self.reclaim_arena(needed);
        self.arena_store_lossy(bytes)
    }

    /// Render a slot into the arena, with its status: `finalized` when no
    /// more of it will come. `None` when the arena is out of room.
    fn try_render_to_arena(&mut self, slot_index: usize, finalized: bool) -> Option<Rendered> {
        self.render_slot_to_arena(slot_index, finalized, false)
    }

    /// Render a slot into the arena for a mutation that must be emitted:
    /// progress renders give way to it first. `None` only when the arena
    /// holds nothing that can.
    fn render_to_arena(&mut self, slot_index: usize, finalized: bool) -> Option<Rendered> {
        self.render_slot_to_arena(slot_index, finalized, true)
    }

    fn render_slot_to_arena(
        &mut self,
        slot_index: usize,
        finalized: bool,
        reclaim: bool,
    ) -> Option<Rendered> {
        let mut scratch = [0u8; REASSEMBLED_BODY_MAX + 64];
        let result = fragment::render_slot(&self.pool, slot_index, &mut scratch);
        let slot = self.pool.slots[slot_index].as_ref().expect("occupied");
        let status = if result.complete {
            CompletionStatus::Complete
        } else {
            CompletionStatus::Partial {
                present: slot.present,
                count: slot.count,
                finalized,
                gaps: result.gaps,
            }
        };
        if result.complete && result.had_invalid {
            // The spec validates UTF-8 only once every fragment is present;
            // a complete body that fails is rendered lossily and reported.
            let message_id = slot.message_id;
            self.push_output(Output::Diagnostic(Diagnostic::ReassembledInvalidUtf8 {
                message_id,
            }));
        }
        let text = core::str::from_utf8(&scratch[..result.len]).unwrap_or("");
        if reclaim {
            self.reclaim_arena(text.len());
        }
        let body = self.arena_store(text)?;
        Some(Rendered { body, status })
    }
}

/// Calls `f` on each body `output` refers to.
fn for_each_body(output: &mut Output, mut f: impl FnMut(&mut BodyRef)) {
    let Output::StoreMessage(mutation) = output else {
        return;
    };
    match &mut mutation.kind {
        MutationKind::Insert {
            sender_handle,
            body,
            ..
        } => {
            if let Some(handle) = sender_handle {
                f(handle);
            }
            f(body);
        }
        MutationKind::UpdateBody { body, .. } | MutationKind::Edit { body, .. } => f(body),
        MutationKind::Delete { .. } | MutationKind::Placeholder { .. } => {}
    }
}

/// The body one frame of a message carries within a budget, after the
/// options it is encoded with.
struct FrameRoom {
    /// Unfragmented.
    single: usize,
    /// As the first fragment, which carries the message's metadata.
    first: usize,
    /// As a continuation, which carries only its sequence.
    continuation: usize,
}

impl FrameRoom {
    /// The room `template`'s frames leave within `budget`, its body aside.
    /// Fragment metadata is measured at its widest, so a plan made from it
    /// holds for any fragment.
    fn of(template: &TextMessage<'_>, budget: usize) -> Result<Self, crate::EncodeError> {
        let budget = budget.min(MAX_FRAME);
        let room = |message: &TextMessage<'_>| {
            let mut options = *message;
            options.body = &[];
            let mut buffer = [0u8; MAX_FRAME];
            // A body follows the options' end marker.
            codec::encode(&options, &mut buffer).map(|len| budget.saturating_sub(len + 1))
        };
        let widest = Some(MessageSequence {
            message_id: template.sequence.map_or(0, |sequence| sequence.message_id),
            fragment: Some(Fragment {
                index: FRAGMENT_COUNT_MAX - 1,
                count: FRAGMENT_COUNT_MAX,
            }),
        });
        let first = TextMessage {
            sequence: widest,
            ..*template
        };
        let continuation = TextMessage {
            sequence: widest,
            ..TextMessage::basic("")
        };
        Ok(Self {
            single: room(template)?,
            first: room(&first)?,
            continuation: room(&continuation)?,
        })
    }

    fn plan(&self, body_len: usize) -> Result<Option<FragmentPlan>, fragment::BodyTooLarge> {
        FragmentPlan::plan(body_len, self.single, self.first, self.continuation)
    }

    /// The longest body that fits at [`FRAGMENT_COUNT_MAX`] fragments.
    fn max_body_len(&self) -> usize {
        let fragmented = self.first.min(FRAGMENT_BODY_MAX)
            + (FRAGMENT_COUNT_MAX as usize - 1) * self.continuation.min(FRAGMENT_BODY_MAX);
        fragmented
            .max(self.single.min(FRAGMENT_BODY_MAX))
            .min(REASSEMBLED_BODY_MAX)
    }
}

/// Delivery mode of a conversation, used for original sends and for resend
/// responses (which return on the conversation's mode, not the request's
/// arrival path).
pub fn destination_for(conversation: &ConversationKey) -> Destination {
    match conversation {
        ConversationKey::Direct { peer } => Destination::Peer(*peer),
        ConversationKey::Room { room } => Destination::Peer(*room),
        ConversationKey::GroupChat { group } => Destination::Group(*group),
        ConversationKey::GroupDirect { group, peer } => Destination::GroupPeer {
            group: *group,
            peer: *peer,
        },
    }
}

/// A re-fetch that ended lately. Answers to it still arriving are not
/// news; one whose answer was another message is not asked for again.
#[derive(Clone, Copy, Debug)]
struct EndedRefetch {
    stream: StreamKey,
    message_id: u8,
    differs: bool,
    at_ms: u64,
}

/// What a person's request for a message's missing fragments works on.
#[derive(Clone, Copy, Debug)]
enum MissingTarget {
    /// The reassembly still open at this slot.
    Open(usize),
    /// A request already under way, under this handle.
    InProgress(MessageHandle),
    /// A new reassembly.
    Refetch,
}

/// The length and hash of the text a shown body begins with: what a
/// re-fetch of it must begin with too.
fn lead_to_verify(lead: &str) -> Option<(u16, u32)> {
    let lead = lead.as_bytes();
    (!lead.is_empty()).then(|| (u16::try_from(lead.len()).unwrap_or(u16::MAX), fnv1a(lead)))
}

/// 32-bit FNV-1a.
fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}
