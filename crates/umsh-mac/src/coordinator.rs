use core::{future::poll_fn, task::Poll};

use hamaddr::HamAddr;
use heapless::{LinearMap, Vec};
use rand::{Rng, RngExt as _};
use umsh_core::{
    AddressBlock, BuildError, FloodHops, GroupHint, GroupId, GroupKey, NodeHint, OptionNumber,
    PacketBuilder, PacketHeader, PacketType, ParseError, ParsedOptions, PayloadType, PublicKey,
    RegionList, RegionOption, RepeaterHint, RouteEvidence, SIGNATURE_INPUT_MAX, SourceAddrRef,
    UnsealedPacket, ack_mic_option, ack_quiet_mic, acknowledged_mic, established_route_slack,
    options::{HopSignal, OptionEncoder, TraceRecord, TraceRef},
    source_route_consumed,
};
use umsh_crypto::{
    AesProvider, CryptoEngine, CryptoError, DerivedGroupKeys, NodeIdentity, PairwiseKeys,
    Sha256Provider, budget::VerifyBudget,
};
use umsh_hal::{Clock, CounterStore, Radio, RxInfo, RxOrigin, Snr, TxError, TxOptions};

mod shape;
pub use shape::SendDestination;
use shape::{PreparedSend, SendShape, SendTarget, ShapedFrame, build_shaped, route_retry_eligible};

use crate::{
    ACK_HINTED_CAD_ATTEMPTS, AddPeerError, CapacityError, DEFAULT_ACKS, DEFAULT_DUP,
    DEFAULT_GROUPS, DEFAULT_IDENTITIES, DEFAULT_PEERS, DEFAULT_RETIRED, DEFAULT_ROUTE_HOLDS,
    DEFAULT_RX_STRANGERS, DEFAULT_TX, MAX_ACK_FORWARD_RETRIES, MAX_CAD_ATTEMPTS, MAX_FLOOD_HOPS,
    MAX_FORWARD_RETRIES, MAX_RESEND_FRAME_LEN, MAX_SOURCE_ROUTE_HINTS, Platform, ReplayVerdict,
    ReplayWindow, RxAcceptance, TRACE_ROUTE_REFRESH_MS, VERIFY_HELD_FRAMES,
    admission::Recalled,
    cache::{DupCacheKey, DuplicateCache},
    peers::CachedRoute,
    peers::{
        FarHop, GroupTable, HeldRouteOutcome, HoldRelease, PeerCryptoMap, PeerHolder, PeerId,
        PeerRegistry, RouteFailure, RouteOffer, Vacancy,
    },
    route_score::{Hop, path_score},
    rx_windows::{RxWindow, RxWindows},
    send::{
        AdaptiveFlood, CompletionSignal, ForwardWatch, PendingAck, PendingAckError, QueuedTx,
        ResendRecord, RxBaselineAdoption, SendOptions, SendReceipt, SignatureStatus, TxPriority,
        TxQueue,
    },
    uplinks::Uplink,
};

/// The nonce [`Mac::verify_nonce`] gives a held frame: the leading four
/// bytes of a CMAC, under `key`, over the frame's S2V output and the
/// window it failed against.
pub(crate) fn derive_verify_nonce<A: AesProvider, S: Sha256Provider>(
    crypto: &CryptoEngine<A, S>,
    key: &[u8; 32],
    ack_v: &[u8; 16],
    window: &ReplayWindow,
) -> u32 {
    let last_accepted = window.last_accepted.to_be_bytes();
    let established = [u8::from(window.is_established())];
    let tag = crypto.aes_cmac(
        key,
        &[
            VERIFY_NONCE_LABEL,
            &ack_v[..],
            &last_accepted[..],
            &established[..],
        ],
    );
    u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]])
}

/// Why [`Mac::poll_wait_for_wake`] returned ready.
///
/// Returned by the sync phase-2 poll so that callers sharing a coordinator
/// across tasks can decide when to re-acquire the exclusive borrow for
/// [`Mac::process_wake_reason`].
pub enum WakeReason {
    /// A frame was received; its metadata is attached and the caller-provided
    /// buffer has been populated with `rx.len` bytes.
    Received(RxInfo),
    /// At least one coordinator timer has elapsed (ACK deadline, post-TX
    /// listen window, or a deferred transmit becoming ready).
    TimerExpired,
}

/// Transmit counter values reserved by each write of the boundary.
pub(crate) const TX_COUNTER_PERSIST_BLOCK_SIZE: u32 = 128;
// A restart resumes at the committed boundary, at most two blocks past the
// last counter used. That jump must stay inside every peer's forward
// window, or a node's first frame after a restart is refused everywhere.
const _: () =
    assert!(2 * TX_COUNTER_PERSIST_BLOCK_SIZE < umsh_crypto::replay::REPLAY_FORWARD_WINDOW);
const TX_COUNTER_PERSIST_BLOCK_MASK: u32 = TX_COUNTER_PERSIST_BLOCK_SIZE - 1;
const COUNTER_PERSIST_SCHEDULE_OFFSET: u32 = 100;
/// How long a retransmission that found the transmit queue full waits
/// before the timeout sweep tries to queue it again.
const RETRY_ENQUEUE_DEFER_MS: u64 = 250;
/// How long a frame waits, after the counter store refused the reservation
/// covering it, before the reservation is tried again.
const COUNTER_HOLD_RETRY_MS: u64 = 1_000;
/// How many times a frame is held for its reservation before it is
/// abandoned: about half a minute of a store refusing every write.
pub(crate) const MAX_COUNTER_HOLDS: u8 = 30;
/// How many of a `tx`-slot transmit queue's slots forwards may occupy.
///
/// A quarter is kept back, so a repeater busy with other people's traffic
/// keeps room for its acknowledgments, its retransmissions, and its own
/// sends. The reserve scales with the queue: a fixed count sized for a deep
/// queue would leave a shallow one almost nothing to forward with.
pub(crate) const fn forward_slots(tx: usize) -> usize {
    let forward = tx - tx / 4;
    if forward == 0 { 1 } else { forward }
}
/// Most forwards that aired a repeater listens for at once.
const MAX_TRACKED_FORWARDS: usize = 4;
/// How many of a `tx`-slot queue's forwards may wait, after airing, to be
/// heard carried onward: [`MAX_TRACKED_FORWARDS`], but never more than half
/// the forwards' share, so that retries of old forwards always leave room
/// for new ones.
pub(crate) const fn tracked_forward_slots(tx: usize) -> usize {
    let half = forward_slots(tx) / 2;
    if half < MAX_TRACKED_FORWARDS {
        half
    } else {
        MAX_TRACKED_FORWARDS
    }
}
const MAC_COMMAND_ECHO_REQUEST_ID: u8 = 4;
const MAC_COMMAND_ECHO_RESPONSE_ID: u8 = 5;
const COUNTER_RESYNC_NONCE_LEN: usize = 4;
const COUNTER_RESYNC_REQUEST_RETRY_MS: u64 = 5_000;
const MAC_COMMAND_VERIFY_FRAME_ID: u8 = 12;
const MAC_COMMAND_FRAME_VERIFIED_ID: u8 = 13;
/// Domain separation for [`Mac::verify_nonce`].
const VERIFY_NONCE_LABEL: &[u8] = b"UMSH-VERIFY-FRAME-NONCE";
/// How recently a peer must have been heard for a full-budget flood that
/// timed out to earn a Route Retry ([`Mac::can_attempt_route_retry`]).
///
/// The same span an acknowledgment vouches for a route: evidence that the
/// peer and the way to it work, kept as long as the MAC trusts any such
/// evidence. A peer stuck acking down a dead route is rarely silent that
/// long, since its own sends to us fail the same way and their retries
/// flood. A first contact, or a peer not heard for longer, is no likelier
/// to answer a second full flood than the first.
const LOST_REPLY_RETRY_WINDOW_MS: u64 = crate::route_score::CONFIRMATION_TTL_MS;

/// How long after a send first went on the air a further Route Retry may
/// follow ([`next_route_retry`]): the span within which its destination
/// still acknowledges a duplicate.
pub(crate) const FURTHER_ROUTE_RETRY_WINDOW_MS: u64 = 5 * 60 * 1000;

/// The highest count a send's flooded Route Retry carries: the second when
/// a candidate-route retry may go before it ([`next_route_retry`]), the
/// first otherwise. Send-time planning measures the flood at this count.
pub(crate) const LAST_FLOODED_ROUTE_RETRY: u8 = if cfg!(feature = "route-report-candidates") {
    2
} else {
    1
};

/// The most Route Retries one send makes ([`next_route_retry`]): a
/// candidate-route retry and the flood when candidates are kept, the flood
/// alone otherwise. A wait that must outlast a peer's whole ladder counts
/// this many.
pub(crate) const ROUTE_RETRIES_PER_SEND: u8 = LAST_FLOODED_ROUTE_RETRY;

/// The flood budget of an acknowledgment whose way back nothing measured:
/// the retry, or the packet that consumed a source route without a usable
/// trace, says nothing about how far its sender is.
const UNKNOWN_DISTANCE_ACK_FLOOD_HOPS: u8 = 5;

/// What a timed-out send's next Route Retry follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryRoute {
    /// A candidate route. `flood_fallback`: the send's flooded retry is
    /// still unspent, so a routed form that does not fit floods instead.
    Candidate { flood_fallback: bool },
    /// A flood at the send's flood budget.
    Flood,
}

/// Whether a send whose acknowledgment timed out gets another Route Retry,
/// and along what (UEP-0016 § Further Retries).
///
/// - `retries_sent`: the Route Retries the send has made. The next one
///   carries that count plus one, and none goes past
///   [`ROUTE_RETRY_CAP`](umsh_core::ROUTE_RETRY_CAP).
/// - `first_retry_earned`: whether the send earned its first retry
///   ([`route_retry_eligible`]). Only the first is judged on it; a later one
///   follows only a send that earned the first.
/// - `since_first_ms`: time since the send first went on the air. No retry
///   after the first follows past [`FURTHER_ROUTE_RETRY_WINDOW_MS`].
/// - `candidate`: a candidate route qualifies. It goes first; otherwise the
///   retry floods, at most once per send. A send follows one candidate at
///   most, so its flood carries no count past [`LAST_FLOODED_ROUTE_RETRY`].
pub(crate) fn next_route_retry(
    retries_sent: u8,
    flooded_spent: bool,
    first_retry_earned: bool,
    since_first_ms: u64,
    candidate: bool,
) -> Option<RetryRoute> {
    let allowed = if retries_sent == 0 {
        first_retry_earned
    } else {
        retries_sent < umsh_core::ROUTE_RETRY_CAP && since_first_ms < FURTHER_ROUTE_RETRY_WINDOW_MS
    };
    if !allowed {
        None
    } else if candidate && retries_sent == u8::from(flooded_spent) {
        Some(RetryRoute::Candidate {
            flood_fallback: !flooded_spent,
        })
    } else {
        (!flooded_spent).then_some(RetryRoute::Flood)
    }
}

/// The carriage a request arrived on, and so the carriage its response owes
/// it back.
///
/// A group unicast hides both endpoints from anyone without the group key.
/// A response that left the group would name the pair the request took care
/// to conceal, so a responder mirrors the carriage rather than choosing one.
#[derive(Clone, Copy)]
pub(crate) enum ReplyCarriage<'a> {
    Unicast,
    /// Group unicast under the exact key that opened the request.
    GroupUnicast(&'a GroupKey),
}

/// What [`Mac::refused_frame_action`] makes of a frame its sender's window
/// refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefusedFrame {
    /// Drop it: a late copy, or a probe went out too recently.
    Drop,
    /// Hold it while its sender vouches for it with Frame Verified.
    Hold,
    /// Drop it behind an Echo Request, answering it first if it is one.
    Probe,
}

/// What a frame along a peer's route is, as far as the flood slack past the
/// route's end is concerned ([`Mac::route_slack`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteTraffic {
    /// Traffic this node originates.
    Send,
    /// A MAC ack of a frame not acknowledged before.
    Ack,
    /// A MAC ack of a retransmission: the peer missed the earlier ack.
    Reack,
}

/// Which copy of an acknowledgment-requested frame an ack answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckOccasion {
    /// The first copy acknowledged.
    First,
    /// A copy of one already acknowledged, after the duplicate holdoff. The
    /// sender has not heard the earlier ack, which may still be on its way.
    Repeat,
    /// A Route Retry of one already acknowledged. The sender waited out its
    /// whole ack timeout, so the earlier ack was lost on the way back.
    LostReply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingCounterResync {
    nonce: u32,
    requested_ms: u64,
    /// The peer's highest accepted counter when the probe went out.
    /// Anything accepted from the peer since moves it, and then the window
    /// is already in step and adopting the answer's counter would roll it
    /// back.
    seen_last_accepted: u32,
}

/// What an Echo Response outside the window made of our counter-resync
/// probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeAnswer {
    /// It answers no probe of ours.
    NotOurs,
    /// It answered the probe, and its counter is the peer's baseline now.
    Adopted,
    /// It answered the probe after something accepted from the peer had
    /// already put the window in step. Nothing is left for it to do.
    InStep,
}

/// An acknowledgment-requested frame whose counter fell outside the
/// window, held while its sender is asked to vouch for it with a Verify
/// Frame ([Counter Resynchronization][spec]).
///
/// No nonce is kept: [`Mac::verify_nonce`] derives it again from what is
/// here and from the window the frame failed against.
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/security.html#counter-resynchronization
struct HeldFrame<const FRAME: usize> {
    local_id: LocalIdentityId,
    peer_id: PeerId,
    /// The frame's full S2V output, which its acknowledgment would have
    /// been bound to. Its first four bytes, the `ack_mic`, are what the
    /// Verify Frame names.
    ack_v: [u8; 16],
    /// The frame as it arrived, still sealed.
    frame: Vec<u8, FRAME>,
    /// Its payload-type octet, which the payload admission is asked about
    /// again on release; `None` for a frame with no payload.
    #[cfg(feature = "payload-admission")]
    payload_type: Option<u8>,
    rx: RxInfo,
    received_at_ms: u64,
    verify_sent_ms: u64,
    expires_ms: u64,
    /// A Frame Verified vouched for it; it is delivered once the frame
    /// that carried the answer is finished with.
    released: bool,
}

/// A held frame taken out of the table for delivery. The frame bytes go
/// straight into the receive buffer; only the metadata travels.
struct ReleasedFrame {
    local_id: LocalIdentityId,
    peer_id: PeerId,
    len: usize,
    rx: RxInfo,
    received_at_ms: u64,
}

/// The one frame the replay window is not asked about: a held frame its
/// sender vouched for, delivered without acknowledgment, since the
/// acknowledgment of the Frame Verified stands for it.
#[derive(Clone, Copy)]
struct VerifiedFrame {
    local_id: LocalIdentityId,
    peer_id: PeerId,
}

/// What an outgoing MAC ack's trailer is made from.
#[derive(Clone, Copy)]
enum AckTrailer<'a> {
    /// Sealed under the keys of the request it answers, bound to that
    /// request's S2V output.
    Sealed { v: [u8; 16], keys: &'a PairwiseKeys },
    /// Carried as given.
    Verbatim([u8; 8]),
}

/// How an acknowledgment of a reception travels: what its MAC ack carries,
/// and a Route Report standing in for the ack carries too (UEP-0016
/// § Routing a Report).
struct AckRoute<'a> {
    source_route: Option<&'a [RepeaterHint]>,
    /// Zero is no `FHOPS` field at all.
    flood_hops: u8,
    trace: bool,
    /// Repeaters carry it, so it is listened for.
    requires_forwarding: bool,
}

impl AckRoute<'_> {
    /// Straight to a neighbor, nothing for a repeater to carry.
    const DIRECT: AckRoute<'static> = AckRoute {
        source_route: None,
        flood_hops: 0,
        trace: false,
        requires_forwarding: false,
    };
}

/// A reception a Route Report may answer in place of its MAC ack
/// (UEP-0016 § Answering a Request).
#[derive(Clone, Copy)]
struct ReportContext<'a> {
    /// The reception's payload: a report is owed only to a Route Report
    /// Request.
    payload: &'a [u8],
    /// The group a group unicast was sealed under; `None` for a unicast.
    group: Option<&'a DerivedGroupKeys>,
    /// This copy is the one replay detection accepted.
    accepted: bool,
}

/// A send an acknowledgment completed, for the event it raises and the
/// Route Report that may have carried it.
#[derive(Clone, Copy)]
struct AckedSend {
    identity_id: LocalIdentityId,
    receipt: SendReceipt,
    /// The acknowledged attempt's Route Retry count: the one the
    /// acknowledgment echoed, or the latest attempt's when it echoed none
    /// this send made.
    route_retry: u8,
    /// The acknowledged attempt was the send's flooded Route Retry.
    flooded: bool,
    /// Some attempt of the send followed a provisional or candidate route:
    /// a trial, which a report teaches nothing from (UEP-0016 § Trust).
    #[cfg_attr(not(feature = "route-report-requester"), allow(dead_code))]
    trial: bool,
    /// Where the acknowledged attempt's source route ended, when it had
    /// one and is the send's latest attempt, the only one whose route is
    /// still known.
    #[cfg_attr(not(feature = "route-report-requester"), allow(dead_code))]
    followed: Option<FarHop>,
}

/// How many `T_frame` must pass between two Route Reports about duplicates
/// (UEP-0016 § Answering a Request); past that, a duplicate gets a MAC ack.
const DUPLICATE_REPORT_INTERVAL_T_FRAMES: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResolvedMulticastSource {
    peer_id: Option<PeerId>,
    public_key: Option<PublicKey>,
    hint: Option<NodeHint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PostTxListen {
    identity_id: LocalIdentityId,
    receipt: SendReceipt,
    confirm_key: DupCacheKey,
    deadline_ms: u64,
}

/// The acknowledgment quiet period after the last frame this node sent or
/// heard that starts one (UEP-0012 § Acknowledgment Quiet Period). The
/// frame's destination acknowledges it without sensing the channel, so
/// anything else sent meanwhile could collide with the acknowledgment.
#[derive(Clone, Copy, Debug)]
struct AckQuiet {
    /// The `ack_mic` the acknowledgment will carry: the first four bytes of
    /// the frame's MIC.
    ack_mic: [u8; 4],
    /// When `D_ack` ends, on the MAC's clock.
    until_ms: u64,
}

/// The peer of a forward-secret session, as its local session key is
/// registered with [`Mac::register_ephemeral`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PfsSessionPeer {
    /// The peer's long-term key, which the session's frames from
    /// [`ephemeral`](Self::ephemeral) are judged by.
    pub long_term: PublicKey,
    /// The peer's own session key.
    pub ephemeral: PublicKey,
}

/// Opaque handle that identifies a locally registered identity within the [`Mac`] coordinator.
///
/// Every UMSH node presents one or more Ed25519 public keys to the network. When a key is
/// registered via [`Mac::add_identity`] (or [`Mac::register_ephemeral`] for PFS sessions),
/// the coordinator allocates a slot and returns a `LocalIdentityId` that permanently names it.
///
/// The inner `u8` is a stable zero-based slot index—slot `0` is the first identity
/// registered, slot `1` the second, and so on. All per-identity coordinator operations
/// (`queue_unicast`, `queue_multicast`, ACK tracking, key installation, frame-counter
/// persistence) accept a `LocalIdentityId` to select which local keypair to use, allowing a
/// single coordinator instance to operate multiple identities simultaneously—for example, a
/// persistent long-term identity alongside an ephemeral PFS session identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalIdentityId(pub u8);

/// A local node identity that the [`Mac`] coordinator owns and acts on behalf of.
///
/// UMSH nodes are identified by Ed25519 public keys. An identity provides the public key and
/// the ability to derive pairwise keys via ECDH with the corresponding private key.
/// Two variants are supported:
///
/// - **`LongTerm(I)`**—wraps the platform-supplied `I: NodeIdentity`, which is typically
///   backed by secure-element storage, an HSM, or a platform keystore. Long-term identities
///   persist across reboots; their frame counters are saved to the [`umsh_hal::CounterStore`]
///   so that replay protection remains valid after a power cycle.
///
/// - **`Ephemeral`**—wraps an in-memory [`SoftwareIdentity`](umsh_crypto::software::SoftwareIdentity)
///   generated fresh at runtime for Perfect Forward Secrecy sessions. Because the key material
///   itself vanishes on power loss, ephemeral identities do not persist their frame counters;
///   replay protection is meaningful only within a single session. Requires the
///   `software-crypto` crate feature.
///
/// Use [`LocalIdentity::public_key`] or [`LocalIdentity::hint`] to inspect the address
/// presented to the network without matching on the variant.
#[allow(
    clippy::large_enum_variant,
    reason = "no allocator here; identities live in fixed slots"
)]
pub enum LocalIdentity<I: NodeIdentity> {
    /// Long-term platform identity.
    LongTerm(I),
    #[cfg(feature = "software-crypto")]
    /// Software ephemeral identity used for PFS sessions.
    Ephemeral(umsh_crypto::software::SoftwareIdentity),
}

impl<I: NodeIdentity> LocalIdentity<I> {
    /// Return the public key for this identity.
    pub fn public_key(&self) -> &PublicKey {
        match self {
            Self::LongTerm(identity) => identity.public_key(),
            #[cfg(feature = "software-crypto")]
            Self::Ephemeral(identity) => identity.public_key(),
        }
    }

    /// Return the derived node hint for this identity.
    pub fn hint(&self) -> umsh_core::NodeHint {
        self.public_key().hint()
    }

    /// Return whether this identity is ephemeral.
    pub fn is_ephemeral(&self) -> bool {
        match self {
            Self::LongTerm(_) => false,
            #[cfg(feature = "software-crypto")]
            Self::Ephemeral(_) => true,
        }
    }
}

impl<I: NodeIdentity> From<I> for LocalIdentity<I> {
    fn from(value: I) -> Self {
        Self::LongTerm(value)
    }
}

/// Per-identity runtime state owned by the [`Mac`] coordinator.
///
/// There is exactly one `IdentitySlot` per registered local identity ([`LocalIdentityId`]).
/// The slot bundles everything the coordinator needs to send, receive, and authenticate
/// on behalf of a single local keypair:
///
/// - The [`LocalIdentity`] (public key + ECDH capability).
/// - A [`PeerCryptoMap`](crate::peers::PeerCryptoMap) mapping each known remote peer to its
///   established [`umsh_crypto::PairwiseKeys`] and replay window. Entries are populated on
///   first secure contact, or through the advanced manual-install escape hatch.
/// - A monotonically increasing **frame counter** stamped into SECINFO of every sealed
///   packet, plus the bookkeeping needed to persist it safely (see below).
/// - A [`LinearMap`] of in-flight [`PendingAck`](crate::send::PendingAck) records keyed by
///   [`SendReceipt`](crate::send::SendReceipt), one entry per ACK-requested send awaiting
///   either forwarding confirmation or a final transport ACK.
/// - An internal `next_receipt` counter used to issue unique
///   [`SendReceipt`](crate::send::SendReceipt) values without allocation.
///
/// ## Frame-counter persistence
///
/// UMSH uses a monotonic frame counter instead of a timestamp for replay protection.
/// If the counter resets to a previously-seen value after a reboot, replayed old frames
/// might be accepted. To prevent this, the coordinator "reserves" counter ranges by writing
/// boundary values to the [`umsh_hal::CounterStore`] *before* using them. The slot tracks
/// three values:
///
/// - `frame_counter`—the live in-use value, advanced on every secured send.
/// - `persisted_counter`—the last boundary safely committed to the store.
/// - `pending_persist_target`—a scheduled future boundary written on the next call to
///   [`Mac::service_counter_persistence`]. [`Mac::transmit_next`] makes that call before
///   it transmits a frame whose counter no committed boundary covers, so a reservation is
///   durable before the frame that scheduled it reaches the air. While the store refuses
///   the write, that frame is held back and tried again shortly; traffic that carries no
///   counter of this identity's goes out meanwhile, and a frame held too long is abandoned.
///
/// If the live counter reaches `persisted_counter + TX_COUNTER_PERSIST_BLOCK_SIZE` without a
/// successful flush, secure sends on that identity are blocked
/// ([`SendError::CounterPersistenceLag`]) until the store catches up. Ephemeral identities
/// opt out of this mechanism entirely.
pub struct IdentitySlot<
    I: NodeIdentity,
    const PEERS: usize,
    const ACKS: usize,
    const FRAME: usize = MAX_RESEND_FRAME_LEN,
> {
    identity: LocalIdentity<I>,
    peer_crypto: PeerCryptoMap<PEERS>,
    frame_counter: u32,
    persisted_counter: u32,
    pending_persist_target: Option<u32>,
    save_scheduled_since_boot: bool,
    counter_persistence_enabled: bool,
    pending_acks: LinearMap<SendReceipt, PendingAck<FRAME>, ACKS>,
    next_receipt: u32,
    pfs_parent: Option<LocalIdentityId>,
    pfs_peer: Option<PfsSessionPeer>,
    pending_counter_resync: LinearMap<PeerId, PendingCounterResync, PEERS>,
    tx_power_dbm: Option<i8>,
    meet_only: bool,
}

impl<I: NodeIdentity, const PEERS: usize, const ACKS: usize, const FRAME: usize>
    IdentitySlot<I, PEERS, ACKS, FRAME>
{
    /// Create a new identity slot.
    pub fn new(
        identity: LocalIdentity<I>,
        frame_counter: u32,
        pfs_parent: Option<LocalIdentityId>,
    ) -> Self {
        let counter_persistence_enabled = !identity.is_ephemeral();
        Self {
            identity,
            peer_crypto: PeerCryptoMap::new(),
            frame_counter,
            persisted_counter: frame_counter,
            pending_persist_target: None,
            save_scheduled_since_boot: false,
            counter_persistence_enabled,
            pending_acks: LinearMap::new(),
            next_receipt: 0,
            pfs_parent,
            pfs_peer: None,
            pending_counter_resync: LinearMap::new(),
            tx_power_dbm: None,
            meet_only: false,
        }
    }

    /// Borrow the underlying identity.
    pub fn identity(&self) -> &LocalIdentity<I> {
        &self.identity
    }
    /// Borrow the per-peer secure-state map.
    pub fn peer_crypto(&self) -> &PeerCryptoMap<PEERS> {
        &self.peer_crypto
    }
    /// Mutably borrow the per-peer secure-state map.
    pub fn peer_crypto_mut(&mut self) -> &mut PeerCryptoMap<PEERS> {
        &mut self.peer_crypto
    }
    /// Return the current frame counter.
    pub fn frame_counter(&self) -> u32 {
        self.frame_counter
    }
    /// Return the persisted frame-counter reservation boundary.
    pub fn persisted_counter(&self) -> u32 {
        self.persisted_counter
    }

    /// Whether a frame sealed with `counter` may go on the air: a
    /// committed boundary lies above it, so after a power loss this
    /// identity starts past it and never uses it again. Always true for an
    /// identity that keeps no reservation.
    pub fn counter_reserved(&self, counter: u32) -> bool {
        if !self.counter_persistence_enabled {
            return true;
        }
        // Below the boundary within half the counter space, the same
        // wrapping order the counter itself follows.
        let ahead = self.persisted_counter.wrapping_sub(counter);
        ahead != 0 && ahead < 1 << 31
    }
    /// Overwrite the current frame counter.
    ///
    /// # Safety (logical)
    /// Misuse can break replay protection.
    #[cfg(test)]
    pub(crate) fn set_frame_counter(&mut self, value: u32) {
        self.frame_counter = value;
    }
    /// Return the next scheduled persist target, if any.
    pub fn pending_persist_target(&self) -> Option<u32> {
        self.pending_persist_target
    }

    /// Return whether counter persistence is enabled for this identity.
    pub fn counter_persistence_enabled(&self) -> bool {
        self.counter_persistence_enabled
    }

    /// Return the current frame counter and advance it with wrapping semantics.
    pub(crate) fn advance_frame_counter(&mut self) -> u32 {
        let current = self.frame_counter;
        self.frame_counter = self.frame_counter.wrapping_add(1);
        current
    }

    /// Load a persisted counter boundary for this identity.
    pub fn load_persisted_counter(&mut self, value: u32) {
        let aligned = align_counter_boundary(value);
        self.frame_counter = aligned;
        self.persisted_counter = aligned;
        self.pending_persist_target = None;
        self.save_scheduled_since_boot = false;
    }

    fn schedule_counter_persist_if_needed(&mut self) {
        if !self.counter_persistence_enabled {
            return;
        }

        let should_schedule = !self.save_scheduled_since_boot
            || (self.frame_counter & TX_COUNTER_PERSIST_BLOCK_MASK)
                >= COUNTER_PERSIST_SCHEDULE_OFFSET;
        if !should_schedule {
            return;
        }

        // Reserve with `BLOCK - OFFSET` counters of lead beyond the live
        // counter, so the boundary lands one block out for a counter early in
        // its block and two blocks out for one already inside the renewal
        // zone. Deriving the target from the bare counter here once made the
        // offset-triggered renewal a no-op—it re-derived the boundary that
        // was already persisted—so an identity that reached that boundary
        // had nothing scheduled, and since a refused send advances nothing,
        // it stayed refusing secure sends until reboot.
        let target = next_counter_persist_target(
            self.frame_counter
                .wrapping_add(TX_COUNTER_PERSIST_BLOCK_SIZE - COUNTER_PERSIST_SCHEDULE_OFFSET),
        );
        // A late-block trigger after its renewal already committed re-derives
        // a boundary at or behind `persisted_counter`; writing that back
        // would regress the reservation.
        if self.persisted_counter.wrapping_sub(target) <= 2 * TX_COUNTER_PERSIST_BLOCK_SIZE {
            return;
        }
        if self.pending_persist_target == Some(target) {
            return;
        }
        self.pending_persist_target = Some(
            self.pending_persist_target
                .map(|existing| existing.max(target))
                .unwrap_or(target),
        );
        self.save_scheduled_since_boot = true;
    }

    fn mark_counter_persisted(&mut self, value: u32) {
        let aligned = align_counter_boundary(value);
        self.persisted_counter = aligned;
        if self.pending_persist_target == Some(aligned) {
            self.pending_persist_target = None;
        }
    }

    fn counter_window_exhausted(&self) -> bool {
        if !self.counter_persistence_enabled {
            return false;
        }

        // Two blocks, not one: a renewal committed from late in the current
        // block puts the boundary up to `2 * TX_COUNTER_PERSIST_BLOCK_SIZE`
        // ahead of the live counter, and any counter below the committed
        // boundary is safe to use regardless of distance.
        let ahead = self.persisted_counter.wrapping_sub(self.frame_counter);
        if ahead > 0 && ahead <= 2 * TX_COUNTER_PERSIST_BLOCK_SIZE {
            return false;
        }

        if ahead == 0 {
            return self.save_scheduled_since_boot;
        }

        self.frame_counter.wrapping_sub(self.persisted_counter) >= TX_COUNTER_PERSIST_BLOCK_SIZE
    }

    /// Allocate the next send receipt.
    pub fn next_receipt(&mut self) -> SendReceipt {
        let receipt = SendReceipt(self.next_receipt);
        self.next_receipt = self.next_receipt.wrapping_add(1);
        receipt
    }

    /// Overrides the next send receipt value in tests that exercise wraparound behavior.
    #[cfg(test)]
    pub(crate) fn set_next_receipt_for_test(&mut self, value: u32) {
        self.next_receipt = value;
    }

    /// Insert or replace pending-ACK state for a send receipt.
    pub fn try_insert_pending_ack(
        &mut self,
        receipt: SendReceipt,
        pending: PendingAck<FRAME>,
    ) -> Result<Option<PendingAck<FRAME>>, PendingAckError> {
        self.pending_acks
            .insert(receipt, pending)
            .map_err(|_| PendingAckError::TableFull)
    }

    /// Borrow pending-ACK state by receipt.
    pub fn pending_ack(&self, receipt: &SendReceipt) -> Option<&PendingAck<FRAME>> {
        self.pending_acks.get(receipt)
    }

    /// Iterate every tracked in-flight send in this slot.
    ///
    /// Includes internally tracked repeat-confirmed sends, whose receipts are
    /// never returned to the application.
    pub fn pending_acks(&self) -> impl Iterator<Item = (&SendReceipt, &PendingAck<FRAME>)> {
        self.pending_acks.iter()
    }

    /// Mutably borrow pending-ACK state by receipt.
    pub fn pending_ack_mut(&mut self, receipt: &SendReceipt) -> Option<&mut PendingAck<FRAME>> {
        self.pending_acks.get_mut(receipt)
    }

    /// Remove pending-ACK state by receipt.
    pub fn remove_pending_ack(&mut self, receipt: &SendReceipt) -> Option<PendingAck<FRAME>> {
        self.pending_acks.remove(receipt)
    }

    /// Return the parent long-term identity if this slot is ephemeral.
    pub fn pfs_parent(&self) -> Option<LocalIdentityId> {
        self.pfs_parent
    }

    /// The peer a forward-secret session's key was registered for; `None`
    /// for any other slot.
    pub fn pfs_peer(&self) -> Option<&PfsSessionPeer> {
        self.pfs_peer.as_ref()
    }

    /// The transmit power in dBm for everything this identity sends, and
    /// for the acks it returns; `None` sends at the radio's configured
    /// power.
    pub fn tx_power_dbm(&self) -> Option<i8> {
        self.tx_power_dbm
    }

    /// Set the transmit power for everything this identity sends, and for
    /// the acks it returns.
    pub fn set_tx_power_dbm(&mut self, power_dbm: Option<i8>) {
        self.tx_power_dbm = power_dbm;
    }

    /// Whether this identity is a contact-exchange session key, which
    /// answers for nothing but Meet (UEP-0022): every other payload
    /// addressed to it is dropped once the MAC ack it requests is sent.
    pub fn answers_meet_only(&self) -> bool {
        self.meet_only
    }

    /// Borrow the pending counter-resynchronization table.
    fn pending_counter_resync(&self) -> &LinearMap<PeerId, PendingCounterResync, PEERS> {
        &self.pending_counter_resync
    }

    /// Mutably borrow the pending counter-resynchronization table.
    fn pending_counter_resync_mut(
        &mut self,
    ) -> &mut LinearMap<PeerId, PendingCounterResync, PEERS> {
        &mut self.pending_counter_resync
    }
}

/// Per-group operating-policy overrides enforced on outgoing traffic.
///
/// [`OperatingPolicy`] holds a small list of `GroupPolicy` entries, one per group that
/// requires non-default behavior. When the coordinator builds a multicast or group-unicast
/// frame, it checks whether the target group's key appears in this list and applies any
/// overrides before sealing the packet.
///
/// Typical use cases:
/// - **Unlicensed spectrum compliance**—force `require_unencrypted = true` for groups
///   that must operate under Part 15 / ISM-band rules where encryption is permissible but
///   the group operator has chosen to run openly.
/// - **Metadata reduction**—force `require_full_source = true` when receiving nodes need
///   to resolve the sender without a prior key-exchange round-trip (e.g., a public beacon
///   group where all senders are first-contact).
/// - **Propagation budget**—set `max_flood_hops` for high-density groups where
///   uncontrolled flooding would waste airtime.
///
/// Groups absent from the policy list use the permissive defaults inherited from
/// [`SendOptions`](crate::send::SendOptions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPolicy {
    /// Group to which this policy applies. Named by its key: distinct
    /// keys can share a group hint.
    pub group_key: GroupKey,
    /// Whether the group must be sent unencrypted.
    pub require_unencrypted: bool,
    /// Whether the group requires the full source public key.
    pub require_full_source: bool,
    /// Optional maximum flood-hop budget.
    pub max_flood_hops: Option<u8>,
}

/// A node's amateur-radio operating mode (UEP-0017 § Operating Modes).
///
/// Amateur radio rules in most jurisdictions prohibit encrypted
/// transmissions and require station identification. A node has one
/// operating mode, set on [`OperatingPolicy`], and it governs what the node
/// originates, receives, and forwards alike.
///
/// | Mode | Originates | Receives | Forwards |
/// |------|------------|----------|----------|
/// | `Unlicensed` | Anything | Anything | Anything, removing any Station Callsign |
/// | `LicensedOnly` | Unencrypted, with its Operator Callsign | Discards encrypted packets unopened | Unencrypted packets carrying an Operator Callsign, setting its Station Callsign |
/// | `Hybrid` | Anything | Anything | As `LicensedOnly` for an unencrypted packet carrying an Operator Callsign, as `Unlicensed` otherwise |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmateurRadioMode {
    /// Unlicensed operation only.
    ///
    /// Nothing is restricted. Forwards are made under unlicensed authority
    /// and carry no Station Callsign.
    Unlicensed,
    /// Amateur operation only.
    ///
    /// Every packet the node sends is unencrypted and carries its operator
    /// callsign, MAC acks included. It discards every encrypted packet it
    /// receives without opening it, whatever its type, and forwards only
    /// unencrypted packets that carry an Operator Callsign, setting its
    /// station callsign on each. Unencrypted group unicast is allowed.
    LicensedOnly,
    /// Amateur and unlicensed operation side by side.
    ///
    /// Nothing the node originates or receives is restricted. A forward of
    /// an unencrypted packet carrying an Operator Callsign is made under
    /// amateur authority and sets the station callsign; any other forward
    /// is made under unlicensed authority and removes it. Without a station
    /// callsign, every forward is made under unlicensed authority.
    Hybrid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransmitAuthority {
    Unlicensed,
    Amateur,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwardStationAction {
    Remove,
    Set,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ForwardPlan {
    repeater_hint: RepeaterHint,
    consume_source_route: bool,
    decrement_flood_hops: bool,
    insert_region_code: Option<[u8; 2]>,
    delay_ms: u64,
    /// A flood forward made in [`RepeaterMode::Adaptive`].
    adaptive_flood: bool,
    /// An adaptive flood forward of a frame heard from its originator.
    adaptive_first_hop: bool,
    station_action: ForwardStationAction,
    /// Signal quality this repeater received the frame at, for its Trace
    /// record.
    signal: HopSignal,
}

/// How [`Mac::encode_forwarded_options`] writes a Trace option.
#[derive(Clone, Copy)]
enum TraceRewrite {
    /// An empty value, to measure everything else the forwarded frame
    /// carries.
    Measure,
    /// This repeater's entry, with this many bytes for the whole option
    /// record.
    Budget(usize),
}

/// Package a reception's physical-layer observations for delivery.
///
/// A frame that reached the MAC without crossing a radio has no such
/// observations, and reporting the placeholders it carries as readings
/// would put invented numbers in front of anything that charts them.
fn rx_metadata(rx: &RxInfo, received_at_ms: u64) -> crate::send::RxMetadata {
    let meta = if rx.origin.is_measured() {
        crate::send::RxMetadata::new(Some(rx.rssi), Some(rx.snr), rx.lqi, Some(received_at_ms))
    } else {
        crate::send::RxMetadata::new(None, None, None, Some(received_at_ms))
    }
    .with_origin(rx.origin);
    match rx.buffered {
        Some(buffered) => meta.with_buffered_age_s(buffered.age_s),
        None => meta,
    }
}

/// The hops a frame that carried an acknowledgment took to get here, and
/// its trace, for the `AckReceived` it raises. Neither is known for a
/// frame whose options cannot be read.
fn ack_path<'a>(frame: &'a [u8], header: &PacketHeader) -> (Option<u8>, Option<TraceRef<'a>>) {
    match ParsedOptions::extract(frame, header.options_range.clone()) {
        Ok(options) => (
            crate::send::hop_count(frame, header, &options),
            options.trace(frame),
        ),
        Err(_) => (None, None),
    }
}

/// The `FHOPS_REM` of the re-ack of a Route Retry (UEP-0016 § Re-acknowledging
/// a Route Retry): the retry's path hop count, at most 15.
///
/// A retry whose path hop count is unknown, one that arrived by source route
/// without a complete trace, gets the unknown-distance budget instead, and
/// at least its `FHOPS_ACC` plus one: a routed retry's `FHOPS_ACC` counts
/// only the flood past its route's end.
fn reack_flood_hops(frame: &[u8], header: &PacketHeader, options: &ParsedOptions) -> u8 {
    crate::send::hop_count(frame, header, options)
        .unwrap_or_else(|| {
            header
                .flood_hops
                .map_or(0, FloodHops::accumulated)
                .saturating_add(1)
                .max(UNKNOWN_DISTANCE_ACK_FLOOD_HOPS)
        })
        .clamp(1, MAX_FLOOD_HOPS)
}

fn hop_signal(rx: &RxInfo) -> HopSignal {
    if rx.origin.is_measured() {
        HopSignal::new(rx.rssi, rx.snr.as_centibels())
    } else {
        // A hop with no radio in it still owes the trace an entry, or every
        // reading after it pairs with the wrong hop.
        HopSignal::POINT_TO_POINT
    }
}

/// The SNR below which LoRa stops demodulating at spreading factor `sf`, in
/// centibels: −7.5 dB at SF7 and 2.5 dB lower for each step up. A radio that
/// does not report its spreading factor is graded as SF10.
fn lora_snr_floor_cb(sf: Option<u8>) -> i32 {
    let sf = i32::from(sf.unwrap_or(10).clamp(5, 12));
    -75 - 25 * (sf - 7)
}

/// Local operating policy enforced by the [`Mac`] coordinator.
///
/// `OperatingPolicy` governs what the coordinator is *allowed to send*, independent of what
/// the application requests. It is consulted at the start of every `queue_*` call via an
/// internal policy check, which returns [`SendError::PolicyViolation`] if the requested send
/// would violate it. Its amateur-radio mode is the node's one operating mode, and also
/// governs what it receives and forwards; the rest of forwarding is configured by
/// [`RepeaterConfig`].
///
/// - **`amateur_radio_mode`**—whether this node may send encrypted packets, whether it must
///   identify them with its operator callsign, whether it discards encrypted packets it
///   receives, and what it forwards under which authority. See [`AmateurRadioMode`].
/// - **`operator_callsign`**—the ARNCE/HAM-64 callsign included in every packet this node
///   sends when set, MAC acks included. Required in `LicensedOnly` mode; optional otherwise.
/// - **`group_policies`**—a small list of per-group overrides for multicast and
///   group-unicast traffic. Groups absent from the list use permissive defaults.
///
/// The default configuration (via [`Default`]) sets `Unlicensed` mode with no callsign and
/// no per-group overrides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatingPolicy {
    /// Amateur-radio operating mode.
    pub amateur_radio_mode: AmateurRadioMode,
    /// Optional local operator callsign.
    pub operator_callsign: Option<HamAddr>,
    /// Per-group overrides.
    pub group_policies: Vec<GroupPolicy, 4>,
}

impl Default for OperatingPolicy {
    fn default() -> Self {
        Self {
            amateur_radio_mode: AmateurRadioMode::Unlicensed,
            operator_callsign: None,
            group_policies: Vec::new(),
        }
    }
}

/// Configuration governing whether and how the node forwards received frames.
///
/// The UMSH MAC layer includes an optional built-in repeater that forwards packets it
/// successfully receives, extending the effective range of the network without requiring
/// dedicated infrastructure. `RepeaterConfig` controls every facet of that behavior:
///
/// - **`enabled`**—master on/off switch. When `false`, all inbound forwarding logic is
///   skipped even if the other fields are populated.
/// - **`regions`**—a local list of 2-byte region codes used as the flood-forwarding
///   eligibility filter. When non-empty, a packet confined to regions is flood-forwarded only
///   if one of them appears here; when empty, forwarding imposes no region check. An
///   unconfined packet (an intent, or no Region option) is forwarded whatever this list holds.
/// - **`default_region`**—the region code a flood-forwarded unconfined packet is confined to,
///   replacing any intent. `None`—the default—forwards unconfined packets unconfined.
///   Insertion is deliberately opt-in and independent of `regions`, because inserting a
///   code asserts where the packet *is*, not merely which regions the repeater will carry. A
///   confined packet is always forwarded with its region list unchanged.
/// - **`min_rssi` / `min_snr`**—signal-quality thresholds for flood forwarding. Packets
///   received below these values are not flood-forwarded; this prevents marginal receptions
///   from being re-injected into the network at full power, which would degrade SNR for
///   nearby nodes rather than help. These thresholds do not apply to source-routed hops.
/// - **Flood contention tuning**—controls the signal-to-delay mapping used when several
///   eligible repeaters contend to flood-forward the same frame. The window is deterministic
///   in the reception's SNR and RSSI, with a small random tie-breaker on top. These values
///   should usually remain aligned across the mesh.
/// - **`station_callsign`**—the ARNCE/HAM-64 callsign set as the Station Callsign of every
///   forward made under amateur authority: in `LicensedOnly` mode, or in `Hybrid` mode for an
///   unencrypted packet carrying an Operator Callsign (see [`AmateurRadioMode`], set on
///   [`OperatingPolicy`]). Required in those modes. Without one, a `LicensedOnly` node
///   forwards nothing and a `Hybrid` node forwards everything under unlicensed authority.
///
/// The default configuration has `mode: RepeaterMode::Off`; repeating must be explicitly
/// opted in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepeaterConfig {
    /// Whether, and how eagerly, this node forwards.
    pub mode: RepeaterMode,
    /// Allowed repeater region codes. Empty imposes no region check.
    pub regions: Vec<[u8; 2], 8>,
    /// Region code an unconfined flood-forwarded packet is confined to.
    /// `None` forwards unconfined packets unconfined.
    pub default_region: Option<[u8; 2]>,
    /// Minimum RSSI threshold for flood forwarding.
    pub min_rssi: Option<i16>,
    /// Minimum SNR threshold for flood forwarding.
    pub min_snr: Option<i8>,
    /// Lower clamp bound for the SNR quality term of flood forwarding
    /// contention, in dB above the spreading factor's demodulation floor.
    /// A reception below it waits out the whole window before contending.
    pub flood_contention_snr_low_margin_db: u8,
    /// Upper clamp bound for the SNR quality term of flood forwarding
    /// contention, in dB above the spreading factor's demodulation floor.
    pub flood_contention_snr_high_margin_db: u8,
    /// Lower clamp bound for the RSSI signal term of flood forwarding contention.
    pub flood_contention_rssi_low_dbm: i16,
    /// Upper clamp bound for the RSSI signal term of flood forwarding contention.
    pub flood_contention_rssi_high_dbm: i16,
    /// Minimum forwarding contention window as a percentage of `T_frame`.
    pub flood_contention_min_window_percent: u8,
    /// Maximum forwarding contention window as a percentage of `T_frame`.
    pub flood_contention_max_window_percent: u8,
    /// Random tie-breaker added to the deterministic contention window, as a
    /// percentage of `T_frame`.
    pub flood_contention_jitter_percent: u8,
    /// Overheard copies of a packet at which a pending forward of it is
    /// abandoned. Each copy before that defers the forward; the copy that
    /// reaches this count drops it.
    pub flood_contention_abandon_copies: u8,
    /// How long an adaptive forwarder stays engaged after it carries a
    /// flood for the node that originated it, in milliseconds.
    pub adaptive_engaged_hold_ms: u64,
    /// Signal strength at or above which a transmitter is taken to stand
    /// beside this node, hearing and reaching what it does. An adaptive
    /// forwarder leaves alone a flood it heard from one: its own copy
    /// would cover the same ground.
    pub adaptive_beside_rssi_dbm: i16,
    /// How many of a cluster standing together should forward a flood that
    /// reached them from elsewhere. An adaptive forwarder with more
    /// neighbors beside it than this forwards with that many chances in
    /// their number, drawn for itself. Zero is taken as one.
    pub adaptive_beside_forwarders: u8,
    /// Battery level, in percent, at or below which an adaptive forwarder
    /// forwards nothing.
    pub adaptive_battery_low_percent: u8,
    /// Battery level at or above which it forwards again. Higher than
    /// `adaptive_battery_low_percent`, so a pack at the line does not
    /// switch back and forth.
    pub adaptive_battery_resume_percent: u8,
    /// Station callsign set on forwards made under amateur authority.
    pub station_callsign: Option<HamAddr>,
}

impl Default for RepeaterConfig {
    fn default() -> Self {
        Self {
            mode: RepeaterMode::Off,
            regions: Vec::new(),
            default_region: None,
            min_rssi: None,
            min_snr: None,
            flood_contention_snr_low_margin_db: 6,
            flood_contention_snr_high_margin_db: 18,
            flood_contention_rssi_low_dbm: -100,
            flood_contention_rssi_high_dbm: -70,
            flood_contention_min_window_percent: 0,
            flood_contention_max_window_percent: 50,
            flood_contention_jitter_percent: 10,
            flood_contention_abandon_copies: 3,
            adaptive_engaged_hold_ms: 5 * 60 * 1000,
            adaptive_beside_rssi_dbm: -65,
            adaptive_beside_forwarders: 3,
            adaptive_battery_low_percent: 10,
            adaptive_battery_resume_percent: 15,
            station_callsign: None,
        }
    }
}

/// How far back a repeater still counts as heard.
pub const REPEATERS_HEARD_WINDOW_MS: u64 = 60 * 60 * 1000;

/// Whether, and how eagerly, a node forwards other nodes' traffic
/// (UEP-0013, and UEP-0018 for the adaptive mode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RepeaterMode {
    /// Carries only its own traffic.
    #[default]
    Off,
    /// An ordinary repeater.
    On,
    /// Honors every source-routed hop, and floods only where nobody else
    /// is heard forwarding (UEP-0018).
    ///
    /// A flood it has not seen before is taken through these in order:
    ///
    /// 1. Low battery: nothing is forwarded, a source-routed hop included
    ///    ([`Mac::set_battery_percent`]).
    /// 2. Heard at `adaptive_beside_rssi_dbm` or stronger: its transmitter
    ///    stands beside this node, and the flood is left alone.
    /// 3. More than `adaptive_beside_forwarders` in the cluster standing
    ///    here: forwarded only on this node's own draw.
    /// 4. Otherwise queued for a window that opens once every ordinary
    ///    repeater's has closed, and given up on the first copy overheard
    ///    from another forwarder; while [`RepeaterState::Engaged`], on as
    ///    many as a repeater tolerates for a flood that arrived already
    ///    forwarded.
    ///
    /// A flood left alone at 2 or 3 is remembered as seen, so a later copy
    /// of it is not weighed again.
    Adaptive,
}

impl From<bool> for RepeaterMode {
    /// An ordinary repeater, or none.
    fn from(on: bool) -> Self {
        if on { Self::On } else { Self::Off }
    }
}

impl RepeaterMode {
    /// Whether the node forwards at all.
    pub const fn forwards(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// What a node's forwarding is doing at the moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepeaterState {
    /// [`RepeaterMode::Off`].
    Off,
    /// [`RepeaterMode::On`].
    Forwarding,
    /// Adaptive, and giving way to the first copy of a packet it hears
    /// another forwarder send.
    Standby,
    /// Adaptive, and tolerating as many overheard copies as an ordinary
    /// repeater does: it recently carried a flood for the node that
    /// originated it, so that neighbor depends on it for what comes back.
    Engaged,
    /// Adaptive, and forwarding nothing: the battery is low.
    Withheld,
}

/// Errors returned by the [`Mac`] coordinator when queueing an outbound send.
///
/// Returned synchronously by `queue_broadcast`, `queue_unicast`, `queue_multicast`, and
/// related methods. An error here means the send could not be *enqueued*—it says nothing
/// about the fate of frames already in the transmit queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The [`LocalIdentityId`] passed to the queue call does not correspond to an occupied
    /// identity slot. This indicates the identity was never registered or was removed.
    IdentityMissing,
    /// The destination [`umsh_core::PublicKey`] is not present in the peer registry.
    /// Register the peer first via [`Mac::add_peer`].
    PeerMissing,
    /// No cached pairwise session keys exist for the target peer on this identity.
    /// This is only returned by the low-level `queue_*` APIs; the public async send APIs
    /// derive and cache peer state automatically.
    PairwiseKeysMissing,
    /// The local identity failed to derive a shared secret for this peer.
    IdentityAgreementFailed,
    /// The target group's key is not in the group table.
    /// Register the group first via [`Mac::add_group`] or [`Mac::add_public_group`].
    GroupMissing,
    /// The [`OperatingPolicy`] rejected this send—for example, attempting to send an
    /// encrypted frame while operating in [`AmateurRadioMode::LicensedOnly`] mode.
    PolicyViolation,
    /// The low-level packet builder failed, typically because the frame buffer is too small
    /// for the requested options and payload.
    Build(BuildError),
    /// Packet parsing failed while reprocessing a freshly-built frame, indicating an
    /// internal inconsistency in the packet construction logic.
    Parse(ParseError),
    /// The cryptographic seal operation failed. This typically indicates a mismatched key
    /// length or an internal crypto engine error.
    Crypto(CryptoError),
    /// The transmit queue is at the configured `TX` capacity. Back off and retry after
    /// the event loop has drained some entries.
    QueueFull,
    /// The in-flight ACK table for this identity is at the configured `ACKS` capacity, or
    /// already holds [`MAX_ACKED_IN_FLIGHT_PER_PEER`](crate::MAX_ACKED_IN_FLIGHT_PER_PEER)
    /// sends to this peer. Wait for an existing ACK-requested send to complete or time out
    /// before sending another.
    PendingAckFull,
    /// Secure sends are blocked because the live frame counter has reached the persisted
    /// reservation boundary. Call [`Mac::service_counter_persistence`] to flush a new
    /// boundary to the counter store before retrying.
    CounterPersistenceLag,
    /// This send path does not sign. Signing awaits the identity, so the
    /// synchronous `queue_*` calls never do, and only broadcast and multicast
    /// have a signing send.
    SigningUnsupported,
    /// The identity failed to sign the frame.
    SigningFailed,
}

impl SendError {
    /// The frame does not fit, in any shape the send allows. Nothing short
    /// of sending less makes it fit, so retrying it is pointless.
    pub fn frame_too_large(&self) -> bool {
        matches!(self, Self::Build(BuildError::BufferTooSmall))
    }
}

impl From<BuildError> for SendError {
    fn from(value: BuildError) -> Self {
        Self::Build(value)
    }
}

impl From<ParseError> for SendError {
    fn from(value: ParseError) -> Self {
        Self::Parse(value)
    }
}

impl From<CryptoError> for SendError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

/// Runtime errors produced by the [`Mac`] coordinator's async event loop.
///
/// Unlike [`SendError`], which is returned synchronously when *enqueueing* a send,
/// `MacError` surfaces from the async methods (`next_event`,
/// `service_counter_persistence`) that actually drive the coordinator forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacError<RadioError> {
    /// The underlying [`umsh_hal::Radio`] driver returned an error during a receive or
    /// channel-sense operation. The inner type is platform-specific (e.g., SPI fault on
    /// embedded hardware, socket error on a UDP transport).
    Radio(RadioError),
    /// An internal capacity invariant was violated: the coordinator needed to enqueue a
    /// control frame (MAC ACK, forwarded packet) but the transmit queue was full.
    /// Increase the `TX` const generic on [`Mac`] to give the queue more headroom.
    QueueFull,
}

/// Errors returned while loading persisted frame-counter boundaries via [`Mac::load_persisted_counter`].
///
/// On startup, applications should call [`Mac::load_persisted_counter`] for each registered
/// long-term identity to restore the safe starting point for the frame counter from
/// non-volatile storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterPersistenceError<StoreError> {
    /// The [`LocalIdentityId`] supplied does not correspond to an occupied identity slot.
    IdentityMissing,
    /// The underlying [`umsh_hal::CounterStore`] read operation failed. The application
    /// should decide whether to halt, retry, or start the counter at a conservatively high
    /// value to avoid replay-window collisions with pre-reset traffic.
    Store(StoreError),
}

impl<RadioError> From<RadioError> for MacError<RadioError> {
    fn from(value: RadioError) -> Self {
        Self::Radio(value)
    }
}

/// Which senders a local identity takes acknowledgment-requested frames
/// from; see [`Mac::set_sender_admission`].
#[cfg(feature = "sender-admission")]
pub trait SenderAdmission: Sync {
    /// Whether the identity `local` takes acknowledgment-requested frames
    /// from `sender`.
    fn admits(&self, local: &PublicKey, sender: &PublicKey) -> bool;
}

/// How many senders may be [solicited](Mac::solicit) at once. A further
/// one takes the place of the one due to lapse first.
#[cfg(feature = "sender-admission")]
pub const SOLICITED: usize = 4;

/// Central MAC coordinator that owns and drives the full UMSH radio-facing state machine.
///
/// `Mac` is the top-level entry point for UMSH protocol operation. It combines a radio driver,
/// cryptographic engine, clock, RNG, counter store, and all protocol state into a single
/// fully-typed, allocation-free structure. All const-generic capacity parameters are enforced
/// at compile time via `heapless` collections—there are no heap allocations inside `Mac`.
///
/// ## Generic parameters
///
/// - **`P: Platform`**—a trait bundle supplying the concrete driver types for `Radio`,
///   `Aes`/`Sha` (crypto), `Clock`, `Rng`, and `CounterStore`. Implement [`Platform`] once
///   per deployment target to swap in real hardware drivers, software stubs, or test doubles.
/// - **`IDENTITIES`**—maximum simultaneously active local identities (default
///   [`DEFAULT_IDENTITIES`]).
/// - **`PEERS`**—maximum known remote peers and their per-identity pairwise key entries
///   (default [`DEFAULT_PEERS`]).
/// - **`GROUPS`**—maximum registered group keys (default
///   [`DEFAULT_GROUPS`]).
/// - **`ACKS`**—maximum simultaneously in-flight ACK-requested sends per identity
///   (default [`DEFAULT_ACKS`]).
/// - **`TX`**—depth of the transmit queue (default [`DEFAULT_TX`]). Must be large enough
///   to absorb a burst of control frames (MAC ACKs + forwarded frames) alongside any
///   backlogged application sends.
/// - **`FRAME`**—maximum byte length of a stored frame buffer for retransmission
///   (default [`MAX_RESEND_FRAME_LEN`]).
/// - **`DUP`**—capacity of the duplicate-detection cache (default [`DEFAULT_DUP`]).
///
/// ## Lifecycle
///
/// 1. **Construct** with [`Mac::new`], supplying concrete driver instances and policy.
/// 2. **Register identities** via [`Mac::add_identity`]; call
///    [`Mac::load_persisted_counter`] on each long-term identity to restore the safe
///    frame-counter start point from non-volatile storage.
/// 3. **Register peers** via [`Mac::add_peer`]. Secure unicast and group-unicast state is
///    derived lazily from the local private key and peer public key on first use.
/// 4. **Register groups** via [`Mac::add_group`] or [`Mac::add_public_group`].
/// 5. **Drive the event loop** via [`Mac::run`] / [`Mac::run_quiet`] for long-lived tasks,
///    or by awaiting [`Mac::next_event`] when you need to multiplex MAC progress with other
///    async work. The coordinator handles incoming frames, outgoing transmits, forwarding,
///    ACK matching, retransmission scheduling, and timer deadlines—no external polling
///    required.
/// 6. **Send traffic** by calling `queue_broadcast`, `queue_unicast`, `queue_multicast`,
///    etc. from application code between (or concurrent with) event-loop iterations.
/// 7. **Persist counters** by calling [`Mac::service_counter_persistence`] whenever
///    `next_event` signals that pending persistence work is ready to flush.
///
/// ## Example (pseudo-code)
///
/// ```rust,ignore
/// let mut mac = Mac::<MyPlatform>::new(
///     radio, crypto, clock, rng, counter_store,
///     RepeaterConfig::default(), OperatingPolicy::default(),
/// );
/// let id = mac.add_identity(my_identity)?;
/// mac.load_persisted_counter(id).await?;
///
/// mac.run(|id, event| {
///     let _ = (id, event);
///     // handle deliveries / ACKs here and schedule persistence work as needed
/// }).await?;
/// ```
/// Cumulative frame tallies for the coordinator, since construction.
///
/// Diagnostic only: nothing in the protocol depends on them, and they are
/// deliberately not persisted. They exist so an operator can tell a
/// working node from a deaf one without a capture—a radio whose
/// `rx_frames` never moves is not hearing anybody.
///
/// Every field saturates rather than wraps. A counter that rolled over
/// would make a long-running node look freshly booted; pinning at the
/// maximum is at least monotone, which is the property a reader is
/// actually using them for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacCounters {
    /// Frames the radio accepted for transmission, including forwards.
    pub tx_frames: u32,
    /// Frames given up on: after [`MAX_CAD_ATTEMPTS`] busy channels, a
    /// radio fault, or a counter reservation the store kept refusing.
    pub tx_abandoned: u32,
    /// Frames the radio handed up, whoever they were addressed to.
    pub rx_frames: u32,
    /// Receptions that produced an event or a side effect. The shortfall
    /// against [`Self::rx_frames`] is other people's traffic, duplicates,
    /// and undecodable noise.
    pub rx_accepted: u32,
    /// Receptions this node repeated onward.
    pub forwarded: u32,
    /// Overheard acks that named a queued forward before it went out, and
    /// cut its channel-access budget to
    /// [`ACK_HINTED_CAD_ATTEMPTS`](crate::ACK_HINTED_CAD_ATTEMPTS). One
    /// that then finds the channel busy is counted in
    /// [`Self::tx_abandoned`] too.
    pub forward_cancelled: u32,
    /// Source-routed forwards transmitted again because the next hop was
    /// not heard carrying them onward.
    pub forward_retried: u32,
    /// Source-routed forwards this repeater stopped listening for without
    /// hearing them carried onward: their retries spent, a retry the
    /// channel never let out, or the oldest pushed out by newer ones.
    pub forward_unconfirmed: u32,
    /// Receptions this node would have repeated and declined under the
    /// operator's forwarding policy: a signal under this repeater's
    /// configured minimum RSSI or SNR, or a region this repeater does not
    /// serve.
    ///
    /// Deliberately narrow. Duplicates, traffic addressed to us, and
    /// frames arriving while forwarding is switched off are all reasons
    /// not to repeat something, and none of them is a decision the
    /// operator made about *this* frame—counting them here would bury
    /// the refusals a repeater's settings can actually move.
    pub forward_dropped_policy: u32,
    /// Receptions off the air whose trace route names this node as the
    /// hop just heard. A radio cannot hear itself, so each is a copy of
    /// one of this node's own repeats put back on the air without a hop
    /// added, or a repeater sharing this node's repeater hint.
    pub rx_own_hint: u32,
    /// Frames addressed to this node, authenticated where they carry a
    /// MIC, that it refused to accept, deliver, or acknowledge because
    /// they carry a delivery-critical option it cannot interpret.
    pub rx_delivery_refused: u32,
    /// Acknowledgment-requested frames addressed to this node that it
    /// declined because their sender is not one it accepts; see
    /// [`Mac::set_sender_admission`]. A frame naming a sender not yet
    /// registered is declined before it is opened, so this counts claims
    /// as well as proven senders.
    pub rx_sender_declined: u32,
    /// Frames this repeater would have forwarded, dropped because the
    /// rewritten frame does not fit the outgoing link, even with its trace
    /// truncated to a lone marker.
    pub forward_dropped_oversize: u32,
    /// Route Retries whose rewrite would not have fit a traced frame, sent
    /// as the original frame instead. Send-time planning keeps this at zero.
    pub route_retry_oversize: u32,
    /// Receive baselines that failed to reach the counter store. The entry
    /// stays due and is written again on the next pass, so each failure
    /// widens what an unexpected restart would let replay.
    pub rx_counter_persist_failures: u32,
    /// Frames dropped because their sender's stored receive baseline could
    /// not be read. The window stays unrestored and the next frame tries
    /// again.
    pub rx_counter_restore_failures: u32,
    /// Retransmissions that found the transmit queue full when they came
    /// due. Each is rescheduled a moment later rather than lost.
    pub retry_enqueue_deferred: u32,
    /// Receptions this repeater would have forwarded, refused because
    /// forwards already held their share of the transmit queue.
    pub forward_queue_full: u32,
    /// Immediate acknowledgments that found no room in the transmit queue.
    pub ack_enqueue_failed: u32,
    /// Tracked sends whose frame left the queue without ever completing a
    /// transmission, retired as abandoned instead of holding their slot
    /// forever. A cancelled transmit keeps its frame queued, so this stays
    /// at zero unless something else loses one.
    pub tx_orphans_reclaimed: u32,
    /// Times a frame was held back because no committed reservation
    /// covered its counter, the counter store having refused the write.
    pub tx_counter_holds: u32,
    /// Receptions that carried the routing identity of a frame this node
    /// sent but differed from it where no forwarder may rewrite. They
    /// confirm nothing and are not reported as forwards.
    pub forward_echo_mismatched: u32,
    /// Frames from an unknown full-key source left unregistered, and so
    /// undelivered, at a full table where
    /// [`AUTO_REGISTER_QUOTA`](crate::AUTO_REGISTER_QUOTA) strangers had
    /// already displaced an entry within the window.
    pub auto_register_over_quota: u32,
    /// Frames from an unknown full-key source left unregistered, and so
    /// undelivered, at a full table whose every entry was held, its route
    /// held, or a peer that has acknowledged a send of ours.
    pub auto_register_no_slot: u32,
    /// Frames from an unknown full-key source that failed to open under the
    /// key they name: a point that is not one, a failed ECDH, or a MIC.
    pub auto_register_failed_opens: u32,
    /// Frames judged without a fresh ECDH because their key had failed to
    /// open within [`REFUSED_KEY_TTL_MS`](crate::REFUSED_KEY_TTL_MS): passed
    /// over if the key is unusable, else opened under the keys it derived.
    pub auto_register_recalled: u32,
    /// Signed frames dropped undelivered because the receive path had spent
    /// its verification budget
    /// ([`VERIFY_BUDGET_PER_SECOND`](umsh_crypto::budget::VERIFY_BUDGET_PER_SECOND)).
    /// A forward one was due still went out.
    pub rx_verify_over_budget: u32,
    /// Receptions whose trace named a repeater the transmitter table did
    /// not hold, left unrecorded because every entry it held was proven:
    /// heard forwarding one of this node's own frames. A trace hint is
    /// not authenticated, so it displaces only an unproven entry.
    pub transmitter_unproven_refused: u32,
    /// Verified frames from a stranger accepted as first contact with no
    /// window kept for their signer: the stranger class was full, and new
    /// signers had already displaced
    /// [`STRANGER_DISPLACEMENT_QUOTA`](crate::rx_windows::STRANGER_DISPLACEMENT_QUOTA)
    /// strangers' windows within the window.
    pub rx_stranger_window_over_quota: u32,
    /// Acknowledgment-requested sends refused because
    /// [`MAX_ACKED_IN_FLIGHT_PER_PEER`](crate::MAX_ACKED_IN_FLIGHT_PER_PEER)
    /// sends to the same peer already awaited their acknowledgments.
    pub tx_peer_in_flight_full: u32,
    /// Encrypted frames discarded unopened because this node operates in
    /// [`AmateurRadioMode::LicensedOnly`] mode.
    pub rx_encrypted_discarded: u32,
    /// Frames to a contact-exchange session key dropped after any ack
    /// they requested: a payload other than Meet, or a Meet that named
    /// its source by hint or rode a group unicast (UEP-0022).
    pub rx_session_refused: u32,
    /// Route Report Requests answered with a Route Report, which stood in
    /// for the MAC ack.
    pub route_reports_sent: u32,
    /// Route Report Requests answered with a bare MAC ack instead: no
    /// counter reserved, a report too large, the duplicate-report limit
    /// reached, or a queue with no room.
    pub route_report_fallbacks: u32,
    /// Route Reports received that carried the acknowledgment of a send of
    /// ours.
    pub route_reports_received: u32,
    /// Route Reports received that acknowledged no send of ours: sent
    /// unsolicited, or about a send already complete. They offer only
    /// candidate routes.
    pub route_reports_unsolicited: u32,
    /// Unsolicited Route Reports queued: about a later copy of a peer's
    /// packet that came a better way, or answering a Route Report Request
    /// that asked for no acknowledgment. Kept only with the
    /// `route-reports-unsolicited` feature, which sends them.
    #[cfg(feature = "route-reports-unsolicited")]
    pub unsolicited_route_reports_sent: u32,
}

impl MacCounters {
    fn bump(slot: &mut u32) {
        *slot = slot.saturating_add(1);
    }
}

pub struct Mac<
    P: Platform,
    const IDENTITIES: usize = DEFAULT_IDENTITIES,
    const PEERS: usize = DEFAULT_PEERS,
    const GROUPS: usize = DEFAULT_GROUPS,
    const ACKS: usize = DEFAULT_ACKS,
    const TX: usize = DEFAULT_TX,
    const FRAME: usize = MAX_RESEND_FRAME_LEN,
    const DUP: usize = DEFAULT_DUP,
    const HOLDS: usize = DEFAULT_ROUTE_HOLDS,
    const RX_STRANGERS: usize = DEFAULT_RX_STRANGERS,
    const RETIRED: usize = DEFAULT_RETIRED,
> {
    radio: P::Radio,
    crypto: CryptoEngine<P::Aes, P::Sha>,
    clock: P::Clock,
    rng: P::Rng,
    counter_store: P::CounterStore,
    identities: Vec<Option<IdentitySlot<P::Identity, PEERS, ACKS, FRAME>>, IDENTITIES>,
    peer_registry: PeerRegistry<PEERS, HOLDS>,
    /// Replay state per remote key, shared by every local identity.
    rx_windows: RxWindows<PEERS, RX_STRANGERS>,
    transmitter_observations: crate::TransmitterObservations,
    uplinks: crate::uplinks::UplinkObservations,
    echo_watches: crate::echo_watch::EchoWatches,
    groups: GroupTable<GROUPS>,
    dup_cache: DuplicateCache<DUP>,
    /// Frames no replay window judges, accepted by MIC or signature: all
    /// that keeps delivery from seeing a second copy of one. Entries live
    /// [`FIRST_COPY_CACHE_TTL_MS`](crate::cache::FIRST_COPY_CACHE_TTL_MS).
    multicast_dup_cache: DuplicateCache<DUP>,
    tx_queue: TxQueue<TX, FRAME>,
    post_tx_listen: Option<PostTxListen>,
    /// The quiet periods after the last frame that starts one that this
    /// node sent, and the last it heard; see [`Self::may_air`]. They are
    /// kept apart because a frame can be handed over only after this node
    /// has sent again, and must not then cut that wait short.
    ack_quiet_sent: Option<AckQuiet>,
    ack_quiet_heard: Option<AckQuiet>,
    /// Set when the channel turns out busy, until the radio has nothing more
    /// received to hand over. Whatever held the channel may start a quiet
    /// period, so the queue is not drained again before it is heard.
    channel_unheard: bool,
    /// The one queued reply that may go without sensing the channel; see
    /// [`Self::enqueue_immediate_reply`].
    immediate_slot: Option<ImmediateSlot>,
    /// When an immediate reply other than a MAC ack last went out, on the
    /// MAC's clock: there is at most one per `10 × T_frame`.
    last_long_immediate_ms: Option<u64>,
    /// When a Route Report about a duplicate was last queued, on the MAC's
    /// clock: there is at most one per `10 × T_frame`.
    last_duplicate_report_ms: Option<u64>,
    /// The packets and peers unsolicited Route Reports are paced by.
    #[cfg(feature = "route-reports-unsolicited")]
    unsolicited_reports: crate::unsolicited_reports::UnsolicitedReports,
    /// The moment a wake cycle has been asked to complete by; see
    /// [`Self::wake_by`].
    requested_wake_ms: Option<u64>,
    repeater: RepeaterConfig,
    /// Until when an adaptive forwarder is engaged; see
    /// [`RepeaterState::Engaged`].
    adaptive_engaged_until_ms: u64,
    /// How busy other transmitters have made the channel lately.
    rx_occupancy: crate::occupancy::RxOccupancy,
    /// The nodes heard beside this one lately.
    neighbors_beside: crate::neighbors::NeighborsHeard,
    /// The battery is too low for an adaptive forwarder to spend on other
    /// nodes' traffic; see [`Self::set_battery_percent`].
    battery_low: bool,
    operating_policy: OperatingPolicy,
    auto_register_full_key_peers: bool,
    /// Whether there is room for a new acknowledgment-requested frame's
    /// payload, by payload type; see [`Self::set_payload_admission`].
    #[cfg(feature = "payload-admission")]
    payload_admission: Option<fn(u8) -> bool>,
    /// The senders each local identity takes acknowledgment-requested
    /// frames from; see [`Self::set_sender_admission`].
    #[cfg(feature = "sender-admission")]
    sender_admission: Option<&'static dyn SenderAdmission>,
    /// Senders whose answer to a request of ours is expected, admitted
    /// whatever the sender admission says until the instant beside each.
    #[cfg(feature = "sender-admission")]
    solicited: Vec<(PublicKey, u64), SOLICITED>,
    admissions: crate::admission::Admissions,
    /// What the receive path may spend on Ed25519 verification.
    verify_budget: VerifyBudget,
    counters: MacCounters,
    held_frames: Vec<HeldFrame<FRAME>, VERIFY_HELD_FRAMES>,
    /// Keys [`Self::verify_nonce`]. Drawn the first time a frame is held,
    /// kept only in RAM, and so new on every boot.
    verify_key: Option<[u8; 32]>,
    /// A frame's signature input, assembled here rather than on the stack or
    /// in a send's future.
    sig_input: [u8; SIGNATURE_INPUT_MAX],
    /// Addresses of sessions this MAC can no longer use but still
    /// recognizes; see [`Self::watch_retired_address`].
    retired_addresses: Vec<RetiredAddress, RETIRED>,
}

/// The queued reply allowed to go as an immediate acknowledgment
/// (UEP-0012): without sensing the channel, if it begins by its deadline.
#[derive(Clone, Copy, Debug)]
struct ImmediateSlot {
    /// The queue entry's sequence number. An entry put back after a busy
    /// channel gets a new one, and so is sensed from then on.
    sequence: u32,
    /// The latest it may begin, on the radio's clock.
    deadline_ms: u64,
    /// Whether it is something other than a MAC ack, which the per-node
    /// limit on long immediate replies counts.
    long: bool,
}

/// How many `T_frame` must pass between two immediate replies other than
/// MAC acks (UEP-0012 § Immediate Acknowledgment).
const LONG_IMMEDIATE_INTERVAL_T_FRAMES: u64 = 10;

/// An address a MAC holds no key for but still recognizes: the ephemeral
/// address of a forward-secrecy session lost to a reboot, and the peer
/// still using it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredAddress {
    /// The long-term identity the address belonged to.
    pub parent: LocalIdentityId,
    /// The retired address itself.
    pub address: PublicKey,
    /// The address its traffic comes from.
    pub peer: PublicKey,
}

impl<
    P: Platform,
    const IDENTITIES: usize,
    const PEERS: usize,
    const GROUPS: usize,
    const ACKS: usize,
    const TX: usize,
    const FRAME: usize,
    const DUP: usize,
    const HOLDS: usize,
    const RX_STRANGERS: usize,
    const RETIRED: usize,
> Mac<P, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP, HOLDS, RX_STRANGERS, RETIRED>
{
    /// Creates a MAC coordinator with the supplied radio, crypto, timing, and policy state.
    ///
    /// Always inlined: a `Mac` is tens of kilobytes, and only inlined into
    /// its caller does the value get built where the caller stores it
    /// rather than on the stack first.
    #[inline(always)]
    pub fn new(
        radio: P::Radio,
        crypto: CryptoEngine<P::Aes, P::Sha>,
        clock: P::Clock,
        rng: P::Rng,
        counter_store: P::CounterStore,
        repeater: RepeaterConfig,
        operating_policy: OperatingPolicy,
    ) -> Self {
        Self {
            radio,
            crypto,
            clock,
            rng,
            counter_store,
            identities: Vec::new(),
            peer_registry: PeerRegistry::new(),
            rx_windows: RxWindows::new(),
            transmitter_observations: crate::TransmitterObservations::new(),
            uplinks: crate::uplinks::UplinkObservations::new(),
            echo_watches: crate::echo_watch::EchoWatches::new(),
            groups: GroupTable::new(),
            dup_cache: DuplicateCache::new(),
            multicast_dup_cache: DuplicateCache::with_ttl_ms(crate::cache::FIRST_COPY_CACHE_TTL_MS),
            tx_queue: TxQueue::new(),
            post_tx_listen: None,
            ack_quiet_sent: None,
            ack_quiet_heard: None,
            channel_unheard: false,
            immediate_slot: None,
            last_long_immediate_ms: None,
            last_duplicate_report_ms: None,
            #[cfg(feature = "route-reports-unsolicited")]
            unsolicited_reports: crate::unsolicited_reports::UnsolicitedReports::new(),
            requested_wake_ms: None,
            repeater,
            adaptive_engaged_until_ms: 0,
            battery_low: false,
            rx_occupancy: crate::occupancy::RxOccupancy::new(),
            neighbors_beside: crate::neighbors::NeighborsHeard::new(),
            operating_policy,
            auto_register_full_key_peers: false,
            #[cfg(feature = "payload-admission")]
            payload_admission: None,
            #[cfg(feature = "sender-admission")]
            sender_admission: None,
            #[cfg(feature = "sender-admission")]
            solicited: Vec::new(),
            admissions: crate::admission::Admissions::new(),
            verify_budget: VerifyBudget::new(),
            counters: MacCounters::default(),
            held_frames: Vec::new(),
            verify_key: None,
            sig_input: [0; SIGNATURE_INPUT_MAX],
            retired_addresses: Vec::new(),
        }
    }

    /// Cumulative frame tallies since construction.
    pub const fn counters(&self) -> MacCounters {
        self.counters
    }

    /// What has been heard from whom, most recently—the signal half of a
    /// peer-repeater listing.
    pub fn transmitter_observations(&self) -> &crate::TransmitterObservations {
        &self.transmitter_observations
    }

    /// How many distinct repeaters were heard within
    /// [`REPEATERS_HEARD_WINDOW_MS`].
    pub fn repeaters_heard(&self) -> u8 {
        self.transmitter_observations
            .heard_since(self.clock.now_ms(), REPEATERS_HEARD_WINDOW_MS) as u8
    }

    /// How busy the channel has been: the share of the past five minutes
    /// that frames received off the air occupied it, as a fraction of
    /// 65535.
    pub fn rx_duty(&self) -> u16 {
        self.rx_occupancy.share(self.clock.now_ms())
    }

    /// Tell the MAC how much battery is left, in percent. `None` for a
    /// node with no battery to run down: one that cannot measure it, or
    /// one on external power.
    pub fn set_battery_percent(&mut self, percent: Option<u8>) {
        match percent {
            None => self.battery_low = false,
            Some(percent) if percent <= self.repeater.adaptive_battery_low_percent => {
                self.battery_low = true;
            }
            Some(percent) if percent >= self.repeater.adaptive_battery_resume_percent => {
                self.battery_low = false;
            }
            Some(_) => {}
        }
        if self.adaptive_withheld() {
            self.withhold_forwards();
        }
    }

    /// Whether an adaptive forwarder's battery holds it back.
    fn adaptive_withheld(&self) -> bool {
        self.repeater.mode == RepeaterMode::Adaptive && self.battery_low
    }

    /// Give up every forward still queued: a forwarder held back carries
    /// nothing, the forwards it took on before included. One that never
    /// aired releases its forwarding identity, and one awaiting its next hop
    /// stops listening and retrying.
    fn withhold_forwards(&mut self) {
        while let Some(queued) = self
            .tx_queue
            .remove_first_matching(|entry| entry.priority.is_forward() && entry.receipt.is_none())
        {
            self.forget_unaired_forward(&queued);
        }
    }

    /// What this node's forwarding is doing at the moment.
    pub fn repeater_state(&self) -> RepeaterState {
        match self.repeater.mode {
            RepeaterMode::Off => RepeaterState::Off,
            RepeaterMode::On => RepeaterState::Forwarding,
            RepeaterMode::Adaptive if self.battery_low => RepeaterState::Withheld,
            RepeaterMode::Adaptive if self.adaptive_engaged() => RepeaterState::Engaged,
            RepeaterMode::Adaptive => RepeaterState::Standby,
        }
    }

    fn adaptive_engaged(&self) -> bool {
        self.clock.now_ms() < self.adaptive_engaged_until_ms
    }

    /// How many distinct nodes were heard beside this one within
    /// [`NEIGHBORS_HEARD_WINDOW_MS`](crate::neighbors::NEIGHBORS_HEARD_WINDOW_MS).
    pub fn neighbors_beside(&self) -> usize {
        self.neighbors_beside.count(self.clock.now_ms())
    }

    /// Count the transmitter of a frame nobody has forwarded, heard
    /// strongly enough to be standing beside this node: it came off its
    /// originator's own radio, so the source address names that neighbor.
    fn note_neighbor_beside(&mut self, frame: &[u8], rssi: i16) {
        if rssi < self.repeater.adaptive_beside_rssi_dbm {
            return;
        }
        let Ok(header) = PacketHeader::parse(frame) else {
            return;
        };
        if header
            .flood_hops
            .is_some_and(|flood_hops| flood_hops.accumulated() != 0)
        {
            return;
        }
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        if options.source_route.is_some() {
            return;
        }
        let prefix = match header.source {
            SourceAddrRef::Hint(hint) => Some([hint.0[0], hint.0[1]]),
            SourceAddrRef::FullKeyAt { offset } => frame
                .get(offset..offset + 2)
                .map(|bytes| [bytes[0], bytes[1]]),
            _ => None,
        };
        if let Some(prefix) = prefix {
            self.neighbors_beside.record(prefix, self.clock.now_ms());
        }
    }

    /// Whether an adaptive forwarder standing in a cluster takes a flood
    /// that reached the cluster from elsewhere.
    ///
    /// The nodes beside this one heard the same flood and would reach the
    /// same ground with it, so a few of them forwarding is as good as all.
    /// Each draws for itself, with odds that leave about
    /// `adaptive_beside_forwarders` of them forwarding. The draw is each
    /// node's own because nothing else can settle it: forwarders that all
    /// start within one channel check of each other collide, and none
    /// hears a copy to give way to.
    fn adaptive_cluster_admits(&mut self) -> bool {
        let wanted = u32::from(self.repeater.adaptive_beside_forwarders).max(1);
        // This node and the ones beside it.
        let cluster = self.neighbors_beside() as u32 + 1;
        cluster <= wanted || self.rng.random_range(..cluster) < wanted
    }

    /// The delay that puts an adaptive forwarder's contention window after
    /// every ordinary repeater's: the latest a repeater that heard the
    /// frame may still be waiting.
    fn adaptive_contention_offset_ms(&self) -> u64 {
        self.max_forward_contention_delay_ms()
    }

    /// Borrow the underlying radio.
    pub fn radio(&self) -> &P::Radio {
        &self.radio
    }

    /// Mutably borrow the underlying radio.
    pub fn radio_mut(&mut self) -> &mut P::Radio {
        &mut self.radio
    }

    /// Give up this coordinator and recover the radio underneath it.
    ///
    /// A host tool that borrows a device for the duration of one mesh
    /// operation gets its handle back this way, rather than dropping the
    /// attachment and paying for another.
    pub fn into_radio(self) -> P::Radio {
        self.radio
    }

    /// Borrow the crypto engine.
    pub fn crypto(&self) -> &CryptoEngine<P::Aes, P::Sha> {
        &self.crypto
    }

    /// Borrow the monotonic clock.
    pub fn clock(&self) -> &P::Clock {
        &self.clock
    }

    /// Borrow the RNG.
    pub fn rng(&self) -> &P::Rng {
        &self.rng
    }

    /// Mutably borrow the RNG.
    pub fn rng_mut(&mut self) -> &mut P::Rng {
        &mut self.rng
    }

    /// Borrow the counter store.
    pub fn counter_store(&self) -> &P::CounterStore {
        &self.counter_store
    }
    /// Borrow the transmit queue.
    /// Whether a queued frame has yet to air. A wake cycle goes on while
    /// one has, so it is sent before the caller is let go; a forward that
    /// aired and only listens for its next hop does not hold the cycle,
    /// since it stays queued for several frame times and the next cycle
    /// wakes for it at its deadline.
    pub(crate) fn has_unaired_tx(&self) -> bool {
        self.tx_queue
            .contains_matching(|entry| !entry.forward_watch.has_aired())
    }

    pub fn tx_queue(&self) -> &TxQueue<TX, FRAME> {
        &self.tx_queue
    }
    /// Mutably borrow the transmit queue.
    pub fn tx_queue_mut(&mut self) -> &mut TxQueue<TX, FRAME> {
        &mut self.tx_queue
    }
    /// Borrow the duplicate cache.
    pub fn dup_cache(&self) -> &DuplicateCache<DUP> {
        &self.dup_cache
    }
    /// Borrow the peer registry.
    pub fn peer_registry(&self) -> &PeerRegistry<PEERS, HOLDS> {
        &self.peer_registry
    }
    /// Mutably borrow the peer registry.
    pub fn peer_registry_mut(&mut self) -> &mut PeerRegistry<PEERS, HOLDS> {
        &mut self.peer_registry
    }
    /// Borrow the group table.
    pub fn groups(&self) -> &GroupTable<GROUPS> {
        &self.groups
    }
    /// Mutably borrow the group table.
    pub fn groups_mut(&mut self) -> &mut GroupTable<GROUPS> {
        &mut self.groups
    }
    /// Borrow repeater configuration.
    pub fn repeater_config(&self) -> &RepeaterConfig {
        &self.repeater
    }
    /// Mutably borrow repeater configuration.
    pub fn repeater_config_mut(&mut self) -> &mut RepeaterConfig {
        &mut self.repeater
    }
    /// Borrow the local operating policy.
    pub fn operating_policy(&self) -> &OperatingPolicy {
        &self.operating_policy
    }
    /// Mutably borrow the local operating policy.
    pub fn operating_policy_mut(&mut self) -> &mut OperatingPolicy {
        &mut self.operating_policy
    }

    /// Return whether inbound secure packets carrying a full source key may auto-register peers.
    pub fn auto_register_full_key_peers(&self) -> bool {
        self.auto_register_full_key_peers
    }

    /// Enable or disable inbound full-key peer auto-registration.
    pub fn set_auto_register_full_key_peers(&mut self, enabled: bool) {
        self.auto_register_full_key_peers = enabled;
    }

    /// Ask `admits`, with its payload-type octet, whether there is room
    /// for a new acknowledgment-requested unicast or group unicast. One
    /// it refuses is declined ([Packet Processing][spec], step 6): neither
    /// acknowledged, delivered, nor taken by the replay window, so its
    /// sender's retransmission is judged as new. A duplicate of a frame
    /// already accepted is re-acknowledged regardless, and a held frame
    /// is asked about again when its sender vouches for it. `None` admits
    /// everything.
    ///
    /// [spec]: https://darconeous.github.io/umsh/docs/protocol/packet-processing.html
    #[cfg(feature = "payload-admission")]
    pub fn set_payload_admission(&mut self, admits: Option<fn(u8) -> bool>) {
        self.payload_admission = admits;
    }

    /// Ask `admission` whether a local identity takes a new
    /// acknowledgment-requested unicast or group unicast from its sender.
    /// One from a sender it refuses is declined as
    /// [Packet Processing][spec] declines one it has no room for: neither
    /// acknowledged, delivered, nor taken by the replay window. A sender
    /// not yet registered is refused before any key agreement, and is not
    /// registered. Frames that request no acknowledgment are not asked
    /// about.
    ///
    /// A frame to a forward-secret session's key is judged as one from the
    /// peer the session was made with, to the identity that made it.
    /// Taken without asking: a frame to a contact-exchange session key,
    /// and a MAC command from a sender [solicited](Self::solicit). `None`
    /// takes everything.
    ///
    /// [spec]: https://darconeous.github.io/umsh/docs/protocol/packet-processing.html
    #[cfg(feature = "sender-admission")]
    pub fn set_sender_admission(&mut self, admission: Option<&'static dyn SenderAdmission>) {
        self.sender_admission = admission;
    }

    /// Take acknowledgment-requested MAC commands from `sender` for the
    /// next `for_ms`, whatever the
    /// [sender admission](Self::set_sender_admission) says: it is answering
    /// a request of ours. Soliciting a sender again extends its time.
    #[cfg(feature = "sender-admission")]
    pub fn solicit(&mut self, sender: PublicKey, for_ms: u64) {
        let now_ms = self.clock.now_ms();
        let until = now_ms.saturating_add(for_ms);
        self.solicited.retain(|(_, until)| *until > now_ms);
        if let Some(entry) = self.solicited.iter_mut().find(|(key, _)| *key == sender) {
            entry.1 = entry.1.max(until);
            return;
        }
        if self.solicited.is_full()
            && let Some(first) = self
                .solicited
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, until))| *until)
                .map(|(index, _)| index)
        {
            self.solicited.swap_remove(first);
        }
        let _ = self.solicited.push((sender, until));
    }

    /// Register one long-term local identity.
    pub fn add_identity(
        &mut self,
        identity: P::Identity,
    ) -> Result<LocalIdentityId, CapacityError> {
        self.insert_identity(LocalIdentity::LongTerm(identity), None)
    }

    /// Load the persisted frame-counter boundary for `id` from the counter store.
    ///
    /// # Flash-wear invariant
    ///
    /// This method must remain read-only. In particular, booting or repeatedly
    /// rebooting without transmitting must never write a new reservation and
    /// wear out embedded flash. The first authenticated send schedules the
    /// future reservation; the MAC driver services that pending write because
    /// actual transmission has made persistence necessary.
    pub async fn load_persisted_counter(
        &mut self,
        id: LocalIdentityId,
    ) -> Result<u32, CounterPersistenceError<<P::CounterStore as CounterStore>::Error>> {
        let context = {
            let slot = self
                .identity(id)
                .ok_or(CounterPersistenceError::IdentityMissing)?;
            if !slot.counter_persistence_enabled() {
                return Ok(slot.frame_counter());
            }
            *slot.identity().public_key()
        };
        let loaded = self
            .counter_store
            .load(&context.0)
            .await
            .map_err(CounterPersistenceError::Store)?;
        // Zero is the store's missing-record sentinel. Keep the random non-zero
        // initial value in that case; it covers both a fresh identity and
        // counter-state loss for an identity that survived in a separate secret
        // store. Do not persist here: see the flash-wear invariant above.
        if loaded == 0 {
            let slot = self
                .identity(id)
                .ok_or(CounterPersistenceError::IdentityMissing)?;
            return Ok(slot.frame_counter());
        }
        let aligned = align_counter_boundary(loaded);
        let slot = self
            .identity_mut(id)
            .ok_or(CounterPersistenceError::IdentityMissing)?;
        slot.load_persisted_counter(aligned);
        Ok(aligned)
    }

    /// Persist all currently scheduled frame-counter reservations.
    pub async fn service_counter_persistence(
        &mut self,
    ) -> Result<usize, <P::CounterStore as CounterStore>::Error> {
        let mut pending = Vec::<(LocalIdentityId, [u8; 32], u32), IDENTITIES>::new();
        for (index, slot) in self.identities.iter().enumerate() {
            let Some(slot) = slot.as_ref() else {
                continue;
            };
            let Some(target) = slot.pending_persist_target() else {
                continue;
            };
            if !slot.counter_persistence_enabled() {
                continue;
            }
            pending
                .push((
                    LocalIdentityId(index as u8),
                    slot.identity().public_key().0,
                    target,
                ))
                .expect("identity enumeration must fit configured identity capacity");
        }

        let mut wrote = 0usize;
        for (_, context, target) in pending.iter() {
            self.counter_store
                .store(context, align_counter_boundary(*target))
                .await?;
            wrote += 1;
        }
        if wrote > 0 {
            self.counter_store.flush().await?;
            for (id, _, target) in pending {
                if let Some(slot) = self.identity_mut(id) {
                    slot.mark_counter_persisted(target);
                }
            }
        }
        Ok(wrote)
    }

    /// Write the receive baseline of every registered peer that is due:
    /// one with [`RX_COUNTER_PERSIST_INTERVAL`](crate::RX_COUNTER_PERSIST_INTERVAL)
    /// accepted frames since its last write, or whose baseline was set
    /// outright. One write per remote key, whichever identities its frames
    /// reached.
    ///
    /// A write that fails leaves its entry due, to be tried again on the
    /// next pass, and is counted in
    /// [`MacCounters::rx_counter_persist_failures`]. Returns how many
    /// baselines reached the store, or the first error when any did not.
    ///
    /// Called automatically from [`Self::next_event`] so applications need not
    /// invoke this directly.
    pub(crate) async fn service_rx_counter_persistence(
        &mut self,
    ) -> Result<usize, <P::CounterStore as CounterStore>::Error> {
        // By place in the table, which holds still while `self` is borrowed,
        // with nothing kept beside it per peer: this future sits in every
        // task that services the MAC, and a list of `PEERS` there is paid
        // for once per task.
        let mut failure = None;
        let mut index = 0;
        while let Some(entry) = self.rx_windows.registered_at(index) {
            index += 1;
            if !entry.needs_persist() {
                continue;
            }
            let (key, restored) = (*entry.key(), entry.is_restored());
            // An unrestored entry may sit behind what the store already
            // holds; writing it as it is would lower the stored baseline.
            if !restored && let Err(error) = self.restore_rx_window(key).await {
                failure.get_or_insert(error);
                continue;
            }
            let Some(entry) = self.rx_windows.get_mut(&key) else {
                continue;
            };
            let value = entry.replay_window.last_accepted;
            if value == entry.persisted_rx_counter() {
                entry.mark_persisted(value);
                continue;
            }
            match self
                .counter_store
                .store(&rx_counter_key_bytes(&key.0), value)
                .await
            {
                Ok(()) => {
                    if let Some(entry) = self.rx_windows.get_mut(&key) {
                        entry.mark_stored(value);
                    }
                }
                Err(error) => {
                    MacCounters::bump(&mut self.counters.rx_counter_persist_failures);
                    failure.get_or_insert(error);
                }
            }
        }

        let written = self
            .rx_windows
            .registered()
            .filter(|entry| entry.is_stored())
            .count();
        if written != 0 {
            if let Err(error) = self.counter_store.flush().await {
                for _ in 0..written {
                    MacCounters::bump(&mut self.counters.rx_counter_persist_failures);
                }
                return Err(error);
            }
            for entry in self.rx_windows.registered_mut() {
                entry.settle_stored();
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(written),
        }
    }

    /// Persist every receive baseline that has moved past what the store
    /// holds, however little.
    ///
    /// The regular cadence leaves up to
    /// [`RX_COUNTER_PERSIST_INTERVAL`](crate::RX_COUNTER_PERSIST_INTERVAL)
    /// accepted frames per peer in RAM only, and an abrupt power loss
    /// re-opens them. A *deliberate* restart must not: a command the device
    /// executed and then rebooted on would be executed again when the
    /// sender's retry lands. Call this before any intentional reset so the
    /// baseline in the store is the one that was live.
    pub async fn persist_all_rx_counters(
        &mut self,
    ) -> Result<usize, <P::CounterStore as CounterStore>::Error> {
        for entry in self.rx_windows.registered_mut() {
            entry.force_persist();
        }
        self.service_rx_counter_persistence().await
    }

    /// Restore every registered peer's receive baseline from the store now,
    /// rather than when its first frame arrives. Returns how many peers had
    /// a stored baseline.
    ///
    /// Optional: a registered peer's window is restored before its first
    /// frame is judged in any case. Calling this once at boot, after the
    /// known peers are registered, only moves those reads out of the
    /// receive path.
    pub async fn load_all_persisted_rx_counters(
        &mut self,
    ) -> Result<usize, <P::CounterStore as CounterStore>::Error> {
        let keys: Vec<PublicKey, PEERS> = self
            .peer_registry
            .iter()
            .map(|(_, info)| info.public_key)
            .collect();
        let mut loaded = 0usize;
        for key in keys {
            self.register_rx_window(key);
            if self
                .rx_windows
                .get(&key)
                .is_none_or(|entry| entry.is_restored())
            {
                continue;
            }
            self.restore_rx_window(key).await?;
            if self
                .rx_windows
                .get(&key)
                .is_some_and(|entry| entry.persisted_rx_counter() != 0)
            {
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    /// Read `key`'s stored receive baseline and merge it into its window
    /// ([`RxWindow::merge_stored`]). This is how a [`NeedsRestore`] is
    /// resolved. A failed read leaves the window unrestored, and is counted
    /// in [`MacCounters::rx_counter_restore_failures`].
    pub async fn restore_rx_window(
        &mut self,
        key: PublicKey,
    ) -> Result<(), <P::CounterStore as CounterStore>::Error> {
        let stored = match self.counter_store.load(&rx_counter_key_bytes(&key.0)).await {
            Ok(stored) => stored,
            Err(error) => {
                MacCounters::bump(&mut self.counters.rx_counter_restore_failures);
                return Err(error);
            }
        };
        let now_ms = self.clock.now_ms();
        if let Some(entry) = self.rx_windows.get_mut(&key) {
            entry.merge_stored(stored, now_ms);
        }
        Ok(())
    }

    /// Receive windows, one per remote key.
    pub fn rx_windows(&self) -> &RxWindows<PEERS, RX_STRANGERS> {
        &self.rx_windows
    }

    /// Mutably borrow the receive windows.
    pub fn rx_windows_mut(&mut self) -> &mut RxWindows<PEERS, RX_STRANGERS> {
        &mut self.rx_windows
    }

    /// Give `key`, a registered peer, a registered receive window: its
    /// stranger window moved over intact, or a new one. Either way it is
    /// restored before it judges a frame.
    fn register_rx_window(&mut self, key: PublicKey) {
        let now_ms = self.clock.now_ms();
        if self.rx_windows.register(key, now_ms).is_ok() {
            return;
        }
        // Every registered slot taken: some belong to keys the registry no
        // longer holds, removed through a path that never told us.
        let registry = &self.peer_registry;
        self.rx_windows
            .unregister_unless(|key| registry.lookup_by_key(key).is_some(), now_ms);
        let _ = self.rx_windows.register(key, now_ms);
    }

    /// Make `peer_id`'s window ready to judge a frame: registered, with its
    /// stored baseline merged in. `false` when it cannot be, and the frame
    /// must be dropped.
    async fn prepare_rx_window(&mut self, peer_id: PeerId) -> bool {
        let Some(key) = self.peer_registry.get(peer_id).map(|info| info.public_key) else {
            return false;
        };
        self.register_rx_window(key);
        match self.rx_windows.get(&key).map(RxWindow::is_restored) {
            Some(true) => true,
            Some(false) => self.restore_rx_window(key).await.is_ok(),
            None => false,
        }
    }

    /// `peer_id`'s receive window, if it has one.
    fn rx_window(&self, peer_id: PeerId) -> Option<&RxWindow> {
        let key = self.peer_registry.get(peer_id)?.public_key;
        self.rx_windows.get(&key)
    }

    /// `peer_id`'s receive window, ready to judge a frame at `now_ms`.
    ///
    /// `None` when it has none, or has not been restored: a frame cannot be
    /// judged then, and is dropped. The receive paths restore it first
    /// ([`Self::prepare_rx_window`]), so that is the exception.
    fn judging_rx_window(&mut self, peer_id: PeerId, now_ms: u64) -> Option<&mut RxWindow> {
        let key = self.peer_registry.get(peer_id)?.public_key;
        self.rx_windows
            .window_for_judging(&key, now_ms)
            .ok()
            .flatten()
    }

    #[cfg(feature = "software-crypto")]
    /// Register an ephemeral software identity linked to `parent`: the key
    /// of a forward-secret session with `peer`. [Sender
    /// admission](Self::set_sender_admission) judges the frames the peer's
    /// session key sends by its long-term key, and any other sender's by
    /// its own.
    pub fn register_ephemeral(
        &mut self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
        peer: PfsSessionPeer,
    ) -> Result<LocalIdentityId, CapacityError> {
        let id = self.insert_identity(LocalIdentity::Ephemeral(identity), Some(parent))?;
        if let Some(slot) = self.identity_mut(id) {
            slot.pfs_peer = Some(peer);
        }
        Ok(id)
    }

    #[cfg(feature = "software-crypto")]
    /// Register a contact-exchange session key linked to `parent`: an
    /// ephemeral identity that answers for nothing but Meet (UEP-0022).
    /// Any other payload addressed to it, MAC commands included, is dropped
    /// with accounting once the MAC ack it requests is sent, and a frame
    /// its counter window refuses is dropped unanswered.
    pub fn register_meet_identity(
        &mut self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
    ) -> Result<LocalIdentityId, CapacityError> {
        let id = self.insert_identity(LocalIdentity::Ephemeral(identity), Some(parent))?;
        if let Some(slot) = self.identity_mut(id) {
            slot.meet_only = true;
        }
        Ok(id)
    }

    /// Whether a frame sent under `id` is still in flight: queued, or
    /// awaiting the acknowledgment it requested with retries left. An
    /// owner retiring an ephemeral identity waits for this to clear before
    /// removing it, so its last frames keep their retries and their power.
    pub fn has_frames_in_flight(&self, id: LocalIdentityId) -> bool {
        self.identity(id)
            .is_some_and(|slot| !slot.pending_acks.is_empty())
            || self
                .tx_queue
                .contains_matching(|entry| entry.identity_id == Some(id))
    }

    #[cfg(feature = "software-crypto")]
    /// Remove an ephemeral identity slot if one exists at `id`.
    ///
    /// Its sends are no longer tracked, and no event reports them: a frame
    /// still queued airs once as it stands, owned by no identity, so a
    /// parting word the owner queued last still goes, and a later identity
    /// given the slot, whose receipts start over, never hears of it. The
    /// owner finishes their tickets itself.
    pub fn remove_ephemeral(&mut self, id: LocalIdentityId) -> bool {
        if let Some(slot) = self.identities.get_mut(id.0 as usize) {
            let should_remove = slot
                .as_ref()
                .map(|identity_slot| identity_slot.identity().is_ephemeral())
                .unwrap_or(false);
            if should_remove {
                *slot = None;
                self.held_frames.retain(|held| held.local_id != id);
                for entry in self.tx_queue.iter_mut() {
                    if entry.identity_id == Some(id) {
                        entry.identity_id = None;
                        entry.receipt = None;
                        entry.frame_counter = None;
                    }
                }
                if self
                    .post_tx_listen
                    .as_ref()
                    .is_some_and(|listen| listen.identity_id == id)
                {
                    self.post_tx_listen = None;
                }
                return true;
            }
        }
        false
    }

    /// Borrow an identity slot by identifier.
    pub fn identity(
        &self,
        id: LocalIdentityId,
    ) -> Option<&IdentitySlot<P::Identity, PEERS, ACKS, FRAME>> {
        self.identities.get(id.0 as usize)?.as_ref()
    }

    /// The keys of every ephemeral identity registered: the addresses this
    /// MAC answers to besides its long-term identities'.
    pub fn ephemeral_keys(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.identities
            .iter()
            .flatten()
            .map(IdentitySlot::identity)
            .filter(|identity| identity.is_ephemeral())
            .map(|identity| *identity.public_key())
    }

    /// Recognize `address` as one of `parent`'s retired addresses: one this
    /// MAC holds no key for, but whose traffic from `peer` it still reports
    /// with [`MacEventRef::RetiredAddressHeard`](crate::MacEventRef::RetiredAddressHeard).
    ///
    /// Watching an address already watched replaces its entry. Fails when
    /// `RETIRED` addresses are already watched.
    pub fn watch_retired_address(
        &mut self,
        parent: LocalIdentityId,
        address: PublicKey,
        peer: PublicKey,
    ) -> Result<(), CapacityError> {
        let retired = RetiredAddress {
            parent,
            address,
            peer,
        };
        if let Some(entry) = self
            .retired_addresses
            .iter_mut()
            .find(|entry| entry.address == address)
        {
            *entry = retired;
            return Ok(());
        }
        self.retired_addresses
            .push(retired)
            .map_err(|_| CapacityError)
    }

    /// Stop recognizing `address`, reporting whether it was watched.
    pub fn forget_retired_address(&mut self, address: &PublicKey) -> bool {
        let before = self.retired_addresses.len();
        self.retired_addresses
            .retain(|entry| entry.address != *address);
        self.retired_addresses.len() != before
    }

    /// Every retired address watched.
    pub fn retired_addresses(&self) -> impl Iterator<Item = &RetiredAddress> + '_ {
        self.retired_addresses.iter()
    }

    /// The retired address a frame for `dst` from `source` was sent to,
    /// if any. Both ends have to match: the destination by hint, and the
    /// source by hint or full key.
    fn retired_address_for(
        &self,
        frame: &[u8],
        dst: Option<umsh_core::NodeHint>,
        source: SourceAddrRef,
    ) -> Option<RetiredAddress> {
        let dst = dst?;
        self.retired_addresses
            .iter()
            .find(|entry| {
                entry.address.hint() == dst
                    && match source {
                        SourceAddrRef::Hint(hint) => hint == entry.peer.hint(),
                        SourceAddrRef::FullKeyAt { offset } => {
                            Self::full_key_at(frame, offset) == Some(entry.peer)
                        }
                        SourceAddrRef::Encrypted { .. } | SourceAddrRef::None => false,
                    }
            })
            .copied()
    }

    /// Mutably borrow an identity slot by identifier.
    pub fn identity_mut(
        &mut self,
        id: LocalIdentityId,
    ) -> Option<&mut IdentitySlot<P::Identity, PEERS, ACKS, FRAME>> {
        self.identities.get_mut(id.0 as usize)?.as_mut()
    }

    /// Registers or refreshes a contact the application holds; see
    /// [`hold_peer`](Self::hold_peer).
    pub fn add_peer(&mut self, key: PublicKey) -> Result<PeerId, AddPeerError> {
        self.hold_peer(key, PeerHolder::Application)
    }

    /// Registers or refreshes a peer that `holder` holds. The entry is never
    /// evicted while anything holds it.
    ///
    /// When the `software-crypto` feature is enabled, the supplied public key
    /// is validated as a well-formed Ed25519 compressed point on the curve.
    /// Malformed keys are rejected with [`AddPeerError::InvalidPublicKey`]
    /// before they can pollute the peer registry.
    ///
    /// The peer's receive window becomes a registered one, keeping whatever
    /// it knew as a stranger, and its stored baseline is merged in before
    /// its first frame is judged.
    pub fn hold_peer(
        &mut self,
        key: PublicKey,
        holder: PeerHolder,
    ) -> Result<PeerId, AddPeerError> {
        #[cfg(feature = "software-crypto")]
        {
            if !umsh_crypto::is_valid_ed25519_public_key(&key) {
                return Err(AddPeerError::InvalidPublicKey);
            }
        }
        let peer_id = self.peer_registry.try_insert_or_update(key, holder)?;
        self.register_rx_window(key);
        Ok(peer_id)
    }

    /// Gives back the application's hold on a contact; see
    /// [`release_peer`](Self::release_peer). An entry nothing holds, such as
    /// a learned peer, is removed.
    pub fn remove_peer(&mut self, key: &PublicKey) -> bool {
        self.release_peer(key, PeerHolder::Application)
    }

    /// Gives back `holder`'s hold on `key`, and once nothing holds it
    /// removes the peer and every piece of per-peer transport state:
    /// pairwise crypto, per-group replay windows, pending counter resyncs,
    /// and frames held for verification. Returns whether `holder` held the
    /// peer, or for the application whether it removed an entry nobody held.
    ///
    /// The peer registry is dense, so removal moves the last entry into the
    /// freed slot; state keyed by the moved peer's old identifier is re-keyed
    /// here. The peer's receive window goes back to the stranger class, and
    /// its stored baseline is deliberately retained: if the peer is re-added
    /// later, replay protection resumes from it instead of accepting replays
    /// from before the removal.
    pub fn release_peer(&mut self, key: &PublicKey, holder: PeerHolder) -> bool {
        let Some((peer_id, _)) = self.peer_registry.lookup_by_key(key) else {
            return false;
        };
        match self.peer_registry.release(peer_id, holder) {
            HoldRelease::NotHeld => return false,
            HoldRelease::StillHeld => return true,
            HoldRelease::LastHolder => {}
        }
        self.clear_peer_slot_state(peer_id);
        self.rx_windows.unregister(key, self.clock.now_ms());
        let Some(removal) = self.peer_registry.remove(peer_id) else {
            return false;
        };
        if let Some((old_id, new_id)) = removal.moved {
            self.rekey_peer_slot_state(old_id, new_id);
        }
        true
    }

    /// Adds or updates a group and derives its multicast keys.
    pub fn add_group(&mut self, key: GroupKey) -> Result<(), CapacityError> {
        let derived = self.crypto.derive_group_keys(&key);
        self.groups.try_add(key, derived)
    }

    /// Removes a previously added group by its exact key. Returns whether
    /// a group was removed.
    pub fn remove_group(&mut self, key: &GroupKey) -> bool {
        self.groups.remove_by_key(key)
    }

    /// Adds or updates a public group using the coordinator's group-key derivation.
    ///
    /// The name is canonicalized (ASCII lowercase fold) before derivation, so
    /// `Public` and `public` register the same group.
    pub fn add_public_group(&mut self, name: &str) -> Result<(), crate::AddGroupError> {
        let key = self
            .crypto
            .derive_public_group_key(name)
            .map_err(crate::AddGroupError::InvalidName)?;
        self.add_group(key)?;
        Ok(())
    }

    /// Return the number of occupied identity slots.
    pub fn identity_count(&self) -> usize {
        self.identities.iter().filter(|slot| slot.is_some()).count()
    }

    /// Installs pairwise transport keys for one local identity and remote peer.
    ///
    /// # Safety (logical)
    /// Installing wrong keys will silently corrupt the session. This method
    /// is crate-internal; external callers should use the `unsafe-advanced`
    /// feature or go through the node-layer PFS session manager.
    #[cfg(any(feature = "unsafe-advanced", test))]
    pub(crate) fn install_pairwise_keys(
        &mut self,
        identity_id: LocalIdentityId,
        peer_id: PeerId,
        pairwise_keys: PairwiseKeys,
    ) -> Result<Option<crate::peers::PeerCryptoState>, SendError> {
        let slot = self
            .identity_mut(identity_id)
            .ok_or(SendError::IdentityMissing)?;
        slot.peer_crypto_mut()
            .insert(peer_id, crate::peers::PeerCryptoState { pairwise_keys })
            .map_err(|_| SendError::QueueFull)
    }

    /// Installs pairwise transport keys for one local identity and remote peer.
    ///
    /// # Safety (logical)
    /// Installing wrong keys will silently corrupt the session. This method
    /// is deliberately gated behind the `unsafe-advanced` feature. Prefer
    /// going through the node-layer PFS session manager instead.
    #[cfg(feature = "unsafe-advanced")]
    pub fn install_pairwise_keys_advanced(
        &mut self,
        identity_id: LocalIdentityId,
        peer_id: PeerId,
        pairwise_keys: PairwiseKeys,
    ) -> Result<Option<crate::peers::PeerCryptoState>, SendError> {
        self.install_pairwise_keys(identity_id, peer_id, pairwise_keys)
    }

    /// Enqueues a broadcast frame for transmission.
    ///
    /// Note: the `encrypted`, `ack_requested`, and `salt` flags on `options`
    /// are silently forced to `false` because broadcasts cannot carry any of
    /// them on the wire.
    ///
    /// TODO: this sanitization is silent—a caller that explicitly set
    /// `ack_requested = true` for a broadcast will get a successful
    /// `SendReceipt` and never learn the flag was dropped. Surface this as a
    /// debug-level event (or split `SendOptions` into kind-specific
    /// builders) so the loss is observable.
    pub fn queue_broadcast(
        &mut self,
        from: LocalIdentityId,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, SendError> {
        if options.signed {
            return Err(SendError::SigningUnsupported);
        }
        let destination = SendDestination::Broadcast;
        let prepared = self.prepare_send(from, destination, payload, options)?;
        self.finish_send(from, destination, payload, &prepared, None)
    }

    /// Enqueue a broadcast frame for transmission, signed by `from` when
    /// `options` asks for a signature.
    ///
    /// Hands back the shared signing path's future rather than awaiting it,
    /// as [`Mac::send_multicast`] does: an `async fn` would add a state
    /// machine.
    pub fn send_broadcast(
        &mut self,
        from: LocalIdentityId,
        payload: &[u8],
        options: &SendOptions,
    ) -> impl Future<Output = Result<SendReceipt, SendError>> {
        self.send_signable(from, SendDestination::Broadcast, payload, options)
    }

    /// Enqueues a multicast frame using the configured group keys.
    ///
    /// Multicast has no unicast receiver to ack, so an `ack_requested` flag
    /// carried over from shared `SendOptions` is silently ignored.
    /// TODO: surface this drop as a debug-level event (see the matching TODO
    /// on `queue_broadcast`) so callers can detect when their requested flags
    /// were not applied.
    pub fn queue_multicast(
        &mut self,
        from: LocalIdentityId,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, SendError> {
        if options.signed {
            return Err(SendError::SigningUnsupported);
        }
        let destination = SendDestination::Multicast(group);
        let prepared = self.prepare_send(from, destination, payload, options)?;
        self.finish_send(from, destination, payload, &prepared, None)
    }

    /// Enqueue a multicast frame for transmission, signed by `from` when
    /// `options` asks for a signature.
    pub fn send_multicast(
        &mut self,
        from: LocalIdentityId,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> impl Future<Output = Result<SendReceipt, SendError>> {
        self.send_signable(from, SendDestination::Multicast(group), payload, options)
    }

    /// Send a broadcast or multicast, signing it first when `options` asks.
    async fn send_signable(
        &mut self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, SendError> {
        let prepared = self.prepare_send(from, destination, payload, options)?;
        let signature = if prepared.shape.signed {
            let len = self.write_signature_input(from, destination, payload, &prepared)?;
            Some(self.sign_with_identity(from, len).await?)
        } else {
            None
        };
        self.finish_send(from, destination, payload, &prepared, signature.as_ref())
    }

    /// Choose a broadcast or multicast's shape and take its receipt, frame
    /// counter and salt.
    fn prepare_send(
        &mut self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<PreparedSend, SendError> {
        // Sanitize before policy classification so a reused `SendOptions`
        // (whose default `encrypted = true`) is not refused as a
        // `PolicyViolation` in `LicensedOnly` mode for a broadcast that goes
        // out unencrypted anyway.
        let options = &Self::sanitized_send_options(destination, options);
        self.enforce_send_policy(destination.group(), options, false)?;
        let source_key = *self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .identity()
            .public_key();
        let chain = self.resolve_send_shapes(destination, options)?;
        let shape = self.choose_send_shape(
            destination,
            &source_key,
            &chain,
            payload,
            options.flood_hops,
        )?;
        let receipt = self
            .identity_mut(from)
            .ok_or(SendError::IdentityMissing)?
            .next_receipt();
        // An unsigned broadcast carries no counter. A signed one draws from
        // the same sequence as every secured frame.
        let frame_counter = if matches!(destination, SendDestination::Broadcast) && !shape.signed {
            0
        } else {
            self.identity_and_advance(from)?.1
        };
        let salt = self.take_salt(options);
        Ok(PreparedSend {
            shape,
            receipt,
            frame_counter,
            salt,
            not_before_ms: self.tx_not_before_ms(options),
            power_dbm: options.power_dbm,
        })
    }

    /// Build a prepared send's frame into `buf`.
    fn build_prepared<'b>(
        &self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        payload: &[u8],
        prepared: &PreparedSend,
        buf: &'b mut [u8],
    ) -> Result<ShapedFrame<'b>, SendError> {
        let source_key = *self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .identity()
            .public_key();
        let group_hint = match destination.group() {
            Some(key) => Some(
                self.groups
                    .lookup_by_key(key)
                    .ok_or(SendError::GroupMissing)?
                    .derived
                    .group_hint,
            ),
            None => None,
        };
        Ok(build_shaped(
            destination.target(group_hint),
            &source_key,
            &prepared.shape,
            prepared.frame_counter,
            prepared.salt,
            payload,
            buf,
        )?)
    }

    /// Assemble a prepared send's signature input into `sig_input`, returning
    /// its length.
    fn write_signature_input(
        &mut self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        payload: &[u8],
        prepared: &PreparedSend,
    ) -> Result<usize, SendError> {
        let group_id = match destination.group() {
            Some(key) => Some(
                self.groups
                    .lookup_by_key(key)
                    .ok_or(SendError::GroupMissing)?
                    .derived
                    .group_id,
            ),
            None => None,
        };
        let mut buf = [0u8; FRAME];
        let frame = self.build_prepared(from, destination, payload, prepared, &mut buf)?;
        let bytes = match &frame {
            ShapedFrame::Plain(frame) => *frame,
            ShapedFrame::Secured(packet) => packet.as_bytes(),
        };
        let header = PacketHeader::parse(bytes)?;
        umsh_core::signature_input(&header, bytes, None, group_id.as_ref(), &mut self.sig_input)
            .map_err(|_| SendError::Build(BuildError::InvalidPacket))
    }

    /// Sign the first `len` bytes of `sig_input` with `from`.
    async fn sign_with_identity(
        &self,
        from: LocalIdentityId,
        len: usize,
    ) -> Result<[u8; 64], SendError> {
        let message = &self.sig_input[..len];
        match self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .identity()
        {
            LocalIdentity::LongTerm(identity) => identity
                .sign(message)
                .await
                .map_err(|_| SendError::SigningFailed),
            #[cfg(feature = "software-crypto")]
            LocalIdentity::Ephemeral(identity) => identity
                .sign(message)
                .await
                .map_err(|_| SendError::SigningFailed),
        }
    }

    /// Build a prepared send's frame, write its signature, seal it if it is
    /// secured, and queue it.
    ///
    /// The frame is built again rather than held across the identity's
    /// signature: the shape, counter and salt fix every byte of it.
    fn finish_send(
        &mut self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        payload: &[u8],
        prepared: &PreparedSend,
        signature: Option<&[u8; 64]>,
    ) -> Result<SendReceipt, SendError> {
        let mut buf = [0u8; FRAME];
        match self.build_prepared(from, destination, payload, prepared, &mut buf)? {
            ShapedFrame::Plain(frame) => {
                let len = frame.len();
                if let Some(signature) = signature {
                    let range = PacketHeader::parse(&buf[..len])?
                        .signature()
                        .ok_or(SendError::Build(BuildError::InvalidPacket))?
                        .range
                        .clone();
                    buf[range].copy_from_slice(signature);
                }
                QueuedTx::try_new_with_state(
                    TxPriority::Application,
                    &buf[..len],
                    Some(prepared.receipt),
                    Some(from),
                    0,
                    prepared.not_before_ms,
                    0,
                    0,
                )
                .and_then(|entry| {
                    self.tx_queue
                        .enqueue_entry(entry.with_power_dbm(prepared.power_dbm))
                })
                .map_err(|_| SendError::QueueFull)?;
            }
            ShapedFrame::Secured(mut packet) => {
                if let Some(signature) = signature {
                    packet
                        .signature_slot_mut()
                        .ok_or(SendError::Build(BuildError::InvalidPacket))?
                        .copy_from_slice(signature);
                }
                let group = destination.group().ok_or(SendError::GroupMissing)?;
                let derived = &self
                    .groups
                    .lookup_by_key(group)
                    .ok_or(SendError::GroupMissing)?
                    .derived;
                let keys = PairwiseKeys {
                    k_enc: derived.k_enc,
                    k_mic: derived.k_mic,
                };
                self.crypto.seal_packet(&mut packet, &keys)?;
                self.enqueue_packet(
                    packet,
                    Some(prepared.receipt),
                    Some(from),
                    prepared.not_before_ms,
                    prepared.power_dbm,
                )?;
            }
        }
        Ok(prepared.receipt)
    }

    /// Enqueue an ACK carrying `ack_trailer` as given, using the cached
    /// route plus whatever flood slack the route's far end earns (see
    /// [`established_route_slack`]). Its tag must cover the operator
    /// callsign the ack carries when one is configured.
    pub fn queue_mac_ack_for_peer(
        &mut self,
        from: LocalIdentityId,
        peer_id: PeerId,
        ack_trailer: [u8; 8],
        trace_route: bool,
    ) -> Result<(), SendError> {
        let route = self.ack_route(peer_id, trace_route, None, false);
        let requires_forwarding = route.requires_forwarding;
        let mut buf = [0u8; FRAME];
        let frame = self.build_mac_ack(&mut buf, AckTrailer::Verbatim(ack_trailer), &route, 0)?;
        self.enqueue_reply(from, peer_id, frame, requires_forwarding, None)
    }

    /// The route of an acknowledgment of a frame from `peer_id`: along the
    /// cached route plus whatever flood slack the route's far end earns,
    /// or `unknown_route_budget` when the frame consumed a source route
    /// without a usable trace and the cached route cannot bound the way
    /// back. `retransmission`: the frame acknowledged is a copy of one
    /// already acknowledged, so the earlier ack did not arrive.
    fn ack_route<'a>(
        &'a self,
        peer_id: PeerId,
        trace_route: bool,
        unknown_route_budget: Option<u8>,
        retransmission: bool,
    ) -> AckRoute<'a> {
        let slack = self.route_slack(
            Some(peer_id),
            if retransmission {
                RouteTraffic::Reack
            } else {
                RouteTraffic::Ack
            },
        );
        let cached = self
            .peer_registry
            .get(peer_id)
            .and_then(|peer| peer.route.as_ref());
        // A held route's own allowance past its end can widen an ack's reach,
        // never narrow it below the usual slack.
        let held_slack = self
            .peer_registry
            .route_hold(peer_id, self.clock.now_ms())
            .map(|hold| hold.flood_hops)
            .filter(|&hops| hops > slack);
        let (source_route, flood_hops, requires_forwarding) = match cached {
            Some(CachedRoute::Source(route)) if !route.is_empty() => {
                (Some(route.as_slice()), held_slack.unwrap_or(slack), true)
            }
            Some(CachedRoute::Direct | CachedRoute::Source(_)) if held_slack.is_some() => {
                (None, held_slack.unwrap(), true)
            }
            Some(CachedRoute::Flood { flood_hops, .. }) if *flood_hops > 0 => {
                (None, flood_hops.saturating_add(slack), true)
            }
            // A cached direct observation cannot bound the return distance of
            // a consumed source route whose trace is missing or malformed.
            _ if unknown_route_budget.is_some() => (None, unknown_route_budget.unwrap(), true),
            _ => (None, slack, false),
        };
        // Zero is no field at all, as on any send: an ack no repeater may
        // carry, and one whose trace would only arrive empty.
        let flood_hops = flood_hops.min(MAX_FLOOD_HOPS);
        let trace = trace_route
            && Self::frame_is_repeatable((flood_hops > 0).then_some(flood_hops), source_route);
        AckRoute {
            source_route,
            flood_hops,
            trace,
            requires_forwarding,
        }
    }

    /// The route of the acknowledgment of a received frame, which `options`
    /// were read from.
    ///
    /// The re-ack of a Route Retry whose earlier ack was lost
    /// ([`AckOccasion::LostReply`]) is a scoped flood with a trace
    /// (UEP-0016 § Re-acknowledging a Route Retry). The route the lost ack
    /// followed may be what failed, so no cached route is consulted, held
    /// or not. The flood reaches as far as the retry came
    /// ([`reack_flood_hops`]), and its trace gives the sender a path back
    /// here.
    ///
    /// Any other ack goes along the cached route, tracing when the frame
    /// had to flood here or carried a trace of its own.
    fn received_ack_route<'a>(
        &'a self,
        peer_id: PeerId,
        frame: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        occasion: AckOccasion,
    ) -> AckRoute<'a> {
        if occasion == AckOccasion::LostReply {
            return AckRoute {
                source_route: None,
                flood_hops: reack_flood_hops(frame, header, options),
                trace: true,
                requires_forwarding: true,
            };
        }
        // An ack is a response like any other: it traces when the packet it
        // answers had to flood to get here, and may mirror a trace that
        // packet carried.
        let flooded = header.flood_hops.is_some_and(|hops| hops.accumulated() > 0);
        let usable_trace = options
            .trace(frame)
            .and_then(|trace| self.source_route_from_trace(&trace))
            .is_some();
        // Nothing measured the way back, so it earns the slack an unmeasured
        // route does.
        let unknown_budget = (options.source_route.is_some() && !usable_trace).then(|| {
            header
                .flood_hops
                .map_or(0, |hops| hops.accumulated())
                .saturating_add(established_route_slack(RouteEvidence::default()))
                .max(UNKNOWN_DISTANCE_ACK_FLOOD_HOPS)
        });
        self.ack_route(
            peer_id,
            options.trace.is_some() || flooded,
            unknown_budget,
            occasion == AckOccasion::Repeat,
        )
    }

    /// A MAC ack frame along `route`. A zero `route_retry` is no Route
    /// Retry option: an ack of a Route Retry carries the retry's count, so
    /// that repeaters that carried an earlier ack of the packet carry this
    /// one too.
    ///
    /// Every ack is this node's own, so it carries the operator callsign
    /// when one is configured ([`Self::ack_callsign`]). That is its only
    /// static option, and the [ack tag] covers it: a sealed ack's tag is
    /// computed over it here, and a verbatim trailer's must already cover
    /// it.
    ///
    /// An ack carries no Region option (UEP-0016 § Routing
    /// Acknowledgments): the first repeater to flood it inserts its own
    /// default region.
    ///
    /// [ack tag]: https://darconeous.github.io/umsh/docs/protocol/security.html#ack-tag-construction
    fn build_mac_ack<'a>(
        &self,
        buf: &'a mut [u8; FRAME],
        ack_trailer: AckTrailer<'_>,
        route: &AckRoute<'_>,
        route_retry: u8,
    ) -> Result<&'a [u8], SendError> {
        let (placeholder, seal) = match ack_trailer {
            AckTrailer::Sealed { v, keys } => {
                let mut placeholder = [0u8; 8];
                placeholder[..4].copy_from_slice(&v[..4]);
                (placeholder, Some((v, keys)))
            }
            AckTrailer::Verbatim(trailer) => (trailer, None),
        };
        let callsign = self.ack_callsign()?;
        let mut builder = PacketBuilder::new(buf).mac_ack(placeholder);
        if route.flood_hops > 0 {
            builder = builder.flood_hops(route.flood_hops);
        }
        if let Some(hints) = route.source_route {
            builder = builder.source_route(hints);
        }
        if let Some(callsign) = callsign {
            builder = builder.option(OptionNumber::OperatorCallsign, callsign.as_trimmed_slice());
        }
        if route_retry != 0 {
            builder = builder.option(
                OptionNumber::RouteRetry,
                umsh_core::route_retry_value(route_retry),
            );
        }
        if route.trace {
            builder = builder.trace();
        }
        let len = builder.build()?.len();
        if let Some((v, keys)) = seal {
            self.crypto.seal_mac_ack(keys, &v, &mut buf[..len])?;
        }
        Ok(&buf[..len])
    }

    /// Queue a built reply to a reception—a MAC ack, or a Route Report
    /// standing in for one—at its identity's power, tracking it for repeat
    /// confirmation when `requires_forwarding`. `answering` is the
    /// deadline of the reception it acknowledges, when that earned an
    /// immediate reply ([`Self::reply_deadline`]).
    ///
    /// A MAC ack is retransmitted up to [`MAX_ACK_FORWARD_RETRIES`] times
    /// while no repeater is heard carrying it; a report only once (UEP-0016
    /// § Answering a Request). A report is sealed with one of its
    /// identity's counters, so it is queued under its identity, which holds
    /// it back until a reservation covers that counter.
    fn enqueue_reply(
        &mut self,
        from: LocalIdentityId,
        peer_id: PeerId,
        frame: &[u8],
        requires_forwarding: bool,
        answering: Option<u64>,
    ) -> Result<(), SendError> {
        if frame.len() > self.radio.max_frame_size() {
            return Err(SendError::Build(BuildError::BufferTooSmall));
        }
        let mac_ack = Self::frame_is_mac_ack(frame);
        let tracked_receipt = if requires_forwarding {
            self.prepare_repeat_confirmed_ack(
                from,
                peer_id,
                frame,
                if mac_ack { MAX_ACK_FORWARD_RETRIES } else { 1 },
            )
        } else {
            None
        };
        let identity_id = if mac_ack {
            tracked_receipt.map(|_| from)
        } else {
            Some(from)
        };
        // An ack goes out at the power its identity sends at.
        let power_dbm = self.identity(from).and_then(IdentitySlot::tx_power_dbm);
        if QueuedTx::try_new(
            TxPriority::ImmediateAck,
            frame,
            tracked_receipt,
            identity_id,
            0,
        )
        .and_then(|entry| self.enqueue_immediate_reply(entry.with_power_dbm(power_dbm), answering))
        .is_err()
        {
            MacCounters::bump(&mut self.counters.ack_enqueue_failed);
            if let Some(receipt) = tracked_receipt {
                let _ = self
                    .identity_mut(from)
                    .and_then(|slot| slot.remove_pending_ack(&receipt));
            }
            return Err(SendError::QueueFull);
        }
        Ok(())
    }

    /// Queue `entry`, which replies to a reception, at the priority it
    /// carries ([`TxPriority::ImmediateAck`] for an acknowledgment).
    ///
    /// `answering` is the deadline of the reception it answers, from
    /// [`Self::reply_deadline`]. With one, the reply takes the immediate
    /// slot: it goes without sensing the channel if it begins by then
    /// (UEP-0012 § Immediate Acknowledgment). A reply other than a MAC ack
    /// takes it only within [`Self::long_immediate_allowed`]. Anything
    /// else, and the reply a later one displaces from the slot, senses the
    /// channel like any frame.
    pub(crate) fn enqueue_immediate_reply(
        &mut self,
        entry: crate::QueuedTx<FRAME>,
        answering: Option<u64>,
    ) -> Result<u32, crate::CapacityError> {
        let long = !Self::frame_is_mac_ack(entry.frame.as_slice());
        let sequence = self.tx_queue.enqueue_entry(entry)?;
        if let Some(deadline_ms) = answering
            && (!long || self.long_immediate_allowed())
        {
            self.immediate_slot = Some(ImmediateSlot {
                sequence,
                deadline_ms,
                long,
            });
        }
        Ok(sequence)
    }

    /// The latest an immediate reply to the reception `rx` may begin, on
    /// the radio's clock, or `None` when it earns none: only a frame heard
    /// off the air just now does, since the channel was clear as it ended,
    /// and only when the radio says when it ended. A frame from a bearer,
    /// or one replayed from a device's queue, is answered after sensing.
    pub(crate) fn reply_deadline(&self, rx: &RxInfo) -> Option<u64> {
        let rx_end_ms = rx.rx_end_ms?;
        (rx.origin.is_measured() && rx.buffered.is_none())
            .then(|| rx_end_ms.saturating_add(u64::from(self.radio.ack_timing().deadline_ms)))
    }

    /// Whether an immediate reply other than a MAC ack may go now: the
    /// radio sends a long enough preamble, and none has gone in the last
    /// `10 × T_frame`.
    pub(crate) fn long_immediate_allowed(&self) -> bool {
        let interval_ms =
            LONG_IMMEDIATE_INTERVAL_T_FRAMES.saturating_mul(u64::from(self.radio.t_frame_ms()));
        self.radio.ack_timing().long_preamble
            && self
                .last_long_immediate_ms
                .is_none_or(|last| self.clock.now_ms() >= last.saturating_add(interval_ms))
    }

    fn frame_is_mac_ack(frame: &[u8]) -> bool {
        frame
            .first()
            .is_some_and(|&fcf| umsh_core::Fcf(fcf).packet_type() == PacketType::MacAck)
    }

    /// Track a routed reply to a reception so silence—no repeat
    /// overheard—retries it, up to `max_retries` times.
    ///
    /// Returns `None`, leaving the reply fire-and-forget, whenever tracking
    /// cannot help or cannot be afforded: an unknown peer, a full pending
    /// table (an ack is not worth displacing a send anyone is waiting on),
    /// or an identical ack already in flight—re-arming a second ladder
    /// for the same trailer would just double the retransmissions.
    fn prepare_repeat_confirmed_ack(
        &mut self,
        from: LocalIdentityId,
        peer_id: PeerId,
        frame: &[u8],
        max_retries: u8,
    ) -> Option<SendReceipt> {
        let peer = self.peer_registry.get(peer_id)?.public_key;
        let confirm_key = Self::confirmation_key(frame);
        let resend = ResendRecord::try_new(frame, None).ok()?;
        let slot = self.identity_mut(from)?;
        if confirm_key.is_some()
            && slot.pending_acks().any(|(_, pending)| {
                Self::confirmation_key(pending.resend.frame.as_slice()) == confirm_key
            })
        {
            return None;
        }
        let receipt = slot.next_receipt();
        let pending = PendingAck::repeat_only(peer, resend).with_max_retries(max_retries);
        slot.try_insert_pending_ack(receipt, pending).ok()?;
        Some(receipt)
    }

    /// Enqueues an immediate direct MAC ACK frame carrying `ack_trailer` as
    /// given. Its tag must cover the operator callsign the ack carries
    /// when one is configured.
    pub fn queue_mac_ack(&mut self, ack_trailer: [u8; 8]) -> Result<(), SendError> {
        let mut buf = [0u8; FRAME];
        let frame = self.build_mac_ack(
            &mut buf,
            AckTrailer::Verbatim(ack_trailer),
            &AckRoute::DIRECT,
            0,
        )?;
        if frame.len() > self.radio.max_frame_size() {
            return Err(SendError::Build(BuildError::BufferTooSmall));
        }
        self.tx_queue
            .enqueue(TxPriority::ImmediateAck, frame, None, None)
            .map_err(|_| SendError::QueueFull)?;
        Ok(())
    }

    /// Undo [`Self::prepare_pending_ack`] for a send that failed before its
    /// frame was queued.
    fn forget_pending_ack(&mut self, from: LocalIdentityId, receipt: Option<SendReceipt>) {
        if let Some(receipt) = receipt {
            let _ = self
                .identity_mut(from)
                .and_then(|slot| slot.remove_pending_ack(&receipt));
        }
    }

    /// Enqueues a unicast frame and optional pending-ACK state.
    pub fn queue_unicast(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        self.queue_secured_unicast(from, peer, None, payload, options)
    }

    /// Enqueues a group-unicast frame and optional pending-ACK state.
    pub fn queue_group_unicast(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        self.queue_secured_unicast(from, peer, Some(group), payload, options)
    }

    /// The one body behind [`Self::queue_unicast`] and
    /// [`Self::queue_group_unicast`]: a unicast to `peer`, or a group
    /// unicast through `group`, and its optional pending-ACK state.
    fn queue_secured_unicast(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        group: Option<&GroupKey>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        if options.signed {
            return Err(SendError::SigningUnsupported);
        }
        self.enforce_send_policy(group, options, group.is_some())?;
        let group = match group {
            Some(group) => Some((
                group,
                self.groups
                    .lookup_by_key(group)
                    .ok_or(SendError::GroupMissing)?
                    .derived
                    .clone(),
            )),
            None => None,
        };
        let (peer_id, _) = self
            .peer_registry
            .lookup_by_key(peer)
            .ok_or(SendError::PeerMissing)?;
        let pairwise_keys = self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .peer_crypto()
            .get(&peer_id)
            .ok_or(SendError::PairwiseKeysMissing)?
            .pairwise_keys
            .clone();
        let (keys, destination) = match &group {
            Some((group, group_keys)) => (
                self.crypto
                    .derive_group_unicast_keys(&pairwise_keys, group_keys),
                SendDestination::GroupUnicast { peer, group },
            ),
            None => (pairwise_keys, SendDestination::Unicast(peer)),
        };
        let source_key = *self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .identity()
            .public_key();
        let chain = self.resolve_send_shapes(destination, options)?;
        let shape = self.choose_send_shape(
            destination,
            &source_key,
            &chain,
            payload,
            options.flood_hops,
        )?;

        if options.ack_requested {
            self.ensure_acked_room(from, peer)?;
        }
        let (source_key, frame_counter) = self.identity_and_advance(from)?;
        let salt = self.take_salt(options);
        let mut buf = [0u8; FRAME];
        let target = match &group {
            Some((_, group_keys)) => SendTarget::GroupUnicast {
                group: group_keys.group_hint,
                dst: peer.hint(),
            },
            None => SendTarget::Unicast(peer.hint()),
        };
        let ShapedFrame::Secured(mut packet) = build_shaped(
            target,
            &source_key,
            &shape,
            frame_counter,
            salt,
            payload,
            &mut buf,
        )?
        else {
            unreachable!("a unicast is built for sealing");
        };

        let receipt = if options.ack_requested {
            Some(self.prepare_pending_ack(
                from,
                *peer,
                &packet,
                &keys,
                options,
                shape.provisional,
            )?)
        } else {
            None
        };

        // From here the pending entry exists; every failure must take it
        // back out, or it would sit `Queued` with no frame behind it.
        let sealed = match &group {
            Some((_, group_keys)) => self
                .crypto
                .seal_group_unicast_packet(&mut packet, &keys, group_keys)
                .map(drop)
                .map_err(SendError::Crypto),
            None => self
                .crypto
                .seal_packet(&mut packet, &keys)
                .map(drop)
                .map_err(SendError::from),
        }
        .and_then(|()| match receipt {
            Some(receipt) => self.refresh_pending_resend(
                from,
                receipt,
                packet.as_bytes(),
                shape.source_route.as_ref().map(|route| route.as_slice()),
                options.flood_hops,
            ),
            None => Ok(()),
        });
        if let Err(err) = sealed {
            self.forget_pending_ack(from, receipt);
            return Err(err);
        }
        // A non-ACK send that rides through repeaters is tracked under an
        // internal receipt so it can retry until a repeat is heard. The caller
        // asked for no tracking and sees none.
        let tracked_receipt = match receipt {
            Some(receipt) => Some(receipt),
            None if self.send_requires_forwarding(peer_id, packet.as_bytes()) => {
                Some(self.prepare_repeat_confirmed_send(
                    from,
                    *peer,
                    packet.as_bytes(),
                    shape.source_route.as_ref(),
                    options.flood_hops,
                )?)
            }
            None if options.track_transmission => Some(
                self.identity_mut(from)
                    .ok_or(SendError::IdentityMissing)?
                    .next_receipt(),
            ),
            None => None,
        };
        let not_before_ms = self.tx_not_before_ms(options);
        if let Err(err) = self.enqueue_packet(
            packet,
            tracked_receipt,
            Some(from),
            not_before_ms,
            options.power_dbm,
        ) {
            if let Some(tracked_receipt) = tracked_receipt {
                let _ = self
                    .identity_mut(from)
                    .and_then(|slot| slot.remove_pending_ack(&tracked_receipt));
            }
            return Err(err);
        }
        if shape.trace {
            self.peer_registry.note_trace_sent(peer_id);
        }
        if let Some(ack_mic) = shape.ack_mic {
            self.retire_ack_carried_onward(from, peer, &ack_mic);
        }
        Ok(if options.track_transmission {
            tracked_receipt
        } else {
            receipt
        })
    }

    /// Enqueue a unicast frame for transmission, deriving secure peer state on first use.
    ///
    /// Hands back the shared path's future rather than awaiting it: an
    /// `async fn` would add a state machine.
    pub fn send_unicast(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> impl Future<Output = Result<Option<SendReceipt>, SendError>> {
        self.send_secured_unicast(from, peer, None, payload, options)
    }

    /// Enqueue a group-unicast frame for transmission, deriving secure peer state on first use.
    ///
    /// Hands back the shared path's future, as [`Mac::send_unicast`] does.
    pub fn send_group_unicast(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> impl Future<Output = Result<Option<SendReceipt>, SendError>> {
        self.send_secured_unicast(from, peer, Some(group), payload, options)
    }

    /// Send a unicast, or a group unicast through `group`, deriving secure
    /// peer state on first use.
    pub(crate) async fn send_secured_unicast(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        group: Option<&GroupKey>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        let (peer_id, _) = self
            .peer_registry
            .lookup_by_key(peer)
            .ok_or(SendError::PeerMissing)?;
        let _ = self.ensure_peer_crypto(from, peer_id).await?;
        self.queue_secured_unicast(from, peer, group, payload, options)
    }

    /// Ask `peer` for a Route Report (UEP-0016 § Requesting a Report): a
    /// Route Report Request, sent as a unicast, or as a group unicast
    /// through `group`, along whatever route `options` and the MAC choose.
    ///
    /// The request always asks for an acknowledgment and a trace, which
    /// are what the report echoes. The report comes back in its place,
    /// on the [`AckReceived`](crate::MacEventRef::AckReceived) event that
    /// completes the send; a peer that does not report answers with a
    /// bare acknowledgment, and the event carries no report.
    #[cfg(feature = "route-report-requester")]
    pub async fn send_route_report_request(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        group: Option<&GroupKey>,
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        let payload = [
            PayloadType::MacCommand as u8,
            umsh_core::route_report::ROUTE_REPORT_REQUEST_ID,
        ];
        let options = options.clone().with_ack_requested(true).with_trace();
        self.send_secured_unicast(from, peer, group, &payload, &options)
            .await
    }

    /// Send a response over the carriage its request arrived on.
    ///
    /// The one place the MAC decides how an answer travels, so that answering
    /// never widens the audience the question had. Its options come from
    /// [`Self::response_options`].
    async fn send_response(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        carriage: ReplyCarriage<'_>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        let group = match carriage {
            ReplyCarriage::Unicast => None,
            ReplyCarriage::GroupUnicast(group) => Some(group),
        };
        self.send_secured_unicast(from, peer, group, payload, options)
            .await
    }

    /// Transmit the next eligible queued frame, if any.
    ///
    /// Eligible means ready: the best entry whose `not_before_ms` has elapsed is
    /// sent, and an entry still waiting out a contention delay or CAD backoff is
    /// passed over rather than holding back the traffic behind it, except that
    /// an identity's later sends stay behind one that met a busy channel. While a
    /// post-transmit forwarding listen window is active, only immediate MAC ACK
    /// traffic is eligible, and during an acknowledgment quiet period, only this
    /// node's own acknowledgment of the packet that started it is. Forwarded sends arm a new listen window after the radio transmit
    /// completes. Non-immediate traffic honors queued CAD backoff state and gives
    /// up after the configured maximum number of CAD attempts.
    ///
    /// Cancel-safe: the frame stays queued until the radio has answered, so a
    /// caller that drops this future mid-transmit (losing a `select!`, say)
    /// leaves it where it was—same place in line, same retry and duplicate
    /// bookkeeping—and the next call sends it. If the radio had already put
    /// it on the air, the second copy is the same sealed bytes, which every
    /// receiver discards as a duplicate.
    pub async fn transmit_next(
        &mut self,
        on_event: &mut dyn FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<Option<SendReceipt>, MacError<<P::Radio as Radio>::Error>> {
        self.expire_post_tx_listen_if_needed();
        let now_ms = self.clock.now_ms();
        self.retire_unconfirmed_forwards(now_ms);
        // A frame that aired on an unreserved counter would be sent again
        // under the same counter after a power loss, and every peer that
        // heard the first would refuse the second as a replay. So the
        // reservation a send scheduled is committed before its frame goes
        // out—only reservations already scheduled are written, and with
        // none due this touches no storage. Only the frames that may go now
        // are looked at.
        if self.tx_queue.contains_matching(|entry| {
            self.may_air(entry, now_ms) && !Self::counter_reserved_for(&self.identities, entry)
        }) {
            let _ = self.service_counter_persistence().await;
            self.hold_unreserved(now_ms, on_event);
        }
        let Some(queued) = self
            .tx_queue
            .peek_matching(|entry| self.may_air(entry, now_ms))
        else {
            return Ok(None);
        };

        let sequence = queued.sequence;
        let receipt = queued.receipt;
        let identity_id = queued.identity_id;

        // A retransmission exists only to serve a send still waiting on an
        // outcome, and that send may have reached one while the frame sat in
        // the queue—acknowledged, confirmed by an overheard repeat, timed
        // out, or cancelled. All of those drop the pending entry, so its
        // absence is what makes the frame unwanted. Only retries are judged
        // this way: a first transmission carries a receipt for reporting
        // (broadcast and multicast do so with no pending entry at all) and is
        // always sent.
        if queued.priority == TxPriority::Retry
            && let (Some(receipt), Some(identity_id)) = (receipt, identity_id)
            && self
                .identity(identity_id)
                .map(|slot| slot.pending_ack(&receipt).is_none())
                .unwrap_or(true)
        {
            let _ = self.tx_queue.take(sequence);
            return Ok(None);
        }

        let slot = self.immediate_slot.filter(|slot| slot.sequence == sequence);
        let tx_options = TxOptions {
            // The immediate reply: the channel was clear when the packet it
            // answers ended, so it goes unsensed if it can begin by its
            // deadline (UEP-0012 § Immediate Acknowledgment). Everything
            // else senses the channel.
            cad: match slot {
                Some(slot) => umsh_hal::CadPolicy::SkipUntil {
                    deadline_ms: slot.deadline_ms,
                },
                None => umsh_hal::CadPolicy::Gate,
            },
            power_dbm: queued.power_dbm.or_else(|| {
                identity_id
                    .and_then(|id| self.identity(id))
                    .and_then(IdentitySlot::tx_power_dbm)
            }),
        };
        let began_ms = self.clock.now_ms();
        let result = self
            .radio
            .transmit(queued.frame.as_slice(), tx_options)
            .await;
        // One attempt spends the slot: a reply put back after a busy channel
        // is past the moment it was for.
        if slot.is_some() {
            self.immediate_slot = None;
        }
        // Nothing else reaches the queue while `self` is borrowed for the
        // transmit, so the entry is still there.
        let Some(queued) = self.tx_queue.take(sequence) else {
            return Ok(None);
        };
        match result {
            Ok(()) => {}
            // A duty-cycle refusal is waited out like a busy channel; the
            // entry remembers it, so a frame given up says which held it
            // back.
            Err(error @ (TxError::CadTimeout | TxError::DutyLimited)) => {
                let mut queued = queued;
                if matches!(error, TxError::DutyLimited) {
                    queued.duty_limited = true;
                } else {
                    self.channel_unheard = true;
                }
                let next_attempt = queued.cad_attempts.saturating_add(1);
                if next_attempt >= MAX_CAD_ATTEMPTS {
                    self.forget_unaired_forward(&queued);
                    let reason = if queued.duty_limited {
                        crate::TxAbandonReason::DutyLimit
                    } else {
                        crate::TxAbandonReason::ChannelBusy
                    };
                    self.abandon_transmit(identity_id, receipt, queued.priority, reason, on_event);
                    return Ok(None);
                }
                // Uniform over [T_frame/40, T_frame/4] (channel-access.md
                // § Backoff Procedure): long enough that a frame already on the
                // air has a chance to finish, short enough that sixteen
                // attempts still fit inside the sender's patience.
                let t_frame_ms = self.radio.t_frame_ms();
                let backoff_lo_ms = t_frame_ms / 40;
                let backoff_hi_ms = (t_frame_ms / 4).max(backoff_lo_ms);
                let backoff_ms = u64::from(
                    backoff_lo_ms.saturating_add(
                        self.rng
                            .random_range(..(backoff_hi_ms - backoff_lo_ms).saturating_add(1)),
                    ),
                );
                // From the refusal, which can come a whole frame after the
                // attempt began.
                queued.not_before_ms = self.clock.now_ms().saturating_add(backoff_ms);
                queued.cad_attempts = next_attempt;
                self.tx_queue
                    .put_back(queued)
                    .map_err(|_| MacError::QueueFull)?;
                return Ok(None);
            }
            // The radio failed to send the frame. Retrying a fault is not
            // the busy channel's backoff, and stopping the coordinator
            // over one frame would end every other send with it, so the
            // frame is dropped the way an exhausted busy channel drops it.
            Err(TxError::Io(_)) => {
                self.forget_unaired_forward(&queued);
                self.abandon_transmit(
                    identity_id,
                    receipt,
                    queued.priority,
                    crate::TxAbandonReason::RadioFault,
                    on_event,
                );
                return Ok(None);
            }
        }
        if slot.is_some_and(|slot| slot.long) {
            self.last_long_immediate_ms = Some(began_ms);
        }
        // Counted before the event, which only locally-originated frames
        // get: a repeater's whole output would otherwise be invisible.
        MacCounters::bump(&mut self.counters.tx_frames);
        self.remember_transmitted(&queued);
        if self
            .ack_quiet_heard
            .is_some_and(|quiet| Self::acknowledges(&queued, &quiet.ack_mic))
        {
            self.ack_quiet_heard = None;
        }
        self.ack_quiet_sent = self
            .ack_quiet_after(queued.frame.as_slice())
            .or(self.ack_quiet_sent);
        if let Some(identity_id) = identity_id {
            on_event(
                identity_id,
                crate::MacEventRef::Transmitted {
                    identity_id,
                    receipt,
                    wire_bytes: queued.frame.as_slice(),
                    began_ms,
                },
            );
        }
        if let (Some(identity_id), Some(receipt)) = (identity_id, receipt) {
            self.note_transmitted_tracked(identity_id, receipt, queued.frame.as_slice());
            if Self::frame_solicits_repeat(queued.frame.as_slice()) {
                let now_ms = self.clock.now_ms();
                self.echo_watches
                    .arm(identity_id, receipt, queued.frame.as_slice(), now_ms);
            }
        }
        if queued.forward_watch.is_tracked() {
            self.rearm_tracked_forward(queued);
        }
        Ok(receipt)
    }

    /// Whether `entry` may go on the air now, as far as what was on it
    /// before goes, and what is ahead of it in line.
    ///
    /// During an acknowledgment quiet period, only the acknowledgment it is
    /// for may go, which this node has if the packet was for it. An immediate
    /// reply to a later packet loses nothing by waiting: a packet that began
    /// after the frame that started the period runs longer than the margin
    /// between `D_ack` and the acknowledgment deadline, so its own deadline
    /// comes after the period ends. During the longer wait for a forwarding
    /// confirmation, acknowledgments may go.
    fn may_air(&self, entry: &QueuedTx<FRAME>, now_ms: u64) -> bool {
        self.listen_permits(entry, now_ms)
            && !self.tx_queue.is_behind_a_busy_send(entry, now_ms)
            && [self.ack_quiet_sent, self.ack_quiet_heard]
                .into_iter()
                .flatten()
                .filter(|quiet| now_ms < quiet.until_ms)
                .all(|quiet| Self::acknowledges(entry, &quiet.ack_mic))
    }

    /// Whether `entry` is this node's acknowledgment of the packet `ack_mic`
    /// names: a MAC ack, or a packet carrying an Ack MIC option.
    fn acknowledges(entry: &QueuedTx<FRAME>, ack_mic: &[u8; 4]) -> bool {
        entry.priority == TxPriority::ImmediateAck
            && acknowledged_mic(entry.frame.as_slice()) == Some(*ack_mic)
    }

    /// Whether `entry` is ready and the post-transmit listen window, if one
    /// is open, lets it go.
    fn listen_permits(&self, entry: &QueuedTx<FRAME>, now_ms: u64) -> bool {
        entry.is_ready(now_ms)
            && (self.post_tx_listen.is_none() || entry.priority == TxPriority::ImmediateAck)
    }

    /// When the next acknowledgment quiet period to end does so, during one.
    /// What the other still holds back waits on for that.
    pub(crate) fn ack_quiet_until(&self, now_ms: u64) -> Option<u64> {
        [self.ack_quiet_sent, self.ack_quiet_heard]
            .into_iter()
            .flatten()
            .map(|quiet| quiet.until_ms)
            .filter(|&until_ms| now_ms < until_ms)
            .min()
    }

    /// The quiet period that `frame`, which has just left the air, starts,
    /// if it starts one.
    fn ack_quiet_after(&self, frame: &[u8]) -> Option<AckQuiet> {
        Some(AckQuiet {
            ack_mic: ack_quiet_mic(frame)?,
            until_ms: self
                .clock
                .now_ms()
                .saturating_add(self.ack_guard_delay_ms()),
        })
    }

    /// Mark a frame that just aired as one this repeater has carried, so a
    /// neighbor's repeat of it is not repeated again.
    ///
    /// A forward's key was recorded when it was queued. Every other frame
    /// this radio sends is this node's own, and for one sent by hint this
    /// is the only way to know it again: a hint can be another node's too
    /// ([`Mac::is_locally_originated`]).
    fn remember_transmitted(&mut self, queued: &crate::QueuedTx<FRAME>) {
        if queued.priority.is_forward() {
            // An adaptive forwarder carried a flood for the node that
            // originated it, because nobody else was heard doing so. That
            // neighbor needs the traffic coming back as well, which reaches
            // this node as several repeaters' copies, any one of which
            // would end a forward in standby. Only this renews the hold:
            // what the node forwards for the rest of the mesh says nothing
            // about the neighbor.
            if queued.adaptive == AdaptiveFlood::FirstHop {
                self.adaptive_engaged_until_ms = self
                    .clock
                    .now_ms()
                    .saturating_add(self.repeater.adaptive_engaged_hold_ms);
            }
            return;
        }
        if !self.repeater.mode.forwards() {
            return;
        }
        if let Some(key) = Self::confirmation_key(queued.frame.as_slice()) {
            let now_ms = self.clock.now_ms();
            if !self.dup_cache.contains(&key, now_ms) {
                self.insert_forwarding_identity(key, now_ms);
            }
        }
    }

    /// Give up on a frame that will never air.
    ///
    /// Counted whether or not anyone is told: a forwarded frame is dropped
    /// without an event, and a node abandoning every forward is exactly the
    /// condition this tally exists to make visible. Locally-originated
    /// frames report the abandonment to the owning identity (a send that
    /// never aired will see no AckReceived/AckTimeout, so this is its
    /// terminal state). Forwarded frames (no identity) are best-effort and
    /// dropped without an event. A *retransmission* is neither: its send
    /// has aired before and its deadlines still stand, so the attempt is
    /// dropped quietly and the timers judge the send.
    /// A forward that never aired stops suppressing its packet.
    ///
    /// The duplicate key is recorded when a forward is queued. If the
    /// forward is then dropped without going out, a key left behind would
    /// make this repeater ignore every identical retransmission from the
    /// sender for the key's whole lifetime: a black hole for that packet.
    /// Forwards withdrawn because enough other repeaters were heard
    /// carrying the packet keep their key: the packet got through, and
    /// later copies of it are not worth the airtime. An overheard
    /// acknowledgment withdraws nothing: it only shortens the forward's
    /// channel-access budget, and a forward it gives up releases its key
    /// here like any other.
    ///
    /// A retry of a forward that already aired keeps its key: this repeater
    /// carried the packet once, and a later copy is a duplicate. It is
    /// counted as a forward never heard carried onward.
    fn forget_unaired_forward(&mut self, queued: &crate::QueuedTx<FRAME>) {
        if !queued.priority.is_forward() || queued.receipt.is_some() {
            return;
        }
        if queued.forward_watch.has_aired() {
            MacCounters::bump(&mut self.counters.forward_unconfirmed);
            return;
        }
        if let Some(key) = Self::confirmation_key(queued.frame.as_slice()) {
            self.dup_cache.remove(&key);
        }
    }

    /// Stop listening for every aired forward whose last wait has run out
    /// without its next hop being heard carrying it onward.
    fn retire_unconfirmed_forwards(&mut self, now_ms: u64) {
        let retired = self.tx_queue.remove_all_matching(|entry| {
            entry.forward_watch == ForwardWatch::Awaiting { retries: 0 } && entry.is_ready(now_ms)
        });
        self.counters.forward_unconfirmed = self
            .counters
            .forward_unconfirmed
            .saturating_add(u32::try_from(retired).unwrap_or(u32::MAX));
    }

    /// Put a source-routed forward that just aired back in the queue, to be
    /// withdrawn when its next hop is heard carrying it onward
    /// ([`Mac::confirm_forwards_carried_onward`]) and otherwise to air again
    /// once that hop has had its chance (repeater-operation.md § Forwarding
    /// Confirmation).
    ///
    /// The bytes stay where they are: a retry is the same rewritten frame,
    /// which every receiver that heard the first takes as a duplicate. It
    /// costs no queue room the forward did not already hold, so retries
    /// stay inside the forwards' share of the queue, and only
    /// [`tracked_forward_slots`] of them wait at once: when that many
    /// already do, the one that aired longest ago is given up.
    ///
    /// Kept out of line, off the transmit path's frame.
    #[inline(never)]
    fn rearm_tracked_forward(&mut self, mut queued: QueuedTx<FRAME>) {
        let retries = match queued.forward_watch {
            ForwardWatch::None | ForwardWatch::Routed => return,
            ForwardWatch::Armed { retries } => retries,
            ForwardWatch::Awaiting { retries } => {
                MacCounters::bump(&mut self.counters.forward_retried);
                retries.saturating_sub(1)
            }
        };
        if tracked_forward_slots(TX) == 0 {
            return;
        }
        if self
            .tx_queue
            .count_matching(|entry| entry.forward_watch.has_aired())
            >= tracked_forward_slots(TX)
            && self
                .tx_queue
                .remove_oldest_matching(|entry| entry.forward_watch.has_aired())
                .is_some()
        {
            MacCounters::bump(&mut self.counters.forward_unconfirmed);
        }
        let mut due_ms = self
            .clock
            .now_ms()
            .saturating_add(self.forward_confirm_timeout_ms());
        // The jittered pause before a retry; after the last airing there
        // is only the wait.
        if retries > 0 {
            let cap_ms = self.forward_retry_backoff_cap_ms();
            due_ms =
                due_ms.saturating_add(u64::from(self.rng.random_range(..cap_ms.saturating_add(1))));
        }
        queued.forward_watch = ForwardWatch::Awaiting { retries };
        queued.not_before_ms = due_ms;
        queued.cad_attempts = 0;
        // The entry has just left the queue, so its room is still there.
        let _ = self.tx_queue.enqueue_entry(queued);
    }

    /// Whether `entry` may go on the air as far as its counter goes: it
    /// carries none of an identity's, or a committed reservation covers it.
    fn counter_reserved_for(
        identities: &[Option<IdentitySlot<P::Identity, PEERS, ACKS, FRAME>>],
        entry: &crate::QueuedTx<FRAME>,
    ) -> bool {
        let (Some(identity_id), Some(counter)) = (entry.identity_id, entry.frame_counter) else {
            return true;
        };
        identities
            .get(usize::from(identity_id.0))
            .and_then(Option::as_ref)
            .is_none_or(|slot| slot.counter_reserved(counter))
    }

    /// Hold back every ready frame whose counter is still unreserved after
    /// the store was asked to commit it.
    ///
    /// A held frame keeps its place in line and comes due again a moment
    /// later, when the reservation is tried once more; the frames behind it
    /// go out meanwhile. One the store has refused for
    /// [`MAX_COUNTER_HOLDS`] tries is abandoned like any frame that cannot
    /// be sent.
    fn hold_unreserved(
        &mut self,
        now_ms: u64,
        on_event: &mut dyn FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) {
        let identities = &self.identities;
        let mut expired = Vec::<u32, TX>::new();
        let mut holds = 0u32;
        for entry in self.tx_queue.iter_mut() {
            if !entry.is_ready(now_ms) || Self::counter_reserved_for(identities, entry) {
                continue;
            }
            if entry.counter_holds >= MAX_COUNTER_HOLDS {
                // One push per queued entry, and both hold `TX`.
                let _ = expired.push(entry.sequence);
                continue;
            }
            entry.counter_holds += 1;
            entry.not_before_ms = now_ms.saturating_add(COUNTER_HOLD_RETRY_MS);
            holds += 1;
        }
        self.counters.tx_counter_holds = self.counters.tx_counter_holds.saturating_add(holds);
        for sequence in expired {
            if let Some(entry) = self.tx_queue.take(sequence) {
                self.abandon_transmit(
                    entry.identity_id,
                    entry.receipt,
                    entry.priority,
                    crate::TxAbandonReason::CounterUnavailable,
                    on_event,
                );
            }
        }
    }

    fn abandon_transmit(
        &mut self,
        identity_id: Option<LocalIdentityId>,
        receipt: Option<SendReceipt>,
        priority: TxPriority,
        reason: crate::TxAbandonReason,
        on_event: &mut dyn FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) {
        MacCounters::bump(&mut self.counters.tx_abandoned);
        if let Some(identity_id) = identity_id
            && priority != TxPriority::Retry
        {
            // Terminal means the tracking entry goes too; left behind in
            // `Queued` it would outlive every timer, holding its slot until
            // the identity is removed.
            if let Some(receipt) = receipt
                && let Some(slot) = self.identity_mut(identity_id)
            {
                let _ = slot.pending_acks.remove(&receipt);
            }
            on_event(
                identity_id,
                crate::MacEventRef::TxAbandoned {
                    identity_id,
                    receipt,
                    reason,
                },
            );
        }
    }

    /// Keep transmitting until the queue is empty.
    ///
    /// Progress stops when CAD reports busy, until the radio has handed over
    /// everything it received meanwhile; when a post-transmit listen window or an
    /// acknowledgment quiet period blocks normal traffic, or when the queue is otherwise unable
    /// to shrink further in the current cycle.
    pub async fn drain_tx_queue(
        &mut self,
        on_event: &mut dyn FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        // Each transmit commits the counter reservation its frame needs
        // first; see `transmit_next`.
        while !self.channel_unheard && !self.tx_queue.is_empty() {
            let queue_len = self.tx_queue.len();
            let _ = self.transmit_next(on_event).await?;
            if self.tx_queue.len() >= queue_len {
                break;
            }
        }
        Ok(())
    }

    /// Runs one coordinator cycle over the current MAC state.
    ///
    /// The cycle performs four ordered phases:
    ///
    /// 1. Drain any queued transmit work.
    /// 2. Receive and process at most one inbound frame.
    /// 3. Drain any immediate ACK generated during receive handling.
    /// 4. Service pending ACK timers and emit timeout events.
    ///
    /// The callback may be invoked zero or more times depending on what the
    /// receive and timeout phases accept or resolve.
    /// Service one MAC coordinator cycle.
    pub async fn poll_cycle(
        &mut self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        self.retire_requested_wake();
        self.drain_tx_queue(&mut on_event).await?;
        if self.post_tx_listen.is_some() {
            self.service_post_tx_listen(&mut on_event).await?;
        } else {
            let _ = self.receive_one(&mut on_event).await?;
        }
        self.drain_tx_queue(&mut on_event).await?;
        self.service_pending_ack_timeouts(&mut on_event);
        Ok(())
    }

    /// Have the driver complete a wake cycle no later than `deadline_ms`.
    ///
    /// The layers above keep deadlines of their own—an unanswered ping, a
    /// session that lapses—and a quiet radio never wakes them. Asking here
    /// makes the moment one of the MAC's own wake sources. Requests combine:
    /// the earliest stands until a cycle completes at or after it.
    pub fn wake_by(&mut self, deadline_ms: u64) {
        self.requested_wake_ms = Some(
            self.requested_wake_ms
                .map_or(deadline_ms, |at| at.min(deadline_ms)),
        );
    }

    /// Forget a [`wake_by`](Self::wake_by) request whose moment has come:
    /// the cycle now completing is the one it asked for. Kept, it would be a
    /// deadline in the past that pins every later wait.
    fn retire_requested_wake(&mut self) {
        if self
            .requested_wake_ms
            .is_some_and(|at| self.clock.now_ms() >= at)
        {
            self.requested_wake_ms = None;
        }
    }

    /// Compute the earliest deadline across all coordinator timers.
    ///
    /// Returns `None` when there are no pending timers.  The returned value
    /// covers pending ACK deadlines (both `ack_deadline_ms` and forwarding
    /// `confirm_deadline_ms`), the post-transmit listen window, the end of an
    /// acknowledgment quiet period while it holds a frame back, a
    /// [`wake_by`](Self::wake_by) request, and
    /// transmit-queue entries still waiting for their `not_before_ms`. A queue
    /// entry already due is not a deadline but ready work; whether it can
    /// actually go out is a separate question, answered by the wait predicate
    /// in [`poll_wait_for_wake`](Self::poll_wait_for_wake).
    pub fn earliest_deadline_ms(&self) -> Option<u64> {
        self.earliest_deadline_at(self.clock.now_ms())
    }

    fn earliest_deadline_at(&self, now_ms: u64) -> Option<u64> {
        let mut earliest: Option<u64> = self.requested_wake_ms;

        if let Some(listen) = &self.post_tx_listen {
            earliest =
                Some(earliest.map_or(listen.deadline_ms, |e: u64| e.min(listen.deadline_ms)));
        }

        for slot in self.identities.iter().filter_map(|s| s.as_ref()) {
            for (_, pending) in slot.pending_acks.iter() {
                if !matches!(pending.state, crate::AckState::Queued { .. }) {
                    earliest = Some(earliest.map_or(pending.ack_deadline_ms, |e: u64| {
                        e.min(pending.ack_deadline_ms)
                    }));
                }
                // A confirm deadline is only a wake-up if its expiry can
                // still queue a retry. With the retry budget spent it would
                // report a moment that services nothing, and a deadline in
                // the past that never clears pins the caller's timer loop.
                if let crate::AckState::AwaitingForward {
                    confirm_deadline_ms,
                } = pending.state
                    && pending.retries < pending.max_retries
                {
                    earliest = Some(
                        earliest.map_or(confirm_deadline_ms, |e: u64| e.min(confirm_deadline_ms)),
                    );
                }
            }
        }

        // Only a frame that could go at the end of the quiet period makes it
        // a moment worth waking for.
        if let Some(until_ms) = self.ack_quiet_until(now_ms)
            && self
                .tx_queue
                .contains_matching(|entry| self.listen_permits(entry, now_ms))
        {
            earliest = Some(earliest.map_or(until_ms, |e: u64| e.min(until_ms)));
        }

        if let Some(nb) = self.tx_queue.next_deferred_ms(now_ms) {
            earliest = Some(earliest.map_or(nb, |e: u64| e.min(nb)));
        }

        earliest
    }

    /// Run the coordinator's event loop until at least one event is delivered
    /// or a timer-driven action (retransmit, timeout) is processed.
    ///
    /// Unlike [`poll_cycle`](Self::poll_cycle), this method properly awaits the
    /// radio and timer deadlines instead of returning immediately when nothing
    /// is ready.  Callers can use `tokio::select!` (or equivalent) to multiplex
    /// user input alongside MAC events:
    ///
    /// ```ignore
    /// loop {
    ///     tokio::select! {
    ///         line = stdin.next_line() => { /* handle input */ }
    ///         result = mac.next_event(|id, event| { /* handle event */ }) => {
    ///             result?;
    ///         }
    ///     }
    /// }
    /// ```
    pub async fn next_event(
        &mut self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        loop {
            // Phase 1: Drain ready transmit work.
            self.drain_tx_queue(&mut on_event).await?;

            // Phase 2: Wait for a radio frame or the earliest timer deadline.
            let mut buf = [0u8; FRAME];
            let reason = poll_fn(|cx| self.poll_wait_for_wake(cx, &mut buf))
                .await
                .map_err(MacError::Radio)?;

            // Phases 3-5: process the wake, drain any follow-up sends, and run timeouts.
            self.process_wake_reason(reason, &mut buf, &mut on_event)
                .await?;

            // Flush any pending TX or RX counter boundaries to durable storage.
            // Errors are intentionally ignored—persistence is best-effort and
            // must not block the radio event loop.
            let _ = self.service_counter_persistence().await;
            let _ = self.service_rx_counter_persistence().await;

            // New transmit work (e.g. a retransmit just enqueued) is drained
            // before the caller is let go; see `has_unaired_tx`.
            if self.has_unaired_tx() {
                continue;
            }

            return Ok(());
        }
    }

    /// Register radio/timer wakers and report what has become ready.
    ///
    /// This is Phase 2 of [`next_event`](Self::next_event) exposed as a sync
    /// poll method so that callers sharing the coordinator through an
    /// `AsyncRefCell` can release the exclusive borrow between polls. The
    /// caller-provided `buf` is populated with the received frame when the
    /// return value is [`WakeReason::Received`].
    pub fn poll_wait_for_wake(
        &mut self,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8; FRAME],
    ) -> Poll<Result<WakeReason, <P::Radio as Radio>::Error>> {
        match self.radio.poll_receive(cx, buf) {
            Poll::Ready(Ok(rx)) => return Poll::Ready(Ok(WakeReason::Received(rx))),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => self.channel_unheard = false,
        }

        let now_ms = self.clock.now_ms();
        if let Some(deadline) = self.earliest_deadline_at(now_ms) {
            if now_ms >= deadline {
                return Poll::Ready(Ok(WakeReason::TimerExpired));
            }
            // A `Ready` here means the deadline elapsed between the `now_ms`
            // snapshot above and this poll. Treat it as a timer expiry so the
            // deadline is never silently dropped; a `Pending` result must have
            // arranged a wake (a registered timer, or the default impl's
            // immediate self-wake busy-poll).
            if self.clock.poll_delay_until(cx, deadline).is_ready() {
                return Poll::Ready(Ok(WakeReason::TimerExpired));
            }
        }

        // A queue entry whose time has come is ready work rather than a
        // deadline: the deadline computed above stops covering it at that
        // moment, on the same `now_ms`, so this predicate is the only thing
        // that reports it. Ready is only actionable when the entry could
        // actually transmit: while this node listens for an answer to the
        // last frame on the air, frames are held back, and the end of that
        // wait is already covered above. Reporting a blocked-but-ready frame here
        // would spin this poll hot for the whole window—starving every other
        // task sharing the executor—since the drain it triggers cannot send
        // it and makes no progress.
        if self
            .tx_queue
            .contains_matching(|entry| self.may_air(entry, now_ms))
        {
            return Poll::Ready(Ok(WakeReason::TimerExpired));
        }

        Poll::Pending
    }

    /// Run Phases 3-5 after [`poll_wait_for_wake`](Self::poll_wait_for_wake)
    /// has reported a wake reason: process the received frame (if any),
    /// drain immediate ACKs, and service pending ACK timeouts.
    ///
    /// # Precondition
    ///
    /// When `reason` is [`WakeReason::Received`], `buf` **must** be the same
    /// buffer—containing the same bytes—that was passed to the matching
    /// [`poll_wait_for_wake`](Self::poll_wait_for_wake) call. The received
    /// frame bytes live in `buf[..rx.len]`; `reason` only carries the
    /// accompanying metadata (`RxInfo`). Passing a different or reinitialized
    /// buffer will cause the received frame to be silently discarded and the
    /// contents of `buf` to be misinterpreted as a MAC frame.
    ///
    /// This precondition only matters when using the split-phase API for
    /// [`AsyncRefCell`](umsh_sync::AsyncRefCell) sharing. When driving the
    /// coordinator through [`next_event`](Self::next_event) the buffer is a
    /// local stack variable and the pairing is guaranteed automatically.
    pub async fn process_wake_reason(
        &mut self,
        reason: WakeReason,
        buf: &mut [u8; FRAME],
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        self.retire_requested_wake();
        match reason {
            WakeReason::Received(rx) => {
                let frame_len = rx.len.min(buf.len());
                let _ = self
                    .process_received_frame(buf, frame_len, &rx, &mut on_event)
                    .await;
            }
            WakeReason::TimerExpired => {}
        }

        self.drain_tx_queue(&mut on_event).await?;

        self.service_pending_ack_timeouts(&mut on_event);

        Ok(())
    }

    /// Drive the coordinator forever, invoking `on_event` for each delivered event.
    ///
    /// This is the preferred long-lived run loop for standalone MAC-driven tasks such as
    /// repeaters or dedicated radio services. Unlike manually calling
    /// [`poll_cycle`](Self::poll_cycle) in a loop, `run` keeps the wake/sleep policy inside
    /// the coordinator by delegating to [`next_event`](Self::next_event), which already
    /// waits for radio activity and protocol deadlines.
    pub async fn run(
        &mut self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        loop {
            self.next_event(&mut on_event).await?;
        }
    }

    /// Drive the coordinator forever while ignoring emitted events.
    ///
    /// Useful for standalone repeaters or bridge tasks that do not need to observe inbound
    /// deliveries directly but still need the coordinator to service forwarding, ACKs, and
    /// retransmissions without an app-owned polling loop.
    pub async fn run_quiet(&mut self) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        self.run(|_, _| {}).await
    }

    /// Process a received frame, dispatching events through `on_event`.
    ///
    /// This is the shared implementation used by both [`receive_one`](Self::receive_one)
    /// and [`next_event`](Self::next_event).  Returns `true` when the frame
    /// produced at least one event or side-effect.
    ///
    /// Every reception passes through here exactly once, which is what
    /// makes it the place to tally them: the `rx_frames`/`rx_accepted`
    /// pair counts one radio reception and whether anything came of it.
    pub async fn process_received_frame(
        &mut self,
        buf: &mut [u8; FRAME],
        frame_len: usize,
        rx: &RxInfo,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        MacCounters::bump(&mut self.counters.rx_frames);
        let frame = &mut buf[..frame_len];
        // Whatever the frame turns out to be, it held the channel. One
        // replayed from a queue held it at some other time, and one from a
        // bearer or a wire never did.
        let live_air = rx.origin == RxOrigin::Air && rx.buffered.is_none();
        if live_air {
            let airtime_ms = self.radio.airtime_ms(frame_len);
            self.rx_occupancy.record(self.clock.now_ms(), airtime_ms);
        }
        // Whoever this frame is for may be about to acknowledge it without
        // sensing the channel. One another user of this antenna sent left
        // the air just now as well.
        if live_air || (rx.origin == RxOrigin::LocalTx && rx.buffered.is_none()) {
            self.ack_quiet_heard = self.ack_quiet_after(frame).or(self.ack_quiet_heard);
        }
        // A node in Licensed-Only mode does no work on an encrypted packet,
        // whatever its type: it learns nothing from it, and so neither
        // opens, delivers, acknowledges, answers, nor forwards it.
        if self.operating_policy.amateur_radio_mode == AmateurRadioMode::LicensedOnly
            && PacketHeader::parse(frame)
                .is_ok_and(|header| header.sec_info.is_some_and(|sec| sec.scf.encrypted()))
        {
            MacCounters::bump(&mut self.counters.rx_encrypted_discarded);
            return false;
        }
        if live_air {
            self.note_neighbor_beside(frame, rx.rssi);
        }
        self.note_transmitter_observation(frame, rx);
        let handled = self
            .process_received_frame_inner(frame, rx, &mut on_event)
            .await;
        if handled {
            MacCounters::bump(&mut self.counters.rx_accepted);
        }
        // A Frame Verified releases the frame it vouches for. That frame is
        // delivered now, after its answer, through this same buffer, and in
        // sequence rather than from inside the answer's own processing.
        if let Some(released) = self.take_released_frame(buf) {
            self.process_released_frame(buf, released, &mut on_event)
                .await;
        }
        handled
    }

    /// Deliver a held frame its sender vouched for. It already passed the
    /// forwarding decision when it first arrived, and its acknowledgment is
    /// the Frame Verified's, so only delivery is left.
    async fn process_released_frame(
        &mut self,
        buf: &mut [u8; FRAME],
        released: ReleasedFrame,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) {
        let frame = &mut buf[..released.len];
        let Ok(header) = PacketHeader::parse(frame) else {
            return;
        };
        let verified = Some(VerifiedFrame {
            local_id: released.local_id,
            peer_id: released.peer_id,
        });
        match header.packet_type() {
            PacketType::Unicast | PacketType::UnicastAckReq => {
                self.process_unicast(
                    frame,
                    &header,
                    &released.rx,
                    released.received_at_ms,
                    false,
                    verified,
                    &mut on_event,
                )
                .await;
            }
            PacketType::GroupUnicast | PacketType::GroupUnicastAckReq => {
                self.process_group_unicast(
                    frame,
                    &header,
                    &released.rx,
                    released.received_at_ms,
                    false,
                    verified,
                    &mut on_event,
                )
                .await;
            }
            _ => {}
        }
    }

    async fn process_received_frame_inner(
        &mut self,
        frame: &mut [u8],
        rx: &RxInfo,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        // A frame replayed from a device's inbound queue is backdated by its
        // reported age so downstream display metadata reflects when it was
        // actually received off the air.
        let buffered_offset_ms = rx
            .buffered
            .map_or(0, |b| u64::from(b.age_s).saturating_mul(1000));
        let received_at_ms = self.clock.now_ms().saturating_sub(buffered_offset_ms);

        let Ok(header) = PacketHeader::parse(frame) else {
            return false;
        };
        // A piggy-backed Ack MIC option is read here, before any
        // decryption, because it is aimed at whoever happens to be
        // carrying the acknowledged packet—not at this frame's
        // addressee.
        self.hint_forwards_for_ack_mic_option(frame, &header);
        // The pending table decides what the repeat means for a retry; the
        // watch, which also covers sends with no retry to call off, decides
        // whom to tell.
        let mut mismatched = false;
        let forwarding_confirmed = self
            .observe_forwarding_confirmation(frame, &mut mismatched)
            .is_some();
        match self.echo_watches.heard(frame, received_at_ms) {
            crate::echo_watch::Heard::Echo(echo) => {
                if let Some(repeater) = echo.repeater {
                    self.vouch_for_transmitter(repeater, rx);
                }
                on_event(
                    echo.identity_id,
                    crate::MacEventRef::Forwarded {
                        identity_id: echo.identity_id,
                        receipt: echo.receipt,
                        repeater: echo.repeater,
                    },
                )
            }
            crate::echo_watch::Heard::Mismatched => mismatched = true,
            crate::echo_watch::Heard::Unwatched => {}
        }
        if mismatched {
            MacCounters::bump(&mut self.counters.forward_echo_mismatched);
        }

        match header.packet_type() {
            PacketType::Broadcast => {
                self.process_broadcast(frame, &header, rx, received_at_ms, &mut on_event)
                    .await
            }
            PacketType::MacAck => self.process_mac_ack(
                frame,
                &header,
                rx,
                received_at_ms,
                forwarding_confirmed,
                &mut on_event,
            ),
            PacketType::Unicast | PacketType::UnicastAckReq => {
                self.process_unicast(
                    frame,
                    &header,
                    rx,
                    received_at_ms,
                    forwarding_confirmed,
                    None,
                    &mut on_event,
                )
                .await
            }
            PacketType::Multicast => {
                self.process_multicast(
                    frame,
                    &header,
                    rx,
                    received_at_ms,
                    forwarding_confirmed,
                    &mut on_event,
                )
                .await
            }
            PacketType::GroupUnicast | PacketType::GroupUnicastAckReq => {
                self.process_group_unicast(
                    frame,
                    &header,
                    rx,
                    received_at_ms,
                    forwarding_confirmed,
                    None,
                    &mut on_event,
                )
                .await
            }
            PacketType::Reserved5 => false,
        }
    }

    async fn process_broadcast(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        let Some((from_hint, from_key)) = Self::resolve_broadcast_source(frame, header) else {
            return false;
        };
        if !Self::payload_is_allowed(header.packet_type(), &frame[header.body_range.clone()]) {
            return false;
        }
        let mut delivered = false;
        if !self.refuse_delivery(frame, header) {
            // A hint-only signer can be verified only by a receiver that
            // already holds its key.
            let signer = from_key.or_else(|| {
                header
                    .signature()
                    .and_then(|_| self.resolve_unique_hint(from_hint))
                    .map(|(_, key)| key)
            });
            if let Some((signature, acceptance)) = self
                .classify_signed_frame(frame, header, signer, None)
                .await
            {
                let from_key = if signature == SignatureStatus::Verified {
                    signer
                } else {
                    from_key
                };
                // Only a verified signature, accepted by replay detection,
                // says the peer sent it, and only then does it teach a
                // route. An unsigned beacon may still suggest one.
                if signature == SignatureStatus::Verified {
                    if let Some((peer_id, _)) = from_key
                        .as_ref()
                        .and_then(|key| self.peer_registry.lookup_by_key(key))
                    {
                        self.learn_route_for_peer(peer_id, frame, header, rx);
                    }
                } else if header.body_range.is_empty() {
                    let peer_id = match from_key {
                        Some(key) => self.peer_registry.lookup_by_key(&key).map(|(id, _)| id),
                        None => self.resolve_unique_hint(from_hint).map(|(id, _)| id),
                    };
                    self.consider_beacon(frame, header, peer_id, Some(from_hint), rx);
                }
                for (index, slot) in self.identities.iter().enumerate() {
                    // An ephemeral identity takes only unicast addressed to
                    // it: a broadcast reaches the long-term identity it
                    // answers for once, not again through each of its
                    // sessions.
                    let Some(slot) = slot else {
                        continue;
                    };
                    if slot.identity().is_ephemeral() {
                        continue;
                    }
                    delivered = true;
                    on_event(
                        LocalIdentityId(index as u8),
                        crate::MacEventRef::Received(
                            crate::ReceivedPacketRef::new(
                                frame,
                                &frame[header.body_range.clone()],
                                header.clone(),
                                ParsedOptions::extract(frame, header.options_range.clone())
                                    .unwrap_or_default(),
                                from_key,
                                Some(from_hint),
                                false,
                                None,
                                rx_metadata(rx, received_at_ms),
                            )
                            .with_signature(signature)
                            .with_acceptance(acceptance),
                        ),
                    );
                }
            }
        }
        // Broadcast delivery does not consume the packet. Broadcast remains a
        // routable mesh packet and may still be forwarded by a repeater after
        // local delivery.
        let forwarded = self.maybe_forward_received(frame, header, rx, false);
        delivered || forwarded
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the frame, how it was heard, and what its arrival already settled"
    )]
    fn process_mac_ack(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        forwarding_confirmed: bool,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        // MAC acks carry no destination hint. The public `ack_mic` half of
        // the trailer links the ack to an outstanding request, and the keyed
        // `ack_tag` half authenticates it under that request's keys. A
        // colliding `ack_mic` from an unrelated exchange fails verification
        // and falls through to forwarding.
        if header.mic_range.len() != 8 {
            return forwarding_confirmed || self.maybe_forward_received(frame, header, rx, false);
        }
        let mut ack_trailer = [0u8; 8];
        ack_trailer.copy_from_slice(&frame[header.mic_range.clone()]);
        // Independent of whether this node is the ack's addressee: a node can
        // be the origin of one exchange and a repeater for another, and the
        // queued forward it may be holding is not this ack's business to
        // match against.
        self.hint_forwards_for_ack_mic(&ack_trailer[..4], false);
        if let Some((index, receipt, target_peer)) = self.pending_answered_by(frame)
            && let Some(acked) = self.complete_pending_ack(
                index,
                receipt,
                ParsedOptions::extract(frame, header.options_range.clone())
                    .ok()
                    .map(|options| options.route_retry_count),
            )
        {
            // The path the ack came back by is evidence like any other
            // frame's. Scoring is what keeps an asymmetric return path from
            // displacing a better route, helped by the confirmation the
            // completion just credited to the route the send went out on.
            if let Some((peer_id, _)) = self.peer_registry.lookup_by_key(&target_peer) {
                self.learn_route_for_peer(peer_id, frame, header, rx);
            }
            let (hop_count, trace) = ack_path(frame, header);
            on_event(
                acked.identity_id,
                crate::MacEventRef::AckReceived {
                    peer: target_peer,
                    receipt: acked.receipt,
                    route_retry: acked.route_retry,
                    flooded: acked.flooded,
                    rx: rx_metadata(rx, received_at_ms),
                    hop_count,
                    trace,
                    report: None,
                },
            );
            return true;
        }
        // A later copy of an ack that already completed its send teaches
        // nothing: every copy carries the same trailer, since its tag
        // covers only what no repeater may change, so the path a copy
        // claims is anyone's to rewrite.
        forwarding_confirmed || self.maybe_forward_received(frame, header, rx, false)
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_unicast(
        &mut self,
        frame: &mut [u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        forwarding_confirmed: bool,
        verified: Option<VerifiedFrame>,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        let mut original = [0u8; FRAME];
        let original = &mut original[..frame.len()];
        original.copy_from_slice(frame);
        let original = &*original;
        // Whether a key of ours opened it, which is what makes it ours
        // rather than another node's whose hint matches.
        let mut opened = false;
        let handled = if let Some(local_id) = self.find_local_identity_for_dst(header.dst) {
            let mut handled = false;
            let meet_only = self.answers_meet_only(local_id);
            self.admit_full_key_source(local_id, frame, header, rx, header.source, None)
                .await;
            for (peer_id, peer_key) in self.resolve_source_peer_candidates(frame, header) {
                let Ok(keys) = self.ensure_peer_crypto(local_id, peer_id).await else {
                    continue;
                };
                let Ok(body_range) = self.crypto.open_packet(frame, header, &keys, None) else {
                    continue;
                };
                opened = true;
                self.peer_registry.mark_proven(peer_id);
                let payload = &frame[body_range.clone()];
                if !Self::payload_is_allowed(header.packet_type(), payload) {
                    continue;
                }
                if self.refuse_delivery(original, header) {
                    handled = true;
                    break;
                }
                // Before anything is judged against the sender's window.
                if !self.prepare_rx_window(peer_id).await {
                    continue;
                }
                if header.ack_requested()
                    && self.should_emit_destination_ack(frame, header, rx)
                    && self.can_acknowledge_unicast_duplicate(peer_id, header, frame)
                {
                    // A duplicate teaches no route and retires none: the
                    // frame authenticates its sender, but not the copy, and
                    // anyone who heard the original can send it again with
                    // another path or a Route Retry. It earns a re-ack only.
                    let occasion = self.duplicate_ack_occasion(peer_id, header, frame);
                    let ack_v = self.received_ack_v(frame, header, None, &keys);
                    let report = Some(ReportContext {
                        payload,
                        group: None,
                        accepted: false,
                    });
                    self.queue_received_mac_ack(
                        local_id,
                        peer_id,
                        AckTrailer::Sealed {
                            v: ack_v,
                            keys: &keys,
                        },
                        frame,
                        header,
                        rx,
                        occasion,
                        report,
                    );
                    // A duplicate Request drew a solicited report.
                    #[cfg(feature = "route-reports-unsolicited")]
                    self.consider_unsolicited_report(
                        local_id,
                        peer_id,
                        &peer_key,
                        None,
                        original,
                        header,
                        rx,
                        crate::route_reports::is_route_report_request(payload),
                    );
                    handled = true;
                    break;
                }
                let verified =
                    verified.is_some_and(|v| v.local_id == local_id && v.peer_id == peer_id);
                // A new frame with no room is declined before the window
                // takes it, so its retransmission is judged as new. A
                // held frame was asked when its sender vouched for it.
                if !verified
                    && (self.declines_peer(local_id, peer_id, header, rx, payload)
                        || self.declines_payload(frame, header, rx, payload))
                {
                    handled = true;
                    break;
                }
                // A held frame its sender vouched for was acknowledged
                // already, so it is never dropped here.
                if !verified && self.unicast_over_verify_budget(header) {
                    handled = true;
                    break;
                }
                let mut acceptance = None;
                if verified {
                    // A released frame skips the resync it waited on, not the
                    // window: taking it there makes a later copy a duplicate.
                    // Behind the baseline its Frame Verified set, it is
                    // already spent.
                    acceptance = self.accept_unicast_replay(peer_id, header, frame);
                } else {
                    // A session key takes part in no resync: to it, a
                    // resync command is a MAC command like any other.
                    match Self::resync_command(payload).filter(|_| !meet_only) {
                        Some((MAC_COMMAND_VERIFY_FRAME_ID, nonce)) => {
                            if self
                                .answer_verify_frame(
                                    local_id,
                                    peer_id,
                                    peer_key,
                                    ReplyCarriage::Unicast,
                                    header,
                                    frame,
                                    original,
                                    nonce,
                                )
                                .await
                            {
                                handled = true;
                                break;
                            }
                            continue;
                        }
                        Some((_, nonce)) => {
                            if !self.accept_frame_verified(local_id, peer_id, header, frame, nonce)
                            {
                                continue;
                            }
                            self.learn_route_for_peer(peer_id, frame, header, rx);
                            if header.ack_requested()
                                && self.should_emit_destination_ack(frame, header, rx)
                            {
                                let ack_v = self.received_ack_v(frame, header, None, &keys);
                                self.queue_received_mac_ack(
                                    local_id,
                                    peer_id,
                                    AckTrailer::Sealed {
                                        v: ack_v,
                                        keys: &keys,
                                    },
                                    frame,
                                    header,
                                    rx,
                                    AckOccasion::First,
                                    None,
                                );
                            }
                            handled = true;
                            break;
                        }
                        None => {}
                    }
                    match self.unicast_replay_verdict(peer_id, header, frame) {
                        Some(ReplayVerdict::Accept) => {
                            acceptance = self.accept_counter_resync_response(
                                local_id, peer_id, header, frame, payload,
                            );
                        }
                        // A session key answers nothing, so a frame its
                        // window refuses is just dropped.
                        Some(ReplayVerdict::OutOfWindow | ReplayVerdict::Stale) if meet_only => {
                            continue;
                        }
                        Some(ReplayVerdict::OutOfWindow | ReplayVerdict::Stale) => {
                            let answer = self.adopt_counter_resync_response(
                                local_id, peer_id, header, frame, payload,
                            );
                            if answer == ProbeAnswer::InStep {
                                continue;
                            }
                            if answer == ProbeAnswer::NotOurs {
                                // A frame asking for an ack is held while its
                                // sender vouches for it. Any other is dropped
                                // behind the probe: it falls behind the
                                // baseline the resync sets.
                                match self.refused_frame_action(local_id, peer_id, header, frame) {
                                    RefusedFrame::Hold => {
                                        let ack_v = self.received_ack_v(frame, header, None, &keys);
                                        if self
                                            .hold_and_verify(
                                                local_id,
                                                peer_id,
                                                peer_key,
                                                ReplyCarriage::Unicast,
                                                original,
                                                payload.first().copied(),
                                                ack_v,
                                                rx,
                                                received_at_ms,
                                            )
                                            .await
                                        {
                                            handled = true;
                                            break;
                                        }
                                    }
                                    RefusedFrame::Probe => {
                                        self.answer_refused_echo_request(
                                            local_id,
                                            peer_key,
                                            ReplyCarriage::Unicast,
                                            header,
                                            original,
                                            payload,
                                        )
                                        .await;
                                        self.maybe_request_counter_resync(
                                            local_id,
                                            peer_id,
                                            peer_key,
                                            ReplyCarriage::Unicast,
                                        )
                                        .await;
                                    }
                                    RefusedFrame::Drop => {}
                                }
                                continue;
                            }
                        }
                        // A later copy of a frame already taken teaches no
                        // route: anyone who heard the frame can send it
                        // again with whatever path they like, since no MIC
                        // covers the options a repeater rewrites. It may
                        // still be described to its sender.
                        Some(ReplayVerdict::Replay) => {
                            #[cfg(feature = "route-reports-unsolicited")]
                            self.consider_unsolicited_report(
                                local_id,
                                peer_id,
                                &peer_key,
                                None,
                                original,
                                header,
                                rx,
                                header.ack_requested()
                                    && crate::route_reports::is_route_report_request(payload),
                            );
                            continue;
                        }
                        None => continue,
                    }
                }
                self.learn_route_for_peer(peer_id, frame, header, rx);
                // Ahead of delivery, so whoever handles a response finds
                // the request it answers already confirmed.
                self.complete_ack_from_option(
                    local_id,
                    &peer_key,
                    original,
                    &frame[body_range.clone()],
                    header,
                    rx,
                    received_at_ms,
                    &mut on_event,
                );

                // A verified frame's acknowledgment is the one its Frame
                // Verified already got.
                if !verified
                    && header.ack_requested()
                    && self.should_emit_destination_ack(frame, header, rx)
                {
                    let ack_v = self.received_ack_v(frame, header, None, &keys);
                    let report = Some(ReportContext {
                        payload,
                        group: None,
                        accepted: true,
                    });
                    self.queue_received_mac_ack(
                        local_id,
                        peer_id,
                        AckTrailer::Sealed {
                            v: ack_v,
                            keys: &keys,
                        },
                        frame,
                        header,
                        rx,
                        AckOccasion::First,
                        report,
                    );
                }
                #[cfg(feature = "route-reports-unsolicited")]
                self.note_accepted_for_reports(
                    local_id, peer_id, &peer_key, None, original, header, rx, payload,
                );

                if meet_only && !Self::is_meet_carriage(header, payload) {
                    MacCounters::bump(&mut self.counters.rx_session_refused);
                    handled = true;
                    break;
                }

                if let Some(data) = Self::echo_request_data(payload) {
                    let response =
                        Self::build_mac_command_payload(MAC_COMMAND_ECHO_RESPONSE_ID, data);
                    let options = self.echo_response_options(original, header);
                    let _ = self
                        .send_response(
                            local_id,
                            &peer_key,
                            ReplyCarriage::Unicast,
                            response.as_slice(),
                            &options,
                        )
                        .await;
                }

                // The pairwise window judged the counter; the signature,
                // checked against the key that opened the frame, only says
                // whether it verified.
                let signature =
                    self.charged_signature_status(header, frame, Some(&peer_key), None, None);
                on_event(
                    local_id,
                    crate::MacEventRef::Received(
                        crate::ReceivedPacketRef::new(
                            original,
                            &frame[body_range],
                            header.clone(),
                            ParsedOptions::extract(original, header.options_range.clone())
                                .unwrap_or_default(),
                            Some(peer_key),
                            Some(peer_key.hint()),
                            true,
                            None,
                            rx_metadata(rx, received_at_ms),
                        )
                        .with_acceptance(acceptance)
                        .with_signature(signature),
                    ),
                );
                handled = true;
                break;
            }
            handled
        } else if let Some(retired) = self.retired_address_for(frame, header.dst, header.source) {
            on_event(
                retired.parent,
                crate::MacEventRef::RetiredAddressHeard {
                    address: retired.address,
                },
            );
            true
        } else {
            false
        };
        let forwarded = self.maybe_forward_received(original, header, rx, handled || opened);
        handled || forwarding_confirmed || forwarded
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_multicast(
        &mut self,
        frame: &mut [u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        forwarding_confirmed: bool,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        let mut original = [0u8; FRAME];
        let original = &mut original[..frame.len()];
        original.copy_from_slice(frame);
        let original = &*original;
        let delivered = self
            .deliver_multicast(frame, original, header, rx, received_at_ms, &mut on_event)
            .await;
        let forwarded = self.maybe_forward_received(original, header, rx, false);
        delivered || forwarding_confirmed || forwarded
    }

    /// Open a multicast, judge it, and deliver it to every identity.
    ///
    /// Which replay check applies follows from the signature, not from `D`:
    /// a verified frame was judged by its signer's window, and any other is
    /// judged as an unsigned frame is, by duplicate suppression alone. A
    /// group key proves membership, not who sent the frame, so nothing
    /// kept for the source an unsigned frame names is judged against it or
    /// moved by it.
    async fn deliver_multicast(
        &mut self,
        frame: &mut [u8],
        original: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        on_event: &mut impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        let Some(group_hint) = header.group else {
            return false;
        };
        // Distinct keys can share a group hint, so each is tried
        // until one authenticates the frame. A failed open leaves the buffer
        // as it found it.
        let opened = self.groups.lookup_by_hint(&group_hint).find_map(|group| {
            let keys = PairwiseKeys {
                k_enc: group.derived.k_enc,
                k_mic: group.derived.k_mic,
            };
            self.crypto
                .open_packet(frame, header, &keys, None)
                .ok()
                .map(|body_range| (group.group_key, group.derived.group_id, body_range))
        });
        let Some((group_key, group_id, body_range)) = opened else {
            return false;
        };
        if !Self::payload_is_allowed(header.packet_type(), &frame[body_range.clone()])
            || self.refuse_delivery(original, header)
        {
            return false;
        }
        let Some(source) = self.resolve_multicast_source(frame, header) else {
            return false;
        };
        // The signature is checked against the group whose key opened the
        // frame, never one matched by hint alone.
        let Some((signature, acceptance)) = self
            .classify_signed_frame(frame, header, source.public_key, Some(&group_id))
            .await
        else {
            return false;
        };
        if signature != SignatureStatus::Verified && !self.accept_unsigned_multicast(header, frame)
        {
            return false;
        }
        // The group key proves only membership, so an unsigned frame's
        // source is a claim any member can make. Only a verified signature
        // says the peer sent it, and only then does it teach a route.
        // An unsigned beacon may still suggest one.
        if signature == SignatureStatus::Verified {
            if let Some(peer_id) = source.peer_id {
                self.learn_route_for_peer(peer_id, frame, header, rx);
            }
        } else if body_range.is_empty() {
            self.consider_beacon(original, header, source.peer_id, source.hint, rx);
        }
        let mut delivered = false;
        for (index, slot) in self.identities.iter().enumerate() {
            // As with a broadcast, an ephemeral identity takes none: the
            // long-term identity it answers for hears the group once.
            let Some(slot) = slot else {
                continue;
            };
            if slot.identity().is_ephemeral() {
                continue;
            }
            delivered = true;
            on_event(
                LocalIdentityId(index as u8),
                crate::MacEventRef::Received(
                    crate::ReceivedPacketRef::new(
                        original,
                        &frame[body_range.clone()],
                        header.clone(),
                        ParsedOptions::extract(original, header.options_range.clone())
                            .unwrap_or_default(),
                        source.public_key,
                        source
                            .hint
                            .or_else(|| source.public_key.map(|key| key.hint())),
                        true,
                        Some(crate::GroupInfoRef {
                            hint: group_hint,
                            key: &group_key,
                        }),
                        rx_metadata(rx, received_at_ms),
                    )
                    .with_signature(signature)
                    .with_acceptance(acceptance),
                ),
            );
        }
        delivered
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_group_unicast(
        &mut self,
        frame: &mut [u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        forwarding_confirmed: bool,
        verified: Option<VerifiedFrame>,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> bool {
        let mut original = [0u8; FRAME];
        let original = &mut original[..frame.len()];
        original.copy_from_slice(frame);
        let original = &*original;
        // As on the unicast path.
        let mut opened = false;
        let handled = if let Some(group_hint) = header.group {
            let group_candidates: Vec<(GroupKey, DerivedGroupKeys), GROUPS> = self
                .groups
                .lookup_by_hint(&group_hint)
                .map(|group| (group.group_key, group.derived.clone()))
                .collect();
            if group_candidates.is_empty() {
                false
            } else {
                let mut handled = false;
                for (resolved_group_key, group_keys) in group_candidates {
                    frame.copy_from_slice(original);
                    let Ok(address_block) =
                        self.crypto
                            .decrypt_address_block(frame, header, &group_keys)
                    else {
                        continue;
                    };
                    let (dst, source_addr) = (address_block.dst, address_block.source);
                    let Some(local_id) = self.find_local_identity_for_dst(Some(dst)) else {
                        if let Some(retired) =
                            self.retired_address_for(frame, Some(dst), source_addr)
                        {
                            on_event(
                                retired.parent,
                                crate::MacEventRef::RetiredAddressHeard {
                                    address: retired.address,
                                },
                            );
                            handled = true;
                            break;
                        }
                        continue;
                    };
                    let meet_only = self.answers_meet_only(local_id);
                    self.admit_full_key_source(
                        local_id,
                        frame,
                        header,
                        rx,
                        source_addr,
                        Some((&address_block.addr, &group_keys)),
                    )
                    .await;
                    for (peer_id, peer_key) in
                        self.resolve_group_unicast_source_peer_candidates(frame, source_addr)
                    {
                        let Ok(pairwise_keys) = self.ensure_peer_crypto(local_id, peer_id).await
                        else {
                            continue;
                        };
                        let group_unicast_keys = self
                            .crypto
                            .derive_group_unicast_keys(&pairwise_keys, &group_keys);
                        let body_range = match self.crypto.open_packet(
                            frame,
                            header,
                            &group_unicast_keys,
                            Some(&address_block.addr),
                        ) {
                            Ok(range) => range,
                            Err(_) => continue,
                        };
                        opened = true;
                        self.peer_registry.mark_proven(peer_id);
                        let payload = &frame[body_range.clone()];
                        if !Self::payload_is_allowed(header.packet_type(), payload) {
                            continue;
                        }
                        if self.refuse_delivery(original, header) {
                            handled = true;
                            break;
                        }
                        // As on the unicast path.
                        if !self.prepare_rx_window(peer_id).await {
                            continue;
                        }
                        if header.ack_requested()
                            && self.should_emit_destination_ack(frame, header, rx)
                            && self.can_acknowledge_unicast_duplicate(peer_id, header, frame)
                        {
                            // As on the unicast path.
                            let occasion = self.duplicate_ack_occasion(peer_id, header, frame);
                            let ack_v = self.received_ack_v(
                                frame,
                                header,
                                Some(&address_block.addr),
                                &group_unicast_keys,
                            );
                            let report = Some(ReportContext {
                                payload,
                                group: Some(&group_keys),
                                accepted: false,
                            });
                            self.queue_received_mac_ack(
                                local_id,
                                peer_id,
                                AckTrailer::Sealed {
                                    v: ack_v,
                                    keys: &group_unicast_keys,
                                },
                                frame,
                                header,
                                rx,
                                occasion,
                                report,
                            );
                            #[cfg(feature = "route-reports-unsolicited")]
                            self.consider_unsolicited_report(
                                local_id,
                                peer_id,
                                &peer_key,
                                Some(&resolved_group_key),
                                original,
                                header,
                                rx,
                                crate::route_reports::is_route_report_request(payload),
                            );
                            handled = true;
                            break;
                        }
                        let verified = verified
                            .is_some_and(|v| v.local_id == local_id && v.peer_id == peer_id);
                        // As on the unicast path.
                        if !verified
                            && (self.declines_peer(local_id, peer_id, header, rx, payload)
                                || self.declines_payload(frame, header, rx, payload))
                        {
                            handled = true;
                            break;
                        }
                        // As on the unicast path.
                        if !verified && self.unicast_over_verify_budget(header) {
                            handled = true;
                            break;
                        }
                        let mut acceptance = None;
                        if verified {
                            // As for unicast: a released frame is taken by the
                            // window, so a later copy is a duplicate.
                            acceptance = self.accept_unicast_replay(peer_id, header, frame);
                        } else {
                            // As on the unicast path.
                            match Self::resync_command(payload).filter(|_| !meet_only) {
                                Some((MAC_COMMAND_VERIFY_FRAME_ID, nonce)) => {
                                    if self
                                        .answer_verify_frame(
                                            local_id,
                                            peer_id,
                                            peer_key,
                                            ReplyCarriage::GroupUnicast(&resolved_group_key),
                                            header,
                                            frame,
                                            original,
                                            nonce,
                                        )
                                        .await
                                    {
                                        handled = true;
                                        break;
                                    }
                                    continue;
                                }
                                Some((_, nonce)) => {
                                    if !self.accept_frame_verified(
                                        local_id, peer_id, header, frame, nonce,
                                    ) {
                                        continue;
                                    }
                                    self.learn_route_for_peer(peer_id, frame, header, rx);
                                    if header.ack_requested()
                                        && self.should_emit_destination_ack(frame, header, rx)
                                    {
                                        let ack_v = self.received_ack_v(
                                            frame,
                                            header,
                                            Some(&address_block.addr),
                                            &group_unicast_keys,
                                        );
                                        self.queue_received_mac_ack(
                                            local_id,
                                            peer_id,
                                            AckTrailer::Sealed {
                                                v: ack_v,
                                                keys: &group_unicast_keys,
                                            },
                                            frame,
                                            header,
                                            rx,
                                            AckOccasion::First,
                                            None,
                                        );
                                    }
                                    handled = true;
                                    break;
                                }
                                None => {}
                            }
                            match self.unicast_replay_verdict(peer_id, header, frame) {
                                Some(ReplayVerdict::Accept) => {
                                    acceptance = self.accept_counter_resync_response(
                                        local_id, peer_id, header, frame, payload,
                                    );
                                }
                                // As on the unicast path.
                                Some(ReplayVerdict::OutOfWindow | ReplayVerdict::Stale)
                                    if meet_only =>
                                {
                                    continue;
                                }
                                Some(ReplayVerdict::OutOfWindow | ReplayVerdict::Stale) => {
                                    let answer = self.adopt_counter_resync_response(
                                        local_id, peer_id, header, frame, payload,
                                    );
                                    if answer == ProbeAnswer::InStep {
                                        continue;
                                    }
                                    if answer == ProbeAnswer::NotOurs {
                                        // As on the unicast path, and the
                                        // answers ride the group the frame
                                        // came on.
                                        let carriage =
                                            ReplyCarriage::GroupUnicast(&resolved_group_key);
                                        match self
                                            .refused_frame_action(local_id, peer_id, header, frame)
                                        {
                                            RefusedFrame::Hold => {
                                                let ack_v = self.received_ack_v(
                                                    frame,
                                                    header,
                                                    Some(&address_block.addr),
                                                    &group_unicast_keys,
                                                );
                                                if self
                                                    .hold_and_verify(
                                                        local_id,
                                                        peer_id,
                                                        peer_key,
                                                        carriage,
                                                        original,
                                                        payload.first().copied(),
                                                        ack_v,
                                                        rx,
                                                        received_at_ms,
                                                    )
                                                    .await
                                                {
                                                    handled = true;
                                                    break;
                                                }
                                            }
                                            RefusedFrame::Probe => {
                                                self.answer_refused_echo_request(
                                                    local_id, peer_key, carriage, header, original,
                                                    payload,
                                                )
                                                .await;
                                                self.maybe_request_counter_resync(
                                                    local_id, peer_id, peer_key, carriage,
                                                )
                                                .await;
                                            }
                                            RefusedFrame::Drop => {}
                                        }
                                        continue;
                                    }
                                }
                                // As on the unicast path.
                                Some(ReplayVerdict::Replay) => {
                                    #[cfg(feature = "route-reports-unsolicited")]
                                    self.consider_unsolicited_report(
                                        local_id,
                                        peer_id,
                                        &peer_key,
                                        Some(&resolved_group_key),
                                        original,
                                        header,
                                        rx,
                                        header.ack_requested()
                                            && crate::route_reports::is_route_report_request(
                                                payload,
                                            ),
                                    );
                                    continue;
                                }
                                None => continue,
                            }
                        }
                        self.learn_route_for_peer(peer_id, frame, header, rx);
                        self.complete_ack_from_option(
                            local_id,
                            &peer_key,
                            original,
                            &frame[body_range.clone()],
                            header,
                            rx,
                            received_at_ms,
                            &mut on_event,
                        );

                        if !verified
                            && header.ack_requested()
                            && self.should_emit_destination_ack(frame, header, rx)
                        {
                            let ack_v = self.received_ack_v(
                                frame,
                                header,
                                Some(&address_block.addr),
                                &group_unicast_keys,
                            );
                            let report = Some(ReportContext {
                                payload,
                                group: Some(&group_keys),
                                accepted: true,
                            });
                            self.queue_received_mac_ack(
                                local_id,
                                peer_id,
                                AckTrailer::Sealed {
                                    v: ack_v,
                                    keys: &group_unicast_keys,
                                },
                                frame,
                                header,
                                rx,
                                AckOccasion::First,
                                report,
                            );
                        }
                        #[cfg(feature = "route-reports-unsolicited")]
                        self.note_accepted_for_reports(
                            local_id,
                            peer_id,
                            &peer_key,
                            Some(&resolved_group_key),
                            original,
                            header,
                            rx,
                            payload,
                        );

                        // A Meet never rides a group unicast, so a session
                        // key takes nothing from one.
                        if meet_only {
                            MacCounters::bump(&mut self.counters.rx_session_refused);
                            handled = true;
                            break;
                        }

                        if let Some(data) = Self::echo_request_data(payload) {
                            let response =
                                Self::build_mac_command_payload(MAC_COMMAND_ECHO_RESPONSE_ID, data);
                            let options = self.echo_response_options(original, header);
                            let _ = self
                                .send_response(
                                    local_id,
                                    &peer_key,
                                    ReplyCarriage::GroupUnicast(&resolved_group_key),
                                    response.as_slice(),
                                    &options,
                                )
                                .await;
                        }

                        let group_id = self
                            .groups
                            .lookup_by_key(&resolved_group_key)
                            .map(|group| group.derived.group_id);
                        let signature = self.charged_signature_status(
                            header,
                            frame,
                            Some(&peer_key),
                            Some(&address_block.addr),
                            group_id.as_ref(),
                        );
                        on_event(
                            local_id,
                            crate::MacEventRef::Received(
                                crate::ReceivedPacketRef::new(
                                    original,
                                    &frame[body_range],
                                    header.clone(),
                                    ParsedOptions::extract(original, header.options_range.clone())
                                        .unwrap_or_default(),
                                    Some(peer_key),
                                    Some(peer_key.hint()),
                                    true,
                                    Some(crate::GroupInfoRef {
                                        hint: group_hint,
                                        key: &resolved_group_key,
                                    }),
                                    rx_metadata(rx, received_at_ms),
                                )
                                .with_acceptance(acceptance)
                                .with_signature(signature),
                            ),
                        );
                        handled = true;
                        break;
                    }
                    if handled {
                        break;
                    }
                }
                handled
            }
        } else {
            false
        };
        let forwarded = self.maybe_forward_received(original, header, rx, handled || opened);
        handled || forwarding_confirmed || forwarded
    }

    /// Non-blocking receive: polls the radio once and processes a frame if available.
    ///
    /// This is the legacy non-blocking API used by [`poll_cycle`](Self::poll_cycle).
    /// For new code, prefer [`next_event`](Self::next_event) which properly awaits
    /// the radio and timer deadlines.
    pub async fn receive_one(
        &mut self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<bool, MacError<<P::Radio as Radio>::Error>> {
        let mut buf = [0u8; FRAME];
        let Some(rx) = poll_fn(|cx| match self.radio.poll_receive(cx, &mut buf) {
            Poll::Ready(Ok(rx)) => Poll::Ready(Ok(Some(rx))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Ready(Ok(None)),
        })
        .await
        .map_err(MacError::Radio)?
        else {
            self.channel_unheard = false;
            return Ok(false);
        };

        let frame_len = rx.len.min(buf.len());
        Ok(self
            .process_received_frame(&mut buf, frame_len, &rx, &mut on_event)
            .await)
    }

    /// Mark the pending send to `peer` whose S2V output
    /// ([`PendingAck::ack_v`]) is `ack_v` as acknowledged.
    pub fn complete_ack(
        &mut self,
        peer: &PublicKey,
        ack_v: &[u8; 16],
    ) -> Option<(LocalIdentityId, SendReceipt)> {
        self.complete_ack_reporting_retry(peer, None, |pending| pending.ack_v == *ack_v)
            .map(|acked| (acked.identity_id, acked.receipt))
    }

    /// [`Self::complete_ack`], also reporting which attempt the ack
    /// answered: `attempt`, the Route Retry count it echoed, if any.
    ///
    /// `matches` is shown each outstanding send to `peer`. A piggy-backed
    /// ack, authenticated by its own packet, matches the `ack_mic` half.
    fn complete_ack_reporting_retry(
        &mut self,
        peer: &PublicKey,
        attempt: Option<u8>,
        matches: impl Fn(&PendingAck<FRAME>) -> bool,
    ) -> Option<AckedSend> {
        let (index, receipt) = self
            .identities
            .iter()
            .enumerate()
            .find_map(|(index, slot)| {
                slot.as_ref()?
                    .pending_acks
                    .iter()
                    .find_map(|(receipt, pending)| {
                        (pending.expects_ack() && pending.peer == *peer && matches(pending))
                            .then_some((index, *receipt))
                    })
            })?;
        self.complete_pending_ack(index, receipt, attempt)
    }

    /// The trailer of a bare MAC ack answering `receipt`, sealed under the
    /// keys the send went out with: what its destination would return.
    #[cfg(test)]
    pub(crate) fn ack_trailer_for_test(
        &self,
        local_id: LocalIdentityId,
        receipt: &SendReceipt,
    ) -> [u8; 8] {
        let slot = self.identity(local_id).expect("a local identity");
        let pending = slot.pending_ack(receipt).expect("an outstanding send");
        let pairwise = self
            .peer_registry
            .lookup_by_key(&pending.peer)
            .and_then(|(peer_id, _)| slot.peer_crypto().get(&peer_id))
            .map(|state| state.pairwise_keys.clone())
            .expect("pairwise keys for the peer");
        let request = PacketHeader::parse(pending.resend.frame.as_slice()).unwrap();
        let keys = match request.group {
            Some(group_hint) if request.fcf.packet_type() == PacketType::GroupUnicastAckReq => {
                let group = self.groups.lookup_by_hint(&group_hint).next().unwrap();
                self.crypto
                    .derive_group_unicast_keys(&pairwise, &group.derived)
            }
            _ => pairwise,
        };
        let mut buf = [0u8; 16];
        let len = PacketBuilder::new(&mut buf)
            .mac_ack([0; 8])
            .build()
            .unwrap()
            .len();
        self.crypto
            .seal_mac_ack(&keys, &pending.ack_v, &mut buf[..len])
            .unwrap();
        buf[len - 8..len].try_into().unwrap()
    }

    /// The outstanding send a standalone MAC ack answers, found by its
    /// `ack_mic` and verified under the keys the send was sealed with.
    fn pending_answered_by(&self, ack: &[u8]) -> Option<(usize, SendReceipt, PublicKey)> {
        let header = PacketHeader::parse(ack).ok()?;
        let ack_mic = ack.get(header.mic_range.start..header.mic_range.start + 4)?;
        self.identities
            .iter()
            .enumerate()
            .find_map(|(index, slot)| {
                let slot = slot.as_ref()?;
                slot.pending_acks.iter().find_map(|(receipt, pending)| {
                    (pending.expects_ack()
                        && pending.ack_v[..4] == *ack_mic
                        && self.ack_verifies(slot, pending, ack))
                    .then_some((index, *receipt, pending.peer))
                })
            })
    }

    /// Whether `ack` carries a valid tag for `pending`: under the pairwise
    /// keys, or for a group unicast under those keys combined with the keys
    /// of a group matching the request's group hint.
    fn ack_verifies(
        &self,
        slot: &IdentitySlot<P::Identity, PEERS, ACKS, FRAME>,
        pending: &PendingAck<FRAME>,
        ack: &[u8],
    ) -> bool {
        let Some(pairwise) = self
            .peer_registry
            .lookup_by_key(&pending.peer)
            .and_then(|(peer_id, _)| slot.peer_crypto().get(&peer_id))
            .map(|state| &state.pairwise_keys)
        else {
            return false;
        };
        let request = PacketHeader::parse(pending.resend.frame.as_slice()).ok();
        match request {
            Some(request) if request.fcf.packet_type() == PacketType::GroupUnicastAckReq => {
                let Some(group_hint) = request.group else {
                    return false;
                };
                self.groups.lookup_by_hint(&group_hint).any(|group| {
                    let keys = self
                        .crypto
                        .derive_group_unicast_keys(pairwise, &group.derived);
                    self.crypto.verify_mac_ack(&keys, &pending.ack_v, ack)
                })
            }
            _ => self.crypto.verify_mac_ack(pairwise, &pending.ack_v, ack),
        }
    }

    /// Complete identity `index`'s outstanding send `receipt`, crediting
    /// the route it went out on and withdrawing anything still queued for
    /// it. `attempt` is the Route Retry count the acknowledgment echoed,
    /// when it echoed one: which attempt delivered the send.
    fn complete_pending_ack(
        &mut self,
        index: usize,
        receipt: SendReceipt,
        attempt: Option<u8>,
    ) -> Option<AckedSend> {
        let now_ms = self.clock.now_ms();
        let slot = self.identities.get_mut(index)?.as_mut()?;
        let pending = slot.pending_acks.remove(&receipt)?;
        let peer = &pending.peer;
        // A count past any this send carried was rewritten on the way.
        let latest = pending.route_retries;
        let route_retry = attempt.map_or(latest, |count| count.min(latest));
        // Only a report reads the route and the trial, so a build that reads
        // none computes neither.
        let reads_reports = cfg!(feature = "route-report-requester");
        let followed = pending
            .resend
            .source_route
            .as_ref()
            .filter(|_| reads_reports && route_retry == latest)
            .map(|hints| hints.last().copied().map_or(FarHop::Peer, FarHop::Repeater));
        // The acknowledgment of a Frame Verified: the requester
        // now holds our answer, so the counter its Verify Frame
        // carried is its baseline—unless something accepted from
        // it since has already put the window in step.
        if let Some(adoption) = pending.adopt_on_ack
            && let Some(entry) = self.rx_windows.get_mut(peer)
            && entry.replay_window.last_accepted == adoption.seen_last_accepted
        {
            entry.adopt_baseline(adoption.counter, None, now_ms);
        }
        self.peer_registry
            .confirm_route(peer, pending.cached_route_revision, now_ms);
        if !pending.reply
            && let Some((peer_id, _)) = self.peer_registry.lookup_by_key(peer)
        {
            self.peer_registry.mark_acknowledged(peer_id);
        }
        if pending.held_route_missed {
            self.peer_registry
                .note_held_outcome(peer, HeldRouteOutcome::FallbackAcked, now_ms);
        } else if pending.cached_route_revision != 0 {
            // The revision survives only while the attempt is
            // still on the route it was sent with.
            self.peer_registry
                .note_held_outcome(peer, HeldRouteOutcome::RouteAcked, now_ms);
        }
        let identity_id = LocalIdentityId(index as u8);
        // A retransmission may already be queued behind this ack.
        // Nothing downstream re-checks, so it would otherwise go out
        // after the send it belongs to has been confirmed.
        self.tx_queue.remove_all_matching(|entry| {
            entry.receipt == Some(receipt) && entry.identity_id == Some(identity_id)
        });
        if self
            .post_tx_listen
            .as_ref()
            .map(|listen| listen.identity_id == identity_id && listen.receipt == receipt)
            .unwrap_or(false)
        {
            self.post_tx_listen = None;
        }
        Some(AckedSend {
            identity_id,
            receipt,
            route_retry,
            flooded: route_retry != 0 && route_retry == pending.flooded_retry,
            trial: reads_reports
                && (pending.followed_trial || pending.provisional_route || pending.candidate_route),
            followed,
        })
    }

    /// Expire or retry pending ACK state based on `now_ms`.
    ///
    /// Infallible by design. A retransmission that finds the transmit queue
    /// full is a congestion condition, not a fault: it is put back to come due
    /// again shortly, and the sweep carries on with every other entry.
    pub fn service_pending_ack_timeouts(
        &mut self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) {
        self.expire_post_tx_listen_if_needed();

        #[derive(Clone)]
        enum Action<const FRAME: usize> {
            Retry {
                receipt: SendReceipt,
                resend: ResendRecord<FRAME>,
                not_before_ms: u64,
            },
            RouteRetry {
                receipt: SendReceipt,
                peer: PublicKey,
                resend: ResendRecord<FRAME>,
                not_before_ms: u64,
                /// The retry count this one carries.
                count: u8,
                route: RetryRoute,
                unheard_first_hop: Option<RepeaterHint>,
            },
            Timeout {
                receipt: SendReceipt,
                peer: PublicKey,
            },
            /// A repeat-confirmed send whose ladder ran out. Nobody is
            /// waiting on the outcome, so the entry just goes away.
            Abandon { receipt: SendReceipt },
            /// A send still marked `Queued` whose frame is no longer in the
            /// queue. A cancelled transmit no longer causes this—the frame
            /// stays queued until the radio answers—but no timer covers
            /// `Queued`, so whatever else loses a frame, it is retired here
            /// rather than holding its slot forever.
            Orphaned { receipt: SendReceipt },
        }

        // One action per pending entry at most, and both hold `ACKS`.
        fn push_action<const FRAME: usize, const ACKS: usize>(
            actions: &mut Vec<Action<FRAME>, ACKS>,
            action: Action<FRAME>,
        ) {
            if actions.push(action).is_err() {
                unreachable!("one action per pending entry");
            }
        }

        let now_ms = self.clock.now_ms();
        let t_frame_ms = self.radio.t_frame_ms();
        let deferred_ms = now_ms.saturating_add(RETRY_ENQUEUE_DEFER_MS);

        for index in 0..self.identities.len() {
            let identity_id = LocalIdentityId(index as u8);
            let actions = {
                let Some(slot) = self.identities[index].as_mut() else {
                    continue;
                };

                let mut actions: Vec<Action<FRAME>, ACKS> = Vec::new();
                for (receipt, pending) in slot.pending_acks.iter_mut() {
                    // The transmit path leaves a frame queued until the radio
                    // answers, cancelled or not, so a `Queued` entry with
                    // nothing queued has lost its frame.
                    if matches!(pending.state, crate::AckState::Queued { .. }) {
                        if !self.tx_queue.contains_matching(|entry| {
                            entry.receipt == Some(*receipt)
                                && entry.identity_id == Some(identity_id)
                        }) {
                            push_action(&mut actions, Action::Orphaned { receipt: *receipt });
                        }
                        continue;
                    }
                    if now_ms >= pending.ack_deadline_ms {
                        // Fails once: what a Route Retry then misses is not
                        // the provisional route's doing.
                        let provisional = core::mem::take(&mut pending.provisional_route);
                        let candidate_trial = core::mem::take(&mut pending.candidate_route);
                        pending.followed_trial |= provisional | candidate_trial;
                        if pending.expects_ack() {
                            let revision = core::mem::take(&mut pending.cached_route_revision);
                            if self
                                .peer_registry
                                .fail_route(&pending.peer, revision, now_ms)
                                == RouteFailure::Held
                            {
                                pending.held_route_missed = true;
                            }
                            if provisional {
                                self.peer_registry
                                    .fail_provisional_route(&pending.peer, now_ms);
                            }
                            if candidate_trial {
                                self.peer_registry
                                    .fail_candidate_route(&pending.peer, now_ms);
                            }
                        }
                        if !pending.expects_ack() {
                            push_action(&mut actions, Action::Abandon { receipt: *receipt });
                            continue;
                        }
                        let first_retry_earned = pending.route_retries == 0
                            && Self::can_attempt_route_retry(
                                pending,
                                provisional,
                                self.peer_registry.lookup_by_key(&pending.peer).is_some_and(
                                    |(_, peer)| {
                                        peer.heard_within(LOST_REPLY_RETRY_WINDOW_MS, now_ms)
                                    },
                                ),
                            );
                        // A first hop never heard carrying the attempt
                        // starts no candidate.
                        let unheard_first_hop = matches!(
                            pending.state,
                            crate::AckState::AwaitingForward { .. } | crate::AckState::RetryQueued
                        )
                        .then(|| pending.resend.source_route.as_ref()?.first().copied())
                        .flatten();
                        let candidate = self
                            .peer_registry
                            .route_retry_candidate(
                                &pending.peer,
                                pending.resend.source_route.as_deref(),
                                unheard_first_hop,
                                now_ms,
                            )
                            .is_some();
                        if let Some(route) = next_route_retry(
                            pending.route_retries,
                            pending.flooded_retry != 0,
                            first_retry_earned,
                            now_ms.saturating_sub(pending.sent_ms),
                            candidate,
                        ) {
                            let backoff_cap_ms = t_frame_ms;
                            let backoff_ms = if backoff_cap_ms == 0 {
                                0
                            } else {
                                u64::from(self.rng.random_range(..backoff_cap_ms.saturating_add(1)))
                            };
                            push_action(
                                &mut actions,
                                Action::RouteRetry {
                                    receipt: *receipt,
                                    peer: pending.peer,
                                    resend: pending.resend.clone(),
                                    not_before_ms: now_ms.saturating_add(backoff_ms),
                                    count: pending.route_retries.saturating_add(1),
                                    route,
                                    unheard_first_hop,
                                },
                            );
                        } else {
                            push_action(
                                &mut actions,
                                Action::Timeout {
                                    receipt: *receipt,
                                    peer: pending.peer,
                                },
                            );
                        }
                        continue;
                    }

                    if let crate::AckState::AwaitingForward {
                        confirm_deadline_ms,
                    } = pending.state
                        && now_ms >= confirm_deadline_ms
                        && pending.retries < pending.max_retries
                    {
                        pending.retries = pending.retries.saturating_add(1);
                        let backoff_cap_ms = t_frame_ms;
                        let backoff_ms = if backoff_cap_ms == 0 {
                            0
                        } else {
                            u64::from(self.rng.random_range(..backoff_cap_ms.saturating_add(1)))
                        };
                        let not_before_ms = now_ms.saturating_add(backoff_ms);
                        pending.state = crate::AckState::RetryQueued;
                        push_action(
                            &mut actions,
                            Action::Retry {
                                receipt: *receipt,
                                resend: pending.resend.clone(),
                                not_before_ms,
                            },
                        );
                    }
                }
                actions
            };

            for action in actions {
                match action {
                    Action::Retry {
                        receipt,
                        resend,
                        not_before_ms,
                    } => {
                        let queued = self.enqueue_retry(
                            resend.frame.as_slice(),
                            receipt,
                            identity_id,
                            not_before_ms,
                        );
                        if queued.is_err() {
                            // Give the rung back and look again shortly.
                            MacCounters::bump(&mut self.counters.retry_enqueue_deferred);
                            if let Some(pending) = self
                                .identity_mut(identity_id)
                                .and_then(|slot| slot.pending_ack_mut(&receipt))
                            {
                                pending.retries = pending.retries.saturating_sub(1);
                                pending.state = crate::AckState::AwaitingForward {
                                    confirm_deadline_ms: deferred_ms,
                                };
                            }
                        }
                    }
                    Action::RouteRetry {
                        receipt,
                        peer,
                        resend,
                        not_before_ms,
                        count,
                        route,
                        unheard_first_hop,
                    } => {
                        self.tx_queue.remove_all_matching(|entry| {
                            entry.receipt == Some(receipt) && entry.identity_id == Some(identity_id)
                        });
                        let max_frame = self.max_frame();
                        // Looked up again rather than carried from the
                        // decision, which saw the same table at the same
                        // time.
                        let (candidate, flood_fallback) = match route {
                            RetryRoute::Candidate { flood_fallback } => (
                                self.peer_registry.route_retry_candidate(
                                    &peer,
                                    resend.source_route.as_deref(),
                                    unheard_first_hop,
                                    now_ms,
                                ),
                                flood_fallback,
                            ),
                            RetryRoute::Flood => (None, true),
                        };
                        // A routed retry that does not fit floods instead
                        // when the send's flooded retry is unspent, and is
                        // not sent otherwise.
                        let routed = candidate.and_then(|route| {
                            self.synthesize_route_retry_resend(&peer, &resend, count, Some(route))
                                .filter(|rewritten| rewritten.frame.len() < max_frame)
                        });
                        let flooded = routed.is_none();
                        let rewritten = match routed {
                            Some(routed) => Some(routed),
                            None if flood_fallback => self
                                .synthesize_route_retry_resend(&peer, &resend, count, None)
                                .and_then(|rewritten| {
                                    // Send-time planning keeps the rewrite
                                    // within the traced limit. Should it
                                    // somehow not be, the first retry sends
                                    // the original again: repeaters would
                                    // have to drop the rewrite. A later one
                                    // is not sent, since the attempt before
                                    // it followed a candidate, not the send's
                                    // own route.
                                    if rewritten.frame.len() < max_frame {
                                        Some(rewritten)
                                    } else {
                                        MacCounters::bump(&mut self.counters.route_retry_oversize);
                                        (count == 1).then(|| resend.clone())
                                    }
                                }),
                            None => None,
                        };
                        if let Some(rewritten) = rewritten {
                            let rewritten_key = Self::confirmation_key(rewritten.frame.as_slice());
                            // The rewritten attempt crosses repeaters, so it
                            // earns the forwarded window. It is armed here, from the
                            // moment the frame becomes eligible to air, rather
                            // than left at zero for the transmit path to fill
                            // in: an unarmed deadline reads as *already
                            // expired* to both the timeout sweep and
                            // `earliest_deadline_ms`, which would retire the
                            // send—and drop the frame back out of the queue—
                            // before the retry it just scheduled ever aired.
                            let retry_deadline_ms =
                                not_before_ms.saturating_add(self.forwarded_ack_timeout_ms(
                                    Self::allowed_forward_count(rewritten.frame.as_slice()),
                                ));
                            let queued = self.enqueue_retry(
                                rewritten.frame.as_slice(),
                                receipt,
                                identity_id,
                                not_before_ms,
                            );
                            if queued.is_err() {
                                MacCounters::bump(&mut self.counters.retry_enqueue_deferred);
                            }
                            let Some(pending) = self
                                .identity_mut(identity_id)
                                .and_then(|slot| slot.pending_ack_mut(&receipt))
                            else {
                                continue;
                            };
                            if queued.is_err() {
                                // The send keeps its expired deadline and its
                                // unspent Route Retry, so the next sweep
                                // decides again once the queue has room.
                                pending.ack_deadline_ms = deferred_ms;
                                continue;
                            }
                            pending.resend = rewritten;
                            pending.route_retries = count;
                            if flooded {
                                pending.flooded_retry = count;
                            }
                            // A routed retry follows a candidate: a trial,
                            // whose failure suppresses the peer's candidates.
                            pending.candidate_route = !flooded;
                            pending.retries = 0;
                            pending.ack_deadline_ms = retry_deadline_ms;
                            pending.state = crate::AckState::RetryQueued;
                            // The rebuilt frame is a distinct forwarding
                            // identity; a repeat of the abandoned one no
                            // longer confirms this attempt.
                            pending.confirm_key = rewritten_key;
                            if !flooded {
                                self.peer_registry.spend_candidate_retry(&peer, now_ms);
                            }
                        } else {
                            if let Some(slot) = self.identity_mut(identity_id) {
                                slot.pending_acks.remove(&receipt);
                            }
                            on_event(
                                identity_id,
                                crate::MacEventRef::AckTimeout { peer, receipt },
                            );
                        }
                    }
                    Action::Timeout { receipt, peer } => {
                        if let Some(slot) = self.identity_mut(identity_id) {
                            slot.pending_acks.remove(&receipt);
                        }
                        self.tx_queue.remove_all_matching(|entry| {
                            entry.receipt == Some(receipt) && entry.identity_id == Some(identity_id)
                        });
                        on_event(
                            identity_id,
                            crate::MacEventRef::AckTimeout { peer, receipt },
                        );
                    }
                    Action::Abandon { receipt } => {
                        if let Some(slot) = self.identity_mut(identity_id) {
                            slot.pending_acks.remove(&receipt);
                        }
                        self.tx_queue.remove_all_matching(|entry| {
                            entry.receipt == Some(receipt) && entry.identity_id == Some(identity_id)
                        });
                    }
                    Action::Orphaned { receipt } => {
                        MacCounters::bump(&mut self.counters.tx_orphans_reclaimed);
                        if let Some(slot) = self.identity_mut(identity_id) {
                            slot.pending_acks.remove(&receipt);
                        }
                        on_event(
                            identity_id,
                            crate::MacEventRef::TxAbandoned {
                                identity_id,
                                receipt: Some(receipt),
                                reason: crate::TxAbandonReason::Orphaned,
                            },
                        );
                    }
                }
            }
        }
    }

    /// Cancel a pending ACK-requested send, stopping retransmissions.
    ///
    /// Removes the pending ACK entry for the given identity slot and receipt,
    /// and removes any matching entry from the transmit queue. Returns `true`
    /// if a pending ACK was found and removed.
    pub fn cancel_pending_ack(
        &mut self,
        identity_id: LocalIdentityId,
        receipt: SendReceipt,
    ) -> bool {
        let removed = self
            .identity_mut(identity_id)
            .and_then(|slot| slot.remove_pending_ack(&receipt))
            .is_some();

        // Also remove any queued retransmission for this receipt.
        self.tx_queue.remove_all_matching(|entry| {
            entry.receipt == Some(receipt) && entry.identity_id == Some(identity_id)
        });

        // Clear the post-tx listen if it was tracking this receipt.
        if let Some(listen) = &self.post_tx_listen
            && listen.identity_id == identity_id
            && listen.receipt == receipt
        {
            self.post_tx_listen = None;
        }

        removed
    }

    fn identity_and_advance(
        &mut self,
        from: LocalIdentityId,
    ) -> Result<(PublicKey, u32), SendError> {
        let slot = self.identity_mut(from).ok_or(SendError::IdentityMissing)?;
        if slot.counter_window_exhausted() {
            return Err(SendError::CounterPersistenceLag);
        }
        let source_key = *slot.identity().public_key();
        let frame_counter = slot.advance_frame_counter();
        slot.schedule_counter_persist_if_needed();
        Ok((source_key, frame_counter))
    }

    fn take_salt(&mut self, options: &SendOptions) -> Option<u16> {
        options.salt.then(|| self.rng.next_u32() as u16)
    }

    fn enforce_send_policy(
        &self,
        group: Option<&GroupKey>,
        options: &SendOptions,
        group_unicast: bool,
    ) -> Result<(), SendError> {
        let _authority = self.classify_send_authority(options, group_unicast)?;

        let Some(group) = group else {
            return Ok(());
        };
        let Some(policy) = self
            .operating_policy
            .group_policies
            .iter()
            .find(|policy| policy.group_key == *group)
        else {
            return Ok(());
        };

        if policy.require_unencrypted && options.encrypted {
            return Err(SendError::PolicyViolation);
        }
        if policy.require_full_source && !options.full_source {
            return Err(SendError::PolicyViolation);
        }
        if let Some(max_flood_hops) = policy.max_flood_hops
            && options
                .flood_hops
                .map(|hops| hops > max_flood_hops)
                .unwrap_or(false)
        {
            return Err(SendError::PolicyViolation);
        }

        Ok(())
    }

    fn classify_send_authority(
        &self,
        options: &SendOptions,
        _group_unicast: bool,
    ) -> Result<TransmitAuthority, SendError> {
        match self.operating_policy.amateur_radio_mode {
            AmateurRadioMode::Unlicensed => Ok(TransmitAuthority::Unlicensed),
            AmateurRadioMode::LicensedOnly => {
                if options.encrypted || self.operating_policy.operator_callsign.is_none() {
                    return Err(SendError::PolicyViolation);
                }
                Ok(TransmitAuthority::Amateur)
            }
            AmateurRadioMode::Hybrid => {
                if options.encrypted {
                    // Hybrid encrypted traffic must be treated as unlicensed
                    // traffic for downstream transmit-power and duty-cycle policy.
                    Ok(TransmitAuthority::Unlicensed)
                } else if self.operating_policy.operator_callsign.is_some() {
                    Ok(TransmitAuthority::Amateur)
                } else {
                    Ok(TransmitAuthority::Unlicensed)
                }
            }
        }
    }

    /// The Operator Callsign every MAC ack this node sends carries: its
    /// operator callsign, when one is configured. A node in Licensed-Only
    /// mode without one sends no ack, as it sends nothing else.
    fn ack_callsign(&self) -> Result<Option<HamAddr>, SendError> {
        let policy = &self.operating_policy;
        if policy.operator_callsign.is_none()
            && policy.amateur_radio_mode == AmateurRadioMode::LicensedOnly
        {
            return Err(SendError::PolicyViolation);
        }
        Ok(policy.operator_callsign)
    }

    /// Stop retrying a standalone ack whose acknowledgment a new send now
    /// carries as an [Ack MIC option].
    ///
    /// A routed ack retries until it hears a repeater carry it, and a
    /// repeater that overhears the option drops its queued forward of that
    /// ack, because the option's packet takes the acknowledgment the rest
    /// of the way. Left running, the ladder would read that silence as a
    /// lost ack and send it again. The new send is tracked in its own right,
    /// so its retries now cover the acknowledgment too.
    ///
    /// An ack still waiting for its first transmission is left alone: it
    /// goes out as it would have, and only what follows it is retired.
    ///
    /// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
    fn retire_ack_carried_onward(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
        ack_mic: &[u8; 4],
    ) {
        let Some(slot) = self.identity(from) else {
            return;
        };
        let carried: Vec<SendReceipt, ACKS> = slot
            .pending_acks
            .iter()
            .filter(|(_, pending)| {
                !pending.expects_ack()
                    && pending.peer == *peer
                    && !matches!(pending.state, crate::AckState::Queued { .. })
                    && Self::is_mac_ack_for(pending.resend.frame.as_slice(), ack_mic)
            })
            .map(|(receipt, _)| *receipt)
            .collect();
        for receipt in carried {
            self.cancel_pending_ack(from, receipt);
        }
    }

    /// Whether `frame` is a MAC ack acknowledging the packet `ack_mic` names.
    fn is_mac_ack_for(frame: &[u8], ack_mic: &[u8; 4]) -> bool {
        let Ok(header) = PacketHeader::parse(frame) else {
            return false;
        };
        header.packet_type() == PacketType::MacAck
            && frame
                .get(header.mic_range.clone())
                .and_then(|trailer| trailer.get(..4))
                .is_some_and(|prefix| prefix == ack_mic)
    }

    /// Queue a sealed send at `power_dbm`, or its identity's power when
    /// `None`. A send tracked for retransmission keeps the power on its
    /// pending entry, so every retry goes out at it too.
    fn enqueue_packet(
        &mut self,
        packet: UnsealedPacket<'_>,
        receipt: Option<SendReceipt>,
        identity_id: Option<LocalIdentityId>,
        not_before_ms: u64,
        power_dbm: Option<i8>,
    ) -> Result<(), SendError> {
        if packet.total_len() > self.radio.max_frame_size() {
            return Err(SendError::Build(BuildError::BufferTooSmall));
        }
        QueuedTx::try_new_with_state(
            TxPriority::Application,
            packet.as_bytes(),
            receipt,
            identity_id,
            0,
            not_before_ms,
            0,
            0,
        )
        .and_then(|entry| self.tx_queue.enqueue_entry(entry.with_power_dbm(power_dbm)))
        .map_err(|_| SendError::QueueFull)?;
        if let (Some(receipt), Some(identity_id)) = (receipt, identity_id)
            && let Some(pending) = self
                .identity_mut(identity_id)
                .and_then(|slot| slot.pending_ack_mut(&receipt))
        {
            pending.power_dbm = power_dbm;
        }
        Ok(())
    }

    /// Queue a retransmission of `identity_id`'s send `receipt`, at the
    /// power the send asked for.
    fn enqueue_retry(
        &mut self,
        frame: &[u8],
        receipt: SendReceipt,
        identity_id: LocalIdentityId,
        not_before_ms: u64,
    ) -> Result<u32, crate::CapacityError> {
        let power_dbm = self
            .identity(identity_id)
            .and_then(|slot| slot.pending_ack(&receipt))
            .and_then(|pending| pending.power_dbm);
        QueuedTx::try_new_with_state(
            TxPriority::Retry,
            frame,
            Some(receipt),
            Some(identity_id),
            0,
            not_before_ms,
            0,
            0,
        )
        .and_then(|entry| self.tx_queue.enqueue_entry(entry.with_power_dbm(power_dbm)))
    }

    /// The earliest transmit instant a send's options allow: now plus the
    /// requested [`SendOptions::tx_delay_ms`], or zero for immediate.
    fn tx_not_before_ms(&self, options: &SendOptions) -> u64 {
        options
            .tx_delay_ms
            .map(|delay| self.clock.now_ms().saturating_add(u64::from(delay)))
            .unwrap_or(0)
    }

    fn refresh_pending_resend(
        &mut self,
        from: LocalIdentityId,
        receipt: SendReceipt,
        frame: &[u8],
        source_route: Option<&[RepeaterHint]>,
        requested_flood_hops: Option<u8>,
    ) -> Result<(), SendError> {
        let resend = ResendRecord::try_new(frame, source_route)
            .map_err(|_| SendError::QueueFull)?
            .with_requested_flood_hops(requested_flood_hops);
        let pending = self
            .identity_mut(from)
            .ok_or(SendError::IdentityMissing)?
            .pending_ack_mut(&receipt)
            .ok_or(SendError::IdentityMissing)?;
        pending.resend = resend;
        Ok(())
    }

    /// Whether the frame, as built, asks a repeater to carry it: a nonzero
    /// `FHOPS_REM` nibble or a non-empty source-route option.
    ///
    /// This is the arming condition for every retry a non-acknowledged send
    /// gets: such a send is confirmed only by overhearing a repeat, so a retry
    /// is defensible if and only if the frame visibly solicits one. The
    /// question is answered by parsing the frame itself rather than by the
    /// option values the send was built from—the builder is allowed to
    /// narrow or drop what was requested, and a prediction that drifts from
    /// the wire arms a retry ladder for a frame nothing will ever repeat.
    fn frame_solicits_repeat(frame: &[u8]) -> bool {
        let Ok(header) = PacketHeader::parse(frame) else {
            return false;
        };
        if header
            .flood_hops
            .map(|hops| hops.remaining() > 0)
            .unwrap_or(false)
        {
            return true;
        }
        ParsedOptions::extract(frame, header.options_range.clone())
            .ok()
            .and_then(|options| options.source_route)
            .map(|range| !range.is_empty())
            .unwrap_or(false)
    }

    /// Optional forwarding permission alone is not a reason to retransmit a
    /// non-ACK direct send when no repeater exists to confirm it.
    fn send_requires_forwarding(&self, peer_id: PeerId, frame: &[u8]) -> bool {
        let Ok(header) = PacketHeader::parse(frame) else {
            return false;
        };
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return false;
        };
        if options.source_route.is_some_and(|route| !route.is_empty()) {
            return true;
        }
        if !Self::frame_solicits_repeat(frame) {
            return false;
        }
        match self
            .peer_registry
            .get(peer_id)
            .and_then(|peer| peer.route.as_ref())
        {
            Some(CachedRoute::Direct) => false,
            Some(CachedRoute::Flood { flood_hops, .. }) => *flood_hops > 0,
            Some(CachedRoute::Source(route)) => !route.is_empty(),
            None => true,
        }
    }

    /// Track a non-ACK send that travels through repeaters.
    ///
    /// Such a send has no acknowledgment coming, but it is not therefore
    /// unverifiable: hearing the next hop carry the frame onward says it was
    /// received, and hearing nothing says the one transmission may have been
    /// the only chance it got. The receipt is the coordinator's own—the
    /// caller asked for no tracking and gets none—and exists so the retry
    /// ladder has something to hang on.
    ///
    /// A send with no hops is left alone: there is no repeater to hear, and
    /// repeating a direct packet nobody asked to acknowledge would be noise.
    fn prepare_repeat_confirmed_send(
        &mut self,
        from: LocalIdentityId,
        peer: PublicKey,
        frame: &[u8],
        source_route: Option<&Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
        requested_flood_hops: Option<u8>,
    ) -> Result<SendReceipt, SendError> {
        let resend = ResendRecord::try_new(frame, source_route.map(|route| route.as_slice()))
            .map_err(|_| SendError::QueueFull)?
            .with_requested_flood_hops(requested_flood_hops);
        let slot = self.identity_mut(from).ok_or(SendError::IdentityMissing)?;
        let receipt = slot.next_receipt();
        slot.try_insert_pending_ack(receipt, PendingAck::repeat_only(peer, resend))
            .map_err(|_| SendError::PendingAckFull)?;
        Ok(receipt)
    }

    /// Refuse an acknowledgment-requested send to `peer` while
    /// [`MAX_ACKED_IN_FLIGHT_PER_PEER`](crate::MAX_ACKED_IN_FLIGHT_PER_PEER)
    /// already await its acknowledgment. Checked before the send spends a
    /// counter.
    fn ensure_acked_room(
        &mut self,
        from: LocalIdentityId,
        peer: &PublicKey,
    ) -> Result<(), SendError> {
        let in_flight = self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .pending_acks
            .values()
            .filter(|pending| pending.expects_ack() && pending.peer == *peer)
            .count();
        if in_flight < crate::MAX_ACKED_IN_FLIGHT_PER_PEER {
            return Ok(());
        }
        MacCounters::bump(&mut self.counters.tx_peer_in_flight_full);
        Err(SendError::PendingAckFull)
    }

    fn prepare_pending_ack(
        &mut self,
        from: LocalIdentityId,
        peer: PublicKey,
        packet: &UnsealedPacket<'_>,
        keys: &PairwiseKeys,
        options: &SendOptions,
        provisional: bool,
    ) -> Result<SendReceipt, SendError> {
        let header = PacketHeader::parse(packet.as_bytes())?;
        // Computed before sealing, while a group unicast's address block is
        // still plaintext.
        let address_block = header
            .address_block_range()
            .and_then(|range| AddressBlock::from_plaintext(&packet.as_bytes()[range]));
        let full_mac = self.crypto.packet_tag(
            &keys.k_mic,
            &header,
            packet.as_bytes(),
            address_block.as_ref(),
        )?;
        // Judged from the frame, not the requested options: whether the wait
        // for the ack includes a forwarding-confirmation phase depends on
        // whether the frame as built actually asks anyone to forward it.
        let is_forwarded = Self::frame_solicits_repeat(packet.as_bytes());
        let resend = ResendRecord::try_new(
            packet.as_bytes(),
            options.source_route.as_ref().map(|route| route.as_slice()),
        )
        .map_err(|_| SendError::QueueFull)?
        .with_requested_flood_hops(options.flood_hops);

        // A provisional route is not the peer's route: nothing a revision
        // names is credited or retired by how the send ends.
        let cached_route_revision = self
            .peer_registry
            .lookup_by_key(&peer)
            .filter(|_| !provisional)
            .filter(|(_, info)| {
                let uses_hints = matches!(info.route.as_ref(),
                    Some(CachedRoute::Source(route)) if !route.is_empty());
                let narrowed_budget = options.flood_hops.is_some_and(|requested| {
                    requested > header.flood_hops.map_or(0, |hops| hops.remaining())
                });
                options.source_route.is_none() && (uses_hints || narrowed_budget)
            })
            .map_or(0, |(_, info)| info.route_revision);
        let slot = self.identity_mut(from).ok_or(SendError::IdentityMissing)?;
        let receipt = slot.next_receipt();
        let mut pending = if is_forwarded {
            PendingAck::forwarded(full_mac, peer, resend)
        } else {
            PendingAck::direct(full_mac, peer, resend)
        };
        pending.cached_route_revision = cached_route_revision;
        pending.provisional_route = provisional;
        pending.reachability_test = options.reachability_test;
        pending.reply = options.reply;
        slot.try_insert_pending_ack(receipt, pending)
            .map_err(|_| SendError::PendingAckFull)?;
        Ok(receipt)
    }

    pub(crate) async fn derive_pairwise_keys_for_peer(
        &self,
        local_id: LocalIdentityId,
        peer_key: &PublicKey,
    ) -> Result<PairwiseKeys, SendError> {
        let (shared_secret, local_key) = {
            let slot = self.identity(local_id).ok_or(SendError::IdentityMissing)?;
            let shared_secret = match slot.identity() {
                LocalIdentity::LongTerm(identity) => identity
                    .agree(peer_key)
                    .await
                    .map_err(|_| SendError::IdentityAgreementFailed)?,
                #[cfg(feature = "software-crypto")]
                LocalIdentity::Ephemeral(identity) => identity
                    .agree(peer_key)
                    .await
                    .map_err(|_| SendError::IdentityAgreementFailed)?,
            };
            (shared_secret, *slot.identity().public_key())
        };

        Ok(self
            .crypto
            .derive_pairwise_keys(&shared_secret, &local_key, peer_key))
    }

    /// The provisional route a send to `peer_id` follows, if it may follow
    /// one ([`PeerRegistry::provisional_route`]).
    ///
    /// Only a unicast this node originates that requests an
    /// acknowledgment, and has a flood budget to carry the margin past the
    /// route's end, tries one; never a reply, and never one the caller or a
    /// hold chose a route for. One such send to a peer is in flight at a
    /// time, so a forged route costs one failure before its suppression,
    /// however many sends were waiting. Every other send, and every other
    /// rule, sees a peer with no route.
    fn provisional_send_route(
        &self,
        destination: SendDestination<'_>,
        peer_id: Option<PeerId>,
        options: &SendOptions,
    ) -> Option<&CachedRoute> {
        let SendDestination::Unicast(peer) = destination else {
            return None;
        };
        if !options.ack_requested
            || options.reply
            || options.source_route.is_some()
            || options.flood_hops.is_none_or(|hops| hops == 0)
        {
            return None;
        }
        let peer_id = peer_id?;
        let now_ms = self.clock.now_ms();
        if self.peer_registry.route_hold(peer_id, now_ms).is_some()
            || self
                .provisional_sends()
                .any(|pending| pending.peer == *peer)
        {
            return None;
        }
        self.peer_registry.provisional_route(peer_id, now_ms)
    }

    fn effective_source_route(
        &self,
        peer_id: Option<PeerId>,
        options: &SendOptions,
    ) -> Option<Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>> {
        // An explicitly supplied route that constrains no hop is the same as
        // no route at all, and must not reach the wire as an empty option.
        if let Some(route) = options.source_route.as_ref() {
            return (!route.is_empty()).then(|| route.clone());
        }

        let peer = self.peer_registry.get(peer_id?)?;
        match peer.route.as_ref() {
            Some(CachedRoute::Source(route)) => Some(route.clone()),
            _ => None,
        }
    }

    /// Whether a send to `peer_id` should carry a trace route the caller did
    /// not ask for (beacons.md § Route Learning). A trace gives the peer a
    /// path back to us, so it is spent when the peer may not hold one: we
    /// know no route to it, its latest packet had to flood to reach us, or
    /// nothing from it has reached us without flooding for
    /// [`TRACE_ROUTE_REFRESH_MS`]. Hearing a peer directly counts as such
    /// an arrival; what it does not establish is the reverse link, which is
    /// the flood allowance's concern rather than the trace's.
    fn needs_route_discovery(
        &self,
        peer_id: Option<PeerId>,
        source_route: Option<&Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
    ) -> bool {
        let Some((peer_id, peer)) = peer_id.and_then(|id| Some((id, self.peer_registry.get(id)?)))
        else {
            return true;
        };
        let routed = peer.route.is_some() || source_route.is_some_and(|route| !route.is_empty());
        let fresh = self.peer_registry.arrived_unflooded_within(
            peer_id,
            TRACE_ROUTE_REFRESH_MS,
            self.clock.now_ms(),
        );
        !routed || peer.trace_owed || !fresh
    }

    /// Whether a frame this node is about to originate gives any repeater
    /// permission to carry it.
    ///
    /// Both trace options are filled in by repeaters and by nobody else. With
    /// no flood budget and no source route, nothing on the frame lets a
    /// repeater touch it, so a trace arrives exactly as empty as it left: an
    /// option header spent on a question no one is in a position to answer,
    /// and one more option in the block than the frame needs. The receiver
    /// reads the direct link off the frame's own shape instead of out of an
    /// empty trace, which is what makes the option redundant rather than
    /// merely unanswered; see [`Mac::learn_route_for_peer`].
    ///
    /// A flood budget of zero is not permission. The field goes on the wire
    /// but no repeater may spend it, so it forwards nothing.
    ///
    /// [`Mac::queue_mac_ack_for_peer`] asks the same question of the
    /// cached route it is about to attach, before it has fields to read.
    fn frame_is_repeatable(flood_hops: Option<u8>, source_route: Option<&[RepeaterHint]>) -> bool {
        flood_hops.is_some_and(|hops| hops > 0)
            || source_route.is_some_and(|route| !route.is_empty())
    }

    /// Flood budget for a unicast send, narrowed by whatever is already known
    /// about how to reach the peer.
    ///
    /// `options.flood_hops` is a ceiling, not a target: a learned route only
    /// lowers it, and `no_flood()` still emits no flood-hop field at all. Each
    /// route form keeps the slack [`Self::route_slack`] grants beyond the
    /// flood distance it already covers. A source route covers that distance
    /// without spending flood budget, so its slack is the entire budget. A
    /// source route the caller attached is one chosen by hand, and gets no
    /// slack at all. The caller's own `route_slack`, or else a held route's
    /// allowance, replaces all of this.
    ///
    /// A budget of zero is returned as `None` rather than `Some(0)`. The two
    /// say the same thing to every reader—no repeater may carry this frame—
    /// but the field costs a byte and an FCF bit to say it, and an absent
    /// `FHOPS` is what tells the receiver it heard us directly rather than
    /// across a zero-hop flood.
    ///
    /// The result is clamped to [`MAX_FLOOD_HOPS`], the largest value the
    /// `FHOPS_REM` nibble can hold.
    fn effective_flood_hops(
        &self,
        peer_id: Option<PeerId>,
        options: &SendOptions,
        source_route: Option<&Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
    ) -> Option<u8> {
        let requested = options.flood_hops?;
        let cached = peer_id
            .and_then(|id| self.peer_registry.get(id))
            .and_then(|peer| peer.route.as_ref());
        // An empty source route is carried for provenance only; it constrains
        // no hop, so it costs nothing.
        let source_route = source_route.filter(|route| !route.is_empty());
        // A hold applies to the cached route, so it gives way to a route the
        // caller attached; the caller's own slack wins over both.
        let held_slack = options
            .source_route
            .is_none()
            .then(|| self.peer_registry.route_hold(peer_id?, self.clock.now_ms()))
            .flatten()
            .filter(|_| matches!(cached, Some(CachedRoute::Direct | CachedRoute::Source(_))))
            .map(|hold| hold.flood_hops);
        let ceiling = if let Some(slack) = options.route_slack.or(held_slack) {
            slack
        } else {
            let slack = if options
                .source_route
                .as_ref()
                .is_some_and(|route| !route.is_empty())
            {
                0
            } else {
                self.route_slack(peer_id, RouteTraffic::Send)
            };
            match (source_route, cached) {
                // A source route costs no flood budget at all—routed hops do not
                // touch `FHOPS`—so the whole budget is slack past the route's
                // end. Heard directly is the same shape: our own transmission is
                // the delivery, and any slack only buys a repeater backstop.
                (Some(_), _) | (None, Some(CachedRoute::Direct)) => slack,
                // Flooding has to cover the distance the peer was last heard from.
                (None, Some(CachedRoute::Flood { flood_hops, .. })) => {
                    flood_hops.saturating_add(slack)
                }
                // A cached source route not attached to this send (the caller
                // suppressed it) has to be flooded end to end instead.
                (None, Some(CachedRoute::Source(route))) => u8::try_from(route.len())
                    .unwrap_or(u8::MAX)
                    .saturating_add(slack),
                // Nothing known about the peer: first contact floods as asked.
                (None, None) => MAX_FLOOD_HOPS,
            }
        };

        // The ceiling arithmetic can exceed what the nibble holds (a cached
        // flood distance of 15 plus slack); an unclamped value would be
        // silently dropped by the builder, sending the frame with no flood
        // hops at all.
        let hops = requested.min(ceiling).min(MAX_FLOOD_HOPS);
        (hops > 0).then_some(hops)
    }

    /// Flood hops of slack past the end of `peer_id`'s cached route, from
    /// what is known about the route's far end; see
    /// [`established_route_slack`]. A peer with no route, or none
    /// registered, gets the slack an unmeasured route would.
    ///
    /// Only what this node originates follows a route chosen by hand to the
    /// letter; an ack's reach is never the application's choice, so a
    /// hand-set route leaves it to the route's evidence.
    fn route_slack(&self, peer_id: Option<PeerId>, traffic: RouteTraffic) -> u8 {
        let peer_retransmitted = traffic == RouteTraffic::Reack;
        let evidence = match peer_id.and_then(|id| self.peer_registry.get(id)) {
            Some(peer) => RouteEvidence {
                hand_set: traffic == RouteTraffic::Send && peer.route_hand_set,
                direct: peer.route.as_ref().and_then(CachedRoute::far_hop) == Some(FarHop::Peer),
                last_hop: peer.route_last_hop,
                peer_mobile: peer.mobile,
                peer_retransmitted,
            },
            None => RouteEvidence {
                peer_retransmitted,
                ..RouteEvidence::default()
            },
        };
        established_route_slack(evidence)
    }

    fn cache_peer_crypto(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        pairwise_keys: PairwiseKeys,
    ) -> Result<(), SendError> {
        let slot = self
            .identity_mut(local_id)
            .ok_or(SendError::IdentityMissing)?;
        if slot.peer_crypto().get(&peer_id).is_some() {
            return Ok(());
        }
        slot.peer_crypto_mut()
            .insert(peer_id, crate::peers::PeerCryptoState { pairwise_keys })
            .map_err(|_| SendError::QueueFull)?;
        Ok(())
    }

    async fn ensure_peer_crypto(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
    ) -> Result<PairwiseKeys, SendError> {
        if let Some(keys) = self
            .identity(local_id)
            .and_then(|slot| slot.peer_crypto().get(&peer_id))
            .map(|state| state.pairwise_keys.clone())
        {
            return Ok(keys);
        }

        let peer_key = self
            .peer_registry
            .get(peer_id)
            .ok_or(SendError::PeerMissing)?
            .public_key;
        let pairwise_keys = self
            .derive_pairwise_keys_for_peer(local_id, &peer_key)
            .await?;
        self.cache_peer_crypto(local_id, peer_id, pairwise_keys.clone())?;
        Ok(pairwise_keys)
    }

    fn insert_identity(
        &mut self,
        identity: LocalIdentity<P::Identity>,
        pfs_parent: Option<LocalIdentityId>,
    ) -> Result<LocalIdentityId, CapacityError> {
        // Identity ids are slot indices carried in a `u8`.
        const { assert!(IDENTITIES <= u8::MAX as usize + 1) };
        let initial_frame_counter = nonzero_initial_frame_counter(self.rng.next_u32());

        if let Some((index, slot)) = self
            .identities
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
        {
            *slot = Some(IdentitySlot::new(
                identity,
                initial_frame_counter,
                pfs_parent,
            ));
            return Ok(LocalIdentityId(index as u8));
        }

        let next_id = self.identities.len();
        self.identities
            .push(Some(IdentitySlot::new(
                identity,
                initial_frame_counter,
                pfs_parent,
            )))
            .map_err(|_| CapacityError)?;
        Ok(LocalIdentityId(next_id as u8))
    }

    /// A received frame's full S2V output, V, which its acknowledgment's
    /// tag is bound to.
    /// The full S2V output `V` of a frame that has just opened, which its
    /// MAC ack binds to.
    fn received_ack_v(
        &self,
        buf: &[u8],
        header: &PacketHeader,
        address_block: Option<&AddressBlock>,
        keys: &PairwiseKeys,
    ) -> [u8; 16] {
        // The frame opened with these same inputs, so this cannot fail.
        self.crypto
            .packet_tag(&keys.k_mic, header, buf, address_block)
            .unwrap_or_else(|_| {
                debug_assert!(false, "an opened frame's tag must recompute");
                [0; 16]
            })
    }

    /// Accept a unicast or group-unicast frame into its sender's window,
    /// returning how it stood against the window, or `None` when the window
    /// refuses it.
    fn accept_unicast_replay(
        &mut self,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
    ) -> Option<RxAcceptance> {
        let (counter, mic) = Self::replay_metadata(header, frame)?;
        let now_ms = self.clock.now_ms();
        let entry = self.judging_rx_window(peer_id, now_ms)?;
        if entry.replay_window.check(counter, mic, now_ms) != ReplayVerdict::Accept {
            return None;
        }
        Some(entry.accept(counter, mic, now_ms))
    }

    fn unicast_replay_verdict(
        &mut self,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
    ) -> Option<ReplayVerdict> {
        let (counter, mic) = Self::replay_metadata(header, frame)?;
        let now_ms = self.clock.now_ms();
        self.judging_rx_window(peer_id, now_ms)
            .map(|entry| entry.replay_window.check(counter, mic, now_ms))
    }

    /// Whether an exact duplicate is eligible for its first ACK or a paced re-ACK.
    ///
    /// The holdoff is one forwarding-confirmation window: flood copies of a
    /// single transmission arrive within it, while a sender that lost its
    /// ack cannot have retransmitted before it lapsed.
    fn can_acknowledge_unicast_duplicate(
        &self,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
    ) -> bool {
        let Some((counter, mic)) = Self::replay_metadata(header, frame) else {
            return false;
        };
        let now_ms = self.clock.now_ms();
        let holdoff_ms = self.forward_confirm_timeout_ms();
        self.rx_window(peer_id).is_some_and(|entry| {
            entry
                .replay_window
                .can_acknowledge_duplicate(counter, mic, now_ms, holdoff_ms)
        })
    }

    /// Which copy an eligible duplicate is ([`AckOccasion`]).
    ///
    /// A copy whose original was accepted but never acknowledged gets its
    /// first ack. A Route Retry of one already acknowledged says that ack
    /// was lost, since the sender sends one only after its whole ack
    /// timeout, so the re-ack floods rather than follow the route the lost
    /// one took. The route itself stays, held in doubt
    /// ([`PeerRegistry::doubt_route`]): Route Retry is a dynamic option on a
    /// copy anyone can resend, so by itself it retires nothing. Any other
    /// late copy may cross an ack still on its way.
    fn duplicate_ack_occasion(
        &self,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
    ) -> AckOccasion {
        let Some((counter, mic)) = Self::replay_metadata(header, frame) else {
            return AckOccasion::First;
        };
        let now_ms = self.clock.now_ms();
        let acknowledged = self.rx_window(peer_id).is_some_and(|entry| {
            entry
                .replay_window
                .duplicate_was_acknowledged(counter, mic, now_ms)
        });
        if !acknowledged {
            return AckOccasion::First;
        }
        let route_retry = ParsedOptions::extract(frame, header.options_range.clone())
            .is_ok_and(|options| options.route_retry());
        if !route_retry {
            return AckOccasion::Repeat;
        }
        AckOccasion::LostReply
    }

    /// Acknowledge a received frame: with a Route Report when `report`
    /// says the frame is a Route Report Request one may answer, and with a
    /// MAC ack otherwise, or when the report cannot go (UEP-0016
    /// § Answering a Request). Never both. Acknowledgment is recorded only
    /// once something was actually queued.
    ///
    /// An [`AckOccasion::Repeat`] keeps the route's slack whatever its
    /// evidence says: no ack has reached the sender yet. An
    /// [`AckOccasion::LostReply`] ignores any cached route and floods
    /// instead ([`Self::received_ack_route`]), and leaves the route in
    /// doubt for the peer's next frame to settle.
    #[allow(
        clippy::too_many_arguments,
        reason = "each comes from a different part of the reception being acknowledged"
    )]
    fn queue_received_mac_ack(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        ack_trailer: AckTrailer<'_>,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        occasion: AckOccasion,
        report: Option<ReportContext<'_>>,
    ) {
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        let answering = self.reply_deadline(rx);
        if occasion == AckOccasion::LostReply {
            self.peer_registry.doubt_route(peer_id);
        }
        // A session key answers for nothing but Meet, and a Request is a
        // MAC command: it gets the bare ack it always did.
        let reported = match (report, ack_trailer) {
            (Some(report), AckTrailer::Sealed { v, keys })
                if crate::route_reports::is_route_report_request(report.payload)
                    && !self.answers_meet_only(local_id) =>
            {
                let sent = self
                    .queue_route_report(
                        local_id, peer_id, &v, keys, report, frame, header, &options, rx, occasion,
                        answering,
                    )
                    .is_some();
                MacCounters::bump(if sent {
                    &mut self.counters.route_reports_sent
                } else {
                    &mut self.counters.route_report_fallbacks
                });
                sent
            }
            _ => false,
        };
        let queued = reported || {
            let route = self.received_ack_route(peer_id, frame, header, &options, occasion);
            let requires_forwarding = route.requires_forwarding;
            let mut buf = [0u8; FRAME];
            match self.build_mac_ack(&mut buf, ack_trailer, &route, options.route_retry_count) {
                Ok(ack) => self
                    .enqueue_reply(local_id, peer_id, ack, requires_forwarding, answering)
                    .is_ok(),
                Err(_) => false,
            }
        };
        if queued && let Some((counter, mic)) = Self::replay_metadata(header, frame) {
            let now_ms = self.clock.now_ms();
            if let Some(key) = self.peer_registry.get(peer_id).map(|info| info.public_key)
                && let Some(entry) = self.rx_windows.get_mut(&key)
            {
                entry.replay_window.mark_ack_queued(counter, mic, now_ms);
            }
        }
    }

    /// Queue a Route Report about the received `frame`, a Route Report
    /// Request, in place of its MAC ack (UEP-0016 § Answering a Request).
    /// `None` when it cannot go, and the MAC ack goes instead.
    ///
    /// The report names the request by an Ack MIC option, is sealed under
    /// the keys, group, and session that opened it, and travels exactly as
    /// the ack would have ([`Self::received_ack_route`]), taking the
    /// immediate slot the ack would have taken. It describes this copy
    /// alone, so a duplicate gets a fresh one built from its own reception;
    /// at most one goes about a duplicate per `10 × T_frame`.
    ///
    /// A report that does not fit drops its own trace, and then gives way
    /// to the ack. So does one whose frame counter no committed reservation
    /// covers: it would be held back until one did, long past the moment
    /// it answers. That one schedules the reservation for the next.
    ///
    /// Kept out of line so that the frames it builds stay off the receive
    /// path's stack.
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "each comes from a different part of the reception being answered"
    )]
    fn queue_route_report(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        ack_v: &[u8; 16],
        keys: &PairwiseKeys,
        report: ReportContext<'_>,
        frame: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        rx: &RxInfo,
        occasion: AckOccasion,
        answering: Option<u64>,
    ) -> Option<()> {
        let now_ms = self.clock.now_ms();
        let duplicate_interval_ms =
            DUPLICATE_REPORT_INTERVAL_T_FRAMES.saturating_mul(u64::from(self.radio.t_frame_ms()));
        if !report.accepted
            && self
                .last_duplicate_report_ms
                .is_some_and(|last| now_ms < last.saturating_add(duplicate_interval_ms))
        {
            return None;
        }
        let slot = self.identity_mut(local_id)?;
        if !slot.counter_reserved(slot.frame_counter()) {
            // A node that sends nothing else would never hold one: ask for
            // the reservation, so the next request finds it.
            slot.schedule_counter_persist_if_needed();
            return None;
        }
        let source = *slot.identity().public_key();
        let peer_hint = self.peer_registry.get(peer_id)?.public_key.hint();
        let target = match report.group {
            Some(group) => SendTarget::GroupUnicast {
                group: group.group_hint,
                dst: peer_hint,
            },
            None => SendTarget::Unicast(peer_hint),
        };
        let route = self.received_ack_route(peer_id, frame, header, options, occasion);
        let requires_forwarding = route.requires_forwarding;
        let mut ack_mic = [0u8; 4];
        ack_mic.copy_from_slice(&ack_v[..4]);
        let mut shape = SendShape {
            full_source: false,
            ack_requested: false,
            encrypted: self.response_options().encrypted,
            // The request's MIC size, as for an Echo Response: a session's
            // frames carry its short MIC.
            mic_size: header
                .sec_info
                .and_then(|info| info.scf.mic_size().ok())
                .unwrap_or(umsh_core::MicSize::Mic16),
            salted: false,
            flood_hops: (route.flood_hops > 0).then_some(route.flood_hops),
            source_route: match route.source_route {
                Some(hints) => Some(Vec::from_slice(hints).ok()?),
                None => None,
            },
            operator_callsign: self.ack_callsign().ok()?,
            trace: route.trace,
            ack_mic: Some(ack_mic),
            // A report, like the ack it stands in for, carries no Region
            // option (UEP-0016 § Routing Acknowledgments).
            regions: RegionList::new(),
            route_retry: false,
            signed: false,
            provisional: false,
        };
        let copy = umsh_core::route_report::ReportedCopy {
            signal: hop_signal(rx),
            fhops: header.flood_hops,
            accepted: report.accepted,
            options: frame.get(header.options_range.clone())?,
        };
        let mut payload = [0u8; FRAME];
        payload[0] = PayloadType::MacCommand as u8;
        let mut buf = [0u8; FRAME];
        // The room the report has is what the frame leaves around it; a
        // report that does not fit drops its own trace before giving up.
        let len = loop {
            let base = build_shaped(target, &source, &shape, 0, None, &payload[..1], &mut buf)
                .ok()?
                .len();
            let room = self.shape_limit(&shape).saturating_sub(base);
            let out = &mut payload[1..];
            let room = room.min(out.len());
            if let Some(len) = copy.encode(&mut out[..room]) {
                break 1 + len;
            }
            if !shape.trace {
                return None;
            }
            shape.trace = false;
        };
        let (_, frame_counter) = self.identity_and_advance(local_id).ok()?;
        let ShapedFrame::Secured(mut packet) = build_shaped(
            target,
            &source,
            &shape,
            frame_counter,
            None,
            &payload[..len],
            &mut buf,
        )
        .ok()?
        else {
            return None;
        };
        match report.group {
            Some(group) => self
                .crypto
                .seal_group_unicast_packet(&mut packet, keys, group)
                .map(drop)
                .ok()?,
            None => self.crypto.seal_packet(&mut packet, keys).map(drop).ok()?,
        }
        self.enqueue_reply(
            local_id,
            peer_id,
            packet.as_bytes(),
            requires_forwarding,
            answering,
        )
        .ok()?;
        if !report.accepted {
            self.last_duplicate_report_ms = Some(now_ms);
        }
        Some(())
    }

    /// Take note of a packet just accepted from `peer_id` for unsolicited
    /// Route Reports (UEP-0016 § Unsolicited Reports).
    ///
    /// A Route Report Request or a Route Report is the peer's sign that it
    /// reads reports. A Request that asked for no acknowledgment is
    /// answered with an unsolicited report about this copy: the request
    /// is itself that sign, so only the peer's pacing holds it back, and
    /// that one report is all it draws. Any other packet from a peer that
    /// reads reports is remembered along the path
    /// this copy took, when that path can be compared at all, so that a
    /// later copy that came a better way can be described
    /// ([`Self::consider_unsolicited_report`]).
    ///
    /// Kept out of line, as [`Self::queue_route_report`] is.
    #[cfg(feature = "route-reports-unsolicited")]
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "each comes from a different part of the reception noted"
    )]
    fn note_accepted_for_reports(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        peer_key: &PublicKey,
        group: Option<&GroupKey>,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        payload: &[u8],
    ) {
        let now_ms = self.clock.now_ms();
        let request = crate::route_reports::is_route_report_request(payload);
        if request || crate::route_reports::is_route_report(payload) {
            self.unsolicited_reports.note_implementer(peer_id, now_ms);
        }
        // A copy replayed from a store is no reception worth describing,
        // and a session key answers nothing but Meet.
        if rx.buffered.is_some() || self.answers_meet_only(local_id) {
            return;
        }
        let Some(mic) = Self::report_mic(header, frame) else {
            return;
        };
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        if request && !header.ack_requested() {
            // A Request that asked for no ack draws at most one report, this
            // one, so it is not remembered for a later copy to draw another.
            if options
                .source_route
                .as_ref()
                .is_none_or(|route| route.is_empty())
                && self.unsolicited_reports.may_send_to(peer_id, now_ms)
                && self.queue_unsolicited_report(local_id, peer_key, group, frame, header, rx, true)
            {
                self.unsolicited_reports.note_sent(peer_id, now_ms);
            }
            return;
        }
        if let Some(path) =
            crate::unsolicited_reports::CopyPath::of(frame, header, &options, hop_signal(rx))
            && self.unsolicited_reports.reads_reports(peer_id, now_ms)
        {
            self.unsolicited_reports
                .note_packet(peer_id, mic, path, now_ms);
        }
    }

    /// Describe a later copy of a packet already accepted from `peer_id` in
    /// an unsolicited Route Report, when it came a strictly better way than
    /// the best copy described so far (UEP-0016 § Unsolicited Reports).
    ///
    /// The copy is an authenticated duplicate no more than eight counters
    /// behind, which every caller has established, accepted within the
    /// last five minutes, with no Source Route hints left and a complete
    /// trace. At most two reports go about one packet, and two to one peer
    /// in ten minutes, and only to a peer that reads them. `solicited` says
    /// a solicited report about this copy already went: nothing more is
    /// sent, but the copy now counts as described.
    ///
    /// Kept out of line, as [`Self::queue_route_report`] is.
    #[cfg(feature = "route-reports-unsolicited")]
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "each comes from a different part of the reception described"
    )]
    fn consider_unsolicited_report(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        peer_key: &PublicKey,
        group: Option<&GroupKey>,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        solicited: bool,
    ) {
        if rx.buffered.is_some() || self.answers_meet_only(local_id) {
            return;
        }
        let now_ms = self.clock.now_ms();
        let (Some((counter, mic)), Some(mic4)) = (
            Self::replay_metadata(header, frame),
            Self::report_mic(header, frame),
        ) else {
            return;
        };
        let fresh = self
            .rx_window(peer_id)
            .and_then(|entry| entry.replay_window.duplicate_age_ms(counter, mic, now_ms))
            .is_some_and(|age| age <= umsh_crypto::replay::REPLAY_STALE_MS);
        if !fresh {
            return;
        }
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        let Some(path) =
            crate::unsolicited_reports::CopyPath::of(frame, header, &options, hop_signal(rx))
        else {
            return;
        };
        let reports = &mut self.unsolicited_reports;
        if solicited {
            reports.note_described(peer_id, mic4, path, false, now_ms);
            return;
        }
        if !reports.improves(peer_id, mic4, path) || !reports.may_send_to(peer_id, now_ms) {
            return;
        }
        if self.queue_unsolicited_report(local_id, peer_key, group, frame, header, rx, false) {
            self.unsolicited_reports
                .note_described(peer_id, mic4, path, true, now_ms);
        }
    }

    /// The first four bytes of a packet's MIC, by which every copy of it is
    /// told apart from other packets.
    #[cfg(feature = "route-reports-unsolicited")]
    fn report_mic(header: &PacketHeader, frame: &[u8]) -> Option<[u8; 4]> {
        let (_, mic) = Self::replay_metadata(header, frame)?;
        mic.get(..4)?.try_into().ok()
    }

    /// Queue an unsolicited Route Report to `peer` about the received copy
    /// `frame` (UEP-0016 § Unsolicited Reports). Returns whether it was
    /// queued.
    ///
    /// It names no packet: it carries no Ack MIC option, and asks for no
    /// acknowledgment. It is sealed as the copy was, from the identity it
    /// reached and through `group` when it was a group unicast, and goes as
    /// any unicast of this node's to the peer does, routed by what this
    /// node knows of the way there and sensing the channel first. A report
    /// that does not fit the room that leaves is not sent.
    ///
    /// Kept out of line, as [`Self::queue_route_report`] is.
    #[cfg(feature = "route-reports-unsolicited")]
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "each comes from a different part of the reception described"
    )]
    fn queue_unsolicited_report(
        &mut self,
        local_id: LocalIdentityId,
        peer: &PublicKey,
        group: Option<&GroupKey>,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        accepted: bool,
    ) -> bool {
        let mut options = self.response_options();
        // The packet's MIC size, as for a solicited report.
        if let Some(mic_size) = header.sec_info.and_then(|info| info.scf.mic_size().ok()) {
            options = options.with_mic_size(mic_size);
        }
        let destination = match group {
            Some(group) => SendDestination::GroupUnicast { peer, group },
            None => SendDestination::Unicast(peer),
        };
        let Ok(capacity) = self.payload_capacity(local_id, destination, &options) else {
            return false;
        };
        let Some(echo) = frame.get(header.options_range.clone()) else {
            return false;
        };
        let copy = umsh_core::route_report::ReportedCopy {
            signal: hop_signal(rx),
            fhops: header.flood_hops,
            accepted,
            options: echo,
        };
        let mut payload = [0u8; FRAME];
        payload[0] = PayloadType::MacCommand as u8;
        let room = capacity.clamp(1, FRAME);
        let Some(len) = copy.encode(&mut payload[1..room]) else {
            return false;
        };
        let payload = &payload[..1 + len];
        let queued = self
            .queue_secured_unicast(local_id, peer, group, payload, &options)
            .is_ok();
        if queued {
            MacCounters::bump(&mut self.counters.unsolicited_route_reports_sent);
        }
        queued
    }

    /// Accept a frame the window admits, and settle our counter-resync
    /// probe if it is the Echo Response that answers it.
    ///
    /// An answer within the window sets the peer's baseline as one outside
    /// it does: every counter at or before the answer's is spent from here
    /// on, so the frame that prompted the probe stays dropped. As outside
    /// the window, an answer that comes after something accepted from the
    /// peer has put the window in step settles the probe and moves nothing.
    fn accept_counter_resync_response(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
        payload: &[u8],
    ) -> Option<RxAcceptance> {
        let seen = self
            .rx_window(peer_id)
            .map(|entry| entry.replay_window.last_accepted);
        let acceptance = self.accept_unicast_replay(peer_id, header, frame);
        let probe = self.take_counter_resync_probe(local_id, peer_id, payload);
        if let Some(probe) = probe
            && acceptance.is_some()
            && seen == Some(probe.seen_last_accepted)
            && let Some((counter, _)) = Self::replay_metadata(header, frame)
        {
            self.close_rx_window_behind(peer_id, counter);
        }
        acceptance
    }

    /// Spend every counter at or before `counter`, accepted within the
    /// window, as the baseline a counter resynchronization sets.
    fn close_rx_window_behind(&mut self, peer_id: PeerId, counter: u32) {
        let now_ms = self.clock.now_ms();
        if let Some(entry) = self.judging_rx_window(peer_id, now_ms) {
            entry.close_behind(counter, now_ms);
        }
    }

    /// Adopt the counter of an Echo Response outside the window that
    /// answers our counter-resync probe as the peer's new baseline—unless
    /// something accepted from the peer since the probe went out has
    /// already put the window in step, when adopting would roll it back
    /// and re-admit what was accepted.
    fn adopt_counter_resync_response(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
        payload: &[u8],
    ) -> ProbeAnswer {
        let Some((counter, mic)) = Self::replay_metadata(header, frame) else {
            return ProbeAnswer::NotOurs;
        };
        let Some(probe) = self.take_counter_resync_probe(local_id, peer_id, payload) else {
            return ProbeAnswer::NotOurs;
        };
        if self
            .rx_window(peer_id)
            .is_none_or(|entry| entry.replay_window.last_accepted != probe.seen_last_accepted)
        {
            return ProbeAnswer::InStep;
        }
        if self.adopt_rx_baseline(peer_id, counter, Some(mic)) {
            ProbeAnswer::Adopted
        } else {
            ProbeAnswer::InStep
        }
    }

    /// Remove and return our pending counter-resync probe to `peer_id` if
    /// `payload` is the Echo Response that echoes its nonce.
    fn take_counter_resync_probe(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        payload: &[u8],
    ) -> Option<PendingCounterResync> {
        let nonce = Self::echo_response_nonce(payload)?;
        let slot = self.identity_mut(local_id)?;
        if slot.pending_counter_resync().get(&peer_id)?.nonce != nonce {
            return None;
        }
        slot.pending_counter_resync_mut().remove(&peer_id)
    }

    /// Make `counter` the peer's new baseline, whatever it is relative to
    /// the old one, and write it at the next pass so it survives a reboot.
    /// With `mic`, the frame that carried it is accepted too, so its later
    /// copies are recognized as duplicates.
    fn adopt_rx_baseline(&mut self, peer_id: PeerId, counter: u32, mic: Option<&[u8]>) -> bool {
        let now_ms = self.clock.now_ms();
        let Some(entry) = self.judging_rx_window(peer_id, now_ms) else {
            return false;
        };
        entry.adopt_baseline(counter, mic, now_ms);
        true
    }

    /// What to do with an authenticated frame from a known peer whose
    /// counter the window refused, outside it or stale.
    ///
    /// A copy of a frame the window still holds, same counter and MIC, is
    /// only late, and is dropped. Any other means the two ends disagree
    /// about the peer's counter, whatever the gap: one asking for an ack is
    /// held while its sender vouches for it, and any other prompts an Echo
    /// Request, at most one every [`COUNTER_RESYNC_REQUEST_RETRY_MS`].
    fn refused_frame_action(
        &self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
    ) -> RefusedFrame {
        let now_ms = self.clock.now_ms();
        let held = Self::replay_metadata(header, frame).is_some_and(|(counter, mic)| {
            self.rx_window(peer_id).is_some_and(|entry| {
                entry
                    .replay_window
                    .duplicate_age_ms(counter, mic, now_ms)
                    .is_some()
            })
        });
        if held {
            RefusedFrame::Drop
        } else if header.ack_requested() {
            RefusedFrame::Hold
        } else if self.counter_resync_due(local_id, peer_id, now_ms) {
            RefusedFrame::Probe
        } else {
            RefusedFrame::Drop
        }
    }

    /// Whether a counter-resynchronization probe to `peer_id` may go out
    /// at `now_ms`.
    fn counter_resync_due(&self, local_id: LocalIdentityId, peer_id: PeerId, now_ms: u64) -> bool {
        self.identity(local_id).is_some_and(|slot| {
            slot.pending_counter_resync()
                .get(&peer_id)
                .is_none_or(|pending| {
                    now_ms.saturating_sub(pending.requested_ms) >= COUNTER_RESYNC_REQUEST_RETRY_MS
                })
        })
    }

    /// Answer an Echo Request whose counter the window refused, ahead of
    /// the probe it prompted. When each end is outside the other's window,
    /// each refuses the other's probe; answering is what lets the asker
    /// adopt a baseline, and its answer to our own probe then lands inside
    /// the window this sets. Nothing else of the frame is taken: it is not
    /// delivered and moves no baseline.
    async fn answer_refused_echo_request(
        &mut self,
        local_id: LocalIdentityId,
        peer_key: PublicKey,
        carriage: ReplyCarriage<'_>,
        header: &PacketHeader,
        original: &[u8],
        payload: &[u8],
    ) {
        let Some(data) = Self::echo_request_data(payload) else {
            return;
        };
        let response = Self::build_mac_command_payload(MAC_COMMAND_ECHO_RESPONSE_ID, data);
        let options = self.echo_response_options(original, header);
        let _ = self
            .send_response(local_id, &peer_key, carriage, response.as_slice(), &options)
            .await;
    }

    /// The nonce a Verify Frame for a held frame carries, and that its
    /// Frame Verified has to echo.
    ///
    /// Derived rather than stored. The boot key makes it unpredictable.
    /// The held frame's S2V output ties it to that frame, so a different frame
    /// held in its place gets a nonce of its own. The window the frame
    /// failed against ties it to this exchange: a Frame Verified moves that
    /// window, so one recorded from an earlier exchange cannot release the
    /// same frame replayed later.
    fn verify_nonce(&mut self, peer_id: PeerId, ack_v: &[u8; 16]) -> Option<u32> {
        let verify_key = *self.verify_key.get_or_insert_with(|| {
            let mut key = [0u8; 32];
            self.rng.fill_bytes(&mut key);
            key
        });
        let window = &self.rx_window(peer_id)?.replay_window;
        Some(derive_verify_nonce(
            &self.crypto,
            &verify_key,
            ack_v,
            window,
        ))
    }

    /// How long a frame stays held waiting for its Frame Verified: the
    /// longest ladder this MAC would run that answer through, a forwarded
    /// wait at the full flood budget and the same again for each of its
    /// Route Retries.
    fn verify_hold_ms(&self) -> u64 {
        self.forwarded_ack_timeout_ms(MAX_FLOOD_HOPS)
            .saturating_mul(1 + u64::from(ROUTE_RETRIES_PER_SEND))
    }

    fn expire_held_frames(&mut self, now_ms: u64) {
        self.held_frames
            .retain(|held| held.released || now_ms < held.expires_ms);
    }

    /// Hold an acknowledgment-requested frame whose counter fell outside
    /// the window, and ask its sender to vouch for it with a Verify Frame.
    ///
    /// Returns whether the frame is held. A later copy of a held frame asks
    /// again once [`COUNTER_RESYNC_REQUEST_RETRY_MS`] has passed, with the
    /// same nonce, since the nonce comes from the frame. A different frame
    /// from the same peer is dropped inside that interval and takes the held
    /// frame's place after it.
    #[allow(clippy::too_many_arguments)]
    async fn hold_and_verify(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        peer_key: PublicKey,
        carriage: ReplyCarriage<'_>,
        frame: &[u8],
        payload_type: Option<u8>,
        ack_v: [u8; 16],
        rx: &RxInfo,
        received_at_ms: u64,
    ) -> bool {
        #[cfg(not(feature = "payload-admission"))]
        let _ = payload_type;
        let now_ms = self.clock.now_ms();
        self.expire_held_frames(now_ms);
        if let Some(held) = self
            .held_frames
            .iter()
            .find(|held| held.local_id == local_id && held.peer_id == peer_id)
            && now_ms.saturating_sub(held.verify_sent_ms) < COUNTER_RESYNC_REQUEST_RETRY_MS
        {
            return held.ack_v == ack_v;
        }
        let Some(nonce) = self.verify_nonce(peer_id, &ack_v) else {
            return false;
        };
        let payload = Self::resync_command_payload(MAC_COMMAND_VERIFY_FRAME_ID, nonce);
        let mut ack_mic = [0u8; 4];
        ack_mic.copy_from_slice(&ack_v[..4]);
        let options = self.response_options().with_ack_mic(ack_mic);
        if self
            .send_response(local_id, &peer_key, carriage, &payload, &options)
            .await
            .is_err()
        {
            return false;
        }
        // Copied only now, so the copy is never part of the state carried
        // across the send.
        let Ok(stored) = Vec::from_slice(frame) else {
            return false;
        };
        let held = HeldFrame {
            local_id,
            peer_id,
            ack_v,
            frame: stored,
            #[cfg(feature = "payload-admission")]
            payload_type,
            rx: *rx,
            received_at_ms,
            verify_sent_ms: now_ms,
            expires_ms: now_ms.saturating_add(self.verify_hold_ms()),
            released: false,
        };
        let index = self
            .held_frames
            .iter()
            .position(|held| held.local_id == local_id && held.peer_id == peer_id)
            .or_else(|| {
                self.held_frames.is_full().then(|| {
                    self.held_frames
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, held)| held.verify_sent_ms)
                        .map_or(0, |(index, _)| index)
                })
            });
        match index {
            Some(index) => self.held_frames[index] = held,
            None => {
                let _ = self.held_frames.push(held);
            }
        }
        true
    }

    /// Settle a Frame Verified, releasing the held frame it vouches for.
    ///
    /// It must echo the nonce of a frame still held from its sender. Its
    /// counter then becomes the sender's baseline—accepted as usual when it
    /// falls in the window, adopted outright when not—and the held frame is
    /// released for delivery. Anything else is refused, and so never
    /// acknowledged: the sender reports the frame it vouched for as failed
    /// rather than delivered.
    fn accept_frame_verified(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        header: &PacketHeader,
        frame: &[u8],
        nonce: u32,
    ) -> bool {
        let now_ms = self.clock.now_ms();
        self.expire_held_frames(now_ms);
        let Some(index) = self.held_frames.iter().position(|held| {
            held.local_id == local_id && held.peer_id == peer_id && !held.released
        }) else {
            return false;
        };
        let ack_v = self.held_frames[index].ack_v;
        if self.verify_nonce(peer_id, &ack_v) != Some(nonce) {
            return false;
        }
        // Room may have gone while the frame waited. Declined now, the
        // Frame Verified goes unacknowledged and the frame stays held for
        // the sender's next one.
        #[cfg(feature = "payload-admission")]
        if !self.admits_payload_type(self.held_frames[index].payload_type) {
            MacCounters::bump(&mut self.counters.rx_delivery_refused);
            return false;
        }
        let Some((counter, mic)) = Self::replay_metadata(header, frame) else {
            return false;
        };
        let accepted = match self.unicast_replay_verdict(peer_id, header, frame) {
            Some(ReplayVerdict::Accept) => {
                let accepted = self.accept_unicast_replay(peer_id, header, frame).is_some();
                if accepted {
                    self.close_rx_window_behind(peer_id, counter);
                }
                accepted
            }
            Some(_) => self.adopt_rx_baseline(peer_id, counter, Some(mic)),
            None => false,
        };
        if accepted {
            self.held_frames[index].released = true;
        }
        accepted
    }

    /// Take the frame a Frame Verified released, copying it into `buf`.
    fn take_released_frame(&mut self, buf: &mut [u8; FRAME]) -> Option<ReleasedFrame> {
        let index = self.held_frames.iter().position(|held| held.released)?;
        let held = self.held_frames.swap_remove(index);
        let len = held.frame.len();
        buf[..len].copy_from_slice(&held.frame);
        Some(ReleasedFrame {
            local_id: held.local_id,
            peer_id: held.peer_id,
            len,
            rx: held.rx,
            received_at_ms: held.received_at_ms,
        })
    }

    /// Answer a Verify Frame: vouch for the send it names, if that send is
    /// still awaiting acknowledgment, with a Frame Verified that carries the
    /// send to its outcome from here on.
    ///
    /// Inside the window the Verify Frame's counter is treated as usual:
    /// accepted, or dropped as a replay. Outside it the request is answered
    /// anyway—naming a send still outstanding is what shows it fresh—and its
    /// counter waits to become the requester's baseline until the Frame
    /// Verified is acknowledged. Returns whether the Verify Frame was taken,
    /// answered or not.
    #[allow(clippy::too_many_arguments)]
    async fn answer_verify_frame(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        peer_key: PublicKey,
        carriage: ReplyCarriage<'_>,
        header: &PacketHeader,
        frame: &[u8],
        original: &[u8],
        nonce: u32,
    ) -> bool {
        let Some((counter, _)) = Self::replay_metadata(header, frame) else {
            return false;
        };
        let adopt_on_ack = match self.unicast_replay_verdict(peer_id, header, frame) {
            Some(ReplayVerdict::Accept) => {
                let _ = self.accept_unicast_replay(peer_id, header, frame);
                None
            }
            Some(ReplayVerdict::OutOfWindow | ReplayVerdict::Stale) => {
                self.rx_window(peer_id).map(|entry| RxBaselineAdoption {
                    counter,
                    seen_last_accepted: entry.replay_window.last_accepted,
                })
            }
            Some(ReplayVerdict::Replay) | None => return false,
        };
        let Some(named) = ack_mic_option(original, header) else {
            return true;
        };
        let Some(vouched) = self.identity(local_id).and_then(|slot| {
            slot.pending_acks.iter().find_map(|(receipt, pending)| {
                (pending.expects_ack() && pending.peer == peer_key && pending.ack_v[..4] == named)
                    .then_some(*receipt)
            })
        }) else {
            return true;
        };
        let payload = Self::resync_command_payload(MAC_COMMAND_FRAME_VERIFIED_ID, nonce);
        let options = self
            .echo_response_options(original, header)
            .with_ack_requested(true);
        if let Ok(Some(answer)) = self
            .send_response(local_id, &peer_key, carriage, &payload, &options)
            .await
        {
            self.retarget_pending_ack(local_id, answer, vouched, adopt_on_ack);
        }
        true
    }

    /// Put a just-queued Frame Verified in the place of the send it vouches
    /// for.
    ///
    /// The send keeps its receipt, and the answer's acknowledgment ladder
    /// decides its outcome from here: acknowledged, it is delivered; given
    /// up on, it failed. Its own retransmissions stop, since each copy would
    /// only meet the counter the requester could not accept. Its route is
    /// neither confirmed nor failed—the frame got through, and the answer
    /// is measured on its own.
    fn retarget_pending_ack(
        &mut self,
        identity_id: LocalIdentityId,
        answer: SendReceipt,
        vouched: SendReceipt,
        adopt_on_ack: Option<RxBaselineAdoption>,
    ) {
        let Some(slot) = self.identity_mut(identity_id) else {
            return;
        };
        let Some(mut pending) = slot.pending_acks.remove(&answer) else {
            return;
        };
        let Some(entry) = slot.pending_acks.get_mut(&vouched) else {
            // Settled while the answer was built: nothing left to vouch for.
            self.tx_queue.remove_all_matching(|queued| {
                queued.receipt == Some(answer) && queued.identity_id == Some(identity_id)
            });
            return;
        };
        pending.adopt_on_ack = adopt_on_ack;
        // The answer stands in for the send, so its acknowledgment earns what
        // the send's would have: nothing, for a reply.
        pending.reply = entry.reply;
        *entry = pending;
        self.tx_queue.remove_all_matching(|queued| {
            queued.receipt == Some(vouched) && queued.identity_id == Some(identity_id)
        });
        self.tx_queue.relabel_receipt(identity_id, answer, vouched);
        if self
            .post_tx_listen
            .as_ref()
            .is_some_and(|listen| listen.identity_id == identity_id && listen.receipt == vouched)
        {
            self.post_tx_listen = None;
        }
    }

    /// Probe a desynchronized peer with an echo request.
    ///
    /// The probe rides the same carriage as the frame that provoked it: a peer
    /// heard only through a group is answered only through that group.
    async fn maybe_request_counter_resync(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        peer_key: PublicKey,
        carriage: ReplyCarriage<'_>,
    ) {
        let now_ms = self.clock.now_ms();
        if !self.counter_resync_due(local_id, peer_id, now_ms) {
            return;
        }

        let Some(seen_last_accepted) = self
            .rx_window(peer_id)
            .map(|entry| entry.replay_window.last_accepted)
        else {
            return;
        };
        let nonce = self.rng.next_u32();
        let payload =
            Self::build_mac_command_payload(MAC_COMMAND_ECHO_REQUEST_ID, &nonce.to_be_bytes());
        let options = self.response_options();
        if self
            .send_response(local_id, &peer_key, carriage, payload.as_slice(), &options)
            .await
            .is_ok()
            && let Some(slot) = self.identity_mut(local_id)
        {
            let _ = slot.pending_counter_resync_mut().insert(
                peer_id,
                PendingCounterResync {
                    nonce,
                    requested_ms: now_ms,
                    seen_last_accepted,
                },
            );
        }
    }

    fn clear_peer_slot_state(&mut self, peer_id: PeerId) {
        for slot in self.identities.iter_mut().filter_map(|slot| slot.as_mut()) {
            let _ = slot.peer_crypto_mut().remove(&peer_id);
            let _ = slot.pending_counter_resync_mut().remove(&peer_id);
        }
        self.held_frames.retain(|held| held.peer_id != peer_id);
        #[cfg(feature = "route-reports-unsolicited")]
        self.unsolicited_reports.forget_peer(peer_id);
    }

    /// Move every piece of `PeerId`-keyed state from `old_id` to `new_id`
    /// after a registry swap-remove relocated that peer. Mirrors the
    /// structures [`Self::clear_peer_slot_state`] clears; the destination
    /// slots were freed by the removal, so the inserts cannot overflow.
    fn rekey_peer_slot_state(&mut self, old_id: PeerId, new_id: PeerId) {
        for slot in self.identities.iter_mut().filter_map(|slot| slot.as_mut()) {
            if let Some(state) = slot.peer_crypto_mut().remove(&old_id) {
                let _ = slot.peer_crypto_mut().insert(new_id, state);
            }
            if let Some(pending) = slot.pending_counter_resync_mut().remove(&old_id) {
                let _ = slot.pending_counter_resync_mut().insert(new_id, pending);
            }
        }
        for held in self.held_frames.iter_mut() {
            if held.peer_id == old_id {
                held.peer_id = new_id;
            }
        }
        #[cfg(feature = "route-reports-unsolicited")]
        self.unsolicited_reports.renumber_peer(old_id, new_id);
    }

    /// Ensure `key` is registered at least transiently, returning its slot.
    ///
    /// A known peer is returned as-is; an unknown one is auto-registered
    /// exactly like a full-source sender would be—held by nothing and
    /// LRU-evictable, never promoted. This is the node layer's hook for
    /// answering a stranger (an Identity Request reply, say) whose frame
    /// arrived on a path that does not auto-register its source, such as a
    /// broadcast. Deliberately not gated on
    /// [`auto_register_full_key_peers`](Self::auto_register_full_key_peers):
    /// the caller is making an explicit per-peer decision, not opting into
    /// registering every full-source sender.
    pub fn ensure_transient_peer(&mut self, key: &PublicKey) -> Result<PeerId, AddPeerError> {
        if let Some((peer_id, _)) = self.peer_registry.lookup_by_key(key) {
            return Ok(peer_id);
        }
        self.try_auto_register_peer(*key)
    }

    /// [`ensure_transient_peer`](Self::ensure_transient_peer) for a key
    /// nothing has proven: the source of an unauthenticated request this node
    /// is answering. Takes a free slot or one another unproven key holds, and
    /// fails rather than displace a peer that has authenticated.
    pub fn ensure_unproven_peer(&mut self, key: &PublicKey) -> Result<PeerId, AddPeerError> {
        if let Some((peer_id, _)) = self.peer_registry.lookup_by_key(key) {
            return Ok(peer_id);
        }
        Self::check_auto_peer_key(key)?;
        let now_ms = self.clock.now_ms();
        let outcome = self
            .peer_registry
            .try_insert_or_update_unproven(*key, now_ms)?;
        Ok(self.settle_auto_peer(*key, outcome, now_ms))
    }

    fn try_auto_register_peer(&mut self, key: PublicKey) -> Result<PeerId, AddPeerError> {
        Self::check_auto_peer_key(&key)?;
        let now_ms = self.clock.now_ms();
        let outcome = self.peer_registry.try_insert_or_update_auto(key, now_ms)?;
        Ok(self.settle_auto_peer(key, outcome, now_ms))
    }

    fn check_auto_peer_key(key: &PublicKey) -> Result<(), AddPeerError> {
        #[cfg(feature = "software-crypto")]
        if !umsh_crypto::is_valid_ed25519_public_key(key) {
            return Err(AddPeerError::InvalidPublicKey);
        }
        let _ = key;
        Ok(())
    }

    fn settle_auto_peer(
        &mut self,
        key: PublicKey,
        outcome: crate::peers::AutoPeerUpdate,
        now_ms: u64,
    ) -> PeerId {
        if let Some(evicted) = outcome.evicted_key {
            self.clear_peer_slot_state(outcome.peer_id);
            self.rx_windows.unregister(&evicted, now_ms);
        }
        // A stranger's window comes along intact, so registering one reopens
        // nothing the stranger window had spent.
        self.register_rx_window(key);
        outcome.peer_id
    }

    /// Register an unknown full-key source if, and only if, this frame proves
    /// it holds that key.
    ///
    /// A registry slot is what a peer's route, keys, and replay state live
    /// under, so a claim alone must never take one: anyone can name any key.
    /// The frame is opened on a copy, under keys derived for the claimed
    /// source, and the ordinary receive path then opens it again as it would
    /// a known peer's. That second pass falls only on a stranger's first frame.
    ///
    /// A minted key passes all of that, so registrations that displace an
    /// entry are held to a quota
    /// ([`AUTO_REGISTER_QUOTA`](crate::AUTO_REGISTER_QUOTA)), a key
    /// whose frame failed to open costs no second ECDH for a while, and a
    /// stranger never displaces a peer that has acknowledged a send of ours.
    async fn admit_full_key_source(
        &mut self,
        local_id: LocalIdentityId,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        source: SourceAddrRef,
        group_unicast: Option<(&AddressBlock, &DerivedGroupKeys)>,
    ) {
        if !self.auto_register_full_key_peers {
            return;
        }
        let SourceAddrRef::FullKeyAt { offset } = source else {
            return;
        };
        let Some(key) = Self::full_key_at(frame, offset) else {
            return;
        };
        if self.peer_registry.lookup_by_key(&key).is_some() {
            return;
        }
        // A sender this identity does not take frames from is refused
        // before it costs a key agreement or a slot, unless a device took
        // the frame for us already.
        let acked_for_us = rx.buffered.is_some_and(|b| b.acked);
        if !acked_for_us && self.declines_sender(local_id, &key, header, None) {
            return;
        }
        // Both settled before any crypto: neither depends on the frame.
        let now_ms = self.clock.now_ms();
        match self.peer_registry.vacancy_for_self_proven(now_ms) {
            None => {
                MacCounters::bump(&mut self.counters.auto_register_no_slot);
                return;
            }
            Some(Vacancy::Displacing) if !self.admissions.quota_allows(now_ms) => {
                MacCounters::bump(&mut self.counters.auto_register_over_quota);
                return;
            }
            Some(_) => {}
        }
        let Some(local) = self
            .identity(local_id)
            .map(|slot| *slot.identity().public_key())
        else {
            return;
        };
        let pairwise_keys = match self.admissions.recall(&local, &key, now_ms) {
            Recalled::Unusable => {
                MacCounters::bump(&mut self.counters.auto_register_recalled);
                return;
            }
            Recalled::Derived(keys) => {
                MacCounters::bump(&mut self.counters.auto_register_recalled);
                keys
            }
            Recalled::Unknown => {
                let derived = match Self::check_auto_peer_key(&key) {
                    Ok(()) => self
                        .derive_pairwise_keys_for_peer(local_id, &key)
                        .await
                        .ok(),
                    Err(_) => None,
                };
                let Some(derived) = derived else {
                    MacCounters::bump(&mut self.counters.auto_register_failed_opens);
                    self.admissions.note_refused(&local, key, None, now_ms);
                    return;
                };
                derived
            }
        };

        let mut scratch = [0u8; FRAME];
        let scratch = &mut scratch[..frame.len()];
        scratch.copy_from_slice(frame);
        let opened = match group_unicast {
            Some((addr, group_keys)) => {
                let group_unicast_keys = self
                    .crypto
                    .derive_group_unicast_keys(&pairwise_keys, group_keys);
                self.crypto
                    .open_packet(scratch, header, &group_unicast_keys, Some(addr))
            }
            None => self
                .crypto
                .open_packet(scratch, header, &pairwise_keys, None),
        };
        if opened.is_err() {
            MacCounters::bump(&mut self.counters.auto_register_failed_opens);
            self.admissions
                .note_refused(&local, key, Some(pairwise_keys), now_ms);
            return;
        }
        self.admissions.forget(&local, &key);
        let Ok(outcome) = self
            .peer_registry
            .try_insert_or_update_self_proven(key, now_ms)
        else {
            MacCounters::bump(&mut self.counters.auto_register_no_slot);
            return;
        };
        if outcome.evicted_key.is_some() {
            self.admissions.note_displacing(now_ms);
        }
        let peer_id = self.settle_auto_peer(key, outcome, now_ms);
        let _ = self.cache_peer_crypto(local_id, peer_id, pairwise_keys);
    }

    fn replay_metadata<'a>(header: &PacketHeader, frame: &'a [u8]) -> Option<(u32, &'a [u8])> {
        let counter = header.sec_info?.frame_counter;
        let mic = frame.get(header.mic_range.clone())?;
        Some((counter, mic))
    }

    fn build_mac_command_payload(command_id: u8, data: &[u8]) -> Vec<u8, FRAME> {
        let mut payload = Vec::new();
        let _ = payload.push(PayloadType::MacCommand as u8);
        let _ = payload.push(command_id);
        let _ = payload.extend_from_slice(data);
        payload
    }

    fn echo_request_data(payload: &[u8]) -> Option<&[u8]> {
        let (&payload_type, rest) = payload.split_first()?;
        let (&command_id, data) = rest.split_first()?;
        if PayloadType::from_byte(payload_type)? != PayloadType::MacCommand
            || command_id != MAC_COMMAND_ECHO_REQUEST_ID
        {
            return None;
        }
        Some(data)
    }

    /// The options every answer and probe the MAC sends on its own starts
    /// from. A node in Licensed-Only mode sends nothing encrypted, so its
    /// answers and probes go out in the clear.
    fn response_options(&self) -> SendOptions {
        let options = SendOptions::default();
        if self.operating_policy.amateur_radio_mode == AmateurRadioMode::LicensedOnly {
            options.unencrypted()
        } else {
            options
        }
    }

    /// Mirror the requester's trace options and MIC size onto the echo
    /// response.
    ///
    /// Both trace options are mirrored rather than just the route: a ping
    /// measures a link, and the signal entries are what make that
    /// measurement per-hop instead of end-to-end. Mirroring also keeps the
    /// reply the same shape as the request, which is the point of a ping—a
    /// response routed or sized differently from the traffic it stands in
    /// for measures a path that traffic will not take. A request under a
    /// session with forward secrecy carries the session's short MIC, and so
    /// does its answer.
    ///
    /// The trace options are requests, not guarantees. A response that ends
    /// up with no flood budget and no source route drops them again on the
    /// way out; see [`Mac::frame_is_repeatable`].
    fn echo_response_options(&self, frame: &[u8], header: &PacketHeader) -> SendOptions {
        let mut options = self.response_options();
        if let Some(mic_size) = header.sec_info.and_then(|info| info.scf.mic_size().ok()) {
            options = options.with_mic_size(mic_size);
        }
        let Ok(parsed) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return options;
        };
        if parsed.trace.is_some() {
            options = options.with_trace();
        }
        options
    }

    fn echo_response_nonce(payload: &[u8]) -> Option<u32> {
        let (&payload_type, rest) = payload.split_first()?;
        let (&command_id, data) = rest.split_first()?;
        if PayloadType::from_byte(payload_type)? != PayloadType::MacCommand
            || command_id != MAC_COMMAND_ECHO_RESPONSE_ID
            || data.len() != COUNTER_RESYNC_NONCE_LEN
        {
            return None;
        }
        Some(u32::from_be_bytes(data.try_into().ok()?))
    }

    /// A Verify Frame or Frame Verified payload, sized to what it holds
    /// rather than to a frame.
    fn resync_command_payload(command_id: u8, nonce: u32) -> [u8; 2 + COUNTER_RESYNC_NONCE_LEN] {
        let [a, b, c, d] = nonce.to_be_bytes();
        [PayloadType::MacCommand as u8, command_id, a, b, c, d]
    }

    /// Whether `local_id` is a contact-exchange session key; see
    /// [`IdentitySlot::answers_meet_only`].
    fn answers_meet_only(&self, local_id: LocalIdentityId) -> bool {
        self.identity(local_id)
            .is_some_and(IdentitySlot::answers_meet_only)
    }

    /// Whether a unicast payload is a Meet carried as UEP-0022 requires,
    /// from a full source key: what a session key takes.
    fn is_meet_carriage(header: &PacketHeader, payload: &[u8]) -> bool {
        header.fcf.full_source() && payload.first() == Some(&(PayloadType::Meet as u8))
    }

    /// The command and nonce of a Verify Frame or Frame Verified payload.
    /// A shorter one is ignored, and bytes past the nonce are too.
    fn resync_command(payload: &[u8]) -> Option<(u8, u32)> {
        let (&payload_type, rest) = payload.split_first()?;
        let (&command_id, data) = rest.split_first()?;
        if PayloadType::from_byte(payload_type)? != PayloadType::MacCommand
            || !matches!(
                command_id,
                MAC_COMMAND_VERIFY_FRAME_ID | MAC_COMMAND_FRAME_VERIFIED_ID
            )
        {
            return None;
        }
        let nonce = data.get(..COUNTER_RESYNC_NONCE_LEN)?;
        Some((command_id, u32::from_be_bytes(nonce.try_into().ok()?)))
    }

    fn full_key_at(frame: &[u8], offset: usize) -> Option<PublicKey> {
        let mut key = [0u8; 32];
        key.copy_from_slice(frame.get(offset..offset + 32)?);
        Some(PublicKey(key))
    }

    fn find_local_identity_for_dst(
        &self,
        dst: Option<umsh_core::NodeHint>,
    ) -> Option<LocalIdentityId> {
        let dst = dst?;
        self.identities
            .iter()
            .enumerate()
            .find(|(_, slot)| {
                slot.as_ref()
                    .map(|slot| slot.identity().public_key().hint() == dst)
                    .unwrap_or(false)
            })
            .map(|(index, _)| LocalIdentityId(index as u8))
    }

    /// True when this frame names one of our own identities' full keys as
    /// its source.
    ///
    /// A repeater is not a relay for itself. Re-flooding a packet we sent
    /// wastes airtime, and because the forwarding rewrite prepends our repeater
    /// hint to the trace route it also fabricates a hop that never happened—
    /// the destination then learns a return path that starts by routing back
    /// through the originator.
    fn is_locally_originated(&self, frame: &[u8], header: &PacketHeader) -> bool {
        let mut locals = self.identities.iter().filter_map(|slot| slot.as_ref());
        match header.source {
            SourceAddrRef::FullKeyAt { offset } => match Self::full_key_at(frame, offset) {
                Some(key) => locals.any(|slot| *slot.identity().public_key() == key),
                None => false,
            },
            // A hint is a three-byte prefix another node's key can share, so
            // it names nobody for certain: a node whose hint matches ours
            // would never be carried here. Our own frames sent by hint are
            // caught instead by the duplicate key recorded as they aired
            // ([`Mac::remember_transmitted`]). An encrypted group-unicast
            // source is unreadable, and a packet with no source field names
            // nobody.
            SourceAddrRef::Hint(_) | SourceAddrRef::Encrypted { .. } | SourceAddrRef::None => false,
        }
    }

    fn resolve_source_peer_candidates(
        &self,
        frame: &[u8],
        header: &PacketHeader,
    ) -> Vec<(PeerId, PublicKey), PEERS> {
        match header.source {
            SourceAddrRef::FullKeyAt { offset } => {
                let Some(peer_key) = Self::full_key_at(frame, offset) else {
                    return Vec::new();
                };

                let mut out = Vec::new();
                if let Some((peer_id, _)) = self.peer_registry.lookup_by_key(&peer_key) {
                    let _ = out.push((peer_id, peer_key));
                }
                out
            }
            SourceAddrRef::Hint(hint) => self
                .peer_registry
                .lookup_by_hint(&hint)
                .map(|(peer_id, info)| (peer_id, info.public_key))
                .collect(),
            SourceAddrRef::Encrypted { .. } | SourceAddrRef::None => Vec::new(),
        }
    }

    fn resolve_multicast_source(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
    ) -> Option<ResolvedMulticastSource> {
        match header.source {
            SourceAddrRef::FullKeyAt { offset } => {
                let mut key = [0u8; 32];
                key.copy_from_slice(frame.get(offset..offset + 32)?);
                let public_key = PublicKey(key);
                let peer_id = self
                    .peer_registry
                    .lookup_by_key(&public_key)
                    .map(|(peer_id, _)| peer_id);
                Some(ResolvedMulticastSource {
                    peer_id,
                    public_key: Some(public_key),
                    hint: Some(public_key.hint()),
                })
            }
            SourceAddrRef::Hint(hint) => {
                let resolved = self.resolve_unique_hint(hint);
                Some(ResolvedMulticastSource {
                    peer_id: resolved.map(|(peer_id, _)| peer_id),
                    public_key: resolved.map(|(_, key)| key),
                    hint: Some(hint),
                })
            }
            SourceAddrRef::Encrypted { offset, len } => match len {
                32 => {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(frame.get(offset..offset + 32)?);
                    let public_key = PublicKey(key);
                    let peer_id = self
                        .peer_registry
                        .lookup_by_key(&public_key)
                        .map(|(peer_id, _)| peer_id);
                    Some(ResolvedMulticastSource {
                        peer_id,
                        public_key: Some(public_key),
                        hint: Some(public_key.hint()),
                    })
                }
                3 => {
                    let hint = umsh_core::NodeHint([
                        *frame.get(offset)?,
                        *frame.get(offset + 1)?,
                        *frame.get(offset + 2)?,
                    ]);
                    let resolved = self.resolve_unique_hint(hint);
                    Some(ResolvedMulticastSource {
                        peer_id: resolved.map(|(peer_id, _)| peer_id),
                        public_key: resolved.map(|(_, key)| key),
                        hint: Some(hint),
                    })
                }
                _ => None,
            },
            SourceAddrRef::None => None,
        }
    }

    /// Judge a multicast that no verified signature attributes, by its MIC
    /// alone: accepted unless a frame with the same MIC was accepted while
    /// the duplicate cache still holds it.
    ///
    /// The key leaves out the Route Retry count the forwarding cache keys
    /// on: it is not covered by the MIC, so anyone could add it to a copy.
    fn accept_unsigned_multicast(&mut self, header: &PacketHeader, frame: &[u8]) -> bool {
        frame
            .get(header.mic_range.clone())
            .is_some_and(|mic| self.accept_first_copy(mic))
    }

    /// Whether `tag` (a MIC, or a signature's first bytes) is new to the
    /// duplicate cache, noting it if so: a frame no window judges is
    /// accepted once while the cache still holds it.
    fn accept_first_copy(&mut self, tag: &[u8]) -> bool {
        if tag.is_empty() || tag.len() > 16 {
            return false;
        }
        let mut bytes = [0u8; 16];
        bytes[..tag.len()].copy_from_slice(tag);
        let cache_key = DupCacheKey::Mic {
            bytes,
            len: tag.len() as u8,
            route_retry: 0,
        };
        let now_ms = self.clock.now_ms();
        if self.multicast_dup_cache.contains(&cache_key, now_ms) {
            return false;
        }
        self.multicast_dup_cache.insert(cache_key, now_ms);
        true
    }

    fn resolve_group_unicast_source_peer_candidates(
        &self,
        frame: &[u8],
        source: SourceAddrRef,
    ) -> Vec<(PeerId, PublicKey), PEERS> {
        match source {
            SourceAddrRef::FullKeyAt { offset } => {
                let Some(peer_key) = Self::full_key_at(frame, offset) else {
                    return Vec::new();
                };

                let mut out = Vec::new();
                if let Some((peer_id, _)) = self.peer_registry.lookup_by_key(&peer_key) {
                    let _ = out.push((peer_id, peer_key));
                }
                out
            }
            SourceAddrRef::Hint(hint) => self
                .peer_registry
                .lookup_by_hint(&hint)
                .map(|(peer_id, info)| (peer_id, info.public_key))
                .collect(),
            SourceAddrRef::Encrypted { .. } | SourceAddrRef::None => Vec::new(),
        }
    }

    fn resolve_unique_hint(&self, hint: umsh_core::NodeHint) -> Option<(PeerId, PublicKey)> {
        let mut matches = self.peer_registry.lookup_by_hint(&hint);
        let (peer_id, info) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some((peer_id, info.public_key))
    }

    /// Record which repeater was heard forwarding, and how well, from any
    /// frame a neighbor transmitted.
    ///
    /// Distinct from route learning, which records the way to a *peer*: this
    /// is the transmitter, whoever it was talking to. A frame forwarded past
    /// this node or simply overheard teaches nothing about a peer and never
    /// reaches the host, but it is exactly what proves a neighboring repeater
    /// is on the air—which is what a peer-repeater listing reports.
    ///
    /// Repeaters prepend to a trace route, so a trace's first hint is the hop
    /// just heard. Without one the frame came off the originator's own
    /// transmitter, and an originator is not a repeater merely for having
    /// been heard: the source address names nobody here. A repeater that
    /// only originates is introduced by its identity advertisement instead.
    fn note_transmitter_observation(&mut self, frame: &[u8], rx: &RxInfo) {
        // A copy of what the antenna beside this stack just sent is not a
        // neighbor's transmission. A frame handed across an attached host's
        // link is: that host is a neighbor on a point-to-point link, one
        // with no radio in it to measure.
        if rx.origin == RxOrigin::LocalTx {
            return;
        }
        // A frame replayed from a device's inbound queue was heard minutes
        // ago; it must not assert that the transmitter is on the air now.
        if rx.buffered.is_some() {
            return;
        }
        let Ok(header) = PacketHeader::parse(frame) else {
            return;
        };
        let Some(hint) = ParsedOptions::extract(frame, header.options_range.clone())
            .ok()
            .and_then(|options| options.trace(frame)?.entries().next())
            .map(|entry| entry.hint)
        else {
            return;
        };
        // A node never hears itself forward, so a trace naming this node as
        // the hop just heard is a copy of one of its own repeats—or a
        // repeater sharing its repeater hint, which nothing here can tell
        // apart. Either way it is not a neighbor. Off the air no such copy
        // should exist, so those are counted; a LAN or a bridge's link
        // hands a node its own traffic back as a matter of course.
        if Some(hint) == self.own_repeater_hint() {
            if rx.origin.is_measured() {
                MacCounters::bump(&mut self.counters.rx_own_hint);
            }
            return;
        }
        let now_ms = self.clock.now_ms();
        let rssi_snr = rx.origin.is_measured().then_some((rx.rssi, rx.snr));
        if !self
            .transmitter_observations
            .observe(hint, rssi_snr, now_ms)
        {
            MacCounters::bump(&mut self.counters.transmitter_unproven_refused);
        }
    }

    /// Record that the repeater `hint` was just heard forwarding one of this
    /// node's own frames, which proves its entry in the transmitter table.
    ///
    /// A trace hint is not authenticated, so a reception naming one proves
    /// nothing by itself. A forward of this node's own frame is a frame no
    /// one else can produce on demand: it has to be heard first. The same
    /// receptions [`note_transmitter_observation`](Self::note_transmitter_observation)
    /// passes over prove nothing either.
    fn vouch_for_transmitter(&mut self, hint: RepeaterHint, rx: &RxInfo) {
        if rx.origin == RxOrigin::LocalTx
            || rx.buffered.is_some()
            || Some(hint) == self.own_repeater_hint()
        {
            return;
        }
        let now_ms = self.clock.now_ms();
        let rssi_snr = rx.origin.is_measured().then_some((rx.rssi, rx.snr));
        self.transmitter_observations.vouch(hint, rssi_snr, now_ms);
    }

    fn learn_route_for_peer(
        &mut self,
        peer_id: PeerId,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
    ) {
        // A replayed frame's route and liveness are minutes stale; live
        // traffic re-teaches whatever is still true.
        if rx.buffered.is_some() {
            return;
        }
        let now_ms = self.clock.now_ms();
        self.peer_registry.touch(peer_id, now_ms);
        let flooded = header.flood_hops.is_some_and(|hops| hops.accumulated() > 0);
        self.peer_registry.note_arrival(peer_id, flooded, now_ms);

        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        if let Some(offer) = self.route_offer(peer_id, frame, header, &options, rx, now_ms) {
            self.peer_registry.offer_route(peer_id, offer, now_ms);
        }
    }

    /// Weigh what an unsigned beacon says about the way to its source,
    /// `peer_id` as the frame's source resolved, `hint` as it named it.
    ///
    /// Nothing authenticates the beacon, so it teaches nothing and refreshes
    /// nothing. It may only suggest a provisional route
    /// ([`PeerRegistry::provisional_route`]) to a peer this node holds no
    /// route to, or put a differing source or direct route in doubt, and
    /// only its first copy does either ([`PeerRegistry::hear_beacon`]). It is
    /// weighed only received live, from a peer held by full key that is not
    /// mobile, over a complete trace with no Source Route option, or no trace
    /// and no flood hops at all.
    fn consider_beacon(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        peer_id: Option<PeerId>,
        hint: Option<umsh_core::NodeHint>,
        rx: &RxInfo,
    ) {
        if rx.buffered.is_some() || rx.origin == RxOrigin::LocalTx {
            return;
        }
        let Some(peer_id) = peer_id else {
            return;
        };
        let local = |slot: &Option<IdentitySlot<P::Identity, PEERS, ACKS, FRAME>>| {
            slot.as_ref()
                .is_some_and(|slot| Some(slot.identity().public_key().hint()) == hint)
        };
        if self.identities.iter().any(local) {
            return;
        }
        let Some(peer) = self.peer_registry.get(peer_id) else {
            return;
        };
        if peer.mobile {
            return;
        }
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        if options.source_route.is_some() {
            return;
        }
        let now_ms = self.clock.now_ms();
        // The path is built as for a teaching packet; what the trace
        // measured along it is not used.
        let route = match self.route_offer(peer_id, frame, header, &options, rx, now_ms) {
            Some(RouteOffer { route, .. }) if !matches!(route, CachedRoute::Flood { .. }) => route,
            _ => return,
        };
        // Each peer with a send along its provisional route in flight still
        // has its entry, so there are no more of them than entries.
        let mut pinned: Vec<PeerId, { crate::PROVISIONAL_ROUTES }> = Vec::new();
        for pending in self.provisional_sends() {
            if let Some((id, _)) = self.peer_registry.lookup_by_key(&pending.peer) {
                let _ = pinned.push(id);
            }
        }
        self.peer_registry
            .hear_beacon(peer_id, route, now_ms, &pinned);
    }

    /// Every send along a provisional route still awaiting its
    /// acknowledgment, from any identity.
    fn provisional_sends(&self) -> impl Iterator<Item = &PendingAck<FRAME>> {
        self.identities
            .iter()
            .flatten()
            .flat_map(|slot| slot.pending_acks.values())
            .filter(|pending| pending.provisional_route)
    }

    /// The route back to `peer_id` that one received frame offers, scored
    /// on what the frame measured along it.
    fn route_offer(
        &self,
        peer_id: PeerId,
        frame: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        rx: &RxInfo,
        now_ms: u64,
    ) -> Option<RouteOffer> {
        let supersedes = options.route_retry();
        let acknowledgment = header.packet_type() == PacketType::MacAck;
        // Hints the frame has yet to cross, the next one first. Only a copy
        // overheard before its source route ran out still holds any.
        let remaining = match &options.source_route {
            Some(range) => frame.get(range.clone())?,
            None => &[],
        };

        let Some(trace) = options.trace(frame) else {
            // A source-routed packet—including one whose hints are all
            // consumed, since the emptied option is preserved for
            // provenance—spends flood budget only after the route runs out.
            // Its `FHOPS_ACC` therefore counts the tail of the path, not its
            // length, and would understate how far away the peer is. With no
            // trace there is no path to offer either.
            if options.source_route.is_some() {
                return None;
            }
            return Some(match header.flood_hops {
                // No flood budget and no source route: nothing on this frame
                // gave any repeater permission to carry it, so the only way
                // it reached us is off the sender's own transmitter. That is
                // the same evidence an empty trace route carries, read off
                // the frame's shape instead of out of an option—which is why
                // a frame like this is not worth spending a trace route on.
                None => RouteOffer {
                    route: CachedRoute::Direct,
                    score: Some(path_score([self.first_hop_to_peer(
                        peer_id,
                        Self::inbound_hop(rx),
                        now_ms,
                    )])),
                    supersedes,
                    acknowledgment,
                    last_hop: Some(hop_signal(rx)),
                },
                Some(flood_hops) => RouteOffer {
                    route: CachedRoute::Flood {
                        flood_hops: flood_hops.accumulated(),
                        // Kept to its first four regions; an intent confines
                        // nothing, and is not carried on.
                        regions: match options.region {
                            Some(RegionOption::List(list)) => list,
                            Some(RegionOption::Intent(_)) | None => RegionList::new(),
                        },
                    },
                    score: None,
                    supersedes,
                    acknowledgment,
                    // A flood nobody forwarded came off the peer's own
                    // transmitter, so this reception is its last hop. Past
                    // that, which repeater heard the peer is unknown.
                    last_hop: (flood_hops.accumulated() == 0).then(|| hop_signal(rx)),
                },
            });
        };

        // A truncated trace names only the latest hops: no path to offer.
        let traced_hints = trace.complete_hints()?;
        if remaining.len() % 2 != 0 {
            return None;
        }
        // The way back is the stretch the frame has yet to cross, nearest
        // first, then the stretch it crossed, nearest first. A copy
        // overheard early thereby offers the whole path the sender chose,
        // never a shortcut through the repeater that happened to be heard:
        // that repeater being audible here says nothing about whether it
        // hears us. An empty way back means the packet reached us without
        // passing through a repeater: a direct neighbor, not a zero-hop
        // source route, which would attach an empty SourceRoute option to
        // everything sent back. Only a repeater consuming the final hint
        // may leave an empty option behind, for provenance.
        let mut hints: Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS> = Vec::new();
        for pair in remaining.as_chunks::<2>().0.iter().rev() {
            hints.push(RepeaterHint(*pair)).ok()?;
        }
        for hint in traced_hints {
            hints.push(hint).ok()?;
        }

        // The hop into the nearest hint was measured here only if that hint
        // is the transmitter this copy came from.
        let first_inbound = if remaining.is_empty() {
            Self::inbound_hop(rx)
        } else {
            Hop::Unmeasured
        };
        let first = match hints.first() {
            Some(hint) => self.first_hop(*hint, first_inbound, now_ms),
            None => self.first_hop_to_peer(peer_id, first_inbound, now_ms),
        };
        // Entry N's signal is how hint N heard the transmitter before it,
        // which is the hop after hint N on the way back. A hints-only trace
        // measured nothing, so its hops count as unmeasured.
        let traveled = trace
            .entries()
            .map(|entry| entry.signal.map_or(Hop::Unmeasured, Hop::from_trace_entry));
        let untraveled = core::iter::repeat_n(Hop::Unmeasured, remaining.len() / 2);
        let score = path_score(core::iter::once(first).chain(untraveled).chain(traveled));

        // The route's last hop is the one into whoever heard the peer first.
        // With nothing traveled that is this reception, unless hints remain:
        // then the peer was overheard on its way to a repeater nothing has
        // measured it against. Otherwise the earliest trace entry, at the
        // end of the list, is how the first repeater heard the peer.
        let last_hop = if hints.is_empty() {
            Some(hop_signal(rx))
        } else {
            trace.entries().last().and_then(|entry| entry.signal)
        };

        Some(RouteOffer {
            route: if hints.is_empty() {
                CachedRoute::Direct
            } else {
                CachedRoute::Source(hints)
            },
            score: Some(score),
            supersedes,
            acknowledgment,
            last_hop,
        })
    }

    /// What this reception measured about the hop it arrived on.
    fn inbound_hop(rx: &RxInfo) -> Hop {
        match rx.origin {
            RxOrigin::Air => Hop::Inbound(rx.snr.as_centibels()),
            // A LAN or other shared bearer is as lossless as a wire.
            RxOrigin::Backhaul | RxOrigin::Bearer(_) => Hop::PointToPoint,
            RxOrigin::LocalTx => Hop::Unmeasured,
        }
    }

    /// The first hop of a path through `hint`, refined by whatever this
    /// node knows about whether that repeater hears it.
    fn first_hop(&self, hint: RepeaterHint, inbound: Hop, now_ms: u64) -> Hop {
        match self.uplinks.uplink(&hint, now_ms) {
            Uplink::Heard(Some(entry)) => match entry.snr_centibels() {
                Some(snr) => Hop::Outbound(snr),
                None => Hop::PointToPoint,
            },
            // Proven to work our way, but not measured that way: the
            // measurement toward us is the best estimate, undiscounted.
            Uplink::Heard(None) => match inbound {
                Hop::Inbound(snr) => Hop::Outbound(snr),
                other => other,
            },
            Uplink::Unheard => match inbound {
                Hop::Inbound(snr) => Hop::Unheard(Some(snr)),
                Hop::PointToPoint => Hop::PointToPoint,
                _ => Hop::Unheard(None),
            },
            Uplink::Unknown => inbound,
        }
    }

    /// The only hop of a direct path, to the peer itself. A peer that also
    /// repeats may have shown whether it hears us.
    fn first_hop_to_peer(&self, peer_id: PeerId, inbound: Hop, now_ms: u64) -> Hop {
        match self.peer_registry.get(peer_id) {
            Some(peer) => self.first_hop(peer.public_key.repeater_hint(), inbound, now_ms),
            None => inbound,
        }
    }

    fn resolve_broadcast_source(
        frame: &[u8],
        header: &PacketHeader,
    ) -> Option<(umsh_core::NodeHint, Option<PublicKey>)> {
        match header.source {
            SourceAddrRef::Hint(hint) => Some((hint, None)),
            SourceAddrRef::FullKeyAt { offset } => {
                let mut key = [0u8; 32];
                key.copy_from_slice(frame.get(offset..offset + 32)?);
                let public_key = PublicKey(key);
                Some((public_key.hint(), Some(public_key)))
            }
            SourceAddrRef::Encrypted { .. } | SourceAddrRef::None => None,
        }
    }

    /// Whether a signed unicast finds the receive path's verification budget
    /// spent, counted if it does.
    ///
    /// Asked before the frame spends its counter or earns an ack, so one
    /// dropped here is one its sender sends again. Spends nothing: its
    /// verification is charged where it runs
    /// ([`Self::charged_signature_status`]).
    fn unicast_over_verify_budget(&mut self, header: &PacketHeader) -> bool {
        if header.signature().is_none() || self.verify_budget.ready(self.clock.now_ms()) {
            return false;
        }
        MacCounters::bump(&mut self.counters.rx_verify_over_budget);
        true
    }

    /// [`Self::signature_status`], charged to the receive path's
    /// verification budget. The caller has already asked
    /// [`Self::unicast_over_verify_budget`], so the charge lands; one that
    /// does not, as for a held frame its sender vouched for, still verifies.
    fn charged_signature_status(
        &mut self,
        header: &PacketHeader,
        frame: &[u8],
        key: Option<&PublicKey>,
        address_block: Option<&AddressBlock>,
        group: Option<&GroupId>,
    ) -> SignatureStatus {
        if header.signature().is_some() {
            let _ = self.verify_budget.try_spend(self.clock.now_ms());
        }
        self.signature_status(header, frame, key, address_block, group)
    }

    /// Whether `frame`'s signature verifies against `key`, as a
    /// [`SignatureStatus`]. The frame must already be open. `group` is the
    /// group ID of the group whose key opened it, for the frames that carry
    /// a group hint; a group unicast needs its plaintext address block.
    ///
    /// A build without `software-crypto` cannot check a signature, and
    /// reports every one as not verified.
    fn signature_status(
        &mut self,
        header: &PacketHeader,
        frame: &[u8],
        key: Option<&PublicKey>,
        address_block: Option<&AddressBlock>,
        group: Option<&GroupId>,
    ) -> SignatureStatus {
        if header.signature().is_none() {
            return SignatureStatus::Unsigned;
        }
        let Some(key) = key else {
            return SignatureStatus::NotVerified;
        };
        #[cfg(feature = "software-crypto")]
        let verified = umsh_crypto::software::verify_frame_signature(
            header,
            frame,
            key,
            address_block,
            group,
            &mut self.sig_input,
        );
        #[cfg(not(feature = "software-crypto"))]
        let verified = {
            let _ = (frame, key, address_block, group);
            false
        };
        if verified {
            SignatureStatus::Verified
        } else {
            SignatureStatus::NotVerified
        }
    }

    /// Classify a broadcast or multicast by its signature, and judge a
    /// verified one's counter against its signer's receive window.
    ///
    /// `signer` is the key the frame names: its full source key, or a hint
    /// that resolves to exactly one known peer. `frame` must already be
    /// open. The steps, in order:
    ///
    /// 1. An exact duplicate of a frame already accepted from `signer`
    ///    (same counter and MIC, or signature prefix for a broadcast) is
    ///    dropped without any Ed25519 work: the MIC covers the signature, so
    ///    the bytes match a frame that already verified. Counter occupancy
    ///    alone never drops a frame before it is verified.
    /// 2. With the receive path's verification budget spent, the frame is
    ///    dropped and counted. It is not passed on as unverified: what its
    ///    signature would have decided is left undecided, not decided against.
    /// 3. A signature that does not verify makes the frame
    ///    [`NotVerified`](SignatureStatus::NotVerified). It never touches a
    ///    signer's window; the caller takes it down the unsigned path.
    /// 4. A verified frame is judged by the signer's window: accepted, or
    ///    dropped as a replay or stale. A stale frame from a known peer starts
    ///    a counter resynchronization, whatever the gap.
    ///
    /// `None` means drop the frame.
    async fn classify_signed_frame(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        signer: Option<PublicKey>,
        group: Option<&GroupId>,
    ) -> Option<(SignatureStatus, Option<RxAcceptance>)> {
        let Some(signature) = header.signature() else {
            return Some((SignatureStatus::Unsigned, None));
        };
        let Some(signer) = signer else {
            return Some((SignatureStatus::NotVerified, None));
        };
        let counter = signature.counter;
        let tag = Self::signed_replay_tag(header, frame)?;
        let now_ms = self.clock.now_ms();
        if self.rx_windows.get(&signer).is_some_and(|entry| {
            entry
                .replay_window
                .duplicate_age_ms(counter, tag, now_ms)
                .is_some()
        }) {
            return None;
        }
        if !self.verify_budget.try_spend(now_ms) {
            MacCounters::bump(&mut self.counters.rx_verify_over_budget);
            return None;
        }
        if self.signature_status(header, frame, Some(&signer), None, group)
            != SignatureStatus::Verified
        {
            return Some((SignatureStatus::NotVerified, None));
        }

        let peer_id = self
            .peer_registry
            .lookup_by_key(&signer)
            .map(|(peer_id, _)| peer_id);
        let entry = match peer_id {
            Some(peer_id) => {
                if !self.prepare_rx_window(peer_id).await {
                    return None;
                }
                self.judging_rx_window(peer_id, now_ms)?
            }
            None => match self.rx_windows.get_or_insert_stranger(signer, now_ms) {
                Some(entry) => entry,
                // A table that keeps no strangers, or whose new signers
                // have displaced as many strangers as they may for now,
                // keeps no window for this signer. Its frame is judged as
                // an unsigned one is, by the duplicate cache: a first
                // contact once, and a copy or replay dropped while the
                // cache holds it.
                None => {
                    if RX_STRANGERS > 0 {
                        MacCounters::bump(&mut self.counters.rx_stranger_window_over_quota);
                    }
                    if !self.accept_first_copy(tag) {
                        return None;
                    }
                    return Some((SignatureStatus::Verified, Some(RxAcceptance::FirstContact)));
                }
            },
        };
        match entry.replay_window.check(counter, tag, now_ms) {
            ReplayVerdict::Accept => Some((
                SignatureStatus::Verified,
                Some(entry.accept(counter, tag, now_ms)),
            )),
            ReplayVerdict::Replay => None,
            ReplayVerdict::OutOfWindow | ReplayVerdict::Stale => {
                // An exact copy was dropped above, so whatever the gap, the
                // two ends disagree about the counter. A resync runs over
                // the pairwise relationship only a known peer has. The
                // frame is dropped behind the probe either way.
                if let Some(peer_id) = peer_id
                    && let Some(local_id) = self.long_term_identity()
                {
                    self.maybe_request_counter_resync(
                        local_id,
                        peer_id,
                        signer,
                        ReplyCarriage::Unicast,
                    )
                    .await;
                }
                None
            }
        }
    }

    /// What a signed frame's replay cache keys on beside its counter: the
    /// MIC, or for a broadcast, which has none, the first 16 bytes of its
    /// signature.
    fn signed_replay_tag<'f>(header: &PacketHeader, frame: &'f [u8]) -> Option<&'f [u8]> {
        if header.sec_info.is_some() {
            frame.get(header.mic_range.clone())
        } else {
            frame.get(header.signature()?.range.start..)?.get(..16)
        }
    }

    /// The first long-term identity, which answers for this node in
    /// exchanges that no frame addressed to an identity started.
    fn long_term_identity(&self) -> Option<LocalIdentityId> {
        self.identities
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|slot| !slot.identity().is_ephemeral())
            })
            .map(|index| LocalIdentityId(index as u8))
    }

    /// Whether an endpoint refuses a frame that reached it: one carrying a
    /// delivery-critical option this node cannot interpret is not
    /// accepted, delivered, or acknowledged. Counted. MAC acks never come
    /// here, and forwarding is decided on its own.
    fn refuse_delivery(&mut self, frame: &[u8], header: &PacketHeader) -> bool {
        let refused = ParsedOptions::extract(frame, header.options_range.clone())
            .is_ok_and(|options| options.refuses_delivery());
        if refused {
            MacCounters::bump(&mut self.counters.rx_delivery_refused);
        }
        refused
    }

    /// Whether `local_id` declines a new acknowledgment-requested frame
    /// from `sender`, who is not one it accepts; see
    /// [`Self::set_sender_admission`]. `payload_type` is the frame's, or
    /// `None` for a frame not yet opened, which a solicited sender's
    /// answer may yet turn out to be. Counted when it does.
    fn declines_sender(
        &mut self,
        local_id: LocalIdentityId,
        sender: &PublicKey,
        header: &PacketHeader,
        payload_type: Option<u8>,
    ) -> bool {
        #[cfg(feature = "sender-admission")]
        {
            let Some(admission) = self.sender_admission else {
                return false;
            };
            if !header.ack_requested() {
                return false;
            }
            let Some(slot) = self.identity(local_id) else {
                return false;
            };
            // A meet partner is by definition not yet accepted.
            if slot.answers_meet_only() {
                return false;
            }
            let own = *slot.identity().public_key();
            // A forward-secret session's frames are judged by the peer it
            // was made with, which may have lost acceptance since: an ack
            // must never stand for a payload the app then discards. Only the
            // peer's own session key speaks for that peer; anyone else who
            // writes to the session key is judged by their own key, as the
            // node attributes their frames.
            let (local, judged) = match (slot.pfs_parent(), slot.pfs_peer()) {
                (None, _) => (own, *sender),
                (Some(parent), Some(peer)) => {
                    let judged = if *sender == peer.ephemeral {
                        peer.long_term
                    } else {
                        *sender
                    };
                    match self.identity(parent) {
                        Some(parent) => (*parent.identity().public_key(), judged),
                        None => return false,
                    }
                }
                (Some(_), None) => return false,
            };
            if *sender == own || judged == local {
                return false;
            }
            // A solicited sender's answer is a MAC command.
            let answer = payload_type.is_none_or(|kind| kind == PayloadType::MacCommand as u8);
            let now_ms = self.clock.now_ms();
            let solicited = answer
                && self
                    .solicited
                    .iter()
                    .any(|(key, until)| *key == judged && *until > now_ms);
            if solicited || admission.admits(&local, &judged) {
                return false;
            }
            MacCounters::bump(&mut self.counters.rx_sender_declined);
            true
        }
        #[cfg(not(feature = "sender-admission"))]
        {
            let _ = (local_id, sender, header, payload_type);
            false
        }
    }

    /// [`Self::declines_sender`] for a registered peer's opened frame.
    fn declines_peer(
        &mut self,
        local_id: LocalIdentityId,
        peer_id: PeerId,
        header: &PacketHeader,
        rx: &RxInfo,
        payload: &[u8],
    ) -> bool {
        // A frame a device held and acknowledged on our behalf was taken
        // already; declining it now would discard an acknowledged payload.
        if rx.buffered.is_some_and(|b| b.acked) {
            return false;
        }
        match self.peer_registry.get(peer_id).map(|peer| peer.public_key) {
            Some(sender) => {
                self.declines_sender(local_id, &sender, header, payload.first().copied())
            }
            None => false,
        }
    }

    /// Whether an endpoint declines a new frame for want of room: one it
    /// would acknowledge whose payload type the
    /// [payload admission](Self::set_payload_admission) refuses. Counted
    /// as a refused delivery.
    fn declines_payload(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        payload: &[u8],
    ) -> bool {
        #[cfg(feature = "payload-admission")]
        {
            let declined = header.ack_requested()
                && !self.admits_payload_type(payload.first().copied())
                && self.should_emit_destination_ack(frame, header, rx);
            if declined {
                MacCounters::bump(&mut self.counters.rx_delivery_refused);
            }
            declined
        }
        #[cfg(not(feature = "payload-admission"))]
        {
            let _ = (frame, header, rx, payload);
            false
        }
    }

    /// Whether the payload admission has room for a payload of
    /// `payload_type`; `None` is a frame with no payload, which needs none.
    #[cfg(feature = "payload-admission")]
    fn admits_payload_type(&self, payload_type: Option<u8>) -> bool {
        payload_type
            .zip(self.payload_admission)
            .is_none_or(|(payload_type, admits)| admits(payload_type))
    }

    fn payload_is_allowed(packet_type: PacketType, payload: &[u8]) -> bool {
        if payload.is_empty() {
            return true;
        }

        PayloadType::from_byte(payload[0])
            .unwrap_or(PayloadType::Empty)
            .allowed_for(packet_type)
    }

    /// The way back along a complete trace; `None` for a truncated one.
    fn source_route_from_trace(
        &self,
        trace: &TraceRef<'_>,
    ) -> Option<heapless::Vec<RepeaterHint, { crate::MAX_SOURCE_ROUTE_HINTS }>> {
        let mut route = heapless::Vec::new();
        for hint in trace.complete_hints()? {
            route.push(hint).ok()?;
        }
        Some(route)
    }

    fn should_emit_destination_ack(
        &self,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
    ) -> bool {
        // A frame replayed from a device's inbound queue may have been
        // acknowledged on our behalf already; emitting another ack would put
        // a duplicate on the air minutes after the exchange settled.
        if rx.buffered.is_some_and(|b| b.acked) {
            return false;
        }
        source_route_consumed(frame, header)
    }

    fn maybe_forward_received(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        opened_here: bool,
    ) -> bool {
        if !self.repeater.mode.forwards() {
            return false;
        }
        if !header.packet_type().is_routable() {
            return false;
        }
        // A frame this radio just put on the air must never be repeated,
        // whoever composed it. `is_locally_originated` cannot see this:
        // the source is whichever stack sharing the antenna sent it, and
        // an attached host's identity is not one of ours. Recording the
        // duplicate key is the other half—a neighbor's repeat of the
        // same frame will arrive shortly, and repeating that would put a
        // frame back on the air that already left this antenna once.
        if rx.origin == RxOrigin::LocalTx {
            if let Some(cache_key) = Self::forward_dup_key(header, frame) {
                self.insert_forwarding_identity(cache_key, self.clock.now_ms());
            }
            return false;
        }
        if self.is_locally_originated(frame, header) {
            return false;
        }
        // A point-to-point packet one of our identities opened has arrived,
        // whether or not it was then accepted: a replay, or a frame from
        // outside its sender's window, needs no more carrying than the
        // original did. The destination hint alone decides nothing. It is a
        // three-byte prefix another node's key can share, and a packet for
        // that node is transit traffic here like any other. Other packet
        // classes, including broadcast and MAC ACK, remain routable.
        if opened_here
            && matches!(
                header.packet_type(),
                PacketType::Unicast
                    | PacketType::UnicastAckReq
                    | PacketType::GroupUnicast
                    | PacketType::GroupUnicastAckReq
            )
        {
            return false;
        }

        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return false;
        };
        let Some(cache_key) = Self::forward_dup_key(header, frame) else {
            return false;
        };
        if self.dup_cache.contains(&cache_key, self.clock.now_ms()) {
            self.defer_pending_forward(&cache_key, frame, header, rx, &options);
            return false;
        }
        // An adaptive forwarder's battery is its owner's before it is the
        // mesh's. Low, it carries nothing for anyone, a source-routed hop
        // included: the sender's missing confirmation is what tells it to
        // find another way. It still records its own radio's frames above,
        // so that it does not carry them once the battery recovers.
        if self.adaptive_withheld() {
            return false;
        }

        let mut left_to_others = false;
        let Some(plan) = self.plan_forwarding(frame, header, &options, rx, &mut left_to_others)
        else {
            // A flood an adaptive forwarder left to the nodes beside it
            // stays left: a later copy of it, from a forwarder further
            // off, is the same flood and not a second chance at it.
            if left_to_others {
                self.insert_forwarding_identity(cache_key, self.clock.now_ms());
            }
            return false;
        };

        let mut rewritten = [0u8; FRAME];
        let max_frame = self.radio.max_frame_size().min(FRAME);
        let total_len = match self.rewrite_forwarded_frame(
            frame,
            header,
            &options,
            plan,
            max_frame,
            &mut rewritten,
        ) {
            Ok(total_len) if total_len <= max_frame => total_len,
            // `plan_forwarding` already refused anything malformed, so what
            // fails here is a rewrite that outgrew the link.
            _ => {
                MacCounters::bump(&mut self.counters.forward_dropped_oversize);
                return false;
            }
        };

        // Forwards never take the whole queue: the rest is kept for this
        // node's acknowledgments, retransmissions and own sends, which a
        // burst of other people's traffic would otherwise crowd out.
        if self
            .tx_queue
            .count_matching(|entry| entry.priority.is_forward())
            >= forward_slots(TX)
        {
            MacCounters::bump(&mut self.counters.forward_queue_full);
            return false;
        }

        // A packet in `EMERGENCY` waits ahead of the other forwards
        // (UEP-0021). Only the order changes: its contention delay is how
        // the repeaters that heard it take turns, and is left as it is.
        let priority = if self.is_emergency_multicast(frame, header) {
            TxPriority::EmergencyForward
        } else {
            TxPriority::Forward
        };
        let now_ms = self.clock.now_ms();
        let Ok(sequence) = self.tx_queue.enqueue_with_state(
            priority,
            &rewritten[..total_len],
            None,
            None,
            now_ms.saturating_add(plan.delay_ms),
            0,
            0,
        ) else {
            return false;
        };
        if let Some(entry) = self.tx_queue.get_mut(sequence) {
            entry.adaptive = AdaptiveFlood::new(plan.adaptive_flood, plan.adaptive_first_hop);
        }
        if plan.consume_source_route {
            let hints_left = options
                .source_route
                .as_ref()
                .map_or(0, |range| range.len() / 2)
                .saturating_sub(1);
            if let Some(entry) = self.tx_queue.get_mut(sequence) {
                entry.forward_watch = Self::source_routed_forward_watch(header, hints_left);
            }
        }
        self.insert_forwarding_identity(cache_key, now_ms);
        // Counted at the decision to repeat rather than at the eventual
        // transmit, so the tally measures what this node chose to carry.
        // The frame is also counted again in `tx_frames` when it actually
        // goes out, which is the correct relationship: a repeat that CAD
        // abandons shows up here and not there.
        MacCounters::bump(&mut self.counters.forwarded);
        true
    }

    /// Whether a source-routed forward of `header`'s packet, leaving with
    /// `hints_left` hints in its route, is listened for once it airs
    /// (repeater-operation.md § Forwarding Confirmation).
    ///
    /// Something has to answer it. With hints left, that is the next hop
    /// named, carrying it onward. The hop that consumes the last hint has no
    /// named hop to hear: it hands the packet to its destination, which
    /// repeats nothing, or to a flood that may never reach a repeater. There
    /// the destination's acknowledgment is the one answer to wait for, so
    /// that hop listens only for a packet that asked for one; any repeater
    /// heard flooding the packet on answers it as well. A routed MAC ack
    /// gets the ack's single retry, for the reason
    /// [`MAX_ACK_FORWARD_RETRIES`] gives.
    fn source_routed_forward_watch(header: &PacketHeader, hints_left: usize) -> ForwardWatch {
        let acknowledged = matches!(
            header.packet_type(),
            PacketType::UnicastAckReq | PacketType::GroupUnicastAckReq
        );
        if hints_left == 0 && !acknowledged {
            return ForwardWatch::Routed;
        }
        let retries = if header.packet_type() == PacketType::MacAck {
            MAX_ACK_FORWARD_RETRIES
        } else {
            MAX_FORWARD_RETRIES
        };
        ForwardWatch::Armed { retries }
    }

    /// Whether `frame` is a multicast in `EMERGENCY` that a repeater
    /// forwards ahead of the rest (UEP-0021): sent in the clear, with its
    /// full source address, under a MIC the group's key verifies. Nothing
    /// else qualifies, a group unicast included.
    ///
    /// The header is checked first, so the group's keys are derived only
    /// for a frame that already claims to be one.
    fn is_emergency_multicast(&self, frame: &[u8], header: &PacketHeader) -> bool {
        if header.packet_type() != PacketType::Multicast
            || header.group != Some(crate::EMERGENCY_GROUP_HINT)
            || !matches!(header.source, SourceAddrRef::FullKeyAt { .. })
            || header
                .sec_info
                .is_none_or(|sec_info| sec_info.scf.encrypted())
        {
            return false;
        }
        let Ok(key) = self
            .crypto
            .derive_public_group_key(crate::EMERGENCY_GROUP_NAME)
        else {
            return false;
        };
        let k_mic = self.crypto.derive_group_keys(&key).k_mic;
        let (Ok(tag), Some(mic)) = (
            self.crypto.packet_tag(&k_mic, header, frame, None),
            frame.get(header.mic_range.clone()),
        ) else {
            return false;
        };
        tag.get(..mic.len()) == Some(mic)
    }

    fn plan_forwarding(
        &mut self,
        frame: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        rx: &RxInfo,
        left_to_others: &mut bool,
    ) -> Option<ForwardPlan> {
        // A forwarding-critical option this node cannot interpret, whether
        // unrecognized or malformed, may carry a restriction it cannot honor.
        if options.refuses_forwarding() {
            return None;
        }

        let repeater_hint = self.own_repeater_hint()?;
        let station_action = self.classify_forward_station_action(header, options)?;

        let source_route_bytes = options
            .source_route
            .as_ref()
            .and_then(|range| frame.get(range.clone()))
            .unwrap_or(&[]);
        if !source_route_bytes.len().is_multiple_of(2) {
            return None;
        }

        let mut consume_source_route = false;
        let mut decrement_flood_hops = false;
        let mut insert_region_code = None;
        let mut delay_ms = 0u64;
        let mut adaptive_flood = false;
        let mut adaptive_first_hop = false;

        if !source_route_bytes.is_empty() {
            // A source-routed hop costs no flood budget, even the one that
            // consumes the last hint: `FHOPS` counts flood hops only
            // (packet-structure.md § Flood Hop Count). Emptying the route
            // makes the packet floodable, but the transition is observed by
            // the *next* repeater, which sees an empty route and pays for the
            // first real flood hop. Everything gated below—hop accounting,
            // signal thresholds, region policy, contention delay—is flood
            // behavior and does not apply to a hop that was named explicitly.
            if source_route_bytes[..2] != repeater_hint.0 {
                return None;
            }
            consume_source_route = true;
        } else {
            decrement_flood_hops = true;
        }

        if decrement_flood_hops {
            let flood_hops = header.flood_hops?;
            // A packet that has already flooded 15 hops has no room to count
            // another, whatever budget it still claims.
            if flood_hops.remaining() == 0 || flood_hops.accumulated() == 0x0F {
                return None;
            }
            adaptive_flood = self.repeater.mode == RepeaterMode::Adaptive;
            if adaptive_flood {
                // A transmitter this strong stands beside this node, and
                // reaches what it would. Only a radio measures that.
                let beside =
                    rx.origin.is_measured() && rx.rssi >= self.repeater.adaptive_beside_rssi_dbm;
                if beside || !self.adaptive_cluster_admits() {
                    *left_to_others = true;
                    return None;
                }
                // A flood nobody has forwarded yet came from its originator:
                // no hop spent, and no source route that brought it here.
                // Carrying that one shows a neighbor nobody else serves.
                adaptive_first_hop =
                    flood_hops.accumulated() == 0 && options.source_route.is_none();
            }
            // Signal-quality filtering applies only to flood forwarding,
            // not to source-routed hops—and only to frames that arrived
            // over a radio. A minimum RSSI asks how far away the sender
            // was; over a wire the question has no answer, and any value
            // the comparison reads is one nobody measured.
            if rx.origin.is_measured() {
                // Packet-imposed thresholds are part of the packet's normal
                // forwarding behavior, not an administrator policy on this
                // repeater. Give them precedence for attribution: if the
                // packet would reject itself, a stricter local floor does not
                // turn that same refusal into a policy drop.
                let packet_rejects = options
                    .min_rssi
                    .map(|min_rssi| rx.rssi < min_rssi)
                    .unwrap_or(false)
                    || options
                        .min_snr
                        .map(|min_snr| rx.snr < Snr::from_decibels(min_snr))
                        .unwrap_or(false);
                if packet_rejects {
                    return None;
                }

                let local_policy_rejects = self
                    .repeater
                    .min_rssi
                    .map(|min_rssi| rx.rssi < min_rssi)
                    .unwrap_or(false)
                    || self
                        .repeater
                        .min_snr
                        .map(|min_snr| rx.snr < Snr::from_decibels(min_snr))
                        .unwrap_or(false);
                if local_policy_rejects {
                    MacCounters::bump(&mut self.counters.forward_dropped_policy);
                    return None;
                }
            }
            // Region policy and insertion (UEP-0023). A packet that lists
            // regions is confined to them; one with an intent, or no Region
            // option, is unconfined, and takes this repeater's default
            // region, which replaces any intent.
            match options.region {
                Some(RegionOption::List(confined)) => {
                    // An empty configured list imposes no regional restriction.
                    if !self.repeater.regions.is_empty()
                        && !confined
                            .iter()
                            .any(|code| self.repeater.regions.contains(&code))
                    {
                        MacCounters::bump(&mut self.counters.forward_dropped_policy);
                        return None;
                    }
                }
                Some(RegionOption::Intent(_)) | None => {
                    insert_region_code = self.repeater.default_region;
                }
            }
            delay_ms = self.sample_flood_contention_delay_ms(rx, options);
            if adaptive_flood {
                delay_ms = delay_ms.saturating_add(self.adaptive_contention_offset_ms());
            }
            // An ack-requested packet flood-forwarded with no remaining
            // source-route hops elicits an immediate, CAD-skipping ACK from its
            // destination (channel-access.md § Immediate ACK Transmission);
            // hold the forward back long enough for that ACK to clear. Reaching
            // this branch already means the source route is exhausted, so the
            // "no remaining hops" half of the condition is satisfied here by
            // construction; the deferral path, which judges an overheard copy
            // that may still be routed, tests it explicitly.
            if header.ack_requested() {
                delay_ms = delay_ms.saturating_add(self.ack_guard_delay_ms());
            }
        }

        Some(ForwardPlan {
            repeater_hint,
            consume_source_route,
            decrement_flood_hops,
            insert_region_code,
            delay_ms,
            adaptive_flood,
            adaptive_first_hop,
            station_action,
            signal: hop_signal(rx),
        })
    }

    /// The Station Callsign edit a forward of this packet makes under this
    /// node's operating mode, or `None` when the mode declines it
    /// (UEP-0017 § Eligibility).
    fn classify_forward_station_action(
        &self,
        header: &PacketHeader,
        options: &ParsedOptions,
    ) -> Option<ForwardStationAction> {
        let encrypted = header.sec_info.is_some_and(|sec| sec.scf.encrypted());
        let amateur = !encrypted && options.operator_callsign.is_some();
        let station = self.repeater.station_callsign.is_some();
        match self.operating_policy.amateur_radio_mode {
            AmateurRadioMode::Unlicensed => Some(ForwardStationAction::Remove),
            AmateurRadioMode::LicensedOnly => {
                (amateur && station).then_some(ForwardStationAction::Set)
            }
            AmateurRadioMode::Hybrid if amateur && station => Some(ForwardStationAction::Set),
            AmateurRadioMode::Hybrid => Some(ForwardStationAction::Remove),
        }
    }

    /// Rewrite `src` for forwarding into `dst`, fitting its trace to
    /// `max_frame`.
    ///
    /// A Trace option's value is the only part of the rewrite that depends
    /// on the room left: the frame is first rewritten with an empty Trace,
    /// which measures everything else it carries (inserted Region and
    /// Station Callsign included), and then again with the trace given
    /// whatever that leaves.
    fn rewrite_forwarded_frame(
        &self,
        src: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        plan: ForwardPlan,
        max_frame: usize,
        dst: &mut [u8],
    ) -> Result<usize, CapacityError> {
        if options.trace.is_none() {
            return self.rewrite_forwarded_frame_with(
                src,
                header,
                options,
                plan,
                TraceRewrite::Measure,
                dst,
            );
        }
        let measured = self.rewrite_forwarded_frame_with(
            src,
            header,
            options,
            plan,
            TraceRewrite::Measure,
            dst,
        )?;
        // The empty Trace record is its one header byte.
        let budget = max_frame.checked_sub(measured - 1).ok_or(CapacityError)?;
        self.rewrite_forwarded_frame_with(
            src,
            header,
            options,
            plan,
            TraceRewrite::Budget(budget),
            dst,
        )
    }

    fn rewrite_forwarded_frame_with(
        &self,
        src: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        plan: ForwardPlan,
        trace: TraceRewrite,
        dst: &mut [u8],
    ) -> Result<usize, CapacityError> {
        if dst.is_empty() {
            return Err(CapacityError);
        }

        // FCF (no options bit in new format)
        dst[0] = umsh_core::Fcf::new(
            header.packet_type(),
            header.fcf.full_source(),
            header.flood_hops.is_some(),
        )
        .0;
        let mut cursor = 1;

        // FHOPS
        if let Some(flood_hops) = header.flood_hops {
            let next = if plan.decrement_flood_hops {
                flood_hops.decremented().0
            } else {
                flood_hops.0
            };
            *dst.get_mut(cursor).ok_or(CapacityError)? = next;
            cursor += 1;
        }

        // Fixed core: DST/GROUP/SRC/SECINFO from original (between FHOPS and options)
        let fhops_len = usize::from(header.flood_hops.is_some());
        let fixed_core = src
            .get(1 + fhops_len..header.options_range.start)
            .ok_or(CapacityError)?;
        let core_end = cursor + fixed_core.len();
        dst.get_mut(cursor..core_end)
            .ok_or(CapacityError)?
            .copy_from_slice(fixed_core);
        cursor = core_end;

        // Re-encoded options (without 0xFF—caller emits marker)
        let options_len =
            self.encode_forwarded_options(src, header, options, plan, trace, &mut dst[cursor..])?;
        cursor += options_len;

        // 0xFF marker when a body follows (not needed for MAC ack whose trailer is at fixed offset)
        let needs_marker = !matches!(header.packet_type(), PacketType::MacAck)
            && header.options_range.end < header.total_len;
        if needs_marker {
            *dst.get_mut(cursor).ok_or(CapacityError)? = 0xFF;
            cursor += 1;
        }

        // Body + MIC from original (src[options_range.end] is already past the original 0xFF)
        let tail = src
            .get(header.options_range.end..header.total_len)
            .ok_or(CapacityError)?;
        let end = cursor + tail.len();
        dst.get_mut(cursor..end)
            .ok_or(CapacityError)?
            .copy_from_slice(tail);
        Ok(end)
    }

    fn encode_forwarded_options(
        &self,
        src: &[u8],
        header: &PacketHeader,
        _options: &ParsedOptions,
        plan: ForwardPlan,
        trace: TraceRewrite,
        dst: &mut [u8],
    ) -> Result<usize, CapacityError> {
        let mut encoder = OptionEncoder::new(dst);
        let mut inserted_region = false;
        // The Station Callsign still to write: Set leaves exactly one, in
        // the place of the first the packet carried or inserted in order,
        // and Remove leaves none.
        let mut station = match plan.station_action {
            ForwardStationAction::Set => Some(
                self.repeater
                    .station_callsign
                    .as_ref()
                    .ok_or(CapacityError)?
                    .as_trimmed_slice(),
            ),
            ForwardStationAction::Remove => None,
        };
        let mut seen_singletons = 0u16;

        if !header.options_range.is_empty() {
            for entry in umsh_core::iter_options(src, header.options_range.clone()) {
                let (number, value) = entry.map_err(|_| CapacityError)?;
                // A repeated singleton was read from its first occurrence
                // (a repeated critical one is never forwarded), so only
                // that occurrence is carried on.
                if OptionNumber::from(number).is_singleton() {
                    let bit = 1u16 << number;
                    if seen_singletons & bit != 0 {
                        continue;
                    }
                    seen_singletons |= bit;
                }
                if !inserted_region
                    && let Some(region_code) = plan.insert_region_code
                    && number > OptionNumber::Region.as_u16()
                {
                    encoder
                        .put(OptionNumber::Region.as_u16(), &region_code)
                        .map_err(|_| CapacityError)?;
                    inserted_region = true;
                }
                if number > OptionNumber::StationCallsign.as_u16()
                    && let Some(value) = station.take()
                {
                    encoder
                        .put(OptionNumber::StationCallsign.as_u16(), value)
                        .map_err(|_| CapacityError)?;
                }

                match OptionNumber::from(number) {
                    // The first Region option, the only one carried on. An
                    // insertion planned for a packet that carries one
                    // replaces its intent; a list is carried unchanged.
                    OptionNumber::Region => {
                        inserted_region = true;
                        let carried = match plan.insert_region_code {
                            Some(ref code) if value.len() == 1 => code.as_slice(),
                            _ => value,
                        };
                        encoder.put(number, carried).map_err(|_| CapacityError)?;
                    }
                    // `plan_forwarding` refused a malformed trace, so this
                    // one parses.
                    OptionNumber::Trace => match trace {
                        TraceRewrite::Measure => {
                            encoder.put(number, &[]).map_err(|_| CapacityError)?;
                        }
                        TraceRewrite::Budget(budget) => {
                            let parsed = TraceRef::parse(value).ok_or(CapacityError)?;
                            let own = TraceRecord {
                                hint: plan.repeater_hint,
                                signal: plan.signal,
                            };
                            let mut forwarded = [0u8; FRAME];
                            let len = parsed
                                .forwarded(own, budget, &mut forwarded)
                                .ok_or(CapacityError)?;
                            encoder
                                .put(number, &forwarded[..len])
                                .map_err(|_| CapacityError)?;
                        }
                    },
                    OptionNumber::SourceRoute if plan.consume_source_route => {
                        if value.len() < 2 || value.len() % 2 != 0 {
                            return Err(CapacityError);
                        }
                        let remaining = if value.len() > 2 { &value[2..] } else { &[] };
                        encoder.put(number, remaining).map_err(|_| CapacityError)?;
                    }
                    OptionNumber::StationCallsign => {
                        if let Some(value) = station.take() {
                            encoder.put(number, value).map_err(|_| CapacityError)?;
                        }
                    }
                    _ => {
                        encoder.put(number, value).map_err(|_| CapacityError)?;
                    }
                }
            }
        }

        // Whatever is still to insert goes last, in increasing order.
        if let Some(region_code) = plan.insert_region_code
            && !inserted_region
        {
            encoder
                .put(OptionNumber::Region.as_u16(), &region_code)
                .map_err(|_| CapacityError)?;
        }
        if let Some(value) = station {
            encoder
                .put(OptionNumber::StationCallsign.as_u16(), value)
                .map_err(|_| CapacityError)?;
        }
        Ok(encoder.finish())
    }

    /// Route Retry `count` of the attempt `resend` (UEP-0016 § The Retry):
    /// along `route`, a candidate route, with the margin past its end, or
    /// when there is none, a flood at the send's flood budget.
    fn synthesize_route_retry_resend(
        &self,
        peer: &PublicKey,
        resend: &ResendRecord<FRAME>,
        count: u8,
        route: Option<&[RepeaterHint]>,
    ) -> Option<ResendRecord<FRAME>> {
        if !(1..=umsh_core::ROUTE_RETRY_CAP).contains(&count) {
            return None;
        }
        let header = PacketHeader::parse(resend.frame.as_slice()).ok()?;
        let source_route = resend
            .source_route
            .as_ref()
            .filter(|route| !route.is_empty());
        if source_route.is_none() && resend.requested_flood_hops.is_none() {
            // Neither a route to abandon nor an application budget to flood.
            return None;
        }

        let flood_hops = match route {
            // The margin, never past the flood budget.
            Some(_) => crate::ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS
                .min(resend.requested_flood_hops.unwrap_or(0)),
            None => self.route_retry_flood_hops(
                peer,
                &header,
                source_route,
                resend.requested_flood_hops,
            )?,
        };
        // A route to a direct neighbor names no hop, and is sent without
        // the option.
        let hints = route.filter(|route| !route.is_empty());
        let has_flood_hops = flood_hops > 0;
        let mut rewritten = [0u8; FRAME];

        // FCF
        rewritten[0] = umsh_core::Fcf::new(
            header.packet_type(),
            header.fcf.full_source(),
            has_flood_hops,
        )
        .0;
        let mut cursor = 1;

        // FHOPS
        if has_flood_hops {
            *rewritten.get_mut(cursor)? = FloodHops::new(flood_hops, 0)?.0;
            cursor += 1;
        }

        // Fixed core: DST/GROUP/SRC/SECINFO from original
        let fhops_len = usize::from(header.flood_hops.is_some());
        let fixed_core = resend
            .frame
            .get(1 + fhops_len..header.options_range.start)?;
        let core_end = cursor + fixed_core.len();
        rewritten
            .get_mut(cursor..core_end)?
            .copy_from_slice(fixed_core);
        cursor = core_end;

        // Re-encoded options
        let options_len = Self::encode_route_retry_options(
            resend.frame.as_slice(),
            header.options_range.clone(),
            count,
            hints,
            &mut rewritten[cursor..],
        )
        .ok()?;
        cursor += options_len;

        // 0xFF marker when body follows
        let needs_marker = !matches!(header.packet_type(), PacketType::MacAck)
            && header.options_range.end < header.total_len;
        if needs_marker {
            *rewritten.get_mut(cursor)? = 0xFF;
            cursor += 1;
        }

        // Body + MIC from original
        let tail = resend
            .frame
            .get(header.options_range.end..header.total_len)?;
        let end = cursor + tail.len();
        rewritten.get_mut(cursor..end)?.copy_from_slice(tail);

        ResendRecord::try_new(&rewritten[..end], hints)
            .ok()
            .map(|record| record.with_requested_flood_hops(resend.requested_flood_hops))
    }

    /// The option block of Route Retry `count` of the attempt whose options
    /// are `src[options_range]`, following `route` when there is one.
    ///
    /// The retry carries its count, the route it follows, if any, in place
    /// of the attempt's, and a trace, so that the destination learns a way
    /// back. Each is inserted in number order, and a trace the attempt
    /// already carried is kept.
    fn encode_route_retry_options(
        src: &[u8],
        options_range: core::ops::Range<usize>,
        count: u8,
        route: Option<&[RepeaterHint]>,
        dst: &mut [u8],
    ) -> Result<usize, CapacityError> {
        let mut hints = [0u8; 2 * MAX_SOURCE_ROUTE_HINTS];
        let route = route.map(|route| {
            let mut len = 0;
            for (slot, hint) in hints.as_chunks_mut::<2>().0.iter_mut().zip(route) {
                *slot = hint.0;
                len += 2;
            }
            &hints[..len]
        });
        // Each value is taken once it is written; `None` writes nothing.
        let mut added: [(OptionNumber, Option<&[u8]>); 3] = [
            (OptionNumber::SourceRoute, route),
            (
                OptionNumber::RouteRetry,
                Some(umsh_core::route_retry_value(count)),
            ),
            (OptionNumber::Trace, Some(&[])),
        ];
        fn put_once(
            encoder: &mut OptionEncoder<'_>,
            (option, value): &mut (OptionNumber, Option<&[u8]>),
        ) -> Result<(), CapacityError> {
            match value.take() {
                Some(value) => encoder
                    .put(option.as_u16(), value)
                    .map_err(|_| CapacityError),
                None => Ok(()),
            }
        }
        let mut encoder = OptionEncoder::new(dst);

        if !options_range.is_empty() {
            for entry in umsh_core::iter_options(src, options_range) {
                let (number, value) = entry.map_err(|_| CapacityError)?;
                for entry in added.iter_mut() {
                    if number > entry.0.as_u16() {
                        put_once(&mut encoder, entry)?;
                    }
                }
                match OptionNumber::from(number) {
                    // Replaced: the first in its place, and any repeat
                    // dropped.
                    OptionNumber::SourceRoute => put_once(&mut encoder, &mut added[0])?,
                    OptionNumber::RouteRetry => put_once(&mut encoder, &mut added[1])?,
                    other => {
                        if other == OptionNumber::Trace {
                            added[2].1 = None;
                        }
                        encoder.put(number, value).map_err(|_| CapacityError)?;
                    }
                }
            }
        }

        for entry in added.iter_mut() {
            put_once(&mut encoder, entry)?;
        }

        Ok(encoder.finish())
    }

    fn route_retry_flood_hops(
        &self,
        peer: &PublicKey,
        header: &PacketHeader,
        source_route: Option<&heapless::Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
        requested: Option<u8>,
    ) -> Option<u8> {
        // The failed attempt was narrowed against a route assumption—either
        // an attached source route, or a cached route that clamped `FHOPS_REM`
        // below what was asked for. Rediscovery has to reach past the break,
        // so prefer the budget the application was willing to spend; it is
        // also the ceiling, since route recovery may undo the MAC's narrowing
        // but not exceed the caller's own limit. A send that already flooded
        // at that budget retries at it unchanged.
        let requested = requested
            .filter(|hops| *hops > 0)
            .map(|hops| hops.clamp(1, MAX_FLOOD_HOPS));
        let existing = header
            .flood_hops
            .map(|hops| hops.remaining())
            .filter(|hops| *hops > 0);
        let cached = self
            .peer_registry
            .lookup_by_key(peer)
            .and_then(|(_, info)| match info.route.as_ref() {
                Some(crate::CachedRoute::Flood { flood_hops, .. }) => {
                    Some((*flood_hops).clamp(1, MAX_FLOOD_HOPS))
                }
                _ => None,
            });
        let route_len = source_route
            .and_then(|route| u8::try_from(route.len()).ok())
            .map(|hops| hops.clamp(1, MAX_FLOOD_HOPS));

        requested.or(existing).or(cached).or(route_len).or(Some(5))
    }

    fn own_repeater_hint(&self) -> Option<RepeaterHint> {
        self.identities
            .iter()
            .filter_map(|slot| slot.as_ref())
            .next()
            .map(|slot| slot.identity().public_key().repeater_hint())
    }

    fn effective_min_snr(options: &ParsedOptions, repeater: &RepeaterConfig) -> Option<i8> {
        match (options.min_snr, repeater.min_snr) {
            (Some(packet), Some(local)) => Some(packet.max(local)),
            (Some(packet), None) => Some(packet),
            (None, Some(local)) => Some(local),
            (None, None) => None,
        }
    }

    /// Deterministic flood-forwarding contention window, plus its random
    /// tie-breaker (channel-access.md § Flood Forwarding Contention).
    ///
    /// Two clamped terms describe the reception: `quality` from SNR, which says
    /// how cleanly the frame was demodulated, and `signal` from RSSI, which says
    /// how loud its transmitter is here. The window takes
    /// `max(1 − quality, signal)`, so a repeater waits longer if either the copy
    /// it holds is poor *or* it sits close enough to the previous hop that its
    /// forward would mostly cover ground already covered. Clean, distant
    /// receptions—the ones that carry the flood outward—go first.
    ///
    /// The SNR scale is measured up from the spreading factor's demodulation
    /// floor, since the same reading is a comfortable margin at one spreading
    /// factor and a failing link at another. A reception below the scale
    /// waits out the whole window before contending: any repeater that heard
    /// the frame cleanly forwards first, and this one forwards only if none
    /// did. The scale's bottom is raised to the effective minimum-SNR
    /// forwarding threshold when one is set: eligibility already cut the
    /// range off there, and grading receptions against ground none of them
    /// can occupy would compress every survivor toward "clean".
    fn sample_flood_contention_delay_ms(&mut self, rx: &RxInfo, options: &ParsedOptions) -> u64 {
        // Contention delay staggers the repeaters that all heard one
        // transmission, weighted so the best-placed one goes first. A
        // frame handed over a point-to-point link was heard by exactly
        // one repeater, so there is no race to stagger. A frame from a
        // bearer was heard by every node on it, equally well, so the race
        // is there and nothing ranks the runners: the window is drawn
        // uniformly.
        match rx.origin {
            RxOrigin::Air => {}
            RxOrigin::Bearer(_) => return self.sample_unranked_contention_delay_ms(),
            RxOrigin::LocalTx | RxOrigin::Backhaul => return 0,
        }
        let floor = lora_snr_floor_cb(self.radio.spreading_factor());
        let effective_threshold = Self::effective_min_snr(options, &self.repeater)
            .map_or(i32::MIN, |threshold_db| i32::from(threshold_db) * 10);
        let snr_low = (floor + i32::from(self.repeater.flood_contention_snr_low_margin_db) * 10)
            .max(effective_threshold);
        let snr_high = (floor + i32::from(self.repeater.flood_contention_snr_high_margin_db) * 10)
            .max(snr_low + 10);
        let snr_received = i32::from(rx.snr.as_centibels());
        let quality_den = (snr_high - snr_low) as u64;
        let quality_num = (snr_received - snr_low).clamp(0, snr_high - snr_low) as u64;

        let rssi_low = i32::from(self.repeater.flood_contention_rssi_low_dbm);
        let rssi_high =
            i32::from(self.repeater.flood_contention_rssi_high_dbm).max(rssi_low.saturating_add(1));
        let rssi_received = i32::from(rx.rssi);
        let signal_den = (rssi_high - rssi_low) as u64;
        let signal_num = (rssi_received - rssi_low).clamp(0, rssi_high - rssi_low) as u64;

        let t_frame_ms = u64::from(self.radio.t_frame_ms());
        let min_window_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_min_window_percent))
            / 100;
        let max_window_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_max_window_percent))
            / 100;
        let max_window_ms = max_window_ms.max(min_window_ms);
        let span_ms = max_window_ms.saturating_sub(min_window_ms);
        // span × (1 − quality) and span × signal, each as one integer product.
        let quality_term = span_ms.saturating_mul(quality_den - quality_num) / quality_den;
        let signal_term = span_ms.saturating_mul(signal_num) / signal_den;

        let jitter_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_jitter_percent))
            / 100;
        let window_ms = if snr_received < snr_low {
            max_window_ms.saturating_add(jitter_ms)
        } else {
            min_window_ms.saturating_add(quality_term.max(signal_term))
        };
        if jitter_ms == 0 {
            window_ms
        } else {
            window_ms.saturating_add(self.rng.random_range(..jitter_ms.saturating_add(1)))
        }
    }

    /// A contention delay drawn uniformly over the flood contention window,
    /// plus the usual jitter, for receptions that carry no measurement to
    /// rank by.
    fn sample_unranked_contention_delay_ms(&mut self) -> u64 {
        let t_frame_ms = u64::from(self.radio.t_frame_ms());
        let min_window_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_min_window_percent))
            / 100;
        let max_window_ms = (t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_max_window_percent))
            / 100)
            .max(min_window_ms);
        let jitter_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_jitter_percent))
            / 100;
        let span_ms = max_window_ms
            .saturating_sub(min_window_ms)
            .saturating_add(jitter_ms);
        min_window_ms.saturating_add(self.rng.random_range(..span_ms.saturating_add(1)))
    }

    /// `D_ack`, the acknowledgment protection interval (UEP-0012): the head
    /// start a destination's immediate acknowledgment gets before any
    /// forward of the same packet may transmit, and how long an
    /// acknowledgment quiet period lasts.
    fn ack_guard_delay_ms(&self) -> u64 {
        u64::from(self.radio.ack_timing().d_ack_ms)
    }

    /// Routing identity used for duplicate suppression at repeaters.
    ///
    /// Defined in [`crate::forward_id`], which every forwarder in the mesh
    /// shares.
    pub(crate) fn forward_dup_key(header: &PacketHeader, frame: &[u8]) -> Option<DupCacheKey> {
        crate::forward_id::forwarding_dup_key_parsed(header, frame)
    }

    fn defer_pending_forward(
        &mut self,
        key: &DupCacheKey,
        frame: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        options: &ParsedOptions,
    ) {
        // Deferral answers to the radio channel: someone else's repeat was
        // heard on it, so this one can wait or go. A copy from a bearer or
        // a backhaul link was heard on no radio channel, and says nothing
        // about who will hear this one.
        if rx.origin != RxOrigin::Air {
            return;
        }
        // Deferral governs only the first decision to forward. A forward
        // that already aired is waiting on its next hop, and a copy that
        // did not confirm it is one from behind: the previous hop's retry.
        //
        // An adaptive forwarder's forward answers only to a copy someone
        // else forwarded. The originator sending the packet again shows the
        // opposite, that nobody carried it, which is when the adaptive
        // forward is wanted.
        //
        // A routed hop gives way to nobody: the route named this node. A
        // flood forward gives way only to a copy already carried as far as
        // its own would go. A copy from behind, such as the originator's own
        // retry, is a sign the packet has not gone on.
        let Some(mut queued) = self.tx_queue.remove_first_matching(|entry| {
            entry.priority.is_forward()
                && !entry.forward_watch.is_routed()
                && Self::confirmation_key(entry.frame.as_slice())
                    .map(|entry_key| &entry_key == key)
                    .unwrap_or(false)
                && if entry.adaptive.is_flood() {
                    crate::forward_id::serves_neighborhood(entry.frame.as_slice(), frame)
                } else {
                    crate::forward_id::carried_as_far(entry.frame.as_slice(), frame)
                }
        }) else {
            return;
        };

        // `forward_deferrals` counts the copies already heard, so this one
        // is the next; the copy that reaches the limit abandons the forward.
        // An adaptive forwarder gives way to the first. Engaged, it holds
        // on through as many as a repeater would for a flood that arrived
        // already forwarded, which may be on its way to the neighbor it
        // carries for. A flood from its originator is not: another
        // forwarder's copy of that one is the whole of what was wanted.
        let tolerant = self.adaptive_engaged() && queued.adaptive != AdaptiveFlood::FirstHop;
        let abandon_copies = if queued.adaptive.is_flood() && !tolerant {
            1
        } else {
            self.repeater.flood_contention_abandon_copies
        };
        if queued.forward_deferrals.saturating_add(1) >= abandon_copies {
            return;
        }

        let now_ms = self.clock.now_ms();
        let mut delay_ms = self.sample_flood_contention_delay_ms(rx, options);
        if queued.adaptive.is_flood() {
            delay_ms = delay_ms.saturating_add(self.adaptive_contention_offset_ms());
        }
        // The overheard copy may itself elicit an immediate ACK from the
        // destination; give that ACK the same head start as on first receipt.
        let overheard_has_route_hints = options
            .source_route
            .as_ref()
            .map(|range| !range.is_empty())
            .unwrap_or(false);
        if header.ack_requested() && !overheard_has_route_hints {
            delay_ms = delay_ms.saturating_add(self.ack_guard_delay_ms());
        }
        queued.not_before_ms = now_ms.saturating_add(delay_ms);
        queued.forward_deferrals = queued.forward_deferrals.saturating_add(1);
        let _ = self.tx_queue.enqueue_entry(queued);
    }

    /// Let any queued forward the destination may already have acknowledged
    /// yield to a busy channel.
    ///
    /// A MAC ack echoes `ack_mic`—the first four bytes of the acknowledged
    /// packet's on-wire MIC—which every forwarder can read without keys, and
    /// which survives the rewrites a repeater performs. A forward still
    /// sitting in the transmit queue when that ack is overheard has probably
    /// been overtaken by events. The [ACK protection interval] exists to put
    /// the ack on the air first, which is what makes this observation
    /// available.
    ///
    /// Probably, not provably: a repeater holds no key for the `ack_tag`,
    /// and anyone who heard the packet can send its `ack_mic`. So the forward
    /// is not removed. It keeps its place and its delay, and only its
    /// channel-access budget shrinks to [`ACK_HINTED_CAD_ATTEMPTS`]: on a
    /// clear channel it airs as it would have, and on a busy one it gives
    /// way at once instead of contending for airtime the destination
    /// probably does not need. A forward given up that way releases its
    /// duplicate key like any forward that never aired, so a forged ack
    /// costs the sender one retry at most.
    ///
    /// This acts on what is queued at this instant and leaves nothing
    /// behind. A [route-retry] copy that arrives later carries a distinct
    /// forwarding identity and is queued with the full budget.
    ///
    /// Only unattributed forwards are eligible. A queued frame carrying a
    /// receipt is this node's own send, whose completion is decided by the
    /// authenticated `ack_tag` in [`Mac::complete_ack`], never by a four-byte
    /// public prefix.
    ///
    /// `acks_too` widens this to queued forwards of MAC acks carrying the
    /// same `ack_mic`, for an acknowledgment that arrived as an [Ack MIC
    /// option]: the packet carrying the option takes the acknowledgment the
    /// rest of the way, so the standalone ack probably has nothing left to
    /// deliver. A standalone ack never passes it—a MAC ack's own trailer
    /// opens with the four bytes it echoes, so a second copy would hint the
    /// first.
    ///
    /// A forward that already aired and is waiting on its next hop is
    /// answered instead: the acknowledgment is the evidence it was waiting
    /// for, and it is withdrawn. A forged one costs that forward its
    /// retries, which leaves it no worse off than a forward never listened
    /// for. A forward hinted before it aired is, for the same reason, not
    /// listened for once it does.
    ///
    /// [ACK protection interval]: https://darconeous.github.io/umsh/docs/protocol/channel-access.html#ack-protection-interval
    /// [route-retry]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#route-retry-option-6
    /// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
    fn hint_forwards_for_ack_mic(&mut self, ack_mic: &[u8], acks_too: bool) -> usize {
        if ack_mic.len() != 4 {
            return 0;
        }
        // The acknowledgment this node was staying quiet for has arrived.
        // Read from its public half alone, like everything here: a
        // forged one only returns the node to ordinary channel sensing.
        for quiet in [&mut self.ack_quiet_sent, &mut self.ack_quiet_heard] {
            if quiet.is_some_and(|quiet| quiet.ack_mic[..] == *ack_mic) {
                *quiet = None;
            }
        }
        self.tx_queue.remove_all_matching(|entry| {
            entry.forward_watch.has_aired()
                && Self::forward_named_by_ack_mic(entry, ack_mic, acks_too)
        });
        const HINTED: u8 = MAX_CAD_ATTEMPTS - ACK_HINTED_CAD_ATTEMPTS;
        let mut hinted = 0;
        for entry in self.tx_queue.iter_mut() {
            if entry.cad_attempts < HINTED
                && Self::forward_named_by_ack_mic(entry, ack_mic, acks_too)
            {
                entry.cad_attempts = HINTED;
                if entry.forward_watch.is_routed() {
                    entry.forward_watch = ForwardWatch::Routed;
                }
                hinted += 1;
            }
        }
        if hinted > 0 {
            MacCounters::bump(&mut self.counters.forward_cancelled);
        }
        hinted
    }

    /// Whether `entry` is a forward of the packet an acknowledgment echoing
    /// `ack_mic` answers.
    fn forward_named_by_ack_mic(entry: &QueuedTx<FRAME>, ack_mic: &[u8], acks_too: bool) -> bool {
        if !entry.priority.is_forward() || entry.receipt.is_some() {
            return false;
        }
        let frame = entry.frame.as_slice();
        let Ok(header) = PacketHeader::parse(frame) else {
            return false;
        };
        // Only the packet types whose destination emits a MAC ack can be
        // the subject of one. Without this, a forwarded ack awaiting
        // transmission would be hinted by a second copy of itself: a MAC
        // ack's own trailer opens with the same four bytes it echoes.
        let eligible = match header.packet_type() {
            PacketType::UnicastAckReq | PacketType::GroupUnicastAckReq => true,
            PacketType::MacAck => acks_too,
            _ => false,
        };
        eligible
            && frame
                .get(header.mic_range.clone())
                .and_then(|mic| mic.get(..4))
                .is_some_and(|prefix| prefix == ack_mic)
    }

    /// Hint the queued forwards named by a piggy-backed [Ack MIC option]
    /// ([`Mac::hint_forwards_for_ack_mic`]).
    ///
    /// The option carries the same correlation handle as a standalone ack, on
    /// an ordinary authenticated packet travelling the other way. It sits in
    /// the options block, which is not encrypted, so a forwarder reads it
    /// under the same terms as the standalone form, and no better: the
    /// packet's MIC is not the forwarder's to check. Because it carries the
    /// acknowledgment onward itself, it also hints any queued forward of the
    /// standalone ack it duplicates.
    ///
    /// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
    fn hint_forwards_for_ack_mic_option(&mut self, frame: &[u8], header: &PacketHeader) {
        if let Some(ack_mic) = ack_mic_option(frame, header) {
            self.hint_forwards_for_ack_mic(&ack_mic, true);
        }
    }

    /// Complete the send a received packet acknowledges through its
    /// [Ack MIC option], and read the Route Report `payload` may be.
    ///
    /// The packet was accepted from `peer`, so its own MIC already proves
    /// the acknowledgment genuine; the option only names which outstanding
    /// send it is for. Whether a standalone ack for the same send arrives
    /// before or after changes nothing: whichever lands first completes it,
    /// and the other matches nothing.
    ///
    /// A report that completes no send, an unsolicited one above all, is
    /// raised to `local_id`, the identity it reached, as an event of its
    /// own.
    ///
    /// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
    #[allow(
        clippy::too_many_arguments,
        reason = "the frame, its opened payload, and how it was heard"
    )]
    fn complete_ack_from_option(
        &mut self,
        local_id: LocalIdentityId,
        peer: &PublicKey,
        frame: &[u8],
        payload: &[u8],
        header: &PacketHeader,
        rx: &RxInfo,
        received_at_ms: u64,
        on_event: &mut impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) {
        let (acked, report) = self.acked_by_option(peer, frame, payload, header, rx);
        let Some(acked) = acked else {
            if let Some(report) = report {
                on_event(
                    local_id,
                    crate::MacEventRef::RouteReportReceived {
                        peer: *peer,
                        report,
                        rx: rx_metadata(rx, received_at_ms),
                    },
                );
            }
            return;
        };
        let (hop_count, trace) = ack_path(frame, header);
        on_event(
            acked.identity_id,
            crate::MacEventRef::AckReceived {
                peer: *peer,
                receipt: acked.receipt,
                route_retry: acked.route_retry,
                flooded: acked.flooded,
                rx: rx_metadata(rx, received_at_ms),
                hop_count,
                trace,
                report,
            },
        );
    }

    /// The send a received packet's [Ack MIC option] completes, if any, and
    /// the Route Report `payload` may be, after learning what it says
    /// (`read_route_report`). Without the `route-report-requester`
    /// feature a report is not read at all.
    ///
    /// With the requester, kept out of line, apart from the event, so that
    /// the receive path, built once for each event handler, holds one call
    /// to what reading a report takes.
    ///
    /// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
    #[cfg_attr(feature = "route-report-requester", inline(never))]
    fn acked_by_option<'f>(
        &mut self,
        peer: &PublicKey,
        frame: &[u8],
        payload: &'f [u8],
        header: &PacketHeader,
        rx: &RxInfo,
    ) -> (Option<AckedSend>, Option<crate::RouteReport<'f>>) {
        // No standalone ack's trailer is known here, so nothing is
        // remembered for later copies: a piggy-backed ack has none.
        #[cfg(feature = "route-report-requester")]
        let report = crate::route_reports::route_report_in(payload);
        // A report echoes the count of the copy it describes; any other
        // packet's own count says nothing about the send it acknowledges.
        #[cfg(feature = "route-report-requester")]
        let echoed = report.as_ref().map(crate::RouteReport::echoed);
        #[cfg(feature = "route-report-requester")]
        let attempt = echoed.as_ref().map(|echoed| echoed.route_retry_count);
        #[cfg(not(feature = "route-report-requester"))]
        let attempt = None;
        let acked = ack_mic_option(frame, header).and_then(|ack_mic| {
            self.complete_ack_reporting_retry(peer, attempt, |pending| {
                pending.ack_v[..4] == ack_mic
            })
        });
        #[cfg(feature = "route-report-requester")]
        if let (Some(report), Some(echoed)) = (&report, &echoed) {
            MacCounters::bump(if acked.is_some() {
                &mut self.counters.route_reports_received
            } else {
                &mut self.counters.route_reports_unsolicited
            });
            self.read_route_report(peer, report, echoed, acked.as_ref(), rx);
        }
        #[cfg(not(feature = "route-report-requester"))]
        let (report, _) = (None, (payload, rx));
        (acked, report)
    }

    /// Learn what a Route Report from `peer` says about the way to it
    /// (UEP-0016 § Reading a Report, § Trust). `acked` is the send its Ack
    /// MIC completed, if any; `echoed`, the report's echoed options.
    ///
    /// A report teaches only when it acknowledged a send that followed no
    /// trial route and describes the copy its sender accepted: the path
    /// its trace names is then offered as any learned route is, scored on
    /// the same terms. Any other report's path is kept only as a candidate
    /// route for a Route Retry to try.
    #[cfg(feature = "route-report-requester")]
    fn read_route_report(
        &mut self,
        peer: &PublicKey,
        report: &crate::RouteReport<'_>,
        echoed: &ParsedOptions,
        acked: Option<&AckedSend>,
        rx: &RxInfo,
    ) {
        // A replayed report describes a path minutes stale.
        if rx.buffered.is_some() {
            return;
        }
        let Some((peer_id, _)) = self.peer_registry.lookup_by_key(peer) else {
            return;
        };
        let now_ms = self.clock.now_ms();
        let trace = echoed.trace(report.echo());
        let path = crate::route_reports::reported_path(report, trace);
        let teaching = report.accepted() && acked.is_some_and(|acked| !acked.trial);
        if !teaching {
            if let Some(path) = path {
                self.peer_registry
                    .offer_candidate_route(peer_id, path.hints, path.forward, now_ms);
            }
            return;
        }
        let (route, score, last_hop) = if let Some(path) = path {
            if let Some(trace) = trace {
                self.note_uplinks_from(trace, echoed.source_route.is_some());
            }
            let route = if path.hints.is_empty() {
                CachedRoute::Direct
            } else {
                CachedRoute::Source(path.hints)
            };
            (route, Some(path.comparable), Some(report.signal()))
        } else {
            let followed = acked.and_then(|acked| acked.followed);
            match crate::route_reports::reported_reach(report, echoed, trace, followed) {
                Some(crate::route_reports::ReportedReach::Direct { signal }) => {
                    let score = path_score([Hop::from_reported_entry(signal)]);
                    (CachedRoute::Direct, Some(score), Some(signal))
                }
                Some(crate::route_reports::ReportedReach::LastHop { far, signal }) => {
                    self.peer_registry.refresh_last_hop(peer_id, far, signal);
                    return;
                }
                Some(crate::route_reports::ReportedReach::Flood {
                    flood_hops,
                    regions,
                }) => (
                    CachedRoute::Flood {
                        flood_hops,
                        regions,
                    },
                    None,
                    None,
                ),
                None => return,
            }
        };
        self.peer_registry.offer_route(
            peer_id,
            RouteOffer {
                route,
                score,
                supersedes: false,
                acknowledgment: false,
                last_hop,
            },
            now_ms,
        );
    }

    async fn service_post_tx_listen(
        &mut self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as Radio>::Error>> {
        loop {
            self.expire_post_tx_listen_if_needed();
            if self.post_tx_listen.is_none() {
                return Ok(());
            }

            let handled = self.receive_one(&mut on_event).await?;
            if !handled {
                return Ok(());
            }
        }
    }

    /// Start the completion timers for a tracked send that just went on the
    /// air. Receipts are numbered per identity, so the send is found by
    /// both: a session identity's receipts restart where its parent's
    /// already run.
    fn note_transmitted_tracked(
        &mut self,
        identity_id: LocalIdentityId,
        receipt: SendReceipt,
        frame: &[u8],
    ) {
        let sent_ms = self.clock.now_ms();
        let direct_ack_deadline_ms = sent_ms.saturating_add(self.direct_ack_timeout_ms());
        let forwarded_ack_deadline_ms = sent_ms
            .saturating_add(self.forwarded_ack_timeout_ms(Self::allowed_forward_count(frame)));
        let confirm_timeout_ms = self.forward_confirm_timeout_ms();
        let retry_period_ms = self.forward_retry_period_ms();
        let confirm_key = Self::confirmation_key(frame);

        let post_tx_listen = {
            let Some(pending) = self
                .identity_mut(identity_id)
                .and_then(|slot| slot.pending_ack_mut(&receipt))
            else {
                return;
            };

            let needs_forward_confirmation = match pending.state {
                crate::AckState::Queued {
                    needs_forward_confirmation,
                } => {
                    // Only a send's first transmission leaves `Queued`.
                    pending.sent_ms = sent_ms;
                    needs_forward_confirmation
                }
                crate::AckState::RetryQueued => true,
                _ => return,
            };

            pending.confirm_key = confirm_key.clone();
            // Zero means the send has never aired and its window is still to
            // be set. A route retry arrives here already armed—it has to be,
            // to survive the wait in the queue—and keeps the deadline it was
            // scheduled with.
            if pending.ack_deadline_ms == 0 {
                pending.ack_deadline_ms = match (pending.completion, needs_forward_confirmation) {
                    (CompletionSignal::RepeatOnly, _) => {
                        sent_ms.saturating_add(Self::repeat_confirm_timeout_ms(
                            confirm_timeout_ms,
                            retry_period_ms,
                            pending.max_retries,
                        ))
                    }
                    (CompletionSignal::Ack, true) => forwarded_ack_deadline_ms,
                    (CompletionSignal::Ack, false) => direct_ack_deadline_ms,
                };
            }

            if needs_forward_confirmation {
                let deadline_ms = sent_ms.saturating_add(confirm_timeout_ms);
                pending.state = crate::AckState::AwaitingForward {
                    confirm_deadline_ms: deadline_ms,
                };
                // The dedicated listen window—which holds all other
                // transmissions back for the whole confirmation wait—is
                // reserved for sends with an ACK on the line. A repeat-only
                // send is best-effort by construction; the pending entry
                // matches an overheard repeat whenever the radio hears one,
                // and stalling unrelated traffic for seconds is a price
                // best-effort delivery does not get to charge.
                if pending.expects_ack() {
                    confirm_key.map(|confirm_key| PostTxListen {
                        identity_id,
                        receipt,
                        confirm_key,
                        deadline_ms,
                    })
                } else {
                    None
                }
            } else {
                pending.state = crate::AckState::AwaitingAck;
                None
            }
        };

        self.post_tx_listen = post_tx_listen;
    }

    fn expire_post_tx_listen_if_needed(&mut self) {
        let should_clear = self
            .post_tx_listen
            .as_ref()
            .map(|listen| self.clock.now_ms() >= listen.deadline_ms)
            .unwrap_or(false);
        if should_clear {
            self.post_tx_listen = None;
        }
    }

    /// How long to wait for the next hop to retransmit before retrying.
    ///
    /// The next hop must hear the frame out, wait out its contention window and
    /// jitter, hold back for the destination's immediate ACK, and then transmit:
    /// `2 × T_frame + W_max + 2 × W_jitter + D_ack`, which at the default
    /// tuning is `2.95 × T_frame` (repeater-operation.md § Forwarding
    /// Confirmation).
    /// Record a forwarding identity in the duplicate cache.
    ///
    /// A MAC ack's entry lives for a confirmation timeout and one frame
    /// time: long enough to absorb a routed ack's single retry and the late
    /// flood copies of one exchange. A re-acknowledgment answering a Route
    /// Retry carries the retry's count, so it is an identity of its own, one
    /// per retry, and is carried however soon it follows.
    fn insert_forwarding_identity(&mut self, key: DupCacheKey, now_ms: u64) {
        let ack_ttl_ms = self
            .forward_confirm_timeout_ms()
            .saturating_add(u64::from(self.radio.t_frame_ms()));
        self.dup_cache.set_ack_ttl_ms(ack_ttl_ms);
        self.dup_cache.insert(key, now_ms);
    }

    fn forward_confirm_timeout_ms(&self) -> u64 {
        let t_frame_ms = u64::from(self.radio.t_frame_ms());
        t_frame_ms
            .saturating_add(self.max_forward_contention_delay_ms())
            .saturating_add(self.ack_guard_delay_ms())
            .saturating_add(t_frame_ms)
    }

    /// Longest contention delay a forwarding repeater can draw: a reception
    /// below the SNR band waits out the window at its maximum and one jitter
    /// range, then draws from the jitter range again.
    fn max_forward_contention_delay_ms(&self) -> u64 {
        let t_frame_ms = u64::from(self.radio.t_frame_ms());
        let max_window_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_max_window_percent))
            / 100;
        let jitter_ms = t_frame_ms
            .saturating_mul(u64::from(self.repeater.flood_contention_jitter_percent))
            / 100;
        max_window_ms.saturating_add(jitter_ms.saturating_mul(2))
    }

    /// Jitter cap for a forwarding-confirmation retry: one frame time, flat
    /// across the ladder.
    ///
    /// The jitter exists to decorrelate retries between nodes, and one frame
    /// time is all that takes. Growing the delay would only stretch the
    /// ladder: every window it adds is time the payload spends undelivered,
    /// and a packet the mesh cannot carry after three prompt attempts is
    /// better dropped than delivered tens of seconds late.
    fn forward_retry_backoff_cap_ms(&self) -> u32 {
        self.radio.t_frame_ms()
    }

    /// Whether a timed-out send earns its first Route Retry. Whether any
    /// further one follows is [`next_route_retry`]'s to say.
    ///
    /// A send that carried a route assumption always does. An attached source
    /// route is the obvious case: the named path did not deliver. The subtler
    /// one is a flood budget the MAC narrowed on the sender's behalf. A peer
    /// cached as [`CachedRoute::Direct`] transmits at one flood hop at most,
    /// and often none, however wide a flood the application asked for, so a
    /// peer that has since moved out of direct range cannot be reached by
    /// repeating the same frame—and nothing in the options records that a
    /// route was ever assumed. That is the same staleness as a dead
    /// source-route hint, kept in `FHOPS` instead of in an option.
    ///
    /// A send that assumed nothing—a flood at the whole budget asked for—
    /// earns it only when `peer_heard_recently`. Then the likelier failure is
    /// the way back: the peer holds a route to us that no longer works, and
    /// its ack died on it. A MAC ack is never itself acknowledged, so only a
    /// second copy of the request, arriving after the peer already answered
    /// the first, can tell the peer so. The retry floods at the same budget;
    /// it never widens what the application was willing to spend.
    ///
    /// A [reachability test](SendOptions::reachability_test) earns it
    /// unheard: whether the peer is there is the question being asked, and a
    /// dead way back would answer it wrongly.
    ///
    /// `provisional` says the send followed a provisional route, which is
    /// an assumed route whatever the frame's shape shows.
    fn can_attempt_route_retry(
        pending: &PendingAck<FRAME>,
        provisional: bool,
        peer_heard_recently: bool,
    ) -> bool {
        let Ok(header) = PacketHeader::parse(pending.resend.frame.as_slice()) else {
            return false;
        };
        let has_source_route = pending
            .resend
            .source_route
            .as_ref()
            .is_some_and(|route| !route.is_empty());
        // An absent `FHOPS` byte is a budget of zero: the send went out direct.
        let sent = header
            .flood_hops
            .map(|hops| hops.remaining())
            .unwrap_or_default();
        let narrowed = pending
            .resend
            .requested_flood_hops
            .is_some_and(|requested| requested > sent);
        route_retry_eligible(
            pending.expects_ack(),
            pending.resend.requested_flood_hops,
            provisional || has_source_route || narrowed,
            peer_heard_recently || pending.reachability_test,
        )
    }

    fn direct_ack_timeout_ms(&self) -> u64 {
        u64::from(self.radio.t_frame_ms()).saturating_mul(10)
    }

    /// How long an ACK-requested send that travels through repeaters waits
    /// before the ACK is declared lost.
    ///
    /// The retry ladder covers the first hop—that is the only hop this node
    /// can observe. Everything past it is distance: the packet has to cross
    /// `forwards` repeaters to arrive and the ACK has to cross them back, and
    /// each crossing costs a frame time plus the forwarder's contention window
    /// and ACK guard. Charging for that distance is what keeps a delivery that
    /// genuinely succeeded from reporting a timeout to the application; a
    /// single frame time, which is what this allowed before, only ever
    /// sufficed for a one-hop return.
    fn forwarded_ack_timeout_ms(&self, forwards: u8) -> u64 {
        self.first_hop_ladder_ms().saturating_add(
            self.forward_crossing_ms()
                .saturating_mul(2)
                .saturating_mul(u64::from(forwards.max(1))),
        )
    }

    /// The forwarding-confirmation ladder a send climbs on its first hop
    /// before it is given up on: every retry, each waited out.
    fn first_hop_ladder_ms(&self) -> u64 {
        Self::repeat_confirm_timeout_ms(
            self.forward_confirm_timeout_ms(),
            self.forward_retry_period_ms(),
            MAX_FORWARD_RETRIES,
        )
    }

    /// What one repeater's forward of a frame costs: the frame time, the
    /// forwarder's contention window, and the ACK guard.
    pub(crate) fn forward_crossing_ms(&self) -> u64 {
        let t_frame_ms = u64::from(self.radio.t_frame_ms());
        self.forward_confirm_timeout_ms()
            .saturating_sub(t_frame_ms)
            .max(t_frame_ms)
    }

    /// How long a node that asks a question waits for the answer, when the
    /// question crosses `forwards` repeaters and the answer is sent asking
    /// for an acknowledgment.
    ///
    /// Allows for the question arriving only on its last forwarding retry,
    /// and then, for each Route Retry the answerer may make, an attempt at
    /// the answer being lost, the answerer waiting out its acknowledgment,
    /// and the retry crossing back after its backoff. An estimate, not a
    /// bound: time the answer spends queued at the answerer is not counted,
    /// and this node's radio, repeater, and Route Retry settings stand in for
    /// the answerer's.
    pub fn acknowledged_answer_wait_ms(&self, forwards: u8) -> u64 {
        let crossing_ms = self
            .forward_crossing_ms()
            .saturating_mul(u64::from(forwards.max(1)));
        let question_ms = self.first_hop_ladder_ms().saturating_add(crossing_ms);
        let retry_ms = u64::from(self.forward_retry_backoff_cap_ms()).saturating_add(crossing_ms);
        question_ms.saturating_add(
            self.forwarded_ack_timeout_ms(forwards)
                .saturating_add(retry_ms)
                .saturating_mul(u64::from(ROUTE_RETRIES_PER_SEND)),
        )
    }

    /// Repeater forwards the sender allowed this frame, and so the distance
    /// its ACK has to come back over.
    ///
    /// A hybrid route spends both budgets in turn, so they add: every
    /// source-route hint names one forward, and every remaining flood hop
    /// permits one more. The floor of one keeps a frame whose header cannot
    /// be re-read from collapsing the return allowance to nothing.
    fn allowed_forward_count(frame: &[u8]) -> u8 {
        let Ok(header) = PacketHeader::parse(frame) else {
            return 1;
        };
        let mut forwards = header
            .flood_hops
            .map(|flood_hops| flood_hops.remaining())
            .unwrap_or(0);
        if let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone())
            && let Some(range) = options.source_route
        {
            forwards = forwards.saturating_add(u8::try_from(range.len() / 2).unwrap_or(u8::MAX));
        }
        forwards.max(1)
    }

    /// How long a send waits to overhear its own packet carried onward before
    /// the attempt is over.
    ///
    /// This spans the send's whole retry ladder: every confirmation window
    /// plus the backoff that separates them. A send with no ACK to wait for
    /// ends here; an ACK-requested send allows a further frame time for the
    /// ack to return.
    fn repeat_confirm_timeout_ms(
        confirm_timeout_ms: u64,
        retry_period_ms: u64,
        retries: u8,
    ) -> u64 {
        confirm_timeout_ms.saturating_add(retry_period_ms.saturating_mul(u64::from(retries)))
    }

    /// One rung of the retry ladder: the worst-case backoff before a retry
    /// plus the confirmation window after it.
    fn forward_retry_period_ms(&self) -> u64 {
        u64::from(self.forward_retry_backoff_cap_ms())
            .saturating_add(self.forward_confirm_timeout_ms())
    }

    pub(crate) fn confirmation_key(frame: &[u8]) -> Option<DupCacheKey> {
        crate::forward_id::forwarding_dup_key(frame)
    }

    /// Record what a repeater's forward of a frame this node originated
    /// says about which repeaters hear us (see [`crate::uplinks`]).
    fn note_uplinks(&mut self, frame: &[u8]) {
        let Ok(header) = PacketHeader::parse(frame) else {
            return;
        };
        let Ok(options) = ParsedOptions::extract(frame, header.options_range.clone()) else {
            return;
        };
        if let Some(trace) = options.trace(frame) {
            self.note_uplinks_from(trace, options.source_route.is_some());
        }
    }

    /// [`Self::note_uplinks`] from the trace a forward of this node's own
    /// frame carried, or a Route Report echoed, and whether the frame
    /// followed a source route.
    fn note_uplinks_from(&mut self, trace: umsh_core::options::TraceRef<'_>, routed: bool) {
        // Only a complete trace says which repeater took the frame first.
        if !trace.is_complete() {
            return;
        }
        let now_ms = self.clock.now_ms();
        // The trace is prepended to, so the repeater that took the frame
        // off our transmission is the last entry, and its signal is how well
        // it heard us.
        let Some(first) = trace.entries().last() else {
            return;
        };
        self.uplinks.note_heard(first.hint, first.signal, now_ms);
        // Only a flood says anything about the rest. A flood repeater
        // forwards the first copy it accepts, and ours went out first, so a
        // repeater that forwarded someone else's copy did not take ours. A
        // hop named in a source route forwards when its turn comes whether
        // or not it heard us.
        if !routed {
            for entry in trace.entries().take(trace.len() - 1) {
                self.uplinks.note_unheard(entry.hint, now_ms);
            }
        }
    }

    /// Withdraw every aired forward that `frame`, keyed `key`, shows carried
    /// onward: the same packet ([`forward_id::same_packet`]) from further
    /// along its path ([`forward_id::carried_onward`]). A copy from behind
    /// is the same packet but answers nothing; a frame that shares the key
    /// but not the packet sets `mismatched`.
    ///
    /// Kept out of line so that what it parses stays off the receive
    /// path's frame.
    ///
    /// [`forward_id::same_packet`]: crate::forward_id::same_packet
    /// [`forward_id::carried_onward`]: crate::forward_id::carried_onward
    #[inline(never)]
    fn confirm_forwards_carried_onward(
        &mut self,
        key: &DupCacheKey,
        frame: &[u8],
        mismatched: &mut bool,
    ) {
        self.tx_queue.remove_all_matching(|entry| {
            if !entry.forward_watch.has_aired()
                || Self::confirmation_key(entry.frame.as_slice()).as_ref() != Some(key)
            {
                return false;
            }
            if !crate::forward_id::same_packet(entry.frame.as_slice(), frame) {
                *mismatched = true;
                return false;
            }
            crate::forward_id::carried_onward(entry.frame.as_slice(), frame)
        });
    }

    /// Check if a received frame confirms forwarding of a pending send.
    ///
    /// Confirmation is not tied to the post-transmit listen window. That
    /// window governs when this node stays off the air waiting; the sender's
    /// interest in hearing its packet carried onward outlives it. A repeat
    /// that arrives late—or while a retransmission is already sitting in
    /// backoff—is the same evidence it would have been a moment earlier, so
    /// every pending send still waiting for a repeat is matched, and a retry
    /// queued on its behalf is withdrawn.
    ///
    /// A frame matches a pending send only if it is that send's frame as a
    /// forwarder may have rewritten it ([`forward_id::same_packet`]); one
    /// that merely shares its routing identity confirms nothing and sets
    /// `mismatched`.
    ///
    /// Returns `Some((identity_id, receipt))` on successful confirmation,
    /// `None` otherwise. A send expecting an ACK moves on to wait for it; a
    /// [`CompletionSignal::RepeatOnly`] send is finished by the repeat itself.
    fn observe_forwarding_confirmation(
        &mut self,
        frame: &[u8],
        mismatched: &mut bool,
    ) -> Option<(LocalIdentityId, SendReceipt)> {
        self.expire_post_tx_listen_if_needed();
        let received_key = Self::confirmation_key(frame)?;
        self.confirm_forwards_carried_onward(&received_key, frame, mismatched);

        // Whatever the pending table decides below, the wait itself is over
        // once its frame is heard carried onward.
        if let Some(listen) = self
            .post_tx_listen
            .as_ref()
            .filter(|listen| listen.confirm_key == received_key)
            && self
                .identity(listen.identity_id)
                .and_then(|slot| slot.pending_ack(&listen.receipt))
                .is_none_or(|pending| {
                    crate::forward_id::same_packet(pending.resend.frame.as_slice(), frame)
                })
        {
            self.post_tx_listen = None;
        }

        let mut ours = false;
        let mut found = None;
        'search: for (index, slot) in self.identities.iter().enumerate() {
            let Some(slot) = slot.as_ref() else {
                continue;
            };
            for (receipt, pending) in slot.pending_acks.iter() {
                if pending.confirm_key.as_ref() != Some(&received_key) {
                    continue;
                }
                if !crate::forward_id::same_packet(pending.resend.frame.as_slice(), frame) {
                    *mismatched = true;
                    continue;
                }
                ours = true;
                if !matches!(
                    pending.state,
                    crate::AckState::AwaitingForward { .. } | crate::AckState::RetryQueued
                ) {
                    continue;
                }
                found = Some((LocalIdentityId(index as u8), *receipt, pending.completion));
                break 'search;
            }
        }
        // Every forward of our own frame says something about which
        // repeaters hear us, the first one and the ones after it alike.
        if ours {
            self.note_uplinks(frame);
        }
        let (identity_id, receipt, completion) = found?;

        // A retransmission scheduled while this confirmation was in flight has
        // been overtaken by it.
        self.tx_queue.remove_all_matching(|entry| {
            entry.receipt == Some(receipt) && entry.identity_id == Some(identity_id)
        });

        match completion {
            CompletionSignal::Ack => {
                if let Some(pending) = self
                    .identity_mut(identity_id)
                    .and_then(|slot| slot.pending_ack_mut(&receipt))
                {
                    pending.state = crate::AckState::AwaitingAck;
                }
            }
            // Nothing further is coming: the repeat was the whole point.
            CompletionSignal::RepeatOnly => {
                if let Some(slot) = self.identity_mut(identity_id) {
                    slot.pending_acks.remove(&receipt);
                }
            }
        }
        Some((identity_id, receipt))
    }
}

fn align_counter_boundary(value: u32) -> u32 {
    value & !TX_COUNTER_PERSIST_BLOCK_MASK
}

pub(crate) const fn nonzero_initial_frame_counter(random: u32) -> u32 {
    if random == 0 { 1 } else { random }
}

fn next_counter_persist_target(next_counter: u32) -> u32 {
    next_counter.wrapping_add(TX_COUNTER_PERSIST_BLOCK_SIZE) & !TX_COUNTER_PERSIST_BLOCK_MASK
}

/// Build the CounterStore context key for a peer's RX boundary.
///
/// Format: `mac.rx:` (7 bytes) + raw Ed25519 pubkey (32 bytes) = 39 bytes.
/// This is distinct from the TX key (which is the bare 32-byte local pubkey)
/// and from peer record keys in the flash KV store.
fn rx_counter_key_bytes(pk: &[u8; 32]) -> [u8; 39] {
    let mut key = [0u8; 39];
    key[..7].copy_from_slice(b"mac.rx:");
    key[7..].copy_from_slice(pk);
    key
}
