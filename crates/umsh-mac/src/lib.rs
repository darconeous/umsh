#![cfg_attr(not(feature = "std"), no_std)]

//! UMSH MAC-layer coordinator and supporting state types.
//!
//! > Note: This reference implementation is a work in progress and was developed
//! > with the assistance of an LLM. It should be considered experimental.
//!
//! This crate is the central runtime for the UMSH mesh protocol. It owns every piece of
//! radio-facing state and drives the full MAC lifecycle: receiving and authenticating
//! inbound frames, forwarding eligible frames as a repeater, issuing and verifying transport
//! ACKs, retransmitting unacknowledged sends, suppressing duplicates, enforcing replay
//! windows, managing frame-counter persistence, and servicing the outbound transmit queue.
//!
//! The crate is `no_std` compatible. All data structures are backed by
//! [`heapless`](https://docs.rs/heapless) fixed-capacity collections; capacity is controlled
//! by const-generic parameters on [`Mac`] so the compiler enforces sizing at build time with
//! zero heap allocation.
//!
//! # Architecture overview
//!
//! ```text
//! ┌────────────────────────────────────────────────────────────────┐
//! │  Application / upper layers                                    │
//! │  queue_broadcast / queue_unicast / queue_multicast / …         │
//! └──────────────────────────┬─────────────────────────────────────┘
//!                            │  SendOptions  →  SendReceipt
//!                            ▼
//! ┌────────────────────────────────────────────────────────────────┐
//! │  Mac<P>  (coordinator.rs)                                      │
//! │                                                                │
//! │  ┌─────────────────┐  ┌────────────────┐  ┌────────────────┐  │
//! │  │ IdentitySlot[N] │  │ PeerRegistry   │  │ GroupTable     │  │
//! │  │  frame counters │  │  public keys   │  │  group keys    │  │
//! │  │  pending ACKs   │  │  cached routes │  │  derived keys  │  │
//! │  │  pairwise keys  │  └────────────────┘  └────────────────┘  │
//! │  └─────────────────┘                                           │
//! │  ┌──────────────────────────────────────────────────────────┐  │
//! │  │ TxQueue  (priority-ordered outbound frame buffer)        │  │
//! │  └──────────────────────────────────────────────────────────┘  │
//! │  ┌──────────────────────────────────────────────────────────┐  │
//! │  │ DuplicateCache  │  ReplayWindow (per remote key)         │  │
//! │  └──────────────────────────────────────────────────────────┘  │
//! └──────────────────────────┬─────────────────────────────────────┘
//!                            │  async next_event()
//!                            ▼
//! ┌────────────────────────────────────────────────────────────────┐
//! │  Platform  (umsh-hal + umsh-crypto)                            │
//! │  Radio · Clock · Rng · Aes/Sha · CounterStore · KeyValueStore  │
//! └────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Modules and key types
//!
//! ## [`coordinator`]—the top-level state machine
//!
//! [`Mac<P>`] is the single top-level type. Create one with [`Mac::new`], register
//! identities and peers, then drive it with [`Mac::run`], [`Mac::run_quiet`], or
//! [`Mac::next_event`] depending on whether you want a long-lived driver loop or manual
//! multiplexing with other async work. Everything else in this crate exists to support
//! `Mac`.
//!
//! Supporting types in this module:
//!
//! - [`LocalIdentityId`]—opaque slot index returned when registering a local keypair.
//! - [`LocalIdentity`]—either a long-term platform identity or an ephemeral software
//!   identity for PFS sessions.
//! - [`IdentitySlot`]—per-identity runtime state: keys, frame counter, pending ACKs.
//! - [`OperatingPolicy`]—operating rules for the local node (amateur-radio mode,
//!   operator callsign, per-group overrides).
//! - [`RepeaterConfig`]—controls whether and how inbound frames are forwarded.
//! - [`AmateurRadioMode`]—the node's one operating mode, governing encryption and
//!   identification under amateur radio rules for what it sends, receives, and forwards.
//! - [`GroupPolicy`]—per-group overrides within an [`OperatingPolicy`].
//! - [`SendError`], [`MacError`], [`CounterPersistenceError`]—error types for queuing,
//!   runtime event processing, and frame-counter store operations respectively.
//!
//! ## [`send`]—outbound transmission types
//!
//! - [`SendOptions`]—high-level parameters for a single send: MIC size, encryption,
//!   flood hops, ACK request, source route, salt, etc.
//! - [`SendReceipt`]—opaque token returned for ACK-requested sends; matched against
//!   inbound MAC ACKs to confirm delivery.
//! - [`TxQueue`]—priority-ordered, fixed-capacity queue of sealed frames waiting for
//!   radio transmission.
//! - [`QueuedTx`]—one entry in the transmit queue; includes frame bytes, priority,
//!   not-before timestamp, and CAD retry count.
//! - [`TxPriority`]—priority classes from highest (`ImmediateAck`) to lowest
//!   (`Application`).
//! - [`AckState`]—ACK lifecycle state machine covering queued sends, forwarding
//!   confirmation, retry scheduling, and final destination ACK waiting.
//! - [`PendingAck`]—full tracking record for one in-flight ACK-requested send, stored
//!   in the identity slot until delivery is confirmed or the deadline expires.
//! - [`ResendRecord`]—verbatim sealed frame bytes retained for retransmission without
//!   re-sealing.
//!
//! ## [`cache`]—duplicate suppression and replay protection
//!
//! - [`DuplicateCache`]—a fixed-size FIFO ring that records recently-seen
//!   [`DupCacheKey`] values. Before forwarding or delivering any received frame, the
//!   coordinator checks this cache; matching entries are silently dropped. Prevents
//!   re-delivery of frames that echoed back via multiple repeater paths. Entries
//!   leave after [`DUP_CACHE_TTL_MS`] or when the ring recycles, whichever is first;
//!   a hashed key repeats for the life of the sender, so age is what releases it.
//! - [`DupCacheKey`]—keyed on the truncated MIC for authenticated packets (unforgeable
//!   and compact) or a 32-bit hash of the frame body for unauthenticated ones (broadcast).
//! - [`ReplayWindow`]—sliding window over one sender's frame counters. Rejects
//!   counter replays, frames behind the backward window or past its time bound,
//!   and frames too far ahead, while tolerating a small amount of out-of-order
//!   delivery. Backed by a [`RecentMic`] ring for
//!   backward-window disambiguation.
//! - [`ReplayVerdict`]—outcome of a replay check: `Accept`, `Replay`, `OutOfWindow`, or
//!   `Stale`.
//!
//! ## [`peers`]—remote peer and group registries
//!
//! - [`PeerRegistry`]—a flat list of [`PeerInfo`] records (public key + last-seen time +
//!   cached route). Looked up by hint or full key when matching inbound packets and routing
//!   outbound sends.
//! - [`PeerId`]—opaque index into the peer registry.
//! - [`CachedRoute`]—a direct link, an explicit source route, or a flood-distance
//!   estimate, learned from successfully received packets and used to route future sends
//!   without unnecessary flooding.
//! - [`PeerCryptoMap`]—per-identity map from [`PeerId`] to [`PeerCryptoState`]
//!   (established pairwise keys). One map per [`IdentitySlot`].
//!
//! ## [`rx_windows`]—receive windows per remote key
//!
//! - [`RxWindows`]—one [`RxWindow`] per remote public key, shared by every local
//!   identity: the sender's replay window and its persistence state. Registered peers'
//!   entries are persisted and never evicted; strangers' are RAM-only and LRU-evicted.
//! - [`GroupTable`]—flat list of registered groups. Each entry stores the raw group
//!   key and, precomputed at registration time, the derived `k_enc`/`k_mic` keys, the
//!   group hint, and the group ID. Looked up by group hint when authenticating inbound
//!   multicast and group-unicast frames. It keeps no replay state: an unsigned
//!   multicast is judged by duplicate suppression alone.
//!
//! ## [`handle`]—shared-ownership coordinator access
//!
//! - [`MacHandle`]—a `Copy`-able, lifetime-bounded reference to a `RefCell<Mac<P>>`.
//!   Designed for multi-task environments (e.g., `tokio` or RTOS task pairs) where one
//!   task runs the `next_event` loop while another enqueues sends or updates configuration
//!   without holding a long-lived mutable borrow.
//!
//! # Platform trait
//!
//! [`Platform`] is the single integration point. Implement it once per deployment target to
//! supply concrete driver types for all hardware abstractions:
//!
//! ```rust,ignore
//! struct MyPlatform;
//!
//! impl umsh_mac::Platform for MyPlatform {
//!     type Identity = MyHsmIdentity;
//!     type Aes      = MyAesDriver;
//!     type Sha      = MyShaDriver;
//!     type Radio    = MySx1262Driver;
//!     type Delay    = MyDelay;
//!     type Clock    = MyMonotonicClock;
//!     type Rng      = MyTrng;
//!     type CounterStore = MyFlashStore;
//!     type KeyValueStore = MyNvmStore;
//! }
//! ```
//!
//! The `umsh` workspace crate provides a `std`/`tokio`-backed implementation
//! (`tokio_support::StdPlatform`) suitable for desktop development and testing.
//!
//! # Frame-counter persistence
//!
//! UMSH uses a monotonic frame counter (not a timestamp) for replay protection. Because the
//! counter must never reuse a value, it must be committed to non-volatile storage before the
//! corresponding value is used on-air, or after a power cycle the counter could reset to a
//! previously-seen value, allowing old ciphertexts to replay. The coordinator manages this
//! automatically:
//!
//! 1. On startup, call [`Mac::load_persisted_counter`] for each long-term identity to read
//!    the last-committed boundary from the [`umsh_hal::CounterStore`] and set the live
//!    counter to the next safe starting point.
//! 2. At runtime, the coordinator schedules a persist whenever the live counter crosses a
//!    block boundary (every 128 frames). While a
//!    persist is pending, sends will eventually block with [`SendError::CounterPersistenceLag`]
//!    if the store is not flushed in time.
//! 3. The application calls [`Mac::service_counter_persistence`] (typically from the
//!    `next_event` callback or a background task) to drain the pending write queue.
//!
//! Receive baselines are persisted per registered peer, every
//! [`RX_COUNTER_PERSIST_INTERVAL`] accepted frames, and restored from the store before a
//! registered peer's first frame is judged.
//!
//! # `no_std` usage
//!
//! Enable `default-features = false` in `Cargo.toml`. The crate compiles without the
//! standard library. All capacity limits are compile-time const generics. The `std` feature
//! enables [`test_support`], which provides software-backed driver stubs for unit testing.

use embedded_hal_async::delay::DelayNs;

#[cfg(test)]
pub(crate) use umsh_crypto::replay::{RECENT_MIC_CAPACITY, REPLAY_STALE_MS};
/// Repeater hints a source route or trace route can name: one per repeater,
/// so a path one hop longer than this.
pub(crate) const MAX_SOURCE_ROUTE_HINTS: usize = 15;
pub(crate) const MAX_RESEND_FRAME_LEN: usize = 256;
pub(crate) const DEFAULT_DUP_CACHE_SIZE: usize = 64;
pub(crate) const MAX_FORWARD_RETRIES: u8 = 3;
/// Times a send that solicits no forwarding is sent again while its
/// acknowledgment is awaited ([Forwarding Confirmation][spec]).
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/repeater-operation.html#forwarding-confirmation
pub(crate) const MAX_DIRECT_RESENDS: u8 = 1;
/// Retries a routed MAC ack gets when no repeat of it is overheard.
///
/// One retry recovers an ack the repeater missed: the repeater has no
/// duplicate entry for it and carries the retry. If the repeater did carry
/// the first copy and only the overhearing failed, every byte-identical
/// retry lands inside its ack duplicate-cache lifetime and is suppressed, so
/// further retries cannot be confirmed and only spend airtime.
pub(crate) const MAX_ACK_FORWARD_RETRIES: u8 = 1;
/// Frames held at once while their senders are asked to vouch for them
/// ([Counter Resynchronization][spec]). A frame is held only when its
/// sender's counter has diverged, which takes lost state, so two covers
/// two peers recovering at once; a third replaces the oldest, and that
/// sender's send fails.
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/security.html#counter-resynchronization
pub(crate) const VERIFY_HELD_FRAMES: usize = 2;

/// CAD attempts a frame gets before it is dropped, from
/// [Channel Access § Backoff Procedure][spec]: one initial attempt and
/// fifteen retries. Public because every UMSH transmitter shares the
/// procedure—a host relaying frames onto a segment contends with the
/// same neighbors as the MAC does, and a second opinion about how long
/// to persist would just be a second, wrong answer.
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/channel-access.html#backoff-procedure
pub const MAX_CAD_ATTEMPTS: u8 = 16;

/// CAD attempts a queued forward has left once an overheard acknowledgment
/// names its packet ([Ack Cancellation][spec]). The acknowledgment can be
/// forged, so the forward is not dropped; it only stops contending for a
/// busy channel.
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/repeater-operation.html#ack-cancellation
pub(crate) const ACK_HINTED_CAD_ATTEMPTS: u8 = 1;

/// Acknowledgment-requested sends one identity keeps awaiting acknowledgment
/// from one peer at once: the receiver's backward window
/// ([Replay Detection][spec]), so that a retransmission of the earliest still
/// falls inside the window when nothing else was sent in between.
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/security.html#replay-detection
pub const MAX_ACKED_IN_FLIGHT_PER_PEER: usize =
    umsh_crypto::replay::REPLAY_BACKTRACK_SLOTS as usize;

/// Default identity-slot capacity for the common `Mac<P>` configuration.
pub const DEFAULT_IDENTITIES: usize = 4;
/// Default remote-peer capacity for the common `Mac<P>` configuration.
pub const DEFAULT_PEERS: usize = 16;
/// Default group capacity for the common `Mac<P>` configuration.
pub const DEFAULT_GROUPS: usize = 8;
/// Default pending-ACK capacity for the common `Mac<P>` configuration.
pub const DEFAULT_ACKS: usize = 16;
/// Default transmit-queue depth for the common `Mac<P>` configuration.
pub const DEFAULT_TX: usize = 16;
/// Default frame-buffer capacity for the common `Mac<P>` configuration.
pub const DEFAULT_FRAME: usize = MAX_RESEND_FRAME_LEN;
/// Default duplicate-cache capacity for the common `Mac<P>` configuration.
pub const DEFAULT_DUP: usize = DEFAULT_DUP_CACHE_SIZE;
/// Default capacity for routes held against learning (see
/// [`PeerRegistry::hold_route`]). None: holding a route is something an
/// application with a person choosing paths opts into.
pub const DEFAULT_ROUTE_HOLDS: usize = 0;
/// Default number of strangers—remote keys not registered as peers—whose
/// receive windows are kept, beside one per registered peer.
pub const DEFAULT_RX_STRANGERS: usize = 16;
/// Default number of retired addresses watched: addresses of sessions with
/// forward secrecy whose keys are gone, whose traffic is still recognized
/// so their peers can be told the session is over. Each is two keys; none
/// holds crypto state.
pub const DEFAULT_RETIRED: usize = 16;

/// Largest value the `FHOPS_REM` nibble can carry.
///
/// A larger budget cannot be encoded, so requests above it are clamped rather
/// than truncated—[`PacketBuilder::flood_hops`](umsh_core::PacketBuilder)
/// drops the whole field for an out-of-range value, which would turn "flood
/// further" into "do not flood at all".
pub const MAX_FLOOD_HOPS: u8 = 15;

/// The canonical name of the well-known `EMERGENCY` group (UEP-0021).
pub const EMERGENCY_GROUP_NAME: &str = "emergency";

/// The group hint of the well-known `EMERGENCY` group, which
/// [`EMERGENCY_GROUP_NAME`] derives (UEP-0021).
///
/// A repeater forwards an `EMERGENCY` multicast ahead of its other forwards.
/// The hint only picks out the frames worth checking: the frame must also
/// be unencrypted, carry its full source address, and verify under the
/// group's key.
pub const EMERGENCY_GROUP_HINT: umsh_core::GroupHint = umsh_core::GroupHint([0x26, 0xC7]);

pub use umsh_core::{
    ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS, RouteEvidence, STRONG_DIRECT_RSSI_DBM,
    WEAK_LAST_HOP_RSSI_DBM, established_route_slack,
};

/// How long a packet that reached us from a peer without flooding vouches
/// for the peer's path here. Past it, the next packet to the peer carries a
/// trace route so the peer can learn a fresh one.
pub const TRACE_ROUTE_REFRESH_MS: u64 = 5 * 60 * 1000;

/// Error returned when a fixed-capacity MAC data structure is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityError;

/// Error returned when adding a peer to the MAC peer registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddPeerError {
    /// The peer-registry table is full.
    Capacity,
    /// The public-key bytes do not decode to a valid Ed25519 point on the curve.
    InvalidPublicKey,
}

impl From<CapacityError> for AddPeerError {
    fn from(_: CapacityError) -> Self {
        AddPeerError::Capacity
    }
}

/// Error returned when adding a public group to the MAC group table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddGroupError {
    /// The group table is full.
    Capacity,
    /// The group name failed canonicalization (non-ASCII or too long).
    InvalidName(umsh_crypto::GroupNameError),
}

impl From<CapacityError> for AddGroupError {
    fn from(_: CapacityError) -> Self {
        AddGroupError::Capacity
    }
}

/// Bundle of platform-specific associated types used by the higher layers.
pub trait Platform {
    /// Local identity implementation.
    type Identity: umsh_crypto::NodeIdentity;
    /// AES provider implementation.
    type Aes: umsh_crypto::AesProvider;
    /// SHA/HMAC provider implementation.
    type Sha: umsh_crypto::Sha256Provider;
    /// Radio implementation.
    type Radio: umsh_hal::Radio;
    /// Async delay implementation.
    type Delay: DelayNs;
    /// Monotonic clock implementation.
    type Clock: umsh_hal::Clock;
    /// Random-number generator implementation.
    type Rng: rand::CryptoRng;
    /// Persistent frame-counter store implementation.
    type CounterStore: umsh_hal::CounterStore;
    /// General-purpose persistent key-value store implementation.
    type KeyValueStore: umsh_hal::KeyValueStore;
}

mod admission;
mod cache;
mod coordinator;
mod echo_watch;
pub mod forward_id;
mod handle;
mod neighbors;
mod observations;
mod occupancy;
mod peers;
mod route_reports;
mod route_score;
pub mod rx_windows;
mod send;
#[cfg(feature = "route-reports-unsolicited")]
mod unsolicited_reports;
mod uplinks;

pub use admission::{
    AUTO_REGISTER_QUOTA, AUTO_REGISTER_WINDOW_MS, REFUSED_KEY_TTL_MS, REFUSED_KEYS,
};
pub use cache::{
    DUP_CACHE_TTL_MS, DupCacheKey, DuplicateCache, FIRST_COPY_CACHE_TTL_MS, RecentMic,
    ReplayVerdict, ReplayWindow, RxAcceptance,
};
pub use coordinator::{
    AmateurRadioMode, CounterPersistenceError, GroupPolicy, IdentitySlot, LocalIdentity,
    LocalIdentityId, Mac, MacCounters, MacError, OperatingPolicy, PfsSessionPeer,
    REPEATERS_HEARD_WINDOW_MS, RepeaterConfig, RepeaterMode, RepeaterState, RetiredAddress,
    SendDestination, SendError, WakeReason,
};
#[cfg(feature = "sender-admission")]
pub use coordinator::{SOLICITED, SenderAdmission};
pub use echo_watch::ECHO_WATCH_MS;
pub use handle::MacHandle;
pub use observations::{
    MAX_TRANSMITTER_OBSERVATIONS, TransmitterObservation, TransmitterObservations,
};
#[cfg(feature = "route-report-candidates")]
pub use peers::CANDIDATE_ROUTES;
pub use peers::{
    CANDIDATE_ROUTE_LIFETIME_MS, CANDIDATE_ROUTE_SUPPRESSION_MS, CachedRoute, GroupState,
    GroupTable, HoldRelease, PROVISIONAL_ROUTE_LIFETIME_MS, PROVISIONAL_ROUTE_SUPPRESSION_MS,
    PROVISIONAL_ROUTES, PeerCryptoMap, PeerCryptoState, PeerHolder, PeerHolds, PeerId, PeerInfo,
    PeerRegistry, PeerRemoval, PeerRouteStatus, RouteCandidate, RouteHold, Vacancy,
};
pub use rx_windows::{NeedsRestore, RX_COUNTER_PERSIST_INTERVAL, RxWindow, RxWindows};
pub use send::{
    AckState, CompletionSignal, GroupInfoRef, MacEventRef, PacketFamily, PendingAck,
    PendingAckError, QueuedTx, ReceivedPacketRef, RepeaterHints, ResendRecord, RxMetadata,
    SendOptions, SendReceipt, SignatureStatus, TxAbandonReason, TxPriority, TxQueue,
};
pub use umsh_core::route_report::RouteReport;
pub use umsh_hal::{BearerId, Snr};

#[cfg(feature = "std")]
pub mod test_support;

#[cfg(test)]
mod tests;
