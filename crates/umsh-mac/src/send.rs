use core::num::NonZeroU8;
use heapless::Vec;
use umsh_core::{
    FloodHops, GroupHint, GroupKey, MicSize, NodeHint, PacketHeader, PacketType, ParsedOptions,
    PayloadType, PublicKey, RegionList, RegionOption, RepeaterHint, SecInfo, options::TraceRef,
};
use umsh_hal::Snr;

use crate::{
    CapacityError, LocalIdentityId, MAX_FORWARD_RETRIES, MAX_RESEND_FRAME_LEN,
    MAX_SOURCE_ROUTE_HINTS, RxAcceptance, cache::DupCacheKey,
};

/// Opaque tracking token for delivery or local transmission completion.
///
/// Setting [`SendOptions::track_transmission`] also returns a receipt for
/// unicast without requesting an ACK. In that case `Transmitted` confirms
/// local transmission and `TxAbandoned` reports failure to transmit; neither
/// implies that the receiver heard the packet.
///
/// When [`Mac::queue_unicast`](crate::Mac::queue_unicast) or
/// [`Mac::queue_group_unicast`](crate::Mac::queue_group_unicast) is called with
/// `options.ack_requested = true`, the coordinator allocates a `SendReceipt` from the
/// identity slot's internal sequence counter and returns it wrapped in `Some(...)`.
/// The application stores this token and watches for it to appear in a future MAC event
/// callback—either confirming delivery (MAC ACK received and verified) or reporting
/// failure (all retransmit attempts exhausted without a valid ACK).
///
/// Receipts are unique within the lifetime of an [`IdentitySlot`](crate::IdentitySlot)
/// (wrapping after ~4 billion sends). They are not meaningful across reboots or after
/// the identity slot is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SendReceipt(pub u32);

/// High-level transmission options passed to [`Mac`](crate::Mac) send helpers.
///
/// `SendOptions` expresses *what* the application wants from a send—the coordinator
/// translates these into packet-builder calls and enforces any
/// [`OperatingPolicy`](crate::OperatingPolicy) constraints before building the frame.
///
/// The default configuration (`SendOptions::default()`) is a reasonable starting point:
/// 16-byte MIC, encryption enabled, no ACK, 3-byte source hint, 5 flood hops, no trace
/// route, no salt.
///
/// `SendOptions` exposes a fluent builder API so applications can override only what they
/// care about:
///
/// ```rust
/// # use umsh_mac::SendOptions;
/// # use umsh_core::MicSize;
/// let opts = SendOptions::default()
///     .with_ack_requested(true)
///     .with_mic_size(MicSize::Mic8)
///     .with_flood_hops(3)
///     .with_trace();
/// ```
///
/// ## Field notes
///
/// - **`mic_size`**—trading MIC length against frame overhead. 16-byte MIC is strongly
///   preferred for unicast; 4-byte may be acceptable for low-bandwidth broadcast beacons.
/// - **`flood_hops`**—`None` disables flood forwarding (point-to-point or source-routed
///   only). `Some(n)` caps the initial `FHOPS_REM` budget; repeaters decrement it and drop
///   at zero. For unicast and group unicast this is a ceiling rather than a fixed value:
///   a route already learned for the peer narrows the budget to what that route costs plus
///   whatever slack the route's far end earns (see
///   [`established_route_slack`](crate::established_route_slack)), so an
///   established path does not re-flood the whole mesh. Clear the cached
///   route to restore the full requested discovery budget.
/// - **`trace`**—unicast and group unicast trace automatically when the peer
///   may hold no working path back: no route is known to it, its latest packet
///   had to flood to reach us, or nothing from it has reached us without
///   flooding for [`TRACE_ROUTE_REFRESH_MS`](crate::TRACE_ROUTE_REFRESH_MS).
///   Otherwise only on request. A frame with neither flood permission nor
///   source-route hints omits the option.
/// - **`full_source`**—include the full 32-byte public key instead of the 3-byte hint,
///   allowing the receiver to authenticate without a prior key exchange. Useful for first
///   contact or identity announcements; costs 29 extra bytes per frame.
/// - **`salt`**—append a random 2-byte salt to SECINFO, adding nonce diversity and
///   preventing correlation of frames sharing the same counter value across sessions.
/// - **`source_route`**—provide an explicit list of [`RepeaterHint`] values to route the
///   frame along a known path rather than relying on flood forwarding. Routed hops cost no
///   flood budget, and a route chosen here earns no slack past its far end, so a unicast
///   along it carries no flood-hop field unless `route_slack` asks for one.
/// - **`route_slack`**—the flood budget past the end of the route this send takes, in
///   place of what the MAC would allow: the slack after a source route, or the whole
///   budget of a send with none. Still capped by `flood_hops`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendOptions {
    /// Requested MIC size.
    pub mic_size: MicSize,
    /// Whether the payload should be encrypted when supported.
    pub encrypted: bool,
    /// Whether a transport ACK should be requested.
    pub ack_requested: bool,
    /// Return a local transmission receipt even without a wire ACK request.
    /// This does not alter the packet or its forwarding policy.
    pub track_transmission: bool,
    /// Whether to encode the full source public key.
    pub full_source: bool,
    /// Optional flood-hop budget.
    pub flood_hops: Option<u8>,
    /// Whether to include a Trace option.
    pub trace: bool,
    /// Optional explicit source route.
    pub source_route: Option<Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
    /// Flood budget past the end of the route, overriding the MAC's own.
    pub route_slack: Option<u8>,
    /// The regions a flood of the frame is confined to. Empty sends no
    /// Region option.
    pub regions: RegionList,
    /// Whether to include a random salt in SECINFO.
    pub salt: bool,
    /// Optional delay before the first transmit attempt, in milliseconds.
    ///
    /// The frame is sealed and queued immediately but held until the delay
    /// elapses. Used to desynchronize sends that many nodes may make at
    /// once—replies to a broadcast Identity Request, say—so they do not
    /// all hit the channel together. ACK deadlines start at the first
    /// actual transmit, not at queue time.
    pub tx_delay_ms: Option<u16>,
    /// The `ack_mic` of a received packet this send answers, carried as a
    /// piggy-backed acknowledgment (the Ack MIC option). Unicast and group
    /// unicast only; left off when it would not fit the frame.
    pub ack_mic: Option<[u8; 4]>,
    /// Whether to sign the frame with the sending identity: a Frame
    /// Signature option on a broadcast, `D` on a frame with SECINFO. Only
    /// the async broadcast and multicast sends sign.
    pub signed: bool,
    /// Whether this send tests that the peer can be reached. One that
    /// floods at its whole budget and goes unacknowledged then gets its
    /// Route Retry even when the peer has not been heard recently, which
    /// is otherwise what earns one.
    pub reachability_test: bool,
    /// Whether this send answers a request the destination made. Its
    /// acknowledgment confirms delivery and the route as for any send, but
    /// raises the peer's standing no higher: anyone can earn a reply by
    /// asking, so acknowledging one shows nothing a stranger could not.
    pub reply: bool,
    /// Transmit power in dBm for this send and every retransmission of
    /// it, ahead of the sending identity's; `None` leaves it to the
    /// identity.
    pub power_dbm: Option<i8>,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            mic_size: MicSize::Mic16,
            encrypted: true,
            ack_requested: false,
            track_transmission: false,
            full_source: false,
            flood_hops: Some(5),
            trace: false,
            source_route: None,
            route_slack: None,
            regions: RegionList::new(),
            salt: false,
            tx_delay_ms: None,
            ack_mic: None,
            signed: false,
            reachability_test: false,
            reply: false,
            power_dbm: None,
        }
    }
}

impl SendOptions {
    /// Override the MIC size.
    pub fn with_mic_size(mut self, mic_size: MicSize) -> Self {
        self.mic_size = mic_size;
        self
    }

    /// Set whether the send should request an ACK.
    pub fn with_ack_requested(mut self, value: bool) -> Self {
        self.ack_requested = value;
        self
    }

    /// Set the flood-hop budget.
    pub fn with_flood_hops(mut self, hops: u8) -> Self {
        self.flood_hops = Some(hops);
        self
    }

    /// Spend exactly `hops` of flood budget past the end of this send's
    /// route (see the type's `route_slack`). Also raises the requested
    /// budget to match, since that remains a ceiling.
    pub fn with_route_slack(mut self, hops: u8) -> Self {
        self.route_slack = Some(hops);
        self.flood_hops = Some(hops);
        self
    }

    /// Disable flood forwarding.
    pub fn no_flood(mut self) -> Self {
        self.flood_hops = None;
        self
    }

    /// Request that a trace-route option be added.
    ///
    /// This is a floor, not a switch: a unicast or group unicast to a peer
    /// that may hold no working path back carries a trace route whether or
    /// not the caller asked for one, so the destination can learn a path
    /// back. Leaving it unset means "no trace beyond what routing needs",
    /// not "never".
    ///
    /// It is a request rather than an instruction in the other direction too.
    /// A trace is written by the repeaters that carry the frame, so a frame
    /// that ends up with no flood budget and no source route carries none:
    /// nothing may forward it, and the option would arrive as empty as it
    /// left.
    pub fn with_trace(mut self) -> Self {
        self.trace = true;
        self
    }

    /// Copy a source route into fixed-capacity storage.
    pub fn try_with_source_route(mut self, route: &[RepeaterHint]) -> Result<Self, CapacityError> {
        let mut owned = Vec::new();
        for hint in route {
            owned.push(*hint).map_err(|_| CapacityError)?;
        }
        self.source_route = Some(owned);
        self.flood_hops
            .get_or_insert(route.len().min(u8::MAX as usize) as u8);
        Ok(self)
    }

    /// Sign the frame with the sending identity.
    pub fn with_signature(mut self) -> Self {
        self.signed = true;
        self
    }

    /// Request a random salt in SECINFO.
    pub fn with_salt(mut self) -> Self {
        self.salt = true;
        self
    }

    /// Force the source address to use the full public key.
    pub fn with_full_source(mut self) -> Self {
        self.full_source = true;
        self
    }

    /// Disable encryption for this send.
    pub fn unencrypted(mut self) -> Self {
        self.encrypted = false;
        self
    }

    /// Confine a flood of the frame to `regions`.
    pub fn with_regions(mut self, regions: RegionList) -> Self {
        self.regions = regions;
        self
    }

    /// Hold the frame for `delay_ms` before its first transmit attempt.
    pub fn with_tx_delay_ms(mut self, delay_ms: u16) -> Self {
        self.tx_delay_ms = Some(delay_ms);
        self
    }

    /// Acknowledge the received packet whose `ack_mic` this is, alongside
    /// whatever this send carries. The sender of that packet takes it as
    /// the acknowledgment, whichever of this and a standalone MAC ack
    /// reaches it first.
    pub fn with_ack_mic(mut self, ack_mic: [u8; 4]) -> Self {
        self.ack_mic = Some(ack_mic);
        self
    }

    /// Mark the send as a test of whether the peer can be reached.
    ///
    /// An unacknowledged flood to a peer not heard recently normally ends
    /// without a Route Retry: a peer that is gone answers a second flood no
    /// more than the first. A reachability test cannot leave it there. The
    /// peer may have acknowledged along a route back that no longer works,
    /// and only the retry gets it to acknowledge by flood instead, so
    /// without one the test reports a reachable peer as unreachable.
    pub fn as_reachability_test(mut self) -> Self {
        self.reachability_test = true;
        self
    }

    /// Mark the send as a [reply](Self::reply) to a request the
    /// destination made.
    pub fn as_reply(mut self) -> Self {
        self.reply = true;
        self
    }

    /// Send at `power_dbm` in dBm, retransmissions included; `None`
    /// leaves it to the sending identity.
    pub fn with_power_dbm(mut self, power_dbm: Option<i8>) -> Self {
        self.power_dbm = power_dbm;
        self
    }
}

/// Tracks which phase of the two-stage ACK lifecycle a pending transmission is in.
///
/// UMSH ACK-requested sends go through several waiting phases before the
/// coordinator either confirms delivery or gives up:
///
/// 1. **`Queued`**—the send has been accepted by the coordinator but has not yet gone
///    on-air. Deadlines do not begin running until the first successful transmit.
///
/// 2. **`AwaitingForward`**—after a forwarded send is transmitted, the coordinator
///    listens to see if the frame is re-broadcast by a repeater within
///    `confirm_deadline_ms`. Because LoRa links are half-duplex, the sender may not be in
///    direct range of the destination but *can* hear the repeater that retransmitted the
///    frame, providing an early, cheap confirmation that the packet made it to the next
///    hop.
///
/// 3. **`RetryQueued`**—the forwarding-confirmation timer expired, so the coordinator
///    scheduled a retransmission after jittered retry backoff. No forwarding-confirmation
///    timer runs in this state; a new one is armed only after the retransmission actually
///    goes on-air.
///
/// 4. **`AwaitingAck`**—the coordinator waits for the destination to return a MAC ACK
///    packet containing the correct ACK tag (a CMAC-derived value only the destination can
///    compute after successfully decrypting the original frame). The absolute deadline is
///    `PendingAck::ack_deadline_ms`; expiry means the send failed.
///
/// Nodes in direct radio range of the destination skip `AwaitingForward` entirely and move
/// from `Queued` straight to `AwaitingAck` after the first successful transmit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckState {
    /// Accepted for transmission but not yet sent.
    Queued { needs_forward_confirmation: bool },
    /// Waiting to overhear forwarding confirmation from the next hop.
    AwaitingForward { confirm_deadline_ms: u64 },
    /// Retransmission is queued with a retry backoff delay.
    RetryQueued,
    /// Waiting for the final destination's transport ACK.
    AwaitingAck,
}

/// Sealed frame bytes and optional source route retained for retransmission.
///
/// When the coordinator sends an ACK-requested packet, it must keep a verbatim copy of the
/// already-sealed frame for potential retransmission—not just the plaintext—because
/// re-building and re-sealing would produce a different ciphertext and a different ACK tag,
/// which the destination would not recognize.
///
/// `ResendRecord` stores up to `FRAME` bytes of the original sealed frame alongside any
/// source route that may need to be re-injected into the frame header on retransmit. Records
/// are created via [`ResendRecord::try_new`] and embedded inside [`PendingAck`]. The `FRAME`
/// const generic must be at least as large as the largest unicast frame the application will
/// send; oversized frames are rejected at queue time with [`crate::CapacityError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResendRecord<const FRAME: usize = MAX_RESEND_FRAME_LEN> {
    /// Exact sealed frame bytes.
    pub frame: Vec<u8, FRAME>,
    /// Optional source route retained for retransmission.
    pub source_route: Option<Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
    /// Flood budget the application originally asked for, before any narrowing
    /// against a cached route. A route-retry rebuild floods with this rather
    /// than the tight budget the failed attempt carried.
    pub requested_flood_hops: Option<u8>,
}

impl<const FRAME: usize> ResendRecord<FRAME> {
    /// Copy frame bytes and an optional route into fixed-capacity storage.
    pub fn try_new(
        frame: &[u8],
        source_route: Option<&[RepeaterHint]>,
    ) -> Result<Self, CapacityError> {
        let mut stored_frame = Vec::new();
        for byte in frame {
            stored_frame.push(*byte).map_err(|_| CapacityError)?;
        }

        let stored_route = match source_route {
            Some(route) => {
                let mut owned = Vec::new();
                for hint in route {
                    owned.push(*hint).map_err(|_| CapacityError)?;
                }
                Some(owned)
            }
            None => None,
        };

        Ok(Self {
            frame: stored_frame,
            source_route: stored_route,
            requested_flood_hops: None,
        })
    }

    /// Attach the flood budget the send was authorized to use.
    ///
    /// The frame itself may have gone out with a smaller `FHOPS_REM` because a
    /// cached route made a wide flood unnecessary; recovery from a failed route
    /// needs the original allowance back.
    pub fn with_requested_flood_hops(mut self, flood_hops: Option<u8>) -> Self {
        self.requested_flood_hops = flood_hops;
        self
    }
}

/// The signal that completes a tracked in-flight transmission.
///
/// An ACK-requested send finishes when the destination's transport ACK comes
/// back. A send that asked for no ACK but still travels through repeaters—
/// flood hops or a source route—has no such signal; the closest thing the
/// sender can observe is the next hop repeating the frame, so the overheard
/// repeat itself is the completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionSignal {
    /// A transport ACK is expected; `PendingAck::ack_v` is meaningful.
    Ack,
    /// No ACK will ever arrive; overhearing a repeat completes the send.
    RepeatOnly,
}

/// Complete tracking state for one in-flight tracked transmission.
///
/// The coordinator's [`IdentitySlot`](crate::IdentitySlot) maintains a `LinearMap` of
/// `PendingAck` records keyed by [`SendReceipt`], one per active tracked send—every
/// ACK-requested send, plus every non-ACK unicast or group unicast that travels through
/// repeaters and therefore retries until a repeat is heard ([`CompletionSignal`]). The
/// record holds everything needed to detect completion, detect timeout, and retransmit:
///
/// - **`ack_v`**—the request's S2V output. Its first four bytes are the `ack_mic`,
///   which correlates the destination's MAC ACK to this request, and the ack's keyed
///   `ack_tag` is bound to all of it. Only a node that received and authenticated the original frame can produce
///   that tag, so an ack that verifies is cryptographic proof of delivery.
/// - **`peer`**—the destination's full public key, used to look up the correct pending
///   entry when matching an inbound MAC ACK against the pending table.
/// - **`resend`**—a verbatim copy of the sealed frame for retransmission. See
///   [`ResendRecord`].
/// - **`sent_ms`**—the monotonic millisecond timestamp at which the frame was first
///   transmitted; useful for latency measurement.
/// - **`ack_deadline_ms`**—absolute deadline for the final ACK. Expiry means failure and
///   the entry is removed.
/// - **`retries`**—the number of retransmissions already attempted; capped at
///   `max_retries`.
/// - **`max_retries`**—the retransmission budget,
///   [`MAX_FORWARD_RETRIES`](crate::MAX_FORWARD_RETRIES) unless narrowed with
///   [`PendingAck::with_max_retries`].
/// - **`state`**—current position in the [`AckState`] lifecycle (forwarding confirmation
///   wait or final-ACK wait).
///
/// Use [`PendingAck::direct`] for sends to nodes in direct radio range,
/// [`PendingAck::forwarded`] when routing through a repeater, or
/// [`PendingAck::repeat_only`] for a non-ACK send that completes on an
/// overheard repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAck<const FRAME: usize = MAX_RESEND_FRAME_LEN> {
    /// The request's full 16-byte S2V output, V, that its acknowledgment's
    /// [ack tag] is bound to and the local name of this send. Its first four
    /// bytes are the `ack_mic` an [Ack MIC option] names. Zero for a
    /// [`CompletionSignal::RepeatOnly`] entry, and never matched there.
    ///
    /// [ack tag]: https://darconeous.github.io/umsh/docs/protocol/security.html#ack-tag-construction
    /// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
    pub ack_v: [u8; 16],
    /// Final destination peer.
    pub peer: PublicKey,
    /// Retransmission data.
    pub resend: ResendRecord<FRAME>,
    /// When the send first went on the air, in milliseconds. Neither a
    /// retransmission nor a Route Retry moves it, so it bounds how long
    /// further Route Retries may follow.
    pub sent_ms: u64,
    /// Absolute deadline for the final ACK—or, for a
    /// [`CompletionSignal::RepeatOnly`] entry, the terminal deadline after
    /// which the entry is silently discarded.
    pub ack_deadline_ms: u64,
    /// Number of retries already attempted.
    pub retries: u8,
    /// Retransmissions this send may make before it gives up.
    pub max_retries: u8,
    /// Current state in the ACK lifecycle.
    pub state: AckState,
    /// Which observation completes this send.
    pub completion: CompletionSignal,
    /// Routing identity of the transmitted frame, recorded at transmit time so
    /// an overheard repeat can be matched against this entry even after the
    /// post-transmit listen window has lapsed.
    pub confirm_key: Option<DupCacheKey>,
    /// Cached-route revision used by this attempt, or zero if no cached
    /// assumption was used. Consumed when that attempt enters route recovery.
    pub(crate) cached_route_revision: u64,
    /// The attempt followed the peer's provisional route
    /// ([`PeerRegistry::provisional_route`](crate::PeerRegistry::provisional_route)).
    /// Consumed when the attempt enters route recovery.
    pub(crate) provisional_route: bool,
    /// The attempt followed a candidate route, as a Route Retry
    /// ([`PeerRegistry::offer_candidate_route`](crate::PeerRegistry)).
    /// Consumed when the attempt enters route recovery.
    pub(crate) candidate_route: bool,
    /// The attempt rode a held route and missed, so whatever acknowledges
    /// this send now came back through the flood fallback.
    pub(crate) held_route_missed: bool,
    /// Route Retries this send has made, and so the count its latest one
    /// carried, even if a retry had to go out as the frame before it rather
    /// than its rewrite.
    pub(crate) route_retries: u8,
    /// The count this send's one flooded Route Retry carried; zero while it
    /// is unspent.
    pub(crate) flooded_retry: u8,
    /// Some attempt of this send followed a provisional or candidate route.
    /// Unlike the two flags above, it is never consumed: a Route Retry
    /// count is anyone's to rewrite in flight, so no report on this send
    /// can be told apart from one about a trial copy.
    pub(crate) followed_trial: bool,
    /// The send was a [reachability test](SendOptions::reachability_test),
    /// which earns its Route Retry without the peer having been heard.
    pub(crate) reachability_test: bool,
    /// The send was a [reply](SendOptions::reply), whose acknowledgment
    /// raises no standing.
    pub(crate) reply: bool,
    /// Set when this entry carries a Frame Verified on behalf of the send
    /// it vouches for, and the Verify Frame's counter fell outside our
    /// window for the requester: the acknowledgment that completes the
    /// send also makes that counter the requester's baseline.
    pub(crate) adopt_on_ack: Option<RxBaselineAdoption>,
    /// The power the send asked for ([`SendOptions::power_dbm`]), which
    /// its retransmissions go out at too.
    pub(crate) power_dbm: Option<i8>,
}

/// A requester's counter to adopt once it acknowledges a Frame Verified
/// ([Counter Resynchronization][spec]).
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/security.html#counter-resynchronization
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RxBaselineAdoption {
    /// The Verify Frame's counter.
    pub(crate) counter: u32,
    /// The requester's highest accepted counter when the Verify Frame
    /// arrived. Anything accepted from the requester since moves it, and
    /// then the window is already in step and adopting would roll it back.
    pub(crate) seen_last_accepted: u32,
}

impl<const FRAME: usize> PendingAck<FRAME> {
    /// Create pending-ACK state for a direct send.
    pub fn direct(ack_v: [u8; 16], peer: PublicKey, resend: ResendRecord<FRAME>) -> Self {
        Self {
            ack_v,
            peer,
            resend,
            sent_ms: 0,
            ack_deadline_ms: 0,
            retries: 0,
            max_retries: MAX_FORWARD_RETRIES,
            state: AckState::Queued {
                needs_forward_confirmation: false,
            },
            completion: CompletionSignal::Ack,
            confirm_key: None,
            cached_route_revision: 0,
            provisional_route: false,
            candidate_route: false,
            held_route_missed: false,
            route_retries: 0,
            flooded_retry: 0,
            followed_trial: false,
            reachability_test: false,
            reply: false,
            adopt_on_ack: None,
            power_dbm: None,
        }
    }

    /// Create pending-ACK state for a forwarded send.
    pub fn forwarded(ack_v: [u8; 16], peer: PublicKey, resend: ResendRecord<FRAME>) -> Self {
        Self {
            ack_v,
            peer,
            resend,
            sent_ms: 0,
            ack_deadline_ms: 0,
            retries: 0,
            max_retries: MAX_FORWARD_RETRIES,
            state: AckState::Queued {
                needs_forward_confirmation: true,
            },
            completion: CompletionSignal::Ack,
            confirm_key: None,
            cached_route_revision: 0,
            provisional_route: false,
            candidate_route: false,
            held_route_missed: false,
            route_retries: 0,
            flooded_retry: 0,
            followed_trial: false,
            reachability_test: false,
            reply: false,
            adopt_on_ack: None,
            power_dbm: None,
        }
    }

    /// Create tracking state for a non-ACK send that completes when a repeat
    /// of the frame is overheard.
    pub fn repeat_only(peer: PublicKey, resend: ResendRecord<FRAME>) -> Self {
        Self {
            ack_v: [0u8; 16],
            peer,
            resend,
            sent_ms: 0,
            ack_deadline_ms: 0,
            retries: 0,
            max_retries: MAX_FORWARD_RETRIES,
            state: AckState::Queued {
                needs_forward_confirmation: true,
            },
            completion: CompletionSignal::RepeatOnly,
            confirm_key: None,
            cached_route_revision: 0,
            provisional_route: false,
            candidate_route: false,
            held_route_missed: false,
            route_retries: 0,
            flooded_retry: 0,
            followed_trial: false,
            reachability_test: false,
            reply: false,
            adopt_on_ack: None,
            power_dbm: None,
        }
    }

    /// Narrow the retransmission budget below
    /// [`MAX_FORWARD_RETRIES`](crate::MAX_FORWARD_RETRIES).
    pub fn with_max_retries(mut self, max_retries: u8) -> Self {
        self.max_retries = max_retries.min(MAX_FORWARD_RETRIES);
        self
    }

    /// Whether a transport ACK is expected for this entry.
    pub fn expects_ack(&self) -> bool {
        self.completion == CompletionSignal::Ack
    }
}

/// Errors returned when recording pending-ACK state in an identity slot.
///
/// Returned by [`IdentitySlot::try_insert_pending_ack`](crate::IdentitySlot::try_insert_pending_ack)
/// when the coordinator attempts to register a new in-flight ACK-requested send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingAckError {
    /// The [`LocalIdentityId`](crate::LocalIdentityId) supplied does not correspond to an
    /// occupied slot—the identity was removed while the send was being set up.
    IdentityMissing,
    /// The pending-ACK `LinearMap` inside the identity slot has reached its `ACKS` capacity.
    /// Wait for an in-flight send to complete or time out before issuing another ACK-requested
    /// send on this identity.
    TableFull,
}

/// Priority class assigned to entries in the [`TxQueue`].
///
/// The transmit queue services entries in priority order (lowest rank first) so that
/// time-sensitive control traffic is never delayed by a backlog of application sends.
/// Within the same priority class, entries are served in FIFO order by sequence number.
///
/// Priority levels from highest to lowest:
///
/// - **`ImmediateAck`** (rank 0)—acknowledgments of a received unicast or group-unicast
///   with ACK-requested. Must be sent as quickly as possible so the original sender's
///   retransmit timer does not expire. The one that holds the immediate slot goes without
///   sensing the channel until its deadline; the others sense it.
/// - **`EmergencyForward`** (rank 1)—a forward of an `EMERGENCY` multicast: unencrypted,
///   with its full source address, and verified under the group's key. It goes ahead of
///   the other forwards (UEP-0021), and behind immediate ACKs, which are short and answer
///   a timer already running.
/// - **`Forward`** (rank 2)—frames being forwarded by the repeater. Prompt forwarding
///   feeds the sender's forwarding-confirmation window, so delays here can trigger
///   unnecessary retransmissions at the source.
/// - **`Retry`** (rank 3)—retransmissions of unacknowledged ACK-requested sends. These
///   have already been delayed by a full forwarding-confirmation window and need to get out
///   before the final ACK deadline expires.
/// - **`Application`** (rank 4)—new application-originated frames (`queue_broadcast`,
///   `queue_unicast`, `queue_multicast`, etc.). Lowest priority; yields to all control traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPriority {
    /// Immediate transport ACK.
    ImmediateAck,
    /// Receive-triggered forwarding of an `EMERGENCY` multicast.
    EmergencyForward,
    /// Receive-triggered forwarding.
    Forward,
    /// Retransmission after missed confirmation.
    Retry,
    /// Application-originated send.
    Application,
}

impl TxPriority {
    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::ImmediateAck => 0,
            Self::EmergencyForward => 1,
            Self::Forward => 2,
            Self::Retry => 3,
            Self::Application => 4,
        }
    }

    /// Whether this is a forward, of either class.
    pub const fn is_forward(self) -> bool {
        matches!(self, Self::EmergencyForward | Self::Forward)
    }
}

/// Whether a repeater listens to hear a queued forward carried onward, and
/// where that stands ([Forwarding Confirmation][spec]).
///
/// The queue entry is the whole of the state: a forward that aired goes
/// back into the queue with the same bytes, due again when its next hop has
/// had its chance, and leaves it when that hop is heard.
///
/// [spec]: https://darconeous.github.io/umsh/docs/protocol/repeater-operation.html#forwarding-confirmation
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ForwardWatch {
    /// Airs once, and nothing is listened for.
    #[default]
    None,
    /// Not yet aired. Once it airs it is listened for, and may air
    /// `retries` more times.
    Armed { retries: u8 },
    /// Aired and not yet heard carried onward. The entry's `not_before_ms`
    /// is when it airs again, with `retries` left counting that one; with
    /// none left, it is when the wait ends.
    Awaiting { retries: u8 },
    /// A routed hop that airs once, with nothing listened for.
    Routed,
}

impl ForwardWatch {
    /// Whether the forward is a routed hop, which never gives way to
    /// another forwarder's copy.
    pub(crate) const fn is_routed(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Whether the forward is listened for once it airs.
    pub(crate) const fn is_tracked(self) -> bool {
        matches!(self, Self::Armed { .. } | Self::Awaiting { .. })
    }

    /// Whether the forward has aired and is waiting to be heard carried
    /// onward.
    pub(crate) const fn has_aired(self) -> bool {
        matches!(self, Self::Awaiting { .. })
    }
}

/// Whether a queued forward is a flood forward made by an adaptive
/// forwarder ([`RepeaterMode::Adaptive`](crate::RepeaterMode::Adaptive)).
/// One enum rather than two flags, since a first hop is always an adaptive
/// flood, and so the queue entry keeps its size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AdaptiveFlood {
    /// Any other frame.
    #[default]
    No,
    /// An adaptive flood forward.
    Flood,
    /// An adaptive flood forward of a frame heard from its originator: the
    /// one whose airing shows a neighbor nobody else carries for.
    FirstHop,
}

impl AdaptiveFlood {
    /// The forward a plan with these two flags makes.
    pub(crate) const fn new(flood: bool, first_hop: bool) -> Self {
        match (flood, first_hop) {
            (false, _) => Self::No,
            (true, false) => Self::Flood,
            (true, true) => Self::FirstHop,
        }
    }

    /// Whether this is an adaptive flood forward at all.
    pub(crate) const fn is_flood(self) -> bool {
        !matches!(self, Self::No)
    }
}

/// One entry in the [`TxQueue`] waiting to be transmitted by the [`Mac`](crate::Mac) coordinator.
///
/// Each `QueuedTx` holds a complete, already-sealed frame ready to hand directly to the
/// radio driver. The coordinator does not re-seal on retransmit; the frame bytes are the
/// authoritative on-the-wire representation.
///
/// - **`priority`**—determines service order within the queue. See [`TxPriority`].
/// - **`frame`**—the sealed frame bytes, at most `FRAME` bytes. The coordinator calls
///   `radio.transmit(&entry.frame, tx_options).await` when this entry reaches the head of
///   the queue and its `not_before_ms` has elapsed.
/// - **`receipt`**—for ACK-requested sends, the associated [`SendReceipt`] so the
///   coordinator can update the [`PendingAck`] state after a successful transmit.
/// - **`sequence`**—a monotonic counter assigned at enqueue time, used to preserve
///   FIFO ordering among entries sharing the same priority.
/// - **`not_before_ms`**—earliest acceptable transmit time in monotonic milliseconds.
///   Entries with a future `not_before_ms` are skipped until the clock advances past it.
///   Used to introduce per-node forwarding delay jitter that reduces collision probability.
///   Zero means transmit immediately.
/// - **`cad_attempts`**—number of channel-activity-detection retries already consumed
///   on this entry; compared against [`MAX_CAD_ATTEMPTS`](crate::MAX_CAD_ATTEMPTS) to bound
///   medium contention retries.
/// - **`forward_deferrals`**—number of times a queued flood-forward has already been
///   deferred after overhearing another copy of the same packet before it transmitted.
/// - **`power_dbm`**—a transmit power for this frame alone, which an ack takes from
///   the identity returning it; other frames go at their identity's power.
/// - **`frame_counter`**—the counter an identity's frame was sealed or signed with,
///   read from the frame when it is queued. The coordinator holds such a frame back
///   until a committed counter reservation covers it.
/// - **`counter_holds`**—how many times the frame has been held back that way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedTx<const FRAME: usize = MAX_RESEND_FRAME_LEN> {
    /// Priority class.
    pub priority: TxPriority,
    /// Stored frame bytes.
    pub frame: Vec<u8, FRAME>,
    /// Optional receipt associated with the frame.
    pub receipt: Option<SendReceipt>,
    /// Identity that owns this send; set for identity-originated sends, `None` for
    /// internally generated frames (MAC ACKs, forwarded frames).
    pub identity_id: Option<LocalIdentityId>,
    /// Monotonic sequence number for stable ordering.
    pub sequence: u32,
    /// Earliest transmission timestamp.
    pub not_before_ms: u64,
    /// Number of CAD attempts already consumed.
    pub cad_attempts: u8,
    /// Number of overheard-repeat deferrals already consumed.
    pub forward_deferrals: u8,
    /// Transmit power in dBm for this frame alone, ahead of its
    /// identity's; `None` leaves it to the identity.
    pub power_dbm: Option<i8>,
    /// The counter the owning identity sealed or signed this frame with;
    /// `None` for a frame that carries none, or that no identity owns.
    pub frame_counter: Option<u32>,
    /// Times this frame was held back because no committed reservation
    /// covered its counter yet.
    pub counter_holds: u8,
    /// For a forward, whether it is listened for once it airs.
    pub(crate) forward_watch: ForwardWatch,
    /// Whether this is a flood forward made by an adaptive forwarder
    /// ([`RepeaterMode::Adaptive`](crate::RepeaterMode::Adaptive)).
    pub(crate) adaptive: AdaptiveFlood,
    /// A duty-cycle limit refused one of this frame's attempts, which is
    /// then why it is given up if its attempts run out.
    pub(crate) duty_limited: bool,
}

impl<const FRAME: usize> QueuedTx<FRAME> {
    /// Create a queue entry ready to send immediately.
    pub fn try_new(
        priority: TxPriority,
        frame: &[u8],
        receipt: Option<SendReceipt>,
        identity_id: Option<LocalIdentityId>,
        sequence: u32,
    ) -> Result<Self, CapacityError> {
        Self::try_new_with_state(priority, frame, receipt, identity_id, sequence, 0, 0, 0)
    }

    /// Create a queue entry with explicit timer and CAD state.
    #[allow(
        clippy::too_many_arguments,
        reason = "public API; the queue entry's fields, one for one"
    )]
    pub fn try_new_with_state(
        priority: TxPriority,
        frame: &[u8],
        receipt: Option<SendReceipt>,
        identity_id: Option<LocalIdentityId>,
        sequence: u32,
        not_before_ms: u64,
        cad_attempts: u8,
        forward_deferrals: u8,
    ) -> Result<Self, CapacityError> {
        let mut stored_frame = Vec::new();
        for byte in frame {
            stored_frame.push(*byte).map_err(|_| CapacityError)?;
        }

        Ok(Self {
            priority,
            frame: stored_frame,
            receipt,
            identity_id,
            sequence,
            not_before_ms,
            cad_attempts,
            forward_deferrals,
            power_dbm: None,
            frame_counter: identity_id.and_then(|_| sealed_frame_counter(frame)),
            counter_holds: 0,
            forward_watch: ForwardWatch::None,
            adaptive: AdaptiveFlood::No,
            duty_limited: false,
        })
    }

    /// This entry, sent at `power_dbm` in dBm.
    pub fn with_power_dbm(mut self, power_dbm: Option<i8>) -> Self {
        self.power_dbm = power_dbm;
        self
    }

    /// Whether the entry's earliest transmission time has passed.
    pub fn is_ready(&self, now_ms: u64) -> bool {
        self.not_before_ms <= now_ms
    }

    /// Whether the entry is an immediate ACK whose time has passed.
    fn is_ready_immediate_ack(&self, now_ms: u64) -> bool {
        self.priority == TxPriority::ImmediateAck && self.is_ready(now_ms)
    }
}

/// The frame counter `frame` was sealed or signed with: its SECINFO
/// counter, or for a signed broadcast, its signature's.
fn sealed_frame_counter(frame: &[u8]) -> Option<u32> {
    let header = PacketHeader::parse(frame).ok()?;
    header
        .sec_info
        .map(|sec_info| sec_info.frame_counter)
        .or(header.signature.map(|signature| signature.counter))
}

/// Fixed-capacity, priority-ordered transmit queue owned by the [`Mac`](crate::Mac) coordinator.
///
/// The `TxQueue` serializes all outgoing frames—MAC ACKs, forwarded frames, retransmissions,
/// and application sends—into a single ordered sequence for delivery to the radio one at a
/// time. Entries are serviced in [`TxPriority`] order, with FIFO ordering within each class.
///
/// The queue capacity `N` is a compile-time constant (default [`DEFAULT_TX`](crate::DEFAULT_TX)).
/// Attempts to enqueue beyond capacity fail with [`crate::CapacityError`], propagated as
/// [`SendError::QueueFull`](crate::SendError::QueueFull) or
/// [`MacError::QueueFull`](crate::MacError::QueueFull). Choose `N` large enough to absorb
/// the worst-case burst: a forwarded frame, its MAC ACK, plus any application sends already
/// queued, plus the retransmit backlog.
///
/// Internally the queue is an unsorted `heapless::Vec<QueuedTx, N>`. [`pop_ready`](Self::pop_ready)
/// does a linear scan for the highest-priority, lowest-sequence entry whose `not_before_ms`
/// has elapsed, which is O(N)—acceptable for the small N typical in embedded deployments.
#[derive(Clone, Debug)]
pub struct TxQueue<const N: usize = 16, const FRAME: usize = MAX_RESEND_FRAME_LEN> {
    entries: Vec<QueuedTx<FRAME>, N>,
    next_sequence: u32,
}

impl<const N: usize, const FRAME: usize> Default for TxQueue<N, FRAME> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const FRAME: usize> TxQueue<N, FRAME> {
    /// Create an empty transmission queue.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_sequence: 0,
        }
    }

    /// Return the number of queued transmissions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return whether no transmissions are queued.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Enqueue a frame and return its internal sequence number.
    pub fn enqueue(
        &mut self,
        priority: TxPriority,
        frame: &[u8],
        receipt: Option<SendReceipt>,
        identity_id: Option<LocalIdentityId>,
    ) -> Result<u32, CapacityError> {
        let sequence = self.next_sequence;
        let entry = QueuedTx::try_new(priority, frame, receipt, identity_id, sequence)?;
        self.entries.push(entry).map_err(|_| CapacityError)?;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        Ok(sequence)
    }

    /// Enqueue an entry as it stands, behind everything already queued at
    /// its priority, and return its new sequence number.
    pub fn enqueue_entry(&mut self, mut entry: QueuedTx<FRAME>) -> Result<u32, CapacityError> {
        let sequence = self.next_sequence;
        entry.sequence = sequence;
        self.entries.push(entry).map_err(|_| CapacityError)?;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        Ok(sequence)
    }

    /// Enqueue a frame with explicit timer and CAD state.
    #[allow(
        clippy::too_many_arguments,
        reason = "public API; the queue entry's fields, one for one"
    )]
    pub fn enqueue_with_state(
        &mut self,
        priority: TxPriority,
        frame: &[u8],
        receipt: Option<SendReceipt>,
        identity_id: Option<LocalIdentityId>,
        not_before_ms: u64,
        cad_attempts: u8,
        forward_deferrals: u8,
    ) -> Result<u32, CapacityError> {
        let sequence = self.next_sequence;
        let entry = QueuedTx::try_new_with_state(
            priority,
            frame,
            receipt,
            identity_id,
            sequence,
            not_before_ms,
            cad_attempts,
            forward_deferrals,
        )?;
        self.entries.push(entry).map_err(|_| CapacityError)?;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        Ok(sequence)
    }

    /// Remove and return the highest-priority queued frame, whether or not
    /// its `not_before_ms` has elapsed.
    pub fn pop_next(&mut self) -> Option<QueuedTx<FRAME>> {
        self.pop_best_matching(|_| true)
    }

    /// Remove and return the highest-priority queued frame that is ready to
    /// send at `now_ms`.
    ///
    /// An entry still waiting out its `not_before_ms` is passed over rather
    /// than holding back the traffic behind it: a forward sitting in its
    /// contention delay, or a retry in its backoff, keeps its place while a
    /// send that could go out now does.
    pub fn pop_ready(&mut self, now_ms: u64) -> Option<QueuedTx<FRAME>> {
        self.pop_best_matching(|entry| entry.is_ready(now_ms))
    }

    /// Remove and return the oldest immediate-ACK entry that is ready to send
    /// at `now_ms`. Only these may transmit during a post-transmit listen
    /// window; everything else stays queued until the window closes.
    pub fn pop_ready_immediate_ack(&mut self, now_ms: u64) -> Option<QueuedTx<FRAME>> {
        self.pop_best_matching(|entry| entry.is_ready_immediate_ack(now_ms))
    }

    /// The entry [`pop_ready`](Self::pop_ready) would return, left in place.
    pub fn peek_ready(&self, now_ms: u64) -> Option<&QueuedTx<FRAME>> {
        self.best_matching(|entry| entry.is_ready(now_ms))
            .map(|index| &self.entries[index])
    }

    /// The entry [`pop_ready_immediate_ack`](Self::pop_ready_immediate_ack)
    /// would return, left in place.
    pub fn peek_ready_immediate_ack(&self, now_ms: u64) -> Option<&QueuedTx<FRAME>> {
        self.best_matching(|entry| entry.is_ready_immediate_ack(now_ms))
            .map(|index| &self.entries[index])
    }

    /// Remove and return the entry queued under `sequence`.
    pub fn take(&mut self, sequence: u32) -> Option<QueuedTx<FRAME>> {
        self.remove_first_matching(|entry| entry.sequence == sequence)
    }

    /// The entry queued under `sequence`, to adjust in place.
    pub(crate) fn get_mut(&mut self, sequence: u32) -> Option<&mut QueuedTx<FRAME>> {
        self.entries
            .iter_mut()
            .find(|entry| entry.sequence == sequence)
    }

    /// Remove and return the longest-queued entry matching `predicate`.
    pub(crate) fn remove_oldest_matching(
        &mut self,
        mut predicate: impl FnMut(&QueuedTx<FRAME>) -> bool,
    ) -> Option<QueuedTx<FRAME>> {
        let index = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| predicate(entry))
            .min_by_key(|(_, entry)| entry.sequence)
            .map(|(index, _)| index)?;
        Some(self.entries.swap_remove(index))
    }

    fn pop_best_matching(
        &mut self,
        predicate: impl FnMut(&QueuedTx<FRAME>) -> bool,
    ) -> Option<QueuedTx<FRAME>> {
        let index = self.best_matching(predicate)?;
        Some(self.entries.swap_remove(index))
    }

    fn best_matching(&self, mut predicate: impl FnMut(&QueuedTx<FRAME>) -> bool) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| predicate(entry))
            .min_by_key(|(_, entry)| (entry.priority.rank(), entry.sequence))
            .map(|(index, _)| index)
    }

    /// Return the earliest `not_before_ms` still ahead of `now_ms`, if any
    /// entry is deferred.
    ///
    /// This is the next moment the queue needs the coordinator awake for. An
    /// entry whose time has already come is not a deadline but ready work,
    /// reported by [`has_ready`](Self::has_ready) instead.
    pub fn next_deferred_ms(&self, now_ms: u64) -> Option<u64> {
        self.entries
            .iter()
            .filter(|entry| !entry.is_ready(now_ms))
            .map(|entry| entry.not_before_ms)
            .min()
    }

    /// Return whether the queue contains any entry that is ready to send now.
    pub fn has_ready(&self, now_ms: u64) -> bool {
        self.entries.iter().any(|entry| entry.is_ready(now_ms))
    }

    /// Return whether the queue contains an immediate-ACK entry that is
    /// ready to send now. Only these may transmit during a post-transmit
    /// listen window, so a wait predicate must not treat other ready
    /// entries as actionable while one is open.
    pub fn has_ready_immediate_ack(&self, now_ms: u64) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.is_ready_immediate_ack(now_ms))
    }

    /// Remove and return the first queued frame matching `predicate`.
    pub fn remove_first_matching(
        &mut self,
        mut predicate: impl FnMut(&QueuedTx<FRAME>) -> bool,
    ) -> Option<QueuedTx<FRAME>> {
        let index = self
            .entries
            .iter()
            .enumerate()
            .find_map(|(index, entry)| predicate(entry).then_some(index))?;
        Some(self.entries.swap_remove(index))
    }

    /// Whether any queued frame matches `predicate`.
    pub fn contains_matching(&self, predicate: impl FnMut(&QueuedTx<FRAME>) -> bool) -> bool {
        self.entries.iter().any(predicate)
    }

    /// How many queued frames match `predicate`.
    pub fn count_matching(&self, mut predicate: impl FnMut(&QueuedTx<FRAME>) -> bool) -> usize {
        self.entries.iter().filter(|entry| predicate(entry)).count()
    }

    /// Every queued frame, in no particular order.
    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &QueuedTx<FRAME>> {
        self.entries.iter()
    }

    /// Every queued frame, in no particular order, to adjust in place
    /// without disturbing its place in line.
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut QueuedTx<FRAME>> {
        self.entries.iter_mut()
    }

    /// Hand every frame queued under `from` over to `to`.
    pub(crate) fn relabel_receipt(
        &mut self,
        identity_id: LocalIdentityId,
        from: SendReceipt,
        to: SendReceipt,
    ) {
        for entry in self.entries.iter_mut() {
            if entry.receipt == Some(from) && entry.identity_id == Some(identity_id) {
                entry.receipt = Some(to);
            }
        }
    }

    /// Remove every queued frame matching `predicate`, returning how many were
    /// dropped.
    pub fn remove_all_matching(
        &mut self,
        mut predicate: impl FnMut(&QueuedTx<FRAME>) -> bool,
    ) -> usize {
        let mut removed = 0;
        let mut index = 0;
        while index < self.entries.len() {
            if predicate(&self.entries[index]) {
                // `swap_remove` moves the last entry into this slot, so the
                // index is deliberately not advanced.
                let _ = self.entries.swap_remove(index);
                removed += 1;
            } else {
                index += 1;
            }
        }
        removed
    }
}

/// Borrowing view of an inbound MAC event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupInfoRef<'a> {
    pub hint: GroupHint,
    pub key: &'a GroupKey,
}

impl<'a> GroupInfoRef<'a> {
    pub fn hint(&self) -> GroupHint {
        self.hint
    }

    pub fn key(&self) -> &'a GroupKey {
        self.key
    }
}

/// Coarser grouping of on-wire packet types.
///
/// This is useful for applications that care about "unicast-like" or
/// "group-unicast-like" traffic without matching both ACK and non-ACK packet
/// variants individually.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketFamily {
    Broadcast,
    MacAck,
    Unicast,
    Multicast,
    GroupUnicast,
    Reserved,
}

impl PacketFamily {
    pub fn includes(self, packet_type: PacketType) -> bool {
        match self {
            Self::Broadcast => packet_type == PacketType::Broadcast,
            Self::MacAck => packet_type == PacketType::MacAck,
            Self::Unicast => matches!(packet_type, PacketType::Unicast | PacketType::UnicastAckReq),
            Self::Multicast => packet_type == PacketType::Multicast,
            Self::GroupUnicast => {
                matches!(
                    packet_type,
                    PacketType::GroupUnicast | PacketType::GroupUnicastAckReq
                )
            }
            Self::Reserved => packet_type == PacketType::Reserved5,
        }
    }
}

/// Iterator over the packed two-byte repeater hints of a source-route or
/// trace-route option. Each hint names one repeater, so a route yields one
/// fewer entry than the path has hops.
#[derive(Clone, Copy, Debug)]
pub struct RepeaterHints<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

/// Local physical-layer observations captured when a frame was received.
///
/// SNR is represented in centibels (0.1 dB units). This is finer than whole
/// decibels, but still compact and integer-friendly. Some common LoRa radios
/// report packet SNR in quarter-dB steps; converting those readings into
/// centibels may therefore introduce a small rounding error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxMetadata {
    rssi: Option<i16>,
    snr: Option<Snr>,
    lqi: Option<NonZeroU8>,
    received_at_ms: Option<u64>,
    buffered_age_s: u32,
    origin: umsh_hal::RxOrigin,
}

impl RxMetadata {
    pub fn new(
        rssi: Option<i16>,
        snr: Option<Snr>,
        lqi: Option<NonZeroU8>,
        received_at_ms: Option<u64>,
    ) -> Self {
        Self {
            rssi,
            snr,
            lqi,
            received_at_ms,
            buffered_age_s: 0,
            origin: umsh_hal::RxOrigin::Air,
        }
    }

    /// The same observations for a frame replayed from an inbound queue,
    /// tagged with the seconds it spent queued before delivery.
    pub fn with_buffered_age_s(mut self, buffered_age_s: u32) -> Self {
        self.buffered_age_s = buffered_age_s;
        self
    }

    /// The same observations tagged with where the frame came from.
    pub fn with_origin(mut self, origin: umsh_hal::RxOrigin) -> Self {
        self.origin = origin;
        self
    }

    /// Where the frame came from: off the air, a copy of a transmission
    /// from the antenna this stack shares, or an attached host's link.
    pub fn origin(&self) -> umsh_hal::RxOrigin {
        self.origin
    }

    pub fn rssi(&self) -> Option<i16> {
        self.rssi
    }

    pub fn snr(&self) -> Option<Snr> {
        self.snr
    }

    pub fn lqi(&self) -> Option<NonZeroU8> {
        self.lqi
    }

    pub fn received_at_ms(&self) -> Option<u64> {
        self.received_at_ms
    }

    /// Seconds the frame spent queued on a device before delivery; zero for
    /// a live reception.
    pub fn buffered_age_s(&self) -> u32 {
        self.buffered_age_s
    }
}

impl<'a> RepeaterHints<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }
}

impl Iterator for RepeaterHints<'_> {
    type Item = RepeaterHint;

    fn next(&mut self) -> Option<Self::Item> {
        let chunk = self.bytes.get(self.cursor..self.cursor + 2)?;
        self.cursor += 2;
        Some(RepeaterHint([chunk[0], chunk[1]]))
    }
}

/// What a received frame's signature showed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The frame carries no signature.
    #[default]
    Unsigned,
    /// The frame carries a signature that was not verified: no key to check
    /// it against, a signature that failed, or a build that cannot check
    /// one. The frame counts as unsigned.
    NotVerified,
    /// The signature verified against the sender's key. A broadcast or
    /// multicast so signed has also passed replay detection against the
    /// signer's receive window.
    Verified,
}

/// Borrowed view of one accepted inbound packet together with parsed on-wire metadata.
///
/// `ReceivedPacketRef` is meant to stay close to the original packet rather than eagerly
/// translating it into application-level events. It includes the accepted wire bytes, the
/// decrypted/usable payload slice, parsed header and option metadata, resolved sender and
/// group information, and security details such as frame counter, salt, MIC bytes, and
/// authentication status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedPacketRef<'a> {
    wire: &'a [u8],
    payload_bytes: &'a [u8],
    payload_type: PayloadType,
    payload: &'a [u8],
    header: PacketHeader,
    options: ParsedOptions,
    from_key: Option<PublicKey>,
    from_hint: Option<NodeHint>,
    source_authenticated: bool,
    /// Its sender spoke under a session with forward secrecy.
    forward_secret: bool,
    acceptance: Option<RxAcceptance>,
    signature: SignatureStatus,
    group: Option<GroupInfoRef<'a>>,
    rx: RxMetadata,
}

impl<'a> ReceivedPacketRef<'a> {
    #[allow(
        clippy::too_many_arguments,
        reason = "public API; the packet's parsed parts, one for one"
    )]
    pub fn new(
        wire: &'a [u8],
        payload_bytes: &'a [u8],
        header: PacketHeader,
        options: ParsedOptions,
        from_key: Option<PublicKey>,
        from_hint: Option<NodeHint>,
        source_authenticated: bool,
        group: Option<GroupInfoRef<'a>>,
        rx: RxMetadata,
    ) -> Self {
        let (payload_type, payload) = if payload_bytes.is_empty() {
            (PayloadType::Empty, &[][..])
        } else if let Some(payload_type) = PayloadType::from_byte(payload_bytes[0]) {
            (payload_type, &payload_bytes[1..])
        } else {
            (PayloadType::Empty, payload_bytes)
        };
        Self {
            wire,
            payload_bytes,
            payload_type,
            payload,
            header,
            options,
            from_key,
            from_hint,
            source_authenticated,
            forward_secret: false,
            acceptance: None,
            signature: SignatureStatus::Unsigned,
            group,
            rx,
        }
    }

    pub fn packet_type(&self) -> PacketType {
        self.header.packet_type()
    }

    /// Return the coarse packet family for this frame.
    pub fn packet_family(&self) -> PacketFamily {
        match self.packet_type() {
            PacketType::Broadcast => PacketFamily::Broadcast,
            PacketType::MacAck => PacketFamily::MacAck,
            PacketType::Unicast | PacketType::UnicastAckReq => PacketFamily::Unicast,
            PacketType::Multicast => PacketFamily::Multicast,
            PacketType::GroupUnicast | PacketType::GroupUnicastAckReq => PacketFamily::GroupUnicast,
            PacketType::Reserved5 => PacketFamily::Reserved,
        }
    }

    pub fn header(&self) -> &PacketHeader {
        &self.header
    }

    pub fn options(&self) -> &ParsedOptions {
        &self.options
    }

    pub fn wire_bytes(&self) -> &'a [u8] {
        self.wire
    }

    /// Return the payload bytes after any successful decryption/authentication work.
    ///
    /// This is the application payload body only; it does not include the leading
    /// typed-payload byte. Use [`Self::payload_type`] or [`Self::payload_bytes`]
    /// to inspect the application envelope.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Return the application payload type carried by this frame.
    pub fn payload_type(&self) -> PayloadType {
        self.payload_type
    }

    /// Return the exact application payload bytes including the leading
    /// typed-payload byte when present.
    pub fn payload_bytes(&self) -> &'a [u8] {
        self.payload_bytes
    }

    /// Return the exact on-wire body region before higher-layer payload parsing.
    pub fn wire_body(&self) -> &'a [u8] {
        self.wire
            .get(self.header.body_range.clone())
            .unwrap_or_default()
    }

    pub fn is_beacon(&self) -> bool {
        self.header.is_beacon()
    }

    pub fn from_key(&self) -> Option<PublicKey> {
        self.from_key
    }

    /// This packet as sent by `key`, for a sender who spoke from an address
    /// that stands in for it—a session key with forward secrecy, which the
    /// session's authenticated exchange bound to `key`.
    pub fn attributed_to(&self, key: PublicKey) -> Self {
        Self {
            from_key: Some(key),
            from_hint: Some(key.hint()),
            forward_secret: true,
            ..self.clone()
        }
    }

    pub fn from_hint(&self) -> Option<NodeHint> {
        self.from_hint
    }

    pub fn source_authenticated(&self) -> bool {
        self.source_authenticated
    }

    /// Whether its sender spoke under a session with forward secrecy, as
    /// [`attributed_to`](Self::attributed_to) says.
    pub fn forward_secret(&self) -> bool {
        self.forward_secret
    }

    /// The packet with the acceptance its sender's receive window gave it.
    pub fn with_acceptance(self, acceptance: Option<RxAcceptance>) -> Self {
        Self { acceptance, ..self }
    }

    /// The packet with what its signature showed. Like the rest of what
    /// [`ReceivedPacketRef::new`] is told, it is taken on trust: the MAC
    /// sets it from its own check.
    pub fn with_signature(self, signature: SignatureStatus) -> Self {
        Self { signature, ..self }
    }

    /// What the frame's signature showed.
    pub fn signature(&self) -> SignatureStatus {
        self.signature
    }

    /// Whether the sender is authenticated as the key the frame names: its
    /// signature verified, or a unicast or group-unicast MIC authenticated
    /// it pairwise. A multicast MIC alone never counts; it proves only that
    /// the sender holds the group key.
    pub fn sender_authenticated(&self) -> bool {
        self.signature == SignatureStatus::Verified
            || (self.source_authenticated
                && matches!(
                    self.packet_family(),
                    PacketFamily::Unicast | PacketFamily::GroupUnicast
                ))
    }

    /// How the frame's counter stood against its sender's receive window
    /// when it was accepted. `None` for a frame no sender's window judged:
    /// unsigned broadcast and multicast, and a held frame its sender vouched
    /// for.
    pub fn acceptance(&self) -> Option<RxAcceptance> {
        self.acceptance
    }

    /// Whether the frame advanced its sender's established baseline: not a
    /// first contact, and not a late frame filling a slot behind it.
    pub fn in_order(&self) -> bool {
        self.acceptance == Some(RxAcceptance::Advanced)
    }

    /// Local radio observations captured when this frame was received.
    pub fn rx(&self) -> &RxMetadata {
        &self.rx
    }

    pub fn rssi(&self) -> Option<i16> {
        self.rx.rssi()
    }

    pub fn snr(&self) -> Option<Snr> {
        self.rx.snr()
    }

    pub fn lqi(&self) -> Option<NonZeroU8> {
        self.rx.lqi()
    }

    pub fn received_at_ms(&self) -> Option<u64> {
        self.rx.received_at_ms()
    }

    /// True when the source address in the accepted frame used the full public key form.
    pub fn has_full_source(&self) -> bool {
        self.header.fcf.full_source()
    }

    /// Resolved group metadata, when this packet was accepted via a configured group.
    pub fn group(&self) -> Option<GroupInfoRef<'a>> {
        self.group
    }

    pub fn ack_requested(&self) -> bool {
        self.packet_type().ack_requested()
    }

    /// Whether the accepted frame carried a valid SECINFO block.
    pub fn is_secure(&self) -> bool {
        self.packet_type().is_secure()
    }

    pub fn sec_info(&self) -> Option<SecInfo> {
        self.header.sec_info
    }

    pub fn encrypted(&self) -> bool {
        self.sec_info()
            .map(|sec| sec.scf.encrypted())
            .unwrap_or(false)
    }

    pub fn frame_counter(&self) -> Option<u32> {
        self.sec_info().map(|sec| sec.frame_counter)
    }

    pub fn salt(&self) -> Option<u16> {
        self.sec_info().and_then(|sec| sec.salt)
    }

    pub fn mic_size(&self) -> Option<MicSize> {
        self.sec_info().and_then(|sec| sec.scf.mic_size().ok())
    }

    /// Return the authenticated MIC bytes from the original wire frame.
    pub fn mic(&self) -> &'a [u8] {
        self.wire
            .get(self.header.mic_range.clone())
            .unwrap_or_default()
    }

    pub fn mic_len(&self) -> usize {
        self.mic().len()
    }

    /// The `ack_mic` that acknowledges this packet—the first four octets of
    /// its on-wire MIC—for a reply to carry with
    /// [`SendOptions::with_ack_mic`]. `None` unless the packet asked for an
    /// acknowledgment, since nothing is waiting on one otherwise.
    pub fn ack_mic(&self) -> Option<[u8; 4]> {
        if !self.ack_requested() {
            return None;
        }
        self.mic().get(..4)?.try_into().ok()
    }

    pub fn flood_hops(&self) -> Option<FloodHops> {
        self.header.flood_hops
    }

    /// The packet's first Region option.
    pub fn region(&self) -> Option<RegionOption> {
        self.options.region
    }

    pub fn min_rssi(&self) -> Option<i16> {
        self.options.min_rssi
    }

    pub fn min_snr(&self) -> Option<i8> {
        self.options.min_snr
    }

    pub fn has_unknown_forwarding_critical_options(&self) -> bool {
        self.options.has_unknown_forwarding_critical
    }

    pub fn has_unknown_delivery_critical_options(&self) -> bool {
        self.options.has_unknown_delivery_critical
    }

    pub fn source_route(&self) -> Option<&'a [u8]> {
        self.options
            .source_route
            .as_ref()
            .and_then(|range| self.wire.get(range.clone()))
    }

    /// Iterate the repeater hints of the source-route option, one per
    /// repeater still to visit.
    pub fn source_route_hints(&self) -> RepeaterHints<'a> {
        RepeaterHints::new(self.source_route().unwrap_or(&[]))
    }

    /// The frame's trace, one entry per repeater it passed through, most
    /// recent first. Only a complete trace names a path.
    pub fn trace(&self) -> Option<TraceRef<'a>> {
        self.options.trace(self.wire)
    }

    /// Hops this frame took to reach us, a hop being one transmission between
    /// adjacent nodes: a frame heard directly from its sender is one hop.
    /// `None` when the frame was source-routed without a complete trace—the
    /// hops it took are then real but unrecorded, and a count nobody measured
    /// is not reported.
    ///
    /// A path's hop count is its source-routed hops plus its flood hops plus
    /// one, and the two wire records count those pieces differently. A
    /// repeater adds its entry to the trace however it forwarded, so a
    /// complete trace names every repeater and covers both kinds of hop;
    /// `FHOPS_ACC` counts flood hops only, because a source-routed hop spends
    /// no flood budget (packet-structure.md § Flood Hop Count). A complete
    /// trace is therefore the larger of the two whenever it is present, and
    /// the maximum is what reads correctly from a frame carrying only one of
    /// them. The added one is the transmission neither count covers.
    ///
    /// Without a complete trace, the source-route option is what
    /// disambiguates: each repeater consumes its own hint but keeps the
    /// option, so a routed frame arrives carrying it—usually emptied—and its
    /// presence is the tell that `FHOPS_ACC` did not see every hop.
    pub fn hop_count(&self) -> Option<u8> {
        hop_count(self.wire, &self.header, &self.options)
    }

    /// Repeater hints left in the source-route option: repeaters still to
    /// visit, zero for a consumed or absent route.
    pub fn source_route_hint_count(&self) -> usize {
        self.source_route()
            .map(|route| route.len() / 2)
            .unwrap_or(0)
    }
}

/// Hops the frame `wire` took to reach this node, as
/// [`ReceivedPacketRef::hop_count`] counts them. A MAC ack is counted the
/// same way as a packet.
pub(crate) fn hop_count(wire: &[u8], header: &PacketHeader, options: &ParsedOptions) -> Option<u8> {
    let flooded = header.flood_hops.map(FloodHops::accumulated).unwrap_or(0);
    if let Some(trace) = options.trace(wire).filter(TraceRef::is_complete) {
        let traced = u8::try_from(trace.len()).unwrap_or(u8::MAX);
        Some(traced.max(flooded).saturating_add(1))
    } else if options.source_route.is_some() {
        None
    } else {
        Some(flooded.saturating_add(1))
    }
}

/// Why the MAC gave up on a send ([`MacEventRef::TxAbandoned`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxAbandonReason {
    /// The frame never aired: channel-activity detection found the
    /// channel busy on every attempt.
    ChannelBusy,
    /// The frame never aired: a duty-cycle limit refused it
    /// ([`TxError::DutyLimited`](umsh_hal::TxError::DutyLimited)) on at
    /// least one of its attempts, and the attempts ran out.
    DutyLimit,
    /// The frame never aired: no committed reservation covered its frame
    /// counter, so sending it could repeat a counter after a power loss.
    CounterUnavailable,
    /// The radio failed to transmit the frame.
    RadioFault,
    /// The frame left the transmit queue without ever completing a
    /// transmission, leaving the send with nothing to finish it.
    Orphaned,
}

/// Borrowing view of an inbound MAC event.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "no allocator here; an event is a transient view handed to a callback"
)]
pub enum MacEventRef<'a> {
    /// Accepted inbound packet with parsed metadata and resolved sender/group information.
    Received(ReceivedPacketRef<'a>),
    /// Matching transport ACK received.
    ///
    /// `rx`, `hop_count` and `trace` describe the frame that carried the
    /// acknowledgment, a MAC ack or a packet with an Ack MIC option, as
    /// this node heard it.
    AckReceived {
        peer: PublicKey,
        receipt: SendReceipt,
        /// The Route Retry count of the acknowledged attempt: zero for the
        /// original send, otherwise which retry it was.
        route_retry: u8,
        /// The acknowledged attempt was the send's flooded Route Retry,
        /// which followed a miss on the route the send went out on.
        flooded: bool,
        /// The [Route Report] that carried the acknowledgment, when the
        /// destination answered with one: how it heard the packet.
        ///
        /// [Route Report]: umsh_core::route_report::RouteReport
        report: Option<umsh_core::route_report::RouteReport<'a>>,
        /// How the frame was heard, and when.
        rx: RxMetadata,
        /// The hops the frame took to get here, counted as
        /// [`ReceivedPacketRef::hop_count`] counts them.
        hop_count: Option<u8>,
        /// The frame's trace, most recent hop first.
        trace: Option<TraceRef<'a>>,
    },
    /// A [Route Report] that completed no send of this identity's arrived
    /// from `peer`: an unsolicited one, which names no packet and carries
    /// no Ack MIC option, or one whose send was already settled. It is
    /// read only for what it says about the way to the peer, and offers
    /// only candidate routes (UEP-0016 § Trust).
    ///
    /// Raised only with the `route-report-requester` feature.
    ///
    /// [Route Report]: umsh_core::route_report::RouteReport
    RouteReportReceived {
        peer: PublicKey,
        report: umsh_core::route_report::RouteReport<'a>,
        /// How the frame that carried it was heard, and when.
        rx: RxMetadata,
    },
    /// Pending ACK timed out.
    AckTimeout {
        peer: PublicKey,
        receipt: SendReceipt,
    },
    /// Frame was successfully handed to the radio transmitter.
    ///
    /// `identity_id` + `receipt` together form the identity-scoped send token.
    /// `receipt` is `Some` only for ACK-requested sends. `began_ms` is when
    /// the radio was handed the frame, its channel check included: a round
    /// trip runs from there.
    Transmitted {
        identity_id: LocalIdentityId,
        receipt: Option<SendReceipt>,
        wire_bytes: &'a [u8],
        began_ms: u64,
    },
    /// A repeater was overheard forwarding this frame.
    ///
    /// Fires for every forward heard within
    /// [`ECHO_WATCH_MS`](crate::ECHO_WATCH_MS) of the frame airing, not only
    /// the first, and for every tracked send that solicits a repeat,
    /// multicast included.
    Forwarded {
        identity_id: LocalIdentityId,
        receipt: SendReceipt,
        /// The repeater that transmitted the forward, when the frame names
        /// it: by trace route, or by the hint missing from our source route.
        repeater: Option<RepeaterHint>,
    },
    /// The MAC gave up on a send; `reason` says why.
    ///
    /// `receipt` is `Some` for ACK-requested sends; no
    /// `AckReceived`/`AckTimeout` will follow—this event is the send's
    /// terminal state.
    TxAbandoned {
        identity_id: LocalIdentityId,
        receipt: Option<SendReceipt>,
        reason: TxAbandonReason,
    },
    /// A unicast or group unicast arrived for one of this identity's
    /// retired addresses, from the peer that address was shared with; see
    /// [`Mac::watch_retired_address`](crate::Mac::watch_retired_address).
    ///
    /// The frame itself is gone: without the address's key it cannot be
    /// opened, so it is neither delivered nor acknowledged.
    RetiredAddressHeard {
        /// The retired address the frame was sent to.
        address: PublicKey,
    },
}
