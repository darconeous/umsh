use alloc::boxed::Box;
use alloc::rc::Rc;
#[cfg(feature = "software-crypto")]
use alloc::rc::Weak;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::num::NonZeroU32;

use umsh_core::options::{HopSignal, TraceRef};
use umsh_core::route_report::RouteReport;
use umsh_core::{GroupKey, NodeHint, PublicKey, RepeaterHint};
#[cfg(feature = "software-crypto")]
use umsh_mac::PeerHolder;
use umsh_mac::{CachedRoute, LocalIdentityId, SendOptions};

use crate::dispatch::EventDispatcher;
#[cfg(feature = "software-crypto")]
use crate::group::Group;
use crate::identity_responder::{
    IdentityRequestContext, IdentityResponder, IdentityResponsePlan, NodeIdentityProfile,
    RespondDecision, default_respond_policy,
};
use crate::mac::MacBackend;
use crate::peer::PeerConnection;
use crate::peer_repeaters::{self, PeerRepeaterTable};
#[cfg(feature = "software-crypto")]
use crate::pfs::{self, PfsSessionManager, PfsSessionRecord, PfsState};
use crate::receive::{ReceivedPacketRef, RxMetadata};
use crate::ticket::{SendProgressTicket, SendToken};
use crate::transport::Transport;
use crate::{AppEncodeError, NodeCapabilities, NodeRole, OwnedMacCommand};

/// Whose Peer Repeaters Requests a node answers.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PeerRepeatersResponder {
    Off,
    Anyone,
    /// These nodes alone: a node that is not a repeater describes the
    /// mesh around it only to those who administer it.
    Only(Vec<[u8; 32]>),
}

/// Octets one Peer Repeaters Response body may occupy.
///
/// Sized against the same 192-octet reply buffer the identity responder
/// works to, less the payload-type and command bytes and the MAC's own
/// per-frame overhead. A list that does not fit is paged, so this is a
/// packing budget rather than a limit on what the node can report.
const PEER_REPEATERS_RESPONSE_BUDGET: usize = 160;

/// A cursor is the listing generation and the index to resume at.
///
/// The generation moves when an identity is recorded, which is what makes a
/// stale cursor recognizable. It does not move when the MAC hears a new
/// transmitter, so a neighbor first heard part way through a walk can shift
/// the entries after it by one—a listing describes a neighborhood at a
/// moment, and the spec lets a responder page imperfectly rather than freeze
/// a snapshot per requester.
const PEER_REPEATERS_CURSOR_LEN: usize = 3;

/// Per-node shared membership state. All cloned `LocalNode` handles and
/// their `BoundGroup`s share the same instance via `Rc<RefCell<...>>`.
pub(crate) struct NodeMembership {
    #[cfg(feature = "software-crypto")]
    pub groups: Vec<GroupMembershipEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SubscriptionHandle(NonZeroU32);

impl SubscriptionHandle {
    /// The handle of the slot at `index`, counted from one.
    fn of_slot(index: usize) -> Self {
        Self(NonZeroU32::MIN.saturating_add(index as u32))
    }
}

/// The unregistration a [`Subscription`] holds until it runs, once.
type SubscriptionCancel = Rc<RefCell<Option<Box<dyn FnMut() -> bool>>>>;

/// Owned subscription guard.
///
/// Dropping the value automatically unregisters the callback.
pub struct Subscription {
    cancel: SubscriptionCancel,
}

impl Subscription {
    pub(crate) fn new(cancel: impl FnMut() -> bool + 'static) -> Self {
        Self {
            cancel: Rc::new(RefCell::new(Some(Box::new(cancel)))),
        }
    }

    /// Unregister immediately instead of waiting for drop.
    pub fn unsubscribe(self) -> bool {
        Self::run_cancel(&self.cancel)
    }

    fn run_cancel(cancel: &SubscriptionCancel) -> bool {
        let Some(mut cancel) = cancel.borrow_mut().take() else {
            return false;
        };
        cancel()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let _ = Self::run_cancel(&self.cancel);
    }
}

pub(crate) struct HandlerTable<T> {
    slots: Option<Rc<Vec<Option<T>>>>,
}

impl<T> Default for HandlerTable<T> {
    fn default() -> Self {
        Self { slots: None }
    }
}

impl<T: Clone> HandlerTable<T> {
    pub(crate) fn insert(&mut self, handler: T) -> SubscriptionHandle {
        let slots = Rc::make_mut(self.slots.get_or_insert_with(|| Rc::new(Vec::new())));
        if let Some((index, slot)) = slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
        {
            *slot = Some(handler);
            return SubscriptionHandle::of_slot(index);
        }
        slots.push(Some(handler));
        SubscriptionHandle::of_slot(slots.len() - 1)
    }

    pub(crate) fn remove(&mut self, handle: SubscriptionHandle) -> bool {
        let index = handle.0.get() as usize - 1;
        let Some(slots) = self.slots.as_mut() else {
            return false;
        };
        let Some(slot) = Rc::make_mut(slots).get_mut(index) else {
            return false;
        };
        slot.take().is_some()
    }

    /// Share the current slots until dispatch finishes. A subscription
    /// change during dispatch copies the slots before editing them.
    fn snapshot(&self) -> Option<Rc<Vec<Option<T>>>> {
        self.slots.clone()
    }
}

impl<F: ?Sized> HandlerTable<Rc<RefCell<F>>> {
    /// Whether slot `index` still holds `handler`, neither unsubscribed nor
    /// replaced by a later subscription that reused its slot.
    fn holds(&self, index: usize, handler: &Rc<RefCell<F>>) -> bool {
        self.slots
            .as_ref()
            .and_then(|slots| slots.get(index))
            .and_then(Option::as_ref)
            .is_some_and(|held| Rc::ptr_eq(held, handler))
    }
}

/// A ping awaiting its answer. It has no deadline of its own: the MAC ends
/// the send that carries it, acknowledged or given up on, and the MAC's
/// patience covers the retries and the Route Retry a fixed wait would cut
/// short.
pub(crate) struct PendingPing {
    pub peer: PublicKey,
    /// The send carrying the ping, whose acknowledgment is its answer.
    pub token: SendToken,
    /// When the ping last began to air, or was handed to the MAC until it
    /// first does: the round trip runs from the copy sent last.
    pub aired_ms: u64,
    /// When the first copy began to air, once one has.
    pub first_aired_ms: Option<u64>,
    /// How many copies have gone on the air.
    pub transmissions: u8,
}

/// Measurements of the answer to a ping: the acknowledgment that came back.
///
/// RSSI, SNR, and LQI describe the final radio hop into this node. Route
/// hints are the trace entries accumulated by repeaters; endpoints are not
/// included in that list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PongMetadata {
    /// From the copy of the ping sent last to its answer.
    pub round_trip_ms: u64,
    /// From the first copy of the ping to its answer: longer than
    /// `round_trip_ms` by however long the copies before the last one went
    /// unanswered.
    pub total_ms: u64,
    /// How many times this node sent the ping before the answer came, every
    /// kind of retry counted. For a ping that solicits no forwarding, more
    /// than one means a frame was lost on the way out or back, or the
    /// answer was late; any other is also sent again when no repeater is
    /// heard carrying it onward. `None` when the caller matched the answer
    /// itself, as for an Echo Response, and nothing counted.
    pub transmissions: Option<u8>,
    /// Radio links the answer crossed, counting the final one into this
    /// node: a direct answer is one hop. `None` when the answer was
    /// source-routed without a complete trace, which crosses hops nobody
    /// recorded. See
    /// [`ReceivedPacketRef::hop_count`](umsh_mac::ReceivedPacketRef::hop_count).
    pub hop_count: Option<u8>,
    /// The repeaters the answer's trace names, nearest this node first.
    /// When the trace was truncated in transit, only the nearest ones.
    pub route_hints: Vec<RepeaterHint>,
    /// How each repeater in `route_hints` heard the node beyond it, entry
    /// for entry: the first is how the repeater nearest this node heard the
    /// one before it. Empty when the trace lost its signal in transit.
    pub trace_signal: Vec<HopSignal>,
    /// Whether the trace lost its oldest hops in transit, so `route_hints`
    /// is not the whole path.
    pub trace_truncated: bool,
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
    pub lqi: Option<u8>,
    /// Whether the ping got through only as a Route Retry, once the route
    /// it was first sent along had failed.
    pub via_route_retry: bool,
    /// Whether the Route Retry that got through was the ping's flooded
    /// one, rather than one sent along another route.
    pub flooded: bool,
    /// The way the ping went out, as the peer reported hearing it, when the
    /// ping asked for a Route Report and the peer answered with one. Only
    /// with the `route-report-requester` feature, without which the MAC
    /// reads no report.
    #[cfg(feature = "route-report-requester")]
    pub forward: Option<ForwardLeg>,
}

/// The way a ping went out, from the Route Report that answered it
/// (UEP-0016 § Reading a Report).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardLeg {
    /// Radio links the ping crossed, counting the final one into the peer:
    /// a ping the peer heard directly is one hop. `None` when the ping
    /// followed a source route without a complete trace.
    pub hop_count: Option<u8>,
    /// The repeaters the ping's trace names, in the order it crossed them.
    /// When the trace was truncated in transit, only the ones nearest the
    /// peer.
    pub route_hints: Vec<RepeaterHint>,
    /// How each repeater in `route_hints` heard the node before it, entry
    /// for entry: the first is how the first repeater heard this node.
    /// Empty when the trace carried no signal.
    pub trace_signal: Vec<HopSignal>,
    /// Whether the trace lost its oldest hops in transit, so `route_hints`
    /// is not the whole path.
    pub trace_truncated: bool,
    /// How the peer heard the last hop into it. Both are `None` when it
    /// received the ping over a point-to-point link.
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
    /// Whether the report describes the copy the peer accepted, rather than
    /// a later copy of the ping.
    pub accepted: bool,
}

fn trace_parts(trace: Option<TraceRef<'_>>) -> (Vec<RepeaterHint>, Vec<HopSignal>) {
    let Some(trace) = trace else {
        return (Vec::new(), Vec::new());
    };
    let mut hints = Vec::with_capacity(trace.len());
    let mut signals = Vec::with_capacity(if trace.has_signal() { trace.len() } else { 0 });
    for entry in trace.entries() {
        hints.push(entry.hint);
        if let Some(signal) = entry.signal {
            signals.push(signal);
        }
    }
    (hints, signals)
}

impl ForwardLeg {
    /// What `report` says about the way out.
    pub fn from_report(report: &RouteReport<'_>) -> Self {
        let trace = report.trace();
        let (mut route_hints, mut trace_signal) = trace_parts(trace);
        route_hints.reverse();
        trace_signal.reverse();
        let signal = report.signal();
        Self {
            hop_count: report.path_hop_count(),
            route_hints,
            trace_signal,
            trace_truncated: trace.is_some_and(|trace| !trace.is_complete()),
            rssi_dbm: signal.rssi_dbm(),
            snr_centibels: signal.snr_centibels(),
            accepted: report.accepted(),
        }
    }
}

/// How the acknowledgment that answers a ping came back, apart from the
/// reception itself.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PingAnswer<'a> {
    /// The hops the acknowledgment took, as
    /// [`ReceivedPacketRef::hop_count`](umsh_mac::ReceivedPacketRef::hop_count)
    /// counts them.
    pub hop_count: Option<u8>,
    /// The acknowledgment's trace, most recent hop first.
    pub trace: Option<TraceRef<'a>>,
    /// The Route Retry count of the attempt it acknowledged.
    pub route_retry: u8,
    /// Whether that attempt was the flooded Route Retry.
    pub flooded: bool,
    /// The Route Report that carried it, if one did.
    #[cfg(feature = "route-report-requester")]
    pub report: Option<RouteReport<'a>>,
}

/// How long the answer to a ping took, and how many copies of the ping it
/// took to get it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PingTiming {
    pub round_trip_ms: u64,
    pub total_ms: u64,
    pub transmissions: Option<u8>,
}

impl PongMetadata {
    /// The measurements of an answer that came back `round_trip_ms` after
    /// what it answers, on a frame heard as `rx` that took `hop_count` hops
    /// and recorded `trace` on the way. The ping's transmissions are not
    /// counted.
    pub fn from_path(
        round_trip_ms: u64,
        rx: &RxMetadata,
        hop_count: Option<u8>,
        trace: Option<TraceRef<'_>>,
        via_route_retry: bool,
    ) -> Self {
        Self::answered(
            PingTiming {
                round_trip_ms,
                total_ms: round_trip_ms,
                transmissions: None,
            },
            rx,
            PingAnswer {
                hop_count,
                trace,
                route_retry: u8::from(via_route_retry),
                ..PingAnswer::default()
            },
        )
    }

    /// The measurements of an acknowledgment that came back after `timing`,
    /// heard as `rx`, and as `answer` says.
    pub(crate) fn answered(timing: PingTiming, rx: &RxMetadata, answer: PingAnswer<'_>) -> Self {
        let trace = answer.trace;
        let (route_hints, trace_signal) = trace_parts(trace);
        Self {
            round_trip_ms: timing.round_trip_ms,
            total_ms: timing.total_ms,
            transmissions: timing.transmissions,
            hop_count: answer.hop_count,
            route_hints,
            trace_signal,
            trace_truncated: trace.is_some_and(|trace| !trace.is_complete()),
            rssi_dbm: rx.rssi(),
            snr_centibels: rx.snr().map(|snr| snr.as_centibels()),
            lqi: rx.lqi().map(core::num::NonZeroU8::get),
            via_route_retry: answer.route_retry != 0,
            flooded: answer.flooded,
            #[cfg(feature = "route-report-requester")]
            forward: answer.report.as_ref().map(ForwardLeg::from_report),
        }
    }
}

/// Callbacks of one kind, kept in a [`HandlerTable`].
///
/// Each is shared so that dispatch can take its own reference and call it
/// with the node unborrowed: a handler may subscribe, unsubscribe (itself
/// included), or reach the node while it runs.
type Handlers<F> = HandlerTable<Rc<RefCell<F>>>;

pub(crate) struct PeerSubscriptions {
    peer: PublicKey,
    pub(crate) receive_handlers: Handlers<dyn FnMut(&ReceivedPacketRef<'_>) -> bool>,
    pub(crate) ack_received_handlers: Handlers<dyn FnMut(SendToken)>,
    pub(crate) ack_timeout_handlers: Handlers<dyn FnMut(SendToken)>,
    pub(crate) pfs_established_handlers: Handlers<dyn FnMut()>,
    pub(crate) pfs_ended_handlers: Handlers<dyn FnMut()>,
    pub(crate) pong_handlers: Handlers<dyn FnMut(u64)>,
    pub(crate) ping_timeout_handlers: Handlers<dyn FnMut()>,
}

impl PeerSubscriptions {
    fn new(peer: PublicKey) -> Self {
        Self {
            peer,
            receive_handlers: HandlerTable::default(),
            ack_received_handlers: HandlerTable::default(),
            ack_timeout_handlers: HandlerTable::default(),
            pfs_established_handlers: HandlerTable::default(),
            pfs_ended_handlers: HandlerTable::default(),
            pong_handlers: HandlerTable::default(),
            ping_timeout_handlers: HandlerTable::default(),
        }
    }
}

type NodeDiscoveredHandler = dyn FnMut(PublicKey, Option<&str>);
type MacCommandHandler = dyn FnMut(PublicKey, &OwnedMacCommand);
type TransmittedHandler = dyn FnMut(&[u8]);
type PongMetadataHandler = dyn FnMut(PublicKey, &PongMetadata);

pub(crate) struct LocalNodeState {
    receive_handlers: Handlers<dyn FnMut(&ReceivedPacketRef<'_>) -> bool>,
    node_discovered_handlers: Handlers<NodeDiscoveredHandler>,
    beacon_handlers: Handlers<dyn FnMut(NodeHint, Option<PublicKey>)>,
    mac_command_handlers: Handlers<MacCommandHandler>,
    transmitted_handlers: Handlers<TransmittedHandler>,
    ack_received_handlers: Handlers<dyn FnMut(PublicKey, SendToken)>,
    ack_timeout_handlers: Handlers<dyn FnMut(PublicKey, SendToken)>,
    pfs_established_handlers: Handlers<dyn FnMut(PublicKey)>,
    pfs_ended_handlers: Handlers<dyn FnMut(PublicKey, PfsEndReason)>,
    pfs_failed_handlers: Handlers<dyn FnMut(PublicKey, PfsFailure)>,
    #[cfg(feature = "software-crypto")]
    pfs_records_changed_handlers: Handlers<dyn FnMut()>,
    pong_handlers: Handlers<dyn FnMut(PublicKey, u64)>,
    pong_metadata_handlers: Handlers<PongMetadataHandler>,
    ping_timeout_handlers: Handlers<dyn FnMut(PublicKey)>,
    pending_pings: Vec<PendingPing>,
    /// Peers whose latest ping went unanswered. Whatever acknowledged us
    /// before, such a peer may since have lost our key, so its pings name
    /// this node in full until one is answered.
    unanswered_pings: Vec<PublicKey>,
    peer_subscriptions: Vec<PeerSubscriptions>,
    identity_responder: Option<IdentityResponder>,
    /// The repeaters whose identities this node has seen, and whether it
    /// answers questions about them.
    peer_repeaters: PeerRepeaterTable,
    peer_repeaters_responder: PeerRepeatersResponder,
    /// The one acknowledged Peer Repeaters page this node may have in
    /// flight. See [`LocalNode::answer_peer_repeaters_request`].
    peer_repeaters_page: Option<SendProgressTicket>,
    #[cfg(feature = "software-crypto")]
    pub(crate) pfs: PfsSessionManager,
    /// The session identity of a contact exchange in progress.
    #[cfg(feature = "software-crypto")]
    meet: Option<MeetSlot>,
    /// Closed contact-exchange sessions whose last frames still await
    /// their acknowledgments. Each is erased once none does.
    #[cfg(feature = "software-crypto")]
    retiring_meets: Vec<MeetSlot>,
    /// The tickets of this node's sends, for failing those of a session
    /// identity when it is removed.
    #[cfg(feature = "software-crypto")]
    tickets: Weak<RefCell<EventDispatcher>>,
}

/// A contact exchange's session identity and the peers registered to reach
/// it, all dropped together when the session closes.
#[cfg(feature = "software-crypto")]
struct MeetSlot {
    id: LocalIdentityId,
    peers: Vec<PublicKey>,
}

impl LocalNodeState {
    pub(crate) fn new() -> Self {
        Self {
            receive_handlers: HandlerTable::default(),
            node_discovered_handlers: HandlerTable::default(),
            beacon_handlers: HandlerTable::default(),
            mac_command_handlers: HandlerTable::default(),
            transmitted_handlers: HandlerTable::default(),
            ack_received_handlers: HandlerTable::default(),
            ack_timeout_handlers: HandlerTable::default(),
            pfs_established_handlers: HandlerTable::default(),
            pfs_ended_handlers: HandlerTable::default(),
            pfs_failed_handlers: HandlerTable::default(),
            #[cfg(feature = "software-crypto")]
            pfs_records_changed_handlers: HandlerTable::default(),
            pong_handlers: HandlerTable::default(),
            pong_metadata_handlers: HandlerTable::default(),
            ping_timeout_handlers: HandlerTable::default(),
            pending_pings: Vec::new(),
            unanswered_pings: Vec::new(),
            peer_subscriptions: Vec::new(),
            identity_responder: None,
            peer_repeaters: PeerRepeaterTable::new(),
            peer_repeaters_responder: PeerRepeatersResponder::Off,
            peer_repeaters_page: None,
            #[cfg(feature = "software-crypto")]
            pfs: PfsSessionManager::new(),
            #[cfg(feature = "software-crypto")]
            meet: None,
            #[cfg(feature = "software-crypto")]
            retiring_meets: Vec::new(),
            #[cfg(feature = "software-crypto")]
            tickets: Weak::new(),
        }
    }

    /// Remove the session identity `id` from the MAC, and fail the tickets
    /// of its sends still in flight: they die with it, and no event will
    /// ever finish them.
    #[cfg(feature = "software-crypto")]
    pub(crate) async fn remove_session_identity<M: MacBackend>(
        state: &RefCell<Self>,
        mac: &M,
        id: LocalIdentityId,
    ) {
        let _ = mac.remove_ephemeral(id).await;
        let tickets = state.borrow().tickets.upgrade();
        if let Some(tickets) = tickets {
            tickets.borrow_mut().fail_identity(id);
        }
    }

    /// Erase a contact-exchange session's key, and release the peers it
    /// reached.
    #[cfg(feature = "software-crypto")]
    async fn erase_meet_slot<M: MacBackend>(state: &RefCell<Self>, mac: &M, slot: MeetSlot) {
        Self::remove_session_identity(state, mac, slot.id).await;
        for peer in slot.peers {
            let _ = mac.release_peer(&peer, PeerHolder::Session).await;
        }
    }

    /// Erase every closed contact-exchange session still awaiting the
    /// acknowledgment of its last frames, so that its identity slot is free
    /// for a session that needs one now. Returns whether any was erased.
    #[cfg(feature = "software-crypto")]
    pub(crate) async fn give_way_from_retiring_meets<M: MacBackend>(
        state: &RefCell<Self>,
        mac: &M,
    ) -> bool {
        let retiring = core::mem::take(&mut state.borrow_mut().retiring_meets);
        let any = !retiring.is_empty();
        for slot in retiring {
            Self::erase_meet_slot(state, mac, slot).await;
        }
        any
    }

    pub(crate) fn peer_subscriptions_mut(&mut self, peer: PublicKey) -> &mut PeerSubscriptions {
        if let Some(index) = self
            .peer_subscriptions
            .iter()
            .position(|entry| entry.peer == peer)
        {
            return &mut self.peer_subscriptions[index];
        }
        self.peer_subscriptions.push(PeerSubscriptions::new(peer));
        self.peer_subscriptions
            .last_mut()
            .expect("peer subscriptions just inserted")
    }

    fn find_peer_subscriptions(&self, peer: PublicKey) -> Option<&PeerSubscriptions> {
        self.peer_subscriptions
            .iter()
            .find(|entry| entry.peer == peer)
    }

    pub(crate) fn find_peer_subscriptions_mut(
        &mut self,
        peer: PublicKey,
    ) -> Option<&mut PeerSubscriptions> {
        self.peer_subscriptions
            .iter_mut()
            .find(|entry| entry.peer == peer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(feature = "software-crypto")]
pub enum PfsStatus {
    Inactive,
    Requested,
    Active {
        local_ephemeral_id: LocalIdentityId,
        peer_ephemeral: PublicKey,
        expires_ms: u64,
    },
}

/// Where things stand with forward secrecy and one peer, as this node knows
/// it; see [`LocalNode::pfs_view`].
#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PfsView {
    /// The session held or being negotiated.
    pub phase: PfsPhase,
    /// A session this node lost to a reboot, or ended before the peer
    /// acknowledged it, whose address it still answers to until it ends.
    pub retired: Option<RetiredPfsView>,
}

/// The session with forward secrecy held with a peer, or being negotiated.
#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PfsPhase {
    /// None.
    #[default]
    None,
    /// This node asked for one and waits for the response.
    Requested,
    /// This node answered the peer's request and waits for the peer to
    /// confirm it; nothing is sent under it yet.
    Answered,
    /// Established. A request to replace it may be waiting beside it.
    Active {
        /// What is left of it, in milliseconds.
        remaining_ms: u64,
        /// Whether this node asked for it, rather than the peer.
        requested_here: bool,
    },
}

/// A session this node lost to a reboot (see
/// [`LocalNode::restore_pfs_session_records`]), or ended before the peer
/// acknowledged its End, kept until it ends.
#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredPfsView {
    /// What is left of it, in milliseconds.
    pub remaining_ms: u64,
}

/// Why a session with forward secrecy ended, as reported to
/// [`LocalNode::on_pfs_ended`]. A session this node ends itself is retired
/// and reports [`Self::Retired`] once that ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PfsEndReason {
    /// Its lifetime ran out.
    Expired,
    /// The peer ended it.
    EndedByPeer,
    /// Sends under it kept going undelivered.
    Undelivered,
    /// A retired session ended: the peer acknowledged this node's End, or
    /// sent its own.
    Retired,
}

#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PfsLifecycle {
    Established(PublicKey),
    /// A peer's request was answered; the session is established once the
    /// peer acknowledges the response or sends its first frame under it.
    Answered(PublicKey),
    Ended(PublicKey, PfsEndReason),
}

/// Why a local PFS negotiation step failed. Surfaced to applications via
/// [`LocalNode::on_pfs_failed`] so a failed/stalled negotiation reports a
/// reason instead of silently doing nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PfsFailure {
    /// No free identity or peer slot to activate the ephemeral session—
    /// e.g. the MAC `IDENTITIES`/peer table is exhausted, or more concurrent
    /// PFS sessions were requested than there are ephemeral identity slots.
    Capacity,
    /// A PFS response or teardown referenced a session that does not exist.
    SessionMissing,
    /// Crypto failure while deriving the ephemeral session keys.
    Crypto,
    /// Failed to transmit a PFS control frame to the peer.
    Send,
    /// A sent PFS request was not answered before its deadline (the peer never
    /// responded, or its response was lost).
    Timeout,
    /// Any other node-layer failure during PFS processing.
    Other,
}

#[cfg(feature = "software-crypto")]
pub(crate) struct GroupMembershipEntry {
    pub group: Group,
    /// Monotonically increasing per this (node, group) pair.
    /// Bumped on leave; BoundGroup snapshots this at creation.
    pub generation: u64,
    /// False after leave(); entry kept until re-joined or GC'd.
    pub active: bool,
}

impl NodeMembership {
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "software-crypto")]
            groups: Vec::new(),
        }
    }
}

/// Errors produced by node-layer operations.
#[derive(Clone, PartialEq, Eq)]
pub enum NodeError<M: MacBackend> {
    /// Underlying MAC-layer failure.
    Mac(crate::mac::MacBackendError<M::SendError, M::CapacityError>),
    /// The node has left this group since the handle was created.
    GroupLeft,
    /// The peer is not registered.
    PeerMissing,
    /// Control-payload encode failure.
    AppEncode(AppEncodeError),
    /// A source route longer than a frame can carry.
    RouteTooLong,
    /// The MAC queued a send that was to be tracked without a receipt to
    /// track it by.
    Untracked,
    /// The referenced PFS session was missing.
    #[cfg(feature = "software-crypto")]
    PfsSessionMissing,
    /// The PFS session table is full.
    #[cfg(feature = "software-crypto")]
    PfsSessionTableFull,
    /// Crypto failure during PFS processing.
    #[cfg(feature = "software-crypto")]
    Crypto(umsh_crypto::CryptoError),
    /// No contact-exchange session is open.
    #[cfg(feature = "software-crypto")]
    MeetClosed,
}

impl<M: MacBackend> NodeError<M> {
    /// The MAC refused the frame because it does not fit. Sending the same
    /// payload under the same options again cannot succeed.
    pub fn frame_too_large(&self) -> bool {
        use crate::mac::{MacBackendError, MacSendError};
        matches!(self, NodeError::Mac(MacBackendError::Send(error)) if error.frame_too_large())
    }

    /// Coarse classification of this error for surfacing PFS failures to
    /// applications (the concrete error type is generic over `M`, so callers
    /// that just want to report a failure use this instead).
    #[cfg(feature = "software-crypto")]
    pub fn pfs_failure(&self) -> PfsFailure {
        use crate::mac::MacBackendError;
        match self {
            NodeError::Mac(MacBackendError::Capacity(_)) => PfsFailure::Capacity,
            NodeError::Mac(MacBackendError::Send(_)) => PfsFailure::Send,
            #[cfg(feature = "software-crypto")]
            NodeError::PfsSessionTableFull => PfsFailure::Capacity,
            #[cfg(feature = "software-crypto")]
            NodeError::PfsSessionMissing => PfsFailure::SessionMissing,
            #[cfg(feature = "software-crypto")]
            NodeError::Crypto(_) => PfsFailure::Crypto,
            _ => PfsFailure::Other,
        }
    }
}

impl<M> core::fmt::Debug for NodeError<M>
where
    M: MacBackend,
    M::SendError: core::fmt::Debug,
    M::CapacityError: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mac(e) => f.debug_tuple("Mac").field(e).finish(),
            Self::GroupLeft => f.write_str("GroupLeft"),
            Self::PeerMissing => f.write_str("PeerMissing"),
            Self::AppEncode(e) => f.debug_tuple("AppEncode").field(e).finish(),
            Self::RouteTooLong => f.write_str("RouteTooLong"),
            Self::Untracked => f.write_str("Untracked"),
            #[cfg(feature = "software-crypto")]
            Self::PfsSessionMissing => f.write_str("PfsSessionMissing"),
            #[cfg(feature = "software-crypto")]
            Self::PfsSessionTableFull => f.write_str("PfsSessionTableFull"),
            #[cfg(feature = "software-crypto")]
            Self::Crypto(e) => f.debug_tuple("Crypto").field(e).finish(),
            #[cfg(feature = "software-crypto")]
            Self::MeetClosed => f.write_str("MeetClosed"),
        }
    }
}

impl<M: MacBackend> From<crate::mac::MacBackendError<M::SendError, M::CapacityError>>
    for NodeError<M>
{
    fn from(e: crate::mac::MacBackendError<M::SendError, M::CapacityError>) -> Self {
        Self::Mac(e)
    }
}

impl<M: MacBackend> From<AppEncodeError> for NodeError<M> {
    fn from(e: AppEncodeError) -> Self {
        Self::AppEncode(e)
    }
}

#[cfg(feature = "software-crypto")]
impl<M: MacBackend> From<umsh_crypto::CryptoError> for NodeError<M> {
    fn from(e: umsh_crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// The shortest gap between two unnarrowed [Identity
/// Requests](LocalNode::request_identities). Each one draws an answer from
/// every node in range.
pub const DISCOVERY_COOLDOWN_MS: u64 = 40_000;

/// Per-identity application handle.
///
/// `LocalNode` owns its group membership set via shared interior state.
/// Different `LocalNode` instances (for different identities) may join
/// different sets of groups.
/// What an [Identity Request](LocalNode::request_identities) asks of the
/// nodes it reaches. Nothing set asks every one of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityFilter<'a> {
    /// The leading bytes of the answering node's key: one to three, so a
    /// repeater hint names a repeater.
    pub hint_prefix: Option<&'a [u8]>,
    pub role: Option<NodeRole>,
    pub capabilities: Option<NodeCapabilities>,
}

#[derive(Clone)]
pub struct LocalNode<M: MacBackend> {
    identity_id: LocalIdentityId,
    mac: M,
    dispatcher: Rc<RefCell<EventDispatcher>>,
    #[allow(dead_code)] // Used by group methods (software-crypto feature)
    membership: Rc<RefCell<NodeMembership>>,
    state: Rc<RefCell<LocalNodeState>>,
}

impl<M: MacBackend> LocalNode<M> {
    /// Create a new local node.
    pub(crate) fn new(
        identity_id: LocalIdentityId,
        mac: M,
        dispatcher: Rc<RefCell<EventDispatcher>>,
        membership: Rc<RefCell<NodeMembership>>,
        state: Rc<RefCell<LocalNodeState>>,
    ) -> Self {
        #[cfg(feature = "software-crypto")]
        {
            state.borrow_mut().tickets = Rc::downgrade(&dispatcher);
        }
        Self {
            identity_id,
            mac,
            dispatcher,
            membership,
            state,
        }
    }

    /// The identity slot this node operates on.
    pub fn identity_id(&self) -> LocalIdentityId {
        self.identity_id
    }

    /// Create a peer connection (registers peer in MAC if new).
    pub async fn peer(&self, key: PublicKey) -> Result<PeerConnection<Self>, NodeError<M>> {
        self.mac.add_peer(key).await?;
        Ok(PeerConnection::new(self.clone(), key))
    }

    /// Give back the application's hold on a peer in the MAC and drop this
    /// node's per-peer bookkeeping: outstanding pings and per-peer
    /// subscription tables. A session holding the same key keeps its slot
    /// until it ends. Returns whether the MAC had the peer as a contact, or
    /// removed it as a learned peer nobody held. Idempotent—removing an
    /// unknown peer still clears any node-layer residue and reports `false`.
    pub async fn remove_peer(&self, key: &PublicKey) -> bool {
        let removed = self.mac.remove_peer(key).await;
        let mut state = self.state.borrow_mut();
        state.pending_pings.retain(|ping| ping.peer != *key);
        state.unanswered_pings.retain(|peer| peer != key);
        state.peer_subscriptions.retain(|entry| entry.peer != *key);
        removed
    }

    /// The most payload a send from this node to `destination` with
    /// `options` can carry, accounting for everything the MAC adds.
    pub async fn payload_capacity(
        &self,
        destination: umsh_mac::SendDestination<'_>,
        options: &SendOptions,
    ) -> Result<usize, NodeError<M>> {
        Ok(self
            .mac
            .payload_capacity(self.identity_id, destination, options)
            .await?)
    }

    // The methods that only forward to the MAC return its future rather
    // than await it: an `async fn` would wrap it in a state machine of its own.

    /// Make sure `key` holds a peer slot, at least a transient one (held by
    /// nothing, evictable), so a send to it can be sealed. Reports whether
    /// it does.
    pub fn ensure_transient_peer(&self, key: &PublicKey) -> impl Future<Output = bool> {
        self.mac.ensure_transient_peer(key)
    }

    /// Send `payload` to `destination` as this node, the way
    /// [`Transport`] sends to a peer or to everyone in a scope, for a caller
    /// that holds the destination as data rather than as a joined
    /// [`BoundGroup`]. A unicast destination must be a registered peer,
    /// and a group destination must name a configured group.
    ///
    /// A unicast goes under the session with forward secrecy held with its
    /// destination, if there is one, and then names its source by hint
    /// whatever `options` say: both ends already hold the session's keys.
    #[cfg(feature = "software-crypto")]
    pub async fn send_to(
        &self,
        destination: umsh_mac::SendDestination<'_>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        use umsh_mac::SendDestination;
        match destination {
            SendDestination::Broadcast => self.send_all(payload, options).await,
            SendDestination::Unicast(to) => self.send(to, payload, options).await,
            SendDestination::Multicast(group) => {
                let receipt = self
                    .mac
                    .send_multicast(self.identity_id, group, payload, options)
                    .await?;
                Ok(self.register_non_ack_send(self.identity_id, receipt))
            }
            SendDestination::GroupUnicast { peer, group } => {
                let receipt = self
                    .mac
                    .send_group_unicast(self.identity_id, peer, group, payload, options)
                    .await?;
                Ok(self.register_ack_send(self.identity_id, receipt, options.ack_requested))
            }
        }
    }

    /// Return the live TX frame counter for this node's identity, if available.
    pub fn frame_counter(&self) -> impl Future<Output = Option<u32>> {
        self.mac.frame_counter(self.identity_id)
    }

    /// Return the persisted TX frame-counter boundary for this node's identity.
    pub fn persisted_frame_counter(&self) -> impl Future<Output = Option<u32>> {
        self.mac.persisted_frame_counter(self.identity_id)
    }

    /// Derive the pairwise transport keys this node's identity shares with
    /// `peer`—what a host exports to a companion radio so it can verify
    /// and acknowledge unicast traffic while the host is away. Deterministic
    /// per (identity, peer); the peer need not have exchanged anything yet.
    /// `None` when the backend cannot derive keys.
    pub fn pairwise_keys_for_peer(
        &self,
        peer: &PublicKey,
    ) -> impl Future<Output = Option<umsh_crypto::PairwiseKeys>> {
        self.mac.pairwise_keys_for_peer(self.identity_id, peer)
    }

    /// Invoke `f` for every peer currently registered in the MAC-layer peer registry.
    ///
    /// Covers all known peers, not just those with an active crypto session.
    pub fn for_each_peer(&self, f: &mut dyn FnMut(PublicKey)) -> impl Future<Output = ()> {
        self.mac.for_each_peer(f)
    }

    /// Invoke `f` with the key of every group registered in the MAC.
    pub fn for_each_group(
        &self,
        f: &mut dyn FnMut(&umsh_core::GroupKey),
    ) -> impl Future<Output = ()> {
        self.mac.for_each_group(f)
    }

    /// Invoke `f` for each peer with established crypto state, passing the
    /// peer's public key, last-accepted RX counter, and persisted RX boundary.
    pub fn for_each_peer_counter(
        &self,
        f: &mut dyn FnMut(PublicKey, u32, u32),
    ) -> impl Future<Output = ()> {
        self.mac.for_each_peer_counter(self.identity_id, f)
    }

    /// Return the route the MAC has cached for `peer`, if any.
    ///
    /// A cached route is what the next send to this peer will use, so this is
    /// the state to inspect when traffic takes an unexpected path.
    pub fn peer_route(&self, peer: &PublicKey) -> impl Future<Output = Option<CachedRoute>> {
        self.mac.peer_route(peer)
    }

    /// Forget the route cached for `peer`, returning whether one was held.
    ///
    /// Sends fall back to the default delivery mode until an inbound packet
    /// teaches a route again; the peer and its crypto state are untouched.
    pub fn clear_peer_route(&self, peer: &PublicKey) -> impl Future<Output = bool> {
        self.mac.clear_peer_route(peer)
    }

    /// Decline new acknowledgment-requested frames from senders
    /// `admission` refuses; see [`umsh_mac::Mac::set_sender_admission`].
    #[cfg(feature = "sender-admission")]
    pub fn set_sender_admission(
        &self,
        admission: Option<&'static dyn umsh_mac::SenderAdmission>,
    ) -> impl Future<Output = ()> {
        self.mac.set_sender_admission(admission)
    }

    /// Take acknowledgment-requested MAC commands from `sender` for the next
    /// `for_ms`, whatever the sender admission says: it is answering a
    /// request of ours.
    #[cfg(feature = "sender-admission")]
    pub fn solicit(&self, sender: PublicKey, for_ms: u64) -> impl Future<Output = ()> {
        self.mac.solicit(sender, for_ms)
    }

    /// Install a route learned before this MAC existed, returning whether
    /// `peer` was registered to receive it.
    ///
    /// For a host that remembers routes across the lifetime of the stack
    /// underneath it; see [`umsh_mac::MacHandle::restore_peer_route`].
    pub fn restore_peer_route(
        &self,
        peer: &PublicKey,
        route: CachedRoute,
    ) -> impl Future<Output = bool> {
        self.mac.restore_peer_route(peer, route)
    }

    /// Record whether `peer` advertises itself as mobile; see
    /// [`umsh_mac::MacHandle::set_peer_mobile`]. For a host that remembers
    /// an advertisement across the lifetime of the stack underneath it;
    /// one heard live is recorded without being asked.
    pub fn set_peer_mobile(&self, peer: &PublicKey, mobile: bool) -> impl Future<Output = bool> {
        self.mac.set_peer_mobile(peer, mobile)
    }

    /// Install `route` for `peer` and hold it for `hold_ms`; see
    /// [`umsh_mac::MacHandle::hold_peer_route`].
    pub fn hold_peer_route(
        &self,
        peer: &PublicKey,
        route: CachedRoute,
        flood_hops: u8,
        hold_ms: u64,
    ) -> impl Future<Output = bool> {
        self.mac.hold_peer_route(peer, route, flood_hops, hold_ms)
    }

    /// Switch a held route to the best path learned while it was held; see
    /// [`umsh_mac::MacHandle::adopt_learned_peer_route`].
    pub fn adopt_learned_peer_route(&self, peer: &PublicKey) -> impl Future<Output = bool> {
        self.mac.adopt_learned_peer_route(peer)
    }

    /// The route cached for `peer` with its hold and confirmation state.
    pub fn peer_route_status(
        &self,
        peer: &PublicKey,
    ) -> impl Future<Output = Option<umsh_mac::PeerRouteStatus>> {
        self.mac.peer_route_status(peer)
    }

    fn add_receive_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(&ReceivedPacketRef<'_>) -> bool + 'static,
    {
        self.state
            .borrow_mut()
            .receive_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_receive<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(&ReceivedPacketRef<'_>) -> bool + 'static,
    {
        let handle = self.add_receive_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().receive_handlers.remove(handle))
    }

    fn add_node_discovered_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, Option<&str>) + 'static,
    {
        self.state
            .borrow_mut()
            .node_discovered_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_node_discovered<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, Option<&str>) + 'static,
    {
        let handle = self.add_node_discovered_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().node_discovered_handlers.remove(handle))
    }

    fn add_beacon_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(NodeHint, Option<PublicKey>) + 'static,
    {
        self.state
            .borrow_mut()
            .beacon_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_beacon<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(NodeHint, Option<PublicKey>) + 'static,
    {
        let handle = self.add_beacon_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().beacon_handlers.remove(handle))
    }

    fn add_mac_command_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, &OwnedMacCommand) + 'static,
    {
        self.state
            .borrow_mut()
            .mac_command_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_mac_command<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, &OwnedMacCommand) + 'static,
    {
        let handle = self.add_mac_command_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().mac_command_handlers.remove(handle))
    }

    /// Enable the built-in Identity Request responder with a custom respond
    /// policy.
    ///
    /// The node will answer a matching [Identity Request](crate::mac_command)
    /// with an authenticated unicast identity response (see
    /// [`identity_responder`](crate::identity_responder)). `policy` is the
    /// registerable discriminator invoked for each selected request; return
    /// [`RespondDecision::Ignore`] to decline. Replaces any previously enabled
    /// responder.
    pub fn enable_identity_responder<P>(&self, profile: NodeIdentityProfile, policy: P)
    where
        P: FnMut(&IdentityRequestContext<'_>) -> RespondDecision + 'static,
    {
        // A device re-enables on every configuration change. What has been
        // answered, and the reply budget left, describe the requests heard,
        // not the profile, so a responder already installed keeps them.
        let mut state = self.state.borrow_mut();
        match state.identity_responder.as_mut() {
            Some(responder) => {
                responder.profile = profile;
                responder.policy = Box::new(policy);
            }
            None => {
                state.identity_responder = Some(IdentityResponder::new(profile, Box::new(policy)));
            }
        }
    }

    /// How many Identity Requests went unanswered because their frame did
    /// not authenticate the sender and the replies allowed such senders
    /// were spent. Zero while no responder is enabled.
    pub fn identity_requests_rate_limited(&self) -> u32 {
        self.state
            .borrow()
            .identity_responder
            .as_ref()
            .map_or(0, IdentityResponder::rate_limited)
    }

    /// Enable the Identity Request responder with the
    /// [`default_respond_policy`](crate::identity_responder::default_respond_policy).
    pub fn enable_identity_responder_default(&self, profile: NodeIdentityProfile) {
        self.enable_identity_responder(profile, default_respond_policy);
    }

    /// Disable the Identity Request responder, if enabled.
    pub fn disable_identity_responder(&self) {
        self.state.borrow_mut().identity_responder = None;
    }

    /// Update the live fields of the enabled responder's identity profile
    /// (e.g. refresh `location`/`altitude_m` from a GPS fix). No-op if the
    /// responder is not enabled.
    pub fn update_identity_profile(&self, f: impl FnOnce(&mut NodeIdentityProfile)) {
        if let Some(responder) = self.state.borrow_mut().identity_responder.as_mut() {
            f(&mut responder.profile);
        }
    }

    /// Read the enabled responder's identity profile, returning `None`
    /// if the responder is not enabled.
    ///
    /// The point of reading it rather than reconstructing it is that
    /// there is one statement of what this node is, and every framing of
    /// it—the Identity Request reply, a standalone signed
    /// advertisement, a local-control read—has to be that same
    /// statement.
    pub fn with_identity_profile<R>(&self, f: impl FnOnce(&NodeIdentityProfile) -> R) -> Option<R> {
        self.state
            .borrow()
            .identity_responder
            .as_ref()
            .map(|responder| f(&responder.profile))
    }

    /// Evaluate an incoming Identity Request against the enabled responder,
    /// producing a reply plan the async pump can execute. Returns `None` when
    /// no responder is enabled, the request does not select this node, or the
    /// policy declines.
    pub(crate) fn evaluate_identity_request(
        &self,
        packet: &ReceivedPacketRef<'_>,
        from: PublicKey,
        options: &[u8],
        now_ms: u64,
    ) -> Option<IdentityResponsePlan> {
        // Flood management for solicitations that can reach many nodes: a
        // broadcast (or multicast) Identity Request must not carry a routing
        // constraint (a Route option is fine only when empty)—a steered
        // request is still on its way to the neighborhood it meant to ask.
        //
        // A request that no single FILTER_NODE_HINT narrows may additionally
        // be answered by every node it reaches, so it must also arrive
        // unrepeated, FHOPS absent or fully zero; flood routing such a request
        // multiplies replies across the mesh. A request with one hint filter
        // names one answering node and so may travel as far as it likes; one
        // with several names one node per filter, and is held to the same
        // rule as one with none.
        let filters = crate::mac_command::IdentityRequestFilters::new(options);
        if matches!(
            packet.packet_family(),
            crate::PacketFamily::Broadcast | crate::PacketFamily::Multicast
        ) {
            if packet.source_route().is_some_and(|route| !route.is_empty()) {
                return None;
            }
            if !filters.narrowed_by_hint() && packet.flood_hops().is_some_and(|hops| hops.0 != 0) {
                return None;
            }
        }
        let ctx = IdentityRequestContext {
            from_key: from,
            from_hint: packet.from_hint(),
            source_authenticated: packet.source_authenticated(),
            sender_authenticated: packet.sender_authenticated(),
            has_full_source: packet.has_full_source(),
            group: packet.group().map(|info| *info.key),
            family: packet.packet_family(),
            filters,
            rssi: packet.rssi(),
            snr: packet.snr(),
            trace: packet.trace(),
        };
        self.state
            .borrow_mut()
            .identity_responder
            .as_mut()?
            .evaluate(&ctx, now_ms)
    }

    /// Observe local transmission of a response without adding a wire ACK.
    ///
    /// `ack_mic`, from the request's [`ReceivedPacketRef::ack_mic`], lets
    /// the response acknowledge that request too. It is taken on its own
    /// rather than as a whole [`SendOptions`]: a device awaits this from a
    /// task whose future lives in a static, and on the smaller boards the
    /// stack is whatever the statics leave.
    pub async fn send_response_tracked(
        &self,
        to: &PublicKey,
        group: Option<GroupKey>,
        payload: &[u8],
        ack_mic: Option<[u8; 4]>,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let options = SendOptions {
            track_transmission: true,
            ack_mic,
            ..SendOptions::default()
        };
        let receipt = self
            .send_response(to, group, payload, options)
            .await?
            .ok_or(NodeError::Untracked)?;
        Ok(self.register_non_ack_send(self.identity_id, receipt))
    }

    /// Stop a queued response, including any forwarding-confirmation retries.
    pub async fn cancel_send(&self, token: SendToken) {
        self.mac.cancel_send(token.identity_id, token.receipt).await;
    }

    /// Send a response over the carriage its request arrived on.
    ///
    /// A group unicast conceals both endpoints from anyone without the group
    /// key, so an answer sent off the group would name the pair the request
    /// took care to hide. `group` is `Some` only when the request was itself
    /// a group unicast—take it from the received packet's
    /// [`group`](crate::ReceivedPacketRef::group).
    ///
    /// The send is always a [reply](SendOptions::reply): anyone can earn one
    /// by asking, so its acknowledgment raises the asker's standing no
    /// higher. `options` is taken by value so that marking it costs no
    /// second copy held across the send.
    pub async fn send_response(
        &self,
        to: &PublicKey,
        group: Option<GroupKey>,
        payload: &[u8],
        options: SendOptions,
    ) -> Result<Option<umsh_mac::SendReceipt>, crate::MacBackendError<M::SendError, M::CapacityError>>
    {
        let options = options.as_reply();
        match group {
            Some(group) => {
                self.mac
                    .send_group_unicast(self.identity_id, to, &group, payload, &options)
                    .await
            }
            None => {
                self.mac
                    .send_unicast(self.identity_id, to, payload, &options)
                    .await
            }
        }
    }

    /// Send a resolved Identity Request reply as an authenticated unicast.
    ///
    /// Uses the node's long-term identity (not a PFS ephemeral). Relies on the
    /// crypto state the MAC already resolved for the requester—permanent or
    /// transient—and never promotes/pins the peer. Failures are dropped: the
    /// requester can always ask again.
    pub(crate) async fn send_identity_response(&self, plan: IdentityResponsePlan) {
        let unrouted = || {
            let options = SendOptions::default();
            if plan.full_source {
                options.with_full_source()
            } else {
                options
            }
        };
        // Steer the reply back down the trace the request arrived by. An
        // explicit route beats whatever the peer registry cached, which for a
        // broadcast solicitation is nothing at all. A route too long to
        // express falls back to no route rather than to a truncated one,
        // which would strand the reply mid-path.
        //
        // Routed before the no_flood block deliberately: try_with_source_route
        // back-fills a flood budget from the route length, and the reply to an
        // unhinted solicitation must carry no FHOPS field at all.
        let mut options = if plan.route.is_empty() {
            unrouted()
        } else {
            unrouted()
                .try_with_source_route(&plan.route)
                .unwrap_or_else(|_| unrouted())
        };
        // Mirror the trace options the request carried. A reply steered down
        // a trace is the case this exists for: the requester learns a route
        // home from its own trace and nothing from the answer, since a routed
        // reply arrives with its source route consumed and teaches the MAC no
        // path. Asking costs nothing on a reply no repeater may carry—the
        // MAC drops the request rather than airing an option that could only
        // arrive empty.
        if plan.trace {
            options = options.with_trace();
        }
        if plan.no_flood {
            // The solicitation named no single node, so it was allowed one hop
            // and no more; the reply carries no FHOPS field so no repeater can
            // flood it back across the mesh.
            options = options.no_flood();
        }
        if plan.delayed {
            // Every node the solicitation selected is answering the same
            // frame; a random hold spreads the replies across the window.
            // Channel-activity failures then follow the MAC's normal bounded
            // CCA backoff-and-retry.
            let mut jitter = [0u8; 2];
            self.mac.fill_random(&mut jitter).await;
            let delay = u16::from_be_bytes(jitter)
                % (crate::identity_responder::RESPONSE_MAX_DELAY_MS
                    - crate::identity_responder::RESPONSE_MIN_DELAY_MS
                    + 1)
                + crate::identity_responder::RESPONSE_MIN_DELAY_MS;
            options = options.with_tx_delay_ms(delay);
        }
        // A broadcast solicitation's source is not auto-registered on
        // receive, so the requester may be a complete stranger, and may not
        // be who it says. Take a slot for them only if that costs no peer
        // its place, so the unicast below has somewhere to go.
        let _ = self.mac.ensure_unproven_peer(&plan.to).await;
        let _ = self
            .send_response(&plan.to, plan.group, &plan.framed, options)
            .await;
    }

    /// Answer Peer Repeaters Requests with what this node knows about the
    /// repeaters around it.
    ///
    /// Off by default. The table itself fills regardless—an identity is
    /// recorded when it arrives, whether or not anyone will ever ask—so
    /// switching this on does not start from an empty neighborhood.
    pub fn enable_peer_repeaters_responder(&self) {
        self.state.borrow_mut().peer_repeaters_responder = PeerRepeatersResponder::Anyone;
    }

    /// Answer Peer Repeaters Requests only from `askers`.
    pub fn enable_peer_repeaters_responder_for(&self, askers: &[[u8; 32]]) {
        self.state.borrow_mut().peer_repeaters_responder =
            PeerRepeatersResponder::Only(askers.to_vec());
    }

    pub fn disable_peer_repeaters_responder(&self) {
        self.state.borrow_mut().peer_repeaters_responder = PeerRepeatersResponder::Off;
    }

    pub fn peer_repeaters_responder_enabled(&self) -> bool {
        self.state.borrow().peer_repeaters_responder != PeerRepeatersResponder::Off
    }

    /// Whether a Peer Repeaters Request from `from` is answered.
    pub(crate) fn answers_peer_repeaters_request(&self, from: &PublicKey) -> bool {
        match &self.state.borrow().peer_repeaters_responder {
            PeerRepeatersResponder::Off => false,
            PeerRepeatersResponder::Anyone => true,
            PeerRepeatersResponder::Only(askers) => askers.contains(&from.0),
        }
    }

    /// Record what an identity heard directly off the air said, if it came
    /// from a repeater.
    ///
    /// The caller vouches that the frame came off its sender's own
    /// transmitter; `rssi_snr` is that reception's measurement, when the
    /// radio made one. An identity that arrived forwarded is not offered
    /// here—it says nothing about whether its owner is in range.
    pub(crate) fn observe_peer_identity(
        &self,
        from: PublicKey,
        identity: &crate::NodeIdentityPayload,
        update: crate::IdentityUpdate,
        rssi_snr: Option<(i16, umsh_hal::Snr)>,
        now_ms: u64,
    ) {
        self.state
            .borrow_mut()
            .peer_repeaters
            .observe_identity(&from, identity, update, rssi_snr, now_ms);
    }

    /// Note a frame heard directly off the node whose hint is `hint`, which
    /// keeps a listed repeater from giving way.
    pub(crate) fn note_peer_heard(
        &self,
        hint: NodeHint,
        rssi_snr: Option<(i16, umsh_hal::Snr)>,
        at_ms: u64,
    ) {
        self.state
            .borrow_mut()
            .peer_repeaters
            .note_heard(hint, rssi_snr, at_ms);
    }

    /// Note a forward the MAC heard, on whichever listed repeaters it is
    /// credited to.
    pub(crate) fn credit_peer_repeater_forwarding(
        &self,
        observation: &umsh_mac::TransmitterObservation,
    ) {
        self.state
            .borrow_mut()
            .peer_repeaters
            .credit_forwarding(observation);
    }

    /// The repeaters this node has heard directly: those introduced by their
    /// own identity advertisements, merged with those the radio has heard
    /// forwarding.
    pub async fn peer_repeaters(&self) -> Vec<peer_repeaters::MergedPeerRepeater> {
        let now_ms = self.mac.now_ms().await;
        let own_key = self.mac.identity_public_key(self.identity_id).await;
        let mut observations = Vec::new();
        self.mac
            .for_each_transmitter_observation(&mut |observation| observations.push(observation))
            .await;
        // The borrow ends before the merge so a handler holding the state
        // across an await cannot deadlock against it.
        let identities = {
            let mut state = self.state.borrow_mut();
            state.peer_repeaters.expire(now_ms);
            state.peer_repeaters.clone()
        };
        let mut peers = peer_repeaters::merge(identities, observations.iter(), now_ms);
        // A node is not its own neighbor. A copy of its own advertisement can
        // come back off the air, and delivery does not screen a broadcast's
        // source, so the identity table can hold this node too.
        if let Some(own_key) = own_key {
            peers.retain(|peer| !own_key.0.starts_with(&peer.hint));
        }
        peers
    }

    /// Ask for the identities of the nodes an aimed request reaches: an
    /// Identity Request (command 1) narrowed by `filter`, with a random
    /// NONCE for each answer to echo.
    ///
    /// It goes along `route`, the repeaters ahead of where it is aimed in
    /// send order, and an empty route keeps it to direct range. It never
    /// floods. A role- or capability-filtered request is answered by every
    /// node it reaches, and even a hint-filtered one is aimed at a place
    /// rather than the mesh: a route that cannot be expressed is a
    /// failure, not a license to broadcast.
    ///
    /// The answers arrive as `PayloadType::NodeIdentity` frames on the
    /// normal receive path.
    pub async fn request_identities(
        &self,
        filter: &IdentityFilter<'_>,
        route: &[RepeaterHint],
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let mut nonce_bytes = [0u8; 4];
        self.fill_random(&mut nonce_bytes).await;
        // Options are emitted in ascending key order: the nonce, the hint
        // filter, the role, the capabilities.
        let mut builder = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(u32::from_be_bytes(nonce_bytes))?;
        if let Some(hint) = filter.hint_prefix {
            builder = builder.filter_hint_prefix(hint)?;
        }
        if let Some(role) = filter.role {
            builder = builder.filter_role(role)?;
        }
        // A broadcast request must carry at least one filter option. An
        // unrestricted ask carries a zero-bit capability filter, which every
        // node satisfies; any other filter already narrows it, and padding
        // it would only cost bytes.
        let unfiltered = filter.hint_prefix.is_none() && filter.role.is_none();
        let capabilities = filter
            .capabilities
            .or(unfiltered.then(NodeCapabilities::empty));
        if let Some(capabilities) = capabilities {
            builder = builder.filter_caps(capabilities)?;
        }
        let options_block = builder.build();
        let command = crate::mac_command::MacCommand::IdentityRequest {
            options: &options_block,
        };
        let mut frame = [0u8; 128];
        frame[0] = umsh_core::PayloadType::MacCommand as u8;
        let length = crate::mac_command::encode(&command, &mut frame[1..])? + 1;

        // Full source lets a stranger unicast back.
        let mut options = SendOptions::default().with_full_source();
        if !route.is_empty() {
            options = options
                .try_with_source_route(route)
                .map_err(|_| NodeError::RouteTooLong)?
                // The trace the request accumulates is the answering
                // strangers' only path home: a broadcast teaches the MAC no
                // route, and the reply carries no flood budget.
                .with_trace();
        }
        // Last, always: a source route back-fills a flood budget from its
        // length, and any FHOPS field at all makes the far end drop an
        // unhinted solicitation.
        let options = options.no_flood();
        self.send_all(&frame[..length], &options).await
    }

    /// Build and send one page of this node's peer-repeater list.
    ///
    /// Evaluated here rather than in the synchronous receive dispatch because
    /// the answer needs the MAC's observations, which only an async borrow
    /// reaches. `request_hops` is how many radio links the request crossed
    /// ([`ReceivedPacketRef::hop_count`](crate::ReceivedPacketRef::hop_count)),
    /// when it says.
    pub(crate) async fn answer_peer_repeaters_request(
        &self,
        to: PublicKey,
        group: Option<GroupKey>,
        request: &[u8],
        request_hops: Option<u8>,
    ) {
        if !self.answers_peer_repeaters_request(&to) {
            return;
        }
        let view = crate::mac_command::PeerRepeatersRequestView::new(request);
        // Read after the listing, which may expire entries and so move the
        // generation on.
        let peers = self.peer_repeaters().await;
        let generation = self.state.borrow().peer_repeaters.generation();

        // A cursor from a listing that has since changed names a place in a
        // list that no longer exists, so the enumeration restarts rather than
        // resuming into a different neighborhood.
        let start = match view.cursor() {
            Some([high, low, index]) if u16::from_be_bytes([*high, *low]) == generation => {
                usize::from(*index)
            }
            _ => 0,
        };
        let total = u8::try_from(peers.len()).unwrap_or(u8::MAX);

        let mut builder =
            crate::mac_command::PeerRepeatersResponseBuilder::new(PEER_REPEATERS_RESPONSE_BUDGET)
                .total(total)
                .reserve_cursor(PEER_REPEATERS_CURSOR_LEN);
        if let Some(nonce) = view.nonce() {
            builder = builder.nonce(nonce);
        }

        let mut next = start;
        for peer in peers.iter().skip(start) {
            let entry = crate::mac_command::PeerRepeaterEntry {
                hint: &peer.hint,
                name: peer.name.as_deref(),
                rssi_snr: match (peer.rssi_dbm, peer.snr) {
                    (Some(rssi), Some(snr)) => Some((rssi, snr)),
                    _ => None,
                },
                last_heard_min: peer.last_heard_min,
                location: peer.location,
                regions: peer.regions.as_flattened(),
            };
            // A single entry too large for a whole page would stall the
            // enumeration on it forever, so it is skipped rather than retried.
            match builder.try_push(&entry) {
                Ok(true) => next += 1,
                Ok(false) => break,
                Err(_) => next += 1,
            }
        }
        if next < peers.len() {
            let [high, low] = generation.to_be_bytes();
            builder = builder.cursor(&[high, low, u8::try_from(next).unwrap_or(u8::MAX)]);
        }
        let Ok(body) = builder.build() else {
            return;
        };

        // The payload-type byte, then the command—the framing every MAC
        // command travels in.
        let mut framed = [0u8; PEER_REPEATERS_RESPONSE_BUDGET + 8];
        framed[0] = umsh_core::PayloadType::MacCommand as u8;
        let Ok(len) = crate::mac_command::encode(
            &crate::mac_command::MacCommand::PeerRepeatersResponse { body: &body },
            &mut framed[1..],
        ) else {
            return;
        };
        let _ = self.mac.ensure_unproven_peer(&to).await;
        // Acknowledged, because the leg that fails is ours. The request
        // arriving proves only the way here; the page goes back along the
        // route this node holds to the requester, and without an ack a dead
        // route loses every page silently and is never repaired. With one,
        // the loss fails the route and earns the page a Route Retry.
        //
        // One at a time, though. An unanswered page holds a pending-ack slot
        // through its whole ladder and its Route Retry, the slots are few on
        // a repeater, and anyone can ask. While one is in flight the next
        // page goes unacknowledged, as a plain answer.
        let acknowledged = !self
            .state
            .borrow()
            .peer_repeaters_page
            .as_ref()
            .is_some_and(|ticket| !ticket.is_finished());
        // The acknowledged page may flood back as far as the request came,
        // and a hop more, so that its Route Retry reaches an asker farther
        // out than the usual budget. A learned route still narrows the first
        // attempt. Only that one page: the distance is read off fields any
        // sender can forge, and the one in flight is all a forger can widen.
        // A plain answer has no Route Retry to carry and keeps the usual
        // budget.
        let options = SendOptions::default().with_ack_requested(acknowledged);
        let options = match (acknowledged, options.flood_hops, request_hops) {
            (true, Some(usual), Some(hops)) if hops > usual => {
                options.with_flood_hops(hops.min(umsh_mac::MAX_FLOOD_HOPS))
            }
            _ => options,
        };
        let sent = self
            .send_response(&to, group, &framed[..len + 1], options)
            .await;
        if acknowledged && let Ok(receipt) = sent {
            let ticket = self.register_ack_send(self.identity_id, receipt, true);
            self.state.borrow_mut().peer_repeaters_page = Some(ticket);
        }
    }

    fn add_transmitted_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(&[u8]) + 'static,
    {
        self.state
            .borrow_mut()
            .transmitted_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    /// Subscribe to raw on-wire bytes of every frame successfully handed to the radio.
    pub fn on_transmitted<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(&[u8]) + 'static,
    {
        let handle = self.add_transmitted_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().transmitted_handlers.remove(handle))
    }

    fn add_ack_received_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, SendToken) + 'static,
    {
        self.state
            .borrow_mut()
            .ack_received_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_ack_received<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, SendToken) + 'static,
    {
        let handle = self.add_ack_received_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().ack_received_handlers.remove(handle))
    }

    fn add_ack_timeout_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, SendToken) + 'static,
    {
        self.state
            .borrow_mut()
            .ack_timeout_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_ack_timeout<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, SendToken) + 'static,
    {
        let handle = self.add_ack_timeout_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().ack_timeout_handlers.remove(handle))
    }

    fn add_pfs_established_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey) + 'static,
    {
        self.state
            .borrow_mut()
            .pfs_established_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_pfs_established<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey) + 'static,
    {
        let handle = self.add_pfs_established_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().pfs_established_handlers.remove(handle))
    }

    fn add_pfs_ended_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, PfsEndReason) + 'static,
    {
        self.state
            .borrow_mut()
            .pfs_ended_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    /// Subscribe to sessions with forward secrecy ending, for any peer: the
    /// handler gets the peer's long-term key and why it ended.
    pub fn on_pfs_ended<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, PfsEndReason) + 'static,
    {
        let handle = self.add_pfs_ended_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().pfs_ended_handlers.remove(handle))
    }

    fn add_pfs_failed_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, PfsFailure) + 'static,
    {
        self.state
            .borrow_mut()
            .pfs_failed_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    /// Subscribe to PFS negotiation failures for any peer. The handler is
    /// invoked with the peer's long-term key and a coarse [`PfsFailure`]
    /// reason whenever a local PFS step (accepting a request, completing a
    /// response, or tearing down) fails—so a stalled negotiation reports a
    /// reason instead of silently doing nothing.
    pub fn on_pfs_failed<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, PfsFailure) + 'static,
    {
        let handle = self.add_pfs_failed_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().pfs_failed_handlers.remove(handle))
    }

    /// Subscribe to changes in what [`Self::pfs_session_records`] returns:
    /// a session established, ended or replaced, or a retired one restored,
    /// closed or past its end. A node that keeps its records keeps them
    /// again on each.
    ///
    /// Like every callback, this runs inside the pump and must not await;
    /// note the change and take the records once the pump returns.
    #[cfg(feature = "software-crypto")]
    pub fn on_pfs_records_changed<F>(&self, handler: F) -> Subscription
    where
        F: FnMut() + 'static,
    {
        let handle = self
            .state
            .borrow_mut()
            .pfs_records_changed_handlers
            .insert(Rc::new(RefCell::new(handler)));
        let state = self.state.clone();
        Subscription::new(move || {
            state
                .borrow_mut()
                .pfs_records_changed_handlers
                .remove(handle)
        })
    }

    fn add_pong_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey, u64) + 'static,
    {
        self.state
            .borrow_mut()
            .pong_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_pong<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, u64) + 'static,
    {
        let handle = self.add_pong_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().pong_handlers.remove(handle))
    }

    pub fn on_pong_with_metadata<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey, &PongMetadata) + 'static,
    {
        let handle = self
            .state
            .borrow_mut()
            .pong_metadata_handlers
            .insert(Rc::new(RefCell::new(handler)));
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().pong_metadata_handlers.remove(handle))
    }

    fn add_ping_timeout_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(PublicKey) + 'static,
    {
        self.state
            .borrow_mut()
            .ping_timeout_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_ping_timeout<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(PublicKey) + 'static,
    {
        let handle = self.add_ping_timeout_handler(handler);
        let state = self.state.clone();
        Subscription::new(move || state.borrow_mut().ping_timeout_handlers.remove(handle))
    }

    /// Wait for the answer to `ping`.
    pub(crate) fn record_ping(&self, ping: PendingPing) {
        let mut state = self.state.borrow_mut();
        state
            .pending_pings
            .retain(|pending| pending.peer != ping.peer);
        state.pending_pings.push(ping);
    }

    /// Stop waiting on the ping to `peer`, returning the send that carries
    /// it for the caller to cancel. A newer ping asks the same question
    /// afresh, so nothing more is reported of the old one.
    pub(crate) fn take_ping(&self, peer: PublicKey) -> Option<SendToken> {
        let mut state = self.state.borrow_mut();
        let index = state
            .pending_pings
            .iter()
            .position(|ping| ping.peer == peer)?;
        Some(state.pending_pings.swap_remove(index).token)
    }

    /// Note that the ping `token` carries began to air at `began_ms`.
    pub(crate) fn note_ping_aired(&self, token: SendToken, began_ms: u64) {
        if let Some(ping) = self
            .state
            .borrow_mut()
            .pending_pings
            .iter_mut()
            .find(|ping| ping.token == token)
        {
            ping.aired_ms = began_ms;
            ping.first_aired_ms.get_or_insert(began_ms);
            ping.transmissions = ping.transmissions.saturating_add(1);
        }
    }

    /// Whether a ping to `peer` must name this node by its full key rather
    /// than its hint. A peer that does not hold our key cannot resolve the
    /// hint, so it drops the ping unanswered and the ping reads as a dead
    /// path. Only an acknowledgment proves the peer holds the key, and an
    /// unanswered ping since puts that proof in doubt.
    pub(crate) async fn ping_needs_full_source(&self, peer: &PublicKey) -> bool {
        if self.state.borrow().unanswered_pings.contains(peer) {
            return true;
        }
        !self.mac.is_acknowledged_peer(peer).await
    }

    /// Time out the ping `token` carries, which the MAC gave up on, so no
    /// answer is coming. Returns whether the send was a ping's.
    pub(crate) fn fail_ping(&self, token: SendToken) -> bool {
        let Some(ping) = self.take_ping_carried_by(token) else {
            return false;
        };
        {
            let mut state = self.state.borrow_mut();
            if !state.unanswered_pings.contains(&ping.peer) {
                state.unanswered_pings.push(ping.peer);
            }
        }
        self.dispatch_ping_timeout(ping.peer);
        true
    }

    /// Time out a ping to `peer` whose send the MAC is not tracking, so
    /// nothing would ever end it.
    pub(crate) fn fail_untracked_ping(&self, peer: PublicKey) {
        self.dispatch_ping_timeout(peer);
    }

    /// Stop waiting on the ping `token` carries, and return it.
    fn take_ping_carried_by(&self, token: SendToken) -> Option<PendingPing> {
        let mut state = self.state.borrow_mut();
        let index = state
            .pending_pings
            .iter()
            .position(|ping| ping.token == token)?;
        Some(state.pending_pings.swap_remove(index))
    }

    pub(crate) fn now_ms(&self) -> impl Future<Output = u64> {
        self.mac.now_ms()
    }

    /// The earliest deadline the host's timeout service has to meet for
    /// this node: a forward-secrecy request awaiting its answer, or a
    /// session's end. A ping has none; the MAC ends it.
    pub(crate) fn next_deadline_ms(&self) -> Option<u64> {
        #[cfg(feature = "software-crypto")]
        return self.state.borrow().pfs.next_deadline_ms();
        #[cfg(not(feature = "software-crypto"))]
        None
    }

    pub(crate) fn fill_random(&self, dest: &mut [u8]) -> impl Future<Output = ()> {
        self.mac.fill_random(dest)
    }

    /// Called when the send `token` names is acknowledged: if it carried a
    /// ping, that acknowledgment is the ping's answer, and the pong
    /// handlers fire. Returns whether it did.
    ///
    /// `answered_ms` is when the acknowledgment was heard, on a frame heard
    /// as `rx` that came back as `answer` says.
    pub(crate) fn resolve_ping(
        &self,
        token: SendToken,
        answered_ms: u64,
        rx: &RxMetadata,
        answer: PingAnswer<'_>,
    ) -> bool {
        let Some(ping) = self.take_ping_carried_by(token) else {
            return false;
        };
        let from = ping.peer;
        self.state
            .borrow_mut()
            .unanswered_pings
            .retain(|peer| *peer != from);
        let rtt_ms = answered_ms.saturating_sub(ping.aired_ms);
        let first_aired_ms = ping.first_aired_ms.unwrap_or(ping.aired_ms);
        let timing = PingTiming {
            round_trip_ms: rtt_ms,
            total_ms: answered_ms.saturating_sub(first_aired_ms),
            transmissions: Some(ping.transmissions),
        };
        let metadata = PongMetadata::answered(timing, rx, answer);
        self.each_handler(
            |state| Some(&state.find_peer_subscriptions(from)?.pong_handlers),
            |h| h(rtt_ms),
        );
        self.each_handler(|state| Some(&state.pong_handlers), |h| h(from, rtt_ms));
        self.each_handler(
            |state| Some(&state.pong_metadata_handlers),
            |h| h(from, &metadata),
        );
        true
    }

    fn dispatch_ping_timeout(&self, peer: PublicKey) {
        self.each_handler(
            |state| Some(&state.find_peer_subscriptions(peer)?.ping_timeout_handlers),
            |h| h(),
        );
        self.each_handler(|state| Some(&state.ping_timeout_handlers), |h| h(peer));
    }

    /// Ask `peer` for a session with forward secrecy lasting
    /// `duration_minutes`. The request names this node by hint, whatever
    /// `options` say: only a peer that holds this node as a contact grants
    /// one.
    #[cfg(feature = "software-crypto")]
    pub async fn request_pfs(
        &self,
        peer: &PublicKey,
        duration_minutes: u16,
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let receipt = pfs::request_session(
            &self.state,
            &self.mac,
            self.identity_id,
            peer,
            duration_minutes,
            options,
        )
        .await;
        self.dispatch_pfs_records_changed();
        Ok(self.register_ack_send(self.identity_id, receipt?, true))
    }

    /// End the session with forward secrecy held with `peer`, or the
    /// retired one kept for them, and tell them. A session held is retired
    /// until they acknowledge the End, which names this node by hint
    /// whatever `options` say.
    #[cfg(feature = "software-crypto")]
    pub async fn end_pfs(
        &self,
        peer: &PublicKey,
        options: &SendOptions,
    ) -> Result<(), NodeError<M>> {
        let ended = pfs::end_session(
            &self.state,
            &self.mac,
            self.identity_id,
            peer,
            true,
            options,
        )
        .await;
        self.dispatch_pfs_records_changed();
        ended.map(|_| ())
    }

    /// The record of every session with forward secrecy this node holds or
    /// has retired, for keeping in durable storage; see
    /// [`PfsSessionRecord`]. `now_unix` is the wall-clock time, in seconds
    /// since the Unix epoch, if known.
    ///
    /// Only active sessions are recorded: one still being negotiated has
    /// no address yet for the peer to send to.
    #[cfg(feature = "software-crypto")]
    pub async fn pfs_session_records(&self, now_unix: Option<u32>) -> Vec<PfsSessionRecord> {
        let now_ms = self.mac.now_ms().await;
        self.state.borrow().pfs.records(now_ms, now_unix)
    }

    /// Retire the sessions `records` describe, as kept by a previous run:
    /// their keys are gone, but traffic their peers go on sending under
    /// them is recognized, and answered with an End PFS Session from this
    /// node's long-term address. Once the peer acknowledges it, the session
    /// is over at both ends and [`Self::on_pfs_ended`] fires.
    ///
    /// Call this before the first pump, so no such traffic is missed.
    /// `now_unix` is the wall-clock time, in seconds since the Unix epoch,
    /// if known; without it, each session is held to everything that was
    /// left of it when its record was taken.
    #[cfg(feature = "software-crypto")]
    pub async fn restore_pfs_session_records(
        &self,
        records: &[PfsSessionRecord],
        now_unix: Option<u32>,
    ) {
        pfs::restore_records(&self.state, &self.mac, self.identity_id, records, now_unix).await;
        self.dispatch_pfs_records_changed();
    }

    /// Answer traffic to the retired `address` by asking its peer to end
    /// the session.
    #[cfg(feature = "software-crypto")]
    pub(crate) async fn close_retired_pfs(&self, address: &PublicKey, options: &SendOptions) {
        pfs::close_retired(&self.state, &self.mac, self.identity_id, address, options).await;
    }

    /// Settle the close of a retired session sent as `token`, if it was
    /// one.
    #[cfg(feature = "software-crypto")]
    pub(crate) fn settle_pfs_close(&self, token: SendToken, acked: bool) {
        self.state.borrow_mut().pfs.close_settled(token, acked);
    }

    /// Drop the retired sessions that are over, and return the peers of
    /// those that ended by the peer acknowledging their close.
    #[cfg(feature = "software-crypto")]
    pub(crate) async fn settle_retired_pfs(&self) -> Vec<PublicKey> {
        let now_ms = self.mac.now_ms().await;
        pfs::settle_retired(&self.state, &self.mac, now_ms).await
    }

    /// Tell the records-changed subscribers, if the records changed.
    #[cfg(feature = "software-crypto")]
    pub(crate) fn dispatch_pfs_records_changed(&self) {
        if self.state.borrow_mut().pfs.take_records_changed() {
            self.each_handler(
                |state| Some(&state.pfs_records_changed_handlers),
                |handler| handler(),
            );
        }
    }

    /// Sends `payload` to `to` under the session with forward secrecy held
    /// with them, or, without `forward_secret`, under the long-term keys
    /// alone even while one is held. Fails with
    /// [`NodeError::PfsSessionMissing`] when a session is wanted and none
    /// is held: it never goes without one.
    ///
    /// A send under a session names its source by hint, whatever `options`
    /// say: both ends already hold the session's keys.
    #[cfg(feature = "software-crypto")]
    pub async fn send_with_secrecy(
        &self,
        to: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
        forward_secret: bool,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let route = if forward_secret {
            let now_ms = self.mac.now_ms().await;
            let route = self.state.borrow().pfs.active_route(to, now_ms);
            Some(route.ok_or(NodeError::PfsSessionMissing)?)
        } else {
            None
        };
        self.send_via(route, to, payload, options).await
    }

    /// Sends `payload` to `to` from the session identity `route` names, to
    /// the peer's ephemeral key, with a [`pfs::PFS_MIC_SIZE`] MIC and its
    /// source named by hint; or without one from this node's own, as
    /// `options` ask.
    #[cfg(feature = "software-crypto")]
    async fn send_via(
        &self,
        route: Option<(LocalIdentityId, PublicKey)>,
        to: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let (identity, receipt) = match route {
            Some((local_id, peer_ephemeral)) => {
                // Both ends of an active session hold each other's
                // ephemeral keys, so a full source would buy nothing.
                let options = SendOptions {
                    mic_size: pfs::PFS_MIC_SIZE,
                    full_source: false,
                    ..options.clone()
                };
                (
                    local_id,
                    self.mac
                        .send_unicast(local_id, &peer_ephemeral, payload, &options)
                        .await?,
                )
            }
            None => (
                self.identity_id,
                self.mac
                    .send_unicast(self.identity_id, to, payload, options)
                    .await?,
            ),
        };
        Ok(self.register_ack_send(identity, receipt, options.ack_requested))
    }

    /// Where things stand with forward secrecy and `peer`, as this node
    /// knows it: the session held or being negotiated, and any retired one.
    #[cfg(feature = "software-crypto")]
    pub async fn pfs_view(&self, peer: &PublicKey) -> PfsView {
        let now_ms = self.mac.now_ms().await;
        self.state.borrow().pfs.view(peer, now_ms)
    }

    /// [`Self::pfs_view`] for every peer with a session held, being
    /// negotiated or retired.
    #[cfg(feature = "software-crypto")]
    pub async fn pfs_views(&self) -> alloc::vec::Vec<(PublicKey, PfsView)> {
        let now_ms = self.mac.now_ms().await;
        self.state.borrow().pfs.views(now_ms)
    }

    #[cfg(feature = "software-crypto")]
    pub async fn pfs_status(&self, peer: &PublicKey) -> Result<PfsStatus, NodeError<M>> {
        let now_ms = self.mac.now_ms().await;
        let state = self.state.borrow();
        if let Some(session) = state.pfs.status_of(peer) {
            return Ok(match session.state {
                PfsState::Requested | PfsState::Answered => PfsStatus::Requested,
                PfsState::Active => PfsStatus::Active {
                    local_ephemeral_id: session.local_ephemeral_id,
                    peer_ephemeral: session.peer_ephemeral,
                    expires_ms: session.expires_ms,
                },
            });
        }
        if state.pfs.active_route(peer, now_ms).is_some() {
            // Defensive fallback for any future session bookkeeping changes.
            return Ok(PfsStatus::Requested);
        }
        Ok(PfsStatus::Inactive)
    }

    /// The local ephemeral keys of every active session with forward
    /// secrecy: the addresses besides this node's own that unicast to it
    /// names while those sessions last.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_local_keys(&self) -> Vec<PublicKey> {
        self.state
            .borrow()
            .pfs
            .sessions()
            .iter()
            .filter(|session| session.state.has_keys())
            .map(|session| session.local_ephemeral)
            .collect()
    }

    /// How many session requests and responses this node refused for naming
    /// an ephemeral key it already knows: one of its own, a registered
    /// peer's, or another session's.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_refused_ephemeral_keys(&self) -> u32 {
        self.state.borrow().pfs.refused_ephemeral_keys()
    }

    /// How many session requests this node refused for coming from a peer
    /// that is not a contact.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_refused_requesters(&self) -> u32 {
        self.state.borrow().pfs.refused_requesters()
    }

    /// How many session requests this node refused for coming too soon
    /// after the same peer's last.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_rate_limited_requests(&self) -> u32 {
        self.state.borrow().pfs.rate_limited_requests()
    }

    /// How many session requests this node refused because they crossed
    /// its own request to the same peer, and its own won.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_crossed_requests(&self) -> u32 {
        self.state.borrow().pfs.crossed_requests()
    }

    /// How many session responses this node no longer wanted, and answered
    /// with an End.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_unwanted_responses(&self) -> u32 {
        self.state.borrow().pfs.unwanted_responses()
    }

    /// How many Ends this node ignored because the session held with their
    /// sender began after them, or still waits for its response.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_stale_ends(&self) -> u32 {
        self.state.borrow().pfs.stale_ends()
    }

    /// How many sessions this node ended because sends under them went
    /// undelivered.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_undelivered_sessions(&self) -> u32 {
        self.state.borrow().pfs.undelivered_sessions()
    }

    /// Hold at most `sessions` sessions with forward secrecy at once,
    /// [`DEFAULT_MAX_PFS_SESSIONS`](crate::DEFAULT_MAX_PFS_SESSIONS)
    /// unless set. Each takes an identity slot in the MAC, so the MAC
    /// needs room for this many beside the node's own identity and any
    /// Meet session. Sessions already held are kept.
    #[cfg(feature = "software-crypto")]
    pub fn set_max_pfs_sessions(&self, sessions: usize) {
        self.state.borrow_mut().pfs.set_max_sessions(sessions);
    }

    /// How many retired sessions this node gave up early for want of
    /// room.
    #[cfg(feature = "software-crypto")]
    pub fn pfs_evicted_retired(&self) -> u32 {
        self.state.borrow().pfs.evicted_retired()
    }

    /// Join a group. Registers the group key in the MAC if this is
    /// the first node to join it. Returns the bound group handle.
    #[cfg(feature = "software-crypto")]
    pub async fn join(&self, group: &Group) -> Result<BoundGroup<M>, NodeError<M>> {
        // Check if already joined.
        {
            let membership = self.membership.borrow_mut();
            if let Some(entry) = membership.groups.iter().find(|e| e.group == *group)
                && entry.active
            {
                return Ok(BoundGroup {
                    node: self.clone(),
                    group: entry.group.clone(),
                    join_generation: entry.generation,
                });
            }
        }

        // Either new or re-joining after a leave. Both register with the MAC:
        // `leave` unregisters the key, so a dormant entry has no MAC state to
        // reuse.
        self.mac.add_private_group(*group.key()).await?;
        let mut membership = self.membership.borrow_mut();

        if let Some(entry) = membership.groups.iter_mut().find(|e| e.group == *group) {
            entry.active = true;
            entry.generation = entry.generation.wrapping_add(1);
            return Ok(BoundGroup {
                node: self.clone(),
                group: entry.group.clone(),
                join_generation: entry.generation,
            });
        }

        let generation = 0;
        membership.groups.push(GroupMembershipEntry {
            group: group.clone(),
            generation,
            active: true,
        });

        Ok(BoundGroup {
            node: self.clone(),
            group: group.clone(),
            join_generation: generation,
        })
    }

    /// Leave a group. Marks the membership entry inactive, bumps that
    /// entry's generation counter, and unregisters the group key from the
    /// MAC so inbound traffic on it is no longer decrypted.
    #[cfg(feature = "software-crypto")]
    pub async fn leave(&self, group: &Group) -> Result<(), NodeError<M>> {
        {
            let mut membership = self.membership.borrow_mut();
            let Some(entry) = membership
                .groups
                .iter_mut()
                .find(|e| e.group == *group && e.active)
            else {
                return Ok(());
            };
            entry.active = false;
            entry.generation = entry.generation.wrapping_add(1);
        }
        self.mac.remove_group(group.key()).await;
        Ok(())
    }

    /// Get a handle to an already-joined group.
    #[cfg(feature = "software-crypto")]
    pub fn bound_group(&self, group: &Group) -> Option<BoundGroup<M>> {
        let membership = self.membership.borrow();
        membership
            .groups
            .iter()
            .find(|e| e.group == *group && e.active)
            .map(|entry| BoundGroup {
                node: self.clone(),
                group: entry.group.clone(),
                join_generation: entry.generation,
            })
    }

    /// List all joined groups.
    #[cfg(feature = "software-crypto")]
    pub fn bound_groups(&self) -> Vec<BoundGroup<M>> {
        let membership = self.membership.borrow();
        membership
            .groups
            .iter()
            .filter(|e| e.active)
            .map(|entry| BoundGroup {
                node: self.clone(),
                group: entry.group.clone(),
                join_generation: entry.generation,
            })
            .collect()
    }

    /// Register an ACK-tracked send with the dispatcher and return a progress ticket.
    ///
    /// A unicast that asked for no acknowledgment has a receipt only when
    /// its transmission is tracked; its ticket then finishes on the air,
    /// like a broadcast's.
    fn register_ack_send(
        &self,
        send_identity_id: LocalIdentityId,
        receipt: Option<umsh_mac::SendReceipt>,
        ack_requested: bool,
    ) -> SendProgressTicket {
        match receipt {
            Some(receipt) => {
                let token = SendToken::new(send_identity_id, receipt);
                let state = self
                    .dispatcher
                    .borrow_mut()
                    .register_ticket(token, !ack_requested);
                SendProgressTicket::new(token, state)
            }
            // Unicast/group-unicast without ACK requested—no tracking.
            None => SendProgressTicket::fire_and_forget(),
        }
    }

    /// Register a non-ACK send (broadcast/multicast) with the dispatcher.
    ///
    /// The ticket starts unfinished. The dispatcher marks it transmitted and
    /// finished when the MAC fires the `Transmitted` event with this receipt.
    fn register_non_ack_send(
        &self,
        send_identity_id: LocalIdentityId,
        receipt: umsh_mac::SendReceipt,
    ) -> SendProgressTicket {
        let token = SendToken::new(send_identity_id, receipt);
        let state = self.dispatcher.borrow_mut().register_ticket(token, true);
        SendProgressTicket::new(token, state)
    }

    pub(crate) fn state(&self) -> &Rc<RefCell<LocalNodeState>> {
        &self.state
    }

    #[cfg(feature = "software-crypto")]
    pub(crate) fn owns_ephemeral_identity(&self, identity_id: LocalIdentityId) -> bool {
        let state = self.state.borrow();
        state
            .pfs
            .sessions()
            .iter()
            .any(|session| session.local_ephemeral_id == identity_id)
            || state
                .meet
                .as_ref()
                .is_some_and(|slot| slot.id == identity_id)
    }

    /// The session identity of the contact exchange in progress, if any.
    #[cfg(feature = "software-crypto")]
    pub fn meet_identity(&self) -> Option<LocalIdentityId> {
        self.state.borrow().meet.as_ref().map(|slot| slot.id)
    }

    /// Open a contact-exchange session (app-meet.md) under a freshly drawn
    /// key, closing any earlier one. Every attempt opens its own: a session
    /// key is never reused. The session sends, and acks, at
    /// [`TX_POWER_DBM`](crate::meet::TX_POWER_DBM).
    ///
    /// Returns the session's public key and a seed for
    /// [`Meet::start`](crate::meet::Meet::start).
    #[cfg(feature = "software-crypto")]
    pub async fn open_meet(&self) -> Result<(PublicKey, [u8; 32]), NodeError<M>> {
        use umsh_crypto::NodeIdentity;
        use zeroize::Zeroize;

        self.close_meet().await;
        let mut secret = [0u8; 32];
        self.mac.fill_random(&mut secret).await;
        let identity = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&secret);
        let key = *identity.public_key();
        let registered = self
            .mac
            .register_meet_identity(self.identity_id, identity)
            .await;
        // A closed session still finishing its last frames never keeps a
        // new one from opening: with no room, it is erased at once.
        let registered = match registered {
            Err(crate::mac::MacBackendError::Capacity(_))
                if LocalNodeState::give_way_from_retiring_meets(&self.state, &self.mac).await =>
            {
                let identity = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&secret);
                self.mac
                    .register_meet_identity(self.identity_id, identity)
                    .await
            }
            registered => registered,
        };
        secret.zeroize();
        let id = registered?;
        self.mac
            .set_tx_power_dbm(id, Some(crate::meet::TX_POWER_DBM))
            .await;
        let mut seed = [0u8; 32];
        self.mac.fill_random(&mut seed).await;
        self.state.borrow_mut().meet = Some(MeetSlot {
            id,
            peers: Vec::new(),
        });
        Ok((key, seed))
    }

    /// Close the contact-exchange session: nothing more is heard or sent
    /// under it. Its key and the peers it reached go away once no frame
    /// sent under it awaits an acknowledgment (UEP-0022). Until then a
    /// frame still queued goes out at the session's power, an
    /// acknowledgment of it is still matched, and what reaches the key is
    /// acked and nothing else.
    #[cfg(feature = "software-crypto")]
    pub async fn close_meet(&self) {
        let Some(slot) = self.state.borrow_mut().meet.take() else {
            return;
        };
        if self.mac.has_frames_in_flight(slot.id).await {
            self.state.borrow_mut().retiring_meets.push(slot);
        } else {
            LocalNodeState::erase_meet_slot(&self.state, &self.mac, slot).await;
        }
    }

    /// Erase each closed contact-exchange session whose frames have all
    /// been acknowledged or given up on.
    #[cfg(feature = "software-crypto")]
    pub(crate) async fn settle_retiring_meets(&self) {
        let mut index = 0;
        loop {
            let Some(id) = self
                .state
                .borrow()
                .retiring_meets
                .get(index)
                .map(|slot| slot.id)
            else {
                return;
            };
            if self.mac.has_frames_in_flight(id).await {
                index += 1;
                continue;
            }
            // The list may have changed during the wait.
            let slot = {
                let mut state = self.state.borrow_mut();
                let position = state.retiring_meets.iter().position(|slot| slot.id == id);
                position.map(|position| state.retiring_meets.remove(position))
            };
            if let Some(slot) = slot {
                LocalNodeState::erase_meet_slot(&self.state, &self.mac, slot).await;
            }
        }
    }

    /// Hold a peer slot for `peer` until the contact exchange under `id`
    /// closes. A session key is a stranger to the MAC until something
    /// registers it, and room for it is made as for a reply to a stranger.
    #[cfg(feature = "software-crypto")]
    async fn hold_meet_peer(
        &self,
        id: LocalIdentityId,
        peer: &PublicKey,
    ) -> Result<(), NodeError<M>> {
        if !self.mac.ensure_transient_peer(peer).await
            || self
                .mac
                .hold_peer(*peer, PeerHolder::Session)
                .await
                .is_err()
        {
            return Err(NodeError::PeerMissing);
        }
        // The exchange may have closed, or another send reached `peer`,
        // while the slot was being taken.
        let kept = match self.state.borrow_mut().meet.as_mut() {
            Some(slot) if slot.id == id && !slot.peers.contains(peer) => {
                slot.peers.push(*peer);
                true
            }
            _ => false,
        };
        if !kept {
            let _ = self.mac.release_peer(peer, PeerHolder::Session).await;
        }
        Ok(())
    }

    /// Send one Meet frame from the session identity: ack-requested and not
    /// flooded to `to`, or as a broadcast with the full source when `to` is
    /// `None`.
    ///
    /// `last` marks the session's last frame to `to`, such as an End
    /// refusing a Request. A destination the session has not reached yet is
    /// then registered only transiently, with no slot held for the
    /// session's life, so answering many keys never pins the peer table.
    #[cfg(feature = "software-crypto")]
    pub async fn send_meet(
        &self,
        to: Option<&PublicKey>,
        frame: &[u8],
        last: bool,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let id = self.meet_identity().ok_or(NodeError::MeetClosed)?;
        let options = SendOptions::default().no_flood().with_full_source();
        let Some(peer) = to else {
            let receipt = self.mac.send_broadcast(id, frame, &options).await?;
            return Ok(self.register_non_ack_send(id, receipt));
        };
        let reached = self
            .state
            .borrow()
            .meet
            .as_ref()
            .is_some_and(|slot| slot.peers.contains(peer));
        if !reached {
            if last {
                if !self.mac.ensure_transient_peer(peer).await {
                    return Err(NodeError::PeerMissing);
                }
            } else {
                self.hold_meet_peer(id, peer).await?;
            }
        }
        let receipt = self
            .mac
            .send_unicast(id, peer, frame, &options.with_ack_requested(true))
            .await?;
        Ok(self.register_ack_send(id, receipt, true))
    }

    #[cfg(feature = "software-crypto")]
    pub(crate) async fn handle_pfs_command(
        &self,
        from: &PublicKey,
        carriage: pfs::Carriage,
        command: &OwnedMacCommand,
        options: &SendOptions,
    ) -> Result<Option<PfsLifecycle>, NodeError<M>> {
        // Whatever is sent from here answers the peer's command, so it is a
        // reply: acknowledging the End an unsolicited response earns must
        // not raise a stranger's standing.
        let options = &options.clone().as_reply();
        match *command {
            OwnedMacCommand::PfsSessionRequest {
                ephemeral_key,
                duration_minutes,
            } => {
                let answered = pfs::accept_request(
                    &self.state,
                    &self.mac,
                    self.identity_id,
                    *from,
                    ephemeral_key,
                    duration_minutes,
                    carriage,
                    options,
                )
                .await?;
                Ok(answered.then_some(PfsLifecycle::Answered(*from)))
            }
            OwnedMacCommand::PfsSessionResponse {
                ephemeral_key,
                duration_minutes,
            } => {
                let established = pfs::accept_response(
                    &self.state,
                    &self.mac,
                    self.identity_id,
                    *from,
                    ephemeral_key,
                    duration_minutes,
                    carriage,
                    options,
                )
                .await?;
                Ok(established.then_some(PfsLifecycle::Established(*from)))
            }
            OwnedMacCommand::EndPfsSession => {
                // A repeat, an end that crossed this node's own, or one
                // older than the session held ends nothing.
                let ended = pfs::accept_end(&self.state, &self.mac, from, carriage).await;
                Ok(ended.map(|(peer, reason)| PfsLifecycle::Ended(peer, reason)))
            }
            _ => Ok(None),
        }
    }

    /// Note a frame from `from` heard under the local identity `identity`,
    /// and return the peer whose session it established, if it was the
    /// first under a session this node answered.
    #[cfg(feature = "software-crypto")]
    pub(crate) fn note_pfs_frame(
        &self,
        identity: LocalIdentityId,
        from: &PublicKey,
    ) -> Option<PublicKey> {
        self.state
            .borrow_mut()
            .pfs
            .note_session_frame(identity, from)
    }

    /// Note the acknowledgment of the send `token`. Returns the peer when
    /// it acknowledges this node's response to a session request: the
    /// peer holds the session, which is then established.
    #[cfg(feature = "software-crypto")]
    pub(crate) fn note_pfs_response_acked(&self, token: SendToken) -> Option<PublicKey> {
        self.state.borrow_mut().pfs.note_response_acked(token)
    }

    /// Note whether an acknowledged send from `identity` was delivered, and
    /// return the local key of a session whose sends have now gone
    /// undelivered too often, for [`end_undelivered_pfs`](Self::end_undelivered_pfs).
    #[cfg(feature = "software-crypto")]
    pub(crate) fn note_pfs_delivery(
        &self,
        identity: LocalIdentityId,
        delivered: bool,
    ) -> Option<PublicKey> {
        let mut state = self.state.borrow_mut();
        if delivered {
            state.pfs.note_session_delivered(identity);
            return None;
        }
        state.pfs.note_session_undelivered(identity)
    }

    /// End the session under `local_ephemeral` if its sends are still
    /// going undelivered, tell the peer, and return the peer.
    #[cfg(feature = "software-crypto")]
    pub(crate) async fn end_undelivered_pfs(
        &self,
        local_ephemeral: &PublicKey,
        options: &SendOptions,
    ) -> Option<PublicKey> {
        pfs::end_undelivered(
            &self.state,
            &self.mac,
            self.identity_id,
            local_ephemeral,
            options,
        )
        .await
    }

    /// Hands `packet` to the receive handlers, naming as its sender the peer
    /// whose session key with forward secrecy sent it, so that what a peer
    /// says under a session reaches every handler as theirs.
    pub(crate) fn dispatch_received_packet(&self, packet: &ReceivedPacketRef<'_>) -> bool {
        let peer = packet
            .from_key()
            .map(|key| (key, canonical_peer(&self.state.borrow(), key)));
        let attributed = match peer {
            Some((key, peer)) if peer != key => Some(packet.attributed_to(peer)),
            _ => None,
        };
        let packet = attributed.as_ref().unwrap_or(packet);

        if let Some((_, peer)) = peer
            && self.any_handler(
                |state| Some(&state.find_peer_subscriptions(peer)?.receive_handlers),
                |handler| handler(packet),
            )
        {
            return true;
        }

        self.any_handler(
            |state| Some(&state.receive_handlers),
            |handler| handler(packet),
        )
    }

    pub(crate) fn dispatch_node_discovered(&self, key: PublicKey, name: Option<&str>) {
        self.each_handler(
            |state| Some(&state.node_discovered_handlers),
            |handler| handler(key, name),
        );
    }

    pub(crate) fn dispatch_beacon(&self, from_hint: NodeHint, from_key: Option<PublicKey>) {
        self.each_handler(
            |state| Some(&state.beacon_handlers),
            |handler| handler(from_hint, from_key),
        );
    }

    pub(crate) fn dispatch_mac_command(&self, from: PublicKey, command: &OwnedMacCommand) {
        self.each_handler(
            |state| Some(&state.mac_command_handlers),
            |handler| handler(from, command),
        );
    }

    pub(crate) fn dispatch_transmitted(&self, wire_bytes: &[u8]) {
        self.each_handler(
            |state| Some(&state.transmitted_handlers),
            |handler| handler(wire_bytes),
        );
    }

    pub(crate) fn dispatch_ack_received(&self, peer: PublicKey, token: SendToken) {
        let peer = canonical_peer(&self.state.borrow(), peer);
        self.each_handler(
            |state| Some(&state.find_peer_subscriptions(peer)?.ack_received_handlers),
            |handler| handler(token),
        );
        self.each_handler(
            |state| Some(&state.ack_received_handlers),
            |handler| handler(peer, token),
        );
    }

    pub(crate) fn dispatch_ack_timeout(&self, peer: PublicKey, token: SendToken) {
        let peer = canonical_peer(&self.state.borrow(), peer);
        self.each_handler(
            |state| Some(&state.find_peer_subscriptions(peer)?.ack_timeout_handlers),
            |handler| handler(token),
        );
        self.each_handler(
            |state| Some(&state.ack_timeout_handlers),
            |handler| handler(peer, token),
        );
    }

    #[cfg(feature = "software-crypto")]
    pub(crate) fn dispatch_pfs_established(&self, peer: PublicKey) {
        let peer = canonical_peer(&self.state.borrow(), peer);
        self.each_handler(
            |state| {
                Some(
                    &state
                        .find_peer_subscriptions(peer)?
                        .pfs_established_handlers,
                )
            },
            |handler| handler(),
        );
        self.each_handler(
            |state| Some(&state.pfs_established_handlers),
            |handler| handler(peer),
        );
    }

    #[cfg(feature = "software-crypto")]
    pub(crate) fn dispatch_pfs_ended(&self, peer: PublicKey, reason: PfsEndReason) {
        let peer = canonical_peer(&self.state.borrow(), peer);
        self.each_handler(
            |state| Some(&state.find_peer_subscriptions(peer)?.pfs_ended_handlers),
            |handler| handler(),
        );
        self.each_handler(
            |state| Some(&state.pfs_ended_handlers),
            |handler| handler(peer, reason),
        );
    }

    #[cfg(feature = "software-crypto")]
    pub(crate) fn dispatch_pfs_failed(&self, peer: PublicKey, reason: PfsFailure) {
        let peer = canonical_peer(&self.state.borrow(), peer);
        self.each_handler(
            |state| Some(&state.pfs_failed_handlers),
            |handler| handler(peer, reason),
        );
    }

    /// Calls the handlers `table` names until one returns true, with the
    /// node unborrowed while each runs.
    ///
    /// The handlers are those registered when dispatch began: one added by
    /// an earlier handler waits for the next event, and one unsubscribed by
    /// an earlier handler is not called. A handler already running further
    /// up this stack is passed over rather than entered twice.
    fn any_handler<F: ?Sized>(
        &self,
        table: impl Fn(&LocalNodeState) -> Option<&Handlers<F>>,
        mut call: impl FnMut(&mut F) -> bool,
    ) -> bool {
        let Some(handlers) = table(&self.state.borrow()).and_then(HandlerTable::snapshot) else {
            return false;
        };
        for (index, slot) in handlers.iter().enumerate() {
            let Some(handler) = slot else { continue };
            if !table(&self.state.borrow()).is_some_and(|table| table.holds(index, handler)) {
                continue;
            }
            let Ok(mut handler) = handler.try_borrow_mut() else {
                continue;
            };
            if call(&mut handler) {
                return true;
            }
        }
        false
    }

    /// Calls every handler `table` names, as [`any_handler`](Self::any_handler) does.
    fn each_handler<F: ?Sized>(
        &self,
        table: impl Fn(&LocalNodeState) -> Option<&Handlers<F>>,
        mut call: impl FnMut(&mut F),
    ) {
        self.any_handler(table, |handler| {
            call(handler);
            false
        });
    }

    #[cfg(feature = "software-crypto")]
    pub(crate) async fn expire_pfs_sessions(&self) -> Result<Vec<PublicKey>, NodeError<M>> {
        let now_ms = self.mac.now_ms().await;
        pfs::expire_sessions(&self.state, &self.mac, now_ms).await
    }

    /// Drop any sent PFS requests that were not answered before their deadline,
    /// returning the peers so the caller can report a [`PfsFailure::Timeout`].
    #[cfg(feature = "software-crypto")]
    pub(crate) fn expire_pfs_requests(&self, now_ms: u64) -> Vec<PublicKey> {
        self.state.borrow_mut().pfs.expire_requests(now_ms)
    }
}

#[cfg_attr(not(feature = "software-crypto"), allow(unused_variables))]
fn canonical_peer(state: &LocalNodeState, peer: PublicKey) -> PublicKey {
    #[cfg(feature = "software-crypto")]
    {
        if let Some(session) = state
            .pfs
            .sessions()
            .iter()
            .find(|session| session.state.has_keys() && session.peer_ephemeral == peer)
        {
            return session.peer_long_term;
        }
    }
    peer
}

impl<M: MacBackend> crate::transport::sealed::Sealed for LocalNode<M> {}

impl<M: MacBackend> crate::transport::NodeAccess for LocalNode<M> {
    type Backend = M;

    fn local_node(&self) -> &LocalNode<M> {
        self
    }
}

impl<M: MacBackend> Transport for LocalNode<M> {
    type Error = NodeError<M>;

    async fn send(
        &self,
        to: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, Self::Error> {
        // Under the session with forward secrecy held with them, if one is.
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.mac.now_ms().await;
            let route = self.state.borrow().pfs.active_route(to, now_ms);
            self.send_via(route, to, payload, options).await
        }
        #[cfg(not(feature = "software-crypto"))]
        {
            let receipt = self
                .mac
                .send_unicast(self.identity_id, to, payload, options)
                .await?;
            Ok(self.register_ack_send(self.identity_id, receipt, options.ack_requested))
        }
    }

    async fn send_all(
        &self,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, Self::Error> {
        let receipt = self
            .mac
            .send_broadcast(self.identity_id, payload, options)
            .await?;
        Ok(self.register_non_ack_send(self.identity_id, receipt))
    }
}

/// A group bound to a specific `LocalNode`. Implements `Transport`.
///
/// Holds a snapshot of the per-group membership generation at creation
/// time. If the node leaves this group, operations return
/// `NodeError::GroupLeft`.
#[cfg(feature = "software-crypto")]
#[derive(Clone)]
pub struct BoundGroup<M: MacBackend> {
    node: LocalNode<M>,
    group: Group,
    join_generation: u64,
}

#[cfg(feature = "software-crypto")]
impl<M: MacBackend> BoundGroup<M> {
    /// The underlying group descriptor.
    pub fn group(&self) -> &Group {
        &self.group
    }

    /// True if the node is still a member of this group.
    pub fn is_active(&self) -> bool {
        let membership = self.node.membership.borrow();
        membership
            .groups
            .iter()
            .any(|e| e.group == self.group && e.active && e.generation == self.join_generation)
    }

    /// Create a peer connection through this group.
    pub fn peer(&self, key: PublicKey) -> PeerConnection<Self> {
        PeerConnection::new(self.clone(), key)
    }

    /// Check membership is still valid.
    fn check_active(&self) -> Result<(), NodeError<M>> {
        if self.is_active() {
            Ok(())
        } else {
            Err(NodeError::GroupLeft)
        }
    }

    /// Return the owning local node for this bound group.
    pub fn node(&self) -> &LocalNode<M> {
        &self.node
    }
}

#[cfg(feature = "software-crypto")]
impl<M: MacBackend> BoundGroup<M> {
    /// Ask the group for the identity of the member whose hint is
    /// `hint`: an Identity Request (command 1) filtered by the hint, as one
    /// multicast, with a random NONCE for the member to echo.
    ///
    /// The request always names this node by its full key, whatever
    /// `options` say: a member that has never stored it could not seal its
    /// answer.
    ///
    /// The response arrives asynchronously as a `PayloadType::NodeIdentity`
    /// frame on the normal receive path, not as the return value here.
    pub async fn request_identity(
        &self,
        hint: &NodeHint,
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let mut nonce_bytes = [0u8; 4];
        self.node.fill_random(&mut nonce_bytes).await;
        let opts_block = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(u32::from_be_bytes(nonce_bytes))?
            .filter_hint(hint)?
            .build();
        let cmd = crate::mac_command::MacCommand::IdentityRequest {
            options: &opts_block,
        };
        let mut buf = [0u8; 128];
        buf[0] = umsh_core::PayloadType::MacCommand as u8;
        let n = crate::mac_command::encode(&cmd, &mut buf[1..])? + 1;
        self.send_all(&buf[..n], &options.clone().with_full_source())
            .await
    }
}

#[cfg(feature = "software-crypto")]
impl<M: MacBackend> crate::transport::sealed::Sealed for BoundGroup<M> {}

#[cfg(feature = "software-crypto")]
impl<M: MacBackend> crate::transport::NodeAccess for BoundGroup<M> {
    type Backend = M;

    fn local_node(&self) -> &LocalNode<M> {
        &self.node
    }
}

#[cfg(feature = "software-crypto")]
impl<M: MacBackend> Transport for BoundGroup<M> {
    type Error = NodeError<M>;

    async fn send(
        &self,
        to: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, Self::Error> {
        self.check_active()?;
        let receipt = self
            .node
            .mac
            .send_group_unicast(
                self.node.identity_id,
                to,
                self.group.key(),
                payload,
                options,
            )
            .await?;
        Ok(self
            .node
            .register_ack_send(self.node.identity_id, receipt, options.ack_requested))
    }

    async fn send_all(
        &self,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, Self::Error> {
        self.check_active()?;
        let receipt = self
            .node
            .mac
            .send_multicast(self.node.identity_id, self.group.key(), payload, options)
            .await?;
        Ok(self
            .node
            .register_non_ack_send(self.node.identity_id, receipt))
    }
}
