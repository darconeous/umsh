//! Engine transmissions to `LocalNode` sends, and their delivery back to the
//! engine.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use umsh_core::{GroupKey, PacketType, PayloadType, PublicKey, ShortGroupId};
use umsh_mac::{ECHO_WATCH_MS, SendDestination, SendOptions, SendReceipt, TxAbandonReason};
#[cfg(feature = "software-crypto")]
use umsh_node::{BoundGroup, Transport};
use umsh_node::{LocalNode, MacBackend, NodeError, SendProgressTicket};

use crate::ConversationKey;
use crate::chat::{ChatFacade, GroupRegistry, Outbound, Repeats, TransmitUpdate};
use crate::engine::sequence::MessageHandle;
use crate::engine::{Destination, MAX_FRAME, Transmission, destination_for};
use crate::node_adapter::WellKnownGroups;
use crate::validate::TextProfile;

/// The flood-hop ceiling the protocol fixes for `public` and `EMERGENCY`.
pub const WELL_KNOWN_GROUP_MAX_FLOOD_HOPS: u8 = 10;

/// How long an in-flight transmission may go unresolved before it is called
/// out. Longer than any ordinary acknowledgment wait, so this fires on
/// trouble rather than on a slow link.
pub const TRANSMISSION_STALL_MS: u64 = 60_000;

/// How many times a frame goes again after the MAC gave up on it, unaired,
/// for a busy channel. The repeats of a message's own earlier fragments
/// can hold the channel longer than one frame's channel-access attempts
/// last. A frame refused by a duty-cycle limit does not go again: that
/// budget recovers over the hour, not the seconds a retry would wait.
pub const UNAIRED_RETRIES: u8 = 3;

/// What a send needs to know beyond the frame itself.
#[derive(Clone, Copy)]
pub struct TransmitPolicy {
    /// Ceiling on how far a send travels when nothing narrower applies. Zero
    /// sends no flood at all.
    pub default_flood_hops: u8,
    pub well_known: WellKnownGroups,
}

/// Spend `hops` on `options`: a budget for a flood, or no flood at all for
/// zero.
pub fn with_flood_reach(options: SendOptions, hops: u8) -> SendOptions {
    if hops == 0 {
        options.no_flood()
    } else {
        options.with_flood_hops(hops)
    }
}

/// How far traffic on a group may travel: the ceiling the user registered
/// for it, otherwise `default_hops`—and never past the ceiling the protocol
/// fixes for the well-known `public` and `EMERGENCY` groups.
pub fn group_reach(
    groups: &GroupRegistry,
    well_known: &WellKnownGroups,
    group: &ShortGroupId,
    default_hops: u8,
) -> u8 {
    let asked = groups.max_flood_hops(group).unwrap_or(default_hops);
    match groups.key(group) {
        Some(key) if well_known.contains(&key) => asked.min(WELL_KNOWN_GROUP_MAX_FLOOD_HOPS),
        _ => asked,
    }
}

/// Bind a held group, so it can be sent over.
///
/// Looked up per send rather than cached: leaving and rejoining a group
/// invalidates the binding, and the registry is the one place that knows.
#[cfg(feature = "software-crypto")]
pub fn bound_group<M: MacBackend>(
    node: &LocalNode<M>,
    groups: &GroupRegistry,
    group: &ShortGroupId,
) -> Option<BoundGroup<M>> {
    let key = groups.key(group)?;
    node.bound_group(&umsh_node::Group::private(key, ""))
}

/// A destination whose frames are to be measured for the text engine,
/// resolved against the groups as [`TransmitQueue::depart`] resolves a
/// frame's, so [`payload_budget`] needs only the node.
pub struct BudgetQuery {
    conversation: ConversationKey,
    route: Route,
}

impl BudgetQuery {
    /// The query for `conversation`'s frames, sent as to a peer that does
    /// not know us yet. `None` for a group no longer held.
    pub fn new(
        groups: &GroupRegistry,
        policy: &TransmitPolicy,
        conversation: ConversationKey,
    ) -> Option<Self> {
        let route = Route::to(groups, policy, destination_for(&conversation), false)?;
        Some(Self {
            conversation,
            route,
        })
    }

    pub fn conversation(&self) -> ConversationKey {
        self.conversation
    }

    /// The peer the frames go to, when they go to one alone.
    pub fn peer(&self) -> Option<PublicKey> {
        match self.route {
            Route::Peer { peer, .. } | Route::GroupPeer { peer, .. } => Some(peer),
            Route::Group { .. } => None,
        }
    }
}

/// What one frame to the query's conversation carries for the text engine,
/// as [`ChatFacade::compose_within`] and
/// [`ChatFacade::archive_result_within`] take it: the node's capacity for
/// the destination, less the payload-type byte.
///
/// A peer the node has not registered measures as a first contact, as the
/// send that registers it would go. Measuring registers nobody, so it costs
/// no peer slot. `None` only when the MAC no longer holds the node's own
/// identity.
pub async fn payload_budget<M: MacBackend>(
    node: &LocalNode<M>,
    query: &BudgetQuery,
) -> Option<usize> {
    let capacity = match &query.route {
        Route::Peer { peer, options } => {
            node.payload_capacity(SendDestination::Unicast(peer), options)
                .await
        }
        Route::Group { key, options } => {
            node.payload_capacity(SendDestination::Multicast(key), options)
                .await
        }
        Route::GroupPeer { key, peer, options } => {
            let destination = SendDestination::GroupUnicast { peer, group: key };
            node.payload_capacity(destination, options).await
        }
    };
    capacity
        .ok()
        .map(|capacity| capacity.saturating_sub(1).min(MAX_FRAME))
}

/// A transmission that has stayed in flight past [`TRANSMISSION_STALL_MS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stall {
    pub transmission_id: u32,
    pub waited_ms: u64,
    /// Window slots in use, of `window`.
    pub occupied: usize,
    pub window: usize,
    /// Transmissions waiting behind the window.
    pub pending: usize,
}

/// The chat transmit queue.
///
/// Frames go to the node through a bounded window, so a message larger than
/// the window waits here rather than in the MAC's own queue. A frame leaves
/// the window when nothing more can happen to it: acknowledged or failed, or
/// transmitted when no acknowledgment will follow.
///
/// A frame whose session with forward secrecy ended while it was in flight
/// goes again, once: at once when it was free to go without one, or once
/// a session is held again when it was bound to go under one. A frame bound
/// to a session that is not held waits for one rather than failing; the
/// owner of that binding releases or fails what waits (see
/// [`TransmitQueue::awaiting_secrecy`]). While it waits, the request for
/// that session stands in for it: its message reads as sent once the
/// request has gone, and the repeaters heard carrying the request are its
/// (see [`TransmitQueue::secrecy_asked`]).
///
/// A frame the MAC gave up on before it aired, for a busy channel, goes
/// again, up to [`UNAIRED_RETRIES`] times: nothing else sends again a
/// frame that never aired, and a multicast has no acknowledgment to
/// wait on.
///
/// A frame that fails having never gone out where its peer could read it
/// is reported [`TransmitUpdate::Undelivered`]; one that went and was not
/// acknowledged, [`TransmitUpdate::Failed`].
pub struct TransmitQueue {
    window: usize,
    pending: VecDeque<Queued>,
    in_flight: Vec<InFlight>,
    /// Sent frames that will never be acknowledged, still listened to for
    /// repeaters carrying them. They take no room in the window.
    watching: Vec<Watching>,
    /// Frames to peers that must go under a session with forward secrecy,
    /// waiting for one. They take no room in the window.
    awaiting_secrecy: Vec<Waiting>,
    /// The request for a session with forward secrecy last sent to each
    /// peer, until that session is held or will not be.
    setups: BTreeMap<[u8; 32], SendProgressTicket>,
    /// Peers that have acknowledged a frame since the last one failed:
    /// they know our key.
    pipeline_ready: BTreeSet<[u8; 32]>,
}

struct Queued {
    session_id: u64,
    transmission: Transmission,
    /// It already went again because its session ended under it.
    resent: bool,
    /// Times it went again because the MAC gave up on it before it ever
    /// aired (see [`UNAIRED_RETRIES`]).
    unaired_retries: u8,
}

impl Queued {
    /// The peer the frame goes to, when it goes to one alone.
    fn peer(&self) -> Option<PublicKey> {
        match self.transmission.destination {
            Destination::Peer(peer) => Some(peer),
            Destination::Group(_) | Destination::GroupPeer { .. } => None,
        }
    }
}

/// A frame waiting on a session with forward secrecy with its peer, and
/// what of that session's request has been reported for it.
struct Waiting {
    queued: Queued,
    /// The request was reported as the frame's sending.
    setup_sent: bool,
    /// The request's tally revision last reported.
    setup_repeats: u32,
}

impl Waiting {
    fn new(queued: Queued) -> Self {
        Self {
            queued,
            setup_sent: false,
            setup_repeats: 0,
        }
    }
}

struct InFlight {
    session_id: u64,
    transmission_id: u32,
    /// The frame, for going again if its session ends under it, and what
    /// it was held to: under a session with forward secrecy or never.
    queued: Queued,
    forward_secret: Option<bool>,
    /// The peer whose first-contact pipeline this send gates on. Group
    /// sends have no such peer: multicast is unaddressed and group unicast
    /// carries no acknowledgment to confirm with.
    gate_peer: Option<PublicKey>,
    ticket: SendProgressTicket,
    sent_reported: bool,
    /// No acknowledgment will ever arrive, so transmission is the terminal
    /// success state rather than a step toward one.
    non_ack: bool,
    /// When this entry entered the window, and whether it has already been
    /// reported as overdue. A frame that never resolves holds a slot; a full
    /// window of them stops chat entirely, which from the outside looks like
    /// messages hanging on "Sending" for no reason.
    queued_at_ms: u64,
    stall_reported: bool,
    /// Whether repeaters heard carrying this frame are worth reporting:
    /// it carries a message of ours, to a peer or a whole group.
    reports_repeats: bool,
    /// The message and fragment the frame carries, taken when it is sent:
    /// the engine lets go of a frame it expects no acknowledgment for.
    frame: Option<(MessageHandle, Option<u8>)>,
    /// The tally revision last reported.
    repeats_reported: u32,
}

struct Watching {
    session_id: u64,
    frame: (MessageHandle, Option<u8>),
    ticket: SendProgressTicket,
    repeats_reported: u32,
    until_ms: u64,
}

/// Report `ticket`'s repeaters for `frame` if they changed since
/// `reported`.
fn report_repeats<P, const SLOTS: usize, const PAGES: usize>(
    chat: &mut ChatFacade<P, SLOTS, PAGES>,
    session_id: u64,
    frame: (MessageHandle, Option<u8>),
    ticket: &SendProgressTicket,
    reported: &mut u32,
) where
    P: TextProfile + Clone,
{
    let tally = ticket.repeats();
    if tally.revision == *reported {
        return;
    }
    *reported = tally.revision;
    chat.transmit_repeats(
        session_id,
        Repeats {
            handle: frame.0,
            fragment: frame.1,
            repeaters: tally.repeaters.iter().copied().collect(),
            anonymous: tally.anonymous,
        },
    );
}

impl TransmitQueue {
    /// A queue keeping at most `window` frames in flight, aligned with the
    /// MAC's transmit queue.
    pub fn new(window: usize) -> Self {
        Self {
            window: window.max(1),
            pending: VecDeque::new(),
            in_flight: Vec::new(),
            watching: Vec::new(),
            awaiting_secrecy: Vec::new(),
            setups: BTreeMap::new(),
            pipeline_ready: BTreeSet::new(),
        }
    }

    pub fn enqueue(&mut self, outbound: Outbound) {
        let session_id = outbound.session_id();
        self.pending.extend(
            outbound
                .into_transmissions()
                .into_iter()
                .map(|transmission| Queued {
                    session_id,
                    transmission,
                    resent: false,
                    unaired_retries: 0,
                }),
        );
    }

    /// The peers frames wait on a session with forward secrecy with. Each
    /// is to be released once a session is held with them, or failed once
    /// none will be.
    pub fn awaiting_secrecy(&self) -> BTreeSet<[u8; 32]> {
        self.awaiting_secrecy
            .iter()
            .filter_map(|waiting| waiting.queued.peer())
            .map(|peer| peer.0)
            .collect()
    }

    /// Takes `ticket` as the request just sent to `peer` for a session
    /// with forward secrecy. What waits on that session, now or later,
    /// reports the request's progress as its own until the session is
    /// held or will not be.
    pub fn secrecy_asked(&mut self, peer: &PublicKey, ticket: SendProgressTicket) {
        self.setups.insert(peer.0, ticket);
        // A new request starts its own tally.
        for waiting in &mut self.awaiting_secrecy {
            if waiting.queued.peer() == Some(*peer) {
                waiting.setup_sent = false;
                waiting.setup_repeats = 0;
            }
        }
    }

    /// Sends what waits on a session with `peer` next, now that one is
    /// held.
    pub fn release_secrecy_waits(&mut self, peer: &PublicKey) {
        let waits = self.take_secrecy_waits(peer);
        for waiting in waits.into_iter().rev() {
            self.pending.push_front(waiting.queued);
        }
    }

    /// Fails what waits on a session with `peer`, now that none will be
    /// held: none of it went where `peer` could read it.
    pub fn fail_secrecy_waits<P, const SLOTS: usize, const PAGES: usize>(
        &mut self,
        peer: &PublicKey,
        chat: &mut ChatFacade<P, SLOTS, PAGES>,
        now_ms: u64,
    ) where
        P: TextProfile + Clone,
    {
        for waiting in self.take_secrecy_waits(peer) {
            Undeliverable::of(&waiting.queued).fail(chat, now_ms);
        }
    }

    /// Takes what waits on a session with `peer`, whose request is done
    /// with either way.
    fn take_secrecy_waits(&mut self, peer: &PublicKey) -> Vec<Waiting> {
        self.setups.remove(&peer.0);
        let (waits, others) = core::mem::take(&mut self.awaiting_secrecy)
            .into_iter()
            .partition(|waiting| waiting.queued.peer() == Some(*peer));
        self.awaiting_secrecy = others;
        waits
    }

    /// Reports, for each frame waiting on a session, how that session's
    /// request is going: sent once it has gone, and the repeaters heard
    /// carrying it.
    fn report_setups<P, const SLOTS: usize, const PAGES: usize>(
        &mut self,
        chat: &mut ChatFacade<P, SLOTS, PAGES>,
        now_ms: u64,
    ) where
        P: TextProfile + Clone,
    {
        for waiting in &mut self.awaiting_secrecy {
            let Some(peer) = waiting.queued.peer() else {
                continue;
            };
            let Some(setup) = self.setups.get(&peer.0) else {
                continue;
            };
            if !setup.was_transmitted() {
                continue;
            }
            let session_id = waiting.queued.session_id;
            let transmission_id = waiting.queued.transmission.transmission_id;
            if !waiting.setup_sent {
                waiting.setup_sent = true;
                chat.transmit_update(session_id, transmission_id, TransmitUpdate::Sent, now_ms);
            }
            if waiting.queued.transmission.message.is_some()
                && let Some(frame) = chat.in_flight_frame(session_id, transmission_id)
            {
                report_repeats(chat, session_id, frame, setup, &mut waiting.setup_repeats);
            }
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    /// Hand waiting frames to the node while the window has room. Returns
    /// how many were sent: each is an authenticated send that advanced the
    /// frame counter. It is [`TransmitQueue::depart`], `bind`, [`transmit`],
    /// and [`TransmitQueue::departed`] in a loop, for a caller that holds
    /// the facade across the sends. `bind` holds each frame to what was
    /// decided for it, as [`Departure::require_forward_secrecy`] does.
    pub async fn pump<M, P, const SLOTS: usize, const PAGES: usize>(
        &mut self,
        node: &LocalNode<M>,
        chat: &mut ChatFacade<P, SLOTS, PAGES>,
        policy: &TransmitPolicy,
        now_ms: u64,
        mut bind: impl FnMut(&mut Departure),
    ) -> usize
    where
        M: MacBackend,
        P: TextProfile + Clone,
    {
        let mut sent_count = 0;
        while let Some(next) = self.depart(chat.groups(), policy) {
            let mut departure = match next {
                Ok(departure) => departure,
                Err(undeliverable) => {
                    undeliverable.fail(chat, now_ms);
                    continue;
                }
            };
            bind(&mut departure);
            let sent = transmit(node, &departure).await;
            match self.departed(departure, sent, now_ms) {
                Departed::Sent => sent_count += 1,
                Departed::Failed(undeliverable) => undeliverable.fail(chat, now_ms),
                Departed::AwaitsSecrecy => {}
                Departed::Busy => break,
            }
        }
        sent_count
    }

    /// The next frame the window has room for, with where it goes resolved
    /// against `groups`. `None` when nothing may leave now.
    ///
    /// - A unicast asks for an acknowledgment, and a peer gets one frame in
    ///   flight until its first is acknowledged: first contact may need
    ///   counter synchronization. Until then it names us by full key, since
    ///   a peer that has not registered us cannot read a frame that names
    ///   us by hint.
    /// - A group multicast carries the full source key, so a member who
    ///   misses a fragment can address a resend request to us.
    /// - A group-direct frame is a group unicast, registering the peer on
    ///   the way out. On a well-known group only a repair request for the
    ///   Group Chat goes that way; any other comes back undeliverable.
    /// - `EMERGENCY` goes out unencrypted, so any node in range can read it,
    ///   and whatever goes to the whole of it is signed, so a reader knows
    ///   who sent it. A frame to one member is a group unicast, whose
    ///   pairwise MIC already says so.
    ///
    /// A frame on a group no longer held comes back undeliverable.
    pub fn depart(
        &mut self,
        groups: &GroupRegistry,
        policy: &TransmitPolicy,
    ) -> Option<Result<Departure, Undeliverable>> {
        if self.in_flight.len() >= self.window {
            return None;
        }
        let queued = self.pending.pop_front()?;
        let transmission = &queued.transmission;
        let gate_peer = match transmission.destination {
            Destination::Peer(peer) => Some(peer),
            Destination::Group(_) | Destination::GroupPeer { .. } => None,
        };
        if let Some(peer) = gate_peer
            && !self.pipeline_ready.contains(&peer.0)
            && self
                .in_flight
                .iter()
                .any(|entry| entry.gate_peer == Some(peer))
        {
            self.pending.push_front(queued);
            return None;
        }
        let introduced = gate_peer.is_some_and(|peer| self.pipeline_ready.contains(&peer.0));
        let Some(route) = Route::to(groups, policy, transmission.destination, introduced) else {
            return Some(Err(Undeliverable::of(&queued)));
        };
        let mut payload = Vec::with_capacity(transmission.payload.len() + 1);
        payload.push(PayloadType::TextMessage as u8);
        payload.extend_from_slice(transmission.payload.as_slice());
        if let Route::GroupPeer { key, .. } = &route
            && !policy.well_known.group_unicast_permitted(key, &payload)
        {
            return Some(Err(Undeliverable::of(&queued)));
        }
        Some(Ok(Departure {
            queued,
            gate_peer,
            route,
            payload,
            forward_secret: None,
        }))
    }

    /// What became of a departure's send. A frame the node refused for
    /// now—with a registered peer and an engine-bounded payload, its queues
    /// are full—goes back to the head of the queue, to wait for tickets to
    /// advance. One bound to a session with forward secrecy that is not
    /// held waits for one.
    pub fn departed(&mut self, departure: Departure, sent: Sent, now_ms: u64) -> Departed {
        let ticket = match sent {
            Sent::Ticket(ticket) => ticket,
            Sent::Unsendable => return Departed::Failed(Undeliverable::of(&departure.queued)),
            Sent::NoSession if departure.queued.peer().is_some() => {
                self.awaiting_secrecy.push(Waiting::new(departure.queued));
                return Departed::AwaitsSecrecy;
            }
            Sent::NoSession => return Departed::Failed(Undeliverable::of(&departure.queued)),
            Sent::Busy => {
                self.pending.push_front(departure.queued);
                return Departed::Busy;
            }
        };
        // A frame that went under a session holds it: whatever request
        // opened it is done with.
        if departure.forward_secret == Some(true)
            && let Some(peer) = departure.queued.peer()
        {
            self.setups.remove(&peer.0);
        }
        let transmission = &departure.queued.transmission;
        // A repair goes to one member, and the multicast it repairs has
        // already had its repeaters counted.
        let reports_repeats = transmission.message.is_some()
            && matches!(
                transmission.destination,
                Destination::Peer(_) | Destination::Group(_)
            );
        self.in_flight.push(InFlight {
            session_id: departure.queued.session_id,
            transmission_id: transmission.transmission_id,
            queued: departure.queued,
            forward_secret: departure.forward_secret,
            gate_peer: departure.gate_peer,
            ticket,
            sent_reported: false,
            non_ack: departure.gate_peer.is_none(),
            queued_at_ms: now_ms,
            stall_reported: false,
            reports_repeats,
            frame: None,
            repeats_reported: 0,
        });
        Departed::Sent
    }

    /// Report what the tickets say to the engine: transmitted, repeated,
    /// acknowledged, or failed. Returns the frames newly found overdue.
    pub fn service<P, const SLOTS: usize, const PAGES: usize>(
        &mut self,
        chat: &mut ChatFacade<P, SLOTS, PAGES>,
        now_ms: u64,
    ) -> Vec<Stall>
    where
        P: TextProfile + Clone,
    {
        let occupied = self.in_flight.len();
        let pending = self.pending.len();
        let mut stalls = Vec::new();
        // Frames whose session ended under them, to go again first.
        let mut resent = Vec::new();
        let mut index = 0;
        while index < self.in_flight.len() {
            let entry = &mut self.in_flight[index];
            // Checked before the state transitions below, so an entry about
            // to retire this pass is not accused on its way out.
            let waited_ms = now_ms.saturating_sub(entry.queued_at_ms);
            if !entry.stall_reported
                && !entry.ticket.was_transmitted()
                && waited_ms >= TRANSMISSION_STALL_MS
            {
                entry.stall_reported = true;
                stalls.push(Stall {
                    transmission_id: entry.transmission_id,
                    waited_ms,
                    occupied,
                    window: self.window,
                    pending,
                });
            }
            if entry.ticket.was_transmitted() && !entry.sent_reported {
                entry.sent_reported = true;
                if entry.reports_repeats {
                    entry.frame = chat.in_flight_frame(entry.session_id, entry.transmission_id);
                }
                chat.transmit_update(
                    entry.session_id,
                    entry.transmission_id,
                    TransmitUpdate::Sent,
                    now_ms,
                );
            }
            if let Some(frame) = entry.frame {
                report_repeats(
                    chat,
                    entry.session_id,
                    frame,
                    &entry.ticket,
                    &mut entry.repeats_reported,
                );
            }
            let entry = &self.in_flight[index];
            if entry.non_ack && entry.sent_reported {
                // Nothing further can happen to this one but repeats, which
                // it is listened to for outside the window; retiring it here
                // is what keeps group sends from accumulating in flight.
                let entry = self.in_flight.swap_remove(index);
                if let Some(frame) = entry.frame {
                    self.watching.push(Watching {
                        session_id: entry.session_id,
                        frame,
                        ticket: entry.ticket,
                        repeats_reported: entry.repeats_reported,
                        until_ms: now_ms.saturating_add(ECHO_WATCH_MS),
                    });
                }
            } else if entry.ticket.was_acked() {
                if let Some(peer) = entry.gate_peer {
                    self.pipeline_ready.insert(peer.0);
                }
                chat.transmit_update(
                    entry.session_id,
                    entry.transmission_id,
                    TransmitUpdate::Acked {
                        via_flood: entry.ticket.was_acked_via_flooded_retry(),
                    },
                    now_ms,
                );
                self.in_flight.swap_remove(index);
            } else if entry.ticket.session_ended() && !entry.queued.resent {
                // Its session ended under it, so it may never have arrived:
                // it goes again, once, as it was bound to go. The peer
                // still knows us.
                let InFlight {
                    mut queued,
                    forward_secret,
                    ..
                } = self.in_flight.swap_remove(index);
                queued.resent = true;
                if forward_secret == Some(true) {
                    self.awaiting_secrecy.push(Waiting::new(queued));
                } else {
                    resent.push(queued);
                }
            } else if entry.ticket.has_failed()
                && unaired_for_busy_channel(&entry.ticket)
                && entry.queued.unaired_retries < UNAIRED_RETRIES
            {
                // It never went out, for a channel that will clear: it goes
                // again, bound again as it departs. Nothing went out that
                // could have told the peer anything.
                let mut queued = self.in_flight.swap_remove(index).queued;
                queued.unaired_retries += 1;
                resent.push(queued);
            } else if entry.ticket.has_failed() {
                // Perhaps it no longer knows us: the next frame introduces
                // us again.
                if let Some(peer) = entry.gate_peer {
                    self.pipeline_ready.remove(&peer.0);
                }
                chat.transmit_update(
                    entry.session_id,
                    entry.transmission_id,
                    failure(&entry.ticket),
                    now_ms,
                );
                self.in_flight.swap_remove(index);
            } else {
                index += 1;
            }
        }
        resent.sort_by_key(|queued: &Queued| queued.transmission.transmission_id);
        for queued in resent.into_iter().rev() {
            self.pending.push_front(queued);
        }
        self.report_setups(chat, now_ms);
        self.watching.retain_mut(|watching| {
            report_repeats(
                chat,
                watching.session_id,
                watching.frame,
                &watching.ticket,
                &mut watching.repeats_reported,
            );
            now_ms < watching.until_ms
        });
        stalls
    }

    /// Fail every frame the queue holds, waiting or in flight. Returns the
    /// receipts of in-flight sends still awaiting an acknowledgment, for the
    /// caller to cancel at the MAC.
    pub fn fail_all<P, const SLOTS: usize, const PAGES: usize>(
        &mut self,
        chat: &mut ChatFacade<P, SLOTS, PAGES>,
        now_ms: u64,
    ) -> Vec<SendReceipt>
    where
        P: TextProfile + Clone,
    {
        let waiting = self.pending.drain(..).chain(
            self.awaiting_secrecy
                .drain(..)
                .map(|waiting| waiting.queued),
        );
        for queued in waiting {
            Undeliverable::of(&queued).fail(chat, now_ms);
        }
        self.setups.clear();
        self.watching.clear();
        let mut receipts = Vec::new();
        for entry in self.in_flight.drain(..) {
            if let Some(receipt) = entry.ticket.receipt() {
                receipts.push(receipt);
            }
            chat.transmit_update(
                entry.session_id,
                entry.transmission_id,
                failure(&entry.ticket),
                now_ms,
            );
        }
        receipts
    }
}

/// Whether the MAC gave up on the frame before it aired, the channel busy
/// on every attempt.
fn unaired_for_busy_channel(ticket: &SendProgressTicket) -> bool {
    !ticket.was_transmitted() && ticket.abandon_reason() == Some(TxAbandonReason::ChannelBusy)
}

/// How a frame whose send came to nothing failed: undelivered when it never
/// went on the air, unacknowledged when it did.
fn failure(ticket: &SendProgressTicket) -> TransmitUpdate {
    if ticket.was_transmitted() {
        TransmitUpdate::Failed
    } else {
        TransmitUpdate::Undelivered
    }
}

/// A frame let go by [`TransmitQueue::depart`], with where it goes, until
/// [`TransmitQueue::departed`] is told how its send went.
pub struct Departure {
    queued: Queued,
    gate_peer: Option<PublicKey>,
    route: Route,
    /// The frame, with its payload-type byte.
    payload: Vec<u8>,
    /// Whether a frame to a peer goes under a session with forward secrecy
    /// or never does; `None` leaves it to whether one is held.
    forward_secret: Option<bool>,
}

impl Departure {
    /// The frame's payload, after its payload-type byte.
    pub fn payload(&self) -> &[u8] {
        self.payload.get(1..).unwrap_or_default()
    }

    /// The message of ours the frame carries, when its delivery is
    /// tracked.
    pub fn message(&self) -> Option<MessageHandle> {
        self.queued.transmission.message
    }

    /// The facade session [`Departure::message`] is a handle of. A facade
    /// rebuilt since begins a new session, whose handles start over.
    pub fn session_id(&self) -> u64 {
        self.queued.session_id
    }

    /// Sends the frame, when it goes to a peer, under the session with
    /// forward secrecy held with them, failing without one; or, without
    /// `forward_secret`, never under one.
    pub fn require_forward_secrecy(&mut self, forward_secret: bool) {
        self.forward_secret = Some(forward_secret);
    }

    /// What [`Departure::require_forward_secrecy`] holds the frame to.
    pub fn forward_secrecy(&self) -> Option<bool> {
        self.forward_secret
    }

    /// The peer the frame is addressed to, when it goes to one alone.
    pub fn peer(&self) -> Option<PublicKey> {
        match self.route {
            Route::Peer { peer, .. } => Some(peer),
            Route::Group { .. } | Route::GroupPeer { .. } => None,
        }
    }
}

enum Route {
    Peer {
        peer: PublicKey,
        options: SendOptions,
    },
    Group {
        key: GroupKey,
        options: SendOptions,
    },
    GroupPeer {
        key: GroupKey,
        peer: PublicKey,
        options: SendOptions,
    },
}

impl Route {
    /// How a frame to `destination` goes, resolved against `groups`;
    /// `introduced` when it goes to a peer that has shown it knows us.
    /// `None` for a group no longer held.
    fn to(
        groups: &GroupRegistry,
        policy: &TransmitPolicy,
        destination: Destination,
        introduced: bool,
    ) -> Option<Self> {
        Some(match destination {
            Destination::Peer(peer) => Self::Peer {
                peer,
                options: peer_options(policy, introduced),
            },
            Destination::Group(group) => {
                let key = groups.key(&group)?;
                let options = multicast_options(groups, policy, &group, &key);
                Self::Group { key, options }
            }
            // A repair request, or a message in a one-to-one conversation
            // on the group; the engine owns retrying it, so no
            // acknowledgment is asked for. Repairs carry the same message
            // the multicast did, so they are held to the same rules.
            Destination::GroupPeer { group, peer } => {
                let key = groups.key(&group)?;
                let options = group_options(groups, policy, &group, &key);
                Self::GroupPeer { key, peer, options }
            }
        })
    }
}

/// How a send went.
pub enum Sent {
    Ticket(SendProgressTicket),
    /// Nothing will make this frame sendable; fail it.
    Unsendable,
    /// It must go under a session with forward secrecy, and none is held.
    NoSession,
    /// The node refused it for now; try again later.
    Busy,
}

/// What [`TransmitQueue::departed`] made of a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Departed {
    /// It is in flight.
    Sent,
    /// It will never go: fail it.
    Failed(Undeliverable),
    /// It waits for a session with forward secrecy with its peer.
    AwaitsSecrecy,
    /// The node is full for now: send nothing more until a ticket
    /// advances.
    Busy,
}

/// A frame that will not go out: an unregistrable peer, a group no
/// longer held, a session with forward secrecy that will not be held, a
/// group unicast a well-known group does not carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undeliverable {
    pub session_id: u64,
    pub transmission_id: u32,
}

impl Undeliverable {
    fn of(queued: &Queued) -> Self {
        Self {
            session_id: queued.session_id,
            transmission_id: queued.transmission.transmission_id,
        }
    }

    /// Tells the facade the frame was not delivered.
    pub fn fail<P, const SLOTS: usize, const PAGES: usize>(
        self,
        chat: &mut ChatFacade<P, SLOTS, PAGES>,
        now_ms: u64,
    ) where
        P: TextProfile + Clone,
    {
        chat.transmit_update(
            self.session_id,
            self.transmission_id,
            TransmitUpdate::Undelivered,
            now_ms,
        );
    }
}

/// Sends a departed frame. Needs only the node, so a caller may hold
/// nothing else across it.
pub async fn transmit<M: MacBackend>(node: &LocalNode<M>, departure: &Departure) -> Sent {
    let payload = &departure.payload[..];
    match &departure.route {
        Route::Peer { peer, options } => {
            let Ok(connection) = node.peer(*peer).await else {
                return Sent::Unsendable;
            };
            match departure.forward_secret {
                None => connection.send(payload, options).await.into(),
                Some(forward_secret) => {
                    send_with_secrecy(node, peer, payload, options, forward_secret).await
                }
            }
        }
        Route::Group { key, options } => send_on_group(node, key, None, payload, options).await,
        Route::GroupPeer { key, peer, options } => {
            send_on_group(node, key, Some(peer), payload, options).await
        }
    }
}

/// A unicast to `peer` under a session with forward secrecy, or never
/// under one. One meant to go under a session that is not held waits for
/// one: it never goes without.
#[cfg(feature = "software-crypto")]
async fn send_with_secrecy<M: MacBackend>(
    node: &LocalNode<M>,
    peer: &PublicKey,
    payload: &[u8],
    options: &SendOptions,
    forward_secret: bool,
) -> Sent {
    match node
        .send_with_secrecy(peer, payload, options, forward_secret)
        .await
    {
        Ok(ticket) => Sent::Ticket(ticket),
        Err(umsh_node::NodeError::PfsSessionMissing) => Sent::NoSession,
        result => result.into(),
    }
}

/// Forward secrecy is the software crypto back end's alone: a frame meant
/// to go under it cannot go.
#[cfg(not(feature = "software-crypto"))]
async fn send_with_secrecy<M: MacBackend>(
    node: &LocalNode<M>,
    peer: &PublicKey,
    payload: &[u8],
    options: &SendOptions,
    forward_secret: bool,
) -> Sent {
    if forward_secret {
        return Sent::Unsendable;
    }
    umsh_node::Transport::send(node, peer, payload, options)
        .await
        .into()
}

/// A multicast on the group `key` names, or with `peer` a group unicast
/// to one member.
#[cfg(feature = "software-crypto")]
async fn send_on_group<M: MacBackend>(
    node: &LocalNode<M>,
    key: &GroupKey,
    peer: Option<&PublicKey>,
    payload: &[u8],
    options: &SendOptions,
) -> Sent {
    let Some(bound) = node.bound_group(&umsh_node::Group::private(*key, "")) else {
        return Sent::Unsendable;
    };
    let Some(peer) = peer else {
        return bound.send_all(payload, options).await.into();
    };
    // The MAC will only address a registered peer, and a group member is
    // not one: nothing about being in a group together registers anybody.
    // Registering on the way out spends a peer slot only on the members we
    // have to ask something of.
    if node.peer(*peer).await.is_err() {
        return Sent::Unsendable;
    }
    bound.send(peer, payload, options).await.into()
}

/// Groups are sealed by the software crypto back end alone.
#[cfg(not(feature = "software-crypto"))]
async fn send_on_group<M: MacBackend>(
    _node: &LocalNode<M>,
    _key: &GroupKey,
    _peer: Option<&PublicKey>,
    _payload: &[u8],
    _options: &SendOptions,
) -> Sent {
    Sent::Unsendable
}

/// A frame too large to send fails at once: it is never going to fit, and
/// holding it would hold every frame behind it. Any other refusal is taken
/// as the node being full for now.
impl<M: MacBackend> From<Result<SendProgressTicket, NodeError<M>>> for Sent {
    fn from(result: Result<SendProgressTicket, NodeError<M>>) -> Self {
        match result {
            Ok(ticket) => Sent::Ticket(ticket),
            Err(error) if error.frame_too_large() => Sent::Unsendable,
            Err(_) => Sent::Busy,
        }
    }
}

/// Options for a frame to a peer: as far as the default reach, asking for an
/// acknowledgment, and naming us by full key until the peer has shown it
/// knows us by acknowledging one.
fn peer_options(policy: &TransmitPolicy, introduced: bool) -> SendOptions {
    let options = with_flood_reach(SendOptions::default(), policy.default_flood_hops)
        .with_ack_requested(true);
    if introduced {
        options
    } else {
        options.with_full_source()
    }
}

/// Options for a text frame to the whole of a group: as for any group
/// frame, and signed where the group's readers must know who sent it.
fn multicast_options(
    groups: &GroupRegistry,
    policy: &TransmitPolicy,
    group: &ShortGroupId,
    key: &GroupKey,
) -> SendOptions {
    let options = group_options(groups, policy, group, key);
    if policy.well_known.frame_signature_required(
        PacketType::Multicast,
        Some(key),
        &[PayloadType::TextMessage as u8],
    ) {
        options.with_signature()
    } else {
        options
    }
}

/// Options for a frame on a group: as far as the group reaches, naming
/// us by full key, and on `EMERGENCY` unencrypted.
///
/// An emergency message only members can read is not an emergency message.
/// The full source key keeps it attributable without encryption. An
/// unencrypted group unicast still names its group, which is what a
/// repeater decides to forward on.
fn group_options(
    groups: &GroupRegistry,
    policy: &TransmitPolicy,
    group: &ShortGroupId,
    key: &GroupKey,
) -> SendOptions {
    let reach = group_reach(groups, &policy.well_known, group, policy.default_flood_hops);
    group_send_options(&policy.well_known, key, reach, groups.region_code(group))
}

/// The options of a frame on the group `key`, spending `reach` hops: the
/// full source key always, confined to `region` when it floods, and no
/// encryption on `EMERGENCY`.
///
/// `EMERGENCY` is never confined to a region, whatever `region` says.
pub fn group_send_options(
    well_known: &WellKnownGroups,
    key: &GroupKey,
    reach: u8,
    region: Option<[u8; 2]>,
) -> SendOptions {
    let emergency = well_known.is_emergency(key);
    let mut options = with_flood_reach(SendOptions::default(), reach).with_full_source();
    // A region confines a flood; a frame that floods nowhere has none to
    // confine.
    if let Some(region) = region.filter(|_| reach > 0 && !emergency) {
        options = options.with_regions(umsh_core::RegionList::one(region));
    }
    if emergency {
        options.unencrypted()
    } else {
        options
    }
}
