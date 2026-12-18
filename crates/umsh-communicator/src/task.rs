//! Carrying frames between the device node and the chats.
//!
//! The device node's callbacks run inside its pump, where the chats are
//! not at hand: [`listen`] copies what the chats need into an [`Inbox`],
//! and wakes it on word of a frame sent. [`run`] feeds the inbox to the
//! communicator's node, sends the chats' frames, carries out what else
//! they ask of the device node, and keeps their timers. Nothing here
//! names an executor, so a board runs it on whichever it has.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::Future;

use embassy_futures::select::select3;
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_sync::signal::Signal;
use umsh_core::options::HopSignal;
use umsh_core::{GroupKey, NodeHint, PayloadType, PublicKey, RepeaterHint};
use umsh_mac::{CachedRoute, SendOptions};
use umsh_node::{
    IdentityUpdate, LocalNode, MacBackend, NodeCapabilities, NodeIdentityPayload, NodeRole,
    PfsEndReason, PfsFailure, SendProgressTicket, Subscription, identity_is_trustworthy,
};
use umsh_text::node_adapter::{
    Inbound, InboundText, RxSummary, WellKnownGroups, inbound_text, payload_budget, transmit,
};
use umsh_ulcp_admin::LocalPort;
use umsh_ux_communicator::model::{DiscoverFilter, MAX_PATH};

use crate::node::CommunicatorNode;
use crate::store::ChatStore;

/// How many arrivals wait for the chats. Past it, the oldest identity or
/// answer goes first, then the oldest text frame.
pub const INBOX_FRAMES: usize = 16;

/// How often the chats' timers are advanced: reassembly, notification,
/// and repair all run on the scale of seconds.
pub const TICK_MS: u64 = 1_000;

/// The filler a ping carries, so it measures a link as a message would
/// use it.
const PING_PADDING: usize = 6;

/// What the device node received for the chats.
pub enum Arrival {
    /// A text frame.
    Text(InboundText),
    /// A node's identity, as the node itself claims it.
    Identity {
        key: PublicKey,
        identity: NodeIdentityPayload,
        /// The payload `identity` was parsed from, which a signed one is
        /// kept as.
        payload: Vec<u8>,
        /// Whether the frame that carried it may replace what is kept.
        update: IdentityUpdate,
        rx: RxSummary,
    },
    /// A peer answered a ping. `signal` is what each repeater the answer
    /// came by measured, the nearest first, when there is one for each.
    /// `truncated` says the answer's trace lost its farthest hops in
    /// transit, so `rx.route_hints` names only the nearest. `flooded`
    /// says it got through only as a Route Retry, once the route it was
    /// first sent along had failed. `forward` is the way out, when the
    /// peer answered with a Route Report; `retried` says only the Route
    /// Retry was answered.
    Pong {
        peer: PublicKey,
        round_trip_ms: u64,
        rx: RxSummary,
        signal: Vec<HopSignal>,
        truncated: bool,
        flooded: bool,
        forward: Option<WayTrace>,
        retried: bool,
    },
    /// A ping went unanswered, or could not be sent.
    PingTimeout { peer: PublicKey },
    /// Discover nearby could not ask: the ask whose wait ends at
    /// `ready_at_ms` gives it back.
    Undiscovered { ready_at_ms: u64 },
    /// The route the device node holds to a peer, how long ago a send on it
    /// was last acknowledged, and whether it is a route chosen by hand and
    /// held against learned ones. `changed` when it is read back after the
    /// route was reset, held or switched, not merely read.
    Route {
        peer: PublicKey,
        route: Option<CachedRoute>,
        confirmed_age_ms: Option<u64>,
        held: Option<HeldRoute>,
        changed: bool,
    },
    /// A session with forward secrecy began, ended, or could not be had.
    Secrecy { peer: PublicKey, change: Secrecy },
    /// The session with forward secrecy the device node holds with a peer,
    /// as read for its page.
    SecrecyRead { peer: PublicKey, read: SecrecyRead },
    /// A page of the repeaters `repeater` reports hearing: the body of its
    /// Peer Repeaters Response, read by the chats.
    Neighbors {
        repeater: PublicKey,
        body: NeighborsBody,
    },
    /// A contact-exchange frame, after its payload-type byte, from the
    /// session key `from`.
    #[cfg(feature = "software-crypto")]
    Meet {
        from: PublicKey,
        broadcast: bool,
        rssi: Option<i16>,
        body: Vec<u8>,
    },
    /// The device node drew a contact-exchange session key and its seed,
    /// or could not.
    #[cfg(feature = "software-crypto")]
    MeetOpened(Option<(PublicKey, [u8; 32])>),
}

/// The longest Peer Repeaters Response body kept. A device node writes at
/// most 160 bytes; a longer one, from a responder that writes more, is
/// dropped.
pub const NEIGHBORS_BODY: usize = 168;

/// A Peer Repeaters Response body, held inline: the tap that reads it runs
/// in the device node's task, whose heap is internal memory.
pub type NeighborsBody = umsh_ux_communicator::heapless::Vec<u8, NEIGHBORS_BODY, u8>;

/// The longest paging cursor kept. A device node writes three bytes; a
/// longer one ends the listing where it is.
pub const NEIGHBORS_CURSOR: usize = 8;

/// Where the next page of a listing starts, as its repeater wrote it.
pub type NeighborsCursor = umsh_ux_communicator::heapless::Vec<u8, NEIGHBORS_CURSOR, u8>;

/// One way a ping crossed, as its trace told it: the repeaters nearest
/// this device first, cut to the most a path shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WayTrace {
    /// Radio links it crossed, counting the last one. `None` when it was
    /// source-routed without a complete trace.
    pub hop_count: Option<u8>,
    pub hints: heapless::Vec<RepeaterHint, MAX_PATH>,
    /// How each repeater in `hints` heard the hop into it, entry for entry,
    /// or empty.
    pub signal: heapless::Vec<HopSignal, MAX_PATH>,
    /// Whether it lost the hops at its sender's end, in transit or here.
    pub truncated: bool,
    /// How the last hop's receiver heard it.
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
}

impl WayTrace {
    /// A way whose sender is nearest `hints`' first entry when
    /// `sender_first`, else their last: past `MAX_PATH`, the sender's end
    /// is cut and counts as lost. A signal is kept only entry for entry.
    pub fn new(
        hop_count: Option<u8>,
        hints: &[RepeaterHint],
        signal: &[HopSignal],
        truncated: bool,
        sender_first: bool,
        last: (Option<i16>, Option<i16>),
    ) -> Self {
        fn kept<T: Copy>(all: &[T], sender_first: bool) -> heapless::Vec<T, MAX_PATH> {
            let start = if sender_first {
                all.len().saturating_sub(MAX_PATH)
            } else {
                0
            };
            all.iter().skip(start).take(MAX_PATH).copied().collect()
        }
        let cut = hints.len() > MAX_PATH;
        Self {
            hop_count,
            hints: kept(hints, sender_first),
            signal: if signal.len() == hints.len() {
                kept(signal, sender_first)
            } else {
                heapless::Vec::new()
            },
            truncated: truncated || cut,
            rssi_dbm: last.0,
            snr_centibels: last.1,
        }
    }

    /// The way out, from the Route Report a ping was answered with. A
    /// report cut in transit keeps the repeaters nearest the peer.
    pub fn out(leg: &umsh_node::ForwardLeg) -> Self {
        Self::new(
            leg.hop_count,
            &leg.route_hints,
            &leg.trace_signal,
            leg.trace_truncated,
            true,
            (leg.rssi_dbm, leg.snr_centibels),
        )
    }

    /// As the layout reads it.
    pub fn leg(&self) -> umsh_node::ping_path::LegTrace<'_> {
        umsh_node::ping_path::LegTrace {
            hop_count: self.hop_count,
            hints: &self.hints,
            signal: &self.signal,
            truncated: self.truncated,
            last_rssi_dbm: self.rssi_dbm,
            last_snr_centibels: self.snr_centibels,
        }
    }
}

/// How a repeater is asked what it hears.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskWay {
    /// As the device node sends to it.
    Routed,
    /// By way of these repeaters, flooding no further; none is direct.
    Along(heapless::Vec<RepeaterHint, { CachedRoute::MAX_HINTS }>),
    /// It is this device: its own list is read, and nothing is sent.
    Here,
}

/// A route chosen by hand, while the device node holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldRoute {
    /// How much longer it is held.
    pub remaining_ms: u64,
    /// How many hops a frame may flood past its last repeater.
    pub flood_hops: u8,
    /// How many sends in a row missed on it and were acknowledged by the
    /// flood that followed.
    pub fallback_acks: u8,
    /// The best route those floods taught, which can take its place.
    pub learned: Option<Learned>,
}

/// A route learned while another was held by hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Learned {
    /// Its hops; a direct route is one.
    pub hops: u8,
    /// The repeater nearest this device, when it names one.
    pub via: Option<RepeaterHint>,
}

impl Learned {
    fn of(route: &CachedRoute) -> Self {
        Self {
            hops: route.hop_count(),
            via: match route {
                CachedRoute::Source(hints) => hints.first().copied(),
                CachedRoute::Direct | CachedRoute::Flood { .. } => None,
            },
        }
    }
}

/// What became of a session with forward secrecy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secrecy {
    Established,
    Ended(PfsEndReason),
    Failed(PfsFailure),
}

/// The session with forward secrecy the device node holds with a peer, at
/// the moment it was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecrecyRead {
    /// Asked for, or answered and waiting for the peer to confirm it.
    pub starting: bool,
    /// Established, with this long left, in milliseconds.
    pub active_ms: Option<u64>,
    /// Whether this device asked for the one held or asked for.
    pub requested_here: bool,
    /// A session lost to a restart or ended here and not yet acknowledged:
    /// how long it has left, in milliseconds.
    pub retired: Option<u64>,
}

/// What the chats ask of the device node besides sending their frames.
pub enum Command {
    /// Ping a peer, asking how the ping went out when `report`.
    Ping {
        peer: PublicKey,
        options: SendOptions,
        report: bool,
    },
    /// Begin a session with forward secrecy with a peer.
    StartSecrecy {
        peer: PublicKey,
        options: SendOptions,
    },
    /// End one.
    EndSecrecy {
        peer: PublicKey,
        options: SendOptions,
    },
    /// Ask a peer for their identity.
    AskPeer {
        peer: PublicKey,
        options: SendOptions,
    },
    /// Ask the nodes whose hint starts with a repeater hint for their
    /// identity: by way of `route`, or those in earshot when it is empty.
    AskRepeater {
        hint: RepeaterHint,
        route: Vec<RepeaterHint>,
    },
    /// Ask the nodes whose hint starts with a repeater hint for their
    /// identity, of those in earshot of `repeater`: by way of the route the
    /// device node holds to it, then `repeater` itself. Nothing goes when
    /// that route names no repeaters to steer by.
    AskPastRepeater {
        hint: RepeaterHint,
        repeater: PublicKey,
    },
    /// Ask the nodes in direct range that `filter` admits for their
    /// identities. `ready_at_ms` names the ask, should it not go.
    Discover {
        filter: DiscoverFilter,
        ready_at_ms: u64,
    },
    /// Read the route the device node holds to a peer.
    ReadRoute { peer: PublicKey },
    /// Read the session with forward secrecy the device node holds with a
    /// peer.
    ReadSecrecy { peer: PublicKey },
    /// Have the device node forget its route to a peer, then read the one
    /// it holds after. A held route is let go with it.
    ResetRoute { peer: PublicKey },
    /// Hold `hints` as the route to a peer for `hold_ms`, ahead of any
    /// route learned meanwhile, flooding `flood_hops` past the last of
    /// them; no hints is a direct route. Then read it back.
    HoldRoute {
        peer: PublicKey,
        hints: heapless::Vec<RepeaterHint, { CachedRoute::MAX_HINTS }>,
        flood_hops: u8,
        hold_ms: u32,
    },
    /// Have the device node switch the route it holds by hand to a peer for
    /// the one learned meanwhile, then read it back.
    AdoptRoute { peer: PublicKey },
    /// Ask `repeater` for a page of the repeaters it hears, starting at
    /// `cursor`, or at the top, the way `way` says. `nonce` pairs the
    /// answer with this ask.
    AskNeighbors {
        repeater: PublicKey,
        nonce: u16,
        cursor: Option<NeighborsCursor>,
        way: AskWay,
    },
    /// Ask a group for the identity of whoever holds a hint.
    AskGroup {
        group: GroupKey,
        hint: NodeHint,
        options: SendOptions,
    },
    /// Draw a contact-exchange session key, giving back any earlier one.
    #[cfg(feature = "software-crypto")]
    OpenMeet,
    /// Send a contact-exchange frame from the session key: to `to`, or as a
    /// broadcast. `last` marks the session's last frame to `to`.
    #[cfg(feature = "software-crypto")]
    SendMeet {
        to: Option<PublicKey>,
        frame: Vec<u8>,
        last: bool,
    },
    /// Give back the contact-exchange session key.
    #[cfg(feature = "software-crypto")]
    CloseMeet,
}

// Every queued arrival and command takes a slot the size of the largest
// variant, so a variant that outgrows these grows them all. Raise a bound
// only on purpose; something large travels in parts or behind a pointer.
#[cfg(target_pointer_width = "32")]
const _: () = assert!(size_of::<Arrival>() <= 208 && size_of::<Command>() <= 112);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Arrival>() <= 264 && size_of::<Command>() <= 128);

/// What an Identity Request asks of the nodes Discover nearby asks under
/// `filter`. Bridges forward too, so repeaters are asked by what they do.
fn identity_filter(filter: DiscoverFilter) -> umsh_node::IdentityFilter<'static> {
    let (role, capabilities) = match filter {
        DiscoverFilter::All => (None, None),
        DiscoverFilter::Repeaters => (None, Some(NodeCapabilities::REPEATER)),
        DiscoverFilter::ChatDevices => (Some(NodeRole::Chat), None),
        DiscoverFilter::Trackers => (Some(NodeRole::Tracker), None),
        DiscoverFilter::Sensors => (Some(NodeRole::Sensor), None),
    };
    umsh_node::IdentityFilter {
        role,
        capabilities,
        ..Default::default()
    }
}

/// What a full [`Inbox`] has dropped since boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InboxDrops {
    /// Text frames.
    pub texts: u32,
    /// Everything else: identities, answers, timeouts, session changes,
    /// and contact-exchange frames.
    pub others: u32,
}

struct Arrivals {
    queue: VecDeque<Arrival>,
    drops: InboxDrops,
}

/// What the device node received, waiting for the chats.
pub struct Inbox<R: RawMutex> {
    arrivals: Mutex<R, RefCell<Arrivals>>,
    ready: Signal<R, ()>,
}

impl<R: RawMutex> Inbox<R> {
    pub const fn new() -> Self {
        Self {
            arrivals: Mutex::new(RefCell::new(Arrivals {
                queue: VecDeque::new(),
                drops: InboxDrops {
                    texts: 0,
                    others: 0,
                },
            })),
            ready: Signal::new(),
        }
    }

    pub fn push(&self, arrival: Arrival) {
        self.arrivals.lock(|arrivals| {
            let Arrivals { queue, drops } = &mut *arrivals.borrow_mut();
            if queue.len() >= INBOX_FRAMES {
                // A message outweighs word of who is around.
                let oldest = queue
                    .iter()
                    .position(|arrival| !matches!(arrival, Arrival::Text(_)))
                    .unwrap_or(0);
                let dropped = match queue.remove(oldest) {
                    Some(Arrival::Text(_)) => &mut drops.texts,
                    _ => &mut drops.others,
                };
                *dropped = dropped.saturating_add(1);
            }
            queue.push_back(arrival);
        });
        self.ready.signal(());
    }

    /// Counts an arrival dropped before it was queued.
    fn drop_other(&self) {
        self.arrivals.lock(|arrivals| {
            let drops = &mut arrivals.borrow_mut().drops.others;
            *drops = drops.saturating_add(1);
        });
    }

    /// What the inbox has dropped for want of room.
    pub fn drops(&self) -> InboxDrops {
        self.arrivals.lock(|arrivals| arrivals.borrow().drops)
    }

    /// Wakes the chat task without an arrival: there is word of a frame
    /// sent.
    pub fn wake(&self) {
        self.ready.signal(());
    }

    fn take(&self) -> Option<Arrival> {
        self.arrivals
            .lock(|arrivals| arrivals.borrow_mut().queue.pop_front())
    }
}

impl<R: RawMutex> Default for Inbox<R> {
    fn default() -> Self {
        Self::new()
    }
}

/// Copies what `node`, the device identity `local_key`'s node, receives
/// for the chats into `inbox`: text frames, other nodes' identities,
/// answers to pings and their timeouts, the course of sessions with
/// forward secrecy, and contact-exchange frames. It
/// wakes the inbox on word of a frame sent. The
/// group rules for `public` and `EMERGENCY` are applied here: a frame
/// they refuse is left for any other listener.
///
/// The subscriptions end when they are dropped.
pub fn listen<M, R>(
    node: &LocalNode<M>,
    inbox: &'static Inbox<R>,
    local_key: PublicKey,
    well_known: WellKnownGroups,
) -> Vec<Subscription>
where
    M: MacBackend + 'static,
    R: RawMutex + 'static,
{
    let subscriptions = vec![
        node.on_receive(
            move |packet| match inbound_text(packet, &local_key, &well_known) {
                Some(Inbound::Text(text)) => {
                    inbox.push(Arrival::Text(text));
                    true
                }
                // Our own group message, relayed back: the message is
                // already kept.
                Some(Inbound::Echo { .. }) => true,
                Some(Inbound::Refused(_)) | None => false,
            },
        ),
        // Left for the node's own handling of identities, too.
        node.on_receive(move |packet| {
            if packet.payload_type() == PayloadType::NodeIdentity
                && let Some(key) = packet.from_key()
                && key != local_key
                && let Ok(identity) = NodeIdentityPayload::from_bytes(packet.payload())
                && identity_is_trustworthy(packet, &key, &identity)
            {
                inbox.push(Arrival::Identity {
                    key,
                    identity,
                    payload: packet.payload().to_vec(),
                    update: IdentityUpdate::of(packet),
                    rx: RxSummary::from_packet(packet),
                });
            }
            false
        }),
        node.on_pong_with_metadata(move |peer, pong| {
            inbox.push(Arrival::Pong {
                peer,
                round_trip_ms: pong.round_trip_ms,
                rx: RxSummary {
                    rssi_dbm: pong.rssi_dbm,
                    snr_centibels: pong.snr_centibels,
                    lqi: pong.lqi,
                    hop_count: pong.hop_count,
                    route_hints: pong.route_hints.clone(),
                    source_authenticated: true,
                    sender_authenticated: true,
                    forward_secret: false,
                    ack_requested: false,
                    buffered_age_s: 0,
                },
                signal: pong.trace_signal.clone(),
                truncated: pong.trace_truncated,
                flooded: pong.flooded,
                forward: pong.forward.as_ref().map(WayTrace::out),
                retried: pong.via_route_retry,
            });
        }),
        node.on_ping_timeout(move |peer| inbox.push(Arrival::PingTimeout { peer })),
        node.on_mac_command(move |from, command| {
            if let umsh_node::OwnedMacCommand::PeerRepeatersResponse { body } = command {
                // One too long for the slot is dropped as the inbox drops
                // what it has no room for.
                match NeighborsBody::from_slice(body) {
                    Ok(body) => inbox.push(Arrival::Neighbors {
                        repeater: from,
                        body,
                    }),
                    Err(_) => inbox.drop_other(),
                }
            }
        }),
        node.on_transmitted(|_| inbox.wake()),
        node.on_ack_received(|_, _| inbox.wake()),
        node.on_ack_timeout(|_, _| inbox.wake()),
    ];
    #[cfg(feature = "software-crypto")]
    let subscriptions = {
        let mut subscriptions = subscriptions;
        let secrecy = move |peer, change| inbox.push(Arrival::Secrecy { peer, change });
        subscriptions.extend([
            node.on_pfs_established(move |peer| secrecy(peer, Secrecy::Established)),
            node.on_pfs_ended(move |peer, why| secrecy(peer, Secrecy::Ended(why))),
            node.on_pfs_failed(move |peer, why| secrecy(peer, Secrecy::Failed(why))),
            // Contact exchange is Add peer's alone.
            node.on_receive(move |packet| {
                if packet.payload_type() != PayloadType::Meet {
                    return false;
                }
                if let Some(from) = packet.from_key() {
                    inbox.push(Arrival::Meet {
                        from,
                        broadcast: packet.packet_family() == umsh_node::PacketFamily::Broadcast,
                        rssi: packet.rssi(),
                        body: packet.payload().to_vec(),
                    });
                }
                true
            }),
        ]);
        subscriptions
    };
    subscriptions
}

/// Feeds what reaches `inbox` to `node`, sends its frames through `mesh`,
/// the device node, and keeps its timers, for as long as the board runs.
/// `sleep_until` waits for a time on the node's clock, and `notify` tells
/// the interface that events wait for it.
pub async fn run<P, S, M, R, F>(
    node: &CommunicatorNode<P, S>,
    mesh: &LocalNode<M>,
    inbox: &Inbox<R>,
    mut sleep_until: impl FnMut(u64) -> F,
    mut notify: impl FnMut(),
) -> !
where
    P: LocalPort,
    S: ChatStore,
    M: MacBackend,
    R: RawMutex,
    F: Future<Output = ()>,
{
    // The sessions with forward secrecy the device node held before this
    // boot: their keys are gone, and a peer still using one is told the
    // session is over. What the records become is kept again as it
    // changes, and the loop comes round at least once a tick to see.
    #[cfg(feature = "software-crypto")]
    let (pfs_records_changed, _pfs_records_subscription) = {
        let kept = node.forward_secrecy_records();
        mesh.restore_pfs_session_records(
            &umsh_node::PfsSessionRecord::decode_all(&kept),
            node.clock().wall(),
        )
        .await;
        let changed = alloc::rc::Rc::new(core::cell::Cell::new(true));
        let flag = changed.clone();
        (changed, mesh.on_pfs_records_changed(move || flag.set(true)))
    };
    let mut tick_at = node.clock().now_ms();
    loop {
        while let Some(arrival) = inbox.take() {
            node.arrive(arrival);
        }
        #[cfg(feature = "software-crypto")]
        if pfs_records_changed.replace(false) {
            let records = mesh.pfs_session_records(node.clock().wall()).await;
            node.keep_forward_secrecy_records(&umsh_node::PfsSessionRecord::encode_all(&records));
        }
        // What a frame carries changes with the groups held and with how
        // the device node is set up, so it is measured again on each tick
        // and whenever a group's key arrives.
        let mut measure = false;
        // A group joined elsewhere is listed by its short group ID; its key
        // is the device node's.
        if node.misses_group_keys() {
            let mut keys = Vec::new();
            mesh.for_each_group(&mut |key| keys.push(*key)).await;
            node.learn_group_keys(&keys);
            measure = true;
        }
        node.service();
        if node.clock().now_ms() >= tick_at {
            node.tick();
            tick_at = node.clock().now_ms() + TICK_MS;
            measure = true;
        }
        if measure {
            for query in node.budget_queries() {
                let budget = payload_budget(mesh, &query).await;
                node.learn_budget(query.conversation(), budget);
            }
        }
        if node.has_events() {
            notify();
        }
        while let Some(command) = node.command() {
            if let Some(arrival) = execute(node, mesh, command).await {
                node.arrive(arrival);
            }
        }
        // Until the device node is full; word of a frame sent makes room.
        while let Some(departure) = node.depart() {
            let sent = transmit(mesh, &departure).await;
            if !node.departed(departure, sent) {
                break;
            }
        }
        if node.has_events() {
            notify();
        }
        let wake_at = node.meet_deadline().map_or(tick_at, |at| at.min(tick_at));
        select3(inbox.ready.wait(), node.work(), sleep_until(wake_at)).await;
    }
}

/// Carries out `command`. One the device node cannot take now is dropped:
/// each is asked for again as easily as it was asked for. A session with
/// forward secrecy that cannot be asked for is reported, as one refused
/// later would be.
async fn execute<P: LocalPort, S: ChatStore, M: MacBackend>(
    node: &CommunicatorNode<P, S>,
    mesh: &LocalNode<M>,
    command: Command,
) -> Option<Arrival> {
    match command {
        Command::Ping {
            peer,
            options,
            report,
        } => {
            let sent = match mesh.peer(peer).await {
                Ok(connection) if report => connection
                    .ping_with_report(PING_PADDING, &options)
                    .await
                    .is_ok(),
                Ok(connection) => connection.ping(PING_PADDING, &options).await.is_ok(),
                Err(_) => false,
            };
            // One that never went has no answer to wait for.
            if !sent {
                return Some(Arrival::PingTimeout { peer });
            }
        }
        Command::StartSecrecy { peer, options } => match start_secrecy(mesh, &peer, &options).await
        {
            // Straight to the chats, never as an arrival: a ticket stays on
            // the task that sent its frame.
            Ok(ticket) => node.secrecy_asked(peer, ticket),
            Err(why) => {
                return Some(Arrival::Secrecy {
                    peer,
                    change: Secrecy::Failed(why),
                });
            }
        },
        Command::ReadSecrecy { peer } => {
            return Some(Arrival::SecrecyRead {
                peer,
                read: read_secrecy(mesh, &peer).await,
            });
        }
        Command::EndSecrecy { peer, options } => end_secrecy(mesh, &peer, &options).await,
        Command::AskPeer { peer, options } => {
            if let Ok(connection) = mesh.peer(peer).await {
                _ = connection.request_identity(&options).await;
            }
        }
        Command::AskGroup {
            group,
            hint,
            options,
        } => ask_group(mesh, &group, &hint, &options).await,
        Command::AskNeighbors {
            repeater,
            nonce,
            cursor,
            way,
        } => {
            // By full key, in case the repeater has not registered us; and
            // along a route given, flooding no further, as a ping along
            // one does.
            let options = SendOptions::default().with_full_source();
            let options = match way {
                AskWay::Routed => Some(options),
                // Given even when empty: no route at all would let the MAC
                // send by the route it holds, and an empty one is direct.
                AskWay::Along(route) => options
                    .try_with_source_route(&route)
                    .ok()
                    .map(|options| options.with_trace().with_route_slack(0)),
                AskWay::Here => {
                    return own_neighbors(mesh, repeater, nonce, cursor.as_deref()).await;
                }
            };
            if let (Some(options), Ok(connection)) = (options, mesh.peer(repeater).await) {
                _ = connection
                    .request_peer_repeaters(nonce, cursor.as_deref(), &options)
                    .await;
            }
        }
        Command::AskRepeater { hint, route } => {
            let filter = umsh_node::IdentityFilter {
                hint_prefix: Some(&hint.0),
                ..Default::default()
            };
            _ = mesh.request_identities(&filter, &route).await;
        }
        Command::AskPastRepeater { hint, repeater } => {
            if let Some(route) = route_past(mesh, &repeater).await {
                let filter = umsh_node::IdentityFilter {
                    hint_prefix: Some(&hint.0),
                    ..Default::default()
                };
                _ = mesh.request_identities(&filter, &route).await;
            }
        }
        Command::Discover {
            filter,
            ready_at_ms,
        } => {
            // No route: only those in direct range hear it.
            if mesh
                .request_identities(&identity_filter(filter), &[])
                .await
                .is_err()
            {
                return Some(Arrival::Undiscovered { ready_at_ms });
            }
        }
        Command::ReadRoute { peer } => return Some(read_route(mesh, peer, false).await),
        Command::ResetRoute { peer } => {
            mesh.clear_peer_route(&peer).await;
            return Some(read_route(mesh, peer, true).await);
        }
        Command::AdoptRoute { peer } => {
            mesh.adopt_learned_peer_route(&peer).await;
            return Some(read_route(mesh, peer, true).await);
        }
        Command::HoldRoute {
            peer,
            hints,
            flood_hops,
            hold_ms,
        } => {
            // The MAC holds routes to its registered peers alone, so the
            // peer is registered first; one it has no room for is read
            // back unheld.
            if mesh.peer(peer).await.is_ok() {
                let route = if hints.is_empty() {
                    CachedRoute::Direct
                } else {
                    CachedRoute::Source(hints)
                };
                mesh.hold_peer_route(&peer, route, flood_hops, u64::from(hold_ms))
                    .await;
            }
            return Some(read_route(mesh, peer, true).await);
        }
        #[cfg(feature = "software-crypto")]
        Command::OpenMeet => return Some(Arrival::MeetOpened(mesh.open_meet().await.ok())),
        // One that cannot go is as good as lost on the air: the exchange
        // times out.
        #[cfg(feature = "software-crypto")]
        Command::SendMeet { to, frame, last } => {
            _ = mesh.send_meet(to.as_ref(), &frame, last).await
        }
        #[cfg(feature = "software-crypto")]
        Command::CloseMeet => mesh.close_meet().await,
    }
    None
}

/// A page of the repeaters this device hears, from `cursor` on, written
/// as a repeater answering `nonce` would write it, so that it is read as one.
/// Its cursor is the place the next page starts.
async fn own_neighbors<M: MacBackend>(
    mesh: &LocalNode<M>,
    own: PublicKey,
    nonce: u16,
    cursor: Option<&[u8]>,
) -> Option<Arrival> {
    use umsh_node::mac_command::{PeerRepeaterEntry, PeerRepeatersResponseBuilder};
    let peers = mesh.peer_repeaters().await;
    let start = cursor
        .and_then(<[u8]>::first)
        .map_or(0, |&at| usize::from(at));
    let mut page = PeerRepeatersResponseBuilder::new(NEIGHBORS_BODY)
        .nonce(nonce)
        .total(u8::try_from(peers.len()).unwrap_or(u8::MAX))
        .reserve_cursor(1);
    let mut next = start;
    for peer in peers.iter().skip(start) {
        let entry = PeerRepeaterEntry {
            hint: &peer.hint,
            name: peer.name.as_deref(),
            rssi_snr: peer.rssi_dbm.zip(peer.snr),
            last_heard_min: peer.last_heard_min,
            location: peer.location,
            regions: &[],
        };
        // One too large for a page is passed over, as a repeater does.
        match page.try_push(&entry) {
            Ok(false) => break,
            Ok(true) | Err(_) => next += 1,
        }
    }
    if next < peers.len() {
        page = page.cursor(&[u8::try_from(next).unwrap_or(u8::MAX)]);
    }
    let body = NeighborsBody::from_slice(&page.build().ok()?).ok()?;
    Some(Arrival::Neighbors {
        repeater: own,
        body,
    })
}

/// The route an ask goes down to be heard by the nodes in earshot of
/// `repeater`: the repeaters the device node's next send to it would take,
/// then `repeater` itself, which forwards the ask one hop on. `None` when
/// that route names no repeaters to steer by, a flood past direct range or
/// none at all, or has no room for one more.
async fn route_past<M: MacBackend>(
    mesh: &LocalNode<M>,
    repeater: &PublicKey,
) -> Option<Vec<RepeaterHint>> {
    let mut route: Vec<RepeaterHint> = match mesh.peer_route_status(repeater).await?.route? {
        // A flood that spent no budget came straight off its transmitter.
        CachedRoute::Direct | CachedRoute::Flood { flood_hops: 0, .. } => Vec::new(),
        CachedRoute::Source(hints) => hints.iter().copied().collect(),
        CachedRoute::Flood { .. } => return None,
    };
    if route.len() >= CachedRoute::MAX_HINTS {
        return None;
    }
    route.push(repeater.repeater_hint());
    Some(route)
}

/// The route the device node holds to `peer`, read back after a change to
/// it when `changed`.
async fn read_route<M: MacBackend>(mesh: &LocalNode<M>, peer: PublicKey, changed: bool) -> Arrival {
    let status = mesh.peer_route_status(&peer).await;
    Arrival::Route {
        peer,
        changed,
        confirmed_age_ms: status.as_ref().and_then(|status| status.confirmed_age_ms),
        held: status.as_ref().and_then(|status| {
            Some(HeldRoute {
                remaining_ms: status.hold_remaining_ms?,
                flood_hops: status.hold_flood_hops.unwrap_or(0),
                fallback_acks: status.fallback_acks,
                learned: status.candidate.as_ref().map(Learned::of),
            })
        }),
        route: status.and_then(|status| status.route),
    }
}

/// Asks `peer` for a session with forward secrecy. Returns the request's
/// ticket, or why it did not go.
#[cfg(feature = "software-crypto")]
async fn start_secrecy<M: MacBackend>(
    mesh: &LocalNode<M>,
    peer: &PublicKey,
    options: &SendOptions,
) -> Result<SendProgressTicket, PfsFailure> {
    let connection = mesh
        .peer(*peer)
        .await
        .map_err(|error| error.pfs_failure())?;
    connection
        .request_pfs(umsh_node::DEFAULT_PFS_SESSION_MINUTES, options)
        .await
        .map_err(|error| error.pfs_failure())
}

#[cfg(feature = "software-crypto")]
async fn read_secrecy<M: MacBackend>(mesh: &LocalNode<M>, peer: &PublicKey) -> SecrecyRead {
    use umsh_node::PfsPhase;
    let view = mesh.pfs_view(peer).await;
    let (starting, active_ms, requested_here) = match view.phase {
        PfsPhase::None => (false, None, false),
        PfsPhase::Requested => (true, None, true),
        PfsPhase::Answered => (true, None, false),
        PfsPhase::Active {
            remaining_ms,
            requested_here,
        } => (false, Some(remaining_ms), requested_here),
    };
    SecrecyRead {
        starting,
        active_ms,
        requested_here,
        retired: view.retired.map(|retired| retired.remaining_ms),
    }
}

#[cfg(feature = "software-crypto")]
async fn end_secrecy<M: MacBackend>(mesh: &LocalNode<M>, peer: &PublicKey, options: &SendOptions) {
    if let Ok(connection) = mesh.peer(*peer).await {
        _ = connection.end_pfs(options).await;
    }
}

/// Forward secrecy is the software crypto back end's alone.
#[cfg(not(feature = "software-crypto"))]
async fn start_secrecy<M: MacBackend>(
    _mesh: &LocalNode<M>,
    _peer: &PublicKey,
    _options: &SendOptions,
) -> Result<SendProgressTicket, PfsFailure> {
    Err(PfsFailure::Other)
}

#[cfg(not(feature = "software-crypto"))]
async fn read_secrecy<M: MacBackend>(_mesh: &LocalNode<M>, _peer: &PublicKey) -> SecrecyRead {
    SecrecyRead::default()
}

#[cfg(not(feature = "software-crypto"))]
async fn end_secrecy<M: MacBackend>(
    _mesh: &LocalNode<M>,
    _peer: &PublicKey,
    _options: &SendOptions,
) {
}

#[cfg(feature = "software-crypto")]
async fn ask_group<M: MacBackend>(
    mesh: &LocalNode<M>,
    group: &GroupKey,
    hint: &NodeHint,
    options: &SendOptions,
) {
    if let Some(bound) = mesh.bound_group(&umsh_node::Group::private(*group, "")) {
        _ = bound.request_identity(hint, options).await;
    }
}

/// Groups are sealed by the software crypto back end alone.
#[cfg(not(feature = "software-crypto"))]
async fn ask_group<M: MacBackend>(
    _mesh: &LocalNode<M>,
    _group: &GroupKey,
    _hint: &NodeHint,
    _options: &SendOptions,
) {
}

#[cfg(test)]
mod tests {
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;

    use super::*;

    #[test]
    fn a_full_inbox_counts_what_it_drops() {
        let inbox = Inbox::<NoopRawMutex>::new();
        let peer = PublicKey([7; 32]);
        for _ in 0..INBOX_FRAMES + 2 {
            inbox.push(Arrival::PingTimeout { peer });
        }
        assert_eq!(
            inbox.drops(),
            InboxDrops {
                texts: 0,
                others: 2
            }
        );
        let mut held = 0;
        while inbox.take().is_some() {
            held += 1;
        }
        assert_eq!(held, INBOX_FRAMES);
    }

    /// Each Discover nearby choice asks the nodes it names, and never by
    /// hint: one that names nobody asks everyone in range.
    #[test]
    fn each_discover_choice_asks_whom_it_names() {
        let asked = |filter| {
            let asked = identity_filter(filter);
            assert_eq!(asked.hint_prefix, None);
            (asked.role, asked.capabilities)
        };
        assert_eq!(asked(DiscoverFilter::All), (None, None));
        assert_eq!(
            asked(DiscoverFilter::Repeaters),
            (None, Some(NodeCapabilities::REPEATER))
        );
        assert_eq!(
            asked(DiscoverFilter::ChatDevices),
            (Some(NodeRole::Chat), None)
        );
        assert_eq!(
            asked(DiscoverFilter::Trackers),
            (Some(NodeRole::Tracker), None)
        );
        assert_eq!(
            asked(DiscoverFilter::Sensors),
            (Some(NodeRole::Sensor), None)
        );
    }
}
