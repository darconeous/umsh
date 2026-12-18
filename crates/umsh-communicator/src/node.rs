//! The node behind a communicator's interface.
//!
//! Two halves: the device's settings through its own ULCP session
//! ([`Settings`]), and the chats, which the device node's received frames
//! feed and whose frames it sends (see [`crate::task`]).

use core::cell::{Cell, RefCell, RefMut};
use core::future::poll_fn;
use core::task::Poll;

use embassy_sync::waitqueue::WakerRegistration;

use umsh_core::{GroupKey, PublicKey, RepeaterHint};
use umsh_text::ConversationKey;
use umsh_text::chat::Seeds;
use umsh_text::node_adapter::{BudgetQuery, Departure, Sent};
use umsh_ulcp::profiles::VETTED;
use umsh_ulcp_admin::LocalPort;
use umsh_ux_communicator::avatar::AvatarStyle;
use umsh_ux_communicator::heapless::{String, Vec};
#[cfg(feature = "directional")]
use umsh_ux_communicator::model::Directions;
use umsh_ux_communicator::model::{
    About, ChatId, ChatSummary, Chats, ClockSettings, ClockSource, ContactUri, Details,
    DiscoverFilter, EventQueue, Filters, Forwarding, GroupChats, GroupEntry, Heard, HintRead,
    Invite, KeyboardSettings, KnownRepeater, LearnedRoute, LimitsLevel, Listed, Listing, MAX_HEARD,
    MAX_HINT_READS, MAX_KNOWN, MAX_PATH, MAX_PLACED, MeetState, Member, Message, MessageId,
    NearbyId, Neighbor, Node, NodeEvent, PeerDetail, PeerEntry, PeerId, PeerRoute, PeerSummary,
    PingView, PlaceId, Placed, RadioSettings, Reaction, Repeater, Revisable, SecrecyView, Setting,
    ShareUri, Shareable, Statistics, WifiReading, WifiSecurity, meters_between,
};
#[cfg(feature = "limits")]
use umsh_ux_communicator::model::{Administrator, Limits, Unlock};
use umsh_ux_communicator::picker::RecentText;
use umsh_ux_communicator::text::TextHeap;

use crate::chat::{Chats as ChatHalf, Gathered, GroupCrypto, Joined, short_age};
#[cfg(feature = "software-crypto")]
use crate::meet::Meeting;
use crate::memory::MemoryStore;
use crate::record::StoreError;
use crate::settings::Settings;
use crate::store::ChatStore;
use crate::task::{Arrival, AskWay, Command};

/// Where whom the chats accept is told: the long-term keys, each once.
pub type PublishAccepted = fn(&[[u8; 32]]);

/// How many events wait for the interface before they collapse into a
/// resync.
const EVENTS: usize = 16;

/// The board's clocks, as the node reads them.
pub trait Clock {
    /// Milliseconds on the board's monotonic clock.
    fn now_ms(&self) -> u64;
    /// The time in Unix seconds, once it is known.
    fn wall(&self) -> Option<u32>;
    /// Where the time came from, and when on [`Clock::now_ms`], while it
    /// is known.
    fn source(&self) -> Option<(ClockSource, u64)> {
        None
    }
}

/// A communicator's node, over the device's own ULCP session reached
/// through `P`, keeping its chats in `S`.
///
/// Every method borrows the node for the length of the call and no
/// longer, so the interface and the board's tasks can share it on one
/// executor.
pub struct CommunicatorNode<P, S = MemoryStore> {
    settings: RefCell<Settings<P>>,
    chats: RefCell<ChatHalf<S>>,
    /// The saved peers in the order the list shows them, as of the last
    /// [`Node::sort_peers`].
    peer_order: RefCell<alloc::vec::Vec<PeerId>>,
    /// The nodes heard but not saved in the order the list shows them, as
    /// of the last [`Node::sort_peers`].
    heard_order: RefCell<alloc::vec::Vec<PeerId>>,
    /// The known repeaters of the last [`Node::gather_known`].
    known: RefCell<Vec<KnownRepeater, MAX_KNOWN>>,
    /// The nodes placed, as of the last [`Node::sort_placed`].
    places: RefCell<Places>,
    /// The last node [`Node::locate`] found outside them (or found
    /// nowhere), until what places nodes changes.
    located: RefCell<Option<Located>>,
    /// Add peer's contact exchange.
    #[cfg(feature = "software-crypto")]
    meeting: RefCell<Meeting>,
    /// The Meet open, or last closed, completed an exchange in person:
    /// closing it leaves the peer it admitted to be saved.
    #[cfg(feature = "limits")]
    met: Cell<bool>,
    events: RefCell<EventQueue<EVENTS>>,
    clock: &'static dyn Clock,
    /// What the chats start with, once the device identity is known.
    seeds: Seeds,
    /// Told whom the chats accept each time that may have changed.
    accepted: Cell<Option<PublishAccepted>>,
    /// The chats have frames for the device node.
    work: Cell<bool>,
    worker: RefCell<WakerRegistration>,
}

impl<P: LocalPort, S: ChatStore> CommunicatorNode<P, S> {
    /// A node whose messages' text is kept on `heap`. Its chats start as
    /// the device identity once the device reports it, from `seeds`, which
    /// are random.
    pub fn new(
        port: P,
        store: S,
        crypto: GroupCrypto,
        heap: TextHeap,
        clock: &'static dyn Clock,
        seeds: Seeds,
    ) -> Self {
        Self {
            settings: RefCell::new(Settings::new(port)),
            chats: RefCell::new(ChatHalf::new(store, crypto, heap)),
            peer_order: RefCell::new(alloc::vec::Vec::new()),
            heard_order: RefCell::new(alloc::vec::Vec::new()),
            known: RefCell::new(Vec::new()),
            places: RefCell::new(Places::default()),
            located: RefCell::new(None),
            #[cfg(feature = "software-crypto")]
            meeting: RefCell::new(Meeting::new()),
            #[cfg(feature = "limits")]
            met: Cell::new(false),
            events: RefCell::new(EventQueue::new()),
            clock,
            seeds,
            accepted: Cell::new(None),
            work: Cell::new(false),
            worker: RefCell::new(WakerRegistration::new()),
        }
    }

    pub fn clock(&self) -> &'static dyn Clock {
        self.clock
    }

    /// Tells `publish` whom the chats accept—their saved and aliased
    /// peers, and those of their accepted chats—once they start, and
    /// again before any change to it returns: the device node declines
    /// strangers by it.
    pub fn publish_accepted(&self, publish: PublishAccepted) {
        self.accepted.set(Some(publish));
        self.with_chats(|chats, _, _, _| chats.resync_acceptance());
    }

    /// Strangers' text frames the chats dropped while refusing them.
    pub fn strangers_refused(&self) -> u32 {
        self.chats.borrow().refused()
    }

    /// What the device node keeps here of its sessions with forward
    /// secrecy, as [`umsh_node::PfsSessionRecord::encode_all`] wrote it.
    pub fn forward_secrecy_records(&self) -> alloc::vec::Vec<u8> {
        self.chats.borrow().forward_secrecy_records()
    }

    /// Keeps `records` as the device node's sessions with forward secrecy.
    pub(crate) fn keep_forward_secrecy_records(&self, records: &[u8]) {
        self.chats
            .borrow_mut()
            .keep_forward_secrecy_records(records);
    }

    /// Sets this board's model id (`boards.json`), which a contact exchange
    /// shows the devices nearby.
    pub fn set_model(&self, model: u16) {
        #[cfg(feature = "software-crypto")]
        self.meeting.borrow_mut().set_model(model);
        #[cfg(not(feature = "software-crypto"))]
        let _ = model;
    }

    /// Whether the chats have started.
    pub fn started(&self) -> bool {
        self.chats.borrow().started()
    }

    /// Hands the device what is waiting and takes in what it sent. The
    /// board calls this after the interface has taken an input, whenever
    /// the port has something, and at [`CommunicatorNode::next_deadline`].
    ///
    /// The chats start here, as the device identity, as soon as the
    /// device has reported it, and hold the device's groups from then
    /// on.
    pub fn pump(&self) {
        let now_ms = self.clock.now_ms();
        let mut events = self.events.borrow_mut();
        let mut push = |event| events.push(event);
        let mut settings = self.settings.borrow_mut();
        settings.pump(now_ms, &mut push);
        if !settings.primed() {
            return;
        }
        let mut chats = self.chats.borrow_mut();
        if !chats.started()
            && let Some(key) = settings.key()
        {
            chats.start(PublicKey(*key), self.seeds, now_ms, &mut push);
            // Ready for its code, which reads it afresh as it opens.
            settings.read_contact();
        }
        chats.hold(settings.groups(), &mut push);
        for short_id in settings.take_refused_joins() {
            chats.let_go(short_id, &mut push);
        }
        chats.hold_peers(&settings.peers(), &mut push);
        chats.set_handle(&settings.device_name());
        hold_policy(&mut chats, &settings);
        chats.sync_acceptance(self.accepted.get(), now_ms, self.clock.wall(), &mut push);
    }

    /// Takes what the device node received for the chats.
    pub fn arrive(&self, arrival: Arrival) {
        #[cfg(feature = "software-crypto")]
        let arrival = match arrival {
            Arrival::Meet {
                from,
                broadcast,
                rssi,
                body,
            } => {
                let now_ms = self.clock.now_ms();
                return self.with_meeting(|meeting, events| {
                    meeting.hear(now_ms, from, broadcast, rssi, &body, events)
                });
            }
            Arrival::MeetOpened(session) => {
                let now_ms = self.clock.now_ms();
                return self
                    .with_meeting(|meeting, events| meeting.opened(now_ms, session, events));
            }
            arrival => arrival,
        };
        self.with_chats(|chats, now_ms, time, events| match arrival {
            Arrival::Text(inbound) => chats.receive(inbound, now_ms, time, events),
            Arrival::Neighbors { repeater, body } => {
                chats.neighbors_page(repeater, &body, now_ms, events)
            }
            Arrival::Identity {
                key,
                identity,
                payload,
                update,
                rx,
            } => {
                chats.identify(key, &identity, &payload, update, &rx, now_ms, time, events);
            }
            Arrival::Pong {
                peer,
                round_trip_ms,
                rx,
                signal,
                truncated,
                flooded,
                forward,
                retried,
            } => chats.pong(
                peer,
                round_trip_ms,
                &rx,
                &signal,
                truncated,
                flooded,
                forward,
                retried,
                now_ms,
                events,
            ),
            Arrival::PingTimeout { peer } => chats.ping_timed_out(peer, now_ms, events),
            Arrival::Undiscovered { ready_at_ms } => chats.undiscovered(ready_at_ms, events),
            Arrival::Route {
                peer,
                route,
                confirmed_age_ms,
                held,
                changed,
            } => chats.route_read(peer, route, confirmed_age_ms, held, changed, now_ms, events),
            Arrival::Secrecy { peer, change } => chats.secrecy(peer, change, now_ms, time, events),
            Arrival::SecrecyRead { peer, read } => chats.secrecy_read(peer, read, now_ms, events),
            #[cfg(feature = "software-crypto")]
            Arrival::Meet { .. } | Arrival::MeetOpened(_) => {}
        });
    }

    /// Whether the chats wait on the device node for a group's key: the
    /// device lists a group by its short group ID alone.
    pub fn misses_group_keys(&self) -> bool {
        self.chats.borrow().misses_keys()
    }

    /// Takes `keys`, those of the device node's groups.
    pub fn learn_group_keys(&self, keys: &[GroupKey]) {
        self.with_chats(|chats, _, _, events| {
            for key in keys {
                chats.learn_key(*key, events);
            }
        });
    }

    /// The frames the device node is to measure for the chats; answer each
    /// with [`CommunicatorNode::learn_budget`].
    pub fn budget_queries(&self) -> alloc::vec::Vec<BudgetQuery> {
        self.chats.borrow().budget_queries()
    }

    /// Takes what the device node measured one frame to `conversation` to
    /// carry, `None` when it could not.
    pub fn learn_budget(&self, conversation: ConversationKey, budget: Option<usize>) {
        self.with_chats(|chats, _, _, events| chats.learn_budget(conversation, budget, events));
    }

    /// The longest message `chat` takes, in octets.
    pub fn max_body_len(&self, chat: ChatId) -> Option<usize> {
        self.chats.borrow().max_body_len(chat)
    }

    /// What the chats ask of the device node next, besides sending frames.
    pub fn command(&self) -> Option<Command> {
        #[cfg(feature = "software-crypto")]
        if let Some(command) = self.meeting.borrow_mut().command() {
            return Some(command);
        }
        self.chats.borrow_mut().command()
    }

    /// Advances the chats' timers.
    pub fn tick(&self) {
        self.with_chats(|chats, now_ms, time, events| chats.tick(now_ms, time, events));
    }

    /// Takes the word on the chats' frames in flight, and keeps the
    /// contact exchange's deadlines.
    pub fn service(&self) {
        self.with_chats(|chats, now_ms, time, events| chats.service(now_ms, time, events));
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            self.with_meeting(|meeting, events| meeting.tick(now_ms, events));
        }
    }

    /// When [`CommunicatorNode::service`] next has a contact-exchange
    /// deadline to keep.
    pub fn meet_deadline(&self) -> Option<u64> {
        #[cfg(feature = "software-crypto")]
        return self.meeting.borrow().deadline();
        #[cfg(not(feature = "software-crypto"))]
        None
    }

    /// The chats' next frame for the device node, or `None` while nothing
    /// may go. Send it with [`umsh_text::node_adapter::transmit`], then
    /// hand back how that went to [`CommunicatorNode::departed`].
    pub fn depart(&self) -> Option<Departure> {
        self.with_chats(|chats, now_ms, time, events| chats.depart(now_ms, time, events))
    }

    /// Takes how the device node took a frame. Returns whether it has room
    /// for more.
    pub fn departed(&self, departure: Departure, sent: Sent) -> bool {
        self.with_chats(|chats, now_ms, time, events| {
            chats.departed(departure, sent, now_ms, time, events)
        })
    }

    /// Takes `ticket` as the request for a session with forward secrecy
    /// the device node just sent `peer`: what waits on that session shows
    /// how it goes.
    pub fn secrecy_asked(&self, peer: PublicKey, ticket: umsh_node::SendProgressTicket) {
        self.chats.borrow_mut().secrecy_asked(peer, ticket);
    }

    /// Waits until the interface has given the chats something to send.
    pub async fn work(&self) {
        poll_fn(|cx| {
            if self.work.take() {
                return Poll::Ready(());
            }
            self.worker.borrow_mut().register(cx.waker());
            Poll::Pending
        })
        .await;
    }

    fn wake(&self) {
        self.work.set(true);
        self.worker.borrow_mut().wake();
    }

    /// Runs `f` with the chats, the time, and the event queue.
    fn with_chats<R>(
        &self,
        f: impl FnOnce(&mut ChatHalf<S>, u64, Option<u32>, &mut dyn FnMut(NodeEvent)) -> R,
    ) -> R {
        let (mut chats, mut events) = self.chat_half();
        let now_ms = self.clock.now_ms();
        let time = self.clock.wall();
        let mut push = |event| events.push(event);
        let result = f(&mut chats, now_ms, time, &mut push);
        // Whom the chats accept is current before any change to it
        // returns, so that a reply to what was just accepted is taken.
        chats.sync_acceptance(self.accepted.get(), now_ms, time, &mut push);
        result
    }

    /// The chats, their alert setting brought up to date, and the event
    /// queue: what [`with_chats`](Self::with_chats) hands its many callers,
    /// borrowed out of line so they share one copy of the borrows.
    #[inline(never)]
    fn chat_half(&self) -> (RefMut<'_, ChatHalf<S>>, RefMut<'_, EventQueue<EVENTS>>) {
        let events = self.events.borrow_mut();
        let mut chats = self.chats.borrow_mut();
        hold_policy(&mut chats, &self.settings.borrow());
        (chats, events)
    }

    /// Runs `f` with the contact exchange and the event queue, then takes
    /// in the contact an exchange it completed brought.
    #[cfg(feature = "software-crypto")]
    fn with_meeting(
        &self,
        f: impl FnOnce(&mut Meeting, &mut dyn FnMut(NodeEvent)) -> Option<umsh_node::meet::Exchanged>,
    ) {
        let theirs = {
            let mut events = self.events.borrow_mut();
            f(&mut self.meeting.borrow_mut(), &mut |event| {
                events.push(event)
            })
        };
        if let Some(theirs) = theirs {
            // Met in person: the interface may save them, once, while the
            // peers are limited.
            #[cfg(feature = "limits")]
            {
                self.settings.borrow_mut().admit(Some(theirs.key.0));
                self.met.set(true);
            }
            let member = self.with_chats(|chats, now_ms, time, events| {
                chats.exchanged(
                    theirs.key,
                    &theirs.identity,
                    &theirs.payload,
                    theirs.signed,
                    now_ms,
                    time,
                    events,
                )
            });
            let mut events = self.events.borrow_mut();
            self.meeting
                .borrow_mut()
                .exchanged_with(member, &mut |event| events.push(event));
        }
        if self.meeting.borrow().has_commands() {
            self.wake();
        }
    }

    /// The node identity payload a contact exchange sends: the device's
    /// own, signed, or failing that the name alone, unsigned.
    #[cfg(feature = "software-crypto")]
    fn own_identity(&self) -> alloc::vec::Vec<u8> {
        use umsh_node::{NodeCapabilities, NodeIdentityPayload, NodeRole};

        let settings = self.settings.borrow();
        if let Some(signed) = settings.contact() {
            return signed.to_vec();
        }
        let name = settings.device_name();
        let payload = NodeIdentityPayload {
            role: NodeRole::Chat,
            capabilities: NodeCapabilities::TEXT_MESSAGES,
            name: (!name.is_empty()).then(|| name.as_str().into()),
            location: None,
            altitude_m: None,
            timestamp: None,
            supported_regions: None,
            nonce: None,
            signature: None,
        };
        let mut buf = [0u8; crate::record::IDENTITY_MAX];
        payload
            .encode(&mut buf)
            .map_or_else(|_| alloc::vec::Vec::new(), |len| buf[..len].to_vec())
    }

    /// Whether events wait for the interface.
    pub fn has_events(&self) -> bool {
        !self.events.borrow().is_empty()
    }

    /// When [`CommunicatorNode::pump`] next has work of its own.
    pub fn next_deadline(&self) -> Option<u64> {
        self.settings.borrow().next_deadline()
    }

    /// The saved peers, most recently heard first.
    pub fn peers(&self) -> alloc::vec::Vec<PeerSummary> {
        self.chats
            .borrow()
            .peers(self.clock.now_ms(), self.clock.wall())
    }

    /// Whether every setting has been read from the device once.
    pub fn primed(&self) -> bool {
        self.settings.borrow().primed()
    }

    /// Runs `f` with the port, such as to wait on it.
    pub fn with_port<R>(&self, f: impl FnOnce(&P) -> R) -> R {
        f(self.settings.borrow().port())
    }

    /// The device's lists as the store keeps them, laid out in `out`
    /// (see [`ChatStore::device_lists`]): what the board's device session
    /// starts from, and so the settings too.
    pub fn device_lists<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError> {
        let lists = self.chats.borrow().store().device_lists(out)?;
        self.settings.borrow_mut().know_lists(lists);
        Ok(lists)
    }

    /// The store keeps `record` as the device's lists, or forgets them
    /// with `None`, as the board's device session asks.
    pub fn keep_device_lists(&self, record: Option<&[u8]>) -> Result<(), StoreError> {
        self.settings.borrow_mut().know_lists(record);
        self.chats
            .borrow_mut()
            .store_mut()
            .keep_device_lists(record)
    }

    /// Asks the device to hold the group a join here holds already, and
    /// lets it go if it cannot be asked.
    fn joined(&self, joined: Option<Joined>) -> Option<ChatSummary> {
        let (summary, join) = joined?;
        if let Some((key, short_id)) = join
            && !self.settings.borrow_mut().join_group(&key.0, short_id)
        {
            self.with_chats(|chats, _, _, events| chats.let_go(short_id, events));
            return None;
        }
        Some(summary)
    }

    fn change(&self, setting: Setting, change: impl FnOnce(&mut Settings<P>) -> bool) {
        if !change(&mut self.settings_mut()) {
            self.refused(setting);
        }
    }

    /// The settings to change, borrowed out of line so the many changes
    /// share one copy of the borrow.
    #[inline(never)]
    fn settings_mut(&self) -> RefMut<'_, Settings<P>> {
        self.settings.borrow_mut()
    }

    /// Every node the map can place, unprojected.
    fn gather_places(&self, now_ms: u64) -> alloc::vec::Vec<Gathered> {
        let me = self.settings.borrow().key().copied();
        self.chats
            .borrow()
            .gather_places(me.as_ref(), now_ms, self.clock.wall())
    }

    /// A node placed, as the map shows it now: how long ago it was heard,
    /// gathered `at_ms`, and how it is heard now, which it may have been
    /// since.
    fn shown(&self, entry: &PlacedEntry, at_ms: u64) -> Placed {
        let now_ms = self.clock.now_ms();
        let since = u32::try_from(now_ms.saturating_sub(at_ms) / 1_000).unwrap_or(u32::MAX);
        let mut placed = entry.placed.clone();
        let mut age_s = entry.age_s.map(|age| age.saturating_add(since));
        if let Some(key) = &entry.key
            && let Some(link) = self.chats.borrow().link_now(key, now_ms)
        {
            age_s = Some(age_s.map_or(link.age_s, |age| age.min(link.age_s)));
            placed.hops = link.hops;
            placed.bars = link.bars;
        }
        placed.heard = age_s.map(short_age).unwrap_or_default();
        placed
    }

    /// Whether what limits at `level` cover needs the PIN now: if so, the
    /// interface hears [`Setting::Limits`] refused, and nothing changes.
    #[cfg(feature = "limits")]
    fn limited(&self, level: umsh_ux_communicator::model::LimitsLevel) -> bool {
        let limited = self.settings.borrow().limited(level);
        if limited {
            self.refused(Setting::Limits);
        }
        limited
    }

    #[cfg(not(feature = "limits"))]
    fn limited(&self, _level: umsh_ux_communicator::model::LimitsLevel) -> bool {
        false
    }

    /// Whether `key` may be saved now: if not, the interface hears
    /// [`Setting::Limits`] refused.
    fn may_save(&self, key: &[u8; 32]) -> bool {
        #[cfg(feature = "limits")]
        if !self.settings.borrow().may_save(key) {
            self.refused(Setting::Limits);
            return false;
        }
        let _ = key;
        true
    }

    #[cold]
    fn refused(&self, setting: Setting) {
        self.events
            .borrow_mut()
            .push(NodeEvent::SettingRefused(setting));
    }
}

impl<P: LocalPort, S: ChatStore> Node for CommunicatorNode<P, S> {
    fn next_event(&self) -> Option<NodeEvent> {
        let event = self.events.borrow_mut().pop();
        if matches!(event, Some(NodeEvent::PlacesChanged | NodeEvent::Resync)) {
            self.located.take();
        }
        event
    }

    // ─── Chats ───────────────────────────────────────────────────────

    fn chats(&self, chats: &mut Chats) {
        self.chats.borrow().chats(chats);
    }

    fn chat(&self, chat: ChatId) -> Option<ChatSummary> {
        self.chats.borrow().chat(chat)
    }

    fn chat_count(&self) -> usize {
        self.chats.borrow().chat_count()
    }

    fn chat_at(&self, index: usize) -> Option<ChatId> {
        self.chats.borrow().chat_at(index)
    }

    fn request_count(&self) -> usize {
        self.chats.borrow().request_count()
    }

    fn request_at(&self, index: usize) -> Option<ChatId> {
        self.chats.borrow().request_at(index)
    }

    fn accept_chat(&self, chat: ChatId) {
        // A request is a stranger's, and only saved peers are taken up.
        if self.limited(LimitsLevel::Supervised) {
            return;
        }
        self.with_chats(|chats, _, _, events| chats.accept_chat(chat, events));
    }

    fn decline_chat(&self, chat: ChatId) {
        self.with_chats(|chats, _, _, events| chats.decline_chat(chat, events));
    }

    fn unread_chats(&self) -> usize {
        self.chats.borrow().unread_chats()
    }

    fn group_chats(&self, chats: &mut GroupChats) {
        self.chats.borrow().group_chats(chats);
    }

    fn sort_peers(&self) {
        let order = self.peers().iter().map(|peer| peer.id).collect();
        *self.peer_order.borrow_mut() = order;
        let heard = self
            .chats
            .borrow()
            .heard_nodes(self.clock.now_ms(), self.clock.wall());
        *self.heard_order.borrow_mut() = heard;
    }

    fn peer_count(&self) -> usize {
        self.peer_order.borrow().len()
    }

    fn peer_at(&self, index: usize) -> Option<PeerId> {
        self.peer_order.borrow().get(index).copied()
    }

    fn heard_count(&self) -> usize {
        self.heard_order.borrow().len()
    }

    fn heard_at(&self, index: usize) -> Option<PeerId> {
        self.heard_order.borrow().get(index).copied()
    }

    fn discover(&self, filter: DiscoverFilter) -> bool {
        let asked =
            self.with_chats(|chats, now_ms, _, events| chats.discover(filter, now_ms, events));
        if asked {
            self.wake();
        }
        asked
    }

    fn discovery_wait(&self) -> Option<u16> {
        self.chats.borrow().discovery_wait(self.clock.now_ms())
    }

    fn peer(&self, peer: PeerId) -> Option<PeerSummary> {
        self.chats
            .borrow()
            .peer(peer, self.clock.now_ms(), self.clock.wall())
    }

    fn sort_placed(&self, anchor: Option<(f32, f32)>, filters: &Filters<'_>) {
        let now_ms = self.clock.now_ms();
        let gathered = self.gather_places(now_ms);
        self.located.take();
        let mut places = self.places.borrow_mut();
        if places.sort(gathered, anchor, filters, now_ms) {
            places.generation = places.generation.wrapping_add(1);
        }
    }

    fn placed_count(&self) -> usize {
        self.places.borrow().placed.len()
    }

    fn placed(&self, index: usize) -> Option<Placed> {
        let places = self.places.borrow();
        let entry = places.placed.get(index)?;
        Some(self.shown(entry, places.at_ms))
    }

    fn placed_generation(&self) -> u32 {
        self.places.borrow().generation
    }

    fn latest_place(&self) -> Option<Placed> {
        self.places.borrow().latest.clone()
    }

    fn locate(&self, id: &PlaceId) -> Option<Placed> {
        {
            let places = self.places.borrow();
            if let Some(entry) = places.placed.iter().find(|entry| entry.placed.id == *id) {
                return Some(self.shown(entry, places.at_ms));
            }
        }
        if let Some(located) = self.located.borrow().as_ref()
            && located.id == *id
        {
            return located
                .entry
                .as_ref()
                .map(|entry| self.shown(entry, located.at_ms));
        }
        // Gathered once, until what places nodes changes: a page that asks
        // as it is built never projects again.
        let now_ms = self.clock.now_ms();
        let entry = self
            .gather_places(now_ms)
            .into_iter()
            .find(|gathered| gathered.placed.id == *id)
            .map(PlacedEntry::new);
        let shown = entry.as_ref().map(|entry| self.shown(entry, now_ms));
        *self.located.borrow_mut() = Some(Located {
            id: id.clone(),
            entry,
            at_ms: now_ms,
        });
        shown
    }

    fn message(&self, chat: ChatId, message: MessageId) -> Option<Message> {
        self.chats
            .borrow()
            .message(chat, message, self.clock.now_ms(), self.clock.wall())
    }

    fn rows(&self, chat: ChatId) -> usize {
        self.chats.borrow().rows(chat)
    }

    fn row_id(&self, chat: ChatId, row: usize) -> Option<MessageId> {
        self.chats.borrow().row_id(chat, row)
    }

    fn row_message(&self, chat: ChatId, row: usize) -> Option<Message> {
        self.chats
            .borrow()
            .row_message(chat, row, self.clock.now_ms(), self.clock.wall())
    }

    fn neighbor(&self, chat: ChatId, row: usize) -> Option<Neighbor> {
        self.chats.borrow().neighbor(chat, row)
    }

    fn latest_sent(&self, chat: ChatId) -> Option<MessageId> {
        self.chats.borrow().latest_sent(chat)
    }

    fn time_before(&self, chat: ChatId, row: usize) -> Option<u32> {
        self.chats.borrow().time_before(chat, row)
    }

    fn opened(&self, chat: ChatId) {
        self.chats.borrow_mut().opened(chat);
    }

    fn save_draft(&self, chat: ChatId, text: &str) {
        self.chats.borrow_mut().save_draft(chat, text);
    }

    fn recent_picks(&self) -> RecentText {
        self.chats.borrow().recent_picks()
    }

    fn keep_recent_picks(&self, picks: &str) {
        self.chats.borrow_mut().keep_recent_picks(picks);
    }

    fn details(&self, chat: ChatId, message: MessageId) -> Option<Details> {
        let mine = self.settings.borrow().avatar();
        self.chats.borrow().details(chat, message, &mine)
    }

    fn member(&self, chat: ChatId, message: MessageId) -> Option<Member> {
        self.chats
            .borrow()
            .member(chat, message, self.clock.now_ms(), self.clock.wall())
    }

    // ─── Sending ─────────────────────────────────────────────────────

    fn send(
        &self,
        chat: ChatId,
        text: &str,
        reply_to: Option<MessageId>,
        forward_secret: bool,
    ) -> Option<Message> {
        let message = self.with_chats(|chats, now_ms, time, events| {
            chats.send(chat, text, reply_to, forward_secret, now_ms, time, events)
        });
        self.wake();
        message
    }

    fn react(&self, chat: ChatId, message: MessageId, reaction: Option<Reaction>) {
        self.with_chats(|chats, now_ms, time, events| {
            chats.react(chat, message, reaction, now_ms, time, events);
        });
        self.wake();
    }

    fn revisable(&self, chat: ChatId, message: MessageId) -> Revisable {
        self.chats
            .borrow()
            .revisable(chat, message, self.clock.now_ms(), self.clock.wall())
    }

    fn edit_message(
        &self,
        chat: ChatId,
        message: MessageId,
        text: &str,
        forward_secret: bool,
    ) -> bool {
        let sent = self.with_chats(|chats, now_ms, time, events| {
            chats.edit_message(chat, message, text, forward_secret, now_ms, time, events)
        });
        self.wake();
        sent
    }

    fn delete_message(&self, chat: ChatId, message: MessageId) {
        self.with_chats(|chats, now_ms, time, events| {
            chats.delete_message(chat, message, now_ms, time, events);
        });
        self.wake();
    }

    fn retry(&self, chat: ChatId, message: MessageId) -> bool {
        let queued = self.with_chats(|chats, now_ms, time, events| {
            chats.retry(chat, message, now_ms, time, events)
        });
        self.wake();
        queued
    }

    fn request_repair(&self, chat: ChatId, message: MessageId) -> bool {
        let asked = self.with_chats(|chats, now_ms, time, events| {
            chats.request_repair(chat, message, now_ms, time, events)
        });
        self.wake();
        asked
    }

    fn repairable(&self, chat: ChatId, message: MessageId) -> bool {
        self.with_chats(|chats, now_ms, time, _| chats.repairable(chat, message, now_ms, time))
    }

    fn retry_without_secrecy(&self, chat: ChatId, message: MessageId) -> bool {
        let queued = self.with_chats(|chats, now_ms, time, events| {
            chats.retry_without_secrecy(chat, message, now_ms, time, events)
        });
        self.wake();
        queued
    }

    // ─── Peers ───────────────────────────────────────────────────────

    fn request_identity(&self, chat: ChatId, message: MessageId) {
        self.chats.borrow_mut().request_identity(chat, message);
        self.wake();
    }

    fn identify_repeater(&self, hint: [u8; 2], before: &[[u8; 2]]) {
        let before: Vec<RepeaterHint, MAX_PATH> =
            before.iter().copied().map(RepeaterHint).collect();
        self.chats
            .borrow_mut()
            .identify_repeater(RepeaterHint(hint), &before);
        self.wake();
    }

    fn identify_neighbor(&self, repeater: &str, hint: [u8; 2]) {
        self.chats
            .borrow_mut()
            .identify_neighbor(repeater, RepeaterHint(hint));
        self.wake();
    }

    fn listing(&self, address: &str) -> Option<Listing> {
        self.chats.borrow().listing(address, self.clock.now_ms())
    }

    fn listed(&self, address: &str, index: usize) -> Option<Listed> {
        self.chats.borrow().listed(address, index)
    }

    fn ask_listing(&self, address: &str, more: bool, shown: &[&str], along: Option<&[[u8; 2]]>) {
        let way = match along {
            _ if address == self.address().as_str() => AskWay::Here,
            Some(hints) => AskWay::Along(
                hints
                    .iter()
                    .copied()
                    .map(RepeaterHint)
                    .take(MAX_PATH)
                    .collect(),
            ),
            None => AskWay::Routed,
        };
        self.with_chats(|chats, now_ms, _, events| {
            chats.ask_listing(address, more, shown, way, now_ms, events);
        });
        self.wake();
    }

    fn listed_place(&self, repeater: &str, node: &str) -> Option<usize> {
        self.chats.borrow().listed_place(repeater, node)
    }

    fn gather_known(&self, query: &str, repeater: &str, peer: &str) -> usize {
        let known = self.chats.borrow().known_repeaters(
            query,
            repeater,
            peer,
            self.clock.now_ms(),
            self.clock.wall(),
        );
        let count = known.len();
        *self.known.borrow_mut() = known;
        count
    }

    fn known_repeater(&self, index: usize) -> Option<KnownRepeater> {
        self.known.borrow().get(index).cloned()
    }

    fn hint_reads(&self, text: &str) -> Vec<HintRead, MAX_HINT_READS> {
        hint_reads(text)
    }

    /// A new chat is drawn as the node it is with, whatever `avatar` says.
    fn direct_chat(&self, address: &str, name: &str, _avatar: &AvatarStyle) -> Option<ChatSummary> {
        if self.chats.borrow().saved_at(address).is_none() && self.limited(LimitsLevel::Supervised)
        {
            return None;
        }
        self.with_chats(|chats, _, _, events| chats.direct_chat(address, name, events))
    }

    fn find_direct_chat(&self, address: &str) -> Option<ChatId> {
        self.chats.borrow().find_direct_chat(address)
    }

    fn inspect_peer(&self, text: &str) -> PeerEntry {
        self.chats.borrow().inspect_peer(text)
    }

    fn known_member(&self, text: &str) -> Option<Member> {
        self.with_chats(|chats, now_ms, _, events| {
            chats.known_member(text, now_ms, self.clock.wall(), events)
        })
    }

    fn saved_peer(&self, address: &str) -> Option<PeerId> {
        self.chats.borrow().saved_at(address)
    }

    fn keep_peer(&self, address: &str) -> Option<PeerId> {
        self.with_chats(|chats, _, _, events| chats.keep_peer_at(address, events))
    }

    fn contact_uri(&self, peer: PeerId) -> Option<ContactUri> {
        self.chats.borrow().contact_uri(peer)
    }

    fn peer_detail(&self, peer: PeerId) -> Option<PeerDetail> {
        self.chats
            .borrow()
            .peer_detail(peer, self.clock.now_ms(), self.clock.wall())
    }

    fn set_forward_secrecy(&self, peer: PeerId, on: bool) {
        self.with_chats(|chats, now_ms, time, events| {
            chats.set_forward_secrecy(peer, on, now_ms, time, events);
        });
        self.wake();
    }

    fn set_peer_alias(&self, peer: PeerId, alias: Option<&str>) {
        // Naming a peer keeps them: saved, as the device's own peers are.
        let unsaved = self
            .chats
            .borrow()
            .peer(peer, self.clock.now_ms(), self.clock.wall())
            .is_some_and(|summary| !summary.saved);
        if unsaved && alias.is_some() {
            // Refused, the peer stays unnamed as well as unsaved.
            if let Some((key, _)) = self.chats.borrow().peer_key(peer)
                && !self.may_save(&key.0)
            {
                return;
            }
            self.save_kept_peer(peer);
        }
        self.with_chats(|chats, _, _, events| chats.set_peer_alias(peer, alias, events));
        self.wake();
    }

    fn load_secrecy(&self, peer: PeerId) {
        self.chats.borrow_mut().load_secrecy(peer);
        self.wake();
    }

    fn secrecy_view(&self, peer: PeerId) -> Option<SecrecyView> {
        self.chats.borrow().secrecy_view(peer, self.clock.now_ms())
    }

    fn start_secrecy(&self, peer: PeerId) {
        self.with_chats(|chats, _, _, events| chats.start_secrecy(peer, events));
        self.wake();
    }

    fn end_secrecy(&self, peer: PeerId) {
        self.with_chats(|chats, now_ms, time, events| {
            chats.end_secrecy(peer, now_ms, time, events);
        });
        self.wake();
    }

    fn ping(&self, peer: PeerId) {
        self.with_chats(|chats, now_ms, _, _| chats.ping(peer, now_ms));
        self.wake();
    }

    fn ping_along(&self, peer: PeerId, hints: &[[u8; 2]], flood_hops: u8) {
        self.with_chats(|chats, now_ms, _, _| chats.ping_along(peer, hints, flood_hops, now_ms));
        self.wake();
    }

    fn ping_view(&self, peer: PeerId) -> Option<PingView> {
        self.chats.borrow().ping_view(peer)
    }

    fn repeater(&self, hint: [u8; 2]) -> Option<Repeater> {
        self.chats.borrow().repeater(RepeaterHint(hint))
    }

    fn load_route(&self, peer: PeerId) {
        self.chats.borrow_mut().load_route(peer);
        self.wake();
    }

    fn peer_route(&self, peer: PeerId) -> Option<PeerRoute> {
        self.chats.borrow().peer_route(peer, self.clock.now_ms())
    }

    fn reset_route(&self, peer: PeerId) {
        self.chats.borrow_mut().reset_route(peer);
        self.wake();
    }

    fn hold_route(&self, peer: PeerId, hints: &[[u8; 2]], flood_hops: u8, hold_ms: u32) {
        self.chats
            .borrow_mut()
            .hold_route(peer, hints, flood_hops, hold_ms);
        self.wake();
    }

    fn learned_route(&self, peer: PeerId) -> Option<LearnedRoute> {
        self.chats.borrow().learned_route(peer, self.clock.now_ms())
    }

    fn adopt_learned_route(&self, peer: PeerId) {
        self.chats.borrow_mut().adopt_learned_route(peer);
        self.wake();
    }

    fn keep_manual_route(&self, peer: PeerId) {
        self.chats.borrow_mut().keep_manual_route(peer);
    }

    fn clock(&self) -> ClockSettings {
        self.settings.borrow().clock()
    }

    fn set_clock_automatic(&self, on: bool) {
        self.change(Setting::Clock, |settings| settings.set_clock_automatic(on));
    }

    fn set_time(&self, time: u32) {
        self.change(Setting::Time, |settings| settings.set_time(time));
    }

    fn set_zone(&self, rule: &str) {
        self.change(Setting::Clock, |settings| settings.set_zone(rule));
    }

    fn set_hour24(&self, on: bool) {
        self.change(Setting::Clock, |settings| settings.set_hour24(on));
    }

    fn clock_source(&self) -> Option<(ClockSource, u64)> {
        self.clock.source()
    }

    fn request_peer_identity(&self, peer: PeerId) {
        self.chats.borrow_mut().request_peer_identity(peer);
        self.wake();
    }

    fn forget_peer(&self, peer: PeerId) {
        // Asked of the device only after the chats forget, with the ways
        // to the peer: refused there, those would be lost.
        if self.limited(LimitsLevel::Supervised) {
            return;
        }
        let key = self.with_chats(|chats, _, _, events| chats.forget_peer(peer, events));
        if let Some(key) = key {
            self.settings.borrow_mut().forget_peer(&key.0);
        }
    }

    fn chat_peer(&self, chat: ChatId) -> Option<PeerId> {
        self.chats.borrow().chat_peer(chat)
    }

    fn chat_member(&self, chat: ChatId) -> Option<Member> {
        self.chats
            .borrow()
            .chat_member(chat, self.clock.now_ms(), self.clock.wall())
    }

    fn delete_chat(&self, chat: ChatId) {
        self.with_chats(|chats, _, _, events| chats.delete_chat(chat, events));
    }

    fn clear_chat(&self, chat: ChatId) {
        self.with_chats(|chats, _, _, events| chats.clear_chat(chat, events));
    }

    fn message_count(&self, chat: ChatId) -> usize {
        self.chats.borrow().message_count(chat)
    }

    fn rename_chat(&self, chat: ChatId, name: Option<&str>) {
        self.with_chats(|chats, _, _, events| chats.rename_chat(chat, name, events));
    }

    fn set_muted(&self, chat: ChatId, muted: bool) {
        self.with_chats(|chats, _, _, events| chats.set_muted(chat, muted, events));
    }

    fn save_peer(&self, member: &Member) -> Option<PeerSummary> {
        if let Some((key, false)) = self.chats.borrow().member_key(member)
            && !self.may_save(&key.0)
        {
            return None;
        }
        let (key, summary) = self.with_chats(|chats, now_ms, _, events| {
            chats.save_peer(member, now_ms, self.clock.wall(), events)
        })?;
        self.settings.borrow_mut().save_peer(&key.0);
        Some(summary)
    }

    fn save_kept_peer(&self, peer: PeerId) {
        if let Some((key, false)) = self.chats.borrow().peer_key(peer)
            && !self.may_save(&key.0)
        {
            return;
        }
        let saved = self.with_chats(|chats, now_ms, _, events| {
            chats.save_kept(peer, now_ms, self.clock.wall(), events)
        });
        // The device keeps them too, or its peers would unsave them.
        if let Some((key, _)) = saved {
            self.settings.borrow_mut().save_peer(&key.0);
        }
    }

    // ─── Groups ────────────────────────────────────────────────────

    fn join(&self, invite: &Invite, name: &str) -> Option<ChatSummary> {
        // Joining writes the device's group keys.
        if self.limited(LimitsLevel::Settings) {
            return None;
        }
        let joined = self.with_chats(|chats, _, _, events| chats.join(invite, name, events));
        self.joined(joined)
    }

    fn inspect_group(&self, text: &str) -> GroupEntry {
        self.chats.borrow().inspect_group(text)
    }

    fn add_group(&self, text: &str) -> Option<ChatSummary> {
        if self.limited(LimitsLevel::Settings) {
            return None;
        }
        let joined = self.with_chats(|chats, _, _, events| chats.add_group(text, events));
        self.joined(joined)
    }

    fn leave_group(&self, chat: ChatId) {
        // Asked of the device only after the chats delete the group's
        // messages: refused there, those would be lost.
        if self.limited(LimitsLevel::Settings) {
            return;
        }
        let left = self.with_chats(|chats, _, _, events| chats.leave(chat, events));
        if let Some((key, short_id)) = left {
            self.settings.borrow_mut().leave_group(&key.0, short_id);
        }
    }

    fn find_heard(&self, query: &str) -> Vec<Heard, MAX_HEARD> {
        self.chats
            .borrow()
            .find_heard(query, self.clock.now_ms(), self.clock.wall())
    }

    // ─── The device ──────────────────────────────────────────────────

    fn address(&self) -> String<44> {
        self.settings.borrow().address()
    }

    fn avatar(&self) -> AvatarStyle {
        self.settings.borrow().avatar()
    }

    fn device_name(&self) -> String<24> {
        self.settings.borrow().device_name()
    }

    fn set_name(&self, name: &str) {
        self.change(Setting::Name, |settings| settings.set_name(name));
    }

    fn share_location(&self) -> Option<bool> {
        self.settings.borrow().share_location()
    }

    fn set_share_location(&self, on: bool) {
        self.change(Setting::ShareLocation, |settings| {
            settings.set_share_location(on)
        });
    }

    fn refuse_strangers(&self) -> Option<bool> {
        self.settings.borrow().refuse_strangers()
    }

    fn set_refuse_strangers(&self, on: bool) {
        self.change(Setting::RefuseStrangers, |settings| {
            settings.set_refuse_strangers(on)
        });
    }

    fn read_contact(&self) {
        self.settings.borrow_mut().read_contact();
    }

    fn share_uri(&self, what: Shareable) -> Option<ShareUri> {
        match what {
            Shareable::Identity => self.settings.borrow().share_uri(),
            Shareable::Peer(peer) => self.chats.borrow().contact_uri(peer),
            Shareable::Group(chat) => self.chats.borrow().share_group(chat),
        }
    }

    fn profile_count(&self) -> usize {
        VETTED.len()
    }

    fn profile(&self, index: usize) -> Option<&'static str> {
        VETTED.get(index).map(|profile| profile.name)
    }

    fn set_profile(&self, index: usize) {
        self.change(Setting::Profile, |settings| settings.set_profile(index));
    }

    fn radio(&self) -> RadioSettings {
        self.settings.borrow().radio()
    }

    fn set_radio_enabled(&self, on: bool) {
        self.change(Setting::Radio, |settings| settings.set_radio_enabled(on));
    }

    fn set_forwarding(&self, forwarding: Forwarding) {
        self.change(Setting::Forwarding, |settings| {
            settings.set_forwarding(forwarding)
        });
    }

    fn set_transmit_power(&self, dbm: i8) {
        self.change(Setting::TransmitPower, |settings| {
            settings.set_transmit_power(dbm)
        });
    }

    fn set_frequency(&self, khz: u32) {
        self.change(Setting::Frequency, |settings| settings.set_frequency(khz));
    }

    fn set_bandwidth(&self, hz: u32) {
        self.change(Setting::Bandwidth, |settings| settings.set_bandwidth(hz));
    }

    fn set_spreading_factor(&self, sf: u8) {
        self.change(Setting::SpreadingFactor, |settings| {
            settings.set_spreading_factor(sf)
        });
    }

    fn set_coding_rate(&self, denominator: u8) {
        self.change(Setting::CodingRate, |settings| {
            settings.set_coding_rate(denominator)
        });
    }

    fn set_transmit_limit(&self, limit: u16) {
        self.change(Setting::TransmitLimit, |settings| {
            settings.set_transmit_limit(limit)
        });
    }

    fn keyboard(&self) -> KeyboardSettings {
        self.settings.borrow().keyboard()
    }

    fn set_keyboard(&self, keyboard: KeyboardSettings) {
        self.change(Setting::Keyboard, |settings| {
            settings.set_keyboard(keyboard)
        });
    }

    #[cfg(feature = "directional")]
    fn directions(&self) -> Directions {
        self.settings.borrow().directions()
    }

    #[cfg(feature = "directional")]
    fn set_directions(&self, directions: Directions) {
        self.change(Setting::Directions, |settings| {
            settings.set_directions(directions)
        });
    }

    fn brightness(&self) -> u8 {
        self.settings.borrow().brightness()
    }

    fn set_brightness(&self, brightness: u8) {
        self.change(Setting::Brightness, |settings| {
            settings.set_brightness(brightness)
        });
    }

    fn auto_lock(&self) -> u16 {
        self.settings.borrow().auto_lock()
    }

    fn set_auto_lock(&self, seconds: u16) {
        self.change(Setting::AutoLock, |settings| {
            settings.set_auto_lock(seconds)
        });
    }

    fn statistics(&self) -> Statistics {
        self.settings.borrow().statistics()
    }

    fn about(&self) -> About {
        let usage = self.chats.borrow().store().usage();
        About {
            stored: u32::try_from(usage.bytes).unwrap_or(u32::MAX),
            quota: u32::try_from(usage.quota).unwrap_or(u32::MAX),
        }
    }

    fn watch_statistics(&self, on: bool) {
        self.settings.borrow_mut().watch_statistics(on);
    }

    fn bluetooth_enabled(&self) -> Option<bool> {
        self.settings.borrow().bluetooth_enabled()
    }

    fn set_bluetooth_enabled(&self, on: bool) {
        self.change(Setting::Bluetooth, |settings| {
            settings.set_bluetooth_enabled(on)
        });
    }

    fn set_pairing(&self, open: bool) {
        self.change(Setting::Pairing, |settings| settings.set_pairing(open));
    }

    fn sound_enabled(&self) -> Option<bool> {
        self.settings.borrow().sound_enabled()
    }

    #[cfg(feature = "sound")]
    fn set_sound_enabled(&self, on: bool) {
        self.change(Setting::Sound, |settings| settings.set_sound_enabled(on));
    }

    #[cfg(feature = "sound")]
    fn sound_volume(&self) -> u8 {
        self.settings.borrow().sound_volume()
    }

    #[cfg(feature = "sound")]
    fn set_sound_volume(&self, volume: u8) {
        self.change(Setting::Volume, |settings| {
            settings.set_sound_volume(volume)
        });
    }

    // Without a sounder there is no sound to turn on or make louder.
    #[cfg(not(feature = "sound"))]
    fn set_sound_enabled(&self, _: bool) {}

    #[cfg(not(feature = "sound"))]
    fn sound_volume(&self) -> u8 {
        umsh_ulcp::ids::DEFAULT_SOUND_VOLUME
    }

    #[cfg(not(feature = "sound"))]
    fn set_sound_volume(&self, _: u8) {}

    fn setup_complete(&self) -> bool {
        self.settings.borrow().setup_complete().unwrap_or(true)
    }

    fn set_setup_complete(&self, complete: bool) {
        self.change(Setting::Setup, |settings| {
            settings.set_setup_complete(complete)
        });
    }

    fn test_message_alerts(&self) -> bool {
        self.settings
            .borrow()
            .test_message_alerts()
            .unwrap_or(false)
    }

    fn set_test_message_alerts(&self, on: bool) {
        self.change(Setting::TestMessageAlerts, |settings| {
            settings.set_test_message_alerts(on)
        });
    }

    fn clear_pairings(&self) {
        self.change(Setting::Pairing, Settings::clear_pairings);
    }

    fn can_factory_reset(&self) -> bool {
        self.settings.borrow().can_restart()
    }

    fn factory_reset(&self) {
        self.settings.borrow_mut().factory_reset();
    }

    fn can_restart(&self) -> bool {
        self.settings.borrow().can_restart()
    }

    fn restart(&self) {
        self.settings.borrow_mut().restart();
    }

    // ─── Limits ──────────────────────────────────────────────────────

    #[cfg(feature = "limits")]
    fn limits(&self) -> Option<Limits> {
        self.settings.borrow().limits()
    }

    #[cfg(feature = "limits")]
    fn set_limits(&self, level: LimitsLevel) {
        self.change(Setting::Limits, |settings| settings.set_limits(level));
    }

    #[cfg(feature = "limits")]
    fn set_limits_pin(&self, pin: &str) {
        self.change(Setting::LimitsPin, |settings| settings.set_limits_pin(pin));
    }

    #[cfg(feature = "limits")]
    fn unlock(&self, pin: &str) -> Option<Unlock> {
        let outcome = self.settings.borrow_mut().unlock(pin, self.clock.now_ms());
        if outcome.is_none() {
            self.wake();
        }
        outcome
    }

    #[cfg(feature = "limits")]
    fn unlock_outcome(&self) -> Option<Unlock> {
        self.settings.borrow_mut().unlock_outcome()
    }

    #[cfg(feature = "limits")]
    fn unlock_wait(&self) -> u32 {
        self.settings.borrow().unlock_wait(self.clock.now_ms())
    }

    #[cfg(feature = "limits")]
    fn relock(&self) {
        self.settings.borrow_mut().relock();
    }

    #[cfg(feature = "limits")]
    fn can_reach(&self, peer: PeerId) -> bool {
        !self.settings.borrow().limited(LimitsLevel::Supervised)
            || self
                .chats
                .borrow()
                .peer(peer, self.clock.now_ms(), self.clock.wall())
                .is_some_and(|summary| summary.saved)
    }

    #[cfg(feature = "limits")]
    fn admin_count(&self) -> usize {
        self.settings.borrow().admins().len()
    }

    #[cfg(feature = "limits")]
    fn admin_at(&self, index: usize) -> Option<Administrator> {
        let key = *self.settings.borrow().admins().get(index)?;
        let address = crate::chat::address(&key);
        let peer = self.chats.borrow().saved_at(&address);
        Some(Administrator { address, peer })
    }

    #[cfg(feature = "limits")]
    fn add_admin(&self, peer: PeerId) {
        let Some((key, _)) = self.chats.borrow().peer_key(peer) else {
            self.refused(Setting::Administrators);
            return;
        };
        self.change(Setting::Administrators, |settings| {
            settings.add_admin(&key.0)
        });
    }

    #[cfg(feature = "limits")]
    fn remove_admin(&self, address: &str) {
        let Some(key) = self
            .settings
            .borrow()
            .admins()
            .into_iter()
            .find(|key| crate::chat::address(key) == address)
        else {
            return;
        };
        self.change(Setting::Administrators, |settings| {
            settings.remove_admin(&key)
        });
    }

    fn gnss_enabled(&self) -> Option<bool> {
        self.settings.borrow().gnss_enabled()
    }

    fn set_gnss_enabled(&self, on: bool) {
        self.change(Setting::Gnss, |settings| settings.set_gnss_enabled(on));
    }

    // ─── Wi-Fi ───────────────────────────────────────────────────────

    fn wifi(&self, reading: &mut WifiReading) {
        self.settings.borrow().wifi(reading);
    }

    fn set_wifi_enabled(&self, on: bool) {
        self.change(Setting::Wifi, |settings| settings.set_wifi_enabled(on));
    }

    fn scan_wifi(&self) {
        self.change(Setting::Wifi, Settings::scan_wifi);
    }

    fn watch_wifi(&self, on: bool) {
        self.settings.borrow_mut().watch_wifi(on);
    }

    fn join_wifi(&self, ssid: &[u8]) {
        self.change(Setting::Wifi, |settings| settings.join_wifi(ssid));
    }

    fn disconnect_wifi(&self) {
        self.change(Setting::Wifi, |settings| settings.join_wifi(&[]));
    }

    fn save_wifi(&self, ssid: &[u8], security: WifiSecurity, password: &str, hidden: bool) {
        self.change(Setting::Wifi, |settings| {
            settings.save_wifi(ssid, security, password, hidden)
        });
    }

    fn set_wifi_auto_join(&self, ssid: &[u8], on: bool) {
        self.change(Setting::Wifi, |settings| {
            settings.set_wifi_auto_join(ssid, on)
        });
    }

    fn change_wifi_password(&self, ssid: &[u8], password: &str) {
        self.change(Setting::Wifi, |settings| {
            settings.change_wifi_password(ssid, password)
        });
    }

    fn forget_wifi(&self, ssid: &[u8]) {
        self.change(Setting::Wifi, |settings| settings.forget_wifi(ssid));
    }

    fn set_ip_multicast(&self, on: bool) {
        self.change(Setting::IpMulticast, |settings| {
            settings.set_ip_multicast(on)
        });
    }

    // ─── Contact exchange ────────────────────────────────────────────

    fn open_meet(&self) {
        // Another exchange: what an earlier one admitted is gone.
        #[cfg(feature = "limits")]
        if self.met.replace(false) {
            self.settings.borrow_mut().admit(None);
        }
        #[cfg(feature = "software-crypto")]
        {
            let (own, frame_ms) = {
                let mut settings = self.settings.borrow_mut();
                settings.read_for_meet();
                (settings.key().copied(), settings.frame_ms())
            };
            let Some(own) = own else { return };
            let now_ms = self.clock.now_ms();
            self.with_meeting(|meeting, events| {
                meeting.open(now_ms, PublicKey(own), frame_ms, events);
                None
            });
        }
    }

    fn close_meet(&self) {
        // An exchange that completed leaves its peer admitted, for the
        // page that offers to save them; one that did not admits no one.
        #[cfg(feature = "limits")]
        if !self.met.get() {
            self.settings.borrow_mut().admit(None);
        }
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            self.with_meeting(|meeting, events| {
                meeting.close(now_ms, events);
                None
            });
        }
    }

    fn meet(&self, state: &mut MeetState) {
        #[cfg(feature = "software-crypto")]
        self.meeting.borrow().state(state);
        #[cfg(not(feature = "software-crypto"))]
        {
            *state = MeetState::new();
        }
    }

    fn ask_to_exchange(&self, device: NearbyId) -> bool {
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            let mut asked = false;
            self.with_meeting(|meeting, events| {
                asked = meeting.ask(now_ms, device, events);
                None
            });
            asked
        }
        #[cfg(not(feature = "software-crypto"))]
        {
            let _ = device;
            false
        }
    }

    fn decline_ask(&self, device: NearbyId) -> bool {
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            let mut declined = false;
            self.with_meeting(|meeting, events| {
                declined = meeting.decline(now_ms, device, events);
                None
            });
            declined
        }
        #[cfg(not(feature = "software-crypto"))]
        {
            let _ = device;
            false
        }
    }

    fn withdraw_ask(&self) -> bool {
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            let mut withdrawn = false;
            self.with_meeting(|meeting, events| {
                withdrawn = meeting.withdraw(now_ms, events);
                None
            });
            withdrawn
        }
        #[cfg(not(feature = "software-crypto"))]
        false
    }

    fn confirm_code(&self, same: bool) {
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            if !same {
                self.with_meeting(|meeting, events| {
                    meeting.different(now_ms, events);
                    None
                });
                return;
            }
            if !self.meeting.borrow().comparing() {
                return;
            }
            let identity = self.own_identity();
            self.with_meeting(|meeting, events| meeting.same(now_ms, &identity, events));
        }
        #[cfg(not(feature = "software-crypto"))]
        let _ = same;
    }

    fn cancel_exchange(&self) {
        #[cfg(feature = "limits")]
        {
            self.met.set(false);
            self.settings.borrow_mut().admit(None);
        }
        #[cfg(feature = "software-crypto")]
        {
            let now_ms = self.clock.now_ms();
            self.with_meeting(|meeting, events| {
                meeting.cancel(now_ms, events);
                None
            });
        }
    }
}

/// Brings what the device says of whom the chats accept, and of when test
/// messages call for attention, into the chats.
fn hold_policy<P: LocalPort, S: ChatStore>(chats: &mut ChatHalf<S>, settings: &Settings<P>) {
    chats.test_message_alerts = settings.test_message_alerts().unwrap_or(false);
    chats.refuse_strangers = settings.refuse_strangers().unwrap_or(false);
    // Limits that cover the peers refuse strangers too, and accept no one
    // but saved peers: those of earlier accepted chats included.
    #[cfg(feature = "limits")]
    {
        chats.saved_only = settings.saved_only();
        chats.refuse_strangers |= chats.saved_only;
    }
}

/// The repeater hints `text` fixes: as the start of an address in Base58,
/// which can straddle two, then as four hexadecimal digits.
pub(crate) fn hint_reads(text: &str) -> Vec<HintRead, MAX_HINT_READS> {
    let mut reads = Vec::new();
    if let Ok(prefix) = RepeaterHint::candidates_from_base58_prefix(text) {
        for hint in core::iter::once(prefix.first).chain(prefix.second) {
            _ = reads.push(HintRead {
                hint: hint.0,
                hex: false,
            });
        }
    }
    if let Ok(hint) = RepeaterHint::from_hex(text) {
        _ = reads.push(HintRead {
            hint: hint.0,
            hex: true,
        });
    }
    reads
}

/// A node placed, as gathered.
struct PlacedEntry {
    /// Projected, with what changes each time it is heard (`heard`, `hops`
    /// and `bars`) left empty: a gathering that differs only in those is the
    /// same one, and they are read as it is shown.
    placed: Placed,
    /// Its age when gathered, in seconds, when known.
    age_s: Option<u32>,
    /// Its key, where it is a node rather than a hint.
    key: Option<[u8; 32]>,
}

impl PlacedEntry {
    fn new(mut node: Gathered) -> Self {
        node.project();
        let mut placed = node.placed;
        placed.heard = Default::default();
        placed.hops = None;
        placed.bars = None;
        PlacedEntry {
            placed,
            age_s: node.age_s,
            key: node.key,
        }
    }
}

/// What [`Node::locate`] last found outside the nodes placed.
struct Located {
    id: PlaceId,
    entry: Option<PlacedEntry>,
    /// When it was gathered, on the board's clock.
    at_ms: u64,
}

/// The nodes the map places, as the last [`Node::sort_placed`] gathered
/// them.
#[derive(Default)]
struct Places {
    placed: alloc::vec::Vec<PlacedEntry>,
    /// The node with a position heard most recently, whatever the
    /// filters.
    latest: Option<Placed>,
    /// When they were gathered, on the board's clock.
    at_ms: u64,
    generation: u32,
}

impl Places {
    /// Keeps of `gathered` what `filters` admits, nearest `anchor` first,
    /// else by name, and no more than [`MAX_PLACED`]: those nearest
    /// `anchor`, or without one, nearest the node most recently heard.
    /// Returns whether what is kept changed.
    fn sort(
        &mut self,
        gathered: alloc::vec::Vec<Gathered>,
        anchor: Option<(f32, f32)>,
        filters: &Filters<'_>,
        now_ms: u64,
    ) -> bool {
        let latest = gathered
            .iter()
            .filter(|node| !node.long_ago)
            .filter_map(|node| Some((node.age_s?, node)))
            .min_by_key(|(age, _)| *age)
            .map(|(_, node)| {
                let mut placed = node.placed.clone();
                placed.world = node.world();
                placed
            });
        let mut admitted: alloc::vec::Vec<Gathered> = gathered
            .into_iter()
            .filter(|node| {
                // Heard long ago is older than any recency counts.
                let minutes = match node.long_ago {
                    true => Some(u32::MAX),
                    false => node.age_s.map(|age| age / 60),
                };
                filters.admits(&node.placed.name, minutes, node.placed.saved)
            })
            .collect();
        let near = anchor.or_else(|| {
            admitted
                .iter()
                .filter_map(|node| Some((node.age_s?, node.placed.position)))
                .min_by_key(|(age, _)| *age)
                .map(|(_, position)| position)
        });
        if admitted.len() > MAX_PLACED
            && let Some(near) = near
        {
            let mut by_far: alloc::vec::Vec<(u32, Gathered)> = admitted
                .into_iter()
                .map(|node| (meters_between(near, node.placed.position), node))
                .collect();
            by_far.sort_by_key(|(far, _)| *far);
            by_far.truncate(MAX_PLACED);
            admitted = by_far.into_iter().map(|(_, node)| node).collect();
        }
        let mut ordered: alloc::vec::Vec<(u32, Gathered)> = admitted
            .into_iter()
            .map(|node| {
                let far = anchor.map_or(0, |at| meters_between(at, node.placed.position));
                (far, node)
            })
            .collect();
        ordered.sort_by(|(far_a, a), (far_b, b)| {
            (far_a, &a.placed.name, id_order(&a.placed.id)).cmp(&(
                far_b,
                &b.placed.name,
                id_order(&b.placed.id),
            ))
        });
        // Without a node heard, there is nothing to be near: the first by
        // name are kept.
        ordered.truncate(MAX_PLACED);
        let placed: alloc::vec::Vec<PlacedEntry> = ordered
            .into_iter()
            .map(|(_, node)| PlacedEntry::new(node))
            .collect();
        let latest_moved =
            latest.as_ref().map(|p| p.world) != self.latest.as_ref().map(|p| p.world);
        let changed = latest_moved
            || !placed
                .iter()
                .map(|entry| &entry.placed)
                .eq(self.placed.iter().map(|entry| &entry.placed));
        self.placed = placed;
        self.latest = latest;
        self.at_ms = now_ms;
        changed
    }
}

/// Orders nodes of one name: by address, then hint-only after.
fn id_order(id: &PlaceId) -> (u8, &[u8]) {
    match id {
        PlaceId::Node(address) => (0, address.as_bytes()),
        PlaceId::Hint(hint, len) => (1, &hint[..usize::from(*len)]),
    }
}
