use alloc::rc::Rc;
use core::cell::RefCell;

use umsh_core::{MicSize, PublicKey};
use umsh_mac::SendOptions;

/// MIC size callers should normally ask for on a ping.
///
/// An unpadded ping frame is otherwise about half MIC: 16 of its bytes are
/// the authenticator. Dropping to 8 takes a quarter off the airtime while
/// leaving forgery resistance at 2^-64—far out of reach at LoRa packet
/// rates, and a ping's payload is filler that is worth nothing to forge.
///
/// Not applied inside [`PeerConnection::ping`], which honours whatever it is
/// given: a caller measuring how 16-byte-MIC traffic fares should ping with a
/// 16-byte MIC.
pub const PING_MIC_SIZE: MicSize = MicSize::Mic8;

/// How long after asking a peer for its peer repeaters its page is taken
/// whatever the node's sender admission says: long enough for a flooded
/// request and its answer to cross the mesh.
#[cfg(feature = "sender-admission")]
pub const PEER_REPEATERS_ANSWER_MS: u64 = 120_000;

use crate::node::{LocalNode, NodeError, Subscription, SubscriptionHandle};
use crate::receive::ReceivedPacketRef;
use crate::ticket::SendProgressTicket;
use crate::transport::Transport;

/// Relationship with one remote peer, bound to a transport context.
///
/// Generic over `T: Transport`—works with `LocalNode` (unicast) or
/// `BoundGroup` (group unicast) identically.
#[derive(Clone)]
pub struct PeerConnection<T: Transport> {
    transport: T,
    peer: PublicKey,
}

impl<T: Transport> PeerConnection<T> {
    /// Create a new peer connection.
    pub(crate) fn new(transport: T, peer: PublicKey) -> Self {
        Self { transport, peer }
    }

    /// The remote peer's public key.
    pub fn peer(&self) -> &PublicKey {
        &self.peer
    }

    /// Send a raw payload to this peer (delegates to `transport.send()`).
    pub async fn send(
        &self,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendProgressTicket, T::Error> {
        self.transport.send(&self.peer, payload, options).await
    }
}

/// Everything a peer relationship needs from the node behind its transport.
///
/// Implemented once for both carriages: a peer reached through a group gets
/// the same pings, subscriptions, and identity requests as one reached by
/// plain unicast, and each frame goes out over the transport it was built on.
impl<M, T> PeerConnection<T>
where
    M: crate::mac::MacBackend,
    T: Transport<Error = NodeError<M>> + crate::transport::NodeAccess<Backend = M>,
{
    fn add_receive_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(&ReceivedPacketRef<'_>) -> bool + 'static,
    {
        self.transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .receive_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    /// Stop a send made through this connection: its queued transmissions,
    /// forwarding retries, and route recovery. Nothing further is reported
    /// for it.
    pub async fn cancel_send(&self, token: crate::SendToken) {
        self.transport.local_node().cancel_send(token).await;
    }

    pub fn on_receive<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(&ReceivedPacketRef<'_>) -> bool + 'static,
    {
        let handle = self.add_receive_handler(handler);
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.receive_handlers.remove(handle)
        })
    }

    fn add_ack_received_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(crate::SendToken) + 'static,
    {
        self.transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .ack_received_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_ack_received<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(crate::SendToken) + 'static,
    {
        let handle = self.add_ack_received_handler(handler);
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.ack_received_handlers.remove(handle)
        })
    }

    fn add_ack_timeout_handler<F>(&self, handler: F) -> SubscriptionHandle
    where
        F: FnMut(crate::SendToken) + 'static,
    {
        self.transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .ack_timeout_handlers
            .insert(Rc::new(RefCell::new(handler)))
    }

    pub fn on_ack_timeout<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(crate::SendToken) + 'static,
    {
        let handle = self.add_ack_timeout_handler(handler);
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.ack_timeout_handlers.remove(handle)
        })
    }

    pub fn on_pfs_established<F>(&self, handler: F) -> Subscription
    where
        F: FnMut() + 'static,
    {
        let handle = self
            .transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .pfs_established_handlers
            .insert(Rc::new(RefCell::new(handler)));
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.pfs_established_handlers.remove(handle)
        })
    }

    pub fn on_pfs_ended<F>(&self, handler: F) -> Subscription
    where
        F: FnMut() + 'static,
    {
        let handle = self
            .transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .pfs_ended_handlers
            .insert(Rc::new(RefCell::new(handler)));
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.pfs_ended_handlers.remove(handle)
        })
    }

    pub fn on_pong<F>(&self, handler: F) -> Subscription
    where
        F: FnMut(u64) + 'static,
    {
        let handle = self
            .transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .pong_handlers
            .insert(Rc::new(RefCell::new(handler)));
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.pong_handlers.remove(handle)
        })
    }

    pub fn on_ping_timeout<F>(&self, handler: F) -> Subscription
    where
        F: FnMut() + 'static,
    {
        let handle = self
            .transport
            .local_node()
            .state()
            .borrow_mut()
            .peer_subscriptions_mut(self.peer)
            .ping_timeout_handlers
            .insert(Rc::new(RefCell::new(handler)));
        let state = self.transport.local_node().state().clone();
        let peer = self.peer;
        Subscription::new(move || {
            let mut state = state.borrow_mut();
            let Some(entry) = state.find_peer_subscriptions_mut(peer) else {
                return false;
            };
            entry.ping_timeout_handlers.remove(handle)
        })
    }

    /// Ping this peer: send a No-Op that asks for an acknowledgment, and
    /// record it as pending until that acknowledgment arrives or the MAC
    /// gives up on the send.
    ///
    /// The MAC ack is the answer. So a ping is retried, and its route
    /// confirmed, failed or retried, like any other acknowledged send, and a
    /// ping the MAC gives up on times out then and there.
    ///
    /// It is sent as a [reachability test], so it gets its Route Retry even
    /// to a peer this node has not heard from. A peer whose route back has
    /// gone stale acknowledges along it, and only the retry draws an
    /// acknowledgment by flood: without one the ping would call a peer that
    /// answered unreachable.
    ///
    /// [reachability test]: SendOptions::as_reachability_test
    ///
    /// A ping has no deadline of its own. How long an acknowledgment can
    /// take depends on the radio's airtime and on how far the send may
    /// travel, and the MAC's Route Retry goes out only once that whole wait
    /// has passed: a fixed deadline shorter than the two together ends the
    /// ping just before the answer its route recovery earns. A caller that
    /// will not wait that long pings again or stops listening.
    ///
    /// `options` is honored as given, so a ping travels the same way the
    /// traffic it is measuring would: same MIC size, same encryption, same
    /// routing and region options. Only `ack_requested` and
    /// `reachability_test` are overridden, and `full_source` is added until
    /// the peer has acknowledged this node, and again after a ping to it
    /// goes unanswered: a peer that cannot resolve our hint would drop the
    /// ping silently.
    ///
    /// `padding` is how many filler bytes follow the command. Padding
    /// matters for the same reason the MIC size does: packet error rate rises
    /// with frame length, so a minimal ping reports a link as usable when a
    /// full-size message would not get through. See [`PING_MIC_SIZE`] for the
    /// MIC size callers should normally ask for.
    ///
    /// The padding is bounded by what one frame can carry, not by this call:
    /// a ping too large fails with the MAC's own send error rather than
    /// being quietly shortened into a measurement of a smaller frame.
    ///
    /// A new ping cancels any ping to this peer still waiting for an answer:
    /// its send is canceled, and nothing more is reported of it.
    // Returns the future rather than awaiting it: an `async fn` here would
    // build a state machine only to poll another one.
    pub fn ping(
        &self,
        padding: usize,
        options: &SendOptions,
    ) -> impl Future<Output = Result<crate::ticket::SendProgressTicket, NodeError<M>>> {
        self.send_ping(crate::mac_command::CommandId::Noop, padding, options)
    }

    /// Ping this peer as [`Self::ping`] does, with a Route Report Request
    /// in place of the No-Op: a peer that implements it acknowledges with a
    /// Route Report, and the pong's
    /// [`forward`](crate::PongMetadata::forward) says how the ping went
    /// out. A peer that does not answers with a bare acknowledgment, which
    /// answers the ping all the same.
    ///
    /// The request always carries a trace, which is what the report
    /// echoes back.
    #[cfg(feature = "route-report-requester")]
    pub fn ping_with_report(
        &self,
        padding: usize,
        options: &SendOptions,
    ) -> impl Future<Output = Result<crate::ticket::SendProgressTicket, NodeError<M>>> {
        self.send_ping(
            crate::mac_command::CommandId::RouteReportRequest,
            padding,
            options,
        )
    }

    /// Send `command`, followed by `padding` bytes of filler, as a ping.
    async fn send_ping(
        &self,
        command: crate::mac_command::CommandId,
        padding: usize,
        options: &SendOptions,
    ) -> Result<crate::ticket::SendProgressTicket, NodeError<M>> {
        // A destination ignores whatever follows a No-Op's or a Route
        // Report Request's command byte.
        let mut payload = alloc::vec![0xA5u8; 2 + padding];
        payload[0] = umsh_core::PayloadType::MacCommand as u8;
        payload[1] = command as u8;

        let node = self.transport.local_node();
        if let Some(superseded) = node.take_ping(self.peer) {
            node.cancel_send(superseded).await;
        }

        // The caller's options carry through unchanged: a ping that is
        // secured, sized or routed differently from real traffic measures a
        // link the real traffic will not use. Apart from the source form
        // below, only the ack request is forced, because the ack is what answers it, and with it the Route
        // Retry that a lost ack needs. Neither changes the frame.
        let sent_at_ms = node.now_ms().await;
        let mut opts = options
            .clone()
            .with_ack_requested(true)
            .as_reachability_test();
        // A report echoes the trace its request arrived with.
        if command == crate::mac_command::CommandId::RouteReportRequest {
            opts = opts.with_trace();
        }
        // A peer without our key drops a ping it cannot attribute, which
        // reads as a dead path; naming this node in full lets it answer.
        if node.ping_needs_full_source(&self.peer).await {
            opts = opts.with_full_source();
        }
        let ticket = self.send(&payload, &opts).await?;
        // Recorded before anything else can run: no answer arrives before
        // the ping has aired, and it has not even been handed over yet.
        match ticket.token() {
            Some(token) => node.record_ping(crate::node::PendingPing {
                peer: self.peer,
                token,
                aired_ms: sent_at_ms,
                first_aired_ms: None,
                transmissions: 0,
            }),
            // The MAC tracks every send that asks for an acknowledgment, and
            // it is the MAC that ends a ping. One it is not tracking would
            // wait forever, so it ends here.
            None => node.fail_untracked_ping(self.peer),
        }
        Ok(ticket)
    }

    /// Ask this peer for its current identity: a targeted Identity Request
    /// (command 1), with a random NONCE for the answer to echo. A request
    /// aimed at one peer needs no filter.
    ///
    /// The request always names this node by its full key, whatever
    /// `options` say: a peer that has never stored it can neither open nor
    /// answer a request that names it by hint. Under a session with forward
    /// secrecy the session's own addresses are used instead, which both
    /// ends already hold.
    ///
    /// The response arrives asynchronously as a `PayloadType::NodeIdentity`
    /// frame on the normal receive path, not as the return value here.
    pub async fn request_identity(
        &self,
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let mut nonce_bytes = [0u8; 4];
        self.transport
            .local_node()
            .fill_random(&mut nonce_bytes)
            .await;
        let nonce = u32::from_be_bytes(nonce_bytes);

        let opts_block = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(nonce)?
            .build();
        let cmd = crate::mac_command::MacCommand::IdentityRequest {
            options: &opts_block,
        };
        let mut buf = [0u8; 128];
        buf[0] = umsh_core::PayloadType::MacCommand as u8;
        let n = crate::mac_command::encode(&cmd, &mut buf[1..])? + 1;

        self.send(&buf[..n], &options.clone().with_full_source())
            .await
    }

    /// Ask this peer for one page of its known peer repeaters (command 10).
    ///
    /// `nonce` is echoed in the response, which is what tells one page's
    /// answer from a stale copy of an earlier one. `cursor` resumes an
    /// enumeration from where a previous response said to; pass `None` for
    /// the first page, and expect a Total on the answer to that one.
    ///
    /// The response arrives asynchronously as a MAC command on the normal
    /// receive path, not as the return value here.
    pub async fn request_peer_repeaters(
        &self,
        nonce: u16,
        cursor: Option<&[u8]>,
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        let mut builder = crate::mac_command::PeerRepeatersRequestBuilder::new().nonce(nonce)?;
        if let Some(cursor) = cursor {
            builder = builder.cursor(cursor)?;
        }
        let opts_block = builder.build();
        let cmd = crate::mac_command::MacCommand::PeerRepeatersRequest {
            options: &opts_block,
        };
        let mut buf = [0u8; 128];
        buf[0] = umsh_core::PayloadType::MacCommand as u8;
        let n = crate::mac_command::encode(&cmd, &mut buf[1..])? + 1;

        // Its page asks to be acknowledged, and a repeater asked for its
        // list is seldom a peer the node otherwise takes frames from.
        #[cfg(feature = "sender-admission")]
        self.transport
            .local_node()
            .solicit(self.peer, PEER_REPEATERS_ANSWER_MS)
            .await;
        self.send(&buf[..n], options).await
    }

    /// The route the MAC has cached for this peer, if any.
    pub async fn route(&self) -> Option<umsh_mac::CachedRoute> {
        self.transport.local_node().peer_route(&self.peer).await
    }

    /// Forget this peer's cached route, returning whether one was held.
    pub async fn clear_route(&self) -> bool {
        self.transport
            .local_node()
            .clear_peer_route(&self.peer)
            .await
    }

    /// Install a route learned before this MAC existed, returning whether
    /// it could be installed.
    pub async fn restore_route(&self, route: umsh_mac::CachedRoute) -> bool {
        self.transport
            .local_node()
            .restore_peer_route(&self.peer, route)
            .await
    }
}

/// Forward secrecy is negotiated between two nodes, not inside a group: the
/// session it establishes replaces the pairwise keys a unicast is sealed with.
/// These stay on the plain-unicast transport.
impl<M: crate::mac::MacBackend> PeerConnection<LocalNode<M>> {
    /// Asks this peer for a session with forward secrecy: see
    /// [`LocalNode::request_pfs`].
    #[cfg(feature = "software-crypto")]
    pub async fn request_pfs(
        &self,
        duration_minutes: u16,
        options: &SendOptions,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        self.transport
            .request_pfs(&self.peer, duration_minutes, options)
            .await
    }

    /// Sends `payload` under the session with forward secrecy held with
    /// this peer, or, without `forward_secret`, never under one: see
    /// [`LocalNode::send_with_secrecy`].
    #[cfg(feature = "software-crypto")]
    pub async fn send_with_secrecy(
        &self,
        payload: &[u8],
        options: &SendOptions,
        forward_secret: bool,
    ) -> Result<SendProgressTicket, NodeError<M>> {
        self.transport
            .send_with_secrecy(&self.peer, payload, options, forward_secret)
            .await
    }

    #[cfg(feature = "software-crypto")]
    pub async fn end_pfs(&self, options: &SendOptions) -> Result<(), NodeError<M>> {
        self.transport.end_pfs(&self.peer, options).await
    }

    #[cfg(feature = "software-crypto")]
    pub async fn pfs_status(&self) -> Result<crate::node::PfsStatus, NodeError<M>> {
        self.transport.pfs_status(&self.peer).await
    }
}
