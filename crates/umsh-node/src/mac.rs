use umsh_core::{GroupKey, PublicKey};
use umsh_mac::{
    AddPeerError, CachedRoute, CapacityError, LocalIdentityId, MacError, MacEventRef, MacHandle,
    PeerHolder, PeerId, Platform, SendDestination, SendError, SendOptions, SendReceipt,
};

/// Pluggable backend that the node layer delegates to for MAC operations.
///
/// [`MacHandle`](umsh_mac::MacHandle) implements `MacBackend`, and test code can provide a
/// lightweight fake. Making the node layer ([`Host`](crate::Host),
/// [`LocalNode`](crate::LocalNode), …) generic over this trait keeps the MAC's eight
/// fixed-capacity const generics confined to the `MacHandle` type rather than propagating
/// through every node-layer type and free function.
pub trait MacBackend: Clone {
    /// Error type returned by send-oriented operations.
    type SendError: MacSendError;
    /// Error type returned by fixed-capacity operations.
    type CapacityError;
    /// Error type returned by the event-loop driver, [`next_event`](Self::next_event).
    type RunError;

    /// Cancel every queued transmission and retry for this local receipt.
    async fn cancel_send(&self, _identity_id: LocalIdentityId, _receipt: SendReceipt) {}

    /// Drive the MAC until one wake cycle completes, invoking `on_event` for
    /// each emitted event.
    ///
    /// This is the single wake-driven step [`Host::run`](crate::Host::run)
    /// is built on; it waits for radio activity or a protocol deadline
    /// rather than busy-polling.
    async fn next_event(
        &self,
        on_event: impl FnMut(LocalIdentityId, MacEventRef<'_>),
    ) -> Result<(), Self::RunError>;

    /// Add or refresh a peer that `holder` holds. An application hold is
    /// taken at most once; every session hold counts, and each is given back
    /// with [`release_peer`](Self::release_peer).
    async fn hold_peer(
        &self,
        key: PublicKey,
        holder: PeerHolder,
    ) -> Result<PeerId, MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Give back `holder`'s hold on a peer. Once nothing holds it, the peer
    /// and its per-peer transport state are removed. Reports whether `holder`
    /// held it, or for the application whether it removed a peer nobody held.
    async fn release_peer(&self, key: &PublicKey, holder: PeerHolder) -> bool {
        let _ = (key, holder);
        false
    }
    /// Add or refresh a contact the application holds.
    fn add_peer(
        &self,
        key: PublicKey,
    ) -> impl Future<Output = Result<PeerId, MacBackendError<Self::SendError, Self::CapacityError>>>
    {
        self.hold_peer(key, PeerHolder::Application)
    }
    /// Give back the application's hold on a contact; see
    /// [`release_peer`](Self::release_peer).
    fn remove_peer(&self, key: &PublicKey) -> impl Future<Output = bool> {
        self.release_peer(key, PeerHolder::Application)
    }
    /// Ensure `key` holds at least a transient (held by nothing,
    /// LRU-evictable) peer slot, so an explicit reply to a stranger can be sent. Reports
    /// whether a slot is held.
    async fn ensure_transient_peer(&self, key: &PublicKey) -> bool {
        let _ = key;
        false
    }
    /// [`ensure_transient_peer`](Self::ensure_transient_peer) for a key
    /// nothing has proven, such as the source of an unauthenticated request
    /// being answered: never displaces a peer that has authenticated.
    async fn ensure_unproven_peer(&self, key: &PublicKey) -> bool {
        let _ = key;
        false
    }
    /// Add or refresh a private group.
    async fn add_private_group(
        &self,
        key: GroupKey,
    ) -> Result<(), MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Add or refresh a public group.
    async fn add_public_group(
        &self,
        name: &str,
    ) -> Result<(), MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Remove a group and its replay state, reporting whether it was
    /// registered.
    async fn remove_group(&self, key: &GroupKey) -> bool {
        let _ = key;
        false
    }
    /// The most payload a send from `from` to `destination` with
    /// `options` can carry, accounting for everything the MAC adds.
    async fn payload_capacity(
        &self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        options: &SendOptions,
    ) -> Result<usize, MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Queue a broadcast frame.
    async fn send_broadcast(
        &self,
        from: LocalIdentityId,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Queue a multicast frame.
    async fn send_multicast(
        &self,
        from: LocalIdentityId,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Queue a unicast frame.
    async fn send_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Queue a group-unicast frame.
    async fn send_group_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, MacBackendError<Self::SendError, Self::CapacityError>>;
    /// Fill `dest` with random bytes.
    async fn fill_random(&self, dest: &mut [u8]);
    /// Return the current MAC clock time.
    async fn now_ms(&self) -> u64;
    /// Have [`next_event`](Self::next_event) complete a wake cycle no later
    /// than `deadline_ms` on the MAC clock, so a deadline the node layer
    /// keeps is reached even on a quiet radio. Requests combine: the
    /// earliest stands until a cycle completes at or after it.
    async fn wake_by(&self, deadline_ms: u64);

    /// Register a forward-secret session's key with `peer`, whose long-term
    /// key the frames from its session key are judged by; see
    /// [`umsh_mac::Mac::register_ephemeral`].
    #[cfg(feature = "software-crypto")]
    async fn register_ephemeral(
        &self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
        peer: umsh_mac::PfsSessionPeer,
    ) -> Result<LocalIdentityId, MacBackendError<Self::SendError, Self::CapacityError>>;

    /// Register a contact-exchange session key, which answers for nothing
    /// but Meet; see [`umsh_mac::Mac::register_meet_identity`].
    #[cfg(feature = "software-crypto")]
    async fn register_meet_identity(
        &self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
    ) -> Result<LocalIdentityId, MacBackendError<Self::SendError, Self::CapacityError>>;

    #[cfg(feature = "software-crypto")]
    async fn remove_ephemeral(&self, id: LocalIdentityId) -> bool;

    /// Whether a frame sent under `id` is still queued or awaiting its
    /// acknowledgment; see [`umsh_mac::Mac::has_frames_in_flight`].
    #[cfg(feature = "software-crypto")]
    async fn has_frames_in_flight(&self, id: LocalIdentityId) -> bool;

    /// Recognize `address`, one of `parent`'s retired addresses, in traffic
    /// from `peer`, returning whether it is watched; see
    /// [`umsh_mac::Mac::watch_retired_address`]. A backend that cannot
    /// watch one watches nothing.
    async fn watch_retired_address(
        &self,
        parent: LocalIdentityId,
        address: PublicKey,
        peer: PublicKey,
    ) -> bool {
        let _ = (parent, address, peer);
        false
    }

    /// Stop recognizing the retired `address`, returning whether it was
    /// watched.
    async fn forget_retired_address(&self, address: &PublicKey) -> bool {
        let _ = address;
        false
    }

    /// Send everything from `id`, and the acks it returns, at `power_dbm`
    /// in dBm; `None` sends at the configured power.
    async fn set_tx_power_dbm(&self, id: LocalIdentityId, power_dbm: Option<i8>) {
        let _ = (id, power_dbm);
    }

    /// Decline new acknowledgment-requested frames whose payload type
    /// `admits` refuses; see [`umsh_mac::Mac::set_payload_admission`]. A
    /// backend that cannot decline one admits everything.
    #[cfg(feature = "payload-admission")]
    async fn set_payload_admission(&self, admits: Option<fn(u8) -> bool>) {
        let _ = admits;
    }

    /// Decline new acknowledgment-requested frames from senders
    /// `admission` refuses; see [`umsh_mac::Mac::set_sender_admission`].
    /// A backend that cannot decline one takes everything.
    #[cfg(feature = "sender-admission")]
    async fn set_sender_admission(
        &self,
        admission: Option<&'static dyn umsh_mac::SenderAdmission>,
    ) {
        let _ = admission;
    }

    /// Take acknowledgment-requested MAC commands from `sender` for the next
    /// `for_ms`; see [`umsh_mac::Mac::solicit`].
    #[cfg(feature = "sender-admission")]
    async fn solicit(&self, sender: PublicKey, for_ms: u64) {
        let _ = (sender, for_ms);
    }

    /// Return the live TX frame counter for `from`, if it identifies a registered identity.
    async fn frame_counter(&self, from: LocalIdentityId) -> Option<u32> {
        let _ = from;
        None
    }

    /// Return the persisted TX frame-counter boundary for `from`, if registered.
    async fn persisted_frame_counter(&self, from: LocalIdentityId) -> Option<u32> {
        let _ = from;
        None
    }

    /// Derive the pairwise transport keys `from` shares with `peer`, when
    /// the backend can. Deterministic static-static agreement plus HKDF —
    /// see [`umsh_mac::MacHandle::pairwise_keys_for_peer`]. The keys leave
    /// the MAC, so callers own their custody.
    async fn pairwise_keys_for_peer(
        &self,
        from: LocalIdentityId,
        peer: &PublicKey,
    ) -> Option<umsh_crypto::PairwiseKeys> {
        let _ = (from, peer);
        None
    }

    /// Invoke `f` for every peer registered in the MAC-layer peer registry.
    ///
    /// Covers all known peers, not just those with an active crypto session.
    async fn for_each_peer(&self, f: &mut dyn FnMut(umsh_core::PublicKey)) {
        let _ = f;
    }

    /// Whether the application holds `key` as a contact, rather than the
    /// MAC knowing it only as a learned peer or a session's.
    async fn is_application_peer(&self, key: &PublicKey) -> bool {
        let _ = key;
        false
    }

    /// Whether an acknowledgment from `key` has completed a send of ours,
    /// which proves the peer holds a key for this node. A backend that
    /// keeps no such record proves nothing.
    async fn is_acknowledged_peer(&self, key: &PublicKey) -> bool {
        let _ = key;
        false
    }

    /// Invoke `f` with the key of every group registered in the MAC.
    async fn for_each_group(&self, f: &mut dyn FnMut(&umsh_core::GroupKey)) {
        let _ = f;
    }

    /// Invoke `f` for each peer with established crypto state for `from`.
    /// Arguments are `(peer public key, last-accepted RX counter, persisted RX boundary)`.
    async fn for_each_peer_counter(
        &self,
        from: LocalIdentityId,
        f: &mut dyn FnMut(umsh_core::PublicKey, u32, u32),
    ) {
        let _ = (from, f);
    }

    /// Invoke `f` for each transmitter the radio has heard, with the most
    /// recent measurements from it.
    ///
    /// This is what a peer-repeater listing reports about the hops it names:
    /// a frame forwarded past this node or simply overheard proves a
    /// neighbor was on the air, and no peer-oriented view sees it.
    async fn for_each_transmitter_observation(
        &self,
        f: &mut dyn FnMut(umsh_mac::TransmitterObservation),
    ) {
        let _ = f;
    }

    /// Return the public key of the local identity `id`.
    async fn identity_public_key(&self, id: LocalIdentityId) -> Option<PublicKey> {
        let _ = id;
        None
    }

    /// Whether `key` is the key of any identity registered in the MAC,
    /// long-term or ephemeral.
    async fn is_local_identity_key(&self, key: &PublicKey) -> bool {
        let _ = key;
        false
    }

    /// Return the route the MAC currently has cached for `peer`.
    async fn peer_route(&self, peer: &PublicKey) -> Option<CachedRoute> {
        let _ = peer;
        None
    }

    /// Forget the route cached for `peer`, returning whether one was held.
    async fn clear_peer_route(&self, peer: &PublicKey) -> bool {
        let _ = peer;
        false
    }

    /// Install a route learned before this MAC existed, returning whether
    /// `peer` was registered to receive it.
    ///
    /// A backend that keeps no route cache accepts none, which is the
    /// same answer it gives to [`Self::peer_route`].
    async fn restore_peer_route(&self, peer: &PublicKey, route: CachedRoute) -> bool {
        let _ = (peer, route);
        false
    }

    /// Record whether `peer` advertises itself as mobile, returning whether
    /// `peer` was registered to receive it. A backend with no peer registry
    /// keeps nothing.
    async fn set_peer_mobile(&self, peer: &PublicKey, mobile: bool) -> bool {
        let _ = (peer, mobile);
        false
    }

    /// Install `route` for `peer` and hold it for `hold_ms` against learning
    /// and failure, spending `flood_hops` past its end, returning whether it
    /// took.
    async fn hold_peer_route(
        &self,
        peer: &PublicKey,
        route: CachedRoute,
        flood_hops: u8,
        hold_ms: u64,
    ) -> bool {
        let _ = (peer, route, flood_hops, hold_ms);
        false
    }

    /// End the hold on `peer`'s route by switching to the best path learned
    /// while it was held.
    async fn adopt_learned_peer_route(&self, peer: &PublicKey) -> bool {
        let _ = peer;
        false
    }

    /// The route cached for `peer` with its hold and confirmation state.
    async fn peer_route_status(&self, peer: &PublicKey) -> Option<umsh_mac::PeerRouteStatus> {
        let _ = peer;
        None
    }
}

/// What a caller deciding whether to retry a refused send needs to know
/// about the backend's send error.
pub trait MacSendError {
    /// The frame does not fit, whatever the backend tries; retrying it the
    /// same way cannot succeed.
    fn frame_too_large(&self) -> bool;
}

impl MacSendError for SendError {
    fn frame_too_large(&self) -> bool {
        SendError::frame_too_large(self)
    }
}

/// Normalized wrapper around MAC-backend failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacBackendError<S, C> {
    /// Send-oriented MAC failure.
    Send(S),
    /// Capacity-related MAC failure.
    Capacity(C),
    /// A supplied public key did not decode to a valid Ed25519 point on the curve.
    InvalidPublicKey,
    /// A group name failed canonicalization (non-ASCII or too long).
    InvalidGroupName(umsh_crypto::GroupNameError),
}

impl<
    'a,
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
> MacBackend
    for MacHandle<
        'a,
        P,
        IDENTITIES,
        PEERS,
        GROUPS,
        ACKS,
        TX,
        FRAME,
        DUP,
        HOLDS,
        RX_STRANGERS,
        RETIRED,
    >
{
    type SendError = SendError;
    type CapacityError = CapacityError;
    type RunError = MacError<<P::Radio as umsh_hal::Radio>::Error>;

    async fn cancel_send(&self, identity_id: LocalIdentityId, receipt: SendReceipt) {
        self.cancel_pending_ack(identity_id, receipt).await;
    }

    // Each method below that only forwards to `MacHandle` returns the
    // handle's own future: an `async fn` would wrap it in a second state
    // machine.

    fn next_event(
        &self,
        on_event: impl FnMut(LocalIdentityId, MacEventRef<'_>),
    ) -> impl Future<Output = Result<(), Self::RunError>> {
        self.next_event(on_event)
    }

    async fn hold_peer(
        &self,
        key: PublicKey,
        holder: PeerHolder,
    ) -> Result<PeerId, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.hold_peer(key, holder).await.map_err(|err| match err {
            AddPeerError::Capacity => MacBackendError::Capacity(CapacityError),
            AddPeerError::InvalidPublicKey => MacBackendError::InvalidPublicKey,
        })
    }

    fn release_peer(&self, key: &PublicKey, holder: PeerHolder) -> impl Future<Output = bool> {
        self.release_peer(key, holder)
    }

    fn ensure_transient_peer(&self, key: &PublicKey) -> impl Future<Output = bool> {
        self.ensure_transient_peer(key)
    }

    fn ensure_unproven_peer(&self, key: &PublicKey) -> impl Future<Output = bool> {
        self.ensure_unproven_peer(key)
    }

    async fn add_private_group(
        &self,
        key: GroupKey,
    ) -> Result<(), MacBackendError<Self::SendError, Self::CapacityError>> {
        self.add_group(key).await.map_err(MacBackendError::Capacity)
    }

    async fn add_public_group(
        &self,
        name: &str,
    ) -> Result<(), MacBackendError<Self::SendError, Self::CapacityError>> {
        self.add_public_group(name).await.map_err(|err| match err {
            umsh_mac::AddGroupError::Capacity => MacBackendError::Capacity(CapacityError),
            umsh_mac::AddGroupError::InvalidName(reason) => {
                MacBackendError::InvalidGroupName(reason)
            }
        })
    }

    fn remove_group(&self, key: &GroupKey) -> impl Future<Output = bool> {
        self.remove_group(key)
    }

    async fn payload_capacity(
        &self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        options: &SendOptions,
    ) -> Result<usize, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.payload_capacity(from, destination, options)
            .await
            .map_err(MacBackendError::Send)
    }

    async fn send_broadcast(
        &self,
        from: LocalIdentityId,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.send_broadcast(from, payload, options)
            .await
            .map_err(MacBackendError::Send)
    }

    async fn send_multicast(
        &self,
        from: LocalIdentityId,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.send_multicast(from, group, payload, options)
            .await
            .map_err(MacBackendError::Send)
    }

    async fn send_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.send_unicast(from, dst, payload, options)
            .await
            .map_err(MacBackendError::Send)
    }

    async fn send_group_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.send_group_unicast(from, dst, group, payload, options)
            .await
            .map_err(MacBackendError::Send)
    }

    fn fill_random(&self, dest: &mut [u8]) -> impl Future<Output = ()> {
        self.fill_random(dest)
    }

    fn now_ms(&self) -> impl Future<Output = u64> {
        self.now_ms()
    }

    fn wake_by(&self, deadline_ms: u64) -> impl Future<Output = ()> {
        self.wake_by(deadline_ms)
    }

    #[cfg(feature = "software-crypto")]
    async fn register_ephemeral(
        &self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
        peer: umsh_mac::PfsSessionPeer,
    ) -> Result<LocalIdentityId, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.register_ephemeral(parent, identity, peer)
            .await
            .map_err(MacBackendError::Capacity)
    }

    #[cfg(feature = "software-crypto")]
    async fn register_meet_identity(
        &self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
    ) -> Result<LocalIdentityId, MacBackendError<Self::SendError, Self::CapacityError>> {
        self.register_meet_identity(parent, identity)
            .await
            .map_err(MacBackendError::Capacity)
    }

    #[cfg(feature = "software-crypto")]
    fn remove_ephemeral(&self, id: LocalIdentityId) -> impl Future<Output = bool> {
        self.remove_ephemeral(id)
    }

    // Returns the handle's future rather than awaiting it: an `async fn`
    // here would build a state machine just to poll that one.
    #[cfg(feature = "software-crypto")]
    fn has_frames_in_flight(&self, id: LocalIdentityId) -> impl Future<Output = bool> {
        self.has_frames_in_flight(id)
    }

    async fn watch_retired_address(
        &self,
        parent: LocalIdentityId,
        address: PublicKey,
        peer: PublicKey,
    ) -> bool {
        self.watch_retired_address(parent, address, peer)
            .await
            .is_ok()
    }

    fn forget_retired_address(&self, address: &PublicKey) -> impl Future<Output = bool> {
        self.forget_retired_address(address)
    }

    fn set_tx_power_dbm(
        &self,
        id: LocalIdentityId,
        power_dbm: Option<i8>,
    ) -> impl Future<Output = ()> {
        self.set_tx_power_dbm(id, power_dbm)
    }

    #[cfg(feature = "payload-admission")]
    fn set_payload_admission(&self, admits: Option<fn(u8) -> bool>) -> impl Future<Output = ()> {
        self.set_payload_admission(admits)
    }

    #[cfg(feature = "sender-admission")]
    fn set_sender_admission(
        &self,
        admission: Option<&'static dyn umsh_mac::SenderAdmission>,
    ) -> impl Future<Output = ()> {
        self.set_sender_admission(admission)
    }

    #[cfg(feature = "sender-admission")]
    fn solicit(&self, sender: PublicKey, for_ms: u64) -> impl Future<Output = ()> {
        self.solicit(sender, for_ms)
    }

    fn frame_counter(&self, from: LocalIdentityId) -> impl Future<Output = Option<u32>> {
        self.frame_counter(from)
    }

    fn persisted_frame_counter(&self, from: LocalIdentityId) -> impl Future<Output = Option<u32>> {
        self.persisted_frame_counter(from)
    }

    async fn pairwise_keys_for_peer(
        &self,
        from: LocalIdentityId,
        peer: &PublicKey,
    ) -> Option<umsh_crypto::PairwiseKeys> {
        self.pairwise_keys_for_peer(from, peer).await.ok()
    }

    fn for_each_peer(&self, f: &mut dyn FnMut(umsh_core::PublicKey)) -> impl Future<Output = ()> {
        self.for_each_peer(f)
    }

    fn is_application_peer(&self, key: &PublicKey) -> impl Future<Output = bool> {
        self.is_application_peer(key)
    }

    fn is_acknowledged_peer(&self, key: &PublicKey) -> impl Future<Output = bool> {
        self.is_acknowledged_peer(key)
    }

    fn for_each_group(&self, f: &mut dyn FnMut(&umsh_core::GroupKey)) -> impl Future<Output = ()> {
        self.for_each_group(f)
    }

    fn for_each_peer_counter(
        &self,
        from: LocalIdentityId,
        f: &mut dyn FnMut(umsh_core::PublicKey, u32, u32),
    ) -> impl Future<Output = ()> {
        self.for_each_peer_counter(from, f)
    }

    fn for_each_transmitter_observation(
        &self,
        f: &mut dyn FnMut(umsh_mac::TransmitterObservation),
    ) -> impl Future<Output = ()> {
        self.for_each_transmitter_observation(f)
    }

    fn identity_public_key(&self, id: LocalIdentityId) -> impl Future<Output = Option<PublicKey>> {
        self.identity_public_key(id)
    }

    async fn is_local_identity_key(&self, key: &PublicKey) -> bool {
        for index in 0..IDENTITIES {
            let Ok(index) = u8::try_from(index) else {
                break;
            };
            if self.identity_public_key(LocalIdentityId(index)).await == Some(*key) {
                return true;
            }
        }
        false
    }

    fn peer_route(&self, peer: &PublicKey) -> impl Future<Output = Option<CachedRoute>> {
        self.peer_route(peer)
    }

    fn clear_peer_route(&self, peer: &PublicKey) -> impl Future<Output = bool> {
        self.clear_peer_route(peer)
    }

    fn restore_peer_route(
        &self,
        peer: &PublicKey,
        route: CachedRoute,
    ) -> impl Future<Output = bool> {
        self.restore_peer_route(peer, route)
    }

    fn set_peer_mobile(&self, peer: &PublicKey, mobile: bool) -> impl Future<Output = bool> {
        self.set_peer_mobile(peer, mobile)
    }

    fn hold_peer_route(
        &self,
        peer: &PublicKey,
        route: CachedRoute,
        flood_hops: u8,
        hold_ms: u64,
    ) -> impl Future<Output = bool> {
        self.hold_peer_route(peer, route, flood_hops, hold_ms)
    }

    fn adopt_learned_peer_route(&self, peer: &PublicKey) -> impl Future<Output = bool> {
        self.adopt_learned_peer_route(peer)
    }

    fn peer_route_status(
        &self,
        peer: &PublicKey,
    ) -> impl Future<Output = Option<umsh_mac::PeerRouteStatus>> {
        self.peer_route_status(peer)
    }
}
