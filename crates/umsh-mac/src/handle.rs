use core::future::poll_fn;

use rand::Rng;
use umsh_core::{GroupKey, PublicKey};
use umsh_hal::{Clock, CounterStore};
use umsh_sync::AsyncRefCell;

use crate::{
    AddPeerError, CapacityError, DEFAULT_ACKS, DEFAULT_DUP, DEFAULT_FRAME, DEFAULT_GROUPS,
    DEFAULT_IDENTITIES, DEFAULT_PEERS, DEFAULT_RETIRED, DEFAULT_ROUTE_HOLDS, DEFAULT_RX_STRANGERS,
    DEFAULT_TX, Platform,
    coordinator::{CounterPersistenceError, LocalIdentityId, Mac, MacError, SendError},
    peers::{PeerHolder, PeerId},
    send::{SendOptions, SendReceipt},
};

/// Lightweight, cloneable handle for queuing MAC operations against shared state.
///
/// The handle borrows an [`AsyncRefCell`] that owns the underlying coordinator.
/// Every operation takes the cell asynchronously: if another caller currently
/// holds the coordinator (for example, the long-running `run()` loop that is
/// waiting on the radio), operations wait rather than failing.
pub struct MacHandle<
    'a,
    P: Platform,
    const IDENTITIES: usize = DEFAULT_IDENTITIES,
    const PEERS: usize = DEFAULT_PEERS,
    const GROUPS: usize = DEFAULT_GROUPS,
    const ACKS: usize = DEFAULT_ACKS,
    const TX: usize = DEFAULT_TX,
    const FRAME: usize = DEFAULT_FRAME,
    const DUP: usize = DEFAULT_DUP,
    const HOLDS: usize = DEFAULT_ROUTE_HOLDS,
    const RX_STRANGERS: usize = DEFAULT_RX_STRANGERS,
    const RETIRED: usize = DEFAULT_RETIRED,
> {
    mac: &'a AsyncRefCell<
        Mac<P, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP, HOLDS, RX_STRANGERS, RETIRED>,
    >,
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
> Copy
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
> Clone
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
    fn clone(&self) -> Self {
        *self
    }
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
> MacHandle<'a, P, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP, HOLDS, RX_STRANGERS, RETIRED>
{
    /// Creates a cloneable handle backed by shared coordinator state.
    pub fn new(
        mac: &'a AsyncRefCell<
            Mac<P, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP, HOLDS, RX_STRANGERS, RETIRED>,
        >,
    ) -> Self {
        Self { mac }
    }

    /// Cumulative frame tallies from the shared coordinator.
    pub async fn counters(&self) -> crate::MacCounters {
        self.mac.borrow().await.counters()
    }

    /// Registers a local identity with the shared coordinator.
    pub async fn add_identity(
        &self,
        identity: P::Identity,
    ) -> Result<LocalIdentityId, CapacityError> {
        self.mac.borrow_mut().await.add_identity(identity)
    }

    /// Load the persisted frame-counter boundary for one identity.
    pub async fn load_persisted_counter(
        &self,
        id: LocalIdentityId,
    ) -> Result<u32, CounterPersistenceError<<P::CounterStore as CounterStore>::Error>> {
        self.mac.borrow_mut().await.load_persisted_counter(id).await
    }

    /// Persist all currently scheduled frame-counter reservations.
    pub async fn service_counter_persistence(
        &self,
    ) -> Result<usize, <P::CounterStore as CounterStore>::Error> {
        self.mac
            .borrow_mut()
            .await
            .service_counter_persistence()
            .await
    }

    /// Persist every frame-counter boundary—TX reservations and every
    /// peer's RX replay boundary—to durable storage, now.
    ///
    /// The pump persists on a block cadence, which is the right trade
    /// against flash wear right up until the device is about to reset on
    /// purpose. Call this before a deliberate reboot: a replay boundary
    /// left in RAM is a command the device will happily execute again
    /// when the sender's retry arrives after boot.
    #[allow(
        clippy::result_unit_err,
        reason = "public API; a caller can only proceed or refuse, whichever write failed"
    )]
    pub async fn flush_frame_counters(&self) -> Result<(), ()> {
        let mut mac = self.mac.borrow_mut().await;
        let tx = mac.service_counter_persistence().await.map(|_| ());
        let rx = mac.persist_all_rx_counters().await.map(|_| ());
        tx.and(rx).map_err(|_| ())
    }

    /// Whether the transmit queue is empty.
    ///
    /// The coordinator borrow is held across a frame's whole time on the
    /// air, so an answer of `true` from this method means every queued
    /// frame—a pending MAC acknowledgment above all—has finished
    /// transmitting, not merely left the queue.
    pub async fn tx_queue_empty(&self) -> bool {
        self.mac.borrow().await.tx_queue().is_empty()
    }

    /// Restore every registered peer's receive baseline from durable storage
    /// now, rather than when its first frame arrives
    /// ([`Mac::load_all_persisted_rx_counters`](crate::Mac::load_all_persisted_rx_counters)).
    ///
    /// Optional: a registered peer's baseline is restored before its first
    /// frame is judged in any case.
    pub async fn load_all_persisted_rx_counters(
        &self,
    ) -> Result<usize, <P::CounterStore as CounterStore>::Error> {
        self.mac
            .borrow_mut()
            .await
            .load_all_persisted_rx_counters()
            .await
    }

    /// Registers or refreshes a contact the application holds.
    pub async fn add_peer(&self, key: PublicKey) -> Result<PeerId, AddPeerError> {
        self.mac.borrow_mut().await.add_peer(key)
    }

    /// Registers or refreshes a peer that `holder` holds
    /// ([`Mac::hold_peer`](crate::Mac::hold_peer)).
    pub async fn hold_peer(
        &self,
        key: PublicKey,
        holder: PeerHolder,
    ) -> Result<PeerId, AddPeerError> {
        self.mac.borrow_mut().await.hold_peer(key, holder)
    }

    /// Gives back the application's hold on a contact
    /// ([`Mac::remove_peer`](crate::Mac::remove_peer)).
    pub async fn remove_peer(&self, key: &PublicKey) -> bool {
        self.mac.borrow_mut().await.remove_peer(key)
    }

    /// Gives back `holder`'s hold on `key`, removing the peer and its
    /// per-peer transport state once nothing holds it
    /// ([`Mac::release_peer`](crate::Mac::release_peer)). Persisted RX
    /// counter boundaries are retained so replay protection survives a later
    /// re-add.
    pub async fn release_peer(&self, key: &PublicKey, holder: PeerHolder) -> bool {
        self.mac.borrow_mut().await.release_peer(key, holder)
    }

    /// Ensures `key` is registered at least transiently (held by nothing,
    /// LRU-evictable), so an explicit reply to a stranger has a slot to send
    /// through. Returns whether a slot is held.
    pub async fn ensure_transient_peer(&self, key: &PublicKey) -> bool {
        self.mac
            .borrow_mut()
            .await
            .ensure_transient_peer(key)
            .is_ok()
    }

    /// Ensures `key`, which nothing has proven, has a slot to be answered
    /// through, without displacing a peer that has authenticated. Returns
    /// whether a slot is held.
    pub async fn ensure_unproven_peer(&self, key: &PublicKey) -> bool {
        self.mac
            .borrow_mut()
            .await
            .ensure_unproven_peer(key)
            .is_ok()
    }

    /// Adds or updates a group and derives its multicast keys.
    pub async fn add_group(&self, key: GroupKey) -> Result<(), CapacityError> {
        self.mac.borrow_mut().await.add_group(key)
    }

    /// Removes a previously added group by its exact key. Returns
    /// whether a group was removed.
    pub async fn remove_group(&self, key: &GroupKey) -> bool {
        self.mac.borrow_mut().await.remove_group(key)
    }

    /// Adds or updates a public group using the coordinator's group-key derivation.
    ///
    /// The name is canonicalized (ASCII lowercase fold) before derivation.
    pub async fn add_public_group(&self, name: &str) -> Result<(), crate::AddGroupError> {
        self.mac.borrow_mut().await.add_public_group(name)
    }

    /// Return whether inbound secure packets carrying a full source key may auto-register peers.
    pub async fn auto_register_full_key_peers(&self) -> bool {
        self.mac.borrow().await.auto_register_full_key_peers()
    }

    /// Enable or disable inbound full-key peer auto-registration.
    pub async fn set_auto_register_full_key_peers(&self, enabled: bool) {
        self.mac
            .borrow_mut()
            .await
            .set_auto_register_full_key_peers(enabled);
    }

    /// Whether, and how eagerly, the MAC forwards overheard routable frames.
    pub async fn repeater_mode(&self) -> crate::RepeaterMode {
        self.mac.borrow().await.repeater_config().mode
    }

    /// Set the forwarding mode. Only the mode is touched; every other
    /// [`RepeaterConfig`] field (regions, RSSI/SNR gates, contention tuning)
    /// keeps its current value. Changing it at runtime is safe: the new
    /// mode governs frames received from then on.
    pub async fn set_repeater_mode(&self, mode: crate::RepeaterMode) {
        self.mac.borrow_mut().await.repeater_config_mut().mode = mode;
    }

    /// What the MAC's forwarding is doing at the moment.
    pub async fn repeater_state(&self) -> crate::RepeaterState {
        self.mac.borrow().await.repeater_state()
    }

    /// How many distinct repeaters were heard in the past hour.
    pub async fn repeaters_heard(&self) -> u8 {
        self.mac.borrow().await.repeaters_heard()
    }

    /// The share of the past five minutes other transmitters occupied the
    /// channel, as a fraction of 65535.
    pub async fn rx_duty(&self) -> u16 {
        self.mac.borrow().await.rx_duty()
    }

    /// Tell the MAC how much battery is left, in percent; `None` for a
    /// node with no battery to run down.
    pub async fn set_battery_percent(&self, percent: Option<u8>) {
        self.mac.borrow_mut().await.set_battery_percent(percent);
    }

    /// Replace the forwarding policy applied to flood-forwarded frames.
    ///
    /// All four values are set together, since they are configured together
    /// by whoever administers the repeater; passing an empty `regions` slice
    /// or `None` clears that gate rather than leaving the previous value in
    /// place. The master `enabled` switch, the flood-contention tuning, and
    /// the station callsign are deliberately untouched—those are
    /// separate concerns with their own accessors.
    ///
    /// Region codes beyond the configured capacity are ignored; callers that
    /// need to know should check the returned count of codes actually stored.
    pub async fn set_repeater_policy(
        &self,
        regions: &[[u8; 2]],
        default_region: Option<[u8; 2]>,
        min_rssi: Option<i16>,
        min_snr: Option<i8>,
    ) -> usize {
        let mut mac = self.mac.borrow_mut().await;
        let config = mac.repeater_config_mut();
        config.regions.clear();
        for region in regions {
            if config.regions.push(*region).is_err() {
                break;
            }
        }
        config.default_region = default_region;
        config.min_rssi = min_rssi;
        config.min_snr = min_snr;
        config.regions.len()
    }

    /// Derive the pairwise transport keys this identity shares with `peer`.
    ///
    /// Static-static agreement plus HKDF, so the result is deterministic per
    /// (identity, peer) and identical to what the MAC installs lazily on
    /// first secure traffic—the peer need not have exchanged anything yet.
    /// This is what a host exports to a companion radio so it can verify and
    /// acknowledge unicast traffic while the host is away; the keys leave
    /// the MAC, so callers own their custody.
    pub async fn pairwise_keys_for_peer(
        &self,
        identity_id: LocalIdentityId,
        peer_key: &umsh_core::PublicKey,
    ) -> Result<umsh_crypto::PairwiseKeys, SendError> {
        self.mac
            .borrow()
            .await
            .derive_pairwise_keys_for_peer(identity_id, peer_key)
            .await
    }

    /// Installs pairwise transport keys for one local identity and remote peer.
    ///
    /// This is a crate-internal method. External callers should use the
    /// `unsafe-advanced` feature or go through the node-layer PFS session manager.
    #[cfg(any(feature = "unsafe-advanced", test))]
    pub(crate) async fn install_pairwise_keys(
        &self,
        identity_id: LocalIdentityId,
        peer_id: PeerId,
        pairwise_keys: umsh_crypto::PairwiseKeys,
    ) -> Result<Option<crate::peers::PeerCryptoState>, SendError> {
        self.mac
            .borrow_mut()
            .await
            .install_pairwise_keys(identity_id, peer_id, pairwise_keys)
    }

    /// Installs pairwise transport keys for one local identity and remote peer.
    ///
    /// # Safety (logical)
    /// Installing wrong keys will silently corrupt the session. This method
    /// is deliberately gated behind the `unsafe-advanced` feature. Prefer
    /// going through the node-layer PFS session manager instead.
    #[cfg(feature = "unsafe-advanced")]
    pub async fn install_pairwise_keys_advanced(
        &self,
        identity_id: LocalIdentityId,
        peer_id: PeerId,
        pairwise_keys: umsh_crypto::PairwiseKeys,
    ) -> Result<Option<crate::peers::PeerCryptoState>, SendError> {
        self.install_pairwise_keys(identity_id, peer_id, pairwise_keys)
            .await
    }

    /// The most payload a send can carry; see [`Mac::payload_capacity`].
    ///
    /// [`Mac::payload_capacity`]: crate::Mac::payload_capacity
    pub async fn payload_capacity(
        &self,
        from: LocalIdentityId,
        destination: crate::SendDestination<'_>,
        options: &SendOptions,
    ) -> Result<usize, SendError> {
        self.mac
            .borrow()
            .await
            .payload_capacity(from, destination, options)
    }

    /// Enqueues a broadcast frame for transmission.
    pub async fn send_broadcast(
        &self,
        from: LocalIdentityId,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, SendError> {
        self.mac
            .borrow_mut()
            .await
            .send_broadcast(from, payload, options)
            .await
    }

    /// Enqueues a multicast frame for transmission.
    pub async fn send_multicast(
        &self,
        from: LocalIdentityId,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<SendReceipt, SendError> {
        self.mac
            .borrow_mut()
            .await
            .send_multicast(from, group, payload, options)
            .await
    }

    /// Enqueues a unicast frame for transmission.
    ///
    /// Hands back the shared path's future rather than awaiting it: an
    /// `async fn` would add a state machine.
    pub fn send_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> impl Future<Output = Result<Option<SendReceipt>, SendError>> {
        self.send_secured_unicast(from, dst, None, payload, options)
    }

    /// Enqueues a group-unicast frame for transmission.
    ///
    /// Hands back the shared path's future, as [`Self::send_unicast`] does.
    pub fn send_group_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        group: &GroupKey,
        payload: &[u8],
        options: &SendOptions,
    ) -> impl Future<Output = Result<Option<SendReceipt>, SendError>> {
        self.send_secured_unicast(from, dst, Some(group), payload, options)
    }

    /// Enqueues a unicast, or a group unicast through `group`.
    async fn send_secured_unicast(
        &self,
        from: LocalIdentityId,
        dst: &PublicKey,
        group: Option<&GroupKey>,
        payload: &[u8],
        options: &SendOptions,
    ) -> Result<Option<SendReceipt>, SendError> {
        self.mac
            .borrow_mut()
            .await
            .send_secured_unicast(from, dst, group, payload, options)
            .await
    }

    /// Drive the shared MAC until one wake cycle completes and invoke `on_event` for emitted events.
    ///
    /// The exclusive borrow on the shared coordinator is released between
    /// every internal phase so that other handles (CLI sends, UI queries,
    /// counter-persistence services) can interleave their own async work
    /// while this driver is waiting on the radio or a timer.
    pub async fn next_event(
        &self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as umsh_hal::Radio>::Error>> {
        loop {
            // Phase 1: drain any ready transmit work.
            self.mac
                .borrow_mut()
                .await
                .drain_tx_queue(&mut on_event)
                .await?;

            // Phase 2: wait for a radio frame or timer deadline. Acquire the
            // borrow briefly each poll so concurrent tasks can obtain it too.
            // `poll_with_mut` keeps us registered on the cell's wake condition
            // across Pending polls, so we re-poll both when the cell frees up
            // and when another handle mutates coordinator state (e.g.
            // `cli.send_unicast` enqueues a frame and drops its borrow)—
            // without that, TX queued by concurrent handles would sit until
            // the next radio/timer event. It also deregisters us around our
            // own borrow so our guard release cannot self-wake into a spin,
            // and the scoped ticket deregisters on drop so this wait can be
            // cancelled (e.g. losing a `select!` race) without leaking its
            // waker registration.
            let mut buf = [0u8; FRAME];
            let mut cond_ticket = self.mac.scoped_ticket();
            let reason = poll_fn(|cx| {
                self.mac.poll_with_mut(cx, &mut cond_ticket, |mac, cx| {
                    // Register radio/timer wakers and check readiness in one shot.
                    mac.poll_wait_for_wake(cx, &mut buf)
                })
            })
            .await
            .map_err(MacError::Radio)?;
            drop(cond_ticket);

            // Phases 3-5: re-acquire the borrow and finish the cycle.
            self.mac
                .borrow_mut()
                .await
                .process_wake_reason(reason, &mut buf, &mut on_event)
                .await?;

            // Flush any pending TX or RX counter boundaries to durable storage.
            // Mirrors `Mac::next_event`. Errors are intentionally ignored—
            // persistence is best-effort and must not block the radio event
            // loop. Borrow is dropped before the next phase.
            {
                let mut mac = self.mac.borrow_mut().await;
                let _ = mac.service_counter_persistence().await;
                let _ = mac.service_rx_counter_persistence().await;
            }

            // New transmit work (e.g. a retransmit was enqueued) is
            // drained before the caller is let go, as in `Mac::next_event`;
            // see `Mac::has_unaired_tx`.
            if self.mac.borrow().await.has_unaired_tx() {
                continue;
            }
            return Ok(());
        }
    }

    /// Drive the shared MAC forever, invoking `on_event` for delivered events.
    ///
    /// This is the preferred long-lived driver API for standalone MAC-backed tasks.
    pub async fn run(
        &self,
        mut on_event: impl FnMut(LocalIdentityId, crate::MacEventRef<'_>),
    ) -> Result<(), MacError<<P::Radio as umsh_hal::Radio>::Error>> {
        loop {
            self.next_event(&mut on_event).await?;
        }
    }

    /// Drive the shared MAC forever while ignoring emitted events.
    pub async fn run_quiet(&self) -> Result<(), MacError<<P::Radio as umsh_hal::Radio>::Error>> {
        self.run(|_, _| {}).await
    }

    /// Fills a caller-provided buffer with random bytes from the shared coordinator RNG.
    pub async fn fill_random(&self, dest: &mut [u8]) {
        self.mac.borrow_mut().await.rng_mut().fill_bytes(dest);
    }

    /// How long to wait for an acknowledged answer to a question crossing
    /// `forwards` repeaters. See [`Mac::acknowledged_answer_wait_ms`].
    pub async fn acknowledged_answer_wait_ms(&self, forwards: u8) -> u64 {
        self.mac
            .borrow()
            .await
            .acknowledged_answer_wait_ms(forwards)
    }

    /// Returns the current coordinator clock time in milliseconds.
    pub async fn now_ms(&self) -> u64 {
        self.mac.borrow().await.clock().now_ms()
    }

    /// Have the driver complete a wake cycle no later than `deadline_ms`.
    /// See [`Mac::wake_by`].
    ///
    /// The borrow's release re-polls a driver waiting in
    /// [`next_event`](Self::next_event), so the request takes effect on the
    /// wait already in progress.
    pub async fn wake_by(&self, deadline_ms: u64) {
        self.mac.borrow_mut().await.wake_by(deadline_ms);
    }

    #[cfg(feature = "software-crypto")]
    /// Registers a forward-secret session's key with `peer`; see
    /// [`Mac::register_ephemeral`].
    pub async fn register_ephemeral(
        &self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
        peer: crate::PfsSessionPeer,
    ) -> Result<LocalIdentityId, CapacityError> {
        self.mac
            .borrow_mut()
            .await
            .register_ephemeral(parent, identity, peer)
    }

    #[cfg(feature = "software-crypto")]
    /// Registers a contact-exchange session key; see
    /// [`Mac::register_meet_identity`].
    pub async fn register_meet_identity(
        &self,
        parent: LocalIdentityId,
        identity: umsh_crypto::software::SoftwareIdentity,
    ) -> Result<LocalIdentityId, CapacityError> {
        self.mac
            .borrow_mut()
            .await
            .register_meet_identity(parent, identity)
    }

    /// Whether a frame sent under `id` is still in flight; see
    /// [`Mac::has_frames_in_flight`].
    pub async fn has_frames_in_flight(&self, id: LocalIdentityId) -> bool {
        self.mac.borrow().await.has_frames_in_flight(id)
    }

    #[cfg(feature = "software-crypto")]
    /// Removes a previously registered ephemeral identity.
    pub async fn remove_ephemeral(&self, id: LocalIdentityId) -> bool {
        self.mac.borrow_mut().await.remove_ephemeral(id)
    }

    /// Send everything from `id`, and the acks it returns, at `power_dbm`
    /// in dBm; `None` sends at the configured power.
    pub async fn set_tx_power_dbm(&self, id: LocalIdentityId, power_dbm: Option<i8>) {
        if let Some(slot) = self.mac.borrow_mut().await.identity_mut(id) {
            slot.set_tx_power_dbm(power_dbm);
        }
    }

    /// Decline new acknowledgment-requested frames whose payload type
    /// `admits` refuses; see [`Mac::set_payload_admission`].
    #[cfg(feature = "payload-admission")]
    pub async fn set_payload_admission(&self, admits: Option<fn(u8) -> bool>) {
        self.mac.borrow_mut().await.set_payload_admission(admits);
    }

    /// Decline new acknowledgment-requested frames from senders
    /// `admission` refuses; see [`Mac::set_sender_admission`].
    #[cfg(feature = "sender-admission")]
    pub async fn set_sender_admission(
        &self,
        admission: Option<&'static dyn crate::SenderAdmission>,
    ) {
        self.mac.borrow_mut().await.set_sender_admission(admission);
    }

    /// Take acknowledgment-requested MAC commands from `sender` for the next
    /// `for_ms`; see [`Mac::solicit`].
    #[cfg(feature = "sender-admission")]
    pub async fn solicit(&self, sender: PublicKey, for_ms: u64) {
        self.mac.borrow_mut().await.solicit(sender, for_ms);
    }

    /// Cancel a pending ACK-requested send, stopping retransmissions.
    ///
    /// Returns `true` if the pending ACK was found and removed.
    pub async fn cancel_pending_ack(
        &self,
        identity_id: LocalIdentityId,
        receipt: SendReceipt,
    ) -> bool {
        self.mac
            .borrow_mut()
            .await
            .cancel_pending_ack(identity_id, receipt)
    }

    /// Return the live TX frame counter for one identity, if registered.
    pub async fn frame_counter(&self, id: LocalIdentityId) -> Option<u32> {
        self.mac
            .borrow()
            .await
            .identity(id)
            .map(|slot| slot.frame_counter())
    }

    /// Return the persisted TX frame-counter boundary for one identity, if registered.
    pub async fn persisted_frame_counter(&self, id: LocalIdentityId) -> Option<u32> {
        self.mac
            .borrow()
            .await
            .identity(id)
            .map(|slot| slot.persisted_counter())
    }

    /// Invoke `f` for every peer currently registered in the shared registry.
    ///
    /// This covers all known peers, not just those with an active crypto session.
    pub async fn for_each_peer(&self, f: &mut dyn FnMut(umsh_core::PublicKey)) {
        let mac = self.mac.borrow().await;
        for (_, info) in mac.peer_registry().iter() {
            f(info.public_key);
        }
    }

    /// Whether the application holds `key` as a contact
    /// ([`PeerHolds::by_application`](crate::PeerHolds::by_application)).
    pub async fn is_application_peer(&self, key: &PublicKey) -> bool {
        self.mac
            .borrow()
            .await
            .peer_registry()
            .lookup_by_key(key)
            .is_some_and(|(_, peer)| peer.holds.by_application())
    }

    /// Whether an acknowledgment from `key` has completed a send of ours
    /// ([`PeerInfo::acknowledged`](crate::PeerInfo::acknowledged)): proof
    /// the peer holds a key for us.
    pub async fn is_acknowledged_peer(&self, key: &PublicKey) -> bool {
        self.mac
            .borrow()
            .await
            .peer_registry()
            .lookup_by_key(key)
            .is_some_and(|(_, peer)| peer.acknowledged)
    }

    /// Invoke `f` with the key of every group registered in the MAC.
    pub async fn for_each_group(&self, f: &mut dyn FnMut(&umsh_core::GroupKey)) {
        let mac = self.mac.borrow().await;
        for group in mac.groups().iter() {
            f(&group.group_key);
        }
    }

    /// Invoke `f` for each transmitter heard on the air, most recent
    /// reception first held.
    ///
    /// Copies each observation out rather than lending the table, so the
    /// borrow ends with the call and a caller may send while it walks them.
    pub async fn for_each_transmitter_observation(
        &self,
        f: &mut dyn FnMut(crate::TransmitterObservation),
    ) {
        let mac = self.mac.borrow().await;
        for observation in mac.transmitter_observations().iter() {
            f(*observation);
        }
    }

    /// The keys of every ephemeral identity registered: the addresses this
    /// MAC answers to besides its long-term identities'.
    pub async fn ephemeral_keys(&self) -> heapless::Vec<PublicKey, IDENTITIES> {
        self.mac.borrow().await.ephemeral_keys().collect()
    }

    /// See [`Mac::watch_retired_address`](crate::Mac::watch_retired_address).
    pub async fn watch_retired_address(
        &self,
        parent: LocalIdentityId,
        address: PublicKey,
        peer: PublicKey,
    ) -> Result<(), crate::CapacityError> {
        self.mac
            .borrow_mut()
            .await
            .watch_retired_address(parent, address, peer)
    }

    /// See [`Mac::forget_retired_address`](crate::Mac::forget_retired_address).
    pub async fn forget_retired_address(&self, address: &PublicKey) -> bool {
        self.mac.borrow_mut().await.forget_retired_address(address)
    }

    /// The retired addresses watched: addresses this MAC holds no key
    /// for, but whose traffic it still recognizes.
    pub async fn retired_addresses(&self) -> heapless::Vec<crate::RetiredAddress, RETIRED> {
        self.mac
            .borrow()
            .await
            .retired_addresses()
            .copied()
            .collect()
    }

    /// Return the public key of a local identity, if that slot is occupied.
    pub async fn identity_public_key(&self, id: LocalIdentityId) -> Option<PublicKey> {
        let mac = self.mac.borrow().await;
        Some(*mac.identity(id)?.identity().public_key())
    }

    /// Return the route currently cached for `peer`, if the peer is registered
    /// and a route has been learned for it.
    pub async fn peer_route(&self, peer: &umsh_core::PublicKey) -> Option<crate::CachedRoute> {
        let mac = self.mac.borrow().await;
        let (peer_id, _) = mac.peer_registry().lookup_by_key(peer)?;
        mac.peer_registry().get(peer_id)?.route.clone()
    }

    /// Forget the route cached for `peer`, returning whether one was held.
    pub async fn clear_peer_route(&self, peer: &umsh_core::PublicKey) -> bool {
        let mut mac = self.mac.borrow_mut().await;
        let Some((peer_id, _)) = mac.peer_registry().lookup_by_key(peer) else {
            return false;
        };
        mac.peer_registry_mut().clear_route(peer_id)
    }

    /// Install a route learned earlier, returning whether the peer was
    /// registered to receive it.
    ///
    /// The counterpart to [`Self::peer_route`], for a host that outlives
    /// the MAC it is talking through. A tool invoked once per command
    /// builds a new MAC every time and would otherwise rediscover the
    /// same path on every invocation, flooding the mesh to learn what it
    /// already knew a second ago.
    ///
    /// Only for a peer already registered: a route to somebody nothing
    /// is talking to has nowhere to live, and inventing a registration
    /// for it would evict a peer that is in use. A stale route costs one
    /// failed exchange, after which the ordinary ack-timeout retry
    /// rediscovers the path and overwrites this.
    pub async fn restore_peer_route(
        &self,
        peer: &umsh_core::PublicKey,
        route: crate::CachedRoute,
    ) -> bool {
        let mut mac = self.mac.borrow_mut().await;
        let Some((peer_id, _)) = mac.peer_registry().lookup_by_key(peer) else {
            return false;
        };
        mac.peer_registry_mut().update_route(peer_id, route);
        true
    }

    /// Record whether `peer` advertises itself as mobile, returning whether
    /// the peer was registered to receive it.
    ///
    /// A mobile peer keeps a flood hop of slack past the end of its route
    /// (see [`umsh_core::established_route_slack`]). Only for a peer already
    /// registered, for the same reason as [`Self::restore_peer_route`]; a
    /// peer registered later starts out not known to be mobile.
    pub async fn set_peer_mobile(&self, peer: &umsh_core::PublicKey, mobile: bool) -> bool {
        let mut mac = self.mac.borrow_mut().await;
        let Some((peer_id, _)) = mac.peer_registry().lookup_by_key(peer) else {
            return false;
        };
        mac.peer_registry_mut().set_mobile(peer_id, mobile)
    }

    /// Install `route` for `peer` and hold it for `hold_ms`, returning
    /// whether it took: the peer must be registered, and the MAC must have
    /// room for another hold (its `HOLDS` parameter).
    ///
    /// While held, no learned path replaces the route and no missed
    /// acknowledgment retires it, though a send that misses still falls back
    /// to a flood. What that flood teaches is kept as a candidate (see
    /// [`Self::peer_route_status`] and [`Self::adopt_learned_peer_route`]).
    /// When the hold ends the route stays as an ordinary one. Clearing the
    /// route ends the hold.
    ///
    /// `flood_hops` is the flood budget past the route's end, which a direct
    /// route spends from the start; see [`crate::RouteHold::flood_hops`].
    pub async fn hold_peer_route(
        &self,
        peer: &umsh_core::PublicKey,
        route: crate::CachedRoute,
        flood_hops: u8,
        hold_ms: u64,
    ) -> bool {
        let mut mac = self.mac.borrow_mut().await;
        let now_ms = mac.clock().now_ms();
        let Some((peer_id, _)) = mac.peer_registry().lookup_by_key(peer) else {
            return false;
        };
        mac.peer_registry_mut().hold_route(
            peer_id,
            route,
            flood_hops,
            now_ms.saturating_add(hold_ms),
            now_ms,
        )
    }

    /// End the hold on `peer`'s route by switching to the best path learned
    /// while it was held. `false` when nothing is held or nothing was learned.
    pub async fn adopt_learned_peer_route(&self, peer: &umsh_core::PublicKey) -> bool {
        let mut mac = self.mac.borrow_mut().await;
        let now_ms = mac.clock().now_ms();
        let Some((peer_id, _)) = mac.peer_registry().lookup_by_key(peer) else {
            return false;
        };
        mac.peer_registry_mut().adopt_candidate(peer_id, now_ms)
    }

    /// The route cached for `peer` with what is known about it: its hold, if
    /// any, and how long ago an acknowledgment last vouched for it. `None`
    /// for an unregistered peer.
    pub async fn peer_route_status(
        &self,
        peer: &umsh_core::PublicKey,
    ) -> Option<crate::PeerRouteStatus> {
        let mac = self.mac.borrow().await;
        let now_ms = mac.clock().now_ms();
        let (peer_id, info) = mac.peer_registry().lookup_by_key(peer)?;
        let hold = mac.peer_registry().route_hold(peer_id, now_ms);
        Some(crate::PeerRouteStatus {
            route: info.route.clone(),
            hold_remaining_ms: hold.map(|hold| hold.until_ms - now_ms),
            hold_flood_hops: hold.map(|hold| hold.flood_hops),
            fallback_acks: hold.map_or(0, |hold| hold.fallback_acks),
            candidate: hold.and_then(|hold| {
                hold.candidate
                    .as_ref()
                    .map(|candidate| candidate.route.clone())
            }),
            confirmed_age_ms: info
                .route_confirmed_ms()
                .map(|at| now_ms.saturating_sub(at)),
        })
    }

    /// Invoke `f` for each peer with an established crypto state for `id`,
    /// passing the peer's public key, last-accepted RX counter, and persisted RX boundary.
    /// The counters are the peer's own, shared by every identity it talks to.
    pub async fn for_each_peer_counter(
        &self,
        id: LocalIdentityId,
        f: &mut dyn FnMut(umsh_core::PublicKey, u32, u32),
    ) {
        let mac = self.mac.borrow().await;
        let Some(slot) = mac.identity(id) else {
            return;
        };
        for (peer_id, _) in slot.peer_crypto().iter() {
            let Some(info) = mac.peer_registry().get(*peer_id) else {
                continue;
            };
            let Some(entry) = mac.rx_windows().get(&info.public_key) else {
                continue;
            };
            f(
                info.public_key,
                entry.replay_window.last_accepted,
                entry.persisted_rx_counter(),
            );
        }
    }
}
