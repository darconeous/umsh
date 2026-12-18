//! Std-only simulated radio network and dummy platform components for tests.
//!
//! This module is intended for development, simulation, and examples. The
//! simulated network types are useful outside unit tests, but the dummy crypto
//! and RNG implementations are deliberately insecure and must not be used for
//! real deployments.

use core::convert::Infallible;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    vec::Vec,
};

use core::task::{Context, Poll, Waker};
use embedded_hal_async::delay::DelayNs;
use rand::{Rng, TryCryptoRng, TryRng};
use umsh_core::PublicKey;
use umsh_crypto::{
    AesCipher, AesProvider, CryptoEngine, NodeIdentity, Sha256Provider, SharedSecret,
};
use umsh_hal::{
    CadPolicy, Clock, CounterStore, KeyValueStore, Radio, RxInfo, RxOrigin, Snr, TxError, TxOptions,
};

use crate::{
    DEFAULT_ACKS, DEFAULT_DUP, DEFAULT_FRAME, DEFAULT_GROUPS, DEFAULT_IDENTITIES, DEFAULT_PEERS,
    DEFAULT_TX, Mac, OperatingPolicy, Platform, RepeaterConfig,
};

const DEFAULT_RSSI: i16 = -40;
const DEFAULT_SNR: Snr = Snr::from_decibels(10);

/// Convenience alias for a `Mac` instantiated with the simulated test components.
pub type TestMac<
    const IDENTITIES: usize = DEFAULT_IDENTITIES,
    const PEERS: usize = DEFAULT_PEERS,
    const GROUPS: usize = DEFAULT_GROUPS,
    const ACKS: usize = DEFAULT_ACKS,
    const TX: usize = DEFAULT_TX,
    const FRAME: usize = DEFAULT_FRAME,
    const DUP: usize = DEFAULT_DUP,
> = Mac<TestPlatform, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP>;

/// Convenience alias for a `Mac` instantiated with the modeled simulated components.
pub type ModeledTestMac<
    const IDENTITIES: usize = DEFAULT_IDENTITIES,
    const PEERS: usize = DEFAULT_PEERS,
    const GROUPS: usize = DEFAULT_GROUPS,
    const ACKS: usize = DEFAULT_ACKS,
    const TX: usize = DEFAULT_TX,
    const FRAME: usize = DEFAULT_FRAME,
    const DUP: usize = DEFAULT_DUP,
> = Mac<ModeledTestPlatform, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP>;

/// Platform bundle for the simulated test components.
pub struct TestPlatform;

impl Platform for TestPlatform {
    type Identity = DummyIdentity;
    type Aes = DummyAes;
    type Sha = DummySha;
    type Radio = SimulatedRadio;
    type Delay = DummyDelay;
    type Clock = DummyClock;
    type Rng = DummyRng;
    type CounterStore = DummyCounterStore;
    type KeyValueStore = DummyKeyValueStore;
}

/// Platform bundle for the modeled simulated components.
pub struct ModeledTestPlatform;

impl Platform for ModeledTestPlatform {
    type Identity = DummyIdentity;
    type Aes = DummyAes;
    type Sha = DummySha;
    type Radio = ModeledRadio;
    type Delay = DummyDelay;
    type Clock = DummyClock;
    type Rng = DummyRng;
    type CounterStore = DummyCounterStore;
    type KeyValueStore = DummyKeyValueStore;
}

/// Create a test MAC coordinator using the simulated components.
pub fn make_test_mac<
    const IDENTITIES: usize,
    const PEERS: usize,
    const GROUPS: usize,
    const ACKS: usize,
    const TX: usize,
    const FRAME: usize,
    const DUP: usize,
>(
    radio: SimulatedRadio,
    clock: DummyClock,
) -> TestMac<IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP> {
    Mac::new(
        radio,
        CryptoEngine::new(DummyAes, DummySha),
        clock,
        DummyRng::default(),
        DummyCounterStore,
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )
}

/// Create a test MAC coordinator using the modeled simulated components.
pub fn make_modeled_test_mac<
    const IDENTITIES: usize,
    const PEERS: usize,
    const GROUPS: usize,
    const ACKS: usize,
    const TX: usize,
    const FRAME: usize,
    const DUP: usize,
>(
    radio: ModeledRadio,
    clock: DummyClock,
) -> ModeledTestMac<IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP> {
    Mac::new(
        radio,
        CryptoEngine::new(DummyAes, DummySha),
        clock,
        DummyRng::default(),
        DummyCounterStore,
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )
}

/// Shared simulated radio topology and frame queues.
#[derive(Clone)]
pub struct SimulatedNetwork {
    inner: Rc<RefCell<NetworkState>>,
}

struct NetworkState {
    inboxes: Vec<VecDeque<QueuedFrame>>,
    links: Vec<Vec<LinkProfile>>,
    receivers: Receivers,
    /// Transmit attempts left that each radio finds the channel busy for.
    busy: Vec<u32>,
}

/// The waker each radio left when it found its inbox empty.
///
/// A radio's `poll_receive` that returns `Pending` has to be woken when a
/// frame reaches it, as a real driver's interrupt would; the network is
/// what knows when that happens.
#[derive(Default)]
struct Receivers(Vec<Option<Waker>>);

impl Receivers {
    fn add(&mut self) {
        self.0.push(None);
    }

    fn park(&mut self, id: usize, waker: &Waker) {
        match &mut self.0[id] {
            Some(parked) if parked.will_wake(waker) => {}
            slot => *slot = Some(waker.clone()),
        }
    }

    /// Take the waker of the radio `id`, to be woken once the state that
    /// holds it is no longer borrowed.
    fn take(&mut self, id: usize) -> Option<Waker> {
        self.0.get_mut(id).and_then(Option::take)
    }
}

fn wake_all(wakers: impl IntoIterator<Item = Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

struct QueuedFrame {
    data: Vec<u8>,
    rssi: i16,
    snr: Snr,
    origin: RxOrigin,
    /// When the frame finished arriving, on the network's clock; 0 where
    /// the network keeps no time.
    rx_end_ms: u64,
}

#[derive(Clone, Copy)]
struct LinkProfile {
    connected: bool,
    rssi: i16,
    snr: Snr,
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self {
            connected: false,
            rssi: DEFAULT_RSSI,
            snr: DEFAULT_SNR,
        }
    }
}

impl Default for SimulatedNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl SimulatedNetwork {
    /// Create an empty simulated network.
    pub fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(NetworkState {
                inboxes: Vec::new(),
                links: Vec::new(),
                receivers: Receivers::default(),
                busy: Vec::new(),
            })),
        }
    }

    /// Add a radio with default limits.
    pub fn add_radio(&self) -> SimulatedRadio {
        self.add_radio_with_config(256, 10)
    }

    /// Add a radio with explicit frame-size and airtime limits.
    pub fn add_radio_with_config(&self, max_frame_size: usize, t_frame_ms: u32) -> SimulatedRadio {
        let mut state = self.inner.borrow_mut();
        let id = state.inboxes.len();
        for row in &mut state.links {
            row.push(LinkProfile::default());
        }
        state.inboxes.push(VecDeque::new());
        state.receivers.add();
        state.busy.push(0);
        state.links.push(vec![LinkProfile::default(); id + 1]);
        SimulatedRadio {
            network: self.clone(),
            id,
            max_frame_size,
            t_frame_ms,
        }
    }

    /// Makes radio `id` find the channel busy on its next `attempts`
    /// sensed transmit attempts, each refused as channel-activity detection
    /// refuses one. A transmit that may go unsensed goes, and spends none.
    /// Zero clears the channel again.
    pub fn hold_channel_busy(&self, id: usize, attempts: u32) {
        let mut state = self.inner.borrow_mut();
        let Some(busy) = state.busy.get_mut(id) else {
            panic!("unknown simulated radio id {id}");
        };
        *busy = attempts;
    }

    /// Spends one of radio `id`'s busy attempts; whether there was one.
    fn channel_busy(&self, id: usize) -> bool {
        let mut state = self.inner.borrow_mut();
        let Some(busy) = state.busy.get_mut(id) else {
            panic!("unknown simulated radio id {id}");
        };
        let held = *busy > 0;
        *busy = busy.saturating_sub(1);
        held
    }

    /// Connect `from` to `to` with default signal values.
    pub fn connect(&self, from: usize, to: usize) {
        self.set_link(from, to, true, DEFAULT_RSSI, DEFAULT_SNR);
    }

    /// Connect two radios in both directions.
    pub fn connect_bidirectional(&self, a: usize, b: usize) {
        self.connect(a, b);
        self.connect(b, a);
    }

    /// Remove the directed link from `from` to `to`.
    pub fn disconnect(&self, from: usize, to: usize) {
        self.set_link(from, to, false, DEFAULT_RSSI, DEFAULT_SNR);
    }

    /// Configure one directed link with explicit signal values.
    pub fn set_link(&self, from: usize, to: usize, connected: bool, rssi: i16, snr: Snr) {
        let mut state = self.inner.borrow_mut();
        let Some(row) = state.links.get_mut(from) else {
            panic!("unknown simulated radio id {from}");
        };
        let Some(link) = row.get_mut(to) else {
            panic!("unknown simulated radio id {to}");
        };
        *link = LinkProfile {
            connected,
            rssi,
            snr,
        };
    }

    /// Inject a frame directly into one radio's receive queue.
    pub fn inject_frame(&self, to: usize, frame: &[u8]) {
        self.inject_frame_with_info(to, frame, DEFAULT_RSSI, DEFAULT_SNR);
    }

    /// Inject a frame directly into one radio's receive queue with explicit metadata.
    pub fn inject_frame_with_info(&self, to: usize, frame: &[u8], rssi: i16, snr: Snr) {
        let waker = {
            let mut state = self.inner.borrow_mut();
            let Some(queue) = state.inboxes.get_mut(to) else {
                panic!("unknown simulated radio id {to}");
            };
            queue.push_back(QueuedFrame {
                data: frame.to_vec(),
                rssi,
                snr,
                origin: RxOrigin::Air,
                rx_end_ms: 0,
            });
            state.receivers.take(to)
        };
        wake_all(waker);
    }

    fn transmit(&self, from: usize, frame: &[u8]) {
        let mut state = self.inner.borrow_mut();
        let Some(row) = state.links.get(from) else {
            panic!("unknown simulated radio id {from}");
        };
        let deliveries: Vec<(usize, i16, Snr)> = row
            .iter()
            .enumerate()
            .filter_map(|(to, link)| link.connected.then_some((to, link.rssi, link.snr)))
            .collect();
        let mut wakers = Vec::new();
        for (to, rssi, snr) in deliveries {
            state.inboxes[to].push_back(QueuedFrame {
                data: frame.to_vec(),
                rssi,
                snr,
                origin: RxOrigin::Air,
                rx_end_ms: 0,
            });
            wakers.extend(state.receivers.take(to));
        }
        drop(state);
        wake_all(wakers);
    }

    /// Take the next frame queued for radio `id`. With none queued, the
    /// result is empty and `waker` is woken when one arrives.
    fn receive(&self, id: usize, buf: &mut [u8], waker: &Waker) -> RxInfo {
        let mut state = self.inner.borrow_mut();
        let Some(queue) = state.inboxes.get_mut(id) else {
            panic!("unknown simulated radio id {id}");
        };
        let Some(frame) = queue.pop_front() else {
            state.receivers.park(id, waker);
            return RxInfo {
                len: 0,
                rssi: 0,
                snr: Snr::from_decibels(0),
                lqi: None,
                origin: RxOrigin::Air,
                buffered: None,
                rx_end_ms: Some(0),
            };
        };
        let len = frame.data.len().min(buf.len());
        buf[..len].copy_from_slice(&frame.data[..len]);
        RxInfo {
            len,
            rssi: frame.rssi,
            snr: frame.snr,
            lqi: None,
            origin: frame.origin,
            buffered: None,
            rx_end_ms: Some(frame.rx_end_ms),
        }
    }
}

/// Radio implementation backed by a [`SimulatedNetwork`].
#[derive(Clone)]
pub struct SimulatedRadio {
    network: SimulatedNetwork,
    id: usize,
    max_frame_size: usize,
    t_frame_ms: u32,
}

impl SimulatedRadio {
    /// Return the radio's stable identifier within the simulated network.
    pub fn id(&self) -> usize {
        self.id
    }
}

impl Radio for SimulatedRadio {
    type Error = ();

    async fn transmit(
        &mut self,
        data: &[u8],
        options: TxOptions,
    ) -> Result<(), TxError<Self::Error>> {
        // The network keeps no clock, so a deadline to skip sensing by is
        // taken as met.
        let sensed = !matches!(options.cad, CadPolicy::Skip | CadPolicy::SkipUntil { .. });
        if sensed && self.network.channel_busy(self.id) {
            return Err(TxError::CadTimeout);
        }
        self.network.transmit(self.id, data);
        Ok(())
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<RxInfo, Self::Error>> {
        let rx = self.network.receive(self.id, buf, cx.waker());
        if rx.len == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(rx))
        }
    }

    fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    fn t_frame_ms(&self) -> u32 {
        self.t_frame_ms
    }

    /// The model holds the channel for `t_frame_ms` whatever the length.
    fn airtime_ms(&self, _len: usize) -> u32 {
        self.t_frame_ms
    }
}

/// Link model used by [`ModeledNetwork`] to derive receive metadata and loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeledLinkProfile {
    pub connected: bool,
    pub base_rssi: i16,
    pub base_snr: Snr,
    pub rssi_jitter_dbm: i16,
    pub snr_jitter_centibels: i16,
    pub propagation_delay_ms: u32,
    pub drop_per_thousand: u16,
}

impl Default for ModeledLinkProfile {
    fn default() -> Self {
        Self {
            connected: false,
            base_rssi: DEFAULT_RSSI,
            base_snr: DEFAULT_SNR,
            rssi_jitter_dbm: 2,
            snr_jitter_centibels: 10,
            propagation_delay_ms: 0,
            drop_per_thousand: 0,
        }
    }
}

impl ModeledLinkProfile {
    /// Return a connected profile with the default modeled signal characteristics.
    pub fn connected() -> Self {
        Self {
            connected: true,
            ..Self::default()
        }
    }
}

/// How well a modeled radio's channel check sees a transmission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModeledCarrierSense {
    /// How long a transmission has been on the air before a check can see
    /// it: the check's own length, the turnaround from checking to sending,
    /// and the symbols a detector needs. Two radios whose checks fall this
    /// close together both find the channel clear.
    pub blind_ms: u64,
    /// How many checks in a thousand miss a transmission they could have
    /// seen. A radio that is receiving a frame intact knows the channel is
    /// busy without a check, so this applies only where what is on the air
    /// has collided at that radio.
    pub miss_per_thousand: u16,
}

/// When the stronger of two frames that overlap at a receiver survives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeledCapture {
    /// How much stronger it has to be.
    pub margin_db: i16,
    /// How long after the weaker frame's start it may still arrive: once a
    /// receiver has locked onto a frame it stays with it, and a stronger
    /// one arriving later ruins that frame and is missed itself.
    pub lock_ms: u64,
}

/// Shared simulated network with scheduled delivery, jitter, packet loss, and coarse collision modeling.
#[derive(Clone)]
pub struct ModeledNetwork {
    inner: Rc<RefCell<ModeledNetworkState>>,
    clock: DummyClock,
}

struct ModeledNetworkState {
    inboxes: Vec<VecDeque<QueuedFrame>>,
    receivers: Receivers,
    links: Vec<Vec<ModeledLinkProfile>>,
    in_flight: Vec<InFlightTransmission>,
    scheduled: Vec<ScheduledDelivery>,
    rng: ModeledRng,
    carrier_sense: ModeledCarrierSense,
    capture: Option<ModeledCapture>,
}

struct InFlightTransmission {
    from: usize,
    start_ms: u64,
    end_ms: u64,
}

struct ScheduledDelivery {
    to: usize,
    available_at_ms: u64,
    start_ms: u64,
    end_ms: u64,
    data: Vec<u8>,
    rssi: i16,
    snr: Snr,
    collided: bool,
}

impl ModeledNetwork {
    /// Create an empty modeled network with a shared clock starting at 0 ms.
    pub fn new() -> Self {
        Self::with_clock(DummyClock::new(0))
    }

    /// Create an empty modeled network using a caller-supplied shared clock.
    pub fn with_clock(clock: DummyClock) -> Self {
        Self {
            inner: Rc::new(RefCell::new(ModeledNetworkState {
                inboxes: Vec::new(),
                receivers: Receivers::default(),
                links: Vec::new(),
                in_flight: Vec::new(),
                scheduled: Vec::new(),
                rng: ModeledRng::new(0x554d_5348),
                carrier_sense: ModeledCarrierSense::default(),
                capture: None,
            })),
            clock,
        }
    }

    /// Return the shared modeled clock.
    pub fn clock(&self) -> DummyClock {
        self.clock.clone()
    }

    /// Advance the shared simulation time.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.clock.advance_ms(delta_ms);
        self.promote_due_frames();
    }

    /// Override the deterministic RNG seed used for loss/jitter sampling.
    pub fn reseed(&self, seed: u64) {
        self.inner.borrow_mut().rng = ModeledRng::new(seed);
    }

    /// Replace the perfect, instant channel check with one that has a
    /// blind spell and misses.
    pub fn set_carrier_sense(&self, carrier_sense: ModeledCarrierSense) {
        self.inner.borrow_mut().carrier_sense = carrier_sense;
    }

    /// Let the stronger of two overlapping frames survive at a receiver,
    /// where by default both are lost.
    pub fn set_capture(&self, capture: ModeledCapture) {
        self.inner.borrow_mut().capture = Some(capture);
    }

    /// Add a modeled radio with default limits.
    pub fn add_radio(&self) -> ModeledRadio {
        self.add_radio_with_config(256, 100)
    }

    /// Add a modeled radio with explicit frame-size and airtime limits.
    pub fn add_radio_with_config(&self, max_frame_size: usize, t_frame_ms: u32) -> ModeledRadio {
        let mut state = self.inner.borrow_mut();
        let id = state.inboxes.len();
        for row in &mut state.links {
            row.push(ModeledLinkProfile::default());
        }
        state.inboxes.push(VecDeque::new());
        state.receivers.add();
        state
            .links
            .push(vec![ModeledLinkProfile::default(); id + 1]);
        ModeledRadio {
            network: self.clone(),
            id,
            max_frame_size,
            t_frame_ms,
            airtime_by_length: false,
        }
    }

    /// Add a modeled radio whose frames hold the channel in proportion to
    /// their length, a maximum-size frame taking `t_frame_ms`.
    pub fn add_radio_with_airtime_by_length(
        &self,
        max_frame_size: usize,
        t_frame_ms: u32,
    ) -> ModeledRadio {
        ModeledRadio {
            airtime_by_length: true,
            ..self.add_radio_with_config(max_frame_size, t_frame_ms)
        }
    }

    /// Connect `from` to `to` using the default modeled link profile.
    pub fn connect(&self, from: usize, to: usize) {
        self.set_link_profile(from, to, ModeledLinkProfile::connected());
    }

    /// Connect two radios in both directions using the default modeled link profile.
    pub fn connect_bidirectional(&self, a: usize, b: usize) {
        self.connect(a, b);
        self.connect(b, a);
    }

    /// Remove the directed link from `from` to `to`.
    pub fn disconnect(&self, from: usize, to: usize) {
        self.set_link_profile(from, to, ModeledLinkProfile::default());
    }

    /// Configure one directed link with an explicit modeled profile.
    pub fn set_link_profile(&self, from: usize, to: usize, profile: ModeledLinkProfile) {
        let mut state = self.inner.borrow_mut();
        let Some(row) = state.links.get_mut(from) else {
            panic!("unknown modeled radio id {from}");
        };
        let Some(link) = row.get_mut(to) else {
            panic!("unknown modeled radio id {to}");
        };
        *link = profile;
    }

    /// Hand `frame` to one radio as a reception from `bearer`: at once,
    /// unmeasured, and outside the radio channel, so it neither collides
    /// nor occupies the air.
    pub fn deliver_from_bearer(&self, to: usize, frame: &[u8], bearer: umsh_hal::BearerId) {
        let waker = {
            let mut state = self.inner.borrow_mut();
            let Some(queue) = state.inboxes.get_mut(to) else {
                panic!("unknown modeled radio id {to}");
            };
            queue.push_back(QueuedFrame {
                data: frame.to_vec(),
                rssi: 0,
                snr: Snr::from_centibels(0),
                origin: RxOrigin::Bearer(bearer),
                rx_end_ms: self.clock.now_ms(),
            });
            state.receivers.take(to)
        };
        wake_all(waker);
    }

    /// Return whether any future deliveries are still pending.
    pub fn has_pending_deliveries(&self) -> bool {
        !self.inner.borrow().scheduled.is_empty()
    }

    fn promote_due_frames(&self) {
        let now_ms = self.clock.now_ms();
        let mut state = self.inner.borrow_mut();
        state.in_flight.retain(|tx| tx.end_ms > now_ms);
        let mut wakers = Vec::new();
        let mut index = 0usize;
        while index < state.scheduled.len() {
            if state.scheduled[index].available_at_ms > now_ms {
                index += 1;
                continue;
            }
            let delivery = state.scheduled.swap_remove(index);
            if delivery.collided {
                continue;
            }
            state.inboxes[delivery.to].push_back(QueuedFrame {
                data: delivery.data,
                rssi: delivery.rssi,
                snr: delivery.snr,
                origin: RxOrigin::Air,
                rx_end_ms: delivery.end_ms,
            });
            wakers.extend(state.receivers.take(delivery.to));
        }
        drop(state);
        wake_all(wakers);
    }

    fn channel_busy(&self, from: usize, now_ms: u64) -> bool {
        let mut state = self.inner.borrow_mut();
        let ModeledCarrierSense {
            blind_ms,
            miss_per_thousand,
        } = state.carrier_sense;
        let audible = state.in_flight.iter().any(|tx| {
            tx.from != from
                && tx.start_ms.saturating_add(blind_ms) <= now_ms
                && now_ms < tx.end_ms
                && state
                    .links
                    .get(tx.from)
                    .and_then(|row| row.get(from))
                    .map(|profile| profile.connected)
                    .unwrap_or(false)
        });
        if !audible {
            return false;
        }
        let receiving = state.scheduled.iter().any(|delivery| {
            delivery.to == from
                && !delivery.collided
                && delivery.start_ms.saturating_add(blind_ms) <= now_ms
                && now_ms < delivery.end_ms
        });
        receiving || !(miss_per_thousand > 0 && state.rng.random_u16(1000) < miss_per_thousand)
    }

    fn transmit(
        &self,
        from: usize,
        frame: &[u8],
        t_frame_ms: u32,
        options: TxOptions,
    ) -> Result<(), TxError<()>> {
        self.promote_due_frames();
        let now_ms = self.clock.now_ms();
        if !options.cad.skips_cad_at(now_ms) && self.channel_busy(from, now_ms) {
            return Err(TxError::CadTimeout);
        }

        let mut state = self.inner.borrow_mut();
        let Some(row) = state.links.get(from) else {
            panic!("unknown modeled radio id {from}");
        };
        // A half-duplex radio cannot start a frame while it is still sending
        // one. A real driver's transmit blocks for the airtime; the model has
        // no way to block a caller, so the new frame queues behind whatever
        // this radio still has on the air. Without this a node polled twice
        // inside one frame time transmits over itself, and every neighbour
        // discards both copies as a collision.
        let busy_until_ms = state
            .in_flight
            .iter()
            .filter(|tx| tx.from == from)
            .map(|tx| tx.end_ms)
            .max()
            .unwrap_or(0);
        let start_ms = now_ms.max(busy_until_ms);
        let end_ms = start_ms.saturating_add(u64::from(t_frame_ms));
        let deliveries: Vec<(usize, ModeledLinkProfile)> = row
            .iter()
            .enumerate()
            .filter_map(|(to, link)| link.connected.then_some((to, *link)))
            .collect();

        for (to, profile) in deliveries {
            if profile.drop_per_thousand > 0
                && state.rng.random_u16(1000) < profile.drop_per_thousand
            {
                continue;
            }

            let rssi_jitter = if profile.rssi_jitter_dbm > 0 {
                state
                    .rng
                    .random_i16_inclusive(-profile.rssi_jitter_dbm, profile.rssi_jitter_dbm)
            } else {
                0
            };
            let snr_jitter = if profile.snr_jitter_centibels > 0 {
                state.rng.random_i16_inclusive(
                    -profile.snr_jitter_centibels,
                    profile.snr_jitter_centibels,
                )
            } else {
                0
            };
            let propagation_delay_ms = u64::from(profile.propagation_delay_ms);
            let available_at_ms = end_ms.saturating_add(propagation_delay_ms);
            let mut delivery = ScheduledDelivery {
                to,
                available_at_ms,
                start_ms,
                end_ms,
                data: frame.to_vec(),
                rssi: profile.base_rssi.saturating_add(rssi_jitter),
                snr: Snr::from_centibels(
                    profile.base_snr.as_centibels().saturating_add(snr_jitter),
                ),
                collided: false,
            };

            let capture = state.capture;
            // Whether `strong` survives overlapping `weak` at one receiver.
            let survives = |strong: (i16, u64), weak: (i16, u64)| {
                capture.is_some_and(|capture| {
                    strong.0 >= weak.0.saturating_add(capture.margin_db)
                        && strong.1 <= weak.1.saturating_add(capture.lock_ms)
                })
            };
            for existing in &mut state.scheduled {
                if existing.to != to {
                    continue;
                }
                if existing.start_ms < end_ms && start_ms < existing.end_ms {
                    let (old, new) = (
                        (existing.rssi, existing.start_ms),
                        (delivery.rssi, start_ms),
                    );
                    if !survives(old, new) {
                        existing.collided = true;
                    }
                    if !survives(new, old) {
                        delivery.collided = true;
                    }
                }
            }
            // A radio that is sending hears nothing.
            if state
                .in_flight
                .iter()
                .any(|tx| tx.from == to && tx.start_ms < end_ms && start_ms < tx.end_ms)
            {
                delivery.collided = true;
            }

            state.scheduled.push(delivery);
        }
        // Nor does this one hear what was arriving when it started.
        for existing in &mut state.scheduled {
            if existing.to == from && existing.start_ms < end_ms && start_ms < existing.end_ms {
                existing.collided = true;
            }
        }

        state.in_flight.push(InFlightTransmission {
            from,
            start_ms,
            end_ms,
        });
        Ok(())
    }

    /// Take the next frame due at radio `id`. With none due, the result is
    /// empty and `waker` is woken when one becomes due—which takes the
    /// shared clock being moved through [`advance_ms`](Self::advance_ms).
    fn receive(&self, id: usize, buf: &mut [u8], waker: &Waker) -> RxInfo {
        self.promote_due_frames();
        let mut state = self.inner.borrow_mut();
        let Some(queue) = state.inboxes.get_mut(id) else {
            panic!("unknown modeled radio id {id}");
        };
        let Some(frame) = queue.pop_front() else {
            state.receivers.park(id, waker);
            return RxInfo {
                len: 0,
                rssi: 0,
                snr: Snr::from_decibels(0),
                lqi: None,
                origin: RxOrigin::Air,
                buffered: None,
                rx_end_ms: Some(0),
            };
        };
        let len = frame.data.len().min(buf.len());
        buf[..len].copy_from_slice(&frame.data[..len]);
        RxInfo {
            len,
            rssi: frame.rssi,
            snr: frame.snr,
            lqi: None,
            origin: frame.origin,
            buffered: None,
            rx_end_ms: Some(frame.rx_end_ms),
        }
    }
}

impl Default for ModeledNetwork {
    fn default() -> Self {
        Self::new()
    }
}

/// Radio implementation backed by a [`ModeledNetwork`].
#[derive(Clone)]
pub struct ModeledRadio {
    network: ModeledNetwork,
    id: usize,
    max_frame_size: usize,
    t_frame_ms: u32,
    airtime_by_length: bool,
}

/// What a frame's preamble and header cost, in payload bytes.
const MODELED_FRAME_OVERHEAD: usize = 16;

#[derive(Clone, Copy)]
struct ModeledRng(u64);

impl ModeledRng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x.max(1);
        x as u32
    }

    fn random_u16(&mut self, upper_exclusive: u16) -> u16 {
        if upper_exclusive == 0 {
            0
        } else {
            (self.next_u32() % u32::from(upper_exclusive)) as u16
        }
    }

    fn random_i16_inclusive(&mut self, min: i16, max: i16) -> i16 {
        if min >= max {
            min
        } else {
            let span = (i32::from(max) - i32::from(min) + 1) as u32;
            (i32::from(min) + (self.next_u32() % span) as i32) as i16
        }
    }
}

impl ModeledRadio {
    /// Return the radio's stable identifier within the modeled network.
    pub fn id(&self) -> usize {
        self.id
    }
}

impl Radio for ModeledRadio {
    type Error = ();

    async fn transmit(
        &mut self,
        data: &[u8],
        options: TxOptions,
    ) -> Result<(), TxError<Self::Error>> {
        self.network
            .transmit(self.id, data, self.airtime_ms(data.len()), options)
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<RxInfo, Self::Error>> {
        let rx = self.network.receive(self.id, buf, cx.waker());
        if rx.len == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(rx))
        }
    }

    fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    fn t_frame_ms(&self) -> u32 {
        self.t_frame_ms
    }

    /// How long the model holds the channel for a frame: `t_frame_ms`
    /// whatever the length, unless the radio was added to go by length.
    fn airtime_ms(&self, len: usize) -> u32 {
        if !self.airtime_by_length {
            return self.t_frame_ms;
        }
        let len = len.min(self.max_frame_size);
        let scaled = u64::from(self.t_frame_ms) * (MODELED_FRAME_OVERHEAD + len) as u64
            / (MODELED_FRAME_OVERHEAD + self.max_frame_size) as u64;
        scaled.max(1) as u32
    }
}

/// Minimal `NodeIdentity` implementation used by tests and simulations.
///
/// This type is not suitable for production use.
#[derive(Clone)]
pub struct DummyIdentity {
    public_key: PublicKey,
}

impl DummyIdentity {
    /// Construct a dummy identity from fixed public-key bytes.
    ///
    /// When the `software-crypto` feature is enabled the supplied bytes
    /// are treated as a *seed* and run through Ed25519 key derivation so
    /// that the resulting public key is always a valid point on the
    /// curve. This keeps test code source-compatible (callers still pass
    /// distinguishable byte patterns like `[0xAB; 32]`) while letting
    /// the MAC layer enforce real curve validation in `add_peer`.
    ///
    /// Without `software-crypto` the bytes are used verbatim—useful
    /// for `no_std` test scenarios where Ed25519 derivation is not
    /// available, and where the validator is also compiled out.
    pub fn new(bytes: [u8; 32]) -> Self {
        #[cfg(feature = "software-crypto")]
        let public_key = {
            use umsh_crypto::NodeIdentity;
            *umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&bytes).public_key()
        };
        #[cfg(not(feature = "software-crypto"))]
        let public_key = PublicKey(bytes);
        Self { public_key }
    }

    /// Construct a dummy identity from a raw `PublicKey` without
    /// running it through Ed25519 derivation. Intended for callers that
    /// need exact control over the test public-key bytes (e.g. to
    /// construct a key that the validator should reject).
    pub fn from_public_key(public_key: PublicKey) -> Self {
        Self { public_key }
    }
}

impl NodeIdentity for DummyIdentity {
    type Error = ();

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    async fn sign(&self, _message: &[u8]) -> Result<[u8; 64], Self::Error> {
        Ok([0u8; 64])
    }

    async fn agree(&self, peer: &PublicKey) -> Result<SharedSecret, Self::Error> {
        let mut out = [0u8; 32];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = self.public_key.0[index] ^ peer.0[index];
        }
        Ok(SharedSecret(out))
    }
}

/// Dummy XOR-based cipher used by tests.
///
/// This type is intentionally insecure.
pub struct DummyCipher {
    key: [u8; 32],
}

impl AesCipher for DummyCipher {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        for (byte, key) in block.iter_mut().zip(self.key.iter()) {
            *byte ^= *key;
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.encrypt_block(block);
    }
}

/// Dummy AES provider used by tests.
///
/// This type is intentionally insecure.
#[derive(Clone, Copy)]
pub struct DummyAes;

impl AesProvider for DummyAes {
    type Cipher = DummyCipher;

    fn new_cipher(&self, key: &[u8; 32]) -> Self::Cipher {
        DummyCipher { key: *key }
    }
}

/// Dummy SHA/HMAC provider used by tests.
///
/// This type is intentionally insecure.
#[derive(Clone, Copy)]
pub struct DummySha;

impl Sha256Provider for DummySha {
    fn hash(&self, data: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in data {
            for (index, byte) in chunk.iter().enumerate() {
                out[index % 32] ^= *byte;
            }
        }
        out
    }

    fn hmac(&self, key: &[u8], data: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, byte) in key.iter().enumerate() {
            out[index % 32] ^= *byte;
        }
        for chunk in data {
            for (index, byte) in chunk.iter().enumerate() {
                out[index % 32] ^= *byte;
            }
        }
        out
    }
}

/// Mutable monotonic test clock.
#[derive(Clone, Default)]
pub struct DummyClock {
    now_ms: Rc<Cell<u64>>,
}

impl DummyClock {
    /// Create the clock starting at `now_ms`.
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms: Rc::new(Cell::new(now_ms)),
        }
    }

    /// Advance the clock by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.set(self.now_ms.get().saturating_add(delta_ms));
    }

    /// Set the current clock value.
    pub fn set_ms(&self, now_ms: u64) {
        self.now_ms.set(now_ms);
    }
}

impl Clock for DummyClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.get()
    }
}

/// No-op async delay used only to satisfy the platform bundle in tests.
#[derive(Clone, Copy, Default)]
pub struct DummyDelay;

impl DelayNs for DummyDelay {
    async fn delay_ns(&mut self, _ns: u32) {}
}

/// Deterministic byte-filling RNG used by tests.
///
/// This type is intentionally predictable: each byte is one more than the
/// last. A nonzero second field switches it to a xorshift generator seeded
/// with that value, still deterministic, for surveys whose draws must be
/// spread like a real generator's.
#[derive(Clone, Default)]
pub struct DummyRng(pub u8, pub u64);

impl TryRng for DummyRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for byte in dest.iter_mut() {
            if self.1 != 0 {
                self.1 ^= self.1 << 13;
                self.1 ^= self.1 >> 7;
                self.1 ^= self.1 << 17;
                *byte = (self.1 >> 32) as u8;
                continue;
            }
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

impl TryCryptoRng for DummyRng {}

/// No-op counter store used by tests.
#[derive(Clone, Copy, Default)]
pub struct DummyCounterStore;

impl CounterStore for DummyCounterStore {
    type Error = ();

    async fn load(&self, _context: &[u8]) -> Result<u32, Self::Error> {
        Ok(0)
    }

    async fn store(&self, _context: &[u8], _value: u32) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn flush(&self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// No-op key-value store used only to satisfy the platform bundle in tests.
#[derive(Clone, Copy, Default)]
pub struct DummyKeyValueStore;

impl KeyValueStore for DummyKeyValueStore {
    type Error = ();

    async fn load(&self, _key: &[u8], _buf: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        Ok(None)
    }

    async fn store(&self, _key: &[u8], _value: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn delete(&self, _key: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}
