//! The device node: a full `umsh-mac`/`umsh-node` stack running on the
//! device itself, alongside the ULCP session.
//!
//! The device identity "exists even when no phone is attached" (ULCP spec
//! §Identities); this module is what makes that true. It is an ordinary
//! MAC + `Host` pump with the device's constraints baked into
//! [`DeviceNodePlatform`]:
//!
//! - **Radio** is a `LoraphyRadio` over the node's virtual mux bundle
//!   ([`NODE_CH`], mux client B) behind the shared duty-ledger gate: the
//!   session and the node share one physical radio through `radio_mux`
//!   and draw from one combined `PROP_PHY_DUTY_LIMIT` budget. A refused
//!   transmit is backed off from like a busy channel and, once its
//!   attempts run out, abandoned as duty-limited rather than killing the
//!   pump.
//! - **Rng** is a ChaCha12 CSPRNG seeded from the board's hardware TRNG
//!   at boot ([`NodeRng`]): project policy forbids non-crypto RNGs, and
//!   under BLE builds the RNG peripheral is not ours to read at runtime.
//!   A board that harvests entropy later offers it through
//!   [`NODE_RESEED`].
//! - **The counter store** is the board's—the `CS` parameter—so TX
//!   reservation boundaries for the device identity and per-peer RX
//!   replay boundaries survive power cycles, flushed from inside the MAC
//!   pump as one whole-map record per persistence pass with anything due.
//!
//! The node **always exists**: a device identity is generated and
//! persisted at first boot, so bring-up is unconditional and the only
//! question is whether the node is *transmitting*. That is configuration
//!—the PHY enable state and the forwarding switch—plus the
//! `NODE_ACTIVE` gate, which closes while a factory reset is in flight
//! (the identity has been erased from storage but the running MAC still
//! holds it until the reboot that completes the wipe).
//!
//! Beacon requests arrive through [`BEACON_TRIGGER`] rather than from any
//! specific button handler: the trigger is an input, so a button press,
//! bring-up, and the advertisement-policy timers in [`advert_loop`] all
//! reach the radio by one path.
//!
//! # Board seam
//!
//! Embassy task functions cannot be generic, so the spawnable tasks stay
//! in each firmware as thin shims around the `*_loop` functions here, and
//! the board owns the two statics whose types depend on `CS`: the MAC
//! cell and its counter store. Everything else—every static whose type
//! is fixed, and every line of logic—is here once.

extern crate alloc;

use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_sync::watch::Watch;
use embassy_time::{Duration, Instant, Timer, with_timeout};
use umsh_radio_loraphy::LatestSlot;

use umsh_core::{GroupKey, PublicKey};
use umsh_crypto::CryptoEngine;
use umsh_crypto::software::{SoftwareAes, SoftwareIdentity, SoftwareSha256};
use umsh_hal::{CounterStore, EmbassyClock, NoKeyValueStore};
use umsh_mac::{
    MacCounters, MacHandle, OperatingPolicy, RepeaterConfig, RepeaterMode, RepeaterState,
    SendOptions,
};
use umsh_node::location::NodeLocation;
use umsh_node::{
    Group as NodeGroup, Host, LocalNode, NodeCapabilities, NodeIdentityProfile, NodeRole,
    default_respond_policy, never_respond_policy,
};
use umsh_sync::AsyncRefCell;
use umsh_ulcp::announce::AnnouncementKind;
use umsh_ulcp::ids::{repeater_mode, repeater_state};
use umsh_ulcp::stats::{Counter, Mirror, StatsLedger};
use umsh_ulcp_device::{
    AnnounceRequest, IdentityForm, MAX_DEV_ADMINS, MAX_DEV_PEERS, MAX_DEVICE_NAME_LEN,
    MAX_GROUP_KEYS,
};

use crate::driver::DevDomainSnapshot;
use crate::duty_gate::DutyGatedRadio;
use crate::log::debug_log;
use crate::reseed::{ReseedSlot, ReseedingRng};

/// The mutex kind guarding the node's statics.
///
/// The nRF images run a single thread-mode executor, where
/// `ThreadModeRawMutex` is a no-op lock—worth keeping, because these
/// statics sit in the radio RX/TX path on boards whose BLE controller
/// (MPSL/SDC) has hard real-time deadlines that a critical section would
/// intrude on. Boards without that constraint take the portable default.
///
/// `embassy_sync` only defines `ThreadModeRawMutex` for bare-metal targets,
/// so the host build takes the portable default regardless of the feature,
/// which is the correct choice under a hosted OS anyway: the host
/// communicator runs the device node there.
#[cfg(all(feature = "node-thread-mode-mutex", target_os = "none"))]
pub type NodeMutex = embassy_sync::blocking_mutex::raw::ThreadModeRawMutex;
#[cfg(not(all(feature = "node-thread-mode-mutex", target_os = "none")))]
pub type NodeMutex = CriticalSectionRawMutex;

// ─── Platform ────────────────────────────────────────────────────────────────

/// Fresh seeds for the node's generator, from a board that harvests
/// entropy after boot. A board that never offers one runs on its boot
/// seed, and its stream is the plain ChaCha12 one.
pub static NODE_RESEED: ReseedSlot = ReseedSlot::new();

/// ChaCha12 CSPRNG adapter implementing the `rand 0.10` traits the MAC
/// requires (`Platform::Rng: rand::CryptoRng`). Seeded at boot from the
/// board's hardware TRNG, exactly like the session's `IdentityRng`,
/// while that source is still ours to read, and rekeyed from
/// [`NODE_RESEED`] afterwards.
pub struct NodeRng(ReseedingRng);

impl NodeRng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(ReseedingRng::new(seed, &NODE_RESEED))
    }
}

impl rand::TryRng for NodeRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand_core::RngCore::next_u32(&mut self.0))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand_core::RngCore::next_u64(&mut self.0))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        rand_core::RngCore::fill_bytes(&mut self.0, dest);
        Ok(())
    }
}

// ChaCha12 is a cryptographically secure generator; the seed comes from
// the board's hardware TRNG.
impl rand::TryCryptoRng for NodeRng {}

/// `umsh_mac::Platform` bundle for the device node, generic only over the
/// board's counter store—the one piece of the platform that is
/// genuinely per-board, because it is backed by that board's flash.
pub struct DeviceNodePlatform<CS>(core::marker::PhantomData<CS>);

/// The node's radio path: its virtual mux bundle behind the shared
/// duty-ledger admission gate.
pub type DeviceNodeRadio =
    DutyGatedRadio<umsh_radio_loraphy::LoraphyRadio<NodeMutex, 4, 2>, EmbassyClock>;

impl<CS: CounterStore + 'static> umsh_mac::Platform for DeviceNodePlatform<CS> {
    type Identity = SoftwareIdentity;
    type Aes = SoftwareAes;
    type Sha = SoftwareSha256;
    type Radio = DeviceNodeRadio;
    type Delay = embassy_time::Delay;
    type Clock = EmbassyClock;
    type Rng = NodeRng;
    type CounterStore = CS;
    type KeyValueStore = NoKeyValueStore;
}

/// Every node the device domain names, which is what the MAC peer table
/// has to hold: a full peer list and a full administrator list can be
/// provisioned at once, and each needs a pairwise session.
pub const MAX_NODE_PEERS: usize = MAX_DEV_PEERS + MAX_DEV_ADMINS;

/// The MAC peer table. A communicator also talks with nodes it has not
/// saved—whoever it chats with directly, and group members it asks
/// something of—so it holds twice what the device domain names.
#[cfg(not(feature = "communicator"))]
pub const NODE_PEERS: usize = MAX_NODE_PEERS;
#[cfg(feature = "communicator")]
pub const NODE_PEERS: usize = 2 * MAX_NODE_PEERS;

/// The MAC's identities: the device identity, and on a communicator one
/// ephemeral identity for each session with forward secrecy that its chats
/// can hold at once.
#[cfg(not(feature = "communicator"))]
pub const NODE_IDENTITIES: usize = 1;
#[cfg(feature = "communicator")]
pub const NODE_IDENTITIES: usize = 1 + 4;
/// Strangers—senders not registered as peers—whose receive windows the
/// device node's MAC keeps.
pub const NODE_RX_STRANGERS: usize = 8;
/// Retired addresses the device node's MAC watches: one for each session
/// with forward secrecy a communicator's chats ended or lost to a restart
/// whose peer has not yet acknowledged the End. Only a communicator holds
/// such sessions.
#[cfg(not(feature = "communicator"))]
pub const NODE_RETIRED: usize = 0;
#[cfg(feature = "communicator")]
pub const NODE_RETIRED: usize = umsh_mac::DEFAULT_RETIRED;

/// Pending acknowledgments and transmit slots: beacons and answers alone,
/// or on a communicator its chats' frames as well.
#[cfg(not(feature = "communicator"))]
pub const NODE_ACKS: usize = 4;
#[cfg(feature = "communicator")]
pub const NODE_ACKS: usize = 8;
#[cfg(not(feature = "communicator"))]
pub const NODE_TX: usize = 4;
#[cfg(feature = "communicator")]
pub const NODE_TX: usize = 8;

/// Routes a person has chosen and the MAC holds against learned ones: none
/// on a device without a screen, and a handful on a communicator.
#[cfg(not(feature = "communicator"))]
pub const NODE_ROUTE_HOLDS: usize = 0;
#[cfg(feature = "communicator")]
pub const NODE_ROUTE_HOLDS: usize = 8;

/// Device-node MAC sized to the session's device-domain tables, which are
/// the only provisioning source it has: [`NODE_IDENTITIES`] identities,
/// [`NODE_PEERS`] peers,
/// `MAX_GROUP_KEYS` groups (a smaller MAC table would refuse groups
/// the property surface accepted), [`NODE_ACKS`] pending ACKs,
/// [`NODE_TX`] TX slots, 255-byte frames, 32-entry dup cache,
/// [`NODE_ROUTE_HOLDS`] held routes, [`NODE_RX_STRANGERS`] stranger
/// receive windows beside one per peer, and [`NODE_RETIRED`] retired
/// addresses.
pub type DeviceNodeMac<CS> = umsh_mac::Mac<
    DeviceNodePlatform<CS>,
    NODE_IDENTITIES,
    NODE_PEERS,
    MAX_GROUP_KEYS,
    NODE_ACKS,
    NODE_TX,
    255,
    32,
    NODE_ROUTE_HOLDS,
    NODE_RX_STRANGERS,
    NODE_RETIRED,
>;
pub type DeviceNodeHandle<CS> = MacHandle<
    'static,
    DeviceNodePlatform<CS>,
    NODE_IDENTITIES,
    NODE_PEERS,
    MAX_GROUP_KEYS,
    NODE_ACKS,
    NODE_TX,
    255,
    32,
    NODE_ROUTE_HOLDS,
    NODE_RX_STRANGERS,
    NODE_RETIRED,
>;
pub type DeviceNodeHost<CS> = Host<DeviceNodeHandle<CS>>;
pub type DeviceNode<CS> = LocalNode<DeviceNodeHandle<CS>>;

/// The uninitialized arena a board declares for its MAC. Board-side
/// because its type depends on `CS`, and a `static` cannot be generic.
/// A `MaybeUninit` rather than a `StaticCell` so a board may place it in
/// a NOLOAD region the runtime never zeroes (the Heltec V2 puts it in
/// the classic ESP32's `dram2_seg`, where a `StaticCell`'s flag byte
/// would come up as garbage); [`bring_up`]'s at-most-once contract is
/// what the cell's flag used to enforce.
pub type DeviceNodeMacArena<CS> = core::mem::MaybeUninit<AsyncRefCell<DeviceNodeMac<CS>>>;

// ─── Statics ─────────────────────────────────────────────────────────────────

/// The node's virtual radio bundle (mux client B). Static regardless of
/// whether the node is running: the mux fans RX out to it either way, and
/// a full queue just drops frames per the mux's per-client policy.
pub static NODE_CH: umsh_radio_loraphy::Channels<NodeMutex, 4, 2> =
    umsh_radio_loraphy::Channels::new();

/// Latest-wins hand-off from the session driver to the sync loop. A
/// [`LatestSlot`] rather than a queue: intermediate table states are
/// irrelevant, only convergence on the newest snapshot matters. A
/// snapshot published before node startup waits for the sync loop.
pub static DEV_SYNC: LatestSlot<NodeMutex, DevDomainSnapshot> = LatestSlot::new();

/// Hand a snapshot to the sync loop, publishing the mirrors a reader can
/// see synchronously on the way past.
///
/// Everything a display reads back after a settings change has to be true
/// by the time this returns. The sync loop runs in its own task and does
/// not, so a mirror updated where the snapshot is *consumed* is a value
/// that lags the publish by however long that task takes to be scheduled
///—and a panel redrawing on the publish would draw the old one.
pub fn publish_snapshot(snapshot: DevDomainSnapshot) {
    if NODE_REPEATER_MODE.swap(snapshot.repeater_mode, Ordering::Relaxed) != snapshot.repeater_mode
    {
        debug_log(format_args!(
            "node dev-sync: repeater {}",
            match snapshot.repeater_mode {
                repeater_mode::OFF => "off",
                repeater_mode::ADAPTIVE => "ADAPTIVE",
                _ => "ON",
            }
        ));
    }
    #[cfg(feature = "meshcore-forwarder")]
    crate::meshcore::publish(&snapshot);
    #[cfg(feature = "communicator")]
    ACCEPTED.lock(|accepted| accepted.borrow_mut().refuse = snapshot.refuse_strangers);
    DEV_SYNC.signal(snapshot);
}

/// Whether the device node may transmit. Cleared when a snapshot reports
/// the identity gone (factory reset); the MAC still holds the old
/// identity until reboot, but it must stop originating traffic.
static NODE_ACTIVE: AtomicBool = AtomicBool::new(true);

/// Whether the device node originates traffic: its MAC holds the
/// session's live device identity.
pub fn node_active() -> bool {
    NODE_ACTIVE.load(Ordering::Relaxed)
}

/// How the device node forwards (`PROP_MAC_REPEATER_MODE`).
static NODE_REPEATER_MODE: AtomicU8 = AtomicU8::new(repeater_mode::OFF);

/// No battery to run down: none measured yet, or the device is on
/// external power.
const NO_BATTERY: u8 = u8::MAX;

/// The battery's last reported level in percent, or [`NO_BATTERY`].
static NODE_BATTERY_PERCENT: AtomicU8 = AtomicU8::new(NO_BATTERY);

/// Tell the device node what the battery last measured. An adaptive
/// forwarder stops carrying other nodes' traffic on a low one.
///
/// The driver calls this with every measurement that passes through it,
/// a host's read and the board's own announcements alike, so the node
/// needs no battery source of its own.
pub fn note_battery(status: &umsh_ulcp::battery::BatteryStatus) {
    NODE_BATTERY_PERCENT.store(draining_percent(status), Ordering::Relaxed);
}

/// The level of a battery that is running down, or [`NO_BATTERY`] for one
/// that is not: unmeasured, or with power coming in.
fn draining_percent(status: &umsh_ulcp::battery::BatteryStatus) -> u8 {
    use umsh_ulcp::battery::BatteryChargeState;
    match (status.level_percent, status.charge_state) {
        (Some(level), None | Some(BatteryChargeState::Discharging)) => level.min(100),
        _ => NO_BATTERY,
    }
}

/// The public key the running MAC actually holds, published once at
/// bring-up.
///
/// The session has the same value in `PROP_DEV_KEY`, but a display
/// reading it there would be reading what the device is *configured*
/// with; this is what it is answering to on the air, which is the thing
/// someone comparing an address against a phone screen needs.
///
/// `None` until bring-up runs, and on a board that never brings a node
/// up at all—which is the honest answer for a screen that would
/// otherwise print a placeholder address.
static NODE_KEY: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<[u8; 32]>>> =
    BlockingMutex::new(RefCell::new(None));

/// How the device node forwards other nodes' frames: one of
/// [`repeater_mode`].
///
/// Reads the same state the session's `PROP_MAC_REPEATER_MODE` names,
/// published here so a display can glance at it without borrowing the
/// coordinator or racing `dev_sync_loop` for the mirror—which is a
/// single-consumer slot and already has one.
pub fn repeater_mode() -> u8 {
    NODE_REPEATER_MODE.load(Ordering::Relaxed)
}

/// The public key the running node answers to, or `None` before
/// bring-up.
pub fn node_key() -> Option<[u8; 32]> {
    NODE_KEY.lock(|key| *key.borrow())
}

/// Whether bring-up ran this boot. Without it nothing answers
/// [`IDENT_REQUEST`], and a `PROP_IDENT` read must fail rather than hang
/// the session waiting for a task that does not exist.
static NODE_UP: AtomicBool = AtomicBool::new(false);

/// The MAC's frame tallies, republished by [`pump_loop`] after each wake
/// cycle so a board's display can read them without borrowing the
/// coordinator.
///
/// Plain atomics rather than a mutex: the readers are display code
/// that wants a glance, not a consistent transaction, and a torn read
/// across two of these counters is invisible at the resolution anyone
/// looks at them. Publishing from inside the pump costs no extra wakeups—
/// it happens on a loop that was going to run anyway.
static MAC_TX_FRAMES: AtomicU32 = AtomicU32::new(0);
static MAC_TX_ABANDONED: AtomicU32 = AtomicU32::new(0);
static MAC_RX_FRAMES: AtomicU32 = AtomicU32::new(0);
static MAC_RX_ACCEPTED: AtomicU32 = AtomicU32::new(0);
static MAC_FORWARDED: AtomicU32 = AtomicU32::new(0);
static MAC_FORWARD_CANCELLED: AtomicU32 = AtomicU32::new(0);
static MAC_FORWARD_DROPPED_POLICY: AtomicU32 = AtomicU32::new(0);
static MAC_RX_OWN_HINT: AtomicU32 = AtomicU32::new(0);
static MAC_RX_DELIVERY_REFUSED: AtomicU32 = AtomicU32::new(0);
static MAC_FORWARD_DROPPED_OVERSIZE: AtomicU32 = AtomicU32::new(0);
static MAC_ROUTE_RETRY_OVERSIZE: AtomicU32 = AtomicU32::new(0);
static MAC_RX_COUNTER_PERSIST_FAILURES: AtomicU32 = AtomicU32::new(0);
static MAC_RX_COUNTER_RESTORE_FAILURES: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "communicator")]
static MAC_RX_SENDER_DECLINED: AtomicU32 = AtomicU32::new(0);

/// The most recently published MAC tallies.
///
/// All zero before the node's first wake cycle, which is
/// indistinguishable from a node that has done nothing—and is the same
/// thing as far as a reader is concerned.
pub fn mac_counters() -> MacCounters {
    MacCounters {
        tx_frames: MAC_TX_FRAMES.load(Ordering::Relaxed),
        tx_abandoned: MAC_TX_ABANDONED.load(Ordering::Relaxed),
        rx_frames: MAC_RX_FRAMES.load(Ordering::Relaxed),
        rx_accepted: MAC_RX_ACCEPTED.load(Ordering::Relaxed),
        forwarded: MAC_FORWARDED.load(Ordering::Relaxed),
        forward_cancelled: MAC_FORWARD_CANCELLED.load(Ordering::Relaxed),
        forward_dropped_policy: MAC_FORWARD_DROPPED_POLICY.load(Ordering::Relaxed),
        rx_own_hint: MAC_RX_OWN_HINT.load(Ordering::Relaxed),
        rx_delivery_refused: MAC_RX_DELIVERY_REFUSED.load(Ordering::Relaxed),
        forward_dropped_oversize: MAC_FORWARD_DROPPED_OVERSIZE.load(Ordering::Relaxed),
        route_retry_oversize: MAC_ROUTE_RETRY_OVERSIZE.load(Ordering::Relaxed),
        rx_counter_persist_failures: MAC_RX_COUNTER_PERSIST_FAILURES.load(Ordering::Relaxed),
        rx_counter_restore_failures: MAC_RX_COUNTER_RESTORE_FAILURES.load(Ordering::Relaxed),
        #[cfg(feature = "communicator")]
        rx_sender_declined: MAC_RX_SENDER_DECLINED.load(Ordering::Relaxed),
        // Tallies no ULCP property publishes yet read as zero.
        ..MacCounters::default()
    }
}

fn publish_mac_counters(counters: MacCounters) {
    MAC_TX_FRAMES.store(counters.tx_frames, Ordering::Relaxed);
    MAC_TX_ABANDONED.store(counters.tx_abandoned, Ordering::Relaxed);
    MAC_RX_FRAMES.store(counters.rx_frames, Ordering::Relaxed);
    MAC_RX_ACCEPTED.store(counters.rx_accepted, Ordering::Relaxed);
    MAC_FORWARDED.store(counters.forwarded, Ordering::Relaxed);
    MAC_FORWARD_CANCELLED.store(counters.forward_cancelled, Ordering::Relaxed);
    MAC_FORWARD_DROPPED_POLICY.store(counters.forward_dropped_policy, Ordering::Relaxed);
    MAC_RX_OWN_HINT.store(counters.rx_own_hint, Ordering::Relaxed);
    MAC_RX_DELIVERY_REFUSED.store(counters.rx_delivery_refused, Ordering::Relaxed);
    MAC_FORWARD_DROPPED_OVERSIZE.store(counters.forward_dropped_oversize, Ordering::Relaxed);
    MAC_ROUTE_RETRY_OVERSIZE.store(counters.route_retry_oversize, Ordering::Relaxed);
    MAC_RX_COUNTER_PERSIST_FAILURES.store(counters.rx_counter_persist_failures, Ordering::Relaxed);
    MAC_RX_COUNTER_RESTORE_FAILURES.store(counters.rx_counter_restore_failures, Ordering::Relaxed);
    #[cfg(feature = "communicator")]
    MAC_RX_SENDER_DECLINED.store(counters.rx_sender_declined, Ordering::Relaxed);
}

// ─── Accepted senders ────────────────────────────────────────────────────────

/// The senders a communicator's chats accept that the device node
/// holds at once: every saved peer and a chat's worth more. Past it the
/// device identity declines no one, and the chats still drop strangers'
/// text themselves.
#[cfg(feature = "communicator")]
pub const ACCEPTED_SENDERS: usize = MAX_DEV_PEERS + 64;

/// Whom the device identity takes acknowledgment-requested frames from.
#[cfg(feature = "communicator")]
struct Accepted {
    /// `PROP_REFUSE_STRANGERS`.
    refuse: bool,
    /// The chats have named whom they accept since boot. Until they have,
    /// no one is declined.
    named: bool,
    /// More were named than [`ACCEPTED_SENDERS`]: no one is declined.
    overflowed: bool,
    keys: heapless::Vec<[u8; 32], ACCEPTED_SENDERS>,
}

#[cfg(feature = "communicator")]
static ACCEPTED: BlockingMutex<CriticalSectionRawMutex, RefCell<Accepted>> =
    BlockingMutex::new(RefCell::new(Accepted {
        refuse: false,
        named: false,
        overflowed: false,
        keys: heapless::Vec::new(),
    }));

/// Name the senders the communicator's chats accept: its saved and
/// aliased peers and those of its accepted chats. `keys` lists each once,
/// as the communicator's `PublishAccepted` does. Each call replaces the
/// last. The device's administrators are accepted besides.
#[cfg(feature = "communicator")]
pub fn accept_senders(keys: &[[u8; 32]]) {
    ACCEPTED.lock(|accepted| {
        let mut accepted = accepted.borrow_mut();
        accepted.named = true;
        accepted.keys.clear();
        accepted.overflowed = accepted.keys.extend_from_slice(keys).is_err();
    });
}

/// Whether the device identity takes acknowledgment-requested frames from
/// `sender`: anyone while it does not refuse strangers, else a sender the
/// chats accept or an administrator.
#[cfg(feature = "communicator")]
fn admits_sender(sender: &[u8; 32]) -> bool {
    let accepted = ACCEPTED.lock(|accepted| {
        let accepted = accepted.borrow();
        !accepted.refuse || !accepted.named || accepted.overflowed || accepted.keys.contains(sender)
    });
    accepted || crate::admin_responder::administers(sender)
}

/// The device identity's sender admission, over [`ACCEPTED`].
#[cfg(feature = "communicator")]
struct Admission;

#[cfg(feature = "communicator")]
impl umsh_mac::SenderAdmission for Admission {
    fn admits(&self, _local: &PublicKey, sender: &PublicKey) -> bool {
        admits_sender(&sender.0)
    }
}

#[cfg(feature = "communicator")]
static ADMISSION: Admission = Admission;

/// The transmit power the radio was last configured with, in dBm, offset
/// by 128 so the sentinel for "not yet configured" is a value no real
/// setting occupies.
static TX_POWER_DBM: AtomicU16 = AtomicU16::new(u16::MAX);

// Unknown until the session first applies its radio configuration.
static RADIO_ENABLED: AtomicU16 = AtomicU16::new(u16::MAX);

/// The applied `PROP_PHY_ENABLED`, shared by host writes and local controls.
pub fn radio_enabled() -> Option<bool> {
    match RADIO_ENABLED.load(Ordering::Relaxed) {
        u16::MAX => None,
        value => Some(value != 0),
    }
}

pub fn set_radio_enabled(enabled: bool) {
    RADIO_ENABLED.store(u16::from(enabled), Ordering::Relaxed);
    #[cfg(feature = "meshcore-forwarder")]
    crate::meshcore::radio_changed();
}

/// The applied `PROP_PHY_TX_POWER`, or `None` before the first
/// `Effect::ApplyRadio`.
pub fn tx_power_dbm() -> Option<i8> {
    match TX_POWER_DBM.load(Ordering::Relaxed) {
        u16::MAX => None,
        raw => Some((raw as i16 - 128) as i8),
    }
}

/// Publish the transmit power the board just applied to the radio.
pub fn set_tx_power_dbm(dbm: i8) {
    TX_POWER_DBM.store((i16::from(dbm) + 128) as u16, Ordering::Relaxed);
}

/// The live device name, pushed by the board.
///
/// Pushed rather than pulled: the name lives behind a board-owned async
/// mutex, and the profile paths that need it are called from places that
/// cannot await one. The board writes it at boot and on every change,
/// which is the same edge it already had to handle.
static DEVICE_NAME: BlockingMutex<
    CriticalSectionRawMutex,
    RefCell<heapless::Vec<u8, MAX_DEVICE_NAME_LEN>>,
> = BlockingMutex::new(RefCell::new(heapless::Vec::new()));

/// Signalled internally by [`set_device_name`] so the Identity Request
/// responder's profile name stays current.
static NAME_CHANGED: Signal<NodeMutex, ()> = Signal::new();

/// Publish the live device name to the node. Call at boot and whenever
/// the session's device name changes.
pub fn set_device_name(name: &[u8]) {
    DEVICE_NAME.lock(|cell| {
        let mut current = cell.borrow_mut();
        current.clear();
        let _ =
            current.extend_from_slice(&name[..umsh_grapheme::cut_len(name, MAX_DEVICE_NAME_LEN)]);
    });
    NAME_CHANGED.signal(());
}

/// Snapshot the live device name as a spec-capped (≤24-byte) Node Name
/// identity option value, or `None` when unset/empty.
fn profile_name() -> Option<alloc::string::String> {
    DEVICE_NAME.lock(|cell| {
        let current = cell.borrow();
        core::str::from_utf8(&current)
            .ok()
            .map(|name| umsh_grapheme::cut(name, 24))
            .filter(|name| !name.is_empty())
            .map(alloc::string::String::from)
    })
}

/// The advertised (role, capabilities) pair for the device identity.
///
/// Role and forwarding are separate dimensions, and this is where they
/// meet without being conflated. Capabilities are **facts**: `REP` is set
/// exactly when the node is a repeater, `MOB` exactly when the
/// operator has said the device moves. The role is what the device
/// *presents itself as*, which is configuration—an explicit
/// `PROP_IDENT_ROLE` is advertised verbatim, so a mobile repeater and a
/// fixed tracker are both expressible.
///
/// With no role configured the device derives one, which is what makes
/// the default sensible rather than a lie: a forwarding node with a link
/// beyond its radio—a backhauled host or a bridge client—is a bridge,
/// any other forwarding node is a repeater, and anything else is a
/// tracker. A link that nothing is forwarded across bridges nothing. A
/// communicator, whose device identity is its person's messaging
/// identity, is a chat node either way, takes text messages, and says it
/// forwards by `REP` alone.
///
/// An adaptive forwarder advertises as a node that forwards nothing. It
/// carries only where nobody else is heard to, which is not something its
/// neighbors can plan on, and `REP` is what lists a node among theirs:
/// a room of adaptive handhelds would otherwise fill every repeater list
/// in earshot with nodes that forward nothing there.
fn advertised_identity(
    mode: u8,
    is_bridged: bool,
    is_mobile: bool,
    configured_role: Option<u8>,
) -> (NodeRole, NodeCapabilities) {
    let messaging = cfg!(feature = "communicator");
    let is_repeater = mode == repeater_mode::ON;
    let role = match configured_role.map(NodeRole::from_byte) {
        // Nor does it claim a role its neighbors would plan on, whatever
        // it was configured with.
        Some(NodeRole::Repeater | NodeRole::Bridge) if mode == repeater_mode::ADAPTIVE => {
            if messaging {
                NodeRole::Chat
            } else {
                NodeRole::Tracker
            }
        }
        Some(role) => role,
        None if messaging => NodeRole::Chat,
        None if is_repeater && is_bridged => NodeRole::Bridge,
        None if is_repeater => NodeRole::Repeater,
        None => NodeRole::Tracker,
    };
    let mut capabilities = NodeCapabilities::empty();
    capabilities.set(NodeCapabilities::REPEATER, is_repeater);
    capabilities.set(NodeCapabilities::MOBILE, is_mobile);
    capabilities.set(NodeCapabilities::TEXT_MESSAGES, messaging);
    (role, capabilities)
}

/// The regions the node should advertise as supported, given a snapshot.
///
/// A device that is not forwarding makes no claim at all and omits the
/// option (node-identity.md §Supported Regions); a forwarding device with
/// an empty list forwards regardless of region, which is likewise not a
/// claim about any particular region. Only a forwarding device with a
/// configured list has something to say.
fn advertised_regions(
    snapshot: &DevDomainSnapshot,
) -> Option<alloc::vec::Vec<alloc::string::String>> {
    (snapshot.is_repeater() && !snapshot.repeater_region_names.is_empty()).then(|| {
        snapshot
            .repeater_region_names
            .iter()
            // Validated as UTF-8 by the session that stored them.
            .filter_map(|name| core::str::from_utf8(name).ok())
            .map(alloc::string::String::from)
            .collect()
    })
}

/// Write the advertised position into a node identity profile.
///
/// The position comes from the device-domain mirror like everything else
/// the profile says, so a fix, a host write, a boot restore and a
/// `CMD_RST` all reach the identity by one path and none of them can
/// disagree about what it advertises.
///
/// Both fields move together: an altitude without a position describes
/// nothing, so one is carried only alongside the other.
fn stamp_position(profile: &mut NodeIdentityProfile, snapshot: &DevDomainSnapshot) {
    let location = (!snapshot.ident_location.is_empty())
        .then(|| NodeLocation::from_bytes(&snapshot.ident_location));
    profile.location = location;
    profile.altitude_m = location.and(snapshot.ident_altitude_m);
}

// ─── Device-domain sync ──────────────────────────────────────────────────────

/// Reconciles the node's MAC against each [`DevDomainSnapshot`]: joins
/// newly provisioned groups, removes de-provisioned ones (dropping
/// their replay state), registers peers and administrators, and removes
/// the ones no longer listed.
pub async fn dev_sync_loop<CS: CounterStore + 'static>(
    node: DeviceNode<CS>,
    mac: DeviceNodeHandle<CS>,
    node_key: [u8; 32],
) {
    // Group keys currently applied to the MAC. Starts empty: the MAC is
    // built bare at bring-up and every group arrives through here.
    let mut applied: heapless::Vec<[u8; 32], MAX_GROUP_KEYS> = heapless::Vec::new();
    // Peers and administrators registered from a snapshot, likewise.
    let mut registered: heapless::Vec<[u8; 32], MAX_NODE_PEERS> = heapless::Vec::new();
    loop {
        let snapshot = DEV_SYNC.wait().await;
        // Published first: the administrator list gates whether an
        // arriving request is heard at all, and its generation is what a
        // Node Management cursor is validated against. Neither should lag
        // a device-domain change by the length of a MAC reconciliation.
        crate::admin_responder::publish_dev_domain(&snapshot);
        // The gate is key equality, not mere presence. The session's live
        // identity and the one this MAC was built around can legitimately
        // differ—an installed `PROP_DEV_PRIVATE_KEY` takes effect at the
        // next boot, and `CMD_CLEAR` + `CMD_RST` erases the stored key—
        // and in every such case originating traffic would be signing as
        // an identity the device no longer claims.
        let matches_live = snapshot.dev_key == Some(node_key);
        NODE_ACTIVE.store(matches_live, Ordering::Relaxed);
        // Reconcile the forwarding switch, the forwarding policy, and the
        // advertised role/capabilities. All are idempotent; the profile is
        // refreshed unconditionally because the role and mobility
        // properties can move without the forwarding flag.
        mac.set_repeater_mode(match snapshot.repeater_mode {
            repeater_mode::OFF => RepeaterMode::Off,
            repeater_mode::ADAPTIVE => RepeaterMode::Adaptive,
            _ => RepeaterMode::On,
        })
        .await;
        let regions = snapshot.repeater_region_codes.as_slice();
        let stored = mac
            .set_repeater_policy(
                regions,
                snapshot.repeater_default_region,
                snapshot.repeater_min_rssi,
                snapshot.repeater_min_snr,
            )
            .await;
        if stored != regions.len() {
            debug_log(format_args!(
                "node dev-sync: repeater regions TRUNCATED {} of {}",
                stored,
                regions.len()
            ));
        }
        let (role, capabilities) = advertised_identity(
            snapshot.repeater_mode,
            snapshot.bridged,
            snapshot.ident_mobile,
            snapshot.ident_role,
        );
        let supported_regions = advertised_regions(&snapshot);
        // The profile is rebuilt from scratch on every snapshot rather than
        // patched, so the position has to be put back with everything else—
        // otherwise any device-domain write would quietly drop the advertised
        // location until the node next moved far enough to earn a new one.
        let mut profile = NodeIdentityProfile::new(PublicKey(node_key), role, capabilities);
        profile.name = profile_name();
        profile.supported_regions = supported_regions;
        // Identity option 3 dates each payload as it is built, so the
        // profile carries the clock rather than a reading. A device
        // that does not know the time omits the option, which is the
        // same answer the default gives.
        profile.clock = umsh_hal::wall_clock::now;
        stamp_position(&mut profile, &snapshot);
        // `PROP_DEV_DISCOVERABLE` gates only the *responder*. The profile
        // stays installed either way because unsolicited advertisements are
        // built from it, and the spec keeps those governed by advertisement
        // policy rather than by discoverability.
        if snapshot.discoverable {
            node.enable_identity_responder(profile, default_respond_policy);
        } else {
            node.enable_identity_responder(profile, never_respond_policy);
        }
        // A repeater answers anyone for its neighborhood: the listing is
        // about the mesh around this node, not about this node, so it is
        // gated on repeating rather than on discoverability. Any other
        // node, an adaptive forwarder included, is not a repeater others
        // plan on, and tells only its administrators what it hears.
        if snapshot.is_repeater() {
            node.enable_peer_repeaters_responder();
        } else {
            node.enable_peer_repeaters_responder_for(&snapshot.admins);
        }
        let mut index = 0;
        while index < applied.len() {
            if snapshot.group_keys.contains(&applied[index]) {
                index += 1;
                continue;
            }
            let key = applied.swap_remove(index);
            let group = umsh_node::Group::private(GroupKey(key), "");
            let _ = node.leave(&group).await;
            let hint = u16::from_be_bytes(group.group_hint().0);
            debug_log(format_args!("node dev-sync: group {hint:04x} removed"));
        }
        for key in snapshot.group_keys.iter() {
            if applied.contains(key) {
                continue;
            }
            let group = umsh_node::Group::private(GroupKey(*key), "");
            let hint = u16::from_be_bytes(group.group_hint().0);
            match node.join(&group).await {
                Ok(_) => {
                    let _ = applied.push(*key);
                    debug_log(format_args!("node dev-sync: group {hint:04x} joined"));
                }
                Err(_) => debug_log(format_args!("node dev-sync: group {hint:04x} join FAILED")),
            }
        }
        // A node no longer listed loses its registration, and with it
        // its pairwise state; one still in touch registers again as any
        // stranger does, by sending its full key.
        let listed = |key: &[u8; 32]| snapshot.peers.contains(key) || snapshot.admins.contains(key);
        let mut index = 0;
        while index < registered.len() {
            if listed(&registered[index]) {
                index += 1;
                continue;
            }
            let key = registered.swap_remove(index);
            node.remove_peer(&PublicKey(key)).await;
            debug_log(format_args!(
                "node dev-sync: peer {:02x}{:02x}.. removed",
                key[0], key[1]
            ));
        }
        // Registration is add-or-refresh; repeats are harmless. An
        // administrator is registered alongside the peers: it is by
        // definition a node this device must be able to unseal a request
        // from and seal an answer to, and registering it is what lets
        // both travel under the ordinary source hint.
        for public_key in snapshot.peers.iter().chain(snapshot.admins.iter()) {
            if node.peer(PublicKey(*public_key)).await.is_err() {
                debug_log(format_args!(
                    "node dev-sync: peer {:02x}{:02x}.. register FAILED",
                    public_key[0], public_key[1]
                ));
            } else if !registered.contains(public_key) {
                let _ = registered.push(*public_key);
            }
        }
        // Restore persisted RX replay baselines for the registered peers
        // now rather than on each one's first frame. Optional: the MAC
        // restores a registered peer's baseline before judging its first
        // frame either way.
        if !snapshot.peers.is_empty() {
            let _ = mac.load_all_persisted_rx_counters().await;
        }
        // Published last, once the profile an advertisement is built from
        // is installed and `NODE_ACTIVE` reflects this snapshot. That
        // ordering is the whole reason `advert_loop` waits on this rather
        // than starting its own clock at bring-up.
        ADVERT_POLICY.sender().send(AdvertPolicy {
            advert_interval_s: snapshot.advert_interval_s,
            beacon_interval_s: snapshot.beacon_interval_s,
            startup_beacon: snapshot.startup_beacon,
        });
        debug_log(format_args!(
            "node dev-sync: {} groups, {} peers, identity-matches-live={}",
            snapshot.group_keys.len(),
            snapshot.peers.len(),
            matches_live
        ));
    }
}

// ─── Beacon trigger input ────────────────────────────────────────────────────

/// Why a beacon was requested. Carried through [`BEACON_TRIGGER`] so the
/// send path never assumes a button.
#[derive(Clone, Copy)]
pub enum BeaconTrigger {
    /// The board's primary-action button slot. Boards without one carry
    /// the variant unused.
    Button,
    /// Emit a solicited advertisement—a broadcast carrying the signed
    /// node identity payload—echoing `nonce` when set. Currently
    /// unconstructed: the Identity Request responder that will drive it
    /// (with a targeted unicast reply) is a follow-up; the generator is
    /// kept for that pass.
    Advertise { nonce: Option<u32> },
    /// Emit an advertisement on the device's own schedule
    /// (`PROP_ADVERT_INTERVAL`) or at bring-up.
    ///
    /// Distinct from [`Button`](Self::Button) because it goes out with no
    /// flood budget: a scheduled advertisement is a standing statement
    /// rather than an introduction, so it reaches the neighbours that can
    /// hear the device and stops, and repeating it across the mesh every
    /// interval would cost far more airtime than it is worth.
    AutoAdvertise,
    /// Emit a beacon—a broadcast with no payload at all—which
    /// announces a path back to the device rather than who it is.
    Beacon,
    /// `CMD_ANNOUNCE`: announce exactly what the host asked for. The
    /// kind, flood budget, source form, and group all come from the
    /// request rather than from a policy of this layer's.
    Host(AnnounceRequest),
}

/// Beacon requests into the node. A full queue drops an additional
/// request at the `try_send` in [`request_beacon`] without blocking the
/// caller, including while node startup is still in progress.
pub static BEACON_TRIGGER: Channel<NodeMutex, BeaconTrigger, 2> = Channel::new();

/// Fire-and-forget beacon request, reporting whether the queue took it.
///
/// A full queue means a beacon (or advertisement) is already pending, so
/// dropping the extra request loses nothing—bursts of Advertisement
/// Requests coalesce here. A host that asked for one by name is told
/// (`STATUS_BUSY`); the button slots ignore the answer, having nowhere to
/// report it.
pub fn request_beacon(trigger: BeaconTrigger) -> bool {
    BEACON_TRIGGER.try_send(trigger).is_ok()
}

/// Flood-hop budget on an unsolicited beacon.
///
/// A beacon exists to publish a path, so it has to travel far enough for
/// there to be a path worth publishing.
const BEACON_FLOOD_HOPS: u8 = 5;

/// What the device announces without being asked, mirrored from the
/// device domain's advertisement-policy properties.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdvertPolicy {
    /// `PROP_ADVERT_INTERVAL`, in seconds. 0 disables.
    pub advert_interval_s: u32,
    /// `PROP_BEACON_INTERVAL`, in seconds. 0 disables.
    pub beacon_interval_s: u32,
    /// `PROP_STARTUP_BEACON`.
    pub startup_beacon: bool,
}

/// The live advertisement policy.
///
/// A `Watch` for the same reasons [`crate::gnss`] uses one: [`advert_loop`]
/// arrives after the first device-domain sync and must still see it, and it
/// selects this against a timer, so the wait is dropped and rebuilt
/// constantly and must not lose an edge it was cancelled on.
///
/// Publishing it from [`dev_sync_loop`] rather than from each board is
/// what orders the startup beacon correctly: the first value can only
/// appear once the identity profile has been built and `NODE_ACTIVE`
/// settled, so nothing scheduled here can go out under a default profile.
static ADVERT_POLICY: Watch<NodeMutex, AdvertPolicy, 1> = Watch::new();

/// Board couplings the node cannot express itself.
#[derive(Clone, Copy)]
pub struct NodeHooks {
    /// Mark a completed node transmit for a board's battery-level
    /// estimator: voltage sampled near a transmission is sagged, not
    /// resting OCV. Boards with no estimator pass a no-op.
    pub note_external_load: fn(),
    /// Confirmation feedback for a button-triggered beacon, fired when
    /// the MAC *accepts* the send—a refusal (queue full, duty limiting)
    /// leaves the slot silent. Boards with no indicator pass a no-op.
    pub beacon_confirm: fn(),
}

impl Default for NodeHooks {
    fn default() -> Self {
        Self {
            note_external_load: || {},
            beacon_confirm: || {},
        }
    }
}

// ─── Loops ───────────────────────────────────────────────────────────────────

/// Wake cycles [`pump_loop`] saw end in an error, since boot.
static PUMP_ERRORS: AtomicU32 = AtomicU32::new(0);

/// How many of the device node's wake cycles have ended in an error since
/// boot. Each was logged and passed over; none of them stopped the pump.
pub fn pump_errors() -> u32 {
    PUMP_ERRORS.load(Ordering::Relaxed)
}

/// Drives the device node's MAC pump. Never returns.
///
/// A wake cycle that ends in an error—a radio operation that failed, a
/// callback that could not be delivered—costs that cycle and nothing
/// else: it is logged, counted in [`pump_errors`], and the pump carries
/// on after a short pause so a persistent failure cannot spin the CPU.
/// Rebooting would trade one lost frame for the whole device.
pub async fn pump_loop<CS: CounterStore + 'static>(
    mut host: DeviceNodeHost<CS>,
    mac: DeviceNodeHandle<CS>,
    stats: Option<&'static StatsLedger>,
) -> ! {
    debug_log(format_args!("node pump: running"));
    // What the MAC decides is the one part of the traffic picture the mux
    // cannot see, so the ledger learns it here. Deltas, not absolutes:
    // the ledger's cells belong to it, and a host's clear must not be
    // overwritten by the next pass through this loop.
    let mut mirrors = MacMirrors::new();
    // The counters are refreshed on a schedule that already exists: one
    // wake cycle has just completed, the coordinator's borrow is released,
    // and nothing else had to be woken to notice.
    loop {
        let result = host
            .run_with(async || {
                let counters = mac.counters().await;
                publish_mac_counters(counters);
                let battery = NODE_BATTERY_PERCENT.load(Ordering::Relaxed);
                mac.set_battery_percent((battery != NO_BATTERY).then_some(battery))
                    .await;
                if let Some(stats) = stats {
                    mirrors.advance(stats, counters);
                    let state = match mac.repeater_state().await {
                        RepeaterState::Off => repeater_state::OFF,
                        RepeaterState::Forwarding => repeater_state::FORWARDING,
                        RepeaterState::Standby => repeater_state::STANDBY,
                        RepeaterState::Engaged => repeater_state::ENGAGED,
                        RepeaterState::Withheld => repeater_state::WITHHELD,
                    };
                    stats.set_node_gauges(state, mac.repeaters_heard().await, mac.rx_duty().await);
                }
            })
            .await;
        // `run_with` returns only with the cycle's error, which ended that
        // cycle and nothing more: the pump starts again.
        if let Err(error) = result {
            let errors = PUMP_ERRORS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            // A failure that repeats every cycle would otherwise fill the
            // log at the retry rate; the first few and then every power
            // of two show both that it happened and that it persists.
            if errors <= 4 || errors.is_power_of_two() {
                debug_log(format_args!("node pump: error={error:?} count={errors}"));
            }
        }
        Timer::after_millis(10).await;
    }
}

/// One [`Mirror`] per MAC tally the ledger carries.
struct MacMirrors {
    rx_accepted: Mirror,
    forwarded: Mirror,
    forward_dropped_policy: Mirror,
    forward_cancelled: Mirror,
    rx_own_hint: Mirror,
}

impl MacMirrors {
    const fn new() -> Self {
        Self {
            rx_accepted: Mirror::new(),
            forwarded: Mirror::new(),
            forward_dropped_policy: Mirror::new(),
            forward_cancelled: Mirror::new(),
            rx_own_hint: Mirror::new(),
        }
    }

    fn advance(&mut self, stats: &StatsLedger, counters: MacCounters) {
        self.rx_accepted
            .advance(stats, Counter::RxAccepted, counters.rx_accepted);
        self.forwarded
            .advance(stats, Counter::Forwarded, counters.forwarded);
        self.forward_dropped_policy.advance(
            stats,
            Counter::ForwardDropped,
            counters.forward_dropped_policy,
        );
        self.forward_cancelled.advance(
            stats,
            Counter::ForwardCancelled,
            counters.forward_cancelled,
        );
        self.rx_own_hint
            .advance(stats, Counter::RxOwnHint, counters.rx_own_hint);
    }
}

/// Turns beacon triggers into node sends on the device identity: a signed
/// advertisement either way—unsolicited for the button slot, echoing a
/// nonce for an Advertisement Request.
pub async fn beacon_loop<CS: CounterStore + 'static>(node: DeviceNode<CS>, hooks: NodeHooks) {
    loop {
        let trigger = BEACON_TRIGGER.receive().await;
        // A factory-cleared identity leaves the slot inert, exactly like
        // an unprovisioned one.
        if !NODE_ACTIVE.load(Ordering::Relaxed) {
            continue;
        }
        match trigger {
            BeaconTrigger::Button => {
                // Currently a full signed identity rather than the empty
                // trace-route beacon: a listener that has never seen this
                // node learns nothing from a bare packet, and until the
                // node is reachable by discovery the button is the only
                // way to introduce it. Costs airtime a beacon does not.
                if send_advertisement(&node, None, AnnounceShape::INTRODUCTION).await {
                    (hooks.beacon_confirm)();
                }
            }
            BeaconTrigger::Advertise { nonce } => {
                let accepted = send_advertisement(&node, nonce, AnnounceShape::INTRODUCTION).await;
                debug_log(format_args!(
                    "node advert: nonce={nonce:?} accepted={accepted}"
                ));
            }
            BeaconTrigger::AutoAdvertise => {
                let accepted =
                    send_advertisement(&node, None, AnnounceShape::SCHEDULED_ADVERT).await;
                debug_log(format_args!("node advert: scheduled accepted={accepted}"));
            }
            BeaconTrigger::Beacon => {
                let accepted = send_beacon(&node, AnnounceShape::SCHEDULED_BEACON).await;
                debug_log(format_args!("node beacon: accepted={accepted}"));
            }
            BeaconTrigger::Host(request) => {
                let shape = AnnounceShape::from(request);
                let accepted = match request.kind {
                    AnnouncementKind::Advertisement => send_advertisement(&node, None, shape).await,
                    AnnouncementKind::Beacon => send_beacon(&node, shape).await,
                };
                debug_log(format_args!(
                    "node announce: hops={} full_source={} multicast={} accepted={accepted}",
                    shape.flood_hops,
                    shape.full_source,
                    shape.group_key.is_some()
                ));
            }
        }
    }
}

/// What one announcement looks like on the air.
///
/// The schedule, the button, and a host's `CMD_ANNOUNCE` all reduce to
/// this, so there is one place that turns "how far, and as whom" into
/// [`SendOptions`].
#[derive(Clone, Copy)]
struct AnnounceShape {
    /// Flood budget. Zero reaches direct neighbours only.
    flood_hops: u8,
    /// Whether `SRC` carries the full public key rather than the hint.
    full_source: bool,
    /// Whether Trace Route and Trace Signal ride along. They are read as
    /// one list, so they travel together or not at all.
    trace: bool,
    /// The group to send on, or `None` for a broadcast.
    group_key: Option<GroupKey>,
}

impl AnnounceShape {
    /// The button's introduction: across the mesh, carrying the full key
    /// and a trace to come back along.
    const INTRODUCTION: Self = Self {
        flood_hops: BEACON_FLOOD_HOPS,
        full_source: true,
        trace: true,
        group_key: None,
    };
    /// A scheduled advertisement. No flood budget and no trace: it is
    /// already the largest packet this node originates, it is a standing
    /// statement rather than an introduction, and the path back to it is
    /// what the beacon interval is for.
    const SCHEDULED_ADVERT: Self = Self {
        flood_hops: 0,
        full_source: true,
        trace: false,
        group_key: None,
    };
    /// An unsolicited beacon, which exists to publish a path and so has
    /// to travel far enough for there to be a path worth publishing.
    const SCHEDULED_BEACON: Self = Self {
        flood_hops: BEACON_FLOOD_HOPS,
        full_source: false,
        trace: true,
        group_key: None,
    };

    fn options(&self) -> SendOptions {
        let options = SendOptions::default();
        let options = if self.flood_hops == 0 {
            options.no_flood()
        } else {
            options.with_flood_hops(self.flood_hops)
        };
        let options = if self.full_source {
            options.with_full_source()
        } else {
            options
        };
        if self.trace {
            options.with_trace()
        } else {
            options
        }
    }
}

impl From<AnnounceRequest> for AnnounceShape {
    fn from(request: AnnounceRequest) -> Self {
        Self {
            flood_hops: request.flood_hops,
            full_source: request.full_source,
            // A beacon's whole content is the trace it collects. An
            // advertisement carries one only where there are repeaters to
            // fill it in—a frame with no flood budget gets none anyway.
            trace: match request.kind {
                AnnouncementKind::Beacon => true,
                AnnouncementKind::Advertisement => request.flood_hops > 0,
            },
            group_key: request.group_key.map(GroupKey),
        }
    }
}

/// Send an announcement, as a broadcast or on one of the node's groups.
///
/// A group key the node is not bound to is dropped with a note: the
/// command answered "queued" when it was validated, and de-provisioning
/// the group in between is not something a status can still report.
async fn transmit_announcement<CS: CounterStore + 'static>(
    node: &DeviceNode<CS>,
    payload: &[u8],
    options: &SendOptions,
    group_key: Option<GroupKey>,
) -> bool {
    use umsh_node::Transport as _;
    let Some(key) = group_key else {
        return node.send_all(payload, options).await.is_ok();
    };
    let Some(bound) = node.bound_group(&NodeGroup::private(key, "")) else {
        debug_log(format_args!("node announce: group no longer joined"));
        return false;
    };
    bound.send_all(payload, options).await.is_ok()
}

/// Send an empty beacon: no payload, so nothing identifies the sender
/// beyond its source address, and the whole packet is the trace the
/// options collect on the way out.
async fn send_beacon<CS: CounterStore + 'static>(
    node: &DeviceNode<CS>,
    shape: AnnounceShape,
) -> bool {
    transmit_announcement(node, &[], &shape.options(), shape.group_key).await
}

/// Build and send an advertisement: the node identity payload (role, live
/// device name, echoed nonce), typed as a NodeIdentity payload, in a frame
/// the MAC signs with the node's key.
///
/// The frame signature is what authenticates the claims, so the payload
/// carries no signature of its own. A signed broadcast carries option 0; a
/// signed multicast sets the `D` bit.
async fn send_advertisement<CS: CounterStore + 'static>(
    node: &DeviceNode<CS>,
    nonce: Option<u32>,
    shape: AnnounceShape,
) -> bool {
    use umsh_mac::SendDestination;
    // The node's own profile is the canonical statement of what this node
    // is—kept current by `dev_sync_loop` and `identity_profile_loop`—
    // so build the payload from it rather than assembling a second,
    // drifting copy here.
    let Some(payload) = node.with_identity_profile(|profile| profile.to_payload(nonce)) else {
        return false;
    };
    let options = shape.options().with_signature();
    let destination = match &shape.group_key {
        Some(key) => SendDestination::Multicast(key),
        None => SendDestination::Broadcast,
    };
    let Ok(capacity) = node.payload_capacity(destination, &options).await else {
        return false;
    };
    // Sized to what this frame can carry, so the encoder drops trailing
    // regions to fit rather than framing a payload the MAC would refuse.
    let mut buf = [0u8; umsh_core::MAX_FRAME_LEN];
    let Some(buf) = buf.get_mut(..capacity) else {
        return false;
    };
    let Some((kind, body)) = buf.split_first_mut() else {
        return false;
    };
    *kind = umsh_core::PayloadType::NodeIdentity as u8;
    let Ok(body_len) = payload.encode_fitting(body) else {
        return false;
    };
    // Every shape this node originates carries the full source rather
    // than a hint: the frame signature is only checkable against the
    // sender's public key. A hint-only advertisement is unverifiable by
    // anyone who does not already hold the key, which is exactly the
    // audience an advertisement is for—so a host that asks for one gets
    // what it asked for and nothing here second-guesses it.
    transmit_announcement(node, &buf[..1 + body_len], &options, shape.group_key).await
}

/// Emits the device's unsolicited announcements: one beacon at bring-up
/// under `PROP_STARTUP_BEACON`, then whatever `PROP_ADVERT_INTERVAL` and
/// `PROP_BEACON_INTERVAL` ask for.
///
/// The two intervals run independently rather than sharing a period. They
/// announce different things at very different costs—a beacon is a
/// path, an advertisement is a signed identity—so a mesh normally wants
/// the cheap one far more often than the expensive one, and one knob
/// could not express that.
///
/// Every period is scattered by up to [`ANNOUNCE_JITTER_SHIFT`] of the
/// interval. Two nodes configured alike and switched on together would
/// otherwise stay in step indefinitely, colliding on the air every period
/// and—worse—colliding again on each retry, since a shared schedule
/// makes them contend from the same starting instant every time. CAD and
/// backoff settle the individual collision; the scatter is what keeps the
/// mesh from having to.
///
/// The startup beacon itself is not delayed. Devices do not power on in
/// unison, so bring-up is already dispersed by whatever staggered them,
/// and a node that has just come up is the one whose neighbours most need
/// to hear from it.
pub async fn advert_loop<CS: CounterStore + 'static>(mac: DeviceNodeHandle<CS>) {
    let Some(mut policy_rx) = ADVERT_POLICY.receiver() else {
        debug_assert!(false, "node: advert_loop is single-caller");
        return;
    };
    // The first value doubles as the go-ahead: it cannot arrive until the
    // device domain has been synced, which is what makes the startup
    // beacon carry a real node rather than a half-built one.
    let mut policy = policy_rx.changed().await;
    if policy.startup_beacon {
        request_beacon(BeaconTrigger::Beacon);
    }

    let mut next_advert = schedule(&mac, policy.advert_interval_s).await;
    let mut next_beacon = schedule(&mac, policy.beacon_interval_s).await;
    loop {
        // A disabled interval has no deadline, so the arm is simply the
        // other one; with both off there is nothing to wait for but a
        // change of policy.
        let due = match (next_advert, next_beacon) {
            (Some(advert), Some(beacon)) => Some(advert.min(beacon)),
            (deadline, None) | (None, deadline) => deadline,
        };
        match due {
            Some(deadline) => {
                match select(Timer::at(deadline), policy_rx.changed()).await {
                    Either::First(()) => {
                        // Both fire when they fall due together: one
                        // announces the path, the other who is on it.
                        if next_advert == Some(deadline) {
                            request_beacon(BeaconTrigger::AutoAdvertise);
                            next_advert = schedule(&mac, policy.advert_interval_s).await;
                        }
                        if next_beacon == Some(deadline) {
                            request_beacon(BeaconTrigger::Beacon);
                            next_beacon = schedule(&mac, policy.beacon_interval_s).await;
                        }
                    }
                    Either::Second(updated) => {
                        // A rewritten interval restarts from now. Keeping
                        // the old deadline would make a host that shortens
                        // the period wait out the longer one first.
                        if updated.advert_interval_s != policy.advert_interval_s {
                            next_advert = schedule(&mac, updated.advert_interval_s).await;
                        }
                        if updated.beacon_interval_s != policy.beacon_interval_s {
                            next_beacon = schedule(&mac, updated.beacon_interval_s).await;
                        }
                        policy = updated;
                    }
                }
            }
            None => {
                let updated = policy_rx.changed().await;
                next_advert = schedule(&mac, updated.advert_interval_s).await;
                next_beacon = schedule(&mac, updated.beacon_interval_s).await;
                policy = updated;
            }
        }
    }
}

/// How far past its interval a period may be scattered, as a right shift
/// of the interval. Two is a quarter.
const ANNOUNCE_JITTER_SHIFT: u32 = 2;

/// When an interval next falls due, or `None` when it is switched off.
///
/// The wait is the whole interval plus a uniform draw between zero and a
/// quarter of it. The scatter only ever *delays*, which is what lets
/// `MIN_AUTO_ANNOUNCE_INTERVAL_S` be an absolute floor: no configuration
/// and no draw can put an unsolicited announcement on the air sooner than
/// the interval a host asked for.
///
/// The randomness is the MAC's ChaCha12 generator, seeded at boot from the
/// board's hardware TRNG. The node has one generator and this borrows it
/// rather than growing a second—a scheduling scatter does not need
/// unpredictability, but a node that keeps a weak generator around for the
/// undemanding cases eventually uses it for a demanding one.
async fn schedule<CS: CounterStore + 'static>(
    mac: &DeviceNodeHandle<CS>,
    interval_s: u32,
) -> Option<Instant> {
    if interval_s == 0 {
        return None;
    }
    let mut draw = [0u8; 4];
    mac.fill_random(&mut draw).await;
    let delay_s = jittered_delay_s(interval_s, u32::from_le_bytes(draw));
    Some(Instant::now() + Duration::from_secs(delay_s))
}

/// The seconds to wait for one period, given one random draw.
///
/// Split from [`schedule`] so the arithmetic can be checked without an
/// executor or a MAC: what matters about it is the bound it never
/// crosses, and that is a property of the numbers alone.
fn jittered_delay_s(interval_s: u32, draw: u32) -> u64 {
    // Fixed-point scaling rather than a modulus: it lands in `0..=spread`
    // for any spread, without a division or a rejection loop, and without
    // the modulo bias a `%` would leave at the top of the range.
    let spread = u64::from(interval_s >> ANNOUNCE_JITTER_SHIFT);
    let jitter = (u64::from(draw) * (spread + 1)) >> 32;
    u64::from(interval_s) + jitter
}

/// Keeps the Identity Request responder's profile name synced to the live
/// device name. The responder builds replies synchronously and cannot
/// await, so the current name is pushed in here on each change rather
/// than read at reply time.
pub async fn identity_profile_loop<CS: CounterStore + 'static>(node: DeviceNode<CS>) {
    loop {
        NAME_CHANGED.wait().await;
        let name = profile_name();
        node.update_identity_profile(move |profile| profile.name = name);
    }
}

/// A `PROP_IDENT` read in flight.
///
/// A request/response signal pair rather than a shared handle: the node
/// is single-executor `Rc`/`RefCell` state and cannot live in a `static`
/// at all, and this is the same shape the pairing-PIN round trip already
/// uses.
static QUIESCE_REQUEST: Signal<NodeMutex, u32> = Signal::new();
static QUIESCE_DONE: Signal<NodeMutex, (u32, Result<(), ()>)> = Signal::new();
/// Numbers each quiesce, so an answer that arrives after its caller gave
/// up is never taken for the answer to a later one.
static QUIESCE_SEQ: AtomicU32 = AtomicU32::new(0);

/// How long a pending transmission may hold up a reboot.
///
/// Long enough for the MAC acknowledgment of the frame that carried the
/// reboot command to win one CAD-free transmit slot even at the slowest
/// spreading factor; short enough that a jammed channel cannot turn a
/// reboot command into a device that never reboots.
const QUIESCE_TX_DEADLINE: Duration = Duration::from_secs(3);

/// How long a caller waits for the quiesce to answer at all.
///
/// The drain deadline is only checked between MAC borrows, and a borrow
/// lasts a whole transmit, so a frame still on the air when the drain
/// deadline passes can outlast this too. The reboot then goes ahead
/// without waiting for it, and without the counter flush that would have
/// followed it.
const QUIESCE_ANSWER_LIMIT: Duration = Duration::from_secs(4);

/// Settle the mesh before a deliberate reset: let queued transmissions
/// finish, then force every frame-counter boundary to flash.
///
/// A reboot commanded over the mesh has two obligations the reset itself
/// would otherwise destroy. The MAC acknowledgment of the frame that
/// carried the command is sitting in the TX queue—a reset-class command
/// is answered by that acknowledgment and nothing else, so resetting
/// first leaves the administrator retrying into silence. And the RX
/// replay boundary that admitted the command is normally persisted only
/// every persist-block of frames—resetting inside the block re-opens
/// the window, and the administrator's retries of the very same command
/// are then accepted again after boot, one reboot per retry.
///
/// The TX drain is bounded and best-effort—an unlucky channel loses the
/// acknowledgment, which the sender's retry ladder is built for. The
/// counter flush is not optional and happens last, so any frame accepted
/// while the drain waited is inside the persisted boundary too.
///
/// A node that never came up has accepted nothing and holds no
/// acknowledgment; the call returns immediately. A node that does not
/// answer within [`QUIESCE_ANSWER_LIMIT`] is given up on: a wedged node
/// must not also wedge the reboot that would clear it.
pub async fn quiesce_for_reboot() {
    let _ = prepare_for_dfu().await;
}

/// Preserve accepted replay counters before acknowledging a DFU request.
/// Unlike unconditional reboot, DFU must refuse if persistence fails,
/// or if the node never answers.
#[allow(
    clippy::result_unit_err,
    reason = "public API; DFU refuses the same way for either failure"
)]
pub async fn prepare_for_dfu() -> Result<(), ()> {
    if !NODE_UP.load(Ordering::Relaxed) {
        return Ok(());
    }
    let seq = QUIESCE_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    QUIESCE_DONE.reset();
    QUIESCE_REQUEST.signal(seq);
    let answer = async {
        loop {
            let (done, result) = QUIESCE_DONE.wait().await;
            if done == seq {
                return result;
            }
        }
    };
    with_timeout(QUIESCE_ANSWER_LIMIT, answer)
        .await
        .unwrap_or_else(|_| {
            debug_log(format_args!("reboot quiesce: no answer, giving up"));
            Err(())
        })
}

/// Answers [`QUIESCE_REQUEST`]; see [`quiesce_for_reboot`].
pub async fn reboot_quiesce_loop<CS: CounterStore + 'static>(mac: DeviceNodeHandle<CS>) {
    loop {
        let seq = QUIESCE_REQUEST.wait().await;
        let deadline = Instant::now() + QUIESCE_TX_DEADLINE;
        while !mac.tx_queue_empty().await {
            if Instant::now() >= deadline {
                debug_log(format_args!("reboot quiesce: TX drain deadline expired"));
                break;
            }
            Timer::after_millis(20).await;
        }
        let result = mac.flush_frame_counters().await;
        if result.is_err() {
            // Unconditional reboot still proceeds, but a DFU caller must
            // refuse before emitting success when persistence fails.
            debug_log(format_args!("reboot quiesce: counter flush FAILED"));
        }
        QUIESCE_DONE.signal((seq, result));
    }
}

/// Requests carry a sequence number that the answer echoes, so an answer
/// that arrives after its caller gave up cannot satisfy the next request.
static IDENT_SEQ: AtomicU32 = AtomicU32::new(0);
static IDENT_REQUEST: Signal<NodeMutex, (u32, IdentityForm)> = Signal::new();
static IDENT_RESPONSE: LatestSlot<NodeMutex, (u32, Option<IdentityBlob>)> = LatestSlot::new();

/// How long [`sign_identity_blob`] waits for the node's answer. Building
/// and signing the blob is a few milliseconds of work; a node that has
/// not answered in this long is not going to, and the ULCP read waiting
/// on it must fail rather than hang the session.
const IDENT_ANSWER_LIMIT: Duration = Duration::from_secs(4);

/// A complete signed node-identity blob: the canonical unsigned encoding
/// followed by its 64-octet detached signature.
type IdentityBlob = heapless::Vec<u8, 320>;

/// Build and sign this node's identity blob in `form` into `out`,
/// returning its length.
///
/// The advertised form is the standalone framing of the same statement
/// the Identity Request responder makes—same profile, same builder—
/// differing only in that it carries no request nonce and is
/// authenticated by the signature rather than by an enclosing unicast.
/// The contact form is that statement as it is kept.
pub async fn sign_identity_blob(out: &mut [u8], form: IdentityForm) -> Option<usize> {
    if !NODE_UP.load(Ordering::Relaxed) {
        return None;
    }
    let seq = IDENT_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    IDENT_RESPONSE.reset();
    IDENT_REQUEST.signal((seq, form));
    let answer = async {
        loop {
            let (answered, blob) = IDENT_RESPONSE.wait().await;
            if answered == seq {
                return blob;
            }
        }
    };
    let Ok(blob) = with_timeout(IDENT_ANSWER_LIMIT, answer).await else {
        debug_log(format_args!("identity blob: no answer, giving up"));
        return None;
    };
    let blob = blob?;
    if blob.len() > out.len() {
        return None;
    }
    out[..blob.len()].copy_from_slice(&blob);
    Some(blob.len())
}

/// Answers [`IDENT_REQUEST`] with the node's current signed identity.
pub async fn identity_blob_loop<CS: CounterStore + 'static>(
    node: DeviceNode<CS>,
    identity: SoftwareIdentity,
) {
    use umsh_crypto::NodeIdentity as _;
    loop {
        let (seq, form) = IDENT_REQUEST.wait().await;
        let mut blob = IdentityBlob::new();
        let _ = blob.resize_default(blob.capacity());
        // The node's own profile is the canonical statement of what this
        // node is; building from it is what keeps the local-control
        // framing and the over-the-air framing from drifting apart.
        let signed = async {
            let payload = node.with_identity_profile(|profile| match form {
                IdentityForm::Advertised => profile.to_payload(None),
                IdentityForm::Contact => profile.to_contact_payload(),
            })?;
            let body = payload.encode_for_signing(&mut blob).ok()?;
            let signature = identity.sign(blob.get(..body)?).await.ok()?;
            blob.get_mut(body..body + 64)?.copy_from_slice(&signature);
            Some(body + 64)
        }
        .await;
        IDENT_RESPONSE.signal((
            seq,
            signed.map(|len| {
                blob.truncate(len);
                blob
            }),
        ));
    }
}

// ─── Bring-up ────────────────────────────────────────────────────────────────

/// Everything bring-up produced, for the board to spawn its task shims
/// around. Embassy tasks cannot be generic, so the spawning itself stays
/// board-side.
pub struct DeviceNodeParts<CS: CounterStore + 'static> {
    pub host: DeviceNodeHost<CS>,
    pub node: DeviceNode<CS>,
    pub mac: DeviceNodeHandle<CS>,
    /// The public key the MAC was actually built around, for the
    /// device-domain sync gate.
    pub node_key: [u8; 32],
}

// Keep construction out of the async poll frame. Inlining it there makes
// the Xtensa compiler reserve MAC constructor temporaries alongside the
// rest of bring-up (58,144 bytes in the WiFi image). Return only a reference
// so no large value crosses this boundary; the arena remains internal RAM.
//
// Everything handed to `Mac::new` here must reduce to plain stores. One
// value that comes back from an out-of-line call is enough to make the
// compiler build the whole MAC on the stack and copy it in (see
// `ReseedingRng`); `scripts/check_xtensa_stack.py` catches that.
#[inline(never)]
fn initialize_mac<CS: CounterStore + 'static>(
    arena: &'static mut DeviceNodeMacArena<CS>,
    seed: [u8; 32],
    t_frame_ms: u32,
    counters: CS,
    duty: &'static umsh_ulcp_device::DutyLedger,
    hooks: NodeHooks,
) -> &'static AsyncRefCell<DeviceNodeMac<CS>> {
    arena.write(AsyncRefCell::new(DeviceNodeMac::new(
        DutyGatedRadio::with_load_hook(
            umsh_radio_loraphy::LoraphyRadio::new(&NODE_CH, t_frame_ms),
            duty,
            EmbassyClock,
            hooks.note_external_load,
        ),
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
        EmbassyClock,
        NodeRng::from_seed(seed),
        counters,
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )))
}

/// Construct the MAC around the device identity and wire up the node.
/// Call at most once. The identity is never absent—boot generates and
/// persists one when the journal is empty—so there is no
/// "unprovisioned" path here.
///
/// `t_frame_ms` is the frame time the MAC schedules by until the radio
/// has a modulation configured.
/// The caller spawns the loops and must do so promptly: `NODE_UP` is set
/// here, so a `PROP_IDENT` read arriving between this returning and the
/// spawns would wait on the signal.
pub fn bring_up<CS: CounterStore + 'static>(
    mac_arena: &'static mut DeviceNodeMacArena<CS>,
    identity_secret: &[u8; 32],
    node_seed: [u8; 32],
    t_frame_ms: u32,
    counters: CS,
    duty: &'static umsh_ulcp_device::DutyLedger,
    hooks: NodeHooks,
) -> impl core::future::Future<Output = DeviceNodeParts<CS>> {
    bring_up_with_packet_logging::<CS, true>(
        mac_arena,
        identity_secret,
        node_seed,
        t_frame_ms,
        counters,
        duty,
        hooks,
    )
}

/// Like [`bring_up`], with a choice of whether to install the debug sink's
/// per-packet observers. Boards without a sink can omit them.
pub async fn bring_up_with_packet_logging<CS: CounterStore + 'static, const LOG_PACKETS: bool>(
    mac_arena: &'static mut DeviceNodeMacArena<CS>,
    identity_secret: &[u8; 32],
    node_seed: [u8; 32],
    t_frame_ms: u32,
    counters: CS,
    duty: &'static umsh_ulcp_device::DutyLedger,
    hooks: NodeHooks,
) -> DeviceNodeParts<CS> {
    let mac_cell = initialize_mac(mac_arena, node_seed, t_frame_ms, counters, duty, hooks);
    debug_log(format_args!("node bring-up: mac cell ready"));
    let identity = SoftwareIdentity::from_secret_bytes(identity_secret);
    // Retained for the device-domain sync gate, which compares the
    // session's live PROP_DEV_KEY against the key this MAC actually holds.
    let public_key = *umsh_crypto::NodeIdentity::public_key(&identity);
    let node_key = public_key.0;
    NODE_KEY.lock(|key| key.replace(Some(node_key)));
    let identity_id = mac_cell
        .try_borrow_mut()
        .expect("mac cell is unshared during bring-up")
        .add_identity(identity)
        .unwrap_or_else(|_| panic!("device node identity"));
    // Seed the identity's TX frame counter from the persisted boundary so
    // secured sends can never reuse counter space from a previous boot.
    // With nothing persisted the random initial counter stands.
    match MacHandle::new(mac_cell)
        .load_persisted_counter(identity_id)
        .await
    {
        Ok(counter) => debug_log(format_args!("node bring-up: tx counter {counter}")),
        Err(_) => debug_log(format_args!("node bring-up: tx counter load FAILED")),
    }

    let mut host: DeviceNodeHost<CS> = Host::new(MacHandle::new(mac_cell));
    let node = host.add_node(identity_id);
    // Permanent observability tap: every packet the node processes is one
    // debug line. This is the device-domain acceptance instrument
    // (multicast on a provisioned device group shows up here) and it
    // never consumes the packet. The subscription is leaked because the
    // node lives for the rest of the boot.
    if LOG_PACKETS {
        core::mem::forget(node.on_receive(|packet| {
            let group_hint = packet
                .group()
                .map(|info| u16::from_be_bytes(info.hint().0))
                .unwrap_or(0);
            debug_log(format_args!(
                "node rx: {:?} group={:04x} len={} auth={}",
                packet.packet_family(),
                group_hint,
                packet.payload().len(),
                packet.source_authenticated(),
            ));
            false
        }));
    }
    // Node Management Requests. The tap only decides whether the sender
    // is entitled to be heard and queues what is; the exchange itself is
    // run by `admin_responder::responder_loop`, which the board spawns.
    // Never consumes: this is one more observer of every packet.
    core::mem::forget(node.on_receive(|packet| {
        crate::admin_responder::admit(packet);
        false
    }));
    // Node messaging: what a link claimed is kept for it, and the MAC
    // acknowledges a claimed message only when there is room to keep it.
    // Never consumes: a claimed type is one the device does not act on.
    #[cfg(feature = "node-msg")]
    {
        core::mem::forget(node.on_receive(|packet| {
            crate::node_msg::tap(packet);
            false
        }));
        MacHandle::new(mac_cell)
            .set_payload_admission(Some(crate::node_msg::admits))
            .await;
    }
    // A communicator's person may refuse strangers: the device identity
    // then declines what they ask acknowledgment for.
    #[cfg(feature = "communicator")]
    MacHandle::new(mac_cell)
        .set_sender_admission(Some(&ADMISSION))
        .await;
    // Identity Request observability tap. The actual reply is produced by
    // the built-in responder enabled below (a targeted unicast identity,
    // echoing any NONCE); this handler only logs, and never consumes.
    if LOG_PACKETS {
        core::mem::forget(node.on_mac_command(|from, command| {
            if let umsh_node::OwnedMacCommand::IdentityRequest { options } = command {
                let nonce = umsh_node::mac_command::IdentityRequestFilters::new(options)
                    .nonce()
                    .ok()
                    .flatten();
                debug_log(format_args!(
                    "node identity-request: from {:02x}{:02x}.. nonce={:?}",
                    from.0[0], from.0[1], nonce
                ));
            }
        }));
    }
    // Enable the built-in Identity Request responder. Role and
    // capabilities start derived and are corrected by the first
    // device-domain sync; the name tracks the live device name via
    // `identity_profile_loop`. The default policy answers every request
    // whose filters select us, naming us by hint only when the requester
    // must already hold our key (an authenticated unicast or group
    // unicast). Replies are authenticated unicast—never signed, never a
    // broadcast fallback: a request whose source can't be resolved to a key
    // is dropped by the node's receive path before the responder runs.
    {
        let (role, capabilities) = advertised_identity(repeater_mode::OFF, false, false, None);
        let mut profile = NodeIdentityProfile::new(public_key, role, capabilities);
        profile.name = profile_name();
        node.enable_identity_responder_default(profile);
    }
    // Let the node answer a brand-new requester that supplied its full
    // 32-byte source key: the MAC auto-registers it transiently
    // (LRU-evictable, never pinned) so the pairwise reply can be sealed.
    // Repeaters specifically must be able to respond this way.
    MacHandle::new(mac_cell)
        .set_auto_register_full_key_peers(true)
        .await;
    debug_log(format_args!("node bring-up: host ready"));
    NODE_UP.store(true, Ordering::Relaxed);
    DeviceNodeParts {
        host,
        node,
        mac: MacHandle::new(mac_cell),
        node_key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umsh_ulcp::ids::{MAX_AUTO_ANNOUNCE_INTERVAL_S, MIN_AUTO_ANNOUNCE_INTERVAL_S};

    /// With no role configured, a forwarding device is a bridge when it
    /// has a link beyond its radio and a repeater otherwise, and any other
    /// device—linked or not—is a tracker; a configured role is advertised
    /// as configured.
    #[cfg(not(feature = "communicator"))]
    #[test]
    fn the_role_follows_forwarding_unless_configured() {
        let caps = |repeater: bool| {
            let mut caps = NodeCapabilities::empty();
            caps.set(NodeCapabilities::REPEATER, repeater);
            caps
        };
        assert_eq!(
            advertised_identity(repeater_mode::ON, false, false, None),
            (NodeRole::Repeater, caps(true))
        );
        assert_eq!(
            advertised_identity(repeater_mode::ON, true, false, None),
            (NodeRole::Bridge, caps(true))
        );
        assert_eq!(
            advertised_identity(repeater_mode::OFF, true, false, None),
            (NodeRole::Tracker, caps(false))
        );
        assert_eq!(
            advertised_identity(repeater_mode::OFF, false, false, None),
            (NodeRole::Tracker, caps(false))
        );
        // An adaptive forwarder advertises as a node that forwards
        // nothing, with or without a link beyond its radio.
        assert_eq!(
            advertised_identity(repeater_mode::ADAPTIVE, false, false, None),
            (NodeRole::Tracker, caps(false))
        );
        assert_eq!(
            advertised_identity(repeater_mode::ADAPTIVE, true, false, None),
            (NodeRole::Tracker, caps(false))
        );
        assert_eq!(
            advertised_identity(
                repeater_mode::ON,
                true,
                false,
                Some(NodeRole::Sensor.as_byte())
            ),
            (NodeRole::Sensor, caps(true))
        );
        for claimed in [NodeRole::Repeater, NodeRole::Bridge] {
            assert_eq!(
                advertised_identity(
                    repeater_mode::ADAPTIVE,
                    true,
                    false,
                    Some(claimed.as_byte())
                ),
                (NodeRole::Tracker, caps(false))
            );
        }
    }

    /// Only a battery that is running down holds an adaptive forwarder
    /// back: one being charged, or one nobody measured, does not.
    #[test]
    fn only_a_draining_battery_reports_a_level() {
        use umsh_ulcp::battery::{BatteryChargeState, BatteryStatus};
        let status = |level_percent, charge_state| BatteryStatus {
            voltage_mv: None,
            level_percent,
            charge_state,
        };
        assert_eq!(draining_percent(&status(Some(8), None)), 8);
        assert_eq!(
            draining_percent(&status(Some(8), Some(BatteryChargeState::Discharging))),
            8
        );
        for powered in [
            BatteryChargeState::Charging,
            BatteryChargeState::Charged,
            BatteryChargeState::NotCharging,
        ] {
            assert_eq!(
                draining_percent(&status(Some(8), Some(powered))),
                NO_BATTERY
            );
        }
        assert_eq!(draining_percent(&status(None, None)), NO_BATTERY);
    }

    /// A communicator is a chat node that takes text messages, forwarding
    /// or not and bridged or not; forwarding shows in `REP` alone.
    #[cfg(feature = "communicator")]
    #[test]
    fn a_communicator_chats_whether_or_not_it_forwards() {
        let caps = |repeater: bool| {
            let mut caps = NodeCapabilities::TEXT_MESSAGES;
            caps.set(NodeCapabilities::REPEATER, repeater);
            caps
        };
        assert_eq!(
            advertised_identity(repeater_mode::ON, false, false, None),
            (NodeRole::Chat, caps(true))
        );
        assert_eq!(
            advertised_identity(repeater_mode::ON, true, false, None),
            (NodeRole::Chat, caps(true))
        );
        assert_eq!(
            advertised_identity(repeater_mode::OFF, false, false, None),
            (NodeRole::Chat, caps(false))
        );
        assert_eq!(
            advertised_identity(
                repeater_mode::OFF,
                false,
                false,
                Some(NodeRole::Tracker.as_byte())
            ),
            (NodeRole::Tracker, caps(false))
        );
    }

    /// The property the whole scheme rests on: scatter delays a period and
    /// never brings it forward, so a configured interval is the shortest
    /// gap between two unsolicited announcements no matter what is drawn.
    /// Without this the protocol's floor would not be a floor.
    #[test]
    fn scatter_only_ever_delays_a_period() {
        for interval in [
            MIN_AUTO_ANNOUNCE_INTERVAL_S,
            3_600,
            14_400,
            MAX_AUTO_ANNOUNCE_INTERVAL_S,
        ] {
            for draw in [0, 1, u32::MAX / 3, u32::MAX / 2, u32::MAX - 1, u32::MAX] {
                let delay = jittered_delay_s(interval, draw);
                assert!(
                    delay >= u64::from(interval),
                    "interval {interval} draw {draw} came early at {delay}"
                );
                assert!(
                    delay <= u64::from(interval) + u64::from(interval / 4),
                    "interval {interval} draw {draw} ran long at {delay}"
                );
            }
        }
    }

    /// Both ends of the draw are reachable, so the scatter actually
    /// spreads rather than clustering at one end of its range.
    #[test]
    fn the_scatter_spans_a_quarter_of_the_interval() {
        let interval = 14_400;
        assert_eq!(jittered_delay_s(interval, 0), u64::from(interval));
        assert_eq!(
            jittered_delay_s(interval, u32::MAX),
            u64::from(interval) + u64::from(interval / 4)
        );
        // Midway through the draw is midway through the scatter.
        assert_eq!(
            jittered_delay_s(interval, u32::MAX / 2),
            u64::from(interval) + u64::from(interval / 8)
        );
    }
}
