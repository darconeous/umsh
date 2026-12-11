//! The board-agnostic ULCP session driver (Phase 5, increment C).
//!
//! This is the extraction of the nRF firmware's `device_task` select loop, its
//! `apply_effect` radio-effect dispatcher, and the `Emitter` frame stager—
//! the one copy of the session-driving logic shared by every device
//! firmware (T-Echo, T-1000E, Heltec V3). The board personalities that used
//! to be `cfg(feature = "t1000e")` forks inside the loop are expressed as
//! [`DeviceEnv`] hooks with no-op defaults, so a new board supplies exactly the
//! couplings it has and nothing else.
//!
//! The split of responsibilities:
//!
//! - **This module** owns the protocol loop: transport arbitration, frame
//!   handling, radio RX/TX-completion processing, every deferred `Effect`
//!   arm (save/clear/wipe/provision/PIN/RSSI/battery/drain), asynchronous
//!   property publication ([`DeviceEnv::battery_event`]), and the
//!   device-domain mirror.
//! - **The board** owns the edges: transport tasks feeding [`InEvent`]s and
//!   draining [`TransportChannels`], the radio runner + mux serving the
//!   session's virtual [`Channels`] bundle, and an [`DeviceEnv`] implementation
//!   wiring persistence, entropy, pairing, and indicators to its hardware.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_futures::select::{Either3, Either4, select, select3, select4};
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};

use umsh_crypto::software::{SoftwareIdentity, generate_identity_secret};
use umsh_crypto::{AesProvider, NodeIdentity as _, Sha256Provider};
use umsh_hal::RxOrigin;
use umsh_journal_store::proto;
use umsh_radio_loraphy::{
    Channels, DeviceControl, DeviceSettings, MAX_PAYLOAD, RxFrame, TxRequest, bandwidth_from_hz,
    coding_rate_from_denom, spreading_factor_from_u8,
};
use umsh_ulcp::Status;
use umsh_ulcp::frame::SessionEndReason;
use umsh_ulcp::i2c::{ScanRequest, TransferRequest};
use umsh_ulcp::stats::{Counter, StatsLedger};
use umsh_ulcp_device::listeners::{Mirrors, Writes};
use umsh_ulcp_device::{
    Effect, HostLink, I2C_DATA_MAX, IdentityForm, IdentitySource, MAX_DEV_ADMINS, MAX_DEV_PEERS,
    MAX_GROUP_KEYS, MAX_REPEATER_REGIONS, NETWORK_TABLE_MAX, QueuedNotice, REGION_STRING_MAX_LEN,
    RadioRxInfo, Resolvers, SNAPSHOT_MAX, Session, TxOutcome, TxPower,
};

use crate::transport_policy::{SessionArbitration, Transport};

/// Derive a device identity's public key and its persisted record from a
/// raw Ed25519 secret.
///
/// Shared by first-boot generation and `Effect::ProvisionIdentity` so the
/// two can never disagree about the derivation or the record layout.
///
/// The caller supplies `secret` and owns the question this function
/// cannot answer: it **MUST** come from a cryptographic RNG with real
/// entropy behind it. On the nRF boards that is the hardware TRNG with
/// bias correction enabled; on Espressif it is `EspCryptoRng`, which
/// refuses to exist unless the RF noise source is live.
pub fn device_identity_record(secret: &[u8; 32]) -> ([u8; 32], [u8; proto::IDENTITY_PAYLOAD_LEN]) {
    let public_key = SoftwareIdentity::from_secret_bytes(secret).public_key().0;
    (public_key, proto::encode_identity(secret, &public_key))
}

/// Read the device identity a boot mount of the identity journal
/// returned, checking the stored public key against its secret.
///
/// A record whose halves disagree is [`proto::StoredIdentity::
/// Unparseable`]: there is no telling which half is damaged, and the
/// record must survive for whoever can tell.
pub fn stored_device_identity(payload: Option<&[u8]>) -> proto::StoredIdentity {
    match proto::classify_identity(payload) {
        proto::StoredIdentity::Keys { secret, public }
            if device_identity_record(&secret).0 != public =>
        {
            proto::StoredIdentity::Unparseable
        }
        stored => stored,
    }
}

/// How many older snapshot generations boot will try after the newest
/// one is rejected.
///
/// Bounded deliberately. Corruption is expected to affect one record, so
/// a handful of generations covers it; a payload that is *systematically*
/// undecodable is a firmware bug, and walking the whole journal for it on
/// every boot would only delay booting bare and reporting the fact.
pub const SNAPSHOT_FALLBACK_LIMIT: usize = 4;

// The device lists' record is laid out in the snapshot buffer.
const _: () = assert!(umsh_ulcp_device::HELD_LISTS_MAX <= SNAPSHOT_MAX);

/// Buffer the driver hands `DeviceEnv::sign_identity`: a node-identity
/// payload plus its 64-octet detached signature, with room for the
/// descriptive options.
pub const IDENTITY_BLOB_MAX: usize = 320;

pub use umsh_ulcp::frame::{FRAME_IN_MAX, FRAME_OUT_MAX};

/// One raw ULCP frame moving through the driver.
pub type FrameBuf = heapless::Vec<u8, FRAME_IN_MAX>;

/// A Node Management Request's ULCP frame on its way into the session,
/// and the response frame on its way back out.
///
/// The exchange crosses the driver's event loop rather than borrowing the
/// session, because the session is exclusively owned by [`run`] and an
/// exchange can await several platform round trips before it is finished.
pub type AdminFrame = FrameBuf;

pub struct AdminReply {
    pub frame: AdminFrame,
    pub completion: Option<crate::reply_completion::ReplyCompletion>,
}

/// One-slot return path for [`InEvent::Admin`].
///
/// A single static rather than a channel per request: there is one
/// session driver per device, it serves one event at a time, and the
/// responder that feeds it holds one exchange open at a time. An empty
/// response—which is what a reset-class command produces—is
/// distinguished by its length, so the responder always receives exactly
/// one message per request and never has to time the loop out.
pub static ADMIN_REPLY: Channel<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    AdminReply,
    1,
> = Channel::new();

/// Where a `CMD_I2C_TRANSFER`'s read data or a `CMD_I2C_SCAN`'s addresses
/// land before the session frames them. A static for the same reason
/// [`ADMIN_REPLY`] is one—there is one driver, serving one effect at a
/// time—and because the alternative is a 255-octet local in a task frame
/// every ESP32 image shares.
static I2C_RESULT: embassy_sync::mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    [u8; I2C_DATA_MAX],
> = embassy_sync::mutex::Mutex::new([0; I2C_DATA_MAX]);

/// Framing-free receive path and connection edges into the driver.
pub enum InEvent {
    Attached(Transport),
    Detached(Transport),
    Frame(Transport, FrameBuf),
    /// The transport could not hand over whole a frame the host sent: a
    /// failed FCS, a framing violation, a reassembly discard (spec §Lost
    /// Frames). The host's session ends: on the wired transport with
    /// `CMD_SESSION_DID_END`, over BLE by closing the connection, which a
    /// BLE task that found the loss does itself without reporting it.
    FrameLost(Transport),
    /// One ULCP frame from a mesh administrator, whose response must fit
    /// `reply_budget` octets. The driver answers on [`ADMIN_REPLY`].
    ///
    /// Authorization has already happened: the responder checked that the
    /// packet arrived by unicast or group unicast, that its source is
    /// authenticated, and that the source key is listed in
    /// `PROP_DEV_ADMINS` or is the host identity. Nothing that fails
    /// those checks reaches here; the session holds the host to the one
    /// write it may make.
    Admin {
        from: [u8; 32],
        listed_admin: bool,
        frame: AdminFrame,
        reply_budget: usize,
    },
    /// One ULCP frame from the device's own settings interface, answered
    /// on [`DeviceRuntime::device`].
    ///
    /// A local binding: a request with a non-zero TID is answered exactly
    /// once, so the interface never times one out. It is not an attach,
    /// and it displaces no host.
    #[cfg(feature = "device-link")]
    Device(FrameBuf),
    /// The UART an application is wired to could not hand over whole a
    /// frame the application sent (spec §Lost Frames): the application's
    /// session ends with `CMD_SESSION_DID_END`.
    #[cfg(feature = "uart-link")]
    DeviceFrameLost,
    /// Someone cancelled a running locate alert at the device—the
    /// button press of whoever found the radio. Ignored when no alert is
    /// running, so a board may report the press unconditionally.
    CancelAlert,
    /// A switch was flipped at the device, on a board that offers the
    /// setting as a user-facing control. Ignored when the device lacks
    /// the capability behind it, so a board may report the press
    /// unconditionally.
    Toggle(Setting),
    #[cfg(feature = "wifi")]
    SelectWifiNetwork(umsh_ulcp_device::net::NetworkName),
    /// The hold-through-power-on ceremony fired: `PROP_BLE_ENABLED` must
    /// end up on, whatever it was. Not a toggle—the same gesture on a
    /// device already reachable would otherwise strand it—and ignored
    /// entirely when Bluetooth is already on or the device has none.
    ForceBluetoothOn,
    /// Node messaging: send `id` finished, or was refused, with `status`.
    #[cfg(feature = "node-msg")]
    NodeMsgResult {
        id: u16,
        status: Status,
    },
    /// Node messaging: `PROP_NODE_MSG_MTU`, as the device node measures it.
    #[cfg(feature = "node-msg")]
    NodeMsgMtu(u16),
    /// Node messaging: a held message may have a link to go to now.
    #[cfg(feature = "node-msg")]
    NodeMsgPending,
    /// The device's own interface acts on its limits: in process, never
    /// over ULCP. What comes of it, and how the limits then stand, is
    /// told on [`DeviceLink::take_limits`].
    #[cfg(feature = "limits")]
    Limits(LimitsCall),
}

#[cfg(feature = "limits")]
pub use umsh_ulcp_device::Unlock;

/// What the device's own interface asks of its limits.
#[cfg(feature = "limits")]
pub enum LimitsCall {
    /// A PIN entered to lift the limits.
    Unlock(LimitsPin),
    /// The device locked: the limits are back.
    Relock,
    /// A contact exchange in person just completed with this peer, whom
    /// the interface may then save once while the peers are limited.
    AdmitPeer([u8; 32]),
    /// The contact exchange closed without saving the peer it admitted.
    ClearAdmission,
}

/// A PIN on its way to the session, cleared as it goes.
#[cfg(feature = "limits")]
pub struct LimitsPin {
    len: u8,
    digits: [u8; umsh_ulcp_device::limits::PIN_MAX_LEN],
}

#[cfg(feature = "limits")]
impl LimitsPin {
    /// `pin`, or `None` for one longer than any PIN can be.
    pub fn new(pin: &[u8]) -> Option<Self> {
        let mut digits = [0; umsh_ulcp_device::limits::PIN_MAX_LEN];
        digits.get_mut(..pin.len())?.copy_from_slice(pin);
        Some(Self {
            len: pin.len() as u8,
            digits,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.digits[..usize::from(self.len)]
    }
}

#[cfg(feature = "limits")]
impl Drop for LimitsPin {
    fn drop(&mut self) {
        self.digits = [0; umsh_ulcp_device::limits::PIN_MAX_LEN];
        // Read, as far as the compiler knows, so the clearing stays.
        core::hint::black_box(&self.digits);
    }
}

/// How the limits stand, as the device's own interface is told them.
#[cfg(feature = "limits")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsView {
    /// `PROP_LIMITS`.
    pub level: u8,
    /// Whether a PIN is set that the interface could enter.
    pub pin_set: bool,
    /// Whether the PIN was entered since the device last locked.
    pub unlocked: bool,
    /// The latest PIN entered, if any was since boot.
    pub entry: Option<LimitsEntry>,
}

/// What the latest PIN entered came to.
#[cfg(feature = "limits")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsEntry {
    /// Counts the entries since boot, so that two alike are told apart.
    pub number: u16,
    pub outcome: Unlock,
    /// Seconds from then until another PIN is checked.
    pub wait_s: u32,
}

/// A device-domain switch a board may offer as a control the operator
/// can reach—a menu entry, a button, a gesture.
///
/// Each names a property rather than a piece of hardware: what the
/// device does with it is the platform's business, and a board that
/// cannot perform one simply never sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// `PROP_PHY_ENABLED`: LoRa transmission and reception.
    Radio,
    /// `PROP_WIFI_ENABLED`: station radio power.
    Wifi,
    /// `PROP_BLE_ENABLED`: whether the device is reachable over
    /// Bluetooth.
    Bluetooth,
    /// `PROP_GNSS_ENABLED`: whether the receiver is powered.
    Gnss,
    /// Orientation-qualified display wake.
    MotionWake,
    /// `PROP_GNSS_IDENT_UPDATE`: whether position goes out in what the
    /// device advertises.
    ShareLocation,
    /// `PROP_MAC_REPEATER_MODE`: whether the node forwards other
    /// nodes' frames.
    Forwarding,
}

/// The inbound event channel the board's tasks feed: every transport
/// task, and whatever owns the buttons on a board with `CAP_ALERT`.
pub type InputChannel<M> = Channel<M, InEvent, 8>;

/// One raw ULCP frame in a transport output queue, stamped with the
/// session generation that produced it so a displaced session's frames
/// are dropped at the transport edge (`transport_policy::generation_checked`).
pub struct OutFrame {
    /// Final BLE reply: drain controller transmissions before replacing its IRK.
    pub finish_ble_wipe: bool,
    pub completion: Option<crate::reply_completion::ReplyCompletion>,
    pub generation: u32,
    pub frame: FrameBuf,
}

/// The per-transport outbound frame queues, drained by the board's
/// transport output tasks. `wired` is the physical-possession transport
/// (USB-CDC or UART), `ble` the bonded GATT transport—the same pairing
/// `transport_policy::Transport` names.
pub struct TransportChannels<M: RawMutex> {
    pub wired: Channel<M, OutFrame, 4>,
    pub ble: Channel<M, OutFrame, 4>,
    /// Per transport, whether its host has refused output for
    /// [`HOST_STALL_LIMIT`] and not taken any since. Only the driver
    /// reads or writes these.
    stalled: [AtomicBool; 2],
    /// Per transport, whether an answer or a publication was discarded
    /// for a host that was not reading: a frame owed and not sent, which
    /// ends the session. Set where the frame is dropped, taken by the
    /// driver at the tail of its loop.
    owed_lost: [AtomicBool; 2],
    /// Per transport, whether the driver wants the connection closed
    /// (spec §Sessions: a connection link's session ends with its
    /// connection). The transport's task takes it before carrying its
    /// next frame. Only BLE can be closed.
    close: [AtomicBool; 2],
}

impl<M: RawMutex> TransportChannels<M> {
    pub const fn new() -> Self {
        Self {
            wired: Channel::new(),
            ble: Channel::new(),
            stalled: [const { AtomicBool::new(false) }; 2],
            owed_lost: [const { AtomicBool::new(false) }; 2],
            close: [const { AtomicBool::new(false) }; 2],
        }
    }

    fn for_transport(&self, transport: Transport) -> &Channel<M, OutFrame, 4> {
        match transport {
            Transport::Usb => &self.wired,
            Transport::Ble => &self.ble,
        }
    }

    fn stalled(&self, transport: Transport) -> &AtomicBool {
        &self.stalled[Self::index(transport)]
    }

    const fn index(transport: Transport) -> usize {
        match transport {
            Transport::Usb => 0,
            Transport::Ble => 1,
        }
    }

    /// Whether the driver has asked for this transport's connection to be
    /// closed, clearing the request. A transport task calls this before
    /// carrying each frame, and closes the connection instead when true.
    pub fn take_close_request(&self, transport: Transport) -> bool {
        self.close[Self::index(transport)].swap(false, Ordering::AcqRel)
    }

    fn request_close(&self, transport: Transport) {
        self.close[Self::index(transport)].store(true, Ordering::Release);
    }

    fn take_owed_lost(&self, transport: Transport) -> bool {
        self.owed_lost[Self::index(transport)].swap(false, Ordering::AcqRel)
    }

    /// Queue `frame` for `transport` if there is room now, without
    /// waiting. Taking it ends a stall, as any frame taken does.
    fn offer(&self, transport: Transport, generation: u32, frame: &[u8]) -> bool {
        let Ok(copy) = FrameBuf::from_slice(frame) else {
            return false;
        };
        let queued = OutFrame {
            completion: None,
            finish_ble_wipe: false,
            generation,
            frame: copy,
        };
        let taken = self.for_transport(transport).try_send(queued).is_ok();
        if taken {
            self.stalled(transport).store(false, Ordering::Relaxed);
        }
        taken
    }

    /// A new host attached over `transport`: nothing owed to or asked of
    /// the one before carries over.
    fn attached(&self, transport: Transport) {
        let index = Self::index(transport);
        self.owed_lost[index].store(false, Ordering::Relaxed);
        self.close[index].store(false, Ordering::Relaxed);
    }
}

/// How long a frame other than a live reception waits for a host that is
/// not reading before it is discarded (`ulcp-core.md`, A Host That Stops
/// Reading). The driver serves the radio, the device's own interface, and
/// administrators as well as the host; this is the longest one host's
/// backpressure may hold all of them back, and only once: from then until
/// the host takes a frame again, what does not fit is dropped at once.
const HOST_STALL_LIMIT: Duration = Duration::from_secs(5);

/// How long a `PROP_PHY_RSSI` get waits for the radio runner. A sound
/// runner answers in milliseconds.
const RSSI_SAMPLE_LIMIT: Duration = Duration::from_secs(2);

impl<M: RawMutex> Default for TransportChannels<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// Frames held for the device's own interface until it reads them.
pub const DEVICE_LINK_DEPTH: usize = 8;

/// Publish `frame` to a [`DeviceLink`], waiting only where the build has
/// a wire to wait for.
macro_rules! publish {
    ($link:expr, $frame:expr) => {{
        #[cfg(feature = "uart-link")]
        $link.publish($frame).await;
        #[cfg(not(feature = "uart-link"))]
        $link.publish($frame);
    }};
}

/// The return path to the device's own settings interface: the answers
/// to its [`InEvent::Device`] requests, and everything the device
/// publishes.
///
/// For a built-in interface, an answer always gets through: the driver
/// waits for room. A publication never waits, because the interface's
/// task may itself be waiting on the driver. One that finds the link full
/// is dropped, and the interface hears [`DeviceFrame::Overrun`] in its
/// place, after the frames that were queued ahead of it.
///
/// An application on a wire ([`DeviceLink::wire`]) is a link that may
/// stop reading, and is served as a host is (spec §A Link That Stops
/// Reading): an answer or a publication waits for room until the link has
/// refused output for [`HOST_STALL_LIMIT`], and one discarded after that
/// ends the link's session.
pub struct DeviceLink<M: RawMutex> {
    frames: Channel<M, FrameBuf, DEVICE_LINK_DEPTH>,
    /// A frame owed the interface was discarded.
    overrun: AtomicBool,
    #[cfg(feature = "uart-link")]
    wire: bool,
    /// The wire has refused output for [`HOST_STALL_LIMIT`] and taken
    /// none since.
    #[cfg(feature = "uart-link")]
    stalled: AtomicBool,
    /// How the limits stand, when that changed since the interface last
    /// took it.
    #[cfg(feature = "limits")]
    limits: embassy_sync::blocking_mutex::Mutex<M, core::cell::Cell<Option<LimitsView>>>,
    /// [`DeviceLink::limits`] has something.
    #[cfg(feature = "limits")]
    limits_told: Signal<M, ()>,
}

/// What the device's own interface reads from its [`DeviceLink`].
#[allow(
    clippy::large_enum_variant,
    reason = "no allocator here; a frame is handed straight through"
)]
pub enum DeviceFrame {
    /// An answer or a publication, as the session emitted it.
    Frame(FrameBuf),
    /// Publications were dropped while the link was full, so anything the
    /// interface holds may be out of date.
    Overrun,
}

impl<M: RawMutex> DeviceLink<M> {
    /// The link to a built-in interface.
    #[cfg(feature = "device-link")]
    pub const fn new() -> Self {
        Self {
            frames: Channel::new(),
            overrun: AtomicBool::new(false),
            #[cfg(feature = "uart-link")]
            wire: false,
            #[cfg(feature = "uart-link")]
            stalled: AtomicBool::new(false),
            #[cfg(feature = "limits")]
            limits: embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None)),
            #[cfg(feature = "limits")]
            limits_told: Signal::new(),
        }
    }

    /// The link to an application wired to the device, which
    /// [`crate::uart_link::serve_device`] carries.
    #[cfg(feature = "uart-link")]
    pub const fn wire() -> Self {
        Self {
            frames: Channel::new(),
            overrun: AtomicBool::new(false),
            wire: true,
            stalled: AtomicBool::new(false),
            #[cfg(feature = "limits")]
            limits: embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None)),
            #[cfg(feature = "limits")]
            limits_told: Signal::new(),
        }
    }

    /// The next frame for the wire.
    #[cfg(feature = "uart-link")]
    pub(crate) async fn next_frame(&self) -> FrameBuf {
        self.frames.receive().await
    }

    /// Whether a frame owed the wire was discarded since this was last
    /// asked, which ends its session.
    #[cfg(feature = "uart-link")]
    fn take_owed_lost(&self) -> bool {
        self.wire && self.overrun.swap(false, Ordering::AcqRel)
    }

    /// The next frame for the interface, if there is one.
    pub fn try_receive(&self) -> Option<DeviceFrame> {
        if let Ok(frame) = self.frames.try_receive() {
            return Some(DeviceFrame::Frame(frame));
        }
        self.overrun
            .swap(false, Ordering::AcqRel)
            .then_some(DeviceFrame::Overrun)
    }

    /// Wait until [`DeviceLink::try_receive`] has something, or
    /// [`DeviceLink::take_limits`] may.
    ///
    /// An overrun is only ever recorded against a full link, so waiting
    /// for a frame is waiting for it too.
    pub async fn ready(&self) {
        #[cfg(feature = "limits")]
        select(self.frames.ready_to_receive(), self.limits_told.wait()).await;
        #[cfg(not(feature = "limits"))]
        self.frames.ready_to_receive().await
    }

    /// How the limits stand, if that changed since this was last asked.
    #[cfg(feature = "limits")]
    pub fn take_limits(&self) -> Option<LimitsView> {
        self.limits.lock(|limits| limits.take())
    }

    /// Tells the interface how the limits stand.
    #[cfg(feature = "limits")]
    fn tell_limits(&self, view: LimitsView) {
        self.limits.lock(|limits| limits.set(Some(view)));
        self.limits_told.signal(());
    }

    /// Queue `frame` if there is room now, without waiting and without
    /// recording an overrun: a frame that can wait for the link to read.
    #[cfg(any(feature = "node-msg", feature = "uart-link"))]
    fn offer(&self, frame: &[u8]) -> bool {
        let taken =
            FrameBuf::from_slice(frame).is_ok_and(|copy| self.frames.try_send(copy).is_ok());
        // Taking a frame is what ends a stall.
        #[cfg(feature = "uart-link")]
        if taken {
            self.stalled.store(false, Ordering::Relaxed);
        }
        taken
    }

    /// A publication. Called through [`publish!`], since only a wire ever
    /// waits for one: a build without one has no await point here.
    #[cfg(not(feature = "uart-link"))]
    fn publish(&self, frame: &[u8]) {
        if let Some(copy) = Self::publication(frame) {
            self.publish_now(copy);
        }
    }

    /// A publication, owed a wire as an answer is. Called through
    /// [`publish!`].
    #[cfg(feature = "uart-link")]
    async fn publish(&self, frame: &[u8]) {
        let Some(copy) = Self::publication(frame) else {
            return;
        };
        if self.wire {
            self.owe(copy).await;
        } else {
            self.publish_now(copy);
        }
    }

    fn publication(frame: &[u8]) -> Option<FrameBuf> {
        let copy = FrameBuf::from_slice(frame).ok();
        debug_assert!(copy.is_some(), "a publication exceeds FrameBuf");
        copy
    }

    /// A built-in interface's publication, which never waits: one that
    /// finds the link full is dropped and leaves the overrun mark.
    fn publish_now(&self, copy: FrameBuf) {
        if self.frames.try_send(copy).is_err() {
            self.overrun.store(true, Ordering::Release);
        }
    }

    /// Queue a frame owed the interface, waiting for room as the link
    /// allows.
    #[cfg(feature = "uart-link")]
    async fn owe(&self, copy: FrameBuf) {
        if !self.wire {
            return self.frames.send(copy).await;
        }
        if !send_unless_stalled(&self.frames, &self.stalled, copy, None).await {
            self.overrun.store(true, Ordering::Release);
        }
    }

    /// Queue a frame owed the interface, waiting for room: a built-in
    /// interface always reads.
    #[cfg(all(feature = "device-link", not(feature = "uart-link")))]
    fn owe(
        &self,
        copy: FrameBuf,
    ) -> embassy_sync::channel::SendFuture<'_, M, FrameBuf, DEVICE_LINK_DEPTH> {
        self.frames.send(copy)
    }

    #[cfg(feature = "device-link")]
    async fn answer(&self, frame: &[u8]) {
        if let Some(copy) = Self::answer_copy(frame) {
            self.owe(copy).await;
        }
    }

    /// The answer as the link takes it. One too large for the link goes
    /// out as a `NOMEM` status under the same TID, so the interface hears
    /// that its request failed and takes the TID back instead of waiting
    /// it out.
    #[cfg(feature = "device-link")]
    fn answer_copy(frame: &[u8]) -> Option<FrameBuf> {
        if let Ok(copy) = FrameBuf::from_slice(frame) {
            return Some(copy);
        }
        let header = frame
            .first()
            .copied()
            .and_then(umsh_ulcp::frame::Header::from_byte)?;
        let mut status = [0u8; 16];
        let len = umsh_ulcp::frame::last_status(&mut status, header.tid(), Status::NOMEM).ok()?;
        FrameBuf::from_slice(&status[..len]).ok()
    }
}

/// Queue `item` for a link that may have stopped reading (spec §A Link
/// That Stops Reading): at once if there is room, and otherwise by
/// `deadline` (by default [`HOST_STALL_LIMIT`] from now), unless the link
/// has already refused output that long and taken nothing since. False
/// when the item was discarded; the link is stalled from then until it
/// takes a frame again.
async fn send_unless_stalled<M: RawMutex, T, const N: usize>(
    channel: &Channel<M, T, N>,
    stalled: &AtomicBool,
    item: T,
    deadline: Option<Instant>,
) -> bool {
    let item = match channel.try_send(item) {
        Ok(()) => {
            stalled.store(false, Ordering::Relaxed);
            return true;
        }
        Err(embassy_sync::channel::TrySendError::Full(item)) => item,
    };
    if stalled.load(Ordering::Relaxed) {
        return false;
    }
    let deadline = deadline.unwrap_or_else(|| Instant::now() + HOST_STALL_LIMIT);
    if embassy_time::with_deadline(deadline, channel.send(item))
        .await
        .is_ok()
    {
        return true;
    }
    stalled.store(true, Ordering::Relaxed);
    false
}

#[cfg(feature = "device-link")]
impl<M: RawMutex> Default for DeviceLink<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// The session's device-domain tables, mirrored to the board's device
/// node whenever their generation moves (device-node plan increment 3).
pub struct DevDomainSnapshot {
    /// The session's device-domain generation when this snapshot was
    /// taken. Every mutation moves it, which is what a Node Management
    /// cursor encodes so that a position taken before a change is
    /// detected rather than served wrong.
    pub version: u32,
    pub group_keys: heapless::Vec<[u8; 32], MAX_GROUP_KEYS>,
    pub peers: heapless::Vec<[u8; 32], MAX_DEV_PEERS>,
    /// `PROP_DEV_ADMINS`: the nodes allowed to manage this device over
    /// the mesh. Mirrored here because authorization is checked against
    /// the arriving frame's source key before anything reaches the
    /// session, and the responder holds no session borrow.
    pub admins: heapless::Vec<[u8; 32], MAX_DEV_ADMINS>,
    /// The session's live `PROP_DEV_KEY`.
    ///
    /// The device node compares this against the key its MAC was built
    /// with rather than merely checking that *some* identity exists. The
    /// two can disagree—a newly installed `PROP_DEV_PRIVATE_KEY` takes
    /// effect at the next boot, and `CMD_CLEAR` + `CMD_RST` erases the
    /// stored one—and in every such case the running node is no longer
    /// the identity the session describes and must stop originating
    /// traffic under it.
    pub dev_key: Option<[u8; 32]>,
    /// `PROP_MAC_REPEATER_MODE`: whether, and how eagerly, the device
    /// node should forward overheard routable frames; one of
    /// [`umsh_ulcp::ids::repeater_mode`]. Unless off it is advertised as
    /// the `REP` capability bit—a fact about what the node does, not a
    /// choice about what it calls itself.
    pub repeater_mode: u8,
    /// Whether the device node has a link beyond its radio: a host
    /// attached under `PROP_MAC_BACKHAUL`, or a bridge client that is
    /// enabled and configured. A node that forwards across such a link is
    /// a bridge, and the derived role is built from this snapshot. The
    /// backhaul switch is session state rather than device domain, which
    /// is why this is computed here and not read back from either.
    pub bridged: bool,
    /// `PROP_MAC_REPEATER_REGIONS` as the MAC's forwarding filter needs
    /// it: the 2-octet code derived from each configured region. Empty
    /// imposes no restriction.
    pub repeater_region_codes: heapless::Vec<[u8; 2], MAX_REPEATER_REGIONS>,
    /// The same regions as the identity advertises them: the string form
    /// of each, which is what a reader can make sense of—a hash-derived
    /// code cannot be turned back into a name.
    pub repeater_region_names:
        heapless::Vec<heapless::Vec<u8, REGION_STRING_MAX_LEN>, MAX_REPEATER_REGIONS>,
    /// `PROP_MAC_REPEATER_DEFAULT_REGION`: the code the node inserts
    /// into an untagged flood packet, or `None` to never tag.
    pub repeater_default_region: Option<[u8; 2]>,
    /// `PROP_MAC_REPEATER_MIN_RSSI`: minimum RSSI in dBm to
    /// flood-forward, or `None` for no threshold.
    pub repeater_min_rssi: Option<i16>,
    /// `PROP_MAC_REPEATER_MIN_SNR`: minimum SNR in whole dB to
    /// flood-forward, or `None` for no threshold.
    pub repeater_min_snr: Option<i8>,
    /// `PROP_MESHCORE_FORWARDING_ENABLED`: whether MeshCore traffic is
    /// forwarded too, independently of `repeater_mode`. Always false
    /// on a board without `CAP_MESHCORE_FORWARDER`.
    pub meshcore_forwarding_enabled: bool,
    /// `PROP_MESHCORE_REGION_POLICY`: how MeshCore transport codes gate
    /// flood forwarding.
    pub meshcore_region_policy: u8,
    /// `PROP_MESHCORE_REGIONS`: each MeshCore region name as stored,
    /// without its `#`. Only a forwarder build carries it; the names
    /// would otherwise cost every snapshot a few hundred octets for
    /// nothing.
    #[cfg(feature = "meshcore-forwarder")]
    pub meshcore_region_names: heapless::Vec<
        heapless::Vec<u8, { umsh_ulcp_device::MESHCORE_REGION_NAME_MAX_LEN }>,
        { umsh_ulcp_device::MAX_MESHCORE_REGIONS },
    >,
    /// `PROP_IDENT_ROLE`: the advertised `ROLE` byte, or `None` to
    /// derive it from the forwarding state and [`Self::bridged`].
    pub ident_role: Option<u8>,
    /// `PROP_IDENT_MOBILE`: whether to advertise the `MOB` capability
    /// bit.
    pub ident_mobile: bool,
    /// `PROP_IDENT_LOCATION`: the position the advertised identity
    /// carries, in the variable-precision encoding, or empty for none.
    pub ident_location: heapless::Vec<u8, { umsh_ulcp::gnss::MAX_LOCATION_LEN }>,
    /// `PROP_IDENT_ALTITUDE`: meters above the WGS-84 ellipsoid, or
    /// `None`.
    pub ident_altitude_m: Option<i32>,
    /// `PROP_DEV_DISCOVERABLE`: whether the device identity answers
    /// Identity Requests.
    pub discoverable: bool,
    /// `PROP_ADVERT_INTERVAL`: seconds between unsolicited
    /// advertisements, 0 for none.
    pub advert_interval_s: u32,
    /// `PROP_BEACON_INTERVAL`: seconds between unsolicited beacons, 0 for
    /// none.
    pub beacon_interval_s: u32,
    /// `PROP_STARTUP_BEACON`: whether one beacon goes out at bring-up.
    pub startup_beacon: bool,
    /// `PROP_TZ_RULE`: the zone, for whatever renders a local time.
    pub tz_rule: umsh_hal::tz::Rule,
    /// `PROP_TIME_24H`: whether a shown clock writes hours from 0 to 23.
    pub time_24h: bool,
    /// `PROP_GNSS_ENABLED`: whether the receiver should be powered.
    /// Always false on a board without `CAP_GNSS`.
    ///
    /// Carried here rather than as an effect of its own so that a host
    /// write, a boot restore, and a `CMD_RST` all reach the receiver by
    /// the same path—the mirror is published whenever the device domain
    /// moves, which is exactly the set of moments this can change.
    pub gnss_enabled: bool,
    pub display_motion_wake_enabled: bool,
    /// `PROP_GNSS_IDENT_UPDATE`: whether fixes refresh the advertised
    /// node identity's location.
    pub gnss_ident_update: bool,
    /// `PROP_GNSS_IDENT_PRECISION`: how far the advertised location is
    /// clamped down from the fix.
    pub gnss_ident_precision: u8,
    /// `PROP_GNSS_TIME_TRUST`: whether receiver-derived time may set the
    /// wall clock.
    pub gnss_time_trust: bool,
    /// `PROP_BLE_ENABLED`: whether the device is reachable over
    /// Bluetooth. Always false on a board without `CAP_BLE`.
    ///
    /// Carried here for the same reason the receiver switch is: the
    /// mirror is published whenever the device domain moves, which is
    /// exactly the set of moments this can change, so the transport
    /// hears about a host write, a boot restore, a `CMD_RST` and a menu
    /// entry by one path instead of four.
    pub ble_enabled: bool,
    /// `PROP_REFUSE_STRANGERS`: whether the device identity declines
    /// acknowledgment-requested frames from senders it has not accepted.
    #[cfg(feature = "communicator")]
    pub refuse_strangers: bool,
}

impl DevDomainSnapshot {
    /// Whether the device node forwards other nodes' frames at all.
    pub fn forwards(&self) -> bool {
        self.repeater_mode != umsh_ulcp::ids::repeater_mode::OFF
    }

    /// Whether the device node is a repeater: one its neighbors can count
    /// on, which an adaptive forwarder is not.
    pub fn is_repeater(&self) -> bool {
        self.repeater_mode == umsh_ulcp::ids::repeater_mode::ON
    }
}

/// What the device's Wi-Fi station and IP stack have been configured to
/// do, delivered alongside the device-domain mirror.
///
/// Alongside rather than on it, for the reason Bluetooth reachability is
/// delivered that way: a station is the platform's business and not the
/// node's. Delivered from the mirror rather than as an effect of its own,
/// for the reason the receiver switch is: a host write, a boot restore
/// and a `CMD_RST` all move this, and one path that fires whenever the
/// device domain moves reaches the driver from all three. What the
/// station and the stack then make of it is theirs—nothing here is
/// answered.
pub struct NetworkConfig<'a> {
    /// `PROP_WIFI_ENABLED`: whether the station should be powered.
    /// Always false on a board without `CAP_WIFI`.
    pub wifi_enabled: bool,
    /// `PROP_WIFI_NETWORKS`: the networks the station knows, credentials
    /// included. A platform compares an entry with the one it last had to
    /// tell a new credential, which restarts a join, from new flags,
    /// which do not.
    #[cfg(feature = "wifi")]
    pub known_networks: &'a umsh_ulcp_device::known_networks::KnownNetworks,
    /// What the station has been told: hold a network, stay paused, or
    /// choose. A platform acts on it only when its epoch moves, and drops
    /// any association whenever `leaves` moves.
    #[cfg(feature = "wifi")]
    pub intent: umsh_ulcp_device::StationIntent,
    pub device_name: &'a [u8],
    /// `PROP_IPV4_CONFIG`: how IPv4 is configured.
    pub v4: umsh_ulcp::ip::V4Config,
    /// `PROP_IPV6_CONFIG`: how IPv6 is configured.
    pub v6: umsh_ulcp::ip::V6Config,
    /// `PROP_IP_DNS`: the resolvers the device was told to use, on top of
    /// whatever the network offers. Empty is the usual case.
    pub resolvers: &'a Resolvers,
}

/// A device-initiated property publication, yielded by
/// [`DeviceEnv::publish_event`].
///
/// The driver has exactly one select arm for everything the board pushes
/// unasked, because a hook per property would need one `&mut self` borrow
/// per arm and no two of those can coexist. One arm, one enum, and the
/// board decides internally which of its sources woke it.
pub enum PublishEvent {
    /// An unsolicited `PROP_BATTERY`.
    Battery(umsh_ulcp::battery::BatteryStatus),
    /// An unsolicited `PROP_TIME`; `None` is a clock that has gone back
    /// to not knowing what time it is.
    Time(Option<u32>),
    /// An unsolicited positioning property, named by its key, encoded
    /// from the accompanying snapshot.
    Gnss(u32, umsh_ulcp::gnss::GnssSnapshot),
    /// A fix offered to the advertised identity, in the
    /// variable-precision encoding. Not a publication at all—it is an
    /// input the session may act on—but it arrives on the same arm
    /// because it comes from the same receiver.
    IdentityFix(
        heapless::Vec<u8, { umsh_ulcp::gnss::MAX_LOCATION_LEN }>,
        Option<i32>,
    ),
    /// How many bonds the Bluetooth transport now holds. Pairing and
    /// forgetting both happen below the session, so this is the only way
    /// `PROP_BLE_BOND_COUNT` learns it moved.
    BleBondCount(u8),
    /// How far the Bluetooth transport has got with whoever is on the
    /// other end of it. Connecting and walking away both happen below the
    /// session, so this is the only way `PROP_BLE_LINK` learns it moved.
    BleLink(umsh_ulcp::ble::BleLinkState),
    /// Whether a pairing window is open. The window closes on its own—
    /// a new bond, a timeout—and opens from the device's own menu and
    /// boot gesture too, so `PROP_BLE_PAIRING` moves without the host
    /// asking more often than because it asked.
    BlePairing(bool),
    /// Whether the receiver is scanning. A scan ends on its own, and the
    /// device starts one of its own accord often enough—at bring-up,
    /// after losing a link—that both edges arrive here.
    WifiScanning(bool),
    /// One access point the receiver heard, encoded as a
    /// `PROP_WIFI_SCAN_RESULTS` item.
    ///
    /// Carried as encoded bytes rather than as a
    /// [`ScanResult`](umsh_ulcp::wifi::ScanResult) because that borrows
    /// its SSID, and an event crossing a channel owns what it carries.
    WifiScanResult(heapless::Vec<u8, { umsh_ulcp::wifi::SCAN_RESULT_MAX_LEN }>),
    /// How far the station has got with the network it is joining, under
    /// the [`StationIntent::epoch`](umsh_ulcp_device::StationIntent::epoch)
    /// it acted on. Associating, losing an access point and being
    /// rejected all happen below the session.
    WifiLink(umsh_ulcp::wifi::Link, u32),
    /// Which network the station is on or joining, as it chose or was
    /// told, under the epoch it acted on; `hold_ended` says a held
    /// network was joined and is no longer heard.
    #[cfg(feature = "wifi")]
    WifiNetwork {
        ssid: umsh_ulcp_device::NetworkName,
        hold_ended: bool,
        epoch: u32,
    },
    /// The signal of the current association, or `None` with nothing to
    /// measure. Stored rather than announced—`PROP_WIFI_RSSI` is read,
    /// never pushed—so this only refreshes what a read would answer.
    WifiRssi(Option<i8>),
    /// The station's own MAC address, once the platform knows it.
    WifiMac([u8; umsh_ulcp::wifi::MAC_LEN]),
    /// How far one family has got, named by `PROP_IPV4_STATE` or
    /// `PROP_IPV6_STATE`. An address arrives when the network hands one
    /// over, which is exactly the transition a host waits on.
    IpState(u32, umsh_ulcp::ip::FamilyState),
    #[cfg(feature = "bridge-client")]
    BridgeLink(umsh_ulcp::bridge::Link),
    /// What the LAN bearer made of its configuration: running, switched
    /// off, or waiting for a network to join its group on.
    LanBearerState(umsh_ulcp::lan::State),
    /// A table the platform owns changed, named by its property. The
    /// driver reads it through [`DeviceEnv::read_network_table`], as it
    /// answers a host's read: the table would make every event as large
    /// as it is.
    #[cfg(feature = "wifi")]
    NetworkTableChanged(u32),
}

/// The LAN bearer's configuration and the facts its DNS-SD record
/// publishes (`lan-bearer.md` § Discovery).
#[derive(Clone, Copy, Debug)]
pub struct LanBearerSettings<'a> {
    pub config: umsh_ulcp_device::lan_bearer::LanBearerConfig,
    /// The DNS-SD instance name.
    pub name: &'a str,
    pub node_key: Option<[u8; 32]>,
    /// The LoRa settings in use, or `None` while the PHY is off.
    pub lora: Option<umsh_ulcp_device::session::RadioSettings>,
    pub repeater: bool,
    pub meshcore: bool,
}

/// Board couplings of the session driver. Everything the loop needs from
/// the platform, expressed as one trait so the driver itself stays free
/// of HAL types and `cfg` board forks. Hooks a board doesn't have keep
/// their no-op defaults (e.g. only the T-1000E implements the attention
/// indicator and transmit-load hooks today).
// Single-executor embedded consumers; `Send` futures are irrelevant here,
// same as the embassy ecosystem's own async traits.
#[allow(async_fn_in_trait)]
pub trait DeviceEnv {
    /// Durably persist the encoded protocol snapshot (CMD_SAVE / host wipe).
    ///
    /// `bytes` is at most [`SNAPSHOT_MAX`] long. The session sizes its
    /// snapshots and each journal store sizes its records independently,
    /// and only the board knows which store it binds, so the board is
    /// where the fit is asserted at compile time.
    async fn persist_snapshot(&mut self, bytes: &[u8]) -> Result<(), ()>;
    /// Tombstone the snapshot journal (CMD_CLEAR).
    async fn clear_snapshot(&mut self) -> Result<(), ()>;
    /// Copy the newest committed snapshot generation strictly older than
    /// the one last handed to the driver into `out`, returning its
    /// length.
    ///
    /// Called only after a payload is rejected, so the cost is paid on a
    /// boot that is already going wrong. Implementations re-scan the
    /// journal rather than retaining a runner-up, keeping the mount
    /// path's "never buffers a second copy" discipline. The default
    /// refuses, which makes rejection terminal for boards whose journal
    /// cannot walk back.
    async fn older_snapshot(&mut self, out: &mut [u8]) -> Option<usize> {
        let _ = out;
        None
    }
    /// A stored snapshot was rejected at boot. Boards with an indicator
    /// surface it locally: the host-visible report reaches nobody on an
    /// unattended repeater, which is exactly the deployment this
    /// matters for.
    fn report_snapshot_rejected(&mut self, fell_back: bool) {
        let _ = fell_back;
    }
    /// Durably persist the encoded device identity.
    async fn persist_identity(&mut self, bytes: &[u8]) -> Result<(), ()>;
    /// Tombstone the identity journal (CMD_CLEAR).
    async fn clear_identity(&mut self) -> Result<(), ()>;
    /// Drop persisted frame-counter boundaries after a successful
    /// identity clear. Boards without a device node keep the default.
    async fn clear_counters(&mut self) {}
    /// Durably keep the device lists, as [`Session::lists_to_keep`] lays
    /// them out, in the board's own store; `None` erases them
    /// (CMD_CLEAR). Asked only of a board whose session holds them
    /// ([`Session::hold_lists`]).
    async fn persist_lists(&mut self, record: Option<&[u8]>) -> Result<(), ()> {
        let _ = record;
        Err(())
    }
    /// Copy the limits record the board keeps into `out`, returning its
    /// length; `None` with none. Read once at boot, before any frame is
    /// served. A board without the `limits` feature is never asked.
    async fn load_limits(&mut self, out: &mut [u8]) -> Option<usize> {
        let _ = out;
        None
    }
    /// Durably keep the limits record, as `Session::limits_to_keep` lays
    /// it out, in the board's own store, apart from the snapshot; `None`
    /// erases it (`CMD_FACTORY_RESET` only). Asked as soon as the record
    /// changes, wrong PINs included.
    async fn persist_limits(&mut self, record: Option<&[u8]>) -> Result<(), ()> {
        let _ = record;
        Err(())
    }
    /// Fill `secret` from the platform's cryptographic RNG. Fails closed:
    /// an error refuses identity generation rather than degrading.
    #[allow(
        clippy::result_unit_err,
        reason = "public trait every board implements; the failure carries nothing"
    )]
    fn fill_secret(&mut self, secret: &mut [u8; 32]) -> Result<(), ()>;
    /// One fresh battery measurement (`Effect::SampleBattery`). Only
    /// emitted when the board's `SessionConfig::battery` advertises
    /// fields, so the default refuses.
    async fn sample_battery(&mut self) -> Result<umsh_ulcp::battery::BatteryStatus, ()> {
        Err(())
    }
    /// One acquisition for the requested optional battery properties.
    async fn sample_battery_group(
        &mut self,
        fields: umsh_ulcp::battery_diagnostics::Fields,
    ) -> umsh_ulcp::battery_diagnostics::Sample {
        let mut sample = umsh_ulcp::battery_diagnostics::Sample::default();
        if fields.contains(umsh_ulcp::ids::prop::BATTERY) {
            sample.snapshot = self.sample_battery().await;
        }
        sample
    }
    /// One fresh ambient light measurement in millilux
    /// (`Effect::SampleIlluminance`). Only emitted on a board whose
    /// `SessionConfig::illuminance` is set, so the default reports nothing.
    ///
    /// `None` is a legitimate answer—the sensor exists but could not be
    /// read—and reaches the host as the empty value rather than an error.
    async fn sample_illuminance(&mut self) -> Option<u32> {
        None
    }
    /// Sample every sensor present at acquisition start, preserving failed slots
    /// as 0xffff. Return the captured count; appended sensors wait for the next get.
    /// Inventory indices/names survive session resets and never change in place.
    async fn sample_temperatures(&mut self, _out: &mut [u16]) -> Result<usize, Status> {
        Err(Status::UNIMPLEMENTED)
    }
    /// Encode the current names without sampling or discovery. Reject insufficient
    /// capacity with NOMEM; never truncate. Names use the shared temperature codec.
    async fn read_temperature_names(&mut self, _out: &mut [u8]) -> Result<usize, Status> {
        Err(Status::UNIMPLEMENTED)
    }
    /// Wait for a battery measurement the board considers worth
    /// announcing, for publication as an unsolicited `PROP_BATTERY`
    /// (`Session::publish_battery`).
    ///
    /// The board owns the whole policy: the sampling cadence, the
    /// charge-state edges, and which changes matter. It is the only layer
    /// that sees every sample, so filtering there keeps the session free
    /// of cached readings and keeps this hook's contract simple—every
    /// value it yields is published.
    ///
    /// Cancellation-safe: the driver drops and re-creates this future on
    /// every other loop iteration, so an implementation must not lose an
    /// update it was cancelled on (an `embassy_sync::watch::Watch`
    /// receiver behaves correctly here; a bare `Signal` does not).
    ///
    /// The default never completes, so boards without battery push add
    /// nothing to the select.
    async fn battery_event(&mut self) -> umsh_ulcp::battery::BatteryStatus {
        core::future::pending().await
    }
    /// Wait for anything the board wants to publish unasked, across every
    /// property it pushes.
    ///
    /// This is the driver's single select arm for device-initiated
    /// publication. The default delegates to
    /// [`battery_event`](Self::battery_event), so a board that pushes only
    /// battery measurements implements that and nothing else. A board that
    /// also pushes time or position overrides this instead and selects
    /// over its own sources—which it can do without fighting the
    /// borrow checker, since those are its own fields rather than three
    /// `&mut self` calls.
    ///
    /// Cancellation-safe on the same terms as
    /// [`battery_event`](Self::battery_event).
    async fn publish_event(&mut self) -> PublishEvent {
        PublishEvent::Battery(self.battery_event().await)
    }
    /// Read the platform wall clock (`Effect::ReadTime`): Unix seconds,
    /// or `None` when the device does not know what time it is.
    ///
    /// Not knowing is the honest answer for a board that has never had a
    /// fix and was never told, and it is what stops a display from
    /// showing a clock. The default is exactly that, so a board without
    /// `CAP_TIME` never has to implement it.
    async fn read_time(&mut self) -> Option<u32> {
        None
    }
    /// Apply a `PROP_TIME` write (`Effect::ApplyTime`): set the wall
    /// clock, or return it to not knowing.
    ///
    /// A manual set outranks every receiver-derived one, so this applies
    /// regardless of `PROP_GNSS_TIME_TRUST`.
    async fn apply_time(&mut self, epoch: Option<u32>) {
        let _ = epoch;
    }
    /// Sample the receiver's current view of position and constellation
    /// (`Effect::SampleGnss`). Only emitted on a board whose
    /// `SessionConfig::gnss` advertises the capability, so the default
    /// refuses.
    async fn sample_gnss(&mut self) -> Result<umsh_ulcp::gnss::GnssSnapshot, ()> {
        Err(())
    }
    /// Build and sign the device identity's node-identity blob in `form`
    /// into `out` (`Effect::SignIdentity`), returning its length.
    ///
    /// The board owns both halves the session does not: the signing key,
    /// and the advertised profile the Identity Request responder uses.
    /// Boards without a device node keep the default, which refuses.
    async fn sign_identity(&mut self, out: &mut [u8], form: IdentityForm) -> Option<usize> {
        let _ = (out, form);
        None
    }
    /// Apply a `PROP_BLE_PAIRING_PIN` write against the bond journal and
    /// the live BLE stack; `true` when it took effect.
    async fn apply_pairing_pin(&mut self, pin: Option<u32>) -> bool;
    /// A `PROP_BLE_BOND_COUNT` write of zero: delete every stored bond,
    /// the pairing PIN, and the pairing lockout, then open a pairing
    /// window and replace the local IRK. `true` once revocation is durable.
    /// When `reply_over_ble` is true, retain the current encrypted link only
    /// to transmit the response marked `OutFrame::finish_ble_wipe`.
    ///
    /// Unlike the factory reset below, this runs with the board still up,
    /// so the live BLE stack has to be emptied alongside the journal—a
    /// bond forgotten on flash but still held in RAM would keep working
    /// until the next boot. Boards that do not manage their own bonds
    /// never see this and keep the default, which refuses.
    async fn clear_ble_bonds(&mut self, _reply_over_ble: bool) -> bool {
        false
    }
    /// A `PROP_BLE_PAIRING` write: open (or renew) the pairing window, or
    /// close it. `false` when the requested state cannot be entered—
    /// only ever an open the board must refuse, because it is locked out
    /// after repeated pairing failures or its Bluetooth is off; a close
    /// always succeeds.
    async fn set_ble_pairing(&mut self, open: bool) -> bool {
        let _ = open;
        false
    }
    /// The Wi-Fi station and the IP stack are now configured this way.
    ///
    /// Arrives with the device-domain mirror, so an implementation must be
    /// idempotent and must expect it again whenever anything else in the
    /// domain moves. Synchronous like the other mirror hooks: a driver
    /// that has real work to do here signals its own task rather than
    /// doing it on the session's. Boards without Wi-Fi or a stack never
    /// see anything but the default.
    fn apply_network_config(&mut self, config: NetworkConfig<'_>) {
        let _ = config;
    }

    /// Outcome of a saved-network selection made with the device's controls.
    #[cfg(feature = "wifi")]
    fn wifi_selection_result(&mut self, _result: Result<(), Status>) {}
    /// Apply bridge settings and the live device identity without blocking ULCP.
    #[cfg(feature = "bridge-client")]
    fn apply_bridge_config(
        &mut self,
        config: &umsh_ulcp_device::bridge::BridgeConfig,
        identity: Option<[u8; 32]>,
    ) {
        let _ = (config, identity);
    }
    /// Apply the LAN bearer's configuration, together with what its
    /// DNS-SD advertisement describes. Called with every device-domain
    /// change, so idempotent like the other mirror hooks. Boards without a
    /// bearer keep the default.
    fn apply_lan_bearer(&mut self, settings: LanBearerSettings<'_>) {
        let _ = settings;
    }
    /// A `PROP_WIFI_SCANNING` write: start looking for access points, or
    /// abandon a scan in progress.
    ///
    /// Answers with what the receiver is actually doing, which is what
    /// reaches the host. `Err` is a receiver that cannot look right now:
    /// `STATUS_INVALID_STATE` for one that is powered down,
    /// `STATUS_BUSY` for one already scanning.
    ///
    /// A scan's results do not come back through this. They arrive on
    /// [`publish_event`](Self::publish_event) as
    /// [`PublishEvent::WifiScanResult`], one per access point, which is
    /// what makes a scan watchable rather than a wait.
    async fn set_wifi_scanning(&mut self, scanning: bool) -> Result<bool, Status> {
        let _ = scanning;
        Err(Status::UNIMPLEMENTED)
    }
    /// Read one of the tables the platform owns rather than the session:
    /// `PROP_WIFI_NETWORKS`, `PROP_WIFI_SCAN_RESULTS`,
    /// `PROP_IPV4_ADDRESS`, `PROP_IPV6_ADDRESSES` or `PROP_IP_RESOLVERS`,
    /// named by `key`.
    ///
    /// Writes the encoded item list into `out` and returns its length.
    /// `out` holds [`NETWORK_TABLE_MAX`] octets, which is the bound the
    /// spec requires a device to keep its retained scan inside. Network
    /// entries go in their reported form: no answer ever carries a
    /// credential.
    async fn read_network_table(&mut self, key: u32, out: &mut [u8]) -> Result<usize, Status> {
        let _ = (key, out);
        Err(Status::UNIMPLEMENTED)
    }
    /// `CMD_I2C_TRANSFER`: perform `request` on the bus it names, writing
    /// the concatenated read data into `out` and returning its length.
    /// `out` holds at least [`I2C_DATA_MAX`] octets, which bounds every
    /// request the session lets through.
    ///
    /// The session has validated the structure, the bus, the per-bus
    /// limits, and that the result fits the reply. What is the board's:
    /// acquiring the bus within a bound of its own (`STATUS_BUSY` when
    /// it cannot), a deadline on the transaction (`STATUS_BUS_ERROR`
    /// when it passes), refusing a peripheral one of its own procedures
    /// holds (`STATUS_BUSY`), and how the peripheral answered
    /// (`STATUS_NO_DEVICE`, `STATUS_NACK`, `STATUS_BUS_ERROR`). With the
    /// `i2c` feature, [`crate::i2c::transfer_with`] does the bus part
    /// over any `embedded-hal-async` bus. Only reached on a board whose
    /// `SessionConfig::i2c_buses` is non-empty.
    async fn i2c_transfer(
        &mut self,
        request: TransferRequest<'_>,
        out: &mut [u8],
    ) -> Result<usize, Status> {
        let _ = (request, out);
        Err(Status::UNIMPLEMENTED)
    }
    /// `CMD_I2C_SCAN`: probe every address in `request`'s range on the
    /// bus it names, writing the ones that acknowledged into `out` in
    /// ascending order and returning how many. The same bounds and
    /// statuses as [`i2c_transfer`](Self::i2c_transfer); a board that
    /// holds a peripheral in the range answers `STATUS_BUSY` rather than
    /// skipping it. [`crate::i2c::scan_with`] does the bus part.
    async fn i2c_scan(&mut self, request: ScanRequest, out: &mut [u8]) -> Result<usize, Status> {
        let _ = (request, out);
        Err(Status::UNIMPLEMENTED)
    }
    /// `CMD_FACTORY_RESET`: erase EVERY piece of persistent state the
    /// platform owns—saved snapshot, device identity, frame-counter
    /// boundaries, BLE bonds, pairing PIN, and any other journal—then
    /// reboot. Never returns: the reset discards in-RAM state and the
    /// board comes back factory-fresh. Unlike
    /// [`clear_ble_bonds`](Self::clear_ble_bonds) it need not empty the
    /// live BLE stack, because the reboot reloads bonds from the
    /// now-erased journal.
    async fn factory_reset(&mut self) -> !;
    /// `CMD_REBOOT`: restart the hardware, keeping every persisted
    /// journal intact. Never returns. Only reached on a board whose
    /// `SessionConfig::reboot` advertises the capability, so there is no
    /// default—a board that sets the flag owes an implementation.
    ///
    /// A board with a mesh node owes it two courtesies before the reset
    /// (`device_node::quiesce_for_reboot` provides both): airing the MAC
    /// acknowledgment of the frame that carried the command—a
    /// reset-class command is answered by that acknowledgment and
    /// nothing else—and forcing the frame-counter boundaries to
    /// durable storage. Skipping the flush re-opens the replay window
    /// the command was admitted through, and the administrator's
    /// retries of that same command are then accepted again after boot:
    /// one reboot per retry.
    async fn reboot(&mut self) -> !;
    /// Resolve and validate the bootloader mode, and durably preserve replay
    /// boundaries. No bootloader marker is written until the response is sent.
    async fn prepare_dfu(
        &mut self,
        _mode: umsh_ulcp::DfuMode,
    ) -> Result<umsh_ulcp::DfuMode, Status> {
        Err(Status::UNIMPLEMENTED)
    }
    /// Only called after successful preparation and response transmission.
    fn enter_dfu(&mut self, _mode: umsh_ulcp::DfuMode) -> ! {
        unreachable!("DFU preparation succeeded without a platform handoff")
    }
    /// Publish the transport-arbitration advertising policy (a wired
    /// attach suppresses BLE advertising). Diagnostic builds may
    /// deliberately ignore `allowed`.
    fn set_advertising_allowed(&mut self, allowed: bool);
    /// Publish the session's device name to the board's consumers
    /// (advertising data, device node, UI).
    async fn publish_device_name(&mut self, name: &str);
    /// Boot restoration (including fallback/default selection) and publication
    /// of the authoritative name and settings have completed. Transports may
    /// now become discoverable. Called once, never for a runtime reset/write.
    fn boot_settings_ready(&mut self) {}
    /// Deliver a device-domain mirror to the board's device node.
    fn publish_dev_domain(&mut self, snapshot: DevDomainSnapshot);
    /// Start or stop the board's locate indication (`PROP_ALERT`).
    ///
    /// Carries the authoritative state and is called for every
    /// transition—host write, local cancellation, and deadline—so an
    /// implementation can treat it as idempotent and needs no notion of
    /// *why* the alert ended. `AlertState::Locate` must override a local
    /// silence setting without clearing it (spec §PROP_ALERT); boards
    /// without `CAP_ALERT` never see this and keep the default.
    fn set_alert(&mut self, state: umsh_ulcp::alert::AlertState) {
        let _ = state;
    }
    /// The receiver switch was flipped at the device, and is now
    /// `enabled`.
    ///
    /// Only for the local gesture: a host write already knows what it
    /// asked for, and a board that indicated one would announce the
    /// phone's own settings screen back at it. Carries the resulting
    /// state rather than the fact of a press, because "on" and "off"
    /// are what the operator needs told apart.
    fn gnss_switched(&mut self, enabled: bool) {
        let _ = enabled;
    }
    /// Make the Bluetooth transport reachable, or stop it being so.
    ///
    /// Called from the device-domain mirror rather than from any one
    /// gesture, so it arrives for a host write, a boot restore, a
    /// `CMD_RST` and a menu entry alike—and arrives again whenever
    /// anything else in the domain moves. Implementations must therefore
    /// be idempotent, and boards without `CAP_BLE` never see anything
    /// but the default.
    ///
    /// Disabled means unreachable, not powered down: dropping the
    /// attached host and stopping advertising is what a user turns this
    /// off for, and a stack that cannot be torn down at runtime is no
    /// reason to refuse them that.
    fn set_ble_enabled(&mut self, enabled: bool) {
        let _ = enabled;
    }
    /// A covered frame was queued for an attached-or-future host
    /// (T-1000E: the attention LED, and, when the notice calls for a
    /// cue, a chirp its class chooses).
    fn frame_queued(&mut self, notice: QueuedNotice) {
        let _ = notice;
    }
    /// The host-facing queue drained to empty (T-1000E: clear the
    /// attention LED).
    fn queue_emptied(&mut self) {}
    /// A tethered host identity was configured, or stopped being
    /// ([`Session::hosted`]): boards with a screen mark the device as a
    /// companion radio. Called once at boot and on every change.
    fn hosted_changed(&mut self, hosted: bool) {
        let _ = hosted;
    }
    /// A transmit is about to start; boards with a battery-level
    /// estimator mark the load spike.
    fn note_transmit_load(&mut self) {}
    /// Diagnostic trace line (routed to the board's debug channel; the
    /// default discards).
    fn trace(&mut self, args: core::fmt::Arguments<'_>) {
        let _ = args;
    }
}

/// The driver's `'static` wiring: the channels and control blocks the
/// loop shares with the board's transport and radio tasks.
pub struct DeviceRuntime<M: RawMutex + 'static, const RX: usize, const TX: usize> {
    /// Inbound frames and connection edges from every transport task.
    pub input: &'static InputChannel<M>,
    /// The session's radio endpoint—its private virtual `Channels`
    /// bundle served by the board's radio mux (never the real radio
    /// bundle directly).
    pub radio: &'static Channels<M, RX, TX>,
    /// Runtime radio settings / RSSI sampling into the radio runner.
    pub ctl: &'static DeviceControl<M>,
    /// Outbound frame queues drained by the transport output tasks.
    pub out: &'static TransportChannels<M>,
    /// Published session epoch, checked by each transport at framing
    /// edges (`transport_policy::generation_checked`).
    pub session_gen: &'static AtomicU32,
    /// The return path to the device's own settings interface, on a board
    /// that has one. With it, the session publishes whether or not a host
    /// is attached, and every publication reaches the interface too.
    ///
    /// Only a build with the `device-link` feature can make a
    /// [`DeviceLink`]; everywhere else this is `None`, and the paths that
    /// would serve it are left out.
    pub device: Option<&'static DeviceLink<M>>,
    /// How the board's power-off has the saved snapshot written first.
    pub snapshot: &'static SnapshotControl<M>,
}

impl<M: RawMutex + 'static, const RX: usize, const TX: usize> DeviceRuntime<M, RX, TX> {
    /// [`DeviceRuntime::device`], as this build serves it.
    fn device(&self) -> Option<&'static DeviceLink<M>> {
        linked(self.device)
    }
}

/// `device`, in a build with the `device-link` feature; `None` elsewhere.
///
/// A constant `None` is what lets the compiler leave out every path that
/// serves the link, where a field read at run time would keep them all.
fn linked<M: RawMutex>(device: Option<&DeviceLink<M>>) -> Option<&DeviceLink<M>> {
    if cfg!(feature = "device-link") {
        device
    } else {
        None
    }
}

/// Collects frames emitted synchronously by the session, then flushes
/// them to the active transport's output queue asynchronously. The
/// session emits at most one frame per call; two slots give headroom.
struct Emitter {
    finish_ble_wipe: bool,
    completion: Option<crate::reply_completion::ReplyCompletion>,
    /// What is staged is live receptions, which never wait for a host
    /// that is not reading.
    live: bool,
    /// Where frames dropped for a host that is not reading are counted.
    stats: Option<&'static StatsLedger>,
    /// The request being served changes properties, so its answers are
    /// told to the listeners that did not ask.
    mirror: bool,
    bufs: [[u8; FRAME_OUT_MAX]; 2],
    lens: [usize; 2],
    count: usize,
}

impl Emitter {
    const fn new() -> Self {
        Self {
            finish_ble_wipe: false,
            completion: None,
            live: false,
            stats: None,
            mirror: false,
            bufs: [[0; FRAME_OUT_MAX]; 2],
            lens: [0; 2],
            count: 0,
        }
    }

    /// Copy one raw ULCP frame into the next slot.
    ///
    /// The session is expected to emit at most `bufs.len()` frames per call
    /// and every frame is expected to fit `FRAME_OUT_MAX`. Both invariants are
    /// asserted in debug builds so a future session change that violates
    /// them is caught rather than silently dropping a response.
    fn push(&mut self, frame: &[u8]) {
        if self.count >= self.bufs.len() {
            debug_assert!(
                false,
                "Emitter overflow: session emitted more frames per call than staging slots"
            );
            return;
        }
        if frame.len() <= FRAME_OUT_MAX {
            self.bufs[self.count][..frame.len()].copy_from_slice(frame);
            self.lens[self.count] = frame.len();
            self.count += 1;
        } else {
            debug_assert!(false, "Emitter: ULCP frame exceeds FRAME_OUT_MAX");
        }
    }

    /// Hand all staged frames to whoever is being answered. False when
    /// any of them was dropped because the host is not reading.
    async fn flush<M: RawMutex>(&mut self, sink: &mut ReplySink<'_, M>) -> bool {
        let mut handed = true;
        let plain = HostFrame {
            stats: self.stats,
            ..HostFrame::default()
        };
        for index in 0..self.count {
            let frame = &self.bufs[index][..self.lens[index]];
            let to_host = HostFrame {
                completion: self.completion,
                finish_ble_wipe: self.finish_ble_wipe && index + 1 == self.count,
                live: self.live,
                stats: self.stats,
            };
            match sink {
                ReplySink::Transport {
                    destination,
                    out,
                    device,
                } => {
                    // Through `linked` again: the sink is read here at run
                    // time, out of reach of the constant `rt.device()` fold.
                    if let Some(link) = linked(*device) {
                        if is_publication(frame) {
                            publish!(link, frame);
                        } else if self.mirror {
                            let mut mirrors = Mirrors::new(frame);
                            while let Some(mirror) = mirrors.next() {
                                publish!(link, mirror);
                            }
                        }
                    }
                    handed &= to_host.send(*destination, out, frame).await;
                }
                ReplySink::Admin {
                    reply,
                    destination,
                    out,
                    device,
                } => {
                    // An exchange is one request and one response. A
                    // second frame would mean the session emitted
                    // something unsolicited, which this binding does not
                    // carry, so keep the first and account for the rest.
                    if reply.is_empty() {
                        let _ = reply.extend_from_slice(frame);
                        if self.mirror {
                            let mut mirrors = Mirrors::new(frame);
                            while let Some(mirror) = mirrors.next() {
                                if let Some(link) = linked(*device) {
                                    publish!(link, mirror);
                                }
                                plain.send(*destination, out, mirror).await;
                            }
                        }
                    } else {
                        debug_assert!(false, "admin exchange emitted more than one frame");
                    }
                }
                #[cfg(feature = "device-link")]
                ReplySink::Device {
                    link,
                    destination,
                    out,
                } => {
                    if is_publication(frame) {
                        // Everyone listening hears a publication, the host
                        // included, whoever's request it came out of.
                        publish!(link, frame);
                        plain.send(*destination, out, frame).await;
                    } else {
                        if self.mirror {
                            let mut mirrors = Mirrors::new(frame);
                            while let Some(mirror) = mirrors.next() {
                                plain.send(*destination, out, mirror).await;
                            }
                        }
                        // Queued is delivered: the interface is in process.
                        link.answer(frame).await;
                        if let Some(completion) = self.completion {
                            completion.complete(true);
                        }
                    }
                }
            }
        }
        self.count = 0;
        self.finish_ble_wipe = false;
        self.completion = None;
        self.live = false;
        handed
    }
}

/// Whether `frame` is one everyone listening to the device receives,
/// rather than an answer for whoever asked.
fn is_publication(frame: &[u8]) -> bool {
    umsh_ulcp::Frame::parse(frame).is_ok_and(|parsed| parsed.is_publication())
}

/// How one frame goes out to the attached host.
#[derive(Clone, Copy, Default)]
struct HostFrame {
    completion: Option<crate::reply_completion::ReplyCompletion>,
    /// The final frame of a bond wipe, if it goes out over BLE.
    finish_ble_wipe: bool,
    /// A live reception: it goes now or not at all.
    live: bool,
    stats: Option<&'static StatsLedger>,
}

impl HostFrame {
    /// Queue `frame` for the host attached at `destination`. False when it
    /// was dropped because that host is not reading; a frame with nobody
    /// to go to is not one of those.
    async fn send<M: RawMutex>(
        self,
        destination: Option<(Transport, u32)>,
        out: &TransportChannels<M>,
        frame: &[u8],
    ) -> bool {
        // Nobody attached: the frame has nowhere to go.
        let Some((transport, generation)) = destination else {
            if let Some(completion) = self.completion {
                completion.complete(false);
            }
            return true;
        };
        let mut copy: FrameBuf = heapless::Vec::new();
        if copy.extend_from_slice(frame).is_err() {
            // FRAME_OUT_MAX == FrameBuf capacity, so this cannot happen;
            // assert in debug rather than silently drop.
            debug_assert!(false, "Emitter frame copy exceeded FrameBuf capacity");
            return true;
        }
        let channel = out.for_transport(transport);
        let stalled = out.stalled(transport);
        let queued = OutFrame {
            completion: self.completion,
            finish_ble_wipe: self.finish_ble_wipe && transport == Transport::Ble,
            generation,
            frame: copy,
        };
        if self.live {
            // A live reception goes now or not at all.
            if channel.try_send(queued).is_ok() {
                // Taking a frame is what ends a stall.
                stalled.store(false, Ordering::Relaxed);
                return true;
            }
            self.dropped(Counter::HostRxDropped);
            return false;
        }
        // A reply with a completion already carries its own deadline.
        let deadline = self.completion.map(|completion| completion.deadline());
        if send_unless_stalled(channel, stalled, queued, deadline).await {
            return true;
        }
        self.dropped(Counter::HostOutDropped);
        out.owed_lost[TransportChannels::<M>::index(transport)].store(true, Ordering::Release);
        false
    }

    fn dropped(&self, counter: Counter) {
        if let Some(completion) = self.completion {
            completion.complete(false);
        }
        if let Some(stats) = self.stats {
            stats.bump(counter);
        }
    }
}

/// Where the frames a session emits while serving one command are
/// delivered.
///
/// The command paths do not know which they are feeding—that is the
/// point. A deferred property read makes the same `respond_*` call
/// whether the value is going to an attached host over USB or back to an
/// administrator across the mesh.
enum ReplySink<'a, M: RawMutex> {
    /// The attached host's output queue, or nowhere when none is
    /// attached. What the device publishes reaches its own interface
    /// too, on a board that has one.
    Transport {
        destination: Option<(Transport, u32)>,
        out: &'a TransportChannels<M>,
        device: Option<&'a DeviceLink<M>>,
    },
    /// The response frame of a Node Management exchange, staged for the
    /// responder that will envelope and transmit it. Empty when the
    /// command produced no response, which is what a reset does. What
    /// the administrator changed reaches the attached host and the
    /// device's own interface as publications.
    Admin {
        reply: &'a mut AdminFrame,
        destination: Option<(Transport, u32)>,
        out: &'a TransportChannels<M>,
        device: Option<&'a DeviceLink<M>>,
    },
    /// The device's own interface. Answers go back to it alone, and what
    /// the device publishes while serving it reaches the attached host
    /// too.
    #[cfg(feature = "device-link")]
    Device {
        link: &'a DeviceLink<M>,
        destination: Option<(Transport, u32)>,
        out: &'a TransportChannels<M>,
    },
}

impl<M: RawMutex + 'static> ReplySink<'static, M> {
    /// Frames for the attached host: everything the session emits outside
    /// an exchange. A host whose session has ended is sent nothing until
    /// it starts a new one, and neither is the device's own interface.
    fn host<A, S, const TXQ: usize, const RX: usize, const TX: usize>(
        arbitration: &SessionArbitration,
        rt: &DeviceRuntime<M, RX, TX>,
        session: &Session<A, S, TXQ>,
    ) -> Self
    where
        A: AesProvider,
        S: Sha256Provider,
    {
        Self::Transport {
            destination: host_listening(arbitration, session),
            out: rt.out,
            device: device_listening(session, rt),
        }
    }
}

/// Where the attached host hears publications, unless its session has
/// ended: it then hears nothing but the notice of that until it starts a
/// new one.
fn host_listening<A, S, const TXQ: usize>(
    arbitration: &SessionArbitration,
    session: &Session<A, S, TXQ>,
) -> Option<(Transport, u32)>
where
    A: AesProvider,
    S: Sha256Provider,
{
    arbitration
        .destination()
        .filter(|_| session.host_session_live())
}

/// The device's own interface, unless its session has ended, as for
/// [`host_listening`].
fn device_listening<A, S, const TXQ: usize, M, const RX: usize, const TX: usize>(
    session: &Session<A, S, TXQ>,
    rt: &DeviceRuntime<M, RX, TX>,
) -> Option<&'static DeviceLink<M>>
where
    A: AesProvider,
    S: Sha256Provider,
    M: RawMutex,
{
    rt.device().filter(|_| session.device_session_live())
}

/// End the attached host's session the way its transport allows (spec
/// §Sessions): in-band on the wired transport, a serial link; by closing
/// the connection over BLE.
fn end_host_session<A: AesProvider, S: Sha256Provider, const TXQ: usize, M: RawMutex>(
    session: &mut Session<A, S, TXQ>,
    out: &TransportChannels<M>,
    transport: Transport,
    reason: SessionEndReason,
) {
    match transport {
        Transport::Usb => session.end_session(reason),
        Transport::Ble => out.request_close(transport),
    }
}

/// Execute a radio side effect requested by the session.
async fn apply_effect<A, S, const TXQ: usize, M, const RX: usize, const TX: usize, E>(
    session: &Session<A, S, TXQ>,
    effect: Option<Effect>,
    rt: &DeviceRuntime<M, RX, TX>,
    env: &mut E,
) where
    A: AesProvider,
    S: Sha256Provider,
    M: RawMutex,
    E: DeviceEnv,
{
    match effect {
        Some(Effect::ApplyRadio(settings)) => {
            env.publish_device_name(session.device_name()).await;
            // The session validates values against the same discrete
            // sets these converters accept, so None here is
            // unreachable; bail out defensively rather than panic.
            let (Some(sf), Some(bw), Some(cr)) = (
                spreading_factor_from_u8(settings.sf),
                bandwidth_from_hz(settings.bw_hz),
                coding_rate_from_denom(settings.cr_denom),
            ) else {
                return;
            };
            rt.ctl.apply(DeviceSettings {
                enabled: settings.enabled,
                freq_hz: settings.freq_khz.saturating_mul(1_000),
                sf,
                bw,
                cr,
                power_dbm: i32::from(settings.tx_power_dbm),
            });
            // Published for anything that wants to show what the radio is
            // actually set to—a board's stats page, in particular—
            // without having to hold the session to ask. The statics live
            // with the device node, which not every driver consumer
            // builds.
            #[cfg(feature = "device-node")]
            {
                crate::device_node::set_tx_power_dbm(settings.tx_power_dbm);
                crate::device_node::set_radio_enabled(settings.enabled);
            }
        }
        Some(Effect::StartTransmit) => {
            let Some(id) = session.tx_radio_id() else {
                return;
            };
            let mut data: heapless::Vec<u8, MAX_PAYLOAD> = heapless::Vec::new();
            if data.extend_from_slice(session.tx_data()).is_err() {
                env.trace(format_args!(
                    "radio tx staging=FAILED len={}",
                    session.tx_data().len()
                ));
                return;
            }
            let power_dbm = match session.tx_power() {
                TxPower::Default => None,
                TxPower::Max => Some(i32::from(session.max_tx_power_dbm())),
                TxPower::Dbm(dbm) => Some(i32::from(dbm)),
            };
            // Mark the load for the board's battery level estimator (the
            // radio runner transmits within milliseconds of this).
            env.note_transmit_load();
            // A deadline, a delegated ack's or one a host set with
            // TX_FLAG_NOCCA_UNTIL, is checked by the runner as it keys up.
            let cad = session.tx_cad();
            rt.radio
                .tx
                .send(TxRequest {
                    id,
                    data,
                    power_dbm,
                    cad,
                })
                .await;
        }
        Some(Effect::DeviceNameChanged) => {
            env.publish_device_name(session.device_name()).await;
        }
        Some(Effect::ApplyAlert(state)) => {
            env.set_alert(state);
        }
        Some(Effect::ApplyTime { epoch }) => {
            env.apply_time(epoch).await;
        }
        // Deferred effects needing `&mut Session` + the emitter are
        // handled inline in the run loop rather than here.
        Some(Effect::SampleRssi { .. })
        | Some(Effect::SignIdentity { .. })
        | Some(Effect::SampleBattery { .. })
        | Some(Effect::SampleBatteryGroup { .. })
        | Some(Effect::SampleIlluminance { .. })
        | Some(Effect::SampleTemperatures { .. })
        | Some(Effect::ReadTemperatureNames { .. })
        | Some(Effect::ReadTime { .. })
        | Some(Effect::SampleGnss { .. })
        | Some(Effect::SetPairingPin { .. })
        | Some(Effect::ClearBleBonds { .. })
        | Some(Effect::SetBlePairing { .. })
        | Some(Effect::SetWifiScanning { .. })
        | Some(Effect::ReadNetworkTable { .. })
        | Some(Effect::I2cTransfer { .. })
        | Some(Effect::I2cScan { .. })
        | Some(Effect::DrainQueue)
        | Some(Effect::SaveSnapshot { .. })
        | Some(Effect::ClearSaved { .. })
        | Some(Effect::ProvisionIdentity { .. })
        | Some(Effect::FactoryReset)
        | Some(Effect::Reboot)
        | Some(Effect::Dfu { .. })
        | Some(Effect::Announce { .. })
        | Some(Effect::NodeMsgSend { .. })
        | Some(Effect::SessionStarted { .. })
        | Some(Effect::SetLimitsPin { .. })
        | None => {}
    }
}

/// Hand held node messages to the link that receives them (spec §Who
/// Receives), oldest first, for as long as it has room. A link found full
/// is tried again shortly, from [`crate::node_msg::node_msg_loop`].
#[cfg(feature = "node-msg")]
fn deliver_node_msgs<A, S, const TXQ: usize, M, const RX: usize, const TX: usize>(
    session: &Session<A, S, TXQ>,
    arbitration: &SessionArbitration,
    rt: &DeviceRuntime<M, RX, TX>,
) where
    A: AesProvider,
    S: Sha256Provider,
    M: RawMutex,
{
    use crate::node_msg::INBOX;
    use umsh_ulcp_device::Binding;
    let Some(binding) = session.node_msg_receiver(rt.device().is_some()) else {
        return;
    };
    // Where the host's frames go; `None` for the device's own interface.
    let destination = match binding {
        Binding::Local => match arbitration.destination() {
            Some(destination) => Some(destination),
            None => return,
        },
        _ => None,
    };
    let mut frame = [0u8; FRAME_OUT_MAX];
    loop {
        let Some((seq, encoded)) = INBOX.lock(|inbox| {
            let inbox = inbox.borrow();
            let waiting = inbox.next(binding)?;
            let encoded = waiting
                .message
                .encode(waiting.redelivered, waiting.gap, &mut frame);
            Some((waiting.seq, encoded))
        }) else {
            return;
        };
        let taken = match encoded {
            Ok(len) => match destination {
                Some((transport, generation)) => rt.out.offer(transport, generation, &frame[..len]),
                None => rt.device().is_some_and(|link| link.offer(&frame[..len])),
            },
            // Every message the inbox holds fits a frame. One that did not
            // would never go out, so it goes no further.
            Err(_) => {
                debug_assert!(false, "a held node message exceeds a frame");
                true
            }
        };
        if !taken {
            crate::node_msg::link_full();
            return;
        }
        INBOX.lock(|inbox| inbox.borrow_mut().delivered(seq, binding));
    }
}

/// How long the device's own changes must have been quiet before the
/// snapshot they moved is written. A write erases a flash page, which on
/// some boards stalls the whole chip for tens of milliseconds: waiting
/// keeps it off an interface that is still answering the change, and a
/// burst of switches or a turn of the brightness costs one write.
const DEVICE_CHANGE_SAVE_DELAY: Duration = Duration::from_secs(10);

/// The way a board on its way to power off has the driver write what the
/// saved snapshot is owed at once, rather than once the device's own
/// changes have been quiet for a while.
pub struct SnapshotControl<M: RawMutex> {
    request: Signal<M, ()>,
    done: Signal<M, ()>,
}

impl<M: RawMutex> SnapshotControl<M> {
    pub const fn new() -> Self {
        Self {
            request: Signal::new(),
            done: Signal::new(),
        }
    }

    /// Writes any change made at the device that the saved snapshot is
    /// still owed, and returns once flash holds it, or at once when
    /// nothing is owed. A board calls it under a timeout of its own, so
    /// that a switch flipped just before it powers off is still flipped
    /// when it comes back.
    pub async fn settle(&self) {
        self.done.reset();
        self.request.signal(());
        self.done.wait().await;
    }
}

impl<M: RawMutex> Default for SnapshotControl<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// Keeps a current snapshot in step with a change the device made on its
/// own—a switch the operator flipped at the board, a setting changed
/// through its own interface—and puts off writing it until the device's
/// changes have been quiet for [`DEVICE_CHANGE_SAVE_DELAY`]. `due` is
/// when the write is.
fn note_device_change<A, S, const TXQ: usize>(
    session: &mut Session<A, S, TXQ>,
    due: &mut Option<Instant>,
) where
    A: AesProvider,
    S: Sha256Provider,
{
    if session.note_device_change() {
        *due = Some(Instant::now() + DEVICE_CHANGE_SAVE_DELAY);
    }
}

/// How long a write the board's store refused waits before it is offered
/// again. A store that failed once is likely to fail again at once, and
/// every attempt is a flash operation that can stall the chip; nothing
/// is lost by waiting, because the session keeps what is owed.
const PERSIST_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Writes the snapshot [`note_device_change`] kept in step, if flash does
/// not hold it yet. False when one was owed and the store refused it.
async fn write_device_changes<A, S, const TXQ: usize, E>(
    session: &mut Session<A, S, TXQ>,
    snapshot_buf: &mut [u8],
    env: &mut E,
) -> bool
where
    A: AesProvider,
    S: Sha256Provider,
    E: DeviceEnv,
{
    let Some(len) = session.unwritten_snapshot(snapshot_buf) else {
        return true;
    };
    if env.persist_snapshot(&snapshot_buf[..len]).await.is_err() {
        return false;
    }
    session.note_snapshot_written();
    true
}

/// Hands the board's store the limits record if it changed since the
/// store last took it. False when one was owed and the store refused it.
#[cfg(feature = "limits")]
async fn keep_limits<A, S, const TXQ: usize, E>(
    session: &mut Session<A, S, TXQ>,
    buf: &mut [u8],
    env: &mut E,
) -> bool
where
    A: AesProvider,
    S: Sha256Provider,
    E: DeviceEnv,
{
    let Some(len) = session.limits_to_keep(buf) else {
        return true;
    };
    if env.persist_limits(Some(&buf[..len])).await.is_err() {
        return false;
    }
    session.note_limits_kept();
    true
}

/// Tells the device's own interface how the limits stand, when that
/// changed since it was last told.
#[cfg(feature = "limits")]
fn tell_limits<A, S, const TXQ: usize, M>(
    session: &Session<A, S, TXQ>,
    link: Option<&DeviceLink<M>>,
    entry: Option<LimitsEntry>,
    told: &mut Option<LimitsView>,
) where
    A: AesProvider,
    S: Sha256Provider,
    M: RawMutex,
{
    let Some(link) = link else {
        return;
    };
    let view = LimitsView {
        level: session.limits_level(),
        pin_set: session.limits_pin_set(),
        unlocked: session.limits_unlocked(),
        entry,
    };
    if *told != Some(view) {
        *told = Some(view);
        link.tell_limits(view);
    }
}

/// Generate, persist, and install a fresh device identity.
///
/// The counterpart to first-boot generation, for the one runtime path
/// that can leave the session without one: `CMD_CLEAR` followed by the
/// `CMD_RST` that completes a factory reset. A device identity is not a
/// commissioning step, so there is no state in which the operator has to
/// supply one.
///
/// A failure to draw entropy or to persist leaves the session
/// identityless, which is a worse outcome than either but not one this
/// layer can repair: it is reported and the next boot regenerates.
async fn regenerate_device_identity<A, S, const TXQ: usize, E>(
    session: &mut Session<A, S, TXQ>,
    env: &mut E,
) where
    A: AesProvider,
    S: Sha256Provider,
    E: DeviceEnv,
{
    let Ok(secret) = generate_identity_secret(|secret| env.fill_secret(secret)) else {
        env.trace(format_args!("device identity regenerate: entropy FAILED"));
        return;
    };
    let (public_key, payload) = device_identity_record(&secret);
    match env.persist_identity(&payload).await {
        Ok(()) => {
            session.set_boot_identity(public_key);
            env.trace(format_args!(
                "device identity regenerated after clear+reset"
            ));
        }
        Err(()) => env.trace(format_args!(
            "device identity regenerate: persist FAILED—none in effect"
        )),
    }
}

/// Tell the board whether a host identity is configured, and the Node
/// Management responder which identity it is, when that changed since
/// `synced`, or for the first time.
///
/// The responder decides admission in the node's receive callback, which
/// cannot borrow the session, so it keeps a mirror of the host key: the
/// host may revoke this radio over the mesh (spec §Node Management—
/// Authorization).
fn sync_hosted<A, S, const TXQ: usize, E>(
    session: &Session<A, S, TXQ>,
    synced: &mut Option<Option<[u8; 32]>>,
    env: &mut E,
) where
    A: AesProvider,
    S: Sha256Provider,
    E: DeviceEnv,
{
    let key = session.host_key().copied();
    if *synced == Some(key) {
        return;
    }
    let was_hosted = synced.map(|previous| previous.is_some());
    *synced = Some(key);
    #[cfg(feature = "device-node")]
    crate::admin_responder::publish_host_key(key);
    if was_hosted != Some(key.is_some()) {
        env.hosted_changed(key.is_some());
    }
}

/// Mirror the session's device-domain node tables to the device node
/// when their generation moved (device-node plan increment 3), or when
/// the backhaul switch did, which the derived role depends on.
/// `synced` is the caller's cache of the last published pair, `None`
/// before the first. Cheap when nothing changed—one compare—so the
/// loop runs it after every session interaction.
fn sync_dev_domain<A, S, const TXQ: usize, E>(
    session: &Session<A, S, TXQ>,
    synced: &mut Option<(u32, bool)>,
    env: &mut E,
) where
    A: AesProvider,
    S: Sha256Provider,
    E: DeviceEnv,
{
    let current = (session.dev_domain_version(), session.backhaul());
    if *synced == Some(current) {
        return;
    }
    *synced = Some(current);
    // The client's settings are device domain, so a change to them has
    // already moved the generation. Enabled without a host or a pinned
    // key, it makes no connection and bridges nothing.
    #[cfg(feature = "bridge-client")]
    let bridging_client = {
        let bridge = session.bridge_config();
        bridge.enabled && bridge.configured()
    };
    #[cfg(not(feature = "bridge-client"))]
    let bridging_client = false;
    let mut snapshot = DevDomainSnapshot {
        version: current.0,
        group_keys: heapless::Vec::new(),
        peers: heapless::Vec::new(),
        admins: heapless::Vec::new(),
        dev_key: session.dev_key().copied(),
        repeater_mode: session.repeater_mode(),
        bridged: current.1 || bridging_client,
        repeater_region_codes: session.repeater_region_codes().collect(),
        repeater_region_names: session
            .repeater_region_names()
            .filter_map(|name| heapless::Vec::from_slice(name.as_bytes()).ok())
            .collect(),
        repeater_default_region: session.repeater_default_region(),
        repeater_min_rssi: session.repeater_min_rssi(),
        repeater_min_snr: session.repeater_min_snr(),
        meshcore_forwarding_enabled: session.meshcore_forwarding_enabled(),
        meshcore_region_policy: session.meshcore_region_policy(),
        #[cfg(feature = "meshcore-forwarder")]
        meshcore_region_names: session
            .meshcore_region_names()
            .filter_map(|name| heapless::Vec::from_slice(name).ok())
            .collect(),
        ident_role: session.ident_role(),
        ident_mobile: session.ident_mobile(),
        ident_location: heapless::Vec::from_slice(session.ident_location()).unwrap_or_default(),
        ident_altitude_m: session.ident_altitude_m(),
        discoverable: session.dev_discoverable(),
        advert_interval_s: session.advert_interval_s(),
        beacon_interval_s: session.beacon_interval_s(),
        startup_beacon: session.startup_beacon(),
        tz_rule: session.tz_rule(),
        time_24h: session.time_24h(),
        gnss_enabled: session.gnss_enabled(),
        display_motion_wake_enabled: session.display_motion_wake_enabled(),
        gnss_ident_update: session.gnss_ident_update(),
        gnss_ident_precision: session.gnss_ident_precision(),
        gnss_time_trust: session.gnss_time_trust(),
        ble_enabled: session.ble_enabled(),
        // The effective refusal: limits that cover the peers refuse
        // strangers whatever `PROP_REFUSE_STRANGERS` says.
        #[cfg(feature = "communicator")]
        refuse_strangers: session.refuses_strangers(),
    };
    for key in session.dev_group_keys() {
        let _ = snapshot.group_keys.push(key);
    }
    for public_key in session.dev_peers() {
        let _ = snapshot.peers.push(public_key);
    }
    for public_key in session.dev_admins() {
        let _ = snapshot.admins.push(public_key);
    }
    // The claims are device domain too. The receive tap and the MAC's
    // admission read them from the node's side of the mirror.
    #[cfg(feature = "node-msg")]
    if let Some(claims) = session.node_msg_types() {
        crate::node_msg::publish_claims(claims);
    }
    // The window too, which the UART link task reads at each XON.
    #[cfg(feature = "uart-link")]
    if let Some(window) = session.uart_window() {
        crate::uart_link::WINDOW.publish(window);
    }
    // Ahead of the mirror: the mirror is consumed by the device node,
    // and Bluetooth reachability is the transport's business rather than
    // the node's. The station and the stack are neither the node's
    // business nor the transport's, and arrive here for the same reason.
    env.apply_network_config(NetworkConfig {
        wifi_enabled: session.wifi_enabled(),
        #[cfg(feature = "wifi")]
        known_networks: session.known_networks(),
        #[cfg(feature = "wifi")]
        intent: session.station_intent(),
        device_name: session.device_name().as_bytes(),
        v4: session.ipv4_config(),
        v6: session.ipv6_config(),
        resolvers: session.dns_resolvers(),
    });
    env.set_ble_enabled(snapshot.ble_enabled);
    #[cfg(feature = "bridge-client")]
    env.apply_bridge_config(session.bridge_config(), snapshot.dev_key);
    let radio = session.settings();
    env.apply_lan_bearer(LanBearerSettings {
        config: *session.lan_bearer_config(),
        name: session.device_name(),
        node_key: snapshot.dev_key,
        lora: radio.enabled.then_some(radio),
        repeater: snapshot.forwards(),
        meshcore: snapshot.meshcore_forwarding_enabled,
    });
    env.publish_dev_domain(snapshot);
}

/// One ULCP frame to serve, and what its binding needs to know.
enum Exchange<'a> {
    /// A frame from the attached host. The reply is bounded by the
    /// transport frame, which is what the session assumes by default.
    Local(&'a [u8]),
    /// A frame from a mesh administrator, whose reply must fit
    /// `reply_budget` octets.
    Admin {
        from: &'a [u8; 32],
        listed_admin: bool,
        frame: &'a [u8],
        reply_budget: usize,
    },
    /// A frame from the device's own settings interface.
    #[cfg(feature = "device-link")]
    Device(&'a [u8]),
}

/// Serve one ULCP frame to completion, deferred platform round trips
/// included, delivering everything the session emits to `sink`.
///
/// This is the whole of the driver's command path, and it is deliberately
/// one function for both bindings. A multi-property command is served
/// entry by entry: each deferred value returns here for its platform
/// round trip, and `resume_multi` hands back the next one until the reply
/// is emitted. For every other command `resume_multi` answers `None` and
/// the loop runs exactly once. None of that changes because the answer is
/// going to the mesh instead of to a cable—the only thing that changes
/// is where the frames go, which is `sink`'s business.
async fn serve_frame<A, S, const TXQ: usize, M, const RX: usize, const TX: usize, E>(
    session: &mut Session<A, S, TXQ>,
    exchange: Exchange<'_>,
    emitter: &mut Emitter,
    sink: &mut ReplySink<'_, M>,
    snapshot_buf: &mut [u8; SNAPSHOT_MAX],
    rt: &DeviceRuntime<M, RX, TX>,
    env: &mut E,
) -> Option<(umsh_ulcp::DfuMode, crate::reply_completion::ReplyCompletion)>
where
    A: AesProvider,
    S: Sha256Provider,
    M: RawMutex,
    E: DeviceEnv,
{
    let mut dfu = None;
    let now_ms = Instant::now().as_millis();
    let request = match exchange {
        Exchange::Local(bytes) | Exchange::Admin { frame: bytes, .. } => bytes,
        #[cfg(feature = "device-link")]
        Exchange::Device(bytes) => bytes,
    };
    emitter.mirror = Writes::of(request).any;
    let mut pending = match exchange {
        Exchange::Local(bytes) => {
            session.handle_frame(bytes, now_ms, &mut |frame: &[u8]| emitter.push(frame))
        }
        Exchange::Admin {
            from,
            listed_admin,
            frame,
            reply_budget,
        } => session.handle_mesh_frame(
            from,
            listed_admin,
            frame,
            now_ms,
            reply_budget,
            &mut |frame: &[u8]| emitter.push(frame),
        ),
        #[cfg(feature = "device-link")]
        Exchange::Device(bytes) => {
            session.handle_device_frame(bytes, now_ms, &mut |frame: &[u8]| emitter.push(frame))
        }
    };
    emitter.flush(sink).await;
    while pending.is_some() {
        match pending.take() {
            Some(Effect::SampleRssi { tid }) => {
                // Round-trip to the radio runner for an
                // instantaneous RSSI sample, then answer the
                // deferred PROP_PHY_RSSI get. Bounded: a radio that
                // never answers fails this get rather than stopping
                // the driver, and its late answer is discarded.
                let sample = embassy_time::with_timeout(RSSI_SAMPLE_LIMIT, rt.ctl.sample_rssi())
                    .await
                    .unwrap_or(Err(()));
                session.respond_rssi(tid, sample, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::SignIdentity { tid, form }) => {
                // The session holds no signing key, so the
                // platform builds the canonical node-identity
                // payload from the same profile the Identity
                // Request responder advertises and signs it
                // with the device identity.
                let mut blob = [0u8; IDENTITY_BLOB_MAX];
                let signed = env.sign_identity(&mut blob, form).await;
                session.respond_identity_blob(
                    tid,
                    form,
                    signed.map(|len| &blob[..len]).ok_or(()),
                    &mut |frame: &[u8]| emitter.push(frame),
                );
                emitter.flush(sink).await;
            }
            Some(Effect::SampleBattery { tid }) => {
                // Round-trip to the platform battery
                // source for a fresh measurement, then
                // answer the deferred PROP_BATTERY get.
                let sample = env.sample_battery().await;
                #[cfg(feature = "device-node")]
                if let Ok(status) = &sample {
                    crate::device_node::note_battery(status);
                }
                session.respond_battery(tid, sample, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::SampleBatteryGroup { tid, key, fields }) => {
                let sample = env.sample_battery_group(fields).await;
                session.respond_battery_group(tid, key, sample, &mut |frame: &[u8]| {
                    emitter.push(frame)
                });
                emitter.flush(sink).await;
            }
            Some(Effect::SampleTemperatures { tid }) => {
                let mut out =
                    [umsh_ulcp::temperature::UNKNOWN; umsh_ulcp_device::MAX_TEMPERATURE_SENSORS];
                let result = env.sample_temperatures(&mut out).await;
                let values = result.and_then(|len| out.get(..len).ok_or(Status::NOMEM));
                session.respond_temperatures(tid, values, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::ReadTemperatureNames { tid }) => {
                let mut out = [0; umsh_ulcp_device::TEMPERATURE_NAMES_MAX];
                let result = env.read_temperature_names(&mut out).await;
                let names = result.and_then(|len| out.get(..len).ok_or(Status::NOMEM));
                session
                    .respond_temperature_names(tid, names, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::SampleIlluminance { tid }) => {
                let millilux = env.sample_illuminance().await;
                session.respond_illuminance(tid, millilux, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::ReadTime { tid }) => {
                let epoch = env.read_time().await;
                session.respond_time(tid, epoch, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::SampleGnss { tid, key }) => {
                let sample = env.sample_gnss().await;
                session.respond_gnss(tid, key, sample, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::DrainQueue) => {
                // Deliver the covered frames one per
                // step, flushing between steps so the
                // two-slot emitter never overflows and
                // the transport applies backpressure. A
                // host that stopped reading ends the
                // drain where it is: the frame it did not
                // take stays queued for the next one.
                let finished = loop {
                    let more = session
                        .drain_step(Instant::now().as_millis(), &mut |frame: &[u8]| {
                            emitter.push(frame)
                        });
                    if !emitter.flush(sink).await {
                        session.abandon_drain();
                        break false;
                    }
                    if !more {
                        break true;
                    }
                };
                if finished {
                    env.queue_emptied();
                }
            }
            Some(Effect::SaveSnapshot { tid }) => {
                let result = match session.encode_snapshot(snapshot_buf) {
                    Some(len) => env.persist_snapshot(&snapshot_buf[..len]).await,
                    None => Err(()),
                };
                session.respond_save(tid, result, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::ClearSaved { tid }) => {
                // CMD_CLEAR covers all persisted
                // provisioning: the snapshot and the
                // independently persisted device
                // identity. Each journal's tombstone is
                // individually atomic; an interruption
                // between them reports failure and the
                // host's retry completes the erase.
                let mut result = match env.clear_snapshot().await {
                    Ok(()) => env.clear_identity().await,
                    Err(()) => Err(()),
                };
                // The lists the board's own store keeps are
                // provisioning too.
                if result.is_ok() && session.holds_lists() {
                    result = env.persist_lists(None).await;
                }
                // With the identity durably gone, its
                // counter boundaries are dead weight;
                // drop them with it. (Kept if the
                // identity clear failed—the identity
                // then survives the reboot and still
                // needs its TX boundary.)
                if result.is_ok() {
                    env.clear_counters().await;
                }
                session.respond_clear(tid, result, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::ProvisionIdentity { tid }) => {
                // Build the keypair (drawing a fresh
                // secret from the platform RNG for
                // on-device generation), persist it, and
                // only then report the public key.
                let result = match session.identity_request() {
                    Some(source) => {
                        let secret = match source {
                            IdentitySource::Install(secret) => Ok(secret),
                            IdentitySource::Generate => {
                                generate_identity_secret(|secret| env.fill_secret(secret))
                            }
                        };
                        match secret {
                            Ok(secret) => {
                                let (public_key, payload) = device_identity_record(&secret);
                                env.persist_identity(&payload).await.map(|()| public_key)
                            }
                            Err(()) => Err(()),
                        }
                    }
                    None => Err(()),
                };
                session.respond_identity(tid, result, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            // Emitted only by a session with `limits`, which this feature
            // turns on; a build without it never sees one.
            #[cfg(feature = "limits")]
            Some(Effect::SetLimitsPin { tid }) => {
                // The digest is taken over a salt from the platform's
                // RNG, and the writer hears the PIN took only once the
                // record is kept; a record the store refuses leaves the
                // PIN as it was.
                const SALT_LEN: usize = umsh_ulcp_device::LIMITS_SALT_LEN;
                let mut secret = [0u8; 32];
                let salt = env.fill_secret(&mut secret).map(|()| {
                    let mut salt = [0u8; SALT_LEN];
                    salt.copy_from_slice(&secret[..SALT_LEN]);
                    salt
                });
                let kept = session.apply_limits_pin(tid, salt)
                    && keep_limits(session, snapshot_buf, env).await;
                session.respond_limits_pin(tid, kept, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::SetPairingPin { tid, pin }) => {
                let applied = env.apply_pairing_pin(pin).await;
                session.respond_pin_set(
                    tid,
                    applied.then_some(()).ok_or(()),
                    &mut |frame: &[u8]| emitter.push(frame),
                );
                emitter.flush(sink).await;
            }
            Some(Effect::ClearBleBonds { tid }) => {
                // Commit revocation first, then mark the response for the BLE
                // sender's controller-completion fence. Queue insertion does
                // not authorize disconnecting before transmission completes.
                env.trace(format_args!(
                    "PROP_BLE_BOND_COUNT <- 0: forgetting every host"
                ));
                let reply_over_ble = matches!(
                    sink,
                    ReplySink::Transport {
                        destination: Some((Transport::Ble, _)),
                        ..
                    }
                );
                let cleared = env.clear_ble_bonds(reply_over_ble).await;
                emitter.finish_ble_wipe = cleared && reply_over_ble;
                session.respond_ble_bond_count(
                    tid,
                    cleared.then_some(()).ok_or(()),
                    &mut |frame: &[u8]| emitter.push(frame),
                );
                emitter.flush(sink).await;
            }
            Some(Effect::SetBlePairing { tid, open }) => {
                let applied = env.set_ble_pairing(open).await;
                env.trace(format_args!(
                    "PROP_BLE_PAIRING <- {open}: {}",
                    if applied { "applied" } else { "refused" }
                ));
                session.respond_ble_pairing(
                    tid,
                    applied.then_some(open).ok_or(()),
                    &mut |frame: &[u8]| emitter.push(frame),
                );
                emitter.flush(sink).await;
            }
            Some(Effect::SetWifiScanning { tid, scanning }) => {
                let result = env.set_wifi_scanning(scanning).await;
                session.respond_wifi_scanning(tid, result, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::ReadNetworkTable { tid, key }) => {
                let mut table = [0u8; NETWORK_TABLE_MAX];
                let read = env.read_network_table(key, &mut table).await;
                let items = read.map(|len| &table[..len]);
                session.respond_network_table(tid, key, items, &mut |frame: &[u8]| {
                    emitter.push(frame)
                });
                emitter.flush(sink).await;
            }
            Some(Effect::I2cTransfer { tid }) => {
                // The result is staged in a static rather than on this
                // frame: `device_task` is shared by every image and the
                // smaller ESP32 boards have no stack headroom for a
                // 255-octet local.
                let mut out = I2C_RESULT.lock().await;
                let result = env.i2c_transfer(session.i2c_request(), &mut out[..]).await;
                env.trace(format_args!("CMD_I2C_TRANSFER: {result:?}"));
                let data = result.map(|len| &out[..len]);
                session.respond_i2c(tid, data, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::I2cScan { tid }) => {
                let mut out = I2C_RESULT.lock().await;
                let result = env.i2c_scan(session.i2c_scan_request(), &mut out[..]).await;
                env.trace(format_args!("CMD_I2C_SCAN: {result:?}"));
                let data = result.map(|len| &out[..len]);
                session.respond_i2c(tid, data, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::Announce { tid, request }) => {
                // The node behind the session is what announces, so a
                // build without one has nothing to do this with. Where
                // there is a node, the answer is whether the trigger
                // queue took the request—it is short by design, and a
                // full one means an announcement is already pending.
                #[cfg(feature = "device-node")]
                let result = {
                    use crate::device_node::{BeaconTrigger, request_beacon};
                    if request_beacon(BeaconTrigger::Host(request)) {
                        Ok(())
                    } else {
                        Err(Status::BUSY)
                    }
                };
                #[cfg(not(feature = "device-node"))]
                let result = {
                    let _ = request;
                    Err(Status::UNIMPLEMENTED)
                };
                env.trace(format_args!("CMD_ANNOUNCE: queued={}", result.is_ok()));
                session.respond_announce(tid, result, &mut |frame: &[u8]| emitter.push(frame));
                emitter.flush(sink).await;
            }
            Some(Effect::Dfu { tid, mode }) => {
                // The update restarts the device: what the snapshot and
                // the limits record are owed goes first.
                write_device_changes(session, snapshot_buf, env).await;
                #[cfg(feature = "limits")]
                keep_limits(session, snapshot_buf, env).await;
                let prepared = env.prepare_dfu(mode).await;
                if let Ok(mode) = prepared {
                    let seconds = if matches!(sink, ReplySink::Admin { .. }) {
                        60
                    } else {
                        10
                    };
                    let completion = crate::reply_completion::ReplyCompletion::begin(
                        Instant::now() + embassy_time::Duration::from_secs(seconds),
                    );
                    emitter.completion = Some(completion);
                    dfu = Some((mode, completion));
                }
                session.respond_dfu(tid, prepared.map(|_| ()), &mut |frame: &[u8]| {
                    emitter.push(frame)
                });
                emitter.flush(sink).await;
            }
            Some(Effect::FactoryReset) => {
                // Hand off to the platform, which erases every
                // persistent journal and reboots. This never
                // returns; no acknowledgment is sent because the
                // reset drops the link. Any frames the session
                // already staged were flushed above.
                env.trace(format_args!("CMD_FACTORY_RESET: wiping all state + reboot"));
                // The limits record is the one journal only this erases.
                #[cfg(feature = "limits")]
                if env.persist_limits(None).await.is_err() {
                    env.trace(format_args!("limits erase FAILED"));
                }
                env.factory_reset().await
            }
            #[cfg(feature = "node-msg")]
            Some(Effect::NodeMsgSend { id }) => {
                // The node's send queue is full: as busy as a session
                // table with no row free.
                if let Some(request) = session.take_node_msg_request()
                    && crate::node_msg::SENDS.try_send(request).is_err()
                {
                    session.on_node_msg_result(id, Status::BUSY, &mut |frame: &[u8]| {
                        emitter.push(frame)
                    });
                    emitter.flush(sink).await;
                }
            }
            // What was delivered to the link may not have reached it; the
            // driver hands it over again at the end of this pass.
            #[cfg(feature = "node-msg")]
            Some(Effect::SessionStarted { binding }) => {
                crate::node_msg::INBOX.lock(|inbox| inbox.borrow_mut().redeliver(binding));
            }
            Some(Effect::Reboot) => {
                // Same shape as the factory reset above and none of the
                // erasing: the platform restarts and the device comes
                // back as itself. Never returns, and answers nothing—
                // the reboot drops the link.
                env.trace(format_args!("CMD_REBOOT: restarting"));
                write_device_changes(session, snapshot_buf, env).await;
                #[cfg(feature = "limits")]
                keep_limits(session, snapshot_buf, env).await;
                env.reboot().await
            }
            other => apply_effect(session, other, rt, env).await,
        }
        pending = session.resume_multi(Instant::now().as_millis(), &mut |frame: &[u8]| {
            emitter.push(frame)
        });
        emitter.flush(sink).await;
    }
    // Whatever this exchange was, the next frame is served on its own
    // terms. Restoring the local binding here rather than at the next
    // frame's arrival keeps every other emitting path—a publication, a
    // transmit completion, an alert deadline—reading the binding it
    // expects.
    session.end_admin_exchange();
    // A device identity always exists. `CMD_CLEAR` erases the stored one
    // without touching live state, and the `CMD_RST` that completes a
    // factory reset is where the live copy catches up—leaving the device
    // with none, which is the one state the invariant forbids. Regenerate
    // here, exactly as first boot would, so the only way to reach an
    // identityless device is to physically remove it from existence.
    //
    // The running device node keeps the *previous* key in its MAC until
    // the next boot (identity is fixed at bring-up), and stops
    // originating traffic because the dev-domain sync gate compares keys
    // rather than counting them.
    if session.dev_key().is_none() {
        regenerate_device_identity(session, env).await;
    }
    if session.queued_frame_count() == 0 {
        env.queue_emptied();
    }
    emitter.mirror = false;
    dfu
}

async fn finish_dfu(
    env: &mut impl DeviceEnv,
    dfu: Option<(umsh_ulcp::DfuMode, crate::reply_completion::ReplyCompletion)>,
) {
    if let Some((mode, completion)) = dfu {
        if completion.wait().await {
            env.enter_dfu(mode);
        }
        env.trace(format_args!("DFU canceled: response transmission failed"));
    }
}

/// Drive the ULCP session forever: restore persisted state, then
/// select over host frames, radio receptions, and transmit completions,
/// executing every session effect through the board's [`DeviceEnv`].
///
/// The caller constructs the [`Session`] with its board profile
/// (`SessionConfig`) and boot status, mounts its journals, and hands the
/// stored payloads in; the driver owns everything after that.
///
/// The session and snapshot buffer are borrowed so the caller can place
/// them in statics. Held by value, they would live in the future of the
/// task that runs this, and spawning a task builds its whole future on
/// the stack before moving it into place. No allocation occurs here.
pub async fn run_with_storage<A, S, const TXQ: usize, M, const RX: usize, const TX: usize, E>(
    session: &mut Session<A, S, TXQ>,
    snapshot_buf: &mut [u8; SNAPSHOT_MAX],
    boot_snapshot: Option<&[u8]>,
    boot_identity: Option<[u8; 32]>,
    rt: DeviceRuntime<M, RX, TX>,
    mut env: E,
) -> !
where
    A: AesProvider,
    S: Sha256Provider,
    M: RawMutex,
    E: DeviceEnv,
{
    let mut emitter = Emitter::new();
    emitter.stats = session.stats_ledger();
    let mut arbitration = SessionArbitration::new(rt.session_gen.load(Ordering::Acquire));
    // Last device-domain generation and backhaul switch mirrored to the
    // device node. `None` forces the first publication even on a bare
    // device with no identity or snapshot; changes drive the rest.
    let mut dev_domain_synced: Option<(u32, bool)> = None;
    // Last `Session::hosted` told to the board; `None` forces the first.
    let mut hosted_synced: Option<Option<[u8; 32]>> = None;
    // Shared staging buffer for the durable-write effect arms
    // (save/wipe). Held across their persist awaits, so as a
    // loop-lifetime local it costs one future slot instead of one
    // per arm.

    // A board with its own interface hears what the device publishes
    // from the start, attached host or not.
    if rt.device().is_some() {
        session.open_device_interface();
    }

    // The device identity is persisted independently of snapshots;
    // its post-reset value is whatever the identity journal holds.
    if let Some(public_key) = boot_identity {
        session.set_boot_identity(public_key);
    }

    // The limits are in force before anything is served.
    #[cfg(feature = "limits")]
    {
        let stored = env.load_limits(&mut snapshot_buf[..]).await;
        let stored = stored.and_then(|len| snapshot_buf.get(..len));
        session.hold_limits(stored, Instant::now().as_millis());
    }

    // Restore a stored snapshot before processing any host command:
    // the saved configuration is applied, the PHY re-enabled if it
    // was enabled when saved, and detached operation begins
    // immediately.
    //
    // A payload that does not decode is not the end of it. The journal
    // is multi-record and newest-generation-wins, so an older readable
    // generation usually sits behind the rejected one—and for an
    // unattended repeater, falling back to it is the only outcome that
    // keeps the device forwarding. Walk back a bounded number of
    // generations: a systematically undecodable payload is a firmware
    // bug rather than corruption, and re-walking the whole journal on
    // every boot would just be slower about it.
    if let Some(payload) = boot_snapshot {
        let mut generation = 0usize;
        let mut restored = session.restore_at_boot(payload);
        while let Err(error) = restored {
            env.trace(format_args!(
                "proto-store boot-restore generation=-{generation} REJECTED error={error:?}"
            ));
            session.note_snapshot_rejected();
            generation += 1;
            if generation > SNAPSHOT_FALLBACK_LIMIT {
                env.trace(format_args!(
                    "proto-store boot-restore fallback=EXHAUSTED limit={SNAPSHOT_FALLBACK_LIMIT}"
                ));
                break;
            }
            let Some(len) = env.older_snapshot(snapshot_buf).await else {
                env.trace(format_args!("proto-store boot-restore fallback=NONE"));
                break;
            };
            restored = session.restore_at_boot(&snapshot_buf[..len]);
        }
        match restored {
            Ok(effect) => {
                if generation > 0 {
                    env.trace(format_args!(
                        "proto-store boot-restore=FALLBACK generation=-{generation}"
                    ));
                    env.report_snapshot_rejected(true);
                } else {
                    env.trace(format_args!(
                        "proto-store boot-restore=ok skipped={}",
                        session.snapshot_skipped()
                    ));
                }
                apply_effect(session, Some(effect), &rt, &mut env).await;
            }
            Err(_) => {
                env.trace(format_args!("proto-store boot-restore=BARE"));
                env.report_snapshot_rejected(false);
            }
        }
    }

    // A bare device has no restore effect. Publish its authoritative default
    // too, so the local radio switch has a value before the first host write.
    #[cfg(feature = "device-node")]
    crate::device_node::set_radio_enabled(session.settings().enabled);

    // Publish the device domain once before any host interaction, on every
    // boot path rather than only after a successful restore.
    //
    // Two things depend on it. Detached multicast processing needs the
    // restored tables without waiting for an attach—the original reason.
    // And anything that waits for the domain to be published before acting
    // needs that publication to happen on a device that has never been
    // configured, where the answer is "the post-reset defaults" rather than
    // silence: the boot-time GNSS clock read waits on exactly this, and on
    // a bare device it would otherwise wait for a host that may never come.
    env.publish_device_name(session.device_name()).await;
    sync_dev_domain(session, &mut dev_domain_synced, &mut env);
    sync_hosted(session, &mut hosted_synced, &mut env);
    env.boot_settings_ready();

    // When the snapshot is written for the device's own changes, while
    // one is owed.
    let mut save_due: Option<Instant> = None;
    // Until when the device lists are not offered to the board's store
    // again, after it refused them.
    let mut lists_retry_at: Option<Instant> = None;
    // Until when the limits record is not offered to the board's store
    // again, after it refused it.
    #[cfg(feature = "limits")]
    let mut limits_retry_at: Option<Instant> = None;
    // The latest PIN entered at the device, and how the limits stood when
    // the interface was last told.
    #[cfg(feature = "limits")]
    let mut limits_entry: Option<LimitsEntry> = None;
    #[cfg(feature = "limits")]
    let mut limits_told: Option<LimitsView> = None;
    #[cfg(feature = "limits")]
    tell_limits(session, rt.device(), limits_entry, &mut limits_told);
    // Set by a save request this pass served, so its completion is
    // signaled once the device lists are written too.
    let mut snapshot_settled = false;
    loop {
        // Resolve the next event in its own statement so the select's
        // futures—one of which mutably borrows `env`—are dropped
        // before the arms below use `env` again. A `match select4(..)`
        // scrutinee would hold them for the whole match.
        let event = {
            // Only wait for a TX completion while one is outstanding,
            // so a spurious tx_done can never be consumed early, and only
            // for the pending frame's own: the result of a frame an
            // attach or detach discarded, still at the radio then, is
            // dropped rather than taken as this one's.
            let awaiting = session.tx_radio_id();
            let tx_done = async {
                match awaiting {
                    Some(id) => rt.radio.completion(id).await,
                    None => core::future::pending().await,
                }
            };
            // The session's next deadline: the locate alert's, or the
            // detached host's lease. Enforced here rather than by each
            // board so that "a device MUST bound how long it will remain
            // in ALERT_LOCATE" holds for every board that advertises
            // CAP_ALERT, including ones whose UX layer has no timer of
            // its own, and so that a radio left behind stands down
            // whether or not anything is received. Idle (never
            // completes) while neither is running. It borrows `session`
            // immutably, alongside `tx_done`—only `publish_event`
            // touches `env`.
            let session_deadline = async {
                match session.next_deadline_ms() {
                    Some(deadline) => Timer::at(Instant::from_millis(deadline)).await,
                    None => core::future::pending().await,
                }
            };
            // The snapshot's write for the device's own changes, once
            // they have been quiet, or at once for a board powering off.
            let save = async {
                match save_due {
                    Some(at) => {
                        select(Timer::at(at), rt.snapshot.request.wait()).await;
                    }
                    None => rt.snapshot.request.wait().await,
                }
            };
            select4(
                rt.input.receive(),
                rt.radio.rx.receive(),
                tx_done,
                select3(env.publish_event(), session_deadline, save),
            )
            .await
        };

        // A frame from a UART link, whose task holds an XON back until
        // the frames ahead of it have been acted on.
        #[cfg(feature = "uart-link")]
        let from_uart = match &event {
            Either4::First(InEvent::Frame(Transport::Usb, _)) => session.uart_links().wired_host,
            Either4::First(InEvent::Device(_)) => session.uart_links().device,
            _ => false,
        };

        match event {
            Either4::First(InEvent::Attached(transport)) => {
                // Fresh session state for the new host session; the
                // device domain (PHY configuration and enable state,
                // device name, duty accounting) is deliberately
                // untouched and nothing is emitted (full-protocol
                // attach semantics).
                arbitration.attach(transport);
                rt.out.attached(transport);
                rt.session_gen
                    .store(arbitration.generation(), Ordering::Release);
                env.set_advertising_allowed(arbitration.advertising_allowed());
                // Both transports meet their provisioning-security
                // binding here: the wired transport by physical
                // possession, BLE because the ULCP GATT service
                // refuses any access outside an encrypted LESC-bonded
                // link.
                session.attach_over(
                    match transport {
                        Transport::Usb => HostLink::Wired,
                        Transport::Ble => HostLink::Wireless,
                    },
                    true,
                );
            }
            Either4::First(InEvent::FrameLost(transport)) => {
                // A displaced transport's loss is not the host's.
                if arbitration.accepts_frame(transport) {
                    end_host_session(session, rt.out, transport, SessionEndReason::FrameLost);
                    // The lost frame may have been a node message's.
                    #[cfg(feature = "node-msg")]
                    crate::node_msg::INBOX.lock(|inbox| {
                        inbox
                            .borrow_mut()
                            .redeliver(umsh_ulcp_device::Binding::Local)
                    });
                }
            }
            #[cfg(feature = "uart-link")]
            Either4::First(InEvent::DeviceFrameLost) => {
                session.end_device_session(SessionEndReason::FrameLost);
                // The lost frame may have been a node message's.
                #[cfg(feature = "node-msg")]
                crate::node_msg::INBOX.lock(|inbox| {
                    inbox
                        .borrow_mut()
                        .redeliver(umsh_ulcp_device::Binding::Device)
                });
            }
            Either4::First(InEvent::Detached(transport)) => {
                // Only the active transport's detach ends the
                // session; a displaced transport's stale detach
                // must not clear the successor's session state.
                if arbitration.detach(transport) {
                    env.set_advertising_allowed(true);
                    session.detach(Instant::now().as_millis());
                }
            }
            Either4::First(InEvent::CancelAlert) => {
                // Whoever found the radio silenced it. Publishing the
                // transition is not conditional on a host being
                // attached—`cancel_alert` handles that—and a press
                // with no alert running is simply nothing.
                let effect = session.cancel_alert(&mut |frame: &[u8]| emitter.push(frame));
                emitter
                    .flush(&mut ReplySink::host(&arbitration, &rt, session))
                    .await;
                apply_effect(session, effect, &rt, &mut env).await;
            }
            Either4::First(InEvent::Toggle(setting)) => {
                // PHY enable needs the same radio effect as a host write;
                // other switches reach the platform through the domain mirror.
                let mut effect = None;
                let flipped = match setting {
                    Setting::Radio => session
                        .toggle_radio(&mut |frame: &[u8]| emitter.push(frame))
                        .map(|(enabled, radio_effect)| {
                            effect = Some(radio_effect);
                            enabled
                        }),
                    Setting::Wifi => session.toggle_wifi(&mut |frame: &[u8]| emitter.push(frame)),
                    Setting::Bluetooth => {
                        session.toggle_ble(&mut |frame: &[u8]| emitter.push(frame))
                    }
                    Setting::MotionWake => {
                        session.toggle_display_motion_wake(&mut |frame: &[u8]| emitter.push(frame))
                    }
                    Setting::Gnss => session.toggle_gnss(&mut |frame: &[u8]| emitter.push(frame)),
                    Setting::ShareLocation => {
                        session.toggle_gnss_ident_update(&mut |frame: &[u8]| emitter.push(frame))
                    }
                    Setting::Forwarding => {
                        session.toggle_repeater(&mut |frame: &[u8]| emitter.push(frame))
                    }
                };
                if let Some(enabled) = flipped {
                    emitter
                        .flush(&mut ReplySink::host(&arbitration, &rt, session))
                        .await;
                    if setting == Setting::Gnss {
                        env.gnss_switched(enabled);
                    }
                    apply_effect(session, effect, &rt, &mut env).await;
                    // Keep an existing snapshot in step, so a switch the
                    // operator flipped is still flipped after a reboot.
                    note_device_change(session, &mut save_due);
                    crate::log::debug_log(format_args!(
                        "ulcp: {:?} {} at the device",
                        setting,
                        if enabled { "ON" } else { "off" }
                    ));
                }
            }
            #[cfg(feature = "wifi")]
            Either4::First(InEvent::SelectWifiNetwork(network)) => {
                let result = session
                    .choose_wifi_network(network.as_bytes(), &mut |frame| emitter.push(frame));
                // Which network the station is on is live, so nothing is
                // saved.
                emitter
                    .flush(&mut ReplySink::host(&arbitration, &rt, session))
                    .await;
                env.wifi_selection_result(result);
            }
            Either4::First(InEvent::ForceBluetoothOn) => {
                if session
                    .force_ble_on(&mut |frame: &[u8]| emitter.push(frame))
                    .is_some()
                {
                    emitter
                        .flush(&mut ReplySink::host(&arbitration, &rt, session))
                        .await;
                    // Persisted like a toggle: the gesture is the device's
                    // own control for the property, and a radio rescued by
                    // it should stay rescued across the next reboot.
                    note_device_change(session, &mut save_due);
                    crate::log::debug_log(format_args!(
                        "ulcp: Bluetooth forced ON by the power-on gesture"
                    ));
                }
            }
            #[cfg(feature = "limits")]
            Either4::First(InEvent::Limits(call)) => {
                let now_ms = Instant::now().as_millis();
                match call {
                    LimitsCall::Unlock(pin) => {
                        let outcome = session.limits_unlock(pin.as_bytes(), now_ms);
                        limits_entry = Some(LimitsEntry {
                            number: limits_entry.map_or(1, |entry| entry.number.wrapping_add(1)),
                            outcome,
                            wait_s: session.limits_wait_s(now_ms),
                        });
                    }
                    LimitsCall::Relock => session.limits_relock(),
                    LimitsCall::AdmitPeer(peer) => session.limits_admit_peer(peer),
                    LimitsCall::ClearAdmission => session.limits_clear_admission(),
                }
            }
            #[cfg(feature = "node-msg")]
            Either4::First(InEvent::NodeMsgResult { id, status }) => {
                let binding =
                    session.on_node_msg_result(id, status, &mut |frame: &[u8]| emitter.push(frame));
                #[cfg(feature = "device-link")]
                let mut sink = match (binding, rt.device()) {
                    (Some(umsh_ulcp_device::Binding::Device), Some(link)) => ReplySink::Device {
                        link,
                        destination: host_listening(&arbitration, session),
                        out: rt.out,
                    },
                    _ => ReplySink::host(&arbitration, &rt, session),
                };
                #[cfg(not(feature = "device-link"))]
                let mut sink = {
                    let _ = binding;
                    ReplySink::host(&arbitration, &rt, session)
                };
                emitter.flush(&mut sink).await;
            }
            #[cfg(feature = "node-msg")]
            Either4::First(InEvent::NodeMsgMtu(mtu)) => session.set_node_msg_mtu(mtu),
            // Delivery happens at the end of every pass.
            #[cfg(feature = "node-msg")]
            Either4::First(InEvent::NodeMsgPending) => {}
            Either4::First(InEvent::Frame(transport, frame_bytes)) => {
                if arbitration.accepts_frame(transport) {
                    // Live even when the session has ended: the session
                    // itself discards everything but the CMD_SESSION_START
                    // whose answer must reach the host.
                    let mut sink = ReplySink::Transport {
                        destination: arbitration.destination(),
                        out: rt.out,
                        device: device_listening(session, &rt),
                    };
                    let dfu = serve_frame(
                        session,
                        Exchange::Local(&frame_bytes),
                        &mut emitter,
                        &mut sink,
                        snapshot_buf,
                        &rt,
                        &mut env,
                    )
                    .await;
                    finish_dfu(&mut env, dfu).await;
                }
            }
            Either4::First(InEvent::Admin {
                from,
                listed_admin,
                frame,
                reply_budget,
            }) => {
                // The responder is blocked on the reply channel, so this
                // arm must always answer. An empty reply is the answer
                // for a reset-class command, and for anything the session
                // declined to respond to at all.
                let mut reply = AdminFrame::new();
                let dfu = {
                    let mut sink = ReplySink::Admin {
                        reply: &mut reply,
                        destination: host_listening(&arbitration, session),
                        out: rt.out,
                        device: device_listening(session, &rt),
                    };
                    serve_frame(
                        session,
                        Exchange::Admin {
                            from: &from,
                            listed_admin,
                            frame: &frame,
                            reply_budget,
                        },
                        &mut emitter,
                        &mut sink,
                        snapshot_buf,
                        &rt,
                        &mut env,
                    )
                    .await
                };
                ADMIN_REPLY
                    .send(AdminReply {
                        frame: reply,
                        completion: dfu.map(|(_, completion)| completion),
                    })
                    .await;
                finish_dfu(&mut env, dfu).await;
            }
            #[cfg(feature = "device-link")]
            Either4::First(InEvent::Device(frame)) => {
                // A board without a link has no interface to send this,
                // so a request here has nowhere to be answered.
                if let Some(link) = rt.device() {
                    let mut sink = ReplySink::Device {
                        link,
                        destination: host_listening(&arbitration, session),
                        out: rt.out,
                    };
                    let dfu = serve_frame(
                        session,
                        Exchange::Device(&frame),
                        &mut emitter,
                        &mut sink,
                        snapshot_buf,
                        &rt,
                        &mut env,
                    )
                    .await;
                    // A change made at the device keeps an existing
                    // snapshot in step, as a switch flipped there does.
                    if Writes::with(&frame, |key| session.snapshots(key)).saved {
                        note_device_change(session, &mut save_due);
                    }
                    finish_dfu(&mut env, dfu).await;
                } else {
                    debug_assert!(false, "a device request on a board with no device link");
                }
            }
            Either4::Second(RxFrame { data, info }) => {
                // While detached this may stage a delegated MAC
                // acknowledgment (Effect::StartTransmit).
                let rx_info = match info.origin {
                    RxOrigin::Air => RadioRxInfo {
                        rx_end_ms: info.rx_end_ms,
                        ..RadioRxInfo::measured(info.rssi, info.snr.as_centibels(), info.lqi)
                    },
                    // Backhaul frames travel host-to-node, so the session
                    // never sees one arriving.
                    RxOrigin::LocalTx | RxOrigin::Backhaul => RadioRxInfo::self_transmitted(),
                    // Heard on a bearer, where nothing measures a signal.
                    RxOrigin::Bearer(_) => RadioRxInfo::default(),
                };
                let effect = session.on_radio_rx(
                    &data,
                    &rx_info,
                    Instant::now().as_millis(),
                    &mut |frame: &[u8]| emitter.push(frame),
                );
                if let Some(notice) = session.take_queued_notice() {
                    env.frame_queued(notice);
                }
                emitter.live = true;
                emitter
                    .flush(&mut ReplySink::host(&arbitration, &rt, session))
                    .await;
                apply_effect(session, effect, &rt, &mut env).await;
            }
            Either4::Third(result) => {
                let now_ms = Instant::now().as_millis();
                let outcome = match result {
                    Ok(()) => TxOutcome::Sent,
                    // The session prices its own airtime before it
                    // transmits, so nothing behind it refuses on duty.
                    Err(umsh_hal::TxError::CadTimeout | umsh_hal::TxError::DutyLimited) => {
                        TxOutcome::ChannelBusy
                    }
                    Err(umsh_hal::TxError::Io(_)) => TxOutcome::Failed,
                };
                let effect =
                    session.on_tx_result(outcome, now_ms, &mut |frame: &[u8]| emitter.push(frame));
                emitter
                    .flush(&mut ReplySink::host(&arbitration, &rt, session))
                    .await;
                apply_effect(session, effect, &rt, &mut env).await;
            }
            Either4::Fourth(Either3::First(event)) => {
                // The board decided this is worth announcing; publish it
                // unsolicited. Dropped silently while no host is
                // attached, and no effect can result—a publication is
                // not an operation.
                let emit = &mut |frame: &[u8]| emitter.push(frame);
                match event {
                    PublishEvent::Battery(sample) => {
                        #[cfg(feature = "device-node")]
                        crate::device_node::note_battery(&sample);
                        session.publish_battery(sample, emit);
                    }
                    PublishEvent::Time(epoch) => {
                        session.publish_time(epoch, emit);
                    }
                    PublishEvent::Gnss(key, snapshot) => {
                        session.publish_gnss(key, &snapshot, emit);
                    }
                    PublishEvent::BleBondCount(count) => {
                        session.set_ble_bond_count(count, emit);
                    }
                    PublishEvent::BleLink(state) => {
                        session.set_ble_link(state, emit);
                    }
                    PublishEvent::BlePairing(open) => {
                        session.set_ble_pairing(open, emit);
                    }
                    PublishEvent::WifiScanning(scanning) => {
                        // The clear goes first, so every insert that
                        // follows lands in a table the host knows to be
                        // empty (spec §PROP_WIFI_SCANNING).
                        if scanning {
                            session.clear_scan_results(emit);
                        }
                        session.set_wifi_scanning(scanning, emit);
                    }
                    PublishEvent::WifiScanResult(item) => {
                        if let Ok(result) = umsh_ulcp::wifi::ScanResult::decode(&item) {
                            session.publish_scan_result(&result, emit);
                        }
                    }
                    PublishEvent::WifiLink(link, epoch) => {
                        session.set_wifi_link(link, epoch, emit);
                    }
                    #[cfg(feature = "wifi")]
                    PublishEvent::WifiNetwork {
                        ssid,
                        hold_ended,
                        epoch,
                    } => {
                        session.set_wifi_network(ssid.as_bytes(), hold_ended, epoch, emit);
                    }
                    PublishEvent::WifiRssi(dbm) => {
                        session.set_wifi_rssi(dbm);
                    }
                    PublishEvent::WifiMac(mac) => {
                        session.set_wifi_mac(mac);
                    }
                    #[cfg(feature = "wifi")]
                    PublishEvent::NetworkTableChanged(key) => {
                        let mut table = [0u8; NETWORK_TABLE_MAX];
                        if let Ok(len) = env.read_network_table(key, &mut table).await {
                            session.publish_network_table(key, &table[..len], emit);
                        }
                    }
                    PublishEvent::IpState(key, state) => {
                        session.set_ip_state(key, state, emit);
                    }
                    #[cfg(feature = "bridge-client")]
                    PublishEvent::BridgeLink(link) => session.set_bridge_link(link, emit),
                    PublishEvent::LanBearerState(state) => {
                        session.set_lan_bearer_state(state, emit)
                    }
                    PublishEvent::IdentityFix(location, altitude_m) => {
                        // The session clamps, compares, and bumps the
                        // device-domain version if the advertised
                        // position actually moved; the sync at the foot
                        // of this loop carries it to the identity.
                        session.absorb_ident_fix(&location, altitude_m);
                    }
                }
                emitter
                    .flush(&mut ReplySink::host(&arbitration, &rt, session))
                    .await;
            }
            Either4::Fourth(Either3::Third(())) => {
                save_due = None;
                if !write_device_changes(session, snapshot_buf, &mut env).await {
                    env.trace(format_args!("snapshot save FAILED; retrying later"));
                    save_due = Some(Instant::now() + PERSIST_RETRY_DELAY);
                }
                // The lists' and the limits record's own retry waits end
                // here too: this is either such a deadline or a board
                // about to power off, which wants them kept as much as the
                // snapshot. Both are written at the foot of this loop; the
                // board is told the save is done only after that.
                lists_retry_at = None;
                #[cfg(feature = "limits")]
                {
                    limits_retry_at = None;
                }
                snapshot_settled = true;
            }
            Either4::Fourth(Either3::Second(())) => {
                // A deadline passed. A lease that ran out stands the
                // device down; an alert that outlived its deadline stops
                // its indication and publishes the transition the host
                // did not command.
                let effect = session
                    .poll_deadlines(Instant::now().as_millis(), &mut |frame: &[u8]| {
                        emitter.push(frame)
                    });
                emitter
                    .flush(&mut ReplySink::host(&arbitration, &rt, session))
                    .await;
                apply_effect(session, effect, &rt, &mut env).await;
            }
        }
        // Any of the arms may have moved the device-domain tables
        // (property mutation, CMD_RST, CMD_RESTORE); one u32
        // compare when they did not.
        sync_dev_domain(session, &mut dev_domain_synced, &mut env);
        // After the window it may have set is published.
        #[cfg(feature = "uart-link")]
        if from_uart {
            crate::uart_link::WINDOW.frame_acted_on();
        }
        // The board's own store keeps the device lists as they change.
        // One it could not take is offered again once the retry delay has
        // passed, not after every event: the save deadline is what wakes
        // the loop for it.
        if lists_retry_at.is_none_or(|at| Instant::now() >= at)
            && let Some(len) = session.lists_to_keep(snapshot_buf)
        {
            if env.persist_lists(Some(&snapshot_buf[..len])).await.is_ok() {
                session.note_lists_kept();
                lists_retry_at = None;
            } else {
                env.trace(format_args!("device lists save FAILED; retrying later"));
                let at = Instant::now() + PERSIST_RETRY_DELAY;
                lists_retry_at = Some(at);
                save_due = Some(save_due.map_or(at, |due| due.min(at)));
            }
        }
        // The limits record is kept as soon as it changes: a level, a
        // PIN, or a wrong PIN entered at the device.
        #[cfg(feature = "limits")]
        if limits_retry_at.is_none_or(|at| Instant::now() >= at) {
            if keep_limits(session, snapshot_buf, &mut env).await {
                limits_retry_at = None;
            } else {
                env.trace(format_args!("limits save FAILED; retrying later"));
                let at = Instant::now() + PERSIST_RETRY_DELAY;
                limits_retry_at = Some(at);
                save_due = Some(save_due.map_or(at, |due| due.min(at)));
            }
        }
        // Then the interface hears how they stand, once the record is
        // kept: a wrong PIN is counted on flash before it is shown, and
        // until then the interface goes on showing the last kept view.
        #[cfg(feature = "limits")]
        if limits_retry_at.is_none() {
            tell_limits(session, rt.device(), limits_entry, &mut limits_told);
        }
        if core::mem::take(&mut snapshot_settled) {
            rt.snapshot.done.signal(());
        }
        // PROP_MAC_BACKHAUL is session-scoped but its routing lives in
        // the mux, which nothing inside the session can reach. Mirroring
        // it here rather than pushing it from each write is what keeps
        // the two agreeing across every path that moves it—a host's
        // write, an attach that discards session state, a CMD_RST off
        // the mesh. The store is a relaxed atomic, so doing it every
        // iteration costs nothing.
        crate::radio_mux::MUX_MODE.set_backhaul(session.backhaul());
        // The host key moves on a host's write, a host replacement, and a
        // reset off the mesh alike; one compare covers them all.
        sync_hosted(session, &mut hosted_synced, &mut env);
        // An answer or a publication this iteration discarded for a host
        // that was not reading is a frame owed and not sent: the session
        // ends (spec §A Link That Stops Reading).
        if let Some((transport, generation)) = arbitration.destination() {
            if rt.out.take_owed_lost(transport) {
                end_host_session(
                    session,
                    rt.out,
                    transport,
                    SessionEndReason::OwedFrameDiscarded,
                );
            }
            // The notice goes out only when the transport has room, and
            // stays owed otherwise: a host that has stopped reading is
            // told once it reads again, ahead of anything else.
            let mut notice = [0u8; 8];
            if let Some(len) = session.session_end_notice(&mut notice)
                && rt.out.offer(transport, generation, &notice[..len])
            {
                session.session_end_notice_taken();
            }
        }
        // The same for an application wired to the device's own interface.
        #[cfg(feature = "uart-link")]
        if let Some(link) = rt.device {
            if link.take_owed_lost() {
                session.end_device_session(SessionEndReason::OwedFrameDiscarded);
            }
            let mut notice = [0u8; 8];
            if let Some(len) = session.device_session_end_notice(&mut notice)
                && link.offer(&notice[..len])
            {
                session.device_session_end_notice_taken();
            }
        }
        // What moved under a call that had its own frame to emit, paid
        // here for the same reason: by now it goes to everyone listening,
        // not to an administrator's one-frame exchange.
        if session.take_owed_publications(&mut |frame: &[u8]| emitter.push(frame)) {
            emitter
                .flush(&mut ReplySink::host(&arbitration, &rt, session))
                .await;
        }
        // Last, so whatever this pass changed about who receives—a host
        // that started listening, a session that started over—already
        // counts, and anything owed the host went ahead of it.
        #[cfg(feature = "node-msg")]
        deliver_node_msgs(session, &arbitration, &rt);
    }
}

#[cfg(test)]
#[path = "driver_boot_tests.rs"]
mod boot_tests;

#[cfg(test)]
mod ble_reply_tests {
    use super::*;
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;

    #[test]
    fn only_last_ble_response_carries_revocation_fence() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let mut sink = ReplySink::Transport {
                destination: Some((Transport::Ble, 17)),
                out: &out,
                device: None,
            };
            let mut emitter = Emitter::new();
            emitter.push(b"prior");
            emitter.push(b"clear response");
            emitter.finish_ble_wipe = true;
            emitter.flush(&mut sink).await;
            let earlier = out.ble.try_receive().unwrap();
            let final_reply = out.ble.try_receive().unwrap();
            assert!(!earlier.finish_ble_wipe);
            assert!(final_reply.finish_ble_wipe);
            assert_eq!(final_reply.generation, 17);
            assert_eq!(&final_reply.frame[..], b"clear response");
            emitter.push(b"later");
            emitter.flush(&mut sink).await;
            assert!(!out.ble.try_receive().unwrap().finish_ble_wipe);
        });
    }
    #[test]
    fn wired_and_admin_responses_do_not_wait_for_ble_transmission() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let mut emitter = Emitter::new();
            emitter.push(b"clear response");
            emitter.finish_ble_wipe = true;
            emitter
                .flush(&mut ReplySink::Transport {
                    destination: Some((Transport::Usb, 1)),
                    out: &out,
                    device: None,
                })
                .await;
            assert!(!out.wired.try_receive().unwrap().finish_ble_wipe);
            assert!(out.ble.try_receive().is_err());
            let mut reply = AdminFrame::new();
            emitter.push(b"clear response");
            emitter
                .flush(&mut ReplySink::<NoopRawMutex>::Admin {
                    reply: &mut reply,
                    destination: None,
                    out: &out,
                    device: None,
                })
                .await;
            assert_eq!(&reply[..], b"clear response");
        });
    }
}

#[cfg(test)]
mod stalled_host_tests {
    use super::*;
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;

    fn ledger() -> &'static StatsLedger {
        Box::leak(Box::new(StatsLedger::new()))
    }

    /// Fill the wired transport's queue, as a host that stopped reading
    /// leaves it.
    fn full(out: &TransportChannels<NoopRawMutex>) {
        while out
            .wired
            .try_send(OutFrame {
                finish_ble_wipe: false,
                completion: None,
                generation: 1,
                frame: heapless::Vec::new(),
            })
            .is_ok()
        {}
    }

    fn usb(out: &TransportChannels<NoopRawMutex>) -> ReplySink<'_, NoopRawMutex> {
        ReplySink::Transport {
            destination: Some((Transport::Usb, 1)),
            out,
            device: None,
        }
    }

    #[test]
    fn a_live_reception_never_waits_for_a_host_that_is_not_reading() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let stats = ledger();
            full(&out);
            let mut emitter = Emitter::new();
            emitter.stats = Some(stats);
            emitter.live = true;
            emitter.push(b"heard");
            let started = Instant::now();
            assert!(!emitter.flush(&mut usb(&out)).await);
            assert!(Instant::now() - started < Duration::from_secs(1));
            assert_eq!(stats.get(Counter::HostRxDropped), 1);
            assert_eq!(stats.get(Counter::HostOutDropped), 0);
            // A dropped reception says nothing about the host's replies,
            // and is not a frame the host was owed.
            assert!(!out.stalled(Transport::Usb).load(Ordering::Relaxed));
            assert!(!out.take_owed_lost(Transport::Usb));
        });
    }

    #[test]
    fn a_discarded_answer_is_owed_and_ends_the_session() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            full(&out);
            out.stalled(Transport::Usb).store(true, Ordering::Relaxed);
            let mut emitter = Emitter::new();
            emitter.push(b"answer");
            assert!(!emitter.flush(&mut usb(&out)).await);
            assert!(out.take_owed_lost(Transport::Usb));
            assert!(!out.take_owed_lost(Transport::Usb), "taken once");
            assert!(!out.take_owed_lost(Transport::Ble));

            // The notice waits for room rather than for the host, and
            // taking it ends the stall.
            assert!(!out.offer(Transport::Usb, 1, b"notice"));
            out.wired.try_receive().unwrap();
            assert!(out.offer(Transport::Usb, 1, b"notice"));
            assert!(!out.stalled(Transport::Usb).load(Ordering::Relaxed));
        });
    }

    #[test]
    fn a_close_request_is_taken_once_and_cleared_by_an_attach() {
        let out = TransportChannels::<NoopRawMutex>::new();
        out.request_close(Transport::Ble);
        assert!(!out.take_close_request(Transport::Usb));
        assert!(out.take_close_request(Transport::Ble));
        assert!(!out.take_close_request(Transport::Ble));
        out.request_close(Transport::Ble);
        out.attached(Transport::Ble);
        assert!(!out.take_close_request(Transport::Ble));
    }

    #[test]
    fn a_host_that_stops_reading_is_waited_for_once() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let stats = ledger();
            full(&out);
            let mut emitter = Emitter::new();
            emitter.stats = Some(stats);

            // A reply waits out its deadline, then the host is stalled.
            emitter.completion = Some(crate::reply_completion::ReplyCompletion::begin(
                Instant::now() + Duration::from_millis(20),
            ));
            emitter.push(b"answer");
            assert!(!emitter.flush(&mut usb(&out)).await);
            assert!(out.stalled(Transport::Usb).load(Ordering::Relaxed));

            // While it stays stalled, nothing waits for it.
            emitter.push(b"publication");
            let started = Instant::now();
            assert!(!emitter.flush(&mut usb(&out)).await);
            assert!(Instant::now() - started < Duration::from_secs(1));
            assert_eq!(stats.get(Counter::HostOutDropped), 2);

            // Once it takes a frame, it is served again.
            out.wired.try_receive().unwrap();
            emitter.push(b"next answer");
            assert!(emitter.flush(&mut usb(&out)).await);
            assert!(!out.stalled(Transport::Usb).load(Ordering::Relaxed));
            assert_eq!(stats.get(Counter::HostOutDropped), 2);
        });
    }

    #[cfg(feature = "device-link")]
    fn publication() -> std::vec::Vec<u8> {
        let mut buf = [0u8; 16];
        let len =
            umsh_ulcp::frame::prop_is(&mut buf, 0, umsh_ulcp::ids::prop::DEV_NAME, b"x").unwrap();
        buf[..len].to_vec()
    }

    /// An application on a wire is served as a host is: what it was owed
    /// and not sent ends its session, and what does not fit while it is
    /// stalled is discarded at once.
    #[cfg(feature = "uart-link")]
    #[test]
    fn a_wire_that_stops_reading_owes_what_it_was_not_sent() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let link = DeviceLink::<NoopRawMutex>::wire();
            while link.offer(b"queued") {}
            link.stalled.store(true, Ordering::Relaxed);
            let mut emitter = Emitter::new();
            emitter.push(b"answer");
            emitter.push(&publication());
            let started = Instant::now();
            emitter
                .flush(&mut ReplySink::Device {
                    link: &link,
                    destination: None,
                    out: &out,
                })
                .await;
            emitter.push(&publication());
            emitter
                .flush(&mut ReplySink::Transport {
                    destination: None,
                    out: &out,
                    device: Some(&link),
                })
                .await;
            assert!(Instant::now() - started < Duration::from_secs(1));
            assert!(link.take_owed_lost());
            assert!(!link.take_owed_lost(), "taken once");

            // The notice waits for room rather than for the reader, and
            // taking it ends the stall.
            assert!(!link.offer(b"notice"));
            assert_eq!(&link.next_frame().await[..], b"queued");
            assert!(link.offer(b"notice"));
            assert!(!link.stalled.load(Ordering::Relaxed));
        });
    }

    /// A wire that has not yet refused output for long is waited for.
    #[cfg(feature = "uart-link")]
    #[test]
    fn a_wire_is_waited_for_until_it_reads() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let link = DeviceLink::<NoopRawMutex>::wire();
            while link.offer(b"queued") {}
            let mut emitter = Emitter::new();
            emitter.push(&publication());
            let mut sink = ReplySink::Transport {
                destination: None,
                out: &out,
                device: Some(&link),
            };
            let reader = async {
                embassy_time::Timer::after_millis(20).await;
                link.next_frame().await
            };
            embassy_futures::join::join(emitter.flush(&mut sink), reader).await;
            assert!(!link.take_owed_lost());
            assert!(!link.stalled.load(Ordering::Relaxed));
        });
    }

    /// A built-in interface hears that publications were dropped, and
    /// nothing about it ends a session.
    #[cfg(feature = "device-link")]
    #[test]
    fn a_built_in_interface_hears_an_overrun() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let link = DeviceLink::<NoopRawMutex>::new();
            let mut emitter = Emitter::new();
            for _ in 0..=DEVICE_LINK_DEPTH {
                emitter.push(&publication());
                emitter
                    .flush(&mut ReplySink::Transport {
                        destination: None,
                        out: &out,
                        device: Some(&link),
                    })
                    .await;
            }
            #[cfg(feature = "uart-link")]
            assert!(!link.take_owed_lost());
            for _ in 0..DEVICE_LINK_DEPTH {
                assert!(matches!(link.try_receive(), Some(DeviceFrame::Frame(_))));
            }
            assert!(matches!(link.try_receive(), Some(DeviceFrame::Overrun)));
            assert!(link.try_receive().is_none());
        });
    }
}

#[cfg(all(test, feature = "device-link"))]
mod mirror_tests {
    use super::*;
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use umsh_ulcp::frame::{self, Frame, PropPayload};
    use umsh_ulcp::ids::prop;

    fn told(frame: &[u8]) -> (u8, u32, std::vec::Vec<u8>) {
        let parsed = Frame::parse(frame).unwrap();
        assert_eq!(parsed.command(), Some(umsh_ulcp::frame::Cmd::PropIs));
        let payload = PropPayload::parse(parsed.payload).unwrap();
        (parsed.header.tid(), payload.key, payload.value.to_vec())
    }

    /// A multi-set's answer is told one property at a time, without the
    /// status that closed it, and only to the listeners that did not ask.
    #[test]
    fn a_multi_set_is_told_property_by_property() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let link = DeviceLink::<NoopRawMutex>::new();
            let mut answer = [0u8; 64];
            let mut writer = frame::prop_are(&mut answer, 3).unwrap();
            writer.write_entry(prop::PHY_LORA_SF, &[9]).unwrap();
            writer.write_entry(prop::PHY_TX_POWER, &[20]).unwrap();
            writer.write_status_entry(Status::INVALID_ARGUMENT).unwrap();
            let len = writer.finish();

            let mut emitter = Emitter::new();
            emitter.mirror = true;
            emitter.push(&answer[..len]);
            emitter
                .flush(&mut ReplySink::Device {
                    link: &link,
                    destination: Some((Transport::Usb, 1)),
                    out: &out,
                })
                .await;
            assert_eq!(
                told(&out.wired.try_receive().unwrap().frame),
                (0, prop::PHY_LORA_SF, vec![9])
            );
            assert_eq!(
                told(&out.wired.try_receive().unwrap().frame),
                (0, prop::PHY_TX_POWER, vec![20])
            );
            assert!(out.wired.try_receive().is_err());
            let Some(DeviceFrame::Frame(asked)) = link.try_receive() else {
                panic!("the interface was not answered");
            };
            assert_eq!(&asked[..], &answer[..len]);
            assert!(link.try_receive().is_none());
        });
    }

    /// An administrator's change reaches the attached host and the
    /// device's own interface; its answer goes back across the mesh alone.
    #[test]
    fn an_administrators_change_reaches_both_listeners() {
        embassy_futures::block_on(async {
            let out = TransportChannels::<NoopRawMutex>::new();
            let link = DeviceLink::<NoopRawMutex>::new();
            let mut answer = [0u8; 32];
            let len = frame::prop_is(&mut answer, 0, prop::DEV_NAME, b"Relay").unwrap();
            let mut reply = AdminFrame::new();
            let mut emitter = Emitter::new();
            emitter.mirror = true;
            emitter.push(&answer[..len]);
            emitter
                .flush(&mut ReplySink::Admin {
                    reply: &mut reply,
                    destination: Some((Transport::Ble, 1)),
                    out: &out,
                    device: Some(&link),
                })
                .await;
            assert_eq!(&reply[..], &answer[..len]);
            assert_eq!(
                told(&out.ble.try_receive().unwrap().frame),
                (0, prop::DEV_NAME, b"Relay".to_vec())
            );
            let Some(DeviceFrame::Frame(published)) = link.try_receive() else {
                panic!("the interface was not told");
            };
            assert_eq!(told(&published), (0, prop::DEV_NAME, b"Relay".to_vec()));
        });
    }
}
