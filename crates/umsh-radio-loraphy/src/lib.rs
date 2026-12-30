//! lora-phy-backed LoRa radio driver implementing `umsh_hal::Radio`.
//!
//! Works with any chip that implements `lora_phy::mod_traits::RadioKind`
//! (SX126x, LR11xx, etc.). Per-board parameters (frequency, modulation,
//! preamble, TCXO, RF switch) are supplied by the caller—this crate
//! only owns the RX/TX state machine.
//!
//! # Architecture
//!
//! Two concurrent actors share a [`Channels`] bundle:
//!
//! 1. **[`runner`]**—an Embassy task that owns the `lora_phy::LoRa` instance.
//!    It loops between continuous RX and TX: when a TX request arrives on the
//!    TX channel it exits RX, transmits, signals the result, then re-enters RX.
//!    A request that arrives while a frame may still be arriving—within
//!    [`rx_busy_window_ms`] of the last preamble IRQ—is refused with
//!    [`TxError::CadTimeout`] instead of tearing down the reception: the
//!    channel is busy either way, and the MAC already backs off and retries
//!    on that error.
//!
//! 2. **[`LoraphyRadio`]**—a lightweight handle used by the MAC coordinator.
//!    It borrows `&'static Channels` for `transmit()` (sends request, awaits
//!    result signal) and `poll_receive()` (non-blocking probe of the RX channel
//!    with waker registration via `AtomicWaker`).
//!
//! # Usage
//!
//! ```ignore
//! use umsh_radio_loraphy::{Channels, LoraphyRadio};
//! use embassy_sync::blocking_mutex::raw::ThreadModeRawMutex;
//!
//! static RADIO_CH: Channels<ThreadModeRawMutex, 4, 2> = Channels::new();
//! // Spawn runner(lora, &RADIO_CH, mdltn, rx_pkt, tx_pkt, power_dbm, stats, clock).
//! // Pass LoraphyRadio::new(&RADIO_CH, t_frame_ms) to the MAC.
//! ```

#![no_std]
#![allow(async_fn_in_trait)]

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};
use core::task::{Context, Poll};

use embassy_futures::select::{Either, select};
use embassy_sync::{
    blocking_mutex::raw::RawMutex, channel::Channel, mutex::Mutex, signal::Signal,
    waitqueue::AtomicWaker,
};
use heapless::Vec;
use lora_phy::{
    LoRa, RxMode,
    mod_params::{
        Bandwidth, CodingRate, DutyCycleParams, ModulationParams, PacketParams, PacketStatus,
        RadioError, SpreadingFactor,
    },
    mod_traits::{IrqState, RadioKind},
};
use umsh_hal::{ACK_TIMING_PREAMBLE_SYMBOLS, AckTiming, Clock, RxInfo, RxOrigin, Snr, TxOptions};
pub use umsh_hal::{CadPolicy, TxError};
/// The vetted PHY profiles, re-exported so a board crate that depends
/// only on this one can name a profile without a manifest entry.
pub use umsh_ulcp::profiles;
use umsh_ulcp::profiles::PhyProfile;
use umsh_ulcp::rx_gain::RxGains;
use umsh_ulcp::stats::{Counter, StatsLedger};

pub mod either;
pub mod front_end;
pub mod irq_stats;
pub mod probe;
pub mod rx_gain;
pub mod temperature;
pub use either::EitherRadioKind;
use irq_stats::{RX_IRQ_STATS, RxIrq, RxIrqTracker};
pub use rx_gain::RxGain;
use temperature::{NoTemperature, TemperatureSensor};

/// The preamble length an SX126x or LR11xx receiver is configured for: the
/// 32 symbols UMSH transmits.
///
/// The chip restarts its detection periodically, by this length, so the
/// SX1262 datasheet (6.1.1.1) wants it equal to the sender's, or the longest
/// expected where senders vary. Set shorter, the chip detects one preamble
/// repeatedly.
pub const RX_PREAMBLE_SYMBOLS: u16 = 32;

/// What a board's firmware needs to know about the radio it found: the
/// host-visible model and limits, and the receive setting that suits
/// the chip. A board with one possible chip has one of these as a
/// constant; a board that probes returns the one for what answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioProfile {
    /// `PROP_DEV_MODEL`: the board, and the chip when the board ships
    /// with more than one.
    pub model: &'static str,
    pub min_tx_power_dbm: i8,
    pub max_tx_power_dbm: i8,
    /// Chip tunable range. Wider than any one module's matching
    /// network—the operator is responsible for staying legal and for
    /// what the antenna path can actually radiate.
    pub freq_khz_min: u32,
    pub freq_khz_max: u32,
    /// RX packet-parameter preamble length; see [`profile_params`].
    pub rx_preamble_symbols: u16,
    /// How the chip behaves in duty-cycled RX, or `None` if it cannot.
    pub duty_cycle: Option<DutyCycleTiming>,
    /// `PROP_PHY_RX_GAINS`, and which of them the board starts with. The
    /// radio's [`RxGain`] has to have the same settings.
    pub rx_gains: RxGains,
}

impl RadioProfile {
    /// An SX1262: its PA's −9..22 dBm.
    pub const fn sx1262(model: &'static str) -> Self {
        Self {
            model,
            min_tx_power_dbm: -9,
            max_tx_power_dbm: 22,
            freq_khz_min: 150_000,
            freq_khz_max: 960_000,
            rx_preamble_symbols: RX_PREAMBLE_SYMBOLS,
            duty_cycle: Some(DutyCycleTiming::SX126X),
            rx_gains: boosted(rx_gain::SX126X_SETTINGS),
        }
    }

    /// Preamble duty cycling with the chip's own timing, or continuous RX if
    /// it cannot duty-cycle.
    pub const fn duty_cycled_rx(&self) -> RxStrategy {
        match self.duty_cycle {
            Some(timing) => RxStrategy::PreambleDutyCycle {
                detect_symbols: DETECT_SYMBOLS,
                timing,
            },
            None => RxStrategy::Continuous,
        }
    }

    /// An LR11xx transmitting on its sub-GHz high-power PA (−9..22 dBm
    /// in the driver).
    pub const fn lr11xx_hp(model: &'static str) -> Self {
        Self {
            model,
            min_tx_power_dbm: -9,
            max_tx_power_dbm: 22,
            freq_khz_min: 150_000,
            freq_khz_max: 960_000,
            rx_preamble_symbols: RX_PREAMBLE_SYMBOLS,
            duty_cycle: Some(DutyCycleTiming::LR11XX),
            rx_gains: boosted(rx_gain::LR11XX_SETTINGS),
        }
    }
}

/// The gains of a chip with nothing ahead of it, which starts with its
/// highest.
pub const fn boosted(settings: &'static [i8]) -> RxGains {
    RxGains::new(settings, settings[settings.len() - 1])
}

/// Tally a reception the demodulator rejected on CRC.
///
/// A board with no ledger passes `None` and the counting costs nothing.
fn note_bad_crc(stats: Option<&'static StatsLedger>) {
    if let Some(stats) = stats {
        stats.bump(Counter::RxBadCrc);
    }
}

/// Time allowed beyond a maximum-length frame's airtime before a chip
/// operation outside a transmit is presumed wedged. A sound chip finishes
/// any of these operations in milliseconds; the limit is a whole frame
/// time anyway, because a late reset costs only the frame on the air, and
/// one that cuts off a slow but healthy chip could cost every frame.
const CHIP_OP_SLACK_MS: u64 = 250;

/// How long a receiver just started runs before its RSSI is read.
const RSSI_SETTLE_MS: u64 = 5;

/// The limit for a chip operation with no modulation to size it by:
/// putting a disabled radio to sleep, and the reset itself.
const IDLE_CHIP_OP_LIMIT_MS: u64 = 1_000;

/// Reset and cold-start a chip that stopped doing what it was told, and
/// count it. The reset is bounded too: a chip it does not revive is left
/// for the next operation's limit to find, a limit's length later, not
/// retried in a loop.
async fn reset_radio<RK, DLY, C>(
    lora: &mut LoRa<RK, DLY>,
    clock: &C,
    stats: Option<&'static StatsLedger>,
) where
    RK: RadioKind,
    DLY: embedded_hal_async::delay::DelayNs,
    C: Clock,
{
    if let Some(stats) = stats {
        stats.bump(Counter::RadioResets);
    }
    let deadline_ms = clock.now_ms().saturating_add(IDLE_CHIP_OP_LIMIT_MS);
    let _ = select(
        lora.init(),
        core::future::poll_fn(|cx| clock.poll_delay_until(cx, deadline_ms)),
    )
    .await;
}

/// Run one chip operation, or reset the chip if it has not finished
/// within `$limit_ms`. Evaluates to `Some` of the operation's result, or
/// `None` after a reset.
///
/// Every lora-phy command waits on BUSY with no limit of its own, so a
/// chip that holds BUSY high parks whatever awaited it, and the runner
/// along with it. Cancelling an operation part-way is only safe because
/// the reset that follows discards the state it left behind.
macro_rules! chip_op {
    ($lora:ident, $clock:expr, $stats:expr, $limit_ms:expr, $op:expr) => {{
        let deadline_ms = $clock.now_ms().saturating_add($limit_ms);
        let outcome = select(
            $op,
            core::future::poll_fn(|cx| $clock.poll_delay_until(cx, deadline_ms)),
        )
        .await;
        match outcome {
            Either::First(result) => Some(result),
            Either::Second(()) => {
                reset_radio(&mut $lora, &$clock, $stats).await;
                None
            }
        }
    }};
}

/// Maximum SX1262 LoRa payload: 255 bytes.
pub const MAX_PAYLOAD: usize = 255;

// ─── Frame types ─────────────────────────────────────────────────────────────

/// A received frame plus signal metadata.
pub struct RxFrame {
    pub data: Vec<u8, MAX_PAYLOAD>,
    pub info: RxInfo,
}

/// A queued transmit request from the MAC to the runner task.
pub struct TxRequest {
    /// Chosen by the requester and echoed with the result (see
    /// [`Channels::tx_done`]), so a requester that stopped waiting for
    /// one transmit cannot take its result as the next one's.
    pub id: u32,
    pub data: Vec<u8, MAX_PAYLOAD>,
    /// Per-frame TX power override in dBm; `None` uses the runner's
    /// configured power.
    pub power_dbm: Option<i32>,
    /// Channel-activity-detection policy applied by the runner before
    /// keying up. A busy channel completes the request with
    /// [`TxError::CadTimeout`] instead of transmitting.
    pub cad: CadPolicy,
}

// ─── Channels ────────────────────────────────────────────────────────────────

/// A latest-wins hand-off: what embassy-sync's `Signal` does, in a form a
/// `static` can hold in `.bss`.
///
/// A `Signal` whose payload has a niche starts in a non-zero state, since
/// its empty state borrows that niche, so a `static` holding one lands in
/// `.data` and costs its whole size in flash. A `Channel` initializes to
/// all zeros.
pub struct LatestSlot<M: RawMutex, T>(Channel<M, T, 1>);

impl<M: RawMutex, T> LatestSlot<M, T> {
    pub const fn new() -> Self {
        Self(Channel::new())
    }

    /// Store `value`, replacing any that has not been taken, and wake the
    /// waiter.
    ///
    /// The clear and the send take the lock separately, so a value
    /// signaled from an interrupt between them would win over this one.
    pub fn signal(&self, value: T) {
        self.0.clear();
        let _ = self.0.try_send(value);
    }

    /// Wait for a value and take it.
    // Returns the future rather than being `async fn`, to save a state machine.
    pub fn wait(&self) -> impl Future<Output = T> + '_ {
        self.0.receive()
    }

    /// Take the value, if there is one.
    pub fn try_take(&self) -> Option<T> {
        self.0.try_receive().ok()
    }

    /// Discard any value that has not been taken.
    pub fn reset(&self) {
        self.0.clear();
    }
}

impl<M: RawMutex, T> Default for LatestSlot<M, T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared state between [`LoraphyRadio`] and [`runner`]. Place in a `static`.
///
/// - `M`: raw mutex type (e.g. `ThreadModeRawMutex` for single-core Embassy).
/// - `RX`: depth of the receive queue.
/// - `TX`: depth of the transmit-request queue.
pub struct Channels<M: RawMutex, const RX: usize, const TX: usize> {
    pub rx: Channel<M, RxFrame, RX>,
    pub tx: Channel<M, TxRequest, TX>,
    /// The result of a transmit, under its request's [`TxRequest::id`].
    /// Wait for one with [`completion`](Self::completion).
    pub tx_done: LatestSlot<M, (u32, Result<(), TxError<RadioError>>)>,
    pub rx_waker: AtomicWaker,
    /// The spreading factor [`device_runner`] last configured the chip
    /// with, or zero before it has configured one.
    spreading_factor: AtomicU8,
    /// The rest of what that configuration's airtime depends on: the
    /// bandwidth in hertz, the coding rate's denominator, and the
    /// transmit preamble in symbols.
    bandwidth_hz: AtomicU32,
    coding_rate_denom: AtomicU8,
    preamble_symbols: AtomicU16,
    next_tx_id: AtomicU32,
}

impl<M: RawMutex, const RX: usize, const TX: usize> Channels<M, RX, TX> {
    pub const fn new() -> Self {
        Self {
            rx: Channel::new(),
            tx: Channel::new(),
            tx_done: LatestSlot::new(),
            rx_waker: AtomicWaker::new(),
            spreading_factor: AtomicU8::new(0),
            bandwidth_hz: AtomicU32::new(0),
            coding_rate_denom: AtomicU8::new(0),
            preamble_symbols: AtomicU16::new(0),
            next_tx_id: AtomicU32::new(0),
        }
    }

    /// Record the modulation the chip was just configured with, which is
    /// what a [`LoraphyRadio`] over this bundle prices frames by.
    pub fn note_modulation(
        &self,
        spreading_factor: u8,
        bandwidth_hz: u32,
        coding_rate_denom: u8,
        preamble_symbols: u16,
    ) {
        self.bandwidth_hz.store(bandwidth_hz, Ordering::Relaxed);
        self.coding_rate_denom
            .store(coding_rate_denom, Ordering::Relaxed);
        self.preamble_symbols
            .store(preamble_symbols, Ordering::Relaxed);
        // Last: the others are read only once this one is set.
        self.spreading_factor
            .store(spreading_factor, Ordering::Relaxed);
    }

    /// Take on the modulation `real` was last configured with.
    ///
    /// Only the bundle [`device_runner`] serves is told the modulation. A
    /// multiplexer that fans that bundle out to others calls this for each
    /// of them.
    pub fn adopt_modulation_of(&self, real: &Self) {
        self.note_modulation(
            real.spreading_factor.load(Ordering::Relaxed),
            real.bandwidth_hz.load(Ordering::Relaxed),
            real.coding_rate_denom.load(Ordering::Relaxed),
            real.preamble_symbols.load(Ordering::Relaxed),
        );
    }

    /// A fresh [`TxRequest::id`], for a requester that keeps no numbering
    /// of its own.
    pub fn next_tx_id(&self) -> u32 {
        self.next_tx_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Runner side: report the result of the transmit `request` asked for.
    pub fn complete(&self, request: &TxRequest, result: Result<(), TxError<RadioError>>) {
        self.tx_done.signal((request.id, result));
    }

    /// The result of the transmit whose request carried `id`. A result
    /// for any other request, such as one whose requester stopped waiting,
    /// is discarded.
    pub async fn completion(&self, id: u32) -> Result<(), TxError<RadioError>> {
        loop {
            let (done, result) = self.tx_done.wait().await;
            if done == id {
                return result;
            }
        }
    }
}

impl<M: RawMutex, const RX: usize, const TX: usize> Default for Channels<M, RX, TX> {
    fn default() -> Self {
        Self::new()
    }
}

// ─── LoraphyRadio ────────────────────────────────────────────────────────────

/// Implements `umsh_hal::Radio` over the shared [`Channels`].
///
/// The actual TX power and modulation params live on the `runner` side (it
/// owns the `LoRa` driver). This handle only carries:
///   - the channel pair used to talk to the runner,
///   - the frame time to report before the runner has configured a
///     modulation; after that it follows the modulation in use.
pub struct LoraphyRadio<M: RawMutex + 'static, const RX: usize, const TX: usize> {
    ch: &'static Channels<M, RX, TX>,
    t_frame_ms: u32,
}

impl<M: RawMutex + 'static, const RX: usize, const TX: usize> LoraphyRadio<M, RX, TX> {
    /// `t_frame_ms` stands in until the runner has a modulation; compute it
    /// with [`airtime_ms`] for the one the device starts on.
    pub fn new(ch: &'static Channels<M, RX, TX>, t_frame_ms: u32) -> Self {
        Self { ch, t_frame_ms }
    }
}

impl<M: RawMutex + 'static, const RX: usize, const TX: usize> umsh_hal::Radio
    for LoraphyRadio<M, RX, TX>
{
    type Error = RadioError;

    async fn transmit(
        &mut self,
        data: &[u8],
        options: TxOptions,
    ) -> Result<(), TxError<Self::Error>> {
        let mut frame_data: Vec<u8, MAX_PAYLOAD> = Vec::new();
        frame_data
            .extend_from_slice(data)
            .map_err(|_| TxError::Io(RadioError::PayloadSizeUnexpected(data.len())))?;
        let id = self.ch.next_tx_id();
        self.ch
            .tx
            .send(TxRequest {
                id,
                data: frame_data,
                power_dbm: options.power_dbm.map(i32::from),
                cad: options.cad,
            })
            .await;
        self.ch.completion(id).await
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<RxInfo, Self::Error>> {
        // Fast path: frame already in queue.
        if let Ok(frame) = self.ch.rx.try_receive() {
            return Poll::Ready(Ok(copy_frame(frame, buf)));
        }
        // Register waker then double-check to close the TOCTOU race between
        // the try_receive above and the runner pushing a frame.
        self.ch.rx_waker.register(cx.waker());
        if let Ok(frame) = self.ch.rx.try_receive() {
            return Poll::Ready(Ok(copy_frame(frame, buf)));
        }
        Poll::Pending
    }

    fn max_frame_size(&self) -> usize {
        MAX_PAYLOAD
    }

    /// A maximum-size frame at the modulation the runner is using, so the
    /// MAC's timing follows a change of modulation.
    fn t_frame_ms(&self) -> u32 {
        self.airtime_ms(MAX_PAYLOAD)
    }

    fn airtime_ms(&self, len: usize) -> u32 {
        // Priced at the transmit preamble, the only one known here; a
        // sender using another is off by a few symbols.
        match self.ch.spreading_factor.load(Ordering::Relaxed) {
            // Nothing configured yet, so nothing was received either.
            0 => self.t_frame_ms,
            sf => umsh_ulcp::airtime::lora_airtime_ms_with_preamble(
                sf,
                self.ch.bandwidth_hz.load(Ordering::Relaxed),
                self.ch.coding_rate_denom.load(Ordering::Relaxed),
                len,
                self.ch.preamble_symbols.load(Ordering::Relaxed),
            ),
        }
    }

    fn spreading_factor(&self) -> Option<u8> {
        match self.ch.spreading_factor.load(Ordering::Relaxed) {
            0 => None,
            sf => Some(sf),
        }
    }

    fn ack_timing(&self) -> AckTiming {
        match self.ch.spreading_factor.load(Ordering::Relaxed) {
            0 => AckTiming::from_t_frame_ms(self.t_frame_ms),
            sf => {
                let (d_ack_ms, deadline_ms) = umsh_ulcp::airtime::lora_ack_timing_ms(
                    sf,
                    self.ch.bandwidth_hz.load(Ordering::Relaxed),
                    self.ch.coding_rate_denom.load(Ordering::Relaxed),
                );
                AckTiming {
                    d_ack_ms,
                    deadline_ms,
                    long_preamble: self.ch.preamble_symbols.load(Ordering::Relaxed)
                        >= ACK_TIMING_PREAMBLE_SYMBOLS,
                }
            }
        }
    }
}

/// Copy a received frame into a caller-provided buffer, truncating if the
/// caller's buffer is smaller than the frame.
fn copy_frame(frame: RxFrame, buf: &mut [u8]) -> RxInfo {
    let n = frame.data.len().min(buf.len());
    buf[..n].copy_from_slice(&frame.data[..n]);
    frame.info
}

/// Package a frame the radio received over the air with its packet status
/// and the time, on the runner's clock, its reception ended.
fn air_rx_frame(payload: &[u8], status: PacketStatus, rx_end_ms: u64) -> RxFrame {
    let mut data: Vec<u8, MAX_PAYLOAD> = Vec::new();
    let _ = data.extend_from_slice(payload);
    let info = RxInfo {
        len: payload.len(),
        rssi: status.rssi,
        snr: Snr::from_quarter_db_steps(status.snr_quarter_db),
        lqi: None,
        origin: RxOrigin::Air,
        buffered: None,
        rx_end_ms: Some(rx_end_ms),
    };
    RxFrame { data, info }
}

// ─── Runner ──────────────────────────────────────────────────────────────────

/// Preamble length, in symbols, assumed for a sender when sizing
/// [`rx_busy_window_ms`]: the longest any current profile transmits
/// (MeshCore's 32 at SF7–SF8; it sends 16 at SF9–SF12). A device runner
/// whose own TX preamble is longer assumes that instead.
pub const RX_BUSY_PREAMBLE_SYMBOLS: u16 = 32;

/// How long a detected preamble keeps the channel busy, in milliseconds.
///
/// The on-air time of a maximum-length frame measured from the start of
/// its preamble: `sender_preamble` symbols (at least
/// [`RX_BUSY_PREAMBLE_SYMBOLS`]), sync word, header, and a
/// [`MAX_PAYLOAD`]-byte payload at the receiver's spreading factor,
/// bandwidth, and coding rate. The chip raises its preamble IRQ somewhere
/// inside the preamble (or, for a valid header, later still), so any frame
/// that IRQ belongs to has ended by the time this window has elapsed from
/// it.
///
/// Explicit header and CRC are assumed, as the runners configure them;
/// both only lengthen a frame, so the bound also covers a sender without
/// them. Low-data-rate optimization is assumed for every symbol longer
/// than 16 ms, a superset of each supported chip's own rule. The coding
/// rate is the receiver's: an explicit header would let a sender pick a
/// slower one, but every profile fixes it.
pub fn rx_busy_window_ms(mdltn: &ModulationParams, sender_preamble: u16) -> u32 {
    longest_frame_ms(mdltn, mdltn.coding_rate, sender_preamble)
}

/// [`rx_busy_window_ms`] for a sender at `coding_rate`.
fn longest_frame_ms(
    mdltn: &ModulationParams,
    coding_rate: CodingRate,
    sender_preamble: u16,
) -> u32 {
    umsh_ulcp::airtime::lora_airtime_ms_with_preamble(
        sf_value(mdltn.spreading_factor) as u8,
        bw_value_hz(mdltn.bandwidth),
        coding_rate.denom() as u8,
        MAX_PAYLOAD,
        sender_preamble.max(RX_BUSY_PREAMBLE_SYMBOLS),
    )
}

/// The receive-busy gate: whether a TX request must be refused because a
/// frame may still be arriving.
///
/// A preamble IRQ arms a deadline one [`rx_busy_window_ms`] out, and TX
/// requests are refused with [`TxError::CadTimeout`] until it passes.
/// Refusing without touching the radio keeps the in-flight frame
/// receivable—tearing down RX for the CAD gate would lose it, and the
/// gate would report busy anyway. The runners start a fresh gate each
/// time they re-prepare RX (after a completed frame, a CRC failure, an
/// error, or a TX), which disarms it.
///
/// The chip raises no IRQ when a detected preamble turns out to be noise,
/// so an armed gate can go stale. Once the deadline passes, no frame that
/// preamble could have started is still on the air, and the next request
/// falls through to the radio's own CAD.
#[derive(Clone, Copy, Debug)]
struct RxBusyGate {
    window_ms: u32,
    busy_until_ms: Option<u64>,
}

impl RxBusyGate {
    const fn new(window_ms: u32) -> Self {
        Self {
            window_ms,
            busy_until_ms: None,
        }
    }

    /// Note a preamble IRQ at `now_ms`. Every IRQ re-arms from its own
    /// time: each is fresh evidence of a frame on the air, and a real frame
    /// that follows a noise detection must not inherit the earlier deadline.
    fn arm(&mut self, now_ms: u64) {
        self.busy_until_ms = Some(now_ms.saturating_add(u64::from(self.window_ms)));
    }

    /// Whether a frame may still be arriving at `now_ms`.
    fn is_busy(&self, now_ms: u64) -> bool {
        self.busy_until_ms.is_some_and(|until| now_ms < until)
    }
}

/// Time allowed beyond twice a frame's airtime before its transmit is
/// presumed lost. It absorbs the work around the frame that airtime does
/// not price: the CAD symbols, image calibration on a band change, and
/// the TCXO's start-up.
const TX_DEADLINE_SLACK_MS: u64 = 250;

/// How far ahead of the check an immediate acknowledgment is judged
/// against its deadline ([`CadPolicy::SkipUntil`]): the preamble starts only
/// after `prepare_for_tx` has put the chip in standby, set its parameters,
/// and written the frame over SPI, and the reception the deadline counts
/// from was stamped only once its RX-done interrupt was served.
const IMMEDIATE_TX_SETUP_MS: u64 = 2;

/// Execute one transmit request: CAD gate (listen-before-talk) per the
/// request's [`CadPolicy`], then transmit.
///
/// `CadPolicy::RetryFor` is intentionally handled as a single gate, like
/// `Gate`: the MAC coordinator already owns retry pacing by backing off on
/// [`TxError::CadTimeout`] and re-queueing the frame.
///
/// The CAD gate and the transmit together get twice the frame's airtime
/// plus [`TX_DEADLINE_SLACK_MS`]. A chip that refuses a command raises no
/// IRQ, so without a limit one refused `SetTx` parks the runner, and every
/// radio client behind it, for good. When the deadline passes the attempt
/// is abandoned and the chip reset and cold-started, which also restores
/// any configuration a fault cleared (an SX126x reporting XOSC_START_ERR
/// drops its TCXO mode), and the request fails with
/// [`RadioError::TransmitTimeout`].
///
/// Otherwise NOT cancel-safe (`cad`, `prepare_for_tx`, and `tx` must
/// all run to completion or be followed by a reset)—call outside any
/// `select` branch, like the TX arm it replaces.
async fn perform_tx<RK, DLY, C>(
    lora: &mut LoRa<RK, DLY>,
    clock: &C,
    stats: Option<&'static StatsLedger>,
    mdltn: &ModulationParams,
    tx_pkt: &mut PacketParams,
    default_power_dbm: i32,
    tx_req: &TxRequest,
) -> Result<(), TxError<RadioError>>
where
    RK: RadioKind,
    DLY: embedded_hal_async::delay::DelayNs,
    C: Clock,
{
    let airtime_ms = umsh_ulcp::airtime::lora_airtime_ms_with_preamble(
        sf_value(mdltn.spreading_factor) as u8,
        bw_value_hz(mdltn.bandwidth),
        mdltn.coding_rate.denom() as u8,
        tx_req.data.len(),
        tx_pkt.preamble_length,
    );
    let deadline_ms = clock
        .now_ms()
        .saturating_add(2 * u64::from(airtime_ms) + TX_DEADLINE_SLACK_MS);
    let attempt = async {
        // An immediate acknowledgment that could not begin by its
        // deadline senses the channel like any other frame.
        if !tx_req
            .cad
            .skips_cad_at(clock.now_ms().saturating_add(IMMEDIATE_TX_SETUP_MS))
        {
            let busy = async {
                lora.prepare_for_cad(mdltn).await?;
                lora.cad(mdltn).await
            }
            .await
            .map_err(TxError::Io)?;
            if busy {
                return Err(TxError::CadTimeout);
            }
        }
        let power = tx_req.power_dbm.unwrap_or(default_power_dbm);
        async {
            lora.prepare_for_tx(mdltn, tx_pkt, power, &tx_req.data)
                .await?;
            lora.tx().await
        }
        .await
        .map_err(TxError::Io)
    };
    let expired = core::future::poll_fn(|cx| clock.poll_delay_until(cx, deadline_ms));
    match select(attempt, expired).await {
        Either::First(result) => result,
        Either::Second(()) => {
            reset_radio(lora, clock, stats).await;
            Err(TxError::Io(RadioError::TransmitTimeout))
        }
    }
}

/// First pause after the radio refuses to start listening.
const ARM_BACKOFF_MIN_MS: u64 = 10;
/// Longest pause between attempts to start listening.
const ARM_BACKOFF_MAX_MS: u64 = 1_000;

/// The pause before the runner next tries to put a radio that refused
/// into RX: [`ARM_BACKOFF_MIN_MS`], doubling on each consecutive failure
/// up to [`ARM_BACKOFF_MAX_MS`], and back to the minimum once an attempt
/// succeeds. Without it, a chip that answers every attempt with an error
/// keeps the runner re-arming at full speed and starves everything else
/// it serves.
struct ArmBackoff {
    next_ms: u64,
}

impl ArmBackoff {
    const fn new() -> Self {
        Self {
            next_ms: ARM_BACKOFF_MIN_MS,
        }
    }

    fn reset(&mut self) {
        self.next_ms = ARM_BACKOFF_MIN_MS;
    }

    /// The deadline for this failure's pause, lengthening the next one.
    fn deadline(&mut self, now_ms: u64) -> u64 {
        let delay = self.next_ms;
        self.next_ms = (delay * 2).min(ARM_BACKOFF_MAX_MS);
        now_ms.saturating_add(delay)
    }
}

/// Serve everything asked of a runner whose radio is not listening, until
/// `deadline_ms` passes (`None`) or new settings arrive (`Some`). With no
/// deadline, only settings end the wait.
///
/// Nothing that arrives meanwhile is left waiting: a transmit is refused
/// with [`TxError::CadTimeout`]—the one transmit error the MAC sheds and
/// retries without tearing down its pump—an RSSI sample fails, and a
/// temperature reading reports none, without touching the chip. `ctl` is
/// `None` for [`runner`], which has no control handle and serves only
/// transmits.
async fn serve_idle<M, C, const RX: usize, const TX: usize>(
    ch: &Channels<M, RX, TX>,
    ctl: Option<&DeviceControl<M>>,
    clock: &C,
    deadline_ms: Option<u64>,
) -> Option<DeviceSettings>
where
    M: RawMutex,
    C: Clock,
{
    use embassy_futures::select::{Either4, select4};

    loop {
        let elapsed = async {
            match deadline_ms {
                Some(at) => core::future::poll_fn(|cx| clock.poll_delay_until(cx, at)).await,
                None => core::future::pending().await,
            }
        };
        let settings = async {
            match ctl {
                Some(ctl) => ctl.settings.wait().await,
                None => core::future::pending().await,
            }
        };
        let request = async {
            match ctl {
                Some(ctl) => select(ctl.rssi_req.wait(), ctl.temperature_req.wait()).await,
                None => core::future::pending().await,
            }
        };
        match select4(elapsed, ch.tx.receive(), settings, request).await {
            Either4::First(()) => return None,
            Either4::Second(request) => ch.complete(&request, Err(TxError::CadTimeout)),
            Either4::Third(new_settings) => return Some(new_settings),
            Either4::Fourth(Either::First(id)) => {
                if let Some(ctl) = ctl {
                    ctl.rssi_resp.signal((id, Err(())));
                }
            }
            Either4::Fourth(Either::Second(id)) => {
                // Keep a disabled radio asleep, including during the
                // enable-to-RX transition or a configuration failure.
                if let Some(ctl) = ctl {
                    ctl.temperature_resp.signal((id, None));
                }
            }
        }
    }
}

/// Stand in for [`device_runner`] on a board whose radio did not come up,
/// until `until_ms` passes (forever with `None`).
///
/// The device stays reachable over USB and BLE either way. What this adds
/// is that nothing asked of the radio waits for an answer that would never
/// come: a transmit is refused as a busy channel, an RSSI sample fails,
/// a temperature reading reports none, and new settings are taken and
/// held, so a runner started later begins from them (see
/// [`DeviceControl::latest`]). A shutdown is acknowledged at once, because
/// there is no chip to put to sleep.
pub async fn serve_absent<M, C, const RX: usize, const TX: usize>(
    ch: &Channels<M, RX, TX>,
    ctl: &DeviceControl<M>,
    clock: &C,
    until_ms: Option<u64>,
) where
    M: RawMutex,
    C: Clock,
{
    loop {
        if ctl.shutdown_requested() {
            ctl.shutdown_complete();
        }
        if serve_idle(ch, Some(ctl), clock, until_ms).await.is_none() {
            return;
        }
    }
}

/// How long one attempt at [`bring_up`] may take. A sound chip initializes
/// in tens of milliseconds; every lora-phy command waits on BUSY with no
/// limit of its own, so one that holds BUSY high would otherwise hang the
/// attempt.
const BRING_UP_LIMIT_MS: u64 = 2_000;
/// The pause after [`bring_up`]'s first failed attempt, doubling after each
/// further one up to [`BRING_UP_RETRY_MAX_MS`].
const BRING_UP_RETRY_MIN_MS: u64 = 2_000;
const BRING_UP_RETRY_MAX_MS: u64 = 300_000;

/// Initialize a radio built with `LoRa::uninitialized`, trying again on a
/// lengthening backoff until it comes up, and serve what is asked of the
/// radio as [`serve_absent`] does while it is down. Run before
/// [`device_runner`], in the same task.
///
/// Each attempt starts with the chip's reset, so one cut short by its
/// limit leaves nothing for the next to trip over. `failed` hears each
/// failure: the radio's error, or `None` for an attempt that ran out of
/// time. After a [`shutdown`](DeviceControl::shutdown) nothing touches the
/// chip again; this serves requests and never returns.
pub async fn bring_up<RK, DLY, M, C, const RX: usize, const TX: usize>(
    lora: &mut LoRa<RK, DLY>,
    ch: &Channels<M, RX, TX>,
    ctl: &DeviceControl<M>,
    clock: &C,
    mut failed: impl FnMut(Option<RadioError>),
) where
    RK: RadioKind,
    DLY: embedded_hal_async::delay::DelayNs,
    M: RawMutex,
    C: Clock,
{
    let mut pause_ms = BRING_UP_RETRY_MIN_MS;
    loop {
        if ctl.shutdown_requested() {
            serve_absent(ch, ctl, clock, None).await;
        }
        let deadline_ms = clock.now_ms().saturating_add(BRING_UP_LIMIT_MS);
        let limit = core::future::poll_fn(|cx| clock.poll_delay_until(cx, deadline_ms));
        match select(lora.init(), limit).await {
            Either::First(Ok(())) => return,
            Either::First(Err(error)) => failed(Some(error)),
            Either::Second(()) => failed(None),
        }
        let retry_ms = clock.now_ms().saturating_add(pause_ms);
        serve_absent(ch, ctl, clock, Some(retry_ms)).await;
        pause_ms = (pause_ms * 2).min(BRING_UP_RETRY_MAX_MS);
    }
}

/// Background loop: owns the `lora_phy::LoRa` instance, switches between
/// continuous RX and TX as requests arrive. Never returns.
///
/// Wrap this in a `#[embassy_executor::task]` in the binary crate so the
/// concrete monomorphisation is visible to the linker.
///
/// `clock` times the receive-busy gate (see [`rx_busy_window_ms`]) and
/// each transmit's deadline.
///
/// # Cancellation safety
///
/// `wait_for_irq` is the only `await` point that may be cancelled freely
/// (it just awaits a DIO edge and is safe to drop). Every other chip
/// operation—`process_irq_event`, `get_rx_result`, `prepare_for_tx`, `tx`,
/// and the rest—runs outside any `select` branch except its own limit,
/// and the chip is reset after the limit cancels one: a cancelled SPI
/// exchange otherwise leaves the radio in a state from which the next
/// command hangs forever (lora-phy explicitly warns against dropping
/// `process_irq_event` futures). The convenience `lora.rx()` helper
/// internally calls `complete_rx`/`process_irq_event`, so it is **not**
/// safe inside a `select` either; we hand-roll the IRQ loop here to keep
/// cancellation pinned to `wait_for_irq` and the limits.
#[allow(clippy::too_many_arguments)]
pub async fn runner<RK, DLY, M, C, const RX: usize, const TX: usize>(
    mut lora: LoRa<RK, DLY>,
    ch: &'static Channels<M, RX, TX>,
    mdltn: ModulationParams,
    rx_pkt: PacketParams,
    mut tx_pkt: PacketParams,
    power_dbm: i32,
    stats: Option<&'static StatsLedger>,
    clock: C,
) -> !
where
    RK: RadioKind,
    DLY: embedded_hal_async::delay::DelayNs,
    M: RawMutex,
    C: Clock,
{
    let mut rx_buf = [0u8; MAX_PAYLOAD];
    let rx_busy_window = rx_busy_window_ms(&mdltn, tx_pkt.preamble_length);
    let op_limit_ms = u64::from(rx_busy_window) + CHIP_OP_SLACK_MS;
    let mut backoff = ArmBackoff::new();

    'outer: loop {
        let armed = chip_op!(lora, clock, stats, op_limit_ms, async {
            lora.prepare_for_rx(RxMode::Continuous, &mdltn, &rx_pkt)
                .await?;
            lora.start_rx().await
        });
        if !matches!(armed, Some(Ok(()))) {
            let deadline = backoff.deadline(clock.now_ms());
            serve_idle(ch, None, &clock, Some(deadline)).await;
            continue;
        }
        backoff.reset();

        // Inner loop: stay in continuous RX, handling partial-packet IRQs
        // (PreambleReceived) without re-preparing. Break back to the outer
        // loop to re-prepare RX after a completed frame, an error, or a TX.
        let mut rx_gate = RxBusyGate::new(rx_busy_window);
        loop {
            match select(lora.wait_for_irq(), ch.tx.receive()).await {
                Either::First(Ok(())) => {
                    // A frame ended when its IRQ fired, before the bus
                    // traffic that reads it out.
                    let irq_ms = clock.now_ms();
                    // process_irq_event is NOT cancel-safe—it runs to
                    // completion or to its limit, after which the chip is
                    // reset. The public method passes clear_interrupts=false
                    // (unlike complete_rx's internal call), so we explicitly
                    // clear afterwards or DIO1 stays latched high on LR1110.
                    let Some(irq_result) = chip_op!(lora, clock, stats, op_limit_ms, async {
                        let irq_result = lora.process_irq_event().await;
                        let _ = lora.clear_irq_status().await;
                        irq_result
                    }) else {
                        continue 'outer;
                    };

                    match irq_result {
                        Ok(Some(IrqState::Done)) => {
                            if let Some(Ok((len, status))) = chip_op!(
                                lora,
                                clock,
                                stats,
                                op_limit_ms,
                                lora.get_rx_result(&rx_pkt, &mut rx_buf)
                            ) {
                                let frame = air_rx_frame(&rx_buf[..len as usize], status, irq_ms);
                                if ch.rx.try_send(frame).is_ok() {
                                    ch.rx_waker.wake();
                                }
                            }
                            continue 'outer; // re-prepare RX for the next frame
                        }
                        Ok(Some(IrqState::PreambleReceived)) => {
                            rx_gate.arm(clock.now_ms()); // gate TX until the frame resolves
                            continue;
                        }
                        Ok(_) => continue, // no-op IRQ: stay in RX
                        // A failed payload CRC lands here, and this is the
                        // only place it can be caught: repeaters cannot check
                        // a MIC or a signature, so a corrupt frame that gets
                        // past this point is forwarded, and its damaged bytes
                        // give it a duplicate-cache identity no node in the
                        // mesh has seen. The frame is dropped and RX
                        // re-prepared; the bytes are left unread—but it is
                        // counted, because a climbing CRC tally beside a flat
                        // packet count is the signature of interference and
                        // is otherwise invisible from anywhere above here.
                        Err(RadioError::CrcError) => {
                            note_bad_crc(stats);
                            continue 'outer;
                        }
                        // Everything else is the driver or the bus failing,
                        // not the air. Counting it as a bad CRC would put
                        // SPI trouble in a column an operator reads as
                        // interference.
                        Err(_) => continue 'outer,
                    }
                }
                Either::First(Err(_)) => {
                    // The IRQ line itself failed. Pause as for a failed
                    // arm, rather than re-arming into the same failure.
                    let deadline = backoff.deadline(clock.now_ms());
                    serve_idle(ch, None, &clock, Some(deadline)).await;
                    continue 'outer;
                }
                Either::Second(tx_req) => {
                    // A reception is in flight: refuse instead of tearing down
                    // RX for the CAD gate (which would lose the frame and
                    // report busy anyway). The MAC treats this like any other
                    // busy verdict and retries after backoff.
                    if rx_gate.is_busy(clock.now_ms()) {
                        ch.complete(&tx_req, Err(TxError::CadTimeout));
                        continue;
                    }
                    // TX is also NOT cancel-safe—run the CAD gate and
                    // prepare_for_tx + tx outside any select, bounded by
                    // its own deadline.
                    let result = perform_tx(
                        &mut lora,
                        &clock,
                        stats,
                        &mdltn,
                        &mut tx_pkt,
                        power_dbm,
                        &tx_req,
                    )
                    .await;
                    ch.complete(&tx_req, result);
                    continue 'outer; // chip is left in standby—re-prepare RX
                }
            }
        }
    }
}

// ─── ULCP device runner ──────────────────────────────────────────────────────

/// Radio settings applied at runtime by the ULCP session.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeviceSettings {
    pub enabled: bool,
    pub freq_hz: u32,
    pub sf: SpreadingFactor,
    pub bw: Bandwidth,
    pub cr: CodingRate,
    pub power_dbm: i32,
    /// Duty-cycle RX, on a chip whose runner was given the means to. RX is
    /// still continuous for a while after traffic; see [`RxStrategy`].
    pub duty_cycled_rx: bool,
    /// The receive gain to use, or `None` to leave it as it is.
    pub rx_gain_db: Option<i8>,
}

/// Control handle for [`device_runner`]: latest-wins settings updates and
/// on-demand instantaneous-RSSI sampling. Place in a `static` next to the
/// [`Channels`].
pub struct DeviceControl<M: RawMutex> {
    settings: Signal<M, DeviceSettings>,
    /// The settings last applied, for a runner that starts after they were.
    latest: embassy_sync::blocking_mutex::Mutex<M, core::cell::Cell<Option<DeviceSettings>>>,
    rssi_req: Signal<M, u32>,
    rssi_resp: Signal<M, (u32, Result<i16, ()>)>,
    rssi_sequence: AtomicU32,
    /// Held across one RSSI request and its answer, so a second caller
    /// cannot replace the first one's request while it waits.
    rssi_turn: Mutex<M, ()>,
    temperature_req: Signal<M, u32>,
    temperature_resp: Signal<M, (u32, Option<u16>)>,
    temperature_sequence: AtomicU32,
    /// [`rssi_turn`](Self::rssi_turn)'s counterpart for temperature.
    temperature_turn: Mutex<M, ()>,
    shutdown: AtomicBool,
    shutdown_done: Signal<M, ()>,
}

impl<M: RawMutex> DeviceControl<M> {
    pub const fn new() -> Self {
        Self {
            settings: Signal::new(),
            latest: embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None)),
            rssi_req: Signal::new(),
            rssi_resp: Signal::new(),
            rssi_sequence: AtomicU32::new(0),
            rssi_turn: Mutex::new(()),
            temperature_req: Signal::new(),
            temperature_resp: Signal::new(),
            temperature_sequence: AtomicU32::new(0),
            temperature_turn: Mutex::new(()),
            shutdown: AtomicBool::new(false),
            shutdown_done: Signal::new(),
        }
    }

    /// Put the radio into chip sleep and stop the runner.
    ///
    /// Terminal, and meant for the board's own power-off path: the
    /// runner parks forever once it observes this, so nothing after it
    /// can transmit or receive. The SX1262 keeps its own supply while
    /// the host MCU is in deep sleep, so skipping this would leave the
    /// chip receiving and dominate the sleeping board's current draw.
    ///
    /// The flag is what the runner acts on; the settings signal only
    /// exists to break it out of RX so it can look.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.settings.signal(DeviceSettings {
            enabled: false,
            freq_hz: profiles::DEFAULT.freq_khz * 1_000,
            sf: SpreadingFactor::_7,
            bw: Bandwidth::_125KHz,
            cr: CodingRate::_4_5,
            power_dbm: 0,
            duty_cycled_rx: false,
            rx_gain_db: None,
        });
    }

    /// Wait until the runner has stopped touching the radio and its bus.
    /// Call after `shutdown`, before removing a switched radio supply.
    pub async fn wait_shutdown(&self) {
        self.shutdown_done.wait().await;
    }

    /// Apply new settings. The runner picks them up at its next await
    /// point and rebuilds modulation/packet params.
    pub fn apply(&self, settings: DeviceSettings) {
        self.latest.lock(|latest| latest.set(Some(settings)));
        self.settings.signal(settings);
    }

    /// The settings last [applied](Self::apply), if any.
    pub fn latest(&self) -> Option<DeviceSettings> {
        self.latest.lock(core::cell::Cell::get)
    }

    /// An instantaneous-RSSI sample from the runner, in dBm. `Err(())`
    /// means the read failed at the radio, or there is no radio. Only
    /// meaningful while the radio is in RX (i.e. enabled).
    ///
    /// Callers take turns, and the caller bounds the wait; canceling it
    /// leaves the runner free to finish its bus work. A late answer to a
    /// canceled request cannot satisfy a later one.
    #[allow(
        clippy::result_unit_err,
        reason = "public API; there is one way to fail, and its doc names it"
    )]
    pub async fn sample_rssi(&self) -> Result<i16, ()> {
        let _turn = self.rssi_turn.lock().await;
        let id = self.rssi_sequence.fetch_add(1, Ordering::Relaxed);
        self.rssi_resp.reset();
        self.rssi_req.signal(id);
        loop {
            let (reply_id, sample) = self.rssi_resp.wait().await;
            if reply_id == id {
                return sample;
            }
        }
    }

    /// A fresh temperature reading. Callers take turns, and the caller
    /// bounds this wait; canceling it leaves the runner free to finish bus
    /// work. A late response from a canceled request cannot satisfy a
    /// later get.
    pub async fn sample_temperature(&self) -> Option<u16> {
        if self.shutdown.load(Ordering::Acquire) {
            return None;
        }
        let _turn = self.temperature_turn.lock().await;
        let id = self.temperature_sequence.fetch_add(1, Ordering::Relaxed);
        self.temperature_resp.reset();
        self.temperature_req.signal(id);
        loop {
            let (reply_id, value) = self.temperature_resp.wait().await;
            if reply_id == id {
                return value;
            }
        }
    }

    /// Runner side, for a runner other than [`device_runner`]: wait for
    /// the next thing asked of the radio. A runner with no LoRa chip
    /// behind it serves the same control this way.
    pub async fn next_request(&self) -> ControlRequest {
        match select(
            self.settings.wait(),
            select(self.rssi_req.wait(), self.temperature_req.wait()),
        )
        .await
        {
            Either::First(settings) => ControlRequest::Settings(settings),
            Either::Second(Either::First(id)) => ControlRequest::Rssi(id),
            Either::Second(Either::Second(id)) => ControlRequest::Temperature(id),
        }
    }

    /// Runner side: the sample a [`ControlRequest::Rssi`] asked for, under
    /// the request's own id, or `Err(())` where there is none to take.
    pub fn answer_rssi(&self, id: u32, sample: Result<i16, ()>) {
        self.rssi_resp.signal((id, sample));
    }

    /// Runner side: the reading a [`ControlRequest::Temperature`] asked
    /// for, under the request's own id.
    pub fn answer_temperature(&self, id: u32, value: Option<u16>) {
        self.temperature_resp.signal((id, value));
    }

    /// Runner side: whether [`shutdown`](Self::shutdown) was asked for.
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    /// Runner side: the radio has stopped, as
    /// [`wait_shutdown`](Self::wait_shutdown) waits to hear.
    pub fn shutdown_complete(&self) {
        self.shutdown_done.signal(());
    }
}

/// What a [`DeviceControl`] asks of its runner.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ControlRequest {
    /// New settings to run with.
    Settings(DeviceSettings),
    /// An instantaneous RSSI sample, answered with
    /// [`DeviceControl::answer_rssi`] under this id.
    Rssi(u32),
    /// A temperature reading, answered with
    /// [`DeviceControl::answer_temperature`] under this id.
    Temperature(u32),
}

impl<M: RawMutex> Default for DeviceControl<M> {
    fn default() -> Self {
        Self::new()
    }
}

// ─── RX strategy ─────────────────────────────────────────────────────────────

/// How the runner keeps the radio listening between frames.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RxStrategy {
    /// The chip sits in continuous RX. Works on every supported radio;
    /// costs the chip's full RX current around the clock.
    Continuous,
    /// `SetRxDutyCycle` preamble sniffing: the chip's own
    /// sequencer alternates short RX windows with sleep, sized against
    /// the sender's TX preamble so no frame is missed (see
    /// [`duty_cycle_rx_mode`] for the sizing rule). The MCU sees exactly
    /// the same DIO1 IRQs as in continuous mode.
    ///
    /// The runner listens continuously for a while after each transmit,
    /// reception, and transmit refused by a busy channel. More frames are
    /// likely then, and may overlap. Only one window may catch a preamble,
    /// so a collision with part of it is more likely to lose the frame, and
    /// it may be detected so late that a transmit's channel check interrupts
    /// the frame.
    ///
    /// Only for an SX126x or LR11xx, each with its own `timing`. An SX127x
    /// rejects it with
    /// `DutyCycleUnsupported` at RX setup, so the runner never gets it
    /// listening—SX127x boards must pass [`RxStrategy::Continuous`].
    ///
    /// `detect_symbols` is how much of a preamble one window must hold for
    /// the chip to detect it. It sizes the windows only: the preamble
    /// length the receiver is configured for is the runner's `rx_preamble`,
    /// which the SX126x datasheet (6.1.1.1) wants equal to the sender's.
    PreambleDutyCycle {
        detect_symbols: u16,
        timing: DutyCycleTiming,
    },
}

/// How a chip family behaves in duty-cycled RX, where it bears on sizing the
/// windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DutyCycleTiming {
    /// Time the chip is deaf in each cycle beyond the sleep itself: the
    /// TCXO's start-up, and about 1 ms for saving and restoring its context
    /// and locking the PLL. The first part mirrors each lora-phy driver's
    /// `BRD_TCXO_WAKEUP_TIME`, which it does not export.
    wake_us: u32,
    /// Whether detecting a preamble stops the RX timer. If not, it restarts
    /// the timer at twice the window plus the sleep, and the header must
    /// arrive before that runs out.
    detection_stops_timer: bool,
}

impl DutyCycleTiming {
    /// The TCXO start-up falls between the sleep and the window (SX1262
    /// datasheet 13.1.7), and lora-phy sets `SetStopRxTimerOnPreamble`.
    pub const SX126X: Self = Self {
        wake_us: 5_000 + 1_000,
        detection_stops_timer: true,
    };
    /// Its counterpart to `SetStopRxTimerOnPreamble` has no effect in this
    /// mode (LR1121 user manual 7.2.6). The manual does not say where the
    /// TCXO start-up falls; this takes the SX126x's placement.
    pub const LR11XX: Self = Self {
        wake_us: 10_000 + 1_000,
        detection_stops_timer: false,
    };
}

/// Preamble symbols one window must hold for an SX126x or LR11xx to detect a
/// preamble.
const DETECT_SYMBOLS: u16 = 8;

/// One [`DutyCycleParams`] unit is 15.625 µs (24-bit registers).
const DUTY_CYCLE_UNIT_NS: u64 = 15_625;

/// Symbols from the end of a preamble to the end of the header: the sync
/// word's 4.25, or 6.25 at SF5 and SF6, and the header's 8, rounded up.
const SYNC_AND_HEADER_SYMS: u64 = 15;

/// Symbols at the start of each window allowed for the receiver to settle.
const SETTLE_SYMS: u64 = 2;

/// The least time RX stays continuous after a transmit, in milliseconds.
const CONTINUOUS_AFTER_TX_MIN_MS: u64 = 5_000;
/// The same in maximum-length frames, for the slower modulations: enough for
/// a neighbor to forward the frame after the longest contention delay.
const CONTINUOUS_AFTER_TX_FRAMES: u64 = 5;
/// How long RX stays continuous after a reception, in maximum-length frames:
/// a repeater's contention delay, and a competing forward.
const CONTINUOUS_AFTER_RX_FRAMES: u64 = 2;

/// When duty-cycled RX may resume after traffic (see
/// [`RxStrategy::PreambleDutyCycle`]).
#[derive(Clone, Copy, Debug)]
struct ContinuousHold {
    t_frame_ms: u64,
    until_ms: u64,
}

impl ContinuousHold {
    /// No hold yet. `t_frame_ms` is the airtime of a maximum-length frame.
    const fn new(t_frame_ms: u32) -> Self {
        Self {
            t_frame_ms: t_frame_ms as u64,
            until_ms: 0,
        }
    }

    /// Note a transmit that ended, or was refused by a busy channel, at
    /// `now_ms`.
    fn note_tx(&mut self, now_ms: u64) {
        self.extend(
            now_ms,
            (CONTINUOUS_AFTER_TX_FRAMES * self.t_frame_ms).max(CONTINUOUS_AFTER_TX_MIN_MS),
        );
    }

    /// Note a frame, intact or not, that ended at `now_ms`.
    fn note_rx(&mut self, now_ms: u64) {
        self.extend(now_ms, CONTINUOUS_AFTER_RX_FRAMES * self.t_frame_ms);
    }

    /// A shorter hold never cuts a longer one short.
    fn extend(&mut self, now_ms: u64, hold_ms: u64) {
        self.until_ms = self.until_ms.max(now_ms.saturating_add(hold_ms));
    }

    fn is_held(&self, now_ms: u64) -> bool {
        now_ms < self.until_ms
    }
}

/// Pick the RX mode for duty-cycled listening at the given modulation.
///
/// `detect_symbols` preamble symbols must land in one window, wherever the
/// preamble starts. The window is that many symbols, one for alignment, and
/// [`SETTLE_SYMS`]. A preamble that starts too late to be detected in one
/// window has lost fewer than `detect_symbols + 1` symbols to it, so the
/// chip may then be deaf for
/// `tx_preamble - 2 * detect_symbols - 1 - SETTLE_SYMS` symbols and still
/// hear enough of it in the next. The sleep timer gets that less the chip's
/// wake-up, which is deaf time too.
///
/// Where a detection restarts the RX timer instead of stopping it, the window
/// is lengthened until a whole preamble and header fit in the restarted timer.
///
/// Falls back to continuous RX when that leaves no sleep, or when a window
/// overflows the chip's 24-bit timers.
pub fn duty_cycle_rx_mode(
    sf: SpreadingFactor,
    bw: Bandwidth,
    detect_symbols: u16,
    tx_preamble: u16,
    timing: DutyCycleTiming,
) -> RxMode {
    let det = u64::from(detect_symbols);
    // Symbol duration in nanoseconds: t_sym = 2^SF / BW.
    let t_sym_ns = (1u64 << sf_value(sf)) * 1_000_000_000 / bw_value_hz(bw) as u64;
    let deaf_syms = u64::from(tx_preamble).saturating_sub(2 * det + 1 + SETTLE_SYMS);
    let sleep_ns = (deaf_syms * t_sym_ns).saturating_sub(u64::from(timing.wake_us) * 1_000);
    let mut rx_ns = (det + 1 + SETTLE_SYMS) * t_sym_ns;
    if !timing.detection_stops_timer {
        let to_header_ns = (u64::from(tx_preamble) + SYNC_AND_HEADER_SYMS) * t_sym_ns;
        rx_ns = rx_ns.max(to_header_ns.saturating_sub(sleep_ns).div_ceil(2));
    }
    let rx_time = rx_ns / DUTY_CYCLE_UNIT_NS;
    let sleep_time = sleep_ns / DUTY_CYCLE_UNIT_NS;
    if rx_time > 0x00FF_FFFF || sleep_time > 0x00FF_FFFF || sleep_time == 0 {
        return RxMode::Continuous;
    }
    RxMode::DutyCycle(DutyCycleParams {
        rx_time: rx_time as u32,
        sleep_time: sleep_time as u32,
    })
}

/// Convert a bandwidth in Hz (the ULCP representation)
/// to the lora-phy enum. Returns `None` for unsupported values.
pub fn bandwidth_from_hz(hz: u32) -> Option<Bandwidth> {
    Some(match hz {
        7_810 => Bandwidth::_7KHz,
        10_420 => Bandwidth::_10KHz,
        15_630 => Bandwidth::_15KHz,
        20_830 => Bandwidth::_20KHz,
        31_250 => Bandwidth::_31KHz,
        41_670 => Bandwidth::_41KHz,
        62_500 => Bandwidth::_62KHz,
        125_000 => Bandwidth::_125KHz,
        250_000 => Bandwidth::_250KHz,
        500_000 => Bandwidth::_500KHz,
        _ => return None,
    })
}

/// Convert a numeric spreading factor (5-12) to the lora-phy enum.
pub fn spreading_factor_from_u8(sf: u8) -> Option<SpreadingFactor> {
    Some(match sf {
        5 => SpreadingFactor::_5,
        6 => SpreadingFactor::_6,
        7 => SpreadingFactor::_7,
        8 => SpreadingFactor::_8,
        9 => SpreadingFactor::_9,
        10 => SpreadingFactor::_10,
        11 => SpreadingFactor::_11,
        12 => SpreadingFactor::_12,
        _ => return None,
    })
}

/// Convert a coding-rate denominator (5 for 4/5 .. 8 for 4/8) to the
/// lora-phy enum.
pub fn coding_rate_from_denom(cr: u8) -> Option<CodingRate> {
    Some(match cr {
        5 => CodingRate::_4_5,
        6 => CodingRate::_4_6,
        7 => CodingRate::_4_7,
        8 => CodingRate::_4_8,
        _ => return None,
    })
}

/// Device variant of [`runner`]: same RX/TX state machine, but the
/// modulation parameters, frequency, and power come from an
/// [`DeviceControl`] at runtime instead of being fixed at spawn.
///
/// The radio sleeps until the first enabled settings
/// arrive. While disabled, every TX request is answered at once with
/// [`TxError::CadTimeout`]. The ULCP session rejects its own transmits
/// before they get here, but it is not the only client: the device node
/// keeps beaconing and advertising whatever the radio's state, and a
/// request left unanswered would hold the node's MAC mid-transmit until
/// the radio came back—blocking everything that borrows it, the
/// pre-reboot quiesce included. The busy verdict is the one transmit
/// error the MAC sheds without tearing down its pump.
///
/// `rx_strategy` is how the radio listens between frames while
/// [`DeviceSettings::duty_cycled_rx`] is set, and RX is continuous
/// otherwise. The duty-cycle windows are recomputed from each new set of
/// modulation settings (see [`duty_cycle_rx_mode`]). `clock` times the receive-busy
/// gate, which is likewise resized for each set (see [`rx_busy_window_ms`]),
/// each transmit's deadline, and how long traffic keeps RX continuous.
///
/// Cancellation-safety analysis is identical to [`runner`]: only
/// `wait_for_irq` and the two channel/signal waits are cancelled by the
/// select; every chip operation runs to completion or to its limit, and a
/// reset follows the limit.
#[allow(clippy::too_many_arguments)]
pub async fn device_runner<RK, DLY, M, C, const RX: usize, const TX: usize>(
    lora: LoRa<RK, DLY>,
    ch: &'static Channels<M, RX, TX>,
    ctl: &'static DeviceControl<M>,
    rx_preamble: u16,
    tx_preamble: u16,
    rx_strategy: RxStrategy,
    stats: Option<&'static StatsLedger>,
    clock: C,
) -> !
where
    RK: RadioKind + RxGain,
    DLY: embedded_hal_async::delay::DelayNs,
    M: RawMutex,
    C: Clock,
{
    device_runner_with_temperature(
        lora,
        ch,
        ctl,
        rx_preamble,
        tx_preamble,
        rx_strategy,
        stats,
        clock,
        NoTemperature,
    )
    .await
}

/// [`device_runner`] with a temperature hook executed by the same bus owner.
#[allow(clippy::too_many_arguments)]
pub async fn device_runner_with_temperature<RK, DLY, M, C, T, const RX: usize, const TX: usize>(
    mut lora: LoRa<RK, DLY>,
    ch: &'static Channels<M, RX, TX>,
    ctl: &'static DeviceControl<M>,
    rx_preamble: u16,
    tx_preamble: u16,
    rx_strategy: RxStrategy,
    stats: Option<&'static StatsLedger>,
    clock: C,
    mut temperature: T,
) -> !
where
    RK: RadioKind + RxGain,
    DLY: embedded_hal_async::delay::DelayNs,
    M: RawMutex,
    C: Clock,
    T: TemperatureSensor<RK>,
{
    use embassy_futures::select::{Either4, select4};

    let mut rx_buf = [0u8; MAX_PAYLOAD];
    // Settings applied before this runner started, as when the radio came
    // up late (see `serve_absent`); any applied since arrive by signal.
    // The signal is cleared first, so settings already read here are not
    // applied a second time.
    ctl.settings.reset();
    let mut settings: Option<DeviceSettings> = ctl.latest();
    let mut sleeping = false;
    let mut irq_tracker = RxIrqTracker::new(&RX_IRQ_STATS);

    // Wait for new settings while idle, failing any TX or RSSI request
    // that arrives meanwhile so the requester never hangs. The session
    // gates RSSI reads on `enabled`, but enable→RX is asynchronous (and
    // the params-failure path below idles while the session still
    // believes the radio is enabled), so a request can race into an idle
    // window. Transmits are not gated at all on the node's side.
    async fn wait_settings_while_idle<M: RawMutex, C: Clock, const RX: usize, const TX: usize>(
        ch: &Channels<M, RX, TX>,
        ctl: &DeviceControl<M>,
        clock: &C,
    ) -> DeviceSettings {
        loop {
            if let Some(settings) = serve_idle(ch, Some(ctl), clock, None).await {
                return settings;
            }
        }
    }

    'reconfigure: loop {
        // Idle until we have an enabled configuration.
        let active = loop {
            // Checked here rather than in the selects below because every
            // path that observes new settings passes through this loop:
            // `shutdown` wakes an RX-parked runner with a settings signal,
            // and an already-idle one leaves `wait_settings_while_idle`
            // for the same reason.
            if ctl.shutdown.load(Ordering::Acquire) {
                // A chip reset on the way down is awake again, so it gets a
                // second try at sleep.
                let asleep = sleeping
                    || match chip_op!(
                        lora,
                        clock,
                        stats,
                        IDLE_CHIP_OP_LIMIT_MS,
                        sleep_radio(&mut lora)
                    ) {
                        Some(result) => result.is_ok(),
                        None => matches!(
                            chip_op!(
                                lora,
                                clock,
                                stats,
                                IDLE_CHIP_OP_LIMIT_MS,
                                sleep_radio(&mut lora)
                            ),
                            Some(Ok(()))
                        ),
                    };
                if asleep {
                    ctl.shutdown_done.signal(());
                }
                // A failed shutdown remains unacknowledged; the board's
                // shutdown watchdog can recover rather than claiming success.
                loop {
                    core::future::pending::<()>().await;
                }
            }
            match settings {
                Some(current) if current.enabled => break current,
                _ => {
                    if !sleeping {
                        sleeping = matches!(
                            chip_op!(
                                lora,
                                clock,
                                stats,
                                IDLE_CHIP_OP_LIMIT_MS,
                                sleep_radio(&mut lora)
                            ),
                            Some(Ok(()))
                        );
                    }
                    // No periodic work while disabled. A failed sleep is
                    // retried on the next configuration request.
                    settings = Some(wait_settings_while_idle(ch, ctl, &clock).await);
                }
            }
        };

        // Here and nowhere else: RX restarts below before anything more is
        // read from the chip, so no reading is taken for another gain's.
        if let Some(db) = active.rx_gain_db {
            lora.radio_kind_mut().set_rx_gain(db);
        }

        // Build params for the active settings. The session validates
        // values before applying, so failures here indicate a
        // chip-level rejection: drop back to idle until new settings
        // arrive rather than hot-looping.
        let params = (|| {
            let mdltn =
                lora.create_modulation_params(active.sf, active.bw, active.cr, active.freq_hz)?;
            let rx_pkt = lora.create_rx_packet_params(
                rx_preamble,
                false, // explicit header
                MAX_PAYLOAD as u8,
                true,  // CRC on
                false, // IQ normal
                &mdltn,
            )?;
            let tx_pkt = lora.create_tx_packet_params(tx_preamble, false, true, false, &mdltn)?;
            Ok::<_, RadioError>((mdltn, rx_pkt, tx_pkt))
        })();
        let Ok((mdltn, rx_pkt, mut tx_pkt)) = params else {
            settings = Some(wait_settings_while_idle(ch, ctl, &clock).await);
            continue 'reconfigure;
        };
        ch.note_modulation(
            sf_value(active.sf) as u8,
            bw_value_hz(active.bw),
            active.cr.denom() as u8,
            tx_preamble,
        );
        let rx_busy_window = rx_busy_window_ms(&mdltn, tx_preamble);
        let op_limit_ms = u64::from(rx_busy_window) + CHIP_OP_SLACK_MS;
        // Restarting RX loses a frame still arriving, so unlike the busy
        // window this allows for a sender with the slowest coding rate.
        let slowest_frame_extra_ms = u64::from(
            longest_frame_ms(&mdltn, CodingRate::_4_8, tx_preamble).saturating_sub(rx_busy_window),
        );

        // The mode while no traffic holds RX continuous.
        let idle_rx_mode = match rx_strategy {
            RxStrategy::PreambleDutyCycle {
                detect_symbols,
                timing,
            } if active.duty_cycled_rx => {
                duty_cycle_rx_mode(active.sf, active.bw, detect_symbols, tx_preamble, timing)
            }
            _ => RxMode::Continuous,
        };
        let mut hold = ContinuousHold::new(rx_busy_window);

        let mut backoff = ArmBackoff::new();
        'rx: loop {
            let rx_mode = if hold.is_held(clock.now_ms()) {
                RxMode::Continuous
            } else {
                idle_rx_mode
            };
            // prepare_for_rx wakes a sleeping modem and restores its complete
            // configuration after the cold sleep, including TCXO/RF switches.
            sleeping = false;
            let armed = chip_op!(lora, clock, stats, op_limit_ms, async {
                lora.prepare_for_rx(rx_mode, &mdltn, &rx_pkt).await?;
                lora.start_rx().await
            });
            if !matches!(armed, Some(Ok(()))) {
                let deadline = backoff.deadline(clock.now_ms());
                if let Some(new_settings) = serve_idle(ch, Some(ctl), &clock, Some(deadline)).await
                {
                    settings = Some(new_settings);
                    continue 'reconfigure;
                }
                continue;
            }
            let armed_ms = clock.now_ms();
            backoff.reset();
            irq_tracker.armed();

            let mut rx_gate = RxBusyGate::new(rx_busy_window);
            loop {
                // When to restart RX to put the chip back in its duty cycle.
                // A detection takes it out, and with no frame behind it
                // nothing puts it back. A hold keeps it out until it ends,
                // and then for as long as a frame may be arriving.
                let frame_until_ms = rx_gate
                    .busy_until_ms
                    .map(|until| until.saturating_add(slowest_frame_extra_ms));
                let restart_ms = if idle_rx_mode == RxMode::Continuous {
                    None
                } else if rx_mode == RxMode::Continuous {
                    Some(frame_until_ms.unwrap_or(0).max(hold.until_ms))
                } else {
                    frame_until_ms
                };
                match select4(
                    select(
                        lora.wait_for_irq(),
                        core::future::poll_fn(|cx| match restart_ms {
                            Some(at_ms) => clock.poll_delay_until(cx, at_ms),
                            None => core::task::Poll::Pending,
                        }),
                    ),
                    ch.tx.receive(),
                    ctl.settings.wait(),
                    select(ctl.rssi_req.wait(), ctl.temperature_req.wait()),
                )
                .await
                {
                    Either4::First(Either::Second(())) => continue 'rx,
                    Either4::First(Either::First(Ok(()))) => {
                        let irq_ms = clock.now_ms();
                        // Same discipline as `runner`: process_irq_event
                        // runs to completion or to its limit, then clear
                        // interrupts.
                        let Some(irq_result) = chip_op!(lora, clock, stats, op_limit_ms, async {
                            let irq_result = lora.process_irq_event().await;
                            let _ = lora.clear_irq_status().await;
                            irq_result
                        }) else {
                            continue 'rx;
                        };

                        irq_tracker.irq(
                            match &irq_result {
                                Ok(Some(IrqState::Done)) => RxIrq::Done,
                                Ok(Some(IrqState::PreambleReceived)) => RxIrq::Early,
                                Ok(None) => RxIrq::None,
                                Err(RadioError::CrcError) => RxIrq::CrcError,
                                Err(_) => RxIrq::OtherError,
                            },
                            rx_gate.is_busy(irq_ms),
                        );

                        match irq_result {
                            Ok(Some(IrqState::Done)) => {
                                hold.note_rx(irq_ms);
                                if let Some(Ok((len, status))) = chip_op!(
                                    lora,
                                    clock,
                                    stats,
                                    op_limit_ms,
                                    lora.get_rx_result(&rx_pkt, &mut rx_buf)
                                ) {
                                    let frame =
                                        air_rx_frame(&rx_buf[..len as usize], status, irq_ms);
                                    if ch.rx.try_send(frame).is_ok() {
                                        ch.rx_waker.wake();
                                    }
                                }
                                continue 'rx;
                            }
                            Ok(Some(IrqState::PreambleReceived)) => {
                                rx_gate.arm(clock.now_ms()); // gate TX until the frame resolves
                                continue;
                            }
                            Ok(_) => continue,
                            // See `runner`: a failed payload CRC is only
                            // catchable here, and it is the one radio-level
                            // drop worth a number of its own.
                            Err(RadioError::CrcError) => {
                                hold.note_rx(irq_ms);
                                note_bad_crc(stats);
                                continue 'rx;
                            }
                            Err(_) => continue 'rx,
                        }
                    }
                    Either4::First(Either::First(Err(_))) => {
                        // See `runner`: pause before re-arming.
                        let deadline = backoff.deadline(clock.now_ms());
                        if let Some(new_settings) =
                            serve_idle(ch, Some(ctl), &clock, Some(deadline)).await
                        {
                            settings = Some(new_settings);
                            continue 'reconfigure;
                        }
                        continue 'rx;
                    }
                    Either4::Second(tx_req) => {
                        // A queued frame can be seen before the signal a
                        // shutdown sends. Only one already begun may hold
                        // the shutdown up.
                        if ctl.shutdown_requested() {
                            ch.complete(&tx_req, Err(TxError::CadTimeout));
                            continue 'reconfigure;
                        }
                        // Same RX gate as `runner`: don't tear down an
                        // in-flight reception for the CAD gate.
                        if rx_gate.is_busy(clock.now_ms()) {
                            hold.note_tx(clock.now_ms());
                            ch.complete(&tx_req, Err(TxError::CadTimeout));
                            continue;
                        }
                        let result = perform_tx(
                            &mut lora,
                            &clock,
                            stats,
                            &mdltn,
                            &mut tx_pkt,
                            active.power_dbm,
                            &tx_req,
                        )
                        .await;
                        if matches!(result, Ok(()) | Err(TxError::CadTimeout)) {
                            hold.note_tx(clock.now_ms());
                        }
                        ch.complete(&tx_req, result);
                        continue 'rx;
                    }
                    Either4::Third(new_settings) => {
                        settings = Some(new_settings);
                        continue 'reconfigure;
                    }
                    Either4::Fourth(Either::First(id)) => {
                        // Sample the instantaneous channel RSSI. Like TX,
                        // `get_rssi` runs to completion or to its limit
                        // outside the select (only `wait_for_irq` and the
                        // channel/signal waits are cancel-safe). In
                        // continuous RX the read does not disturb reception,
                        // so we stay in the inner loop. So it is in
                        // duty-cycled RX while a frame may be arriving, since
                        // a detection keeps the chip awake. Otherwise the chip
                        // may be asleep, with no RSSI to read: put it in
                        // continuous RX for the sample, and re-arm afterwards.
                        // Either way the receiver settles first, which one
                        // started a while ago already has.
                        let interrupt = restart_ms.is_none_or(|at_ms| clock.now_ms() >= at_ms)
                            && rx_mode != RxMode::Continuous;
                        let sample = chip_op!(lora, clock, stats, op_limit_ms, async {
                            let started_ms = if interrupt {
                                lora.prepare_for_rx(RxMode::Continuous, &mdltn, &rx_pkt)
                                    .await?;
                                lora.start_rx().await?;
                                clock.now_ms()
                            } else {
                                armed_ms
                            };
                            let settled_ms = started_ms.saturating_add(RSSI_SETTLE_MS);
                            core::future::poll_fn(|cx| clock.poll_delay_until(cx, settled_ms))
                                .await;
                            lora.get_rssi().await
                        });
                        let reset = sample.is_none();
                        ctl.rssi_resp
                            .signal((id, sample.and_then(Result::ok).ok_or(())));
                        if reset || interrupt {
                            continue 'rx;
                        }
                    }
                    Either4::Fourth(Either::Second(id)) => {
                        // Do not interrupt a packet whose preamble arrived.
                        // Report unavailable rather than holding up the get.
                        if rx_gate.is_busy(clock.now_ms()) || !T::SUPPORTED {
                            ctl.temperature_resp.signal((id, None));
                            continue;
                        }
                        let value = chip_op!(lora, clock, stats, op_limit_ms, async {
                            if lora.enter_standby().await.is_ok() {
                                temperature.sample(lora.radio_kind_mut()).await
                            } else {
                                None
                            }
                        });
                        ctl.temperature_resp.signal((id, value.flatten()));
                        continue 'rx;
                    }
                }
            }
        }
    }
}

/// Stop reception before sleeping: SX126x SetSleep requires standby.
/// Run outside selects, bounded only by `chip_op!`. The caller tracks successful sleep so later disabled requests never touch a
/// sleeping chip's BUSY line. Bound transient-error recovery without polling.
async fn sleep_radio<RK: RadioKind, DLY: embedded_hal_async::delay::DelayNs>(
    lora: &mut LoRa<RK, DLY>,
) -> Result<(), RadioError> {
    let mut last_error = RadioError::InvalidRadioMode;
    for _ in 0..3 {
        let result = async {
            lora.enter_standby().await?;
            lora.clear_irq_status().await?;
            lora.sleep(false).await
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

// ─── Parameter builders ───────────────────────────────────────────────────────

/// Build modulation and packet parameters for a vetted PHY profile.
///
/// The private sync word the profiles specify is not set here: it is
/// fixed at `LoRa::new` time by `enable_public_network = false`. CRC is
/// on and IQ normal, matching what MeshCore transmits.
///
/// `rx_preamble_symbols` stays a caller decision because it is a
/// property of the receiving chip rather than the profile:
/// [`RX_PREAMBLE_SYMBOLS`] on an SX126x or LR11xx.
///
/// Returns `(ModulationParams, rx_PacketParams, tx_PacketParams)`.
pub fn profile_params<RK, DLY>(
    lora: &mut LoRa<RK, DLY>,
    profile: &PhyProfile,
    rx_preamble_symbols: u16,
) -> Result<(ModulationParams, PacketParams, PacketParams), RadioError>
where
    RK: RadioKind,
    DLY: embedded_hal_async::delay::DelayNs,
{
    let sf = spreading_factor_from_u8(profile.sf).ok_or(RadioError::UnavailableSpreadingFactor)?;
    let bw = bandwidth_from_hz(profile.bw_hz).ok_or(RadioError::UnavailableBandwidth)?;
    let cr = coding_rate_from_denom(profile.cr_denom).ok_or(RadioError::InvalidConfiguration)?;
    build_params(
        lora,
        sf,
        bw,
        cr,
        profile.freq_khz * 1_000,
        rx_preamble_symbols,
        profile.tx_preamble_symbols,
    )
}

/// Shared helper: build modulation + RX/TX packet params.
///
/// `rx_preamble`: LoRa preamble length configured for RX packet parameters.
/// `tx_preamble`: LoRa preamble length configured for TX packet parameters.
fn build_params<RK, DLY>(
    lora: &mut LoRa<RK, DLY>,
    sf: SpreadingFactor,
    bw: Bandwidth,
    cr: CodingRate,
    frequency_hz: u32,
    rx_preamble: u16,
    tx_preamble: u16,
) -> Result<(ModulationParams, PacketParams, PacketParams), RadioError>
where
    RK: RadioKind,
    DLY: embedded_hal_async::delay::DelayNs,
{
    let mdltn = lora.create_modulation_params(sf, bw, cr, frequency_hz)?;

    let rx_pkt = lora.create_rx_packet_params(
        rx_preamble,
        false, // explicit (variable-length) header
        MAX_PAYLOAD as u8,
        true,  // CRC on
        false, // IQ normal
        &mdltn,
    )?;

    let tx_pkt = lora.create_tx_packet_params(
        tx_preamble,
        false, // explicit header
        true,  // CRC on
        false, // IQ normal
        &mdltn,
    )?;

    Ok((mdltn, rx_pkt, tx_pkt))
}

// ─── Airtime estimate ─────────────────────────────────────────────────────────

/// Conservative upper bound on LoRa on-air time in milliseconds.
///
/// Explicit header, CRC on, CR 4/5, and the transmit preamble of
/// `preamble_symbols`; see
/// [`umsh_ulcp::airtime::lora_airtime_ms_with_preamble`]. Call this with
/// `MAX_PAYLOAD` and the runner's TX preamble to get the worst-case figure
/// for `t_frame_ms`.
pub fn airtime_ms(
    sf: SpreadingFactor,
    bw: Bandwidth,
    payload_bytes: usize,
    preamble_symbols: u16,
) -> u32 {
    umsh_ulcp::airtime::lora_airtime_ms_with_preamble(
        sf_value(sf) as u8,
        bw_value_hz(bw),
        5,
        payload_bytes,
        preamble_symbols,
    )
}

/// The spreading factor as its numeric value (5–12).
fn sf_value(sf: SpreadingFactor) -> u32 {
    match sf {
        SpreadingFactor::_5 => 5,
        SpreadingFactor::_6 => 6,
        SpreadingFactor::_7 => 7,
        SpreadingFactor::_8 => 8,
        SpreadingFactor::_9 => 9,
        SpreadingFactor::_10 => 10,
        SpreadingFactor::_11 => 11,
        SpreadingFactor::_12 => 12,
    }
}

/// The bandwidth in Hz.
fn bw_value_hz(bw: Bandwidth) -> u32 {
    match bw {
        Bandwidth::_7KHz => 7_810,
        Bandwidth::_10KHz => 10_420,
        Bandwidth::_15KHz => 15_630,
        Bandwidth::_20KHz => 20_830,
        Bandwidth::_31KHz => 31_250,
        Bandwidth::_41KHz => 41_670,
        Bandwidth::_62KHz => 62_500,
        Bandwidth::_125KHz => 125_000,
        Bandwidth::_250KHz => 250_000,
        Bandwidth::_500KHz => 500_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_duty_cycle(mode: RxMode) -> DutyCycleParams {
        match mode {
            RxMode::DutyCycle(params) => params,
            _ => panic!("expected duty-cycle RX mode"),
        }
    }

    /// The frame time is the boot figure until a modulation is known,
    /// and a maximum-size frame at that modulation afterwards.
    #[test]
    fn frame_time_follows_the_modulation() {
        use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
        use umsh_hal::Radio;

        static CHANNELS: Channels<CriticalSectionRawMutex, 1, 1> = Channels::new();
        let channels = &CHANNELS;
        let radio = LoraphyRadio::new(channels, 777);
        assert_eq!(radio.t_frame_ms(), 777);

        channels.note_modulation(11, 250_000, 5, 16);
        let slow = radio.t_frame_ms();
        assert_eq!(slow, radio.airtime_ms(MAX_PAYLOAD));

        channels.note_modulation(7, 250_000, 5, 16);
        assert!(radio.t_frame_ms() * 8 < slow);
    }

    /// `D_ack` and the deadline come from the modulation at a 32-symbol
    /// preamble, whatever preamble the radio sends; only whether a long
    /// immediate reply may go depends on that.
    #[test]
    fn ack_timing_follows_the_modulation_at_a_32_symbol_preamble() {
        use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
        use umsh_hal::Radio;

        static CHANNELS: Channels<CriticalSectionRawMutex, 1, 1> = Channels::new();
        let channels = &CHANNELS;
        let radio = LoraphyRadio::new(channels, 400);
        assert_eq!(radio.ack_timing(), AckTiming::from_t_frame_ms(400));

        // SF7/125 kHz, CR 4/5: 106.048 ms and 89.664 ms (UEP-0012).
        channels.note_modulation(7, 125_000, 5, 16);
        assert_eq!(
            radio.ack_timing(),
            AckTiming {
                d_ack_ms: 107,
                deadline_ms: 89,
                long_preamble: false,
            }
        );
        channels.note_modulation(7, 125_000, 5, 32);
        assert!(radio.ack_timing().long_preamble);
        assert_eq!(radio.ack_timing().deadline_ms, 89);
    }

    /// The default profile's modulation, SF10/500 kHz: a 2.048 ms symbol.
    #[test]
    fn duty_cycle_sf10_bw500() {
        let params = expect_duty_cycle(duty_cycle_rx_mode(
            SpreadingFactor::_10,
            Bandwidth::_500KHz,
            8,
            32,
            DutyCycleTiming::SX126X,
        ));
        // 11 symbols awake = 22.528 ms. 13 deaf = 26.624 ms, 6 ms of it
        // waking up. In units of 15.625 µs.
        assert_eq!(params.rx_time, 1441);
        assert_eq!(params.sleep_time, 1319);
    }

    /// The LR11xx wakes more slowly, so it sleeps for 13 symbols less 11 ms:
    /// 15.624 ms. A preamble and header are 47 symbols, or 96.256 ms, and must
    /// fit in two windows and a sleep: 40.316 ms a window.
    #[test]
    fn duty_cycle_lr11xx_sf10_bw500() {
        let params = expect_duty_cycle(duty_cycle_rx_mode(
            SpreadingFactor::_10,
            Bandwidth::_500KHz,
            8,
            32,
            DutyCycleTiming::LR11XX,
        ));
        assert_eq!(params.rx_time, 2580);
        assert_eq!(params.sleep_time, 999);
    }

    /// Two windows and a sleep hold a whole preamble and header at every
    /// modulation the LR11xx duty-cycles at, to within the timers' rounding.
    #[test]
    fn duty_cycle_lr11xx_header_beats_the_restarted_timer() {
        for (sf, bw) in [(7, 62_500), (8, 125_000), (10, 500_000), (12, 125_000)] {
            let params = expect_duty_cycle(duty_cycle_rx_mode(
                spreading_factor_from_u8(sf).unwrap(),
                bandwidth_from_hz(bw).unwrap(),
                8,
                32,
                DutyCycleTiming::LR11XX,
            ));
            let restarted = 2 * u64::from(params.rx_time) + u64::from(params.sleep_time) + 3;
            let t_sym_ns = (1u64 << sf) * 1_000_000_000 / u64::from(bw);
            assert!(
                restarted * DUTY_CYCLE_UNIT_NS >= (32 + SYNC_AND_HEADER_SYMS) * t_sym_ns,
                "SF{sf}/{bw}"
            );
        }
    }

    /// 13 symbols at SF7/250 kHz are 6.656 ms, which the SX126x can just
    /// sleep in and the LR11xx cannot wake from in time.
    #[test]
    fn duty_cycle_falls_back_when_the_chip_wakes_too_slowly() {
        let mode =
            |timing| duty_cycle_rx_mode(SpreadingFactor::_7, Bandwidth::_250KHz, 8, 32, timing);
        assert!(matches!(
            mode(DutyCycleTiming::SX126X),
            RxMode::DutyCycle(_)
        ));
        assert!(matches!(mode(DutyCycleTiming::LR11XX), RxMode::Continuous));
    }

    /// However a preamble falls across the windows, one of them holds
    /// enough of it.
    #[test]
    fn duty_cycle_covers_every_alignment() {
        let t_sym_ns = 2_048_000u64;
        for timing in [DutyCycleTiming::SX126X, DutyCycleTiming::LR11XX] {
            let params = expect_duty_cycle(duty_cycle_rx_mode(
                SpreadingFactor::_10,
                Bandwidth::_500KHz,
                8,
                32,
                timing,
            ));
            let awake = u64::from(params.rx_time) * DUTY_CYCLE_UNIT_NS;
            let cycle = awake
                + u64::from(params.sleep_time) * DUTY_CYCLE_UNIT_NS
                + u64::from(timing.wake_us) * 1_000;
            let settle = SETTLE_SYMS * t_sym_ns;
            for start in (0..cycle).step_by(100_000) {
                let end = start + 32 * t_sym_ns;
                let best = (0..3)
                    .map(|n| {
                        let from = (n * cycle + settle).max(start);
                        (n * cycle + awake).min(end).saturating_sub(from)
                    })
                    .max()
                    .unwrap();
                assert!(best >= 8 * t_sym_ns, "{timing:?} start {start}: {best}");
            }
        }
    }

    /// Needing 16 symbols in one window leaves no sleep budget against a
    /// 32-symbol preamble: fall back to continuous RX.
    #[test]
    fn duty_cycle_falls_back_when_preamble_too_short() {
        assert!(matches!(
            duty_cycle_rx_mode(
                SpreadingFactor::_7,
                Bandwidth::_125KHz,
                16,
                32,
                DutyCycleTiming::SX126X
            ),
            RxMode::Continuous
        ));
    }

    fn modulation(sf: SpreadingFactor, bw: Bandwidth, cr: CodingRate) -> ModulationParams {
        ModulationParams {
            spreading_factor: sf,
            bandwidth: bw,
            coding_rate: cr,
            low_data_rate_optimize: 0,
            frequency_in_hz: 910_525_000,
        }
    }

    /// The MeshCore-compatible SF7/62.5 kHz/CR 4/5 profile: 32 + 4.25
    /// preamble symbols plus 378 for header and a 255-byte payload, at
    /// 2.048 ms each, is 848.384 ms.
    #[test]
    fn rx_busy_window_is_a_max_frame_with_a_long_preamble() {
        let m = modulation(SpreadingFactor::_7, Bandwidth::_62KHz, CodingRate::_4_5);
        assert_eq!(rx_busy_window_ms(&m, 32), 849);
        // A shorter own TX preamble says nothing about the sender's.
        assert_eq!(rx_busy_window_ms(&m, 8), 849);
        // A longer one is honored: 64 + 4.25 + 378 symbols is 913.92 ms.
        assert_eq!(rx_busy_window_ms(&m, 64), 914);
    }

    #[test]
    fn rx_busy_window_follows_the_modulation() {
        let base = rx_busy_window_ms(
            &modulation(SpreadingFactor::_7, Bandwidth::_62KHz, CodingRate::_4_5),
            32,
        );
        let wider = rx_busy_window_ms(
            &modulation(SpreadingFactor::_7, Bandwidth::_125KHz, CodingRate::_4_5),
            32,
        );
        let stronger_code = rx_busy_window_ms(
            &modulation(SpreadingFactor::_7, Bandwidth::_62KHz, CodingRate::_4_8),
            32,
        );
        assert!(wider < base);
        assert!(stronger_code > base);
        // SF12/125 kHz runs with low-data-rate optimization: 32 + 4.25
        // preamble symbols plus 263 more at 32.768 ms each is 9,805.824 ms.
        let slow = rx_busy_window_ms(
            &modulation(SpreadingFactor::_12, Bandwidth::_125KHz, CodingRate::_4_5),
            32,
        );
        assert_eq!(slow, 9_806);
    }

    #[test]
    fn rx_busy_gate_starts_idle() {
        let gate = RxBusyGate::new(849);
        assert!(!gate.is_busy(0));
        assert!(!gate.is_busy(10_000));
    }

    #[test]
    fn rx_busy_gate_refuses_until_the_deadline() {
        let mut gate = RxBusyGate::new(849);
        gate.arm(1_000);
        // However many requests arrive, the frame keeps the channel.
        for now in [1_000, 1_020, 1_200, 1_500, 1_848] {
            assert!(gate.is_busy(now), "busy at {now}");
        }
        // No frame that preamble began can still be on the air.
        assert!(!gate.is_busy(1_849));
        assert!(!gate.is_busy(5_000));
    }

    #[test]
    fn rx_busy_gate_rearms_from_the_latest_preamble() {
        let mut gate = RxBusyGate::new(849);
        gate.arm(1_000);
        // A real frame arriving after a noise detection gets its own
        // full window.
        gate.arm(1_700);
        assert!(gate.is_busy(2_548));
        assert!(!gate.is_busy(2_549));
        // Past an expired deadline, a new preamble re-arms the gate.
        gate.arm(9_000);
        assert!(gate.is_busy(9_000));
    }

    #[test]
    fn rx_busy_gate_saturates_at_the_end_of_time() {
        let mut gate = RxBusyGate::new(849);
        gate.arm(u64::MAX - 1);
        assert!(gate.is_busy(u64::MAX - 1));
    }

    /// The slowest vetted modulation must not overflow the chip's
    /// 24-bit window timers.
    #[test]
    fn duty_cycle_slowest_modulation_fits_timers() {
        let params = expect_duty_cycle(duty_cycle_rx_mode(
            SpreadingFactor::_12,
            Bandwidth::_7KHz,
            8,
            32,
            DutyCycleTiming::SX126X,
        ));
        assert!(params.rx_time <= 0x00FF_FFFF);
        assert!(params.sleep_time <= 0x00FF_FFFF);
        assert!(params.sleep_time > 0);
    }
}
