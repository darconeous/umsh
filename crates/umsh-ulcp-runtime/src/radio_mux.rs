//! Radio multiplexer: shares the one physical radio among multiple clients.
//!
//! Today the clients are the ULCP session and the device node. The
//! physical radio's [`Channels`] bundle has a single `tx_done` signal, so
//! completion attribution breaks the moment two clients transmit. The mux
//! owns the real bundle and gives every client a private virtual
//! [`Channels`] of the same type:
//!
//! - **TX**: requests are granted one at a time (round-robin among those
//!   waiting) and forwarded to the real TX queue; the real `tx_done`
//!   result is routed to the granting client's own `tx_done`, so each
//!   client sees exactly the completions for its own requests. Once the
//!   frame is on the air every *other* client receives a copy of it,
//!   marked [`RxOrigin::LocalTx`]. A radio cannot hear itself, but the
//!   clients share one antenna, and a client that never learns what the
//!   antenna beside it emitted cannot talk to it at all. A medium client
//!   whose own request was waiting meanwhile gets it back as a busy
//!   channel, as a radio of its own, hearing that frame, would have
//!   answered: it decided to send before it knew of the frame, and what
//!   the frame was may change that (it may be due an acknowledgment). The
//!   session's requests keep their place instead: the host behind it learns
//!   of the frame a round trip later, so a refusal would only delay them.
//!   They are refused only while the channel is being left to an
//!   acknowledgment (see below).
//!   A client whose requests keep coming back this way is given the next
//!   turn, and the others are held until it asks again
//!   ([`MAX_RETURNS`]).
//! - **RX**: every received frame is fanned out to every client. Dual
//!   delivery is what the ULCP spec requires—frames addressed
//!   to the device identity are processed by the device itself *and*
//!   independently offered to host receive filtering. A client whose RX
//!   queue is full loses that frame (the same drop policy the radio
//!   runner applies to the real queue) without stalling the others.
//!
//! RX fan-out continues while a transmit is in flight; only the grant of
//! the *next* TX waits for the previous completion. The runner-side
//! controls (`DeviceControl`: settings, RSSI sampling) are single-owner
//! device-domain state and bypass the mux entirely.
//!
//! # Leaving the channel to an acknowledgment
//!
//! Some frames keep every node that sends or hears one off the air until
//! the acknowledgment is through (UEP-0012 § Acknowledgment Quiet Period).
//! The medium clients each observe that for themselves. The host behind the
//! session cannot: it hears only what its receive filters let through, and
//! that late. So the mux observes it for the session, and answers a request
//! that senses the channel as if it had found the channel busy. A request
//! that still skips sensing, as an immediate acknowledgment does, goes at
//! once, and one that no longer may waits until the channel is free. The
//! host's acknowledgment of a packet this device's own node sent has no
//! such claim, and is refused like any other frame.
//!
//! What the session transmits starts no such wait. Its host knows what it
//! sent, and the frame is the host's own to interpret: it need not even be
//! UMSH.
//!
//! # Backhaul mode
//!
//! [`MuxMode::set_backhaul`] moves the session client off the shared
//! medium and onto a point-to-point link with the rest of the clients:
//!
//! - Receptions off the air go to the medium clients only.
//! - A session transmit never reaches the radio. It is handed to the
//!   medium clients as [`RxOrigin::Backhaul`], which the MAC treats as a
//!   frame heard from a neighbor and may therefore repeat.
//! - Medium transmits are unchanged, so the session still sees everything
//!   the device puts on the air.
//!
//! The device's own repeater then carries traffic in both directions
//! between the attached host and the mesh, which is what a bridge needs:
//! its forwarding rules, duplicate suppression, and hop accounting all
//! apply to the tunneled traffic instead of being reimplemented above it.
//!
//! # Bridge attachments
//!
//! A [`BridgeAttachment`] feeds frames from something other than the
//! radio—the internet bridge client's tunnel, a LAN bearer—to one
//! medium client, marked with the attachment's own [`RxOrigin`], and is
//! handed a copy of every frame the radio puts on the air. That is all an
//! attachment is: whether a frame crosses from one to another is the
//! node's ordinary forwarding decision. Any number may be attached;
//! hand-off round-robins among them, and runs while a transmit is in
//! flight, since none of them touches the radio.

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;

use embassy_futures::select::{Either, Either4, select, select4};
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_time::{Duration, Instant, Timer};
use umsh_core::{Fcf, UMSH_VERSION, ack_quiet_mic, acknowledged_mic};
use umsh_hal::{CadPolicy, Radio, RxInfo, RxOrigin, Snr, TxError};
use umsh_radio_loraphy::{Channels, LoraphyRadio, MAX_PAYLOAD, RxFrame, TxRequest};
use umsh_ulcp::stats::{Counter, StatsLedger};

/// Index in `clients` of the ULCP session's virtual bundle.
///
/// Backhaul mode is defined in terms of "the session" and "the medium",
/// so the mux has to know which client is which. Every board wires the
/// session first.
const SESSION: usize = 0;

/// How many of a client's requests in a row come back because another
/// client's frame aired, before the radio is held for its next one. A host
/// with a backlog has its next frame waiting the moment one ends, and
/// without this would leave the device node no turn until the node gave its
/// frame up. A few returns cost less than holding the host back each time.
const MAX_RETURNS: u8 = 3;

/// The most clients a mux serves.
const MAX_CLIENTS: usize = 4;

/// How the mux is routing: a mirror of
/// [`Session::backhaul`](umsh_ulcp_device::Session::backhaul), refreshed
/// at the tail of the driver loop and read by the mux as each frame is
/// routed.
pub struct MuxMode(AtomicBool);

impl MuxMode {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Put the session client on a point-to-point link with the medium
    /// clients, or return it to the shared medium.
    pub fn set_backhaul(&self, enabled: bool) {
        self.0.store(enabled, Ordering::Relaxed);
    }

    /// Whether backhaul mode is in effect.
    pub fn backhaul(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

impl Default for MuxMode {
    fn default() -> Self {
        Self::new()
    }
}

/// The mode cell every board's mux and session driver share.
pub static MUX_MODE: MuxMode = MuxMode::new();

/// An internal backhaul to exactly one device node. Implementations bound their
/// queues and never block the radio when copying a successful node transmission.
pub trait BridgePort {
    fn poll_receive(
        &self,
        cx: &mut core::task::Context<'_>,
    ) -> Poll<heapless::Vec<u8, MAX_PAYLOAD>>;

    /// A copy of a frame the radio put on the air, from any client.
    fn transmitted(&self, _data: &[u8]) {}
}

pub struct BridgeAttachment {
    /// The medium client this port's frames are handed to, and whose
    /// transmissions it is offered.
    pub node: usize,
    pub port: &'static dyn BridgePort,
    /// How the node sees a frame from this port.
    pub origin: RxOrigin,
    /// Whether the ULCP session hears this port too, while it is on the
    /// medium. A shared bearer is something the device hears, like the
    /// air, and an attached host hears what the device hears. A tunnel
    /// to one node is not.
    pub session_hears: bool,
}

/// Run the multiplexer over the real radio `Channels` bundle.
///
/// `real` must be the bundle served by the radio runner, and the mux must
/// be that bundle's only client. Each entry in `clients` is one virtual
/// bundle, owned (RX-drained and TX-fed) by exactly one radio client.
/// `clients[0]` must be the ULCP session; the rest are on the medium.
///
/// # Counting
///
/// This is the only place on a device where every frame that reaches the
/// air, and every frame that comes off it, passes exactly once no matter
/// which client owns it—the ULCP session transmits straight to the
/// radio and never touches the device node's MAC—so `stats` is
/// tallied here rather than anywhere further up. A board with no ledger
/// passes `None`.
pub async fn radio_mux<M, const RX: usize, const TX: usize>(
    real: &'static Channels<M, RX, TX>,
    clients: &'static [&'static Channels<M, RX, TX>],
    mode: &'static MuxMode,
    stats: Option<&'static StatsLedger>,
) -> !
where
    M: RawMutex,
{
    radio_mux_with_bridge(real, clients, mode, stats, &[]).await
}

/// The ordinary multiplexer plus independent bridge attachments.
pub async fn radio_mux_with_bridge<M, const RX: usize, const TX: usize>(
    real: &'static Channels<M, RX, TX>,
    clients: &'static [&'static Channels<M, RX, TX>],
    mode: &'static MuxMode,
    stats: Option<&'static StatsLedger>,
    bridges: &'static [BridgeAttachment],
) -> !
where
    M: RawMutex,
{
    for bridge in bridges {
        assert!(bridge.node != SESSION && bridge.node < clients.len());
    }
    assert!(clients.len() <= MAX_CLIENTS);
    // How many requests each client has had returned since its last grant.
    let mut returns = [0u8; MAX_CLIENTS];
    // The client the radio is held for, and until when.
    let mut turn: Option<(usize, Instant)> = None;
    // Which attachment the next hand-off scan starts at.
    let mut handoff_start: usize = 0;
    // The transmit currently at the radio, if any. The frame bytes are
    // kept because `tx_done` reports only an id and a result, and the copy owed to
    // the other clients can only be sent once the radio confirms the
    // frame actually went out.
    let mut in_flight: Option<InFlight> = None;
    // Where the next contended TX scan starts, so one busy client cannot
    // starve the others.
    let mut arbitration_start: usize = 0;
    // The acknowledgment the session is being kept off the air for, and an
    // acknowledgment of its own waiting meanwhile.
    let mut quiet: Option<AckQuiet> = None;
    let mut held: Option<TxRequest> = None;

    loop {
        // Only wait for a TX completion while one is outstanding, so a
        // spurious tx_done can never be attributed to anyone.
        let tx_done = async {
            match in_flight {
                // The mux is the real radio's only requester and waits out
                // every transmit it grants, so what completes there is the
                // transmit in flight, whatever id it carries.
                Some(_) => real.tx_done.wait().await.1,
                None => core::future::pending().await,
            }
        };
        // Only grant a new transmit while the radio is free; queued
        // requests keep waiting in their client's virtual TX queue.
        let next_tx = async {
            if in_flight.is_some() {
                return core::future::pending().await;
            }
            let quiet_until = held.as_ref().and(quiet).map(|quiet| quiet.until);
            if quiet_until.is_none_or(|until| Instant::now() >= until)
                && let Some(request) = held.take()
            {
                return Some((SESSION, request));
            }
            let request = receive_any_tx(clients, arbitration_start, |index| {
                // A session in backhaul mode has no use for the radio, so
                // nothing holds it.
                (index != SESSION || held.is_none())
                    && (turn.is_none_or(|(who, _)| index == who)
                        || (index == SESSION && mode.backhaul()))
            });
            let until = turn.map(|(_, until)| until);
            match until.into_iter().chain(quiet_until).min() {
                None => Some(request.await),
                Some(until) => match select(request, Timer::at(until)).await {
                    Either::First(request) => Some(request),
                    Either::Second(()) => None,
                },
            }
        };

        // Check room before consuming bridge input. This path remains live
        // while RF TX is outstanding and never involves another host port.
        let handoff = poll_fn(|cx| {
            for offset in 0..bridges.len() {
                let index = (handoff_start + offset) % bridges.len();
                let bridge = &bridges[index];
                let node = clients[bridge.node];
                if node.rx.poll_ready_to_send(cx).is_pending() {
                    continue;
                }
                let Poll::Ready(data) = bridge.port.poll_receive(cx) else {
                    continue;
                };
                let info = unmeasured(data.len(), bridge.origin);
                // The session's copy is best effort, like any reception
                // fanned out to a client: a full queue loses it.
                if bridge.session_hears && !mode.backhaul() {
                    let session = clients[SESSION];
                    let copy = RxFrame {
                        data: data.clone(),
                        info,
                    };
                    if session.rx.try_send(copy).is_ok() {
                        session.rx_waker.wake();
                    }
                }
                // No await between the readiness check and send. The mux is
                // the only producer of this virtual node queue.
                assert!(node.rx.try_send(RxFrame { data, info }).is_ok());
                node.rx_waker.wake();
                return Poll::Ready(index);
            }
            Poll::Pending
        });

        let event = select4(real.rx.receive(), tx_done, next_tx, handoff).await;
        // The runner tells only the real bundle what modulation the chip
        // is on. Each client learns it here, ahead of whatever this event
        // hands it, so a frame is priced at the modulation it arrived on.
        for client in clients {
            client.adopt_modulation_of(real);
        }
        match event {
            Either4::First(frame) => {
                // Counted before delivery, because who hears it is a
                // routing question and this one is about the antenna.
                note_reception(stats, &frame.data);
                // In backhaul mode the session is not on the medium, so
                // it hears nothing off the air.
                let skip = mode.backhaul().then_some(SESSION);
                deliver(clients, skip, &frame.data, frame.info);
                note_aired(&mut quiet, real, &frame.data);
            }
            Either4::Second(result) => {
                let Some(sent) = in_flight.take() else {
                    continue;
                };
                let aired = result.is_ok();
                if let Some(stats) = stats {
                    // Every completion the radio reports arrives here, and
                    // only frames that went to the radio have one—see
                    // the backhaul branch below, which answers its own.
                    match &result {
                        Ok(()) => stats.bump(Counter::TxPackets),
                        Err(TxError::CadTimeout) => stats.bump(Counter::TxChannelBusy),
                        Err(_) => {}
                    }
                }
                // Under the requester's own id: a requester that stopped
                // waiting for this transmit cannot take it as its next.
                clients[sent.owner].tx_done.signal((sent.id, result));
                if aired {
                    // Every attachment hears what the antenna sends,
                    // whichever client sent it.
                    for bridge in bridges {
                        bridge.port.transmitted(&sent.data);
                    }
                    deliver(
                        clients,
                        Some(sent.owner),
                        &sent.data,
                        unmeasured(sent.data.len(), RxOrigin::LocalTx),
                    );
                    if sent.owner != SESSION {
                        note_aired(&mut quiet, real, &sent.data);
                    }
                    for (index, client) in clients.iter().enumerate() {
                        if index == SESSION || index == sent.owner {
                            continue;
                        }
                        while let Ok(request) = client.tx.try_receive() {
                            client.complete(&request, Err(TxError::CadTimeout));
                            if let Some(stats) = stats {
                                stats.bump(Counter::TxChannelBusy);
                            }
                            returns[index] = returns[index].saturating_add(1);
                        }
                        if turn.is_none() && returns[index] >= MAX_RETURNS {
                            // Long enough for the longest busy backoff, or
                            // a quiet period, and some.
                            let hold_ms = LoraphyRadio::new(real, 0).t_frame_ms() / 2;
                            turn = Some((
                                index,
                                Instant::now() + Duration::from_millis(u64::from(hold_ms)),
                            ));
                        }
                    }
                }
            }
            Either4::Third(None) => {
                // The client the radio was held for did not ask again, so
                // the radio is anyone's. Otherwise the session's own
                // acknowledgment may go now.
                if let Some((who, _)) = turn.take_if(|&mut (_, until)| Instant::now() >= until) {
                    returns[who] = 0;
                }
            }
            Either4::Third(Some((who, request))) => {
                // Drop any stale latched completion (e.g. from an earlier
                // transmit whose requester was cancelled before consuming
                // it) so the client can only observe this request's
                // result. `try_take` leaves a registered waiter intact,
                // unlike `reset`, which would silently drop its waker.
                let _ = clients[who].tx_done.try_take();
                arbitration_start = (who + 1) % clients.len();

                if who == SESSION && mode.backhaul() {
                    // The session's link is point to point: the frame
                    // goes to the medium clients and nowhere else.
                    //
                    // Nothing is counted on this path, and the early
                    // return is what keeps it that way: the completion it
                    // signals below is synthesized here, never seen by the
                    // radio, so it cannot reach the arm above. A frame
                    // that never reached the air is not a transmission,
                    // and the busy verdict this branch invents to report a
                    // backed-up tunnel is not a busy channel. If this
                    // early return ever goes away, the counting above has
                    // to grow a guard.
                    let delivered = deliver(
                        clients,
                        Some(SESSION),
                        &request.data,
                        unmeasured(request.data.len(), RxOrigin::Backhaul),
                    );
                    // A full receive queue means the far side is behind,
                    // and this frame is gone. Reporting it as a busy
                    // channel is both true of the link and the one
                    // outcome the sender already knows how to retry.
                    clients[SESSION].tx_done.signal((
                        request.id,
                        if delivered {
                            Ok(())
                        } else {
                            Err(TxError::CadTimeout)
                        },
                    ));
                    continue;
                }

                if who == SESSION
                    && quiet.is_some_and(|quiet| Instant::now() < quiet.until)
                    && !request.cad.skips_cad_at(Instant::now().as_millis())
                {
                    if matches!(request.cad, CadPolicy::Gate) {
                        clients[SESSION].complete(&request, Err(TxError::CadTimeout));
                        if let Some(stats) = stats {
                            stats.bump(Counter::TxChannelBusy);
                        }
                    } else {
                        held = Some(request);
                    }
                    continue;
                }

                returns[who] = 0;
                turn = turn.filter(|&(held_for, _)| held_for != who);
                let data = request.data.clone();
                let id = request.id;
                real.tx.send(request).await;
                in_flight = Some(InFlight {
                    owner: who,
                    id,
                    data,
                });
            }
            Either4::Fourth(index) => handoff_start = (index + 1) % bridges.len(),
        }
    }
}

/// An acknowledgment the channel is being left to.
#[derive(Clone, Copy)]
struct AckQuiet {
    /// The `ack_mic` it will carry.
    ack_mic: [u8; 4],
    /// When the wait for it ends, if it is not heard first.
    until: Instant,
}

/// Follow what a frame that has just left the air says about the channel:
/// it may leave it to an acknowledgment, or be the one waited for.
fn note_aired<M, const RX: usize, const TX: usize>(
    quiet: &mut Option<AckQuiet>,
    real: &'static Channels<M, RX, TX>,
    frame: &[u8],
) where
    M: RawMutex,
{
    if quiet.is_some_and(|quiet| acknowledged_mic(frame) == Some(quiet.ack_mic)) {
        *quiet = None;
    }
    if let Some(ack_mic) = ack_quiet_mic(frame) {
        let d_ack_ms = LoraphyRadio::new(real, 0).ack_timing().d_ack_ms;
        *quiet = Some(AckQuiet {
            ack_mic,
            until: Instant::now() + Duration::from_millis(u64::from(d_ack_ms)),
        });
    }
}

/// A transmit handed to the radio, held until its completion is known.
struct InFlight {
    owner: usize,
    /// The requester's [`TxRequest::id`], which its result carries back.
    id: u32,
    data: heapless::Vec<u8, MAX_PAYLOAD>,
}

/// Tally one reception off the air, split by whether it is ours.
///
/// The test is the frame-control field alone—the protocol version and
/// the reserved bit—not a header parse. The MAC walks the header
/// anyway a moment later, and this runs in the path every client shares.
///
/// It is a test of provenance, not of health: a truncated or damaged
/// UMSH frame still counts as UMSH, which is right. What went wrong with
/// a frame of ours shows up in the CRC tally and in the gap between
/// receptions and the ones the node acted on. What lands in
/// `RxNonUmsh` is somebody else's traffic on the same sync word.
fn note_reception(stats: Option<&'static StatsLedger>, data: &[u8]) {
    let Some(stats) = stats else {
        return;
    };
    let ours = match data.first() {
        Some(&first) => {
            let fcf = Fcf(first);
            fcf.version() == UMSH_VERSION && fcf.reserved_valid()
        }
        // A zero-length reception is not a packet of anyone's, and the
        // radio should never hand one up; count it with the foreign
        // traffic rather than inventing a third bucket for it.
        None => false,
    };
    stats.bump(if ours {
        Counter::RxPackets
    } else {
        Counter::RxNonUmsh
    });
}

/// Metadata for a frame that reached a client without being received:
/// there is nothing to report but the length and where it came from. Its
/// end time is never read, since only a frame off the air earns an
/// immediate reply.
fn unmeasured(len: usize, origin: RxOrigin) -> RxInfo {
    RxInfo {
        len,
        rssi: 0,
        snr: Snr::from_centibels(0),
        lqi: None,
        origin,
        buffered: None,
        rx_end_ms: None,
    }
}

/// Copy `data` into every client's receive queue except `skip`, returning
/// whether every intended recipient accepted it. A client whose queue is
/// full loses the frame rather than stalling the others.
fn deliver<M, const RX: usize, const TX: usize>(
    clients: &[&Channels<M, RX, TX>],
    skip: Option<usize>,
    data: &heapless::Vec<u8, MAX_PAYLOAD>,
    info: RxInfo,
) -> bool
where
    M: RawMutex,
{
    let mut delivered = true;
    for (index, client) in clients.iter().enumerate() {
        if Some(index) == skip {
            continue;
        }
        let copy = RxFrame {
            data: data.clone(),
            info,
        };
        if client.rx.try_send(copy).is_ok() {
            client.rx_waker.wake();
        } else {
            delivered = false;
        }
    }
    delivered
}

/// Wait for a TX request from any client `may_ask` admits, scanning from
/// `start` so arbitration round-robins instead of always favoring client 0.
async fn receive_any_tx<M, const RX: usize, const TX: usize>(
    clients: &[&Channels<M, RX, TX>],
    start: usize,
    may_ask: impl Fn(usize) -> bool,
) -> (usize, TxRequest)
where
    M: RawMutex,
{
    poll_fn(move |cx| {
        // Register with every queue before scanning: a send racing in
        // behind an empty scan must still wake this future.
        for client in clients {
            let _ = client.tx.poll_ready_to_receive(cx);
        }
        for offset in 0..clients.len() {
            let index = (start + offset) % clients.len();
            if may_ask(index)
                && let Ok(request) = clients[index].tx.try_receive()
            {
                return Poll::Ready((index, request));
            }
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Waker};
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use lora_phy::mod_params::RadioError;
    use std::sync::Arc;
    use umsh_hal::CadPolicy;

    type TestCh = Channels<NoopRawMutex, 4, 2>;

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = core::pin::pin!(future);
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return output;
            }
        }
    }

    fn channels() -> &'static TestCh {
        Box::leak(Box::new(Channels::new()))
    }

    struct TestBridge {
        input: embassy_sync::channel::Channel<NoopRawMutex, heapless::Vec<u8, MAX_PAYLOAD>, 8>,
        output: core::cell::RefCell<std::vec::Vec<std::vec::Vec<u8>>>,
    }
    impl BridgePort for TestBridge {
        fn poll_receive(&self, cx: &mut Context<'_>) -> Poll<heapless::Vec<u8, MAX_PAYLOAD>> {
            self.input.poll_receive(cx)
        }
        fn transmitted(&self, data: &[u8]) {
            self.output.borrow_mut().push(data.to_vec());
        }
    }

    #[test]
    fn a_bridge_hears_the_antenna_and_handoffs_continue_during_rf_transmission() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients = Box::leak(Box::new([session, node]));
        let bridge = Box::leak(Box::new(TestBridge {
            input: embassy_sync::channel::Channel::new(),
            output: Default::default(),
        }));
        let stats = ledger();
        let mode = mode();
        block_on(async {
            let scenario = async {
                node.tx.send(tx_request(0xA1)).await;
                real.tx.receive().await;
                bridge
                    .input
                    .send(heapless::Vec::from_slice(&[0xB1]).unwrap())
                    .await;
                let rx = node.rx.receive().await;
                assert_eq!(rx.data.as_slice(), &[0xB1]);
                assert_eq!(rx.info.origin, RxOrigin::Backhaul);
                assert!(session.rx.try_receive().is_err());
                assert!(bridge.output.borrow().is_empty());
                assert_eq!(stats.get(Counter::TxPackets), 0);
                real.tx_done.signal((0, Ok(())));
                node.tx_done.wait().await.1.unwrap();
                session.rx.receive().await;
                assert_eq!(*bridge.output.borrow(), vec![vec![0xA1]]);

                // A full node queue must leave bridge input queued; outbound
                // node completion remains serviceable while it is full.
                for tag in 0..4 {
                    bridge
                        .input
                        .send(heapless::Vec::from_slice(&[tag]).unwrap())
                        .await;
                }
                node.tx.send(tx_request(0xA2)).await;
                real.tx.receive().await;
                bridge
                    .input
                    .send(heapless::Vec::from_slice(&[0xB2]).unwrap())
                    .await;
                real.tx_done.signal((0, Ok(())));
                node.tx_done.wait().await.1.unwrap();
                session.rx.receive().await;
                assert_eq!(bridge.output.borrow().len(), 2);
                for tag in [0, 1, 2, 3, 0xB2] {
                    assert_eq!(node.rx.receive().await.data.as_slice(), &[tag]);
                }

                // What the radio hears is not mirrored; what it sends is,
                // whichever client sent it. A backhauled frame never
                // reaches the air, so it is not.
                real.note_modulation(9, 125_000, 5, 16);
                real.rx.send(umsh_rx_frame(0xC1)).await;
                node.rx.receive().await;
                session.rx.receive().await;
                // A client knows the chip's modulation by the time it has
                // a frame received on it.
                let node_radio = umsh_radio_loraphy::LoraphyRadio::new(node, 1);
                assert_eq!(umsh_hal::Radio::spreading_factor(&node_radio), Some(9));
                assert!(umsh_hal::Radio::t_frame_ms(&node_radio) > 1);
                session.tx.send(tx_request(0xC2)).await;
                real.tx.receive().await;
                real.tx_done.signal((0, Ok(())));
                session.tx_done.wait().await.1.unwrap();
                node.rx.receive().await;
                mode.set_backhaul(true);
                session.tx.send(tx_request(0xC3)).await;
                session.tx_done.wait().await.1.unwrap();
                assert_eq!(node.rx.receive().await.info.origin, RxOrigin::Backhaul);
                assert_eq!(bridge.output.borrow().len(), 3);
                assert_eq!(bridge.output.borrow()[2], vec![0xC2]);
                assert_eq!(stats.get(Counter::TxPackets), 3);
                assert_eq!(stats.get(Counter::RxPackets), 1);
            };
            let attachments = Box::leak(Box::new([BridgeAttachment {
                node: 1,
                port: bridge,
                origin: RxOrigin::Backhaul,
                session_hears: false,
            }]));
            match select(
                radio_mux_with_bridge(real, clients, mode, Some(stats), attachments),
                scenario,
            )
            .await
            {
                Either::First(_) => unreachable!(),
                Either::Second(()) => {}
            }
        });
    }

    /// A port with no transmit path of its own: a LAN bearer, whose
    /// egress is the MAC's export queue rather than the radio.
    struct TestBearer {
        input: embassy_sync::channel::Channel<NoopRawMutex, heapless::Vec<u8, MAX_PAYLOAD>, 8>,
    }
    impl BridgePort for TestBearer {
        fn poll_receive(&self, cx: &mut Context<'_>) -> Poll<heapless::Vec<u8, MAX_PAYLOAD>> {
            self.input.poll_receive(cx)
        }
    }

    #[test]
    fn a_bearer_beside_a_tunnel_is_heard_by_the_node_and_the_session() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients = Box::leak(Box::new([session, node]));
        let tunnel = Box::leak(Box::new(TestBridge {
            input: embassy_sync::channel::Channel::new(),
            output: Default::default(),
        }));
        let lan = Box::leak(Box::new(TestBearer {
            input: embassy_sync::channel::Channel::new(),
        }));
        let bearer = RxOrigin::Bearer(umsh_hal::BearerId::LAN);
        let mode = mode();
        let attachments = Box::leak(Box::new([
            BridgeAttachment {
                node: 1,
                port: tunnel,
                origin: RxOrigin::Backhaul,
                session_hears: false,
            },
            BridgeAttachment {
                node: 1,
                port: lan,
                origin: bearer,
                session_hears: true,
            },
        ]));
        block_on(async {
            let scenario = async {
                // Both ports backed up: hand-off alternates between them.
                for tag in [0x10, 0x11] {
                    tunnel
                        .input
                        .send(heapless::Vec::from_slice(&[tag]).unwrap())
                        .await;
                }
                for tag in [0x20, 0x21] {
                    lan.input
                        .send(heapless::Vec::from_slice(&[tag]).unwrap())
                        .await;
                }
                let mut order = std::vec::Vec::new();
                for _ in 0..4 {
                    let rx = node.rx.receive().await;
                    let expected = if rx.data[0] & 0xF0 == 0x10 {
                        RxOrigin::Backhaul
                    } else {
                        bearer
                    };
                    assert_eq!(rx.info.origin, expected);
                    order.push(rx.data[0]);
                }
                assert_eq!(order, [0x10, 0x20, 0x11, 0x21]);
                // The session heard the bearer and not the tunnel.
                for tag in [0x20, 0x21] {
                    let rx = session.rx.receive().await;
                    assert_eq!(rx.data.as_slice(), &[tag]);
                    assert_eq!(rx.info.origin, bearer);
                }
                assert!(session.rx.try_receive().is_err());

                // The node's transmissions go to the tunnel only.
                node.tx.send(tx_request(0xA1)).await;
                real.tx.receive().await;
                real.tx_done.signal((0, Ok(())));
                node.tx_done.wait().await.1.unwrap();
                assert_eq!(*tunnel.output.borrow(), vec![vec![0xA1]]);
                session.rx.receive().await;

                // In backhaul mode the session is off the medium, bearer
                // included.
                mode.set_backhaul(true);
                lan.input
                    .send(heapless::Vec::from_slice(&[0x22]).unwrap())
                    .await;
                assert_eq!(node.rx.receive().await.data.as_slice(), &[0x22]);
                assert!(session.rx.try_receive().is_err());
            };
            match select(
                radio_mux_with_bridge(real, clients, mode, None, attachments),
                scenario,
            )
            .await
            {
                Either::First(_) => unreachable!(),
                Either::Second(()) => {}
            }
        });
    }

    /// Drive the mux and a test scenario concurrently until the scenario
    /// completes. Each run gets its own mode cell, so tests sharing a
    /// process cannot see each other's routing.
    fn run<F: Future>(
        real: &'static TestCh,
        clients: &'static [&'static TestCh],
        scenario: F,
    ) -> F::Output {
        run_with_mode(real, clients, mode(), scenario)
    }

    fn run_with_mode<F: Future>(
        real: &'static TestCh,
        clients: &'static [&'static TestCh],
        mode: &'static MuxMode,
        scenario: F,
    ) -> F::Output {
        drive(real, clients, mode, None, scenario)
    }

    /// Drive the mux with a ledger attached, so a scenario can read back
    /// what it counted.
    fn run_with_stats<F: Future>(
        real: &'static TestCh,
        clients: &'static [&'static TestCh],
        mode: &'static MuxMode,
        stats: &'static StatsLedger,
        scenario: F,
    ) -> F::Output {
        drive(real, clients, mode, Some(stats), scenario)
    }

    fn drive<F: Future>(
        real: &'static TestCh,
        clients: &'static [&'static TestCh],
        mode: &'static MuxMode,
        stats: Option<&'static StatsLedger>,
        scenario: F,
    ) -> F::Output {
        block_on(async {
            match select(radio_mux(real, clients, mode, stats), scenario).await {
                Either::First(_) => unreachable!("mux never returns"),
                Either::Second(output) => output,
            }
        })
    }

    fn ledger() -> &'static StatsLedger {
        Box::leak(Box::new(StatsLedger::new()))
    }

    fn mode() -> &'static MuxMode {
        Box::leak(Box::new(MuxMode::new()))
    }

    fn backhaul_mode() -> &'static MuxMode {
        let mode = mode();
        mode.set_backhaul(true);
        mode
    }

    fn rx_frame(tag: u8) -> RxFrame {
        let mut data = heapless::Vec::new();
        data.push(tag).unwrap();
        RxFrame {
            data,
            info: RxInfo {
                len: 1,
                rssi: -40,
                snr: Snr::from_decibels(5),
                lqi: None,
                origin: RxOrigin::Air,
                buffered: None,
                rx_end_ms: Some(0),
            },
        }
    }

    fn tx_request(tag: u8) -> TxRequest {
        let mut data = heapless::Vec::new();
        data.push(tag).unwrap();
        TxRequest {
            id: u32::from(tag),
            data,
            power_dbm: None,
            cad: CadPolicy::Skip,
        }
    }

    #[test]
    fn tx_completions_route_to_the_requesting_client() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        run(real, clients, async {
            a.tx.send(tx_request(0xA1)).await;
            b.tx.send(tx_request(0xB1)).await;

            // Client A queued first from a fresh mux, so its request is
            // granted first; B's stays held until A's completion.
            let granted = real.tx.receive().await;
            assert_eq!(granted.data.as_slice(), &[0xA1]);
            assert!(
                real.tx.try_receive().is_err(),
                "B granted while A in flight"
            );

            real.tx_done
                .signal((0, Err(TxError::Io(RadioError::TransmitTimeout))));
            assert!(a.tx_done.wait().await.1.is_err());
            assert!(b.tx_done.try_take().is_none(), "completion leaked to B");

            let granted = real.tx.receive().await;
            assert_eq!(granted.data.as_slice(), &[0xB1]);
            real.tx_done.signal((0, Ok(())));
            assert!(b.tx_done.wait().await.1.is_ok());
            assert!(a.tx_done.try_take().is_none(), "completion leaked to A");
        });
    }

    #[test]
    fn tx_grants_round_robin_under_contention() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        run(real, clients, async {
            a.tx.send(tx_request(0xA1)).await;
            a.tx.send(tx_request(0xA2)).await;
            b.tx.send(tx_request(0xB1)).await;

            // A1 goes first; B1 must beat A2 even though A queued earlier.
            let mut order = std::vec::Vec::new();
            for _ in 0..3 {
                let granted = real.tx.receive().await;
                order.push(granted.data[0]);
                // Busy, since a frame that airs returns B's request.
                real.tx_done.signal((0, Err(TxError::CadTimeout)));
                // Consume the routed completion so the next wait is clean.
                let owner = if order.last() == Some(&0xB1) { b } else { a };
                assert!(owner.tx_done.wait().await.1.is_err());
            }
            assert_eq!(order, [0xA1, 0xB1, 0xA2]);
        });
    }

    #[test]
    fn rx_fans_out_to_every_client() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        struct CountingWake(AtomicUsize);
        impl std::task::Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        run(real, clients, async {
            // Client B consumes frames the way LoraphyRadio does: via
            // rx_waker, not the channel's own waitlist.
            let wakes = Arc::new(CountingWake(AtomicUsize::new(0)));
            b.rx_waker.register(&Waker::from(wakes.clone()));

            real.rx.send(rx_frame(0x11)).await;

            let got_a = a.rx.receive().await;
            assert_eq!(got_a.data.as_slice(), &[0x11]);
            assert_eq!(got_a.info.rssi, -40);
            let got_b = b.rx.receive().await;
            assert_eq!(got_b.data.as_slice(), &[0x11]);
            assert!(wakes.0.load(Ordering::SeqCst) > 0, "rx_waker not woken");
        });
    }

    #[test]
    fn rx_overflow_drops_only_the_full_client() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        run(real, clients, async {
            // Nobody drains A, so it saturates at its queue depth of 4;
            // B keeps receiving every frame with the mux never stalling.
            for tag in 0..6u8 {
                real.rx.send(rx_frame(tag)).await;
                let got = b.rx.receive().await;
                assert_eq!(got.data.as_slice(), &[tag]);
            }
            for expected in 0..4u8 {
                let got = a.rx.try_receive().expect("frame dropped early");
                assert_eq!(got.data.as_slice(), &[expected]);
            }
            assert!(a.rx.try_receive().is_err(), "overflow frame not dropped");
        });
    }

    #[test]
    fn rx_continues_while_tx_in_flight() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        run(real, clients, async {
            a.tx.send(tx_request(0xA1)).await;
            let granted = real.tx.receive().await;
            assert_eq!(granted.data.as_slice(), &[0xA1]);

            // No completion yet—fan-out must not be blocked behind it.
            real.rx.send(rx_frame(0x22)).await;
            assert_eq!(b.rx.receive().await.data.as_slice(), &[0x22]);
            assert_eq!(a.rx.receive().await.data.as_slice(), &[0x22]);

            real.tx_done.signal((0, Ok(())));
            assert!(a.tx_done.wait().await.1.is_ok());
        });
    }

    #[test]
    fn a_transmit_reaches_every_other_client() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        run(real, clients, async {
            a.tx.send(tx_request(0xA1)).await;
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA1]);
            real.tx_done.signal((0, Ok(())));
            assert!(a.tx_done.wait().await.1.is_ok());

            let copy = b.rx.receive().await;
            assert_eq!(copy.data.as_slice(), &[0xA1]);
            assert_eq!(copy.info.origin, RxOrigin::LocalTx);
            assert!(!copy.info.origin.is_measured());
            assert!(
                a.rx.try_receive().is_err(),
                "a transmitter must not hear itself"
            );
        });
    }

    /// A medium client decided on its waiting request before the frame that
    /// went out meanwhile, so it gets the request back along with the frame
    /// and decides again. The session's request keeps its place.
    #[test]
    fn a_request_that_waited_out_a_frame_is_returned() {
        let real = channels();
        let session = channels();
        let node = channels();
        let other = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node, other]));
        let stats = ledger();

        run_with_stats(real, clients, mode(), stats, async {
            node.tx.send(tx_request(0xB1)).await;
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xB1]);
            session.tx.send(tx_request(0xA1)).await;
            other.tx.send(tx_request(0xC1)).await;
            real.tx_done.signal((0, Ok(())));
            assert!(node.tx_done.wait().await.1.is_ok());
            let (id, result) = other.tx_done.wait().await;
            assert_eq!(id, 0xC1);
            assert!(matches!(result, Err(TxError::CadTimeout)));
            assert_eq!(
                other.rx.try_receive().ok().unwrap().data.as_slice(),
                &[0xB1],
                "the frame is there by the time the request comes back"
            );

            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA1]);
            node.tx.send(tx_request(0xB2)).await;
            real.tx_done.signal((0, Ok(())));
            assert!(session.tx_done.wait().await.1.is_ok());
            assert!(node.tx_done.wait().await.1.is_err());
            assert!(real.tx.try_receive().is_err());
            assert_eq!(stats.get(Counter::TxPackets), 2);
            assert_eq!(stats.get(Counter::TxChannelBusy), 2);
        });
    }

    /// A host whose next frame is always waiting does not keep the node off
    /// the air: after a few returns the radio is held for the node, and
    /// released if the node has nothing more to send.
    #[test]
    fn a_busy_host_leaves_the_node_a_turn() {
        let real = channels();
        real.note_modulation(7, 500_000, 5, 32);
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));

        run(real, clients, async {
            for asks_again in [true, false] {
                session.tx.send(tx_request(0xA1)).await;
                for _ in 0..MAX_RETURNS {
                    assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA1]);
                    node.tx.send(tx_request(0xB1)).await;
                    real.tx_done.signal((0, Ok(())));
                    assert!(session.tx_done.wait().await.1.is_ok());
                    session.tx.send(tx_request(0xA1)).await;
                    assert!(node.tx_done.wait().await.1.is_err());
                    while node.rx.try_receive().is_ok() {}
                }
                embassy_futures::yield_now().await;
                assert!(real.tx.try_receive().is_err(), "held for the node");
                if asks_again {
                    node.tx.send(tx_request(0xB1)).await;
                    assert_eq!(real.tx.receive().await.data.as_slice(), &[0xB1]);
                    real.tx_done.signal((0, Ok(())));
                    assert!(node.tx_done.wait().await.1.is_ok());
                }
                assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA1]);
                real.tx_done.signal((0, Ok(())));
                assert!(session.tx_done.wait().await.1.is_ok());
                while session.rx.try_receive().is_ok() {}
                while node.rx.try_receive().is_ok() {}
            }
        });
    }

    /// A unicast due an immediate acknowledgment carrying `[mic; 4]`.
    fn due_an_ack(mic: u8) -> heapless::Vec<u8, MAX_PAYLOAD> {
        let mut buf = [0u8; 64];
        let packet = umsh_core::PacketBuilder::new(&mut buf)
            .unicast(umsh_core::NodeHint([1, 2, 3]))
            .source_hint(umsh_core::NodeHint([4, 5, 6]))
            .frame_counter(7)
            .ack_requested()
            .payload(&[0; 8])
            .build()
            .unwrap();
        let mut data = heapless::Vec::from_slice(packet.as_bytes()).unwrap();
        let trailer = umsh_core::PacketHeader::parse(&data).unwrap().mic_range;
        data[trailer].fill(mic);
        data
    }

    fn ack_for(mic: u8) -> heapless::Vec<u8, MAX_PAYLOAD> {
        let mut buf = [0u8; 64];
        let ack = umsh_core::PacketBuilder::new(&mut buf)
            .mac_ack([mic; 8])
            .build()
            .unwrap();
        heapless::Vec::from_slice(ack).unwrap()
    }

    fn heard(data: heapless::Vec<u8, MAX_PAYLOAD>) -> RxFrame {
        RxFrame {
            data,
            ..rx_frame(0)
        }
    }

    fn sent(data: heapless::Vec<u8, MAX_PAYLOAD>) -> TxRequest {
        TxRequest {
            data,
            ..tx_request(0)
        }
    }

    fn request_with(tag: u8, cad: CadPolicy) -> TxRequest {
        TxRequest {
            cad,
            ..tx_request(tag)
        }
    }

    /// Have the radio hear `data`, and see it through to every client.
    async fn hear(
        real: &TestCh,
        clients: &[&'static TestCh],
        data: heapless::Vec<u8, MAX_PAYLOAD>,
    ) {
        real.rx.send(heard(data)).await;
        for client in clients {
            client.rx.receive().await;
        }
    }

    /// Whether the session's request to send, sensing the channel, reaches
    /// the radio. It is told of a busy channel otherwise.
    async fn session_may_send(real: &TestCh, session: &TestCh) -> bool {
        session.tx.send(request_with(0xA1, CadPolicy::Gate)).await;
        match select(real.tx.receive(), session.tx_done.wait()).await {
            Either::First(granted) => {
                assert_eq!(granted.data.as_slice(), &[0xA1]);
                real.tx_done.signal((0, Ok(())));
                assert!(session.tx_done.wait().await.1.is_ok());
                true
            }
            Either::Second((id, result)) => {
                assert_eq!(id, 0xA1);
                assert!(matches!(result, Err(TxError::CadTimeout)));
                false
            }
        }
    }

    /// A packet due an acknowledgment keeps the session's other frames off
    /// the air until the acknowledgment is heard. A frame that skips the
    /// channel check is the host's own acknowledgment, and goes.
    #[test]
    fn the_session_is_refused_until_the_acknowledgment_is_heard() {
        let real = channels();
        // D_ack outlasts the test.
        real.note_modulation(12, 62_500, 8, 32);
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));
        let stats = ledger();

        run_with_stats(real, clients, mode(), stats, async {
            hear(real, clients, ack_for(0x77)).await;
            assert!(session_may_send(real, session).await);
            node.rx.receive().await;

            hear(real, clients, due_an_ack(0x77)).await;
            assert!(!session_may_send(real, session).await);
            assert_eq!(stats.get(Counter::TxChannelBusy), 1);

            let deadline_ms = Instant::now().as_millis() + 60_000;
            let ack = request_with(0xA2, CadPolicy::SkipUntil { deadline_ms });
            session.tx.send(ack).await;
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA2]);
            real.tx_done.signal((0, Ok(())));
            assert!(session.tx_done.wait().await.1.is_ok());
            node.rx.receive().await;

            hear(real, clients, ack_for(0x78)).await;
            assert!(!session_may_send(real, session).await, "another packet's");
            hear(real, clients, ack_for(0x77)).await;
            assert!(session_may_send(real, session).await);
        });
    }

    /// The node's own sends keep the session quiet as what is heard does,
    /// a frame already waiting included. The session's own do not.
    #[test]
    fn the_session_is_refused_after_the_nodes_send_and_not_its_own() {
        let real = channels();
        real.note_modulation(12, 62_500, 8, 32);
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));

        run(real, clients, async {
            session.tx.send(sent(due_an_ack(0x11))).await;
            real.tx.receive().await;
            real.tx_done.signal((0, Ok(())));
            assert!(session.tx_done.wait().await.1.is_ok());
            assert!(session_may_send(real, session).await);

            node.tx.send(sent(due_an_ack(0x22))).await;
            real.tx.receive().await;
            session.tx.send(request_with(0xA1, CadPolicy::Gate)).await;
            real.tx_done.signal((0, Ok(())));
            assert!(session.tx_done.wait().await.1.is_err());
            assert!(real.tx.try_receive().is_err());
            assert!(
                session.rx.try_receive().is_ok(),
                "the frame is there by the time the refusal is"
            );
        });
    }

    /// With no acknowledgment heard, the session may send once `D_ack` has
    /// passed. An acknowledgment of its own that must sense the channel
    /// waits until then, or until the other is heard, and is not refused.
    #[test]
    fn the_session_waits_no_longer_than_the_channel_is_left() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));
        let late = [
            CadPolicy::SkipUntil { deadline_ms: 0 },
            CadPolicy::RetryFor { timeout_ms: 1 },
        ];

        run(real, clients, async {
            real.note_modulation(7, 500_000, 5, 32);
            let d_ack =
                Duration::from_millis(u64::from(LoraphyRadio::new(real, 0).ack_timing().d_ack_ms));
            for cad in late {
                let start = Instant::now();
                hear(real, clients, due_an_ack(0x33)).await;
                session.tx.send(request_with(0xA3, cad)).await;
                assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA3]);
                assert!(start.elapsed() >= d_ack);
                real.tx_done.signal((0, Ok(())));
                assert!(session.tx_done.wait().await.1.is_ok());
                node.rx.receive().await;
            }
            hear(real, clients, due_an_ack(0x34)).await;
            Timer::after(d_ack).await;
            assert!(session_may_send(real, session).await);
            node.rx.receive().await;

            real.note_modulation(12, 62_500, 8, 32);
            for cad in late {
                hear(real, clients, due_an_ack(0x35)).await;
                session.tx.send(request_with(0xA4, cad)).await;
                // The medium's clients keep their own quiet.
                node.tx.send(tx_request(0xB1)).await;
                assert_eq!(real.tx.receive().await.data.as_slice(), &[0xB1]);
                real.tx_done.signal((0, Ok(())));
                assert!(node.tx_done.wait().await.1.is_ok());
                session.rx.receive().await;
                embassy_futures::yield_now().await;
                assert!(real.tx.try_receive().is_err());

                hear(real, clients, ack_for(0x35)).await;
                assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA4]);
                real.tx_done.signal((0, Ok(())));
                assert!(session.tx_done.wait().await.1.is_ok());
                node.rx.receive().await;
            }
        });
    }

    /// A session in backhaul mode sends nothing over the air, so what is on
    /// it is no reason to refuse.
    #[test]
    fn a_backhauled_session_is_not_refused() {
        let real = channels();
        real.note_modulation(12, 62_500, 8, 32);
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));

        run_with_mode(real, clients, backhaul_mode(), async {
            real.rx.send(heard(due_an_ack(0x44))).await;
            node.rx.receive().await;
            session.tx.send(request_with(0xA1, CadPolicy::Gate)).await;
            assert!(session.tx_done.wait().await.1.is_ok());
        });
    }

    #[test]
    fn a_request_behind_a_frame_that_never_aired_keeps_its_place() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));

        run(real, clients, async {
            session.tx.send(tx_request(0xA1)).await;
            let _ = real.tx.receive().await;
            node.tx.send(tx_request(0xB1)).await;
            real.tx_done.signal((0, Err(TxError::CadTimeout)));
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xB1]);
            assert!(node.tx_done.try_take().is_none());
        });
    }

    #[test]
    fn an_abandoned_transmit_reaches_nobody() {
        let real = channels();
        let a = channels();
        let b = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a, b]));

        run(real, clients, async {
            a.tx.send(tx_request(0xA1)).await;
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA1]);
            // CAD found the channel busy, so the frame never went out.
            real.tx_done.signal((0, Err(TxError::CadTimeout)));
            assert!(a.tx_done.wait().await.1.is_err());

            assert!(
                b.rx.try_receive().is_err(),
                "a frame that never aired was copied anyway"
            );
        });
    }

    #[test]
    fn backhaul_keeps_the_session_off_the_air() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));

        run_with_mode(real, clients, backhaul_mode(), async {
            // The session's frame goes to the node, not to the radio.
            session.tx.send(tx_request(0x51)).await;
            let handed = node.rx.receive().await;
            assert_eq!(handed.data.as_slice(), &[0x51]);
            assert_eq!(handed.info.origin, RxOrigin::Backhaul);
            assert!(
                real.tx.try_receive().is_err(),
                "backhaul frame reached the radio"
            );
            assert!(
                session.tx_done.wait().await.1.is_ok(),
                "a delivered frame must complete"
            );

            // Receptions belong to the medium, which the session left.
            real.rx.send(rx_frame(0x22)).await;
            assert_eq!(node.rx.receive().await.data.as_slice(), &[0x22]);
            assert!(
                session.rx.try_receive().is_err(),
                "session heard the air in backhaul mode"
            );

            // What the node transmits still reaches the session, which is
            // how the host sees anything at all from here.
            node.tx.send(tx_request(0x77)).await;
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0x77]);
            real.tx_done.signal((0, Ok(())));
            assert!(node.tx_done.wait().await.1.is_ok());
            let copy = session.rx.receive().await;
            assert_eq!(copy.data.as_slice(), &[0x77]);
            assert_eq!(copy.info.origin, RxOrigin::LocalTx);
        });
    }

    #[test]
    fn a_backlogged_backhaul_reports_a_busy_channel() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));

        run_with_mode(real, clients, backhaul_mode(), async {
            // Nobody drains the node, so its queue fills at depth 4.
            for tag in 0..4u8 {
                session.tx.send(tx_request(tag)).await;
                assert!(session.tx_done.wait().await.1.is_ok());
            }
            session.tx.send(tx_request(0xFF)).await;
            // The frame is gone rather than queued, and saying so lets
            // the sender retry instead of counting it as delivered.
            assert!(matches!(
                session.tx_done.wait().await.1,
                Err(TxError::CadTimeout)
            ));
        });
    }

    #[test]
    fn stale_latched_completion_is_cleared_at_grant() {
        let real = channels();
        let a = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a]));

        run(real, clients, async {
            // A previous requester abandoned its completion.
            a.tx_done
                .signal((0xA0, Err(TxError::Io(RadioError::TransmitTimeout))));

            a.tx.send(tx_request(0xA1)).await;
            let granted = real.tx.receive().await;
            assert_eq!(granted.data.as_slice(), &[0xA1]);
            // The grant cleared the stale result; only the real outcome
            // of this transmit can reach the client now.
            assert!(a.tx_done.try_take().is_none(), "stale completion survived");

            real.tx_done.signal((0, Ok(())));
            assert!(a.tx_done.wait().await.1.is_ok());
        });
    }

    /// A requester that stopped waiting for one transmit, as the session
    /// driver does when an attach or detach discards its pending frame,
    /// gets the next one's result and not the abandoned one's, even when
    /// it is already waiting as the abandoned result arrives.
    #[test]
    fn an_abandoned_transmit_result_is_not_taken_as_the_next_ones() {
        let real = channels();
        let a = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([a]));

        run(real, clients, async {
            a.tx.send(tx_request(0xA1)).await;
            assert_eq!(real.tx.receive().await.data.as_slice(), &[0xA1]);
            a.tx.send(tx_request(0xA2)).await;

            let mut waiting = core::pin::pin!(a.completion(0xA2));
            real.tx_done
                .signal((0, Err(TxError::Io(RadioError::TransmitTimeout))));
            let granted = match select(waiting.as_mut(), real.tx.receive()).await {
                Either::First(result) => panic!("took the abandoned result: {result:?}"),
                Either::Second(granted) => granted,
            };
            assert_eq!(granted.data.as_slice(), &[0xA2]);
            real.tx_done.signal((0, Ok(())));
            assert!(waiting.await.is_ok());
        });
    }

    /// A frame whose first octet carries the UMSH version and a clear
    /// reserved bit.
    fn umsh_rx_frame(tag: u8) -> RxFrame {
        let mut frame = rx_frame(Fcf::new(umsh_core::PacketType::Broadcast, false, false).0);
        frame.data.push(tag).unwrap();
        frame.info.len = frame.data.len();
        frame
    }

    #[test]
    fn counts_transmits_at_the_radio_and_receptions_off_the_air() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));
        let stats = ledger();

        run_with_stats(real, clients, mode(), stats, async {
            // A session transmit—the traffic the device node's MAC
            // never sees, and the reason counting happens here.
            session.tx.send(tx_request(0xA1)).await;
            let _ = real.tx.receive().await;
            real.tx_done.signal((0, Ok(())));
            assert!(session.tx_done.wait().await.1.is_ok());
            // Its own client is skipped, but the other one gets a copy;
            // that copy is not a reception and must not be counted.
            assert_eq!(node.rx.receive().await.info.origin, RxOrigin::LocalTx);

            // A busy channel is an attempt, not a transmission.
            node.tx.send(tx_request(0xB1)).await;
            let _ = real.tx.receive().await;
            real.tx_done.signal((0, Err(TxError::CadTimeout)));
            assert!(node.tx_done.wait().await.1.is_err());

            // A radio fault is neither.
            node.tx.send(tx_request(0xB2)).await;
            let _ = real.tx.receive().await;
            real.tx_done
                .signal((0, Err(TxError::Io(RadioError::TransmitTimeout))));
            assert!(node.tx_done.wait().await.1.is_err());

            real.rx.send(umsh_rx_frame(0x01)).await;
            let _ = session.rx.receive().await;
            let _ = node.rx.receive().await;
            // 0x00 is version 0, not ours.
            real.rx.send(rx_frame(0x00)).await;
            let _ = session.rx.receive().await;
            let _ = node.rx.receive().await;

            assert_eq!(stats.get(Counter::TxPackets), 1);
            assert_eq!(stats.get(Counter::TxChannelBusy), 1);
            assert_eq!(stats.get(Counter::RxPackets), 1);
            assert_eq!(stats.get(Counter::RxNonUmsh), 1);
        });
    }

    /// In backhaul mode a session frame is handed to the medium clients
    /// and never reaches the radio, so it is not a transmission—and the
    /// busy verdict the mux invents to report a backed-up tunnel is not a
    /// busy channel either.
    #[test]
    fn counts_nothing_for_a_frame_that_never_reached_the_air() {
        let real = channels();
        let session = channels();
        let node = channels();
        let clients: &'static [&'static TestCh] = Box::leak(Box::new([session, node]));
        let stats = ledger();

        run_with_stats(real, clients, backhaul_mode(), stats, async {
            session.tx.send(tx_request(0x51)).await;
            let _ = node.rx.receive().await;
            assert!(session.tx_done.wait().await.1.is_ok());

            // Now fill the node's queue so the next one is refused.
            for tag in 0..4u8 {
                session.tx.send(tx_request(tag)).await;
                assert!(session.tx_done.wait().await.1.is_ok());
            }
            session.tx.send(tx_request(0xFF)).await;
            assert!(matches!(
                session.tx_done.wait().await.1,
                Err(TxError::CadTimeout)
            ));

            assert_eq!(stats.get(Counter::TxPackets), 0);
            assert_eq!(stats.get(Counter::TxChannelBusy), 0);
            assert_eq!(stats.get(Counter::RxPackets), 0);
        });
    }
}
