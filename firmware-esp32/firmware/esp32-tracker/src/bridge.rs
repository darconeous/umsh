//! Autonomous, node-only bridge client. All control stays independent of ULCP attach.
use super::ip::{Network, NetworkReceiver};
use core::{
    cell::RefCell,
    future::poll_fn,
    task::{Context, Poll},
};
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_net::{
    IpAddress, Ipv4Address, Stack,
    dns::DnsQueryType,
    tcp::{TcpReader, TcpSocket, TcpWriter},
};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
    waitqueue::WakerRegistration,
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embedded_io_async::{ErrorType, Read, Write};
use embedded_tls::{Aes128GcmSha256, FlushPolicy, TlsConfig, TlsConnection, TlsContext};
use rand_core::RngCore;
use umsh_bridge_client::{
    ALPN, FRAME_MAX, IDLE_MS, KEEPALIVE_MS, MAX_BODY, MAX_DATA,
    tls::{IdentityProvider, failure_reason},
    tunnel::{Frame, Queue},
};
use umsh_radio_loraphy::MAX_PAYLOAD;
use umsh_ulcp::{
    bridge::{Link, Reason, State},
    hdlc,
};
use umsh_ulcp_device::bridge::BridgeConfig;
use umsh_ulcp_runtime::{driver::PublishEvent, radio_mux::BridgePort};

const _: () = assert!(MAX_PAYLOAD <= MAX_DATA);

// With PSRAM the TLS receive buffer holds a full-size record from any
// server. Without it the buffers come out of internal RAM, and are the
// smallest that hold a record from a conforming server.
#[cfg(feature = "psram")]
mod size {
    pub const TCP_RX: usize = 4096;
    pub const TCP_TX: usize = 4096;
    pub const TLS_RX: usize = 18 * 1024;
    pub const TLS_TX: usize = 4096;
}
#[cfg(not(feature = "psram"))]
mod size {
    pub const TCP_RX: usize = 2048;
    pub const TCP_TX: usize = 1536;
    pub const TLS_RX: usize = umsh_bridge_client::TLS_RX_MIN;
    pub const TLS_TX: usize = umsh_bridge_client::TLS_TX_MIN;
}

// Only byte buffers and plain queue data, so either may live in PSRAM.
pub struct Buffers {
    tcp_rx: [u8; size::TCP_RX],
    tcp_tx: [u8; size::TCP_TX],
    session: Session,
}

/// The buffers a session borrows apart from its socket's, which the
/// task lends separately so the socket outlives the session.
struct Session {
    tls_rx: [u8; size::TLS_RX],
    tls_tx: [u8; size::TLS_TX],
    encoded: [u8; hdlc::max_encoded_len(FRAME_MAX)],
}

pub struct Queues {
    to_node: Queue,
    to_server: Queue,
}
impl Queues {
    pub const fn new() -> Self {
        Self {
            to_node: Queue::new(),
            to_server: Queue::new(),
        }
    }
}

/// The client's buffers and queues: PSRAM where the board has it,
/// internal statics otherwise.
#[cfg(feature = "psram")]
pub fn storage() -> (&'static mut Buffers, &'static mut Queues) {
    (
        super::external::bridge_buffers(),
        super::external::bridge_queues(),
    )
}
#[cfg(not(feature = "psram"))]
pub fn storage() -> (&'static mut Buffers, &'static mut Queues) {
    use static_cell::ConstStaticCell;
    static BUFFERS: ConstStaticCell<Buffers> = ConstStaticCell::new(Buffers {
        tcp_rx: [0; size::TCP_RX],
        tcp_tx: [0; size::TCP_TX],
        session: Session {
            tls_rx: [0; size::TLS_RX],
            tls_tx: [0; size::TLS_TX],
            encoded: [0; hdlc::max_encoded_len(FRAME_MAX)],
        },
    });
    static QUEUES: ConstStaticCell<Queues> = ConstStaticCell::new(Queues::new());
    (BUFFERS.take(), QUEUES.take())
}

struct PortState {
    queues: Option<&'static mut Queues>,
    active: bool,
    node_waker: WakerRegistration,
    server_waker: WakerRegistration,
    malformed: u32,
}

pub struct Port(Mutex<CriticalSectionRawMutex, RefCell<PortState>>);
pub static PORT: Port = Port(Mutex::new(RefCell::new(PortState {
    queues: None,
    active: false,
    node_waker: WakerRegistration::new(),
    server_waker: WakerRegistration::new(),
    malformed: 0,
})));

impl Port {
    pub fn init(&self, queues: &'static mut Queues) {
        self.0.lock(|cell| cell.borrow_mut().queues = Some(queues));
    }

    fn activate(&self, active: bool) {
        self.0.lock(|cell| {
            let mut state = cell.borrow_mut();
            state.active = active;
            if let Some(queues) = state.queues.as_mut() {
                queues.to_node.clear();
                queues.to_server.clear();
            }
            state.node_waker.wake();
            state.server_waker.wake();
        });
    }

    fn diagnostics(&self) {
        let counts = self.0.lock(|cell| {
            let state = cell.borrow();
            state.queues.as_ref().map(|q| {
                (
                    state.malformed,
                    q.to_node.overflow,
                    q.to_server.overflow,
                    q.to_node.stale,
                    q.to_server.stale,
                )
            })
        });
        if let Some((malformed, rx_overflow, tx_overflow, rx_stale, tx_stale)) = counts {
            super::debug_log(format_args!(
                "bridge drops: malformed={} overflow={}/{} stale={}/{}",
                malformed, rx_overflow, tx_overflow, rx_stale, tx_stale
            ));
        }
        #[cfg(feature = "psram")]
        let external = super::external::used();
        #[cfg(not(feature = "psram"))]
        let external = 0;
        super::debug_log(format_args!(
            "bridge memory: internal heap={} psram={} buffers={} queues={}",
            esp_alloc::HEAP.used(),
            external,
            core::mem::size_of::<Buffers>(),
            core::mem::size_of::<Queues>()
        ));
    }

    fn received(&self, body: &[u8]) {
        self.0.lock(|cell| {
            let mut state = cell.borrow_mut();
            if !state.active {
                return;
            }
            match Frame::parse(body, Instant::now().as_millis(), MAX_PAYLOAD) {
                Some(frame) => {
                    state.queues.as_mut().unwrap().to_node.push(frame);
                    state.node_waker.wake();
                }
                None => state.malformed = state.malformed.saturating_add(1),
            }
        });
    }

    fn malformed(&self) {
        self.0.lock(|cell| {
            let mut state = cell.borrow_mut();
            state.malformed = state.malformed.saturating_add(1);
        });
    }

    async fn outgoing(&self) -> Frame {
        poll_fn(|cx| {
            self.0.lock(|cell| {
                let mut state = cell.borrow_mut();
                state.server_waker.register(cx.waker());
                if !state.active {
                    return Poll::Pending;
                }
                state
                    .queues
                    .as_mut()
                    .and_then(|q| q.to_server.pop(Instant::now().as_millis()))
                    .map_or(Poll::Pending, Poll::Ready)
            })
        })
        .await
    }
}

impl BridgePort for Port {
    fn poll_receive(&self, cx: &mut Context<'_>) -> Poll<heapless::Vec<u8, MAX_PAYLOAD>> {
        self.0.lock(|cell| {
            let mut state = cell.borrow_mut();
            state.node_waker.register(cx.waker());
            if !state.active {
                return Poll::Pending;
            }
            state
                .queues
                .as_mut()
                .and_then(|q| q.to_node.pop(Instant::now().as_millis()))
                .map_or(Poll::Pending, |frame| {
                    Poll::Ready(heapless::Vec::from_slice(frame.data()).unwrap())
                })
        })
    }

    fn transmitted(&self, data: &[u8]) {
        self.0.lock(|cell| {
            let mut state = cell.borrow_mut();
            if !state.active {
                return;
            }
            if let Some(frame) = Frame::transmitted(data, Instant::now().as_millis()) {
                state.queues.as_mut().unwrap().to_server.push(frame);
                state.server_waker.wake();
            }
        });
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Settings {
    config: BridgeConfig,
    identity: Option<[u8; 32]>,
    generation: u32,
}
static SETTINGS: Mutex<CriticalSectionRawMutex, RefCell<Option<Settings>>> =
    Mutex::new(RefCell::new(None));
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static LINK: Mutex<CriticalSectionRawMutex, RefCell<Link>> =
    Mutex::new(RefCell::new(Link::new(State::Disabled, Reason::None)));
static EVENTS: Signal<CriticalSectionRawMutex, Link> = Signal::new();

pub fn apply(config: &BridgeConfig, identity: Option<[u8; 32]>) {
    let changed = SETTINGS.lock(|cell| {
        let mut held = cell.borrow_mut();
        if held
            .as_ref()
            .is_some_and(|old| &old.config == config && old.identity == identity)
        {
            return false;
        }
        let generation = held
            .as_ref()
            .map_or(0, |old| old.generation.wrapping_add(1));
        *held = Some(Settings {
            config: config.clone(),
            identity,
            generation,
        });
        true
    });
    if changed {
        PORT.activate(false);
        CHANGED.signal(());
    }
}

pub async fn event() -> PublishEvent {
    PublishEvent::BridgeLink(EVENTS.wait().await)
}

fn publish(state: State, reason: Reason) {
    let link = Link::new(state, reason);
    LINK.lock(|cell| {
        let mut old = cell.borrow_mut();
        if *old != link {
            *old = link;
            EVENTS.signal(link);
            #[cfg(feature = "lan-bearer")]
            super::lan::set_bridge_up(state == State::Connected);
            super::debug_log(format_args!("bridge: {:?} {:?}", state, reason));
        }
    });
}

fn settings() -> Option<Settings> {
    SETTINGS.lock(|cell| cell.borrow().clone())
}

/// What the link reads ahead of a session: why none can run, or
/// Connecting when one is about to.
fn standby(wanted: &Settings, public: Option<[u8; 32]>, network: &Network) -> (State, Reason) {
    if !wanted.config.enabled {
        (State::Disabled, Reason::None)
    } else if !wanted.config.configured() {
        (State::Unconfigured, Reason::None)
    } else if public.is_none() || wanted.identity != public {
        (State::Retrying, Reason::IdentityUnavailable)
    } else if network.is_none() {
        (State::WaitingForNetwork, Reason::None)
    } else {
        (State::Connecting, Reason::None)
    }
}

/// Publish what the task's next pass will, so the link does not read
/// Connected while a session's close lingers.
fn publish_standby(public: Option<[u8; 32]>, network: &mut NetworkReceiver) {
    if let Some(wanted) = settings() {
        let (state, reason) = standby(&wanted, public, &network.try_get().flatten());
        publish(state, reason);
    }
}

/// Wait until the network this connection was made over is gone: the
/// link, the lease, or the address it carried.
async fn disconnected(network: &mut NetworkReceiver, over: &Network) {
    network.get_and(|now| now != over).await;
}

#[embassy_executor::task]
pub async fn task(
    stack: Stack<'static>,
    seed: Option<[u8; 32]>,
    rng_seed: [u8; 32],
    buffers: &'static mut Buffers,
) -> ! {
    let mut rng = super::IdentityRng::new(rng_seed, &super::entropy::BRIDGE_RESEED);
    use umsh_crypto::NodeIdentity as _;
    let public = seed.as_ref().map(|seed| {
        umsh_crypto::software::SoftwareIdentity::from_secret_bytes(seed)
            .public_key()
            .0
    });
    let mut network = super::ip::network();
    let mut backoff = 1u64;
    loop {
        CHANGED.reset();
        let Some(wanted) = settings() else {
            CHANGED.wait().await;
            continue;
        };
        let over = network.try_get().flatten();
        let (state, reason) = standby(&wanted, public, &over);
        publish(state, reason);
        match state {
            State::Connecting => {}
            State::WaitingForNetwork => {
                select(CHANGED.wait(), network.get_and(Option::is_some)).await;
                backoff = 1;
                continue;
            }
            _ => {
                backoff = 1;
                CHANGED.wait().await;
                continue;
            }
        }
        let start = Instant::now();
        // The socket lives out here so that a session ended by any of
        // the three, a cancelled one included, still closes it.
        let mut socket = TcpSocket::new(stack, &mut buffers.tcp_rx, &mut buffers.tcp_tx);
        let result = select3(
            CHANGED.wait(),
            disconnected(&mut network, &over),
            connect(
                stack,
                &wanted,
                seed.as_ref().unwrap(),
                &mut rng,
                &mut socket,
                &mut buffers.session,
            ),
        )
        .await;
        PORT.activate(false);
        PORT.diagnostics();
        // Each arm reports the session's end before lingering on the
        // close, so the link never reads Connected after the fact. A
        // session ended by a change reads as what the next pass will
        // publish, so disabling the bridge goes straight to Disabled. A
        // changed network is not lingered on: its FIN would likely
        // never be acknowledged.
        let reason = match result {
            Either3::First(()) => {
                backoff = 1;
                publish_standby(public, &mut network);
                shut(&mut socket, true).await;
                continue;
            }
            Either3::Second(()) => {
                publish_standby(public, &mut network);
                shut(&mut socket, false).await;
                continue;
            }
            Either3::Third(reason) => reason,
        };
        publish(State::Retrying, reason);
        shut(&mut socket, true).await;
        drop(socket);
        if start.elapsed() >= Duration::from_secs(60) {
            backoff = 1;
        }
        let delay_ms =
            (backoff * 750 + u64::from(rng.next_u32()) % (backoff * 500 + 1)).clamp(1000, 60_000);
        select3(
            CHANGED.wait(),
            disconnected(&mut network, &over),
            Timer::after_millis(delay_ms),
        )
        .await;
        backoff = (backoff * 2).min(60);
    }
}

// embedded-tls splits by cloning its I/O delegate. Each clone shares separate
// TCP reader/writer halves; no borrow spans both directions, so a blocked read
// cannot hold the writer. These futures run on one executor and are !Send.
#[derive(Clone, Copy)]
struct Socket<'a, 's> {
    reader: &'a RefCell<TcpReader<'s>>,
    writer: &'a RefCell<TcpWriter<'s>>,
}
impl ErrorType for Socket<'_, '_> {
    type Error = embassy_net::tcp::Error;
}
impl Read for Socket<'_, '_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.reader.borrow_mut().read(buf).await
    }
}
impl Write for Socket<'_, '_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.writer.borrow_mut().write(buf).await
    }
    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.writer.borrow_mut().flush().await
    }
}

/// How long a graceful close waits for the server to acknowledge the FIN.
const FIN_LINGER: Duration = Duration::from_secs(2);
/// How long an abort waits for its reset to be sent. Nothing acknowledges
/// a reset, so this only covers the stack getting to it.
const RST_LINGER: Duration = Duration::from_millis(250);

/// Close a session's connection so that the server sees it end.
///
/// Dropping an embassy-net socket only forgets it: nothing is sent, and
/// the server learns of it from the reset its next write draws, up to a
/// keepalive interval later. A FIN ends the server's read at once. One
/// still unacknowledged after [`FIN_LINGER`], or a close that is not
/// `graceful`, sends a reset instead. There is no TLS close_notify: a
/// session cut off mid-write leaves a partial record on the wire, after
/// which an alert would be garbage.
async fn shut(socket: &mut TcpSocket<'_>, graceful: bool) {
    if graceful {
        socket.close();
        if with_timeout(FIN_LINGER, socket.flush()).await.is_ok() {
            return;
        }
    }
    socket.abort();
    let _ = with_timeout(RST_LINGER, socket.flush()).await;
}

async fn connect(
    stack: Stack<'static>,
    wanted: &Settings,
    seed: &[u8; 32],
    rng: &mut super::IdentityRng,
    socket: &mut TcpSocket<'_>,
    buffers: &mut Session,
) -> Reason {
    let mut addresses = heapless::Vec::<IpAddress, 4>::new();
    if let Ok(ip) = wanted.config.host.parse::<core::net::Ipv4Addr>() {
        addresses
            .push(IpAddress::Ipv4(Ipv4Address::from(ip.octets())))
            .unwrap();
    } else if wanted.config.host.contains(':') {
        return Reason::Dns;
    } else {
        match with_timeout(
            Duration::from_secs(10),
            stack.dns_query(&wanted.config.host, DnsQueryType::A),
        )
        .await
        {
            Ok(Ok(found)) => {
                for address in found {
                    let _ = addresses.push(address);
                }
            }
            _ => return Reason::Dns,
        }
    }
    if addresses.is_empty() {
        return Reason::Dns;
    }
    socket.set_timeout(Some(Duration::from_secs(30)));
    // Each frame is one TLS record written whole, so there are no
    // tinygrams to coalesce, and holding a record until the last is
    // acknowledged would cost a delayed ACK per frame.
    socket.set_nagle_enabled(false);
    let mut connected = false;
    for address in addresses {
        if matches!(
            with_timeout(
                Duration::from_secs(10),
                socket.connect((address, wanted.config.port))
            )
            .await,
            Ok(Ok(()))
        ) {
            connected = true;
            break;
        }
        // The reset has to go out before the socket is reused for the
        // next address, which replaces the endpoint it would go to.
        socket.abort();
        let _ = with_timeout(RST_LINGER, socket.flush()).await;
    }
    if !connected {
        return Reason::Tcp;
    }
    let (reader, writer) = socket.split();
    let reader = RefCell::new(reader);
    let writer = RefCell::new(writer);
    let io = Socket {
        reader: &reader,
        writer: &writer,
    };
    let mut tls =
        TlsConnection::<_, Aes128GcmSha256>::new(io, &mut buffers.tls_rx, &mut buffers.tls_tx);
    // A flush hands the record to the socket. Strict would also wait for
    // the server to acknowledge it, which makes the uplink stop-and-wait;
    // the send buffer filling up is backpressure enough.
    tls.set_flush_policy(FlushPolicy::Relaxed);
    let mut provider = match IdentityProvider::new(seed, &wanted.config.server_key.unwrap(), rng) {
        Ok(provider) => provider,
        Err(_) => return Reason::Authentication,
    };
    let mut config = TlsConfig::new().with_alpn(&[ALPN]);
    if wanted.config.host.parse::<core::net::Ipv4Addr>().is_err() {
        config = config.with_server_name(&wanted.config.host);
    }
    match with_timeout(
        Duration::from_secs(20),
        tls.open(TlsContext::new(&config, &mut provider)),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            super::debug_log(format_args!("bridge TLS: {:?}", error));
            return if provider.authentication_failed() {
                Reason::Authentication
            } else {
                failure_reason(&error)
            };
        }
        Err(_) => return Reason::Tls,
    }
    if !provider.authenticated() {
        return Reason::Authentication;
    }
    if settings().is_none_or(|s| s.generation != wanted.generation) {
        return Reason::IdentityUnavailable;
    }
    PORT.activate(true);
    publish(State::Connected, Reason::None);
    let (mut reader, mut writer) = tls.split();
    match select(
        receive(&mut reader),
        send(&mut writer, &mut buffers.encoded),
    )
    .await
    {
        Either::First(reason) | Either::Second(reason) => reason,
    }
}

async fn receive(reader: &mut impl Read<Error = embedded_tls::TlsError>) -> Reason {
    let mut decoder = hdlc::Decoder::<{ MAX_BODY + 2 }>::plain();
    let mut bytes = [0; 512];
    loop {
        let count =
            match with_timeout(Duration::from_millis(IDLE_MS), reader.read(&mut bytes)).await {
                Ok(Ok(0)) => return Reason::Tcp,
                Ok(Err(error)) => return failure_reason(&error),
                Err(_) => return Reason::IdleTimeout,
                Ok(Ok(count)) => count,
            };
        for &byte in &bytes[..count] {
            if let Some(result) = decoder.push(byte) {
                match result {
                    Ok(body) if !body.is_empty() => PORT.received(body),
                    Ok(_) => {}
                    Err(_) => PORT.malformed(),
                }
            }
        }
    }
}

/// How long a write may wait on the send buffer before the link counts
/// as dead, as the server bounds its own.
const WRITE_STALL: Duration = Duration::from_millis(IDLE_MS);

async fn send(
    writer: &mut impl Write<Error = embedded_tls::TlsError>,
    encoded: &mut [u8],
) -> Reason {
    let mut last = Instant::now();
    loop {
        let frame = match select(
            PORT.outgoing(),
            Timer::at(last + Duration::from_millis(KEEPALIVE_MS)),
        )
        .await
        {
            Either::First(frame) => Some(frame),
            Either::Second(()) => None,
        };
        let bytes = if let Some(frame) = &frame {
            if frame.stale(Instant::now().as_millis()) {
                continue;
            }
            let Ok(len) = hdlc::encode_frame(&frame.body, encoded) else {
                PORT.malformed();
                continue;
            };
            &encoded[..len]
        } else {
            &[0x7e]
        };
        let write = async {
            writer.write_all(bytes).await?;
            writer.flush().await
        };
        // A write abandoned midway leaves a partial record on the wire, so
        // a stall ends the session.
        match with_timeout(WRITE_STALL, write).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return failure_reason(&error),
            Err(_) => return Reason::Tcp,
        }
        last = Instant::now();
    }
}
