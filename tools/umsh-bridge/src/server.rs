//! The bridge server: listeners, per-client tunnels, and the one task
//! that copies frames between them.
//!
//! A client is a configured name with a pinned identity, so the
//! interface set is fixed for the run and a disconnected client is an
//! interface that is down rather than one that has gone away. That is
//! what lets the hub hold a stable interface index and lets a
//! reconnecting client resume its own identity rather than acquire a new
//! one.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_rustls::rustls::server::Acceptor;
use tokio_rustls::{LazyConfigAcceptor, StartHandshake, TlsAcceptor};

use crate::config::{Config, ServerConfig};
use crate::device::DeviceRelay;
use crate::hub::Hub;
use crate::identity::BridgeIdentity;
use crate::iface::{Ingress, InterfaceId, Interfaces};
use crate::lan::LanRelay;
use crate::policy::Policy;
use crate::tls::{self, Address, Credential};
use crate::tunnel::{TunnelQueue, TunnelReader, TunnelWriter, pump_writer};

/// Frames waiting for the hub before an interface's reader blocks. The
/// hub's work per frame is bounded and small, so this only ever absorbs
/// a burst.
const HUB_BACKLOG: usize = 64;

/// How long a new connection has, from being accepted, to complete its
/// TLS handshake. A peer that opens a socket and stalls must not hold it
/// indefinitely.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a new connection has, from being accepted, to deliver its
/// whole ClientHello. A client sends it the moment its connect
/// completes, so a peer that has not by then is not starting a
/// handshake, and its place goes back to the pool well before
/// [`HANDSHAKE_TIMEOUT`]. A trickle of bytes does not extend it.
pub const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(3);

/// Connections allowed to be mid-handshake at once, across every
/// listener. When every place is taken, the oldest connection that has
/// yet to deliver its ClientHello gives up its place to a newcomer; when
/// there is no such connection, the newcomer is closed as soon as it is
/// accepted. Kept well inside the 1024 descriptors a service is commonly
/// allowed, beside its clients' own.
const MAX_HANDSHAKES: usize = 256;

/// How long a connection must have been without a ClientHello before a
/// newcomer may take its place. A legitimate client's arrives within a
/// round trip of its connection, so only a peer already well past that
/// can be evicted; a flood of newcomers cannot cycle out a handshake in
/// the instant before its ClientHello lands.
const EVICTABLE_AFTER: Duration = Duration::from_secs(1);

/// Connections from one source allowed to be mid-handshake at once, so
/// one host cannot hold more than its share of [`MAX_HANDSHAKES`]. A
/// connection past this is closed as soon as it is accepted. What counts
/// as one source is [`source_of`]'s.
///
/// Holding every place with handshakes that send a ClientHello and then
/// stall takes 64 sources, each opening one every 2.5 seconds and having
/// the server spend a handshake (below) on each. A handshake lasts a
/// round trip or two, so even a fleet behind one NAT rarely needs more at
/// once, and a client refused retries on its own backoff.
pub const MAX_HANDSHAKES_PER_SOURCE: usize = 4;

/// New connections admitted from one source: a burst of 32, then 2 a
/// second, so a hundred clients behind one NAT all reconnect within a
/// minute. Spent at accept, so a source retrying faster than this only
/// spends its own allowance.
const SOURCE_CONNECTION_BURST: f64 = 32.0;
const SOURCE_CONNECTIONS_PER_SECOND: f64 = 2.0;

/// Handshakes begun across every listener: a burst of 256, then 128 a
/// second. Each costs an X25519 exchange and an Ed25519 signature on the
/// hub's thread, so one is spent only once a ClientHello has arrived;
/// a connection that never sends one costs nothing here. A fleet of a
/// few hundred clients reconnecting after a restart is back at once, and
/// taking the whole rate from them takes 64 sources, each at its full
/// per-source rate.
const HANDSHAKE_BURST: f64 = 256.0;
const HANDSHAKES_PER_SECOND: f64 = 128.0;

/// How many per-source rate buckets are kept before the full ones—
/// sources that have not connected for long enough to have refilled—are
/// forgotten.
const SOURCE_BUCKETS_PRUNED_AT: usize = 1024;

/// The kernel's queue of not-yet-accepted connections, matching what
/// [`TcpListener::bind`] asks for.
const LISTEN_BACKLOG: i32 = 1024;

/// A bridge server ready to serve: everything that can refuse the
/// configuration has run, and every listener it names is open.
pub struct BoundServer {
    identity: BridgeIdentity,
    server: ServerConfig,
    interfaces: Arc<Interfaces>,
    policy: Policy,
    acceptor: TlsAcceptor,
    by_address: HashMap<Address, usize>,
    tunnel_listeners: Vec<TcpListener>,
    /// One per [`ServerConfig::hosts`] entry, in the same order.
    host_listeners: Vec<TcpListener>,
}

/// Check a server configuration and open its listeners.
///
/// Every socket is bound here, before anything is served, so a port the
/// server cannot have stops it at startup.
pub async fn bind(identity: BridgeIdentity, config: Config) -> Result<BoundServer> {
    let server = config.server.expect("validated as a server configuration");
    let credential =
        Credential::for_identity(&identity).context("minting the server's TLS credential")?;

    // A configured client with this server's own address would let the
    // hub attribute the server's traffic to a client—and it can only
    // be a mistake, because no client can hold this server's key.
    for client in &server.clients {
        if client.address.0 == *identity.public_key() {
            anyhow::bail!(
                "client \"{}\" lists this bridge's own identity as its address",
                client.name
            );
        }
    }

    let interfaces = Arc::new(Interfaces::build(&server));
    let policy = Policy::build(&server, &interfaces)?;

    // An identity names exactly one client; the configuration
    // guarantees no two share one.
    let by_address: HashMap<Address, usize> = server
        .clients
        .iter()
        .enumerate()
        .map(|(index, client)| (client.address, index))
        .collect();
    let accepted: Vec<Address> = by_address.keys().copied().collect();
    let acceptor = TlsAcceptor::from(tls::server_config(&credential, accepted)?);

    let mut tunnel_listeners = Vec::new();
    for address in &server.listen {
        let listener = listen(*address).with_context(|| format!("listening on {address}"))?;
        tunnel_listeners.push(listener);
    }
    if tunnel_listeners.is_empty() {
        return Err(anyhow!("no listener could be opened"));
    }
    let mut host_listeners = Vec::new();
    for entry in &server.hosts {
        host_listeners.push(crate::host::bind(entry).await?);
    }

    Ok(BoundServer {
        identity,
        server,
        interfaces,
        policy,
        acceptor,
        by_address,
        tunnel_listeners,
        host_listeners,
    })
}

/// Open a tunnel listener.
///
/// An IPv6 socket is made v6-only, so the default pair of `0.0.0.0:P`
/// and `[::]:P` are two listeners rather than a collision: where the
/// system default is dual-stack, as on Linux, the v6 bind would
/// otherwise claim the v4 port too.
fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // What tokio's own bind does, so a restart is not refused over the
    // previous run's connections in TIME_WAIT.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

impl BoundServer {
    /// Where the tunnel listeners are, in configuration order. A
    /// configured port of 0 reads as the port the system chose.
    pub fn tunnel_addrs(&self) -> Vec<SocketAddr> {
        self.tunnel_listeners
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect()
    }

    /// Where the host interface named `name` listens.
    pub fn host_addr(&self, name: &str) -> Option<SocketAddr> {
        let index = self
            .server
            .hosts
            .iter()
            .position(|host| host.name == name)?;
        self.host_listeners[index].local_addr().ok()
    }

    /// Serve until the process ends.
    pub async fn run(self) -> Result<()> {
        let Self {
            identity,
            mut server,
            interfaces,
            policy,
            acceptor,
            by_address,
            tunnel_listeners,
            host_listeners,
        } = self;

        tracing::info!(
            address = %identity.public_key(),
            exit_clamp = server
                .limits
                .exit_clamp
                .map_or_else(|| "off".to_string(), |clamp| clamp.to_string()),
            "bridge server starting"
        );
        for iface in &interfaces.all {
            tracing::info!(
                iface = %iface.name,
                fan_out = %policy.describe_fan_out(iface.id),
                "interface"
            );
        }

        let (ingress_tx, ingress_rx) = mpsc::channel(HUB_BACKLOG);

        if let Some(radio) = interfaces.radio {
            let iface = interfaces.get(radio).clone();
            let inbound = Arc::new(TunnelQueue::new(
                server.tunnel.queue_depth,
                Duration::from_secs(server.tunnel.max_frame_age_secs),
            ));
            let relay = DeviceRelay::new(
                std::mem::take(&mut server.radio),
                inbound.clone(),
                iface.egress.clone(),
            );
            tokio::task::spawn_local(async move { relay.run().await });
            spawn_ingress(inbound, radio, ingress_tx.clone());
        }

        if let (Some(lan), Some(entry)) = (interfaces.lan, &server.lan) {
            let iface = interfaces.get(lan).clone();
            let inbound = Arc::new(TunnelQueue::new(
                server.tunnel.queue_depth,
                Duration::from_secs(server.tunnel.max_frame_age_secs),
            ));
            let relay = LanRelay::new(entry.socket_config(), inbound.clone(), iface.egress.clone());
            tokio::task::spawn_local(async move { relay.run().await });
            spawn_ingress(inbound, lan, ingress_tx.clone());
        }

        // Host interfaces need no credential and no radio: each is a socket
        // presenting a simulated device whose radio is this hub.
        for (index, (entry, listener)) in server.hosts.iter().zip(host_listeners).enumerate() {
            let iface = interfaces
                .by_host(index)
                .ok_or_else(|| anyhow!("host {index} has no interface"))?
                .clone();
            let relay = crate::host::HostRelay::new(entry, listener, iface, ingress_tx.clone());
            tokio::task::spawn_local(relay.run());
        }

        let hub = Hub::new(interfaces.clone(), policy, server.limits.exit_clamp);
        tokio::task::spawn_local(hub.run(ingress_rx));

        let shared = Arc::new(Shared {
            interfaces,
            by_address,
            tunnel: server.tunnel,
            client_names: server
                .clients
                .iter()
                .map(|client| client.name.clone())
                .collect(),
            ingress: ingress_tx,
            admission: Arc::new(Mutex::new(Admission::new(Instant::now()))),
        });

        let admission = shared.admission.clone();
        tokio::task::spawn_local(async move {
            let mut report = tokio::time::interval(crate::hub::STATS_INTERVAL);
            report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            report.tick().await;
            loop {
                report.tick().await;
                lock(&admission).report();
            }
        });

        for listener in tunnel_listeners {
            if let Ok(address) = listener.local_addr() {
                tracing::info!(%address, "listening");
            }
            let acceptor = acceptor.clone();
            let shared = shared.clone();
            tokio::task::spawn_local(async move { accept_loop(listener, acceptor, shared).await });
        }

        std::future::pending().await
    }
}

struct Shared {
    interfaces: Arc<Interfaces>,
    by_address: HashMap<Address, usize>,
    tunnel: crate::config::TunnelConfig,
    client_names: Vec<String>,
    ingress: mpsc::Sender<Ingress>,
    admission: Arc<Mutex<Admission>>,
}

fn lock(admission: &Mutex<Admission>) -> MutexGuard<'_, Admission> {
    admission.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Every connection still in its handshake, and the limits on admitting
/// another.
struct Admission {
    next_id: u64,
    /// Keyed in admission order, so the first evictable entry is the
    /// oldest.
    pending: BTreeMap<u64, Pending>,
    /// How many of `pending` each source holds. A source with none has no
    /// entry.
    by_source: HashMap<IpAddr, usize>,
    handshakes: TokenBucket,
    connections_by_source: HashMap<IpAddr, TokenBucket>,
    /// The size `connections_by_source` is next pruned at: twice what the
    /// last pruning kept, so a map of sources that are all still busy is
    /// not swept for nothing on every new one.
    prune_at: usize,
    counts: AdmissionCounts,
}

struct Pending {
    source: IpAddr,
    admitted: Instant,
    /// Held until the connection's ClientHello has arrived; dropping it
    /// evicts the connection. Gone once its handshake has begun, which is
    /// what keeps a handshake in progress from ever being evicted.
    evict: Option<oneshot::Sender<()>>,
}

/// What became of the connections that were not attached, since the
/// server started.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct AdmissionCounts {
    /// Over the server's or its source's bound on handshakes at once.
    refused_busy: u64,
    /// Over its source's rate of new connections, or the server's rate of
    /// handshakes.
    refused_rate: u64,
    /// Closed, still without a ClientHello, to make room for a newcomer.
    evicted: u64,
    /// Closed, timed out, or sent something else, without delivering a
    /// ClientHello.
    no_hello: u64,
    /// Began a handshake, but did not complete it as a configured client.
    failed: u64,
}

/// Why a connection was closed as soon as it was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Busy,
    RateLimited,
}

impl Admission {
    fn new(now: Instant) -> Self {
        Self {
            next_id: 0,
            pending: BTreeMap::new(),
            by_source: HashMap::new(),
            handshakes: TokenBucket::full(HANDSHAKE_BURST, HANDSHAKES_PER_SECOND, now),
            connections_by_source: HashMap::new(),
            prune_at: SOURCE_BUCKETS_PRUNED_AT,
            counts: AdmissionCounts::default(),
        }
    }

    /// Admit a connection from `peer` to wait for its ClientHello.
    fn admit(
        admission: &Arc<Mutex<Self>>,
        peer: IpAddr,
        now: Instant,
    ) -> Result<HandshakeSlot, Refusal> {
        let mut this = lock(admission);
        let placed = this.place(source_of(peer), now);
        match placed {
            Ok(_) => {}
            Err(Refusal::Busy) => this.counts.refused_busy += 1,
            Err(Refusal::RateLimited) => this.counts.refused_rate += 1,
        }
        let (id, evicted) = placed?;
        Ok(HandshakeSlot {
            admission: admission.clone(),
            id,
            admitted: now,
            evicted,
        })
    }

    fn place(
        &mut self,
        source: IpAddr,
        now: Instant,
    ) -> Result<(u64, oneshot::Receiver<()>), Refusal> {
        if self
            .by_source
            .get(&source)
            .is_some_and(|&held| held >= MAX_HANDSHAKES_PER_SOURCE)
        {
            return Err(Refusal::Busy);
        }
        // Checked before anyone is evicted, so a refusal costs nothing.
        if self
            .connections_by_source
            .get_mut(&source)
            .is_some_and(|bucket| !bucket.ready(now))
        {
            return Err(Refusal::RateLimited);
        }
        if self.pending.len() >= MAX_HANDSHAKES && !self.evict_one(now) {
            return Err(Refusal::Busy);
        }

        match self.connections_by_source.get_mut(&source) {
            Some(bucket) => bucket.spend(),
            None => {
                if self.connections_by_source.len() >= self.prune_at {
                    self.connections_by_source.retain(|_, bucket| {
                        bucket.ready(now);
                        !bucket.is_full()
                    });
                    self.prune_at =
                        SOURCE_BUCKETS_PRUNED_AT.max(2 * self.connections_by_source.len());
                }
                let mut bucket =
                    TokenBucket::full(SOURCE_CONNECTION_BURST, SOURCE_CONNECTIONS_PER_SECOND, now);
                bucket.spend();
                self.connections_by_source.insert(source, bucket);
            }
        }

        let id = self.next_id;
        self.next_id += 1;
        let (evict, evicted) = oneshot::channel();
        self.pending.insert(
            id,
            Pending {
                source,
                admitted: now,
                evict: Some(evict),
            },
        );
        *self.by_source.entry(source).or_insert(0) += 1;
        Ok((id, evicted))
    }

    /// Close the oldest connection still without a ClientHello, if it has
    /// been waiting long enough to give up its place, reporting whether
    /// there was one.
    fn evict_one(&mut self, now: Instant) -> bool {
        let oldest_unheard = self
            .pending
            .iter()
            .find(|(_, pending)| pending.evict.is_some());
        let Some((&id, _)) = oldest_unheard.filter(|(_, pending)| {
            now.saturating_duration_since(pending.admitted) >= EVICTABLE_AFTER
        }) else {
            return false;
        };
        // Dropping its entry drops the sender its connection waits on.
        self.release(id);
        self.counts.evicted += 1;
        true
    }

    /// Begin the handshake of a connection whose ClientHello has arrived,
    /// spending one of the server's handshakes on it. From here it is
    /// never evicted.
    fn begin(&mut self, id: u64, now: Instant) -> Result<(), Unheard> {
        let Some(pending) = self.pending.get_mut(&id) else {
            return Err(Unheard::Evicted);
        };
        if !self.handshakes.ready(now) {
            self.counts.refused_rate += 1;
            return Err(Unheard::RateLimited);
        }
        self.handshakes.spend();
        pending.evict = None;
        Ok(())
    }

    fn release(&mut self, id: u64) {
        let Some(pending) = self.pending.remove(&id) else {
            return;
        };
        if let Some(held) = self.by_source.get_mut(&pending.source) {
            *held -= 1;
            if *held == 0 {
                self.by_source.remove(&pending.source);
            }
        }
    }

    /// What admission has turned away, alongside the hub's own report.
    /// Silent while there is nothing to say.
    fn report(&self) {
        let counts = self.counts;
        if counts == AdmissionCounts::default() {
            return;
        }
        tracing::info!(
            refused_busy = counts.refused_busy,
            refused_rate = counts.refused_rate,
            evicted = counts.evicted,
            no_hello = counts.no_hello,
            failed = counts.failed,
            "connections"
        );
    }
}

/// A token bucket that refills continuously up to its burst.
struct TokenBucket {
    burst: f64,
    per_second: f64,
    tokens: f64,
    updated: Instant,
}

impl TokenBucket {
    fn full(burst: f64, per_second: f64, now: Instant) -> Self {
        Self {
            burst,
            per_second,
            tokens: burst,
            updated: now,
        }
    }

    /// Refill up to `now`, reporting whether there is a token to spend.
    fn ready(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        self.updated = self.updated.max(now);
        self.tokens >= 1.0
    }

    fn spend(&mut self) {
        self.tokens -= 1.0;
    }

    fn is_full(&self) -> bool {
        self.tokens >= self.burst
    }
}

/// A connection's place among those mid-handshake, given back on drop.
struct HandshakeSlot {
    admission: Arc<Mutex<Admission>>,
    id: u64,
    admitted: Instant,
    /// Resolves if the connection is evicted before its ClientHello.
    evicted: oneshot::Receiver<()>,
}

/// Why a connection's handshake never began.
#[derive(Debug)]
enum Unheard {
    /// No whole ClientHello arrived within [`CLIENT_HELLO_TIMEOUT`].
    TimedOut,
    /// The peer closed, or sent something that is not a ClientHello.
    Failed(std::io::Error),
    /// A newcomer took its place.
    Evicted,
    /// The server had no handshake to spend on it.
    RateLimited,
}

impl std::fmt::Display for Unheard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimedOut => write!(f, "no ClientHello within {CLIENT_HELLO_TIMEOUT:?}"),
            Self::Failed(error) => write!(f, "no ClientHello: {error}"),
            Self::Evicted => f.write_str("evicted for a newcomer before its ClientHello"),
            Self::RateLimited => f.write_str("over the server's rate of handshakes"),
        }
    }
}

impl std::error::Error for Unheard {}

impl HandshakeSlot {
    /// Read the connection's ClientHello and begin its handshake.
    ///
    /// Reading it is parsing alone; the work a handshake costs starts
    /// only once it is whole. Waiting for all of it, rather than its
    /// first bytes, is what keeps a peer that sends a byte and stalls from
    /// passing for one mid-handshake.
    async fn hello(&mut self, stream: TcpStream) -> Result<StartHandshake<TcpStream>, Unheard> {
        let deadline = self.admitted + CLIENT_HELLO_TIMEOUT;
        let reading = LazyConfigAcceptor::new(Acceptor::default(), stream);
        let read = tokio::select! {
            // First, because an evicted connection's place is already
            // someone else's.
            biased;
            _ = &mut self.evicted => return Err(Unheard::Evicted),
            read = tokio::time::timeout_at(deadline, reading) => read,
        };
        let start = match read {
            Ok(Ok(start)) => start,
            Ok(Err(error)) => {
                self.count(|counts| counts.no_hello += 1);
                return Err(Unheard::Failed(error));
            }
            Err(_) => {
                self.count(|counts| counts.no_hello += 1);
                return Err(Unheard::TimedOut);
            }
        };
        lock(&self.admission).begin(self.id, Instant::now())?;
        Ok(start)
    }

    fn count(&self, count: impl FnOnce(&mut AdmissionCounts)) {
        count(&mut lock(&self.admission).counts);
    }
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        lock(&self.admission).release(self.id);
    }
}

/// The source a per-source limit counts `peer` against: an IPv4 address
/// as itself, whether or not it arrived mapped into IPv6, and an IPv6
/// address as its /48.
///
/// A /48 rather than the /64 a single host is handed, or the /56 many
/// providers delegate to a home: a /48 is what a tunnel broker hands
/// anyone for free, so counting any finer would give one person hundreds
/// of sources. The cost is that customers of one provider who share a
/// /48 share its limits, which handshakes lasting a round trip or two
/// absorb.
fn source_of(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V4(_) => peer,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80))),
        },
    }
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, shared: Arc<Shared>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // A per-connection accept failure (a descriptor limit, a
                // connection reset between accept and return) must not
                // take the listener down with it.
                tracing::warn!("accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Accepted before admitting, so a connection over a limit is
        // closed here rather than left in the kernel's backlog, where it
        // would stand ahead of every other source's.
        //
        // Individual refusals and failures are only debug: anyone can
        // cause them at will, so the log carries them as counts in the
        // periodic report instead.
        let slot = match Admission::admit(&shared.admission, peer.ip(), Instant::now()) {
            Ok(slot) => slot,
            Err(refusal) => {
                tracing::debug!(%peer, ?refusal, "connection refused");
                drop(stream);
                continue;
            }
        };
        stream.set_nodelay(true).ok();
        let acceptor = acceptor.clone();
        let shared = shared.clone();
        tokio::task::spawn_local(async move {
            if let Err(error) = serve(stream, acceptor, shared, slot).await {
                tracing::debug!(%peer, "connection not attached: {error:#}");
            }
        });
    }
}

async fn serve(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    shared: Arc<Shared>,
    mut handshake: HandshakeSlot,
) -> Result<()> {
    let peer = stream.peer_addr().ok();
    let start = handshake.hello(stream).await?;
    let handshaken = tokio::time::timeout_at(
        handshake.admitted + HANDSHAKE_TIMEOUT,
        start.into_stream(acceptor.config().clone()),
    )
    .await;
    let attached = handshaken
        .map_err(|_| anyhow!("no TLS handshake within {HANDSHAKE_TIMEOUT:?}"))
        .and_then(|accepted| accepted.context("TLS handshake"))
        .and_then(|stream| Ok((client_of(&stream, &shared)?, stream)));
    if attached.is_err() {
        handshake.count(|counts| counts.failed += 1);
    }
    drop(handshake);
    let (client, stream) = attached?;

    let iface = shared
        .interfaces
        .by_client(client)
        .ok_or_else(|| anyhow!("client {client} has no interface"))?
        .clone();
    let name = shared.client_names[client].clone();

    // A second connection for the same credential displaces the first:
    // the newer one is the live client, and the older is a session that
    // has already lost its network path. Clearing the egress queue ends
    // the old writer and discards its backlog in one move; the
    // generation that clear establishes is this connection's claim on
    // the interface.
    if iface.is_connected() {
        tracing::info!(client = %name, "displacing an earlier connection");
    }
    iface.egress.clear();
    let session = iface.egress.generation();
    iface.set_connected(true);
    tracing::info!(client = %name, ?peer, "client attached");

    let idle_timeout = Duration::from_secs(shared.tunnel.idle_timeout_secs);
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = TunnelReader::new(read_half, idle_timeout);
    let mut writer = TunnelWriter::new(
        write_half,
        Duration::from_secs(shared.tunnel.keepalive_secs),
    );

    let egress = iface.egress.clone();
    let mut pump = tokio::task::spawn_local(async move {
        pump_writer(&mut writer, &egress, session, idle_timeout).await
    });

    let read_loop = async {
        loop {
            match reader.read_frame().await {
                Ok(frame) => {
                    let ingress = Ingress {
                        iface: iface.id,
                        frame,
                    };
                    if shared.ingress.send(ingress).await.is_err() {
                        break anyhow!("the hub stopped");
                    }
                }
                Err(error) => break anyhow!("{error}"),
            }
        }
    };
    // Either half ending ends the session: a writer that failed or
    // stalled leaves a connection that can no longer deliver anything,
    // and one whose session was ended by a successor's clear has been
    // displaced.
    let reason = tokio::select! {
        reason = read_loop => reason,
        ended = &mut pump => writer_ended(ended),
    };

    // Only tear the interface down if this connection is still the one
    // holding it. A displaced session's writer ends at once, but a
    // successor already owns the interface—marking it down here would
    // silence the live session until *its* idle timer noticed. The
    // successor's clear bumped the generation, which is how this
    // connection knows its claim has lapsed.
    if iface.egress.generation() == session {
        iface.set_connected(false);
        iface.egress.clear();
    }
    pump.abort();
    if reader.malformed() > 0 {
        tracing::warn!(
            client = %name,
            malformed = reader.malformed(),
            "the client sent frames this server could not read"
        );
    }
    tracing::info!(client = %name, ?peer, "client detached: {reason:#}");
    Ok(())
}

/// Which configured client a completed handshake was with.
fn client_of(
    stream: &tokio_rustls::server::TlsStream<TcpStream>,
    shared: &Shared,
) -> Result<usize> {
    // The handshake already proved the peer holds a pinned identity's
    // key, and proved it for the key its certificate names; this is
    // only working out *which* client that was.
    let (_, connection) = stream.get_ref();
    let certificate = connection
        .peer_certificates()
        .and_then(<[_]>::first)
        .ok_or_else(|| anyhow!("the client presented no certificate"))?;
    let address = tls::certificate_key(certificate)
        .ok_or_else(|| anyhow!("the client's certificate carries no key"))?;
    shared
        .by_address
        .get(&address)
        .copied()
        .ok_or_else(|| anyhow!("no client is configured for {address}"))
}

/// Why a session ended, for a writer task that ended first.
pub(crate) fn writer_ended(
    ended: std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
) -> anyhow::Error {
    match ended {
        Ok(Ok(())) => anyhow!("the session was displaced"),
        Ok(Err(error)) => anyhow!("tunnel write failed: {error}"),
        Err(error) => anyhow!("tunnel writer stopped: {error}"),
    }
}

/// Move an interface's received frames into the hub.
fn spawn_ingress(inbound: Arc<TunnelQueue>, iface: InterfaceId, ingress: mpsc::Sender<Ingress>) {
    tokio::task::spawn_local(async move {
        loop {
            match inbound.pop().await {
                crate::tunnel::Dequeued::Frame(frame) => {
                    if ingress.send(Ingress { iface, frame }).await.is_err() {
                        return;
                    }
                }
                crate::tunnel::Dequeued::SessionEnded => return,
            }
        }
    });
}

/// Wire a validated configuration to whichever role it describes.
pub async fn run_config(mut config: Config) -> Result<()> {
    let identity = load_identity(&mut config)?;
    match config.client {
        Some(client) => crate::client::run(identity, client).await,
        None => bind(identity, config).await?.run().await,
    }
}

/// [`bind`] a validated server configuration, loading the identity it
/// names.
pub async fn bind_config(mut config: Config) -> Result<BoundServer> {
    let identity = load_identity(&mut config)?;
    bind(identity, config).await
}

fn load_identity(config: &mut Config) -> Result<BridgeIdentity> {
    BridgeIdentity::load(
        &config
            .identity
            .take()
            .expect("validated: every role has an identity")
            .key_file,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_v4_and_v6_wildcards_bind_the_same_port_side_by_side() {
        let v4 = listen(SocketAddr::from(([0, 0, 0, 0], 0))).unwrap();
        let port = v4.local_addr().unwrap().port();
        match listen(SocketAddr::from(([0u16; 8], port))) {
            Ok(v6) => assert_eq!(v6.local_addr().unwrap().port(), port),
            // A host with no IPv6 at all has nothing to collide with.
            Err(error) if error.kind() != std::io::ErrorKind::AddrInUse => {
                eprintln!("no IPv6 here: {error}");
            }
            Err(error) => panic!("the v6 wildcard collided with the v4 one: {error}"),
        }
    }

    #[test]
    fn a_source_is_an_ipv4_address_or_an_ipv6_slash_48() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(source_of(v4), v4);
        assert_eq!(source_of("::ffff:192.0.2.7".parse().unwrap()), v4);
        assert_eq!(
            source_of("2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap()),
            "2001:db8:1::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            source_of("2001:db8:1:ff00::1".parse().unwrap()),
            source_of("2001:db8:1:1::1".parse().unwrap()),
            "every /56 and /64 in a /48 is the same source"
        );
        assert_ne!(
            source_of("2001:db8:1::1".parse().unwrap()),
            source_of("2001:db8:2::1".parse().unwrap())
        );
    }

    fn admission(now: Instant) -> Arc<Mutex<Admission>> {
        Arc::new(Mutex::new(Admission::new(now)))
    }

    /// A distinct IPv4 source per index.
    fn source(index: usize) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from_bits(0x0a00_0000 + index as u32))
    }

    fn counts(admission: &Mutex<Admission>) -> AdmissionCounts {
        lock(admission).counts
    }

    #[test]
    fn one_source_spends_its_burst_and_then_its_steady_rate() {
        let start = Instant::now();
        let admission = admission(start);
        let peer = source(1);
        // Each slot is given back at once, so only the rate is in play.
        for _ in 0..SOURCE_CONNECTION_BURST as usize {
            assert!(Admission::admit(&admission, peer, start).is_ok());
        }
        assert_eq!(
            Admission::admit(&admission, peer, start).err(),
            Some(Refusal::RateLimited)
        );
        // Another source is untouched by the first one's spending.
        assert!(Admission::admit(&admission, source(2), start).is_ok());

        let later = start + Duration::from_secs_f64(1.0 / SOURCE_CONNECTIONS_PER_SECOND);
        assert!(Admission::admit(&admission, peer, later).is_ok());
        assert_eq!(
            Admission::admit(&admission, peer, later).err(),
            Some(Refusal::RateLimited)
        );
        assert_eq!(counts(&admission).refused_rate, 2);
    }

    /// Admit a connection from `peer` and begin its handshake at once,
    /// as one whose ClientHello arrived with its connect would.
    fn handshake(
        admission: &Arc<Mutex<Admission>>,
        peer: IpAddr,
        now: Instant,
    ) -> Result<HandshakeSlot, Option<Refusal>> {
        let slot = Admission::admit(admission, peer, now).map_err(Some)?;
        lock(admission).begin(slot.id, now).map_err(|_| None)?;
        Ok(slot)
    }

    #[test]
    fn the_server_spends_its_handshake_burst_and_then_its_steady_rate() {
        let start = Instant::now();
        let admission = admission(start);
        let burst = HANDSHAKE_BURST as usize;
        for index in 0..burst {
            assert!(handshake(&admission, source(index), start).is_ok());
        }
        // Admitted, but turned away once its ClientHello has arrived.
        assert_eq!(
            handshake(&admission, source(burst), start).err(),
            Some(None)
        );

        let second = start + Duration::from_secs(1);
        let steady = HANDSHAKES_PER_SECOND as usize;
        for index in burst..burst + steady {
            assert!(handshake(&admission, source(index), second).is_ok());
        }
        assert_eq!(
            handshake(&admission, source(burst + steady), second).err(),
            Some(None)
        );
        assert_eq!(counts(&admission).refused_rate, 2);
    }

    #[test]
    fn connections_that_never_send_a_client_hello_spend_none_of_the_servers_handshakes() {
        let start = Instant::now();
        let admission = admission(start);
        for index in 0..HANDSHAKE_BURST as usize * 4 {
            // Each closes, or is closed, without a ClientHello.
            drop(Admission::admit(&admission, source(index), start).unwrap());
        }
        assert!(handshake(&admission, source(usize::MAX >> 40), start).is_ok());
    }

    /// Sources hammering the server get only their own rates' worth of
    /// handshakes, so short of the 64 it takes to spend the server's
    /// whole rate, a client that tries once a second gets one every time.
    #[test]
    fn sources_hammering_the_server_leave_handshakes_for_everyone_else() {
        let start = Instant::now();
        let admission = admission(start);
        let attackers = 60;
        let legitimate = source(attackers);
        let tick = Duration::from_millis(10);
        let mut now = start;
        let mut admitted = 0;
        for step in 0..6000 {
            for attacker in 0..attackers {
                // Admitted or not, each closes at once, holding nothing.
                drop(handshake(&admission, source(attacker), now));
            }
            if step % 100 == 0 {
                admitted += usize::from(handshake(&admission, legitimate, now).is_ok());
            }
            now += tick;
        }
        assert_eq!(admitted, 60);
    }

    #[test]
    fn a_source_at_its_share_of_handshakes_is_refused_without_spending_its_rate() {
        let start = Instant::now();
        let admission = admission(start);
        let peer = source(1);
        let held: Vec<_> = (0..MAX_HANDSHAKES_PER_SOURCE)
            .map(|_| Admission::admit(&admission, peer, start).unwrap())
            .collect();
        for _ in 0..100 {
            assert_eq!(
                Admission::admit(&admission, peer, start).err(),
                Some(Refusal::Busy)
            );
        }
        drop(held);
        // The refusals spent nothing, so what is left of the burst is
        // still there.
        let left = SOURCE_CONNECTION_BURST as usize - MAX_HANDSHAKES_PER_SOURCE;
        for _ in 0..left {
            assert!(Admission::admit(&admission, peer, start).is_ok());
        }
    }

    #[test]
    fn rate_buckets_of_sources_gone_quiet_are_forgotten() {
        let start = Instant::now();
        let admission = admission(start);
        for index in 0..SOURCE_BUCKETS_PRUNED_AT {
            drop(Admission::admit(&admission, source(index), start).unwrap());
        }
        // Long enough for every one of them to have refilled.
        let later = start + Duration::from_secs(1);
        drop(Admission::admit(&admission, source(SOURCE_BUCKETS_PRUNED_AT), later).unwrap());
        let held = lock(&admission);
        assert_eq!(held.connections_by_source.len(), 1);
        assert_eq!(held.prune_at, SOURCE_BUCKETS_PRUNED_AT);
    }

    #[test]
    fn rate_buckets_of_busy_sources_are_not_swept_on_every_newcomer() {
        let start = Instant::now();
        let admission = admission(start);
        for index in 0..SOURCE_BUCKETS_PRUNED_AT {
            drop(Admission::admit(&admission, source(index), start).unwrap());
        }
        // Not yet refilled, so none can be forgotten; the next sweep
        // waits for the map to double.
        drop(Admission::admit(&admission, source(SOURCE_BUCKETS_PRUNED_AT), start).unwrap());
        let held = lock(&admission);
        assert_eq!(
            held.connections_by_source.len(),
            SOURCE_BUCKETS_PRUNED_AT + 1
        );
        assert_eq!(held.prune_at, 2 * SOURCE_BUCKETS_PRUNED_AT);
    }

    /// Fill every place with a connection from its own source, one every
    /// 10 ms, returning the slots and when the last was admitted.
    fn fill(admission: &Arc<Mutex<Admission>>, start: Instant) -> (Vec<HandshakeSlot>, Instant) {
        let step = Duration::from_millis(10);
        let mut now = start;
        let mut slots = Vec::new();
        for index in 0..MAX_HANDSHAKES {
            slots.push(Admission::admit(admission, source(index), now).unwrap());
            now += step;
        }
        (slots, now)
    }

    #[test]
    fn a_full_server_evicts_its_oldest_connection_without_a_client_hello_for_a_newcomer() {
        let start = Instant::now();
        let admission = admission(start);
        let (mut slots, now) = fill(&admission, start);
        // The two oldest have begun their handshakes, so the third is the
        // oldest still without a ClientHello.
        assert!(lock(&admission).begin(slots[0].id, now).is_ok());
        assert!(lock(&admission).begin(slots[1].id, now).is_ok());

        let newcomer = Admission::admit(&admission, source(MAX_HANDSHAKES), now);
        assert!(newcomer.is_ok());
        assert_eq!(counts(&admission).evicted, 1);
        assert!(matches!(
            slots[2].evicted.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        let held = lock(&admission);
        assert!(!held.pending.contains_key(&slots[2].id));
        for slot in [&slots[0], &slots[1], &slots[3]] {
            assert!(held.pending.contains_key(&slot.id));
        }
        drop(held);
        assert_eq!(lock(&admission).pending.len(), MAX_HANDSHAKES);
        // The evicted connection's own slot, dropped late, gives back
        // nothing twice, and its ClientHello arriving late begins nothing.
        assert!(matches!(
            lock(&admission).begin(slots[2].id, now),
            Err(Unheard::Evicted)
        ));
        slots.remove(2);
        assert_eq!(lock(&admission).pending.len(), MAX_HANDSHAKES);
    }

    #[test]
    fn a_full_server_never_evicts_a_handshake_in_progress() {
        let start = Instant::now();
        let admission = admission(start);
        let (slots, now) = fill(&admission, start);
        for slot in &slots {
            assert!(lock(&admission).begin(slot.id, now).is_ok());
        }
        assert_eq!(
            Admission::admit(&admission, source(MAX_HANDSHAKES), now).err(),
            Some(Refusal::Busy)
        );
        assert_eq!(counts(&admission).evicted, 0);
    }

    #[test]
    fn a_full_server_never_evicts_a_connection_only_just_admitted() {
        let start = Instant::now();
        let admission = admission(start);
        let (slots, now) = fill(&admission, start);
        // Everything but the newest has begun its handshake; that one has
        // had no time to send its ClientHello.
        for slot in &slots[..MAX_HANDSHAKES - 1] {
            assert!(lock(&admission).begin(slot.id, now).is_ok());
        }
        assert_eq!(
            Admission::admit(&admission, source(MAX_HANDSHAKES), now).err(),
            Some(Refusal::Busy)
        );
        // Once it has gone without for long enough, it is fair game.
        let later = now + EVICTABLE_AFTER;
        assert!(Admission::admit(&admission, source(MAX_HANDSHAKES), later).is_ok());
        assert_eq!(counts(&admission).evicted, 1);
    }

    async fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// What a bridge client sends first.
    fn client_hello() -> Vec<u8> {
        let credential = Credential::for_identity(&BridgeIdentity::from_seed(&[7; 32])).unwrap();
        let config = tls::client_config(&credential, credential.address).unwrap();
        let name = tls::server_name("umsh-bridge").unwrap();
        let mut connection = tokio_rustls::rustls::ClientConnection::new(config, name).unwrap();
        let mut hello = Vec::new();
        connection.write_tls(&mut hello).unwrap();
        hello
    }

    #[tokio::test]
    async fn a_client_hello_begins_a_handshake_that_can_no_longer_be_evicted() {
        use tokio::io::AsyncWriteExt as _;
        let (server, mut client) = connected().await;
        client.write_all(&client_hello()).await.unwrap();
        let admission = admission(Instant::now());
        let mut slot = Admission::admit(&admission, source(1), Instant::now()).unwrap();
        assert!(slot.hello(server).await.is_ok());
        assert!(lock(&admission).pending[&slot.id].evict.is_none());
        assert!(!lock(&admission).evict_one(Instant::now() + CLIENT_HELLO_TIMEOUT));
    }

    #[tokio::test]
    async fn a_connection_that_sends_part_of_a_client_hello_times_out_still_evictable() {
        use tokio::io::AsyncWriteExt as _;
        let (server, mut client) = connected().await;
        let hello = client_hello();
        client.write_all(&hello[..hello.len() - 1]).await.unwrap();
        tokio::time::pause();
        let start = Instant::now();
        let admission = admission(start);
        let mut slot = Admission::admit(&admission, source(1), start).unwrap();
        let heard = slot.hello(server).await;
        assert!(matches!(heard, Err(Unheard::TimedOut)), "{heard:?}");
        assert!(start.elapsed() - CLIENT_HELLO_TIMEOUT < Duration::from_millis(10));
        assert!(lock(&admission).pending[&slot.id].evict.is_some());
        assert_eq!(counts(&admission).no_hello, 1);
    }

    #[tokio::test]
    async fn a_connection_that_sends_part_of_a_client_hello_is_evicted_for_a_newcomer() {
        use tokio::io::AsyncWriteExt as _;
        let (server, mut client) = connected().await;
        client.write_all(&client_hello()[..1]).await.unwrap();
        tokio::time::pause();
        let start = Instant::now();
        let admission = admission(start);
        let mut slot = Admission::admit(&admission, source(1), start).unwrap();
        let evicting = async {
            tokio::time::sleep(EVICTABLE_AFTER).await;
            lock(&admission).evict_one(Instant::now())
        };
        let (heard, evicted) = tokio::join!(slot.hello(server), evicting);
        assert!(evicted);
        assert!(matches!(heard, Err(Unheard::Evicted)), "{heard:?}");
        assert!(start.elapsed() - EVICTABLE_AFTER < Duration::from_millis(10));
    }

    #[tokio::test]
    async fn a_connection_closed_without_a_client_hello_is_counted_as_such() {
        let (server, client) = connected().await;
        drop(client);
        let admission = admission(Instant::now());
        let mut slot = Admission::admit(&admission, source(1), Instant::now()).unwrap();
        let heard = slot.hello(server).await;
        assert!(matches!(heard, Err(Unheard::Failed(_))), "{heard:?}");
        assert_eq!(counts(&admission).no_hello, 1);
    }
}
