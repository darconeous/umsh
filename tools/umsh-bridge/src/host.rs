//! Host interfaces: a plain socket presenting a simulated ULCP device
//! whose radio is the bridge.
//!
//! Every other interface fronts a real radio, and the node behind that
//! radio is what makes a crossing safe. A host interface has neither. It
//! exists so that a host with no radio at all—an iOS simulator build,
//! `umshctl --tcp`, a test—can join the bridged medium as an ordinary
//! node, running its own MAC over a device that is real code and a
//! fictional PHY.
//!
//! The device is the production [`Session`], wrapped by
//! [`SimulatedDevice`]. Two seams connect it to the bridge: what the
//! session transmits is drained into the hub, and what the hub delivers
//! is fed through the session's real receive path. Neither direction
//! carries measurements, because nothing here measured anything—see
//! the spec's [Host Interfaces].
//!
//! The session outlives any one connection, exactly as a radio outlives
//! the host that unplugs from it: `attach`/`detach` follow the socket,
//! and provisioned state survives a reconnect.
//!
//! [Host Interfaces]: https://darconeous.github.io/umsh/docs/protocol/internet-bridging.html#host-interfaces
//! [`Session`]: umsh_ulcp_device::Session

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use umsh_ulcp::meta::RxMeta;
use umsh_ulcp::profiles;
use umsh_ulcp_simdev::{
    DutyLedger, RadioRxInfo, RadioSettings, RxGains, SessionConfig, SimulatedDevice,
};

use crate::config::HostEntry;
use crate::iface::{Ingress, Interface, InterfaceId};
use crate::tunnel::{Dequeued, TunnelFrame, TunnelQueue};

/// How much socket data to take in one read. ULCP frames are small; this
/// only bounds a burst.
const READ_CHUNK: usize = 4096;

/// How long one write to the host may block. The writes happen outside
/// [`HostRelay::next_event`], so a host that stops reading would
/// otherwise stall this relay—its listener and its hub delivery with it.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// The shape of a bridge's soft device.
///
/// Deliberately spare. A board's capabilities describe hardware, and
/// this has none: no battery to sample, no light sensor, no receiver, no
/// Bluetooth to switch off, no Wi-Fi and no stack of its own (the
/// bridge's own network is the operator's business, not a property
/// surface), and above all no node—see
/// [`SessionConfig::mac_node`], which is what keeps a participant from
/// mistaking this for something it can backhaul through.
///
/// The soft device behind a host interface.
///
/// Its identity secrets come from the CSPRNG, never the simulator's
/// deterministic sequence: what the bridge carries reaches the real mesh,
/// so a key a host asks this device to generate signs real traffic.
fn host_device() -> SimulatedDevice {
    SimulatedDevice::with_secret_generator(session_config(), || {
        let mut secret = [0; 32];
        rand::fill(&mut secret);
        secret
    })
}

/// The duty limit is left wide open. A simulated transmission spends no
/// airtime, so a duty ledger here would throttle a host against a budget
/// it is not consuming; the interface's frame rate limit is the control
/// that means something, and the configuration requires one.
fn session_config() -> SessionConfig {
    SessionConfig {
        dev_version: concat!("umsh-bridge-host/", env!("CARGO_PKG_VERSION")),
        dev_model: None,
        reset_detail: None,
        panic_message: None,
        default_device_name: "Bridged host interface",
        mtu: 255,
        tx_preamble_symbols: 32,
        sync_word: profiles::DEFAULT.sync_word,
        min_tx_power_dbm: -9,
        max_tx_power_dbm: 22,
        rx_gains: RxGains::NONE,
        freq_khz_min: 150_000,
        freq_khz_max: 960_000,
        defaults: RadioSettings {
            enabled: false,
            freq_khz: profiles::DEFAULT.freq_khz,
            bw_hz: profiles::DEFAULT.bw_hz,
            sf: profiles::DEFAULT.sf,
            cr_denom: profiles::DEFAULT.cr_denom,
            tx_power_dbm: profiles::DEFAULT_TX_POWER_DBM,
            duty_cycled_rx: false,
            rx_gain_db: None,
        },
        default_duty_limit: 0xFFFF,
        duty: Box::leak(Box::new(DutyLedger::new())),
        battery_diagnostics: Default::default(),
        battery: None,
        alert: None,
        time: None,
        gnss: None,
        display_motion_wake: false,
        // No sounder to cue a held message with.
        host_custody: false,
        illuminance: false,
        temperatures: false,
        ble: false,
        ble_pairing: false,
        ble_address: None,
        ble_pin: false,
        uart_links: Default::default(),
        // A host interface is a task inside this process; there is no
        // hardware for `CMD_REBOOT` to restart, and restarting the
        // bridge is the operator's business.
        reboot: false,
        dev_identity: true,
        messaging: false,
        // A soft device on the bridge has no antenna of its own.
        stats: None,
        mac_node: false,
        meshcore_forwarder: false,
        lan_bearer: umsh_ulcp_simdev::LanBearerRole::None,
        wifi: None,
        ip: None,
        bridge_client: false,
        // A process has no bus to expose.
        i2c_buses: &[],
        i2c_devices: &[],
        node_msg: None,
    }
}

/// Metadata for a frame nobody measured.
///
/// A frame reaching a host crossed no air: it was measured on some other
/// segment, by some other radio, and reporting that measurement here
/// would attribute it to a reception that never happened.
fn unmeasured() -> Vec<u8> {
    let mut meta = [0u8; RxMeta::WIRE_LEN];
    RxMeta {
        rssi_dbm: None,
        lqi: None,
        snr_cb: None,
    }
    .encode(&mut meta)
    .expect("buffer sized with WIRE_LEN");
    meta.to_vec()
}

/// Open a host interface's listener. The server binds every one before
/// it starts serving, so a port it cannot have stops it at startup
/// rather than leaving the interface down.
pub async fn bind(entry: &HostEntry) -> Result<TcpListener> {
    TcpListener::bind(entry.listen)
        .await
        .with_context(|| format!("listening on {} for host \"{}\"", entry.listen, entry.name))
}

/// One host interface: its listener, its device, and the relay between
/// them.
pub struct HostRelay {
    name: String,
    listener: TcpListener,
    iface: Arc<Interface>,
    ingress: mpsc::Sender<Ingress>,
    /// Monotonic clock for the session, in milliseconds since start.
    started: tokio::time::Instant,
}

impl HostRelay {
    /// `listener` is the one [`bind`] opened for `entry`.
    pub fn new(
        entry: &HostEntry,
        listener: TcpListener,
        iface: Arc<Interface>,
        ingress: mpsc::Sender<Ingress>,
    ) -> Self {
        Self {
            name: entry.name.clone(),
            listener,
            iface,
            ingress,
            started: tokio::time::Instant::now(),
        }
    }

    /// Serve this interface for as long as the process runs.
    ///
    /// One device, many connections: the session is built once here, and
    /// each accepted socket attaches to it and detaches on the way out.
    pub async fn run(self) {
        let listener = &self.listener;
        if let Ok(listen) = listener.local_addr() {
            if listen.ip().is_loopback() {
                tracing::info!(iface = %self.name, %listen, "host interface listening");
            } else {
                tracing::warn!(
                    iface = %self.name,
                    %listen,
                    "host interface listening off the loopback: this socket is unauthenticated \
                     and whoever reaches it has an RF presence on every segment this bridge \
                     touches"
                );
            }
        }

        let mut device = host_device();
        let mut current: Option<TcpStream> = None;
        let mut session = self.iface.egress.generation();
        let mut buf = vec![0u8; READ_CHUNK];

        loop {
            let event = self
                .next_event(listener, current.as_mut(), session, &mut buf)
                .await;

            match event {
                Event::Accepted(stream, peer) => {
                    if current.is_some() {
                        // Newest wins, as for a tunnel client: the older
                        // connection has stopped being the live host,
                        // and holding the interface for it would wedge
                        // this listener behind a socket nobody is
                        // reading.
                        tracing::info!(iface = %self.name, "displacing an earlier host");
                        device.detach();
                    }
                    stream.set_nodelay(true).ok();
                    tracing::info!(iface = %self.name, ?peer, "host attached");

                    // A socket is a cable: attaching resets exactly the
                    // session-scoped state a DTR drop would, and the
                    // egress queue starts empty rather than replaying
                    // what the last host never read.
                    self.iface.egress.clear();
                    session = self.iface.egress.generation();
                    device.attach();
                    self.iface.set_connected(true);
                    current = Some(stream);
                }
                Event::AcceptFailed(error) => {
                    // A per-connection accept failure must not take the
                    // listener down with it.
                    tracing::warn!(iface = %self.name, "accept failed: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Event::Closed(reason) => {
                    self.detach(&mut device, &mut current, reason);
                    continue;
                }
                Event::Read(len) => {
                    // A socket is a connection link: a frame lost on it
                    // means the connection failed at what it exists to
                    // do, and the session ends with it (spec §Sessions).
                    if let Err(error) = device.ingest(&buf[..len], self.now_ms()) {
                        self.detach(&mut device, &mut current, format!("frame lost: {error}"));
                    }
                    self.drain_transmissions(&mut device);
                }
                Event::Deliver(frame) => {
                    device.inject_radio_rx_with_info(
                        &frame.data,
                        &RadioRxInfo::default(),
                        self.now_ms(),
                    );
                    // Delivering a frame can make the session transmit—
                    // an acknowledgment it was asked to send on the
                    // host's behalf, say.
                    self.drain_transmissions(&mut device);
                }
            }

            // Whatever the device has to say goes out on the connection
            // that is live now, which a displacement may have just
            // replaced.
            let Some(stream) = current.as_mut() else {
                continue;
            };
            while let Some(wire) = device.take_outbound() {
                let reason =
                    match tokio::time::timeout(WRITE_TIMEOUT, stream.write_all(&wire)).await {
                        Ok(Ok(())) => continue,
                        Ok(Err(error)) => format!("write failed: {error}"),
                        Err(_elapsed) => "write stalled".to_string(),
                    };
                self.detach(&mut device, &mut current, reason);
                break;
            }
        }
    }

    /// Wait for whichever comes first: a new host, bytes from the
    /// current one, or a frame to deliver to it.
    ///
    /// The device is not borrowed here, and the writes that follow
    /// happen after this returns, so both directions drive one
    /// `&mut SimulatedDevice` without holding a borrow across an await.
    async fn next_event(
        &self,
        listener: &TcpListener,
        stream: Option<&mut TcpStream>,
        session: u64,
        buf: &mut [u8],
    ) -> Event {
        let queue: &TunnelQueue = &self.iface.egress;
        match stream {
            // No host attached: nothing to read, and nothing to deliver
            // to. The interface is down, so the hub queues nothing for
            // it anyway.
            None => match listener.accept().await {
                Ok((stream, peer)) => Event::Accepted(stream, peer),
                Err(error) => Event::AcceptFailed(error),
            },
            Some(stream) => {
                let accept = listener.accept();
                let read = stream.read(buf);
                tokio::pin!(accept, read);
                core::future::poll_fn(|cx| {
                    // The socket first: a host waiting on a response is
                    // the common case, and draining its request is what
                    // produces one. `read` is cancel-safe, so losing this
                    // poll to either branch below loses no bytes.
                    if let Poll::Ready(result) = read.as_mut().poll(cx) {
                        return Poll::Ready(match result {
                            Ok(0) => Event::Closed("host closed the connection".to_string()),
                            Ok(len) => Event::Read(len),
                            Err(error) => Event::Closed(format!("read failed: {error}")),
                        });
                    }
                    if let Poll::Ready(result) = accept.as_mut().poll(cx) {
                        return Poll::Ready(match result {
                            Ok((stream, peer)) => Event::Accepted(stream, peer),
                            Err(error) => Event::AcceptFailed(error),
                        });
                    }
                    match queue.poll_pop(session, cx) {
                        Poll::Ready(Dequeued::Frame(frame)) => Poll::Ready(Event::Deliver(frame)),
                        // Only this task clears the queue, and only
                        // between polls, so the generation cannot move
                        // underneath a live connection.
                        Poll::Ready(Dequeued::SessionEnded) => {
                            Poll::Ready(Event::Closed("session ended".to_string()))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await
            }
        }
    }

    /// Put the interface down and let go of the host that was on it.
    fn detach(
        &self,
        device: &mut SimulatedDevice,
        current: &mut Option<TcpStream>,
        reason: String,
    ) {
        if current.take().is_none() {
            return;
        }
        self.iface.set_connected(false);
        self.iface.egress.clear();
        device.detach();
        tracing::info!(iface = %self.name, "host detached: {reason}");
    }

    /// Move everything the device transmitted into the hub.
    fn drain_transmissions(&self, device: &mut SimulatedDevice) {
        for data in device.take_transmitted() {
            let frame = TunnelFrame::new(data, unmeasured());
            // The hub is the only consumer and its work per frame is
            // bounded; a full channel means the process is shutting
            // down.
            if self
                .ingress
                .try_send(Ingress {
                    iface: self.iface.id,
                    frame,
                })
                .is_err()
            {
                tracing::warn!(iface = %self.name, "the hub is not keeping up; dropped a frame");
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

enum Event {
    /// A host connected. If one was already attached, it is displaced.
    Accepted(TcpStream, std::net::SocketAddr),
    AcceptFailed(std::io::Error),
    /// Bytes from the attached host, in the shared buffer.
    Read(usize),
    /// A frame from the hub, for the attached host.
    Deliver(TunnelFrame),
    /// The attached host is gone, for the reason given.
    Closed(String),
}

/// The interface a host relay serves, for the server's wiring.
pub type HostInterfaceId = InterfaceId;

#[cfg(test)]
mod tests {
    use super::*;
    use umsh_ulcp::meta::RxMeta;

    #[test]
    fn a_bridge_host_device_claims_no_node() {
        // The whole safety argument for a host interface rests on this:
        // the device has no node, says so, and a participant that would
        // otherwise backhaul through it is refused by its own check.
        assert!(!session_config().mac_node);
    }

    #[test]
    fn a_bridge_host_device_claims_no_hardware_it_lacks() {
        let config = session_config();
        assert!(config.battery.is_none());
        assert!(
            config.alert.is_none(),
            "no alert, so nothing polls a deadline"
        );
        assert!(config.time.is_none());
        assert!(config.gnss.is_none());
        assert!(!config.illuminance);
        assert!(!config.ble);
    }

    /// Have `device` generate its identity, as `umshctl identity
    /// generate` does, and return the public key it reports.
    fn generate_identity(device: &mut SimulatedDevice) -> Vec<u8> {
        use umsh_ulcp::ids::prop;
        use umsh_ulcp::{Frame, PropPayload, frame, hdlc};

        fn exchange(device: &mut SimulatedDevice, request: &[u8]) -> Vec<Vec<u8>> {
            let mut wire = vec![0; hdlc::max_encoded_len(request.len())];
            let len = hdlc::encode_frame(request, &mut wire).unwrap();
            device.ingest(&wire[..len], 0).unwrap();
            let mut frames = Vec::new();
            while let Some(wire) = device.take_outbound() {
                let mut decoder = hdlc::Decoder::<1024>::new();
                frames.extend(
                    wire.into_iter()
                        .find_map(|byte| decoder.push(byte).map(|f| f.unwrap().to_vec())),
                );
            }
            frames
        }

        let mut request = [0; 16];
        let len = frame::prop_set(&mut request, 1, prop::DEV_PRIVATE_KEY, &[]).unwrap();
        exchange(device, &request[..len]);
        let len = frame::prop_get(&mut request, 2, prop::DEV_KEY).unwrap();
        let frames = exchange(device, &request[..len]);
        let parsed = Frame::parse(&frames[0]).unwrap();
        let payload = PropPayload::parse(parsed.payload).unwrap();
        assert_eq!(payload.key, prop::DEV_KEY);
        assert_eq!(payload.value.len(), 32, "the device holds an identity");
        payload.value.to_vec()
    }

    #[test]
    fn host_interfaces_generate_unpredictable_identities() {
        // The simulator's own sequence is a well-known key, the same on
        // every device built with it.
        let mut simulated = SimulatedDevice::new(session_config());
        simulated.attach();
        let well_known = generate_identity(&mut simulated);

        let mut first = host_device();
        let mut second = host_device();
        first.attach();
        second.attach();
        let first = generate_identity(&mut first);
        let second = generate_identity(&mut second);
        assert_ne!(first, second);
        assert_ne!(first, well_known);
        assert_ne!(second, well_known);
    }

    #[test]
    fn delivered_frames_carry_no_measurements() {
        let meta = unmeasured();
        let decoded = RxMeta::decode(&meta).expect("fixed-size metadata");
        assert_eq!(decoded.rssi_dbm, None);
        assert_eq!(decoded.snr_cb, None);
        assert_eq!(decoded.lqi, None);
    }
}
