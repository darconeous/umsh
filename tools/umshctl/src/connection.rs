//! Finding a device, opening a link to it, and holding the attached
//! session.
//!
//! Discovery is BLE-only on purpose. Identifying a ULCP device over
//! serial means opening the port and speaking to whatever is behind it,
//! and opening a port has side effects—DTR toggles reset some boards,
//! and a 1200-baud touch is this repository's own DFU trigger. A bench
//! is full of `usbmodem`/`usbserial` devices that are not ULCP radios,
//! so a serial port is used only when the user names one. BLE scanning
//! is passive and filtered to the ULCP GATT service, so it cannot land
//! on a foreign device.

use std::cell::RefCell;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};

use umsh::ulcp::{FrameLink, UlcpDevice, UlcpDeviceConfig, UlcpError};

use crate::command::capture::pcap::{PcapDirection, PcapWriter};
use crate::output;

/// How long a recovered BLE link waits for the adapter to be powered on.
///
/// The machine slept, or Bluetooth was toggled: the adapter is the thing
/// that is about to come back, and a scan against it while it is off
/// can only time out. A day is "indefinitely" without being forever.
const RECOVERY_POWER_ON_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// How long general discovery listens before deciding what it found.
const DISCOVERY_WINDOW: Duration = Duration::from_secs(2);

/// How much longer discovery listens when the first window came up
/// empty (or missed the saved default). Power-conscious boards can
/// straddle a two-second advertising window.
const DISCOVERY_EXTENSION: Duration = Duration::from_secs(3);

/// The RF parameters here only size the driver's airtime-derived
/// timeouts; an administrative or tethered attach never writes PHY
/// configuration.
pub fn attach_config() -> UlcpDeviceConfig {
    let profile = umsh::ulcp_wire::profiles::DEFAULT;
    let mut config = UlcpDeviceConfig::new(
        profile.freq_khz,
        profile.bw_hz,
        profile.sf,
        profile.cr_denom,
    );
    config.uart_window = UART_WINDOW.get().copied();
    config
}

/// `--uart-window`: the window every attach in this process paces a
/// radio on a UART with. Set once, before the first attach.
static UART_WINDOW: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

/// Pace radios on a UART with `window` octets per XON, 0 for plain
/// XON/XOFF.
pub fn set_uart_window(window: u16) {
    let _ = UART_WINDOW.set(window);
}

/// How long a mesh session waits for one command to come back.
///
/// Strictly longer than the driver's own per-request budget, so a
/// command that ran out of patience is reported by the driver—which
/// knows whether the device was unreachable or this tool unlisted—and
/// not by the handle, which would only know that nothing arrived.
const MESH_RESPONSE_TIMEOUT: Duration = Duration::from_secs(200);

/// The attach configuration for a device reached over the mesh.
///
/// `phy` describes the *local* radio, adopted from it before the link
/// was borrowed; over a mesh session those numbers only size airtime
/// estimates that nothing on this path consults.
pub fn mesh_attach_config(phy: UlcpDeviceConfig) -> UlcpDeviceConfig {
    UlcpDeviceConfig {
        response_timeout: MESH_RESPONSE_TIMEOUT,
        ..phy
    }
}

/// A device this tool knows how to reach, in the form it would use to
/// reach it again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Serial {
        port: String,
        baud: u32,
    },
    /// `selector` is whatever identifies the radio to
    /// `BleFrameLink::connect`: a platform peripheral id when discovery
    /// chose it, or the user's own name fragment.
    Ble {
        selector: String,
        name: Option<String>,
    },
    /// A serial link carried over a socket: the bytes are the same
    /// HDLC-Lite frames a UART would carry, so anything that bridges a
    /// port to a listening socket serves a radio this way.
    Tcp {
        host: String,
        port: u16,
    },
    /// A virtual radio in this process whose PHY is the LAN bearer's
    /// IP multicast group: no hardware, and the mesh reached through
    /// whichever radios on the LAN forward to it.
    Lan {
        /// The group to use instead of the radio's own, if any.
        group: Option<std::net::SocketAddrV4>,
    },
    /// A device reached over the mesh rather than a wire, through the
    /// Node Management binding. Opening one borrows whatever radio is
    /// attached; the session that results is a device handle like any
    /// other, and the local radio is not reachable again until it ends.
    Mesh {
        key: [u8; 32],
    },
}

impl Target {
    /// Short transport tag for the prompt and for announcements.
    pub fn transport(&self) -> &'static str {
        match self {
            Self::Serial { .. } => "serial",
            Self::Ble { .. } => "ble",
            Self::Tcp { .. } => "tcp",
            Self::Lan { .. } => "lan",
            Self::Mesh { .. } => "mesh",
        }
    }

    /// What to call this device before it has told us its own name.
    pub fn provisional_label(&self) -> String {
        match self {
            Self::Serial { port, .. } => {
                port.rsplit('/').next().unwrap_or(port.as_str()).to_string()
            }
            Self::Ble { selector, name } => name.clone().unwrap_or_else(|| selector.clone()),
            Self::Tcp { host, port } => format_endpoint(host, *port),
            Self::Lan { group: Some(group) } => format!("lan {group}"),
            Self::Lan { group: None } => "lan".to_string(),
            Self::Mesh { key } => umsh::core::PublicKey(*key).to_string(),
        }
    }
}

/// Render a host and port the way the user would type them, bracketing
/// a bare IPv6 literal so the result parses back.
pub fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Parse a `host:port` endpoint, accepting a bracketed IPv6 literal.
///
/// The port is required: a bare host would have to guess a port number,
/// and there is no registered one to guess.
pub fn parse_endpoint(spec: &str) -> Result<(String, u16)> {
    let spec = spec.trim();
    let (host, port) = if let Some(rest) = spec.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("unterminated IPv6 literal in {spec:?}"))?;
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("{spec:?} names no port (expected [host]:port)"))?;
        (host, port)
    } else {
        spec.rsplit_once(':')
            .ok_or_else(|| anyhow!("{spec:?} names no port (expected host:port)"))?
    };
    if host.is_empty() {
        bail!("{spec:?} names no host");
    }
    let port: u16 = port
        .parse()
        .with_context(|| format!("{port:?} is not a port number"))?;
    if port == 0 {
        bail!("port 0 is not a destination");
    }
    Ok((host.to_string(), port))
}

// ---------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------

/// Every transport this tool can open, as one type, so a REPL can move
/// between them without the session being generic over the link.
pub enum AnyLink {
    #[cfg(feature = "serial-radio")]
    Serial(umsh::ulcp::SerialFrameLink<tokio_serial::SerialStream>),
    #[cfg(feature = "ble-radio")]
    Ble(umsh::ulcp::BleFrameLink),
    /// Ungated: a socket needs no driver crate, so every build can reach
    /// a bridged radio.
    Tcp(umsh::ulcp::SerialFrameLink<tokio::net::TcpStream>),
    /// The LAN virtual radio, over its in-process pipe.
    Lan(umsh::ulcp::SerialFrameLink<tokio::io::DuplexStream>),
    /// Ungated too: the mesh is reached through whatever radio is
    /// already attached, so it needs no transport of its own.
    Mesh(umsh::ulcp_mesh::MeshFrameLink),
    /// No transport at all. What a handle holds between losing its link
    /// and being given the next one, so the old link can be closed while
    /// the handle keeps existing; also what keeps the type inhabited in
    /// a build with no transport feature.
    Unavailable,
}

/// How long a serial port stays open after the last write; see
/// [`AnyLink::close`].
#[cfg(feature = "serial-radio")]
const SERIAL_CLOSE_LINGER: Duration = Duration::from_millis(250);

impl AnyLink {
    /// Let go of the transport, waiting a bounded moment where the far
    /// end has to be told.
    ///
    /// A BLE radio admits one connection and stops advertising while it
    /// holds one, so a link being replaced is closed before the next one
    /// is looked for.
    ///
    /// A serial port lingers before it is dropped. macOS can discard
    /// bytes a USB serial port has not yet put on the bus when the port
    /// closes, even after a flush, and the commands that end a session—
    /// `CMD_REBOOT`, `CMD_FACTORY_RESET`—are answered by nothing, so no
    /// reply proves they arrived.
    pub async fn close(self) {
        match self {
            #[cfg(feature = "ble-radio")]
            Self::Ble(link) => link.close().await,
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => {
                tokio::time::sleep(SERIAL_CLOSE_LINGER).await;
                drop(link);
            }
            _ => {}
        }
    }
}

impl FrameLink for AnyLink {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<(), UlcpError> {
        match self {
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => link.send_frame(frame).await,
            #[cfg(feature = "ble-radio")]
            Self::Ble(link) => link.send_frame(frame).await,
            Self::Tcp(link) => link.send_frame(frame).await,
            Self::Lan(link) => link.send_frame(frame).await,
            Self::Mesh(link) => link.send_frame(frame).await,
            Self::Unavailable => Err(UlcpError::Disconnected),
        }
    }

    fn poll_recv_frame(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<Vec<u8>, UlcpError>> {
        match self {
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => link.poll_recv_frame(cx),
            #[cfg(feature = "ble-radio")]
            Self::Ble(link) => link.poll_recv_frame(cx),
            Self::Tcp(link) => link.poll_recv_frame(cx),
            Self::Lan(link) => link.poll_recv_frame(cx),
            Self::Mesh(link) => link.poll_recv_frame(cx),
            Self::Unavailable => core::task::Poll::Ready(Err(UlcpError::Disconnected)),
        }
    }

    fn sessions_in_band(&self) -> bool {
        match self {
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => link.sessions_in_band(),
            #[cfg(feature = "ble-radio")]
            Self::Ble(link) => link.sessions_in_band(),
            Self::Tcp(link) => link.sessions_in_band(),
            Self::Lan(link) => link.sessions_in_band(),
            Self::Mesh(link) => link.sessions_in_band(),
            Self::Unavailable => false,
        }
    }

    // Every HDLC-Lite link takes XON and XOFF; only a UART acts on them.
    async fn send_flow(&mut self, octet: u8) -> Result<(), UlcpError> {
        match self {
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => link.send_flow(octet).await,
            Self::Tcp(link) => link.send_flow(octet).await,
            Self::Lan(link) => link.send_flow(octet).await,
            _ => Ok(()),
        }
    }

    fn pace(&mut self, window: u16) {
        match self {
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => link.pace(window),
            Self::Tcp(link) => link.pace(window),
            Self::Lan(link) => link.pace(window),
            _ => {}
        }
    }

    fn withhold_xon(&mut self, withheld: bool) {
        match self {
            #[cfg(feature = "serial-radio")]
            Self::Serial(link) => link.withhold_xon(withheld),
            Self::Tcp(link) => link.withhold_xon(withheld),
            Self::Lan(link) => link.withhold_xon(withheld),
            _ => {}
        }
    }
}

/// The pcap sink shared by the link wrapper (ULCP frames) and the
/// capture loop (radio frames).
///
/// It is installed and removed at runtime rather than fixed at attach,
/// so a `capture --pcap` inside the REPL can record the session's own
/// control traffic without the session having been opened for capture.
pub type FrameTap = Rc<RefCell<Option<PcapWriter>>>;

pub fn new_tap() -> FrameTap {
    Rc::new(RefCell::new(None))
}

/// A link that copies every ULCP frame into the tap, when one is
/// installed.
pub struct SessionLink {
    inner: AnyLink,
    tap: FrameTap,
}

impl SessionLink {
    pub fn new(inner: AnyLink, tap: FrameTap) -> Self {
        Self { inner, tap }
    }

    /// Copy one frame into the tap.
    ///
    /// A tap that fails to write is removed as it fails, so the failure
    /// is reported exactly once and the link goes on untapped rather
    /// than failing every frame after it. The error still surfaces as
    /// an I/O error on the link, which is the only channel there is; the
    /// tap being gone afterwards is how a caller tells it apart from the
    /// transport having failed.
    fn record(&self, direction: PcapDirection, frame: &[u8]) -> std::io::Result<()> {
        let mut tap = self.tap.borrow_mut();
        if let Some(writer) = tap.as_mut()
            && let Err(error) = writer.write_ulcp(direction, frame)
        {
            tap.take();
            return Err(error);
        }
        Ok(())
    }
}

impl FrameLink for SessionLink {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<(), UlcpError> {
        self.record(PcapDirection::HostToDevice, frame)?;
        self.inner.send_frame(frame).await
    }

    fn poll_recv_frame(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<Vec<u8>, UlcpError>> {
        match self.inner.poll_recv_frame(cx) {
            core::task::Poll::Ready(Ok(frame)) => {
                match self.record(PcapDirection::DeviceToHost, &frame) {
                    Ok(()) => core::task::Poll::Ready(Ok(frame)),
                    Err(error) => core::task::Poll::Ready(Err(error.into())),
                }
            }
            other => other,
        }
    }

    fn sessions_in_band(&self) -> bool {
        self.inner.sessions_in_band()
    }

    async fn send_flow(&mut self, octet: u8) -> Result<(), UlcpError> {
        self.inner.send_flow(octet).await
    }

    fn pace(&mut self, window: u16) {
        self.inner.pace(window);
    }

    fn withhold_xon(&mut self, withheld: bool) {
        self.inner.withhold_xon(withheld);
    }
}

// ---------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------

/// An attached device plus everything needed to describe it, tap it, and
/// re-open it.
pub struct Session {
    pub device: UlcpDevice<SessionLink>,
    pub target: Target,
    pub label: String,
    pub tap: FrameTap,
}

impl Session {
    /// True while this session reaches its device over the mesh.
    pub fn is_mesh(&self) -> bool {
        matches!(self.target, Target::Mesh { .. })
    }

    /// End the session, telling the far end where it has to be told.
    ///
    /// Dropping the session would leave a BLE radio connected to a
    /// process that no longer speaks to it, and a radio that admits one
    /// connection at a time would then be unreachable until the process
    /// exited.
    pub async fn close(self) {
        self.device.into_link().inner.close().await;
    }

    /// Bring the link back after it was lost, keeping the session.
    ///
    /// The session is the logical connection—its name, its target, its
    /// capture tap—and none of that changes; only the transport under
    /// the device handle is replaced. Ctrl-C ends the wait.
    pub async fn recover(&mut self, policy: &Recovery) -> Result<Recovered> {
        if self.is_mesh() {
            bail!("a mesh session recovers the radio underneath it, not itself");
        }
        let relink = Relink {
            target: &self.target,
            tap: &self.tap,
            label: &self.label,
        };
        let interrupted = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        recover_device(&mut self.device, &relink, policy, interrupted).await
    }
}

// ---------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------

/// How persistently a lost link is brought back.
///
/// There is no deadline: for a person Ctrl-C is the deadline, and a
/// script that would rather fail has `--no-reconnect`. A session that
/// has gone unrecovered for an hour is still the session the user
/// asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    /// The wait after the first failed attempt.
    pub initial: Duration,
    /// The longest wait between attempts.
    pub cap: Duration,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(2),
            cap: Duration::from_secs(30),
        }
    }
}

impl Recovery {
    /// The waits between attempts, doubling to the cap.
    pub fn backoff(&self) -> Backoff {
        Backoff {
            next: self.initial.min(self.cap),
            cap: self.cap,
        }
    }
}

/// The successive waits of one recovery.
#[derive(Clone, Debug)]
pub struct Backoff {
    next: Duration,
    cap: Duration,
}

impl Backoff {
    /// The wait before the next attempt.
    pub fn delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = self.next.saturating_mul(2).min(self.cap);
        delay
    }
}

/// How a recovery ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovered {
    /// The link is back and the handle attached over it.
    Attached,
    /// The caller's abort condition fired first; the link is still lost.
    Interrupted,
}

/// Everything one reattachment needs to know, in one place, so no
/// caller can forget a part of it.
pub struct Relink<'a> {
    pub target: &'a Target,
    pub tap: &'a FrameTap,
    /// What the user calls the device, for the narration.
    pub label: &'a str,
}

/// One attempt: close the old link, open a new one to the same target,
/// and reattach the handle over it.
///
/// The close comes first, and unconditionally. A BLE radio that still
/// holds the stale connection does not advertise, so the scan that
/// follows would never find it.
pub async fn reattach_once(
    device: &mut UlcpDevice<SessionLink>,
    relink: &Relink<'_>,
) -> Result<()> {
    let old = core::mem::replace(
        device.link_mut(),
        SessionLink::new(AnyLink::Unavailable, relink.tap.clone()),
    );
    old.inner.close().await;
    let link = reopen(relink.target).await?;
    device
        .reattach(SessionLink::new(link, relink.tap.clone()))
        .await?;
    Ok(())
}

/// Bring a handle's link back, attempt after attempt, until it is back
/// or `abort` resolves.
///
/// Quiet when the first attempt succeeds: from the user's side the
/// connection never went anywhere, and a reattach that takes a moment
/// is not worth a line. From the first failed attempt on, every retry
/// is narrated on stderr, so a command that has gone quiet is explained
/// and the next wait is known. Never stdout, which may be carrying
/// JSON.
pub async fn recover_device(
    device: &mut UlcpDevice<SessionLink>,
    relink: &Relink<'_>,
    policy: &Recovery,
    abort: impl Future<Output = ()>,
) -> Result<Recovered> {
    let mut backoff = policy.backoff();
    let mut attempts = 0u32;
    tokio::pin!(abort);
    loop {
        attempts += 1;
        let outcome = tokio::select! {
            outcome = reattach_once(device, relink) => outcome,
            _ = &mut abort => return Ok(Recovered::Interrupted),
        };
        match outcome {
            Ok(()) => {
                if attempts > 1 {
                    eprintln!("reattached: {}", relink.label);
                }
                return Ok(Recovered::Attached);
            }
            Err(error) => {
                let delay = backoff.delay();
                eprintln!(
                    "reconnecting to {} over {} (attempt {attempts}: {error:#}); next try in {} s \
                     ...",
                    relink.label,
                    relink.target.transport(),
                    delay.as_secs_f64().ceil() as u64
                );
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = &mut abort => return Ok(Recovered::Interrupted),
                }
            }
        }
    }
}

/// Wire the frame-trace hook to stderr.
pub fn install_trace(device: &mut UlcpDevice<SessionLink>) {
    device.set_frame_trace(Some(Box::new(|direction, line| {
        eprintln!("trace {direction} {line}");
    })));
}

/// Open the transport named by `target`.
pub async fn open(target: &Target) -> Result<AnyLink> {
    open_with(target, Duration::ZERO).await
}

/// Open the transport named by `target` again, after it was lost.
///
/// The one difference from a first open: a BLE adapter that is powered
/// off is waited for rather than refused, because after a sleep or a
/// toggle it is what is about to come back.
pub async fn reopen(target: &Target) -> Result<AnyLink> {
    open_with(target, RECOVERY_POWER_ON_TIMEOUT).await
}

async fn open_with(target: &Target, power_on_timeout: Duration) -> Result<AnyLink> {
    match target {
        Target::Serial { port, baud } => open_serial(port, *baud).await,
        Target::Ble { selector, .. } => open_ble(selector, power_on_timeout).await,
        Target::Tcp { host, port } => open_tcp(host, *port).await,
        Target::Lan { group } => Ok(AnyLink::Lan(umsh::ulcp::SerialFrameLink::new(
            crate::lan::open(*group).await?,
        ))),
        // A mesh session is not opened by naming a transport: it is
        // built on the radio already attached, by `mesh::open_remote`.
        Target::Mesh { .. } => bail!("a mesh session cannot be reopened on its own"),
    }
}

/// Open a bridged serial link.
///
/// Nagle is off: ULCP frames are small and each one is a turn in a
/// request/response exchange, so coalescing only adds latency.
async fn open_tcp(host: &str, port: u16) -> Result<AnyLink> {
    let endpoint = format_endpoint(host, port);
    let stream = tokio::net::TcpStream::connect((host, port))
        .await
        .with_context(|| format!("connecting to {endpoint}"))?;
    stream
        .set_nodelay(true)
        .with_context(|| format!("disabling Nagle on {endpoint}"))?;
    Ok(AnyLink::Tcp(umsh::ulcp::SerialFrameLink::new(stream)))
}

// Each transport comes in a working form and an explanatory one, chosen
// by feature. Two whole functions beat a `cfg` block inside one: the
// bodies stay ordinary code, and the build without the feature still
// produces a tool that says what it is missing.

#[cfg(feature = "serial-radio")]
async fn open_serial(port: &str, baud: u32) -> Result<AnyLink> {
    use tokio_serial::SerialPortBuilderExt as _;
    let stream = tokio_serial::new(port, baud)
        .open_native_async()
        .with_context(|| format!("opening {port}"))?;
    Ok(AnyLink::Serial(
        umsh::ulcp::SerialFrameLink::new(stream).with_baud(baud),
    ))
}

#[cfg(not(feature = "serial-radio"))]
async fn open_serial(_port: &str, _baud: u32) -> Result<AnyLink> {
    bail!("this build has no serial support (build with the serial-radio feature)")
}

#[cfg(feature = "ble-radio")]
async fn open_ble(selector: &str, power_on_timeout: Duration) -> Result<AnyLink> {
    use umsh::ulcp::{BleFrameLink, BleFrameLinkConfig};
    let config = BleFrameLinkConfig {
        power_on_timeout,
        ..BleFrameLinkConfig::default()
    };
    let link = BleFrameLink::connect(Some(selector), config)
        .await
        .with_context(|| format!("connecting to BLE radio {selector:?}"))?;
    Ok(AnyLink::Ble(link))
}

#[cfg(not(feature = "ble-radio"))]
async fn open_ble(_selector: &str, _power_on_timeout: Duration) -> Result<AnyLink> {
    bail!("this build has no BLE support (build with the ble-radio feature)")
}

/// Attach to a link, wrapping it in the capture tap.
///
/// Administrative is the only relationship this tool has with a device:
/// it administers radios rather than tethering to them, so the handle
/// refuses host-domain writes.
async fn attach_tapped(link: AnyLink, tap: FrameTap) -> Result<UlcpDevice<SessionLink>> {
    let device =
        UlcpDevice::attach_administrative(SessionLink::new(link, tap), attach_config()).await?;
    Ok(device)
}

/// A radio on a UART may sleep, and only a paced link sends what wakes
/// it (spec §Waking a Device on a UART): say so when an attach over a
/// serial port that was not paced hears nothing.
fn uart_hint(target: &Target, error: anyhow::Error) -> anyhow::Error {
    let silent = matches!(error.downcast_ref(), Some(UlcpError::Timeout));
    if silent && matches!(target, Target::Serial { .. }) && UART_WINDOW.get().is_none() {
        error.context("no answer: a radio whose serial port is a UART needs --uart-window")
    } else {
        error
    }
}

/// Open, attach, and name a device in one step.
pub async fn connect(target: Target, trace: bool) -> Result<Session> {
    let tap = new_tap();
    let link = open(&target).await?;
    let mut device = attach_tapped(link, tap.clone())
        .await
        .map_err(|error| uart_hint(&target, error))?;
    if trace {
        install_trace(&mut device);
    }
    // A device without CAP_DEV_NAME still needs something to answer to.
    let label = match device.device_name().await {
        Ok(name) if !name.is_empty() => name,
        _ => target.provisional_label(),
    };
    Ok(Session {
        device,
        target,
        label,
        tap,
    })
}

// ---------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------

/// One radio seen during a scan, in the form the chooser and the saved
/// default both work with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub id: String,
    pub name: String,
    pub rssi: Option<i16>,
}

/// Scan for ULCP radios advertising the GATT service.
///
/// A radio that advertises no name is bonded to someone else and not in
/// pairing mode, so it cannot be attached to and is left out.
#[cfg(feature = "ble-radio")]
pub async fn scan(timeout: Duration) -> Result<Vec<Found>> {
    let results = umsh::ulcp::BleFrameLink::scan(timeout)
        .await
        .context("scanning for BLE radios")?;
    let mut found: Vec<Found> = results
        .into_iter()
        .filter_map(|result| {
            let name = result.name.filter(|name| !name.is_empty())?;
            Some(Found {
                id: result.id,
                name,
                rssi: result.rssi,
            })
        })
        .collect();
    sort_found(&mut found);
    Ok(found)
}

/// Scan for ULCP radios advertising the GATT service.
#[cfg(not(feature = "ble-radio"))]
pub async fn scan(_timeout: Duration) -> Result<Vec<Found>> {
    bail!("this build has no BLE support (build with the ble-radio feature)")
}

/// Stable ordering: by name, then by id.
///
/// Deliberately **not** by signal strength. RSSI jitters between scans
/// and would reorder the list under the user's fingers between one
/// listing and the next.
pub fn sort_found(found: &mut [Found]) {
    found.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
}

/// Fold a later scan's results into an earlier one, keeping order stable
/// and preferring the fresher name and RSSI.
pub fn merge_found(into: &mut Vec<Found>, more: Vec<Found>) {
    for entry in more {
        match into.iter_mut().find(|existing| existing.id == entry.id) {
            Some(existing) => {
                existing.name = entry.name;
                existing.rssi = entry.rssi.or(existing.rssi);
            }
            None => into.push(entry),
        }
    }
    sort_found(into);
}

/// Print a numbered listing of scan results.
pub fn render_found(found: &[Found]) {
    if found.is_empty() {
        println!("no ULCP radios found");
        return;
    }
    let width = found.len().to_string().len();
    for (index, entry) in found.iter().enumerate() {
        let name = &entry.name;
        match entry.rssi {
            Some(rssi) => println!(
                "{:>width$}) {name}  {}  rssi {rssi} dBm",
                index + 1,
                entry.id
            ),
            None => println!("{:>width$}) {name}  {}", index + 1, entry.id),
        }
    }
}

impl From<&Found> for Target {
    fn from(found: &Found) -> Self {
        Target::Ble {
            selector: found.id.clone(),
            name: Some(found.name.clone()),
        }
    }
}

/// How a scan result set is resolved into one radio.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Discovery {
    /// Take the saved default when it answers, and ask only when the
    /// answer is genuinely ambiguous.
    #[default]
    Auto,
    /// Always show the listing and ask. The saved default is not
    /// consulted at all—the point of asking is to reach the radio the
    /// preference does not name.
    Ask,
}

/// Find the device to talk to when the command line named none.
///
/// Returns `None` when nothing was found, which the caller turns into an
/// unattached REPL or a one-shot error.
pub async fn discover(prefs: &Prefs, interactive: bool, how: Discovery) -> Result<Option<Target>> {
    let mut seen = scan(DISCOVERY_WINDOW).await?;
    let mut extended = false;

    if let (Discovery::Auto, Some(saved)) = (how, &prefs.default_device) {
        if let Some(found) = saved.find_in(&seen) {
            return Ok(Some(Target::from(found)));
        }
        merge_found(&mut seen, scan(DISCOVERY_EXTENSION).await?);
        extended = true;
        if let Some(found) = saved.find_in(&seen) {
            return Ok(Some(Target::from(found)));
        }
        // A stale preference costs one line of output, not a dead tool.
        output::warn(format!(
            "default radio {} not found; discovering instead",
            saved.display()
        ));
    }

    if seen.is_empty() && !extended {
        merge_found(&mut seen, scan(DISCOVERY_EXTENSION).await?);
    }

    choose(seen, interactive, how)
}

/// Turn a scan result set into a single target, asking the user when the
/// answer is ambiguous—or, under [`Discovery::Ask`], whenever there is
/// anything to ask about.
pub fn choose(found: Vec<Found>, interactive: bool, how: Discovery) -> Result<Option<Target>> {
    match found.len() {
        0 => Ok(None),
        // One radio is only an answer when nobody asked to be shown the
        // question.
        1 if how == Discovery::Auto => Ok(Some(Target::from(&found[0]))),
        _ => {
            render_found(&found);
            if !interactive {
                match how {
                    Discovery::Ask => bail!(
                        "choosing a radio needs a terminal; name one with --ble=SELECTOR instead"
                    ),
                    Discovery::Auto => bail!(
                        "{} ULCP radios are in range; name one with --ble=SELECTOR (or set a \
                         default with `default set`)",
                        found.len()
                    ),
                }
            }
            let index = prompt_index(found.len())?;
            Ok(index.map(|index| Target::from(&found[index])))
        }
    }
}

/// Read a 1-based choice from the terminal. `None` means the user
/// declined (empty line or EOF).
fn prompt_index(count: usize) -> Result<Option<usize>> {
    loop {
        print!("select radio [1-{count}, or blank to cancel]: ");
        std::io::stdout().flush().ok();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            println!();
            return Ok(None);
        }
        let line = line.trim();
        if line.is_empty() {
            return Ok(None);
        }
        match line.parse::<usize>() {
            Ok(choice) if (1..=count).contains(&choice) => return Ok(Some(choice - 1)),
            _ => eprintln!("expected a number from 1 to {count}"),
        }
    }
}

/// Ask a yes/no question, defaulting to no.
pub fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    print!("{question} [y/N]: ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        println!();
        return Ok(false);
    }
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "Yes"))
}

// ---------------------------------------------------------------------
// Preferences
// ---------------------------------------------------------------------

/// The device to reach for when the command line names none.
///
/// Both fields are kept: the platform id is the primary key, and the
/// name is a fallback for the day a Bluetooth cache reset churns the
/// ids—as well as what the user recognizes in a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefaultDevice {
    pub selector: String,
    pub name: Option<String>,
}

impl DefaultDevice {
    pub fn display(&self) -> String {
        match &self.name {
            Some(name) => format!("{name:?} ({})", self.selector),
            None => self.selector.clone(),
        }
    }

    fn find_in<'a>(&self, found: &'a [Found]) -> Option<&'a Found> {
        found
            .iter()
            .find(|entry| entry.id == self.selector)
            .or_else(|| {
                found
                    .iter()
                    .find(|entry| Some(entry.name.as_str()) == self.name.as_deref())
            })
            .or_else(|| {
                found
                    .iter()
                    .find(|entry| entry.name.contains(&self.selector))
            })
    }
}

/// Persisted tool preferences. Deliberately tiny: `setting = value`
/// lines with `#` comments, and no dependency to read it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prefs {
    pub default_device: Option<DefaultDevice>,
}

impl Prefs {
    pub fn parse(text: &str) -> Self {
        let mut prefs = Self::default();
        let mut selector = None;
        let mut name = None;
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((setting, value)) = line.split_once('=') else {
                continue;
            };
            match setting.trim() {
                "default-selector" => selector = Some(value.trim().to_string()),
                "default-name" => name = Some(value.trim().to_string()),
                // Unknown settings are ignored rather than fatal: a
                // preferences file is not a command line.
                _ => {}
            }
        }
        if let Some(selector) = selector {
            prefs.default_device = Some(DefaultDevice { selector, name });
        }
        prefs
    }

    pub fn render(&self) -> String {
        let mut text = String::from("# umshctl preferences\n");
        if let Some(device) = &self.default_device {
            text.push_str(&format!("default-selector = {}\n", device.selector));
            if let Some(name) = &device.name {
                text.push_str(&format!("default-name = {name}\n"));
            }
        }
        text
    }

    pub fn load() -> Self {
        config_path()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    pub fn store(&self) -> Result<PathBuf> {
        let path =
            config_path().ok_or_else(|| anyhow!("no HOME directory to store settings in"))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(&path, self.render())
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(path)
    }
}

/// Where the preferences file and the REPL history live. One directory,
/// following `XDG_STATE_HOME` when it is set.
pub fn state_dir() -> Option<PathBuf> {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(state).join("umsh"));
    }
    let home = std::env::var_os("HOME").filter(|value| !value.is_empty())?;
    Some(PathBuf::from(home).join(".local/state/umsh"))
}

pub fn config_path() -> Option<PathBuf> {
    state_dir().map(|dir| dir.join("umshctl.conf"))
}

pub fn history_path() -> Option<PathBuf> {
    state_dir().map(|dir| dir.join("umshctl-history"))
}

/// The Ed25519 seed this tool administers devices with, and beside it the
/// frame counters that identity has spent.
///
/// The identity is persistent because a device authorizes an
/// administrator by public key: a tool that generated a fresh one each
/// run would have to be re-authorized every time. The counters must
/// persist for the same reason any node's must—a peer that has seen a
/// higher counter rejects a lower one as a replay.
pub fn admin_identity_path() -> Option<PathBuf> {
    state_dir().map(|dir| dir.join("umshctl-admin.key"))
}

pub fn admin_counter_path() -> Option<PathBuf> {
    state_dir().map(|dir| dir.join("umshctl-admin.counters"))
}

/// Routes learned to the nodes this tool has reached.
pub fn routes_path() -> Option<PathBuf> {
    state_dir().map(|dir| dir.join("umshctl-routes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(id: &str, name: &str, rssi: Option<i16>) -> Found {
        Found {
            id: id.to_string(),
            name: name.to_string(),
            rssi,
        }
    }

    #[test]
    fn a_mesh_target_names_itself_by_its_key() {
        let target = Target::Mesh { key: [0xC4; 32] };
        assert_eq!(target.transport(), "mesh");
        // The label is the key as the rest of the tool writes one, so it
        // can be pasted straight back into `remote`.
        assert_eq!(
            target.provisional_label(),
            umsh::core::PublicKey([0xC4; 32]).to_string()
        );
    }

    #[test]
    fn endpoints_round_trip_through_their_written_form() {
        for (spec, host, port) in [
            ("127.0.0.1:9000", "127.0.0.1", 9000u16),
            ("localhost:9000", "localhost", 9000),
            ("[::1]:9000", "::1", 9000),
            ("[fe80::1%en0]:65535", "fe80::1%en0", 65535),
        ] {
            let parsed = parse_endpoint(spec).unwrap();
            assert_eq!(parsed, (host.to_string(), port), "parsing {spec}");
            assert_eq!(format_endpoint(host, port), spec, "rendering {spec}");
        }
    }

    #[test]
    fn an_endpoint_without_a_usable_port_is_refused() {
        // There is no registered port to guess, so a bare host cannot
        // be completed into a destination.
        for spec in [
            "127.0.0.1",
            "localhost",
            "[::1]",
            "[::1:9000",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            ":9000",
        ] {
            assert!(parse_endpoint(spec).is_err(), "{spec} should not parse");
        }
    }

    #[test]
    fn a_tcp_target_is_labeled_by_its_endpoint() {
        let target = Target::Tcp {
            host: "::1".into(),
            port: 9000,
        };
        assert_eq!(target.transport(), "tcp");
        assert_eq!(target.provisional_label(), "[::1]:9000");
    }

    #[test]
    fn scan_results_sort_by_name_never_by_signal() {
        let mut list = vec![
            found("id-c", "T-Echo", Some(-30)),
            found("id-a", "Solar", Some(-90)),
            found("id-b", "Wio", Some(-40)),
        ];
        sort_found(&mut list);
        assert_eq!(
            list.iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            ["id-a", "id-c", "id-b"],
        );

        // The strongest signal changing does not move anything.
        list[0].rssi = Some(-10);
        let before = list.clone();
        sort_found(&mut list);
        assert_eq!(list, before);
    }

    #[test]
    fn merging_a_second_scan_keeps_one_entry_per_radio() {
        let mut list = vec![found("id-a", "T-Echo", None)];
        merge_found(&mut list, vec![found("id-a", "renamed", Some(-55))]);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "renamed");
        assert_eq!(list[0].rssi, Some(-55));
    }

    #[test]
    fn a_single_radio_needs_no_chooser() {
        let target = choose(vec![found("id-a", "T-Echo", None)], false, Discovery::Auto)
            .unwrap()
            .unwrap();
        assert_eq!(
            target,
            Target::Ble {
                selector: "id-a".into(),
                name: Some("T-Echo".into())
            }
        );
    }

    #[test]
    fn asking_explicitly_asks_even_about_a_single_radio() {
        // Without a terminal there is nobody to answer, which is the
        // observable half of "it asked" in a test.
        let error = choose(vec![found("id-a", "T-Echo", None)], false, Discovery::Ask).unwrap_err();
        assert!(error.to_string().contains("terminal"), "{error}");
    }

    #[test]
    fn several_radios_fail_loudly_without_a_terminal() {
        let error = choose(
            vec![found("id-a", "T-Echo", None), found("id-b", "Solar", None)],
            false,
            Discovery::Auto,
        )
        .unwrap_err();
        assert!(error.to_string().contains("--ble"), "{error}");
    }

    #[test]
    fn no_radios_is_not_an_error_here() {
        assert_eq!(choose(Vec::new(), false, Discovery::Auto).unwrap(), None);
        assert_eq!(choose(Vec::new(), false, Discovery::Ask).unwrap(), None);
    }

    #[test]
    fn backoff_doubles_to_the_cap() {
        let mut backoff = Recovery::default().backoff();
        let delays: Vec<u64> = (0..6).map(|_| backoff.delay().as_secs()).collect();
        assert_eq!(delays, [2, 4, 8, 16, 30, 30]);

        // An initial wait above the cap is the cap.
        let mut backoff = Recovery {
            initial: Duration::from_secs(60),
            cap: Duration::from_secs(30),
        }
        .backoff();
        assert_eq!(backoff.delay().as_secs(), 30);
    }

    #[test]
    fn preferences_round_trip() {
        let prefs = Prefs {
            default_device: Some(DefaultDevice {
                selector: "1234-ABCD".into(),
                name: Some("UMSH T-Echo".into()),
            }),
        };
        assert_eq!(Prefs::parse(&prefs.render()), prefs);
    }

    #[test]
    fn preferences_ignore_comments_and_unknown_settings() {
        let prefs = Prefs::parse(
            "# comment\n\
             default-selector = id-a  # trailing\n\
             mystery = 7\n",
        );
        assert_eq!(
            prefs.default_device,
            Some(DefaultDevice {
                selector: "id-a".into(),
                name: None
            })
        );
    }

    #[test]
    fn the_saved_default_matches_by_id_then_by_name() {
        let saved = DefaultDevice {
            selector: "id-a".into(),
            name: Some("UMSH T-Echo".into()),
        };
        let list = vec![
            found("id-z", "UMSH T-Echo", None),
            found("id-a", "renamed", None),
        ];
        // The id wins even when the name matches another radio.
        assert_eq!(saved.find_in(&list).unwrap().id, "id-a");

        // With the id gone, the name still finds it.
        assert_eq!(saved.find_in(&list[..1]).unwrap().id, "id-z");
        assert_eq!(saved.find_in(&[]), None);
    }
}
