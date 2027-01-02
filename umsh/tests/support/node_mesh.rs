//! Two nodes on a simulated link, and the device half behind one of them.
//!
//! Shared by the tests that need a whole mesh between an administrator and
//! a device rather than the binding's engines face to face: the device is
//! a real ULCP session behind a real device engine, the transport is a
//! real MAC doing real secure unicast, and both hosts' pumps run beside
//! the test for as long as it lasts, as sibling futures in its own task:
//! the node layer is `!Send`.
//!
//! Included with `#[path]` rather than compiled as its own test binary.
//! The [`mesh!`] macro names its helpers through `crate::fixture`, so the
//! including file must declare it under that name.

#![allow(dead_code)]

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rng;

use tokio::sync::Notify;
use umsh::core::{PayloadType, PublicKey};
use umsh::crypto::software::{SoftwareAes, SoftwareIdentity, SoftwareSha256};
use umsh::crypto::{CryptoEngine, NodeIdentity};
use umsh::hal::Radio;
use umsh::mac::test_support::{SimulatedNetwork, SimulatedRadio};
use umsh::mac::{Mac, MacHandle, OperatingPolicy, RepeaterConfig, SendOptions};
use umsh::node::{Host, LocalNode, PeerConnection, ReceivedPacketRef, Subscription};
use umsh::node_mgmt::device::{DeviceEngine, Dispatch, Ingress};
use umsh::node_mgmt::{NodeManager, Outcome, Progress};
use umsh::tokio_support::{StdClock, TokioFileCounterStore, TokioFileKeyValueStore, TokioPlatform};
use umsh::ulcp_wire::gnss::GnssSnapshot;
use umsh::ulcp_wire::ids::prop;
use umsh::ulcp_wire::{Cmd, Frame, MultiEntries, Status, frame, pui};
use umsh_sync::AsyncRefCell;
use umsh_ulcp_device::{
    AlertConfig, BatteryFields, DutyLedger, Effect, GnssConfig, MULTI_MAX, RadioSettings, RxGains,
    Session, SessionConfig, TimeConfig,
};

/// What one Node Management payload carries, matching the ceiling the nRF
/// responder derives from its radio.
pub const PAYLOAD: usize = 180;

pub const IDENTITIES: usize = 1;
pub const PEERS: usize = 4;
pub const GROUPS: usize = 1;
/// Room for the pending-ack table and the transmit queue.
///
/// Larger than one exchange needs, because these tests run whole
/// procedures rather than single commands. A send carrying flood hops
/// takes a repeat-confirmed slot whether or not it asked for an
/// acknowledgment, and on a two-node link with no repeater to hear, those
/// slots sit until they time out; the frames behind them stay queued just
/// as long. A synchronization procedure is seven exchanges inside a few
/// seconds, which exhausts a table sized for one.
pub const ACKS: usize = 32;
pub const TX: usize = 32;
pub const FRAME: usize = 256;
pub const DUP: usize = 32;

pub type SimPlatform<R> = TokioPlatform<R, TokioFileCounterStore, TokioFileKeyValueStore>;
pub type SimMac<R> = Mac<SimPlatform<R>, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP>;
pub type SimHandle<'a, R> =
    MacHandle<'a, SimPlatform<R>, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP>;

/// A test that stops making progress should fail rather than hang.
pub const PATIENCE: Duration = Duration::from_secs(30);

// ─── The device half ─────────────────────────────────────────────────────

/// The device as the mesh sees it: an authorization list, the binding's
/// device engine, and a real ULCP session behind them—the same three, in
/// the same order, as the firmware's responder.
pub struct DeviceSide {
    session: Session<SoftwareAes, SoftwareSha256>,
    engine: DeviceEngine<PAYLOAD, { 2 * MULTI_MAX }, 2>,
    pub admins: Vec<[u8; 32]>,
    pub executed: u32,
    pub unauthorized: u32,
    /// The peripheral on the simulated bus, with its own count of what
    /// actually reached it.
    pub i2c: umsh_ulcp_simdev::SimulatedI2c,
}

impl DeviceSide {
    pub fn new() -> Self {
        let config = SessionConfig {
            dev_version: "sim-dev/0.1",
            dev_model: Some("Simulated Board"),
            reset_detail: None,
            panic_message: None,
            default_device_name: "Simulated Device",
            mtu: 255,
            tx_preamble_symbols: 32,
            sync_word: 0x1424,
            min_tx_power_dbm: -9,
            max_tx_power_dbm: 22,
            rx_gains: RxGains::NONE,
            freq_khz_min: 150_000,
            freq_khz_max: 960_000,
            defaults: RadioSettings {
                enabled: false,
                freq_khz: 910_525,
                bw_hz: 62_500,
                sf: 7,
                cr_denom: 5,
                tx_power_dbm: 14,
                duty_cycled_rx: false,
                rx_gain_db: None,
            },
            default_duty_limit: 0xFFFF,
            duty: Box::leak(Box::new(DutyLedger::new())),
            battery_diagnostics: Default::default(),
            battery: Some(BatteryFields {
                voltage: true,
                level: false,
                charge_state: true,
            }),
            alert: Some(AlertConfig::DEFAULT),
            time: Some(TimeConfig),
            gnss: Some(GnssConfig::DEFAULT),
            display_motion_wake: false,
            host_custody: true,
            illuminance: true,
            temperatures: false,
            // The simulated board is reachable over Bluetooth, so
            // `PROP_BLE_ENABLED` is one more property an administrator
            // can find over the mesh.
            ble: true,
            ble_pairing: true,
            ble_address: None,
            ble_pin: true,
            uart_links: Default::default(),
            reboot: true,
            dev_identity: true,
            messaging: false,
            stats: None,
            mac_node: true,
            meshcore_forwarder: false,
            lan_bearer: umsh_ulcp_device::LanBearerRole::None,
            wifi: None,
            ip: None,
            bridge_client: false,
            i2c_buses: umsh_ulcp_simdev::SIMULATED_I2C_BUSES,
            i2c_devices: umsh_ulcp_simdev::SIMULATED_I2C_DEVICES,
            node_msg: None,
        };
        let mut session = Session::new(
            config,
            Status::RESET_POWER_ON,
            CryptoEngine::new(SoftwareAes, SoftwareSha256),
        );
        // No host is attached: an administrator does not need one.
        session.attach(false);
        Self {
            session,
            engine: DeviceEngine::new(0x5AA5),
            admins: Vec::new(),
            executed: 0,
            unauthorized: 0,
            i2c: Default::default(),
        }
    }

    /// Provision an administrator over a secure local link, and mirror the
    /// resulting list the way the device-domain sync does.
    pub fn provision_admin(&mut self, key: &PublicKey) {
        let mut buf = [0u8; 64];
        let len = frame::prop_insert(&mut buf, 5, prop::DEV_ADMINS, &key.0).unwrap();
        let mut emitted = Vec::new();
        self.session.attach(true);
        self.session
            .handle_frame(&buf[..len], 0, &mut |bytes: &[u8]| {
                emitted.push(bytes.to_vec())
            });
        self.session.attach(false);
        assert_eq!(
            Frame::parse(&emitted[0]).unwrap().command(),
            Some(Cmd::PropInserted),
            "the administrator was not accepted"
        );
        self.admins = vec![key.0];
    }

    /// Add a peer over the local link, to give the device state worth
    /// reading remotely.
    pub fn provision_peer(&mut self, key: &[u8; 32]) {
        let mut buf = [0u8; 64];
        let len = frame::prop_insert(&mut buf, 5, prop::DEV_PEERS, key).unwrap();
        self.session.attach(true);
        self.session
            .handle_frame(&buf[..len], 0, &mut |_bytes: &[u8]| {});
        self.session.attach(false);
    }

    /// Answer one Node Management Request payload, or say nothing at all.
    pub fn answer(&mut self, from: &PublicKey, payload: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        if !self.admins.iter().any(|listed| listed == &from.0) {
            self.unauthorized += 1;
            return None;
        }
        let mut out = [0u8; PAYLOAD];
        let len = match self.engine.begin(&from.0, payload, now_ms, &mut out) {
            Ingress::Drop(_) => return None,
            Ingress::Respond { len } => Some(len),
            Ingress::Dispatch(dispatch) => {
                self.executed += 1;
                let reply = self.serve(&dispatch, now_ms);
                self.engine.complete(&reply, &mut out).expect("complete")
            }
        };
        len.map(|len| out[..len].to_vec())
    }

    /// Run one frame through the session, serving the deferred platform
    /// round trips the way the driver's event loop does.
    pub fn serve(&mut self, dispatch: &Dispatch<'_>, now_ms: u64) -> Vec<u8> {
        let mut emitted: Vec<Vec<u8>> = Vec::new();
        let mut pending = self.session.handle_admin_frame(
            dispatch.frame,
            now_ms,
            dispatch.budget,
            &mut |bytes: &[u8]| emitted.push(bytes.to_vec()),
        );
        while let Some(effect) = pending.take() {
            match effect {
                Effect::Dfu { tid, .. } => {
                    self.session.respond_dfu(
                        tid,
                        Err(Status::UNIMPLEMENTED),
                        &mut |bytes: &[u8]| emitted.push(bytes.to_vec()),
                    );
                }
                Effect::SaveSnapshot { tid } => {
                    self.session.respond_save(tid, Ok(()), &mut |bytes: &[u8]| {
                        emitted.push(bytes.to_vec())
                    });
                }
                Effect::I2cTransfer { tid } => {
                    let request = self.session.i2c_request();
                    let result = self.i2c.transact(request.addr, request);
                    self.session.respond_i2c(
                        tid,
                        result.as_deref().map_err(|status| *status),
                        &mut |bytes: &[u8]| emitted.push(bytes.to_vec()),
                    );
                }
                Effect::I2cScan { tid } => {
                    let found = self.i2c.scan(self.session.i2c_scan_request());
                    self.session
                        .respond_i2c(tid, Ok(&found), &mut |bytes: &[u8]| {
                            emitted.push(bytes.to_vec())
                        });
                }
                // The simulated board's receiver has found nothing yet,
                // nobody has set its clock, and its light sensor has no
                // reading. Answered rather than dropped, as the driver
                // does: a sample left unanswered would leave its
                // position in a multi-property read empty.
                Effect::SampleGnss { tid, key } => {
                    self.session.respond_gnss(
                        tid,
                        key,
                        Ok(GnssSnapshot::SEARCHING),
                        &mut |bytes: &[u8]| emitted.push(bytes.to_vec()),
                    );
                }
                Effect::ReadTime { tid } => {
                    self.session
                        .respond_time(tid, None, &mut |bytes: &[u8]| emitted.push(bytes.to_vec()));
                }
                Effect::SampleIlluminance { tid } => {
                    self.session
                        .respond_illuminance(tid, None, &mut |bytes: &[u8]| {
                            emitted.push(bytes.to_vec())
                        });
                }
                _ => {}
            }
            pending = self
                .session
                .resume_multi(now_ms, &mut |bytes: &[u8]| emitted.push(bytes.to_vec()));
        }
        self.session.end_admin_exchange();
        assert!(
            emitted.len() <= 1,
            "an administrative exchange answers with at most one frame"
        );
        emitted.pop().unwrap_or_default()
    }

    /// Read a property over the local binding, for checking what a remote
    /// write actually did.
    pub fn local_get(&mut self, key: u32) -> Vec<u8> {
        let mut buf = [0u8; 16];
        let len = frame::prop_get(&mut buf, 6, key).unwrap();
        let mut emitted = Vec::new();
        self.session
            .handle_frame(&buf[..len], 0, &mut |bytes: &[u8]| {
                emitted.push(bytes.to_vec())
            });
        value_of(&emitted[0])
    }
}

// ─── The mesh ────────────────────────────────────────────────────────────

/// Requests the device took in, each with the administrator that sent it
/// and the `ack_mic` its response carries back.
pub type Arrivals = Rc<RefCell<Vec<(PublicKey, Option<[u8; 4]>, Vec<u8>)>>>;

/// Both nodes, wired to a simulated link, with their [`Pumps`] running
/// beside.
pub struct Mesh<'a, R: Radio> {
    /// Signaled each time either pump completes a wake cycle.
    cycled: Rc<Notify>,
    pub manager: NodeManager<SimHandle<'a, R>>,
    device_peer: PeerConnection<LocalNode<SimHandle<'a, R>>>,
    pub device: Rc<RefCell<DeviceSide>>,
    /// Requests the device's receive callback took in, waiting for a turn
    /// where a response can be sent: a callback runs inside the
    /// coordinator's borrow and cannot await.
    arrivals: Arrivals,
    _subscription: Subscription,
    started: Instant,
}

impl<R: Radio> Mesh<'_, R>
where
    R::Error: core::fmt::Debug,
{
    pub fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Carry one operation to its end.
    pub async fn run(&mut self, request: &[u8]) -> Outcome {
        self.manager
            .begin(request, self.now_ms())
            .expect("nothing else is outstanding");
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < deadline, "the exchange never finished");
            match self
                .manager
                .service(self.now_ms())
                .await
                .expect("the administrator can send")
            {
                Progress::Done(outcome) => return outcome,
                Progress::Waiting { .. } => self.turn().await,
            }
        }
    }

    /// Wait for either pump to complete a cycle, or a moment if neither
    /// does, then send whatever the device owes an answer to.
    pub async fn turn(&mut self) {
        tokio::select! {
            () = self.cycled.notified() => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        let arrivals: Vec<_> = self.arrivals.borrow_mut().drain(..).collect();
        for (from, ack_mic, payload) in arrivals {
            let now_ms = self.now_ms();
            let answer = self.device.borrow_mut().answer(&from, &payload, now_ms);
            let Some(answer) = answer else { continue };
            let mut response = Vec::with_capacity(1 + answer.len());
            response.push(PayloadType::NodeManagementResponse as u8);
            response.extend_from_slice(&answer);
            // The device asks for no acknowledgment: the administrator's
            // token retry is the reliability layer. The response does
            // acknowledge the request, as the firmware's does.
            let options = SendOptions {
                ack_mic,
                ..SendOptions::default()
            };
            self.device_peer
                .send(&response, &options)
                .await
                .expect("the device can answer");
        }
    }

    /// Reply frames only: a test that asked a question expects an answer.
    pub async fn reply(&mut self, request: &[u8]) -> Vec<u8> {
        match self.run(request).await {
            Outcome::Replied { .. } => self.manager.reply().to_vec(),
            other => panic!("expected a reply, got {other:?}"),
        }
    }

    /// Drive the mesh for a while without insisting on an answer.
    pub async fn settle(&mut self, turns: usize) {
        for _ in 0..turns {
            let _ = self.manager.service(self.now_ms()).await;
            self.turn().await;
        }
    }
}

/// Both hosts' data pumps, which run beside the test and are never
/// cancelled while it lasts.
pub struct Pumps<'a, R: Radio> {
    admin_host: Host<SimHandle<'a, R>>,
    device_host: Host<SimHandle<'a, R>>,
    cycled: Rc<Notify>,
}

impl<R: Radio> Pumps<'_, R>
where
    R::Error: core::fmt::Debug,
{
    /// Do `work` with both pumps running beside it.
    pub async fn beside<T>(self, work: impl Future<Output = T>) -> T {
        let Self {
            mut admin_host,
            mut device_host,
            cycled,
        } = self;
        let cycle = async || cycled.notify_one();
        tokio::select! {
            result = admin_host.run_with(cycle) => panic!("administrator host stopped: {result:?}"),
            result = device_host.run_with(cycle) => panic!("device host stopped: {result:?}"),
            output = work => output,
        }
    }
}

// ─── Frame readers ───────────────────────────────────────────────────────

pub fn value_of(frame: &[u8]) -> Vec<u8> {
    let parsed = Frame::parse(frame).unwrap();
    assert_eq!(parsed.command(), Some(Cmd::PropIs));
    let (_, consumed) = pui::decode(parsed.payload).unwrap();
    parsed.payload[consumed..].to_vec()
}

pub fn entries_of(frame: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let parsed = Frame::parse(frame).unwrap();
    assert_eq!(parsed.command(), Some(Cmd::PropAre));
    MultiEntries::new(parsed.payload)
        .map(|entry| entry.unwrap())
        .map(|entry| (entry.key, entry.value.to_vec()))
        .collect()
}

// ─── Bring-up ────────────────────────────────────────────────────────────

/// A temporary directory for one test's frame counters, removed with it.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        Self(std::env::temp_dir().join(format!("umsh-node-mgmt-{name}-{unique}")))
    }

    pub fn join(&self, leaf: &str) -> PathBuf {
        self.0.join(leaf)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn build_mac<R: Radio>(radio: R, counters: PathBuf) -> SimMac<R> {
    Mac::new(
        radio,
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
        StdClock::new(),
        rng(),
        TokioFileCounterStore::new(counters).expect("counter store"),
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )
}

pub fn link() -> (SimulatedRadio, SimulatedRadio) {
    let network = SimulatedNetwork::new();
    // A frame large enough for a full Node Management payload; the
    // simulated default is smaller than any real LoRa radio's.
    let admin = network.add_radio_with_config(255, 20);
    let device = network.add_radio_with_config(255, 20);
    network.connect_bidirectional(admin.id(), device.id());
    (admin, device)
}

/// Stand both nodes up around coordinators the caller owns.
///
/// The coordinators have to outlive the handles that borrow them, which is
/// why they are the caller's and not this function's.
pub async fn stand_up<'a, R: Radio>(
    admin_mac: &'a AsyncRefCell<SimMac<R>>,
    device_mac: &'a AsyncRefCell<SimMac<R>>,
) -> (Mesh<'a, R>, Pumps<'a, R>) {
    let admin_identity = SoftwareIdentity::from_secret_bytes(&[0x11; 32]);
    let device_identity = SoftwareIdentity::from_secret_bytes(&[0x22; 32]);
    let admin_key = *admin_identity.public_key();
    let device_key = *device_identity.public_key();

    let admin_handle = MacHandle::new(admin_mac);
    let device_handle = MacHandle::new(device_mac);
    let admin_id = admin_handle
        .add_identity(admin_identity)
        .await
        .expect("the administrator identity fits");
    let device_id = device_handle
        .add_identity(device_identity)
        .await
        .expect("the device identity fits");

    let mut admin_host = Host::new(admin_handle);
    let mut device_host = Host::new(device_handle);
    let admin_node = admin_host.add_node(admin_id);
    let device_node = device_host.add_node(device_id);
    let target = admin_node.peer(device_key).await.expect("peer");
    // Registering the administrator is what the device-domain sync does
    // for every key in `PROP_DEV_ADMINS`: without it the device can
    // neither unseal the request nor seal the answer.
    let device_peer = device_node.peer(admin_key).await.expect("peer");

    let mut side = DeviceSide::new();
    side.provision_admin(&admin_key);
    let device = Rc::new(RefCell::new(side));

    let arrivals = Rc::new(RefCell::new(Vec::new()));
    let subscription = {
        let arrivals = arrivals.clone();
        device_node.on_receive(move |packet: &ReceivedPacketRef<'_>| {
            if packet.payload_type() != PayloadType::NodeManagementRequest {
                return false;
            }
            let Some(from) = packet.from_key().filter(|_| packet.source_authenticated()) else {
                return false;
            };
            arrivals
                .borrow_mut()
                .push((from, packet.ack_mic(), packet.payload().to_vec()));
            true
        })
    };

    let cycled = Rc::new(Notify::new());
    let mesh = Mesh {
        cycled: cycled.clone(),
        manager: NodeManager::new(target, 0x2A),
        device_peer,
        device,
        arrivals,
        _subscription: subscription,
        started: Instant::now(),
    };
    let pumps = Pumps {
        admin_host,
        device_host,
        cycled,
    };
    (mesh, pumps)
}

/// `mesh!(name, binding, { body })`—two nodes on a link, bound to
/// `binding` for `body`, which runs with both pumps beside it.
macro_rules! mesh {
    ($name:literal, $mesh:ident, $body:block) => {{
        let scratch = crate::fixture::Scratch::new($name);
        let (admin_radio, device_radio) = crate::fixture::link();
        let admin_mac = umsh_sync::AsyncRefCell::new(crate::fixture::build_mac(
            admin_radio,
            scratch.join("admin"),
        ));
        let device_mac = umsh_sync::AsyncRefCell::new(crate::fixture::build_mac(
            device_radio,
            scratch.join("device"),
        ));
        let (mesh, pumps) = crate::fixture::stand_up(&admin_mac, &device_mac).await;
        #[allow(unused_mut)]
        let mut $mesh = mesh;
        pumps.beside(async $body).await
    }};
}
