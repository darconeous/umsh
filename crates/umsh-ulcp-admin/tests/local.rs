//! The model over a [`LocalExchange`], against the soft device's real
//! session through the device's own interface.

use umsh_ulcp::Frame;
use umsh_ulcp::frame::Cmd;
use umsh_ulcp::ids::{cap, prop, saved};
use umsh_ulcp::profiles;
use umsh_ulcp_admin::{
    ANSWER_TIMEOUT_MS, Event, Exchange, Freshness, LocalExchange, LocalPort, Model, PortBusy,
    PortFrame, Refusal, WriteOutcome,
};
use umsh_ulcp_simdev::{
    AlertConfig, BatteryFields, DutyLedger, GnssConfig, RadioSettings, RxGains, SessionConfig,
    SimulatedDevice, TimeConfig,
};

fn config() -> SessionConfig {
    SessionConfig {
        dev_version: "umsh-ulcp-admin-test/0.1",
        dev_model: None,
        reset_detail: None,
        panic_message: None,
        default_device_name: "Pocket",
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
            level: true,
            charge_state: true,
        }),
        alert: Some(AlertConfig::DEFAULT),
        time: Some(TimeConfig),
        gnss: Some(GnssConfig::DEFAULT),
        display_motion_wake: false,
        host_custody: true,
        illuminance: false,
        temperatures: false,
        ble: true,
        ble_pairing: true,
        ble_address: None,
        ble_pin: true,
        uart_links: Default::default(),
        reboot: true,
        dev_identity: true,
        messaging: false,
        stats: None,
        // A simulated device has no node, so it cannot forward.
        mac_node: false,
        meshcore_forwarder: false,
        lan_bearer: umsh_ulcp_simdev::LanBearerRole::None,
        wifi: None,
        ip: None,
        bridge_client: false,
        i2c_buses: &[],
        i2c_devices: &[],
        node_msg: None,
    }
}

/// The soft device's own interface, as a [`LocalPort`]. It answers as
/// soon as it is asked, so what this exercises is the model's handling of
/// what a session says, not of when it says it.
struct Port {
    sim: SimulatedDevice,
    /// Every request handed over, in order.
    sent: Vec<Vec<u8>>,
    /// Report a dropped publication before the next frame.
    overrun: bool,
    /// While set, requests are kept here instead of reaching the device,
    /// until [`Port::release`] hands them over.
    held: Option<Vec<Vec<u8>>>,
}

impl Port {
    /// Hand the oldest `count` held requests to the device, late.
    fn release(&mut self, count: usize) {
        let held = self.held.as_mut().unwrap();
        for frame in held.drain(..count).collect::<Vec<_>>() {
            self.sim.device_request(&frame, 1_000);
        }
    }
}

impl LocalPort for Port {
    fn send(&mut self, frame: &[u8]) -> Result<(), PortBusy> {
        self.sent.push(frame.to_vec());
        match self.held.as_mut() {
            Some(held) => held.push(frame.to_vec()),
            None => self.sim.device_request(frame, 1_000),
        }
        Ok(())
    }

    fn receive(&mut self, out: &mut [u8]) -> Option<PortFrame> {
        if core::mem::take(&mut self.overrun) {
            return Some(PortFrame::Overrun);
        }
        let frame = self.sim.take_device_frame()?;
        out[..frame.len()].copy_from_slice(&frame);
        Some(PortFrame::Frame(frame.len()))
    }
}

fn device() -> (Model, LocalExchange<Port>) {
    let mut sim = SimulatedDevice::new(config());
    sim.open_device_interface();
    let mut exchange = LocalExchange::new(Port {
        sim,
        sent: Vec::new(),
        overrun: false,
        held: None,
    });
    let mut model = Model::new();
    model.refresh();
    model.pump(&mut exchange, 1_000);
    while model.next_event().is_some() {}
    exchange.port_mut().sent.clear();
    (model, exchange)
}

fn tid_of(frame: &[u8]) -> u8 {
    Frame::parse(frame).unwrap().header.tid()
}

fn events(model: &mut Model) -> Vec<Event> {
    core::iter::from_fn(|| model.next_event()).collect()
}

fn commands(exchange: &LocalExchange<Port>) -> Vec<Cmd> {
    exchange
        .port()
        .sent
        .iter()
        .map(|frame| Frame::parse(frame).unwrap().command().unwrap())
        .collect()
}

#[test]
fn one_bundle_fills_the_cache() {
    let mut sim = SimulatedDevice::new(config());
    sim.open_device_interface();
    let mut exchange = LocalExchange::new(Port {
        sim,
        sent: Vec::new(),
        overrun: false,
        held: None,
    });
    let mut model = Model::new();
    model.refresh();
    model.pump(&mut exchange, 1_000);

    // Everything covered went out together, and nothing asked whether the
    // device could take that.
    assert_eq!(commands(&exchange), [Cmd::PropMultiGet]);
    assert!(!model.busy());

    assert_eq!(model.device_name(), Some("Pocket"));
    assert_eq!(model.tx_power_dbm(), Some(14));
    let radio = model.radio().unwrap();
    assert_eq!(radio.profile().map(|p| p.id), Some("meshcore-us-ca"));
    // A soft device has no identity until one is provisioned, and reports
    // the key empty.
    assert_eq!(model.raw(prop::DEV_KEY), Some(&[][..]));
    assert_eq!(model.device_key(), None);
    assert_eq!(model.has_cap(cap::DEV_IDENTITY), Some(true));
    assert_eq!(model.has_cap(cap::REPEATER), Some(false));
    assert_eq!(
        model.freshness(prop::PHY_TX_POWER),
        Freshness::Fresh { at_ms: 1_000 }
    );
    assert_eq!(model.peers().count(), 0);

    // A property the device does not have says so, once.
    assert!(matches!(
        model.freshness(prop::MAC_REPEATER_MODE),
        Freshness::Unavailable(_)
    ));
    let events = events(&mut model);
    assert!(events.contains(&Event::Changed(prop::DEV_NAME)));
    assert!(events.iter().any(
        |event| matches!(event, Event::Unavailable { key, .. } if *key == prop::MAC_REPEATER_MODE)
    ));

    // Once the capabilities are known, a refresh leaves out what the
    // device lacks and the constant it already has.
    exchange.port_mut().sent.clear();
    model.refresh();
    model.pump(&mut exchange, 2_000);
    let request = Frame::parse(&exchange.port().sent[0]).unwrap();
    let asked: Vec<u32> = umsh_ulcp::frame::MultiGetKeys::new(request.payload)
        .map(Result::unwrap)
        .collect();
    assert!(!asked.contains(&prop::CAPS));
    assert!(!asked.contains(&prop::MAC_REPEATER_MODE));
    assert!(asked.contains(&prop::PHY_TX_POWER));
}

#[test]
fn a_write_reports_what_the_device_applied() {
    let (mut model, mut exchange) = device();

    let name = model.set_device_name("Trail").unwrap();
    // Pending until answered: the cache still shows what the device said.
    assert_eq!(model.pending(prop::DEV_NAME), Some(&b"Trail"[..]));
    assert_eq!(model.device_name(), Some("Pocket"));
    model.pump(&mut exchange, 2_000);
    assert_eq!(model.pending(prop::DEV_NAME), None);
    assert_eq!(model.device_name(), Some("Trail"));

    // Beyond what the radio reaches, the device clamps.
    let power = model.set_tx_power_dbm(30).unwrap();
    model.pump(&mut exchange, 2_000);
    assert_eq!(model.tx_power_dbm(), Some(22));

    assert_eq!(
        events(&mut model),
        [
            Event::Changed(prop::DEV_NAME),
            Event::Written {
                id: name,
                key: prop::DEV_NAME,
                outcome: WriteOutcome::Applied
            },
            Event::Changed(prop::PHY_TX_POWER),
            Event::Written {
                id: power,
                key: prop::PHY_TX_POWER,
                outcome: WriteOutcome::Adjusted
            },
        ]
    );
}

#[test]
fn writes_the_device_cannot_take_never_leave() {
    let (mut model, exchange) = device();
    assert_eq!(model.set_forwarding(1), Err(Refusal::Unsupported));
    assert_eq!(
        model.set_lan_bearer_enabled(true),
        Err(Refusal::Unsupported)
    );
    assert_eq!(
        model.set(prop::PHY_LORA_SW, &[0x12, 0x34]),
        Err(Refusal::WrongAccess)
    );
    assert_eq!(
        model.set(prop::DEV_PEERS, &[0; 32]),
        Err(Refusal::WrongAccess)
    );
    assert_eq!(
        model.set_device_name(&"x".repeat(65)),
        Err(Refusal::BadLength)
    );
    assert_eq!(
        model.insert(prop::DEV_PEERS, &[0; 16]),
        Err(Refusal::BadLength)
    );
    assert_eq!(model.set(prop::ALERT, &[1]), Err(Refusal::NotCovered));
    assert!(!model.busy());
    assert!(exchange.port().sent.is_empty());
}

#[test]
fn a_restart_goes_out_as_cmd_reboot() {
    let (mut model, mut exchange) = device();
    model.reboot().unwrap();
    model.pump(&mut exchange, 2_000);
    assert_eq!(commands(&exchange), [Cmd::Reboot]);
}

#[test]
fn a_profile_goes_out_as_one_request() {
    let (mut model, mut exchange) = device();
    let profile = profiles::by_id("umsh-us-ca").unwrap();
    let id = model.set_profile(profile).unwrap();
    model.pump(&mut exchange, 2_000);
    assert_eq!(commands(&exchange), [Cmd::PropMultiSet]);
    assert_eq!(model.radio().unwrap().profile(), Some(profile));

    let outcomes: Vec<(u32, WriteOutcome)> = events(&mut model)
        .into_iter()
        .filter_map(|event| match event {
            Event::Written {
                id: written,
                key,
                outcome,
            } if written == id => Some((key, outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            (prop::PHY_FREQ, WriteOutcome::Applied),
            (prop::PHY_LORA_BW, WriteOutcome::Applied),
            (prop::PHY_LORA_SF, WriteOutcome::Applied),
            (prop::PHY_LORA_CR, WriteOutcome::Applied),
            // The profile is vetted for 30 dBm; this radio reaches 22.
            (prop::PHY_TX_POWER, WriteOutcome::Adjusted),
            (prop::PHY_DUTY_LIMIT, WriteOutcome::Applied),
        ]
    );
}

#[test]
fn a_refused_write_stops_its_sequence_and_leaves_the_cache() {
    let (mut model, mut exchange) = device();
    let id = model
        .set_many(&[(prop::PHY_LORA_SF, &[13]), (prop::PHY_TX_POWER, &[5])])
        .unwrap();
    model.pump(&mut exchange, 2_000);
    assert_eq!(model.radio().unwrap().sf, 7);
    assert_eq!(model.tx_power_dbm(), Some(14));
    let events = events(&mut model);
    assert!(matches!(
        events[0],
        Event::Written {
            id: written,
            key: prop::PHY_LORA_SF,
            outcome: WriteOutcome::Refused(_),
        } if written == id
    ));
    assert_eq!(
        events[1],
        Event::Written {
            id,
            key: prop::PHY_TX_POWER,
            outcome: WriteOutcome::Skipped
        }
    );
    assert_eq!(events.len(), 2);
}

#[test]
fn tables_change_an_item_at_a_time() {
    let (mut model, mut exchange) = device();
    let peer = [0x42; 32];
    let group = [0x17; 32];
    model.save_peer(&peer).unwrap();
    model.join_group(&group).unwrap();
    model.pump(&mut exchange, 2_000);
    assert_eq!(model.peers().collect::<Vec<_>>(), [&peer]);
    // A group is reported by its short group ID, never its key.
    let groups: Vec<&[u8; 16]> = model.groups().collect();
    assert_eq!(groups.len(), 1);
    assert_ne!(&groups[0][..], &group[..16]);

    model.forget_peer(&peer).unwrap();
    model.pump(&mut exchange, 3_000);
    assert_eq!(model.peers().count(), 0);
    assert_eq!(
        commands(&exchange),
        [Cmd::PropInsert, Cmd::PropInsert, Cmd::PropRemove]
    );
    assert!(events(&mut model).iter().all(|event| !matches!(
        event,
        Event::Written {
            outcome: WriteOutcome::Refused(_) | WriteOutcome::Unknown,
            ..
        }
    )));
}

#[test]
fn a_save_is_followed_by_what_it_saved() {
    let (mut model, mut exchange) = device();
    model.set_device_name("Trail").unwrap();
    model.pump(&mut exchange, 2_000);
    assert_eq!(model.saved(), Some(saved::NONE));

    let id = model.save().unwrap();
    model.pump(&mut exchange, 3_000);
    assert_eq!(commands(&exchange)[1..], [Cmd::Save, Cmd::PropGet]);
    assert_eq!(model.saved(), Some(saved::CURRENT));
    assert!(events(&mut model).contains(&Event::Saved { id, result: Ok(()) }));
}

#[test]
fn lost_publications_leave_everything_to_read_again() {
    let (mut model, mut exchange) = device();
    exchange.port_mut().overrun = true;
    model.pump(&mut exchange, 5_000);
    assert_eq!(commands(&exchange), [Cmd::PropMultiGet]);
    assert_eq!(events(&mut model)[0], Event::Resync);
    assert_eq!(
        model.freshness(prop::PHY_TX_POWER),
        Freshness::Fresh { at_ms: 5_000 }
    );
}

#[test]
fn a_switch_turned_at_the_device_is_taken_in_without_asking() {
    let (mut model, mut exchange) = device();
    let was = model.bluetooth_enabled().expect("read with the rest");
    exchange.port_mut().sim.toggle_ble();
    model.pump(&mut exchange, 2_000);
    assert_eq!(events(&mut model), [Event::Changed(prop::BLE_ENABLED)]);
    assert_eq!(model.bluetooth_enabled(), Some(!was));
    assert!(exchange.port().sent.is_empty());
}

#[test]
fn wifi_networks_are_kept_by_name_and_scans_arrive_as_published() {
    use umsh_ulcp::wifi::{NetworkEntry, SecurityMode};
    let mut sim = SimulatedDevice::new(SessionConfig {
        wifi: Some(umsh_ulcp_simdev::WifiConfig::STATION),
        ..config()
    });
    sim.open_device_interface();
    let mut exchange = LocalExchange::new(Port {
        sim,
        sent: Vec::new(),
        overrun: false,
        held: None,
    });
    let mut model = Model::new();
    model.refresh();
    model.pump(&mut exchange, 1_000);
    assert_eq!(model.has_cap(cap::WIFI), Some(true));
    assert_eq!(model.wifi_networks().count(), 0);

    model.set_wifi_enabled(true).unwrap();
    let office = NetworkEntry {
        hidden: false,
        raw_key: false,
        manual: false,
        security: SecurityMode::Wpa2,
        ssid: b"Field Office",
        credential: b"fieldwork",
    };
    model.save_wifi_network(&office).unwrap();
    model.pump(&mut exchange, 2_000);
    // Joined by itself, and published.
    assert_eq!(model.wifi_network(), Some(&b"Field Office"[..]));
    let saved: Vec<_> = model.wifi_networks().collect();
    assert_eq!(saved.len(), 1);
    assert!(saved[0].credential.is_empty());

    // Join only by hand, keeping the password: the item is replaced, not
    // added beside the old one.
    model
        .save_wifi_network(&NetworkEntry {
            manual: true,
            credential: b"",
            ..office
        })
        .unwrap();
    model.pump(&mut exchange, 3_000);
    let saved: Vec<_> = model.wifi_networks().collect();
    assert_eq!(saved.len(), 1);
    assert!(saved[0].manual);

    // A scan clears what is kept and fills it as the device hears.
    model.read(prop::WIFI_SCAN_RESULTS);
    model.scan_wifi().unwrap();
    model.pump(&mut exchange, 4_000);
    let heard = model.wifi_scan_results().count();
    assert!(heard >= 3, "heard {heard}");
    assert_eq!(model.wifi_scanning(), Some(false));

    // Forgotten by name; the station leaves it.
    model.forget_wifi_network(b"Field Office").unwrap();
    model.pump(&mut exchange, 5_000);
    assert_eq!(model.wifi_networks().count(), 0);
    assert_eq!(model.wifi_network(), Some(&b""[..]));
    assert!(events(&mut model).iter().all(|event| !matches!(
        event,
        Event::Written {
            outcome: WriteOutcome::Refused(_) | WriteOutcome::Unknown,
            ..
        }
    )));
}

/// A request the device never answers is given up on at its deadline,
/// and its TID comes back: at once if the answer turns up late, and after
/// a second wait otherwise. Until then nothing goes out under it, so a
/// late answer is never taken for another request's.
#[test]
fn an_unanswered_request_is_given_up_and_its_tid_comes_back() {
    let (mut model, mut exchange) = device();
    exchange.port_mut().held = Some(Vec::new());
    let start = 2_000;

    // Seven writes take the seven TIDs; the eighth waits for one.
    let ids: Vec<_> = (0..8)
        .map(|n| model.set_device_name(&format!("Trail {n}")).unwrap())
        .collect();
    model.pump(&mut exchange, start);
    assert_eq!(exchange.port().sent.len(), 7);
    assert_eq!(exchange.outstanding(), 7);
    assert_eq!(exchange.next_deadline(), Some(start + ANSWER_TIMEOUT_MS));

    // Just short of the deadline, nothing is given up.
    model.pump(&mut exchange, start + ANSWER_TIMEOUT_MS - 1);
    assert!(events(&mut model).is_empty());

    // At it, all seven are lost, and whether they took is unknown.
    model.pump(&mut exchange, start + ANSWER_TIMEOUT_MS);
    assert_eq!(exchange.outstanding(), 0);
    let lost: Vec<_> = events(&mut model)
        .into_iter()
        .filter_map(|event| match event {
            Event::Written { id, outcome, .. } => Some((id, outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(
        lost,
        ids[..7]
            .iter()
            .map(|&id| (id, WriteOutcome::Unknown))
            .collect::<Vec<_>>()
    );
    assert_eq!(model.freshness(prop::DEV_NAME), Freshness::Stale);
    // Their TIDs are not free yet: the eighth still waits.
    assert_eq!(exchange.port().sent.len(), 7);

    // The first answer turns up late. It is discarded, and its TID is
    // free at once: the eighth write goes out under it.
    exchange.port_mut().release(1);
    model.pump(&mut exchange, start + ANSWER_TIMEOUT_MS + 1);
    assert_eq!(exchange.late_answers(), 1);
    assert_eq!(exchange.port().sent.len(), 8);
    let sent = &exchange.port().sent;
    assert_eq!(tid_of(&sent[7]), tid_of(&sent[0]));
    assert_eq!(exchange.outstanding(), 1);

    // The other six come free after the second wait.
    model.pump(&mut exchange, start + 2 * ANSWER_TIMEOUT_MS);
    for _ in 0..6 {
        exchange
            .submit(&umsh_ulcp_admin::Request::Get(prop::DEV_NAME))
            .unwrap();
    }
    assert_eq!(exchange.outstanding(), 7);
}
