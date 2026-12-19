//! Installing the stock battery's profile, against a simulated BQ27220.
use crate::gauge::{ConfigError, Setup, classify, install_profile};
use embedded_hal::i2c::{ErrorKind, ErrorType};
use embedded_hal_async::i2c::{I2c, Operation};
use std::{collections::BTreeMap, vec::Vec};
use umsh_ulcp::battery_gauge_config::{Config, FIELDS};

/// The B450 Pager's gauge, read 2026-12-18 with the profile installed
/// (`scripts/pager_gauge_profile_fixture.json`).
const B450: &[(&str, u32)] = &[
    ("age_factor", 0),
    ("battery_id", 0),
    ("battery_low", 1000),
    ("c0", 149),
    ("c1", 0),
    ("cc_deadband", 17),
    ("cc_delta", 2466948386),
    ("cc_gain", 2121512517),
    ("cedv_config", 0x1022),
    ("charge_detection", 75),
    ("charge_efficiency", 100),
    ("charging_voltage", 4200),
    ("current_deadband", 5),
    ("design_capacity", 1500),
    ("design_voltage", 3700),
    ("discharge_detection", 60),
    ("discharge_efficiency", 100),
    ("edv0_hold", 1),
    ("edv1_hold", 1),
    ("edv2_hold", 10),
    ("emf", 3743),
    ("fixed_edv0", 3120),
    ("fixed_edv1", 3340),
    ("fixed_edv2", 3420),
    ("flag_config_a", 3212),
    ("flag_config_b", 140),
    ("full_capacity", 1610),
    ("full_clear_soc", 95),
    ("full_clear_voltage", 4100),
    ("full_set_soc", 100),
    ("full_set_voltage", 4200),
    ("learning_low_temp", 119),
    ("near_full", 200),
    ("operation_config_a", 1156),
    ("operation_config_b", 4096),
    ("overload_current", 1500),
    ("quit_current", 40),
    ("r0", 867),
    ("r1", 316),
    ("reserve_capacity", 0),
    ("smoothing_config", 8),
    ("t0", 4030),
    ("taper_current", 100),
    ("tc", 9),
    ("termination_voltage_margin", 100),
    ("voltage_0_dod", 4173),
    ("voltage_100_dod", 2713),
    ("voltage_50_dod", 3656),
];

/// LilyGo's factory setup: the stock design capacity over TI's other
/// defaults, and a learned capacity that has drifted down.
const FACTORY: &[(&str, u32)] = &[
    ("battery_low", 700),
    ("full_capacity", 1372),
    ("fixed_edv0", 3031),
    ("fixed_edv1", 3385),
    ("fixed_edv2", 3501),
    ("edv2_hold", 1),
    ("cedv_config", 0x102a),
];

fn index(name: &str) -> usize {
    FIELDS.iter().position(|field| field.name == name).unwrap()
}

fn config(values: &[&[(&str, u32)]]) -> Config {
    let mut config = Config::default();
    for &(name, value) in values.iter().flat_map(|values| values.iter()) {
        config.set(index(name), value).unwrap();
    }
    config
}

fn installed() -> Config {
    config(&[B450])
}

fn factory() -> Config {
    config(&[B450, FACTORY])
}

fn defaults() -> Config {
    config(&[
        B450,
        FACTORY,
        &[("design_capacity", 3000), ("full_capacity", 3000)],
    ])
}

const CFGUPDATE: u16 = 0x400;
const INITCOMP: u16 = 0x20;
/// BTPINT, which no install may wait on: clear here, as it often is.
const BTPINT: u16 = 0x80;
const FULL_ACCESS: u16 = 2;

/// A BQ27220 in FULL_ACCESS: its RAM, OperationStatus, and the MAC window.
struct Sim {
    op: u16,
    memory: BTreeMap<u16, u8>,
    select: u16,
    staged: [u8; 34],
    checksum: u8,
    command: u8,
    controls: Vec<u16>,
    commits: Vec<u16>,
    reinits: u32,
    /// A commit to this address is acknowledged but not made.
    lose: Option<u16>,
    /// A commit to this address also flips the byte after it.
    spill: Option<u16>,
    /// Staged since the window was selected: reading MAC data now would
    /// move it.
    staging: bool,
    /// Status reads left before INITCOMP is set again after 0x0091.
    initializing: u8,
    /// Full capacity as the gauge reports it, adopted from RAM only by a
    /// reinitialization.
    live_fcc: u16,
    /// A reinitialization that does not adopt the seed.
    stale_reinit: bool,
    /// Status reads to fail, after a lost commit.
    flaky: u8,
    fail_status: u8,
}

impl Sim {
    fn new(config: &Config) -> Self {
        let mut memory = BTreeMap::new();
        for (index, field) in FIELDS.iter().enumerate() {
            let bytes = config.value(index).to_be_bytes();
            for (i, &byte) in bytes[4 - field.width..].iter().enumerate() {
                memory.insert(field.address + i as u16, byte);
            }
        }
        let live_fcc = config.value(index("full_capacity"));
        Self {
            op: INITCOMP | FULL_ACCESS,
            memory,
            select: 0,
            staged: [0; 34],
            checksum: 0,
            command: 0,
            controls: Vec::new(),
            commits: Vec::new(),
            reinits: 0,
            lose: None,
            spill: None,
            staging: false,
            initializing: 0,
            live_fcc: live_fcc as u16,
            stale_reinit: false,
            flaky: 0,
            fail_status: 0,
        }
    }

    fn config(&self) -> Config {
        let mut config = Config::default();
        for (index, field) in FIELDS.iter().enumerate() {
            let value = (0..field.width as u16).fold(0u32, |value, i| {
                (value << 8) | u32::from(*self.memory.get(&(field.address + i)).unwrap_or(&0))
            });
            config.set(index, value).unwrap();
        }
        config
    }

    fn control(&mut self, command: u16) {
        self.controls.push(command);
        match command {
            0x0090 if self.op & 6 == FULL_ACCESS => self.op |= CFGUPDATE,
            0x0091 if self.op & CFGUPDATE != 0 => {
                self.op &= !(CFGUPDATE | INITCOMP);
                self.initializing = 2;
                self.reinits += 1;
                if !self.stale_reinit {
                    self.live_fcc = self.config().value(index("full_capacity")) as u16;
                }
            }
            0x0092 => self.op &= !CFGUPDATE,
            _ => {}
        }
    }

    fn commit(&mut self, length: u8) {
        let length = usize::from(length);
        assert!(self.op & CFGUPDATE != 0, "committed outside CFGUPDATE");
        assert!((5..=36).contains(&length));
        let sum = self.staged[..length - 2]
            .iter()
            .copied()
            .fold(0u8, u8::wrapping_add);
        assert_eq!(!sum, self.checksum, "bad checksum");
        let address = u16::from_le_bytes([self.staged[0], self.staged[1]]);
        assert_eq!(address, self.select);
        self.staging = false;
        self.commits.push(address);
        if self.lose == Some(address) {
            self.fail_status = self.flaky;
            return;
        }
        for (i, &byte) in self.staged[2..length - 2].iter().enumerate() {
            self.memory.insert(address + i as u16, byte);
        }
        if self.spill == Some(address) {
            *self.memory.entry(address + length as u16 - 4).or_insert(0) ^= 1;
        }
    }

    fn take(&mut self, reg: u8, value: u8) {
        match reg {
            0 => self.command = value,
            1 => self.control(u16::from_le_bytes([self.command, value])),
            0x3e => {
                self.select = (self.select & 0xff00) | u16::from(value);
                self.staged[0] = value;
            }
            0x3f => {
                self.select = (self.select & 0xff) | (u16::from(value) << 8);
                self.staged[1] = value;
            }
            0x40..=0x5f => {
                self.staging = true;
                self.staged[usize::from(reg - 0x3e)] = value;
            }
            0x60 => self.checksum = value,
            0x61 => self.commit(value),
            _ => panic!("unexpected gauge write {reg:#x}"),
        }
    }

    fn answer(&mut self, reg: u8, out: &mut [u8]) -> Result<(), ErrorKind> {
        match (reg, out.len()) {
            (0x3a, 2) if self.fail_status > 0 => {
                self.fail_status -= 1;
                return Err(ErrorKind::Bus);
            }
            (0x3a, 2) => {
                if self.initializing > 0 {
                    self.initializing -= 1;
                    if self.initializing == 0 {
                        self.op |= INITCOMP;
                    }
                }
                out.copy_from_slice(&self.op.to_le_bytes());
            }
            (0x3c, 2) => {
                let design = self.config().value(index("design_capacity")) as u16;
                out.copy_from_slice(&design.to_le_bytes());
            }
            (0x12, 2) => out.copy_from_slice(&self.live_fcc.to_le_bytes()),
            (0x3e, 36) => {
                assert!(!self.staging, "read MAC data between staging and commit");
                out[..2].copy_from_slice(&self.select.to_le_bytes());
                for i in 0..32 {
                    out[2 + i] = *self.memory.get(&(self.select + i as u16)).unwrap_or(&0);
                }
                out[34] = !out[..34].iter().copied().fold(0u8, u8::wrapping_add);
                out[35] = 36;
            }
            other => panic!("unexpected gauge read {other:?}"),
        }
        Ok(())
    }
}

impl ErrorType for Sim {
    type Error = ErrorKind;
}

impl I2c for Sim {
    async fn transaction(
        &mut self,
        address: u8,
        ops: &mut [Operation<'_>],
    ) -> Result<(), Self::Error> {
        assert_eq!(address, 0x55);
        match ops {
            [Operation::Write([reg, value])] => self.take(*reg, *value),
            [Operation::Write([reg]), Operation::Read(out)] => return self.answer(*reg, out),
            _ => panic!("unexpected transaction"),
        }
        Ok(())
    }
}

struct NoDelay;
impl embedded_hal_async::delay::DelayNs for NoDelay {
    async fn delay_ns(&mut self, _: u32) {}
}

fn install(sim: &mut Sim, reseed: bool) -> Result<Config, ConfigError<ErrorKind>> {
    embassy_futures::block_on(install_profile(sim, &mut NoDelay, reseed))
}

/// The controls of `n` single-parameter sessions, each left keeping
/// learned state.
fn sessions(n: usize) -> Vec<u16> {
    [0x0090, 0x0092].repeat(n)
}

#[test]
fn classification_ignores_learning_and_calibration() {
    assert_eq!(classify(&installed()), Setup::Profile);
    assert_eq!(classify(&factory()), Setup::Stock);
    assert_eq!(classify(&defaults()), Setup::Defaults);
    // Learned capacity and calibration never decide it.
    let mut learned = factory();
    learned.set(index("full_capacity"), 900).unwrap();
    learned.set(index("cc_gain"), 1).unwrap();
    assert_eq!(classify(&learned), Setup::Stock);
    // Partly installed: offered again.
    let partial = config(&[
        B450,
        FACTORY,
        &[("battery_low", 1000), ("fixed_edv0", 3120)],
    ]);
    assert_eq!(classify(&partial), Setup::Stock);
}

#[test]
fn anything_else_is_custom() {
    // The temporary 1800 mAh test profile.
    let test = config(&[
        B450,
        FACTORY,
        &[("design_capacity", 1800), ("taper_current", 220)],
    ]);
    assert_eq!(classify(&test), Setup::Custom);
    for (name, value) in [
        ("fixed_edv2", 3450),
        ("battery_low", 500),
        ("cedv_config", 0x102b),
        ("smoothing_config", 0),
        ("charging_voltage", 4350),
        ("battery_id", 1),
    ] {
        let mut custom = factory();
        custom.set(index(name), value).unwrap();
        assert_eq!(classify(&custom), Setup::Custom, "{name}");
    }
}

#[test]
fn stock_install_keeps_learned_capacity_and_cycle_count() {
    let mut sim = Sim::new(&factory());
    let after = install(&mut sim, false).unwrap();
    // Battery low, the three EDVs, EDV2's hold and fixed EDVs; design
    // capacity is LilyGo's already.
    assert_eq!(
        sim.commits,
        [0x9251, 0x92b4, 0x92b7, 0x92ba, 0x92bc, 0x929b]
    );
    assert_eq!(sim.controls, sessions(6));
    assert_eq!(sim.reinits, 0);
    let mut expected = installed();
    expected.set(index("full_capacity"), 1372).unwrap();
    assert_eq!(after, expected);
    assert_eq!(sim.config(), expected);
    assert_eq!(sim.op, INITCOMP | FULL_ACCESS);
    assert_eq!(sim.op & BTPINT, 0);
    assert_eq!(classify(&after), Setup::Profile);
}

#[test]
fn reseeding_writes_the_seed_then_reinitializes_last() {
    let mut sim = Sim::new(&factory());
    let after = install(&mut sim, true).unwrap();
    assert_eq!(
        sim.commits,
        [0x9251, 0x929d, 0x92b4, 0x92b7, 0x92ba, 0x92bc, 0x929b]
    );
    let mut controls = sessions(7);
    controls.extend([0x0090, 0x0091]);
    assert_eq!(sim.controls, controls);
    assert_eq!(sim.reinits, 1);
    assert_eq!(after, installed());
}

#[test]
fn defaults_always_reseed_and_set_the_design_capacity() {
    let mut sim = Sim::new(&defaults());
    let after = install(&mut sim, false).unwrap();
    assert_eq!(
        sim.commits,
        // Design capacity last: until then, it is still TI's defaults.
        [
            0x9251, 0x929d, 0x92b4, 0x92b7, 0x92ba, 0x92bc, 0x929b, 0x929f
        ]
    );
    assert_eq!(sim.reinits, 1);
    assert_eq!(after, installed());
}

#[test]
fn an_interrupted_install_resumes_where_it_stopped() {
    let partial = config(&[
        B450,
        FACTORY,
        &[("battery_low", 1000), ("fixed_edv0", 3120)],
    ]);
    let mut sim = Sim::new(&partial);
    install(&mut sim, false).unwrap();
    assert_eq!(sim.commits, [0x92b7, 0x92ba, 0x92bc, 0x929b]);
}

#[test]
fn installed_custom_or_busy_gauges_are_never_written() {
    let custom = config(&[B450, &[("design_capacity", 1800)]]);
    for (config, setup) in [(installed(), Setup::Profile), (custom, Setup::Custom)] {
        let mut sim = Sim::new(&config);
        assert_eq!(install(&mut sim, true), Err(ConfigError::NotOffered(setup)));
        assert!(sim.controls.is_empty() && sim.commits.is_empty());
    }
    let mut sim = Sim::new(&factory());
    sim.op |= CFGUPDATE;
    assert_eq!(
        install(&mut sim, false),
        Err(ConfigError::ConfigurationBusy)
    );
    assert!(sim.controls.is_empty() && sim.commits.is_empty());
}

#[test]
fn a_lost_commit_stops_leaves_cfgupdate_and_stays_offered() {
    let mut sim = Sim::new(&factory());
    sim.lose = Some(0x92b7);
    assert_eq!(
        install(&mut sim, true),
        Err(ConfigError::Readback { address: 0x92b7 })
    );
    // Nothing after it, no reinitialization, and out of CFGUPDATE.
    assert_eq!(sim.commits, [0x9251, 0x929d, 0x92b4, 0x92b7]);
    assert_eq!(sim.reinits, 0);
    assert_eq!(sim.op & CFGUPDATE, 0);
    assert_eq!(*sim.controls.last().unwrap(), 0x0092);
    assert_eq!(classify(&sim.config()), Setup::Stock);
}

#[test]
fn changed_neighbors_fail_before_reseeding() {
    let mut sim = Sim::new(&factory());
    sim.spill = Some(0x9251);
    assert_eq!(
        install(&mut sim, true),
        Err(ConfigError::Neighbors { address: 0x9251 })
    );
    assert_eq!(sim.reinits, 0);
    assert_eq!(sim.op & CFGUPDATE, 0);
}

#[test]
fn a_defaults_setup_cut_short_is_reseeded_when_tried_again() {
    let mut sim = Sim::new(&defaults());
    sim.lose = Some(0x929b);
    assert_eq!(
        install(&mut sim, false),
        Err(ConfigError::Readback { address: 0x929b })
    );
    assert_eq!(sim.reinits, 0);
    assert_eq!(classify(&sim.config()), Setup::Defaults);
    sim.lose = None;
    sim.commits.clear();
    let after = install(&mut sim, false).unwrap();
    assert_eq!(sim.commits, [0x929b, 0x929f]);
    assert_eq!(sim.reinits, 1);
    assert_eq!(sim.live_fcc, 1610);
    assert_eq!(after, installed());
}

#[test]
fn any_other_change_from_the_factory_is_custom() {
    for (name, value) in [
        ("taper_current", 220),
        ("near_full", 150),
        ("operation_config_b", 0x1800),
        ("flag_config_a", 0),
        ("quit_current", 20),
        ("r0", 900),
    ] {
        for base in [factory(), defaults(), installed()] {
            let mut custom = base;
            custom.set(index(name), value).unwrap();
            assert_eq!(classify(&custom), Setup::Custom, "{name}");
        }
    }
    // Calibration is the device's own.
    let mut calibrated = factory();
    for (name, value) in [("cc_deadband", 9), ("current_deadband", 3)] {
        calibrated.set(index(name), value).unwrap();
    }
    assert_eq!(classify(&calibrated), Setup::Stock);
}

#[test]
fn a_seed_the_gauge_did_not_adopt_fails() {
    let mut sim = Sim::new(&factory());
    sim.stale_reinit = true;
    assert_eq!(install(&mut sim, true), Err(ConfigError::Unverified));
}

#[test]
fn a_bus_error_while_leaving_is_tried_again() {
    let mut sim = Sim::new(&factory());
    sim.lose = Some(0x92b4);
    sim.flaky = 2;
    assert_eq!(
        install(&mut sim, false),
        Err(ConfigError::Readback { address: 0x92b4 })
    );
    assert_eq!(sim.op & CFGUPDATE, 0);
}
