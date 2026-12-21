//! Installing the stock battery's profile, against a simulated BQ27220.
use crate::gauge::{
    ChargeMode, ConfigError, Setup, charge_mode, classify, inspect_configuration,
    install_charge_mode, install_profile, manageable, profile_in_use, reset_capacity, seal,
};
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

/// The profile installed and reseeded: learned capacity at the seed.
fn seeded() -> Config {
    config(&[B450, &[("full_capacity", 1500)]])
}

/// `base` holding `mode`.
fn with_mode(base: Config, mode: ChargeMode) -> Config {
    with_fields(base, mode.gauge_charging_voltage_mv(), mode.taper_ma())
}

fn with_fields(mut base: Config, voltage: u16, taper: u16) -> Config {
    base.set(index("charging_voltage"), voltage.into()).unwrap();
    base.set(index("taper_current"), taper.into()).unwrap();
    base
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
const UNSEALED: u16 = 4;
const SEALED: u16 = 6;
/// Operation Config B DEF_SEAL.
const DEF_SEAL: u32 = 0x0800;

/// A BQ27220, sealed as in normal use: its RAM, OperationStatus, and the
/// MAC window.
struct Sim {
    op: u16,
    /// The key pair that unseals it.
    unseal: [u16; 2],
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
    /// The first half of a security key, waiting for its second.
    key: Option<u16>,
    /// Selections to ignore, serving the window after the last instead, as
    /// a Pager's gauge now and then did.
    ignore_selects: u8,
    /// The window read last.
    last_read: u16,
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
            op: INITCOMP | SEALED,
            unseal: [0x0414, 0x3672],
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
            key: None,
            ignore_selects: 0,
            last_read: 0,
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
            0x0030 if self.op & CFGUPDATE == 0 => self.op = (self.op & !6) | SEALED,
            0x0414 | 0x8000 | 0xffff if self.key.is_none() => {
                self.key = Some(command);
                return;
            }
            second
                if self.key == Some(self.unseal[0])
                    && second == self.unseal[1]
                    && self.op & 6 == SEALED =>
            {
                self.op = (self.op & !6) | UNSEALED;
            }
            0xffff if self.key == Some(0xffff) && self.op & 6 == UNSEALED => {
                self.op = (self.op & !6) | FULL_ACCESS;
            }
            _ => {}
        }
        self.key = None;
        // DEF_SEAL (Operation Config B bit 11): sealed on leaving CFGUPDATE.
        if matches!(command, 0x0091 | 0x0092)
            && self.config().value(index("operation_config_b")) & DEF_SEAL != 0
        {
            self.op = (self.op & !6) | SEALED;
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
            0x3f if !self.staging && self.ignore_selects > 0 => {
                self.ignore_selects -= 1;
                self.select = self.last_read + 0x20;
                self.staged[1] = value;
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
            (0x30, 2) => {
                let voltage = self.config().value(index("charging_voltage")) as u16;
                out.copy_from_slice(&voltage.to_le_bytes());
            }
            (0x3e, 35) if self.op & 6 == SEALED => {
                // Sealed, it echoes some other address, as a Pager's gauge did.
                out[..2].copy_from_slice(&(self.select + 0x26).to_le_bytes());
                out[34] = !out[..34].iter().copied().fold(0u8, u8::wrapping_add);
            }
            (0x3e, 35) if self.op & 6 == UNSEALED && self.select < 0x91de => {
                // UNSEALED reads the rest, but not the calibration block: a
                // Pager's gauge answered with no address and a short length.
                out.fill(0);
                out[34] = !0;
            }
            (0x3e, 35) => {
                assert!(!self.staging, "read MAC data between staging and commit");
                self.last_read = self.select;
                out[..2].copy_from_slice(&self.select.to_le_bytes());
                for i in 0..32 {
                    out[2 + i] = *self.memory.get(&(self.select + i as u16)).unwrap_or(&0);
                }
                out[34] = !out[..34].iter().copied().fold(0u8, u8::wrapping_add);
            }
            // Never MACDataLen: reading it moves the window, and the gauge
            // can ignore the write after.
            (0x3e, n) if n > 35 => panic!("read MACDataLen"),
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
    install_over(sim, reseed, false)
}

fn install_over(
    sim: &mut Sim,
    reseed: bool,
    over_custom: bool,
) -> Result<Config, ConfigError<ErrorKind>> {
    embassy_futures::block_on(install_profile(sim, &mut NoDelay, reseed, over_custom))
}

fn set_mode(sim: &mut Sim, mode: ChargeMode) -> Result<Config, ConfigError<ErrorKind>> {
    embassy_futures::block_on(install_charge_mode(sim, &mut NoDelay, mode))
}

/// The controls of `n` single-parameter sessions, each left keeping
/// learned state.
fn sessions(n: usize) -> Vec<u16> {
    [0x0090, 0x0092].repeat(n)
}

/// Unsealing, then FULL_ACCESS.
const OPEN: [u16; 4] = [0x0414, 0x3672, 0xffff, 0xffff];

/// `controls` as a write path sends them from sealed: full access taken
/// first, and the gauge sealed again last.
fn opened(controls: impl IntoIterator<Item = u16>) -> Vec<u16> {
    OPEN.into_iter().chain(controls).chain([0x0030]).collect()
}

/// Sealed, initialized, outside CFGUPDATE: where every write path ends.
const RESTING: u16 = INITCOMP | SEALED;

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
    assert_eq!(sim.controls, opened(sessions(6)));
    assert_eq!(sim.reinits, 0);
    let mut expected = installed();
    expected.set(index("full_capacity"), 1372).unwrap();
    assert_eq!(after, expected);
    assert_eq!(sim.config(), expected);
    assert_eq!(sim.op, RESTING);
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
    assert_eq!(sim.controls, opened(controls));
    assert_eq!(sim.reinits, 1);
    assert_eq!(sim.live_fcc, 1500);
    assert_eq!(after, seeded());
    assert_eq!(sim.op, RESTING);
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
    assert_eq!(after, seeded());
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
    for reseed in [false, true] {
        let mut sim = Sim::new(&custom);
        assert_eq!(
            install(&mut sim, reseed),
            Err(ConfigError::NotOffered(Setup::Custom))
        );
        assert!(sim.commits.is_empty());
        assert_eq!(sim.controls, opened([]));
        assert_eq!(sim.op, RESTING);
    }
    // Installed, and not asked to reseed: nothing to do, and sealed again.
    let mut sim = Sim::new(&installed());
    assert_eq!(install(&mut sim, false), Ok(installed()));
    assert!(sim.commits.is_empty());
    assert_eq!(sim.controls, opened([]));
    assert_eq!(sim.op, RESTING);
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
    assert_eq!(sim.controls[sim.controls.len() - 2..], [0x0092, 0x0030]);
    assert_eq!(sim.op, RESTING);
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
    assert_eq!(sim.live_fcc, 1500);
    assert_eq!(after, seeded());
}

#[test]
fn any_other_change_from_the_factory_is_custom() {
    for (name, value) in [
        ("taper_current", 150),
        ("charging_voltage", 4100),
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

#[test]
fn either_modes_fields_classify_as_set_up() {
    for (base, setup) in [
        (installed(), Setup::Profile),
        (factory(), Setup::Stock),
        (defaults(), Setup::Defaults),
    ] {
        // Each field at either mode's value, independently: a mode switch
        // cut short is not custom.
        for (voltage, taper, mode) in [
            (4200, 100, Some(ChargeMode::Full)),
            (4096, 220, Some(ChargeMode::Longer)),
            (4096, 100, None),
            (4200, 220, None),
        ] {
            let config = with_fields(base, voltage, taper);
            assert_eq!(classify(&config), setup, "{voltage}/{taper}");
            assert_eq!(charge_mode(&config), mode, "{voltage}/{taper}");
            assert!(manageable(&config));
        }
        for (voltage, taper) in [(4100, 100), (4200, 150), (4350, 220)] {
            let config = with_fields(base, voltage, taper);
            assert_eq!(classify(&config), Setup::Custom, "{voltage}/{taper}");
        }
    }
}

#[test]
fn the_profile_in_use_makes_a_custom_gauge_manageable() {
    assert!(profile_in_use(&installed()));
    assert!(profile_in_use(&with_mode(installed(), ChargeMode::Longer)));
    assert!(!profile_in_use(&factory()));
    let mut tuned = installed();
    tuned.set(index("near_full"), 150).unwrap();
    assert_eq!(classify(&tuned), Setup::Custom);
    assert!(profile_in_use(&tuned) && manageable(&tuned));
    let mut custom = factory();
    custom.set(index("near_full"), 150).unwrap();
    assert!(!profile_in_use(&custom) && !manageable(&custom));
    // Profile values over another taper are in use, but hold no mode.
    let odd = with_fields(installed(), 4200, 150);
    assert!(manageable(&odd));
    assert_eq!(charge_mode(&odd), None);
}

#[test]
fn a_charge_mode_is_written_without_reinitializing_and_back() {
    for base in [installed(), factory(), defaults()] {
        let mut sim = Sim::new(&base);
        let after = set_mode(&mut sim, ChargeMode::Longer).unwrap();
        // Charging Voltage, then Taper Current, each in its own session.
        assert_eq!(sim.commits, [0x91fd, 0x9201]);
        assert_eq!(sim.controls, opened(sessions(2)));
        assert_eq!(sim.reinits, 0);
        assert_eq!(after, with_mode(base, ChargeMode::Longer));
        assert_eq!(sim.config(), after);
        assert_eq!(charge_mode(&after), Some(ChargeMode::Longer));
        assert_eq!(classify(&after), classify(&base));
        assert_eq!(sim.op, RESTING);
        sim.commits.clear();
        sim.controls.clear();
        let after = set_mode(&mut sim, ChargeMode::Full).unwrap();
        assert_eq!(sim.commits, [0x91fd, 0x9201]);
        assert_eq!(sim.controls, opened(sessions(2)));
        assert_eq!(sim.op, RESTING);
        assert_eq!(sim.reinits, 0);
        assert_eq!(after, base);
    }
}

/// `config` with DEF_SEAL set: the gauge seals itself on leaving
/// CFGUPDATE, as one Pager's did (Operation Config B 0x1800).
fn sealing(mut config: Config) -> Config {
    let field = index("operation_config_b");
    config.set(field, config.value(field) | DEF_SEAL).unwrap();
    config
}

/// The controls of a session left on a DEF_SEAL gauge, then full access
/// taken again from sealed.
fn sealed_sessions(n: usize) -> Vec<u16> {
    [0x0090, 0x0092, 0x0414, 0x3672, 0xffff, 0xffff].repeat(n)
}

#[test]
fn a_gauge_that_seals_itself_is_opened_again_after_each_session() {
    // The mixed pair a Pager's gauge held: Full charge's voltage with
    // Longer life's taper.
    let mixed = sealing(with_fields(installed(), 4200, 220));
    assert!(manageable(&mixed));
    let mut sim = Sim::new(&mixed);
    let after = set_mode(&mut sim, ChargeMode::Full).unwrap();
    assert_eq!(sim.commits, [0x9201]);
    assert_eq!(sim.controls, opened(sealed_sessions(1)));
    assert_eq!(sim.reinits, 0);
    assert_eq!(after, sealing(installed()));
    assert_eq!(sim.op, RESTING);
    // Both fields: each session opened from sealed.
    sim.commits.clear();
    sim.controls.clear();
    let after = set_mode(&mut sim, ChargeMode::Longer).unwrap();
    assert_eq!(sim.commits, [0x91fd, 0x9201]);
    assert_eq!(sim.controls, opened(sealed_sessions(2)));
    assert_eq!(after, sealing(with_mode(installed(), ChargeMode::Longer)));
    assert_eq!(sim.op, RESTING);
    // A capacity reset reinitializes and seals; full access is taken again
    // to read the result, then the gauge sealed.
    let mut sim = Sim::new(&mixed);
    let after = reset(&mut sim).unwrap();
    assert_eq!(sim.commits, [0x929d]);
    let mut controls = OPEN.to_vec();
    controls.extend(sealed_sessions(1));
    controls.extend([0x0090, 0x0091, 0x0414, 0x3672, 0xffff, 0xffff, 0x0030]);
    assert_eq!(sim.controls, controls);
    assert_eq!(sim.live_fcc, 1500);
    assert_eq!(after, sealing(with_fields(seeded(), 4200, 220)));
    assert_eq!(sim.op, RESTING);
}

#[test]
fn a_profile_is_installed_over_a_gauge_that_seals_itself() {
    let mut sim = Sim::new(&sealing(factory()));
    let after = install_over(&mut sim, false, true).unwrap();
    assert_eq!(sim.controls, opened(sealed_sessions(6)));
    assert_eq!(sim.reinits, 0);
    let mut expected = sealing(installed());
    expected.set(index("full_capacity"), 1372).unwrap();
    assert_eq!(after, expected);
    assert_eq!(sim.op, RESTING);
}

#[test]
fn a_mode_already_held_is_not_written_again() {
    let mut sim = Sim::new(&installed());
    assert_eq!(set_mode(&mut sim, ChargeMode::Full), Ok(installed()));
    assert!(sim.commits.is_empty());
    assert_eq!(sim.controls, opened([]));
    assert_eq!(sim.op, RESTING);
    // Half switched: only the field still to go.
    let mut sim = Sim::new(&with_fields(installed(), 4096, 100));
    let after = set_mode(&mut sim, ChargeMode::Longer).unwrap();
    assert_eq!(sim.commits, [0x9201]);
    assert_eq!(after, with_mode(installed(), ChargeMode::Longer));
}

#[test]
fn an_interrupted_mode_switch_holds_no_mode_and_can_be_tried_again() {
    let mut sim = Sim::new(&installed());
    sim.lose = Some(0x9201);
    sim.flaky = 1;
    assert_eq!(
        set_mode(&mut sim, ChargeMode::Longer),
        Err(ConfigError::Readback { address: 0x9201 })
    );
    assert_eq!(sim.op & CFGUPDATE, 0);
    assert_eq!(sim.reinits, 0);
    let config = sim.config();
    assert_eq!(charge_mode(&config), None);
    assert_eq!(classify(&config), Setup::Profile);
    sim.lose = None;
    sim.commits.clear();
    let after = set_mode(&mut sim, ChargeMode::Longer).unwrap();
    assert_eq!(sim.commits, [0x9201]);
    assert_eq!(charge_mode(&after), Some(ChargeMode::Longer));
}

#[test]
fn a_mode_is_never_written_to_a_custom_gauge() {
    let mut custom = factory();
    custom.set(index("near_full"), 150).unwrap();
    let mut sim = Sim::new(&custom);
    assert_eq!(
        set_mode(&mut sim, ChargeMode::Longer),
        Err(ConfigError::NotOffered(Setup::Custom))
    );
    assert!(sim.commits.is_empty());
    assert_eq!(sim.controls, opened([]));
    // But it is, once the profile is in use over the custom field.
    let mut tuned = installed();
    tuned.set(index("near_full"), 150).unwrap();
    let mut sim = Sim::new(&tuned);
    let after = set_mode(&mut sim, ChargeMode::Longer).unwrap();
    assert_eq!(after, with_mode(tuned, ChargeMode::Longer));
}

#[test]
fn a_mode_write_that_changes_its_neighbors_fails() {
    let mut sim = Sim::new(&installed());
    sim.spill = Some(0x91fd);
    assert_eq!(
        set_mode(&mut sim, ChargeMode::Longer),
        Err(ConfigError::Neighbors { address: 0x91fb })
    );
    assert_eq!(sim.op & CFGUPDATE, 0);
    assert_eq!(sim.reinits, 0);
}

#[test]
fn installing_keeps_the_charge_mode() {
    let mut sim = Sim::new(&with_mode(factory(), ChargeMode::Longer));
    let after = install(&mut sim, false).unwrap();
    assert_eq!(charge_mode(&after), Some(ChargeMode::Longer));
    assert_eq!(classify(&after), Setup::Profile);
    assert!(!sim.commits.iter().any(|&a| a == 0x91fd || a == 0x9201));
}

#[test]
fn over_custom_writes_only_the_profiles_fields() {
    // Design capacity already the profile's: learned capacity is kept.
    let mut custom = config(&[
        B450,
        FACTORY,
        &[("near_full", 150), ("cedv_config", 0x102b)],
    ]);
    custom = with_fields(custom, 4350, 150);
    assert_eq!(classify(&custom), Setup::Custom);
    let mut sim = Sim::new(&custom);
    assert_eq!(
        install(&mut sim, false),
        Err(ConfigError::NotOffered(Setup::Custom))
    );
    assert!(sim.commits.is_empty());
    assert_eq!(sim.op, RESTING);
    sim.controls.clear();
    let after = install_over(&mut sim, false, true).unwrap();
    assert_eq!(
        sim.commits,
        [0x9251, 0x92b4, 0x92b7, 0x92ba, 0x92bc, 0x929b]
    );
    assert_eq!(sim.controls, opened(sessions(6)));
    assert_eq!(sim.reinits, 0);
    let mut expected = with_fields(installed(), 4350, 150);
    expected.set(index("near_full"), 150).unwrap();
    expected.set(index("full_capacity"), 1372).unwrap();
    assert_eq!(after, expected);
    assert!(profile_in_use(&after));
    assert_eq!(classify(&after), Setup::Custom);
    // With a reseed asked for as well.
    let mut sim = Sim::new(&custom);
    let after = install_over(&mut sim, true, true).unwrap();
    assert_eq!(sim.reinits, 1);
    assert_eq!(after.value(index("full_capacity")), 1500);
    assert_eq!(sim.live_fcc, 1500);
}

#[test]
fn over_custom_with_another_design_capacity_reseeds() {
    // Learned capacity belongs to the other design: it is not kept, though
    // no reseed was asked for.
    for design in [1800, 3000] {
        let mut custom = config(&[
            B450,
            FACTORY,
            &[
                ("near_full", 150),
                ("design_capacity", design),
                ("full_capacity", design),
            ],
        ]);
        custom = with_fields(custom, 4350, 150);
        assert_eq!(classify(&custom), Setup::Custom);
        let mut sim = Sim::new(&custom);
        let after = install_over(&mut sim, false, true).unwrap();
        assert_eq!(
            sim.commits,
            [
                0x9251, 0x929d, 0x92b4, 0x92b7, 0x92ba, 0x92bc, 0x929b, 0x929f
            ]
        );
        let mut controls = sessions(8);
        controls.extend([0x0090, 0x0091]);
        assert_eq!(sim.controls, opened(controls));
        assert_eq!(sim.reinits, 1);
        assert_eq!(sim.live_fcc, 1500);
        let mut expected = with_fields(seeded(), 4350, 150);
        expected.set(index("near_full"), 150).unwrap();
        assert_eq!(after, expected);
    }
}

fn reset(sim: &mut Sim) -> Result<Config, ConfigError<ErrorKind>> {
    embassy_futures::block_on(reset_capacity(sim, &mut NoDelay))
}

#[test]
fn resetting_capacity_with_the_profile_installed_reseeds_only() {
    let mut learned = installed();
    learned.set(index("full_capacity"), 1523).unwrap();
    let learned = with_mode(learned, ChargeMode::Longer);
    let mut sim = Sim::new(&learned);
    let after = reset(&mut sim).unwrap();
    assert_eq!(sim.commits, [0x929d]);
    let mut controls = sessions(1);
    controls.extend([0x0090, 0x0091]);
    assert_eq!(sim.controls, opened(controls));
    assert_eq!(sim.reinits, 1);
    assert_eq!(sim.live_fcc, 1500);
    assert_eq!(after, with_mode(seeded(), ChargeMode::Longer));
    // Already at the seed: reinitialized all the same.
    let mut sim = Sim::new(&seeded());
    reset(&mut sim).unwrap();
    assert!(sim.commits.is_empty());
    assert_eq!(sim.controls, opened([0x0090, 0x0091]));
    assert_eq!(sim.reinits, 1);
    // The profile in use over a custom field: only the seed is written.
    let mut tuned = installed();
    tuned.set(index("near_full"), 150).unwrap();
    let mut sim = Sim::new(&tuned);
    let after = reset(&mut sim).unwrap();
    assert_eq!(sim.commits, [0x929d]);
    let mut expected = seeded();
    expected.set(index("near_full"), 150).unwrap();
    assert_eq!(after, expected);
    // As install_profile does for a gauge with the profile installed.
    let mut sim = Sim::new(&learned);
    assert_eq!(
        install(&mut sim, true),
        Ok(with_mode(seeded(), ChargeMode::Longer))
    );
    assert_eq!(sim.commits, [0x929d]);
}

#[test]
fn resetting_capacity_without_the_profile_writes_nothing() {
    let mut custom = factory();
    custom.set(index("near_full"), 150).unwrap();
    for base in [custom, factory(), defaults()] {
        let mut sim = Sim::new(&base);
        assert_eq!(
            reset(&mut sim),
            Err(ConfigError::NotOffered(classify(&base)))
        );
        assert!(sim.commits.is_empty());
        assert_eq!(sim.controls, opened([]));
        assert_eq!(sim.op, RESTING);
        assert_eq!(sim.reinits, 0);
        assert_eq!(sim.config(), base);
    }
}

#[test]
fn a_reset_the_gauge_did_not_adopt_fails() {
    let mut sim = Sim::new(&installed());
    sim.stale_reinit = true;
    assert_eq!(reset(&mut sim), Err(ConfigError::Unverified));
    assert_eq!(sim.op & CFGUPDATE, 0);
}

#[test]
fn the_charger_follows_a_managed_gauges_mode() {
    use crate::power::ChargeLimits;
    let limits = |voltage_mv, taper_ma| ChargeLimits {
        voltage_mv,
        taper_ma: Some(taper_ma),
    };
    assert_eq!(ChargeLimits::from_gauge(&installed()), limits(4192, 100));
    for base in [installed(), factory(), defaults()] {
        let longer = with_mode(base, ChargeMode::Longer);
        assert_eq!(ChargeLimits::from_gauge(&longer), limits(4096, 220));
        // Mixed: Full charge's voltage, the cutoff from the taper held.
        let mixed = with_fields(base, 4096, 100);
        assert_eq!(ChargeLimits::from_gauge(&mixed), limits(4192, 100));
        let mixed = with_fields(base, 4200, 220);
        assert_eq!(ChargeLimits::from_gauge(&mixed), limits(4192, 220));
    }
    // A custom gauge the firmware does not manage: never Longer life's
    // voltage, whatever its fields hold; the cutoff still follows its taper.
    let mut custom = with_mode(factory(), ChargeMode::Longer);
    custom.set(index("near_full"), 150).unwrap();
    assert_eq!(ChargeLimits::from_gauge(&custom), limits(4192, 220));
}

fn inspect(sim: &mut Sim) -> Result<Config, ConfigError<ErrorKind>> {
    embassy_futures::block_on(inspect_configuration(sim, &mut NoDelay))
}

#[test]
fn inspection_takes_full_access_and_seals_again() {
    // UNSEALED is not enough: the calibration block needs FULL_ACCESS.
    let mut sim = Sim::new(&installed());
    assert_eq!(inspect(&mut sim), Ok(installed()));
    assert_eq!(sim.controls, opened([]));
    assert_eq!(sim.op, RESTING);
    // TI's default key, when the gauge's own is not set.
    let mut sim = Sim::new(&installed());
    sim.unseal = [0x8000, 0x8000];
    assert_eq!(inspect(&mut sim), Ok(installed()));
    assert_eq!(
        sim.controls,
        [0x0414, 0x3672, 0x8000, 0x8000, 0xffff, 0xffff, 0x0030]
    );
    assert_eq!(sim.op, RESTING);
    // Unsealed, as a gauge that lost power comes back: sealed after.
    let mut sim = Sim::new(&installed());
    sim.op = INITCOMP | UNSEALED;
    assert_eq!(inspect(&mut sim), Ok(installed()));
    assert_eq!(sim.controls, [0xffff, 0xffff, 0x0030]);
    assert_eq!(sim.op, RESTING);
    // In full access, it is read as it is and left so.
    let mut sim = Sim::new(&installed());
    sim.op = INITCOMP | FULL_ACCESS;
    assert_eq!(inspect(&mut sim), Ok(installed()));
    assert!(sim.controls.is_empty());
    assert_eq!(sim.op, INITCOMP | FULL_ACCESS);
}

#[test]
fn a_gauge_that_will_not_unseal_is_sealed_again_and_not_read() {
    let mut sim = Sim::new(&installed());
    sim.unseal = [0x1234, 0x5678];
    assert!(matches!(
        inspect(&mut sim),
        Err(ConfigError::Timeout { .. })
    ));
    assert_eq!(sim.controls, [0x0414, 0x3672, 0x8000, 0x8000, 0x0030]);
    assert_eq!(sim.op, RESTING);
}

#[test]
fn every_write_path_ends_sealed_even_on_failure() {
    type Path = fn(&mut Sim) -> Result<Config, ConfigError<ErrorKind>>;
    // Over custom settings: a DEF_SEAL gauge is custom.
    let paths: [(&str, Path); 4] = [
        ("install", |sim| install_over(sim, false, true)),
        ("reseed", |sim| install_over(sim, true, true)),
        ("reset", reset),
        ("mode", |sim| set_mode(sim, ChargeMode::Longer)),
    ];
    for (name, path) in paths {
        for def_seal in [false, true] {
            let base = |config| if def_seal { sealing(config) } else { config };
            // Success, from sealed and from full access.
            for start in [SEALED, FULL_ACCESS] {
                let mut sim = Sim::new(&base(installed()));
                sim.op = INITCOMP | start;
                path(&mut sim).unwrap();
                assert_eq!(sim.op, RESTING, "{name} {def_seal} {start}");
            }
            // Where each has something to write: a DEF_SEAL gauge is custom,
            // so a mode or reset needs the profile in use.
            let writable = || {
                base(if matches!(name, "mode" | "reset") {
                    installed()
                } else {
                    factory()
                })
            };
            // A commit lost: abandoned, then sealed.
            let mut sim = Sim::new(&writable());
            sim.lose = Some(match name {
                "reset" => 0x929d,
                "mode" => 0x91fd,
                _ => 0x9251,
            });
            assert!(
                matches!(path(&mut sim), Err(ConfigError::Readback { .. })),
                "{name} {def_seal}"
            );
            assert_eq!(sim.op, RESTING, "{name} {def_seal}");
            // Neighbors changed.
            let mut sim = Sim::new(&writable());
            sim.spill = Some(match name {
                "reset" => 0x929d,
                "mode" => 0x91fd,
                _ => 0x9251,
            });
            assert!(
                matches!(path(&mut sim), Err(ConfigError::Neighbors { .. })),
                "{name} {def_seal}"
            );
            assert_eq!(sim.op, RESTING, "{name} {def_seal}");
            // Refused: nothing written, sealed all the same.
            let mut custom = base(factory());
            custom.set(index("near_full"), 150).unwrap();
            let mut sim = Sim::new(&custom);
            if matches!(name, "mode" | "reset") {
                assert!(matches!(path(&mut sim), Err(ConfigError::NotOffered(_))));
            } else {
                assert_eq!(
                    install(&mut sim, false),
                    Err(ConfigError::NotOffered(Setup::Custom))
                );
            }
            assert!(sim.commits.is_empty());
            assert_eq!(sim.op, RESTING, "{name} {def_seal}");
        }
    }
    // A seed the gauge did not adopt.
    let mut sim = Sim::new(&installed());
    sim.stale_reinit = true;
    assert_eq!(reset(&mut sim), Err(ConfigError::Unverified));
    assert_eq!(sim.op, RESTING);
}

#[test]
fn sealing_is_idempotent_and_leaves_a_session_alone() {
    let run = |sim: &mut Sim| embassy_futures::block_on(seal(sim, &mut NoDelay));
    let mut sim = Sim::new(&installed());
    assert_eq!(run(&mut sim), Ok(()));
    assert!(sim.controls.is_empty());
    for security in [UNSEALED, FULL_ACCESS] {
        let mut sim = Sim::new(&installed());
        sim.op = INITCOMP | security;
        assert_eq!(run(&mut sim), Ok(()));
        assert_eq!(sim.controls, [0x0030]);
        assert_eq!(sim.op, RESTING);
    }
    let mut sim = Sim::new(&installed());
    sim.op = INITCOMP | FULL_ACCESS | CFGUPDATE;
    assert_eq!(run(&mut sim), Err(ConfigError::ConfigurationBusy));
    assert!(sim.controls.is_empty());
}

#[test]
fn a_charge_mode_follows_from_the_gauges_charging_voltage() {
    for mode in [ChargeMode::Full, ChargeMode::Longer] {
        assert_eq!(
            ChargeMode::from_charging_voltage(mode.gauge_charging_voltage_mv()),
            Some(mode)
        );
    }
    // The charger's limit, an overtemperature zero, the maximum: none.
    for mv in [4192, 0, 4100, 4201, u16::MAX] {
        assert_eq!(ChargeMode::from_charging_voltage(mv), None, "{mv}");
    }
}

#[test]
fn the_charging_voltage_reads_while_sealed() {
    let mut sim = Sim::new(&with_mode(installed(), ChargeMode::Longer));
    let voltage = embassy_futures::block_on(
        crate::power::Battery::new(&mut sim).charging_voltage(&mut NoDelay),
    );
    assert_eq!(voltage, Ok(4096));
    assert_eq!(
        voltage.ok().and_then(ChargeMode::from_charging_voltage),
        Some(ChargeMode::Longer)
    );
    assert!(sim.controls.is_empty());
    assert_eq!(sim.op, RESTING);
}

#[test]
fn an_ignored_selection_is_made_again() {
    let mut sim = Sim::new(&installed());
    sim.op = INITCOMP | FULL_ACCESS;
    sim.ignore_selects = 2;
    assert_eq!(inspect(&mut sim), Ok(installed()));
    // Three in a row fail the read, naming the window served instead.
    let mut sim = Sim::new(&installed());
    sim.op = INITCOMP | FULL_ACCESS;
    sim.ignore_selects = 3;
    assert!(matches!(
        inspect(&mut sim),
        Err(ConfigError::InvalidBlock {
            address: 0x9184,
            ..
        })
    ));
}
