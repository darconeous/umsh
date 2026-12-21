//! BQ27220 access control, read-only RAM inspection, and installing the stock
//! battery's profile and charge mode (TI SLUUBD4A, chapters 5–6). Startup
//! never rewrites battery parameters: only [`install_profile`] and
//! [`install_charge_mode`] do, when the user asks.
use embedded_hal_async::{delay::DelayNs, i2c::I2c};
use umsh_ulcp::battery_gauge_config::{Config, FIELDS};

const ADDRESS: u8 = 0x55;
pub(crate) const CONFIG_UPDATE: u16 = 1 << 10;
const SECURITY: u16 = 6;
const FULL_ACCESS: u16 = 2;
const UNSEALED: u16 = 4;
const SEALED: u16 = 6;

/// Whether Temperature() selects a source other than InternalTemperature().
/// TI SLUUBD4A section 4.1.2: Operation Config A high-byte bit 7 is TEMPS,
/// bit 0 is WRTEMP. Table 2-5 mislabels WRTEMP as belonging to Config B;
/// the register definition and section 4.9.67 place it in Config A.
pub fn has_separate_temperature(config: &Config) -> bool {
    config.value(1) & 0x8100 != 0
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError<E> {
    Bus(E),
    /// OperationStatus never matched `expected` under `mask`; `status` is
    /// what it read last, of all it read in `seen`.
    Timeout {
        mask: u16,
        expected: u16,
        status: u16,
        seen: [u16; 6],
    },
    InvalidSecurity,
    ConfigurationBusy,
    InvalidField,
    InvalidBlock {
        address: u16,
        echoed: u16,
        /// MACDataLen, zero where it was not read.
        length: u8,
        checksum: u8,
        calculated: u8,
    },
    /// The gauge is not in a state [`install_profile`] or
    /// [`install_charge_mode`] may change.
    NotOffered(Setup),
    /// A parameter no longer held the value it was classified with.
    Changed {
        address: u16,
    },
    /// A committed parameter did not read back as written.
    Readback {
        address: u16,
    },
    /// RAM beside the written parameters changed.
    Neighbors {
        address: u16,
    },
    /// The configuration after installing is not the one planned.
    Unverified,
}

struct Gauge<'a, I, D> {
    i2c: &'a mut I,
    delay: &'a mut D,
}

impl<I: I2c, D: DelayNs> Gauge<'_, I, D> {
    // TI security-state-machine FAQ (E2E 1106900): no communication to the
    // gauge for four seconds before a key sequence; halves within four seconds.
    // The battery owner keeps ordinary polling suspended while we await this.
    async fn inspection_key(
        &mut self,
        first: u16,
        second: u16,
        expected: u16,
    ) -> Result<(), ConfigError<I::Error>> {
        self.delay.delay_ms(4000).await;
        self.command(first).await?;
        self.command(second).await?;
        self.wait(SECURITY, expected).await
    }

    /// FULL_ACCESS, from whatever security the gauge is in. A gauge whose
    /// Operation Config B sets DEF_SEAL seals itself each time it leaves
    /// CFGUPDATE, so every session after one needs this first.
    async fn full_access(&mut self) -> Result<(), ConfigError<I::Error>> {
        let operation = self.word(0x3a).await?;
        if operation & CONFIG_UPDATE != 0 {
            return Err(ConfigError::ConfigurationBusy);
        }
        match operation & SECURITY {
            FULL_ACCESS => return Ok(()),
            SEALED => self.inspection_unseal().await?,
            UNSEALED => {}
            _ => return Err(ConfigError::InvalidSecurity),
        }
        self.inspection_key(0xffff, 0xffff, FULL_ACCESS).await
    }

    async fn inspection_unseal(&mut self) -> Result<(), ConfigError<I::Error>> {
        match self.inspection_key(0x0414, 0x3672, UNSEALED).await {
            Err(ConfigError::Timeout { .. }) => self.inspection_key(0x8000, 0x8000, UNSEALED).await,
            result => result,
        }
    }

    /// SEALED, from UNSEALED or FULL_ACCESS; nothing to do when it already
    /// is. Never during CFGUPDATE.
    async fn seal(&mut self) -> Result<(), ConfigError<I::Error>> {
        let operation = self.word(0x3a).await?;
        if operation & CONFIG_UPDATE != 0 {
            return Err(ConfigError::ConfigurationBusy);
        }
        if operation & SECURITY == SEALED {
            return Ok(());
        }
        self.command(0x0030).await?;
        self.wait(SECURITY, SEALED).await
    }

    /// Every configuration field, read from data memory. Needs FULL_ACCESS:
    /// sealed, the gauge ignores the address selected; UNSEALED, it answers
    /// the calibration block at 0x9184 with nothing.
    async fn read_configuration(&mut self) -> Result<Config, ConfigError<I::Error>> {
        let mut config = Config::default();
        for (address, len) in CONFIG_BLOCKS {
            let data = self.configuration_block(address, len).await?;
            for (index, field) in FIELDS.iter().enumerate() {
                if field.address >= address
                    && usize::from(field.address - address) + field.width <= len
                {
                    let start = usize::from(field.address - address);
                    let value = data[start..start + field.width]
                        .iter()
                        .fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
                    config
                        .set(index, value)
                        .map_err(|_| ConfigError::InvalidField)?;
                }
            }
        }
        Ok(config)
    }

    async fn configuration_block(
        &mut self,
        address: u16,
        required: usize,
    ) -> Result<[u8; 32], ConfigError<I::Error>> {
        debug_assert!(required <= 32);
        let [lo, hi] = address.to_le_bytes();
        let mut failed = None;
        // Now and then the gauge ignores a selection and serves the next
        // window on from the last: select again, a few times.
        for _ in 0..3 {
            self.byte(0x3e, lo).await?;
            self.delay.delay_ms(10).await;
            self.byte(0x3f, hi).await?;
            self.delay.delay_ms(10).await;
            // The echoed address, data and checksum together, never the
            // length: reading MACDataLen (0x61) moves the gauge on to the
            // next window, and a write in the moments after it can be
            // acknowledged and then ignored, as a select, a command or a key.
            // Every window read here is a full one, of length 36. Never write
            // MACData, checksum or length: those would commit parameters.
            let mut block = [0; 35];
            self.read(0x3e, &mut block).await?;
            let calculated = !block[..34].iter().copied().fold(0u8, u8::wrapping_add);
            if block[..2] == [lo, hi] && calculated == block[34] {
                let mut data = [0; 32];
                data.copy_from_slice(&block[2..34]);
                return Ok(data);
            }
            failed = Some(ConfigError::InvalidBlock {
                address,
                echoed: u16::from_le_bytes([block[0], block[1]]),
                length: 0,
                checksum: block[34],
                calculated,
            });
            if block[..2] == [lo, hi] {
                // The right window, misread: not a selection to retry.
                break;
            }
        }
        Err(failed.expect("tried at least once"))
    }

    async fn read(&mut self, reg: u8, out: &mut [u8]) -> Result<(), ConfigError<I::Error>> {
        let result = self.i2c.write_read(ADDRESS, &[reg], out).await;
        self.delay.delay_us(100).await;
        result.map_err(ConfigError::Bus)
    }

    async fn word(&mut self, reg: u8) -> Result<u16, ConfigError<I::Error>> {
        let mut bytes = [0; 2];
        self.read(reg, &mut bytes).await?;
        Ok(u16::from_le_bytes(bytes))
    }

    async fn byte(&mut self, reg: u8, value: u8) -> Result<(), ConfigError<I::Error>> {
        // TI requires single-byte writes above 100 kHz and >=66 us bus-free.
        let result = self.i2c.write(ADDRESS, &[reg, value]).await;
        self.delay.delay_us(100).await;
        result.map_err(ConfigError::Bus)
    }

    async fn command(&mut self, command: u16) -> Result<(), ConfigError<I::Error>> {
        let [lo, hi] = command.to_le_bytes();
        self.byte(0, lo).await?;
        // A Pager's gauge acknowledged a high byte 100 us after the low one
        // and then ignored the command, keys and seal alike, on most boots.
        self.delay.delay_ms(2).await;
        self.byte(1, hi).await?;
        self.delay.delay_ms(10).await;
        Ok(())
    }

    async fn wait(&mut self, mask: u16, expected: u16) -> Result<(), ConfigError<I::Error>> {
        let mut status = 0;
        let mut seen = [0; 6];
        for slot in &mut seen {
            self.delay.delay_ms(500).await;
            status = self.word(0x3a).await?;
            *slot = status;
            if status & mask == expected {
                return Ok(());
            }
        }
        Err(ConfigError::Timeout {
            mask,
            expected,
            status,
            seen,
        })
    }
}

/// Startup-only recovery of an unfinished host configuration session. Exit
/// without reinitializing the gauge or modifying its battery parameters.
pub async fn exit_configuration_update<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<(), ConfigError<I::Error>> {
    let mut gauge = Gauge { i2c, delay };
    if gauge.word(0x3a).await? & CONFIG_UPDATE != 0 {
        gauge.command(0x0092).await?;
        gauge.wait(CONFIG_UPDATE, 0).await?;
    }
    Ok(())
}

/// FULL_ACCESS, for a host that provisions the gauge's RAM itself. This
/// changes only access permissions: it does not enter CFGUPDATE, reset
/// gauging, or write RAM. The firmware never leaves the gauge this way:
/// sealed is its normal state, and the host should [`seal`] it when done.
/// The caller must suspend other gauge traffic throughout the key quiet
/// periods and must not cancel this procedure. An existing host CFGUPDATE
/// is untouched.
pub async fn enable_full_access<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<(), ConfigError<I::Error>> {
    Gauge { i2c, delay }.full_access().await
}

/// Seals the gauge, its normal state: TI requires it sealed in end
/// equipment. Nothing to do when it already is; refused during a
/// CFGUPDATE session, which belongs to whoever opened it.
pub async fn seal<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<(), ConfigError<I::Error>> {
    Gauge { i2c, delay }.seal().await
}

/// Inspect the live RAM profile without entering configuration mode, committing
/// data, resetting the gauge, or changing learned capacity. Reading all of it
/// needs FULL_ACCESS: UNSEALED reads most of data memory, but not the
/// calibration block at 0x9184, which then answers with nothing. A gauge not
/// in FULL_ACCESS is taken there for the read and sealed after, even when the
/// read fails; a FULL_ACCESS gauge is read as it is and left so. The caller must not cancel this future:
/// cleanup must finish even if the requesting host leaves.
pub async fn inspect_configuration<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<umsh_ulcp::battery_gauge_config::Config, ConfigError<I::Error>> {
    let mut gauge = Gauge { i2c, delay };
    let operation = gauge.word(0x3a).await?;
    let security = operation & SECURITY;
    if !matches!(security, FULL_ACCESS | UNSEALED | SEALED) {
        return Err(ConfigError::InvalidSecurity);
    }
    if operation & CONFIG_UPDATE != 0 {
        return Err(ConfigError::ConfigurationBusy);
    }
    if security == FULL_ACCESS {
        return gauge.read_configuration().await;
    }
    let result = async {
        gauge.full_access().await?;
        gauge.read_configuration().await
    }
    .await;
    // Always seal after an attempted unlock, even when a key write or the
    // read failed; an UNSEALED gauge, as one comes back from losing power,
    // is sealed too. Do not let an I2C error skip this cleanup.
    let sealed = async {
        gauge.command(0x0030).await?;
        gauge.wait(SECURITY, SEALED).await
    }
    .await;
    let config = result?;
    sealed?;
    Ok(config)
}

pub(crate) const CONFIG_BLOCKS: [(u16, usize); 8] = [
    (0x9184, 8),
    (0x91de, 2),
    (0x91fb, 16),
    (0x9228, 6),
    (0x9251, 32),
    (0x9271, 32),
    (0x929a, 26),
    (0x92b4, 31),
];

/// What the gauge is set up for, read from its RAM. Learned values (full
/// capacity, the cycle count, DOD at EDV2) and calibration never decide it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setup {
    /// TI's power-on defaults, a 3000 mAh design: the gauge lost power, or
    /// was never set up. Its learned capacity is of no use, so installing
    /// the profile seeds it again.
    Defaults,
    /// LilyGo's factory setup, a 1500 mAh design over TI's other defaults,
    /// or the profile partly installed.
    Stock,
    /// The stock battery's profile.
    Profile,
    /// Set up some other way: never changed here.
    Custom,
}

impl Setup {
    /// Whether the firmware offers to set up a gauge set up this way.
    pub const fn offered(self) -> bool {
        matches!(self, Self::Defaults | Self::Stock)
    }
}

/// One parameter of the stock battery's profile: its place in [`FIELDS`],
/// the value installed, and the value TI's defaults give it.
struct Parameter {
    field: usize,
    target: u16,
    default: u16,
}

const fn field(name: &str) -> usize {
    let mut index = 0;
    while index < FIELDS.len() {
        let (a, b) = (FIELDS[index].name.as_bytes(), name.as_bytes());
        if a.len() == b.len() {
            let mut i = 0;
            while i < a.len() && a[i] == b[i] {
                i += 1;
            }
            if i == a.len() {
                return index;
            }
        }
        index += 1;
    }
    panic!("no such gauge field");
}

const DESIGN_CAPACITY: usize = field("design_capacity");
const FULL_CAPACITY: usize = field("full_capacity");
const CHARGING_VOLTAGE: usize = field("charging_voltage");
const TAPER_CURRENT: usize = field("taper_current");
/// The stock cell's design capacity, written as learned capacity only with
/// a reinitialization, which adopts it.
const FULL_CAPACITY_SEED: u16 = 1500;
const DEFAULT_DESIGN_CAPACITY: u32 = 3000;

/// How far the stock cell is charged. The gauge holds the mode in its
/// Charging Voltage and Taper Current; the charger follows the gauge. A gauge
/// that loses power returns to TI's values, which are [`Self::Full`]'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChargeMode {
    /// LilyGo's charge voltage limit, the gauge's factory settings.
    Full,
    /// A lower charge voltage and an earlier cutoff, for a longer-lived cell.
    Longer,
}

impl ChargeMode {
    const ALL: [Self; 2] = [Self::Full, Self::Longer];

    /// The BQ25896 charge voltage limit (REG06).
    pub const fn charger_voltage_mv(self) -> u16 {
        match self {
            Self::Full => 4192,
            Self::Longer => 4096,
        }
    }

    /// The gauge's Charging Voltage.
    pub const fn gauge_charging_voltage_mv(self) -> u16 {
        match self {
            Self::Full => 4200,
            Self::Longer => 4096,
        }
    }

    /// The mode whose Charging Voltage the gauge reports in ChargingVoltage()
    /// (0x30), which reads while sealed: `None` for any other value, as an
    /// overtemperature condition's zero.
    pub const fn from_charging_voltage(mv: u16) -> Option<Self> {
        if mv == Self::Full.gauge_charging_voltage_mv() {
            Some(Self::Full)
        } else if mv == Self::Longer.gauge_charging_voltage_mv() {
            Some(Self::Longer)
        } else {
            None
        }
    }

    /// The gauge's Taper Current, from which the charger's cutoff follows.
    pub const fn taper_ma(self) -> u16 {
        match self {
            Self::Full => 100,
            Self::Longer => 220,
        }
    }
}

/// The Charging Voltage `config` holds, which ChargingVoltage() (0x30)
/// reports outside overtemperature: compared with it, it tells whether the
/// gauge changed since it was read.
pub fn charging_voltage(config: &Config) -> u16 {
    config.value(CHARGING_VOLTAGE) as u16
}

/// The Design Capacity `config` holds, which DesignCapacity() (0x3C)
/// reports.
pub fn design_capacity(config: &Config) -> u16 {
    config.value(DESIGN_CAPACITY) as u16
}

/// The mode `config` holds: both mode-owned fields at one mode's values.
/// `None` when they match no mode or are mixed, as a mode switch cut short
/// leaves them.
pub fn charge_mode(config: &Config) -> Option<ChargeMode> {
    let (voltage, taper) = (config.value(CHARGING_VOLTAGE), config.value(TAPER_CURRENT));
    ChargeMode::ALL.into_iter().find(|mode| {
        voltage == u32::from(mode.gauge_charging_voltage_mv())
            && taper == u32::from(mode.taper_ma())
    })
}

/// Whether every field of the stock battery's profile holds its installed
/// value, whatever the gauge's other fields hold.
pub fn profile_in_use(config: &Config) -> bool {
    PROFILE
        .iter()
        .all(|parameter| config.value(parameter.field) == u32::from(parameter.target))
}

/// Whether the firmware may write the charge mode to this gauge, or install
/// the profile over it, without asking: it is set up as [`classify`] knows,
/// or the profile is in use.
pub fn manageable(config: &Config) -> bool {
    classify(config) != Setup::Custom || profile_in_use(config)
}

/// Whether `field` holds one of the modes' values for it, independently of
/// the other mode-owned field.
fn either_mode(config: &Config, field: usize, value: fn(ChargeMode) -> u16) -> bool {
    ChargeMode::ALL
        .into_iter()
        .any(|mode| config.value(field) == u32::from(value(mode)))
}

/// The profile in `docs/hardware/t-lora-pager-bq27220-defaults.md`, as
/// `scripts/pager_gauge_profile.py` installs it and in its order, fixed
/// EDVs enabled after their voltages. Full capacity is written only when
/// reseeding.
const PROFILE: [Parameter; 7] = [
    Parameter {
        field: field("battery_low"),
        target: 1000,
        default: 700,
    },
    Parameter {
        field: DESIGN_CAPACITY,
        target: 1500,
        default: DEFAULT_DESIGN_CAPACITY as u16,
    },
    Parameter {
        field: field("fixed_edv0"),
        target: 3120,
        default: 3031,
    },
    Parameter {
        field: field("fixed_edv1"),
        target: 3340,
        default: 3385,
    },
    Parameter {
        field: field("fixed_edv2"),
        target: 3420,
        default: 3501,
    },
    Parameter {
        field: field("edv2_hold"),
        target: 10,
        default: 1,
    },
    Parameter {
        field: field("cedv_config"),
        target: 0x1022,
        default: 0x102a,
    },
];

/// Every field the profile neither writes nor learns, and the charge mode
/// does not own, as LilyGo's factory
/// setup and TI's power-on defaults hold it (read from a Pager whose
/// profile changed nothing else). A gauge with any other value is set up
/// some other way. This covers the fields `scripts/pager_gauge_profile.py`
/// checks, and more: the script runs at someone's say-so, this offer on
/// its own. Calibration (CC gain, CC delta and the deadbands) is the
/// device's own and decides nothing.
const FACTORY: [(usize, u32); 34] = [
    (field("battery_id"), 0),
    (field("operation_config_a"), 0x484),
    (field("operation_config_b"), 0x1000),
    (field("design_voltage"), 3700),
    (field("termination_voltage_margin"), 100),
    (field("discharge_detection"), 60),
    (field("charge_detection"), 75),
    (field("quit_current"), 40),
    (field("learning_low_temp"), 119),
    (field("overload_current"), 1500),
    (field("near_full"), 200),
    (field("reserve_capacity"), 0),
    (field("charge_efficiency"), 100),
    (field("discharge_efficiency"), 100),
    (field("edv0_hold"), 1),
    (field("edv1_hold"), 1),
    (field("emf"), 3743),
    (field("c0"), 149),
    (field("r0"), 867),
    (field("t0"), 4030),
    (field("r1"), 316),
    (field("tc"), 9),
    (field("c1"), 0),
    (field("age_factor"), 0),
    (field("flag_config_a"), 0xc8c),
    (field("flag_config_b"), 0x8c),
    (field("full_set_voltage"), 4200),
    (field("full_clear_voltage"), 4100),
    (field("full_set_soc"), 100),
    (field("full_clear_soc"), 95),
    (field("smoothing_config"), 0x8),
    (field("voltage_0_dod"), 4173),
    (field("voltage_50_dod"), 3656),
    (field("voltage_100_dod"), 2713),
];

/// The RAM windows holding every written parameter, compared whole before
/// and after so that nothing beside them changes.
const WINDOWS: [u16; 3] = [0x9251, 0x929a, 0x92b4];

/// OperationStatus INITCOMP: gauging initialized (TI SLUUBD4A table 2-7).
/// Bit 7 beside it is BTPINT, a threshold flag that says nothing of this.
const INITIALIZED: u16 = 0x20;

/// How `config` is set up. Every profile parameter must hold either its
/// installed value or TI's default (or, for design capacity, LilyGo's
/// 1500 mAh), Charging Voltage and Taper Current each either mode's value,
/// and every other field but learned capacity and calibration its factory
/// value.
pub fn classify(config: &Config) -> Setup {
    if FACTORY
        .iter()
        .any(|&(field, value)| config.value(field) != value)
        || !either_mode(
            config,
            CHARGING_VOLTAGE,
            ChargeMode::gauge_charging_voltage_mv,
        )
        || !either_mode(config, TAPER_CURRENT, ChargeMode::taper_ma)
    {
        return Setup::Custom;
    }
    let mut installed = true;
    for parameter in &PROFILE {
        let value = config.value(parameter.field);
        if value == u32::from(parameter.target) {
            continue;
        }
        if value != u32::from(parameter.default) {
            return Setup::Custom;
        }
        installed = false;
    }
    if installed {
        Setup::Profile
    } else if config.value(DESIGN_CAPACITY) == DEFAULT_DESIGN_CAPACITY {
        Setup::Defaults
    } else {
        Setup::Stock
    }
}

/// `config` with the profile installed, and with `reseed` the full
/// capacity seed.
fn planned(config: &Config, reseed: bool) -> Config {
    let mut planned = *config;
    for parameter in &PROFILE {
        _ = planned.set(parameter.field, parameter.target.into());
    }
    if reseed {
        _ = planned.set(FULL_CAPACITY, FULL_CAPACITY_SEED.into());
    }
    planned
}

impl<I: I2c, D: DelayNs> Gauge<'_, I, D> {
    /// A control command, then the script's pause before its status is read.
    async fn control(&mut self, command: u16) -> Result<(), ConfigError<I::Error>> {
        self.command(command).await?;
        self.delay.delay_ms(2100).await;
        Ok(())
    }

    /// A single byte to staging RAM, separated as the script separates them.
    async fn stage(&mut self, reg: u8, value: u8) -> Result<(), ConfigError<I::Error>> {
        self.byte(reg, value).await?;
        self.delay.delay_ms(10).await;
        Ok(())
    }

    /// Enters CFGUPDATE from FULL_ACCESS. `entered` is set before the
    /// command goes out: it may take effect though its acknowledgment fails.
    async fn enter(&mut self, entered: &mut bool) -> Result<(), ConfigError<I::Error>> {
        let operation = self.word(0x3a).await?;
        if operation & CONFIG_UPDATE != 0 {
            return Err(ConfigError::ConfigurationBusy);
        }
        if operation & SECURITY != FULL_ACCESS {
            return Err(ConfigError::InvalidSecurity);
        }
        *entered = true;
        self.control(0x0090).await?;
        self.wait(CONFIG_UPDATE | SECURITY, CONFIG_UPDATE | FULL_ACCESS)
            .await
    }

    /// Leaves CFGUPDATE: with `reinitialize`, adopting the full capacity
    /// seed and starting the cycle count over; otherwise keeping both.
    async fn leave(
        &mut self,
        reinitialize: bool,
        entered: &mut bool,
    ) -> Result<(), ConfigError<I::Error>> {
        if reinitialize {
            self.control(0x0091).await?;
            self.wait(CONFIG_UPDATE | INITIALIZED, INITIALIZED).await?;
        } else {
            self.control(0x0092).await?;
            self.wait(CONFIG_UPDATE, 0).await?;
        }
        *entered = false;
        Ok(())
    }

    /// Commits `target` to the `width` bytes at `address`, which must still
    /// hold `before`, and reads it back.
    async fn commit(
        &mut self,
        address: u16,
        width: usize,
        before: u32,
        target: u32,
    ) -> Result<(), ConfigError<I::Error>> {
        let value = |data: &[u8; 32]| {
            data[..width]
                .iter()
                .fold(0u32, |value, byte| (value << 8) | u32::from(*byte))
        };
        if value(&self.configuration_block(address, width).await?) != before {
            return Err(ConfigError::Changed { address });
        }
        // Reading MACDataLen moves the window: select it again. Nothing is
        // read between staging and the checksum and length that commit it.
        let mut payload = [0; 6];
        payload[..2].copy_from_slice(&address.to_le_bytes());
        payload[2..2 + width].copy_from_slice(&target.to_be_bytes()[4 - width..]);
        let payload = &payload[..2 + width];
        for (offset, &byte) in payload.iter().enumerate() {
            self.stage(0x3e + offset as u8, byte).await?;
        }
        let sum = payload.iter().copied().fold(0u8, u8::wrapping_add);
        self.stage(0x60, !sum).await?;
        self.stage(0x61, payload.len() as u8 + 2).await?;
        if value(&self.configuration_block(address, width).await?) != target {
            return Err(ConfigError::Readback { address });
        }
        Ok(())
    }

    /// Commits each of `fields` that `planned` changes from `initial`, each
    /// in its own CFGUPDATE session left without reinitializing; then checks
    /// that `windows` hold nothing else changed; then, with `reinitialize`,
    /// reinitializes the gauge.
    async fn write(
        &mut self,
        initial: &Config,
        planned: &Config,
        fields: impl IntoIterator<Item = usize>,
        windows: &[u16],
        reinitialize: bool,
        entered: &mut bool,
    ) -> Result<(), ConfigError<I::Error>> {
        let mut saved = [[0; 32]; WINDOWS.len()];
        for (window, &address) in saved.iter_mut().zip(windows) {
            *window = self.configuration_block(address, 32).await?;
        }
        for index in fields {
            let (before, target) = (initial.value(index), planned.value(index));
            if before == target {
                continue;
            }
            let field = &FIELDS[index];
            // Each parameter in its own CFGUPDATE session, as the script;
            // a DEF_SEAL gauge sealed itself leaving the one before.
            self.full_access().await?;
            self.enter(entered).await?;
            self.commit(field.address, field.width, before, target)
                .await?;
            self.leave(false, entered).await?;
        }
        self.full_access().await?;
        for (window, &address) in saved.iter_mut().zip(windows) {
            for (index, field) in FIELDS.iter().enumerate() {
                if field.address >= address && field.address + field.width as u16 <= address + 32 {
                    let start = usize::from(field.address - address);
                    window[start..start + field.width]
                        .copy_from_slice(&planned.value(index).to_be_bytes()[4 - field.width..]);
                }
            }
            if self.configuration_block(address, 32).await? != *window {
                return Err(ConfigError::Neighbors { address });
            }
        }
        if reinitialize {
            // The seed is adopted only after every check has passed.
            self.full_access().await?;
            self.enter(entered).await?;
            self.leave(true, entered).await?;
            // A DEF_SEAL gauge sealed itself leaving: the result is read
            // in FULL_ACCESS, as everything before it.
            self.full_access().await?;
        }
        Ok(())
    }

    /// Leaves CFGUPDATE without reinitializing; committed parameters stay.
    /// Not if the chip's own timer, or an exit whose reply was lost, already
    /// has. A bus error here is tried again rather than leaving it gauging
    /// nothing until its own timeout.
    async fn abandon(&mut self) -> Result<(), ConfigError<I::Error>> {
        let mut left = Err(ConfigError::Timeout {
            mask: CONFIG_UPDATE,
            expected: 0,
            status: CONFIG_UPDATE,
            seen: [0; 6],
        });
        for _ in 0..3 {
            left = async {
                if self.word(0x3a).await? & CONFIG_UPDATE != 0 {
                    self.control(0x0092).await?;
                }
                self.wait(CONFIG_UPDATE, 0).await
            }
            .await;
            if left.is_ok() {
                break;
            }
        }
        left
    }
}

/// [`Gauge::write`], out of CFGUPDATE even on failure, then the whole
/// configuration read back and compared with `planned`. Inspection reads a
/// gauge that sealed itself leaving its last session, and leaves it sealed.
async fn write<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    initial: &Config,
    planned: &Config,
    fields: impl IntoIterator<Item = usize>,
    windows: &[u16],
    reinitialize: bool,
) -> Result<Config, ConfigError<I::Error>> {
    let mut gauge = Gauge { i2c, delay };
    let mut entered = false;
    let result = gauge
        .write(
            initial,
            planned,
            fields,
            windows,
            reinitialize,
            &mut entered,
        )
        .await;
    if entered {
        let left = gauge.abandon().await;
        // The write's own error first: it says why.
        result.and(left)?;
    } else {
        result?;
    }
    let after = inspect_configuration(i2c, delay).await?;
    if after != *planned {
        return Err(ConfigError::Unverified);
    }
    Ok(after)
}

/// Ends a write path with the gauge sealed, whatever `result`: on failure
/// best effort, the path's own error reported. On success, the gauge must
/// then be initialized, sealed, and outside CFGUPDATE.
async fn sealed<I: I2c, T>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    result: Result<T, ConfigError<I::Error>>,
) -> Result<T, ConfigError<I::Error>> {
    let mut gauge = Gauge { i2c, delay };
    let sealed = gauge.seal().await;
    let value = result?;
    sealed?;
    gauge
        .wait(CONFIG_UPDATE | INITIALIZED | SECURITY, INITIALIZED | SEALED)
        .await?;
    Ok(value)
}

/// Installs the stock battery's profile, as `scripts/pager_gauge_profile.py`
/// does. Each parameter is committed in its own CFGUPDATE session, left
/// without reinitializing, so learned capacity and the cycle count are
/// kept: unless reseeding, when the full capacity seed is written and the
/// gauge reinitialized to adopt it, which starts the cycle count over.
/// Never touches calibration, DOD at EDV2, the charge mode, or any other
/// field.
///
/// By what [`classify`] finds: TI's defaults are always reseeded; LilyGo's
/// factory setup is reseeded only with `reseed`; a gauge with the profile
/// installed is only reseeded, and with neither is returned as it is; a
/// custom gauge is refused unless `over_custom`, and then has the profile's
/// fields written over whatever they hold, everything else left alone. Its
/// learned capacity is kept only when its design capacity was already the
/// profile's: otherwise it was learned for some other design, and is
/// reseeded as TI's defaults are.
///
/// Leaves the gauge sealed and outside CFGUPDATE, even on failure and when
/// there is nothing to write. The caller must suspend other gauge traffic
/// and must not cancel this.
pub async fn install_profile<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    reseed: bool,
    over_custom: bool,
) -> Result<Config, ConfigError<I::Error>> {
    let result = install_profile_unsealed(i2c, delay, reseed, over_custom).await;
    sealed(i2c, delay, result).await
}

async fn install_profile_unsealed<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    reseed: bool,
    over_custom: bool,
) -> Result<Config, ConfigError<I::Error>> {
    enable_full_access(i2c, delay).await?;
    let initial = inspect_configuration(i2c, delay).await?;
    let reseed = match classify(&initial) {
        Setup::Defaults => true,
        Setup::Stock => reseed,
        Setup::Profile if reseed => true,
        Setup::Profile => return Ok(initial),
        Setup::Custom if over_custom => {
            reseed || initial.value(DESIGN_CAPACITY) != u32::from(FULL_CAPACITY_SEED)
        }
        Setup::Custom => return Err(ConfigError::NotOffered(Setup::Custom)),
    };
    let planned = planned(&initial, reseed);
    // The script's order, but for design capacity, which goes last: until
    // it is written, a gauge at TI's defaults still classifies as such, so a
    // setup cut short there is reseeded when it is tried again.
    let fields = PROFILE[..1]
        .iter()
        .map(|parameter| parameter.field)
        .chain(reseed.then_some(FULL_CAPACITY))
        .chain(PROFILE[2..].iter().map(|parameter| parameter.field))
        .chain([DESIGN_CAPACITY]);
    let after = write(i2c, delay, &initial, &planned, fields, &WINDOWS, reseed).await?;
    if !profile_in_use(&after) {
        return Err(ConfigError::Unverified);
    }
    let mut gauge = Gauge { i2c, delay };
    // As the script: the live design capacity, and a seed adopted.
    if gauge.word(0x3c).await? != 1500 || reseed && gauge.word(0x12).await? != FULL_CAPACITY_SEED {
        return Err(ConfigError::Unverified);
    }
    Ok(after)
}

/// Seeds learned capacity again with the design capacity and reinitializes
/// the gauge to adopt it, which starts the cycle count over. Decided on the
/// live configuration: refuses a gauge without the profile in use, and
/// writes nothing but the seed. Verified as [`install_profile`] is.
///
/// Leaves the gauge sealed and outside CFGUPDATE, even on failure. The
/// caller must suspend other gauge traffic and must not cancel this.
pub async fn reset_capacity<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<Config, ConfigError<I::Error>> {
    let result = reset_capacity_unsealed(i2c, delay).await;
    sealed(i2c, delay, result).await
}

async fn reset_capacity_unsealed<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<Config, ConfigError<I::Error>> {
    enable_full_access(i2c, delay).await?;
    let initial = inspect_configuration(i2c, delay).await?;
    if !profile_in_use(&initial) {
        return Err(ConfigError::NotOffered(classify(&initial)));
    }
    let mut planned = initial;
    _ = planned.set(FULL_CAPACITY, FULL_CAPACITY_SEED.into());
    let after = write(
        i2c,
        delay,
        &initial,
        &planned,
        [FULL_CAPACITY],
        &WINDOWS,
        true,
    )
    .await?;
    let mut gauge = Gauge { i2c, delay };
    // As install_profile: a seed adopted.
    if gauge.word(0x12).await? != FULL_CAPACITY_SEED {
        return Err(ConfigError::Unverified);
    }
    Ok(after)
}

/// The RAM window holding both mode-owned fields.
const MODE_WINDOW: u16 = 0x91fb;

/// Writes `mode` to the gauge's Charging Voltage, then its Taper Current,
/// skipping either already there: each in its own CFGUPDATE session left
/// without reinitializing, so learned capacity and the cycle count are
/// kept. Refuses a gauge that is not [`manageable`]. Verified as
/// [`install_profile`] is: by readback, the RAM around both, and the whole
/// configuration afterward.
///
/// Leaves the gauge sealed and outside CFGUPDATE, even on failure and when
/// the mode is already held. The caller must suspend other gauge traffic
/// and must not cancel this.
pub async fn install_charge_mode<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    mode: ChargeMode,
) -> Result<Config, ConfigError<I::Error>> {
    let result = install_charge_mode_unsealed(i2c, delay, mode).await;
    sealed(i2c, delay, result).await
}

async fn install_charge_mode_unsealed<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    mode: ChargeMode,
) -> Result<Config, ConfigError<I::Error>> {
    enable_full_access(i2c, delay).await?;
    let initial = inspect_configuration(i2c, delay).await?;
    if !manageable(&initial) {
        return Err(ConfigError::NotOffered(classify(&initial)));
    }
    let mut planned = initial;
    _ = planned.set(CHARGING_VOLTAGE, mode.gauge_charging_voltage_mv().into());
    _ = planned.set(TAPER_CURRENT, mode.taper_ma().into());
    write(
        i2c,
        delay,
        &initial,
        &planned,
        [CHARGING_VOLTAGE, TAPER_CURRENT],
        &[MODE_WINDOW],
        false,
    )
    .await
}
