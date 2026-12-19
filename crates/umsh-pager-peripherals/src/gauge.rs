//! BQ27220 access control, read-only RAM inspection, and installing the stock
//! battery's profile (TI SLUUBD4A, chapters 5–6). Startup never rewrites
//! battery parameters: only [`install_profile`] does, when the user asks.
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
    Timeout,
    InvalidSecurity,
    ConfigurationBusy,
    InvalidField,
    InvalidBlock {
        address: u16,
        echoed: u16,
        length: u8,
        checksum: u8,
        calculated: u8,
    },
    /// The gauge is not in a state [`install_profile`] may change.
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

    async fn inspection_unseal(&mut self) -> Result<(), ConfigError<I::Error>> {
        match self.inspection_key(0x0414, 0x3672, UNSEALED).await {
            Err(ConfigError::Timeout) => self.inspection_key(0x8000, 0x8000, UNSEALED).await,
            result => result,
        }
    }

    async fn configuration_block(
        &mut self,
        address: u16,
        required: usize,
    ) -> Result<[u8; 32], ConfigError<I::Error>> {
        let [lo, hi] = address.to_le_bytes();
        self.byte(0x3e, lo).await?;
        self.delay.delay_ms(10).await;
        self.byte(0x3f, hi).await?;
        self.delay.delay_ms(10).await;
        // Read the echoed address, data, checksum and length together. Never
        // write MACData, checksum or length: those would commit parameters.
        let mut block = [0; 36];
        self.read(0x3e, &mut block).await?;
        let length = usize::from(block[35]);
        let calculated = !block[..length.saturating_sub(2).min(34)]
            .iter()
            .copied()
            .fold(0u8, u8::wrapping_add);
        if !(4..=36).contains(&length)
            || length - 4 < required
            || block[..2] != [lo, hi]
            || block[..length - 2]
                .iter()
                .copied()
                .fold(0u8, u8::wrapping_add)
                != !block[34]
        {
            return Err(ConfigError::InvalidBlock {
                address,
                echoed: u16::from_le_bytes([block[0], block[1]]),
                length: block[35],
                checksum: block[34],
                calculated,
            });
        }
        let mut data = [0; 32];
        data.copy_from_slice(&block[2..34]);
        Ok(data)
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
        self.byte(1, hi).await?;
        self.delay.delay_ms(10).await;
        Ok(())
    }

    async fn wait(&mut self, mask: u16, expected: u16) -> Result<(), ConfigError<I::Error>> {
        for _ in 0..6 {
            self.delay.delay_ms(500).await;
            if self.word(0x3a).await? & mask == expected {
                return Ok(());
            }
        }
        Err(ConfigError::Timeout)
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

/// Leave the gauge in FULL_ACCESS for host provisioning. This changes only
/// access permissions: it does not enter CFGUPDATE, reset gauging, or write RAM.
/// The caller must suspend other gauge traffic throughout the key quiet periods
/// and must not cancel this procedure. An existing host CFGUPDATE is untouched.
pub async fn enable_full_access<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
) -> Result<(), ConfigError<I::Error>> {
    let mut gauge = Gauge { i2c, delay };
    let operation = gauge.word(0x3a).await?;
    if operation & CONFIG_UPDATE != 0 {
        return Err(ConfigError::ConfigurationBusy);
    }
    match operation & SECURITY {
        FULL_ACCESS => return Ok(()),
        SEALED => gauge.inspection_unseal().await?,
        UNSEALED => {}
        _ => return Err(ConfigError::InvalidSecurity),
    }
    gauge.inspection_key(0xffff, 0xffff, FULL_ACCESS).await
}

/// Inspect the live RAM profile without entering configuration mode, committing
/// data, resetting the gauge, or changing learned capacity. The caller must not
/// cancel this future: cleanup must finish even if the requesting host leaves.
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
    let result = async {
        if security == SEALED {
            gauge.inspection_unseal().await?;
        }
        // On BQ27220, UNSEALED alone does not grant RAM access: address
        // selection is ignored and MACData still contains the prior command's
        // reply. FULL_ACCESS permits reads without entering CFGUPDATE.
        if security != FULL_ACCESS {
            gauge.inspection_key(0xffff, 0xffff, FULL_ACCESS).await?;
        }
        let mut config = Config::default();
        for (address, len) in CONFIG_BLOCKS {
            let data = gauge.configuration_block(address, len).await?;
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
    .await;
    // Always attempt sealing after an attempted unseal, even when the access
    // read or a key write failed. Do not let an I2C error skip this cleanup.
    if security != FULL_ACCESS {
        gauge.command(0x0030).await?;
        if gauge.word(0x3a).await? & SECURITY != SEALED {
            gauge.wait(SECURITY, SEALED).await?;
        }
        if security == UNSEALED {
            gauge.inspection_unseal().await?;
        }
    }
    result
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
    /// Whether [`install_profile`] may change a gauge set up this way.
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
/// The measured usable capacity of the stock cell, written only with a
/// reinitialization, which adopts it as learned capacity.
const FULL_CAPACITY_SEED: u16 = 1610;
const DEFAULT_DESIGN_CAPACITY: u32 = 3000;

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

/// Every field the profile neither writes nor learns, as LilyGo's factory
/// setup and TI's power-on defaults hold it (read from a Pager whose
/// profile changed nothing else). A gauge with any other value is set up
/// some other way. This covers the fields `scripts/pager_gauge_profile.py`
/// checks, and more: the script runs at someone's say-so, this offer on
/// its own. Calibration (CC gain, CC delta and the deadbands) is the
/// device's own and decides nothing.
const FACTORY: [(usize, u32); 36] = [
    (field("battery_id"), 0),
    (field("operation_config_a"), 0x484),
    (field("operation_config_b"), 0x1000),
    (field("design_voltage"), 3700),
    (field("termination_voltage_margin"), 100),
    (field("charging_voltage"), 4200),
    (field("taper_current"), 100),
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
/// 1500 mAh), and every other field but learned capacity and calibration
/// its factory value.
pub fn classify(config: &Config) -> Setup {
    if FACTORY
        .iter()
        .any(|&(field, value)| config.value(field) != value)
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

    async fn install(
        &mut self,
        initial: &Config,
        reseed: bool,
        entered: &mut bool,
    ) -> Result<(), ConfigError<I::Error>> {
        let mut windows = [[0; 32]; WINDOWS.len()];
        for (window, &address) in windows.iter_mut().zip(&WINDOWS) {
            *window = self.configuration_block(address, 32).await?;
        }
        let planned = planned(initial, reseed);
        // The script's order, but for design capacity, which goes last: until
        // it is written, a gauge at TI's defaults still classifies as such,
        // so a setup cut short there is reseeded when it is tried again.
        let fields = PROFILE[..1]
            .iter()
            .map(|parameter| parameter.field)
            .chain(reseed.then_some(FULL_CAPACITY))
            .chain(PROFILE[2..].iter().map(|parameter| parameter.field))
            .chain([DESIGN_CAPACITY]);
        for index in fields {
            let (before, target) = (initial.value(index), planned.value(index));
            if before == target {
                continue;
            }
            let field = &FIELDS[index];
            // Each parameter in its own CFGUPDATE session, as the script.
            self.enter(entered).await?;
            self.commit(field.address, field.width, before, target)
                .await?;
            self.leave(false, entered).await?;
        }
        for (window, &address) in windows.iter_mut().zip(&WINDOWS) {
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
        if reseed {
            // The seed is adopted only after every check has passed.
            self.enter(entered).await?;
            self.leave(true, entered).await?;
        }
        Ok(())
    }
}

/// Installs the stock battery's profile, as `scripts/pager_gauge_profile.py`
/// does, on a gauge [`classify`] finds [`Setup::offered`]. Each parameter
/// is committed in its own CFGUPDATE session, left without reinitializing,
/// so learned capacity and the cycle count are kept: unless `reseed`, or
/// the gauge is at TI's defaults, when the full capacity seed is written
/// and the gauge reinitialized to adopt it, which starts the cycle count
/// over. Never touches calibration, DOD at EDV2, or any other field.
///
/// Leaves the gauge in FULL_ACCESS and outside CFGUPDATE, even on failure.
/// The caller must suspend other gauge traffic and must not cancel this.
pub async fn install_profile<I: I2c>(
    i2c: &mut I,
    delay: &mut impl DelayNs,
    reseed: bool,
) -> Result<Config, ConfigError<I::Error>> {
    enable_full_access(i2c, delay).await?;
    let initial = inspect_configuration(i2c, delay).await?;
    let setup = classify(&initial);
    if !setup.offered() {
        return Err(ConfigError::NotOffered(setup));
    }
    let reseed = reseed || setup == Setup::Defaults;
    let mut gauge = Gauge { i2c, delay };
    let mut entered = false;
    let result = gauge.install(&initial, reseed, &mut entered).await;
    if entered {
        // Leave without reinitializing; committed parameters stay. Not if the
        // chip's own timer, or an exit whose reply was lost, already has.
        // A bus error here is tried again rather than leaving it gauging
        // nothing until its own timeout.
        let mut left = Err(ConfigError::Timeout);
        for _ in 0..3 {
            left = async {
                if gauge.word(0x3a).await? & CONFIG_UPDATE != 0 {
                    gauge.control(0x0092).await?;
                }
                gauge.wait(CONFIG_UPDATE, 0).await
            }
            .await;
            if left.is_ok() {
                break;
            }
        }
        // The install's own error first: it says why.
        result.and(left)?;
    } else {
        result?;
    }
    let after = inspect_configuration(i2c, delay).await?;
    if after != planned(&initial, reseed) {
        return Err(ConfigError::Unverified);
    }
    let mut gauge = Gauge { i2c, delay };
    gauge
        .wait(
            CONFIG_UPDATE | INITIALIZED | SECURITY,
            INITIALIZED | FULL_ACCESS,
        )
        .await?;
    // As the script: the live design capacity, and a seed adopted.
    if gauge.word(0x3c).await? != 1500 || reseed && gauge.word(0x12).await? != FULL_CAPACITY_SEED {
        return Err(ConfigError::Unverified);
    }
    Ok(after)
}
