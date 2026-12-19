//! XL9555 power domains and BQ25896/BQ27220 telemetry.
use embedded_hal_async::{delay::DelayNs, i2c::I2c};

const EXPANDER: u8 = 0x20;
const CHARGER: u8 = 0x6b;
const GAUGE: u8 = 0x55;
const BATFET_DIS: u8 = 1 << 5;
const BATFET_DLY: u8 = 1 << 3;
pub const HAPTIC_ENABLE: u16 = 1;
pub const AMPLIFIER_ENABLE: u16 = 1 << 1;
pub const KEYBOARD_RESET: u16 = 1 << 2;
pub const RADIO_ENABLE: u16 = 1 << 3;
pub const GPS_ENABLE: u16 = 1 << 4;
pub const GPS_RESET: u16 = 1 << 7;
pub const KEYBOARD_ENABLE: u16 = 1 << 8;
/// The SD slot's supply, on whenever the board is. The card shares the
/// panel's and the radio's SPI bus: unpowered, a card is fed through its
/// deselected chip select (about 18 mA), and with that held low instead
/// it drags the bus down. Powered and deselected, it idles.
pub const SD_ENABLE: u16 = 1 << 12;
// Bit 10 is SD detect; bit 11 remains an input, following LilyGo's board setup.
const OUTPUTS: u16 = 0x13bf;

pub struct Expander<I> {
    i2c: I,
    outputs: u16,
    shutting_down: bool,
}
impl<I: I2c> Expander<I> {
    pub fn new(i2c: I) -> Self {
        Self {
            i2c,
            outputs: 0,
            shutting_down: false,
        }
    }
    pub async fn init(&mut self, delay: &mut impl DelayNs) -> Result<(), I::Error> {
        // Latch low before changing direction: no transient enables at boot.
        self.i2c.write(EXPANDER, &[2, 0, 0]).await?;
        self.i2c.write(EXPANDER, &[4, 0, 0]).await?;
        let config = (!OUTPUTS).to_le_bytes();
        self.i2c.write(EXPANDER, &[6, config[0], config[1]]).await?;
        self.outputs = 0;
        self.set(KEYBOARD_ENABLE | RADIO_ENABLE | SD_ENABLE, true)
            .await?;
        delay.delay_ms(10).await;
        self.set(KEYBOARD_RESET, true).await?;
        delay.delay_ms(10).await;
        Ok(())
    }
    pub async fn set(&mut self, mask: u16, enabled: bool) -> Result<(), I::Error> {
        if self.shutting_down && enabled {
            return Ok(());
        }
        let next = if enabled {
            self.outputs | (mask & OUTPUTS)
        } else {
            self.outputs & !mask
        };
        let bytes = next.to_le_bytes();
        self.i2c.write(EXPANDER, &[2, bytes[0], bytes[1]]).await?;
        self.outputs = next;
        Ok(())
    }
    pub async fn shutdown(&mut self) -> Result<(), I::Error> {
        self.shutting_down = true;
        self.set(OUTPUTS, false).await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charge {
    Discharging,
    Charging,
    Charged,
    NotCharging,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub voltage_mv: Option<u16>,
    pub percent: Option<u8>,
    pub charge: Option<Charge>,
    pub vbus: bool,
}

/// Unmodified BQ27220 standard-command readings; no configuration writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GaugeDiagnostics {
    /// Positive while charging, negative while discharging.
    pub current_ma: i16,
    pub remaining_mah: u16,
    pub full_mah: u16,
    pub design_mah: u16,
    /// 65535 requests the charger's maximum voltage, not 65.535 V.
    pub charging_mv: u16,
    pub status: u16,
    pub operation: u16,
}
/// What a battery page shows of one diagnostic acquisition, numbers only.
/// Each field is `None` when it was not read, failed, or the gauge marks
/// it unavailable, so one missing register never hides the others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GaugeReadout {
    /// Instantaneous; positive while charging, negative while discharging.
    pub current_ma: Option<i16>,
    pub remaining_mah: Option<u16>,
    /// Full-charge capacity as the gauge has learned it.
    pub full_mah: Option<u16>,
    pub design_mah: Option<u16>,
    /// `u16::MAX` requests the charger's maximum voltage.
    pub charging_mv: Option<u16>,
    pub status: Option<u16>,
    pub operation: Option<u16>,
    pub usb: Option<bool>,
    pub health_percent: Option<u8>,
    pub cycles: Option<u16>,
    pub minutes_to_empty: Option<u16>,
    pub minutes_to_full: Option<u16>,
    /// Tenths of a kelvin, only where `Temperature()` has a source of its
    /// own: the gauge die is not the cell.
    pub temperature_dk: Option<u16>,
}

impl GaugeReadout {
    /// Decode `sample`. `separate_temperature` is whether `Temperature()`
    /// reads something other than the gauge die ([`crate::gauge::has_separate_temperature`]).
    pub fn from_sample(
        sample: &umsh_ulcp::battery_diagnostics::Sample,
        separate_temperature: bool,
    ) -> Self {
        use umsh_ulcp::{
            battery_diagnostics::{Value, VoltageRequest},
            battery_gauge_telemetry::FIELDS,
            ids::prop,
        };
        let value = |key| sample.get(key).ok().flatten();
        let unsigned = |key| match value(key)? {
            Value::Unsigned(v) => u16::try_from(v).ok(),
            _ => None,
        };
        // Telemetry registers, with the gauge's "unavailable" sentinel removed.
        let telemetry = |register| {
            let telemetry = sample.gauge_telemetry.as_ref().ok()?;
            let index = FIELDS.iter().position(|f| f.register == register)?;
            Some(telemetry.raw[index]).filter(|&raw| raw != u16::MAX)
        };
        Self {
            current_ma: match value(prop::BATTERY_CURRENT) {
                Some(Value::Current(v)) => i16::try_from(v).ok(),
                _ => None,
            },
            remaining_mah: unsigned(prop::BATTERY_REMAINING_CAPACITY),
            full_mah: unsigned(prop::BATTERY_FULL_CAPACITY),
            design_mah: unsigned(prop::BATTERY_DESIGN_CAPACITY),
            charging_mv: match value(prop::BATTERY_CHARGE_VOLTAGE_REQUEST) {
                Some(Value::Voltage(VoltageRequest::Maximum)) => Some(u16::MAX),
                Some(Value::Voltage(VoltageRequest::Millivolts(v))) => u16::try_from(v).ok(),
                _ => None,
            },
            status: unsigned(prop::BATTERY_GAUGE_STATUS),
            operation: unsigned(prop::BATTERY_GAUGE_OPERATION_STATUS),
            usb: match value(prop::BATTERY_EXT_POWER_PRESENT) {
                Some(Value::Bool(v)) => Some(v),
                _ => None,
            },
            health_percent: telemetry(0x2e)
                .filter(|&percent| percent <= 100)
                .map(|percent| percent as u8),
            cycles: telemetry(0x2a),
            minutes_to_empty: telemetry(0x16),
            minutes_to_full: telemetry(0x18),
            temperature_dk: telemetry(0x06).filter(|_| separate_temperature),
        }
    }
}

pub struct Battery<I> {
    i2c: I,
}

/// Fast-charge current for the Pager's 1500 mAh cell: LilyGo's own setting,
/// about 0.47 C. The BQ25896 stores no settings across a reset, and its
/// default is 2048 mA, so the firmware sets this at every boot.
pub const CHARGE_CURRENT_MA: u16 = 704;
const ICHG: u8 = 0x7f;
/// Charge voltage limit: LilyGo's setting, read from these boards. The
/// BQ25896 resets to 4208 mV.
pub const CHARGE_VOLTAGE_MV: u16 = 4192;
const VREG: u8 = 0xfc;
const WATCHDOG: u8 = 0x30;

/// REG04 holding [`CHARGE_CURRENT_MA`], keeping its EN_PUMPX bit.
pub(crate) fn charge_current_register(old: u8) -> u8 {
    (old & !ICHG) | (CHARGE_CURRENT_MA / 64) as u8
}

/// REG06 holding [`CHARGE_VOLTAGE_MV`], keeping BATLOWV and VRECHG.
pub(crate) fn charge_voltage_register(old: u8) -> u8 {
    (old & !VREG) | (((CHARGE_VOLTAGE_MV - 3840) / 16) as u8) << 2
}

#[derive(Debug, PartialEq, Eq)]
pub struct TerminationLimit {
    pub before_ma: u16,
    pub after_ma: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChargerError<E> {
    Bus(E),
    TaperTooLow(u16),
    Verify {
        register: u8,
        expected: u8,
        actual: u8,
    },
}

// At least 25% nominal current margin, rounded down to the charger's 64 mA
// steps. This provides headroom, not a guarantee of gauge taper-window timing.
pub(crate) fn termination_limit_code(taper_ma: u16) -> Option<u8> {
    let steps = ((u32::from(taper_ma) * 3 / 4) / 64).min(16);
    steps.checked_sub(1).map(|value| value as u8)
}

impl<I: I2c> Battery<I> {
    pub fn new(i2c: I) -> Self {
        Self { i2c }
    }
    /// Restore the battery power path and enable telemetry without changing
    /// charge policy or touching the gauge's configuration/security state.
    pub async fn start_telemetry(&mut self) -> Result<(), I::Error> {
        // A USB-powered restart can retain shipping mode's battery disconnect.
        crate::update(&mut self.i2c, CHARGER, 9, BATFET_DIS, 0).await?;
        crate::update(&mut self.i2c, CHARGER, 2, 0xc0, 0xc0).await
    }

    /// Write a charger register unless it already holds `expected`, then read
    /// it back.
    async fn settle(
        &mut self,
        register: u8,
        old: u8,
        expected: u8,
    ) -> Result<(), ChargerError<I::Error>> {
        if old != expected {
            self.i2c
                .write(CHARGER, &[register, expected])
                .await
                .map_err(ChargerError::Bus)?;
        }
        let actual = crate::read(&mut self.i2c, CHARGER, register)
            .await
            .map_err(ChargerError::Bus)?;
        if actual != expected {
            return Err(ChargerError::Verify {
                register,
                expected,
                actual,
            });
        }
        Ok(())
    }

    /// Hold the charger to the board's fast-charge current and voltage
    /// limit. Every charger setting is volatile: a power-on reset, REG_RST,
    /// or watchdog expiry restores the 2048 mA and 4208 mV defaults (BQ25896
    /// datasheet section 9.4.5). The firmware does not service the watchdog,
    /// so disable it before setting what its expiry would undo. Returns
    /// whether any register had lost its setting.
    pub async fn hold_charge_limits(&mut self) -> Result<bool, ChargerError<I::Error>> {
        let watchdog = crate::read(&mut self.i2c, CHARGER, 7)
            .await
            .map_err(ChargerError::Bus)?;
        self.settle(7, watchdog, watchdog & !WATCHDOG).await?;
        let current = crate::read(&mut self.i2c, CHARGER, 4)
            .await
            .map_err(ChargerError::Bus)?;
        let expected = charge_current_register(current);
        self.settle(4, current, expected).await?;
        let voltage = crate::read(&mut self.i2c, CHARGER, 6)
            .await
            .map_err(ChargerError::Bus)?;
        let held = charge_voltage_register(voltage);
        self.settle(6, voltage, held).await?;
        Ok(watchdog & WATCHDOG != 0 || current != expected || voltage != held)
    }

    /// Only lower an excessive cutoff; preserve a more conservative setting.
    /// Do not change charge enable, voltage, fast/precharge current, or the
    /// gauge. Relies on [`Self::hold_charge_limits`] having disabled the
    /// watchdog, whose expiry would restore the 256 mA default cutoff.
    pub async fn limit_termination(
        &mut self,
        taper_ma: u16,
    ) -> Result<TerminationLimit, ChargerError<I::Error>> {
        let limit = termination_limit_code(taper_ma).ok_or(ChargerError::TaperTooLow(taper_ma))?;
        let before = crate::read(&mut self.i2c, CHARGER, 5)
            .await
            .map_err(ChargerError::Bus)?;
        let after = (before & 0xf0) | (before & 15).min(limit);
        self.settle(5, before, after).await?;
        Ok(TerminationLimit {
            before_ma: 64 * (u16::from(before & 15) + 1),
            after_ma: 64 * (u16::from(after & 15) + 1),
        })
    }

    async fn word(&mut self, reg: u8) -> Result<u16, I::Error> {
        let mut bytes = [0; 2];
        self.i2c.write_read(GAUGE, &[reg], &mut bytes).await?;
        Ok(u16::from_le_bytes(bytes))
    }
    pub async fn read(&mut self) -> Result<Reading, I::Error> {
        let operation = self.word(0x3a).await;
        if operation
            .as_ref()
            .is_ok_and(|op| op & crate::gauge::CONFIG_UPDATE != 0)
        {
            return Ok(decode_reading(0, false, None));
        }
        let status = crate::read(&mut self.i2c, CHARGER, 0x0b).await?;
        let vbus = crate::read(&mut self.i2c, CHARGER, 0x11).await? & 0x80 != 0;
        // A missing gauge must not suppress USB attach/detach detection.
        let gauge = match (
            self.word(8).await,
            self.word(0x0a).await,
            self.word(0x2c).await,
            operation,
        ) {
            (Ok(mv), Ok(flags), Ok(soc), Ok(operation)) => Some((mv, flags, soc, operation)),
            _ => None,
        };
        Ok(decode_reading(status, vbus, gauge))
    }
    pub async fn diagnostics(&mut self) -> Result<GaugeDiagnostics, I::Error> {
        Ok(GaugeDiagnostics {
            current_ma: self.word(0x0c).await? as i16,
            remaining_mah: self.word(0x10).await?,
            full_mah: self.word(0x12).await?,
            design_mah: self.word(0x3c).await?,
            charging_mv: self.word(0x30).await?,
            status: self.word(0x0a).await?,
            operation: self.word(0x3a).await?,
        })
    }

    async fn sample_word(&mut self, delay: &mut impl DelayNs, reg: u8) -> Result<u16, I::Error> {
        // BQ27220 requires >=66 us bus-free between packets at 400 kHz.
        delay.delay_us(100).await;
        let result = self.word(reg).await;
        delay.delay_us(100).await;
        result
    }

    /// Fresh reads of the configured gauge temperature (0x06) and the gauge's
    /// internal die temperature (0x28), already in tenths of a kelvin. The
    /// configured source may be internal, external, or host-provided; it is
    /// not necessarily the battery cell. Keep individual failures independent.
    /// The owner serializes these with all other acquisitions and rate limits
    /// complete polls. CFGUPDATE permits no reads after OperationStatus.
    /// Skip Temperature() when it aliases the internal sensor (or its source
    /// has not been identified). The returned positions remain fixed.
    pub async fn sample_temperatures(
        &mut self,
        delay: &mut impl DelayNs,
        separate: bool,
    ) -> [Option<u16>; 2] {
        match self.sample_word(delay, 0x3a).await {
            Ok(operation) if operation & crate::gauge::CONFIG_UPDATE == 0 => {}
            _ => return [None; 2],
        }
        let configured = if separate {
            self.sample_word(delay, 0x06).await.ok()
        } else {
            None
        };
        let internal = self.sample_word(delay, 0x28).await.ok();
        [configured, internal].map(|value| value.filter(|raw| *raw != u16::MAX))
    }

    /// Read requested scalar registers once, retaining independent failures.
    /// Always check OperationStatus first. A host CFGUPDATE owns the gauge:
    /// return BUSY without any further reads or writes, including charger reads.
    /// The owner separately services explicit configuration inspection requests.
    pub async fn sample(
        &mut self,
        fields: umsh_ulcp::battery_diagnostics::Fields,
        delay: &mut impl DelayNs,
    ) -> Result<umsh_ulcp::battery_diagnostics::Sample, umsh_ulcp::Status> {
        use umsh_ulcp::{
            Status,
            battery::{BatteryChargeState, BatteryStatus},
            battery_diagnostics::{Sample, Value, VoltageRequest},
            ids::prop,
        };
        let operation = self
            .sample_word(delay, 0x3a)
            .await
            .map_err(|_| Status::FAILURE)?;
        if operation & crate::gauge::CONFIG_UPDATE != 0 {
            return Err(Status::BUSY);
        }
        let mut sample = Sample::default();
        let snapshot = fields.contains(prop::BATTERY);
        let needed = |key| fields.contains(key);
        let capacities =
            needed(prop::BATTERY_REMAINING_CAPACITY) || needed(prop::BATTERY_FULL_CAPACITY);
        let voltage_request = needed(prop::BATTERY_CHARGE_VOLTAGE_REQUEST);
        let status_needed = snapshot
            || capacities
            || voltage_request
            || needed(prop::BATTERY_CURRENT)
            || needed(prop::BATTERY_PRESENT)
            || needed(prop::BATTERY_GAUGE_FULL)
            || needed(prop::BATTERY_GAUGE_STATUS);
        let charger = if snapshot {
            crate::read(&mut self.i2c, CHARGER, 0x0b).await.ok()
        } else {
            None
        };
        let vbus = if snapshot || needed(prop::BATTERY_EXT_POWER_PRESENT) {
            crate::read(&mut self.i2c, CHARGER, 0x11)
                .await
                .ok()
                .map(|v| v & 0x80 != 0)
        } else {
            None
        };
        let status = if status_needed {
            self.sample_word(delay, 0x0a).await.ok()
        } else {
            None
        };
        let operation = Some(operation);
        if snapshot {
            let mv = self.sample_word(delay, 8).await.ok();
            let soc = self.sample_word(delay, 0x2c).await.ok();
            sample.snapshot = charger
                .zip(vbus)
                .map(|(charger, vbus)| {
                    let gauge = mv
                        .zip(status)
                        .zip(soc)
                        .zip(operation)
                        .map(|(((mv, s), soc), op)| (mv, s, soc, op));
                    let r = decode_reading(charger, vbus, gauge);
                    BatteryStatus {
                        voltage_mv: r.voltage_mv,
                        level_percent: r.percent,
                        charge_state: r.charge.map(|c| match c {
                            Charge::Charging => BatteryChargeState::Charging,
                            Charge::Discharging => BatteryChargeState::Discharging,
                            Charge::Charged => BatteryChargeState::Charged,
                            Charge::NotCharging => BatteryChargeState::NotCharging,
                        }),
                    }
                })
                .ok_or(());
        }
        let mut set = |key, value: Option<Value>| {
            if needed(key) {
                sample.set(key, value.map(Some).ok_or(Status::FAILURE));
            }
        };
        set(prop::BATTERY_EXT_POWER_PRESENT, vbus.map(Value::Bool));
        set(
            prop::BATTERY_PRESENT,
            status.map(|s| Value::Bool(s & 8 != 0)),
        );
        set(
            prop::BATTERY_GAUGE_FULL,
            status.map(|s| Value::Bool(s & 0x200 != 0)),
        );
        set(
            prop::BATTERY_GAUGE_STATUS,
            status.map(|s| Value::Unsigned(s.into())),
        );
        set(
            prop::BATTERY_GAUGE_INITIALIZED,
            operation.map(|s| Value::Bool(s & 0x20 != 0)),
        );
        set(
            prop::BATTERY_GAUGE_SMOOTHING,
            operation.map(|s| Value::Bool(s & 0x40 != 0)),
        );
        set(
            prop::BATTERY_GAUGE_OPERATION_STATUS,
            operation.map(|s| Value::Unsigned(s.into())),
        );
        set(prop::BATTERY_GAUGE_FORMAT, Some(Value::Format(1)));
        for (key, reg) in [
            (prop::BATTERY_CURRENT, 0x0c),
            (prop::BATTERY_REMAINING_CAPACITY, 0x10),
            (prop::BATTERY_FULL_CAPACITY, 0x12),
            (prop::BATTERY_DESIGN_CAPACITY, 0x3c),
            (prop::BATTERY_CHARGE_VOLTAGE_REQUEST, 0x30),
        ] {
            if !needed(key) {
                continue;
            }
            if key != prop::BATTERY_DESIGN_CAPACITY {
                let ready = status.map(|s| s & 8 != 0);
                let ready = if key == prop::BATTERY_CURRENT {
                    ready
                } else {
                    ready
                        .zip(operation)
                        .map(|(present, op)| present && op & 0x20 != 0)
                };
                match ready {
                    Some(false) => {
                        sample.set(key, Ok(None));
                        continue;
                    }
                    None => {
                        sample.set(key, Err(Status::FAILURE));
                        continue;
                    }
                    Some(true) => {}
                }
            }
            let value = self
                .sample_word(delay, reg)
                .await
                .map(|v| {
                    Some(match key {
                        prop::BATTERY_CURRENT => Value::Current(i32::from(v as i16)),
                        prop::BATTERY_CHARGE_VOLTAGE_REQUEST => Value::Voltage(if v == u16::MAX {
                            VoltageRequest::Maximum
                        } else {
                            VoltageRequest::Millivolts(v.into())
                        }),
                        _ => Value::Unsigned(v.into()),
                    })
                })
                .map_err(|_| Status::FAILURE);
            sample.set(key, value);
        }
        if needed(prop::BATTERY_GAUGE_TELEMETRY) {
            sample.gauge_telemetry = self.telemetry(delay).await.map_err(|_| Status::FAILURE);
        }
        Ok(sample)
    }
    /// Standard commands are readable while sealed. No security/configuration writes.
    async fn telemetry(
        &mut self,
        delay: &mut impl DelayNs,
    ) -> Result<umsh_ulcp::battery_gauge_telemetry::Telemetry, I::Error> {
        use umsh_ulcp::battery_gauge_telemetry::{FIELDS, Telemetry};
        let mut result = Telemetry::default();
        for (i, field) in FIELDS.iter().enumerate() {
            result.raw[i] = self.sample_word(delay, field.register).await?;
        }
        Ok(result)
    }
    pub async fn inspect_configuration(
        &mut self,
        delay: &mut impl DelayNs,
    ) -> Result<umsh_ulcp::battery_gauge_config::Config, crate::gauge::ConfigError<I::Error>> {
        crate::gauge::inspect_configuration(&mut self.i2c, delay).await
    }

    pub async fn enable_full_access(
        &mut self,
        delay: &mut impl DelayNs,
    ) -> Result<(), crate::gauge::ConfigError<I::Error>> {
        crate::gauge::enable_full_access(&mut self.i2c, delay).await
    }

    /// Installs the stock battery's profile; see [`crate::gauge::install_profile`].
    pub async fn install_gauge_profile(
        &mut self,
        delay: &mut impl DelayNs,
        reseed: bool,
    ) -> Result<umsh_ulcp::battery_gauge_config::Config, crate::gauge::ConfigError<I::Error>> {
        crate::gauge::install_profile(&mut self.i2c, delay, reseed).await
    }

    pub async fn exit_configuration_update(
        &mut self,
        delay: &mut impl DelayNs,
    ) -> Result<(), crate::gauge::ConfigError<I::Error>> {
        crate::gauge::exit_configuration_update(&mut self.i2c, delay).await
    }

    pub async fn sleep(&mut self) -> Result<(), I::Error> {
        crate::update(&mut self.i2c, CHARGER, 2, 0xc0, 0).await
    }

    /// Disconnect the battery from SYS (BQ25896 datasheet sections 9.2.10/9.4.10).
    /// Call after peripheral shutdown: battery-only system power falls immediately.
    /// QON or a newly attached USB supply restores power. An existing USB supply
    /// can keep SYS powered, so the caller must still enter its sleep fallback.
    pub async fn power_off(&mut self) -> Result<(), I::Error> {
        // Set BATFET_DIS and clear BATFET_DLY for immediate shipping mode.
        // Preserve the safety timer, JEITA, and QON full-system-reset settings.
        crate::update(
            &mut self.i2c,
            CHARGER,
            9,
            BATFET_DIS | BATFET_DLY,
            BATFET_DIS,
        )
        .await
    }
}

pub fn decode_reading(status: u8, vbus: bool, gauge: Option<(u16, u16, u16, u16)>) -> Reading {
    let mut reading = Reading {
        voltage_mv: None,
        percent: None,
        charge: None,
        vbus,
    };
    if let Some((mv, flags, soc, operation)) = gauge {
        // BAT_DET bit 3 and a plausible single-cell voltage; INITCOMP gates SOC.
        if flags & 8 != 0 && (2000..=4600).contains(&mv) {
            reading.voltage_mv = Some(mv);
            reading.percent = (operation & 0x20 != 0 && soc <= 100).then_some(soc as u8);
            reading.charge = if !vbus {
                Some(Charge::Discharging)
            } else {
                match (status >> 3) & 3 {
                    1 | 2 => Some(Charge::Charging),
                    3 if mv >= 4_100 => Some(Charge::Charged),
                    _ => Some(Charge::NotCharging),
                }
            };
        }
    }
    reading
}

#[derive(Default)]
pub struct LowBattery {
    since_ms: Option<u64>,
    last_ms: u64,
}
impl LowBattery {
    /// Require ten elapsed seconds of valid low readings. Frequent host reads
    /// cannot accelerate shutdown; missing/error samples or a long acquisition
    /// gap cannot be counted as evidence of continuously low voltage.
    pub fn sample(&mut self, now_ms: u64, sample: Option<&Reading>) -> bool {
        if sample.is_some_and(|r| !r.vbus && r.voltage_mv.is_some_and(|mv| mv <= 3100)) {
            if self.since_ms.is_none() || now_ms.saturating_sub(self.last_ms) > 2500 {
                self.since_ms = Some(now_ms);
            }
            self.last_ms = now_ms;
        } else {
            self.since_ms = None;
        }
        self.since_ms
            .is_some_and(|since| now_ms.saturating_sub(since) >= 10_000)
    }
}

/// Who is looking at the battery, which sets how fresh its readings must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryWatch {
    /// The panel is dark.
    Dark,
    /// The panel is lit, and its status shows the battery.
    Lit,
    /// A diagnostics page is visible.
    Details,
}

/// Refresh a minimal snapshot every few seconds while the panel is lit and
/// once per minute while it is dark. A visible diagnostics page, unknown
/// voltage, or battery voltage near shutdown needs quicker reads.
pub fn battery_poll_interval_ms(reading: Option<&Reading>, watch: BatteryWatch) -> u64 {
    if watch == BatteryWatch::Details
        || reading.is_none_or(|r| r.voltage_mv.is_none_or(|mv| !r.vbus && mv <= 3500))
    {
        1000
    } else if watch == BatteryWatch::Lit {
        5000
    } else {
        60_000
    }
}

/// Periodic reads stay minimal unless a diagnostics page is actually visible.
pub fn battery_poll_fields(details_visible: bool) -> umsh_ulcp::battery_diagnostics::Fields {
    use umsh_ulcp::{battery_diagnostics::Fields, ids::prop};
    if details_visible {
        Fields::ALL.union(Fields::GAUGE_TELEMETRY)
    } else {
        Fields::SNAPSHOT.union(Fields::for_key(prop::BATTERY_EXT_POWER_PRESENT))
    }
}
