//! A board's own amplifiers between the radio chip and the antenna.
//!
//! A front-end module puts a power amplifier after the chip's transmitter
//! and a low-noise amplifier before its receiver, so neither the power the
//! chip is told to transmit nor the signal strength it measures is what is
//! at the antenna. [`WithFrontEnd`] wraps the chip's driver so that both
//! are again: everything above it, the TX power limits a host reads and the
//! RSSI it is given included, speaks of the antenna.
//!
//! The wrapper also decides when the module's control lines move; a board
//! implements [`FrontEnd`] to say how.

use embedded_hal_async::delay::DelayNs;
use lora_phy::{
    RxMode,
    mod_params::{
        Bandwidth, CodingRate, ModulationParams, PacketParams, PacketStatus, RadioError, RadioMode,
        SpreadingFactor,
    },
    mod_traits::{IrqState, RadioKind},
};
use umsh_ulcp::rx_gain::{self, RxGains};

use crate::rx_gain::RxGain;

/// One point of a front end's transmit curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxLevel {
    /// The chip's nominal output, in dBm: what its driver is asked for.
    pub chip_dbm: i8,
    /// What that puts at the antenna connector, in tenths of a dBm.
    pub antenna_decidbm: i16,
}

/// One setting of a front end's receive path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxStep {
    /// Its nominal gain in dB: 0 for an amplifier bypassed.
    pub gain_db: i8,
    /// How much higher the chip measures a level than it is at the antenna,
    /// in dB.
    pub measures_high_db: i8,
}

impl RxStep {
    /// A step whose gain is all there is to correct for.
    pub const fn new(gain_db: i8) -> Self {
        Self {
            gain_db,
            measures_high_db: gain_db,
        }
    }

    /// A level the chip measured, as it was at the antenna.
    const fn at_antenna(&self, measured_dbm: i16) -> i16 {
        measured_dbm.saturating_sub(self.measures_high_db as i16)
    }
}

/// What a front end does to levels in each direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontEndLevels {
    tx: &'static [TxLevel],
    rx: &'static [RxStep],
}

impl FrontEndLevels {
    /// `tx` is the measured transmit curve, rising in both columns;
    /// `rx` is the settings of the receive path, by rising gain.
    pub const fn new(tx: &'static [TxLevel], rx: &'static [RxStep]) -> Self {
        assert!(!tx.is_empty(), "a transmit curve needs a point");
        assert!(!rx.is_empty(), "a receive path needs a setting");
        let mut i = 1;
        while i < tx.len() {
            assert!(
                tx[i - 1].chip_dbm < tx[i].chip_dbm
                    && tx[i - 1].antenna_decidbm < tx[i].antenna_decidbm,
                "a transmit curve rises"
            );
            i += 1;
        }
        let mut i = 1;
        while i < rx.len() {
            assert!(rx[i - 1].gain_db < rx[i].gain_db, "receive gains rise");
            i += 1;
        }
        Self { tx, rx }
    }

    /// The receive gains of a board with this front end ahead of a chip with
    /// the settings `chip`. `all` has to be every sum of the two, and in
    /// ascending order, which is what [`WithFrontEnd`] can be set to.
    pub const fn rx_gains(&self, chip: &[i8], all: &'static [i8], default_db: i8) -> RxGains {
        assert!(
            all.len() == self.rx.len() * chip.len(),
            "every step has every one of the chip's settings"
        );
        let mut i = 0;
        while i < all.len() {
            assert!(
                all[i] == self.rx[i / chip.len()].gain_db + chip[i % chip.len()],
                "a gain is a step and a setting of the chip's"
            );
            i += 1;
        }
        RxGains::new(all, default_db)
    }

    /// The highest step that adds no more than `requested_db`, or the
    /// lowest.
    fn rx_step(&self, requested_db: i8) -> RxStep {
        let gains = self.rx.iter().map(|step| step.gain_db);
        let chosen = rx_gain::choose(gains, requested_db);
        self.rx
            .iter()
            .find(|step| Some(step.gain_db) == chosen)
            .copied()
            .unwrap_or(self.rx[0])
    }

    /// The least antenna power worth offering, in whole dBm: the bottom of
    /// the curve, rounded up so that asking for it does not get more.
    pub const fn min_antenna_dbm(&self) -> i8 {
        ceil_dbm(self.tx[0].antenna_decidbm)
    }

    /// The most antenna power there is, in whole dBm: the top of the curve,
    /// rounded up so that asking for it gets all of it.
    pub const fn max_antenna_dbm(&self) -> i8 {
        ceil_dbm(self.tx[self.tx.len() - 1].antenna_decidbm)
    }

    /// The highest chip output that puts no more than `antenna_dbm` at the
    /// antenna, or the lowest on the curve where even that puts more.
    pub const fn chip_dbm(&self, antenna_dbm: i32) -> i8 {
        let bottom = self.tx[0].chip_dbm;
        let mut chip = self.tx[self.tx.len() - 1].chip_dbm;
        while chip > bottom && self.antenna_decidbm(chip) > antenna_dbm.saturating_mul(10) {
            chip -= 1;
        }
        chip
    }

    /// The antenna power at `chip_dbm`, a setting on the curve, read off
    /// the straight line between the points around it and rounded up.
    const fn antenna_decidbm(&self, chip_dbm: i8) -> i32 {
        let mut i = 1;
        while i < self.tx.len() && self.tx[i].chip_dbm < chip_dbm {
            i += 1;
        }
        if i == self.tx.len() {
            return self.tx[i - 1].antenna_decidbm as i32;
        }
        let (low, high) = (self.tx[i - 1], self.tx[i]);
        let run = high.chip_dbm as i32 - low.chip_dbm as i32;
        let rise = high.antenna_decidbm as i32 - low.antenna_decidbm as i32;
        let along = chip_dbm as i32 - low.chip_dbm as i32;
        low.antenna_decidbm as i32 + (rise * along + run - 1) / run
    }
}

const fn ceil_dbm(decidbm: i16) -> i8 {
    -((-decidbm).div_euclid(10)) as i8
}

/// A front end's control lines.
#[allow(async_fn_in_trait)]
pub trait FrontEnd {
    /// What it does to levels.
    fn levels(&self) -> &FrontEndLevels;

    /// Power it up, set to receive, and wait until it can.
    async fn wake(&mut self);

    /// Power it down. The chip is asleep.
    fn sleep(&mut self);

    /// Connect the chip's receiver to the antenna, by one of the steps in
    /// [`levels`](Self::levels).
    fn receive(&mut self, step: RxStep);

    /// [`receive`](Self::receive), for a chip in duty-cycled receive. Where
    /// the hardware can follow the chip's sleeps, power the receive
    /// amplifier only between them, until any other call.
    fn receive_duty_cycled(&mut self, step: RxStep) {
        self.receive(step);
    }

    /// Connect the chip's transmitter to the antenna.
    fn transmit(&mut self);
}

/// A radio chip's driver behind a [`FrontEnd`].
///
/// The front end is powered whenever the chip is not in [`set_sleep`]. It
/// is set to transmit only from the start of a transmission until the chip
/// next enters standby, receive, or channel activity detection.
///
/// In duty-cycled receive the chip sleeps on its own timer, and a front end
/// that can follows it ([`FrontEnd::receive_duty_cycled`]). It stops doing
/// so before the chip is next spoken to: from then on the chip is awake, and
/// what the hardware follows also moves with every command.
///
/// [`set_sleep`]: RadioKind::set_sleep
pub struct WithFrontEnd<K, F> {
    chip: K,
    front_end: F,
    /// The receive path in use.
    rx_step: RxStep,
    awake: bool,
    /// The front end may be following the chip's sleeps.
    follows_chip: bool,
}

impl<K, F: FrontEnd> WithFrontEnd<K, F> {
    pub fn new(chip: K, front_end: F) -> Self {
        let rx_step = front_end.levels().rx_step(i8::MAX);
        Self {
            chip,
            front_end,
            rx_step,
            awake: false,
            follows_chip: false,
        }
    }

    /// Before the chip is spoken to.
    fn stop_following(&mut self) {
        if self.follows_chip {
            self.front_end.receive(self.rx_step);
            self.follows_chip = false;
        }
    }

    async fn wake(&mut self) {
        if !self.awake {
            self.front_end.wake().await;
            self.awake = true;
        }
    }
}

impl<K: RxGain, F: FrontEnd> RxGain for WithFrontEnd<K, F> {
    /// The front end's gain first, and from the chip what that leaves.
    fn set_rx_gain(&mut self, requested_db: i8) {
        self.rx_step = self.front_end.levels().rx_step(requested_db);
        self.chip
            .set_rx_gain(requested_db.saturating_sub(self.rx_step.gain_db));
    }
}

impl<K: RadioKind, F: FrontEnd> RadioKind for WithFrontEnd<K, F> {
    async fn init_lora(&mut self, sync_word: u8) -> Result<(), RadioError> {
        self.chip.init_lora(sync_word).await
    }

    fn create_modulation_params(
        &self,
        spreading_factor: SpreadingFactor,
        bandwidth: Bandwidth,
        coding_rate: CodingRate,
        frequency_in_hz: u32,
    ) -> Result<ModulationParams, RadioError> {
        self.chip.create_modulation_params(
            spreading_factor,
            bandwidth,
            coding_rate,
            frequency_in_hz,
        )
    }

    fn create_packet_params(
        &self,
        preamble_length: u16,
        implicit_header: bool,
        payload_length: u8,
        crc_on: bool,
        iq_inverted: bool,
        modulation_params: &ModulationParams,
    ) -> Result<PacketParams, RadioError> {
        self.chip.create_packet_params(
            preamble_length,
            implicit_header,
            payload_length,
            crc_on,
            iq_inverted,
            modulation_params,
        )
    }

    async fn reset(&mut self, delay: &mut impl DelayNs) -> Result<(), RadioError> {
        self.stop_following();
        self.wake().await;
        self.chip.reset(delay).await
    }

    async fn ensure_ready(&mut self, mode: RadioMode) -> Result<(), RadioError> {
        self.stop_following();
        self.wake().await;
        self.chip.ensure_ready(mode).await
    }

    async fn set_standby(&mut self) -> Result<(), RadioError> {
        self.stop_following();
        self.chip.set_standby().await?;
        self.front_end.receive(self.rx_step);
        Ok(())
    }

    async fn set_sleep(
        &mut self,
        warm_start_if_possible: bool,
        delay: &mut impl DelayNs,
    ) -> Result<(), RadioError> {
        self.stop_following();
        self.chip.set_sleep(warm_start_if_possible, delay).await?;
        self.awake = false;
        self.front_end.sleep();
        Ok(())
    }

    async fn set_tx_rx_buffer_base_address(
        &mut self,
        tx_base_addr: usize,
        rx_base_addr: usize,
    ) -> Result<(), RadioError> {
        self.chip
            .set_tx_rx_buffer_base_address(tx_base_addr, rx_base_addr)
            .await
    }

    /// `output_power` is at the antenna.
    async fn set_tx_power_and_ramp_time(
        &mut self,
        output_power: i32,
        mdltn_params: Option<&ModulationParams>,
        is_tx_prep: bool,
    ) -> Result<(), RadioError> {
        let chip_dbm = self.front_end.levels().chip_dbm(output_power);
        self.chip
            .set_tx_power_and_ramp_time(i32::from(chip_dbm), mdltn_params, is_tx_prep)
            .await
    }

    async fn set_modulation_params(
        &mut self,
        mdltn_params: &ModulationParams,
    ) -> Result<(), RadioError> {
        self.chip.set_modulation_params(mdltn_params).await
    }

    async fn set_packet_params(&mut self, pkt_params: &PacketParams) -> Result<(), RadioError> {
        self.chip.set_packet_params(pkt_params).await
    }

    async fn calibrate_image(&mut self, frequency_in_hz: u32) -> Result<(), RadioError> {
        self.chip.calibrate_image(frequency_in_hz).await
    }

    async fn set_channel(&mut self, frequency_in_hz: u32) -> Result<(), RadioError> {
        self.chip.set_channel(frequency_in_hz).await
    }

    async fn set_payload(&mut self, payload: &[u8]) -> Result<(), RadioError> {
        self.chip.set_payload(payload).await
    }

    async fn do_tx(&mut self) -> Result<(), RadioError> {
        self.stop_following();
        self.front_end.transmit();
        self.chip.do_tx().await
    }

    async fn do_rx(&mut self, rx_mode: RxMode) -> Result<(), RadioError> {
        self.stop_following();
        self.front_end.receive(self.rx_step);
        self.chip.do_rx(rx_mode).await?;
        if matches!(rx_mode, RxMode::DutyCycle(_)) {
            self.follows_chip = true;
            self.front_end.receive_duty_cycled(self.rx_step);
        }
        Ok(())
    }

    async fn get_rx_payload(
        &mut self,
        rx_pkt_params: &PacketParams,
        receiving_buffer: &mut [u8],
    ) -> Result<u8, RadioError> {
        self.stop_following();
        self.chip
            .get_rx_payload(rx_pkt_params, receiving_buffer)
            .await
    }

    /// The levels are at the antenna.
    async fn get_rx_packet_status(&mut self) -> Result<PacketStatus, RadioError> {
        self.stop_following();
        let status = self.chip.get_rx_packet_status().await?;
        let step = self.rx_step;
        Ok(PacketStatus {
            rssi: step.at_antenna(status.rssi),
            signal_rssi: status.signal_rssi.map(|rssi| step.at_antenna(rssi)),
            ..status
        })
    }

    /// At the antenna.
    async fn get_rssi(&mut self) -> Result<i16, RadioError> {
        self.stop_following();
        let measured = self.chip.get_rssi().await?;
        Ok(self.rx_step.at_antenna(measured))
    }

    async fn do_cad(&mut self, mdltn_params: &ModulationParams) -> Result<(), RadioError> {
        self.stop_following();
        self.front_end.receive(self.rx_step);
        self.chip.do_cad(mdltn_params).await
    }

    async fn set_irq_params(&mut self, radio_mode: Option<RadioMode>) -> Result<(), RadioError> {
        self.chip.set_irq_params(radio_mode).await
    }

    async fn set_tx_continuous_wave_mode(&mut self) -> Result<(), RadioError> {
        self.stop_following();
        self.front_end.transmit();
        self.chip.set_tx_continuous_wave_mode().await
    }

    async fn await_irq(&mut self) -> Result<(), RadioError> {
        self.chip.await_irq().await
    }

    async fn process_irq_event(
        &mut self,
        radio_mode: RadioMode,
        cad_activity_detected: Option<&mut bool>,
        clear_interrupts: bool,
    ) -> Result<Option<IrqState>, RadioError> {
        self.stop_following();
        self.chip
            .process_irq_event(radio_mode, cad_activity_detected, clear_interrupts)
            .await
    }

    async fn get_irq_state(
        &mut self,
        radio_mode: RadioMode,
        cad_activity_detected: Option<&mut bool>,
    ) -> Result<Option<IrqState>, RadioError> {
        self.stop_following();
        self.chip
            .get_irq_state(radio_mode, cad_activity_detected)
            .await
    }

    async fn clear_irq_status(&mut self) -> Result<(), RadioError> {
        self.stop_following();
        self.chip.clear_irq_status().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn at(chip_dbm: i8, antenna_decidbm: i16) -> TxLevel {
        TxLevel {
            chip_dbm,
            antenna_decidbm,
        }
    }

    const RX: &[RxStep] = &[RxStep::new(0), RxStep::new(23)];

    const LEVELS: FrontEndLevels =
        FrontEndLevels::new(&[at(-9, 43), at(1, 140), at(5, 178), at(22, 290)], RX);

    #[test]
    fn limits_round_up_to_whole_dbm() {
        assert_eq!(LEVELS.min_antenna_dbm(), 5);
        assert_eq!(LEVELS.max_antenna_dbm(), 29);
        const BELOW_ZERO: FrontEndLevels = FrontEndLevels::new(&[at(-9, -43), at(0, 281)], RX);
        assert_eq!(BELOW_ZERO.min_antenna_dbm(), -4);
        assert_eq!(BELOW_ZERO.max_antenna_dbm(), 29);
    }

    #[test]
    fn the_chip_is_asked_for_the_most_that_does_not_exceed_the_target() {
        assert_eq!(LEVELS.chip_dbm(14), 1);
        assert_eq!(LEVELS.chip_dbm(13), -1);
        assert_eq!(LEVELS.chip_dbm(17), 4);
        assert_eq!(LEVELS.chip_dbm(18), 5);
        assert_eq!(LEVELS.chip_dbm(29), 22);
        for target in 5..=29 {
            let chip = LEVELS.chip_dbm(target);
            assert!(LEVELS.antenna_decidbm(chip) <= target * 10);
            assert!(chip == 22 || LEVELS.antenna_decidbm(chip + 1) > target * 10);
        }
    }

    #[test]
    fn targets_off_the_curve_take_its_ends() {
        assert_eq!(LEVELS.chip_dbm(i32::MIN), -9);
        assert_eq!(LEVELS.chip_dbm(0), -9);
        assert_eq!(LEVELS.chip_dbm(i32::MAX), 22);
        const ONE_POINT: FrontEndLevels = FrontEndLevels::new(&[at(3, 100)], RX);
        assert_eq!(ONE_POINT.chip_dbm(30), 3);
    }

    #[test]
    fn measured_levels_lose_the_amplifier() {
        assert_eq!(LEVELS.rx_step(23).at_antenna(-90), -113);
        assert_eq!(LEVELS.rx_step(23).at_antenna(i16::MIN), i16::MIN);
        assert_eq!(LEVELS.rx_step(22).at_antenna(-90), -90);
    }

    /// The runner is given one of the board's gains, but any request has to
    /// come to the same thing here as it does for the session.
    #[test]
    fn a_step_and_the_chip_make_up_the_gain_the_session_chose() {
        struct Chip(i8);
        impl RxGain for Chip {
            fn set_rx_gain(&mut self, requested_db: i8) {
                self.0 = rx_gain::choose([0, 3], requested_db).unwrap();
            }
        }
        struct Module(&'static FrontEndLevels);
        impl FrontEnd for Module {
            fn levels(&self) -> &FrontEndLevels {
                self.0
            }
            async fn wake(&mut self) {}
            fn sleep(&mut self) {}
            fn receive(&mut self, _: RxStep) {}
            fn transmit(&mut self) {}
        }

        const FIXED: FrontEndLevels = FrontEndLevels::new(&[at(3, 100)], &[RxStep::new(17)]);
        const CHIP: &[i8] = &[0, 3];
        const BYPASSED: RxGains = LEVELS.rx_gains(CHIP, &[0, 3, 23, 26], 23);
        const ALWAYS: RxGains = FIXED.rx_gains(CHIP, &[17, 20], 17);
        for (levels, gains) in [(&LEVELS, BYPASSED), (&FIXED, ALWAYS)] {
            let mut radio = WithFrontEnd::new(Chip(3), Module(levels));
            for requested in i8::MIN..=i8::MAX {
                radio.set_rx_gain(requested);
                assert_eq!(
                    Some(radio.rx_step.gain_db + radio.chip.0),
                    gains.choose(requested),
                    "{requested}"
                );
            }
        }
    }
}
