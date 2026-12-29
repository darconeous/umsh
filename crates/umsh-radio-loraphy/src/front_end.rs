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

/// One point of a front end's transmit curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxLevel {
    /// The chip's nominal output, in dBm: what its driver is asked for.
    pub chip_dbm: i8,
    /// What that puts at the antenna connector, in tenths of a dBm.
    pub antenna_decidbm: i16,
}

/// What a front end does to levels in each direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontEndLevels {
    tx: &'static [TxLevel],
    rx_gain_db: i16,
}

impl FrontEndLevels {
    /// `tx` is the measured transmit curve, rising in both columns;
    /// `rx_gain_db` is what the receive amplifier adds.
    pub const fn new(tx: &'static [TxLevel], rx_gain_db: i16) -> Self {
        assert!(!tx.is_empty(), "a transmit curve needs a point");
        let mut i = 1;
        while i < tx.len() {
            assert!(
                tx[i - 1].chip_dbm < tx[i].chip_dbm
                    && tx[i - 1].antenna_decidbm < tx[i].antenna_decidbm,
                "a transmit curve rises"
            );
            i += 1;
        }
        Self { tx, rx_gain_db }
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

    /// A level the chip measured, as it was at the antenna.
    const fn at_antenna(&self, measured_dbm: i16) -> i16 {
        measured_dbm.saturating_sub(self.rx_gain_db)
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

    /// Connect the chip's receiver to the antenna.
    fn receive(&mut self);

    /// [`receive`](Self::receive), for a chip in duty-cycled receive. Where
    /// the hardware can follow the chip's sleeps, power the receive
    /// amplifier only between them, until any other call.
    fn receive_duty_cycled(&mut self) {
        self.receive();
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
    awake: bool,
    /// The front end may be following the chip's sleeps.
    follows_chip: bool,
}

impl<K, F: FrontEnd> WithFrontEnd<K, F> {
    pub fn new(chip: K, front_end: F) -> Self {
        Self {
            chip,
            front_end,
            awake: false,
            follows_chip: false,
        }
    }

    /// Before the chip is spoken to.
    fn stop_following(&mut self) {
        if self.follows_chip {
            self.front_end.receive();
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
        self.front_end.receive();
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
        self.front_end.receive();
        self.chip.do_rx(rx_mode).await?;
        if matches!(rx_mode, RxMode::DutyCycle(_)) {
            self.follows_chip = true;
            self.front_end.receive_duty_cycled();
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
        let levels = self.front_end.levels();
        Ok(PacketStatus {
            rssi: levels.at_antenna(status.rssi),
            signal_rssi: status.signal_rssi.map(|rssi| levels.at_antenna(rssi)),
            ..status
        })
    }

    /// At the antenna.
    async fn get_rssi(&mut self) -> Result<i16, RadioError> {
        self.stop_following();
        let measured = self.chip.get_rssi().await?;
        Ok(self.front_end.levels().at_antenna(measured))
    }

    async fn do_cad(&mut self, mdltn_params: &ModulationParams) -> Result<(), RadioError> {
        self.stop_following();
        self.front_end.receive();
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

    const LEVELS: FrontEndLevels =
        FrontEndLevels::new(&[at(-9, 43), at(1, 140), at(5, 178), at(22, 290)], 23);

    #[test]
    fn limits_round_up_to_whole_dbm() {
        assert_eq!(LEVELS.min_antenna_dbm(), 5);
        assert_eq!(LEVELS.max_antenna_dbm(), 29);
        const BELOW_ZERO: FrontEndLevels = FrontEndLevels::new(&[at(-9, -43), at(0, 281)], 0);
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
        const ONE_POINT: FrontEndLevels = FrontEndLevels::new(&[at(3, 100)], 0);
        assert_eq!(ONE_POINT.chip_dbm(30), 3);
    }

    #[test]
    fn measured_levels_lose_the_amplifier() {
        assert_eq!(LEVELS.at_antenna(-90), -113);
        assert_eq!(LEVELS.at_antenna(i16::MIN), i16::MIN);
    }
}
