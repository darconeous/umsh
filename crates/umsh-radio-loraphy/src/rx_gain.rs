//! Receive gain a runner can change.

use embedded_hal_async::spi::SpiDevice;
use lora_phy::{
    lr1110::{Lr1110, Lr1110Variant},
    mod_traits::InterfaceVariant,
    sx126x::{Sx126x, Sx126xVariant},
    sx127x::{Sx127x, Sx1276},
};

/// A radio whose receive gain can be changed.
pub trait RxGain {
    /// Use the setting that `requested_db`
    /// [selects](umsh_ulcp::rx_gain::choose), from the next receive or
    /// channel activity detection on. The chip is not spoken to, so it may
    /// be asleep.
    fn set_rx_gain(&mut self, requested_db: i8);
}

/// The settings of an SX126x: its normal receive mode, and boosted.
///
/// A boost is better sensitivity and not gain, so its figure is nominal.
/// Semtech gives none; 3 dB is a round number for what its tables show.
pub const SX126X_SETTINGS: &[i8] = &[0, BOOST_SX126X_DB];
/// The settings of an LR11xx. Semtech puts its boost at 2 dB.
pub const LR11XX_SETTINGS: &[i8] = &[0, BOOST_LR11XX_DB];
/// The settings of an SX1276. Semtech gives no figure for its boost.
pub const SX1276_SETTINGS: &[i8] = &[0, BOOST_SX1276_DB];

const BOOST_SX126X_DB: i8 = 3;
const BOOST_LR11XX_DB: i8 = 2;
const BOOST_SX1276_DB: i8 = 2;

impl<SPI, IV, C> RxGain for Sx126x<SPI, IV, C>
where
    SPI: SpiDevice<u8>,
    IV: InterfaceVariant,
    C: Sx126xVariant,
{
    fn set_rx_gain(&mut self, requested_db: i8) {
        self.set_rx_boost(requested_db >= BOOST_SX126X_DB);
    }
}

impl<SPI, IV, C> RxGain for Lr1110<SPI, IV, C>
where
    SPI: SpiDevice<u8>,
    IV: InterfaceVariant,
    C: Lr1110Variant,
{
    fn set_rx_gain(&mut self, requested_db: i8) {
        self.set_rx_boost(requested_db >= BOOST_LR11XX_DB);
    }
}

impl<SPI, IV> RxGain for Sx127x<SPI, IV, Sx1276>
where
    SPI: SpiDevice<u8>,
    IV: InterfaceVariant,
{
    fn set_rx_gain(&mut self, requested_db: i8) {
        self.set_rx_boost(requested_db >= BOOST_SX1276_DB);
    }
}
