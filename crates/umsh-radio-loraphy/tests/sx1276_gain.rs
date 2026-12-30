//! The SX1276's receive gain, as the register its driver writes.
use core::{
    future::Future,
    task::{Context, Poll, Waker},
};
use std::{cell::RefCell, rc::Rc};

use embedded_hal_async::{
    delay::DelayNs,
    spi::{ErrorKind, ErrorType, Operation, SpiDevice},
};
use lora_phy::{
    RxMode,
    mod_params::RadioError,
    mod_traits::{InterfaceVariant, RadioKind},
    sx127x::{Config, Sx127x, Sx1276},
};
use umsh_radio_loraphy::RxGain;

/// Writes to `RegLna`.
struct Bus(Rc<RefCell<Vec<u8>>>);
impl ErrorType for Bus {
    type Error = ErrorKind;
}
impl SpiDevice for Bus {
    async fn transaction(&mut self, ops: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
        for op in ops {
            match op {
                Operation::Write([0x8c, value]) => self.0.borrow_mut().push(*value),
                Operation::Read(bytes) => bytes.fill(0),
                _ => (),
            }
        }
        Ok(())
    }
}

struct Pins;
impl InterfaceVariant for Pins {
    async fn reset(&mut self, _: &mut impl DelayNs) -> Result<(), RadioError> {
        Ok(())
    }
    async fn wait_on_busy(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
    async fn await_irq(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
    async fn enable_rf_switch_rx(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
    async fn enable_rf_switch_tx(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
    async fn disable_rf_switch(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
}

#[test]
fn the_gain_register_follows_the_setting() {
    let written = Rc::new(RefCell::new(Vec::new()));
    let config = Config {
        chip: Sx1276,
        tcxo_used: false,
        tx_boost: true,
        rx_boost: true,
    };
    let mut radio = Sx127x::new(Bus(written.clone()), Pins, config);
    for (gain, register) in [(0, 0x20), (1, 0x20), (2, 0x23), (i8::MAX, 0x23)] {
        radio.set_rx_gain(gain);
        assert!(written.borrow().is_empty(), "the chip may be asleep");
        let receive = core::pin::pin!(radio.do_rx(RxMode::Continuous));
        assert_eq!(
            receive.poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        );
        assert_eq!(written.take(), [register], "{gain} dB");
    }
}
