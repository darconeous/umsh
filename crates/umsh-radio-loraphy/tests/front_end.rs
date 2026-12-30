//! A chip behind a front end, through lora-phy's own driver.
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
    LoRa, RxMode,
    mod_params::{Bandwidth, CodingRate, DutyCycleParams, RadioError, SpreadingFactor},
    mod_traits::{InterfaceVariant, RadioKind},
    sx126x::{self, Sx126x, Sx1262},
};
use umsh_radio_loraphy::{
    RxGain,
    front_end::{FrontEnd, FrontEndLevels, RxStep, TxLevel, WithFrontEnd},
};

/// What reached the chip and the front end, in order. Of the chip's
/// commands, only those that decide what the antenna sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Sleep,
    Receive,
    Transmit,
    ChannelActivity,
    TxPower(i8),
    FrontEndWakes,
    FrontEndSleeps,
    /// By the step with this gain.
    FrontEndReceives(i8),
    FrontEndTransmits,
    FrontEndFollows(i8),
    /// The chip's receive gain register.
    ChipGain(u8),
    /// Any command, logged only while the front end follows the chip.
    SpokenTo,
}

type Log = Rc<RefCell<Vec<Event>>>;

/// The level the chip measures: −45 dBm.
const MEASURED: u8 = 90;

struct Bus(Log);
impl ErrorType for Bus {
    type Error = ErrorKind;
}
impl SpiDevice for Bus {
    async fn transaction(&mut self, ops: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
        let mut answer = 0;
        if let Some(Operation::Write(command)) = ops.first() {
            if matches!(command[0], 0x14 | 0x15) {
                answer = MEASURED;
            }
            if matches!(self.0.borrow().last(), Some(Event::FrontEndFollows(_))) {
                self.0.borrow_mut().push(Event::SpokenTo);
            }
            let event = match command[0] {
                0x82 | 0x94 => Some(Event::Receive),
                0x83 => Some(Event::Transmit),
                0x84 => Some(Event::Sleep),
                0x8e => Some(Event::TxPower(command[1] as i8)),
                0xc5 => Some(Event::ChannelActivity),
                0x0d if command[1..3] == [0x08, 0xac] => Some(Event::ChipGain(command[3])),
                _ => None,
            };
            self.0.borrow_mut().extend(event);
        }
        // The status byte is zero, and what was asked for comes last.
        for op in ops.iter_mut().rev() {
            if let Operation::Read(bytes) = op {
                bytes.fill(core::mem::take(&mut answer));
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
        core::future::pending().await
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

struct Delay;
impl DelayNs for Delay {
    async fn delay_ns(&mut self, _: u32) {}
}

const LEVELS: FrontEndLevels = FrontEndLevels::new(
    &[
        TxLevel {
            chip_dbm: -9,
            antenna_decidbm: 43,
        },
        TxLevel {
            chip_dbm: 22,
            antenna_decidbm: 290,
        },
    ],
    &[RxStep::new(0), RxStep::new(23)],
);

struct Module(Log);
impl FrontEnd for Module {
    fn levels(&self) -> &FrontEndLevels {
        &LEVELS
    }
    async fn wake(&mut self) {
        self.0.borrow_mut().push(Event::FrontEndWakes);
    }
    fn sleep(&mut self) {
        self.0.borrow_mut().push(Event::FrontEndSleeps);
    }
    fn receive(&mut self, step: RxStep) {
        let event = Event::FrontEndReceives(step.gain_db);
        self.0.borrow_mut().push(event);
    }
    fn receive_duty_cycled(&mut self, step: RxStep) {
        let event = Event::FrontEndFollows(step.gain_db);
        self.0.borrow_mut().push(event);
    }
    fn transmit(&mut self) {
        self.0.borrow_mut().push(Event::FrontEndTransmits);
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let Poll::Ready(output) = core::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("nothing here waits");
    };
    output
}

type Radio = LoRa<WithFrontEnd<Sx126x<Bus, Pins, Sx1262>, Module>, Delay>;

fn radio() -> (Radio, Log) {
    let log = Log::default();
    let chip = Sx126x::new(
        Bus(log.clone()),
        Pins,
        sx126x::Config {
            chip: Sx1262,
            tcxo_ctrl: Some(sx126x::TcxoCtrlVoltage::Ctrl1V8),
            use_dcdc: true,
            rx_boost: true,
        },
    );
    let kind = WithFrontEnd::new(chip, Module(log.clone()));
    (ready(LoRa::new(kind, false, Delay)).unwrap(), log)
}

fn position(events: &[Event], event: Event) -> usize {
    events
        .iter()
        .position(|&e| e == event)
        .unwrap_or_else(|| panic!("no {event:?} in {events:?}"))
}

/// What the front end was last set to before `event` reached the chip.
fn set_to_at(events: &[Event], event: Event) -> Event {
    *events[..position(events, event)]
        .iter()
        .rfind(|e| matches!(e, Event::FrontEndReceives(_) | Event::FrontEndTransmits))
        .expect("the front end was set")
}

#[test]
fn the_front_end_wakes_before_the_chip_is_touched_and_once() {
    let (mut lora, log) = radio();
    assert_eq!(log.borrow()[0], Event::FrontEndWakes);
    ready(lora.enter_standby()).unwrap();
    let wakes = |log: &Log| {
        let log = log.borrow();
        log.iter().filter(|&&e| e == Event::FrontEndWakes).count()
    };
    assert_eq!(wakes(&log), 1);

    log.borrow_mut().clear();
    ready(lora.sleep(false)).unwrap();
    assert_eq!(*log.borrow(), [Event::Sleep, Event::FrontEndSleeps]);

    log.borrow_mut().clear();
    ready(lora.enter_standby()).unwrap();
    assert_eq!(log.borrow()[0], Event::FrontEndWakes);
    assert_eq!(wakes(&log), 1);
}

#[test]
fn it_is_set_for_each_direction_before_the_chip_starts() {
    let (mut lora, log) = radio();
    let modulation = lora
        .create_modulation_params(
            SpreadingFactor::_7,
            Bandwidth::_62KHz,
            CodingRate::_4_5,
            915_000_000,
        )
        .unwrap();
    let mut tx_params = lora
        .create_tx_packet_params(16, false, true, false, &modulation)
        .unwrap();
    let rx_params = lora
        .create_rx_packet_params(16, false, 255, true, false, &modulation)
        .unwrap();

    log.borrow_mut().clear();
    ready(lora.prepare_for_tx(&modulation, &mut tx_params, 29, &[1, 2, 3])).unwrap();
    // The transmission itself waits for an interrupt that never comes.
    {
        let tx = core::pin::pin!(lora.tx());
        assert!(
            tx.poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(
        set_to_at(&log.borrow(), Event::Transmit),
        Event::FrontEndTransmits
    );
    position(&log.borrow(), Event::TxPower(22));

    log.borrow_mut().clear();
    ready(lora.prepare_for_rx(RxMode::Continuous, &modulation, &rx_params)).unwrap();
    ready(lora.start_rx()).unwrap();
    assert_eq!(
        set_to_at(&log.borrow(), Event::Receive),
        Event::FrontEndReceives(23)
    );

    log.borrow_mut().clear();
    ready(lora.prepare_for_cad(&modulation)).unwrap();
    {
        let cad = core::pin::pin!(lora.cad(&modulation));
        assert!(
            cad.poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(
        set_to_at(&log.borrow(), Event::ChannelActivity),
        Event::FrontEndReceives(23)
    );
}

#[test]
fn received_levels_are_those_at_the_antenna() {
    let (mut lora, _log) = radio();
    let kind = lora.radio_kind_mut();
    assert_eq!(ready(kind.get_rssi()).unwrap(), -45 - 23);
    let status = ready(kind.get_rx_packet_status()).unwrap();
    assert_eq!(status.rssi, -45 - 23);
    assert_eq!(status.signal_rssi, Some(-45 - 23));

    kind.set_rx_gain(3);
    assert_eq!(ready(kind.get_rssi()).unwrap(), -45);
    assert_eq!(ready(kind.get_rx_packet_status()).unwrap().rssi, -45);
    kind.set_rx_gain(26);
    assert_eq!(ready(kind.get_rssi()).unwrap(), -45 - 23);
}

#[test]
fn a_gain_holds_for_every_way_of_receiving_and_not_for_transmitting() {
    let (mut lora, log) = radio();
    let modulation = lora
        .create_modulation_params(
            SpreadingFactor::_10,
            Bandwidth::_500KHz,
            CodingRate::_4_5,
            915_000_000,
        )
        .unwrap();
    let mut tx_params = lora
        .create_tx_packet_params(16, false, true, false, &modulation)
        .unwrap();
    let rx_params = lora
        .create_rx_packet_params(32, false, 255, true, false, &modulation)
        .unwrap();
    let duty_cycle = RxMode::DutyCycle(DutyCycleParams {
        rx_time: 1441,
        sleep_time: 1319,
    });

    for (gain, step, chip) in [(26, 23, 0x96), (23, 23, 0x94), (3, 0, 0x96), (0, 0, 0x94)] {
        log.borrow_mut().clear();
        lora.radio_kind_mut().set_rx_gain(gain);
        assert!(log.borrow().is_empty(), "the chip may be asleep");

        for mode in [RxMode::Continuous, duty_cycle] {
            ready(lora.prepare_for_rx(mode, &modulation, &rx_params)).unwrap();
            ready(lora.start_rx()).unwrap();
        }
        ready(lora.prepare_for_cad(&modulation)).unwrap();
        {
            let cad = core::pin::pin!(lora.cad(&modulation));
            assert!(
                cad.poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        let log = log.borrow();
        position(&log, Event::FrontEndFollows(step));
        for event in log.iter() {
            match *event {
                Event::FrontEndReceives(used) | Event::FrontEndFollows(used) => {
                    assert_eq!(used, step, "{gain} dB")
                }
                Event::ChipGain(used) => assert_eq!(used, chip, "{gain} dB"),
                _ => (),
            }
        }
        // Continuous, duty-cycled, and the channel check.
        let written = log.iter().filter(|e| matches!(e, Event::ChipGain(_)));
        assert_eq!(written.count(), 3, "{gain} dB");
    }

    log.borrow_mut().clear();
    ready(lora.prepare_for_tx(&modulation, &mut tx_params, 29, &[1])).unwrap();
    {
        let tx = core::pin::pin!(lora.tx());
        assert!(
            tx.poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(
        set_to_at(&log.borrow(), Event::Transmit),
        Event::FrontEndTransmits
    );
}

#[test]
fn it_follows_a_duty_cycled_chip_until_that_is_spoken_to() {
    let (mut lora, log) = radio();
    let modulation = lora
        .create_modulation_params(
            SpreadingFactor::_10,
            Bandwidth::_500KHz,
            CodingRate::_4_5,
            915_000_000,
        )
        .unwrap();
    let rx_params = lora
        .create_rx_packet_params(32, false, 255, true, false, &modulation)
        .unwrap();
    let duty_cycle = RxMode::DutyCycle(DutyCycleParams {
        rx_time: 1441,
        sleep_time: 1319,
    });

    // Each is something the runner does first to a chip it left listening.
    let next: [(&str, &dyn Fn(&mut Radio)); 7] = [
        ("an interrupt", &|lora| {
            ready(lora.process_irq_event()).unwrap();
        }),
        ("clearing interrupts", &|lora| {
            ready(lora.clear_irq_status()).unwrap();
        }),
        ("a level", &|lora| {
            ready(lora.get_rssi()).unwrap();
        }),
        ("standby", &|lora| ready(lora.enter_standby()).unwrap()),
        ("sleep", &|lora| ready(lora.sleep(false)).unwrap()),
        ("a restart", &|lora| {
            ready(lora.prepare_for_rx(RxMode::Continuous, &modulation, &rx_params)).unwrap();
        }),
        ("a channel check", &|lora| {
            ready(lora.prepare_for_cad(&modulation)).unwrap();
        }),
    ];
    for (what, act) in next {
        ready(lora.prepare_for_rx(duty_cycle, &modulation, &rx_params)).unwrap();
        log.borrow_mut().clear();
        ready(lora.start_rx()).unwrap();
        assert_eq!(
            log.borrow()[..],
            [
                Event::FrontEndReceives(23),
                Event::ChipGain(0x96),
                Event::Receive,
                Event::FrontEndFollows(23)
            ],
            "before {what}"
        );
        act(&mut lora);
        assert_eq!(log.borrow()[4], Event::FrontEndReceives(23), "{what}");
        assert!(!log.borrow().contains(&Event::SpokenTo), "{what}");
    }
}
