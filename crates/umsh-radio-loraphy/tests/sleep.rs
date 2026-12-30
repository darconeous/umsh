//! Exercise the real runner and pinned SX1262 driver against a recording bus.
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embedded_hal_async::{
    delay::DelayNs,
    spi::{ErrorKind, ErrorType, Operation, SpiDevice},
};
use lora_phy::{
    LoRa,
    mod_params::{Bandwidth, CodingRate, RadioError, SpreadingFactor},
    mod_traits::InterfaceVariant,
    sx126x::{Config, Sx126x, Sx1262, TcxoCtrlVoltage},
};
use umsh_hal::{CadPolicy, Clock};
use umsh_radio_loraphy::{
    Channels, DeviceControl, DeviceSettings, RadioProfile, RxStrategy, TxError, TxRequest,
    bring_up, device_runner, runner,
};
use umsh_ulcp::stats::{Counter, StatsLedger};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Standby,
    Receiving,
    Transmitting,
    Sleeping,
}

#[derive(Default)]
struct Chip {
    mode: Mode,
    commands: Vec<Vec<u8>>,
    sleep_failures: usize,
    /// IRQ flags latched for the next `GetIrqStatus`; DIO1 is high while
    /// any are set.
    irq_flags: u16,
    /// BUSY is stuck high until the next reset.
    busy_stuck: bool,
    /// Every SetRx fails on the bus.
    refuse_rx: bool,
    /// How many more SetStandby commands fail on the bus, failing the
    /// initialization each starts.
    standby_failures: usize,
}

struct Bus(Rc<RefCell<Chip>>);
impl ErrorType for Bus {
    type Error = ErrorKind;
}
impl SpiDevice for Bus {
    async fn transaction(
        &mut self,
        operations: &mut [Operation<'_, u8>],
    ) -> Result<(), Self::Error> {
        let mut chip = self.0.borrow_mut();
        if let Some(Operation::Write(command)) = operations.first() {
            let opcode = command[0];
            if chip.mode == Mode::Sleeping {
                assert_eq!(opcode, 0xc0, "sleeping SX1262 needs its wake pulse first");
                chip.mode = Mode::Standby;
            }
            chip.commands.push(command.to_vec());
            match opcode {
                0x02 => chip.irq_flags = 0,
                0x80 if chip.standby_failures != 0 => {
                    chip.standby_failures -= 1;
                    return Err(ErrorKind::Other);
                }
                0x80 => chip.mode = Mode::Standby,
                0x82 if chip.refuse_rx => return Err(ErrorKind::Other),
                0x82 | 0x94 => chip.mode = Mode::Receiving,
                0x83 => chip.mode = Mode::Transmitting,
                0x84 => {
                    assert_eq!(chip.mode, Mode::Standby, "SetSleep requires standby");
                    if chip.sleep_failures != 0 {
                        chip.sleep_failures -= 1;
                        return Err(ErrorKind::Other);
                    }
                    chip.mode = Mode::Sleeping;
                }
                _ => (),
            }
        }
        let irq_status = matches!(operations.first(), Some(Operation::Write([0x12])));
        for (index, operation) in operations.iter_mut().enumerate() {
            match operation {
                Operation::Read(bytes)
                | Operation::Transfer(bytes, _)
                | Operation::TransferInPlace(bytes) => {
                    bytes.fill(0);
                    // GetIrqStatus: opcode, status byte, then the flags.
                    if irq_status && index == 2 {
                        bytes.copy_from_slice(&chip.irq_flags.to_be_bytes());
                    }
                }
                _ => (),
            }
        }
        Ok(())
    }
}

struct Pins(Rc<RefCell<Chip>>);
impl InterfaceVariant for Pins {
    async fn reset(&mut self, _: &mut impl DelayNs) -> Result<(), RadioError> {
        let mut chip = self.0.borrow_mut();
        chip.mode = Mode::Standby;
        chip.busy_stuck = false;
        Ok(())
    }
    async fn wait_on_busy(&mut self) -> Result<(), RadioError> {
        assert_ne!(
            self.0.borrow().mode,
            Mode::Sleeping,
            "BUSY stays high asleep"
        );
        core::future::poll_fn(|_| {
            if self.0.borrow().busy_stuck {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        })
        .await
    }
    async fn await_irq(&mut self) -> Result<(), RadioError> {
        core::future::poll_fn(|_| {
            if self.0.borrow().irq_flags != 0 {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await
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

#[derive(Clone, Default)]
struct TestClock(Rc<Cell<u64>>);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}

fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn settings(enabled: bool) -> DeviceSettings {
    DeviceSettings {
        enabled,
        freq_hz: 917_500_000,
        sf: SpreadingFactor::_10,
        bw: Bandwidth::_500KHz,
        cr: CodingRate::_4_5,
        power_dbm: 22,
        duty_cycled_rx: false,
        rx_gain_db: None,
    }
}

fn radio_kind(chip: Rc<RefCell<Chip>>) -> Sx126x<Bus, Pins, Sx1262> {
    Sx126x::new(
        Bus(chip.clone()),
        Pins(chip),
        Config {
            chip: Sx1262,
            tcxo_ctrl: Some(TcxoCtrlVoltage::Ctrl3V0),
            use_dcdc: true,
            rx_boost: true,
        },
    )
}

/// A radio whose initialization fails is tried again on a lengthening
/// backoff, and what is asked of it meanwhile is answered.
#[test]
fn a_radio_that_fails_to_initialize_is_retried_on_a_backoff() {
    let chip = Rc::new(RefCell::new(Chip {
        standby_failures: 2,
        ..Chip::default()
    }));
    let mut lora = LoRa::uninitialized(radio_kind(chip.clone()), false, Delay);
    let channel: &Channels<NoopRawMutex, 4, 2> = Box::leak(Box::new(Channels::new()));
    let control: &DeviceControl<NoopRawMutex> = Box::leak(Box::new(DeviceControl::new()));
    let clock = TestClock::default();
    let failures = Cell::new(0);
    let mut task = core::pin::pin!(bring_up(&mut lora, channel, control, &clock, |_| {
        failures.set(failures.get() + 1)
    }));

    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(failures.get(), 1);
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(task.as_mut()).is_pending());
    assert!(matches!(
        poll(core::pin::pin!(channel.tx_done.wait())),
        Poll::Ready((7, Err(TxError::CadTimeout)))
    ));

    // 2 s, then 4 s, between attempts.
    clock.0.set(1_999);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(failures.get(), 1);
    clock.0.set(2_000);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(failures.get(), 2);
    clock.0.set(5_999);
    assert!(poll(task.as_mut()).is_pending());
    clock.0.set(6_000);
    assert_eq!(poll(task.as_mut()), Poll::Ready(()));
    assert_eq!(failures.get(), 2);
}

fn fixture(
    chip: Rc<RefCell<Chip>>,
) -> (
    LoRa<Sx126x<Bus, Pins, Sx1262>, Delay>,
    &'static Channels<NoopRawMutex, 4, 2>,
    &'static DeviceControl<NoopRawMutex>,
) {
    let kind = radio_kind(chip);
    let lora = match poll(core::pin::pin!(LoRa::new(kind, false, Delay))) {
        Poll::Ready(Ok(lora)) => lora,
        _ => panic!("mock initialization should finish synchronously"),
    };
    (
        lora,
        Box::leak(Box::new(Channels::new())),
        Box::leak(Box::new(DeviceControl::new())),
    )
}

/// A radio that comes up after the session configured it, as one retried
/// after a failed bring-up does, starts from the settings already applied.
#[test]
fn a_runner_started_late_begins_from_the_settings_already_applied() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    control.apply(settings(true));
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        None,
        TestClock::default(),
    ));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Receiving);
    assert_eq!(set_rx_attempts(&chip), 1);
}

/// `duty_cycled_rx` picks the mode at run time, and a detection no frame
/// follows costs the duty cycle only as long as a frame could have lasted.
#[test]
fn duty_cycled_rx_follows_its_setting_and_outlives_a_false_detection() {
    const SET_RX: u8 = 0x82;
    const SET_RX_DUTY_CYCLE: u8 = 0x94;
    const PREAMBLE_DETECTED: u16 = 0x0004;
    let chip = Rc::new(RefCell::new(Chip::default()));
    let starts = |opcode: u8| {
        let chip = chip.borrow();
        chip.commands.iter().filter(|cmd| cmd[0] == opcode).count()
    };
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        32,
        32,
        RadioProfile::sx1262("test").duty_cycled_rx(),
        None,
        clock.clone(),
    ));
    control.apply(DeviceSettings {
        duty_cycled_rx: true,
        ..settings(true)
    });
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!((starts(SET_RX_DUTY_CYCLE), starts(SET_RX)), (1, 0));

    // Idle, it is left alone.
    clock.0.set(60_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(starts(SET_RX_DUTY_CYCLE), 1);

    // A frame may be on its way for a while after a detection.
    chip.borrow_mut().irq_flags = PREAMBLE_DETECTED;
    assert!(poll(runner.as_mut()).is_pending());
    // Long enough for a sender at 4/8 to finish: 852 ms from its header.
    clock.0.set(60_860);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(starts(SET_RX_DUTY_CYCLE), 1);
    // Reading the RSSI does not cost that frame.
    {
        let mut rssi = core::pin::pin!(control.sample_rssi());
        assert!(poll(rssi.as_mut()).is_pending());
        assert!(poll(runner.as_mut()).is_pending());
        assert!(matches!(poll(rssi.as_mut()), Poll::Ready(Ok(_))));
    }
    assert_eq!((starts(SET_RX_DUTY_CYCLE), starts(SET_RX)), (1, 0));
    clock.0.set(70_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(starts(SET_RX_DUTY_CYCLE), 2);

    // Idle, the chip may be asleep, so it is read in continuous RX.
    {
        let mut rssi = core::pin::pin!(control.sample_rssi());
        assert!(poll(rssi.as_mut()).is_pending());
        assert!(poll(runner.as_mut()).is_pending());
        assert!(poll(rssi.as_mut()).is_pending());
        assert_eq!((starts(SET_RX_DUTY_CYCLE), starts(SET_RX)), (2, 1));
        clock.0.set(70_010);
        assert!(poll(runner.as_mut()).is_pending());
        assert!(matches!(poll(rssi.as_mut()), Poll::Ready(Ok(_))));
        assert_eq!((starts(SET_RX_DUTY_CYCLE), starts(SET_RX)), (3, 1));
    }

    control.apply(settings(true));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!((starts(SET_RX_DUTY_CYCLE), starts(SET_RX)), (3, 2));
    // Continuous RX needs no restart.
    chip.borrow_mut().irq_flags = PREAMBLE_DETECTED;
    assert!(poll(runner.as_mut()).is_pending());
    clock.0.set(90_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(starts(SET_RX), 2);
}

/// A transmit, a reception, and a transmit refused by a busy channel each
/// keep RX continuous for a while, and never end it while a frame may be
/// arriving.
#[test]
fn traffic_holds_duty_cycled_rx_continuous() {
    const SET_RX: u8 = 0x82;
    const SET_RX_DUTY_CYCLE: u8 = 0x94;
    const TX_DONE: u16 = 0x0001;
    const RX_DONE: u16 = 0x0002;
    const PREAMBLE_DETECTED: u16 = 0x0004;
    const CRC_ERROR: u16 = 0x0040;
    const CAD_DONE_AND_DETECTED: u16 = 0x0180;
    // At SF10/500 kHz a maximum-length frame takes 624 ms, so a transmit
    // holds for the 5 s minimum and a reception for two frames.
    const TX_HOLD_MS: u64 = 5_000;
    const RX_HOLD_MS: u64 = 2 * 624;

    let chip = Rc::new(RefCell::new(Chip::default()));
    // The opcode RX was last started with, and how often it was started.
    let last_start = || {
        let chip = chip.borrow();
        let mut starts = chip
            .commands
            .iter()
            .map(|cmd| cmd[0])
            .filter(|opcode| matches!(*opcode, SET_RX | SET_RX_DUTY_CYCLE));
        let last = starts.next_back().unwrap();
        (last, starts.count() + 1)
    };
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        32,
        32,
        RadioProfile::sx1262("test").duty_cycled_rx(),
        None,
        clock.clone(),
    ));
    control.apply(DeviceSettings {
        duty_cycled_rx: true,
        ..settings(true)
    });
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, 1));

    // A transmit holds from its end.
    clock.0.set(10_000);
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
    clock.0.set(10_100);
    chip.borrow_mut().irq_flags = TX_DONE;
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 2));
    // The shorter hold of a reception does not cut it short.
    clock.0.set(11_000);
    chip.borrow_mut().irq_flags = RX_DONE;
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 3));
    clock.0.set(10_100 + TX_HOLD_MS - 1);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 3));
    clock.0.set(10_100 + TX_HOLD_MS);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, 4));

    // So does a reception, intact or not.
    for (at, irq, starts) in [(20_000, RX_DONE, 5), (30_000, RX_DONE | CRC_ERROR, 7)] {
        clock.0.set(at);
        chip.borrow_mut().irq_flags = irq;
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(last_start(), (SET_RX, starts));
        clock.0.set(at + RX_HOLD_MS - 1);
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(last_start(), (SET_RX, starts));
        clock.0.set(at + RX_HOLD_MS);
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, starts + 1));
    }

    // A frame that may be arriving as a hold ends is not interrupted.
    clock.0.set(40_000);
    chip.borrow_mut().irq_flags = RX_DONE;
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 9));
    clock.0.set(40_000 + RX_HOLD_MS - 10);
    chip.borrow_mut().irq_flags = PREAMBLE_DETECTED;
    assert!(poll(runner.as_mut()).is_pending());
    clock.0.set(40_000 + RX_HOLD_MS + 600);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 9));
    clock.0.set(45_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, 10));

    // A transmit the channel check refuses.
    clock.0.set(50_000);
    let gated = || TxRequest {
        cad: CadPolicy::Gate,
        ..tx_request()
    };
    assert!(channel.tx.try_send(gated()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    chip.borrow_mut().irq_flags = CAD_DONE_AND_DETECTED;
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 11));
    clock.0.set(50_000 + TX_HOLD_MS - 1);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 11));
    clock.0.set(50_000 + TX_HOLD_MS);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, 12));

    // One refused for a frame that may be arriving. RX is left alone until
    // the frame is over, and is then continuous.
    clock.0.set(60_000);
    chip.borrow_mut().irq_flags = PREAMBLE_DETECTED;
    assert!(poll(runner.as_mut()).is_pending());
    assert!(channel.tx.try_send(gated()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, 12));
    clock.0.set(62_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX, 13));
    clock.0.set(60_000 + TX_HOLD_MS);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(last_start(), (SET_RX_DUTY_CYCLE, 14));
}

/// The opcodes RX was started with, in order: SetRx (0x82) for continuous,
/// SetRxDutyCycle (0x94) for duty-cycled.
fn rx_starts(chip: &Rc<RefCell<Chip>>) -> Vec<u8> {
    chip.borrow()
        .commands
        .iter()
        .map(|cmd| cmd[0])
        .filter(|opcode| matches!(opcode, 0x82 | 0x94))
        .collect()
}

/// On a slow modulation the hold after a transmit is five maximum-length
/// frames, not the 5 s minimum.
#[test]
fn a_transmit_holds_for_five_frames_when_they_are_slow() {
    // SF12/125 kHz/CR 4/5: 9,805.824 ms a frame.
    const HOLD_MS: u64 = 5 * 9_806;
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        32,
        32,
        RadioProfile::sx1262("test").duty_cycled_rx(),
        None,
        clock.clone(),
    ));
    control.apply(DeviceSettings {
        sf: SpreadingFactor::_12,
        bw: Bandwidth::_125KHz,
        duty_cycled_rx: true,
        ..settings(true)
    });
    assert!(poll(runner.as_mut()).is_pending());
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    clock.0.set(1_000);
    chip.borrow_mut().irq_flags = 0x0001; // TX done
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x82]);
    clock.0.set(1_000 + HOLD_MS - 1);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x82]);
    clock.0.set(1_000 + HOLD_MS);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x82, 0x94]);
}

/// A detection no frame follows, a bad header, and a transmit the radio
/// failed to send are not traffic: RX goes straight back to its duty cycle.
#[test]
fn only_traffic_holds_duty_cycled_rx_continuous() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        32,
        32,
        RadioProfile::sx1262("test").duty_cycled_rx(),
        None,
        clock.clone(),
    ));
    control.apply(DeviceSettings {
        duty_cycled_rx: true,
        ..settings(true)
    });
    assert!(poll(runner.as_mut()).is_pending());

    // The longest frame could have ended by 1,000 ms, before a reception's
    // hold of 1,248 ms would have.
    chip.borrow_mut().irq_flags = 0x0004; // preamble detected
    assert!(poll(runner.as_mut()).is_pending());
    clock.0.set(1_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x94]);

    chip.borrow_mut().irq_flags = 0x0020; // header error
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x94, 0x94]);

    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    clock.0.set(20_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert!(matches!(
        poll(core::pin::pin!(channel.tx_done.wait())),
        Poll::Ready((7, Err(TxError::Io(RadioError::TransmitTimeout))))
    ));
    assert_eq!(rx_starts(&chip), [0x94, 0x94, 0x94, 0x94]);
}

/// During a hold, reading the RSSI leaves RX alone but lets a receiver only
/// just started settle, and the slowest frame that could be arriving as the
/// hold ends is heard out.
#[test]
fn a_hold_keeps_rx_undisturbed() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        32,
        32,
        RadioProfile::sx1262("test").duty_cycled_rx(),
        None,
        clock.clone(),
    ));
    control.apply(DeviceSettings {
        duty_cycled_rx: true,
        ..settings(true)
    });
    assert!(poll(runner.as_mut()).is_pending());

    // Asked for as a frame ends, so RX has just been started when it is read.
    clock.0.set(1_000);
    chip.borrow_mut().irq_flags = 0x0002; // RX done
    {
        let mut rssi = core::pin::pin!(control.sample_rssi());
        assert!(poll(rssi.as_mut()).is_pending());
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(rx_starts(&chip), [0x94, 0x82]);
        clock.0.set(1_004);
        assert!(poll(runner.as_mut()).is_pending());
        assert!(poll(rssi.as_mut()).is_pending());
        clock.0.set(1_005);
        assert!(poll(runner.as_mut()).is_pending());
        assert!(matches!(poll(rssi.as_mut()), Poll::Ready(Ok(_))));
    }
    // Later the receiver has settled, and answers at once.
    clock.0.set(1_500);
    {
        let mut rssi = core::pin::pin!(control.sample_rssi());
        assert!(poll(rssi.as_mut()).is_pending());
        assert!(poll(runner.as_mut()).is_pending());
        assert!(matches!(poll(rssi.as_mut()), Poll::Ready(Ok(_))));
    }
    assert_eq!(rx_starts(&chip), [0x94, 0x82]);

    // The hold ends at 2,248 ms. A sender at 4/8 may take until past 3,000.
    clock.0.set(2_240);
    chip.borrow_mut().irq_flags = 0x0004; // preamble detected
    assert!(poll(runner.as_mut()).is_pending());
    clock.0.set(3_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x82]);
    clock.0.set(4_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(rx_starts(&chip), [0x94, 0x82, 0x94]);
}

#[test]
fn disabled_radio_sleeps_without_polling_and_reenable_restores_rx() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        None,
        TestClock::default(),
    ));
    // A bare boot must sleep too, before the first configuration arrives.
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Sleeping);
    for _ in 0..3 {
        control.apply(settings(true));
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(chip.borrow().mode, Mode::Receiving);
        // Re-enable restores the configured TCXO and RF frequency after cold sleep.
        {
            let commands = &chip.borrow().commands;
            let wake = commands.iter().rposition(|cmd| cmd[0] == 0xc0).unwrap();
            assert!(commands[wake..].iter().any(|cmd| cmd[0] == 0x97));
            assert!(commands[wake..].iter().any(|cmd| cmd[0] == 0x86));
        }

        control.apply(settings(false));
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(chip.borrow().mode, Mode::Sleeping);
        let count = chip.borrow().commands.len();
        assert_eq!(
            &chip.borrow().commands[count - 3..],
            &[vec![0x80, 0], vec![0x02, 0xff, 0xff], vec![0x84, 0]]
        );
        // Repeated disable and RSSI requests cannot wake or poll the chip.
        control.apply(settings(false));
        {
            let mut rssi = core::pin::pin!(control.sample_rssi());
            assert!(poll(rssi.as_mut()).is_pending());
            assert!(poll(runner.as_mut()).is_pending());
            assert_eq!(poll(rssi.as_mut()), Poll::Ready(Err(())));
        }
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(chip.borrow().commands.len(), count);
    }
    let count = chip.borrow().commands.len();
    control.shutdown();
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(
        poll(core::pin::pin!(control.wait_shutdown())),
        Poll::Ready(())
    );
    assert_eq!(chip.borrow().commands.len(), count);
}

#[test]
fn sleep_recovery_is_bounded_and_retries_on_the_next_configuration() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    chip.borrow_mut().sleep_failures = 3;
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        None,
        TestClock::default(),
    ));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Standby);
    assert_eq!(
        chip.borrow()
            .commands
            .iter()
            .filter(|cmd| cmd[0] == 0x84)
            .count(),
        3
    );
    let count = chip.borrow().commands.len();
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().commands.len(), count);
    control.apply(settings(false));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Sleeping);
    control.apply(settings(true));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Receiving);
    chip.borrow_mut().sleep_failures = 1;
    control.shutdown();
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Sleeping);
    assert_eq!(
        poll(core::pin::pin!(control.wait_shutdown())),
        Poll::Ready(())
    );
}

fn tx_request() -> TxRequest {
    TxRequest {
        id: 7,
        data: heapless::Vec::from_slice(&[1, 2, 3]).unwrap(),
        power_dbm: None,
        cad: CadPolicy::Skip,
    }
}

/// A disabled radio refuses transmits at once rather than leaving them
/// queued, without waking the chip, and transmits again once re-enabled.
#[test]
fn disabled_radio_refuses_transmits_without_waking() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        None,
        TestClock::default(),
    ));
    // Before the first configuration, and after an explicit disable.
    for enabled in [None, Some(false)] {
        if let Some(enabled) = enabled {
            control.apply(settings(true));
            assert!(poll(runner.as_mut()).is_pending());
            control.apply(settings(enabled));
        }
        assert!(poll(runner.as_mut()).is_pending());
        assert_eq!(chip.borrow().mode, Mode::Sleeping);
        let count = chip.borrow().commands.len();
        for _ in 0..3 {
            assert!(channel.tx.try_send(tx_request()).is_ok());
            assert!(poll(runner.as_mut()).is_pending());
            assert!(matches!(
                poll(core::pin::pin!(channel.tx_done.wait())),
                Poll::Ready((7, Err(TxError::CadTimeout)))
            ));
        }
        assert_eq!(chip.borrow().commands.len(), count);
        assert_eq!(chip.borrow().mode, Mode::Sleeping);
    }
    control.apply(settings(true));
    assert!(poll(runner.as_mut()).is_pending());
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
}

/// A detected preamble holds off transmits for one maximum-length frame
/// time, however often they are retried, and no longer.
#[test]
fn preamble_refuses_transmits_until_a_max_frame_could_have_ended() {
    const PREAMBLE_DETECTED: u16 = 0x0004;
    // SF10/500 kHz/CR 4/5 with a 32-symbol preamble and a 255-byte
    // payload is on the air for 623.104 ms.
    const WINDOW_MS: u64 = 624;

    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        None,
        clock.clone(),
    ));
    control.apply(settings(true));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Receiving);

    clock.0.set(1_000);
    chip.borrow_mut().irq_flags = PREAMBLE_DETECTED;
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().irq_flags, 0, "the runner clears the IRQ");

    // Five refusals, more than any fixed retry budget would allow.
    for now in [1_000, 1_050, 1_200, 1_400, 1_000 + WINDOW_MS - 1] {
        clock.0.set(now);
        assert!(channel.tx.try_send(tx_request()).is_ok());
        assert!(poll(runner.as_mut()).is_pending());
        assert!(
            matches!(
                poll(core::pin::pin!(channel.tx_done.wait())),
                Poll::Ready((7, Err(TxError::CadTimeout)))
            ),
            "refused at {now}"
        );
        assert_eq!(chip.borrow().mode, Mode::Receiving, "RX kept at {now}");
    }

    // The preamble never became a frame: once one could no longer be on
    // the air, the stale detection stops blocking.
    clock.0.set(1_000 + WINDOW_MS);
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
}

/// A transmit the chip never completes fails once its deadline passes,
/// and the runner cold-starts the chip and goes back to receiving.
#[test]
fn transmit_without_completion_times_out_and_cold_starts_the_chip() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let stats: &'static StatsLedger = Box::leak(Box::new(StatsLedger::new()));
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        Some(stats),
        clock.clone(),
    ));
    control.apply(settings(true));
    assert!(poll(runner.as_mut()).is_pending());

    // No TX-done IRQ ever arrives. Well inside the deadline the runner
    // keeps waiting.
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
    clock.0.set(200);
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(poll(core::pin::pin!(channel.tx_done.wait())), Poll::Pending);

    let set_tx = chip.borrow().commands.len();
    clock.0.set(10_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert!(matches!(
        poll(core::pin::pin!(channel.tx_done.wait())),
        Poll::Ready((7, Err(TxError::Io(RadioError::TransmitTimeout))))
    ));
    // The cold start restores the TCXO mode a refused SetTx can clear.
    assert!(
        chip.borrow().commands[set_tx..]
            .iter()
            .any(|cmd| cmd[0] == 0x97)
    );
    assert_eq!(chip.borrow().mode, Mode::Receiving);
    assert_eq!(stats.get(Counter::RadioResets), 1);

    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
}

/// A chip that holds BUSY high after a receive IRQ is reset once the IRQ
/// read outlasts a whole frame, the reset is counted, and the runner goes
/// back to receiving and transmitting.
#[test]
fn busy_stuck_after_a_receive_irq_resets_the_chip() {
    const RX_DONE: u16 = 0x0002;

    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    let stats: &'static StatsLedger = Box::leak(Box::new(StatsLedger::new()));
    let mut runner = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        Some(stats),
        clock.clone(),
    ));
    control.apply(settings(true));
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Receiving);

    {
        let mut chip = chip.borrow_mut();
        chip.irq_flags = RX_DONE;
        chip.busy_stuck = true;
    }
    assert!(poll(runner.as_mut()).is_pending());
    // A frame can legitimately keep BUSY high this long.
    clock.0.set(800);
    assert!(poll(runner.as_mut()).is_pending());
    assert!(chip.borrow().busy_stuck, "not reset inside a frame time");
    assert_eq!(stats.get(Counter::RadioResets), 0);

    clock.0.set(2_000);
    assert!(poll(runner.as_mut()).is_pending());
    assert!(!chip.borrow().busy_stuck);
    assert_eq!(chip.borrow().mode, Mode::Receiving);
    assert_eq!(stats.get(Counter::RadioResets), 1);

    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(runner.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
}

fn set_rx_attempts(chip: &Rc<RefCell<Chip>>) -> usize {
    chip.borrow()
        .commands
        .iter()
        .filter(|cmd| cmd[0] == 0x82)
        .count()
}

/// A chip that refuses every SetRx is retried on a lengthening backoff,
/// not in a hot loop, and the runner keeps answering transmits and RSSI
/// requests while it waits.
#[test]
fn refused_rx_backs_off_and_keeps_serving_requests() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (lora, channel, control) = fixture(chip.clone());
    let clock = TestClock::default();
    chip.borrow_mut().refuse_rx = true;
    let mut task = core::pin::pin!(device_runner(
        lora,
        channel,
        control,
        8,
        32,
        RxStrategy::Continuous,
        None,
        clock.clone(),
    ));
    control.apply(settings(true));
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 1);

    // Polling again inside the pause does not retry.
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 1);

    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(task.as_mut()).is_pending());
    assert!(matches!(
        poll(core::pin::pin!(channel.tx_done.wait())),
        Poll::Ready((7, Err(TxError::CadTimeout)))
    ));
    {
        let mut rssi = core::pin::pin!(control.sample_rssi());
        assert!(poll(rssi.as_mut()).is_pending());
        assert!(poll(task.as_mut()).is_pending());
        assert_eq!(poll(rssi.as_mut()), Poll::Ready(Err(())));
    }
    assert_eq!(set_rx_attempts(&chip), 1);

    // 10 ms, then 20 ms, then 40 ms between attempts.
    clock.0.set(10);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 2);
    clock.0.set(29);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 2);
    clock.0.set(30);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 3);

    // Once the chip accepts again, the runner is listening and transmits.
    chip.borrow_mut().refuse_rx = false;
    clock.0.set(70);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Receiving);
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(chip.borrow().mode, Mode::Transmitting);
}

/// The fixed-configuration runner answers transmits the same way while a
/// refused SetRx holds it in backoff.
#[test]
fn fixed_runner_refuses_transmits_while_rx_is_refused() {
    let chip = Rc::new(RefCell::new(Chip::default()));
    let (mut lora, channel, _) = fixture(chip.clone());
    let clock = TestClock::default();
    let mdltn = lora
        .create_modulation_params(
            SpreadingFactor::_10,
            Bandwidth::_500KHz,
            CodingRate::_4_5,
            917_500_000,
        )
        .unwrap();
    let rx_pkt = lora
        .create_rx_packet_params(8, false, 255, true, false, &mdltn)
        .unwrap();
    let tx_pkt = lora
        .create_tx_packet_params(32, false, true, false, &mdltn)
        .unwrap();
    chip.borrow_mut().refuse_rx = true;
    let mut task = core::pin::pin!(runner(
        lora,
        channel,
        mdltn,
        rx_pkt,
        tx_pkt,
        22,
        None,
        clock.clone(),
    ));
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 1);
    assert!(channel.tx.try_send(tx_request()).is_ok());
    assert!(poll(task.as_mut()).is_pending());
    assert!(matches!(
        poll(core::pin::pin!(channel.tx_done.wait())),
        Poll::Ready((7, Err(TxError::CadTimeout)))
    ));
    assert_eq!(set_rx_attempts(&chip), 1);
    clock.0.set(10);
    assert!(poll(task.as_mut()).is_pending());
    assert_eq!(set_rx_attempts(&chip), 2);
}
