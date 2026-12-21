use crate::{input::*, power::*, rtc};
use embedded_hal::i2c::{ErrorKind, ErrorType};
use embedded_hal_async::i2c::{I2c, Operation};
use std::{collections::VecDeque, vec, vec::Vec};

#[derive(Debug)]
enum Op {
    Write(u8, Vec<u8>),
    Read(u8, Vec<u8>, Vec<u8>),
    FailedWrite(u8, Vec<u8>),
    FailedRead(u8, Vec<u8>),
}
struct Bus(VecDeque<Op>);
impl ErrorType for Bus {
    type Error = ErrorKind;
}
impl I2c for Bus {
    async fn transaction(
        &mut self,
        address: u8,
        ops: &mut [Operation<'_>],
    ) -> Result<(), Self::Error> {
        match (self.0.pop_front().expect("unexpected bus transaction"), ops) {
            (Op::Write(a, expected), [Operation::Write(actual)]) => {
                assert_eq!(a, address);
                assert_eq!(&expected, actual);
            }
            (Op::Read(a, reg, value), [Operation::Write(actual), Operation::Read(out)]) => {
                assert_eq!(a, address);
                assert_eq!(&reg, actual);
                out.copy_from_slice(&value);
            }
            (Op::FailedWrite(a, expected), [Operation::Write(actual)]) => {
                assert_eq!(a, address);
                assert_eq!(&expected, actual);
                return Err(ErrorKind::Bus);
            }
            (Op::FailedRead(a, expected), [Operation::Write(actual), Operation::Read(_)]) => {
                assert_eq!(a, address);
                assert_eq!(&expected, actual);
                return Err(ErrorKind::Bus);
            }
            other => panic!("unexpected operation: {other:?}"),
        }
        Ok(())
    }
}
impl Drop for Bus {
    fn drop(&mut self) {
        assert!(self.0.is_empty(), "unconsumed expectations");
    }
}

#[test]
fn quadrature_complete_cycles_bounce_and_reversal() {
    let mut q = Quadrature::new(3);
    for state in [1, 3, 1, 0, 1, 0, 2] {
        assert_eq!(q.transition(state), 0);
    }
    assert_eq!(q.transition(3), 1);
    for state in [2, 0, 1] {
        assert_eq!(q.transition(state), 0);
    }
    assert_eq!(q.transition(3), -1);
    // Return before a full detent must not move focus.
    for state in [1, 0, 1, 3] {
        assert_eq!(q.transition(state), 0);
    }
}
#[test]
fn quadrature_invalid_transition_and_partial_start_resynchronize() {
    let mut q = Quadrature::new(0);
    for state in [2, 3, 0, 2, 3] {
        assert_eq!(q.transition(state), 0);
    }
    for _ in 0..1000 {
        for state in [1, 0, 2] {
            assert_eq!(q.transition(state), 0);
        }
        assert_eq!(q.transition(3), 1);
    }
}
#[test]
fn every_wake_phase_discards_the_incomplete_cycle_then_counts_normally() {
    for cycle in [[3, 1, 0, 2, 3], [3, 2, 0, 1, 3]] {
        for phase in 0..4 {
            let mut q = Quadrature::new(cycle[phase]);
            if phase != 0 {
                for &ab in &cycle[phase + 1..] {
                    assert_eq!(q.transition(ab), 0);
                }
            }
            for &ab in &cycle[1..4] {
                assert_eq!(q.transition(ab), 0);
            }
            assert_eq!(q.transition(3), if cycle[1] == 1 { 1 } else { -1 });
        }
    }
}
#[test]
fn keyboard_backspace_uses_one_based_fifo_and_suppresses_repeat() {
    let mut kb = Keyboard::new(Bus(VecDeque::new()));
    let cap = |down| KeyEvent::Modifier {
        modifier: Modifier::Shift,
        down,
    };
    assert_eq!(kb.decode(0x9d), cap(true));
    assert_eq!(kb.decode(0x9d), KeyEvent::Other);
    assert_eq!(kb.decode(0x1d), cap(false));
    assert_eq!(kb.decode(0x1d), KeyEvent::Other);
    assert_eq!(kb.decode(0x80), KeyEvent::Other);
    assert_eq!(kb.decode(0xff), KeyEvent::Other);
    assert_eq!(kb.decode(0x9e), KeyEvent::BackPress);
    assert_eq!(kb.decode(0x9e), KeyEvent::Other);
    assert_eq!(kb.decode(0x1e), KeyEvent::BackRelease);
    assert_eq!(kb.decode(0x9e), KeyEvent::BackPress);
}
/// The FIFO codes for pressing and releasing the key at matrix `position`.
fn tap(kb: &mut Keyboard<Bus>, position: u8) -> KeyEvent {
    let event = kb.decode(0x80 | (position + 1));
    kb.decode(position + 1);
    event
}

#[test]
fn keyboard_reports_keys_with_both_legends() {
    let mut kb = Keyboard::new(Bus(VecDeque::new()));
    let key = |plain, alt| KeyEvent::Key { plain, alt };
    assert_eq!(tap(&mut kb, 0), key('q', Some('1')));
    assert_eq!(tap(&mut kb, 18), key('l', Some('@')));
    assert_eq!(tap(&mut kb, 27), key('m', Some('.')));
    assert_eq!(tap(&mut kb, 13), key('f', Some('-')));
    assert_eq!(tap(&mut kb, 19), KeyEvent::Enter);
    assert_eq!(tap(&mut kb, 30), KeyEvent::Space);
    assert_eq!(tap(&mut kb, 29), KeyEvent::BackPress);
}

#[test]
fn keyboard_reports_modifiers_down_and_up() {
    let mut kb = Keyboard::new(Bus(VecDeque::new()));
    let alt = |down| KeyEvent::Modifier {
        modifier: Modifier::Alt,
        down,
    };
    assert_eq!(kb.decode(0x80 | 21), alt(true));
    // Keys still report both legends; what Alt does is not decided here.
    assert_eq!(
        tap(&mut kb, 0),
        KeyEvent::Key {
            plain: 'q',
            alt: Some('1')
        }
    );
    assert_eq!(kb.decode(21), alt(false));
}

#[test]
fn keyboard_follows_the_key_pressed_last_until_it_goes_up() {
    let mut kb = Keyboard::new(Bus(VecDeque::new()));
    assert_eq!(kb.last_pressed(), 0);
    // q, then w over it: w is the last.
    kb.decode(0x80 | 1);
    kb.decode(0x80 | 2);
    assert_eq!(kb.last_pressed(), 2);
    assert!(kb.is_down(1) && kb.is_down(2));
    // A modifier going down is not a newer key.
    kb.decode(0x80 | 21);
    assert_eq!(kb.last_pressed(), 2);
    kb.decode(21);
    // q going up leaves w the last, and down.
    kb.decode(1);
    assert_eq!(kb.last_pressed(), 2);
    assert!(!kb.is_down(1) && kb.is_down(2));
    kb.decode(2);
    assert!(!kb.is_down(2));
    assert!(!kb.is_down(64));
}

#[test]
fn every_letter_has_an_alt_legend() {
    for letter in 'a'..='z' {
        assert!(alt_legend(letter).is_some(), "{letter}");
    }
    assert_eq!(alt_legend('Q'), Some('1'));
    assert_eq!(alt_legend('1'), None);
}

#[test]
fn keyboard_fifo_overflow_discards_incomplete_gesture() {
    let mut ops = vec![Op::Read(0x34, vec![2], vec![8])];
    for _ in 0..10 {
        ops.push(Op::Read(0x34, vec![4], vec![0x9e]));
    }
    ops.push(Op::Write(0x34, vec![2, 0x1f]));
    let mut kb = Keyboard::new(Bus(ops.into()));
    assert_eq!(
        embassy_futures::block_on(kb.next()).unwrap(),
        Some(KeyEvent::Overflow)
    );
}

#[test]
fn keyboard_irq_housekeeping_is_not_a_press() {
    let mut kb = Keyboard::new(Bus(vec![
        Op::Read(0x34, vec![2], vec![1]),
        Op::Read(0x34, vec![4], vec![0]),
        Op::Write(0x34, vec![2, 1]),
        Op::Read(0x34, vec![3], vec![1]),
    ]
    .into()));
    assert_eq!(
        embassy_futures::block_on(kb.next()).unwrap(),
        Some(KeyEvent::Other)
    );
}
#[test]
fn gauge_diagnostics_preserve_signed_current_capacities_and_voltage_sentinel() {
    let words: [(u8, u16); 7] = [
        (0x0c, (-237i16) as u16),
        (0x10, 900),
        (0x12, 1500),
        (0x3c, 1500),
        (0x30, 65535),
        (0x0a, 0x0208),
        (0x3a, 0x0060),
    ];
    let ops = words
        .into_iter()
        .map(|(reg, value)| Op::Read(0x55, vec![reg], value.to_le_bytes().to_vec()))
        .collect();
    let reading = embassy_futures::block_on(Battery::new(Bus(ops)).diagnostics()).unwrap();
    assert_eq!(
        reading,
        GaugeDiagnostics {
            current_ma: -237,
            remaining_mah: 900,
            full_mah: 1500,
            design_mah: 1500,
            charging_mv: u16::MAX,
            status: 0x0208,
            operation: 0x0060,
        }
    );
}

#[derive(Default)]
struct GaugeDelay(Vec<u32>);
impl embedded_hal_async::delay::DelayNs for GaugeDelay {
    async fn delay_ns(&mut self, ns: u32) {
        self.0.push(ns);
    }
}

fn gauge_word(ops: &mut Vec<Op>, reg: u8, value: u16) {
    ops.push(Op::Read(0x55, vec![reg], value.to_le_bytes().to_vec()));
}

#[test]
fn temperatures_read_both_gauge_channels_fresh_with_bus_free_spacing() {
    let mut ops = Vec::new();
    for (configured, die) in [(2981, 3052), (2992, 3063)] {
        gauge_word(&mut ops, 0x3a, 0);
        gauge_word(&mut ops, 0x06, configured);
        gauge_word(&mut ops, 0x28, die);
    }
    let mut battery = Battery::new(Bus(ops.into()));
    let mut delay = GaugeDelay::default();
    assert_eq!(
        embassy_futures::block_on(battery.sample_temperatures(&mut delay, true)),
        [Some(2981), Some(3052)]
    );
    assert_eq!(
        embassy_futures::block_on(battery.sample_temperatures(&mut delay, true)),
        [Some(2992), Some(3063)]
    );
    assert_eq!(delay.0, vec![100_000; 12]);
}

#[test]
fn temperatures_skip_the_alias_register_when_using_the_internal_sensor() {
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0);
    gauge_word(&mut ops, 0x28, 2981);
    let mut battery = Battery::new(Bus(ops.into()));
    assert_eq!(
        embassy_futures::block_on(battery.sample_temperatures(&mut GaugeDelay::default(), false)),
        [None, Some(2981)]
    );
}

#[test]
fn temperature_source_selection_uses_configuration_not_equal_values() {
    use crate::gauge::has_separate_temperature;
    use umsh_ulcp::battery_gauge_config::Config;
    for (a, b, separate) in [
        (0x0484, 0, false),      // default internal source
        (0x0484, 0xffff, false), // Config B does not select temperature
        (0x8484, 0, true),       // external thermistor
        (0x0584, 0, true),       // host-written temperature
        (0x8584, 0, true),       // WRTEMP takes priority over TEMPS
    ] {
        let mut config = Config::default();
        config.set(1, a).unwrap();
        config.set(2, b).unwrap();
        assert_eq!(has_separate_temperature(&config), separate);
    }
    // Independent sources must both survive even when their values coincide.
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0);
    gauge_word(&mut ops, 0x06, 2981);
    gauge_word(&mut ops, 0x28, 2981);
    let mut battery = Battery::new(Bus(ops.into()));
    assert_eq!(
        embassy_futures::block_on(battery.sample_temperatures(&mut GaugeDelay::default(), true)),
        [Some(2981), Some(2981)]
    );
}

#[test]
fn temperatures_preserve_slots_on_independent_failures_and_unknowns() {
    for (first, second, expected) in [
        (None, Some(3021), [None, Some(3021)]),
        (Some(2981), None, [Some(2981), None]),
        (None, None, [None, None]),
        (Some(u16::MAX), Some(0), [None, Some(0)]),
    ] {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, 0);
        for (reg, value) in [(0x06, first), (0x28, second)] {
            match value {
                Some(value) => gauge_word(&mut ops, reg, value),
                None => ops.push(Op::FailedRead(0x55, vec![reg])),
            }
        }
        assert_eq!(
            embassy_futures::block_on(
                Battery::new(Bus(ops.into())).sample_temperatures(&mut GaugeDelay::default(), true)
            ),
            expected
        );
    }
}

#[test]
fn temperatures_do_not_access_gauge_during_cfgupdate_or_unknown_state() {
    for op in [
        Op::Read(
            0x55,
            vec![0x3a],
            crate::gauge::CONFIG_UPDATE.to_le_bytes().to_vec(),
        ),
        Op::FailedRead(0x55, vec![0x3a]),
    ] {
        let mut delay = GaugeDelay::default();
        assert_eq!(
            embassy_futures::block_on(
                Battery::new(Bus([op].into())).sample_temperatures(&mut delay, true)
            ),
            [None; 2]
        );
        assert_eq!(delay.0, vec![100_000; 2]);
    }
}

#[test]
fn battery_group_selects_dependencies_and_preserves_independent_failures() {
    use umsh_ulcp::{
        Status,
        battery_diagnostics::{Fields, Value},
        ids::prop,
    };
    let keys = [
        prop::BATTERY_CURRENT,
        prop::BATTERY_EXT_POWER_PRESENT,
        prop::BATTERY_FULL_CAPACITY,
        prop::BATTERY_PRESENT,
        prop::BATTERY_GAUGE_FULL,
        prop::BATTERY_GAUGE_STATUS,
        prop::BATTERY_GAUGE_INITIALIZED,
        prop::BATTERY_GAUGE_OPERATION_STATUS,
    ];
    let fields = keys.into_iter().fold(Fields::NONE, |fields, key| {
        fields.union(Fields::for_key(key))
    });
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0xa6);
    ops.push(Op::Read(0x6b, vec![0x11], vec![0x80]));
    gauge_word(&mut ops, 0x0a, 0x208);
    ops.push(Op::FailedRead(0x55, vec![0x0c]));
    gauge_word(&mut ops, 0x12, 1500);
    let mut delay = GaugeDelay::default();
    let sample =
        embassy_futures::block_on(Battery::new(Bus(ops.into())).sample(fields, &mut delay))
            .unwrap();
    assert_eq!(sample.get(prop::BATTERY_CURRENT), Err(Status::FAILURE));
    assert_eq!(
        sample.get(prop::BATTERY_FULL_CAPACITY),
        Ok(Some(Value::Unsigned(1500)))
    );
    assert_eq!(
        sample.get(prop::BATTERY_EXT_POWER_PRESENT),
        Ok(Some(Value::Bool(true)))
    );
    assert_eq!(
        sample.get(prop::BATTERY_GAUGE_FULL),
        Ok(Some(Value::Bool(true)))
    );
    assert_eq!(
        sample.get(prop::BATTERY_GAUGE_OPERATION_STATUS),
        Ok(Some(Value::Unsigned(0xa6)))
    );
    assert!(delay.0.iter().all(|&delay| delay >= 100_000));
}

#[test]
fn battery_group_external_power_checks_configuration_before_reading_charger() {
    use umsh_ulcp::{
        battery_diagnostics::{Fields, Value},
        ids::prop,
    };
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0x22);
    ops.push(Op::Read(0x6b, vec![0x11], vec![0]));
    let sample = embassy_futures::block_on(Battery::new(Bus(ops.into())).sample(
        Fields::for_key(prop::BATTERY_EXT_POWER_PRESENT),
        &mut GaugeDelay::default(),
    ))
    .unwrap();
    assert_eq!(
        sample.get(prop::BATTERY_EXT_POWER_PRESENT),
        Ok(Some(Value::Bool(false)))
    );
}

#[test]
fn live_gauge_telemetry_reads_only_standard_commands_and_fails_as_one_property() {
    use umsh_ulcp::{
        Status, battery_diagnostics::Fields, battery_gauge_telemetry::FIELDS, ids::prop,
    };
    // Success and each possible read failure. No unlock or other writes, and
    // earlier scalar successes remain available if a telemetry read fails.
    for failed in 0..=FIELDS.len() {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, 0x22);
        ops.push(Op::Read(0x6b, vec![0x11], vec![0x80]));
        for (i, field) in FIELDS.iter().enumerate() {
            if i == failed {
                ops.push(Op::FailedRead(0x55, vec![field.register]));
                break;
            }
            gauge_word(&mut ops, field.register, 65535 - i as u16);
        }
        let mut delay = GaugeDelay::default();
        let sample = embassy_futures::block_on(Battery::new(Bus(ops.into())).sample(
            Fields::GAUGE_TELEMETRY.union(Fields::for_key(prop::BATTERY_EXT_POWER_PRESENT)),
            &mut delay,
        ))
        .unwrap();
        assert_eq!(
            sample.get(prop::BATTERY_EXT_POWER_PRESENT),
            Ok(Some(umsh_ulcp::battery_diagnostics::Value::Bool(true)))
        );
        if failed == FIELDS.len() {
            let sample = sample.gauge_telemetry.unwrap();
            assert_eq!(sample.raw[0], 65535);
            assert_eq!(sample.value(0), -1);
            assert_eq!(sample.value(3), -4);
            assert_eq!(sample.raw[11], 65524);
        } else {
            assert_eq!(sample.gauge_telemetry, Err(Status::FAILURE));
        }
        assert!(delay.0.iter().all(|&ns| ns == 100_000));
    }
}

#[test]
fn battery_group_initializing_gauge_has_no_capacity_estimate() {
    use umsh_ulcp::{
        battery_diagnostics::{Fields, Value},
        ids::prop,
    };
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 6);
    gauge_word(&mut ops, 0x0a, 8);
    let sample = embassy_futures::block_on(
        Battery::new(Bus(ops.into())).sample(
            Fields::for_key(prop::BATTERY_FULL_CAPACITY)
                .union(Fields::for_key(prop::BATTERY_GAUGE_INITIALIZED)),
            &mut GaugeDelay::default(),
        ),
    )
    .unwrap();
    assert_eq!(sample.get(prop::BATTERY_FULL_CAPACITY), Ok(None));
    assert_eq!(
        sample.get(prop::BATTERY_GAUGE_INITIALIZED),
        Ok(Some(Value::Bool(false)))
    );
}

fn gauge_command(ops: &mut Vec<Op>, command: u16) {
    let [lo, hi] = command.to_le_bytes();
    ops.push(Op::Write(0x55, vec![0, lo]));
    ops.push(Op::Write(0x55, vec![1, hi]));
}

fn inspection_block(ops: &mut Vec<Op>, address: u16, bad_checksum: bool) {
    let [lo, hi] = address.to_le_bytes();
    ops.push(Op::Write(0x55, vec![0x3e, lo]));
    ops.push(Op::Write(0x55, vec![0x3f, hi]));
    let mut block = vec![0; 35];
    block[..2].copy_from_slice(&[lo, hi]);
    // Known independent fixture at 0x929A: ID, CEDV, FCC and design.
    if address == 0x929a {
        block[2..9].copy_from_slice(&[0, 0x10, 0x2a, 5, 0x5c, 5, 0xdc]);
    }
    if address == 0x91fb {
        // Taper current at 0x9201, BE 220 mA.
        block[8..10].copy_from_slice(&[0, 220]);
    }
    block[34] = !block[..34].iter().copied().fold(0u8, u8::wrapping_add);
    if bad_checksum {
        block[34] ^= 1;
    }
    ops.push(Op::Read(0x55, vec![0x3e], block));
}

fn inspection_unseal(ops: &mut Vec<Op>) {
    gauge_command(ops, 0x0414);
    gauge_command(ops, 0x3672);
    gauge_word(ops, 0x3a, 4);
}

#[test]
fn full_access_startup_changes_only_security_and_leaves_gauging_running() {
    for security in [2, 4, 6] {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, security | 0x20);
        if security == 6 {
            inspection_unseal(&mut ops);
        }
        if security != 2 {
            gauge_command(&mut ops, 0xffff);
            gauge_command(&mut ops, 0xffff);
            gauge_word(&mut ops, 0x3a, 2 | 0x20);
        }
        let mut delay = GaugeDelay::default();
        embassy_futures::block_on(crate::gauge::enable_full_access(
            &mut Bus(ops.into()),
            &mut delay,
        ))
        .unwrap();
        assert_eq!(
            delay.0.iter().filter(|&&ns| ns == 4_000_000_000).count(),
            match security {
                6 => 2,
                4 => 1,
                _ => 0,
            }
        );
    }
}

#[test]
fn full_access_preserves_host_configuration_and_reports_unlock_failure() {
    for (operation, error) in [
        (0x402, crate::gauge::ConfigError::ConfigurationBusy),
        (0, crate::gauge::ConfigError::InvalidSecurity),
    ] {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, operation);
        assert_eq!(
            embassy_futures::block_on(crate::gauge::enable_full_access(
                &mut Bus(ops.into()),
                &mut GaugeDelay::default(),
            )),
            Err(error)
        );
    }
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 4);
    ops.push(Op::FailedWrite(0x55, vec![0, 0xff]));
    assert_eq!(
        embassy_futures::block_on(crate::gauge::enable_full_access(
            &mut Bus(ops.into()),
            &mut GaugeDelay::default(),
        )),
        Err(crate::gauge::ConfigError::Bus(ErrorKind::Bus))
    );
}

#[test]
fn startup_exits_configuration_without_reinitialization_and_bounds_wait() {
    for active in [false, true] {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, if active { 0x422 } else { 0x22 });
        if active {
            gauge_command(&mut ops, 0x0092);
            gauge_word(&mut ops, 0x3a, 0x422);
            gauge_word(&mut ops, 0x3a, 0x22);
        }
        embassy_futures::block_on(crate::gauge::exit_configuration_update(
            &mut Bus(ops.into()),
            &mut GaugeDelay::default(),
        ))
        .unwrap();
    }
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0x422);
    gauge_command(&mut ops, 0x0092);
    for _ in 0..6 {
        gauge_word(&mut ops, 0x3a, 0x422);
    }
    assert_eq!(
        embassy_futures::block_on(crate::gauge::exit_configuration_update(
            &mut Bus(ops.into()),
            &mut GaugeDelay::default(),
        )),
        Err(crate::gauge::ConfigError::Timeout {
            mask: 0x400,
            expected: 0,
            status: 0x422,
            seen: [0x422; 6],
        })
    );
}

#[test]
fn battery_sampling_stops_at_configuration_mode_or_status_read_failure() {
    use umsh_ulcp::{Status, battery_diagnostics::Fields};
    for fields in [
        Fields::SNAPSHOT,
        Fields::ALL,
        Fields::GAUGE_CONFIG,
        Fields::GAUGE_TELEMETRY,
    ] {
        for failed in [false, true] {
            let mut ops = Vec::new();
            if failed {
                ops.push(Op::FailedRead(0x55, vec![0x3a]));
            } else {
                gauge_word(&mut ops, 0x3a, 0x422);
            }
            // No charger access, data-window access, or automatic exit allowed.
            let result = embassy_futures::block_on(
                Battery::new(Bus(ops.into())).sample(fields, &mut GaugeDelay::default()),
            );
            assert_eq!(
                result.unwrap_err(),
                if failed {
                    Status::FAILURE
                } else {
                    Status::BUSY
                }
            );
        }
    }
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0x422);
    let reading = embassy_futures::block_on(Battery::new(Bus(ops.into())).read()).unwrap();
    assert_eq!(reading.voltage_mv, None);
}

#[test]
fn idle_snapshot_resumes_after_host_exits_configuration_without_extra_diagnostics() {
    use umsh_ulcp::Status;
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0x422);
    gauge_word(&mut ops, 0x3a, 0x22);
    ops.push(Op::Read(0x6b, vec![0x0b], vec![0]));
    ops.push(Op::Read(0x6b, vec![0x11], vec![0]));
    gauge_word(&mut ops, 0x0a, 8);
    gauge_word(&mut ops, 8, 3800);
    gauge_word(&mut ops, 0x2c, 60);
    let mut battery = Battery::new(Bus(ops.into()));
    let mut delay = GaugeDelay::default();
    assert_eq!(
        embassy_futures::block_on(battery.sample(battery_poll_fields(false), &mut delay))
            .unwrap_err(),
        Status::BUSY
    );
    let sample = embassy_futures::block_on(battery.sample(battery_poll_fields(false), &mut delay))
        .unwrap()
        .snapshot
        .unwrap();
    assert_eq!(sample.voltage_mv, Some(3800));
    assert_eq!(sample.level_percent, Some(60));
}

#[test]
fn inspection_reads_ram_preserves_access_and_never_writes_parameters() {
    use umsh_ulcp::battery_gauge_config::FIELDS;
    for field in FIELDS {
        assert_eq!(
            crate::gauge::CONFIG_BLOCKS
                .iter()
                .filter(|&&(base, len)| field.address >= base
                    && usize::from(field.address - base) + field.width <= len)
                .count(),
            1
        );
    }
    for security in [2, 4, 6] {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, security | 0x20);
        // FULL_ACCESS for the calibration block: taken from sealed or
        // unsealed, and the gauge sealed after.
        if security != 2 {
            gauge_word(&mut ops, 0x3a, security | 0x20);
        }
        if security == 6 {
            inspection_unseal(&mut ops);
        }
        if security != 2 {
            gauge_command(&mut ops, 0xffff);
            gauge_command(&mut ops, 0xffff);
            gauge_word(&mut ops, 0x3a, 2);
        }
        for (address, _) in crate::gauge::CONFIG_BLOCKS {
            inspection_block(&mut ops, address, false);
        }
        if security != 2 {
            gauge_command(&mut ops, 0x0030);
            gauge_word(&mut ops, 0x3a, 6);
        }
        let mut delay = GaugeDelay::default();
        let result = embassy_futures::block_on(crate::gauge::inspect_configuration(
            &mut Bus(ops.into()),
            &mut delay,
        ))
        .unwrap();
        assert_eq!(
            delay.0.iter().filter(|&&ns| ns == 4_000_000_000).count(),
            match security {
                6 => 2,
                4 => 1,
                _ => 0,
            }
        );
        assert_eq!(
            [result.value(3), result.value(4), result.value(5)],
            [0x102a, 1372, 1500]
        );
        assert_eq!(result.taper_current_ma(), 220);
    }
}

#[test]
fn inspection_reseals_after_any_block_failure_or_interrupted_unseal() {
    for failed in 0..crate::gauge::CONFIG_BLOCKS.len() {
        let mut ops = Vec::new();
        gauge_word(&mut ops, 0x3a, 6);
        gauge_word(&mut ops, 0x3a, 6);
        inspection_unseal(&mut ops);
        gauge_command(&mut ops, 0xffff);
        gauge_command(&mut ops, 0xffff);
        gauge_word(&mut ops, 0x3a, 2);
        for (i, (address, _)) in crate::gauge::CONFIG_BLOCKS
            .into_iter()
            .enumerate()
            .take(failed + 1)
        {
            inspection_block(&mut ops, address, i == failed);
        }
        gauge_command(&mut ops, 0x0030);
        gauge_word(&mut ops, 0x3a, 6);
        assert!(matches!(
            embassy_futures::block_on(crate::gauge::inspect_configuration(
                &mut Bus(ops.into()),
                &mut GaugeDelay::default()
            )),
            Err(crate::gauge::ConfigError::InvalidBlock { .. })
        ));
    }
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 6);
    gauge_word(&mut ops, 0x3a, 6);
    ops.push(Op::FailedWrite(0x55, vec![0, 0x14]));
    gauge_command(&mut ops, 0x0030);
    gauge_word(&mut ops, 0x3a, 6);
    assert_eq!(
        embassy_futures::block_on(crate::gauge::inspect_configuration(
            &mut Bus(ops.into()),
            &mut GaugeDelay::default()
        )),
        Err(crate::gauge::ConfigError::Bus(ErrorKind::Bus))
    );
}

#[test]
fn inspection_does_not_exit_existing_configuration_mode() {
    let mut ops = Vec::new();
    gauge_word(&mut ops, 0x3a, 0x402);
    assert_eq!(
        embassy_futures::block_on(crate::gauge::inspect_configuration(
            &mut Bus(ops.into()),
            &mut GaugeDelay::default()
        )),
        Err(crate::gauge::ConfigError::ConfigurationBusy)
    );
}

#[test]
fn termination_margin_rounds_down_without_overflow_or_unrepresentable_minimum() {
    use crate::power::termination_limit_code;
    for (taper, expected) in [
        (0, None),
        (85, None),
        (86, Some(0)),
        (100, Some(0)),
        (220, Some(1)),
        (256, Some(2)),
        (65535, Some(15)),
    ] {
        assert_eq!(termination_limit_code(taper), expected);
    }
    for taper in 86..=u16::MAX {
        let current = 64 * (u32::from(termination_limit_code(taper).unwrap()) + 1);
        assert!(current * 4 <= u32::from(taper) * 3);
    }
}

/// The bus operations of a [`Battery::hold_charge_limits`] that finds REG04–07
/// at `registers` and holds `limits`, every write read back as made.
fn hold_ops(registers: [u8; 4], limits: ChargeLimits) -> (Vec<Op>, bool) {
    let [current, cutoff, voltage, watchdog] = registers;
    let mut ops = Vec::new();
    let mut lost = false;
    let mut settle = |ops: &mut Vec<Op>, register: u8, old: u8, held: u8| {
        ops.push(Op::Read(0x6b, vec![register], vec![old]));
        if old != held {
            ops.push(Op::Write(0x6b, vec![register, held]));
            lost = true;
        }
        ops.push(Op::Read(0x6b, vec![register], vec![held]));
    };
    settle(&mut ops, 7, watchdog, watchdog & !0x30);
    settle(&mut ops, 4, current, charge_current_register(current));
    settle(
        &mut ops,
        6,
        voltage,
        charge_voltage_register(voltage, limits.voltage_mv),
    );
    if let Some(code) = limits.taper_ma.and_then(termination_limit_code) {
        settle(&mut ops, 5, cutoff, (cutoff & 0xf0) | code);
    }
    (ops, lost)
}

fn hold(ops: Vec<Op>, limits: ChargeLimits) -> Result<bool, ChargerError<ErrorKind>> {
    embassy_futures::block_on(Battery::new(Bus(ops.into())).hold_charge_limits(limits))
}

const FULL: ChargeLimits = ChargeLimits {
    voltage_mv: 4192,
    taper_ma: Some(100),
};
const LONGER: ChargeLimits = ChargeLimits {
    voltage_mv: 4096,
    taper_ma: Some(220),
};

#[test]
fn charge_limits_are_held_with_the_watchdog_disabled_first() {
    // REG04 0x0b is 704 mA; 0x20 is the chip's 2048 mA reset default.
    // REG06 0x5a is 4192 mV; 0x5e is the 4208 mV reset default; 0x42 is
    // 4096 mV. REG05 0x10 is a 64 mA cutoff, 0x11 128 mA, 0x13 the 256 mA
    // reset default. EN_PUMPX (REG04 bit 7) and BATLOWV/VRECHG (REG06 bits
    // 1:0) are kept, and a settled charger costs no writes.
    for (limits, watchdog, current, cutoff, voltage, restored) in [
        (FULL, 0x9d, 0x20, 0x13, 0x5e, true),
        (FULL, 0x8d, 0x20, 0x10, 0x5a, true),
        (FULL, 0x9d, 0x0b, 0x10, 0x5a, true),
        (FULL, 0x8d, 0xa0, 0x10, 0x5a, true),
        (FULL, 0x8d, 0x0b, 0x10, 0x5e, true),
        (FULL, 0x8d, 0x0b, 0x10, 0x5b, false),
        (FULL, 0x8d, 0x0b, 0x10, 0x5a, false),
        (LONGER, 0x8d, 0x0b, 0x11, 0x5a, true),
        (LONGER, 0x8d, 0x0b, 0x11, 0x42, false),
        (LONGER, 0x9d, 0x20, 0x13, 0x5e, true),
    ] {
        let (ops, lost) = hold_ops([current, cutoff, voltage, watchdog], limits);
        assert_eq!(lost, restored);
        assert_eq!(hold(ops, limits), Ok(restored));
        let expected = charge_current_register(current);
        assert_eq!(expected & 0x7f, 0x0b);
        assert_eq!(expected & 0x80, current & 0x80);
        let held = charge_voltage_register(voltage, limits.voltage_mv);
        assert_eq!(held & 0xfc, if limits == FULL { 0x58 } else { 0x40 });
        assert_eq!(held & 0x03, voltage & 0x03);
    }
}

#[test]
fn charge_limits_are_not_claimed_when_readback_disagrees() {
    let ops = vec![
        Op::Read(0x6b, vec![7], vec![0x8d]),
        Op::Read(0x6b, vec![7], vec![0x8d]),
        Op::Read(0x6b, vec![4], vec![0x20]),
        Op::Write(0x6b, vec![4, 0x0b]),
        Op::Read(0x6b, vec![4], vec![0x20]),
    ];
    assert_eq!(
        hold(ops, FULL),
        Err(ChargerError::Verify {
            register: 4,
            expected: 0x0b,
            actual: 0x20
        })
    );
}

#[test]
fn the_cutoff_is_set_from_the_taper_either_way_and_read_back() {
    // IPRECHG (REG05 high nibble) is kept.
    for (limits, old, held) in [
        (FULL, 0x13, 0x10),
        (FULL, 0x11, 0x10),
        (FULL, 0x10, 0x10),
        (LONGER, 0x13, 0x11),
        // Raised, not only lowered: Full charge's 64 mA to Longer life's.
        (LONGER, 0x10, 0x11),
        (LONGER, 0xa0, 0xa1),
    ] {
        let voltage = charge_voltage_register(0x5a, limits.voltage_mv);
        let (ops, lost) = hold_ops([0x0b, old, voltage, 0x8d], limits);
        assert!(
            ops.iter()
                .any(|op| matches!(op, Op::Read(_, r, v) if r == &[5] && v == &[held]))
        );
        assert_eq!(lost, old != held);
        assert_eq!(hold(ops, limits), Ok(old != held));
    }
}

#[test]
fn an_unknown_or_too_low_taper_leaves_the_cutoff_alone() {
    for taper in [None, Some(0), Some(64), Some(85)] {
        let limits = ChargeLimits {
            voltage_mv: 4192,
            taper_ma: taper,
        };
        let (ops, lost) = hold_ops([0x0b, 0x13, 0x5a, 0x8d], limits);
        assert!(
            !ops.iter()
                .any(|op| matches!(op, Op::Read(_, r, _) if r == &[5]))
        );
        assert!(!lost);
        assert_eq!(hold(ops, limits), Ok(false));
    }
    assert_eq!(ChargeLimits::UNKNOWN.taper_ma, None);
    assert_eq!(ChargeLimits::UNKNOWN.voltage_mv, 4192);
}

#[test]
fn a_cutoff_that_does_not_read_back_is_reported_after_the_voltage_is_held() {
    // REG06 is written and verified before REG05 is touched, so a cutoff
    // that will not settle still leaves the charge voltage limit in force.
    let ops = vec![
        Op::Read(0x6b, vec![7], vec![0x8d]),
        Op::Read(0x6b, vec![7], vec![0x8d]),
        Op::Read(0x6b, vec![4], vec![0x0b]),
        Op::Read(0x6b, vec![4], vec![0x0b]),
        Op::Read(0x6b, vec![6], vec![0x5a]),
        Op::Write(0x6b, vec![6, 0x42]),
        Op::Read(0x6b, vec![6], vec![0x42]),
        Op::Read(0x6b, vec![5], vec![0x12]),
        Op::Write(0x6b, vec![5, 0x11]),
        Op::Read(0x6b, vec![5], vec![0x12]),
    ];
    assert_eq!(
        hold(ops, LONGER),
        Err(ChargerError::Verify {
            register: 5,
            expected: 0x11,
            actual: 0x12
        })
    );
}

#[test]
fn the_charge_voltage_takes_any_step_and_keeps_its_other_bits() {
    // REG06 bits 7:2 are (V - 3840) / 16, rounded down within the range.
    for (voltage, code) in [
        (4192, 22),
        (4096, 16),
        (3840, 0),
        (3800, 0),
        (4100, 16),
        (4848, 63),
        (5000, 63),
    ] {
        for old in [0x5e, 0x5a, 0x03, 0xfd] {
            let held = charge_voltage_register(old, voltage);
            assert_eq!(held >> 2, code, "{voltage}");
            assert_eq!(held & 3, old & 3);
        }
    }
}

#[test]
fn drain_average_waits_an_hour_then_follows_slowly() {
    let minute = 60_000;
    let mut drain = DrainAverage::new();
    assert_eq!(drain.average_ma(), None);
    // The first sample has nothing before it to stand for.
    drain.sample(0, Some(500));
    for t in 1..60 {
        drain.sample(t * minute, Some(if t % 2 == 0 { 20 } else { 40 }));
    }
    assert_eq!(drain.average_ma(), None);
    drain.sample(60 * minute, Some(20));
    assert_eq!(drain.average_ma(), Some(30));
    // Off battery, or unknown: kept.
    drain.sample(61 * minute, None);
    assert_eq!(drain.average_ma(), Some(30));
    // Back on battery ten hours later: the first sample stands for at most
    // five minutes.
    drain.sample(661 * minute, Some(100));
    assert_eq!(drain.average_ma(), Some(35));
    // Twelve hours on: an exponential average, which a ten-minute burst moves
    // by about 10/360 of the difference.
    let mut t = 661;
    for _ in 0..(12 * 60) {
        t += 1;
        drain.sample(t * minute, Some(30));
    }
    assert_eq!(drain.average_ma(), Some(30));
    for _ in 0..10 {
        t += 1;
        drain.sample(t * minute, Some(300));
    }
    let burst = drain.average_ma().unwrap();
    assert!((37..=38).contains(&burst), "{burst}");
    // A lasting change moves it all the way.
    for _ in 0..(48 * 60) {
        t += 1;
        drain.sample(t * minute, Some(10));
    }
    assert_eq!(drain.average_ma(), Some(10));
}

#[test]
fn drain_average_caps_each_samples_weight() {
    let mut drain = DrainAverage::new();
    drain.sample(0, Some(10));
    // Twelve hours between two samples count as five minutes.
    drain.sample(12 * 3_600_000, Some(10));
    assert_eq!(drain.average_ma(), None);
    for i in 1..=11 {
        drain.sample(12 * 3_600_000 + i * 300_000, Some(10));
    }
    assert_eq!(drain.average_ma(), Some(10));
}

#[test]
fn battery_startup_preserves_charge_policy_and_never_configures_gauge() {
    // The strict bus accepts only BATFET reconnection and ADC control. Any
    // access to charge-policy registers or gauge parameters fails this test.
    for (old, connected) in [(0x7c, 0x5c), (0x40, 0x40)] {
        let expected = vec![
            Op::Read(0x6b, vec![9], vec![old]),
            Op::Write(0x6b, vec![9, connected]),
            Op::Read(0x6b, vec![2], vec![0x1d]),
            Op::Write(0x6b, vec![2, 0xdd]),
        ];
        embassy_futures::block_on(Battery::new(Bus(expected.into())).start_telemetry()).unwrap();
    }
}

#[test]
fn power_off_disconnects_immediately_and_preserves_charger_policy() {
    for (old, new) in [(0x5c, 0x74), (0x40, 0x60)] {
        let expected = vec![
            Op::Read(0x6b, vec![9], vec![old]),
            Op::Write(0x6b, vec![9, new]),
        ];
        embassy_futures::block_on(Battery::new(Bus(expected.into())).power_off()).unwrap();
    }
}

#[test]
fn power_off_reports_failed_disconnect_for_retry() {
    let expected = vec![
        Op::Read(0x6b, vec![9], vec![0x44]),
        Op::FailedWrite(0x6b, vec![9, 0x64]),
    ];
    assert!(embassy_futures::block_on(Battery::new(Bus(expected.into())).power_off()).is_err());
}
#[test]
fn battery_unknown_is_not_zero_or_charged() {
    let r = decode_reading(0, true, None);
    assert_eq!((r.voltage_mv, r.percent, r.charge), (None, None, None));
    let r = decode_reading(0x18, true, Some((4000, 8, 75, 0x20)));
    assert_eq!(r.percent, Some(75));
    assert_eq!(r.charge, Some(Charge::NotCharging));
    let r = decode_reading(0x18, true, Some((4100, 8, 100, 0x20)));
    assert_eq!(r.charge, Some(Charge::Charged));
    let r = decode_reading(0, true, Some((4000, 8, 255, 0)));
    assert_eq!((r.percent, r.charge), (None, Some(Charge::NotCharging)));
    assert_eq!(
        decode_reading(0, false, Some((0, 8, 0, 0x20))).voltage_mv,
        None
    );
}
#[test]
fn low_battery_uses_elapsed_time_and_rejects_invalid_or_stale_evidence() {
    let mut policy = LowBattery::default();
    let mut r = decode_reading(0, false, Some((3100, 8, 0, 0x20)));
    // Frequent host reads must not turn ten samples into an early shutdown.
    for now in (0..10_000).step_by(100) {
        assert!(!policy.sample(now, Some(&r)));
    }
    assert!(policy.sample(10_000, Some(&r)));
    for interruption in [None, Some(3200), Some(0), Some(3100)] {
        // Errors, recovered voltage, missing voltage, and USB all break the hold.
        r.voltage_mv = interruption.filter(|v| *v != 0);
        r.vbus = interruption == Some(3100);
        assert!(!policy.sample(11_000, interruption.map(|_| &r)));
        r.voltage_mv = Some(3100);
        r.vbus = false;
        for now in (12_000..22_000).step_by(1000) {
            assert!(!policy.sample(now, Some(&r)));
        }
        assert!(policy.sample(22_000, Some(&r)));
    }
    // A minute without observations is not ten seconds of confirmed low voltage.
    assert!(!policy.sample(82_000, Some(&r)));
    for now in (83_000..92_000).step_by(1000) {
        assert!(!policy.sample(now, Some(&r)));
    }
    assert!(policy.sample(92_000, Some(&r)));
}

#[test]
fn battery_polling_is_minimal_until_lit_visible_low_or_unknown() {
    use BatteryWatch::{Dark, Details, Lit};
    use umsh_ulcp::{battery_diagnostics::Fields, ids::prop};
    let mut r = decode_reading(0, false, Some((4000, 8, 75, 0x20)));
    assert_eq!(battery_poll_interval_ms(Some(&r), Dark), 60_000);
    assert_eq!(battery_poll_interval_ms(Some(&r), Lit), 5000);
    assert_eq!(battery_poll_interval_ms(Some(&r), Details), 1000);
    // Hiding the Battery page immediately restores the lit interval.
    assert_eq!(battery_poll_interval_ms(Some(&r), Lit), 5000);
    r.voltage_mv = Some(3500);
    assert_eq!(battery_poll_interval_ms(Some(&r), Dark), 1000);
    r.vbus = true;
    assert_eq!(battery_poll_interval_ms(Some(&r), Dark), 60_000);
    r.voltage_mv = None;
    assert_eq!(battery_poll_interval_ms(Some(&r), Dark), 1000);
    assert_eq!(battery_poll_interval_ms(None, Dark), 1000);
    assert_eq!(
        battery_poll_fields(false),
        Fields::SNAPSHOT.union(Fields::for_key(prop::BATTERY_EXT_POWER_PRESENT))
    );
    assert_eq!(
        battery_poll_fields(true),
        Fields::ALL.union(Fields::GAUGE_TELEMETRY)
    );
}

#[test]
fn gauge_readout_drops_sentinels_and_keeps_failures_independent() {
    use umsh_ulcp::{
        Status,
        battery_diagnostics::{Sample, Value},
        battery_gauge_telemetry::{FIELDS, Telemetry},
        ids::prop,
    };
    let mut sample = Sample::default();
    sample.set(prop::BATTERY_CURRENT, Ok(Some(Value::Current(-152))));
    sample.set(
        prop::BATTERY_REMAINING_CAPACITY,
        Ok(Some(Value::Unsigned(900))),
    );
    // Not initialized: the gauge withholds it.
    sample.set(prop::BATTERY_FULL_CAPACITY, Ok(None));
    sample.set(
        prop::BATTERY_EXT_POWER_PRESENT,
        Ok(Some(Value::Bool(false))),
    );
    let mut telemetry = Telemetry::default();
    fn put(telemetry: &mut Telemetry, register: u8, raw: u16) {
        let index = FIELDS.iter().position(|f| f.register == register).unwrap();
        telemetry.raw[index] = raw;
    }
    put(&mut telemetry, 0x2a, 41);
    put(&mut telemetry, 0x2e, 94);
    put(&mut telemetry, 0x16, 135);
    put(&mut telemetry, 0x18, u16::MAX);
    put(&mut telemetry, 0x06, 2981);
    sample.gauge_telemetry = Ok(telemetry);

    let readout = GaugeReadout::from_sample(&sample, false);
    assert_eq!(readout.current_ma, Some(-152));
    assert_eq!(readout.remaining_mah, Some(900));
    assert_eq!(readout.full_mah, None);
    assert_eq!(readout.design_mah, None);
    assert_eq!(readout.usb, Some(false));
    assert_eq!(readout.cycles, Some(41));
    assert_eq!(readout.health_percent, Some(94));
    assert_eq!(readout.minutes_to_empty, Some(135));
    assert_eq!(readout.minutes_to_full, None);
    // The die's reading is not the cell's.
    assert_eq!(readout.temperature_dk, None);
    assert_eq!(
        GaugeReadout::from_sample(&sample, true).temperature_dk,
        Some(2981)
    );

    put(&mut telemetry, 0x2e, 101);
    sample.gauge_telemetry = Ok(telemetry);
    assert_eq!(
        GaugeReadout::from_sample(&sample, false).health_percent,
        None
    );

    sample.gauge_telemetry = Err(Status::FAILURE);
    let readout = GaugeReadout::from_sample(&sample, true);
    assert_eq!((readout.cycles, readout.temperature_dk), (None, None));
    assert_eq!(readout.current_ma, Some(-152));
}
#[test]
fn rtc_calendar_and_invalid_oscillator() {
    let leap = [0x59, 0x59, 0x23, 0x29, 4, 2, 0x24];
    let epoch = rtc::decode(&leap).unwrap();
    assert_eq!(rtc::encode(epoch), Some(leap));
    let mut bad = leap;
    bad[0] |= 0x80;
    assert_eq!(rtc::decode(&bad), None);
    bad = leap;
    bad[5] = 0x1a;
    assert_eq!(rtc::decode(&bad), None);
    bad = leap;
    bad[6] = 0x23;
    assert_eq!(rtc::decode(&bad), None);
}

#[test]
fn rtc_retains_time_at_init_and_uses_the_pcf85063_register_layout() {
    let date = [0x59, 0x59, 0x23, 0x29, 4, 2, 0x24];
    let epoch = rtc::decode(&date).unwrap();
    let expected = vec![
        Op::Read(0x51, vec![1], vec![0xa0]),
        Op::Write(0x51, vec![1, 0xa7]),
        Op::Read(0x51, vec![0], vec![0]),
        Op::Read(0x51, vec![4], date.to_vec()),
        Op::Read(0x51, vec![0], vec![1]),
        Op::Write(0x51, vec![0, 0x21]),
        Op::Write(0x51, vec![4, 0x59, 0x59, 0x23, 0x29, 4, 2, 0x24]),
        Op::Read(0x51, vec![0], vec![0x21]),
        Op::Write(0x51, vec![0, 1]),
    ];
    embassy_futures::block_on(async {
        let mut clock = rtc::Pcf85063::new(Bus(expected.into()));
        clock.init().await.unwrap();
        assert_eq!(clock.read().await.unwrap(), Some(epoch));
        clock.write(epoch).await.unwrap();
    });
}

#[test]
fn expander_initialization_and_shutdown_keep_unused_domains_off() {
    struct Delay;
    impl embedded_hal_async::delay::DelayNs for Delay {
        async fn delay_ns(&mut self, _: u32) {}
    }
    let expected = vec![
        Op::Write(0x20, vec![2, 0, 0]),
        Op::Write(0x20, vec![4, 0, 0]),
        Op::Write(0x20, vec![6, 0x40, 0xec]),
        // Keyboard and SD on with the radio, then the keyboard out of reset.
        Op::Write(0x20, vec![2, 8, 0x11]),
        Op::Write(0x20, vec![2, 12, 0x11]),
        Op::Write(0x20, vec![2, 28, 0x11]),
        Op::Write(0x20, vec![2, 31, 0x11]),
        Op::Write(0x20, vec![2, 30, 0x11]),
        Op::Write(0x20, vec![2, 0, 0]),
    ];
    embassy_futures::block_on(async {
        let mut power = Expander::new(Bus(expected.into()));
        power.init(&mut Delay).await.unwrap();
        power.set(GPS_ENABLE, true).await.unwrap();
        power
            .set(HAPTIC_ENABLE | AMPLIFIER_ENABLE, true)
            .await
            .unwrap();
        power.set(HAPTIC_ENABLE, false).await.unwrap();
        power.shutdown().await.unwrap();
        // A GNSS task resuming during shutdown must never re-enable its rail.
        power
            .set(
                GPS_ENABLE | GPS_RESET | HAPTIC_ENABLE | AMPLIFIER_ENABLE,
                true,
            )
            .await
            .unwrap();
    });
}
