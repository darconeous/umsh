"""The Pager gauge profile installer against a simulated BQ27220.

Run from scripts/: python3 -m unittest test_pager_gauge_profile
"""

import contextlib
import copy
import io
import json
import pathlib
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import pager_gauge_profile as g

FIXTURE = json.loads((pathlib.Path(__file__).parent / "pager_gauge_profile_fixture.json").read_text())
# LilyGo factory: the reviewed design capacity, TI's other defaults, and a
# learned capacity that has drifted down.
FACTORY = {"battery_low": 700, "full_capacity": 1372, "fixed_edv0": 3031,
           "fixed_edv1": 3385, "fixed_edv2": 3501, "edv2_hold": 1, "cedv_config": 0x102A}
PROFILE_CHANGES = 6  # Everything in FACTORY but full capacity.


def snapshot_with(values):
    result = copy.deepcopy(FIXTURE["snapshot"])
    for name, value in values.items():
        result["properties"]["battery-gauge-config"]["fields"][name]["value"] = value
    return result


FACTORY_SNAPSHOT = snapshot_with(FACTORY)
INSTALLED = g.fields(FIXTURE["snapshot"])


class Gauge:
    def __init__(self, values=FACTORY, fail=False, corrupt=False, cycles=3):
        self.synced = True
        # INITCOMP and SEALED, the normal state, with BTPINT (bit 7) clear.
        self.op = 0x26
        self.controls = []
        self.commits = 0
        self.cleanup_timeout = 1
        self.deadline = None
        self.fail = fail
        self.corrupt = corrupt
        self.cycles = cycles
        self.staging = bytearray(40)
        self.memory = {}
        for address, hexdata in FIXTURE["blocks"].items():
            block = bytes.fromhex(hexdata)
            self.memory.update({int(address, 16) + i: v for i, v in enumerate(block[2:34])})
        for name, address, width, _ in g.PARAMETERS:
            if name in values:
                for i, byte in enumerate(values[name].to_bytes(width, "big")):
                    self.memory[address + i] = byte
        self.live_fcc = values.get("full_capacity", INSTALLED["full_capacity"])

    def full_access(self):
        self.op = (self.op & ~6) | 2

    def status(self):
        return self.op

    def cycle_count(self):
        return self.cycles

    def control(self, value):
        self.controls.append(value)
        if value == 0x30 and not self.op & 0x400:
            self.op |= 6
        if value == 0x90:
            self.op |= 0x400
        if value in (0x91, 0x92):
            self.op &= ~0x400
        if value == 0x91:
            # What 2026-09-16 observed: reinitializing adopted the seed and
            # reset the count.
            self.live_fcc = int.from_bytes(bytes(self.memory[0x929D + i] for i in range(2)), "big")
            self.cycles = 0

    def wait_status(self, mask, expected):
        g.require(self.op & mask == expected, "simulated status mismatch")
        return self.op

    def block(self, address):
        payload = address.to_bytes(2, "little") + bytes(self.memory.get(address + i, 0) for i in range(32))
        return g.decode_block(address, payload + bytes([255 - (sum(payload) & 255), 36]))

    def byte(self, register, value):
        self.staging[register - 0x3E] = value
        if register == 0x61:
            payload = self.staging[: value - 2]
            if (sum(payload) + self.staging[34]) & 255 != 255:
                raise RuntimeError("simulated silicon rejected checksum")
            address = int.from_bytes(payload[:2], "little")
            for i, v in enumerate(payload[2:]):
                self.memory[address + i] = v
            self.commits += 1
            if self.corrupt and self.commits == 1:
                self.memory[0x9253] ^= 1
            if self.fail and self.commits == 2:
                raise RuntimeError("lost ACK after second commit")

    def snapshot(self):
        result = copy.deepcopy(FIXTURE["snapshot"])
        fields = result["properties"]["battery-gauge-config"]["fields"]
        for name, address, width, _ in g.PARAMETERS:
            fields[name]["value"] = int.from_bytes(bytes(self.memory[address + i] for i in range(width)), "big")
        result["properties"]["battery-full-capacity"]["value"] = self.live_fcc
        return result


def run(fake, changes, reseed=False):
    with tempfile.TemporaryDirectory() as d:
        g.apply(fake, g.fields(FACTORY_SNAPSHOT), changes, pathlib.Path(d), reseed)
        return json.loads((pathlib.Path(d) / "verification.json").read_text())


def failing(fake, changes, error=RuntimeError, regex=None):
    with tempfile.TemporaryDirectory() as d:
        context = unittest.TestCase().assertRaisesRegex(error, regex) if regex else unittest.TestCase().assertRaises(error)
        with context:
            g.apply(fake, g.fields(FACTORY_SNAPSHOT), changes, pathlib.Path(d))
        return json.loads((pathlib.Path(d) / "verification.json").read_text())


class Profile(unittest.TestCase):
    def test_migration_keeps_learned_capacity_and_cycle_count(self):
        changes = g.plan(g.fields(FACTORY_SNAPSHOT))
        self.assertEqual(len(changes), PROFILE_CHANGES)
        self.assertNotIn("full_capacity", [c[0] for c in changes])
        fake = Gauge()
        journal = run(fake, changes)
        self.assertEqual(journal["state"], "verified")
        self.assertEqual(fake.controls, [0x90, 0x92] * PROFILE_CHANGES + [0x30])
        self.assertEqual(journal["final_operation_status"], 0x26)
        self.assertEqual((journal["cycle_count_before"], journal["cycle_count_after"]), (3, 3))
        expected = dict(INSTALLED, full_capacity=FACTORY["full_capacity"])
        self.assertEqual(g.fields(fake.snapshot()), expected)

    def test_reseed_writes_the_seed_and_reinitializes(self):
        changes = g.plan(g.fields(FACTORY_SNAPSHOT), True)
        self.assertEqual(len(changes), PROFILE_CHANGES + 1)
        fake = Gauge()
        journal = run(fake, changes, reseed=True)
        self.assertEqual(fake.controls, [0x90, 0x92] * (PROFILE_CHANGES + 1) + [0x90, 0x91, 0x30])
        self.assertEqual(fake.op & 0x406, 6)
        self.assertEqual(fake.live_fcc, 1500)
        self.assertEqual((journal["cycle_count_before"], journal["cycle_count_after"]), (3, 0))
        self.assertEqual(g.fields(fake.snapshot()), dict(INSTALLED, full_capacity=1500))

    def test_installed_profile_needs_nothing_and_keeps_learning(self):
        values = dict(INSTALLED, full_capacity=1523)
        self.assertEqual(g.plan(values), [])
        self.assertEqual([p[0] for p in g.plan(values, True)], ["full_capacity"])

    def test_either_charge_modes_voltage_is_accepted_and_kept(self):
        for voltage in (4200, 4096):
            values = dict(g.fields(FACTORY_SNAPSHOT), charging_voltage=voltage)
            self.assertNotIn("charging_voltage", [p[0] for p in g.plan(values)])
        values = dict(g.fields(FACTORY_SNAPSHOT), charging_voltage=4100)
        with self.assertRaisesRegex(RuntimeError, "charging_voltage"):
            g.plan(values)

    def test_power_on_defaults_are_recognized(self):
        values = dict(g.fields(FACTORY_SNAPSHOT), design_capacity=3000, full_capacity=3000)
        names = [p[0] for p in g.plan(values)]
        self.assertIn("design_capacity", names)
        self.assertNotIn("full_capacity", names)

    def test_unknown_flags_and_profile_rejected(self):
        for key, value in [("cedv_config", 0x2222), ("battery_id", 1), ("reserve_capacity", 100)]:
            values = dict(g.fields(FACTORY_SNAPSHOT), **{key: value})
            with self.assertRaises(RuntimeError):
                g.plan(values)

    def test_failed_ack_cleanup_without_retry_or_reinit(self):
        fake = Gauge(fail=True)
        journal = failing(fake, g.plan(g.fields(FACTORY_SNAPSHOT)), regex="lost ACK")
        self.assertEqual(journal["state"], "failed")
        self.assertEqual(journal["attempted"], ["battery_low", "fixed_edv0"])
        self.assertEqual(journal["verified"], ["battery_low"])
        self.assertIn("cleanup_status", journal)
        self.assertEqual(fake.commits, 2)
        self.assertEqual(fake.controls, [0x90, 0x92, 0x90, 0x92, 0x30])
        self.assertEqual(journal["sealed_status"] & 0x406, 6)

    def test_neighbor_corruption_is_caught(self):
        fake = Gauge(corrupt=True)
        failing(fake, g.plan(g.fields(FACTORY_SNAPSHOT)), regex="Neighboring RAM")
        self.assertNotIn(0x91, fake.controls)

    def test_seal_is_idempotent_and_never_during_a_session(self):
        fake = Gauge()
        self.assertEqual(g.seal(fake), 0x26)
        self.assertEqual(fake.controls, [])
        fake.op = 0x22
        self.assertEqual(g.seal(fake), 0x26)
        self.assertEqual(fake.controls, [0x30])
        fake.op = 0x422
        with self.assertRaisesRegex(RuntimeError, "not sealing"):
            g.seal(fake)
        self.assertEqual(fake.controls, [0x30])

    def test_bad_checksum(self):
        block = bytearray(Gauge().block(0x9251))
        block[10] ^= 1
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            g.decode_block(0x9251, bytes(block))

    def test_drop_during_commit_is_journaled_even_if_cleanup_cannot_reach_device(self):
        class Dropped(Gauge):
            def byte(self, register, value):
                try:
                    super().byte(register, value)
                except RuntimeError:
                    self.synced = False
                    raise

            def wait_prompt(self, timeout):
                raise ConnectionError("link gone")

        fake = Dropped(fail=True)
        journal = failing(fake, g.plan(g.fields(FACTORY_SNAPSHOT)), regex="lost ACK")
        self.assertEqual(journal["cleanup"], "unconfirmed")
        self.assertNotIn(0x30, fake.controls)
        self.assertEqual(journal["verified"], ["battery_low"])
        self.assertEqual(fake.commits, 2)

    def test_late_ack_is_drained_before_cleanup(self):
        class Late(Gauge):
            recovered = False

            def byte(self, register, value):
                try:
                    super().byte(register, value)
                except RuntimeError:
                    self.synced = False
                    raise

            def wait_prompt(self, timeout):
                self.recovered = True
                self.synced = True

            def status(self):
                g.require(self.synced, "cleanup sent before synchronization")
                return super().status()

        fake = Late(fail=True)
        journal = failing(fake, g.plan(g.fields(FACTORY_SNAPSHOT)))
        self.assertTrue(fake.recovered)
        self.assertEqual(journal["cleanup"], "confirmed_outside_cfgupdate")

    def test_lost_reinit_ack_does_not_claim_reinit_was_prevented(self):
        class LostExit(Gauge):
            def control(self, value):
                super().control(value)
                if value == 0x91:
                    raise TimeoutError("lost reinit ACK")

        fake = LostExit()
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(TimeoutError):
                g.apply(fake, g.fields(FACTORY_SNAPSHOT), g.plan(g.fields(FACTORY_SNAPSHOT), True),
                        pathlib.Path(d), True)
            journal = json.loads((pathlib.Path(d) / "verification.json").read_text())
        self.assertTrue(journal["reinitialization_attempted"])
        self.assertEqual(journal["cleanup"], "confirmed_outside_cfgupdate")
        # Already out; no redundant exit, then sealed.
        self.assertEqual(fake.controls[-2:], [0x91, 0x30])

    def test_uncertain_entry_is_cleaned_up_without_parameter_writes(self):
        class LostEntry(Gauge):
            def control(self, value):
                super().control(value)
                if value == 0x90:
                    raise TimeoutError("entry ACK lost")

        fake = LostEntry()
        journal = failing(fake, g.plan(g.fields(FACTORY_SNAPSHOT)), TimeoutError, "entry ACK")
        self.assertEqual(fake.controls, [0x90, 0x92, 0x30])
        self.assertEqual(fake.commits, 0)
        self.assertEqual(journal["cleanup"], "confirmed_outside_cfgupdate")

    def test_interrupt_during_commit_runs_cleanup_and_preserves_journal(self):
        class Interrupted(Gauge):
            def byte(self, register, value):
                super().byte(register, value)
                if register == 0x61:
                    raise KeyboardInterrupt()

        fake = Interrupted()
        journal = failing(fake, g.plan(g.fields(FACTORY_SNAPSHOT)), KeyboardInterrupt)
        self.assertEqual(journal["error"], "KeyboardInterrupt")
        self.assertEqual(journal["cleanup"], "confirmed_outside_cfgupdate")
        self.assertEqual(fake.commits, 1)

    def test_slow_mesh_total_can_exceed_one_hardware_window(self):
        clock = [0.0]

        class Slow(Gauge):
            def tick(self, seconds=3):
                clock[0] += seconds
                if self.deadline is not None:
                    g.require(clock[0] < self.deadline, "session exceeded deadline")

            def byte(self, *args):
                self.tick()
                return super().byte(*args)

            def block(self, *args):
                self.tick(9)
                return super().block(*args)

            def control(self, *args):
                self.tick(8)
                return super().control(*args)

            def wait_status(self, *args):
                self.tick()
                return super().wait_status(*args)

        fake = Slow()
        with patch.object(g.time, "monotonic", lambda: clock[0]):
            run(fake, g.plan(g.fields(FACTORY_SNAPSHOT)))
        self.assertGreater(clock[0], 240)
        self.assertEqual(fake.commits, PROFILE_CHANGES)


# Exercise the real PTY/Link code with a subprocess, without hardware.
FAKE_CLI = """
import sys, time
prompt = "Test Pager (mesh)> "
sys.stdout.write(prompt); sys.stdout.flush()
for line in sys.stdin:
    command = line.strip()
    if command == 'exit': break
    if command == 'drop': sys.exit(7)
    if command == 'fragment':
        sys.stdout.write('ok\\n' + prompt[:-3]); sys.stdout.flush()
        time.sleep(.15)
        sys.stdout.write(prompt[-3:]); sys.stdout.flush()
        continue
    if command == 'slow': time.sleep(.15)
    if command == 'wrong-target':
        sys.stdout.write('Relay (serial)> '); sys.stdout.flush()
        continue
    if command == 'error':
        sys.stdout.write('command failed\\n\u274c ' + prompt); sys.stdout.flush()
        continue
    sys.stdout.write('ok\\n' + prompt); sys.stdout.flush()
"""


class Transport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = pathlib.Path(self.temp.name)
        exe = self.directory / "fake-umshctl"
        exe.write_text("#!" + sys.executable + "\n" + FAKE_CLI)
        exe.chmod(0o755)
        self.args = g.parse_args(["--lan", "--node", "test-key", "--umshctl", str(exe),
                                  "--connect-timeout", "2", "--command-timeout", ".05"])
        self.link = g.Link(self.args, self.directory)

    def tearDown(self):
        self.link.close()
        self.temp.cleanup()

    def test_fragmented_late_response_preserves_buffer(self):
        with self.assertRaises(TimeoutError):
            self.link.command("fragment")
        self.assertFalse(self.link.synced)
        self.assertIn("ok", self.link.wait_prompt(1))
        self.assertTrue(self.link.synced)
        self.assertIn("ok", self.link.command("next"))
        transcript = (self.directory / "transcript.txt").read_text()
        self.assertEqual(transcript.count("] fragment\n"), 1)

    def test_process_death_detected(self):
        with self.assertRaises(ConnectionError):
            self.link.command("drop")
        self.assertFalse(self.link.synced)

    def test_relay_fallback_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "transport"):
            self.link.command("wrong-target")
        self.assertFalse(self.link.synced)

    def test_error_prompt_recovers_for_cleanup(self):
        with self.assertRaises(RuntimeError):
            self.link.command("error")
        self.assertTrue(self.link.synced)
        self.assertIn("ok", self.link.command("next"))

    def test_config_deadline_caps_long_command_wait_and_blocks_next_write(self):
        self.link.command_timeout = 10
        self.link.deadline = time.monotonic() + 0.05
        with self.assertRaises(TimeoutError):
            self.link.command("slow")
        self.link.wait_prompt(1)
        with self.assertRaisesRegex(TimeoutError, "no further command"):
            self.link.command("must-not-send")
        self.assertNotIn("must-not-send", (self.directory / "transcript.txt").read_text())

    def test_cleanup_deadline_is_total_budget(self):
        self.link.deadline = time.monotonic() + 0.05
        self.link.command_timeout = 240
        with self.assertRaises(TimeoutError):
            self.link.command("slow")
        self.assertFalse(self.link.synced)


class Cli(unittest.TestCase):
    def test_lan_bare_and_group_forwarded(self):
        for option, expected in [("--lan", "--lan"), ("--lan=239.255.134.121:15056", "--lan=239.255.134.121:15056")]:
            args = g.parse_args([option, "--node", "target"])
            command = g.connection_command(args)
            self.assertIn(expected, command)
            self.assertEqual(command[-2:], ["--node", "target"])
            self.assertIn("--no-reconnect", command)
            self.assertEqual((args.connect_timeout, args.command_timeout, args.cleanup_timeout), (600, 240, 300))

    def test_usb_ble_and_overrides(self):
        args = g.parse_args(["--port", "/dev/test"])
        self.assertEqual(args.command_timeout, 30)
        self.assertEqual(g.connection_command(args)[-2:], ["--port", "/dev/test"])
        args = g.parse_args(["--ble", "Wio", "--node", "target", "--command-timeout", "300"])
        self.assertEqual(args.command_timeout, 300)
        self.assertIn("--ble=Wio", g.connection_command(args))

    def test_invalid_routes_and_timeouts_rejected(self):
        for arguments in [["--lan"], ["--lan", "--port", "/dev/test"],
                          *[["--port", "/dev/test", "--command-timeout", x] for x in ["0", "-1", "nan", "inf"]]]:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                g.parse_args(arguments)


if __name__ == "__main__":
    unittest.main()
