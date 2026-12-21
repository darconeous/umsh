#!/usr/bin/env python3
"""Install the tested T-LoRa Pager 1500-mAh battery profile using umshctl.

macOS/Linux; Python 3.9+ standard library and a current umshctl on PATH.

  python3 scripts/pager_gauge_profile.py --port /dev/cu.usbmodem101
  python3 scripts/pager_gauge_profile.py --port /dev/cu.usbmodem101 --apply
  python3 scripts/pager_gauge_profile.py --ble Wio --node NODE_PUBLIC_KEY --apply
  python3 scripts/pager_gauge_profile.py --lan --node NODE_PUBLIC_KEY --apply
  python3 scripts/pager_gauge_profile.py --lan=239.255.134.121:15056 --node NODE_PUBLIC_KEY

Profile: docs/hardware/t-lora-pager-bq27220-defaults.md.

Default: inspect and preview, without writing configuration or resetting gauging.
The firmware's configuration inspection unseals a sealed gauge for the read and
seals it again. Sealed is the gauge's normal state: whether it applies, only
inspects, or fails, the script seals the gauge when it finishes, where the link
allows, since the firmware does not seal it on its own.
Application backs up settings, commits single parameters, and verifies
neighboring bytes. These are RAM-only changes, not OTP or firmware provisioning.
Calibration, the charge mode (charging voltage and taper) and security
configuration are preserved. DOD-at-EDV2 has no verified writable address and
is not written.

Learned full capacity and the cycle count are kept: the gauge leaves each
configuration session without reinitializing. --reseed-capacity also writes the
1500-mAh full-capacity seed and reinitializes the gauge, which is the only way
the gauge adopts it; that discards learned capacity and has reset the cycle
count. The journal records the cycle count before and after. Percentage can
jump after a reseed; complete a recognized full charge before assessing accuracy.
Partial failures are not rolled back automatically; inspect the saved journal.
Stop other gauge watches and leave the Battery details screen before applying.

Remote defaults: connect 600 s, command 240 s, cleanup 300 s. These are host
wait limits; umshctl also has its own mesh timeouts. One parameter is committed
per CFGUPDATE session, with a fixed 180-s budget checked before every command
(TI documents an approximately 240-s automatic exit). A route too slow for even
one parameter stops the update and triggers cleanup instead of extending that limit.

No automatic reconnect, write replay, or rollback. After failure, cleanup waits
for the outstanding command to finish on the same target, then attempts ordinary
CFGUPDATE exit within --cleanup-timeout. If the link stays down, exit CANNOT be
confirmed remotely. Review verification.json and read the device again once
reachable before another apply; the chip's automatic exit is not verification.
Previously committed fields can remain after failure, and reinitialization may
have occurred if its acknowledgement was lost. Cleanup does not undo either.

References:
https://www.ti.com/lit/ug/sluubd4/sluubd4.pdf
https://e2e.ti.com/support/power-management-group/power-management/f/power-management-forum/615263/bq27220-bq27220-checksum-calculation
"""
import argparse
import json
import math
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from uuid import uuid4

# Learned full capacity after a reseed: the design capacity.
FULL_CAPACITY_SEED = 1500
# Named field, RAM address, width, target. Values use big-endian byte order;
# addresses/control words use little-endian. Calibration is outside this list.
PARAMETERS = [
    ('battery_low', 0x9251, 2, 1000),
    ('full_capacity', 0x929D, 2, FULL_CAPACITY_SEED),
    ('design_capacity', 0x929F, 2, 1500),
    ('fixed_edv0', 0x92B4, 2, 3120),
    ('fixed_edv1', 0x92B7, 2, 3340),
    ('fixed_edv2', 0x92BA, 2, 3420),
    ('edv2_hold', 0x92BC, 1, 10),
    ('cedv_config', 0x929B, 2, 0x1022),
]
SUPPORT = {'battery_id': 0, 'edv0_hold': 1, 'edv1_hold': 1,
           'reserve_capacity': 0, 'smoothing_config': 8,
           'design_voltage': 3700,
           'charge_efficiency': 100, 'discharge_efficiency': 100}
# Gauge charging voltage of each charge mode (Full charge, Longer life),
# which the firmware sets and this script leaves alone.
CHARGING_VOLTAGES = (4200, 4096)
WINDOWS = (0x9251, 0x929A, 0x92B4)
PROMPT = re.compile(r'(?:^|\n)([^\n]* \((?:serial|ble|mesh|lan|tcp)\)> )$')
ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')
CONFIG_BUDGET = 180.0


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, value):
    # Atomic replacement keeps the last completed journal entry readable.
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def fields(snapshot):
    config = snapshot['properties']['battery-gauge-config']
    require(config.get('state') == 'available' and config.get('version') == 1,
            'An available configuration-v1 snapshot is required.')
    return {key: item['value'] for key, item in config['fields'].items()}


def plan(values, reseed=False):
    required = set(SUPPORT) | {item[0] for item in PARAMETERS} | {'charging_voltage'}
    require(required <= values.keys(), 'Configuration snapshot is missing required fields.')
    mismatches = {k: {'actual': values[k], 'required': v}
                  for k, v in SUPPORT.items() if values[k] != v}
    if values['charging_voltage'] not in CHARGING_VOLTAGES:
        mismatches['charging_voltage'] = {'actual': values['charging_voltage'],
                                          'required': list(CHARGING_VOLTAGES)}
    require(not mismatches, 'Supporting profile needs review: ' + json.dumps(mismatches))
    require(values['cedv_config'] in (0x102A, 0x1022),
            'Unexpected CEDV flags; refusing to overwrite unrelated flags.')
    changes = [p for p in PARAMETERS if p[0] != 'full_capacity' and values[p[0]] != p[3]]
    # The seed only takes effect through reinitialization, so it is written
    # only when one is requested.
    if reseed and values['full_capacity'] != FULL_CAPACITY_SEED:
        changes.append(next(p for p in PARAMETERS if p[0] == 'full_capacity'))
    # Use the fixed documented ordering, enabling fixed EDVs last.
    names = {p[0] for p in changes}
    return [p for p in PARAMETERS if p[0] in names]


def seal(link):
    """Seal the gauge unless a configuration session is still open."""
    status = link.status()
    require(not status & 0x400, 'A configuration session is active; not sealing.')
    if status & 6 != 6:
        link.control(0x0030)
        status = link.wait_status(6, 6)
    return status


def decode_block(address, block):
    require(len(block) == 36, 'Short MAC response.')
    length = block[35]
    require(4 <= length <= 36 and block[:2] == address.to_bytes(2, 'little'),
            f'Unexpected MAC address/length for 0x{address:04x}: {block.hex()}')
    require((sum(block[:length-2]) + block[34]) & 255 == 255,
            f'Bad MAC checksum for 0x{address:04x}.')
    return block


def connection_command(args):
    command = [args.umshctl, '--no-reconnect', '--color', 'never']
    if args.port:
        command += ['--port', args.port]
    elif args.ble:
        command += ['--ble=' + args.ble]
    else:
        command += ['--lan' + ('=' + args.lan if args.lan else '')]
    if args.node:
        command += ['--node', args.node]
    return command


class Link:
    def __init__(self, args, directory):
        self.log = (directory / 'transcript.txt').open('w', buffering=1)
        self.master = None
        self.proc = None
        self.prompt = None
        self.synced = False
        self.buffer = b''  # Retain partial responses across a timeout/cleanup wait.
        self.deadline = None
        self.command_timeout = args.command_timeout
        self.cleanup_timeout = args.cleanup_timeout
        self.expected_transport = 'mesh' if args.node else ('serial' if args.port else 'ble')
        command = connection_command(args)
        try:
            self.master, slave = pty.openpty()
            try:
                self.proc = subprocess.Popen(command, stdin=slave, stdout=slave,
                    stderr=slave, env=dict(os.environ, TERM='dumb', NO_COLOR='1'))
            finally:
                os.close(slave)
            self.wait_prompt(args.connect_timeout)
        except BaseException:
            self.close()
            raise

    def wait_prompt(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if select.select([self.master], [], [], max(0, min(1, deadline-time.monotonic())))[0]:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError as error:
                    raise ConnectionError('umshctl connection closed.') from error
                if not chunk:
                    raise ConnectionError('umshctl connection closed.')
                self.buffer += chunk
                self.log.write(chunk.decode(errors='replace'))
                text = ANSI.sub('', self.buffer.decode(errors='replace')).replace('\r', '')
                match = PROMPT.search(text)
                if match:
                    prompt = match.group(1).removeprefix('❌ ')
                    require(prompt.endswith(f'({self.expected_transport})> '),
                            'Unexpected transport prompt; refusing to operate on the relay.')
                    require(self.prompt is None or prompt == self.prompt,
                            'Target prompt changed; refusing to continue on another device.')
                    self.prompt = prompt
                    self.synced = True
                    self.buffer = b''
                    return text
            if self.proc.poll() is not None:
                raise ConnectionError(f'umshctl exited with status {self.proc.returncode}.')
        raise TimeoutError('No completed umshctl response; writes will not be retried.')

    def command(self, command):
        require(self.synced, 'Command stream is not synchronized.')
        timeout = self.command_timeout
        if self.deadline is not None:
            timeout = min(timeout, self.deadline-time.monotonic())
            if timeout <= 0:
                raise TimeoutError('Session time budget exceeded; no further command sent.')
        self.log.write(f'\n[{datetime.now().astimezone().isoformat()}] {command}\n')
        self.synced = False
        os.write(self.master, (command+'\n').encode())
        result = self.wait_prompt(timeout)
        require('❌' not in result and 'error:' not in result.lower(), result)
        return result

    def byte(self, register, value):
        result = self.command(f'i2c write 0 0x55 {register:02x}{value:02x}')
        require(bool(re.search(r'^ok$', result, re.M)), 'Missing write acknowledgement: '+result)
        time.sleep(.01)  # Separate byte writes; exceeds TI's 66-us minimum.

    def read(self, register, count):
        result = self.command(f'i2c read 0 0x55 {count} --reg {register:02x}')
        for line in result.splitlines():
            value = line.replace(' ', '')
            if re.fullmatch(r'[0-9a-fA-F]{'+str(count*2)+'}', value):
                return bytes.fromhex(value)
        raise RuntimeError('Expected I2C data missing: '+result)

    def status(self):
        return int.from_bytes(self.read(0x3A, 2), 'little')

    def cycle_count(self):
        return int.from_bytes(self.read(0x2A, 2), 'little')

    def control(self, value):
        self.byte(0, value & 255)
        self.byte(1, value >> 8)
        time.sleep(2.1)

    def wait_status(self, mask, expected):
        for _ in range(6):
            status = self.status()
            if status & mask == expected:
                return status
            time.sleep(.5)
        raise RuntimeError(f'Unexpected OperationStatus 0x{status:04x}; expected mask 0x{mask:04x}=0x{expected:04x}.')

    def full_access(self):
        status = self.status()
        require(not status & 0x400, 'Another configuration session is active.')
        for security, keys, expected in ((6, (0x0414, 0x3672), 4), (4, (0xFFFF, 0xFFFF), 2)):
            if status & 6 == security:
                time.sleep(4.2)
                for key in keys:
                    self.byte(0, key & 255)
                    self.byte(1, key >> 8)
                status = self.wait_status(6, expected)
        require(status & 0x406 == 2, 'FULL_ACCESS unavailable; check keys and other gauge traffic.')

    def block(self, address):
        self.byte(0x3E, address & 255)
        self.byte(0x3F, address >> 8)
        return decode_block(address, self.read(0x3E, 36))

    def snapshot(self):
        response = self.command('battery --gauge-config --json')
        for line in response.splitlines():
            if line.startswith('{'):
                snapshot = json.loads(line)
                fields(snapshot)
                return snapshot
        raise RuntimeError('No gauge configuration JSON returned.')

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                if self.synced:
                    os.write(self.master, b'exit\n')
                    self.proc.wait(3)
                else:
                    self.proc.terminate()
                    self.proc.wait(3)
            except (OSError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.wait()
        if self.master is not None:
            os.close(self.master)
            self.master = None
        self.log.close()


def apply(link, initial, changes, directory, reseed=False):
    entered = False
    journal = {'state': 'starting', 'attempted': [], 'verified': [],
               'reseed_requested': reseed, 'reinitialization_attempted': False}
    def record():
        save(directory / 'verification.json', journal)
    def enter():
        nonlocal entered
        link.full_access()
        entered = True  # Entry may execute even if its acknowledgement is lost.
        journal['phase'] = 'entering_cfgupdate'
        record()
        # Start BEFORE entry, not after its potentially slow acknowledgement.
        link.deadline = time.monotonic() + CONFIG_BUDGET
        link.control(0x0090)
        link.wait_status(0x406, 0x402)

    def leave(reinitialize=False):
        nonlocal entered
        journal['phase'] = 'reinitializing' if reinitialize else 'leaving_cfgupdate'
        if reinitialize:
            journal['reinitialization_attempted'] = True
        record()
        link.control(0x0091 if reinitialize else 0x0092)
        # INITCOMP is bit 5 (TI SLUUBD4A table 2-7); bit 7 is BTPINT.
        link.wait_status(0x420 if reinitialize else 0x400, 0x20 if reinitialize else 0)
        entered = False
        link.deadline = None

    record()
    try:
        journal['cycle_count_before'] = link.cycle_count()
        link.full_access()
        # MAC backups are read before any CFGUPDATE timer runs.
        old = {address: link.block(address) for address in WINDOWS}
        require(all(b[35] == 36 for b in old.values()), 'Full backup windows were not returned.')
        save(directory / 'original-mac-blocks.json', {f'{a:04x}':b.hex() for a,b in old.items()})
        for name, address, width, target in changes:
            # Each field gets its own hardware window. Slow multi-hop sessions
            # may take much longer overall without overrunning one CFGUPDATE.
            enter()
            journal['phase'] = 'writing_' + name
            previous = link.block(address)
            require(int.from_bytes(previous[2:2+width], 'big') == initial[name],
                    name+' changed since the initial snapshot.')
            payload = address.to_bytes(2, 'little') + target.to_bytes(width, 'big')
            journal['attempted'].append(name)
            record()
            # Reading MACDataLen advances the RAM window. Always reselect here.
            # Never read MAC data between staging and the checksum/length commit.
            for offset, value in enumerate(payload):
                link.byte(0x3E+offset, value)
            link.byte(0x60, 255-(sum(payload) & 255))
            link.byte(0x61, len(payload)+2)
            actual = link.block(address)
            require(int.from_bytes(actual[2:2+width], 'big') == target, name+' failed readback.')
            journal['verified'].append(name)
            record()
            leave()
            print(f'Verified {name} = {target}', flush=True)
        link.full_access()
        journal['phase'] = 'verifying_neighbors'
        record()
        for address, block in old.items():
            expected = bytearray(block)
            for _, parameter, width, target in changes:
                if address <= parameter and parameter+width <= address+32:
                    start = 2+parameter-address
                    expected[start:start+width] = target.to_bytes(width, 'big')
            expected[34] = 255-(sum(expected[:34]) & 255)
            require(link.block(address) == bytes(expected), f'Neighboring RAM changed at 0x{address:04x}.')
        if reseed:
            enter()
            leave(reinitialize=True)  # Adopt the seed only after all checks pass.
        link.full_access()
        after = link.snapshot()
        save(directory / 'after.json', after)
        final = fields(after)
        expected_fields = dict(initial)
        expected_fields.update({name: target for name, _, _, target in changes})
        require(final == expected_fields, 'Final configuration differs from the planned result.')
        require(after['properties']['battery-design-capacity']['value'] == 1500, 'Live design capacity mismatch.')
        if reseed:
            require(after['properties']['battery-full-capacity']['value'] == FULL_CAPACITY_SEED,
                    'Live full capacity did not adopt the seed.')
        journal['cycle_count_after'] = link.cycle_count()
        journal['phase'] = 'sealing'
        record()
        seal(link)
        journal.update(state='verified', phase='complete', final_operation_status=link.wait_status(0x426, 0x26),
                       calibration_preserved=True, neighboring_bytes_preserved=True,
                       otp_written=False, dod_at_edv2_written=False)
        live_fcc = after['properties']['battery-full-capacity']['value']
        print(f'Verified: profile active; live design/full capacities 1500/{live_fcc} mAh; '
              f'cycle count {journal["cycle_count_before"]} -> {journal["cycle_count_after"]}; '
              'sealed.', flush=True)
    except BaseException as error:
        journal.update(state='failed', error=str(error) or type(error).__name__)
        raise
    finally:
        if entered:
            journal['cleanup'] = 'attempting'
            record()
            # Independent total budget covers resynchronization AND exit/status.
            link.deadline = time.monotonic() + link.cleanup_timeout
            try:
                if not link.synced:
                    link.wait_prompt(max(0, link.deadline-time.monotonic()))
                # Do not send an exit if an uncertain previous exit already ran,
                # or if the chip's own timer has taken it out of CFGUPDATE.
                if link.status() & 0x400:
                    link.control(0x0092)
                journal['cleanup_status'] = link.wait_status(0x400, 0)
                journal['cleanup'] = 'confirmed_outside_cfgupdate'
                print('Confirmed outside CFGUPDATE. Cleanup did not request reinitialization; '
                      'already committed parameters remain.', file=sys.stderr)
            except BaseException as error:
                journal['cleanup'] = 'unconfirmed'
                journal['cleanup_error'] = str(error) or type(error).__name__
                print('CFGUPDATE EXIT UNCONFIRMED: '+journal['cleanup_error']+
                      '\nThe link may be down. Review this journal and inspect the gauge '
                      'once reachable before applying again: '+str(directory.resolve()), file=sys.stderr)
        # Sealed after a failure too, once out of CFGUPDATE and in step with
        # the link; success sealed before its final status check.
        if journal['state'] != 'verified' and link.synced and journal.get('cleanup') != 'unconfirmed':
            try:
                journal['sealed_status'] = seal(link)
            except BaseException as error:
                journal['seal_error'] = str(error) or type(error).__name__
                print('Could not seal the gauge: '+journal['seal_error'], file=sys.stderr)
        link.deadline = None
        record()


def positive_seconds(value):
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError('Expected a positive number of seconds.')
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError('Expected a finite, positive number of seconds.')
    return seconds


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    route = parser.add_mutually_exclusive_group(required=True)
    route.add_argument('--port', help='Explicit USB serial port, e.g. /dev/cu.usbmodem101')
    route.add_argument('--ble', help='Explicit BLE device/relay selector, e.g. Wio')
    route.add_argument('--lan', nargs='?', const='', metavar='GROUP[:PORT]',
                       help='LAN virtual radio; optionally --lan=GROUP:PORT; requires --node')
    parser.add_argument('--node', help='Optional mesh target public key via the selected relay')
    parser.add_argument('--expect-name', help='Require this exact device name before applying')
    parser.add_argument('--apply', action='store_true', help='Write the profile (default is preview)')
    parser.add_argument('--reseed-capacity', action='store_true',
                        help=f'Also reset learned FCC to {FULL_CAPACITY_SEED} and reinitialize (may reset the cycle count)')
    parser.add_argument('--backup-dir', type=Path, default=Path('bq27220-backups'), help='Parent directory for unique run backups')
    parser.add_argument('--umshctl', default='umshctl', help='umshctl executable or path')
    parser.add_argument('--connect-timeout', type=positive_seconds,
                        help='Initial connection wait, seconds (remote 600, direct 60)')
    parser.add_argument('--command-timeout', type=positive_seconds,
                        help='Per-command wait, seconds (remote 240, direct 30); CFGUPDATE budget still applies')
    parser.add_argument('--cleanup-timeout', type=positive_seconds,
                        help='Total error cleanup budget, seconds (remote 300, direct 60)')
    args = parser.parse_args(argv)
    if args.lan is not None and not args.node:
        parser.error('--lan requires --node: the LAN virtual radio has no physical battery gauge.')
    remote = bool(args.node)
    for name, default in (('connect_timeout', 600 if remote else 60),
                          ('command_timeout', 240 if remote else 30),
                          ('cleanup_timeout', 300 if remote else 60)):
        if getattr(args, name) is None:
            setattr(args, name, default)
    return args


def main(argv=None):
    args = parse_args(argv)
    require(shutil.which(args.umshctl) is not None, 'umshctl was not found on PATH.')
    directory = args.backup_dir / (datetime.now().astimezone().strftime('%Y%m%d-%H%M%S')+'-'+uuid4().hex[:8])
    directory.mkdir(parents=True)
    save(directory / 'connection.json', {'command': connection_command(args),
         'connect_timeout_s': args.connect_timeout, 'command_timeout_s': args.command_timeout,
         'cleanup_timeout_s': args.cleanup_timeout, 'cfgupdate_budget_s': CONFIG_BUDGET})
    print('Backup directory: '+str(directory.resolve()), flush=True)
    link = Link(args, directory)
    gauge = False
    try:
        identity = link.command('info device')
        (directory / 'device.txt').write_text(identity)
        require(bool(re.search(r'^model:\s+LILYGO T-LoRa Pager\b', identity, re.M)), 'Target is not an identified LILYGO T-LoRa Pager.')
        match = re.search(r'^name:\s+(.+)$', identity, re.M)
        require(match is not None, 'No device name returned.')
        name = json.loads(match.group(1))
        require(args.expect_name is None or name == args.expect_name, 'Device name does not match --expect-name.')
        print('Device: '+name, flush=True)
        inventory = link.command('i2c devices')
        require(bool(re.search(r'^bus 0 0x55:.*BQ27220', inventory, re.M)), 'BQ27220 not listed on bus 0 at 0x55.')
        gauge = True
        require(not link.status() & 0x400, 'Another CFGUPDATE session is active; refusing to take ownership.')
        before = link.snapshot()
        save(directory / 'before.json', before)
        initial = fields(before)
        changes = plan(initial, args.reseed_capacity)
        save(directory / 'plan.json', {'device': name, 'changes': [dict(name=n,address=f'0x{a:04x}',width=w,target=t) for n,a,w,t in changes],
                                      'reinitialize': args.reseed_capacity})
        if not changes and not args.reseed_capacity:
            print(f'Profile already matches. Preserved learned full capacity: {initial["full_capacity"]} mAh. No configuration writes or reinitialization.')
            return 0
        for field, _, _, target in changes:
            print(f'  {field}: {initial[field]} -> {target}')
        if args.reseed_capacity:
            print('  reinitialize: learned capacity is replaced, and the cycle count may reset')
        if not args.apply:
            print('Preview only. Add --apply to write; calibration and charge/security settings are preserved.')
            return 0
        apply(link, initial, changes, directory, args.reseed_capacity)
        print('RAM-only settings. Finish a recognized full charge before the next discharge test.')
        return 0
    finally:
        # Only a confirmed Pager gauge, and only in step with the link.
        if gauge and link.synced:
            try:
                seal(link)
            except Exception as error:
                print('Could not seal the gauge: '+(str(error) or type(error).__name__), file=sys.stderr)
        link.close()


if __name__ == '__main__':
    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'Signal {signum}')
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt) as error:
        print('ERROR: '+(str(error) or type(error).__name__), file=sys.stderr)
        sys.exit(1)
