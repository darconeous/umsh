#!/usr/bin/env python3
"""Inspect and set the T-LoRa Pager's BQ25896 charger over `umshctl i2c`.

Standard library only. Nothing is written unless --apply is given, and every
write is read back.

  status   decode the charger registers (read-only)
  charger  set the fast-charge current and disable the charger watchdog

The charger keeps no settings across a reset; its default fast-charge current
is 2048 mA. Current firmware sets 704 mA and disables the watchdog at boot and
restores them within one battery poll, so `charger` matters for older images
and for diagnosis. The gauge profile is scripts/pager_gauge_profile.py.

Reference: TI SLUSC76C (BQ25896).
"""

import argparse
import subprocess
import sys
import time

CHARGER = 0x6B

# --- BQ25896 (SLUSC76C section 9.4) -------------------------------------------

ICHG_STEP = 64  # REG04[6:0], 0 mA offset; default 0x20 = 2048 mA
CHARGE_MA_RANGE = (64, 1024)  # refuse anything near the 1500 mAh cell's 1C
VBUS_STAT = {0: "no input", 1: "USB SDP (500 mA)", 2: "adapter (3.25 A)", 7: "OTG"}
CHRG_STAT = ["not charging", "pre-charge", "fast charging", "charge done"]
WATCHDOG = ["disabled", "40 s", "80 s", "160 s"]

class Umshctl:
    def __init__(self, exe, port, ble, bus, verbose):
        self.base = [exe] + (["--port", port] if port else []) + ([f"--ble={ble}"] if ble else [])
        self.bus = str(bus)
        self.verbose = verbose

    def run(self, *args):
        cmd = self.base + list(args)
        for attempt in range(6):
            if self.verbose:
                print("  $ " + " ".join(cmd), file=sys.stderr)
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
            error = (result.stderr or result.stdout).strip()
            # The firmware's own driver holds the bus or the gauge for a moment.
            if "held by the device's own driver" in error and attempt < 5:
                time.sleep(0.5)
                continue
            raise SystemExit(f"umshctl {' '.join(args)} failed: {error}")
        raise AssertionError("unreachable")

    def read(self, addr, reg, length):
        text = self.run("i2c", "read", self.bus, hex(addr), str(length), "--reg", f"{reg:02x}")
        data = bytes.fromhex(text.split()[-1])
        if len(data) != length:
            raise SystemExit(f"short read from 0x{addr:02x} reg 0x{reg:02x}: {text!r}")
        return data

    def write(self, addr, reg, value):
        self.run("i2c", "write", self.bus, hex(addr), f"{reg:02x}{value:02x}")


# --- charger --------------------------------------------------------------------


def decode_charger(r):
    vbus = r[0x0B] >> 5
    return [
        ("fast-charge current (ICHG)", f"{(r[0x04] & 0x7F) * ICHG_STEP} mA  (REG04=0x{r[0x04]:02x})"),
        ("input current limit (IINLIM)", f"{100 + 50 * (r[0x00] & 0x3F)} mA  (REG00=0x{r[0x00]:02x})"),
        ("input limit in effect (IDPM_LIM)", f"{100 + 50 * (r[0x13] & 0x3F)} mA"
         + ("  [in IINDPM]" if r[0x13] & 0x40 else "") + ("  [in VINDPM]" if r[0x13] & 0x80 else "")),
        ("charge voltage (VREG)", f"{3840 + 16 * (r[0x06] >> 2)} mV"),
        ("pre-charge / termination", f"{64 + 64 * (r[0x05] >> 4)} / {64 + 64 * (r[0x05] & 15)} mA"),
        ("charge enabled (CHG_CONFIG)", "yes" if r[0x03] & 0x10 else "no"),
        ("watchdog", WATCHDOG[(r[0x07] >> 4) & 3]
         + ("  [expired: registers were reset]" if r[0x0C] & 0x80 else "")),
        ("input source (VBUS_STAT)", VBUS_STAT.get(vbus, f"code {vbus:03b}")),
        ("status (CHRG_STAT)", CHRG_STAT[(r[0x0B] >> 3) & 3]),
        ("measured charge current (ICHGR)", f"{50 * (r[0x12] & 0x7F)} mA"),
        ("battery voltage (BATV)", f"{2304 + 20 * (r[0x0E] & 0x7F)} mV"),
        ("VBUS", f"{2600 + 100 * (r[0x11] & 0x7F)} mV" if r[0x11] & 0x80 else "not present"),
        ("faults (REG0C)", f"0x{r[0x0C]:02x}"),
        ("part (REG14 PN)", "bq25896" if (r[0x14] >> 3) & 7 == 0 else f"PN {(r[0x14] >> 3) & 7:03b}"),
    ]


def read_charger(ctl):
    return ctl.read(CHARGER, 0x00, 0x15)


def show_charger(regs):
    for name, value in decode_charger(regs):
        print(f"  {name:34} {value}")


def set_register(ctl, reg, old, new):
    if old != new:
        ctl.write(CHARGER, reg, new)
    actual = ctl.read(CHARGER, reg, 1)[0]
    if actual != new:
        raise SystemExit(f"REG{reg:02X} readback 0x{actual:02x}, expected 0x{new:02x}")


def cmd_status(ctl, _args):
    show_charger(read_charger(ctl))


def cmd_charger(ctl, args):
    code = args.charge_ma // ICHG_STEP
    if not (CHARGE_MA_RANGE[0] <= code * ICHG_STEP <= CHARGE_MA_RANGE[1]):
        raise SystemExit(f"--charge-ma must be {CHARGE_MA_RANGE[0]}–{CHARGE_MA_RANGE[1]} mA")
    regs = read_charger(ctl)
    print("before:")
    show_charger(regs)
    reg07 = regs[0x07] & ~0x30
    reg04 = (regs[0x04] & 0x80) | code
    print(f"\nplan: REG07 0x{regs[0x07]:02x} -> 0x{reg07:02x} (watchdog off), "
          f"REG04 0x{regs[0x04]:02x} -> 0x{reg04:02x} ({code * ICHG_STEP} mA)")
    if not args.apply:
        print("dry run; pass --apply to write")
        return
    # Watchdog first: its expiry would put REG04 back to 2048 mA.
    set_register(ctl, 0x07, regs[0x07], reg07)
    set_register(ctl, 0x04, regs[0x04], reg04)
    time.sleep(2)
    print("\nafter:")
    regs = read_charger(ctl)
    show_charger(regs)
    if regs[0x04] != reg04 or regs[0x07] & 0x30:
        raise SystemExit("the charger did not keep the new settings")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", help="Pager serial port (default: umshctl's own choice / UMSHCTL_PORT)")
    parser.add_argument("--ble", metavar="SELECTOR",
                        help="attach over BLE instead, so the Pager can stay on a low-current charger")
    parser.add_argument("--bus", type=int, default=0, help="I2C bus number (see `umshctl i2c buses`)")
    parser.add_argument("--umshctl", default="umshctl", help="umshctl executable")
    parser.add_argument("-v", "--verbose", action="store_true", help="echo every umshctl call")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="decode the charger registers")
    charger = sub.add_parser("charger", help="set the fast-charge current")
    charger.add_argument("--charge-ma", type=int, default=704,
                         help="fast-charge current, 64 mA steps (default 704, LilyGo's setting)")
    charger.add_argument("--apply", action="store_true", help="write the change")
    args = parser.parse_args()

    if args.port and args.ble:
        parser.error("--port and --ble name different radios; give one")
    ctl = Umshctl(args.umshctl, args.port, args.ble, args.bus, args.verbose)
    {"status": cmd_status, "charger": cmd_charger}[args.command](ctl, args)


if __name__ == "__main__":
    main()
