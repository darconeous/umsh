#!/usr/bin/env python3
"""Generate the communicator Device › Battery mockups as one SVG: charge
limits, Standby time, and the Advanced page's gauge profile.

Drawn with generate.py's palette, type scale and rows, so these boards
match the messenger canvas. From this directory:

    python3 battery.py ../communicator-battery.svg
"""
import sys

import generate as g
import limits as lim
from generate import C, P, R, STRIP, T, TOP, W, H
from generate import F_SEC, F_SMALL
from route_ping import spinner

RH = 36
LIMIT = "Charge limit"
FULL = "Full charge"
LIFE = "Longer life"
PROFILE = "LilyGo 1500 mAh"
CHECK = 26  # the check's column, which unchecked rows keep


# ---------------------------------------------------------------- pieces
def check(cx, cy, col):
    return [P(f"M{cx-6} {cy} L{cx-2} {cy+4} L{cx+6} {cy-5}", col, sw=2.2)]


def row(y, label, val=None, kind=None, focused=False):
    """One row of a settings page.

    kind: 'chev' opens a page; 'danger'; 'checked' / 'unchecked' for a
    choice, the check before the name; 'busy' for a value with the
    working mark before it, not pressable; 'locked' for a row the limits
    cover; None for a readout or a plain row."""
    if kind in ("checked", "unchecked"):
        o = g.setting_row(CHECK, y, label, None, focused, rh=RH)
        # setting_row starts its focus ring at x0; widen it back to the edge.
        if focused:
            o[0] = R(4, y + 1, W - 8, RH - 2, C["focus"], rx=8,
                     stroke=C["accent"], sw=1.6)
        if kind == "checked":
            o += check(23, y + RH / 2, C["accent"])
        return o
    if kind == "busy":
        o = g.setting_row(0, y, label, val, focused, rh=RH)
        o += spinner(W - 14 - g.tw(val, F_SEC) - 18, y + RH / 2, phase=3)
        return o
    if kind == "locked":
        return lim.locked_row(0, y, label, val, focused)
    return g.setting_row(0, y, label, val, focused, chev=kind == "chev",
                         rh=RH, danger=kind == "danger")


def page(title, rows, focus=None, scroll=0, bolt=False):
    o = [R(0, 0, W, H, C["bg"])]
    body = []
    y = TOP - scroll
    for label, val, kind in rows:
        body += row(y, label, val, kind, focused=label == focus)
        y += RH
    o += g.clip(body, 0, TOP, W, H - TOP)
    o += g.screen_header(title)
    o += g.status(segs=3, bolt=bolt)
    return o


def end_of(rows):
    """The scroll that brings a list's last row to the bottom edge."""
    return RH * len(rows) - (H - TOP)


def card(labels, focus, title=None, danger=(), mw=270, ih=34):
    th = 26 if title else 0
    mh = len(labels) * ih + 10 + th
    mx = (W - mw) / 2
    my = STRIP + (H - STRIP - mh) / 2
    o = [R(0, 0, W, H, "#000", extra=' opacity="0.35"')]
    o += g.menu_card(mx, my, mw, mh)
    if title:
        o.append(T(mx + 16, my + 22, title, F_SMALL, C["text2"], 700))
    o += g.menu_items(mx, my + 5 + th, mw, labels, focus, ih, danger)
    return o


# ---------------------------------------------------------------- Battery
# Longer life, on battery. The gauge has learned the capacity a 4.10 V
# charge gives, so Health is not shown; Capacity says what is there.
LIFE_ROWS = [
    (LIMIT, LIFE, "chev"),
    ("Advanced", None, "chev"),
    ("Level", "82%", None),
    ("Status", "On battery", None),
    ("Voltage", "3.91 V", None),
    ("Current", "-148 mA", None),
    ("Remaining", "1,107 mAh", None),
    ("Capacity", "1,350 mAh", None),
    ("Cycles", "29", None),
    ("Standby time", "7h 20m", None),
    ("Temperature", "24.9 °C", None),
]

FULL_ROWS = [
    (LIMIT, FULL, "chev"),
    ("Advanced", None, "chev"),
    ("Level", "64%", None),
    ("Status", "Charging", None),
    ("Voltage", "4.06 V", None),
    ("Current", "702 mA", None),
    ("Remaining", "960 mAh", None),
    ("Capacity", "1,500 mAh", None),
    ("Health", "100%", None),
    ("Cycles", "29", None),
    ("Standby time", "6h 20m", None),
    ("Time to full", "1h 12m", None),
    ("Temperature", "27.3 °C", None),
]


def battery_top():
    return page("Battery", LIFE_ROWS, focus=LIMIT)


def battery_readouts():
    return page("Battery", LIFE_ROWS, scroll=end_of(LIFE_ROWS))


def battery_charging():
    return page("Battery", FULL_ROWS, scroll=end_of(FULL_ROWS) - RH, bolt=True)


def battery_offer():
    return page("Battery", [("Set up gauge", None, "chev")] + LIFE_ROWS,
                focus="Set up gauge")


def offer_card():
    return battery_offer() + card(["Set up for 1500 mAh",
                                   "Also reset capacity", "Cancel"], 2,
                                  danger=("Also reset capacity",))


def battery_limited():
    rows = [(LIMIT, LIFE, "locked"), ("Advanced", None, "locked")]
    return page("Battery", rows + LIFE_ROWS[2:], focus=LIMIT)


# ---------------------------------------------------------------- Charge limit
def limit_page(current=FULL, focus=None):
    return page(LIMIT, [(FULL, None, "checked" if current == FULL
                         else "unchecked"),
                        (LIFE, None, "checked" if current == LIFE
                         else "unchecked")], focus=focus or current)


def battery_busy():
    rows = [(LIMIT, LIFE, "busy")] + LIFE_ROWS[1:]
    return page("Battery", rows, focus=LIMIT)


def battery_failed():
    rows = [(LIMIT, "Failed", "chev")] + LIFE_ROWS[1:]
    return page("Battery", rows, focus=LIMIT)


# ---------------------------------------------------------------- Advanced
def advanced_page(in_use=True, focus=PROFILE):
    rows = [(PROFILE, None, "checked" if in_use else "unchecked")]
    o = page("Advanced", rows + ([("Reset capacity", None, "danger")]
                                 if in_use else []), focus=focus)
    # The profile opens its page: a chevron after the name.
    o.append(g.chevron(W - 16, TOP + RH / 2))
    return o


def profile_rows(apply_row):
    return [apply_row,
            ("Design capacity", "1,500 mAh", None),
            ("10% left", "3.42 V", None),
            ("3% left", "3.34 V", None),
            ("Empty", "3.12 V", None)]


def profile_page():
    return page(PROFILE, profile_rows(("Apply", None, None)), focus="Apply")


def profile_in_use():
    return page(PROFILE, profile_rows(("Apply", "In use", None)))


def apply_card():
    return profile_page() + card(["Apply", "Cancel"], 1,
                                 title="Gauge has custom settings")


def reset_card():
    return (advanced_page(focus="Reset capacity")
            + card(["Reset capacity", "Cancel"], 1,
                   title="Cycle count resets too",
                   danger=("Reset capacity",)))


BOARDS = [
    ("Battery", "Device › Battery. The rows that open pages lead; the "
     "readouts follow, and turning past Advanced scrolls through them.", [
        ("1 · Longer life, on battery", battery_top(),
         "Charge limit names the mode in use. Health is hidden in Longer "
         "life: a 4.10 V charge holds less, and Capacity already says how "
         "much."),
        ("2 · Turned past Advanced", battery_readouts(),
         "Standby time replaces Time left: remaining capacity over the "
         "average drain on battery, measured over hours, so opening this "
         "page does not change it. No row until there is an hour of data."),
        ("3 · Full charge, charging", battery_charging(),
         "Standby time stays while plugged in, from the last time on "
         "battery. Time to full is the gauge's own, shown only while "
         "charging. Health is back in Full charge."),
        ("4 · Gauge not set up", battery_offer(),
         "A gauge at its power-on or LilyGo settings gets the offer first. "
         "Setting it up writes the profile and the charge limit's "
         "settings together."),
        ("5 · Set up gauge", offer_card(),
         "Also reset capacity seeds the learned capacity at 1,500 mAh, the "
         "profile's design capacity, and zeroes the cycle count. A gauge "
         "at power-on settings is always reseeded."),
        ("6 · Under Limits", battery_limited(),
         "Charge limit and Advanced wear padlocks from Settings up; "
         "pressing either asks for the PIN, titled Battery. The readouts "
         "stay open."),
    ]),
    ("Charge limit", "Two modes for the stock cell. Choosing one returns "
     "to Battery.", [
        ("7 · Charge limit", limit_page(),
         "Opens on the mode in use. Full charge: 4.19 V, stopping at "
         "64 mA. Longer life: about 4.10 V, stopping at 128 mA. No "
         "confirmation: either can be switched back."),
        ("8 · Back on Battery", battery_busy(),
         "The row keeps the chosen mode, with the working mark while the "
         "gauge's two settings are rewritten, about 10 s. The readouts hold "
         "their last values meanwhile. The charger follows within a poll."),
        ("9 · Failed", battery_failed(),
         "If the gauge cannot be written, the row says Failed until it "
         "is; pressing it opens the page to try again. The firmware also "
         "retries at each boot."),
    ]),
    ("Advanced", "The battery profile describes the cell; one for now.", [
        ("10 · Advanced", advanced_page(),
         "The profile in use is checked and opens its page. Reset capacity "
         "is here only while a profile is in use."),
        ("11 · No profile in use", advanced_page(in_use=False),
         "A gauge at other settings, or one whose settings cannot be read: "
         "no check, and no Reset capacity."),
        ("12 · The profile", profile_page(),
         "Apply first, then what the profile sets: the design capacity "
         "and the voltages that mark 10%, 3% and empty."),
        ("13 · Over custom settings", apply_card(),
         "A gauge that is neither at its defaults nor this profile asks "
         "first; Cancel is focused. Other settings are left as they are."),
        ("14 · In use", profile_in_use(),
         "Once the gauge matches, Apply says In use and does nothing."),
        ("15 · Reset capacity", reset_card(),
         "Seeds the learned capacity at the design capacity. The gauge "
         "restarts to take it, which zeroes its cycle count."),
    ]),
]


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Battery · communicator", 56, g.INK, 700),
         T(margin, 178, "T-LoRa Pager, 480×222, drawn at 2×. Turn moves, "
           "press selects, Backspace goes back. Values are illustrative.",
           22, g.INK2)]
    y = 270
    for title, intro, boards in BOARDS:
        o.append(T(margin, y, title, 34, g.INK, 700))
        lines = g.wrap(intro, 19, cw)
        for i, line in enumerate(lines):
            o.append(T(margin, y + 38 + i * 26, line, 19, g.INK2))
        y += 110 + (len(lines) - 1) * 26
        for i in range(0, len(boards), cols):
            row_ = boards[i:i + cols]
            deepest = 0
            for j, (btitle, body, notes) in enumerate(row_):
                x = margin + j * (g.BOARD_W + gap)
                o += g.board(x, y, btitle, body, notes)
                deepest = max(deepest, len(g.wrap(notes, 17, g.BOARD_W - 10)))
            y += g.BOARD_H + 30 + deepest * 24 + 80
        y += 20
    height = y
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{cwidth}" '
            f'height="{height}" viewBox="0 0 {cwidth} {height}" role="img" '
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">'
            f'Battery on the communicator</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
