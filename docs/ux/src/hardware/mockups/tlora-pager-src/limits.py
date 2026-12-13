#!/usr/bin/env python3
"""Generate the communicator Device › Limits mockups as one SVG.

Drawn with generate.py's palette, type scale and rows, so these boards
match the messenger canvas. From this directory:

    python3 limits.py ../communicator-limits.svg
"""
import sys

import generate as g
import discover as d
import map as m
from generate import C, LINE, P, R, STRIP, T, TOP, W, H, CIRC
from generate import F_BODY, F_SEC, F_SMALL, ROW

RH = 36
X0 = g.RAIL_W


# ---------------------------------------------------------------- glyphs
def lock_glyph(cx, cy, col, open_=False, k=1.0):
    return g.scaled(g.padlock(cx, cy, col, open_), cx, cy, k)


def check(cx, cy, col):
    return [P(f"M{cx-6} {cy} L{cx-2} {cy+4} L{cx+6} {cy-5}", col, sw=2.2)]


def strip(unlocked=False):
    o = g.status()
    if unlocked:
        # An open padlock, set apart left of Bluetooth while the limits
        # are lifted.
        o += lock_glyph(362, 11, C["green"], open_=True, k=1.15)
    return o


def locked_row(x0, y, label, val=None, focused=False):
    """A row the limits cover: a padlock where the value would start,
    then the chevron. Pressing it asks for the PIN."""
    o = g.setting_row(x0, y, label, val, focused, chev=True, rh=RH)
    right = W - 14 - 16
    if val:
        right -= g.tw(val, F_SEC) + 8
    o += lock_glyph(right - 6, y + RH / 2 + 1, C["text3"], k=1.1)
    return o


def page(title, body, sub=None, sub_col=None, unlocked=False):
    o = [R(0, 0, W, H, C["bg"])]
    o += g.clip(body, 0, TOP, W, H - TOP)
    o += g.screen_header(title)
    if sub:
        sx = 22 + g.tw(title, F_BODY, True) + 10
        o.append(T(sx, STRIP + 21, sub, F_SMALL, sub_col or C["text3"], 500))
    o += strip(unlocked)
    return o


# ---------------------------------------------------------------- Device
DEVICE_ROWS = [  # label, value, covered by Settings
    ("Wi-Fi", "Okafor-5G", True),
    ("GNSS", None, True),
    ("Battery", "82%", False),
    ("Limits", "Supervised", True),
    ("Statistics", None, False),
]


def screen_device(unlocked=False, focus="Limits"):
    o = [R(0, 0, W, H, C["bg"])]
    body = []
    y = STRIP
    for label, val, covered in DEVICE_ROWS:
        if covered and not unlocked:
            body += locked_row(X0, y, label, val, focused=label == focus)
        else:
            body += g.setting_row(X0, y, label, val, focused=label == focus,
                                  chev=True)
        y += RH
    o += g.clip(body, X0, STRIP, W - X0, H - STRIP)
    o += m.rail4("Device", unread=1)
    o += strip(unlocked)
    return o


def screen_device_top():
    o = [R(0, 0, W, H, C["bg"])]
    body = []
    y = STRIP
    for label, val, covered in [("Identity", "Sky", True),
                                ("Groups", "3 joined", True),
                                ("Radio", "US Narrow", True),
                                ("Display", None, False),
                                ("Keyboard", None, False),
                                ("Clock", "GNSS", False)]:
        if covered:
            body += locked_row(X0, y, label, val, focused=label == "Radio")
        else:
            body += g.setting_row(X0, y, label, val, chev=True)
        y += RH
    o += g.clip(body, X0, STRIP, W - X0, H - STRIP)
    o += m.rail4("Device", unread=1)
    o += strip()
    return o


# ---------------------------------------------------------------- PIN
def pin_screen(title, label, filled, n=6, note=None, note_col=None,
               dim=False):
    body = []
    cy = TOP + 34
    body += lock_glyph(W / 2, cy, C["text3"] if dim else C["text2"], k=2.0)
    body.append(T(W / 2, cy + 42, label, F_BODY, C["text"], 700, "middle"))
    gap = 30
    x = W / 2 - (n - 1) * gap / 2
    dy = cy + 74
    for i in range(n):
        if i < filled:
            body.append(CIRC(x + i * gap, dy, 8, C["accent"]))
        else:
            body.append(CIRC(x + i * gap, dy, 8, stroke=C["text3"] if not dim
                             else C["line"], sw=1.6))
    if note:
        body.append(T(W / 2, dy + 38, note, F_SEC, note_col or C["text2"],
                      600, "middle"))
    return page(title, body)


# ---------------------------------------------------------------- page
LEVELS = ["Off", "Settings", "Supervised"]


def limits_page(level="Supervised", focus="Supervised", scroll=0):
    y = TOP - scroll
    body = []
    for name in LEVELS:
        body += g.setting_row(0, y, name, None, focused=name == focus,
                              rh=RH)
        if name == level:
            body += check(W - 24, y + RH / 2, C["accent"])
        y += RH
    body += g.setting_row(0, y, "Change PIN", None, focused=focus == "PIN",
                          chev=True, rh=RH)
    y += RH
    body += g.setting_row(0, y, "Administrators", "Pat Okafor",
                          focused=focus == "Admins", chev=True, rh=RH)
    return page("Limits", body, sub="Unlocked", sub_col=C["green"],
                unlocked=True)


def admins_page():
    y = TOP
    body = []
    for name, sub in [("Pat Okafor", "Peer"), ("Jo Reyes", "Peer")]:
        body += g.avatar(30, y + 22, 15, name)
        body.append(T(56, y + 28, name, F_BODY, C["text"], 600))
        body.append(LINE(56, y + 43.5, W, y + 43.5))
        y += 44
    body += d.plus(30, y + 22, C["accent"])
    body.append(T(56, y + 29, "Add administrator", F_BODY, C["accent"], 600))
    return page("Administrators", body, unlocked=True)


# ---------------------------------------------------------------- Supervised
SAVED = [("Pat Okafor", "Direct", 3, "5m"), ("Jo Reyes", "3 hops", None,
                                              "1h"),
         ("Sam Ito", "2 hops", None, "4h")]


def screen_peers():
    body = []
    y = STRIP
    body += d.action_row(y, d.plus, "Add peer")
    y += ROW
    for name, hops, bars, t in SAVED:
        body += d.node_row(y, name, hops, bars, t, focused=name == "Jo Reyes")
        y += ROW
    o = [R(0, 0, W, H, C["bg"])]
    o += g.clip(body, X0, STRIP, W - X0, H - STRIP)
    o += m.rail4("Peers")
    o += strip()
    return o


def locked_card(x, y, focused, name="Lena Marsh", kind="peer",
                sub="Contact"):
    w, h = 300, 64
    o = []
    if focused:
        o.append(P(g.rrect(x - 3.5, y - 3.5, w + 7, h + 7, 17, 17, 17, 17),
                   C["accent"], sw=2.2))
    o.append(P(g.rrect(x, y, w, h, 14, 14, 14, 5), fill=C["inb"]))
    o += g.avatar(x + 30, y + h / 2, 20, name, kind)
    o.append(T(x + 60, y + 27, name, F_BODY, C["text"], 700))
    o.append(T(x + 60, y + 49, sub, F_SEC, C["text2"]))
    o += lock_glyph(x + w - 18, y + h / 2 + 1, C["text3"], k=1.2)
    return o, w


def screen_card():
    real = g.invite_card
    g.invite_card = lambda x, y, f, name="Lena Marsh", kind="peer", \
        sub="Contact": locked_card(x, y, f, name, kind, sub)
    try:
        o = [R(0, 0, W, H, C["bg"])]
        items = [
            {"k": "in", "who": "jr", "text": "My friend wants to chat too"},
            {"k": "invite", "who": "jr", "focused": True},
        ]
        tr, _ = g.transcript(items, TOP, g.BAR_Y)
        o += tr
        o += g.screen_header("Jo Reyes", "peer", "3 hops")
        o += g.composer_bar()
        o += strip()
    finally:
        g.invite_card = real
    return o


def screen_member():
    o = [R(0, 0, W, H, C["bg"])]
    body = g.detail_head("Member 4Fz*", "peer", "Heard in Trail Crew · 2m")
    y = TOP + 62
    body += g.setting_row(0, y, "Hint", "4Fz*")
    y += 36
    body += g.setting_row(0, y, "Address", "Not yet known", muted=True)
    o += g.clip(body, 0, TOP, W, H - TOP)
    o += g.screen_header("Member")
    o += strip()
    return o


BOARDS = [
    ("Locked rows", "Device › Limits locks settings behind a PIN. A "
     "covered row wears a padlock; pressing it asks for the PIN, then opens. "
     "Everything stays unlocked until the device locks.", [
        ("1 · Device, Settings or Supervised", screen_device_top(),
         "Covered rows keep their values, so a glance still says what the "
         "radio is set to. Display, Keyboard and Sounds are never covered; "
         "Clock opens, with its time zone and source padlocked."),
        ("2 · Turned to Limits", screen_device(),
         "Limits sits after Battery. Its value is the level; it is "
         "covered too."),
        ("3 · Enter PIN", pin_screen("Radio", "Enter PIN", 4),
         "The screen named for where it leads. Digits only, 4 to 8, then "
         "Enter. Backspace goes back."),
        ("4 · Wrong PIN", pin_screen("Radio", "Enter PIN", 0, note="Wrong "
                                     "PIN", note_col=C["red"]),
         "The dots shake and empty. Five tries go free."),
        ("5 · Waiting", pin_screen("Radio", "Enter PIN", 0, note="Try again "
                                   "in 4:52", note_col=C["amber"], dim=True),
         "After that, each wrong PIN doubles the wait, up to an hour. The "
         "count survives a restart."),
        ("6 · Unlocked", screen_device(unlocked=True),
         "Padlocks gone, an open padlock in the strip. Locking the device, "
         "by button or timeout, puts every limit back."),
    ]),
    ("Limits", "The page itself, once unlocked.", [
        ("7 · Limits", limits_page(),
         "Off, Settings, Supervised: each level covers what the one above "
         "it does. Choosing one without a PIN set asks for a new PIN first."),
        ("8 · New PIN", pin_screen("Limits", "New PIN", 3, n=6),
         "Typed twice. Change PIN asks the same. An administrator can set "
         "it over the mesh, and can never read it back."),
        ("9 · Administrators", admins_page(),
         "The nodes that may manage this device over the mesh, limits "
         "included. Add administrator picks from saved peers."),
    ]),
    ("Supervised", "Only saved peers, and joined groups. Nothing that "
     "exists only to reach a stranger is shown; what is there anyway wears "
     "a padlock.", [
        ("10 · Peers", screen_peers(),
         "No Heard section and no Discover nearby. Add peer opens the radar "
         "and My code; Enter address is gone. An in-person exchange still "
         "saves a peer."),
        ("11 · A contact in a chat", screen_card(),
         "A contact wears a padlock under Supervised; a group invitation "
         "wears one from Settings up, since joining writes group keys. "
         "Pressing one asks for the PIN, then opens as usual."),
        ("12 · A group member", screen_member(),
         "An unsaved member's page has no Message, Save peer or Request "
         "identity. Requests and direct chats with unsaved peers are not "
         "listed."),
    ]),
]


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Limits · communicator", 56, g.INK,
           700),
         T(margin, 178, "T-LoRa Pager, 480×222, drawn at 2×. Turn moves, "
           "press selects, Backspace goes back.", 22, g.INK2)]
    y = 270
    for title, intro, boards in BOARDS:
        o.append(T(margin, y, title, 34, g.INK, 700))
        lines = g.wrap(intro, 19, cw)
        for i, line in enumerate(lines):
            o.append(T(margin, y + 38 + i * 26, line, 19, g.INK2))
        y += 110 + (len(lines) - 1) * 26
        for i in range(0, len(boards), cols):
            row = boards[i:i + cols]
            deepest = 0
            for j, (btitle, body, notes) in enumerate(row):
                x = margin + j * (g.BOARD_W + gap)
                o += g.board(x, y, btitle, body, notes)
                deepest = max(deepest, len(g.wrap(notes, 17, g.BOARD_W - 10)))
            y += g.BOARD_H + 30 + deepest * 24 + 80
        y += 20
    height = y
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{cwidth}" '
            f'height="{height}" viewBox="0 0 {cwidth} {height}" role="img" '
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">'
            f'Limits on the communicator</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
