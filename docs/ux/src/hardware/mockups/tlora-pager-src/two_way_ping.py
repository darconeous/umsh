#!/usr/bin/env python3
"""Generate the communicator's two-way Ping mockups as one SVG.

The Ping screen of communicator-route-ping.svg, showing the way out as well
as the way back, as the phones' two-way Ping boards draw it: the way out
down a fixed left rail, the way back up a fixed right rail, one row per
repeater, each hop a numbered triangle in the gap just before the stop
that heard it. Drawn with generate.py's palette and route_ping.py's
glyphs. From this directory:

    python3 two_way_ping.py ../communicator-two-way-ping.svg
"""
import sys

import generate as g
import route_ping as rp
from generate import C, CIRC, LINE, P, R, T

g.NODES.update({
    "Gillespie Butte": {"hint": "Gb4R", "shape": "triangle"},
    "Bald Hill": {"hint": "Bh8s", "shape": "triangle"},
})
PEER = rp.PEER
OUT = C["accent"]  # the way out's rail and triangles
BACK = "#2EC4B6"  # the way back's
DIM = "#2A3038"
RETRY = C["amber"]


class Dims:
    """One board's panel: its size and the type scale the board sets."""

    def __init__(self, w, h, strip, hdr, body, sec, small, label, title,
                 nh, tri, two_line):
        self.w, self.h, self.strip, self.hdr = w, h, strip, hdr
        self.top = strip + hdr
        self.body, self.sec, self.small, self.label = body, sec, small, label
        self.title = title
        self.nh = nh  # a stop's row
        self.tri = tri  # a hop triangle's width
        self.two_line = two_line  # readings set as dBm over SNR
        self.xl, self.xr = 16, w - 16  # the rails
        self.read_h = small + label + 10 if two_line else 24
        self.bare_h = tri + 6
        self.rh = nh + 4  # a setting row


PAGER = Dims(480, 222, 22, 30, 20, 17, 16, 13, 26, nh=30, tri=24,
             two_line=True)
DECK = Dims(320, 240, 20, 36, 16, 14, 12, 12, 20, nh=28, tri=20,
            two_line=True)


# ---------------------------------------------------------------- glyphs
def triangle(cx, cy, d, down, col, number=None):
    """A hop: pointing the way it was sent, numbered from its sender."""
    hw, hh = d.tri / 2, d.tri * 0.44
    if down:
        pts = f"M{cx-hw:.1f} {cy-hh:.1f} H{cx+hw:.1f} L{cx:.1f} {cy+hh:.1f}Z"
        ty = cy - hh + d.label * 0.84
    else:
        pts = f"M{cx-hw:.1f} {cy+hh:.1f} H{cx+hw:.1f} L{cx:.1f} {cy-hh:.1f}Z"
        ty = cy + hh - 2
    o = [P(pts, fill=col, extra=' stroke-linejoin="round"')]
    if number is not None:
        o.append(T(cx, ty, str(number), d.label, C["bg"], 800, "middle"))
    return o


def mini_triangle(x, cy, down, col, s=9):
    """The triangle that stands for a leg in running text."""
    if down:
        return P(f"M{x} {cy-s*0.45:.1f} H{x+s} L{x+s/2} {cy+s*0.45:.1f}Z",
                 fill=col)
    return P(f"M{x} {cy+s*0.45:.1f} H{x+s} L{x+s/2} {cy-s*0.45:.1f}Z",
             fill=col)


def legs_text(x, base, size, out, back, col, anchor="start"):
    """`▼3 ▲3`, as Earlier and the summary count each leg's hops. Returns
    the pieces and the width they take."""
    parts = []
    for down, n, c in ((True, out, OUT), (False, back, BACK)):
        if n is not None:
            parts.append((down, str(n), c))
    width = sum(size * 0.7 + 2 + g.tw(n, size) for _, n, _ in parts) + \
        8 * (len(parts) - 1)
    if anchor == "end":
        x -= width
    o = []
    for down, n, c in parts:
        o.append(mini_triangle(x, base - size * 0.34, down, c, size * 0.7))
        x += size * 0.7 + 2
        o.append(T(x, base, n, size, col))
        x += g.tw(n, size) + 8
    return o, width


def retry_mark(cx, cy, r=11):
    """Answered only on retry: the retry arrows in place of the check."""
    o = [CIRC(cx, cy, r, RETRY)]
    a = r * 0.52
    o.append(P(f"M{cx+a:.1f} {cy-a*0.2:.1f} A{a:.1f} {a:.1f} 0 1 0 "
               f"{cx+a*0.35:.1f} {cy+a*0.95:.1f}", C["bg"], sw=2.2))
    o.append(P(f"M{cx+a+3.2:.1f} {cy-a*0.2-3:.1f} L{cx+a:.1f} "
               f"{cy-a*0.2+1.2:.1f} L{cx+a-3.8:.1f} {cy-a*0.2-2.2:.1f}",
               C["bg"], sw=2.2))
    return o


def question(cx, cy):
    """The way out a plain ack left unsaid."""
    return [CIRC(cx, cy, 8, C["bg"], stroke=C["text3"], sw=1.6),
            T(cx, cy + 4.5, "?", 13, C["text3"], 700, "middle")]


# ---------------------------------------------------------------- the path
def gap_of(hop):
    """A hop sits in the gap just before the stop that heard it: gap n lies
    between rows n - 1 and n."""
    direction, _, heard_by, _ = hop
    return heard_by if direction == "out" else heard_by + 1


def reading(x, y, d, hop_reading, side):
    """How a hop was heard, beside its triangle. side "out" reads to the
    right of the left rail; "back" ends at the right rail."""
    o = []
    if hop_reading is None:
        return o
    if hop_reading == "bridge":
        lw = 22 + g.tw("Bridged", d.small, True)
        sx = x if side == "out" else x - lw
        o += rp.link_glyph(sx, y, C["text3"])
        o.append(T(sx + 22, y + d.small * 0.36, "Bridged", d.small,
                   C["text3"], 500))
        return o
    rssi, snr = hop_reading
    n = rp.bars_for(snr)
    bars_w = 18
    if d.two_line:
        top, bottom = rp.dbm(rssi), f"SNR {rp.db(snr)}"
        block = d.small + d.label + 2
        y1 = y - block / 2 + d.small * 0.8
        y2 = y1 + d.label + 3
        if side == "out":
            o += g.signal_bars(x, y1, n, rp.bars_color(n))
            o.append(T(x + bars_w + 4, y1, top, d.small, C["text"], 600))
            o.append(T(x + bars_w + 4, y2, bottom, d.label, C["text3"], 500))
        else:
            o.append(T(x - bars_w - 4, y1, top, d.small, C["text"], 600,
                       "end"))
            o += g.signal_bars(x - bars_w, y1, n, rp.bars_color(n))
            o.append(T(x - bars_w - 4, y2, bottom, d.label, C["text3"], 500,
                       "end"))
        return o
    text = f"{rp.dbm(rssi)} · SNR {rp.db(snr)}"
    base = y + d.small * 0.36
    if side == "out":
        o += g.signal_bars(x, base, n, rp.bars_color(n))
        o.append(T(x + bars_w + 4, base, text, d.small, C["text2"], 500))
    else:
        o.append(T(x - bars_w - 4, base, text, d.small, C["text2"], 500,
                   "end"))
        o += g.signal_bars(x - bars_w, base, n, rp.bars_color(n))
    return o


def stop_block(d, name, focused, dim, asking=False):
    """A stop's avatar, name and trailing glyph, laid out from x = 0.
    Returns (pieces as a function of x and cy, width)."""
    av_r = d.nh * 0.37
    weight = 700 if focused else 400
    nw = g.tw(name, d.body, focused)
    trail = 0
    if name not in ("You", PEER):
        trail = 22
    width = 2 * av_r + 7 + nw + trail

    def draw(x, cy):
        o = []
        ax = x + av_r
        if name == "You":
            o += g.device_glyph(ax, cy, av_r, C["text3"] if dim
                                else C["text2"])
            col = C["text3"] if dim else C["text2"]
        else:
            av = rp.node_avatar(ax, cy, av_r, name)
            o += (['<g opacity="0.4">'] + av + ["</g>"]) if dim else av
            col = C["text3"] if dim else C["text"]
        tx = x + 2 * av_r + 7
        o.append(T(tx, cy + d.body * 0.35, name, d.body, col, weight))
        ex = tx + nw + trail
        if name.endswith("*"):
            if asking:
                o += rp.spinner(ex - 9, cy, 2, r=7)
            else:
                o += rp.magnifier(ex - 9, cy, C["accent"])
        elif trail:
            o.append(g.chevron(ex - 5, cy))
        return o
    return draw, width


def path(rows, hops, y, d, focus=None, asking=None, dim=False,
         out_reported=True, out_lost=None, waiting=False):
    """Both ways a ping crossed: rows of stops top to bottom, this device
    first and the peer last, and the hops of both legs.

    rows: (name, out, back). hops: (direction, number, heard_by, reading),
    reading as (rssi, snr_tenths), "bridge", or None for a hop the trace
    named without its signal. out_lost: (from_row, to_row, unnamed).
    """
    n = len(rows)
    # Each gap is as tall as what sits in it.
    gap_h = [0] * (n + 1)
    for k in range(1, n):
        in_gap = [h for h in hops if gap_of(h) == k]
        if any(h[3] is not None for h in in_gap):
            gap_h[k] = d.read_h
        elif in_gap:
            gap_h[k] = d.bare_h
        else:
            gap_h[k] = 8
    if out_lost:
        a, b, _ = out_lost
        if sum(gap_h[a + 1:b + 1]) < d.read_h:
            gap_h[a + 1] = d.read_h
    if waiting or not out_reported:
        # A rail with nothing on it yet still says it is a way.
        gap_h[1] = max(gap_h[1], 36 if waiting else 30)
    cys = []
    yy = y
    for k in range(n):
        yy += gap_h[k]
        cys.append(yy + d.nh / 2)
        yy += d.nh
    end = yy
    gy = [None] + [(cys[k - 1] + cys[k]) / 2 for k in range(1, n)]

    hl, rail, o = [], [], []
    xl, xr = d.xl, d.xr

    # The rails, under everything.
    unsaid = "#59626D" if dim else C["text3"]  # a dotted, unknown way

    def leg_rail(x, flag, col, unknown=False):
        """A leg's rail through its stops; dotted where nothing says what
        it crossed."""
        on = [k for k in range(n) if rows[k][flag]]
        for i in range(len(on) - 1):
            a, b = on[i], on[i + 1]
            dotted = unknown or (flag == 1 and out_lost is not None
                                 and out_lost[0] <= a and b <= out_lost[1])
            c = unsaid if dotted else col
            extra = ' stroke-dasharray="2 5"' if dotted else ""
            rail.append(P(f"M{x} {cys[a]:.1f} V{cys[b]:.1f}", c, sw=2.4,
                          extra=extra))
        for k in on:
            rail.append(CIRC(x, cys[k], 3.6, unsaid if unknown else col))

    leg_rail(xl, 1, OUT, unknown=waiting or not out_reported)
    if not out_reported and not waiting:
        rail += question(xl, gy[1])
    leg_rail(xr, 2, BACK, unknown=waiting)

    if out_lost:
        a, b, unnamed = out_lost
        if unnamed:
            ly = gy[b]  # beside the rail, just before the first stop named
            o.append(T(xl + 14, ly + d.small * 0.36, f"{unnamed} unnamed",
                       d.small, C["text3"], 500))

    # The hops, each in the gap before the stop that heard it.
    for direction, number, heard_by, hop_reading in hops:
        k = gap_of((direction, number, heard_by, hop_reading))
        cy = gy[k]
        if direction == "out":
            o += triangle(xl, cy, d, True, OUT, number)
            o += reading(xl + d.tri / 2 + 8, cy, d, hop_reading, "out")
        else:
            o += triangle(xr, cy, d, False, BACK, number)
            o += reading(xr - d.tri / 2 - 8, cy, d, hop_reading, "back")

    # The stops: a shared one centered and tied to both rails, a one-way
    # one beside its own rail.
    for k, (name, on_out, on_back) in enumerate(rows):
        cy = cys[k]
        focused = k == focus
        draw, width = stop_block(d, name, focused, dim, asking == k)
        shared = (on_out and on_back) or k in (0, n - 1)
        if shared:
            bx = (xl + xr - width) / 2
        elif on_out:
            bx = xl + 20
        else:
            bx = xr - 20 - width
        tie = C["line"] if not dim else "#171B20"
        if (on_out and out_reported) or (shared and k in (0, n - 1)
                                         and out_reported):
            rail.append(LINE(xl + 6, cy, bx - 8, cy, tie, 1.4))
        if on_back or (shared and k in (0, n - 1)):
            rail.append(LINE(bx + width + 8, cy, xr - 6, cy, tie, 1.4))
        if focused:
            hl.append(R(bx - 7, cy - d.nh / 2 + 1, width + 14, d.nh - 2,
                        C["focus"], rx=8, stroke=C["accent"], sw=1.6))
        o += draw(bx, cy)
    return rail + hl + o, end


# ---------------------------------------------------------------- screens
def check(x, y):
    return [CIRC(x, y, 11, C["green"])] + g.check_mark(x, y, C["bg"], 0.9)


def warn(x, y):
    return [CIRC(x, y, 11, C["amber"]),
            P(f"M{x} {y-6} V{y+1}", C["bg"], sw=2.6),
            CIRC(x, y + 5.5, 1.6, C["bg"])]


def hero(d, y, mark, big, big_col, out=None, back=None):
    """How the ping went: the mark, the round trip, and each leg's hops,
    the way out over the way back."""
    hh = 44
    cy = y + hh / 2
    o = list(mark(24, cy))
    o.append(T(44, cy + d.title * 0.37, big, d.title + 2, big_col, 700))
    lines = [(down, v, c) for down, v, c in ((True, out, OUT),
                                             (False, back, BACK))
             if v is not None]
    for i, (down, v, c) in enumerate(lines):
        ly = cy + (i - (len(lines) - 1) / 2) * (d.small + 2) + d.small * 0.35
        text = f"{v} hops" if v != 1 else "1 hop"
        tx = d.w - 14 - g.tw(text, d.small)
        o.append(mini_triangle(tx - 16, ly - d.small * 0.33, down, c,
                               d.small * 0.62))
        o.append(T(d.w - 14, ly, text, d.small, C["text2"], 400, "end"))
    return o, hh


def setting_row(d, y, label, focused=False):
    o = []
    if focused:
        o.append(R(4, y + 1, d.w - 8, d.rh - 2, C["focus"], rx=8,
                   stroke=C["accent"], sw=1.6))
    o.append(T(12, y + d.rh / 2 + d.body * 0.35, label, d.body, C["text"],
               700 if focused else 400))
    if not focused:
        o.append(LINE(12, y + d.rh - 0.5, d.w, y + d.rh - 0.5))
    return o


def earlier_rows(d, y, earlier):
    o = [T(12, y + 24, "Earlier", d.small, C["text2"], 700)]
    y += 30
    for value, legs, ago in earlier:
        base = y + d.rh / 2 + d.body * 0.35
        if value is None:
            o.append(T(12, base, "No reply", d.body, C["amber"]))
        else:
            o.append(T(12, base, value, d.body, C["text"]))
            if legs:
                x = 12 + g.tw(value, d.body) + 10
                o += legs_text(x, base, d.sec, legs[0], legs[1],
                               C["text"])[0]
        o.append(T(d.w - 14, base - 1, ago, d.sec, C["text3"], 400, "end"))
        o.append(LINE(12, y + d.rh - 0.5, d.w, y + d.rh - 0.5))
        y += d.rh
    return o, y


def header(d, sub):
    c = d.strip + d.hdr / 2
    o = [R(0, d.strip, d.w, d.hdr, C["bg"]),
         LINE(0, d.strip + d.hdr - 0.5, d.w, d.strip + d.hdr - 0.5),
         P(f"M13 {c-6} L7 {c} L13 {c+6}", C["text3"], sw=2)]
    o.append(T(22, c + d.body * 0.35, "Ping", d.body, C["text"], 700))
    o.append(T(22 + g.tw("Ping", d.body, True) + 10, c + d.small * 0.33,
               sub, d.small, C["text3"], 500))
    return o


def deck_status():
    """The T-Deck's status strip, at its 320-pixel width."""
    w, s = DECK.w, DECK.strip
    o = [R(0, 0, w, s, C["chrome"])]
    o.append(T(8, 15, g.DEVICE_NAME, 13, C["text2"], 600))
    o.append(T(w / 2, 15, "14:32", 13, C["text"], 700, "middle"))
    o += g.scaled(g.battery(w - 31, 5.5, 3), w - 21, 10, 1.2)
    o += g.scaled(g.gnss(w - 54, 10), w - 54, 10, 1.2)
    o += g.scaled(g.bt(w - 74, 10), w - 74, 10, 1.2)
    return o


def ping_screen(d, the_hero, rows, hops, again=True, again_focused=None,
                focus=None, asking=None, scroll=0, earlier=(), **kw):
    """The result first, then Ping again where the wheel starts, then both
    ways the ping crossed, then the pings before this one."""
    o = [R(0, 0, d.w, d.h, C["bg"])]
    y = d.top - scroll
    mark, big, col, out, back = the_hero
    body, hh = hero(d, y, mark, big, col, out, back)
    y += hh
    if again:
        if again_focused is None:
            again_focused = focus is None
        body += setting_row(d, y, "Ping again", again_focused)
        y += d.rh + 2
    part, y = path(rows, hops, y, d, focus=focus, asking=asking, **kw)
    body += part
    y += 6
    if earlier:
        part, y = earlier_rows(d, y, earlier)
        body += part
    o += g.clip(body, 0, d.top, d.w, d.h - d.top)
    o += header(d, PEER)
    o += g.status() if d is PAGER else deck_status()
    return o


# ---------------------------------------------------------------- boards
SAME = [("You", True, True), ("Spencer Butte", True, True),
        ("7N*", True, True), (PEER, True, True)]
SAME_HOPS = [
    ("out", 1, 1, (-104, 35)), ("out", 2, 2, (-110, -40)),
    ("out", 3, 3, (-99, 70)),
    ("back", 1, 2, (-101, 80)), ("back", 2, 1, (-108, -25)),
    ("back", 3, 0, (-97, 65)),
]
REPLY = (check, "1.4 s", C["text"], 3, 3)


def board_reply():
    return ping_screen(PAGER, REPLY, SAME, SAME_HOPS)


EARLIER = [("1.3 s", (3, 3), "1m"), (None, None, "3m"),
           ("1.6 s", (4, 3), "6m")]


def board_turned():
    return ping_screen(PAGER, REPLY, SAME, SAME_HOPS, focus=2, scroll=104,
                       earlier=EARLIER)


def board_end():
    return ping_screen(PAGER, REPLY, SAME, SAME_HOPS, focus=2, scroll=236,
                       earlier=EARLIER)


DIFFERENT = [("You", True, True), ("Spencer Butte", True, True),
             ("Gillespie Butte", True, False), ("Mt. Pisgah", False, True),
             ("Bald Hill", False, True), ("7N*", True, True),
             (PEER, True, True)]
DIFFERENT_HOPS = [
    ("out", 1, 1, (-104, 35)), ("out", 2, 2, (-112, -60)),
    ("out", 3, 5, (-106, 15)), ("out", 4, 6, (-99, 70)),
    ("back", 1, 5, (-101, 80)), ("back", 2, 4, (-109, -30)),
    ("back", 3, 3, (-95, 95)), ("back", 4, 1, (-103, 20)),
    ("back", 5, 0, (-97, 65)),
]


def board_different():
    return ping_screen(PAGER, (check, "1.9 s", C["text"], 4, 5), DIFFERENT,
                       DIFFERENT_HOPS, focus=3, scroll=150)


def board_waiting():
    hero_ = (lambda x, y: rp.spinner(x, y, 3, r=8), "1.2 s", C["text2"],
             None, None)
    return ping_screen(PAGER, hero_, [("You", True, True),
                                      (PEER, True, True)], [], again=False,
                       dim=True, waiting=True, earlier=EARLIER)


ACKED = [("You", True, True), ("Spencer Butte", False, True),
         ("7N*", False, True), (PEER, True, True)]
ACKED_HOPS = [("back", 1, 2, (-101, 80)), ("back", 2, 1, (-108, -25)),
              ("back", 3, 0, (-97, 65))]


def board_not_reported():
    return ping_screen(PAGER, (check, "1.3 s", C["text"], None, 3), ACKED,
                       ACKED_HOPS, out_reported=False)


RETRIED = [("You", True, True), ("Spencer Butte", True, True),
           ("Bald Hill", True, False), ("7N*", True, True),
           (PEER, True, True)]
RETRIED_HOPS = [
    ("out", 1, 1, (-104, 35)), ("out", 2, 2, (-111, -50)),
    ("out", 3, 3, (-100, 40)), ("out", 4, 4, (-99, 70)),
    ("back", 1, 3, (-101, 80)), ("back", 2, 1, (-108, -25)),
    ("back", 3, 0, (-97, 65)),
]


def board_retry():
    return ping_screen(PAGER, (retry_mark, "6.8 s", C["text"], 4, 3),
                       RETRIED, RETRIED_HOPS)


HINTS_HOPS = [
    ("out", 1, 1, None), ("out", 2, 2, None), ("out", 3, 3, (-99, 70)),
    ("back", 1, 2, None), ("back", 2, 1, "bridge"),
    ("back", 3, 0, (-97, 65)),
]


def board_hints():
    return ping_screen(PAGER, (check, "1.6 s", C["text"], 3, 3), SAME,
                       HINTS_HOPS, focus=1, scroll=84)


TRUNCATED = [("You", True, True), ("Spencer Butte", False, True),
             ("Mt. Pisgah", False, True), ("7N*", True, True),
             (PEER, True, True)]
TRUNCATED_HOPS = [
    ("out", 4, 4, (-99, 70)),
    ("back", 1, 3, (-101, 80)), ("back", 2, 2, (-98, 55)),
    ("back", 3, 1, (-103, 20)), ("back", 4, 0, (-97, 65)),
]


def board_truncated():
    return ping_screen(PAGER, (check, "2.2 s", C["text"], 4, 4), TRUNCATED,
                       TRUNCATED_HOPS, out_lost=(0, 3, 2), focus=3,
                       scroll=196)


def board_no_reply():
    return ping_screen(PAGER, (warn, "No reply", C["amber"], None, None),
                       [("You", True, True), (PEER, True, True)], [],
                       dim=True, waiting=True)


def board_deck():
    return ping_screen(DECK, REPLY, SAME, SAME_HOPS, focus=1, scroll=74)


BOARDS = [
    ("Pager", "T-LoRa Pager, 480×222. The phones' two-way Ping, on the "
     "communicator's Ping screen. Turn moves, press selects, Backspace "
     "goes back.", PAGER, [
        ("1 · Same path both ways", board_reply(),
         "As the answer lands: the round trip, and each leg's hops, the way "
         "out over the way back. Ping again is where the wheel starts. The "
         "way out runs down the left rail and the way back up the right."),
        ("2 · Turned to a repeater", board_turned(),
         "Turning walks the repeaters top to bottom. You and the peer are "
         "not stops. The rails run through every row, so focus rings the "
         "stop's name, not the row. An unmatched hint asks who it is, as "
         "on Route."),
        ("3 · Different paths", board_different(),
         "A repeater only one leg crossed sits beside that leg's rail, "
         "tied to it alone; the other rail runs past. Each hop is numbered "
         "from its sender, in the gap just before the stop that heard it, "
         "with that reading beside it."),
        ("4 · Turned to the end", board_end(),
         "Below the path, Earlier lists this visit's pings and counts each "
         "leg's hops with the same triangles."),
        ("5 · Waiting", board_waiting(),
         "Sends as it opens, as Ping does today. Both rails are dotted until "
         "the answer comes back."),
        ("6 · Way out not reported", board_not_reported(),
         "A node that answers with a plain ack says nothing of the way out: "
         "a dotted rail with a question mark, and only the way back's hop "
         "count. Every repeater sits by the right rail."),
        ("7 · Answered on retry", board_retry(),
         "Only the Route Retry was answered: the retry arrows replace the "
         "check, as in Ping today, and the way out drawn is the retry's."),
        ("8 · Hints only, bridged hop", board_hints(),
         "A trace without signal names each hop but not how it was heard: "
         "bare triangles. Each leg's last hop is still the receiver's own "
         "reading. A hop over a link that is not radio reads Bridged."),
        ("9 · Way out truncated", board_truncated(),
         "The trace lost the way out's oldest hops; only 7N* is known. The "
         "hop count still gives the length, so the lost stretch is dotted "
         "and counts its unnamed repeaters."),
        ("10 · No reply", board_no_reply(),
         "Nothing came back. Both rails stay dotted, and Ping again is "
         "focused, so a press retries."),
    ]),
    ("T-Deck", "T-Deck, 320×240, in its own type scale.", DECK, [
        ("11 · Same path, on the T-Deck", board_deck(),
         "The Pager's layout in the T-Deck's smaller type. On both, each "
         "reading is dBm over SNR, as on the phones; set on one line, the "
         "two beside a gap collide even at 480 pixels."),
    ]),
]


def place(x, y, body, d, scale=2):
    g._clip_n[0] += 1
    cid = f"scr{g._clip_n[0]}"
    return ([f'<clipPath id="{cid}"><rect width="{d.w}" height="{d.h}"/>'
             f'</clipPath>',
             f'<g transform="translate({x},{y}) scale({scale})">'
             f'<g clip-path="url(#{cid})">'] + body + ["</g></g>"])


def board(x, y, title, body, notes, d):
    bw, bh = d.w * 2 + 2 * g.BEZ, d.h * 2 + 2 * g.BEZ
    o = [T(x, y - 14, title, 22, g.INK, 700)]
    o.append(R(x, y, bw, bh, "#050607", rx=16,
               extra=' filter="url(#shadow)"'))
    o += place(x + g.BEZ, y + g.BEZ, body, d)
    ny = y + bh + 30
    for line in g.wrap(notes, 17, bw - 10):
        o.append(T(x + 2, ny, line, 17, g.INK2))
        ny += 24
    return o, bh, ny - (y + bh)


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Two-way Ping · communicator", 56, g.INK, 700),
         T(margin, 178, "Drawn at 2×. The way out down the left "
           "rail, the way back up the right.", 22, g.INK2)]
    y = 270
    for title, intro, d, boards in BOARDS:
        o.append(T(margin, y, title, 34, g.INK, 700))
        o.append(T(margin, y + 38, intro, 19, g.INK2))
        y += 110
        for i in range(0, len(boards), cols):
            row = boards[i:i + cols]
            deepest, tall = 0, 0
            for j, (btitle, body, notes) in enumerate(row):
                x = margin + j * (g.BOARD_W + gap)
                part, bh, nh = board(x, y, btitle, body, notes, d)
                o += part
                deepest, tall = max(deepest, nh), max(tall, bh)
            y += tall + deepest + 80
        y += 20
    height = y
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{cwidth}" '
            f'height="{height}" viewBox="0 0 {cwidth} {height}" role="img" '
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">'
            f'Two-way Ping on the communicator, mockups</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
