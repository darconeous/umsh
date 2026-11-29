#!/usr/bin/env python3
"""Generate the communicator Map mockups as one SVG.

Drawn with generate.py's palette, type scale, avatars and rows, so these
boards match the messenger canvas. From this directory:

    python3 map.py ../communicator-map.svg
"""
import math
import random
import sys

import generate as g
from generate import C, CIRC, H, LINE, P, R, STRIP, T, W
from generate import F_BODY, F_SEC, F_SMALL
from route_ping import spinner

# Roles, as the avatars draw them: a circle chats, a triangle forwards, a
# hexagon is anything else.
g.NODES.update({
    "Basin Ridge": {"shape": "triangle"},
    "Mill Creek": {"shape": "triangle"},
})

# Everyone with a position, in meters east and north of the device, with
# what the card says about them. reported: placed by a repeater's listing.
NODES = [
    # name, east, north, route, bars, heard, saved, reported by
    ("Pat Okafor", 850, 900, "Direct", 3, "5m", True, None),
    ("Sam Ito", -900, -1500, "2 hops", None, "4h", True, None),
    ("Jo Reyes", -2600, 1400, "3 hops", None, "1h", True, None),
    ("Riverbend Camp", 3900, -2700, "Direct", 2, "3h", False, None),
    ("Lena Marsh", 4350, -3150, None, None, "2h", False, "Riverbend Camp"),
    ("Basin Ridge", -6200, 7400, "Direct", 1, "20m", False, None),
    ("Rick Alvarez", 11800, 2600, "3 hops", None, "3h", True, None),
    ("Mill Creek", -12000, -9000, "2 hops", None, "9h", False, None),
    ("Ana Kaye", 6900, 4300, "2 hops", None, "6h", False, None),
]
BY_NAME = {n[0]: n for n in NODES}
# Nodes that advertised only a coarse cell, by its size in meters. They draw
# hollow and stay out of the overview's framing.
COARSE = {"Ana Kaye": 5000}

MAP_TOP = STRIP
CARD_Y = 168  # the card along the bottom
CARD_H = H - CARD_Y
FRAME = (34, MAP_TOP + 22, W - 34, CARD_Y - 14)  # where framing fits nodes
# Framing one node leaves room for its full avatar and the north arrow.
FOCUS = (60, MAP_TOP + 30, W - 70, CARD_Y - 34)
NICE = [100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000]
DECK = False  # drawing the T-Deck's screen; see deck()


class deck:
    """Draw at the T-Deck's 320×240 while inside: the card along the bottom,
    framing clear of the buttons down the right edge."""
    SIZES = dict(W=320, H=240, CARD_Y=186, CARD_H=54, DECK=True)

    def __enter__(self):
        gl = globals()
        self.saved = {k: gl[k] for k in list(self.SIZES) + ["FRAME", "FOCUS"]}
        gl.update(self.SIZES)
        gl["FRAME"] = (34, MAP_TOP + 30, 320 - 50, 186 - 16)
        gl["FOCUS"] = (56, MAP_TOP + 36, 320 - 56, 186 - 30)

    def __exit__(self, *exc):
        globals().update(self.saved)


# ---------------------------------------------------------------- numbers
def meters(m):
    """As neighbors.rs prints a distance."""
    if m < 1000:
        return f"{m} m"
    if m < 10000:
        return f"{m // 1000}.{m % 1000 // 100} km"
    return f"{m // 1000} km"


def ring_label(m):
    return f"{m} m" if m < 1000 else f"{m / 1000:g} km"


def dist(e, n):
    return int(math.hypot(e, n))


def compass(e, n):
    """Eight-point bearing from the device."""
    a = math.degrees(math.atan2(e, n)) % 360
    return ["N", "NE", "E", "SE", "S", "SW", "W", "NW"][int((a + 22.5) // 45)
                                                      % 8]


# ---------------------------------------------------------------- framing
LAT = 45.5  # where the fixture sits; sets meters per pixel at each zoom
ZOOMS = range(8, 16)  # the levels the card holds


def mpp(z):
    """Meters per pixel of a 256-pixel web-mercator tile at zoom z."""
    return 40075016.686 * math.cos(math.radians(LAT)) / (256 * 2 ** z)


class View:
    """North-up around the device: meters to pixels. The scale is always
    one of the card's zoom levels, so tiles draw pixel for pixel."""

    def __init__(self, pts, rect=FRAME):
        x0, y0, x1, y1 = rect
        es = [p[0] for p in pts]
        ns = [p[1] for p in pts]
        self.me = ((max(es) + min(es)) / 2, (max(ns) + min(ns)) / 2)
        dx, dy = max(es) - min(es), max(ns) - min(ns)
        self.z = ZOOMS[0]
        for z in ZOOMS:
            if dx / mpp(z) <= x1 - x0 and dy / mpp(z) <= y1 - y0:
                self.z = z
        self.s = 1 / mpp(self.z)
        self.cx, self.cy = (x0 + x1) / 2, (y0 + y1) / 2

    @classmethod
    def at(cls, e, n, z, cx, cy):
        """Centered on a point at a chosen zoom, as movement mode is."""
        v = cls.__new__(cls)
        v.me, v.z, v.s, v.cx, v.cy = (e, n), z, 1 / mpp(z), cx, cy
        return v

    def px(self, e, n):
        return (self.cx + (e - self.me[0]) * self.s,
                self.cy - (n - self.me[1]) * self.s)

    def path(self, pts, close=False):
        d = " ".join(("M" if i == 0 else "L") + "%.1f %.1f" % self.px(*p)
                     for i, p in enumerate(pts))
        return d + (" Z" if close else "")

    def bar_step(self):
        """The nice distance whose scale bar is 40-100 px long."""
        for d in NICE:
            if d * self.s >= 40:
                return d
        return NICE[-1]


# ---------------------------------------------------------------- tiles
# What the card's tiles show, in meters east and north of the device, in the
# ordinary light street-map style most tile sets come in.
TILE = dict(land="#F2EFE9", forest="#C9DFB7", water="#AAD3DF",
            minor="#FFFFFF", minor_case="#D6CFC4", road="#FCD6A4",
            road_case="#C9A672", highway="#F4A98C", highway_case="#C27A62",
            label="#3E3E3E", water_label="#3F7898")
MARK_LINE = "#0B0D10"  # marker outlines: dark reads on light tiles and dark


def _wiggle(pts, step, amp, seed):
    """Subdivide a line and push each new point sideways, for rivers."""
    rnd = random.Random(seed)
    out = [pts[0]]
    for (e0, n0), (e1, n1) in zip(pts, pts[1:]):
        L = math.hypot(e1 - e0, n1 - n0)
        k = max(1, int(L / step))
        ux, uy = (e1 - e0) / L, (n1 - n0) / L
        for i in range(1, k + 1):
            t = i / k
            off = 0 if i == k else rnd.uniform(-amp, amp)
            out.append((e0 + (e1 - e0) * t - uy * off,
                        n0 + (n1 - n0) * t + ux * off))
    return out


def _blob(ce, cn, r, seed, n=28):
    rnd = random.Random(seed)
    ph = [rnd.uniform(0, 6.28) for _ in range(3)]
    pts = []
    for i in range(n):
        a = i / n * 2 * math.pi
        k = (1 + 0.22 * math.sin(2 * a + ph[0]) + 0.12 * math.sin(3 * a + ph[1])
             + 0.06 * math.sin(5 * a + ph[2]))
        pts.append((ce + r * k * math.cos(a), cn + r * k * math.sin(a)))
    return pts


def _grid(ce, cn, half, spacing, rot):
    """A town's streets: a rotated grid, trimmed to a disc."""
    c, sn = math.cos(math.radians(rot)), math.sin(math.radians(rot))
    lines = []
    k = int(half / spacing)
    for i in range(-k, k + 1):
        u = i * spacing
        span = math.sqrt(max(half * half - u * u, 0))
        for (a, b) in [((u, -span), (u, span)), ((-span, u), (span, u))]:
            lines.append([(ce + p[0] * c - p[1] * sn, cn + p[0] * sn + p[1] * c)
                          for p in (a, b)])
    return lines


FORESTS = [_blob(-9000, 3000, 4000, 1), _blob(6500, 9000, 5000, 2),
           _blob(-4000, -9500, 3500, 3), _blob(15000, -3000, 3000, 4),
           _blob(-1800, 3200, 900, 5), _blob(2600, 1600, 600, 6)]
LAKES = [_blob(-3300, -2400, 800, 7, 20), _blob(9500, 5600, 2200, 8)]
RIVER = _wiggle([(-30000, 9000), (-15000, 4000), (-6000, 1800),
                 (-1500, 900), (600, -300), (3800, -2300), (9000, -6000),
                 (20000, -15000), (30000, -20000)], 350, 160, 9)
HIGHWAY = [(-30000, -4000), (-8000, -1500), (-2000, -700), (2500, -200),
           (12000, 2000), (30000, 6000)]
ROADS = [
    [(300, 200), (-1200, 1300), (-2500, 2500), (-6000, 7000), (-9000, 15000)],
    [(300, 200), (2000, -1200), (4200, -2900), (9000, -8000)],
    [(0, 0), (-2500, -2000), (-5000, -4000), (-12000, -9000),
     (-20000, -13000)],
    [(800, 600), (1500, 6000), (1000, 20000)],
    [(4200, -2900), (8000, 400), (11800, 2600), (20000, 9000)],
]
STREETS = (_grid(300, 200, 1100, 170, 12) + _grid(4200, -2900, 550, 150, -8)
           + _grid(-6000, 7000, 600, 160, 20) + _grid(11800, 2300, 450, 150, 0)
           + _grid(-12000, -9000, 400, 150, 30))
PLACES = [("Cedar Falls", 300, 750, 9), ("Riverbend", 4200, -2350, 9),
          ("Basin", -6000, 7700, 10), ("Mill Creek", -12000, -8400, 10),
          ("Alder", 11800, 3000, 10), ("Lake Tamsin", 9500, 5600, 11)]


COVER_E = 7000  # where the partial card's tiles end


def basemap(v, x0=0, y1=H):
    """The tiles under the markers, at the view's zoom."""
    o = [R(x0, MAP_TOP, W - x0, y1 - MAP_TOP, TILE["land"])]
    for f in FORESTS:
        o.append(P(v.path(f, True), fill=TILE["forest"]))
    o.append(P(v.path(RIVER), TILE["water"], sw=max(2.5, 70 * v.s)))
    for lake in LAKES:
        o.append(P(v.path(lake, True), fill=TILE["water"]))
    if v.z >= 12:
        sw = 1.6 if v.z < 14 else 3
        for st in STREETS:
            o.append(P(v.path(st), TILE["minor_case"], sw=sw + 1.4))
        for st in STREETS:
            o.append(P(v.path(st), TILE["minor"], sw=sw))
    rw = 1.6 if v.z < 11 else 2.6 if v.z < 13 else 3.6
    for r in ROADS:
        o.append(P(v.path(r), TILE["road_case"], sw=rw + 1.4))
    for r in ROADS:
        o.append(P(v.path(r), TILE["road"], sw=rw))
    o.append(P(v.path(HIGHWAY), TILE["highway_case"], sw=rw + 2.8))
    o.append(P(v.path(HIGHWAY), TILE["highway"], sw=rw + 1.4))
    for name, e, n, zmin in PLACES:
        if v.z < zmin - 1 or v.z > zmin + 4:
            continue
        x, y = v.px(e, n)
        if name == "Lake Tamsin":
            o.append(T(x, y + 4, name, 13, TILE["water_label"], 600, "middle",
                       extra=' font-style="italic"'))
            continue
        y += 18  # under the town, clear of what stands on it
        o.append(T(x, y + 4, name, 13 if v.z < 12 else 14, TILE["label"],
                   600, "middle", extra=' stroke="#FFFFFF" '
                   'stroke-width="3" paint-order="stroke"'))
    return o


def basemap_up(v, k, x0=0):
    """Closer than the card's deepest zoom: its tile from k levels up, drawn
    2^k times larger, so the same features come out coarse and blocky."""
    up = View.at(*v.me, v.z - k, v.cx, v.cy)
    return g.clip(g.scaled(basemap(up, x0), v.cx, v.cy, 2 ** k), x0, MAP_TOP,
                  W - x0, H - MAP_TOP)


# ---------------------------------------------------------------- glyphs
def you_dot(x, y):
    """The device: the accent dot, haloed, as the phones draw a fix."""
    return [CIRC(x, y, 11, C["accent"]).replace("/>", ' opacity="0.22"/>'),
            CIRC(x, y, 5.5, C["accent"], "#fff", 2)]


def marker(x, y, name, dim=False):
    """A node at overview size: its avatar's shape and color, no letters."""
    shape = g.NODES.get(name, {}).get("shape", "circle")
    if dim:
        return [CIRC(x, y, 3, "#8A9099", "#FFFFFF", 1)]
    fill = g.avatar(0, 0, 6, name)[0]
    col = fill.split('fill="')[1].split('"')[0]
    path = g.peer_outline(x, y, 12, shape)
    if name in COARSE:
        # Hollow: somewhere in a cell, not at this point.
        if path is None:
            return [CIRC(x, y, 6.5, "#FFFFFF", MARK_LINE, 3.6),
                    CIRC(x, y, 6.5, stroke=col, sw=2.2)]
        return [P(path, MARK_LINE, "#FFFFFF", sw=3.6), P(path, col, sw=2.2)]
    o = []
    if BY_NAME.get(name, (None,) * 8)[7]:
        o.append(CIRC(x, y + 0.5, 10, "#FFFFFF", MARK_LINE, 1.3).replace(
            "/>", ' stroke-dasharray="2.5 2.5"/>'))
    if path is None:
        o.append(CIRC(x, y, 6, col, MARK_LINE, 1.5))
    else:
        o.append(P(path, MARK_LINE, col, sw=1.5))
    return o


def focused_marker(x, y, name):
    o = []
    if BY_NAME[name][7]:
        o.append(CIRC(x, y, 21, "#FFFFFF", MARK_LINE, 1.4).replace(
            "/>", ' stroke-dasharray="3 3"/>'))
    o.append(CIRC(x, y, 17, C["bg"], C["accent"], 2.2))
    o += g.avatar(x, y, 13, name)
    return o


def cluster(x, y, n):
    return [CIRC(x, y, 10, C["menu"], C["text2"], 1.4),
            T(x, y + 5, str(n), F_SMALL - 2, C["text"], 700, "middle")]


def north(x, y):
    return [R(x - 11, y - 14, 22, 40, C["bg"], rx=7,
              extra=' opacity="0.72"'),
            P(f"M{x} {y-9} L{x+5} {y+4} L{x} {y+1} L{x-5} {y+4} Z",
              fill=C["text2"]),
            T(x, y + 19, "N", 12, C["text2"], 700, "middle")]


def chip(x, y, state, inner):
    """A round-cornered button drawn on the map. state: 'idle', 'focus' (the
    stop the wheel is on) or 'on' (its mode is active)."""
    s = 30
    if state == "on":
        o = [R(x - s / 2, y - s / 2, s, s, C["accent"], rx=8)]
        col = "#FFFFFF"
    elif state == "focus":
        o = [R(x - s / 2, y - s / 2, s, s, C["focus"], rx=8,
               stroke=C["accent"], sw=2)]
        col = C["accent"]
    else:
        o = [R(x - s / 2, y - s / 2, s, s, C["bg"], rx=8,
               extra=' opacity="0.8"')]
        col = C["text2"]
    return o + inner(x, y, col)


def glyph_move(cx, cy, col):
    """Four-way arrows."""
    o = [P(f"M{cx-7} {cy} H{cx+7} M{cx} {cy-7} V{cy+7}", col, sw=1.8)]
    for dx, dy in [(0, -1), (0, 1), (-1, 0), (1, 0)]:
        tx, ty = cx + 9 * dx, cy + 9 * dy
        px, py = -dy, dx
        o.append(P(f"M{tx} {ty} L{tx - 4*dx + 3.5*px} {ty - 4*dy + 3.5*py} "
                   f"L{tx - 4*dx - 3.5*px} {ty - 4*dy - 3.5*py} Z", fill=col))
    return o


def glyph_plus_small(cx, cy, col):
    return [P(f"M{cx-7} {cy} H{cx+7} M{cx} {cy-7} V{cy+7}", col, sw=2.4)]


def glyph_minus(cx, cy, col):
    return [P(f"M{cx-7} {cy} H{cx+7}", col, sw=2.4)]


def glyph_back(cx, cy, col):
    return [P(f"M{cx+3} {cy-7} L{cx-4} {cy} L{cx+3} {cy+7}", col, sw=2.4)]


def crosshair(x, y):
    o = []
    for col, sw in [("#FFFFFF", 4.5), (MARK_LINE, 1.8)]:
        o.append(P(f"M{x-14} {y} H{x-5} M{x+5} {y} H{x+14} "
                   f"M{x} {y-14} V{y-5} M{x} {y+5} V{y+14}", col, sw=sw))
    return o


def glyph_map(cx, cy, col):
    """The rail's Map: a folded map."""
    return [P(f"M{cx-8} {cy-5} L{cx-3} {cy-7} L{cx+3} {cy-5} L{cx+8} {cy-7} "
              f"V{cy+5} L{cx+3} {cy+7} L{cx-3} {cy+5} L{cx-8} {cy+7} Z "
              f"M{cx-3} {cy-7} V{cy+5} M{cx+3} {cy-5} V{cy+7}", col, sw=1.3)]


def pin(cx, cy, col, k=1.0):
    return [P(f"M{cx} {cy+12*k} C{cx-4*k} {cy+5*k} {cx-9*k} {cy+1*k} "
              f"{cx-9*k} {cy-5*k} A{9*k} {9*k} 0 0 1 {cx+9*k} {cy-5*k} "
              f"C{cx+9*k} {cy+1*k} {cx+4*k} {cy+5*k} {cx} {cy+12*k} Z",
              col, sw=2 * k),
            CIRC(cx, cy - 5 * k, 3.2 * k, stroke=col, sw=2 * k)]


def arrow(cx, cy, e, n, col):
    """A small arrow pointing along the bearing."""
    a = math.atan2(e, n)
    o = f'<g transform="translate({cx:.1f},{cy:.1f}) rotate({math.degrees(a):.1f})">'
    return [o, P("M0 -6 L4.5 5 L0 2.5 L-4.5 5 Z", fill=col), "</g>"]


def rail4(active, focused=False, unread=1):
    """The rail with Map between Peers and Device: four cells, the glyph
    over its name, tighter than three."""
    rw = g.RAIL_W
    o = [R(0, STRIP, rw, H - STRIP, C["chrome"]),
         LINE(rw - 0.5, STRIP, rw - 0.5, H)]
    items = [("Chats", g.glyph_chats), ("Peers", g.glyph_peers),
             ("Map", glyph_map), ("Device", g.glyph_device)]
    cell = (H - STRIP) / 4
    for i, (name, fn) in enumerate(items):
        y0 = STRIP + i * cell
        on = name == active
        col = C["accent"] if on else C["text3"]
        if on and focused:
            o.append(R(4, y0 + 3, rw - 8, cell - 6, C["focus"], rx=8,
                       stroke=C["accent"], sw=1.8))
        elif on:
            o.append(R(0, y0 + 8, 4, cell - 16, C["accent"], rx=2))
        cx, cy = rw / 2, y0 + 18
        o += g.scaled(fn(cx, cy, col), cx, cy, 1.3)
        o.append(T(cx, y0 + 43, name, F_SMALL - 2, col, 700 if on else 500,
                   "middle"))
        if name == "Chats" and unread:
            o.append(CIRC(cx + 12, cy - 9, 7.5, C["red"]))
            o.append(T(cx + 12, cy - 5, str(unread), 11.5, "#fff", 700,
                       "middle"))
    return o


# ---------------------------------------------------------------- the map
def plot(names, focus=None, fix=True, dim=(), rect=None, frame=None,
         tiles=True, x0=0, bar_y=None, view=None, up=0, move="idle",
         cross=False):
    """The map layer: tiles, a scale bar, then markers, clustering those
    that would touch. frame: the names framing fits (all but coarse cells by
    default); the device is always in it when it has a fix. view: a fixed
    view, as movement mode has. up: levels past the card's deepest zoom.
    move: the Move chip's state, None for no chip (the rail's preview)."""
    bar_y = CARD_Y - 12 if bar_y is None else bar_y
    if frame is None:
        frame = [n for n in names if n not in COARSE]
    rect = rect or (FOCUS if focus else FRAME)
    pts = [BY_NAME[n][1:3] for n in frame]
    if fix:
        pts.append((0, 0))
    v = view or View(pts, rect)
    if up:
        o = basemap_up(v, up, x0)
    elif tiles == "partial":
        # The card's tiles stop at a meridian east of the device.
        o = [R(x0, MAP_TOP, W - x0, H - MAP_TOP, C["bg"])] + no_tiles(x0)
        edge = v.px(COVER_E, 0)[0]
        o += g.clip(basemap(v, x0), x0, MAP_TOP, edge - x0, H - MAP_TOP)
    elif tiles:
        o = basemap(v, x0)
    else:
        o = [R(x0, MAP_TOP, W - x0, H - MAP_TOP, C["bg"])]
        o += no_tiles(x0)
    if focus and fix:
        fx, fy = v.px(*BY_NAME[focus][1:3])
        mx, my = v.px(0, 0)
        o.append(P(f"M{mx:.1f} {my:.1f} L{fx:.1f} {fy:.1f}", "#1C64C8",
                   sw=2, extra=' stroke-dasharray="5 4"'))
    # Cluster what would touch, the focused node never.
    placed = []
    for n in names:
        if n == focus or n in dim:
            continue
        x, y = v.px(*BY_NAME[n][1:3])
        for c in placed:
            if math.hypot(c[0] - x, c[1] - y) < 13:
                c[2].append(n)
                break
        else:
            placed.append([x, y, [n]])
    for n in dim:
        o += marker(*v.px(*BY_NAME[n][1:3]), n, dim=True)
    for x, y, group in placed:
        if not (x0 - 10 < x < W + 10 and MAP_TOP - 10 < y < H + 10):
            continue
        o += cluster(x, y, len(group)) if len(group) > 1 else marker(
            x, y, group[0])
    if fix:
        o += you_dot(*v.px(0, 0))
    if focus:
        o += focused_marker(*v.px(*BY_NAME[focus][1:3]), focus)
    if cross:
        o += crosshair(v.cx, v.cy)
    o += north(W - 18, MAP_TOP + 18)
    o += scale_bar(v, x0, bar_y)
    if DECK:
        # Touch: back, zoom and Move as buttons down the right edge.
        o += chip(22, MAP_TOP + 20, "idle", glyph_back)
        o += chip(W - 20, MAP_TOP + 64, "idle", glyph_plus_small)
        o += chip(W - 20, MAP_TOP + 100, "idle", glyph_minus)
    if move:
        o += chip(W - 20, CARD_Y - 22, move, glyph_move)
    return o


def no_tiles(x0):
    """Where the card holds no tile: a faint grid, so panning still reads."""
    o = []
    for x in range(x0 + 24, W, 48):
        o.append(LINE(x, MAP_TOP, x, H, "#161A20"))
    for y in range(MAP_TOP + 16, H, 48):
        o.append(LINE(x0, y, W, y, "#161A20"))
    return o


def scale_bar(v, x0=0, y=CARD_Y - 12):
    d = v.bar_step()
    L = d * v.s
    x = x0 + 12
    label = ring_label(d)
    tw = g.tw(label, 13, True)
    return [R(x - 5, y - 13, L + tw + 22, 19, C["bg"], rx=5,
              extra=' opacity="0.72"'),
            P(f"M{x} {y-5} V{y} H{x+L:.1f} V{y-5}", C["text"], sw=1.6),
            T(x + L + 7, y + 1, label, 13, C["text2"], 600)]


def card_frame():
    return [R(0, CARD_Y, W, CARD_H, C["panel"]),
            LINE(0, CARD_Y + 0.5, W, CARD_Y + 0.5, C["menuline"])]


def node_card(name, fix=True, stop=None):
    """The focused node: who, how it is reached, and where."""
    _, e, n, route, bars, heard, saved, by = BY_NAME[name]
    o = card_frame()
    cy = CARD_Y + CARD_H / 2
    o += g.avatar(26, cy, 16, name)
    o.append(T(52, CARD_Y + 23, name, F_BODY, C["text"], 700))
    x = 52
    if by:
        line = f"Reported by {by} · {heard}"
    else:
        if bars:
            o += g.signal_bars(x, CARD_Y + 44, bars)
            x += 22
        line = f"{route} · {heard}"
    cell = COARSE.get(name)
    if cell:
        line += f" · ±{ring_label(cell)}"
    o.append(T(x, CARD_Y + 45, line, F_SMALL, C["text3"], 500))
    if fix:
        d = dist(e, n)
        shown = f"~{round(d / 1000)} km" if cell else meters(d)
        o.append(T(W - 12, CARD_Y + 23, shown, F_BODY,
                   C["text"], 700, "end"))
        b = compass(e, n)
        o.append(T(W - 12, CARD_Y + 45, b, F_SMALL, C["text2"], 600, "end"))
        o += arrow(W - 22 - g.tw(b, F_SMALL, True), CARD_Y + 39, e, n,
                   C["text2"])
    if stop:
        o.append(T(W - 12 if not fix else W - 100, CARD_Y + 23, stop,
                   F_SMALL, C["text3"], 500, "end"))
    return o


def overview_card(count, heard="Past day", fix="fix", extra=None):
    o = card_frame()
    o.append(T(14, CARD_Y + 23, f"{count} nodes", F_BODY, C["text"], 700))
    o.append(T(14, CARD_Y + 45, heard + (f" · {extra}" if extra else ""),
               F_SMALL, C["text3"], 500))
    right = W - 14
    if fix == "fix":
        o.append(T(right, CARD_Y + 23, "±4 m", F_SEC, C["text2"], 600,
                   "end"))
        o += g.scaled(g.gnss(right - 62, CARD_Y + 17, C["green"]),
                      right - 62, CARD_Y + 17, 1.5)
    elif fix == "searching":
        o.append(T(right, CARD_Y + 23, "No fix", F_SEC, C["text2"], 600,
                   "end"))
        o += spinner(right - 66, CARD_Y + 17, 2, r=6)
    else:
        o.append(T(right, CARD_Y + 23, "GNSS off", F_SEC, C["text3"], 600,
                   "end"))
    return o


def moving_card(e, n):
    """Movement mode with nothing under the crosshair: where it is."""
    o = card_frame()
    o.append(T(14, CARD_Y + 23, "Moving", F_BODY, C["text"], 700))
    o.append(T(14, CARD_Y + 45, f"{meters(dist(e, n))} {compass(e, n)} of you",
               F_SMALL, C["text3"], 500))
    return o


def deck_status():
    """The T-Deck's status strip, at its 320-pixel width."""
    o = [R(0, 0, W, STRIP, C["chrome"])]
    o.append(T(8, 16.5, g.DEVICE_NAME, F_SMALL, C["text2"], 600))
    o.append(T(W / 2, 16.5, "14:32", F_SMALL, C["text"], 700, "middle"))
    o += g.scaled(g.battery(W - 31, 6.5, 3), W - 21, 11, 1.3)
    o += g.scaled(g.gnss(W - 54, 11), W - 54, 11, 1.3)
    o += g.scaled(g.bt(W - 74, 11), W - 74, 11, 1.3)
    return o


def screen(layer, card, strip=True):
    o = list(layer) + list(card)
    if strip:
        o += deck_status() if DECK else g.status()
    return o


ALL = [n[0] for n in NODES]


def nearest_first():
    return sorted(ALL, key=lambda n: dist(*BY_NAME[n][1:3]))


# ---------------------------------------------------------------- screens
def screen_rail():
    layer = plot(ALL, x0=g.RAIL_W,
                 rect=(g.RAIL_W + 24, MAP_TOP + 20, W - 30, H - 16),
                 bar_y=H - 10, move=None)
    return screen(layer + rail4("Map", focused=True), [])


def screen_overview():
    return screen(plot(ALL), overview_card(len(ALL)))


def screen_focus(name):
    return screen(plot(ALL, focus=name, frame=[name]),
                  node_card(name))


def screen_far():
    return screen(plot(ALL, focus="Rick Alvarez", frame=["Rick Alvarez"]),
                  node_card("Rick Alvarez"))


def screen_hold():
    o = screen_focus("Pat Okafor")[:-len(g.status())]
    labels = ["Message", "Show peer", "Ping"]
    mw = 190
    mh = len(labels) * 32 + 10
    mx, my = W - 8 - mw, CARD_Y - mh - 6
    o += g.menu_card(mx, my, mw, mh)
    o += g.menu_items(mx, my + 5, mw, labels, 0)
    o += g.status()
    return o


def screen_filter():
    o = screen_overview()[:-len(g.status())]
    mw, ih = 220, 32
    labels = ["Past hour", "Past day", "Past week", "Any time"]
    mh = len(labels) * ih + 10 + 38
    mx, my = W - 8 - mw, STRIP + 6
    o += g.menu_card(mx, my, mw, mh)
    o += g.menu_items(mx, my + 5, mw, labels, 1)
    o += g.check_mark(mx + mw - 24, my + 5 + ih + ih / 2, C["accent"])
    yy = my + 5 + len(labels) * ih
    o.append(LINE(mx + 10, yy + 0.5, mx + mw - 10, yy + 0.5, C["menuline"]))
    o.append(T(mx + 16, yy + 26, "Saved only", F_BODY, C["text"]))
    o += g.scaled(g.switch(mx + mw - 14, yy + 19, False), mx + mw - 34,
                  yy + 19, 0.85)
    o += g.status()
    return o


def screen_typed():
    match = [n for n in ALL if "ri" in n.lower()]
    rest = [n for n in ALL if n not in match]
    layer = plot(ALL, focus="Riverbend Camp", frame=match, dim=rest)
    fw = 30 + g.tw("ri", F_BODY)
    layer += g.field_frame(8, MAP_TOP + 8, fw + 14, 30, "active", rx=12)
    layer += g.scaled(magnifier(22, MAP_TOP + 23, C["text3"]), 22,
                      MAP_TOP + 23, 0.9)
    layer.append(T(34, MAP_TOP + 30, "ri", F_BODY, C["text"]))
    layer.append(g.caret(34 + g.tw("ri", F_BODY) + 1, MAP_TOP + 13))
    return screen(layer, node_card("Riverbend Camp"))


def magnifier(cx, cy, col):
    return [CIRC(cx - 2, cy - 2, 5, stroke=col, sw=2),
            P(f"M{cx+2} {cy+2} L{cx+6} {cy+6}", col, sw=2.2)]


def screen_peer():
    o = [R(0, 0, W, H, C["bg"])]
    body = []
    y = STRIP
    body += g.detail_head("Pat Okafor", "peer", "Saved peer · Direct", y)
    body.append(T(10, y + 77, g.address("Pat Okafor"), F_SMALL, C["text2"],
                  mono=True))
    yy = y + 84
    for label, val, chev, focused in [
        ("Message", None, True, False),
        ("Share contact", None, True, False),
        ("Location", "1.2 km NE", True, True),
        ("Route", "Direct · −97 dBm", False, False),
    ]:
        body += g.setting_row(0, yy, label, val, focused, chev=chev, rh=34)
        yy += 34
    o += g.clip(body, 0, STRIP, W, H - STRIP)
    o += g.status()
    return o


def screen_no_fix():
    return screen(plot(ALL, fix=False), overview_card(len(ALL),
                                                      fix="searching"))


def screen_no_fix_node():
    return screen(plot(ALL, focus="Basin Ridge", fix=False,
                       frame=["Basin Ridge", "Jo Reyes"]),
                  node_card("Basin Ridge", fix=False))


def screen_empty():
    v = View([(-1600, -700), (1600, 900)])
    o = basemap(v) + you_dot(*v.px(0, 0))
    o.append(R(90, 52, 300, 152, C["panel"], rx=14, stroke=C["menuline"],
               ))
    o += pin(W / 2, 78, C["text3"], 1.2)
    o.append(T(W / 2, 124, "No recent locations", F_BODY, C["text2"], 600,
               "middle"))
    bw = 180
    bx = (W - bw) / 2
    o.append(R(bx, 146, bw, 36, C["focus"], rx=10, stroke=C["accent"],
               sw=1.6))
    o.append(T(W / 2, 170, "Show older", F_BODY, C["accent"], 700, "middle"))
    o += north(W - 18, MAP_TOP + 18)
    o += scale_bar(v, 0, H - 10)
    return o + g.status()


def screen_beyond():
    return screen(plot(ALL, focus="Rick Alvarez", frame=["Rick Alvarez"],
                       tiles="partial"), node_card("Rick Alvarez"))


def screen_bare_overview():
    return screen(plot(ALL, tiles=False), overview_card(len(ALL)))


def map_center():
    return W / 2, (MAP_TOP + CARD_Y) / 2


def screen_move_stop():
    return screen(plot(ALL, move="focus"), overview_card(len(ALL)))


def screen_moving(e=-600, n=2700, z=12, up=0):
    v = View.at(e, n, z, *map_center())
    return screen(plot(ALL, view=v, move="on", cross=True, up=up),
                  moving_card(e, n))


def screen_moving_near():
    v = View.at(3480, -2420, 13, *map_center())
    return screen(plot(ALL, focus="Riverbend Camp", view=v, move="on",
                       cross=True), node_card("Riverbend Camp"))


def screen_coarse():
    return screen(plot(ALL, focus="Ana Kaye", frame=["Ana Kaye"]),
                  node_card("Ana Kaye"))


def screen_deck_overview():
    return screen(plot(ALL), overview_card(len(ALL)))


def screen_deck_focus():
    return screen(plot(ALL, focus="Pat Okafor", frame=["Pat Okafor"]),
                  node_card("Pat Okafor"))


def screen_deck_moving():
    return screen_moving(-1500, 2200, 12)


with deck():
    DECK_BOARDS = [
        ("Overview", screen_deck_overview(),
         "The same map at 320×240. Back, zoom in and out, and Move are "
         "buttons down the edges. Rolling the trackball steps as the wheel "
         "does, on either axis."),
        ("A node", screen_deck_focus(),
         "Tapping a marker focuses it. Tapping a cluster zooms in one level "
         "around it."),
        ("Dragged", screen_deck_moving(),
         "A drag pans and turns movement mode on by itself. The trackball "
         "pans too, and + and − zoom. Back leaves movement mode, then the "
         "map."),
    ]


BOARDS = [
    ("The map", "Map is a fourth section on the rail. It draws every node "
     "that placed itself, around the device's own fix, north up, over map "
     "tiles from the SD card. The wheel steps through nodes nearest first "
     "and the map reframes to each.", [
        ("Rail, Map focused", screen_rail(),
         "Map sits between Peers and Device. Four cells are tighter than "
         "three: the glyph sits over a smaller name."),
        ("Overview", screen_overview(),
         "Entering frames the device and every node heard in the past day, "
         "at the closest tile zoom that fits them all, so tiles draw pixel "
         "for pixel. Markers are the avatars' shapes and colors without "
         "letters; ones that would touch merge into a count."),
        ("Nearest", screen_focus("Pat Okafor"),
         "Turning steps to the nearest node and frames it with the device. "
         "The card is the node: how it is reached and when it was heard, "
         "with distance and bearing on the right."),
        ("A repeater", screen_focus("Riverbend Camp"),
         "Further turns go outward. The focused marker is the full avatar, "
         "so its hint reads, ringed in the accent. Turning back past the "
         "nearest returns to the overview."),
        ("Placed by a repeater", screen_focus("Lena Marsh"),
         "A node that never placed itself, put on the map by a repeater's "
         "listing, wears a dashed ring. Its card says which repeater "
         "reported it instead of the route."),
        ("Far away", screen_far(),
         "Framing zooms out a level at a time. The scale bar steps 1-2-5 "
         "and stays 40 to 100 pixels long."),
        ("A coarse position", screen_coarse(),
         "A node that shared only a rough area draws hollow and stays out "
         "of the overview's framing. Its card gives the distance as "
         "approximate and the area's size after when it was heard."),
    ]),
    ("Moving around", "Move is a stop on the wheel between the overview and "
     "the nearest node. Pressing it lets the map be panned and zoomed by "
     "hand.", [
        ("Move", screen_move_stop(),
         "One turn from the overview, the Move button takes the focus "
         "ring. The map does not change."),
        ("Moving", screen_moving(),
         "Pressed, Move fills in and a crosshair marks the center. WASD "
         "pans, the wheel zooms a level per step. The card says where the "
         "crosshair is."),
        ("Over a node", screen_moving_near(),
         "When a marker is near the crosshair, the card is that node. A "
         "press focuses it and leaves movement mode. Backspace leaves too, "
         "returning to the framing from before."),
    ]),
    ("Acting on a node", "A press opens what Peers would; holding the "
     "wheel opens the focused node's menu.", [
        ("Holding the wheel", screen_hold(),
         "The node's menu, over the map. A node known only by a hint offers "
         "to ask who holds it, as Neighbors does."),
        ("From the peer", screen_peer(),
         "A peer with a position gains a Location row: distance and "
         "bearing, or its age without a fix. Pressing it opens Map on "
         "that peer."),
    ]),
    ("Showing less", "Typing narrows the map, as it narrows any list. A "
     "press on the overview picks how recent a position must be.", [
        ("How recent", screen_filter(),
         "The phones' recency choices, Past day first. Saved only keeps "
         "saved peers. The overview's second line names what is shown."),
        ("Typing", screen_typed(),
         "Letters filter by name. The rest shrink to dots, framing covers "
         "the matches, and turning steps through them. Backspace erases, "
         "then leaves the filter. In movement mode WASD pans instead."),
    ]),
    ("Without a fix", "Nodes still place themselves when the device "
     "cannot.", [
        ("No fix", screen_no_fix(),
         "No dot, and framing covers the nodes alone. Turning steps "
         "through them by name."),
        ("A node, no fix", screen_no_fix_node(),
         "No distance or bearing without a fix of our own."),
        ("Nothing recent", screen_empty(),
         "No node placed itself in the past day. The map still shows where "
         "the device is. Show older widens to Any time."),
    ]),
    ("Tiles", "The card holds what its owner loaded: ordinary light tiles, "
     "for some area, down to some zoom. The map never depends on it.", [
        ("Closer than the card", screen_moving(600, 0, 15, up=2),
         "Zoomed past the card's deepest level, the map enlarges the tile "
         "from up to two levels above: blocky, but still the place."),
        ("Beyond the tiles", screen_beyond(),
         "Past the card's area, or more than two levels past its deepest "
         "zoom, the map draws a faint grid where tiles would be. Markers, "
         "framing and the card are unchanged."),
        ("No card", screen_bare_overview(),
         "With no SD card, or none holding tiles, the whole map is the "
         "grid."),
    ]),
    ("T-Deck", "The T-Deck adds touch. Its keyboard filters and moves as the "
     "Pager's does.", [b + ("deck",) for b in DECK_BOARDS]),
]

DECK_W, DECK_H = 320 * g.SCALE + 2 * g.BEZ, 240 * g.SCALE + 2 * g.BEZ


def deck_board(x, y, title, body, notes):
    """A T-Deck board: the Pager's board at the T-Deck's panel size."""
    o = [T(x, y - 14, title, 22, g.INK, 700)]
    o.append(R(x, y, DECK_W, DECK_H, "#050607", rx=16,
               extra=' filter="url(#shadow)"'))
    o.append(f'<clipPath id="deck{x}_{y}"><rect width="320" height="240"/>'
             f'</clipPath><g transform="translate({x + g.BEZ},{y + g.BEZ}) '
             f'scale({g.SCALE})"><g clip-path="url(#deck{x}_{y})">')
    o += body
    o.append("</g></g>")
    ny = y + DECK_H + 30
    for line in g.wrap(notes, 17, DECK_W - 10):
        o.append(T(x + 2, ny, line, 17, g.INK2))
        ny += 24
    return o


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Map · communicator", 56, g.INK, 700),
         T(margin, 178, "T-LoRa Pager, 480×222, and T-Deck, 320×240, drawn "
           "at 2×. Turn moves, press selects, hold opens a menu, Backspace "
           "goes back.", 22, g.INK2)]
    y = 270
    num = 0
    for title, intro, boards in BOARDS:
        o.append(T(margin, y, title, 34, g.INK, 700))
        lines = g.wrap(intro, 19, cw)
        for i, line in enumerate(lines):
            o.append(T(margin, y + 38 + i * 26, line, 19, g.INK2))
        y += 110 + (len(lines) - 1) * 26
        for i in range(0, len(boards), cols):
            row = boards[i:i + cols]
            deepest, tallest = 0, 0
            for j, b in enumerate(row):
                num += 1
                btitle, body, notes = b[:3]
                on_deck = len(b) > 3
                draw = deck_board if on_deck else g.board
                bw = DECK_W if on_deck else g.BOARD_W
                x = margin + j * (g.BOARD_W + gap)
                o += draw(x, y, f"{num} · {btitle}", body, notes)
                deepest = max(deepest, len(g.wrap(notes, 17, bw - 10)))
                tallest = max(tallest, DECK_H if on_deck else g.BOARD_H)
            y += tallest + 30 + deepest * 24 + 80
        y += 20
    height = y
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{cwidth}" '
            f'height="{height}" viewBox="0 0 {cwidth} {height}" role="img" '
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">Map '
            f'on the communicator, mockups</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
