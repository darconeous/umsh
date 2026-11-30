#!/usr/bin/env python3
"""Write the synthetic map tiles the host communicator's map tours read.

A folder laid out as a communicator's SD card: `tiles/{z}/{x}/{y}.png`,
standard 256x256 Web Mercator XYZ tiles. Nothing here is map data: land is
flat, a computed band stands in for a river, and a graticule runs across it.
Each place the fixture puts on the map (`FIX` and `PLACES` in
crates/umsh-ux-communicator/src/fixture.rs, repeated below; change both
together) is drawn as a cross longer than a marker is wide, so a marker
drawn where the tiles are aligned sits centered on its cross.

Some levels are left out on purpose: 14 is drawn from 13 enlarged twice, 16
and 17 from 15 enlarged twice and four times, and 7 and above have no level
within two, so the grid stands in. The deeper levels cover only part of the
area, so the grid shows past their edges too. One level is 1-bit, one 2-bit,
and one carries tRNS, so the decoder's low-depth and transparency paths run.

Usage: scripts/map_tile_card.py [OUT_DIR]
(default firmware/host-communicator/card)
"""

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from map_tile_fixtures import PALETTE, png  # noqa: E402

# The fixture's own fix and its placed nodes, in millionths of a degree.
FIX = (46_852_450, -121_760_550)
PLACES = [
    (46_860_543, -121_749_371),
    (46_865_035, -121_794_749),
    (46_875_727, -121_605_309),
    (46_828_157, -121_709_287),
    (46_913_015, -121_802_496),
    (46_797_935, -121_676_182),
    (46_997_079, -121_523_367),
]

# The area each level covers: south, west, north, east, in degrees.
WHOLE = (46.70, -121.95, 47.10, -121.35)
MIDDLE = (46.78, -121.85, 46.95, -121.60)
NEAR = (46.835, -121.80, 46.875, -121.73)
# Each level: the area it covers, its bit depth, the graticule's step in
# degrees, and whether land is transparent (tRNS) and water half so.
LEVELS = {
    8: (WHOLE, 1, 0.5, False),
    9: (WHOLE, 2, 0.25, False),
    10: (WHOLE, 4, 0.1, True),
    11: (WHOLE, 4, 0.05, False),
    12: (WHOLE, 4, 0.025, False),
    13: (MIDDLE, 4, 0.01, False),
    15: (NEAR, 4, 0.0025, False),
}

LAND, WATER, LINE, MARK, FOREST = 0, 1, 2, 3, 4
COLORS = [
    (0xF2, 0xEF, 0xE9),  # land
    (0xAA, 0xD3, 0xDF),  # water
    (0xC8, 0xC2, 0xB8),  # graticule
    (0xD0, 0x40, 0x30),  # a place's cross
    (0xC9, 0xDF, 0xB7),  # forest
]


def world(lat, lon):
    """A position as a fraction of the Mercator square: x east, y south."""
    lat = math.radians(lat)
    x = (lon + 180.0) / 360.0
    y = (1.0 - math.log(math.tan(lat) + 1.0 / math.cos(lat)) / math.pi) / 2.0
    return x, y


def lon_of(x):
    return x * 360.0 - 180.0


def lat_of(y):
    return math.degrees(math.atan(math.sinh(math.pi * (1.0 - 2.0 * y))))


def tile(z, tx, ty, depth, step, transparent):
    side = 256 << z
    left, top = tx * 256, ty * 256
    # Per column: longitude, whether a graticule line falls in it, and the
    # river's center as a world y. Per row: latitude, and a line.
    lons = [lon_of((left + i + 0.5) / side) for i in range(256)]
    lats = [lat_of((top + j + 0.5) / side) for j in range(256)]

    def lines(values):
        out = []
        for i, v in enumerate(values):
            nxt = values[i + 1] if i + 1 < len(values) else v + (v - values[i - 1])
            out.append(math.floor(v / step) != math.floor(nxt / step))
        return out

    col_line, row_line = lines(lons), lines(lats)
    river = [46.85 + 0.03 * math.sin((lon + 121.6) * 25.0) for lon in lons]
    # The river is 300 m wide, at least two pixels.
    half = max(0.0014, 2.0 / side * 360.0)
    # Crosses at every place, in this tile's pixels: arms 18 px from the
    # center, 3 px thick.
    crosses = []
    for lat, lon in [FIX] + PLACES:
        wx, wy = world(lat / 1e6, lon / 1e6)
        cx, cy = wx * side - left, wy * side - top
        if -20 < cx < 276 and -20 < cy < 276:
            crosses.append((cx, cy))

    def pixel(i, j):
        for cx, cy in crosses:
            dx, dy = i + 0.5 - cx, j + 0.5 - cy
            if (abs(dx) <= 1.5 and abs(dy) <= 18) or (abs(dy) <= 1.5 and abs(dx) <= 18):
                return MARK
        if col_line[i] or row_line[j]:
            return LINE
        if abs(lats[j] - river[i]) <= half:
            return WATER
        if depth > 1 and (int(lons[i] * 20) + int(lats[j] * 20)) % 7 == 0:
            return FOREST
        return LAND

    colors = 1 << depth
    plte = [COLORS[min(i, len(COLORS) - 1)] for i in range(min(colors, len(COLORS)))]
    if depth == 1:
        # Two colors: land, and everything else as water.
        def two(i, j):
            return (0 if pixel(i, j) == LAND else 1,)

        return png(256, 256, PALETTE, 1, two, plte=plte[:2])
    if depth == 2:
        plte = plte[:4]

        def four(i, j):
            p = pixel(i, j)
            return (LAND if p == FOREST else p,)

        return png(256, 256, PALETTE, 2, four, plte=plte)
    trns = bytes([0, 128]) if transparent else None
    return png(256, 256, PALETTE, 4, lambda i, j: (pixel(i, j),), plte=plte, trns=trns)


def tiles():
    for z, (area, depth, step, transparent) in LEVELS.items():
        south, west, north, east = area
        x0, y0 = world(north, west)
        x1, y1 = world(south, east)
        n = 1 << z
        for tx in range(int(x0 * n), int(x1 * n) + 1):
            for ty in range(int(y0 * n), int(y1 * n) + 1):
                yield z, tx, ty, tile(z, tx, ty, depth, step, transparent)


def main():
    root = Path(__file__).resolve().parent.parent
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        root / "firmware" / "host-communicator" / "card"
    )
    count = size = 0
    for z, x, y, data in tiles():
        path = out / "tiles" / str(z) / str(x) / f"{y}.png"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        count += 1
        size += len(data)
    print(f"{count} tiles, {size} bytes")


if __name__ == "__main__":
    main()
