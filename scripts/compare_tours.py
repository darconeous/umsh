#!/usr/bin/env python3
"""Compare two runs of the simulator's tours, image by image.

    compare_tours.py BASELINE CURRENT

Both are directories as `make simulator-communicator-tours` writes them:
one folder per board, one per tour under it, and a PNG per shot. Prints
each shot whose pixels differ, with how many changed, and each shot only
one run has. Exits 1 if anything differs, 0 if every shot is identical.

Reads the PNGs the simulator writes (8-bit RGB or RGBA, not interlaced)
with the standard library alone.
"""

import struct
import sys
import zlib
from pathlib import Path

SIGNATURE = b"\x89PNG\r\n\x1a\n"
# Bytes per pixel of each 8-bit color type the simulator may write.
CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}


def read_png(path):
    """Returns (width, height, channels, rows), each row its bytes."""
    data = path.read_bytes()
    if not data.startswith(SIGNATURE):
        raise ValueError(f"{path}: not a PNG")
    at = len(SIGNATURE)
    header = None
    compressed = bytearray()
    while at < len(data):
        (length,) = struct.unpack(">I", data[at : at + 4])
        kind = data[at + 4 : at + 8]
        body = data[at + 8 : at + 8 + length]
        at += 12 + length
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            compressed += body
        elif kind == b"IEND":
            break
    if header is None:
        raise ValueError(f"{path}: no header")
    width, height, depth, color, _, _, interlace = header
    if depth != 8 or color not in CHANNELS or interlace:
        raise ValueError(f"{path}: depth {depth}, color type {color}, interlace {interlace}")
    channels = CHANNELS[color]
    raw = zlib.decompress(bytes(compressed))
    stride = width * channels
    rows = []
    previous = bytearray(stride)
    for y in range(height):
        start = y * (stride + 1)
        kind = raw[start]
        row = bytearray(raw[start + 1 : start + 1 + stride])
        unfilter(kind, row, previous, channels)
        rows.append(bytes(row))
        previous = row
    return width, height, channels, rows


def unfilter(kind, row, previous, bpp):
    if kind == 0:
        return
    for i in range(len(row)):
        left = row[i - bpp] if i >= bpp else 0
        up = previous[i]
        if kind == 1:
            row[i] = (row[i] + left) & 0xFF
        elif kind == 2:
            row[i] = (row[i] + up) & 0xFF
        elif kind == 3:
            row[i] = (row[i] + ((left + up) >> 1)) & 0xFF
        elif kind == 4:
            corner = previous[i - bpp] if i >= bpp else 0
            p = left + up - corner
            pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
            if pa <= pb and pa <= pc:
                guess = left
            elif pb <= pc:
                guess = up
            else:
                guess = corner
            row[i] = (row[i] + guess) & 0xFF
        else:
            raise ValueError(f"filter type {kind}")


def changed_pixels(a, b):
    """The number of pixels that differ, or None when the sizes do."""
    wa, ha, ca, rows_a = a
    wb, hb, cb, rows_b = b
    if (wa, ha, ca) != (wb, hb, cb):
        return None
    count = 0
    for ra, rb in zip(rows_a, rows_b):
        if ra == rb:
            continue
        for x in range(0, len(ra), ca):
            if ra[x : x + ca] != rb[x : x + ca]:
                count += 1
    return count


def shots(root):
    return {p.relative_to(root) for p in root.rglob("*.png")}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip().splitlines()[2].strip())
    baseline, current = Path(sys.argv[1]), Path(sys.argv[2])
    for root in (baseline, current):
        if not root.is_dir():
            sys.exit(f"{root}: no such directory")
    before, after = shots(baseline), shots(current)
    differ = 0
    for name in sorted(before & after):
        count = changed_pixels(read_png(baseline / name), read_png(current / name))
        if count is None:
            print(f"{name}: size changed")
            differ += 1
        elif count:
            print(f"{name}: {count} pixels changed")
            differ += 1
    for name in sorted(before - after):
        print(f"{name}: only in {baseline}")
    for name in sorted(after - before):
        print(f"{name}: only in {current}")
    missing = len(before ^ after)
    same = len(before & after) - differ
    print(f"{same} identical, {differ} changed, {missing} in one run only")
    sys.exit(1 if differ or missing else 0)


if __name__ == "__main__":
    main()
