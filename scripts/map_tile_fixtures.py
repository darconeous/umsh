#!/usr/bin/env python3
"""Write the synthetic PNG fixtures that `umsh-map-tiles` tests decode.

Every image is a computed pattern, never a real map tile. The pixel formulas
here are repeated in `crates/umsh-map-tiles/tests/png.rs`; change both
together. Rows cycle through all five PNG filters (row y uses filter y % 5) so
every image exercises the whole unfilter path.

Usage: scripts/map_tile_fixtures.py [OUT_DIR]
(default crates/umsh-map-tiles/tests/fixtures)
"""

import struct
import sys
import zlib
from pathlib import Path

GRAY, RGB, PALETTE, GRAY_ALPHA, RGBA = 0, 2, 3, 4, 6
CHANNELS = {GRAY: 1, RGB: 3, PALETTE: 1, GRAY_ALPHA: 2, RGBA: 4}


def chunk(kind: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)


def pack_row(samples, depth):
    """Pack one row of samples at `depth` bits (8 or 16, or 1/2/4 packed MSB first)."""
    if depth == 8:
        return bytes(samples)
    if depth == 16:
        return b"".join(struct.pack(">H", s) for s in samples)
    out = bytearray()
    per = 8 // depth
    for i in range(0, len(samples), per):
        byte = 0
        for j in range(per):
            s = samples[i + j] if i + j < len(samples) else 0
            byte |= s << (8 - depth * (j + 1))
        out.append(byte)
    return bytes(out)


def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def filter_row(kind, row, prev, bpp):
    out = bytearray([kind])
    for i, x in enumerate(row):
        a = row[i - bpp] if i >= bpp else 0
        b = prev[i]
        c = prev[i - bpp] if i >= bpp else 0
        pred = (0, a, b, (a + b) // 2, paeth(a, b, c))[kind]
        out.append((x - pred) & 0xFF)
    return bytes(out)


def png(
    width,
    height,
    color,
    depth,
    pixel,
    *,
    plte=None,
    trns=None,
    interlace=0,
    idat_split=None,
    extra_before_idat=(),
    bad_filter_row=None,
):
    """Build a PNG. `pixel(x, y)` returns a tuple of samples for one pixel."""
    channels = CHANNELS[color]
    bits = channels * depth
    bpp = max(1, bits // 8)
    raw = bytearray()
    prev = bytes((width * bits + 7) // 8)
    for y in range(height):
        samples = [s for x in range(width) for s in pixel(x, y)]
        row = pack_row(samples, depth)
        filtered = filter_row(y % 5, row, prev, bpp)
        if y == bad_filter_row:
            filtered = bytes([7]) + filtered[1:]
        raw += filtered
        prev = row
    ihdr = struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, interlace)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    if plte is not None:
        out += chunk(b"PLTE", bytes(c for rgb in plte for c in rgb))
    if trns is not None:
        out += chunk(b"tRNS", trns)
    for kind, data in extra_before_idat:
        out += chunk(kind, data)
    data = zlib.compress(bytes(raw), 9)
    step = idat_split or len(data)
    for i in range(0, len(data), step):
        out += chunk(b"IDAT", data[i : i + step])
    return out + chunk(b"IEND", b"")


def pal_color(i):
    return ((i * 37) & 255, (i * 91 + 40) & 255, (i * 13 + 7) & 255)


def pal_index(x, y, n):
    return (x * 7 + y * 3) % n


def fixtures():
    s = 256
    out = {}
    for d in (1, 2, 4, 8):
        n = 1 << d
        out[f"pal{d}"] = png(
            s, s, PALETTE, d, lambda x, y, n=n: (pal_index(x, y, n),),
            plte=[pal_color(i) for i in range(n)],
        )
        out[f"gray{d}"] = png(s, s, GRAY, d, lambda x, y, n=n: ((x * 5 + y) % n,))
    out["pal8_trns"] = png(
        s, s, PALETTE, 8, lambda x, y: (pal_index(x, y, 256),),
        plte=[pal_color(i) for i in range(256)],
        trns=bytes((i * 29) & 255 for i in range(200)),
    )
    # A short palette: indexes past its end draw opaque black.
    out["pal8_short"] = png(
        s, s, PALETTE, 8, lambda x, y: (pal_index(x, y, 256),),
        plte=[pal_color(i) for i in range(100)],
    )
    out["gray8_trns"] = png(
        s, s, GRAY, 8, lambda x, y: ((x * 5 + y) % 256,), trns=struct.pack(">H", 77)
    )
    out["gray_alpha8"] = png(s, s, GRAY_ALPHA, 8, lambda x, y: (x, y))
    out["rgb8"] = png(s, s, RGB, 8, lambda x, y: (x, y, x ^ y))
    out["rgb8_trns"] = png(
        s, s, RGB, 8, lambda x, y: (x, y, x ^ y),
        trns=struct.pack(">HHH", 10, 20, 30),
    )
    out["rgba8"] = png(
        s, s, RGBA, 8, lambda x, y: (x, 255 - y, (x + y) & 255, (x * 2 + y) & 255)
    )
    # The pal8 image again, in 61-byte IDATs with an ancillary chunk first.
    out["pal8_split"] = png(
        s, s, PALETTE, 8, lambda x, y: (pal_index(x, y, 256),),
        plte=[pal_color(i) for i in range(256)],
        idat_split=61,
        extra_before_idat=[(b"tEXt", b"Comment\x00synthetic fixture")],
    )
    # Rejected kinds, each with one defect.
    out["rgb16"] = png(s, s, RGB, 16, lambda x, y: (0, 0, 0))
    out["interlaced"] = png(
        s, s, PALETTE, 8, lambda x, y: (0,), plte=[(0, 0, 0)], interlace=1
    )
    out["size128"] = png(128, 128, PALETTE, 8, lambda x, y: (0,), plte=[(0, 0, 0)])
    out["bad_filter"] = png(s, s, GRAY, 8, lambda x, y: (x,), bad_filter_row=3)
    out["no_plte"] = png(s, s, PALETTE, 8, lambda x, y: (0,))
    out["jpeg"] = bytes.fromhex("ffd8ffe000104a46494600010100000100010000") + bytes(64)
    return out


def main():
    root = Path(__file__).resolve().parent.parent
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        root / "crates" / "umsh-map-tiles" / "tests" / "fixtures"
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, data in fixtures().items():
        (out_dir / f"{name}.png").write_bytes(data)


if __name__ == "__main__":
    main()
