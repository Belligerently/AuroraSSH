#!/usr/bin/env python3
"""AuroraSSH's icon: a terminal prompt (>_) on a dark tile.

    python3 tools/mkicon.py png  OUT.png SIZE   a PNG with rounded corners (aShop, README)
    python3 tools/mkicon.py embed APP.bin       put the 32 x 32 colour icon (AIC1) in the app

The icon is drawn from shapes, 8 x 8 samples a pixel, so it stays smooth at any
size. AIC1 is AuroraOS's colour icon (docs/apps.md, "Colour icons and 3D
banners"): "AIC1", an animation byte, three zero bytes, then 32 x 32 RGB565,
little-endian, right after the app's code. The OS rounds its corners itself.
Needs only the Python standard library.
"""
import math
import struct
import sys
import zlib

BG_TOP = (40, 45, 56)
BG_BOT = (16, 18, 24)
EDGE = (64, 71, 88)
GREEN = (88, 222, 140)
SS = 8  # samples per pixel, each way

# In units of the tile (0..1).
RADIUS = 0.22
CHEVRON = [(0.23, 0.27), (0.43, 0.43), (0.23, 0.59)]
STROKE = 0.085
UNDERSCORE = (0.49, 0.535, 0.75, 0.615)  # x0, y0, x1, y1


def seg_dist(px, py, a, b):
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - ax - t * dx, py - ay - t * dy)


def in_round_rect(x, y, r):
    cx = min(max(x, r), 1 - r)
    cy = min(max(y, r), 1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def sample(x, y, edge_w):
    """Colour and coverage of one point of the tile."""
    if not in_round_rect(x, y, RADIUS):
        return None
    t = y
    col = tuple(BG_TOP[i] + (BG_BOT[i] - BG_TOP[i]) * t for i in range(3))
    # A faint lit edge just inside the outline.
    if not in_round_rect((x - 0.5) * (1 + 2 * edge_w) + 0.5,
                         (y - 0.5) * (1 + 2 * edge_w) + 0.5, RADIUS):
        col = EDGE
    d = min(seg_dist(x, y, CHEVRON[0], CHEVRON[1]), seg_dist(x, y, CHEVRON[1], CHEVRON[2]))
    ux0, uy0, ux1, uy1 = UNDERSCORE
    if d <= STROKE / 2 or (ux0 <= x <= ux1 and uy0 <= y <= uy1):
        return GREEN
    # A soft glow around the prompt.
    g = max(0.0, 1 - d / 0.16) ** 2 * 0.18
    return tuple(col[i] + (GREEN[i] - col[i]) * g for i in range(3))


def render(size):
    """RGBA rows, size x size."""
    edge_w = 1.0 / size
    rows = []
    for py in range(size):
        row = []
        for px in range(size):
            acc = [0.0, 0.0, 0.0]
            n = 0
            for sy in range(SS):
                for sx in range(SS):
                    c = sample((px + (sx + 0.5) / SS) / size, (py + (sy + 0.5) / SS) / size, edge_w)
                    if c:
                        n += 1
                        for i in range(3):
                            acc[i] += c[i]
            a = n / (SS * SS)
            if n:
                row.append(tuple(int(acc[i] / n + 0.5) for i in range(3)) + (int(a * 255 + 0.5),))
            else:
                row.append((0, 0, 0, 0))
        rows.append(row)
    return rows


def png(rows):
    size = len(rows)
    raw = b"".join(b"\0" + bytes(v for p in r for v in p) for r in rows)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def aic1():
    out = bytearray(b"AIC1\0\0\0\0")
    for r in render(32):
        for red, gr, bl, a in r:
            # The OS rounds the corners; fill them with the tile's own colour.
            if a < 255:
                k = a / 255
                red, gr, bl = (int(red * k + BG_BOT[0] * (1 - k)), int(gr * k + BG_BOT[1] * (1 - k)),
                               int(bl * k + BG_BOT[2] * (1 - k)))
            out += struct.pack("<H", ((red >> 3) << 11) | ((gr >> 2) << 5) | (bl >> 3))
    assert len(out) == 2056
    return bytes(out)


def embed(path):
    data = open(path, "rb").read()
    if data[:4] not in (b"AURC", b"AUR1", b"AOS1"):
        sys.exit(f"{path}: not an Aurora app")
    end = 36 + struct.unpack_from("<I", data, 8)[0]
    rest = data[end:]
    if rest[:4] == b"AIC1":
        rest = rest[2056:]
    open(path, "wb").write(data[:end] + aic1() + rest)
    print(f"Colour icon added to {path}")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "png":
        open(sys.argv[2], "wb").write(png(render(int(sys.argv[3]))))
    elif len(sys.argv) == 3 and sys.argv[1] == "embed":
        embed(sys.argv[2])
    else:
        sys.exit(__doc__)
