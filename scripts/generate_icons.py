#!/usr/bin/env python3
"""Generates antialiased PNG, Windows ICO, and macOS ICNS icons for Nybble using stdlib only."""

from __future__ import annotations

import math
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "packaging" / "icons"

BG = (0x14, 0x17, 0x1D)
BORDER = (0x2E, 0x34, 0x40)
CELL_TL = (0x88, 0xC0, 0xD0)
CELL_TR = (0x5E, 0x81, 0xAC)
CELL_BL = (0x3B, 0x42, 0x52)
CELL_BR = (0xEB, 0xCB, 0x8B)


def sd_round_rect(px: float, py: float, cx: float, cy: float, hx: float, hy: float, r: float) -> float:
    dx = abs(px - cx) - (hx - r)
    dy = abs(py - cy) - (hy - r)
    return math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - r


def clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def lerp_rgb(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[float, float, float]:
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)


def render_icon(size: int) -> bytes:
    """Renders an antialiased RGBA8 PNG-ready byte buffer for a square `size`x`size` icon."""
    s = float(size)
    scale = s / 512.0
    aa = max(0.75, 1.15 * scale)

    cells = (
        (168.0 * scale, 168.0 * scale, 72.0 * scale, 28.0 * scale, CELL_TL),
        (344.0 * scale, 168.0 * scale, 72.0 * scale, 28.0 * scale, CELL_TR),
        (168.0 * scale, 344.0 * scale, 72.0 * scale, 28.0 * scale, CELL_BL),
        (344.0 * scale, 344.0 * scale, 72.0 * scale, 28.0 * scale, CELL_BR),
    )

    out = bytearray(size * size * 4)
    for y in range(size):
        fy = y + 0.5
        row_off = y * size * 4
        for x in range(size):
            fx = x + 0.5
            d_outer = sd_round_rect(fx, fy, 256.0 * scale, 256.0 * scale, 240.0 * scale, 240.0 * scale, 108.0 * scale)
            alpha = clamp01(0.5 - d_outer / aa)
            if alpha <= 0.0:
                continue

            d_inner = d_outer + 22.0 * scale
            border_t = clamp01(0.5 + d_inner / aa)
            r, g, b = lerp_rgb(BG, BORDER, border_t)

            for cx, cy, half, rad, col in cells:
                dc = sd_round_rect(fx, fy, cx, cy, half, half, rad)
                ct = clamp01(0.5 - dc / aa)
                if ct > 0.0:
                    r = r + (col[0] - r) * ct
                    g = g + (col[1] - g) * ct
                    b = b + (col[2] - b) * ct

            idx = row_off + x * 4
            out[idx] = int(round(r))
            out[idx + 1] = int(round(g))
            out[idx + 2] = int(round(b))
            out[idx + 3] = int(round(alpha * 255.0))
    return bytes(out)


def encode_png(rgba: bytes, width: int, height: int) -> bytes:
    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def write_ico(pngs_by_size: dict[int, bytes], path: Path) -> None:
    sizes = sorted(pngs_by_size.keys())
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    payloads = bytearray()
    for sz in sizes:
        data = pngs_by_size[sz]
        dim = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        payloads.extend(data)
        offset += len(data)
    path.write_bytes(header + bytes(entries) + bytes(payloads))


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    needed = (16, 32, 48, 64, 128, 256, 512, 1024)
    pngs: dict[int, bytes] = {sz: encode_png(render_icon(sz), sz, sz) for sz in needed}

    (OUT_DIR / "nybble-256.png").write_bytes(pngs[256])
    (OUT_DIR / "nybble-512.png").write_bytes(pngs[512])
    write_ico({sz: pngs[sz] for sz in (16, 32, 48, 256)}, OUT_DIR / "nybble.ico")

    if shutil.which("iconutil"):
        with tempfile.TemporaryDirectory() as tmp:
            iconset = Path(tmp) / "nybble.iconset"
            iconset.mkdir()
            mappings = [
                ("icon_16x16.png", 16),
                ("icon_16x16@2x.png", 32),
                ("icon_32x32.png", 32),
                ("icon_32x32@2x.png", 64),
                ("icon_128x128.png", 128),
                ("icon_128x128@2x.png", 256),
                ("icon_256x256.png", 256),
                ("icon_256x256@2x.png", 512),
                ("icon_512x512.png", 512),
                ("icon_512x512@2x.png", 1024),
            ]
            for name, sz in mappings:
                (iconset / name).write_bytes(pngs[sz])
            subprocess.run(
                ["iconutil", "-c", "icns", str(iconset), "-o", str(OUT_DIR / "nybble.icns")],
                check=True,
            )

    print("Generated icons:", sorted(p.name for p in OUT_DIR.iterdir()))


if __name__ == "__main__":
    main()
