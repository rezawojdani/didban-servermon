"""Tiny PNG line-chart renderer for Telegram (no Pillow / matplotlib: nothing extra to install, works offline)."""
from __future__ import annotations

import struct
import time
import zlib

# 5x7 bitmap font: each glyph = 7 rows of 5 bits
_F = {
    "0": "01110 10001 10011 10101 11001 10001 01110", "1": "00100 01100 00100 00100 00100 00100 01110",
    "2": "01110 10001 00001 00010 00100 01000 11111", "3": "11110 00001 00001 01110 00001 00001 11110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "5": "11111 10000 11110 00001 00001 10001 01110",
    "6": "00110 01000 10000 11110 10001 10001 01110", "7": "11111 00001 00010 00100 01000 01000 01000",
    "8": "01110 10001 10001 01110 10001 10001 01110", "9": "01110 10001 10001 01111 00001 00010 01100",
    "A": "01110 10001 10001 11111 10001 10001 10001", "B": "11110 10001 10001 11110 10001 10001 11110",
    "C": "01110 10001 10000 10000 10000 10001 01110", "D": "11100 10010 10001 10001 10001 10010 11100",
    "E": "11111 10000 10000 11110 10000 10000 11111", "F": "11111 10000 10000 11110 10000 10000 10000",
    "G": "01110 10001 10000 10111 10001 10001 01111", "H": "10001 10001 10001 11111 10001 10001 10001",
    "I": "01110 00100 00100 00100 00100 00100 01110", "J": "00111 00010 00010 00010 00010 10010 01100",
    "K": "10001 10010 10100 11000 10100 10010 10001", "L": "10000 10000 10000 10000 10000 10000 11111",
    "M": "10001 11011 10101 10101 10001 10001 10001", "N": "10001 10001 11001 10101 10011 10001 10001",
    "O": "01110 10001 10001 10001 10001 10001 01110", "P": "11110 10001 10001 11110 10000 10000 10000",
    "Q": "01110 10001 10001 10001 10101 10010 01101", "R": "11110 10001 10001 11110 10100 10010 10001",
    "S": "01111 10000 10000 01110 00001 00001 11110", "T": "11111 00100 00100 00100 00100 00100 00100",
    "U": "10001 10001 10001 10001 10001 10001 01110", "V": "10001 10001 10001 10001 10001 01010 00100",
    "W": "10001 10001 10001 10101 10101 10101 01010", "X": "10001 10001 01010 00100 01010 10001 10001",
    "Y": "10001 10001 01010 00100 00100 00100 00100", "Z": "11111 00001 00010 00100 01000 10000 11111",
    "%": "11001 11010 00010 00100 01000 01011 10011", ":": "00000 01100 01100 00000 01100 01100 00000",
    ".": "00000 00000 00000 00000 00000 01100 01100", "-": "00000 00000 00000 11111 00000 00000 00000",
    "/": "00001 00010 00010 00100 01000 01000 10000", "(": "00010 00100 01000 01000 01000 00100 00010",
    ")": "01000 00100 00010 00010 00010 00100 01000", " ": "00000 00000 00000 00000 00000 00000 00000",
    "_": "00000 00000 00000 00000 00000 00000 11111", "+": "00000 00100 00100 11111 00100 00100 00000",
    "|": "00100 00100 00100 00100 00100 00100 00100", "?": "01110 10001 00001 00010 00100 00000 00100",
}
COLORS = [(79, 124, 255), (176, 124, 255), (47, 190, 140), (240, 160, 40)]


class Canvas:
    def __init__(self, w, h, bg=(255, 255, 255)):
        self.w, self.h = w, h
        self.px = bytearray(bytes(bg) * (w * h))

    def set(self, x, y, c):
        if 0 <= x < self.w and 0 <= y < self.h:
            i = (y * self.w + x) * 3
            self.px[i:i + 3] = bytes(c)

    def rect(self, x0, y0, x1, y1, c):
        for y in range(max(0, y0), min(self.h, y1)):
            i = (y * self.w + max(0, x0)) * 3
            n = max(0, min(self.w, x1) - max(0, x0))
            self.px[i:i + n * 3] = bytes(c) * n

    def line(self, x0, y0, x1, y1, c, width=2):
        dx, dy = abs(x1 - x0), -abs(y1 - y0)
        sx, sy = (1 if x0 < x1 else -1), (1 if y0 < y1 else -1)
        err = dx + dy
        while True:
            for ox in range(width):
                for oy in range(width):
                    self.set(x0 + ox - width // 2, y0 + oy - width // 2, c)
            if x0 == x1 and y0 == y1:
                break
            e2 = 2 * err
            if e2 >= dy:
                err += dy
                x0 += sx
            if e2 <= dx:
                err += dx
                y0 += sy

    def text(self, x, y, s, c=(60, 64, 72), scale=2):
        for ch in str(s).upper():
            g = _F.get(ch, _F["?"])
            for r, row in enumerate(g.split()):
                for col, bit in enumerate(row):
                    if bit == "1":
                        self.rect(x + col * scale, y + r * scale, x + (col + 1) * scale, y + (r + 1) * scale, c)
            x += 6 * scale
        return x

    def png(self):
        raw = b"".join(b"\x00" + bytes(self.px[y * self.w * 3:(y + 1) * self.w * 3]) for y in range(self.h))
        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def line_chart(title, series, t0, t1, ymax=None, unit="%", w=720, h=360):
    """series: [(label, [(ts, value|None), ...]), ...] -> PNG bytes."""
    cv = Canvas(w, h)
    L, R, T, B = 64, 16, 44, 40
    pw, ph = w - L - R, h - T - B
    vals = [v for _, pts in series for _, v in pts if v is not None]
    top = ymax or max([1.0] + vals) * 1.15
    cv.text(L, 12, title[:46], (25, 30, 40))
    for i in range(5):                                   # grid + y labels
        y = T + ph - int(ph * i / 4)
        cv.rect(L, y, L + pw, y + 1, (226, 230, 238))
        v = top * i / 4
        lbl = ("{:.0f}".format(v) if top >= 10 else "{:.1f}".format(v)) + (unit if unit == "%" else "")
        cv.text(L - 8 - len(lbl) * 12, y - 7, lbl, (130, 136, 150))
    span = max(1.0, t1 - t0)
    for k, (label, pts) in enumerate(series):            # lines
        c = COLORS[k % len(COLORS)]
        prev = None
        for ts, v in pts:
            if v is None:
                prev = None
                continue
            x = L + int(pw * (ts - t0) / span)
            y = T + ph - int(ph * min(v, top) / top)
            if prev:
                cv.line(prev[0], prev[1], x, y, c)
            prev = (x, y)
    fmt = "%H:%M" if span <= 2 * 86400 else "%m-%d"
    cv.text(L, h - 26, time.strftime(fmt, time.localtime(t0)), (130, 136, 150))
    end = time.strftime(fmt, time.localtime(t1))
    cv.text(L + pw - len(end) * 12, h - 26, end, (130, 136, 150))
    x = L + pw // 2 - sum(len(l) * 12 + 30 for l, _ in series) // 2   # legend
    for k, (label, _) in enumerate(series):
        cv.rect(x, h - 22, x + 16, h - 18, COLORS[k % len(COLORS)])
        x = cv.text(x + 22, h - 27, label) + 14
    return cv.png()
