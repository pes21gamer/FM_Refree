"""按球员归类 MATCH_PLAYER 副本的变化字段。

    python tests/live_fields.py <before.bin> <after.bin>

注意：所有 mmap 切片必须写成 mm[a:a+n]，写成 mm[a:][:n] 会把文件剩余部分整个复制，极慢。
"""
from __future__ import annotations

import json
import mmap
import struct
import sys

import numpy as np

SIZE = 0x1E60


class Snap:
    def __init__(self, path: str) -> None:
        self.f = open(path, "rb")
        n = struct.unpack("<I", self.f.read(4))[0]
        self.meta = json.loads(self.f.read(n).decode())
        self.seg: dict[tuple[int, int], int] = {}
        off = 0x10000
        for item in self.meta["ranges"]:
            key = (item[0], item[1])
            self.seg[key] = off
            off += item[1]
        self.spans = sorted((b, b + s, o) for (b, s), o in self.seg.items())
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)

    def read(self, addr: int, n: int) -> bytes | None:
        lo, hi = 0, len(self.spans) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            low, high, off = self.spans[mid]
            if addr < low:
                hi = mid - 1
            elif addr + n > high:
                lo = mid + 1
            else:
                o = off + (addr - low)
                return self.mm[o:o + n]
        return None


def text(snap: Snap, addr: int) -> str | None:
    b = snap.read(addr, 48)
    if not b:
        return None
    for skip in (0, 4, 8):
        ln = struct.unpack_from("<I", b, skip)[0]
        if 2 <= ln <= 30 and len(b) >= skip + 4 + ln:
            s = b[skip + 4:skip + 4 + ln]
            if all(32 <= c < 127 for c in s):
                return s.decode("latin-1")
    return None


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    A, B = Snap(sys.argv[1]), Snap(sys.argv[2])
    census = json.load(open("logs/census_match.json"))
    addrs = sorted(census["classes"]["MATCH_PLAYER::simatch"]["addrs"])

    rows = []
    for a in addrs:
        x = A.read(a, SIZE)
        y = B.read(a, SIZE)
        if not x or not y:
            continue
        ax = np.frombuffer(x, dtype="u1")
        ay = np.frombuffer(y, dtype="u1")
        diff = np.nonzero(ax != ay)[0]
        if not len(diff):
            continue
        sn = text(A, struct.unpack_from("<Q", x, 0x38)[0]) or "?"
        full = text(A, struct.unpack_from("<Q", x, 0x30)[0]) or ""
        small = [(int(o), int(ax[o]), int(ay[o])) for o in diff
                 if ax[o] < 40 and ay[o] < 40 and ax[o] != ay[o]]
        rows.append((a, sn, full, small, len(diff)))

    print(f"有变化的副本 {len(rows)} / {len(addrs)}")
    cared = ("Dunn", "Rooney", "Hammond")
    for a, sn, full, small, nd in rows:
        tag = " <<<" if sn in cared else ""
        print("%-14s %-22s 0x%X 变化%5dB  小整数 %s%s" % (
            sn, full, a, nd,
            " ".join(f"+0x{o:X} {b}->{v}" for o, b, v in small[:8]), tag))
    return 0


if __name__ == "__main__":
    sys.exit(main())
