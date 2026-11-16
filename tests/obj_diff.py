"""两份全堆快照之间，对「指定类」的活对象做零噪声逐字节对比。

用法:
    python tests/obj_diff.py <before.bin> <after.bin> [--census logs/census_match.json] [--live 0xADDR]

与 heap_card_diff.py 的区别：不走全堆，只按普查出的对象地址精确读取那几 MB，
因此没有任何分配器噪声，1 字节变化也必然暴露。
"""
from __future__ import annotations

import json
import mmap
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 类名 -> 读取长度
CLASS_SIZES = {
    "MATCH_PLAYER::simatch": 0x1E60,
    "MATCH_PLAYING_DATA::simatch": 0x800,
    "MATCH::simatch": 0x2000,
    "MATCH_SYSTEM::simatch": 0x1000,
    "MATCH_REFEREE::simatch": 0x400,
    "MATCH_STATS::simatchshared": 0x1000,
    "COMMENTARY_SYSTEM::simatch": 0x400,
    "HIGHLIGHT_INFORMATION_THREAD::simatch": 0x400,
    "GAME_MATCH": 0x400,
    "GAME_MATCH_STATS": 0x400,
    "GAME_MATCH_PLAYER_STATS": 0x110,
    "GAME_MATCH_MANAGER": 0x200,
}


class Snap:
    def __init__(self, path: str) -> None:
        self.f = open(path, "rb")
        n = struct.unpack("<I", self.f.read(4))[0]
        self.meta = json.loads(self.f.read(n).decode())
        self.table: list[tuple[int, int, int]] = []
        off = 0x10000
        for item in self.meta["ranges"]:
            base, size = item[0], item[1]
            self.table.append((base, base + size, off))
            off += size
        self.table.sort()
        self.starts = [t[0] for t in self.table]
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)

    def locate(self, addr: int) -> int | None:
        lo, hi = 0, len(self.table) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if addr < self.table[mid][0]:
                hi = mid - 1
            elif addr >= self.table[mid][1]:
                lo = mid + 1
            else:
                return self.table[mid][2] + (addr - self.table[mid][0])
        return None

    def read(self, addr: int, size: int) -> bytes | None:
        off = self.locate(addr)
        if off is None:
            return None
        return self.mm[off:off + size]


def load_census(path: str) -> dict[str, list[int]]:
    d = json.load(open(path))
    return {k: v["addrs"] for k, v in d["classes"].items()}


def is_live_player(blob: bytes, live: int) -> bool:
    if len(blob) < 0x400:
        return False
    for off in range(0, 0x400, 8):
        v = struct.unpack_from("<Q", blob, off)[0]
        if live <= v < live + 0x100000:
            return True
    return False


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    before, after = sys.argv[1], sys.argv[2]
    census_path = "logs/census_match.json"
    live = 0
    for i, a in enumerate(sys.argv):
        if a == "--census":
            census_path = sys.argv[i + 1]
        elif a == "--live":
            live = int(sys.argv[i + 1], 0)

    A, B = Snap(before), Snap(after)
    census = load_census(census_path)

    groups: dict[str, list[tuple[int, bytes, bytes]]] = {}
    total_kb = 0
    for cls, addrs in census.items():
        size = CLASS_SIZES.get(cls)
        if size is None:
            continue
        for addr in addrs:
            a = A.read(addr, size)
            if a is None:
                continue
            if cls == "MATCH_PLAYER::simatch" and live and not is_live_player(a, live):
                continue
            b = B.read(addr, size)
            if b is None:
                groups.setdefault(cls, []).append((addr, a, b"H<" + b"\x00" * (size - 2)))
                continue
            total_kb += size // 1024
            if a != b:
                groups.setdefault(cls, []).append((addr, a, b))

    print(f"[i] 对比对象合计约 {total_kb} KB")
    if not groups:
        print("[=] 所有对象零字节变化")
        return 0

    for cls, items in groups.items():
        print(f"\n== {cls}  变化对象 {len(items)}")
        for addr, a, b in items[:10]:
            size = min(len(a), len(b))
            offs = [i for i in range(size) if a[i] != b[i]]
            if not offs:
                print(f"   0x{addr:X}  对象消失/重分配")
                continue
            seg = " | ".join(f"+0x{i:03X} {a[i]}->{b[i]}" for i in offs[:14])
            print(f"   0x{addr:X}  {len(offs)} 字节  {seg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
