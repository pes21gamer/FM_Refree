"""从某个活对象出发，沿指针广度优先走一遍，把整棵对象树里的类统计出来。

用途：从 MATCH::simatch 出发，看清一场比赛到底挂着哪些对象，
      尤其是牌/事件/纪律这类对象藏在哪一层。
用法：
    python tests/graph_walk.py 0x1A43BF17450 --depth 3 --max 4000
    python tests/graph_walk.py 0x1A43BF17450 --filter CARD,EVENT,BOOK,REF
"""
from __future__ import annotations

import collections
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import (  # noqa: E402
    find_module, find_processes, iter_readable_regions, open_process, read_process_memory,
)

GAME = "game_plugin.dll"
TABLE = Path(__file__).resolve().parent.parent / "logs" / "rtti_vtables.json"


def load_table() -> tuple[dict[int, str], int, int]:
    rows = json.loads(TABLE.read_text(encoding="utf-8"))
    by_rva = {r["vtable_rva"]: r["name"] for r in rows}
    return by_rva, min(by_rva), max(by_rva)


def class_of(blob: bytes, base: int, by_rva: dict[int, str], lo: int, hi: int) -> str | None:
    if len(blob) < 8:
        return None
    v = struct.unpack_from("<Q", blob, 0)[0]
    if not (base + lo <= v <= base + hi + 8):
        return None
    return by_rva.get(v - base)


def looks_ptr(v: int, ranges: list[tuple[int, int]]) -> bool:
    if v < 0x10000 or v >= 0x7FFFFFFFFFFF:
        return False
    return any(a <= v < b for a, b in ranges)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    root = int(sys.argv[1], 0)
    depth_max = 3
    cap = 3000
    chunk = 0x200
    keep_filter: list[str] = []
    i = 2
    while i < len(sys.argv):
        a = sys.argv[i]
        if a == "--depth":
            depth_max = int(sys.argv[i + 1], 0)
            i += 2
        elif a == "--max":
            cap = int(sys.argv[i + 1], 0)
            i += 2
        elif a == "--size":
            chunk = int(sys.argv[i + 1], 0)
            i += 2
        elif a == "--filter":
            keep_filter = [s.upper() for s in sys.argv[i + 1].split(",")]
            i += 2
        else:
            i += 1

    procs = find_processes("fm.exe")
    if not procs:
        print("没找到 fm.exe")
        return 1
    pid = procs[0].pid
    by_rva, lo, hi = load_table()

    with open_process(pid) as p:
        module = find_module(p, GAME)
        base = module.base_address
        # 只走「看起来像堆」的地址：先粗略收集一批可读区的边界
        ranges: list[tuple[int, int]] = []
        for r in iter_readable_regions(p):
            ranges.append((r.base_address, r.base_address + r.size))
        if not ranges:
            ranges = [(0x10000, 0x7FFFFFFFFFFF)]

        seen: set[int] = set()
        q: collections.deque[tuple[int, int, int]] = collections.deque([(root, 0, 0)])
        stats: dict[str, list[int]] = {}
        edges: list[tuple[int, str, int, str]] = []
        truncated = False

        while q:
            addr, depth, parent = q.popleft()
            if addr in seen:
                continue
            seen.add(addr)
            if len(seen) > cap:
                truncated = True
                break
            blob = read_process_memory(p, addr, chunk)
            if not blob:
                continue
            cls = class_of(blob, base, by_rva, lo, hi) or f"<anon@{addr:#x}>"
            stats.setdefault(cls, []).append(addr)
            if depth >= depth_max:
                continue
            for off in range(0, len(blob) - 8, 8):
                v = struct.unpack_from("<Q", blob, off)[0]
                if not looks_ptr(v, ranges) or v in seen:
                    continue
                q.append((v, depth + 1, addr))
                if len(edges) < 4000:
                    edges.append((addr, cls, off, hex(v)))

    print(f"[i] pid={pid} 访问 {len(seen)} 个对象{'（被上限截断）' if truncated else ''}")
    print()
    print("=== 类统计（按数量）")
    rows = sorted(stats.items(), key=lambda kv: -len(kv[1]))
    for cls, addrs in rows:
        if keep_filter and not any(k in cls.upper() for k in keep_filter):
            continue
        print("%5d  %-70s %s" % (len(addrs), cls[:70], [hex(a) for a in addrs[:3]]))

    if keep_filter:
        return 0
    print()
    print("=== 可疑类（牌/事件/裁判/纪律）")
    for cls, addrs in rows:
        u = cls.upper()
        if any(k in u for k in ("CARD", "BOOK", "EVENT", "REFEREE", "DISCIPL", "FOUL", "NOTIF")):
            print("%5d  %-70s %s" % (len(addrs), cls[:70], [hex(a) for a in addrs[:5]]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
