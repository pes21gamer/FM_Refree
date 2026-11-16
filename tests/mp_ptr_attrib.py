"""归因：本场球员的 MATCH_PLAYER 里，指针都指向哪些类？

目的：MATCH_PLAYER 内没有 TEAM 指针，那么「本场代表哪队」到底怎么表示？
做法：把本场已知球员的全部 MATCH_PLAYER 副本拿出来，扫描结构内每个指针，
      用 RTTI 表把目标 vtable 映射成类名，统计「偏移 -> 类名」的分布。
      如果某个偏移稳定指向 MATCH / MATCH_PLAYING_DATA / 某个队伍类，
      那就是队伍归属的入口。

用法：
    python tests/mp_ptr_attrib.py
"""

from __future__ import annotations

import struct
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from class_probe import (  # noqa: E402
    GAME_MODULE,
    heap_regions,
    load_table,
    resolve_process,
)

MATCH_PLAYER_VT_RVA = 0x4F43B18
MP_STRIDE = 0x1E60
OFF_MP_NAME = 0x30
OFF_MP_PERSON = 0x28

SUTTON = ["Topalloj", "Marsh", "Urpens", "Dunn", "Njoku", "Carter"]


def read_u64(proc, addr: int) -> int:
    b = read_process_memory(proc, addr, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def read_name(proc, addr: int) -> str | None:
    ptr = read_u64(proc, addr)
    if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
        return None
    head = read_process_memory(proc, ptr, 4)
    if not head:
        return None
    length = struct.unpack("<I", head)[0]
    if not (2 < length < 64):
        return None
    raw = read_process_memory(proc, ptr + 4, length)
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


def main() -> int:
    pid, _path = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()
    print(f"[i] PID={pid}  RTTI 表 {len(by_rva)} 项")

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        vt_mp = base + MATCH_PLAYER_VT_RVA

        # 收集本场球员的 MATCH_PLAYER 副本
        found: dict[str, list[int]] = defaultdict(list)
        scanned = 0
        for block_base, block_size in heap_regions(proc.handle):
            blob = read_process_memory(proc, block_base, block_size)
            if not blob:
                continue
            scanned += len(blob)
            usable = len(blob) - (len(blob) % 8)
            words = np.frombuffer(blob[:usable], dtype="<u8")
            for i in np.nonzero(words == vt_mp)[0]:
                obj = block_base + int(i) * 8
                nm = read_name(proc, obj + OFF_MP_NAME)
                if not nm:
                    continue
                low = nm.lower()
                for kw in SUTTON:
                    if kw.lower() in low:
                        found[kw].append(obj)
                        break

        print(f"[i] 扫描 {scanned / 2**30:.2f} GB")
        for kw in SUTTON:
            print(f"    {kw:10s} {len(found.get(kw, []))} 副本")

        # 偏移 -> 目标类名 统计
        stats: dict[tuple[int, str], int] = defaultdict(int)
        for kw, addrs in found.items():
            for obj in addrs:
                blob = read_process_memory(proc, obj, MP_STRIDE)
                if not blob:
                    continue
                for off in range(8, len(blob) - 8, 8):
                    ptr = struct.unpack_from("<Q", blob, off)[0]
                    if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
                        continue
                    head = read_process_memory(proc, ptr, 8)
                    if not head:
                        continue
                    vt = struct.unpack("<Q", head)[0]
                    cls = by_rva.get(vt - base)
                    if cls:
                        stats[(off, cls)] += 1

        print("\n===== MATCH_PLAYER 内指针指向的类（按次数排序）=====")
        ranked = sorted(stats.items(), key=lambda kv: -kv[1])
        for (off, cls), cnt in ranked[:35]:
            print(f"  +0x{off:04X} -> {cls:55s} {cnt}")

    print("\n[i] 完成（只读）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
