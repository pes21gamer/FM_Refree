"""一次扫描同时做两件事：
1) 按 TEAM vtable 列出球队对象（可按关键字过滤中文/英文名）
2) 找堆里所有指向给定地址的 8 字节指针（谁持有它）

用法：
    python tests/team_refs.py --find 波士顿
    python tests/team_refs.py --refs 0x1A41DB1D530 0x1A41D...
"""
from __future__ import annotations

import argparse
import ctypes
import struct
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from class_probe import (  # noqa: E402
    MEM_COMMIT,
    MEM_PRIVATE,
    MBI,
    PAGE_RW,
    k32,
    resolve_process,
)
from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

CHUNK = 32 * 1024 * 1024


def regions(handle: int):
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFF0000:
        got = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr),
                                 ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not got:
            break
        base = int(mbi.BaseAddress)
        size = int(mbi.RegionSize)
        if (int(mbi.State) == MEM_COMMIT and int(mbi.Type) == MEM_PRIVATE
                and int(mbi.Protect) & PAGE_RW):
            yield base, size
        addr = base + size if size else addr + 0x1000


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--find", default="", help="按球队名关键字过滤（大小写不敏感）")
    ap.add_argument("--refs", nargs="*", type=lambda s: int(s, 0), default=[],
                    help="要找谁持有这些地址")
    args = ap.parse_args()

    pid, _ = resolve_process()
    with open_supported_reader() as (_p, layout, module, reader):
        vt = int(module.base_address) + int(layout.team_vtable_rva)
        print("PID %d  TEAM vtable 0x%X" % (pid, vt))

        targets = np.array(args.refs, dtype="<u8") if args.refs else None
        teams: dict[int, str] = {}
        refs: dict[int, list[tuple[int, int]]] = {int(t): [] for t in args.refs}
        total = 0
        t0 = time.time()

        with open_process(pid) as proc:
            for base, size in regions(proc.handle):
                off = 0
                while off < size:
                    n = min(CHUNK, size - off)
                    blob = read_process_memory(proc, base + off, n)
                    if not blob:
                        break
                    m = len(blob) - (len(blob) % 8)
                    v = np.frombuffer(blob[:m], dtype="<u8")
                    total += m

                    if vt:
                        idx = np.nonzero(v == vt)[0]
                        for i in idx:
                            # vtable 位于对象 +0x00
                            teams[base + off + int(i) * 8] = ""

                    if targets is not None and len(targets):
                        for t in targets:
                            hits = np.nonzero(v == int(t))[0]
                            for i in hits:
                                refs[int(t)].append((base + off + int(i) * 8, 0))

                    off += n
                    if total > (12 << 30):
                        break
                if total > (12 << 30):
                    break

        print("扫了 %.2f GB" % (total / 2**30), "认出 %d 个 TEAM vt 命中" % len(teams),
              "耗时 %.1fs" % (time.time() - t0))

        # 关键：真实 TEAM 对象 = vtable 在 +0，且下一 qword 不是 vtable
        real = {}
        with open_process(pid) as proc:
            for addr in list(teams):
                nxt = read_process_memory(proc, addr + 8, 8)
                if not nxt:
                    continue
                if struct.unpack("<Q", nxt)[0] == vt:
                    continue  # 连续 vtable 指针 = 表体，不是对象
                real[addr] = ""
            print("其中结构合理的球队对象 %d 个" % len(real))

            kw = args.find.lower()
            shown = 0
            if kw:
                for addr in real:
                    try:
                        t = reader.team(addr) or {}
                    except Exception:
                        continue
                    nm = (t.get("name") or "")
                    if kw in nm.lower() or kw in str(t.get("id", "")):
                        print("   uid=%-12s %-28s 0x%X" % (t.get("id"), nm, addr))
                        shown += 1
                        if shown >= 20:
                            break
                if not shown:
                    print("   （没找到 %r）" % args.find)

        for t, hits in refs.items():
            print("\n=== 指向 0x%X 的指针 %d 处 ===" % (t, len(hits)))
            for addr, _ in hits[:20]:
                print("   0x%X" % addr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
