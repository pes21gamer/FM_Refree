"""从活对象反推 IL2CPP 类：扫堆对象头，识别指向 GameAssembly 可写段的 klass 指针。

IL2CPP 对象头第一个指针就是 Il2CppClass*。约束：
  1. 值落在 GameAssembly.dll 的**可写段**（Il2CppClass 实例在 .data/.bss）
  2. klass+0x10 指向模块内的可打印短串（类名）
  3. klass+0x18 指向命名空间串或为 0
三条同时成立才认。

    python tests/il2cpp_objects.py
    python tests/il2cpp_objects.py --dump 5
"""
from __future__ import annotations

import struct
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import (  # noqa: E402
    find_module,
    iter_readable_regions,
    open_process,
    read_process_memory,
)
from class_probe import heap_regions  # noqa: E402

PID = 13220
IL2CPP_MODULE = "GameAssembly.dll"
CHUNK = 8 << 20
WRITABLE = 0x04 | 0x08 | 0x40 | 0x80  # RW / WRITECOPY / EXECUTE_READWRITE / EXECUTE_WRITECOPY


def cstr(process, addr: int, limit: int = 128) -> str | None:
    if not addr:
        return None
    blob = read_process_memory(process, addr, limit)
    if not blob:
        return None
    end = blob.find(b"\x00")
    if end <= 0 or end > 100:
        return None
    raw = blob[:end]
    if not all(32 <= c <= 126 for c in raw):
        return None
    return raw.decode("latin-1")


def main() -> int:
    dump_n = int(sys.argv[sys.argv.index("--dump") + 1]) if "--dump" in sys.argv else 5

    with open_process(PID) as process:
        mod = find_module(process, IL2CPP_MODULE)
        if not mod:
            print(f"找不到 {IL2CPP_MODULE}")
            return 1
        lo, hi = mod.base_address, mod.base_address + mod.size
        segs = [
            (r.base_address, r.base_address + r.size)
            for r in iter_readable_regions(process)
            if r.base_address >= lo and r.base_address + r.size <= hi
            and (r.protect & WRITABLE)
        ]
        print(f"{IL2CPP_MODULE} 0x{lo:X}..0x{hi:X}")
        print(f"可写段 {len(segs)} 个，共 {sum(b - a for a, b in segs) / 1024:.0f} KB")
        for a, b in segs:
            print(f"  {a:#x}..{b:#x}  {(b - a) / 1024:.0f} KB")

        # 1) 收集候选
        counter: Counter[int] = Counter()
        started = time.time()
        scanned = 0
        for base, size in heap_regions(process.handle):
            off = 0
            while off < size:
                length = min(CHUNK, size - off)
                blob = read_process_memory(process, base + off, length)
                off += length
                if not blob:
                    continue
                scanned += len(blob)
                usable = len(blob) - (len(blob) % 8)
                if usable <= 0:
                    continue
                vals = np.frombuffer(blob[:usable], dtype="<u8")
                for sa, sb in segs:
                    pick = np.nonzero((vals >= sa) & (vals < sb))[0]
                    if len(pick):
                        u, c = np.unique(vals[pick], return_counts=True)
                        for val, cnt in zip(u.tolist(), c.tolist()):
                            counter[int(val)] += int(cnt)

        print(f"\n扫过 {scanned / 2**30:.2f} GB，用时 {time.time() - started:.0f}s")
        print(f"候选 klass 值 {len(counter)} 个，引用总数 {sum(counter.values())}")

        # 2) 验证
        classes: dict[str, tuple[int, int]] = {}
        for addr, n in counter.items():
            head = read_process_memory(process, addr, 0x20)
            if not head or len(head) < 0x20:
                continue
            p_name, p_ns = struct.unpack_from("<2Q", head, 0x10)
            if not (lo <= p_name < hi):
                continue
            name = cstr(process, p_name)
            if not name:
                continue
            ns = ""
            if p_ns:
                if not (lo <= p_ns < hi):
                    continue
                got = cstr(process, p_ns)
                if got is None:
                    continue
                ns = got
            full = f"{ns}.{name}" if ns else name
            prev = classes.get(full)
            if prev is None or prev[0] != addr:
                classes.setdefault(full, (addr, n))

        print(f"验证通过的类 {len(classes)} 个\n")

        keys = ("match", "referee", "card", "book", "discipline", "foul")
        hits = sorted(
            ((k, v) for k, v in classes.items() if any(w in k.lower() for w in keys)),
            key=lambda kv: -kv[1][1],
        )
        print(f"比赛/裁判/牌相关 {len(hits)} 个（按实例数）：")
        for k, (addr, n) in hits[:40]:
            print(f"  {n:>7}  {addr:#014x}  {k}")

        print(f"\n实例最多的 {dump_n} 个类：")
        for k, (addr, n) in sorted(classes.items(), key=lambda kv: -kv[1][1])[:dump_n]:
            print(f"  {n:>7}  {addr:#014x}  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
