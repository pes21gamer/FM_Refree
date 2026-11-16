"""在活进程里枚举 IL2CPP 的 Il2CppClass 表，拿到 C# 类型名 → 类地址映射。

不开新思路、只读。原理：Il2CppClass 结构里
    +0x00 Il2CppImage* image
    +0x08 void*         gc_desc
    +0x10 const char*   name        ← 指向模块内只读数据段，强约束
    +0x18 const char*   namespaze
所以「+0x10 的 u64 落在模块镜像范围内」的 8 字节对齐位置就是候选，
再用 name 是否为可打印短串做二次确认。

    python tests/il2cpp_classes.py            # 只打印比赛/裁判/牌相关
    python tests/il2cpp_classes.py --all      # 打印全部类名
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import (  # noqa: E402
    find_module,
    iter_readable_regions,
    open_process,
    read_process_memory,
)

PID = 13220
MODULE = "GameAssembly.dll"


def cstr(process, addr: int, limit: int = 160) -> str | None:
    if not addr:
        return None
    blob = read_process_memory(process, addr, limit)
    if not blob:
        return None
    end = blob.find(b"\x00")
    if end < 0:
        return None
    raw = blob[:end]
    if not raw or len(raw) > 120:
        return None
    if not all(32 <= c <= 126 for c in raw):
        return None
    return raw.decode("latin-1")


def main() -> int:
    show_all = "--all" in sys.argv
    with open_process(PID) as process:
        mod = find_module(process, MODULE)
        if not mod:
            print(f"找不到 {MODULE}")
            return 1
        lo, hi = mod.base_address, mod.base_address + mod.size
        print(f"{MODULE} base {lo:#x} size {mod.size / 2**20:.1f} MB -> 末尾 {hi:#x}")

        regions = [
            r for r in iter_readable_regions(process)
            if r.base_address >= lo and r.base_address + r.size <= hi
        ]
        print(f"模块内可读区间 {len(regions)} 个，共 "
              f"{sum(r.size for r in regions) / 2**20:.1f} MB\n")

        candidates: list[int] = []
        for r in regions:
            blob = read_process_memory(process, r.base_address, r.size)
            if not blob or len(blob) < 0x40:
                continue
            arr = np.frombuffer(blob, dtype="<u8")
            if len(arr) < 3:
                continue
            # 候选位置 i：arr[i+2]（偏移 +0x10）落在模块范围
            name_ptr = arr[2:]
            inside = (name_ptr >= lo) & (name_ptr < hi)
            idx = np.nonzero(inside)[0]
            for i in idx:
                candidates.append(r.base_address + int(i) * 8)

        print(f"候选位置 {len(candidates)} 个")

        classes: dict[str, tuple[int, str]] = {}
        for pos in candidates:
            head = read_process_memory(process, pos, 0x20)
            if not head or len(head) < 0x20:
                continue
            _image, _gc, p_name, p_ns = struct.unpack_from("<4Q", head, 0)
            if not (lo <= p_name < hi):
                continue
            name = cstr(process, p_name)
            if not name:
                continue
            ns = cstr(process, p_ns) if p_ns else ""
            if ns is None:
                continue
            full = f"{ns}.{name}" if ns else name
            classes.setdefault(full, (pos, ns))

        print(f"确认 IL2CPP 类 {len(classes)} 个\n")

        if show_all:
            for full in sorted(classes):
                print(f"  {classes[full][0]:#014x}  {full}")
        else:
            keys = ("match", "referee", "card", "book", "discipline", "foul", "player")
            hits = sorted(k for k in classes if any(w in k.lower() for w in keys))
            print(f"比赛/裁判/牌相关 {len(hits)} 个：")
            for k in hits:
                print(f"  {classes[k][0]:#014x}  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
