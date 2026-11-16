"""按 vtable 找活对象实例（只读）。

有了 `logs/rtti_vtables.json` 这张「类名 -> vtable」表，找对象就变成
一件很机械的事：扫堆，看哪个 8 字节槽等于 `模块基址 + vtable_rva`。

只扫 MEM_PRIVATE + PAGE_READWRITE 的堆页（跳过模块映像和共享映射），
一趟下来通常十几秒。

用法::

    python tests\\find_by_vtable.py MATCH_STATS GAME_MATCH_STATS
    python tests\\find_by_vtable.py --rva 0x4F24EE8 --dump 0x21B...
"""

from __future__ import annotations

import ctypes
import json
import struct
import sys
import time
from ctypes import wintypes
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TABLE_JSON = ROOT / "logs" / "rtti_vtables.json"
CHUNK = 8 * 1024 * 1024
PAGE_RW = 0x04
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD), ("__a1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong), ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__a2", wintypes.DWORD),
    ]


def heap_regions(handle):
    address, limit = 0, 0x7FFFFFFFFFFF
    info = MBI()
    while address < limit:
        size = k32.VirtualQueryEx(ctypes.c_void_p(handle), ctypes.c_void_p(address),
                                  ctypes.byref(info), ctypes.sizeof(info))
        if not size:
            address += 0x10000
            continue
        base, length = info.BaseAddress, info.RegionSize
        if (info.State == MEM_COMMIT and info.Type == MEM_PRIVATE
                and (info.Protect & 0xFF) == PAGE_RW and length):
            yield base, length
        address = base + max(length, 0x1000)


def scan(wanted: dict[str, int], limit: int) -> dict[str, list[int]]:
    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        base = module.base_address
        needles = {name: struct.pack("<Q", base + rva) for name, rva in wanted.items()}
        hits: dict[str, list[int]] = {name: [] for name in needles}
        started = time.time()
        for region_base, region_size in heap_regions(process.handle):
            offset = 0
            while offset < region_size:
                length = min(CHUNK, region_size - offset)
                blob = read_process_memory(process, region_base + offset, length)
                offset += length
                if not blob:
                    continue
                for name, needle in needles.items():
                    bucket = hits[name]
                    start = 0
                    while len(bucket) < limit:
                        found = blob.find(needle, start)
                        if found < 0:
                            break
                        start = found + 8
                        if found % 8 == 0:
                            bucket.append(region_base + offset - length + found)
        print(f"[i] 扫堆用时 {time.time() - started:.0f}s")
        for name, addresses in hits.items():
            print(f"  {name:34} {len(addresses):>3} 个")
            for address in addresses:
                print(f"      0x{address:012X}")
        return hits


def main() -> int:
    if not TABLE_JSON.exists():
        print("缺少 logs/rtti_vtables.json，先跑 tests\\rtti_vtables.py resolve")
        return 1
    table = json.loads(TABLE_JSON.read_text(encoding="utf-8"))
    patterns = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
    if not patterns:
        print(__doc__)
        return 1
    wanted: dict[str, int] = {}
    for row in table:
        for pattern in patterns:
            if pattern.lower() in row["name"].lower():
                wanted[f"{row['name']}@0x{row['vtable_rva']:X}"] = row["vtable_rva"]
    if not wanted:
        print(f"!! 类名里找不到 {patterns}")
        return 1
    print(f"[i] 目标 {len(wanted)} 个类")
    scan(wanted, 40)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
