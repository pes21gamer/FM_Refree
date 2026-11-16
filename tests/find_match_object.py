"""找「这场比赛」的对象：同时引用两队实例的那块内存。

真人比赛（3D 引擎）里，比分/犯规/牌这些统计一定挂在某个同时认识两支
球队的对象上。先验证球队实例还在，再一遍扫全内存，把所有指向这两个实例
的 8 字节位置都捞出来，按「离得近」聚成簇——同一簇就是同一个对象。

用法：
    python tests/find_match_object.py --teams 723 615
"""
from __future__ import annotations

import argparse
import ctypes
import struct
import sys
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
CHUNK = 16 * 1024 * 1024


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x20, 0x40, 0x80}


def regions(handle):
    address = 0
    info = MEMORY_BASIC_INFORMATION64()
    while address < 0x7FFFFFFFFFFF:
        size = k32.VirtualQueryEx(ctypes.c_void_p(handle), ctypes.c_void_p(address),
                                  ctypes.byref(info), ctypes.sizeof(info))
        if not size:
            address += 0x10000
            continue
        base, length = info.BaseAddress, info.RegionSize
        if (info.State == MEM_COMMIT and info.Protect in READABLE
                and base < 0x7FFFFFFFFFFF and length):
            yield base, length
        address = base + max(length, 0x1000)


def u32(process, address: int) -> int:
    raw = read_process_memory(process, address, 4)
    return struct.unpack("<I", raw)[0] if raw and len(raw) == 4 else -1


def verify_teams(process, uids: list[int]) -> dict[int, int]:
    """读 +0x0C 的 uid，确认这两个实例还是那两支球队。"""
    known = {723: 0x2132E87E4C8, 615: 0x2132E8831B0}
    alive = {}
    for uid in uids:
        address = known.get(uid)
        if address and u32(process, address + 0x0C) == uid:
            alive[uid] = address
    return alive


def scan_pointers(process, targets: dict[int, int]) -> dict[int, list[int]]:
    """一趟扫全内存，返回每个地址被哪些目标指向。"""
    needles = {uid: struct.pack("<Q", address) for uid, address in targets.items()}
    hits: dict[int, list[int]] = {uid: [] for uid in targets}
    total = 0
    for base, length in regions(process.handle):
        total += length
        offset = 0
        while offset < length:
            size = min(CHUNK, length - offset)
            blob = read_process_memory(process, base + offset, size)
            offset += size
            if not blob:
                continue
            start = base + offset - size
            for uid, needle in needles.items():
                position = 0
                while True:
                    found = blob.find(needle, position)
                    if found < 0:
                        break
                    position = found + 1
                    hits[uid].append(start + found)
    print(f"[i] 扫过 {total / 1024 ** 3:.2f} GB")
    return hits


def dump_context(process, address: int, span: int = 0x60) -> None:
    blob = read_process_memory(process, address - span, span * 2) or b""
    if not blob:
        return
    base = address - span
    for line in range(0, len(blob) - 8, 16):
        cells = []
        for cell in range(0, 16, 4):
            value = struct.unpack_from("<I", blob, line + cell)[0]
            cells.append(f"{value:>10}" if value < 4096 else f"0x{value:08X}")
        mark = " <<<" if line <= span < line + 16 else ""
        print(f"    0x{base + line:012X}  " + " ".join(cells) + mark)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--teams", nargs="+", type=int, default=[723, 615])
    parser.add_argument("--context", action="store_true", help="打印每个命中的上下文")
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        teams = verify_teams(process, args.teams)
        print(f"[i] 球队实例：{ {uid: hex(addr) for uid, addr in teams.items()} }")
        if len(teams) < 2:
            print("[!] 有球队实例地址变了，需要重扫 vtable")
            return 1
        hits = scan_pointers(process, teams)
        for uid in teams:
            print(f"\n=== uid {uid} 被引用 {len(hits[uid])} 处 ===")
            for address in hits[uid][:20]:
                print(f"  0x{address:012X}")
        # 找「同一个对象里同时出现两队」的簇：两队的命中点相距不到 0x400
        order = list(teams)
        best = []
        for left in hits[order[0]]:
            for right in hits[order[1]]:
                if abs(left - right) <= 0x400 and left != right:
                    best.append((abs(left - right), left, right))
        best.sort()
        print(f"\n=== 近距离成对出现 {len(best)} 组（最可能含比赛统计）===")
        for distance, left, right in best[:8]:
            print(f"  距离 0x{distance:X}  A@0x{left:012X}  B@0x{right:012X}")
            if args.context:
                dump_context(process, min(left, right))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
