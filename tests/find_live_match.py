"""在运行中的 FM 里找「正在踢的那场比赛」。

思路：db::TEAM 的 vtable 是个固定地址（模块基址 + 0x4DE51A8），uid 在 +0x0C。
先扫出所有 uid 命中目标球队的 db::TEAM 实例，再找**同时被同一个容器引用的
两个实例**——那个容器就是比赛里的球队列表。

用法：
    python tests/find_live_match.py --teams 723 615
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

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import (  # noqa: E402
    ENTITY_UID, GAME_PLUGIN, select_process_layout,
)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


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
READABLE = {0x02, 0x04, 0x20, 0x40, 0x80}      # RO / RW / EXEC_RW / EXEC_RO / WC
CHUNK = 16 * 1024 * 1024


def regions(handle):
    """遍历可读的已提交内存区。"""
    address = 0
    limit = 0x7FFFFFFFFFFF
    info = MEMORY_BASIC_INFORMATION64()
    while address < limit:
        size = k32.VirtualQueryEx(ctypes.c_void_p(handle), ctypes.c_void_p(address),
                                  ctypes.byref(info), ctypes.sizeof(info))
        if not size:
            address += 0x10000
            continue
        base, length = info.BaseAddress, info.RegionSize
        if info.State == MEM_COMMIT and (info.Protect & 0xFF) in READABLE and length:
            yield base, length
        address = base + max(length, 0x1000)


def scan_for_pointer(process, needle: bytes, targets: set[int]) -> list[int]:
    """找出所有「等于目标地址」的 8 字节指针。"""
    found: list[int] = []
    needle_int = struct.unpack("<Q", needle)[0]
    for base, length in regions(process.handle):
        offset = 0
        while offset < length:
            size = min(CHUNK, length - offset)
            blob = read_process_memory(process, base + offset, size)
            offset += size
            if not blob:
                continue
            start = 0
            while True:
                hit = blob.find(needle, start)
                if hit < 0:
                    break
                start = hit + 1
                position = base + offset - size + hit
                if struct.unpack_from("<Q", blob, hit)[0] == needle_int:
                    found.append(position)
    return found


def find_teams(process, module, uids: set[int]) -> dict[int, list[int]]:
    base = module.base_address
    needle = struct.pack("<Q", base + 0x4DE51A8)      # db::TEAM vtable
    hits = scan_for_pointer(process, needle, uids)
    print(f"db::TEAM 实例 {len(hits)} 个")
    out: dict[int, list[int]] = {}
    for address in hits:
        row = read_process_memory(process, address + ENTITY_UID, 4)
        if not row:
            continue
        uid = struct.unpack('<I', row)[0]
        if uid in uids:
            out.setdefault(uid, []).append(address)
    for uid, addresses in sorted(out.items()):
        print(f"  uid={uid}: {[hex(a) for a in addresses]}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--teams", type=int, nargs="+", required=True)
    args = parser.parse_args()
    targets = set(args.teams)
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        print(f"pid={pid} base=0x{module.base_address:X}")
        teams = find_teams(process, module, targets)
        if not teams:
            print("没找到任何目标球队实例")
            return 1
        # 找同时引用两支球队的地方：那一段就是比赛对象里的球队槽
        all_teams = {address for addresses in teams.values() for address in addresses}
        marks_set = {hex(address) for address in all_teams}
        for uid, addresses in teams.items():
            for address in addresses:
                refs = scan_for_pointer(process, struct.pack("<Q", address), all_teams)
                if not refs:
                    continue
                print(f"\nuid={uid} 0x{address:X} 被引用 {len(refs)} 处：")
                for ref in refs[:12]:
                    block = read_process_memory(process, ref - 0x40, 0x100) or b""
                    near = [hex(x) for x in struct.unpack_from(f"<{len(block)//8}Q", block)]
                    marks = [value for value in near if value in marks_set]
                    print(f"  0x{ref:X}  同时出现: {marks}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
