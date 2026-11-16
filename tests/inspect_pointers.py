"""就地检查一批指针：vtable 是什么、是不是球队 / 俱乐部对象、能不能顺着认到队。

用法：python tests/inspect_pointers.py 0x212B1F6A3C0 0x2133BC31BB0 ...
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402


def read_qword(process, address: int) -> int | None:
    blob = read_process_memory(process, address, 8)
    return struct.unpack("<Q", blob)[0] if blob and len(blob) == 8 else None


TEAM_RVA = 0
CLUB_RVA = 0


def describe(process, base: int, address: int) -> None:
    print(f"\n=== 0x{address:X} ===")
    block = read_process_memory(process, address, 0x120)
    if not block:
        print("  读不到（无效指针）")
        return
    vtable = struct.unpack_from("<Q", block, 0)[0]
    module_rva = vtable - base
    label = ""
    if module_rva == TEAM_RVA:
        label = "  ← db::TEAM ！"
    elif module_rva == CLUB_RVA:
        label = "  ← db::CLUB ！"
    print(f"  vtable = 0x{vtable:X}  (base+0x{module_rva:X}){label}")
    print("  前 0x120 字节:")
    for row in range(0, 0x120, 16):
        chunk = block[row:row + 16]
        print(f"    +0x{row:03X}: {chunk.hex(' ')}")
    # 这一块里有没有内嵌的 TEAM / CLUB 指针
    found = []
    for row in range(0, 0x120, 8):
        value = struct.unpack_from("<Q", block, row)[0]
        if not value or value < 0x10000:
            continue
        inner = read_qword(process, value)
        if inner is None:
            continue
        rva = inner - base
        if rva == TEAM_RVA:
            found.append((row, value, "TEAM"))
        elif rva == CLUB_RVA:
            found.append((row, value, "CLUB"))
    for row, value, kind in found:
        print(f"  +0x{row:03X} → 0x{value:X}  是 {kind}")
    if not found:
        print("  （前 0x120 字节里没有直接指向 TEAM/CLUB 的指针）")


def main() -> int:
    targets = [int(item, 16) for item in sys.argv[1:]]
    if not targets:
        print("给我几个十六进制地址")
        return 1
    global TEAM_RVA, CLUB_RVA
    pid, _path, layout = select_process_layout()
    TEAM_RVA = int(getattr(layout, 'team_vtable_rva', 0) or 0)
    CLUB_RVA = int(getattr(layout, 'club_vtable_rva', 0) or 0)
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        base = module.base_address
        print(f"模块基址 0x{base:X}   TEAM vtable = 0x{base + TEAM_RVA:X}   "
              f"CLUB vtable = 0x{base + CLUB_RVA:X}")
        for address in targets:
            describe(process, base, address)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
