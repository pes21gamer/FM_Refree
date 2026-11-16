"""从一个对象出发，广度搜两三层，找指向 db::TEAM / db::CLUB 的指针路径。

用法：python tests/find_team.py 0x212B1F6A3C0 [深度]
"""

from __future__ import annotations

import struct
import sys
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

WINDOW = 0x300


def qwords(process, address: int, size: int = WINDOW) -> list[tuple[int, int]]:
    blob = read_process_memory(process, address, size)
    if not blob or len(blob) < size:
        return []
    return [(offset, struct.unpack_from("<Q", blob, offset)[0])
            for offset in range(0, size - 7, 8)]


def main() -> int:
    if len(sys.argv) < 2:
        print("给我一个起始地址")
        return 1
    start = int(sys.argv[1], 16)
    depth = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    pid, _path, layout = select_process_layout()
    team_vtable = club_vtable = 0
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        base = module.base_address
        team_vtable = base + int(layout.team_vtable_rva)
        club_vtable = base + int(layout.club_vtable_rva)
        national_vtable = base + int(getattr(layout, "national_team_vtable_rva", 0) or 0)
        print(f"TEAM=0x{team_vtable:X}  CLUB=0x{club_vtable:X}  NATIONAL=0x{national_vtable:X}")

        seen = {start}
        queue = deque([(start, [])])
        hits: list[tuple[list[str], int, str]] = []
        while queue:
            address, path = queue.popleft()
            header = read_process_memory(process, address, 8)
            if not header:
                continue
            vtable = struct.unpack("<Q", header)[0]
            if vtable in (team_vtable, national_vtable):
                hits.append((path, address, "TEAM"))
                continue
            if vtable == club_vtable:
                hits.append((path, address, "CLUB"))
                continue
            if len(path) >= depth:
                continue
            for offset, value in qwords(process, address):
                if not value or value < 0x10000 or value % 8 or value in seen:
                    continue
                inner = read_process_memory(process, value, 8)
                if not inner:
                    continue
                inner_vtable = struct.unpack("<Q", inner)[0]
                # 只往下走「看起来是游戏对象」的指针（vtable 落在模块镜像里）
                if not (base <= inner_vtable < base + module.size):
                    continue
                seen.add(value)
                queue.append((value, path + [f"+0x{offset:03X}"]))

        if hits:
            for path, address, kind in hits:
                print(f"  0x{address:X} 是 {kind}   路径: {start:#X} " + " → ".join(path))
        else:
            print("  没找到。下面列出第一层所有「游戏对象」指针，人工看:")
            for offset, value in qwords(process, start):
                if not value or value < 0x10000:
                    continue
                inner = read_process_memory(process, value, 8)
                if not inner:
                    continue
                inner_vtable = struct.unpack("<Q", inner)[0]
                if base <= inner_vtable < base + module.size:
                    print(f"    +0x{offset:03X} → 0x{value:X}  vtable=base+0x{inner_vtable - base:X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
