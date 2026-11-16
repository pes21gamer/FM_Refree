"""在运行中的 FM27 里找出指定球队的 UID 与对象地址。

做法：扫私有内存里「vtable == 模块基址 + team_vtable_rva」的对象，
逐个喂给 reader.team() 取名字，再按关键字过滤。

用法::

    python tests/find_match_teams.py sutton boston
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "engine")):
    if p not in sys.path:
        sys.path.insert(0, p)

from fm_collector.win32 import (  # noqa: E402
    MEM_PRIVATE, iter_readable_regions, read_process_memory,
)
from tools.preview_cup_odds import open_supported_reader  # noqa: E402


def main() -> int:
    keys = [k.lower() for k in sys.argv[1:]] or ["sutton", "boston"]

    with open_supported_reader() as (_path, layout, module, reader):
        base = int(module.base_address)
        vt = base + int(layout.team_vtable_rva)
        print(f"TEAM vtable = 0x{vt:X}  (rva 0x{int(layout.team_vtable_rva):X})")
        needle = struct.pack("<Q", vt)

        hits: list[tuple[int, str, int]] = []
        scanned = 0
        seen: set[int] = set()
        for region in iter_readable_regions(reader.process):
            if region.type != MEM_PRIVATE or region.size > 256 * 1024 * 1024:
                continue
            data = read_process_memory(reader.process, region.base_address, region.size)
            if not data:
                continue
            scanned += len(data)
            off = 0
            while True:
                i = data.find(needle, off)
                if i < 0:
                    break
                off = i + 8
                addr = region.base_address + i
                if addr in seen:
                    continue
                seen.add(addr)
                try:
                    info = reader.team(addr)
                except Exception:  # noqa: BLE001
                    info = None
                if not info:
                    continue
                name = str(info.get("name") or "")
                uid = int(info.get("id") or 0)
                if name and uid:
                    hits.append((uid, name, addr))

        print(f"扫了 {scanned/2**30:.2f} GB，认出 {len(hits)} 支球队")
        print()
        for key in keys:
            matched = [h for h in hits if key in h[1].lower()]
            print(f"--- 关键字 '{key}': {len(matched)} 支 ---")
            for uid, name, addr in matched[:12]:
                print(f"    uid={uid:<7} {name:<38} 0x{addr:X}")
            if not matched:
                print("    （没找到）")
        print()
        print("--- 全部球队里前 20 支（便于人工核对）---")
        for uid, name, addr in sorted(hits)[:20]:
            print(f"    uid={uid:<7} {name:<38} 0x{addr:X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
