"""从参与方对象一层一层往下扫，找出「直接指向 db::TEAM 的槽位」。

用法：
    python -u tests/resolve_team_direct.py 0x212B1F6A3C0 0x2133BC31BB0 ...

输出每个参与方：
    - 自身 vtable rva
    - 对象内 0..0x600 里所有指向 TEAM / NATIONAL_TEAM 的槽位
    - 顺着 +0x28 到 person 后，同样扫一遍
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "engine")

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

SCAN_SIZE = 0x600


def qwords(blob: bytes):
    for off in range(0, len(blob) - 7, 8):
        yield off, struct.unpack_from("<Q", blob, off)[0]


def vtable_rva(process, address: int) -> int | None:
    head = read_process_memory(process, address, 8)
    if not head or len(head) < 8:
        return None
    return struct.unpack("<Q", head)[0]


def scan_slots(process, base: int, start: int, table: dict[int, str], scan: int = SCAN_SIZE):
    blob = read_process_memory(process, start, scan)
    if not blob:
        return []
    hits = []
    for off, value in qwords(blob):
        if value < 0x10000:
            continue
        rva = vtable_rva(process, value)
        if rva is None:
            continue
        for target_rva, label in table.items():
            if rva == target_rva:
                hits.append((off, value, label))
                break
    return hits


def main() -> int:
    addresses = [int(a, 16) for a in sys.argv[1:]]
    if not addresses:
        print("需要至少一个参与方地址")
        return 1

    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        base = module.base_address
        table = {}
        for field, label in (
            ("team_vtable_rva", "TEAM"),
            ("national_team_vtable_rva", "NATION"),
            ("club_vtable_rva", "CLUB"),
        ):
            rva = int(getattr(layout, field, 0) or 0)
            if rva:
                table[base + rva] = label
        print("基准 vtable 绝对地址:", {hex(k): v for k, v in table.items()})

        for address in addresses:
            rva = vtable_rva(process, address)
            print(f"\n=== 参与方 0x{address:X}  vtable_rva=0x{(rva - base) if rva else 0:X}")
            direct = scan_slots(process, base, address, table)
            for off, value, label in direct:
                print(f"    [自身+0x{off:03X}] -> 0x{value:X} ({label})")
            if not direct:
                print("    自身内没有直接球队指针")

            person_ptr = read_process_memory(process, address + 0x28, 8)
            if person_ptr:
                person = struct.unpack("<Q", person_ptr)[0]
                if person > 0x10000:
                    prva = vtable_rva(process, person)
                    print(f"    +0x28 -> 0x{person:X} vtable_rva=0x{(prva - base) if prva else 0:X}")
                    indirect = scan_slots(process, base, person, table, 0x400)
                    for off, value, label in indirect:
                        print(f"      [person+0x{off:03X}] -> 0x{value:X} ({label})")
                    for named in (0x108, 0x270, 0x278, 0x280, 0x288, 0x290):
                        raw = read_process_memory(process, person + named, 8)
                        if not raw:
                            continue
                        value = struct.unpack("<Q", raw)[0]
                        vrva = vtable_rva(process, value) if value > 0x10000 else None
                        tag = "" if vrva is None else f" vtable_rva=0x{vrva - base:X}"
                        print(f"      (固定)person+0x{named:03X} = 0x{value:X}{tag}")
                    if not indirect:
                        print("      person 内也没有直接球队指针")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
