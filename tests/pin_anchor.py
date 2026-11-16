"""只读锚点定位：字符串 / 指针反查 / 数值归属。

为什么要换锚点
--------------
前面已经证明真人 3D 比赛的判罚不写 `+0x260 / +0x261`，也不走那几段
决策代码。继续在代码侧瞎猜没有意义 —— 必须先在内存里**找到这场比赛
自己的那块状态**，再看谁在动它。

这个脚本提供三件只读工具：

``strings``  在进程里找一段文字（ASCII + UTF-16LE），打印命中地址与
             前后 64 字节原始数据，用来定位「人员对象」（名字内嵌在
             对象里，所以看到名字就等于看到了对象）。
``refs``     给定一个指针，扫全进程找**谁引用了它**。比赛对象必然引用
             当值裁判、主客两队、球场 —— 反查一次就能把它们串起来。
``attend``   拿一个几乎唯一的数字（上座人数之类）扫全进程，并把命中点
             按「是否落在已知对象里」归类（对照 layout 里的 vtable 与
             字段偏移），把 635 个命中削到个位数。

全程只用 ``ReadProcessMemory``：不挂 hook、不挂起线程、不写一个字节。
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import (  # noqa: E402
    find_module, iter_readable_regions, open_process, read_process_memory,
)
from tools.initial_data_audit import select_process_layout  # noqa: E402

CHUNK = 8 * 1024 * 1024
MODULE = "game_plugin.dll"


def scan_chunks(process):
    """按 region 顺序吐 (基址, 数据)，跳过不可读页。"""
    for region in iter_readable_regions(process):
        base, size = region.base_address, region.size
        offset = 0
        while offset < size:
            length = min(CHUNK, size - offset)
            blob = read_process_memory(process, base + offset, length)
            offset += length
            if blob:
                yield base + offset - length, blob


def find_text(needles: list[str], show: int, before: int, after: int) -> None:
    pid, _path, _layout = select_process_layout()
    patterns: list[tuple[str, bytes]] = []
    for text in needles:
        patterns.append((f"{text!r} ascii", text.encode("ascii")))
        patterns.append((f"{text!r} utf16", text.encode("utf-16le")))
    print(f"[i] 目标进程 {pid}，搜 {len(needles)} 段文字")
    started = time.time()
    hits: dict[str, list[int]] = {label: [] for label, _ in patterns}
    with open_process(pid) as process:
        for base, blob in scan_chunks(process):
            for label, needle in patterns:
                start = 0
                bucket = hits[label]
                while len(bucket) < show:
                    found = blob.find(needle, start)
                    if found < 0:
                        break
                    start = found + 1
                    bucket.append(base + found)
    print(f"[i] 用时 {time.time() - started:.0f}s")
    with open_process(pid) as process:
        for label, needle in patterns:
            addresses = hits[label]
            print(f"\n=== {label}  {len(addresses)} 处 ===")
            for address in addresses[:show]:
                low = address - before
                blob = read_process_memory(process, low, before + after) or b""
                print(f"  0x{address:012X}")
                for line in range(0, len(blob), 16):
                    chunk = blob[line:line + 16]
                    if len(chunk) < 16:
                        break
                    hexed = " ".join(f"{byte:02X}" for byte in chunk)
                    text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
                    print(f"      {low + line:012X}  {hexed}  {text}")


def find_refs(target: int, show: int, near: int | None) -> None:
    pid, _path, layout = select_process_layout()
    module = None
    with open_process(pid) as process:
        module = find_module(process, MODULE)
        needle = struct.pack("<Q", target)
        print(f"[i] 找引用 0x{target:012X} 的地方（8 字节对齐）")
        started = time.time()
        hits: list[int] = []
        for base, blob in scan_chunks(process):
            start = 0
            while True:
                found = blob.find(needle, start)
                if found < 0:
                    break
                start = found + 8
                if found % 8 == 0:
                    hits.append(base + found)
        print(f"[i] 命中 {len(hits)} 处，用时 {time.time() - started:.0f}s")

        base_addr = module.base_address if module else 0
        size = module.size if module else 0
        for address in hits[:show]:
            # 回溯找最近的 vtable 指针，判断这个引用落在哪个对象里
            owner = None
            for step in range(0, 0x2000, 8):
                slot = address - step
                raw = read_process_memory(process, slot, 8)
                if not raw or len(raw) < 8:
                    break
                value = struct.unpack("<Q", raw)[0]
                if base_addr <= value < base_addr + size:
                    owner = (slot, value - base_addr)
                    break
            tag = ""
            if owner:
                rva = owner[1]
                known = {
                    layout.team_vtable_rva: "TEAM",
                    layout.club_vtable_rva: "CLUB",
                    layout.stadium_vtable_rva: "STADIUM",
                    layout.staff_person_vtable_rva: "STAFF",
                    layout.fixture_vtable_rva: "FIXTURE",
                    layout.competition_vtable_rva: "COMPETITION",
                }
                tag = f" {known.get(rva, '')}"
                print(f"  0x{address:012X}  对象起点 0x{owner[0]:012X} "
                      f"vtable_rva=0x{rva:X}{tag}  +0x{address - owner[0]:X}")
            else:
                print(f"  0x{address:012X}  （0x2000 内没找到 vtable）")
            if near is not None:
                blob = read_process_memory(process, address - near, near * 2) or b""
                for line in range(0, len(blob), 16):
                    chunk = blob[line:line + 16]
                    if len(chunk) < 16:
                        break
                    hexed = " ".join(f"{byte:02X}" for byte in chunk)
                    print(f"      {address - near + line:012X}  {hexed}")


def attend_objects(value: int, show: int) -> None:
    """扫一个数字，按「落在哪个已知对象、哪个字段」归类。"""
    pid, _path, layout = select_process_layout()
    needle = struct.pack("<I", value)
    with open_process(pid) as process:
        module = find_module(process, MODULE)
        if module is None:
            print("!! 找不到 game_plugin.dll")
            return
        base_addr, size = module.base_address, module.size
        print(f"[i] 模块基址 0x{base_addr:X}，{size / 2**20:.0f}MB")

        # 已知 (vtable_rva, 字段偏移, 名字)：值落在该字段上就是铁证
        known: list[tuple[int, int, str]] = [
            (layout.stadium_vtable_rva, layout.stadium_used_capacity_offset, "Stadium.used_capacity"),
            (layout.stadium_vtable_rva, layout.stadium_seating_capacity_offset, "Stadium.seating"),
            (layout.stadium_vtable_rva, layout.stadium_capacity_offset, "Stadium.capacity"),
            (layout.club_vtable_rva, layout.club_average_attendance_offset, "Club.avg_attendance"),
            (layout.club_vtable_rva, layout.club_minimum_attendance_offset, "Club.min_attendance"),
            (layout.club_vtable_rva, layout.club_maximum_attendance_offset, "Club.max_attendance"),
        ]

        hits: list[int] = []
        started = time.time()
        for base, blob in scan_chunks(process):
            start = 0
            while True:
                found = blob.find(needle, start)
                if found < 0:
                    break
                start = found + 4
                if found % 4 == 0:
                    hits.append(base + found)
        print(f"[i] {value} 命中 {len(hits)} 处，用时 {time.time() - started:.0f}s")

        strong: list[str] = []
        weak: list[str] = []
        for address in hits:
            matched = False
            for vtable_rva, offset, name in known:
                head = address - offset
                raw = read_process_memory(process, head, 8)
                if raw and len(raw) == 8 and struct.unpack("<Q", raw)[0] == base_addr + vtable_rva:
                    strong.append(f"  0x{address:012X}  = {name}  (对象 0x{head:012X})")
                    matched = True
                    break
            if matched:
                continue
            for step in range(8, 0x800, 8):
                slot = address - step
                raw = read_process_memory(process, slot, 8)
                if not raw or len(raw) < 8:
                    break
                pointer = struct.unpack("<Q", raw)[0]
                if base_addr <= pointer < base_addr + size:
                    weak.append(f"  0x{address:012X}  对象 0x{slot:012X} "
                                f"vtable_rva=0x{pointer - base_addr:X}  +0x{address - slot:X}")
                    break

        print(f"\n=== 命中已知字段（{len(strong)} 处）===")
        for line in strong[:show]:
            print(line)
        print(f"\n=== 落在某个对象内（{len(weak)} 处）===")
        for line in weak[:show * 4]:
            print(line)
        print(f"\n=== 没有任何对象归属（{len(hits) - len(strong) - len(weak)} 处，大概率是散落字节）===")


def main() -> int:
    parser = argparse.ArgumentParser(description="只读锚点定位")
    sub = parser.add_subparsers(dest="mode", required=True)

    text = sub.add_parser("strings", help="找文字")
    text.add_argument("needles", nargs="+")
    text.add_argument("--show", type=int, default=8)
    text.add_argument("--before", type=int, default=64)
    text.add_argument("--after", type=int, default=192)

    refs = sub.add_parser("refs", help="反查谁引用了这个指针")
    refs.add_argument("target", type=lambda s: int(s, 0))
    refs.add_argument("--show", type=int, default=20)
    refs.add_argument("--near", type=int, default=0)

    attend = sub.add_parser("attend", help="按已知对象归类一个数字")
    attend.add_argument("value", type=lambda s: int(s, 0))
    attend.add_argument("--show", type=int, default=30)

    args = parser.parse_args()
    if args.mode == "strings":
        find_text(args.needles, args.show, args.before, args.after)
    elif args.mode == "refs":
        find_refs(args.target, args.show, args.near or None)
    else:
        attend_objects(args.value, args.show)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
