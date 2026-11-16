"""把 RTTI 类名接回真正的 vtable 地址，并按类名找活对象实例。

`rtti_classes.py` 扫出来的是 `RTTICompleteObjectLocator` 的位置，而
locator 和 vtable 在 MSVC 的布局里**不相邻**：vtable 前的 8 字节是一个
指向 locator 的指针（`vtable[-8] == &locator`）。所以只要把整个模块再扫
一遍，找「值等于某个已知 locator 绝对地址」的 8 字节槽，那个槽 + 8 就是
vtable。

拿到 vtable 就能扫堆找实例：IL2CPP/原生对象头部第一个 8 字节就是
vtable 指针，和前面找 team/club 对象是同一个套路。

用法::

    python tests\\rtti_vtables.py resolve              # 生成 logs\\rtti_vtables.json
    python tests\\rtti_vtables.py find MATCH_REFEREE   # 找该类所有实例
    python tests\\rtti_vtables.py dump 0x21B... 0x200  # dump 某个实例
"""

from __future__ import annotations

import array
import json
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

ROOT = Path(__file__).resolve().parent.parent
RTTI_JSON = ROOT / "logs" / "rtti.json"
TABLE_JSON = ROOT / "logs" / "rtti_vtables.json"
CHUNK = 16 * 1024 * 1024


def load_classes() -> list[dict]:
    if not RTTI_JSON.exists():
        raise SystemExit(f"缺少 {RTTI_JSON}，先跑 tests\\rtti_classes.py --dump logs\\rtti.json")
    return json.loads(RTTI_JSON.read_text(encoding="utf-8"))


def resolve(force: bool = False) -> list[dict]:
    """扫模块一遍，把 locator 换成 vtable。"""
    if TABLE_JSON.exists() and not force:
        return json.loads(TABLE_JSON.read_text(encoding="utf-8"))

    classes = load_classes()
    # rtti_classes 里存的 rva 是 locator_rva + 8，先还原
    locator_of = {row["vtable_rva"] - 8: row for row in classes}

    pid, _path, layout = select_process_layout()
    rows: list[dict] = []
    started = time.time()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        base, size = module.base_address, module.size
        print(f"[i] 扫 {module.name} {size / 2**20:.0f}MB 找 vtable 引用")
        offset = 0
        while offset < size:
            length = min(CHUNK, size - offset)
            blob = read_process_memory(process, base + offset, length)
            current = offset
            offset += length
            if not blob:
                continue
            usable = len(blob) // 8 * 8
            words = array.array("Q")
            words.frombytes(blob[:usable])
            for index, value in enumerate(words):
                if not value:
                    continue
                rva = value - base
                if 0 < rva < size and rva in locator_of:
                    rows.append({
                        "vtable_rva": current + index * 8 + 8,
                        "name": locator_of[rva]["name"],
                        "raw": locator_of[rva]["raw"],
                    })
    print(f"[i] 建立 {len(rows)} 条 vtable 映射，用时 {time.time() - started:.0f}s")
    TABLE_JSON.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[i] 已写入 {TABLE_JSON}")
    return rows


def match(rows: list[dict], pattern: str) -> list[dict]:
    needle = pattern.lower()
    return [row for row in rows if needle in row["name"].lower()]


def find_instances(rows: list[dict], pattern: str, limit: int) -> None:
    selected = match(rows, pattern)
    if not selected:
        print(f"!! 没有类名匹配 {pattern!r}")
        return
    vtable_to_name = {row["vtable_rva"]: row["name"] for row in selected}
    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        base = module.base_address
        needles = {struct.pack("<Q", base + rva): name for rva, name in vtable_to_name.items()}
        print(f"[i] {len(selected)} 个类，扫堆找实例")
        for row in selected[:20]:
            print(f"    0x{row['vtable_rva']:08X} {row['name']}")
        hits: dict[str, list[int]] = {name: [] for name in needles.values()}
        started = time.time()
        for region in iter_readable_regions(process):
            offset = 0
            while offset < region.size:
                length = min(CHUNK, region.size - offset)
                blob = read_process_memory(process, region.base_address + offset, length)
                offset += length
                if not blob:
                    continue
                for needle, name in needles.items():
                    start = 0
                    bucket = hits[name]
                    while len(bucket) < limit:
                        found = blob.find(needle, start)
                        if found < 0:
                            break
                        start = found + 8
                        if found % 8 == 0:
                            bucket.append(region.base_address + offset - length + found)
        print(f"[i] 扫堆用时 {time.time() - started:.0f}s")
        for name, addresses in hits.items():
            print(f"\n=== {name}  实例 {len(addresses)} 个 ===")
            for address in addresses[:limit]:
                print(f"  0x{address:012X}")


def dump_object(address: int, length: int) -> None:
    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        base = module.base_address
        blob = read_process_memory(process, address, length) or b""
        print(f"--- 0x{address:X} 前 {length:#x} 字节 ---")
        for offset in range(0, len(blob), 8):
            chunk = blob[offset:offset + 8]
            if len(chunk) < 8:
                break
            value = struct.unpack("<Q", chunk)[0]
            low, high = struct.unpack("<II", chunk)
            note = ""
            if base <= value < base + module.size:
                note = f"  <- 模块内 rva=0x{value - base:X}"
                for row in load_table():
                    if row["vtable_rva"] == value - base:
                        note += f" [{row['name']}]"
                        break
            elif 0 < value < 0x0000800000000000:
                probe = read_process_memory(process, value, 8)
                if probe and len(probe) == 8:
                    note = "  -> 指针对"
            single = struct.unpack("<f", chunk[:4])[0]
            print(f"  +0x{offset:04X}  0x{value:016X}  i32={low:>11} {high:>11} "
                  f"f={single:>12.4f}{note}")


def load_table() -> list[dict]:
    return json.loads(TABLE_JSON.read_text(encoding="utf-8")) if TABLE_JSON.exists() else []


def main() -> int:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 1
    if args[0] == "resolve":
        rows = resolve(force="--force" in args)
        print(f"[i] vtable 映射 {len(rows)} 条")
        return 0
    if args[0] == "find":
        rows = resolve()
        find_instances(rows, args[1], int(args[2]) if len(args) > 2 else 20)
        return 0
    if args[0] == "dump":
        dump_object(int(args[1], 0), int(args[2], 0) if len(args) > 2 else 0x200)
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
