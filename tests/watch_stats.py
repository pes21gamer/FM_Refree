"""盯住比赛相关内存页，记录「小整数」的变化——专门抓犯规/牌这类计数器。

思路：
1. 先扫一遍内存，找出所有指向两队实例的 8 字节位置（比赛对象、球员、
   统计块、赛程都会引用球队，所以范围覆盖得足够宽）；
2. 把这些位置所在的内存页（4KB）全部钉住，先存一份基线；
3. 之后每 2 秒重读这些页，逐字节比对，只报「4 字节小整数变了」的字段。

用法：
    python tests/watch_stats.py --teams 723 615 --minutes 60
    # 只建基线，不盯：
    python tests/watch_stats.py --teams 723 615 --build-only
"""
from __future__ import annotations

import argparse
import ctypes
import json
import struct
import sys
import time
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
PAGE = 0x1000
LOG_DIR = ROOT / "logs"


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
    known = {723: 0x2132E87E4C8, 615: 0x2132E8831B0}
    alive = {}
    for uid in uids:
        address = known.get(uid)
        if address and u32(process, address + 0x0C) == uid:
            alive[uid] = address
    return alive


def scan_pointer_pages(process, targets: dict[int, int]) -> set[int]:
    """一趟扫内存，返回所有「含球队实例指针」的页地址。"""
    needles = [struct.pack("<Q", address) for address in targets.values()]
    pages: set[int] = set()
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
            for needle in needles:
                position = 0
                while True:
                    found = blob.find(needle, position)
                    if found < 0:
                        break
                    position = found + 1
                    absolute = start + found
                    for shift in (-PAGE, 0, PAGE):
                        pages.add((absolute + shift) & ~(PAGE - 1))
    print(f"[i] 扫过 {total / 1024 ** 3:.2f} GB，钉住 {len(pages)} 页"
          f"（{len(pages) * PAGE / 1024 ** 2:.1f} MB）")
    return pages


HEAP_LOW, HEAP_HIGH = 0x0000010000000000, 0x0000040000000000


def expand_hops(process, pages: set[int], rounds: int = 1) -> set[int]:
    """再往外走一跳：把「被这些页里指到的对象」也纳入监视。

    比赛里的球队对象只持有球员列表、统计块的指针；真正会 +1 的计数器
    （犯规、牌）都挂在那一层对象里。所以光盯「引用球队的页」不够，
    要把这些页里出现的堆指针指向的对象也钉上。
    """
    current = set(pages)
    for _round in range(rounds):
        extra: set[int] = set()
        for page in current:
            blob = read_process_memory(process, page, PAGE)
            if not blob or len(blob) != PAGE:
                continue
            for offset in range(0, PAGE - 8, 8):
                value = struct.unpack_from("<Q", blob, offset)[0]
                if HEAP_LOW <= value < HEAP_HIGH and value % 8 == 0:
                    for shift in (-PAGE, 0, PAGE):
                        extra.add((value + shift) & ~(PAGE - 1))
        before = len(current)
        current |= extra
        print(f"[i] 外扩一轮：{before} → {len(current)} 页")
    return current


def read_pages(process, pages: set[int]) -> dict[int, bytes]:
    out = {}
    for page in pages:
        blob = read_process_memory(process, page, PAGE)
        if blob and len(blob) == PAGE:
            out[page] = blob
    return out


def small(value: int) -> bool:
    return value < 0x10000


def diff_pages(before: dict[int, bytes], after: dict[int, bytes]) -> list[str]:
    """只报「4 字节小整数变了」的字段，附带 1/2/4 字节三种解读。"""
    rows = []
    for page, old in before.items():
        new = after.get(page)
        if new is None or new == old:
            continue
        changed = []
        for offset in range(0, PAGE, 4):
            if old[offset:offset + 4] == new[offset:offset + 4]:
                continue
            old32 = struct.unpack_from("<I", old, offset)[0]
            new32 = struct.unpack_from("<I", new, offset)[0]
            old16 = struct.unpack_from("<H", old, offset)[0]
            new16 = struct.unpack_from("<H", new, offset)[0]
            old8, new8 = old[offset], new[offset]
            if not (small(old32) and small(new32)):
                continue
            changed.append((offset, old32, new32, old16, new16, old8, new8,
                            struct.unpack_from("<Q", old, offset)[0] if offset + 8 <= PAGE else 0))
        if not changed:
            continue
        rows.append(f"  page 0x{page:012X}")
        for offset, old32, new32, old16, new16, old8, new8, old64 in changed[:24]:
            rows.append(
                f"    +0x{offset:03X}  u32 {old32:>6} → {new32:<6}"
                f"  u16 {old16:>5} → {new16:<5}"
                f"  u8 {old8:>3} → {new8:<3}"
                f"  ptr? 0x{old64:012X}"
            )
    return rows


class Watcher:
    def __init__(self, process, pages: set[int], args):
        self.process = process
        self.pages = pages
        self.args = args
        self.snapshot = read_pages(process, pages)
        self.log_path = LOG_DIR / f"stats_watch_{time.strftime('%Y%m%d_%H%M%S')}.log"
        self.seen: dict[tuple[int, int], list[tuple[str, int]]] = {}

    def write(self, text: str) -> None:
        print(text, flush=True)
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")

    def run(self) -> None:
        self.write(f"# 盯 {len(self.snapshot)} 页，开始于 {time.strftime('%H:%M:%S')}")
        deadline = time.time() + self.args.minutes * 60
        while time.time() < deadline:
            time.sleep(self.args.interval)
            current = read_pages(self.process, self.pages)
            rows = diff_pages(self.snapshot, current)
            if rows:
                stamp = time.strftime("%H:%M:%S")
                self.write(f"=== {stamp} 有变化 ===")
                for row in rows:
                    self.write(row)
                    if row.startswith("    +0x"):
                        self.write("")
                # 只保留行，别重复刷同样的内容
                self.snapshot = current
        self.write(f"# 结束于 {time.strftime('%H:%M:%S')}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--teams", nargs="+", type=int, default=[723, 615])
    parser.add_argument("--minutes", type=float, default=60)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--hops", type=int, default=0, help="从球队指针再往外扩几跳")
    parser.add_argument("--pages-file", default=str(LOG_DIR / "watched_pages.json"))
    args = parser.parse_args()

    LOG_DIR.mkdir(exist_ok=True)
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        teams = verify_teams(process, args.teams)
        print(f"[i] 球队实例：{ {uid: hex(addr) for uid, addr in teams.items()} }")
        if len(teams) < 2:
            print("[!] 球队实例地址失效，需要重扫 vtable")
            return 1
        pages = scan_pointer_pages(process, teams)
        if args.hops:
            pages = expand_hops(process, pages, args.hops)
        Path(args.pages_file).write_text(json.dumps(sorted(pages)), encoding="utf-8")
        if args.build_only:
            return 0
        Watcher(process, pages, args).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
