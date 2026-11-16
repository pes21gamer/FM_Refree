"""只读地定位「比赛技术统计」在内存里的位置。

为什么换这条路
--------------
前几版一直在改 `game_plugin.dll` 里的代码（+0x6879A3E、+0x15C1165 等），
但真机验证下来：真人 3D 比赛一次都没走过这些点 —— 那些是「模拟比赛/赛后报告」
用的代码。继续改它们等于修一台没通电的机器。

这个脚本只做一件事：**用你屏幕上能看到的数字去反查内存**。一场比赛里
双方的技术统计（犯规、黄牌、角球、控球率……）是一组互相印证的数字，
它们的组合在进程里几乎唯一。找到这块结构之后，才能顺着它去找「谁在写它」，
到那一步才知道该改哪里。

安全性
------
全程只用 `ReadProcessMemory`：挂 hook？不挂。挂起线程？不挂。
写内存？一个字节都不写。所以它**不可能**让游戏崩溃。

用法
----
扫描（数字从比赛的技术统计面板里抄，标签随便起，重复的加后缀）::

    python tests\\locate_stats.py scan --value foul_723=3 --value foul_615=4 \
        --value poss_723=58 --value poss_615=42 --value yellow_723=1 \
        --value yellow_615=1

盯住若干地址看谁在变（只读，2 秒一次，开销极小）::

    python tests\\locate_stats.py watch --addr 0x214CD311908 --seconds 600
"""

from __future__ import annotations

import argparse
import ctypes
import struct
import sys
import time
from ctypes import wintypes
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]

PAGE_RW = 0x04
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
CHUNK = 8 * 1024 * 1024

#: 候选窗口大小。技术统计块一般连成一片，1KB 足够罩住双方的字段。
WINDOW = 0x400
#: 最多保留多少个候选窗口做汇总（防止小整数把内存撑爆）。
MAX_WINDOWS = 60000


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD), ("__a1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong), ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__a2", wintypes.DWORD),
    ]


def heap_regions(handle):
    """只扫堆：MEM_PRIVATE + 可读写。模块映像里的数字不是比赛状态。"""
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


def collect(values: dict[str, int], limit: int) -> dict[str, list[int]]:
    """一次扫完整个堆，记下每个数字出现的所有地址（4 字节对齐）。"""
    pid, _path, _layout = select_process_layout()
    needles = {label: struct.pack("<I", value) for label, value in values.items()}
    found: dict[str, list[int]] = {label: [] for label in values}
    scanned = 0
    next_report = 1024 ** 3          # 每 1GB 报一次，别刷屏
    started = time.time()
    with open_process(pid) as process:
        for base, length in heap_regions(process.handle):
            if scanned >= limit:
                break
            offset = 0
            while offset < length:
                size = min(CHUNK, length - offset)
                chunk_base = base + offset
                blob = read_process_memory(process, chunk_base, size)
                offset += size
                scanned += size
                if not blob:
                    continue
                for label, needle in needles.items():
                    start = 0
                    bucket = found[label]
                    while True:
                        hit = blob.find(needle, start)
                        if hit < 0:
                            break
                        start = hit + 4
                        if hit % 4 == 0:
                            bucket.append(chunk_base + hit)
            if scanned >= next_report:
                next_report += 1024 ** 3
                print(f"  已扫 {scanned / 2**30:.1f} GB  {time.time() - started:.0f}s",
                      file=sys.stderr)
    print(f"[i] 扫描 {scanned / 2**30:.2f} GB，用时 {time.time() - started:.0f}s")
    for label, addresses in found.items():
        print(f"    {label:14} = {values[label]:<6} 出现 {len(addresses):>9,} 次")
    return found


def cluster(found: dict[str, list[int]], min_labels: int) -> list[dict]:
    """把「出现在同一个 1KB 窗口里的数字」聚成候选块。

    真统计块里会同时出现好几个数字（犯规、牌、控球率…），而小整数单独出现
    到处都是。所以按「窗口内出现的不同标签数」排序，标签越多越像。
    """
    windows: dict[int, dict[str, list[int]]] = {}
    for label, addresses in found.items():
        for address in addresses:
            window = address & ~(WINDOW - 1)
            entry = windows.get(window)
            if entry is None:
                if len(windows) >= MAX_WINDOWS:
                    continue
                entry = windows[window] = {}
            entry.setdefault(label, []).append(address - window)

    ranked = []
    for window, labels in windows.items():
        if len(labels) < min_labels:
            continue
        # 同一标签在窗口里出现太多次 = 多半是「一串长得一样的值」，不是统计
        occurrences = sum(len(offsets) for offsets in labels.values())
        ranked.append({
            "window": window,
            "labels": labels,
            "score": (len(labels), -occurrences),
        })
    ranked.sort(key=lambda item: item["score"], reverse=True)
    return ranked


def describe(window: int, labels: dict[str, list[int]],
             values: dict[str, int]) -> None:
    print(f"\n=== 候选块 0x{window:012X}（命中 {len(labels)} 个标签）===")
    for label, offsets in sorted(labels.items(), key=lambda item: item[1][0]):
        spots = ", ".join(f"+0x{offset:X}" for offset in offsets[:6])
        print(f"    {label:14} = {values[label]:<6} {spots}")
    first = min(offsets[0] for offsets in labels.values())
    last = max(offsets[-1] for offsets in labels.values())
    start = max(0, (first & ~0xF) - 0x10)
    end = min(WINDOW, ((last & ~0xF) + 0x40))
    print(f"    ---- 原始数据 +0x{start:X} ~ +0x{end:X} ----")
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        blob = read_process_memory(process, window, WINDOW) or b""
    for offset in range(start, end, 16):
        chunk = blob[offset:offset + 16]
        if len(chunk) < 16:
            break
        u32 = [struct.unpack_from("<I", chunk, k)[0] for k in range(0, 16, 4)]
        text = " ".join(f"{value:>10}" if value < 100000 else f"0x{value:08X}"
                        for value in u32)
        print(f"      +0x{offset:03X}  {text}")


def watch(addresses: list[int], seconds: float, interval: float) -> None:
    """只读地盯着几个地址，谁变了就打印谁（带时间戳）。"""
    pid, _path, _layout = select_process_layout()
    print(f"[i] 盯 {len(addresses)} 个地址，{interval}s 一次，最多 {seconds:.0f}s。Ctrl+C 结束。")
    started = time.time()
    with open_process(pid) as process:
        previous: dict[int, bytes] = {}
        while time.time() - started < seconds:
            stamp = time.strftime("%H:%M:%S")
            for address in addresses:
                raw = read_process_memory(process, address, 4)
                if not raw or len(raw) < 4:
                    continue
                old = previous.get(address)
                previous[address] = raw
                if old is None:
                    print(f"{stamp}  0x{address:012X} 初始 = {struct.unpack('<I', raw)[0]}")
                elif old != raw:
                    before = struct.unpack("<I", old)[0]
                    after = struct.unpack("<I", raw)[0]
                    print(f"{stamp}  0x{address:012X} {before} → {after}   <== 变了")
            sys.stdout.flush()
            time.sleep(interval)


def parse_value(text: str) -> tuple[str, int]:
    if "=" not in text:
        raise argparse.ArgumentTypeError(f"要写成 名字=数字，收到 {text!r}")
    label, _, raw = text.partition("=")
    return label.strip(), int(raw, 0)


def parse_address(text: str) -> int:
    return int(text, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description="只读定位比赛技术统计块")
    sub = parser.add_subparsers(dest="mode", required=True)

    scan = sub.add_parser("scan", help="按屏幕上的数字反查内存块")
    scan.add_argument("--value", type=parse_value, action="append", required=True,
                      help="可重复：标签=数字")
    scan.add_argument("--min-labels", type=int, default=0,
                      help="窗口内至少要命中几个不同标签（默认=全部）")
    scan.add_argument("--top", type=int, default=5, help="打印前几个候选")
    scan.add_argument("--limit", type=int, default=1 << 40, help="最多扫多少字节")

    look = sub.add_parser("watch", help="只读盯住若干地址")
    look.add_argument("--addr", type=parse_address, action="append", required=True)
    look.add_argument("--seconds", type=float, default=600)
    look.add_argument("--interval", type=float, default=2.0)

    args = parser.parse_args()
    if args.mode == "scan":
        values = dict(args.value)
        found = collect(values, args.limit)
        empty = [label for label, addresses in found.items() if not addresses]
        if empty:
            print(f"!! 这些数字在堆里一次都没出现，先删掉再看：{empty}")
        if len(found) - len(empty) < 2:
            print("!! 至少要有两个能命中的数字才能聚合，先补几个")
            return 1
        minimum = args.min_labels or (len(found) - len(empty))
        ranked = cluster({k: v for k, v in found.items() if v}, minimum)
        if not ranked:
            print(f"[i] 没有窗口能同时装下 {minimum} 个数字，试着调低 --min-labels")
            for item in cluster({k: v for k, v in found.items() if v}, 2)[:3]:
                describe(item["window"], item["labels"], values)
            return 0
        print(f"\n[i] 共 {len(ranked)} 个候选块，打印前 {args.top} 个")
        for item in ranked[:args.top]:
            describe(item["window"], item["labels"], values)
        return 0

    watch(args.addr, args.seconds, args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
