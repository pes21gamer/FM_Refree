"""整堆页面指纹差分：找出"此刻正在变化的内存页"。

用途
----
判断「比赛到底有没有在跑」不靠猜。做法是给每个 4KB 页算一个指纹，
隔一段时间再算一遍，指纹变了的页就是「活」的。

* 比赛在推进 → 会有成百上千页在动，其中必然包含比赛状态；
* 比赛暂停/在菜单 → 只有极少数页在动（界面刷新、计时器）。

这是纯读取 + 本地计算，**不改游戏内存、不挂 hook、不挂起线程**。

用法::

    python tests\\hot_pages.py --wait 30 --top 12
"""

from __future__ import annotations

import argparse
import ctypes
import struct
import sys
import time
import zlib
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]

PAGE = 0x1000
CHUNK = 16 * 1024 * 1024
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
READABLE = {0x02, 0x04, 0x20, 0x40, 0x80}


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD), ("__a1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong), ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__a2", wintypes.DWORD),
    ]


def heap_regions(handle):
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
                and (info.Protect & 0xFF) in READABLE and length):
            yield base, length
        address = base + max(length, 0x1000)


def fingerprint(process) -> tuple[dict[int, int], int]:
    """给每个堆页算指纹。返回 {页地址: crc32} 与扫描字节数。"""
    marks: dict[int, int] = {}
    scanned = 0
    next_report = 1024 ** 3
    started = time.time()
    for base, length in heap_regions(process.handle):
        offset = 0
        while offset < length:
            size = min(CHUNK, length - offset)
            chunk_base = base + offset
            blob = read_process_memory(process, chunk_base, size)
            offset += size
            scanned += size
            if not blob:
                continue
            usable = len(blob) - (len(blob) % PAGE)
            for start in range(0, usable, PAGE):
                marks[chunk_base + start] = zlib.crc32(blob[start:start + PAGE])
        if scanned >= next_report:
            next_report += 1024 ** 3
            print(f"    已算 {scanned / 2**30:.1f} GB  {time.time() - started:.0f}s",
                  file=sys.stderr)
    return marks, scanned


def dump_page(process, page: int, runtime: set[int]) -> None:
    blob = read_process_memory(process, page, PAGE) or b""
    print(f"    ---- 0x{page:012X} ----")
    for offset in range(0, 0x80, 16):
        chunk = blob[offset:offset + 16]
        if len(chunk) < 16:
            break
        u32 = [struct.unpack_from("<I", chunk, k)[0] for k in range(0, 16, 4)]
        mark = " *" if any(offset <= c < offset + 16 for c in runtime) else "  "
        cells = [f"{v:>10}" if v < 10000 else f"0x{v:08X}" for v in u32]
        print(f"    {mark}+0x{offset:03X}  " + " ".join(cells))


def main() -> int:
    parser = argparse.ArgumentParser(description="找出正在变化的内存页")
    parser.add_argument("--wait", type=float, default=30)
    parser.add_argument("--top", type=int, default=10)
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    print(f"pid={pid}")
    with open_process(pid) as process:
        print("[1/2] 第一遍指纹……")
        before, scanned = fingerprint(process)
        print(f"      {len(before):,} 页，{scanned / 2**30:.2f} GB")
        print(f"[2/2] 等 {args.wait:.0f} 秒后再算一遍……")
        time.sleep(args.wait)
        after, _ = fingerprint(process)

        changed = sorted(page for page, value in after.items() if before.get(page) != value)
        print(f"\n[i] {len(changed):,} 页发生变化（占 {len(after):,} 页的 "
              f"{len(changed) / max(1, len(after)):.2%}）")

        if not changed:
            print("!! 一页都没变，游戏真的静止了（菜单/暂停/读档界面）")
            return 0

        # 变化页聚成连续块：一个大结构体动了，会连着一片页一起变
        runs: list[list[int]] = []
        for page in changed:
            if runs and page == runs[-1][1]:
                runs[-1][1] = page + PAGE
            else:
                runs.append([page, page + PAGE])
        runs.sort(key=lambda item: item[1] - item[0], reverse=True)

        print(f"[i] 聚成 {len(runs)} 个连续块，最大的 {args.top} 个：")
        for start, end in runs[:args.top]:
            print(f"    0x{start:012X} ~ 0x{end:012X}  ({(end - start) // PAGE} 页)")

        # 对最大的几块做细粒度差分：先读一遍，稍等，再读一遍，逐 4 字节比
        for start, end in runs[:args.top]:
            pages = min((end - start) // PAGE, 8)
            length = pages * PAGE
            first = read_process_memory(process, start, length)
            if not first:
                continue
            time.sleep(6)
            second = read_process_memory(process, start, length)
            if not second or len(second) != len(first):
                continue
            offsets = [offset for offset in range(0, length, 4)
                       if first[offset:offset + 4] != second[offset:offset + 4]]
            print(f"\n=== 0x{start:012X}  {pages} 页内变化 {len(offsets)} 处（6 秒）===")
            if offsets:
                spots = ", ".join(f"+0x{offset:X}" for offset in offsets[:12])
                print(f"    位置：{spots}")
            dump_page(process, start, set(offsets))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
