"""整个私有堆快照：一次拍全，不再猜范围。

前面几轮反复吃亏在「窗口开多大」：
* 窗口开大（±8MB）→ 邻接无关内存的抖动把信号淹掉（12 秒 6.8 万字节）；
* 窗口开小（对象本身）→ 拍不到真正存数据的对象。

那就别猜了：把全部「已提交 + 私有 + 可读写」的堆页原样存下来。
暂停时整份约 6GB。两次快照做块级差分，**变化的字节就是那次判罚
真正写到的东西**。

文件格式::

    [0, 4)        头部 JSON 长度
    [4, 65536)    头部 JSON（ranges 列表，绝对地址 + 长度）
    [65536, ...)  按 ranges 顺序拼接的原始字节

用法::

    python tests\\heap_snapshot.py save logs\\heap_before.bin
    ...（发生一次犯规/出牌）...
    python tests\\heap_snapshot.py save logs\\heap_after.bin
    python tests\\heap_diff.py logs\\heap_before.bin logs\\heap_after.bin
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
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]

HEADER_SPACE = 0x10000
CHUNK = 8 * 1024 * 1024
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_RW = 0x04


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
                and (info.Protect & 0xFF) == PAGE_RW and length):
            yield base, length
        address = base + max(length, 0x1000)


def save(path: Path) -> int:
    pid, _p, _l = select_process_layout()
    started = time.time()
    kept: list[list[int]] = []
    total = 0

    path.parent.mkdir(parents=True, exist_ok=True)
    with open_process(pid) as proc, path.open("wb") as fh:
        fh.write(b"\x00" * HEADER_SPACE)
        for base, size in heap_regions(proc.handle):
            offset = 0
            while offset < size:
                length = min(CHUNK, size - offset)
                blob = read_process_memory(proc, base + offset, length)
                offset += length
                if not blob:
                    continue
                fh.write(blob)
                kept.append([base + offset - length, len(blob)])
                total += len(blob)

        meta = {"pid": pid, "saved": time.strftime("%Y-%m-%d %H:%M:%S"),
                "ranges": kept, "total": total}
        header = json.dumps(meta, separators=(",", ":")).encode("utf-8")
        if 8 + len(header) > HEADER_SPACE:
            print("!! 头部超长")
            return 1
        fh.seek(0)
        fh.write(struct.pack("<I", len(header)))
        fh.write(header)

    print(f"[i] {len(kept)} 段 / {total / 2**30:.2f}GB，用时 {time.time() - started:.0f}s"
          f" -> {path.name} ({path.stat().st_size / 2**30:.2f}GB)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="全私有堆快照")
    parser.add_argument("action", choices=["save"])
    parser.add_argument("out")
    args = parser.parse_args()
    return save(Path(args.out))


if __name__ == "__main__":
    raise SystemExit(main())
