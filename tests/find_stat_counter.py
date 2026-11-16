"""按「数值」找内存里的比赛计数器，用差分把它揪出来。

为什么需要它
------------
真人比赛（3D）的判罚代码我们还没找到：`+0x6879A3E` 和 `+0x15C1165` 在一整场
真人比赛里一次都没执行（只被电脑对电脑的模拟比赛调用）。继续猜地址效率太低。

换个方向：**从数据反推代码。** 半场时萨顿联 3 犯、波士顿联 4 犯、各 1 黄——
这些数字一定躺在内存里，而且每犯一次规就 +1。先记下所有「值等于 3 或 4 的
32 位整数」的地址，再等下一次犯规，看哪些地址正好 +1。剩下的候选很少，
再盯住它、在它变化的那一瞬间抓调用栈，就能定位到写它的代码。

用法
----
    python tests/find_stat_counter.py snap            # 拍一张（半场：3/4 犯）
    python tests/find_stat_counter.py snap --values 5 # 拍一张（这时应该 4/5 犯）
    python tests/find_stat_counter.py diff a.bin b.bin    # 谁正好 +1 了
"""
from __future__ import annotations

import argparse
import ctypes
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
LOG_DIR = ROOT / "logs"


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD), ("__a1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong), ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__a2", wintypes.DWORD),
    ]


MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_RW = 0x04
CHUNK = 8 * 1024 * 1024


def heap_regions(handle):
    """只扫堆：MEM_PRIVATE + 可读写。模块映像、显存映射里的数字不是我们要的。"""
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


def snap(values: set[int], limit: int | None) -> Path:
    pid, _path, _layout = select_process_layout()
    needles = {value: struct.pack("<I", value) for value in values}
    records: list[tuple[int, int]] = []
    started = time.time()
    scanned = 0
    with open_process(pid) as process:
        for base, length in heap_regions(process.handle):
            if limit and scanned > limit:
                break
            offset = 0
            while offset < length:
                size = min(CHUNK, length - offset)
                blob = read_process_memory(process, base + offset, size)
                offset += size
                scanned += size
                if not blob:
                    continue
                chunk_base = base + offset - size
                for value, needle in needles.items():
                    start = 0
                    while True:
                        hit = blob.find(needle, start)
                        if hit < 0:
                            break
                        start = hit + 1
                        if hit % 4 == 0:            # 只认 4 字节对齐
                            records.append((chunk_base + hit, value))
    records.sort()
    path = LOG_DIR / f"stats_{time.strftime('%H%M%S')}.bin"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<I", len(records)))
        for address, value in records:
            handle.write(struct.pack("<QI", address, value))
    print(f"扫描 {scanned / 2**30:.2f} GB，用时 {time.time() - started:.1f}s")
    print(f"候选 {len(records)} 个 → {path}")
    return path


def load(path: Path) -> dict[int, int]:
    data = path.read_bytes()
    count = struct.unpack_from("<I", data, 0)[0]
    out: dict[int, int] = {}
    pointer = 4
    for _ in range(count):
        address, value = struct.unpack_from("<QI", data, pointer)
        out[address] = value
        pointer += 12
    return out


def diff(old_path: Path, new_path: Path, step: int = 1) -> None:
    old = load(old_path)
    new = load(new_path)
    hits = []
    for address, value in old.items():
        now = new.get(address)
        if now is not None and now == value + step:
            hits.append((address, value, now))
    print(f"{old_path.name} → {new_path.name}：{len(hits)} 个地址正好 +{step}")
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        for address, before, after in hits[:60]:
            block = read_process_memory(process, address - 0x20, 0x48) or b""
            words = struct.unpack_from(f"<{len(block) // 4}i", block) if block else ()
            around = " ".join(str(value) for value in words)
            print(f"  0x{address:X}  {before} → {after:>3}   附近: [{around}]")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("snap", "diff"))
    parser.add_argument("files", nargs="*")
    parser.add_argument("--values", type=int, nargs="*", default=list(range(1, 9)),
                        help="要记录哪些数值（默认 1..8）")
    parser.add_argument("--limit", type=int, default=None, help="最多扫多少字节")
    parser.add_argument("--step", type=int, default=1)
    args = parser.parse_args()
    if args.command == "snap":
        snap(set(args.values), args.limit)
    else:
        if len(args.files) != 2:
            print("diff 需要两个快照文件")
            return 1
        paths = [Path(item) if Path(item).is_absolute() else LOG_DIR / item
                 for item in args.files]
        diff(paths[0], paths[1], args.step)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
