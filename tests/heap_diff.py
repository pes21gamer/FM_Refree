"""差分两份全堆快照，只报「变化了」的字节。

两份都要求是**暂停状态下**拍的，这样变化的字节就是那次事件真正写到的东西。

用法::

    python tests\\heap_diff.py logs\\heap_before.bin logs\\heap_after.bin
    python tests\\heap_diff.py ... --all        # 连大改动也打印
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

HEADER_SPACE = 0x10000
BLOCK = 0x10000


def load_meta(fh) -> dict:
    fh.seek(0)
    (n,) = struct.unpack("<I", fh.read(4))
    return json.loads(fh.read(n).decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="全堆差分")
    parser.add_argument("a")
    parser.add_argument("b")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--max", type=int, default=400)
    args = parser.parse_args()

    fa = open(args.a, "rb")
    fb = open(args.b, "rb")
    ma, mb = load_meta(fa), load_meta(fb)
    print(f"A {ma['saved']}  pid={ma['pid']}  {ma['total'] / 2**30:.2f}GB")
    print(f"B {mb['saved']}  pid={mb['pid']}  {mb['total'] / 2**30:.2f}GB")
    if ma["pid"] != mb["pid"]:
        print("!! 不同进程")

    off_b_of: dict[tuple[int, int], int] = {}
    cursor = HEADER_SPACE
    for r in mb["ranges"]:
        off_b_of[(r[0], r[1])] = cursor
        cursor += r[1]

    pos_a = HEADER_SPACE
    pos_b = HEADER_SPACE
    changes: list[tuple[int, int, int]] = []
    started = time.time()
    scanned = 0

    for a, length in ma["ranges"]:
        off_b = off_b_of.get((a, length))
        if off_b is None:
            pos_a += length
            continue
        off_a = pos_a
        for block in range(0, length, BLOCK):
            n = min(BLOCK, length - block)
            fa.seek(off_a + block)
            sa = fa.read(n)
            fb.seek(off_b + block)
            sb = fb.read(n)
            if sa == sb:
                continue
            for i, (x, y) in enumerate(zip(sa, sb)):
                if x != y:
                    changes.append((a + block + i, x, y))
        pos_a += length
        scanned += length
        if scanned % (1024 ** 3) < length:
            print(f"  ... 已扫 {scanned / 2**30:.1f}GB，变化 {len(changes)}，"
                  f"{time.time() - started:.0f}s", flush=True)

    fa.close()
    fb.close()
    print(f"\n总计扫描 {scanned / 2**30:.2f}GB，用时 {time.time() - started:.0f}s")
    print(f"变化字节 {len(changes)} 个")

    small = [(ad, x, y) for ad, x, y in changes
             if y > x and 1 <= y - x <= 4 and x <= 3]
    print(f"其中「小整数递增」{len(small)} 个\n")

    rows = changes if args.all else small
    rows.sort()
    for addr, old, new in rows[:args.max]:
        print(f"  0x{addr:012X}  {old:3d} -> {new:3d}  Δ{new - old:+d}")
    if len(rows) > args.max:
        print(f"  ... 还有 {len(rows) - args.max} 条")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
