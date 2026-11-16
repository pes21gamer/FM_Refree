"""差分两份比赛堆快照，找出两次之间变化的字节。

报告重点：**从 0 变成 1（或 1 变 2）的字节** —— 计数器的典型特征。

按 64KB 大块先比，只对不同的块做逐字节比较，暂停状态下一趟几秒。
另外会顺手把命中地址反查它属于哪个 RTTI 对象（如果 rtti 实例表可用）。

用法::

    python tests\\state_diff.py logs\\snapA.bin logs\\snapB.bin
    python tests\\state_diff.py logs\\snapA.bin logs\\snapB.bin --all
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

BLOCK = 0x10000


def load(path: Path):
    raw = path.read_bytes()
    (n,) = struct.unpack_from("<I", raw, 0)
    meta = json.loads(raw[4:4 + n].decode("utf-8"))
    body = raw[4 + n:]
    spans = []
    cursor = 0
    for a, b in meta["ranges"]:
        spans.append((a, b, cursor))
        cursor += b - a
    return meta, body, spans


def main() -> int:
    parser = argparse.ArgumentParser(description="差分两份比赛堆快照")
    parser.add_argument("a")
    parser.add_argument("b")
    parser.add_argument("--all", action="store_true", help="打印全部变化")
    parser.add_argument("--max", type=int, default=300)
    args = parser.parse_args()

    meta_a, body_a, spans_a = load(Path(args.a))
    meta_b, body_b, spans_b = load(Path(args.b))
    print(f"A {meta_a['saved']}  pid={meta_a['pid']}")
    print(f"B {meta_b['saved']}  pid={meta_b['pid']}")
    if meta_a["pid"] != meta_b["pid"]:
        print("!! 两次不是同一个进程，地址不可比")

    index_b = {(a, b): off for a, b, off in spans_b}
    changes: list[tuple[int, int, int]] = []
    for a, b, off_a in spans_a:
        if (a, b) not in index_b:
            continue
        off_b = index_b[(a, b)]
        length = b - a
        base_a = body_a[off_a:off_a + length]
        base_b = body_b[off_b:off_b + length]
        if base_a == base_b:
            continue
        for block in range(0, length, BLOCK):
            sa = base_a[block:block + BLOCK]
            sb = base_b[block:block + BLOCK]
            if sa == sb:
                continue
            diff = [i for i, (x, y) in enumerate(zip(sa, sb)) if x != y]
            for i in diff:
                changes.append((a + block + i, sa[i], sb[i]))

    print(f"\n变化字节 {len(changes)} 个")

    counters = [(ad, x, y) for ad, x, y in changes
                if y > x and (y - x) in (1, 2, 3, 4) and x <= 3]
    incs = [(ad, x, y) for ad, x, y in changes if y > x]
    print(f"递增的 {len(incs)} 个，其中「小步长」的 {len(counters)} 个\n")

    rows = changes if args.all else counters
    rows = sorted(rows)
    for addr, old, new in rows[:args.max]:
        print(f"  0x{addr:012X}  {old:3d} -> {new:3d}   Δ{new - old:+d}")
    if len(rows) > args.max:
        print(f"  ... 还有 {len(rows) - args.max} 条")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
