"""只在「暂停时完全冻结的内存段」里做差分。

思路链：
1. 全堆直接 diff，暂停时都有 2250 万字节在变（渲染/音频/分配器）——信号被埋掉；
2. 但按段统计发现 83% 的堆（5.69GB / 1367 段）暂停时一个字节都不动；
3. 比赛状态就住在这些静止段里，所以只在它们内部 diff，噪声按构造为零。

用法::

    python tests\\heap_diff_frozen.py logs\\heap_before.bin logs\\heap_after.bin \\
        --segments logs/frozen.json

输出按「连续变化块」聚合，每块给出 8/16/32 位整数解释，方便直接认计数器。
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

HEADER_SPACE = 0x10000


def load_meta(fh) -> dict:
    fh.seek(0)
    (n,) = struct.unpack("<I", fh.read(4))
    return json.loads(fh.read(n).decode("utf-8"))


def build_offsets(meta: dict) -> dict[tuple[int, int], int]:
    out: dict[tuple[int, int], int] = {}
    cursor = HEADER_SPACE
    for a, length in meta["ranges"]:
        out[(a, length)] = cursor
        cursor += length
    return out


def decode(data: bytes, base_off: int) -> str:
    """把一段变化字节按多种宽度解释，挑最像计数器的。"""
    parts = []
    n = len(data)
    for width, fmt in ((1, "B"), (2, "H"), (4, "I")):
        if n >= width and base_off % width == 0:
            val = struct.unpack_from("<" + fmt, data, 0)[0]
            if val <= 0xFFFF:
                parts.append(f"u{width * 8}={val}")
    if n >= 4 and base_off % 4 == 0:
        f = struct.unpack_from("<f", data, 0)[0]
        if 0 < abs(f) < 1e6:
            parts.append(f"f={f:.4f}")
    return "  ".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="冻结段内差分")
    parser.add_argument("a")
    parser.add_argument("b")
    parser.add_argument("--segments", default="logs/frozen.json")
    parser.add_argument("--max", type=int, default=200)
    parser.add_argument("--gap", type=int, default=8,
                        help="连续变化字节相距小于此值视为同一块")
    args = parser.parse_args()

    frozen = json.loads(Path(args.segments).read_text(encoding="utf-8"))["frozen"]
    print(f"冻结段 {len(frozen)} 段  {sum(r[1] for r in frozen) / 2**30:.2f}GB")

    fa = open(args.a, "rb")
    fb = open(args.b, "rb")
    ma, mb = load_meta(fa), load_meta(fb)
    print(f"A {ma['saved']}   B {mb['saved']}   pid={ma['pid']}/{mb['pid']}")
    if ma["pid"] != mb["pid"]:
        print("!! 不同进程，结果无意义")
        return 1
    oa_of = build_offsets(ma)
    ob_of = build_offsets(mb)

    changes: list[tuple[int, int, int]] = []
    for addr, length in frozen:
        key = (addr, length)
        oa = oa_of.get(key)
        ob = ob_of.get(key)
        if oa is None or ob is None:
            continue
        fa.seek(oa)
        sa = fa.read(length)
        fb.seek(ob)
        sb = fb.read(length)
        if sa == sb:
            continue
        for i in range(length):
            if sa[i] != sb[i]:
                changes.append((addr + i, sa[i], sb[i]))
    fa.close()
    fb.close()

    print(f"变化字节 {len(changes)} 个\n")
    if not changes:
        print("没有任何变化 —— 说明事件没有写进这些静止段。")
        return 0

    changes.sort()
    # 聚合成连续块
    blocks: list[list[tuple[int, int, int]]] = []
    for item in changes:
        if blocks and item[0] - blocks[-1][-1][0] <= args.gap:
            blocks[-1].append(item)
        else:
            blocks.append([item])

    # 块级排序：优先「整体只增不减、步长小」的块（计数器特征）
    def score(block: list[tuple[int, int, int]]) -> tuple[int, int]:
        ups = sum(1 for _, x, y in block if y > x)
        deltas = [y - x for _, x, y in block if y > x]
        small = sum(1 for d in deltas if 1 <= d <= 2)
        return (-small, -(ups))

    blocks.sort(key=score)
    print(f"聚成 {len(blocks)} 块，按「像计数器」排序：\n")
    for block in blocks[:args.max]:
        start = block[0][0]
        run = bytes(y for _, _, y in block)
        ups = sum(1 for _, x, y in block if y > x)
        desc = " ".join(f"{x}->{y}" for _, x, y in block[:6])
        if len(block) > 6:
            desc += f" ...({len(block)})"
        print(f"  0x{start:012X}  {len(block):>3}B  ↑{ups}  {desc}")
        tag = decode(run, start)
        if tag:
            print(f"        {tag}")
    if len(blocks) > args.max:
        print(f"  ... 还有 {len(blocks) - args.max} 块")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
