"""按内存段统计「暂停时的抖动」，分离出完全冻结的区域。

背景：暂停后逐字节 diff 全堆仍有 2250 万字节在变，那是渲染/音频/堆分配器
的持续写入，和比赛逻辑无关。但之前只盯 6 个比赛对象时，暂停 11 秒是 0 变化。

所以真正的过滤器不是「哪个字节变了」，而是「哪一整段内存是静止的」：

* 完全冻结的段 —— 暂停期间一个字节都不动，比赛状态就住在这里；
* 抖动的段 —— D3D/音频/分配器，整段排除。

用法::

    python tests\\region_profile.py logs\\heap_before.bin logs\\heap_noise.bin
    python tests\\region_profile.py ... --out logs\\frozen.json --min-size 4096
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

HEADER_SPACE = 0x10000
BLOCK = 0x10000


def load_meta(fh) -> dict:
    fh.seek(0)
    (n,) = struct.unpack("<I", fh.read(4))
    return json.loads(fh.read(n).decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="按段统计暂停抖动")
    parser.add_argument("a")
    parser.add_argument("b")
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--out", default="")
    parser.add_argument("--min-size", type=int, default=0,
                        help="冻结段最小字节数（默认全要）")
    parser.add_argument("--page", type=int, default=0,
                        help="按页粒度导冻结区（如 4096），比整段排除保留更多内存")
    args = parser.parse_args()

    fa = open(args.a, "rb")
    fb = open(args.b, "rb")
    ma, mb = load_meta(fa), load_meta(fb)
    print(f"A {ma['saved']}  B {mb['saved']}  pid={ma['pid']}")

    off_b_of: dict[tuple[int, int], int] = {}
    cursor = HEADER_SPACE
    for r in mb["ranges"]:
        off_b_of[(r[0], r[1])] = cursor
        cursor += r[1]

    pos_a = HEADER_SPACE
    rows: list[tuple[int, int, int]] = []   # (addr, length, changed)
    for a, length in ma["ranges"]:
        off_b = off_b_of.get((a, length))
        if off_b is None:
            pos_a += length
            continue
        changed = 0
        for block in range(0, length, BLOCK):
            n = min(BLOCK, length - block)
            fa.seek(pos_a + block)
            sa = fa.read(n)
            fb.seek(off_b + block)
            sb = fb.read(n)
            if sa == sb:
                continue
            changed += sum(1 for x, y in zip(sa, sb) if x != y)
        rows.append((a, length, changed))
        pos_a += length

    fa.close()
    fb.close()

    total = sum(r[1] for r in rows)
    frozen = [r for r in rows if r[2] == 0]
    noisy = sorted([r for r in rows if r[2] > 0], key=lambda r: -r[2])
    print(f"\n段数 {len(rows)}  总字节 {total / 2**30:.2f}GB")
    print(f"完全冻结 {len(frozen)} 段  {sum(r[1] for r in frozen) / 2**30:.2f}GB"
          f"  ({sum(r[1] for r in frozen) / max(total, 1) * 100:.1f}%)")
    print(f"有抖动   {len(noisy)} 段  {sum(r[1] for r in noisy) / 2**30:.2f}GB"
          f"  ({sum(r[1] for r in noisy) / max(total, 1) * 100:.1f}%)")

    print("\n抖动最大的段（前 %d，这些整段排除）:" % args.top)
    for a, length, changed in noisy[:args.top]:
        print(f"  0x{a:012X}  长 {length / 2**20:8.2f}MB  变化 {changed:>9} "
              f"({changed / max(length, 1) * 100:5.1f}%)")

    if args.out:
        if args.page:
            frozen_ranges = page_level_frozen(fa_path=args.a, fb_path=args.b,
                                             page=args.page)
        else:
            keep = [r for r in frozen if r[1] >= args.min_size]
            frozen_ranges = [[a, length] for a, length, _ in keep]
        Path(args.out).write_text(json.dumps(
            {"source": [args.a, args.b],
             "granularity": args.page or "segment",
             "frozen": frozen_ranges,
             "noisy": [[a, length] for a, length, _ in noisy]},
            indent=1), encoding="utf-8")
        print(f"\n已写 {args.out}：冻结 {len(frozen_ranges)} 段  "
              f"{sum(r[1] for r in frozen_ranges) / 2**30:.2f}GB")
    return 0


def page_level_frozen(fa_path: str, fb_path: str, page: int) -> list[list[int]]:
    """以 page 为粒度，把「暂停期间一字节未变」的页合并成区间。"""
    fa = open(fa_path, "rb")
    fb = open(fb_path, "rb")
    ma, mb = load_meta(fa), load_meta(fb)
    off_b_of: dict[tuple[int, int], int] = {}
    cursor = HEADER_SPACE
    for r in mb["ranges"]:
        off_b_of[(r[0], r[1])] = cursor
        cursor += r[1]

    out: list[list[int]] = []
    cur_start = -1
    cur_len = 0
    pos_a = HEADER_SPACE
    for a, length in ma["ranges"]:
        off_b = off_b_of.get((a, length))
        if off_b is None:
            pos_a += length
            continue
        for blk in range(0, length, BLOCK):
            n = min(BLOCK, length - blk)
            fa.seek(pos_a + blk)
            sa = fa.read(n)
            fb.seek(off_b + blk)
            sb = fb.read(n)
            if sa == sb:
                if cur_start < 0:
                    cur_start = a + blk
                    cur_len = n
                elif cur_start + cur_len == a + blk:
                    cur_len += n
                else:
                    out.append([cur_start, cur_len])
                    cur_start = a + blk
                    cur_len = n
                continue
            # 块内有变化，退到页粒度
            for p in range(0, n, page):
                pn = min(page, n - p)
                if sa[p:p + pn] == sb[p:p + pn]:
                    if cur_start < 0:
                        cur_start = a + blk + p
                        cur_len = pn
                    elif cur_start + cur_len == a + blk + p:
                        cur_len += pn
                    else:
                        out.append([cur_start, cur_len])
                        cur_start = a + blk + p
                        cur_len = pn
                else:
                    if cur_start >= 0:
                        out.append([cur_start, cur_len])
                        cur_start = -1
                        cur_len = 0
        pos_a += length
    if cur_start >= 0:
        out.append([cur_start, cur_len])
    fa.close()
    fb.close()
    return out


if __name__ == "__main__":
    raise SystemExit(main())
