"""全堆扫描「加一」的字节：new == old + 1 且 old 很小。

跨事件差分出来 7000 万字节，绝大部分是渲染/音频缓存。真正想要的
比赛计数器有很强的形状特征：

* 只 +1（不会 +2、+37、变成 0）；
* 原值很小（0..8），因为它是一场内的犯规/牌数；
* 会落在比赛对象所在的堆区段。

所以不打印全部变化，只打印这个形状的字节，并按 16MB 区间聚合，
看信号集中在哪一块游戏内存里。

用法::

    python tests\\scan_plus_one.py logs\\heap_before.bin logs\\heap_after.bin
    python tests\\scan_plus_one.py ... --old-max 8 --region 0x021AA000000
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "tests"), str(ROOT / "engine")):
    if p not in sys.path:
        sys.path.insert(0, p)

from heap_diff_stable import Reader, intersect  # noqa: E402

CHUNK = 1 << 20


def main() -> int:
    ap = argparse.ArgumentParser(description="扫 +1 字节")
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--frozen-a", default="logs/frozen_pages.json")
    ap.add_argument("--frozen-b", default="logs/frozen_pages2.json")
    ap.add_argument("--old-max", type=int, default=8)
    ap.add_argument("--region", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--region-len", type=lambda s: int(s, 0), default=0x10000000)
    ap.add_argument("--show", type=int, default=200)
    args = ap.parse_args()

    import json
    fa = json.loads(Path(args.frozen_a).read_text(encoding="utf-8"))["frozen"]
    fb = json.loads(Path(args.frozen_b).read_text(encoding="utf-8"))["frozen"]
    allowed = intersect([list(r) for r in fa], [list(r) for r in fb])
    if args.region:
        lo, hi = args.region, args.region + args.region_len
        allowed = [[max(a, lo), min(a + l, hi) - max(a, lo)]
                   for a, l in allowed if max(a, lo) < min(a + l, hi)]

    ra, rb = Reader(args.a), Reader(args.b)
    hits: list[tuple[int, int, int]] = []
    buckets: Counter = Counter()
    scanned = 0
    for a, length in allowed:
        pos, end = a, a + length
        while pos < end:
            ea, oa = ra.covering(pos)
            eb, ob = rb.covering(pos)
            if oa < 0 or ob < 0:
                pos = max(ea if oa >= 0 else pos + 1, eb if ob >= 0 else pos + 1)
                continue
            stop = min(end, ea, eb, pos + CHUNK)
            n = stop - pos
            ra.fh.seek(oa)
            sa = ra.fh.read(n)
            rb.fh.seek(ob)
            sb = rb.fh.read(n)
            scanned += n
            if sa != sb:
                for i in range(n):
                    x, y = sa[i], sb[i]
                    if y == x + 1 and x <= args.old_max:
                        hits.append((pos + i, x, y))
                        buckets[(pos + i) >> 24] += 1
            pos = stop

    print(f"比对 {scanned / 2**30:.2f}GB  命中 +1 字节 {len(hits)} 个")
    print("\n按 16MB 区间聚合（只列前 20）:")
    for k, v in buckets.most_common(20):
        print(f"  0x{k << 24:012X} .. +16MB   {v}")

    print(f"\n前 {args.show} 个命中（按地址）:")
    hits.sort()
    for ad, x, y in hits[:args.show]:
        print(f"  0x{ad:012X}  {x} -> {y}")
    if len(hits) > args.show:
        print(f"  ... 还有 {len(hits) - args.show} 个")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
