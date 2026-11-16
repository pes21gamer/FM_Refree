"""在「两次暂停都静止」的地址上差分，并按地址区间自动切分。

为什么需要它：

* 暂停时全堆仍有 2200 万字节在动（D3D/音频/堆分配 churn）；
* churn 不是固定在同一个地方 —— 23:35 是 `0x0218F13...`，23:42 变成
  `0x02194000...`，因为那是短生命周期分配，地址每轮都换；
* 所以单次「冻结段」不够，必须取**两次暂停窗口冻结集合的交集**。

另外两份快照的内存段切分不完全一致（2315 段 vs 2290 段），所以不能
要求段键完全相同，必须按地址区间求交并自动切分。

用法::

    python tests\\heap_diff_stable.py logs\\heap_before.bin logs\\heap_after.bin \\
        --frozen-a logs/frozen_pages.json \\
        --frozen-b logs/frozen_pages2.json
"""

from __future__ import annotations

import argparse
import bisect
import json
import struct
from pathlib import Path

HEADER_SPACE = 0x10000


class Reader:
    """按绝对地址读取快照里的字节。"""

    def __init__(self, path: str):
        self.fh = open(path, "rb")
        (n,) = struct.unpack("<I", self.fh.read(4))
        self.meta = json.loads(self.fh.read(n).decode("utf-8"))
        self.iv: list[tuple[int, int, int]] = []
        cursor = HEADER_SPACE
        for a, length in self.meta["ranges"]:
            self.iv.append((a, a + length, cursor))
            cursor += length
        self.iv.sort()
        self.starts = [x[0] for x in self.iv]

    def covering(self, addr: int) -> tuple[int, int]:
        """返回 (end, file_offset)；未覆盖返回 (addr, -1)。"""
        i = bisect.bisect_right(self.starts, addr) - 1
        if i < 0:
            return addr, -1
        a, e, o = self.iv[i]
        if a <= addr < e:
            return e, o + (addr - a)
        return addr, -1

    def read(self, addr: int, n: int) -> bytes | None:
        end, off = self.covering(addr)
        if off < 0 or end < addr + n:
            return None
        self.fh.seek(off)
        return self.fh.read(n)


def intersect(a: list, b: list) -> list[list[int]]:
    """两个升序、互不重叠的 [start, len] 列表求交。"""
    out: list[list[int]] = []
    i = j = 0
    while i < len(a) and j < len(b):
        sa, la = a[i]
        sb, lb = b[j]
        ea, eb = sa + la, sb + lb
        lo, hi = max(sa, sb), min(ea, eb)
        if lo < hi:
            out.append([lo, hi - lo])
        if ea < eb:
            i += 1
        else:
            j += 1
    return out


def write_int(candidates: list[tuple[int, int, int]]) -> None:
    pass


def main() -> int:
    parser = argparse.ArgumentParser(description="稳定区差分")
    parser.add_argument("a")
    parser.add_argument("b")
    parser.add_argument("--frozen-a", default="logs/frozen_pages.json")
    parser.add_argument("--frozen-b", default="logs/frozen_pages2.json")
    parser.add_argument("--max", type=int, default=120)
    parser.add_argument("--gap", type=int, default=8)
    args = parser.parse_args()

    fa = json.loads(Path(args.frozen_a).read_text(encoding="utf-8"))["frozen"]
    fb = json.loads(Path(args.frozen_b).read_text(encoding="utf-8"))["frozen"]
    allowed = intersect([list(r) for r in fa], [list(r) for r in fb])
    print(f"冻结A {len(fa)} 段 / 冻结B {len(fb)} 段 -> 交集 {len(allowed)} 段  "
          f"{sum(r[1] for r in allowed) / 2**30:.2f}GB")

    ra, rb = Reader(args.a), Reader(args.b)
    print(f"A {ra.meta['saved']}   B {rb.meta['saved']}   pid={ra.meta['pid']}/{rb.meta['pid']}")
    if ra.meta["pid"] != rb.meta["pid"]:
        print("!! 不同进程")
        return 1

    changes: list[tuple[int, int, int]] = []
    covered = 0
    CHUNK = 1 << 20
    for a, length in allowed:
        pos, end = a, a + length
        while pos < end:
            ea, oa = ra.covering(pos)
            eb, ob = rb.covering(pos)
            if oa < 0 or ob < 0:
                nxt = max(ea if oa >= 0 else pos + 1,
                          eb if ob >= 0 else pos + 1)
                pos = nxt
                continue
            stop = min(end, ea, eb, pos + CHUNK)
            n = stop - pos
            ra.fh.seek(oa)
            sa = ra.fh.read(n)
            rb.fh.seek(ob)
            sb = rb.fh.read(n)
            covered += n
            if sa != sb:
                for i in range(n):
                    if sa[i] != sb[i]:
                        changes.append((pos + i, sa[i], sb[i]))
            pos = stop

    print(f"实际比对 {covered / 2**30:.2f}GB  变化字节 {len(changes)}")

    if not changes:
        print("无变化")
        return 0

    changes.sort()
    blocks: list[list[tuple[int, int, int]]] = []
    for item in changes:
        if blocks and item[0] - blocks[-1][-1][0] <= args.gap:
            blocks[-1].append(item)
        else:
            blocks.append([item])

    def score(blk):
        up = [y - x for _, x, y in blk if y > x]
        small = sum(1 for d in up if 1 <= d <= 2)
        singles = sum(1 for _, x, y in blk if y == x + 1)
        return (-singles, -small)

    blocks.sort(key=score)
    print(f"聚成 {len(blocks)} 块，按「像 +1 计数器」排序：\n")
    for blk in blocks[:args.max]:
        start = blk[0][0]
        ones = sum(1 for _, x, y in blk if y == x + 1)
        desc = " ".join(f"{x}->{y}" for _, x, y in blk[:8])
        if len(blk) > 8:
            desc += f" ...({len(blk)})"
        print(f"  0x{start:012X}  {len(blk):>3}B  +1×{ones}  {desc}")
    if len(blocks) > args.max:
        print(f"  ... 还有 {len(blocks) - args.max} 块")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
