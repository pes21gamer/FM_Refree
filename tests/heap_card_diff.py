"""两次全堆快照的「孤立计数器」差分：专门捞 0→1 / 1→2 这种单点写入。

为什么这么写：一场比赛里，出牌真正写到内存的东西极少——某个计数从 0 变 1、
某个事件记录被追加。而整堆里每秒有几百万字节在动（D3D、音频、分配器）。
所以过滤条件必须同时满足：

1. 该 4KB 页内变化字节数 ≤ --page-max（默认 96）——排除渲染/缓冲区整片改写；
2. 页内变化聚成 ≤ --cluster-max 个簇（默认 6）——排除大数组被整体重排；
3. 至少有一处 u8 是 「旧=0 且 新∈1..--new-max」或「旧=1 新=2」——计数器特征。

用法::

    python tests/heap_card_diff.py logs/card_before.bin logs/card_after.bin
    python tests/heap_card_diff.py A B --page-max 200 --quiet
"""

from __future__ import annotations

import json
import mmap
import struct
import sys
from pathlib import Path

import numpy as np

PAGE = 4096
CHUNK = 8 << 20


def load_header(path: Path):
    with path.open("rb") as f:
        head = f.read(4)
        n = struct.unpack("<I", head)[0]
        meta = json.loads(f.read(n).decode("utf-8"))
    ranges = []
    for item in meta["ranges"]:
        if isinstance(item, list):
            # 注意：heap_snapshot.py 写的是 [基址, 长度]，不是 [起, 止]
            ranges.append((item[0], item[1]))
        else:
            ranges.append((item["base"], item["size"]))
    return meta, ranges


def build_map(ranges):
    """文件偏移 -> 绝对地址。"""
    starts = np.cumsum([0] + [r[1] for r in ranges[:-1]])
    bases = np.array([r[0] for r in ranges], dtype=np.uint64)
    lens = np.array([r[1] for r in ranges], dtype=np.int64)
    return starts, bases, lens


def file_to_addr(starts, bases, lens, foff):
    i = int(np.searchsorted(starts, foff, side="right") - 1)
    i = max(0, min(i, len(starts) - 1))
    return int(bases[i]) + int(foff - starts[i]), i


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) < 2:
        print(__doc__)
        return 1
    pa, pb = Path(args[0]), Path(args[1])
    page_max = int(next((sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--page-max"), "96"))
    cluster_max = int(next((sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--cluster-max"), "6"))
    new_max = int(next((s.split("=")[1] for s in sys.argv if s.startswith("--new-max=")), "8"))
    quiet = "--quiet" in sys.argv
    only = None
    for i, a in enumerate(sys.argv):
        if a == "--range":
            lo_s, hi_s = sys.argv[i + 1].split(",")
            only = (int(lo_s, 0), int(hi_s, 0))
    top = int(next((s.split("=")[1] for s in sys.argv if s.startswith("--top=")), "40"))

    meta_a, ranges_a = load_header(pa)
    meta_b, ranges_b = load_header(pb)
    if ranges_a != ranges_b:
        common = [r for r in ranges_a if r in set(ranges_b)]
        print(f"[!] 段表不一致：A {len(ranges_a)} 段 / B {len(ranges_b)} 段，只比对相同的 {len(common)} 段")
        ranges_a = ranges_b = common
    if not ranges_a:
        print("没有可比对的段")
        return 1

    starts, bases, lens = build_map(ranges_a)
    total = int(lens.sum())
    print(f"[i] 比对 {len(ranges_a)} 段 / {total/2**30:.2f} GB，页阈值 ≤{page_max} 字节，簇 ≤{cluster_max}，新值上限 {new_max}")

    fa = pa.open("rb")
    fb = pb.open("rb")
    ma = mmap.mmap(fa.fileno(), 0, access=mmap.ACCESS_READ)
    mb = mmap.mmap(fb.fileno(), 0, access=mmap.ACCESS_READ)

    data_off = 0x10000  # HEADER_SPACE
    page_hits: dict[int, int] = {}
    page_detail: dict[int, list[int]] = {}
    diff_bytes_total = 0

    pos = 0
    while pos < total:
        n = int(min(CHUNK, total - pos))
        a = np.frombuffer(ma, dtype=np.uint8, count=n, offset=data_off + pos)
        b = np.frombuffer(mb, dtype=np.uint8, count=n, offset=data_off + pos)
        neq = a != b
        if neq.any():
            idx = np.nonzero(neq)[0] + pos          # 全局偏移，别用块内偏移
            diff_bytes_total += int(idx.size)
            pages = idx // PAGE
            offs = idx % PAGE
            uniq, counts = np.unique(pages, return_counts=True)
            for pg, cnt in zip(uniq.tolist(), counts.tolist()):
                page_hits[pg] = page_hits.get(pg, 0) + cnt
                if cnt <= page_max:
                    page_detail.setdefault(pg, []).extend(offs[pages == pg].tolist())
        pos += n

    print(f"[i] 变化字节 {diff_bytes_total:,}，涉及页 {len(page_hits):,}")

    # 只保留页内变化足够稀疏的
    lim = page_max if not only else max(page_max, 0x1000)
    cand = [pg for pg, cnt in page_hits.items() if cnt <= lim]
    print(f"[i] 稀疏页（≤{page_max} 字节）{len(cand):,}")

    results = []
    for pg in cand:
        offs = sorted(set(page_detail.get(pg, [])))
        if not offs:
            continue
        # 聚簇
        clusters = 1
        for x, y in zip(offs, offs[1:]):
            if y - x > 8:
                clusters += 1
        if clusters > cluster_max and not only:
            continue

        foff = pg * PAGE
        abs_addr, ri = file_to_addr(starts, bases, lens, foff)
        if only and not (only[0] <= abs_addr < only[1]):
            continue
        page_a = ma[data_off + foff: data_off + foff + PAGE]
        page_b = mb[data_off + foff: data_off + foff + PAGE]

        # 找计数器特征
        signals = []
        for o in offs:
            ov, nv = page_a[o], page_b[o]
            if ov == 0 and 1 <= nv <= new_max:
                signals.append((o, 1, ov, nv))
            elif ov == 1 and nv == 2:
                signals.append((o, 1, ov, nv))
        for o in range(0, PAGE - 3, 4):
            ov = struct.unpack_from("<I", page_a, o)[0]
            nv = struct.unpack_from("<I", page_b, o)[0]
            if ov != nv and ov <= 2 and 1 <= nv <= new_max and (o not in offs or abs(page_b[o] - page_a[o]) > 8):
                signals.append((o, 4, ov, nv))
        if not signals:
            continue
        results.append((abs_addr, ri, len(offs), clusters, signals, offs, page_a, page_b))

    results.sort(key=lambda r: (r[3], r[2]))
    print(f"[i] 命中「孤立计数器」页 {len(results):,}")
    print()
    for abs_addr, ri, ndiff, clusters, signals, offs, page_a, page_b in results[:top]:
        print("=== 页 0x%012X  (段#%d)  变化 %d 字节 / %d 簇" % (abs_addr, ri, ndiff, clusters))
        b64 = page_a[:64]
        print("    页首 64B: %s" % b64.hex(" "))
        for o, w, ov, nv in signals[:6]:
            lo = max(0, o - 16)
            hi = min(PAGE, o + 32)
            print("    +0x%03X u%d  %d -> %d   ctx=%s" % (o, w * 8, ov, nv,
                  page_b[lo:hi].hex(" ")))
    if not quiet:
        print()
        print("[i] 如需导出命中页的完整 4KB，可加 --dump 目录")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
