"""按 8 字节步长搜索 EntityInfo 数组。

EntityInfo（SI.Match, TypeDefIndex 19126）:
    +0x0 int        uniqueId
    +0x4 EntityFlags flags   [Flags] byte 语义
         1 ShowInfo  2 IsSubstitute  4 HasYellowCard  8 HasRedCard
         16 HasSlightInjury  32 HasSeriousInjury  64 IsWearingTracksuit
         128 IsWearingGoalkeeperKit

本场已知恰好 3 张黄牌（Dunn / Rooney / Hammond）→ 若数组存在，
应恰好有 3 个元素满足 flags & 4。这是很强的唯一性约束。

纯只读。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from class_probe import heap_regions  # noqa: E402
from fm_collector.win32 import open_process, read_process_memory  # noqa: E402

YELLOW = 4
MIN_RUN = 16


def analyze_region(blob: bytes, base: int, phase: int, min_run: int = MIN_RUN) -> list[dict]:
    avail = (len(blob) - phase) // 8
    if avail < MIN_RUN:
        return []
    seg = np.frombuffer(blob, dtype=np.uint8, count=avail * 8, offset=phase)
    arr = seg.view(np.uint32).reshape(avail, 2)
    ids = arr[:, 0]
    fl = arr[:, 1]

    good = (fl <= 255) & (ids > 0) & (ids < 50_000_000)
    if good.sum() < min_run:
        return []

    # 找连续 True 段
    d = np.diff(good.astype(np.int8))
    starts = list(np.nonzero(d == 1)[0] + 1)
    ends = list(np.nonzero(d == -1)[0] + 1)
    if good[0]:
        starts.insert(0, 0)
    if good[-1]:
        ends.append(len(good))
    starts.sort()
    ends.sort()

    out = []
    for s, e in zip(starts, ends):
        n = e - s
        if n < min_run:
            continue
        seg_fl = fl[s:e]
        yc = int(np.count_nonzero(seg_fl & YELLOW))
        rc = int(np.count_nonzero(seg_fl & 8))
        out.append({
            "base": base,
            "phase": phase,
            "addr": base + phase + s * 8,
            "count": n,
            "yellow": yc,
            "red": rc,
            "unique_ids": int(np.unique(ids[s:e]).size),
            "flags_hist": {int(k): int(v) for k, v in
                           zip(*np.unique(seg_fl, return_counts=True))},
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--phases", default="0,4")
    ap.add_argument("--min-run", type=int, default=MIN_RUN)
    args = ap.parse_args()

    pid = args.pid or json.loads((ROOT / "logs/census.json").read_text())["pid"]
    phases = [int(x) for x in args.phases.split(",")]

    found: list[dict] = []
    total_bytes = 0
    with open_process(pid) as proc:
        for base, size in heap_regions(proc.handle):
            blob = read_process_memory(proc, base, size)
            if not blob:
                continue
            total_bytes += len(blob)
            for p in phases:
                found.extend(analyze_region(blob, base, p, args.min_run))

    print(f"扫描 {total_bytes/2**30:.2f} GB   候选段 {len(found)}")
    exact = [f for f in found if f["yellow"] == 3]
    print(f"其中 yellow==3 的段: {len(exact)}")

    found.sort(key=lambda f: (-f["yellow"], -f["count"]))
    print("\n--- 按黄牌数排序（前 20）---")
    for f in found[:20]:
        print(f"  addr={f['addr']:#x} n={f['count']:5d} YC={f['yellow']} RC={f['red']}"
              f" uniq={f['unique_ids']:5d} ph={f['phase']}")

    if exact:
        print("\n--- yellow==3 明细 ---")
        for f in exact[:10]:
            print(f"  addr={f['addr']:#x} n={f['count']} uniq={f['unique_ids']} hist={f['flags_hist']}")

    out = ROOT / "logs/entityinfo_hunt.json"
    out.write_text(json.dumps({"pid": pid, "total_bytes": total_bytes,
                               "count": len(found),
                               "yellow3": exact, "top": found[:100]}, indent=1))
    print(f"\n已写入 {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
