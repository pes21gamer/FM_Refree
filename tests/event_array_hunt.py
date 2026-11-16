"""判定 MatchEvent 数组是否以 44 字节步长存在于进程内存。

思路：单点命中 8185 有 3000+ 个（都是巧合），但如果存在 MatchEvent 数组，
则必然有「若干命中地址两两相差为 44 的整数倍」的结构。本脚本只做这一件事。

同时支持以 --events 指定要搜的枚举值（默认 8182-8185 红/二黄/红/黄）。
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from class_probe import heap_regions  # noqa: E402
from fm_collector.win32 import open_process, read_process_memory  # noqa: E402

EVENT_OFF = 0x1A
EVENT_SIZE = 0x2C


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--events", default="8182,8183,8184,8185")
    ap.add_argument("--max-gap", type=int, default=64, help="相邻记录最大间隔(倍)")
    args = ap.parse_args()

    pid = args.pid
    if not pid:
        pid = json.loads((ROOT / "logs/census.json").read_text())["pid"]
    targets = np.array([int(x) for x in args.events.split(",")], dtype="<u2")

    per_region: dict[int, list[int]] = defaultdict(list)
    totals = {int(t): 0 for t in targets}
    total_bytes = 0

    with open_process(pid) as proc:
        for base, size in heap_regions(proc.handle):
            blob = read_process_memory(proc, base, size)
            if not blob:
                continue
            total_bytes += len(blob)
            n = len(blob) // 2
            a = np.frombuffer(blob[: n * 2], dtype="<u2")
            mask = np.isin(a, targets)
            if not mask.any():
                continue
            idx = np.nonzero(mask)[0]
            for t in targets:
                totals[int(t)] += int(np.count_nonzero(a[idx] == t))
            # 记录该区域内所有命中的字节偏移（偶数）
            per_region[base] = (idx * 2).tolist()

    print(f"扫描 {total_bytes/2**30:.2f} GB   原始命中 {totals}")

    # 检查 44 字节等距链
    chains = []
    for base, offs in per_region.items():
        if len(offs) < 2:
            continue
        s = sorted(offs)
        aset = set(s)
        for o in s:
            # 只从链头开始（o-44 不在集合里）
            if (o - EVENT_SIZE) in aset:
                continue
            run = [o]
            cur = o
            for _ in range(args.max_gap):
                cur += EVENT_SIZE
                if cur in aset:
                    run.append(cur)
                else:
                    break
            if len(run) >= 2:
                chains.append({"base": base, "first": o, "count": len(run),
                               "addrs": [base + x - EVENT_OFF for x in run]})

    chains.sort(key=lambda c: -c["count"])
    print(f"\n44 字节等距链: {len(chains)} 条")
    for c in chains[:15]:
        print(f"  {c['count']:3d} 条连续  起址 {c['addrs'][0]:#x}  region {c['base']:#x}+{c['first']:#x}")

    out = ROOT / "logs/event_chain.json"
    out.write_text(json.dumps({"pid": pid, "totals": {str(k): v for k, v in totals.items()},
                               "chains": chains[:200]}, indent=1))
    print(f"\n已写入 {out}（只保留前 200 条链）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
