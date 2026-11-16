"""分析 live_track.log，把「只会往上加的计数器」挑出来。

日志里每个偏移的值序列都记着。犯规数、黄牌数这类计数器有两个特征：
**只增不减**，而且**每次只加一**。球场坐标、时间戳、浮点插值都不符合。

用法::

    python tests\\analyze_track.py                        # 默认看只增的
    python tests\\analyze_track.py --step 1                # 只看每步 +1 的
    python tests\\analyze_track.py --object MATCH_REFEREE  # 只看某个对象
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LINE = re.compile(
    r"^(?P<time>\d\d:\d\d:\d\d) (?P<name>\S+)\[\d+\] \+0x(?P<offset>[0-9A-F]{4,}) "
    r"u(?P<width>\d+)\s+(?P<old>-?\d+) ->\s*(?P<new>-?\d+)"
)


def collect(path: Path) -> dict[tuple[str, int, int], list[tuple[str, int, int]]]:
    series: dict[tuple[str, int, int], list[tuple[str, int, int]]] = defaultdict(list)
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            found = LINE.match(line)
            if not found:
                continue
            key = (found["name"], int(found["offset"], 16), int(found["width"]))
            series[key].append((found["time"], int(found["old"]), int(found["new"])))
    return series


def classify(changes: list[tuple[str, int, int]]) -> dict:
    values = [changes[0][1]] + [item[2] for item in changes]
    steps = [b - a for a, b in zip(values, values[1:])]
    return {
        "changes": len(changes),
        "first": values[0],
        "last": values[-1],
        "values": values,
        "steps": steps,
        "monotonic": all(step >= 0 for step in steps),
        "positive": all(step > 0 for step in steps),
        "max_step": max((abs(step) for step in steps), default=0),
        "times": [item[0] for item in changes],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="筛选递增计数器")
    parser.add_argument("--log", default=str(ROOT / "logs" / "live_track.log"))
    parser.add_argument("--object", default="", help="只保留对象名含此片段的")
    parser.add_argument("--step", type=int, default=0, help="只保留每步都等于这个值的")
    parser.add_argument("--max-changes", type=int, default=200)
    parser.add_argument("--min-changes", type=int, default=1)
    args = parser.parse_args()

    series = collect(Path(args.log))
    print(f"[i] 日志里有 {len(series)} 个（对象,偏移,宽度）组合在变化")

    rows = []
    for (name, offset, width), changes in series.items():
        if width not in (1, 2, 4):
            continue
        if args.object and args.object.lower() not in name.lower():
            continue
        info = classify(changes)
        if not info["positive"]:
            continue
        if info["max_step"] > 3:
            continue
        if args.step and any(step != args.step for step in info["steps"]):
            continue
        if not (args.min_changes <= info["changes"] <= args.max_changes):
            continue
        rows.append((name, offset, width, info))

    rows.sort(key=lambda row: (row[3]["changes"], row[1]))
    print(f"[i] 只增不减、步长 <=3 的候选 {len(rows)} 个\n")
    print(f"{'对象':<20}{'偏移':>8} {'宽度':>4} {'变化':>5} {'首':>6} {'末':>6}   值序列")
    print("-" * 110)
    for name, offset, width, info in rows[:60]:
        values = ",".join(str(value) for value in info["values"][:14])
        more = " ..." if len(info["values"]) > 14 else ""
        print(f"{name:<20}  +0x{offset:04X} {width*8:>4} {info['changes']:>5} "
              f"{info['first']:>6} {info['last']:>6}   {values}{more}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
