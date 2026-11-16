"""从 watch_stats.py 的日志里挑出「像计数器的字段」。

判据：整个观察窗口里只变过 1~3 次、且每次都是 ±1 的小整数——
犯规数、黄牌数、射门数都是这个形状；UI 计时器每 2 秒变一次，会被过滤掉。

用法：
    python tests/rank_stat_fields.py [日志文件]
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT / "logs"
ROW = re.compile(r"page (0x[0-9A-F]+)")
CELL = re.compile(r"\+0x([0-9A-F]{3})\s+u32\s+(\d+)\s+→\s+(\d+)")


def load(path: Path) -> list[tuple[str, str, int, int, int]]:
    events = []
    page = ""
    stamp = ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("==="):
            stamp = line.strip("= ").split()[0]
            continue
        found = ROW.search(line)
        if found:
            page = found.group(1)
            continue
        found = CELL.search(line)
        if found and page:
            offset, before, after = (int(found.group(1), 16),
                                     int(found.group(2)), int(found.group(3)))
            events.append((stamp, page, offset, before, after))
    return events


def main() -> int:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        files = sorted(LOG_DIR.glob("stats_watch_*.log"))
        if not files:
            print("没有监视日志")
            return 1
        path = files[-1]
    events = load(path)
    print(f"[i] {path.name}：{len(events)} 条变化")

    by_field: dict[tuple[str, int], list[tuple[int, int]]] = defaultdict(list)
    stamps: dict[tuple[str, int], list[str]] = defaultdict(list)
    for stamp, page, offset, before, after in events:
        by_field[(page, offset)].append((before, after))
        stamps[(page, offset)].append(stamp)

    ranked = []
    for key, pairs in by_field.items():
        if len(pairs) > 6:
            continue
        if any(abs(after - before) > 2 for before, after in pairs):
            continue
        ranked.append((len(pairs), key, pairs, stamps[key]))

    ranked.sort()
    print(f"\n=== 变化 1~6 次、每次 ±1/±2 的字段（{len(ranked)} 个，像计数器）===")
    for count, (page, offset), pairs, marks in ranked:
        trail = "  ".join(f"{before}→{after}@{stamp}" for (before, after), stamp
                          in zip(pairs, marks))
        print(f"  {page} +0x{offset:03X}  [{count} 次]  {trail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
