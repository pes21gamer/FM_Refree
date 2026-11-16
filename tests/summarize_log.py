"""把 watch_match.py 记的日志压成一张能对账的表。

用法：
    python tests/summarize_log.py                 # 最新一份日志
    python tests/summarize_log.py logs/match_x.log

输出四块：
1. 总量（调用 / 带牌 / 本工具改过几次）
2. 按球队统计（A 槽和 B 槽分开），拿它和比赛技术统计的犯规数比，就能定出
   哪一侧是犯规方
3. 按事件类型统计（同一事件被重复记录几次，一眼看出来）
4. 按调用点统计（哪个代码路径在记事件，为下一步换补丁点指路）
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
LINE = re.compile(
    r"^#(?P<serial>\d+)\s+(?P<clock>[\d:]+)\s+type=(?P<type>\S+)\s+"
    r"orig=(?P<orig>[\d?]+)/(?P<orig2>[\d?]+)\s+applied=(?P<applied>\d+)"
    r"\s+\|\s+A=(?P<a>.*?)\s+B=(?P<b>.*?)\s+\|\s+now=(?P<now>\S+)"
    r".*?ret=\+0x(?P<ret>[0-9A-Fa-f]+)"
)


def main() -> int:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        found = sorted(LOG_DIR.glob("match_*.log"))
        if not found:
            print("没有日志")
            return 1
        path = found[-1]
    text = path.read_text(encoding="utf-8", errors="replace")
    print(f"日志：{path.name}\n")

    rows = []
    for line in text.splitlines():
        hit = LINE.match(line)
        if hit:
            rows.append(hit.groupdict())
    if not rows:
        print("日志里没有事件行（这段时间没判罚？）")
        return 0

    total = len(rows)
    with_card = [row for row in rows
                 if int(row["orig"]) or int(row["orig2"])]
    changed = [row for row in rows if int(row["applied"])]
    print(f"事件总数 {total}　带牌 {len(with_card)}　本工具改过 {len(changed)}")

    print("\n按球队（A 槽 / B 槽 各算各的，带牌事件）")
    slot_a = Counter(row["a"] for row in with_card)
    slot_b = Counter(row["b"] for row in with_card)
    for label, counter in (("A", slot_a), ("B", slot_b)):
        for name, count in counter.most_common():
            print(f"  {label}  {count:>3} 次  {name}")
        if not counter:
            print(f"  {label}  —")

    print("\n按事件类型（同一事件可能被记多次，所以这列会偏大）")
    for kind, count in Counter(row["type"] for row in rows).most_common():
        cards = sum(1 for row in rows if row["type"] == kind and int(row["applied"]) )
        print(f"  type={kind:<5} {count:>3} 次（其中改过 {cards}）")

    print("\n按调用点")
    for ret, count in Counter(row["ret"] for row in rows).most_common(12):
        print(f"  +0x{ret.upper():<10} {count:>3} 次")

    print("\n牌值分布（引擎自己算出来的，不是我们写的）")
    pair = Counter(f"{row['orig']}/{row['orig2']}" for row in rows)
    for value, count in pair.most_common():
        print(f"  {value:<6} {count:>3} 次")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
