"""在「两队指针相邻」的候选里，挑出真正在踢的那场比赛。

上一版 `pair_teams.py` 用间距投票把范围从几千处缩到几十处。这些位置里
绝大多数是静态记录（赛程、名单、历史），只有**正在进行中的那场比赛**
的内容会随时间改变。所以最有力的判据不是"长得像"，而是"它会不会动"：

1. 先把每个候选周围 2KB 拍下来；
2. 等一段时间（比赛在跑）；
3. 再拍一次，看哪几个候选的字节真的变了。

同时按已知的技术统计数字（控球 48/52、射门 0/2、犯规 0/1）给候选打分，
两边一起看。

全程只读，不挂 hook、不挂起线程、不写一个字节。

用法::

    python tests\\inspect_pairs.py --teams 723 615 --wait 45
"""

from __future__ import annotations

import argparse
import bisect
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

from pair_teams import delta_histogram, scan_pointer  # noqa: E402
from find_live_match import find_teams  # noqa: E402

LOG_DIR = ROOT / "logs"
#: 每个候选看多远（以两队指针那段为中心，前后各 1KB）
SPAN = 0x400


def collect_pairs(process, home: int, away: int) -> list[int]:
    a_hits = scan_pointer(process, home)
    b_hits = scan_pointer(process, away)
    histogram = delta_histogram(a_hits, b_hits)
    if not histogram:
        return []
    delta = max(histogram.items(), key=lambda item: item[1])[0]
    print(f"[i] 主队指针 {len(a_hits)} 处 / 客队指针 {len(b_hits)} 处，"
          f"最佳间距 +0x{delta:X}（{histogram[delta]} 对）")
    b_set = set(b_hits)
    pairs = [a for a in a_hits if (a + delta) in b_set]
    # 以两个指针的中间为准，向前取 SPAN 窗口
    return pairs


def snapshot(process, pairs: list[int]) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    for pair in pairs:
        blob = read_process_memory(process, pair - SPAN, SPAN * 2)
        if blob and len(blob) == SPAN * 2:
            out[pair - SPAN] = blob
    return out


def score(blob: bytes, wanted: dict[str, int]) -> tuple[int, list[str]]:
    """按已知统计数字打分。数字小，所以按"出现且不泛滥"来加权。"""
    hits = []
    for label, value in wanted.items():
        needle = struct.pack("<I", value)
        count = blob.count(needle)
        if count:
            hits.append(f"{label}={value}×{count}")
    return len(hits), hits


def dump(blob: bytes, base: int, changed: set[int], limit: int = 0x80) -> None:
    for offset in range(0, min(len(blob), limit), 16):
        chunk = blob[offset:offset + 16]
        if len(chunk) < 16:
            break
        u32 = [struct.unpack_from("<I", chunk, k)[0] for k in range(0, 16, 4)]
        mark = " *" if any(offset <= c < offset + 16 for c in changed) else "  "
        cells = []
        for value in u32:
            cells.append(f"{value:>10}" if value < 10000 else f"0x{value:08X}")
        print(f"    {mark}+0x{offset:03X}  " + " ".join(cells))


def main() -> int:
    parser = argparse.ArgumentParser(description="挑出正在踢的那场比赛对象")
    parser.add_argument("--teams", type=int, nargs=2, required=True)
    parser.add_argument("--wait", type=float, default=45, help="第一次和第二次快照的间隔秒数")
    parser.add_argument("--top", type=int, default=4)
    parser.add_argument("--stats", action="append", default=None,
                        help="已知统计数字，形如 标签=数字，可重复")
    args = parser.parse_args()

    wanted: dict[str, int] = {}
    for item in args.stats or ["poss_home=48", "poss_away=52", "shots_away=2",
                               "fouls_away=1"]:
        label, _, raw = item.partition("=")
        wanted[label] = int(raw, 0)

    pid, _path, _layout = select_process_layout()
    print(f"pid={pid}  已知数字：{wanted}")
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        teams = find_teams(process, module, set(args.teams))
        if len(teams) < 2:
            print(f"!! 只找到 {list(teams)} 的实例，进比赛后再跑")
            return 1
        home = teams[args.teams[0]][0]
        away = teams[args.teams[1]][0]
        print(f"  主 {args.teams[0]} = 0x{home:X}   客 {args.teams[1]} = 0x{away:X}")

        pairs = collect_pairs(process, home, away)
        if not pairs:
            print("!! 没找到成对的位置")
            return 1
        print(f"[i] 候选 {len(pairs)} 个")

        first = snapshot(process, pairs)
        print(f"[i] 第一张快照 {len(first)} 块，等 {args.wait:.0f} 秒再看它动不动……")
        time.sleep(args.wait)
        second = snapshot(process, pairs)

    rows = []
    for base, before in first.items():
        after = second.get(base)
        if after is None:
            continue
        diffs = [offset for offset in range(0, len(before), 4)
                 if before[offset:offset + 4] != after[offset:offset + 4]]
        hit_count, hits = score(after, wanted)
        rows.append({
            "base": base, "changed": len(diffs), "offsets": diffs,
            "score": hit_count, "hits": hits, "after": after,
        })

    # 先看"会动的"，动得多说明就是活的那场
    rows.sort(key=lambda row: (row["changed"] > 0, row["changed"], row["score"]),
              reverse=True)
    moving = [row for row in rows if row["changed"]]
    print(f"\n[i] {len(rows)} 块里，{len(moving)} 块在这 {args.wait:.0f} 秒内发生了变化")

    for index, row in enumerate(rows[:args.top], 1):
        tag = f"动了 {row['changed']} 处" if row["changed"] else "没动"
        print(f"\n=== 候选 {index}: 基址 0x{row['base']:012X}  {tag}  "
              f"数字命中 {row['score']}/4 {row['hits']} ===")
        if row["offsets"]:
            spots = ", ".join(f"+0x{offset:X}" for offset in row["offsets"][:12])
            print(f"    变化位置：{spots}")
        dump(row["after"], row["base"], set(row["offsets"]))

    if not moving:
        print("\n!! 一块都没动 —— 说明这 56 个位置都不是正在踢的那场，")
        print("   或者比赛现在是暂停/中场。请确认比赛中没有暂停后重跑。")

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    out = LOG_DIR / f"pairs_{time.strftime('%H%M%S')}.json"
    out.write_text(json.dumps([
        {"base": f"0x{row['base']:X}", "changed": row["changed"],
         "offsets": row["offsets"][:40], "score": row["score"], "hits": row["hits"]}
        for row in rows
    ], ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n[i] 汇总写到 {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
