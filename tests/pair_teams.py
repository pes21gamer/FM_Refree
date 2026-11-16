"""找「正在踢的这场比赛」的对象：靠两支球队指针的**固定间距**投票。

为什么这么找
------------
两队在一场比赛里一定成对出现（主场槽 / 客场槽），两个 `db::TEAM*` 之间
的字节距离是固定的。而内存里其他引用球队的地方（赛程表、名单、新闻）
不会让这两个指针以同一个间距成对出现。

所以统计「B 指针相对 A 指针的偏移」的直方图：真结构会形成一个尖峰，
噪声是平的。这比「同一个 1KB 窗口里出现两个指针」严格得多。

全程只读：只用 ReadProcessMemory，不挂 hook、不挂起线程、不写一个字节。

用法::

    python tests\\pair_teams.py --teams 723 615
"""

from __future__ import annotations

import argparse
import bisect
import ctypes
import struct
import sys
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

from find_live_match import find_teams, regions  # noqa: E402

CHUNK = 16 * 1024 * 1024
#: 允许的最大间距。两队槽位一般在同一块里，超过 4KB 基本是巧合。
MAX_DELTA = 0x1000


def scan_pointer(process, target: int) -> list[int]:
    """找出所有「值等于 target」的 8 字节对齐槽位。"""
    needle = struct.pack("<Q", target)
    found: list[int] = []
    for base, length in regions(process.handle):
        offset = 0
        while offset < length:
            size = min(CHUNK, length - offset)
            chunk_base = base + offset
            blob = read_process_memory(process, chunk_base, size)
            offset += size
            if not blob:
                continue
            start = 0
            while True:
                hit = blob.find(needle, start)
                if hit < 0:
                    break
                start = hit + 8
                if hit % 8 == 0:
                    found.append(chunk_base + hit)
    found.sort()
    return found


def delta_histogram(a_hits: list[int], b_hits: list[int]) -> dict[int, int]:
    """统计 (B 地址 - A 地址) 的分布，只统计 0 < delta <= MAX_DELTA。"""
    histogram: dict[int, int] = {}
    for a in a_hits:
        low = bisect.bisect_right(b_hits, a)
        high = bisect.bisect_right(b_hits, a + MAX_DELTA)
        for b in b_hits[low:high]:
            delta = b - a
            if delta % 8:
                continue
            histogram[delta] = histogram.get(delta, 0) + 1
    return histogram


def dump(process, base: int, length: int, tag: str) -> None:
    blob = read_process_memory(process, base, length) or b""
    print(f"    ---- {tag} 0x{base:012X} ----")
    for offset in range(0, len(blob) - 15, 16):
        chunk = blob[offset:offset + 16]
        u32 = [struct.unpack_from("<I", chunk, k)[0] for k in range(0, 16, 4)]
        cells = []
        for value in u32:
            if value < 1000:
                cells.append(f"{value:>10}")
            elif value >= 0x1000000000:
                cells.append(f"0x{value:08X}")
            else:
                cells.append(f"{value:>10}")
        print(f"      +0x{offset:03X}  " + " ".join(cells))


def main() -> int:
    parser = argparse.ArgumentParser(description="按两队指针的固定间距找比赛对象")
    parser.add_argument("--teams", type=int, nargs=2, required=True,
                        help="两个球队 uid，按 主场 客场 顺序")
    parser.add_argument("--top", type=int, default=5)
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    print(f"pid={pid}")
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        teams = find_teams(process, module, set(args.teams))
        missing = [uid for uid in args.teams if uid not in teams]
        if missing:
            print(f"没找到这些球队的实例：{missing}")
            return 1
        home = teams[args.teams[0]][0]
        away = teams[args.teams[1]][0]
        print(f"  主 {args.teams[0]} = 0x{home:X}")
        print(f"  客 {args.teams[1]} = 0x{away:X}")

        a_hits = scan_pointer(process, home)
        b_hits = scan_pointer(process, away)
        print(f"  主队指针出现 {len(a_hits):,} 处，客队指针出现 {len(b_hits):,} 处")

        histogram = delta_histogram(a_hits, b_hits)
        if not histogram:
            print("两个指针在 4KB 范围内没有成对出现，说明比赛对象不直接持有 db::TEAM*")
            return 1

        ranked = sorted(histogram.items(), key=lambda item: item[1], reverse=True)
        print("\n[间距直方图] 前 10 名（间距 → 成对次数）：")
        for delta, count in ranked[:10]:
            print(f"    +0x{delta:04X}  {count:>5} 对")

        best_delta, best_count = ranked[0]
        # 噪声基线：取所有间距里除最高峰外的中位数，用来判断尖峰是否显著
        others = sorted(count for _delta, count in ranked[1:])
        baseline = others[len(others) // 2] if others else 0
        print(f"\n尖峰 +0x{best_delta:X} 出现 {best_count} 次，其余间距中位数 {baseline} 次")
        if best_count < max(3, baseline * 3):
            print("!! 尖峰不显著，这多半只是巧合配对，不能当成比赛对象")

        print(f"\n[候选] 按间距 +0x{best_delta:X} 取前 {args.top} 对：")
        b_set = set(b_hits)
        shown = 0
        for a in a_hits:
            if shown >= args.top:
                break
            partner = a + best_delta
            if partner not in b_set:
                continue
            shown += 1
            print(f"\n  === 候选 {shown}: 主槽 0x{a:012X} 客槽 0x{partner:012X} ===")
            dump(process, a - 0x40, 0x100, "主槽附近")
            dump(process, partner - 0x20, 0x80, "客槽附近")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
