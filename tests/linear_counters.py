"""在活跃内存页里找「线性累加的计数器」，用控球率把比赛统计块揪出来。

思路
----
比赛在跑的时候，有两类值必定**线性增长**：
* 比赛时钟（每秒固定增量）
* 双方控球时间（各自匀速累加，比例就是控球率）

判据非常硬：连续三次采样，两次增量**完全相等且不为 0**。静态数据、随机噪声
都不可能满足这个条件。

找到一对相邻的线性计数器，且它们的比例接近 48:52，那一带就是比赛统计块。

全程只读。

用法::

    python tests\\linear_counters.py --teams 723 615
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

from hot_pages import PAGE, fingerprint, heap_regions  # noqa: E402

#: 只处理"变了"的页，别把 150 万页全解包
MAX_PAGES = 40000


def hot_pages(process, wait: float) -> list[int]:
    print("[1/3] 第一遍指纹……")
    before, _ = fingerprint(process)
    print(f"      {len(before):,} 页")
    print(f"[2/3] 等 {wait:.0f} 秒，找出在动的页……")
    time.sleep(wait)
    after, _ = fingerprint(process)
    changed = sorted(page for page, value in after.items() if before.get(page) != value)
    print(f"      {len(changed):,} 页在动")
    return changed[:MAX_PAGES]


def sample(process, pages: list[int]) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    for page in pages:
        blob = read_process_memory(process, page, PAGE)
        if blob and len(blob) == PAGE:
            out[page] = blob
    return out


def unpack(blob: bytes) -> tuple[int, ...]:
    return struct.unpack("<1024I", blob)


def linear_positions(first: bytes, second: bytes,
                     third: bytes) -> dict[int, tuple[int, int]]:
    """返回 {页内偏移: (初值, 每次增量)}，只保留"两次增量完全相同"的位置。"""
    a, b, c = unpack(first), unpack(second), unpack(third)
    found: dict[int, tuple[int, int]] = {}
    for index in range(1024):
        va, vb, vc = a[index], b[index], c[index]
        if not va < vb < vc:
            continue
        delta1, delta2 = vb - va, vc - vb
        if delta1 != delta2 or delta1 == 0 or delta1 > 0x100000:
            continue
        found[index * 4] = (va, delta1)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="用线性计数器定位比赛统计块")
    parser.add_argument("--teams", type=int, nargs=2, default=None,
                        help="占位，保持和其它脚本一致（此脚本不需要球队）")
    parser.add_argument("--wait", type=float, default=12, help="找活跃页的间隔秒数")
    parser.add_argument("--gap", type=float, default=8, help="三次采样的间隔秒数")
    parser.add_argument("--top", type=int, default=8)
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    print(f"pid={pid}")
    with open_process(pid) as process:
        pages = hot_pages(process, args.wait)
        if not pages:
            print("!! 没有活跃页，游戏静止")
            return 1

        print(f"[3/3] 对 {len(pages):,} 个活跃页做三次采样（间隔 {args.gap:.0f}s）……")
        first = sample(process, pages)
        time.sleep(args.gap)
        second = sample(process, pages)
        time.sleep(args.gap)
        third = sample(process, pages)

    hits: list[tuple[int, dict[int, tuple[int, int]]]] = []
    for page, blob in first.items():
        if page not in second or page not in third:
            continue
        if blob == third[page]:
            continue
        found = linear_positions(blob, second[page], third[page])
        if found:
            hits.append((page, found))
    hits.sort(key=lambda item: len(item[1]), reverse=True)

    total = sum(len(found) for _page, found in hits)
    print(f"\n[i] {len(hits)} 页里共找到 {total} 个线性计数器")
    if not hits:
        print("!! 一个都没找到 —— 说明比赛没在匀速推进（暂停/回放）")
        return 0

    # 一页里几十上百个"同增量"的计数器 = 定时器轮/数组，不是比赛状态。
    # 比赛时钟应该是一页里只有少数几个线性量，且增量符合秒/毫秒刻度。
    gap = args.gap
    scales = {gap: "秒", gap * 10: "0.1 秒", gap * 100: "10 毫秒",
              gap * 1000: "1 毫秒", gap * 60: "帧(60fps)", gap * 30: "帧(30fps)"}

    def clock_like(page_found: dict[int, tuple[int, int]]) -> list[str]:
        notes = []
        for offset, (value, delta) in page_found.items():
            for scale, name in scales.items():
                if scale >= 2 and abs(delta - scale) <= max(1, scale * 0.05):
                    notes.append(f"+0x{offset:X}={value}(每 {gap:.0f}s +{delta}, 约{name})")
                    break
        return notes

    candidates = []
    for page, found in hits:
        if len(found) > 24:            # 定时器轮之类，直接排除
            continue
        notes = clock_like(found)
        if notes:
            candidates.append((len(notes), page, found, notes))

    candidates.sort(reverse=True)
    print(f"\n[i] 像「比赛时钟」的页：{len(candidates)} 个")
    for _count, page, found, notes in candidates[:args.top]:
        print(f"\n  0x{page:012X}  线性量 {len(found)} 个")
        for note in notes[:6]:
            print(f"      ★ {note}")
        spots = ", ".join(f"+0x{offset:X}={value}(+{delta})"
                          for offset, (value, delta) in list(found.items())[:12])
        print(f"      全部：{spots}")

    if not candidates:
        print("\n[i] 没有符合秒/毫秒刻度的页，退回看「线性量最少的页」：")
        for page, found in sorted(hits, key=lambda item: len(item[1]))[:args.top]:
            spots = ", ".join(f"+0x{offset:X}={value}(+{delta})"
                              for offset, (value, delta) in list(found.items())[:12])
            print(f"  0x{page:012X}  {len(found)} 个：{spots}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
