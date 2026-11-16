"""比赛运行时的实时哨兵：只盯「比赛期间会变的那 225MB」，记下每一次 +1。

为什么是这 225MB
----------------
拿两次暂停态全堆快照（出牌前 / 出牌后）比出来的「比赛期间发生变化」的
4KB 页，共 57702 页 = 225MB。比赛状态一定在这 225MB 里，其余的
6.6GB 是资源缓存、纹理、音频，全程不用碰。

为什么不用暂停
--------------
暂停会改动状态（球员被拉回开球点），而且用户没法在事件瞬间手动暂停。
改成运行时连续采样：每 pass 读一遍这 225MB，和上一 pass 逐字节比，
**只记录「新值 = 旧值 + 1 且旧值很小」的字节**，并打上时间戳。

球的坐标、时钟会一直变，但它们不是 +1 小整数，会被自动过滤掉。
一次犯规/出牌只会在某个字节上留下一个孤零零的 +1，日志里一目了然。

用法::

    python tests\\live_page_watch.py --seconds 1800 --interval 1.0 \\
        --log logs/live_pages.log
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "engine")):
    if p not in sys.path:
        sys.path.insert(0, p)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

CHUNK = 0x10000


def merge(ranges: list[list[int]], gap: int) -> list[list[int]]:
    out: list[list[int]] = []
    for a, n in sorted(ranges):
        if out and a <= out[-1][0] + out[-1][1] + gap:
            end = max(out[-1][0] + out[-1][1], a + n)
            out[-1][1] = end - out[-1][0]
        else:
            out.append([a, n])
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="比赛活跃页哨兵")
    ap.add_argument("--pages", default="logs/hot_pages_live.json")
    ap.add_argument("--seconds", type=float, default=1800)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--old-max", type=int, default=8)
    ap.add_argument("--page-max", type=int, default=12,
                    help="一个 4KB 页内变化字节超过此数视为缓冲区改写，跳过")
    ap.add_argument("--line-max", type=int, default=2,
                    help="同一 64 字节行内最多允许几个字节变化")
    ap.add_argument("--log", default="logs/live_pages.log")
    ap.add_argument("--max-events", type=int, default=200000)
    ap.add_argument("--gap", type=lambda x: int(x, 0), default=0x10000,
                    help="相邻区间间隔小于此值就合并成一次读")
    ap.add_argument("--any", action="store_true",
                    help="记录所有变化字节（不限于 +1 小整数）")
    args = ap.parse_args()

    spec = json.loads(Path(args.pages).read_text(encoding="utf-8"))
    ranges = merge(spec["ranges"], args.gap)
    total = sum(r[1] for r in ranges)
    print(f"[i] 活跃页 {spec['pages']} 个 -> 合并 {len(ranges)} 段 / "
          f"{total / 2**20:.0f}MB", flush=True)

    pid, _, layout = select_process_layout()
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    events = 0
    passes = 0

    with open_process(pid) as proc, open(log_path, "w", encoding="utf-8") as fh:
        fh.write(f"# pid={pid} 起 {datetime.now():%Y-%m-%d %H:%M:%S}  "
                 f"{len(ranges)} 段 / {total / 2**20:.0f}MB  "
                 f"interval={args.interval}s\n")
        fh.flush()

        prev = [read_process_memory(proc, a, n) for a, n in ranges]
        while time.time() - started < args.seconds:
            t0 = time.time()
            stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            for idx, (a, n) in enumerate(ranges):
                cur = read_process_memory(proc, a, n)
                old = prev[idx]
                if cur is None or old is None or len(cur) != len(old) or cur == old:
                    if cur is not None:
                        prev[idx] = cur
                    continue
                for base in range(0, n, CHUNK):
                    cb = cur[base:base + CHUNK]
                    ob = old[base:base + CHUNK]
                    if cb == ob:
                        continue
                    # 按 4KB 页切，先看这一页改了多少字节
                    for pstart in range(0, len(cb), 4096):
                        page_c = cb[pstart:pstart + 4096]
                        page_o = ob[pstart:pstart + 4096]
                        if page_c == page_o:
                            continue
                        diff = [i for i in range(len(page_c))
                                if page_c[i] != page_o[i]]
                        # 整页大面积改写 = 缓冲区初始化/重绘，不是计数器
                        if len(diff) > args.page_max:
                            continue
                        if args.any:
                            for i in diff:
                                addr = a + base + pstart + i
                                fh.write(f"{stamp}  0x{addr:012X}  "
                                         f"{page_o[i]} -> {page_c[i]}\n")
                                events += 1
                            continue
                        # 只留「孤零零 +1」：同一 64 字节行内变化不超过 line_max 个
                        line_hits: dict[int, list[int]] = {}
                        for i in diff:
                            line_hits.setdefault(i >> 6, []).append(i)
                        for line, idxs in line_hits.items():
                            if len(idxs) > args.line_max:
                                continue
                            for i in idxs:
                                x = page_o[i]
                                y = page_c[i]
                                if y == x + 1 and x <= args.old_max:
                                    addr = a + base + pstart + i
                                    fh.write(f"{stamp}  0x{addr:012X}  {x} -> {y}\n")
                                    events += 1
                                    if events >= args.max_events:
                                        fh.flush()
                                        print("[i] 事件数达到上限，收工", flush=True)
                                        return 0
                prev[idx] = cur
            fh.flush()
            passes += 1
            if passes % 10 == 0:
                print(f"[i] {passes} pass  {time.time() - started:.0f}s  "
                      f"事件 {events}  单次 {t0 and (time.time() - t0):.2f}s",
                      flush=True)
            wait = args.interval - (time.time() - t0)
            if wait > 0:
                time.sleep(wait)

    print(f"[i] 结束：{passes} pass，事件 {events} 条 -> {log_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
