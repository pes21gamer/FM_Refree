"""只读实时跟踪「当前这场比赛」的统计对象，找犯规计数在哪个字节。

为什么这么做
------------
前面所有「静态扫数字」都失败，原因是小整数满地都是，没有区分度。
但只要有**一个确定属于本场比赛的对象**，问题就变成小学题：比赛继续跑，
某个字节加一 —— 那个字节就是犯规计数（或黄牌、射门……）。

`GAME_MATCH_STATS` 满堆都是（历史记录），而
`MATCH_STATS::simatchshared` / `MATCH_SYSTEM::simatch` / `MATCH_REFEREE::simatch`
这三类在这个进程里**各只有 1~8 个实例**，就是眼前这场比赛的活对象。

这个脚本只做一件事：每 0.2 秒读一次这些对象，任何字节变了就记下来
（偏移、旧值、新值、时间戳）。全程 `ReadProcessMemory`，不挂 hook、
不挂起线程、不写内存，比赛可以放心跑。

用法::

    python tests\\live_track_stats.py --seconds 1800        # 跑半小时
    python tests\\live_track_stats.py --discover             # 重新扫实例地址

跑完看输出最后的「变化最少、且只加不减」的偏移 —— 那就是计数器。
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import (  # noqa: E402
    find_module, open_process, read_process_memory,
)
from tools.initial_data_audit import select_process_layout  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TARGETS_JSON = ROOT / "logs" / "live_targets.json"

#: 每类对象读多少字节（留足余量，对象真实大小未知）
SIZES = {
    "MATCH_STATS": 0x800,
    "MATCH_REFEREE": 0x3A0,
    "MATCH_SYSTEM": 0x800,
}


def discover() -> dict[str, list[int]]:
    """扫堆找当前比赛的三类对象（约 70 秒）。"""
    table_path = ROOT / "logs" / "rtti_vtables.json"
    table = json.loads(table_path.read_text(encoding="utf-8"))
    wanted: dict[str, int] = {}
    for row in table:
        name = row["name"]
        for key in ("MATCH_STATS::simatchshared", "MATCH_REFEREE::simatch",
                    "MATCH_SYSTEM::simatch"):
            if name == key:
                wanted[key] = row["vtable_rva"]

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from find_by_vtable import scan  # noqa: E402

    hits = scan(wanted, 20)
    result: dict[str, list[int]] = {}
    for key, addresses in hits.items():
        short = key.split("::")[0]
        result[short] = addresses
    TARGETS_JSON.write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(f"[i] 已写入 {TARGETS_JSON}")
    return result


def load_targets(discover_flag: bool) -> dict[str, list[int]]:
    if not discover_flag and TARGETS_JSON.exists():
        targets = json.loads(TARGETS_JSON.read_text(encoding="utf-8"))
        if targets:
            print(f"[i] 复用 {TARGETS_JSON} 里的实例地址（加 --discover 重新扫）")
            return targets
    return discover()


def describe(offset: int, before: bytes, after: bytes) -> str:
    width = len(before)
    if width == 1:
        return f"u8   {before[0]:>6} -> {after[0]:>6}  (Δ{after[0] - before[0]:+d})"
    if width == 2:
        old = struct.unpack("<H", before)[0]
        new = struct.unpack("<H", after)[0]
        return f"u16  {old:>6} -> {new:>6}  (Δ{new - old:+d})"
    old = struct.unpack("<I", before)[0]
    new = struct.unpack("<I", after)[0]
    delta = new - old
    return f"u32  {old:>10} -> {new:>10}  (Δ{delta:+d})"


def watch(targets: dict[str, list[int]], seconds: float, interval: float,
          log_path: Path, quiet: bool = False) -> None:
    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        print(f"[i] 目标 {pid}，模块 0x{module.base_address:X}")

        slots: list[tuple[str, int, int, bytes]] = []
        for kind, addresses in targets.items():
            size = SIZES.get(kind, 0x400)
            for index, address in enumerate(addresses):
                blob = read_process_memory(process, address, size)
                if not blob or len(blob) < 16:
                    print(f"!! {kind}[{index}] 0x{address:X} 读不到，跳过")
                    continue
                slots.append((f"{kind}[{index}]", address, size, blob))
        print(f"[i] 盯 {len(slots)} 个对象，{interval}s 一次，最多 {seconds:.0f}s。Ctrl+C 结束。")
        for name, address, size, _blob in slots:
            print(f"    {name:18} 0x{address:012X}  {size:#x} 字节")

        #: 偏移 -> [(时间, 旧, 新)]，只为「变化过」的偏移建记录
        history: dict[tuple[str, int, int], list[tuple[str, bytes, bytes]]] = {}
        log = log_path.open("w", encoding="utf-8")
        log.write(f"# 目标 {pid} 开始 {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        started = time.time()
        previous = {name: blob for name, _a, _s, blob in slots}
        try:
            while time.time() - started < seconds:
                time.sleep(interval)
                stamp = time.strftime("%H:%M:%S")
                for name, address, size, _blob in slots:
                    blob = read_process_memory(process, address, size)
                    if not blob or len(blob) != size:
                        continue
                    old = previous[name]
                    previous[name] = blob
                    if blob == old:
                        continue
                    index = 0
                    while index < size:
                        # 以 4 字节为单位找变化，再向前后扩展成完整差异区间
                        if blob[index:index + 4] == old[index:index + 4]:
                            index += 4
                            continue
                        start, stop = index, min(size, index + 4)
                        while stop < size and blob[stop:stop + 4] != old[stop:stop + 4]:
                            stop = min(size, stop + 4)
                        for width in (1, 2, 4):
                            for offset in range(start, stop - width + 1, width):
                                before = old[offset:offset + width]
                                after = blob[offset:offset + width]
                                if before == after:
                                    continue
                                line = (f"{stamp} {name} +0x{offset:04X} "
                                        f"{describe(offset, before, after)}")
                                if not quiet:
                                    print(line)
                                log.write(line + "\n")
                                history.setdefault((name, offset, width), []).append(
                                    (stamp, before, after))
                        index = stop
                sys.stdout.flush()
                log.flush()
        except KeyboardInterrupt:
            print("\n[i] 手动结束")
        finally:
            log.close()

    summarize(history)


def summarize(history: dict[tuple[str, int, int], list[tuple[str, bytes, bytes]]]) -> None:
    """把变化过的偏移按「次数少 + 只增不减」排序，计数器就浮出来了。"""
    print("\n" + "=" * 78)
    print("变化过的偏移（次数少的排在前面，计数器通常只增不减）")
    print("=" * 78)
    rows = []
    for (name, offset, width), changes in history.items():
        values = [struct.unpack("<B" if width == 1 else "<H" if width == 2 else "<I", c[1])[0]
                  for c in changes]
        final = struct.unpack("<B" if width == 1 else "<H" if width == 2 else "<I",
                              changes[-1][2])[0]
        values.append(final)
        monotonic = all(b >= a for a, b in zip(values, values[1:]))
        steps = [b - a for a, b in zip(values, values[1:])]
        small_steps = all(0 <= step <= 2 for step in steps)
        rows.append({
            "name": name, "offset": offset, "width": width,
            "count": len(changes), "values": values,
            "monotonic": monotonic, "small_steps": small_steps,
        })
    rows.sort(key=lambda item: (not (item["monotonic"] and item["small_steps"]),
                                item["count"], item["offset"]))
    for row in rows[:40]:
        flag = "计数器?" if row["monotonic"] and row["small_steps"] else ""
        seq = ",".join(str(v) for v in row["values"][:12])
        print(f"  {row['name']:18} +0x{row['offset']:04X} u{row['width']*8}"
              f" 变化 {row['count']:>4} 次  {seq}"
              + (" ..." if len(row["values"]) > 12 else "") + f"  {flag}")
    print(f"\n[i] 共 {len(rows)} 个偏移变化过")


def main() -> int:
    parser = argparse.ArgumentParser(description="只读跟踪当前比赛统计对象")
    parser.add_argument("--seconds", type=float, default=1800)
    parser.add_argument("--interval", type=float, default=0.2)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--log", default=str(ROOT / "logs" / "live_track.log"))
    parser.add_argument("--quiet", action="store_true", help="只写日志，不逐行打印")
    args = parser.parse_args()
    targets = load_targets(args.discover)
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    watch(targets, args.seconds, args.interval, log_path, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
