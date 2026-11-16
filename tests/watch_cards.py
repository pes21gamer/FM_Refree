"""盯住 40 名球员的「黄牌 / 犯规」字节，验证哪个偏移才是真计数器。

发现过程
--------
40 个 `MATCH_PLAYER::simatch` 对象在内存里是一条连续数组（步长 0x1E60），
把它们按偏移横向叠起来看，只有少数几列非零的就是「稀疏字段」：

    +0x0B58   3 名球员为 1，其余 0        <- 像黄牌
    +0x0B59   8 名球员为 1~7，值参差      <- 像犯规数

这两个字节挨着，符合引擎里「先牌后犯规」的常见布局，而且 19 号球员
同时是 +0x0B58=1、+0x0B59=4 —— 和你说的「萨顿联犯规 4、刚吃一张黄牌」
对得上。

但这个对应关系必须实测确认：这个脚本每 0.2 秒读一次这 96 字节，
谁 +1 就当场打印，并且把 40 人的当前值打成一张表。

全程只读，比赛可以放心跑。

用法::

    python tests\\watch_cards.py --seconds 1800
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

#: 40 个 MATCH_PLAYER 对象：首地址 + 步长（进程重启后需重新扫描）
BASE = 0x021AB70F9C90
STRIDE = 0x1E60
COUNT = 40
VTABLE_RVA = 0x4F43B18
#: 关注的字节窗口
WINDOW_START = 0x0B50
WINDOW_SIZE = 0x40

#: 重点标注的偏移
LABELS = {0x0B58: "黄牌?", 0x0B59: "犯规?", 0x0B5A: "红牌?"}


def main() -> int:
    parser = argparse.ArgumentParser(description="盯球员牌数/犯规字节")
    parser.add_argument("--seconds", type=float, default=1800)
    parser.add_argument("--interval", type=float, default=0.2)
    parser.add_argument("--base", type=lambda s: int(s, 0), default=BASE)
    parser.add_argument("--log", default=str(ROOT / "logs" / "watch_cards.log"))
    args = parser.parse_args()

    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        expected = module.base_address + VTABLE_RVA
        head = read_process_memory(process, args.base, 8)
        actual = struct.unpack("<Q", head)[0] if head and len(head) == 8 else 0
        if actual != expected:
            print(f"!! 0x{args.base:X} 处 vtable=0x{actual:X}，期望 0x{expected:X}")
            print("   进程可能重启过，先跑：")
            print("   python tests\\find_by_vtable.py \"MATCH_PLAYER::simatch\"")
            return 1

        print(f"[i] {COUNT} 名球员，窗口 +0x{WINDOW_START:X}~"
              f"+0x{WINDOW_START + WINDOW_SIZE:X}，{args.interval}s 一次")
        addresses = [args.base + index * STRIDE for index in range(COUNT)]
        snapshot = [read_process_memory(process, address + WINDOW_START, WINDOW_SIZE)
                    for address in addresses]
        snapshot = [blob if blob and len(blob) == WINDOW_SIZE else b"" for blob in snapshot]

        # 开场先把两个关键字节的分布打出来
        for offset, label in LABELS.items():
            index = offset - WINDOW_START
            values = [blob[index] if blob else -1 for blob in snapshot]
            marks = "".join("." if value == 0 else str(min(value, 9)) for value in values)
            print(f"    +0x{offset:04X} {label:6} {marks}")

        log = Path(args.log).open("w", encoding="utf-8")
        log.write(f"# 目标 {pid} 开始 {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        started = time.time()
        try:
            while time.time() - started < args.seconds:
                time.sleep(args.interval)
                stamp = time.strftime("%H:%M:%S")
                for player, address in enumerate(addresses):
                    blob = read_process_memory(process, address + WINDOW_START, WINDOW_SIZE)
                    if not blob or len(blob) != WINDOW_SIZE:
                        continue
                    old = snapshot[player]
                    if blob == old:
                        continue
                    snapshot[player] = blob
                    for index in range(WINDOW_SIZE):
                        if blob[index] == old[index]:
                            continue
                        offset = WINDOW_START + index
                        label = LABELS.get(offset, "")
                        line = (f"{stamp} 球员{player:>2} +0x{offset:04X} "
                                f"{old[index]:>3} -> {blob[index]:>3} "
                                f"(Δ{blob[index] - old[index]:+d}) {label}")
                        print(line)
                        log.write(line + "\n")
                log.flush()
        except KeyboardInterrupt:
            print("\n[i] 手动结束")
        finally:
            log.close()
            print("\n[i] 最终分布：")
            for offset, label in LABELS.items():
                index = offset - WINDOW_START
                values = [blob[index] if blob else -1 for blob in snapshot]
                marks = "".join("." if value == 0 else str(min(value, 9)) for value in values)
                print(f"    +0x{offset:04X} {label:6} {marks}  合计 {sum(max(v, 0) for v in values)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
