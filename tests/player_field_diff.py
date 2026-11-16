"""把 40 个 MATCH_PLAYER 对象逐字节横向对比，找出「只有个别人非零」的字段。

为什么这么找
------------
每名上场球员一个 `MATCH_PLAYER::simatch`，40 个对象在内存里是一条
连续数组（步长 0x1E60）。它们结构完全一样，只有「属于这名球员的数据」
不同。

黄牌就是最典型的稀疏字段：全场 40 个人里，只有 1~3 个人不是 0，
而且值就是 1 或 2。所以把 40 个对象按偏移叠起来看分布，
「大量 0 + 少量 1」的偏移立刻自己跳出来 —— 不需要跑比赛、不需要采样。

用法::

    python tests\\player_field_diff.py                 # 稀疏非零字段
    python tests\\player_field_diff.py --sparse 6      # 放宽到 6 个非零
    python tests\\player_field_diff.py --at 0x1234     # 看某偏移的完整分布
"""

from __future__ import annotations

import argparse
import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

#: 40 个 MATCH_PLAYER 实例，步长 0x1E60，第一个在 0x021AB70F9C90
BASE = 0x021AB70F9C90
STRIDE = 0x1E60
COUNT = 40


def load(process, base: int, stride: int, count: int, size: int) -> list[bytes] | None:
    blobs = []
    for index in range(count):
        blob = read_process_memory(process, base + index * stride, size)
        if not blob or len(blob) != size:
            print(f"!! 第 {index} 个对象读不到（0x{base + index * stride:X}）")
            return None
        # 每个对象头部必须是 MATCH_PLAYER 的 vtable，否则步长假设错了
        if index == 0:
            first = struct.unpack_from("<Q", blob, 0)[0]
            print(f"[i] 第 0 个对象 vtable = 0x{first:X}")
        blobs.append(blob)
    return blobs


def main() -> int:
    parser = argparse.ArgumentParser(description="横向对比球员比赛对象")
    parser.add_argument("--base", type=lambda s: int(s, 0), default=BASE)
    parser.add_argument("--stride", type=lambda s: int(s, 0), default=STRIDE)
    parser.add_argument("--count", type=int, default=COUNT)
    parser.add_argument("--size", type=lambda s: int(s, 0), default=STRIDE)
    parser.add_argument("--sparse", type=int, default=4, help="最多允许几个非零")
    parser.add_argument("--at", type=lambda s: int(s, 0), default=-1)
    args = parser.parse_args()

    pid, _path, layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        print(f"[i] 读取 {args.count} 个对象，每个 {args.size:#x} 字节")
        blobs = load(process, args.base, args.stride, args.count, args.size)
        if blobs is None:
            return 1
        expected = module.base_address + 0x4F43B18
        actual = struct.unpack_from("<Q", blobs[0], 0)[0]
        print(f"[i] 期望 vtable 0x{expected:X}，实际 0x{actual:X} "
              f"{'✓' if actual == expected else '✗ 步长可能不对'}")

        if args.at >= 0:
            for width, fmt in ((1, "B"), (2, "H"), (4, "I")):
                values = [struct.unpack_from("<" + fmt, blob, args.at)[0] for blob in blobs]
                print(f"\n+0x{args.at:04X} as u{width*8}: {values}")
            return 0

        rows = []
        for offset in range(0, args.size - 4):
            values = [blob[offset] for blob in blobs]
            nonzero = [value for value in values if value]
            if not nonzero or len(nonzero) > args.sparse:
                continue
            if max(nonzero) > 4:
                continue
            rows.append((offset, values, Counter(values)))

        print(f"\n=== 稀疏非零字段（非零 <= {args.sparse} 个，且值 <= 4）共 {len(rows)} 处 ===\n")
        for offset, values, counter in rows:
            zeros = counter.get(0, 0)
            detail = ", ".join(f"{value}×{count}" for value, count in sorted(counter.items()))
            marks = "".join("." if value == 0 else str(value) for value in values)
            print(f"  +0x{offset:04X}  非零 {len(values) - zeros:>2}/{len(values)}  "
                  f"[{detail}]  {marks}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
