"""未经 Il2CppDumper 直接解析 global-metadata.dat：定位字符串池与类型定义表。

思路：不猜 header 字段顺序，改用数据自校验。
- 字符串池里的串是 null-terminated，所以「合法串首」= 前一字节为 0 且当前字节可打印。
- Il2CppTypeDefinition 的第一字段是 nameIndex（指向字符串池的字节偏移）。
- 因此 typeDefinitions 起点 T 满足：T, T+stride, T+2*stride ... 的 u32 全部落在合法串首集合里。
  随机命中概率极低，连续 8 条就够唯一确定。

    python tests/il2cpp_meta.py locate
"""
from __future__ import annotations

import struct
import sys

import numpy as np

META = r"G:\SteamLibrary\steamapps\common\Football Manager 27\fm_Data\il2cpp_data\Metadata\global-metadata.dat"


def load() -> bytes:
    with open(META, "rb") as f:
        return f.read()


def locate() -> None:
    d = load()
    n = len(d)
    b = np.frombuffer(d, dtype=np.uint8)

    is_print = (b >= 32) & (b < 127)
    prev_zero = np.zeros(n, dtype=bool)
    prev_zero[1:] = b[:-1] == 0
    valid = is_print & prev_zero

    q = np.frombuffer(d, dtype="<u4").astype(np.int64)
    q = np.where((q > 0) & (q < n), q, 0)
    hit = valid[q]  # 与 q 等长，索引即字节偏移/4

    print(f"文件 {n} 字节，u32 项 {len(q)}，合法串首 {int(valid.sum())} 个")
    print(f"随机命中率 {valid.sum() / n:.4f}\n")

    found = []
    for stride in (0x58, 0x5C, 0x60, 0x64):
        step = stride // 4
        k = 10
        if len(hit) <= k * step:
            continue
        combo = np.ones(len(hit) - k * step, dtype=bool)
        span = len(hit) - k * step
        for j in range(k):
            combo &= hit[j * step: j * step + span]
        idx = np.nonzero(combo)[0]
        if len(idx):
            print(f"stride 0x{stride:X}: {len(idx)} 个候选")
            # 取最长连续块
            if len(idx) > 1:
                gaps = np.diff(idx)
                runs = np.split(idx, np.nonzero(gaps != step)[0] + 1)
                best = max(runs, key=len)
                print(f"  最长连续 {len(best)} 条 @ 0x{best[0] * 4:X}"
                      f"  (覆盖到 0x{(best[-1] + k) * 4:X})")
            for i in idx[:3]:
                found.append((stride, i * 4))
        else:
            print(f"stride 0x{stride:X}: 无")

    print()
    for stride, off in found:
        cnt = struct.unpack_from("<I", d, off + 0x3C)[0] if off + 0x40 <= n else 0
        print(f"候选 0x{off:X} stride=0x{stride:X} 后续u32@+0x3C={cnt}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "locate":
        locate()
    else:
        print(__doc__)
