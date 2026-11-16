"""穷举 global-metadata.dat 的 header 字段对，用自校验找出 typeDefinitions。

Unity 6 的 metadata v39 超出 Il2CppDumper 支持范围（最高 v31），
所以不猜字段顺序，改用数据自洽性：Il2CppTypeDefinition 的第一字段是 nameIndex，
必指向字符串池里的合法串首。逐个候选区间验证前 100 条即可唯一确定。

    python tests/il2cpp_meta.py brute
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import numpy as np

META = Path(
    r"G:\SteamLibrary\steamapps\common\Football Manager 27"
    r"\fm_Data\il2cpp_data\Metadata\global-metadata.dat"
)

STRIDES = (0x58, 0x5C, 0x60, 0x64, 0x50, 0x70)


def main() -> int:
    d = META.read_bytes()
    n = len(d)
    b = np.frombuffer(d, dtype=np.uint8)

    prev_zero = np.zeros(n, dtype=bool)
    prev_zero[1:] = b[:-1] == 0
    valid = prev_zero & (b >= 32) & (b < 127)
    print(f"文件 {n} 字节，合法串首 {int(valid.sum())}（{valid.sum() / n:.2%}）")

    hdr = struct.unpack_from("<80I", d, 0)
    print(f"magic {hdr[0]:#x} version {hdr[1]}")

    best: list[tuple[float, int, int, int]] = []
    for i in range(2, 78):
        off, size = hdr[i], hdr[i + 1]
        if off <= 0 or size <= 0 or off + size > n:
            continue
        for stride in STRIDES:
            count = size // stride
            if count < 200:
                continue
            probe = min(count, 120)
            ok = 0
            for k in range(probe):
                pos = off + k * stride
                if pos + 4 > n:
                    break
                idx = struct.unpack_from("<I", d, pos)[0]
                if 0 < idx < n and valid[idx]:
                    ok += 1
            ratio = ok / probe
            if ratio > 0.5:
                best.append((ratio, i, off, stride))
                print(f"hdr[{i:#x}] off={off:#x} size={size} stride={stride:#x} "
                      f"count={count} 命中 {ok}/{probe} = {ratio:.0%}")

    if not best:
        # 放宽：打印所有候选的前几条命中率，便于判断
        print("\n没有 >50% 的候选，列出最高几个：")
        scored = []
        for i in range(2, 78):
            off, size = hdr[i], hdr[i + 1]
            if off <= 0 or size <= 0 or off + size > n:
                continue
            for stride in STRIDES:
                count = size // stride
                if count < 50:
                    continue
                probe = min(count, 60)
                ok = 0
                for k in range(probe):
                    pos = off + k * stride
                    idx = struct.unpack_from("<I", d, pos)[0]
                    if 0 < idx < n and valid[idx]:
                        ok += 1
                scored.append((ok / probe, i, off, stride))
        scored.sort(reverse=True)
        for ratio, i, off, stride in scored[:8]:
            print(f"  hdr[{i:#x}] off={off:#x} stride={stride:#x} 命中 {ratio:.0%}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "brute":
        raise SystemExit(main())
    print(__doc__)
