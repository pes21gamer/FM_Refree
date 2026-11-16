"""三重差分（numpy 向量化版）：用「事件之后的两张」当噪声底。

    python tests/triple_diff.py <before.bin> <after.bin> <noise_head.bin> <noise_tail.bin>

before      事件发生前
after       事件发生后
noise_head  事件之后（与 after 同状态）
noise_tail  事件之后（与 noise_head 之间比赛无推进）

输出：在 before->after 有变化、但在 noise_head->noise_tail 完全不变的 4KB 页。
"""
from __future__ import annotations

import json
import mmap
import struct
import sys

import numpy as np

PAGE = 4096
CHUNK_PAGES = 2048            # 8MB
CHUNK = PAGE * CHUNK_PAGES


class Snap:
    def __init__(self, path: str) -> None:
        self.f = open(path, "rb")
        n = struct.unpack("<I", self.f.read(4))[0]
        self.meta = json.loads(self.f.read(n).decode())
        self.seg: dict[tuple[int, int], int] = {}
        off = 0x10000
        for item in self.meta["ranges"]:
            key = (item[0], item[1])
            self.seg[key] = off
            off += item[1]
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)

    def view(self, key: tuple[int, int], skip: int, n: int) -> np.ndarray:
        off = self.seg.get(key)
        if off is None:
            raise KeyError(key)
        return np.frombuffer(self.mm[off + skip:off + skip + n], dtype="u1")


def main() -> int:
    if len(sys.argv) < 5:
        print(__doc__)
        return 1
    A, B, N0, N1 = (Snap(p) for p in sys.argv[1:5])

    keys = [k for k in A.seg if k in B.seg and k in N0.seg and k in N1.seg]
    keys.sort()
    print(f"[i] 共有段 {len(keys)} / {sum(k[1] for k in keys) / 2**30:.2f} GB")

    hit_addr: list[int] = []
    hit_seg: list[int] = []
    noise_pages = 0
    sig_pages = 0
    for si, key in enumerate(keys):
        base, size = key
        skip = 0
        while skip < size:
            n = min(CHUNK, size - skip)
            pages = n // PAGE
            if pages == 0:
                break
            a = A.view(key, skip, pages * PAGE)
            b = B.view(key, skip, pages * PAGE)
            n0 = N0.view(key, skip, pages * PAGE)
            n1 = N1.view(key, skip, pages * PAGE)

            noise_any = (n0 != n1).reshape(pages, PAGE).any(axis=1)
            sig_any = (a != b).reshape(pages, PAGE).any(axis=1)
            noise_pages += int(noise_any.sum())
            sig_pages += int(sig_any.sum())
            keep = sig_any & ~noise_any
            if keep.any():
                idx = np.nonzero(keep)[0]
                hit_addr.extend((base + skip + idx * PAGE).tolist())
                hit_seg.extend([si] * len(idx))
            skip += pages * PAGE

    print(f"[i] 噪声页 {noise_pages}   信号页(未过滤) {sig_pages}   净信号页 {len(hit_addr)}")

    json.dump({"pages": hit_addr}, open("logs/triple_pages.json", "w"))
    rows = []
    for addr, si in zip(hit_addr, hit_seg):
        base, size = keys[si]
        o = A.seg[keys[si]] + (addr - base)
        pa = A.mm[o:o + PAGE]
        pb = B.mm[B.seg[keys[si]] + (addr - base):][:PAGE]
        offs = [i for i in range(PAGE) if pa[i] != pb[i]]
        rows.append((len(offs), addr, pa, pb, offs))
    rows.sort()

    for cnt, addr, pa, pb, offs in rows:
        seg = " | ".join(f"+0x{i:03X} {pa[i]}->{pb[i]}" for i in offs[:10])
        print(f"0x{addr:X}  {cnt}B  {seg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
