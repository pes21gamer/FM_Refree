"""统计两份全堆快照之间「哪些 4KB 页变了」，输出 JSON。

    python tests/page_changes.py <a.bin> <b.bin> <out.json> [--detail]

只为两文件设计：机械盘上串行读两个文件比四个文件交叉读快得多。
"""
from __future__ import annotations

import json
import mmap
import struct
import sys

import numpy as np

PAGE = 4096
CHUNK = PAGE * 2048  # 8MB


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
        off = self.seg[key]
        return np.frombuffer(self.mm[off + skip:off + skip + n], dtype="u1")


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__)
        return 1
    A, B = Snap(sys.argv[1]), Snap(sys.argv[2])
    out_path = sys.argv[3]
    detail = "--detail" in sys.argv

    keys = sorted(k for k in A.seg if k in B.seg)
    print(f"[i] 共有段 {len(keys)} / {sum(k[1] for k in keys) / 2**30:.2f} GB")

    pages: list[int] = []
    details: list[dict] = []
    for key in keys:
        base, size = key
        skip = 0
        while skip < size:
            n = (min(CHUNK, size - skip) // PAGE) * PAGE
            if n == 0:
                break
            a = A.view(key, skip, n)
            b = B.view(key, skip, n)
            neq = (a != b).reshape(-1, PAGE)
            any_ = neq.any(axis=1)
            n_hit = int(any_.sum())
            if n_hit:
                idx = np.nonzero(any_)[0]
                pages.extend((base + skip + idx * PAGE).tolist())
                if detail:
                    for i in idx:
                        row = np.nonzero(neq[i])[0]
                        if len(row) <= 64:
                            details.append({
                                "page": int(base + skip + int(i) * PAGE),
                                "offs": row.tolist(),
                                "before": a[i * PAGE + row].tolist(),
                                "after": b[i * PAGE + row].tolist(),
                            })
            skip += n

    json.dump({"pages": sorted(pages), "details": details}, open(out_path, "w"))
    print(f"[i] 变化页 {len(pages)} -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
