"""三张快照做「事件差分」：扣掉随时间抖动的噪声，只留判罚引起的变化。

    A   事件发生**之前**（暂停时拍）
    C   事件发生**之后**立刻拍（暂停时拍）
    D   再等十几秒后拍第三张（此时事件早已过去）

* `A -> C` 包含「事件 + 这段时间的自然抖动」
* `C -> D` 只有自然抖动（事件已经发生完）
* 所以 `A->C` 里出现过、而 `C->D` 里没再动过的地址，就是事件真正改到的字段。

用法::

    python tests\\event_diff.py logs\\snapA.bin logs\\snapC.bin logs\\snapD.bin
"""

from __future__ import annotations

import argparse
import json
import struct
from collections import Counter
from pathlib import Path

BLOCK = 0x10000


def load(path: Path):
    raw = path.read_bytes()
    (n,) = struct.unpack_from("<I", raw, 0)
    meta = json.loads(raw[4:4 + n].decode("utf-8"))
    body = raw[4 + n:]
    spans = {}
    cursor = 0
    for a, b in meta["ranges"]:
        spans[(a, b)] = cursor
        cursor += b - a
    return meta, body, spans


def diff(pair_a, pair_b) -> dict[int, tuple[int, int]]:
    (meta_a, body_a, spans_a), (meta_b, body_b, spans_b) = pair_a, pair_b
    out: dict[int, tuple[int, int]] = {}
    for (a, b), off_a in spans_a.items():
        if (a, b) not in spans_b:
            continue
        off_b = spans_b[(a, b)]
        length = b - a
        base_a = body_a[off_a:off_a + length]
        base_b = body_b[off_b:off_b + length]
        if base_a == base_b:
            continue
        for block in range(0, length, BLOCK):
            sa = base_a[block:block + BLOCK]
            sb = base_b[block:block + BLOCK]
            if sa == sb:
                continue
            for i, (x, y) in enumerate(zip(sa, sb)):
                if x != y:
                    out[a + block + i] = (x, y)
    return out


def bucket_of(anchors: dict[str, int], addr: int) -> str:
    half = 0x800000
    best = ""
    for name, anchor in anchors.items():
        if anchor - half <= addr < anchor + half:
            best = name
            break
    return best or "(窗口外)"


def main() -> int:
    parser = argparse.ArgumentParser(description="事件差分")
    parser.add_argument("a")
    parser.add_argument("c")
    parser.add_argument("d", nargs="?")
    parser.add_argument("--max", type=int, default=200)
    args = parser.parse_args()

    sa = load(Path(args.a))
    sc = load(Path(args.c))
    anchors = sa[0].get("anchors", {})
    print(f"A {sa[0]['saved']}   C {sc[0]['saved']}")
    if sa[0]["pid"] != sc[0]["pid"]:
        print("!! 不同进程，地址不可比")

    event = diff(sa, sc)
    print(f"\nA->C 变化 {len(event)} 字节")
    print("  分布:", dict(Counter(bucket_of(anchors, a) for a in event).most_common()))

    if args.d:
        sd = load(Path(args.d))
        noise = diff(sc, sd)
        print(f"C->D 变化 {len(noise)} 字节（纯抖动）")
        cand = {a: v for a, v in event.items() if a not in noise}
        label = "扣除抖动后剩余"
    else:
        cand = event
        label = "未扣抖动"

    small = {a: v for a, v in cand.items()
             if v[1] > v[0] and 1 <= v[1] - v[0] <= 4 and v[0] <= 3}
    print(f"\n{label} {len(cand)} 个，其中「小整数 +1」特征 {len(small)} 个\n")

    for addr in sorted(small)[:args.max]:
        x, y = small[addr]
        print(f"  0x{addr:012X}  {x} -> {y}  Δ{y - x:+d}  [{bucket_of(anchors, addr)}]")
    if len(small) > args.max:
        print(f"  ... 还有 {len(small) - args.max} 条")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
