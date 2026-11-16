"""把「信号页」减去「噪声页」，并对剩下的写入做牌的形态筛选。

    python tests/card_hunt.py logs/pg_sig.json logs/pg_noise.json
"""
from __future__ import annotations

import json
import sys


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    sig = json.load(open(sys.argv[1]))
    noise = json.load(open(sys.argv[2]))
    noise_pages = set(noise["pages"])
    print(f"[i] 信号页 {len(sig['pages'])}  噪声页 {len(noise_pages)}")

    clean = [d for d in sig["details"] if d["page"] not in noise_pages]
    print(f"[i] 净信号页（有明细的）{len(clean)}")

    # 形态分类
    inc, zero_one, other = [], [], []
    for d in clean:
        pairs = list(zip(d["before"], d["after"]))
        if all(b == 0 and 1 <= a <= 9 for b, a in pairs):
            zero_one.append(d)
        elif all(a == b + 1 or a == b for b, a in pairs) and any(a == b + 1 for b, a in pairs):
            inc.append(d)
        else:
            other.append(d)

    print(f"\n=== A. 全部是「0 -> 小整数」的页：{len(zero_one)} ===")
    for d in zero_one[:40]:
        seg = " | ".join(f"+0x{o:03X} 0->{a}" for o, a in list(zip(d["offs"], d["after"]))[:10])
        print(f"   0x{d['page']:X}  {len(d['offs'])}B  {seg}")

    print(f"\n=== B. 全部是「+1 递增」的页：{len(inc)} ===")
    for d in inc[:40]:
        seg = " | ".join(f"+0x{o:03X} {b}->{a}" for o, b, a in
                         list(zip(d["offs"], d["before"], d["after"]))[:10])
        print(f"   0x{d['page']:X}  {len(d['offs'])}B  {seg}")

    print(f"\n=== C. 其他（前 30 个最小的）===")
    for d in sorted(other, key=lambda x: len(x["offs"]))[:30]:
        seg = " | ".join(f"+0x{o:03X} {b}->{a}" for o, b, a in
                         list(zip(d["offs"], d["before"], d["after"]))[:10])
        print(f"   0x{d['page']:X}  {len(d['offs'])}B  {seg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
