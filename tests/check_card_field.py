"""只读复核：MATCH_PLAYER 的 +0x0BAA 等「牌计数候选」到底是什么。

    python tests/check_card_field.py

不写任何内存。把 416 个副本按球员名归类，打印每个候选字段的取值分布。
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402

CANDIDATES = [0xBAA, 0xB58, 0xBB7, 0xBB9, 0xCA5, 0xCB6, 0xCB8]
SIZE = 0x1E60


def cstr(process, addr: int, limit: int = 64) -> str | None:
    if not addr or addr < 0x10000:
        return None
    blob = read_process_memory(process, addr, limit)
    if not blob:
        return None
    for skip in (0, 4, 8):
        if len(blob) < skip + 4:
            continue
        ln = struct.unpack_from("<I", blob, skip)[0]
        if 2 <= ln <= 40 and len(blob) >= skip + 4 + ln:
            raw = blob[skip + 4:skip + 4 + ln]
            if all(32 <= c < 127 for c in raw):
                return raw.decode("latin-1")
    return None


def main() -> int:
    census = json.load(open("logs/census_match.json"))
    addrs = sorted(census["classes"]["MATCH_PLAYER::simatch"]["addrs"])
    print(f"MATCH_PLAYER::simatch 副本 {len(addrs)} 个（PID {census.get('pid')}）")

    with open_process(census["pid"]) as process:
        # 1) 姓名 + 候选字段
        per_player: dict[str, list[tuple[int, dict[int, int]]]] = {}
        for a in addrs:
            blob = read_process_memory(process, a, SIZE)
            if not blob:
                continue
            p_full = struct.unpack_from("<Q", blob, 0x30)[0]
            p_last = struct.unpack_from("<Q", blob, 0x38)[0]
            name = cstr(process, p_full) or cstr(process, p_last)
            if not name:
                continue
            vals = {off: blob[off] for off in CANDIDATES if off < len(blob)}
            per_player.setdefault(name, []).append((a, vals))

        print(f"解出姓名 {len(per_player)} 人\n")

        # 2) 每个候选字段：哪些球员非零
        for off in CANDIDATES:
            hits: dict[str, set[int]] = {}
            for name, insts in per_player.items():
                vs = {v[off] for _, v in insts if off in v}
                nz = {v for v in vs if v}
                if nz:
                    hits[name] = nz
            if not hits:
                print(f"+0x{off:04X}: 全部为 0")
                continue
            body = ", ".join(
                f"{n}={sorted(v)}" for n, v in sorted(hits.items(), key=lambda kv: -max(kv[1]))
            )
            print(f"+0x{off:04X}: {len(hits)} 人非零 -> {body[:400]}")
        print()

        # 3) 已知吃牌三人的明细
        for want in ("Dunn", "Rooney", "Hammond", "Carter", "Canavan"):
            insts = per_player.get(want)
            if not insts:
                close = [n for n in per_player if want.lower() in n.lower()]
                print(f"[{want}] 未精确命中，近似：{close[:5]}")
                if not close:
                    continue
                insts = per_player[close[0]]
                want = close[0]
            vals = sorted({tuple(v[o] for o in CANDIDATES) for _, v in insts})
            print(f"[{want}] {len(insts)} 副本，候选值组合 {vals}")

    print("\n候选列顺序：" + ", ".join(f"0x{o:X}" for o in CANDIDATES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
