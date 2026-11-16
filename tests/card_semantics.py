"""从「谁吃了牌」反推牌值编码。

已知事实（用户口述 + 截图）：
    29' B. Topalloj  黄牌   —— 我们的 hook 完全没观测到
    42' J. Taylor    黄牌   —— 日志里 bpl 已经是 1
    另有 4 次「裁判上前警告、不出牌」，均被我们写过（bpl 0 -> 1）

如果 bpl/结构体里那个字节真是牌值，那么这四类人在球员记录上的差异
应当能看出「警告」和「黄牌」两个不同的值。本脚本只读，不改任何东西。
"""

from __future__ import annotations

import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

import numpy as np  # noqa: E402

from class_probe import GAME_MODULE, heap_regions, load_table, resolve_process  # noqa: E402
from fm_collector.win32 import (  # noqa: E402
    find_module, open_process, read_process_memory,
)

MATCH_OFF = 0x280
# 关注的名字（姓即可，匹配用包含）
WATCHED = ("Topalloj", "Taylor", "Urpens", "Marsh", "Dunn", "Njoku", "Carter")
SPAN = (0x40, 0xB0)      # 打印这个区间的字节


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()
    vt_rva = next((r for r, n in by_rva.items() if n == "MATCH_PLAYER::simatch"), None)
    if vt_rva is None:
        print("[!] 找不到 MATCH_PLAYER vtable")
        return 1

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        vt = base + vt_rva

        all_mps: list[int] = []
        for begin, size in heap_regions(proc.handle):
            blob = read_process_memory(proc, begin, size)
            if not blob:
                continue
            usable = len(blob) - (len(blob) % 8)
            words = np.frombuffer(blob[:usable], dtype="<u8")
            for index in np.nonzero(words == vt)[0]:
                all_mps.append(begin + int(index) * 8)

        groups: dict[int, list[int]] = defaultdict(list)
        for mp in all_mps:
            groups[u64(proc, mp + MATCH_OFF)].append(mp)
        match, mps = max(groups.items(), key=lambda kv: len(kv[1]))
        mps = sorted(mps)
        print(f"[i] 全场 MATCH_PLAYER {len(all_mps)} 个，本场 match=0x{match:X} 有 {len(mps)} 个")

        # 读名字：MATCH_PLAYER+0x28 -> ACTUAL_PLAYER，名字在它 +0x40（指针）
        def name_of(ap: int) -> str:
            ptr = u64(proc, ap + 0x40)
            if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
                return ""
            head = read_process_memory(proc, ptr, 4)
            if not head:
                return ""
            length = struct.unpack("<I", head)[0]
            if not (2 < length < 64):
                return ""
            raw = read_process_memory(proc, ptr + 4, length)
            if not raw:
                return ""
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return ""

        rows = []
        for mp in mps:
            ap = u64(proc, mp + 0x28)
            blob = read_process_memory(proc, mp + SPAN[0], SPAN[1] - SPAN[0]) or b""
            flag = read_process_memory(proc, mp + 0x0CB9, 1)
            rows.append({
                "mp": mp,
                "ap": ap,
                "name": name_of(ap) if ap else "",
                "flag": flag[0] if flag else -1,
                "bytes": blob,
            })

        named = [r for r in rows if r["name"]]
        print(f"[i] 有名字的 {len(named)} 个\n")

        # ---- 1. 只看当事人 ----
        print("=== 当事人逐字节（只列非 0）===")
        for r in rows:
            hit = next((w for w in WATCHED if w.lower() in r["name"].lower()), None)
            if not hit:
                continue
            nz = [(SPAN[0] + i, b) for i, b in enumerate(r["bytes"]) if b]
            print(f"  {r['name']:<32} flag={r['flag']:>2} "
                  f"{' '.join(f'+0x{o:03X}={v}' for o, v in nz[:14])}")
        print()

        # ---- 2. 找「只有少数人非 0」的偏移，看是不是牌字段 ----
        print("=== 取值稀疏的偏移（非 0 人数 <= 8）===")
        for off in range(SPAN[0], SPAN[1]):
            values = Counter()
            owners = []
            for r in named:
                v = r["bytes"][off - SPAN[0]]
                if v:
                    values[v] += 1
                    owners.append((r["name"], v, r["flag"]))
            if not owners or len(owners) > 8:
                continue
            detail = ", ".join(f"{n}={v}(f{f})" for n, v, f in owners)
            print(f"  +0x{off:03X}  分布 {dict(values)}  {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
