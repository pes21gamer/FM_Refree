"""把本场全部 MATCH_PLAYER 按 +0x0CB9 分组列出来，用来确认这是不是主客标志。

如果它真是「代表哪一方」，那么：
  * 两组人数应各自等于该队出场人数（首发+替补）；
  * 上一场吃牌却不在 26 人阵容里的 Topalloj 也必须在萨顿联那组里。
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
from tools.database_index import resolve_team_club  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

from referee_squad import squad_persons  # noqa: E402

MATCH_OFF = 0x280
TARGET_MATCH = 0x1A42DEE8E70


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()
    vt_rva = None
    for rva, name in by_rva.items():
        if name == "MATCH_PLAYER::simatch":
            vt_rva = rva
            break
    if vt_rva is None:
        print("[!] 找不到 MATCH_PLAYER vtable")
        return 1

    with open_supported_reader() as (_p, _lay, _mod, reader):
        known: dict[int, str] = {}
        for uid, label in ((723, "SUT"), (615, "BOS")):
            pair = resolve_team_club(reader, team_id=uid)
            for person in squad_persons(reader, pair.team_address):
                known[person] = label

        with open_process(pid) as proc:
            base = find_module(proc, GAME_MODULE).base_address
            vt = base + vt_rva

            mps: list[int] = []
            for begin, size in heap_regions(proc.handle):
                blob = read_process_memory(proc, begin, size)
                if not blob:
                    continue
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for index in np.nonzero(words == vt)[0]:
                    address = begin + int(index) * 8
                    if u64(proc, address + MATCH_OFF) == TARGET_MATCH:
                        mps.append(address)
            print(f"[i] 本场 MATCH_PLAYER {len(mps)} 个")

            groups: dict[int, list[tuple[str, str]]] = defaultdict(list)
            flags = Counter()
            for mp in mps:
                ap = u64(proc, mp + 0x28)
                name = ""
                try:
                    name = str(reader.fm_string_at(ap + 0x40) or "")
                except Exception:  # noqa: BLE001
                    pass
                flag = read_process_memory(proc, mp + 0x0CB9, 1)
                flag = flag[0] if flag else -1
                flags[flag] += 1
                groups[flag].append((name or "?", known.get(ap, "-")))
            print(f"[i] +0x0CB9 取值分布 {dict(flags)}")

            for flag in sorted(groups):
                rows = groups[flag]
                named = [r for r in rows if r[0] != "?"]
                labels = Counter(r[1] for r in rows)
                print(f"\n=== +0x0CB9 = {flag}   共 {len(rows)} 人，"
                      f"有名字 {len(named)}，阵容标注 {dict(labels)} ===")
                for name, label in sorted(named):
                    mark = {"SUT": "萨顿联", "BOS": "波士顿联"}.get(label, "名单外")
                    print(f"    {name:<32} {mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
