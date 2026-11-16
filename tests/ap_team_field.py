"""在比赛球员引用的 ACTUAL_PLAYER 里找「他代表哪支球队」。

已知 MATCH_PLAYER + 0x28 -> ACTUAL_PLAYER::db 对象（不是 person，
但阵容向量里的元素 + player_person_offset 又正好等于它，描述见下）。
本脚本扫这个对象内部所有 TEAM::db 指针，看有没有一个字段能按已知阵容
把萨顿联球员和波士顿联球员干净地分成两拨——若找到，认队就不必再靠
26 人集合，也就能覆盖没进一队阵容的球员（例如 Topalloj）。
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

PERSON_OFF = 0x28
MATCH_OFF = 0x280
SCAN = 0x1200


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()

    with open_supported_reader() as (_p, _lay, _mod, reader):
        sides: dict[int, str] = {}
        team_addr: dict[str, int] = {}
        for uid, label in ((723, "萨顿联"), (615, "波士顿联")):
            pair = resolve_team_club(reader, team_id=uid)
            team_addr[label] = pair.team_address
            for person in squad_persons(reader, pair.team_address):
                sides[person] = label

        with open_process(pid) as proc:
            base = find_module(proc, GAME_MODULE).base_address
            regions = []
            for begin, size in heap_regions(proc.handle):
                blob = read_process_memory(proc, begin, size)
                if blob:
                    regions.append((begin, blob))

            locations: dict[int, int] = {}
            for begin, blob in regions:
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for person in sides:
                    for index in np.nonzero(words == person)[0]:
                        locations[begin + int(index) * 8] = person

            players: list[tuple[int, str]] = []
            for address, person in locations.items():
                mp = address - PERSON_OFF
                head = read_process_memory(proc, mp, 8)
                if not head:
                    continue
                if by_rva.get(struct.unpack("<Q", head)[0] - base) != "MATCH_PLAYER::simatch":
                    continue
                if u64(proc, mp + MATCH_OFF) != 0x1A42DEE8E70:
                    continue
                players.append((mp, sides[person]))
            print(f"[i] 本场已知归属的比赛球员 {len(players)} 个 "
                  f"（萨顿联 {sum(1 for _m, s in players if s == '萨顿联')} / "
                  f"波士顿联 {sum(1 for _m, s in players if s == '波士顿联')}）")

            # 扫 ACTUAL_PLAYER 内部
            marks: dict[tuple[int, int], Counter] = defaultdict(Counter)
            ap_cache: dict[int, int] = {}
            for mp, side in players:
                ap = u64(proc, mp + PERSON_OFF)
                ap_cache[mp] = ap
                blob = read_process_memory(proc, ap, SCAN) or b""
                for offset in range(0, len(blob) - 8, 8):
                    value = struct.unpack_from("<Q", blob, offset)[0]
                    if not (0x10000 < value < 0x7FFFFFFFFFFF):
                        continue
                    head = read_process_memory(proc, value, 8)
                    if not head or struct.unpack("<Q", head)[0] != base + 0x4DE51A8:
                        continue
                    marks[(offset, value)][side] += 1

            print("\n=== ACTUAL_PLAYER 内部的 TEAM 指针 ===")
            by_offset: dict[int, list[tuple[int, Counter]]] = defaultdict(list)
            for (offset, value), counter in marks.items():
                by_offset[offset].append((value, counter))
            for offset in sorted(by_offset):
                total = sum(sum(c.values()) for _v, c in by_offset[offset])
                if total < 5:
                    continue
                names = {}
                for value, counter in by_offset[offset]:
                    info = reader.team(value) or {}
                    names[value] = f"{info.get('id')} {info.get('name')}"
                print(f"  +0x{offset:03X}  共 {total} 次")
                for value, counter in sorted(by_offset[offset],
                                             key=lambda item: -sum(item[1].values()))[:4]:
                    print(f"      {names[value]:<26} {dict(counter)}")

            # 目标：某个偏移上，萨顿联球员全指向同一个队，波士顿联全指向另一个
            print("\n=== 能干净区分主客的字段 ===")
            for offset in sorted(by_offset):
                entries = by_offset[offset]
                if len(entries) != 2:
                    continue
                (v1, c1), (v2, c2) = entries
                if len(c1) == 1 and len(c2) == 1 and set(c1) != set(c2):
                    print(f"  ★ +0x{offset:03X}  "
                          f"0x{v1:X}({[list(c1)[0]]}) vs 0x{v2:X}({[list(c2)[0]]})")
                    for value in (v1, v2):
                        info = reader.team(value) or {}
                        print(f"      0x{value:X} = {info.get('id')} {info.get('name')}")
                    print(f"      本场萨顿联队对象 0x{team_addr['萨顿联']:X} / "
                          f"波士顿联 0x{team_addr['波士顿联']:X}")

            # 顺带：本场 52 个 MATCH_PLAYER 里，有多少人的 AP 带这个字段
            print(f"\n[i] 抽一个样本看看 AP 头部：0x{next(iter(ap_cache.values())):X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
