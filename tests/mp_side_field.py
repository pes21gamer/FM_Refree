"""从本场比赛的 MATCH_PLAYER 上找「这个球员属于哪一方」。

已知：
    MATCH_PLAYER + 0x28  -> person（和球队阵容里是同一个对象）
    MATCH_PLAYER + 0x280 -> GAME_MATCH（本场）

思路：先拿两队已知阵容里的 person，反查出各自的 MATCH_PLAYER；按
+0x280 分组（多组 = 读到过的不同比赛副本），取人最多的那组当「本场」，
然后把组内每个 MATCH_PLAYER 的所有指针字段按目标类名归类，找出
「萨顿联球员全是 A、波士顿联球员全是 B」的那个字段。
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


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()

    with open_supported_reader() as (_p, _lay, _mod, reader):
        sides: dict[int, str] = {}
        for uid, label in ((723, "萨顿联"), (615, "波士顿联")):
            pair = resolve_team_club(reader, team_id=uid)
            for person in squad_persons(reader, pair.team_address):
                sides[person] = label
        print(f"[i] 已知双方球员 {len(sides)} 人")

        with open_process(pid) as proc:
            base = find_module(proc, GAME_MODULE).base_address
            regions = []
            for begin, size in heap_regions(proc.handle):
                blob = read_process_memory(proc, begin, size)
                if blob:
                    regions.append((begin, blob))

            # person 指针 -> 存储位置（MATCH_PLAYER+0x28 或 ACTUAL_PLAYER+0x288）
            locations: dict[int, list[int]] = defaultdict(list)
            for begin, blob in regions:
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for person in sides:
                    for index in np.nonzero(words == person)[0]:
                        locations[begin + int(index) * 8].append(person)
            print(f"[i] 存的 person 指针位置 {len(locations)} 处")

            # 只有「对象头是 MATCH_PLAYER 类」的才算比赛球员
            class_count: Counter = Counter()
            match_players: list[tuple[int, int]] = []
            for address in locations:
                mp = address - PERSON_OFF
                if mp < 0x10000:
                    continue
                head = read_process_memory(proc, mp, 8)
                if not head:
                    continue
                vtable = struct.unpack("<Q", head)[0]
                name = str(by_rva.get(vtable - base) or "?")
                class_count[name] += 1
                if "MATCH" in name.upper() and "PLAYER" in name.upper():
                    match_players.append((mp, locations[address][0]))
            print("[i] 候选对象类名分布：")
            for name, count in class_count.most_common(6):
                print(f"     {name} x{count}")
            print(f"[i] 判定为比赛球员的 {len(match_players)} 个")

            groups: dict[int, list[int]] = defaultdict(list)
            for mp, _person in match_players:
                groups[u64(proc, mp + MATCH_OFF)].append(mp)
            biggest = max(groups.items(), key=lambda item: len(item[1]))
            match, members = biggest
            print(f"[i] 最大分组 match=0x{match:X} 成员 {len(members)} 个")
            locations = {mp + PERSON_OFF: [person] for mp, person in match_players}

            # 枚举字段与类名
            counter: Counter = Counter()
            for mp in members:
                blob = read_process_memory(proc, mp, 0x300) or b""
                for offset in range(0, len(blob) - 8, 8):
                    value = struct.unpack_from("<Q", blob, offset)[0]
                    if not (0x10000 < value < 0x7FFFFFFFFFFF):
                        continue
                    head = read_process_memory(proc, value, 8)
                    if not head:
                        continue
                    vtable = struct.unpack("<Q", head)[0]
                    name = by_rva.get(vtable - base)
                    if name:
                        counter[(offset, name)] += 1
            print("\n=== 字段 -> 类名（出现次数 >= 3）===")
            for (offset, name), count in sorted(counter.items()):
                if count >= 3:
                    print(f"  +0x{offset:03X} -> {name}  x{count}")

            # 对每个「有类名」的字段，看它能否区分主客
            print("\n=== 能否区分主客（按已知阵容标注）===")
            for (offset, name), count in sorted(counter.items()):
                if count < 3:
                    continue
                mapping: dict[int, Counter] = defaultdict(Counter)
                unknown = 0
                for mp in members:
                    value = u64(proc, mp + offset)
                    persons = locations.get(mp + PERSON_OFF) or []
                    label = sides.get(persons[0]) if persons else None
                    if not label:
                        unknown += 1
                        continue
                    mapping[value][label] += 1
                if len(mapping) != 2:
                    continue
                counts = list(mapping.values())
                if len(counts) != 2:
                    continue
                # 两个值里，各自是否被单一球队独占
                pure = all(len(c) == 1 for c in counts)
                if pure:
                    detail = "  ".join(
                        f"[{list(c)[0]}:{sum(c.values())}]" for c in counts
                    )
                    print(f"  ★ +0x{offset:03X} -> {name}  两个值 = {detail}  "
                          f"未标注 {unknown}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
