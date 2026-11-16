"""找出某个球员在哪个球队对象里，以及球队对象用哪个偏移引用他。

背景：萨顿联一队阵容向量（TEAM+0x38）只有 26 人，但本场首发的 Topalloj
不在其中——他的犯规因此从未被「按人认队」看到。要修就得先知道：
  1) 他的 ACTUAL_PLAYER 对象在哪；
  2) 有没有哪个球队对象（萨顿联的两个实例、青年队、预备队）引用了他；
  3) 引用用的偏移是 0x38 还是别的字段。

用法：
    python tests/find_player_team.py Topalloj
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

from class_probe import GAME_MODULE, heap_regions, resolve_process  # noqa: E402
from fm_collector.win32 import (  # noqa: E402
    find_module, open_process, read_process_memory,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

import numpy as np  # noqa: E402

from referee_squad import squad_persons  # noqa: E402

PERSON_IN_PLAYER = 0x288
TEAM_VT_RVA = 0x4DE51A8


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    needle = sys.argv[1] if len(sys.argv) > 1 else "Topalloj"
    pid, _ = resolve_process()

    with open_supported_reader() as (_p, _lay, _mod, reader):
        teams: dict[str, int] = {}
        for uid in (723, 2000778848):
            try:
                pair = resolve_team_club(reader, team_id=uid)
            except Exception as exc:  # noqa: BLE001
                print(f"[!] uid {uid}: {exc}")
                continue
            info = reader.team(pair.team_address) or {}
            label = f"{uid} {info.get('name')} @0x{pair.team_address:X}"
            teams[label] = pair.team_address
            squad = squad_persons(reader, pair.team_address)
            print(f"[i] {label}  一队 {len(squad)} 人")

        with open_process(pid) as proc:
            base = find_module(proc, GAME_MODULE).base_address
            vt_team = base + TEAM_VT_RVA

            # 用萨顿联阵容里第一个球员的 vtable 当 ACTUAL_PLAYER 模板
            first_team = next(iter(teams.values()))
            probe = u64(proc, first_team + 0x38)
            vt_player = u64(proc, probe)
            print(f"[i] ACTUAL_PLAYER vtable = 0x{vt_player:X}")

            players: list[int] = []
            for begin, size in heap_regions(proc.handle):
                blob = read_process_memory(proc, begin, size)
                if not blob:
                    continue
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for index in np.nonzero(words == vt_player)[0]:
                    players.append(begin + int(index) * 8)
            print(f"[i] 堆里 ACTUAL_PLAYER 共 {len(players)} 个")

            found: list[int] = []
            for player in players:
                person = player + PERSON_IN_PLAYER
                try:
                    name = str(reader.fm_string_at(person + 0x40) or "")
                except Exception:  # noqa: BLE001
                    continue
                if needle.lower() in name.lower():
                    found.append(player)
                    print(f"\n[*] 命中 {name!r}")
                    print(f"    ACTUAL_PLAYER 0x{player:X}  person 0x{person:X}  "
                          f"uid {struct.unpack('<I', read_process_memory(proc, person + 8, 4))[0]}")

            if not found:
                print(f"[!] 没找到 {needle}")
                return 1

            targets = set(found)
            print("\n=== 哪些球队对象引用了这些球员 ===")
            for label, team in teams.items():
                blob = read_process_memory(proc, team, 0x1000) or b""
                hits: dict[int, list[int]] = {}
                for offset in range(0, len(blob) - 8, 8):
                    value = struct.unpack_from("<Q", blob, offset)[0]
                    if value in targets:
                        hits.setdefault(offset, []).append(value)
                if hits:
                    for offset, values in sorted(hits.items()):
                        print(f"  {label}  +0x{offset:03X} -> "
                              f"{len(values)} 个命中")
                else:
                    print(f"  {label}  直接引用：无")

            # 再扫一遍各种「向量」形态（begin/end 对）看有没有间接包含
            print("\n=== 球队对象里所有指针向量，逐个看是否包含目标球员 ===")
            for label, team in teams.items():
                blob = read_process_memory(proc, team, 0x1000) or b""
                for offset in range(0, len(blob) - 16, 8):
                    begin, end = struct.unpack_from("<QQ", blob, offset)
                    if not (0x10000 < begin < end < 0x7FFFFFFFFFFF):
                        continue
                    span = end - begin
                    if span % 8 or not (8 <= span <= 0x800):
                        continue
                    raw = read_process_memory(proc, begin, span)
                    if not raw or len(raw) < span:
                        continue
                    values = struct.unpack("<%dQ" % (span // 8), raw)
                    inside = [v for v in values if v in targets]
                    mark = f"  <<< 含目标球员 {len(inside)} 个" if inside else ""
                    print(f"  {label} +0x{offset:03X} vec[{span//8}]{mark}")

            # 反向：目标球员自己的 vtable 是否也是 ACTUAL_PLAYER
            print("\n=== 目标球员对象周边 ===")
            for player in found[:2]:
                blob = read_process_memory(proc, player, 0x40) or b""
                print(f"  0x{player:X} 头部: "
                      + " ".join(f"{w:016X}" for w in struct.unpack("<8Q", blob)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
