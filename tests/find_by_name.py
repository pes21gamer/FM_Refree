"""按姓名从堆里定位任意 person 对象，再反查他属于哪个球队对象。

`fm_string_at(addr)` 的语义是：addr 处放一个指针 -> [指针]=4 字节长度 + utf8。
所以定位顺序是：
    堆里搜 "Topalloj"  ->  字符串对象 S = 命中地址 - 4（长度 8 在 S 处）
    堆里搜 8 字节值 S  ->  命中处 L 就是「person+0x40」这个字段
    person = L - 0x40   ACTUAL_PLAYER = person - 0x288

用法：python tests/find_by_name.py Topalloj [--dump]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

import numpy as np  # noqa: E402

from class_probe import GAME_MODULE, heap_regions, resolve_process  # noqa: E402
from fm_collector.win32 import (  # noqa: E402
    find_module, open_process, read_process_memory,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

PERSON_IN_PLAYER = 0x288
NAME_FIELD = 0x40
UID_FIELD = 0x08


def main() -> int:
    needle = sys.argv[1] if len(sys.argv) > 1 else "Topalloj"
    pid, _ = resolve_process()
    payload = needle.encode("utf-8")

    with open_supported_reader() as (_p, _lay, _mod, reader):
        teams: dict[str, int] = {}
        for uid in (723, 2000778848, 615):
            try:
                pair = resolve_team_club(reader, team_id=uid)
            except Exception:  # noqa: BLE001
                continue
            info = reader.team(pair.team_address) or {}
            teams[f"{uid} {info.get('name')} @0x{pair.team_address:X}"] = pair.team_address

        with open_process(pid) as proc:
            regions = list(heap_regions(proc.handle))
            blobs = []
            for begin, size in regions:
                blob = read_process_memory(proc, begin, size)
                if blob:
                    blobs.append((begin, blob))
            print(f"[i] 堆区 {len(blobs)} 块，共 "
                  f"{sum(len(b) for _a, b in blobs)/1048576:.0f} MB")

            # 1) 找字符串对象
            strings: set[int] = set()
            for begin, blob in blobs:
                start = 0
                while True:
                    hit = blob.find(payload, start)
                    if hit < 0:
                        break
                    start = hit + 1
                    if hit < 4:
                        continue
                    length = struct.unpack_from("<I", blob, hit - 4)[0]
                    if length != len(payload):
                        continue
                    strings.add(begin + hit - 4)
            print(f"[i] 字符串对象候选 {len(strings)} 个")

            # 2) 找指向这些字符串的字段
            persons: set[int] = set()
            for begin, blob in blobs:
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for value in strings:
                    for index in np.nonzero(words == value)[0]:
                        persons.add(begin + int(index) * 8 - NAME_FIELD)
            print(f"[i] person 候选 {len(persons)} 个")

            valid: list[int] = []
            for person in sorted(persons):
                if person < 0x10000:
                    continue
                uid_blob = read_process_memory(proc, person + UID_FIELD, 4)
                if not uid_blob:
                    continue
                uid = struct.unpack("<I", uid_blob)[0]
                if not 0 < uid < 0x7FFFFFFF:
                    continue
                name = reader.fm_string_at(person + NAME_FIELD)
                if not name or needle.lower() not in str(name).lower():
                    continue
                valid.append(person)
                print(f"[*] person 0x{person:X} uid {uid} {name!r}")
            if not valid:
                print("[!] 没找到")
                return 1

            # 3) 他属于哪个球队对象
            print("\n=== 球队对象引用情况 ===")
            for label, team in teams.items():
                blob = read_process_memory(proc, team, 0x1000) or b""
                for person in valid:
                    player = person - PERSON_IN_PLAYER
                    hit = False
                    for offset in range(0, len(blob) - 8, 8):
                        value = struct.unpack_from("<Q", blob, offset)[0]
                        if value in (person, player):
                            kind = "person" if value == person else "ACTUAL_PLAYER"
                            print(f"  {label}  +0x{offset:03X} -> {kind}")
                            hit = True
                    if not hit:
                        print(f"  {label}  不引用")

            # 4) 谁引用了他（全局反查，找「阵容向量」所在的球队对象）
            print("\n=== 全局反查：哪些地址存了他的 ACTUAL_PLAYER 指针 ===")
            players = {p - PERSON_IN_PLAYER for p in valid}
            found_refs: list[tuple[int, int]] = []
            for begin, blob in blobs:
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for player in players:
                    for index in np.nonzero(words == player)[0]:
                        found_refs.append((begin + int(index) * 8, player))
            for address, player in found_refs[:40]:
                print(f"  0x{address:X} -> player 0x{player:X}")
            print(f"  共 {len(found_refs)} 处")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
