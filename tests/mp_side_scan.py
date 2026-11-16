"""在 MATCH_PLAYER 内部找「主客」判据。

做法：拿本场已知归属的球员（萨顿联/波士顿联各一批），对 MATCH_PLAYER
的每个偏移做「分离测试」：
    取该偏移的值 -> {值: {萨顿联: n, 波士顿联: m}}
    若恰好两个取值、且每个取值只对应一支球队 => 就是主客判据。

宽度试 1/2/4/8 字节，另外把所有指针字段按目标类名归类后再测一遍。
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
SCAN = 0x1E60


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()

    with open_supported_reader() as (_p, _lay, _mod, reader):
        sides: dict[int, str] = {}
        for uid, label in ((723, "SUT"), (615, "BOS")):
            pair = resolve_team_club(reader, team_id=uid)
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

            # 只取「本场」那一组比赛球员的原始字节
            blobs: list[tuple[bytes, str]] = []
            for address, person in locations.items():
                mp = address - PERSON_OFF
                head = read_process_memory(proc, mp, 8)
                if not head:
                    continue
                if by_rva.get(struct.unpack("<Q", head)[0] - base) != "MATCH_PLAYER::simatch":
                    continue
                if u64(proc, mp + MATCH_OFF) != 0x1A42DEE8E70:
                    continue
                raw = read_process_memory(proc, mp, SCAN)
                if raw and len(raw) == SCAN:
                    blobs.append((raw, sides[person]))
            counts = Counter(side for _raw, side in blobs)
            print(f"[i] 本场样本 {len(blobs)} 个  {dict(counts)}")
            if len(counts) < 2:
                print("[!] 只有一方有样本，先补阵容再跑")
                return 1

            print("\n=== 定长整数分离测试 ===")
            hits = []
            for width, fmt in ((1, "<B"), (2, "<H"), (4, "<I"), (8, "<Q")):
                step = width
                for offset in range(0, len(blobs[0][0]) - width, step):
                    table: dict[int, Counter] = defaultdict(Counter)
                    for raw, side in blobs:
                        value = struct.unpack_from(fmt, raw, offset)[0]
                        table[value][side] += 1
                    if len(table) != 2:
                        continue
                    (v1, c1), (v2, c2) = table.items()
                    if set(c1) == {"SUT"} and set(c2) == {"BOS"}:
                        hits.append((width, offset, v1, dict(c1), v2, dict(c2)))
                    elif set(c1) == {"BOS"} and set(c2) == {"SUT"}:
                        hits.append((width, offset, v2, dict(c2), v1, dict(c1)))
            for width, offset, sut, csut, bos, cbos in hits:
                print(f"  ★ 宽{width} +0x{offset:04X}  SUT={sut}({csut['SUT']})  "
                      f"BOS={bos}({cbos['BOS']})")

            print("\n=== 指针字段按类名分离测试 ===")
            ptr_hits: dict[tuple[int, str], Counter] = defaultdict(Counter)
            for raw, side in blobs:
                for offset in range(0, len(raw) - 8, 8):
                    value = struct.unpack_from("<Q", raw, offset)[0]
                    if not (0x10000 < value < 0x7FFFFFFFFFFF):
                        continue
                    head = read_process_memory(proc, value, 8)
                    if not head:
                        continue
                    name = by_rva.get(struct.unpack("<Q", head)[0] - base)
                    if name:
                        ptr_hits[(offset, name)][side] += 1
            for (offset, name), counter in sorted(ptr_hits.items()):
                if counter.get("SUT") and counter.get("BOS"):
                    continue
                span = sum(counter.values())
                if span >= 6:
                    print(f"  +0x{offset:03X} -> {name}  单向 {dict(counter)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
