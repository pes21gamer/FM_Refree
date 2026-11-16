"""反查：hook 抓到的那些球队地址，对应哪些球员？

如果 hook 报出的 A/B 球队里，能找到本场已知球员（Topalloj/Marsh/Urpens/
Njoku/Carter/Dunn），说明 hook 抓到的**就是本场判罚**，只是认队字段
person+0x270 存的是母俱乐部而不是本场代表队。

用法：
    python tests/who_is_team.py
"""

from __future__ import annotations

import struct
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from class_probe import GAME_MODULE, heap_regions, resolve_process  # noqa: E402

MATCH_PLAYER_VT_RVA = 0x4F43B18
PERSON_VT_RVA = 0x4E2BA18

OFF_MP_NAME = 0x30
OFF_MP_PERSON = 0x28
OFF_PERSON_NAME = 0x40
OFF_PERSON_TEAM = 0x270

# hook 上半场报出的全部球队地址
HOOK_TEAMS = {
    0x1A41E50C1B8: "里斯本与本菲卡体育二队",
    0x1A41E859000: "比萨体育俱乐部",
    0x1A41E88AA48: "绍斯波特足球俱乐部",
    0x1A41E39A4A8: "拉巴斯足球俱乐部",
    0x1A41E758CB8: "AFC温布尔登足球俱乐部",
    0x1A41E7646F0: "沃尔顿与赫舍姆足球俱乐部",
    0x1A41E85D7E0: "马拉加",
}

# 本场已知球员（截图）
MATCH_SQUAD = {
    "topalloj": "1' 黄牌",
    "marsh": "19' 黄牌",
    "dunn": "22' 进球",
    "urpens": "27' 黄牌",
    "njoku": "38' 进球",
    "carter": "38' 助攻",
}


def read_u64(proc, addr: int) -> int:
    b = read_process_memory(proc, addr, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def read_name(proc, addr: int) -> str | None:
    ptr = read_u64(proc, addr)
    if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
        return None
    head = read_process_memory(proc, ptr, 4)
    if not head:
        return None
    length = struct.unpack("<I", head)[0]
    if not (2 < length < 64):
        return None
    raw = read_process_memory(proc, ptr + 4, length)
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


def main() -> int:
    pid, _path = resolve_process()
    print(f"[i] PID={pid}")

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        vt_mp = base + MATCH_PLAYER_VT_RVA
        vt_person = base + PERSON_VT_RVA

        # 收集全部 MATCH_PLAYER -> person
        persons: dict[int, str | None] = {}
        total = 0
        for block_base, block_size in heap_regions(proc.handle):
            blob = read_process_memory(proc, block_base, block_size)
            if not blob:
                continue
            total += len(blob)
            usable = len(blob) - (len(blob) % 8)
            words = np.frombuffer(blob[:usable], dtype="<u8")
            for i in np.nonzero(words == vt_mp)[0]:
                obj = block_base + int(i) * 8
                person = read_u64(proc, obj + OFF_MP_PERSON)
                if not person or read_u64(proc, person) != vt_person:
                    continue
                if person in persons:
                    continue
                persons[person] = read_name(proc, obj + OFF_MP_NAME)

        print(f"[i] 扫描 {total / 2**30:.2f} GB，去重 person {len(persons)} 个")

        # person+0x270 归组
        by_team: dict[int, list[tuple[str | None, str | None]]] = defaultdict(list)
        for person, mp_name in persons.items():
            team = read_u64(proc, person + OFF_PERSON_TEAM)
            if team:
                full = read_name(proc, person + OFF_PERSON_NAME)
                by_team[team].append((mp_name, full))

        print("\n===== hook 报出的球队 -> 其名下球员 =====")
        for team, label in HOOK_TEAMS.items():
            members = by_team.get(team, [])
            print(f"\n  {label}  0x{team:X}  名下 {len(members)} 人")
            for mp_name, full in members[:10]:
                flags = []
                low = (mp_name or "").lower()
                for kw, note in MATCH_SQUAD.items():
                    if kw in low:
                        flags.append(f"<== 本场！{note}")
                mark = "  " + " ".join(flags) if flags else ""
                print(f"      {mp_name!r}  全名={full!r}{mark}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
