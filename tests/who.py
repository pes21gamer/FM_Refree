"""把比赛里的参与方指针翻译成「球队 / 俱乐部」名字，用来判断谁是犯规方。

用法：python tests/who.py 0x212B1F6A3C0 0x2133BC31BB0 ...
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.database_index import resolve_team_club  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

TEAM_RVA = 0x4DE51A8
NATIONAL_RVA = 0x4EC6D88


def team_of(process, base: int, pointer: int, depth: int = 2) -> tuple[int | None, str]:
    """参与方 → 球队对象。实测路径：+0x28 → 中介对象 → +0x270 / +0x278。"""
    for outer in (0x28, 0x30):
        blob = read_process_memory(process, pointer + outer, 8)
        if not blob:
            continue
        middle = struct.unpack("<Q", blob)[0]
        if not middle:
            continue
        for inner in (0x270, 0x278, 0x108, 0x110):
            head = read_process_memory(process, middle + inner, 8)
            if not head:
                continue
            candidate = struct.unpack("<Q", head)[0]
            if not candidate:
                continue
            vt = read_process_memory(process, candidate, 8)
            if not vt:
                continue
            rva = struct.unpack("<Q", vt)[0] - base
            if rva in (TEAM_RVA, NATIONAL_RVA):
                kind = "TEAM" if rva == TEAM_RVA else "NATIONAL"
                return candidate, f"球员+0x{outer:02X} → +0x{inner:03X}（{kind}）"
            if depth > 2 and rva < 0x2000000:  # 中介对象再接一层
                continue
    return None, "没找到"


def main() -> int:
    targets = [int(item, 16) for item in sys.argv[1:]]
    if not targets:
        print("给我几个十六进制地址")
        return 1
    pid, _path, layout = select_process_layout()
    with open_supported_reader() as (_p, _l, _m, reader), open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        base = module.base_address
        cache: dict[int, str] = {}
        for pointer in targets:
            head = read_process_memory(process, pointer, 8)
            if not head:
                print(f"0x{pointer:X}  读不到")
                continue
            owner, path = team_of(process, base, pointer)
            name = "?"
            if owner:
                if owner not in cache:
                    try:
                        pair = resolve_team_club(reader, team_address=owner)
                        cache[owner] = str(reader.team(pair.team_address).get("name") or "?")
                    except Exception as error:  # noqa: BLE001
                        cache[owner] = f"读取失败({error})"
                name = cache[owner]
            print(f"0x{pointer:X}  →  球队 0x{owner:X} {name}   [{path}]"
                  if owner else f"0x{pointer:X}  →  没认出球队")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
