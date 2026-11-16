"""对比「--team-id 解析出来的目标队」和「比赛里的球队对象」是不是同一个东西。

只看不写。结论决定改判该怎么比：比 team 指针，还是比 club 指针。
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
CLUB_RVA = 0x4DDE298


def describe(process, base: int, address: int, reader, tag: str) -> None:
    blob = read_process_memory(process, address, 0x40)
    if not blob:
        print(f"{tag} 0x{address:X}  读不到")
        return
    vt = struct.unpack_from("<Q", blob, 0)[0]
    club = struct.unpack_from("<Q", blob, 0x30)[0]
    name = ""
    try:
        name = str(reader.team(address).get("name") or "")
    except Exception as error:  # noqa: BLE001
        name = f"<reader 失败：{type(error).__name__}>"
    print(f"{tag} 0x{address:X} vtable_rva=0x{vt - base:X} "
          f"{'(db::TEAM)' if vt - base == TEAM_RVA else ''} 名字={name or '—'}")
    if club > 0x10000:
        cb = read_process_memory(process, club, 0x40) or b""
        cvt = struct.unpack_from("<Q", cb, 0)[0] if len(cb) >= 8 else 0
        cname = ""
        try:
            cname = str(reader.club(club).get("name") or "")
        except Exception:  # noqa: BLE001
            cname = "—"
        print(f"     club=0x{club:X} vtable_rva=0x{cvt - base:X} "
              f"{'(db::CLUB)' if cvt - base == CLUB_RVA else ''} 名字={cname}")


def main() -> int:
    uid = int(sys.argv[1]) if len(sys.argv) > 1 else 679
    live = [int(item, 16) for item in sys.argv[2:]]
    pid, _path, _layout = select_process_layout()
    with open_supported_reader() as (_p, _l, _m, reader), open_process(pid) as process:
        base = find_module(process, GAME_PLUGIN).base_address
        pair = resolve_team_club(reader, team_id=uid)
        print(f"=== uid {uid} 解析出来的目标 ===")
        print(f"team=0x{pair.team_address:X} club=0x{pair.club_address:X}")
        describe(process, base, pair.team_address, reader, "target team")
        if pair.club_address:
            describe(process, base, pair.club_address, reader, "target club")
        print("\n=== 比赛里的球队对象 ===")
        for address in live:
            describe(process, base, address, reader, "live")
            print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
