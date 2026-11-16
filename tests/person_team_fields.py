"""把两支球队每个人的「所属俱乐部」字段列出来，核对诊断日志里的俱乐部 uid。

诊断日志里 14 次判罚解出来的 A/B 俱乐部是：
    2215 比萨 / 2000778660 布莱顿 / 2000778697 考文垂 / 1847 伯尔尼小男孩 /
    682 海运联 / 2000383536 Vallecano C / 693 诺茨郡

如果这些 uid 全部能在这两支球队的球员身上找到，说明那 14 次判罚全部来自
本场；否则说明游戏已经在模拟别的比赛，日志里混进了别人的牌。

同时对每个 person 做全字段扫描，看有没有哪个字段直接指向「本场代表的那支
球队」——若有，认队就能回到「比一个指针」，比 26 人集合更稳。
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

from class_probe import GAME_MODULE, load_table, resolve_process  # noqa: E402
from fm_collector.win32 import (  # noqa: E402
    find_module, open_process, read_process_memory,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

from referee_squad import squad_persons  # noqa: E402

TEAM_VT_RVA = 0x4DE51A8
PERSON_SCAN = 0x1000
KNOWN = {2215, 2000778660, 2000778697, 1847, 682, 2000383536, 693}


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def u32(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 4)
    return struct.unpack("<I", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()

    team_names: dict[int, str] = {}

    with open_supported_reader() as (_p, _lay, _mod, reader):
        teams: dict[str, int] = {}
        for uid in (723, 615):
            try:
                pair = resolve_team_club(reader, team_id=uid)
            except Exception as exc:  # noqa: BLE001
                print(f"[!] uid {uid} 解析失败：{exc}")
                continue
            teams[f"{uid} {pair.name if hasattr(pair, 'name') else ''}"] = pair.team_address
            info = reader.team(pair.team_address) or {}
            print(f"[i] uid {uid} -> 0x{pair.team_address:X} {info.get('name')!r}")

        seen_clubs: dict[int, list[str]] = {}

        with open_process(pid) as proc:
            base = find_module(proc, GAME_MODULE).base_address
            vt_team = base + TEAM_VT_RVA

            def team_of(address: int) -> tuple[int, str]:
                if not (0x10000 < address < 0x7FFFFFFFFFFF):
                    return 0, "?"
                if address not in team_names:
                    try:
                        info = reader.team(address) or {}
                    except Exception:  # noqa: BLE001
                        info = {}
                    team_names[address] = str(info.get("name") or "?")
                return u32(proc, address + 0x0C), team_names[address]

            for label, address in teams.items():
                persons = squad_persons(reader, address)
                print(f"\n=== {label}  0x{address:X}  阵容 {len(persons)} 人 ===")
                for person in persons:
                    uid = u32(proc, person + 0x08)
                    try:
                        name = str(reader.fm_string_at(person + 0x40) or "?")
                    except Exception:  # noqa: BLE001
                        name = "?"
                    hits: list[str] = []
                    blob = read_process_memory(proc, person, PERSON_SCAN) or b""
                    for offset in range(0, len(blob) - 8, 8):
                        value = struct.unpack_from("<Q", blob, offset)[0]
                        if not (0x10000 < value < 0x7FFFFFFFFFFF):
                            continue
                        head = read_process_memory(proc, value, 8)
                        if not head or struct.unpack("<Q", head)[0] != vt_team:
                            continue
                        club_uid, club_name = team_of(value)
                        seen_clubs.setdefault(club_uid, []).append(
                            f"{label.split()[0]}:{name}"
                        )
                        hits.append(f"+0x{offset:03X}={club_uid} {club_name}")
                    print(f"  {uid:>8} {name:<28} " + " | ".join(hits))

        print("\n=== 诊断日志出现的俱乐部 uid 能否在本场找到 ===")
        for uid in sorted(KNOWN):
            who = seen_clubs.get(uid, [])
            mark = "命中" if who else "**缺失**"
            sample = ", ".join(who[:4]) + (" ..." if len(who) > 4 else "")
            print(f"  {uid:>10}  {mark}  {sample}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
