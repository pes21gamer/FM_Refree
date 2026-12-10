"""真机注入冒烟：装 -> 看状态 -> 切力度 -> 卸，并核对入口字节复原。

    python tests\\inject_smoke.py --team-id 679

不需要开比赛，但必须已经读档（数据库根要能定位）。跑完不会留下任何改动。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from referee_layout import LAYOUTS, find_entry  # noqa: E402
from referee_squad import squad_persons  # noqa: E402
from referee_target_hook import LEVEL_NAMES, TargetRefereeHook  # noqa: E402
from tools.database_index import resolve_team_club  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402


def locate_entry(pid: int, layout) -> tuple[int, int]:
    """返回 (模块基址, 判罚入口在模块内的偏移)。必须在安装前调用。"""
    referee = LAYOUTS.get(str(layout.key))
    if referee is None:
        return 0, -1
    with open_process(pid) as process:
        module = find_module(process, "game_plugin.dll")
        if not module:
            return 0, -1
        image = read_process_memory(process, module.base_address, module.size) or b""
    offset, _hits = find_entry(image, referee)
    if offset < 0:
        return int(module.base_address), -1
    return int(module.base_address), int(offset)


def read_entry(pid: int, base: int, offset: int, size: int = 7) -> bytes:
    if offset < 0:
        return b""
    with open_process(pid) as process:
        return read_process_memory(process, base + offset, size) or b""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--team-id", type=int, default=679)
    parser.add_argument("--level", type=int, default=1)
    args = parser.parse_args()

    pid, path, layout = select_process_layout()
    print(f"[i] pid={pid} 布局={layout.key}")

    base, offset = locate_entry(pid, layout)
    if offset < 0:
        print("[x] 没找到判罚入口（特征码 0 命中）。先确认没有残留的 hook：python referee_lab.py off")
        return 1
    before = read_entry(pid, base, offset)
    print(f"[i] 入口 RVA 0x{offset:X}  安装前字节 {before.hex(' ')}")

    with open_supported_reader((pid, path, layout)) as (_p, lay, _m, reader):
        pair = resolve_team_club(reader, team_id=args.team_id)
        name = ""
        try:
            name = str(reader.team(pair.team_address).get("name") or "")
        except Exception:  # noqa: BLE001
            pass
        squad = squad_persons(reader, pair.team_address)
        print(f"[i] 球队 {args.team_id} {name}  阵容 {len(squad)} 人")

        hook = TargetRefereeHook()
        status = hook.apply(
            args.level, pair.team_address, pair.club_address,
            learn=True, team_uid=args.team_id, squad=squad,
        )
        if status.get("error"):
            print(f"[x] 安装失败：{status['error']}")
            return 1
        print(f"[i] 已安装，力度 {args.level}={LEVEL_NAMES[args.level]}")
        for key in ("card_yellow", "card_red", "type_yellow", "type_red",
                    "squad_size", "key_a", "key_b", "side"):
            if key in status:
                print(f"    {key} = {status[key]}")

        installed = read_entry(pid, base, offset)
        hooked = installed[:1] == b"\xE9"
        print(f"[i] 安装后入口字节 {installed.hex(' ')}  "
              f"{'E9 跳转 ✓' if hooked else '没挂上 ✗'}")

        print(f"[i] 切力度 {args.level} -> 3")
        hook.set_level(3)
        st = hook.status()
        print(f"    status.card_yellow={st.get('card_yellow')} "
              f"status.card_red={st.get('card_red')}")

        hook.uninstall()
        restored = read_entry(pid, base, offset)
        same = restored == before
        print(f"[i] 卸载后入口字节 {restored.hex(' ')}  "
              f"{'已复原 ✓' if same else '没复原 ✗'}")
        print(f"[i] 卸载后状态 {hook.status().get('installed')}")

        ok = hooked and same
        print("[ok] 冒烟通过" if ok else "[x] 冒烟失败")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
