"""逐事件打印：这次判罚是谁犯规、牌值是多少。

这是「看比赛对数据」用的探针。挂只读模式（目标队写 0），所以**不会改任何判罚**，
只把每次调用记下来：

    python tests/probe_events.py --team-id 679 --seconds 600

每条输出：

    #012 19:02:11 type=123 a=2 b=2 写入=0  A[679 曼城] B[1556 沃克索谱镇]

对着比赛结束后的技术统计看，就能定下三件事：
1. `type` 里哪些是「判罚事件」（118~127 这一段）；
2. `a` / `b` 到底是什么（牌值？还是犯规类型？）；
3. 犯规方是 A 还是 B（`--side` 的默认值对不对）。
"""
from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from referee_layout import LAYOUTS  # noqa: E402
from referee_target_hook import (  # noqa: E402
    RING_ENTRY, RING_OFFSET, RING_SLOTS, TABLE_OFFSET, TABLE_SIZE,
    TBL_RING_INDEX, TBL_SEQUENCE, TargetRefereeHook,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

TEAM_UID_OFFSET = 0x0C
MIN_VALID_POINTER = 0x100000


class Names:
    """球队指针 → (uid, 名字)。读不出来就退回 uid，绝不因为读失败中断。"""

    def __init__(self, reader, process) -> None:
        self.reader = reader
        self.process = process
        self.cache: dict[int, tuple[int, str]] = {}

    def of(self, address: int) -> tuple[int, str]:
        if not address or address < MIN_VALID_POINTER:
            return 0, "—"
        if address in self.cache:
            return self.cache[address]
        uid = 0
        head = read_process_memory(self.process, address + TEAM_UID_OFFSET, 4)
        if head and len(head) == 4:
            uid = struct.unpack("<I", head)[0]
        name = ""
        try:
            info = self.reader.team(address) or {}
            name = str(info.get("name") or "")
        except Exception:  # noqa: BLE001
            name = ""
        if not name:
            name = f"uid {uid}" if uid else "—"
        self.cache[address] = (uid, name)
        return uid, name


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--team-id", type=int, default=0, help="目标球队 uid（只用来显示）")
    parser.add_argument("--seconds", type=float, default=600.0)
    parser.add_argument("--side", type=int, default=1, choices=(0, 1))
    args = parser.parse_args()

    pid, _path, game_layout = select_process_layout()
    layout = LAYOUTS.get(str(getattr(game_layout, "key", "")).lower())
    if layout is None:
        print("当前 FM 版本不支持")
        return 1

    with open_supported_reader() as (_a, _b, _c, reader):
        team_addr = club_addr = 0
        team_uid = args.team_id
        if args.team_id:
            pair = resolve_team_club(reader, team_id=args.team_id)
            team_addr, club_addr = pair.team_address, pair.club_address
            info = reader.team(team_addr) or {}
            team_uid = int(info.get("id") or args.team_id)
            print(f"目标：uid {team_uid} {info.get('name') or '?'} "
                  f"team=0x{team_addr:X} club=0x{club_addr:X}")
        else:
            print("没给 --team-id，只做观测（不改判罚）")

        hook = TargetRefereeHook()
        status = hook.apply(
            1, team_addr, club_addr, layout=layout, learn=False,
            side=args.side, team_uid=team_uid,
        )
        if status.get("error"):
            print(f"[x] 安装失败：{status['error']}")
            return 1
        cave = hook.cave
        print(f"已挂上（只读）。cave=0x{cave:X}，测 {args.seconds:.0f} 秒，Ctrl+C 可提前结束。\n")

        types: dict[int, int] = {}
        carded = 0
        index_seen = -1
        try:
            with open_process(pid) as process:
                names = Names(reader, process)
                deadline = time.monotonic() + args.seconds
                while time.monotonic() < deadline:
                    row = read_process_memory(process, cave + TABLE_OFFSET, TABLE_SIZE)
                    if not row or len(row) < TABLE_SIZE:
                        time.sleep(0.2)
                        continue
                    index = struct.unpack_from("<I", row, TBL_RING_INDEX)[0]
                    sequence = struct.unpack_from("<Q", row, TBL_SEQUENCE)[0]
                    if index != index_seen:
                        ring = read_process_memory(
                            process, cave + RING_OFFSET, RING_SLOTS * RING_ENTRY)
                        if ring:
                            if index_seen < 0:
                                slots = [index]
                            else:
                                delta = (index - index_seen) % RING_SLOTS
                                if delta == 0 or delta > RING_SLOTS:
                                    delta = 1
                                slots = [
                                    (index - delta + 1 + step) % RING_SLOTS
                                    for step in range(delta)
                                ]
                            for slot in slots:
                                base = slot * RING_ENTRY
                                primary = struct.unpack_from("<I", ring, base + 0x08)[0]
                                secondary = struct.unpack_from("<I", ring, base + 0x0C)[0]
                                applied = struct.unpack_from("<I", ring, base + 0x10)[0]
                                kind = struct.unpack_from("<I", ring, base + 0x14)[0]
                                team_a = struct.unpack_from("<Q", ring, base + 0x20)[0]
                                team_b = struct.unpack_from("<Q", ring, base + 0x28)[0]
                                uid_a, name_a = names.of(team_a)
                                uid_b, name_b = names.of(team_b)
                                types[kind] = types.get(kind, 0) + 1
                                if primary or secondary:
                                    carded += 1
                                print(f"#{sequence:03d} {time.strftime('%H:%M:%S')} "
                                      f"type={kind:<4} a={primary} b={secondary} "
                                      f"写入={applied}  A[{uid_a} {name_a}] "
                                      f"B[{uid_b} {name_b}]", flush=True)
                        index_seen = index
                    time.sleep(0.1)
        except KeyboardInterrupt:
            print("\n[手动结束]")
        finally:
            hook.uninstall()

    print("\n=== 汇总 ===")
    print(f"判罚函数调用 {sum(types.values())} 次，其中 a/b 有非 0 的 {carded} 次")
    print("类型分布：", ", ".join(f"{k}×{v}" for k, v in sorted(types.items())))
    print("已卸载。把这份打印和比赛的技术统计对一下，就能定 a/b 的含义。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
