"""真机只读验证：装上 hook（诊断模式），观察判罚事件，核对偏移链。

诊断模式不启动学习器，因此绝不会改动任何判罚——纯观测。
"""

import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine")); sys.path.insert(0, str(ROOT))

from fm_collector.win32 import open_process, read_process_memory
from referee_target_hook import (
    TBL_CONTEXT, TBL_PARTICIPANT_A, TBL_PARTICIPANT_B, TBL_SEQUENCE,
    TBL_LAST_PRIMARY, TBL_LAST_SECONDARY, TABLE_OFFSET, TargetRefereeHook,
)
from tools.database_index import resolve_team_club
from tools.preview_cup_odds import open_supported_reader

seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 20.0
uid = int(sys.argv[2]) if len(sys.argv) > 2 else 679

hook = TargetRefereeHook()
try:
    with open_supported_reader() as (path, layout, module, reader):
        pair = resolve_team_club(reader, team_id=uid)
        team_address = pair.team_address
        club_address = pair.club_address
        print(f"目标球队 uid={uid} team=0x{team_address:X} club=0x{club_address:X}")
        status = hook.apply(1, team_address, club_address, learn=False)
        print("安装:", {k: status[k] for k in ("installed", "layout", "error")})
        if not status["installed"]:
            raise SystemExit("安装失败")
        time.sleep(seconds)
        status = hook.status()
        print("观测:", {k: status[k] for k in (
            "observed", "punished", "suppressed", "protected_exceptions",
            "last_primary", "last_secondary", "learned_participants", "error")})

        with open_process(hook.pid) as process:
            row = read_process_memory(process, hook.cave + TABLE_OFFSET, 0xB0)
            ctx = struct.unpack_from("<Q", row, TBL_CONTEXT)[0]
            pa = struct.unpack_from("<Q", row, TBL_PARTICIPANT_A)[0]
            pb = struct.unpack_from("<Q", row, TBL_PARTICIPANT_B)[0]
            print(f"ctx=0x{ctx:X} participantA=0x{pa:X} participantB=0x{pb:X}")
            if ctx:
                block = read_process_memory(process, ctx, 0x2A0) or b""
                print("ctx+0x280..0x298:",
                      [hex(struct.unpack_from("<Q", block, o)[0])
                       for o in range(0x280, 0x298, 8)] if len(block) >= 0x298 else "读不到")
            for label, value in (("A", pa), ("B", pb)):
                if not value:
                    continue
                block = read_process_memory(process, value, 0x200) or b""
                if len(block) < 0xB0:
                    print(f"  participant {label}: 读不到")
                    continue
                team = struct.unpack_from("<Q", block, 0xA8)[0]
                print(f"  participant {label}: +0xA8 -> team 0x{team:X} "
                      f"{'<== 目标队！' if team == team_address else ''}")
                hits = [off for off in range(0, 0x200 - 8, 8)
                        if struct.unpack_from("<Q", block, off)[0] == team_address]
                print(f"      目标球队指针出现在偏移: {[hex(h) for h in hits]}")
finally:
    hook.close()
    print("已卸载:", hook.status()["installed"])
