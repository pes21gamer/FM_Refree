"""真机冒烟：装上 → 观察 → 卸载。

    python tests/live_smoke.py [秒数] [球队ID] [力度]

和正式版走的是同一套代码（不是另外写的探针），所以它通过 = 正式版这条
路径没问题。装上之后每秒打印一次计数，最后一定要确认：
  * 没崩（进程还在、CPU 还在动）
  * 卸载后入口 20 字节逐字节还原
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from referee_target_hook import TargetRefereeHook  # noqa: E402
from tools.database_index import resolve_team_club  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402


def main() -> int:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 30.0
    uid = int(sys.argv[2]) if len(sys.argv) > 2 else 679
    level = int(sys.argv[3]) if len(sys.argv) > 3 else 1

    pid, _path, game_layout = select_process_layout()
    with open_supported_reader() as (_p, _layout, _module, reader):
        pair = resolve_team_club(reader, team_id=uid)
        name = str((reader.team(pair.team_address) or {}).get("name") or "?")
    print(f"PID={pid} 目标 {uid} {name} team=0x{pair.team_address:X} 力度={level}")

    hook = TargetRefereeHook()
    status = hook.apply(level, pair.team_address, pair.club_address, learn=True)
    print("安装:", {k: status[k] for k in ("installed", "layout", "error", "participant_mode", "stack_ready")})
    if not status["installed"]:
        return 1
    entry = hook.hook
    original = hook.original
    try:
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            row = hook.status()
            snapshot = (
                row["observed"], row["cards"], row["punished"], row["suppressed"],
                row["learned_participants"], row["applied"], row["participant_mode"],
                row["stack_ready"], row["protected_exceptions"],
            )
            if snapshot != last:
                last = snapshot
                print(
                    f"  调用 {row['observed']:>4}  判罚 {row['cards']:>3}  "
                    f"加重 {row['punished']:>3}  免判 {row['suppressed']:>3}  "
                    f"已认出 {row['learned_participants']}  写入 {row['applied']}  "
                    f"取法 {row['participant_mode']}  偏移 "
                    f"{hex(row['participant_offset']) if row['participant_offset'] is not None else '—'}  "
                    f"栈{'ok' if row['stack_ready'] else '待'}"
                    f"{'  异常 ' + str(row['protected_exceptions']) if row['protected_exceptions'] else ''}"
                )
            if row["error"]:
                print("  错误:", row["error"])
            time.sleep(0.5)
        for event in hook.status()["events"][-6:]:
            print("  事件:", event)
    finally:
        hook.close()
        time.sleep(0.2)
        with open_process(pid) as process:
            now = read_process_memory(process, entry, len(original))
        restored = now == original
        print(f"卸载完成，入口字节{'已逐字节还原' if restored else '未还原（注意！）'}")
        print("  原始:", original.hex(" "))
        print("  现在:", (now or b"").hex(" "))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
