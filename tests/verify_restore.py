"""验证「装上 → 卸载 → 原始字节原样恢复」这条链路。"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine")); sys.path.insert(0, str(ROOT))

from fm_collector.win32 import find_module, open_process, read_process_memory
from referee_target_hook import TargetRefereeHook
from tools.database_index import resolve_team_club
from tools.initial_data_audit import GAME_PLUGIN
from tools.preview_cup_odds import open_supported_reader

with open_supported_reader() as (_p, _l, _m, reader):
    pair = resolve_team_club(reader, team_id=679)

hook = TargetRefereeHook()
pid = 0
address = 0
try:
    status = hook.apply(1, pair.team_address, pair.club_address, learn=False)
    assert status["installed"], status
    pid, address = hook.pid, hook.hook
    with open_process(pid) as process:
        patched = read_process_memory(process, address, 24)
    print("已安装，入口处字节:", patched[:12].hex(" "))
    assert patched[0] == 0xE9, "入口没有被打成跳转"
finally:
    hook.close()

with open_process(pid) as process:
    restored = read_process_memory(process, address, 24)
print("卸载后，入口处字节:", restored[:12].hex(" "))
from referee_layout import FM27
expected = bytes(b if b is not None else 0 for b in FM27.pattern)
if restored[:FM27.original_size] == expected:
    print("[ok] 原始字节已原样恢复")
else:
    print("[x] 原始字节没有恢复！期望:", expected.hex(" "))
    raise SystemExit(1)
