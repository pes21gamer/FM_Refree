"""真机验证：装上 → 入口被占用时拒绝重复安装 → 卸载 → 字节还原。"""

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine")); sys.path.insert(0, str(ROOT))

from fm_collector.win32 import find_module, open_process, read_process_memory
from referee_layout import FM27, find_entry
from referee_target_hook import TargetRefereeHook
from tools.database_index import resolve_team_club
from tools.initial_data_audit import GAME_PLUGIN
from tools.preview_cup_odds import open_supported_reader

with open_supported_reader() as (_p, _l, _m, reader):
    pair = resolve_team_club(reader, team_id=679)

hook = TargetRefereeHook()
pid = address = 0
try:
    status = hook.apply(1, pair.team_address, pair.club_address, learn=False)
    print("1) 安装:", "installed=%s" % status["installed"], "error=%s" % status["error"])
    assert status["installed"], status
    pid, address = hook.pid, hook.hook

    with open_process(pid) as process:
        patched = read_process_memory(process, address, FM27.original_size)
    print("2) 入口字节:", patched.hex(" "), "→ 已是跳转:", patched[0] == 0xE9)
    assert patched[0] == 0xE9

    # 再装一次：应该被「入口已占用」挡住
    second = TargetRefereeHook()
    status2 = second.apply(1, pair.team_address, pair.club_address, learn=False)
    print("3) 重复安装被拒:", "installed=%s" % status2["installed"], "error=%s" % status2["error"])
    assert not status2["installed"], "第二个实例竟然装上了！"
    second.close()

    with open_process(pid) as process:
        still = read_process_memory(process, address, FM27.original_size)
    assert still[0] == 0xE9, "第二次安装把入口改坏了"
    print("   入口没被第二次安装弄坏 -- ok")
finally:
    hook.close()

with open_process(pid) as process:
    restored = read_process_memory(process, address, FM27.original_size)
# 期望值要用**真实**的原始字节（特征码里有通配字节，不能拿来合成）
plugin = Path("G:/SteamLibrary/steamapps/common/Football Manager 27/fm_Data/Plugins/x86_64/game_plugin.dll")
data = plugin.read_bytes()
offset, _hits = find_entry(data, FM27)
expected = data[offset:offset + FM27.original_size]
print("4) 卸载后:", restored.hex(" "))
print("   期望    :", expected.hex(" "))
assert restored == expected, "原始字节没有恢复"
print("   原始字节逐字节还原 -- ok")
print("全部通过")
