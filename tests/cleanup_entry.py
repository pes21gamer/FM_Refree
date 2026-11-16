"""清理：把进程里被打上补丁的判罚入口恢复成原始指令。

用于调试期间手工打了补丁、又没走正常卸载流程的情况。
"""

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine")); sys.path.insert(0, str(ROOT))

from fm_collector.win32 import find_module, open_process, read_process_memory
from fmref_core import write_bytes
from referee_layout import LAYOUTS
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout

pid, path, layout = select_process_layout()
with open_process(pid, write_memory=True) as process:
    module = find_module(process, GAME_PLUGIN)
    image = read_process_memory(process, module.base_address, module.size) or b""
    print(f"pid={pid} 模块基址=0x{module.base_address:X}")
    for key, referee in LAYOUTS.items():
        hits = []
        start = 0
        while True:
            position = image.find(referee.patch_tail, start)
            if position < 0:
                break
            hits.append(position)
            start = position + 1
        print(f"  {key}: 补丁尾部出现 {len(hits)} 处")
        for position in hits:
            hook = module.base_address + position - 5
            patch = read_process_memory(process, hook, referee.original_size)
            print(f"    0x{hook:X} 当前字节: {patch.hex(' ')}")
            if not patch or patch[0] != 0xE9:
                continue
            # 跳到代码洞，把原始字节写回去
            cave = hook + 5 + struct.unpack_from("<i", patch, 1)[0]
            cave_bytes = read_process_memory(process, cave, referee.original_size)
            if not cave_bytes or len(cave_bytes) != referee.original_size:
                print("      代码洞读不到原始字节，跳过")
                continue
            write_bytes(process, hook, cave_bytes)
            print(f"      已恢复为: {cave_bytes.hex(' ')}")
