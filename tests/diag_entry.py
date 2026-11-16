"""只读诊断：判罚入口现在到底是什么状态。

回答三个问题：
1. 特征码还能不能匹配到入口？入口 7 个字节长什么样？
2. 进程里有没有「本工具留下的补丁尾部特征」？有几处？每一处是真是假？
3. 有没有 E9 跳转指向一个带 MAGIC 的代码洞（= 某个实例留下的 hook）？

不写任何内存，纯 read。
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "engine")

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

import referee_target_hook as hook_mod  # noqa: E402
from fmref_core import matches  # noqa: E402
from referee_layout import FM27, LAYOUTS, has_card_tail  # noqa: E402


def main() -> int:
    pid, _path, _layout = select_process_layout()
    print(f"pid = {pid}")
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        if not module:
            print("game_plugin.dll 没加载")
            return 1
        base = module.base_address
        image = read_process_memory(process, base, module.size) or b""
        print(f"game_plugin.dll base=0x{base:X} size=0x{module.size:X} 读到 {len(image)} 字节")

        print("\n=== 1. 特征码 ===")
        for layout in LAYOUTS.values():
            hits = matches(image, layout.pattern)
            entry = hits[0] + layout.entry_shift if hits else -1
            print(f"[{layout.key}] 命中 {len(hits)} 处 {[hex(h) for h in hits[:5]]}")
            if entry >= 0:
                raw = image[entry:entry + 12]
                print(f"  入口 rva=0x{entry:X} 字节={raw.hex(' ')}")
                print(f"  期望      ={layout.original_bytes.hex(' ')}  一致={raw[:7] == layout.original_bytes}")
                print(f"  首字节 0x{raw[0]:02X} {'← 已被打补丁(E9)' if raw[0] == 0xE9 else ''}")
            for hit in hits:
                e = hit + layout.entry_shift
                print(f"    hit rva=0x{hit:X} entry=0x{e:X} has_card_tail={has_card_tail(image, e)}")

        print("\n=== 2. 补丁尾部特征 ===")
        for layout in LAYOUTS.values():
            tail = layout.patch_tail
            positions, start = [], 0
            while True:
                pos = image.find(tail, start)
                if pos < 0:
                    break
                positions.append(pos)
                start = pos + 1
            print(f"[{layout.key}] {tail.hex(' ')} → {len(positions)} 处")
            for pos in positions[:10]:
                hook_rva = pos - 5
                raw = image[hook_rva:hook_rva + 12] if hook_rva >= 0 else b""
                ok = bool(raw) and raw[0] == 0xE9
                cave = 0
                if ok:
                    cave = base + hook_rva + 5 + struct.unpack_from("<i", raw, 1)[0]
                print(f"   @0x{pos:X} → hook=0x{hook_rva:X} 首字节=0x{raw[0]:02X} "
                      f"{'真补丁' if ok else '假的（不是 E9）'} cave=0x{cave:X}")

        print("\n=== 3. 全模块扫 E9 → 代码洞 ===")
        found = 0
        for offset in range(0, len(image) - 5):
            if image[offset] != 0xE9:
                continue
            target = base + offset + 5 + struct.unpack_from("<i", image, offset + 1)[0]
            if not (0x10000 <= target <= 0x7FFFFFFFFFFF):
                continue
            head = read_process_memory(process, target + hook_mod.TABLE_OFFSET,
                                       hook_mod.TABLE_SIZE)
            if not head or len(head) < hook_mod.TABLE_SIZE:
                continue
            if struct.unpack_from("<Q", head, hook_mod.TBL_MAGIC)[0] != hook_mod.MAGIC:
                continue
            found += 1
            team = struct.unpack_from("<Q", head, hook_mod.TBL_TEAM)[0]
            level = struct.unpack_from("<I", head, hook_mod.TBL_LEVEL)[0]
            seq = struct.unpack_from("<Q", head, hook_mod.TBL_SEQUENCE)[0]
            print(f"   hook rva=0x{offset:X} → cave=0x{target:X} 队=0x{team:X} "
                  f"力度={level} 调用={seq}")
        if not found:
            print("   一个都没有（说明进程里没有活着的本工具 hook）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
