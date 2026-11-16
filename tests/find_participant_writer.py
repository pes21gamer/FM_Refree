"""找出「谁往事件结构体 +0x240 / +0x248 写参与方」的那条指令。

这两个字段不在判罚函数里写，是在调用方写好的。找到写入点、往前反汇编，
就能看出 r9 / r14 分别来自哪条路径（谁铲的人、谁被铲），从而确定
哪个是犯规方、哪个是被犯规方。
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "engine")

import capstone  # noqa: E402

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

TARGETS = (0x240, 0x248, 0x280)


def main() -> int:
    span = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        base = module.base_address
        image = read_process_memory(process, base, module.size) or b""
    print(f"模块基址 0x{base:X}  大小 0x{module.size:X}  读到 {len(image)} 字节")

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    for target in TARGETS:
        disp = struct.pack("<I", target)
        hits = []
        start = 0
        while True:
            position = image.find(disp, start)
            if position < 0:
                break
            start = position + 1
            # 形如：[REX.W] opcode modrm disp32 —— opcode 在 position-2，
            # modrm 在 position-1，mod=10 (disp32)
            if position < 4:
                continue
            opcode = image[position - 2]
            modrm = image[position - 1]
            rex = image[position - 3]
            if opcode not in (0x89, 0x88, 0x8B, 0x8A, 0x0F):
                continue
            if (modrm & 0xC0) != 0x80:
                continue
            if not (0x40 <= rex <= 0x4F):
                continue
            hits.append(position - 3)
        print(f"\n########## 目标偏移 +0x{target:X}  候选写入点 {len(hits)} 处")
        for offset in hits[:8]:
            begin = max(0, offset - span * 4)
            blob = image[begin:offset + 24]
            print(f"--- 0x{base + offset:X} (rva 0x{offset:X}) ---")
            for instruction in md.disasm(blob, base + begin):
                mark = " <==" if instruction.address == base + offset else ""
                print(f"  +0x{instruction.address - base:08X}  "
                      f"{instruction.bytes.hex(' '):<28} {instruction.mnemonic} "
                      f"{instruction.op_str}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
