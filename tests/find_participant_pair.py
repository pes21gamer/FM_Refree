"""成对搜索：找出同一条函数里先后写 +0x240 和 +0x248 的位置。

`+0x240 / +0x248` 是在调用方写进事件结构体的。只搜单个偏移命中太多
（0x240 这个立即数到处都是），所以改成「在 0x60 字节范围内同时出现
写 0x240 和写 0x248 的 `mov [reg+disp32], reg64`」来配对。
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "engine")

import capstone  # noqa: E402

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

PAIR_WINDOW = 0x60


def mov_disp32_stores(image: bytes, target: int) -> list[tuple[int, int, int]]:
    """返回 [(指令起点, modrm, rex)]，只认 `[REX.W] 89 /r` + mod=10。"""
    disp = struct.pack("<I", target)
    found = []
    start = 0
    while True:
        position = image.find(disp, start)
        if position < 0:
            break
        start = position + 1
        if position < 3:
            continue
        rex, opcode, modrm = image[position - 3], image[position - 2], image[position - 1]
        if opcode != 0x89 or not (0x48 <= rex <= 0x4F):
            continue
        if (modrm & 0xC0) != 0x80:
            continue
        # rm 字段不能是 rsp/r12（那要带 SIB，长度就对不上，说明不是这条指令）
        if (modrm & 0x07) == 0x04:
            continue
        found.append((position - 3, modrm, rex))
    return found


def main() -> int:
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        base = module.base_address
        image = read_process_memory(process, base, module.size) or b""

    first = mov_disp32_stores(image, 0x240)
    second = mov_disp32_stores(image, 0x248)
    print(f"写 +0x240 的候选 {len(first)} 处，写 +0x248 的候选 {len(second)} 处")

    pairs = []
    for offset_a, modrm_a, rex_a in first:
        for offset_b, modrm_b, rex_b in second:
            distance = offset_b - offset_a
            if 0 < distance <= PAIR_WINDOW:
                pairs.append((offset_a, offset_b))
    print(f"成对命中 {len(pairs)} 处")

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for offset_a, offset_b in pairs[:6]:
        begin = max(0, offset_a - 0x60)
        print(f"\n=== 配对：写 +0x240 @ rva 0x{offset_a:X}，写 +0x248 @ rva 0x{offset_b:X}")
        for instruction in md.disasm(image[begin:offset_b + 0x20], base + begin):
            marks = ""
            if instruction.address == base + offset_a:
                marks = "   <<<< +0x240"
            elif instruction.address == base + offset_b:
                marks = "   <<<< +0x248"
            print(f"  +0x{instruction.address - base:08X}  "
                  f"{instruction.bytes.hex(' '):<30} {instruction.mnemonic} {instruction.op_str}{marks}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
