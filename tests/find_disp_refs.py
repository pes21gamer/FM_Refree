"""在 game_plugin.dll 里搜「写 +0xB58 / +0xB59 / +0xB5A」的指令。

背景
----
MATCH_PLAYER::simatch（每名球员的比赛对象，步长 0x1E60）里
+0x0B58 / +0x0B59 是一对相邻字节，稀疏程度很像「牌 / 犯规」。
如果真人比赛真的把牌写在这里，那么模块里应该存在
`mov byte [reg+0xB58], r8` 这条指令。
找到它就等于找到了「做出判罚」的那行原生代码。

用法::

    python tests\\find_disp_refs.py 0xB58 0xB59 0xB5A
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402
from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

CHUNK = 16 * 1024 * 1024


def scan(disps: list[int]) -> None:
    pid, _, layout = select_process_layout()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    with open_process(pid) as proc:
        mod = find_module(proc, layout.module_name)
        base, size = mod.base_address, mod.size
        print(f"模块 {layout.module_name} 0x{base:X}  {size / 2**20:.0f}MB")

        patterns = {}
        for d in disps:
            patterns[struct.pack("<I", d)] = d

        found: dict[int, list[str]] = {d: [] for d in disps}
        off = 0
        while off < size:
            n = min(CHUNK, size - off)
            blob = read_process_memory(proc, base + off, n)
            off += n
            if not blob:
                continue
            for pat, disp in patterns.items():
                s = 0
                while True:
                    h = blob.find(pat, s)
                    if h < 0:
                        break
                    s = h + 1
                    # disp32 从 h 开始，指令结束于 h+4
                    for start in (h - 4, h - 3, h - 2):
                        if start < 0:
                            continue
                        code = blob[start:h + 4]
                        if len(code) < 4:
                            continue
                        for insn in md.disasm(code, base + off - n + start):
                            if insn.address + insn.size != base + off - n + h + 4:
                                continue
                            if "ptr" not in insn.op_str:
                                continue
                            found[disp].append(
                                f"rva=0x{insn.address - base:08X}  {insn.mnemonic} {insn.op_str}")
                            break

        for d, lines in found.items():
            writes = [ln for ln in lines if ln.split()[1] in ("mov", "and", "or", "inc", "dec", "add", "sub", "xchg")]
            print(f"\n=== +0x{d:X} 共 {len(lines)} 处引用 ===")
            for ln in lines[:25]:
                print("   ", ln)


if __name__ == "__main__":
    args = [int(a, 0) for a in sys.argv[1:]] or [0xB58, 0xB59, 0xB5A]
    scan(args)
