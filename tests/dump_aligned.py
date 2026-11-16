"""从函数真正起始处（int3 填充之后）对齐反汇编 FM27 主判罚函数。

用法：python tests/dump_aligned.py [向后字节数]
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from fmref_core import matches  # noqa: E402
from referee_layout import FM27, has_card_tail  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

md = Cs(CS_ARCH_X86, CS_MODE_64)


def find_func_start(image: bytes, hit: int, back: int = 0x600) -> int:
    """从 hit 往前找最后一段连续的 int3 / 0x00 填充，返回其后第一条指令地址。"""
    lo = max(0, hit - back)
    window = image[lo:hit]
    best = None
    run = 0
    for i, b in enumerate(window):
        if b in (0xCC, 0x00):
            run += 1
            if run >= 4:
                best = lo + i + 1
        else:
            run = 0
    return best if best is not None else hit


def main() -> int:
    length = int(sys.argv[1]) if len(sys.argv) > 1 else 0x200
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
    hits = matches(image, FM27.pattern)
    main_hit = [hit for hit in hits if has_card_tail(image, hit)][0]
    base = module.base_address
    start = find_func_start(image, main_hit)
    print(f"模块基址 0x{base:X}")
    print(f"主拷贝   +0x{main_hit:X} = 0x{base + main_hit:X}")
    print(f"函数起点 +0x{start:X} = 0x{base + start:X}   (距命中点 -0x{main_hit - start:X})")
    print(f"命中点原始字节: {image[main_hit:main_hit + 20].hex(' ')}")
    print("-" * 78)
    code = image[start:main_hit + length]
    for ins in md.disasm(code, base + start):
        off = ins.address - base
        mark = "  <== 命中点" if off == main_hit else ""
        print(f"  +0x{off:08X}  {ins.bytes.hex(' '):<28} {ins.mnemonic:<8} {ins.op_str}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
