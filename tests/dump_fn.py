"""把判罚入口所在的**整个函数**反汇编出来。

函数起点不去猜填充字节（那太容易踩到数据），而是**找谁 call 它**：
全模块扫 `E8 rel32`，落在入口前一段窗口里的调用目标就是函数起点。

用法：

    python tests/dump_fn.py                     # 自动定位 + 反汇编 0x600 字节
    python tests/dump_fn.py --length 0xA00
    python tests/dump_fn.py --around 0x6879A3E  # 指定入口地址
"""
from __future__ import annotations

import argparse
import struct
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
ENTRY_RVA = 0x6879A3E


def call_targets(image: bytes) -> list[tuple[int, int]]:
    """全模块扫 call rel32，返回 [(调用点, 目标)]。"""
    out: list[tuple[int, int]] = []
    for index in range(len(image) - 5):
        if image[index] != 0xE8:
            continue
        rel = struct.unpack_from("<i", image, index + 1)[0]
        target = index + 5 + rel
        if 0 < target < len(image):
            out.append((index, target))
    return out


def find_start(image: bytes, entry: int, window: int = 0x600) -> tuple[int, int]:
    """在 [entry-window, entry] 里找被 call 得最多的目标 —— 那就是函数起点。"""
    tally: dict[int, int] = {}
    for caller, target in call_targets(image):
        if entry - window <= target <= entry:
            tally[target] = tally.get(target, 0) + 1
    if not tally:
        return -1, 0
    best = max(tally.items(), key=lambda kv: (kv[1], kv[0]))
    return best[0], best[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--around", type=lambda s: int(s, 0), default=0)
    parser.add_argument("--length", type=lambda s: int(s, 0), default=0x600)
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""

    if args.around:
        target = args.around
    else:
        hits = matches(image, FM27.pattern)
        usable = [h for h in hits if has_card_tail(image, h)]
        if usable:
            target = usable[0] + FM27.entry_shift
        else:
            # 特征码没命中，通常是**本工具的 hook 已经装上**（入口被 E9 盖住了）。
            # 这时按真机标定的固定 RVA 走，并把被覆盖的 7 字节还原再反汇编。
            target = ENTRY_RVA
            print("[i] 特征码未命中（入口已挂钩），改用固定 RVA，并把入口字节还原")
            image = bytearray(image)
            image[target:target + len(FM27.original_bytes)] = FM27.original_bytes
            image = bytes(image)

    start, calls = find_start(image, target)
    if start < 0:
        print("没找到函数起点（附近没有 call 指向它）")
        return 1
    print(f"入口 +0x{target:X}  函数起点 +0x{start:X}  被 {calls} 处 call  "
          f"（+0x{target - start:X} 字节处）\n")

    code = image[start:start + args.length]
    for ins in md.disasm(code, module.base_address + start):
        rva = ins.address - module.base_address
        mark = "  <== 命中点" if rva == target else ""
        print(f"  +0x{rva:08X}  {ins.bytes.hex(' '):<30} "
              f"{ins.mnemonic:<8} {ins.op_str}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
