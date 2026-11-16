"""只读探针：把 FM27 判罚入口前后的真实机器码反汇编出来。

用途：确认
  1. 判罚入口（主拷贝）在哪、前面 0x200 字节长什么样（牌值是哪个参数、从哪来）；
  2. 入口之后那段「读 +0x260 / 比 +0x261」的消费代码长什么样；
  3. 另一个「通用拷贝」和主拷贝差在哪，为什么挂它会没反应。

只读，不写任何内存。
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from referee_layout import FM27, layout_for  # noqa: E402
from fmref_core import matches  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False


def show(image: bytes, base: int, start: int, length: int, title: str) -> None:
    print(f"\n===== {title} (0x{base + start:X}) =====")
    code = image[start:start + length]
    for ins in md.disasm(code, base + start):
        print(f"  {ins.address:016X}  {ins.bytes.hex(' '):<28} {ins.mnemonic:<8} {ins.op_str}")


def main() -> int:
    pid, path, game_layout = select_process_layout()
    print(f"PID={pid}  {path}  布局={getattr(game_layout, 'key', '?')}")
    layout = LAYOUTS_KEY = layout_for(str(getattr(game_layout, "key", "")).lower())
    if layout is None:
        print("这个版本没有判罚布局")
        return 1
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        if not module:
            print("game_plugin.dll 未加载")
            return 1
        print(f"game_plugin.dll base=0x{module.base_address:X} size=0x{module.size:X}")
        image = read_process_memory(process, module.base_address, module.size) or b""
    print(f"读到 {len(image)} 字节")

    hits = matches(image, layout.pattern)
    print(f"\n特征码命中 {len(hits)} 处：")
    for hit in hits:
        tail = image[hit:hit + layout.original_size].hex(" ")
        print(f"  +0x{hit:X}  入口字节: {tail}")

    for index, hit in enumerate(hits):
        show(image, module.base_address, max(0, hit - 0x100), 0x100, f"命中{index} 前 0x100")
        show(image, module.base_address, hit, 0x140, f"命中{index} 之后 0x140")

    # 主拷贝判定
    from referee_layout import has_card_tail

    for index, hit in enumerate(hits):
        print(f"命中{index} +0x{hit:X} has_card_tail={has_card_tail(image, hit)}")

    # 找「读 [r??+0x260] 和 [+0x261] 比较」的所有位置，看有几个消费点
    print("\n===== 全模块里读 +0x260 的 movzx 位置（前 20 个）=====")
    count = 0
    position = 0
    needle = b"\x60\x02\x00\x00"
    while count < 20:
        position = image.find(b"\x0F\xB6", position + 1)
        if position < 0:
            break
        if image[position + 3:position + 7] != needle:
            continue
        ins = next(md.disasm(image[position:position + 12], module.base_address + position), None)
        if ins:
            print(f"  +0x{position:X} {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
            count += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
