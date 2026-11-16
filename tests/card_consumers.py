"""找「读牌值」的代码：`cmp byte [obj+偏移], 3` + `setae`。

为什么找读而不找写
------------------
模块里写 `+0x260/+0x261` 的 58 处全是计数器，真人比赛一次都不触发 ——
说明 FM27 真人比赛把牌存到了**别的地方**。但「判断这是不是红牌」
这一段判断逻辑本身还在，它的形状是：

    cmp byte ptr [rax + 0x260], 3
    setae al

这个特征组合在 390MB 代码里应该只有个位数。把所有这种点列出来，
每个 `disp` 就是一个「牌值字段」候选偏移 —— 真凶必然在其中。

用法::

    python tests\\card_consumers.py
    python tests\\card_consumers.py --near 0xD5F01
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402
from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

CHUNK = 16 * 1024 * 1024
SETCC_AE = {0x93, 0x97}      # setae / seta
SETCC_CMP = {0x93: "setae", 0x97: "seta"}


def main() -> int:
    parser = argparse.ArgumentParser(description="找读牌值的代码点")
    parser.add_argument("--imm", default="2,3")
    parser.add_argument("--max-disp", type=lambda s: int(s, 0), default=0x4000)
    parser.add_argument("--near", type=lambda s: int(s, 0), default=None)
    args = parser.parse_args()
    imms = {int(x) for x in args.imm.split(",")}

    pid, _p, layout = select_process_layout()
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    rows: list[tuple[int, int, int, str]] = []
    with open_process(pid) as proc:
        mod = find_module(proc, layout.module_name)
        base, size = mod.base_address, mod.size
        print(f"模块 {layout.module_name} 0x{base:X}  {size / 2**20:.0f}MB")
        off = 0
        while off < size:
            n = min(CHUNK, size - off)
            blob = read_process_memory(proc, base + off, n)
            off += n
            if not blob:
                continue
            i = 0
            while True:
                k = blob.find(b"\x80", i)
                if k < 0:
                    break
                i = k + 1
                if k + 7 >= len(blob):
                    continue
                m = blob[k + 1]
                if not (0xB8 <= m <= 0xBF):
                    continue
                disp = struct.unpack_from("<I", blob, k + 2)[0]
                imm = blob[k + 6]
                if imm not in imms or disp > args.max_disp:
                    continue
                code = blob[k:k + 24]
                insns = list(md.disasm(code, base + off - n + k))
                if not insns or insns[0].mnemonic != "cmp":
                    continue
                tail = []
                for ins in insns[1:4]:
                    tail.append(f"{ins.mnemonic} {ins.op_str}".strip())
                    if ins.mnemonic.startswith("set") or ins.mnemonic.startswith("j"):
                        break
                else:
                    continue
                joined = " | ".join(tail)
                mark = ""
                if insns[1].mnemonic in ("setae", "seta"):
                    mark = "  <<< 牌值判定"
                rows.append((disp, imm, base + off - n + k - base, f"cmp byte ptr [...] , {imm}"
                             + "  ->  " + joined + mark))

    hits = [r for r in rows if "牌值判定" in r[3]]
    print(f"\n全部 cmp byte [reg+disp], {imms} 命中 {len(rows)} 处")
    print(f"其中紧跟 setae/seta 的 {len(hits)} 处：\n")
    for disp, imm, rva, text in sorted(hits):
        flag = ""
        if args.near is not None and abs(rva - args.near) < 0x40:
            flag = "   *** 已知点"
        print(f"  disp=0x{disp:04X} imm={imm}  rva=0x{rva:08X}  {text}{flag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
