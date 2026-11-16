"""精确列出 game_plugin.dll 里对 [对象+0x260] / [+0x261] / [+0x262] 的字节访问。

为什么要重写
------------
第一版从 disp32 起点往回 1..9 字节逐个试反汇编，取第一个「凑巧成立」的解读，
结果把

    80 b8 60 02 00 00 03   cmp byte ptr [rax+0x260], 3

读成了从 0xB8 起算的

    b8 60 02 00 00         mov eax, 0x260

——两个都是合法的 x86 解码，但只有前者是真指令。这类假解在 390MB 里会污染
整张表。本版改成**按指令模板精确匹配**：disp32 前面必须是真正的 opcode+modrm，
且 modrm 的 mod 必须为 10（disp32），rm 不能是 rsp(4)/rbp(5)（栈帧，与结构体无关）。

模板（disp32 都等于目标偏移）
    cmp  byte [r+disp], imm8     80 /7   -> 80 modrm(0xB8..0xBF) disp32 imm8
    test byte [r+disp], imm8     F6 /0   -> F6 modrm(0x80..0x87) disp32 imm8
    mov  r8,  [r+disp]           8A /r   -> 8A modrm(0x80..0xBF) disp32
    mov  [r+disp], r8            88 /r   -> 88 modrm(0x80..0xBF) disp32
    movzx r32, byte [r+disp]     0F B6   -> 0F B6 modrm(0x80..0xBF) disp32
    mov  r32, [r+disp]           8B /r   -> 8B modrm(0x80..0xBF) disp32
    or/add/sub/xor byte [r+d],r8 2x/0x/2x/3x
    inc/dec byte [r+disp]        FE /0 /1

纯离线读 DLL 文件。
"""
from __future__ import annotations

import argparse
import struct
import sys
from collections import Counter
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

from dll_static import Dll  # noqa: E402

md = Cs(CS_ARCH_X86, CS_MODE_64)

# opcode -> (名称, 是否需要 imm8 尾巴, 是读还是写)
BYTE_OPS = {
    0x80: ("grp1-imm8", True),
    0x88: ("mov-r8->mem", False),
    0x8A: ("mov-mem->r8", False),
    0xF6: ("grp3-imm8", True),
    0xFE: ("grp4", False),
    0x2A: None, 0x2B: None,
}

REG_NAMES = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]


def decode_at(d: Dll, va: int, off: int, size: int, base: int) -> str:
    blob = d.read(va + off - 0x20, 0x40)
    if len(blob) < 0x30:
        return ""
    ins = list(md.disasm(blob[0x20:0x20 + 16], base + va + off, count=1))
    if not ins:
        return ""
    i = ins[0]
    return f"{i.mnemonic} {i.op_str}"


def scan(d: Dll, disp: int) -> list[dict]:
    pat = struct.pack("<I", disp)
    want = "0x%x" % disp
    rows: list[dict] = []
    for sec, va, vs in d.text_ranges():
        # .00cfg 也可能承载真实代码（判罚主拷贝就在 0x6879A3E，超过 .ecode 范围）
        if sec not in (".ecode", ".xcode", ".xtext", ".text", ".00cfg", ".shared"):
            continue
        buf = d.read(va, vs)
        if not buf:
            continue
        i = 0
        while True:
            pos = buf.find(pat, i)
            if pos < 0:
                break
            i = pos + 1
            if pos < 3:
                continue
            modrm = buf[pos - 1]
            if not (modrm & 0xC0 == 0x80):        # mod = 10 -> disp32
                continue
            rm = modrm & 7
            if rm in (4, 5):                      # rsp/rbp 栈帧，跳过
                continue
            op = buf[pos - 2]
            shift = 2
            # 优先按「带 REX 前缀」解读：40 88 a9 60 02 00 00 = mov [rcx+0x260], bpl
            if buf[pos - 3] >= 0x40 and buf[pos - 3] <= 0x4F:
                op = buf[pos - 3 + 1] if False else buf[pos - 2]
                shift = 3
                rex_ok = True
            else:
                rex_ok = False

            kind = None
            if op == 0x80 and (modrm >> 3) & 7 == 7:
                kind = "cmp-byte"
            elif op == 0xF6 and (modrm >> 3) & 7 == 0:
                kind = "test-byte"
            elif op == 0x8A:
                kind = "load-byte"
            elif op == 0x88:
                kind = "store-byte"
            elif op == 0x8B:
                kind = "load-dword"
            elif op == 0x89:
                kind = "store-dword"
            elif op == 0xFE and (modrm >> 3) & 7 in (0, 1):
                kind = "incdec-byte"
            elif op == 0xB6 and shift == 3 and buf[pos - 4] == 0x0F:
                kind = "movzx-byte"
                shift = 4
            if kind is None:
                continue

            start = pos - shift
            got = list(md.disasm(buf[start:start + 16], d.base + va + start, count=1))
            if not got:
                continue
            ins = got[0]
            if want not in ins.op_str:
                continue
            if ins.address + ins.size != d.base + va + pos + 4:
                # cmp 带 imm8 尾巴时正常；其余必须正好结束
                if not (kind in ("cmp-byte", "test-byte")
                        and ins.address + ins.size == d.base + va + pos + 5):
                    continue
            rows.append({
                "sec": sec, "rva": va + start, "mn": ins.mnemonic,
                "ops": ins.op_str, "kind": kind,
                "bytes": ins.bytes.hex(" "),
                "reg": REG_NAMES[rm],
            })
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="260,261")
    ap.add_argument("--kind", default="")
    args = ap.parse_args()
    d = Dll()
    print(f"ImageBase=0x{d.base:X}  {d.path.name}  {len(d.data)/1e6:.0f}MB")

    for dh in args.only.split(","):
        disp = int(dh, 16)
        rows = scan(d, disp)
        if args.kind:
            want = set(args.kind.split(","))
            rows = [r for r in rows if r["kind"] in want]
        print(f"\n===== [对象+0x{disp:X}]  {len(rows)} 处 =====")
        print("   类型:", dict(Counter(r["kind"] for r in rows)))
        for r in sorted(rows, key=lambda r: r["rva"]):
            print(f"   rva=0x{r['rva']:09X}  {r['mn']:<7} {r['ops']:<40} [{r['kind']}] {r['bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
