"""列出 game_plugin.dll 里所有访问结构体 +0x260 / +0x261 / +0x262 的指令。

背景
----
hook 已确认判罚主拷贝在 `+0x6879A30`：

    mov qword [rcx+0x240], r9      ; 参与方 A
    mov qword [rcx+0x248], r14     ; 参与方 B
    mov byte  [rcx+0x262], r11b    ; 类型（补丁点）
    mov byte  [rcx+0x260], bpl     ; 主判罚字节
    mov byte  [rcx+0x261], sil     ; 次判罚字节

但「谁**读**这两个字节并把它们变成比赛里的牌」还没逆完（README 的未决项）。
本脚本把全模块里引用这三个偏移的指令全部列出来，按「读 / 写」分类，
再按所在函数聚簇，用来定位真正的消费端。

纯离线读 DLL 文件。
"""
from __future__ import annotations

import argparse
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

from dll_static import Dll  # noqa: E402

md = Cs(CS_ARCH_X86, CS_MODE_64)


def classify(mn: str, ops: str) -> str:
    """把指令归成 读/写/其他。"""
    mem = "[r" in ops or "[e" in ops
    if not mem:
        return "其他"
    lhs = ops.split(",")[0].strip()
    lhs_is_mem = lhs.startswith("[")
    if mn in ("cmp", "test"):
        return "读(判定)"
    if mn == "movzx" or mn == "movsx":
        return "读(取字节)"
    if mn == "mov":
        return "写" if lhs_is_mem else "读(装载)"
    if mn in ("add", "sub", "inc", "dec", "or", "and", "xor", "mov"):
        return "写(算术)" if lhs_is_mem else "读"
    return "其他"


def scan(d: Dll, disp: int):
    pat = struct.pack("<I", disp)
    want = "0x%x" % disp
    rows = []
    for name, va, vs in d.text_ranges():
        buf = d.read(va, vs)
        if not buf:
            continue
        i = 0
        while True:
            pos = buf.find(pat, i)
            if pos < 0:
                break
            i = pos + 1
            for back in range(1, 10):
                s = pos - back
                if s < 0:
                    break
                got = list(md.disasm(buf[s:pos + 4], d.base + va + s, count=1))
                if not got:
                    continue
                ins = got[0]
                if ins.address + ins.size != d.base + va + pos + 4:
                    continue
                if want not in ins.op_str:
                    continue
                rows.append({
                    "sec": name, "rva": va + s, "mn": ins.mnemonic,
                    "ops": ins.op_str, "kind": classify(ins.mnemonic, ins.op_str),
                    "bytes": ins.bytes.hex(" "),
                })
                break
            else:
                continue
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="260,261,262")
    args = ap.parse_args()
    d = Dll()
    print(f"ImageBase=0x{d.base:X}  {d.path.name}  {len(d.data)/1e6:.0f}MB")

    allrows = {}
    for dh in args.only.split(","):
        disp = int(dh, 16)
        rows = scan(d, disp)
        allrows[disp] = rows
        kinds = Counter(r["kind"] for r in rows)
        secs = Counter(r["sec"] for r in rows)
        print(f"\n===== +0x{disp:X}: {len(rows)} 处 =====")
        print("   类型:", dict(kinds))
        print("   段  :", dict(secs))
        for r in sorted(rows, key=lambda r: r["rva"]):
            print(f"   {r['sec']:8s} rva=0x{r['rva']:09X}  {r['mn']:<7} {r['ops']:<42} [{r['kind']}]  {r['bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
