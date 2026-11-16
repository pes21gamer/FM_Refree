"""纯离线静态分析工具：直接读磁盘上的 game_plugin.dll，不碰进程。

提供：
  Dll.read(rva, n)           按 RVA 读字节（跨节自动处理）
  Dll.dis(rva, n)            从 RVA 反汇编 n 字节，地址显示为 ImageBase+RVA
  Dll.find_str(s)            找 ASCII/UTF-16 字符串所在 RVA
  Dll.xrefs(rva)             找指向该 RVA 的 RIP 相对 lea / mov 立即数
  Dll.cstr(rva)              读以 0 结尾的字符串

用法（交互）::

    python tests/dll_static.py dis 0x420CAE0 0x200
    python tests/dll_static.py str "Yellow Card"
    python tests/dll_static.py xref 0x4A12345
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

DLL = Path(r"G:\SteamLibrary\steamapps\common\Football Manager 27\fm_Data\Plugins\x86_64\game_plugin.dll")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


class Dll:
    def __init__(self, path: Path = DLL) -> None:
        self.path = path
        self.pe = pefile.PE(str(path), fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.data = path.read_bytes()
        self.sections = []
        for s in self.pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1")
            self.sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                                  s.SizeOfRawData, s.PointerToRawData))
        self.code = [(n, va, vs, rs, pr) for (n, va, vs, rs, pr) in self.sections
                     if "code" in n or "text" in n or n in (".ecode", ".xcode", ".xtext")]

    def off(self, rva: int) -> int | None:
        for _n, va, vs, rs, pr in self.sections:
            if va <= rva < va + max(vs, rs):
                delta = rva - va
                if delta >= rs:
                    return None
                return pr + delta
        return None

    def read(self, rva: int, n: int) -> bytes:
        o = self.off(rva)
        if o is None:
            return b""
        return self.data[o:o + n]

    def u32(self, rva: int) -> int:
        b = self.read(rva, 4)
        return struct.unpack("<I", b)[0] if len(b) == 4 else 0

    def u64(self, rva: int) -> int:
        b = self.read(rva, 8)
        return struct.unpack("<Q", b)[0] if len(b) == 8 else 0

    def cstr(self, rva: int, limit: int = 200) -> str:
        b = self.read(rva, limit)
        z = b.find(b"\x00")
        return b[:z if z >= 0 else limit].decode("latin-1", "replace")

    def dis(self, rva: int, n: int = 0x100, count: int = 0):
        out = []
        code = self.read(rva, n)
        gen = md.disasm(code, self.base + rva)
        for i, ins in enumerate(gen):
            if count and i >= count:
                break
            out.append(ins)
        return out

    def show(self, rva: int, n: int = 0x100) -> None:
        print(f"===== 0x{self.base + rva:X} (rva 0x{rva:X}) =====")
        for ins in self.dis(rva, n):
            print(f"  {ins.address:012X}  {ins.bytes.hex(' '):<24} {ins.mnemonic:<7} {ins.op_str}")

    # ---- 搜索 ----
    def find_str(self, text: str) -> list[int]:
        hits = []
        needle = text.encode("latin-1")
        start = 0
        while True:
            i = self.data.find(needle, start)
            if i < 0:
                break
            rva = self._off_to_rva(i)
            if rva is not None:
                hits.append(rva)
            start = i + 1
        return hits

    def _off_to_rva(self, off: int) -> int | None:
        for _n, va, _vs, rs, pr in self.sections:
            if pr <= off < pr + rs:
                return va + (off - pr)
        return None

    # FM27 真正的代码/数据大头在 .00cfg（310MB），.ecode 只是其中一小段
    CODE_SECS = (".ecode", ".xcode", ".xtext", ".text", ".00cfg", ".shared", ".data1")

    def text_ranges(self):
        for n, va, vs, _rs, _pr in self.sections:
            if n in self.CODE_SECS:
                yield n, va, vs

    _lea_re = re.compile(rb"\x48[\x89][\x05\x0d\x15\x1d\x85\x8d\x95\x9d]", re.S)

    def xrefs(self, target_rva: int, limit: int = 0) -> list[int]:
        """找 lea reg,[rip+disp32] / mov reg,[rip+disp32] 指向 target_rva 的位置。"""
        want = self.base + target_rva
        hits: list[int] = []
        for _name, va, vs in self.text_ranges():
            buf = self.read(va, vs)
            if not buf:
                continue
            for m in re.finditer(rb"\x48[\x89][\x05\x0d\x15\x1d\x85\x8d\x95\x9d]", buf):
                pos = m.start()
                if pos + 7 > len(buf):
                    continue
                disp = struct.unpack("<i", buf[pos + 3:pos + 7])[0]
                if (self.base + va + pos + 7 + disp) & 0xFFFFFFFFFFFF == want:
                    hits.append(va + pos)
                    if limit and len(hits) >= limit:
                        return hits
        return hits

    def func_start(self, rva: int, back: int = 0x400) -> int:
        """粗糙函数起点回溯：找最近的前置 CC/90 填充或 push rbp/mov 序言。"""
        start = max(0, rva - back)
        buf = self.read(start, rva - start)
        best = rva
        for i in range(len(buf) - 1, 1, -1):
            if buf[i - 1] in (0xCC, 0xC3) and buf[i] in (0x48, 0x40, 0x4C, 0x55, 0x53, 0x56, 0x57, 0x41):
                # 找填充之后的第一个非 CC/90
                j = i
                while j < len(buf) and buf[j] in (0xCC, 0x90, 0x00):
                    j += 1
                if j < len(buf):
                    best = start + j
                    break
        return best


def main() -> int:
    d = Dll()
    print(f"ImageBase=0x{d.base:X}  sections={len(d.sections)}  size={len(d.data)/1e6:.1f}MB")
    for name, va, vs, rs, pr in d.sections:
        print(f"  {name:<10} rva 0x{va:08X} vsize 0x{vs:X} raw 0x{rs:X}")
    if len(sys.argv) < 2:
        return 0
    cmd = sys.argv[1]
    if cmd == "dis":
        d.show(int(sys.argv[2], 16), int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x100)
    elif cmd == "str":
        for rva in d.find_str(sys.argv[2]):
            print(f"  str @ 0x{rva:X}  -> xrefs: {[hex(x) for x in d.xrefs(rva, 20)]}")
    elif cmd == "xref":
        t = int(sys.argv[2], 16)
        for x in d.xrefs(t):
            print(f"  xref 0x{x:X}  func~0x{d.func_start(x):X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
