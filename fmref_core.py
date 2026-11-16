"""FM_Refree 底层工具：极小汇编器 + 特征码匹配 + 安全写内存。

这一层刻意**不依赖任何原生 DLL**。参考项目原来的 `tools.redbull_hook` 依赖
一个仓库里并不存在的 C++ 核心（`fmodd_hook_core.dll`），一 import 就炸；
这里用纯 Python 重写了它真正需要的全部能力，顺带把可执行页写入也换成
自己实现（`WriteProcessMemory` + 读回校验 + 失败回滚）。

只做三件事：
  1. `Asm` —— 拼 x86-64 机器码的最小工具（够写 hook 就行，不做完整汇编器）。
  2. `matches()` —— 支持通配符（None）的 AOB 特征码匹配。
  3. `write_bytes()` —— 带读回校验与回滚的进程内存写入。
"""

from __future__ import annotations

import ctypes
import re
import struct
from ctypes import wintypes
from typing import Iterable, Sequence

MEM_COMMIT_RESERVE = 0x3000
MEM_RELEASE = 0x8000
PAGE_EXECUTE_READWRITE = 0x40

# 64 位寄存器编号
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)

_REGISTER_NAMES = {
    RAX: "rax", RCX: "rcx", RDX: "rdx", RBX: "rbx", RSP: "rsp", RBP: "rbp",
    RSI: "rsi", RDI: "rdi", R8: "r8", R9: "r9", R10: "r10", R11: "r11",
    R12: "r12", R13: "r13", R14: "r14", R15: "r15",
}


class Asm:
    """极小的 x86-64 机器码生成器。

    只覆盖写 hook 需要的那几条指令，编码规则严格按 SDM 手册，避免手写
    机器码时常见的 REX 位错误。跳转统一用 `jmp32` / `jz32` 等相对跳转，
    目标在 `finish()` 时回填。
    """

    def __init__(self, base: int) -> None:
        self.base = base
        self.data = bytearray()
        self.labels: dict[str, int] = {}
        self._patches: list[tuple[int, str, int]] = []

    # ---- 基本块 ----
    def emit(self, data: bytes) -> "Asm":
        self.data.extend(data)
        return self

    def label(self, name: str) -> "Asm":
        self.labels[name] = len(self.data)
        return self

    @property
    def here(self) -> int:
        return len(self.data)

    # ---- 寄存器编码 ----
    @staticmethod
    def _reg_bits(register: int, rex_extended: bool) -> tuple[int, int]:
        """返回 (3 位寄存器号, 是否需要 REX 扩展位)。"""
        if register >= 8:
            return register - 8, True
        return register, rex_extended

    @staticmethod
    def _rex(w: int, r: int, x: int, b: int) -> bytes:
        value = 0x40 | (w << 3) | (r << 2) | (x << 1) | b
        return bytes((value,)) if value != 0x40 else b""

    # ---- 内存操作数 ----
    @staticmethod
    def _modrm_mod(base: int, disp: int) -> tuple[int, int, bytes]:
        """返回 (mod, rm, 额外字节)。disp=0 用 mod=00，disp 在 ±128 用 mod=01，否则 mod=10。

        两个必须主动拦住的编码陷阱（否则会静默生成错误指令）：

        * ``rm = 100``（即 rsp / r12）在 mod=00/01/10 下表示「后面跟 SIB 字节」，
          不带 SIB 就会把紧接着的数据当成 SIB 解，指令被切断。
          这种基址要走 ``*_index`` 系列（它们一定带 SIB）；
        * ``rm = 101``（rbp / r13）在 mod=00 下表示「disp32 + 无基址」，同样要
          特殊处理，这里直接拒绝，避免悄悄写成绝对寻址。
        """
        if base == 4:
            raise RuntimeError("rsp/r12 作为基址必须带 SIB 字节，请改用 *_index 系列")
        if base == 5 and disp == 0:
            raise RuntimeError("rbp/r13 作为基址且 disp=0 会被编码成 disp32 无基址")
        if disp == 0:
            return 0, base, b""
        if -128 <= disp <= 127:
            return 1, base, struct.pack("<b", disp)
        return 2, base, struct.pack("<i", disp)

    def mov_reg_mem(self, reg: int, base: int, disp: int = 0, size: int = 64) -> "Asm":
        """mov reg, [base+disp]"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(1 if size == 64 else 0, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        opcode = b"\x8B" if size == 64 else b"\x8B"
        if size == 32:
            opcode = b"\x8B"
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + opcode + modrm + extra)

    def mov_reg32_mem(self, reg: int, base: int, disp: int = 0) -> "Asm":
        """mov reg32, dword [base+disp]（写 32 位寄存器会清零高 32 位）"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(0, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x8B" + modrm + extra)

    def mov_reg_mem_index(self, reg: int, base: int, index: int, disp: int = 0,
                          scale: int = 1) -> "Asm":
        """mov reg, [base + index*scale + disp]

        ``index`` 必须 < r8，否则需要 SIB 扩展位。``scale`` 只支持 1/2/4/8
        （SIB 里就是 2 位）。默认 1 = 逐字节，注意指针数组要用 8——写错不会
        报错，只会永远比不上第 2 个元素之后的值。
        """
        if scale not in (1, 2, 4, 8):
            raise ValueError("SIB 只支持 scale 1/2/4/8")
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        index3, rex_x = self._reg_bits(index, False)
        if disp == 0:
            mod = 0
            extra = b""
        elif -128 <= disp <= 127:
            mod = 1
            extra = struct.pack("<b", disp)
        else:
            mod = 2
            extra = struct.pack("<i", disp)
        prefix = self._rex(1, 1 if rex_r else 0, 1 if rex_x else 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | 4,))
        scale_bits = {1: 0, 2: 1, 4: 2, 8: 3}[scale]
        sib = bytes(((scale_bits << 6) | (index3 << 3) | base3,))
        return self.emit(prefix + b"\x8B" + modrm + sib + extra)

    def mov_mem_index_imm8(self, base: int, index: int, imm: int, disp: int = 0) -> "Asm":
        """mov byte [base + index + disp], imm8（base/index 都可以是 r8~r15）"""
        base3, rex_b = self._reg_bits(base, False)
        index3, rex_x = self._reg_bits(index, False)
        if disp == 0:
            mod, extra = 0, b""
        elif -128 <= disp <= 127:
            mod, extra = 1, struct.pack("<b", disp)
        else:
            mod, extra = 2, struct.pack("<i", disp)
        prefix = self._rex(0, 0, 1 if rex_x else 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (0 << 3) | 4,))
        sib = bytes(((0 << 6) | (index3 << 3) | base3,))
        return self.emit(prefix + b"\xC6" + modrm + sib + extra + bytes((imm & 0xFF,)))

    def movzx_reg_mem8_index(self, reg: int, base: int, index: int) -> "Asm":
        """movzx reg32, byte [base + index]"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        index3, rex_x = self._reg_bits(index, False)
        prefix = self._rex(0, 1 if rex_r else 0, 1 if rex_x else 0, 1 if rex_b else 0)
        modrm = bytes(((0 << 6) | (reg3 << 3) | 4,))
        sib = bytes(((0 << 6) | (index3 << 3) | base3,))
        return self.emit(prefix + b"\x0F\xB6" + modrm + sib)

    def lea_reg_index(self, reg: int, base: int, index: int, disp: int) -> "Asm":
        """lea reg, [base + index + disp]"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        index3, rex_x = self._reg_bits(index, False)
        if disp == 0:
            mod, extra = 0, b""
        elif -128 <= disp <= 127:
            mod, extra = 1, struct.pack("<b", disp)
        else:
            mod, extra = 2, struct.pack("<i", disp)
        prefix = self._rex(1, 1 if rex_r else 0, 1 if rex_x else 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | 4,))
        sib = bytes(((0 << 6) | (index3 << 3) | base3,))
        return self.emit(prefix + b"\x8D" + modrm + sib + extra)

    def inc_reg32(self, reg: int) -> "Asm":
        """inc r32"""
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + b"\xFF" + bytes(((3 << 6) | (0 << 3) | reg3,)))

    def and_reg32_imm8(self, reg: int, imm: int) -> "Asm":
        """and r32, imm8"""
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + b"\x83" + bytes(((3 << 6) | (4 << 3) | reg3,)) + struct.pack("<b", imm))

    def shl_reg32_imm8(self, reg: int, imm: int) -> "Asm":
        """shl r32, imm8"""
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + b"\xC1" + bytes(((3 << 6) | (4 << 3) | reg3,)) + bytes((imm & 0xFF,)))

    def mov_mem_reg32(self, base: int, disp: int, reg: int) -> "Asm":
        """mov dword [base+disp], reg32"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(0, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x89" + modrm + extra)

    def cmp_reg_mem(self, reg: int, base: int, disp: int = 0) -> "Asm":
        """cmp reg, [base+disp]"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x3B" + modrm + extra)

    def inc_mem64(self, base: int, disp: int) -> "Asm":
        """inc qword [base+disp]"""
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(1, 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (0 << 3) | rm,))
        return self.emit(prefix + b"\xFF" + modrm + extra)

    def movzx_low8(self, dst: int, src: int) -> "Asm":
        """movzx dst32, src8。

        ``src`` 传低 8 位寄存器的编号：0-3 = al/cl/dl/bl，**4-7 = spl/bpl/sil/dil**。
        后面这四个没有 REX 前缀就编不出来（不带 REX 时 4-7 是 ah/ch/dh/bh），
        所以只要 src 落在 4-7 就必须强行带上 REX——这是最容易静默写错的一处。
        """
        dst3, rex_r = self._reg_bits(dst, False)
        src3 = src & 7
        need_rex = bool(rex_r or src >= 8 or src3 >= 4)
        prefix = b""
        if need_rex:
            prefix = bytes((0x40 | (0x04 if rex_r else 0) | (0x01 if src >= 8 else 0),))
        return self.emit(prefix + b"\x0F\xB6" + bytes((0xC0 | (dst3 << 3) | src3,)))

    def mov_low8_from(self, dst_low: int, src: int) -> "Asm":
        """mov dst8, src8（两个都是低 8 位寄存器）

        固定带 REX.R，所以 ``src`` 必须是 r8~r15 之一（这里只用 r11）；
        ``dst_low`` 传 0-7，带 REX 时 4-7 会自动变成 spl/bpl/sil/dil。
        """
        if not (8 <= src <= 15):
            raise RuntimeError("mov_low8_from 的源必须是 r8~r15")
        dst3 = dst_low & 7
        src3 = src & 7
        return self.emit(b"\x44\x88" + bytes((0xC0 | (src3 << 3) | dst3,)))

    def mov_mem8_from_al(self, base: int, disp: int) -> "Asm":
        """mov byte [base+disp32], al

        写 1 个字节到结构体字段。``al`` 是经典低字节，不需要 REX 前缀，
        所以这条指令不会意外改到高位寄存器。
        """
        base3, rex_b = self._reg_bits(base, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        modrm = bytes((((2 << 6) | (0 << 3) | base3),))
        return self.emit(prefix + b"\x88" + modrm + struct.pack("<i", disp))

    def mov_reg_imm32(self, reg: int, imm: int) -> "Asm":
        """mov r32, imm32（写 32 位寄存器会清零高 32 位）"""
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + bytes((0xB8 + reg3,)) + struct.pack("<I", imm & 0xFFFFFFFF))

    def mov_reg_imm64(self, reg: int, imm: int) -> "Asm":
        """mov reg, imm64"""
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(1, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + bytes((0xB8 + reg3,)) + struct.pack("<Q", imm & 0xFFFFFFFFFFFFFFFF))

    def push(self, reg: int) -> "Asm":
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + bytes((0x50 + reg3,)))

    def pop(self, reg: int) -> "Asm":
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + bytes((0x58 + reg3,)))

    def pushfq(self) -> "Asm":
        return self.emit(b"\x9C")

    def popfq(self) -> "Asm":
        return self.emit(b"\x9D")

    def mov_mem_imm8(self, base: int, disp: int, imm: int) -> "Asm":
        """mov byte [base+disp], imm8"""
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(0, 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (0 << 3) | rm,))
        return self.emit(prefix + b"\xC6" + modrm + extra + bytes((imm & 0xFF,)))

    def mov_reg_reg(self, reg: int, src: int) -> "Asm":
        """mov reg, src"""
        reg3, rex_b = self._reg_bits(reg, False)
        src3, rex_r = self._reg_bits(src, False)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        # 89 /r 是 mov r/m64, r64：reg 字段是源，rm 字段是目的（mod 必须为 11）
        return self.emit(prefix + b"\x89" + bytes(((3 << 6) | (src3 << 3) | reg3,)))

    def movsx_reg_mem(self, reg: int, base: int, disp: int = 0) -> "Asm":
        """movsxd reg, dword [base+disp]"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x63" + modrm + extra)

    def cmp_reg_imm(self, reg: int, imm: int, size: int = 64) -> "Asm":
        """cmp reg, imm

        注意：``81 /7`` 和 ``83 /7`` 里，reg 字段是「操作码扩展」，
        真正的寄存器在 rm 字段——所以 r8~r15 要的是 **REX.B**，不是 REX.R。
        """
        reg3, rex_b = self._reg_bits(reg, False)
        prefix = self._rex(1 if size == 64 else 0, 0, 0, 1 if rex_b else 0)
        if reg3 == 0 and not rex_b and -128 <= imm <= 127:
            return self.emit(prefix + b"\x83" + bytes(((3 << 6) | (7 << 3) | reg3,)) + struct.pack("<b", imm))
        modrm = bytes(((3 << 6) | (7 << 3) | reg3,))
        if 0 <= imm <= 0xFFFFFFFF:
            return self.emit(prefix + b"\x81" + modrm + struct.pack("<I", imm))
        return self.emit(prefix + b"\x81" + modrm + struct.pack("<i", imm))

    def cmp_reg_reg(self, reg: int, other: int) -> "Asm":
        """cmp reg, other（按「第一个 - 第二个」算，CF/ZF 语义与直觉一致）

        用的是 ``3B /r``（cmp r64, r/m64）：reg 字段是目的寄存器，rm 是源。
        """
        reg3, rex_r = self._reg_bits(reg, False)
        other3, rex_s = self._reg_bits(other, False)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_s else 0)
        # 3B /r 是 cmp r64, r/m64：reg 字段是目的，rm 是源（mod 必须为 11）
        return self.emit(prefix + b"\x3B" + bytes(((3 << 6) | (reg3 << 3) | other3,)))

    def test_reg_reg(self, reg: int, other: int) -> "Asm":
        """test reg, other

        ``85 /r`` 是 ``test r/m64, r64``：rm 字段是被测的那个，reg 字段是源。
        """
        reg3, rex_b = self._reg_bits(reg, False)
        other3, rex_r = self._reg_bits(other, False)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        return self.emit(prefix + b"\x85" + bytes(((3 << 6) | (other3 << 3) | reg3,)))

    def cmovz_reg_reg(self, reg: int, src: int) -> "Asm":
        """cmovz reg, src（ZF=1 时搬过去）"""
        reg3, rex_r = self._reg_bits(reg, False)
        src3, rex_s = self._reg_bits(src, False)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_s else 0)
        return self.emit(prefix + b"\x0F\x44" + bytes(((3 << 6) | (reg3 << 3) | src3,)))

    def mov_mem_reg(self, base: int, disp: int, reg: int) -> "Asm":
        """mov [base+disp], reg（64 位）"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x89" + modrm + extra)

    def movzx_reg_mem8(self, reg: int, base: int, disp: int = 0) -> "Asm":
        """movzx reg32, byte [base+disp]"""
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(0, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x0F\xB6" + modrm + extra)

    def lea_reg_mem(self, reg: int, base: int, disp: int = 0) -> "Asm":
        reg3, rex_r = self._reg_bits(reg, False)
        base3, rex_b = self._reg_bits(base, False)
        mod, rm, extra = self._modrm_mod(base3, disp)
        prefix = self._rex(1, 1 if rex_r else 0, 0, 1 if rex_b else 0)
        modrm = bytes(((mod << 6) | (reg3 << 3) | rm,))
        return self.emit(prefix + b"\x8D" + modrm + extra)

    # ---- 跳转 ----
    def _jump(self, opcode: bytes, label: str) -> "Asm":
        self.emit(opcode)
        position = len(self.data)
        self.emit(b"\x00\x00\x00\x00")
        self._patches.append((position, label, 0))
        return self

    def jmp32(self, label: str) -> "Asm":
        return self._jump(b"\xE9", label)

    def je32(self, label: str) -> "Asm":
        return self._jump(b"\x0F\x84", label)

    def jne32(self, label: str) -> "Asm":
        return self._jump(b"\x0F\x85", label)

    def jb32(self, label: str) -> "Asm":
        return self._jump(b"\x0F\x82", label)

    def jbe32(self, label: str) -> "Asm":
        return self._jump(b"\x0F\x86", label)

    def jae32(self, label: str) -> "Asm":
        return self._jump(b"\x0F\x83", label)

    def ja32(self, label: str) -> "Asm":
        return self._jump(b"\x0F\x87", label)

    def jmp_to(self, address: int) -> "Asm":
        """绝对目标的无条件跳转（rel32 相对当前指令末尾）"""
        self.emit(b"\xE9")
        position = len(self.data)
        self.emit(b"\x00\x00\x00\x00")
        self._patches.append((position, "", address))
        return self

    # ---- 收尾 ----
    def finish(self) -> bytes:
        for position, label, absolute in self._patches:
            if absolute:
                target = absolute
            else:
                if label not in self.labels:
                    raise RuntimeError(f"未定义的标签：{label}")
                target = self.base + self.labels[label]
            source = self.base + position + 4
            delta = target - source
            if not (-0x80000000 <= delta <= 0x7FFFFFFF):
                raise RuntimeError("跳转距离超出 rel32 范围")
            self.data[position:position + 4] = struct.pack("<i", delta)
        return bytes(self.data)


def rel32(source_after_instruction: int, target: int) -> bytes:
    """返回 rel32 跳转位移（小端 4 字节）。"""
    delta = target - source_after_instruction
    if not (-0x80000000 <= delta <= 0x7FFFFFFF):
        raise RuntimeError("跳转距离超出 rel32 范围")
    return struct.pack("<i", delta)


def _pattern_to_regex(pattern: Sequence[int | None]) -> re.Pattern[bytes]:
    return re.compile(
        b"".join(b"." if value is None else re.escape(bytes((value,))) for value in pattern),
        re.S,
    )


def matches(data: bytes, pattern: Sequence[int | None]) -> list[int]:
    """AOB 特征码匹配：pattern 里 None 表示通配字节，返回全部命中的偏移。"""
    if not data or not pattern:
        return []
    return [m.start() for m in _pattern_to_regex(pattern).finditer(data)]


def matches_unique(
    data: bytes, pattern: Sequence[int | None], what: str = "特征码",
) -> int:
    """只允许唯一命中，否则报错（避免猜错位置就硬装）。"""
    hits = matches(data, pattern)
    if len(hits) != 1:
        raise RuntimeError(f"{what}命中 {len(hits)} 处，已拒绝安装")
    return hits[0]


def write_bytes(process, address: int, data: bytes) -> None:
    """安全写进程内存：放开页保护 -> 写入 -> 读回校验 -> 失败回滚。

    自己实现而不用引擎里的 `write_process_memory`：引擎那条路径会把可执行页
    的写入交给一个仓库里缺失的原生 DLL。
    """
    if not data:
        return
    from fm_collector.win32 import kernel32, read_process_memory

    before = read_process_memory(process, address, len(data))
    if before is None or len(before) != len(data):
        raise RuntimeError(f"写入前读取 0x{address:X} 失败")

    old_protection = wintypes.DWORD(0)
    if not kernel32.VirtualProtectEx(
        process.handle, ctypes.c_void_p(address), len(data),
        PAGE_EXECUTE_READWRITE, ctypes.byref(old_protection),
    ):
        raise RuntimeError(f"无法放开 0x{address:X} 的页保护")
    try:
        written = ctypes.c_size_t(0)
        buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        ok = kernel32.WriteProcessMemory(
            process.handle, ctypes.c_void_p(address), buffer, len(data),
            ctypes.byref(written),
        )
        if not ok or written.value != len(data):
            raise RuntimeError(f"写入 0x{address:X} 失败")
        kernel32.FlushInstructionCache(process.handle, ctypes.c_void_p(address), len(data))
        after = read_process_memory(process, address, len(data))
        if after != data:
            # 回滚，避免游戏里留下半截补丁
            restored = ctypes.c_size_t(0)
            kernel32.WriteProcessMemory(
                process.handle, ctypes.c_void_p(address),
                (ctypes.c_ubyte * len(before)).from_buffer_copy(before),
                len(before), ctypes.byref(restored),
            )
            kernel32.FlushInstructionCache(
                process.handle, ctypes.c_void_p(address), len(data)
            )
            raise RuntimeError(f"写入 0x{address:X} 后校验不一致，已回滚")
    finally:
        restore = wintypes.DWORD(0)
        kernel32.VirtualProtectEx(
            process.handle, ctypes.c_void_p(address), len(data),
            old_protection.value, ctypes.byref(restore),
        )
