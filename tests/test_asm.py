"""Asm 单元测试：每种指令形式都和 capstone 的解码结果对照。

这类 bug（漏 REX 前缀）很隐蔽：机器码照样「合法」，反汇编也连续，
但寄存器用错了地方，在游戏里就变成随机崩溃。这里把每条指令都钉死。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

from fmref_core import Asm  # noqa: E402

md = Cs(CS_ARCH_X86, CS_MODE_64)

failures: list[str] = []
BASE = 0x10000000


def render(code: bytes) -> str:
    items = list(md.disasm(code, BASE))
    if not items:
        return "<无法反汇编>"
    if len(items) > 1:
        return " | ".join(f"{item.mnemonic} {item.op_str}".strip() for item in items)
    return f"{items[0].mnemonic} {items[0].op_str}".strip()


def check(label: str, code: bytes, expected: str) -> None:
    got = render(code)
    if got != expected:
        failures.append(f"{label}: 期望 `{expected}`，实际 `{got}`")


def one(builder) -> bytes:
    asm = Asm(BASE)
    builder(asm)
    return asm.finish()


def main() -> int:
    # --- 64 位寄存器 ---
    check("mov rbx, [rcx+0x240]",
          one(lambda a: a.mov_reg_mem(3, 1, 0x240)), "mov rbx, qword ptr [rcx + 0x240]")
    check("mov r14, [rcx+0x248]",
          one(lambda a: a.mov_reg_mem(14, 1, 0x248)), "mov r14, qword ptr [rcx + 0x248]")
    check("mov rsi, [r14+r10]",
          one(lambda a: a.mov_reg_mem_index(6, 14, 10)), "mov rsi, qword ptr [r14 + r10]")
    check("mov rdi, [r14+r10]",
          one(lambda a: a.mov_reg_mem_index(7, 14, 10)), "mov rdi, qword ptr [r14 + r10]")
    check("mov r10, [r9+0xb0]",
          one(lambda a: a.mov_reg_mem(10, 9, 0xB0)), "mov r10, qword ptr [r9 + 0xb0]")

    # --- 32 位寄存器 ---
    check("mov r10d, dword [r9+0xa0]",
          one(lambda a: a.mov_reg32_mem(10, 9, 0xA0)), "mov r10d, dword ptr [r9 + 0xa0]")
    check("mov eax, dword [rcx+0x260]",
          one(lambda a: a.mov_reg32_mem(0, 1, 0x260)), "mov eax, dword ptr [rcx + 0x260]")

    # --- 内存写 ---
    check("mov byte [rcx+0x260], 3",
          one(lambda a: a.mov_mem_imm8(1, 0x260, 3)), "mov byte ptr [rcx + 0x260], 3")
    check("mov byte [r9+0x40], 1",
          one(lambda a: a.mov_mem_imm8(9, 0x40, 1)), "mov byte ptr [r9 + 0x40], 1")
    check("mov [r9+0x10], rsi",
          one(lambda a: a.mov_mem_reg(9, 0x10, 6)), "mov qword ptr [r9 + 0x10], rsi")
    check("mov dword [r9+0x90], r10d",
          one(lambda a: a.mov_mem_reg32(9, 0x90, 10)), "mov dword ptr [r9 + 0x90], r10d")

    # --- 计数 ---
    check("inc qword [r9]",
          one(lambda a: a.inc_mem64(9, 0)), "inc qword ptr [r9]")
    check("inc qword [r9+0x20]",
          one(lambda a: a.inc_mem64(9, 0x20)), "inc qword ptr [r9 + 0x20]")

    # --- 比较：这一组是之前出 bug 的地方 ---
    check("cmp rbx, 0x100000",
          one(lambda a: a.cmp_reg_imm(3, 0x100000)), "cmp rbx, 0x100000")
    check("cmp rsi, 0x100000",
          one(lambda a: a.cmp_reg_imm(6, 0x100000)), "cmp rsi, 0x100000")
    check("cmp rdi, 0x100000",
          one(lambda a: a.cmp_reg_imm(7, 0x100000)), "cmp rdi, 0x100000")
    check("cmp r10d, 0",
          one(lambda a: a.cmp_reg_imm(10, 0, size=32)), "cmp r10d, 0")
    check("cmp r10d, 1",
          one(lambda a: a.cmp_reg_imm(10, 1, size=32)), "cmp r10d, 1")
    check("cmp r14d, 3",
          one(lambda a: a.cmp_reg_imm(14, 3, size=32)), "cmp r14d, 3")
    check("cmp rsi, rdi",
          one(lambda a: a.cmp_reg_reg(6, 7)), "cmp rsi, rdi")
    check("cmp r10, rdx",
          one(lambda a: a.cmp_reg_reg(10, 2)), "cmp r10, rdx")
    check("cmp r14, r14",
          one(lambda a: a.cmp_reg_reg(14, 14)), "cmp r14, r14")
    check("test r14, r14",
          one(lambda a: a.test_reg_reg(14, 14)), "test r14, r14")
    check("test rsi, rsi",
          one(lambda a: a.test_reg_reg(6, 6)), "test rsi, rsi")
    check("test r10, r10",
          one(lambda a: a.test_reg_reg(10, 10)), "test r10, r10")

    # --- 条件传送（0F 44 就是 cmove，cmovz 是它的别名）---
    check("cmovz r14, rbx",
          one(lambda a: a.cmovz_reg_reg(14, 3)), "cmove r14, rbx")
    check("cmovz rbx, r14",
          one(lambda a: a.cmovz_reg_reg(3, 14)), "cmove rbx, r14")

    # --- 字节读取 ---
    check("movzx r10d, byte [rcx+0x260]",
          one(lambda a: a.movzx_reg_mem8(10, 1, 0x260)), "movzx r10d, byte ptr [rcx + 0x260]")

    # --- 常量与栈 ---
    check("movabs r9, 0x10000800",
          one(lambda a: a.mov_reg_imm64(9, 0x10000800)), "movabs r9, 0x10000800")
    check("push r14", one(lambda a: a.push(14)), "push r14")
    check("pop r15", one(lambda a: a.pop(15)), "pop r15")
    check("pushfq", one(lambda a: a.pushfq()), "pushfq")
    check("popfq", one(lambda a: a.popfq()), "popfq")

    # --- 跳转 ---
    asm = Asm(BASE)
    asm.jne32("skip")
    asm.label("skip")
    asm.emit(b"\x90")
    text = render(asm.finish())
    if not text.startswith("jne 0x10000006"):
        failures.append(f"jne 跳转目标不对：{text}")

    if failures:
        print("Asm 单元测试失败：")
        for item in failures:
            print("  -", item)
        return 1
    print(f"Asm 单元测试全部通过（{len(failures)} 个失败项）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
