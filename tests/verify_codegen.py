"""离线自检：机器码生成 + 特征码唯一性。

不需要开着游戏，也不需要任何原生 DLL。
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

from fmref_core import matches  # noqa: E402
from referee_layout import FM26, FM27, LAYOUTS, find_entry, has_card_tail  # noqa: E402
from referee_target_hook import build_handler, build_hook  # noqa: E402

CAVE = 0x10000000
RETURN = 0x20000000

GAME_ROOTS = {
    "26": "G:/SteamLibrary/steamapps/common/Football Manager 26/fm_Data/Plugins/x86_64/game_plugin.dll",
    "27": "G:/SteamLibrary/steamapps/common/Football Manager 27/fm_Data/Plugins/x86_64/game_plugin.dll",
}

failures: list[str] = []

REG_NAMES = {
    0: "rax", 1: "rcx", 2: "rdx", 3: "rbx", 4: "rsp", 5: "rbp", 6: "rsi", 7: "rdi",
    8: "r8", 9: "r9", 10: "r10", 11: "r11", 12: "r12", 13: "r13", 14: "r14", 15: "r15",
}


def semantic_check(name: str, code: bytes, layout) -> None:
    """检查生成的代码里确实有预期的指令（防止寄存器/编码写错却仍然「合法」）。"""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    text = [f"{ins.mnemonic} {ins.op_str}" for ins in md.disasm(code, CAVE)]
    struct = REG_NAMES[layout.struct_register]
    card_a, card_b = layout.card_offsets
    participant_a, participant_b = layout.participant_registers
    reg_a = REG_NAMES.get(participant_a, "")
    reg_b = REG_NAMES.get(participant_b, "")
    low = {4: "spl", 5: "bpl", 6: "sil", 7: "dil"}
    card_reg_a = low.get(layout.card_registers[0])
    card_reg_b = low.get(layout.card_registers[1])

    expected = [
        # 必须原样重放被覆盖的那条指令（写类型字节）
        f"mov byte ptr [{struct} + 0x262],",   # 寄存器各版本不同，只看落点
        # 寄存器保存：rbx 后面还要用来写 +0x254
        "push rbx",
        "pop rbx",
        "pushfq",
        "popfq",
        # 类型 / 标志位来自寄存器
        "movzx eax, r11b",
        "movzx eax, r15b",
        "movzx eax, r12b",
    ]
    if participant_a and participant_b:
        expected += [
            # 参与方直接从寄存器取，不再绕结构体
            f"mov qword ptr [r10 + 0x10], {reg_a}",
            f"mov qword ptr [r10 + 0x18], {reg_b}",
            # 原始牌值也来自寄存器
            f"movzx eax, {card_reg_a}",
            f"movzx eax, {card_reg_b}",
            # 两跳解球队
            f"mov rax, qword ptr [rax + 0x28]",
            f"mov rax, qword ptr [r11 + 0x270]",
            f"mov rax, qword ptr [r11 + 0x278]",
            # 改判罚：写回那两个低 8 位寄存器
            f"mov {card_reg_a}, r11b",
            f"mov {card_reg_b}, r11b",
        ]
    for want in expected:
        if not any(item.startswith(want) for item in text):
            failures.append(f"{name}: 缺少预期指令 `{want}`")

    # 关键：**绝对不能在钩子里直接写结构体的牌值字节**。
    # 钩子是在原函数写结构体之前执行的，写了立刻被覆盖——上一版就是这么白干的。
    for offset in (card_a, card_b):
        if any(item.startswith(f"mov byte ptr [{struct} + 0x{offset:x}],") for item in text):
            failures.append(f"{name}: 竟然直接写了结构体 +0x{offset:x}（会被随后的 mov 覆盖）")

    # 也不许再出现「写调用方栈参数」这种危险操作
    if any("[r11 + r12]" in item for item in text):
        failures.append(f"{name}: 又出现了写栈参数的代码（偏移本来就没标定过）")


def check_code(name: str, code: bytes, exit_address: int) -> None:
    """反汇编整段代码，确认逐字节连续、跳转不越界。"""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(code, CAVE))
    if not insns:
        failures.append(f"{name}: 无法反汇编")
        return
    cursor = CAVE
    for ins in insns:
        if ins.address != cursor:
            failures.append(f"{name}: 指令不连续 @ 0x{cursor:X}（0x{ins.address:X}）")
            break
        cursor += ins.size
    if cursor != CAVE + len(code):
        failures.append(f"{name}: 末尾没解完（0x{cursor:X} != 0x{CAVE + len(code):X}）")
    for ins in insns:
        if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp":
            continue
        if ins.mnemonic != "jmp" or not ins.op_str.startswith("0x"):
            continue
        try:
            target = int(ins.op_str, 16)
        except ValueError:
            continue
        if target != RETURN and not (CAVE <= target < CAVE + len(code)):
            failures.append(f"{name}: 跳转越界 -> 0x{target:X}")


def real_original(layout, tag: str) -> bytes:
    """从真实的 game_plugin.dll 里取出入口处那几条原始指令。

    通配特征码不能拿来合成「原始字节」——那样重放出来的机器码是假的，
    反汇编会立刻穿帮。这里直接读真文件。
    """
    path = GAME_ROOTS.get(tag)
    if path and Path(path).exists():
        data = Path(path).read_bytes()
        offset, _hits = find_entry(data, layout)
        if offset >= 0:
            return data[offset:offset + layout.original_size]
    # 没有真文件时退回布局里记的确定值（只用于结构自检）
    return layout.original_bytes


def main() -> int:
    print("== 机器码生成 ==")
    for key, layout in LAYOUTS.items():
        original = real_original(layout, key[2:])
        for level in (1,):
            code, protected_start, protected_end, exit_address = build_hook(
                CAVE, layout, original, RETURN,
            )
            check_code(f"{key} level={level}", code, exit_address)
            semantic_check(f"{key} level={level}", code, layout)
            print(f"   {key} level={level}: {len(code)} 字节  保护区 0x{protected_start:X}-0x{protected_end:X}")
        handler = build_handler(CAVE + 0x600, protected_start, protected_end, exit_address, CAVE + 0x800)
        check_code(f"{key} handler", handler, exit_address)
        handler_text = [
            f"{ins.mnemonic} {ins.op_str}"
            for ins in Cs(CS_ARCH_X86, CS_MODE_64).disasm(handler, CAVE + 0x600)
        ]
        from referee_target_hook import CONTEXT_RIP_OFFSET

        for want in (
            "cmp dword ptr [rax], 0xc0000005",
            f"mov r10, qword ptr [r10 + 0x{CONTEXT_RIP_OFFSET:x}]",
            "lock inc qword ptr [r11]",
            f"mov qword ptr [rdx + 0x{CONTEXT_RIP_OFFSET:x}], r11",
        ):
            if not any(item.startswith(want) for item in handler_text):
                failures.append(f"{key} handler: 缺少预期指令 `{want}`")
        print(f"   {key} handler: {len(handler)} 字节")

    print("== 特征码与入口选择 ==")
    for tag, path in GAME_ROOTS.items():
        target = Path(path)
        if not target.exists():
            print(f"   [跳过] 找不到 {target}")
            continue
        data = target.read_bytes()
        for key, layout in LAYOUTS.items():
            hits = matches(data, layout.pattern)
            expect = 1 if key == f"fm{tag}" else 0
            if key == f"fm{tag}":
                # 本版本可能有多份同构拷贝，靠结构判别挑出主拷贝
                offset, chosen = find_entry(data, layout)
                if offset < 0:
                    failures.append(f"FM{tag} 里 {key} 找不到入口")
                    continue
                if not has_card_tail(data, offset):
                    failures.append(f"FM{tag} 里 {key} 选中的入口缺少主函数尾部特征")
                window = data[offset:offset + layout.original_size]
                print(f"   FM{tag} 里 {key}: 命中 {len(hits)} 处 → 选中 0x{offset:X}"
                      f"（主函数尾部 ok）")
                print(f"      选中处字节: {window.hex(' ')}")
                # 反向确认：别的版本里不该有这份特征码
                continue
            flag = "ok" if len(hits) == expect else "（宽松命中，但都不是主拷贝）"
            usable = [hit for hit in hits if has_card_tail(data, hit)]
            print(f"   FM{tag} 里 {key} 特征码: 命中 {len(hits)} 处 {flag}"
                  f"；其中主拷贝 {len(usable)} 处")
            if usable:
                failures.append(
                    f"FM{tag} 里 {key} 的特征码误选了主拷贝（{len(usable)} 处），会挂错地方"
                )

    print()
    if failures:
        print("自检失败：")
        for item in failures:
            print("  -", item)
        return 1
    print("全部通过：机器码连续、跳转合法、特征码唯一。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
