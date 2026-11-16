"""注入代码的语义测试：在自己的进程里真的跑一遍那段机器码。

离线反汇编只能证明「指令合法」，证明不了「逻辑对」。这个测试伪造
FM27 的事件结构体、参与方对象、人员对象和一张表，把 `build_hook()` 生成的
代码真跑起来，然后逐项断言。

要模拟的关键点是：**钩子只覆盖「写类型字节」那一条指令**，改判罚靠的是
改寄存器 `bpl` / `sil`，然后返回去让原函数后面那两条
`mov [rcx+0x260], bpl` / `mov [rcx+0x261], sil` 把改过的值落盘。
所以外壳在 `call` 回来之后必须补上这两条存储指令，否则结构体当然看不到变化。

覆盖范围：

  1. 犯规方是目标队 → 按力度加重（黄 / 红）；
  2. 犯规方不是目标队、被犯规方也不是 → 一个字节都不许动；
  3. 目标队被犯规 → 免判（清零）；
  4. `side` 切换（0 = A，1 = B）两种取法都要对；
  5. `person+0x270` 为空时回落到 `+0x278`；
  6. 目标队为 0（诊断模式）→ 什么都不改；
  7. 计数（调用 / 带牌 / 加重 / 免判）与环形缓冲对得上；
  8. **寄存器保存**：rbx 必须原样还回去（后面还要用它写 +0x254）。

跑在单独进程里，就算机器码写错也只是这个进程崩，不影响别的。
"""

from __future__ import annotations

import ctypes
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fmref_core import MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE  # noqa: E402
from referee_layout import FM27  # noqa: E402
from referee_target_hook import (  # noqa: E402
    MAGIC, RING_ENTRY, RING_OFFSET, SQUAD_OFFSET, TABLE_OFFSET, TABLE_SIZE,
    TBL_APPLIED, TBL_CARD_RED, TBL_CARD_YELLOW, TBL_CARDS, TBL_KEY_A, TBL_KEY_B,
    TBL_LEVEL, TBL_MAGIC, TBL_PUNISHED, TBL_RING_INDEX, TBL_SEQUENCE, TBL_SIDE,
    TBL_SQUAD_A, TBL_SQUAD_B, TBL_SQUAD_N, TBL_TEAM, TBL_TEAM_UID, TBL_TYPE,
    TBL_TYPE_RED, TBL_TYPE_YELLOW, TBL_SUPPRESSED, TYPE_RED, TYPE_YELLOW,
    build_hook, pack_squad,
)

#: 牌值编码直接取布局里的值，别在测试里再写一份字面量——
#: 布局改了（比如 FM27 从 0/2/4 改成 0/1/3）测试要跟着一起改，否则等于没测。
YELLOW = FM27.card_yellow
RED = FM27.card_red

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualAlloc.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32,
]

CAVE = int(kernel32.VirtualAlloc(None, 0x2000, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE))
SCRATCH = int(kernel32.VirtualAlloc(None, 0x4000, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE))
if not CAVE or not SCRATCH:
    raise SystemExit("VirtualAlloc 失败")

STRUCT = SCRATCH + 0x1000
OBJ_A = SCRATCH + 0x1800
OBJ_A_PERSON = SCRATCH + 0x1C00
OBJ_B = SCRATCH + 0x2000
OBJ_B_PERSON = SCRATCH + 0x2400
WRAPPER = CAVE + 0x1800

# 只做指针比较，不会解引用，所以可以是任意值
TEAM_TARGET = 0x1111222233334444
TEAM_OTHER = 0x5555666677778888
TEAM_LATE = 0x9999AAAABBBBCCCC
# 「比赛里的球队对象」——和数据库里解析出来的目标队不是同一个指针，
# 但 uid 相同。这两个必须是真的可读内存（注入代码要读 [+0x0C]）。
FAKE_A = SCRATCH + 0x2600
FAKE_B = SCRATCH + 0x2700

# FM27 补丁点处的原始指令：mov byte [rcx+0x262], r11b（共 7 字节）
ORIGINAL = bytes([0x44, 0x88, 0x99, 0x62, 0x02, 0x00, 0x00])

PRESET_TYPE = 0x7B
PRESET_BL = 0x9C

failures: list[str] = []


def check(name: str, actual, expected=None) -> None:
    if actual == expected:
        print(f"  [ok] {name}")
    else:
        print(f"  [x]  {name}  （实际 {actual!r}，期望 {expected!r}）")
        failures.append(name)


def write(address: int, data: bytes) -> None:
    ctypes.memmove(ctypes.c_void_p(address), data, len(data))


def read(address: int, size: int) -> bytes:
    return ctypes.string_at(ctypes.c_void_p(address), size)


def put_qword(address: int, value: int) -> None:
    write(address, struct.pack("<Q", value))


def seed_objects(team_a: int, team_b: int, slot_a: int = 0x270, slot_b: int = 0x270) -> None:
    """摆好「参与方 +0x28 → 人员对象 → 球队」这两跳。"""
    write(SCRATCH, b"\x00" * 0x2800)
    put_qword(OBJ_A + 0x28, OBJ_A_PERSON)
    put_qword(OBJ_B + 0x28, OBJ_B_PERSON)
    put_qword(OBJ_A_PERSON + slot_a, team_a)
    put_qword(OBJ_B_PERSON + slot_b, team_b)


def build_wrapper(preset_a: int, preset_b: int) -> bytes:
    code = bytearray()
    for register in (0x53, 0x55, 0x56, 0x57):                 # push rbx/rbp/rsi/rdi
        code += bytes((register,))
    for register in (0x54, 0x55, 0x56, 0x57):                 # push r12/r13/r14/r15
        code += bytes((0x41, register))
    code += b"\x48\x81\xEC\x00\x01\x00\x00"                   # sub rsp, 0x100
    code += b"\xBB" + bytes((PRESET_BL, 0x00, 0x00, 0x00))    # mov ebx, PRESET_BL
    code += b"\xBD" + struct.pack("<I", preset_a)             # mov ebp, preset_a
    code += b"\xBE" + struct.pack("<I", preset_b)             # mov esi, preset_b
    code += b"\x41\xB3" + bytes((PRESET_TYPE,))               # mov r11b, type
    code += b"\x41\xB7\x01"                                   # mov r15b, 1
    code += b"\x41\xB4\x01"                                   # mov r12b, 1
    code += b"\x48\xB9" + struct.pack("<Q", STRUCT)           # mov rcx, struct
    code += b"\x49\xB9" + struct.pack("<Q", OBJ_A)            # mov r9,  objA
    code += b"\x49\xBE" + struct.pack("<Q", OBJ_B)            # mov r14, objB
    call_at = WRAPPER + len(code)
    return_address = call_at + 5
    code += b"\xE8" + struct.pack("<i", CAVE - (call_at + 5))
    # 钩子跳回这里，rsp 上还压着 call 的返回地址
    code += b"\x48\x83\xC4\x08"                               # add rsp, 8
    # 原函数接着要执行的三条存储指令（钩子只覆盖了第一条「写类型」）
    code += b"\x40\x88\xA9\x60\x02\x00\x00"                   # mov [rcx+0x260], bpl
    code += b"\x40\x88\xB1\x61\x02\x00\x00"                   # mov [rcx+0x261], sil
    code += b"\x88\x99\x54\x02\x00\x00"                       # mov [rcx+0x254], bl
    code += b"\x48\x81\xC4\x00\x01\x00\x00"                   # add rsp, 0x100
    for register in (0x5F, 0x5E, 0x5D, 0x5C):                 # pop r15/r14/r13/r12
        code += bytes((0x41, register))
    for register in (0x5F, 0x5E, 0x5D, 0x5B):                 # pop rdi/rsi/rbp/rbx
        code += bytes((register,))
    code += b"\xC3"
    return bytes(code), return_address


def install(*, level: int, side: int, team: int,
            preset_a: int = 0, preset_b: int = 0,
            yellow: int = YELLOW, red: int = RED, uid: int = 0,
            squad: tuple[int, ...] = ()) -> None:
    write(CAVE, b"\x00" * 0x1000)
    write(STRUCT, b"\x00" * 0x400)
    wrapper, return_address = build_wrapper(preset_a, preset_b)
    body, _ps, _pe, _exit = build_hook(CAVE, FM27, ORIGINAL, return_address)
    write(CAVE, body)
    write(WRAPPER, wrapper)
    table = bytearray(TABLE_SIZE)
    struct.pack_into("<Q", table, TBL_MAGIC, MAGIC)
    struct.pack_into("<Q", table, TBL_TEAM, team)
    struct.pack_into("<I", table, TBL_TEAM_UID, uid)
    struct.pack_into("<I", table, TBL_LEVEL, level)
    struct.pack_into("<I", table, TBL_SIDE, side)
    struct.pack_into("<I", table, TBL_CARD_YELLOW, yellow)
    struct.pack_into("<I", table, TBL_CARD_RED, red)
    struct.pack_into("<I", table, TBL_TYPE_YELLOW, TYPE_YELLOW)
    struct.pack_into("<I", table, TBL_TYPE_RED, TYPE_RED)
    struct.pack_into("<I", table, TBL_SQUAD_N, len(squad))
    write(CAVE + TABLE_OFFSET, bytes(table))
    write(CAVE + SQUAD_OFFSET, pack_squad(squad))


def run(times: int = 1) -> None:
    for _ in range(times):
        ctypes.CFUNCTYPE(None)(WRAPPER)()


def table() -> bytes:
    return read(CAVE + TABLE_OFFSET, TABLE_SIZE)


def struct_card() -> tuple[int, int]:
    return read(STRUCT + 0x260, 1)[0], read(STRUCT + 0x261, 1)[0]


def struct_type() -> int:
    """结构体 +0x262 的事件类型（7 = YellowCard / 8 = RedCard）。"""
    return read(STRUCT + 0x262, 1)[0]


def table_u64(offset: int) -> int:
    return struct.unpack_from("<Q", table(), offset)[0]


def table_u32(offset: int) -> int:
    return struct.unpack_from("<I", table(), offset)[0]


def case(name: str) -> None:
    print(f"\n== {name} ==")


def main() -> int:
    # ---- 1. 犯规方是目标队 ----
    case("力度1 · 目标队犯规（犯规方 = B）")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=1, side=1, team=TEAM_TARGET)
    run()
    check(f"主判罚 = 黄({YELLOW})", struct_card()[0], YELLOW)
    check(f"次判罚 = 黄({YELLOW})", struct_card()[1], YELLOW)
    check(f"事件类型改成了黄牌({TYPE_YELLOW})", struct_type(), TYPE_YELLOW)
    check("bl 没被动（rbx 保存成功）", read(STRUCT + 0x254, 1)[0], PRESET_BL)
    check("写入标记 = 黄", table_u32(TBL_APPLIED), YELLOW)
    check("加重计数 = 1", table_u64(TBL_PUNISHED), 1)
    check("球队 A 解出来了", table_u64(0x20), TEAM_OTHER)
    check("球队 B 解出来了", table_u64(0x28), TEAM_TARGET)

    # ---- 2. 谁都不是目标队 ----
    case("力度3 · 和目标队无关（一个字节都不许动）")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=3, side=1, team=TEAM_TARGET)
    run()
    check("结构体没被改", struct_card(), (0, 0))
    check("写入标记 = 0", table_u32(TBL_APPLIED), 0)
    check("加重计数 = 0", table_u64(TBL_PUNISHED), 0)
    check("免判计数 = 0", table_u64(TBL_SUPPRESSED), 0)

    # ---- 3. side 两种取法 ----
    case("side=1 · 认 B 为犯规方")
    seed_objects(TEAM_TARGET, TEAM_OTHER)
    install(level=1, side=1, team=TEAM_TARGET)
    run()
    check("A 是目标队但 side=1 → 走免判而不是加重", table_u64(TBL_SUPPRESSED), 1)
    check("免判后牌值清 0", struct_card(), (0, 0))

    case("side=0 · 认 A 为犯规方")
    seed_objects(TEAM_TARGET, TEAM_OTHER)
    install(level=1, side=0, team=TEAM_TARGET)
    run()
    check("A 是目标队 → 加重", table_u64(TBL_PUNISHED), 1)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    case("side=2 自动 · B 没有球队 → 按 A 当犯规方")
    seed_objects(TEAM_TARGET, 0)
    install(level=3, side=2, team=TEAM_TARGET)
    run()
    check("A 是目标队 → 加重", table_u64(TBL_PUNISHED), 1)
    check("结构体改红", struct_card(), (RED, RED))
    check(f"事件类型改成红牌({TYPE_RED})", struct_type(), TYPE_RED)

    case("side=2 自动 · B 有球队 → 仍按 B 当犯规方")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=1, side=2, team=TEAM_TARGET)
    run()
    check("B 是目标队 → 加重", table_u64(TBL_PUNISHED), 1)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    # ---- 4. 力度阶梯 ----
    case("力度2 · 已经有黄 → 直接红")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=2, side=1, team=TEAM_TARGET, preset_a=YELLOW, preset_b=YELLOW)
    run()
    check(f"结构体改红({RED})", struct_card(), (RED, RED))
    check("原始判罚字节记的是黄", table_u32(0x60), YELLOW)
    check(f"事件类型改成红牌({TYPE_RED})", struct_type(), TYPE_RED)

    case("力度2 · 本来没牌 → 先给黄")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=2, side=1, team=TEAM_TARGET)
    run()
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    case("力度1 · 已经有牌就不再动")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=1, side=1, team=TEAM_TARGET, preset_a=YELLOW, preset_b=YELLOW)
    run()
    check("结构体保持黄", struct_card(), (YELLOW, YELLOW))
    check("写入标记 = 0（没改）", table_u32(TBL_APPLIED), 0)

    case("力度3 · 目标队直接红")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=3, side=1, team=TEAM_TARGET)
    run()
    check("结构体改红", struct_card(), (RED, RED))

    # ---- 5. uid 判据 ----
    case("uid 相同、对象不同 → 仍然算目标队")
    seed_objects(FAKE_A, FAKE_B)
    write(FAKE_A + 0x0C, struct.pack("<I", 1556))
    write(FAKE_B + 0x0C, struct.pack("<I", 679))   # B 是犯规方，uid 命中
    # 表里的目标队指针故意给个「对不上」的值，只靠 uid 认
    install(level=1, side=1, team=TEAM_OTHER, uid=679)
    run()
    check("按 uid 认出 B → 加重", table_u64(TBL_PUNISHED), 1)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))
    check("球队 B 是比赛里的那个实例", table_u64(0x28), FAKE_B)

    case("uid 不匹配 → 一个字节都不许动")
    seed_objects(FAKE_A, FAKE_B)
    write(FAKE_A + 0x0C, struct.pack("<I", 1556))
    write(FAKE_B + 0x0C, struct.pack("<I", 1556))
    install(level=3, side=1, team=TEAM_OTHER, uid=679)
    run()
    check("结构体没被改", struct_card(), (0, 0))
    check("免判也没发生", table_u64(TBL_SUPPRESSED), 0)

    # ---- 6. person+0x270 为空时回落 ----
    case("人员对象 +0x270 为空 → 回落到 +0x278")
    seed_objects(0, TEAM_TARGET, slot_b=0x278)
    install(level=1, side=1, team=TEAM_TARGET)
    run()
    check("仍然认出来了", table_u64(0x28), TEAM_TARGET)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    # ---- 6. 诊断模式 ----
    case("目标队为 0（诊断）→ 不改判罚，但照样解出球队")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=3, side=1, team=0)
    run()
    check("结构体没被改", struct_card(), (0, 0))
    check("球队仍然解出来了", table_u64(0x28), TEAM_TARGET)

    # ---- 7. 计数与环缓冲 ----
    case("计数 · 调用 / 带牌 / 环缓冲")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=1, side=1, team=TEAM_TARGET)
    run(3)
    check("调用计数 = 3", table_u64(TBL_SEQUENCE), 3)
    check("带牌事件 = 0", table_u64(TBL_CARDS), 0)
    check("环缓冲下标 = 3", table_u32(TBL_RING_INDEX), 3)
    check("环缓冲记下了结构体指针",
          struct.unpack_from("<Q", read(CAVE + RING_OFFSET, RING_ENTRY * 4), RING_ENTRY)[0],
          STRUCT)
    check("环缓冲记下了类型",
          struct.unpack_from("<I", read(CAVE + RING_OFFSET, RING_ENTRY * 4),
                             RING_ENTRY + 0x14)[0],
          PRESET_TYPE)
    check("表里也记了类型", table_u32(TBL_TYPE), PRESET_TYPE)

    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=1, side=1, team=TEAM_TARGET, preset_a=YELLOW, preset_b=YELLOW)
    run()
    check("带牌事件 = 1", table_u64(TBL_CARDS), 1)

    # ---- 8. 参与方为空 ----
    case("参与方为空指针 → 不崩、不改")
    seed_objects(0, 0)
    put_qword(OBJ_A + 0x28, 0)
    put_qword(OBJ_B + 0x28, 0)
    install(level=3, side=1, team=TEAM_TARGET)
    run()
    check("结构体没被改", struct_card(), (0, 0))
    check("球队 A = 0", table_u64(0x20), 0)
    check("球队 B = 0", table_u64(0x28), 0)

    # ---- 9. 按人认队（真机上唯一有效的判据）----
    case("按人认队 · A 是目标队球员 → 加重")
    # 球队字段故意全填「不是目标队」，只有 person 在集合里
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=1, side=0, team=TEAM_TARGET, squad=(OBJ_A_PERSON,))
    run()
    check("A 的键 = A 的 person", table_u64(TBL_KEY_A), OBJ_A_PERSON)
    check("A 命中集合", table_u32(TBL_SQUAD_A), 1)
    check("B 没命中", table_u32(TBL_SQUAD_B), 0)
    check("走加重", table_u64(TBL_PUNISHED), 1)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    case("按人认队 · 只有 B 是目标队球员 → 免判")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=3, side=0, team=TEAM_TARGET, squad=(OBJ_B_PERSON,))
    run()
    check("B 命中集合", table_u32(TBL_SQUAD_B), 1)
    check("A 没命中", table_u32(TBL_SQUAD_A), 0)
    check("走免判", table_u64(TBL_SUPPRESSED), 1)
    check("结构体清 0", struct_card(), (0, 0))

    case("按人认队 · 谁都不在集合里 → 一个字节都不许动")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=3, side=0, team=TEAM_TARGET, squad=(SCRATCH + 0x3000,))
    run()
    check("两个都没命中", (table_u32(TBL_SQUAD_A), table_u32(TBL_SQUAD_B)), (0, 0))
    check("结构体没被改", struct_card(), (0, 0))
    check("加重/免判都是 0", (table_u64(TBL_PUNISHED), table_u64(TBL_SUPPRESSED)), (0, 0))

    case("按人认队 · side=1 时 A/B 语义互换")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=1, side=1, team=TEAM_TARGET, squad=(OBJ_A_PERSON,))
    run()
    check("A 命中但 side=1 → 免判", table_u64(TBL_SUPPRESSED), 1)
    check("结构体清 0", struct_card(), (0, 0))

    case("按人认队 · 诊断模式只记录不改（目标球队为 0）")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=3, side=0, team=0, squad=(OBJ_A_PERSON,))
    run()
    check("照样记下命中", table_u32(TBL_SQUAD_A), 1)
    check("结构体没被改", struct_card(), (0, 0))

    case("按人认队 · person 读不出来时退回用参与方指针")
    seed_objects(0, 0)
    put_qword(OBJ_A + 0x28, 0)
    put_qword(OBJ_B + 0x28, 0)
    install(level=1, side=0, team=TEAM_TARGET, squad=(OBJ_A,))
    run()
    check("键退回参与方 A 自己", table_u64(TBL_KEY_A), OBJ_A)
    check("仍然命中", table_u32(TBL_SQUAD_A), 1)
    check("走加重", table_u64(TBL_PUNISHED), 1)

    case("按人认队 · 集合为空时完全落回老逻辑")
    seed_objects(TEAM_OTHER, TEAM_TARGET)
    install(level=1, side=1, team=TEAM_TARGET)
    run()
    check("集合人数 = 0", table_u32(TBL_SQUAD_N), 0)
    check("老逻辑照常认出 B", table_u64(0x28), TEAM_TARGET)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    # ---- 10. 名单长了以后仍然要能命中 ----
    # 这一组专门为「SIB 步长写错」准备：步长若是 1，只有第 0/8/16/24 次循环
    # 读到的才是真表项，第 20 位及之后全被跳过——而表面上看不出任何异常。
    # 真机上就是这么漏判的：唯一一次命中恰好是名单第 3 位（i=24 那次）。
    padding = tuple(SCRATCH + 0x3000 + i * 8 for i in range(20))

    case("按人认队 · 目标球员排在名单第 20 位也要命中")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=1, side=0, team=TEAM_TARGET, squad=padding + (OBJ_A_PERSON,))
    run()
    check("名单 21 人", table_u32(TBL_SQUAD_N), 21)
    check("第 20 位命中", table_u32(TBL_SQUAD_A), 1)
    check("走加重", table_u64(TBL_PUNISHED), 1)
    check("结构体改黄", struct_card(), (YELLOW, YELLOW))

    case("按人认队 · B 排在名单最后一位也要命中")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=3, side=0, team=TEAM_TARGET, squad=padding + (SCRATCH + 0x5000, OBJ_B_PERSON))
    run()
    check("名单 22 人", table_u32(TBL_SQUAD_N), 22)
    check("末位命中 B", table_u32(TBL_SQUAD_B), 1)
    check("走免判", table_u64(TBL_SUPPRESSED), 1)

    case("按人认队 · 长名单里查无此人 → 不动判罚")
    seed_objects(TEAM_OTHER, TEAM_OTHER + 0x10)
    install(level=1, side=0, team=TEAM_TARGET, squad=padding + (SCRATCH + 0x6000,))
    run()
    check("没命中", (table_u32(TBL_SQUAD_A), table_u32(TBL_SQUAD_B)), (0, 0))
    check("结构体没被改", struct_card(), (0, 0))

    print()
    if failures:
        print(f"失败 {len(failures)} 项：")
        for item in failures:
            print("  -", item)
        return 1
    print("注入代码语义测试全部通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
