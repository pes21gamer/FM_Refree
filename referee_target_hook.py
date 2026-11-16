"""裁判针对：让裁判在一场比赛里专门盯住某一支队。

做法和 FMODD 的「黑哨」是同一套框架——在 `game_plugin.dll` 的判罚代码上
打一个跳转，跳进自己在游戏进程里分配的一小页内存，判断「这次犯规是谁干的」，
然后改写这一事件记录的牌值。

真正生效的改法只有一句话
------------------------
FM27 的那段代码是这样的（`+0x6879A30` 起，主拷贝）：

    7C  4c 89 89 40 02 00 00   mov qword [rcx+0x240], r9     <- 参与方 A
    83  4c 89 b1 48 02 00 00   mov qword [rcx+0x248], r14    <- 参与方 B
    8A  44 88 99 62 02 00 00   mov byte  [rcx+0x262], r11b   <- 类型（补丁点）
    91  40 88 a9 60 02 00 00   mov byte  [rcx+0x260], bpl    <- 主判罚字节
    98  40 88 b1 61 02 00 00   mov byte  [rcx+0x261], sil    <- 次判罚字节

补丁点就是那个 `mov [rcx+0x262], r11b`。它是**函数体第一条指令**，所以钩子
跑在「牌值被写进结构体」之前。这意味着：

* **在钩子里改结构体的 `+0x260/+0x261` 是白改**——回到原函数后立刻被那两条
  `mov` 覆盖。上一版就是这么失效的。
* **改栈参数也没用**——反汇编推出来的 `[rsp+0xC8]/[rsp+0xC0]` 实测读到的是
  246/192，根本不是牌值。
* 唯一正确的做法：**改寄存器 `bpl` / `sil`**，让原函数自己把我们改过的值抄进去。

上一版还有第二个错：补丁点定在 `+0x6879A3F`，其实那是 `+0x6879A3E` 那条 7
字节指令的第 2 个字节。跳转照样生效（多出来的 `0x44` 就地变成 E9 的 REX 前缀），
后面的指令也刚好从 `+0x6879A45` 重新对齐，所以表面一切正常——但重放出来的
是 `mov [rcx+0x262], bl`，寄存器全错。

参与方怎么认
------------
`r9` 和 `r14` 就是两个参与方指针。认球队只要两跳：

    参与方 + 0x28 -> 人员对象 + 0x270 -> db::TEAM

`+0x278` 是国家队；没有国家队的球员会把球队重复写一份在 `+0x278`，所以
`+0x270` 为空时用它兜底。解出来的 `db::TEAM` 和 `--team-id` 解析出来的球队
地址是同一个指针空间，可以直接比较，不需要再去认名字。

日志里三次带牌事件的参与方 B 全都指向同一支球队，而 A 每次都不一样；对照
「玩家方 2 张黄」的实况，可以定出 **B(r14) 是犯规方、A(r9) 是被犯规方**。
表里的 `TBL_SIDE` 可以运行时切换，万一定反了不用重新打包。

计数为什么要分开
----------------
`TBL_SEQUENCE` 是「这个函数被调用了多少次」，包含所有事件类型（射门、传球、
越位……），和比赛里显示的判罚条数本来就不该相等。界面里分开显示：
调用次数 / 真判带牌事件 / 加重判罚 / 免判。

只在本场比赛的进程里生效，不写存档。
"""

from __future__ import annotations

import ctypes
import struct
import threading
import time
from ctypes import wintypes
from typing import Any, Sequence

from fmref_core import (
    MEM_COMMIT_RESERVE,
    MEM_RELEASE,
    PAGE_EXECUTE_READWRITE,
    Asm,
    rel32,
    write_bytes,
)
from referee_layout import LAYOUTS, RefereeLayout, find_entry

# --------------------------------------------------------------------------
# 代码洞布局
# --------------------------------------------------------------------------
CODE_OFFSET = 0x000
HANDLER_OFFSET = 0x600
CALL_STUB_OFFSET = 0x700
SCRATCH_OFFSET = 0x780       # 远程调用返回值暂存（别和表重叠）
ORIGINAL_OFFSET = 0x580      # 入口处的原始字节（`off` 靠它还原）
TABLE_OFFSET = 0x800
TABLE_SIZE = 0x140
RING_OFFSET = 0x940          # 最近事件环形缓冲
RING_SLOTS = 16
# 每条 0x40：结构体指针(8) + 主/次/写入/类型/两个标志(6*4) + 两支球队指针(16)
# + 调用方返回地址(8)。用 0x40 是为了索引只用一条 `shl 6`（0x20 也能用，
# 但塞不下两支球队指针；0x30 需要先乘 3，多一条指令还容易编错）。
RING_ENTRY = 0x40

# 目标队球员 person 指针集合。放在环缓冲之后（表区已经满了），
# 0xD40 + 0x2C0 = 0x1000，正好用满整页。
SQUAD_OFFSET = 0xD40
SQUAD_N = 0x00              # u32 命中个数
SQUAD_KEYS = 0x08           # u64[] person 指针
SQUAD_CAP = 64              # 8 + 64*8 = 0x208，塞得进 0x2C0
SQUAD_REGION = 0x2C0
#: 注入代码眼里集合的偏移（以表为基址）
SQUAD_DISP_N = SQUAD_OFFSET + SQUAD_N - TABLE_OFFSET
SQUAD_DISP_KEYS = SQUAD_OFFSET + SQUAD_KEYS - TABLE_OFFSET

# 表（cave + TABLE_OFFSET）字段
TBL_SEQUENCE = 0x00         # u64 判罚函数被调用的次数（所有事件类型）
TBL_STRUCT = 0x08           # u64 事件结构体指针
TBL_PART_A = 0x10           # u64 参与方 A（来自寄存器，不是结构体）
TBL_PART_B = 0x18           # u64 参与方 B
TBL_TEAM_A = 0x20           # u64 A 解出来的球队
TBL_TEAM_B = 0x28           # u64 B 解出来的球队
TBL_TEAM = 0x30             # u64 目标球队对象（Python 写）
TBL_CLUB = 0x38             # u64 目标俱乐部对象
TBL_PUNISHED = 0x40         # u64 加重判罚次数
TBL_SUPPRESSED = 0x48       # u64 免判次数
TBL_EXCEPTIONS = 0x50       # u64 VEH 兜底次数
TBL_CARDS = 0x58            # u64 真正带牌的判罚事件数
TBL_LAST_PRIMARY = 0x60     # u32 本次事件的原始判罚字节（主）
TBL_LAST_SECONDARY = 0x64   # u32 本次事件的原始判罚字节（次）
TBL_APPLIED = 0x68          # u32 本次实际写入的牌值（0 = 没改）
TBL_SIDE = 0x6C             # u32 犯规方在哪一侧：0 = A(r9)，1 = B(r14)
TBL_LEVEL = 0x70            # u32 力度 1/2/3
TBL_RING_INDEX = 0x74       # u32
TBL_RETADDR = 0x78          # u64 调用方的返回地址（诊断用）
TBL_TYPE = 0x80             # u32 事件类型（来自 r11b）
TBL_FLAG55 = 0x84           # u32 来自 r15b
TBL_FLAG56 = 0x88           # u32 来自 r12b
TBL_CARD_YELLOW = 0x8C      # u32 黄牌编码（默认取布局，可运行时改）
TBL_CARD_RED = 0x90         # u32 红牌编码
TBL_MAGIC = 0x98            # u64 身份标记
TBL_RSP = 0xA0              # u64 入口处的 rsp（诊断用）
TBL_TEAM_UID = 0xA8         # u32 目标球队的 uid（比指针可靠，见下）
TBL_KEY_A = 0xB0            # u64 参与方 A 用来比集合的键（person 指针）
TBL_KEY_B = 0xB8            # u64 参与方 B 的键
TBL_SQUAD_N = 0xC0          # u32 目标队球员个数（0 = 不启用集合匹配）
TBL_SQUAD_A = 0xC4          # u32 A 是否在集合里（1 = 是）
TBL_SQUAD_B = 0xC8          # u32 B 是否在集合里
TBL_TYPE_YELLOW = 0xD0      # u32 黄牌事件类型（默认 7 = MatchEventType.YellowCard）
TBL_TYPE_RED = 0xD4         # u32 红牌事件类型（默认 8 = MatchEventType.RedCard）

# 为什么必须连「事件类型」一起改
# ------------------------------
# 2026-11 真机半场实测（萨顿联 vs 波士顿联，0-1）：
#
#   调用  类型   bpl   实际画面
#   ─────────────────────────────────────────────
#   ×2     7     1    29' Topalloj 黄牌  ← 引擎自己判的，我们没动
#   ×2     7     1    42' Taylor   黄牌  ← 同上
#   ×4    0/4    0    4 次裁判上前警告，不出牌  ← 我们改成 bpl=1，毫无效果
#
# `MatchEventType`（dump.cs）：Goal=0 / PenaltyKick=4 / YellowCard=7 / RedCard=8。
# 牌值字节只对**类型 7 的事件**有意义；把类型 0/4 的调用塞个 bpl=1，
# 引擎照旧按「不是黄牌事件」处理，于是只出现警告动画。
#
# 结论：要出牌必须同时改 +0x262（类型）。这一条是上一版「改了没反应」的根因。

# 为什么按 uid 比而不是按指针比
# ------------------------------
# 比赛里的球队对象和「--team-id 解析出来的那个球队对象」经常**不是同一份内存**：
# 同一支球队可以同时存在多个 db::TEAM 实例（比赛用的、数据库里的、青年队的），
# vtable 全都是 db::TEAM，但地址不同。按指针比的结果就是「永远不相等」，
# 表现出来是「加重判罚」一直是 0、牌一张都没变。
# 而 db::TEAM 的 +0x0C 是它的 uid（数据库索引就是按这个建的），
# 同一支球队不管有几个实例，uid 都一样。所以改成比 uid。
#
# 【2026-11 修正】按 uid 比**依然是错的**，根因不在「实例不同」，而在
# `person + 0x270` 根本不是「本场代表哪队」：
#
#   * 真机上萨顿联本场 6 名吃牌/进球球员，`+0x270` 解出来全是别的俱乐部
#     （Urpens→本菲卡二队、Dunn→布莱顿、Njoku→马拉加、Carter→海运联…），
#     18 名首发没有一个指向萨顿联本身，所以 uid 永不相等 → 一次都没生效。
#   * `+0x270` 更像「注册权/母会」这类字段，不是比赛里的参赛关系。
#
# 现在改成**按人比**：目标队一队阵容的 26 个 person 指针做成一张表，
# 入射到判罚钩子里，用 `参与方 + 0x28`（就是 person）去查表。
# 这套关系已经逐条对过：
#
#   TEAM + 0x38 / +0x40   -> 一队阵容向量（ACTUAL_PLAYER*）
#   ACTUAL_PLAYER + 0x288 -> person（内嵌，不是指针）
#   MATCH_PLAYER  + 0x28  -> 同一个 person 对象（18/18 精确一致）
#
# 因为 person 对象在整局存档里是**全局唯一**的（同一个人无论出现在哪场比赛，
# 都是同一个地址），这张表不会因为换场、读档、多份比赛副本而失效。
# 老路（uid）保留着当兜底：集合为空时自动落回老逻辑。

MAGIC = 0x33465252464646    # "FFRFR3"
MAX_SLOTS = 8
#: 事件结构体 +0x262 的类型值（MatchEventType：7 = YellowCard，8 = RedCard）
TYPE_YELLOW = 7
TYPE_RED = 8
#: TBL_APPLIED 的哨兵值：这一轮是「免判」，确实把牌抹成了 0。
#: （0 本身表示「没动」，两者必须分开，否则日志会把「力度1 已有牌」误报成清0）
APPLIED_SUPPRESSED = 0xFF
MIN_VALID_POINTER = 0x100000

# 参与方对象 → 人员对象 → 球队对象，这条链是真机上量出来的：
#   participant + 0x28 -> person（vtable rva 0x4E2BA18）
#   person + 0x270     -> db::TEAM（vtable rva 0x4DE51A8）
#   person + 0x278     -> 没有国家队时会把球队重复写一份，所以当 0x270 为空时用它兜底
PERSON_OFFSET = 0x28
TEAM_SLOT = 0x270
TEAM_SLOT_FALLBACK = 0x278

WAIT_OBJECT_0 = 0
INFINITE_TIMEOUT_MS = 5000

# x64 CONTEXT 结构里 Rip 字段的偏移。实测得出，别照抄别处的 0xF8
# （那是浮点保存区，改了对指令指针没有影响）。见 tests/probe_rip.py。
CONTEXT_RIP_OFFSET = 0x80

LEVEL_NAMES = {
    1: "目标队犯规至少一张黄牌",
    2: "目标队犯规：没牌给黄，已有牌直接红",
    3: "目标队一犯规直接红",
}

#: 犯规方取法：0 = 参与方 A(r9)，1 = 参与方 B(r14)，2 = 自动（B 空就用 A）
SIDE_NAMES = {0: "A (r9)", 1: "B (r14)", 2: "自动"}
#: 默认按 A 当犯规方。真机上 +0x248（B）经常是 0，选 B 就永远匹配不上，
#: 表现就是「工具挂上了、计数也在动，但牌一张没变」。
DEFAULT_SIDE = 0


def pack_squad(squad: Sequence[int]) -> bytes:
    """把 person 指针表打包成注入代码读的格式（计数 + 定长数组）。"""
    keys = [int(x) for x in squad if int(x or 0) > 0][:SQUAD_CAP]
    blob = bytearray(SQUAD_REGION)
    struct.pack_into("<I", blob, SQUAD_N, len(keys))
    for index, key in enumerate(keys):
        struct.pack_into("<Q", blob, SQUAD_KEYS + index * 8, key)
    return bytes(blob)


def normalize_side(side: object) -> int:
    """0/1/2 之外的输入一律回落到默认值，免得把 3 写进表里让注入代码认不出。"""
    try:
        value = int(side)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return DEFAULT_SIDE
    return value if value in SIDE_NAMES else DEFAULT_SIDE


# --------------------------------------------------------------------------
# Windows API
# --------------------------------------------------------------------------
def _kernel32():
    from fm_collector.win32 import kernel32

    kernel32.CreateRemoteThread.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.CreateRemoteThread.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = ctypes.c_void_p
    kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    kernel32.GetProcAddress.restype = ctypes.c_void_p
    return kernel32


def _proc_address(name: bytes) -> int:
    kernel32 = _kernel32()
    module = kernel32.GetModuleHandleW("kernel32.dll")
    address = kernel32.GetProcAddress(module, name)
    if not address:
        raise RuntimeError(f"无法解析 Windows 函数 {name.decode('ascii')}")
    return int(address)


def _call_stub(function: int, arg1: int, arg2: int, result_address: int) -> bytes:
    code = bytearray()
    code += b"\x48\xB9" + struct.pack("<Q", arg1)
    code += b"\x48\xBA" + struct.pack("<Q", arg2)
    code += b"\x48\xB8" + struct.pack("<Q", function)
    code += b"\x48\x83\xEC\x28\xFF\xD0"
    code += b"\x48\xA3" + struct.pack("<Q", result_address)
    code += b"\x48\x83\xC4\x28\xC3"
    return bytes(code)


def _remote_call(process, cave: int, function: int, arg1: int, arg2: int = 0) -> int:
    """在游戏进程里远程调用一个 kernel32 函数（用来挂/摘 VEH）。"""
    kernel32 = _kernel32()
    result_address = cave + SCRATCH_OFFSET
    write_bytes(process, result_address, b"\0" * 8)
    stub_address = cave + CALL_STUB_OFFSET
    stub = _call_stub(function, arg1, arg2, result_address)
    write_bytes(process, stub_address, stub)
    kernel32.FlushInstructionCache(process.handle, ctypes.c_void_p(stub_address), len(stub))
    thread_id = wintypes.DWORD(0)
    thread = kernel32.CreateRemoteThread(
        process.handle, None, 0, ctypes.c_void_p(stub_address), None, 0, ctypes.byref(thread_id),
    )
    if not thread:
        raise RuntimeError("无法创建异常保护初始化线程")
    try:
        wait = kernel32.WaitForSingleObject(thread, INFINITE_TIMEOUT_MS)
        if wait != WAIT_OBJECT_0:
            raise RuntimeError(f"异常保护初始化等待失败：{wait}")
    finally:
        kernel32.CloseHandle(thread)
    from fm_collector.win32 import read_process_memory

    result = read_process_memory(process, result_address, 8)
    return struct.unpack("<Q", result)[0] if result and len(result) == 8 else 0


# --------------------------------------------------------------------------
# 注入代码
# --------------------------------------------------------------------------
def build_handler(base: int, protected_start: int, protected_end: int,
                  exit_address: int, table: int) -> bytes:
    """VEH：注入代码里一旦出异常，就把指令指针挪到出口，尽量不让 FM 闪退。

    两个容易踩的坑，这里都踩过了：

    * **要判断的是「指令地址」，不是「异常地址」。** 异常地址是出错的**数据**
      地址（比如读了一个空指针，那是 0x288 这种），跟代码保护区对不上；
      真正能说明「是我这段代码出的错」的是 CONTEXT.Rip。
    * **x64 的 CONTEXT.Rip 在偏移 0x80。** 参考项目写的是 0xF8，那是浮点保存区，
      改了对指令指针没有任何影响——所以它的兜底其实一直没生效过。
      这个偏移是实测出来的（见 tests/probe_rip.py：建一个挂起线程，
      让它的入口指向自己分配的代码，GetThreadContext 回来的 Rip 必然是那个地址）。
    """
    code = Asm(base)
    code.emit(b"\x48\x8B\x01")                             # rax = EXCEPTION_RECORD
    code.mov_reg_mem(10, 1, 8)                             # r10 = ContextRecord（rcx+8）
    code.emit(b"\x81\x38\x05\x00\x00\xC0")                 # 是访问违例吗
    code.jne32("search")
    code.mov_reg_mem(10, 10, CONTEXT_RIP_OFFSET)           # r10 = CONTEXT.Rip
    code.mov_reg_imm64(11, protected_start)
    code.cmp_reg_reg(10, 11)
    code.jb32("search")
    code.mov_reg_imm64(11, protected_end)
    code.cmp_reg_reg(10, 11)
    code.jae32("search")
    code.mov_reg_imm64(11, table + TBL_EXCEPTIONS)
    code.emit(b"\xF0\x49\xFF\x03")                         # lock inc qword [r11]
    code.mov_reg_imm64(11, exit_address)
    code.mov_mem_reg(2, CONTEXT_RIP_OFFSET, 11)            # CONTEXT.Rip = 出口
    code.emit(b"\xB8\xFF\xFF\xFF\xFF\xC3")                 # EXCEPTION_CONTINUE_EXECUTION
    code.label("search")
    code.emit(b"\x31\xC0\xC3")                             # EXCEPTION_CONTINUE_SEARCH
    return code.finish()


def build_hook(cave: int, layout: RefereeLayout, original: bytes,
               return_address: int) -> tuple[bytes, int, int, int]:
    """生成注入代码。

    整个思路只有一句话：**在结构体被写入之前，改掉那两个装牌值的寄存器。**

    命中点是 `mov byte [rcx+0x262], r11b`（类型），它后面紧跟
    `mov byte [rcx+0x260], bpl` 和 `mov byte [rcx+0x261], sil`。
    我们只覆盖第一条，重放它之后把 `bpl` / `sil` 改成想要的牌值，再跳回
    后面两条——它们自然就把改过的值存进结构体了。

    上一版走的是「改结构体 + 改调用方栈参数」，两条路都是死的：
    改结构体是在这两条 `mov` 之前写，写完立刻被覆盖；栈参数偏移本来就是错的
    （实测 `[rsp+0xC8]` 读到的是 246，不是牌值）。

    返回 (代码, 保护区起点, 保护区终点, 出口地址)。
    """
    code = Asm(cave)
    table = cave + TABLE_OFFSET
    struct_reg = layout.struct_register
    pa_reg, pb_reg = layout.participant_registers
    card_a, card_b = layout.card_registers

    # 重放被覆盖的那条指令（它是 `mov [rcx+0x262], r11b`，必须一字不差）
    code.emit(original)

    # 只在这里保存会被我们破坏的寄存器。特别提醒：
    #   rbx -> 后面要写 +0x254（bl）
    #   rbp/rsi -> 后面要写 +0x260/+0x261（bpl/sil），绝不能碰
    #   rax -> 后面 `mov edx, [rax+0x154ec]`
    saved = (0, 3, 9, 10, 11)          # rax rbx r9 r10 r11
    code.pushfq()
    for register in saved:
        code.push(register)
    code.label("protected_start")

    code.mov_reg_imm64(10, table)      # r10 = 表

    # ---- 类型和两个标志位：此时还在寄存器里，晚了就被结构体里的旧值顶掉了 ----
    code.movzx_low8(0, 11)             # r11b = 类型
    code.mov_mem_reg32(10, TBL_TYPE, 0)
    code.movzx_low8(0, 15)             # r15b
    code.mov_mem_reg32(10, TBL_FLAG55, 0)
    code.movzx_low8(0, 12)             # r12b
    code.mov_mem_reg32(10, TBL_FLAG56, 0)

    code.inc_mem64(10, TBL_SEQUENCE)
    code.mov_mem_reg(10, TBL_STRUCT, struct_reg)
    if pa_reg:
        code.mov_mem_reg(10, TBL_PART_A, pa_reg)
    if pb_reg:
        code.mov_mem_reg(10, TBL_PART_B, pb_reg)

    # ---- 原始牌值：从寄存器读，不能读结构体（那是上一个事件留下的）----
    code.movzx_low8(0, card_a)
    code.mov_mem_reg32(10, TBL_LAST_PRIMARY, 0)
    code.movzx_low8(0, card_b)
    code.mov_mem_reg32(10, TBL_LAST_SECONDARY, 0)

    code.mov_reg_imm32(11, 0)
    code.mov_mem_reg32(10, TBL_APPLIED, 11)

    # ---- 「真正带牌的判罚事件」：两个字节里有任意一个非 0 ----
    code.mov_reg32_mem(0, 10, TBL_LAST_PRIMARY)
    code.test_reg_reg(0, 0)
    code.jne32("count_card")
    code.mov_reg32_mem(0, 10, TBL_LAST_SECONDARY)
    code.test_reg_reg(0, 0)
    code.je32("no_card")
    code.label("count_card")
    code.inc_mem64(10, TBL_CARDS)
    code.label("no_card")

    if pa_reg and pb_reg:
        _resolve_team(code, 10, pa_reg, TBL_TEAM_A, "team_a")
        _resolve_team(code, 10, pb_reg, TBL_TEAM_B, "team_b")

        # ---- 新路径：按「这个人是不是目标队的」认，优先于按 uid 认球队 ----
        # 集合为空时直接跳到老逻辑，所以老行为一个字都没变。
        code.mov_reg32_mem(0, 10, TBL_SQUAD_N)
        code.test_reg_reg(0, 0)
        code.je32("legacy")

        _squad_key(code, 10, pa_reg, TBL_KEY_A, "ka")
        _squad_key(code, 10, pb_reg, TBL_KEY_B, "kb")

        code.mov_reg_imm32(11, 0)
        code.mov_mem_reg32(10, TBL_SQUAD_A, 11)
        code.mov_mem_reg32(10, TBL_SQUAD_B, 11)

        code.mov_reg_mem(0, 10, TBL_KEY_A)
        _squad_test(code, 10, 0, "sa", "sa_hit", "sa_miss")
        code.label("sa_hit")
        code.mov_reg_imm32(11, 1)
        code.mov_mem_reg32(10, TBL_SQUAD_A, 11)
        code.label("sa_miss")

        code.mov_reg_mem(0, 10, TBL_KEY_B)
        _squad_test(code, 10, 0, "sb", "sb_hit", "sb_miss")
        code.label("sb_hit")
        code.mov_reg_imm32(11, 1)
        code.mov_mem_reg32(10, TBL_SQUAD_B, 11)
        code.label("sb_miss")

        # A 在集合里 = 我们的人犯规 → 加重；只 B 在 = 对手对我们犯规 → 免判。
        # side=1 时把两者反过来（沿用老参数的含义）。
        code.mov_reg32_mem(11, 10, TBL_SQUAD_A)
        code.test_reg_reg(11, 11)
        code.jne32("sq_by_a")
        code.mov_reg32_mem(11, 10, TBL_SQUAD_B)
        code.test_reg_reg(11, 11)
        code.jne32("sq_by_b")
        code.jmp32("legacy")

        # A 命中：side=0 当犯规方，side=1 当被犯规方
        code.label("sq_by_a")
        code.mov_reg32_mem(0, 10, TBL_SIDE)
        code.cmp_reg_imm(0, 1, size=32)
        code.je32("sq_go_victim")
        code.jmp32("sq_go_offender")

        # 只 B 命中：反过来
        code.label("sq_by_b")
        code.mov_reg32_mem(0, 10, TBL_SIDE)
        code.cmp_reg_imm(0, 1, size=32)
        code.je32("sq_go_offender")
        code.jmp32("sq_go_victim")

        # 诊断模式（目标球队指针为 0）只记录不改判罚
        code.label("sq_go_offender")
        code.mov_reg_mem(0, 10, TBL_TEAM)
        code.test_reg_reg(0, 0)
        code.je32("exit")
        code.jmp32("offender_hit")

        code.label("sq_go_victim")
        code.mov_reg_mem(0, 10, TBL_TEAM)
        code.test_reg_reg(0, 0)
        code.je32("exit")
        code.jmp32("victim_hit")

        code.label("legacy")
        # ---- 谁是犯规方？TBL_SIDE 决定 ----
        #   0 = 参与方 A(r9) 是犯规方，B 是被犯规方（默认；FM26 那份训练器的语义：
        #       它把 +0x240 那个参与方当"自己人"→ 免判，+0x248 那个当"对手"→ 直红）
        #   1 = 反过来
        #   2 = 自动：B 有球队就按 B，B 是空就按 A
        #       （真机上大量事件的 +0x248 是 0，B 当犯规方时会永远匹配不上，
        #        这就是「力度 3 完全没反应」的直接原因）
        code.mov_reg_mem(11, 10, TBL_TEAM)
        code.test_reg_reg(11, 11)
        code.je32("exit")
        code.mov_reg32_mem(0, 10, TBL_SIDE)
        code.cmp_reg_imm(0, 2, size=32)
        code.jne32("pick_side")
        code.mov_reg_mem(11, 10, TBL_TEAM_B)
        code.test_reg_reg(11, 11)
        code.jne32("side_b")
        code.jmp32("side_a")
        code.label("pick_side")
        code.test_reg_reg(0, 0)
        code.jne32("side_b")
        code.label("side_a")
        _team_hit(code, 10, TBL_TEAM_A, "a_off", "offender_hit")
        _team_hit(code, 10, TBL_TEAM_B, "a_vic", "victim_hit")
        code.jmp32("exit")
        code.label("side_b")
        _team_hit(code, 10, TBL_TEAM_B, "b_off", "offender_hit")
        _team_hit(code, 10, TBL_TEAM_A, "b_vic", "victim_hit")
        code.jmp32("exit")

        # ---- 目标队犯规：按力度加重 ----
        code.label("offender_hit")
        code.inc_mem64(10, TBL_PUNISHED)
        code.mov_reg32_mem(11, 10, TBL_LEVEL)              # r11d = 力度
        code.mov_reg32_mem(0, 10, TBL_LAST_PRIMARY)        # eax = 当前牌值
        code.mov_reg32_mem(3, 10, TBL_CARD_YELLOW)         # ebx = 黄牌编码
        code.cmp_reg_reg(0, 3)
        code.jae32("has_card")
        # 本来没有牌
        code.cmp_reg_imm(11, 3, size=32)
        code.je32("force_red")
        code.mov_reg_reg(11, 3)                            # 给黄牌
        code.jmp32("apply")
        code.label("force_red")
        code.mov_reg32_mem(11, 10, TBL_CARD_RED)
        code.jmp32("apply")
        # 已经有牌
        code.label("has_card")
        code.cmp_reg_imm(11, 1, size=32)
        code.je32("exit")                                  # 力度 1：不动
        code.mov_reg32_mem(11, 10, TBL_CARD_RED)
        code.label("apply")
        code.mov_mem_reg32(10, TBL_APPLIED, 11)
        code.mov_low8_from(card_a, 11)
        code.mov_low8_from(card_b, 11)
        # 事件类型也要改：牌值字节只对「黄牌事件(7)」有意义，
        # 原类型是 0/4 时塞个 bpl=1 只会得到一句口头警告。
        code.mov_reg32_mem(0, 10, TBL_TYPE_YELLOW)         # eax = 7
        code.cmp_reg_reg(11, 3)                            # 和 ebx(黄牌编码) 比
        code.je32("type_ready")
        code.mov_reg32_mem(0, 10, TBL_TYPE_RED)            # eax = 8
        code.label("type_ready")
        code.mov_mem8_from_al(struct_reg, 0x262)
        code.jmp32("exit")

        # ---- 对手对目标队的犯规：抹掉 ----
        code.label("victim_hit")
        code.inc_mem64(10, TBL_SUPPRESSED)
        # 用哨兵值区分「真的把牌清了」和「力度 1 遇到已有牌所以没动」——
        # 两者 applied 都是 0，光看 0 分不出来，日志会一直误报「清0」。
        code.mov_reg_imm32(11, APPLIED_SUPPRESSED)
        code.mov_mem_reg32(10, TBL_APPLIED, 11)
        code.mov_reg_imm32(11, 0)
        code.mov_low8_from(card_a, 11)
        code.mov_low8_from(card_b, 11)

    code.label("protected_end")
    # 正常出口：记进环缓冲（界面上的「最近判罚事件」）。
    # VEH 兜底要跳过这一步，那时寄存器可能是垃圾。
    code.label("exit")
    code.mov_reg_imm64(10, table)
    _ring_write(code, 10, 3, 0)
    code.label("exit_veh")
    for register in reversed(saved):
        code.pop(register)
    code.popfq()
    code.emit(b"\xE9")
    code.emit(rel32(cave + code.here + 4, return_address))

    result = code.finish()
    if len(result) >= HANDLER_OFFSET:
        raise RuntimeError("裁判代码区溢出")
    return (
        result,
        cave + code.labels["protected_start"],
        cave + code.labels["protected_end"],
        cave + code.labels["exit_veh"],
    )


def _squad_key(code: Asm, table_reg: int, source_reg: int, slot: int, tag: str) -> None:
    """把「参与方 -> 用来比集合的键」算出来写进表里。

        参与方 + 0x28 -> person

    指针不像个地址时退回参与方本身，这样至少不会踩空；真机上传进来的都是
    正常指针，退回分支只是防御。
    """
    raw, done = f"{tag}_raw", f"{tag}_done"
    code.mov_reg_reg(0, source_reg)
    code.cmp_reg_imm(0, MIN_VALID_POINTER)
    code.jb32(raw)
    code.mov_reg_mem(0, 0, PERSON_OFFSET)
    code.cmp_reg_imm(0, MIN_VALID_POINTER)
    code.jb32(raw)
    code.mov_mem_reg(table_reg, slot, 0)
    code.jmp32(done)
    code.label(raw)
    code.mov_mem_reg(table_reg, slot, source_reg)
    code.label(done)


def _squad_test(code: Asm, table_reg: int, key_reg: int, tag: str,
                hit_label: str, miss_label: str) -> None:
    """``key_reg`` 在不在目标队球员表里？命中跳 ``hit_label``。

    用 rbx 当游标、r9 当临时寄存器（这两个在保护区里，退出时会还原，
    而且到这里它们原本的值已经没用上了）。循环体固定大小，和人数无关。

    **步长必须是 8**：表里是指针数组，写成 1 也能编过，但只有第 0/8/16/24
    次会读到真正的表项，于是只有前 4 个人会被比对到——其余全部漏判，
    而且表面上看不出来（照样有命中、照样不崩）。
    """
    loop = f"{tag}_loop"
    code.mov_reg32_mem(11, table_reg, TBL_SQUAD_N)
    code.mov_reg_imm32(3, 0)
    code.label(loop)
    code.cmp_reg_reg(3, 11)
    code.jae32(miss_label)
    code.mov_reg_mem_index(9, table_reg, 3, SQUAD_DISP_KEYS, scale=8)
    code.cmp_reg_reg(key_reg, 9)
    code.je32(hit_label)
    code.inc_reg32(3)
    code.jmp32(loop)


def _team_hit(code: Asm, table_reg: int, slot: int, tag: str, target: str) -> None:
    """表里 ``slot`` 那个球队指针是不是目标队？是就跳到 ``target``。

    判据是 uid（`[球队+0x0C]`）而不是指针相等：同一支球队在比赛里会另有一个
    db::TEAM 实例，地址不同、uid 相同。表里 uid 为 0（没传）时才退回比指针。
    """
    skip = f"{tag}_skip"
    code.mov_reg_mem(0, table_reg, slot)
    code.test_reg_reg(0, 0)
    code.je32(skip)
    # 先看表里有没有 uid。没有就直接比指针——**不能先去读 [球队+0x0C]**，
    # 万一拿到的是个已经失效的地址就会踩空（VEH 兜得住，但没必要冒险）。
    code.mov_reg32_mem(11, table_reg, TBL_TEAM_UID)
    code.test_reg_reg(11, 11)
    code.je32(f"{tag}_ptr")
    code.mov_reg32_mem(3, 0, 0x0C)              # ebx = 球队 uid
    code.cmp_reg_reg(3, 11)
    code.je32(target)
    code.jmp32(skip)
    code.label(f"{tag}_ptr")
    code.mov_reg_mem(11, table_reg, TBL_TEAM)
    code.cmp_reg_reg(0, 11)
    code.je32(target)
    code.label(skip)


def _resolve_team(code: Asm, table_reg: int, source_reg: int,
                  out_disp: int, tag: str) -> None:
    """把参与方对象一路解到球队对象，写进表里。

        参与方 + 0x28 -> 人员对象 + 0x270 -> db::TEAM

    这条链是实测出来的（participant vtable rva 0x4F43B18，
    person 0x4E2BA18，TEAM 0x4DE51A8）。只做两次解引用，而且每次都先检查
    指针是否像个地址——真正会崩的是拿垃圾地址去读，所以宁可什么都不做。
    """
    zero, store, done = f"{tag}_zero", f"{tag}_store", f"{tag}_done"
    code.mov_reg_reg(0, source_reg)
    code.cmp_reg_imm(0, MIN_VALID_POINTER)
    code.jb32(zero)
    code.mov_reg_mem(0, 0, PERSON_OFFSET)
    code.cmp_reg_imm(0, MIN_VALID_POINTER)
    code.jb32(zero)
    code.mov_reg_reg(11, 0)                       # r11 = 人员对象
    code.mov_reg_mem(0, 11, TEAM_SLOT)
    code.test_reg_reg(0, 0)
    code.jne32(store)
    code.mov_reg_mem(0, 11, TEAM_SLOT_FALLBACK)
    code.label(store)
    code.mov_mem_reg(table_reg, out_disp, 0)
    code.jmp32(done)
    code.label(zero)
    code.mov_reg_imm32(0, 0)
    code.mov_mem_reg(table_reg, out_disp, 0)
    code.label(done)


def _ring_write(code: Asm, table_reg: int, index_reg: int, scratch: int) -> None:
    """把本次事件写进环形缓冲（诊断用，界面里显示最近事件）。

    数据全部从表里取，不再去读事件结构体——钩子是在结构体被写**之前**
    执行的，这时候读结构体拿到的是上一个事件的内容。

    ``index_reg`` 必须能当**内存基址**用（rsp/r12 不行，它们隐含 SIB），
    所以这里用 rbx。
    """
    code.mov_reg32_mem(index_reg, table_reg, TBL_RING_INDEX)
    code.inc_reg32(index_reg)
    code.and_reg32_imm8(index_reg, 0x0F)
    code.mov_mem_reg32(table_reg, TBL_RING_INDEX, index_reg)
    code.shl_reg32_imm8(index_reg, 6)
    code.lea_reg_index(index_reg, table_reg, index_reg, RING_OFFSET - TABLE_OFFSET)
    code.mov_reg_mem(scratch, table_reg, TBL_STRUCT)
    code.mov_mem_reg(index_reg, 0x00, scratch)
    for disp, source in (
        (0x08, TBL_LAST_PRIMARY),
        (0x0C, TBL_LAST_SECONDARY),
        (0x10, TBL_APPLIED),
        (0x14, TBL_TYPE),
        (0x18, TBL_FLAG55),
        (0x1C, TBL_FLAG56),
    ):
        code.mov_reg32_mem(scratch, table_reg, source)
        code.mov_mem_reg32(index_reg, disp, scratch)
    # 两支球队指针：有了它，界面和诊断脚本才能直接说「这次犯规是谁对谁」。
    code.mov_reg_mem(scratch, table_reg, TBL_TEAM_A)
    code.mov_mem_reg(index_reg, 0x20, scratch)
    code.mov_reg_mem(scratch, table_reg, TBL_TEAM_B)
    code.mov_mem_reg(index_reg, 0x28, scratch)
    code.mov_reg_mem(scratch, table_reg, TBL_RETADDR)
    code.mov_mem_reg(index_reg, 0x30, scratch)


# --------------------------------------------------------------------------
# hook 控制器
# --------------------------------------------------------------------------
class TargetRefereeHook:
    """安装 / 卸载判罚 hook，并在一个独立线程里把表读到内存供界面显示。

    和上一版最大的区别：**不再需要「学习谁是目标队的人」**。注入代码自己
    顺着「参与方 → 人员 → 球队」解一遍，拿到的就是 `db::TEAM` 指针，和
    `--team-id` 解析出来的球队地址是同一个指针空间，可以直接比。
    """

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.pid = 0
        self.hook = 0
        self.cave = 0
        self.team_address = 0
        self.club_address = 0
        self.team_uid = 0
        self.level = 0
        self.side = DEFAULT_SIDE
        self.diagnose = False
        self.veh_handle = 0
        self.original = b""
        self.patch = b""
        self.layout: RefereeLayout | None = None
        self.error: str | None = None
        self.observed = 0
        self.cards = 0
        self.distinct_cards = 0
        self._ring_seen = -1
        self._last_key: tuple[int, int, int] | None = None
        self.punished = 0
        self.suppressed = 0
        self.exceptions = 0
        self.last_primary = 0
        self.last_secondary = 0
        self.applied = 0
        self.event_type = 0
        self.participant_a = 0
        self.participant_b = 0
        self.team_a = 0
        self.team_b = 0
        self.key_a = 0
        self.key_b = 0
        self.squad_a = 0
        self.squad_b = 0
        self.squad_size = 0
        self.card_yellow = 1                    # 装好后会被表里的实际值覆盖
        self.card_red = 3
        self.type_yellow = TYPE_YELLOW
        self.type_red = TYPE_RED
        self.squad: tuple[int, ...] = ()
        self.events: list[dict[str, Any]] = []
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- 状态 ----
    def _refresh(self) -> None:
        if not self.pid or not self.cave:
            return
        try:
            from fm_collector.win32 import open_process, read_process_memory

            with open_process(self.pid) as process:
                row = read_process_memory(process, self.cave + TABLE_OFFSET, TABLE_SIZE)
        except Exception:  # noqa: BLE001
            return
        if not row or len(row) < TABLE_SIZE:
            return
        self._consume(row)

    def _consume(self, row: bytes) -> None:
        self.observed = struct.unpack_from("<Q", row, TBL_SEQUENCE)[0]
        self.cards = struct.unpack_from("<Q", row, TBL_CARDS)[0]
        self.punished = struct.unpack_from("<Q", row, TBL_PUNISHED)[0]
        self.suppressed = struct.unpack_from("<Q", row, TBL_SUPPRESSED)[0]
        self.exceptions = struct.unpack_from("<Q", row, TBL_EXCEPTIONS)[0]
        self.last_primary = struct.unpack_from("<I", row, TBL_LAST_PRIMARY)[0]
        self.last_secondary = struct.unpack_from("<I", row, TBL_LAST_SECONDARY)[0]
        self.applied = struct.unpack_from("<I", row, TBL_APPLIED)[0]
        self.event_type = struct.unpack_from("<I", row, TBL_TYPE)[0]
        self.participant_a = struct.unpack_from("<Q", row, TBL_PART_A)[0]
        self.participant_b = struct.unpack_from("<Q", row, TBL_PART_B)[0]
        self.team_a = struct.unpack_from("<Q", row, TBL_TEAM_A)[0]
        self.team_b = struct.unpack_from("<Q", row, TBL_TEAM_B)[0]
        self.key_a = struct.unpack_from("<Q", row, TBL_KEY_A)[0]
        self.key_b = struct.unpack_from("<Q", row, TBL_KEY_B)[0]
        self.squad_a = struct.unpack_from("<I", row, TBL_SQUAD_A)[0]
        self.squad_b = struct.unpack_from("<I", row, TBL_SQUAD_B)[0]
        self.squad_size = struct.unpack_from("<I", row, TBL_SQUAD_N)[0]
        self.card_yellow = struct.unpack_from("<I", row, TBL_CARD_YELLOW)[0]
        self.card_red = struct.unpack_from("<I", row, TBL_CARD_RED)[0]
        self.type_yellow = struct.unpack_from("<I", row, TBL_TYPE_YELLOW)[0]
        self.type_red = struct.unpack_from("<I", row, TBL_TYPE_RED)[0]

    def status(self) -> dict[str, Any]:
        with self.lock:
            self._refresh()
            return {
                "installed": bool(self.hook),
                "layout": self.layout.key if self.layout else None,
                "game": self.layout.display_name if self.layout else None,
                "team_address": hex(self.team_address) if self.team_address else None,
                "club_address": hex(self.club_address) if self.club_address else None,
                "team_uid": self.team_uid,
                "level": self.level,
                "mode_name": LEVEL_NAMES.get(self.level, "未启用"),
                "diagnose": self.diagnose,
                "side": self.side,
                "side_name": SIDE_NAMES.get(self.side, "?"),
                "observed": self.observed,
                "cards": self.cards,
                "distinct_cards": self.distinct_cards,
                "punished": self.punished,
                "suppressed": self.suppressed,
                "protected_exceptions": self.exceptions,
                "last_primary": self.last_primary,
                "last_secondary": self.last_secondary,
                "applied": self.applied,
                "event_type": self.event_type,
                "participant_a": hex(self.participant_a) if self.participant_a else None,
                "participant_b": hex(self.participant_b) if self.participant_b else None,
                "team_a": hex(self.team_a) if self.team_a else None,
                "team_b": hex(self.team_b) if self.team_b else None,
                "key_a": hex(self.key_a) if self.key_a else None,
                "key_b": hex(self.key_b) if self.key_b else None,
                "squad_size": self.squad_size,
                "squad_a": self.squad_a,
                "squad_b": self.squad_b,
                "card_yellow": self.card_yellow,
                "card_red": self.card_red,
                "type_yellow": self.type_yellow,
                "type_red": self.type_red,
                "events": self.events[-12:],
                "error": self.error,
            }

    # ---- 安装 / 卸载 ----
    def apply(self, level: int, team_address: int, club_address: int = 0,
              layout: RefereeLayout | None = None,
              learn: bool = True, side: int = DEFAULT_SIDE,
              yellow: int | None = None, red: int | None = None,
              team_uid: int = 0,
              squad: Sequence[int] = ()) -> dict[str, Any]:
        """安装 hook。

        ``learn=False`` 是只读诊断模式：照常观测判罚事件、照常把两个参与方
        解成球队，但不把目标球队写进表里，因此永远不会改动判罚。

        ``squad`` 是目标队球员的 person 指针集合。给了它就走「按人认队」，
        这是唯一在真机上有效的判据；不给就落回按球队 uid 的老逻辑。
        """
        with self.lock:
            try:
                level = int(level or 0)
                squad = tuple(int(x) for x in squad if int(x or 0) > 0)[:SQUAD_CAP]
                if level not in {1, 2, 3}:
                    self.uninstall()
                    self.error = None
                    return self.status()
                if not team_address:
                    self.uninstall()
                    self.error = "还没拿到目标球队地址"
                    return self.status()
                if layout is None:
                    layout = self._detect_layout()
                if layout is None:
                    raise RuntimeError("当前运行的 FM 版本暂不支持裁判 hook")
                if self.hook and (
                    self.pid != self._pid() or self.team_address != team_address
                    or self.club_address != club_address or self.level != level
                    or self.side != int(side) or self.layout.key != layout.key
                    or self.squad != squad
                ):
                    self.uninstall()
                if not self.hook:
                    self._install(
                        team_address, club_address, level, layout,
                        monitor=learn, side=side, yellow=yellow, red=red,
                        team_uid=team_uid, squad=squad,
                    )
                else:
                    self.set_level(level)
                    self.set_side(side)
                self.error = None
            except Exception as error:  # noqa: BLE001
                self.error = str(error)
                if not self.hook:
                    self._clear()
            return self.status()

    def close(self) -> None:
        with self.lock:
            self.uninstall()

    def _write_table(self, offset: int, payload: bytes) -> None:
        """改表里的一个字段。

        **不能用引擎的 `write_process_memory`**：表在代码洞里，是
        `PAGE_EXECUTE_READWRITE`，引擎那条路会把可执行页的写入交给一个
        `tools/fmodd_hook_core.dll`——打包后的 exe 里没有这个 DLL，
        于是「切换力度/犯规方」这种运行中改表的操作会直接报
        `referee-lab C++ hook core is missing`（装得上、改不了）。
        这里用自己实现的 `write_bytes`：放开保护 → 写 → 读回校验 → 回滚。
        """
        from fm_collector.win32 import open_process

        with open_process(self.pid, write_memory=True) as process:
            write_bytes(process, self.cave + TABLE_OFFSET + offset, payload)

    def set_level(self, level: int) -> None:
        if not self.hook:
            return
        self.level = int(level)
        self._write_table(TBL_LEVEL, struct.pack("<I", self.level))

    def set_side(self, side: int) -> None:
        """指定「犯规方」在哪个槽：0 = 参与方 A(r9)，1 = 参与方 B(r14)。"""
        if not self.hook:
            return
        self.side = normalize_side(side)
        self._write_table(TBL_SIDE, struct.pack("<I", self.side))

    def set_card_codes(self, yellow: int, red: int) -> None:
        if not self.hook:
            return
        self._write_table(TBL_CARD_YELLOW, struct.pack("<I", int(yellow)))
        self._write_table(TBL_CARD_RED, struct.pack("<I", int(red)))

    def set_squad(self, squad: Sequence[int]) -> None:
        """换一张球员表（换场、补注册之后用，不用重装 hook）。"""
        if not self.hook:
            return
        from fm_collector.win32 import open_process

        keys = [int(x) for x in squad if int(x or 0) > 0][:SQUAD_CAP]
        with open_process(self.pid, write_memory=True) as process:
            write_bytes(process, self.cave + SQUAD_OFFSET, pack_squad(keys))
            write_bytes(process, self.cave + TABLE_OFFSET + TBL_SQUAD_N,
                        struct.pack("<I", len(keys)))
        self.squad = tuple(keys)

    def _pid(self) -> int:
        from tools.initial_data_audit import select_process_layout

        pid, _path, _layout = select_process_layout()
        return int(pid)

    def _detect_layout(self) -> RefereeLayout | None:
        from tools.initial_data_audit import select_process_layout

        _pid, _path, game_layout = select_process_layout()
        return LAYOUTS.get(str(getattr(game_layout, "key", "")).lower())

    @staticmethod
    def _allocate_near(process, hook: int) -> int:
        kernel32 = _kernel32()
        origin = hook & ~0xFFFF
        for distance in range(0x10000, 0x70000000, 0x10000):
            for hint in (origin + distance, max(0x10000, origin - distance)):
                address = int(kernel32.VirtualAllocEx(
                    process.handle, ctypes.c_void_p(hint), 0x1000,
                    MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE,
                ) or 0)
                if address and abs(address - hook) < 0x7FFFFFFF:
                    return address
                if address:
                    kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(address), 0, MEM_RELEASE)
        raise RuntimeError("无法在判罚代码附近分配内存")

    def _install(self, team_address: int, club_address: int, level: int,
                 layout: RefereeLayout, monitor: bool = True, side: int = DEFAULT_SIDE,
                 yellow: int | None = None, red: int | None = None,
                 team_uid: int = 0, squad: Sequence[int] = ()) -> None:
        from fm_collector.win32 import find_module, open_process, read_process_memory
        from tools.initial_data_audit import GAME_PLUGIN

        pid = self._pid()
        with open_process(pid, write_memory=True, create_thread=True) as process:
            module = find_module(process, GAME_PLUGIN)
            if not module:
                raise RuntimeError("game_plugin.dll 还没加载（先进一场比赛再试）")
            image = read_process_memory(process, module.base_address, module.size) or b""
            # 上次崩溃、或另一个实例，很可能把 hook 留在进程里。这时入口 7 个
            # 字节已经是 E9，特征码必然匹配不上，报「已被占用」就把人卡死了
            # （界面上「停止并恢复」只清得掉自己的，清不掉别人的）。
            # 所以先自动接管：只认带本工具 MAGIC 的代码洞，别人的 hook 一律拒绝。
            leftover = find_installed(pid, module)
            if leftover:
                remove_installed(pid, module, leftover)
                time.sleep(0.05)
                image = read_process_memory(process, module.base_address, module.size) or b""
            offset, hits = find_entry(image, layout)
            if offset < 0:
                # 特征码找不到，最常见的原因是入口已经被打过补丁了
                # （另一个实例、别的 hook、或者上次崩溃留下的残留）——
                # 这种情况要给出能看懂的提示，而不是一句「命中 0 处」。
                if layout.patch_tail in image:
                    raise RuntimeError(
                        "判罚入口已被别的程序占用（不是本工具留下的 hook）。"
                        "常见原因是 FMODD 之类的同类补丁，或游戏刚崩溃还没退干净。"
                    )
                raise RuntimeError(
                    f"判罚特征码命中 {hits} 处（FM{layout.key[2:]}），拒绝安装"
                )
            original = image[offset:offset + layout.original_size]
            if len(original) != layout.original_size:
                raise RuntimeError("判罚入口指令和预期不一致")
            if original != layout.original_bytes:
                raise RuntimeError(
                    "判罚入口字节和已知的指令不一致（游戏可能更新过），拒绝安装"
                )
            # 入口如果已经被别人打了补丁（另一个实例、FMODD 的黑哨、或者上次
            # 崩溃留下的残留），就不能再覆盖——否则会把对方的代码洞一起废掉。
            if original and original[0] == 0xE9:
                raise RuntimeError(
                    "判罚入口已经被占用（可能是另一个实例或别的 hook）。"
                    "请先关掉其它实例，或用命令行 `off` 清理残留。"
                )
            hook = module.base_address + offset
            cave = self._allocate_near(process, hook)
            veh_handle = 0
            try:
                code, protected_start, protected_end, exit_address = build_hook(
                    cave, layout, original, hook + layout.original_size,
                )
                handler = build_handler(
                    cave + HANDLER_OFFSET, protected_start, protected_end,
                    exit_address, cave + TABLE_OFFSET,
                )
                write_bytes(process, cave, b"\0" * 0x1000)
                write_bytes(process, cave, code)
                write_bytes(process, cave + HANDLER_OFFSET, handler)
                write_bytes(process, cave + ORIGINAL_OFFSET, original)
                table = bytearray(TABLE_SIZE)
                struct.pack_into("<Q", table, TBL_MAGIC, MAGIC)
                # 诊断模式下故意不写目标球队：注入代码会因为「目标为 0」
                # 直接跳过所有改判，但仍然把两个参与方解出来给人看。
                struct.pack_into("<Q", table, TBL_TEAM,
                                 0 if not monitor else team_address)
                struct.pack_into("<Q", table, TBL_CLUB, club_address)
                struct.pack_into("<I", table, TBL_TEAM_UID, int(team_uid) & 0xFFFFFFFF)
                struct.pack_into("<I", table, TBL_LEVEL, int(level))
                struct.pack_into("<I", table, TBL_SIDE, normalize_side(side))
                struct.pack_into("<I", table, TBL_CARD_YELLOW,
                                 int(layout.card_yellow if yellow is None else yellow))
                struct.pack_into("<I", table, TBL_CARD_RED,
                                 int(layout.card_red if red is None else red))
                struct.pack_into("<I", table, TBL_TYPE_YELLOW, TYPE_YELLOW)
                struct.pack_into("<I", table, TBL_TYPE_RED, TYPE_RED)
                struct.pack_into("<I", table, TBL_SQUAD_N, len(squad))
                write_bytes(process, cave + TABLE_OFFSET, bytes(table))
                if squad:
                    write_bytes(process, cave + SQUAD_OFFSET, pack_squad(squad))
                kernel32 = _kernel32()
                kernel32.FlushInstructionCache(process.handle, ctypes.c_void_p(cave), 0xA00)
                veh_handle = _remote_call(
                    process, cave, _proc_address(b"AddVectoredExceptionHandler"), 1,
                    cave + HANDLER_OFFSET,
                )
                if not veh_handle:
                    raise RuntimeError("FM 没有接受异常保护处理器")
                patch = b"\xE9" + rel32(hook + 5, cave) + b"\x90" * (layout.original_size - 5)
                write_bytes(process, hook, patch)
            except Exception:
                safe_to_free = not veh_handle
                if veh_handle:
                    try:
                        safe_to_free = bool(_remote_call(
                            process, cave, _proc_address(b"RemoveVectoredExceptionHandler"),
                            veh_handle,
                        ))
                    except Exception:  # noqa: BLE001
                        safe_to_free = False
                if safe_to_free:
                    kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(cave), 0, MEM_RELEASE)
                raise
            self.pid, self.hook, self.cave = pid, hook, cave
            self.team_address, self.club_address, self.level = team_address, club_address, level
            self.team_uid = int(team_uid or 0)
            self.squad = tuple(squad)
            self.side = normalize_side(side)
            self.diagnose = not monitor
            self.veh_handle = veh_handle
            self.original, self.patch = original, patch
            self.layout = layout
            self.events = []
            self.distinct_cards = 0
            self._ring_seen = -1
            self._last_key = None
            if monitor:
                self._start_monitor()

    def _clear_leftover(self) -> None:
        """把进程里「本工具留下的」hook 摘干净（不管是谁装的）。"""
        try:
            from fm_collector.win32 import find_module
            from tools.initial_data_audit import GAME_PLUGIN

            pid = self._pid()
            with open_process_safe(pid) as process:
                module = find_module(process, GAME_PLUGIN)
            if module:
                found = find_installed(pid, module)
                if found:
                    remove_installed(pid, module, found)
        except Exception:  # noqa: BLE001
            pass

    def uninstall(self) -> None:
        self._stop_monitor()
        if not self.hook:
            # 界面上的「停止并恢复」必须连「不是本实例装的」残留一起清掉，
            # 否则用户会被卡在「入口被占用」上永远出不来（这就是上一版）。
            self._clear_leftover()
            self._clear()
            return
        try:
            from fm_collector.win32 import open_process, read_process_memory

            with open_process(self.pid, write_memory=True, create_thread=True) as process:
                if read_process_memory(process, self.hook, len(self.patch)) == self.patch:
                    write_bytes(process, self.hook, self.original)
                time.sleep(0.1)
                removable = True
                if self.veh_handle:
                    removable = bool(_remote_call(
                        process, self.cave,
                        _proc_address(b"RemoveVectoredExceptionHandler"), self.veh_handle,
                    ))
                if removable and self.cave:
                    _kernel32().VirtualFreeEx(
                        process.handle, ctypes.c_void_p(self.cave), 0, MEM_RELEASE,
                    )
        except Exception:  # noqa: BLE001
            pass
        self._clear()

    def _clear(self) -> None:
        self.pid = self.hook = self.cave = 0
        self.team_address = self.club_address = self.level = 0
        self.team_uid = 0
        self.side = DEFAULT_SIDE
        self.diagnose = False
        self.veh_handle = 0
        self.original = self.patch = b""
        self.layout = None
        self.observed = self.cards = self.punished = self.suppressed = 0
        self.distinct_cards = 0
        self._ring_seen = -1
        self._last_key = None
        self.exceptions = 0
        self.last_primary = self.last_secondary = self.applied = 0
        self.event_type = 0
        self.participant_a = self.participant_b = 0
        self.team_a = self.team_b = 0
        self.key_a = self.key_b = 0
        self.squad_a = self.squad_b = self.squad_size = 0
        self.squad = ()
        self.events = []

    # ---- 监视线程 ----
    def _start_monitor(self) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._monitor, name="fmref-monitor", daemon=True,
        )
        self._thread.start()

    def _stop_monitor(self) -> None:
        self._stop_event.set()
        thread, self._thread = self._thread, None
        if thread and thread is not threading.current_thread():
            thread.join(timeout=0.5)

    def _monitor(self) -> None:
        """只在游戏线程之外读表——注入代码负责所有判断，这里纯粹是显示。"""
        from fm_collector.win32 import open_process, read_process_memory

        table = self.cave + TABLE_OFFSET
        last_sequence = -1
        try:
            with open_process(self.pid) as process:
                while not self._stop_event.wait(0.02):
                    row = read_process_memory(process, table, TABLE_SIZE)
                    if not row or len(row) < TABLE_SIZE:
                        continue
                    self._consume(row)
                    self._read_events(process, row)
                    sequence = self.observed
                    if sequence == last_sequence:
                        continue
                    last_sequence = sequence
        except Exception as error:  # noqa: BLE001
            if not self._stop_event.is_set():
                self.error = f"监视线程读取失败：{error}"

    def _read_events(self, process, row: bytes) -> None:
        """读最近事件的环形缓冲。"""
        from fm_collector.win32 import read_process_memory

        index = struct.unpack_from("<I", row, TBL_RING_INDEX)[0]
        ring = read_process_memory(process, self.cave + RING_OFFSET, RING_SLOTS * RING_ENTRY)
        if not ring or len(ring) < RING_SLOTS * RING_ENTRY:
            return
        # 同一个事件会被不同的代码路径重复记录两三次（实测），所以「原始带牌
        # 调用次数」天然比比赛里的牌数多。这里按 (类型, 主, 次) 去重，
        # 给界面一个能和比赛对得上的数字。
        if self._ring_seen < 0:
            fresh = [index]
        else:
            delta = (index - self._ring_seen) % RING_SLOTS
            if delta == 0:
                fresh = []
            elif delta > RING_SLOTS:
                fresh = list(range(RING_SLOTS))
            else:
                fresh = [(index - delta + 1 + step) % RING_SLOTS for step in range(delta)]
        for slot in fresh:
            base = slot * RING_ENTRY
            key = (
                struct.unpack_from("<I", ring, base + 0x14)[0],
                struct.unpack_from("<I", ring, base + 0x08)[0],
                struct.unpack_from("<I", ring, base + 0x0C)[0],
            )
            if key != self._last_key:
                self._last_key = key
                if key[1] or key[2]:
                    self.distinct_cards += 1
        self._ring_seen = index

        events: list[dict[str, Any]] = []
        for step in range(RING_SLOTS):
            slot = (index - 1 - step) % RING_SLOTS
            base = slot * RING_ENTRY
            struct_ptr = struct.unpack_from("<Q", ring, base)[0]
            if struct_ptr < MIN_VALID_POINTER:
                continue
            cards = read_process_memory(process, struct_ptr + 0x260, 2) or b""
            events.append({
                "struct": struct_ptr,
                "primary": struct.unpack_from("<I", ring, base + 0x08)[0],
                "secondary": struct.unpack_from("<I", ring, base + 0x0C)[0],
                "applied": struct.unpack_from("<I", ring, base + 0x10)[0],
                "type": struct.unpack_from("<I", ring, base + 0x14)[0],
                "flag55": struct.unpack_from("<I", ring, base + 0x18)[0],
                "flag56": struct.unpack_from("<I", ring, base + 0x1C)[0],
                "team_a": struct.unpack_from("<Q", ring, base + 0x20)[0],
                "team_b": struct.unpack_from("<Q", ring, base + 0x28)[0],
                "retaddr": struct.unpack_from("<Q", ring, base + 0x30)[0],
                "now_primary": cards[0] if len(cards) > 0 else None,
                "now_secondary": cards[1] if len(cards) > 1 else None,
            })
            if len(events) >= 12:
                break
        self.events = list(reversed(events))


def find_installed(pid: int, module: Any) -> dict[str, int] | None:
    """在进程里找一个可能是本工具留下的 hook。"""
    from fm_collector.win32 import read_process_memory

    for layout in LAYOUTS.values():
        with open_process_safe(pid) as process:
            image = read_process_memory(process, module.base_address, module.size) or b""
            positions = []
            start = 0
            while True:
                position = image.find(layout.patch_tail, start)
                if position < 0:
                    break
                positions.append(position)
                start = position + 1
            if len(positions) != 1 or positions[0] < 5:
                continue
            hook = module.base_address + positions[0] - 5
            patch = read_process_memory(process, hook, layout.original_size)
            if not patch or len(patch) != layout.original_size or patch[0] != 0xE9:
                continue
            cave = hook + 5 + struct.unpack_from("<i", patch, 1)[0]
            if cave < 0x100000 or abs(cave - hook) >= 0x7FFFFFFF:
                continue
            row = read_process_memory(process, cave + TABLE_OFFSET, TABLE_SIZE)
            if not row or len(row) < TABLE_SIZE:
                continue
            if struct.unpack_from("<Q", row, TBL_MAGIC)[0] != MAGIC:
                continue
            # VEH 句柄不在表里，是 `_remote_call` 写在 cave+SCRATCH_OFFSET 的
            scratch = read_process_memory(process, cave + SCRATCH_OFFSET, 8) or b""
            stored = read_process_memory(
                process, cave + ORIGINAL_OFFSET, layout.original_size) or b""
            # 只认「完全等于已知原始字节」的这一份。老版本没存原始字节，
            # 读到的会是 0，那时候必须退回布局里记的确定值——真拿 0 去还原
            # 会把判罚入口写成 20 个 0，等于把游戏代码打烂（踩过）。
            if stored != layout.original_bytes:
                stored = layout.original_bytes
            return {
                "original": stored,
                "layout": layout.key,
                "hook": hook,
                "cave": cave,
                "team": struct.unpack_from("<Q", row, TBL_TEAM)[0],
                "club": struct.unpack_from("<Q", row, TBL_CLUB)[0],
                "veh": struct.unpack("<Q", scratch)[0] if len(scratch) == 8 else 0,
                "observed": struct.unpack_from("<Q", row, TBL_SEQUENCE)[0],
                "punished": struct.unpack_from("<Q", row, TBL_PUNISHED)[0],
                "suppressed": struct.unpack_from("<Q", row, TBL_SUPPRESSED)[0],
            }
    return None


def remove_installed(pid: int, module: Any, found: dict[str, int]) -> None:
    """恢复原始字节、摘 VEH、释放代码页。"""
    from fm_collector.win32 import read_process_memory

    layout = LAYOUTS[found["layout"]]
    original = found.get("original") or b""
    if original != layout.original_bytes:
        # 任何「看起来不对」的原始字节都不写回去，宁可不动
        original = layout.original_bytes
    with open_process_safe(pid, write_memory=True) as process:
        current = read_process_memory(process, found["hook"], len(original))
        if current and current[0] != 0xE9:
            return  # 入口已经不是跳转了，别乱写
        write_bytes(process, found["hook"], original)
        time.sleep(0.1)
        removed = True
        if found["veh"]:
            try:
                removed = bool(_remote_call(
                    process, found["cave"],
                    _proc_address(b"RemoveVectoredExceptionHandler"), found["veh"],
                ))
            except Exception:  # noqa: BLE001
                removed = False
        if removed:
            _kernel32().VirtualFreeEx(
                process.handle, ctypes.c_void_p(found["cave"]), 0, MEM_RELEASE,
            )


def open_process_safe(pid: int, write_memory: bool = False):
    from fm_collector.win32 import open_process

    return open_process(pid, write_memory=write_memory, create_thread=write_memory)
