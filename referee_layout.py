"""FM 判罚代码的版本参数（FM26 / FM27）。

这些数字全部来自对 `game_plugin.dll` 的静态逆向，来源与推理写在每条注释里。

FM27 的结论要点
----------------
FM27 换了引擎，原来的特征码
``44 88 8E 62 02 00 00 / 44 88 9E 60 02 00 00 / 44 88 96 61 02 00 00``
在 FM27 里 **0 命中**。但在 FM27 里找到了一处**结构完全同构**的代码：

    88 99 62 02 00 00        mov byte ptr [rcx+0x262], bl
    40 88 B9 60 02 00 00     mov byte ptr [rcx+0x260], dil
    40 88 B1 61 02 00 00     mov byte ptr [rcx+0x261], sil

它所在的函数与 FM26 那个被 hook 的函数是**同一个模板**：两次写入参与方指针
（+0x240 / +0x248）、三次写牌值字节（+0x262 / +0x260 / +0x261）、再写
+0x256 / +0x255 / +0x254、16 字节拷贝到 +0x230、最后写 +0x25c / +0x258 /
+0x264 / +0x263 / +0x250 / +0x2a8。**结构体偏移逐个相同**，只有最后那个
+0x2ac 在 FM27 变成了 +0x2a8。

FM27 全模块里这段字节序列唯一命中 1 处；FM26 的特征码在 FM27 里 0 命中，
两边互不干扰。
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RefereeLayout:
    """一个 FM 版本的判罚代码布局。"""

    key: str
    display_name: str
    #: 判罚入口特征码（None = 通配字节）
    pattern: tuple[int | None, ...]
    #: 入口处被覆盖的原始指令长度
    original_size: int
    #: 事件结构体基址所在的寄存器
    struct_register: int
    #: 事件结构体里「参与方上下文对象」指针的偏移
    context_offset: int
    #: 上下文对象里两个参与方指针的偏移（第一个 = 犯规方，第二个 = 被犯规方）
    participant_offsets: tuple[int, int]
    #: 参与方对象里「球队对象」指针的偏移（仅作兜底，实际靠 vtable 认）
    team_offset: int
    #: 球队对象里「俱乐部对象」指针的偏移
    club_offset: int
    #: 参与方取法：0 = 直接读结构体 +0x240/+0x248
    #:            1 = 结构体 +0x240 是容器，参与方在它里面
    #:            2 = 结构体 +0x248 是容器
    participant_mode: int
    #: 判罚字节在调用方栈上的偏移（主判罚 → +0x260，次判罚 → +0x261）
    #: 这两个是「真正生效」的那一份：函数体只是把它们抄进结构体。
    stack_offsets: tuple[int, int]
    #: 判罚字节在事件结构体里的偏移（主判罚 / 次判罚）
    card_offsets: tuple[int, int]
    #: 判罚值：不判 / 黄牌 / 红牌
    card_none: int
    card_yellow: int
    card_red: int
    #: 入口处的原始字节（从真机反汇编抄下来的确定值；特征码里的通配位
    #: 就是这几位，所以清理残留时用它还原，不能拿带 None 的特征码凑）
    original_bytes: bytes
    #: 补丁尾部特征（用来在进程里认出「这是本工具留下的 hook」）
    #: = 跳转之后的一串 NOP + 紧跟其后的那一条原始指令
    patch_tail: bytes
    #: 真正要打补丁的位置相对特征码起点的偏移。特征码可以带上前面的
    #: 「写参与方指针」指令来提高唯一性，而补丁只覆盖紧接着的「写类型字节」那一条。
    entry_shift: int = 0
    #: 两个参与方指针是从哪两个寄存器抄进结构体的（第一个 = 犯规方，第二个 = 被犯规方）
    #: (0, 0) 表示这一版还没标定，注入代码只做观测、不改判罚。
    participant_registers: tuple[int, int] = (0, 0)
    #: 主判罚字节 / 次判罚字节是从哪两个低 8 位寄存器抄进去的
    #: （0-3 = al/cl/dl/bl，4-7 = spl/bpl/sil/dil）
    card_registers: tuple[int, int] = (0, 0)

    @property
    def patch_tail_mask(self) -> bytes:
        return self.patch_tail


# --------------------------------------------------------------------------
# FM26
# --------------------------------------------------------------------------
# 入口：`44 88 8E 62 02 00 00 / 44 88 9E 60 02 00 00 / 44 88 96 61 02 00 00`
# 全模块唯一命中（FM26 的 game_plugin.dll 里只有这一处连着写这三个字节）。
FM26_PATTERN: tuple[int | None, ...] = (
    0x44, 0x88, 0x8E, 0x62, 0x02, 0x00, 0x00,
    0x44, 0x88, 0x9E, 0x60, 0x02, 0x00, 0x00,
    0x44, 0x88, 0x96, 0x61, 0x02, 0x00, 0x00,
)

FM26 = RefereeLayout(
    key="fm26",
    display_name="Football Manager 26",
    pattern=FM26_PATTERN,
    # 和 FM27 一样只覆盖第一条「写类型字节」，后面的牌值落盘用改过的寄存器值
    original_size=7,
    struct_register=6,          # rsi
    context_offset=0x240,
    participant_offsets=(0x288, 0x290),
    team_offset=0xA8,
    club_offset=0x30,
    participant_mode=1,
    # FM26 生产版（tools/referee_hook_sync.py）改的是这两个栈参数
    stack_offsets=(0xD8, 0xE0),
    card_offsets=(0x260, 0x261),
    card_none=0,
    card_yellow=2,
    card_red=4,
    original_bytes=bytes([
        0x44, 0x88, 0x8E, 0x62, 0x02, 0x00, 0x00,
    ]),
    # 补丁 = E9 + rel32 + 2 个 NOP（共 7 字节）；紧接着的原始指令是
    # 「mov byte ptr [rsi+0x260], dil」
    patch_tail=b"\x90\x90" + b"\x44\x88\xBE\x60\x02\x00\x00",
    entry_shift=0,
    # FM26 还没在真机上标定「参与方从哪两个寄存器来」，所以这一版对 FM26
    # 只做观测、不改判罚（participant_registers 留 (0,0) 就是这个意思）。
    participant_registers=(0, 0),
    card_registers=(7, 6),      # dil, sil
)


# --------------------------------------------------------------------------
# FM27
# --------------------------------------------------------------------------
# 各版本的入口 RVA（特征码起点 → 补丁点，补丁点恒为起点 + 0xE）：
#
#   v1.0  2026-11-16   0x6879A30 → 0x6879A3E
#   v1.1  2026-11-27   0x6773FA0 → 0x6773FAE
#   v1.2  2026-12-09   0x679A140 → 0x679A14E
#   v1.3  2026-12-16   0x68403A0 → 0x68403AE
#
# 四个版本的指令字节逐字节相同，所以下面这份 dump（以 v1.0 为例）一直有效；
# 换版本只需要重新确认特征码唯一命中，不需要改这个文件。
#
# 真机读出来的主拷贝原始字节（模块基址 + 0x6879A30 起，共 21 字节）：
#
#   4c 89 89 40 02 00 00   mov qword [rcx+0x240], r9     <- 参与方 A
#   4c 89 b1 48 02 00 00   mov qword [rcx+0x248], r14    <- 参与方 B
#   44 88 99 62 02 00 00   mov byte  [rcx+0x262], r11b   <- 类型（补丁点）
#   40 88 a9 60 02 00 00   mov byte  [rcx+0x260], bpl    <- 主判罚字节
#   40 88 b1 61 02 00 00   mov byte  [rcx+0x261], sil    <- 次判罚字节
#   44 88 a1 56 02 00 00   mov byte  [rcx+0x256], r12b
#
# **上一版把补丁点定在 0x6879A3F，是错的——那是 0x6879A3E 那条 7 字节指令的
# 第 2 个字节。** 症状很隐蔽：跳转照样生效（多出来的 0x44 就地变成了 E9 的
# REX 前缀），后面的指令也刚好从 0x6879A45 重新对齐，所以表面一切正常；
# 但注入代码里重放的那条指令变成了 `mov [rcx+0x262], bl`——寄存器全错。
# 现在改成从 0x6879A3E 起覆盖 7 字节，重放 `mov [rcx+0x262], r11b`。
#
# 另一份「通用拷贝」在 +0x6427320，映射完全不同
# （`mov [rcx+0x260], r15b` / `mov [rcx+0x262], bl`），绝对不能混用。
# 特征码带上前面两条写指针的指令之后，全模块只命中 1 处。
#
# 牌值编码（FM27）：**1 = 黄牌，3 = 红牌**。
#
# 证据是引擎自己的代码，不是靠数牌数猜的（RVA 都对着真机）：
#
#   +0x15C114B  cmp  eax, [rbp+0x4a0]      ; 判罚倾向是否达到出牌线
#   +0x15C115E  setle al                   ; 1 / 0
#   +0x15C1161  add  al, al                ; 2 / 0
#   +0x15C1163  inc  al                    ; 3 / 1   ← 只会是 1 或 3
#   +0x15C1165  mov  [rbp+0x261], al       ; 就是本结构体的 +0x261
#
# 消费端也认这一套：
#
#   +0x0D5F01   cmp  byte [rax+0x260], 3
#   +0x0D5F0E   setae r8b                  ; >=3 才当红牌
#   +0x477B6D5  cmp  byte [rdx+0x260], 2
#   +0x477B6DC  ja   ...                   ; >2 也按红牌处理
#
# 所以 1/2 都是"非红"，3 才是红；2 是二黄/次判罚那一档。
# 上一版按 FM26 的 0/2/4 写，力度 1 会写成"二黄"、力度 3 写了个越界值 4，
# 就算命中也不会得到想要的结果。
# 万一以后版本又变了，运行时用 --yellow / --red 改表即可，不用重新打包。
FM27_PATTERN: tuple[int | None, ...] = (
    0x4C, 0x89, 0x89, 0x40, 0x02, 0x00, 0x00,
    0x4C, 0x89, 0xB1, 0x48, 0x02, 0x00, 0x00,
    0x44, 0x88, 0x99, 0x62, 0x02, 0x00, 0x00,
)

FM27 = RefereeLayout(
    key="fm27",
    display_name="Football Manager 27",
    pattern=FM27_PATTERN,
    # 只覆盖「写类型字节」那一条：跳回来之后紧接着的
    # `mov [rcx+0x260], bpl` / `mov [rcx+0x261], sil` 就会用我们改过的值落盘。
    original_size=7,
    struct_register=1,          # rcx
    context_offset=0x240,
    participant_offsets=(0x240, 0x248),
    team_offset=0xA8,
    club_offset=0x30,
    participant_mode=0,
    # 牌值不是栈参数，是寄存器参数：bpl -> +0x260，sil -> +0x261。
    stack_offsets=(0, 0),
    card_offsets=(0x260, 0x261),
    card_none=0,
    card_yellow=1,
    card_red=3,
    original_bytes=bytes([0x44, 0x88, 0x99, 0x62, 0x02, 0x00, 0x00]),
    # 补丁 = E9 + rel32 + 2 个 NOP（共 7 字节）；紧接着的原始指令是
    # 「mov byte ptr [rcx+0x260], bpl」
    patch_tail=b"\x90\x90" + b"\x40\x88\xA9\x60\x02\x00\x00",
    entry_shift=14,                  # 特征码前 14 字节是两条写参与方指针的指令
    participant_registers=(9, 14),   # r9 = A, r14 = B（B 是犯规方，见 README）
    card_registers=(5, 6),           # bpl, sil
)


LAYOUTS: dict[str, RefereeLayout] = {
    FM26.key: FM26,
    FM27.key: FM27,
}


def layout_for(key: str) -> RefereeLayout | None:
    return LAYOUTS.get(str(key or "").strip().lower())


# --------------------------------------------------------------------------
# 入口挑选
# --------------------------------------------------------------------------
# FM27 里有**两份**几乎一模一样的「写判罚字节」代码，只差源寄存器那几个字节：
#
#   拷贝甲（错的那个）：mov byte [rcx+0x262], bl / mov byte [rcx+0x260], dil / ...
#                      → 它是通用的事件初始化函数，牌值参数恒为 0
#   拷贝乙（对的那个）：mov byte [rcx+0x262], bl / mov byte [rcx+0x260], bpl / ...
#                      → 紧接着 0x9F 字节之后就是 FM26 主函数里那段
#                        「读 +0x260 和 +0x261 比较、给裁判计数 +1」的代码
#
# 所以不能只看字节，得看**结构**：主拷贝后面必须跟着那段比较代码。
def has_card_tail(image: bytes, offset: int, limit: int = 0x180) -> bool:
    """判断这个入口后面不远处有没有「读 +0x260 / 和 +0x261 比较」的代码。"""
    window = image[offset:offset + limit]
    size = len(window)
    for i in range(size - 8):
        if window[i] != 0x0F or window[i + 1] != 0xB6:
            continue
        if window[i + 3:i + 7] != b"\x60\x02\x00\x00":
            continue
        base = window[i + 2] & 7
        for k in range(i + 7, min(i + 18, size - 6)):
            # 38 modrm disp32        —— 位移在 k+2
            if window[k] == 0x38 and window[k + 2:k + 6] == b"\x61\x02\x00\x00":
                if (window[k + 1] & 7) == base:
                    return True
            # 44 38 modrm disp32     —— 带 REX 前缀，位移在 k+3
            elif (
                window[k] == 0x44 and k + 8 <= size
                and window[k + 1] == 0x38
                and window[k + 3:k + 7] == b"\x61\x02\x00\x00"
            ):
                if (window[k + 2] & 7) == base:
                    return True
    return False


def find_entry(image: bytes, layout: RefereeLayout) -> tuple[int, int]:
    """返回 (补丁点偏移, 命中总数)。

    **必须**带主函数尾部特征才算数。否则会出现这种危险情况：主拷贝已经被
    打上补丁，特征码自然就匹配不上了，剩下的「通用拷贝」看着像唯一命中，
    于是被当成了入口——挂到一个牌值恒为 0 的函数上，工具看上去在工作，
    实际上什么都不会发生。

    特征码可以覆盖「写参与方指针」这类前置指令来提高唯一性，真正的补丁点
    由 ``layout.entry_shift`` 决定。
    """
    from fmref_core import matches

    hits = matches(image, layout.pattern)
    if not hits:
        return -1, 0
    usable = [
        hit + layout.entry_shift
        for hit in hits
        if has_card_tail(image, hit + layout.entry_shift)
    ]
    if len(usable) == 1:
        return usable[0], len(hits)
    if len(usable) > 1:
        raise RuntimeError(f"判罚入口有 {len(usable)} 个主拷贝候选，无法确定")
    return -1, len(hits)
