"""计数探针：挂在「引擎算牌值」的那一刻（`+0x15C1165  mov [rbp+0x261], al`）。

它回答一个现在还没坐实的问题
--------------------------
我们一直在改 `+0x6879A3E`（记录函数里的一次拷贝），但那段代码**不一定**是犯规
走的那条路。真正算牌值的地方在 `+0x15C114B`：

    mov  eax, [rbp+0x40]        ; 严重度
    cmp  eax, [rbp+0x4a0]       ; 阈值
    setle al / add al,al / inc al   ; → 3 或 1
    mov  [rbp+0x261], al        ; ← 探针打在这里

如果一场比赛下来这里一次都没触发，而记录函数那边触发了几十次，那就说明
「犯规」根本不走这条记录路径——继续调牌值是没有意义的，得换补丁点。

安全边界
--------
只做两件事：计数、把几个**不跟随指针**的值抄下来。不解引用任何东西，
所以不会因为拿到脏指针把游戏带崩（这一点和主 hook 不同）。

用法
----
    python tests/probe_card_site.py --minutes 120      # 装上去盯两小时
    python tests/probe_card_site.py --status           # 只看当前计数
    python tests/probe_card_site.py --remove           # 拆掉
"""
from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from fmref_core import Asm, rel32, write_bytes  # noqa: E402
from referee_target_hook import TargetRefereeHook  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

PROBE_RVA = 0x15C1165
ORIGINAL = bytes.fromhex("888561020000")      # mov byte ptr [rbp+0x261], al
MAGIC = 0x31434552505246                       # "FPRREC1"

CAVE_TABLE = 0x800
T_HITS = 0x000
T_BUCKETS = 0x008        # 8 个 u64：al = 0..7 各出现几次
T_LAST_PART = 0x048      # u64 最近一次 [rbp+0x240]（参与方对象）
T_LAST_CALLER = 0x050    # u64 最近一次 [rbp+8]（外层函数的返回地址）
T_SEVERITY = 0x058       # u32 [rbp+0x40]
T_THRESHOLD = 0x05C      # u32 [rbp+0x4a0]
T_MAGIC = 0x070
TABLE_SIZE = 0x100


def build_code(cave: int, return_address: int) -> bytes:
    table = cave + CAVE_TABLE
    code = Asm(cave)
    code.pushfq()
    for register in (0, 1, 2):
        code.push(register)
    code.mov_reg_imm64(1, table)
    code.inc_mem64(1, T_HITS)
    # al → 桶号；先乘 8 再掩 0x38，等价于 (al & 7) * 8，越界的东西一律挤进
    # 最后一个桶，绝不能让它写到表外面的代码上。
    code.movzx_low8(0, 0)
    code.shl_reg32_imm8(0, 3)
    code.and_reg32_imm8(0, 0x38)
    code.lea_reg_index(2, 1, 0, T_BUCKETS)
    code.inc_mem64(2, 0)
    # 参与方和「外层函数是从哪返回的」——两个都不解引用，抄下来就行
    code.mov_reg_mem(0, 5, 0x240)
    code.mov_mem_reg(1, T_LAST_PART, 0)
    code.mov_reg_mem(0, 5, 0x08)
    code.mov_mem_reg(1, T_LAST_CALLER, 0)
    # 算牌值的两个输入：严重度 / 阈值
    code.mov_reg_mem(0, 5, 0x40, size=32)
    code.mov_mem_reg32(1, T_SEVERITY, 0)
    code.mov_reg_mem(0, 5, 0x4A0, size=32)
    code.mov_mem_reg32(1, T_THRESHOLD, 0)
    for register in (2, 1, 0):
        code.pop(register)
    code.popfq()
    code.emit(ORIGINAL)
    code.emit(b"\xE9")
    code.emit(rel32(cave + code.here + 4, return_address))
    return code.finish()


def locate(process, module) -> int:
    return module.base_address + PROBE_RVA


def install() -> None:
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True, create_thread=True) as process:
        module = find_module(process, GAME_PLUGIN)
        hook = locate(process, module)
        current = read_process_memory(process, hook, len(ORIGINAL)) or b""
        if current != ORIGINAL:
            if current[:1] == b"\xE9":
                raise SystemExit("探针已经装了（--remove 先拆）")
            raise SystemExit(f"目标和预期不一致：{current.hex(' ')}")
        cave = TargetRefereeHook._allocate_near(process, hook)  # noqa: SLF001
        code = build_code(cave, hook + len(ORIGINAL))
        if len(code) > CAVE_TABLE:
            raise SystemExit("探针代码太长")
        write_bytes(process, cave, b"\0" * 0x1000)
        write_bytes(process, cave, code)
        table = bytearray(TABLE_SIZE)
        struct.pack_into("<Q", table, T_MAGIC, MAGIC)
        write_bytes(process, cave + CAVE_TABLE, bytes(table))
        patch = b"\xE9" + rel32(hook + 5, cave) + b"\x90" * (len(ORIGINAL) - 5)
        write_bytes(process, hook, patch)
        print(f"[+] 探针已装在 +0x{PROBE_RVA:X}，代码洞 0x{cave:X}（{len(code)} 字节）")


def read_table(process, module) -> bytes | None:
    hook = locate(process, module)
    head = read_process_memory(process, hook, 7) or b""
    if not head or head[0] != 0xE9:
        return None
    cave = hook + 5 + struct.unpack_from("<i", head, 1)[0]
    row = read_process_memory(process, cave + CAVE_TABLE, TABLE_SIZE)
    if not row or struct.unpack_from("<Q", row, T_MAGIC)[0] != MAGIC:
        return None
    return row


def describe(row: bytes) -> str:
    hits = struct.unpack_from("<Q", row, T_HITS)[0]
    buckets = [struct.unpack_from("<Q", row, T_BUCKETS + 8 * index)[0] for index in range(8)]
    part, caller = (struct.unpack_from("<Q", row, offset)[0]
                    for offset in (T_LAST_PART, T_LAST_CALLER))
    severity = struct.unpack_from("<I", row, T_SEVERITY)[0]
    threshold = struct.unpack_from("<I", row, T_THRESHOLD)[0]
    spread = " ".join(f"{index}×{count}" for index, count in enumerate(buckets) if count)
    return (f"命中 {hits} 次  牌值分布[{spread or '—'}]  "
            f"严重度={severity} 阈值={threshold}  "
            f"参与方=0x{part:X} 外层返回=0x{caller:X}")


def remove() -> None:
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        hook = locate(process, module)
        head = read_process_memory(process, hook, 7) or b""
        if not head or head[0] != 0xE9:
            print("[i] 没有探针")
            return
        write_bytes(process, hook, ORIGINAL)
        check = read_process_memory(process, hook, len(ORIGINAL)) or b""
        print("[+] 已还原" if check == ORIGINAL else f"[!] 还原异常 {check.hex(' ')}")


def main() -> int:
    parser = argparse.ArgumentParser(description="牌值决策点计数探针")
    parser.add_argument("--minutes", type=float, default=120)
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--remove", action="store_true")
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--interval", type=float, default=5.0)
    args = parser.parse_args()

    if args.remove:
        remove()
        return 0

    if args.status:
        pid, _path, _layout = select_process_layout()
        with open_process(pid) as process:
            module = find_module(process, GAME_PLUGIN)
            row = read_table(process, module)
        print(describe(row) if row else "探针没装")
        return 0

    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        existing = read_table(process, module)
    if not existing:
        install()
    else:
        print("[i] 已经有探针，直接读")

    deadline = time.time() + args.minutes * 60
    last = ""
    try:
        while time.time() < deadline:
            with open_process(pid) as process:
                module = find_module(process, GAME_PLUGIN)
                row = read_table(process, module)
            if row is None:
                print("[!] 探针不见了")
                break
            text = describe(row)
            if text != last:
                print(f"[{time.strftime('%H:%M:%S')}] {text}", flush=True)
                last = text
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    finally:
        remove()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
