"""真机探针：把判罚函数入口那一刻的整段调用栈原样抓下来。

问题背景：靠反汇编推出来的栈参数偏移（`[rsp+0xC8]` / `[rsp+0xC0]`）在真机上
读到的是 246 / 192，不是牌值——说明那段代码前后的 `rsp` 并不是同一个。
所以别猜了，直接把 `[入口rsp+0x28 .. +0x128]` 这 0x100 字节抄回自己的表里，
再用 Python 跟结构体里的真实牌字节对比，偏移自己就会浮出来。

    python tests/probe_stack.py [秒数]

不修改游戏数据（只读 + 原样放行），结束自动卸载。
"""

from __future__ import annotations

import ctypes
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, kernel32, open_process, read_process_memory  # noqa: E402
from fmref_core import (  # noqa: E402
    MEM_COMMIT_RESERVE, MEM_RELEASE, PAGE_EXECUTE_READWRITE, Asm, matches, rel32, write_bytes,
)
from referee_layout import FM27, has_card_tail  # noqa: E402
from referee_target_hook import (  # noqa: E402
    HANDLER_OFFSET, TABLE_OFFSET, build_handler, _proc_address, _remote_call,
)
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

SNAP_BASE = 0xC00       # 快照缓冲区（代码洞内）
SNAP_START = 0x28       # 从入口 rsp 往上 0x28 开始抄
SNAP_SIZE = 0x100


def build_probe(cave: int, original: bytes, return_address: int) -> tuple[bytes, int]:
    table = cave + TABLE_OFFSET
    code = Asm(cave)
    code.emit(b"\x41\x53")                     # push r11
    code.emit(b"\x49\x89\xE3")                 # mov r11, rsp
    code.emit(b"\x49\x83\xC3\x08")             # add r11, 8  -> 入口 rsp
    code.pushfq()
    code.emit(b"\x53")                         # push rbx
    code.emit(b"\x50")                         # push rax
    code.mov_reg_imm64(9, table)
    code.emit(b"\x49\xFF\x01")                 # inc qword [r9]
    code.mov_mem_reg(9, 0x08, 1)               # [r9+8] = rcx（结构体）
    code.mov_mem_reg(9, 0x10, 11)              # [r9+0x10] = 入口 rsp
    code.mov_reg_imm64(3, cave + SNAP_BASE)    # rbx = 快照缓冲区
    for index in range(SNAP_SIZE // 8):
        offset = SNAP_START + index * 8
        code.mov_reg_mem(0, 11, offset)        # rax = [r11+off]
        code.mov_mem_reg(3, index * 8, 0)      # [rbx+off] = rax
    code.emit(original)
    code.emit(b"\x58")                         # pop rax
    code.emit(b"\x5B")                         # pop rbx
    code.popfq()
    code.emit(b"\x41\x5B")                     # pop r11
    code.label("protected_end")
    code.label("exit_veh")
    code.emit(b"\xE9")
    code.emit(rel32(cave + code.here + 4, return_address))
    return code.finish(), cave + code.labels["exit_veh"]


def main() -> int:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 90.0
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        hits = matches(image, FM27.pattern)
        main_hits = [hit for hit in hits if has_card_tail(image, hit)]
        if len(main_hits) != 1:
            print("主拷贝不唯一，退出")
            return 1
        offset = main_hits[0]
        if image[offset] == 0xE9:
            print("入口已被占用，先 off")
            return 1
        original = image[offset:offset + FM27.original_size]
        hook = module.base_address + offset
        cave = None
        origin = hook & ~0xFFFF
        for distance in range(0x10000, 0x70000000, 0x10000):
            for hint in (origin + distance, max(0x10000, origin - distance)):
                address = int(kernel32.VirtualAllocEx(
                    process.handle, ctypes.c_void_p(hint), 0x1000,
                    MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE) or 0)
                if address and abs(address - hook) < 0x7FFFFFFF:
                    cave = address
                    break
                if address:
                    kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(address), 0, MEM_RELEASE)
            if cave:
                break
        code, exit_address = build_probe(cave, original, hook + FM27.original_size)
        handler = build_handler(cave + HANDLER_OFFSET, cave, cave + SNAP_BASE + SNAP_SIZE,
                                exit_address, cave + TABLE_OFFSET)
        write_bytes(process, cave, b"\0" * 0x1000)
        write_bytes(process, cave, code)
        write_bytes(process, cave + HANDLER_OFFSET, handler)
        veh = _remote_call(process, cave, _proc_address(b"AddVectoredExceptionHandler"), 1,
                           cave + HANDLER_OFFSET)
        patch = b"\xE9" + rel32(hook + 5, cave) + b"\x90" * (FM27.original_size - 5)
        write_bytes(process, hook, patch)
        print(f"入口 0x{hook:X}  代码洞 0x{cave:X}  已挂上，抓 {seconds:.0f} 秒…")

        table = cave + TABLE_OFFSET
        last = -1
        card_events = 0
        votes: dict[int, int] = {}
        try:
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                row = read_process_memory(process, table, 0x20)
                if not row:
                    time.sleep(0.05)
                    continue
                sequence, struct_ptr, entry_rsp = struct.unpack_from("<QQQ", row)
                if sequence == last:
                    time.sleep(0.02)
                    continue
                last = sequence
                snapshot = read_process_memory(process, cave + SNAP_BASE, SNAP_SIZE) or b""
                block = read_process_memory(process, struct_ptr, 0x2B0) or b""
                if len(block) < 0x2B0 or len(snapshot) < SNAP_SIZE:
                    continue
                primary = block[0x260]
                secondary = block[0x261]
                kind = block[0x254]
                flag55 = block[0x255]
                flag56 = block[0x256]
                a = struct.unpack_from("<Q", block, 0x240)[0]
                b = struct.unpack_from("<Q", block, 0x248)[0]
                print(f"\n#{sequence} struct=0x{struct_ptr:X} rsp=0x{entry_rsp:X} "
                      f"type={kind}/{flag55}/{flag56} cards={primary}/{secondary} "
                      f"p240=0x{a:X} p248=0x{b:X}")
                for row_index in range(0, SNAP_SIZE, 16):
                    chunk = snapshot[row_index:row_index + 16]
                    marked = []
                    for offset in range(len(chunk)):
                        absolute = SNAP_START + row_index + offset
                        marks = ""
                        if kind and chunk[offset] == kind:
                            marks += "T"
                        if primary and chunk[offset] == primary:
                            marks += "P"
                        if secondary and chunk[offset] == secondary:
                            marks += "S"
                        marked.append(f"{absolute:02X}:{chunk[offset]:02X}{marks or '  '}")
                    print("    " + "  ".join(marked))
                if primary or secondary:
                    card_events += 1
                    for index in range(SNAP_SIZE):
                        offset = SNAP_START + index
                        if primary and snapshot[index] == primary:
                            votes[offset] = votes.get(offset, 0) + 1
                    hits_p = [hex(SNAP_START + i) for i in range(SNAP_SIZE)
                              if primary and snapshot[i] == primary]
                    hits_s = [hex(SNAP_START + i) for i in range(SNAP_SIZE)
                              if secondary and snapshot[i] == secondary]
                    print(f"    栈上等于 {primary} 的偏移: {hits_p[:12]}")
                    print(f"    栈上等于 {secondary} 的偏移: {hits_s[:12]}")
                    bad = [
                        (hex(SNAP_START + i), snapshot[i]) for i in range(SNAP_SIZE)
                        if snapshot[i] not in (0, primary, secondary)
                    ]
                    print(f"    非零其它字节 {len(bad)} 个: {bad[:10]}")
                if sequence >= 200:
                    break
        finally:
            if read_process_memory(process, hook, len(patch)) == patch:
                write_bytes(process, hook, original)
            time.sleep(0.1)
            if bool(_remote_call(process, cave, _proc_address(b"RemoveVectoredExceptionHandler"), veh)):
                kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(cave), 0, MEM_RELEASE)
            print(f"\n已卸载。带牌事件 {card_events} 个")
            if votes:
                top = sorted(votes.items(), key=lambda item: -item[1])[:8]
                print("最像「主判罚字节」的栈偏移（出现次数）:")
                for offset, count in top:
                    print(f"   +0x{offset:X}: {count} 次")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
