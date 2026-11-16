"""对照组：证明「代码洞 + 计数器 + E9 跳转」这套挂载机制真的会工作。

做法：在模块里均匀采样一批 ``FF 05 rel32``（``inc dword [rip+disp32]``，
全局计数器自增，属于必然会高频执行的形态），每个挂一个只计数的桩。
如果两秒后这些计数还是 0，说明**挂载机制有问题**，之前所有「0 命中」的
结论都不能信；反之则机制可信。

用法
----
    python tests/control_hot_hook.py --install --count 300
    python tests/control_hot_hook.py --status
    python tests/control_hot_hook.py --remove
"""
from __future__ import annotations

import argparse
import ctypes
import struct
import sys
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402
from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from fmref_core import Asm, rel32, write_bytes  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

STUB_STRIDE = 0x30
BLOCK_SIZE = 0x40000
TABLE_OFFSET = 0x30000
STUB_SAVE_LEN = 1 + 1 + 1 + 10
_PROCESS = None

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
MD = Cs(CS_ARCH_X86, CS_MODE_64)

MEM_COMMIT_RESERVE = 0x3000
PAGE_EXECUTE_READWRITE = 0x40


def collect_sites(image: bytes, want: int) -> list[int]:
    found: list[int] = []
    start = 0
    while True:
        hit = image.find(b"\xff\x05", start)
        if hit < 0:
            break
        start = hit + 1
        decoded = list(MD.disasm(image[hit:hit + 6], 0))
        if len(decoded) == 1 and decoded[0].size == 6:
            found.append(hit)
    if want and len(found) > want:
        step = max(1, len(found) // want)
        found = found[::step][:want]
    return found


def allocate(process, near: int) -> int:
    k32.VirtualAllocEx.restype = ctypes.c_void_p
    k32.VirtualAllocEx.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        wintypes.DWORD, wintypes.DWORD,
    ]
    origin = near & ~0xFFFF
    for distance in range(0x10000, 0x70000000, 0x10000):
        for hint in (origin + distance, max(0x10000, origin - distance)):
            address = int(k32.VirtualAllocEx(
                process.handle, ctypes.c_void_p(hint), BLOCK_SIZE,
                MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE) or 0)
            if address:
                return address
    raise RuntimeError("找不到能放代码洞的地址")


def install(want: int) -> None:
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        sites = collect_sites(image, want)
        if not sites:
            raise SystemExit("没找到对照点")
        if len(sites) * STUB_STRIDE > TABLE_OFFSET:
            raise SystemExit("点太多")
        cave = allocate(process, module.base_address + sites[0])
        table = cave + TABLE_OFFSET
        write_bytes(process, cave, b"\0" * BLOCK_SIZE)
        for index, offset in enumerate(sites):
            slot = cave + index * STUB_STRIDE
            code = Asm(slot)
            code.pushfq()
            code.push(0)
            code.push(1)
            code.mov_reg_imm64(1, table)
            code.inc_mem64(1, index * 8)
            code.pop(1)
            code.pop(0)
            code.popfq()
            code.emit(image[offset:offset + 6])
            code.emit(b"\xE9")
            code.emit(rel32(slot + code.here + 4,
                            module.base_address + offset + 6))
            write_bytes(process, slot, code.finish())
            head = module.base_address + offset
            write_bytes(process, head, b"\xE9" + rel32(head + 5, slot) + b"\x90")
        k32.FlushInstructionCache(process.handle, ctypes.c_void_p(cave), BLOCK_SIZE)
        (ROOT / "logs" / "control_cave.txt").write_text(
            f"{cave}\n{table}\n{len(sites)}\n", encoding="utf-8")
        print(f"[+] 对照点 {len(sites)} 个，代码洞 0x{cave:X}，表 0x{table:X}")


def status() -> None:
    pid, _path, _layout = select_process_layout()
    global _PROCESS
    note = ROOT / "logs" / "control_cave.txt"
    if not note.exists():
        print("没装（缺 logs/control_cave.txt）")
        return
    cave_text, table_text, n_text = note.read_text(encoding="utf-8").split()
    cave, table, count = int(cave_text), int(table_text), int(n_text)
    with open_process(pid) as process:
        _PROCESS = process
        blob = read_process_memory(process, table, count * 8 + 64) or b""
        counts = [struct.unpack_from("<Q", blob, i * 8)[0] for i in range(count)]
        hot = [(c, i) for i, c in enumerate(counts) if c]
        print(f"代码洞 0x{cave:X}  挂点 {count} 个  有计数 {len(hot)} 个")
        for c, i in sorted(hot, reverse=True)[:12]:
            print(f"   槽 {i:3d}  {c:>12} 次")
        print(f"  计数合计 {sum(counts)}")


def remove() -> None:
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        restored = 0
        for i in range(len(image) - 5):
            if image[i] != 0xE9:
                continue
            target = module.base_address + i + 5 + struct.unpack_from("<i", image, i + 1)[0]
            if target & 0xFFF:
                continue
            stub = read_process_memory(process, target, STUB_SAVE_LEN + 6) or b""
            if len(stub) < STUB_SAVE_LEN + 6:
                continue
            if not stub.startswith(b"\x9c\x50\x51"):
                continue
            # 桩内：保存现场 13 字节 → ff 05 disp32 (6) → E9
            original = stub[STUB_SAVE_LEN:STUB_SAVE_LEN + 6]
            if original[:2] != b"\xff\x05":
                continue
            write_bytes(process, module.base_address + i, original)
            restored += 1
        print(f"[+] 还原 {restored} 个对照点")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--remove", action="store_true")
    parser.add_argument("--count", type=int, default=300)
    args = parser.parse_args()
    if args.install:
        install(args.count)
    elif args.remove:
        remove()
    else:
        status()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
