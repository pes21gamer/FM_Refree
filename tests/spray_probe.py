"""覆盖面探针：给模块里**所有**写牌值字节（+0x260 / +0x261）的指令挂计数器。

为什么要「全挂」
----------------
一整场真人比赛下来，`+0x6879A3E` 和 `+0x15C1165` 一次都没执行过——说明我们
盯着的两处只服务「电脑对电脑」的模拟比赛。模块里一共有 57 处指令会写这两个
字节，挨个猜太慢，不如一次性全挂上，只记「谁被执行过」，不改任何行为。

下半场踢完看表：哪个点有计数，哪条就是真人比赛真正在跑的路。之后只需要盯
那一处。

安全性
------
每个点只做三件事：计数器 +1、原样重放那条被替换的指令、跳回去。寄存器用
push/pop 保全，标志位 pushfq/popfq 保全，不读任何游戏内存。

用法
----
    python tests/spray_probe.py --install
    python tests/spray_probe.py --status
    python tests/spray_probe.py --remove
"""
from __future__ import annotations

import argparse
import ctypes
import struct
from ctypes import wintypes
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402
from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from fmref_core import Asm, rel32, write_bytes  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

STUB_STRIDE = 0x40
BLOCK_SIZE = 0x4000
TABLE_OFFSET = 0x3800
MAGIC = 0x32534552505246            # "FPRRES2"
STUB_SAVE_LEN = 19          # pushfq+2push+movabs rcx,imm64+inc+2pop+popfq
_PROCESS = None

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
MD = Cs(CS_ARCH_X86, CS_MODE_64)

MEM_COMMIT_RESERVE = 0x3000
PAGE_EXECUTE_READWRITE = 0x40


# --------------------------------------------------------------------------
# 找「写牌值字节」的指令
# --------------------------------------------------------------------------
def collect_sites(image: bytes) -> list[dict]:
    sites: list[dict] = []
    for disp, label in ((0x260, "+0x260"), (0x261, "+0x261")):
        tail = struct.pack("<i", disp)
        start = 0
        while True:
            hit = image.find(tail, start)
            if hit < 0:
                break
            start = hit + 1
            if hit < 4:
                continue
            modrm = image[hit - 1]
            opcode = image[hit - 2]
            rex = image[hit - 3]
            begin = length = 0
            if opcode == 0x88 and (modrm & 0xC0) == 0x80:
                if rex in (0x40, 0x44, 0x41, 0x48, 0x4C, 0x49):
                    begin, length = hit - 3, 7
                else:
                    begin, length = hit - 2, 6
            elif opcode == 0xC6 and (modrm & 0x38) == 0 and (modrm & 0xC0) == 0x80:
                if rex in (0x40, 0x44, 0x41, 0x48, 0x4C, 0x49):
                    begin, length = hit - 3, 8
                else:
                    begin, length = hit - 2, 7
            if not begin or begin < 0 or begin + length > len(image):
                continue
            original = image[begin:begin + length]
            decoded = list(MD.disasm(original, 0))
            if len(decoded) != 1 or decoded[0].size != length:
                continue
            text = f"{decoded[0].mnemonic} {decoded[0].op_str}"
            if label not in text and hex(disp) not in text:
                continue
            sites.append({
                "offset": begin, "length": length, "original": original,
                "text": text, "field": label,
            })
    sites.sort(key=lambda item: item["offset"])
    return sites


def allocate(process, near: int) -> int:
    # 64 位地址：ctypes 默认把返回值当 int32，不设 restype 会变成负数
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


# --------------------------------------------------------------------------
# 安装 / 读取 / 还原
# --------------------------------------------------------------------------
def install() -> None:
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        sites = collect_sites(image)
        if not sites:
            raise SystemExit("没找到可挂的点")
        if len(sites) * STUB_STRIDE > TABLE_OFFSET:
            raise SystemExit(f"点太多（{len(sites)}），代码洞放不下")
        cave = allocate(process, module.base_address + sites[0]["offset"])
        table = cave + TABLE_OFFSET
        write_bytes(process, cave, b"\0" * BLOCK_SIZE)
        for index, site in enumerate(sites):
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
            code.emit(site["original"])
            code.emit(b"\xE9")
            back = module.base_address + site["offset"] + site["length"]
            code.emit(rel32(slot + code.here + 4, back))
            blob = code.finish()
            if len(blob) > STUB_STRIDE:
                raise SystemExit(f"第 {index} 个桩太长（{len(blob)}）")
            write_bytes(process, slot, blob)
            head = module.base_address + site["offset"]
            patch = b"\xE9" + rel32(head + 5, slot) + b"\x90" * (site["length"] - 5)
            write_bytes(process, head, patch)
        k32.FlushInstructionCache(process.handle, ctypes.c_void_p(cave), BLOCK_SIZE)
        print(f"[+] 挂了 {len(sites)} 个点，代码洞 0x{cave:X}")
        for index, site in enumerate(sites):
            print(f"  [{index:02d}] +0x{site['offset']:08X} {site['field']}  {site['text']}")


def locate_patched(image: bytes, base: int, module_size: int) -> tuple[int, list[dict]]:
    """从字节里反推「已经被挂上的点」。

    打上补丁后原来的特征码就没了，所以不能再用 ``collect_sites`` 重扫。改法：
    先找出所有指向同一块代码洞的 ``E9 rel32``，再从每个桩里把被替换的原指令
    读回来（桩的结构是固定的：20 字节保存现场 + 原指令 + E9 跳回）。
    """
    marks = []
    for index in range(len(image) - 5):
        if image[index] != 0xE9:
            continue
        target = base + index + 5 + struct.unpack_from("<i", image, index + 1)[0]
        marks.append((index, target))
    # 每个桩在代码洞里占 0x40，所以 E9 的目标各不相同、但都落在同一块
    # VirtualAllocEx 分配的内存里。按 0x4000 分块聚合，块首就是代码洞起点。
    blocks: dict[int, int] = {}
    for _offset, target in marks:
        block = target & ~(BLOCK_SIZE - 1)
        blocks[block] = blocks.get(block, 0) + 1
    candidates = [block for block, count in blocks.items() if count >= 3]
    cave = 0
    for block in sorted(candidates, key=lambda item: blocks[item], reverse=True):
        head = read_process_memory(_PROCESS, block, 3) if _PROCESS else None
        if head and head == b"\x9c\x50\x51":
            cave = block
            break
    if not cave:
        return 0, []

    sites = []
    for offset, target in marks:
        if target < cave or target >= cave + TABLE_OFFSET:
            continue
        if (target - cave) % STUB_STRIDE:
            continue
        stub = read_stub(target, base, module_size)
        if stub is None:
            continue
        sites.append({
            "offset": offset, "length": len(stub), "original": stub,
            "field": "+0x260" if target % STUB_STRIDE == 0 else "?",
            "text": "", "index": (target - cave) // STUB_STRIDE,
        })
    sites.sort(key=lambda item: item["offset"])
    return cave, sites


def read_stub(slot: int, module_base: int, module_size: int) -> bytes | None:
    """从桩里读回被替换的原指令字节。

    桩的结构固定：19 字节保存现场 → 原指令 → ``E9 rel32`` 跳回。跳回的目标
    一定落在模块里，用它来确认哪一个是「结束跳转」，避免把原指令里的字节
    误当成跳转。
    """
    if _PROCESS is None:
        return None
    blob = read_process_memory(_PROCESS, slot, STUB_STRIDE) or b""
    if len(blob) < STUB_SAVE_LEN + 6:
        return None
    for position in range(STUB_SAVE_LEN + 5, len(blob) - 4):
        if blob[position] != 0xE9:
            continue
        target = slot + position + 5 + struct.unpack_from("<i", blob, position + 1)[0]
        if module_base <= target < module_base + module_size:
            return blob[STUB_SAVE_LEN:position]
    return None


def status() -> None:
    pid, _path, _layout = select_process_layout()
    global _PROCESS
    with open_process(pid) as process:
        _PROCESS = process
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        cave, sites = locate_patched(image, module.base_address, module.size)
        if not cave:
            print("没装")
            return
        table = read_process_memory(process, cave + TABLE_OFFSET, 0x400) or b""
        hot = []
        for site in sites:
            index = site["index"]
            if index * 8 + 8 > len(table):
                continue
            count = struct.unpack_from("<Q", table, index * 8)[0]
            if count:
                hot.append((count, index, site))
        print(f"共 {len(sites)} 个点，命中 {len(hot)} 个（代码洞 0x{cave:X}）")
        for count, index, site in sorted(hot, reverse=True):
            print(f"  [{index:02d}] {count:>10} 次  +0x{site['offset']:08X}  {site['text']}")


def remove() -> None:
    pid, _path, _layout = select_process_layout()
    global _PROCESS
    with open_process(pid, write_memory=True) as process:
        _PROCESS = process
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        cave, sites = locate_patched(image, module.base_address, module.size)
        if not cave:
            print("[i] 没有已挂的点")
            return
        restored = 0
        for site in sites:
            write_bytes(process, module.base_address + site["offset"], site["original"])
            restored += 1
        print(f"[+] 还原 {restored} 个点（代码洞 0x{cave:X} 留着，重启游戏自动释放）")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args()
    if args.install:
        install()
    elif args.remove:
        remove()
    else:
        status()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
