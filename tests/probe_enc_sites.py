"""编码点探针：给模块里**所有** ``add al,al; inc al`` 处挂计数器。

背景
----
FM26 里牌值编码是「0/1 → 1/3」：``setle al`` / ``add al,al`` / ``inc al`` /
``mov [X],al``，产出 1=黄、3=红。真人比赛不写 ``+0x260/+0x261``，但**这套编码
手法本身**是很独特的机器码指纹 ``00 C0 FE C0``。

FM27 模块里一共 35 处。全挂上以后只记「谁被执行过、执行了多少次」，
完全不改行为。频率低的点就是「只在判罚时才跑」的候选。

挂载点选在 ``inc al`` 上（此时 al 已经是最终牌值 1 或 3），
把 ``inc al`` 到后面那条 ``mov`` 一起搬进代码洞原样重放。

用法
----
    python tests/probe_enc_sites.py --install
    python tests/probe_enc_sites.py --status
    python tests/probe_enc_sites.py --remove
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

STUB_STRIDE = 0x60
BLOCK_SIZE = 0x8000
TABLE_OFFSET = 0x6000
STUB_SAVE_LEN = 1 + 1 + 1 + 10        # pushfq + push rax + push rcx + movabs rcx,imm64
_PROCESS = None

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
MD = Cs(CS_ARCH_X86, CS_MODE_64)

MEM_COMMIT_RESERVE = 0x3000
PAGE_EXECUTE_READWRITE = 0x40

ENCODING = b"\x00\xc0\xfe\xc0"        # add al,al ; inc al


def collect_sites(image: bytes) -> list[dict]:
    """找出所有 ``add al,al; inc al`` 并把挂载区间定在 ``inc al`` 起。"""
    sites: list[dict] = []
    start = 0
    while True:
        hit = image.find(ENCODING, start)
        if hit < 0:
            break
        start = hit + 1
        begin = hit + 2                       # 指向 inc al
        # 从 inc al 开始，覆盖到 >=5 字节为止（E9 rel32 需要 5 字节）
        total = 0
        decoded = []
        for ins in MD.disasm(image[begin:begin + 24], begin):
            decoded.append(ins)
            total += ins.size
            if total >= 5:
                break
        if total < 5:
            continue
        original = image[begin:begin + total]
        sites.append({
            "offset": begin,
            "length": total,
            "original": original,
            "text": " ; ".join(f"{i.mnemonic} {i.op_str}" for i in decoded),
            "enc_at": hit,
        })
    sites.sort(key=lambda item: item["offset"])
    return sites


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


def install() -> None:
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        sites = collect_sites(image)
        if not sites:
            raise SystemExit("没找到编码点")
        if len(sites) * STUB_STRIDE > TABLE_OFFSET:
            raise SystemExit(f"点太多（{len(sites)}）")
        cave = allocate(process, module.base_address + sites[0]["offset"])
        table = cave + TABLE_OFFSET
        write_bytes(process, cave, b"\0" * BLOCK_SIZE)
        for index, site in enumerate(sites):
            slot = cave + index * STUB_STRIDE
            code = Asm(slot)
            code.pushfq()
            code.push(0)              # rax
            code.push(1)              # rcx
            code.mov_reg_imm64(1, table)
            code.inc_mem64(1, index * 8)
            code.pop(1)
            code.pop(0)
            code.popfq()
            code.emit(site["original"])
            back = module.base_address + site["offset"] + site["length"]
            code.emit(b"\xE9")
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
            print(f"  [{index:02d}] rva=0x{site['offset']:08X}  {site['text']}")
        return


def locate_patched(image: bytes, base: int, module_size: int) -> tuple[int, list[dict]]:
    marks = []
    for index in range(len(image) - 5):
        if image[index] != 0xE9:
            continue
        target = base + index + 5 + struct.unpack_from("<i", image, index + 1)[0]
        marks.append((index, target))
    blocks: dict[int, int] = {}
    for _offset, target in marks:
        block = target & ~(BLOCK_SIZE - 1)
        blocks[block] = blocks.get(block, 0) + 1
    cave = 0
    for block in sorted(blocks, key=lambda item: blocks[item], reverse=True):
        if blocks[block] < 3:
            continue
        head = read_process_memory(_PROCESS, block, 3) if _PROCESS else None
        if head == b"\x9c\x50\x51":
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
            "text": "", "index": (target - cave) // STUB_STRIDE,
        })
    sites.sort(key=lambda item: item["offset"])
    return cave, sites


def read_stub(slot: int, module_base: int, module_size: int) -> bytes | None:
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


def status(detail: bool) -> None:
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
        table = read_process_memory(process, cave + TABLE_OFFSET, 0x800) or b""
        rows = []
        for site in sites:
            index = site["index"]
            if index * 8 + 8 > len(table):
                continue
            rows.append((struct.unpack_from("<Q", table, index * 8)[0], index, site))
        hit = [r for r in rows if r[0]]
        print(f"共 {len(rows)} 个点，命中 {len(hit)} 个（代码洞 0x{cave:X}）")
        show = sorted(rows, reverse=True) if detail else sorted(hit, reverse=True)
        for count, index, site in show:
            print(f"  [{index:02d}] {count:>12} 次  rva=0x{site['offset']:08X}")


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
        for site in sites:
            write_bytes(process, module.base_address + site["offset"], site["original"])
        print(f"[+] 还原 {len(sites)} 个点（代码洞 0x{cave:X} 留着，重启游戏自动释放）")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--all", action="store_true", help="连 0 次的点也列出来")
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args()
    if args.install:
        install()
    elif args.remove:
        remove()
    else:
        status(args.all)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
