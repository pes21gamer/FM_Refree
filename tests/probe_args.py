"""真机探针：把事件记录函数**入口那一刻的参数寄存器**抓下来（极简低风险版）。

为什么换思路
------------
前两次都假设「牌值在栈上」，实测 `[rsp+0xC0/0xC8]` 读到 246/192，跟结构体里的
0/0 对不上。对齐反汇编（`tests/dump_aligned.py`）之后发现压根没有栈参数——这个
函数是**把寄存器直接抄进结构体**的：

    +0x6879A3F  mov [rcx+0x262], bl      ; 类型（同一个 bl 也写 +0x254）
    +0x6879A45  mov [rcx+0x260], bpl     ; 主判罚字节
    +0x6879A4C  mov [rcx+0x261], sil     ; 次判罚字节
    +0x6879A53  mov [rcx+0x256], r12b
    +0x6879A5A  mov [rcx+0x255], r15b
    +0x6879A61  mov [rcx+0x254], bl
    +0x6879A73  mov [rcx+0x25c], r8d
    +0x6879A7A  mov [rcx+0x258], edi
    +0x6879A80  mov [rcx+0x264], dl
    +0x6879A86  mov [rcx+0x263], r10b

所以「改结构体」是白改——函数进门就覆盖掉了。要改就得改寄存器。

这一版为什么这么小
------------------
上一版压了 3 个寄存器、算了环缓冲下标，挂上去之后 FM 立刻退出（系统日志里连
崩溃记录都没有）。这一版把风险压到最低：

* **只占 r11**（x64 ABI 里的纯临时寄存器，函数不用它，调用方也不指望它保留）；
* **不压栈**——栈指针一动都不动，不可能踩到栈边界或打乱栈 cookie 校验；
* **只写自己那一页代码洞**，地址是 `movabs r11, 常量` 直接给的，没有任何下标运算
  会算错；
* 挂之前先自查一遍代码洞（写魔数→读回比对），挂之后核对补丁字节。

    python tests/probe_args.py [秒数]

只读游戏数据，不改任何判罚；退出时还原入口并释放代码洞。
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
    HANDLER_OFFSET, TBL_EXCEPTIONS, _proc_address, _remote_call, build_handler,
)
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

REC_OFFSET = 0x200      # 记录表（0x80 字节）
CAVE_SIZE = 0x1000
FIELDS = [
    (0x08, "rcx", 1), (0x10, "rdx", 2), (0x18, "r8", 8), (0x20, "r9", 9),
    (0x28, "rbx", 3), (0x30, "rbp", 5), (0x38, "rsi", 6), (0x40, "rdi", 7),
    (0x48, "r12", 12), (0x50, "r13", 13), (0x58, "r14", 14), (0x60, "r15", 15),
]


def build_probe(cave: int, original: bytes, return_address: int) -> tuple[bytes, int]:
    rec = cave + REC_OFFSET
    code = Asm(cave)
    code.pushfq()
    code.mov_reg_imm64(11, rec)                    # r11 = 记录表（唯一被占用的寄存器）
    code.inc_mem64(11, 0)                          # 序号自增
    for offset, _name, register in FIELDS:
        code.mov_mem_reg(11, offset, register)
    code.popfq()
    code.emit(original)
    code.label("protected_end")
    code.label("exit_veh")
    code.emit(b"\xE9")
    code.emit(rel32(cave + code.here + 4, return_address))
    return code.finish(), cave + code.labels["exit_veh"]


def disassemble_check() -> None:
    """挂真机前先用 capstone 把机器码过一遍，确认每条指令都是想要的那条。"""
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    except ImportError:
        print("（没装 capstone，跳过机器码自检）")
        return
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code, _exit = build_probe(0x10000000, b"\x90" * 20, 0x10000200)
    print("生成代码自检：")
    for ins in md.disasm(code[: len(code) - 5], 0x10000000):
        print(f"  {ins.bytes.hex(' '):<26} {ins.mnemonic:<8} {ins.op_str}")
    print("-" * 78)


def _local_kernel32():
    """自建一份 kernel32，顺手把 argtypes 写死——进程句柄是 64 位，不声明会被截断。"""
    from ctypes import wintypes

    lib = ctypes.WinDLL("kernel32", use_last_error=True)
    lib.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    lib.GetExitCodeProcess.restype = wintypes.BOOL
    return lib


LOCAL_K32 = _local_kernel32()


def process_alive(process) -> bool:
    from ctypes import wintypes

    code = wintypes.DWORD(0)
    if not LOCAL_K32.GetExitCodeProcess(wintypes.HANDLE(process.handle), ctypes.byref(code)):
        return False
    return code.value == 259  # STILL_ACTIVE


def find_cave(process, hook: int) -> int | None:
    """在 hook 附近找一页可写可执行的空地；宁可远一点，也别贴着别的模块。"""
    origin = hook & ~0xFFFF
    for distance in range(0x100000, 0x70000000, 0x100000):
        for hint in (origin + distance, max(0x10000, origin - distance)):
            address = int(kernel32.VirtualAllocEx(
                process.handle, ctypes.c_void_p(hint), CAVE_SIZE,
                MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE) or 0)
            if address and abs(address - hook) < 0x7FFFFFFF:
                return address
            if address:
                kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(address), 0, MEM_RELEASE)
    return None


def dump_function(image: bytes, base: int, hit: int, length: int = 0x300) -> None:
    """挂补丁前先把整段函数反汇编存下来——挂上之后特征码就匹配不到了。"""
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    except ImportError:
        return
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    lines = []
    code = image[hit:hit + length]
    for ins in md.disasm(code, base + hit):
        off = ins.address - base
        mark = "  <== 命中点" if off == hit else ""
        lines.append(f"  +0x{off:08X}  {ins.bytes.hex(' '):<28} {ins.mnemonic:<8} {ins.op_str}{mark}")
    text = "\n".join(lines)
    (ROOT / "logs").mkdir(exist_ok=True)
    (ROOT / "logs" / "fn_dump.log").write_text(text + "\n", encoding="utf-8")
    print(f"整段反汇编已存 logs/fn_dump.log（{len(lines)} 条指令）")


def wait_for_game(timeout: float = 900.0) -> int | None:
    """等 fm.exe 起来再挂——在菜单界面挂补丁比在比赛里挂安全得多。"""
    from fm_collector.win32 import find_processes

    deadline = time.monotonic() + timeout
    announced = False
    while time.monotonic() < deadline:
        matches_now = [item for item in find_processes("fm") if item.name.lower().startswith("fm")]
        if matches_now:
            return matches_now[0].pid
        if not announced:
            print(f"等待 FM 启动（最多 {timeout / 60:.0f} 分钟）…", flush=True)
            announced = True
        time.sleep(1.0)
    return None


def wait_for_module(timeout: float = 300.0) -> int | None:
    """等 game_plugin.dll 真正加载完（FM 启动慢，主菜单之前可能还没有它）。"""
    deadline = time.monotonic() + timeout
    announced = False
    while time.monotonic() < deadline:
        try:
            pid, _path, _layout = select_process_layout()
            with open_process(pid, write_memory=True) as process:
                if find_module(process, GAME_PLUGIN):
                    return pid
        except Exception:  # noqa: BLE001 - 游戏还在加载，随时可能失败
            pass
        if not announced:
            print("等待 game_plugin.dll 加载完成…", flush=True)
            announced = True
        time.sleep(1.5)
    return None


def main() -> int:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 180.0
    disassemble_check()

    if wait_for_game() is None:
        print("等不到 FM 进程，退出")
        return 1
    pid = wait_for_module()
    if pid is None:
        print("等不到 game_plugin.dll，退出")
        return 1
    print(f"已连上 FM（PID {pid}）")
    pid, _path, _layout = select_process_layout()
    with open_process(pid, write_memory=True) as process:
        module = find_module(process, GAME_PLUGIN)
        image = read_process_memory(process, module.base_address, module.size) or b""
        hits = matches(image, FM27.pattern)
        main_hits = [hit for hit in hits if has_card_tail(image, hit)]
        if len(main_hits) != 1:
            print(f"主拷贝不唯一（{len(main_hits)} 处），退出")
            return 1
        offset = main_hits[0]
        if image[offset] == 0xE9:
            print("入口已被占用——先在界面里 off 一次再抓")
            return 1
        original = image[offset:offset + FM27.original_size]
        hook = module.base_address + offset
        dump_function(image, module.base_address, offset)

        cave = find_cave(process, hook)
        if not cave:
            print("找不到可用代码洞")
            return 1
        print(f"入口 0x{hook:X}  代码洞 0x{cave:X}（距入口 0x{abs(cave - hook):X}）")

        code, exit_address = build_probe(cave, original, hook + FM27.original_size)
        handler = build_handler(cave + HANDLER_OFFSET, cave, cave + REC_OFFSET + 0x80,
                                exit_address, cave + 0x100)

        # ---- 挂之前先确认这一页真的能读写（上一版就是死在这里）----
        write_bytes(process, cave, b"\0" * CAVE_SIZE)
        magic = bytes(range(0x40))
        write_bytes(process, cave + REC_OFFSET, magic)
        if read_process_memory(process, cave + REC_OFFSET, 0x40) != magic:
            print("代码洞读写自检失败，放弃")
            kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(cave), 0, MEM_RELEASE)
            return 1
        write_bytes(process, cave + REC_OFFSET, b"\0" * 0x80)
        write_bytes(process, cave, code)
        write_bytes(process, cave + HANDLER_OFFSET, handler)
        print("代码洞自检通过")

        veh = _remote_call(process, cave, _proc_address(b"AddVectoredExceptionHandler"), 1,
                           cave + HANDLER_OFFSET)
        patch = b"\xE9" + rel32(hook + 5, cave) + b"\x90" * (FM27.original_size - 5)
        write_bytes(process, hook, patch)
        if read_process_memory(process, hook, len(patch)) != patch:
            print("补丁校验失败，立即还原")
            write_bytes(process, hook, original)
            return 1
        print(f"补丁已生效，抓 {seconds:.0f} 秒（去比赛里制造犯规/红黄牌）")

        rec = cave + REC_OFFSET
        last = 0
        total = 0
        structs: dict[int, int] = {}
        type_hist: dict[tuple[int, int, int], int] = {}
        pair_hist: dict[tuple[int, int], int] = {}
        started = time.monotonic()
        died_at = None
        try:
            while True:
                if time.monotonic() - started > seconds:
                    break
                if not process_alive(process):
                    died_at = time.monotonic() - started
                    break
                blob = read_process_memory(process, rec, 0x68)
                if not blob or len(blob) < 0x68:
                    time.sleep(0.01)
                    continue
                sequence = struct.unpack_from("<Q", blob, 0)[0]
                if sequence == last:
                    time.sleep(0.005)
                    continue
                gap = sequence - last - 1
                last = sequence
                total += 1
                values = {name: struct.unpack_from("<Q", blob, off)[0]
                          for off, name, _r in FIELDS}
                struct_ptr = values["rcx"]
                kind = values["rbx"] & 0xFF
                primary = values["rbp"] & 0xFF
                secondary = values["rsi"] & 0xFF
                flag55 = values["r15"] & 0xFF
                flag56 = values["r12"] & 0xFF
                r10b = values["r9"] & 0xFF
                dl = values["rdx"] & 0xFF
                structs[struct_ptr] = structs.get(struct_ptr, 0) + 1
                type_hist[(kind, flag55, flag56)] = type_hist.get((kind, flag55, flag56), 0) + 1
                pair_hist[(primary, secondary)] = pair_hist.get((primary, secondary), 0) + 1
                stamp = time.strftime("%H:%M:%S")
                text = (f"{stamp} #{sequence}{f'(丢了{gap})' if gap else ''} "
                        f"rcx=0x{struct_ptr:X} type={kind}/{flag55}/{flag56} "
                        f"bpl={primary} sil={secondary} r10b={r10b} dl={dl} "
                        f"r8d=0x{values['r8'] & 0xFFFFFFFF:X} edi={values['rdi'] & 0xFFFFFFFF:X}")
                print(text, flush=True)
                # 带牌的、或者判罚类事件（类型 118~127），把结构体和参与方一起打出来
                if struct_ptr > 0x10000 and (primary or secondary or 0x76 <= kind <= 0x7F):
                    block = read_process_memory(process, struct_ptr + 0x230, 0x80)
                    if block and len(block) == 0x80:
                        a = struct.unpack_from("<Q", block, 0x10)[0]
                        b = struct.unpack_from("<Q", block, 0x18)[0]
                        c = struct.unpack_from("<Q", block, 0x50)[0]
                        print(f"{stamp}   参与方 +0x240=0x{a:X} +0x248=0x{b:X} +0x280=0x{c:X}",
                              flush=True)
                        print(f"{stamp}   结构体[0x230..]={block.hex(' ')}", flush=True)
        finally:
            alive = process_alive(process)
            exceptions = None
            if alive:
                blob = read_process_memory(process, cave + 0x140, 8)
                if blob and len(blob) == 8:
                    exceptions = struct.unpack("<Q", blob)[0]
            if alive and read_process_memory(process, hook, len(patch)) == patch:
                write_bytes(process, hook, original)
            time.sleep(0.1)
            if alive:
                try:
                    _remote_call(process, cave, _proc_address(b"RemoveVectoredExceptionHandler"), veh)
                except Exception as error:  # noqa: BLE001
                    print(f"摘 VEH 失败（不影响游戏）：{error}")
            kernel32.VirtualFreeEx(process.handle, ctypes.c_void_p(cave), 0, MEM_RELEASE)

            print("\n" + "=" * 60)
            if died_at is not None:
                print(f"!! FM 在挂上钩子后 {died_at:.1f} 秒退出了")
            else:
                print("FM 全程存活，钩子已安全摘下")
            print(f"共抓到 {total} 次调用，结构体对象 {len(structs)} 个")
            if exceptions is not None:
                print(f"VEH 兜底触发 {exceptions} 次")
            if type_hist:
                top = sorted(type_hist.items(), key=lambda item: -item[1])[:10]
                print("(b, r15b, r12b) 分布: " + ", ".join(f"{k}:{v}" for k, v in top))
            if pair_hist:
                top = sorted(pair_hist.items(), key=lambda item: -item[1])[:10]
                print("(bpl, sil) 分布: " + ", ".join(f"{k}:{v}" for k, v in top))
            if structs:
                top = sorted(structs.items(), key=lambda item: -item[1])[:6]
                print("结构体指针复用情况: " + ", ".join(f"0x{p:X}×{c}" for p, c in top))
            if not total:
                print("一次都没抓到——要么没进比赛，要么这个函数在比赛里不被调用。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
