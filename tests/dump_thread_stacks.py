"""挂起比赛线程，读它的寄存器和调用栈 —— 直接看「真人比赛正在跑哪段代码」。

原理：线程被挂起的瞬间，``RIP`` 就是它正在执行的指令；栈上从 ``RSP`` 往上
每 8 字节只要落在模块的代码段里，就极可能是一个返回地址。把这几十个返回
地址拿去反汇编，就是这条线程刚才走过的路。

用法：
    python tests/dump_thread_stacks.py            # 概览：哪些线程在游戏模块里
    python tests/dump_thread_stacks.py --tid N    # 细看某个线程的栈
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
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
TH32CS_SNAPTHREAD = 0x00000004
THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_QUERY_INFORMATION = 0x0040
CONTEXT_FULL = 0x00100003


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
    ]


class M128A(ctypes.Structure):
    _fields_ = [("Low", ctypes.c_ulonglong), ("High", ctypes.c_longlong)]


class CONTEXT(ctypes.Structure):
    _fields_ = [
        ("P1Home", ctypes.c_ulonglong), ("P2Home", ctypes.c_ulonglong),
        ("P3Home", ctypes.c_ulonglong), ("P4Home", ctypes.c_ulonglong),
        ("P5Home", ctypes.c_ulonglong), ("P6Home", ctypes.c_ulonglong),
        ("ContextFlags", wintypes.DWORD), ("MxCsr", wintypes.DWORD),
        ("SegCs", wintypes.WORD), ("SegDs", wintypes.WORD),
        ("SegEs", wintypes.WORD), ("SegFs", wintypes.WORD),
        ("SegGs", wintypes.WORD), ("SegSs", wintypes.WORD),
        ("EFlags", wintypes.DWORD),
        ("Dr0", ctypes.c_ulonglong), ("Dr1", ctypes.c_ulonglong),
        ("Dr2", ctypes.c_ulonglong), ("Dr3", ctypes.c_ulonglong),
        ("Dr6", ctypes.c_ulonglong), ("Dr7", ctypes.c_ulonglong),
        ("Rax", ctypes.c_ulonglong), ("Rcx", ctypes.c_ulonglong),
        ("Rdx", ctypes.c_ulonglong), ("Rbx", ctypes.c_ulonglong),
        ("Rsp", ctypes.c_ulonglong), ("Rbp", ctypes.c_ulonglong),
        ("Rsi", ctypes.c_ulonglong), ("Rdi", ctypes.c_ulonglong),
        ("R8", ctypes.c_ulonglong), ("R9", ctypes.c_ulonglong),
        ("R10", ctypes.c_ulonglong), ("R11", ctypes.c_ulonglong),
        ("R12", ctypes.c_ulonglong), ("R13", ctypes.c_ulonglong),
        ("R14", ctypes.c_ulonglong), ("R15", ctypes.c_ulonglong),
        ("Rip", ctypes.c_ulonglong),
        ("FltSave", ctypes.c_byte * 512),
        ("VectorRegister", M128A * 26),
        ("VectorControl", ctypes.c_ulonglong),
        ("DebugControl", ctypes.c_ulonglong),
        ("LastBranchToRip", ctypes.c_ulonglong),
        ("LastBranchFromRip", ctypes.c_ulonglong),
        ("LastExceptionToRip", ctypes.c_ulonglong),
        ("LastExceptionFromRip", ctypes.c_ulonglong),
    ]


k32.OpenThread.restype = ctypes.c_void_p
k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.SuspendThread.restype = wintypes.DWORD
k32.SuspendThread.argtypes = [ctypes.c_void_p]
k32.ResumeThread.restype = wintypes.DWORD
k32.ResumeThread.argtypes = [ctypes.c_void_p]
k32.GetThreadContext.restype = wintypes.BOOL
k32.GetThreadContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
k32.CloseHandle.restype = wintypes.BOOL
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]


def thread_ids(pid: int) -> list[int]:
    snapshot = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    entry = THREADENTRY32()
    entry.dwSize = ctypes.sizeof(THREADENTRY32)
    result = []
    if k32.Thread32First(snapshot, ctypes.byref(entry)):
        while True:
            if entry.th32OwnerProcessID == pid:
                result.append(entry.th32ThreadID)
            if not k32.Thread32Next(snapshot, ctypes.byref(entry)):
                break
    k32.CloseHandle(snapshot)
    return result


def grab(pid: int, tid: int, stack_bytes: int) -> tuple[CONTEXT, bytes] | None:
    handle = k32.OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT
                            | THREAD_QUERY_INFORMATION, False, tid)
    if not handle:
        return None
    try:
        k32.SuspendThread(handle)
        context = CONTEXT()
        context.ContextFlags = CONTEXT_FULL
        if not k32.GetThreadContext(handle, ctypes.byref(context)):
            return None
        stack = b""
        with open_process(pid) as process:
            start = context.Rsp - 0x200
            stack = read_process_memory(process, start, stack_bytes) or b""
        return context, stack
    finally:
        k32.ResumeThread(handle)
        k32.CloseHandle(handle)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tid", type=int, default=0, help="只看这一个线程")
    parser.add_argument("--stack", type=lambda text: int(text, 0), default=0x20000)
    parser.add_argument("--disasm", type=int, default=8, help="反汇编前几个返回地址")
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        low, high = module.base_address, module.base_address + module.size

        rows = []
        for tid in thread_ids(pid):
            if args.tid and tid != args.tid:
                continue
            grabbed = grab(pid, tid, args.stack)
            if not grabbed:
                continue
            context, stack = grabbed
            in_code = low <= context.Rip < high
            hits = []
            for offset in range(0, len(stack) - 8, 8):
                value = struct.unpack_from("<Q", stack, offset)[0]
                if low <= value < high:
                    hits.append((value, offset - 0x200))
            rows.append((tid, context, in_code, hits))

        rows.sort(key=lambda row: (not row[2], -len(row[3])))
        print(f"模块范围 0x{low:012X} ~ 0x{high:012X}")
        for tid, context, in_code, hits in rows[:12]:
            flag = "  <<< 正在游戏模块里执行" if in_code else ""
            print(f"\nTID {tid}  RIP=+0x{context.Rip - low:08X}{flag}"
                  f"  RSP=0x{context.Rsp:012X}  栈内返回地址 {len(hits)}")
            if in_code:
                print(f"  Rcx=0x{context.Rcx:012X} Rdx=0x{context.Rdx:012X}"
                      f" R8=0x{context.R8:012X} R9=0x{context.R9:012X}")

        target = next((row for row in rows if row[2]), None)
        if target and args.disasm:
            tid, context, _in_code, hits = target
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            print(f"\n=== TID {tid} 栈上最近的 {args.disasm} 个返回地址 ===")
            seen = set()
            with open_process(pid) as process:
                for value, where in hits[:args.disasm * 3]:
                    if value in seen:
                        continue
                    seen.add(value)
                    blob = read_process_memory(process, max(low, value - 0x60), 0x70)
                    if not blob:
                        continue
                    print(f"\n  ret +0x{value - low:08X}  (栈上 rsp{where:+#x})")
                    for ins in md.disasm(blob, max(low, value - 0x60)):
                        rva = ins.address - low
                        mark = "  <<< 返回点" if ins.address == value else ""
                        if ins.address > value + 8:
                            break
                        print(f"    +0x{rva:08X}  {ins.bytes.hex(' '):<24}"
                              f" {ins.mnemonic:<7} {ins.op_str}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
