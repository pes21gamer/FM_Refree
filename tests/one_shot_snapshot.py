"""一次性线程快照：看比赛引擎此刻在 game_plugin 的哪个函数里跑。

为什么这么设计（和上次崩溃的区别）
----------------------------------
上一次崩溃是 `sample_threads.py`：每 0.1 秒对 8 个最忙线程做
`SuspendThread → 读 128KB 栈 → ResumeThread`，一秒钟八十次。挂起中的线程如果
正持有堆锁，别的线程就会一直等；挂得太频繁、太久，游戏必然出事。

这一版：
1. **先用 `GetThreadTimes` 挑线程**——这一步完全不挂起，零风险；
2. 只对增量超过阈值的线程（通常 3~6 个）各挂起**一次**；
3. 挂起期间只读 16KB 栈，然后立刻 `ResumeThread`；
4. 全程复用同一个进程句柄，不再每个线程重开。

总挂起时间大约 1~2 毫秒，是上次的千分之一量级。

用法::

    python tests\\one_shot_snapshot.py --dry          # 只看谁在吃 CPU，不挂起
    python tests\\one_shot_snapshot.py                # 抓一次快照
"""

from __future__ import annotations

import argparse
import ctypes
import struct
import sys
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

from dump_thread_stacks import CONTEXT, CONTEXT_FULL, thread_ids  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_QUERY_INFORMATION = 0x0040
ACCESS = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION

k32.OpenThread.restype = ctypes.c_void_p
k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.SuspendThread.restype = wintypes.DWORD
k32.SuspendThread.argtypes = [ctypes.c_void_p]
k32.ResumeThread.restype = wintypes.DWORD
k32.ResumeThread.argtypes = [ctypes.c_void_p]
k32.GetThreadContext.restype = wintypes.BOOL
k32.GetThreadContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
k32.GetThreadTimes.restype = wintypes.BOOL
k32.GetThreadTimes.argtypes = [ctypes.c_void_p] + [ctypes.c_void_p] * 4
k32.CloseHandle.restype = wintypes.BOOL
k32.CloseHandle.argtypes = [ctypes.c_void_p]


def cpu_ticks(tid: int) -> int:
    """线程已用的 CPU 时间（100ns 单位）。只查询，不挂起。"""
    handle = k32.OpenThread(ACCESS, False, tid)
    if not handle:
        return 0
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not k32.GetThreadTimes(handle, *[ctypes.byref(t) for t in times]):
            return 0
        kernel = (times[2].dwHighDateTime << 32) | times[2].dwLowDateTime
        user = (times[3].dwHighDateTime << 32) | times[3].dwLowDateTime
        return kernel + user
    finally:
        k32.CloseHandle(handle)


def busy_threads(pid: int, seconds: float, top: int) -> list[tuple[int, int]]:
    """挑出这段时间内 CPU 时间涨得最多的线程。"""
    threads = thread_ids(pid)
    before = {tid: cpu_ticks(tid) for tid in threads}
    time.sleep(seconds)
    after = {tid: cpu_ticks(tid) for tid in threads}
    rows = [(after[tid] - before.get(tid, 0), tid) for tid in threads]
    rows.sort(reverse=True)
    return [(tid, delta) for delta, tid in rows[:top] if delta > 0]


def snapshot(process, tid: int, low: int, high: int, stack_bytes: int):
    """挂起一次 → 读寄存器和栈 → 立刻恢复。"""
    handle = k32.OpenThread(ACCESS, False, tid)
    if not handle:
        return None
    try:
        if k32.SuspendThread(handle) == 0xFFFFFFFF:
            return None
        try:
            context = CONTEXT()
            context.ContextFlags = CONTEXT_FULL
            if not k32.GetThreadContext(handle, ctypes.byref(context)):
                return None
            start = context.Rsp - 0x100
            stack = read_process_memory(process, start, stack_bytes) or b""
            return context, stack
        finally:
            k32.ResumeThread(handle)
    finally:
        k32.CloseHandle(handle)


def module_hits(stack: bytes, low: int, high: int, limit: int = 40) -> list[int]:
    found = []
    for offset in range(0, len(stack) - 8, 8):
        value = struct.unpack_from("<Q", stack, offset)[0]
        if low <= value < high:
            found.append(value)
        if len(found) >= limit:
            break
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="一次性线程快照")
    parser.add_argument("--dry", action="store_true", help="只挑线程，不挂起")
    parser.add_argument("--seconds", type=float, default=1.5, help="测 CPU 增量的时长")
    parser.add_argument("--top", type=int, default=6, help="最多挂起几个线程")
    parser.add_argument("--stack", type=lambda text: int(text, 0), default=0x4000)
    parser.add_argument("--disasm", type=int, default=6)
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    print(f"pid={pid}")

    print(f"[1] 测 {args.seconds:.1f} 秒内各线程的 CPU 增量（不挂起，零风险）……")
    busy = busy_threads(pid, args.seconds, args.top)
    if not busy:
        print("!! 所有线程这段时间都没在干活 —— 游戏可能是暂停/停在菜单")
        return 1
    for tid, delta in busy:
        print(f"    TID {tid:>6}  Δ{delta / 10000:8.1f} ms")

    if args.dry:
        print("\n[i] --dry：到此为止，没有挂起任何线程")
        return 0

    print(f"\n[2] 对上面 {len(busy)} 个线程各挂起一次……")
    rows = []
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        low, high = module.base_address, module.base_address + module.size
        print(f"    game_plugin: 0x{low:012X} ~ 0x{high:012X}")
        for tid, delta in busy:
            grabbed = snapshot(process, tid, low, high, args.stack)
            if not grabbed:
                continue
            context, stack = grabbed
            hits = module_hits(stack, low, high)
            rows.append((tid, delta, context, hits))

        print()
        for tid, delta, context, hits in rows:
            inside = low <= context.Rip < high
            where = (f"+0x{context.Rip - low:08X}" if inside
                     else f"0x{context.Rip:012X}（非游戏模块）")
            flag = "  <<< 正在比赛引擎里" if inside else ""
            print(f"TID {tid:>6}  Δ{delta / 10000:7.1f}ms  RIP={where}"
                  f"  栈内游戏返回地址 {len(hits)}{flag}")

        engine = [row for row in rows if row[3] or low <= row[2].Rip < high]
        if not engine:
            print("\n!! 没有任何线程在 game_plugin 里执行，也没有栈回溯到它。")
            print("   说明这段逻辑不在原生模块里跑，或者在别的进程/别的时机跑。")
            return 0

        print(f"\n[3] 反汇编栈上最近的返回地址（{len(engine)} 个线程有线索）")
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        seen: set[int] = set()
        for tid, delta, context, hits in engine:
            if low <= context.Rip < high and context.Rip not in seen:
                seen.add(context.Rip)
                print(f"\n=== TID {tid} 当前指令 +0x{context.Rip - low:08X}"
                      f"  Rcx=0x{context.Rcx:X} Rdx=0x{context.Rdx:X} ===")
                blob = read_process_memory(process, context.Rip - 0x20, 0x50)
                if blob:
                    for ins in md.disasm(blob, context.Rip - 0x20):
                        mark = "  <<< 这里" if ins.address == context.Rip else ""
                        print(f"    +0x{ins.address - low:08X}  {ins.mnemonic:<7}"
                              f" {ins.op_str}{mark}")
            for value in hits[:args.disasm]:
                if value in seen:
                    continue
                seen.add(value)
                print(f"\n--- TID {tid} 返回点 +0x{value - low:08X} 附近 ---")
                blob = read_process_memory(process, value - 0x40, 0x60)
                if not blob:
                    continue
                for ins in md.disasm(blob, value - 0x40):
                    if ins.address > value + 8:
                        break
                    mark = "  <<< 返回点" if ins.address == value else ""
                    print(f"    +0x{ins.address - low:08X}  {ins.mnemonic:<7}"
                          f" {ins.op_str}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
