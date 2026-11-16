"""盯住「正在吃 CPU 的线程」，抓比赛引擎执行的那几帧。

FM 的 3D 比赛是分段推进的：默认状态下 174 个线程全在 ntdll 里等，
只有比赛引擎真正在算的时候，才会有一两个线程跳到 game_plugin.dll 里。
所以先按 CPU 时间排序挑出忙线程，只挂起它们几个——比重挂 174 个轻得多，
也不会让比赛卡顿。

用法：
    python tests/sample_threads.py --minutes 20
"""
from __future__ import annotations

import argparse
import ctypes
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

import tests.dump_thread_stacks as D  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenThread.restype = ctypes.c_void_p
k32.OpenThread.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.SuspendThread.restype = ctypes.c_ulong
k32.SuspendThread.argtypes = [ctypes.c_void_p]
k32.ResumeThread.restype = ctypes.c_ulong
k32.ResumeThread.argtypes = [ctypes.c_void_p]
k32.GetThreadContext.restype = ctypes.c_int
k32.GetThreadContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
k32.GetThreadTimes.restype = ctypes.c_int
k32.GetThreadTimes.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p]
k32.CloseHandle.argtypes = [ctypes.c_void_p]

LOG_DIR = ROOT / "logs"
FILETIME = ctypes.c_ulonglong


def cpu_ticks(tid: int) -> int:
    handle = k32.OpenThread(0x0040, 0, tid)      # QUERY_INFORMATION
    if not handle:
        return 0
    try:
        creation, exit_, kernel, user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not k32.GetThreadTimes(handle, ctypes.byref(creation), ctypes.byref(exit_),
                                  ctypes.byref(kernel), ctypes.byref(user)):
            return 0
        return (kernel.value + user.value) & 0xFFFFFFFFFFFFFFFF
    finally:
        k32.CloseHandle(handle)


def module_range(pid: int, name: str) -> tuple[int, int] | None:
    psapi = ctypes.WinDLL("psapi")
    handle = k32.OpenProcess(0x0410, False, pid)
    array = (ctypes.c_void_p * 2048)()
    needed = ctypes.c_ulong()
    psapi.EnumProcessModulesEx(handle, ctypes.byref(array), ctypes.sizeof(array),
                               ctypes.byref(needed), 3)
    count = needed.value // ctypes.sizeof(ctypes.c_void_p)

    class MODINFO(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("size", ctypes.c_ulong),
                    ("entry", ctypes.c_void_p)]

    for index in range(count):
        base = array[index]
        text = ctypes.create_string_buffer(512)
        psapi.GetModuleBaseNameA(handle, ctypes.c_void_p(base), text, 512)
        if text.value.decode("mbcs", "replace").lower() != name.lower():
            continue
        info = MODINFO()
        psapi.GetModuleInformation(handle, ctypes.c_void_p(base),
                                   ctypes.byref(info), ctypes.sizeof(info))
        return info.base, info.base + info.size
    return None


def grab(process, tid: int, size: int):
    handle = k32.OpenThread(0x0002 | 0x0008 | 0x0040, 0, tid)
    if not handle:
        return None
    try:
        if k32.SuspendThread(handle) == 0xFFFFFFFF:
            return None
        context = D.CONTEXT()
        context.ContextFlags = 0x00100007
        if not k32.GetThreadContext(handle, ctypes.byref(context)):
            return None
        stack = read_process_memory(process, context.Rsp - 0x100, size) or b""
        return context, stack
    finally:
        k32.ResumeThread(handle)
        k32.CloseHandle(handle)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--minutes", type=float, default=20)
    parser.add_argument("--interval", type=float, default=0.1)
    parser.add_argument("--top", type=int, default=6, help="每轮只采样 CPU 最忙的 N 个线程")
    parser.add_argument("--modules", nargs="+", default=["game_plugin.dll"])
    args = parser.parse_args()

    LOG_DIR.mkdir(exist_ok=True)
    pid, _path, _layout = select_process_layout()
    ranges = {}
    for name in args.modules:
        found = module_range(pid, name)
        if found:
            ranges[name] = found
    for name, (low, high) in ranges.items():
        print(f"[i] {name}: 0x{low:012X} ~ 0x{high:012X}")

    threads = D.thread_ids(pid)
    print(f"[i] {len(threads)} 个线程，每 {args.interval * 1000:.0f}ms 采样 CPU 最忙的 {args.top} 个")

    process = open_process(pid)
    timeline = open(LOG_DIR / "thread_hits.csv", "a", encoding="utf-8")
    timeline.write(f"# session {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    timeline.flush()
    previous = {tid: cpu_ticks(tid) for tid in threads}
    hits: dict[tuple[str, int], int] = {}
    samples: dict[tuple[str, int], list[dict]] = {}
    deadline = time.time() + args.minutes * 60
    rounds = 0
    try:
        while time.time() < deadline:
            rounds += 1
            deltas = []
            for tid in threads:
                now = cpu_ticks(tid)
                deltas.append((now - previous.get(tid, 0), tid))
                previous[tid] = now
            deltas.sort(reverse=True)
            busy = [tid for delta, tid in deltas[:args.top] if delta > 0]
            for tid in busy:
                grabbed = grab(process, tid, 0x6000)
                if not grabbed:
                    continue
                context, stack = grabbed
                for name, (low, high) in ranges.items():
                    if not (low <= context.Rip < high):
                        continue
                    key = (name, context.Rip - low)
                    hits[key] = hits.get(key, 0) + 1
                    chain = []
                    for offset in range(0, len(stack) - 8, 8):
                        value = struct.unpack_from("<Q", stack, offset)[0]
                        if low <= value < high:
                            chain.append(value - low)
                    timeline.write(f"{time.strftime('%H:%M:%S')},+0x{context.Rip - low:08X},"
                                   f"{tid},0x{context.Rcx:X},0x{context.Rdx:X},"
                                   f"{';'.join(f'+0x{x:08X}' for x in chain[:8])}\n")
                    timeline.flush()
                    if key not in samples:
                        chain = [struct.unpack_from("<Q", stack, offset)[0] - low
                                 for offset in range(0, len(stack) - 8, 8)
                                 if low <= struct.unpack_from("<Q", stack, offset)[0] < high]
                        samples[key] = [{
                            "time": time.strftime("%H:%M:%S"),
                            "tid": tid,
                            "rcx": context.Rcx, "rdx": context.Rdx,
                            "r8": context.R8, "r9": context.R9,
                            "rsp": context.Rsp,
                            "chain": chain[:40],
                        }]
            time.sleep(args.interval)
    finally:
        timeline.close()
        process.__exit__(None, None, None)

    print(f"\n[i] 跑了 {rounds} 轮，命中 {len(hits)} 个位置")
    for (name, rva), count in sorted(hits.items(), key=lambda item: -item[1])[:30]:
        info = samples[(name, rva)][0]
        chain = " ".join(f"+0x{x:08X}" for x in info["chain"][:6])
        print(f"\n  {name}+0x{rva:08X}  {count} 次  @{info['time']} TID {info['tid']}")
        print(f"    rcx=0x{info['rcx']:012X} rdx=0x{info['rdx']:012X}"
              f" r8=0x{info['r8']:012X} r9=0x{info['r9']:012X}")
        print(f"    栈: {chain}")

    with open(LOG_DIR / "thread_samples.log", "a", encoding="utf-8") as handle:
        handle.write(f"\n### {time.strftime('%Y-%m-%d %H:%M:%S')} {rounds} 轮\n")
        for (name, rva), count in sorted(hits.items(), key=lambda item: -item[1]):
            handle.write(f"{name}+0x{rva:08X}\t{count}\n")
            for item in samples[(name, rva)]:
                handle.write(f"    tid={item['tid']} rcx=0x{item['rcx']:X}"
                             f" rdx=0x{item['rdx']:X} r8=0x{item['r8']:X}"
                             f" r9=0x{item['r9']:X}\n")
                for link in item["chain"]:
                    handle.write(f"      +0x{link:08X}\n")
        handle.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
