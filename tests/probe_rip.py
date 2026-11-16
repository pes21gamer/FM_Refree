"""确定 x64 CONTEXT 里 Rip 的偏移。

创建一个**挂起**的线程，让它的入口指向一段自己分配的代码；
GetThreadContext 拿到的 Rip 必然等于那段代码的地址，
于是「等于该地址的那个偏移」就是 Rip。
"""

import ctypes
import struct
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualAlloc.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD,
]
kernel32.CreateThread.restype = ctypes.c_void_p
kernel32.CreateThread.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
kernel32.GetThreadContext.restype = ctypes.c_int
kernel32.GetThreadContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
kernel32.ResumeThread.restype = wintypes.DWORD
kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.restype = wintypes.DWORD
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]

CREATE_SUSPENDED = 0x00000004
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40
CONTEXT_ALL = 0x00100002  # CONTROL | INTEGER（DEBUG_REGISTERS 需要 SeDebugPrivilege，会报错）


def main() -> int:
    stub = kernel32.VirtualAlloc(None, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not stub:
        raise SystemExit("VirtualAlloc 失败")
    ctypes.memmove(stub, b"\xEB\xFE", 2)   # jmp $ —— 万一线程跑了也别退出

    thread_id = wintypes.DWORD(0)
    thread = kernel32.CreateThread(
        None, 0, ctypes.c_void_p(stub), None, CREATE_SUSPENDED, ctypes.byref(thread_id),
    )
    if not thread:
        raise SystemExit("CreateThread 失败")

    context = ctypes.create_string_buffer(0x1000)
    # 先把 ContextFlags 填好（x64 也建议显式填）
    struct.pack_into("<I", context, 0x30, CONTEXT_ALL)
    ok = kernel32.GetThreadContext(thread, context)
    print("GetThreadContext ->", ok, "err", ctypes.get_last_error())

    raw = context.raw
    print(f"线程入口（= Rip 应有的值）: 0x{stub:X}")
    hits = [
        offset for offset in range(0, 0x1000, 8)
        if struct.unpack_from("<Q", raw, offset)[0] == stub
    ]
    print("等于该地址的偏移:", [hex(offset) for offset in hits])
    print("非零的 8 字节单元:")
    for offset in range(0, 0x200, 8):
        value = struct.unpack_from("<Q", raw, offset)[0]
        if value:
            note = "  <== Rip" if offset in hits else ""
            print(f"   +0x{offset:02X} = 0x{value:016X}{note}")

    kernel32.ResumeThread(thread)
    kernel32.WaitForSingleObject(thread, 2000)
    kernel32.CloseHandle(thread)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
