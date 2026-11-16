"""实测 x64 CONTEXT 结构里 Rip / Rsp 的偏移。

用 RtlCaptureContext 抓一份上下文，然后找出：
  - 哪个偏移上是指向 ntdll 代码区的指针 → 那是 Rip
  - 哪个偏移上是栈地址 → 那是 Rsp
"""
import ctypes
import struct
from ctypes import wintypes


def module_range(name: str):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetModuleHandleW.restype = ctypes.c_void_p
    kernel32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
    kernel32.ReadProcessMemory.restype = ctypes.c_int
    kernel32.ReadProcessMemory.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    base = kernel32.GetModuleHandleW(name)
    if not base:
        return None
    size = ctypes.c_size_t(0)
    header = ctypes.create_string_buffer(0x1000)
    kernel32.ReadProcessMemory(
        kernel32.GetCurrentProcess(), ctypes.c_void_p(base), header, 0x1000,
        ctypes.byref(size),
    )
    raw = header.raw
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    image_size = struct.unpack_from("<I", raw, e_lfanew + 0x50)[0]
    return int(base), int(base) + image_size


def main() -> int:
    ntdll = ctypes.WinDLL("ntdll")
    buffer = ctypes.create_string_buffer(0x1000)
    ntdll.RtlCaptureContext(buffer)
    raw = buffer.raw

    ranges = []
    for name in ("ntdll.dll", "kernel32.dll", "python3.dll", "python313.dll"):
        found = module_range(name)
        if found:
            ranges.append((name, found))

    print("=== 各模块范围 ===")
    for name, (low, high) in ranges:
        print(f"   {name}: 0x{low:X} - 0x{high:X}")

    print("=== CONTEXT 0x30..0x110 原始值 ===")
    for offset in range(0x30, 0x110, 8):
        value = struct.unpack_from("<Q", raw, offset)[0]
        tags = []
        for name, (low, high) in ranges:
            if low <= value < high:
                tags.append(f"在 {name} 里")
        print(f"   +0x{offset:02X} = 0x{value:016X}  {' '.join(tags)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
