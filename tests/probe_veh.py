"""实证 x64 CONTEXT.Rip 的偏移。

装一个真的 VEH，让它吃一次真实的访问违例：
    CONTEXT.Rip 必须等于 EXCEPTION_RECORD.ExceptionAddress（就是出错那条指令的地址）。
把等于异常地址的那个偏移打印出来。
"""

import ctypes
import struct

EXCEPTION_CONTINUE_SEARCH = 1

VEH = ctypes.WINFUNCTYPE(
    ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
)

RESULT = "tests/_veh_result.txt"


def _handler(exception_record, establisher_frame, context, dispatcher_context):
    try:
        record = ctypes.create_string_buffer(0x50)
        ctypes.memmove(record, exception_record, 0x50)
        exception_code = struct.unpack_from("<I", record.raw, 0)[0]
        exception_address = struct.unpack_from("<Q", record.raw, 0x10)[0]
        context_buffer = ctypes.create_string_buffer(0x200)
        ctypes.memmove(context_buffer, context, 0x200)
        raw_context = context_buffer.raw
        hits = []
        for offset in range(0, 0x200, 8):
            value = struct.unpack_from("<Q", raw_context, offset)[0]
            if value == exception_address and exception_address:
                hits.append(offset)
        with open(RESULT, "w", encoding="utf-8") as stream:
            stream.write(f"异常码 = 0x{exception_code:X}\n")
            stream.write(f"异常地址（出错指令）= 0x{exception_address:X}\n")
            stream.write(f"等于异常地址的 CONTEXT 偏移: {[hex(o) for o in hits]}\n")
    except BaseException as error:  # noqa: BLE001
        with open(RESULT, "w", encoding="utf-8") as stream:
            stream.write(f"handler 出错: {error!r}\n")
    return EXCEPTION_CONTINUE_SEARCH


def main() -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.AddVectoredExceptionHandler.restype = ctypes.c_void_p
    kernel32.AddVectoredExceptionHandler.argtypes = [ctypes.c_ulong, VEH]

    callback = VEH(_handler)
    handle = kernel32.AddVectoredExceptionHandler(1, callback)
    print("VEH 已装:", hex(handle))

    # 故意读一个空指针
    crash = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)(
        lambda pointer: ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ubyte))[0]
    )
    try:
        crash(ctypes.c_void_p(0x10))
    except Exception:
        pass
    print("进程随后会死，结论看 " + RESULT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
