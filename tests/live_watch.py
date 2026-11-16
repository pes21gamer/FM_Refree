"""真机实时抓：等一场比赛，把第一次判罚事件的原始数据全打出来。

    python tests/live_watch.py [最长等待秒数] [球队ID] [力度]

做三件事：
  1. 挂上正式 hook（learn=True，会真的改判罚），一直等到判罚函数被调用；
  2. 第一波事件到来时，把「栈参数 vs 结构体」「两个参与方到底是不是目标队」
     这些关键数据打出来；
  3. 之后每 2 秒打一行计数，直到超时或按 Ctrl+C。

只读诊断（不改判罚）用 --diagnose。
"""

from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from referee_target_hook import (  # noqa: E402
    TABLE_OFFSET, TBL_CONTEXT, TBL_LAST_PRIMARY, TBL_LAST_SECONDARY, TBL_MODE,
    TBL_OFFSET_A, TBL_OFFSET_B, TBL_OTHER, TBL_PARTICIPANT_A, TBL_PARTICIPANT_B,
    TBL_RSP, TBL_SEQUENCE, TBL_STACK_A, TBL_STACK_B, TBL_STACK_OK, TBL_STRUCT,
    TargetRefereeHook,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402


def describe(process, hook, team_address: int, club_address: int) -> str:
    """把一帧原始数据翻译成人话。"""
    row = read_process_memory(process, hook.cave + TABLE_OFFSET, 0x100) or b""
    if len(row) < 0x100:
        return "读不到表"
    struct_ptr = struct.unpack_from("<Q", row, TBL_STRUCT)[0]
    entry_rsp = struct.unpack_from("<Q", row, TBL_RSP)[0]
    stack_a = struct.unpack_from("<i", row, TBL_STACK_A)[0]
    stack_b = struct.unpack_from("<i", row, TBL_STACK_B)[0]
    mode = struct.unpack_from("<I", row, TBL_MODE)[0]
    off_a = struct.unpack_from("<I", row, TBL_OFFSET_A)[0]
    off_b = struct.unpack_from("<I", row, TBL_OFFSET_B)[0]
    pa = struct.unpack_from("<Q", row, TBL_PARTICIPANT_A)[0]
    pb = struct.unpack_from("<Q", row, TBL_PARTICIPANT_B)[0]
    ctx = struct.unpack_from("<Q", row, TBL_CONTEXT)[0]
    other = struct.unpack_from("<Q", row, TBL_OTHER)[0]
    primary = struct.unpack_from("<I", row, TBL_LAST_PRIMARY)[0]
    secondary = struct.unpack_from("<I", row, TBL_LAST_SECONDARY)[0]
    stack_ok = struct.unpack_from("<I", row, TBL_STACK_OK)[0]

    lines = []
    lines.append(
        f"   结构体 0x{struct_ptr:X}  入口rsp 0x{entry_rsp:X}  "
        f"取法 {mode}(off 0x{off_a:X}/0x{off_b:X})  栈校准 {stack_ok}"
    )
    lines.append(f"   +0x240=0x{ctx:X}  +0x248=0x{other:X}")
    lines.append(f"   参与方 A=0x{pa:X}  B=0x{pb:X}")
    # 栈上的值 vs 结构体里的值（栈参数偏移对不对，就看这两行）
    if entry_rsp and stack_a and stack_b:
        raw = read_process_memory(process, entry_rsp + stack_a, 0x10) or b""
        raw_b = read_process_memory(process, entry_rsp + stack_b, 0x10) or b""
        stack_bytes = (raw[0] if raw else None, raw_b[0] if raw_b else None)
        lines.append(
            f"   栈参数 0x{entry_rsp + stack_a:X}={stack_bytes[0]} / "
            f"0x{entry_rsp + stack_b:X}={stack_bytes[1]}   "
            f"结构体 {primary}/{secondary}   "
            f"{'一致 ✓' if stack_bytes == (primary, secondary) else '不一致（偏移可能不对）'}"
        )
    for label, pointer in (("A", pa), ("B", pb)):
        if pointer < 0x100000:
            continue
        block = read_process_memory(process, pointer, 0x200) or b""
        if len(block) < 0x200:
            continue
        vtable = struct.unpack_from("<Q", block, 0)[0]
        found = []
        for offset in range(0, 0x200, 8):
            value = struct.unpack_from("<Q", block, offset)[0]
            if value < 0x100000:
                continue
            head = read_process_memory(process, value, 8) or b""
            if len(head) == 8 and struct.unpack("<Q", head)[0] == hook._team_vtable:
                mark = " ← 目标队" if value == team_address else ""
                found.append(f"0x{offset:X}→0x{value:X}{mark}")
        lines.append(
            f"   {label} vtable=0x{vtable:X}  队字段 {found or '（没找到 db::TEAM 指针）'}"
            + (f"  ← 就是目标队对象" if pointer == team_address else "")
        )
        if pointer == team_address:
            lines.append("      （这个参与方本身就是球队对象）")
    return "\n".join(lines)


def main() -> int:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 600.0
    uid = int(sys.argv[2]) if len(sys.argv) > 2 else 679
    level = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    diagnose = "--diagnose" in sys.argv

    with open_supported_reader() as (_p, _layout, _module, reader):
        pair = resolve_team_club(reader, team_id=uid)
        name = str((reader.team(pair.team_address) or {}).get("name") or "?")
    print(f"目标 {uid} {name}  team=0x{pair.team_address:X} "
          f"club=0x{pair.club_address:X}  力度={level}  诊断={diagnose}")
    print(f"最长等 {seconds:.0f} 秒，等判罚函数被调用…（进比赛、踢起来）")

    hook = TargetRefereeHook()
    status = hook.apply(level, pair.team_address, pair.club_address, learn=not diagnose)
    if not status["installed"]:
        print("[x] 安装失败:", status.get("error"))
        return 1
    print(f"[ok] 已挂上（layout={status['layout']}）")
    print(f"     VEH 队列表 {hook._team_vtable:X}  俱乐部表 {hook._club_vtable:X}")

    started = time.monotonic()
    first = None
    last_report = 0.0
    try:
        while time.monotonic() - started < seconds:
            status = hook.status()
            if status["observed"] and first is None:
                first = time.monotonic()
                print(f"\n=== 第一个事件来了（等了 {first - started:.1f} 秒）===")
                with open_process(hook.pid) as process:
                    print(describe(process, hook, pair.team_address, pair.club_address))
            if status["observed"] and time.monotonic() - last_report >= 2:
                last_report = time.monotonic()
                print(
                    f"[{status['observed']:>4}] 调用  判罚 {status['cards']:>3}  "
                    f"加重 {status['punished']:>3}  免判 {status['suppressed']:>3}  "
                    f"认出 {status['learned_participants']}  写入 {status['applied']}  "
                    f"取法 {status['participant_mode']}  栈{'ok' if status['stack_ready'] else '待'}"
                    f"  异常 {status['protected_exceptions']}"
                )
            time.sleep(0.3)
        status = hook.status()
        print(f"\n结束：调用 {status['observed']}  判罚 {status['cards']}  "
              f"加重 {status['punished']}  免判 {status['suppressed']}  "
              f"认出 {status['learned_participants']}  栈{'ok' if status['stack_ready'] else '待'}  "
              f"异常 {status['protected_exceptions']}")
        for event in status["events"][-8:]:
            print("  事件:", event)
        if status["error"]:
            print("  错误:", status["error"])
    except KeyboardInterrupt:
        print("\n中断")
    finally:
        hook.close()
        print("[ok] 已卸载，判罚代码已恢复原样")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
