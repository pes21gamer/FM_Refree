"""找出「比赛里的球队对象」：攥着一串指向球员对象的指针的那个。

判据
----
FM 的所有实体对象开头都是 8 字节 vtable，值落在 game_plugin.dll 的地址范围里。
一场比赛里的「球队」对象必然持有**球员对象数组**，而球员对象又带 vtable。

所以：找到所有引用球队指针的位置，看它附近有多少个"指向带 vtable 的对象"的指针。
赛程表、名单只有一两个；真正的比赛球队会有十几个球员。

全程只读。

用法::

    python tests\\find_match_team.py --teams 723 615 --top 6
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

from pair_teams import scan_pointer  # noqa: E402
from find_live_match import find_teams  # noqa: E402

#: 从引用点往前看多远、往后看多远
BEFORE = 0x40
WINDOW = 0x400
#: 用户态堆地址的粗范围，用来过滤明显不是指针的值
HEAP_LOW, HEAP_HIGH = 0x0000010000000000, 0x0000040000000000


def object_like(process, address: int, low: int, high: int,
                cache: dict[int, bool] | None = None) -> bool:
    """地址是否指向一个"带 vtable 的对象"（头 8 字节落在模块里）。"""
    if cache is not None and address in cache:
        return cache[address]
    result = False
    if HEAP_LOW <= address < HEAP_HIGH and address % 8 == 0:
        head = read_process_memory(process, address, 8)
        if head and len(head) >= 8:
            vtable = struct.unpack("<Q", head)[0]
            result = low <= vtable < high
    if cache is not None:
        cache[address] = result
    return result


def score_window(process, blob: bytes, base: int, low: int, high: int,
                 cache: dict[int, bool]) -> list[int]:
    """窗口里"指向带 vtable 对象"的指针，返回它们的绝对地址。"""
    found = []
    for offset in range(0, len(blob) - 8, 8):
        value = struct.unpack_from("<Q", blob, offset)[0]
        if object_like(process, value, low, high, cache):
            found.append(base + offset)
    return found


def dump(process, base: int, length: int) -> None:
    blob = read_process_memory(process, base, length) or b""
    for offset in range(0, len(blob) - 15, 16):
        chunk = blob[offset:offset + 16]
        q = struct.unpack_from("<Q", chunk, 0)[0]
        u32 = [struct.unpack_from("<I", chunk, k)[0] for k in range(0, 16, 4)]
        cells = [f"{v:>10}" if v < 10000 else f"0x{v:08X}" for v in u32]
        print(f"      +0x{offset:03X}  " + " ".join(cells))


def main() -> int:
    parser = argparse.ArgumentParser(description="找攥着球员列表的比赛球队对象")
    parser.add_argument("--teams", type=int, nargs=2, required=True)
    parser.add_argument("--top", type=int, default=6)
    args = parser.parse_args()

    pid, _path, _layout = select_process_layout()
    print(f"pid={pid}")
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        low, high = module.base_address, module.base_address + module.size
        print(f"模块 0x{low:X} ~ 0x{high:X}")
        teams = find_teams(process, module, set(args.teams))
        if len(teams) < 2:
            print(f"!! 只找到 {list(teams)}，先进入比赛")
            return 1

        for uid in args.teams:
            team = teams[uid][0]
            refs = scan_pointer(process, team)
            print(f"\n=== uid={uid} 0x{team:X}  被引用 {len(refs):,} 处 ===")
            scored = []
            cache: dict[int, bool] = {}
            for ref in refs:
                start = ref - BEFORE
                if start < 0:
                    continue
                blob = read_process_memory(process, start, WINDOW)
                if not blob or len(blob) != WINDOW:
                    continue
                pointed = score_window(process, blob, start, low, high, cache)
                if len(pointed) >= 4:
                    scored.append((len(pointed), ref, start, pointed))
            scored.sort(reverse=True)
            print(f"    附近有 4 个以上对象指针的位置：{len(scored)} 个")
            for count, ref, start, pointed in scored[:args.top]:
                offsets = ", ".join(f"+0x{p - start:X}" for p in pointed[:12])
                print(f"\n  --- 引用点 0x{ref:012X}  对象指针 {count} 个  [{offsets}]")
                dump(process, start, 0x100)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
