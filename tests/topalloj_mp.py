"""确认 Topalloj 那一类「不在 26 人阵容里」的球员，是否也带 +0x0CB9 = 1。

路径：
    "Topalloj" 字符串 -> 指向它的字段（AP+0x40） -> AP = 字段 - 0x40
    堆里搜 AP 的指针 -> 位置 L -> MATCH_PLAYER = L - 0x28
    读 MATCH_PLAYER + 0x0CB9
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

import numpy as np  # noqa: E402

from class_probe import GAME_MODULE, heap_regions, load_table, resolve_process  # noqa: E402
from fm_collector.win32 import (  # noqa: E402
    find_module, open_process, read_process_memory,
)

NAME_FIELD = 0x40
MATCH_OFF = 0x280
SIDE_FLAG = 0x0CB9


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    needle = (sys.argv[1] if len(sys.argv) > 1 else "Topalloj").encode("utf-8")
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()
    vt_rva = next(rva for rva, name in by_rva.items() if name == "MATCH_PLAYER::simatch")

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        blobs = []
        for begin, size in heap_regions(proc.handle):
            blob = read_process_memory(proc, begin, size)
            if blob:
                blobs.append((begin, blob))
        print(f"[i] 堆 {len(blobs)} 块")

        strings: set[int] = set()
        for begin, blob in blobs:
            start = 0
            while True:
                hit = blob.find(needle, start)
                if hit < 0:
                    break
                start = hit + 1
                if hit >= 4 and struct.unpack_from("<I", blob, hit - 4)[0] == len(needle):
                    strings.add(begin + hit - 4)
        print(f"[i] 字符串对象 {len(strings)} 个")

        aps: set[int] = set()
        for begin, blob in blobs:
            usable = len(blob) - (len(blob) % 8)
            words = np.frombuffer(blob[:usable], dtype="<u8")
            for value in strings:
                for index in np.nonzero(words == value)[0]:
                    address = begin + int(index) * 8 - NAME_FIELD
                    if address < 0x10000:
                        continue
                    head = read_process_memory(proc, address, 8)
                    if not head:
                        continue
                    if by_rva.get(struct.unpack("<Q", head)[0] - base):
                        aps.add(address)
        print(f"[i] 候选 AP 对象 {len(aps)} 个: "
              + ", ".join(f"0x{a:X}" for a in sorted(aps)))

        vt_mp = base + vt_rva
        for ap in sorted(aps):
            print(f"\n=== AP 0x{ap:X} ===")
            for begin, blob in blobs:
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for index in np.nonzero(words == ap)[0]:
                    address = begin + int(index) * 8
                    mp = address - 0x28
                    if mp < 0x10000 or u64(proc, mp) != vt_mp:
                        continue
                    flag = read_process_memory(proc, mp + SIDE_FLAG, 1)
                    match = u64(proc, mp + MATCH_OFF)
                    print(f"  MATCH_PLAYER 0x{mp:X}  match=0x{match:X}  "
                          f"+0x{SIDE_FLAG:X}={flag[0] if flag else -1}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
