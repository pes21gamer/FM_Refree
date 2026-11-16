"""读当前进程里已经装好的 hook 的环形缓冲，按事件统计「A 队 / B 队」出现次数。

不安装任何东西，纯读。用来回答那个关键问题：
**A(r9) 和 B(r14) 到底哪个是犯规方？** 拿比赛技术统计的犯规数一比就知道——

    萨顿联 8 犯 / 波士顿 1 犯
    → 若 A 出现 ~8 次、B 出现 ~1 次，则 A = 犯规方
    → 反之 B = 犯规方

用法：

    python tests/tally_ring.py
"""
from __future__ import annotations

import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from referee_target_hook import (  # noqa: E402
    RING_ENTRY, RING_OFFSET, RING_SLOTS, TABLE_OFFSET, TABLE_SIZE, TBL_MAGIC,
    TBL_RING_INDEX, TBL_SEQUENCE, MAGIC,
)
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

ENTRY_RVA = 0x6879A3E


def find_cave(process, base: int) -> int:
    """从入口的 E9 rel32 拿到代码洞地址。"""
    head = read_process_memory(process, base + ENTRY_RVA, 7)
    if not head or head[0] != 0xE9:
        return 0
    rel = struct.unpack_from("<i", head, 1)[0]
    return base + ENTRY_RVA + 5 + rel


def main() -> int:
    pid, _path, _layout = select_process_layout()
    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        cave = find_cave(process, module.base_address)
        if not cave:
            print("入口没有 E9，hook 没装上")
            return 1
        table = read_process_memory(process, cave + TABLE_OFFSET, TABLE_SIZE)
        if not table or len(table) < TABLE_SIZE:
            print("读不到表")
            return 1
        magic = struct.unpack_from("<Q", table, TBL_MAGIC)[0]
        index = struct.unpack_from("<I", table, TBL_RING_INDEX)[0]
        sequence = struct.unpack_from("<Q", table, TBL_SEQUENCE)[0]
        ring = read_process_memory(process, cave + RING_OFFSET, RING_SLOTS * RING_ENTRY) or b""
        print(f"cave=0x{cave:X} magic=0x{magic:X}{' (对)' if magic == MAGIC else ' (不对!)'}")
        print(f"调用总数 {sequence}，环缓冲写入指针 {index}\n")

        with open_supported_reader() as (_a, _b, _c, reader):
            names: dict[int, str] = {}

            def describe(address: int) -> str:
                if not address or address < 0x100000:
                    return "—"
                if address in names:
                    return names[address]
                uid = 0
                head = read_process_memory(process, address + 0x0C, 4)
                if head and len(head) == 4:
                    uid = struct.unpack("<I", head)[0]
                name = ""
                try:
                    name = str((reader.team(address) or {}).get("name") or "")
                except Exception:  # noqa: BLE001
                    pass
                label = f"{uid} {name}" if name else f"uid{uid} @0x{address:X}"
                names[address] = label
                return label

            a_count: Counter[str] = Counter()
            b_count: Counter[str] = Counter()
            print("  槽  类型  a/b      A（+0x240 / r9）            B（+0x248 / r14）")
            for slot in range(RING_SLOTS):
                base = slot * RING_ENTRY
                raw = ring[base:base + RING_ENTRY]
                if len(raw) < RING_ENTRY:
                    break
                kind = struct.unpack_from("<I", raw, 0x14)[0]
                primary = struct.unpack_from("<I", raw, 0x08)[0]
                secondary = struct.unpack_from("<I", raw, 0x0C)[0]
                applied = struct.unpack_from("<I", raw, 0x10)[0]
                team_a = struct.unpack_from("<Q", raw, 0x20)[0]
                team_b = struct.unpack_from("<Q", raw, 0x28)[0]
                if not (team_a or team_b or primary or secondary or kind):
                    continue
                text_a, text_b = describe(team_a), describe(team_b)
                if team_a:
                    a_count[text_a] += 1
                if team_b:
                    b_count[text_b] += 1
                print(f"  {slot:>3}  {kind:<4}  {primary}/{secondary:<3}  "
                      f"{text_a:<26}  {text_b:<26} 写入={applied}")

        print("\n=== 统计（只数非空的）===")
        for label, counter in (("A (r9)", a_count), ("B (r14)", b_count)):
            total = sum(counter.values())
            detail = "，".join(f"{k}×{v}" for k, v in counter.most_common())
            print(f"{label}: 共 {total} 次  {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
