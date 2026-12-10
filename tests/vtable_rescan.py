"""重查 vtable RVA（游戏更新后跑这个）。

    python tests\\vtable_rescan.py

原理：数据库根的 AOB 有内存兜底，即使 game_layout 里的 RVA 全是旧的也能定位到根。
拿到根之后按 ``DATABASE_TABLE_SLOTS`` 里各表的槽位 -> 表对象 ``+0x80`` -> 指针表
``{begin, end, cap}``，逐个对象读 ``[obj]`` 处那 8 字节（vtable 指针）减去模块基址，
取众数就是该类的 vtable RVA。

输出可直接抄进 ``engine/tools/game_layout.py`` 的 ``FM27_LAYOUT``。
"""

from __future__ import annotations

import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from tools.database_index import (  # noqa: E402
    DATABASE_TABLE_SLOTS, DatabaseIndex, _memory_pattern_rvas,
)
from tools.initial_data_audit import select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

# game_layout 里的字段名 -> 数据库表名（槽位定义见 DATABASE_TABLE_SLOTS）
TABLE_OF_FIELD = {
    "team": "team",
    "national_team": "national_team_container",
    "club": "club",
    "competition": "competition",
    "nation": "nation",
}

# 当前日期：``mov r11d, [rip+disp32]`` 后面跟 ``inc/dec``、``xor``、``jmp``。
# 命中处解 rel32 得到全局变量地址，减基址就是 game_layout 需要的 game_date_rva。
DATE_PATTERN = (
    0x44, 0x8B, 0x1D, None, None, None, None,
    0x48, 0xFF, None, 0x31, None, 0xEB,
)


def _plausible_date(value: int | None) -> str:
    if not value:
        return "0（读不出来）"
    if 1 <= value <= 800_000:  # 儒略日
        return f"{value}  像儒略日"
    if 19_000_000 <= value <= 21_000_000:  # yyyymmdd
        return f"{value}  像 YYYYMMDD"
    return f"{value}（不像日期）"



def main() -> int:
    pid, path, layout = select_process_layout()
    print(f"进程 {pid}  {path}")
    print(f"布局 {layout.key} / {layout.display_name} / 哈希 "
          f"{layout.executable_sha256 or '(空·按特征码识别)'}")
    print()

    with open_supported_reader((pid, path, layout)) as (_path, lay, module, reader):
        base = int(reader.module_base)
        print(f"模块 {module.name} 基址 0x{base:X}  大小 0x{int(reader.module.size):X}")

        pattern = tuple(getattr(lay, "database_root_pattern", ()) or ())
        if pattern:
            hits = _memory_pattern_rvas(reader, pattern)
            print(f"database_root AOB 命中 {len(hits)} 处: "
                  + ", ".join(f"0x{rva:X}" for rva in hits[:5]))
        print()

        try:
            db = DatabaseIndex(reader)
        except Exception as error:  # noqa: BLE001
            print(f"[x] 数据库索引建不起来：{error}")
            return 1
        if not db.root_slot:
            print("[x] 数据库根没定位到")
            return 1
        print(f"数据库根 0x{int(db.root_slot):X}\n")

        results: dict[str, tuple[int, int]] = {}
        for field, table in TABLE_OF_FIELD.items():
            if table not in DATABASE_TABLE_SLOTS:
                print(f"{field:<14} 跳过（没有 {table} 槽位）")
                continue
            try:
                index = db._refresh_table(table)
            except Exception as error:  # noqa: BLE001
                print(f"{field:<14} [x] 表读不出来：{error}")
                continue
            counter: Counter[int] = Counter()
            unreadable = 0
            for address in index.addresses:
                raw = reader.ptr(int(address))
                if not raw:
                    unreadable += 1
                    continue
                rva = int(raw) - base
                if 0 <= rva < int(reader.module.size):
                    counter[rva] += 1
            if not counter:
                print(f"{field:<14} [x] {len(index.addresses)} 个对象，没有一个 "
                      f"vtable 落在模块内（读失败 {unreadable}）")
                continue
            top_rva, top_count = counter.most_common(1)[0]
            total = len(index.addresses)
            results[field] = (top_rva, top_count)
            extra = ""
            if len(counter) > 1:
                others = ", ".join(
                    f"0x{rva:X}×{count}" for rva, count in counter.most_common(4)[1:]
                )
                extra = f"   其余: {others}"
            print(f"{field:<14} 0x{top_rva:X}   ({table} 表 {total} 项里 {top_count} 个)"
                  f"{extra}")

        print("\n--- 抄进 game_layout.py 的 FM27_LAYOUT ---")
        for field in ("team", "national_team", "club", "competition", "nation"):
            if field in results:
                print(f"    {field}_vtable_rva=0x{results[field][0]:X},")

        print("\n--- 当前日期全局 ---")
        date_hits = _memory_pattern_rvas(reader, DATE_PATTERN)
        module_size = int(reader.module.size)
        picked = 0
        for rva in date_hits:
            raw = reader.bytes(base + rva, 7)
            if not raw or len(raw) < 7:
                continue
            displacement = struct.unpack_from("<i", raw, 3)[0]
            target = base + rva + 7 + displacement
            if not (base <= target < base + module_size):
                continue
            value = reader.u32(target)
            mark = _plausible_date(value)
            print(f"    指令 0x{rva:X} -> 全局 0x{target - base:X}  值 {mark}")
            picked += 1
        if not picked:
            print("    [x] 没找到像样的候选，game_date_rva 保持原值，日期相关功能暂不可信")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
