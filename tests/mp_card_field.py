"""从本场 52 个 MATCH_PLAYER 里找「牌」字段。

已知地面上只有两个人吃到黄牌：29' Besart Topalloj、42' Jack Taylor。
所以牌字段应当满足：**52 个人里正好 2 个非 0**，其中一个必须是 Taylor。
顺着这个约束把字段揪出来，同时也就能确认 Topalloj 是哪一个 MATCH_PLAYER
（他不在一队 26 人阵容里，正是「按人认队」漏掉的那类球员）。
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
from tools.database_index import resolve_team_club  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

from referee_squad import squad_persons  # noqa: E402

MATCH_OFF = 0x280
TARGET_MATCH = 0x1A42DEE8E70
SCAN = 0x1E60


def u64(proc, address: int) -> int:
    blob = read_process_memory(proc, address, 8)
    return struct.unpack("<Q", blob)[0] if blob else 0


def main() -> int:
    pid, _ = resolve_process()
    _rows, by_rva, _lo, _hi = load_table()
    vt_rva = next(rva for rva, name in by_rva.items() if name == "MATCH_PLAYER::simatch")

    with open_supported_reader() as (_p, _lay, _mod, reader):
        labels: dict[int, str] = {}
        for uid, label in ((723, "萨顿联"), (615, "波士顿联")):
            pair = resolve_team_club(reader, team_id=uid)
            for person in squad_persons(reader, pair.team_address):
                labels[person] = label

        with open_process(pid) as proc:
            base = find_module(proc, GAME_MODULE).base_address
            vt = base + vt_rva
            mps: list[int] = []
            for begin, size in heap_regions(proc.handle):
                blob = read_process_memory(proc, begin, size)
                if not blob:
                    continue
                usable = len(blob) - (len(blob) % 8)
                words = np.frombuffer(blob[:usable], dtype="<u8")
                for index in np.nonzero(words == vt)[0]:
                    address = begin + int(index) * 8
                    if u64(proc, address + MATCH_OFF) == TARGET_MATCH:
                        mps.append(address)
            mps.sort()
            print(f"[i] 本场 MATCH_PLAYER {len(mps)} 个")

            info = []
            for mp in mps:
                ap = u64(proc, mp + 0x28)
                name = ""
                try:
                    name = str(reader.fm_string_at(ap + 0x40) or "")
                except Exception:  # noqa: BLE001
                    pass
                flag = read_process_memory(proc, mp + 0x0CB9, 1)
                raw = read_process_memory(proc, mp, SCAN) or b""
                info.append({
                    "mp": mp, "name": name, "label": labels.get(ap, "-"),
                    "flag": flag[0] if flag else -1, "raw": raw,
                })

            taylor = [row for row in info if "Taylor" in row["name"]]
            print(f"[i] Taylor 的 MATCH_PLAYER: "
                  + ", ".join(f"0x{row['mp']:X}" for row in taylor))
            if not taylor:
                print("[!] 没找到 Taylor")
                return 1

            print("\n=== 恰好 2 个非 0 的字段（宽 1）===")
            for offset in range(0, SCAN):
                if any(len(row["raw"]) <= offset for row in info):
                    continue
                values = [row["raw"][offset] for row in info]
                nonzero = [i for i, v in enumerate(values) if v]
                if len(nonzero) != 2:
                    continue
                names = [info[i]["name"] or f"#{i}" for i in nonzero]
                if not any("Taylor" in n for n in names):
                    continue
                print(f"  +0x{offset:04X} = "
                      + ", ".join(f"{info[i]['name'] or '?'}"
                                  f"(flag={info[i]['flag']}, {info[i]['label']})"
                                  f"=0x{values[i]:02X}" for i in nonzero))

            print("\n=== 恰好 2 个非 0 的字段（宽 4）===")
            for offset in range(0, SCAN - 4, 4):
                values = [struct.unpack_from("<I", row["raw"], offset)[0]
                          if len(row["raw"]) > offset + 4 else 0 for row in info]
                nonzero = [i for i, v in enumerate(values) if v]
                if len(nonzero) != 2:
                    continue
                names = [info[i]["name"] or f"#{i}" for i in nonzero]
                if not any("Taylor" in n for n in names):
                    continue
                print(f"  +0x{offset:04X} = "
                      + ", ".join(f"{info[i]['name'] or '?'}"
                                  f"(flag={info[i]['flag']})={values[i]}"
                                  for i in nonzero))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
