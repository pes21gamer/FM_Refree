"""离线验证「参与方 +0x28 -> 人员 +0x270 -> db::TEAM」这条认队链。

做法：扫堆找出所有 participant vtable 对象，对每个对象走一次链，
      统计解出来的球队分布。如果链是对的，场上球员应该只落在本场两队上。

    python tests/participant_chain.py --limit 300
"""
from __future__ import annotations

import argparse
import ctypes
import collections
import struct
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from class_probe import (  # noqa: E402
    MEM_COMMIT,
    MEM_PRIVATE,
    MBI,
    PAGE_RW,
    k32,
    resolve_process,
)
from fm_collector.win32 import read_process_memory, open_process  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

CHUNK = 32 * 1024 * 1024
PARTICIPANT_RVA = 0x4F43B18
PERSON_RVA = 0x4E2BA18
TEAM_RVA = 0x4DE51A8
PERSON_OFFSET = 0x28
TEAM_SLOT = 0x270
TEAM_SLOT_FALLBACK = 0x278
MIN_VALID = 0x10000


def regions(handle: int):
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFF0000:
        got = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr),
                                 ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not got:
            break
        base, size = int(mbi.BaseAddress), int(mbi.RegionSize)
        if (int(mbi.State) == MEM_COMMIT and int(mbi.Type) == MEM_PRIVATE
                and int(mbi.Protect) & PAGE_RW):
            yield base, size
        addr = base + size if size else addr + 0x1000


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=400)
    args = ap.parse_args()

    pid, _ = resolve_process()
    with open_supported_reader() as (_p, layout, module, reader):
        base = int(module.base_address)
        vt_part = base + PARTICIPANT_RVA
        vt_person = base + PERSON_RVA
        vt_team = base + TEAM_RVA
        print("PID %d base 0x%X" % (pid, base))
        print("participant vt 0x%X  person vt 0x%X  team vt 0x%X"
              % (vt_part, vt_person, vt_team))

        hits: list[int] = []
        t0 = time.time()
        total = 0
        with open_process(pid) as proc:
            for rbase, size in regions(proc.handle):
                off = 0
                while off < size:
                    n = min(CHUNK, size - off)
                    blob = read_process_memory(proc, rbase + off, n)
                    if not blob:
                        break
                    m = len(blob) - (len(blob) % 8)
                    v = np.frombuffer(blob[:m], dtype="<u8")
                    idx = np.nonzero(v == vt_part)[0]
                    for i in idx:
                        hits.append(rbase + off + int(i) * 8)
                    total += m
                    off += n
                if total > (12 << 30):
                    break
        print("扫了 %.2f GB，participant 候选 %d 个（%.1fs）"
              % (total / 2**30, len(hits), time.time() - t0))

        with open_process(pid) as proc2:
            def q(addr: int) -> int:
                b = read_process_memory(proc2, addr, 8)
                return struct.unpack("<Q", b)[0] if b else 0

            teams: collections.Counter[str] = collections.Counter()
            person_ok = 0
            rows = []
            for addr in hits[: args.limit]:
                person = q(addr + PERSON_OFFSET)
                if not (MIN_VALID < person < 0x7FFFFFFFFFFF):
                    continue
                if q(person) != vt_person:
                    continue
                person_ok += 1
                team = q(person + TEAM_SLOT) or q(person + TEAM_SLOT_FALLBACK)
                if not (MIN_VALID < team < 0x7FFFFFFFFFFF) or q(team) != vt_team:
                    teams["<不是 TEAM>"] += 1
                    continue
                try:
                    info = reader.team(team) or {}
                except Exception:
                    info = {}
                nm = info.get("name") or "?"
                teams[nm] += 1
                rows.append((addr, person, team, nm, info.get("id")))

        print("人员对象校验通过 %d / %d" % (person_ok, len(hits[: args.limit])))
        print("\n=== 解出来的球队分布（前 12）===")
        for nm, c in teams.most_common():
            print("   %-30s %d" % (nm, c))
        print("\n=== 明细（前 10）===")
        for addr, person, team, nm, uid in rows[:10]:
            print("   0x%X -> person 0x%X -> team 0x%X  uid=%-12s %s"
                  % (addr, person, team, uid, nm))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
