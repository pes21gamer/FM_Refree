"""找出「本场代表队」到底存在哪个字段。

背景：hook 用 person+0x270 认队，但本场吃牌的 Topalloj 在内存里挂在
谢菲尔德星期三名下，而本场他代表萨顿联。怀疑 +0x270 是「注册俱乐部」
而非「本场代表队」。

做法：按姓名定位本场已知球员的全部 MATCH_PLAYER 副本，然后把
MATCH_PLAYER 与 person 结构里**所有指向 TEAM 的指针**都列出来，
看哪一个指向本场球队（萨顿联 / 波士顿联）。

用法：
    python tests/find_team_field.py --sutton 0x1A41DC0DCE8
    python tests/find_team_field.py --names Topalloj,Marsh,Urpens,Dunn,Njoku
"""

from __future__ import annotations

import argparse
import struct
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from class_probe import GAME_MODULE, heap_regions, resolve_process  # noqa: E402

MATCH_PLAYER_VT_RVA = 0x4F43B18
PERSON_VT_RVA = 0x4E2BA18
TEAM_VT_RVA = 0x4DE51A8

OFF_MP_NAME = 0x30
OFF_MP_PERSON = 0x28
OFF_PERSON_NAME = 0x40
OFF_PERSON_TEAM = 0x270

SCAN_MP = 0x400      # MATCH_PLAYER 结构扫描范围
SCAN_PERSON = 0x800  # person 结构扫描范围


def read_u64(proc, addr: int) -> int:
    b = read_process_memory(proc, addr, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def read_name(proc, addr: int, limit: int = 64) -> str | None:
    ptr = read_u64(proc, addr)
    if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
        return None
    head = read_process_memory(proc, ptr, 4)
    if not head:
        return None
    length = struct.unpack("<I", head)[0]
    if not (2 < length < limit):
        return None
    raw = read_process_memory(proc, ptr + 4, length)
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


def scan_vtable(proc, base: int, rva: int) -> list[int]:
    target = base + rva
    out: list[int] = []
    for block_base, block_size in heap_regions(proc.handle):
        blob = read_process_memory(proc, block_base, block_size)
        if not blob:
            continue
        usable = len(blob) - (len(blob) % 8)
        words = np.frombuffer(blob[:usable], dtype="<u8")
        for i in np.nonzero(words == target)[0]:
            out.append(block_base + int(i) * 8)
    return out


def team_ptrs(proc, addr: int, span: int, vt_team: int) -> list[tuple[int, int]]:
    """返回 [(字段偏移, 球队地址)]，只保留 vtable 真的是 TEAM 的。"""
    blob = read_process_memory(proc, addr, span)
    if not blob:
        return []
    out: list[tuple[int, int]] = []
    for off in range(0, len(blob) - 8, 8):
        ptr = struct.unpack_from("<Q", blob, off)[0]
        if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
            continue
        if read_u64(proc, ptr) == vt_team:
            out.append((off, ptr))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--names", default="Topalloj,Marsh,Urpens,Dunn,Njoku,Carter",
                    help="逗号分隔的球员姓名关键词")
    ap.add_argument("--home", default="0x1A41DC0DCE8", help="本场主队（萨顿联）TEAM 地址")
    args = ap.parse_args()

    keywords = [k.strip().lower() for k in args.names.split(",") if k.strip()]
    home_team = int(args.home, 0)

    pid, _path = resolve_process()
    print(f"[i] PID={pid}")

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        vt_mp = base + MATCH_PLAYER_VT_RVA
        vt_person = base + PERSON_VT_RVA
        vt_team = base + TEAM_VT_RVA
        print(f"[i] base=0x{base:X}")

        cands = scan_vtable(proc, base, MATCH_PLAYER_VT_RVA)
        print(f"[i] MATCH_PLAYER 候选 {len(cands)} 个")

        # 按姓名收集
        hits: dict[str, list[int]] = defaultdict(list)
        for addr in cands:
            nm = read_name(proc, addr + OFF_MP_NAME)
            if not nm:
                continue
            low = nm.lower()
            for kw in keywords:
                if kw in low:
                    hits[kw].append(addr)
                    break

        print(f"[i] 命中本场球员：{', '.join(f'{k}={len(v)}' for k, v in hits.items())}")

        # 统计：所有 TEAM 指针按「所在结构的字段偏移」汇总
        field_stats: dict[tuple[str, int], dict[int, int]] = defaultdict(lambda: defaultdict(int))

        for kw, addrs in hits.items():
            print(f"\n===== {kw} =====")
            for addr in addrs:
                nm = read_name(proc, addr + OFF_MP_NAME)
                person = read_u64(proc, addr + OFF_MP_PERSON)
                person_ok = bool(person) and read_u64(proc, person) == vt_person
                pname = read_name(proc, person + OFF_PERSON_NAME) if person_ok else None
                print(f"  MP 0x{addr:X} 名={nm!r} person=0x{person:X} "
                      f"{'有效' if person_ok else '无效'} 全名={pname!r}")

                mp_teams = team_ptrs(proc, addr, SCAN_MP, vt_team)
                for off, team in mp_teams:
                    mark = " <== 本场主队" if team == home_team else ""
                    print(f"      MP+0x{off:03X} -> TEAM 0x{team:X}{mark}")
                    field_stats[("MP", off)][team] += 1

                if person_ok:
                    per_teams = team_ptrs(proc, person, SCAN_PERSON, vt_team)
                    for off, team in per_teams:
                        mark = " <== 本场主队" if team == home_team else ""
                        print(f"      person+0x{off:03X} -> TEAM 0x{team:X}{mark}")
                        field_stats[("person", off)][team] += 1

        print("\n===== 汇总：按「多少名球员共同指向」排序 =====")
        # persons: 去重后的 person 地址 -> 球员名
        persons: dict[int, str] = {}
        for kw, addrs in hits.items():
            for addr in addrs:
                person = read_u64(proc, addr + OFF_MP_PERSON)
                if person and read_u64(proc, person) == vt_person:
                    persons.setdefault(person, kw)

        print(f"[i] 去重后 {len(persons)} 个 person 对象")

        # (offset, team) -> 指向它的球员名集合
        votes: dict[tuple[int, int], set[str]] = defaultdict(set)
        team_offsets: dict[int, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        for person, kw in persons.items():
            for off, team in team_ptrs(proc, person, SCAN_PERSON, vt_team):
                votes[(off, team)].add(kw)
                team_offsets[team][off] += 1

        ranked = sorted(votes.items(), key=lambda kv: -len(kv[1]))
        print(f"[i] 共出现 {len(team_offsets)} 个不同 TEAM 地址\n")

        for (off, team), who in ranked[:12]:
            print(f"  person+0x{off:03X} -> TEAM 0x{team:X}  "
                  f"被 {len(who)}/{len(persons)} 名球员指向  {sorted(who)}")

        print("\n===== 候选本场代表队的详细字段 =====")
        for (off, team), who in ranked[:4]:
            if len(who) < 2:
                continue
            print(f"\n  TEAM 0x{team:X}（{len(who)} 人）在各 person 中出现的偏移：")
            for poff, cnt in sorted(team_offsets[team].items()):
                print(f"      +0x{poff:03X}  出现 {cnt} 次")

        print("\n[i] 完成（只读，未改动游戏内存）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
