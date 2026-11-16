"""开赛前锚点：定出本场参赛的两支球队及其球员，用于交叉验证 hook 的认队链。

判据（不依赖任何硬编码地址）：
  1. 扫私有可写堆，找 vtable == base+MATCH_PLAYER_VT_RVA 的对象
  2. 读 +0x28 -> person，校验 person vtable == base+PERSON_VT_RVA
  3. 读 MATCH_PLAYER 的姓名(+0x30) 与 person 的姓名(+0x40)，**两者一致**才认为是
     当前绑定的副本；不一致说明是跨比赛残留（此前已验证姓名会残留）
  4. 对有效副本走 person+0x270 -> TEAM，校验 TEAM vtable，读 uid 与队名
  5. 按 TEAM 出现次数排序，前 2 名即本场两队

用法：
    python tests/match_anchor.py                 # 完整锚定
    python tests/match_anchor.py --top 5         # 多列几支候选
    python tests/match_anchor.py --no-scan       # 跳过堆扫描，只看已知地址
"""

from __future__ import annotations

import argparse
import ctypes
import struct
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import (  # noqa: E402
    find_module,
    open_process,
    read_process_memory,
)
from class_probe import (  # noqa: E402
    GAME_MODULE,
    heap_regions,
    resolve_process,
)

MATCH_PLAYER_VT_RVA = 0x4F43B18
PERSON_VT_RVA = 0x4E2BA18
TEAM_VT_RVA = 0x4DE51A8

# MATCH_PLAYER 结构里的字段偏移
OFF_NAME = 0x30          # {u32 len, chars} 全名
OFF_PERSON = 0x28        # 指向 person 对象
OFF_PERSON_NAME = 0x40   # person 内全名
OFF_PERSON_TEAM = 0x270  # person -> TEAM
OFF_TEAM_UID = 0x0C      # TEAM -> uid


def read_u64(proc, addr: int) -> int:
    b = read_process_memory(proc, addr, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def read_ptr_string(proc, addr: int, limit: int = 64) -> str | None:
    """addr 处是一个指针，指向 {u32 len, chars} 形式的字符串。"""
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
        try:
            text = raw.decode("latin-1")
        except UnicodeDecodeError:
            return None
    return text if text.isprintable() else None


def names_match(short: str | None, full: str | None) -> bool | None:
    """MATCH_PLAYER 存常用名（Isaac Dunn），person 存全名（Isaac Joseph Dunn）。

    用词元包含判断：常用名的每个词元都必须出现在全名里。
    返回 None 表示无法判断（缺数据）。
    """
    if not short or not full:
        return None
    a = [t for t in short.replace(".", " ").split() if t]
    b = [t for t in full.replace(".", " ").split() if t]
    if not a or not b:
        return None
    return all(tok in b for tok in a)


def scan_match_players(proc, base: int) -> list[int]:
    """扫私有可写堆，找出全部 MATCH_PLAYER 实例地址。"""
    target = base + MATCH_PLAYER_VT_RVA
    found: list[int] = []
    total = 0
    for block_base, block_size in heap_regions(proc.handle):
        blob = read_process_memory(proc, block_base, block_size)
        if not blob:
            continue
        total += len(blob)
        usable = len(blob) - (len(blob) % 8)
        words = np.frombuffer(blob[:usable], dtype="<u8")
        idx = np.nonzero(words == target)[0]
        for i in idx:
            found.append(block_base + int(i) * 8)
    print(f"[i] 扫描 {total / 2**30:.2f} GB，命中 MATCH_PLAYER 候选 {len(found)} 个")
    return found


def resolve_team_name(reader, team_addr: int) -> tuple[int | None, str | None]:
    try:
        info = reader.team(team_addr) or {}
    except Exception:
        return None, None
    return info.get("id"), info.get("name")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=3, help="列出前几支球队")
    ap.add_argument("--no-scan", action="store_true", help="跳过堆扫描")
    args = ap.parse_args()

    pid, path = resolve_process()
    print(f"[i] 进程 PID={pid}  {path}")

    try:
        from tools.preview_cup_odds import open_supported_reader
    except Exception as exc:  # pragma: no cover
        print(f"[x] 无法加载数据库 reader：{exc}")
        return 1

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        print(f"[i] {GAME_MODULE} base = 0x{base:X}")
        vt_mp = base + MATCH_PLAYER_VT_RVA
        vt_person = base + PERSON_VT_RVA
        vt_team = base + TEAM_VT_RVA

        if args.no_scan:
            print("[x] --no-scan 未提供地址来源，暂不支持")
            return 1

        candidates = scan_match_players(proc, base)

        teams: dict[int, dict] = defaultdict(lambda: {"players": [], "stale": 0, "bad": 0})
        valid = 0
        for addr in candidates:
            if read_u64(proc, addr) != vt_mp:
                continue
            mp_name = read_ptr_string(proc, addr + OFF_NAME)
            person = read_u64(proc, addr + OFF_PERSON)
            if not person:
                continue
            if read_u64(proc, person) != vt_person:
                teams[0]["bad"] += 1
                continue
            person_name = read_ptr_string(proc, person + OFF_PERSON_NAME)
            # 常用名 vs 全名：判断是否同一人
            if names_match(mp_name, person_name) is False:
                teams[0]["stale"] += 1
                continue
            team = read_u64(proc, person + OFF_PERSON_TEAM)
            if not team or read_u64(proc, team) != vt_team:
                teams[0]["bad"] += 1
                continue
            uid = struct.unpack("<I", read_process_memory(proc, team + OFF_TEAM_UID, 4) or b"\0\0\0\0")[0]
            key = team
            entry = teams[key]
            entry.setdefault("uid", uid)
            entry["players"].append(person_name or mp_name or f"@0x{addr:X}")
            valid += 1

        print(f"[i] 有效副本 {valid} 个 | 姓名不一致(残留) {teams[0]['stale']} | "
              f"person/team 无效 {teams[0]['bad']}")
        teams.pop(0, None)

        if not teams:
            print("[x] 没有解出任何有效球队——可能比赛尚未加载")
            return 2

        ranked = sorted(teams.items(), key=lambda kv: -len(kv[1]["players"]))
        print(f"\n[i] 解出 {len(ranked)} 支球队，按有效球员数排序：\n")
        with open_supported_reader() as (_p, _layout, _module, reader):
            for team_addr, entry in ranked[: args.top]:
                uid, name = resolve_team_name(reader, team_addr)
                uid = uid or entry.get("uid")
                print(f"  TEAM 0x{team_addr:X}  uid={uid}  {name!r}  "
                      f"球员 {len(entry['players'])} 人")
                for who in sorted(set(entry["players"])):
                    print(f"      - {who}")
                print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
