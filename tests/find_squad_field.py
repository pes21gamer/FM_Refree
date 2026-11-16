"""找出「本场代表队」的存储位置（在 MATCH_PLAYER 结构里）。

已知事实：
  - person+0x270 / +0x638 都是球员的母俱乐部（租借链），不是本场代表队
  - 萨顿联本场 6 名主力全是租借球员，母队各不相同

所以「本场代表哪队」一定存在别处。最可能是 MATCH_PLAYER 里。
上次只扫了前 0x400，但 MATCH_PLAYER 步长 0x1E60，本次扫全结构。

判据：如果 6 名萨顿联球员的某个字段共同指向同一个 TEAM，
      而该 TEAM 又不在他们的母队集合里，那就是本场代表队。

用法：
    python tests/find_squad_field.py
"""

from __future__ import annotations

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
MP_STRIDE = 0x1E60
PERSON_SPAN = 0x800

# 本场萨顿联球员（截图确认）
SUTTON = ["Topalloj", "Marsh", "Urpens", "Dunn", "Njoku", "Carter"]
# 对照：上一场波士顿联 20 号
BOSTON = ["Rooney"]

# 已知母俱乐部（不应被误当本场代表队）
KNOWN_PARENT = {
    0x1A41E7709B8: "比勒里基镇(Topalloj母队)",
    0x1A41E766748: "沃克索谱镇(Topalloj母队)",
    0x1A41E50C1B8: "里斯本二队(Urpens母队)",
    0x1A41DC15438: "切尔西(Urpens母队)",
    0x1A41E88C200: "海运联(Carter母队)",
    0x1A41E88F5C0: "伯明翰城(Carter母队)",
    0x1A41DC16408: "布莱顿(Dunn母队)",
    0x1A41DBC6830: "阿尔韦卡(Marsh母队)",
    0x1A41E854318: "阿尔韦卡(Marsh母队)",
    0x1A41E881918: "埃因霍温(Njoku母队)",
    0x1A41E85D7E0: "马拉加(Njoku母队)",
}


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


def team_ptrs(proc, addr: int, span: int, vt_team: int) -> list[tuple[int, int]]:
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
    pid, _path = resolve_process()
    print(f"[i] PID={pid}")

    with open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        vt_mp = base + MATCH_PLAYER_VT_RVA
        vt_person = base + PERSON_VT_RVA
        vt_team = base + TEAM_VT_RVA

        # 1) 扫全部 MATCH_PLAYER，按姓名归类
        per_player: dict[str, list[int]] = defaultdict(list)
        scanned = 0
        for block_base, block_size in heap_regions(proc.handle):
            blob = read_process_memory(proc, block_base, block_size)
            if not blob:
                continue
            scanned += len(blob)
            usable = len(blob) - (len(blob) % 8)
            words = np.frombuffer(blob[:usable], dtype="<u8")
            for i in np.nonzero(words == vt_mp)[0]:
                obj = block_base + int(i) * 8
                nm = read_name(proc, obj + OFF_MP_NAME)
                if not nm:
                    continue
                low = nm.lower()
                for kw in SUTTON + BOSTON:
                    if kw.lower() in low:
                        per_player[kw].append(obj)
                        break

        print(f"[i] 扫描 {scanned / 2**30:.2f} GB")
        for kw in SUTTON + BOSTON:
            print(f"    {kw:10s} {len(per_player.get(kw, []))} 个副本")

        # 2) 对每个副本扫 MATCH_PLAYER 全结构找 TEAM 指针
        #    (player, offset, team) 汇总
        votes: dict[tuple[int, int], set[str]] = defaultdict(set)
        for player, addrs in per_player.items():
            for obj in addrs:
                for off, team in team_ptrs(proc, obj, MP_STRIDE, vt_team):
                    votes[(off, team)].add(player)

        print("\n===== MATCH_PLAYER 内的 TEAM 指针（按覆盖球员数排序）=====")
        ranked = sorted(votes.items(), key=lambda kv: -len(kv[1]))
        for (off, team), who in ranked[:20]:
            parent = KNOWN_PARENT.get(team)
            tag = f"  ← 母队：{parent}" if parent else ""
            print(f"  MP+0x{off:04X} -> TEAM 0x{team:X}  "
                  f"覆盖 {len(who)}/{len(per_player)} 人 {sorted(who)}{tag}")

        # 3) 只保留覆盖 >=3 名萨顿联球员、且不是已知母队的候选
        print("\n===== 候选「本场代表队」字段 =====")
        found = False
        for (off, team), who in ranked:
            sutton_hit = who & set(SUTTON)
            if len(sutton_hit) >= 3 and team not in KNOWN_PARENT:
                print(f"  MP+0x{off:04X} -> TEAM 0x{team:X}  "
                      f"覆盖 {len(sutton_hit)}/6 名萨顿联球员: {sorted(sutton_hit)}")
                found = True
        if not found:
            print("  （没有字段同时覆盖 3 名以上萨顿联球员且非母队）")

        # 4) 用 reader 解析前几个候选队名
        try:
            from tools.preview_cup_odds import open_supported_reader
            print("\n===== 候选队名 =====")
            with open_supported_reader() as (_p, _layout, _module, reader):
                seen_team = []
                for (off, team), who in ranked:
                    if team in seen_team or team in KNOWN_PARENT:
                        continue
                    seen_team.append(team)
                    try:
                        info = reader.team(team) or {}
                        print(f"  0x{team:X}  uid={info.get('id')} {info.get('name')!r}")
                    except Exception as exc:  # noqa: BLE001
                        print(f"  0x{team:X}  解析失败 {exc}")
                    if len(seen_team) >= 10:
                        break
        except Exception as exc:  # noqa: BLE001
            print(f"[!] reader 不可用：{exc}")

    print("\n[i] 完成（只读，未改动游戏内存）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
