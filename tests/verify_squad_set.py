"""验证「按 26 个球员指针集合认队」这个方案能不能成立（只读）。

背景
----
hook 现在靠 `参与方 +0x28 -> person +0x270 -> TEAM` 认队，但那拿到的是**母俱乐部**。
萨顿联本场 6 名吃牌球员全是租借，uid 永远对不上，所以「针对」一次都没生效。

新方案想改成：拿 `r9`（参与方指针）直接和「本场 26 个 MATCH_PLAYER 地址」比集合。
这一步必须先把两个前提钉死：

  前提 1  本场 52 个 MATCH_PLAYER 能稳定挑出来，且严格 26+26 分主客
  前提 2  **`r9` 就是 MATCH_PLAYER 的基址**（不是它内部的子对象、也不是别的类型）

前提 2 用交叉引用验证：如果 `r9` 是 MATCH_PLAYER 基址，那么内存里那些
「判罚结构体」的 `+0x240` / `+0x248` 里存的应该正好是这些地址，而且
偏移会集中在 0x240/0x248 上（见 README：`mov [rcx+0x240], r9`）。
反过来说，如果扫出来的命中点全落在 0x240/0x248 之外的乱七八糟偏移上，
说明 `r9` 不是 MATCH_PLAYER 基址，集合匹配这条路要重想。

用法::

    python tests\\verify_squad_set.py
    python tests\\verify_squad_set.py --stride 0x1E60
"""

from __future__ import annotations

import argparse
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from class_probe import GAME_MODULE, heap_regions, load_table, resolve_process  # noqa: E402

MATCH_PLAYER_VT_RVA = 0x4F43B18
PERSON_VT_RVA = 0x4E2BA18
TEAM_VT_RVA = 0x4DE51A8

OFF_MP_PERSON = 0x28
OFF_MP_NAME = 0x30
OFF_MP_MATCH = 0x280
OFF_PERSON_NAME = 0x40
OFF_PERSON_TEAM = 0x270
OFF_TEAM_UID = 0x0C
MP_STRIDE = 0x1E60

# 用来认出「本场」的锚点球员（截图已确认上场）
ANCHORS = ["Topalloj", "Marsh", "Urpens", "Dunn", "Njoku", "Carter", "Rooney", "Hammond"]

# hook 实测日志里出现过的球队地址 -> 说明（全是母俱乐部）
SEEN_TEAMS = {
    0x1A41E50C1B8: "里斯本与本菲卡二队(Urpens母队)",
    0x1A41E859000: "比萨",
    0x1A41E88AA48: "绍斯波特",
    0x1A41E39A4A8: "拉巴斯",
    0x1A41E758CB8: "AFC温布尔登",
    0x1A41E7646F0: "沃尔顿与赫舍姆",
    0x1A41E85D7E0: "马拉加(Njoku母队)",
}


def read_u64(proc, addr: int) -> int:
    b = read_process_memory(proc, addr, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def read_ptr_string(proc, addr: int, limit: int = 64) -> str | None:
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
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan_all(proc, target_vt: int) -> list[int]:
    found: list[int] = []
    total = 0
    for block_base, block_size in heap_regions(proc.handle):
        blob = read_process_memory(proc, block_base, block_size)
        if not blob:
            continue
        total += len(blob)
        usable = len(blob) - (len(blob) % 8)
        words = np.frombuffer(blob[:usable], dtype="<u8")
        for i in np.nonzero(words == target_vt)[0]:
            found.append(block_base + int(i) * 8)
    print(f"[i] 扫描 {total / 2**30:.2f} GB，vtable 命中 {len(found)} 个")
    return found


def team_label(proc, team: int, vt_team: int, reader=None) -> str:
    if not team or read_u64(proc, team) != vt_team:
        return "（无效 TEAM）"
    uid = struct.unpack("<I", read_process_memory(proc, team + OFF_TEAM_UID, 4) or b"\0\0\0\0")[0]
    name = None
    if reader is not None:
        try:
            info = reader.team(team) or {}
            name = info.get("name")
            uid = info.get("id") or uid
        except Exception:  # noqa: BLE001
            pass
    tag = SEEN_TEAMS.get(team)
    extra = f"  ← hook 日志里出现过：{tag}" if tag else ""
    return f"uid={uid} {name!r}{extra}"


def cross_reference(proc, base: int, targets: list[int], by_rva: dict[int, str],
                    lo_rva: int, hi_rva: int, scan_span: int) -> Counter:
    """扫全堆，看这些 MATCH_PLAYER 地址作为「指针值」被谁引用，引用点在什么偏移。

    对每个命中点 h：从 h-8 往前最多 0x400 字节回溯，找最近的一个「值是合法
    vtable」的 qword，当成对象起点，于是命中偏移 = h - 对象起点。
    """
    low, high = min(targets), max(targets) + 1
    lookup = np.array(sorted(targets), dtype="<u8")
    hist: Counter = Counter()
    samples: dict[int, list[tuple[int, str]]] = defaultdict(list)
    total = 0
    for block_base, block_size in heap_regions(proc.handle):
        blob = read_process_memory(proc, block_base, block_size)
        if not blob:
            continue
        total += len(blob)
        usable = len(blob) - (len(blob) % 8)
        words = np.frombuffer(blob[:usable], dtype="<u8")
        cand = np.nonzero((words >= low) & (words < high))[0]
        if not len(cand):
            continue
        pos = np.searchsorted(lookup, words[cand])
        pos[pos >= len(lookup)] = 0
        hit = lookup[pos] == words[cand]
        for i in cand[hit].tolist():
            h = block_base + int(i) * 8
            # 回溯找对象起点
            start = h
            cls = "?"
            back = read_process_memory(proc, max(0x10000, h - scan_span), min(scan_span, h - 0x10000))
            if back:
                base_addr = max(0x10000, h - scan_span)
                usable_b = len(back) - (len(back) % 8)
                for off in range(usable_b - 8, -1, -8):
                    val = struct.unpack_from("<Q", back, off)[0]
                    if base + lo_rva <= val <= base + hi_rva:
                        cls = by_rva.get(val - base, "?")
                        start = base_addr + off
                        break
            hist[h - start] += 1
            if len(samples[h - start]) < 6:
                samples[h - start].append((h, cls))
    print(f"[i] 交叉引用扫描 {total / 2**30:.2f} GB")
    print("\n===== 52 个 MATCH_PLAYER 地址被引用的位置（偏移 -> 次数）=====")
    for off, cnt in sorted(hist.items(), key=lambda kv: -kv[1])[:15]:
        who = ", ".join(f"{cls}@0x{h:X}" for h, cls in samples[off][:3])
        print(f"  +0x{off:04X}  {cnt:5d} 次   例：{who}")
    if not hist:
        print("  （全堆没有任何地方引用这些地址——说明 r9 不可能是它们）")
    return hist


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stride", type=lambda s: int(s, 0), default=MP_STRIDE)
    ap.add_argument("--span", type=lambda s: int(s, 0), default=0x400)
    args = ap.parse_args()

    pid, path = resolve_process()
    print(f"[i] 进程 PID={pid} {path}")
    _rows, by_rva, lo_rva, hi_rva = load_table()

    from contextlib import nullcontext

    try:
        from tools.preview_cup_odds import open_supported_reader

        reader_ctx = open_supported_reader()
    except Exception as exc:  # noqa: BLE001
        print(f"[!] 球队名解析不可用（不影响主结论）：{exc}")
        reader_ctx = nullcontext((None, None, None, None))

    with reader_ctx as (_rp, _rl, _rm, reader), open_process(pid) as proc:
        base = find_module(proc, GAME_MODULE).base_address
        vt_mp = base + MATCH_PLAYER_VT_RVA
        vt_person = base + PERSON_VT_RVA
        vt_team = base + TEAM_VT_RVA

        mps = scan_all(proc, vt_mp)

        # ---- 按 +0x280（所属比赛）分组 ----
        groups: dict[int, list[int]] = defaultdict(list)
        for addr in mps:
            match = read_u64(proc, addr + OFF_MP_MATCH)
            groups[match].append(addr)

        print("\n===== 按 MATCH_PLAYER+0x280 分组 =====")
        for match, addrs in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:10]:
            print(f"  match 0x{match:X}   {len(addrs)} 个")

        # 用锚点球员认「本场」
        best = None
        for match, addrs in groups.items():
            hits = 0
            for addr in addrs:
                nm = read_ptr_string(proc, addr + OFF_MP_NAME) or ""
                low = nm.lower()
                if any(a.lower() in low for a in ANCHORS):
                    hits += 1
            if hits and (best is None or hits > best[0]):
                best = (hits, match, addrs)

        if not best:
            print("[x] 没有哪个分组含锚点球员，比赛可能已结束/换场")
            return 2
        hits, match, addrs = best
        addrs.sort()
        print(f"\n[i] 本场 = match 0x{match:X}（锚点命中 {hits} 人，共 {len(addrs)} 个）")

        # ---- 逐个球员：地址 / 姓名 / person / 母俱乐部 ----
        print("\n===== 本场球员按地址升序（前半 = 主队）=====")
        rows = []
        for i, addr in enumerate(addrs):
            mp_name = read_ptr_string(proc, addr + OFF_MP_NAME)
            person = read_u64(proc, addr + OFF_MP_PERSON)
            person_name = read_ptr_string(proc, person + OFF_PERSON_NAME) if person else None
            team = read_u64(proc, person + OFF_PERSON_TEAM) if person else 0
            rows.append((i, addr, mp_name, person, person_name, team))
            side = "主" if i < len(addrs) // 2 else "客"
            print(f"  [{i:2d}] {side} 0x{addr:X}  {str(mp_name):24s} person=0x{person:X}  "
                  f"{team_label(proc, team, vt_team, reader)}")

        # ---- 相邻间隔是否恒为 stride ----
        if len(addrs) > 1:
            gaps = Counter(b - a for a, b in zip(addrs, addrs[1:]))
            print(f"\n[i] 地址间隔分布：{ {hex(k): v for k, v in gaps.most_common(4)} }")

        # ---- 决定性问题：这些地址有没有被别处当指针用 ----
        cross_reference(proc, base, addrs, by_rva, lo_rva, hi_rva, args.span)

    print("\n[i] 完成（只读，未改动游戏内存）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
