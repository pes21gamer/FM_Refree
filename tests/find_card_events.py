"""在进程私有堆里按 CommentaryEvent 枚举值搜索 MatchEvent(44B) 记录。

匹配事件（来自 logs/il2cpp/dump.cs，CommentaryEventDefinitions, TypeDefIndex 18500）:
    8182 EventSentOffForProfessionalFoul   8183 EventSecondYellowCard
    8184 EventSentOff                      8185 EventYellowCard

MatchEvent 布局（44 字节，SI.Match, TypeDefIndex 19112）:
    +0x00 int PlayerID1   +0x04 PlayerID2  +0x08 PlayerID3
    +0x0C PlayerID4       +0x10 PlayerID5  +0x14 PlayerID6
    +0x18 short PlayerTeams
    +0x1A short CommentaryEvent
    +0x1C int TimeSlice
    +0x20 int DurationTimeSlices
    +0x24 byte Flags      +0x25 CommentaryImportance  +0x26 IncidentImportance
    +0x28 int Data1

纯只读，不写进程。
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from class_probe import heap_regions  # noqa: E402
from fm_collector.win32 import open_process, read_process_memory  # noqa: E402

EVENT_OFF = 0x1A
EVENT_SIZE = 0x2C
CARD_EVENTS = {8182: "RED/prof-foul", 8183: "SECOND-YELLOW->RED",
               8184: "RED/sent-off", 8185: "YELLOW"}


def parse_event(buf: bytes, base: int) -> dict | None:
    """buf 起点即 MatchEvent 起点。"""
    if len(buf) < EVENT_SIZE:
        return None
    ids = struct.unpack_from("<6i", buf, 0x00)
    teams, ev = struct.unpack_from("<hh", buf, 0x18)
    ts, dur = struct.unpack_from("<ii", buf, 0x1C)
    flags, cimp, iimp = struct.unpack_from("<BBB", buf, 0x24)
    data1 = struct.unpack_from("<i", buf, 0x28)[0]
    return {
        "addr": base,
        "ids": list(ids),
        "teams": teams,
        "event": ev,
        "event_name": CARD_EVENTS.get(ev, ""),
        "ts": ts,
        "dur": dur,
        "flags": flags,
        "cimp": cimp,
        "iimp": iimp,
        "data1": data1,
    }


def looks_like_event(buf: bytes) -> bool:
    """结构性合理性：TimeSlice 不能是垃圾值，PlayerTeams 是位掩码。"""
    if len(buf) < EVENT_SIZE:
        return False
    ids = struct.unpack_from("<6i", buf, 0x00)
    teams, ev = struct.unpack_from("<hh", buf, 0x18)
    ts, dur = struct.unpack_from("<ii", buf, 0x1C)
    if not (1000 <= ev <= 20000):
        return False
    if not (-1 <= ts <= 200000):
        return False
    if not (0 <= dur <= 100000):
        return False
    if not (0 <= teams <= 0x7F):
        return False
    if not all(-1 <= x <= 20_000_000 for x in ids):
        return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--json", default="logs/card_events.json")
    ap.add_argument("--dump", type=int, default=20, help="打印前 N 个命中")
    args = ap.parse_args()

    pid = args.pid
    if not pid:
        census = json.loads((ROOT / "logs/census.json").read_text())
        pid = census["pid"]

    targets = np.array(sorted(CARD_EVENTS), dtype="<u2")
    hits: list[dict] = []
    total_bytes = 0
    raw_counts = {int(k): 0 for k in targets}

    with open_process(pid) as proc:
        for base, size in heap_regions(proc.handle):
            blob = read_process_memory(proc, base, size)
            if not blob:
                continue
            total_bytes += len(blob)
            # 偶数长度，按 u16 视图
            n = len(blob) // 2
            a = np.frombuffer(blob[: n * 2], dtype="<u2")
            for t in targets:
                idx = np.nonzero(a == t)[0]
                if not len(idx):
                    continue
                raw_counts[int(t)] += int(len(idx))
                for i in idx:
                    ev_addr = base + int(i) * 2
                    ev_base = ev_addr - EVENT_OFF
                    start = ev_base - base
                    if start < 0 or start + EVENT_SIZE > len(blob):
                        continue
                    seg = blob[start: start + EVENT_SIZE]
                    if not looks_like_event(seg):
                        continue
                    parsed = parse_event(seg, ev_base)
                    if parsed:
                        hits.append(parsed)

    hits.sort(key=lambda h: (h["event"], h["ts"]))
    print(f"扫描 {total_bytes/2**30:.2f} GB  原始值命中 {raw_counts}  结构合理 {len(hits)}")
    print()
    shown = 0
    for h in hits:
        if shown >= args.dump:
            break
        shown += 1
        print(f"@{h['addr']:#x}  ev={h['event']}({h['event_name']})  ts={h['ts']} dur={h['dur']}"
              f"  teams={h['teams']}  flags={h['flags']}  imp={h['cimp']}/{h['iimp']}"
              f"  data1={h['data1']}  ids={h['ids']}")

    out = ROOT / args.json
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"pid": pid, "total_bytes": total_bytes,
                               "raw_counts": raw_counts, "hits": hits}, indent=1))
    print(f"\n已写入 {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
