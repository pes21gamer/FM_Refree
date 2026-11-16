"""给「本场比赛的状态对象本身」拍快照，用于前后差分。

为什么只拍对象本身
------------------
用 ±8MB 的大窗口试过：暂停状态下 12 秒仍有 68106 字节在变
（`MATCH_PLAYER` 窗口 13047 个），全是邻接的无关堆内存，噪声把信号淹掉。
所以这里改成精确范围 —— 每个对象只拍它自己那块：

    GAME_MATCH_STATS            0x021A4EA9E7D0  40 × 0xE0
    MATCH_REFEREE               0x021AAC8A2F10  0x800
    MATCH_SYSTEM                0x021AACB8B700  0x800
    MATCH_PLAYER                0x021AB70F9C90  40 × 0x1E60
    MATCH_STATS                 0x021B12079638  0x2000
    HIGHLIGHT_INFORMATION_THREAD 0x021B4E1923C0 0x800

合计约 330KB，读一次几毫秒。

用法::

    python tests\\state_snapshot.py save logs\\snapA.bin
    python tests\\event_diff.py logs\\snapA.bin logs\\snapC.bin logs\\snapD.bin
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine"), str(ROOT / "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

#: 名字 + 地址 + 长度（进程重启后地址会变，需重新扫描）
TARGETS = [
    ("GAME_MATCH_STATS", 0x021A4EA9E7D0, 40 * 0xE0),
    ("MATCH_REFEREE", 0x021AAC8A2F10, 0x800),
    ("MATCH_SYSTEM", 0x021AACB8B700, 0x800),
    ("MATCH_PLAYER", 0x021AB70F9C90, 40 * 0x1E60),
    ("MATCH_STATS", 0x021B12079638, 0x2000),
    ("HIGHLIGHT", 0x021B4E1923C0, 0x800),
]


def merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def save(path: Path) -> int:
    pid, _p, _l = select_process_layout()
    ranges = merge([(a, a + n) for _name, a, n in TARGETS])
    total = sum(b - a for a, b in ranges)
    print(f"[i] {len(TARGETS)} 个对象 -> {len(ranges)} 段  {total / 1024:.0f}KB")

    chunks: list[bytes] = []
    kept: list[list[int]] = []
    started = time.time()
    with open_process(pid) as proc:
        for a, b in ranges:
            blob = read_process_memory(proc, a, b - a)
            if not blob:
                continue
            if len(blob) < b - a:
                blob = blob + b"\x00" * (b - a - len(blob))
            chunks.append(blob)
            kept.append([a, b])
    body = b"".join(chunks)
    print(f"[i] 读取 {(time.time() - started) * 1000:.0f}ms")

    meta = {"pid": pid, "saved": time.strftime("%Y-%m-%d %H:%M:%S"),
            "anchors": {n: a for n, a, _ in TARGETS}, "ranges": kept}
    header = json.dumps(meta).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(struct.pack("<I", len(header)))
        fh.write(header)
        fh.write(body)
    print(f"[i] 已存 {path}  {path.stat().st_size / 1024:.0f}KB")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="比赛状态对象快照")
    parser.add_argument("action", choices=["save"])
    parser.add_argument("out")
    args = parser.parse_args()
    return save(Path(args.out))


if __name__ == "__main__":
    raise SystemExit(main())
