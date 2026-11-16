"""按类名做「全堆对象普查 / 定点快照 / 快照差分」。

思路：RTTI 给了 5988 个类的 vtable。对象的第一个 8 字节就是 vtable 指针，
所以一趟堆扫就能把「谁是谁」全部数出来（不用猜偏移、不用猜类）。

    census   一趟扫完所有私有可写堆，输出每个类有多少活实例、地址在哪
    snap     按 census（或类名过滤）把目标类实例的前 N 字节整体存盘
    diff     两次 snap 对比，只报变化的 (类, 地址, 偏移)

这样在「暂停 → 快照 → 出牌 → 暂停 → 快照 → diff」的流程里，能直接把
「出牌时到底哪个对象的哪个字段变了」钉出来，而不是对着 6.8GB 字节瞎比。

用法::

    python tests\\class_probe.py census --out logs\\census.json
    python tests\\class_probe.py census --classes MATCH,REFEREE --min 1
    python tests\\class_probe.py snap A --classes MATCH_,REFEREE,GAME_ --size 0x400
    python tests\\class_probe.py diff A B
"""

from __future__ import annotations

import ctypes
import json
import struct
import sys
import time
from ctypes import wintypes
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "engine")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fm_collector.win32 import (  # noqa: E402
    find_module, find_processes, open_process, read_process_memory,
)

GAME_MODULE = "game_plugin.dll"
_PID_OVERRIDE = None


def resolve_process():
    """不依赖 referee_layout：直接按名字找 fm.exe + game_plugin.dll。"""
    if _PID_OVERRIDE:
        return int(_PID_OVERRIDE), None
    procs = find_processes("fm.exe")
    if not procs:
        raise SystemExit("没找到 fm.exe，请先把游戏打开")
    return procs[0].pid, procs[0].path

TABLE_JSON = ROOT / "logs" / "rtti_vtables.json"
CENSUS_JSON = ROOT / "logs" / "census.json"
CHUNK = 32 * 1024 * 1024
PAGE_RW = 0x04
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD), ("__a1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong), ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__a2", wintypes.DWORD),
    ]


def heap_regions(handle: int):
    address, limit = 0, 0x7FFFFFFFFFFF
    info = MBI()
    while address < limit:
        size = k32.VirtualQueryEx(ctypes.c_void_p(handle), ctypes.c_void_p(address),
                                  ctypes.byref(info), ctypes.sizeof(info))
        if not size:
            address += 0x10000
            continue
        base, length = info.BaseAddress, info.RegionSize
        if (info.State == MEM_COMMIT and info.Type == MEM_PRIVATE
                and (info.Protect & 0xFF) == PAGE_RW and length):
            yield base, length
        address = base + max(length, 0x1000)


def load_table() -> tuple[list[dict], dict[int, str], int, int]:
    if not TABLE_JSON.exists():
        raise SystemExit(f"缺少 {TABLE_JSON}，先跑 tests\\rtti_vtables.py resolve")
    rows = json.loads(TABLE_JSON.read_text(encoding="utf-8"))
    rvas = [r["vtable_rva"] for r in rows]
    return rows, {r["vtable_rva"]: r["name"] for r in rows}, min(rvas), max(rvas)


def census(patterns: list[str] | None, out: Path, keep: int = 64,
           extra_module: str | None = None) -> dict:
    rows, by_rva, lo, hi = load_table()
    pid, _path = resolve_process()
    with open_process(pid) as process:
        module = find_module(process, GAME_MODULE)
        if not module:
            raise SystemExit("game_plugin.dll 还没加载，先进一场比赛")
        base = module.base_address
        print(f"[i] pid={pid} base=0x{base:X} 类表 {len(rows)} 个 "
              f"vtable rva 0x{lo:X}..0x{hi:X}")
        abs_lo, abs_hi = base + lo, base + hi + 8
        extra = None
        if extra_module:
            mod = find_module(process, extra_module)
            if mod:
                extra = (mod.base_address, mod.base_address + mod.size)
                print(f"[i] 额外普查模块 {extra_module} 0x{extra[0]:X}..0x{extra[1]:X}")
            else:
                print(f"!! 没找到模块 {extra_module}")
        counts: dict[str, int] = {}
        samples: dict[str, list[int]] = {}
        started = time.time()
        scanned = 0
        for region_base, region_size in heap_regions(process.handle):
            offset = 0
            while offset < region_size:
                length = min(CHUNK, region_size - offset)
                blob = read_process_memory(process, region_base + offset, length)
                offset += length
                if not blob:
                    continue
                scanned += len(blob)
                usable = len(blob) - (len(blob) % 8)
                if usable <= 0:
                    continue
                vals = np.frombuffer(blob[:usable], dtype="<u8")
                cand = np.nonzero((vals >= abs_lo) & (vals < abs_hi))[0]
                if not len(cand):
                    continue
                chunk_addr = region_base + offset - length
                if extra is not None:
                    m2 = np.nonzero((vals >= extra[0]) & (vals < extra[1]))[0]
                    if len(m2):
                        for i in m2.tolist():
                            key = "@%s@0x%X" % (extra_module, int(vals[i]))
                            counts[key] = counts.get(key, 0) + 1
                            bucket = samples.setdefault(key, [])
                            if len(bucket) < keep:
                                bucket.append(chunk_addr + 8 * i)
                for i in cand.tolist():
                    name = by_rva.get(int(vals[i]) - base)
                    if name is None:
                        continue
                    counts[name] = counts.get(name, 0) + 1
                    bucket = samples.setdefault(name, [])
                    if len(bucket) < keep:
                        bucket.append(chunk_addr + 8 * i)
        elapsed = time.time() - started
        print(f"[i] 扫过 {scanned / 1e9:.2f} GB，用时 {elapsed:.0f}s，"
              f"命中 {sum(counts.values())} 个对象 / {len(counts)} 个类")

        picked = {}
        for name, n in counts.items():
            if patterns and not any(p.lower() in name.lower() for p in patterns):
                continue
            picked[name] = {"count": n, "addrs": samples[name]}
        result = {"pid": pid, "base": base, "scanned_gb": round(scanned / 1e9, 2),
                  "elapsed_s": round(elapsed, 1), "classes": picked}
        out.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
        print(f"[i] 已写 {out}（{len(picked)} 个类）")
        for name, info in sorted(picked.items(), key=lambda kv: -kv[1]["count"])[:60]:
            print(f"  {info['count']:>5}  {name}")
        return result


# ---------------- 快照 ----------------

MAGIC = b"FMSNAP1\n"


def snap(tag: str, patterns: list[str] | None, size: int, per_class: int,
         src: Path | None = None) -> None:
    src = src or CENSUS_JSON
    if not src.exists():
        raise SystemExit("缺少 logs\\census.json，先跑 census")
    data = json.loads(src.read_text(encoding="utf-8"))
    entries, body = [], bytearray()
    pid, _path = resolve_process()
    with open_process(pid) as process:
        for name, info in data["classes"].items():
            if patterns and not any(p.lower() in name.lower() for p in patterns):
                continue
            for addr in info["addrs"][:per_class]:
                blob = read_process_memory(process, addr, size)
                if not blob:
                    continue
                entries.append({"cls": name, "addr": addr, "off": len(body), "len": len(blob)})
                body += blob
    path = ROOT / "logs" / f"snap_{tag}.bin"
    header = json.dumps({"pid": pid, "base": data["base"], "size": size,
                         "taken": time.strftime("%H:%M:%S"), "entries": entries})
    path.write_bytes(MAGIC + struct.pack("<I", len(header)) + header.encode("utf-8") + bytes(body))
    print(f"[i] 快照 {tag}: {len(entries)} 个对象 {len(body)/1024:.0f}KB -> {path}")


def load_snap(tag: str):
    path = ROOT / "logs" / f"snap_{tag}.bin"
    raw = path.read_bytes()
    assert raw[:8] == MAGIC, "不是本工具的快照"
    n = struct.unpack_from("<I", raw, 8)[0]
    meta = json.loads(raw[12:12 + n].decode("utf-8"))
    return meta, raw[12 + n:]


def diff(a: str, b: str, verbose: bool = True) -> None:
    ma, ba = load_snap(a)
    mb, bb = load_snap(b)
    print(f"[i] {a} {ma['taken']} {len(ma['entries'])} 对象 | "
          f"{b} {mb['taken']} {len(mb['entries'])} 对象")
    index_b = {(e["cls"], e["addr"]): e for e in mb["entries"]}
    changed: dict[str, list[tuple]] = {}
    for ea in ma["entries"]:
        eb = index_b.get((ea["cls"], ea["addr"]))
        if not eb:
            continue
        n = min(ea["len"], eb["len"])
        x = np.frombuffer(ba[ea["off"]:ea["off"] + n], dtype="u1")
        y = np.frombuffer(bb[eb["off"]:eb["off"] + n], dtype="u1")
        idx = np.nonzero(x != y)[0]
        for i in idx.tolist():
            changed.setdefault(ea["cls"], []).append((ea["addr"], i, int(x[i]), int(y[i])))
    total = sum(len(v) for v in changed.values())
    print(f"[i] 变化字段 {total} 处 / {len(changed)} 个类")
    for cls, items in sorted(changed.items(), key=lambda kv: -len(kv[1])):
        print(f"  == {cls}  {len(items)} 处，{len({i[0] for i in items})} 个实例")
        if verbose:
            for addr, off, old, new in items[:40]:
                u16o, u16n = old, new
                print(f"     0x{addr:012X} +0x{off:03X}  {old:3d} -> {new:3d}")



# ---------------- 剖面分析 ----------------

def pick_run(items: list[dict], stride: int) -> list[dict]:
    """按固定步长找出最长的连续实例链（同一场比赛的球员对象就是这种排布）。"""
    ordered = sorted(items, key=lambda e: e["addr"])
    best: list[dict] = []
    cur: list[dict] = [ordered[0]] if ordered else []
    for prev, nxt in zip(ordered, ordered[1:]):
        if nxt["addr"] - prev["addr"] == stride:
            cur.append(nxt)
        else:
            if len(cur) > len(best):
                best = cur
            cur = [nxt]
    if len(cur) > len(best):
        best = cur
    print(f"[i] 取连续链 {len(best)} 个 @0x{best[0]['addr']:X} 步长 0x{stride:X}")
    return best


def analyze(tag: str, patterns: list[str], max_nz: int, value_max: int,
            run: int = 0) -> None:
    """横向剖面：同一类的多个实例里，哪些字段只有极少数非零。

    牌数这类字段的特征就是「大多数球员 0，少数几个 1/2」，
    横向看比纵向差分更容易一眼认出。
    """
    meta, body = load_snap(tag)
    groups: dict[str, list[dict]] = {}
    for e in meta["entries"]:
        if patterns and not any(p.lower() in e["cls"].lower() for p in patterns):
            continue
        groups.setdefault(e["cls"], []).append(e)

    for cls, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        if run:
            items = pick_run(items, run)
            if len(items) < 4:
                continue
        size = min(e["len"] for e in items)
        if size < 4 or len(items) < 4:
            continue
        mat = np.frombuffer(bytes(body), dtype="u1")
        arr = np.empty((len(items), size), dtype="u1")
        for i, e in enumerate(items):
            arr[i] = mat[e["off"]:e["off"] + size]
        print(f"== {cls}  实例 {len(items)}  扫描 {size} 字节")
        for width, fmt in ((1, "u1"), (2, "<u2"), (4, "<u4")):
            cols = size // width
            for off in range(0, cols * width, width):
                col = arr[:, off:off + width].copy().view(fmt).ravel()
                nz = int((col != 0).sum())
                if nz == 0 or nz > max_nz:
                    continue
                vals = col[col != 0]
                if vals.max() > value_max:
                    continue
                addrs = [items[i]["addr"] for i in np.nonzero(col)[0]]
                print(f"   +0x{off:04X} u{width*8}  非零 {nz} 个  值 {sorted(set(vals.tolist()))}"
                      f"  地址 {[hex(a)[-8:] for a in addrs[:8]]}")


def parse_args(argv: list[str]) -> tuple[str, list[str], dict[str, str]]:
    """拆成 (命令, 位置参数, 选项)。"""
    cmd = argv[0] if argv else ""
    positional: list[str] = []
    opts: dict[str, str] = {}
    i = 1
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            nxt = argv[i + 1] if i + 1 < len(argv) else ""
            if nxt and not nxt.startswith("--"):
                opts[a] = nxt
                i += 2
                continue
            opts[a] = ""
        else:
            positional.append(a)
        i += 1
    return cmd, positional, opts


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    cmd, pos, opts = parse_args(sys.argv[1:])
    if cmd == "census":
        global _PID_OVERRIDE
        _PID_OVERRIDE = opts.get("--pid")
        out = Path(opts.get("--out", str(CENSUS_JSON)))
        census(pos, out, int(opts.get("--keep", "64")), opts.get("--extra"))
    elif cmd == "snap":
        if not pos:
            print("需要快照标签，例如 snap A")
            return 1
        _PID_OVERRIDE = opts.get("--pid")
        snap(pos[0], pos[1:], int(opts.get("--size", "256"), 0),
             int(opts.get("--per-class", "64")),
             Path(opts["--census"]) if opts.get("--census") else None)
    elif cmd == "analyze":
        if not pos:
            print("需要快照标签，例如 analyze A MATCH_PLAYER")
            return 1
        analyze(pos[0], pos[1:], int(opts.get("--max-nz", "12")),
                int(opts.get("--value-max", "6")),
                int(opts.get("--run", "0"), 0))
    elif cmd == "diff":
        if len(pos) < 2:
            print("需要两个快照标签，例如 diff A B")
            return 1
        diff(pos[0], pos[1])
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
