"""枚举 game_plugin.dll 里所有带 RTTI 的 C++ 类。

为什么这条路
------------
前面所有「扫数字找结构」的尝试都卡在同一个地方：不知道目标对象长什么样，
也不知道它属于哪个类。而 MSVC 编译的 C++ 类在 vtable 前面 8 字节挂着
`RTTICompleteObjectLocator`，里面有签名、自引用偏移和 TypeDescriptor，
TypeDescriptor 里就是人类可读的类名（形如 `.?AVMatchEngine@@`）。

也就是说：只要 RTTI 没被裁掉，我们就能把整个引擎的类清单打出来，
直接按名字找「比赛 / 裁判 / 犯规」相关的类，再顺着 vtable 找实例。

判定条件（极严，几乎不会误判）
------------------------------
* locator+0x00 == 1（signature）
* locator+0x14 == 自己在模块内的偏移（pSelf，形象相对地址）
两条同时成立才认。模块内 389MB 扫一遍大约一分钟。

用法::

    python tests\\rtti_classes.py                     # 列出可疑类名
    python tests\\rtti_classes.py --filter 正则        # 自定义过滤
    python tests\\rtti_classes.py --dump logs\\rtti.json # 全量落盘
"""

from __future__ import annotations

import argparse
import array
import json
import re
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402

CHUNK = 16 * 1024 * 1024
DEFAULT_FILTER = r"match|referee|foul|card|tackle|book|penalt|discipline|decision|event"


def read_cstring(process, address: int, limit: int = 200) -> str:
    raw = read_process_memory(process, address, limit) or b""
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    try:
        return raw.decode("latin-1").strip()
    except Exception:  # noqa: BLE001
        return ""


def scan(process, base: int, size: int) -> list[tuple[int, str]]:
    """返回 [(vtable_rva, 类名)]。locator 自校验通过才算。"""
    found: list[tuple[int, str]] = []
    offset = 0
    started = time.time()
    while offset < size:
        length = min(CHUNK, size - offset)
        blob = read_process_memory(process, base + offset, length)
        current = offset
        offset += length
        if not blob:
            continue
        # 只按 4 字节对齐切分，8 字节步进靠索引步长 2 保证
        usable = len(blob) // 4 * 4
        words = array.array("I")
        words.frombytes(blob[:usable])
        count = len(words)
        for index in range(0, count - 5, 2):
            if words[index] != 1:
                continue
            if words[index + 5] != current + index * 4:
                continue
            type_descriptor = words[index + 3]
            if not type_descriptor or type_descriptor >= size:
                continue
            name = read_cstring(process, base + type_descriptor + 16)
            if not name.startswith(".?A") and not name.startswith(".?AU"):
                continue
            found.append((current + index * 4 + 8, name))
        if offset % (64 * 1024 * 1024) < CHUNK:
            print(f"  已扫 {offset / 2**20:.0f}MB / {size / 2**20:.0f}MB "
                  f"{time.time() - started:.0f}s  命中 {len(found)}", file=sys.stderr)
    return found


def demangle(name: str) -> str:
    """把 `.?AVMatchEngine@@` 之类还原成可读名字（够用即可）。"""
    text = name
    for prefix in (".?AV", ".?AU"):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    text = text.split("@@")[0]
    # 模板参数里的 `?$` 展开成尖括号
    text = text.replace("?$", "<").replace("@", "::")
    return text.replace("$", ">")


def main() -> int:
    parser = argparse.ArgumentParser(description="枚举 game_plugin.dll 的 RTTI 类表")
    parser.add_argument("--filter", default=DEFAULT_FILTER, help="类名正则")
    parser.add_argument("--limit", type=int, default=400, help="最多打印多少条")
    parser.add_argument("--dump", default="", help="全量写入这个 json")
    args = parser.parse_args()

    pid, _path, layout = select_process_layout()
    print(f"[i] 目标 {pid}")
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        if module is None:
            print("!! 模块未加载")
            return 1
        print(f"[i] {module.name} 基址 0x{module.base_address:X} "
              f"{module.size / 2**20:.0f}MB，开始扫 RTTI")
        found = scan(process, module.base_address, module.size)

    print(f"[i] 共识别 {len(found)} 个 vtable")
    rows = [{"vtable_rva": rva, "raw": raw, "name": demangle(raw)} for rva, raw in found]
    if args.dump:
        target = Path(args.dump)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[i] 已写入 {target}")

    pattern = re.compile(args.filter, re.IGNORECASE) if args.filter else None
    matched = [row for row in rows if pattern is None or pattern.search(row["name"])]
    print(f"[i] 命中过滤 {len(matched)} 条：\n")
    for row in sorted(matched, key=lambda item: item["name"])[:args.limit]:
        print(f"  0x{row['vtable_rva']:08X}  {row['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
