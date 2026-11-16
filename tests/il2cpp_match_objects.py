"""只看不写：把 FM 的「比赛播放 / 观战」托管对象刨一遍。

项目里原本就有一套按 IL2CPP 类名找对象的代码（`preview_cup_odds` 里的
`_read_fm26_match_playback_state`），它是为「赛前预览 / 观战」页面写的。
这里直接复用：如果当前正处在比赛里，它能顺着
`MatchPlaybackController -> MatchSetup` 拿到托管侧的比赛对象。

拿到之后把对象整块 dump 出来，逐字段看 —— 犯规数、黄牌数这些值
一定会出现在某处，而它们旁边的 `native_object` 指针就是通往原生
比赛引擎的门。
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from tools.initial_data_audit import Reader, select_process_layout  # noqa: E402
from tools.preview_cup_odds import (  # noqa: E402
    _il2cpp_class_identity,
    _read_fm26_match_playback_state,
    _read_il2cpp_c_string,
)


def dump_array(process, base: int, count: int, label: str, stride: int = 8) -> None:
    """按 8 字节槽 dump，标注模块内指针 / 疑似 IL2CPP 类 / 数值。"""
    print(f"\n--- {label} @ 0x{base:X} ---")
    raw = read_process_memory(process, base, count * stride) or b""
    for index in range(min(count, len(raw) // stride)):
        offset = index * stride
        value = struct.unpack_from("<Q", raw, offset)[0]
        low = struct.unpack_from("<I", raw, offset)[0]
        high = struct.unpack_from("<I", raw, offset + 4)[0]
        note = ""
        if value and value < 0x0000800000000000:
            probe = read_process_memory(process, value, 8)
            if probe and len(probe) == 8:
                note = "-> 可读"
        print(f"  +0x{offset:04X}  0x{value:016X}  u32={low:>10} {high:>10} {float(struct.unpack_from('<f', raw, offset)[0]):>12.3f} {note}")


def main() -> int:
    pid, _path, layout = select_process_layout()
    print(f"[i] 目标 {pid}")
    with open_process(pid) as process:
        module = find_module(process, layout.module_name)
        if module is None:
            print("!! game_plugin.dll 未加载")
            return 1
        reader = Reader(process, module.base_address, layout)

        game_assembly = find_module(process, layout.match_playback_module_name)
        print(f"[i] GameAssembly 0x{game_assembly.base_address:X} "
              f"{game_assembly.size / 2**20:.0f}MB" if game_assembly else "!! 无 GameAssembly")

        state = None
        try:
            state = _read_fm26_match_playback_state(
                reader, layout, allow_discovery=True, allow_large_discovery=True,
            )
        except Exception as error:  # noqa: BLE001
            print(f"!! 调用播放状态解析失败：{error!r}")
        print(f"[i] 播放状态 = {state}")

        # 不管上面成不成，都把 MatchPlaybackController 的类找出来看看
        for name in ("MatchPlaybackController", "MatchSetup", "Match", "MatchStats",
                     "MatchTeamStats", "Referee", "MatchReferee"):
            needle = name.encode("ascii") + b"\0"
            hits = 0
            for _base, blob in _chunks(process):
                start = 0
                while hits < 3:
                    found = blob.find(needle, start)
                    if found < 0:
                        break
                    start = found + 1
                    hits += 1
                    string_at = _base + found
                    classes = _classes_pointing_to(process, game_assembly, string_at)
                    if classes:
                        for klass in classes[:3]:
                            identity = _il2cpp_class_identity(reader, klass)
                            print(f"  类名 {name!r} 字符串 0x{string_at:X} "
                                  f"-> If2CppClass 0x{klass:X} 身份 {identity}")
            if hits == 0:
                print(f"  !! 字符串 {name!r} 在内存中没找到")
    return 0


def _chunks(process):
    from fm_collector.win32 import iter_readable_regions
    chunk = 8 * 1024 * 1024
    for region in iter_readable_regions(process):
        offset = 0
        while offset < region.size:
            length = min(chunk, region.size - offset)
            blob = read_process_memory(process, region.base_address + offset, length)
            offset += length
            if blob:
                yield region.base_address + offset - length, blob


def _classes_pointing_to(process, module, string_at: int) -> list[int]:
    """扫 GameAssembly 数据段，找 `klass+0x10 == string_at` 的 Il2CppClass。"""
    if module is None:
        return []
    needle = struct.pack("<Q", string_at)
    found: list[int] = []
    base, size = module.base_address, module.size
    chunk = 4 * 1024 * 1024
    offset = 0
    while offset < size:
        length = min(chunk, size - offset)
        blob = read_process_memory(process, base + offset, length)
        offset += length
        if not blob:
            continue
        start = 0
        while True:
            hit = blob.find(needle, start)
            if hit < 0:
                break
            start = hit + 8
            if hit % 8 == 0:
                klass = base + offset - length + hit - 0x10
                if klass > base:
                    found.append(klass)
    return found


if __name__ == "__main__":
    raise SystemExit(main())
