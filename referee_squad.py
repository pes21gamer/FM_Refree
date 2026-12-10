"""目标队阵容 -> person 指针集合，给裁判 hook 当「认人」依据。

为什么不再按球队认
------------------
旧做法是 `参与方 + 0x28 -> person + 0x270 -> TEAM`，再比球队 uid。
真机验证过这是错的：`+0x270` 解出来的不是「本场代表哪队」。萨顿联本场
18 名首发里有 6 名吃牌/进球球员，`+0x270` 分别指向比勒里基镇、本菲卡二队、
布莱顿、马拉加、海运联、阿尔韦卡……没有一个人指向萨顿联自己。
所以 uid 永不相等，「针对」一次都没生效。

现在按人认
----------
    球队 + 0x38 / +0x40   一队阵容向量（ACTUAL_PLAYER*）
    ACTUAL_PLAYER + 0x288 person（内嵌在球员对象里，不是单独分配）
    比赛里的 MATCH_PLAYER + 0x28 指向**同一个 person 对象**

最后一条已经逐条核对过：萨顿联 18 名首发在阵容里解出的 person 地址，
和比赛对象里那 18 个 person 地址**完全一致（18/18）**。
而且 person 对象在整局存档里全局唯一——同一个人无论出现在哪场比赛、
哪份比赛副本里，都是同一个地址，所以这张表换场/读档都不失效。
"""

from __future__ import annotations

import struct
from typing import Any

#: db::TEAM 里一队阵容向量的首尾指针
TEAM_ROSTER_BEGIN = 0x38
TEAM_ROSTER_END = 0x40

#: person 里的 uid（EntityInfo 第 3 个 dword）
ENTITY_UID = 0x08

#: 一个队的最多人数（防止读到脏向量把表撑爆）
MAX_SQUAD = 64
MIN_VALID_POINTER = 0x100000

#: ACTUAL_PLAYER 里 person 的偏移。布局表里读不到时用它兜底——
#: 读不到就返回空集合会让 hook 悄悄退回「按球队 uid」的老逻辑，
#: 而那条路在真机上永远失效，表现成「挂上了但一张牌都不出」，极难查。
DEFAULT_PLAYER_PERSON_OFFSET = 0x288


def _u64(read, address: int) -> int:
    try:
        blob = read(address, 8)
    except Exception:  # noqa: BLE001
        return 0
    return struct.unpack("<Q", blob)[0] if blob and len(blob) == 8 else 0


def _u32(read, address: int) -> int:
    try:
        blob = read(address, 4)
    except Exception:  # noqa: BLE001
        return 0
    return struct.unpack("<I", blob)[0] if blob and len(blob) == 4 else 0


def roster_players(reader, team_address: int) -> list[int]:
    """球队 + 0x38 的一队阵容向量（球员对象地址）。"""
    begin = _u64(reader.bytes, team_address + TEAM_ROSTER_BEGIN)
    end = _u64(reader.bytes, team_address + TEAM_ROSTER_END)
    if not (MIN_VALID_POINTER < begin < end < 0x7FFFFFFFFFFF):
        return []
    count = (end - begin) // 8
    if not 1 <= count <= MAX_SQUAD or (end - begin) % 8:
        return []
    raw = reader.bytes(begin, count * 8) or b""
    if len(raw) < count * 8:
        return []
    return [value for value in struct.unpack("<%dQ" % count, raw) if value]


def squad_persons(reader, team_address: int) -> list[int]:
    """目标队一队全体球员的 person 指针。

    只保留 uid 能读出来的——FM 的一队向量里偶尔会留已删除球员的占位对象，
    它们的 uid 是 0，混进集合里没有意义。
    """
    offset = int(getattr(reader.layout, "player_person_offset", 0) or 0)
    if not offset:
        offset = DEFAULT_PLAYER_PERSON_OFFSET
    read = reader.bytes
    persons: list[int] = []
    seen: set[int] = set()
    for player in roster_players(reader, team_address):
        person = player + offset
        if person in seen:
            continue
        if not _u32(read, person + ENTITY_UID):
            continue
        seen.add(person)
        persons.append(person)
    return persons


def describe(reader, team_address: int, limit: int = 8) -> dict[str, Any]:
    """给命令行/界面用的一小段摘要（只读）。

    有些球员（青训、随机生成）的 ``person + 0x40`` 全名字段就是空的，
    这时回退成 ``uid 6800``，别让一屏 ``?`` 看起来像解析失败。
    """
    persons = squad_persons(reader, team_address)
    names: list[str] = []
    name_reader = getattr(reader, "fm_string_at", None)
    for person in persons[:limit]:
        label = ""
        if callable(name_reader):
            try:
                label = str(name_reader(person + 0x40) or "")
            except Exception:  # noqa: BLE001
                label = ""
        if not label:
            uid = reader.u32(person + 0x08) if hasattr(reader, "u32") else None
            label = f"uid {uid}（无全名）" if uid else "（读不到姓名）"
        names.append(label)
    return {"count": len(persons), "persons": persons, "names": names}
