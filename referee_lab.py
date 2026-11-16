"""裁判针对某队 · 命令行版。

    python referee_lab.py probe --team-id 679            只读检查，什么都不改
    python referee_lab.py on --team-id 679 --level 3     装上去并监视
    python referee_lab.py status                         看有没有残留
    python referee_lab.py off                            收拾残留（恢复原始代码）
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENGINE = ROOT / "engine"
# engine 要排在前面：`tools` 这个包名在 engine 下面，本项目根目录不能压过它
for path in (str(ROOT), str(ENGINE)):
    if path not in sys.path:
        sys.path.insert(0, path)

from fmref_core import matches  # noqa: E402
from referee_layout import LAYOUTS  # noqa: E402
from referee_target_hook import (  # noqa: E402
    DEFAULT_SIDE, LEVEL_NAMES, SIDE_NAMES, TargetRefereeHook,
    find_installed, remove_installed,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402


def _layout():
    try:
        return select_process_layout()
    except Exception as error:  # noqa: BLE001
        raise SystemExit(f"[x] 读不到游戏进程：{error}\n    先把 FM 打开、到能玩的界面再来。")


def _signature(pid: int, layout) -> dict:
    from fm_collector.win32 import find_module, open_process, read_process_memory
    from referee_layout import find_entry

    try:
        with open_process(pid) as process:
            module = find_module(process, GAME_PLUGIN)
            if not module:
                return {"ok": False, "hits": 0, "note": "game_plugin.dll 还没加载（先进一场比赛）"}
            image = read_process_memory(process, module.base_address, module.size) or b""
            offset, hits = find_entry(image, layout)
            occupied = layout.patch_tail in image
    except Exception as error:  # noqa: BLE001
        return {"ok": False, "hits": 0, "error": str(error)}
    if offset >= 0:
        note = "判罚入口就绪"
        if hits > 1:
            note += f"（{hits} 处候选，按结构挑出主拷贝）"
        return {"ok": True, "hits": hits, "note": note}
    if occupied:
        return {"ok": False, "hits": hits, "occupied": True,
                "note": "判罚入口被占用：可能是残留，用 `off` 清理"}
    if not hits:
        return {"ok": False, "hits": 0, "note": "特征码命中 0 处：可能还没进比赛，或游戏刚更新过"}
    return {"ok": False, "hits": hits, "note": f"特征码命中 {hits} 处，没有可用的主拷贝"}


def _resolve_team(team_id: int):
    with open_supported_reader() as (_path, _layout, _module, reader):
        pair = resolve_team_club(reader, team_id=team_id)
        name = ""
        try:
            name = str(reader.team(pair.team_address).get("name") or "")
        except Exception:  # noqa: BLE001
            pass
        return pair.team_address, pair.club_address, name


def cmd_probe(args) -> int:
    pid, path, game_layout = _layout()
    print(f"[i] 进程 pid={pid}")
    print(f"[i] 游戏 {path}")
    print(f"[i] 布局 {game_layout.key}（{getattr(game_layout, 'display_name', '')}）")
    referee = LAYOUTS.get(str(game_layout.key))
    if referee is None:
        print(f"[x] 这一版（{game_layout.key}）还没适配裁判 hook")
        return 1
    signature = _signature(pid, referee)
    print(f"[i] 特征码 {signature}")
    if args.team_id:
        team, club, name = _resolve_team(args.team_id)
        print(f"[i] 球队 {args.team_id} {name} team=0x{team:X} club=0x{club:X}")
        try:
            from referee_squad import describe

            with open_supported_reader() as (_p, _l, _m, reader):
                info = describe(reader, team)
            print(f"[i] 阵容 {info['count']} 人（按人认队用的就是这批 person 指针）")
            for who in info["names"]:
                print(f"      - {who}")
        except Exception as error:  # noqa: BLE001
            print(f"[!] 读不到阵容：{error}")
    print("[ok] 只读检查完成，没有改动游戏内存。")
    return 0


def _team_label(reader, addr) -> str:
    """把球队地址打成 `uid 名字 @地址`，认不出来就只给地址。

    注意：hook.status() 给出的是 hex 字符串（如 '0x1a41e7709b8'）或 None，
    不是 int。这里两种都要接，否则 f"{addr:X}" 会抛 ValueError。
    """
    if not addr:
        return "-"
    if isinstance(addr, str):
        try:
            value = int(addr, 0)
        except (TypeError, ValueError):
            return addr
    else:
        value = int(addr)
    try:
        info = reader.team(value) or {}
        uid = info.get("id")
        name = info.get("name") or "?"
        return f"{uid} {name} @0x{value:X}"
    except Exception:  # noqa: BLE001
        return f"@0x{value:X}"


def _person_label(reader, addr) -> str:
    """把 person 指针解成球员姓名（读不出来就返回空串，不抛）。

    姓名在 person + 0x40，用 reader 的 fm_string_at 读——和
    `referee_squad.describe()` 同一套，能对上的就是真人名。
    hook.status() 同样给的是 hex 字符串。
    """
    if not addr:
        return ""
    if isinstance(addr, str):
        try:
            value = int(addr, 0)
        except (TypeError, ValueError):
            return ""
    else:
        value = int(addr)
    if value < 0x10000:
        return ""
    try:
        return str(reader.fm_string_at(value + 0x40) or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def cmd_on(args) -> int:
    team, club, name = _resolve_team(args.team_id)
    hook = TargetRefereeHook()
    with open_supported_reader() as (_path, _layout, _module, reader):
        return _watch(args, hook, reader, team, club, name)


def _watch(args, hook, reader, team, club, name) -> int:
    squad: list[int] = []
    squad_error = ""
    if not args.no_squad:
        from referee_squad import squad_persons

        try:
            squad = squad_persons(reader, team)
        except Exception as error:  # noqa: BLE001
            squad_error = str(error)
    if not squad and not args.no_squad and not args.diagnose:
        # 集合为空时注入代码会落回按球队 uid 认队，那条路真机 0 命中，
        # 装上去只会「看着在跑、牌一张不出」。宁可现在报错。
        reason = f"（{squad_error}）" if squad_error else ""
        print(f"[x] 解不出 {name} 的一队阵容{reason}")
        print("    没有球员名单就没法按人认队，装上也不会生效。")
        print("    换一支球队，或加 --no-squad 强制用老逻辑、--diagnose 只看事件。")
        return 1
    try:
        status = hook.apply(
            args.level, team, club, learn=not args.diagnose,
            side=args.side, yellow=args.yellow, red=args.red,
            team_uid=args.team_id, squad=squad,
        )
        if status.get("error"):
            print(f"[x] 安装失败：{status['error']}")
            return 1
        print(f"[i] 已针对 {name}（力度 {args.level}：{LEVEL_NAMES[args.level]}）")
        if squad:
            print(f"[i] 认队方式：按人认队（{len(squad)} 名球员的 person 指针）")
        else:
            print("[i] 认队方式：按球队 uid（老逻辑，真机上大概率不生效）")
        print(f"[i] 犯规方取法：{SIDE_NAMES.get(status.get('side'), '?')}")
        if args.diagnose:
            print("[i] 诊断模式：只观测、不改判罚。")
        print("[i] 只在内容变化时打印；另外每 60 秒打一行心跳。")
        print("[i] 停止请按 Ctrl+C。")
        deadline = time.monotonic() + args.seconds if args.seconds else None
        # 牌值编码：0 无 / 1 黄 / 2 二黄（次一级，>2 才算红）/ 3 红 / 4 红（越界值）
        cards = {0: "无", 1: "黄", 2: "二黄", 3: "红", 4: "红"}
        seen: set = set()
        last_beat = time.monotonic()
        while True:
            status = hook.status()
            key = (
                status["observed"], status["distinct_cards"], status["cards"],
                status["punished"], status["suppressed"], status["event_type"],
                status["last_primary"], status["applied"],
                status["last_secondary"], status["team_a"], status["team_b"],
                status.get("squad_a"), status.get("squad_b"),
                status.get("key_a"), status.get("key_b"),
            )
            now = time.monotonic()
            if key not in seen or now - last_beat >= 60:
                seen.add(key)
                last_beat = now
                a = _team_label(reader, status["team_a"])
                b = _team_label(reader, status["team_b"])
                applied = status["applied"]
                # applied 的三种取值必须分开显示：
                #   0   = 这一轮没动（含「力度1 遇到已有牌就不动」）
                #   255 = 免判，确实把牌抹成了 0
                #   其它 = 实际写入的牌值
                if applied == 0xFF:
                    applied_text = "清0"
                elif applied:
                    applied_text = cards.get(applied, applied)
                else:
                    applied_text = "未改"
                hit = (f"{status.get('squad_a') or 0}"
                       f"{status.get('squad_b') or 0}")
                # 改了牌值就一定会连事件类型一起改（不改类型只会得到口头警告），
                # 这里把两个值都打出来，方便和画面上的牌逐张对账。
                type_text = str(status["event_type"])
                red_written = False
                if applied and applied != 0xFF:
                    new_type = (status.get("type_yellow")
                                if applied == status.get("card_yellow")
                                else status.get("type_red"))
                    type_text = f"{status['event_type']}→{new_type}"
                    red_written = applied == status.get("card_red")
                print(
                    f"[{status['observed']:>5}] 调用  "
                    f"带牌事件 {status['distinct_cards']}(原始 {status['cards']})  "
                    f"加重 {status['punished']}  免判 {status['suppressed']}  "
                    f"本次 类型{type_text} "
                    f"原判{cards.get(status['last_primary'], status['last_primary'])}"
                    f"→{applied_text}  "
                    f"本队命中 A/B={hit}  "
                    f"A={a}  B={b}  目标uid={status['team_uid'] or '-'}  "
                    f"犯规方={SIDE_NAMES.get(status.get('side'), '?')}  "
                    f"兜底 {status['protected_exceptions']}"
                    + ("   ★写入了红牌★" if red_written else "")
                )
                # 命中时把命中的那个参与方姓名打出来，方便和画面上的牌对账
                if hit != "00":
                    who = []
                    if hit[0] == "1":
                        who.append(f"A={_person_label(reader, status.get('key_a')) or '?'}")
                    if hit[1] == "1":
                        who.append(f"B={_person_label(reader, status.get('key_b')) or '?'}")
                    print(f"          ↳ 名单命中 {'  '.join(who)}")
            if deadline and time.monotonic() >= deadline:
                break
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\n[i] 正在卸载…")
    finally:
        hook.close()
        print("[ok] hook 已卸载，判罚代码已恢复原样。")
    return 0


def _leftovers():
    pid, _path, game_layout = _layout()
    from fm_collector.win32 import find_module, open_process

    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        if not module:
            return None
        return find_installed(pid, module)


def cmd_status(args) -> int:
    try:
        found = _leftovers()
    except SystemExit as error:
        print(error)
        return 1
    if not found:
        print("[i] 没有发现本工具留下的 hook。")
        return 0
    printable = dict(found)
    original = printable.get("original")
    if isinstance(original, (bytes, bytearray)):
        printable["original"] = bytes(original).hex(" ")
    print(json.dumps(printable, ensure_ascii=False, indent=2))
    print("[i] 用 `off` 可以清掉。")
    return 0


def cmd_off(args) -> int:
    pid, _path, _game_layout = _layout()
    from fm_collector.win32 import find_module, open_process

    with open_process(pid) as process:
        module = find_module(process, GAME_PLUGIN)
        if not module:
            print("[i] game_plugin.dll 没加载，没有残留。")
            return 0
        found = find_installed(pid, module)
        if not found:
            print("[i] 没有发现本工具留下的 hook。")
            return 0
        remove_installed(pid, module, found)
    print("[ok] 已恢复原始代码并清理残留。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="让裁判专门盯住一支球队（FM27）")
    sub = parser.add_subparsers(dest="command", required=True)

    probe = sub.add_parser("probe", help="只读检查")
    probe.add_argument("--team-id", type=int, default=0)
    probe.set_defaults(func=cmd_probe)

    on = sub.add_parser("on", help="装上并监视")
    on.add_argument("--team-id", type=int, required=True)
    on.add_argument("--level", type=int, choices=(1, 2, 3), default=1)
    on.add_argument("--seconds", type=float, default=0, help="0 = 一直跑到 Ctrl+C")
    on.add_argument("--diagnose", action="store_true", help="只读诊断，不改判罚")
    on.add_argument("--side", type=int, choices=(0, 1, 2), default=DEFAULT_SIDE,
                    help="犯规方在哪个参与方槽：0=A(r9)，1=B(r14)，2=自动"
                         "（B 空就按 A）。默认 0——真机上 B 经常是空。")
    on.add_argument("--yellow", type=int, default=None, help="覆盖黄牌编码（默认 2）")
    on.add_argument("--red", type=int, default=None, help="覆盖红牌编码（默认 4）")
    on.add_argument("--no-squad", action="store_true",
                    help="不用「按人认队」，退回按球队 uid 认（只用于对照实验）")
    on.set_defaults(func=cmd_on)

    off = sub.add_parser("off", help="清理残留")
    off.set_defaults(func=cmd_off)

    status = sub.add_parser("status", help="查看残留")
    status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
