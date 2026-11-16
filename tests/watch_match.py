"""比赛监控进程：自己装 hook、把每个判罚事件连球队名写进日志，供赛后对账。

为什么要有这个东西
------------------
「力度 3 没有效果」这句话本身信息量不够——可能是没匹配上球队、可能是匹配上了
但写的牌值引擎不认、也可能是写对了但比赛里那张牌根本不走这条路。这三种情况
在界面上长得一模一样（加重判罚 = 0 或 >0），光靠肉眼分不出来。

所以这里把每一次判罚函数调用原样落到文件里：

    #0017 19:58:31.412 seq=1234 type=118 ret=+0x15C11C6
           original=1/0 applied=0 struct=0x1B2C3D4E5F60
           A=曼城(679)  B=(空)
           now=1/0

`original` 是引擎自己算出来的牌值、`applied` 是本工具写进去的值、`now` 是事件
结束后结构体里真实躺着的值。三者一对就知道卡在哪一环。

用法
----
    # 纯观测（不改任何判罚），自己装 hook
    python tests/watch_match.py --observe

    # 只看已经装好的 hook（界面点过「开始针对」时用这个）
    python tests/watch_match.py --attach

    # 观测 + 指定目标队（uid），力度 3
    python tests/watch_match.py --uid 679 --level 3 --side 2

运行中改参数不用重启：写 ``logs/watch_cmd.json``，这个进程每轮都会读。::

    {"uid": 679, "level": 3, "side": 2}     # 改目标 / 力度 / 犯规方取法
    {"uid": 0, "level": 0}                  # 退回纯观测（不改判罚）
    {"stop": true}                          # 干净退出并还原入口

``level 0`` 等价于「不匹配任何人」：注入代码在目标为 0 时直接跳过改判，
但仍然照记录，所以可以拿它当 A/B 对照。
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fm_collector.win32 import find_module, open_process, read_process_memory  # noqa: E402
from referee_layout import LAYOUTS, find_entry  # noqa: E402
from referee_target_hook import (  # noqa: E402
    MAGIC, RING_ENTRY, RING_OFFSET, RING_SLOTS, TABLE_OFFSET, TABLE_SIZE,
    TBL_APPLIED, TBL_CARD_RED, TBL_CARD_YELLOW, TBL_CARDS, TBL_LEVEL,
    TBL_LAST_PRIMARY, TBL_LAST_SECONDARY, TBL_MAGIC, TBL_PART_A, TBL_PART_B,
    TBL_PUNISHED, TBL_RING_INDEX, TBL_SEQUENCE, TBL_SIDE, TBL_SUPPRESSED,
    TBL_TEAM, TBL_TEAM_A, TBL_TEAM_B, TBL_TEAM_UID, TBL_TYPE,
    TargetRefereeHook, normalize_side,
)
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout  # noqa: E402

UID_OFFSET = 0x0C            # db::TEAM 的 uid
LOG_DIR = ROOT / "logs"
CMD_PATH = LOG_DIR / "watch_cmd.json"


# --------------------------------------------------------------------------
# 找入口 / 代码洞
# --------------------------------------------------------------------------
def locate_entry(process, module, layout) -> tuple[int, int, bool]:
    """返回 (入口地址, 代码洞地址, 是否已被 hook 占据)。"""
    image = read_process_memory(process, module.base_address, module.size) or b""
    if not image:
        return 0, 0, False
    head = image[0:0x2000]
    # 正常状态：特征码还在，说明还没人打补丁
    offset, _hits = find_entry(image, layout)
    if offset >= 0 and image[offset] != 0xE9:
        return module.base_address + offset, 0, False
    # 已被打补丁：借「补丁尾巴」定位被改的那条指令，再指望它前面是 E9
    position = image.find(layout.patch_tail)
    if position < 5:
        return 0, 0, True
    entry = module.base_address + position - 5
    seven = read_process_memory(process, entry, 7) or b""
    if len(seven) < 5 or seven[0] != 0xE9:
        return entry, 0, True
    cave = entry + 5 + struct.unpack_from("<i", seven, 1)[0]
    return entry, cave, True


def read_table(process, cave: int) -> bytes | None:
    if not cave:
        return None
    row = read_process_memory(process, cave + TABLE_OFFSET, TABLE_SIZE)
    if not row or len(row) < TABLE_SIZE:
        return None
    if struct.unpack_from("<Q", row, TBL_MAGIC)[0] != MAGIC:
        return None
    return row


def u64(row: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", row, offset)[0]


def u32(row: bytes, offset: int) -> int:
    return struct.unpack_from("<I", row, offset)[0]


# --------------------------------------------------------------------------
# 球队名解析
# --------------------------------------------------------------------------
class TeamNames:
    """把 db::TEAM 指针解成「名字(uid)」。

    uid 在 +0x0C，永远读得到；名字要靠引擎的 reader，读不到就只显示 uid——
    绝不能因为解析名字失败就丢事件，那才是真正要用的信息。
    """

    def __init__(self) -> None:
        self._reader = None
        self._context = None
        self._cache: dict[int, str] = {}
        self._uid_cache: dict[int, tuple[int, str]] = {}
        self._disabled = False

    def _open(self) -> None:
        if self._reader is not None or self._disabled:
            return
        try:
            from tools.preview_cup_odds import open_supported_reader

            self._context = open_supported_reader()
            _path, _layout, _module, reader = self._context.__enter__()
            self._reader = reader
        except Exception as error:  # noqa: BLE001
            self._disabled = True
            self._context = None
            print(f"[!] 球队名解析不可用（{type(error).__name__}: {error}），只显示 uid")

    def close(self) -> None:
        if self._context is not None:
            try:
                self._context.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
        self._context = None

    def uid(self, process, address: int) -> int:
        if address < 0x100000:
            return 0
        row = read_process_memory(process, address + UID_OFFSET, 4)
        return struct.unpack_from("<I", row)[0] if row and len(row) >= 4 else 0

    def name(self, process, address: int) -> str:
        if address < 0x100000:
            return "—"
        cached = self._cache.get(address)
        if cached is not None:
            return cached
        uid = self.uid(process, address)
        if uid and uid in self._uid_cache:
            text = self._uid_cache[uid][1]
            self._cache[address] = text
            return text
        self._open()
        text = ""
        if self._reader is not None:
            try:
                data = self._reader.team(address) or {}
                text = str(data.get("name") or data.get("short_name") or "")
                uid = uid or int(data.get("id") or 0)
            except Exception:  # noqa: BLE001
                text = ""
        if not text:
            text = f"uid{uid}" if uid else f"0x{address:X}"
        else:
            text = f"{text}({uid})" if uid else text
        self._cache[address] = text
        if uid:
            self._uid_cache[uid] = (uid, text)
        return text

    def by_uid(self, uid: int) -> str:
        if not uid:
            return "—"
        hit = self._uid_cache.get(uid)
        return hit[1] if hit else f"uid{uid}"


# --------------------------------------------------------------------------
# 调用点反汇编：认路用
# --------------------------------------------------------------------------
class CallSites:
    """把每个「返回地址」附近的指令反汇编一次，写进日志。

    判罚事件是从很多不同的代码路径记进来的（射门、犯规、越位各一套）。返回地址
    一看就能把它们分开：某个返回地址反复出现，那条路径就是这个事件类型的入口，
    往上一截就是真正的决策点。这比在几 MB 的代码里瞎找快得多。
    """

    def __init__(self, process, module) -> None:
        self.process = process
        self.module = module
        self.seen: dict[int, bool] = {}
        try:
            from capstone import CS_ARCH_X86, CS_MODE_64, Cs

            self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        except Exception:  # noqa: BLE001
            self.md = None

    def explain(self, return_address: int) -> str:
        if self.md is None or return_address < self.module.base_address:
            return ""
        key = return_address
        if key in self.seen:
            return ""
        self.seen[key] = True
        start = return_address - 0x30
        blob = read_process_memory(self.process, start, 0x40) or b""
        if len(blob) < 0x40:
            return ""
        lines = [f"      调用点 +0x{return_address - self.module.base_address:X} 附近："]
        for ins in self.md.disasm(blob, start):
            rva = ins.address - self.module.base_address
            flag = "  <== call 返回这里" if ins.address == return_address else ""
            lines.append(f"        +0x{rva:08X}  {ins.bytes.hex(' '):<24} "
                         f"{ins.mnemonic} {ins.op_str}{flag}")
        return "\n".join(lines)


# --------------------------------------------------------------------------
# 主循环
# --------------------------------------------------------------------------
class Watcher:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.names = TeamNames()
        self.hook: TargetRefereeHook | None = None
        self.pid = 0
        self.module = None
        self.layout = None
        self.entry = 0
        self.cave = 0
        self.owns = False
        self.seen_index = -1
        self.seen_keys: set[tuple] = set()
        self.serial = 0
        self.side_counts: Counter = Counter()
        self.log_path: Path | None = None
        self.log = None
        self.last_heartbeat = 0.0
        self.last_cmd = ""
        self.started = time.time()
        self.pending: dict[str, object] = {}
        self.sites: CallSites | None = None
        self.following: list[dict] = []

    # ---- 日志 ----
    def open_log(self) -> None:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        self.log_path = LOG_DIR / f"match_{stamp}.log"
        self.log = self.log_path.open("w", encoding="utf-8", buffering=1)
        self.write(f"# 监控开始 {time.strftime('%Y-%m-%d %H:%M:%S')}")
        self.write(f"# pid={self.pid} module=0x{self.module.base_address:X} "
                   f"entry=+0x{self.entry - self.module.base_address:X} "
                   f"cave=0x{self.cave:X} owner={'本进程' if self.owns else '外部'}")
        self.write("# 列：序号 时间 type 原始牌值 写入值 | A队 B队 | now=事件后结构体里的牌值")

    def write(self, line: str) -> None:
        print(line)
        if self.log:
            self.log.write(line + "\n")

    # ---- 连接 ----
    def connect(self) -> bool:
        pid, _path, game_layout = select_process_layout()
        layout = LAYOUTS.get(str(getattr(game_layout, "key", "")).lower())
        if layout is None:
            self.write(f"[!] 这个 FM 版本（{game_layout.key}）还没标定补丁点")
            return False
        self.pid, self.layout = pid, layout
        with open_process(pid) as process:
            module = find_module(process, GAME_PLUGIN)
            if not module:
                return False
            self.module = module
            self.entry, self.cave, occupied = locate_entry(process, module, layout)
            if not occupied:
                if self.args.attach:
                    return False
                return self.install()
            if not self.cave or read_table(process, self.cave) is None:
                self.write("[!] 入口被占了，但不是本工具的 hook（没有 MAGIC）")
                return False
        return True

    def install(self) -> bool:
        """纯观测安装：目标球队留 0，注入代码不会改任何判罚。"""
        hook = TargetRefereeHook()
        hook._install(  # noqa: SLF001 - 这里就是要绕开 apply 的「必须有目标队」
            0, 0, 1, self.layout, monitor=False, side=0, team_uid=0,
        )
        self.hook = hook
        self.owns = True
        with open_process(self.pid) as process:
            self.entry, self.cave, occupied = locate_entry(process, self.module, self.layout)
        self.write(f"[+] 已安装观测 hook：cave=0x{self.cave:X}")
        return True

    # ---- 控制文件 ----
    def poll_command(self) -> None:
        if not CMD_PATH.exists():
            return
        try:
            raw = CMD_PATH.read_text(encoding="utf-8").strip()
        except OSError:
            return
        if not raw or raw == self.last_cmd:
            return
        self.last_cmd = raw
        try:
            command = json.loads(raw)
        except json.JSONDecodeError as error:
            self.write(f"[!] 控制文件不是合法 JSON：{error}")
            return
        if command.get("stop"):
            raise SystemExit(0)
        self.apply_command(command)

    def apply_command(self, command: dict) -> None:
        if not self.cave:
            self.write("[!] 还没装 hook，命令先记下")
            self.pending.update(command)
            return
        from fmref_core import write_bytes

        with open_process(self.pid, write_memory=True) as process:
            table = read_table(process, self.cave)
            if table is None:
                self.write("[!] 读不到表，命令作废")
                return
            base = self.cave + TABLE_OFFSET
            if "yellow" in command:
                write_bytes(process, base + TBL_CARD_YELLOW, struct.pack("<I", int(command["yellow"])))
            if "red" in command:
                write_bytes(process, base + TBL_CARD_RED, struct.pack("<I", int(command["red"])))
            if "side" in command:
                write_bytes(process, base + TBL_SIDE, struct.pack("<I", normalize_side(command["side"])))
            if "level" in command:
                write_bytes(process, base + TBL_LEVEL, struct.pack("<I", int(command["level"])))
            if "uid" in command:
                uid = int(command["uid"])
                write_bytes(process, base + TBL_TEAM_UID, struct.pack("<I", uid & 0xFFFFFFFF))
                # 注入代码先看 TBL_TEAM 是不是 0，是 0 就直接跳过；
                # uid 非 0 时它只比 uid，所以这里塞个非 0 值把门打开就行。
                write_bytes(process, base + TBL_TEAM, struct.pack("<Q", 1 if uid else 0))
        self.write(f"[*] 参数已更新：{json.dumps(command, ensure_ascii=False)}")

    # ---- 事件 ----
    def drain_events(self, process, table: bytes) -> None:
        index = u32(table, TBL_RING_INDEX)
        if self.seen_index < 0:
            fresh = [(index - 1 - step) % RING_SLOTS for step in range(RING_SLOTS)]
            fresh.reverse()
        else:
            delta = (index - self.seen_index) % RING_SLOTS
            if delta == 0:
                return
            if delta > RING_SLOTS:
                delta = RING_SLOTS
            fresh = [(self.seen_index + 1 + step) % RING_SLOTS for step in range(delta)]
        self.seen_index = index
        ring = read_process_memory(process, self.cave + RING_OFFSET, RING_SLOTS * RING_ENTRY)
        if not ring or len(ring) < RING_SLOTS * RING_ENTRY:
            return
        for slot in fresh:
            base = slot * RING_ENTRY
            struct_ptr = u64(ring, base)
            if struct_ptr < 0x100000:
                continue
            primary = u32(ring, base + 0x08)
            secondary = u32(ring, base + 0x0C)
            applied = u32(ring, base + 0x10)
            kind = u32(ring, base + 0x14)
            team_a = u64(ring, base + 0x20)
            team_b = u64(ring, base + 0x28)
            retaddr = u64(ring, base + 0x30)
            key = (struct_ptr, kind, primary, secondary, applied, team_a, team_b)
            if key in self.seen_keys:
                continue
            self.seen_keys.add(key)
            if len(self.seen_keys) > 4096:
                self.seen_keys.clear()
            now = read_process_memory(process, struct_ptr + 0x260, 2) or b""
            now_text = f"{now[0]}/{now[1]}" if len(now) >= 2 else "?"
            self.serial += 1
            name_a = self.names.name(process, team_a)
            name_b = self.names.name(process, team_b)
            if primary or secondary:
                self.side_counts["A" if team_a else "空"] += 1
            mark = ""
            if applied:
                mark = "  <<< 本工具改过"
            self.write(
                f"#{self.serial:04d} {time.strftime('%H:%M:%S')} "
                f"type={kind:<4} orig={primary}/{secondary} applied={applied}"
                f" | A={name_a} B={name_b}"
                f" | now={now_text} struct=0x{struct_ptr:X}"
                f" ret=+0x{retaddr - self.module.base_address:X}{mark}"
            )
            if self.args.explain and self.sites is not None:
                text = self.sites.explain(retaddr)
                if text:
                    self.write(text)
            if self.args.follow and (applied or primary or secondary):
                self.following.append({
                    "struct": struct_ptr, "until": time.time() + 2.0,
                    "last": now_text, "serial": self.serial, "log": self.log_path,
                })

    def follow_tick(self, process) -> None:
        """事件写完后继续盯两秒：看引擎会不会把牌值改回去。

        改回去 = 我们改的那个字段不是最终生效的那个（或者随后有更权威的写入），
        这是「加重判罚在涨、比赛里却没牌」最可能的原因。
        """
        alive = []
        for item in self.following:
            if time.time() > item["until"]:
                continue
            row = read_process_memory(process, item["struct"] + 0x260, 2) or b""
            text = f"{row[0]}/{row[1]}" if len(row) >= 2 else "?"
            if text != item["last"]:
                self.write(f"      ↑ #{item['serial']:04d} 结构体牌值 {item['last']} → {text}")
                item["last"] = text
            alive.append(item)
        self.following = alive

    def heartbeat(self, table: bytes) -> None:
        now = time.time()
        if now - self.last_heartbeat < self.args.heartbeat:
            return
        self.last_heartbeat = now
        stats = {
            "安装": bool(self.cave),
            "调用": u64(table, TBL_SEQUENCE),
            "带牌调用": u64(table, TBL_CARDS),
            "加重": u64(table, TBL_PUNISHED),
            "免判": u64(table, TBL_SUPPRESSED),
            "力度": u32(table, TBL_LEVEL),
            "犯规方": {0: "A", 1: "B", 2: "自动"}.get(u32(table, TBL_SIDE), "?"),
            "目标uid": u32(table, TBL_TEAM_UID),
            "计数源": "本进程" if self.owns else "外部",
        }
        self.write(f"[心跳 {time.strftime('%H:%M:%S')}] " +
                   " ".join(f"{key}={value}" for key, value in stats.items()))
        self.write_live(stats, table)

    def write_live(self, stats: dict, table: bytes) -> None:
        lines = [
            f"更新时间 {time.strftime('%H:%M:%S')}（监控已运行 {int(time.time() - self.started)} 秒）",
            " ".join(f"{key}={value}" for key, value in stats.items()),
            f"最近事件（{self.serial} 条）：",
        ]
        recent = []
        if self.log_path and self.log_path.exists():
            try:
                tail = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                recent = [line for line in tail[-40:] if line.startswith("#")]
            except OSError:
                recent = []
        lines.extend(recent[-12:])
        (LOG_DIR / "match_live.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ---- 主循环 ----
    def run(self) -> int:
        for attempt in range(600):
            try:
                if self.connect():
                    break
            except Exception as error:  # noqa: BLE001
                self.write(f"[!] 连接失败：{type(error).__name__}: {error}")
            if self.args.attach:
                print("[!] 没有检测到本工具的 hook；先点「开始针对」，或去掉 --attach 让我自己装")
                return 1
            if attempt % 10 == 0:
                print(f"[.] 等待 FM 进入可识别状态（{attempt}s）…")
            time.sleep(1)
        else:
            print("[!] 等太久，放弃")
            return 1

        self.open_log()
        if self.pending:
            self.apply_command(self.pending)
        deadline = self.started + self.args.minutes * 60
        try:
            with open_process(self.pid) as process:
                self.sites = CallSites(process, self.module) if self.args.explain else None
                while True:
                    self.poll_command()
                    if time.time() > deadline:
                        self.write(f"# 到时间了（{self.args.minutes} 分钟），退出")
                        break
                    table = read_table(process, self.cave)
                    if table is None:
                        time.sleep(1)
                        continue
                    self.drain_events(process, table)
                    self.follow_tick(process)
                    self.heartbeat(table)
                    time.sleep(self.args.interval)
        except KeyboardInterrupt:
            self.write("# 收到 Ctrl+C")
        except SystemExit:
            self.write("# 收到停止指令")
        finally:
            self.shutdown()
        return 0

    def shutdown(self) -> None:
        if self.owns and self.hook is not None:
            try:
                self.hook.uninstall()
                self.write("[+] 已卸载，入口字节已还原")
            except Exception as error:  # noqa: BLE001
                self.write(f"[!] 卸载失败：{type(error).__name__}: {error}")
        self.names.close()
        if self.log:
            self.write(f"# 监控结束 {time.strftime('%Y-%m-%d %H:%M:%S')}，"
                       f"共记录 {self.serial} 条事件")
            self.log.close()
            print(f"[i] 日志：{self.log_path}")
            print(f"[i] 实时摘要：{LOG_DIR / 'match_live.txt'}")


def main() -> int:
    parser = argparse.ArgumentParser(description="FM27 判罚事件监控")
    parser.add_argument("--attach", action="store_true",
                        help="只读已经装好的 hook（界面点过开始针对时用）")
    parser.add_argument("--observe", action="store_true",
                        help="自己装纯观测 hook（默认行为，保留参数只为表意清楚）")
    parser.add_argument("--uid", type=int, default=0, help="目标球队 uid（0 = 只观测不改判）")
    parser.add_argument("--level", type=int, default=0, choices=(0, 1, 2, 3),
                        help="力度（0 = 不改判）")
    parser.add_argument("--side", type=int, default=2, choices=(0, 1, 2),
                        help="犯规方取法：0=A 1=B 2=自动")
    parser.add_argument("--interval", type=float, default=0.25, help="轮询间隔（秒）")
    parser.add_argument("--heartbeat", type=float, default=20.0, help="心跳间隔（秒）")
    parser.add_argument("--minutes", type=float, default=240, help="最长运行时长（分钟）")
    parser.add_argument("--no-explain", dest="explain", action="store_false",
                        help="不反汇编调用点（日志更短）")
    parser.add_argument("--no-follow", dest="follow", action="store_false",
                        help="不跟踪事件后结构体里的牌值变化")
    args = parser.parse_args()
    watcher = Watcher(args)
    if args.uid or args.level:
        watcher.pending = {"uid": args.uid, "level": args.level, "side": args.side}
    return watcher.run()


if __name__ == "__main__":
    raise SystemExit(main())
