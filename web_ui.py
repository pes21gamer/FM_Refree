"""裁判针对 · 网页版后端。

启动：
    python web_ui.py            （默认 http://127.0.0.1:7860）
    python web_ui.py --port 7861 --no-open

关掉服务（Ctrl+C）会自动卸载 hook，把判罚代码恢复原样。
"""

from __future__ import annotations

import argparse
import atexit
import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
ENGINE = ROOT / "engine"
# engine 要排在前面：`tools` 这个包名在 engine 下面，本项目根目录不能压过它
for path in (str(ROOT), str(ENGINE)):
    if path not in sys.path:
        sys.path.insert(0, path)

from referee_layout import LAYOUTS  # noqa: E402
from referee_target_hook import (  # noqa: E402
    DEFAULT_SIDE, LEVEL_NAMES, SIDE_NAMES, TargetRefereeHook, normalize_side,
)
from tools.database_index import resolve_team_club  # noqa: E402
from tools.initial_data_audit import select_process_layout  # noqa: E402
from tools.preview_cup_odds import open_supported_reader  # noqa: E402

PAGE = ROOT / "web_page.html"

LEVEL_TEXT = {
    1: {"title": "只给黄", "desc": "目标队犯规至少一张黄牌；已经有牌就不再动。"},
    2: {"title": "从重", "desc": "目标队犯规：本来没牌的先给黄，已经有牌的直接红。"},
    3: {"title": "直接红", "desc": "目标队一犯规就红；对手对目标队的犯规一律抹掉。"},
}


class Lab:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.hook = TargetRefereeHook()
        self.team_uid = 0
        self.team_name = ""
        self.club_name = ""

    # ---- 环境 ----
    def environment(self) -> dict[str, object]:
        try:
            pid, path, layout = select_process_layout()
        except Exception as error:  # noqa: BLE001
            return {"running": False, "error": str(error)}
        key = str(getattr(layout, "key", ""))
        referee = LAYOUTS.get(key)
        info: dict[str, object] = {
            "running": True,
            "pid": int(pid),
            "game": path,
            "layout": key,
            "game_name": getattr(layout, "display_name", key),
            "supported": referee is not None,
        }
        if referee is None:
            info["error"] = f"这一版（{key}）还没适配裁判 hook"
            return info
        signature = self._signature(pid, referee)
        if self.hook.hook:
            # 挂着的时候入口当然是被 E9 盖住的，那是自己，不是残留。
            signature = {
                "ok": True,
                "hits": signature.get("hits", 0),
                "occupied": True,
                "self": True,
                "note": "已挂上（本工具），判罚正在被改写",
            }
        info["signature"] = signature
        return info

    @staticmethod
    def _signature(pid: int, layout) -> dict[str, object]:
        from fm_collector.win32 import find_module, open_process, read_process_memory
        from referee_layout import find_entry
        from tools.initial_data_audit import GAME_PLUGIN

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
        result: dict[str, object] = {"ok": offset >= 0, "hits": hits}
        if offset >= 0:
            result["note"] = "判罚入口就绪"
            if hits > 1:
                result["note"] += f"（{hits} 处候选，按结构挑出主拷贝）"
        elif occupied:
            # 特征码找不到，但能看到补丁尾巴 —— 说明入口正被 hook 占用
            # （上次没卸载干净，或者另一个实例还挂着）
            result["occupied"] = True
            result["note"] = "判罚入口被占用：可能是上次留下的残留，点「解除占用」清理一下"
        elif not hits:
            result["note"] = "特征码命中 0 处：可能还没进比赛，或游戏刚更新过"
        else:
            result["note"] = f"特征码命中 {hits} 处，拒绝安装"
        return result

    # ---- 球队查询 ----
    def lookup(self, uid: int) -> dict[str, object]:
        uid = int(uid or 0)
        if uid <= 0:
            raise RuntimeError("请填写球队 ID")
        with open_supported_reader() as (_path, _layout, _module, reader):
            pair = resolve_team_club(reader, team_id=uid)
            team = reader.team(pair.team_address) or {}
            club_name = ""
            club_reader = getattr(reader, "club", None)
            if callable(club_reader):
                try:
                    club = club_reader(pair.club_address) or {}
                    club_name = str(club.get("name") or "")
                except Exception:  # noqa: BLE001
                    club_name = ""
            self.team_uid = uid
            self.team_name = str(team.get("name") or "")
            self.club_name = club_name
            return {
                "uid": uid,
                "name": self.team_name,
                "club_name": self.club_name,
                "team_address": hex(pair.team_address),
                "club_address": hex(pair.club_address) if pair.club_address else None,
                "team": pair.team_address,
                "club": pair.club_address,
            }

    # ---- 开始 / 停止 ----
    def start(self, uid: int, level: int, diagnose: bool = False,
              side: int = DEFAULT_SIDE) -> dict[str, object]:
        level = int(level or 0)
        if level not in LEVEL_NAMES:
            raise RuntimeError("力度只能是 1 / 2 / 3")
        info = self.environment()
        if not info.get("running"):
            raise RuntimeError(str(info.get("error") or "读不到游戏进程"))
        signature = info.get("signature") or {}
        if not diagnose and not signature.get("ok"):
            raise RuntimeError(str(signature.get("note") or "判罚入口对不上"))
        resolved = self.lookup(uid)
        squad: list[int] = []
        squad_error = ""
        try:
            from referee_squad import squad_persons

            with open_supported_reader() as (_p, _l, _m, reader):
                squad = squad_persons(reader, int(resolved["team"]))
        except Exception as error:  # noqa: BLE001
            squad_error = str(error)
        if not squad and not diagnose:
            # 不能静默装上一个「永远不会命中」的 hook：集合为空时注入代码会
            # 落回按球队 uid 认队，而那条路在真机上 0 命中，表现成
            # 「工具显示已针对、计数也在动，但一张牌都不出」——最难查的那种。
            reason = f"（{squad_error}）" if squad_error else ""
            raise RuntimeError(
                f"解不出「{self.team_name or uid}」的一队阵容{reason}："
                "没有球员名单就没法认人，装上也不会生效。"
                "换一支球队试试，或者先勾「只读诊断」看看事件。"
            )
        status = self.hook.apply(
            level, int(resolved["team"]), int(resolved["club"] or 0),
            learn=not diagnose, side=side, team_uid=int(resolved.get("uid") or uid),
            squad=squad,
        )
        if status.get("error"):
            raise RuntimeError(str(status["error"]))
        return {"status": status, "team": resolved, "squad_size": len(squad)}

    def switch_side(self, side: int) -> dict[str, object]:
        """比赛中间也能改：犯规方到底算 A 还是 B，不用重新安装。"""
        if not self.hook.hook:
            raise RuntimeError("还没装，先点「开始针对」")
        self.hook.set_side(normalize_side(side))
        return {"status": self.hook.status()}

    def switch_level(self, level: int) -> dict[str, object]:
        """比赛中间也能改力度。

        黄牌路径已经真机验证过；红牌路径（类型 8 + 牌值 3）还没有。
        所以允许中途从「只给黄」切到「直接红」，用一张红牌验证最后一段，
        不必为了试红重开一场。
        """
        level = int(level or 0)
        if level not in LEVEL_NAMES:
            raise RuntimeError("力度只能是 1 / 2 / 3")
        if not self.hook.hook:
            raise RuntimeError("还没装，先点「开始针对」")
        self.hook.set_level(level)
        return {"status": self.hook.status()}

    def stop(self) -> dict[str, object]:
        self.hook.close()
        return {"status": self.hook.status()}

    def disarm(self) -> dict[str, object]:
        """清掉别的实例（或上次崩溃）留在游戏里的 hook。"""
        from fm_collector.win32 import find_module, open_process
        from referee_target_hook import find_installed, remove_installed
        from tools.initial_data_audit import GAME_PLUGIN

        pid, _path, _layout = select_process_layout()
        with open_process(pid) as process:
            module = find_module(process, GAME_PLUGIN)
            if not module:
                return {"ok": False, "reason": "game_plugin.dll 没加载"}
            found = find_installed(pid, module)
            if not found:
                return {"ok": True, "found": False, "reason": "没有发现残留的 hook"}
            remove_installed(pid, module, found)
        return {"ok": True, "found": True, "reason": "已恢复原始代码并清理残留"}

    def status(self) -> dict[str, object]:
        return {
            "status": self.hook.status(),
            "uid": self.team_uid,
            "team_name": self.team_name,
            "club_name": self.club_name,
            "levels": {str(key): value for key, value in LEVEL_TEXT.items()},
            "sides": {str(key): value for key, value in SIDE_NAMES.items()},
        }


LAB = Lab()


def _shutdown() -> None:
    try:
        LAB.stop()
    except Exception:  # noqa: BLE001
        pass


atexit.register(_shutdown)


class Handler(BaseHTTPRequestHandler):
    server_version = "fm-refree"
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:  # noqa: D102
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, payload: object, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8")) or {}
        except (ValueError, UnicodeDecodeError):
            return {}

    def do_GET(self) -> None:  # noqa: N802
        route = urlparse(self.path).path
        if route in ("/", "/index.html"):
            if not PAGE.exists():
                self._send(500, "web_page.html missing".encode("utf-8"), "text/plain; charset=utf-8")
                return
            self._send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            return
        if route == "/api/status":
            payload = LAB.status()
            payload["environment"] = LAB.environment()
            self._json(payload)
            return
        if route == "/api/probe":
            self._json(LAB.environment())
            return
        self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        route = urlparse(self.path).path
        body = self._read_json()
        try:
            if route == "/api/lookup":
                self._json(LAB.lookup(int(body.get("uid") or 0)))
            elif route == "/api/start":
                self._json(LAB.start(
                    int(body.get("uid") or 0),
                    int(body.get("level") or 0),
                    bool(body.get("diagnose")),
                    int(body.get("side", DEFAULT_SIDE)),
                ))
            elif route == "/api/side":
                self._json(LAB.switch_side(int(body.get("side", DEFAULT_SIDE))))
            elif route == "/api/level":
                self._json(LAB.switch_level(int(body.get("level") or 0)))
            elif route == "/api/stop":
                self._json(LAB.stop())
            elif route == "/api/disarm":
                self._json(LAB.disarm())
            else:
                self._json({"error": "not found"}, 404)
        except Exception as error:  # noqa: BLE001
            self._json({"error": str(error)}, 400)


def main() -> int:
    parser = argparse.ArgumentParser(description="裁判针对某队 · 网页版")
    parser.add_argument("--port", type=int, default=7860)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--no-open", action="store_true")
    args = parser.parse_args()

    try:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError:
        print(f"[x] 端口 {args.port} 被占用，换一个：python web_ui.py --port {args.port + 1}")
        return 1

    url = f"http://{args.host}:{args.port}"
    print("=" * 52)
    print("  裁判针对某队 · Football Manager 27")
    print("=" * 52)
    print(f"  网页界面：{url}")
    print("  先把 FM 开起来、读一个存档、进到一场比赛里，再回来点「开始针对」。")
    print("  用完直接关掉这个窗口，hook 会自动卸载。")
    print("=" * 52)

    if not args.no_open:
        threading.Timer(0.7, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已退出，hook 已卸载。")
    finally:
        server.server_close()
        LAB.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
