"""打包成 exe 之后的入口。

用法：
    裁判针对FM27.exe                起网页版（默认 http://127.0.0.1:7860）
    裁判针对FM27.exe --port 7861    换端口
    裁判针对FM27.exe probe --team-id 679
    裁判针对FM27.exe on --team-id 679 --level 3
    裁判针对FM27.exe status
    裁判针对FM27.exe off

源码运行时等同于 ``python web_ui.py``；打包后网页、引擎、说明文件都在包内，
不读 FMODD 任何目录，也不联网。数据目录落在 exe 同级的 ``data\\``。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

CLI_COMMANDS = {"probe", "on", "off", "status"}


def _prepare_paths() -> Path:
    if getattr(sys, "frozen", False):
        base = Path(sys._MEIPASS)
    else:
        base = Path(__file__).resolve().parent
    # engine 排在前面：`tools` 这个包名在 engine 下面，不能被项目根目录压过
    for path in (str(base), str(base / "engine")):
        if path not in sys.path:
            sys.path.insert(0, path)
    return base


def main() -> int:
    base = _prepare_paths()
    if getattr(sys, "frozen", False):
        os.chdir(Path(sys.executable).resolve().parent)
    else:
        os.chdir(base)

    arguments = sys.argv[1:]
    if arguments and arguments[0] in CLI_COMMANDS:
        import referee_lab

        sys.argv = [sys.argv[0]] + arguments
        return int(referee_lab.main())

    import web_ui

    return int(web_ui.main())


if __name__ == "__main__":
    raise SystemExit(main())
