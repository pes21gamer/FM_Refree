"""打包成单文件 exe。

    python build_exe.py

产物：``dist\\裁判针对FM27.exe``（单文件，可单独拷到任何目录/别的电脑用）。

和参考项目不同的地方：不再依赖那个仓库里缺失的 C++ hook 核心
（``fmodd_hook_core.dll``）。特征码匹配、机器码拼装、内存写入都是本项目
自己用纯 Python 实现的，所以打包时只需要带一个 Rust 扩展（读内存链路用）。
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENGINE = ROOT / "engine"
NAME = "裁判针对FM27"

HIDDEN_IMPORTS = [
    "tools.preview_cup_odds",
    "tools.initial_data_audit",
    "tools.database_index",
    "tools.game_layout",
    "tools.rust_native_core",
    "tools.native_library_loader",
    "tools._release_integrity",
    "fm_collector.win32",
    # 这三个是延迟导入（函数体里 import），PyInstaller 静态分析抓不到。
    # 漏了它打包出来的 exe 会在点「开始针对」时才炸 —— 必须显式列出来。
    "referee_squad",
    "referee_layout",
    "referee_target_hook",
]


def main() -> int:
    try:
        import PyInstaller.__main__
    except ImportError:
        print("[x] 没装 PyInstaller：pip install pyinstaller")
        return 1

    staging = ROOT / "dist.build"
    for path in (ROOT / "build", staging):
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)

    rust_dll = ENGINE / "tools" / "fmodd_native_core.dll"
    if not rust_dll.exists():
        rust_dll = ENGINE / "fmodd_native_core.dll"
    if not rust_dll.exists():
        print("[x] 找不到 fmodd_native_core.dll，engine/ 目录不完整？")
        return 1

    arguments = [
        str(ROOT / "launcher_exe.py"),
        "--name", NAME,
        "--onefile",
        "--noconfirm",
        "--clean",
        "--paths", str(ENGINE),
        # PyInstaller 6 要求 --add-data=SOURCE:DEST（等号 + 冒号）。
        # 它自己会跳过盘符里的那个冒号，所以 Windows 路径可以直接写。
        f"--add-data={ROOT / 'web_page.html'}:.",
        f"--add-data={ROOT / 'LICENSE'}:.",
        f"--add-data={ROOT / 'NOTICE.md'}:.",
        f"--add-binary={rust_dll}:tools",
        "--distpath", str(staging),
        "--workpath", str(ROOT / "build"),
        "--specpath", str(ROOT),
    ]
    for module in HIDDEN_IMPORTS:
        arguments += ["--hidden-import", module]

    print("[i] 开始打包…")
    PyInstaller.__main__.run(arguments)

    produced = staging / f"{NAME}.exe"
    if not produced.exists():
        print("[x] 没打出 exe，看上面的 PyInstaller 输出；dist 里的旧文件没有动")
        return 1

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    target = dist / f"{NAME}.exe"
    try:
        shutil.copy2(produced, target)
    except PermissionError:
        # 目标 exe 正在运行，Windows 不让覆盖。新产物换个名字放好，别丢。
        fallback = dist / f"{NAME}-新版本.exe"
        shutil.copy2(produced, fallback)
        print(f"[!] {target.name} 正在运行，没法覆盖。新版本放在：")
        print(f"    {fallback}")
        print("    关掉正在运行的实例后，把这个文件改名覆盖过去即可。")
        return 2
    shutil.rmtree(staging, ignore_errors=True)
    size = target.stat().st_size
    print(f"[ok] 打包完成：{target}（{size:,} 字节）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
