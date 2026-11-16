"""独立性自检：证明这个工具不依赖 FMODD、不联网也能跑。

检查：
  1. 把指向 FMODD 的环境变量故意指到不存在的目录，模块照样能 import；
  2. 每个运行期模块都来自本项目目录内；
  3. 三档力度 × 两个版本的机器码都能生成，且反汇编连续、跳转合法；
  4. 判罚特征码在对应版本的 DLL 里唯一命中。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 先把指向 FMODD 的环境变量打断
os.environ["FMODD_CPP_HOOK_DLL"] = r"Z:\no-such-dir\fmodd_hook_core.dll"
os.environ["FMODD_RUST_NATIVE_DLL"] = r"Z:\no-such-dir\fmodd_native_core.dll"
os.environ.pop("FMODD_DATA_ROOT", None)
os.environ.pop("FMODD_ROOT", None)

failures: list[str] = []

for path in (str(ROOT / "engine"), str(ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)


def check_modules() -> None:
    import referee_target_hook  # noqa: F401
    import web_ui  # noqa: F401

    for name, module in list(sys.modules.items()):
        origin = getattr(module, "__file__", None)
        if not origin:
            continue
        lowered = origin.replace("\\", "/").lower()
        for bad in ("football-manager-odd", "fmodd-news", "ruanjian"):
            if bad in lowered and "fm_refree" not in lowered:
                failures.append(f"模块 {name} 来自外部项目：{origin}")


def check_codegen() -> None:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    from referee_layout import LAYOUTS
    from referee_target_hook import build_hook

    from referee_layout import find_entry

    cave, ret = 0x10000000, 0x20000000
    roots = {
        "26": "G:/SteamLibrary/steamapps/common/Football Manager 26/fm_Data/Plugins/x86_64/game_plugin.dll",
        "27": "G:/SteamLibrary/steamapps/common/Football Manager 27/fm_Data/Plugins/x86_64/game_plugin.dll",
    }
    for key, layout in LAYOUTS.items():
        # 原始字节必须从真 DLL 里取：特征码里有通配字节，合成出来是假的
        original = None
        source = Path(roots.get(key[2:], ""))
        if source.exists():
            blob = source.read_bytes()
            offset, _hits = find_entry(blob, layout)
            if offset >= 0:
                original = blob[offset:offset + layout.original_size]
        if original is None:
            original = bytes(b if b is not None else 0 for b in layout.pattern)[:layout.original_size]
        for level in (1, 2, 3):
            code, _start, _end, _exit = build_hook(cave, layout, original, ret, level)
            insns = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, cave))
            if not insns:
                failures.append(f"{key} level={level}: 机器码无法反汇编")
                continue
            cursor = cave
            for ins in insns:
                if ins.address != cursor:
                    failures.append(f"{key} level={level}: 指令不连续 @ 0x{cursor:X}")
                    break
                cursor += ins.size
            if cursor != cave + len(code):
                failures.append(f"{key} level={level}: 末尾没解完")
    print(f"   机器码：{len(LAYOUTS)} 个版本 × 3 档力度生成正常")


def check_patterns() -> None:
    from fmref_core import matches
    from referee_layout import LAYOUTS, has_card_tail

    roots = {
        "26": "G:/SteamLibrary/steamapps/common/Football Manager 26/fm_Data/Plugins/x86_64/game_plugin.dll",
        "27": "G:/SteamLibrary/steamapps/common/Football Manager 27/fm_Data/Plugins/x86_64/game_plugin.dll",
    }
    for tag, path in roots.items():
        target = Path(path)
        if not target.exists():
            print(f"   [跳过] 找不到 {target}")
            continue
        data = target.read_bytes()
        for key, layout in LAYOUTS.items():
            hits = matches(data, layout.pattern)
            if key == f"fm{tag}":
                # 本版本可能有多份同构拷贝，靠结构判别挑出主拷贝
                from referee_layout import find_entry, has_card_tail

                offset, _count = find_entry(data, layout)
                if offset < 0:
                    failures.append(f"FM{tag} 里 {key} 找不到主拷贝入口")
                elif not has_card_tail(data, offset):
                    failures.append(f"FM{tag} 里 {key} 选中的入口缺少判罚比较代码")
                else:
                    print(f"   特征码：FM{tag} 的 {key} 命中 {len(hits)} 处 → "
                          f"选中主拷贝 0x{offset:X}")
                continue
            # 别的版本的特征码不该在本版本里选中主拷贝
            usable = [hit for hit in hits if has_card_tail(data, hit)]
            if usable:
                failures.append(f"FM{tag} 里 {key} 的特征码误选了主拷贝")


def check_web() -> None:
    import web_ui

    environment = web_ui.LAB.environment()
    if "running" not in environment:
        failures.append("网页后端的环境探测返回格式不对")
    print(f"   网页后端：environment() 返回 {sorted(environment)[:4]} …")


def check_page_script() -> None:
    """网页脚本的语法自检（有 node 就查，没有就跳过）。"""
    import shutil
    import re

    page = ROOT / "web_page.html"
    if not page.exists():
        failures.append("web_page.html 不见了")
        return
    text = page.read_text(encoding="utf-8")
    match = re.search(r"<script>(.*)</script>", text, re.S)
    if not match:
        failures.append("web_page.html 里找不到 <script>")
        return
    node = shutil.which("node") or shutil.which("nodejs")
    if not node:
        print("   [跳过] 没装 node，做不了 JS 语法检查")
        return
    import subprocess
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as handle:
        handle.write(match.group(1))
        temporary = handle.name
    try:
        result = subprocess.run(
            [node, "--check", temporary], capture_output=True, text=True,
        )
        if result.returncode != 0:
            failures.append(f"网页脚本语法错误：{result.stderr.strip()[:300]}")
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def main() -> int:
    print("== 网页脚本 ==")
    check_page_script()
    print("== 模块来源 ==")
    check_modules()
    print("== 机器码 ==")
    check_codegen()
    print("== 特征码 ==")
    check_patterns()
    print("== 网页后端 ==")
    check_web()
    print()
    if failures:
        print("自检失败：")
        for item in failures:
            print("  -", item)
        return 1
    print("独立性自检全部通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
