"""给几个 db::TEAM 地址，打印它们在数据库里的名字。

用法：python tests/name_teams.py 0x2132DB32500 0x2132E892DF8
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (str(ROOT), str(ROOT / "engine")):
    if path not in sys.path:
        sys.path.insert(0, path)

from tools.preview_cup_odds import open_supported_reader  # noqa: E402


def main() -> int:
    targets = [int(item, 16) for item in sys.argv[1:]]
    if not targets:
        print("给我几个十六进制地址")
        return 1
    with open_supported_reader() as (_path, _layout, _module, reader):
        for address in targets:
            print(f"\n=== 0x{address:X} ===")
            for kind in ("team", "club"):
                try:
                    data = getattr(reader, kind)(address) or {}
                except Exception as error:  # noqa: BLE001
                    print(f"  {kind}: 读取失败 {error}")
                    continue
                if not data:
                    print(f"  {kind}: 不是这个类型")
                    continue
                keep = {key: value for key, value in data.items()
                        if key in ("name", "short_name", "id", "uid", "nation", "division")}
                print(f"  {kind}: {keep or list(data.items())[:6]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
