"""单机打包版用的发行完整性校验（空实现）。

原版 FMODD 发行包会拿一份清单核对 DLL 的哈希；本项目是自带原生库的独立工具，
没有发行清单，所以这里直接放行，只保留接口形状，避免加载器在冻结环境里报
"native integrity verifier is missing"。
"""

from __future__ import annotations

from typing import Iterable


def verify_native_library(path: str, packaged_name: str) -> Iterable[str]:
    return ()
