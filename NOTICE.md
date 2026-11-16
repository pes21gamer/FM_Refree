# NOTICE · 第三方材料说明

本仓库的 `engine/` 目录**不是本项目原创代码**，而是从下面这个上游仓库复制来的：

- 上游：<https://github.com/Kasnm1/football-manager-ODD>
- 快照：commit `cd0b7fb6c886fb1bf831135b4999f1052a5a8e0d`（2026-10-08，「Publish FMODD V2.7.0beta source snapshot」）
- 复制内容：
  - `engine/tools/`（读内存、数据库索引、地址布局等模块）
  - `engine/fm_collector/`（Win32 进程/内存封装）
  - `engine/fmodd_native_core.dll`、`build/cpp_native/fmodd_hook_core.dll`、`build/rust_native/fmodd_native_core.dll`

为什么要带这些文件：本项目的目标是**独立运行**——用户不需要另外安装 FMODD、也不需要拿到 FMODD 源码。引擎和原生库必须随包提供，否则一堆 `ModuleNotFoundError` / `native core is missing`。

边界：

1. 这些文件的权利属于上游作者及其许可条款；本仓库**不因收录而对它们重新授权**（本仓库的 MIT 只覆盖本项目原创代码，见 LICENSE）。
2. 上游仓库当时的公开快照里没有单独的 LICENSE 文件，只带了 `AI_USAGE_NOTICE.txt` / `THIRD_PARTY_NOTICES.md`。如果你要商用或再分发，请先自己核对上游的最新许可与第三方条款。
3. 上游若提出异议，删掉 `engine/` 即可让本仓库只剩原创代码（那样它就不是「单机即用」了，需要自行准备引擎）。
4. 本项目与上游的差别：判罚分支方向反过来（指向目标队），并多了「对手全免」的第三档、入口占用解除、网页界面与打包脚本。

其它：

- 本项目不包含任何游戏本体文件、不使用任何 API Key、不联网。
- 单机自娱用；联机/对战属于作弊。
