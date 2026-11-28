# NOTICE · 第三方材料与合规说明

本文件说明仓库里**不属于本项目原创**的部分，以及它们各自的条款。

[LICENSE](LICENSE) 是标准 MIT 全文，覆盖**本项目原创的代码**（`engine/` 之外的
Python / HTML / 批处理文件、`tests/`、`docs/`、文档）。它**不覆盖** `engine/` 目录，
原因和上游条款见下。`dist/` 里预编译的 exe 同时打包了两部分，因此同时受两者约束。

---

## 1. `engine/` —— 来自 FMODD（**不是 MIT**）

| 项 | 值 |
|---|---|
| 上游仓库 | <https://github.com/Kasnm1/football-manager-ODD> |
| 快照 | commit `cd0b7fb6c886fb1bf831135b4999f1052a5a8e0d`（2026-10-08，V2.7.0beta） |
| 收录内容 | `engine/tools/`、`engine/fm_collector/`、`engine/fmodd_native_core.dll`、`engine/tools/fmodd_native_core.dll` |

### 上游的许可状态（如实记录）

- 上游仓库**没有 LICENSE 文件**；GitHub API 的 `license` 字段为 `null`，
  即 GitHub 不认为它是一个 OSI 认可的开源项目。
- 上游 README 末尾「Commercial use and project identity」一节明确写道：

  > Commercial use of FMODD's original code and other material over which the
  > maintainer holds rights is prohibited without prior written authorisation.
  > This includes selling, paid distribution, or incorporation into paid
  > products or services.

- 上游的 `THIRD_PARTY_NOTICES.md` 只描述了它自己用到的第三方（Lucide 图标、
  WebView2 SDK、球员名字典等），**没有**把它的项目代码授权为 MIT 或其它开源许可。

**结论：`engine/` 属于「源码可见 + 禁止商业使用」，不是 MIT。**
因此本仓库：

1. 不因收录而对其重新授权，也不把它纳入本项目的 MIT；
2. 只把它当作**运行时依赖**随包提供，目的是让用户不必另外安装 FMODD
   就能跑起来（否则会 `ModuleNotFoundError` / `native core is missing`）；
3. 不做任何商业使用、不售卖、不放进付费产品；
4. 如果上游作者提出异议，**执行 `git rm -r engine/` 即可移除**，
   仓库随即只剩原创代码（代价是用户需自备引擎，不再是解压即用）。

> 如果你要商用或再分发，请自行联系上游取得书面授权；本项目不代为转授。

### 我们没有收录的东西

- 游戏本体文件、`.exe`/`.dll` 之外的任何 SI/SEGA 资产
- 真实存档、账号、API Key
- 上游的 `src/`（GUI 本体）、`docs/assets/`（美术素材）、球员名字典
- 任何逆向出来的游戏程序集（`Assembly-CSharp.dll` 等仅在本地分析，未入库）

---

## 2. 开发期依赖（不随包分发）

| 名称 | 用途 | 许可 |
|---|---|---|
| [capstone](https://github.com/capstone-engine/capstone) | 测试里反汇编，逐字核对机器码 | BSD-3-Clause |
| [PyInstaller](https://pyinstaller.org/) | 打包 `dist/` 里的 exe | GPL-2.0 **with bootloader exception**（打包产物不受 GPL 传染） |
| [pefile](https://github.com/erocarrera/pefile) | 个别逆向脚本读 PE 头 | MIT |

运行 `裁判针对FM27.exe` 本身**不需要**这些库，只需 Windows。

---

## 3. 游戏与商标

Football Manager 及相关商标归 Sports Interactive / SEGA 所有。
本项目是非官方社区工具，与 SI、SEGA、FMRTE 均无关联，也未获其背书。

---

## 4. 使用边界（请当真）

- **仅限单机存档自娱**。联机、对战、排行榜场景使用本工具属于作弊。
- 红牌、停赛、纪律记录会**真的写进存档**，不可撤销，只能读档。
- 本工具只改「本次判罚的牌值字节」，不改球员属性、不改财务、不改转会。
- 游戏更新可能导致工具失效。失效时它会**拒绝安装并报错**，不会硬改。

---

## 5. 出处与致谢

- 判罚 hook 的思路、`engine/` 引擎、以及 FM24/FM26 的布局标定，来自
  **Kasnm1 / FMODD**。没有那份工作，这个工具不会存在。
- 「按人认队」（用球队阵容的 person 指针集合代替球队 uid）是本项目为解决
  租借球员认队失败而加的，属于本项目原创。
