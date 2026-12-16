# 裁判针对某队 · Football Manager 27

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](#兼容性)
[![Release](https://img.shields.io/github/v/release/pes21gamer/FM_Refree?label=release)](https://github.com/pes21gamer/FM_Refree/releases)
[![Gitee](https://img.shields.io/badge/Gitee-%E9%95%9C%E5%83%8F-c71d23.svg)](https://gitee.com/pes21gamer/FM_Refree)

让裁判在一场比赛里**专门盯住你指定的那支球队**。

判罚逻辑用热补丁（code cave + hook）实现，只活在这场比赛的进程里：点「停止并恢复」或关掉程序，原始代码逐字节还回去。

> ⚠️ **只适合单机存档自娱。** 红牌、停赛会真的写进存档，想反悔只能读档。
> 联机 / 对战用它就是作弊，别用。

---

## 目录

- [功能](#功能)
- [下载与安装](#下载与安装)
- [怎么用](#怎么用)
- [界面上那些数字怎么读](#界面上那些数字怎么读)
- [容易踩的坑](#容易踩的坑)
- [常见问题](#常见问题)
- [它到底改了什么](#它到底改了什么)
- [兼容性](#兼容性)
- [自己编译](#自己编译)
- [许可与第三方](#许可与第三方)

---

## 功能

| 力度 | 名字 | 效果 |
|---|---|---|
| 1 | 温和 | 目标队每次犯规**至少一张黄**；已经有牌就不再动（两张自然变红） |
| 2 | 标准 | 目标队**从重**：已有牌的直接红，没牌的先给黄 |
| 3 | 最狠 | 目标队一犯规**直接红** |

三档都附带同一个效果：**对手对目标队的犯规会被抹成「不判」**。

- 只改「这一次判罚」的牌值，不碰球员属性、不改财务、不动转会。
- **力度可以在比赛中途切**：点另一张卡片立刻生效，不用停、不用重开。
  想「上半场看黄、中场切红」，中场休息点一下第三张卡片就行。

---

## 下载与安装

### 方式 A：直接下 exe（推荐，不用装 Python）

到 **Releases** 页面下载最新版的 `FM_Refree_vX.Y_win64.exe`（单文件，约 11 MB）：

| 站点 | 下载页 |
|---|---|
| GitHub | <https://github.com/pes21gamer/FM_Refree/releases/latest> |
| Gitee（国内通常更快） | <https://gitee.com/pes21gamer/FM_Refree/releases> |

- 免安装，放到任何目录都能跑，不联网、不写注册表；
- 文件名只是个壳，下载后改成 `裁判针对FM27.exe` 或者随便什么名字都不影响运行；
- 只支持 **Windows**；
- 第一次运行如果被 SmartScreen 拦，点「更多信息 → 仍要运行」——
  它是个未签名的自解压程序，没有数字签名。

### 方式 B：从源码跑

需要 Windows + Python 3.10+。运行时**没有任何第三方依赖**（纯标准库）。

```bat
python web_ui.py            :: 起网页版，默认 http://127.0.0.1:7860
python web_ui.py --no-open  :: 不自动开浏览器
```

---

## 怎么用

1. **打开 FM，读一个单机存档，进入一场比赛**
   日程界面、转会界面装不上——那时候判罚代码还没跑起来。
2. 双击 `裁判针对FM27.exe`
   黑窗口起来 → 浏览器自动打开 `http://127.0.0.1:7860`
3. 填「目标球队 ID」（例如 `679` = 曼城）→ 点 **查一下**
   确认队名对不对；日志里会一起打出「按人认队 N 名球员」。
   **N 是 0 就说明没认到人，装了也没用。**
4. 选力度 → 点 **开始针对**。开球。
5. 想改力度，直接点另一张卡片，**比赛中立刻生效**。
6. 点 **停止并恢复**，或直接关掉黑窗口，hook 自动卸载。

换端口：`裁判针对FM27.exe --port 7861`。

命令行也行（适合想看日志的人）：

```bat
裁判针对FM27.exe probe  --team-id 679                只读检查，什么都不改
裁判针对FM27.exe on     --team-id 679 --level 3      装上并监视，Ctrl+C 结束
裁判针对FM27.exe on     --team-id 679 --diagnose     只观测、不改判罚（排错用）
裁判针对FM27.exe status                              看有没有残留
裁判针对FM27.exe off                                 收拾残留
```

---

## 界面上那些数字怎么读

网页上有四个计数：

| 字段 | 含义 |
|---|---|
| **判罚事件（去重）** | 这段时间里引擎判了多少次（同一个 sequence 只算一次） |
| **加重判罚** | 因为目标队犯规而被改写的次数 |
| **免判** | 因为「对手对目标队犯规」而被抹掉的次数 |
| **判罚函数调用** | 判罚函数被调用的原始次数。一次犯规会被调多次，所以它总是远大于前三个 |

用命令行跑（`on`）时还会多一行 **`本队命中 A/B`**：
`10` = A 侧在名单里，`01` = B 侧在名单里，`00` = 这次判罚与目标队无关。
判断「认人有没有生效」就看这个，比看牌数可靠。

判罚事件表里那几列的坑：

- **`改判为 255`** 不是乱写。255 是内部哨兵，意思是「把这次判罚清成 0」（免判）。
- **`标记：引擎已消费`** 通常是好事：引擎取走这次判罚后把结构体清空了。
  原判「无」→ 事后「无」，但中间确实写过值。
- **`★写入了红牌★`** 出现在日志行尾，表示这次改写目标是一张红牌。

---

## 容易踩的坑

### 1. 顺序：先读档，再装

读档会重建球员对象，已经注入的 person 指针表全部失效，
表现成「计数在动、牌一张不出」。

```
读档 → 进比赛 → 开始针对 → 开球
```

真读了档：点一次「停止并恢复」，再重新「开始针对」，表会重新解析。

### 2. 换比赛不用重装

person 对象在整局存档里全局唯一，下一场照样命中。

### 3. 这三种情况要重装

- **转会窗关闭 / 赛季切换后**：一队名单变了，26 人集合要重取。
- **游戏更新后**：见[兼容性](#兼容性)。
- **重启过游戏**：进程换了，hook 自然没了。

### 4. 别在联机里用

单机自娱没问题；联机、对战、排行榜属于作弊。

---

## 常见问题

**Q：网页显示「没连上游戏」/「读不到游戏进程」？**
FM 没开，或者还停在日程、转会这类界面——那时 `game_plugin.dll` 的判罚代码还没跑起来。
先开一局、进到比赛里。

**Q：提示「版本不在支持列表里」或「特征码命中 0 处」？**
两种可能：一是游戏更新了（会同时给出 `fm.exe` 的哈希），
二是上一次的 hook 还挂着——挂着时特征码必然 0 命中。
先 `裁判针对FM27.exe off` 再试。真更新了就看 [docs/兼容与适配.md](docs/兼容与适配.md)。

**Q：点了「开始针对」，加重一直是 0？**
比赛还没产生犯规。判罚代码只在犯规瞬间跑，平静的比赛一分钟也不会有一次调用。

**Q：加重在涨，但场上一张牌都没有？**
先看日志里 `本队命中 A/B` 是不是 `00` —— 那是没认到人。
如果命中正常却不出牌，说明事件类型那一环没写进去，去看日志里的 `本次 类型X→Y`。
排查顺序见 [docs/兼容与适配.md](docs/兼容与适配.md) 第 5、6 步。

**Q：会不会把 FM 搞崩？**
有可能，注入代码跑在 FM 主线程里。已经做了三层保护：
注入代码不解引用任何指针、有保护区间、注册了 VEH 异常兜底（踩到非法地址就跳到出口）。
崩溃后用 `裁判针对FM27.exe off` 清理残留再重来。

**Q：红牌真的能出吗？**
牌值 3 + 类型 8 的静态证据齐全，但还没在真机上逐张核对过红牌。
想验的话：上半场用力度 1 确认黄牌正常，中场点第三张卡片切「直接红」，下半场看结果。

**Q：为什么有的牌只有文字播报、没有出牌动画？**
引擎对同一次判罚会反复经过判罚函数，只有其中某一个副本会真正生成比赛事件。
工具目前是「广撒网」，约 15% 的改写能落成牌；这类牌的动画字段是空的，
所以只有文字播报。功能可用，观感上不如引擎自己判的那次。

**Q：改了之后存档会坏吗？**
不会。工具只在内存里改这一次判罚的字节，不碰存档结构。
但牌和停赛的结果会正常写进存档——那是游戏自己的行为。

---

## 它到底改了什么

一句话：在 `game_plugin.dll` 里找到「这次犯规判什么牌」的函数，
把入口改成跳转，跳到自己分配的一小页内存里，在那里：

1. 读两个参与方指针（`r9` / `r14`）；
2. 用 `[参与方+0x28]` 取到人员对象，看它**在不在目标队 26 个球员的指针集合里**；
3. 犯规方是目标队 → 按力度把牌值（`bpl` / `sil`）和**事件类型**（`[rcx+0x262]`）改掉；
4. 被犯规方是目标队 → 把对手这次判罚抹成 0；
5. 都不是 → 原样放行。

关键细节、偏移、为什么这么设计，写在 **[docs/逆向笔记.md](docs/逆向笔记.md)**。

---

## 兼容性

| 工具版本 | 游戏版本 | 状态 |
|---|---|---|
| v1.3 | FM27 · 2026-12-15 补丁 | 已对齐，待真机判罚验证 |
| v1.2 | FM27 · 2026-12-09 补丁 | 支持（旧布局保留） |
| v1.1 | FM27 · 2026-11-27 补丁 | 支持（旧布局保留） |
| v1.0 | FM27 · 2026-11-16 之前 | 支持（旧布局保留） |

**认版本靠两层**：`fm.exe` 的 SHA-256，加上 `game_plugin.dll` 里 21 字节判罚特征码
（必须唯一命中）。两层都对不上就**拒绝安装**，不会硬改。

游戏更新后失效了怎么办 → [docs/兼容与适配.md](docs/兼容与适配.md)。
每次更新的具体参数（哈希、RVA、验证结论）→ [docs/版本记录.md](docs/版本记录.md)。

---

## 自己编译

```bat
pip install -r requirements-dev.txt        :: capstone + pyinstaller + pefile
python tests\test_asm.py                   :: 汇编器逐字对照 capstone
python tests\test_hook_semantics.py        :: 在本进程真跑注入代码，78 项断言
python tests\verify_codegen.py             :: 机器码语义断言 + 特征码唯一性
python build_exe.py                        :: 产出 dist\裁判针对FM27.exe
```

打包是 PyInstaller onefile：`engine\` 进 `--paths`，`web_page.html` / `LICENSE` / `NOTICE.md`
用 `--add-data`，原生库用 `--add-binary`。`build_exe.py` 先打到 `dist.build\`，
成功才覆盖 `dist\`，中途失败不会毁掉上一版 exe。

### 目录

```
fmref_core.py            极小 x86-64 汇编器、AOB 匹配、安全写内存（零原生依赖）
referee_layout.py        FM26 / FM27 判罚代码参数（特征码、偏移、牌值、寄存器）
referee_squad.py         从球队阵容向量解出 person 指针表（按人认队）
referee_target_hook.py   核心：机器码生成、安装、卸载、事件环缓冲
referee_lab.py           命令行入口（probe / on / off / status）
web_ui.py                网页后端（/api/status、lookup、start、stop、level）
web_page.html            网页界面
build_exe.py             打包脚本
tests\                   回归测试 + 逆向探针（分类见 tests\README.md）
engine\                  第三方读内存引擎（FMODD，非 MIT，见 NOTICE.md）
docs\                    逆向笔记、兼容与适配、版本记录
```

---

## 许可与第三方

本项目原创代码采用 **MIT**，见 [LICENSE](LICENSE)。

`engine\` 目录**不是 MIT**：它来自 [Kasnm1/football-manager-ODD](https://github.com/Kasnm1/football-manager-ODD)
（快照 `cd0b7fb`，V2.7.0beta）。上游仓库没有提供开源许可文件，其 README 明确禁止未授权的商业使用。
本仓库只是把它当作运行时依赖随包提供，**不重新授权**、不做商业使用，
上游若提出异议即移除（`git rm -r engine/`）。详见 [NOTICE.md](NOTICE.md)。

Football Manager 及相关商标归 Sports Interactive / SEGA 所有。
本项目是非官方社区工具，与 SI、SEGA、FMRTE 均无关联。

---

## 致谢

- **Kasnm1 / FMODD** —— 判罚 hook 的思路、读内存引擎、FM24/FM26 的布局标定都来自那里。
- capstone / PyInstaller / pefile 的作者与维护者。

---

## English

A small Windows tool that makes the referee **target one specific team** during a
single Football Manager 27 match.

It hot-patches the "what card does this foul get" routine in `game_plugin.dll`
through a code cave, rewrites the card value **and** the event type, and restores
the original bytes byte-for-byte when you stop. Three intensities: yellow at
minimum, red on a second card, or straight red. Fouls committed against the
target team are erased.

The injected code never dereferences a pointer: it compares the participant's
`person` pointer against a set of the target squad's `person` pointers, which is
resolved by a Python thread outside the game thread. A stale temporary object
therefore cannot crash FM.

- Getting started: download the exe from
  [Releases](https://github.com/pes21gamer/FM_Refree/releases), load a save,
  **enter a match**, then run it and pick a team ID. Mirror:
  [Gitee](https://gitee.com/pes21gamer/FM_Refree).
- Single-player only. Using it online is cheating.
- **Licensing:** the original code of this project is MIT. The `engine/`
  directory is third-party material from
  [Kasnm1/football-manager-ODD](https://github.com/Kasnm1/football-manager-ODD)
  and is **not** MIT — see [NOTICE.md](NOTICE.md).
- Reverse-engineering notes (Chinese): [docs/逆向笔记.md](docs/逆向笔记.md).

