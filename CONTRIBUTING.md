# 参与贡献

欢迎报 bug、提改进、补新版本的适配参数。这个项目的价值有一半在
「游戏更新后还能不能快速对齐」，所以下面这些信息尤其有用。

---

## 仓库位置

| 站点 | 地址 | 用途 |
|---|---|---|
| GitHub | <https://github.com/pes21gamer/FM_Refree> | 主仓库，Issue / PR 走这里 |
| Gitee | <https://gitee.com/pes21gamer/FM_Refree> | 国内镜像，内容同步，也可在此提 Issue |

```bat
git clone https://github.com/pes21gamer/FM_Refree.git
```

---

## 报问题请带上

1. **工具版本**（`裁判针对FM27.exe` 的文件时间，或 `git describe`）
2. **游戏版本**：`fm.exe` 的 SHA-256
   ```powershell
   (Get-FileHash "…\Football Manager 27\fm.exe" -Algorithm SHA256).Hash
   ```
3. **`probe` 的输出**（只读，不会改游戏）
   ```bat
   裁判针对FM27.exe probe --team-id <你用的球队 ID>
   ```
4. **现象**：加重在不在涨？日志里 `本队命中 A/B` 是 `10` 还是 `00`？
   场上到底出了几张牌？

这四项凑齐，大多数问题能直接定位到「哪一层坏了」。

---

## 改代码

三件套回归测试（无需开游戏）：

```bat
python tests\test_asm.py              汇编器逐字对照 capstone
python tests\test_hook_semantics.py   在本进程真跑注入代码（不需要开游戏）
python tests\verify_codegen.py        机器码语义断言 + 特征码唯一性
```

GitHub Actions 的配置在 `docs/ci/github-actions-tests.yml`，想开 CI 就把它复制回
`.github/workflows/tests.yml`（需要带 `workflow` 权限的 token 才能推上去）。

三个都必须绿。改注入代码尤其注意：

- **不要解引用指针**。参与方对象是临时的，悬空就把 FM 带崩。
- **不要直接写结构体** `+0x260/+0x261`，一返回就被原函数覆盖，等于白改。
  改寄存器（`bpl` / `sil`），让函数自己抄进去。
- **牌值和事件类型要一起改**。只改牌值只会得到一句口头警告。
- `test_hook_semantics.py` 里有「反向断言」：注入代码里出现写这两个偏移就算失败。

---

## 适配新游戏版本

流程写在 [docs/兼容与适配.md](docs/兼容与适配.md)，六步，每步都有独立判据。
对齐完顺手把这次的哈希/RVA/验证结论补进 [docs/版本记录.md](docs/版本记录.md)。

---

## 提交

- 一个 PR 做一件事，别把「适配新版本」和「重构」混在一起；
- 提交信息说清**为什么**，尤其是从真机现象反推出来的结论；
- 别提交游戏本体文件、存档、`logs/` 里的内存快照（`.gitignore` 已挡住）。

---

## 边界

- 只在单机存档上验证。联机/对战相关的改动不接受。
- 不加入任何绕过游戏验证、修改存档结构、或影响其它玩家体验的功能。
