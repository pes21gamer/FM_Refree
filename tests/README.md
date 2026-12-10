# tests 目录说明

这里混着两类东西，别搞混：

- **回归测试**：改代码后必须全绿，用来防「机器码编错了不崩但算错」这类事故。
- **逆向探针**：一次性脚本，记录了「某个结论是怎么得出来的」。
  换游戏版本重新标定时可以直接复用，平时不用跑。

---

## 回归测试（不需要开游戏）

| 文件 | 作用 |
|---|---|
| `test_asm.py` | 汇编器单元测试。每种指令形式都用 capstone 解回来逐字对照 |
| `test_hook_semantics.py` | **最重要的一个**。在本进程里真跑那段注入代码：伪造事件结构体、伪造栈帧，逐项断言黄/红/免判/认人/计数，共 78 项 |
| `verify_codegen.py` | 机器码语义断言 + 特征码唯一性 + 补丁点前后字节 |

```bat
python tests\test_asm.py
python tests\test_hook_semantics.py
python tests\verify_codegen.py
```

## 真机测试（需要开着 FM，并且在一场比赛里）

| 文件 | 作用 |
|---|---|
| `verify_install_cycle.py` | 装 → 入口占用防护 → 卸，核对 20 字节还原 |
| `verify_restore.py` | 只验证「卸干净」这件事 |
| `live_smoke.py` | 走正式代码路径装 → 观测 → 卸 |
| `live_diagnostic.py` | 只读诊断，不改任何判罚 |
| `inject_smoke.py` | 一条命令跑完「装 → 切力度 → 卸」，并核对入口字节装前/装后/卸后 |

## 换游戏版本时用

| 文件 | 作用 |
|---|---|
| `vtable_rescan.py` | 反查 `team / national_team / club / competition / nation` 五个 vtable RVA 与当前日期全局，直接打印可粘贴的 `*_vtable_rva=` 行 |

## 只读验证（需要游戏，但不改内存）

| 文件 | 作用 |
|---|---|
| `verify_squad_set.py` | 核对「本场 52 个 MATCH_PLAYER 是否 26+26 分主客」 |
| `match_anchor.py` | 比赛侧的 person 与球队阵容侧的 person 是否同一对象 |
| `probe_team.py` / `probe_live.py` | 球队、进程布局的即席探测 |
| `who.py` / `who_is_team.py` | 反查某个地址是哪个队 / 哪个球员 |

---

## 逆向探针（按前缀找用途）

| 前缀 | 用途 |
|---|---|
| `find_*` | 按特征在堆里找对象（找球队、找比赛、找 person、找字段） |
| `dump_*` | 反汇编与导出（`dump_main_fn.py` 用来标定栈参数） |
| `probe_*` | 只读探测：入口字节、上下文、异常注入点、`CONTEXT.Rip` 实测 |
| `mp_*` / `ap_*` | `MATCH_PLAYER` / `ACTUAL_PLAYER` 的字段标定（主客分离、阵营号、牌字段） |
| `ref260_*` | 扫 `+0x260` 的读者/写者（注意 `modrm mod=10` 精确匹配，别被 `mov eax,0x260` 骗了） |
| `heap_*` / `state_*` / `obj_diff` / `triple_diff` | 内存快照差分（找「犯规前后哪个字节变了」） |
| `rtti_*` / `class_probe.py` | 按 vtable / RTTI 给对象归类 |
| `il2cpp_*` | 自写的 metadata v39 解析探索。**已被 Il2CppDumper-Pro 取代**，留作参考 |

这类脚本里有些需要先有内存快照（`logs\` 下，未入库），有些需要游戏正跑在比赛里，
跑之前看一眼文件头部的注释。
