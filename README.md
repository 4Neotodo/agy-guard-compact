# agy-guard-compact（Windows 11 插件版 · 开源工程参考）

[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)](LICENSE)
[![Platform: Windows 11](https://img.shields.io/badge/Platform-Windows%2011-0078D4?style=flat-square)](#环境要求)
[![Python: 3.12 | 3.13](https://img.shields.io/badge/Python-3.12%20%7C%203.13-3776AB?style=flat-square)](#环境要求)
[![Tests: 200 Passed](https://img.shields.io/badge/Unit%20Tests-200%20passed-22C55E?style=flat-square)](docs/VERIFICATION_REPORT.md)

> ### 📌 官方版本演进声明与项目参考定位（阅读必看）
>
> **1. 核心痛点已被官方近期更新原生覆盖（日常生产无需安装本插件）：**  
> 本项目立项于 Google Antigravity 向 Windows 11 原生安全隔离与上下文管控快速演进的过渡期（Fork 自 [`vittoriocompagno/antigravity-kit`](https://github.com/vittoriocompagno/antigravity-kit) 并面向纯 Windows 11 + PowerShell + [`agy-fast`](https://github.com/INK-Q/agy-fast) 协同场景彻底重写）。经核对 Antigravity 官方最新发行说明（**Antigravity Desktop `v2.38–v2.40`** 与 **Antigravity CLI `v1.5.15–v1.5.30`**），本插件最初针对的问题绝大多数**已由官方底层原生机制解决**：
> - **敏感文件保护与越界写入/删除隔离**：官方在 `Request Review`（默认）与 `Auto` 模式下默认启用 **Windows 11 原生 AppContainer 进程安全终端沙盒**，在操作系统内核句柄层直接屏蔽 `.env`、`~/.ssh`、`~/.git-credentials` 与用户配置目录，并禁止工作区外写入，比用户态静态词法解析更彻底且无法通过脚本变量混淆绕过；
> - **Windows PowerShell / CMD 细粒度命令管控**：官方统一权限引擎（`v2.33.0+`）已原生支持 Windows 壳层全行精确匹配与 `command(regex:...)` 的 `Deny > Ask > Allow` 规则；
> - **自定义自动压缩水位与可视化提示**：官方 CLI `v1.5.15+` 已提供 `AGY_CLI_AUTO_COMPACT_OVERRIDE` 环境变量原生控制自动压缩天花板，Desktop `v2.38.0+` 与 CLI `v1.5.30+` 亦内置了实时上下文与配额百分比指示器。
>
> **2. 本仓库的当前开源价值（仅供类似工程问题参考）：**  
> 本仓库作为完整的 **MIT 开源开发者工程成果与参考实现** 公开保留（附完整架构方案 [`docs/DEVELOPMENT_PLAN.md`](docs/DEVELOPMENT_PLAN.md)、分支协作规范 [`docs/BRANCH_TASK_RULES.md`](docs/BRANCH_TASK_RULES.md)、6 轮异构多 Agent 对抗验收报告 [`docs/VERIFICATION_REPORT.md`](docs/VERIFICATION_REPORT.md) 及 **200 项零第三方依赖隔离单元测试**），适合在以下类似工程场景中查阅复用：
> - **Antigravity 插件“零上下文占用 + 严格 Fail-Open”Hook 范式**：`PreToolUse` 0 字节放行契约、`Stop` `{}` 兜底契约、`~11 ms` 进程内热路径懒加载（零 `json`/`re`/`pathlib`/`logging` 顶层导入）；
> - **跨壳层与第三方批处理 MCP 的多层命令静态提取**：统一解包 PowerShell（含 `-EncodedCommand`、调用符 `&`、作用域变量回代）、`cmd.exe`、POSIX `sh` 以及 `agy-fast` 的急加载/懒加载/CLI 批处理载荷，并配合组件级安全根与网络映射盘（`DRIVE_REMOTE`）零 I/O 排除；
> - **Windows 纯标准库跨进程状态协调**：基于 `msvcrt.locking` 的跨进程锁、带 `os.fsync` 错误传播的原子状态持久化、“最多一次（At-Most-Once）”ACP 发送门控与非管理员 Windows 计划任务归属校验。

`agy-guard-compact` 是面向 **Windows 11 + Antigravity 桌面端 2.0 / `agy` CLI** 的轻量原生插件，基于上游 `vittoriocompagno/antigravity-kit` 改造，专注提供两项能力：

1. **模块 A（PreToolUse 确定性安全护栏）**：拦截危险递归删除、读取机密文件、格式化磁盘等高危操作，并对强推 `git push`、破坏性 `git`/`SQL`/`docker` 及不可解析删除目标触发 `force_ask` 人工确认；原生覆盖 `run_command` 与 `agy-fast` 的 `run_checks`/`apply_edits`（含直接调用、惰性 `call_mcp_tool` 与 CLI 形态）。
2. **模块 B（双阈值门控自动 `/compact`）**：在回合结束高上下文（默认 `≥ 400,000` tokens）或计划任务闲置巡检（默认 `≥ 150,000` tokens 且闲置 `≥ 15 min`）时，经唯一受控通道 **ACP**（`agy acp`）触发原生 `CHECKPOINT` 压缩。

### 零上下文占用硬约束

- 插件目录不包含 `rules/`、`skills/` 或 `mcp_config.json`，不向提示词注入额外上下文。
- `hooks.json` 仅注册 `PreToolUse` 与 `Stop` 两个事件；只读 MCP 工具（如 `batch_search`/`read_slices`/`quick_outline`）不触发 hook。
- **PreToolUse 零字节放行契约**：未命中规则、禁用或发生任何异常时，输出 **0 字节 stdout** 且退出码 `0`；永不输出 `{}`、`"allow"`、`overwrite`、`permissionOverrides` 或 `injectSteps`（避免桌面端将 `{}` 误判为拒绝或绕过宿主审批）。
- **Stop 兜底契约**：永远只输出 `{}`（不含 `decision`），不阻断回合结束。
- 命中护栏时的 `reason` 仅包含 `[agy-guard-compact] <规则ID> cmd#<序号>: <固定说明>`（≤ 160 字符），不回显命令原文与敏感键值。

---

## 环境要求

- Windows 11（非管理员用户即可运行）
- Python 3.12 或 3.13（须为正式安装版，例如 `C:\Python313\python.exe` / `pythonw.exe`；计划任务脚本会拒绝 Microsoft Store 的 `WindowsApps` 存根）
- PowerShell 5.1 与/或 PowerShell 7（`pwsh`）
- Antigravity 桌面端 2.0 与/或 `agy` CLI（通常位于 `%LOCALAPPDATA%\agy\bin\agy.exe`）

---

## 安装指南

> 本仓库不提供自动安装脚本，也不主动改动 `%USERPROFILE%\.gemini\config\plugins`。请由用户自行复制或以目录 Junction 链接安装。

1. 将本仓库目录放置到 Antigravity 插件目录（二选一）：
   - **复制安装**：将整个 `agy-guard-compact` 目录复制到 `%USERPROFILE%\.gemini\config\plugins\agy-guard-compact`。
   - **Junction 链接安装（适合本地跟踪更新）**：
     ```powershell
     New-Item -ItemType Junction -Path "$env:USERPROFILE\.gemini\config\plugins\agy-guard-compact" -Target "D:\Projects\agy-guard-compact"
     ```
     > 启用判定（`agc/compact/enabled.py`）使用逻辑规范路径比对（不做 `realpath` 解析），原生兼容目录 Junction。
2. 可先用宿主命令校验插件清单（只读）：
   ```powershell
   & "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate "$env:USERPROFILE\.gemini\config\plugins\agy-guard-compact" --strict
   ```
3. 重启 Antigravity 桌面端 / 重新启动 `agy` CLI，并完成下方的 **人工核验项 M1–M4**。

---

## 成本与计费提示

- 默认立即压缩阈值 `AGC_IMMEDIATE_TOKENS=400000` 已越过部分模型 **200k 长上下文计价分界线**，高上下文回合可能伴随更高的单次消耗或长上下文费率。
- `/compact` 本身同样会发起一次模型压缩请求，消耗对应配额或 token。
- 不同订阅套餐、免费额度与按量 API 计费规则存在显著差异，**请勿将公开 API 价目表直接套用到所有套餐**；请根据自身使用的模型与套餐配额按需调整 `AGC_IMMEDIATE_TOKENS`（例如下调至 `180000`）与 `AGC_IDLE_TOKENS`。

---

## 护栏规则摘要（模块 A）

| 决策 | 规则 ID | 说明 |
|---|---|---|
| `deny` | `D-CRIT` | 递归删除命中系统/用户关键路径（盘符根、`C:\Users`、`%USERPROFILE%`、`%APPDATA%`、`%LOCALAPPDATA%`、`C:\Windows\**`、`C:\Program Files*\**`、`C:\ProgramData\**`、`~/.gemini/**`、`~/.ssh/**`、`~/.claude/**`、`~/.codex/**`） |
| `deny` | `D-OUT` | 递归删除（PS `-Recurse` 不要求 `-Force`、cmd `rd/del/erase /s`、POSIX `rm -r`、`robocopy /MIR|/PURGE`、内联解释器删除）目标落在安全根之外，含静前缀已外逃通配符（如 `C:\Data\*`）与本地 Junction 外逃 |
| `deny` | `D-SECRET` | 读取器命令读取 `.env`/`.env.*`（排除 `.example/.sample/.template/.schema/.dist`）、私钥、凭据文件、`~/.gemini/antigravity/daemon/hub_*.json` 等机密文件（逐目标独立判定） |
| `deny` | `D-DISK` | `Format-Volume`、`Clear-Disk`、`Initialize-Disk`、`format X:`、`diskpart` |
| `force_ask` | `A-UNRES` | 递归删除目标不可解析（未展开变量、`$(...)`、管道输入、splatting、`cd` 后相对路径、驱动器相对路径 `C:foo`、设备路径 `\\.\` / `\\?\GLOBALROOT`、缺失基准 cwd 或嵌套超限） |
| `force_ask` | `A-ROOT` | 递归删除目标为授权安全根自身或其 `.git` 子树 |
| `force_ask` | `A-UNCHK` | 已识别为执行型工具调用但超出深度/条数/长度上限无法完整检查，或 `-EncodedCommand` 解码失败 |
| `force_ask` | `A-PUSHF` | `git push` 含 `--force`/`-f`/`--force-with-lease`/`--force-if-includes`/`+refspec`/`--mirror`/`--delete`/`-d`/`:branch` |
| `force_ask` | `A-PUSHM` | `git push` 目标 refspec 目的端精确为 `main` 或 `master`（`feat/main-fix` 不命中） |
| `force_ask` | `A-GITD` | `git reset --hard`、`git clean -f`（含 `-fd`/`-xdf`）、`git checkout -- .` / `git restore .` |
| `force_ask` | `A-SQL` | 在数据库执行器（`psql`/`mysql`/`sqlite3`/`sqlcmd`/`duckdb`/`mongosh`/`clickhouse`/`Invoke-Sqlcmd`）上下文中执行 `DROP DATABASE|SCHEMA|TABLE` 或 `TRUNCATE` |
| `force_ask` | `A-DOCK` | `docker system prune`、`docker volume prune|rm`、`docker compose down -v|--volumes` |

> **安全根隔离原则**：模型传入的 `Cwd`/`cwd` 仅用于将相对路径解析为绝对路径，**永不**加入授权安全根；授权安全根仅来自宿主可信字段 `workspacePaths[*]`（为空时回落事件 `cwd`）、`%TEMP%`/`%TMP%`、`%USERPROFILE%\.gemini\antigravity\scratch` 与 `AGC_EXTRA_SAFE_ROOTS`，并自动剔除盘符根或关键路径祖先等过宽根。

---

## 自动压缩通道矩阵与核验步骤（模块 B）

### 通道定位（如实声明）

- 唯一实现的自动压缩通道为 **ACP**（`agy.exe acp --stdio --gemini-dir <g> --app-data-dir <dir>`）。
- **不实现 `agentapi` 通道**（桌面端 `agentapi --as-user` 仅限 sidecar，本插件绝不伪造 `ANTIGRAVITY_SOURCE_METADATA`）。
- **禁止调用 `agy conversations compact`**（该命令为磁盘瘦身，非上下文 `CHECKPOINT` 压缩）。
- **出厂默认所有存储均处于 `pending_manual`（未启用）**：未完成人工核验 M1 并显式启用前，模块 B 仅记录状态与日志，不会对任何真实会话发送 `/compact`。

| 存储目录（`app_data_dir`） | 来源宿主 | 出厂状态 | 核验后可用性 |
|---|---|---|---|
| `antigravity-cli` | `agy` CLI | `pending_manual` | 经 **M1(a)** 核验后可全自动 ACP 压缩 |
| `antigravity` | Antigravity 桌面端 2.0 | `pending_manual` | 取决于 **M1(b)** 实机核验（桌面 LS 运行时 `agy acp --app-data-dir antigravity` 是否安全加载且无冲突）；未核验前仅记录不动作 |
| `antigravity-ide` | Antigravity IDE | `pending_manual` | 须单独完成 M1 核验后启用 |
| 自定义存储（如 Orca `agy-sessions\<hash>`） | 第三方/隔离会话 | `none`（不自动压缩） | 不在标准 `<gemini>\<appDir>\brain\...` 结构下，自动跳过 |

### 核验与启用步骤（M1 → `Set-AgcChannel.ps1`）

1. 先创建一个**一次性低上下文测试会话**，获取其会话 ID（`<cid>`）及所属目录（如 `antigravity-cli`）。
2. 记录该会话在手动 `/compact` 之前的基线 `step_index`：
   ```powershell
   .\scripts\Set-AgcChannel.ps1 -RecordBaseline -AppDir antigravity-cli -Cid <cid>
   ```
3. 手动执行 M1 验证（对该一次性会话经 ACP 触发 `/compact`，确认在 `transcript.jsonl` 中产生新的结构化 `CHECKPOINT` 且没有多余的普通模型回复或工具调用）。
4. 运行启用脚本（脚本通过 `agc/compact/admin.py` 复核增量步骤、在文件锁保护下原子写入 `%LOCALAPPDATA%\agy-guard-compact\channels.json`，并绑定当前 `agy` / 桌面 LS 版本）：
   ```powershell
   # 先用 -WhatIf 预览
   .\scripts\Set-AgcChannel.ps1 -Enable -AppDir antigravity-cli -VerifiedConversation <cid> -WhatIf

   # 确认后写入启用记录
   .\scripts\Set-AgcChannel.ps1 -Enable -AppDir antigravity-cli -VerifiedConversation <cid>
   ```
5. **升级失效与事故保护**：
   - 当 `agy --version` 或桌面 LS 版本与 `channels.json` 中核验版本不一致时，通道自动失效并回到 `pending_manual`，需重新核验。
   - 若在 `session/prompt` 发出后发生断流、超时或检测到非白名单增量步骤（如出现普通 `PLANNER_RESPONSE` 或工具调用），状态会被永久记为 `unresolved` 并**立即停用该通道**。待人工核查完会话后，再执行恢复：
     ```powershell
     .\scripts\Set-AgcChannel.ps1 -Resolve <cid> -AppDir antigravity-cli -ReEnableHealth
     ```
   - 若 `state.json` 发生结构或字段损坏（`StateCorruptError`），所有通道会被立即停用并拒绝静默重建。人工确认后可使用 `-ResetCorrupt` 执行受控重置：
     ```powershell
     .\scripts\Set-AgcChannel.ps1 -ResetCorrupt
     ```
     > **重要**：`-ResetCorrupt` 会先为损坏的 `state.json` 创建备份文件，随后重置状态并**清空既有去重与冷却历史**，且操作完成后**通道仍保持禁用状态**（不会自动恢复启用）；重置后必须重新执行完整的 M1 基线核验流程（`-RecordBaseline` → 手动 M1 → `-Enable`）方可重新启用通道。
   - 如需临时停用某个存储的自动压缩：
     ```powershell
     .\scripts\Set-AgcChannel.ps1 -Disable -AppDir antigravity-cli
     ```

### 计划任务注册与只读诊断

计划任务注册在用户根路径 `\` 下，名称固定为 `agy-guard-compact-IdleScan`，描述字段带插件标记 `agy-guard-compact:v1:<PluginRoot>`；若存在同名但非本插件创建的任务，脚本会拒绝覆盖并退出非零。

```powershell
# 1. 只读预览计划任务配置（零系统变更）
.\scripts\Register-AgcIdleTask.ps1 -DryRun

# 2. 真实注册（每 5 分钟运行一次闲置巡检，仅在完成 M3 核验意图后执行）
.\scripts\Register-AgcIdleTask.ps1 -IntervalMinutes 5

# 3. 严格只读诊断（查看 Python、agy 版本、启用状态、任务状态、通道记录、待核验数、日志末 20 行）
.\scripts\Get-AgcStatus.ps1
```

---

## 配置项与持久化

> **重要**：Antigravity 桌面端、CLI 与 Windows 计划任务**不会继承你在临时 PowerShell 终端中设置的 `$env:AGC_*`**。如需长期生效，必须写入**用户级环境变量**并重启宿主，或使用计划任务脚本参数。

### 持久化示例（由用户按需自行执行）

```powershell
# 写入用户级环境变量（新启动的宿主与计划任务可读取）
[Environment]::SetEnvironmentVariable('AGC_IMMEDIATE_TOKENS', '400000', 'User')
[Environment]::SetEnvironmentVariable('AGC_IDLE_TOKENS', '150000', 'User')

# 清除某项用户级环境变量
[Environment]::SetEnvironmentVariable('AGC_DEBUG_PAYLOAD_LOG', $null, 'User')
```

### 全部环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `AGC_IMMEDIATE_TOKENS` | `400000` | Stop hook 立即压缩阈值（设为 `0` 同时关闭 Stop 触发与 scan 兜底分支） |
| `AGC_IDLE_TOKENS` | `150000` | 闲置巡检压缩阈值（设为 `0` 关闭闲置分支） |
| `AGC_IDLE_MIN_SEC` | `900` | 闲置巡检最小闲置时长（秒，默认 15 分钟） |
| `AGC_IDLE_MAX_SEC` | `0` | 闲置巡检最大闲置时长（秒；`0` 表示不限，可设上限跳过陈旧会话） |
| `AGC_STOP_DELAY_SEC` | `3` | Stop hook 后台 worker 启动后的延迟复核秒数 |
| `AGC_JOB_TTL_SEC` | `600` | Stop job 文件有效期（秒）；巡检兜底仅接管未过期的有效 job |
| `AGC_VERIFY_STABLE_SEC` | `5` | ACP 返回后观察 transcript 增量无变化的稳定窗口（秒） |
| `AGC_COOLDOWN_SEC` | `1800` | 同一会话两次压缩尝试的最小冷却间隔（秒，默认 30 分钟） |
| `AGC_COMPACT_TIMEOUT_SEC` | `240` | 单次 ACP 压缩全程单调时钟超时（秒） |
| `AGC_VERIFY_TIMEOUT_SEC` | `120` | 压缩后验轮询超时（秒） |
| `AGC_GEMINI_DIR` | `%USERPROFILE%\.gemini` | Antigravity 配置与存储根目录 |
| `AGC_STATE_DIR` | `%LOCALAPPDATA%\agy-guard-compact` | 插件状态目录（存放 `state.json`、`channels.json`、`jobs\`、`logs\`） |
| `AGC_AGY_BIN` | 自动发现 | 显式指定 `agy.exe` 路径（未设时按 `PATH` → `%LOCALAPPDATA%\agy\bin\agy.exe` 发现） |
| `AGC_EXTRA_SAFE_ROOTS` | 空 | 附加授权安全根（以 `;` 分隔；盘符根等过宽路径会被自动剔除） |
| `AGC_DISABLE_GUARD` | `0` | 设为 `1` 关闭 PreToolUse 护栏（直接 0 字节放行） |
| `AGC_DISABLE_COMPACT` | `0` | 设为 `1` 关闭模块 B 自动压缩（Stop hook 仍输出 `{}`） |
| `AGC_DEBUG_PAYLOAD_LOG` | 空 | 调试采集日志文件路径；仅记录白名单化的工具名、参数键名与值类型，绝不记录命令或参数值 |
| `AGC_PLUGIN_DIR_NAME` | 插件根目录名 | 覆盖 `config.json` 中 `plugins.<目录名>` 的查找键名 |

> **调试采集 matcher 说明（配合 M2）**：如需在实机核对真实触发的工具名，可临时将 `AGC_DEBUG_PAYLOAD_LOG` 指向本地日志路径（必要时临时将 `hooks.json` 中 PreToolUse 的 `matcher` 改为 `"*"` 采集一次），确认后再恢复精确正则 `run_command|call_mcp_tool|mcp_tool|mcp_.*_(run_checks|apply_edits)` 并清除 `AGC_DEBUG_PAYLOAD_LOG`。

---

## 人工核验项（M1–M4）

自动单元测试均在隔离环境与 Python ACP 测试桩下运行，以下 4 项需用户亲自在真实宿主机环境确认：

| 编号 | 核验内容 |
|---|---|
| **M1** | 使用一次性**低上下文**会话验证：(a) CLI 会话经 ACP `/compact` 产生新的结构化 `CHECKPOINT` 且无多余普通模型回合/工具执行；(b) 桌面 LS 运行时 `agy acp --app-data-dir antigravity` 能否加载桌面会话、是否与 LS 冲突、是否产生 `CHECKPOINT`。确认后用 `Set-AgcChannel.ps1` 按存储启用。 |
| **M2** | 安装后在**桌面端与 CLI 分别**对照“未装插件”基线：普通审批、缓存审批、`deny`、`force_ask` 行为；确认 **0 字节输出既不误拒也不自动授权**；确认 Stop 无续跑、日志频率正常、与 `agy-fast` 共存；可用 `AGC_DEBUG_PAYLOAD_LOG` 核验真实工具名后收窄 matcher。 |
| **M3** | 运行 `Register-AgcIdleTask.ps1` 真实注册计划任务，并观察至少一次 `%LOCALAPPDATA%\agy-guard-compact\logs\agc.log` 巡检日志。 |
| **M4** | 安装到 `%USERPROFILE%\.gemini\config\plugins\agy-guard-compact`（复制或 Junction）并在宿主中确认插件正常启用。 |

---

## 已知缺陷与设计局限（Known Limitations）

尽管本仓库通过了 19 个测试文件共 **200 项隔离单元测试**与 6 轮对抗性代码审查，受限于宿主 Hook 执行模型与用户态静态分析的固有边界，仍存在以下**如实披露的已知缺陷与设计取舍**：

1. **图灵完备脚本的静态分析理论盲区（防误操作，不防蓄意混淆）**
   - 模块 A 基于纯静态词法展开与单层字面量变量回代（覆盖 PowerShell `$local:/$script:/$global:/$private:`、引号/反引号/`^` 转义剥离与 Base64 `-EncodedCommand`），**无法解析运行时动态生成的路径或命令**（例如通过字符串切片/算术运算/反射拼接 `.env` 路径、从外部配置文件动态读入目标、或调用外部 `.py`/`.ps1`/`.mjs` 脚本并在脚本内部读写机密文件）。真正的强安全边界必须依赖操作系统内核级沙盒（如官方 AppContainer 终端沙盒）。
2. **无条件危险词对绊线（`A-TRIP`）的保守误报（有意识的“宁可多问一次”取舍）**
   - 为避免静态解析器陷入无休止的语法边缘军备竞赛，第 6 轮架构收口引入了 4 类无条件危险词对兜底绊线（仅单段纯 `echo`/`Write-Output`/`Write-Host`/`printf` 打印豁免，命中时仅触发 `force_ask` 人工确认，绝不硬拒 `deny`）。这会导致少数包含危险关键词字面量的良性复合命令触发一次确认弹窗，例如：
     - 在 SQL 客户端中查询含 `DROP`/`TRUNCATE` 字面量的纯文本（如 `psql -c "SELECT 'DROP TABLE users'"`，见 66 条日常命令基准中的 `#53`）；
     - 使用 `grep`/`rg` 搜索 `.env` 字面量（如 `grep -F .env README.md`），或在 `git commit -m` / `git log --grep` 参数中同时出现 `git push --force`、`git reset --hard`、`rm -rf` 等词对。
3. **Windows `cmd /s /c` 双进程派生的冷启动固定延迟**
   - 插件热路径自身 Python 导入与判定耗时已压至 `~11–15 ms`（仅加载 31 个内建/标准库模块），但 Antigravity Windows 宿主每次执行 `command` 类型 Hook 均需同步派生 `cmd.exe -> python.exe` 双进程。在 Windows 11 原生宿主机空载基准（G9 `tests/bench_cold_start.py`）下，经 `cmd /s /c` 实测冷启动为 **`p50 ≈ 263.5 ms / p95 ≈ 331.2 ms`**（满足 `≤ 400 ms` CI 硬预算，但高于 `180 ms` 理想软目标；若用户注册表配置了 `HKCU\Software\Microsoft\Command Processor\AutoRun`，每次 `cmd.exe` 启动还会额外叠加 `~80 ms` 宿主开销）。
4. **对宿主非公开内部存储格式的耦合风险**
   - 模块 B 的候选会话筛选与后验增量校验依赖只读解析本地 `conversation_summaries.db`、`brain/<cid>/.system_generated/logs/transcript.jsonl` 与 `annotations/<cid>.pbtxt`。这些属于宿主内部持久化格式而非官方公开契约；一旦未来版本变更表结构或事件字段名，模块 B 将触发 Fail-Safe 自动跳过或将通道置回停用状态（不会损坏用户数据，但需更新解析逻辑）。
5. **桌面端前台活跃存储的并发 ACP 加载限制（出厂默认 `pending_manual`）**
   - 模块 B 严格遵循只走官方 `agy acp --stdio` 通道（绝不伪造内部 `agentapi` sidecar 元数据），且**出厂默认所有存储通道均处于 `pending_manual` 未启用状态**。当 Antigravity 桌面端 Language Server 正在运行时，外部 `agy acp --app-data-dir antigravity` 能否无冲突加载同一桌面存储高度依赖具体宿主版本实现，未经用户按 M1 步骤实机核验并绑定版本号前不会自动执行压缩；此外，位于标准 `<gemini>\<appDir>\brain\...` 之外的第三方自定义隔离会话目录会被自动跳过。
6. **未完成真实宿主机端到端人工核验项（M1–M4）与后台运行前提**
   - 仓库内全部 200 项自动化测试均在 `IsolatedTestCase` 隔离沙盘与 Python ACP 协议测试桩下完成（严禁触碰开发机真实 `~/.gemini` 与真实计划任务），因此 M1–M4 所列的真实宿主端到端联调需由使用者自行验证；同时 Windows 计划任务采用非管理员交互登录态（`Interactive` LogonType），不支持无用户登录的无头服务器后台巡检。

---

## 卸载指南

1. 卸载计划任务（先 `-DryRun` 确认，再执行真实卸载）：
   ```powershell
   .\scripts\Unregister-AgcIdleTask.ps1 -DryRun
   .\scripts\Unregister-AgcIdleTask.ps1
   ```
2. 删除插件目录（若为 Junction 链接，请使用 `Remove-Item` 或 `rmdir` 删除链接本身而不误删源码目录）：
   ```powershell
   # 示例：移除插件目录或 Junction
   cmd /c rmdir "%USERPROFILE%\.gemini\config\plugins\agy-guard-compact"
   ```
3. 按需清理状态与日志目录：
   ```powershell
   Remove-Item -Recurse -Force "$env:LOCALAPPDATA\agy-guard-compact"
   ```
4. 如有持久化过 `AGC_*` 用户环境变量，通过 `[Environment]::SetEnvironmentVariable('<名称>', $null, 'User')` 逐项清除，然后重启 Antigravity 宿主。
