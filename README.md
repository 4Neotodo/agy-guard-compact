# agy-guard-compact（Windows 11 插件版）

> **状态：已归档，不再维护。** Antigravity 官方最新更新已覆盖本插件要解决的问题。本仓库仅作为开发成果存档，不建议安装使用。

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
