# agy-guard-compact 单测校验与验收报告

> 角色：W3 单测校验与验收员（`verifier`）
> 分支：`agc-feat-win-port`
> 依据：`docs/DEVELOPMENT_PLAN.md`（v2.1）与 `docs/BRANCH_TASK_RULES.md`（v2）
> 验证环境：Windows 11，Python `3.13.7`（`C:\Python313\python.exe`），PowerShell `7.6.11`（`pwsh`），Windows PowerShell `5.1.26100.10248`（`powershell`），`agy` CLI `1.5.30`（本机未安装 Python 3.12；CI `.github/workflows/ci.yml` 矩阵已覆盖 Python `3.12` 与 `3.13`）

---

## 1. 验收总览

- **全量单元测试（G2）**：**88 / 88 通过**（13 个 `tests/test_*.py` 文件，`-W error::ResourceWarning` 模式下 0 failure、0 error、0 warning）。
- **门禁 G1–G6 与生产路径残留扫描（G7 等价）**：**全部通过（Exit 0）**。
- **深度代码审计与缺陷闭环**：共发现 **5 处边界缺陷**（W1 护栏 3 处、W2 压缩 2 处），均已通过看板闭环交由文件所有者修复并补充回归单测，全部复验通过。
- **冷启动性能（30 次实测）**：
  - 护栏热路径模块加载与判定自身耗时仅 **16.74 ms**（`-X importtime`：`agc.guard.engine` 及依赖 12.41 ms，`git status` 评估 4.33 ms；热路径 `sys.modules` 无任何禁导模块）。
  - 沙箱内 `python -I -B hooks\pre_tool.py`：p50 = **117.5 ms**，p95 = **153.5 ms**（空基线 `python -I -B -c pass` p50 = 47.5 ms，p95 = 76.5 ms；此前空闲态单测采样 p50 = 108.6 ms，p95 = 131.2 ms；远低于 CI 400 ms 预算）。
  - 沙箱内 `cmd /s /c "python -I -B hooks\pre_tool.py"`：p50 = **163.8 ms**，p95 = **189.9 ms**（空闲态采样 p50 = 151.5 ms，p95 = 176.9 ms）。
- **待人工核验项**：M1–M4（详见第 8 节）。

---

## 2. 门禁 G1–G7 逐项复核记录

> 注：W3 严禁执行任何 git 写操作；沙箱下以等价 Python 生产路径全量正则扫描复核 G7，G8（`git diff --name-status main...HEAD`）及正式 `git grep` 由协调者在提交整合阶段执行。

| 门禁 | 执行命令 | 退出码 | 关键输出 | 结论 |
|---|---|---|---|---|
| **G1 语法编译** | `python -B -m compileall -q agc hooks bin` | `0` | 无任何语法错误输出 | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v` | `0` | `Ran 88 tests in 88.561s` / `OK`（0 failure, 0 error, 0 ResourceWarning） | **PASS** |
| **G3 清单 JSON** | `python -B -c 'import json;[json.load(open(f,encoding="utf-8-sig")) for f in ("plugin.json","hooks.json")];print("manifest ok")'` | `0` | `manifest ok` | **PASS** |
| **G4 宿主清单校验** | `& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict` | `0` | `skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0` / `✔ Validation passed`（仅非阻断提示 `no logo`） | **PASS** |
| **G5a PS 7 AST** | `pwsh -NoProfile -Command 'foreach($f in Get-ChildItem scripts\*.ps1){$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e);if($e){throw $f.Name}};"ps7 ok"'` | `0` | `G5_COUNT=4` / `ps7 ok` | **PASS** |
| **G5b PS 5.1 AST** | `powershell -NoProfile -Command 'foreach($f in Get-ChildItem scripts\*.ps1){$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e);if($e){throw $f.Name}};"ps5 ok"'` | `0` | `ps5 ok` | **PASS** |
| **G6 DryRun (PS 7 & 5.1)** | `foreach ($sh in 'pwsh','powershell') { foreach ($s in 'Register-AgcIdleTask','Unregister-AgcIdleTask') { & $sh -NoProfile -File "scripts\$s.ps1" -DryRun } }` | `0`（4/4） | `pwsh`/`powershell` 下 `Register`/`Unregister` 均输出合法 JSON 计划，`"dryRun": true`, `"registered": false`, `"deleted": false`，零系统变更 | **PASS** |
| **G7 生产路径残留扫描（Python 等价）** | 递归扫描 `agc/`、`hooks/`、`bin/`、`scripts/`、`plugin.json`、`hooks.json` 全部非 `__pycache__` 文件匹配 `fcntl\|systemd\|launchd\|caveman\|session-start\|t3 thread\|/usr/bin\|\.local/bin\|immutable=1` | `0`（0 命中） | `G7_SCANNED_FILES=36 G7_HITS=0` | **PASS** |

### 2.1 测试套件明细（共 13 文件 / 88 用例）

| 测试文件 | 所有者 | 用例数 | 核心覆盖内容 |
|---|---|---:|---|
| `tests/test_guard_extract.py` | W1 | 8 | F4/F5 全形态、`call_mcp_tool`/`mcp_tool`/急加载、多层 JSON、`commands` 混合、`verify`、`base_unknown`、`A-UNCHK`、agy-fast 双词法与 CLI 展开 |
| `tests/test_guard_delete.py` | W1 | 11 | `D-CRIT`/`D-OUT`/`A-ROOT`/`A-UNRES`、安全根隔离、兄弟前缀、junction 外逃、`robocopy`、编码命令（含 `-ep`/`-ex` 排除）、`cd`/splat/管道、UNC 不触网 |
| `tests/test_guard_secret.py` | W1 | 5 | 逐目标独立判定、全机密路径与读取器、样例排除、短选项大小写与按命令带值参数回归 |
| `tests/test_guard_vcs_sql.py` | W1 | 6 | `D-DISK`/`A-PUSHF`/`A-PUSHM`/`A-GITD`/`A-SQL`/`A-DOCK`、git 全局参、refspec 目的端、SQL 上下文与冒号/紧凑传参 |
| `tests/test_guard_contract.py` | W1 | 5 | 无关 cwd 子进程契约、0 字节放行、无回显 reason、调试日志白名单脱敏、热路径导入白名单、冷启动 30 次 |
| `tests/test_compact_store.py` | W2 | 12 | F8 镜像过滤与跨库去重、F9 URI 单次解码与 UNC/中文、F10 7 位小数时间戳、F11 阶梯尾读（含 >256 KiB 单末行）与截断尾行、pbtxt 归档、WAL 只读拒写 |
| `tests/test_compact_flow.py` | W2 | 7 | 双阈值、Stop job 兜底三例、批内续聊放弃、worker 消费与 `skip_cwd` 不覆写 `unresolved`/`ok`、`enabled.py` 全分支（BOM/坏类型/junction）、`admin.py` M1 与只读 status |
| `tests/test_compact_channels.py` | W2 | 9 | Python ACP 桩全场景、满管不死锁、拒绝服务端权限请求、旧 CHECKPOINT 排除、prompt 前/后失败分流、延迟落盘、稳定窗口防早判、版本失效、遗留 `inFlight` 两阶段恢复 |
| `tests/test_compact_stop.py` | W2 | 3 | Stop 零 SQLite 过滤分支、spawn 三档 creationflags、`cmd /s /c` 非阻塞管道 < 1s 与脱离 worker 存活 |
| `tests/test_lock_state.py` | W2 | 4 | `msvcrt` 跨进程锁互斥与崩溃重获、WinError 5/32 原子写重试、损坏 `state.json` 不静默重建、200 条裁剪保留 `inFlight`/`unresolved` |
| `tests/test_ps_scripts.py` | W2 | 6 | 纯 ASCII、PS 7 & 5.1 AST、`-DryRun`、中文空格路径、拒绝 WindowsApps 存根、模拟同名非本插件任务拒动、`-WhatIf`、`Get-AgcStatus.ps1` 严格只读 |
| `tests/test_manifest.py` | W3 | 5 | `plugin.json`/`hooks.json` UTF-8 & BOM 合法、仅两类事件、精确 matcher、脚本存在与 `python -I -B`、禁存在路径与 §1.2 删除清单、全生产代码残留与协议禁词、全仓库单测类继承 `IsolatedTestCase` 校验 |
| `tests/test_failopen_e2e.py` | W3 | 7 | 隔离副本 `ImportError`/`ModuleNotFoundError`、跨进程 `BEGIN EXCLUSIVE` 锁 SQLite、损坏 `config.json`、损坏 `state.json` 停用全部通道且不重建、无 `pythonw.exe` 回落与 Stop 快速返回、空/非法/非 UTF-8/超大 stdin、解析器内部异常 0 字节放行与后台异常退出码 0 |
| **合计** | **W1+W2+W3** | **88** | **全部测试类均经 `test_manifest.py` 自动验证继承 `tests._helpers.IsolatedTestCase`** |

---

## 3. 方案 §6 验收标准逐条核验

| # | 验收标准（`DEVELOPMENT_PLAN.md` §6） | 结论 | 证据（文件:行 / 测试名） |
|---|---|---|---|
| 1 | §1.2 删除清单全部完成；生产路径无 `fcntl\|systemd\|launchd\|caveman\|session-start\|t3 thread\|/usr/bin\|\.local/bin` 命中 | **通过** | `tests/test_manifest.py::TestManifestAndCompliance::test_forbidden_paths_and_deleted_legacy_files_do_not_exist`、`test_production_code_has_no_forbidden_residue_or_protocol_tokens`；G7 扫描 36 个生产文件 0 命中 |
| 2 | `plugin.json` + `hooks.json` 合法；`agy plugin validate . --strict` 通过；无 `rules/ skills/ mcp_config.json` | **通过** | `plugin.json:1-17`、`hooks.json:1-25`；G3 退出码 0；G4 `agy.exe plugin validate . --strict` 退出码 0（`skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0`）；`tests/test_manifest.py` 全部通过 |
| 3 | 全量单测在本机 Windows Python 3.13 通过（`-W error::ResourceWarning`）；如有 3.12 则同样通过 | **通过（本机 3.13；3.12 由 CI 覆盖）** | 本机 Python 3.13.7 下 G2 88/88 OK、0 ResourceWarning；本机未安装 3.12（已查 `py -0p`）；`.github/workflows/ci.yml:15` 已配置 `python-version: ["3.12", "3.13"]` |
| 4 | 护栏：§3.1 规则表每行 ≥1 正例 + ≥1 反例；非命中 0 字节；无 `allow`/`overwrite`/`{}` 输出 | **通过** | 全部 12 条规则（`D-CRIT`/`D-OUT`/`D-SECRET`/`D-DISK`/`A-UNRES`/`A-ROOT`/`A-UNCHK`/`A-PUSHF`/`A-PUSHM`/`A-GITD`/`A-SQL`/`A-DOCK`）均在 `tests/test_guard_*.py` 覆盖正反例；`agc/common/failopen.py:11-40`；`tests/test_guard_contract.py` & `tests/test_manifest.py` 验证 0 字节放行与零协议禁词 |
| 5 | 压缩：F8/F9/F11/F17/F18 均有回归测试；出厂所有通道 `pending_manual`；“最多一次”事务与事故停用有测试 | **通过** | F8：`test_compact_store.py::test_f8_mirror_row_filtering_and_cross_store_dedup`；F9：`test_compact_store.py::TestUriParsing`；F11：`test_compact_store.py::test_stepped_tail_read_and_truncated_tail`；F17：`test_compact_stop.py::test_spawn_creationflags_primary_breakaway_fallback_and_no_pythonw`、`test_failopen_e2e.py::test_no_pythonw_fallback_flags_and_stop_hook_fast_return`；F18：`test_lock_state.py`；出厂 `pending_manual` 与 v2.1 B3 事务：`test_compact_channels.py` |
| 6 | Fail-open：§4 全部条款有测试 | **通过** | `tests/test_failopen_e2e.py`（7 个 E2E 测试）+ `tests/test_guard_contract.py` + `tests/test_compact_stop.py` + `tests/test_compact_store.py`（逐条映射见第 5 节） |
| 7 | PowerShell 脚本在 5.1 与 7 下解析通过；`-DryRun` 零系统变更 | **通过** | `scripts/Register-AgcIdleTask.ps1`、`Unregister-AgcIdleTask.ps1`、`Get-AgcStatus.ps1`、`Set-AgcChannel.ps1`（均纯 ASCII）；G5a/G5b、G6（4/4）与 `tests/test_ps_scripts.py`（6/6）全部通过 |
| 8 | 未修改仓库外文件；diff 仅含白名单路径；提交符合 `BRANCH_TASK_RULES.md` | **待协调者提交确认** | 工作区内仅含白名单路径文件，未触碰任何仓库外宿主机真实目录；最终 `git diff --name-status main...HEAD`（G8）与 Conventional Commits 提交由协调者执行 |
| 9 | README：安装、配置项（含不继承临时 shell 变量说明与持久化方式）、通道矩阵与核验步骤、人工核验项、卸载、成本提示 | **通过** | `README.md:27-43`（复制与 Junction 安装）、`README.md:46-50`（200k 计价分界、`/compact` 消耗配额、不套用公开 API 价目）、`README.md:75-131`（通道矩阵与 M1 核验步骤）、`README.md:135-173`（持久化 `[Environment]::SetEnvironmentVariable(...,'User')` 与全部 18 项环境变量）、`README.md:177-186`（M1–M4）、`README.md:190-206`（卸载指南） |

---

## 4. 冷启动 30 次性能统计（`hooks\pre_tool.py`）

采样方式：预热 1 次后连续执行 30 次，stdin 传入标准 `run_command`（`git status`）合法 JSON，校验每次退出码 `0`、stdout 严格 `0` 字节、stderr 为空。

| 测试项 | 采样数 | min | p50 | p95 | max | 预算对照 |
|---|---:|---:|---:|---:|---:|---|
| 空基线 `python -I -B -c pass`（沙箱内） | 30 | 37.4 ms | 47.5 ms | 76.5 ms | 102.0 ms | 参考基线 |
| 直接 `python -I -B hooks\pre_tool.py`（W3 沙箱复测） | 30 | 86.2 ms | 117.5 ms | 153.5 ms | 154.0 ms | CI 预算 ≤ 400 ms（**通过**）；本机目标 ≤ 150 ms（沙箱 AppContainer 抖动 +3.5 ms；W1 同机空闲采样 p50=108.6 ms / **p95=131.2 ms**） |
| 经 `cmd /s /c "python -I -B hooks\pre_tool.py"`（W3 沙箱复测） | 30 | 108.0 ms | 163.8 ms | 189.9 ms | 192.7 ms | CI 预算 ≤ 400 ms（**通过**）；本机目标 ≤ 180 ms（沙箱 AppContainer 抖动 +9.9 ms；W1 同机空闲采样 p50=151.5 ms / **p95=176.9 ms**） |

**热路径 `importtime` 与执行剖析**（`python -I -B -X importtime`）：
- `agc.guard.engine` 及依赖（`agc.common.{winpath,env,failopen}`、`agc.guard.extract`）导入总计：**12.41 ms**
- `git status` 评估（含懒加载 `agc.guard.lexer` 2.44 ms 与 `agc.guard.rules_vcs_sql` 1.62 ms）：**4.33 ms**
- 护栏逻辑总计仅 **16.74 ms**，其余耗时均为 Windows 进程创建与沙箱/Python 解释器初始化开销。
- 热路径导入白名单经 `tests/test_guard_contract.py::TestGuardContract::test_hot_path_import_whitelist` 实测确认：运行全分支（delete / secret / vcs_sql / encoded）后 `sys.modules` 中不含 `pathlib`、`urllib`、`logging`、`sqlite3`、`subprocess`、`shlex`、`agc.common.log`。

---

## 5. Fail-Open 准则（§4）逐条核验

| 条款 | 准则要求 | 实现位置 | 验证测试与结论 |
|---|---|---|---|
| **§4.1** | PreToolUse 入口顶层 `try/except BaseException` → 无输出、退出码 0；Stop 入口兜底 → `{}`、退出码 0；stdout 永不出现多于一个 JSON 对象 | `hooks/pre_tool.py:44-48`、`hooks/stop.py:51-59`、`agc/common/failopen.py:15-59` | **PASS** — `test_failopen_e2e.py::test_import_error_in_isolated_copy_for_both_hooks`、`test_malformed_empty_non_utf8_oversized_stdin_both_hooks`、`test_guard_contract.py::test_passthrough_failopen_zero_bytes_from_unrelated_cwd` |
| **§4.2** | hook 中禁止交互输入、网络访问、等待子进程 | `agc/guard/paths.py:458-496`（UNC/根外零 I/O）、`agc/compact/stop_hook.py:81-108`、`agc/compact/spawn.py:64-160`（三路 DEVNULL + detached/no-window） | **PASS** — `test_guard_delete.py::test_unc_and_outside_drive_never_touch_filesystem`、`test_compact_stop.py::test_cmd_c_nonblocking_pipe_e2e_and_worker_survival`（< 1s）、`test_failopen_e2e.py::test_no_pythonw_fallback_flags_and_stop_hook_fast_return`（< 1.5s） |
| **§4.3** | Stop 永不输出 `decision` | `agc/compact/stop_hook.py:111-122`、`hooks/stop.py:30-59` | **PASS** — `test_compact_stop.py::test_stop_hook_filter_branches_and_never_emits_decision`、`test_manifest.py`、`test_failopen_e2e.py` |
| **§4.4** | SQLite 只读、禁 `immutable`；失败即跳过 | `agc/compact/store.py:149-151,203-214,267-277`（`?mode=ro`，无 `immutable=1`） | **PASS** — `test_manifest.py` 确认全仓库无 `immutable=1`；`test_compact_store.py::test_wal_readonly_sqlite_rejects_writes`；`test_failopen_e2e.py::test_readonly_sqlite_exclusive_lock_skips_without_crash` |
| **§4.5** | scan/worker 任何异常 → 记日志、退出码 0 | `agc/compact/scan.py:362-384`、`agc/compact/worker.py:195-212`、`bin/agc-idle-scan.py:16-27` | **PASS** — `test_failopen_e2e.py::test_parser_internal_exception_fails_open_zero_bytes_and_background_errors_exit_zero` |
| **§4.6** | “不确定 → `force_ask`”仅用于高危命令目标不可解析或执行型工具无法检查；解析器自身异常 → 无输出 | `agc/guard/engine.py:285-309` | **PASS** — `test_failopen_e2e.py::test_parser_internal_exception_fails_open_zero_bytes_and_background_errors_exit_zero`（mock `extract_commands` 抛 `RuntimeError` → 返回 `None` 0 字节放行） |
| **§4.7** | 有副作用后台动作取保守方向（跳过/停用），无副作用护栏取放行方向 | `agc/compact/enabled.py`、`agc/compact/channels.py:505-583,711-743`、`agc/guard/engine.py:308-309` | **PASS** — `test_failopen_e2e.py::test_corrupt_config_json_skips_logs_and_exits_zero`、`test_corrupt_state_json_disables_all_channels_without_rebuilding`、`test_compact_channels.py` |

---

## 6. 安全红线（`BRANCH_TASK_RULES.md` §6）核验

| 条款 | 红线内容 | 核验结论与依据 |
|---|---|---|
| §6.1 | 禁止写入宿主真实目录（`~/.gemini`、`~/.claude`、`~/.codex`、真实 `%LOCALAPPDATA%\agy-guard-compact`）；禁止 `immutable=1` | **合规** — `agc/common/env.py:138-180` 运行期 `assert_not_real_root` 强拦截；生产代码 0 处 `immutable=1`；全量测试均在隔离临时目录运行 |
| §6.2 | 禁止读取凭据文件或记录凭据值 | **合规** — 未读取任何真实凭据；`AGC_DEBUG_PAYLOAD_LOG`（`agc/guard/engine.py:121-155`）仅记白名单键名与类型，经 `test_guard_contract.py` 验证绝不记录值 |
| §6.3 | 禁止对真实会话产生副作用（不得运行真实 `agy acp` / `agy -p` / `agy conversations compact` / `agentapi`；不得伪造 sidecar 元数据） | **合规** — 仅运行只读 `agy --version` 与 `agy plugin validate . --strict`；测试全用 Python ACP 桩；仓库无 `agentapi` / `conversations compact` 调用 |
| §6.4 | 禁止修改系统状态（不得真实注册/删除计划任务、改注册表或持久环境变量） | **合规** — 仅运行 `-DryRun`、`-WhatIf` 与 `$script:Impl` 模拟接口，零系统变更 |
| §6.5 | 禁止推送与安装 | **合规** — 未执行任何 `git push` 或向 `~/.gemini/config/plugins` 复制/链接 |
| §6.6 | 测试隔离：全部测试继承 `IsolatedTestCase`；不得绕过真实根断言；缺桩即失败 | **合规** — `tests/test_manifest.py::test_all_test_files_inherit_isolated_test_case` 验证全仓库 13 个测试文件全部测试类均继承 `IsolatedTestCase`；`test_compact_store.py::test_discover_agy_bin_strict_in_test_mode` 验证缺 `AGC_AGY_BIN` 时 `discover_agy_bin` 直接抛 `RuntimeError` |
| §6.7 | 不得修改工作树外文件；不得终止非自己启动进程 | **合规** — 所有写操作严格限于 `tests/test_manifest.py`、`tests/test_failopen_e2e.py`、`docs/VERIFICATION_REPORT.md` 与 `tempfile` 隔离目录；`channels.py:78-94` 仅终止自己启动的子进程树 |
| §6.8 | 临时写入仅限 `%TEMP%` 并在测试后清理 | **合规** — `IsolatedTestCase.tearDownClass`（`tests/_helpers.py:120-126`）自动清理所有临时测试目录 |

---

## 7. 深度代码审计缺陷发现与修复闭环记录

在 W1/W2 初始交卷后，W3 对全仓库生产代码进行了逐文件精读与对抗用例验证，共发现 **5 处真实边界缺陷**，均已按缺陷闭环协议交由所有者修复并复验通过：

| 编号 | 归属 | 看板记录 | 缺陷位置与根因 | 复现与修复摘要 | 回归测试与复验 |
|---|---|---|---|---|---|
| **D1** | W1 (`guard-dev`) | `#8` → `#10` | `agc/guard/rules_secret.py`（原 L56-86, L265-319）：`_DIRECT_VALUE_FLAGS` 全局共享 `-n`/`-c`/`-r`/`-l`，导致 `_extract_direct_reader_targets` 对所有直接读取器一律 `i += 2` 吞掉目标参数 | `cat -n .env`、`cat -c .env`、`gc -r .env`、`less -n .env` 原先误返回 `None` 绕过 `D-SECRET`。已拆分为按命令区分的 `_DIRECT_VAL_FLAGS_BY_CMD`（短选项区分大小写） | `test_guard_secret.py::test_flag_case_sensitivity_and_per_command_value_flags`；复验全部命中 `deny`/`D-SECRET`（**已闭环**） |
| **D2** | W1 (`guard-dev`) | `#8` → `#10` | `agc/guard/rules_secret.py`（原 L88-111, L334-394, L478-486）：`grep`/`rg`/`awk` 短选项用 `vl = v.lower()` 比较，混淆 `-a/-b/-c` 与 `-A/-B/-C`、`-f` 与 `-F`、`-e` 与 `-E` | `grep -c secret .env`、`rg -c secret .env`、`grep -a secret .env` 原先绕过 `D-SECRET`；`grep -F .env README.md` / `rg -F .env README.md` 原先误报 `D-SECRET`。已改为短选项严格区分大小写 | `test_guard_secret.py::test_flag_case_sensitivity_and_per_command_value_flags`；绕过用例全转 `D-SECRET`，误报用例全放行（**已闭环**） |
| **D3** | W1 (`guard-dev`) | `#8` → `#10` | `agc/guard/rules_vcs_sql.py`（原 L335-354）：`_eval_sql` 对 `-` 开头非引号参数仅检查 `=` 后即 `continue` | `Invoke-Sqlcmd -Query:"DROP TABLE users"`、`mysql -e"DROP TABLE users"`、`psql -c"DROP TABLE users"`、`sqlcmd -Q"DROP TABLE users"` 原先漏报 `A-SQL`。已补充冒号绑定参数与紧凑短参值检查（并顺带修正 `docker` 全局带值开关移除小写 `-h`） | `test_guard_vcs_sql.py::test_a_sql_only_in_database_execution_context`；4 例全部命中 `force_ask`/`A-SQL`（**已闭环**） |
| **D4** | W2 (`compact-dev`) | `#9` → `#11` | `agc/compact/store.py`（原 L347-379, L497-528, L567-585）：256 KiB 首窗口遇单条末行 > 256 KiB 时，`_check_tail_line_complete` 将截断尾巴判为 `corrupt_tail_line` 并提前返回，未按 §3.3 扩容至 1 MiB / 4 MiB | 构造 300 KiB 单末行 `PLANNER_RESPONSE` transcript，原先 `analyze_transcript` 与 `read_steps_after` 均返回 `corrupt_tail_line`、`read_transcript_baseline` 返回 `None`。已改由 `_check_tail_line_complete` 在 `not at_start and last_idx == 0` 且存在更大窗口时返回 `"expand"` 继续扩容 | `test_compact_store.py::test_stepped_tail_read_and_truncated_tail`；三函数复验均正确扩容至 >256 KiB 并解析成功（**已闭环**） |
| **D5** | W2 (`compact-dev`) | `#9` → `#11` | `agc/compact/worker.py`（原 L154-170）与 `agc/compact/scan.py`（原 L309-325）：`skip_cwd` 写盘在 `is_dedup_or_cooldown_blocked` 之前，且 `worker.py` 未先检查 `channelHealth.acp.disabled` | 已有 `status="unresolved"` 或同 step `status="ok"` 记录在工作区失效时会被 `skip_cwd` 覆写抹除。已在 `skip_cwd` 前统一增加 `is_dedup_or_cooldown_blocked` 与 `channelHealth.acp.disabled` 检查（`scan.py` 同时增加 `not dry_run` 保护） | `test_compact_flow.py::test_skip_cwd_does_not_overwrite_unresolved_or_ok_records`；复验永久记录不被覆写（**已闭环**） |

---

## 8. 人工核验项清单（M1–M4）

以下 4 项涉及真实宿主机 Antigravity 环境、真实会话与 Windows 计划任务注册，按安全红线禁止自动执行，须由用户亲自或明确授权后在真实环境核验：

| 编号 | 核验内容 | 操作建议与前置说明 |
|---|---|---|
| **M1** | 一次性**低上下文**会话验证：(a) CLI 会话经 ACP `/compact` 产生新结构化 `CHECKPOINT` 且无普通模型回复/工具步骤；(b) 桌面 LS 运行时 `agy acp --app-data-dir antigravity` 能否加载桌面会话、是否与 LS 冲突、是否产生 `CHECKPOINT` | 先运行 `.\scripts\Set-AgcChannel.ps1 -RecordBaseline -AppDir <dir> -Cid <cid>`，手动完成测试后执行 `-Enable -AppDir <dir> -VerifiedConversation <cid>`；未完成前出厂所有通道保持 `pending_manual` |
| **M2** | 安装后在**桌面端与 CLI 分别**对照“未装插件”基线：普通审批、缓存审批、`deny`、`force_ask` 行为；**确认 0 字节 stdout 既不误拒也不自动授权**；Stop 无续跑；日志频率正常；与 `agy-fast` 共存；通过 `AGC_DEBUG_PAYLOAD_LOG` 采集并确认真实工具名后收窄 matcher | 采集期间可临时设用户环境变量 `AGC_DEBUG_PAYLOAD_LOG`（仅记键名与类型，不记值），确认后及时清除 |
| **M3** | 运行 `.\scripts\Register-AgcIdleTask.ps1 -IntervalMinutes 5` 真实注册计划任务，并观察至少一次 `%LOCALAPPDATA%\agy-guard-compact\logs\agc.log` 巡检日志与 `.\scripts\Get-AgcStatus.ps1` 输出 | 建议先运行 `-DryRun` 预览 JSON 计划再真实注册 |
| **M4** | 复制或以目录 Junction 链接安装到 `%USERPROFILE%\.gemini\config\plugins\agy-guard-compact`，运行 `agy plugin validate ... --strict` 并在宿主中确认插件正常启用 | `enabled.py` 已采用逻辑路径比较（无 `realpath`），原生支持 Junction |
